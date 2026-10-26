//! Journaled one-time migration from a source-dependent v1 gate to an installed v2 gate.

use super::*;
use serde::{Deserialize, Serialize};

const JOURNAL: &str = "gate-upgrade.pending.json";
const MAX_JOURNAL_BYTES: u64 = MAX_CONFIG_BYTES * 8;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GateUpgrade {
    before: InstallationReceipt,
    after: InstallationReceipt,
    installed_before: String,
    installed_after: String,
    hooks_before: Option<String>,
    hooks_before_mode: Option<u32>,
}

impl GateUpgrade {
    fn previous_hooks(&self) -> HookSnapshot {
        match &self.hooks_before {
            None => HookSnapshot::Absent,
            Some(bytes) => HookSnapshot::Present {
                bytes: bytes.as_bytes().to_vec(), mode: self.hooks_before_mode,
            },
        }
    }

    fn next_hooks(&self) -> HookSnapshot {
        HookSnapshot::Present {
            bytes: self.installed_after.as_bytes().to_vec(),
            mode: Some(self.after.original_hooks_mode.unwrap_or(0o600)),
        }
    }
}

pub(crate) fn gate_upgrade_pending(root: &Path) -> ProjectCodexHooksResult<bool> {
    match fs::symlink_metadata(state_directory(root).join(JOURNAL)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(unavailable(error)),
        Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => Ok(true),
        Ok(_) => Err(artifact_drift("관문 전환 저널이 일반 파일 하나가 아닙니다")),
    }
}

fn load_upgrade(root: &Path) -> ProjectCodexHooksResult<Option<GateUpgrade>> {
    if !gate_upgrade_pending(root)? {
        return Ok(None);
    }
    let data = read_plain_file(&state_directory(root).join(JOURNAL), MAX_JOURNAL_BYTES)?;
    let upgrade = serde_json::from_slice(&data)
        .map_err(|error| invalid_state(format!("관문 전환 저널이 올바르지 않습니다: {error}")))?;
    Ok(Some(upgrade))
}

fn validate_upgrade(
    root: &Path,
    upgrade: &GateUpgrade,
    source: &[u8],
    installation_id: &str,
) -> ProjectCodexHooksResult<InstallationCandidate> {
    validate_receipt(root, &upgrade.before)?;
    validate_receipt(root, &upgrade.after)?;
    let source_hash = digest(source);
    if upgrade.before.format_version != 1 || upgrade.before.installation_id != installation_id {
        return Err(invalid_state("관문 전환은 기존 설치 신원을 보존해야 합니다"));
    }
    let (original, created) = original_hook_snapshot(root, &upgrade.before)?;
    let candidate = plan_payload_activation(
        root, &upgrade.before, installation_id, source, &source_hash, original, created,
    )?;
    let mut expected = upgrade.before.clone();
    expected.format_version = RECEIPT_VERSION;
    expected.stable_gate_relative_path = Some(candidate.stable_gate_relative_path.clone());
    expected.stable_gate_sha256 = Some(candidate.stable_gate_sha256.clone());
    expected.executable_relative_path.clone_from(&candidate.executable_relative_path);
    expected.executable_sha256.clone_from(&candidate.executable_sha256);
    expected.installed_hooks_sha256 = digest(&candidate.installed);
    expected.disabled_by_codex_thread_sha256 = None;
    if upgrade.after != expected
        || upgrade.installed_after.as_bytes() != candidate.installed
        || digest(upgrade.installed_before.as_bytes()) != upgrade.before.installed_hooks_sha256
    {
        return Err(artifact_drift("관문 전환 후보 또는 보존된 연결이 변경되었습니다"));
    }
    let previous = upgrade.previous_hooks();
    let required = if upgrade.before.disabled_by_codex_thread_sha256.is_some() {
        upgrade.before.original_hooks_sha256.as_deref()
    } else {
        Some(upgrade.before.installed_hooks_sha256.as_str())
    };
    if previous.digest().as_deref() != required {
        return Err(configuration_drift("관문 전환의 원래 설정이 다릅니다"));
    }
    let actual = load_receipt(root)?.ok_or_else(|| invalid_state("관문 전환 영수증이 없습니다"))?;
    if actual != upgrade.before && actual != upgrade.after {
        return Err(configuration_drift("관문 전환 중 영수증이 변경되었습니다"));
    }
    if artifact_relation(root, &upgrade.before)? != ArtifactRelation::Exact
        || artifact_relation(root, &upgrade.after)? != ArtifactRelation::Exact
    {
        return Err(artifact_drift("관문 전환 실행파일 바이트가 변경되었습니다"));
    }
    let saved = read_plain_file(&state_directory(root).join(INSTALLED_HOOKS_FILE_NAME), MAX_CONFIG_BYTES)?;
    if saved != upgrade.installed_before.as_bytes() && saved != upgrade.installed_after.as_bytes() {
        return Err(artifact_drift("관문 전환 중 저장된 훅 정의가 변경되었습니다"));
    }
    let hooks = hook_snapshot(root)?;
    if hooks != previous && hooks != upgrade.next_hooks() {
        return Err(configuration_drift("관문 전환 중 사용자 훅 설정이 변경되었습니다"));
    }
    Ok(candidate)
}

pub(crate) fn pending_gate_candidate(
    root: &Path,
    source: &[u8],
    installation_id: &str,
) -> ProjectCodexHooksResult<Option<InstallationCandidate>> {
    load_upgrade(root)?.map(|upgrade| validate_upgrade(root, &upgrade, source, installation_id)).transpose()
}

fn finish_upgrade(
    root: &Path,
    upgrade: &GateUpgrade,
    mut checkpoint: impl FnMut(u8) -> ProjectCodexHooksResult<()>,
) -> ProjectCodexHooksResult<InstallationReceipt> {
    let state = state_directory(root);
    let hooks = hook_snapshot(root)?;
    atomic_replace(root, &state.join(INSTALLED_HOOKS_FILE_NAME),
        upgrade.installed_after.as_bytes(), 0o600, &random_token()?, &hooks)?;
    checkpoint(1)?;
    write_receipt(root, &upgrade.after)?;
    checkpoint(2)?;
    atomic_replace(root, &hooks_path(root), upgrade.installed_after.as_bytes(),
        upgrade.after.original_hooks_mode.unwrap_or(0o600), &random_token()?, &hooks)?;
    checkpoint(3)?;
    if load_receipt(root)?.as_ref() != Some(&upgrade.after)
        || hook_snapshot(root)? != upgrade.next_hooks()
        || read_plain_file(&state.join(INSTALLED_HOOKS_FILE_NAME), MAX_CONFIG_BYTES)?
            != upgrade.installed_after.as_bytes()
    {
        return Err(artifact_drift("관문 전환 후 다시 읽은 값이 다릅니다"));
    }
    fs::remove_file(state.join(JOURNAL)).map_err(unavailable)?;
    sync_directory(&state)?;
    Ok(upgrade.after.clone())
}

pub(crate) fn resume_gate_upgrade(
    root: &Path,
    source: &[u8],
    installation_id: &str,
    candidate_sha256: &str,
) -> ProjectCodexHooksResult<InstallationReceipt> {
    let upgrade = load_upgrade(root)?.ok_or_else(|| invalid_state("관문 전환 저널이 없습니다"))?;
    let candidate = validate_upgrade(root, &upgrade, source, installation_id)?;
    if candidate.candidate_sha256 != candidate_sha256 {
        return Err(configuration_drift("관문 전환이 고정된 setup-plan과 다릅니다"));
    }
    finish_upgrade(root, &upgrade, |_| Ok(()))
}

pub(super) fn begin_gate_upgrade(
    root: &Path,
    before: &InstallationReceipt,
    candidate: &InstallationCandidate,
    source: &[u8],
) -> ProjectCodexHooksResult<InstallationReceipt> {
    stage_gate_upgrade(root, before, candidate, source)?;
    resume_gate_upgrade(root, source, &candidate.installation_id, &candidate.candidate_sha256)
}

fn stage_gate_upgrade(
    root: &Path,
    before: &InstallationReceipt,
    candidate: &InstallationCandidate,
    source: &[u8],
) -> ProjectCodexHooksResult<()> {
    let (original, created) = post_cleanup_base(root, before)?;
    let expected = plan_payload_activation(root, before, &candidate.installation_id,
        source, &digest(source), original, created)?;
    if before.format_version != 1 || &expected != candidate
        || candidate.stable_gate_sha256 != digest(source)
    {
        return Err(configuration_drift("관문 전환에는 정확히 현재의 setup 후보가 필요합니다"));
    }
    let relation = if before.disabled_by_codex_thread_sha256.is_some() {
        ConfigurationRelation::Original
    } else { ConfigurationRelation::Installed };
    if configuration_relation(root, before)? != relation
        || artifact_relation(root, before)? != ArtifactRelation::Exact
    {
        return Err(configuration_drift("관문 전환에는 신뢰할 수 있는 기존 설치가 필요합니다"));
    }
    for relative in [&candidate.executable_relative_path, &candidate.stable_gate_relative_path] {
        let path = root.join(relative);
        match artifact_at(&path, &candidate.executable_sha256)? {
            ArtifactRelation::Missing => write_new_private_file(&path, source, 0o700)?,
            ArtifactRelation::Exact => {},
            ArtifactRelation::Drifted => return Err(artifact_drift("관문 전환 후보 실행파일이 변경되었습니다")),
        }
    }
    sync_directory(&state_directory(root).join(BIN_DIRECTORY_NAME))?;
    let hooks = hook_snapshot(root)?;
    let (hooks_before, hooks_before_mode) = match hooks {
        HookSnapshot::Absent => (None, None),
        HookSnapshot::Present { bytes, mode } => (Some(json_text(bytes)?), mode),
    };
    let mut after = before.clone();
    after.format_version = RECEIPT_VERSION;
    after.executable_relative_path.clone_from(&candidate.executable_relative_path);
    after.executable_sha256.clone_from(&candidate.executable_sha256);
    after.stable_gate_relative_path = Some(candidate.stable_gate_relative_path.clone());
    after.stable_gate_sha256 = Some(candidate.stable_gate_sha256.clone());
    after.installed_hooks_sha256 = digest(&candidate.installed);
    after.disabled_by_codex_thread_sha256 = None;
    let upgrade = GateUpgrade {
        before: before.clone(), after,
        installed_before: json_text(read_plain_file(&state_directory(root).join(INSTALLED_HOOKS_FILE_NAME), MAX_CONFIG_BYTES)?)?,
        installed_after: json_text(candidate.installed.clone())?, hooks_before, hooks_before_mode,
    };
    let data = serde_json::to_vec(&upgrade).map_err(|error| invalid_state(error.to_string()))?;
    if data.len() as u64 > MAX_JOURNAL_BYTES {
        return Err(invalid_state("관문 전환 저널이 정해진 크기 한도를 초과합니다"));
    }
    write_new_private_file(&state_directory(root).join(JOURNAL), &data, 0o600)?;
    sync_directory(&state_directory(root))
}

fn json_text(bytes: Vec<u8>) -> ProjectCodexHooksResult<String> {
    String::from_utf8(bytes).map_err(|_| invalid_state("저장된 훅 JSON이 UTF-8이 아닙니다"))
}

#[cfg(test)]
mod tests;
