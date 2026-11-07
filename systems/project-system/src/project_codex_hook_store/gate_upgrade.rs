//! Journaled gate transitions. Frozen v1→v2 candidates retain their original contract.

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
        Ok(_) => Err(artifact_drift("gate upgrade journal is not one plain file")),
    }
}

fn load_upgrade(root: &Path) -> ProjectCodexHooksResult<Option<GateUpgrade>> {
    if !gate_upgrade_pending(root)? {
        return Ok(None);
    }
    let data = read_plain_file(&state_directory(root).join(JOURNAL), MAX_JOURNAL_BYTES)?;
    let upgrade = serde_json::from_slice(&data)
        .map_err(|error| invalid_state(format!("invalid gate upgrade journal: {error}")))?;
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
    if !matches!((upgrade.before.format_version,upgrade.after.format_version),(1,2)|(1|2,3))
        || upgrade.before.installation_id != installation_id {
        return Err(invalid_state("gate upgrade must preserve the legacy installation identity"));
    }
    let (original, created) = original_hook_snapshot(root, &upgrade.before)?;
    let candidate = plan_payload_activation_version(
        root, &upgrade.before, installation_id, source, &source_hash, original, created,
        upgrade.after.format_version,
    )?;
    let mut expected = upgrade.before.clone();
    expected.format_version = upgrade.after.format_version;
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
        return Err(artifact_drift("gate upgrade candidate or preserved association drifted"));
    }
    let previous = upgrade.previous_hooks();
    let required = if upgrade.before.disabled_by_codex_thread_sha256.is_some() {
        upgrade.before.original_hooks_sha256.as_deref()
    } else {
        Some(upgrade.before.installed_hooks_sha256.as_str())
    };
    if previous.digest().as_deref() != required {
        return Err(configuration_drift("gate upgrade original configuration differs"));
    }
    let actual = load_receipt(root)?.ok_or_else(|| invalid_state("gate upgrade receipt is missing"))?;
    if actual != upgrade.before && actual != upgrade.after {
        return Err(configuration_drift("receipt changed during gate upgrade"));
    }
    if artifact_relation(root, &upgrade.before)? != ArtifactRelation::Exact
        || artifact_relation(root, &upgrade.after)? != ArtifactRelation::Exact
    {
        return Err(artifact_drift("gate upgrade executable bytes drifted"));
    }
    let saved = read_plain_file(&state_directory(root).join(INSTALLED_HOOKS_FILE_NAME), MAX_CONFIG_BYTES)?;
    if saved != upgrade.installed_before.as_bytes() && saved != upgrade.installed_after.as_bytes() {
        return Err(artifact_drift("saved hook definitions changed during gate upgrade"));
    }
    let hooks = hook_snapshot(root)?;
    if hooks != previous && hooks != upgrade.next_hooks() {
        return Err(configuration_drift("user hook configuration changed during gate upgrade"));
    }
    Ok(candidate)
}

pub(crate) fn pending_gate_candidate(
    root: &Path,
    source: &[u8],
    installation_id: &str,
) -> ProjectCodexHooksResult<Option<InstallationCandidate>> {
    let Some(upgrade)=load_upgrade(root)? else{return Ok(None)};
    if upgrade.after.format_version==RECEIPT_VERSION {
        return validate_upgrade(root,&upgrade,source,installation_id).map(Some);
    }
    // A previous release staged this artifact. Revalidate the exact historical
    // candidate; never reinterpret its journal using the current hook definitions.
    let frozen=read_plain_file(&root.join(&upgrade.after.executable_relative_path),MAX_EXECUTABLE_BYTES)?;
    validate_upgrade(root,&upgrade,&frozen,installation_id)?;
    let (original,created)=original_hook_snapshot(root,&upgrade.after)?;
    plan_payload_activation(root,&upgrade.after,installation_id,source,&digest(source),original,created).map(Some)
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
        return Err(artifact_drift("gate upgrade readback differs"));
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
    let upgrade = load_upgrade(root)?.ok_or_else(|| invalid_state("gate upgrade journal is missing"))?;
    let candidate = pending_gate_candidate(root,source,installation_id)?.ok_or_else(||invalid_state("gate upgrade candidate disappeared"))?;
    if candidate.candidate_sha256 != candidate_sha256 {
        return Err(configuration_drift("gate upgrade differs from the frozen setup-plan"));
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
    if before.format_version >= RECEIPT_VERSION || &expected != candidate
        || candidate.stable_gate_sha256 != digest(source)
    {
        return Err(configuration_drift("gate upgrade requires the exact current setup candidate"));
    }
    let relation = if before.disabled_by_codex_thread_sha256.is_some() {
        ConfigurationRelation::Original
    } else { ConfigurationRelation::Installed };
    if configuration_relation(root, before)? != relation
        || artifact_relation(root, before)? != ArtifactRelation::Exact
    {
        return Err(configuration_drift("gate upgrade requires a trusted existing installation"));
    }
    for relative in [&candidate.executable_relative_path, &candidate.stable_gate_relative_path] {
        let path = root.join(relative);
        match artifact_at(&path, &candidate.executable_sha256)? {
            ArtifactRelation::Missing => write_new_private_file(&path, source, 0o700)?,
            ArtifactRelation::Exact => {},
            ArtifactRelation::Drifted => return Err(artifact_drift("gate upgrade candidate executable drifted")),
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
        return Err(invalid_state("gate upgrade journal exceeds its bounded size"));
    }
    write_new_private_file(&state_directory(root).join(JOURNAL), &data, 0o600)?;
    sync_directory(&state_directory(root))
}

fn json_text(bytes: Vec<u8>) -> ProjectCodexHooksResult<String> {
    String::from_utf8(bytes).map_err(|_| invalid_state("saved hook JSON is not UTF-8"))
}
