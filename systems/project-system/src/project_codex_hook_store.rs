//! Receipt-backed setup and restoration for one repository-local hook configuration.

mod gate_upgrade;
pub(crate) use gate_upgrade::{gate_upgrade_pending, pending_gate_candidate, resume_gate_upgrade};

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::project_codex_hook_config::{
    BIN_DIRECTORY_NAME, HookSnapshot, INSTALLED_HOOKS_FILE_NAME, InstallationReceipt,
    MAX_CONFIG_BYTES, MAX_EXECUTABLE_BYTES, ORIGINAL_HOOKS_FILE_NAME, PAYLOAD_FILE_PREFIX,
    RECEIPT_FILE_NAME, RECEIPT_VERSION, STABLE_GATE_FILE_PREFIX, atomic_replace, create_private_directory, digest,
    encode_receipt, executable_relative_path, hook_snapshot, hooks_path, managed_command,
    merge_hooks, random_token, read_plain_file, stable_gate_relative_path, state_directory,
    sync_directory, write_new_private_file,
};
use crate::project_codex_hooks::{
    ProjectCodexHooksResult, artifact_drift, configuration_drift, invalid_state,
    is_private_executable, path_text, require_hex, require_identifier, unavailable,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfigurationRelation {
    Original,
    Installed,
    Drifted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArtifactRelation {
    Missing,
    Exact,
    Drifted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InstallationCandidate {
    pub(crate) installation_id: String,
    pub(crate) original: HookSnapshot,
    pub(crate) installed: Vec<u8>,
    pub(crate) stable_gate_relative_path: PathBuf,
    pub(crate) stable_gate_sha256: String,
    pub(crate) executable_relative_path: PathBuf,
    pub(crate) executable_sha256: String,
    pub(crate) codex_directory_created: bool,
    pub(crate) candidate_sha256: String,
}

pub(crate) fn load_receipt(root: &Path) -> ProjectCodexHooksResult<Option<InstallationReceipt>> {
    let state = state_directory(root);
    match fs::symlink_metadata(&state) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(unavailable(error)),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(invalid_state("hook state must be one plain directory"));
        }
        Ok(_) => {}
    }
    let receipt_path = state.join(RECEIPT_FILE_NAME);
    if !receipt_path.exists() {
        if fs::read_dir(&state).map_err(unavailable)?.next().is_none() {
            return Ok(None);
        }
        return Err(invalid_state("hook state exists without its receipt"));
    }
    let receipt: InstallationReceipt =
        serde_json::from_slice(&read_plain_file(&receipt_path, MAX_CONFIG_BYTES)?)
            .map_err(|error| invalid_state(format!("invalid hook receipt: {error}")))?;
    validate_receipt(root, &receipt)?;
    Ok(Some(receipt))
}

pub(crate) fn plan_current_installation(
    root: &Path,
    installation_id: &str,
    executable_bytes: &[u8],
    executable_sha256: &str,
) -> ProjectCodexHooksResult<InstallationCandidate> {
    plan_installation(
        root,
        installation_id,
        executable_bytes,
        executable_sha256,
        stable_gate_relative_path(executable_sha256),
        executable_sha256,
        hook_snapshot(root)?,
        !root.join(".codex").exists(),
        RECEIPT_VERSION,
    )
}

fn plan_installation(
    root: &Path,
    installation_id: &str,
    executable_bytes: &[u8],
    executable_sha256: &str,
    stable_gate_relative_path: PathBuf,
    stable_gate_sha256: &str,
    original: HookSnapshot,
    codex_directory_created: bool,
    format_version:u32,
) -> ProjectCodexHooksResult<InstallationCandidate> {
    require_hex("installation_id", installation_id)?;
    require_hex("executable_sha256", executable_sha256)?;
    require_hex("stable_gate_sha256", stable_gate_sha256)?;
    if digest(executable_bytes) != executable_sha256 {
        return Err(artifact_drift("setup-plan executable digest differs from its bytes"));
    }
    let executable_relative_path = executable_relative_path(executable_sha256);
    if stable_gate_relative_path
        != crate::project_codex_hook_config::stable_gate_relative_path(stable_gate_sha256)
    {
        return Err(invalid_state("stable hook gate path and digest are inconsistent"));
    }
    let stable_gate_path = root.join(&stable_gate_relative_path);
    let original_hooks_sha256 = original.digest();
    let command = managed_command(
        &stable_gate_path,
        stable_gate_sha256,
        2,
        root,
        original_hooks_sha256.as_deref(),
    )?;
    let stop_command = managed_command(
        &stable_gate_path,
        stable_gate_sha256,
        1,
        root,
        original_hooks_sha256.as_deref(),
    )?;
    if !matches!(format_version,2|3){return Err(invalid_state("unsupported planned hook definition version"));}
    let observation_command=format!("{command} --channel observation");
    let installed = merge_hooks(&original, &command, &stop_command,(format_version>=3).then_some(observation_command.as_str()))?;
    let candidate_sha256 = candidate_digest(
        root,
        installation_id,
        &original,
        &installed,
        stable_gate_sha256,
        executable_sha256,
        codex_directory_created,
    )?;
    Ok(InstallationCandidate {
        installation_id: installation_id.to_owned(),
        original,
        installed,
        stable_gate_relative_path,
        stable_gate_sha256: stable_gate_sha256.to_owned(),
        executable_relative_path,
        executable_sha256: executable_sha256.to_owned(),
        codex_directory_created,
        candidate_sha256,
    })
}

pub(crate) fn plan_payload_activation(
    root: &Path,
    receipt: &InstallationReceipt,
    installation_id: &str,
    executable_bytes: &[u8],
    executable_sha256: &str,
    original: HookSnapshot,
    codex_directory_created: bool,
) -> ProjectCodexHooksResult<InstallationCandidate> {
    plan_payload_activation_version(root,receipt,installation_id,executable_bytes,executable_sha256,original,codex_directory_created,RECEIPT_VERSION)
}

fn plan_payload_activation_version(
    root:&Path,receipt:&InstallationReceipt,installation_id:&str,executable_bytes:&[u8],executable_sha256:&str,
    original:HookSnapshot,codex_directory_created:bool,format_version:u32,
)->ProjectCodexHooksResult<InstallationCandidate> {
    if installation_id != receipt.installation_id {
        return Err(invalid_state(
            "payload update must retain the stable hook installation identity",
        ));
    }
    let (Some(gate_path), Some(gate_sha256)) =
        (receipt.stable_gate_relative_path.clone(), receipt.stable_gate_sha256.as_deref())
    else {
        return Err(invalid_state(
            "legacy hook installation must be rolled back before installing the stable gate",
        ));
    };
    let (gate_path, gate_sha256) = if receipt.format_version < format_version {
        (stable_gate_relative_path(executable_sha256), executable_sha256)
    } else {
        (gate_path, gate_sha256)
    };
    plan_installation(
        root,
        installation_id,
        executable_bytes,
        executable_sha256,
        gate_path,
        gate_sha256,
        original,
        codex_directory_created,
        format_version,
    )
}

pub(crate) fn post_cleanup_base(
    root: &Path,
    receipt: &InstallationReceipt,
) -> ProjectCodexHooksResult<(HookSnapshot, bool)> {
    let state = state_directory(root);
    let installed = read_plain_file(&state.join(INSTALLED_HOOKS_FILE_NAME), MAX_CONFIG_BYTES)?;
    if digest(&installed) != receipt.installed_hooks_sha256 {
        return Err(artifact_drift("stored installed hook bytes drifted"));
    }
    original_hook_snapshot(root, receipt)
}

fn original_hook_snapshot(
    root: &Path,
    receipt: &InstallationReceipt,
) -> ProjectCodexHooksResult<(HookSnapshot, bool)> {
    let state = state_directory(root);
    let original_path = state.join(ORIGINAL_HOOKS_FILE_NAME);
    let original = if receipt.original_hooks_present {
        let bytes = read_plain_file(&original_path, MAX_CONFIG_BYTES)?;
        if Some(digest(&bytes)) != receipt.original_hooks_sha256 {
            return Err(artifact_drift("stored original hook bytes drifted"));
        }
        HookSnapshot::Present { bytes, mode: receipt.original_hooks_mode }
    } else {
        match fs::symlink_metadata(&original_path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(unavailable(error)),
            Ok(_) => return Err(artifact_drift("unexpected stored original hook bytes")),
        }
        HookSnapshot::Absent
    };
    Ok((original, receipt.codex_directory_created))
}

pub(crate) fn create_installation(
    root: &Path,
    candidate: &InstallationCandidate,
    executable_bytes: &[u8],
    active_cycle_id: Option<&str>,
) -> ProjectCodexHooksResult<InstallationReceipt> {
    let ody = root.join(".xavi");
    let state = state_directory(root);
    if state.exists() {
        return Err(invalid_state("project-local hook state already exists"));
    }
    if hook_snapshot(root)? != candidate.original
        || digest(executable_bytes) != candidate.executable_sha256
        || digest(executable_bytes) != candidate.stable_gate_sha256
    {
        return Err(configuration_drift("setup candidate changed before installation"));
    }
    let receipt = InstallationReceipt {
        format_version: RECEIPT_VERSION,
        installation_id: candidate.installation_id.clone(),
        canonical_repository_root: path_text(root, "repository root")?.to_owned(),
        active_cycle_id: active_cycle_id.map(str::to_owned),
        pending_cycle_id: None,
        original_hooks_present: candidate.original.is_present(),
        original_hooks_sha256: candidate.original.digest(),
        original_hooks_mode: candidate.original.mode(),
        installed_hooks_sha256: digest(&candidate.installed),
        stable_gate_relative_path: Some(candidate.stable_gate_relative_path.clone()),
        stable_gate_sha256: Some(candidate.stable_gate_sha256.clone()),
        executable_relative_path: candidate.executable_relative_path.clone(),
        executable_sha256: candidate.executable_sha256.clone(),
        codex_directory_created: candidate.codex_directory_created,
        disabled_by_codex_thread_sha256: None,
    };
    let staging_directory = ody.join(format!(".codex-hooks-stage-{}", receipt.installation_id));
    create_private_directory(&staging_directory)?;
    let bin = staging_directory.join(BIN_DIRECTORY_NAME);
    create_private_directory(&bin)?;
    let write_result = (|| {
        if let HookSnapshot::Present { bytes, .. } = &candidate.original {
            write_new_private_file(
                &staging_directory.join(ORIGINAL_HOOKS_FILE_NAME),
                bytes,
                0o600,
            )?;
        }
        write_new_private_file(
            &staging_directory.join(INSTALLED_HOOKS_FILE_NAME),
            &candidate.installed,
            0o600,
        )?;
        let executable_name = receipt
            .executable_relative_path
            .file_name()
            .ok_or_else(|| invalid_state("executable path lacks a filename"))?;
        write_new_private_file(&bin.join(executable_name), executable_bytes, 0o700)?;
        let stable_gate_name = receipt
            .stable_gate_relative_path
            .as_deref()
            .and_then(Path::file_name)
            .ok_or_else(|| invalid_state("stable hook gate path lacks a filename"))?;
        write_new_private_file(&bin.join(stable_gate_name), executable_bytes, 0o700)?;
        write_new_private_file(
            &staging_directory.join(RECEIPT_FILE_NAME),
            &encode_receipt(&receipt)?,
            0o600,
        )?;
        sync_directory(&bin)?;
        sync_directory(&staging_directory)
    })();
    if let Err(error) = write_result {
        let _ = fs::remove_dir_all(&staging_directory);
        return Err(error);
    }
    fs::rename(&staging_directory, &state).map_err(unavailable)?;
    sync_directory(&ody)?;
    Ok(receipt)
}

pub(crate) fn activate_payload(
    root: &Path,
    current: &InstallationReceipt,
    candidate: &InstallationCandidate,
    executable_bytes: &[u8],
) -> ProjectCodexHooksResult<InstallationReceipt> {
    if current.format_version < RECEIPT_VERSION {
        return gate_upgrade::begin_gate_upgrade(root, current, candidate, executable_bytes);
    }
    if current.installation_id != candidate.installation_id
        || current.stable_gate_relative_path.as_ref() != Some(&candidate.stable_gate_relative_path)
        || current.stable_gate_sha256.as_deref() != Some(&candidate.stable_gate_sha256)
    {
        return Err(configuration_drift(
            "payload activation would replace the stable hook gate identity",
        ));
    }
    if digest(executable_bytes) != candidate.executable_sha256 {
        return Err(artifact_drift("payload bytes differ from the frozen setup candidate"));
    }
    let reconfigure = current.disabled_by_codex_thread_sha256.is_some();
    if !reconfigure && digest(&candidate.installed) != current.installed_hooks_sha256 {
        return Err(configuration_drift(
            "payload activation would change the stable hook command definitions",
        ));
    }
    let required_relation = if reconfigure {
        ConfigurationRelation::Original
    } else {
        ConfigurationRelation::Installed
    };
    if configuration_relation(root, current)? != required_relation {
        return Err(configuration_drift(
            "exact installed hook configuration is required for payload activation",
        ));
    }

    let executable_path = root.join(&candidate.executable_relative_path);
    match artifact_at(&executable_path, &candidate.executable_sha256)? {
        ArtifactRelation::Missing => {
            write_new_private_file(&executable_path, executable_bytes, 0o700)?;
            sync_directory(executable_path.parent().ok_or_else(|| {
                invalid_state("versioned payload path lacks a parent directory")
            })?)?;
        }
        ArtifactRelation::Exact => {}
        ArtifactRelation::Drifted => {
            return Err(artifact_drift("candidate payload path already contains drifted bytes"));
        }
    }

    let mut activated = current.clone();
    activated.executable_relative_path.clone_from(&candidate.executable_relative_path);
    activated.executable_sha256.clone_from(&candidate.executable_sha256);
    // Retain every verified payload: a receipt rename may commit before directory sync fails.
    if reconfigure {
        let saved_path = state_directory(root).join(INSTALLED_HOOKS_FILE_NAME);
        let previous_installed = read_plain_file(&saved_path, MAX_CONFIG_BYTES)?;
        if digest(&previous_installed) != current.installed_hooks_sha256 {
            return Err(artifact_drift("stored installed hook bytes drifted"));
        }
        let expected = hook_snapshot(root)?;
        activated.installed_hooks_sha256 = digest(&candidate.installed);
        activated.disabled_by_codex_thread_sha256 = None;
        let replacement = (|| {
            atomic_replace(
                root,
                &saved_path,
                &candidate.installed,
                0o600,
                &random_token()?,
                &expected,
            )?;
            write_receipt(root, &activated)?;
            install_saved(root, &activated)
        })();
        if let Err(error) = replacement {
            // If hooks.json committed, all metadata already names the complete new installation.
            if configuration_relation(root, &activated)
                .is_ok_and(|relation| relation == ConfigurationRelation::Installed)
            {
                return Err(error);
            }
            let restore = (|| {
                let observed = hook_snapshot(root)?;
                atomic_replace(
                    root,
                    &saved_path,
                    &previous_installed,
                    0o600,
                    &random_token()?,
                    &observed,
                )?;
                write_receipt(root, current)
            })();
            if let Err(restore_error) = restore {
                return Err(invalid_state(format!(
                    "{error}; restoring previous installation metadata failed: {restore_error}"
                )));
            }
            return Err(error);
        }
    } else {
        write_receipt(root, &activated)?;
    }
    Ok(activated)
}

fn candidate_digest(
    root: &Path,
    installation_id: &str,
    original: &HookSnapshot,
    installed: &[u8],
    stable_gate_sha256: &str,
    executable_sha256: &str,
    codex_directory_created: bool,
) -> ProjectCodexHooksResult<String> {
    let mut frozen = b"xavi-project-hook-setup-candidate-v2\0".to_vec();
    for field in [
        path_text(root, "repository root")?.as_bytes(),
        installation_id.as_bytes(),
        stable_gate_sha256.as_bytes(),
        executable_sha256.as_bytes(),
        installed,
    ] {
        frozen.extend_from_slice(&(field.len() as u64).to_be_bytes());
        frozen.extend_from_slice(field);
    }
    frozen.push(u8::from(codex_directory_created));
    frozen.extend_from_slice(&original.mode().unwrap_or(u32::MAX).to_be_bytes());
    match original {
        HookSnapshot::Absent => frozen.push(0),
        HookSnapshot::Present { bytes, .. } => {
            frozen.push(1);
            frozen.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            frozen.extend_from_slice(bytes);
        }
    }
    Ok(digest(&frozen))
}

pub(crate) fn configuration_relation(
    root: &Path,
    receipt: &InstallationReceipt,
) -> ProjectCodexHooksResult<ConfigurationRelation> {
    let current = hook_snapshot(root)?;
    if current.digest().as_deref() == Some(&receipt.installed_hooks_sha256) {
        return Ok(ConfigurationRelation::Installed);
    }
    let original_matches = if receipt.original_hooks_present {
        current.digest() == receipt.original_hooks_sha256
    } else {
        !current.is_present()
    };
    Ok(if original_matches {
        ConfigurationRelation::Original
    } else {
        ConfigurationRelation::Drifted
    })
}

pub(crate) fn artifact_relation(
    root: &Path,
    receipt: &InstallationReceipt,
) -> ProjectCodexHooksResult<ArtifactRelation> {
    let payload =
        artifact_at(&root.join(&receipt.executable_relative_path), &receipt.executable_sha256)?;
    if payload != ArtifactRelation::Exact {
        return Ok(payload);
    }
    let (Some(gate_path), Some(gate_sha256)) =
        (receipt.stable_gate_relative_path.as_deref(), receipt.stable_gate_sha256.as_deref())
    else {
        return Ok(ArtifactRelation::Exact);
    };
    artifact_at(&root.join(gate_path), gate_sha256)
}

fn artifact_at(path: &Path, expected_sha256: &str) -> ProjectCodexHooksResult<ArtifactRelation> {
    let metadata = match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(ArtifactRelation::Missing);
        }
        Err(error) => return Err(unavailable(error)),
        Ok(metadata) => metadata,
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || !is_private_executable(&metadata)
        || digest(&read_plain_file(path, MAX_EXECUTABLE_BYTES)?) != expected_sha256
    {
        return Ok(ArtifactRelation::Drifted);
    }
    Ok(ArtifactRelation::Exact)
}

/// Check just the requested retained payload, without scanning the installation history.
pub(crate) fn matches_versioned_payload(root: &Path, candidate: &Path) -> ProjectCodexHooksResult<bool> {
    let Some(hash) = candidate.file_name().and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix(PAYLOAD_FILE_PREFIX)).filter(|hash| is_lower_hex(hash))
    else { return Ok(false) };
    let expected = root.join(executable_relative_path(hash));
    if candidate.as_os_str() != expected.as_os_str() {
        return Ok(false);
    }
    Ok(artifact_at(candidate, hash)? == ArtifactRelation::Exact)
}

pub(crate) fn verified_owned_executable_paths(
    root: &Path,
    receipt: &InstallationReceipt,
) -> ProjectCodexHooksResult<Vec<PathBuf>> {
    let bin = state_directory(root).join(BIN_DIRECTORY_NAME);
    let metadata = fs::symlink_metadata(&bin).map_err(unavailable)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(artifact_drift("hook executable directory is not one plain directory"));
    }
    let stable_gate = receipt.stable_gate_relative_path.as_ref().map(|path| root.join(path));
    let mut paths = Vec::new();
    for entry in fs::read_dir(&bin).map_err(unavailable)? {
        let entry = entry.map_err(unavailable)?;
        let path = entry.path();
        if stable_gate.as_ref() == Some(&path) {
            let expected = receipt
                .stable_gate_sha256
                .as_deref()
                .ok_or_else(|| artifact_drift("stable hook gate digest is unavailable"))?;
            if artifact_at(&path, expected)? != ArtifactRelation::Exact {
                return Err(artifact_drift("stable hook gate drifted"));
            }
            paths.push(path);
            continue;
        }
        let name = entry
            .file_name()
            .to_str()
            .map(str::to_owned)
            .ok_or_else(|| artifact_drift("hook executable filename is not UTF-8"))?;
        let expected =
            name.strip_prefix(PAYLOAD_FILE_PREFIX).or_else(|| name.strip_prefix(STABLE_GATE_FILE_PREFIX))
            .filter(|hash| is_lower_hex(hash)).ok_or_else(
                || artifact_drift("hook executable directory contains an unexpected entry"),
            )?;
        if artifact_at(&path, expected)? != ArtifactRelation::Exact {
            return Err(artifact_drift("versioned hook payload drifted"));
        }
        paths.push(path);
    }
    if let Some(gate) = stable_gate {
        if !paths.iter().any(|path| path == &gate) {
            return Err(artifact_drift("stable hook gate is missing"));
        }
    }
    paths.sort();
    Ok(paths)
}

fn is_lower_hex(value: &str) -> bool {
    value.len() == 64
        && value.bytes().all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

pub(crate) fn install_saved(
    root: &Path,
    receipt: &InstallationReceipt,
) -> ProjectCodexHooksResult<()> {
    if configuration_relation(root, receipt)? != ConfigurationRelation::Original {
        return Err(configuration_drift(
            "hooks.json changed before managed configuration installation",
        ));
    }
    let installed =
        read_plain_file(&state_directory(root).join(INSTALLED_HOOKS_FILE_NAME), MAX_CONFIG_BYTES)?;
    if digest(&installed) != receipt.installed_hooks_sha256 {
        return Err(artifact_drift("stored installed hook bytes drifted"));
    }
    ensure_codex_directory(root)?;
    let expected = hook_snapshot(root)?;
    atomic_replace(
        root,
        &hooks_path(root),
        &installed,
        receipt.original_hooks_mode.unwrap_or(0o600),
        &receipt.installation_id,
        &expected,
    )
}

pub(crate) fn write_receipt(
    root: &Path,
    receipt: &InstallationReceipt,
) -> ProjectCodexHooksResult<()> {
    validate_receipt(root, receipt)?;
    let state = state_directory(root);
    let staged = state.join(format!(".receipt-{}-{}", receipt.installation_id, random_token()?));
    write_new_private_file(&staged, &encode_receipt(receipt)?, 0o600)?;
    let replacement = (|| {
        fs::rename(&staged, state.join(RECEIPT_FILE_NAME)).map_err(unavailable)?;
        sync_directory(&state)
    })();
    if let Err(error) = replacement {
        let _ = fs::remove_file(&staged);
        return Err(error);
    }
    Ok(())
}

fn validate_receipt(root: &Path, receipt: &InstallationReceipt) -> ProjectCodexHooksResult<()> {
    if !matches!(receipt.format_version, 1 | 2 | RECEIPT_VERSION) {
        return Err(invalid_state("unsupported hook receipt version"));
    }
    require_hex("installation_id", &receipt.installation_id)?;
    if let Some(cycle_id) = &receipt.active_cycle_id {
        require_identifier("active_cycle_id", cycle_id)?;
    }
    if let Some(cycle_id) = &receipt.pending_cycle_id {
        require_identifier("pending_cycle_id", cycle_id)?;
    }
    if receipt.active_cycle_id.is_some() && receipt.active_cycle_id == receipt.pending_cycle_id {
        return Err(invalid_state("hook receipt active and pending cycle identities must differ"));
    }
    require_hex("installed_hooks_sha256", &receipt.installed_hooks_sha256)?;
    require_hex("executable_sha256", &receipt.executable_sha256)?;
    match (receipt.stable_gate_relative_path.as_ref(), receipt.stable_gate_sha256.as_deref()) {
        (Some(path), Some(hash)) => {
            require_hex("stable_gate_sha256", hash)?;
            if path != &stable_gate_relative_path(hash) {
                return Err(invalid_state("stable hook gate ownership fields are inconsistent"));
            }
        }
        (None, None) if receipt.format_version == 1 => {}
        (None, None) => return Err(invalid_state("stable hook receipt requires a stable gate")),
        _ => return Err(invalid_state("stable hook gate ownership fields are incomplete")),
    }
    if let Some(disabled_by) = &receipt.disabled_by_codex_thread_sha256 {
        require_hex("disabled_by_codex_thread_sha256", disabled_by)?;
    }
    if receipt.canonical_repository_root != path_text(root, "repository root")?
        || receipt.executable_relative_path != executable_relative_path(&receipt.executable_sha256)
        || receipt.original_hooks_present != receipt.original_hooks_sha256.is_some()
    {
        return Err(invalid_state("hook receipt ownership fields are inconsistent"));
    }
    Ok(())
}

fn ensure_codex_directory(root: &Path) -> ProjectCodexHooksResult<()> {
    let codex = root.join(".codex");
    match fs::symlink_metadata(&codex) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => Err(
            crate::project_codex_hooks::invalid("project .codex path must be one plain directory"),
        ),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => create_private_directory(&codex),
        Err(error) => Err(unavailable(error)),
    }
}
