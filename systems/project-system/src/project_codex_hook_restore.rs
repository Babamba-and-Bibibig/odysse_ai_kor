//! Exact inverse and owned-artifact cleanup for project-local hook setup.

use std::fs;
use std::io;
use std::path::Path;

use crate::project_codex_hook_config::{
    BIN_DIRECTORY_NAME, INSTALLED_HOOKS_FILE_NAME, InstallationReceipt, MAX_CONFIG_BYTES,
    ORIGINAL_HOOKS_FILE_NAME, RECEIPT_FILE_NAME, atomic_replace, digest, hook_snapshot, hooks_path,
    read_plain_file, state_directory, sync_directory,
};
use crate::project_codex_hook_store::{
    ArtifactRelation, ConfigurationRelation, artifact_relation, configuration_relation,
    load_receipt, verified_owned_executable_paths, write_receipt,
};
use crate::project_codex_hooks::{
    ProjectCodexHooksResult, ProjectHookRestoreDisposition, artifact_drift, configuration_drift,
    invalid_state, unavailable,
};

pub(crate) fn restore(
    root: &Path,
    cleanup: bool,
    codex_thread_id: Option<&str>,
) -> ProjectCodexHooksResult<ProjectHookRestoreDisposition> {
    let (mut receipt, relation, current_thread_sha256) =
        match validate_restore_eligibility(root, cleanup, codex_thread_id)? {
            RestoreEligibility::Receipt { receipt, relation, current_thread_sha256 } => {
                (receipt, relation, current_thread_sha256)
            }
            RestoreEligibility::EmptyStateDirectory => {
                let state = state_directory(root);
                fs::remove_dir(&state).map_err(unavailable)?;
                sync_directory(&root.join(".xavi"))?;
                return Ok(ProjectHookRestoreDisposition::CleanupCompleted);
            }
            RestoreEligibility::NoState => {
                return Ok(ProjectHookRestoreDisposition::AlreadyDisabled);
            }
        };
    let restored_now = relation == ConfigurationRelation::Installed;
    if !cleanup {
        if let Some(current_thread_sha256) = current_thread_sha256 {
            if restored_now || receipt.disabled_by_codex_thread_sha256.is_none() {
                receipt.disabled_by_codex_thread_sha256 = Some(current_thread_sha256);
                write_receipt(root, &receipt)?;
            }
        }
    }
    if restored_now {
        restore_original(root, &receipt)?;
    }
    if !cleanup {
        return Ok(ProjectHookRestoreDisposition::ConfigurationRestoredArtifactsRetained);
    }
    remove_owned_artifacts(root, &receipt)?;
    Ok(if restored_now {
        ProjectHookRestoreDisposition::Restored
    } else {
        ProjectHookRestoreDisposition::CleanupCompleted
    })
}

pub(crate) fn preflight_rollback(
    root: &Path,
    codex_thread_id: Option<&str>,
) -> ProjectCodexHooksResult<()> {
    validate_restore_eligibility(root, true, codex_thread_id).map(drop)
}

enum RestoreEligibility {
    NoState,
    EmptyStateDirectory,
    Receipt {
        receipt: InstallationReceipt,
        relation: ConfigurationRelation,
        current_thread_sha256: Option<String>,
    },
}

fn validate_restore_eligibility(
    root: &Path,
    cleanup: bool,
    codex_thread_id: Option<&str>,
) -> ProjectCodexHooksResult<RestoreEligibility> {
    let Some(receipt) = load_receipt(root)? else {
        return Ok(if state_directory(root).exists() {
            RestoreEligibility::EmptyStateDirectory
        } else {
            RestoreEligibility::NoState
        });
    };
    let relation = configuration_relation(root, &receipt)?;
    if relation == ConfigurationRelation::Drifted {
        return Err(configuration_drift(
            "hooks.json differs from both installed and original bytes",
        ));
    }
    verify_owned_executables(root, &receipt)?;
    if cleanup {
        verify_cleanup_tree(root)?;
    }
    let current_thread_sha256 = codex_thread_id.map(|thread_id| digest(thread_id.as_bytes()));
    if cleanup {
        require_fresh_cleanup_session(&receipt, relation, current_thread_sha256.as_deref())?;
    }
    Ok(RestoreEligibility::Receipt { receipt, relation, current_thread_sha256 })
}

fn require_fresh_cleanup_session(
    receipt: &InstallationReceipt,
    relation: ConfigurationRelation,
    current_thread_sha256: Option<&str>,
) -> ProjectCodexHooksResult<()> {
    let Some(current_thread_sha256) = current_thread_sha256 else {
        return Ok(());
    };
    if relation == ConfigurationRelation::Installed {
        return Err(invalid_state(
            "rollback from a Codex session that may cache the installed hook is unsafe; run hook disable, end this Codex session, then retry rollback from a completely new Codex session",
        ));
    }
    match receipt.disabled_by_codex_thread_sha256.as_deref() {
        Some(disabled_by) if disabled_by != current_thread_sha256 => Ok(()),
        Some(_) => Err(invalid_state(
            "hook cleanup requires a different Codex session from the one that disabled this installation",
        )),
        None => Err(invalid_state(
            "hook cleanup lacks disabled-session evidence; run hook disable, end this Codex session, then retry rollback from a completely new Codex session",
        )),
    }
}

fn restore_original(root: &Path, receipt: &InstallationReceipt) -> ProjectCodexHooksResult<()> {
    let current = hook_snapshot(root)?;
    if receipt.original_hooks_present {
        let backup = read_plain_file(
            &state_directory(root).join(ORIGINAL_HOOKS_FILE_NAME),
            MAX_CONFIG_BYTES,
        )?;
        if Some(digest(&backup)) != receipt.original_hooks_sha256 {
            return Err(artifact_drift("original hook backup drifted"));
        }
        atomic_replace(
            root,
            &hooks_path(root),
            &backup,
            receipt.original_hooks_mode.unwrap_or(0o600),
            &receipt.installation_id,
            &current,
        )
    } else {
        fs::remove_file(hooks_path(root)).map_err(unavailable)?;
        sync_directory(&root.join(".codex"))
    }
}

fn verify_owned_executables(
    root: &Path,
    receipt: &InstallationReceipt,
) -> ProjectCodexHooksResult<()> {
    if artifact_relation(root, receipt)? == ArtifactRelation::Drifted {
        return Err(artifact_drift("owned executable drifted; restore refused"));
    }
    let _ = verified_owned_executable_paths(root, receipt)?;
    Ok(())
}

fn verify_cleanup_tree(root: &Path) -> ProjectCodexHooksResult<()> {
    let state = state_directory(root);
    let allowed = [
        RECEIPT_FILE_NAME,
        INSTALLED_HOOKS_FILE_NAME,
        ORIGINAL_HOOKS_FILE_NAME,
        BIN_DIRECTORY_NAME,
    ];
    for entry in fs::read_dir(&state).map_err(unavailable)? {
        let entry = entry.map_err(unavailable)?;
        if !allowed.iter().any(|allowed| entry.file_name() == *allowed) {
            return Err(artifact_drift("hook state contains an unexpected entry"));
        }
    }
    Ok(())
}

fn remove_owned_artifacts(
    root: &Path,
    receipt: &InstallationReceipt,
) -> ProjectCodexHooksResult<()> {
    let state = state_directory(root);
    remove_if_present(&state.join(INSTALLED_HOOKS_FILE_NAME))?;
    remove_if_present(&state.join(ORIGINAL_HOOKS_FILE_NAME))?;
    for path in verified_owned_executable_paths(root, receipt)? {
        remove_if_present(&path)?;
    }
    fs::remove_dir(state.join(BIN_DIRECTORY_NAME)).map_err(unavailable)?;
    remove_if_present(&state.join(RECEIPT_FILE_NAME))?;
    fs::remove_dir(&state).map_err(unavailable)?;
    sync_directory(&root.join(".xavi"))?;
    if receipt.codex_directory_created && !hooks_path(root).exists() {
        let _ = fs::remove_dir(root.join(".codex"));
    }
    Ok(())
}

fn remove_if_present(path: &Path) -> ProjectCodexHooksResult<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(unavailable(error)),
    }
}
