//! Durable stop barrier independent of canonical/History availability.
//!
//! This records an operational failure, never a canonical FinalClose or process cancellation.
//! The existing installation receipt and immutable gate format stay unchanged.

use super::*;
use crate::project_codex_hook_config::{
    MAX_CONFIG_BYTES, create_private_directory, sync_directory, write_new_private_file,
};
use serde::{Deserialize, Serialize};

const DIRECTORY: &str = "operational-exits";
const SCHEMA: &str = "ody.operational-exit.v1";
const TERMINAL_SCHEMA: &str = "ody.terminal-control.v2";

/// Original association and observed failure retained after automatic execution is stopped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationalExit {
    /// Versioned factual record; not a terminal canonical source.
    pub schema: String,
    /// Installation which owned the failed association.
    pub installation_id: String,
    /// Exact repository which owned the installation.
    pub repository_root: String,
    /// Previous admitted cycle, if admission completed.
    pub active_cycle_id: Option<String>,
    /// Previous reservation, retained without claiming admission completed.
    pub pending_cycle_id: Option<String>,
    /// Actual failure boundary identity supplied by the hook composition.
    pub trigger_sha256: String,
    /// Actual diagnosis and the explicit reason progress/termination cannot continue.
    pub reason: String,
    /// Available original references, root identity, execution facts and failed boundaries.
    pub evidence: serde_json::Value,
}

impl OperationalExit {
    /// Stable identity of the complete recorded facts.
    pub fn sha256(&self) -> ProjectCodexHooksResult<String> {
        Ok(digest(&serde_json::to_vec(self).map_err(unavailable)?))
    }

    /// Primary original cycle for DB attribution and later investigation.
    pub fn cycle_id(&self) -> &str {
        self.active_cycle_id
            .as_deref()
            .or(self.pending_cycle_id.as_deref())
            .expect("validated operational exit has an original cycle")
    }

    fn validate(&self, root: &Path, installation: &str) -> ProjectCodexHooksResult<()> {
        if !matches!(self.schema.as_str(), SCHEMA | TERMINAL_SCHEMA)
            || self.installation_id != installation
            || self.repository_root != path_text(root, "repository root")?
            || self.reason.trim().is_empty()
            || !self.evidence.is_object()
            || (self.active_cycle_id.is_none() && self.pending_cycle_id.is_none())
        {
            return Err(invalid_state("operational exit identity or evidence is invalid"));
        }
        require_hex("installation_id", &self.installation_id)?;
        require_hex("trigger_sha256", &self.trigger_sha256)?;
        for cycle in [&self.active_cycle_id, &self.pending_cycle_id].into_iter().flatten() {
            require_identifier("operational exit cycle", cycle)?;
        }
        Ok(())
    }

    fn matches(&self, receipt: &InstallationReceipt) -> bool {
        // A reserved successor may have been promoted before cleanup. Every currently
        // associated identity must belong to this original retirement, never another cycle.
        let current = [&receipt.active_cycle_id, &receipt.pending_cycle_id];
        current.iter().any(|id| id.is_some())
            && current.into_iter().flatten().all(|id| self.contains(id))
    }

    fn contains(&self, cycle: &str) -> bool {
        self.active_cycle_id.as_deref() == Some(cycle)
            || self.pending_cycle_id.as_deref() == Some(cycle)
    }
}

/// Durable barrier and the independently confirmed receipt cleanup result.
#[derive(Clone, Debug)]
pub struct OperationalExitReceipt {
    /// Original immutable failure record, including exact replay.
    pub record: OperationalExit,
    /// Whether the ordinary association receipt was also read back as unbound.
    pub association_released: bool,
    /// Cleanup failure never removes the already durable stop barrier.
    pub cleanup_error: Option<String>,
}

fn directory(root: &Path, create: bool) -> ProjectCodexHooksResult<Option<PathBuf>> {
    let path = root.join(".xavi").join(DIRECTORY);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            Err(invalid_state("operational exits must be one plain directory"))
        }
        Ok(_) => Ok(Some(path)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !create => Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match create_private_directory(&path) {
                Ok(()) => sync_directory(&root.join(".xavi"))?,
                Err(_)
                    if fs::symlink_metadata(&path)
                        .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) => {}
                Err(error) => return Err(error),
            }
            Ok(Some(path))
        }
        Err(error) => Err(unavailable(error)),
    }
}

fn record_path(directory: &Path, installation: &str, cycle: &str) -> PathBuf {
    directory.join(format!("{installation}-{cycle}.json"))
}

pub(super) fn read(
    root: &Path,
    installation: &str,
    cycle: &str,
) -> ProjectCodexHooksResult<Option<OperationalExit>> {
    require_hex("installation_id", installation)?;
    require_identifier("cycle_id", cycle)?;
    let mut found = records(root, installation)?.into_iter().filter(|value| value.contains(cycle));
    let value = found.next();
    if found.next().is_some() {
        return Err(invalid_state("operational exit cycle has ambiguous original records"));
    }
    Ok(value)
}

fn records(root: &Path, installation: &str) -> ProjectCodexHooksResult<Vec<OperationalExit>> {
    let Some(directory) = directory(root, false)? else { return Ok(vec![]) };
    let prefix = format!("{installation}-");
    let mut records = Vec::new();
    for entry in fs::read_dir(directory).map_err(unavailable)? {
        let entry = entry.map_err(unavailable)?;
        let name = entry.file_name();
        let Some(cycle) = name.to_str().and_then(|name| name.strip_prefix(&prefix))
            .and_then(|name| name.strip_suffix(".json")) else { continue };
        let value: OperationalExit = serde_json::from_slice(
            &read_plain_file(&entry.path(), MAX_CONFIG_BYTES)?).map_err(unavailable)?;
        value.validate(root, installation)?;
        if value.cycle_id() != cycle { return Err(invalid_state("operational exit cycle differs")); }
        records.push(value);
    }
    records.sort_by(|a, b| a.cycle_id().cmp(b.cycle_id()));
    Ok(records)
}

impl ProjectCodexHookManager {
    /// Reads the original association for an authenticated error boundary, including a
    /// persisted exit whose receipt cleanup is still incomplete. It grants no cycle authority.
    pub fn operational_exit_association(
        &self,
        installation: &str,
    ) -> ProjectCodexHooksResult<ProjectHookAssociation> {
        Ok(Self::association(&self.trusted_receipt(installation)?))
    }

    /// Reads an immutable exit record without opening either canonical or History DB.
    pub fn read_operational_exit(
        &self,
        installation: &str,
        cycle: &str,
    ) -> ProjectCodexHooksResult<Option<OperationalExit>> {
        self.trusted_receipt(installation)?;
        read(&self.repository_root, installation, cycle)
    }

    /// Reads archived failures for conflict review without reopening automatic cycle authority.
    pub fn operational_exits(
        &self,
        installation: &str,
    ) -> ProjectCodexHooksResult<Vec<OperationalExit>> {
        self.trusted_receipt(installation)?;
        records(&self.repository_root, installation)
    }

    /// Finds a durable stop barrier for the exact original association.
    pub(super) fn operational_exit_for_receipt(
        &self,
        receipt: &InstallationReceipt,
    ) -> ProjectCodexHooksResult<Option<OperationalExit>> {
        for cycle in [&receipt.active_cycle_id, &receipt.pending_cycle_id].into_iter().flatten() {
            if let Some(value) = read(&self.repository_root, &receipt.installation_id, cycle)? {
                if !value.matches(receipt) {
                    return Err(context_mismatch("operational exit belongs to another association boundary"));
                }
                return Ok(Some(value));
            }
        }
        Ok(None)
    }

    /// Records a proved harness failure before disconnecting its automatic execution.
    ///
    /// The caller must prove the actual root boundary and an Ody progress/termination failure.
    /// Project FAIL, user waits and elapsed time do not authorize this operation. This method
    /// verifies installation/association identity independently of the broken cycle databases.
    pub fn end_operational_failure(
        &self,
        installation: &str,
        expected: &ProjectHookAssociation,
        trigger_sha256: &str,
        reason: &str,
        evidence: serde_json::Value,
    ) -> ProjectCodexHooksResult<OperationalExitReceipt> {
        self.end_failure(installation, expected, trigger_sha256, reason, evidence, false)
    }

    /// End authority comes from the exact accepted user input, never from a
    /// model-authored reason. Publication precedes optional receipt cleanup.
    pub fn end_user_request(
        &self, installation: &str, expected: &ProjectHookAssociation,
        request: &UserCycleStopRequestV1,
    ) -> ProjectCodexHooksResult<OperationalExitReceipt> {
        let saved = self.user_stop_request_for_cycle(installation,
            request.active_cycle_id.as_deref().or(request.pending_cycle_id.as_deref())
                .ok_or_else(|| invalid_state("End has no cycle"))?)?
            .ok_or_else(|| invalid_state("End has no immutable input"))?;
        if saved != *request {
            return Err(context_mismatch("End input differs from accepted original"));
        }
        self.end_failure(installation, expected, &request.input_sha256,
            "사용자 요청으로 종료", serde_json::json!({
                "classification":"user_termination", "request_id":request.request_id,
                "request_sha256":request.sha256()?, "session_id":request.session_id,
                "turn_id":request.turn_id, "execution_cancellation":"unconfirmed",
                "canonical_completion":"not_performed", "history_completion":"not_performed",
                "documents":"unfinished", "generation":request.request_id
            }), false)
    }

    /// Retires only a preparation reservation with no live mutation owner. The evidence
    /// callback and publication run under that same lock; another preparation cannot race it.
    /// A busy/legacy lock returns None and grants neither termination nor execution authority.
    pub fn end_idle_preparation<F>(
        &self,
        installation: &str,
        expected: &ProjectHookAssociation,
        trigger_sha256: &str,
        reason: &str,
        evidence: F,
    ) -> ProjectCodexHooksResult<Option<OperationalExitReceipt>>
    where F: FnOnce() -> serde_json::Value,
    {
        if !matches!(expected, ProjectHookAssociation::Pending(_) | ProjectHookAssociation::TerminalPending { .. }) {
            return Err(context_mismatch("idle preparation exit requires a reservation"));
        }
        let _lock = match ProjectHookMutationLock::try_acquire(&self.repository_root) {
            Ok(lock) => lock,
            Err(error) if error.kind() == ProjectCodexHooksErrorKind::MutationBusy => return Ok(None),
            Err(error) => return Err(error),
        };
        if &Self::association(&self.trusted_receipt(installation)?) != expected {
            return Err(context_mismatch("preparation changed before idle exit"));
        }
        self.end_failure(installation, expected, trigger_sha256, reason, evidence(), true).map(Some)
    }

    fn end_failure(
        &self,
        installation: &str,
        expected: &ProjectHookAssociation,
        trigger_sha256: &str,
        reason: &str,
        evidence: serde_json::Value,
        lock_held: bool,
    ) -> ProjectCodexHooksResult<OperationalExitReceipt> {
        let receipt = self.trusted_receipt(installation)?;
        if &Self::association(&receipt) != expected
            || matches!(expected, ProjectHookAssociation::Unbound)
        {
            return Err(context_mismatch(
                "operational exit requires the exact original association",
            ));
        }
        let record = OperationalExit {
            schema: TERMINAL_SCHEMA.into(),
            installation_id: installation.into(),
            repository_root: path_text(&self.repository_root, "repository root")?.into(),
            active_cycle_id: receipt.active_cycle_id.clone(),
            pending_cycle_id: receipt.pending_cycle_id.clone(),
            trigger_sha256: trigger_sha256.into(),
            reason: reason.into(),
            evidence,
        };
        record.validate(&self.repository_root, installation)?;
        for cycle in [&record.active_cycle_id, &record.pending_cycle_id].into_iter().flatten() {
            super::stop_request::revoke_local(&self.repository_root, cycle);
        }
        let directory = directory(&self.repository_root, true)?.expect("created directory");
        let destination = record_path(&directory, installation, record.cycle_id());
        // Publish only fully synced bytes. A crash must leave either no barrier or a complete one.
        let record = if let Some(previous) =
            read(&self.repository_root, installation, record.cycle_id())?
        {
            if !previous.matches(&receipt) {
                return Err(context_mismatch("operational exit association changed"));
            }
            previous
        } else {
            let temporary = directory
                .join(format!(".exit-{}", crate::project_codex_hook_config::random_token()?));
            let bytes = serde_json::to_vec_pretty(&record).map_err(unavailable)?;
            if bytes.len() as u64 > MAX_CONFIG_BYTES {
                return Err(invalid_state("operational exit evidence exceeds its bounded record"));
            }
            write_new_private_file(&temporary, &bytes, 0o600)?;
            // Hard-link publication is atomic and cannot overwrite another failure's first record.
            let published = fs::hard_link(&temporary, &destination);
            let _ = fs::remove_file(&temporary);
            match published {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(unavailable(error)),
            }
            sync_directory(&directory)?;
            read(&self.repository_root, installation, record.cycle_id())?
                .ok_or_else(|| invalid_state("operational exit publication is not readable"))?
        };
        if !record.matches(&receipt) {
            return Err(context_mismatch(
                "published operational exit differs from the original association",
            ));
        }
        // A legacy installation lock or failed receipt write cannot undo the durable barrier.
        let cleanup = (|| {
            let _lock = if lock_held { None } else {
                Some(ProjectHookMutationLock::try_acquire(&self.repository_root)?)
            };
            let mut current = self.trusted_receipt(installation)?;
            if Self::association(&current) == ProjectHookAssociation::Unbound {
                return Ok(());
            }
            if !record.matches(&current) {
                return Err(context_mismatch(
                    "operational exit will not release a different association",
                ));
            }
            current.active_cycle_id = None;
            current.pending_cycle_id = None;
            write_receipt(&self.repository_root, &current)?;
            if self.trusted_receipt(installation)? != current {
                return Err(association_release_unknown(
                    "operational exit receipt readback differs",
                ));
            }
            Ok(())
        })();
        Ok(OperationalExitReceipt {
            record,
            association_released: cleanup.is_ok(),
            cleanup_error: cleanup.err().map(|error| error.to_string()),
        })
    }
}
