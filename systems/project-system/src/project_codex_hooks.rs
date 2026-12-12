//! Small repository-local setup, status, restore, and context adapter for Codex hooks.

mod operational_exit;
mod mutation_lock;
mod stop_request;
use mutation_lock::ProjectHookMutationLock;
pub use operational_exit::{OperationalExit, OperationalExitReceipt};
pub use stop_request::UserCycleStopRequestV1;

use std::error::Error;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use ody_application::services::canonical_evidence_service::{CanonicalCycleSnapshot, CanonicalEvidenceService};
use ody_application::services::control_boundary_service::ControlBoundaryService;
use ody_domain::canonical_cycle::{CycleState, CycleStateView};
use ody_evidence_db::CanonicalEvidenceStoreFactory;

use crate::project_codex_hook_config::{
    InstallationReceipt, MAX_EXECUTABLE_BYTES, digest, hook_snapshot, read_plain_file,
};
use crate::project_codex_hook_restore::{preflight_rollback, restore};
use crate::project_codex_hook_store::{
    ArtifactRelation, ConfigurationRelation, InstallationCandidate, activate_payload,
    artifact_relation, configuration_relation, create_installation, install_saved, load_receipt,
    gate_upgrade_pending, pending_gate_candidate, resume_gate_upgrade,
    plan_current_installation, plan_payload_activation, post_cleanup_base, write_receipt,
};

const PREPARED_ROOT_LOGICAL_AGENT_ID: &str = "orchestra";
/// Stable failure category for project-local hook configuration operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectCodexHooksErrorKind {
    /// A live mutation or an unidentifiable legacy lock still owns the installation.
    MutationBusy,
    /// A caller input or path is invalid.
    InvalidInput,
    /// Repository-local owned state is malformed.
    InvalidState,
    /// The user-owned hook configuration changed.
    ConfigurationDrift,
    /// An owned installation artifact changed.
    ArtifactDrift,
    /// The selected repository, cycle, or runtime session differs.
    ContextMismatch,
    /// A filesystem, JSON, randomness, or evidence-store operation failed.
    Unavailable,
    /// The receipt release write began but its exact final association could not be proven.
    AssociationReleaseUnknown,
}

/// Error returned by project-local hook configuration operations.
#[derive(Debug)]
pub struct ProjectCodexHooksError {
    kind: ProjectCodexHooksErrorKind,
    detail: String,
}

impl ProjectCodexHooksError {
    /// Returns the stable failure category.
    #[must_use]
    pub const fn kind(&self) -> ProjectCodexHooksErrorKind {
        self.kind
    }
}

impl fmt::Display for ProjectCodexHooksError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.detail)
    }
}

impl Error for ProjectCodexHooksError {}

/// Result returned by project-local hook configuration operations.
pub type ProjectCodexHooksResult<T> = Result<T, ProjectCodexHooksError>;

/// Complete input for one repository-local hook setup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectHookSetupInput {
    /// Executable whose exact bytes are copied into the repository.
    pub source_executable: PathBuf,
    /// Random installation identity frozen by `setup-plan`.
    pub installation_id: String,
    /// Exact candidate digest frozen by `setup-plan`.
    pub candidate_sha256: String,
    /// Existing canonical database used only for explicit legacy repair.
    pub legacy_repair_database_path: Option<PathBuf>,
    /// Selected canonical cycle used only for explicit legacy repair.
    pub legacy_repair_cycle_id: Option<String>,
}

/// Exact read-only setup candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectHookSetupPlan {
    /// Frozen installation identity.
    pub installation_id: String,
    /// Digest of the complete candidate.
    pub candidate_sha256: String,
    /// Exact post-cleanup original hooks digest.
    pub original_hooks_sha256: Option<String>,
    /// Exact candidate hooks document digest.
    pub installed_hooks_sha256: String,
    /// Immutable stable-gate digest selected by this plan.
    pub stable_gate_sha256: String,
    /// Candidate executable digest.
    pub executable_sha256: String,
}

/// Trust-only lifecycle association stored by an installed gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectHookAssociation {
    /// No lifecycle identity has been selected.
    Unbound,
    /// One deterministic first-marker identity is durably reserved.
    Pending(String),
    /// One lifecycle identity is active.
    Bound(String),
    /// One terminal lifecycle remains active while its deterministic successor is reserved.
    TerminalPending {
        /// Prior terminal lifecycle identity retained until successor preparation is verified.
        active_cycle_id: String,
        /// Deterministic successor identity that alone may resume preparation.
        pending_cycle_id: String,
    },
}

/// Observable setup result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectHookSetupDisposition {
    /// A stable installation was created and configured.
    Installed,
    /// The exact installation was already active.
    AlreadyConfigured,
    /// The stable gate selected a new verified payload without changing hook commands.
    PayloadUpdated,
    /// A disabled installation was configured without removing its stable gate or old payloads.
    ConfigurationUpdated,
    /// A configured terminal installation was rebound to another cycle.
    Rebound,
}

/// Receipt returned after setup succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectHookSetupReceipt {
    disposition: ProjectHookSetupDisposition,
    installation_id: String,
    active_cycle_id: Option<String>,
    installed_hooks_sha256: String,
    executable_sha256: String,
    executable_path: PathBuf,
    stable_gate_sha256: Option<String>,
    stable_gate_path: Option<PathBuf>,
}

impl ProjectHookSetupReceipt {
    /// Returns the setup disposition.
    #[must_use]
    pub const fn disposition(&self) -> ProjectHookSetupDisposition {
        self.disposition
    }

    /// Returns the opaque installation identity.
    #[must_use]
    pub fn installation_id(&self) -> &str {
        &self.installation_id
    }

    /// Returns the selected cycle identity.
    #[must_use]
    pub fn active_cycle_id(&self) -> Option<&str> {
        self.active_cycle_id.as_deref()
    }

    /// Returns the installed hook document digest.
    #[must_use]
    pub fn installed_hooks_sha256(&self) -> &str {
        &self.installed_hooks_sha256
    }

    /// Returns the copied executable digest.
    #[must_use]
    pub fn executable_sha256(&self) -> &str {
        &self.executable_sha256
    }

    /// Returns the repository-local executable path.
    #[must_use]
    pub fn executable_path(&self) -> &Path {
        &self.executable_path
    }

    /// Returns the immutable stable-gate digest.
    #[must_use]
    pub fn stable_gate_sha256(&self) -> Option<&str> {
        self.stable_gate_sha256.as_deref()
    }

    /// Returns the repository-local immutable stable-gate path.
    #[must_use]
    pub fn stable_gate_path(&self) -> Option<&Path> {
        self.stable_gate_path.as_deref()
    }
}

/// Verified payload selected by the immutable stable hook gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectHookDispatchTarget {
    installation_id: String,
    executable_path: PathBuf,
    stable_gate_path: PathBuf,
}

impl ProjectHookDispatchTarget {
    /// Returns the stable installation identity passed to the selected payload.
    #[must_use]
    pub fn installation_id(&self) -> &str {
        &self.installation_id
    }

    /// Returns the verified active payload path.
    #[must_use]
    pub fn executable_path(&self) -> &Path {
        &self.executable_path
    }

    /// Returns the verified gate without interpreting mutable cycle state.
    #[must_use]
    pub fn stable_gate_path(&self) -> &Path {
        &self.stable_gate_path
    }
}

/// Read-only state of one installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectHookState {
    /// No receipt exists.
    Disabled,
    /// Configuration, executable, and cycle context are exact.
    Configured,
    /// Original configuration is restored while the receipt remains.
    OriginalConfigurationWithReceipt,
    /// Hook configuration differs from installed and original bytes.
    ConfigurationDrifted,
    /// The copied executable is missing.
    ExecutableMissing,
    /// The copied executable differs from its receipt.
    ExecutableDrifted,
    /// The selected canonical cycle context is invalid.
    ContextInvalid,
}

/// Read-only state of the cycle currently named by the stable receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectHookBoundCycleState {
    /// The bound canonical database has no source rows yet.
    Prepared,
    /// The bound cycle has durable nonterminal work.
    Nonterminal,
    /// The bound cycle has reached one terminal state.
    Terminal,
}

/// Read-only status for one installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectHookStatus {
    state: ProjectHookState,
    bound_cycle_state: Option<ProjectHookBoundCycleState>,
    installation_id: Option<String>,
    active_cycle_id: Option<String>,
    pending_cycle_id: Option<String>,
    installed_hooks_sha256: Option<String>,
    stable_gate_sha256: Option<String>,
    stable_gate_path: Option<PathBuf>,
    executable_sha256: Option<String>,
    operational_exit: Option<OperationalExit>,
}

/// Exclusive hook-mutation guard for repository maintenance that requires no associated cycle.
///
/// Holding this value prevents setup, rebind, release, disable, and rollback mutations until the
/// maintenance operation finishes. It does not modify the stable hook configuration or receipt.
pub struct ProjectHookMaintenanceGuard {
    _mutation_lock: ProjectHookMutationLock,
}

impl ProjectHookStatus {
    /// Durable operational stop whose ordinary association cleanup is still pending.
    pub fn operational_exit(&self) -> Option<&OperationalExit> {
        self.operational_exit.as_ref()
    }

    /// Returns the installation state.
    #[must_use]
    pub const fn state(&self) -> ProjectHookState {
        self.state
    }

    /// Returns the durable state of the cycle named by the receipt.
    #[must_use]
    pub const fn bound_cycle_state(&self) -> Option<ProjectHookBoundCycleState> {
        self.bound_cycle_state
    }

    /// Returns the installation identity when present.
    #[must_use]
    pub fn installation_id(&self) -> Option<&str> {
        self.installation_id.as_deref()
    }

    /// Returns the active cycle when present.
    #[must_use]
    pub fn active_cycle_id(&self) -> Option<&str> {
        self.active_cycle_id.as_deref()
    }

    /// Returns the durably reserved first-marker cycle when present.
    #[must_use]
    pub fn pending_cycle_id(&self) -> Option<&str> {
        self.pending_cycle_id.as_deref()
    }

    /// Returns the installed hook digest when present.
    #[must_use]
    pub fn installed_hooks_sha256(&self) -> Option<&str> {
        self.installed_hooks_sha256.as_deref()
    }

    /// Returns the immutable stable-gate digest when present.
    #[must_use]
    pub fn stable_gate_sha256(&self) -> Option<&str> {
        self.stable_gate_sha256.as_deref()
    }

    /// Returns the immutable stable-gate path when present.
    #[must_use]
    pub fn stable_gate_path(&self) -> Option<&Path> {
        self.stable_gate_path.as_deref()
    }

    /// Returns the executable digest when present.
    #[must_use]
    pub fn executable_sha256(&self) -> Option<&str> {
        self.executable_sha256.as_deref()
    }
}

/// Result of disable or rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectHookRestoreDisposition {
    /// Original configuration was restored and owned artifacts were removed.
    Restored,
    /// Configuration was restored while rollback artifacts were retained.
    ConfigurationRestoredArtifactsRetained,
    /// No owned installation existed.
    AlreadyDisabled,
    /// Already-restored artifacts were removed.
    CleanupCompleted,
}

/// Verified active context resolved from one installation receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedProjectHookContext {
    repository_root: PathBuf,
    project_root: Option<String>,
    database_path: PathBuf,
    cycle_id: String,
    root_logical_agent_id: String,
    runtime_session_id: Option<String>,
    snapshot: Arc<CanonicalCycleSnapshot>,
}

impl ResolvedProjectHookContext {
    /// The state from the same canonical snapshot that established this context.
    /// This is a display projection, not permission to reuse a stale execution authority.
    #[must_use]
    pub fn cycle_state(&self) -> CycleState {
        self.snapshot.state()
    }

    /// The immutable records already validated while resolving this context.
    /// Reuse within the same observation; a later control operation must resolve anew.
    #[must_use]
    pub fn snapshot(&self) -> &CanonicalCycleSnapshot {
        &self.snapshot
    }

    /// Shares the same immutable observation, never a fresh execution authority.
    #[must_use]
    pub fn shared_snapshot(&self) -> Arc<CanonicalCycleSnapshot> {
        Arc::clone(&self.snapshot)
    }

    /// Returns the canonical Bootstrap root for compatibility with existing callers.
    #[must_use]
    pub fn repository_root(&self) -> &Path {
        &self.repository_root
    }

    /// Returns the canonical Bootstrap root used for physical hook storage.
    #[must_use]
    pub fn bootstrap_root(&self) -> &Path {
        &self.repository_root
    }

    /// Returns the durable project identity, or `None` for an unstarted prepared cycle.
    #[must_use]
    pub fn project_root(&self) -> Option<&str> {
        self.project_root.as_deref()
    }

    /// Returns the exact canonical database path.
    #[must_use]
    pub fn database_path(&self) -> &Path {
        &self.database_path
    }

    /// Returns the selected cycle identity.
    #[must_use]
    pub fn cycle_id(&self) -> &str {
        &self.cycle_id
    }

    /// Returns the durable root logical-agent identity.
    #[must_use]
    pub fn root_logical_agent_id(&self) -> &str {
        &self.root_logical_agent_id
    }

    /// Returns the latest durable runtime session, or `None` for an unstarted prepared cycle.
    #[must_use]
    pub fn runtime_session_id(&self) -> Option<&str> {
        self.runtime_session_id.as_deref()
    }

    /// Returns whether the prepared cycle still awaits its first actual user-prompt identity.
    #[must_use]
    pub const fn is_prepared(&self) -> bool {
        self.runtime_session_id.is_none()
    }
}

/// Repository-scoped hook configuration adapter.
#[derive(Debug, Clone)]
pub struct ProjectCodexHookManager {
    repository_root: PathBuf,
}

impl ProjectCodexHookManager {
    /// Creates an adapter for one already-canonical plain repository root.
    ///
    /// # Errors
    ///
    /// Returns an error when the selected root is unavailable, noncanonical, or unsafe.
    pub fn new(repository_root: impl AsRef<Path>) -> ProjectCodexHooksResult<Self> {
        let root = repository_root.as_ref();
        require_absolute_clean_path(root)?;
        require_plain_directory(root)?;
        if fs::canonicalize(root).map_err(unavailable)? != root {
            return Err(invalid("repository root must already be canonical"));
        }
        require_plain_directory(&root.join(".xavi"))?;
        Ok(Self { repository_root: root.to_path_buf() })
    }

    /// Freezes one exact setup candidate without filesystem mutation.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid installation identity, untrusted current installation, or
    /// unavailable source executable.
    pub fn setup_plan(
        &self,
        source_executable: &Path,
        installation_id: &str,
    ) -> ProjectCodexHooksResult<ProjectHookSetupPlan> {
        require_hex("installation_id", installation_id)?;
        let source = read_plain_file(source_executable, MAX_EXECUTABLE_BYTES)?;
        let source_hash = digest(&source);
        if let Some(candidate) = pending_gate_candidate(&self.repository_root, &source, installation_id)? {
            return Ok(Self::setup_plan_receipt(&candidate));
        }
        let candidate = if let Some(receipt) = load_receipt(&self.repository_root)? {
            let resume = self.require_setup_receipt(&receipt)?;
            let (original, codex_directory_created) =
                post_cleanup_base(&self.repository_root, &receipt)?;
            let candidate = plan_payload_activation(
                &self.repository_root,
                &receipt,
                installation_id,
                &source,
                &source_hash,
                original,
                codex_directory_created,
            )?;
            if resume {
                self.require_unfinished_candidate(&receipt, &candidate)?;
            }
            candidate
        } else {
            plan_current_installation(
                &self.repository_root,
                installation_id,
                &source,
                &source_hash,
            )?
        };
        Ok(Self::setup_plan_receipt(&candidate))
    }

    /// Installs or repeats one exact stable configuration.
    ///
    /// # Errors
    ///
    /// Returns an error for candidate drift, invalid explicit repair authority, or an unavailable
    /// filesystem.
    pub fn setup(
        &self,
        input: &ProjectHookSetupInput,
    ) -> ProjectCodexHooksResult<ProjectHookSetupReceipt> {
        let _mutation_lock = ProjectHookMutationLock::acquire(&self.repository_root)?;
        require_hex("installation_id", &input.installation_id)?;
        require_hex("candidate_sha256", &input.candidate_sha256)?;
        let source = read_plain_file(&input.source_executable, MAX_EXECUTABLE_BYTES)?;
        let source_hash = digest(&source);
        if gate_upgrade_pending(&self.repository_root)? {
            if input.legacy_repair_database_path.is_some() || input.legacy_repair_cycle_id.is_some() {
                return Err(context_mismatch("gate upgrade cannot introduce a cycle association"));
            }
            let receipt = resume_gate_upgrade(&self.repository_root, &source,
                &input.installation_id, &input.candidate_sha256)?;
            if receipt.format_version==crate::project_codex_hook_config::RECEIPT_VERSION {
                return Ok(self.setup_receipt(ProjectHookSetupDisposition::ConfigurationUpdated, &receipt));
            }
            // The original v1→v2 journal has completed with its frozen artifact.
            // Continue below with the already frozen current v3 setup candidate.
        }
        let legacy_repair = match (
            input.legacy_repair_database_path.as_deref(),
            input.legacy_repair_cycle_id.as_deref(),
        ) {
            (None, None) => None,
            (Some(database), Some(cycle_id)) => {
                if operational_exit::read(&self.repository_root, &input.installation_id, cycle_id)?.is_some() {
                    return Err(context_mismatch("legacy repair cannot rebind an operationally ended cycle"));
                }
                Some(self.validate_cycle(database, cycle_id, false)?)
            }
            _ => {
                return Err(invalid("legacy repair database and cycle must be supplied together"));
            }
        };
        let Some(mut receipt) = load_receipt(&self.repository_root)? else {
            let candidate = plan_current_installation(
                &self.repository_root,
                &input.installation_id,
                &source,
                &source_hash,
            )?;
            Self::require_candidate(&candidate, &input.candidate_sha256)?;
            let receipt = create_installation(
                &self.repository_root,
                &candidate,
                &source,
                legacy_repair.as_ref().map(ResolvedProjectHookContext::cycle_id),
            )?;
            install_saved(&self.repository_root, &receipt)?;
            return Ok(self.setup_receipt(ProjectHookSetupDisposition::Installed, &receipt));
        };
        let resume = self.require_setup_receipt(&receipt)?;
        let (original, codex_directory_created) =
            post_cleanup_base(&self.repository_root, &receipt)?;
        let candidate = plan_payload_activation(
            &self.repository_root,
            &receipt,
            &input.installation_id,
            &source,
            &source_hash,
            original,
            codex_directory_created,
        )?;
        Self::require_candidate(&candidate, &input.candidate_sha256)?;
        if resume {
            self.require_unfinished_candidate(&receipt, &candidate)?;
            if legacy_repair.is_some() {
                return Err(context_mismatch(
                    "resuming first setup cannot introduce a cycle association",
                ));
            }
            install_saved(&self.repository_root, &receipt)?;
            return Ok(self.setup_receipt(ProjectHookSetupDisposition::Installed, &receipt));
        }
        let payload_changed = receipt.executable_sha256 != source_hash;
        let reconfigure = receipt.disabled_by_codex_thread_sha256.is_some();
        let gate_upgrade = receipt.format_version < crate::project_codex_hook_config::RECEIPT_VERSION;
        if !reconfigure && !gate_upgrade && receipt.installed_hooks_sha256 != digest(&candidate.installed) {
            return Err(configuration_drift(
                "hook configuration update requires hook disable before setup",
            ));
        }
        let mut association_changed = false;
        if self.operational_exit_for_receipt(&receipt)?.is_some() || self.stopped_receipt(&receipt)? {
            if legacy_repair.is_some() {
                return Err(context_mismatch("operational exit cleanup cannot introduce a legacy cycle"));
            }
            // A payload update must not carry a crashed cleanup's old association into
            // a previous payload which does not understand the independent exit journal.
            receipt.active_cycle_id = None;
            receipt.pending_cycle_id = None;
            write_receipt(&self.repository_root, &receipt)?;
        }
        if let Some(context) = legacy_repair {
            if receipt.pending_cycle_id.is_some() {
                return Err(context_mismatch(
                    "legacy repair cannot replace a pending first-marker association",
                ));
            }
            match receipt.active_cycle_id.as_deref() {
                Some(active) if active != context.cycle_id() => {
                    return Err(context_mismatch(
                        "legacy repair cannot replace an existing cycle association",
                    ));
                }
                Some(_) => {}
                None => {
                    receipt.active_cycle_id = Some(context.cycle_id().to_owned());
                    association_changed = true;
                }
            }
        }
        if (payload_changed || reconfigure || gate_upgrade) && association_changed {
            return Err(context_mismatch(
                "payload update cannot change the stable lifecycle association",
            ));
        }
        let disposition = if reconfigure || gate_upgrade {
            receipt = activate_payload(&self.repository_root, &receipt, &candidate, &source)?;
            ProjectHookSetupDisposition::ConfigurationUpdated
        } else if payload_changed {
            receipt = activate_payload(&self.repository_root, &receipt, &candidate, &source)?;
            ProjectHookSetupDisposition::PayloadUpdated
        } else if association_changed {
            write_receipt(&self.repository_root, &receipt)?;
            ProjectHookSetupDisposition::AlreadyConfigured
        } else {
            ProjectHookSetupDisposition::AlreadyConfigured
        };
        Ok(self.setup_receipt(disposition, &receipt))
    }

    /// Prepares and rebinds one terminal successor under the installation mutation lock.
    ///
    /// # Errors
    ///
    /// Returns an error when installation trust drifts, the predecessor is not terminal, another
    /// successor is reserved, or successor preparation and validation fail.
    pub fn rebind_terminal_cycle<F, E>(
        &self,
        installation_id: &str,
        cycle_id: &str,
        prepare_cycle: F,
    ) -> ProjectCodexHooksResult<ProjectHookSetupReceipt>
    where
        F: FnOnce(&str) -> Result<PathBuf, E>,
        E: fmt::Display,
    {
        require_identifier("cycle_id", cycle_id)?;
        let _mutation_lock = ProjectHookMutationLock::acquire(&self.repository_root)?;
        let mut receipt = self.trusted_receipt(installation_id)?;
        self.require_no_user_stop_request(cycle_id)?;
        if self.operational_exit_for_receipt(&receipt)?.is_some()
            || self.read_operational_exit(installation_id, cycle_id)?.is_some()
        {
            return Err(context_mismatch("an operationally ended cycle cannot resume through terminal rebind"));
        }
        match Self::association(&receipt) {
            ProjectHookAssociation::Bound(active_cycle_id) if active_cycle_id == cycle_id => {
                self.validate_cycle(&self.database_path(cycle_id), cycle_id, true)?;
                return Ok(
                    self.setup_receipt(ProjectHookSetupDisposition::AlreadyConfigured, &receipt)
                );
            }
            ProjectHookAssociation::Bound(active_cycle_id) => {
                if !self.cycle_is_terminal(&active_cycle_id)? {
                    return Err(context_mismatch(
                        "owned hook installation cannot rebind from a nonterminal cycle",
                    ));
                }
                receipt.pending_cycle_id = Some(cycle_id.to_owned());
                write_receipt(&self.repository_root, &receipt)?;
            }
            ProjectHookAssociation::TerminalPending { active_cycle_id, pending_cycle_id } => {
                if pending_cycle_id != cycle_id {
                    return Err(context_mismatch(
                        "terminal successor reservation names another lifecycle identity",
                    ));
                }
                if !self.cycle_is_terminal(&active_cycle_id)? {
                    return Err(context_mismatch(
                        "terminal successor reservation no longer has a terminal predecessor",
                    ));
                }
            }
            ProjectHookAssociation::Unbound | ProjectHookAssociation::Pending(_) => {
                return Err(context_mismatch("terminal rebind requires one active terminal cycle"));
            }
        }
        let database_path = prepare_cycle(cycle_id).map_err(|error| {
            unavailable(format!("terminal successor preparation failed: {error}"))
        })?;
        let destination = self.validate_cycle(&database_path, cycle_id, false)?;
        if !destination.is_prepared() {
            return Err(context_mismatch("terminal rebind destination cycle must be prepared"));
        }
        receipt = self.require_unchanged_trusted_receipt(installation_id, &receipt)?;
        self.require_no_user_stop_request(cycle_id)?;
        receipt.active_cycle_id = Some(cycle_id.to_owned());
        receipt.pending_cycle_id = None;
        write_receipt(&self.repository_root, &receipt)?;
        Ok(self.setup_receipt(ProjectHookSetupDisposition::Rebound, &receipt))
    }

    /// Resolves installation trust and association without opening a cycle database.
    ///
    /// # Errors
    ///
    /// Returns an error when the installation identity, configuration, executable, or receipt is
    /// unavailable or no longer exact.
    pub fn resolve_installed_association(
        &self,
        installation_id: &str,
    ) -> ProjectCodexHooksResult<ProjectHookAssociation> {
        let receipt = self.trusted_receipt(installation_id)?;
        if self.operational_exit_for_receipt(&receipt)?.is_some() || self.stopped_receipt(&receipt)? {
            return Ok(ProjectHookAssociation::Unbound);
        }
        Ok(Self::association(&receipt))
    }

    /// Releases only the cycle association after its canonical terminal state is durable.
    ///
    /// The stable hook configuration, copied executable, installation identity, and their hashes
    /// remain unchanged. The caller must separately prove its provider Stop and Project History
    /// terminal binding before invoking this adapter boundary.
    ///
    /// # Errors
    /// Returns an error for installation drift, a pending successor, a different bound cycle, or a
    /// cycle that has not reached a canonical terminal state.
    pub fn release_terminal_cycle(
        &self,
        installation_id: &str,
        cycle_id: &str,
    ) -> ProjectCodexHooksResult<()> {
        require_identifier("cycle_id", cycle_id)?;
        let _mutation_lock = ProjectHookMutationLock::acquire(&self.repository_root)?;
        let mut receipt = self.trusted_receipt(installation_id)?;
        match Self::association(&receipt) {
            ProjectHookAssociation::Bound(active) if active == cycle_id => {
                if !self.cycle_is_terminal(cycle_id)? {
                    return Err(context_mismatch(
                        "hook association release requires a terminal canonical cycle",
                    ));
                }
            }
            ProjectHookAssociation::Unbound => {
                if !self.cycle_is_terminal(cycle_id)? {
                    return Err(context_mismatch(
                        "idempotent hook release requires the named terminal cycle",
                    ));
                }
                return Ok(());
            }
            ProjectHookAssociation::Bound(_) => {
                return Err(context_mismatch(
                    "hook association release selected a different active cycle",
                ));
            }
            ProjectHookAssociation::Pending(_) | ProjectHookAssociation::TerminalPending { .. } => {
                return Err(context_mismatch(
                    "hook association release cannot discard a pending cycle",
                ));
            }
        }
        let expected_installation = receipt.installation_id.clone();
        let expected_hooks = receipt.installed_hooks_sha256.clone();
        let expected_executable = receipt.executable_sha256.clone();
        let expected_gate_path = receipt.stable_gate_relative_path.clone();
        let expected_gate = receipt.stable_gate_sha256.clone();
        receipt.active_cycle_id = None;
        write_receipt(&self.repository_root, &receipt).map_err(|error| {
            association_release_unknown(format!(
                "hook association release write outcome is unknown: {error}"
            ))
        })?;
        let readback = self.trusted_receipt(installation_id).map_err(|error| {
            association_release_unknown(format!(
                "hook association release readback is unknown: {error}"
            ))
        })?;
        if Self::association(&readback) != ProjectHookAssociation::Unbound
            || readback.installation_id != expected_installation
            || readback.installed_hooks_sha256 != expected_hooks
            || readback.executable_sha256 != expected_executable
            || readback.stable_gate_relative_path != expected_gate_path
            || readback.stable_gate_sha256 != expected_gate
        {
            return Err(association_release_unknown(
                "hook association release exact readback differs",
            ));
        }
        Ok(())
    }

    /// Reserves, prepares, and binds the first exact marker under one mutation lock.
    ///
    /// # Errors
    ///
    /// Returns an error when installation trust drifts, another lifecycle identity is already
    /// reserved, or initial cycle preparation and validation fail.
    pub fn bind_initial_cycle<F, E>(
        &self,
        installation_id: &str,
        cycle_id: &str,
        prepare_cycle: F,
    ) -> ProjectCodexHooksResult<ProjectHookSetupReceipt>
    where
        F: FnOnce(&str) -> Result<PathBuf, E>,
        E: fmt::Display,
    {
        require_identifier("cycle_id", cycle_id)?;
        let _mutation_lock = ProjectHookMutationLock::acquire(&self.repository_root)?;
        let mut receipt = self.trusted_receipt(installation_id)?;
        self.require_no_user_stop_request(cycle_id)?;
        if self.operational_exit_for_receipt(&receipt)?.is_some()
            || self.read_operational_exit(installation_id, cycle_id)?.is_some()
        {
            return Err(context_mismatch("an operationally ended cycle cannot resume through first admission"));
        }
        match Self::association(&receipt) {
            ProjectHookAssociation::Unbound => {
                receipt.pending_cycle_id = Some(cycle_id.to_owned());
                write_receipt(&self.repository_root, &receipt)?;
            }
            ProjectHookAssociation::Pending(pending) if pending == cycle_id => {}
            ProjectHookAssociation::Bound(active) if active == cycle_id => {
                self.validate_cycle(&self.database_path(cycle_id), cycle_id, true)?;
                return Ok(
                    self.setup_receipt(ProjectHookSetupDisposition::AlreadyConfigured, &receipt)
                );
            }
            ProjectHookAssociation::Pending(_) | ProjectHookAssociation::Bound(_) => {
                return Err(context_mismatch(
                    "installed gate already names another lifecycle identity",
                ));
            }
            ProjectHookAssociation::TerminalPending { .. } => {
                return Err(context_mismatch("installed gate has one reserved terminal successor"));
            }
        }
        let database_path = prepare_cycle(cycle_id)
            .map_err(|error| unavailable(format!("first-marker preparation failed: {error}")))?;
        let destination = self.validate_cycle(&database_path, cycle_id, false)?;
        if !destination.is_prepared() {
            return Err(context_mismatch("first-marker destination cycle must be prepared"));
        }
        receipt = self.require_unchanged_trusted_receipt(installation_id, &receipt)?;
        self.require_no_user_stop_request(cycle_id)?;
        receipt.pending_cycle_id = None;
        receipt.active_cycle_id = Some(cycle_id.to_owned());
        write_receipt(&self.repository_root, &receipt)?;
        Ok(self.setup_receipt(ProjectHookSetupDisposition::AlreadyConfigured, &receipt))
    }

    /// Reads installation health without mutation.
    ///
    /// # Errors
    ///
    /// Returns an error when owned state is malformed or cannot be inspected.
    pub fn status(&self) -> ProjectCodexHooksResult<ProjectHookStatus> {
        self.require_finished_gate_upgrade()?;
        let Some(receipt) = load_receipt(&self.repository_root)? else {
            return Ok(ProjectHookStatus {
                state: ProjectHookState::Disabled,
                bound_cycle_state: None,
                installation_id: None,
                active_cycle_id: None,
                pending_cycle_id: None,
                installed_hooks_sha256: None,
                stable_gate_sha256: None,
                stable_gate_path: None,
                executable_sha256: None,
                operational_exit: None,
            });
        };
        let operational_exit = self.operational_exit_for_receipt(&receipt)?;
        let exited = operational_exit.is_some() || self.stopped_receipt(&receipt)?;
        let state = match configuration_relation(&self.repository_root, &receipt)? {
            ConfigurationRelation::Original => ProjectHookState::OriginalConfigurationWithReceipt,
            ConfigurationRelation::Drifted => ProjectHookState::ConfigurationDrifted,
            ConfigurationRelation::Installed => {
                match artifact_relation(&self.repository_root, &receipt)? {
                    ArtifactRelation::Missing => ProjectHookState::ExecutableMissing,
                    ArtifactRelation::Drifted => ProjectHookState::ExecutableDrifted,
                    ArtifactRelation::Exact => match receipt.active_cycle_id.as_deref().filter(|_| !exited) {
                        None => ProjectHookState::Configured,
                        Some(cycle_id)
                            if self
                                .validate_cycle(&self.database_path(cycle_id), cycle_id, true)
                                .is_ok() =>
                        {
                            ProjectHookState::Configured
                        }
                        Some(_) => ProjectHookState::ContextInvalid,
                    },
                }
            }
        };
        let bound_cycle_state = receipt
            .active_cycle_id
            .as_deref()
            .filter(|_| !exited)
            .and_then(|cycle_id| self.bound_cycle_state(cycle_id).ok());
        Ok(ProjectHookStatus {
            state,
            bound_cycle_state,
            installation_id: Some(receipt.installation_id),
            active_cycle_id: receipt.active_cycle_id.filter(|_| !exited),
            pending_cycle_id: receipt.pending_cycle_id.filter(|_| !exited),
            installed_hooks_sha256: Some(receipt.installed_hooks_sha256),
            stable_gate_sha256: receipt.stable_gate_sha256,
            stable_gate_path: receipt
                .stable_gate_relative_path
                .map(|path| self.repository_root.join(path)),
            executable_sha256: Some(receipt.executable_sha256),
            operational_exit,
        })
    }

    /// Locks hook mutation and proves that the configured installation has no cycle association.
    ///
    /// # Errors
    ///
    /// Returns an error when another hook mutation is in progress, installation trust is not
    /// exact, or an active or pending cycle is still associated with the stable gate.
    pub fn acquire_unbound_maintenance_guard(
        &self,
    ) -> ProjectCodexHooksResult<ProjectHookMaintenanceGuard> {
        let mutation_lock = ProjectHookMutationLock::acquire(&self.repository_root)?;
        let status = self.status()?;
        if status.state() != ProjectHookState::Configured {
            return Err(invalid_state(
                "repository maintenance requires one exact configured hook installation",
            ));
        }
        if status.active_cycle_id().is_some() || status.pending_cycle_id().is_some() {
            return Err(context_mismatch(
                "repository maintenance requires an unbound hook installation",
            ));
        }
        if status.operational_exit().is_some() {
            let mut receipt = self.trusted_receipt(status.installation_id().ok_or_else(|| invalid_state("missing installation"))?)?;
            if self.operational_exit_for_receipt(&receipt)?.is_none() {
                return Err(context_mismatch("operational exit changed during maintenance admission"));
            }
            receipt.active_cycle_id = None;
            receipt.pending_cycle_id = None;
            write_receipt(&self.repository_root, &receipt)?;
        }
        Ok(ProjectHookMaintenanceGuard { _mutation_lock: mutation_lock })
    }

    /// Restores original hook bytes while retaining rollback artifacts.
    ///
    /// # Errors
    ///
    /// Returns an error when configuration or owned artifacts have drifted.
    pub fn disable(
        &self,
        codex_thread_id: Option<&str>,
    ) -> ProjectCodexHooksResult<ProjectHookRestoreDisposition> {
        if let Some(codex_thread_id) = codex_thread_id {
            require_text("codex_thread_id", codex_thread_id)?;
        }
        let _mutation_lock = ProjectHookMutationLock::acquire(&self.repository_root)?;
        restore(&self.repository_root, false, codex_thread_id)
    }

    /// Restores original hook bytes and removes exact owned artifacts.
    ///
    /// # Errors
    ///
    /// Returns an error when exact restoration or owned cleanup cannot be proved.
    pub fn rollback(
        &self,
        codex_thread_id: Option<&str>,
    ) -> ProjectCodexHooksResult<ProjectHookRestoreDisposition> {
        if let Some(codex_thread_id) = codex_thread_id {
            require_text("codex_thread_id", codex_thread_id)?;
        }
        let _mutation_lock = ProjectHookMutationLock::acquire(&self.repository_root)?;
        restore(&self.repository_root, true, codex_thread_id)
    }

    /// Validates exact rollback eligibility without mutating hook configuration or artifacts.
    ///
    /// The later [`Self::rollback`] call repeats the same validation while holding the mutation
    /// lock so drift between this preflight and cleanup fails closed.
    ///
    /// # Errors
    ///
    /// Returns an error when fresh-session, configuration, or owned-artifact requirements fail.
    pub fn preflight_rollback(&self, codex_thread_id: Option<&str>) -> ProjectCodexHooksResult<()> {
        if let Some(codex_thread_id) = codex_thread_id {
            require_text("codex_thread_id", codex_thread_id)?;
        }
        preflight_rollback(&self.repository_root, codex_thread_id)
    }

    /// Reports whether one cached managed command belongs to an exactly disabled installation.
    ///
    /// # Errors
    ///
    /// Returns an error for installation identity, configuration, or artifact drift.
    pub fn cached_command_is_exactly_disabled(
        &self,
        installation_id: &str,
    ) -> ProjectCodexHooksResult<bool> {
        require_hex("installation_id", installation_id)?;
        let Some(receipt) = load_receipt(&self.repository_root)? else {
            return Ok(false);
        };
        if receipt.installation_id != installation_id {
            return Err(context_mismatch("hook installation identity differs"));
        }
        match configuration_relation(&self.repository_root, &receipt)? {
            ConfigurationRelation::Installed => return Ok(false),
            ConfigurationRelation::Drifted => {
                return Err(configuration_drift(
                    "hooks.json differs from installed and original bytes",
                ));
            }
            ConfigurationRelation::Original => {}
        }
        if receipt.disabled_by_codex_thread_sha256.is_none() {
            return Ok(false);
        }
        if artifact_relation(&self.repository_root, &receipt)? != ArtifactRelation::Exact {
            return Err(artifact_drift(
                "exact disabled hook executable is required for cached-command retirement",
            ));
        }
        Ok(true)
    }

    /// Verifies the old program path in a cached instruction for this installation.
    /// This identifies stale input only. The old program must never be executed.
    ///
    /// # Errors
    /// Returns an error if the current installation or retained bytes cannot be verified.
    pub fn matches_retained_payload(&self, candidate: &Path, active: &Path) -> ProjectCodexHooksResult<bool> {
        Ok(candidate != active
            && self.resolve_dispatch_target()?.executable_path() == active
            && crate::project_codex_hook_store::matches_versioned_payload(&self.repository_root, candidate)?)
    }

    /// Resolves the active payload selected by the immutable stable gate.
    ///
    /// This accepts both the installed configuration and its exact disabled form so a cached gate
    /// can still reach the payload's retirement no-op before explicit rollback removes all state.
    ///
    /// # Errors
    ///
    /// Returns an error when the receipt, hook configuration, stable gate, or active payload drifts.
    pub fn resolve_dispatch_target(&self) -> ProjectCodexHooksResult<ProjectHookDispatchTarget> {
        self.require_finished_gate_upgrade()?;
        let receipt = load_receipt(&self.repository_root)?
            .ok_or_else(|| invalid_state("project-local hook receipt is unavailable"))?;
        if receipt.stable_gate_relative_path.is_none() || receipt.stable_gate_sha256.is_none() {
            return Err(invalid_state(
                "installed hook receipt does not identify an immutable stable gate",
            ));
        }
        if configuration_relation(&self.repository_root, &receipt)?
            == ConfigurationRelation::Drifted
        {
            return Err(configuration_drift(
                "hooks.json differs from both installed and original bytes",
            ));
        }
        if artifact_relation(&self.repository_root, &receipt)? != ArtifactRelation::Exact {
            return Err(artifact_drift("stable hook gate or active payload differs"));
        }
        Ok(ProjectHookDispatchTarget {
            installation_id: receipt.installation_id,
            executable_path: self.repository_root.join(receipt.executable_relative_path),
            stable_gate_path: self.repository_root.join(receipt.stable_gate_relative_path
                .ok_or_else(|| invalid_state("installed hook receipt lacks a gate path"))?),
        })
    }

    /// Resolves the active durable context for one exact runtime session.
    ///
    /// A durably blocked cycle may also resolve for a later session so the project hook adapter can
    /// become a state-neutral no-op instead of trapping unrelated work behind stale session
    /// authority.
    ///
    /// # Errors
    ///
    /// Returns an error for installation, configuration, cycle, or session mismatch.
    pub fn resolve_active_context(
        &self,
        installation_id: &str,
        observed_runtime_session_id: &str,
    ) -> ProjectCodexHooksResult<ResolvedProjectHookContext> {
        require_text("observed_runtime_session_id", observed_runtime_session_id)?;
        let context = self.resolve_installed_context(installation_id)?;
        if let Some(runtime_session_id) = &context.runtime_session_id {
            if runtime_session_id != observed_runtime_session_id
                && !self.cycle_is_blocked(&context.cycle_id)?
            {
                return Err(context_mismatch(
                    "hook runtime session differs from durable authority",
                ));
            }
        }
        Ok(context)
    }

    /// Resolves the exact configured cycle without treating an unrelated runtime session as
    /// formal authority.
    ///
    /// Selective hook composition uses this read-only view before deciding whether an event
    /// belongs to a marked formal turn.
    ///
    /// # Errors
    ///
    /// Returns an error for installation, configuration, artifact, or cycle drift.
    pub fn resolve_installed_context(
        &self,
        installation_id: &str,
    ) -> ProjectCodexHooksResult<ResolvedProjectHookContext> {
        let receipt = self.trusted_receipt(installation_id)?;
        if self.operational_exit_for_receipt(&receipt)?.is_some() || self.stopped_receipt(&receipt)? {
            return Err(context_mismatch("cycle automatic execution ended after an Ody failure; original evidence is retained"));
        }
        let cycle_id = receipt
            .active_cycle_id
            .as_deref()
            .ok_or_else(|| context_mismatch("installed gate has no active cycle association"))?;
        let context = self.validate_cycle(&self.database_path(cycle_id), cycle_id, true)?;
        Ok(context)
    }

    /// Resolves the currently installed cycle without inspecting its health twice just to
    /// discover the installation ID. Uses the same trust contract as an explicit ID lookup.
    ///
    /// # Errors
    /// Returns an error for unavailable installation, configuration, artifact or cycle authority.
    pub fn resolve_current_installed_context(&self) -> ProjectCodexHooksResult<ResolvedProjectHookContext> {
        let receipt = load_receipt(&self.repository_root)?
            .ok_or_else(|| invalid_state("project-local hook receipt is unavailable"))?;
        self.require_installed_receipt(&receipt)?;
        if self.operational_exit_for_receipt(&receipt)?.is_some() || self.stopped_receipt(&receipt)? {
            return Err(context_mismatch("cycle automatic execution ended after an Ody failure; original evidence is retained"));
        }
        let cycle_id = receipt
            .active_cycle_id
            .as_deref()
            .ok_or_else(|| context_mismatch("installed gate has no active cycle association"))?;
        self.validate_cycle(&self.database_path(cycle_id), cycle_id, true)
    }

    fn trusted_receipt(
        &self,
        installation_id: &str,
    ) -> ProjectCodexHooksResult<InstallationReceipt> {
        require_hex("installation_id", installation_id)?;
        let receipt = load_receipt(&self.repository_root)?
            .ok_or_else(|| invalid_state("project-local hook receipt is unavailable"))?;
        if receipt.installation_id != installation_id {
            return Err(context_mismatch("hook installation identity differs"));
        }
        self.require_installed_receipt(&receipt)?;
        Ok(receipt)
    }

    fn require_installed_receipt(
        &self,
        receipt: &InstallationReceipt,
    ) -> ProjectCodexHooksResult<()> {
        self.require_finished_gate_upgrade()?;
        if configuration_relation(&self.repository_root, receipt)?
            != ConfigurationRelation::Installed
        {
            return Err(configuration_drift("exact installed hook configuration is required"));
        }
        if artifact_relation(&self.repository_root, receipt)? != ArtifactRelation::Exact {
            return Err(artifact_drift("exact installed executable is required"));
        }
        if receipt.disabled_by_codex_thread_sha256.is_some() {
            return Err(invalid_state("installed hook receipt is marked disabled"));
        }
        Ok(())
    }

    fn require_finished_gate_upgrade(&self) -> ProjectCodexHooksResult<()> {
        if gate_upgrade_pending(&self.repository_root)? {
            return Err(invalid_state("hook gate upgrade is incomplete; resume the same setup candidate"));
        }
        Ok(())
    }

    // Only setup may finish an unbound, exact persisted installation. Association admission
    // still requires Installed and cannot acquire authority from an unfinished receipt.
    fn require_setup_receipt(
        &self,
        receipt: &InstallationReceipt,
    ) -> ProjectCodexHooksResult<bool> {
        if configuration_relation(&self.repository_root, receipt)?
            == ConfigurationRelation::Original
        {
            if artifact_relation(&self.repository_root, receipt)? != ArtifactRelation::Exact {
                return Err(artifact_drift("exact saved hook executable is required"));
            }
            let resume = receipt.disabled_by_codex_thread_sha256.is_none();
            if resume && (receipt.active_cycle_id.is_some() || receipt.pending_cycle_id.is_some()) {
                return Err(context_mismatch(
                    "unfinished first setup must have no cycle association",
                ));
            }
            Ok(resume)
        } else {
            self.require_installed_receipt(receipt)?;
            Ok(false)
        }
    }

    fn require_unfinished_candidate(
        &self,
        receipt: &InstallationReceipt,
        candidate: &InstallationCandidate,
    ) -> ProjectCodexHooksResult<()> {
        if candidate.executable_sha256 != receipt.executable_sha256
            || digest(&candidate.installed) != receipt.installed_hooks_sha256
            || hook_snapshot(&self.repository_root)? != candidate.original
        {
            return Err(configuration_drift(
                "unfinished setup requires the same executable, saved configuration, and original hooks",
            ));
        }
        Ok(())
    }

    fn require_unchanged_trusted_receipt(
        &self,
        installation_id: &str,
        expected: &InstallationReceipt,
    ) -> ProjectCodexHooksResult<InstallationReceipt> {
        let actual = self.trusted_receipt(installation_id)?;
        if &actual != expected {
            return Err(context_mismatch(
                "hook installation trust changed during cycle preparation",
            ));
        }
        Ok(actual)
    }

    fn require_candidate(
        candidate: &InstallationCandidate,
        expected_sha256: &str,
    ) -> ProjectCodexHooksResult<()> {
        if candidate.candidate_sha256 != expected_sha256 {
            return Err(configuration_drift("setup candidate differs from the frozen setup-plan"));
        }
        Ok(())
    }

    fn association(receipt: &InstallationReceipt) -> ProjectHookAssociation {
        match (&receipt.active_cycle_id, &receipt.pending_cycle_id) {
            (Some(cycle_id), None) => ProjectHookAssociation::Bound(cycle_id.clone()),
            (None, Some(cycle_id)) => ProjectHookAssociation::Pending(cycle_id.clone()),
            (None, None) => ProjectHookAssociation::Unbound,
            (Some(active_cycle_id), Some(pending_cycle_id)) => {
                ProjectHookAssociation::TerminalPending {
                    active_cycle_id: active_cycle_id.clone(),
                    pending_cycle_id: pending_cycle_id.clone(),
                }
            }
        }
    }

    fn setup_plan_receipt(candidate: &InstallationCandidate) -> ProjectHookSetupPlan {
        ProjectHookSetupPlan {
            installation_id: candidate.installation_id.clone(),
            candidate_sha256: candidate.candidate_sha256.clone(),
            original_hooks_sha256: candidate.original.digest(),
            installed_hooks_sha256: digest(&candidate.installed),
            stable_gate_sha256: candidate.stable_gate_sha256.clone(),
            executable_sha256: candidate.executable_sha256.clone(),
        }
    }

    fn setup_receipt(
        &self,
        disposition: ProjectHookSetupDisposition,
        receipt: &InstallationReceipt,
    ) -> ProjectHookSetupReceipt {
        ProjectHookSetupReceipt {
            disposition,
            installation_id: receipt.installation_id.clone(),
            active_cycle_id: receipt.active_cycle_id.clone(),
            installed_hooks_sha256: receipt.installed_hooks_sha256.clone(),
            executable_sha256: receipt.executable_sha256.clone(),
            executable_path: self.repository_root.join(&receipt.executable_relative_path),
            stable_gate_sha256: receipt.stable_gate_sha256.clone(),
            stable_gate_path: receipt
                .stable_gate_relative_path
                .as_ref()
                .map(|path| self.repository_root.join(path)),
        }
    }

    fn cycle_is_terminal(&self, cycle_id: &str) -> ProjectCodexHooksResult<bool> {
        require_identifier("cycle_id", cycle_id)?;
        let database = self.database_path(cycle_id);
        require_plain_regular_file(&database)?;
        CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory
                .open_read_only(&database)
                .map_err(|error| unavailable(error.to_string()))?,
        )
        .replay_cycle(cycle_id)
        .map(ody_domain::canonical_cycle::CycleState::is_terminal)
        .map_err(|error| unavailable(error.to_string()))
    }

    fn bound_cycle_state(
        &self,
        cycle_id: &str,
    ) -> ProjectCodexHooksResult<ProjectHookBoundCycleState> {
        require_identifier("cycle_id", cycle_id)?;
        let database = self.database_path(cycle_id);
        require_plain_regular_file(&database)?;
        let snapshot = CanonicalEvidenceStoreFactory
            .load_snapshot(database, cycle_id)
            .map_err(|error| unavailable(error.to_string()))?;
        if snapshot.records().is_empty() {
            return Ok(ProjectHookBoundCycleState::Prepared);
        }
        Ok(if snapshot.state().is_terminal() {
            ProjectHookBoundCycleState::Terminal
        } else {
            ProjectHookBoundCycleState::Nonterminal
        })
    }

    fn cycle_is_blocked(&self, cycle_id: &str) -> ProjectCodexHooksResult<bool> {
        require_identifier("cycle_id", cycle_id)?;
        CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory
                .open_read_only(self.database_path(cycle_id))
                .map_err(|error| unavailable(error.to_string()))?,
        )
        .replay_cycle(cycle_id)
        .map(|state| matches!(state.view(), CycleStateView::Blocked(_)))
        .map_err(|error| unavailable(error.to_string()))
    }

    fn validate_cycle(
        &self,
        database_path: &Path,
        cycle_id: &str,
        allow_terminal: bool,
    ) -> ProjectCodexHooksResult<ResolvedProjectHookContext> {
        require_identifier("cycle_id", cycle_id)?;
        let expected = self.database_path(cycle_id);
        require_plain_regular_file(&expected)?;
        let supplied = fs::canonicalize(database_path).map_err(unavailable)?;
        let expected = fs::canonicalize(expected).map_err(unavailable)?;
        if supplied != expected || !expected.starts_with(&self.repository_root) {
            return Err(context_mismatch(
                "canonical database differs from selected repository and cycle",
            ));
        }
        let snapshot = CanonicalEvidenceStoreFactory
            .load_snapshot(&expected, cycle_id)
            .map_err(|error| unavailable(error.to_string()))?;
        if snapshot.records().is_empty() {
            return Ok(ResolvedProjectHookContext {
                repository_root: self.repository_root.clone(),
                project_root: None,
                database_path: expected,
                cycle_id: cycle_id.to_owned(),
                root_logical_agent_id: PREPARED_ROOT_LOGICAL_AGENT_ID.to_owned(),
                runtime_session_id: None,
                snapshot: Arc::new(snapshot),
            });
        }
        if !allow_terminal && snapshot.state().is_terminal() {
            return Err(context_mismatch("cannot set up hooks for a terminal cycle"));
        }
        let authority =
            ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())
                .map_err(|error| unavailable(error.to_string()))?;
        Ok(ResolvedProjectHookContext {
            repository_root: self.repository_root.clone(),
            project_root: Some(authority.repository_root().to_owned()),
            database_path: expected,
            cycle_id: cycle_id.to_owned(),
            root_logical_agent_id: authority.root_logical_agent_id().to_owned(),
            runtime_session_id: Some(authority.runtime_session_id().to_owned()),
            snapshot: Arc::new(snapshot),
        })
    }

    fn database_path(&self, cycle_id: &str) -> PathBuf {
        self.repository_root.join(".xavi/cycles").join(cycle_id).join("canonical.sqlite3")
    }
}

pub(crate) fn require_identifier(field: &'static str, value: &str) -> ProjectCodexHooksResult<()> {
    require_text(field, value)?;
    if !value.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(invalid(format!("{field} contains unsupported characters")));
    }
    Ok(())
}

pub(crate) fn require_hex(field: &'static str, value: &str) -> ProjectCodexHooksResult<()> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid_state(format!("{field} must be one SHA-256 hex value")));
    }
    Ok(())
}

fn require_text(field: &'static str, value: &str) -> ProjectCodexHooksResult<()> {
    if value.trim().is_empty() || value.contains('\0') {
        return Err(invalid(format!("{field} must be nonblank text")));
    }
    Ok(())
}

fn require_absolute_clean_path(path: &Path) -> ProjectCodexHooksResult<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(invalid("path must be absolute and lexically clean"));
    }
    Ok(())
}

fn require_plain_directory(path: &Path) -> ProjectCodexHooksResult<()> {
    let metadata = fs::symlink_metadata(path).map_err(unavailable)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(invalid(format!("path must be one plain directory: {}", path.display())));
    }
    Ok(())
}

fn require_plain_regular_file(path: &Path) -> ProjectCodexHooksResult<()> {
    let metadata = fs::symlink_metadata(path).map_err(unavailable)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(invalid(format!("path must be one plain file: {}", path.display())));
    }
    Ok(())
}

pub(crate) fn path_text<'a>(
    path: &'a Path,
    field: &'static str,
) -> ProjectCodexHooksResult<&'a str> {
    path.to_str().ok_or_else(|| invalid(format!("{field} path is not UTF-8")))
}

#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn permission_mode(metadata: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::MetadataExt as _;
    Some(metadata.mode() & 0o777)
}

#[cfg(not(unix))]
pub(crate) fn permission_mode(_metadata: &fs::Metadata) -> Option<u32> {
    None
}

#[cfg(unix)]
pub(crate) fn is_private_executable(metadata: &fs::Metadata) -> bool {
    permission_mode(metadata) == Some(0o700)
}

#[cfg(not(unix))]
pub(crate) fn is_private_executable(_metadata: &fs::Metadata) -> bool {
    true
}

#[cfg(unix)]
pub(crate) fn set_mode(path: &Path, mode: u32) -> ProjectCodexHooksResult<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(unavailable)
}

#[cfg(not(unix))]
pub(crate) fn set_mode(_path: &Path, _mode: u32) -> ProjectCodexHooksResult<()> {
    Ok(())
}

#[cfg(unix)]
pub(crate) fn set_file_mode(file: &File, mode: u32) -> ProjectCodexHooksResult<()> {
    use std::os::unix::fs::PermissionsExt as _;
    file.set_permissions(fs::Permissions::from_mode(mode)).map_err(unavailable)
}

#[cfg(not(unix))]
pub(crate) fn set_file_mode(_file: &File, _mode: u32) -> ProjectCodexHooksResult<()> {
    Ok(())
}

pub(crate) fn invalid(detail: impl Into<String>) -> ProjectCodexHooksError {
    ProjectCodexHooksError { kind: ProjectCodexHooksErrorKind::InvalidInput, detail: detail.into() }
}

pub(crate) fn invalid_state(detail: impl Into<String>) -> ProjectCodexHooksError {
    ProjectCodexHooksError { kind: ProjectCodexHooksErrorKind::InvalidState, detail: detail.into() }
}

pub(crate) fn configuration_drift(detail: impl Into<String>) -> ProjectCodexHooksError {
    ProjectCodexHooksError {
        kind: ProjectCodexHooksErrorKind::ConfigurationDrift,
        detail: detail.into(),
    }
}

pub(crate) fn artifact_drift(detail: impl Into<String>) -> ProjectCodexHooksError {
    ProjectCodexHooksError {
        kind: ProjectCodexHooksErrorKind::ArtifactDrift,
        detail: detail.into(),
    }
}

fn context_mismatch(detail: impl Into<String>) -> ProjectCodexHooksError {
    ProjectCodexHooksError {
        kind: ProjectCodexHooksErrorKind::ContextMismatch,
        detail: detail.into(),
    }
}

fn association_release_unknown(detail: impl Into<String>) -> ProjectCodexHooksError {
    ProjectCodexHooksError {
        kind: ProjectCodexHooksErrorKind::AssociationReleaseUnknown,
        detail: detail.into(),
    }
}

pub(crate) fn unavailable(detail: impl fmt::Display) -> ProjectCodexHooksError {
    ProjectCodexHooksError {
        kind: ProjectCodexHooksErrorKind::Unavailable,
        detail: detail.to_string(),
    }
}
