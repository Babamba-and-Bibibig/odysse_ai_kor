//! Provider-neutral ingress, recovery, permission, compact, and Stop use cases.

mod user_continuation;
pub mod root_turn_recovery;

pub(crate) use user_continuation::{
    record_matches_authority as continuation_record_matches_authority,
    user_continuation_record_is_exact, validate_user_continuation_source, current_user_continuation_source,
};

use std::collections::BTreeSet;
use std::fmt;

use ody_domain::canonical_close::UserTerminationEvidenceV1;
use ody_domain::canonical_control::{
    CompactCheckpoint, CompactContinuity, ControlValidationError, PendingPermission,
    PermissionBoundary, PermissionDecision, PlanAuthorityLink, RecoveryAuthority,
    RecoveryIntegrity, ScopeImpact, StopDecision, StopDenied, UserIngressKind,
    validate_user_ingress,
};
use ody_domain::canonical_cycle::{
    CanonicalStage, CycleState, CycleStateView, JudgmentKind, NextDecision, WaitReason,
};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjection, DelegatedApprovalAuthority, DelegatedDispatchPhase,
    DelegatedPlanAuthority, DelegationError,
};
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceKind, CycleStateFingerprint,
    PersistedControlKind, PersistedCycleAction, ProvenanceRef, RuntimeProvenance, Sha256Digest,
};
use ody_domain::canonical_interruption::InterruptedHandoffEvidence;

use crate::ports::canonical_evidence_store::{CanonicalCommitReceipt, StoredCanonicalSource};
use crate::services::canonical_evidence_service::{
    CanonicalCycleSnapshot, CanonicalEvidenceService, CanonicalEvidenceServiceError,
    JudgmentAppend, WaitResumeAppend, replay_ordered_records,
};
use crate::services::close_stream_validation::{
    CloseStreamProofs, SettledControlStreamProof, exact_final_close, exact_non_success_final_close,
    exact_user_termination_final_close, inspect_report_close, validate_user_termination_source,
};
use crate::services::delegated_lifecycle_service::{
    DelegatedLifecycleService, DurableDelegatedLifecycleView, delegated_recovery_status,
    has_exact_unjudged_return, stage4_timeout_correction_handoff_is_eligible,
    validate_accepted_stage9_reporter,
};
use crate::services::next_operation_service::{
    NextOperationContract, NextOperationService, NextOperationServiceError,
};

const MAX_STOP_DIAGNOSTIC_BYTES: usize = 512;

/// A product effect that the provider adapter identified from one actual tool request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProductEffect {
    /// Compiles or runs the project.
    BuildOrRun,
    /// Executes an explicit project verification command.
    Verification,
    /// Writes project source or other non-document material directly.
    DirectWrite,
}

/// The actor proven from the current canonical assignment, independent of tool text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProductEffectActor {
    /// The durable current formal root.
    CurrentRoot,
    /// The actual current delegated runtime identity for this attempt.
    CurrentDelegate,
    /// An old, absent, or unproven actor.
    NonCurrent,
}

/// Reads the root's optional, exact new-evidence file declarations from a stored work input.
/// Declared names are relative to this attempt; returned paths are bootstrap-relative.
/// This declaration alone grants no actor permission and never authorizes overwriting evidence.
///
/// # Errors
/// Returns an error for a malformed declaration or a path outside the current evidence directory.
pub fn verification_evidence_files(
    work_input: &str,
    cycle_id: &str,
    attempt_sequence: u64,
) -> Result<Vec<String>, &'static str> {
    let Ok(input) = serde_json::from_str::<serde_json::Value>(work_input) else {
        return Ok(Vec::new());
    };
    evidence_from_input(&input, cycle_id, attempt_sequence)
}

fn evidence_from_input(
    input: &serde_json::Value, cycle_id: &str, attempt_sequence: u64,
) -> Result<Vec<String>, &'static str> {
    let Some(declared) = input.get("verification_evidence_files") else {
        return Ok(Vec::new());
    };
    let files = declared.as_array().ok_or("verification_evidence_files must be an array")?;
    let prefix = format!(".xavi/validation/{cycle_id}/stage8-attempt{attempt_sequence}/");
    files
        .iter()
        .map(|value| {
            let path = value.as_str().ok_or("verification evidence file must be a string")?;
            if path.trim() != path
                || path.chars().any(char::is_control)
                || path.contains('\\')
                || path.split('/').any(|part| matches!(part, "" | "." | ".."))
            {
                return Err("verification evidence file is outside the exact current attempt");
            }
            Ok(format!("{prefix}{path}"))
        })
        .collect()
}

/// Existing evidence authority, shared by root input guidance and worker instructions.
pub const VERIFICATION_EVIDENCE_PATH_CONTRACT: &str =
    "When verification needs Ody evidence files, declare verification_evidence_files as a top-level \
     work-input JSON array of names relative to the current evidence directory before dispatch. \
     Include the required preparation, raw outputs and final evidence records, not just test logs. \
     Prose paths and verification_evidence_directory alone grant no file access. Read existing \
     declared files with cat, wc or shasum; pipe their bytes to stdin processing when needed. \
     Evidence directories and Python file arguments are not read-only declarations. Only the \
     current Test delegate may add declared new files; existing evidence stays immutable. \
     Free-form input remains valid and grants no undeclared evidence writes.";

/// Shared input guidance for producers and consumers of verification runtime paths.
pub const VERIFICATION_RUNTIME_PATH_CONTRACT: &str =
    "Optional runtime_paths uses string TMPDIR and runtime_root, and string arrays input_roots/output_roots. \
     Only paths under .xavi/validation/<cycle-id>/stage8-attempt<sequence>/tmp or runtime \
     grant current-attempt Ody runtime access; runtime is not a supported key. Other environment \
     values and product output paths retain their existing checks. Legacy/free-form work input remains valid \
     only before the cycle selects managed verification.";

/// Ody-owned runtime directories of this exact verification attempt. Other supplied
/// environment values retain their existing project/host checks and grant no Ody access.
#[must_use]
pub fn verification_runtime_directories(
    work_input: &str,
    bootstrap_root: &str,
    cycle_id: &str,
    attempt_sequence: u64,
) -> Vec<String> {
    let input = serde_json::from_str::<serde_json::Value>(work_input).ok();
    runtime_from_input(input.as_ref(), bootstrap_root, cycle_id, attempt_sequence)
}

/// Prepare and run use the same path declarations from one decode of the managed work.
pub fn verification_command_paths(
    work_input: &str, bootstrap_root: &str, cycle_id: &str, attempt_sequence: u64,
) -> Result<(Vec<String>, Vec<String>), &'static str> {
    let input: serde_json::Value = serde_json::from_str(work_input)
        .map_err(|_| "managed verification input is invalid")?;
    Ok((
        evidence_from_input(&input, cycle_id, attempt_sequence)?,
        runtime_from_input(Some(&input), bootstrap_root, cycle_id, attempt_sequence),
    ))
}

fn runtime_from_input(
    input: Option<&serde_json::Value>, bootstrap_root: &str, cycle_id: &str, attempt_sequence: u64,
) -> Vec<String> {
    use super::selective_verification::managed;
    let prefix = format!(".xavi/validation/{cycle_id}/stage8-attempt{attempt_sequence}/");
    let runtime = input.and_then(|input| input.get("runtime_paths"));
    let temporary = runtime.and_then(|paths| paths.get("TMPDIR")).and_then(serde_json::Value::as_str);
    let mut directories = temporary.map_or_else(|| vec![format!("{prefix}tmp")], |path| vec![path.to_owned()]);
    if let Some(runtime) = runtime {
        if let Some(path) = runtime.get("runtime_root").and_then(serde_json::Value::as_str) {
            directories.push(path.to_owned());
        }
        for key in ["input_roots", "output_roots"] {
            directories.extend(runtime.get(key).and_then(serde_json::Value::as_array).into_iter().flatten()
                .filter_map(serde_json::Value::as_str).map(str::to_owned));
        }
    }
    if let Some(input) = input.filter(|input| matches!(input.get("schema").and_then(serde_json::Value::as_str),
        Some(managed::PLAN_SCHEMA | managed::REQUEST_SCHEMA | managed::REVISION_PLAN_SCHEMA | managed::REVISION_REQUEST_SCHEMA)))
        && let Some(definition) = input.get("managed").and_then(|m| m.get("definition"))
        && let Ok(definition) = <managed::Definition as serde::Deserialize>::deserialize(definition)
        && managed::validate_definition(&definition).is_ok() {
        directories.extend(managed::bound_runtime_directories(
            &definition, cycle_id, attempt_sequence));
    }
    let root_prefix = format!("{bootstrap_root}/");
    directories.into_iter().filter_map(|path| {
        let relative = path.strip_prefix(&root_prefix).unwrap_or(&path);
        let suffix = relative.strip_prefix(&prefix)?;
        // Runtime and temporary data cannot authorize the attempt's immutable execution records.
        let runtime_root = matches!(suffix.split('/').next(), Some("tmp" | "runtime"));
        (runtime_root && relative.split('/').all(|part| !matches!(part, "" | "." | ".."))
            && !relative.contains('\\') && !relative.chars().any(char::is_control))
            .then(|| relative.to_owned())
    }).collect()
}


/// Pure stage and actor decision for an already identified set of effects.
#[must_use]
pub fn product_effect_gate(
    state: CycleState,
    actor: ProductEffectActor,
    effects: &BTreeSet<ProductEffect>,
) -> Result<(), &'static str> {
    if effects.is_empty() { return Ok(()); }
    if actor == ProductEffectActor::NonCurrent { return Err("WrongActor"); }
    let CycleStateView::Active(attempt) = state.view() else { return Err("NoCurrentExecutionAuthority"); };
    // Stage 3 is the existing approval boundary. Exact instruction, workspace,
    // declared output paths and duplicate execution are checked by the caller.
    // A role name alone neither grants nor revokes those approved effects.
    if attempt.stage().number() < 4 { return Err("UserApprovalRequired"); }
    Ok(())
}

/// Read-only control state produced only by durable recovery in this application service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredControlSnapshot {
    state: CycleState,
    integrity: RecoveryIntegrity,
    pending_permission: Option<PendingPermission>,
    pending_interruption: bool,
    unjudged_return: bool,
    compact: CompactContinuity,
    interrupted_handoff: InterruptedHandoffIntegrity,
    final_close: FinalCloseIntegrity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InterruptedHandoffIntegrity {
    NotComplete,
    Exact,
    Incomplete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FinalCloseIntegrity {
    NotFinal,
    Exact,
    Incomplete,
}

/// Bounded provider-neutral reason that one already-read snapshot could not be projected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopDiagnostic {
    unavailable_reason: String,
}

impl StopDiagnostic {
    fn from_projection_error(error: &NextOperationServiceError) -> Self {
        Self { unavailable_reason: bounded_stop_diagnostic(error.detail()) }
    }

    /// Returns the bounded projection failure detail.
    #[must_use]
    pub fn unavailable_reason(&self) -> &str {
        &self.unavailable_reason
    }
}

/// One Stop classification projected from exactly one canonical snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopInspection {
    snapshot_head_order: u64,
    snapshot_head_hash: Sha256Digest,
    recovered: RecoveredControlSnapshot,
    next_operation: Result<NextOperationContract, StopDiagnostic>,
}

/// One read-only split between the current physical append head and its semantic subject.
///
/// Only exact completed compact pairs and exact recovery handoffs may appear between these two
/// records. Callers still validate that `semantic_subject` has the source/action kind required by
/// their specific Stage 1-3 operation.
#[derive(Debug, Clone, Copy)]
pub struct SettledControlSuffix<'a> {
    physical_head: &'a StoredCanonicalSource,
    semantic_subject: &'a StoredCanonicalSource,
    semantic_position: usize,
}

impl<'a> SettledControlSuffix<'a> {
    /// Returns the actual append/CAS head without changing its physical ordering meaning.
    #[must_use]
    pub const fn physical_head(&self) -> &'a StoredCanonicalSource {
        self.physical_head
    }

    /// Returns the source-kind semantic dependency before the settled control suffix.
    #[must_use]
    pub const fn semantic_subject(&self) -> &'a StoredCanonicalSource {
        self.semantic_subject
    }

    /// Returns the zero-based position of the semantic dependency in this snapshot.
    #[must_use]
    pub const fn semantic_position(&self) -> usize {
        self.semantic_position
    }
}

/// Resolves one exact Stage 1-3 semantic subject without changing physical append ordering.
///
/// The suffix may contain any repeated/mixed sequence of completed `PreCompact`/`PostCompact`
/// pairs and exact recovery handoffs. A lone/mismatched compact row, an arbitrary runtime
/// boundary, or any other unrecognized control row fails closed.
///
/// # Errors
/// Returns [`ControlBoundaryError::InvalidControlSource`] for an empty or unsettled suffix.
pub fn resolve_settled_control_suffix(
    records: &[StoredCanonicalSource],
) -> ControlBoundaryResult<SettledControlSuffix<'_>> {
    resolve_control_suffix(records, false)
}

/// Resolves transparent control heads around a delegated-stage semantic record.
/// The canonical store has already validated the semantic record's own lineage.
///
/// # Errors
/// Rejects an unsettled or malformed control suffix.
pub fn resolve_delegated_control_suffix(
    records: &[StoredCanonicalSource],
) -> ControlBoundaryResult<SettledControlSuffix<'_>> {
    resolve_control_suffix(records, true)
}

fn resolve_control_suffix(
    records: &[StoredCanonicalSource],
    allow_runtime_subject: bool,
) -> ControlBoundaryResult<SettledControlSuffix<'_>> {
    let physical_head = records.last().ok_or(ControlBoundaryError::InvalidControlSource)?;
    let mut semantic_end = records.len();
    let mut continuation_authority = None;
    loop {
        let position =
            semantic_end.checked_sub(1).ok_or(ControlBoundaryError::InvalidControlSource)?;
        let prefix = &records[..semantic_end];
        if recovery_handoff_record_is_exact(prefix, position) {
            semantic_end = position;
            continuation_authority = None;
            continue;
        }
        match prefix[position].action() {
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::OperationalFailureReview =>
            {
                super::operational_failure_service::validate_record(
                    &prefix[position], &prefix[..position],
                ).map_err(|_| ControlBoundaryError::InvalidControlSource)?;
                semantic_end = position;
            }
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::RootTurnRecovery =>
            {
                if !root_turn_recovery::record_is_exact(&prefix[position], &prefix[..position]) {
                    return Err(ControlBoundaryError::InvalidControlSource);
                }
                semantic_end = position;
            }
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::UserContinuation =>
            {
                if continuation_authority.is_none() {
                    continuation_authority = Some(exact_recovery_authority(&prefix[..position])?);
                }
                if !continuation_record_matches_authority(
                    &prefix[position],
                    &prefix[..position],
                    continuation_authority.as_ref().expect("authority was set above"),
                ) {
                    return Err(ControlBoundaryError::InvalidControlSource);
                }
                semantic_end = position;
            }
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::RuntimeRecovery =>
            {
                super::runtime_recovery_service::validate_record(
                    &prefix[position],
                    &prefix[..position],
                )
                .map_err(|_| ControlBoundaryError::InvalidControlSource)?;
                semantic_end = position;
            }
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::DelegationRecovery =>
            {
                super::delegation_recovery_service::validate_recovery_record(
                    &prefix[position],
                    &prefix[..position],
                )
                .map_err(|_| ControlBoundaryError::InvalidControlSource)?;
                semantic_end = position;
            }
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::PostCompact =>
            {
                let pre_position =
                    position.checked_sub(1).ok_or(ControlBoundaryError::InvalidControlSource)?;
                if !exact_compact_pair(prefix, pre_position, position)? {
                    return Err(ControlBoundaryError::InvalidControlSource);
                }
                semantic_end = pre_position;
            }
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::PreCompact =>
            {
                return Err(ControlBoundaryError::InvalidControlSource);
            }
            Some(PersistedCycleAction::Control(action))
                if action.kind() != PersistedControlKind::CycleAuthority =>
            {
                if allow_runtime_subject {
                    break;
                }
                return Err(ControlBoundaryError::InvalidControlSource);
            }
            _ if !allow_runtime_subject
                && prefix[position].source().kind() == CanonicalSourceKind::RuntimeBoundary =>
            {
                return Err(ControlBoundaryError::InvalidControlSource);
            }
            _ => break,
        }
    }
    let semantic_position =
        semantic_end.checked_sub(1).ok_or(ControlBoundaryError::InvalidControlSource)?;
    Ok(SettledControlSuffix {
        physical_head,
        semantic_subject: &records[semantic_position],
        semantic_position,
    })
}

impl RecoveredControlSnapshot {
    /// Returns whether the observed recovery authority matched the durable stream exactly.
    #[must_use]
    pub const fn recovery_integrity(&self) -> RecoveryIntegrity {
        self.integrity
    }

    /// Returns the replayed sealed cycle state.
    #[must_use]
    pub const fn state(&self) -> CycleState {
        self.state
    }

    /// Returns the unresolved expansion request, when present.
    #[must_use]
    pub const fn pending_permission(&self) -> Option<&PendingPermission> {
        self.pending_permission.as_ref()
    }

    /// Returns whether a delegated raw return still lacks its exact judgment.
    #[must_use]
    pub const fn has_unjudged_return(&self) -> bool {
        self.unjudged_return
    }

    /// Returns the reconstructed compact-continuity status.
    #[must_use]
    pub const fn compact_continuity(&self) -> CompactContinuity {
        self.compact
    }

    /// Applies structural Stop policy to this durable recovery result.
    ///
    /// # Errors
    /// Returns the first structural integrity failure that prevents classification.
    pub fn decide_stop(&self) -> Result<StopDecision, StopDenied> {
        self.validate_stop_integrity()?;
        match self.state.view() {
            CycleStateView::Waiting { .. } => Ok(StopDecision::WaitingForUser),
            CycleStateView::Active(_)
            | CycleStateView::ReportCloseOperations(_)
            | CycleStateView::Blocked(_)
            | CycleStateView::InterruptHandoffPending(_) => {
                let attempt = self.state.attempt().ok_or(StopDenied::NoAdmittedStopState)?;
                Ok(StopDecision::work_remaining(attempt.stage()))
            }
            CycleStateView::InterruptedHandoffComplete | CycleStateView::FinalClose | CycleStateView::EarlyTerminated(_) => {
                self.terminal_decision()
            }
            _ => Err(StopDenied::NoAdmittedStopState),
        }
    }

    fn validate_stop_integrity(&self) -> Result<(), StopDenied> {
        match self.integrity {
            RecoveryIntegrity::Exact => {}
            RecoveryIntegrity::MissingEvidence => return Err(StopDenied::MissingEvidence),
            RecoveryIntegrity::Ambiguous => return Err(StopDenied::AmbiguousRecovery),
        }
        match self.compact {
            CompactContinuity::NotRequired | CompactContinuity::Matched => {}
            CompactContinuity::Pending | CompactContinuity::Mismatch => {
                return Err(StopDenied::CompactMismatch);
            }
        }
        Ok(())
    }

    fn terminal_decision(&self) -> Result<StopDecision, StopDenied> {
        match self.state.view() {
            CycleStateView::EarlyTerminated(_) => Ok(StopDecision::EarlyTerminated),
            CycleStateView::InterruptedHandoffComplete => {
                if self.interrupted_handoff == InterruptedHandoffIntegrity::Exact {
                    Ok(StopDecision::InterruptedHandoffComplete)
                } else {
                    Err(StopDenied::IncompleteHandoff)
                }
            }
            CycleStateView::FinalClose => match self.final_close {
                FinalCloseIntegrity::Exact => Ok(StopDecision::FinalClose),
                FinalCloseIntegrity::NotFinal | FinalCloseIntegrity::Incomplete => {
                    Err(StopDenied::IncompleteFinalClose)
                }
            },
            _ => Err(StopDenied::NoAdmittedStopState),
        }
    }
}

impl StopInspection {
    /// Returns the order of the head in the exact inspected snapshot.
    #[must_use]
    pub const fn snapshot_head_order(&self) -> u64 {
        self.snapshot_head_order
    }

    /// Returns the envelope hash of the head in the exact inspected snapshot.
    #[must_use]
    pub const fn snapshot_head_hash(&self) -> Sha256Digest {
        self.snapshot_head_hash
    }

    /// Returns whether the observed recovery authority matched the inspected snapshot.
    #[must_use]
    pub const fn recovery_integrity(&self) -> RecoveryIntegrity {
        self.recovered.recovery_integrity()
    }

    /// Returns the state replayed from the exact inspected snapshot.
    #[must_use]
    pub const fn state(&self) -> CycleState {
        self.recovered.state()
    }

    /// Returns the compact continuity reconstructed from the exact inspected snapshot.
    #[must_use]
    pub const fn compact_continuity(&self) -> CompactContinuity {
        self.recovered.compact_continuity()
    }

    /// Returns the unresolved permission request reconstructed from the inspected snapshot.
    #[must_use]
    pub const fn pending_permission(&self) -> Option<&PendingPermission> {
        self.recovered.pending_permission()
    }

    /// Returns whether an interruption obligation remains incomplete.
    #[must_use]
    pub const fn has_pending_interruption(&self) -> bool {
        self.recovered.pending_interruption
    }

    /// Returns the next-operation projection or its bounded diagnostic.
    #[must_use]
    pub fn next_operation(&self) -> Result<&NextOperationContract, &StopDiagnostic> {
        self.next_operation.as_ref()
    }

    /// Delegates Stop policy to the canonical state recovered from this one snapshot.
    ///
    /// # Errors
    /// Returns a typed structural integrity or non-cycle failure from recovered canonical state.
    pub fn decision(&self) -> Result<StopDecision, StopDenied> {
        self.recovered.decide_stop()
    }
}

fn bounded_stop_diagnostic(value: &str) -> String {
    if value.len() <= MAX_STOP_DIAGNOSTIC_BYTES {
        return value.to_owned();
    }
    let mut end = MAX_STOP_DIAGNOSTIC_BYTES;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

/// Coordinates control policy without knowing hook payloads or persistence technology.
pub struct ControlBoundaryService {
    evidence: CanonicalEvidenceService,
}

impl ControlBoundaryService {
    /// Creates the control use case over the canonical evidence service.
    #[must_use]
    pub fn new(evidence: CanonicalEvidenceService) -> Self {
        Self { evidence }
    }

    /// Opens one cycle with the exact root-session raw and durable recovery authority.
    ///
    /// # Errors
    /// Returns an error for a nonempty prefix, wrong source, authority mismatch, or failed readback.
    pub fn append_root_session_boundary(
        &self,
        cycle_id: &str,
        source: &CanonicalSourceEnvelope,
        recovery: &RecoveryAuthority,
    ) -> ControlBoundaryResult<CanonicalCommitReceipt> {
        let records = self.evidence.read_cycle(cycle_id)?;
        let prefix = mutation_prefix(&records, source.record_id());
        let state = replay_ordered_records(prefix)?;
        if !prefix.is_empty()
            || state != CycleState::start()
            || source.cycle_id() != cycle_id
            || source.stage() != CanonicalStage::UserRequest
            || source.role() != CanonicalRole::Orchestra
            || source.kind() != CanonicalSourceKind::RuntimeBoundary
            || !source.related_source_record_ids().is_empty()
            || source.payload().is_empty()
            || !is_exact_session_runtime(source.runtime(), recovery)
        {
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        Ok(self.evidence.append_control_action(
            state,
            0,
            source.clone(),
            PersistedControlKind::CycleAuthority,
            recovery.encode(),
        )?)
    }

    /// Records exact Stage 1 user raw under either legacy or session-first cycle authority.
    ///
    /// # Errors
    /// Returns an error for an invalid prefix, wrong source, authority mismatch, or failed readback.
    pub fn append_request(
        &self,
        cycle_id: &str,
        source: &CanonicalSourceEnvelope,
        recovery: &RecoveryAuthority,
    ) -> ControlBoundaryResult<CanonicalCommitReceipt> {
        let records = self.evidence.read_cycle(cycle_id)?;
        let prefix = mutation_prefix(&records, source.record_id());
        let state = replay_ordered_records(prefix)?;
        let legacy_foundation = prefix.is_empty() && source.related_source_record_ids().is_empty();
        let session_foundation = prefix.len() == 1
            && exact_session_authority_record(&prefix[0], recovery)
            && source.related_source_record_ids() == [prefix[0].source().record_id().to_owned()];
        if (!legacy_foundation && !session_foundation)
            || state != CycleState::start()
            || source.cycle_id() != cycle_id
            || source.stage() != CanonicalStage::UserRequest
            || source.role() != CanonicalRole::User
            || source.kind() != CanonicalSourceKind::UserBoundary
            || !is_exact_user_runtime(source.runtime(), recovery)
        {
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        validate_user_ingress(state, UserIngressKind::Request, source.payload(), None)?;
        if legacy_foundation {
            Ok(self.evidence.append_control_action(
                state,
                0,
                source.clone(),
                PersistedControlKind::CycleAuthority,
                recovery.encode(),
            )?)
        } else {
            Ok(self.evidence.append_source(state, prefix.len() as u64, source.clone())?)
        }
    }

    /// Validates a Stage 2 plan against one immutable snapshot without starting its append.
    /// Exact stored replay is checked before prospective activation and current-authority rules.
    ///
    /// # Errors
    /// Rejects a conflicting replay or an invalid plan source, activation, or authority.
    pub fn validate_plan_from_snapshot(
        cycle_id: &str,
        source: &CanonicalSourceEnvelope,
        records: &[StoredCanonicalSource],
    ) -> ControlBoundaryResult<()> {
        if source.cycle_id() != cycle_id {
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        if let Some(position) = existing_record_position(records, source.record_id()) {
            if records[position].source() != source || !is_exact_orchestra_plan(&records[position]) {
                return Err(ControlBoundaryError::InvalidControlSource);
            }
            replay_ordered_records(&records[..position])?;
            return Ok(());
        }
        validate_new_plan(cycle_id, source, records).map(|_| ())
    }

    /// Appends one Stage 2 orchestra plan against its exact activating judgment.
    ///
    /// Exact record-ID replay reaches the canonical store before prospective lineage checks, while
    /// a new row commits at the physical head and relates only to the resolved semantic subject.
    ///
    /// # Errors
    /// Returns an error for a conflicting replay, unsettled control suffix, wrong subject/source,
    /// or failed durable append/readback.
    pub fn append_plan(
        &self,
        cycle_id: &str,
        source: &CanonicalSourceEnvelope,
    ) -> ControlBoundaryResult<CanonicalCommitReceipt> {
        let records = self.evidence.read_cycle(cycle_id)?;
        if let Some(position) = existing_record_position(&records, source.record_id()) {
            let state = replay_ordered_records(&records[..position])?;
            return Ok(self.evidence.append_source(state, position as u64, source.clone())?);
        }
        let (state, order) = validate_new_plan(cycle_id, source, &records)?;
        Ok(self.evidence.append_source(
            state,
            order,
            source.clone(),
        )?)
    }

    /// Appends one nondelegated Stage 1-3 judgment against its semantic source dependency.
    ///
    /// Delegated Stage 4-10 judgments remain owned by the delegated/close application services.
    /// Exact stored replay is deliberately attempted before prospective semantic validation.
    ///
    /// # Errors
    /// Returns an error for a conflicting replay, delegated stage, unsettled suffix, mismatched
    /// source/subject, illegal transition, or failed durable append/readback.
    pub fn append_nondelegated_judgment(
        &self,
        cycle_id: &str,
        source: CanonicalSourceEnvelope,
        kind: JudgmentKind,
        rationale: impl Into<String>,
        next: NextDecision,
    ) -> ControlBoundaryResult<JudgmentAppend> {
        let records = self.evidence.read_cycle(cycle_id)?;
        let rationale = rationale.into();
        if let Some(position) = existing_record_position(&records, source.record_id()) {
            let state = replay_ordered_records(&records[..position])?;
            return Ok(self.evidence.append_judgment(
                state,
                position as u64,
                source,
                kind,
                rationale,
                next,
            )?);
        }
        let state = replay_ordered_records(&records)?;
        let stage = state.attempt().ok_or(ControlBoundaryError::InvalidControlSource)?.stage();
        if !matches!(
            stage,
            CanonicalStage::UserRequest
                | CanonicalStage::OrchestraPlan
                | CanonicalStage::UserApproval
        ) {
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        let boundary = resolve_settled_control_suffix(&records)?;
        let subject = boundary.semantic_subject();
        let recovery = exact_recovery_authority(&records)?;
        if !nondelegated_judgment_subject_is_exact(
            &records,
            boundary.semantic_position(),
            subject,
            stage,
            kind,
        ) || !foundation_authority_is_exact(&records)
            || source.cycle_id() != cycle_id
            || source.stage() != stage
            || source.role() != CanonicalRole::Orchestra
            || source.kind() != CanonicalSourceKind::OrchestraJudgment
            || source.payload().is_empty()
            || source.related_source_record_ids() != [subject.source().record_id().to_owned()]
            || !is_exact_root_provenance(source.runtime(), &recovery)
        {
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        Ok(self.evidence.append_judgment(
            state,
            boundary.physical_head().order().get(),
            source,
            kind,
            rationale,
            next,
        )?)
    }

    /// Appends one exact new-formal-root recovery boundary for a recoverable runtime handoff.
    /// # Errors
    /// Fails unless a nonterminal active attempt, Stage 9 close operation, supported user wait,
    /// blocked attempt, or exact historical Stage 4 timeout correction can accept the exact
    /// recovery marker. Automatic cross-session prompts only enter active or user-wait states.
    /// Stored legacy handoffs remain replayable, but cannot authorize a new blocked-state
    /// automatic handoff through this intake.
    pub fn append_runtime_handoff(
        &self,
        cycle_id: &str,
        source: &CanonicalSourceEnvelope,
        recovery: &RecoveryAuthority,
    ) -> ControlBoundaryResult<CanonicalCommitReceipt> {
        let records = self.evidence.read_cycle(cycle_id)?;
        let prefix = mutation_prefix(&records, source.record_id());
        let state = replay_ordered_records(prefix)?;
        let current = exact_recovery_authority(prefix)?;
        let latest = prefix.last().ok_or(ControlBoundaryError::InvalidControlSource)?;
        let handoff_stage = runtime_handoff_stage(prefix, state)
            .ok_or(ControlBoundaryError::InvalidControlSource)?;
        let ongoing_state = matches!(
            state.view(),
            CycleStateView::Active(_) | CycleStateView::ReportCloseOperations(_)
        );
        let waiting_state = matches!(
            state.view(),
            CycleStateView::Waiting {
                reason: WaitReason::UserApproval | WaitReason::UserClarification,
                ..
            }
        );
        let actionless_blocked_state =
            matches!(state.view(), CycleStateView::Blocked(_)) && recovery == &current;
        let before_attempt = state.attempt();
        let incoming_root_pair_is_new = incoming_formal_root_pair_is_new(prefix, source);
        let stored_replay_is_exact = records
            .iter()
            .position(|record| record.source().record_id() == source.record_id())
            .is_some_and(|position| {
                records[position].source().envelope_hash() == source.envelope_hash()
                    && recovery_handoff_record_is_exact(&records, position)
            });
        if recovery.repository_root() != current.repository_root()
            || recovery.root_logical_agent_id() != current.root_logical_agent_id()
            || (recovery.runtime_session_id() == current.runtime_session_id()
                && recovery != &current)
            || !incoming_root_pair_is_new
            || source.cycle_id() != cycle_id
            || source.stage() != handoff_stage
            || source.role() != CanonicalRole::User
            || source.kind() != CanonicalSourceKind::UserBoundary
            || source.payload().is_empty()
            || source.related_source_record_ids() != [latest.source().record_id().to_owned()]
            || !is_exact_user_runtime(source.runtime(), recovery)
            || !is_cycle_user(source.runtime(), prefix)
            || !foundation_chain_is_exact(prefix)
            || !identity_stream_matches(prefix, &current)
            || !(stored_replay_is_exact || incoming_runtime_handoff_source_is_exact(prefix, source))
            || (!stored_replay_is_exact
                && !(ongoing_state || waiting_state)
                && !formal_owner_source_is_exact(prefix, source, FormalOwnerPromptGrammar::Recovery))
        {
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        let receipt = if ongoing_state {
            self.evidence.append_source(state, prefix.len() as u64, source.clone())?
        } else if waiting_state || actionless_blocked_state {
            self.evidence.append_actionless_runtime_handoff_source(
                state,
                prefix.len() as u64,
                source.clone(),
            )?
        } else {
            self.evidence.append_control_action(
                state,
                prefix.len() as u64,
                source.clone(),
                PersistedControlKind::CycleAuthority,
                recovery.encode(),
            )?
        };
        let readback = self.evidence.read_cycle(cycle_id)?;
        let readback_state = replay_ordered_records(&readback)?;
        let readback_authority = exact_recovery_authority(&readback)?;
        if readback_state != state
            || readback_state.attempt() != before_attempt
            || &readback_authority != recovery
        {
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        Ok(receipt)
    }

    /// Records exact user interruption raw without manufacturing a state transition.
    ///
    /// # Errors
    /// Returns an error when the current state or source is not an exact user interruption.
    pub fn append_interruption(
        &self,
        cycle_id: &str,
        source: &CanonicalSourceEnvelope,
    ) -> ControlBoundaryResult<CanonicalCommitReceipt> {
        let records = self.evidence.read_cycle(cycle_id)?;
        let prefix = mutation_prefix(&records, source.record_id());
        let state = replay_ordered_records(prefix)?;
        let attempt = state.attempt().ok_or(ControlBoundaryError::InvalidControlSource)?;
        let recovery = exact_recovery_authority(prefix)?;
        let latest = prefix.last().ok_or(ControlBoundaryError::InvalidControlSource)?;
        if source.cycle_id() != cycle_id
            || source.stage() != attempt.stage()
            || source.role() != CanonicalRole::User
            || source.kind() != CanonicalSourceKind::UserBoundary
            || !is_exact_user_runtime(source.runtime(), &recovery)
            || !is_cycle_user(source.runtime(), prefix)
            || source.related_source_record_ids() != [latest.source().record_id().to_owned()]
        {
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        validate_user_ingress(state, UserIngressKind::Interruption, source.payload(), None)?;
        Ok(self.evidence.append_control_action(
            state,
            prefix.len() as u64,
            source.clone(),
            PersistedControlKind::Interruption,
            [1],
        )?)
    }

    /// Consumes the immediately preceding exact interruption raw into handoff-pending state.
    ///
    /// # Errors
    /// Returns an error unless the source is the root orchestra judgment for that exact raw row.
    pub fn begin_interrupted_handoff(
        &self,
        cycle_id: &str,
        source: CanonicalSourceEnvelope,
        rationale: impl Into<String>,
    ) -> ControlBoundaryResult<JudgmentAppend> {
        let records = self.evidence.read_cycle(cycle_id)?;
        let prefix = mutation_prefix(&records, source.record_id());
        let state = replay_ordered_records(prefix)?;
        let attempt = state.attempt().ok_or(ControlBoundaryError::InvalidControlSource)?;
        let interruption = prefix.last().ok_or(ControlBoundaryError::InvalidControlSource)?;
        let exact_interruption = matches!(
            interruption.action(),
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::Interruption
        );
        let expected_related = interruption_related_ids(interruption.source().record_id(), prefix)?;
        let recovery = exact_recovery_authority(prefix)?;
        if !exact_interruption
            || !foundation_authority_is_exact(prefix)
            || source.cycle_id() != cycle_id
            || source.stage() != attempt.stage()
            || source.role() != CanonicalRole::Orchestra
            || source.kind() != CanonicalSourceKind::OrchestraJudgment
            || source.payload().is_empty()
            || source.related_source_record_ids() != expected_related
            || !is_exact_root_provenance(source.runtime(), &recovery)
        {
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        Ok(self.evidence.append_interruption_judgment(
            state,
            prefix.len() as u64,
            source,
            rationale,
        )?)
    }

    /// Captures one actual Stage 3 user prompt without classifying it as approval or correction.
    ///
    /// # Errors
    /// Returns an error when the wait, latest plan, runtime identity, or durable append is invalid.
    pub fn capture_plan_decision(
        &self,
        cycle_id: &str,
        source: &CanonicalSourceEnvelope,
    ) -> ControlBoundaryResult<CanonicalCommitReceipt> {
        let records = self.evidence.read_cycle(cycle_id)?;
        if let Some(position) = existing_record_position(&records, source.record_id()) {
            let state = replay_ordered_records(&records[..position])?;
            return Ok(self.evidence.append_pending_plan_decision(
                state,
                position as u64,
                source.clone(),
            )?);
        }
        let prefix = records.as_slice();
        let state = replay_ordered_records(prefix)?;
        let boundary = resolve_settled_control_suffix(prefix)?;
        let [wait_id, plan_id] = source.related_source_record_ids() else {
            return Err(ControlBoundaryError::LatestPlanMismatch);
        };
        let wait = boundary.semantic_subject();
        if wait.source().record_id() != wait_id {
            return Err(ControlBoundaryError::LatestPlanMismatch);
        }
        let Some(PersistedCycleAction::Judgment(wait_action)) = wait.action() else {
            return Err(ControlBoundaryError::LatestPlanMismatch);
        };
        let [wait_plan_id] = wait.source().related_source_record_ids() else {
            return Err(ControlBoundaryError::LatestPlanMismatch);
        };
        if wait_plan_id != plan_id {
            return Err(ControlBoundaryError::LatestPlanMismatch);
        }
        let plan = prefix
            .iter()
            .find(|record| record.source().record_id() == plan_id)
            .ok_or(ControlBoundaryError::LatestPlanMismatch)?;
        let recovery = exact_recovery_authority(prefix)?;
        let incoming_authority = incoming_plan_decision_authority(prefix, source, &recovery)
            .ok_or(ControlBoundaryError::InvalidControlSource)?;
        if wait_action.kind() != JudgmentKind::PlanReadyForApproval
            || wait_action.next()
                != (NextDecision::Wait {
                    reason: WaitReason::UserApproval,
                    resume_at: CanonicalStage::UserApproval,
                })
            || !is_exact_orchestra_plan(plan)
            || plan.before_state() != wait.before_state()
            || !matches!(
                state.view(),
                CycleStateView::Waiting {
                    reason: WaitReason::UserApproval,
                    resume_at: CanonicalStage::UserApproval,
                    ..
                }
            )
            || source.cycle_id() != cycle_id
            || source.stage() != CanonicalStage::UserApproval
            || source.role() != CanonicalRole::User
            || source.kind() != CanonicalSourceKind::UserBoundary
            || source.payload().is_empty()
            || source.related_source_record_ids()
                != [wait.source().record_id().to_owned(), plan_id.to_owned()]
            || !foundation_chain_is_exact(prefix)
            || !identity_stream_matches(prefix, &recovery)
            || !is_exact_user_runtime(source.runtime(), &incoming_authority)
            || !is_cycle_user(source.runtime(), prefix)
        {
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        Ok(self.evidence.append_pending_plan_decision(
            state,
            boundary.physical_head().order().get(),
            source.clone(),
        )?)
    }

    /// Validates the latest plan revision and exact approval raw before resuming Stage 3.
    ///
    /// # Errors
    /// Returns an error when the wait, latest plan, authority link, or durable append is invalid.
    pub fn resume_approval(
        &self,
        cycle_id: &str,
        source: CanonicalSourceEnvelope,
        link: &PlanAuthorityLink,
    ) -> ControlBoundaryResult<WaitResumeAppend> {
        self.resume_plan_decision(cycle_id, source, UserIngressKind::Approval, link)
    }

    /// Validates exact correction raw and its latest plan link before resuming Stage 3.
    ///
    /// # Errors
    /// Returns an error when the wait, latest plan, authority link, or durable append is invalid.
    pub fn resume_correction(
        &self,
        cycle_id: &str,
        source: CanonicalSourceEnvelope,
        link: &PlanAuthorityLink,
    ) -> ControlBoundaryResult<WaitResumeAppend> {
        self.resume_plan_decision(cycle_id, source, UserIngressKind::Correction, link)
    }

    /// Resumes one exact user-clarification wait from its immediately preceding judgment.
    ///
    /// # Errors
    /// Returns an error when the raw response, wait relation, cycle user, or root authority differs.
    pub fn resume_clarification(
        &self,
        cycle_id: &str,
        source: CanonicalSourceEnvelope,
    ) -> ControlBoundaryResult<WaitResumeAppend> {
        let records = self.evidence.read_cycle(cycle_id)?;
        if let Some(position) = existing_record_position(&records, source.record_id()) {
            let state = replay_ordered_records(&records[..position])?;
            return Ok(self.evidence.resume_clarification_wait(state, position as u64, source)?);
        }
        let prefix = records.as_slice();
        let state = replay_ordered_records(prefix)?;
        let boundary = resolve_settled_control_suffix(prefix)?;
        let [wait_id] = source.related_source_record_ids() else {
            return Err(ControlBoundaryError::InvalidControlSource);
        };
        let wait = boundary.semantic_subject();
        if wait.source().record_id() != wait_id {
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        let Some(PersistedCycleAction::Judgment(wait_action)) = wait.action() else {
            return Err(ControlBoundaryError::InvalidControlSource);
        };
        let CycleStateView::Waiting { reason: WaitReason::UserClarification, resume_at, .. } =
            state.view()
        else {
            return Err(ControlBoundaryError::InvalidControlSource);
        };
        validate_user_ingress(state, UserIngressKind::Clarification, source.payload(), None)?;
        let recovery = exact_recovery_authority(prefix)?;
        let incoming_authority = incoming_clarification_authority(prefix, &source, &recovery)
            .ok_or(ControlBoundaryError::InvalidControlSource)?;
        if wait_action.kind() != JudgmentKind::ClarificationRequired
            || !matches!(
                wait_action.next(),
                NextDecision::Wait {
                    reason: WaitReason::UserClarification,
                    resume_at: expected,
                } if expected == resume_at
            )
            || !foundation_chain_is_exact(prefix)
            || !identity_stream_matches(prefix, &recovery)
            || source.cycle_id() != cycle_id
            || source.stage() != resume_at
            || source.role() != CanonicalRole::User
            || source.kind() != CanonicalSourceKind::UserBoundary
            || source.related_source_record_ids() != [wait.source().record_id().to_owned()]
            || !is_exact_user_runtime(source.runtime(), &incoming_authority)
            || !is_cycle_user(source.runtime(), prefix)
        {
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        Ok(self.evidence.resume_clarification_wait(
            state,
            boundary.physical_head().order().get(),
            source,
        )?)
    }

    /// Preserves real permission and delegated execution boundaries before an operational close.
    pub fn operational_failure_pending_boundary(records: &[StoredCanonicalSource], state: CycleState)
        -> Result<Option<&'static str>, String> {
        if pending_permission(records).map_err(|e| e.to_string())?.is_some() { return Ok(Some("실제 호스트/범위 승인 대기를 보존합니다.")); }
        if matches!(state.view(), CycleStateView::ReportCloseOperations(_)) {
            // Close operations retain Stage 9's attempt after its reporter was accepted.
            // Validate that completed chain instead of requiring an active delegate again.
            crate::services::delegated_lifecycle_service::validate_current_accepted_stage9_reporter(
                records, state,
            ).map_err(|e| e.to_string())?;
        } else if state.attempt().is_some_and(|a| (4..=9).contains(&a.stage().number())) {
            let view = crate::services::delegated_lifecycle_service::DelegatedLifecycleService::project_reporting_snapshot(records, state).map_err(|e| e.to_string())?;
            if view.awaiting_final_return()
                && crate::services::runtime_recovery_service::non_execution_proof_for(records, &view)
                    .map_err(|e| e.to_string())?
                    .is_none()
            {
                let recovery = crate::services::runtime_recovery_service::context(records, state);
                if recovery.is_none_or(|r| r.execution_end_proof_id.is_none() && r.return_proof_id.is_none()) {
                    return Ok(Some("원래 담당의 실제 실행 종료/반환이 확인되지 않았습니다. 실행·권한 대기를 보존합니다."));
                }
            }
        }
        Ok(None)
    }

    /// Checks approval/correction against its original prefix without writing evidence.
    /// CLI callers additionally require an actual captured pending prompt for new submissions.
    ///
    /// # Errors
    /// Rejects a different source, plan/revision/scope, user authority or replay action.
    pub fn validate_plan_decision_from_snapshot(
        cycle_id: &str,
        source: &CanonicalSourceEnvelope,
        kind: UserIngressKind,
        link: &PlanAuthorityLink,
        records: &[StoredCanonicalSource],
    ) -> ControlBoundaryResult<()> {
        Self::prepare_plan_decision_from_snapshot(cycle_id, source, kind, link, records)
            .map(|_| ())
    }

    fn prepare_plan_decision_from_snapshot(
        cycle_id: &str,
        source: &CanonicalSourceEnvelope,
        kind: UserIngressKind,
        link: &PlanAuthorityLink,
        records: &[StoredCanonicalSource],
    ) -> ControlBoundaryResult<(CycleState, u64, Vec<u8>)> {
        let position = existing_record_position(records, source.record_id()).unwrap_or(records.len());
        if records.get(position).is_some_and(|stored| stored.source() != source) {
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        let prefix = &records[..position];
        let state = replay_ordered_records(prefix)?;
        let boundary = resolve_settled_control_suffix(prefix)?;
        let semantic_subject = boundary.semantic_subject();
        let pending = Some(semantic_subject).filter(|record| {
            record.action().is_none()
                && record.source().stage() == CanonicalStage::UserApproval
                && record.source().role() == CanonicalRole::User
                && record.source().kind() == CanonicalSourceKind::UserBoundary
                && record.source().related_source_record_ids().len() == 2
        });
        let wait_judgment = pending
            .and_then(|pending| {
                let [wait_id, plan_id] = pending.source().related_source_record_ids() else {
                    return None;
                };
                (plan_id == link.plan_record_id()).then_some(wait_id)
            })
            .and_then(|wait_id| prefix.iter().find(|record| record.source().record_id() == wait_id))
            .or_else(|| stage3_plan_wait_is_exact(semantic_subject).then_some(semantic_subject));
        let wait_judgment = wait_judgment.ok_or(ControlBoundaryError::LatestPlanMismatch)?;
        let Some(PersistedCycleAction::Judgment(wait_action)) = wait_judgment.action() else {
            return Err(ControlBoundaryError::LatestPlanMismatch);
        };
        if wait_action.kind() != JudgmentKind::PlanReadyForApproval
            || !matches!(
                wait_action.next(),
                NextDecision::Wait {
                    reason: WaitReason::UserApproval,
                    resume_at: CanonicalStage::UserApproval,
                }
            )
            || wait_judgment.source().related_source_record_ids()
                != [link.plan_record_id().to_owned()]
        {
            return Err(ControlBoundaryError::LatestPlanMismatch);
        }
        let plan_record = prefix
            .iter()
            .find(|record| record.source().record_id() == link.plan_record_id())
            .ok_or(ControlBoundaryError::LatestPlanMismatch)?;
        if !is_exact_orchestra_plan(plan_record)
            || plan_record.before_state() != wait_judgment.before_state()
        {
            return Err(ControlBoundaryError::LatestPlanMismatch);
        }
        let plan = DelegatedPlanAuthority::decode(plan_record.source().payload())?;
        validate_user_ingress(state, kind, source.payload(), Some(link))?;
        let expected_kind = match kind {
            UserIngressKind::Approval => CanonicalSourceKind::UserApproval,
            UserIngressKind::Correction => CanonicalSourceKind::UserBoundary,
            _ => return Err(ControlBoundaryError::InvalidControlSource),
        };
        let mut expected_related =
            vec![wait_judgment.source().record_id().to_owned(), link.plan_record_id().to_owned()];
        if let Some(pending) = pending {
            expected_related.push(pending.source().record_id().to_owned());
        }
        if source.cycle_id() != cycle_id
            || source.stage() != CanonicalStage::UserApproval
            || source.kind() != expected_kind
            || source.role() != CanonicalRole::User
            || plan.orchestra_plan_revision() != link.plan_revision()
            || source.related_source_record_ids() != expected_related
            || pending.is_some_and(|pending| {
                pending.source().related_source_record_ids()
                    != [
                        wait_judgment.source().record_id().to_owned(),
                        link.plan_record_id().to_owned(),
                    ]
                    || source.payload() != pending.source().payload()
                    || source.runtime() != pending.source().runtime()
            })
        {
            return Err(ControlBoundaryError::LatestPlanMismatch);
        }
        let recovery = exact_recovery_authority(prefix)?;
        if !foundation_chain_is_exact(prefix)
            || !identity_stream_matches(prefix, &recovery)
            || !is_exact_user_runtime(source.runtime(), &recovery)
            || !is_cycle_user(source.runtime(), prefix)
        {
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        let authority = DelegatedApprovalAuthority::new(link.approved_scope())?.encode();
        if let Some(stored) = records.get(position) {
            let expected = PersistedCycleAction::approval_wait_resume(state, authority.clone())
                .map_err(|_| ControlBoundaryError::InvalidControlSource)?;
            if stored.action() != Some(&expected) {
                return Err(ControlBoundaryError::InvalidControlSource);
            }
        }
        Ok((state, boundary.physical_head().order().get(), authority))
    }

    fn resume_plan_decision(
        &self,
        cycle_id: &str,
        source: CanonicalSourceEnvelope,
        kind: UserIngressKind,
        link: &PlanAuthorityLink,
    ) -> ControlBoundaryResult<WaitResumeAppend> {
        let records = self.evidence.read_cycle(cycle_id)?;
        let (state, order, authority) =
            Self::prepare_plan_decision_from_snapshot(cycle_id, &source, kind, link, &records)?;
        Ok(self.evidence.resume_approval_wait(state, order, source, authority)?)
    }

    /// Records only a real scope/security/external-impact expansion as a pending permission.
    ///
    /// Ordinary actions return `NotRequired` without adding a canonical row.
    ///
    /// # Errors
    /// Returns an error for missing approval authority, another pending request, or invalid source.
    pub fn begin_permission(
        &self,
        cycle_id: &str,
        source: &CanonicalSourceEnvelope,
        requested_scope: impl Into<String>,
        impact: ScopeImpact,
    ) -> ControlBoundaryResult<PermissionRequestOutcome> {
        let records = self.evidence.read_cycle(cycle_id)?;
        let prefix = mutation_prefix(&records, source.record_id());
        let state = replay_ordered_records(prefix)?;
        let approved = latest_approved_authority(prefix)?;
        let requested_scope = requested_scope.into();
        if !matches!(
            state.view(),
            CycleStateView::Active(_) | CycleStateView::ReportCloseOperations(_)
        ) || has_exact_unjudged_return(prefix, state)
            .map_err(|_| ControlBoundaryError::InvalidPermissionGate)?
        {
            return Err(ControlBoundaryError::InvalidPermissionGate);
        }
        let attempt = state.attempt().ok_or(ControlBoundaryError::InvalidPermissionGate)?;
        let recovery = exact_recovery_authority(prefix)?;
        if source.cycle_id() != cycle_id
            || source.stage() != attempt.stage()
            || source.role() != CanonicalRole::Orchestra
            || source.kind() != CanonicalSourceKind::OrchestraJudgment
            || source.payload().is_empty()
            || source.related_source_record_ids()
                != [approved.record.source().record_id().to_owned()]
            || !is_exact_root_provenance(source.runtime(), &recovery)
        {
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        if pending_permission(prefix)?.is_some() {
            return Err(ControlBoundaryError::InvalidPermissionGate);
        }
        if impact == ScopeImpact::WithinApprovedScope {
            PermissionBoundary::new(
                approved.authority.approved_scope(),
                requested_scope,
                impact,
                PermissionDecision::NotRequired,
                None,
            )?;
            return Ok(PermissionRequestOutcome::NotRequired);
        }
        let boundary = PermissionBoundary::new(
            approved.authority.approved_scope(),
            requested_scope,
            impact,
            PermissionDecision::Waiting,
            None,
        )?;
        let receipt = self.evidence.append_control_action(
            state,
            prefix.len() as u64,
            source.clone(),
            PersistedControlKind::PermissionRequest,
            boundary.encode(),
        )?;
        Ok(PermissionRequestOutcome::Waiting(receipt))
    }

    /// Persists exact user permission raw and returns a bound capability only after allowed readback.
    ///
    /// # Errors
    /// Returns an error for a missing/mismatched request, wrong source, or unsupported decision.
    pub fn decide_permission(
        &self,
        cycle_id: &str,
        source: CanonicalSourceEnvelope,
        request_record_id: &str,
        decision: PermissionDecision,
    ) -> ControlBoundaryResult<Option<PermissionCapability>> {
        if !matches!(decision, PermissionDecision::Allowed | PermissionDecision::Denied) {
            return Err(ControlBoundaryError::InvalidPermissionGate);
        }
        let records = self.evidence.read_cycle(cycle_id)?;
        let prefix = mutation_prefix(&records, source.record_id());
        let state = replay_ordered_records(prefix)?;
        let pending = pending_permission(prefix)?
            .filter(|pending| pending.request_record_id() == request_record_id)
            .ok_or(ControlBoundaryError::InvalidPermissionGate)?;
        if !matches!(
            state.view(),
            CycleStateView::Active(_) | CycleStateView::ReportCloseOperations(_)
        ) {
            return Err(ControlBoundaryError::InvalidPermissionGate);
        }
        let attempt = state.attempt().ok_or(ControlBoundaryError::InvalidPermissionGate)?;
        let recovery = exact_recovery_authority(prefix)?;
        if source.cycle_id() != cycle_id
            || source.stage() != attempt.stage()
            || source.role() != CanonicalRole::User
            || source.kind() != CanonicalSourceKind::UserBoundary
            || source.payload().is_empty()
            || source.related_source_record_ids() != [request_record_id.to_owned()]
            || !is_exact_user_runtime(source.runtime(), &recovery)
            || !is_cycle_user(source.runtime(), prefix)
        {
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        let boundary = PermissionBoundary::new(
            pending.boundary().current_scope(),
            pending.boundary().requested_scope(),
            pending.boundary().impact(),
            decision,
            (decision == PermissionDecision::Allowed).then(|| source.record_id().to_owned()),
        )?;
        let decision_record_id = source.record_id().to_owned();
        self.evidence.append_control_action(
            state,
            prefix.len() as u64,
            source,
            PersistedControlKind::PermissionDecision,
            boundary.encode(),
        )?;
        Ok((decision == PermissionDecision::Allowed).then(|| PermissionCapability {
            request_record_id: request_record_id.to_owned(),
            decision_record_id,
            current_scope: boundary.current_scope().to_owned(),
            requested_scope: boundary.requested_scope().to_owned(),
            impact: boundary.impact(),
        }))
    }

    /// Builds and persists a pre-compact checkpoint from the durable snapshot itself.
    ///
    /// # Errors
    /// Returns an error for incomplete authority, unresolved compact state, or invalid raw source.
    pub fn begin_compact(
        &self,
        cycle_id: &str,
        source: &CanonicalSourceEnvelope,
    ) -> ControlBoundaryResult<CanonicalCommitReceipt> {
        let records = self.evidence.read_cycle(cycle_id)?;
        let prefix = mutation_prefix(&records, source.record_id());
        let state = replay_ordered_records(prefix)?;
        if matches!(
            compact_continuity(prefix)?,
            CompactContinuity::Pending | CompactContinuity::Mismatch
        ) {
            return Err(ControlBoundaryError::MissingCompactCheckpoint);
        }
        validate_compact_source(source, cycle_id, state, prefix, false)?;
        let checkpoint = checkpoint_from_durable(prefix, state)?;
        Ok(self.evidence.append_control_action(
            state,
            prefix.len() as u64,
            source.clone(),
            PersistedControlKind::PreCompact,
            checkpoint.encode(),
        )?)
    }

    /// Proves post-compact continuity and durably records that success as a distinct action.
    ///
    /// A mismatch leaves the unmatched pre-compact row intact, so later action and Stop remain
    /// fail-closed.
    ///
    /// # Errors
    /// Returns an error when no immediate pre-checkpoint exists or any exact field differs.
    pub fn complete_compact(
        &self,
        cycle_id: &str,
        source: &CanonicalSourceEnvelope,
    ) -> ControlBoundaryResult<CanonicalCommitReceipt> {
        let records = self.evidence.read_cycle(cycle_id)?;
        let prefix = mutation_prefix(&records, source.record_id());
        let (pre_position, pre_record, checkpoint) = latest_pre_compact(prefix)?;
        if pre_position + 1 != prefix.len() {
            return Err(ControlBoundaryError::MissingCompactCheckpoint);
        }
        let baseline = &prefix[..pre_position];
        let state = replay_ordered_records(prefix)?;
        validate_compact_source(source, cycle_id, state, prefix, true)?;
        if source.related_source_record_ids() != [pre_record.source().record_id().to_owned()] {
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        if source.source_ref() != pre_record.source().source_ref() {
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        let recovered = checkpoint_from_durable(baseline, state)?;
        checkpoint.validate_continuity(&recovered)?;
        Ok(self.evidence.append_control_action(
            state,
            prefix.len() as u64,
            source.clone(),
            PersistedControlKind::PostCompact,
            recovered.encode(),
        )?)
    }

    /// Recovers exact control state from one ordered snapshot and an observed root authority.
    ///
    /// Missing or mismatched authority remains visible as typed integrity failure; it is never
    /// replaced with a new cycle or inferred identity.
    ///
    /// # Errors
    /// Returns an error when the ordered evidence itself cannot replay or control payloads conflict.
    pub fn recover(
        &self,
        cycle_id: &str,
        observed: &RecoveryAuthority,
    ) -> ControlBoundaryResult<RecoveredControlSnapshot> {
        let snapshot = self.evidence.read_cycle_snapshot(cycle_id)?;
        self.recover_from_snapshot(&snapshot, observed)
    }

    /// Recovers control state from an already-read canonical snapshot without consulting storage.
    ///
    /// # Errors
    /// Returns an error when control payloads in the supplied snapshot conflict.
    #[allow(clippy::unused_self)]
    pub fn recover_from_snapshot(
        &self,
        snapshot: &CanonicalCycleSnapshot,
        observed: &RecoveryAuthority,
    ) -> ControlBoundaryResult<RecoveredControlSnapshot> {
        Self::project_recovery(snapshot, observed)
    }

    /// Projects recovery over the supplied immutable observation without opening a store.
    ///
    /// # Errors
    /// Preserves recovery integrity and compact/permission/interruption checks.
    pub fn project_recovery(
        snapshot: &CanonicalCycleSnapshot,
        observed: &RecoveryAuthority,
    ) -> ControlBoundaryResult<RecoveredControlSnapshot> {
        let records = snapshot.records();
        let state = snapshot.state();
        let (mut integrity, unjudged_return, _) = match recovery_integrity(records, state, observed)
        {
            Ok(value) => value,
            Err(RecoveryFailure::Missing) => (RecoveryIntegrity::MissingEvidence, true, false),
            Err(RecoveryFailure::Ambiguous) => (RecoveryIntegrity::Ambiguous, true, false),
        };
        let pending = if let Ok(value) = pending_permission(records) {
            value
        } else {
            integrity = RecoveryIntegrity::Ambiguous;
            None
        };
        let pending_interruption = if let Ok(value) = pending_interruption(records) {
            value
        } else {
            integrity = RecoveryIntegrity::Ambiguous;
            true
        };
        let compact = compact_continuity(records).unwrap_or(CompactContinuity::Mismatch);
        let interrupted_handoff = match state.view() {
            CycleStateView::InterruptedHandoffComplete
                if exact_interrupted_handoff_completion(records) =>
            {
                InterruptedHandoffIntegrity::Exact
            }
            CycleStateView::InterruptedHandoffComplete => InterruptedHandoffIntegrity::Incomplete,
            _ => InterruptedHandoffIntegrity::NotComplete,
        };
        let final_close = match state.view() {
            CycleStateView::FinalClose if close_final_is_exact(records) => {
                FinalCloseIntegrity::Exact
            }
            CycleStateView::FinalClose => FinalCloseIntegrity::Incomplete,
            _ => FinalCloseIntegrity::NotFinal,
        };
        Ok(RecoveredControlSnapshot {
            state,
            integrity,
            pending_permission: pending,
            pending_interruption,
            unjudged_return,
            compact,
            interrupted_handoff,
            final_close,
        })
    }

    /// Reads one canonical snapshot and combines recovery with next-operation projection.
    ///
    /// Snapshot read failure is returned as a service error. A projection failure after that read
    /// remains inside the returned inspection as a bounded [`StopDiagnostic`].
    ///
    /// # Errors
    /// Returns an error when the one stable snapshot cannot be read or recovered.
    pub fn inspect_stop(
        &self,
        cycle_id: &str,
        observed: &RecoveryAuthority,
    ) -> ControlBoundaryResult<StopInspection> {
        let snapshot = self.evidence.read_cycle_snapshot(cycle_id)?;
        let recovered = self.recover_from_snapshot(&snapshot, observed)?;
        let (snapshot_head_order, snapshot_head_hash) = snapshot.records().last().map_or_else(
            || (0, Sha256Digest::of_payload(&[])),
            |record| (record.order().get(), record.source().envelope_hash()),
        );
        let next_operation = NextOperationService::project_snapshot(cycle_id, &snapshot)
            .map_err(|error| StopDiagnostic::from_projection_error(&error));
        Ok(StopInspection { snapshot_head_order, snapshot_head_hash, recovered, next_operation })
    }

    /// Reads the exact recovery authority already committed for one cycle.
    ///
    /// This is the narrow composition boundary used by an outer runtime adapter that already
    /// knows the cycle identity. It never scans for an active cycle and never manufactures a
    /// missing session or logical root identity.
    ///
    /// # Errors
    /// Returns an error when the cycle has no single valid recovery authority or its durable
    /// foundation stream is malformed.
    pub fn recovery_authority(&self, cycle_id: &str) -> ControlBoundaryResult<RecoveryAuthority> {
        let records = self.evidence.read_cycle(cycle_id)?;
        Self::recovery_authority_from_snapshot(&records)
    }

    /// Reconstructs authority from the caller's already validated canonical snapshot.
    ///
    /// # Errors
    /// Returns an error when the durable foundation does not define one valid authority.
    pub fn recovery_authority_from_snapshot(
        records: &[StoredCanonicalSource],
    ) -> ControlBoundaryResult<RecoveryAuthority> {
        exact_recovery_authority(records)
    }

    /// Applies Stop policy to one freshly inspected durable snapshot.
    ///
    /// # Errors
    /// Returns an error when structural integrity fails or the state is outside a cycle.
    pub fn decide_stop(
        &self,
        cycle_id: &str,
        observed: &RecoveryAuthority,
    ) -> ControlBoundaryResult<StopDecision> {
        Ok(self.inspect_stop(cycle_id, observed)?.decision()?)
    }
}

/// Outcome of classifying a provider-neutral permission request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionRequestOutcome {
    /// The action remains within approved authority and creates no canonical event.
    NotRequired,
    /// A real expansion was durably recorded and remains closed pending a user decision.
    Waiting(CanonicalCommitReceipt),
}

/// Application-owned proof returned only after an exact allowed decision was read back.
#[derive(Debug, PartialEq, Eq)]
pub struct PermissionCapability {
    request_record_id: String,
    decision_record_id: String,
    current_scope: String,
    requested_scope: String,
    impact: ScopeImpact,
}

impl PermissionCapability {
    /// Returns the expansion request record bound to this capability.
    #[must_use]
    pub fn request_record_id(&self) -> &str {
        &self.request_record_id
    }
    /// Returns the exact durable allow-decision record.
    #[must_use]
    pub fn decision_record_id(&self) -> &str {
        &self.decision_record_id
    }
    /// Returns the prior approved scope.
    #[must_use]
    pub fn current_scope(&self) -> &str {
        &self.current_scope
    }
    /// Returns the newly allowed action scope.
    #[must_use]
    pub fn requested_scope(&self) -> &str {
        &self.requested_scope
    }
    /// Returns the exact expansion class.
    #[must_use]
    pub const fn impact(&self) -> ScopeImpact {
        self.impact
    }
}

struct ApprovedAuthority<'a> {
    record: &'a StoredCanonicalSource,
    plan: &'a StoredCanonicalSource,
    authority: DelegatedApprovalAuthority,
}

fn latest_approved_authority(
    records: &[StoredCanonicalSource],
) -> ControlBoundaryResult<ApprovedAuthority<'_>> {
    if !foundation_authority_is_exact(records) {
        return Err(ControlBoundaryError::LatestPlanMismatch);
    }
    let (judgment_position, _judgment) = records
        .iter()
        .enumerate()
        .rev()
        .find(|(_, record)| {
            matches!(
                record.action(),
                Some(PersistedCycleAction::Judgment(action))
                    if action.kind() == JudgmentKind::Approved
            )
        })
        .ok_or(ControlBoundaryError::LatestPlanMismatch)?;
    let approval = records[..judgment_position]
        .iter()
        .rev()
        .find(|record| {
            record.source().kind() == CanonicalSourceKind::UserApproval
                && matches!(
                    record.action(),
                    Some(PersistedCycleAction::WaitResume(action))
                        if action.reason() == WaitReason::UserApproval
                )
        })
        .ok_or(ControlBoundaryError::LatestPlanMismatch)?;
    let Some(PersistedCycleAction::WaitResume(action)) = approval.action() else {
        return Err(ControlBoundaryError::LatestPlanMismatch);
    };
    if approval.source().kind() != CanonicalSourceKind::UserApproval {
        return Err(ControlBoundaryError::LatestPlanMismatch);
    }
    let authority = DelegatedApprovalAuthority::decode(
        action.authority_payload().ok_or(ControlBoundaryError::LatestPlanMismatch)?,
    )?;
    let mut plans = approval
        .source()
        .related_source_record_ids()
        .iter()
        .filter_map(|id| records.iter().find(|record| record.source().record_id() == id))
        .filter(|record| is_exact_orchestra_plan(record));
    let Some(plan) = plans.next() else {
        return Err(ControlBoundaryError::LatestPlanMismatch);
    };
    if plans.next().is_some() {
        return Err(ControlBoundaryError::LatestPlanMismatch);
    }
    DelegatedPlanAuthority::decode(plan.source().payload())?;
    Ok(ApprovedAuthority { record: approval, plan, authority })
}

pub(crate) fn pending_permission(
    records: &[StoredCanonicalSource],
) -> ControlBoundaryResult<Option<PendingPermission>> {
    let mut pending = None::<PendingPermission>;
    for (position, record) in records.iter().enumerate() {
        if is_terminal_interruption_record(record) {
            pending = None;
            continue;
        }
        let Some(PersistedCycleAction::Control(action)) = record.action() else {
            continue;
        };
        match action.kind() {
            PersistedControlKind::PermissionRequest => {
                if pending.is_some() {
                    return Err(ControlBoundaryError::InvalidPermissionGate);
                }
                let boundary = PermissionBoundary::decode(action.projection_payload())?;
                let approved = latest_approved_authority(&records[..position])?;
                if record.source().payload().is_empty()
                    || record.source().related_source_record_ids()
                        != [approved.record.source().record_id().to_owned()]
                    || boundary.current_scope() != approved.authority.approved_scope()
                {
                    return Err(ControlBoundaryError::InvalidPermissionGate);
                }
                pending = Some(PendingPermission::new(record.source().record_id(), boundary)?);
            }
            PersistedControlKind::PermissionDecision => {
                let prior = pending.take().ok_or(ControlBoundaryError::InvalidPermissionGate)?;
                if record.source().payload().is_empty()
                    || record.source().related_source_record_ids()
                        != [prior.request_record_id().to_owned()]
                {
                    return Err(ControlBoundaryError::InvalidPermissionGate);
                }
                let decision = PermissionBoundary::decode(action.projection_payload())?;
                if !matches!(
                    decision.decision(),
                    PermissionDecision::Allowed | PermissionDecision::Denied
                ) || decision.current_scope() != prior.boundary().current_scope()
                    || decision.requested_scope() != prior.boundary().requested_scope()
                    || decision.impact() != prior.boundary().impact()
                    || (decision.decision() == PermissionDecision::Allowed
                        && decision.decision_record_id() != Some(record.source().record_id()))
                {
                    return Err(ControlBoundaryError::InvalidPermissionGate);
                }
            }
            PersistedControlKind::Interruption => pending = None,
            _ => {}
        }
    }
    Ok(pending)
}

/// Validates all provider-neutral control streams at this prefix.
///
/// Close lifecycle validation reuses the same permission, interruption, and compact
/// reconstruction as Stop recovery. This permits a valid pair to span a state-changing judgment
/// without treating the suffix in isolation, while any pending or malformed control remains
/// fail-closed.
pub(crate) fn validate_complete_control_continuity(
    records: &[StoredCanonicalSource],
) -> ControlBoundaryResult<SettledControlStreamProof> {
    if pending_permission(records)?.is_some() {
        return Err(ControlBoundaryError::InvalidPermissionGate);
    }
    if pending_interruption(records)? {
        return Err(ControlBoundaryError::InvalidControlSource);
    }
    match compact_continuity(records)? {
        CompactContinuity::NotRequired | CompactContinuity::Matched => {
            Ok(SettledControlStreamProof::new(records))
        }
        CompactContinuity::Pending | CompactContinuity::Mismatch => {
            Err(ControlBoundaryError::InvalidControlSource)
        }
    }
}

/// Checks recovery prerequisites using the same compact, permission and interruption gates.
/// # Errors
/// Rejects unresolved controls; callers must supply actual original continuation evidence.
pub fn validate_runtime_recovery_controls(
    records: &[StoredCanonicalSource],
) -> ControlBoundaryResult<()> {
    validate_complete_control_continuity(records).map(|_| ())
}

fn close_final_is_exact(records: &[StoredCanonicalSource]) -> bool {
    if super::close_stream_validation::exact_failure_termination_final_close(records).is_ok() {
        return true;
    }
    if exact_user_termination_final_close(records).is_ok() {
        return true;
    }
    let Some(prefix) = records.get(..records.len().saturating_sub(1)) else {
        return false;
    };
    let Ok(context) = inspect_report_close(prefix) else {
        return false;
    };
    let Some(report_prefix) = prefix.get(..context.position()) else {
        return false;
    };
    let Ok(report_control) = validate_complete_control_continuity(report_prefix) else {
        return false;
    };
    let report = context.evidence();
    let Ok((reporter, _)) = validate_accepted_stage9_reporter(
        report_prefix,
        context.before_state(),
        report.reporter_injection_record_id(),
        report.reporter_return_record_id(),
        report.reporter_judgment_record_id(),
    ) else {
        return false;
    };
    if let Ok(final_prefix_control) = validate_complete_control_continuity(prefix) {
        let proofs =
            CloseStreamProofs::new(report_control.clone(), reporter.clone(), final_prefix_control);
        if exact_final_close(records, &context, &proofs).is_ok() {
            return true;
        }
    }
    exact_non_success_final_close(records, &context, &report_control, &reporter).is_ok()
}

fn pending_interruption(records: &[StoredCanonicalSource]) -> ControlBoundaryResult<bool> {
    let mut pending = None::<String>;
    for (position, record) in records.iter().enumerate() {
        if let Some(interruption_id) = pending.as_deref() {
            if is_terminal_interruption_record(record) {
                pending = None;
                continue;
            }
            let exact_judgment = matches!(
                record.action(),
                Some(PersistedCycleAction::Judgment(action))
                    if action.kind() == JudgmentKind::InterruptReceived
            );
            let exact_relation = record.source().related_source_record_ids()
                == interruption_related_ids(interruption_id, &records[..position])?;
            if exact_judgment && exact_relation {
                pending = None;
                continue;
            }
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        match record.action() {
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::Interruption =>
            {
                let previous = position
                    .checked_sub(1)
                    .and_then(|index| records.get(index))
                    .ok_or(ControlBoundaryError::InvalidControlSource)?;
                if record.source().payload().is_empty()
                    || record.source().related_source_record_ids()
                        != [previous.source().record_id().to_owned()]
                {
                    return Err(ControlBoundaryError::InvalidControlSource);
                }
                pending = Some(record.source().record_id().to_owned());
            }
            Some(PersistedCycleAction::Judgment(action))
                if action.kind() == JudgmentKind::InterruptReceived =>
            {
                return Err(ControlBoundaryError::InvalidControlSource);
            }
            _ => {}
        }
    }
    Ok(pending.is_some())
}

fn checkpoint_from_durable(
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> ControlBoundaryResult<CompactCheckpoint> {
    if !foundation_authority_is_exact(records) {
        return Err(ControlBoundaryError::MissingRecoveryAuthority);
    }
    let last = records.last().ok_or(ControlBoundaryError::MissingCompactCheckpoint)?;
    let approved = if records.iter().any(|record| {
        matches!(
            record.action(),
            Some(PersistedCycleAction::Judgment(action))
                if action.kind() == JudgmentKind::Approved
        )
    }) {
        Some(latest_approved_authority(records)?)
    } else {
        None
    };
    let latest_judgment =
        records.iter().enumerate().rev().find_map(|(position, record)| match record.action() {
            Some(action @ PersistedCycleAction::Judgment(_)) => {
                Some((position, record, action.encode()))
            }
            _ => None,
        });
    let mut authority = Vec::new();
    if let Some(approved) = &approved {
        authority.extend_from_slice(approved.record.source().envelope_hash().as_bytes());
        authority.extend_from_slice(approved.plan.source().envelope_hash().as_bytes());
    } else if let Some(plan) = records.iter().rev().find(|record| is_exact_orchestra_plan(record)) {
        authority.extend_from_slice(plan.source().envelope_hash().as_bytes());
    }
    if let Some((_, judgment, _)) = &latest_judgment {
        authority.extend_from_slice(judgment.source().envelope_hash().as_bytes());
    }
    let execution_binding = latest_judgment.as_ref().and_then(|(position, _, _)| {
        records[position + 1..]
            .iter()
            .rev()
            .find(|record| record.source().kind() == CanonicalSourceKind::RuntimeIdentityBinding)
            .map(|binding| binding.source().envelope_hash())
    });
    let pending = match pending_permission(records)? {
        Some(value) => Some(value.boundary().encode()),
        None => exact_unjudged_return(records)?
            .map(|record| record.source().envelope_hash().as_bytes().to_vec()),
    };
    Ok(CompactCheckpoint::new(
        state,
        approved.as_ref().map(|value| value.authority.approved_scope().as_bytes()),
        (!authority.is_empty()).then_some(authority.as_slice()),
        execution_binding.as_ref().map(|hash| hash.as_bytes().as_slice()),
        pending.as_deref(),
        latest_judgment.as_ref().map(|(_, _, action)| action.as_slice()),
        last.source().record_id(),
    )?)
}

fn exact_compact_pair(
    records: &[StoredCanonicalSource],
    pre_position: usize,
    post_position: usize,
) -> ControlBoundaryResult<bool> {
    if pre_position.checked_add(1) != Some(post_position)
        || post_position.checked_add(1) != Some(records.len())
    {
        return Ok(false);
    }
    let Some(previous_position) = pre_position.checked_sub(1) else {
        return Ok(false);
    };
    let previous = &records[previous_position];
    let pre = &records[pre_position];
    let post = &records[post_position];
    let Some(PersistedCycleAction::Control(pre_action)) = pre.action() else {
        return Ok(false);
    };
    let Some(PersistedCycleAction::Control(post_action)) = post.action() else {
        return Ok(false);
    };
    if pre_action.kind() != PersistedControlKind::PreCompact
        || post_action.kind() != PersistedControlKind::PostCompact
    {
        return Ok(false);
    }
    let before = CompactCheckpoint::decode(pre_action.projection_payload())?;
    let after = CompactCheckpoint::decode(post_action.projection_payload())?;
    let durable_prefix = &records[..pre_position];
    let state = replay_ordered_records(durable_prefix)?;
    let attempt = state.attempt().ok_or(ControlBoundaryError::InvalidControlSource)?;
    let authority = exact_recovery_authority(durable_prefix)?;
    let expected = checkpoint_from_durable(durable_prefix, state)?;
    Ok(pre.source().cycle_id() == post.source().cycle_id()
        && pre.source().stage() == attempt.stage()
        && post.source().stage() == attempt.stage()
        && pre.source().role() == CanonicalRole::Orchestra
        && post.source().role() == CanonicalRole::Orchestra
        && pre.source().kind() == CanonicalSourceKind::RuntimeBoundary
        && post.source().kind() == CanonicalSourceKind::RuntimeBoundary
        && !pre.source().payload().is_empty()
        && !post.source().payload().is_empty()
        && pre.source().source_ref() == post.source().source_ref()
        && pre.source().runtime() == post.source().runtime()
        && is_compact_runtime(pre.source().runtime(), &authority)
        && pre.source().related_source_record_ids() == [previous.source().record_id().to_owned()]
        && post.source().related_source_record_ids() == [pre.source().record_id().to_owned()]
        && before == after
        && before == expected)
}

fn compact_continuity(
    records: &[StoredCanonicalSource],
) -> ControlBoundaryResult<CompactContinuity> {
    let mut pending = None::<(usize, &StoredCanonicalSource, CompactCheckpoint)>;
    let mut latest_completed = None::<(usize, CompactCheckpoint)>;
    for (position, record) in records.iter().enumerate() {
        let control = match record.action() {
            Some(PersistedCycleAction::Control(action)) => Some(action),
            _ => None,
        };
        if pending.is_some() {
            if is_terminal_interruption_record(record) {
                pending = None;
                continue;
            }
            match control.map(ody_domain::canonical_evidence::PersistedControlAction::kind) {
                Some(PersistedControlKind::PostCompact) => {}
                Some(PersistedControlKind::Interruption) => {
                    pending = None;
                    continue;
                }
                _ => return Ok(CompactContinuity::Mismatch),
            }
        }
        let Some(action) = control else { continue };
        match action.kind() {
            PersistedControlKind::PreCompact => {
                let Some(previous) = position.checked_sub(1).and_then(|index| records.get(index))
                else {
                    return Ok(CompactContinuity::Mismatch);
                };
                let checkpoint = CompactCheckpoint::decode(action.projection_payload())?;
                if record.source().payload().is_empty()
                    || record.source().role() != CanonicalRole::Orchestra
                    || record.source().kind() != CanonicalSourceKind::RuntimeBoundary
                    || record.source().related_source_record_ids()
                        != [previous.source().record_id().to_owned()]
                {
                    return Ok(CompactContinuity::Mismatch);
                }
                pending = Some((position, record, checkpoint));
            }
            PersistedControlKind::PostCompact => {
                let Some((pre_position, pre_record, before)) = pending.take() else {
                    return Ok(CompactContinuity::Mismatch);
                };
                let after = CompactCheckpoint::decode(action.projection_payload())?;
                if record.source().payload().is_empty()
                    || record.source().role() != CanonicalRole::Orchestra
                    || record.source().kind() != CanonicalSourceKind::RuntimeBoundary
                    || record.source().source_ref() != pre_record.source().source_ref()
                    || record.source().related_source_record_ids()
                        != [pre_record.source().record_id().to_owned()]
                    || before != after
                {
                    return Ok(CompactContinuity::Mismatch);
                }
                latest_completed = Some((pre_position, before));
            }
            _ => {}
        }
    }
    if let Some((position, checkpoint)) = pending
        .as_ref()
        .map(|(position, _, checkpoint)| (*position, checkpoint))
        .or_else(|| latest_completed.as_ref().map(|(position, checkpoint)| (*position, checkpoint)))
    {
        let state = replay_ordered_records(&records[..position])?;
        let expected = checkpoint_from_durable(&records[..position], state)?;
        if checkpoint != &expected {
            return Ok(CompactContinuity::Mismatch);
        }
    }
    Ok(if pending.is_some() {
        CompactContinuity::Pending
    } else if latest_completed.is_some() {
        CompactContinuity::Matched
    } else {
        CompactContinuity::NotRequired
    })
}

fn latest_pre_compact(
    records: &[StoredCanonicalSource],
) -> ControlBoundaryResult<(usize, &StoredCanonicalSource, CompactCheckpoint)> {
    records
        .iter()
        .enumerate()
        .rev()
        .find_map(|(position, record)| match record.action() {
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::PreCompact =>
            {
                Some(
                    CompactCheckpoint::decode(action.projection_payload())
                        .map(|checkpoint| (position, record, checkpoint)),
                )
            }
            _ => None,
        })
        .ok_or(ControlBoundaryError::MissingCompactCheckpoint)?
        .map_err(Into::into)
}

fn validate_compact_source(
    source: &CanonicalSourceEnvelope,
    cycle_id: &str,
    state: CycleState,
    records: &[StoredCanonicalSource],
    post: bool,
) -> ControlBoundaryResult<()> {
    let attempt = state.attempt().ok_or(ControlBoundaryError::InvalidControlSource)?;
    let recovery = exact_recovery_authority(records)?;
    if source.cycle_id() != cycle_id
        || source.stage() != attempt.stage()
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::RuntimeBoundary
        || source.payload().is_empty()
        || !is_compact_runtime(source.runtime(), &recovery)
        || (!post
            && source.related_source_record_ids()
                != [records
                    .last()
                    .ok_or(ControlBoundaryError::MissingCompactCheckpoint)?
                    .source()
                    .record_id()
                    .to_owned()])
    {
        return Err(ControlBoundaryError::InvalidControlSource);
    }
    Ok(())
}

fn is_compact_runtime(runtime: &RuntimeProvenance, authority: &RecoveryAuthority) -> bool {
    runtime.runtime_session_ref().value() == Some(authority.runtime_session_id())
        && runtime.runtime_turn_ref().value().is_some()
        && matches!(runtime.logical_agent_id(), ProvenanceRef::Unavailable)
        && matches!(runtime.runtime_agent_id(), ProvenanceRef::Unavailable)
        && matches!(runtime.parent_logical_agent_id(), ProvenanceRef::NotApplicable)
}

fn recovery_integrity(
    records: &[StoredCanonicalSource],
    state: CycleState,
    observed: &RecoveryAuthority,
) -> Result<(RecoveryIntegrity, bool, bool), RecoveryFailure> {
    let has_authority = records.iter().any(|record| {
        matches!(
            record.action(),
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::CycleAuthority
        )
    });
    let authority = exact_recovery_authority(records).map_err(|_| {
        if has_authority { RecoveryFailure::Ambiguous } else { RecoveryFailure::Missing }
    })?;
    let delegated =
        delegated_recovery_status(records, state).map_err(|_| RecoveryFailure::Ambiguous)?;
    if &authority != observed
        || !foundation_chain_is_exact(records)
        || !lineage_is_ordered(records)
        || !identity_stream_matches(records, &authority)
    {
        return Err(RecoveryFailure::Ambiguous);
    }
    Ok((RecoveryIntegrity::Exact, delegated.unjudged_return, delegated.active_subagent_wait))
}

pub(crate) fn exact_recovery_authority(
    records: &[StoredCanonicalSource],
) -> ControlBoundaryResult<RecoveryAuthority> {
    let memo = super::delegated_lifecycle_service::DelegatedValidationMemoFrame::enter(records);
    memo.recovery_authority(|| exact_recovery_authority_uncached(records))
}

fn exact_recovery_authority_uncached(
    records: &[StoredCanonicalSource],
) -> ControlBoundaryResult<RecoveryAuthority> {
    let Some(record) = records.first() else {
        return Err(ControlBoundaryError::MissingRecoveryAuthority);
    };
    let Some(PersistedCycleAction::Control(action)) = record.action() else {
        return Err(ControlBoundaryError::MissingRecoveryAuthority);
    };
    let mut value = RecoveryAuthority::decode(action.projection_payload())?;
    if action.kind() != PersistedControlKind::CycleAuthority
        || record.order().get() != 1
        || !exact_authority_record(record, &value)
    {
        return Err(ControlBoundaryError::MissingRecoveryAuthority);
    }
    for (position, record) in records.iter().enumerate().skip(1) {
        let next = match record.action() {
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::CycleAuthority =>
            {
                Some(RecoveryAuthority::decode(action.projection_payload())?)
            }
            Some(PersistedCycleAction::Judgment(action))
                if action.kind() == JudgmentKind::UserTerminated =>
            {
                user_termination_authority(records, position, record, &value)
            }
            Some(PersistedCycleAction::WaitResume(resume))
                if resume.reason() == WaitReason::UserClarification =>
            {
                runtime_handoff_authority(records, position, record, &value)
            }
            None => runtime_handoff_authority(records, position, record, &value),
            _ => None,
        };
        if let Some(next) = next {
            if !exact_authority_transition_record(records, position, record, &value, &next) {
                return Err(ControlBoundaryError::MissingRecoveryAuthority);
            }
            value = next;
        }
    }
    Ok(value)
}

fn runtime_handoff_authority(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
    previous: &RecoveryAuthority,
) -> Option<RecoveryAuthority> {
    let source = record.source();
    if source.role() != CanonicalRole::User
        || source.kind() != CanonicalSourceKind::UserBoundary
        || !stored_formal_owner_source_is_exact(records, position)
    {
        return None;
    }
    if !incoming_formal_root_pair_is_new(&records[..position], source) {
        return None;
    }
    let session = source.runtime().runtime_session_ref().value()?;
    if session == previous.runtime_session_id() {
        return (record.action().is_none() && stored_recovery_source_is_exact(records, position))
            .then(|| previous.clone());
    }
    RecoveryAuthority::new(previous.repository_root(), session, previous.root_logical_agent_id())
        .ok()
}

fn incoming_formal_root_pair_is_new(
    prefix: &[StoredCanonicalSource],
    source: &CanonicalSourceEnvelope,
) -> bool {
    let Some(incoming_session) = source.runtime().runtime_session_ref().value() else {
        return false;
    };
    let Some(incoming_turn) = source.runtime().runtime_turn_ref().value() else {
        return false;
    };
    let latest = prefix.iter().enumerate().rev().find_map(|(position, record)| {
        let source_is_exact = if position == 0 {
            matches!(
                record.action(),
                Some(PersistedCycleAction::Control(action))
                    if action.kind() == PersistedControlKind::CycleAuthority
                        && RecoveryAuthority::decode(action.projection_payload())
                            .is_ok_and(|authority| exact_authority_record(record, &authority))
            )
        } else {
            current_formal_root_record_is_exact(prefix, position)
        };
        if !source_is_exact {
            return None;
        }
        Some((
            record.source().runtime().runtime_session_ref().value()?,
            record.source().runtime().runtime_turn_ref().value()?,
        ))
    });
    latest.is_some_and(|(latest_session, latest_turn)| {
        latest_session != incoming_session || latest_turn != incoming_turn
    })
}

fn incoming_plan_decision_authority(
    records: &[StoredCanonicalSource],
    source: &CanonicalSourceEnvelope,
    previous: &RecoveryAuthority,
) -> Option<RecoveryAuthority> {
    let session = source.runtime().runtime_session_ref().value()?;
    if session != previous.runtime_session_id()
        || !incoming_plan_decision_source_is_exact(records, source)
    {
        return None;
    }
    Some(previous.clone())
}

fn incoming_clarification_authority(
    records: &[StoredCanonicalSource],
    source: &CanonicalSourceEnvelope,
    previous: &RecoveryAuthority,
) -> Option<RecoveryAuthority> {
    let session = source.runtime().runtime_session_ref().value()?;
    if session != previous.runtime_session_id()
        || incoming_runtime_handoff_source_is_exact(records, source)
    {
        return None;
    }
    Some(previous.clone())
}

fn user_termination_authority(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
    previous: &RecoveryAuthority,
) -> Option<RecoveryAuthority> {
    let session = record
        .source()
        .runtime()
        .runtime_session_ref()
        .value()
        .filter(|session| *session != previous.runtime_session_id())?;
    let next = RecoveryAuthority::new(
        previous.repository_root(),
        session,
        previous.root_logical_agent_id(),
    )
    .ok()?;
    exact_user_termination_authority_record(records, position, record, previous, &next)
        .then_some(next)
}

/// Returns whether one stored actionless marked user boundary is a durable formal-owner handoff.
///
/// The provider event, marker, runtime identities, cycle user, and direct predecessor remain
/// required; a new formal-root pair does not need a second synthetic user row.
#[must_use]
pub fn active_formal_owner_record_is_exact(
    records: &[StoredCanonicalSource],
    position: usize,
) -> bool {
    let Some(record) = records.get(position) else { return false };
    record.action().is_none() && stored_formal_owner_source_is_exact(records, position)
}

/// Returns whether one stored user boundary is an exact formal-owner handoff.
///
/// Active and waiting handoffs are actionless. An eligible blocked-state handoff is actionless
/// when authority is unchanged and carries the typed authority action only across sessions.
#[must_use]
pub fn formal_owner_handoff_record_is_exact(
    records: &[StoredCanonicalSource],
    position: usize,
) -> bool {
    let Some(record) = records.get(position) else {
        return false;
    };
    let Some(prefix) = records.get(..position) else {
        return false;
    };
    if !stored_formal_owner_source_is_exact(records, position) {
        return false;
    }
    if record.action().is_none() {
        return true;
    }
    let Some(PersistedCycleAction::Control(action)) = record.action() else {
        return false;
    };
    if action.kind() != PersistedControlKind::CycleAuthority {
        return false;
    }
    let Ok(previous) = exact_recovery_authority(prefix) else {
        return false;
    };
    let Ok(next) = RecoveryAuthority::decode(action.projection_payload()) else {
        return false;
    };
    exact_runtime_handoff_record(records, position, record, &previous, &next)
}

#[derive(Clone, Copy)]
enum FormalOwnerPromptGrammar {
    PlanDecision,
    Recovery,
    AutomaticContinuation,
    StoredCompatibility,
    StoredRecovery,
    StoredAutomaticContinuation,
}

fn incoming_plan_decision_source_is_exact(
    prefix: &[StoredCanonicalSource],
    source: &CanonicalSourceEnvelope,
) -> bool {
    formal_owner_source_is_exact(prefix, source, FormalOwnerPromptGrammar::PlanDecision)
}

fn incoming_runtime_handoff_source_is_exact(
    prefix: &[StoredCanonicalSource],
    source: &CanonicalSourceEnvelope,
) -> bool {
    formal_owner_source_is_exact(prefix, source, FormalOwnerPromptGrammar::Recovery)
        || formal_owner_source_is_exact(
            prefix,
            source,
            FormalOwnerPromptGrammar::AutomaticContinuation,
        )
}

fn stored_runtime_handoff_source_is_exact(
    prefix: &[StoredCanonicalSource],
    source: &CanonicalSourceEnvelope,
) -> bool {
    formal_owner_source_is_exact(prefix, source, FormalOwnerPromptGrammar::StoredRecovery)
        || formal_owner_source_is_exact(prefix, source, FormalOwnerPromptGrammar::StoredAutomaticContinuation)
}

/// Returns whether one stored user boundary carries the exact recovery prompt provenance.
#[must_use]
pub fn stored_recovery_source_is_exact(records: &[StoredCanonicalSource], position: usize) -> bool {
    let Some(record) = records.get(position) else {
        return false;
    };
    let Some(prefix) = records.get(..position) else {
        return false;
    };
    formal_owner_source_is_exact(prefix, record.source(), FormalOwnerPromptGrammar::StoredRecovery)
}

/// Returns whether a manual or automatic runtime handoff has the exact state-appropriate action.
#[must_use]
pub fn recovery_handoff_record_is_exact(
    records: &[StoredCanonicalSource],
    position: usize,
) -> bool {
    let Some(record) = records.get(position) else {
        return false;
    };
    let Some(prefix) = records.get(..position) else {
        return false;
    };
    if !stored_runtime_handoff_source_is_exact(prefix, record.source()) {
        return false;
    }
    let Ok(previous) = exact_recovery_authority(prefix) else {
        return false;
    };
    let next = match record.action() {
        Some(PersistedCycleAction::Control(action))
            if action.kind() == PersistedControlKind::CycleAuthority =>
        {
            RecoveryAuthority::decode(action.projection_payload()).ok()
        }
        None => runtime_handoff_authority(records, position, record, &previous),
        _ => None,
    };
    next.is_some_and(|next| {
        exact_runtime_handoff_record(records, position, record, &previous, &next)
    })
}

/// Returns whether one already-stored non-first user boundary has exact formal-owner provenance.
///
/// Stored append-only streams may contain the former start/continue handoff grammar. This
/// compatibility is read-only: new plan decisions and runtime handoffs use separate validators.
#[must_use]
pub fn stored_formal_owner_source_is_exact(
    records: &[StoredCanonicalSource],
    position: usize,
) -> bool {
    let Some(record) = records.get(position) else {
        return false;
    };
    let Some(prefix) = records.get(..position) else {
        return false;
    };
    formal_owner_source_is_exact(
        prefix,
        record.source(),
        FormalOwnerPromptGrammar::StoredCompatibility,
    )
}

/// Selects the current root boundary, including an exact same-session continuation.
/// Marker-specific source predicates remain separate from automatic handoffs.
#[must_use]
pub fn current_formal_root_record_is_exact(
    records: &[StoredCanonicalSource],
    position: usize,
) -> bool {
    records.get(position).is_some_and(|record| {
        user_continuation_record_is_exact(record, &records[..position])
            || root_turn_recovery::record_is_exact(record, &records[..position])
            || stored_formal_owner_source_is_exact(records, position)
    })
}

fn formal_owner_source_is_exact(
    prefix: &[StoredCanonicalSource],
    source: &CanonicalSourceEnvelope,
    grammar: FormalOwnerPromptGrammar,
) -> bool {
    use ody_domain::cycle_prompt::{CURRENT, STORED_PROFILES};
    match grammar {
        FormalOwnerPromptGrammar::StoredCompatibility
        | FormalOwnerPromptGrammar::StoredRecovery
        | FormalOwnerPromptGrammar::StoredAutomaticContinuation => [CURRENT].into_iter()
            .chain(STORED_PROFILES)
            .any(|markers| formal_owner_source_with_markers(prefix, source, grammar, markers)),
        _ => formal_owner_source_with_markers(prefix, source, grammar, CURRENT),
    }
}

fn formal_owner_source_with_markers(
    prefix: &[StoredCanonicalSource],
    source: &CanonicalSourceEnvelope,
    grammar: FormalOwnerPromptGrammar,
    markers: ody_domain::cycle_prompt::PromptMarkers,
) -> bool {
    use ody_domain::cycle_prompt::Action;
    // Reject unrelated records before parsing their potentially large code/return payloads.
    // These are the same mandatory owner predicates checked below, not a new authority rule.
    if source.role() != CanonicalRole::User
        || source.kind() != CanonicalSourceKind::UserBoundary
    {
        return false;
    }
    let Some(predecessor) = prefix.last() else { return false };
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(source.payload()) else {
        return false;
    };
    let Some(payload) = payload.as_object() else { return false };
    let session_id = payload.get("session_id").and_then(serde_json::Value::as_str);
    let turn_id = payload.get("turn_id").and_then(serde_json::Value::as_str);
    let Some(prompt) = payload.get("prompt").and_then(serde_json::Value::as_str) else {
        return false;
    };
    let stored = matches!(grammar, FormalOwnerPromptGrammar::StoredCompatibility
        | FormalOwnerPromptGrammar::StoredRecovery | FormalOwnerPromptGrammar::StoredAutomaticContinuation);
    let matches_command = |action| if stored { markers.stored_only(prompt, action) }
        else { markers.only(prompt, action) };
    let exact_recovery = exact_nonblank_text(prompt) && matches_command(Action::Recover);
    let exact_plan_decision = exact_nonblank_text(prompt) && matches_command(Action::Continue);
    // Automatic handoff retains the first actual root prompt from a different session.
    // Its identity is derived from that raw input; plain text alone grants no authority.
    let exact_automatic =
        crate::ports::canonical_evidence_store::exact_automatic_runtime_handoff_with_markers(source, markers, stored)
            && !prefix.iter().any(|record| {
                record
                    .source()
                    .runtime()
                    .runtime_agent_id()
                    .value()
                    .is_some_and(|agent| Some(agent) == session_id)
            })
            && prefix
                .iter()
                .rev()
                .find(|record| {
                    record.source().role() == CanonicalRole::User
                        && record.source().kind() == CanonicalSourceKind::UserBoundary
                })
                .is_some_and(|previous| {
                    previous.source().runtime().runtime_session_ref().value() != session_id
                });
    let prompt_matches = match grammar {
        FormalOwnerPromptGrammar::PlanDecision => exact_plan_decision,
        FormalOwnerPromptGrammar::Recovery | FormalOwnerPromptGrammar::StoredRecovery => exact_recovery,
        FormalOwnerPromptGrammar::AutomaticContinuation | FormalOwnerPromptGrammar::StoredAutomaticContinuation => exact_automatic,
        FormalOwnerPromptGrammar::StoredCompatibility => {
            exact_recovery
                || exact_automatic
                || (exact_nonblank_text(prompt)
                    && (matches_command(Action::Start) || matches_command(Action::Continue)))
        }
    };
    let lineage_matches = match grammar {
        FormalOwnerPromptGrammar::PlanDecision => plan_decision_lineage_is_exact(prefix, source),
        FormalOwnerPromptGrammar::Recovery | FormalOwnerPromptGrammar::AutomaticContinuation
        | FormalOwnerPromptGrammar::StoredRecovery | FormalOwnerPromptGrammar::StoredAutomaticContinuation => {
            source.related_source_record_ids() == [predecessor.source().record_id().to_owned()]
        }
        FormalOwnerPromptGrammar::StoredCompatibility
            if exact_plan_decision && source.related_source_record_ids().len() == 2 =>
        {
            plan_decision_lineage_is_exact(prefix, source)
        }
        FormalOwnerPromptGrammar::StoredCompatibility => {
            source.related_source_record_ids() == [predecessor.source().record_id().to_owned()]
        }
    };
    payload.get("hook_event_name").and_then(serde_json::Value::as_str)
            == Some("UserPromptSubmit")
        && session_id.is_some_and(exact_nonblank_text)
        && turn_id.is_some_and(exact_nonblank_text)
        && prompt_matches
        && session_id == source.runtime().runtime_session_ref().value()
        && turn_id == source.runtime().runtime_turn_ref().value()
        && matches!(source.runtime().runtime_agent_id(), ProvenanceRef::NotApplicable)
        && matches!(source.runtime().parent_logical_agent_id(), ProvenanceRef::NotApplicable)
        && lineage_matches
        && is_cycle_user(source.runtime(), prefix)
}

fn plan_decision_lineage_is_exact(
    prefix: &[StoredCanonicalSource],
    source: &CanonicalSourceEnvelope,
) -> bool {
    let [wait_id, plan_id] = source.related_source_record_ids() else {
        return false;
    };
    let Some(wait) = latest_stage3_wait_before_settled_suffix(prefix) else {
        return false;
    };
    if wait.source().record_id() != wait_id {
        return false;
    }
    let Some(plan) = prefix.iter().find(|record| record.source().record_id() == plan_id) else {
        return false;
    };
    wait.source().related_source_record_ids() == [plan_id.to_owned()]
        && is_exact_orchestra_plan(plan)
        && plan.before_state() == wait.before_state()
}

fn exact_nonblank_text(value: &str) -> bool {
    !value.trim().is_empty() && !value.contains('\0')
}

fn is_terminal_interruption_record(record: &StoredCanonicalSource) -> bool {
    matches!(
        record.action(),
        Some(PersistedCycleAction::Judgment(action))
            if action.kind().is_termination()
                && action.next() == NextDecision::FinalClose
    ) && record.source().kind() == CanonicalSourceKind::FinalClose
}

fn identity_stream_matches(
    records: &[StoredCanonicalSource],
    expected_active: &RecoveryAuthority,
) -> bool {
    let cycle_user = records
        .iter()
        .find(|record| {
            record.source().stage() == CanonicalStage::UserRequest
                && record.source().role() == CanonicalRole::User
                && record.source().kind() == CanonicalSourceKind::UserBoundary
        })
        .and_then(|record| record.source().runtime().logical_agent_id().value());
    let mut active = None::<RecoveryAuthority>;
    for (position, record) in records.iter().enumerate() {
        let next = match record.action() {
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::CycleAuthority =>
            {
                RecoveryAuthority::decode(action.projection_payload()).ok()
            }
            Some(PersistedCycleAction::Judgment(action))
                if action.kind() == JudgmentKind::UserTerminated =>
            {
                active
                    .as_ref()
                    .and_then(|value| user_termination_authority(records, position, record, value))
            }
            Some(PersistedCycleAction::WaitResume(resume))
                if resume.reason() == WaitReason::UserClarification =>
            {
                active
                    .as_ref()
                    .and_then(|value| runtime_handoff_authority(records, position, record, value))
            }
            None => active
                .as_ref()
                .and_then(|value| runtime_handoff_authority(records, position, record, value)),
            _ => None,
        };
        if let Some(next) = next {
            let exact = match &active {
                None => position == 0 && exact_authority_record(record, &next),
                Some(previous) => {
                    exact_authority_transition_record(records, position, record, previous, &next)
                }
            };
            if !exact {
                return false;
            }
            active = Some(next);
        }
        let Some(authority) = active.as_ref() else {
            return false;
        };
        if root_turn_recovery::is_record(record)
            && !root_turn_recovery::record_matches_authority(record, &records[..position], authority)
        {
            return false;
        }
        if matches!(record.action(), Some(PersistedCycleAction::Control(action))
            if action.kind() == PersistedControlKind::UserContinuation)
            && !user_continuation::record_matches_authority(record, &records[..position], authority)
        {
            return false;
        }
        let Some(record_authority) = identity_authority_for_record(records, position, authority)
        else {
            return false;
        };
        let runtime = record.source().runtime();
        let identity_matches = match record.source().role() {
            CanonicalRole::User => {
                is_exact_user_runtime(runtime, &record_authority)
                    && cycle_user.is_some_and(|cycle_user| {
                        runtime.logical_agent_id().value() == Some(cycle_user)
                    })
            }
            CanonicalRole::Orchestra
                if matches!(record.action(), Some(PersistedCycleAction::DelegatedDispatch(_))) =>
            {
                is_exact_root_provenance(runtime, &record_authority)
            }
            CanonicalRole::Orchestra
                if matches!(
                    record.action(),
                    Some(PersistedCycleAction::Control(control))
                        if control.kind() == PersistedControlKind::PostJudgmentRecovery
                            || control.kind() == PersistedControlKind::RootTurnRecovery
                            || control.kind() == PersistedControlKind::DelegatedFollowup
                            || control.kind() == PersistedControlKind::DelegationRecovery
                            || control.kind() == PersistedControlKind::RuntimeRecovery
                            || control.kind() == PersistedControlKind::VerificationInputReview
                            || control.kind() == PersistedControlKind::DelegatedRestriction
                            || control.kind() == PersistedControlKind::OperationalFailureReview
                ) =>
            {
                is_exact_root_provenance(runtime, &record_authority)
            }
            CanonicalRole::Orchestra
                if record.source().kind() == CanonicalSourceKind::RuntimeBoundary =>
            {
                exact_session_authority_record(record, &record_authority)
                    || is_compact_runtime(runtime, &record_authority)
            }
            CanonicalRole::Orchestra => is_exact_root_provenance(runtime, &record_authority),
            _ => {
                runtime.runtime_agent_id().value().is_some()
                    && runtime.parent_logical_agent_id().value()
                        == Some(record_authority.root_logical_agent_id())
            }
        };
        if !identity_matches {
            return false;
        }
    }
    active.as_ref() == Some(expected_active)
}

fn identity_authority_for_record(
    records: &[StoredCanonicalSource],
    position: usize,
    active: &RecoveryAuthority,
) -> Option<RecoveryAuthority> {
    let record = records.get(position)?;
    let runtime_session = record.source().runtime().runtime_session_ref().value()?;
    if runtime_session == active.runtime_session_id() {
        return Some(active.clone());
    }
    if let Some(data) = super::delegated_lifecycle_service::followup::decode(record).ok().flatten()
        && let ody_domain::canonical_delegation::followup::DelegatedFollowupEvent::Post {
            pre_id,
            ..
        } = data.event
    {
        let pre_position =
            records[..position].iter().position(|r| r.source().record_id() == pre_id)?;
        let pre = &records[pre_position];
        if pre.source().runtime() != record.source().runtime() {
            return None;
        }
        // The original Pre already passed the authority check at its own position.
        return RecoveryAuthority::new(
            active.repository_root(),
            runtime_session,
            active.root_logical_agent_id(),
        )
        .ok()
        .filter(|owner| is_exact_root_provenance(pre.source().runtime(), owner));
    }
    let injection = retained_dispatch_injection(records, position, record)?;
    if runtime_session != injection.expected_runtime_session_id()
        || injection.expected_logical_parent_id() != active.root_logical_agent_id()
    {
        return None;
    }
    RecoveryAuthority::new(
        active.repository_root(),
        injection.expected_runtime_session_id(),
        active.root_logical_agent_id(),
    )
    .ok()
}

fn retained_dispatch_injection(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
) -> Option<CompleteDelegatedInjection> {
    let prefix = records.get(..position)?;
    let related = record.source().related_source_record_ids();
    let injection_record_id = match record.action() {
        Some(PersistedCycleAction::Control(control))
            if control.kind() == PersistedControlKind::RuntimeRecovery =>
        {
            let data = super::runtime_recovery_service::decode(record).ok().flatten()?;
            use ody_domain::canonical_recovery::runtime::RuntimeRecoveryEvent;
            let injection_id = match data.event {
                RuntimeRecoveryEvent::NonExecutionProof(proof) => proof.injection_id,
                RuntimeRecoveryEvent::ReturnProof(proof) => proof.injection_id,
                RuntimeRecoveryEvent::ExecutionEndProof(proof) => proof.injection_id,
                RuntimeRecoveryEvent::InterruptedTurn(observation) => observation.injection_id,
                RuntimeRecoveryEvent::RootReview(_) => return None,
            };
            return prefix
                .iter()
                .find(|r| {
                    r.source().record_id() == injection_id
                        && r.source().kind() == CanonicalSourceKind::InjectionBundle
                })
                .and_then(|r| CompleteDelegatedInjection::decode(r.source().payload()).ok());
        }
        Some(PersistedCycleAction::Control(control))
            if control.kind() == PersistedControlKind::DelegatedFollowup =>
        {
            let data =
                super::delegated_lifecycle_service::followup::decode(record).ok().flatten()?;
            return prefix
                .iter()
                .find(|r| {
                    r.source().record_id() == data.injection_id
                        && r.source().kind() == CanonicalSourceKind::InjectionBundle
                })
                .and_then(|r| CompleteDelegatedInjection::decode(r.source().payload()).ok());
        }
        Some(PersistedCycleAction::DelegatedDispatch(action))
            if action.boundary().phase() == DelegatedDispatchPhase::PreToolUse =>
        {
            let injection_record_id = related.first()?;
            injection_record_id.as_str()
        }
        Some(PersistedCycleAction::DelegatedDispatch(action))
            if action.boundary().phase() == DelegatedDispatchPhase::PostToolUse =>
        {
            let [pre_record_id] = related else { return None };
            let pre =
                prefix.iter().find(|candidate| candidate.source().record_id() == pre_record_id)?;
            let injection_record_id = pre.source().related_source_record_ids().first()?;
            injection_record_id.as_str()
        }
        Some(
            PersistedCycleAction::DelegatedRuntimeStart(_)
            | PersistedCycleAction::DelegatedEarlyStop(_),
        )
        | None
            if matches!(
                record.source().kind(),
                CanonicalSourceKind::RuntimeIdentityBinding | CanonicalSourceKind::AgentReturn
            ) || matches!(
                record.action(),
                Some(
                    PersistedCycleAction::DelegatedRuntimeStart(_)
                        | PersistedCycleAction::DelegatedEarlyStop(_)
                )
            ) =>
        {
            let [injection_record_id, _] = related else { return None };
            injection_record_id.as_str()
        }
        _ => return None,
    };
    let injection_record = prefix.iter().find(|candidate| {
        candidate.source().record_id() == injection_record_id
            && candidate.source().kind() == CanonicalSourceKind::InjectionBundle
    })?;
    CompleteDelegatedInjection::decode(injection_record.source().payload()).ok()
}

fn is_exact_user_runtime(runtime: &RuntimeProvenance, authority: &RecoveryAuthority) -> bool {
    runtime.runtime_session_ref().value() == Some(authority.runtime_session_id())
        && runtime.runtime_turn_ref().value().is_some()
        && runtime.logical_agent_id().value().is_some()
        && matches!(runtime.runtime_agent_id(), ProvenanceRef::NotApplicable)
        && matches!(runtime.parent_logical_agent_id(), ProvenanceRef::NotApplicable)
}

fn is_exact_session_runtime(runtime: &RuntimeProvenance, authority: &RecoveryAuthority) -> bool {
    runtime.runtime_session_ref().value() == Some(authority.runtime_session_id())
        && matches!(runtime.runtime_turn_ref(), ProvenanceRef::NotApplicable)
        && runtime.logical_agent_id().value() == Some(authority.root_logical_agent_id())
        && matches!(runtime.runtime_agent_id(), ProvenanceRef::NotApplicable)
        && matches!(runtime.parent_logical_agent_id(), ProvenanceRef::NotApplicable)
}

fn exact_authority_record(record: &StoredCanonicalSource, authority: &RecoveryAuthority) -> bool {
    let producer_matches = match (record.source().role(), record.source().kind()) {
        (CanonicalRole::User, CanonicalSourceKind::UserBoundary) => {
            is_exact_user_runtime(record.source().runtime(), authority)
        }
        (CanonicalRole::Orchestra, CanonicalSourceKind::RuntimeBoundary) => {
            is_exact_session_runtime(record.source().runtime(), authority)
        }
        _ => false,
    };
    matches!(
        record.action(),
        Some(PersistedCycleAction::Control(action))
            if action.kind() == PersistedControlKind::CycleAuthority
                && RecoveryAuthority::decode(action.projection_payload())
                    .is_ok_and(|stored| stored == authority.clone())
    ) && record.source().stage() == CanonicalStage::UserRequest
        && !record.source().payload().is_empty()
        && record.source().related_source_record_ids().is_empty()
        && producer_matches
}

fn exact_runtime_handoff_record(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
    previous: &RecoveryAuthority,
    next: &RecoveryAuthority,
) -> bool {
    let Some(prefix) = records.get(..position) else {
        return false;
    };
    let Ok(state) = replay_ordered_records(prefix) else {
        return false;
    };
    let same_session = previous.runtime_session_id() == next.runtime_session_id();
    let action_matches = match state.view() {
        CycleStateView::Active(_) | CycleStateView::ReportCloseOperations(_) => {
            record.action().is_none()
        }
        CycleStateView::Waiting { reason: WaitReason::UserApproval, .. } => {
            record.action().is_none()
        }
        CycleStateView::Waiting { reason: WaitReason::UserClarification, .. }
            if stored_runtime_handoff_source_is_exact(prefix, record.source()) =>
        {
            record.action().is_none()
        }
        CycleStateView::Waiting { reason: WaitReason::UserClarification, .. } => {
            matches!(
                record.action(),
                Some(PersistedCycleAction::WaitResume(resume))
                    if resume.reason() == WaitReason::UserClarification
            ) && formal_owner_source_is_exact(
                prefix,
                record.source(),
                FormalOwnerPromptGrammar::StoredCompatibility,
            )
        }
        CycleStateView::Blocked(_) if same_session => record.action().is_none(),
        _ => record.action().is_some(),
    };
    let authority_matches = previous.repository_root() == next.repository_root()
        && previous.root_logical_agent_id() == next.root_logical_agent_id()
        && incoming_formal_root_pair_is_new(prefix, record.source())
        && if same_session {
            previous == next
                && record.action().is_none()
                && stored_recovery_source_is_exact(records, position)
        } else {
            previous.runtime_session_id() != next.runtime_session_id()
        };
    runtime_handoff_stage(prefix, state) == Some(record.source().stage())
        && action_matches
        && stored_formal_owner_source_is_exact(records, position)
        && authority_matches
        && record.source().role() == CanonicalRole::User
        && record.source().kind() == CanonicalSourceKind::UserBoundary
        && !record.source().payload().is_empty()
        && is_exact_user_runtime(record.source().runtime(), next)
        && is_cycle_user(record.source().runtime(), prefix)
}

fn exact_authority_transition_record(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
    previous: &RecoveryAuthority,
    next: &RecoveryAuthority,
) -> bool {
    exact_runtime_handoff_record(records, position, record, previous, next)
        || exact_user_termination_authority_record(records, position, record, previous, next)
}

fn exact_user_termination_authority_record(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
    previous: &RecoveryAuthority,
    next: &RecoveryAuthority,
) -> bool {
    let Some(prefix) = records.get(..position) else { return false };
    let Some(PersistedCycleAction::Judgment(action)) = record.action() else { return false };
    let Ok(state) = replay_ordered_records(prefix) else { return false };
    let Ok(evidence) = UserTerminationEvidenceV1::decode(record.source().payload()) else {
        return false;
    };
    action.kind() == JudgmentKind::UserTerminated
        && previous.repository_root() == next.repository_root()
        && previous.root_logical_agent_id() == next.root_logical_agent_id()
        && previous.runtime_session_id() != next.runtime_session_id()
        && record.source().runtime().runtime_session_ref().value()
            == Some(next.runtime_session_id())
        && validate_user_termination_source(prefix, state, record.source(), &evidence).is_ok()
}

fn runtime_handoff_stage(
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> Option<CanonicalStage> {
    let attempt = state.attempt()?;
    if matches!(state.view(), CycleStateView::Active(_)) {
        if !stage_uses_delegated_lifecycle(attempt.stage()) {
            return Some(attempt.stage());
        }
        return matches!(
            DelegatedLifecycleService::project_snapshot(records, state),
            Ok(DurableDelegatedLifecycleView::AwaitingInjection(_)
                | DurableDelegatedLifecycleView::DispatchReserved(_)
                | DurableDelegatedLifecycleView::DispatchPreObserved(_)
                | DurableDelegatedLifecycleView::RuntimeStartedAwaitingPost(_)
                | DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(_)
                | DurableDelegatedLifecycleView::DispatchPostObserved(_)
                | DurableDelegatedLifecycleView::RuntimeBound(_)
                | DurableDelegatedLifecycleView::FollowupPending(_)
                | DurableDelegatedLifecycleView::ResultReceivedUnjudged(_))
        )
        .then_some(attempt.stage());
    }
    if matches!(state.view(), CycleStateView::ReportCloseOperations(_)) {
        return Some(attempt.stage());
    }
    if let CycleStateView::Waiting { reason, resume_at, .. } = state.view()
        && matches!(reason, WaitReason::UserApproval | WaitReason::UserClarification)
    {
        return Some(resume_at);
    }
    if attempt.stage() == CanonicalStage::ImplementationPlanning
        && stage4_timeout_correction_handoff_is_eligible(records, state)
    {
        return Some(CanonicalStage::ImplementationPlanning);
    }
    (matches!(state.view(), CycleStateView::Blocked(_))
        && delegated_recovery_status(records, state)
            .is_ok_and(|status| !status.unjudged_return && !status.active_subagent_wait))
    .then_some(attempt.stage())
}

fn stage_uses_delegated_lifecycle(stage: CanonicalStage) -> bool {
    matches!(
        stage,
        CanonicalStage::ImplementationPlanning
            | CanonicalStage::Implementation
            | CanonicalStage::Review
            | CanonicalStage::Correction
            | CanonicalStage::Verification
            | CanonicalStage::ReportClose
    )
}

fn exact_session_authority_record(
    record: &StoredCanonicalSource,
    authority: &RecoveryAuthority,
) -> bool {
    record.source().role() == CanonicalRole::Orchestra
        && record.source().kind() == CanonicalSourceKind::RuntimeBoundary
        && exact_authority_record(record, authority)
}

fn is_cycle_user(runtime: &RuntimeProvenance, records: &[StoredCanonicalSource]) -> bool {
    records
        .iter()
        .find(|request| {
            request.source().stage() == CanonicalStage::UserRequest
                && request.source().role() == CanonicalRole::User
                && request.source().kind() == CanonicalSourceKind::UserBoundary
        })
        .is_some_and(|request| {
            request.source().runtime().logical_agent_id() == runtime.logical_agent_id()
        })
}

fn is_exact_root_provenance(runtime: &RuntimeProvenance, authority: &RecoveryAuthority) -> bool {
    runtime.runtime_session_ref().value() == Some(authority.runtime_session_id())
        && runtime.runtime_turn_ref().value().is_some()
        && runtime.logical_agent_id().value() == Some(authority.root_logical_agent_id())
        && matches!(runtime.runtime_agent_id(), ProvenanceRef::Unavailable)
        && matches!(runtime.parent_logical_agent_id(), ProvenanceRef::NotApplicable)
}

fn lineage_is_ordered(records: &[StoredCanonicalSource]) -> bool {
    records.iter().enumerate().all(|(position, record)| {
        record.source().related_source_record_ids().iter().all(|related| {
            records[..position].iter().any(|candidate| candidate.source().record_id() == related)
        })
    })
}

fn stage3_plan_wait_is_exact(record: &StoredCanonicalSource) -> bool {
    matches!(
        record.action(),
        Some(PersistedCycleAction::Judgment(action))
            if action.kind() == JudgmentKind::PlanReadyForApproval
                && action.next()
                    == (NextDecision::Wait {
                        reason: WaitReason::UserApproval,
                        resume_at: CanonicalStage::UserApproval,
                    })
    ) && record.source().stage() == CanonicalStage::OrchestraPlan
        && record.source().role() == CanonicalRole::Orchestra
        && record.source().kind() == CanonicalSourceKind::OrchestraJudgment
}

fn clarification_wait_is_exact(record: &StoredCanonicalSource) -> bool {
    matches!(
        record.action(),
        Some(PersistedCycleAction::Judgment(action))
            if action.kind() == JudgmentKind::ClarificationRequired
                && matches!(
                    action.next(),
                    NextDecision::Wait {
                        reason: WaitReason::UserClarification,
                        ..
                    }
                )
    ) && record.source().role() == CanonicalRole::Orchestra
        && record.source().kind() == CanonicalSourceKind::OrchestraJudgment
}

fn clarification_response_subject_is_exact(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
) -> bool {
    matches!(
        record.action(),
        Some(PersistedCycleAction::WaitResume(resume))
            if resume.reason() == WaitReason::UserClarification
    ) && clarification_resume_foundation_is_exact(records, position, record)
}

/// Checks a stored clarification response against its wait and cycle-user authority.
#[must_use]
pub fn clarification_response_record_is_exact(
    records: &[StoredCanonicalSource],
    position: usize,
) -> bool {
    let Some(record) = records.get(position) else { return false };
    let prefix = &records[..position];
    clarification_response_subject_is_exact(records, position, record)
        && exact_recovery_authority(prefix).is_ok_and(|authority| {
            is_exact_user_runtime(record.source().runtime(), &authority)
                && is_cycle_user(record.source().runtime(), prefix)
        })
}

fn request_boundary_subject_is_exact(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
) -> bool {
    if record.source().stage() != CanonicalStage::UserRequest
        || record.source().role() != CanonicalRole::User
        || record.source().kind() != CanonicalSourceKind::UserBoundary
    {
        return false;
    }
    match record.action() {
        Some(PersistedCycleAction::Control(control))
            if control.kind() == PersistedControlKind::CycleAuthority =>
        {
            position == 0
                && RecoveryAuthority::decode(control.projection_payload())
                    .is_ok_and(|authority| exact_authority_record(record, &authority))
        }
        None => {
            position == 1
                && records.first().is_some_and(|session| {
                    record.source().related_source_record_ids()
                        == [session.source().record_id().to_owned()]
                        && exact_recovery_authority(&records[..=position]).is_ok_and(|authority| {
                            exact_session_authority_record(session, &authority)
                        })
                })
        }
        _ => false,
    }
}

fn stage_three_decision_subject_is_exact(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
    kind: JudgmentKind,
) -> bool {
    let Some(PersistedCycleAction::WaitResume(resume)) = record.action() else {
        return false;
    };
    let direct = resume.reason() == WaitReason::UserApproval
        && approval_resume_foundation_is_exact(records, position, record)
        && match kind {
            JudgmentKind::Approved => record.source().kind() == CanonicalSourceKind::UserApproval,
            JudgmentKind::CorrectionRequiresStage2 => {
                record.source().kind() == CanonicalSourceKind::UserBoundary
            }
            _ => matches!(
                record.source().kind(),
                CanonicalSourceKind::UserApproval | CanonicalSourceKind::UserBoundary
            ),
        };
    let clarified = resume.reason() == WaitReason::UserClarification
        && record.source().kind() == CanonicalSourceKind::UserBoundary
        && clarification_resume_foundation_is_exact(records, position, record)
        && (!matches!(kind, JudgmentKind::Approved | JudgmentKind::CorrectionRequiresStage2)
            || has_prior_stage_three_authority(&records[..position], kind));
    record.source().stage() == CanonicalStage::UserApproval
        && record.source().role() == CanonicalRole::User
        && (direct || clarified)
}

fn nondelegated_judgment_subject_is_exact(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
    stage: CanonicalStage,
    kind: JudgmentKind,
) -> bool {
    if record.source().stage() != stage {
        return false;
    }
    match kind {
        JudgmentKind::RequestAccepted => {
            stage == CanonicalStage::UserRequest
                && (request_boundary_subject_is_exact(records, position, record)
                    || clarification_response_subject_is_exact(records, position, record))
        }
        JudgmentKind::PlanReadyForApproval => {
            stage == CanonicalStage::OrchestraPlan && is_exact_orchestra_plan(record)
        }
        JudgmentKind::Approved | JudgmentKind::CorrectionRequiresStage2 => {
            stage == CanonicalStage::UserApproval
                && stage_three_decision_subject_is_exact(records, position, record, kind)
        }
        _ => match stage {
            CanonicalStage::UserRequest => {
                request_boundary_subject_is_exact(records, position, record)
                    || clarification_response_subject_is_exact(records, position, record)
            }
            CanonicalStage::OrchestraPlan => {
                is_exact_orchestra_plan(record)
                    || clarification_response_subject_is_exact(records, position, record)
            }
            CanonicalStage::UserApproval => {
                stage_three_decision_subject_is_exact(records, position, record, kind)
            }
            _ => false,
        },
    }
}

fn validate_new_plan(
    cycle_id: &str,
    source: &CanonicalSourceEnvelope,
    records: &[StoredCanonicalSource],
) -> ControlBoundaryResult<(CycleState, u64)> {
    let _memo = super::delegated_lifecycle_service::DelegatedValidationMemoFrame::enter(records);
    let state = replay_ordered_records(records)?;
    let boundary = resolve_settled_control_suffix(records)?;
    let subject = boundary.semantic_subject();
    let recovery = exact_recovery_authority(records)?;
    if !matches!(state.view(), CycleStateView::Active(attempt)
        if attempt.stage() == CanonicalStage::OrchestraPlan)
        || !stage_two_plan_activation_is_exact(
            records, boundary.semantic_position(), subject, CycleStateFingerprint::of(state),
        )
        || !foundation_authority_is_exact(records)
        || source.cycle_id() != cycle_id
        || source.stage() != CanonicalStage::OrchestraPlan
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::OrchestraPlan
        || source.related_source_record_ids() != [subject.source().record_id().to_owned()]
        || DelegatedPlanAuthority::decode(source.payload()).is_err()
        || !is_exact_root_provenance(source.runtime(), &recovery)
    {
        return Err(ControlBoundaryError::InvalidControlSource);
    }
    Ok((state, boundary.physical_head().order().get()))
}

fn stage_two_plan_activation_is_exact(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
    target_state: CycleStateFingerprint,
) -> bool {
    if record.after_state() != target_state {
        return false;
    }
    match record.action() {
        Some(PersistedCycleAction::Judgment(action))
            if record.source().role() == CanonicalRole::Orchestra
                && record.source().kind() == CanonicalSourceKind::OrchestraJudgment =>
        {
            match (record.source().stage(), action.kind(), action.next()) {
                (
                    _,
                    JudgmentKind::StageTransitionReviewed,
                    NextDecision::Enter(CanonicalStage::OrchestraPlan),
                ) => super::stage_transition::validate_record(record, &records[..position]).is_ok(),
                (
                    CanonicalStage::UserRequest,
                    JudgmentKind::RequestAccepted,
                    NextDecision::Enter(CanonicalStage::OrchestraPlan),
                ) => request_judgment_is_exact(records, position, record),
                (
                    CanonicalStage::UserApproval,
                    JudgmentKind::CorrectionRequiresStage2,
                    NextDecision::Enter(CanonicalStage::OrchestraPlan),
                ) => stage_three_judgment_is_exact(
                    records,
                    position,
                    record,
                    JudgmentKind::CorrectionRequiresStage2,
                ),
                (
                    CanonicalStage::OrchestraPlan,
                    JudgmentKind::PlanRevisionRequired,
                    NextDecision::RetryCurrent,
                ) => plan_judgment_is_exact(records, position, record),
                (
                    CanonicalStage::Verification,
                    JudgmentKind::VerificationPlanRevisionRequired,
                    NextDecision::Enter(CanonicalStage::OrchestraPlan),
                ) => {
                    // Reuse the delegated return/judgment validator rather than accepting
                    // a Stage 8 label or duplicating its authority and FAIL/UNRUN rules.
                    let prefix = &records[..=position];
                    DelegatedLifecycleService::validate_history(prefix).is_ok()
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn orchestra_plan_foundation_is_exact(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
) -> bool {
    let [activation_id] = record.source().related_source_record_ids() else {
        return false;
    };
    let Ok(boundary) = resolve_settled_control_suffix(&records[..position]) else {
        return false;
    };
    let activation = boundary.semantic_subject();
    is_exact_orchestra_plan(record)
        && record.before_state() == record.after_state()
        && activation.source().record_id() == activation_id
        && stage_two_plan_activation_is_exact(
            records,
            boundary.semantic_position(),
            activation,
            record.before_state(),
        )
}

pub(crate) fn foundation_chain_is_exact(records: &[StoredCanonicalSource]) -> bool {
    !records.is_empty()
        && records.iter().enumerate().all(|(position, record)| match record.action() {
            Some(PersistedCycleAction::Judgment(action)) => {
                judgment_foundation_is_exact(records, position, record, action.kind())
            }
            Some(PersistedCycleAction::WaitResume(resume)) => match resume.reason() {
                WaitReason::UserApproval => {
                    approval_resume_foundation_is_exact(records, position, record)
                }
                WaitReason::UserClarification => {
                    clarification_resume_foundation_is_exact(records, position, record)
                }
                _ => false,
            },
            None if record.source().kind() == CanonicalSourceKind::OrchestraPlan => {
                orchestra_plan_foundation_is_exact(records, position, record)
            }
            _ => true,
        })
}

fn judgment_foundation_is_exact(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
    kind: JudgmentKind,
) -> bool {
    match kind {
        JudgmentKind::RequestAccepted => request_judgment_is_exact(records, position, record),
        JudgmentKind::ClarificationRequired => {
            clarification_judgment_is_exact(records, position, record)
        }
        JudgmentKind::InterruptReceived => {
            interruption_judgment_is_exact(records, position, record)
        }
        JudgmentKind::PlanReadyForApproval | JudgmentKind::PlanRevisionRequired => {
            plan_judgment_is_exact(records, position, record)
        }
        JudgmentKind::Approved | JudgmentKind::CorrectionRequiresStage2 => {
            stage_three_judgment_is_exact(records, position, record, kind)
        }
        _ => true,
    }
}

fn request_judgment_is_exact(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
) -> bool {
    let [boundary_id] = record.source().related_source_record_ids() else {
        return false;
    };
    let Ok(boundary) = resolve_settled_control_suffix(&records[..position]) else {
        return false;
    };
    let candidate = boundary.semantic_subject();
    candidate.source().record_id() == boundary_id
        && nondelegated_judgment_subject_is_exact(
            records,
            boundary.semantic_position(),
            candidate,
            CanonicalStage::UserRequest,
            JudgmentKind::RequestAccepted,
        )
}

fn clarification_judgment_is_exact(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
) -> bool {
    let [boundary_id] = record.source().related_source_record_ids() else {
        return false;
    };
    let Ok(boundary) = resolve_settled_control_suffix(&records[..position]) else {
        return false;
    };
    let candidate = boundary.semantic_subject();
    candidate.source().record_id() == boundary_id
        && nondelegated_judgment_subject_is_exact(
            records,
            boundary.semantic_position(),
            candidate,
            record.source().stage(),
            JudgmentKind::ClarificationRequired,
        )
}

fn interruption_judgment_is_exact(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
) -> bool {
    let Some(interruption) = position.checked_sub(1).and_then(|index| records.get(index)) else {
        return false;
    };
    matches!(
        interruption.action(),
        Some(PersistedCycleAction::Control(control))
            if control.kind() == PersistedControlKind::Interruption
    ) && interruption_related_ids(interruption.source().record_id(), &records[..position])
        .is_ok_and(|expected| record.source().related_source_record_ids() == expected)
}

#[allow(clippy::too_many_lines)]
fn exact_interrupted_handoff_completion(records: &[StoredCanonicalSource]) -> bool {
    let Some((completion_position, completion)) = records.iter().enumerate().next_back() else {
        return false;
    };
    let Some(handoff_position) = completion_position.checked_sub(1) else {
        return false;
    };
    let Some(interruption_position) = handoff_position.checked_sub(1) else {
        return false;
    };
    let Some(previous_position) = interruption_position.checked_sub(1) else {
        return false;
    };
    let previous = &records[previous_position];
    let interruption = &records[interruption_position];
    let handoff = &records[handoff_position];
    let Ok(evidence) = InterruptedHandoffEvidence::decode(completion.source().payload()) else {
        return false;
    };
    let Some(PersistedCycleAction::Control(interruption_action)) = interruption.action() else {
        return false;
    };
    let Some(PersistedCycleAction::Judgment(handoff_action)) = handoff.action() else {
        return false;
    };
    let Some(PersistedCycleAction::Judgment(completion_action)) = completion.action() else {
        return false;
    };
    let Ok(authority) = exact_recovery_authority(records) else {
        return false;
    };
    let interrupted_stage = interruption_action.expected_stage();
    let attempt_sequence = interruption_action.expected_attempt_sequence();
    let completion_is_next = handoff.order().get().checked_add(1) == Some(completion.order().get());
    let exact_actions = interruption_action.kind() == PersistedControlKind::Interruption
        && handoff_action.expected_stage() == interrupted_stage
        && handoff_action.expected_attempt_sequence() == attempt_sequence
        && handoff_action.kind() == JudgmentKind::InterruptReceived
        && handoff_action.next() == NextDecision::BeginInterruptedHandoff
        && completion_action.expected_stage() == interrupted_stage
        && completion_action.expected_attempt_sequence() == attempt_sequence
        && completion_action.kind() == JudgmentKind::InterruptedHandoffReady
        && completion_action.next() == NextDecision::InterruptedHandoffComplete;
    let exact_checkpoint = evidence.repository_root() == authority.repository_root()
        && evidence.cycle_id() == completion.source().cycle_id()
        && evidence.interrupted_stage() == interrupted_stage
        && evidence.interrupted_attempt_sequence() == attempt_sequence
        && evidence.previous_order() == previous.order()
        && evidence.previous_record_id() == previous.source().record_id()
        && evidence.previous_envelope_hash() == previous.source().envelope_hash()
        && evidence.interruption_order() == interruption.order()
        && evidence.interruption_record_id() == interruption.source().record_id()
        && evidence.interruption_envelope_hash() == interruption.source().envelope_hash()
        && evidence.runtime_session_id() == authority.runtime_session_id()
        && evidence.root_logical_agent_id() == authority.root_logical_agent_id()
        && evidence.handoff_order() == handoff.order()
        && evidence.handoff_record_id() == handoff.source().record_id()
        && evidence.handoff_envelope_hash() == handoff.source().envelope_hash()
        && evidence.completion_record_id() == completion.source().record_id();
    let exact_interruption = interruption.source().cycle_id() == evidence.cycle_id()
        && interruption.source().stage() == interrupted_stage
        && interruption.source().role() == CanonicalRole::User
        && interruption.source().kind() == CanonicalSourceKind::UserBoundary
        && !interruption.source().payload().is_empty()
        && interruption.source().related_source_record_ids()
            == [previous.source().record_id().to_owned()]
        && interruption.source().runtime().runtime_session_ref().value()
            == Some(evidence.runtime_session_id())
        && interruption.source().runtime().runtime_turn_ref().value()
            == Some(evidence.user_turn_id())
        && interruption.source().runtime().logical_agent_id()
            == records[0].source().runtime().logical_agent_id()
        && interruption.source().runtime().runtime_agent_id() == &ProvenanceRef::NotApplicable
        && interruption.source().runtime().parent_logical_agent_id()
            == &ProvenanceRef::NotApplicable;
    let exact_handoff_relation =
        interruption_related_ids(interruption.source().record_id(), &records[..handoff_position])
            .is_ok_and(|expected| handoff.source().related_source_record_ids() == expected);
    let exact_handoff = handoff.source().cycle_id() == evidence.cycle_id()
        && handoff.source().stage() == interrupted_stage
        && handoff.source().role() == CanonicalRole::Orchestra
        && handoff.source().kind() == CanonicalSourceKind::OrchestraJudgment
        && !handoff.source().payload().is_empty()
        && exact_handoff_relation
        && exact_interrupted_root_runtime(handoff.source().runtime(), &evidence);
    let exact_completion = completion.source().cycle_id() == evidence.cycle_id()
        && completion.source().stage() == interrupted_stage
        && completion.source().role() == CanonicalRole::Orchestra
        && completion.source().kind() == CanonicalSourceKind::OrchestraJudgment
        && completion.source().related_source_record_ids()
            == [handoff.source().record_id().to_owned()]
        && completion.source().payload() == evidence.encode()
        && exact_interrupted_root_runtime(completion.source().runtime(), &evidence);
    completion_is_next
        && exact_actions
        && exact_checkpoint
        && exact_interruption
        && exact_handoff
        && exact_completion
}

fn exact_interrupted_root_runtime(
    runtime: &RuntimeProvenance,
    evidence: &InterruptedHandoffEvidence,
) -> bool {
    runtime.runtime_session_ref().value() == Some(evidence.runtime_session_id())
        && runtime.runtime_turn_ref().value() == Some(evidence.root_turn_id())
        && runtime.logical_agent_id().value() == Some(evidence.root_logical_agent_id())
        && runtime.runtime_agent_id() == &ProvenanceRef::Unavailable
        && runtime.parent_logical_agent_id() == &ProvenanceRef::NotApplicable
}

fn plan_judgment_is_exact(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
) -> bool {
    let [plan_id] = record.source().related_source_record_ids() else {
        return false;
    };
    let Ok(boundary) = resolve_settled_control_suffix(&records[..position]) else {
        return false;
    };
    let candidate = boundary.semantic_subject();
    candidate.source().record_id() == plan_id
        && is_exact_orchestra_plan(candidate)
        && candidate.before_state() == record.before_state()
}

fn stage_three_judgment_is_exact(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
    kind: JudgmentKind,
) -> bool {
    let [decision_id] = record.source().related_source_record_ids() else {
        return false;
    };
    let Ok(boundary) = resolve_settled_control_suffix(&records[..position]) else {
        return false;
    };
    let candidate = boundary.semantic_subject();
    candidate.source().record_id() == decision_id
        && stage_three_decision_subject_is_exact(
            records,
            boundary.semantic_position(),
            candidate,
            kind,
        )
}

fn approval_resume_foundation_is_exact(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
) -> bool {
    let Ok(boundary) = resolve_settled_control_suffix(&records[..position]) else {
        return false;
    };
    let semantic_subject = boundary.semantic_subject();
    let pending = Some(semantic_subject).filter(|candidate| {
        candidate.action().is_none()
            && candidate.source().stage() == CanonicalStage::UserApproval
            && candidate.source().role() == CanonicalRole::User
            && candidate.source().kind() == CanonicalSourceKind::UserBoundary
            && candidate.source().related_source_record_ids().len() == 2
    });
    let wait = pending
        .and_then(|pending| {
            let [wait_id, _] = pending.source().related_source_record_ids() else {
                return None;
            };
            records[..position].iter().find(|candidate| candidate.source().record_id() == wait_id)
        })
        .or_else(|| stage3_plan_wait_is_exact(semantic_subject).then_some(semantic_subject));
    let Some(wait) = wait else {
        return false;
    };
    let Some(PersistedCycleAction::Judgment(wait_action)) = wait.action() else {
        return false;
    };
    let [plan_id] = wait.source().related_source_record_ids() else {
        return false;
    };
    let Some(PersistedCycleAction::WaitResume(resume)) = record.action() else {
        return false;
    };
    let Some(authority_payload) = resume.authority_payload() else {
        return false;
    };
    let mut expected_related = vec![wait.source().record_id().to_owned(), plan_id.to_owned()];
    if let Some(pending) = pending {
        expected_related.push(pending.source().record_id().to_owned());
    }
    wait_action.kind() == JudgmentKind::PlanReadyForApproval
        && record.source().stage() == CanonicalStage::UserApproval
        && record.source().role() == CanonicalRole::User
        && matches!(
            record.source().kind(),
            CanonicalSourceKind::UserApproval | CanonicalSourceKind::UserBoundary
        )
        && record.source().related_source_record_ids() == expected_related
        && pending.is_none_or(|pending| {
            pending.source().related_source_record_ids()
                == [wait.source().record_id().to_owned(), plan_id.to_owned()]
                && record.source().payload() == pending.source().payload()
                && record.source().runtime() == pending.source().runtime()
        })
        && DelegatedApprovalAuthority::decode(authority_payload).is_ok()
}

fn latest_stage3_wait_before_settled_suffix(
    records: &[StoredCanonicalSource],
) -> Option<&StoredCanonicalSource> {
    let boundary = resolve_settled_control_suffix(records).ok()?;
    stage3_plan_wait_is_exact(boundary.semantic_subject()).then_some(boundary.semantic_subject())
}

fn latest_clarification_wait_before_settled_suffix(
    records: &[StoredCanonicalSource],
) -> Option<&StoredCanonicalSource> {
    let boundary = resolve_settled_control_suffix(records).ok()?;
    clarification_wait_is_exact(boundary.semantic_subject()).then_some(boundary.semantic_subject())
}

fn clarification_resume_foundation_is_exact(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
) -> bool {
    let [wait_id] = record.source().related_source_record_ids() else {
        return false;
    };
    let prefix = &records[..position];
    let Some(wait) = latest_clarification_wait_before_settled_suffix(prefix) else {
        return false;
    };
    if wait.source().record_id() != wait_id {
        return false;
    }
    matches!(
        wait.action(),
        Some(PersistedCycleAction::Judgment(action))
            if action.kind() == JudgmentKind::ClarificationRequired
    ) && !record.source().payload().is_empty()
        && record.source().stage() == wait.source().stage()
        && record.source().role() == CanonicalRole::User
        && record.source().kind() == CanonicalSourceKind::UserBoundary
        && record.source().related_source_record_ids() == [wait.source().record_id().to_owned()]
}

fn has_prior_stage_three_authority(
    records: &[StoredCanonicalSource],
    judgment: JudgmentKind,
) -> bool {
    records
        .iter()
        .rev()
        .find(|record| {
            record.source().stage() == CanonicalStage::UserApproval
                && record.source().role() == CanonicalRole::User
                && matches!(
                record.action(),
                Some(PersistedCycleAction::WaitResume(resume))
                    if resume.reason() == WaitReason::UserApproval
                        && resume.authority_payload().is_some()
                )
        })
        .is_some_and(|record| match judgment {
            JudgmentKind::Approved => record.source().kind() == CanonicalSourceKind::UserApproval,
            JudgmentKind::CorrectionRequiresStage2 => matches!(
                record.source().kind(),
                CanonicalSourceKind::UserApproval | CanonicalSourceKind::UserBoundary
            ),
            _ => false,
        })
}

pub(crate) fn foundation_authority_is_exact(records: &[StoredCanonicalSource]) -> bool {
    let memo = super::delegated_lifecycle_service::DelegatedValidationMemoFrame::enter(records);
    memo.foundation_authority(|| {
        foundation_chain_is_exact(records)
            && exact_recovery_authority(records)
                .is_ok_and(|authority| identity_stream_matches(records, &authority))
    })
}

fn is_exact_orchestra_plan(record: &StoredCanonicalSource) -> bool {
    record.source().stage() == CanonicalStage::OrchestraPlan
        && record.source().role() == CanonicalRole::Orchestra
        && record.source().kind() == CanonicalSourceKind::OrchestraPlan
        && record.action().is_none()
        && DelegatedPlanAuthority::decode(record.source().payload()).is_ok()
}

fn exact_unjudged_return(
    records: &[StoredCanonicalSource],
) -> ControlBoundaryResult<Option<&StoredCanonicalSource>> {
    let mut candidates = records.iter().filter(|candidate| {
        super::delegated_lifecycle_service::followup::is_return(candidate)
            && !records
                .iter()
                .any(|record| judgment_disposes_return(record, candidate.source().record_id()))
    });
    let candidate = candidates.next();
    if candidates.next().is_some() {
        return Err(ControlBoundaryError::InvalidControlSource);
    }
    Ok(candidate)
}

fn judgment_disposes_return(record: &StoredCanonicalSource, return_id: &str) -> bool {
    if super::delegated_lifecycle_service::followup::reviews_result(record, return_id) {
        return true;
    }
    let Some(PersistedCycleAction::Judgment(action)) = record.action() else {
        return false;
    };
    match record.source().related_source_record_ids() {
        related if action.kind().is_termination() => {
            related.iter().any(|related| related == return_id)
        }
        [related] => related == return_id,
        [_, related] if action.kind() == JudgmentKind::InterruptReceived => related == return_id,
        _ => false,
    }
}

pub(crate) fn interruption_related_ids(
    interruption_id: &str,
    records: &[StoredCanonicalSource],
) -> ControlBoundaryResult<Vec<String>> {
    let mut related = vec![interruption_id.to_owned()];
    if let Some(result) = exact_unjudged_return(records)? {
        related.push(result.source().record_id().to_owned());
    }
    Ok(related)
}

fn existing_record_position(records: &[StoredCanonicalSource], record_id: &str) -> Option<usize> {
    records.iter().position(|record| record.source().record_id() == record_id)
}

fn mutation_prefix<'a>(
    records: &'a [StoredCanonicalSource],
    record_id: &str,
) -> &'a [StoredCanonicalSource] {
    existing_record_position(records, record_id).map_or(records, |position| &records[..position])
}

enum RecoveryFailure {
    Missing,
    Ambiguous,
}

/// Failure from provider-neutral control orchestration.
#[derive(Debug)]
#[allow(missing_docs)]
pub enum ControlBoundaryError {
    Evidence(CanonicalEvidenceServiceError),
    Validation(ControlValidationError),
    Delegation(DelegationError),
    LatestPlanMismatch,
    InvalidControlSource,
    MissingCompactCheckpoint,
    InvalidPermissionGate,
    MissingRecoveryAuthority,
    StopDenied(StopDenied),
}

impl From<CanonicalEvidenceServiceError> for ControlBoundaryError {
    fn from(value: CanonicalEvidenceServiceError) -> Self {
        Self::Evidence(value)
    }
}
impl From<ControlValidationError> for ControlBoundaryError {
    fn from(value: ControlValidationError) -> Self {
        Self::Validation(value)
    }
}
impl From<DelegationError> for ControlBoundaryError {
    fn from(value: DelegationError) -> Self {
        Self::Delegation(value)
    }
}
impl From<StopDenied> for ControlBoundaryError {
    fn from(value: StopDenied) -> Self {
        Self::StopDenied(value)
    }
}
impl fmt::Display for ControlBoundaryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}
impl std::error::Error for ControlBoundaryError {}

/// Result returned by provider-neutral control use cases.
pub type ControlBoundaryResult<T> = Result<T, ControlBoundaryError>;
