//! Actual generation failures and one bounded operational cleanup, independent of stage results.

use super::canonical_evidence_service::CanonicalEvidenceService;
use crate::ports::canonical_evidence_store::{
    CanonicalCommitReceipt, CanonicalEvidenceStore, StoredCanonicalSource,
};
use std::fmt;
use ody_domain::canonical_cycle::{CanonicalStage, CycleState, JudgmentKind, NextDecision};
use ody_domain::canonical_delegation::CompleteDelegatedInjection;
use ody_domain::canonical_evidence::{
    CanonicalSourceEnvelope, PersistedControlKind, PersistedCycleAction,
};
use ody_domain::canonical_recovery::delegation::{
    DelegationRecoveryEvent, DelegationRecoveryEvidence,
};

mod callbacks;
mod contract;
mod input;
mod lineage;
pub use callbacks::{PreparedCleanupCallback, prepare_cleanup_callback};
pub use contract::{CleanupTarget, RecoveryReferences, submission_metadata};
use input::{Action, Submission};
pub use lineage::{
    recovery_injection_for_retry, related_ids, validate_recovery_record, validate_recovery_source,
};

/// A bounded validation failure; never a product test failure or terminal outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryError(pub &'static str);
impl fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for RecoveryError {}
/// Result of validating one operational recovery contract.
pub type RecoveryResult<T> = Result<T, RecoveryError>;

/// Current conditional recovery instructions derived from durable observations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationRecoveryContract {
    /// Original failure, absent before a real rejection has been submitted.
    pub first_failure_id: Option<String>,
    /// Exact failed injection.
    pub injection_id: String,
    /// Observed operational phase, independent of canonical Stage.
    pub phase: &'static str,
    /// Root actions currently permitted by this same snapshot.
    pub actions: Vec<&'static str>,
    /// Optional single-use cleanup launch, absent after Pre consumption.
    pub cleanup: Option<CleanupLaunch>,
    /// Durable identifiers needed for the permitted submission, never invented callback values.
    pub references: RecoveryReferences,
    /// Already judged workers eligible for an explicit root selection.
    pub targets: Vec<CleanupTarget>,
}

/// Exact followup call to an already judged worker; not a fresh role delegation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupLaunch {
    /// Native UUID of the selected completed worker.
    pub target: String,
    /// Fixed operational instruction and receipt.
    pub message: String,
    /// Durable reservation identity.
    pub reservation_id: String,
}

/// Reconstructs historical policy for stored lineage validation; not current execution authority.
///
/// # Errors
/// Rejects invalid selected records or ambiguous recovery lineage.
pub fn project_recovery(
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> RecoveryResult<Option<DelegationRecoveryContract>> {
    let mut projected = lineage::project(records, state)?;
    if let Some(contract) = &mut projected {
        contract::enrich(records, contract)?;
    }
    Ok(projected)
}

/// Projects recorded recovery status without generating cleanup messages or executable actions.
///
/// # Errors
/// Rejects malformed historical lineage while preserving its original state and hash meaning.
pub fn project_recovery_status(
    records: &[StoredCanonicalSource], state: CycleState,
) -> RecoveryResult<Option<DelegationRecoveryContract>> {
    let mut status = lineage::project_status(records, state)?;
    if let Some(status) = &mut status { contract::enrich(records, status)?; }
    Ok(status)
}

/// Retains the complete strict Stage 7 envelope for an already validated result-free retry.
///
/// # Errors
/// Rejects legacy caller text, another stage, or an invalid correction-source/allowed-bases envelope.
pub fn preserved_stage7_work_input(injected: &CompleteDelegatedInjection) -> RecoveryResult<&str> {
    if !injected.declares_stage7_work_input_v1() && !injected.stage_work_input().starts_with("XAVI_STAGE7_WORK_INPUT_V2\n") {
        return Err(RecoveryError("Stage 7 generation retry lacks its original strict work input"));
    }
    super::stage_report_evidence_decoder::decode_stage7_work_input(injected.stage_work_input())
        .map_err(|_| {
            RecoveryError("Stage 7 generation retry has malformed correction authority")
        })?;
    Ok(injected.stage_work_input())
}

/// Dedicated write gate; generic source and judgment APIs remain restricted.
pub struct DelegationRecoveryService {
    evidence: CanonicalEvidenceService,
}
impl DelegationRecoveryService {
    /// Composes the service with the existing canonical store.
    pub fn new(store: impl CanonicalEvidenceStore + 'static) -> Self {
        Self { evidence: CanonicalEvidenceService::new(store) }
    }

    /// Appends one root submission or replays that exact stored effect.
    ///
    /// # Errors
    /// Rejects stale state, invalid ownership/lineage, changed raw input and store/readback failures.
    pub fn submit(
        &self,
        state: CycleState,
        expected_order: u64,
        source: CanonicalSourceEnvelope,
    ) -> Result<CanonicalCommitReceipt, Box<dyn std::error::Error + Send + Sync>> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let prefix = mutation_prefix(&records, expected_order, &source)?;
        super::delegated_lifecycle_service::DelegatedLifecycleService::project_snapshot(
            prefix, state,
        )?;
        let submission = Submission::decode(source.payload())?;
        if let Action::Retry { completion_id, rationale } = &submission.action {
            lineage::validate_retry(prefix, state, &source, &submission, completion_id, rationale)?;
            let appended = self.evidence.append_delegated_judgment(
                state,
                expected_order,
                source,
                retry_kind(state)?,
                rationale.clone(),
                NextDecision::RetryCurrent,
            )?;
            return Ok(appended.receipt());
        }
        let projection = submission.projection(source.payload())?;
        validate_recovery_source(state, &source, &projection)?;
        lineage::validate_event(prefix, state, &source, &projection)?;
        Ok(self.evidence.append_control_action(
            state,
            expected_order,
            source,
            PersistedControlKind::DelegationRecovery,
            projection.encode(),
        )?)
    }

    /// Persists an actual cleanup callback. Duplicate Pre never grants another external execution.
    ///
    /// # Errors
    /// Rejects mismatched raw callbacks, consumed Pre, stale owners and storage failures.
    pub fn observe(
        &self,
        state: CycleState,
        expected_order: u64,
        source: CanonicalSourceEnvelope,
        projection: DelegationRecoveryEvidence,
    ) -> Result<CanonicalCommitReceipt, Box<dyn std::error::Error + Send + Sync>> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        if matches!(projection.event(), DelegationRecoveryEvent::Pre { .. })
            && records.iter().any(|row| row.source().record_id() == source.record_id())
        {
            return Err(
                RecoveryError("cleanup Pre was already consumed; do not execute again").into()
            );
        }
        let prefix = mutation_prefix(&records, expected_order, &source)?;
        super::delegated_lifecycle_service::DelegatedLifecycleService::project_snapshot(
            prefix, state,
        )?;
        validate_recovery_source(state, &source, &projection)?;
        lineage::validate_event(prefix, state, &source, &projection)?;
        Ok(self.evidence.append_control_action(
            state,
            expected_order,
            source,
            PersistedControlKind::DelegationRecovery,
            projection.encode(),
        )?)
    }
}

fn mutation_prefix<'a>(
    records: &'a [StoredCanonicalSource],
    order: u64,
    source: &CanonicalSourceEnvelope,
) -> RecoveryResult<&'a [StoredCanonicalSource]> {
    let end = records
        .iter()
        .position(|row| row.source().record_id() == source.record_id())
        .unwrap_or(records.len());
    if end as u64 != order {
        return Err(RecoveryError("stale recovery snapshot order"));
    }
    if let Some(stored) = records.get(end)
        && stored.source() != source
    {
        return Err(RecoveryError("recovery replay changed its exact source"));
    }
    Ok(&records[..end])
}

pub(super) fn decode(
    row: &StoredCanonicalSource,
) -> RecoveryResult<Option<DelegationRecoveryEvidence>> {
    match row.action() {
        Some(PersistedCycleAction::Control(action))
            if action.kind() == PersistedControlKind::DelegationRecovery =>
        {
            DelegationRecoveryEvidence::decode(action.projection_payload())
                .map(Some)
                .map_err(|_| RecoveryError("malformed delegation recovery control"))
        }
        _ => Ok(None),
    }
}

pub(super) fn retry_kind(state: CycleState) -> RecoveryResult<JudgmentKind> {
    let stage = state.attempt().ok_or(RecoveryError("missing delegated attempt"))?.stage();
    match stage {
        CanonicalStage::ImplementationPlanning => Ok(JudgmentKind::RetryPlanning),
        CanonicalStage::Implementation => Ok(JudgmentKind::RetryCodegen),
        CanonicalStage::Review => Ok(JudgmentKind::RetryReview),
        CanonicalStage::Correction => Ok(JudgmentKind::RetryCorrection),
        CanonicalStage::Verification => Ok(JudgmentKind::RetryTest),
        CanonicalStage::ReportClose => Ok(JudgmentKind::RetryReport),
        _ => Err(RecoveryError("recovery requires delegated Stage 4 through 9")),
    }
}

/// Recognizes only the versioned root recovery retry contract.
#[must_use]
pub fn is_recovery_retry(row: &StoredCanonicalSource) -> bool {
    matches!(row.action(), Some(PersistedCycleAction::Judgment(_)))
        && input::is_retry(row.source().payload())
}

pub(super) fn injection<'a>(
    records: &'a [StoredCanonicalSource],
    id: &str,
) -> RecoveryResult<(&'a StoredCanonicalSource, CompleteDelegatedInjection)> {
    let row = lineage::record(records, id)?;
    if row.source().kind() != ody_domain::canonical_evidence::CanonicalSourceKind::InjectionBundle
        || row.action().is_some()
    {
        return Err(RecoveryError("failed injection reference names another source kind"));
    }
    let injection = CompleteDelegatedInjection::decode(row.source().payload())
        .map_err(|_| RecoveryError("missing strict failed injection"))?;
    Ok((row, injection))
}
