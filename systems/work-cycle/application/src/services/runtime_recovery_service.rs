//! Typed runtime recovery authority, distinct from result acceptance and retired cleanup recovery.

use super::canonical_evidence_service::CanonicalEvidenceService;
use super::control_boundary_service::{
    current_formal_root_record_is_exact, recovery_handoff_record_is_exact,
};
use super::delegated_lifecycle_service::DurableDelegatedLifecycleView;
use super::delegated_lifecycle_service::{DelegatedLifecycleService, return_ingestion};
use super::delegation_recovery_service::{RecoveryError, RecoveryResult};
use crate::ports::canonical_evidence_store::{
    CanonicalCommitReceipt, CanonicalEvidenceStore, StoredCanonicalSource,
};
use ody_domain::canonical_cycle::{CycleState, CycleStateView, NextDecision};
use ody_domain::canonical_delegation::{CompleteDelegatedInjection, RuntimeBoundDispatch};
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
    PersistedControlKind, PersistedCycleAction, ProvenanceRef, Sha256Digest,
};
use ody_domain::canonical_recovery::runtime::{
    CompletedReturnSource, RuntimeRecoveryEvent, RuntimeRecoveryEvidence, RuntimeRecoveryMethod,
    RuntimeRecoveryReview, RuntimeRetryEvidence,
};

pub mod interruption;

/// Read-only identities and original source references needed for an explicit root review.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RuntimeRecoveryContext {
    /// Exact inspected head, paired with the surrounding contract's order and envelope hash.
    pub head_id: String,
    /// Exact inspected canonical order.
    pub head_order: u64,
    /// Exact inspected source envelope hash.
    pub head_hash: String,
    /// Stage displayed by the inspected contract.
    pub stage: String,
    /// Attempt displayed by the inspected contract.
    pub attempt_sequence: u64,
    /// Current admitted root boundary.
    pub authority_id: String,
    /// Instruction of this attempt, if delegation was prepared.
    pub injection_id: Option<String>,
    /// Original assignment observations and recovery proofs available for inspection.
    pub evidence_ids: Vec<String>,
    /// Current unfinished worker's interruption observation, if one was recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interruption_record_id: Option<String>,
    /// True when the caller must reopen the original parent before reconnecting its worker.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation_requires_original_parent: Option<bool>,
    /// Existing parent thread that owns the provider's persisted worker tree.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation_parent_session_id: Option<String>,
    /// Exact completed pending followup selected by the common acceptance check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_proof_id: Option<String>,
    /// Actual completion of the current execution without an admissible final return.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_end_proof_id: Option<String>,
    /// Distinguishes normal return recovery from the failure-preserving retry decision.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_disposition:
        Option<super::delegated_lifecycle_service::followup::CompletedFollowupDisposition>,
}

/// Builds an optional recovery review context without source reads or writes outside canonical.
#[must_use]
pub fn context(
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> Option<RuntimeRecoveryContext> {
    if state.is_terminal() {
        return None;
    }
    let owner = current_owner(records).ok()?;
    let attempt = state.attempt()?;
    let injection_id = records
        .iter()
        .rev()
        .find(|r| {
            r.source().kind() == CanonicalSourceKind::InjectionBundle
                && CompleteDelegatedInjection::decode(r.source().payload()).is_ok_and(|i| {
                    i.attempt().sequence() == attempt.sequence()
                        && i.attempt().stage() == attempt.stage()
                })
        })
        .map(|r| r.source().record_id().to_owned());
    let evidence_ids = records
        .iter()
        .filter(|r| {
            injection_id.as_ref().is_some_and(|id| {
                r.source().record_id() == id || r.source().related_source_record_ids().contains(id)
            })
        })
        .map(|r| r.source().record_id().to_owned())
        .collect();
    let completed =
        super::delegated_lifecycle_service::followup::current_completed_return(records, state)
            .ok()?;
    let interrupted = interruption::current(records, state);
    Some(RuntimeRecoveryContext {
        execution_end_proof_id: current_execution_end(records, state).ok()?
            .map(|row| row.source().record_id().to_owned()),
        interruption_record_id: interrupted
            .as_ref()
            .map(|(row, _)| row.source().record_id().to_owned()),
        continuation_requires_original_parent: interrupted.as_ref().map(|(_, bound)| {
            owner.source().runtime().runtime_session_ref().value()
                != Some(bound.runtime_session_id())
        }),
        continuation_parent_session_id: interrupted
            .map(|(_, bound)| bound.runtime_session_id().to_owned()),
        head_id: records.last()?.source().record_id().to_owned(),
        head_order: records.len() as u64,
        head_hash: records.last()?.source().envelope_hash().to_string(),
        stage: format!("{:?}", attempt.stage()),
        attempt_sequence: attempt.sequence().get(),
        authority_id: owner.source().record_id().to_owned(),
        injection_id,
        evidence_ids,
        return_proof_id: completed
            .as_ref()
            .map(|value| value.proof.source().record_id().to_owned()),
        return_disposition: completed.map(|value| value.disposition),
    })
}

/// Selects a validated rejection of this exact unbound dispatch Pre. Missing output or an
/// older dispatch's rejection never establishes that the current worker did not execute.
pub(crate) fn non_execution_proof_for<'a>(
    records: &'a [StoredCanonicalSource],
    view: &DurableDelegatedLifecycleView,
) -> RecoveryResult<Option<&'a StoredCanonicalSource>> {
    let DurableDelegatedLifecycleView::DispatchPreObserved(pending) = view else {
        return Ok(None);
    };
    for row in records.iter().rev() {
        let Some(data) = decode(row)? else { continue };
        let RuntimeRecoveryEvent::NonExecutionProof(proof) = data.event else { continue };
        if proof.injection_id == pending.reservation().injection_record_id()
            && proof.pre_id == pending.pre_record_id()
        {
            return Ok(Some(row));
        }
    }
    Ok(None)
}

/// Selects completion of the current execution, including a still-unlaunched continuation's
/// interrupted predecessor. An unused ordinary result followup is not an ended execution.
/// Historical completion never authorizes another execution or replaces a received result.
/// # Errors
/// Rejects an invalid delegated lifecycle or malformed recovery evidence.
pub fn current_execution_end(
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> RecoveryResult<Option<&StoredCanonicalSource>> {
    if ody_domain::canonical_delegation::DelegatedAttempt::from_active(state).is_err() {
        return Ok(None);
    }
    let view = DelegatedLifecycleService::project_snapshot(records, state)
        .map_err(|_| RecoveryError("invalid execution completion snapshot"))?;
    let (pending, bound, followup) = match &view {
        DurableDelegatedLifecycleView::DispatchPostObserved(pending) => (pending, None, None),
        DurableDelegatedLifecycleView::RuntimeBound(bound) =>
            (bound.pending_dispatch(), Some(bound), None),
        DurableDelegatedLifecycleView::FollowupPending(followup)
            if (followup.pre().is_some() && !followup.post_failed())
                || (followup.pre().is_none() && followup.interruption_id().is_some()) =>
            (followup.bound().pending_dispatch(), Some(followup.bound()), Some(followup)),
        _ => return Ok(None),
    };
    for row in records.iter().rev() {
        let Some(data) = decode(row)? else { continue };
        let RuntimeRecoveryEvent::ExecutionEndProof(proof) = data.event else { continue };
        if proof.injection_id == pending.reservation().injection_record_id()
            && proof.pre_id == pending.pre_record_id()
            && proof.post_id == pending.post_record_id()
            && proof.followup_pre_id.as_deref()
                == followup.and_then(|p| match p.pre() {
                    Some(pre) => Some(pre.record_id()),
                    None => p.interrupted_pre_id(),
                })
            && bound.is_none_or(|b| proof.child_session_id == b.runtime_agent_id())
            && match followup {
                Some(p) if p.pre().is_none() => proof.child_turn_id == p.predecessor_turn_id(),
                Some(p) => proof.child_turn_id != p.predecessor_turn_id()
                    && proof.child_turn_id != p.bound().child_runtime_turn_id(),
                None => bound.is_none_or(|b| proof.child_turn_id == b.child_runtime_turn_id()),
            }
        {
            return Ok(Some(row));
        }
    }
    Ok(None)
}

/// Explicit root input; every identity is checked against the protected canonical snapshot.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryReviewInput {
    /// Exact head inspected by the root.
    pub head_id: String,
    /// Exact inspected canonical order.
    pub head_order: u64,
    /// Exact inspected envelope hash.
    pub head_hash: String,
    /// Inspected Stage, without advancing it.
    pub stage: String,
    /// Inspected original attempt.
    pub attempt_sequence: u64,
    /// Current admitted formal root boundary.
    pub authority_id: String,
    /// Original instruction, when the selected Stage delegates work.
    pub injection_id: Option<String>,
    /// Continue, RecoverReturn or RetryStage.
    pub method: String,
    /// Explicit reason for the selected recovery.
    pub rationale: String,
    /// Original source/return availability and observed failure.
    pub source_evidence: String,
    /// Actual execution observation.
    pub execution_evidence: String,
    /// NotStarted, Ended or Unresolved; not an inferred liveness state.
    pub execution: String,
    /// Inventory of workspace and external effects.
    pub effects: String,
    /// Work still required within the accepted scope.
    pub remaining_work: String,
    /// Exact canonical references reviewed by the root.
    pub evidence_ids: Vec<String>,
}

impl RecoveryReviewInput {
    /// Parses the original explicit root submission.
    /// # Errors
    /// Rejects malformed or unknown input fields.
    pub fn decode(bytes: &[u8]) -> RecoveryResult<Self> {
        serde_json::from_slice(bytes)
            .map_err(|_| RecoveryError("invalid runtime recovery review JSON"))
    }

    /// Builds the typed review from explicit input and its exact original attempt.
    /// # Errors
    /// Rejects unknown choices, absent attempts and invalid required facts.
    pub fn projection(
        &self,
        records: &[StoredCanonicalSource],
        state: CycleState,
        raw: &[u8],
    ) -> RecoveryResult<RuntimeRecoveryEvidence> {
        use ody_domain::canonical_recovery::runtime::ExecutionDisposition;
        let head = record(records, &self.head_id)?;
        let attempt = state.attempt().ok_or(RecoveryError("recovery lacks an attempt"))?;
        if self.head_order != records.len() as u64
            || self.head_hash != head.source().envelope_hash().to_string()
            || self.attempt_sequence != attempt.sequence().get()
            || self.stage != format!("{:?}", attempt.stage())
        {
            return Err(RecoveryError(
                "recovery review changed the inspected head, Stage or attempt",
            ));
        }
        let method = match self.method.as_str() {
            "Continue" => RuntimeRecoveryMethod::Continue,
            "RecoverReturn" => RuntimeRecoveryMethod::RecoverReturn,
            "RetryStage" => RuntimeRecoveryMethod::RetryStage,
            _ => return Err(RecoveryError("unknown runtime recovery method")),
        };
        let execution = match self.execution.as_str() {
            "NotStarted" => ExecutionDisposition::NotStarted,
            "Ended" => ExecutionDisposition::Ended,
            "Unresolved" => ExecutionDisposition::Unresolved,
            _ => return Err(RecoveryError("unknown execution disposition")),
        };
        let data = RuntimeRecoveryEvidence {
            head_id: self.head_id.clone(),
            head_hash: head.source().envelope_hash(),
            source_hash: Sha256Digest::of_payload(raw),
            event: RuntimeRecoveryEvent::RootReview(RuntimeRecoveryReview {
                authority_id: self.authority_id.clone(),
                injection_id: self.injection_id.clone(),
                attempt_sequence: state
                    .attempt()
                    .ok_or(RecoveryError("recovery lacks an attempt"))?
                    .sequence(),
                method,
                rationale: self.rationale.clone(),
                source_evidence: self.source_evidence.clone(),
                execution_evidence: self.execution_evidence.clone(),
                execution,
                effects: self.effects.clone(),
                remaining_work: self.remaining_work.clone(),
                evidence_ids: self.evidence_ids.clone(),
            }),
        };
        data.validate().map_err(|_| RecoveryError("invalid runtime recovery review facts"))?;
        Ok(data)
    }
}

/// Decodes only the new runtime recovery control.
/// # Errors
/// Rejects malformed typed recovery bytes.
pub fn decode(row: &StoredCanonicalSource) -> RecoveryResult<Option<RuntimeRecoveryEvidence>> {
    match row.action() {
        Some(PersistedCycleAction::Control(action))
            if action.kind() == PersistedControlKind::RuntimeRecovery =>
        {
            RuntimeRecoveryEvidence::decode(action.projection_payload())
                .map(Some)
                .map_err(|_| RecoveryError("malformed runtime recovery projection"))
        }
        _ => Ok(None),
    }
}

/// Exact direct lineage for the two independent recovery operations.
#[must_use]
pub fn related_ids(data: &RuntimeRecoveryEvidence) -> Vec<String> {
    let mut ids = vec![data.head_id.clone()];
    match &data.event {
        RuntimeRecoveryEvent::InterruptedTurn(p) => {
            ids.extend([p.injection_id.clone(), p.binding_id.clone()]);
            ids.extend(p.followup_pre_id.iter().cloned());
        }
        RuntimeRecoveryEvent::NonExecutionProof(p) => {
            ids.extend([p.injection_id.clone(), p.pre_id.clone()])
        }
        RuntimeRecoveryEvent::ReturnProof(p) => {
            ids.extend([p.injection_id.clone(), p.pre_id.clone(), p.post_id.clone()]);
            ids.extend(p.followup_pre_id.iter().cloned());
        }
        RuntimeRecoveryEvent::RootReview(r) => {
            ids.push(r.authority_id.clone());
            ids.extend(r.injection_id.iter().cloned());
            ids.extend(r.evidence_ids.iter().cloned());
        }
        RuntimeRecoveryEvent::ExecutionEndProof(p) => {
            ids.extend([p.injection_id.clone(), p.pre_id.clone(), p.post_id.clone()]);
            ids.extend(p.followup_pre_id.iter().cloned());
        }
    }
    let mut unique = Vec::new();
    for id in ids {
        if !unique.contains(&id) {
            unique.push(id);
        }
    }
    unique
}

/// Validates immutable source/projection structure independently of reference resolution.
/// # Errors
/// Rejects mismatched source bytes, actor fields or root review structure.
pub fn validate_source(
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    data: &RuntimeRecoveryEvidence,
) -> RecoveryResult<()> {
    data.validate().map_err(|_| RecoveryError("invalid runtime recovery facts"))?;
    if source.payload_hash() != data.source_hash
        || source.related_source_record_ids() != related_ids(data)
    {
        return Err(RecoveryError("runtime recovery source hash or exact references differ"));
    }
    match &data.event {
        RuntimeRecoveryEvent::InterruptedTurn(p) => {
            if source.kind() != CanonicalSourceKind::RuntimeBoundary
                || matches!(source.role(), CanonicalRole::User | CanonicalRole::Orchestra)
                || source.runtime().runtime_turn_ref().value() != Some(p.child_turn_id.as_str())
            {
                return Err(RecoveryError("interruption differs from its observed actor"));
            }
        }
        RuntimeRecoveryEvent::NonExecutionProof(p) => {
            if source.kind() != CanonicalSourceKind::RuntimeBoundary
                || source.role() != CanonicalRole::Orchestra
                || source.runtime().runtime_session_ref().value()
                    != Some(p.parent_session_id.as_str())
                || source.runtime().runtime_turn_ref().value() != Some(p.parent_turn_id.as_str())
                || source.runtime().runtime_agent_id() != &ProvenanceRef::Unavailable
                || source.runtime().parent_logical_agent_id() != &ProvenanceRef::NotApplicable
            {
                return Err(RecoveryError(
                    "non-execution proof differs from its original root call",
                ));
            }
        }
        RuntimeRecoveryEvent::ReturnProof(p) => {
            let body = CompletedReturnSource::decode(source.payload())
                .map_err(|_| RecoveryError("invalid original return source framing"))?;
            if source.kind() != CanonicalSourceKind::RuntimeBoundary
                || matches!(source.role(), CanonicalRole::User | CanonicalRole::Orchestra)
                || source.runtime().runtime_session_ref().value()
                    != Some(p.parent_session_id.as_str())
                || source.runtime().runtime_turn_ref().value() != Some(p.child_turn_id.as_str())
                || source.runtime().runtime_agent_id().value() != Some(p.child_agent_id.as_str())
                || Sha256Digest::of_payload(&body.final_payload) != p.final_hash
            {
                return Err(RecoveryError(
                    "runtime return proof differs from original actor or final bytes",
                ));
            }
        }
        RuntimeRecoveryEvent::RootReview(r) => {
            if source.kind() != CanonicalSourceKind::OrchestraJudgment
                || source.role() != CanonicalRole::Orchestra
                || source.runtime().runtime_agent_id() != &ProvenanceRef::Unavailable
                || source.runtime().parent_logical_agent_id() != &ProvenanceRef::NotApplicable
                || state.attempt().is_none_or(|a| {
                    a.sequence() != r.attempt_sequence || a.stage() != source.stage()
                })
            {
                return Err(RecoveryError(
                    "runtime recovery review differs from the root or attempt",
                ));
            }
            RecoveryReviewInput::decode(source.payload())?;
        }
        RuntimeRecoveryEvent::ExecutionEndProof(p) => {
            if source.kind() != CanonicalSourceKind::RuntimeBoundary
                || matches!(source.role(), CanonicalRole::User | CanonicalRole::Orchestra)
                || source.runtime().runtime_session_ref().value()
                    != Some(p.parent_session_id.as_str())
                || source.runtime().runtime_turn_ref().value() != Some(p.child_turn_id.as_str())
                || source.runtime().runtime_agent_id().value() != Some(p.child_session_id.as_str())
            {
                return Err(RecoveryError("execution completion differs from its original actor"));
            }
        }
    }
    Ok(())
}

/// Revalidates one durable control using only its canonical prefix and original source bytes.
/// # Errors
/// Rejects stale heads, wrong original dispatches, superseded roots and invalid review lineage.
pub fn validate_record(
    row: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> RecoveryResult<()> {
    let data = decode(row)?.ok_or(RecoveryError("record is not runtime recovery"))?;
    let mut state = CycleState::start();
    for previous in prior {
        state = previous
            .validate_replay(state)
            .map_err(|_| RecoveryError("invalid recovery prefix state"))?;
    }
    validate_event(prior, state, row.source(), &data)
}

pub(crate) fn validate_event(
    prior: &[StoredCanonicalSource],
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    data: &RuntimeRecoveryEvidence,
) -> RecoveryResult<()> {
    validate_source(state, source, data)?;
    let head = prior.last().ok_or(RecoveryError("runtime recovery lacks canonical head"))?;
    if head.source().record_id() != data.head_id || head.source().envelope_hash() != data.head_hash
    {
        return Err(RecoveryError("runtime recovery selected a stale canonical head"));
    }
    match &data.event {
        RuntimeRecoveryEvent::InterruptedTurn(p) => {
            let bound = interruption::bound(prior, state, p)?;
            let injection = bound.reservation().injection();
            if source.runtime().runtime_session_ref().value() != Some(bound.runtime_session_id())
                || source.runtime().runtime_agent_id().value() != Some(bound.runtime_agent_id())
                || source.runtime().logical_agent_id().value() != Some(injection.logical_agent_id())
                || source.runtime().parent_logical_agent_id().value()
                    != Some(injection.expected_logical_parent_id())
                || source.stage() != injection.attempt().stage()
                || source.role() != injection.target_role()
            {
                return Err(RecoveryError("interruption changed its original assignment or actor"));
            }
        }
        RuntimeRecoveryEvent::NonExecutionProof(p) => {
            let injection = instruction(prior, &p.injection_id)?;
            let pre = record(prior, &p.pre_id)?;
            let Some(PersistedCycleAction::DelegatedDispatch(dispatch)) = pre.action() else {
                return Err(RecoveryError("non-execution proof lacks an original dispatch Pre"));
            };
            let correlation = dispatch.boundary().correlation();
            let view = DelegatedLifecycleService::project_snapshot(prior, state)
                .map_err(|_| RecoveryError("invalid rejected dispatch snapshot"))?;
            if record(prior, &p.injection_id)?.source().payload_hash() != p.injection_hash
                || injection.expected_runtime_session_id() != p.parent_session_id
                || injection.expected_runtime_turn_id() != p.parent_turn_id
                || source.runtime().logical_agent_id().value()
                    != Some(injection.expected_logical_parent_id())
                || source.stage() != injection.attempt().stage()
                || dispatch.boundary().phase()
                    != ody_domain::canonical_delegation::DelegatedDispatchPhase::PreToolUse
                || correlation.tool_use_id() != p.call_id
                || correlation.tool_name() != p.tool_name
                || pre.source().related_source_record_ids().first() != Some(&p.injection_id)
                || !matches!(view, DurableDelegatedLifecycleView::DispatchPreObserved(ref pending)
                    if pending.pre_record_id() == p.pre_id && pending.reservation().injection_record_id() == p.injection_id)
            {
                return Err(RecoveryError(
                    "rejection does not prove non-execution of the selected original dispatch",
                ));
            }
        }
        RuntimeRecoveryEvent::ExecutionEndProof(p) => {
            let original = record(prior, &p.injection_id)?;
            let injected = instruction(prior, &p.injection_id)?;
            let pre = record(prior, &p.pre_id)?;
            let post = record(prior, &p.post_id)?;
            use ody_domain::canonical_delegation::DelegatedDispatchPhase;
            if original.source().payload_hash() != p.injection_hash
                || injected.expected_runtime_session_id() != p.parent_session_id
                || injected.expected_runtime_turn_id() != p.parent_turn_id
                || pre.source().related_source_record_ids().first().map(String::as_str)
                    != Some(p.injection_id.as_str())
                || post.source().related_source_record_ids() != [p.pre_id.as_str()]
                || !matches!(pre.action(), Some(PersistedCycleAction::DelegatedDispatch(a)) if a.boundary().phase() == DelegatedDispatchPhase::PreToolUse)
                || !matches!(post.action(), Some(PersistedCycleAction::DelegatedDispatch(a)) if a.boundary().phase() == DelegatedDispatchPhase::PostToolUse
                    && a.boundary().runtime_agent_candidate().is_none_or(|id| id == p.child_session_id))
                || source.stage() != injected.attempt().stage()
                || source.role() != injected.target_role()
                || source.runtime().logical_agent_id().value() != Some(injected.logical_agent_id())
                || source.runtime().parent_logical_agent_id().value()
                    != Some(injected.expected_logical_parent_id())
            {
                return Err(RecoveryError(
                    "execution completion changed the original selected assignment",
                ));
            }
            if let Some(id) = &p.followup_pre_id {
                let followup = record(prior, id)?;
                if !super::delegated_lifecycle_service::followup::decode(followup).map_err(|_| RecoveryError("invalid completion followup"))?.is_some_and(|data|
                    data.injection_id == p.injection_id && matches!(data.event,
                        ody_domain::canonical_delegation::followup::DelegatedFollowupEvent::Pre { .. })) {
                    return Err(RecoveryError("execution completion has no actual followup Pre"));
                }
            }
        }
        RuntimeRecoveryEvent::ReturnProof(p) => {
            if prior.iter().any(|row| decode(row).ok().flatten().is_some_and(|data|
                matches!(data.event, RuntimeRecoveryEvent::ReturnProof(first)
                    if first.injection_id == p.injection_id && first.child_agent_id == p.child_agent_id
                        && first.child_turn_id == p.child_turn_id && first.final_hash != p.final_hash))) {
                return Err(RecoveryError("completed final differs from its first durable proof"));
            }

            let body = CompletedReturnSource::decode(source.payload())
                .map_err(|_| RecoveryError("malformed completed return source"))?;
            let target = return_ingestion::identify(
                prior,
                &return_ingestion::ReturnObservation {
                    parent_session: &p.parent_session_id,
                    child_turn: &p.child_turn_id,
                    agent_id: &p.child_agent_id,
                    agent_type: p.agent_type.value(),
                    final_payload: &body.final_payload,
                },
            )
            .map_err(|_| RecoveryError("runtime return lacks exact original lineage"))?
            .ok_or(RecoveryError("runtime return has no original selected dispatch"))?;
            let injected = target.reservation.injection();
            if target.reservation.injection_record_id() != p.injection_id
                || target.reservation.injection_hash() != p.injection_hash
                || target.pre_id != p.pre_id
                || target.pending.as_ref().is_none_or(|v| v.post_record_id() != p.post_id)
                || target
                    .followup
                    .as_ref()
                    .and_then(|f| f.pre())
                    .map(CanonicalSourceEnvelope::record_id)
                    != p.followup_pre_id.as_deref()
                || injected.expected_runtime_turn_id() != p.parent_turn_id
                || source.stage() != injected.attempt().stage()
                || source.role() != injected.target_role()
                || source.runtime().logical_agent_id().value() != Some(injected.logical_agent_id())
                || source.runtime().parent_logical_agent_id().value()
                    != Some(injected.expected_logical_parent_id())
            {
                return Err(RecoveryError(
                    "runtime proof changed the original instruction, Pre/Post, attempt or actor",
                ));
            }
        }
        RuntimeRecoveryEvent::RootReview(r) => {
            let owner = current_owner(prior)?;
            if owner.source().record_id() != r.authority_id
                || source.runtime().runtime_session_ref()
                    != owner.source().runtime().runtime_session_ref()
                || source.runtime().runtime_turn_ref()
                    != owner.source().runtime().runtime_turn_ref()
                || RecoveryReviewInput::decode(source.payload())?.projection(
                    prior,
                    state,
                    source.payload(),
                )? != *data
            {
                return Err(RecoveryError(
                    "runtime recovery review is not the exact current root submission",
                ));
            }
            for id in &r.evidence_ids {
                record(prior, id)?;
            }
            if let Some(id) = &r.injection_id {
                let injected = instruction(prior, id)?;
                if state.attempt().is_none_or(|a| {
                    a.sequence() != injected.attempt().sequence()
                        || a.stage() != injected.attempt().stage()
                }) {
                    return Err(RecoveryError("recovery review selected another original attempt"));
                }
            }
            interruption::continuation(prior, state, r)?;
            if r.method == RuntimeRecoveryMethod::RetryStage {
                if !matches!(state.view(), CycleStateView::Active(_)) {
                    return Err(RecoveryError(
                        "runtime retry cannot unblock a control or close-operation state",
                    ));
                }
                let view = DelegatedLifecycleService::project_snapshot(prior, state)
                    .map_err(|_| RecoveryError("invalid retry delegation"))?;
                let original_id = r
                    .injection_id
                    .as_deref()
                    .ok_or(RecoveryError("retry lacks original instruction"))?;
                let original = instruction(prior, original_id)?;
                if view
                    .injection()
                    .is_none_or(|current| current.dispatch_id() != original.dispatch_id())
                    || !r.evidence_ids.iter().any(|id| {
                        id == original_id
                            || record(prior, id).is_ok_and(|row| {
                                row.source()
                                    .related_source_record_ids()
                                    .iter()
                                    .any(|related| related == original_id)
                            })
                    })
                {
                    return Err(RecoveryError(
                        "retry review lacks the current original assignment and its selected execution evidence",
                    ));
                }
                if matches!(view, super::delegated_lifecycle_service::DurableDelegatedLifecycleView::ResultReceivedUnjudged(_)) {
                    return Err(RecoveryError("a returned result requires normal root review before retry"));
                }
                if r.execution == ody_domain::canonical_recovery::runtime::ExecutionDisposition::NotStarted
                    && !matches!(view, super::delegated_lifecycle_service::DurableDelegatedLifecycleView::DispatchReserved(_))
                    && !r.evidence_ids.iter().any(|id| prior.iter().find(|row| row.source().record_id() == id)
                        .and_then(|row| decode(row).ok().flatten())
                        .is_some_and(|data| matches!(data.event, RuntimeRecoveryEvent::NonExecutionProof(p)
                            if Some(p.injection_id.as_str()) == r.injection_id.as_deref()
                            && matches!(&view, DurableDelegatedLifecycleView::DispatchPreObserved(pre)
                                if pre.pre_record_id() == p.pre_id)))) {
                    return Err(RecoveryError("a consumed Pre requires actual execution completion evidence before retry"));
                }
                if r.execution
                    == ody_domain::canonical_recovery::runtime::ExecutionDisposition::Ended
                {
                    let rejected =
                        super::delegated_lifecycle_service::followup::current_completed_return(
                            prior, state,
                        )
                        .map_err(|_| {
                            RecoveryError("invalid completed followup acceptance evidence")
                        })?;
                    let rejected_proof_selected = rejected.is_some_and(|value|
                        value.disposition == super::delegated_lifecycle_service::followup::CompletedFollowupDisposition::WouldReplaceActualFailure
                            && r.evidence_ids.iter().any(|id| id == value.proof.source().record_id()));
                    let ended_proof_selected = current_execution_end(prior, state)?
                        .is_some_and(|row| r.evidence_ids.iter()
                            .any(|id| id == row.source().record_id()));
                    if !rejected_proof_selected && !ended_proof_selected {
                        return Err(RecoveryError("retry requires the selected original execution completion with an unavailable return or a verified FAIL-to-PASS rejection"));
                    }
                }
            }
        }
    }
    Ok(())
}

/// The latest admitted formal root boundary; never an actor borrowed from a previous session.
/// # Errors
/// Rejects a cycle without an admitted root.
pub fn current_owner(records: &[StoredCanonicalSource]) -> RecoveryResult<&StoredCanonicalSource> {
    records
        .iter()
        .enumerate()
        .rev()
        .find(|(i, _)| {
            current_formal_root_record_is_exact(records, *i)
                || recovery_handoff_record_is_exact(records, *i)
        })
        .map(|(_, row)| row)
        .ok_or(RecoveryError("runtime recovery lacks a current formal owner"))
}

/// Requires a recovered binding to name an earlier typed proof for its exact original identity.
/// # Errors
/// Rejects missing/wrong proofs without altering historical XDB2 validation.
pub fn validate_binding(
    bound: &RuntimeBoundDispatch,
    prior: &[StoredCanonicalSource],
) -> RecoveryResult<()> {
    let Some(id) = bound.recovery_proof_id() else { return Ok(()) };
    let row = record(prior, id)?;
    let data = decode(row)?;
    if let Some(RuntimeRecoveryEvidence {
        event: RuntimeRecoveryEvent::ExecutionEndProof(p), ..
    }) = &data
    {
        if p.injection_id != bound.reservation().injection_record_id()
            || p.pre_id != bound.pending_dispatch().pre_record_id()
            || p.post_id != bound.pending_dispatch().post_record_id()
            || p.parent_session_id != bound.runtime_session_id()
            || p.child_turn_id != bound.child_runtime_turn_id()
            || !bound.matches_runtime_agent_id(&p.child_session_id)
            || p.followup_pre_id.is_some()
            || bound.runtime_agent_type()
                != return_ingestion::established_agent_type(prior, &p.pre_id)
        {
            return Err(RecoveryError(
                "recovered identity differs from its original execution completion",
            ));
        }
        return Ok(());
    }
    let Some(RuntimeRecoveryEvidence { event: RuntimeRecoveryEvent::ReturnProof(p), .. }) = data
    else {
        return Err(RecoveryError("recovered binding does not name a return proof"));
    };
    if p.injection_id != bound.reservation().injection_record_id()
        || p.pre_id != bound.pending_dispatch().pre_record_id()
        || p.post_id != bound.pending_dispatch().post_record_id()
        || p.parent_session_id != bound.runtime_session_id()
        || p.child_turn_id != bound.child_runtime_turn_id()
        || !bound.matches_runtime_agent_id(&p.child_agent_id)
        || p.agent_type.value() != bound.runtime_agent_type()
        || p.followup_pre_id.is_some()
    {
        return Err(RecoveryError("recovered binding differs from its original proof"));
    }
    Ok(())
}

/// Checks the exact recovery append against a read-only snapshot before execution admission.
/// The write path repeats this check and retains the canonical store's atomic commit gate.
/// # Errors
/// Rejects changed replays, stale snapshots, invalid evidence or root authority.
pub fn validate_append(
    records: &[StoredCanonicalSource],
    state: CycleState,
    order: u64,
    source: &CanonicalSourceEnvelope,
    data: &RuntimeRecoveryEvidence,
) -> RecoveryResult<()> {
    let end = records
        .iter()
        .position(|r| r.source().record_id() == source.record_id())
        .unwrap_or(records.len());
    if end as u64 != order || records.get(end).is_some_and(|r| r.source() != source) {
        return Err(RecoveryError("runtime recovery replay or snapshot changed"));
    }
    validate_event(&records[..end], state, source, data)
}

/// State-neutral append gate using existing canonical ordering and readback checks.
pub struct RuntimeRecoveryService {
    evidence: CanonicalEvidenceService,
}
impl RuntimeRecoveryService {
    /// Composes with the existing canonical store; no separate pending table is needed.
    pub fn new(store: impl CanonicalEvidenceStore + 'static) -> Self {
        Self { evidence: CanonicalEvidenceService::new(store) }
    }

    /// Stores source proof or root review, or resumes its exact original commit.
    /// # Errors
    /// Rejects changed input, stale heads, invalid authority or closed control gates.
    pub fn append(
        &self,
        state: CycleState,
        order: u64,
        source: CanonicalSourceEnvelope,
        data: RuntimeRecoveryEvidence,
    ) -> Result<CanonicalCommitReceipt, Box<dyn std::error::Error + Send + Sync>> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        validate_append(&records, state, order, &source, &data)?;
        Ok(self.evidence.append_control_action(
            state,
            order,
            source,
            PersistedControlKind::RuntimeRecovery,
            data.encode(),
        )?)
    }

    /// Applies the existing Stage retry exactly once after the root review is durable.
    /// # Errors
    /// Rejects stale reviews, new intervening evidence, changed ownership and another attempt.
    pub fn apply_reviewed_retry(
        &self,
        cycle_id: &str,
        review_id: &str,
    ) -> Result<CanonicalCommitReceipt, Box<dyn std::error::Error + Send + Sync>> {
        let records = self.evidence.read_cycle(cycle_id)?;
        let review = record(&records, review_id)?;
        let Some(RuntimeRecoveryEvidence { event: RuntimeRecoveryEvent::RootReview(data), .. }) =
            decode(review)?
        else {
            return Err(RecoveryError("retry requires an explicit root review").into());
        };
        if data.method != RuntimeRecoveryMethod::RetryStage {
            return Err(RecoveryError("review did not select RetryStage").into());
        }
        let id = format!("{review_id}-retry");
        let end =
            records.iter().position(|r| r.source().record_id() == id).unwrap_or(records.len());
        let prior = &records[..end];
        let state = replay(prior)?;
        let source = if let Some(stored) = records.get(end) {
            stored.source().clone()
        } else {
            CanonicalSourceEnvelope::new(
                CanonicalSourceInput {
                    record_id: id.clone(),
                    cycle_id: cycle_id.to_owned(),
                    source_ref: id,
                    stage: review.source().stage(),
                    role: CanonicalRole::Orchestra,
                    kind: CanonicalSourceKind::OrchestraJudgment,
                    captured_at: review.source().captured_at().to_owned(),
                    runtime: review.source().runtime().clone(),
                    related_source_record_ids: vec![review_id.to_owned()],
                },
                RuntimeRetryEvidence {
                    review_id: review_id.to_owned(),
                    review_hash: review.source().payload_hash(),
                }
                .encode(),
            )?
        };
        validate_retry_source(prior, state, &source)?;
        Ok(self
            .evidence
            .append_delegated_judgment(
                state,
                end as u64,
                source,
                super::delegation_recovery_service::retry_kind(state)?,
                data.rationale,
                NextDecision::RetryCurrent,
            )?
            .receipt())
    }
}

/// Identifies only the versioned explicit runtime retry payload.
#[must_use]
pub fn is_retry(row: &StoredCanonicalSource) -> bool {
    matches!(row.action(), Some(PersistedCycleAction::Judgment(_)))
        && row.source().payload().starts_with(b"XRT1")
}

/// Replays one exact retry using its original root review and unchanged intervening head.
/// # Errors
/// Rejects unreviewed retries, stale owners, altered rationale or a non-retry transition.
pub fn validate_retry(
    row: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> RecoveryResult<()> {
    let state = replay(prior)?;
    let review = validate_retry_source(prior, state, row.source())?;
    let Some(PersistedCycleAction::Judgment(action)) = row.action() else {
        return Err(RecoveryError("runtime retry has no judgment"));
    };
    if action.kind() != super::delegation_recovery_service::retry_kind(state)?
        || action.next() != NextDecision::RetryCurrent
        || action.rationale() != review.rationale
    {
        return Err(RecoveryError("runtime retry differs from the reviewed transition"));
    }
    Ok(())
}

fn validate_retry_source(
    prior: &[StoredCanonicalSource],
    state: CycleState,
    source: &CanonicalSourceEnvelope,
) -> RecoveryResult<RuntimeRecoveryReview> {
    let retry = RuntimeRetryEvidence::decode(source.payload())
        .map_err(|_| RecoveryError("invalid runtime retry evidence"))?;
    let review = record(prior, &retry.review_id)?;
    let position = prior
        .iter()
        .position(|r| r.source().record_id() == retry.review_id)
        .ok_or(RecoveryError("retry review absent"))?;
    validate_record(review, &prior[..position])?;
    let Some(RuntimeRecoveryEvidence { event: RuntimeRecoveryEvent::RootReview(data), .. }) =
        decode(review)?
    else {
        return Err(RecoveryError("retry requires a root review"));
    };
    if prior.last() != Some(review)
        || review.source().payload_hash() != retry.review_hash
        || data.method != RuntimeRecoveryMethod::RetryStage
        || source.runtime() != review.source().runtime()
        || source.stage() != review.source().stage()
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::OrchestraJudgment
        || source.related_source_record_ids() != [retry.review_id]
        || state
            .attempt()
            .is_none_or(|a| a.sequence() != data.attempt_sequence || a.stage() != source.stage())
    {
        return Err(RecoveryError("runtime retry review is stale, changed or for another attempt"));
    }
    Ok(data)
}

/// Retains the original strict work input when the current judgment is an explicit recovery retry.
/// # Errors
/// Rejects invalid retry evidence or a missing original instruction.
pub fn recovery_injection_for_retry(
    records: &[StoredCanonicalSource],
    judgment: &StoredCanonicalSource,
) -> RecoveryResult<Option<CompleteDelegatedInjection>> {
    if !is_retry(judgment) {
        return Ok(None);
    }
    let position = records
        .iter()
        .position(|r| r.source().record_id() == judgment.source().record_id())
        .ok_or(RecoveryError("runtime retry is absent"))?;
    validate_retry(judgment, &records[..position])?;
    let retry = RuntimeRetryEvidence::decode(judgment.source().payload())
        .map_err(|_| RecoveryError("invalid runtime retry"))?;
    let Some(RuntimeRecoveryEvidence { event: RuntimeRecoveryEvent::RootReview(review), .. }) =
        decode(record(records, &retry.review_id)?)?
    else {
        return Err(RecoveryError("runtime retry lacks root review"));
    };
    instruction(
        records,
        review.injection_id.as_deref().ok_or(RecoveryError("retry lacks original instruction"))?,
    )
    .map(Some)
}

fn replay(records: &[StoredCanonicalSource]) -> RecoveryResult<CycleState> {
    records.iter().try_fold(CycleState::start(), |state, row| {
        row.validate_replay(state)
            .map_err(|_| RecoveryError("runtime recovery prefix cannot replay"))
    })
}

fn record<'a>(
    records: &'a [StoredCanonicalSource],
    id: &str,
) -> RecoveryResult<&'a StoredCanonicalSource> {
    records
        .iter()
        .find(|r| r.source().record_id() == id)
        .ok_or(RecoveryError("runtime recovery reference is absent"))
}

fn instruction(
    records: &[StoredCanonicalSource],
    id: &str,
) -> RecoveryResult<CompleteDelegatedInjection> {
    let row = record(records, id)?;
    if row.source().kind() != CanonicalSourceKind::InjectionBundle {
        return Err(RecoveryError("recovery instruction has another source kind"));
    }
    CompleteDelegatedInjection::decode(row.source().payload())
        .map_err(|_| RecoveryError("invalid recovery instruction"))
}
