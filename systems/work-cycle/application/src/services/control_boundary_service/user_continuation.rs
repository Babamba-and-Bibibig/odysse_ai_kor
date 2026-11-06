//! Exact, state-neutral continuation of the current formal root turn.

use ody_domain::canonical_control::RecoveryAuthority;
use ody_domain::canonical_cycle::{CanonicalStage, CycleState, CycleStateView};
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceKind, PersistedControlKind,
    PersistedCycleAction, ProvenanceRef,
};

use crate::ports::canonical_evidence_store::{CanonicalCommitReceipt, StoredCanonicalSource};
use crate::services::canonical_evidence_service::replay_ordered_records;

use super::{
    ControlBoundaryError, ControlBoundaryResult, ControlBoundaryService, exact_recovery_authority,
    is_cycle_user, validate_complete_control_continuity,
};

fn continuation_stage(state: CycleState) -> Option<CanonicalStage> {
    match state.view() {
        CycleStateView::Active(attempt)
        | CycleStateView::ReportCloseOperations(attempt)
        | CycleStateView::Blocked(attempt) => Some(attempt.stage()),
        CycleStateView::Waiting { resume_at, .. } => Some(resume_at),
        CycleStateView::InterruptHandoffPending(_)
        | CycleStateView::InterruptedHandoffComplete
        | CycleStateView::FinalClose => None,
        _ => None,
    }
}

pub(crate) fn validate_user_continuation_source(
    before: CycleState,
    source: &CanonicalSourceEnvelope,
    projection: &[u8],
) -> bool {
    let Ok(authority) = RecoveryAuthority::decode(projection) else { return false };
    continuation_stage(before) == Some(source.stage())
        && raw_source_matches_authority(source, &authority, true)
}

pub(crate) fn current_user_continuation_source(
    source: &CanonicalSourceEnvelope,
    projection: &[u8],
) -> bool {
    RecoveryAuthority::decode(projection)
        .is_ok_and(|authority| raw_source_matches_authority(source, &authority, false))
}

fn raw_source_matches_authority(
    source: &CanonicalSourceEnvelope,
    authority: &RecoveryAuthority,
    stored: bool,
) -> bool {
    let Ok(raw) = serde_json::from_slice::<serde_json::Value>(source.payload()) else {
        return false;
    };
    let Some(raw) = raw.as_object() else { return false };
    let Some(prompt) = raw.get("prompt").and_then(serde_json::Value::as_str) else {
        return false;
    };
    let runtime = source.runtime();
    source.role() == CanonicalRole::User
        && source.kind() == CanonicalSourceKind::UserBoundary
        && source.record_id()
            == format!("{}-codex-user-continuation-{}", source.cycle_id(), source.payload_hash())
        && raw.get("hook_event_name").and_then(serde_json::Value::as_str)
            == Some("UserPromptSubmit")
        && raw.get("session_id").and_then(serde_json::Value::as_str)
            == runtime.runtime_session_ref().value()
        && raw.get("turn_id").and_then(serde_json::Value::as_str)
            == runtime.runtime_turn_ref().value()
        && raw.get("subagent").is_none_or(serde_json::Value::is_null)
        && runtime.runtime_session_ref().value() == Some(authority.runtime_session_id())
        && runtime.runtime_turn_ref().value().is_some()
        && runtime.logical_agent_id().value().is_some()
        && runtime.runtime_agent_id() == &ProvenanceRef::NotApplicable
        && runtime.parent_logical_agent_id() == &ProvenanceRef::NotApplicable
        && !prompt.trim().is_empty()
        && !prompt.contains('\0')
        && if stored {
            ody_domain::cycle_prompt::STORED_PROFILES.iter().any(|markers| markers.stored_plain(prompt))
                || ody_domain::cycle_prompt::CURRENT.stored_plain(prompt)
        } else {
            ody_domain::cycle_prompt::CURRENT.plain(prompt)
        }
}

pub(crate) fn record_matches_authority(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
    authority: &RecoveryAuthority,
) -> bool {
    let Some(PersistedCycleAction::Control(action)) = record.action() else { return false };
    let Some(predecessor) = prior.last() else { return false };
    let source = record.source();
    let runtime = source.runtime();
    action.kind() == PersistedControlKind::UserContinuation
        && action.projection_payload() == authority.encode()
        && record.before_state() == record.after_state()
        && record.before_state() == predecessor.after_state()
        && source.cycle_id() == predecessor.source().cycle_id()
        && source.related_source_record_ids() == [predecessor.source().record_id().to_owned()]
        && raw_source_matches_authority(source, authority, true)
        && is_cycle_user(runtime, prior)
}

/// Verifies one stored continuation against the authority established by its earlier prefix.
pub(crate) fn user_continuation_record_is_exact(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> bool {
    if !matches!(record.action(), Some(PersistedCycleAction::Control(action))
        if action.kind() == PersistedControlKind::UserContinuation)
    {
        return false;
    }
    exact_recovery_authority(prior)
        .is_ok_and(|authority| record_matches_authority(record, prior, &authority))
}

impl ControlBoundaryService {
    /// Appends an exact user prompt, including another prompt in the same root turn, without
    /// changing cycle state.
    ///
    /// The caller supplies the actual UserPrompt source and its current durable authority. A
    /// repeated record ID is accepted only through the canonical store's exact replay check.
    ///
    /// # Errors
    /// Rejects an unproven root, pending control, changed authority, or non-exact replay.
    pub fn append_user_continuation(
        &self,
        cycle_id: &str,
        source: &CanonicalSourceEnvelope,
        authority: &RecoveryAuthority,
    ) -> ControlBoundaryResult<CanonicalCommitReceipt> {
        let records = self.evidence.read_cycle(cycle_id)?;
        let prefix = super::mutation_prefix(&records, source.record_id());
        let state = replay_ordered_records(prefix)?;
        if source.cycle_id() != cycle_id
            || exact_recovery_authority(prefix).as_ref().ok() != Some(authority)
            || !validate_user_continuation_source(state, source, &authority.encode())
            || !is_cycle_user(source.runtime(), prefix)
            || prefix.last().is_none_or(|head| {
                source.related_source_record_ids() != [head.source().record_id().to_owned()]
            })
        {
            return Err(ControlBoundaryError::InvalidControlSource);
        }
        if prefix.len() == records.len() {
            if !current_user_continuation_source(source, &authority.encode()) {
                return Err(ControlBoundaryError::InvalidControlSource);
            }
            validate_complete_control_continuity(prefix)?;
        }
        Ok(self.evidence.append_control_action(
            state,
            prefix.len() as u64,
            source.clone(),
            PersistedControlKind::UserContinuation,
            authority.encode(),
        )?)
    }
}
