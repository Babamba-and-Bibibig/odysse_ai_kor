use super::*;
use crate::services::control_boundary_service::ControlBoundaryService;
use ody_domain::canonical_close::FailureTerminationEvidence;

pub(crate) fn validate_failure_termination_source(
    prefix: &[StoredCanonicalSource],
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    evidence: &FailureTerminationEvidence,
) -> CloseStreamValidationResult<()> {
    let invalid = || CloseStreamValidationError::InvalidFinalSource;
    let authority =
        ControlBoundaryService::recovery_authority_from_snapshot(prefix).map_err(|_| invalid())?;
    let reviewed = record_ids(prefix);
    let raw: serde_json::Value =
        serde_json::from_slice(evidence.exact_stop()).map_err(|_| invalid())?;
    let session = raw.get("session_id").and_then(serde_json::Value::as_str);
    let turn = raw.get("turn_id").and_then(serde_json::Value::as_str);
    let runtime = source.runtime();
    let hash = Sha256Digest::of_payload(evidence.exact_stop());
    let current = prefix
        .iter()
        .enumerate()
        .rev()
        .find(|(position, _)| {
            *position == 0 || current_formal_root_record_is_exact(prefix, *position)
        })
        .map(|(_, record)| record.source());
    if !evidence.matches_state(state)
        || source.kind() != CanonicalSourceKind::FinalClose
        || source.role() != CanonicalRole::Orchestra
        || source.stage() != state.attempt().ok_or_else(invalid)?.stage()
        || source.cycle_id() != evidence.cycle_id()
        || reviewed.is_empty()
        || source.related_source_record_ids() != reviewed
        || evidence.reviewed_source_record_ids() != reviewed
        || raw.get("hook_event_name").and_then(serde_json::Value::as_str) != Some("Stop")
        || session != Some(authority.runtime_session_id())
        || !turn.is_some_and(exact_nonblank_text)
        || session != runtime.runtime_session_ref().value()
        || turn != runtime.runtime_turn_ref().value()
        || current.is_none_or(|owner| {
            owner.runtime().runtime_session_ref().value() != session
                || owner.runtime().runtime_turn_ref().value() != turn
        })
        || runtime.logical_agent_id().value() != Some(authority.root_logical_agent_id())
        || runtime.runtime_agent_id() != &ProvenanceRef::NotApplicable
        || runtime.parent_logical_agent_id() != &ProvenanceRef::NotApplicable
        || raw.get("agent_id").and_then(serde_json::Value::as_str).is_some()
        || source.record_id() != format!("{}-codex-failure-termination-{hash}", source.cycle_id())
        || source.source_ref() != format!("{}:codex-failure-termination:{hash}", source.cycle_id())
    {
        return Err(invalid());
    }
    if let FailureTerminationEvidence::V2(value) = evidence {
        crate::services::operational_failure_service::validate_close(prefix, state, value)
            .map_err(|_| invalid())?;
    }
    Ok(())
}

pub(crate) fn exact_failure_termination_final_close(
    records: &[StoredCanonicalSource],
) -> CloseStreamValidationResult<FailureTerminationEvidence> {
    let final_record = records.last().ok_or(CloseStreamValidationError::FinalCloseNotProved)?;
    let Some(PersistedCycleAction::Judgment(action)) = final_record.action() else {
        return Err(CloseStreamValidationError::FinalCloseNotProved);
    };
    if !matches!(action.kind(), JudgmentKind::FailureTerminated | JudgmentKind::OperationalFailureTerminated)
        || action.next() != NextDecision::FinalClose
        || replay_ordered_records(records)?.view() != CycleStateView::FinalClose
    {
        return Err(CloseStreamValidationError::FinalCloseNotProved);
    }
    let prefix = &records[..records.len() - 1];
    let evidence = FailureTerminationEvidence::decode(final_record.source().payload())?;
    if evidence.judgment() != (action.kind(), action.next()) {
        return Err(CloseStreamValidationError::InvalidFinalSource);
    }
    validate_failure_termination_source(
        prefix,
        replay_ordered_records(prefix)?,
        final_record.source(),
        &evidence,
    )?;
    Ok(evidence)
}
