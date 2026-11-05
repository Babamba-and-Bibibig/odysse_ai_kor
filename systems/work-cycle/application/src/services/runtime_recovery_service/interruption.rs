//! Same-worker continuation after an observed interruption; never execution-end evidence.

use super::*;
use ody_domain::canonical_recovery::runtime::{ExecutionDisposition, RuntimeInterruptedTurn};

/// Latest applicable observation; its turn must still belong to the unfinished assignment.
pub fn current(
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> Option<(&StoredCanonicalSource, RuntimeBoundDispatch)> {
    records.iter().rev().find_map(|row| {
        let RuntimeRecoveryEvent::InterruptedTurn(observation) = decode(row).ok().flatten()?.event
        else {
            return None;
        };
        Some((row, bound(records, state, &observation).ok()?))
    })
}

/// Resolves the interrupted turn against the current original assignment.
pub fn bound(
    records: &[StoredCanonicalSource],
    state: CycleState,
    observation: &RuntimeInterruptedTurn,
) -> RecoveryResult<RuntimeBoundDispatch> {
    let view = DelegatedLifecycleService::project_snapshot(records, state)
        .map_err(|_| RecoveryError("invalid interrupted assignment"))?;
    let bound = match &view {
        DurableDelegatedLifecycleView::RuntimeBound(bound)
            if observation.followup_pre_id.is_none()
                && observation.child_turn_id == bound.child_runtime_turn_id() =>
        {
            bound
        }
        DurableDelegatedLifecycleView::FollowupPending(pending)
            if pending.pre().is_some_and(|pre| {
                Some(pre.record_id()) == observation.followup_pre_id.as_deref()
            }) && !pending.post_failed()
                && observation.child_turn_id != pending.predecessor_turn_id()
                && observation.child_turn_id != pending.bound().child_runtime_turn_id() =>
        {
            pending.bound()
        }
        // A new root turn may review an unused continuation again.
        DurableDelegatedLifecycleView::FollowupPending(pending)
            if pending.pre().is_none()
                && pending.interruption_id().is_some()
                && observation.child_turn_id == pending.predecessor_turn_id() =>
        {
            pending.bound()
        }
        _ => return Err(RecoveryError("interruption is not the current unfinished worker turn")),
    };
    if bound.binding_record_id() != observation.binding_id
        || bound.reservation().injection_record_id() != observation.injection_id
    {
        return Err(RecoveryError("interruption changed the original worker binding"));
    }
    Ok(bound.clone())
}

/// Selects a root's explicit Continue instruction without treating interruption as completion.
pub fn continuation(
    records: &[StoredCanonicalSource],
    state: CycleState,
    review: &RuntimeRecoveryReview,
) -> RecoveryResult<Option<(RuntimeBoundDispatch, String, RuntimeInterruptedTurn)>> {
    let observations = review
        .evidence_ids
        .iter()
        .filter_map(|id| {
            let row = records.iter().find(|row| row.source().record_id() == id)?;
            match decode(row).ok().flatten()?.event {
                RuntimeRecoveryEvent::InterruptedTurn(observation) => Some((id, observation)),
                _ => None,
            }
        })
        .collect::<Vec<_>>();
    if review.method != RuntimeRecoveryMethod::Continue || observations.is_empty() {
        return Ok(None);
    }
    let [(id, observation)] = observations.as_slice() else {
        return Err(RecoveryError("Continue must select one exact interrupted turn"));
    };
    let bound = bound(records, state, observation)?;
    if let DurableDelegatedLifecycleView::FollowupPending(pending) =
        DelegatedLifecycleService::project_snapshot(records, state)
            .map_err(|_| RecoveryError("invalid continuation reservation"))?
        && pending.pre().is_none()
        && pending.owner_is_current(records)
    {
        return Err(RecoveryError("Continue cannot replace an unused current instruction"));
    }
    let owner = current_owner(records)?;
    if review.execution != ExecutionDisposition::Unresolved
        || review.injection_id.as_deref() != Some(observation.injection_id.as_str())
        || owner.source().runtime().runtime_session_ref().value()
            != Some(bound.runtime_session_id())
    {
        return Err(RecoveryError(
            "interrupted continuation requires unresolved effects and the original parent session; reopen that parent before continuing its worker",
        ));
    }
    Ok(Some((bound, (*id).clone(), observation.clone())))
}
