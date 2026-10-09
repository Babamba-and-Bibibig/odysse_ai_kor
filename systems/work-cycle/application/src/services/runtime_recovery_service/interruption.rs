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
        .map_err(|_| RecoveryError("중단된 배정이 올바르지 않습니다"))?;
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
        _ => return Err(RecoveryError("중단이 현재 미완료 담당 턴의 중단이 아닙니다")),
    };
    if bound.binding_record_id() != observation.binding_id
        || bound.reservation().injection_record_id() != observation.injection_id
    {
        return Err(RecoveryError("중단이 원래 담당 연결을 변경했습니다"));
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
        return Err(RecoveryError("Continue는 정확히 중단된 턴 하나를 선택해야 합니다"));
    };
    let bound = bound(records, state, observation)?;
    if let DurableDelegatedLifecycleView::FollowupPending(pending) =
        DelegatedLifecycleService::project_snapshot(records, state)
            .map_err(|_| RecoveryError("계속 진행 예약이 올바르지 않습니다"))?
        && pending.pre().is_none()
        && pending.owner_is_current(records)
    {
        return Err(RecoveryError("Continue가 사용하지 않은 현재 지시를 대체할 수 없습니다"));
    }
    let owner = current_owner(records)?;
    if review.execution != ExecutionDisposition::Unresolved
        || review.injection_id.as_deref() != Some(observation.injection_id.as_str())
        || owner.source().runtime().runtime_session_ref().value()
            != Some(bound.runtime_session_id())
    {
        return Err(RecoveryError(
            "중단 후 계속 진행에는 미확정 효과와 원래 상위 세션이 필요합니다. 해당 담당을 계속 진행하기 전에 그 상위 세션을 다시 여세요",
        ));
    }
    Ok(Some((bound, (*id).clone(), observation.clone())))
}
