use ody_domain::project_history::{
    ContinuationDetectionModeV1, LifecycleEventKindV1, LifecycleEventV1,
    ProjectHistoryLifecycleError, ProjectHistoryLifecycleV1,
};

use super::project_history_reconciliation_service::{
    DetectedCrossSessionContinuationInputV1, ProjectHistoryReconciliationError,
    ProjectHistoryReconciliationResult, SameSessionNextCycleInputV1,
};

pub(super) fn exact_existing_continuation(
    lifecycle: &ProjectHistoryLifecycleV1,
    input: &DetectedCrossSessionContinuationInputV1,
) -> ProjectHistoryReconciliationResult<Option<LifecycleEventV1>> {
    let event_indices = lifecycle
        .events()
        .iter()
        .enumerate()
        .filter(|(_, event)| event.kind() == LifecycleEventKindV1::CycleContinuationBound)
        .map(|(index, _)| index);
    for (index, projection) in event_indices.zip(lifecycle.continuations()) {
        if projection.logical_cycle_id() != input.source_logical_cycle_id
            || projection.destination_entry_anchor().record_id()
                != input.destination_entry_anchor.record_id()
        {
            continue;
        }
        let supplied_fields_match = projection.logical_cycle_id() == input.source_logical_cycle_id
            && projection.source_session_id() == input.source_session_id
            && projection.source_turn_id() == input.source_turn_id
            && projection.destination_turn_id() == input.destination_turn_id
            && projection.source_exit_anchor() == &input.source_exit_anchor
            && projection.source_last_anchor() == &input.source_last_anchor
            && projection.destination_entry_anchor() == &input.destination_entry_anchor
            && projection.progress() == input.progress
            && projection.reason() == input.reason
            && projection.authority() == input.authority
            && projection.detection_mode() == ContinuationDetectionModeV1::DetectedOnNextSession;
        if !supplied_fields_match {
            return Err(ProjectHistoryReconciliationError::ExistingBoundaryMismatch(
                "cross-session continuation",
            ));
        }
        let before = lifecycle_before(lifecycle, index)?;
        let expected = before.continue_cycle(
            &input.captured_at,
            &input.source_turn_id,
            &input.destination_session_id,
            &input.destination_turn_id,
            input.source_exit_anchor.clone(),
            input.source_last_anchor.clone(),
            input.destination_entry_anchor.clone(),
            input.progress,
            &input.reason,
            &input.authority,
            ContinuationDetectionModeV1::DetectedOnNextSession,
        )?;
        if expected.encode() != lifecycle.events()[index].encode() {
            return Err(ProjectHistoryReconciliationError::ExistingBoundaryMismatch(
                "cross-session continuation",
            ));
        }
        return Ok(Some(expected));
    }
    Ok(None)
}

pub(super) fn verify_existing_session_observation(
    lifecycle: &ProjectHistoryLifecycleV1,
    input: &DetectedCrossSessionContinuationInputV1,
) -> ProjectHistoryReconciliationResult<()> {
    let mut before = ProjectHistoryLifecycleV1::from_first_admission(lifecycle.first_admission())?;
    for stored in lifecycle.events() {
        if stored.kind() == LifecycleEventKindV1::FormalSessionObserved
            && let Ok(expected) = before.observe_formal_session(
                &input.captured_at,
                &input.destination_session_id,
                &input.destination_turn_id,
            )
            && expected.event_id() == stored.event_id()
        {
            return if expected.encode() == stored.encode() {
                Ok(())
            } else {
                Err(ProjectHistoryReconciliationError::ExistingBoundaryMismatch(
                    "formal session observation",
                ))
            };
        }
        before = before.replay_stored(stored)?.into_lifecycle();
    }
    Err(ProjectHistoryReconciliationError::ExistingBoundaryMismatch("formal session observation"))
}

pub(super) fn exact_existing_cycle_open(
    lifecycle: &ProjectHistoryLifecycleV1,
    input: &SameSessionNextCycleInputV1,
) -> ProjectHistoryReconciliationResult<LifecycleEventV1> {
    for (index, stored) in lifecycle.events().iter().enumerate() {
        if stored.kind() != LifecycleEventKindV1::LogicalCycleOpened {
            continue;
        }
        let before = lifecycle_before(lifecycle, index)?;
        if let Ok(expected) = before.open_next_cycle(
            &input.captured_at,
            &input.runtime_session_id,
            &input.runtime_turn_id,
            &input.logical_cycle_id,
            input.entry_anchor.clone(),
        ) && expected.event_id() == stored.event_id()
        {
            return if expected.encode() == stored.encode() {
                Ok(expected)
            } else {
                Err(ProjectHistoryReconciliationError::ExistingBoundaryMismatch(
                    "logical cycle open",
                ))
            };
        }
    }
    Err(ProjectHistoryReconciliationError::ExistingBoundaryMismatch("logical cycle open"))
}

fn lifecycle_before(
    lifecycle: &ProjectHistoryLifecycleV1,
    event_index: usize,
) -> Result<ProjectHistoryLifecycleV1, ProjectHistoryLifecycleError> {
    let mut before = ProjectHistoryLifecycleV1::from_first_admission(lifecycle.first_admission())?;
    for event in &lifecycle.events()[..event_index] {
        before = before.replay_stored(event)?.into_lifecycle();
    }
    Ok(before)
}
