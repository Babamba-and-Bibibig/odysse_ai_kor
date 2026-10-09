//! Strict immutable projections derived from one complete first admission.
use crate::project_history_hash::{ProjectEventHashInputV1, ProjectEventHashV1};

use super::projection_codec::{
    FirstAdmissionProjectionKindV1, FirstAdmissionProjectionV1, projection,
};
use super::{
    ANCHOR_ROLE_SEGMENT_ENTRY, FirstAdmissionEventKind, FirstAdmissionIdsV1,
    FirstAdmissionPayloadV1, FirstAdmissionReducerInputV1, ProjectHistoryError,
    ProjectHistoryStateV1, encode_optional_text,
};
/// The complete five-row result of one valid first-admission crosswalk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstAdmissionProjectionSetV1 {
    rows: [FirstAdmissionProjectionV1; 5],
}
impl FirstAdmissionProjectionSetV1 {
    /// Returns all five rows in project, session, cycle, segment, anchor order.
    #[must_use]
    pub const fn rows(&self) -> &[FirstAdmissionProjectionV1; 5] {
        &self.rows
    }
}
/// Validates a complete first admission and derives its five immutable projection rows.
/// # Errors
/// Rejects any envelope, payload, identity, reducer, state, digest, or hash-chain mismatch.
pub fn first_admission_projection_crosswalk_v1(
    project_id: &str,
    events: &[ProjectEventHashInputV1<'_>; 3],
    reducer_inputs: [&FirstAdmissionReducerInputV1; 3],
    states: [&ProjectHistoryStateV1; 4],
) -> Result<FirstAdmissionProjectionSetV1, ProjectHistoryError> {
    let kinds = [
        FirstAdmissionEventKind::ProjectRegistered,
        FirstAdmissionEventKind::FormalSessionObserved,
        FirstAdmissionEventKind::LogicalCycleOpened,
    ];
    let payloads = [
        FirstAdmissionPayloadV1::decode(events[0].payload)?,
        FirstAdmissionPayloadV1::decode(events[1].payload)?,
        FirstAdmissionPayloadV1::decode(events[2].payload)?,
    ];
    for ((event, payload), kind) in events.iter().zip(&payloads).zip(kinds) {
        require(
            event.event_kind == kind
                && event.project_order == u64::from(kind.code())
                && payload.kind() == kind,
        )?;
    }
    require(
        events[..2]
            .iter()
            .all(|event| event.logical_cycle_id.is_none() && event.segment_id.is_none()),
    )?;
    let logical_cycle_id =
        events[2].logical_cycle_id.ok_or(ProjectHistoryError::IllegalTransition)?;
    let segment_id = events[2].segment_id.ok_or(ProjectHistoryError::IllegalTransition)?;
    let runtime_session_id =
        events[0].runtime_session.value().ok_or(ProjectHistoryError::IllegalTransition)?;
    let runtime_turn_id =
        events[0].runtime_turn.value().ok_or(ProjectHistoryError::IllegalTransition)?;
    require(events.iter().all(|event| {
        event.runtime_session.value() == Some(runtime_session_id)
            && event.runtime_turn.value() == Some(runtime_turn_id)
            && event.captured_at == events[0].captured_at
    }))?;
    let ids = FirstAdmissionIdsV1::derive(runtime_session_id, runtime_turn_id, logical_cycle_id)?;
    let expected_event_ids = [
        ids.project_registered_event_id(),
        ids.formal_session_observed_event_id(),
        ids.logical_cycle_opened_event_id(),
    ];
    require(
        ids.project_id() == project_id
            && ids.origin_segment_id() == segment_id
            && events.iter().zip(expected_event_ids).all(|(event, id)| event.event_id == id)
            && payloads[1].formal_session_boundary_id() == Some(ids.boundary_id()),
    )?;
    let anchor =
        payloads[2].logical_cycle_anchor().ok_or(ProjectHistoryError::IllegalTransition)?;
    let expected_inputs = [
        FirstAdmissionReducerInputV1::project_registered(project_id)?,
        FirstAdmissionReducerInputV1::formal_session_observed(project_id, runtime_session_id)?,
        FirstAdmissionReducerInputV1::logical_cycle_opened(
            project_id,
            runtime_session_id,
            logical_cycle_id,
            segment_id,
            anchor.clone(),
        )?,
    ];
    require(
        expected_inputs.iter().zip(reducer_inputs).all(|(expected, actual)| expected == actual),
    )?;
    require(states[0] == &ProjectHistoryStateV1::genesis())?;
    for index in 0..3 {
        require(
            states[index].digest(project_id)? == events[index].before_state_hash
                && states[index + 1].digest(project_id)? == events[index].after_state_hash
                && &states[index].apply(project_id, reducer_inputs[index])? == states[index + 1],
        )?;
    }
    let first_hash = ProjectEventHashV1::first(project_id, &events[0])?;
    let second_hash = first_hash.next(&events[1])?;
    let _third_hash = second_hash.next(&events[2])?;
    projection_set(project_id, events, states)
}
fn projection_set(
    project_id: &str,
    events: &[ProjectEventHashInputV1<'_>; 3],
    states: [&ProjectHistoryStateV1; 4],
) -> Result<FirstAdmissionProjectionSetV1, ProjectHistoryError> {
    let sessions = states[2].formal_sessions();
    let cycles = states[3].logical_cycles();
    let segments = states[3].segments();
    let anchors = states[3].segment_entry_anchors();
    require(
        states[1].registered_project_id() == Some(project_id)
            && sessions.len() == 1
            && cycles.len() == 1
            && segments.len() == 1
            && anchors.len() == 1,
    )?;
    let (session, cycle, segment, anchor) = (&sessions[0], &cycles[0], &segments[0], &anchors[0]);
    let project = project_id.as_bytes();
    let event_1 = events[0].event_id.as_bytes();
    let event_2 = events[1].event_id.as_bytes();
    let event_3 = events[2].event_id.as_bytes();
    let project_session_sequence = session.project_session_sequence().to_be_bytes();
    let project_cycle_sequence = cycle.project_cycle_sequence().to_be_bytes();
    let session_work_sequence = segment.session_work_sequence().to_be_bytes();
    let cycle_segment_sequence = segment.cycle_segment_sequence().to_be_bytes();
    let continued_from = encode_optional_text(segment.continued_from_segment_id());
    let anchor_role = ANCHOR_ROLE_SEGMENT_ENTRY.to_be_bytes();
    let canonical_order = anchor.canonical_cycle_order().to_be_bytes();
    let envelope_hash = anchor.canonical_envelope_hash();
    let after_state_hash = anchor.canonical_after_state_hash();
    let prefix_version = anchor.canonical_prefix_digest_version().to_be_bytes();
    let prefix_digest = anchor.canonical_prefix_digest();
    let session_id = session.runtime_session_id().as_bytes();
    let cycle_id = cycle.logical_cycle_id().as_bytes();
    let segment_id = segment.segment_id().as_bytes();
    let record_id = anchor.canonical_record_id().as_bytes();
    Ok(FirstAdmissionProjectionSetV1 {
        rows: [
            projection(FirstAdmissionProjectionKindV1::Project, &[project, event_1]),
            projection(
                FirstAdmissionProjectionKindV1::FormalSession,
                &[project, session_id, &project_session_sequence, event_2],
            ),
            projection(
                FirstAdmissionProjectionKindV1::LogicalWorkCycle,
                &[project, cycle_id, &project_cycle_sequence, event_3],
            ),
            projection(
                FirstAdmissionProjectionKindV1::CycleSessionSegment,
                &[
                    project,
                    segment_id,
                    cycle_id,
                    session_id,
                    &session_work_sequence,
                    &cycle_segment_sequence,
                    &continued_from,
                    event_3,
                ],
            ),
            projection(
                FirstAdmissionProjectionKindV1::CanonicalAnchor,
                &[
                    project,
                    cycle_id,
                    segment_id,
                    &anchor_role,
                    record_id,
                    &canonical_order,
                    envelope_hash.as_bytes(),
                    after_state_hash.as_bytes(),
                    &prefix_version,
                    prefix_digest.as_bytes(),
                    event_3,
                ],
            ),
        ],
    })
}
fn require(value: bool) -> Result<(), ProjectHistoryError> {
    if value { Ok(()) } else { Err(ProjectHistoryError::IllegalTransition) }
}
