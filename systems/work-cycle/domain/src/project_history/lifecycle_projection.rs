//! Exact immutable SQL projection rows derived from one validated lifecycle.

use super::projection_codec::projection;
use super::stage9_projection::append_stage9_projection_rows;
use super::{
    ANCHOR_ROLE_SEGMENT_ENTRY, FirstAdmissionProjectionKindV1, LifecycleEventKindV1,
    LifecycleEventV1, ProjectHistoryLifecycleError, ProjectHistoryLifecycleV1,
    ProjectHistoryProjectionColumnsV1, ProjectHistoryProjectionRowV1, encode_optional_text,
};

/// Full deterministic project/session/cycle/segment/anchor projection view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectHistoryProjectionRowsV1 {
    rows: Vec<ProjectHistoryProjectionRowV1>,
}

impl ProjectHistoryProjectionRowsV1 {
    /// Derives every immutable row and its exact opening project-event identity.
    ///
    /// Rows are grouped by family and retain canonical state order within each family.
    ///
    /// # Errors
    /// Returns an error if any state row lacks exactly one origin/later opening event.
    pub fn from_lifecycle(
        lifecycle: &ProjectHistoryLifecycleV1,
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        let project_id = lifecycle
            .state()
            .registered_project_id()
            .ok_or(ProjectHistoryLifecycleError::IllegalTransition)?;
        let origin = lifecycle.first_admission();
        if origin.project_id() != project_id {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        let mut origin_events = origin.events();
        let registered =
            origin_events.next().ok_or(ProjectHistoryLifecycleError::InvalidFirstAdmission)?;
        let observed =
            origin_events.next().ok_or(ProjectHistoryLifecycleError::InvalidFirstAdmission)?;
        let opened =
            origin_events.next().ok_or(ProjectHistoryLifecycleError::InvalidFirstAdmission)?;
        if origin_events.next().is_some() {
            return Err(ProjectHistoryLifecycleError::InvalidFirstAdmission);
        }

        let state = lifecycle.state();
        let origin_state = origin.final_state();
        let origin_session = exactly_one(origin_state.formal_sessions())?;
        let origin_cycle = exactly_one(origin_state.logical_cycles())?;
        let origin_segment = exactly_one(origin_state.segments())?;
        let later = lifecycle.events();
        validate_mapping_counts(lifecycle)?;

        let mut rows = Vec::new();
        rows.push(make_row(
            FirstAdmissionProjectionKindV1::Project,
            &[project_id.as_bytes(), registered.event_id.as_bytes()],
            ProjectHistoryProjectionColumnsV1::Project {
                project_id: project_id.to_owned(),
                registered_event_id: registered.event_id.to_owned(),
            },
        ));

        for session in state.formal_sessions() {
            let event_id = if session.runtime_session_id() == origin_session.runtime_session_id() {
                observed.event_id.to_owned()
            } else {
                unique_event_id(later, LifecycleEventKindV1::FormalSessionObserved, |event| {
                    event.runtime_session_id() == session.runtime_session_id()
                })?
            };
            let sequence = session.project_session_sequence().to_be_bytes();
            rows.push(make_row(
                FirstAdmissionProjectionKindV1::FormalSession,
                &[
                    project_id.as_bytes(),
                    session.runtime_session_id().as_bytes(),
                    &sequence,
                    event_id.as_bytes(),
                ],
                ProjectHistoryProjectionColumnsV1::FormalSession {
                    project_id: project_id.to_owned(),
                    runtime_session_id: session.runtime_session_id().to_owned(),
                    project_session_sequence: session.project_session_sequence(),
                    first_observed_event_id: event_id.clone(),
                },
            ));
        }

        for cycle in state.logical_cycles() {
            let event_id = if cycle.logical_cycle_id() == origin_cycle.logical_cycle_id() {
                opened.event_id.to_owned()
            } else {
                unique_event_id(later, LifecycleEventKindV1::LogicalCycleOpened, |event| {
                    event.logical_cycle_id() == Some(cycle.logical_cycle_id())
                })?
            };
            let sequence = cycle.project_cycle_sequence().to_be_bytes();
            rows.push(make_row(
                FirstAdmissionProjectionKindV1::LogicalWorkCycle,
                &[
                    project_id.as_bytes(),
                    cycle.logical_cycle_id().as_bytes(),
                    &sequence,
                    event_id.as_bytes(),
                ],
                ProjectHistoryProjectionColumnsV1::LogicalWorkCycle {
                    project_id: project_id.to_owned(),
                    logical_cycle_id: cycle.logical_cycle_id().to_owned(),
                    project_cycle_sequence: cycle.project_cycle_sequence(),
                    opened_event_id: event_id.clone(),
                },
            ));
        }

        let segment_event_ids = append_segment_rows(
            lifecycle,
            project_id,
            origin_segment.segment_id(),
            opened.event_id,
            &mut rows,
        )?;
        append_anchor_rows(lifecycle, project_id, &segment_event_ids, &mut rows)?;
        append_stage9_projection_rows(lifecycle, &mut rows)?;
        Ok(Self { rows })
    }

    #[must_use]
    /// Returns every row in deterministic projection-family/state order.
    pub fn rows(&self) -> &[ProjectHistoryProjectionRowV1] {
        &self.rows
    }
}

fn append_segment_rows(
    lifecycle: &ProjectHistoryLifecycleV1,
    project_id: &str,
    origin_segment_id: &str,
    origin_event_id: &str,
    rows: &mut Vec<ProjectHistoryProjectionRowV1>,
) -> Result<Vec<String>, ProjectHistoryLifecycleError> {
    let state = lifecycle.state();
    let later = lifecycle.events();
    let segment_event_ids = state
        .segments()
        .iter()
        .map(|segment| {
            if segment.segment_id() == origin_segment_id {
                Ok(origin_event_id.to_owned())
            } else {
                unique_segment_event_id(later, segment.segment_id())
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    for (segment, event_id) in state.segments().iter().zip(&segment_event_ids) {
        let session_sequence = segment.session_work_sequence().to_be_bytes();
        let cycle_sequence = segment.cycle_segment_sequence().to_be_bytes();
        let continued_from = encode_optional_text(segment.continued_from_segment_id());
        rows.push(make_row(
            FirstAdmissionProjectionKindV1::CycleSessionSegment,
            &[
                project_id.as_bytes(),
                segment.segment_id().as_bytes(),
                segment.logical_cycle_id().as_bytes(),
                segment.runtime_session_id().as_bytes(),
                &session_sequence,
                &cycle_sequence,
                &continued_from,
                event_id.as_bytes(),
            ],
            ProjectHistoryProjectionColumnsV1::CycleSessionSegment {
                project_id: project_id.to_owned(),
                segment_id: segment.segment_id().to_owned(),
                logical_cycle_id: segment.logical_cycle_id().to_owned(),
                runtime_session_id: segment.runtime_session_id().to_owned(),
                session_work_sequence: segment.session_work_sequence(),
                cycle_segment_sequence: segment.cycle_segment_sequence(),
                continued_from_segment_id: segment.continued_from_segment_id().map(str::to_owned),
                opened_event_id: event_id.clone(),
            },
        ));
    }
    Ok(segment_event_ids)
}

fn append_anchor_rows(
    lifecycle: &ProjectHistoryLifecycleV1,
    project_id: &str,
    segment_event_ids: &[String],
    rows: &mut Vec<ProjectHistoryProjectionRowV1>,
) -> Result<(), ProjectHistoryLifecycleError> {
    let state = lifecycle.state();
    let anchors = state.segment_entry_anchors();
    if anchors.len() != state.segments().len() {
        return Err(ProjectHistoryLifecycleError::IllegalTransition);
    }
    for ((anchor, segment), event_id) in anchors.iter().zip(state.segments()).zip(segment_event_ids)
    {
        if anchor.segment_id() != segment.segment_id()
            || anchor.logical_cycle_id() != segment.logical_cycle_id()
        {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        let role = ANCHOR_ROLE_SEGMENT_ENTRY.to_be_bytes();
        let order = anchor.canonical_cycle_order().to_be_bytes();
        let prefix_version = anchor.canonical_prefix_digest_version().to_be_bytes();
        rows.push(make_row(
            FirstAdmissionProjectionKindV1::CanonicalAnchor,
            &[
                project_id.as_bytes(),
                anchor.logical_cycle_id().as_bytes(),
                anchor.segment_id().as_bytes(),
                &role,
                anchor.canonical_record_id().as_bytes(),
                &order,
                anchor.canonical_envelope_hash().as_bytes(),
                anchor.canonical_after_state_hash().as_bytes(),
                &prefix_version,
                anchor.canonical_prefix_digest().as_bytes(),
                event_id.as_bytes(),
            ],
            ProjectHistoryProjectionColumnsV1::CanonicalAnchor {
                project_id: project_id.to_owned(),
                logical_cycle_id: anchor.logical_cycle_id().to_owned(),
                segment_id: anchor.segment_id().to_owned(),
                anchor_role: ANCHOR_ROLE_SEGMENT_ENTRY,
                canonical_record_id: anchor.canonical_record_id().to_owned(),
                canonical_cycle_order: anchor.canonical_cycle_order(),
                canonical_envelope_hash: anchor.canonical_envelope_hash(),
                canonical_after_state_hash: anchor.canonical_after_state_hash(),
                canonical_prefix_digest_version: anchor.canonical_prefix_digest_version(),
                canonical_prefix_digest: anchor.canonical_prefix_digest(),
                project_event_id: event_id.clone(),
            },
        ));
    }
    Ok(())
}

fn validate_mapping_counts(
    lifecycle: &ProjectHistoryLifecycleV1,
) -> Result<(), ProjectHistoryLifecycleError> {
    let events = lifecycle.events();
    let expected_sessions = lifecycle.state().formal_sessions().len().checked_sub(1);
    let expected_cycles = lifecycle.state().logical_cycles().len().checked_sub(1);
    let expected_segments = lifecycle.state().segments().len().checked_sub(1);
    let session_events = events
        .iter()
        .filter(|event| event.kind() == LifecycleEventKindV1::FormalSessionObserved)
        .count();
    let cycle_events = events
        .iter()
        .filter(|event| event.kind() == LifecycleEventKindV1::LogicalCycleOpened)
        .count();
    let segment_events = events
        .iter()
        .filter(|event| {
            matches!(
                event.kind(),
                LifecycleEventKindV1::LogicalCycleOpened
                    | LifecycleEventKindV1::CycleContinuationBound
            )
        })
        .count();
    if expected_sessions != Some(session_events)
        || expected_cycles != Some(cycle_events)
        || expected_segments != Some(segment_events)
    {
        return Err(ProjectHistoryLifecycleError::IllegalTransition);
    }
    Ok(())
}

fn unique_segment_event_id(
    events: &[LifecycleEventV1],
    segment_id: &str,
) -> Result<String, ProjectHistoryLifecycleError> {
    let mut matches = events.iter().filter(|event| {
        matches!(
            event.kind(),
            LifecycleEventKindV1::LogicalCycleOpened | LifecycleEventKindV1::CycleContinuationBound
        ) && event.segment_id() == Some(segment_id)
    });
    let event = matches.next().ok_or(ProjectHistoryLifecycleError::IllegalTransition)?;
    if matches.next().is_some() {
        return Err(ProjectHistoryLifecycleError::IllegalTransition);
    }
    Ok(event.event_id().to_owned())
}

fn unique_event_id(
    events: &[LifecycleEventV1],
    kind: LifecycleEventKindV1,
    predicate: impl Fn(&LifecycleEventV1) -> bool,
) -> Result<String, ProjectHistoryLifecycleError> {
    let mut matches = events.iter().filter(|event| event.kind() == kind && predicate(event));
    let event = matches.next().ok_or(ProjectHistoryLifecycleError::IllegalTransition)?;
    if matches.next().is_some() {
        return Err(ProjectHistoryLifecycleError::IllegalTransition);
    }
    Ok(event.event_id().to_owned())
}

fn exactly_one<T>(values: &[T]) -> Result<&T, ProjectHistoryLifecycleError> {
    let [value] = values else { return Err(ProjectHistoryLifecycleError::InvalidFirstAdmission) };
    Ok(value)
}

fn make_row(
    kind: FirstAdmissionProjectionKindV1,
    body: &[&[u8]],
    columns: ProjectHistoryProjectionColumnsV1,
) -> ProjectHistoryProjectionRowV1 {
    ProjectHistoryProjectionRowV1::new(columns, projection(kind, body))
}
