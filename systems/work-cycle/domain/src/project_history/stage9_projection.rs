//! Immutable Stage 9 publication projection rows derived from validated lifecycle state.

use super::projection_codec::projection;
use super::{
    FirstAdmissionProjectionKindV1, LifecycleEventKindV1, ProjectHistoryLifecycleError,
    ProjectHistoryLifecycleV1, ProjectHistoryProjectionColumnsV1, ProjectHistoryProjectionRowV1,
};

pub(super) fn append_stage9_projection_rows(
    lifecycle: &ProjectHistoryLifecycleV1,
    rows: &mut Vec<ProjectHistoryProjectionRowV1>,
) -> Result<(), ProjectHistoryLifecycleError> {
    let project_id = lifecycle
        .state()
        .registered_project_id()
        .ok_or(ProjectHistoryLifecycleError::IllegalTransition)?;
    let publication_events = lifecycle
        .events()
        .iter()
        .filter(|event| event.kind() == LifecycleEventKindV1::Stage9ProjectionPublished)
        .collect::<Vec<_>>();
    let snapshots = lifecycle.stage9_snapshots();
    if publication_events.len() != snapshots.len() {
        return Err(ProjectHistoryLifecycleError::IllegalTransition);
    }

    for (event, snapshot) in publication_events.iter().zip(snapshots) {
        if snapshot.project_id() != project_id
            || event.logical_cycle_id() != Some(snapshot.triggering_cycle_id())
        {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        let snapshot_bytes = snapshot.encode();
        rows.push(ProjectHistoryProjectionRowV1::new(
            ProjectHistoryProjectionColumnsV1::Stage9Publication {
                project_id: project_id.to_owned(),
                published_event_id: event.event_id().to_owned(),
                snapshot: snapshot.clone(),
            },
            projection(
                FirstAdmissionProjectionKindV1::Stage9Publication,
                &[project_id.as_bytes(), event.event_id().as_bytes(), &snapshot_bytes],
            ),
        ));
    }

    for (event, snapshot) in publication_events.iter().zip(snapshots) {
        for (index, input) in snapshot.inputs().iter().enumerate() {
            let input_sequence = u64::try_from(index + 1)
                .map_err(|_| ProjectHistoryLifecycleError::IllegalTransition)?;
            let sequence_bytes = input_sequence.to_be_bytes();
            let input_bytes = input.encode();
            rows.push(ProjectHistoryProjectionRowV1::new(
                ProjectHistoryProjectionColumnsV1::Stage9PublicationInput {
                    project_id: project_id.to_owned(),
                    publication_id: snapshot.publication_id().to_owned(),
                    input_sequence,
                    published_event_id: event.event_id().to_owned(),
                    input: input.clone(),
                },
                projection(
                    FirstAdmissionProjectionKindV1::Stage9PublicationInput,
                    &[
                        project_id.as_bytes(),
                        snapshot.publication_id().as_bytes(),
                        &sequence_bytes,
                        event.event_id().as_bytes(),
                        &input_bytes,
                    ],
                ),
            ));
        }
    }
    Ok(())
}
