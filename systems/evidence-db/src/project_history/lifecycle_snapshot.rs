use rusqlite::Connection;
use ody_application::ports::project_history_store::ProjectHistoryStoreResult;
use ody_domain::canonical_evidence::Sha256Digest;
use ody_domain::project_history::{
    FirstAdmissionHeadV1, FirstAdmissionStoredV1, LifecycleEventV1, ProjectHistoryLifecycleV1,
    ProjectHistoryProjectionRowsV1, open_first_admission_stored_v1,
};

use super::integrity_error;
use super::projection_match::projection_columns_match;
use super::projection_snapshot::{ProjectionColumns, ProjectionRow, load_projections};
use super::snapshot::{EventRow, digest, read_events, read_head, validate_origin_event_columns};

pub(super) struct ValidatedProjectSnapshot {
    pub(super) first_admission: FirstAdmissionStoredV1,
    pub(super) lifecycle: Option<ProjectHistoryLifecycleV1>,
}

pub(super) fn read_project_snapshot_from(
    connection: &Connection,
    project_id: &str,
) -> ProjectHistoryStoreResult<ValidatedProjectSnapshot> {
    let events = read_events(connection, project_id)?;
    let head = read_head(connection, project_id)?;
    let projections = load_projections(connection, project_id)?;
    if events.is_empty() {
        if !projections.is_empty() {
            return Err(integrity_error("vacant project history has projection rows"));
        }
        let first_admission = open_first_admission_stored_v1(
            project_id,
            &[],
            &[],
            head.as_ref().map(|row| row.bytes.as_slice()),
        )
        .map_err(|error| {
            integrity_error(format!("vacant project history is invalid: {error:?}"))
        })?;
        return Ok(ValidatedProjectSnapshot { first_admission, lifecycle: None });
    }
    let origin_events = events
        .get(..3)
        .ok_or_else(|| integrity_error("project history has a partial origin event bundle"))?;
    let origin_projections = origin_projection_rows(&projections)?;
    let event_bytes =
        origin_events.iter().map(|event| event.envelope.as_slice()).collect::<Vec<_>>();
    let first_admission = open_first_admission_stored_v1(
        project_id,
        &event_bytes,
        &origin_projections,
        head.as_ref().map(|row| row.bytes.as_slice()),
    )
    .map_err(|error| integrity_error(format!("stored first admission is invalid: {error:?}")))?;
    let bundle = first_admission
        .complete_bundle()
        .ok_or_else(|| integrity_error("nonempty project history has no complete origin"))?;
    validate_origin_event_columns(origin_events, bundle)?;

    let mut lifecycle = ProjectHistoryLifecycleV1::from_first_admission(bundle)
        .map_err(|error| integrity_error(format!("origin lifecycle is invalid: {error}")))?;
    for row in &events[3..] {
        let event = LifecycleEventV1::decode(&row.envelope)
            .map_err(|error| integrity_error(format!("later event bytes are invalid: {error}")))?;
        validate_later_event_columns(row, &event)?;
        lifecycle = lifecycle
            .replay_stored(&event)
            .map_err(|error| integrity_error(format!("later event replay failed: {error}")))?
            .into_lifecycle();
    }
    if lifecycle.events().len() + 3 != events.len() {
        return Err(integrity_error("project event count differs from lifecycle replay"));
    }
    validate_projection_rows(&projections, &lifecycle)?;
    validate_head(head.as_ref(), &lifecycle)?;
    Ok(ValidatedProjectSnapshot { first_admission, lifecycle: Some(lifecycle) })
}

pub(super) fn read_lifecycle_from(
    connection: &Connection,
    project_id: &str,
) -> ProjectHistoryStoreResult<ProjectHistoryLifecycleV1> {
    read_project_snapshot_from(connection, project_id)?
        .lifecycle
        .ok_or_else(|| integrity_error("project history has no complete lifecycle"))
}

fn origin_projection_rows(
    rows: &[ProjectionRow],
) -> ProjectHistoryStoreResult<Vec<ody_domain::project_history::FirstAdmissionProjectionV1>> {
    let project = exactly_one(rows, |row| matches!(row.columns, ProjectionColumns::Project(..)))?;
    let session =
        exactly_one(rows, |row| matches!(row.columns, ProjectionColumns::Session(_, _, 1, _)))?;
    let cycle =
        exactly_one(rows, |row| matches!(row.columns, ProjectionColumns::Cycle(_, _, 1, _)))?;
    let ProjectionColumns::Session(project_id, session_id, _, _) = &session.columns else {
        unreachable!("selected session projection")
    };
    let cycle_id = match &cycle.columns {
        ProjectionColumns::Cycle(project, cycle, _, _) if project == project_id => cycle,
        _ => return Err(integrity_error("origin session and cycle projects differ")),
    };
    let segment = exactly_one(rows, |row| {
        matches!(
            &row.columns,
            ProjectionColumns::Segment(project, _, logical, runtime, 1, 1, None, _)
                if project == project_id && logical == cycle_id && runtime == session_id
        )
    })?;
    let ProjectionColumns::Segment(_, segment_id, _, _, _, _, _, _) = &segment.columns else {
        unreachable!("selected segment projection")
    };
    let anchor = exactly_one(rows, |row| {
        matches!(
            &row.columns,
            ProjectionColumns::Anchor(project, logical, segment, 1, ..)
                if project == project_id && logical == cycle_id && segment == segment_id
        )
    })?;
    Ok([project, session, cycle, segment, anchor]
        .map(|row| row.decoded.clone())
        .into_iter()
        .collect())
}

fn exactly_one(
    rows: &[ProjectionRow],
    predicate: impl Fn(&ProjectionRow) -> bool,
) -> ProjectHistoryStoreResult<&ProjectionRow> {
    let mut matches = rows.iter().filter(|row| predicate(row));
    let row = matches.next().ok_or_else(|| integrity_error("origin projection is missing"))?;
    if matches.next().is_some() {
        return Err(integrity_error("origin projection is ambiguous"));
    }
    Ok(row)
}

fn validate_later_event_columns(
    row: &EventRow,
    event: &LifecycleEventV1,
) -> ProjectHistoryStoreResult<()> {
    let payload = event.mutation_payload();
    let exact = row.event_id == event.event_id()
        && u64::try_from(row.order).ok() == Some(event.project_order())
        && row.format_version == 1
        && row.kind == i64::from(event.kind().code())
        && row.captured_at == event.captured_at()
        && row.runtime_session == (1, Some(event.runtime_session_id().to_owned()))
        && row.runtime_turn == (1, Some(event.runtime_turn_id().to_owned()))
        && row.logical_cycle_id.as_deref() == event.logical_cycle_id()
        && row.segment_id.as_deref() == event.segment_id()
        && digest(&row.before_state_hash)? == event.before_state_hash()
        && digest(&row.after_state_hash)? == event.after_state_hash()
        && row.payload == payload
        && digest(&row.payload_hash)? == Sha256Digest::of_payload(&payload)
        && digest(&row.event_hash)? == event.hash()
        && row.envelope == event.encode();
    if exact {
        Ok(())
    } else {
        Err(integrity_error("later event columns differ from exact envelope replay"))
    }
}

fn validate_projection_rows(
    actual: &[ProjectionRow],
    lifecycle: &ProjectHistoryLifecycleV1,
) -> ProjectHistoryStoreResult<()> {
    let expected = ProjectHistoryProjectionRowsV1::from_lifecycle(lifecycle)
        .map_err(|error| integrity_error(format!("projection replay failed: {error}")))?;
    if actual.len() != expected.rows().len() {
        return Err(integrity_error("projection row count differs from lifecycle replay"));
    }
    for (actual, expected) in actual.iter().zip(expected.rows()) {
        if actual.decoded.bytes() != expected.bytes()
            || !projection_columns_match(&actual.columns, expected.columns())
        {
            return Err(integrity_error("projection row differs from lifecycle replay"));
        }
    }
    Ok(())
}

fn validate_head(
    row: Option<&super::snapshot::HeadRow>,
    lifecycle: &ProjectHistoryLifecycleV1,
) -> ProjectHistoryStoreResult<()> {
    let row = row.ok_or_else(|| integrity_error("complete lifecycle has no project head"))?;
    let expected = FirstAdmissionHeadV1::new(
        lifecycle.first_admission().project_id(),
        lifecycle.head_order(),
        lifecycle.head_event_hash(),
        lifecycle.head_state_hash(),
    )
    .map_err(|error| integrity_error(format!("lifecycle head is invalid: {error}")))?;
    let decoded = FirstAdmissionHeadV1::decode(expected.project_id(), &row.bytes)
        .map_err(|error| integrity_error(format!("stored head bytes are invalid: {error}")))?;
    if decoded != expected
        || u64::try_from(row.last_order).ok() != Some(expected.project_order())
        || digest(&row.last_event_hash)? != expected.event_hash()
        || digest(&row.state_hash)? != expected.state_hash()
    {
        return Err(integrity_error("project head differs from lifecycle replay"));
    }
    Ok(())
}
