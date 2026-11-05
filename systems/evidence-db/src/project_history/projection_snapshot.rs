use rusqlite::Connection;
use ody_application::ports::project_history_store::ProjectHistoryStoreResult;
use ody_domain::project_history::FirstAdmissionProjectionV1;

use super::stage9_projection_snapshot::load_stage9_projection_rows;
use super::{integrity_error, storage_error};

#[derive(Debug, Clone, PartialEq)]
pub(super) struct ProjectionRow {
    pub(super) decoded: FirstAdmissionProjectionV1,
    pub(super) columns: ProjectionColumns,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum ProjectionColumns {
    Project(String, String),
    Session(String, String, i64, String),
    Cycle(String, String, i64, String),
    Segment(String, String, String, String, i64, i64, Option<String>, String),
    Anchor(String, String, String, i64, String, i64, Vec<u8>, Vec<u8>, i64, Vec<u8>, String),
    Stage9Publication(Vec<rusqlite::types::Value>),
    Stage9PublicationInput(Vec<rusqlite::types::Value>),
}

pub(super) fn load_projections(
    connection: &Connection,
    project_id: &str,
) -> ProjectHistoryStoreResult<Vec<ProjectionRow>> {
    let mut rows = Vec::new();
    read_rows(
        connection,
        "SELECT project_id, registered_event_id, projection
         FROM projects WHERE project_id = ?1",
        project_id,
        &mut rows,
        |row| Ok(ProjectionColumns::Project(row.get(0)?, row.get(1)?)),
        2,
    )?;
    read_rows(
        connection,
        "SELECT project_id, runtime_session_id, project_session_sequence,
                first_observed_event_id, projection
         FROM formal_sessions WHERE project_id = ?1 ORDER BY project_session_sequence",
        project_id,
        &mut rows,
        |row| Ok(ProjectionColumns::Session(row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        4,
    )?;
    read_rows(
        connection,
        "SELECT project_id, logical_cycle_id, project_cycle_sequence, opened_event_id, projection
         FROM logical_work_cycles WHERE project_id = ?1 ORDER BY project_cycle_sequence",
        project_id,
        &mut rows,
        |row| Ok(ProjectionColumns::Cycle(row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        4,
    )?;
    read_rows(
        connection,
        "SELECT segments.project_id, segments.segment_id, segments.logical_cycle_id,
                segments.runtime_session_id, segments.session_work_sequence,
                segments.cycle_segment_sequence, segments.continued_from_segment_id,
                segments.opened_event_id, segments.projection
         FROM cycle_session_segments AS segments
         JOIN logical_work_cycles AS cycles
           ON cycles.project_id = segments.project_id
          AND cycles.logical_cycle_id = segments.logical_cycle_id
         WHERE segments.project_id = ?1
         ORDER BY cycles.project_cycle_sequence, segments.cycle_segment_sequence",
        project_id,
        &mut rows,
        |row| {
            Ok(ProjectionColumns::Segment(
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
                row.get(7)?,
            ))
        },
        8,
    )?;
    read_rows(
        connection,
        "SELECT anchors.project_id, anchors.logical_cycle_id, anchors.segment_id,
                anchors.anchor_role, anchors.canonical_record_id, anchors.canonical_cycle_order,
                anchors.canonical_envelope_hash, anchors.canonical_after_state_hash,
                anchors.canonical_prefix_digest_version, anchors.canonical_prefix_digest,
                anchors.project_event_id, anchors.projection
         FROM canonical_anchors AS anchors
         JOIN logical_work_cycles AS cycles
           ON cycles.project_id = anchors.project_id
          AND cycles.logical_cycle_id = anchors.logical_cycle_id
         JOIN cycle_session_segments AS segments
           ON segments.project_id = anchors.project_id
          AND segments.segment_id = anchors.segment_id
         WHERE anchors.project_id = ?1
         ORDER BY cycles.project_cycle_sequence, segments.cycle_segment_sequence",
        project_id,
        &mut rows,
        |row| {
            Ok(ProjectionColumns::Anchor(
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
                row.get(7)?,
                row.get(8)?,
                row.get(9)?,
                row.get(10)?,
            ))
        },
        11,
    )?;
    load_stage9_projection_rows(connection, project_id, &mut rows)?;
    Ok(rows)
}

pub(super) fn read_rows<F>(
    connection: &Connection,
    sql: &str,
    project_id: &str,
    target: &mut Vec<ProjectionRow>,
    decode_columns: F,
    projection_index: usize,
) -> ProjectHistoryStoreResult<()>
where
    F: Fn(&rusqlite::Row<'_>) -> rusqlite::Result<ProjectionColumns>,
{
    let mut statement = connection
        .prepare(sql)
        .map_err(|error| storage_error(format!("projection query cannot prepare: {error}")))?;
    let rows = statement
        .query_map([project_id], |row| {
            let columns = decode_columns(row)?;
            let bytes: Vec<u8> = row.get(projection_index)?;
            Ok((columns, bytes))
        })
        .map_err(|error| storage_error(format!("projection rows cannot be read: {error}")))?;
    for row in rows {
        let (columns, bytes) =
            row.map_err(|error| storage_error(format!("projection row cannot decode: {error}")))?;
        let decoded = FirstAdmissionProjectionV1::decode(&bytes)
            .map_err(|error| integrity_error(format!("projection bytes are invalid: {error}")))?;
        target.push(ProjectionRow { decoded, columns });
    }
    Ok(())
}
