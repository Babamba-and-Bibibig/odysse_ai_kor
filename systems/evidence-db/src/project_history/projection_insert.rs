use rusqlite::{Connection, params};
use ody_application::ports::project_history_store::ProjectHistoryStoreResult;
use ody_domain::project_history::{
    FirstAdmissionBundleV1, ProjectHistoryProjectionColumnsV1, ProjectHistoryProjectionRowV1,
};

use super::stage9_projection_insert::{insert_publication, insert_publication_input};
use super::{integrity_error, storage_error};

pub(super) fn insert_projection_rows(
    connection: &Connection,
    bundle: &FirstAdmissionBundleV1,
) -> ProjectHistoryStoreResult<()> {
    let events = bundle.events().collect::<Vec<_>>();
    let state = bundle.final_state();
    let session = &state.formal_sessions()[0];
    let cycle = &state.logical_cycles()[0];
    let segment = &state.segments()[0];
    let anchor = &state.segment_entry_anchors()[0];
    let projections = bundle.projections().rows();
    execute_one(
        connection,
        "INSERT INTO projects (project_id, registered_event_id, projection) VALUES (?1, ?2, ?3)",
        params![bundle.project_id(), events[0].event_id, projections[0].bytes()],
    )?;
    execute_one(
        connection,
        "INSERT INTO formal_sessions (
            project_id, runtime_session_id, project_session_sequence,
            first_observed_event_id, projection
         ) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            bundle.project_id(),
            session.runtime_session_id(),
            session.project_session_sequence(),
            events[1].event_id,
            projections[1].bytes(),
        ],
    )?;
    execute_one(
        connection,
        "INSERT INTO logical_work_cycles (
            project_id, logical_cycle_id, project_cycle_sequence, opened_event_id, projection
         ) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            bundle.project_id(),
            cycle.logical_cycle_id(),
            cycle.project_cycle_sequence(),
            events[2].event_id,
            projections[2].bytes(),
        ],
    )?;
    execute_one(
        connection,
        "INSERT INTO cycle_session_segments (
            project_id, segment_id, logical_cycle_id, runtime_session_id,
            session_work_sequence, cycle_segment_sequence, continued_from_segment_id,
            opened_event_id, projection
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            bundle.project_id(),
            segment.segment_id(),
            segment.logical_cycle_id(),
            segment.runtime_session_id(),
            segment.session_work_sequence(),
            segment.cycle_segment_sequence(),
            segment.continued_from_segment_id(),
            events[2].event_id,
            projections[3].bytes(),
        ],
    )?;
    execute_one(
        connection,
        "INSERT INTO canonical_anchors (
            project_id, logical_cycle_id, segment_id, anchor_role, canonical_record_id,
            canonical_cycle_order, canonical_envelope_hash, canonical_after_state_hash,
            canonical_prefix_digest_version, canonical_prefix_digest, project_event_id, projection
         ) VALUES (?1, ?2, ?3, 1, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            bundle.project_id(),
            anchor.logical_cycle_id(),
            anchor.segment_id(),
            anchor.canonical_record_id(),
            anchor.canonical_cycle_order(),
            anchor.canonical_envelope_hash().as_bytes().as_slice(),
            anchor.canonical_after_state_hash().as_bytes().as_slice(),
            anchor.canonical_prefix_digest_version(),
            anchor.canonical_prefix_digest().as_bytes().as_slice(),
            events[2].event_id,
            projections[4].bytes(),
        ],
    )
}

pub(super) fn insert_lifecycle_projection_row(
    connection: &Connection,
    row: &ProjectHistoryProjectionRowV1,
) -> ProjectHistoryStoreResult<()> {
    match row.columns() {
        ProjectHistoryProjectionColumnsV1::Project { project_id, registered_event_id } => {
            execute_one(
                connection,
                "INSERT INTO projects (project_id, registered_event_id, projection)
                 VALUES (?1, ?2, ?3)",
                params![project_id, registered_event_id, row.bytes()],
            )
        }
        ProjectHistoryProjectionColumnsV1::FormalSession {
            project_id,
            runtime_session_id,
            project_session_sequence,
            first_observed_event_id,
        } => execute_one(
            connection,
            "INSERT INTO formal_sessions (
                project_id, runtime_session_id, project_session_sequence,
                first_observed_event_id, projection
             ) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                project_id,
                runtime_session_id,
                project_session_sequence,
                first_observed_event_id,
                row.bytes(),
            ],
        ),
        ProjectHistoryProjectionColumnsV1::LogicalWorkCycle {
            project_id,
            logical_cycle_id,
            project_cycle_sequence,
            opened_event_id,
        } => execute_one(
            connection,
            "INSERT INTO logical_work_cycles (
                project_id, logical_cycle_id, project_cycle_sequence, opened_event_id, projection
             ) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                project_id,
                logical_cycle_id,
                project_cycle_sequence,
                opened_event_id,
                row.bytes(),
            ],
        ),
        ProjectHistoryProjectionColumnsV1::CycleSessionSegment {
            project_id,
            segment_id,
            logical_cycle_id,
            runtime_session_id,
            session_work_sequence,
            cycle_segment_sequence,
            continued_from_segment_id,
            opened_event_id,
        } => execute_one(
            connection,
            "INSERT INTO cycle_session_segments (
                project_id, segment_id, logical_cycle_id, runtime_session_id,
                session_work_sequence, cycle_segment_sequence, continued_from_segment_id,
                opened_event_id, projection
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                project_id,
                segment_id,
                logical_cycle_id,
                runtime_session_id,
                session_work_sequence,
                cycle_segment_sequence,
                continued_from_segment_id,
                opened_event_id,
                row.bytes(),
            ],
        ),
        ProjectHistoryProjectionColumnsV1::CanonicalAnchor { .. } => {
            insert_canonical_anchor_projection(connection, row)
        }
        ProjectHistoryProjectionColumnsV1::Stage9Publication {
            project_id,
            published_event_id,
            snapshot,
        } => insert_publication(connection, row, project_id, published_event_id, snapshot),
        ProjectHistoryProjectionColumnsV1::Stage9PublicationInput {
            project_id,
            publication_id,
            input_sequence,
            published_event_id,
            input,
        } => insert_publication_input(
            connection,
            row,
            project_id,
            publication_id,
            *input_sequence,
            published_event_id,
            input,
        ),
    }
}

fn insert_canonical_anchor_projection(
    connection: &Connection,
    row: &ProjectHistoryProjectionRowV1,
) -> ProjectHistoryStoreResult<()> {
    let ProjectHistoryProjectionColumnsV1::CanonicalAnchor {
        project_id,
        logical_cycle_id,
        segment_id,
        anchor_role,
        canonical_record_id,
        canonical_cycle_order,
        canonical_envelope_hash,
        canonical_after_state_hash,
        canonical_prefix_digest_version,
        canonical_prefix_digest,
        project_event_id,
    } = row.columns()
    else {
        unreachable!("selected canonical-anchor projection")
    };
    execute_one(
        connection,
        "INSERT INTO canonical_anchors (
                project_id, logical_cycle_id, segment_id, anchor_role, canonical_record_id,
                canonical_cycle_order, canonical_envelope_hash, canonical_after_state_hash,
                canonical_prefix_digest_version, canonical_prefix_digest, project_event_id,
                projection
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            project_id,
            logical_cycle_id,
            segment_id,
            anchor_role,
            canonical_record_id,
            canonical_cycle_order,
            canonical_envelope_hash.as_bytes().as_slice(),
            canonical_after_state_hash.as_bytes().as_slice(),
            canonical_prefix_digest_version,
            canonical_prefix_digest.as_bytes().as_slice(),
            project_event_id,
            row.bytes(),
        ],
    )
}

pub(super) fn execute_one(
    connection: &Connection,
    sql: &str,
    parameters: impl rusqlite::Params,
) -> ProjectHistoryStoreResult<()> {
    let changed = connection
        .execute(sql, parameters)
        .map_err(|error| storage_error(format!("projection row cannot be inserted: {error}")))?;
    if changed != 1 {
        return Err(integrity_error("projection insert did not affect exactly one row"));
    }
    Ok(())
}
