use rusqlite::{Connection, OptionalExtension, params};
use ody_application::ports::project_history_store::ProjectHistoryStoreResult;
use ody_domain::canonical_evidence::{ProvenanceRef, Sha256Digest};
use ody_domain::project_history::{
    FirstAdmissionBundleV1, FirstAdmissionEventKind, FirstAdmissionStoredV1, LifecycleEventV1,
};

use super::lifecycle_snapshot::read_project_snapshot_from;
use super::{integrity_error, storage_error};

pub(super) struct EventRow {
    pub(super) event_id: String,
    pub(super) order: i64,
    pub(super) format_version: i64,
    pub(super) kind: i64,
    pub(super) captured_at: String,
    pub(super) runtime_session: (i64, Option<String>),
    pub(super) runtime_turn: (i64, Option<String>),
    pub(super) logical_cycle_id: Option<String>,
    pub(super) segment_id: Option<String>,
    pub(super) before_state_hash: Vec<u8>,
    pub(super) after_state_hash: Vec<u8>,
    pub(super) payload: Vec<u8>,
    pub(super) payload_hash: Vec<u8>,
    pub(super) event_hash: Vec<u8>,
    pub(super) envelope: Vec<u8>,
}

pub(super) struct HeadRow {
    pub(super) last_order: i64,
    pub(super) last_event_hash: Vec<u8>,
    pub(super) state_hash: Vec<u8>,
    pub(super) bytes: Vec<u8>,
}

pub(super) fn read_project_ids_from(
    connection: &Connection,
) -> ProjectHistoryStoreResult<Vec<String>> {
    let mut statement = connection
        .prepare(
            "SELECT project_id FROM project_heads
             UNION SELECT project_id FROM project_events
             UNION SELECT project_id FROM projects
             UNION SELECT project_id FROM formal_sessions
             UNION SELECT project_id FROM logical_work_cycles
             UNION SELECT project_id FROM cycle_session_segments
             UNION SELECT project_id FROM canonical_anchors
             UNION SELECT project_id FROM stage9_publications
             UNION SELECT project_id FROM stage9_publication_inputs
             ORDER BY project_id",
        )
        .map_err(|error| {
            storage_error(format!("project identity query cannot prepare: {error}"))
        })?;
    statement
        .query_map([], |row| row.get(0))
        .map_err(|error| storage_error(format!("project identities cannot be read: {error}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| storage_error(format!("project identity cannot be decoded: {error}")))
}

pub(super) fn validate_all_projects(connection: &Connection) -> ProjectHistoryStoreResult<()> {
    let project_ids = read_project_ids_from(connection)?;
    if project_ids.len() > 1 {
        return Err(integrity_error("one project-history database contains multiple projects"));
    }
    for project_id in project_ids {
        read_project_snapshot_from(connection, &project_id)?;
    }
    Ok(())
}

pub(super) fn read_first_admission_from(
    connection: &Connection,
    project_id: &str,
) -> ProjectHistoryStoreResult<FirstAdmissionStoredV1> {
    Ok(read_project_snapshot_from(connection, project_id)?.first_admission)
}

pub(super) fn read_events(
    connection: &Connection,
    project_id: &str,
) -> ProjectHistoryStoreResult<Vec<EventRow>> {
    let mut statement = connection
        .prepare(
            "SELECT event_id, project_order, event_format_version, event_kind, captured_at,
                    runtime_session_status, runtime_session_value,
                    runtime_turn_status, runtime_turn_value,
                    logical_cycle_id, segment_id, before_state_hash, after_state_hash,
                    payload, payload_hash, event_hash, envelope
             FROM project_events WHERE project_id = ?1 ORDER BY project_order",
        )
        .map_err(|error| storage_error(format!("project events cannot prepare: {error}")))?;
    statement
        .query_map([project_id], |row| {
            Ok(EventRow {
                event_id: row.get(0)?,
                order: row.get(1)?,
                format_version: row.get(2)?,
                kind: row.get(3)?,
                captured_at: row.get(4)?,
                runtime_session: (row.get(5)?, row.get(6)?),
                runtime_turn: (row.get(7)?, row.get(8)?),
                logical_cycle_id: row.get(9)?,
                segment_id: row.get(10)?,
                before_state_hash: row.get(11)?,
                after_state_hash: row.get(12)?,
                payload: row.get(13)?,
                payload_hash: row.get(14)?,
                event_hash: row.get(15)?,
                envelope: row.get(16)?,
            })
        })
        .map_err(|error| storage_error(format!("project events cannot be read: {error}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| storage_error(format!("project event cannot be decoded: {error}")))
}

pub(super) fn read_head(
    connection: &Connection,
    project_id: &str,
) -> ProjectHistoryStoreResult<Option<HeadRow>> {
    connection
        .query_row(
            "SELECT last_order, last_event_hash, state_hash, head
             FROM project_heads WHERE project_id = ?1",
            [project_id],
            |row| {
                Ok(HeadRow {
                    last_order: row.get(0)?,
                    last_event_hash: row.get(1)?,
                    state_hash: row.get(2)?,
                    bytes: row.get(3)?,
                })
            },
        )
        .optional()
        .map_err(|error| storage_error(format!("project head cannot be read: {error}")))
}

pub(super) fn validate_origin_event_columns(
    rows: &[EventRow],
    bundle: &FirstAdmissionBundleV1,
) -> ProjectHistoryStoreResult<()> {
    let inputs = bundle.events().collect::<Vec<_>>();
    let hashes = bundle.event_hashes();
    if rows.len() != inputs.len() {
        return Err(integrity_error("project event column count differs from exact envelopes"));
    }
    for (index, (row, input)) in rows.iter().zip(inputs).enumerate() {
        let exact = row.event_id == input.event_id
            && u64::try_from(row.order).ok() == Some(input.project_order)
            && row.format_version == 1
            && row.kind == event_kind_code(input.event_kind)
            && row.captured_at == input.captured_at
            && row.runtime_session == provenance_parts(input.runtime_session)
            && row.runtime_turn == provenance_parts(input.runtime_turn)
            && row.logical_cycle_id.as_deref() == input.logical_cycle_id
            && row.segment_id.as_deref() == input.segment_id
            && digest(&row.before_state_hash)? == input.before_state_hash
            && digest(&row.after_state_hash)? == input.after_state_hash
            && row.payload == input.payload
            && digest(&row.payload_hash)? == Sha256Digest::of_payload(input.payload)
            && digest(&row.event_hash)? == hashes[index];
        if !exact {
            return Err(integrity_error("project event columns differ from exact envelope replay"));
        }
    }
    Ok(())
}

pub(super) fn insert_event_rows(
    connection: &Connection,
    bundle: &FirstAdmissionBundleV1,
) -> ProjectHistoryStoreResult<()> {
    let storage = bundle.storage_bytes();
    let envelopes = storage.event_envelopes();
    let hashes = bundle.event_hashes();
    for (index, (input, envelope)) in bundle.events().zip(envelopes).enumerate() {
        let (session_status, session_value) = provenance_parts(input.runtime_session);
        let (turn_status, turn_value) = provenance_parts(input.runtime_turn);
        let changed = connection
            .execute(
                "INSERT INTO project_events (
                    project_id, event_id, project_order, event_format_version, event_kind,
                    captured_at, runtime_session_status, runtime_session_value,
                    runtime_turn_status, runtime_turn_value, logical_cycle_id, segment_id,
                    before_state_hash, after_state_hash, payload, payload_hash, event_hash, envelope
                 ) VALUES (
                    ?1, ?2, ?3, 1, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                    ?12, ?13, ?14, ?15, ?16, ?17
                 )",
                params![
                    bundle.project_id(),
                    input.event_id,
                    input.project_order,
                    event_kind_code(input.event_kind),
                    input.captured_at,
                    session_status,
                    session_value,
                    turn_status,
                    turn_value,
                    input.logical_cycle_id,
                    input.segment_id,
                    input.before_state_hash.as_bytes().as_slice(),
                    input.after_state_hash.as_bytes().as_slice(),
                    input.payload,
                    Sha256Digest::of_payload(input.payload).as_bytes().as_slice(),
                    hashes[index].as_bytes().as_slice(),
                    envelope,
                ],
            )
            .map_err(|error| storage_error(format!("project event cannot be inserted: {error}")))?;
        if changed != 1 {
            return Err(integrity_error("project event insert did not affect one row"));
        }
    }
    Ok(())
}

pub(super) fn insert_lifecycle_event_row(
    connection: &Connection,
    event: &LifecycleEventV1,
) -> ProjectHistoryStoreResult<()> {
    let payload = event.mutation_payload();
    let payload_hash = Sha256Digest::of_payload(&payload);
    let changed = connection
        .execute(
            "INSERT INTO project_events (
                project_id, event_id, project_order, event_format_version, event_kind,
                captured_at, runtime_session_status, runtime_session_value,
                runtime_turn_status, runtime_turn_value, logical_cycle_id, segment_id,
                before_state_hash, after_state_hash, payload, payload_hash, event_hash, envelope
             ) VALUES (
                ?1, ?2, ?3, 1, ?4, ?5, 1, ?6, 1, ?7, ?8, ?9,
                ?10, ?11, ?12, ?13, ?14, ?15
             )",
            params![
                event.project_id(),
                event.event_id(),
                event.project_order(),
                event.kind().code(),
                event.captured_at(),
                event.runtime_session_id(),
                event.runtime_turn_id(),
                event.logical_cycle_id(),
                event.segment_id(),
                event.before_state_hash().as_bytes().as_slice(),
                event.after_state_hash().as_bytes().as_slice(),
                payload,
                payload_hash.as_bytes().as_slice(),
                event.hash().as_bytes().as_slice(),
                event.encode(),
            ],
        )
        .map_err(|error| {
            storage_error(format!("later project event cannot be inserted: {error}"))
        })?;
    if changed != 1 {
        return Err(integrity_error("later project event insert did not affect one row"));
    }
    Ok(())
}

fn event_kind_code(kind: FirstAdmissionEventKind) -> i64 {
    match kind {
        FirstAdmissionEventKind::ProjectRegistered => 1,
        FirstAdmissionEventKind::FormalSessionObserved => 2,
        FirstAdmissionEventKind::LogicalCycleOpened => 3,
    }
}

fn provenance_parts(value: &ProvenanceRef) -> (i64, Option<String>) {
    match value {
        ProvenanceRef::Known(value) => (1, Some(value.clone())),
        ProvenanceRef::Unavailable => (2, None),
        ProvenanceRef::NotApplicable => (3, None),
    }
}

pub(super) fn digest(bytes: &[u8]) -> ProjectHistoryStoreResult<Sha256Digest> {
    Sha256Digest::try_from_slice(bytes)
        .map_err(|error| integrity_error(format!("stored digest is invalid: {error}")))
}
