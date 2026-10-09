use rusqlite::Connection;
use rusqlite::types::Value;
use ody_application::ports::project_history_store::ProjectHistoryStoreResult;
use ody_domain::project_history::{
    ProjectHistoryProjectionColumnsV1, Stage9PublicationInputIdentityV1,
};

use super::projection_snapshot::{ProjectionColumns, ProjectionRow, read_rows};

pub(super) fn load_stage9_projection_rows(
    connection: &Connection,
    project_id: &str,
    target: &mut Vec<ProjectionRow>,
) -> ProjectHistoryStoreResult<()> {
    read_rows(
        connection,
        "SELECT project_id, publication_id, triggering_cycle_id, published_event_id,
                pre_publication_order, pre_publication_event_hash, pre_publication_state_hash,
                renderer_format_version, index_sha256, manifest_sha256, styles_sha256,
                script_sha256, asset_version, artifact_set_hash, input_snapshot_hash,
                report_close_record_id, report_close_cycle_order, report_close_envelope_hash,
                report_close_after_state_hash, report_close_prefix_digest_version,
                report_close_prefix_digest, snapshot_hash, projection
         FROM stage9_publications WHERE project_id = ?1 ORDER BY pre_publication_order",
        project_id,
        target,
        |row| Ok(ProjectionColumns::Stage9Publication(read_values(row, 22)?)),
        22,
    )?;
    read_rows(
        connection,
        "SELECT inputs.project_id, inputs.publication_id, inputs.input_sequence,
                inputs.input_kind, inputs.segment_id, inputs.legacy_cycle_id,
                inputs.legacy_start_order, inputs.legacy_end_order, inputs.legacy_provenance,
                inputs.legacy_basis, inputs.canonical_database_application_id,
                inputs.canonical_database_user_version, inputs.canonical_database_cycle_id,
                inputs.entry_record_id, inputs.entry_cycle_order, inputs.entry_envelope_hash,
                inputs.entry_after_state_hash, inputs.entry_prefix_digest_version,
                inputs.entry_prefix_digest, inputs.visible_cutoff_record_id,
                inputs.visible_cutoff_cycle_order, inputs.visible_cutoff_envelope_hash,
                inputs.visible_cutoff_after_state_hash,
                inputs.visible_cutoff_prefix_digest_version, inputs.visible_cutoff_prefix_digest,
                inputs.published_event_id, inputs.projection
         FROM stage9_publication_inputs AS inputs
         JOIN stage9_publications AS publications
           ON publications.project_id = inputs.project_id
          AND publications.publication_id = inputs.publication_id
         WHERE inputs.project_id = ?1
         ORDER BY publications.pre_publication_order, inputs.input_sequence",
        project_id,
        target,
        |row| Ok(ProjectionColumns::Stage9PublicationInput(read_values(row, 26)?)),
        26,
    )
}

pub(super) fn stage9_columns_match(
    actual: &ProjectionColumns,
    expected: &ProjectHistoryProjectionColumnsV1,
) -> bool {
    match (actual, expected) {
        (
            ProjectionColumns::Stage9Publication(actual),
            ProjectHistoryProjectionColumnsV1::Stage9Publication {
                project_id,
                published_event_id,
                snapshot,
            },
        ) => publication_values(project_id, published_event_id, snapshot)
            .is_some_and(|expected| actual == &expected),
        (
            ProjectionColumns::Stage9PublicationInput(actual),
            ProjectHistoryProjectionColumnsV1::Stage9PublicationInput {
                project_id,
                publication_id,
                input_sequence,
                published_event_id,
                input,
            },
        ) => input_values(project_id, publication_id, *input_sequence, published_event_id, input)
            .is_some_and(|expected| actual == &expected),
        _ => false,
    }
}

fn publication_values(
    project_id: &str,
    published_event_id: &str,
    snapshot: &ody_domain::project_history::Stage9SnapshotV1,
) -> Option<Vec<Value>> {
    let artifact = snapshot.artifact_set();
    let close = snapshot.report_close_anchor();
    Some(vec![
        text(project_id),
        text(snapshot.publication_id()),
        text(snapshot.triggering_cycle_id()),
        text(published_event_id),
        integer(snapshot.pre_publication_order())?,
        blob(snapshot.pre_publication_event_hash().as_bytes()),
        blob(snapshot.pre_publication_state_hash().as_bytes()),
        Value::Integer(i64::from(snapshot.renderer_format_version())),
        blob(artifact.index_sha256().as_bytes()),
        blob(artifact.manifest_sha256().as_bytes()),
        blob(artifact.styles_sha256().as_bytes()),
        blob(artifact.script_sha256().as_bytes()),
        blob(artifact.asset_version().as_bytes()),
        blob(artifact.aggregate_digest().as_bytes()),
        blob(snapshot.input_snapshot_hash().as_bytes()),
        text(close.record_id()),
        integer(close.cycle_order())?,
        blob(close.envelope_hash().as_bytes()),
        blob(close.after_state_hash().as_bytes()),
        Value::Integer(i64::from(close.prefix_digest_version())),
        blob(close.prefix_digest().as_bytes()),
        blob(snapshot.digest().as_bytes()),
    ])
}

fn input_values(
    project_id: &str,
    publication_id: &str,
    input_sequence: u64,
    published_event_id: &str,
    input: &ody_domain::project_history::Stage9PublicationInputV1,
) -> Option<Vec<Value>> {
    let (kind, segment, cycle, start, end, provenance, basis) = match input.identity() {
        Stage9PublicationInputIdentityV1::FirstClassSegment { segment_id } => (
            1_i64,
            text(segment_id),
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
        ),
        Stage9PublicationInputIdentityV1::LegacyRange {
            cycle_id,
            start_order,
            end_order,
            provenance,
            basis,
        } => (
            2,
            Value::Null,
            text(cycle_id),
            integer(*start_order)?,
            integer(*end_order)?,
            text(provenance),
            text(basis),
        ),
    };
    let database = input.database();
    let entry = input.entry_anchor();
    let cutoff = input.visible_cutoff_anchor();
    Some(vec![
        text(project_id),
        text(publication_id),
        integer(input_sequence)?,
        Value::Integer(kind),
        segment,
        cycle,
        start,
        end,
        provenance,
        basis,
        Value::Integer(i64::from(database.application_id())),
        Value::Integer(i64::from(database.user_version())),
        text(database.cycle_id()),
        text(entry.record_id()),
        integer(entry.cycle_order())?,
        blob(entry.envelope_hash().as_bytes()),
        blob(entry.after_state_hash().as_bytes()),
        Value::Integer(i64::from(entry.prefix_digest_version())),
        blob(entry.prefix_digest().as_bytes()),
        text(cutoff.record_id()),
        integer(cutoff.cycle_order())?,
        blob(cutoff.envelope_hash().as_bytes()),
        blob(cutoff.after_state_hash().as_bytes()),
        Value::Integer(i64::from(cutoff.prefix_digest_version())),
        blob(cutoff.prefix_digest().as_bytes()),
        text(published_event_id),
    ])
}

fn read_values(row: &rusqlite::Row<'_>, count: usize) -> rusqlite::Result<Vec<Value>> {
    (0..count).map(|index| row.get(index)).collect()
}

fn integer(value: u64) -> Option<Value> {
    i64::try_from(value).ok().map(Value::Integer)
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn blob(value: &[u8]) -> Value {
    Value::Blob(value.to_vec())
}
