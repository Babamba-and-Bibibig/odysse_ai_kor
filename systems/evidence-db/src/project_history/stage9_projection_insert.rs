use rusqlite::{Connection, params};
use ody_application::ports::project_history_store::ProjectHistoryStoreResult;
use ody_domain::project_history::{
    ProjectHistoryProjectionRowV1, Stage9PublicationInputIdentityV1, Stage9PublicationInputV1,
    Stage9SnapshotV1,
};

use super::projection_insert::execute_one;

pub(super) fn insert_publication(
    connection: &Connection,
    row: &ProjectHistoryProjectionRowV1,
    project_id: &str,
    published_event_id: &str,
    snapshot: &Stage9SnapshotV1,
) -> ProjectHistoryStoreResult<()> {
    let artifact = snapshot.artifact_set();
    let close = snapshot.report_close_anchor();
    execute_one(
        connection,
        "INSERT INTO stage9_publications (
            project_id, publication_id, triggering_cycle_id, published_event_id,
            pre_publication_order, pre_publication_event_hash, pre_publication_state_hash,
            renderer_format_version, index_sha256, manifest_sha256, styles_sha256, script_sha256,
            asset_version, artifact_set_hash, input_snapshot_hash, report_close_record_id,
            report_close_cycle_order, report_close_envelope_hash, report_close_after_state_hash,
            report_close_prefix_digest_version, report_close_prefix_digest, snapshot_hash, projection
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
            ?17, ?18, ?19, ?20, ?21, ?22, ?23
         )",
        params![
            project_id,
            snapshot.publication_id(),
            snapshot.triggering_cycle_id(),
            published_event_id,
            snapshot.pre_publication_order(),
            snapshot.pre_publication_event_hash().as_bytes().as_slice(),
            snapshot.pre_publication_state_hash().as_bytes().as_slice(),
            snapshot.renderer_format_version(),
            artifact.index_sha256().as_bytes().as_slice(),
            artifact.manifest_sha256().as_bytes().as_slice(),
            artifact.styles_sha256().as_bytes().as_slice(),
            artifact.script_sha256().as_bytes().as_slice(),
            artifact.asset_version().as_bytes().as_slice(),
            artifact.aggregate_digest().as_bytes().as_slice(),
            snapshot.input_snapshot_hash().as_bytes().as_slice(),
            close.record_id(),
            close.cycle_order(),
            close.envelope_hash().as_bytes().as_slice(),
            close.after_state_hash().as_bytes().as_slice(),
            close.prefix_digest_version(),
            close.prefix_digest().as_bytes().as_slice(),
            snapshot.digest().as_bytes().as_slice(),
            row.bytes(),
        ],
    )
}

pub(super) fn insert_publication_input(
    connection: &Connection,
    row: &ProjectHistoryProjectionRowV1,
    project_id: &str,
    publication_id: &str,
    input_sequence: u64,
    published_event_id: &str,
    input: &Stage9PublicationInputV1,
) -> ProjectHistoryStoreResult<()> {
    let (kind, segment, legacy_cycle, start, end, provenance, basis) = match input.identity() {
        Stage9PublicationInputIdentityV1::FirstClassSegment { segment_id } => {
            (1_u16, Some(segment_id.as_str()), None, None, None, None, None)
        }
        Stage9PublicationInputIdentityV1::LegacyRange {
            cycle_id,
            start_order,
            end_order,
            provenance,
            basis,
        } => (
            2,
            None,
            Some(cycle_id.as_str()),
            Some(*start_order),
            Some(*end_order),
            Some(provenance.as_str()),
            Some(basis.as_str()),
        ),
    };
    let database = input.database();
    let entry = input.entry_anchor();
    let cutoff = input.visible_cutoff_anchor();
    execute_one(
        connection,
        "INSERT INTO stage9_publication_inputs (
            project_id, publication_id, input_sequence, input_kind, segment_id, legacy_cycle_id,
            legacy_start_order, legacy_end_order, legacy_provenance, legacy_basis,
            canonical_database_application_id, canonical_database_user_version,
            canonical_database_cycle_id, entry_record_id, entry_cycle_order, entry_envelope_hash,
            entry_after_state_hash, entry_prefix_digest_version, entry_prefix_digest,
            visible_cutoff_record_id, visible_cutoff_cycle_order, visible_cutoff_envelope_hash,
            visible_cutoff_after_state_hash, visible_cutoff_prefix_digest_version,
            visible_cutoff_prefix_digest, published_event_id, projection
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
            ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27
         )",
        params![
            project_id,
            publication_id,
            input_sequence,
            kind,
            segment,
            legacy_cycle,
            start,
            end,
            provenance,
            basis,
            database.application_id(),
            database.user_version(),
            database.cycle_id(),
            entry.record_id(),
            entry.cycle_order(),
            entry.envelope_hash().as_bytes().as_slice(),
            entry.after_state_hash().as_bytes().as_slice(),
            entry.prefix_digest_version(),
            entry.prefix_digest().as_bytes().as_slice(),
            cutoff.record_id(),
            cutoff.cycle_order(),
            cutoff.envelope_hash().as_bytes().as_slice(),
            cutoff.after_state_hash().as_bytes().as_slice(),
            cutoff.prefix_digest_version(),
            cutoff.prefix_digest().as_bytes().as_slice(),
            published_event_id,
            row.bytes(),
        ],
    )
}
