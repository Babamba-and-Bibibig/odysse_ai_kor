pub(super) const STAGE9_PUBLICATIONS_SQL: &str =
    "CREATE TABLE stage9_publications (
        project_id TEXT NOT NULL,
        publication_id TEXT NOT NULL,
        triggering_cycle_id TEXT NOT NULL,
        published_event_id TEXT NOT NULL,
        pre_publication_order INTEGER NOT NULL CHECK (pre_publication_order > 0),
        pre_publication_event_hash BLOB NOT NULL CHECK (length(pre_publication_event_hash) = 32),
        pre_publication_state_hash BLOB NOT NULL CHECK (length(pre_publication_state_hash) = 32),
        renderer_format_version INTEGER NOT NULL CHECK (renderer_format_version = 2),
        index_sha256 BLOB NOT NULL CHECK (length(index_sha256) = 32),
        manifest_sha256 BLOB NOT NULL CHECK (length(manifest_sha256) = 32),
        styles_sha256 BLOB NOT NULL CHECK (length(styles_sha256) = 32),
        script_sha256 BLOB NOT NULL CHECK (length(script_sha256) = 32),
        asset_version BLOB NOT NULL CHECK (length(asset_version) = 32),
        artifact_set_hash BLOB NOT NULL CHECK (length(artifact_set_hash) = 32),
        input_snapshot_hash BLOB NOT NULL CHECK (length(input_snapshot_hash) = 32),
        report_close_record_id TEXT NOT NULL,
        report_close_cycle_order INTEGER NOT NULL CHECK (report_close_cycle_order > 0),
        report_close_envelope_hash BLOB NOT NULL CHECK (length(report_close_envelope_hash) = 32),
        report_close_after_state_hash BLOB NOT NULL CHECK (length(report_close_after_state_hash) = 32),
        report_close_prefix_digest_version INTEGER NOT NULL
            CHECK (report_close_prefix_digest_version = 1),
        report_close_prefix_digest BLOB NOT NULL CHECK (length(report_close_prefix_digest) = 32),
        snapshot_hash BLOB NOT NULL CHECK (length(snapshot_hash) = 32),
        projection BLOB NOT NULL,
        PRIMARY KEY (project_id, publication_id),
        UNIQUE (project_id, triggering_cycle_id),
        UNIQUE (project_id, published_event_id),
        FOREIGN KEY (project_id, triggering_cycle_id)
            REFERENCES logical_work_cycles(project_id, logical_cycle_id),
        FOREIGN KEY (project_id, published_event_id)
            REFERENCES project_events(project_id, event_id)
    ) WITHOUT ROWID;";

pub(super) const STAGE9_PUBLICATION_INPUTS_SQL: &str = "CREATE TABLE stage9_publication_inputs (
        project_id TEXT NOT NULL,
        publication_id TEXT NOT NULL,
        input_sequence INTEGER NOT NULL CHECK (input_sequence > 0),
        input_kind INTEGER NOT NULL CHECK (input_kind IN (1, 2)),
        segment_id TEXT,
        legacy_cycle_id TEXT,
        legacy_start_order INTEGER,
        legacy_end_order INTEGER,
        legacy_provenance TEXT,
        legacy_basis TEXT,
        canonical_database_application_id INTEGER NOT NULL
            CHECK (canonical_database_application_id = 1480676913),
        canonical_database_user_version INTEGER NOT NULL
            CHECK (canonical_database_user_version = 1),
        canonical_database_cycle_id TEXT NOT NULL,
        entry_record_id TEXT NOT NULL,
        entry_cycle_order INTEGER NOT NULL CHECK (entry_cycle_order > 0),
        entry_envelope_hash BLOB NOT NULL CHECK (length(entry_envelope_hash) = 32),
        entry_after_state_hash BLOB NOT NULL CHECK (length(entry_after_state_hash) = 32),
        entry_prefix_digest_version INTEGER NOT NULL CHECK (entry_prefix_digest_version = 1),
        entry_prefix_digest BLOB NOT NULL CHECK (length(entry_prefix_digest) = 32),
        visible_cutoff_record_id TEXT NOT NULL,
        visible_cutoff_cycle_order INTEGER NOT NULL CHECK (visible_cutoff_cycle_order > 0),
        visible_cutoff_envelope_hash BLOB NOT NULL
            CHECK (length(visible_cutoff_envelope_hash) = 32),
        visible_cutoff_after_state_hash BLOB NOT NULL
            CHECK (length(visible_cutoff_after_state_hash) = 32),
        visible_cutoff_prefix_digest_version INTEGER NOT NULL
            CHECK (visible_cutoff_prefix_digest_version = 1),
        visible_cutoff_prefix_digest BLOB NOT NULL
            CHECK (length(visible_cutoff_prefix_digest) = 32),
        published_event_id TEXT NOT NULL,
        projection BLOB NOT NULL,
        PRIMARY KEY (project_id, publication_id, input_sequence),
        UNIQUE (project_id, publication_id, segment_id),
        FOREIGN KEY (project_id, publication_id)
            REFERENCES stage9_publications(project_id, publication_id),
        FOREIGN KEY (project_id, segment_id)
            REFERENCES cycle_session_segments(project_id, segment_id),
        FOREIGN KEY (project_id, published_event_id)
            REFERENCES project_events(project_id, event_id),
        CHECK (entry_cycle_order <= visible_cutoff_cycle_order),
        CHECK (
            (input_kind = 1 AND segment_id IS NOT NULL
                AND legacy_cycle_id IS NULL AND legacy_start_order IS NULL
                AND legacy_end_order IS NULL AND legacy_provenance IS NULL
                AND legacy_basis IS NULL)
            OR
            (input_kind = 2 AND segment_id IS NULL
                AND legacy_cycle_id IS NOT NULL AND legacy_start_order IS NOT NULL
                AND legacy_end_order IS NOT NULL AND legacy_provenance IS NOT NULL
                AND legacy_basis IS NOT NULL AND legacy_start_order > 0
                AND legacy_start_order <= legacy_end_order
                AND legacy_cycle_id = canonical_database_cycle_id)
        )
    ) WITHOUT ROWID;";

pub(super) const STAGE9_PUBLICATIONS_NO_REPLACE: &str = "EXISTS (
        SELECT 1 FROM stage9_publications AS existing
        WHERE existing.project_id = NEW.project_id
          AND (existing.publication_id = NEW.publication_id
            OR existing.triggering_cycle_id = NEW.triggering_cycle_id
            OR existing.published_event_id = NEW.published_event_id)
    )";

pub(super) const STAGE9_INPUTS_NO_REPLACE: &str = "EXISTS (
        SELECT 1 FROM stage9_publication_inputs AS existing
        WHERE existing.project_id = NEW.project_id
          AND existing.publication_id = NEW.publication_id
          AND (existing.input_sequence = NEW.input_sequence
            OR (NEW.segment_id IS NOT NULL AND existing.segment_id = NEW.segment_id))
    )";
