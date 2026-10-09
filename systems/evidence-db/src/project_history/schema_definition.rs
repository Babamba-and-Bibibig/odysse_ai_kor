pub(super) const APPLICATION_ID: i64 = 0x5850_4831;
pub(super) const USER_VERSION: i64 = 1;

pub(super) const TABLES: [(&str, &str); 9] = [
    (
        "project_heads",
        "CREATE TABLE project_heads (
            project_id TEXT PRIMARY KEY NOT NULL,
            last_order INTEGER NOT NULL CHECK (last_order > 0),
            last_event_hash BLOB NOT NULL CHECK (length(last_event_hash) = 32),
            state_hash BLOB NOT NULL CHECK (length(state_hash) = 32),
            head BLOB NOT NULL
        ) WITHOUT ROWID;",
    ),
    (
        "project_events",
        "CREATE TABLE project_events (
            project_id TEXT NOT NULL,
            event_id TEXT NOT NULL,
            project_order INTEGER NOT NULL CHECK (project_order > 0),
            event_format_version INTEGER NOT NULL CHECK (event_format_version = 1),
            event_kind INTEGER NOT NULL CHECK (event_kind > 0),
            captured_at TEXT NOT NULL,
            runtime_session_status INTEGER NOT NULL CHECK (runtime_session_status BETWEEN 1 AND 3),
            runtime_session_value TEXT,
            runtime_turn_status INTEGER NOT NULL CHECK (runtime_turn_status BETWEEN 1 AND 3),
            runtime_turn_value TEXT,
            logical_cycle_id TEXT,
            segment_id TEXT,
            before_state_hash BLOB NOT NULL CHECK (length(before_state_hash) = 32),
            after_state_hash BLOB NOT NULL CHECK (length(after_state_hash) = 32),
            payload BLOB NOT NULL,
            payload_hash BLOB NOT NULL CHECK (length(payload_hash) = 32),
            event_hash BLOB NOT NULL CHECK (length(event_hash) = 32),
            envelope BLOB NOT NULL,
            PRIMARY KEY (project_id, event_id),
            UNIQUE (project_id, project_order),
            FOREIGN KEY (project_id) REFERENCES project_heads(project_id)
                DEFERRABLE INITIALLY DEFERRED,
            CHECK (
                (runtime_session_status = 1 AND runtime_session_value IS NOT NULL)
                OR (runtime_session_status IN (2, 3) AND runtime_session_value IS NULL)
            ),
            CHECK (
                (runtime_turn_status = 1 AND runtime_turn_value IS NOT NULL)
                OR (runtime_turn_status IN (2, 3) AND runtime_turn_value IS NULL)
            )
        ) WITHOUT ROWID;",
    ),
    (
        "projects",
        "CREATE TABLE projects (
            project_id TEXT PRIMARY KEY NOT NULL,
            registered_event_id TEXT NOT NULL,
            projection BLOB NOT NULL,
            FOREIGN KEY (project_id, registered_event_id)
                REFERENCES project_events(project_id, event_id)
        ) WITHOUT ROWID;",
    ),
    (
        "formal_sessions",
        "CREATE TABLE formal_sessions (
            project_id TEXT NOT NULL,
            runtime_session_id TEXT NOT NULL,
            project_session_sequence INTEGER NOT NULL CHECK (project_session_sequence > 0),
            first_observed_event_id TEXT NOT NULL,
            projection BLOB NOT NULL,
            PRIMARY KEY (project_id, runtime_session_id),
            UNIQUE (project_id, project_session_sequence),
            FOREIGN KEY (project_id) REFERENCES projects(project_id),
            FOREIGN KEY (project_id, first_observed_event_id)
                REFERENCES project_events(project_id, event_id)
        ) WITHOUT ROWID;",
    ),
    (
        "logical_work_cycles",
        "CREATE TABLE logical_work_cycles (
            project_id TEXT NOT NULL,
            logical_cycle_id TEXT NOT NULL,
            project_cycle_sequence INTEGER NOT NULL CHECK (project_cycle_sequence > 0),
            opened_event_id TEXT NOT NULL,
            projection BLOB NOT NULL,
            PRIMARY KEY (project_id, logical_cycle_id),
            UNIQUE (project_id, project_cycle_sequence),
            FOREIGN KEY (project_id) REFERENCES projects(project_id),
            FOREIGN KEY (project_id, opened_event_id)
                REFERENCES project_events(project_id, event_id)
        ) WITHOUT ROWID;",
    ),
    (
        "cycle_session_segments",
        "CREATE TABLE cycle_session_segments (
            project_id TEXT NOT NULL,
            segment_id TEXT NOT NULL,
            logical_cycle_id TEXT NOT NULL,
            runtime_session_id TEXT NOT NULL,
            session_work_sequence INTEGER NOT NULL CHECK (session_work_sequence > 0),
            cycle_segment_sequence INTEGER NOT NULL CHECK (cycle_segment_sequence > 0),
            continued_from_segment_id TEXT,
            opened_event_id TEXT NOT NULL,
            projection BLOB NOT NULL,
            PRIMARY KEY (project_id, segment_id),
            UNIQUE (project_id, runtime_session_id, session_work_sequence),
            UNIQUE (project_id, logical_cycle_id, cycle_segment_sequence),
            FOREIGN KEY (project_id, logical_cycle_id)
                REFERENCES logical_work_cycles(project_id, logical_cycle_id),
            FOREIGN KEY (project_id, runtime_session_id)
                REFERENCES formal_sessions(project_id, runtime_session_id),
            FOREIGN KEY (project_id, continued_from_segment_id)
                REFERENCES cycle_session_segments(project_id, segment_id),
            FOREIGN KEY (project_id, opened_event_id)
                REFERENCES project_events(project_id, event_id)
        ) WITHOUT ROWID;",
    ),
    (
        "canonical_anchors",
        "CREATE TABLE canonical_anchors (
            project_id TEXT NOT NULL,
            logical_cycle_id TEXT NOT NULL,
            segment_id TEXT NOT NULL,
            anchor_role INTEGER NOT NULL CHECK (anchor_role = 1),
            canonical_record_id TEXT NOT NULL,
            canonical_cycle_order INTEGER NOT NULL CHECK (canonical_cycle_order > 0),
            canonical_envelope_hash BLOB NOT NULL CHECK (length(canonical_envelope_hash) = 32),
            canonical_after_state_hash BLOB NOT NULL CHECK (length(canonical_after_state_hash) = 32),
            canonical_prefix_digest_version INTEGER NOT NULL
                CHECK (canonical_prefix_digest_version = 1),
            canonical_prefix_digest BLOB NOT NULL CHECK (length(canonical_prefix_digest) = 32),
            project_event_id TEXT NOT NULL,
            projection BLOB NOT NULL,
            PRIMARY KEY (project_id, segment_id, anchor_role),
            FOREIGN KEY (project_id, segment_id)
                REFERENCES cycle_session_segments(project_id, segment_id),
            FOREIGN KEY (project_id, logical_cycle_id)
                REFERENCES logical_work_cycles(project_id, logical_cycle_id),
            FOREIGN KEY (project_id, project_event_id)
                REFERENCES project_events(project_id, event_id)
        ) WITHOUT ROWID;",
    ),
    ("stage9_publications", STAGE9_PUBLICATIONS_SQL),
    ("stage9_publication_inputs", STAGE9_PUBLICATION_INPUTS_SQL),
];

pub(super) const IMMUTABLE_TABLES: [&str; 8] = [
    "project_events",
    "projects",
    "formal_sessions",
    "logical_work_cycles",
    "cycle_session_segments",
    "canonical_anchors",
    "stage9_publications",
    "stage9_publication_inputs",
];

pub(super) const NO_REPLACE_GUARDS: [(&str, &str); 9] = [
    (
        "project_heads",
        "EXISTS (
            SELECT 1 FROM project_heads AS existing
            WHERE existing.project_id = NEW.project_id
        )",
    ),
    (
        "project_events",
        "EXISTS (
            SELECT 1 FROM project_events AS existing
            WHERE existing.project_id = NEW.project_id
              AND (
                  existing.event_id = NEW.event_id
                  OR existing.project_order = NEW.project_order
              )
        )",
    ),
    (
        "projects",
        "EXISTS (
            SELECT 1 FROM projects AS existing
            WHERE existing.project_id = NEW.project_id
        )",
    ),
    (
        "formal_sessions",
        "EXISTS (
            SELECT 1 FROM formal_sessions AS existing
            WHERE existing.project_id = NEW.project_id
              AND (
                  existing.runtime_session_id = NEW.runtime_session_id
                  OR existing.project_session_sequence = NEW.project_session_sequence
              )
        )",
    ),
    (
        "logical_work_cycles",
        "EXISTS (
            SELECT 1 FROM logical_work_cycles AS existing
            WHERE existing.project_id = NEW.project_id
              AND (
                  existing.logical_cycle_id = NEW.logical_cycle_id
                  OR existing.project_cycle_sequence = NEW.project_cycle_sequence
              )
        )",
    ),
    (
        "cycle_session_segments",
        "EXISTS (
            SELECT 1 FROM cycle_session_segments AS existing
            WHERE existing.project_id = NEW.project_id
              AND (
                  existing.segment_id = NEW.segment_id
                  OR (
                      existing.runtime_session_id = NEW.runtime_session_id
                      AND existing.session_work_sequence = NEW.session_work_sequence
                  )
                  OR (
                      existing.logical_cycle_id = NEW.logical_cycle_id
                      AND existing.cycle_segment_sequence = NEW.cycle_segment_sequence
                  )
              )
        )",
    ),
    (
        "canonical_anchors",
        "EXISTS (
            SELECT 1 FROM canonical_anchors AS existing
            WHERE existing.project_id = NEW.project_id
              AND existing.segment_id = NEW.segment_id
              AND existing.anchor_role = NEW.anchor_role
        )",
    ),
    ("stage9_publications", STAGE9_PUBLICATIONS_NO_REPLACE),
    ("stage9_publication_inputs", STAGE9_INPUTS_NO_REPLACE),
];

pub(super) fn expected_schema() -> Vec<(&'static str, String, &'static str, String)> {
    let mut expected = TABLES
        .iter()
        .map(|(name, sql)| ("table", (*name).to_owned(), *name, (*sql).to_owned()))
        .collect::<Vec<_>>();
    for (table, predicate) in NO_REPLACE_GUARDS {
        expected.push((
            "trigger",
            format!("{table}_no_replace"),
            table,
            no_replace_trigger_sql(table, predicate),
        ));
    }
    for table in IMMUTABLE_TABLES {
        for operation in ["update", "delete"] {
            expected.push((
                "trigger",
                format!("{table}_no_{operation}"),
                table,
                immutable_trigger_sql(table, operation),
            ));
        }
    }
    expected.push((
        "trigger",
        "project_heads_no_delete".to_owned(),
        "project_heads",
        "CREATE TRIGGER project_heads_no_delete BEFORE DELETE ON project_heads
         BEGIN SELECT RAISE(ABORT, 'project_heads cannot be deleted'); END;"
            .to_owned(),
    ));
    expected.push((
        "trigger",
        "project_heads_step_only".to_owned(),
        "project_heads",
        "CREATE TRIGGER project_heads_step_only BEFORE UPDATE ON project_heads
         WHEN NEW.project_id != OLD.project_id OR NEW.last_order != OLD.last_order + 1
         BEGIN SELECT RAISE(ABORT, 'project head must advance by exactly one'); END;"
            .to_owned(),
    ));
    expected
}

pub(super) fn no_replace_trigger_sql(table: &str, predicate: &str) -> String {
    format!(
        "CREATE TRIGGER {table}_no_replace BEFORE INSERT ON {table}
         WHEN {predicate}
         BEGIN SELECT RAISE(ABORT, '{table} existing key cannot be replaced'); END;"
    )
}

pub(super) fn immutable_trigger_sql(table: &str, operation: &str) -> String {
    format!(
        "CREATE TRIGGER {table}_no_{operation} BEFORE {} ON {table}
         BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END;",
        operation.to_ascii_uppercase()
    )
}
use super::stage9_schema_definition::{
    STAGE9_INPUTS_NO_REPLACE, STAGE9_PUBLICATION_INPUTS_SQL, STAGE9_PUBLICATIONS_NO_REPLACE,
    STAGE9_PUBLICATIONS_SQL,
};
