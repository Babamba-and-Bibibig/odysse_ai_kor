//! Read-only `SQLite` adapter for stored raw evidence.

use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, params};
use ody_application::ports::raw_evidence_reader::{
    RawEvidenceReadError, RawEvidenceReadResult, RawEvidenceReader,
};
use ody_domain::raw_evidence::RawEvidenceRecord;

const REQUIRED_TABLE_NAME: &str = "development_trace_entries";
const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const SQLITE_HEADER_BYTES: usize = 20;
const SQLITE_WRITE_VERSION_OFFSET: usize = 18;
const SQLITE_READ_VERSION_OFFSET: usize = 19;
const SQLITE_ROLLBACK_JOURNAL_VERSION: u8 = 1;
const SQLITE_WAL_VERSION: u8 = 2;
const SIDECAR_SUFFIXES: [&str; 3] = ["-journal", "-wal", "-shm"];
const REQUIRED_TABLE_EXISTS_SQL: &str = "
    SELECT EXISTS (
        SELECT 1
        FROM sqlite_schema
        WHERE type = 'table' AND name = ?1
    )
";
const REQUIRED_COLUMNS_PROBE_SQL: &str = "
    SELECT
        id, event_id, cycle_id, user_turn_id, kind, role_name,
        summary, body, metadata_json, sequence_no, content_hash, created_at
    FROM development_trace_entries
    WHERE 0
";
const LIST_CYCLE_SQL: &str = "
    SELECT
        id, event_id, cycle_id, user_turn_id, kind, role_name,
        summary, body, metadata_json, sequence_no, content_hash, created_at
    FROM development_trace_entries
    WHERE cycle_id = ?1
    ORDER BY id ASC
";
const LIST_CYCLE_KIND_SQL: &str = "
    SELECT
        id, event_id, cycle_id, user_turn_id, kind, role_name,
        summary, body, metadata_json, sequence_no, content_hash, created_at
    FROM development_trace_entries
    WHERE cycle_id = ?1 AND kind = ?2
    ORDER BY id ASC
";
pub(super) const SHOW_CYCLE_EVENT_SQL: &str = "
    SELECT
        id, event_id, cycle_id, user_turn_id, kind, role_name,
        summary, body, metadata_json, sequence_no, content_hash, created_at
    FROM development_trace_entries
    WHERE cycle_id = ?1 AND event_id = ?2
    LIMIT 1
";
const USER_CONTINUATION_RECEIPTS_SQL: &str = "
    SELECT
        id, event_id, cycle_id, user_turn_id, kind, role_name,
        summary, body, metadata_json, sequence_no, content_hash, created_at
    FROM development_trace_entries
    WHERE cycle_id = ?1 AND kind = 'UserContinuationReceipt' AND id > ?3
      AND CASE WHEN json_valid(metadata_json)
          THEN json_extract(metadata_json, '$.session_id') END = ?2
    ORDER BY id ASC
";
const LATEST_CYCLE_KIND_SQL: &str = "
    SELECT
        id, event_id, cycle_id, user_turn_id, kind, role_name,
        summary, body, metadata_json, sequence_no, content_hash, created_at
    FROM development_trace_entries
    WHERE cycle_id = ?1 AND kind = ?2
    ORDER BY id DESC LIMIT 1
";
const LATEST_MATCHING_CYCLE_KIND_SQL: &str = "
    SELECT
        id, event_id, cycle_id, user_turn_id, kind, role_name,
        summary, body, metadata_json, sequence_no, content_hash, created_at
    FROM development_trace_entries AS entry
    WHERE cycle_id = ?1 AND kind = ?2 AND EXISTS (
        SELECT 1 FROM json_each(CASE WHEN json_valid(entry.metadata_json)
            THEN entry.metadata_json ELSE '{}' END) AS metadata
        WHERE metadata.key = ?3 AND metadata.type = 'text' AND metadata.value = ?4
    )
    ORDER BY id DESC LIMIT 1
";
const LATEST_DISTINCT_CYCLE_KIND_SQL: &str = "
    WITH candidates AS (
        SELECT entry.id, identity.value AS identity,
            COALESCE(scope.value, identity.value) AS scope,
            COALESCE(delivery.value, CAST(entry.id AS TEXT)) AS delivery
        FROM development_trace_entries AS entry
        JOIN json_each(CASE WHEN json_valid(entry.metadata_json)
            THEN entry.metadata_json ELSE '{}' END) AS identity
            ON identity.key = ?3 AND identity.type = 'text' AND identity.value != ''
        LEFT JOIN json_each(CASE WHEN json_valid(entry.metadata_json)
            THEN entry.metadata_json ELSE '{}' END) AS scope
            ON scope.key = ?4 AND scope.type = 'text' AND scope.value != ''
        LEFT JOIN json_each(CASE WHEN json_valid(entry.metadata_json)
            THEN entry.metadata_json ELSE '{}' END) AS delivery
            ON delivery.key = ?5 AND delivery.type = 'text' AND delivery.value != ''
        WHERE entry.cycle_id = ?1 AND entry.kind = ?2
    ), first_deliveries AS (
        SELECT MIN(id) AS id FROM candidates GROUP BY scope, delivery
    ), transitions AS (
        SELECT id, identity, LAG(identity) OVER (PARTITION BY scope ORDER BY id) AS previous
        FROM candidates WHERE id IN (SELECT id FROM first_deliveries)
    )
    SELECT
        id, event_id, cycle_id, user_turn_id, kind, role_name,
        summary, body, metadata_json, sequence_no, content_hash, created_at
    FROM development_trace_entries
    WHERE id = (
        SELECT MAX(id) FROM transitions WHERE previous IS NULL OR identity != previous
    )
";

/// `SQLite` reader that cannot create, migrate, or write its database.
pub struct SqliteRawEvidenceReader {
    connection: Mutex<Connection>,
}

impl SqliteRawEvidenceReader {
    /// Opens an existing database with explicit read-only flags and validates its required schema.
    ///
    /// # Errors
    ///
    /// Returns an error when the file is missing, is not a regular rollback-journal database, has
    /// an unsafe journal or WAL/shared-memory sidecar, cannot be opened read-only, or lacks
    /// required schema. SQLite decides whether an ordinary rollback journal needs recovery.
    pub fn open_read_only(path: impl AsRef<Path>) -> RawEvidenceReadResult<Self> {
        let path = path.as_ref();
        validate_storage_preflight(path)?;

        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let connection = Connection::open_with_flags(path, flags)?;
        validate_storage_preflight(path)?;
        connection.busy_timeout(Duration::from_secs(1))?;
        connection.pragma_update(None, "query_only", true)?;
        validate_schema(&connection)?;

        Ok(Self { connection: Mutex::new(connection) })
    }

    fn connection(&self) -> RawEvidenceReadResult<MutexGuard<'_, Connection>> {
        self.connection
            .lock()
            .map_err(|error| format!("SQLite 원본 근거 읽기 잠금이 손상됐습니다: {error}").into())
    }
}

pub(super) fn validate_storage_preflight(path: &Path) -> RawEvidenceReadResult<()> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        format!("{}의 원본 근거 데이터베이스를 사용할 수 없습니다: {error}", path.display())
    })?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "원본 근거 데이터베이스 경로는 심볼릭 링크일 수 없습니다: {}",
            path.display()
        )
        .into());
    }
    if !metadata.is_file() {
        return Err(
            format!("원본 근거 데이터베이스가 일반 파일이 아닙니다: {}", path.display()).into()
        );
    }

    validate_sidecars(path, true)?;

    let mut file = File::open(path)?;
    let mut header = [0_u8; SQLITE_HEADER_BYTES];
    file.read_exact(&mut header).map_err(|error| {
        format!("{}에서 원본 근거 데이터베이스 헤더를 읽을 수 없습니다: {error}", path.display())
    })?;
    if &header[..SQLITE_HEADER_MAGIC.len()] != SQLITE_HEADER_MAGIC {
        return Err("원본 근거 데이터베이스의 SQLite 헤더 표식이 올바르지 않습니다".into());
    }

    let write_version = header[SQLITE_WRITE_VERSION_OFFSET];
    let read_version = header[SQLITE_READ_VERSION_OFFSET];
    match (write_version, read_version) {
        (SQLITE_ROLLBACK_JOURNAL_VERSION, SQLITE_ROLLBACK_JOURNAL_VERSION) => Ok(()),
        (SQLITE_WAL_VERSION, SQLITE_WAL_VERSION) => Err(
            "WAL 모드의 원본 근거 데이터베이스는 지원하지 않습니다. 롤백 저널 모드가 필요합니다"
                .into(),
        ),
        _ => Err(format!(
            "지원하지 않는 SQLite 헤더 쓰기·읽기 버전: {write_version}/{read_version}"
        )
        .into()),
    }
}

pub(super) fn validate_no_sidecars(path: &Path) -> RawEvidenceReadResult<()> {
    validate_sidecars(path, false)
}

fn validate_sidecars(path: &Path, allow_rollback_journal: bool) -> RawEvidenceReadResult<()> {
    for suffix in SIDECAR_SUFFIXES {
        let sidecar = sidecar_path(path, suffix);
        match std::fs::symlink_metadata(&sidecar) {
            Ok(metadata)
                if allow_rollback_journal
                    && suffix == "-journal"
                    && metadata.is_file()
                    && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(format!(
                    "원본 근거 데이터베이스의 보조 파일이 없어야 합니다: {}",
                    sidecar.display()
                )
                .into());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "{}에서 원본 근거 데이터베이스 보조 파일을 검사할 수 없습니다: {error}",
                    sidecar.display()
                )
                .into());
            }
        }
    }
    Ok(())
}

fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

impl RawEvidenceReader for SqliteRawEvidenceReader {
    fn latest_cycle_summary(
        &self,
        cycle_id: &str,
        kind: &str,
        summary: &str,
        before_row: Option<i64>,
    ) -> RawEvidenceReadResult<Option<RawEvidenceRecord>> {
        self.connection()?.query_row(
            "SELECT id, event_id, cycle_id, user_turn_id, kind, role_name,
                summary, body, metadata_json, sequence_no, content_hash, created_at
             FROM development_trace_entries
             WHERE cycle_id = ?1 AND kind = ?2 AND summary = ?3
               AND (?4 IS NULL OR id < ?4)
             ORDER BY id DESC LIMIT 1",
            params![cycle_id, kind, summary, before_row], row_to_record,
        ).optional().map_err(Into::into)
    }

    fn latest_cycle_kind_matching(
        &self,
        cycle_id: &str,
        kind: &str,
        field: &str,
        value: &str,
    ) -> RawEvidenceReadResult<Option<RawEvidenceRecord>> {
        self.connection()?.query_row(LATEST_MATCHING_CYCLE_KIND_SQL,
            params![cycle_id, kind, field, value], row_to_record).optional().map_err(Into::into)
    }

    fn latest_cycle_kind(
        &self,
        cycle_id: &str,
        kind: &str,
        metadata_identity: Option<(&str, &str, &str)>,
    ) -> RawEvidenceReadResult<Option<RawEvidenceRecord>> {
        let connection = self.connection()?;
        Ok(if let Some((identity, scope, delivery)) = metadata_identity {
            connection.query_row(LATEST_DISTINCT_CYCLE_KIND_SQL,
                params![cycle_id, kind, identity, scope, delivery], row_to_record).optional()?
        } else {
            connection.query_row(LATEST_CYCLE_KIND_SQL,
                params![cycle_id, kind], row_to_record).optional()?
        })
    }

    fn list_cycle(&self, cycle_id: &str) -> RawEvidenceReadResult<Vec<RawEvidenceRecord>> {
        let connection = self.connection()?;
        let mut statement = connection.prepare(LIST_CYCLE_SQL)?;
        let records = statement
            .query_map(params![cycle_id], row_to_record)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(records)
    }

    fn list_cycle_kind(
        &self,
        cycle_id: &str,
        kind: &str,
    ) -> RawEvidenceReadResult<Vec<RawEvidenceRecord>> {
        let connection = self.connection()?;
        let mut statement = connection.prepare(LIST_CYCLE_KIND_SQL)?;
        Ok(statement.query_map(params![cycle_id, kind], row_to_record)?
            .collect::<Result<Vec<_>, _>>()?)
    }

    fn show_cycle_event(
        &self,
        cycle_id: &str,
        event_id: &str,
    ) -> RawEvidenceReadResult<Option<RawEvidenceRecord>> {
        let connection = self.connection()?;
        Ok(connection
            .query_row(SHOW_CYCLE_EVENT_SQL, params![cycle_id, event_id], row_to_record)
            .optional()?)
    }

    fn user_continuation_receipts(
        &self,
        cycle_id: &str,
        session_id: &str,
        after_row_id: i64,
    ) -> RawEvidenceReadResult<Vec<RawEvidenceRecord>> {
        let connection = self.connection()?;
        let mut statement = connection.prepare(USER_CONTINUATION_RECEIPTS_SQL)?;
        Ok(statement
            .query_map(params![cycle_id, session_id, after_row_id], row_to_record)?
            .collect::<Result<Vec<_>, _>>()?)
    }
}

pub(super) fn validate_schema(connection: &Connection) -> RawEvidenceReadResult<()> {
    let table_exists: bool =
        connection
            .query_row(REQUIRED_TABLE_EXISTS_SQL, params![REQUIRED_TABLE_NAME], |row| row.get(0))?;
    if !table_exists {
        return Err(format!("필수 테이블 {REQUIRED_TABLE_NAME}이 없습니다").into());
    }
    connection.prepare(REQUIRED_COLUMNS_PROBE_SQL).map_err(|error| -> RawEvidenceReadError {
        format!("{REQUIRED_TABLE_NAME}에 필수 열이 없습니다: {error}").into()
    })?;
    Ok(())
}

pub(super) fn row_to_record(row: &Row<'_>) -> rusqlite::Result<RawEvidenceRecord> {
    Ok(RawEvidenceRecord {
        row_id: row.get(0)?,
        event_id: row.get(1)?,
        cycle_id: row.get(2)?,
        user_turn_id: row.get(3)?,
        kind_raw: row.get(4)?,
        role_name: row.get(5)?,
        summary: row.get(6)?,
        body: row.get(7)?,
        metadata_json_raw: row.get(8)?,
        sequence_no: row.get(9)?,
        content_hash: row.get(10)?,
        created_at: row.get(11)?,
    })
}

#[cfg(test)]
mod release_index_contract_20261026;

#[cfg(test)]
mod tests {
    use std::collections::hash_map::DefaultHasher;
    use std::fs;
    use std::hash::Hasher as _;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use rusqlite::params;

    use super::*;

    static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn case1_latest_kind_tracks_per_scope_changes_and_excludes_late_deliveries() {
        let directory = TestDirectory::new("case1-transitions");
        let path = directory.path("trace.sqlite3");
        create_fixture(&path);
        let connection = Connection::open(&path).unwrap();
        for (id, scope, value, delivery, expected) in [
            (4, "status", "A", "call-1", 4),
            (5, "other-operation", "B", "call-2", 5),
            (6, "status", "A", "call-3", 5),
            (7, "status", "B", "call-4", 7),
            (8, "status", "A", "call-1", 7),
            (9, "status", "A", "call-5", 9),
            (10, "status", "A", "call-6", 9),
        ] {
            let metadata = serde_json::json!({"progress":value,"scope":scope,"delivery":delivery}).to_string();
            insert_record(&connection, id, &format!("event-{id}"), "cycle-target", "PostToolUse", &metadata, None, None);
            let reader = SqliteRawEvidenceReader::open_read_only(&path).unwrap();
            assert_eq!(reader.latest_cycle_kind("cycle-target", "PostToolUse",
                Some(("progress", "scope", "delivery"))).unwrap().unwrap().row_id, expected, "row {id}");
        }
        drop(connection);
        let before = fs::read(&path).unwrap();
        let reader = SqliteRawEvidenceReader::open_read_only(&path).unwrap();
        assert_eq!(reader.latest_cycle_kind_matching("cycle-target", "PostToolUse", "delivery", "call-1")
            .unwrap().unwrap().row_id, 8);
        assert!(reader.latest_cycle_kind_matching("cycle-other", "PostToolUse", "delivery", "call-1")
            .unwrap().is_none());
        assert!(reader.latest_cycle_kind_matching("cycle-target", "PreToolUse", "delivery", "call-1")
            .unwrap().is_none());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_no_sidecars(&path);
    }

    #[test]
    fn case1_latest_kind_identity_uses_first_observation_and_exact_scope_read_only() {
        let directory = TestDirectory::new("case1-latest");
        let path = directory.path("trace.sqlite3");
        create_fixture(&path);
        let connection = Connection::open(&path).unwrap();
        for (id, cycle, kind, metadata) in [
            (4, "cycle-target", "PostToolUse", r#"{"progress":"first"}"#),
            (5, "cycle-target", "PostToolUse", r#"{"progress":"second"}"#),
            (6, "cycle-target", "PostToolUse", r#"{"progress":"first"}"#),
            (7, "cycle-other", "PostToolUse", r#"{"progress":"foreign"}"#),
            (8, "cycle-target", "CodexAgentMessage", r#"{"progress":"message"}"#),
            (9, "cycle-target", "PostToolUse", "malformed"),
            (10, "cycle-target", "PostToolUse", r#"{"progress":true}"#),
            (11, "cycle-target", "PostToolUse", r#"{"progress":""}"#),
        ] {
            insert_record(&connection, id, &format!("event-{id}"), cycle, kind, metadata, None, None);
        }
        drop(connection);
        let before = fs::read(&path).unwrap();
        let reader = SqliteRawEvidenceReader::open_read_only(&path).unwrap();
        assert_eq!(reader.latest_cycle_kind("cycle-target", "PostToolUse", Some(("progress", "scope", "delivery")))
            .unwrap().unwrap().row_id, 5);
        assert_eq!(reader.latest_cycle_kind("cycle-target", "PostToolUse", None)
            .unwrap().unwrap().row_id, 11);
        assert!(reader.latest_cycle_kind("missing", "PostToolUse", None).unwrap().is_none());
        assert!(reader.latest_cycle_kind("cycle-target", "PostToolUse", Some(("missing", "scope", "delivery"))).unwrap().is_none());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_no_sidecars(&path);
    }

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(label: &str) -> Self {
            let sequence = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let parent = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/ody-evidence-db-test-artifacts");
            let path = parent.join(format!("{label}-{}-{sequence}", std::process::id()));
            fs::create_dir_all(&parent).expect("test parent directory should be created");
            fs::create_dir(&path).expect("unique test directory should be created");
            Self(path)
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
            if let Some(parent) = self.0.parent() {
                let _ = fs::remove_dir(parent);
            }
        }
    }

    #[test]
    fn case13_trace_writer_roundtrip_replay_conflict_and_reader() {
        use crate::development_trace::sqlite_raw_evidence_writer::SqliteRawEvidenceWriter;
        use ody_application::services::raw_evidence_write_service::RawEvidenceWriteService;
        use ody_domain::raw_evidence::{RawEvidenceAppend, RawEvidenceInput};
        let directory = TestDirectory::new("case13-writer");
        let path = fs::canonicalize(&directory.0).unwrap().join("trace.sqlite3");
        let orphan = sidecar_path(&path, "-journal");
        fs::write(&orphan, b"orphan journal").unwrap();
        assert!(SqliteRawEvidenceWriter::open(&path).is_err());
        assert!(!path.exists());
        fs::remove_file(orphan).unwrap();
        let service = RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(&path).unwrap());
        let mut event = RawEvidenceInput {
            event_id: "provider-call-1-pre".into(),
            cycle_id: "formal-cycle".into(),
            user_turn_id: Some("turn-1".into()),
            kind: "PreToolUse".into(),
            role_name: "Orchestra".into(),
            summary: "observed send".into(),
            body: "opaque observed input".into(),
            metadata_json: "{\"facts\":\"first\"}".into(),
            received_at: "first arrival".into(),
        };
        assert!(matches!(service.record(&event).unwrap(), RawEvidenceAppend::Appended(_)));
        event.received_at = "later arrival".into();
        assert!(matches!(service.record(&event).unwrap(), RawEvidenceAppend::Replayed(_)));
        event.body = "different incoming body".into();
        assert!(service.record(&event).is_err());
        event.body = "opaque observed input".into();
        event.event_id = "provider-call-2-pre".into();
        service.record(&event).unwrap();
        event.metadata_json = "{\"facts\":\"conflicting target\"}".into();
        assert!(service.record(&event).is_err());
        let reader = SqliteRawEvidenceReader::open_read_only(&path).unwrap();
        let rows = reader.list_cycle("formal-cycle").unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].body, "opaque observed input");
        assert_eq!(rows[0].created_at, "first arrival");
        assert_eq!(reader.show_cycle_event("other-cycle", &rows[0].event_id).unwrap(), None);
        assert_no_sidecars(&path);
        let before = fs::read(&path).unwrap();
        let sidecar = sidecar_path(&path, "-journal");
        fs::create_dir(&sidecar).unwrap();
        event.metadata_json = "{\"facts\":\"first\"}".into();
        assert!(service.record(&event).is_err());
        assert!(SqliteRawEvidenceReader::open_read_only(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        fs::remove_dir(sidecar).unwrap();
    }

    #[test]
    fn case15_raw_contention_reads_busy_and_exact_replay() {
        use crate::development_trace::sqlite_raw_evidence_writer::SqliteRawEvidenceWriter;
        use ody_application::ports::raw_evidence_writer::RawEvidenceWriter;
        use ody_domain::raw_evidence::{RawEvidenceAppend, RawEvidenceInput};
        let directory = TestDirectory::new("case15-contention");
        let path = fs::canonicalize(&directory.0).unwrap().join("trace.sqlite3");
        create_fixture(&path);
        let writer = SqliteRawEvidenceWriter::open(&path).unwrap();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let worker_path = path.clone();
        let worker = std::thread::spawn(move || {
            let connection = Connection::open(worker_path).unwrap();
            connection.execute_batch("BEGIN IMMEDIATE; UPDATE development_trace_entries SET summary='pending' WHERE id=1").unwrap();
            ready_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            connection.execute_batch("COMMIT").unwrap();
        });
        ready_rx.recv().unwrap();
        assert!(sidecar_path(&path, "-journal").is_file());
        let reader = SqliteRawEvidenceReader::open_read_only(&path).unwrap();
        assert_eq!(reader.list_cycle("cycle-target").unwrap().len(), 2);
        let event = RawEvidenceInput {
            event_id: "concurrent-return".into(),
            cycle_id: "formal-cycle".into(),
            user_turn_id: Some("turn-1".into()),
            kind: "SubagentStop".into(),
            role_name: "Correction".into(),
            summary: "actual return".into(),
            body: "exact final bytes".into(),
            metadata_json: "{}".into(),
            received_at: "first receipt".into(),
        };
        let error = writer.append(&event).unwrap_err();
        assert_eq!(
            error.downcast_ref::<rusqlite::Error>().and_then(rusqlite::Error::sqlite_error_code),
            Some(rusqlite::ErrorCode::DatabaseBusy)
        );
        release_tx.send(()).unwrap();
        worker.join().unwrap();
        let RawEvidenceAppend::Appended(id) = writer.append(&event).unwrap() else {
            panic!("first committed receipt")
        };
        assert_eq!(writer.append(&event).unwrap(), RawEvidenceAppend::Replayed(id));
        let records = reader.list_cycle("formal-cycle").unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].body, event.body);
        assert_no_sidecars(&path);
    }

    #[test]
    fn list_filters_by_exact_cycle_in_row_order_and_preserves_raw_values() {
        let directory = TestDirectory::new("list");
        let path = directory.path("fixture.sqlite3");
        create_fixture(&path);
        let reader =
            SqliteRawEvidenceReader::open_read_only(&path).expect("fixture should open read-only");

        let records = reader.list_cycle("cycle-target").expect("cycle query should succeed");

        assert_eq!(records.len(), 2);
        assert_eq!(records[0].row_id, 2);
        assert_eq!(records[1].row_id, 3);
        assert_eq!(records[0].kind_raw, " legacy::UNKNOWN / malformed ");
        assert_eq!(records[0].metadata_json_raw, "{not-json]");
        assert_eq!(records[0].sequence_no, None);
        assert_eq!(records[0].content_hash, None);
        assert!(records.iter().all(|record| record.cycle_id == "cycle-target"));
    }

    #[test]
    fn show_requires_both_cycle_and_event_to_match() {
        let directory = TestDirectory::new("show");
        let path = directory.path("fixture.sqlite3");
        create_fixture(&path);
        let reader =
            SqliteRawEvidenceReader::open_read_only(&path).expect("fixture should open read-only");

        let record = reader
            .show_cycle_event("cycle-target", "event-unknown")
            .expect("exact lookup should succeed")
            .expect("exact event should exist");
        assert_eq!(record.row_id, 2);
        assert!(
            reader
                .show_cycle_event("cycle-other", "event-unknown")
                .expect("wrong-cycle lookup should execute")
                .is_none()
        );
    }

    #[test]
    fn missing_database_fails_without_creating_a_file_or_parent() {
        let directory = TestDirectory::new("missing-file");
        let parent = directory.path("not-created");
        let path = parent.join("missing.sqlite3");

        let result = SqliteRawEvidenceReader::open_read_only(&path);

        assert!(result.is_err());
        assert!(!path.exists());
        assert!(!parent.exists());
    }

    #[test]
    fn missing_table_and_missing_required_columns_fail_at_open() {
        let directory = TestDirectory::new("schema");
        let missing_table = directory.path("missing-table.sqlite3");
        let connection = Connection::open(&missing_table).expect("SQLite fixture should open");
        connection
            .execute_batch("CREATE TABLE unrelated_table (id INTEGER PRIMARY KEY);")
            .expect("unrelated fixture table should be created");
        drop(connection);
        let missing_table_result = SqliteRawEvidenceReader::open_read_only(&missing_table);
        assert!(missing_table_result.is_err());
        assert!(
            missing_table_result
                .err()
                .expect("missing-table error should exist")
                .to_string()
                .contains("필수 테이블")
        );

        let missing_columns = directory.path("missing-columns.sqlite3");
        let connection =
            Connection::open(&missing_columns).expect("incomplete SQLite fixture should open");
        connection
            .execute_batch("CREATE TABLE development_trace_entries (id INTEGER PRIMARY KEY);")
            .expect("incomplete table should be created");
        drop(connection);
        let missing_columns_result = SqliteRawEvidenceReader::open_read_only(&missing_columns);
        assert!(missing_columns_result.is_err());
        assert!(
            missing_columns_result
                .err()
                .expect("missing-columns error should exist")
                .to_string()
                .contains("필수 열")
        );
    }

    #[test]
    fn read_only_connection_rejects_writes_and_preserves_file_identity() {
        let directory = TestDirectory::new("immutable");
        let path = directory.path("fixture.sqlite3");
        create_fixture(&path);
        let before_bytes = fs::read(&path).expect("fixture bytes should be readable");
        let before_hash = test_hash(&before_bytes);
        let before_metadata = fs::metadata(&path).expect("fixture metadata should be readable");

        let reader =
            SqliteRawEvidenceReader::open_read_only(&path).expect("fixture should open read-only");
        assert!(
            reader
                .connection()
                .expect("reader lock should succeed")
                .execute("CREATE TABLE forbidden_write (value INTEGER)", [])
                .is_err()
        );
        assert_eq!(reader.list_cycle("cycle-target").expect("list should succeed").len(), 2);
        drop(reader);

        let after_bytes = fs::read(&path).expect("fixture bytes should remain readable");
        let after_metadata = fs::metadata(&path).expect("fixture metadata should remain readable");
        assert_eq!(after_bytes, before_bytes);
        assert_eq!(test_hash(&after_bytes), before_hash);
        assert_eq!(after_metadata.len(), before_metadata.len());
        assert_eq!(
            after_metadata.modified().expect("after mtime should exist"),
            before_metadata.modified().expect("before mtime should exist")
        );
        assert!(!sidecar_path(&path, "-journal").exists());
        assert!(!sidecar_path(&path, "-wal").exists());
        assert!(!sidecar_path(&path, "-shm").exists());
    }

    #[cfg(unix)]
    #[test]
    fn symbolic_link_database_is_rejected_without_touching_target_or_sidecars() {
        use std::os::unix::fs::symlink;

        let directory = TestDirectory::new("symlink");
        let target = directory.path("target.sqlite3");
        let alias = directory.path("alias.sqlite3");
        create_fixture(&target);
        symlink(&target, &alias).expect("database symlink should be created");
        let before_target = fs::read(&target).expect("target bytes should be readable");
        let before_target_mtime = fs::metadata(&target)
            .expect("target metadata should be readable")
            .modified()
            .expect("target mtime should exist");

        let result = SqliteRawEvidenceReader::open_read_only(&alias);

        let error = result.err().expect("database symlink should be rejected").to_string();
        assert!(error.contains("심볼릭 링크"));
        assert!(error.contains(alias.to_str().expect("alias path should be UTF-8")));
        let reader = SqliteRawEvidenceReader::open_read_only(&target)
            .expect("direct target should remain readable");
        assert_eq!(reader.list_cycle("cycle-target").expect("list should succeed").len(), 2);
        drop(reader);

        assert_eq!(fs::read(&target).expect("target should remain readable"), before_target);
        assert_eq!(
            fs::metadata(&target)
                .expect("target metadata should remain readable")
                .modified()
                .expect("target mtime should remain readable"),
            before_target_mtime
        );
        assert_no_sidecars(&target);
        assert_no_sidecars(&alias);
    }

    #[test]
    fn preexisting_sidecar_is_rejected_without_touching_database_or_sidecar() {
        let directory = TestDirectory::new("preexisting-sidecar");
        let path = directory.path("fixture.sqlite3");
        create_fixture(&path);
        let sidecar = sidecar_path(&path, "-shm");
        fs::write(&sidecar, b"preexisting shared-memory marker")
            .expect("sidecar fixture should be written");
        let before_database = fs::read(&path).expect("database bytes should be readable");
        let before_database_metadata =
            fs::metadata(&path).expect("database metadata should be readable");
        let before_sidecar = fs::read(&sidecar).expect("sidecar bytes should be readable");
        let before_sidecar_metadata =
            fs::metadata(&sidecar).expect("sidecar metadata should be readable");

        let result = SqliteRawEvidenceReader::open_read_only(&path);

        assert!(result.is_err());
        assert!(
            result
                .err()
                .expect("sidecar rejection error should exist")
                .to_string()
                .contains("보조 파일이 없어야 합니다")
        );
        assert_eq!(fs::read(&path).expect("database should remain readable"), before_database);
        assert_eq!(
            fs::metadata(&path)
                .expect("database metadata should remain readable")
                .modified()
                .expect("database mtime should remain readable"),
            before_database_metadata
                .modified()
                .expect("original database mtime should be readable")
        );
        assert_eq!(fs::read(&sidecar).expect("sidecar should remain readable"), before_sidecar);
        assert_eq!(
            fs::metadata(&sidecar)
                .expect("sidecar metadata should remain readable")
                .modified()
                .expect("sidecar mtime should remain readable"),
            before_sidecar_metadata.modified().expect("original sidecar mtime should be readable")
        );
        assert!(!sidecar_path(&path, "-journal").exists());
        assert!(!sidecar_path(&path, "-wal").exists());
    }

    #[test]
    fn case15_hot_journal_writer_recovers_without_reader_writes() {
        use super::super::sqlite_raw_evidence_writer::SqliteRawEvidenceWriter;
        if let Some(path) = std::env::var_os("ODY_CASE15_HOT_JOURNAL") {
            let connection = Connection::open(path).unwrap();
            connection
                .execute_batch(
                    "PRAGMA cache_size=1; BEGIN IMMEDIATE;
                UPDATE development_trace_entries SET body=zeroblob(2000000) WHERE id=1;",
                )
                .unwrap();
            std::process::exit(0);
        }
        let directory = TestDirectory::new("case15-hot-journal");
        let path = directory.path("trace.sqlite3");
        create_fixture(&path);
        let path = fs::canonicalize(path).unwrap();
        drop(SqliteRawEvidenceWriter::open(&path).unwrap());
        let original = fs::read(&path).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("case15_hot_journal_writer_recovers_without_reader_writes")
            .env("ODY_CASE15_HOT_JOURNAL", &path)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        let journal = sidecar_path(&path, "-journal");
        let interrupted_database = fs::read(&path).unwrap();
        let interrupted_journal = fs::read(&journal).unwrap();
        assert!(SqliteRawEvidenceReader::open_read_only(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), interrupted_database);
        assert_eq!(fs::read(&journal).unwrap(), interrupted_journal);
        let writer = SqliteRawEvidenceWriter::open(&path).unwrap();
        drop(writer);
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_no_sidecars(&path);
        assert_eq!(
            SqliteRawEvidenceReader::open_read_only(&path)
                .unwrap()
                .list_cycle("cycle-target")
                .unwrap()
                .len(),
            2
        );
    }

    fn create_fixture(path: &Path) {
        let connection = Connection::open(path).expect("fixture SQLite database should open");
        create_schema(&connection);
        insert_record(
            &connection,
            1,
            "event-other",
            "cycle-other",
            "known-kind",
            "{}",
            Some(1),
            Some("other-hash"),
        );
        insert_record(
            &connection,
            2,
            "event-unknown",
            "cycle-target",
            " legacy::UNKNOWN / malformed ",
            "{not-json]",
            None,
            None,
        );
        insert_record(
            &connection,
            3,
            "event-known",
            "cycle-target",
            "known-kind",
            "{\"valid\":true}",
            Some(9),
            Some("stored-hash"),
        );
    }

    fn create_schema(connection: &Connection) {
        connection
            .execute_batch(
                "
                CREATE TABLE development_trace_entries (
                    id INTEGER PRIMARY KEY,
                    event_id TEXT NOT NULL UNIQUE,
                    cycle_id TEXT NOT NULL,
                    user_turn_id TEXT,
                    kind TEXT NOT NULL,
                    role_name TEXT,
                    summary TEXT NOT NULL,
                    body TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    sequence_no INTEGER,
                    content_hash TEXT,
                    created_at TEXT NOT NULL
                );
                ",
            )
            .expect("fixture schema should be created");
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_record(
        connection: &Connection,
        id: i64,
        event_id: &str,
        cycle_id: &str,
        kind: &str,
        metadata_json: &str,
        sequence_no: Option<i64>,
        content_hash: Option<&str>,
    ) {
        connection
            .execute(
                "
                INSERT INTO development_trace_entries (
                    id, event_id, cycle_id, user_turn_id, kind, role_name, summary,
                    body, metadata_json, sequence_no, content_hash, created_at
                ) VALUES (?1, ?2, ?3, NULL, ?4, NULL, ?5, ?6, ?7, ?8, ?9, ?10)
                ",
                params![
                    id,
                    event_id,
                    cycle_id,
                    kind,
                    format!("summary-{id}"),
                    format!("body-{id}"),
                    metadata_json,
                    sequence_no,
                    content_hash,
                    format!("time-{id}"),
                ],
            )
            .expect("fixture record should be inserted");
    }

    fn test_hash(bytes: &[u8]) -> u64 {
        let mut hasher = DefaultHasher::new();
        hasher.write(bytes);
        hasher.finish()
    }

    fn assert_no_sidecars(path: &Path) {
        for suffix in SIDECAR_SUFFIXES {
            assert!(!sidecar_path(path, suffix).exists());
        }
    }
}
