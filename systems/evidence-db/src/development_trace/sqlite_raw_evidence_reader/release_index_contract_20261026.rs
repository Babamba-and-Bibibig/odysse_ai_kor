use super::SqliteRawEvidenceReader;
use crate::development_trace::sqlite_raw_evidence_writer::SqliteRawEvidenceWriter;
use ody_application::ports::raw_evidence_reader::RawEvidenceReader;
use rusqlite::Connection;
use std::{fs, time::{SystemTime, UNIX_EPOCH}};

#[test]
fn release_reader_preserves_legacy_bytes_and_writer_installs_indexes_without_row_changes() {
    let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "ody-release-index-contract-{}-{}", std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let path = root.join("legacy.sqlite3");
    let connection = Connection::open(&path).unwrap();
    connection.execute_batch("CREATE TABLE development_trace_entries (
        id INTEGER PRIMARY KEY, event_id TEXT NOT NULL UNIQUE, cycle_id TEXT NOT NULL,
        user_turn_id TEXT, kind TEXT NOT NULL, role_name TEXT, summary TEXT NOT NULL,
        body TEXT NOT NULL, metadata_json TEXT NOT NULL, sequence_no INTEGER,
        content_hash TEXT, created_at TEXT NOT NULL);
        INSERT INTO development_trace_entries VALUES
        (1,'old-event','old-cycle',NULL,'observed',NULL,'legacy summary','exact old bytes','{}',NULL,NULL,'then');").unwrap();
    drop(connection);
    let before_bytes = fs::read(&path).unwrap();
    let before = SqliteRawEvidenceReader::open_read_only(&path).unwrap().list_cycle("old-cycle").unwrap();
    assert_eq!(before.len(), 1);
    assert_eq!(fs::read(&path).unwrap(), before_bytes);
    drop(SqliteRawEvidenceWriter::open(&path).unwrap());
    let after = SqliteRawEvidenceReader::open_read_only(&path).unwrap().list_cycle("old-cycle").unwrap();
    assert_eq!(after, before);
    let connection = Connection::open(&path).unwrap();
    let count: usize = connection.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name IN ('development_trace_cycle_order','development_trace_cycle_kind_order')",
        [], |row| row.get(0)).unwrap();
    assert_eq!(count, 2);
    drop(connection);
    let initialized_bytes = fs::read(&path).unwrap();
    drop(SqliteRawEvidenceWriter::open(&path).unwrap());
    assert_eq!(fs::read(&path).unwrap(), initialized_bytes);
    fs::remove_dir_all(root).unwrap();
}
