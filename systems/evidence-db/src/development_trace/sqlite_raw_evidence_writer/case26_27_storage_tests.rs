//! New storage-boundary scenarios for the Case26/27 changes.

use super::*;
use crate::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;
use ody_application::ports::raw_evidence_reader::RawEvidenceReader as _;
use std::sync::{
    Arc, Barrier,
    atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ody-case26-27-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }
    fn db(&self) -> PathBuf {
        self.0.join("trace.sqlite3")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
fn event(id: &str) -> RawEvidenceInput {
    RawEvidenceInput {
        event_id: id.into(),
        cycle_id: "cycle-a".into(),
        user_turn_id: Some("turn-a".into()),
        kind: "PostToolUse".into(),
        role_name: "Unconfirmed".into(),
        summary: "observation".into(),
        body: "actual raw observation".into(),
        metadata_json: "{\"authority_source_id\":null}".into(),
        received_at: "2026-10-25T00:00:00Z".into(),
    }
}
fn indexes(connection: &Connection) -> i64 {
    connection.query_row("SELECT count(*) FROM sqlite_schema WHERE type='index' AND name LIKE 'development_trace_cycle_%'",
        [], |row| row.get(0)).unwrap()
}
fn append_legacy(connection: &Connection, input: &RawEvidenceInput) {
    connection.execute("INSERT INTO development_trace_entries
        (event_id,cycle_id,user_turn_id,kind,role_name,summary,body,metadata_json,content_hash,created_at)
        VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![input.event_id,input.cycle_id,input.user_turn_id,input.kind,input.role_name,
            input.summary,input.body,input.metadata_json,
            Sha256Digest::of_payload(input.body.as_bytes()).to_string(),input.received_at]).unwrap();
}

#[test]
fn case26_read_only_preserves_legacy_and_writer_indexes_preserve_query_results() {
    let fixture = Fixture::new();
    let connection = Connection::open(fixture.db()).unwrap();
    connection.execute_batch(SCHEMA).unwrap();
    for n in 0..60 {
        let mut input = event(&format!("event-{n}"));
        if n % 3 == 0 {
            input.cycle_id = "cycle-b".into();
        }
        if n % 4 != 0 {
            input.kind = "InjectionBundle".into();
            input.body = "large unrelated payload".repeat(4096);
        }
        input.metadata_json = if n % 7 == 0 { "invalid JSON".into() } else { "{}".into() };
        append_legacy(&connection, &input);
    }
    assert_eq!(indexes(&connection), 0);
    let before_bytes = std::fs::read(fixture.db()).unwrap();
    let reader = SqliteRawEvidenceReader::open_read_only(fixture.db()).unwrap();
    let all = reader.list_cycle("cycle-a").unwrap();
    let selected = reader.list_cycle_kind("cycle-a", "PostToolUse").unwrap();
    assert_eq!(
        selected,
        all.iter().filter(|row| row.kind_raw == "PostToolUse").cloned().collect::<Vec<_>>()
    );
    assert!(selected.windows(2).all(|pair| pair[0].row_id < pair[1].row_id));
    assert!(
        selected.iter().map(|row| row.body.len()).sum::<usize>()
            < all.iter().map(|row| row.body.len()).sum::<usize>() / 100
    );
    drop(reader);
    assert_eq!(std::fs::read(fixture.db()).unwrap(), before_bytes);
    let writer = SqliteRawEvidenceWriter::open(fixture.db()).unwrap();
    assert_eq!(indexes(&connection), 2);
    let reader = SqliteRawEvidenceReader::open_read_only(fixture.db()).unwrap();
    assert_eq!(reader.list_cycle("cycle-a").unwrap(), all);
    assert_eq!(reader.list_cycle_kind("cycle-a", "PostToolUse").unwrap(), selected);
    for (sql, expected) in [
        (
            "SELECT id FROM development_trace_entries WHERE cycle_id='cycle-a' ORDER BY id",
            "development_trace_cycle_order",
        ),
        (
            "SELECT id FROM development_trace_entries WHERE cycle_id='cycle-a' AND kind='PostToolUse' ORDER BY id",
            "development_trace_cycle_kind_order",
        ),
    ] {
        let plan: String = connection
            .query_row(&format!("EXPLAIN QUERY PLAN {sql}"), [], |row| row.get(3))
            .unwrap();
        assert!(plan.contains("SEARCH") && plan.contains(expected), "{plan}");
    }
    drop(writer);
    drop(reader);
    drop(connection);
}

#[test]
fn case26_latest_filters_keep_scope_first_delivery_invalid_json_and_summary_rules() {
    let fixture = Fixture::new();
    let connection = Connection::open(fixture.db()).unwrap();
    connection.execute_batch(SCHEMA).unwrap();
    for (id, cycle, summary, metadata) in [
        ("old", "cycle-a", "pending", r#"{"identity":"one","scope":"s","delivery":"d1"}"#),
        ("new", "cycle-a", "pending", r#"{"identity":"two","scope":"s","delivery":"d2"}"#),
        ("late", "cycle-a", "pending", r#"{"identity":"one","scope":"s","delivery":"d1"}"#),
        ("broken", "cycle-a", "different", "invalid JSON"),
        ("other", "cycle-b", "pending", r#"{"identity":"other","scope":"s","delivery":"d3"}"#),
    ] {
        let mut input = event(id);
        input.cycle_id = cycle.into();
        input.kind = "Notice".into();
        input.summary = summary.into();
        input.metadata_json = metadata.into();
        append_legacy(&connection, &input);
    }
    let queries = || {
        let reader = SqliteRawEvidenceReader::open_read_only(fixture.db()).unwrap();
        vec![
            reader
                .latest_cycle_kind("cycle-a", "Notice", Some(("identity", "scope", "delivery")))
                .unwrap(),
            reader.latest_cycle_kind_matching("cycle-a", "Notice", "identity", "two").unwrap(),
            reader.latest_cycle_summary("cycle-a", "Notice", "pending", None).unwrap(),
            reader.latest_cycle_summary("cycle-a", "Notice", "pending", Some(3)).unwrap(),
        ]
    };
    let before = queries();
    assert_eq!(
        before.iter().map(|row| row.as_ref().unwrap().event_id.as_str()).collect::<Vec<_>>(),
        ["new", "new", "late", "new"]
    );
    drop(SqliteRawEvidenceWriter::open(fixture.db()).unwrap());
    assert_eq!(queries(), before);
    drop(connection);
}

#[test]
fn case27_large_append_observation_replay_and_conflicts_keep_exact_facts() {
    let fixture = Fixture::new();
    let writer = SqliteRawEvidenceWriter::open(fixture.db()).unwrap();
    let mut input = event("large");
    input.body = "x".repeat(1_599_064);
    assert!(writer.observed_event("cycle-a", "large").unwrap().is_none());
    let RawEvidenceAppend::Appended(id) = writer.append(&input).unwrap() else {
        panic!("new event")
    };
    let stored = writer.observed_event("cycle-a", "large").unwrap().unwrap();
    assert_eq!(stored.body, input.body);
    assert_eq!(
        stored.content_hash,
        Some(Sha256Digest::of_payload(input.body.as_bytes()).to_string())
    );
    assert!(writer.observed_event("cycle-b", "large").unwrap().is_none());
    input.received_at = "later actual delivery".into();
    assert_eq!(writer.append(&input).unwrap(), RawEvidenceAppend::Replayed(id));
    for changed in ["body", "cycle", "turn", "role", "metadata", "kind"] {
        let mut conflict = input.clone();
        match changed {
            "body" => conflict.body.push('!'),
            "cycle" => conflict.cycle_id.push('!'),
            "turn" => conflict.user_turn_id = None,
            "role" => conflict.role_name = "Orchestra".into(),
            "metadata" => conflict.metadata_json = "{}".into(),
            "kind" => conflict.kind.push('!'),
            _ => unreachable!(),
        }
        assert!(writer.append(&conflict).is_err(), "{changed}");
        assert_eq!(writer.observed_event("cycle-a", "large").unwrap().unwrap(), stored);
    }
    drop(writer);
}

#[test]
fn case27_independent_writers_recheck_after_observation_and_serialize_racing_appends() {
    let fixture = Fixture::new();
    drop(SqliteRawEvidenceWriter::open(fixture.db()).unwrap());
    for same in [true, false] {
        let barrier = Arc::new(Barrier::new(2));
        let mut threads = Vec::new();
        for n in 0..2 {
            let writer = SqliteRawEvidenceWriter::open(fixture.db()).unwrap();
            let barrier = Arc::clone(&barrier);
            let mut input = event(if same { "same" } else { "conflict" });
            if !same {
                input.body = format!("different content {n}");
            }
            threads.push(std::thread::spawn(move || {
                assert!(writer.observed_event(&input.cycle_id, &input.event_id).unwrap().is_none());
                barrier.wait();
                writer.append(&input)
            }));
        }
        let results = threads.into_iter().map(|thread| thread.join().unwrap()).collect::<Vec<_>>();
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Ok(RawEvidenceAppend::Appended(_))))
                .count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Ok(RawEvidenceAppend::Replayed(_))))
                .count(),
            usize::from(same)
        );
        assert_eq!(results.iter().filter(|result| result.is_err()).count(), usize::from(!same));
    }
    let reader = SqliteRawEvidenceReader::open_read_only(fixture.db()).unwrap();
    assert_eq!(reader.list_cycle("cycle-a").unwrap().len(), 2);
    drop(reader);
}

#[test]
fn case27_schema_changes_and_storage_lock_errors_are_reported_without_partial_events() {
    let fixture = Fixture::new();
    let writer = SqliteRawEvidenceWriter::open(fixture.db()).unwrap();
    let mut other = Connection::open(fixture.db()).unwrap();
    {
        let lock = other.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();
        assert!(writer.append(&event("blocked")).is_err());
        lock.rollback().unwrap();
    }
    assert!(writer.observed_event("cycle-a", "blocked").unwrap().is_none());
    other
        .execute_batch("ALTER TABLE development_trace_entries RENAME COLUMN body TO broken_body;")
        .unwrap();
    assert!(
        writer
            .observed_event("cycle-a", "blocked")
            .unwrap_err()
            .to_string()
            .contains("필수 열")
    );
    assert!(writer.append(&event("blocked")).is_err());
    assert_eq!(
        other
            .query_row("SELECT count(*) FROM development_trace_entries", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    drop(writer);
    drop(other);
}

#[cfg(unix)]
#[test]
fn case27_replaced_database_does_not_redirect_an_open_writer() {
    let fixture = Fixture::new();
    let writer = SqliteRawEvidenceWriter::open(fixture.db()).unwrap();
    let old_path = fixture.0.join("old.sqlite3");
    std::fs::rename(fixture.db(), &old_path).unwrap();
    let replacement = SqliteRawEvidenceWriter::open(fixture.db()).unwrap();
    assert!(writer.append(&event("wrong-file")).unwrap_err().to_string().contains("교체됐습니다"));
    assert!(writer.observed_event("cycle-a", "wrong-file").is_err());
    for path in [fixture.db(), old_path] {
        let reader = SqliteRawEvidenceReader::open_read_only(path).unwrap();
        assert!(reader.list_cycle("cycle-a").unwrap().is_empty());
    }
    drop(replacement);
    drop(writer);
}
