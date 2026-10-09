//! Disposable-file integration coverage for project-history persistence.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags, params};
use ody_application::ports::project_history_store::{
    FirstAdmissionCommitDisposition, LifecycleCommitDisposition, ProjectHistoryReader,
    ProjectHistoryStore, ProjectHistoryStoreErrorKind,
};
use ody_application::services::first_admission_service::{
    FirstAdmissionInputV1, FirstAdmissionService, FirstAdmissionServiceError,
};
use ody_application::services::project_history_reconciliation_service::{
    DetectedCrossSessionContinuationInputV1, ProjectHistoryReconciliationService,
    SameSessionNextCycleInputV1,
};
use ody_domain::canonical_evidence::Sha256Digest;
use ody_domain::project_history::{
    CANONICAL_EVIDENCE_APPLICATION_ID_V1, CANONICAL_EVIDENCE_USER_VERSION_V1, CanonicalAnchorV1,
    CanonicalDatabaseIdentityV1, ContinuationDetectionModeV1, FirstAdmissionBundleV1,
    FirstAdmissionProjectionKindV1, FirstAdmissionProjectionV1, LifecyclePhaseV1, LifecycleStageV1,
    ProjectHistoryLifecycleV1, SegmentEntryInputV1, Stage9ArtifactSetV1,
    Stage9PublicationInputIdentityV1, Stage9PublicationInputV1, StageAttemptV1,
};
use ody_evidence_db::ProjectHistoryStoreFactory;

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

const TABLES: [&str; 9] = [
    "project_heads",
    "project_events",
    "projects",
    "formal_sessions",
    "logical_work_cycles",
    "cycle_session_segments",
    "canonical_anchors",
    "stage9_publications",
    "stage9_publication_inputs",
];

const IMMUTABLE_TABLES: [&str; 6] = [
    "project_events",
    "projects",
    "formal_sessions",
    "logical_work_cycles",
    "cycle_session_segments",
    "canonical_anchors",
];

const PROJECTION_TABLES: [&str; 5] = [
    "projects",
    "formal_sessions",
    "logical_work_cycles",
    "cycle_session_segments",
    "canonical_anchors",
];

struct DisposableDatabase {
    directory: PathBuf,
    path: PathBuf,
}

impl DisposableDatabase {
    fn new(label: &str) -> Self {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir()
            .join(format!("ody-project-history-{label}-{}-{sequence}", std::process::id()));
        fs::create_dir(&directory).expect("disposable test directory should be created");
        let path = directory.join("project-history.sqlite3");
        Self { directory, path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn sibling(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    fn sidecar(&self, suffix: &str) -> PathBuf {
        PathBuf::from(format!("{}{suffix}", self.path.display()))
    }
}

impl Drop for DisposableDatabase {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn digest(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest::of_payload(bytes)
}

fn lifecycle_anchor(label: &str, order: u64) -> CanonicalAnchorV1 {
    CanonicalAnchorV1::new(
        format!("canonical-{label}"),
        order,
        digest(format!("envelope-{label}").as_bytes()),
        digest(format!("state-{label}").as_bytes()),
        1,
        digest(format!("prefix-{label}").as_bytes()),
    )
    .expect("test lifecycle anchor should be valid")
}

fn admission_input(logical_cycle_id: &str, prompt: &str) -> FirstAdmissionInputV1 {
    let raw_hook_input = format!(r#"{{"prompt":{prompt:?}}}"#).into_bytes();
    FirstAdmissionInputV1::new(
        prompt,
        raw_hook_input.clone(),
        digest(&raw_hook_input),
        "/verified/project",
        "root-agent",
        "runtime-session",
        "runtime-turn",
        "2026-08-01T12:00:00+09:00",
        logical_cycle_id,
        SegmentEntryInputV1::new(
            "canonical-record-1",
            1,
            digest(b"canonical-envelope"),
            digest(b"canonical-after-state"),
            1,
            digest(b"canonical-prefix"),
        )
        .expect("test segment entry should be valid"),
    )
    .expect("test first-admission input should be valid")
}

fn create_service(path: &Path) -> FirstAdmissionService {
    let store = ProjectHistoryStoreFactory::new()
        .create_new(path)
        .unwrap_or_else(|error| panic!("new disposable project-history should open: {error}"));
    FirstAdmissionService::new(store)
}

fn build_bundle(input: &FirstAdmissionInputV1) -> FirstAdmissionBundleV1 {
    let database = DisposableDatabase::new("candidate-bundle");
    let service = create_service(database.path());
    service
        .commit(input)
        .unwrap_or_else(|error| panic!("candidate bundle should commit: {error}"))
        .bundle()
        .clone()
}

fn inspection_connection(path: &Path) -> Connection {
    Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap_or_else(|error| panic!("disposable project-history should inspect: {error}"))
}

fn row_counts(path: &Path) -> [i64; 9] {
    let connection = inspection_connection(path);
    TABLES.map(|table| {
        connection
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| row.get(0))
            .unwrap_or_else(|error| panic!("{table} count should read: {error}"))
    })
}

fn artifact_set(label: &str) -> Stage9ArtifactSetV1 {
    Stage9ArtifactSetV1::new(
        digest(format!("{label}-index").as_bytes()),
        digest(format!("{label}-manifest").as_bytes()),
        digest(format!("{label}-styles").as_bytes()),
        digest(format!("{label}-script").as_bytes()),
        digest(format!("{label}-asset-version").as_bytes()),
    )
}

fn publication_inputs(
    lifecycle: &ProjectHistoryLifecycleV1,
    cutoff_label: &str,
    cutoff_order: u64,
) -> Vec<Stage9PublicationInputV1> {
    lifecycle
        .state()
        .segments()
        .iter()
        .zip(lifecycle.state().segment_entry_anchors())
        .map(|(segment, entry)| {
            Stage9PublicationInputV1::new(
                Stage9PublicationInputIdentityV1::first_class(segment.segment_id()).unwrap(),
                CanonicalDatabaseIdentityV1::new(
                    CANONICAL_EVIDENCE_APPLICATION_ID_V1,
                    CANONICAL_EVIDENCE_USER_VERSION_V1,
                    segment.logical_cycle_id(),
                )
                .unwrap(),
                CanonicalAnchorV1::new(
                    entry.canonical_record_id(),
                    entry.canonical_cycle_order(),
                    entry.canonical_envelope_hash(),
                    entry.canonical_after_state_hash(),
                    entry.canonical_prefix_digest_version(),
                    entry.canonical_prefix_digest(),
                )
                .unwrap(),
                lifecycle_anchor(&format!("{cutoff_label}-{}", segment.segment_id()), cutoff_order),
            )
            .unwrap()
        })
        .collect()
}

fn query_blobs(connection: &Connection, sql: &str) -> Vec<Vec<u8>> {
    let mut statement = connection.prepare(sql).expect("blob query should prepare");
    statement
        .query_map([], |row| row.get(0))
        .expect("blob query should execute")
        .collect::<Result<Vec<_>, _>>()
        .expect("blob rows should decode")
}

fn assert_no_sidecars(database: &DisposableDatabase) {
    for suffix in ["-journal", "-wal", "-shm"] {
        assert!(
            fs::symlink_metadata(database.sidecar(suffix)).is_err(),
            "unexpected SQLite sidecar {suffix}"
        );
    }
}

fn assert_replace_rejected(connection: &Connection, sql: &str, boundary: &str) {
    let Err(error) = connection.execute_batch(sql) else {
        panic!("{boundary} replacement should be rejected");
    };
    assert!(
        error.to_string().contains("existing key cannot be replaced"),
        "{boundary} replacement was rejected by the wrong boundary: {error}"
    );
}

fn expect_service_store_error(
    result: Result<
        ody_application::ports::project_history_store::FirstAdmissionCommitReceipt,
        FirstAdmissionServiceError,
    >,
    expected: ProjectHistoryStoreErrorKind,
) {
    match result {
        Err(FirstAdmissionServiceError::Store(error)) => assert_eq!(error.kind(), expected),
        Err(error) => panic!("expected {expected:?} store error, got {error}"),
        Ok(_) => panic!("expected {expected:?} store error, got success"),
    }
}

#[test]
fn atomic_first_admission_persists_exact_rows_replays_without_writes_and_reads_back_read_only() {
    let database = DisposableDatabase::new("atomic-exact-replay");
    let service = create_service(database.path());
    let input = admission_input("logical-cycle-1", "작업_시작) exact prompt");
    let appended = service.commit(&input).expect("first admission should commit");
    assert_eq!(appended.disposition(), FirstAdmissionCommitDisposition::Appended);
    let bundle = appended.bundle().clone();
    drop(service);

    let committed_bytes = fs::read(database.path()).expect("committed database should read");
    let Err(create_error) = ProjectHistoryStoreFactory::new().create_new(database.path()) else {
        panic!("exclusive create must reject an existing project-history file");
    };
    assert_eq!(create_error.kind(), ProjectHistoryStoreErrorKind::Storage);
    assert_eq!(fs::read(database.path()).unwrap(), committed_bytes);

    assert_eq!(row_counts(database.path()), [1, 3, 1, 1, 1, 1, 1, 0, 0]);
    let connection = inspection_connection(database.path());
    let storage = bundle.storage_bytes();
    let stored_envelopes =
        query_blobs(&connection, "SELECT envelope FROM project_events ORDER BY project_order");
    let expected_envelopes =
        storage.event_envelopes().into_iter().map(<[u8]>::to_vec).collect::<Vec<_>>();
    assert_eq!(stored_envelopes, expected_envelopes);

    let stored_event_hashes =
        query_blobs(&connection, "SELECT event_hash FROM project_events ORDER BY project_order");
    let expected_event_hashes =
        bundle.event_hashes().into_iter().map(|hash| hash.as_bytes().to_vec()).collect::<Vec<_>>();
    assert_eq!(stored_event_hashes, expected_event_hashes);

    let (last_order, last_event_hash, state_hash, head_bytes): (i64, Vec<u8>, Vec<u8>, Vec<u8>) =
        connection
            .query_row(
                "SELECT last_order, last_event_hash, state_hash, head FROM project_heads",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .expect("project head should read");
    let head = bundle.head();
    assert_eq!(last_order, 3);
    assert_eq!(last_event_hash, head.event_hash().as_bytes());
    assert_eq!(state_hash, head.state_hash().as_bytes());
    assert_eq!(head_bytes, storage.project_head());

    assert_eq!(
        bundle
            .projections()
            .rows()
            .iter()
            .map(FirstAdmissionProjectionV1::kind)
            .collect::<Vec<_>>(),
        vec![
            FirstAdmissionProjectionKindV1::Project,
            FirstAdmissionProjectionKindV1::FormalSession,
            FirstAdmissionProjectionKindV1::LogicalWorkCycle,
            FirstAdmissionProjectionKindV1::CycleSessionSegment,
            FirstAdmissionProjectionKindV1::CanonicalAnchor,
        ]
    );
    for (index, table) in PROJECTION_TABLES.into_iter().enumerate() {
        let stored: Vec<u8> = connection
            .query_row(&format!("SELECT projection FROM {table}"), [], |row| row.get(0))
            .unwrap_or_else(|error| panic!("{table} projection should read: {error}"));
        assert_eq!(stored, bundle.projections().rows()[index].bytes());
    }
    drop(connection);

    let before_replay = fs::read(database.path()).expect("database bytes should read");
    let store = ProjectHistoryStoreFactory::new()
        .open_existing(database.path())
        .expect("complete project-history should reopen");
    let replayed =
        store.commit_first_admission(&bundle).expect("exact first-admission replay should succeed");
    assert_eq!(replayed.disposition(), FirstAdmissionCommitDisposition::AlreadyPresent);
    assert_eq!(replayed.bundle(), &bundle);
    drop(store);
    assert_eq!(fs::read(database.path()).unwrap(), before_replay);
    assert_eq!(row_counts(database.path()), [1, 3, 1, 1, 1, 1, 1, 0, 0]);

    let before_read_only = fs::read(database.path()).expect("database bytes should read");
    let reader = ProjectHistoryStoreFactory::new()
        .open_read_only(database.path())
        .expect("complete project-history should open read-only");
    assert_eq!(reader.read_project_ids().unwrap(), vec![bundle.project_id().to_owned()]);
    let stored = reader
        .read_first_admission(bundle.project_id())
        .expect("first admission should read through strict replay");
    assert_eq!(stored.complete_bundle(), Some(&bundle));
    drop(reader);
    assert_eq!(fs::read(database.path()).unwrap(), before_read_only);
    assert_no_sidecars(&database);
}

#[test]
fn lifecycle_store_persists_cross_session_continuation_and_exact_replay() {
    let database = DisposableDatabase::new("cross-session-continuation");
    let service = create_service(database.path());
    let origin = service
        .commit(&admission_input("logical-cycle-1", "작업_시작) continuation fixture"))
        .expect("origin should commit");
    let project_id = origin.bundle().project_id().to_owned();
    drop(service);

    let source_tail = lifecycle_anchor("source-tail", 2);
    let input = DetectedCrossSessionContinuationInputV1::new(
        "2026-08-01T12:01:00+09:00",
        "logical-cycle-1",
        "runtime-session",
        "runtime-turn",
        "runtime-session-2",
        "runtime-turn-2",
        source_tail.clone(),
        source_tail,
        lifecycle_anchor("destination-entry", 3),
        StageAttemptV1::new(LifecycleStageV1::Stage7, 2).unwrap(),
        "detected on the next formal session",
        "durable next-session boundary",
    );
    let reconciler = ProjectHistoryReconciliationService::new(
        ProjectHistoryStoreFactory::new().open_existing(database.path()).unwrap(),
    );
    let appended = reconciler
        .reconcile_detected_cross_session(&project_id, &input)
        .expect("continuation should append");
    assert_eq!(appended.disposition(), LifecycleCommitDisposition::Appended);
    assert_eq!(appended.lifecycle().state().formal_sessions().len(), 2);
    assert_eq!(appended.lifecycle().state().segments().len(), 2);
    let before_replay = fs::read(database.path()).expect("history bytes should read");
    let replayed = reconciler
        .reconcile_detected_cross_session(&project_id, &input)
        .expect("exact continuation should replay");
    assert_eq!(replayed.disposition(), LifecycleCommitDisposition::AlreadyPresent);
    drop(reconciler);
    assert_eq!(fs::read(database.path()).unwrap(), before_replay);
    assert_eq!(row_counts(database.path()), [1, 5, 1, 2, 1, 2, 2, 0, 0]);

    let reader = ProjectHistoryStoreFactory::new().open_read_only(database.path()).unwrap();
    let lifecycle = reader.read_lifecycle(&project_id).expect("full lifecycle should replay");
    assert_eq!(lifecycle.state().formal_sessions().len(), 2);
    assert_eq!(lifecycle.state().segments().len(), 2);
    drop(reader);
    assert_no_sidecars(&database);
}

#[test]
fn lifecycle_store_opens_same_session_next_cycle_only_after_terminal_bound() {
    const FINAL_TEXT: &str = "exact frozen final response";

    let database = DisposableDatabase::new("same-session-next-cycle");
    let service = create_service(database.path());
    let origin = service
        .commit(&admission_input("logical-cycle-1", "작업_시작) next-cycle fixture"))
        .expect("origin should commit");
    let project_id = origin.bundle().project_id().to_owned();
    drop(service);

    let factory = ProjectHistoryStoreFactory::new();
    let store = factory.open_existing(database.path()).unwrap();
    let active = store.read_lifecycle(&project_id).unwrap();
    let inputs = publication_inputs(&active, "stage9-cutoff", 2);
    let publish = active
        .publish_stage9(
            "2026-08-01T12:02:00+09:00",
            "runtime-session",
            "publish-turn",
            artifact_set("stage9"),
            lifecycle_anchor("report-close", 3),
            inputs,
        )
        .unwrap();
    assert_eq!(
        store.commit_lifecycle_event(&publish).unwrap().disposition(),
        LifecycleCommitDisposition::Appended
    );
    let published = store.read_lifecycle(&project_id).unwrap();
    let prepare = published
        .prepare_terminal(
            "2026-08-01T12:03:00+09:00",
            "runtime-session",
            "prepare-turn",
            "prepared-1",
            lifecycle_anchor("final-close", 4),
            FINAL_TEXT,
        )
        .unwrap();
    store.commit_lifecycle_event(&prepare).unwrap();
    let prepared = store.read_lifecycle(&project_id).unwrap();
    let final_close_anchor =
        prepared.current_terminal_prepared().unwrap().final_close_anchor().clone();
    let bind = prepared
        .bind_terminal(
            "2026-08-01T12:04:00+09:00",
            "runtime-session",
            "stop-turn",
            final_close_anchor.clone(),
            FINAL_TEXT,
        )
        .unwrap();
    store.commit_lifecycle_event(&bind).unwrap();
    let terminal = store.read_lifecycle(&project_id).unwrap();
    assert_eq!(terminal.phase(), LifecyclePhaseV1::TerminalBound);
    assert_eq!(terminal.current_terminal_bound().unwrap().terminal_anchor(), &final_close_anchor);
    drop(store);

    let input = SameSessionNextCycleInputV1::new(
        "2026-08-01T12:05:00+09:00",
        "runtime-session",
        "next-cycle-turn",
        "logical-cycle-2",
        lifecycle_anchor("next-cycle-entry", 1),
    );
    let reconciler =
        ProjectHistoryReconciliationService::new(factory.open_existing(database.path()).unwrap());
    let opened = reconciler
        .reconcile_same_session_next_cycle(&project_id, &input)
        .expect("terminal-bound history should admit the next cycle");
    assert_eq!(opened.disposition(), LifecycleCommitDisposition::Appended);
    assert_eq!(opened.lifecycle().phase(), LifecyclePhaseV1::Active);
    assert_eq!(opened.lifecycle().state().logical_cycles().len(), 2);
    let before_replay = fs::read(database.path()).unwrap();
    let replayed = reconciler
        .reconcile_same_session_next_cycle(&project_id, &input)
        .expect("exact next-cycle open should replay");
    assert_eq!(replayed.disposition(), LifecycleCommitDisposition::AlreadyPresent);
    drop(reconciler);
    assert_eq!(fs::read(database.path()).unwrap(), before_replay);
    assert_eq!(row_counts(database.path()), [1, 7, 1, 1, 2, 2, 2, 1, 1]);
    assert_no_sidecars(&database);
}

#[test]
fn conflicting_and_mismatched_replays_leave_the_complete_origin_unchanged() {
    let database = DisposableDatabase::new("conflict-no-mutation");
    let original_input = admission_input("logical-cycle-1", "작업_시작) exact prompt");
    let service = create_service(database.path());
    let original = service.commit(&original_input).unwrap().bundle().clone();
    drop(service);

    let cycle_conflict =
        build_bundle(&admission_input("logical-cycle-2", "작업_시작) exact prompt"));
    assert_eq!(cycle_conflict.project_id(), original.project_id());
    assert_ne!(cycle_conflict, original);

    let replay_mismatch =
        build_bundle(&admission_input("logical-cycle-1", "작업_시작) changed prompt"));
    assert_eq!(replay_mismatch.project_id(), original.project_id());
    assert_ne!(replay_mismatch, original);

    let before = fs::read(database.path()).expect("database bytes should read");
    let store = ProjectHistoryStoreFactory::new()
        .open_existing(database.path())
        .expect("complete project-history should reopen");
    let conflict_error = store
        .commit_first_admission(&cycle_conflict)
        .expect_err("same boundary with another cycle must conflict");
    assert_eq!(conflict_error.kind(), ProjectHistoryStoreErrorKind::FirstAdmissionBundleConflict);
    let mismatch_error = store
        .commit_first_admission(&replay_mismatch)
        .expect_err("same event identities with changed bytes must conflict");
    assert_eq!(mismatch_error.kind(), ProjectHistoryStoreErrorKind::ConflictingReplay);
    let stored = store.read_first_admission(original.project_id()).unwrap();
    assert_eq!(stored.complete_bundle(), Some(&original));
    drop(store);

    assert_eq!(fs::read(database.path()).unwrap(), before);
    assert_eq!(row_counts(database.path()), [1, 3, 1, 1, 1, 1, 1, 0, 0]);
    assert_no_sidecars(&database);
}

#[test]
fn forced_final_projection_failure_rolls_back_head_events_and_every_projection() {
    let database = DisposableDatabase::new("late-failure-rollback");
    let service = create_service(database.path());
    let connection =
        Connection::open(database.path()).expect("failure trigger connection should open");
    connection
        .execute_batch(
            "CREATE TRIGGER integration_force_anchor_failure
             BEFORE INSERT ON canonical_anchors
             BEGIN SELECT RAISE(ABORT, 'forced final projection failure'); END;",
        )
        .expect("late failure trigger should install");
    drop(connection);

    let input = admission_input("logical-cycle-1", "작업_시작) exact prompt");
    expect_service_store_error(service.commit(&input), ProjectHistoryStoreErrorKind::Storage);
    assert_eq!(row_counts(database.path()), [0, 0, 0, 0, 0, 0, 0, 0, 0]);

    let connection =
        Connection::open(database.path()).expect("failure trigger connection should reopen");
    connection
        .execute_batch("DROP TRIGGER integration_force_anchor_failure;")
        .expect("late failure trigger should be removed");
    drop(connection);

    let appended = service.commit(&input).expect("clean retry should append exactly once");
    assert_eq!(appended.disposition(), FirstAdmissionCommitDisposition::Appended);
    drop(service);
    assert_eq!(row_counts(database.path()), [1, 3, 1, 1, 1, 1, 1, 0, 0]);
    assert_no_sidecars(&database);
}

#[test]
fn two_stores_from_one_head_append_once_then_stale_and_exact_replay() {
    let database = DisposableDatabase::new("two-store-cas");
    let service = create_service(database.path());
    let origin = service
        .commit(&admission_input("logical-cycle-1", "작업_시작) two store CAS"))
        .expect("origin should commit");
    let project_id = origin.bundle().project_id().to_owned();
    drop(service);

    let factory = ProjectHistoryStoreFactory::new();
    let first_store = factory.open_existing(database.path()).unwrap();
    let second_store = factory.open_existing(database.path()).unwrap();
    let first_view = first_store.read_lifecycle(&project_id).unwrap();
    let second_view = second_store.read_lifecycle(&project_id).unwrap();
    assert_eq!(first_view, second_view);
    let first_inputs = publication_inputs(&first_view, "two-store-cutoff", 2);
    let second_inputs = publication_inputs(&second_view, "two-store-cutoff", 2);
    let first_event = first_view
        .publish_stage9(
            "2026-08-01T12:02:00+09:00",
            "runtime-session",
            "first-store-turn",
            artifact_set("first-store"),
            lifecycle_anchor("two-store-report-close", 3),
            first_inputs,
        )
        .unwrap();
    let second_event = second_view
        .publish_stage9(
            "2026-08-01T12:02:00+09:00",
            "runtime-session",
            "second-store-turn",
            artifact_set("second-store"),
            lifecycle_anchor("two-store-report-close", 3),
            second_inputs,
        )
        .unwrap();
    assert_ne!(first_event.event_id(), second_event.event_id());

    let appended = first_store.commit_lifecycle_event(&first_event).unwrap();
    assert_eq!(appended.disposition(), LifecycleCommitDisposition::Appended);
    let after_append = fs::read(database.path()).expect("appended bytes should read");
    let stale = second_store
        .commit_lifecycle_event(&second_event)
        .expect_err("the other event from the stale head must fail closed");
    assert_eq!(stale.kind(), ProjectHistoryStoreErrorKind::StaleHead);
    assert_eq!(fs::read(database.path()).unwrap(), after_append);

    let replay = second_store
        .commit_lifecycle_event(&first_event)
        .expect("the exact winning event should replay");
    assert_eq!(replay.disposition(), LifecycleCommitDisposition::AlreadyPresent);
    drop(first_store);
    drop(second_store);
    assert_eq!(fs::read(database.path()).unwrap(), after_append);
    assert_eq!(row_counts(database.path()), [1, 4, 1, 1, 1, 1, 1, 1, 1]);
    assert_no_sidecars(&database);
}

#[test]
#[allow(clippy::too_many_lines)]
fn immutable_rows_and_project_head_constraints_reject_update_delete_and_replace() {
    let database = DisposableDatabase::new("append-only");
    let service = create_service(database.path());
    let input = admission_input("logical-cycle-1", "작업_시작) exact prompt");
    let bundle = service.commit(&input).unwrap().bundle().clone();
    drop(service);

    let before_bytes = fs::read(database.path()).expect("immutable database bytes should read");
    let before_counts = row_counts(database.path());
    let connection = Connection::open(database.path()).expect("constraint connection should open");
    for table in IMMUTABLE_TABLES {
        let update_error = connection
            .execute_batch(&format!("UPDATE {table} SET project_id = project_id;"))
            .unwrap_err();
        assert!(
            update_error.to_string().contains("append-only"),
            "{table} update was not rejected by its append-only trigger: {update_error}"
        );
        let delete_error = connection.execute_batch(&format!("DELETE FROM {table};")).unwrap_err();
        assert!(
            delete_error.to_string().contains("append-only"),
            "{table} delete was not rejected by its append-only trigger: {delete_error}"
        );
    }

    let head_update =
        connection.execute_batch("UPDATE project_heads SET last_order = last_order;").unwrap_err();
    assert!(head_update.to_string().contains("advance by exactly one"));
    let head_delete = connection.execute_batch("DELETE FROM project_heads;").unwrap_err();
    assert!(head_delete.to_string().contains("cannot be deleted"));

    for table in TABLES {
        let count: i64 = connection
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| row.get(0))
            .unwrap();
        if count == 0 {
            continue;
        }
        assert_replace_rejected(
            &connection,
            &format!("INSERT OR REPLACE INTO {table} SELECT * FROM {table} LIMIT 1;"),
            &format!("{table} primary key"),
        );
    }
    for (boundary, sql) in [
        (
            "project_events project_order",
            "INSERT OR REPLACE INTO project_events (
                project_id, event_id, project_order, event_format_version, event_kind,
                captured_at, runtime_session_status, runtime_session_value,
                runtime_turn_status, runtime_turn_value, logical_cycle_id, segment_id,
                before_state_hash, after_state_hash, payload, payload_hash, event_hash, envelope
             )
             SELECT project_id, 'replacement-event-id', project_order, event_format_version,
                    event_kind, captured_at, runtime_session_status, runtime_session_value,
                    runtime_turn_status, runtime_turn_value, logical_cycle_id, segment_id,
                    before_state_hash, after_state_hash, payload, payload_hash, event_hash, envelope
             FROM project_events WHERE project_order = 1;",
        ),
        (
            "formal_sessions project_session_sequence",
            "INSERT OR REPLACE INTO formal_sessions (
                project_id, runtime_session_id, project_session_sequence,
                first_observed_event_id, projection
             )
             SELECT project_id, 'replacement-runtime-session', project_session_sequence,
                    first_observed_event_id, projection
             FROM formal_sessions LIMIT 1;",
        ),
        (
            "logical_work_cycles project_cycle_sequence",
            "INSERT OR REPLACE INTO logical_work_cycles (
                project_id, logical_cycle_id, project_cycle_sequence, opened_event_id, projection
             )
             SELECT project_id, 'replacement-logical-cycle', project_cycle_sequence,
                    opened_event_id, projection
             FROM logical_work_cycles LIMIT 1;",
        ),
        (
            "cycle_session_segments session_work_sequence",
            "INSERT OR REPLACE INTO cycle_session_segments (
                project_id, segment_id, logical_cycle_id, runtime_session_id,
                session_work_sequence, cycle_segment_sequence, continued_from_segment_id,
                opened_event_id, projection
             )
             SELECT project_id, 'replacement-segment-session', logical_cycle_id,
                    runtime_session_id, session_work_sequence, 99, continued_from_segment_id,
                    opened_event_id, projection
             FROM cycle_session_segments LIMIT 1;",
        ),
        (
            "cycle_session_segments cycle_segment_sequence",
            "INSERT OR REPLACE INTO cycle_session_segments (
                project_id, segment_id, logical_cycle_id, runtime_session_id,
                session_work_sequence, cycle_segment_sequence, continued_from_segment_id,
                opened_event_id, projection
             )
             SELECT project_id, 'replacement-segment-cycle', logical_cycle_id,
                    runtime_session_id, 99, cycle_segment_sequence, continued_from_segment_id,
                    opened_event_id, projection
             FROM cycle_session_segments LIMIT 1;",
        ),
    ] {
        assert_replace_rejected(&connection, sql, boundary);
    }
    drop(connection);

    assert_eq!(fs::read(database.path()).unwrap(), before_bytes);
    assert_eq!(row_counts(database.path()), before_counts);
    assert_no_sidecars(&database);
    let reader = ProjectHistoryStoreFactory::new()
        .open_read_only(database.path())
        .expect("failed mutations must leave an exact readable origin");
    let stored = reader.read_first_admission(bundle.project_id()).unwrap();
    assert_eq!(stored.complete_bundle(), Some(&bundle));
}

#[test]
fn corrupt_snapshot_and_weakened_schema_fail_closed_without_further_mutation() {
    let corrupt = DisposableDatabase::new("corrupt-snapshot");
    let service = create_service(corrupt.path());
    let input = admission_input("logical-cycle-1", "작업_시작) exact prompt");
    service.commit(&input).unwrap();
    drop(service);
    let connection = Connection::open(corrupt.path()).expect("tamper connection should open");
    assert_eq!(
        connection
            .execute("UPDATE project_heads SET last_order = last_order + 1", [])
            .expect("step-only trigger permits the deliberately corrupt head advance"),
        1
    );
    drop(connection);
    let corrupt_bytes = fs::read(corrupt.path()).expect("corrupt snapshot should read");

    let Err(writable_error) = ProjectHistoryStoreFactory::new().open_existing(corrupt.path())
    else {
        panic!("writable open must reject a head without a matching fourth event");
    };
    assert_eq!(writable_error.kind(), ProjectHistoryStoreErrorKind::Integrity);
    let Err(read_only_error) = ProjectHistoryStoreFactory::new().open_read_only(corrupt.path())
    else {
        panic!("read-only open must reject a head without a matching fourth event");
    };
    assert_eq!(read_only_error.kind(), ProjectHistoryStoreErrorKind::Integrity);
    assert_eq!(fs::read(corrupt.path()).unwrap(), corrupt_bytes);

    let weakened = DisposableDatabase::new("weakened-schema");
    drop(
        ProjectHistoryStoreFactory::new()
            .create_new(weakened.path())
            .expect("valid empty schema should be created"),
    );
    let connection =
        Connection::open(weakened.path()).expect("schema tamper connection should open");
    connection
        .execute_batch("DROP TRIGGER project_events_no_update;")
        .expect("one required trigger should be removed");
    drop(connection);
    let weakened_bytes = fs::read(weakened.path()).expect("weakened schema should read");
    let Err(writable_error) = ProjectHistoryStoreFactory::new().open_existing(weakened.path())
    else {
        panic!("writable open must reject a weakened lookalike schema");
    };
    assert_eq!(writable_error.kind(), ProjectHistoryStoreErrorKind::Integrity);
    let Err(read_only_error) = ProjectHistoryStoreFactory::new().open_read_only(weakened.path())
    else {
        panic!("read-only open must reject a weakened lookalike schema");
    };
    assert_eq!(read_only_error.kind(), ProjectHistoryStoreErrorKind::Integrity);
    assert_eq!(fs::read(weakened.path()).unwrap(), weakened_bytes);

    let malformed = DisposableDatabase::new("malformed-file");
    fs::write(malformed.path(), b"not a SQLite database")
        .expect("malformed file should be written");
    let malformed_bytes = fs::read(malformed.path()).unwrap();
    assert!(ProjectHistoryStoreFactory::new().open_existing(malformed.path()).is_err());
    assert!(ProjectHistoryStoreFactory::new().open_read_only(malformed.path()).is_err());
    assert_eq!(fs::read(malformed.path()).unwrap(), malformed_bytes);
}

#[test]
fn partial_first_admission_is_rejected_by_writable_and_read_only_open() {
    let bundle =
        build_bundle(&admission_input("logical-cycle-1", "작업_시작) exact prompt"));
    let database = DisposableDatabase::new("partial-bundle");
    drop(
        ProjectHistoryStoreFactory::new()
            .create_new(database.path())
            .expect("valid empty schema should be created"),
    );
    let head = bundle.head();
    let storage = bundle.storage_bytes();
    let connection = Connection::open(database.path()).expect("partial writer should open");
    connection
        .execute(
            "INSERT INTO project_heads (
                project_id, last_order, last_event_hash, state_hash, head
             ) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                head.project_id(),
                i64::try_from(head.project_order()).unwrap(),
                head.event_hash().as_bytes().as_slice(),
                head.state_hash().as_bytes().as_slice(),
                storage.project_head(),
            ],
        )
        .expect("deliberate partial head should insert");
    drop(connection);
    assert_eq!(row_counts(database.path()), [1, 0, 0, 0, 0, 0, 0, 0, 0]);
    let partial_bytes = fs::read(database.path()).expect("partial database should read");

    let Err(writable_error) = ProjectHistoryStoreFactory::new().open_existing(database.path())
    else {
        panic!("writable open must reject a partial first admission");
    };
    assert_eq!(writable_error.kind(), ProjectHistoryStoreErrorKind::Integrity);
    let Err(read_only_error) = ProjectHistoryStoreFactory::new().open_read_only(database.path())
    else {
        panic!("read-only open must reject a partial first admission");
    };
    assert_eq!(read_only_error.kind(), ProjectHistoryStoreErrorKind::Integrity);
    assert_eq!(fs::read(database.path()).unwrap(), partial_bytes);
}

#[cfg(unix)]
#[test]
fn final_path_symlinks_are_rejected_without_touching_the_target() {
    use std::os::unix::fs::symlink;

    let database = DisposableDatabase::new("final-symlink");
    drop(
        ProjectHistoryStoreFactory::new()
            .create_new(database.path())
            .expect("valid symlink target should be created"),
    );
    let target_bytes = fs::read(database.path()).expect("symlink target should read");
    let link = database.sibling("project-history-link.sqlite3");
    symlink(database.path(), &link).expect("final-path symlink should be created");

    let Err(create_error) = ProjectHistoryStoreFactory::new().create_new(&link) else {
        panic!("create_new must reject an existing final-path symlink");
    };
    assert_eq!(create_error.kind(), ProjectHistoryStoreErrorKind::Storage);
    let Err(writable_error) = ProjectHistoryStoreFactory::new().open_existing(&link) else {
        panic!("writable open must reject a final-path symlink");
    };
    assert_eq!(writable_error.kind(), ProjectHistoryStoreErrorKind::Storage);
    let Err(read_only_error) = ProjectHistoryStoreFactory::new().open_read_only(&link) else {
        panic!("read-only open must reject a final-path symlink");
    };
    assert_eq!(read_only_error.kind(), ProjectHistoryStoreErrorKind::Storage);
    assert_eq!(fs::read(database.path()).unwrap(), target_bytes);
    assert_eq!(fs::read_link(&link).unwrap(), database.path());
}

#[test]
fn read_only_open_rejects_every_sidecar_without_recovery_or_deletion() {
    let database = DisposableDatabase::new("read-only-sidecars");
    drop(
        ProjectHistoryStoreFactory::new()
            .create_new(database.path())
            .expect("valid empty schema should be created"),
    );
    let database_bytes = fs::read(database.path()).expect("database bytes should read");

    for suffix in ["-journal", "-wal", "-shm"] {
        let sidecar = database.sidecar(suffix);
        let marker = format!("preserved-sidecar-{suffix}").into_bytes();
        fs::write(&sidecar, &marker).expect("test sidecar should be written");
        let Err(error) = ProjectHistoryStoreFactory::new().open_read_only(database.path()) else {
            panic!("read-only open must reject {suffix}");
        };
        assert_eq!(error.kind(), ProjectHistoryStoreErrorKind::Integrity);
        assert_eq!(fs::read(&sidecar).unwrap(), marker);
        assert_eq!(fs::read(database.path()).unwrap(), database_bytes);
        fs::remove_file(sidecar).expect("test sidecar should be removed between cases");
    }

    let absent = DisposableDatabase::new("create-sidecar");
    let journal = absent.sidecar("-journal");
    fs::write(&journal, b"preexisting-sidecar").expect("create sidecar fixture should be written");
    let Err(error) = ProjectHistoryStoreFactory::new().create_new(absent.path()) else {
        panic!("exclusive create must reject a preexisting sidecar");
    };
    assert_eq!(error.kind(), ProjectHistoryStoreErrorKind::Integrity);
    assert!(!absent.path().exists());
    assert_eq!(fs::read(journal).unwrap(), b"preexisting-sidecar");
}

#[test]
fn killed_transaction_is_rejected_read_only_then_rolled_back_by_writable_recovery() {
    let database = DisposableDatabase::new("crash-rollback");
    drop(
        ProjectHistoryStoreFactory::new()
            .create_new(database.path())
            .expect("valid empty schema should be created"),
    );
    let ready = database.sibling("writer-ready");
    let mut child = Command::new(std::env::current_exe().expect("test executable should resolve"))
        .arg("project_history_crash_writer_helper")
        .arg("--exact")
        .arg("--nocapture")
        .env("ODY_PROJECT_HISTORY_CRASH_DATABASE", database.path())
        .env("ODY_PROJECT_HISTORY_CRASH_READY", &ready)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("crash writer helper should spawn");

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if ready.is_file() {
            break;
        }
        if let Some(status) = child.try_wait().expect("crash helper status should read") {
            panic!("crash writer helper exited before opening its transaction: {status}");
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("crash writer helper did not become ready");
        }
        thread::sleep(Duration::from_millis(10));
    }

    child.kill().expect("crash writer helper should be killed");
    let status = child.wait().expect("killed helper should be reaped");
    assert!(!status.success());
    let journal = database.sidecar("-journal");
    assert!(journal.is_file(), "killed transaction should leave a rollback journal");

    let Err(read_only_error) = ProjectHistoryStoreFactory::new().open_read_only(database.path())
    else {
        panic!("read-only open must not recover a crash sidecar");
    };
    assert_eq!(read_only_error.kind(), ProjectHistoryStoreErrorKind::Integrity);
    assert!(journal.is_file(), "read-only rejection must preserve crash evidence");

    let recovered = ProjectHistoryStoreFactory::new()
        .open_existing(database.path())
        .expect("writable open should let SQLite roll back the killed transaction");
    assert!(recovered.read_project_ids().unwrap().is_empty());
    drop(recovered);
    assert_eq!(row_counts(database.path()), [0, 0, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn project_history_crash_writer_helper() {
    let Some(database) = std::env::var_os("ODY_PROJECT_HISTORY_CRASH_DATABASE") else {
        return;
    };
    let ready = std::env::var_os("ODY_PROJECT_HISTORY_CRASH_READY")
        .expect("crash helper ready path should be supplied");
    let connection = Connection::open(PathBuf::from(database))
        .expect("crash helper project-history should open");
    connection
        .execute_batch(
            "BEGIN IMMEDIATE;
             INSERT INTO project_heads (
                 project_id, last_order, last_event_hash, state_hash, head
             ) VALUES ('crash-project', 1, zeroblob(32), zeroblob(32), X'00');",
        )
        .expect("crash helper should leave one uncommitted head");
    fs::write(PathBuf::from(ready), b"ready").expect("crash helper should signal readiness");
    loop {
        thread::park_timeout(Duration::from_secs(1));
    }
}
