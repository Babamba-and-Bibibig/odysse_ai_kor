//! Disposable-file integration coverage for canonical evidence persistence.

use std::fs;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rusqlite::{Connection, params};
use ody_application::ports::canonical_evidence_store::{
    CanonicalCommitEffect, CanonicalPrefixSnapshotReader, CanonicalStoreErrorKind,
    CommitDisposition,
};
use ody_application::services::canonical_evidence_service::{
    CanonicalEvidenceService, CanonicalEvidenceServiceError,
};
use ody_domain::canonical_cycle::{
    CanonicalStage, CycleState, CycleStateView, JudgmentKind, NextDecision, WaitReason,
};
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
    ProvenanceRef, RuntimeProvenance,
};
use ody_evidence_db::canonical_evidence::sqlite_canonical_evidence_store::SqliteCanonicalEvidenceStore;

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

struct DisposableDatabase {
    directory: PathBuf,
    path: PathBuf,
}

impl DisposableDatabase {
    fn new(label: &str) -> Self {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir()
            .join(format!("ody-canonical-evidence-{label}-{}-{sequence}", std::process::id()));
        fs::create_dir(&directory).expect("disposable test directory should be created");
        let path = directory.join("canonical-evidence.sqlite3");
        Self { directory, path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn sibling(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }
}

impl Drop for DisposableDatabase {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn create_service(path: &Path) -> CanonicalEvidenceService {
    let store = SqliteCanonicalEvidenceStore::create_new(path)
        .unwrap_or_else(|error| panic!("new disposable store should open: {error}"));
    CanonicalEvidenceService::new(store)
}

fn open_service(path: &Path) -> CanonicalEvidenceService {
    let store = SqliteCanonicalEvidenceStore::open_existing(path)
        .unwrap_or_else(|error| panic!("existing disposable store should reopen: {error}"));
    CanonicalEvidenceService::new(store)
}

fn source(
    cycle_id: &str,
    record_id: &str,
    stage: CanonicalStage,
    role: CanonicalRole,
    kind: CanonicalSourceKind,
    related_source_record_ids: &[&str],
    payload: Vec<u8>,
) -> CanonicalSourceEnvelope {
    let runtime = RuntimeProvenance::new(
        ProvenanceRef::known("runtime_session_ref", format!("session:{cycle_id}"))
            .expect("test session reference should be valid"),
        ProvenanceRef::Unavailable,
        ProvenanceRef::known("logical_agent_id", "integration-test-producer")
            .expect("test logical identity should be valid"),
        ProvenanceRef::Unavailable,
        ProvenanceRef::NotApplicable,
    );
    CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: record_id.to_owned(),
            cycle_id: cycle_id.to_owned(),
            source_ref: format!("test-boundary:{cycle_id}:{record_id}"),
            stage,
            role,
            kind,
            captured_at: format!("test-time:{record_id}"),
            runtime,
            related_source_record_ids: related_source_record_ids
                .iter()
                .map(|record_id| (*record_id).to_owned())
                .collect(),
        },
        payload,
    )
    .expect("test canonical source should be valid")
}

fn user_source(
    cycle_id: &str,
    record_id: &str,
    related_source_record_ids: &[&str],
    payload: Vec<u8>,
) -> CanonicalSourceEnvelope {
    source(
        cycle_id,
        record_id,
        CanonicalStage::UserRequest,
        CanonicalRole::User,
        CanonicalSourceKind::UserBoundary,
        related_source_record_ids,
        payload,
    )
}

fn judgment_source(
    cycle_id: &str,
    record_id: &str,
    stage: CanonicalStage,
    related_source_record_ids: &[&str],
) -> CanonicalSourceEnvelope {
    source(
        cycle_id,
        record_id,
        stage,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraJudgment,
        related_source_record_ids,
        format!("judgment:{record_id}").into_bytes(),
    )
}

fn expect_store_error<T>(
    result: Result<T, CanonicalEvidenceServiceError>,
    expected: CanonicalStoreErrorKind,
) {
    match result {
        Err(CanonicalEvidenceServiceError::Store(error)) => {
            assert_eq!(error.kind(), expected, "unexpected store error: {error}");
        }
        Err(error) => panic!("expected {expected:?} store error, got {error}"),
        Ok(_) => panic!("expected {expected:?} store error, got success"),
    }
}

#[test]
fn exact_binary_bytes_order_and_reopen_round_trip() {
    let database = DisposableDatabase::new("binary-reopen");
    let state = CycleState::start();
    let first_payload = vec![0x00, 0xff, 0x80, b'\n', b'\r', 0x00, 0x7f];
    let second_payload = vec![0xfe, 0x01, 0x00, 0xc3, 0x28];
    let first = user_source("cycle-binary", "source-1", &[], first_payload.clone());
    let second = user_source("cycle-binary", "source-2", &[], second_payload.clone());

    {
        let service = create_service(database.path());
        let first_receipt = service
            .append_source(state, 0, first.clone())
            .expect("first exact source should append");
        let second_receipt = service
            .append_source(state, 1, second.clone())
            .expect("second exact source should append");
        assert_eq!(first_receipt.disposition(), CommitDisposition::Appended);
        assert_eq!(first_receipt.order().get(), 1);
        assert_eq!(second_receipt.order().get(), 2);

        let records = service.read_cycle("cycle-binary").expect("cycle should read");
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].source(), &first);
        assert_eq!(records[0].source().payload(), first_payload);
        assert_eq!(records[1].source(), &second);
        assert_eq!(records[1].source().payload(), second_payload);
    }

    let service = open_service(database.path());
    let records = service.read_cycle("cycle-binary").expect("reopened cycle should read");
    assert_eq!(records.iter().map(|record| record.order().get()).collect::<Vec<_>>(), vec![1, 2]);
    assert_eq!(records[0].source(), &first);
    assert_eq!(records[1].source(), &second);
    assert_eq!(service.replay_cycle("cycle-binary").expect("reopened cycle should replay"), state);
}

#[test]
fn cycle_heads_and_orders_are_independent() {
    let database = DisposableDatabase::new("independent-cycles");
    let service = create_service(database.path());
    let state = CycleState::start();

    let a1 = service
        .append_source(state, 0, user_source("cycle-a", "a-1", &[], b"a1".to_vec()))
        .expect("cycle A first source should append");
    let b1 = service
        .append_source(state, 0, user_source("cycle-b", "b-1", &[], b"b1".to_vec()))
        .expect("cycle B first source should append");
    let a2 = service
        .append_source(state, 1, user_source("cycle-a", "a-2", &[], b"a2".to_vec()))
        .expect("cycle A second source should append");
    let b2 = service
        .append_source(state, 1, user_source("cycle-b", "b-2", &[], b"b2".to_vec()))
        .expect("cycle B second source should append");

    assert_eq!([a1.order().get(), a2.order().get()], [1, 2]);
    assert_eq!([b1.order().get(), b2.order().get()], [1, 2]);
    for cycle_id in ["cycle-a", "cycle-b"] {
        let records = service.read_cycle(cycle_id).expect("independent cycle should read");
        assert_eq!(
            records.iter().map(|record| record.order().get()).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert_eq!(service.replay_cycle(cycle_id).expect("cycle should replay"), state);
    }
}

#[test]
fn concurrent_append_and_reopen_use_one_stable_head_source_snapshot() {
    let database = DisposableDatabase::new("concurrent-snapshot");
    drop(create_service(database.path()));
    let path = database.path().to_path_buf();
    let start = Arc::new(Barrier::new(5));
    let finished = Arc::new(AtomicBool::new(false));

    let writer_path = path.clone();
    let writer_start = Arc::clone(&start);
    let writer_finished = Arc::clone(&finished);
    let writer = std::thread::spawn(move || {
        let service = open_service(&writer_path);
        writer_start.wait();
        for index in 0_u64..64 {
            let record_id = format!("source-{index:03}");
            service
                .append_source(
                    CycleState::start(),
                    index,
                    user_source("cycle-concurrent", &record_id, &[], record_id.as_bytes().to_vec()),
                )
                .expect("concurrent writer should append");
            std::thread::yield_now();
        }
        writer_finished.store(true, Ordering::Release);
    });

    let readers = (0..4)
        .map(|_| {
            let reader_path = path.clone();
            let reader_start = Arc::clone(&start);
            let reader_finished = Arc::clone(&finished);
            std::thread::spawn(move || {
                reader_start.wait();
                let mut final_reads = 0_u8;
                while !reader_finished.load(Ordering::Acquire) || final_reads < 4 {
                    let service = open_service(&reader_path);
                    let records = service
                        .read_cycle("cycle-concurrent")
                        .expect("reader must never observe a split head/source snapshot");
                    assert!(records.len() <= 64);
                    assert_eq!(
                        service
                            .replay_cycle("cycle-concurrent")
                            .expect("replay must not compare two different database snapshots"),
                        CycleState::start()
                    );
                    if reader_finished.load(Ordering::Acquire) {
                        final_reads += 1;
                    }
                    std::thread::yield_now();
                }
            })
        })
        .collect::<Vec<_>>();

    writer.join().expect("writer thread should finish");
    for reader in readers {
        reader.join().expect("reader thread should finish");
    }
    assert_eq!(
        open_service(&path).read_cycle("cycle-concurrent").expect("final cycle should read").len(),
        64
    );
}

#[test]
fn delayed_identical_replay_is_a_stable_no_op() {
    let database = DisposableDatabase::new("delayed-replay");
    let service = create_service(database.path());
    let state = CycleState::start();
    let first = user_source("cycle-replay", "source-1", &[], b"first".to_vec());

    let original =
        service.append_source(state, 0, first.clone()).expect("original source should append");
    service
        .append_source(state, 1, user_source("cycle-replay", "source-2", &[], b"second".to_vec()))
        .expect("later source should append");
    let replay =
        service.append_source(state, 0, first).expect("exact delayed replay should succeed");

    assert_eq!(replay.disposition(), CommitDisposition::AlreadyPresent);
    assert_eq!(replay.order(), original.order());
    assert_eq!(replay.envelope_hash(), original.envelope_hash());
    assert_eq!(replay.state(), original.state());
    assert_eq!(service.read_cycle("cycle-replay").expect("cycle should read").len(), 2);
}

#[test]
fn conflicting_replay_and_stale_head_do_not_mutate_the_cycle() {
    let database = DisposableDatabase::new("conflict-stale");
    let service = create_service(database.path());
    let state = CycleState::start();
    let original = user_source("cycle-conflict", "source-1", &[], b"original".to_vec());
    service.append_source(state, 0, original.clone()).expect("original source should append");

    let conflict = user_source("cycle-conflict", "source-1", &[], b"changed".to_vec());
    expect_store_error(
        service.append_source(state, 0, conflict),
        CanonicalStoreErrorKind::ConflictingReplay,
    );
    let stale = service
        .append_source(state, 0, user_source("cycle-conflict", "source-2", &[], b"stale".to_vec()))
        .expect_err("stale head must still be rejected");
    let CanonicalEvidenceServiceError::Store(stale) = stale else {
        panic!("expected a typed stale store error")
    };
    assert_eq!(stale.kind(), CanonicalStoreErrorKind::StaleHead);
    assert_eq!(stale.commit_effect(), CanonicalCommitEffect::ConfirmedNoCommit);

    let records = service.read_cycle("cycle-conflict").expect("cycle should remain readable");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].source(), &original);
    assert_eq!(service.replay_cycle("cycle-conflict").expect("cycle should replay"), state);
}

#[test]
fn related_sources_must_already_exist_in_the_same_cycle() {
    let database = DisposableDatabase::new("related-sources");
    let service = create_service(database.path());
    let state = CycleState::start();

    service
        .append_source(state, 0, user_source("cycle-a", "root", &[], b"root-a".to_vec()))
        .expect("cycle A root should append");
    expect_store_error(
        service.append_source(
            state,
            1,
            user_source("cycle-a", "missing-child", &["missing"], b"missing".to_vec()),
        ),
        CanonicalStoreErrorKind::MissingRelatedSource,
    );
    expect_store_error(
        service.append_source(
            state,
            0,
            user_source("cycle-b", "child", &["root"], b"cross-cycle".to_vec()),
        ),
        CanonicalStoreErrorKind::MissingRelatedSource,
    );

    service
        .append_source(state, 0, user_source("cycle-b", "root", &[], b"root-b".to_vec()))
        .expect("cycle B root should append independently");
    service
        .append_source(state, 1, user_source("cycle-a", "child", &["root"], b"child-a".to_vec()))
        .expect("same-cycle related source should satisfy cycle A");
    service
        .append_source(state, 1, user_source("cycle-b", "child", &["root"], b"child-b".to_vec()))
        .expect("same-cycle related source should satisfy cycle B");

    assert_eq!(service.read_cycle("cycle-a").expect("cycle A should read").len(), 2);
    assert_eq!(service.read_cycle("cycle-b").expect("cycle B should read").len(), 2);
}

#[test]
fn judgment_action_is_atomic_and_replayable() {
    let database = DisposableDatabase::new("action-replay");
    let cycle_id = "cycle-actions";
    let start = CycleState::start();
    let wait_source =
        judgment_source(cycle_id, "request-awaits-clarification", CanonicalStage::UserRequest, &[]);

    let final_state = {
        let service = create_service(database.path());
        let wait = service
            .append_judgment(
                start,
                0,
                wait_source.clone(),
                JudgmentKind::ClarificationRequired,
                "request needs clarification",
                NextDecision::Wait {
                    reason: WaitReason::UserClarification,
                    resume_at: CanonicalStage::UserRequest,
                },
            )
            .expect("wait judgment should append atomically");
        let final_state = wait.transition().next_state();

        assert!(matches!(
            final_state.view(),
            CycleStateView::Waiting {
                reason: WaitReason::UserClarification,
                resume_at: CanonicalStage::UserRequest,
                ..
            }
        ));
        assert_eq!(
            service
                .append_judgment(
                    start,
                    0,
                    wait_source,
                    JudgmentKind::ClarificationRequired,
                    "request needs clarification",
                    NextDecision::Wait {
                        reason: WaitReason::UserClarification,
                        resume_at: CanonicalStage::UserRequest,
                    },
                )
                .expect("delayed wait replay should succeed")
                .receipt()
                .disposition(),
            CommitDisposition::AlreadyPresent
        );

        let records = service.read_cycle(cycle_id).expect("action cycle should read");
        assert_eq!(records.len(), 1);
        assert!(records.iter().all(|record| record.action().is_some()));
        final_state
    };

    let service = open_service(database.path());
    assert_eq!(
        service.replay_cycle(cycle_id).expect("reopened action cycle should replay"),
        final_state
    );
    let store = SqliteCanonicalEvidenceStore::open_existing(database.path())
        .expect("reopened store should read the anchored prefix");
    let anchor_order = NonZeroU64::new(1).unwrap();
    let prefix = store
        .read_prefix_snapshot(cycle_id, anchor_order, "request-awaits-clarification")
        .expect("exact anchored prefix should read");
    assert_eq!(prefix.records.len(), 1);
    let stored_action: Vec<u8> = Connection::open(database.path())
        .unwrap()
        .query_row(
            "SELECT action FROM canonical_sources WHERE cycle_id = ?1 AND cycle_order = 1",
            params![cycle_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(prefix.records[0].action_bytes.as_deref(), Some(stored_action.as_slice()));
    assert!(store.read_prefix_snapshot(cycle_id, anchor_order, "wrong-anchor").is_err());
}

#[test]
fn unexpected_trigger_is_rejected_without_changing_head_or_source() {
    let database = DisposableDatabase::new("head-rollback");
    let service = create_service(database.path());
    let state = CycleState::start();
    let original = user_source("cycle-rollback", "source-1", &[], b"original".to_vec());
    service.append_source(state, 0, original.clone()).expect("original source should append");

    let connection = Connection::open(database.path()).expect("test connection should open");
    connection
        .execute_batch(
            "CREATE TRIGGER integration_force_source_failure
             AFTER INSERT ON canonical_sources
             WHEN NEW.record_id = 'source-2'
             BEGIN
                 SELECT RAISE(ABORT, 'forced integration source failure');
             END;",
        )
        .expect("failure trigger should be installed");
    drop(connection);

    expect_store_error(
        service.append_source(
            state,
            1,
            user_source("cycle-rollback", "source-2", &[], b"must-rollback".to_vec()),
        ),
        CanonicalStoreErrorKind::Integrity,
    );

    let connection = Connection::open(database.path()).expect("test connection should reopen");
    connection
        .execute_batch("DROP TRIGGER integration_force_source_failure;")
        .expect("failure trigger should be removed");
    drop(connection);

    let records = service.read_cycle("cycle-rollback").expect("rolled-back cycle should read");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].source(), &original);
    assert_eq!(service.replay_cycle("cycle-rollback").expect("cycle should replay"), state);
}

#[test]
fn canonical_source_rows_reject_update_and_delete() {
    let database = DisposableDatabase::new("append-only");
    let service = create_service(database.path());
    let state = CycleState::start();
    let original = user_source("cycle-append-only", "source-1", &[], b"immutable".to_vec());
    service.append_source(state, 0, original.clone()).expect("original source should append");

    let connection = Connection::open(database.path()).expect("test connection should open");
    let update_error = connection
        .execute(
            "UPDATE canonical_sources SET payload = ?1 WHERE cycle_id = ?2 AND record_id = ?3",
            params![b"changed".as_slice(), "cycle-append-only", "source-1"],
        )
        .expect_err("canonical source update should fail");
    assert!(update_error.to_string().contains("append-only"));
    let delete_error = connection
        .execute(
            "DELETE FROM canonical_sources WHERE cycle_id = ?1 AND record_id = ?2",
            params!["cycle-append-only", "source-1"],
        )
        .expect_err("canonical source delete should fail");
    assert!(delete_error.to_string().contains("append-only"));
    drop(connection);

    let records =
        service.read_cycle("cycle-append-only").expect("append-only cycle should remain readable");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].source(), &original);
}

#[test]
fn foreign_database_and_existing_create_path_are_rejected() {
    let database = DisposableDatabase::new("path-rejection");
    {
        let service = create_service(database.path());
        assert!(service.read_cycle("empty-cycle").expect("empty cycle should read").is_empty());
    }

    let Err(create_error) = SqliteCanonicalEvidenceStore::create_new(database.path()) else {
        panic!("create_new must reject an existing path");
    };
    assert_eq!(create_error.kind(), CanonicalStoreErrorKind::Storage);
    let reopened = open_service(database.path());
    assert!(reopened.read_cycle("empty-cycle").expect("existing store should survive").is_empty());
    drop(reopened);

    let foreign_path = database.sibling("foreign.sqlite3");
    let connection = Connection::open(&foreign_path).expect("foreign database should open");
    connection
        .execute_batch("CREATE TABLE unrelated_data (value TEXT NOT NULL);")
        .expect("foreign schema should be created");
    drop(connection);
    let Err(open_error) = SqliteCanonicalEvidenceStore::open_existing(&foreign_path) else {
        panic!("open_existing must reject a foreign database");
    };
    assert_eq!(open_error.kind(), CanonicalStoreErrorKind::Integrity);
}
