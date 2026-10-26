//! Fresh Case6 checks derived from the atomic append and input-preservation contracts.
use super::*;
use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

type PhaseObserver = Box<dyn FnMut(&str, &Connection)>;
thread_local! {
    static OBSERVER: RefCell<Option<PhaseObserver>> = RefCell::new(None);
    static AFTER_PREPARATION: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
}

pub(crate) fn after_preparation() {
    let callback = AFTER_PREPARATION.with(|slot| slot.borrow_mut().take());
    if let Some(callback) = callback {
        callback();
    }
}

pub(crate) fn observe_phase(name: &str, connection: &Connection) {
    // Take the observer out while invoking it: a second store may be used by the callback.
    let observer = OBSERVER.with(|slot| slot.borrow_mut().take());
    if let Some(mut observer) = observer {
        observer(name, connection);
        OBSERVER.with(|slot| *slot.borrow_mut() = Some(observer));
    }
}

struct Observation;
impl Observation {
    fn start(observer: impl FnMut(&str, &Connection) + 'static) -> Self {
        OBSERVER.with(|slot| {
            assert!(slot.borrow().is_none());
            *slot.borrow_mut() = Some(Box::new(observer));
        });
        Self
    }
}
impl Drop for Observation {
    fn drop(&mut self) {
        OBSERVER.with(|slot| *slot.borrow_mut() = None);
        AFTER_PREPARATION.with(|slot| *slot.borrow_mut() = None);
    }
}

fn intervene(callback: impl FnOnce() + 'static) -> Observation {
    AFTER_PREPARATION.with(|slot| *slot.borrow_mut() = Some(Box::new(callback)));
    Observation
}

#[test]
fn case6_exact_replay_conflicting_replay_and_stale_order() {
    let file = Database::new();
    let store = SqliteCanonicalEvidenceStore::create_new(&file.0).unwrap();
    let first = request("case6", "first", 0, b"original\0bytes\xff");
    let appended = store.commit(&first).unwrap();
    store.commit(&request("case6", "second", 1, b"later input")).unwrap();
    let replay = store.commit(&first).unwrap();
    assert_eq!(replay.disposition(), CommitDisposition::AlreadyPresent);
    assert_eq!(replay.order(), appended.order());
    assert_eq!(
        store.commit(&request("case6", "first", 0, b"different")).unwrap_err().kind(),
        CanonicalStoreErrorKind::ConflictingReplay
    );
    let stale = store.commit(&request("case6", "stale", 1, b"not appended")).unwrap_err();
    assert_eq!(stale.kind(), CanonicalStoreErrorKind::StaleHead);
    assert_eq!(stale.commit_effect(), CanonicalCommitEffect::ConfirmedNoCommit);
    assert_eq!(store.read_cycle("case6").unwrap().len(), 2);
    assert_eq!(
        store.read_source("case6", "first").unwrap().unwrap().source().payload(),
        first.source().payload()
    );
}

#[test]
fn case6_concurrent_head_is_rejected_without_replaying_the_write() {
    let file = Database::new();
    let store = SqliteCanonicalEvidenceStore::create_new(&file.0).unwrap();
    let peer = SqliteCanonicalEvidenceStore::open_existing(&file.0).unwrap();
    let observation = intervene(move || {
        peer.commit(&request("case6", "winner", 0, b"concurrent input")).unwrap();
    });
    let error =
        store.commit(&request("case6", "loser", 0, b"preserve for explicit review")).unwrap_err();
    drop(observation);
    assert_eq!(error.kind(), CanonicalStoreErrorKind::StaleHead);
    assert_eq!(error.commit_effect(), CanonicalCommitEffect::ConfirmedNoCommit);
    assert!(store.read_source("case6", "loser").unwrap().is_none());
    assert_eq!(store.read_cycle("case6").unwrap().len(), 1);
}

#[test]
fn case6_user_input_can_commit_while_other_request_validates_history() {
    let file = Database::new();
    let store = SqliteCanonicalEvidenceStore::create_new(&file.0).unwrap();
    let peer = SqliteCanonicalEvidenceStore::open_existing(&file.0).unwrap();
    let saved = std::rc::Rc::new(std::cell::Cell::new(false));
    let observed = saved.clone();
    let observation = Observation::start(move |phase, _| {
        if phase == "decode_and_validate_cycle" && !observed.get() {
            peer.commit(&request(
                "case6",
                "arriving-user-input",
                0,
                "지금 질문한 원문을 그대로 보존하세요".as_bytes(),
            ))
            .unwrap();
            observed.set(true);
        }
    });
    let stale = store
        .commit(&request("case6", "earlier-preparation", 0, b"must be reviewed again"))
        .unwrap_err();
    drop(observation);
    assert!(saved.get());
    assert_eq!(stale.kind(), CanonicalStoreErrorKind::StaleHead);
    assert_eq!(stale.commit_effect(), CanonicalCommitEffect::ConfirmedNoCommit);
    let rows = store.read_cycle("case6").unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].source().payload(), "지금 질문한 원문을 그대로 보존하세요".as_bytes());
}

#[test]
fn case6_concurrent_identical_and_conflicting_record_are_distinguished() {
    for identical in [true, false] {
        let file = Database::new();
        let store = SqliteCanonicalEvidenceStore::create_new(&file.0).unwrap();
        let peer = SqliteCanonicalEvidenceStore::open_existing(&file.0).unwrap();
        let observation = intervene(move || {
            let bytes: &[u8] = if identical { b"same event" } else { b"different event" };
            peer.commit(&request("case6", "shared", 0, bytes)).unwrap();
        });
        let result = store.commit(&request("case6", "shared", 0, b"same event"));
        drop(observation);
        if identical {
            assert_eq!(result.unwrap().disposition(), CommitDisposition::AlreadyPresent);
        } else {
            assert_eq!(result.unwrap_err().kind(), CanonicalStoreErrorKind::ConflictingReplay);
        }
        assert_eq!(store.read_cycle("case6").unwrap().len(), 1);
    }
}

#[test]
fn case6_same_head_changed_bytes_cannot_reuse_validation() {
    for coherent in [true, false] {
        let file = Database::new();
        let store = SqliteCanonicalEvidenceStore::create_new(&file.0).unwrap();
        store.commit(&request("case6", "seed", 0, b"old source")).unwrap();
        let path = file.0.clone();
        let observation = intervene(move || {
            let connection = Connection::open(path).unwrap();
            connection
                .execute_batch("BEGIN IMMEDIATE; DROP TRIGGER canonical_sources_no_update;")
                .unwrap();
            let changed = request("case6", "seed", 0, b"rewritten source");
            if coherent {
                connection.execute("UPDATE canonical_sources SET payload=?1, payload_hash=?2, envelope_hash=?3 WHERE record_id='seed'",
                    params![changed.source().payload(), changed.source().payload_hash().as_bytes().as_slice(), changed.source().envelope_hash().as_bytes().as_slice()]).unwrap();
            } else {
                connection
                    .execute(
                        "UPDATE canonical_sources SET payload=?1 WHERE record_id='seed'",
                        [changed.source().payload()],
                    )
                    .unwrap();
            }
            connection.execute_batch(CANONICAL_SOURCES_NO_UPDATE_SCHEMA_V1).unwrap();
            connection.execute_batch("COMMIT").unwrap();
        });
        let error =
            store.commit(&request("case6", "must-not-append", 1, b"new input")).unwrap_err();
        drop(observation);
        assert_eq!(
            error.kind(),
            if coherent {
                CanonicalStoreErrorKind::StaleHead
            } else {
                CanonicalStoreErrorKind::Integrity
            }
        );
        assert!(store.read_source("case6", "must-not-append").unwrap().is_none());
        assert_eq!(store.read_head("case6").unwrap().unwrap().last_order().get(), 1);
    }
}

#[test]
fn case6_connection_mutex_is_released_during_preparation() {
    let file = Database::new();
    let store = std::sync::Arc::new(SqliteCanonicalEvidenceStore::create_new(&file.0).unwrap());
    let peer = store.clone();
    let observation = intervene(move || {
        // try_lock makes an accidental mutex retention fail immediately rather than hang.
        assert!(peer.connection.try_lock().is_ok());
        std::thread::spawn(move || {
            peer.commit(&request("case6", "same-store-winner", 0, b"prompt"))
        })
        .join()
        .unwrap()
        .unwrap();
    });
    assert_eq!(
        store.commit(&request("case6", "later", 0, b"candidate")).unwrap_err().kind(),
        CanonicalStoreErrorKind::StaleHead
    );
    drop(observation);
}

#[test]
fn case6_missing_reference_and_altered_schema_do_not_append() {
    let file = Database::new();
    let store = SqliteCanonicalEvidenceStore::create_new(&file.0).unwrap();
    let sample = request("case6", "source", 0, b"source");
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "missing-reference".into(),
            cycle_id: "case6".into(),
            source_ref: "case6:missing".into(),
            stage: CanonicalStage::UserRequest,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: sample.source().captured_at().into(),
            runtime: sample.source().runtime().clone(),
            related_source_record_ids: vec!["not-recorded".into()],
        },
        b"must not silently drop the reference".to_vec(),
    )
    .unwrap();
    let command = CanonicalSourceCommit::evidence_only(0, CycleState::start(), source).unwrap();
    assert_eq!(
        store.commit(&command).unwrap_err().kind(),
        CanonicalStoreErrorKind::MissingRelatedSource
    );
    let path = file.0.clone();
    let observation = intervene(move || {
        Connection::open(path)
            .unwrap()
            .execute_batch("DROP TRIGGER canonical_sources_no_update")
            .unwrap();
    });
    assert_eq!(store.commit(&sample).unwrap_err().kind(), CanonicalStoreErrorKind::Integrity);
    drop(observation);
    assert!(store.read_head("case6").unwrap().is_none());
}

#[test]
fn case6_failed_insert_rolls_back_head_and_retains_unknown_effect_contract() {
    let file = Database::new();
    let store = SqliteCanonicalEvidenceStore::create_new(&file.0).unwrap();
    store.connection().unwrap().execute_batch("CREATE TEMP TRIGGER case6_insert_failure BEFORE INSERT ON main.canonical_sources BEGIN SELECT RAISE(ABORT, 'case6 injected insert failure'); END;").unwrap();
    let error = store.commit(&request("case6", "failed", 0, b"input")).unwrap_err();
    assert_eq!(error.kind(), CanonicalStoreErrorKind::Storage);
    assert_eq!(error.commit_effect(), CanonicalCommitEffect::Unknown);
    assert!(store.read_head("case6").unwrap().is_none());
    assert!(store.read_source("case6", "failed").unwrap().is_none());
}

#[test]
fn case6_failed_commit_requires_rollback_and_exact_readback() {
    let file = Database::new();
    let store = SqliteCanonicalEvidenceStore::create_new(&file.0).unwrap();
    let reader = Connection::open(&file.0).unwrap();
    reader.execute_batch("BEGIN; SELECT count(*) FROM canonical_sources;").unwrap();
    let error = store.commit(&request("case6", "blocked-commit", 0, b"input")).unwrap_err();
    reader.execute_batch("ROLLBACK").unwrap();
    assert_eq!(error.kind(), CanonicalStoreErrorKind::Storage);
    assert_eq!(error.commit_effect(), CanonicalCommitEffect::ConfirmedNoCommit);
    assert!(store.read_head("case6").unwrap().is_none());
    assert!(store.read_source("case6", "blocked-commit").unwrap().is_none());
}

#[test]
fn case6_post_commit_read_failure_does_not_repeat_append_or_claim_no_commit() {
    use ody_application::services::canonical_evidence_service::CanonicalEvidenceService;
    struct UnavailableReadback {
        inner: SqliteCanonicalEvidenceStore,
        calls: std::sync::Arc<AtomicU64>,
        reads: std::sync::Arc<AtomicU64>,
    }
    impl CanonicalEvidenceStore for UnavailableReadback {
        fn commit(
            &self,
            command: &CanonicalSourceCommit,
        ) -> CanonicalStoreResult<CanonicalCommitReceipt> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.commit(command)
        }
        fn read_source(
            &self,
            _: &str,
            _: &str,
        ) -> CanonicalStoreResult<Option<StoredCanonicalSource>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            Err(storage_error("case6 post-commit read unavailable"))
        }
        fn read_cycle(&self, cycle: &str) -> CanonicalStoreResult<Vec<StoredCanonicalSource>> {
            self.inner.read_cycle(cycle)
        }
        fn read_head(&self, cycle: &str) -> CanonicalStoreResult<Option<CanonicalCycleHead>> {
            self.inner.read_head(cycle)
        }
    }
    let file = Database::new();
    let calls = std::sync::Arc::new(AtomicU64::new(0));
    let reads = std::sync::Arc::new(AtomicU64::new(0));
    let service = CanonicalEvidenceService::new(UnavailableReadback {
        inner: SqliteCanonicalEvidenceStore::create_new(&file.0).unwrap(),
        calls: calls.clone(),
        reads: reads.clone(),
    });
    let command = request("case6", "committed", 0, b"durable original input");
    let error =
        service.append_source(CycleState::start(), 0, command.source().clone()).unwrap_err();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    assert!(format!("{error:?}").contains("Unknown"));
    let store = SqliteCanonicalEvidenceStore::open_read_only(&file.0).unwrap();
    assert_eq!(
        store.read_source("case6", "committed").unwrap().unwrap().source().payload(),
        command.source().payload()
    );
}

#[test]
fn case6_large_history_lock_measurement() {
    let file = Database::new();
    let store = SqliteCanonicalEvidenceStore::create_new(&file.0).unwrap();
    let payload = vec![b'x'; 76_933];
    {
        let mut connection = store.connection().unwrap();
        let transaction = connection.transaction().unwrap();
        let mut head = None;
        for index in 0..142_u64 {
            let command = request("case6-large", &format!("input-{index}"), index, &payload);
            let order = NonZeroU64::new(index + 1).unwrap();
            write_head(&transaction, &command, head, order).unwrap();
            insert_source(&transaction, &command, order).unwrap();
            head = Some(CanonicalCycleHead::new(order, command.after_state()));
        }
        transaction.commit().unwrap();
    }
    assert_eq!(store.read_cycle("case6-large").unwrap().len(), 142);
    let (observation, metrics) = measure(&file);
    let started = Instant::now();
    store.commit(&request("case6-large", "new-user-input", 142, b"new actual prompt")).unwrap();
    let elapsed = started.elapsed().as_micros();
    drop(observation);
    eprintln!(
        "CASE6_MEASURE synthetic_142 payload_bytes={} total_us={elapsed} metrics={:?}",
        payload.len() * 142,
        metrics.borrow()
    );
    assert_eq!(
        store.read_source("case6-large", "new-user-input").unwrap().unwrap().source().payload(),
        b"new actual prompt"
    );
}

static FILE_NUMBER: AtomicU64 = AtomicU64::new(0);
struct Database(PathBuf);
impl Database {
    fn new() -> Self {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../.xavi/validation/20261025-case6-commit/runtime");
        std::fs::create_dir_all(&root).unwrap();
        Self(root.join(format!(
            "{}-{}.sqlite3",
            std::process::id(),
            FILE_NUMBER.fetch_add(1, Ordering::Relaxed)
        )))
    }
}
impl Drop for Database {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let _ = std::fs::remove_dir_all(format!("{}.lock-diagnostics", self.0.display()));
    }
}

fn request(cycle: &str, id: &str, order: u64, bytes: &[u8]) -> CanonicalSourceCommit {
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.into(),
            cycle_id: cycle.into(),
            source_ref: format!("case6:{id}"),
            stage: CanonicalStage::UserRequest,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: "2026-10-25T00:00:00Z".into(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", "case6-session").unwrap(),
                ProvenanceRef::known("runtime_turn_ref", id).unwrap(),
                ProvenanceRef::known("logical_agent_id", "xavi-user").unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: Vec::new(),
        },
        bytes.to_vec(),
    )
    .unwrap();
    CanonicalSourceCommit::evidence_only(order, CycleState::start(), source).unwrap()
}

#[test]
fn case6_validation_releases_writer_before_expensive_work() {
    let file = Database::new();
    let store = SqliteCanonicalEvidenceStore::create_new(&file.0).unwrap();
    let peer = Connection::open(&file.0).unwrap();
    peer.busy_timeout(Duration::ZERO).unwrap();
    let observed = std::rc::Rc::new(std::cell::Cell::new(0));
    let count = observed.clone();
    let observation = Observation::start(move |phase, connection| {
        if phase == "decode_and_validate_cycle" {
            count.set(count.get() + 1);
            assert!(
                connection.is_autocommit(),
                "history validation still owns a SQLite transaction"
            );
            peer.execute_batch("BEGIN IMMEDIATE; ROLLBACK")
                .expect("another writer must enter during history validation");
        }
    });
    let started = Instant::now();
    store.commit(&request("case6", "user-request", 0, b"preserve the actual user input")).unwrap();
    drop(observation);
    assert!(observed.get() > 0, "the actual validation phase must be observed");
    eprintln!("case6 simple append total_us={}", started.elapsed().as_micros());
}

fn incident_prefix(order: u64) -> Database {
    let original =
        std::env::var("ODY_CASE6_INCIDENT_DB").expect("supply the read-only incident snapshot");
    let file = Database::new();
    std::fs::copy(original, &file.0).unwrap();
    let connection = Connection::open(&file.0).unwrap();
    connection.execute_batch("BEGIN IMMEDIATE; DROP TRIGGER canonical_sources_no_delete; DROP TRIGGER cycle_heads_step_only;").unwrap();
    connection.execute("DELETE FROM canonical_sources WHERE cycle_order > ?1", [order]).unwrap();
    connection.execute("UPDATE cycle_heads SET last_order = ?1, state_hash = (SELECT after_state_hash FROM canonical_sources WHERE cycle_order = ?1)", [order]).unwrap();
    connection.execute_batch(CANONICAL_SOURCES_NO_DELETE_SCHEMA_V1).unwrap();
    connection.execute_batch(CYCLE_HEADS_STEP_ONLY_SCHEMA_V1).unwrap();
    connection.execute_batch("COMMIT").unwrap();
    file
}

#[test]
#[ignore = "diagnoses current interpretation of the original incident without changing it"]
fn case6_incident_locate_original_lineage_failure() {
    let path = std::env::var("ODY_CASE6_INCIDENT_DB").unwrap();
    let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let cycle = read_cycle_ids_from(&connection).unwrap().pop().unwrap();
    let snapshot = capture_cycle_from(&connection, &cycle).unwrap();
    let records = snapshot
        .rows
        .into_iter()
        .map(stored_source_from_raw)
        .collect::<CanonicalStoreResult<Vec<_>>>()
        .unwrap();
    for (index, record) in records.iter().enumerate() {
        if let Err(error) = record.validate_direct_lineage(&records[..index]) {
            eprintln!(
                "CASE6_ORIGINAL_LINEAGE order={} id={} related={:?} error={error}",
                record.order(),
                record.source().record_id(),
                record.source().related_source_record_ids()
            );
            eprintln!("pre_authority={:?}", ody_application::services::delegated_lifecycle_service::initial_review::validate_pre_authority(record.source(), &records[..index], true));
            let parent = records
                .iter()
                .find(|r| {
                    record.source().related_source_record_ids().first()
                        == Some(&r.source().record_id().to_owned())
                })
                .unwrap();
            match ody_domain::canonical_delegation::CompleteDelegatedInjection::decode(parent.source().payload()) {
                Ok(injection) => eprintln!("injection_decode=ok exact_reencode={} source_session={} source_turn={} source_parent={} revision_refs={:?}", injection.encode() == parent.source().payload(), parent.source().runtime().runtime_session_ref().value() == Some(injection.expected_runtime_session_id()), parent.source().runtime().runtime_turn_ref().value() == Some(injection.expected_runtime_turn_id()), parent.source().runtime().logical_agent_id().value() == Some(injection.expected_logical_parent_id()), ody_application::services::delegated_lifecycle_service::initial_review::revision_refs(parent.source(), &injection)),
                Err(error) => eprintln!("injection_decode_error={error}"),
            }
            return;
        }
    }
    panic!("expected the original failure to be localized");
}

#[derive(Default, Debug)]
struct Measurements {
    acquired: Option<Instant>,
    lock_us: u128,
    validations: usize,
    locked_validations: usize,
    peer_busy: usize,
}

fn measure(file: &Database) -> (Observation, std::rc::Rc<RefCell<Measurements>>) {
    let peer = Connection::open(&file.0).unwrap();
    peer.busy_timeout(Duration::ZERO).unwrap();
    let result = std::rc::Rc::new(RefCell::new(Measurements::default()));
    let measurements = result.clone();
    let observer = Observation::start(move |phase, connection| {
        let mut data = measurements.borrow_mut();
        match phase {
            "case6_write_acquired" => data.acquired = Some(Instant::now()),
            "case6_write_released" => data.lock_us = data.acquired.unwrap().elapsed().as_micros(),
            "decode_and_validate_cycle" => {
                data.validations += 1;
                data.locked_validations += usize::from(!connection.is_autocommit());
                match peer.execute_batch("BEGIN IMMEDIATE") {
                    Ok(()) => peer.execute_batch("ROLLBACK").unwrap(),
                    Err(rusqlite::Error::SqliteFailure(error, _))
                        if error.code == rusqlite::ErrorCode::DatabaseBusy =>
                    {
                        data.peer_busy += 1
                    }
                    Err(error) => panic!("unexpected peer failure: {error}"),
                }
            }
            _ => {}
        }
    });
    (observer, result)
}

#[test]
#[ignore = "requires the preserved real incident database; run explicitly with ODY_CASE6_INCIDENT_DB"]
fn case6_incident_reservation_uses_actual_producer() {
    use ody_application::services::canonical_evidence_service::{
        CanonicalCycleSnapshot, CanonicalEvidenceService,
    };
    use ody_application::services::selective_verification::managed::execution;
    let file = incident_prefix(103);
    let store = SqliteCanonicalEvidenceStore::open_existing(&file.0).unwrap();
    let cycle = store.read_cycle_ids().unwrap().pop().unwrap();
    let snapshot = CanonicalCycleSnapshot::replay(store.read_cycle(&cycle).unwrap()).unwrap();
    let original = Connection::open_with_flags(
        std::env::var("ODY_CASE6_INCIDENT_DB").unwrap(),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let raw = original
        .query_row(
            &READ_CYCLE_SQL.replace("WHERE cycle_id = ?1", "WHERE cycle_order = ?1"),
            [104],
            raw_source_from_row,
        )
        .unwrap();
    let recorded = stored_source_from_raw(raw).unwrap();
    let receipt = execution::decode(&recorded).unwrap();
    let records = snapshot.records();
    let owner =
        records.iter().find(|r| r.source().record_id() == receipt.injection_record_id).unwrap();
    let binding =
        records.iter().find(|r| r.source().record_id() == receipt.binding_record_id).unwrap();
    let service = CanonicalEvidenceService::new(store);
    let (observation, metrics) = measure(&file);
    let started = Instant::now();
    assert!(
        execution::append(
            &service,
            records,
            snapshot.state(),
            owner,
            binding,
            &receipt.check_id,
            receipt.event,
            recorded.source().captured_at()
        )
        .unwrap()
    );
    let total = started.elapsed().as_micros();
    drop(observation);
    let readback = SqliteCanonicalEvidenceStore::open_read_only(&file.0)
        .unwrap()
        .read_source(&cycle, recorded.source().record_id())
        .unwrap()
        .unwrap();
    assert_eq!(
        readback, recorded,
        "actual producer must preserve the original reservation exactly"
    );
    eprintln!("CASE6_MEASURE reservation total_us={total} metrics={:?}", metrics.borrow());
}

#[test]
#[ignore = "requires the preserved real incident database; run explicitly with ODY_CASE6_INCIDENT_DB"]
fn case6_incident_user_input_preserves_exact_bytes() {
    use ody_application::services::canonical_evidence_service::CanonicalEvidenceService;
    use ody_application::services::control_boundary_service::ControlBoundaryService;
    let file = incident_prefix(141);
    let store = SqliteCanonicalEvidenceStore::open_existing(&file.0).unwrap();
    let cycle = store.read_cycle_ids().unwrap().pop().unwrap();
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(
        &store.read_cycle(&cycle).unwrap(),
    )
    .unwrap();
    let original = Connection::open_with_flags(
        std::env::var("ODY_CASE6_INCIDENT_DB").unwrap(),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let raw = original
        .query_row(
            &READ_CYCLE_SQL.replace("WHERE cycle_id = ?1", "WHERE cycle_order = ?1"),
            [142],
            raw_source_from_row,
        )
        .unwrap();
    let recorded = stored_source_from_raw(raw).unwrap();
    let service = ControlBoundaryService::new(CanonicalEvidenceService::new(store));
    let (observation, metrics) = measure(&file);
    let started = Instant::now();
    let receipt = service.append_user_continuation(&cycle, recorded.source(), &authority).unwrap();
    let total = started.elapsed().as_micros();
    drop(observation);
    assert_eq!(receipt.disposition(), CommitDisposition::Appended);
    let readback = SqliteCanonicalEvidenceStore::open_read_only(&file.0)
        .unwrap()
        .read_source(&cycle, recorded.source().record_id())
        .unwrap()
        .unwrap();
    assert_eq!(readback, recorded, "actual prompt, metadata and authority must be preserved");
    eprintln!("CASE6_MEASURE user_input total_us={total} metrics={:?}", metrics.borrow());
}
