use ody_application::ports::canonical_evidence_store::{CanonicalCommitEffect, CanonicalStoreErrorKind};
use ody_application::services::canonical_evidence_service::{CanonicalEvidenceService, CanonicalEvidenceServiceError};
use ody_domain::canonical_cycle::{CanonicalStage, CycleState};
use ody_domain::canonical_evidence::{CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind, ProvenanceRef, RuntimeProvenance};
use ody_evidence_db::canonical_evidence::sqlite_canonical_evidence_store::SqliteCanonicalEvidenceStore;
use rusqlite::Connection;
use std::{fs, time::{SystemTime, UNIX_EPOCH}};

#[test]
fn release_locked_commit_preserves_existing_head_and_retry_uses_next_order() {
    let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "ody-release-commit-{}-{}", std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let path = root.join("evidence.sqlite3");
    let store = SqliteCanonicalEvidenceStore::create_new(&path).unwrap();
    let service = CanonicalEvidenceService::new(store);
    let input = |record: &str, bytes: Vec<u8>| CanonicalSourceEnvelope::new(CanonicalSourceInput {
        record_id: record.to_owned(), cycle_id: "release-commit".into(), source_ref: record.to_owned(),
        stage: CanonicalStage::UserRequest, role: CanonicalRole::User,
        kind: CanonicalSourceKind::UserBoundary, captured_at: "release-test".into(),
        runtime: RuntimeProvenance::new(
            ProvenanceRef::known("runtime_session_ref", "release-session").unwrap(),
            ProvenanceRef::Unavailable,
            ProvenanceRef::known("logical_agent_id", "release-input").unwrap(),
            ProvenanceRef::Unavailable, ProvenanceRef::NotApplicable),
        related_source_record_ids: vec![],
    }, bytes).unwrap();
    let first = input("receipt-a", vec![0, 255, 17, 9]);
    let second = input("receipt-b", vec![9, 0, 128, 3]);
    let state = CycleState::start();
    service.append_source(state, 0, first.clone()).unwrap();
    let reader = Connection::open(&path).unwrap();
    reader.execute_batch("BEGIN; SELECT record_id FROM canonical_sources;").unwrap();
    match service.append_source(state, 1, second.clone()) {
        Err(CanonicalEvidenceServiceError::Store(error)) => {
            assert_eq!(error.kind(), CanonicalStoreErrorKind::Storage);
            assert_eq!(error.commit_effect(), CanonicalCommitEffect::ConfirmedNoCommit);
        }
        other => panic!("예상하지 못한 커밋 결과: {other:?}"),
    }
    reader.execute_batch("ROLLBACK;").unwrap();
    drop(reader);
    let saved = service.read_cycle("release-commit").unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].source(), &first);
    let committed = service.append_source(state, 1, second.clone()).unwrap();
    assert_eq!(committed.order().get(), 2);
    let saved = service.read_cycle("release-commit").unwrap();
    assert_eq!(saved.len(), 2);
    assert_eq!(saved[0].source(), &first);
    assert_eq!(saved[1].source(), &second);
    drop(service);
    fs::remove_dir_all(root).unwrap();
}
