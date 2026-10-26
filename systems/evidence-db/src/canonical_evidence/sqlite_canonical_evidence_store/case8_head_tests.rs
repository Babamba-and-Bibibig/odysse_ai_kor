//! Fresh real SQLite CAS tests; no full job cycle or product command is executed.
use super::*;
use ody_domain::canonical_evidence::{CanonicalSourceInput, ProvenanceRef, RuntimeProvenance};
use std::sync::{
    Arc, Barrier,
    atomic::{AtomicU64, Ordering},
};

struct Database(std::path::PathBuf);
impl Database {
    fn new() -> Self {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "ody-case8-head-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
            SEQUENCE.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn file(&self) -> std::path::PathBuf {
        self.0.join("evidence.sqlite3")
    }
}
impl Drop for Database {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
fn command(id: &str) -> CanonicalSourceCommit {
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.into(),
            cycle_id: "case8-head".into(),
            source_ref: format!("observed:{id}"),
            stage: CanonicalStage::UserRequest,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: "observed".into(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::Unavailable,
                ProvenanceRef::Unavailable,
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec![],
        },
        format!("original input {id}").into_bytes(),
    )
    .unwrap();
    CanonicalSourceCommit::evidence_only(0, CycleState::start(), source).unwrap()
}

#[test]
fn case8_sqlite_competing_head_proves_no_commit_and_names_both_heads() {
    let db = Database::new();
    let first = SqliteCanonicalEvidenceStore::create_new(db.file()).unwrap();
    let second = SqliteCanonicalEvidenceStore::open_existing(db.file()).unwrap();
    let left = command("request-a");
    let right = command("request-b");
    let barrier = Arc::new(Barrier::new(2));
    let other = barrier.clone();
    let thread = std::thread::spawn(move || {
        other.wait();
        second.commit(&right)
    });
    barrier.wait();
    let a = first.commit(&left);
    let b = thread.join().unwrap();
    assert_ne!(a.is_ok(), b.is_ok());
    let error = a.err().or_else(|| b.err()).unwrap();
    assert_eq!(error.kind(), CanonicalStoreErrorKind::StaleHead);
    assert_eq!(error.commit_effect(), CanonicalCommitEffect::ConfirmedNoCommit);
    assert!(error.detail().contains("expected_order=0"));
    assert!(error.detail().contains("observed_order=1"));
    assert!(error.detail().contains("source=request-"));
    assert_eq!(first.read_cycle("case8-head").unwrap().len(), 1);
}

#[test]
fn case8_sqlite_same_claim_has_exactly_one_new_commit_and_preserves_bytes() {
    let db = Database::new();
    let first = SqliteCanonicalEvidenceStore::create_new(db.file()).unwrap();
    let second = SqliteCanonicalEvidenceStore::open_existing(db.file()).unwrap();
    let claim = command("same-claim");
    let duplicate = command("same-claim");
    let expected = claim.source().payload().to_vec();
    let barrier = Arc::new(Barrier::new(2));
    let other = barrier.clone();
    let thread = std::thread::spawn(move || {
        other.wait();
        second.commit(&duplicate).unwrap().disposition()
    });
    barrier.wait();
    let a = first.commit(&claim).unwrap().disposition();
    let b = thread.join().unwrap();
    assert_eq!([a, b].iter().filter(|d| **d == CommitDisposition::Appended).count(), 1);
    assert_eq!([a, b].iter().filter(|d| **d == CommitDisposition::AlreadyPresent).count(), 1);
    let rows = first.read_cycle("case8-head").unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].source().payload() == expected);
}
