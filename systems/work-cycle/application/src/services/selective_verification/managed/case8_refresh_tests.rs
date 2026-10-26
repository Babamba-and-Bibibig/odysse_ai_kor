//! Fresh tests of typed no-commit handling; the closure is the execution append boundary.
//! Process creation is outside that boundary and must never be called for replay/unknown effects.
use super::*;
use crate::ports::canonical_evidence_store::*;
use crate::services::canonical_evidence_service::CanonicalEvidenceServiceError;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

struct Reader(Arc<AtomicUsize>);
impl CanonicalEvidenceStore for Reader {
    fn commit(&self, _: &CanonicalSourceCommit) -> CanonicalStoreResult<CanonicalCommitReceipt> {
        panic!("reader must not execute an append")
    }
    fn read_source(&self, _: &str, _: &str) -> CanonicalStoreResult<Option<StoredCanonicalSource>> {
        panic!("not a snapshot read")
    }
    fn read_head(&self, _: &str) -> CanonicalStoreResult<Option<CanonicalCycleHead>> {
        panic!("head alone is insufficient")
    }
    fn read_cycle(&self, cycle: &str) -> CanonicalStoreResult<Vec<StoredCanonicalSource>> {
        assert_eq!(cycle, "typed-conflict-case");
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(vec![])
    }
}
fn failure(kind: CanonicalStoreErrorKind, effect: CanonicalCommitEffect) -> AppendError {
    CanonicalEvidenceServiceError::Store(
        CanonicalStoreError::new(kind, "observed store error").with_commit_effect(effect),
    )
    .into()
}

#[test]
fn case8_confirmed_conflict_reads_current_snapshot_before_one_revalidation() {
    let reads = Arc::new(AtomicUsize::new(0));
    let service = CanonicalEvidenceService::new(Reader(reads.clone()));
    let calls = AtomicUsize::new(0);
    let result = refresh_confirmed_conflict(
        &service,
        "typed-conflict-case",
        Err(failure(CanonicalStoreErrorKind::StaleHead, CanonicalCommitEffect::ConfirmedNoCommit)),
        |fresh| {
            assert_eq!(reads.load(Ordering::SeqCst), 1);
            assert_eq!(fresh.state(), CycleState::start());
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(true)
        },
    )
    .unwrap();
    assert!(result);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn case8_unknown_commit_storage_integrity_and_replay_never_restart() {
    for (kind, effect) in [
        (CanonicalStoreErrorKind::StaleHead, CanonicalCommitEffect::Unknown),
        (CanonicalStoreErrorKind::Storage, CanonicalCommitEffect::ConfirmedNoCommit),
        (CanonicalStoreErrorKind::Integrity, CanonicalCommitEffect::ConfirmedNoCommit),
        (CanonicalStoreErrorKind::ConflictingReplay, CanonicalCommitEffect::Unknown),
    ] {
        let reads = Arc::new(AtomicUsize::new(0));
        let service = CanonicalEvidenceService::new(Reader(reads.clone()));
        assert!(
            refresh_confirmed_conflict(
                &service,
                "typed-conflict-case",
                Err(failure(kind, effect)),
                |_| panic!("must not retry unknown or non-head error")
            )
            .is_err()
        );
        assert_eq!(reads.load(Ordering::SeqCst), 0);
        assert!(
            !refresh_confirmed_conflict(&service, "typed-conflict-case", Ok(false), |_| panic!(
                "replay must not spawn"
            ))
            .unwrap()
        );
    }
}

#[test]
fn case8_second_collision_or_changed_authority_is_returned_without_looping() {
    let reads = Arc::new(AtomicUsize::new(0));
    let service = CanonicalEvidenceService::new(Reader(reads.clone()));
    let error = refresh_confirmed_conflict(
        &service,
        "typed-conflict-case",
        Err(failure(CanonicalStoreErrorKind::StaleHead, CanonicalCommitEffect::ConfirmedNoCommit)),
        |_| {
            Err(failure(
                CanonicalStoreErrorKind::StaleHead,
                CanonicalCommitEffect::ConfirmedNoCommit,
            ))
        },
    )
    .unwrap_err();
    assert!(error.confirmed_head_conflict());
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    let changed = refresh_confirmed_conflict(
        &service,
        "typed-conflict-case",
        Err(failure(CanonicalStoreErrorKind::StaleHead, CanonicalCommitEffect::ConfirmedNoCommit)),
        |_| {
            Err(AppendError::Validation(
                "current assignment changed; original actor cannot start".into(),
            ))
        },
    )
    .unwrap_err();
    assert!(!changed.confirmed_head_conflict());
    assert_eq!(reads.load(Ordering::SeqCst), 2);
}
