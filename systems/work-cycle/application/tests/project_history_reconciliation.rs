//! Focused application reconciliation tests over an exact in-memory store.

use std::sync::{Arc, Mutex};

use ody_application::ports::project_history_store::{
    FirstAdmissionCommitDisposition, FirstAdmissionCommitReceipt, LifecycleCommitDisposition,
    LifecycleCommitReceipt, ProjectHistoryReader, ProjectHistoryStore, ProjectHistoryStoreError,
    ProjectHistoryStoreErrorKind, ProjectHistoryStoreResult,
};
use ody_application::services::first_admission_service::{
    FirstAdmissionInputV1, FirstAdmissionService,
};
use ody_application::services::project_history_publication_service::{
    ProjectHistoryPublicationError, ProjectHistoryPublicationService,
    Stage9PublicationCommitInputV1,
};
use ody_application::services::project_history_reconciliation_service::{
    DetectedCrossSessionContinuationInputV1, ProjectHistoryReconciliationError,
    ProjectHistoryReconciliationService, SameSessionNextCycleInputV1,
};
use ody_application::services::project_history_terminal_service::{
    ProjectHistoryTerminalService,
    TerminalBoundInputV1, TerminalPreparedInputV1,
};
use ody_domain::canonical_evidence::Sha256Digest;
use ody_domain::project_history::{
    CANONICAL_EVIDENCE_APPLICATION_ID_V1, CANONICAL_EVIDENCE_USER_VERSION_V1, CanonicalAnchorV1,
    CanonicalDatabaseIdentityV1, ContinuationDetectionModeV1, FirstAdmissionBundleV1,
    FirstAdmissionStoredV1, LifecycleDispositionV1, LifecycleEventKindV1, LifecycleEventV1,
    LifecyclePhaseV1, LifecycleStageV1, OrdinaryLifecycleBoundaryV1,
    OrdinaryLifecycleObservationV1, OrdinaryStageRowObservationV1, ProjectHistoryLifecycleError,
    ProjectHistoryLifecycleV1, SegmentEntryInputV1, Stage9ArtifactSetV1,
    Stage9PublicationInputIdentityV1, Stage9PublicationInputV1, StageAttemptV1,
    open_first_admission_stored_v1,
};

const CAPTURED_AT: &str = "2026-08-01T12:00:00+09:00";
const FINAL_TEXT: &str = "exact frozen final text";

#[derive(Default)]
struct MemoryState {
    bundle: Option<FirstAdmissionBundleV1>,
    lifecycle: Option<ProjectHistoryLifecycleV1>,
    lifecycle_calls: usize,
    lifecycle_appends: usize,
    fail_once: Option<LifecycleEventKindV1>,
    stale_receipt_once: bool,
}

#[derive(Clone, Default)]
struct MemoryStore(Arc<Mutex<MemoryState>>);

impl MemoryStore {
    fn lifecycle(&self) -> ProjectHistoryLifecycleV1 {
        self.0.lock().unwrap().lifecycle.clone().unwrap()
    }

    fn counts(&self) -> (usize, usize) {
        let state = self.0.lock().unwrap();
        (state.lifecycle_calls, state.lifecycle_appends)
    }

    fn fail_once_on(&self, kind: LifecycleEventKindV1) {
        self.0.lock().unwrap().fail_once = Some(kind);
    }

    fn return_stale_receipt_once(&self) {
        self.0.lock().unwrap().stale_receipt_once = true;
    }
}

impl ProjectHistoryReader for MemoryStore {
    fn read_project_ids(&self) -> ProjectHistoryStoreResult<Vec<String>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .bundle
            .as_ref()
            .map(|bundle| vec![bundle.project_id().to_owned()])
            .unwrap_or_default())
    }

    fn read_first_admission(
        &self,
        project_id: &str,
    ) -> ProjectHistoryStoreResult<FirstAdmissionStoredV1> {
        let state = self.0.lock().unwrap();
        let Some(bundle) = state.bundle.as_ref() else {
            return open_first_admission_stored_v1(project_id, &[], &[], None).map_err(integrity);
        };
        if bundle.project_id() != project_id {
            return Err(integrity("unknown project"));
        }
        let storage = bundle.storage_bytes();
        open_first_admission_stored_v1(
            project_id,
            &storage.event_envelopes(),
            bundle.projections().rows(),
            Some(storage.project_head()),
        )
        .map_err(integrity)
    }

    fn read_lifecycle(
        &self,
        project_id: &str,
    ) -> ProjectHistoryStoreResult<ProjectHistoryLifecycleV1> {
        self.0
            .lock()
            .unwrap()
            .lifecycle
            .clone()
            .filter(|value| value.first_admission().project_id() == project_id)
            .ok_or_else(|| integrity("unknown project lifecycle"))
    }
}

impl ProjectHistoryStore for MemoryStore {
    fn commit_first_admission(
        &self,
        bundle: &FirstAdmissionBundleV1,
    ) -> ProjectHistoryStoreResult<FirstAdmissionCommitReceipt> {
        let mut state = self.0.lock().unwrap();
        let disposition = match state.bundle.as_ref() {
            None => {
                state.bundle = Some(bundle.clone());
                state.lifecycle = Some(
                    ProjectHistoryLifecycleV1::from_first_admission(bundle)
                        .map_err(|error| domain_store(&error))?,
                );
                FirstAdmissionCommitDisposition::Appended
            }
            Some(stored) if stored == bundle => FirstAdmissionCommitDisposition::AlreadyPresent,
            Some(_) => {
                return Err(ProjectHistoryStoreError::new(
                    ProjectHistoryStoreErrorKind::ConflictingReplay,
                    "different first-admission bundle",
                ));
            }
        };
        Ok(FirstAdmissionCommitReceipt::new(disposition, state.bundle.clone().unwrap()))
    }

    fn commit_lifecycle_event(
        &self,
        event: &LifecycleEventV1,
    ) -> ProjectHistoryStoreResult<LifecycleCommitReceipt> {
        let mut state = self.0.lock().unwrap();
        state.lifecycle_calls += 1;
        if state.fail_once == Some(event.kind()) {
            state.fail_once = None;
            return Err(ProjectHistoryStoreError::new(
                ProjectHistoryStoreErrorKind::Storage,
                "injected interruption",
            ));
        }
        let before = state
            .lifecycle
            .as_ref()
            .ok_or_else(|| integrity("first admission is missing"))?
            .clone();
        let applied = before.apply(event).map_err(|error| domain_store(&error))?;
        let disposition = match applied.disposition() {
            LifecycleDispositionV1::Applied => {
                state.lifecycle_appends += 1;
                LifecycleCommitDisposition::Appended
            }
            LifecycleDispositionV1::AlreadyPresent => LifecycleCommitDisposition::AlreadyPresent,
            LifecycleDispositionV1::NoMutation => unreachable!("event apply cannot be no-mutation"),
        };
        let lifecycle = applied.into_lifecycle();
        let stored = lifecycle
            .events()
            .iter()
            .find(|stored| stored.event_id() == event.event_id())
            .cloned()
            .ok_or_else(|| integrity("stored event is missing"))?;
        let receipt_lifecycle = if state.stale_receipt_once {
            state.stale_receipt_once = false;
            before
        } else {
            lifecycle.clone()
        };
        state.lifecycle = Some(lifecycle.clone());
        Ok(LifecycleCommitReceipt::new(disposition, stored, receipt_lifecycle))
    }
}

fn integrity(error: impl std::fmt::Debug) -> ProjectHistoryStoreError {
    ProjectHistoryStoreError::new(ProjectHistoryStoreErrorKind::Integrity, format!("{error:?}"))
}

fn domain_store(error: &ProjectHistoryLifecycleError) -> ProjectHistoryStoreError {
    let kind = if error == &ProjectHistoryLifecycleError::ConflictingReplay {
        ProjectHistoryStoreErrorKind::ConflictingReplay
    } else {
        ProjectHistoryStoreErrorKind::IllegalTransition
    };
    ProjectHistoryStoreError::new(kind, format!("{error:?}"))
}

fn digest(value: &[u8]) -> Sha256Digest {
    Sha256Digest::of_payload(value)
}

fn anchor(label: &str, order: u64) -> CanonicalAnchorV1 {
    CanonicalAnchorV1::new(
        format!("record-{label}"),
        order,
        digest(format!("envelope-{label}").as_bytes()),
        digest(format!("state-{label}").as_bytes()),
        1,
        digest(format!("prefix-{label}").as_bytes()),
    )
    .unwrap()
}

fn initialized() -> (MemoryStore, String) {
    initialized_for_cycle("cycle-1")
}

fn initialized_for_cycle(cycle_id: &str) -> (MemoryStore, String) {
    let raw = r#"{"prompt":"작업_시작) exact prompt"}"#.as_bytes();
    let store = MemoryStore::default();
    let input = FirstAdmissionInputV1::new(
        "작업_시작) exact prompt",
        raw,
        digest(raw),
        "/verified/project",
        "root-agent",
        "session-1",
        "turn-1",
        CAPTURED_AT,
        cycle_id,
        SegmentEntryInputV1::new(
            "record-origin",
            1,
            digest(b"origin-envelope"),
            digest(b"origin-state"),
            1,
            digest(b"origin-prefix"),
        )
        .unwrap(),
    )
    .unwrap();
    let receipt = FirstAdmissionService::new(store.clone()).commit(&input).unwrap();
    (store, receipt.bundle().project_id().to_owned())
}

fn progress() -> StageAttemptV1 {
    StageAttemptV1::new(LifecycleStageV1::Stage7, 2).unwrap()
}

fn continuation_input(captured_at: &str, reason: &str) -> DetectedCrossSessionContinuationInputV1 {
    DetectedCrossSessionContinuationInputV1::new(
        captured_at,
        "cycle-1",
        "session-1",
        "source-turn",
        "session-2",
        "destination-turn",
        anchor("source-last", 2),
        anchor("source-last", 2),
        anchor("destination-entry", 3),
        progress(),
        reason,
        "durable-next-session",
    )
}

fn append(store: &MemoryStore, event: &LifecycleEventV1) {
    assert_eq!(
        store.commit_lifecycle_event(event).unwrap().disposition(),
        LifecycleCommitDisposition::Appended
    );
}

fn make_published(store: &MemoryStore) {
    make_published_as(
        store,
        publication_artifacts(b"terminal-fixture-manifest", "terminal-assets-v1"),
        anchor("report-close", 3),
    );
}

fn make_published_as(
    store: &MemoryStore,
    artifacts: Stage9ArtifactSetV1,
    report_close: CanonicalAnchorV1,
) {
    let lifecycle = store.lifecycle();
    let project_id = lifecycle.first_admission().project_id().to_owned();
    let input = publication_input(
        &lifecycle,
        artifacts,
        anchor("cutoff", 2),
        report_close,
    );
    let receipt = ProjectHistoryPublicationService::new(store.clone())
        .reconcile(&project_id, &input)
        .unwrap();
    assert_eq!(receipt.disposition(), LifecycleCommitDisposition::Appended);
}

fn stored_entry_anchor(lifecycle: &ProjectHistoryLifecycleV1) -> CanonicalAnchorV1 {
    let entry = lifecycle.state().segment_entry_anchors().last().unwrap();
    CanonicalAnchorV1::new(
        entry.canonical_record_id(),
        entry.canonical_cycle_order(),
        entry.canonical_envelope_hash(),
        entry.canonical_after_state_hash(),
        entry.canonical_prefix_digest_version(),
        entry.canonical_prefix_digest(),
    )
    .unwrap()
}

fn publication_artifacts(manifest: &[u8], asset_version: &str) -> Stage9ArtifactSetV1 {
    Stage9ArtifactSetV1::new(
        digest(b"stage9-index"),
        digest(manifest),
        digest(b"stage9-styles"),
        digest(b"stage9-script"),
        digest(asset_version.as_bytes()),
    )
}

fn publication_input(
    lifecycle: &ProjectHistoryLifecycleV1,
    artifacts: Stage9ArtifactSetV1,
    cutoff: CanonicalAnchorV1,
    report_close: CanonicalAnchorV1,
) -> Stage9PublicationCommitInputV1 {
    let segment = lifecycle.state().segments().last().unwrap();
    let database = CanonicalDatabaseIdentityV1::new(
        CANONICAL_EVIDENCE_APPLICATION_ID_V1,
        CANONICAL_EVIDENCE_USER_VERSION_V1,
        segment.logical_cycle_id(),
    )
    .unwrap();
    let identity = Stage9PublicationInputIdentityV1::first_class(segment.segment_id()).unwrap();
    let input =
        Stage9PublicationInputV1::new(identity, database, stored_entry_anchor(lifecycle), cutoff)
            .unwrap();
    Stage9PublicationCommitInputV1::new(
        CAPTURED_AT,
        segment.runtime_session_id(),
        "report-close-turn",
        artifacts,
        report_close,
        vec![input],
    )
}

fn prepared_input() -> TerminalPreparedInputV1 {
    TerminalPreparedInputV1::new(
        CAPTURED_AT,
        "session-1",
        "prepare-turn",
        "prepared-1",
        anchor("final-close", 4),
        FINAL_TEXT,
    )
}

fn bound_input(
    captured_at: &str,
    runtime_session_id: &str,
    runtime_turn_id: &str,
) -> TerminalBoundInputV1 {
    TerminalBoundInputV1::new(
        captured_at,
        "prepared-1",
        runtime_session_id,
        runtime_turn_id,
        anchor("final-close", 4),
    )
}

fn user_terminated_input(authorization: &str) -> TerminalPreparedInputV1 {
    TerminalPreparedInputV1::new_user_terminated(
        CAPTURED_AT,
        "session-1",
        "terminate-turn",
        "prepared-user-terminated",
        anchor("user-terminated-final-close", 2),
        FINAL_TEXT,
        authorization,
    )
}

fn stored_user_terminated_input(authorization: &str) -> TerminalPreparedInputV1 {
    TerminalPreparedInputV1::new_user_terminated(
        CAPTURED_AT,
        "session-2",
        "destination-turn",
        "prepared-stored-user-terminated",
        anchor("destination-entry", 3),
        FINAL_TEXT,
        authorization,
    )
}

fn stored_user_terminated_bound_input(
    captured_at: &str,
    runtime_session_id: &str,
    runtime_turn_id: &str,
) -> TerminalBoundInputV1 {
    TerminalBoundInputV1::new(
        captured_at,
        "prepared-stored-user-terminated",
        runtime_session_id,
        runtime_turn_id,
        anchor("destination-entry", 3),
    )
}

fn make_terminal_bound(store: &MemoryStore) {
    make_published(store);
    let published = store.lifecycle();
    let prepare = published
        .prepare_terminal(
            CAPTURED_AT,
            "session-1",
            "prepare-turn",
            "prepared-1",
            anchor("final-close", 4),
            FINAL_TEXT,
        )
        .unwrap();
    append(store, &prepare);
    let prepared = store.lifecycle();
    let bind = prepared
        .bind_terminal_structural(CAPTURED_AT, "session-1", "stop-turn", anchor("final-close", 4))
        .unwrap();
    append(store, &bind);
    assert_eq!(store.lifecycle().phase(), LifecyclePhaseV1::TerminalBound);
}

#[test]
fn publication_service_recovers_and_exactly_replays_after_the_head_advances() {
    let (store, project_id) = initialized();
    let service = ProjectHistoryPublicationService::new(store.clone());
    let artifacts = publication_artifacts(b"stage9-manifest", "assets-v1");
    let input = publication_input(
        &store.lifecycle(),
        artifacts.clone(),
        anchor("publication-cutoff", 2),
        anchor("report-close", 3),
    );
    store.fail_once_on(LifecycleEventKindV1::Stage9ProjectionPublished);

    assert!(matches!(
        service.reconcile(&project_id, &input),
        Err(ProjectHistoryPublicationError::Store(error))
            if error.kind() == ProjectHistoryStoreErrorKind::Storage
    ));
    assert_eq!(store.counts(), (1, 0));

    let appended = service.reconcile(&project_id, &input).unwrap();
    assert_eq!(appended.disposition(), LifecycleCommitDisposition::Appended);
    assert_eq!(appended.lifecycle().stage9_snapshots().len(), 1);
    assert_eq!(appended.lifecycle().stage9_snapshots()[0].artifact_set(), &artifacts);
    assert_eq!(
        appended.lifecycle().stage9_snapshots()[0].report_close_anchor(),
        &anchor("report-close", 3)
    );

    let published = store.lifecycle();
    let prepare = published
        .prepare_terminal(
            CAPTURED_AT,
            "session-1",
            "prepare-turn",
            "prepared-after-publication",
            anchor("final-close", 4),
            FINAL_TEXT,
        )
        .unwrap();
    append(&store, &prepare);
    let before_replay = store.counts();

    let replay = service.reconcile(&project_id, &input).unwrap();
    assert_eq!(replay.disposition(), LifecycleCommitDisposition::AlreadyPresent);
    assert_eq!(store.counts(), (before_replay.0 + 1, before_replay.1));
    assert_eq!(replay.event().encode(), appended.event().encode());
}

#[test]
fn publication_service_rejects_changed_boundary_fields_before_the_writer() {
    let (store, project_id) = initialized();
    let service = ProjectHistoryPublicationService::new(store.clone());
    let input = publication_input(
        &store.lifecycle(),
        publication_artifacts(b"stage9-manifest", "assets-v1"),
        anchor("publication-cutoff", 2),
        anchor("report-close", 3),
    );
    service.reconcile(&project_id, &input).unwrap();
    let before = store.counts();

    let changed = [
        publication_input(
            &store.lifecycle(),
            publication_artifacts(b"changed-manifest", "assets-v1"),
            anchor("publication-cutoff", 2),
            anchor("report-close", 3),
        ),
        publication_input(
            &store.lifecycle(),
            publication_artifacts(b"stage9-manifest", "assets-v1"),
            anchor("changed-cutoff", 2),
            anchor("report-close", 3),
        ),
        publication_input(
            &store.lifecycle(),
            publication_artifacts(b"stage9-manifest", "assets-v1"),
            anchor("publication-cutoff", 2),
            anchor("changed-report-close", 3),
        ),
        publication_input(
            &store.lifecycle(),
            publication_artifacts(b"changed-manifest-and-report-close", "assets-v1"),
            anchor("publication-cutoff", 2),
            anchor("invalid-changed-report-close", 2),
        ),
    ];
    for candidate in &changed {
        assert!(matches!(
            service.reconcile(&project_id, candidate),
            Err(ProjectHistoryPublicationError::ExistingBoundaryMismatch)
        ));
        assert_eq!(store.counts(), before);
    }
}

#[test]
fn publication_service_rejects_a_receipt_without_the_exact_lifecycle_readback() {
    let (store, project_id) = initialized();
    let service = ProjectHistoryPublicationService::new(store.clone());
    let input = publication_input(
        &store.lifecycle(),
        publication_artifacts(b"stage9-manifest", "assets-v1"),
        anchor("publication-cutoff", 2),
        anchor("report-close", 3),
    );
    store.return_stale_receipt_once();

    assert!(matches!(
        service.reconcile(&project_id, &input),
        Err(ProjectHistoryPublicationError::ExactReadbackMismatch)
    ));
    assert_eq!(store.counts(), (1, 1));
    assert_eq!(store.lifecycle().stage9_snapshots().len(), 1);
}

#[test]
fn ordinary_observations_never_call_the_lifecycle_writer() {
    let (store, project_id) = initialized();
    let service = ProjectHistoryReconciliationService::new(store.clone());
    let before = (store.lifecycle().encode(), store.lifecycle().digest());
    let segment = store.lifecycle().state().segments()[0].segment_id().to_owned();
    let observations = [
        OrdinaryLifecycleObservationV1::Boundary(OrdinaryLifecycleBoundaryV1::OrdinaryStop),
        OrdinaryLifecycleObservationV1::StageRow(
            OrdinaryStageRowObservationV1::new(
                "cycle-1",
                segment,
                progress(),
                anchor("ordinary-stage", 2),
            )
            .unwrap(),
        ),
    ];
    for observation in observations {
        assert_eq!(
            service.reconcile_ordinary(&project_id, &observation).unwrap(),
            LifecycleDispositionV1::NoMutation
        );
    }
    assert_eq!(store.counts(), (0, 0));
    assert_eq!((store.lifecycle().encode(), store.lifecycle().digest()), before);
}

#[test]
fn terminal_service_appends_and_exactly_replays_structural_prepare_and_bind() {
    let (store, project_id) = initialized();
    make_published(&store);
    let service = ProjectHistoryTerminalService::new(store.clone());

    let prepared = service.reconcile_terminal_prepared(&project_id, &prepared_input()).unwrap();
    assert_eq!(prepared.disposition(), LifecycleCommitDisposition::Appended);
    assert_eq!(prepared.lifecycle().phase(), LifecyclePhaseV1::TerminalPrepared);
    let after_prepare = store.counts().1;
    let replay = service.reconcile_terminal_prepared(&project_id, &prepared_input()).unwrap();
    assert_eq!(replay.disposition(), LifecycleCommitDisposition::AlreadyPresent);
    assert_eq!(store.counts().1, after_prepare);

    let prepared_digest =
        prepared.lifecycle().current_terminal_prepared().unwrap().frozen_final_text_sha256();
    let before_bound = store.counts();
    let bound = service
        .reconcile_terminal_bound(
            &project_id,
            &bound_input("stop-observed:1", "session-2", "stop-turn-2"),
        )
        .unwrap();
    assert_eq!(bound.disposition(), LifecycleCommitDisposition::Appended);
    assert_eq!(bound.lifecycle().phase(), LifecyclePhaseV1::TerminalBound);
    assert_eq!(
        bound.lifecycle().current_terminal_bound().unwrap().message_sha256(),
        prepared_digest
    );
    assert_eq!(bound.event().captured_at(), "stop-observed:1");
    assert_eq!(bound.event().runtime_session_id(), "session-2");
    assert_eq!(bound.event().runtime_turn_id(), "stop-turn-2");
    let after_bound_counts = store.counts();
    assert_eq!(after_bound_counts, (before_bound.0 + 1, before_bound.1 + 1));
    let bound_event_bytes = bound.event().encode();
    let after_bound_lifecycle = (store.lifecycle().encode(), store.lifecycle().digest());
    let replay = service
        .reconcile_terminal_bound(
            &project_id,
            &bound_input("different-retry-clock", "session-3", "retry-turn"),
        )
        .unwrap();
    assert_eq!(replay.disposition(), LifecycleCommitDisposition::AlreadyPresent);
    assert_eq!(replay.event().encode(), bound_event_bytes);
    assert_eq!(replay.event().captured_at(), "stop-observed:1");
    assert_eq!(replay.event().runtime_session_id(), "session-2");
    assert_eq!(replay.event().runtime_turn_id(), "stop-turn-2");
    assert_eq!(store.counts(), (after_bound_counts.0 + 1, after_bound_counts.1));
    assert_eq!((store.lifecycle().encode(), store.lifecycle().digest()), after_bound_lifecycle);
}

#[test]
fn terminal_service_reconciles_user_termination_and_preserves_exact_authorization() {
    let (store, project_id) = initialized();
    let service = ProjectHistoryTerminalService::new(store.clone());
    let authorization = "작업_종료)";

    let prepared = service
        .reconcile_terminal_prepared(&project_id, &user_terminated_input(authorization))
        .unwrap();
    assert_eq!(prepared.disposition(), LifecycleCommitDisposition::Appended);
    assert_eq!(prepared.lifecycle().phase(), LifecyclePhaseV1::TerminalPrepared);
    assert_eq!(
        prepared.lifecycle().current_terminal_prepared().unwrap().logical_cycle_id(),
        "cycle-1"
    );
    let after_prepare = store.counts().1;

    let replay = service
        .reconcile_terminal_prepared(&project_id, &user_terminated_input(authorization))
        .unwrap();
    assert_eq!(replay.disposition(), LifecycleCommitDisposition::AlreadyPresent);
    assert_eq!(store.counts().1, after_prepare);

    assert!(
        service
            .reconcile_terminal_prepared(
                &project_id,
                &user_terminated_input("작업_종료) changed"),
            )
            .is_err()
    );
    assert_eq!(store.counts().1, after_prepare);

    let bound = service
        .reconcile_terminal_bound(
            &project_id,
            &TerminalBoundInputV1::new(
                "stop-observed:1",
                "prepared-user-terminated",
                "session-1",
                "stop-turn",
                anchor("user-terminated-final-close", 2),
            ),
        )
        .unwrap();
    assert_eq!(bound.disposition(), LifecycleCommitDisposition::Appended);
    assert_eq!(bound.lifecycle().phase(), LifecyclePhaseV1::TerminalBound);
}

#[test]
#[allow(clippy::too_many_lines)]
fn stored_user_termination_checkpoints_converge_once_and_reject_changed_proof() {
    #[derive(Clone, Copy)]
    enum Checkpoint {
        CanonicalOnly,
        Kind2Only,
        Kind2And5,
        Kind7,
        Kind8,
    }

    let (ordinary_store, ordinary_project_id) = initialized();
    let ordinary_equality = TerminalPreparedInputV1::new_user_terminated(
        CAPTURED_AT,
        "session-1",
        "turn-1",
        "ordinary-equal-entry",
        stored_entry_anchor(&ordinary_store.lifecycle()),
        FINAL_TEXT,
        "작업_종료)",
    );
    let ordinary_before = (
        ordinary_store.counts(),
        ordinary_store.lifecycle().encode(),
        ordinary_store.lifecycle().digest(),
    );
    assert!(
        ProjectHistoryTerminalService::new(ordinary_store.clone())
            .reconcile_terminal_prepared(&ordinary_project_id, &ordinary_equality)
            .is_err()
    );
    assert_eq!(
        (
            ordinary_store.counts(),
            ordinary_store.lifecycle().encode(),
            ordinary_store.lifecycle().digest(),
        ),
        ordinary_before,
    );

    for checkpoint in [
        Checkpoint::CanonicalOnly,
        Checkpoint::Kind2Only,
        Checkpoint::Kind2And5,
        Checkpoint::Kind7,
        Checkpoint::Kind8,
    ] {
        let (store, project_id) = initialized();
        let continuation = continuation_input(CAPTURED_AT, "stored user termination handoff");
        let reconciliation = ProjectHistoryReconciliationService::new(store.clone());
        let terminal = ProjectHistoryTerminalService::new(store.clone());
        let prepared = stored_user_terminated_input("작업_종료)");
        let bound =
            stored_user_terminated_bound_input("stop-observed:1", "stop-session", "stop-turn");

        match checkpoint {
            Checkpoint::CanonicalOnly => {}
            Checkpoint::Kind2Only => {
                store.fail_once_on(LifecycleEventKindV1::CycleContinuationBound);
                assert!(matches!(
                    reconciliation.reconcile_detected_cross_session(&project_id, &continuation),
                    Err(ProjectHistoryReconciliationError::Store(error))
                        if error.kind() == ProjectHistoryStoreErrorKind::Storage
                ));
            }
            Checkpoint::Kind2And5 | Checkpoint::Kind7 | Checkpoint::Kind8 => {
                reconciliation
                    .reconcile_detected_cross_session(&project_id, &continuation)
                    .unwrap();
            }
        }
        if matches!(checkpoint, Checkpoint::Kind7 | Checkpoint::Kind8) {
            terminal.reconcile_terminal_prepared(&project_id, &prepared).unwrap();
        }
        if matches!(checkpoint, Checkpoint::Kind8) {
            terminal.reconcile_terminal_bound(&project_id, &bound).unwrap();
        }

        let initial_kinds =
            store.lifecycle().events().iter().map(LifecycleEventV1::kind).collect::<Vec<_>>();
        let expected_prefix = match checkpoint {
            Checkpoint::CanonicalOnly => Vec::new(),
            Checkpoint::Kind2Only => vec![LifecycleEventKindV1::FormalSessionObserved],
            Checkpoint::Kind2And5 => vec![
                LifecycleEventKindV1::FormalSessionObserved,
                LifecycleEventKindV1::CycleContinuationBound,
            ],
            Checkpoint::Kind7 => vec![
                LifecycleEventKindV1::FormalSessionObserved,
                LifecycleEventKindV1::CycleContinuationBound,
                LifecycleEventKindV1::LogicalCycleTerminalPrepared,
            ],
            Checkpoint::Kind8 => vec![
                LifecycleEventKindV1::FormalSessionObserved,
                LifecycleEventKindV1::CycleContinuationBound,
                LifecycleEventKindV1::LogicalCycleTerminalPrepared,
                LifecycleEventKindV1::LogicalCycleTerminalBound,
            ],
        };
        assert_eq!(initial_kinds, expected_prefix);

        reconciliation.reconcile_detected_cross_session(&project_id, &continuation).unwrap();
        terminal.reconcile_terminal_prepared(&project_id, &prepared).unwrap();
        let bound_receipt = terminal.reconcile_terminal_bound(&project_id, &bound).unwrap();
        assert_eq!(bound_receipt.event().captured_at(), "stop-observed:1");
        assert_eq!(bound_receipt.event().runtime_session_id(), "stop-session");
        assert_eq!(bound_receipt.event().runtime_turn_id(), "stop-turn");

        let lifecycle = store.lifecycle();
        for kind in [
            LifecycleEventKindV1::FormalSessionObserved,
            LifecycleEventKindV1::CycleContinuationBound,
            LifecycleEventKindV1::LogicalCycleTerminalPrepared,
            LifecycleEventKindV1::LogicalCycleTerminalBound,
        ] {
            assert_eq!(lifecycle.events().iter().filter(|event| event.kind() == kind).count(), 1,);
        }
        let prepared_event = lifecycle
            .events()
            .iter()
            .find(|event| event.kind() == LifecycleEventKindV1::LogicalCycleTerminalPrepared)
            .unwrap();
        assert_eq!(prepared_event.captured_at(), CAPTURED_AT);
        assert_eq!(prepared_event.runtime_session_id(), "session-2");
        assert_eq!(prepared_event.runtime_turn_id(), "destination-turn");

        let appends = store.counts().1;
        reconciliation.reconcile_detected_cross_session(&project_id, &continuation).unwrap();
        terminal.reconcile_terminal_prepared(&project_id, &prepared).unwrap();
        let replay = terminal
            .reconcile_terminal_bound(
                &project_id,
                &stored_user_terminated_bound_input(
                    "different-retry-clock",
                    "different-retry-session",
                    "different-retry-turn",
                ),
            )
            .unwrap();
        assert_eq!(replay.event().captured_at(), "stop-observed:1");
        assert_eq!(replay.event().runtime_session_id(), "stop-session");
        assert_eq!(replay.event().runtime_turn_id(), "stop-turn");
        assert_eq!(store.counts().1, appends);

        let before_rejection =
            (store.counts(), store.lifecycle().encode(), store.lifecycle().digest());
        let changed_continuation =
            continuation_input("changed-continuation-clock", "changed continuation proof");
        assert!(
            reconciliation
                .reconcile_detected_cross_session(&project_id, &changed_continuation)
                .is_err()
        );
        for changed_prepared in [
            TerminalPreparedInputV1::new_user_terminated(
                "changed-final-close-clock",
                "session-2",
                "destination-turn",
                "prepared-stored-user-terminated",
                anchor("destination-entry", 3),
                FINAL_TEXT,
                "작업_종료)",
            ),
            stored_user_terminated_input(""),
            TerminalPreparedInputV1::new_user_terminated(
                CAPTURED_AT,
                "session-2",
                "changed-destination-turn",
                "prepared-stored-user-terminated",
                anchor("destination-entry", 3),
                FINAL_TEXT,
                "작업_종료)",
            ),
            TerminalPreparedInputV1::new_user_terminated(
                CAPTURED_AT,
                "session-2",
                "destination-turn",
                "prepared-stored-user-terminated",
                anchor("different-destination-entry", 3),
                FINAL_TEXT,
                "작업_종료)",
            ),
        ] {
            assert!(terminal.reconcile_terminal_prepared(&project_id, &changed_prepared).is_err());
        }
        let changed_bound = TerminalBoundInputV1::new(
            "changed-stop-clock",
            "changed-prepared-id",
            "stop-session",
            "stop-turn",
            anchor("destination-entry", 3),
        );
        assert!(terminal.reconcile_terminal_bound(&project_id, &changed_bound).is_err());
        assert_eq!(
            (store.counts(), store.lifecycle().encode(), store.lifecycle().digest()),
            before_rejection,
        );
    }
}

#[test]
fn terminal_service_rejects_blank_user_termination_without_a_writer_call() {
    let (store, project_id) = initialized();
    let service = ProjectHistoryTerminalService::new(store.clone());
    let before = (store.counts(), store.lifecycle().encode(), store.lifecycle().digest());

    assert!(
        service.reconcile_terminal_prepared(&project_id, &user_terminated_input("   ")).is_err()
    );
    assert_eq!((store.counts(), store.lifecycle().encode(), store.lifecycle().digest()), before);
}

#[test]
fn terminal_service_keeps_stage9_publication_as_a_no_write_precondition() {
    let (store, project_id) = initialized();
    let service = ProjectHistoryTerminalService::new(store.clone());
    let before = (store.counts(), store.lifecycle().encode(), store.lifecycle().digest());

    assert!(service.reconcile_terminal_prepared(&project_id, &prepared_input()).is_err());
    assert_eq!((store.counts(), store.lifecycle().encode(), store.lifecycle().digest()), before);
}

#[test]
#[allow(clippy::too_many_lines)]
fn terminal_service_rejects_changed_fields_without_a_writer_call() {
    let (store, project_id) = initialized();
    make_published(&store);
    let service = ProjectHistoryTerminalService::new(store.clone());
    service.reconcile_terminal_prepared(&project_id, &prepared_input()).unwrap();
    service
        .reconcile_terminal_bound(
            &project_id,
            &bound_input("stop-observed:1", "session-1", "stop-turn"),
        )
        .unwrap();
    let before = (store.counts(), store.lifecycle().encode(), store.lifecycle().digest());

    let changed_prepared = [
        TerminalPreparedInputV1::new(
            "changed-captured-at",
            "session-1",
            "prepare-turn",
            "prepared-1",
            anchor("final-close", 4),
            FINAL_TEXT,
        ),
        TerminalPreparedInputV1::new(
            CAPTURED_AT,
            "session-1",
            "prepare-turn",
            "changed-preparation",
            anchor("final-close", 4),
            FINAL_TEXT,
        ),
        TerminalPreparedInputV1::new(
            CAPTURED_AT,
            "session-1",
            "changed-turn",
            "prepared-1",
            anchor("final-close", 4),
            FINAL_TEXT,
        ),
        TerminalPreparedInputV1::new(
            CAPTURED_AT,
            "session-1",
            "prepare-turn",
            "prepared-1",
            anchor("changed-final-close", 4),
            FINAL_TEXT,
        ),
        TerminalPreparedInputV1::new(
            CAPTURED_AT,
            "session-1",
            "prepare-turn",
            "prepared-1",
            anchor("final-close", 4),
            "changed final text",
        ),
        TerminalPreparedInputV1::new(
            CAPTURED_AT,
            "other-session",
            "prepare-turn",
            "prepared-1",
            anchor("final-close", 4),
            FINAL_TEXT,
        ),
    ];
    for input in &changed_prepared {
        assert!(service.reconcile_terminal_prepared(&project_id, input).is_err());
        assert_eq!(
            (store.counts(), store.lifecycle().encode(), store.lifecycle().digest()),
            before
        );
    }

    let changed_bound = [
        TerminalBoundInputV1::new(
            "retry-clock",
            "other-preparation",
            "session-1",
            "stop-turn",
            anchor("final-close", 4),
        ),
        TerminalBoundInputV1::new(
            "retry-clock",
            "prepared-1",
            "session-1",
            "stop-turn",
            anchor("changed-final-close", 4),
        ),
    ];
    for input in &changed_bound {
        assert!(service.reconcile_terminal_bound(&project_id, input).is_err());
        assert_eq!(
            (store.counts(), store.lifecycle().encode(), store.lifecycle().digest()),
            before
        );
    }
}

#[test]
fn terminal_service_finds_exact_events_after_the_next_cycle_advanced() {
    let (store, project_id) = initialized();
    make_published(&store);
    let service = ProjectHistoryTerminalService::new(store.clone());
    service.reconcile_terminal_prepared(&project_id, &prepared_input()).unwrap();
    service
        .reconcile_terminal_bound(
            &project_id,
            &bound_input("stop-observed:1", "session-1", "stop-turn"),
        )
        .unwrap();
    let bound = store.lifecycle();
    let next = bound
        .open_next_cycle(
            CAPTURED_AT,
            "session-1",
            "next-turn",
            "cycle-2",
            anchor("cycle-2-entry", 1),
        )
        .unwrap();
    append(&store, &next);
    let before = (store.counts().1, store.lifecycle().encode(), store.lifecycle().digest());

    let prepared = service.reconcile_terminal_prepared(&project_id, &prepared_input()).unwrap();
    assert_eq!(prepared.disposition(), LifecycleCommitDisposition::AlreadyPresent);
    let bound = service
        .reconcile_terminal_bound(
            &project_id,
            &bound_input("unrelated-retry-clock", "session-2", "retry-turn"),
        )
        .unwrap();
    assert_eq!(bound.disposition(), LifecycleCommitDisposition::AlreadyPresent);
    assert_eq!((store.counts().1, store.lifecycle().encode(), store.lifecycle().digest()), before);
}

#[test]
fn invalid_or_terminal_continuations_never_observe_the_destination_session() {
    let (active_store, active_project_id) = initialized();
    let active_service = ProjectHistoryReconciliationService::new(active_store.clone());
    let active_before = (active_store.lifecycle().encode(), active_store.lifecycle().digest());
    let invalid = continuation_input(CAPTURED_AT, "");
    assert!(matches!(
        active_service.reconcile_detected_cross_session(&active_project_id, &invalid),
        Err(ProjectHistoryReconciliationError::Domain(_))
    ));
    assert_eq!(active_store.counts(), (0, 0));
    assert_eq!(
        (active_store.lifecycle().encode(), active_store.lifecycle().digest()),
        active_before
    );
    assert_eq!(active_store.lifecycle().state().formal_sessions().len(), 1);

    let (terminal_store, terminal_project_id) = initialized();
    make_terminal_bound(&terminal_store);
    let terminal_service = ProjectHistoryReconciliationService::new(terminal_store.clone());
    let terminal_before = (
        terminal_store.counts(),
        terminal_store.lifecycle().encode(),
        terminal_store.lifecycle().digest(),
    );
    let terminal = continuation_input(CAPTURED_AT, "terminal continuation is invalid");
    assert!(matches!(
        terminal_service.reconcile_detected_cross_session(&terminal_project_id, &terminal),
        Err(ProjectHistoryReconciliationError::Domain(
            ProjectHistoryLifecycleError::IllegalTransition
        ))
    ));
    assert_eq!(
        (
            terminal_store.counts(),
            terminal_store.lifecycle().encode(),
            terminal_store.lifecycle().digest(),
        ),
        terminal_before
    );
    assert_eq!(terminal_store.lifecycle().state().formal_sessions().len(), 1);
}

#[test]
fn continuation_rejects_a_source_session_that_history_has_not_reached() {
    let (store, project_id) = initialized();
    let service = ProjectHistoryReconciliationService::new(store.clone());
    let input = DetectedCrossSessionContinuationInputV1::new(
        CAPTURED_AT,
        "cycle-1",
        "session-2",
        "source-turn",
        "session-3",
        "destination-turn",
        anchor("source-exit", 2),
        anchor("source-last", 2),
        anchor("destination-entry", 3),
        progress(),
        "canonical advanced before project history",
        "durable-next-session",
    );
    let before = (store.counts(), store.lifecycle().encode(), store.lifecycle().digest());

    assert!(matches!(
        service.reconcile_detected_cross_session(&project_id, &input),
        Err(ProjectHistoryReconciliationError::ExistingBoundaryMismatch(
            "세션 간 계속 진행 원본 세션"
        ))
    ));
    assert_eq!((store.counts(), store.lifecycle().encode(), store.lifecycle().digest()), before);
    assert_eq!(store.lifecycle().state().formal_sessions().len(), 1);
}

#[test]
fn continuation_rejects_a_different_cycle_even_when_the_source_session_matches() {
    let (store, project_id) = initialized();
    make_terminal_bound(&store);
    let next_cycle = store
        .lifecycle()
        .open_next_cycle(
            CAPTURED_AT,
            "session-1",
            "cycle-2-turn",
            "cycle-2",
            anchor("cycle-2-entry", 1),
        )
        .unwrap();
    append(&store, &next_cycle);
    let service = ProjectHistoryReconciliationService::new(store.clone());
    let input = DetectedCrossSessionContinuationInputV1::new(
        CAPTURED_AT,
        "cycle-1",
        "session-1",
        "source-turn",
        "session-2",
        "destination-turn",
        anchor("source-exit", 2),
        anchor("source-last", 2),
        anchor("destination-entry", 3),
        progress(),
        "canonical cycle differs from the history head",
        "durable-next-session",
    );
    let before = (store.counts(), store.lifecycle().encode(), store.lifecycle().digest());

    assert!(matches!(
        service.reconcile_detected_cross_session(&project_id, &input),
        Err(ProjectHistoryReconciliationError::ExistingBoundaryMismatch(
            "세션 간 계속 진행 원본 논리 싸이클"
        ))
    ));
    assert_eq!((store.counts(), store.lifecycle().encode(), store.lifecycle().digest()), before);
    assert_eq!(store.lifecycle().state().logical_cycles().len(), 2);
}

#[test]
fn interrupted_observation_resumes_and_exact_continuation_replays() {
    let (store, project_id) = initialized();
    let service = ProjectHistoryReconciliationService::new(store.clone());
    let input = continuation_input(CAPTURED_AT, "detected handoff");
    store.fail_once_on(LifecycleEventKindV1::CycleContinuationBound);

    assert!(matches!(
        service.reconcile_detected_cross_session(&project_id, &input),
        Err(ProjectHistoryReconciliationError::Store(error))
            if error.kind() == ProjectHistoryStoreErrorKind::Storage
    ));
    let interrupted = store.lifecycle();
    assert_eq!(interrupted.state().formal_sessions().len(), 2);
    assert_eq!(interrupted.state().segments().len(), 1);
    assert_eq!(
        interrupted.events().last().unwrap().kind(),
        LifecycleEventKindV1::FormalSessionObserved
    );

    let resumed = service.reconcile_detected_cross_session(&project_id, &input).unwrap();
    assert_eq!(resumed.disposition(), LifecycleCommitDisposition::Appended);
    assert_eq!(resumed.lifecycle().state().segments().len(), 2);
    assert_eq!(
        resumed.lifecycle().continuations()[0].detection_mode(),
        ContinuationDetectionModeV1::DetectedOnNextSession
    );
    let appended = store.counts().1;

    let replay = service.reconcile_detected_cross_session(&project_id, &input).unwrap();
    assert_eq!(replay.disposition(), LifecycleCommitDisposition::AlreadyPresent);
    assert_eq!(store.counts().1, appended);
    let changed = continuation_input("2026-08-01T12:00:01+09:00", "changed reason");
    assert!(matches!(
        service.reconcile_detected_cross_session(&project_id, &changed),
        Err(ProjectHistoryReconciliationError::ExistingBoundaryMismatch(
            "세션 간 계속 진행"
        ))
    ));
    assert_eq!(store.counts().1, appended);
}

#[test]
fn pending_fresh_session_resumes_the_next_cycle_open() {
    let (store, project_id) = initialized();
    make_terminal_bound(&store);
    let bound = store.lifecycle();
    let pending = bound.observe_formal_session(CAPTURED_AT, "session-2", "cycle-2-turn").unwrap();
    append(&store, &pending);
    assert_eq!(store.lifecycle().state().formal_sessions().len(), 2);
    assert_eq!(store.lifecycle().state().segments().len(), 1);

    let service = ProjectHistoryReconciliationService::new(store.clone());
    let input = SameSessionNextCycleInputV1::new(
        CAPTURED_AT,
        "session-2",
        "cycle-2-turn",
        "cycle-2",
        anchor("cycle-2-entry", 1),
    );
    let before = store.counts().1;
    let receipt = service.reconcile_same_session_next_cycle(&project_id, &input).unwrap();
    assert_eq!(receipt.disposition(), LifecycleCommitDisposition::Appended);
    assert_eq!(store.counts().1, before + 1);
    assert_eq!(store.lifecycle().phase(), LifecyclePhaseV1::Active);
    assert_eq!(store.lifecycle().state().logical_cycles().len(), 2);
    assert_eq!(store.lifecycle().state().segments().len(), 2);
}

#[test]
fn repeated_session_visits_preserve_first_observation_and_exact_replay() {
    let (store, project_id) = initialized();
    let service = ProjectHistoryReconciliationService::new(store.clone());
    let first = continuation_input(CAPTURED_AT, "first visit");
    service.reconcile_detected_cross_session(&project_id, &first).unwrap();
    let original_sessions = store.lifecycle().state().formal_sessions().to_vec();
    let mut visits = vec![first];
    for (source, destination, order, clock) in [
        ("session-2", "session-1", 4, "return-observed:1"),
        ("session-1", "session-2", 6, "return-observed:2"),
    ] {
        let input = DetectedCrossSessionContinuationInputV1::new(
            clock, "cycle-1", source, format!("source-turn-{order}"),
            destination, format!("destination-turn-{order}"),
            anchor(&format!("source-{order}"), order),
            anchor(&format!("source-{order}"), order),
            anchor(&format!("destination-{}", order + 1), order + 1),
            progress(), "return to existing session", "durable-next-session",
        );
        service.reconcile_detected_cross_session(&project_id, &input).unwrap();
        visits.push(input);
    }
    assert_eq!(store.lifecycle().state().formal_sessions(), original_sessions);
    assert_eq!(store.lifecycle().state().segments().len(), 4);
    let before = store.counts().1;
    for input in &visits {
        let replay = service.reconcile_detected_cross_session(&project_id, input).unwrap();
        assert_eq!(replay.disposition(), LifecycleCommitDisposition::AlreadyPresent);
    }
    assert_eq!(store.counts().1, before);
    let changed = continuation_input("different-clock", "first visit");
    assert!(service.reconcile_detected_cross_session(&project_id, &changed).is_err());
    assert_eq!(store.counts().1, before);
}

#[test]
fn same_session_next_cycle_requires_terminal_bound_and_replays_exactly() {
    let (store, project_id) = initialized();
    let service = ProjectHistoryReconciliationService::new(store.clone());
    let input = SameSessionNextCycleInputV1::new(
        CAPTURED_AT,
        "session-1",
        "cycle-2-turn",
        "cycle-2",
        anchor("cycle-2-entry", 1),
    );
    assert!(matches!(
        service.reconcile_same_session_next_cycle(&project_id, &input),
        Err(ProjectHistoryReconciliationError::Domain(
            ProjectHistoryLifecycleError::IllegalTransition
        ))
    ));
    assert_eq!(store.counts(), (0, 0));

    make_terminal_bound(&store);
    let before_open = store.counts().1;
    let opened = service.reconcile_same_session_next_cycle(&project_id, &input).unwrap();
    assert_eq!(opened.disposition(), LifecycleCommitDisposition::Appended);
    assert_eq!(opened.lifecycle().phase(), LifecyclePhaseV1::Active);
    assert_eq!(opened.lifecycle().state().logical_cycles().len(), 2);
    assert_eq!(store.counts().1, before_open + 1);

    let replay = service.reconcile_same_session_next_cycle(&project_id, &input).unwrap();
    assert_eq!(replay.disposition(), LifecycleCommitDisposition::AlreadyPresent);
    assert_eq!(store.counts().1, before_open + 1);
    let changed = SameSessionNextCycleInputV1::new(
        "2026-08-01T12:00:01+09:00",
        "session-1",
        "cycle-2-turn",
        "cycle-2",
        anchor("cycle-2-entry", 1),
    );
    assert!(matches!(
        service.reconcile_same_session_next_cycle(&project_id, &changed),
        Err(ProjectHistoryReconciliationError::ExistingBoundaryMismatch("논리 싸이클 열기"))
    ));
    assert_eq!(store.counts().1, before_open + 1);
}
