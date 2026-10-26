//! Fresh append/service boundary checks for the Case2 return review.
//! The store double measures memo admission on independent allocations; it does not simulate
//! SQLite, a full Stage1–7 ledger, process execution, or a host work cycle.
use super::*;
use crate::ports::canonical_evidence_store::{
    CanonicalCommitReceipt, CanonicalCycleHead, CanonicalEvidenceStore, CanonicalSourceCommit,
    CanonicalStoreError, CanonicalStoreErrorKind, CanonicalStoreResult,
};
use crate::services::delegated_lifecycle_service::DelegatedValidationMemoFrame;
use ody_domain::canonical_cycle::{JudgmentKind, NextDecision, WaitReason};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjectionInput, ReportInjectionContract,
    STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT,
};
use ody_domain::canonical_evidence::{ProvenanceRef, RuntimeProvenance};
use std::{
    num::NonZeroU64,
    sync::{Arc, Mutex},
};

const CYCLE: &str = "case2-append-review";
const CHECK: &str = "append-boundary";

fn input(key: &str) -> Input {
    Input { key: key.into(), sha256: Sha256Digest::of_payload(key.as_bytes()).to_string() }
}

fn row(
    state: CycleState,
    order: u64,
    id: &str,
    kind: CanonicalSourceKind,
    payload: Vec<u8>,
    related: Vec<String>,
    receipt: bool,
) -> StoredCanonicalSource {
    let runtime = RuntimeProvenance::new(
        ProvenanceRef::known("session", "review-session").unwrap(),
        ProvenanceRef::known("turn", "review-turn").unwrap(),
        ProvenanceRef::known("logical", "review-worker").unwrap(),
        ProvenanceRef::known("runtime", "actual-review-worker").unwrap(),
        ProvenanceRef::known("parent", "review-root").unwrap(),
    );
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.into(),
            cycle_id: CYCLE.into(),
            source_ref: if receipt {
                format!("program-verification:{id}")
            } else {
                format!("review:{id}")
            },
            stage: CanonicalStage::Verification,
            role: CanonicalRole::Test,
            kind,
            captured_at: "unix-nanos:200".into(),
            runtime,
            related_source_record_ids: related,
        },
        payload,
    )
    .unwrap();
    let action = receipt.then(|| {
        PersistedCycleAction::control(
            state,
            PersistedControlKind::VerificationExecution,
            crate::services::code_change_evidence::projection(source.payload()),
        )
        .unwrap()
    });
    StoredCanonicalSource::new(
        NonZeroU64::new(order).unwrap(),
        source,
        CycleStateFingerprint::of(state),
        CycleStateFingerprint::of(state),
        action,
    )
}

fn append_input() -> (CycleState, Vec<StoredCanonicalSource>) {
    let mut state = CycleState::start()
        .apply_judgment(
            JudgmentKind::RequestAccepted,
            "prepare boundary input",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .unwrap()
        .next_state();
    state = state
        .apply_judgment(
            JudgmentKind::PlanReadyForApproval,
            "plan ready",
            NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            },
        )
        .unwrap()
        .next_state()
        .resume_wait(WaitReason::UserApproval)
        .unwrap();
    for (judgment, stage) in [
        (JudgmentKind::Approved, CanonicalStage::ImplementationPlanning),
        (JudgmentKind::AcceptedForCodegen, CanonicalStage::Implementation),
        (JudgmentKind::AcceptedForReview, CanonicalStage::Review),
        (JudgmentKind::AcceptedFixList, CanonicalStage::Correction),
        (JudgmentKind::AcceptedForTest, CanonicalStage::Verification),
    ] {
        state = state
            .apply_judgment(judgment, "direct boundary input", NextDecision::Enter(stage))
            .unwrap()
            .next_state();
    }
    let mut records = vec![
        row(
            state,
            1,
            "review-plan",
            CanonicalSourceKind::OrchestraPlan,
            b"append review plan".to_vec(),
            vec![],
            false,
        ),
        row(
            state,
            2,
            "review-approval",
            CanonicalSourceKind::UserApproval,
            b"append review approval".to_vec(),
            vec![],
            false,
        ),
    ];
    let dependency = Dependency {
        id: "boundary".into(),
        source: InputSource::File { path: "boundary.rs".into(), allow_missing: false },
    };
    let definition = Definition {
        version: 2,
        frozen: BTreeMap::from([
            (
                "source".into(),
                vec![Dependency {
                    id: "project".into(),
                    source: InputSource::Tree { path: ".".into(), exclude: vec!["target".into()] },
                }],
            ),
            ("envelope".into(), vec![dependency.clone()]),
            ("binary".into(), vec![dependency.clone()]),
        ]),
        checks: vec![CheckDefinition {
            id: CHECK.into(),
            acceptance: "append releases its borrowed context before storage".into(),
            dependencies: vec![dependency],
            environment_sensitive: false,
            command: Command {
                program: "/usr/bin/true".into(),
                args: vec![],
                cwd: ".".into(),
                environment: BTreeMap::new(),
                argument_bindings: BTreeMap::new(),
            },
        }],
    };
    let snapshot = Snapshot {
        frozen: ["source", "envelope", "binary"].map(input).to_vec(),
        checks: BTreeMap::from([(
            CHECK.into(),
            ["dependency:boundary", "command", "executable"].map(input).to_vec(),
        )]),
    };
    let request = json!({"schema":REQUEST_SCHEMA,"current_task":"review append lifetime",
        "change_summary":"scope the validation context", "definition":definition,
        "selections":[{"id":CHECK,"action":{"kind":"execute"},"reason":"new boundary regression","reviewed_changes":[]}],
        "execution_order":[CHECK]}).to_string();
    let captured = capture_request(&request, snapshot.clone()).unwrap();
    let prepared = crate::services::selective_verification::prepare(
        &captured,
        &records,
        DelegatedAttempt::from_active(state).unwrap(),
        "review-session",
        "review-turn",
    )
    .unwrap();
    let injection = CompleteDelegatedInjection::new_with_return_correlation(
        state,
        CompleteDelegatedInjectionInput {
            cycle_id: CYCLE.into(),
            dispatch_id: "review-dispatch".into(),
            target_role: CanonicalRole::Test,
            logical_agent_id: "review-worker".into(),
            expected_logical_parent_id: "review-root".into(),
            expected_runtime_session_id: "review-session".into(),
            expected_runtime_turn_id: "review-turn".into(),
            purpose: "check append service boundary".into(),
            relevant_context: "review of Case2 context lifetime".into(),
            work_information: "one literal check; no process is started by this unit test".into(),
            expected_output: STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT.into(),
            approved_scope: "append context regression".into(),
            approval_evidence_record_id: "review-approval".into(),
            orchestra_plan: "preserve exact append and readback".into(),
            orchestra_plan_revision: "review-r1".into(),
            orchestra_plan_record_id: "review-plan".into(),
            stage_work_input: prepared,
            architecture_constraints: "keep I/O in the store".into(),
            existing_structure_constraints: "preserve receipt identity".into(),
            cautions: "not a full cycle replay".into(),
            key_information: "store snapshots have independent allocation".into(),
            previous_judgment_record_id: "review-correction".into(),
            previous_next_decision: NextDecision::Enter(CanonicalStage::Verification),
            report_contract: ReportInjectionContract::NotApplicable,
            success_criteria: "store owns its own memo frame".into(),
            stop_criteria: "any append or readback mismatch".into(),
        },
    )
    .unwrap();
    records.push(row(
        state,
        3,
        "review-instruction",
        CanonicalSourceKind::InjectionBundle,
        injection.encode(),
        vec!["review-plan".into(), "review-approval".into()],
        false,
    ));
    records.push(row(
        state,
        4,
        "review-binding",
        CanonicalSourceKind::RuntimeBoundary,
        b"prior worker identity supplied to the append boundary".to_vec(),
        vec!["review-instruction".into()],
        false,
    ));
    let reservation = Receipt {
        schema: SCHEMA.into(),
        run_id: run_id(&injection, CHECK),
        injection_record_id: "review-instruction".into(),
        binding_record_id: "review-binding".into(),
        check_id: CHECK.into(),
        command: recorded_command(&injection, &records, CHECK).unwrap(),
        event: Event::Reserved { before: snapshot },
    };
    records.push(row(
        state,
        5,
        &format!("{}:reserved", reservation.run_id),
        CanonicalSourceKind::RuntimeBoundary,
        serde_json::to_vec(&reservation).unwrap(),
        vec!["review-instruction".into(), "review-binding".into()],
        true,
    ));
    (state, records)
}

struct Memory {
    rows: Vec<StoredCanonicalSource>,
    probes: Vec<(&'static str, usize)>,
    commits: usize,
    fail_commit: bool,
}

#[derive(Clone)]
struct BoundaryStore(Arc<Mutex<Memory>>);

impl BoundaryStore {
    fn new(rows: &[StoredCanonicalSource], fail_commit: bool) -> Self {
        Self(Arc::new(Mutex::new(Memory {
            rows: rows.to_vec(),
            probes: vec![],
            commits: 0,
            fail_commit,
        })))
    }

    fn probe(&self, phase: &'static str) {
        // Model the allocation boundary used by SQLite capture/decode, not its validation.
        // Counting the callback tests the actual memo's admission policy without adding hooks.
        let independent = self.0.lock().unwrap().rows.clone();
        let frame = DelegatedValidationMemoFrame::enter(&independent);
        let mut evaluations = 0;
        for _ in 0..2 {
            frame
                .replay_state(|| {
                    evaluations += 1;
                    Ok::<_, ()>(CycleState::start())
                })
                .unwrap();
        }
        self.0.lock().unwrap().probes.push((phase, evaluations));
    }
}

impl CanonicalEvidenceStore for BoundaryStore {
    fn commit(
        &self,
        command: &CanonicalSourceCommit,
    ) -> CanonicalStoreResult<CanonicalCommitReceipt> {
        self.probe("commit");
        let mut memory = self.0.lock().unwrap();
        memory.commits += 1;
        if memory.fail_commit {
            return Err(CanonicalStoreError::new(
                CanonicalStoreErrorKind::Storage,
                "review-store-failure",
            ));
        }
        let (stored, disposition) = if let Some(existing) =
            memory.rows.iter().find(|r| r.source().record_id() == command.source().record_id())
        {
            assert!(existing.matches_commit(command));
            (existing.clone(), CommitDisposition::AlreadyPresent)
        } else {
            assert_eq!(
                command.expected_previous_order(),
                memory.rows.last().unwrap().order().get()
            );
            let stored = StoredCanonicalSource::new(
                NonZeroU64::new(command.expected_previous_order() + 1).unwrap(),
                command.source().clone(),
                command.before_state(),
                command.after_state(),
                command.action().cloned(),
            );
            memory.rows.push(stored.clone());
            (stored, CommitDisposition::Appended)
        };
        Ok(CanonicalCommitReceipt::new(
            disposition,
            stored.order(),
            stored.source().envelope_hash(),
            stored.after_state(),
        ))
    }

    fn read_source(
        &self,
        cycle_id: &str,
        record_id: &str,
    ) -> CanonicalStoreResult<Option<StoredCanonicalSource>> {
        self.probe("read_source");
        Ok(self
            .0
            .lock()
            .unwrap()
            .rows
            .iter()
            .find(|r| r.source().cycle_id() == cycle_id && r.source().record_id() == record_id)
            .cloned())
    }

    fn read_cycle(&self, _: &str) -> CanonicalStoreResult<Vec<StoredCanonicalSource>> {
        panic!("append and exact readback must not call service.read_cycle")
    }

    fn read_head(&self, cycle_id: &str) -> CanonicalStoreResult<Option<CanonicalCycleHead>> {
        self.probe("read_head");
        Ok(self
            .0
            .lock()
            .unwrap()
            .rows
            .iter()
            .rev()
            .find(|r| r.source().cycle_id() == cycle_id)
            .map(|r| CanonicalCycleHead::new(r.order(), r.after_state())))
    }
}

fn observe(
    service: &CanonicalEvidenceService,
    state: CycleState,
    records: &[StoredCanonicalSource],
    pid: u32,
) -> Result<bool> {
    append(
        service,
        records,
        state,
        &records[2],
        &records[3],
        CHECK,
        Event::Started { pid },
        "unix-nanos:201",
    )
}

#[test]
fn case2_append_review_releases_snapshot_before_commit_and_readback() {
    let (state, records) = append_input();
    let store = BoundaryStore::new(&records, false);
    let service = CanonicalEvidenceService::new(store.clone());
    assert_eq!(observe(&service, state, &records, 7021), Ok(true));
    let saved = store.0.lock().unwrap().rows.clone();
    assert_eq!(&saved[..records.len()], records.as_slice());
    let last = saved.last().unwrap();
    assert_eq!(decode(last).unwrap().event, Event::Started { pid: 7021 });
    assert_eq!(last.before_state(), last.after_state());
    assert_eq!(observe(&service, state, &saved, 7021), Ok(false));
    assert_eq!(store.0.lock().unwrap().commits, 1);
    // Replaying with a stale caller snapshot must retain AlreadyPresent and exact readback.
    assert_eq!(observe(&service, state, &records, 7021), Ok(false));
    let memory = store.0.lock().unwrap();
    assert_eq!(memory.rows, saved);
    assert_eq!(memory.commits, 2);
    assert_eq!(
        memory.probes,
        vec![
            ("commit", 1),
            ("read_source", 1),
            ("read_head", 1),
            ("commit", 1),
            ("read_source", 1),
            ("read_head", 1)
        ],
        "append's previous snapshot must not disable the store snapshot's memo"
    );
}

#[test]
fn case2_append_review_preserves_conflict_and_storage_error() {
    let (state, records) = append_input();
    let store = BoundaryStore::new(&records, true);
    let service = CanonicalEvidenceService::new(store.clone());
    assert!(observe(&service, state, &records, 7022).unwrap_err().contains("review-store-failure"));
    {
        let memory = store.0.lock().unwrap();
        assert_eq!(memory.rows, records);
        assert_eq!(memory.commits, 1);
        assert_eq!(memory.probes, vec![("commit", 1)]);
    }
    // An error may not keep the caller's TLS frame alive into the next append.
    store.0.lock().unwrap().fail_commit = false;
    assert_eq!(observe(&service, state, &records, 7022), Ok(true));
    let saved = store.0.lock().unwrap().rows.clone();
    assert!(
        observe(&service, state, &saved, 9999)
            .unwrap_err()
            .contains("불변 영수증과 충돌")
    );
    let memory = store.0.lock().unwrap();
    assert_eq!(memory.rows, saved);
    assert_eq!(memory.commits, 2);
    assert!(memory.probes.iter().all(|(_, evaluations)| *evaluations == 1));
}
