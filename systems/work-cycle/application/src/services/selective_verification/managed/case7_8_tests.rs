//! New direct boundary scenarios derived from the Case7/8 incident, not a host/job-cycle replay.
//! Observations below are explicit test inputs; no project command, agent, or old test is run.
use super::*;
use crate::ports::canonical_evidence_store::*;
use crate::services::canonical_evidence_service::CanonicalEvidenceService;
use ody_domain::canonical_cycle::{CycleState, JudgmentKind as J, NextDecision as N, WaitReason};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjectionInput, ReportInjectionContract,
    STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT,
};
use ody_domain::canonical_evidence::{
    CanonicalSourceEnvelope, CanonicalSourceInput, CycleStateFingerprint, PersistedControlKind,
    ProvenanceRef, RuntimeProvenance, Sha256Digest,
};
use std::{
    num::NonZeroU64,
    sync::{Arc, Mutex},
};

#[derive(Clone)]
struct Store(Arc<Mutex<Vec<StoredCanonicalSource>>>);
impl CanonicalEvidenceStore for Store {
    fn commit(
        &self,
        command: &CanonicalSourceCommit,
    ) -> CanonicalStoreResult<CanonicalCommitReceipt> {
        let mut rows = self.0.lock().unwrap();
        assert_eq!(command.expected_previous_order(), rows.len() as u64);
        let order = NonZeroU64::new(rows.len() as u64 + 1).unwrap();
        let receipt = CanonicalCommitReceipt::new(
            CommitDisposition::Appended,
            order,
            command.source().envelope_hash(),
            command.after_state(),
        );
        rows.push(StoredCanonicalSource::new(
            order,
            command.source().clone(),
            command.before_state(),
            command.after_state(),
            command.action().cloned(),
        ));
        Ok(receipt)
    }
    fn read_source(
        &self,
        _: &str,
        id: &str,
    ) -> CanonicalStoreResult<Option<StoredCanonicalSource>> {
        Ok(self.0.lock().unwrap().iter().find(|r| r.source().record_id() == id).cloned())
    }
    fn read_cycle(&self, _: &str) -> CanonicalStoreResult<Vec<StoredCanonicalSource>> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn read_head(&self, _: &str) -> CanonicalStoreResult<Option<CanonicalCycleHead>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .last()
            .map(|r| CanonicalCycleHead::new(r.order(), r.after_state())))
    }
}

fn state8() -> CycleState {
    let mut s = CycleState::start();
    let steps = [
        (J::RequestAccepted, N::Enter(CanonicalStage::OrchestraPlan)),
        (
            J::PlanReadyForApproval,
            N::Wait { reason: WaitReason::UserApproval, resume_at: CanonicalStage::UserApproval },
        ),
        (J::Approved, N::Enter(CanonicalStage::ImplementationPlanning)),
        (J::AcceptedForCodegen, N::Enter(CanonicalStage::Implementation)),
        (J::AcceptedForReview, N::Enter(CanonicalStage::Review)),
        (J::AcceptedFixList, N::Enter(CanonicalStage::Correction)),
        (J::AcceptedForTest, N::Enter(CanonicalStage::Verification)),
    ];
    for (j, n) in steps {
        if matches!(s.view(), ody_domain::canonical_cycle::CycleStateView::Waiting { .. }) {
            s = s.resume_wait(WaitReason::UserApproval).unwrap();
        }
        s = s.apply_judgment(j, "approved test scenario", n).unwrap().next_state();
    }
    s
}

fn runtime(worker: bool) -> RuntimeProvenance {
    let k = |s| ProvenanceRef::known("case7 observation", s).unwrap();
    RuntimeProvenance::new(
        k("case7-session"),
        k("case7-turn"),
        k(if worker { "examiner" } else { "conductor" }),
        if worker { k("worker-runtime") } else { ProvenanceRef::NotApplicable },
        if worker { k("conductor") } else { ProvenanceRef::NotApplicable },
    )
}

fn row(
    rows: &mut Vec<StoredCanonicalSource>,
    state: CycleState,
    id: &str,
    kind: CanonicalSourceKind,
    payload: Vec<u8>,
    related: Vec<String>,
    control: Option<PersistedControlKind>,
) {
    let worker = kind == CanonicalSourceKind::AgentReturn
        || control == Some(PersistedControlKind::VerificationExecution);
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.into(),
            cycle_id: "case7-live-inputs".into(),
            source_ref: if worker && control.is_some() {
                format!("program-verification:{id}")
            } else {
                format!("scenario:{id}")
            },
            stage: if id == "root" {
                CanonicalStage::UserRequest
            } else {
                CanonicalStage::Verification
            },
            role: if id == "root" || kind == CanonicalSourceKind::UserBoundary {
                CanonicalRole::User
            } else if worker {
                CanonicalRole::Test
            } else {
                CanonicalRole::Orchestra
            },
            kind,
            captured_at: "scenario-time".into(),
            runtime: runtime(worker),
            related_source_record_ids: related,
        },
        payload,
    )
    .unwrap();
    let action = control.map(|k| {
        PersistedCycleAction::control(
            state,
            k,
            crate::services::code_change_evidence::projection(source.payload()),
        )
        .unwrap()
    });
    rows.push(StoredCanonicalSource::new(
        NonZeroU64::new(rows.len() as u64 + 1).unwrap(),
        source,
        CycleStateFingerprint::of(state),
        CycleStateFingerprint::of(state),
        action,
    ));
}

fn captured() -> String {
    let definition = json!({"version":1,"frozen":{
        "source":[{"id":"all-source","source":{"kind":"tree","path":".","exclude":["target"]}}],
        "envelope":[{"id":"verifier","source":{"kind":"file","path":"check.rs","allow_missing":false}}],
        "binary":[{"id":"candidate","source":{"kind":"file","path":"candidate","allow_missing":false}}]},
        "checks":[{"id":"syntax","acceptance":"approved source has valid syntax","dependencies":[{"id":"branch","source":{"kind":"file","path":"check.rs","allow_missing":false}}],
        "command":{"program":"/approved/check","args":["syntax"],"cwd":".","environment":{}},"environment_sensitive":false},
        {"id":"behavior","acceptance":"approved behavior is preserved","dependencies":[{"id":"branch","source":{"kind":"file","path":"check.rs","allow_missing":false}}],
        "command":{"program":"/approved/check","args":["behavior"],"cwd":".","environment":{}},"environment_sensitive":true}]});
    let observed = |key: &str| Input {
        key: key.into(),
        sha256: Sha256Digest::of_payload(format!("case7 observed {key}").as_bytes()).to_string(),
    };
    let snapshot = Snapshot {
        frozen: ["source", "envelope", "binary"].into_iter().map(observed).collect(),
        checks: ["syntax", "behavior"]
            .into_iter()
            .map(|id| {
                (
                    id.into(),
                    ["dependency:branch", "command", "executable"]
                        .into_iter()
                        .map(observed)
                        .collect(),
                )
            })
            .collect(),
    };
    capture_request(&json!({"schema":REQUEST_SCHEMA,"current_task":"check the approved two requirements",
        "change_summary":"initial observed inputs", "definition":definition,
        "selections":[{"id":"syntax","action":{"kind":"execute"},"reason":"first observation","reviewed_changes":[]},
        {"id":"behavior","action":{"kind":"execute"},"reason":"current environment","reviewed_changes":[]}],
        "execution_order":["syntax","behavior"]}).to_string(),snapshot).unwrap()
}

fn instruction(state: CycleState, text: String, dispatch: &str) -> CompleteDelegatedInjection {
    CompleteDelegatedInjection::new_with_return_correlation(
        state,
        CompleteDelegatedInjectionInput {
            cycle_id: "case7-live-inputs".into(),
            dispatch_id: dispatch.into(),
            target_role: CanonicalRole::Test,
            logical_agent_id: "examiner".into(),
            expected_logical_parent_id: "conductor".into(),
            expected_runtime_session_id: "case7-session".into(),
            expected_runtime_turn_id: "case7-turn".into(),
            purpose: "verify two approved requirements".into(),
            relevant_context: "status questions can arrive during execution".into(),
            work_information: "use actual receipts".into(),
            expected_output: STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT.into(),
            approved_scope: "two checks".into(),
            approval_evidence_record_id: "approval".into(),
            orchestra_plan: "two checks".into(),
            orchestra_plan_revision: "plan-v1".into(),
            orchestra_plan_record_id: "plan".into(),
            stage_work_input: text,
            architecture_constraints: "root interprets input".into(),
            existing_structure_constraints: "preserve old observations".into(),
            cautions: "do not repeat a started check".into(),
            key_information: "freeze inputs".into(),
            previous_judgment_record_id: "start-testing".into(),
            previous_next_decision: N::Enter(CanonicalStage::Verification),
            report_contract: ReportInjectionContract::NotApplicable,
            success_criteria: "all approved requirements".into(),
            stop_criteria: "first real failure or changed task".into(),
        },
    )
    .unwrap()
}

struct Scene {
    state: CycleState,
    rows: Vec<StoredCanonicalSource>,
    injection: CompleteDelegatedInjection,
}
impl Scene {
    fn fresh() -> Self {
        let state = state8();
        let mut rows = vec![];
        for (id, kind) in [
            ("root", CanonicalSourceKind::UserBoundary),
            ("plan", CanonicalSourceKind::OrchestraPlan),
            ("approval", CanonicalSourceKind::UserApproval),
        ] {
            row(&mut rows, state, id, kind, id.as_bytes().to_vec(), vec![], None);
        }
        let text = super::super::prepare(
            &captured(),
            &rows,
            DelegatedAttempt::from_active(state).unwrap(),
            "case7-session",
            "case7-turn",
        )
        .unwrap();
        let injection = instruction(state, text, "first-dispatch");
        row(
            &mut rows,
            state,
            "first-instruction",
            CanonicalSourceKind::InjectionBundle,
            injection.encode(),
            vec![],
            None,
        );
        Self { state, rows, injection }
    }
    fn input(&mut self, id: &str, text: &str) {
        row(
            &mut self.rows,
            self.state,
            id,
            CanonicalSourceKind::UserBoundary,
            text.as_bytes().to_vec(),
            vec![],
            None,
        );
    }
    fn review(&mut self, id: &str, decision: &str) -> String {
        let store = Store(Arc::new(Mutex::new(self.rows.clone())));
        let service = CanonicalEvidenceService::new(store.clone());
        let review=input_review::append(&service,&self.rows,self.state,&self.injection,
            &json!({"through":id,"decision":decision,"reason":"Read the exact input and compared its effect on scope, inputs and acceptance."}).to_string(),"review-time").unwrap();
        self.rows = store.0.lock().unwrap().clone();
        review
    }
    fn observation(&mut self, check: &str, event: execution::Event) {
        self.observation_version(check, event, "ody.verification-run.v2");
    }
    fn observation_version(&mut self, check: &str, event: execution::Event, schema: &str) {
        let owner = self
            .rows
            .iter()
            .rev()
            .find(|r| r.source().kind() == CanonicalSourceKind::InjectionBundle)
            .unwrap()
            .source()
            .record_id()
            .to_owned();
        let event = serde_json::to_value(event).unwrap();
        let id = execution::run_id(&self.injection, check);
        let payload = json!({"schema":schema,"run_id":id,"injection_record_id":owner,
            "binding_record_id":"scenario-binding","check_id":check,"event":event});
        row(
            &mut self.rows,
            self.state,
            &format!("{id}:{}", event["kind"].as_str().unwrap()),
            CanonicalSourceKind::RuntimeBoundary,
            serde_json::to_vec(&payload).unwrap(),
            vec![owner, "scenario-binding".into()],
            Some(PersistedControlKind::VerificationExecution),
        );
    }
    fn snapshot(&self) -> Snapshot {
        plan(&self.injection).unwrap().unwrap().managed.unwrap().snapshot
    }
    fn finish(&mut self, check: &str, exit: i32) {
        let prefix = format!(
            ".xavi/validation/case7-live-inputs/stage8-attempt{}/",
            self.injection.attempt().sequence()
        );
        let artifacts = execution::output_names(check)
            .map(|name| execution::Artifact {
                path: format!("{prefix}{name}"),
                sha256: Sha256Digest::of_payload(b"observed log").to_string(),
            })
            .to_vec();
        self.observation(
            check,
            execution::Event::Finished {
                pid: 71,
                exit_code: Some(exit),
                after: Some(self.snapshot()),
                artifacts,
                error: None,
            },
        );
    }
    fn reused_pass() -> Self {
        let mut s = Self::fresh();
        s.finish("syntax", 0);
        s.observation(execution::RESULT_CHECK, execution::Event::Sealed { after: s.snapshot() });
        let payload = result(
            &s.injection,
            &s.rows,
            "syntax completed; behavior unrun",
            "test observation inputs only",
        )
        .unwrap();
        row(
            &mut s.rows,
            s.state,
            "original-return",
            CanonicalSourceKind::AgentReturn,
            payload.into_bytes(),
            vec!["first-instruction".into()],
            None,
        );
        let origin = SourceRef::of(s.rows.last().unwrap());
        s.state = s
            .state
            .apply_judgment(J::RetryTest, "finish the remaining requirement", N::RetryCurrent)
            .unwrap()
            .next_state();
        let mut work = super::super::decode(&captured()).unwrap().unwrap();
        work.checks[0].action = Action::Adopt { source: origin };
        work.execution_order = vec!["behavior".into()];
        let text = super::super::prepare(
            &serde_json::to_string(&work).unwrap(),
            &s.rows,
            DelegatedAttempt::from_active(s.state).unwrap(),
            "case7-session",
            "case7-turn",
        )
        .unwrap();
        s.injection = instruction(s.state, text, "remaining-dispatch");
        row(
            &mut s.rows,
            s.state,
            "remaining-instruction",
            CanonicalSourceKind::InjectionBundle,
            s.injection.encode(),
            vec![],
            None,
        );
        s
    }
}

#[test]
fn case7_question_after_dispatch_keeps_pass_and_same_attempt() {
    let mut s = Scene::reused_pass();
    let before = s.injection.encode();
    let origin =
        s.rows.iter().find(|r| r.source().record_id() == "original-return").unwrap().clone();
    assert!(allow_start(&s.injection, &s.rows, "behavior").is_ok());
    s.input("question", "Why is this taking so long?");
    assert!(
        allow_start(&s.injection, &s.rows, "behavior")
            .unwrap_err()
            .contains("awaiting-input-review")
    );
    s.review("question", "continue-unchanged");
    assert!(allow_start(&s.injection, &s.rows, "behavior").is_ok());
    assert_eq!(before, s.injection.encode());
    assert!(s.rows.contains(&origin));
    assert_eq!(input_review::view(&s.injection, &s.rows).unwrap()["state"], "reviewed");
}

#[test]
fn case7_input_between_checks_waits_without_losing_previous_pass_or_failure() {
    let mut s = Scene::fresh();
    s.finish("syntax", 0);
    s.input("between", "What is the current progress?");
    s.review("between", "continue-unchanged");
    assert!(allow_start(&s.injection, &s.rows, "behavior").is_ok());
    s.input("later", "Also change the acceptance requirement.");
    assert!(allow_start(&s.injection, &s.rows, "behavior").is_err());
    s.review("later", "change-required");
    assert!(allow_start(&s.injection, &s.rows, "behavior").is_err());
    let mut failed = Scene::fresh();
    failed.finish("syntax", 1);
    failed.input("status", "progress?");
    failed.review("status", "continue-unchanged");
    assert!(
        allow_start(&failed.injection, &failed.rows, "behavior")
            .unwrap_err()
            .contains("이전 검사 실패")
    );
}

#[test]
fn case7_explicit_review_does_not_hide_input_or_acceptance_changes() {
    let mut s = Scene::reused_pass();
    s.input("q", "status?");
    s.review("q", "continue-unchanged");
    let mut changed = s.snapshot();
    changed.frozen[0].sha256 = Sha256Digest::of_payload(b"changed product").to_string();
    assert!(matches_snapshot(&s.injection, &changed).is_err());
    let mut work = plan(&s.injection).unwrap().unwrap();
    input_review::apply(&s.injection, &s.rows, &mut work).unwrap();
    work.checks[0].acceptance = "a new requirement".into();
    assert!(super::super::validate_adoptions(&work, &s.rows).is_err());
}

#[test]
fn case7_root_review_is_exact_and_return_review_cannot_restart_assignment() {
    let mut s = Scene::fresh();
    s.input("q1", "progress?");
    s.input("q2", "explain the remaining work");
    let id = s.review("q2", "continue-unchanged");
    let review = s.rows.pop().unwrap();
    input_review::validate_record(&review, &s.rows).unwrap();
    review.validate_direct_lineage(&s.rows).unwrap();
    review.validate_replay(s.state).unwrap();
    let mut body: Value = serde_json::from_slice(review.source().payload()).unwrap();
    body["inputs"].as_array_mut().unwrap().remove(0);
    let bad = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: review.source().record_id().into(),
            cycle_id: "case7-live-inputs".into(),
            source_ref: review.source().source_ref().into(),
            stage: CanonicalStage::Verification,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::RuntimeBoundary,
            captured_at: "review-time".into(),
            runtime: runtime(false),
            related_source_record_ids: review.source().related_source_record_ids().to_vec(),
        },
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    let bad = StoredCanonicalSource::new(
        review.order(),
        bad,
        review.before_state(),
        review.after_state(),
        review.action().cloned(),
    );
    assert!(input_review::validate_record(&bad, &s.rows).is_err());
    row(
        &mut s.rows,
        s.state,
        "actual-return",
        CanonicalSourceKind::AgentReturn,
        b"actual final return".to_vec(),
        vec!["first-instruction".into()],
        None,
    );
    s.review("q2", "continue-unchanged");
    assert!(
        input_review::require_unchanged(&s.injection, &s.rows)
            .unwrap_err()
            .contains("이미 반환")
    );
    assert!(
        input_review::notice_record(&[review.clone()], &input_review::notice_message(&id))
            .is_some()
    );
    assert!(
        input_review::notice_record(
            &[review],
            &(input_review::notice_message(&id) + " run another command")
        )
        .is_none()
    );
}

#[test]
fn case7_review_control_roundtrips_without_changing_state_or_legacy_receipts() {
    let mut s = Scene::fresh();
    let snapshot = s.snapshot();
    s.observation_version(
        execution::RESULT_CHECK,
        execution::Event::Sealed { after: snapshot },
        "ody.verification-run.v1",
    );
    let old = s.rows.last().unwrap().clone();
    s.input("q", "status?");
    s.review("q", "continue-unchanged");
    let row = s.rows.last().unwrap();
    let action = row.action().unwrap();
    assert_eq!(PersistedCycleAction::decode(&action.encode()).unwrap(), *action);
    assert_eq!(row.before_state(), row.after_state());
    assert!(s.rows.contains(&old));
    assert!(matches!(execution::decode(&old).unwrap().event, execution::Event::Sealed { .. }));
}

#[test]
fn case7_input_after_seal_is_reviewed_before_judgment_without_fabricating_fail() {
    use crate::services::delegated_lifecycle_service::stage8_pair_with_input_review;
    use ody_domain::canonical_delegation::Stage8CheckMatrixOutcome;
    let mut s = Scene::fresh();
    s.finish("syntax", 0);
    s.finish("behavior", 0);
    s.observation(execution::RESULT_CHECK, execution::Event::Sealed { after: s.snapshot() });
    let exact = result(
        &s.injection,
        &s.rows,
        "both original requirements completed",
        "new request is a separate meaning decision",
    )
    .unwrap();
    let outcome =
        super::super::validate_return_with_records(&s.injection, exact.as_bytes(), &s.rows)
            .unwrap()
            .outcome();
    assert_eq!(outcome, Stage8CheckMatrixOutcome::Pass);
    row(
        &mut s.rows,
        s.state,
        "received-final",
        CanonicalSourceKind::AgentReturn,
        exact.into_bytes(),
        vec!["first-instruction".into()],
        None,
    );
    s.input("late-change", "Change the acceptance requirement before reporting completion.");
    assert!(
        stage8_pair_with_input_review(
            &s.injection,
            &s.rows,
            outcome,
            J::AcceptedForReport,
            N::Enter(CanonicalStage::ReportClose)
        )
        .is_err()
    );
    s.review("late-change", "change-required");
    assert!(
        !stage8_pair_with_input_review(
            &s.injection,
            &s.rows,
            outcome,
            J::AcceptedForReport,
            N::Enter(CanonicalStage::ReportClose)
        )
        .unwrap()
    );
    assert!(
        stage8_pair_with_input_review(
            &s.injection,
            &s.rows,
            outcome,
            J::VerificationPlanRevisionRequired,
            N::Enter(CanonicalStage::OrchestraPlan)
        )
        .unwrap()
    );
    assert!(input_review::require_unchanged(&s.injection, &s.rows).is_err());
}

#[test]
fn case7_later_question_does_not_hide_or_clear_a_changed_task() {
    let mut s = Scene::fresh();
    s.input("change", "Change the approved acceptance condition.");
    s.review("change", "change-required");
    s.input("question", "Which results have already completed?");
    let view = input_review::view(&s.injection, &s.rows).unwrap();
    assert_eq!(view["state"], "awaiting-input-review");
    assert_eq!(view["change_required"], true);
    assert!(input_review::require_reviewed(&s.injection, &s.rows).is_err());
    s.review("question", "continue-unchanged");
    assert_eq!(input_review::view(&s.injection, &s.rows).unwrap()["state"], "change-required");
    input_review::require_reviewed(&s.injection, &s.rows).unwrap();
    assert!(allow_start(&s.injection, &s.rows, "syntax").is_err());
}

#[test]
fn case7_review_rejects_a_wrong_root_reference_or_replaced_instruction() {
    let mut s = Scene::fresh();
    s.input("question", "progress?");
    s.review("question", "continue-unchanged");
    let review = s.rows.pop().unwrap();
    let mut body: Value = serde_json::from_slice(review.source().payload()).unwrap();
    body["root"] = serde_json::to_value(SourceRef::of(&s.rows[1])).unwrap();
    let altered = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: review.source().record_id().into(),
            cycle_id: "case7-live-inputs".into(),
            source_ref: review.source().source_ref().into(),
            stage: CanonicalStage::Verification,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::RuntimeBoundary,
            captured_at: "review-time".into(),
            runtime: runtime(false),
            related_source_record_ids: review.source().related_source_record_ids().to_vec(),
        },
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    let altered = StoredCanonicalSource::new(
        review.order(),
        altered,
        review.before_state(),
        review.after_state(),
        review.action().cloned(),
    );
    assert!(input_review::validate_record(&altered, &s.rows).unwrap_err().contains("현재 루트"));
    let replacement =
        instruction(s.state, s.injection.stage_work_input().into(), "different-dispatch");
    row(
        &mut s.rows,
        s.state,
        "replacement-instruction",
        CanonicalSourceKind::InjectionBundle,
        replacement.encode(),
        vec![],
        None,
    );
    assert!(
        input_review::validate_record(&review, &s.rows).unwrap_err().contains("현재 작업")
    );
}

#[test]
fn case7_historical_check_view_does_not_request_review_in_another_stage() {
    let mut s = Scene::fresh();
    s.input("question", "progress?");
    let view = super::super::current_view(&s.rows).unwrap().unwrap();
    assert_eq!(view["input_review"]["state"], "awaiting-input-review");
    let later = s
        .state
        .apply_judgment(
            J::VerificationCorrectionRequired,
            "prepare the missing artifact",
            N::Enter(CanonicalStage::Correction),
        )
        .unwrap()
        .next_state();
    row(
        &mut s.rows,
        later,
        "later-input",
        CanonicalSourceKind::UserBoundary,
        b"clarification during correction".to_vec(),
        vec![],
        None,
    );
    let view = super::super::current_view(&s.rows).unwrap().unwrap();
    assert!(view["input_review"].is_null());
    assert_eq!(view["instruction_record_id"], "first-instruction");
}
