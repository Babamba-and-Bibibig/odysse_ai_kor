//! Fresh return-review probes: explicit observations and reduced prefixes, never host execution.
use super::*;
use crate::ports::canonical_evidence_store::*;
use crate::services::{
    canonical_evidence_service::CanonicalEvidenceService, delegated_lifecycle_service as lifecycle,
};
use ody_domain::canonical_cycle::{CycleState, JudgmentKind as J, NextDecision as N, WaitReason};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjectionInput, DelegatedDispatchBoundary as Boundary,
    DelegatedDispatchCorrelation, DispatchReservation, ReportInjectionContract,
    ResultReceivedUnjudged, RuntimeIdentityCandidate,
    STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT,
};
use ody_domain::canonical_evidence::{
    CanonicalSourceEnvelope, CanonicalSourceInput, CycleStateFingerprint, PersistedControlKind,
    ProvenanceRef, RuntimeProvenance, Sha256Digest,
};
use std::{
    num::NonZeroU64,
    sync::{Arc, Mutex},
    time::Instant,
};

const CYCLE: &str = "review-stage8-boundaries";
const CHILD: &str = "8916713a-a2bf-4d03-8ebd-cf088344b1fe";

#[test]
fn review_original_return_closes_notice_route_independently_of_followup_wait() {
    let mut p = Probe::new("ody.verification-run.v2");
    let before_return = p.records[..p.records.len() - 1].to_vec();
    assert!(!input_review::original_returned("export-instruction", &before_return));
    assert!(input_review::original_returned("export-instruction", &p.records));
    assert!(!input_review::original_returned("another-instruction", &p.records));
    p.input("post-return-explanation");
    p.review(&Probe::request(
        "post-return-explanation",
        "continue-unchanged",
        "judgment context only",
    ));
    assert!(input_review::original_returned("export-instruction", &p.records));
    assert_eq!(
        input_review::view(&p.instruction, &p.records).unwrap()["assignment_returned"],
        true
    );
    assert!(input_review::require_unchanged(&p.instruction, &p.records).is_err());
}

#[test]
fn review_pending_original_assignment_continues_only_after_explicit_review() {
    let mut p = Probe::new("ody.verification-run.v2");
    // This probe supplies only the four pre-execution observations from its own fixture.
    p.records.truncate(4);
    let original = p.instruction.encode();
    let attempt = p.instruction.attempt();
    p.input("question-before-start");
    assert!(allow_start(&p.instruction, &p.records, "export").is_err());
    p.review(&Probe::request("question-before-start", "continue-unchanged", "explanation only"));
    allow_start(&p.instruction, &p.records, "export").unwrap();
    assert_eq!(p.instruction.encode(), original);
    assert_eq!(p.instruction.attempt(), attempt);
    assert_eq!(
        input_review::view(&p.instruction, &p.records).unwrap()["assignment_returned"],
        false
    );
    p.input("another-question");
    assert!(allow_start(&p.instruction, &p.records, "export").is_err());
}
fn known(value: &str) -> ProvenanceRef {
    ProvenanceRef::known("new review probe", value).unwrap()
}

#[derive(Clone)]
struct Ledger(Arc<Mutex<(Vec<StoredCanonicalSource>, usize)>>);
impl CanonicalEvidenceStore for Ledger {
    fn commit(&self, c: &CanonicalSourceCommit) -> CanonicalStoreResult<CanonicalCommitReceipt> {
        let mut data = self.0.lock().unwrap();
        assert_eq!(c.expected_previous_order(), data.0.len() as u64);
        let at = NonZeroU64::new(data.0.len() as u64 + 1).unwrap();
        data.0.push(StoredCanonicalSource::new(
            at,
            c.source().clone(),
            c.before_state(),
            c.after_state(),
            c.action().cloned(),
        ));
        data.1 += 1;
        Ok(CanonicalCommitReceipt::new(
            CommitDisposition::Appended,
            at,
            c.source().envelope_hash(),
            c.after_state(),
        ))
    }
    fn read_cycle(&self, _: &str) -> CanonicalStoreResult<Vec<StoredCanonicalSource>> {
        Ok(self.0.lock().unwrap().0.clone())
    }
    fn read_source(
        &self,
        _: &str,
        id: &str,
    ) -> CanonicalStoreResult<Option<StoredCanonicalSource>> {
        Ok(self.0.lock().unwrap().0.iter().find(|r| r.source().record_id() == id).cloned())
    }
    fn read_head(&self, _: &str) -> CanonicalStoreResult<Option<CanonicalCycleHead>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .0
            .last()
            .map(|r| CanonicalCycleHead::new(r.order(), r.after_state())))
    }
}

struct Probe {
    state: CycleState,
    records: Vec<StoredCanonicalSource>,
    instruction: CompleteDelegatedInjection,
    snapshot: Snapshot,
    result: ResultReceivedUnjudged,
}
fn push(
    records: &mut Vec<StoredCanonicalSource>,
    state: CycleState,
    id: &str,
    kind: CanonicalSourceKind,
    payload: Vec<u8>,
    links: Vec<String>,
    control: Option<PersistedControlKind>,
) {
    let child = kind == CanonicalSourceKind::AgentReturn
        || control == Some(PersistedControlKind::VerificationExecution);
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.into(),
            cycle_id: CYCLE.into(),
            source_ref: format!("probe:{id}"),
            stage: if id == "root-start" {
                CanonicalStage::UserRequest
            } else {
                CanonicalStage::Verification
            },
            role: if kind == CanonicalSourceKind::UserBoundary {
                CanonicalRole::User
            } else if child {
                CanonicalRole::Test
            } else {
                CanonicalRole::Orchestra
            },
            kind,
            captured_at: "observed-probe".into(),
            related_source_record_ids: links,
            runtime: RuntimeProvenance::new(
                known("review-session"),
                known(if child { "examiner-turn" } else { "root-turn" }),
                known(if child { "export_examiner" } else { "orchestra" }),
                if child { known(CHILD) } else { ProvenanceRef::NotApplicable },
                if child { known("orchestra") } else { ProvenanceRef::NotApplicable },
            ),
        },
        payload,
    )
    .unwrap();
    let action = control.map(|kind| {
        PersistedCycleAction::control(
            state,
            kind,
            crate::services::code_change_evidence::projection(source.payload()),
        )
        .unwrap()
    });
    records.push(StoredCanonicalSource::new(
        NonZeroU64::new(records.len() as u64 + 1).unwrap(),
        source,
        CycleStateFingerprint::of(state),
        CycleStateFingerprint::of(state),
        action,
    ));
}

impl Probe {
    fn new(version: &str) -> Self {
        let mut state = CycleState::start();
        for (kind, next) in [
            (J::RequestAccepted, N::Enter(CanonicalStage::OrchestraPlan)),
            (
                J::PlanReadyForApproval,
                N::Wait {
                    reason: WaitReason::UserApproval,
                    resume_at: CanonicalStage::UserApproval,
                },
            ),
            (J::Approved, N::Enter(CanonicalStage::ImplementationPlanning)),
            (J::AcceptedForCodegen, N::Enter(CanonicalStage::Implementation)),
            (J::AcceptedForReview, N::Enter(CanonicalStage::Review)),
            (J::AcceptedFixList, N::Enter(CanonicalStage::Correction)),
            (J::AcceptedForTest, N::Enter(CanonicalStage::Verification)),
        ] {
            if kind == J::Approved {
                state = state.resume_wait(WaitReason::UserApproval).unwrap();
            }
            state =
                state.apply_judgment(kind, "review fixture authority", next).unwrap().next_state();
        }
        let mut records = vec![];
        for (id, kind) in [
            ("root-start", CanonicalSourceKind::UserBoundary),
            ("export-plan", CanonicalSourceKind::OrchestraPlan),
            ("approval", CanonicalSourceKind::UserApproval),
        ] {
            push(&mut records, state, id, kind, id.as_bytes().to_vec(), vec![], None);
        }
        let identity = |key: &str| Input {
            key: key.into(),
            sha256: Sha256Digest::of_payload(format!("observed-{key}").as_bytes()).to_string(),
        };
        let snapshot = Snapshot {
            frozen: ["source", "envelope", "binary"].into_iter().map(identity).collect(),
            checks: [(
                "export".into(),
                ["dependency:contract", "command", "executable"]
                    .into_iter()
                    .map(identity)
                    .collect(),
            )]
            .into_iter()
            .collect(),
        };
        let file = |id: &str, path: &str| json!({"id":id,"source":{"kind":"file","path":path,"allow_missing":false}});
        let request = json!({"schema":"ody.stage8-work-request.v2","current_task":"verify the approved export contract",
            "change_summary":"fresh observed inputs","definition":{"version":1,"frozen":{
                "source":[{"id":"source-tree","source":{"kind":"tree","path":".","exclude":["target"]}}],
                "envelope":[file("specification","export.spec")],"binary":[file("program","export-tool")]},
                "checks":[{"id":"export","acceptance":"export retains the required fields","dependencies":[file("contract","export.spec")],
                    "command":{"program":"/observed/export-check","args":[],"cwd":".","environment":{}},"environment_sensitive":false}]},
            "selections":[{"id":"export","action":{"kind":"execute"},"reason":"first observed export","reviewed_changes":[]}],"execution_order":["export"]});
        let captured = capture_request(&request.to_string(), snapshot.clone()).unwrap();
        let prepared = super::super::prepare(
            &captured,
            &records,
            DelegatedAttempt::from_active(state).unwrap(),
            "review-session",
            "root-turn",
        )
        .unwrap();
        let instruction = CompleteDelegatedInjection::new_with_return_correlation(
            state,
            CompleteDelegatedInjectionInput {
                cycle_id: CYCLE.into(),
                dispatch_id: "export-dispatch".into(),
                target_role: CanonicalRole::Test,
                logical_agent_id: "export_examiner".into(),
                expected_logical_parent_id: "orchestra".into(),
                expected_runtime_session_id: "review-session".into(),
                expected_runtime_turn_id: "root-turn".into(),
                purpose: "verify export".into(),
                relevant_context: "retained observation context ".repeat(2500),
                work_information: "one approved check".into(),
                expected_output: STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT.into(),
                approved_scope: "export contract".into(),
                approval_evidence_record_id: "approval".into(),
                orchestra_plan: "verify export fields".into(),
                orchestra_plan_revision: "revision-a".into(),
                orchestra_plan_record_id: "export-plan".into(),
                stage_work_input: prepared,
                architecture_constraints: "retain roles".into(),
                existing_structure_constraints: "retain receipts".into(),
                cautions: "never restart a claim".into(),
                key_information: "explicit observed facts".into(),
                previous_judgment_record_id: "approved-test".into(),
                previous_next_decision: N::Enter(CanonicalStage::Verification),
                report_contract: ReportInjectionContract::NotApplicable,
                success_criteria: "required export fields".into(),
                stop_criteria: "failure or changed requirement".into(),
            },
        )
        .unwrap();
        push(
            &mut records,
            state,
            "export-instruction",
            CanonicalSourceKind::InjectionBundle,
            instruction.encode(),
            vec![],
            None,
        );
        for (check, event) in [
            (
                "export",
                execution::Event::Finished {
                    pid: 91,
                    exit_code: Some(0),
                    after: Some(snapshot.clone()),
                    artifacts: vec![],
                    error: None,
                },
            ),
            (execution::RESULT_CHECK, execution::Event::Sealed { after: snapshot.clone() }),
        ] {
            let event = serde_json::to_value(event).unwrap();
            let run = execution::run_id(&instruction, check);
            let body = json!({"schema":version,"run_id":run,"injection_record_id":"export-instruction","binding_record_id":"export-binding","check_id":check,"event":event});
            push(
                &mut records,
                state,
                &format!("{run}:{}", event["kind"].as_str().unwrap()),
                CanonicalSourceKind::RuntimeBoundary,
                serde_json::to_vec(&body).unwrap(),
                vec!["export-instruction".into(), "export-binding".into()],
                Some(PersistedControlKind::VerificationExecution),
            );
        }
        let exact = result(
            &instruction,
            &records,
            "export observation complete",
            "explicit test observations, not a process run",
        )
        .unwrap();
        let correlation = DelegatedDispatchCorrelation::new(
            "export-dispatch",
            "review-session",
            "root-turn",
            "spawn_agent",
            "export-call",
            "export_examiner",
            Sha256Digest::of_payload(b"selected arguments"),
        )
        .unwrap();
        let pre = DispatchReservation::new(instruction.clone(), "export-instruction")
            .unwrap()
            .observe_pre_tool_use(
                "export-pre",
                Boundary::pre_tool_use(correlation.clone(), Sha256Digest::of_payload(b"pre")),
            )
            .unwrap();
        let post = pre
            .correlate_post_tool_use(
                "export-post",
                Boundary::post_tool_use(
                    correlation,
                    Sha256Digest::of_payload(b"post"),
                    "export_examiner",
                    Sha256Digest::of_payload(b"response"),
                )
                .unwrap(),
            )
            .unwrap();
        let bound = post
            .bind_runtime(
                "export-binding",
                &RuntimeIdentityCandidate {
                    runtime_session_id: known("review-session"),
                    child_runtime_turn_id: known("examiner-turn"),
                    runtime_agent_id: known(CHILD),
                    runtime_agent_type: known("test"),
                },
            )
            .unwrap();
        let result = bound
            .receive_return(
                "export-return",
                &known("review-session"),
                &known("examiner-turn"),
                &known(CHILD),
                exact.clone().into_bytes(),
            )
            .unwrap();
        push(
            &mut records,
            state,
            "export-return",
            CanonicalSourceKind::AgentReturn,
            exact.into_bytes(),
            vec!["export-instruction".into()],
            None,
        );
        Self { state, records, instruction, snapshot, result }
    }
    fn input(&mut self, id: &str) {
        push(
            &mut self.records,
            self.state,
            id,
            CanonicalSourceKind::UserBoundary,
            b"please explain current progress".to_vec(),
            vec![],
            None,
        );
    }
    fn request(id: &str, decision: &str, reason: &str) -> String {
        json!({"through":id,"decision":decision,"reason":reason}).to_string()
    }
    fn review(&mut self, request: &str) -> String {
        let ledger = Ledger(Arc::new(Mutex::new((self.records.clone(), 0))));
        let service = CanonicalEvidenceService::new(ledger.clone());
        let id = input_review::append(
            &service,
            &self.records,
            self.state,
            &self.instruction,
            request,
            "review-observed",
        )
        .unwrap();
        self.records = ledger.0.lock().unwrap().0.clone();
        id
    }
}

fn acceptance(p: &mut Probe) -> StoredCanonicalSource {
    let transition = p
        .state
        .apply_judgment(
            J::AcceptedForReport,
            "accepted original export",
            N::Enter(CanonicalStage::ReportClose),
        )
        .unwrap();
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "export-accepted".into(),
            cycle_id: CYCLE.into(),
            source_ref: "judgment:export-accepted".into(),
            stage: CanonicalStage::Verification,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::OrchestraJudgment,
            captured_at: "accepted-time".into(),
            runtime: p.records[0].source().runtime().clone(),
            related_source_record_ids: vec!["export-return".into()],
        },
        b"accepted original export".to_vec(),
    )
    .unwrap();
    let accepted = StoredCanonicalSource::new(
        NonZeroU64::new(p.records.len() as u64 + 1).unwrap(),
        source,
        CycleStateFingerprint::of(p.state),
        CycleStateFingerprint::of(transition.next_state()),
        Some(PersistedCycleAction::from_transition(&transition)),
    );
    p.records.push(accepted.clone());
    p.state = transition.next_state();
    accepted
}

#[test]
fn review_stage9_suffix_does_not_revoke_an_accepted_stage8_pass() {
    let mut p = Probe::new("ody.verification-run.v2");
    let accepted = acceptance(&mut p);
    p.input("report-stage-question");
    assert_eq!(
        lifecycle::validate_accepted_stage8_judgment(&p.result, &accepted, &p.records).unwrap(),
        ody_domain::canonical_delegation::Stage8CheckMatrixOutcome::Pass
    );
}

#[test]
fn review_current_legacy_receipts_still_require_new_input_review() {
    let mut p = Probe::new("ody.verification-run.v1");
    p.input("new-question");
    assert!(
        lifecycle::validate_typed_judgment_with_evidence(
            &p.result,
            J::AcceptedForReport,
            N::Enter(CanonicalStage::ReportClose),
            &p.records
        )
        .is_err()
    );
    p.review(&Probe::request(
        "new-question",
        "continue-unchanged",
        "progress explanation changes no requirement",
    ));
    lifecycle::validate_typed_judgment_with_evidence(
        &p.result,
        J::AcceptedForReport,
        N::Enter(CanonicalStage::ReportClose),
        &p.records,
    )
    .unwrap();
}

#[test]
fn review_lost_append_response_replays_without_rewriting_or_consuming_new_input() {
    let mut p = Probe::new("ody.verification-run.v2");
    p.input("first-question");
    let request = Probe::request("first-question", "continue-unchanged", "progress question only");
    let first = p.review(&request);
    p.input("second-question");
    let before = p.records.clone();
    let replay = p.review(&request);
    assert_eq!(replay, first);
    assert_eq!(p.records, before);
    assert_eq!(
        input_review::view(&p.instruction, &p.records).unwrap()["pending"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn review_query_recovers_the_exact_committed_fact_for_notification() {
    let mut p = Probe::new("ody.verification-run.v2");
    p.input("query-question");
    let id = p.review(&Probe::request("query-question", "continue-unchanged", "same acceptance"));
    assert_eq!(
        input_review::view(&p.instruction, &p.records).unwrap()["last_review_record_id"],
        id
    );
}

#[test]
fn review_current_view_encodes_large_instruction_only_once() {
    let mut p = Probe::new("ody.verification-run.v2");
    p.input("timing-question");
    input_review::take_owner_encodings();
    let begin = Instant::now();
    for _ in 0..40 {
        let view = input_review::view(&p.instruction, &p.records).unwrap();
        assert_eq!(view["pending"][0]["source"]["record_id"], "timing-question");
        assert_eq!(view["assignment_returned"], true);
    }
    let encodings = input_review::take_owner_encodings();
    eprintln!(
        "review_view_probe calls=40 instruction_bytes={} owner_encodings={} elapsed_us={}",
        p.instruction.encode().len(),
        encodings,
        begin.elapsed().as_micros()
    );
    assert_eq!(
        encodings, 40,
        "one exact instruction encoding per view; no semantic checks omitted"
    );
}

#[test]
fn review_case8_legacy_exact_receipt_returns_no_new_execution_claim() {
    let p = Probe::new("ody.verification-run.v1");
    let ledger = Ledger(Arc::new(Mutex::new((p.records.clone(), 0))));
    let service = CanonicalEvidenceService::new(ledger.clone());
    let owner = p.records.iter().find(|r| r.source().record_id() == "export-instruction").unwrap();
    let mut binding = vec![];
    push(
        &mut binding,
        p.state,
        "export-binding",
        CanonicalSourceKind::RuntimeBoundary,
        b"observed binding".to_vec(),
        vec![],
        None,
    );
    assert!(
        !execution::append_checked(
            &service,
            &p.records,
            p.state,
            owner,
            &binding[0],
            execution::RESULT_CHECK,
            execution::Event::Sealed { after: p.snapshot.clone() },
            "retransmitted observation"
        )
        .unwrap()
    );
    let stored = ledger.0.lock().unwrap();
    assert_eq!(stored.1, 0);
    assert_eq!(stored.0, p.records);
}

#[test]
fn review_historical_legacy_acceptance_preserves_its_original_prefix_rule() {
    let mut p = Probe::new("ody.verification-run.v1");
    p.input("historical-question");
    let original = p.records.clone();
    assert!(
        lifecycle::validate_typed_judgment_with_evidence(
            &p.result,
            J::AcceptedForReport,
            N::Enter(CanonicalStage::ReportClose),
            &p.records
        )
        .is_err()
    );
    let accepted = acceptance(&mut p);
    assert_eq!(
        lifecycle::validate_accepted_stage8_judgment(&p.result, &accepted, &p.records).unwrap(),
        ody_domain::canonical_delegation::Stage8CheckMatrixOutcome::Pass
    );
    assert_eq!(&p.records[..original.len()], original);
    p.records.pop();
    assert!(
        lifecycle::validate_accepted_stage8_judgment(&p.result, &accepted, &p.records).is_err()
    );
}

#[test]
fn review_replay_cannot_rewrite_meaning_and_new_change_keeps_actual_pass() {
    let mut p = Probe::new("ody.verification-run.v2");
    p.input("explanation");
    p.review(&Probe::request("explanation", "continue-unchanged", "same export contract"));
    let original = p.records.clone();
    let ledger = Ledger(Arc::new(Mutex::new((p.records.clone(), 0))));
    let service = CanonicalEvidenceService::new(ledger.clone());
    for request in [
        Probe::request("explanation", "change-required", "same export contract"),
        Probe::request("explanation", "continue-unchanged", "a different judgment"),
    ] {
        assert!(
            input_review::append(&service, &p.records, p.state, &p.instruction, &request, "replay")
                .is_err()
        );
    }
    assert_eq!(ledger.0.lock().unwrap().1, 0);
    p.input("new-contract");
    p.review(&Probe::request(
        "new-contract",
        "change-required",
        "user requests another export field",
    ));
    assert!(
        lifecycle::validate_typed_judgment_with_evidence(
            &p.result,
            J::AcceptedForReport,
            N::Enter(CanonicalStage::ReportClose),
            &p.records
        )
        .is_err()
    );
    lifecycle::validate_typed_judgment_with_evidence(
        &p.result,
        J::VerificationPlanRevisionRequired,
        N::Enter(CanonicalStage::OrchestraPlan),
        &p.records,
    )
    .unwrap();
    assert!(input_review::require_unchanged(&p.instruction, &p.records).is_err());
    assert_eq!(&p.records[..original.len()], original);
}
