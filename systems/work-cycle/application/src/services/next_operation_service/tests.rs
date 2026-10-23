use std::num::NonZeroU64;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use crate::ports::canonical_evidence_store::{
    CanonicalCommitReceipt, CanonicalCycleHead, CanonicalEvidenceStore, CanonicalSourceCommit,
    CanonicalStoreError, CanonicalStoreErrorKind, CanonicalStoreResult, CommitDisposition,
    StoredCanonicalSource,
};
use crate::services::canonical_evidence_service::{
    CanonicalEvidenceService, replay_ordered_records,
};
use crate::services::close_lifecycle_service::{CloseLifecycleError, CloseLifecycleService};
use crate::services::control_boundary_service::ControlBoundaryService;
use crate::services::delegated_lifecycle_service::{
    DurableDelegatedLifecycleView, durable_dispatch_reservation_for_test,
};
use ody_domain::canonical_close::{
    FinalReportEvidence, FinalReportOutcome, ReportCloseEvidence, ReportCloseOutcome,
    Stage10ReportAccessObservationV1, Stage10ReportAccessUnavailableCodeV1,
};
use ody_domain::canonical_control::{
    CompactContinuity, RecoveryAuthority, RecoveryIntegrity, StopDecision,
};
use ody_domain::canonical_cycle::{
    CanonicalStage, CycleState, JudgmentKind, NextDecision, WaitReason,
};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjection, CompleteDelegatedInjectionInput, DelegatedAttempt,
    DelegatedDispatchBoundary, DelegatedDispatchCorrelation, DispatchReservation,
    ReportInjectionContract, ResultReceivedUnjudged, RuntimeIdentityCandidate,
    STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT,
};
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
    CycleStateFingerprint, PersistedCycleAction, ProvenanceRef, RuntimeProvenance, Sha256Digest,
};

use super::contract::{
    DecisionAlternative, DelegationLaunchContract, ExpectedEffect, NextOperation,
    NextOperationContract, NextOperationDisposition, NextOperationExecutionConstraint,
    OfficialBoundary, RequiredInput, RequiredInputOrigin,
};

#[test]
fn case5_unresolved_judgment_constraint_removes_executable_operation_without_changing_head() {
    let head = Sha256Digest::of_payload(b"head");
    let make_contract = |operation| {
        NextOperationContract::new(
            "cycle-5",
            341,
            head,
            CycleState::start().view(),
            Some(CanonicalStage::Review),
            NonZeroU64::new(49),
            NextOperationDisposition::DecisionRequired,
            Some(operation),
            Vec::new(),
            Vec::new(),
            None,
            ExpectedEffect::JudgmentDependent,
            None,
            None,
        )
    };
    let blocked = make_contract(NextOperation::SubmitJudgment)
        .with_execution_constraint(NextOperationExecutionConstraint::UnresolvedSubmitJudgment);
    assert_eq!(blocked.snapshot_head_order(), 341);
    assert_eq!(blocked.snapshot_head_hash(), head);
    assert_eq!(blocked.disposition(), NextOperationDisposition::Blocked);
    assert_eq!(blocked.operation(), None);
    assert_eq!(
        blocked.execution_constraint(),
        Some(NextOperationExecutionConstraint::UnresolvedSubmitJudgment)
    );
    assert!(blocked.unavailable_reason().is_some());

    let unrelated = make_contract(NextOperation::AppendOrchestraPlan)
        .with_execution_constraint(NextOperationExecutionConstraint::UnresolvedSubmitJudgment);
    assert_eq!(unrelated.operation(), Some(NextOperation::AppendOrchestraPlan));
    assert_eq!(unrelated.execution_constraint(), None);
}
use super::{NextOperationService, resolver};

mod close_fixture;

#[test]
fn case8_stage7_generation_retry_retains_caller_and_correction_authority_bytes() {
    use crate::services::delegation_recovery_service::preserved_stage7_work_input;
    use crate::services::stage_report_evidence_decoder::{
        ResolvedStage7CorrectionSourceV1, decode_stage7_work_input_v1,
        stage7_work_input_for_new_reservation,
    };
    let state = stage_eight()
        .apply_judgment(
            JudgmentKind::VerificationCorrectionRequired,
            "correct the observed failure",
            NextDecision::Enter(CanonicalStage::Correction),
        )
        .unwrap()
        .next_state();
    let source = ody_domain::project_report::ReportEvidenceReference::new(
        NonZeroU64::MIN,
        "stage8-original-return",
        "canonical:stage8-original-return",
        Sha256Digest::of_payload(b"FAIL"),
    )
    .unwrap();
    let basis =
        ResolvedStage7CorrectionSourceV1::from_stage8_verification(NonZeroU64::MIN, &source);
    let caller = "원래 보정 입력\n공백 보존  ";
    let original = stage7_work_input_for_new_reservation(caller, &basis).unwrap();
    let mut input = injection_input();
    input.target_role = CanonicalRole::Codegen;
    input.previous_next_decision = NextDecision::Enter(CanonicalStage::Correction);
    input.stage_work_input = original.clone();
    let injection =
        CompleteDelegatedInjection::new_with_return_correlation(state, input.clone()).unwrap();
    let recovered = preserved_stage7_work_input(&injection).unwrap();
    assert_eq!(recovered.as_bytes(), original.as_bytes());
    let decoded = decode_stage7_work_input_v1(recovered).unwrap();
    assert_eq!(decoded.caller_stage_work_input(), caller);
    assert_eq!(decoded.correction_source(), &basis);
    for invalid in [
        caller.to_owned(),
        original.replace("stage8-original-return", ""),
        format!("{original}\nextra prose"),
    ] {
        input.stage_work_input = invalid;
        let injection =
            CompleteDelegatedInjection::new_with_return_correlation(state, input.clone()).unwrap();
        assert!(preserved_stage7_work_input(&injection).is_err());
    }
}

#[test]
fn contract_preserves_typed_fields() {
    let prompt = vec![0x72, 0x75, 0x6e, 0x00, 0xff];
    let prompt_hash = Sha256Digest::of_payload(&prompt);
    let injection_hash = Sha256Digest::of_payload(b"encoded-injection");
    let snapshot_head_order = 17_u64;
    let snapshot_head_hash = Sha256Digest::of_payload(b"snapshot-head-17");
    let launch = DelegationLaunchContract::from_exact_parts(
        "dispatch-5-1".to_owned(),
        "injection-record-9".to_owned(),
        injection_hash,
        "logical-codegen-1".to_owned(),
        "logical-orchestra".to_owned(),
        "runtime-session-5-1".to_owned(),
        "runtime-turn-5-1".to_owned(),
        CanonicalRole::Codegen,
        "implement the approved work".to_owned(),
        prompt.clone(),
        prompt_hash,
    );
    let input = RequiredInput::new(
        "judgment",
        RequiredInputOrigin::SemanticChoice,
        true,
        "canonical-enum",
        true,
        vec!["AcceptedForReview".to_owned(), "RetryCodegen".to_owned()],
        vec!["must match exact return".to_owned()],
    );
    let alternative = DecisionAlternative::new(
        JudgmentKind::AcceptedForReview,
        NextDecision::Enter(CanonicalStage::Review),
        ExpectedEffect::ResumeAt(CanonicalStage::Review),
    );
    let contract = NextOperationContract::new(
        "cycle-2a-1",
        snapshot_head_order,
        snapshot_head_hash,
        CycleState::start().view(),
        Some(CanonicalStage::UserRequest),
        NonZeroU64::new(1),
        NextOperationDisposition::Ready,
        Some(NextOperation::LaunchReservedDelegation),
        vec![input],
        vec![alternative],
        Some(OfficialBoundary::DelegatedPre),
        ExpectedEffect::AwaitExternalBoundary(OfficialBoundary::DelegatedPre),
        Some(launch),
        None,
    );

    assert_eq!(contract.cycle_id(), "cycle-2a-1");
    assert_eq!(contract.snapshot_head_order(), snapshot_head_order);
    assert_eq!(contract.snapshot_head_hash(), snapshot_head_hash);
    assert_eq!(contract.current_state(), CycleState::start().view());
    assert_eq!(contract.current_stage(), Some(CanonicalStage::UserRequest));
    assert_eq!(contract.current_attempt(), NonZeroU64::new(1));
    assert_eq!(contract.disposition(), NextOperationDisposition::Ready);
    assert_eq!(contract.operation(), Some(NextOperation::LaunchReservedDelegation));
    assert_eq!(contract.boundary(), Some(OfficialBoundary::DelegatedPre));
    assert_eq!(
        contract.effect(),
        ExpectedEffect::AwaitExternalBoundary(OfficialBoundary::DelegatedPre)
    );
    assert_eq!(contract.unavailable_reason(), None);

    let stored_input = &contract.inputs()[0];
    assert_eq!(stored_input.name(), "judgment");
    assert_eq!(stored_input.origin(), RequiredInputOrigin::SemanticChoice);
    assert!(stored_input.required());
    assert_eq!(stored_input.format(), "canonical-enum");
    assert!(stored_input.non_blank());
    assert_eq!(stored_input.allowed_values(), ["AcceptedForReview", "RetryCodegen"]);
    assert_eq!(stored_input.constraints(), ["must match exact return"]);

    let stored_alternative = contract.alternatives()[0];
    assert_eq!(stored_alternative.judgment(), JudgmentKind::AcceptedForReview);
    assert_eq!(stored_alternative.decision(), NextDecision::Enter(CanonicalStage::Review));
    assert_eq!(stored_alternative.effect(), ExpectedEffect::ResumeAt(CanonicalStage::Review));

    let stored_launch = contract.launch().expect("launch payload must be preserved");
    assert_eq!(stored_launch.dispatch_id(), "dispatch-5-1");
    assert_eq!(stored_launch.injection_record_id(), "injection-record-9");
    assert_eq!(stored_launch.injection_hash(), injection_hash);
    assert_eq!(stored_launch.logical_agent_id(), "logical-codegen-1");
    assert_eq!(stored_launch.expected_logical_parent_id(), "logical-orchestra");
    assert_eq!(stored_launch.expected_runtime_session_id(), "runtime-session-5-1");
    assert_eq!(stored_launch.expected_runtime_turn_id(), "runtime-turn-5-1");
    assert_eq!(stored_launch.target_role(), CanonicalRole::Codegen);
    assert_eq!(stored_launch.purpose(), "implement the approved work");
    assert_eq!(stored_launch.exact_prompt(), prompt);
    assert_eq!(stored_launch.prompt_hash(), prompt_hash);
    assert_eq!(stored_launch.prompt_byte_length(), 5);
    assert_eq!(stored_launch.expected_boundary(), OfficialBoundary::DelegatedPre);
}

#[test]
fn typed_stage8_outcome_exposes_exact_policy() {
    let (state, pass_injection, pass) = stage8_fixture(true, "CHECK\tfocused\tPASS");
    let (_, _, fail) = stage8_fixture(true, "CHECK\tfocused\tFAIL");
    let (_, _, unrun) = stage8_fixture(true, "CHECK\tfocused\tUNRUN");
    let (_, _, opaque) = stage8_fixture(false, "opaque historical return");
    let (_, _, malformed) = stage8_fixture(true, "CHECK\tfocused\tSUCCESS");

    assert_eq!(
        alternative_pairs(state, &pass),
        vec![(JudgmentKind::AcceptedForReport, NextDecision::Enter(CanonicalStage::ReportClose),)],
    );
    assert_eq!(
        alternative_pairs(state, &fail),
        vec![
            (
                JudgmentKind::VerificationCorrectionRequired,
                NextDecision::Enter(CanonicalStage::Correction),
            ),
            (
                JudgmentKind::VerificationPlanRevisionRequired,
                NextDecision::Enter(CanonicalStage::OrchestraPlan),
            ),
            (JudgmentKind::RetryTest, NextDecision::RetryCurrent),
        ],
    );
    let retry_only = vec![(JudgmentKind::RetryTest, NextDecision::RetryCurrent)];
    assert_eq!(alternative_pairs(state, &unrun), alternative_pairs(state, &fail));
    assert_eq!(alternative_pairs(state, &opaque), retry_only);
    assert_eq!(alternative_pairs(state, &malformed), retry_only);
    assert!(pass_injection.declares_stage8_check_matrix_contract());
    for (result, malformed) in
        [(&pass, false), (&fail, false), (&unrun, false), (&opaque, true), (&malformed, true)]
    {
        let contract = resolver::delegated_view_for_test(
            state,
            DurableDelegatedLifecycleView::ResultReceivedUnjudged(result.clone()),
        );
        assert_eq!(contract.return_validation_error().is_some(), malformed);
        assert!(contract.unavailable_reason().is_none());
        assert_eq!(contract.followup_result_record_id(), Some(result.return_record_id()));
        if malformed {
            assert!(
                contract
                    .return_validation_error()
                    .unwrap()
                    .contains(&result.stage8_check_matrix().unwrap_err().to_string(),)
            );
        }
    }
}

#[test]
fn selective_verification_policy_uses_the_full_return_contract() {
    use serde_json::json;
    use ody_domain::canonical_delegation::STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT;
    let frozen = json!([{"key":"source","sha256":"a".repeat(64)},
        {"key":"envelope","sha256":"b".repeat(64)},{"key":"binary","sha256":"c".repeat(64)}]);
    let reference = json!({"record_id":"prior","order":1,"payload_sha256":"d".repeat(64),"envelope_sha256":"e".repeat(64)});
    let work = json!({"schema":"ody.stage8-work-plan.v1","current_task":"approved check","change_summary":"current inputs reviewed",
        "frozen_inputs":frozen,"checks":[{"id":"focused","acceptance":"required result","inputs":frozen,
        "environment_sensitive":false,"action":{"kind":"execute"},"reason":"new check","reviewed_changes":[]}],
        "execution_order":["focused"],"binding":{"cycle_id":"cycle","attempt":1,"session":"session","turn":"turn",
        "cutoff":reference,"approval":reference,"plan":reference}});
    let mut input = injection_input();
    input.expected_output = STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT.into();
    input.stage_work_input = work.to_string();
    let state = stage_eight();
    let injection = CompleteDelegatedInjection::new_with_return_correlation(state, input).unwrap();
    for (outcome, corrupted) in [("PASS",false),("FAIL",false),("UNRUN",false),("PASS",true)] {
        let mut detail=json!({"schema":"xavi.stage8-report-evidence.v1","scope":"one required check","limitations":"none",
            "checks":[{"id":"focused","name":"required result","method":"direct","actual_result":outcome,
            "basis":{"kind":if outcome=="UNRUN" {"unrun"} else {"executed"}}}],"artifacts":[],
            "verification":{"schema":"ody.stage8-execution.v1","frozen_before":frozen,"frozen_after":frozen,
            "executed":if outcome=="UNRUN" {vec![]} else {vec!["focused"]}}});
        if corrupted {detail["verification"]["frozen_after"][0]["sha256"]=json!("f".repeat(64));}
        let payload=format!("{}\nXAVI_STAGE8_CHECK_MATRIX_V1\nCHECK\tfocused\t{outcome}\nXAVI_STAGE8_CHECK_MATRIX_END_V1\n{detail}",injection.delegated_return_correlation_line());
        let result=received_return_fixture(&injection,payload.into_bytes());
        let pairs=alternative_pairs(state,&result);
        if outcome=="PASS" && !corrupted {
            assert_eq!(pairs,vec![(JudgmentKind::AcceptedForReport,NextDecision::Enter(CanonicalStage::ReportClose))]);
        } else if outcome=="FAIL" || outcome=="UNRUN" {
            assert!(pairs.contains(&(JudgmentKind::VerificationCorrectionRequired,NextDecision::Enter(CanonicalStage::Correction))));
        } else {
            assert_eq!(pairs,vec![(JudgmentKind::RetryTest,NextDecision::RetryCurrent)]);
        }
        let contract=resolver::delegated_view_for_test(state,DurableDelegatedLifecycleView::ResultReceivedUnjudged(result));
        assert_eq!(contract.return_validation_error().is_some(),corrupted);
    }
}

#[test]
fn case14_stage5_to7_return_diagnostics_preserve_acceptance_and_retry() {
    use crate::services::stage_report_evidence_decoder::{
        ResolvedStage7CorrectionSourceV1, decode_stage_review_finding_set_v1,
        stage7_work_input_for_new_reservation,
    };
    use serde_json::json;
    use ody_domain::canonical_delegation::{
        LEGACY_STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT as STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT, STAGE_REVIEW_FINDING_SET_OUTPUT_CONTRACT,
    };
    use ody_domain::project_report::{ReportEvidenceReference, StageReviewFindingSetV1};

    let review_body =
        json!({"schema":"xavi.stage-review-finding-set.v1","outcome":"no-findings","findings":[]});
    let review = decode_stage_review_finding_set_v1(
        Some(format!("review\n{}\n{review_body}", StageReviewFindingSetV1::HEADER).as_bytes()),
        "review",
        ReportEvidenceReference::new(
            NonZeroU64::MIN,
            "review-source",
            "test:review",
            Sha256Digest::of_payload(b"review"),
        )
        .unwrap(),
    )
    .unwrap();
    let basis = ResolvedStage7CorrectionSourceV1::from_stage6_review(NonZeroU64::MIN, &review);
    for (stage, accept, retry) in [
        (
            CanonicalStage::Implementation,
            JudgmentKind::AcceptedForReview,
            JudgmentKind::RetryCodegen,
        ),
        (CanonicalStage::Review, JudgmentKind::AcceptedFixList, JudgmentKind::RetryReview),
        (CanonicalStage::Correction, JudgmentKind::AcceptedForTest, JudgmentKind::RetryCorrection),
    ] {
        let state = delegated_stage(stage);
        let mut input = injection_input();
        input.target_role = DelegatedAttempt::from_active(state).unwrap().expected_role();
        input.previous_next_decision = NextDecision::Enter(stage);
        input.expected_output = if stage == CanonicalStage::Review {
            STAGE_REVIEW_FINDING_SET_OUTPUT_CONTRACT
        } else {
            STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT
        }
        .to_owned();
        if stage == CanonicalStage::Correction {
            input.stage_work_input =
                stage7_work_input_for_new_reservation("apply the accepted review", &basis).unwrap();
        }
        let injection =
            CompleteDelegatedInjection::new_with_return_correlation(state, input.clone()).unwrap();
        let bases = if stage == CanonicalStage::Correction {
            json!([{"kind":"stage6-no-findings","review_attempt_sequence":1,"review_return_record_id":"review-source"}])
        } else {
            json!([])
        };
        let body = if stage == CanonicalStage::Review {
            review_body.clone()
        } else {
            json!({"schema":"xavi.stage-code-change-set.v1","outcome":"no-change","unavailable_reason":null,"correction_bases":bases,"files":[]})
        };
        let header = if stage == CanonicalStage::Review {
            "XAVI_STAGE_REVIEW_FINDING_SET_V1"
        } else {
            "XAVI_STAGE_CODE_CHANGE_SET_V1"
        };
        for (correlation, malformed) in [
            (injection.delegated_return_correlation_line(), false),
            ("wrong correlation".to_owned(), true),
        ] {
            let payload = format!("{correlation}\n{header}\n{body}").into_bytes();
            let result = received_return_fixture(&injection, payload.clone());
            let contract = resolver::delegated_view_for_test(
                state,
                DurableDelegatedLifecycleView::ResultReceivedUnjudged(result.clone()),
            );
            assert_eq!(
                contract.alternatives().iter().any(|choice| choice.judgment() == accept),
                !malformed,
                "{stage:?}"
            );
            assert!(contract.alternatives().iter().any(|choice| choice.judgment() == retry));
            assert_eq!(contract.return_validation_error().is_some(), malformed, "{stage:?}");
            if malformed {
                assert!(contract.return_validation_error().unwrap().contains("correlation"));
            }
            assert_eq!(contract.followup_result_record_id(), Some(result.return_record_id()));
            assert_eq!(result.exact_payload(), payload);
        }
        if stage != CanonicalStage::Review {
            let mut unavailable = body.clone();
            unavailable["outcome"] = json!("unavailable");
            unavailable["unavailable_reason"] = json!({"code":"binary-change","detail":"binary bytes cannot be represented as text hunks"});
            let result = received_return_fixture(
                &injection,
                format!(
                    "{}\n{header}\n{unavailable}",
                    injection.delegated_return_correlation_line()
                )
                .into_bytes(),
            );
            let contract = resolver::delegated_view_for_test(
                state,
                DurableDelegatedLifecycleView::ResultReceivedUnjudged(result),
            );
            assert!(
                contract.return_validation_error().is_none(),
                "a declared unavailable outcome is valid evidence"
            );
            assert!(contract.alternatives().iter().any(|choice| choice.judgment() == accept));
        }
        input.expected_output = "opaque historical return".to_owned();
        let undeclared =
            CompleteDelegatedInjection::new_with_return_correlation(state, input).unwrap();
        let result = received_return_fixture(
            &undeclared,
            format!("{}\n{header}\n{body}", undeclared.delegated_return_correlation_line())
                .into_bytes(),
        );
        let contract = resolver::delegated_view_for_test(
            state,
            DurableDelegatedLifecycleView::ResultReceivedUnjudged(result),
        );
        assert_eq!(
            contract.alternatives().iter().map(|choice| choice.judgment()).collect::<Vec<_>>(),
            [retry]
        );
        assert!(contract.return_validation_error().unwrap().contains("does not declare"));
        let mut invalid = body;
        if stage == CanonicalStage::Review {
            invalid["outcome"] = json!("findings");
            invalid["findings"] = json!([{"finding_id":"finding-1","severity":"high","locations":[{"path":"/absolute/file.rs","line_start":1,"line_end":1}],"problem":"bad path","impact":"not attributable","minimum_fix":"use a repository-relative path"}]);
        } else if stage == CanonicalStage::Correction {
            invalid["correction_bases"][0]["review_return_record_id"] = json!("another-review");
        } else {
            invalid["outcome"] = json!("changed");
            invalid["files"] = json!([{"path":"/absolute/file.rs","change_kind":"added","language":"rust","reason":"new file","before_sha256":null,"after_sha256":"a".repeat(64),"hunks":[{"old_start":0,"old_count":0,"new_start":1,"new_count":1,"lines":[{"kind":"addition","old_line":null,"new_line":1,"text":"x"}]}]}]);
        }
        let result = received_return_fixture(
            &injection,
            format!("{}\n{header}\n{invalid}", injection.delegated_return_correlation_line())
                .into_bytes(),
        );
        let contract = resolver::delegated_view_for_test(
            state,
            DurableDelegatedLifecycleView::ResultReceivedUnjudged(result),
        );
        assert_eq!(
            contract.alternatives().iter().map(|choice| choice.judgment()).collect::<Vec<_>>(),
            [retry]
        );
        let error = contract
            .return_validation_error()
            .expect("the existing decoder must explain the rejected evidence");
        assert!(
            error.contains(if stage == CanonicalStage::Correction { "정정" } else { "경로" }),
            "{error}"
        );
    }
}

#[test]
fn reserved_preparation_preserves_exact_contract_until_review() {
    let (state, pass_injection, _) = stage8_fixture(true, "CHECK\tfocused\tPASS");
    let expected_prompt = pass_injection.exact_prompt().to_vec();
    let expected_prompt_hash = pass_injection.prompt_hash();
    let expected_injection_hash = Sha256Digest::of_payload(&pass_injection.encode());
    let reservation =
        durable_dispatch_reservation_for_test(pass_injection, "injection-record-stage8")
            .expect("test reservation should validate");
    let contract = resolver::delegated_view_for_test(
        state,
        DurableDelegatedLifecycleView::DispatchReserved(reservation),
    );
    assert_eq!(contract.operation(), Some(NextOperation::ReviewDelegatedDispatch));
    assert_eq!(contract.boundary(), None);
    assert!(contract.launch().is_none());
    let launch =
        contract.preparation().expect("reserved instruction must remain readable for review");
    assert_eq!(launch.dispatch_id(), "dispatch-stage8");
    assert_eq!(launch.injection_record_id(), "injection-record-stage8");
    assert_eq!(launch.injection_hash(), expected_injection_hash);
    assert_eq!(launch.logical_agent_id(), "test-agent-stage8");
    assert_eq!(launch.expected_logical_parent_id(), "orchestra-stage8");
    assert_eq!(launch.target_role(), CanonicalRole::Test);
    assert_eq!(launch.exact_prompt(), expected_prompt);
    assert_eq!(launch.prompt_hash(), expected_prompt_hash);
    assert_eq!(launch.prompt_byte_length(), expected_prompt.len());
    assert_eq!(launch.expected_boundary(), OfficialBoundary::DelegatedPre);
}

#[test]
fn inspection_reads_one_exact_snapshot() {
    let reads = Arc::new(AtomicUsize::new(0));
    let service = NextOperationService::new(CountingStore(Arc::clone(&reads), Vec::new()));
    let inspected =
        service.inspect("single-read-cycle").expect("empty exact snapshot should project Stage 1");
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(inspected.current_stage(), Some(CanonicalStage::UserRequest));
}

#[test]
fn retried_stage2_ignores_the_superseded_plan() {
    let (mut records, stage_two) = stage_two_plan_then_evidence();
    let inspected =
        NextOperationService::new(CountingStore(Arc::new(AtomicUsize::new(0)), records.clone()))
            .inspect("stage-two-cycle")
            .expect("current Stage 2 plan should remain visible behind later evidence");
    assert_eq!(inspected.operation(), Some(NextOperation::SubmitJudgment));
    assert!(!inspected.inputs().iter().any(|input| input.name() == "exact_source_bytes"));
    let source_input = inspected.inputs().iter().find(|input| input.name() == "source_record_id").unwrap();
    assert_eq!(source_input.allowed_values(), ["current-plan"]);

    let retry = stage_two
        .apply_judgment(
            JudgmentKind::PlanRevisionRequired,
            "revise plan",
            NextDecision::RetryCurrent,
        )
        .expect("Stage 2 retry should validate");
    records.push(stored_source(
        4,
        source(
            "retry-stage-two",
            CanonicalStage::OrchestraPlan,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraJudgment,
        ),
        stage_two,
        retry.next_state(),
        Some(PersistedCycleAction::from_transition(&retry)),
    ));
    let inspected =
        NextOperationService::new(CountingStore(Arc::new(AtomicUsize::new(0)), records))
            .inspect("stage-two-cycle")
            .expect("retried Stage 2 should ignore the earlier attempt plan");
    assert_eq!(inspected.operation(), Some(NextOperation::AppendOrchestraPlan));
}

#[test]
fn append_plan_inputs_bind_authoritative_bytes_before_transport() {
    let (mut records, _) = stage_two_plan_then_evidence();
    records.truncate(1);
    let inspected =
        NextOperationService::new(CountingStore(Arc::new(AtomicUsize::new(0)), records))
            .inspect("stage-two-cycle")
            .expect("active Stage 2 without a current plan should require exact plan input");

    assert_eq!(inspected.operation(), Some(NextOperation::AppendOrchestraPlan));
    assert_eq!(
        inspected.inputs().iter().map(RequiredInput::name).collect::<Vec<_>>(),
        ["record_id", "plan_revision", "plan_sha256", "plan_byte_length", "plan_text",],
    );
    for input in &inspected.inputs()[2..=3] {
        assert_eq!(input.origin(), RequiredInputOrigin::CallerGenerated);
        assert!(input.constraints().iter().any(|constraint| {
            constraint == "전송 전에 권위 있는 계획 바이트에서 계산해야 합니다"
        }));
    }
    assert_eq!(inspected.inputs()[4].origin(), RequiredInputOrigin::StdinPayload);
}

#[test]
fn reserve_dispatch_inputs_require_bootstrap_root_and_omit_stage9_work_stdin() {
    let stage8 = stage_eight();
    let stage8_attempt =
        DelegatedAttempt::from_active(stage8).expect("Stage 8 must be an active delegated attempt");
    let stage8_contract = resolver::delegated_view_for_test(
        stage8,
        DurableDelegatedLifecycleView::AwaitingInjection(stage8_attempt),
    );
    assert_eq!(
        stage8_contract.inputs().iter().map(RequiredInput::name).collect::<Vec<_>>(),
        [
            "record_id",
            "dispatch_id",
            "purpose",
            "logical_agent_id",
            "repository_root",
            "stage_work_input"
        ],
    );
    assert_eq!(stage8_contract.inputs()[4].origin(), RequiredInputOrigin::Known);
    assert_eq!(stage8_contract.inputs()[1].origin(), RequiredInputOrigin::Known);
    assert_eq!(stage8_contract.inputs()[1].allowed_values().len(), 1);
    assert_eq!(stage8_contract.inputs()[5].origin(), RequiredInputOrigin::StdinPayload);

    let stage9 = stage8
        .apply_judgment(
            JudgmentKind::AcceptedForReport,
            "accepted Stage 8",
            NextDecision::Enter(CanonicalStage::ReportClose),
        )
        .expect("Stage 8 acceptance must enter Stage 9")
        .next_state();
    let stage9_attempt =
        DelegatedAttempt::from_active(stage9).expect("Stage 9 must be an active delegated attempt");
    let stage9_contract = resolver::delegated_view_for_test(
        stage9,
        DurableDelegatedLifecycleView::AwaitingInjection(stage9_attempt),
    );
    assert_eq!(
        stage9_contract.inputs().iter().map(RequiredInput::name).collect::<Vec<_>>(),
        ["record_id", "dispatch_id", "purpose", "logical_agent_id", "repository_root"],
    );
    let repository_root = &stage9_contract.inputs()[4];
    assert_eq!(repository_root.origin(), RequiredInputOrigin::Known);
    assert!(repository_root.required());
    assert!(
        stage9_contract
            .inputs()
            .iter()
            .all(|input| input.origin() != RequiredInputOrigin::StdinPayload)
    );
}

#[test]
fn resolver_routes_fresh_and_legacy_stage10_to_final_close() {
    let fixture = close_fixture::build();
    let action_mismatch_base = fixture.awaiting_stage9_judgment.clone();
    for (records, disposition, operation, effect) in [
        (
            fixture.awaiting_report_close,
            NextOperationDisposition::Ready,
            NextOperation::RecordReportClose,
            ExpectedEffect::StateUnchanged,
        ),
        (
            fixture.awaiting_stage9_judgment,
            NextOperationDisposition::Ready,
            NextOperation::JudgeStage9Close,
            ExpectedEffect::Stage9OutcomeDependent,
        ),
        (
            fixture.awaiting_stage9_judgment_after_permission,
            NextOperationDisposition::Ready,
            NextOperation::JudgeStage9Close,
            ExpectedEffect::Stage9OutcomeDependent,
        ),
        (
            fixture.awaiting_presentation,
            NextOperationDisposition::Ready,
            NextOperation::FinalClose,
            ExpectedEffect::FinalClose,
        ),
        (
            fixture.presentation_recorded,
            NextOperationDisposition::Ready,
            NextOperation::FinalClose,
            ExpectedEffect::FinalClose,
        ),
    ] {
        let reads = Arc::new(AtomicUsize::new(0));
        let contract = NextOperationService::new(CountingStore(Arc::clone(&reads), records))
            .inspect("close-cycle")
            .expect("exact cumulative close prefix should project");
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        assert_eq!(contract.observed_timing().is_some(), operation == NextOperation::FinalClose);
        if let Some(timing) = contract.observed_timing() {
            assert_eq!(timing["cutoff"]["record_order"], contract.snapshot_head_order());
        }
        assert_eq!(contract.disposition(), disposition);
        assert_eq!(contract.operation(), Some(operation));
        assert_eq!(contract.effect(), effect);
    }

    let mut action_mismatch = action_mismatch_base;
    let report = action_mismatch.pop().expect("valid aggregate fixture must end in ReportClose");
    let state =
        crate::services::canonical_evidence_service::replay_ordered_records(&action_mismatch)
            .expect("report prefix must replay");
    let transition = state
        .apply_judgment(
            JudgmentKind::Stage9Complete,
            "invalid aggregate action",
            NextDecision::Enter(CanonicalStage::FinalReport),
        )
        .expect("structural mismatch transition must be replayable");
    action_mismatch.push(stored_source(
        report.order().get(),
        report.source().clone(),
        state,
        transition.next_state(),
        Some(PersistedCycleAction::from_transition(&transition)),
    ));
    let reads = Arc::new(AtomicUsize::new(0));
    let rejected = NextOperationService::new(CountingStore(Arc::clone(&reads), action_mismatch))
        .inspect("close-cycle");
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert!(
        matches!(rejected, Err(super::NextOperationServiceError::Unavailable(_))),
        "ReportClose with a state action must fail closed",
    );
}

#[test]
fn final_close_derives_complete_from_passed_required_checks() {
    let records = close_fixture::build().awaiting_presentation;
    let report = records
        .iter()
        .find(|record| record.source().kind() == CanonicalSourceKind::ReportClose)
        .map(|record| ReportCloseEvidence::decode(record.source().payload()))
        .expect("passed close fixture must contain ReportClose")
        .expect("passed close fixture ReportClose must decode");
    assert_eq!(report.outcome(), ReportCloseOutcome::Prepared);
    assert!(report.missing_evidence().is_empty());

    let contract = NextOperationService::new(CountingStore(Arc::new(AtomicUsize::new(0)), records))
        .inspect("close-cycle")
        .expect("accepted Stage 8 PASS and Stage 9 close must reach FinalCloseReady");

    assert_eq!(contract.disposition(), NextOperationDisposition::Ready);
    assert_eq!(contract.operation(), Some(NextOperation::FinalClose));
    assert_eq!(contract.effect(), ExpectedEffect::FinalClose);
    assert_eq!(
        contract.inputs().iter().map(RequiredInput::name).collect::<Vec<_>>(),
        ["record_id", "rationale", "residual_risk", "repository_root", "summary_body"],
    );
    let repository_root = &contract.inputs()[3];
    assert_eq!(repository_root.origin(), RequiredInputOrigin::Known);
    assert!(repository_root.required());
    let summary_body = &contract.inputs()[4];
    assert_eq!(summary_body.origin(), RequiredInputOrigin::StdinPayload);
    assert!(summary_body.required());
    assert!(summary_body.non_blank());
    assert!(
        contract
            .inputs()
            .iter()
            .all(|input| input.name() != "outcome" && input.name() != "missing_evidence"),
    );

    for stage8_outcome in ["FAIL", "UNRUN"] {
        let fixture = close_fixture::build_with_stage8_check_outcome(stage8_outcome);
        let records = fixture.awaiting_presentation;
        let complete_source = fixture.final_close_without_presentation_source;
        let complete = FinalReportEvidence::decode(complete_source.payload())
            .expect("rejected fixture FinalClose must remain typed");
        assert_eq!(complete.outcome(), FinalReportOutcome::Complete);

        let projected = NextOperationService::new(CountingStore(
            Arc::new(AtomicUsize::new(0)),
            records.clone(),
        ))
        .inspect("close-cycle");
        assert!(
            !matches!(
                projected.as_ref(),
                Ok(contract)
                    if contract.disposition() == NextOperationDisposition::Ready
                        && contract.operation() == Some(NextOperation::FinalClose)
            ),
            "typed required Stage 8 {stage8_outcome} must not project FinalCloseReady",
        );

        let state = replay_ordered_records(&records)
            .expect("non-PASS Stage 8 close prefix must remain structurally replayable");
        let expected_previous_order = records.len() as u64;
        let result =
            CloseLifecycleService::new(CountingStore(Arc::new(AtomicUsize::new(0)), records))
                .final_close(state, expected_previous_order, complete_source);
        assert!(
            result.is_err(),
            "typed required Stage 8 {stage8_outcome} must reject Complete before store commit",
        );
    }
}

#[test]
fn record_presentation_rejects_novel_source_before_store_commit() {
    let fixture = close_fixture::build();
    let source = fixture
        .presentation_recorded
        .last()
        .expect("presentation fixture must end in XRP1")
        .source()
        .clone();
    let records = fixture.awaiting_presentation;
    let state = replay_ordered_records(&records).expect("pre-presentation prefix must replay");
    let expected_previous_order = records.len() as u64;
    let service = CloseLifecycleService::new(CountingStore(Arc::new(AtomicUsize::new(0)), records));

    let result = service.record_presentation(state, expected_previous_order, source);

    assert!(matches!(result, Err(CloseLifecycleError::InvalidPresentationSource)));
}

#[test]
fn record_presentation_exact_stored_replay_returns_already_present() {
    let fixture = close_fixture::build();
    let records = fixture.presentation_recorded;
    let position = records.len() - 1;
    let state =
        replay_ordered_records(&records[..position]).expect("pre-presentation prefix must replay");
    let source = records[position].source().clone();
    let service = CloseLifecycleService::new(ExactInMemoryStore::new(records));

    let replayed = service
        .record_presentation(state, position as u64, source)
        .expect("exact stored XRP1 must replay");

    assert_eq!(replayed.receipt().disposition(), CommitDisposition::AlreadyPresent);
}

#[test]
fn final_close_rejects_legacy_presentation_with_wrong_report_close_id() {
    let fixture =
        close_fixture::build_with_presentation_close_record_id("wrong-report-close-record");
    let records = fixture.presentation_recorded;
    let state = replay_ordered_records(&records).expect("legacy presentation prefix must replay");
    let expected_previous_order = records.len() as u64;
    let service = CloseLifecycleService::new(CountingStore(Arc::new(AtomicUsize::new(0)), records));

    let result = service.final_close(state, expected_previous_order, fixture.final_close_source);

    assert!(matches!(result, Err(CloseLifecycleError::InvalidPresentationLineage)));
}

#[test]
fn case20_stage10_novel_xfc2_is_rejected_before_store_commit() {
    let fixture = close_fixture::build();
    let records = fixture.presentation_recorded;
    let state = replay_ordered_records(&records).expect("legacy presentation prefix must replay");
    let expected_previous_order = records.len() as u64;
    let service = CloseLifecycleService::new(ExactInMemoryStore::new(records));

    let result = service.final_close(state, expected_previous_order, fixture.final_close_source);

    assert!(matches!(result, Err(CloseLifecycleError::InvalidFinalSource)));
}

#[test]
fn case20_stage10_durable_xfc1_and_xfc2_exact_replay_remain_supported() {
    let fixture = close_fixture::build();
    for (mut records, source) in [
        (fixture.awaiting_presentation, fixture.final_close_without_presentation_source),
        (fixture.presentation_recorded, fixture.final_close_source),
    ] {
        let position = records.len();
        let state = replay_ordered_records(&records).expect("historical prefix must replay");
        let evidence = FinalReportEvidence::decode(source.payload())
            .expect("historical FinalClose payload must decode");
        assert_eq!(evidence.encode(), source.payload());
        let (kind, next) = evidence.judgment();
        let transition = state
            .apply_judgment(kind, evidence.rationale(), next)
            .expect("historical FinalClose transition must validate");
        records.push(stored_source(
            position as u64 + 1,
            source.clone(),
            state,
            transition.next_state(),
            Some(PersistedCycleAction::from_transition(&transition)),
        ));
        let closed = CloseLifecycleService::new(ExactInMemoryStore::new(records))
            .final_close(state, position as u64, source)
            .expect("durable historical FinalClose must replay");
        assert_eq!(closed.receipt().disposition(), CommitDisposition::AlreadyPresent);
        assert_eq!(closed.frozen_user_response(), closed.user_summary_input());
    }
}

#[test]
fn case20_stage10_novel_xfc1_is_rejected_before_store_commit() {
    let fixture = close_fixture::build();
    let records = fixture.awaiting_presentation;
    let state = replay_ordered_records(&records).expect("presentation-free prefix must replay");
    let expected_previous_order = records.len() as u64;
    let service = CloseLifecycleService::new(ExactInMemoryStore::new(records));

    let result = service.final_close(
        state,
        expected_previous_order,
        fixture.final_close_without_presentation_source,
    );

    assert!(matches!(result, Err(CloseLifecycleError::InvalidFinalSource)));
}

#[test]
fn case20_stage10_fresh_xfc3_appends_with_body_and_frozen_response_separate() {
    let fixture = close_fixture::build();
    let records = fixture.awaiting_presentation;
    let state = replay_ordered_records(&records).expect("current FinalClose prefix must replay");
    let expected_previous_order = records.len() as u64;
    let service = CloseLifecycleService::new(ExactInMemoryStore::new(records));

    let prepared = service
        .prepare_final_close(
            state,
            expected_previous_order,
            fixture.final_close_without_presentation_source,
        )
        .expect("server-independent FinalClose base must prepare before observation");
    let closed = service
        .append_prepared_final_close(prepared, fixture.current_final_close_source)
        .expect("separately composed XFC3 FinalClose must append");

    assert_eq!(closed.receipt().disposition(), CommitDisposition::Appended);
    assert_eq!(closed.user_summary_input(), "final report is ready");
    assert_eq!(
        closed.frozen_user_response(),
        "final report is ready\n\nOdy HTML 보고서: http://127.0.0.1:4173/index.html",
    );

    let fixture = close_fixture::build();
    let records = fixture.awaiting_presentation;
    let state =
        replay_ordered_records(&records).expect("unavailable FinalClose prefix must replay");
    let closed = CloseLifecycleService::new(ExactInMemoryStore::new(records))
        .final_close(state, expected_previous_order, fixture.unavailable_final_close_source)
        .expect("Unavailable XFC3 must not change the work outcome or append result");
    assert_eq!(closed.evidence().outcome(), FinalReportOutcome::Complete);
    assert_eq!(closed.receipt().disposition(), CommitDisposition::Appended);
    assert_eq!(
        closed.frozen_user_response(),
        "final report is ready\n\nOdy HTML 보고서 서버 확인 오류: report server readiness timed out",
    );
}

#[test]
fn case20_stage10_xfc3_codec_validates_observation_and_exact_composition() {
    let fixture = close_fixture::build();
    for source in [&fixture.current_final_close_source, &fixture.unavailable_final_close_source] {
        assert_eq!(&source.payload()[..4], b"XFC3");
        let evidence = FinalReportEvidence::decode(source.payload())
            .expect("canonical XFC3 payload must decode");
        assert_eq!(FinalReportEvidence::decode(&evidence.encode()).unwrap(), evidence);
        assert_eq!(evidence.user_summary_input(), "final report is ready");
        assert!(evidence.report_access().is_some());
        assert!(evidence.frozen_user_response().unwrap().starts_with("final report is ready\n\n"));
    }
    let canonical = fixture.current_final_close_source.payload().to_vec();
    assert!(FinalReportEvidence::decode(&canonical[..canonical.len() - 1]).is_err());
    let mut trailing = canonical.clone();
    trailing.push(0);
    assert!(FinalReportEvidence::decode(&trailing).is_err());
    let ready_url = "http://127.0.0.1:4173/index.html".as_bytes();
    let ready_url_position = canonical
        .windows(ready_url.len())
        .position(|window| window == ready_url)
        .expect("XFC3 Ready observation must contain its URL");
    let mut unknown_observation_tag = canonical.clone();
    unknown_observation_tag[ready_url_position.checked_sub(5).unwrap()] = u8::MAX;
    assert!(FinalReportEvidence::decode(&unknown_observation_tag).is_err());
    let unavailable_payload = fixture.unavailable_final_close_source.payload();
    let unavailable_detail = "report server readiness timed out".as_bytes();
    let detail_position = unavailable_payload
        .windows(unavailable_detail.len())
        .position(|window| window == unavailable_detail)
        .expect("XFC3 Unavailable observation must contain its exact detail");
    let mut unknown_unavailable_code = unavailable_payload.to_vec();
    unknown_unavailable_code[detail_position.checked_sub(5).unwrap()] = u8::MAX;
    assert!(FinalReportEvidence::decode(&unknown_unavailable_code).is_err());
    let mut frozen_mismatch = canonical;
    *frozen_mismatch.last_mut().expect("XFC3 must contain a frozen response") = b'x';
    assert!(FinalReportEvidence::decode(&frozen_mismatch).is_err());

    for invalid_url in [
        "http://localhost:4173/index.html",
        "http://127.0.0.1:4173/other.html",
        "https://127.0.0.1:4173/index.html",
        "http://127.0.0.1:4173/index.html?cycle=close",
        "http://127.0.0.1:4173/index.html#close",
    ] {
        assert!(
            Stage10ReportAccessObservationV1::ready(
                invalid_url,
                "publication-close",
                Sha256Digest::of_payload(b"pointer"),
            )
            .is_err()
        );
    }
    let unavailable = Stage10ReportAccessObservationV1::unavailable(
        Stage10ReportAccessUnavailableCodeV1::CurrentUnavailable,
        "Current readback unavailable",
        "publication-close",
    )
    .unwrap();
    assert!(unavailable.compose_v1("body\nOdy HTML 보고서: duplicate").is_err());
    assert!(
        Stage10ReportAccessObservationV1::unavailable(
            Stage10ReportAccessUnavailableCodeV1::CurrentUnavailable,
            "x".repeat(16_384),
            "publication-close",
        )
        .is_ok()
    );
    assert!(
        Stage10ReportAccessObservationV1::unavailable(
            Stage10ReportAccessUnavailableCodeV1::CurrentUnavailable,
            "x".repeat(16_385),
            "publication-close",
        )
        .is_err()
    );
    let direct_invalid = Stage10ReportAccessObservationV1::Unavailable {
        stable_code: Stage10ReportAccessUnavailableCodeV1::CurrentUnavailable,
        exact_detail: String::new(),
        expected_publication_id: "publication-close".to_owned(),
    };
    assert!(direct_invalid.compose_v1("body").is_err());
}

#[test]
fn case20_stage10_prepare_final_close_is_read_only() {
    let fixture = close_fixture::build();
    let records = fixture.awaiting_presentation;
    let state = replay_ordered_records(&records).expect("current FinalClose prefix must replay");
    let expected_previous_order = records.len() as u64;
    let reads = Arc::new(AtomicUsize::new(0));
    let service = CloseLifecycleService::new(CountingStore(Arc::clone(&reads), records));

    let prepared = service
        .prepare_final_close(
            state,
            expected_previous_order,
            fixture.final_close_without_presentation_source,
        )
        .expect("read-only preparation must reuse the exact close validator");

    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(prepared.current_publication_id(), "publication-close");
    assert_eq!(prepared.current_pointer_sha256(), Sha256Digest::of_payload(b"current-pointer"),);
}

#[test]
fn case20_stage10_prepared_append_rejects_a_stale_prefix() {
    let fixture = close_fixture::build();
    let records = fixture.awaiting_presentation;
    let state = replay_ordered_records(&records).expect("current FinalClose prefix must replay");
    let expected_previous_order = records.len() as u64;
    let store = ExactInMemoryStore::new(records.clone());
    let service = CloseLifecycleService::new(store.clone());
    let current_source = fixture.current_final_close_source;
    let prepared = service
        .prepare_final_close(
            state,
            expected_previous_order,
            fixture.final_close_without_presentation_source,
        )
        .expect("initial exact prefix must prepare");
    let mut stale = records;
    let last = stale.pop().expect("close prefix must have a head");
    stale.push(StoredCanonicalSource::new(
        last.order(),
        fixture.final_close_source,
        last.before_state(),
        last.after_state(),
        last.action().cloned(),
    ));
    store.replace_records(stale);

    let result = service.append_prepared_final_close(prepared, current_source);

    assert!(matches!(result, Err(CloseLifecycleError::InvalidFinalSource)));
}

#[test]
fn case20_stage10_prepared_append_rejects_ready_publication_mismatch() {
    let fixture = close_fixture::build();
    let records = fixture.awaiting_presentation;
    let state = replay_ordered_records(&records).expect("current FinalClose prefix must replay");
    let expected_previous_order = records.len() as u64;
    let service = CloseLifecycleService::new(ExactInMemoryStore::new(records));
    let prepared = service
        .prepare_final_close(
            state,
            expected_previous_order,
            fixture.final_close_without_presentation_source,
        )
        .expect("server-independent base must prepare");

    let result = service
        .append_prepared_final_close(prepared, fixture.wrong_ready_publication_final_close_source);

    assert!(matches!(result, Err(CloseLifecycleError::InvalidStage9Publication)));
}

#[test]
fn case20_stage10_prepared_append_rejects_ready_pointer_mismatch() {
    let fixture = close_fixture::build();
    let records = fixture.awaiting_presentation;
    let state = replay_ordered_records(&records).expect("current FinalClose prefix must replay");
    let expected_previous_order = records.len() as u64;
    let service = CloseLifecycleService::new(ExactInMemoryStore::new(records));
    let prepared = service
        .prepare_final_close(
            state,
            expected_previous_order,
            fixture.final_close_without_presentation_source,
        )
        .expect("server-independent base must prepare");

    let result =
        service.append_prepared_final_close(prepared, fixture.wrong_pointer_final_close_source);

    assert!(matches!(result, Err(CloseLifecycleError::InvalidStage9Publication)));
}

#[test]
fn case20_stage10_prepared_append_rejects_unavailable_publication_mismatch() {
    let fixture = close_fixture::build();
    let records = fixture.awaiting_presentation;
    let state = replay_ordered_records(&records).expect("current FinalClose prefix must replay");
    let expected_previous_order = records.len() as u64;
    let service = CloseLifecycleService::new(ExactInMemoryStore::new(records));
    let prepared = service
        .prepare_final_close(
            state,
            expected_previous_order,
            fixture.final_close_without_presentation_source,
        )
        .expect("server-independent base must prepare");

    let result = service.append_prepared_final_close(
        prepared,
        fixture.wrong_unavailable_publication_final_close_source,
    );

    assert!(matches!(result, Err(CloseLifecycleError::InvalidStage9Publication)));
}

#[test]
fn case20_stage10_append_error_reads_back_once_without_retry_and_only_exact_commit_converges() {
    for persist_before_error in [true, false] {
        let fixture = close_fixture::build();
        let records = fixture.awaiting_presentation;
        let state =
            replay_ordered_records(&records).expect("current FinalClose prefix must replay");
        let expected_previous_order = records.len() as u64;
        let (store, commit_calls, cycle_reads) =
            AmbiguousFinalCloseStore::new(records, persist_before_error);
        let service = CloseLifecycleService::new(store);
        let prepared = service
            .prepare_final_close(
                state,
                expected_previous_order,
                fixture.final_close_without_presentation_source,
            )
            .expect("server-independent FinalClose base must prepare");

        let result =
            service.append_prepared_final_close(prepared, fixture.current_final_close_source);

        assert_eq!(commit_calls.load(Ordering::SeqCst), 1, "append must never retry");
        assert_eq!(
            cycle_reads.load(Ordering::SeqCst),
            3,
            "prepare, pre-append validation, and exactly one error readback are the only reads",
        );
        if persist_before_error {
            let closed = result.expect("exact durable attempted commit must converge");
            assert_eq!(closed.receipt().disposition(), CommitDisposition::AlreadyPresent);
            assert_eq!(
                closed.frozen_user_response(),
                "final report is ready\n\nOdy HTML 보고서: http://127.0.0.1:4173/index.html",
            );
        } else {
            let error = result.expect_err("missing attempted commit must preserve append failure");
            assert!(error.to_string().contains("ambiguous FinalClose append"));
        }
    }
}

#[test]
fn case9_prefix_replay_reuses_success_and_preserves_authority_epochs() {
    use crate::services::control_boundary_service::{
        exact_recovery_authority, user_continuation_record_is_exact,
    };
    use crate::services::delegated_lifecycle_service::DelegatedValidationMemoFrame;

    let (records, _, _) = close_fixture::build_final_close_after_two_recoveries();
    let memo = DelegatedValidationMemoFrame::enter(&records);
    let previous = &records[..records.len() - 1];
    assert!(!user_continuation_record_is_exact(records.last().unwrap(), previous));
    assert_eq!(memo.evaluation_counts(), (0, 0));

    let state = replay_ordered_records(&records).unwrap();
    let earlier = exact_recovery_authority(previous).unwrap();
    let current = exact_recovery_authority(&records).unwrap();
    assert_eq!(earlier.runtime_session_id(), "close-recovery-session-1");
    assert_eq!(current.runtime_session_id(), "close-recovery-session-2");
    let counts = memo.evaluation_counts();
    assert!(counts.0 > 0 && counts.0 <= records.len() + 1, "{counts:?}");
    assert!(counts.1 > 0 && counts.1 <= records.len() + 1, "{counts:?}");

    assert_eq!(replay_ordered_records(&records).unwrap(), state);
    assert_eq!(exact_recovery_authority(previous).unwrap(), earlier);
    assert_eq!(exact_recovery_authority(&records).unwrap(), current);
    assert_eq!(memo.evaluation_counts(), counts);
    eprintln!(
        "Case 9: {} rows, {} replay evaluations, {} authority evaluations",
        records.len(),
        counts.0,
        counts.1
    );
}

#[test]
fn case9_snapshot_memo_rejects_changed_records_and_never_leaks_between_reads() {
    use crate::services::control_boundary_service::exact_recovery_authority;
    use crate::services::delegated_lifecycle_service::DelegatedValidationMemoFrame;
    use ody_domain::canonical_evidence::PersistedControlKind;

    let (mut records, _, _) = close_fixture::build_final_close_after_two_recoveries();
    let last = records.len() - 1;
    let original = records[last].clone();
    let wrong_order = StoredCanonicalSource::new(
        NonZeroU64::new(original.order().get() + 1).unwrap(),
        original.source().clone(),
        original.before_state(),
        original.after_state(),
        original.action().cloned(),
    );
    let state;
    {
        let _memo = DelegatedValidationMemoFrame::enter(&records);
        state = replay_ordered_records(&records).unwrap();
        let mut other = records.clone();
        assert_eq!(replay_ordered_records(&other).unwrap(), state);
        // Reuse this other allocation while the original frame is still active.
        other[last] = wrong_order.clone();
        assert!(replay_ordered_records(&other).is_err());
        other[last] = original.clone();

        let authority = exact_recovery_authority(&other).unwrap();
        let first = other[0].clone();
        let forged = RecoveryAuthority::new(
            authority.repository_root(),
            "forged-session",
            authority.root_logical_agent_id(),
        )
        .unwrap();
        other[0] = StoredCanonicalSource::new(
            first.order(),
            first.source().clone(),
            first.before_state(),
            first.after_state(),
            Some(
                PersistedCycleAction::control(
                    CycleState::start(),
                    PersistedControlKind::CycleAuthority,
                    forged.encode(),
                )
                .unwrap(),
            ),
        );
        assert!(exact_recovery_authority(&other).is_err());

        // State replay and authority validation have separate contracts. Corrupt direct lineage
        // as well, so this assertion exercises replay's own required validation boundary.
        other[0] = first;
        let source = original.source();
        let broken_lineage = CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: source.record_id().to_owned(),
                cycle_id: source.cycle_id().to_owned(),
                source_ref: source.source_ref().to_owned(),
                stage: source.stage(),
                role: source.role(),
                kind: source.kind(),
                captured_at: source.captured_at().to_owned(),
                runtime: source.runtime().clone(),
                related_source_record_ids: vec!["missing-predecessor".to_owned()],
            },
            source.payload().to_vec(),
        )
        .unwrap();
        other[last] = StoredCanonicalSource::new(
            original.order(),
            broken_lineage,
            original.before_state(),
            original.after_state(),
            original.action().cloned(),
        );
        assert!(replay_ordered_records(&other).is_err());
    }
    // A later independent read of the same allocation must validate the new bytes and order.
    records[last] = wrong_order;
    assert!(replay_ordered_records(&records).is_err());
    records[last] = original;
    assert_eq!(replay_ordered_records(&records).unwrap(), state);
}

#[test]
fn case20_growing_prefix_projection_matches_independent_reads_without_replaying_old_rows() {
    use crate::services::delegated_lifecycle_service::{
        DelegatedLifecycleService, DelegatedValidationMemoFrame,
    };
    let (records, _, _) = close_fixture::build_final_close_after_two_recoveries();
    let expected = (0..=records.len()).map(|end| {
        let independent = records[..end].to_vec();
        let state = replay_ordered_records(&independent).unwrap();
        let projection = format!("{:?}", DelegatedLifecycleService::project_snapshot(&independent, state));
        (state, projection)
    }).collect::<Vec<_>>();
    let memo = DelegatedValidationMemoFrame::enter(&records);
    for (end, (state, projection)) in expected.iter().enumerate() {
        assert_eq!(
            format!("{:?}", DelegatedLifecycleService::project_snapshot(&records[..end], *state)),
            *projection, "prefix {end} must retain its independent validation result",
        );
    }
    let evaluations = memo.delegated_row_evaluations();
    assert!(evaluations <= records.len() * 2, "{evaluations} evaluations for {} rows", records.len());
    // Revisiting an older prefix must retain its original projection after extending history.
    for (end, (state, projection)) in expected.iter().enumerate().rev() {
        assert_eq!(format!("{:?}", DelegatedLifecycleService::project_snapshot(&records[..end], *state)), *projection);
    }
    assert_eq!(memo.delegated_row_evaluations(), evaluations);
}

#[test]
fn case20_cached_prefix_rejects_corrupt_extension_without_poisoning_prior_projection() {
    use crate::services::delegated_lifecycle_service::{
        DelegatedLifecycleError, DelegatedLifecycleService, DelegatedValidationMemoFrame,
    };
    let (records, _, _) = close_fixture::build_final_close_after_two_recoveries();
    let last = records.len() - 1;
    let original = &records[last];
    let state = replay_ordered_records(&records).unwrap();
    let before_state = replay_ordered_records(&records[..last]).unwrap();
    let expected = format!("{:?}", DelegatedLifecycleService::project_snapshot(&records[..last], before_state));
    let wrong_fingerprint = CycleStateFingerprint::of(CycleState::start());
    assert_ne!(wrong_fingerprint, original.before_state());
    assert_ne!(wrong_fingerprint, original.after_state());
    for (order, before, after) in [
        (NonZeroU64::new(original.order().get() + 1).unwrap(), original.before_state(), original.after_state()),
        (original.order(), wrong_fingerprint, original.after_state()),
        (original.order(), original.before_state(), wrong_fingerprint),
    ] {
        let mut corrupted = records.clone();
        corrupted[last] = StoredCanonicalSource::new(
            order, original.source().clone(), before, after, original.action().cloned(),
        );
        let _memo = DelegatedValidationMemoFrame::enter(&corrupted);
        assert_eq!(format!("{:?}", DelegatedLifecycleService::project_snapshot(&corrupted[..last], before_state)), expected);
        for _ in 0..2 {
            assert!(matches!(
                DelegatedLifecycleService::project_snapshot(&corrupted, state),
                Err(DelegatedLifecycleError::PersistedLifecycleInvalid(_)),
            ));
        }
        assert_eq!(format!("{:?}", DelegatedLifecycleService::project_snapshot(&corrupted[..last], before_state)), expected);
        assert_eq!(replay_ordered_records(&records).unwrap(), state);
    }
}

#[test]
fn final_close_appends_after_two_exact_recovery_handoffs() {
    let (records, stale_source, latest_source) =
        close_fixture::build_final_close_after_two_recoveries();
    let state = replay_ordered_records(&records).expect("recovered final prefix must replay");
    let expected_previous_order = records.len() as u64;
    assert_eq!(stale_source.payload(), latest_source.payload());
    assert_eq!(stale_source.related_source_record_ids(), latest_source.related_source_record_ids(),);

    let stale = CloseLifecycleService::new(ExactInMemoryStore::new(records.clone())).final_close(
        state,
        expected_previous_order,
        stale_source,
    );
    assert!(matches!(stale, Err(CloseLifecycleError::InvalidStage9Completion)));

    let service = CloseLifecycleService::new(ExactInMemoryStore::new(records));

    let closed = service
        .final_close(state, expected_previous_order, latest_source)
        .expect("FinalClose must append after two exact formal-owner recoveries");

    assert_eq!(closed.receipt().disposition(), CommitDisposition::Appended);
    assert_eq!(closed.evidence().outcome(), FinalReportOutcome::Complete);
    assert_eq!(
        closed.transition().next_state().view(),
        ody_domain::canonical_cycle::CycleStateView::FinalClose,
    );
}

#[test]
fn record_report_close_appends_after_exact_recovery_handoff() {
    let (records, source) = close_fixture::build_report_close_after_recovery();
    let state = replay_ordered_records(&records).expect("recovered reporter prefix must replay");
    assert!(matches!(
        state.view(),
        ody_domain::canonical_cycle::CycleStateView::ReportCloseOperations(_),
    ));
    let expected_previous_order = records.len() as u64;
    let service = CloseLifecycleService::new(ExactInMemoryStore::new(records));

    let appended = service
        .record_report_close(state, expected_previous_order, source)
        .expect("ReportClose must append after one exact formal-owner recovery");

    assert_eq!(appended.receipt().disposition(), CommitDisposition::Appended);
    assert_eq!(appended.receipt().state(), CycleStateFingerprint::of(state));
    assert_eq!(appended.evidence().outcome(), ReportCloseOutcome::Prepared);
}

#[test]
fn stop_inspection_maps_one_snapshot_without_delivery_text() {
    let records = close_fixture::build().awaiting_report_close;
    let expected_head = records
        .last()
        .map(|record| (record.order().get(), record.source().envelope_hash()))
        .expect("close fixture must have a canonical head");
    let reads = Arc::new(AtomicUsize::new(0));
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(CountingStore(
        Arc::clone(&reads),
        records,
    )));
    let observed = RecoveryAuthority::new("/repo", "close-session", "close-root")
        .expect("fixture recovery authority should validate");

    let inspection = control
        .inspect_stop("close-cycle", &observed)
        .expect("one exact snapshot should support Stop inspection");

    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(inspection.snapshot_head_order(), expected_head.0);
    assert_eq!(inspection.snapshot_head_hash(), expected_head.1);
    assert_eq!(inspection.recovery_integrity(), RecoveryIntegrity::Exact);
    assert_eq!(inspection.compact_continuity(), CompactContinuity::NotRequired);
    assert!(inspection.pending_permission().is_none());
    assert!(!inspection.has_pending_interruption());
    assert_eq!(
        inspection
            .next_operation()
            .expect("same snapshot should project its next operation")
            .disposition(),
        NextOperationDisposition::Ready,
    );
    assert_eq!(
        inspection.decision(),
        Ok(StopDecision::WorkRemaining {
            current_stage: CanonicalStage::ReportClose,
            remaining_stages: 2,
        }),
    );
}

fn stage_two_plan_then_evidence() -> (Vec<StoredCanonicalSource>, CycleState) {
    let stage_one = CycleState::start();
    let accepted = stage_one
        .apply_judgment(
            JudgmentKind::RequestAccepted,
            "request accepted",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .expect("Stage 1 should advance");
    let stage_two = accepted.next_state();
    (
        vec![
            stored_source(
                1,
                source(
                    "accept-request",
                    CanonicalStage::UserRequest,
                    CanonicalRole::Orchestra,
                    CanonicalSourceKind::OrchestraJudgment,
                ),
                stage_one,
                stage_two,
                Some(PersistedCycleAction::from_transition(&accepted)),
            ),
            stored_source(
                2,
                source(
                    "current-plan",
                    CanonicalStage::OrchestraPlan,
                    CanonicalRole::Orchestra,
                    CanonicalSourceKind::OrchestraPlan,
                ),
                stage_two,
                stage_two,
                None,
            ),
            stored_source(
                3,
                source(
                    "later-evidence",
                    CanonicalStage::OrchestraPlan,
                    CanonicalRole::User,
                    CanonicalSourceKind::UserBoundary,
                ),
                stage_two,
                stage_two,
                None,
            ),
        ],
        stage_two,
    )
}

fn stored_source(
    order: u64,
    source: CanonicalSourceEnvelope,
    before: CycleState,
    after: CycleState,
    action: Option<PersistedCycleAction>,
) -> StoredCanonicalSource {
    StoredCanonicalSource::new(
        NonZeroU64::new(order).expect("stored order should be nonzero"),
        source,
        CycleStateFingerprint::of(before),
        CycleStateFingerprint::of(after),
        action,
    )
}

fn source(
    record_id: &str,
    stage: CanonicalStage,
    role: CanonicalRole,
    kind: CanonicalSourceKind,
) -> CanonicalSourceEnvelope {
    CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: record_id.to_owned(),
            cycle_id: "stage-two-cycle".to_owned(),
            source_ref: format!("test:{record_id}"),
            stage,
            role,
            kind,
            captured_at: "time-stage-two".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: Vec::new(),
        },
        format!("payload:{record_id}").into_bytes(),
    )
    .expect("Stage 2 test source should validate")
}

fn alternative_pairs(
    state: CycleState,
    result: &ResultReceivedUnjudged,
) -> Vec<(JudgmentKind, NextDecision)> {
    resolver::alternatives_for_test(state, result)
        .into_iter()
        .map(|alternative| (alternative.judgment(), alternative.decision()))
        .collect()
}

fn stage8_fixture(
    typed: bool,
    row: &str,
) -> (CycleState, CompleteDelegatedInjection, ResultReceivedUnjudged) {
    let state = stage_eight();
    let mut input = injection_input();
    if typed {
        input.expected_output = STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT.to_owned();
    }
    let injection = CompleteDelegatedInjection::new_with_return_correlation(state, input)
        .expect("Stage 8 injection should validate");
    let payload = if typed {
        format!(
            "{}\nXAVI_STAGE8_CHECK_MATRIX_V1\n{row}\nXAVI_STAGE8_CHECK_MATRIX_END_V1",
            injection.delegated_return_correlation_line(),
        )
    } else {
        format!("{}\n{row}", injection.delegated_return_correlation_line())
    };
    let result = received_return_fixture(&injection, payload.into_bytes());
    (state, injection, result)
}

fn received_return_fixture(
    injection: &CompleteDelegatedInjection,
    payload: Vec<u8>,
) -> ResultReceivedUnjudged {
    let reservation = DispatchReservation::new(injection.clone(), "injection-stage8")
        .expect("semantic reservation should validate");
    let correlation = DelegatedDispatchCorrelation::new(
        injection.dispatch_id(),
        injection.expected_runtime_session_id(),
        injection.expected_runtime_turn_id(),
        "collaborationspawn_agent",
        "tool-stage8",
        injection.logical_agent_id(),
        Sha256Digest::of_payload(b"opaque tool input"),
    )
    .expect("dispatch correlation should validate");
    let pre = DelegatedDispatchBoundary::pre_tool_use(
        correlation.clone(),
        Sha256Digest::of_payload(b"pre raw"),
    );
    let observed =
        reservation.observe_pre_tool_use("pre-stage8", pre).expect("selected Pre should validate");
    let post = DelegatedDispatchBoundary::post_tool_use(
        correlation,
        Sha256Digest::of_payload(b"post raw"),
        "task-handle-stage8",
        Sha256Digest::of_payload(b"post response"),
    )
    .expect("selected Post should validate");
    let pending = observed
        .correlate_post_tool_use("post-stage8", post)
        .expect("selected boundaries should correlate");
    let runtime_session = known("runtime_session_id", "runtime-session-stage8");
    let child_turn = known("child_runtime_turn_id", "child-turn-stage8");
    let runtime_agent = known("runtime_agent_id", "019f7062-fcce-7270-aa8b-97b61c8aba14");
    let candidate = RuntimeIdentityCandidate {
        runtime_session_id: runtime_session.clone(),
        child_runtime_turn_id: child_turn.clone(),
        runtime_agent_id: runtime_agent.clone(),
        runtime_agent_type: known("runtime_agent_type", "default"),
    };
    let bound =
        pending.bind_runtime("binding-stage8", &candidate).expect("runtime identity should bind");
    let result = bound
        .receive_return(
            "return-stage8",
            &runtime_session,
            &child_turn,
            &runtime_agent,
            payload,
        )
        .expect("exact runtime return should validate");
    result
}

#[test]
fn case10_stage9_acceptance_explains_correlation_failure_and_preserves_followup() {
    use ody_domain::canonical_delegation::STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V3;
    let state = stage_eight().apply_judgment(
        JudgmentKind::AcceptedForReport,
        "verified",
        NextDecision::Enter(CanonicalStage::ReportClose),
    ).unwrap().next_state();
    let mut input = injection_input();
    input.target_role = CanonicalRole::CycleReport;
    input.expected_output = STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V3.to_owned();
    input.previous_next_decision = NextDecision::Enter(CanonicalStage::ReportClose);
    input.report_contract = ReportInjectionContract::required(
        "frozen Stage 1-8 evidence", "known changes", "missing evidence", "publish", "access",
    );
    let injection = CompleteDelegatedInjection::new_with_return_correlation(state, input).unwrap();
    let body = "XAVI_STAGE9_DEVELOPER_PRESENTATIONS_V3\nFORMAT_IDENTIFIER\txavi.developer-presentation.v3\nLOCALE\tko-KR\nPRESENTATION\nENTRY\t1\nTRANSFORMATION_STATUS\tUNAVAILABLE\nONE_LINE_SUMMARY_KO\t-\nWORK_PERFORMED_KO\t-\nRATIONALE_KO\t-\nRESULT_AND_IMPACT_KO\t-\nVERIFICATION_KO\t-\nREMAINING_AND_NEXT_KO\t-\nUNAVAILABLE_REASON\tmissing source explanation\nEND_PRESENTATION\nXAVI_STAGE9_DEVELOPER_PRESENTATIONS_END_V3";
    for suffix in ["d", ""] {
        let payload = format!("{}{suffix}\n{body}", injection.delegated_return_correlation_line());
        let result = received_return_fixture(&injection, payload.clone().into_bytes());
        let contract = resolver::delegated_view_for_test(
            state, DurableDelegatedLifecycleView::ResultReceivedUnjudged(result.clone()),
        );
        assert_eq!(contract.operation(), Some(NextOperation::SubmitJudgment));
        assert_eq!(contract.disposition(), NextOperationDisposition::DecisionRequired);
        assert!(!contract.inputs().iter().any(|input| input.origin() == RequiredInputOrigin::StdinPayload));
        let source = contract.inputs().iter().find(|input| input.name() == "source_record_id").unwrap();
        assert_eq!(source.origin(), RequiredInputOrigin::Known);
        assert_eq!(source.allowed_values(), [result.return_record_id()]);
        let accepted = contract.alternatives().iter()
            .any(|choice| choice.judgment() == JudgmentKind::AcceptedForCloseOperations);
        assert_eq!(accepted, suffix.is_empty());
        assert!(contract.alternatives().iter().any(|choice| choice.judgment() == JudgmentKind::RetryReport));
        assert!(contract.alternatives().iter().any(|choice| choice.judgment() == JudgmentKind::Rejected));
        assert!(contract.unavailable_reason().is_none());
        assert_eq!(contract.return_validation_error().is_none(), suffix.is_empty());
        if !suffix.is_empty() {
            assert!(contract.return_validation_error().unwrap().contains("상관관계 첫 줄"));
            let error = crate::services::delegated_lifecycle_service::validate_typed_judgment_mutation(
                &result, JudgmentKind::AcceptedForCloseOperations, NextDecision::ContinueReportClose,
            ).unwrap_err();
            assert!(error.to_string().contains("상관관계 첫 줄"));
        }
        assert_eq!(result.exact_payload(), payload.as_bytes());
        assert_eq!(contract.followup_result_record_id(), Some(result.return_record_id()));
    }
}

fn known(field: &'static str, value: &str) -> ProvenanceRef {
    ProvenanceRef::known(field, value).expect("known fixture identity should validate")
}

fn stage_eight() -> CycleState {
    delegated_stage(CanonicalStage::Verification)
}

fn delegated_stage(target: CanonicalStage) -> CycleState {
    let stage_two = CycleState::start()
        .apply_judgment(
            JudgmentKind::RequestAccepted,
            "request accepted",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .expect("Stage 1 should advance")
        .next_state();
    let waiting = stage_two
        .apply_judgment(
            JudgmentKind::PlanReadyForApproval,
            "plan ready",
            NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            },
        )
        .expect("Stage 2 should wait")
        .next_state();
    let stage_three =
        waiting.resume_wait(WaitReason::UserApproval).expect("approval should resume Stage 3");
    let mut state = stage_three
        .apply_judgment(
            JudgmentKind::Approved,
            "approved",
            NextDecision::Enter(CanonicalStage::ImplementationPlanning),
        )
        .expect("Stage 3 should advance")
        .next_state();
    while state.attempt().unwrap().stage() != target {
        state = accept_delegated(state);
    }
    state
}

fn accept_delegated(state: CycleState) -> CycleState {
    let stage = state.attempt().expect("active stage should have attempt").stage();
    let (kind, next) = match stage {
        CanonicalStage::ImplementationPlanning => {
            (JudgmentKind::AcceptedForCodegen, NextDecision::Enter(CanonicalStage::Implementation))
        }
        CanonicalStage::Implementation => {
            (JudgmentKind::AcceptedForReview, NextDecision::Enter(CanonicalStage::Review))
        }
        CanonicalStage::Review => {
            (JudgmentKind::AcceptedFixList, NextDecision::Enter(CanonicalStage::Correction))
        }
        CanonicalStage::Correction => {
            (JudgmentKind::AcceptedForTest, NextDecision::Enter(CanonicalStage::Verification))
        }
        _ => panic!("unexpected delegated fixture stage"),
    };
    state
        .apply_judgment(kind, "accepted", next)
        .expect("delegated stage should advance")
        .next_state()
}

fn injection_input() -> CompleteDelegatedInjectionInput {
    CompleteDelegatedInjectionInput {
        cycle_id: "cycle-stage8".to_owned(),
        dispatch_id: "dispatch-stage8".to_owned(),
        target_role: CanonicalRole::Test,
        logical_agent_id: "test-agent-stage8".to_owned(),
        expected_logical_parent_id: "orchestra-stage8".to_owned(),
        expected_runtime_session_id: "runtime-session-stage8".to_owned(),
        expected_runtime_turn_id: "runtime-turn-stage8".to_owned(),
        purpose: "verify the approved implementation".to_owned(),
        relevant_context: "focused Stage 8 fixture".to_owned(),
        work_information: "run exact checks".to_owned(),
        expected_output: "opaque return".to_owned(),
        approved_scope: "Slice 2A-2".to_owned(),
        approval_evidence_record_id: "approval-stage8".to_owned(),
        orchestra_plan: "project the next operation".to_owned(),
        orchestra_plan_revision: "plan-r2a2".to_owned(),
        orchestra_plan_record_id: "plan-stage8".to_owned(),
        stage_work_input: "verification input".to_owned(),
        architecture_constraints: "provider neutral".to_owned(),
        existing_structure_constraints: "reuse domain types".to_owned(),
        cautions: "do not mutate state".to_owned(),
        key_information: "retry must remain available".to_owned(),
        previous_judgment_record_id: "judgment-stage7".to_owned(),
        previous_next_decision: NextDecision::Enter(CanonicalStage::Verification),
        report_contract: ReportInjectionContract::NotApplicable,
        success_criteria: "typed alternatives are exact".to_owned(),
        stop_criteria: "stop on malformed evidence".to_owned(),
    }
}

struct CountingStore(Arc<AtomicUsize>, Vec<StoredCanonicalSource>);

#[derive(Clone)]
struct ExactInMemoryStore(Arc<Mutex<Vec<StoredCanonicalSource>>>);

#[derive(Clone)]
struct AmbiguousFinalCloseStore {
    records: Arc<Mutex<Vec<StoredCanonicalSource>>>,
    commit_calls: Arc<AtomicUsize>,
    cycle_reads: Arc<AtomicUsize>,
    persist_before_error: bool,
}

impl AmbiguousFinalCloseStore {
    fn new(
        records: Vec<StoredCanonicalSource>,
        persist_before_error: bool,
    ) -> (Self, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let commit_calls = Arc::new(AtomicUsize::new(0));
        let cycle_reads = Arc::new(AtomicUsize::new(0));
        (
            Self {
                records: Arc::new(Mutex::new(records)),
                commit_calls: Arc::clone(&commit_calls),
                cycle_reads: Arc::clone(&cycle_reads),
                persist_before_error,
            },
            commit_calls,
            cycle_reads,
        )
    }
}

impl ExactInMemoryStore {
    fn new(records: Vec<StoredCanonicalSource>) -> Self {
        Self(Arc::new(Mutex::new(records)))
    }

    fn replace_records(&self, records: Vec<StoredCanonicalSource>) {
        *self.0.lock().expect("exact test store lock must remain available") = records;
    }
}

impl CanonicalEvidenceStore for AmbiguousFinalCloseStore {
    fn commit(
        &self,
        command: &CanonicalSourceCommit,
    ) -> CanonicalStoreResult<CanonicalCommitReceipt> {
        self.commit_calls.fetch_add(1, Ordering::SeqCst);
        if self.persist_before_error {
            let mut records = self.records.lock().expect("ambiguous store lock must remain valid");
            assert_eq!(command.expected_previous_order(), records.len() as u64);
            let order = NonZeroU64::new(records.len() as u64 + 1).unwrap();
            records.push(StoredCanonicalSource::new(
                order,
                command.source().clone(),
                command.before_state(),
                command.after_state(),
                command.action().cloned(),
            ));
        }
        Err(CanonicalStoreError::new(
            CanonicalStoreErrorKind::Storage,
            "ambiguous FinalClose append",
        ))
    }

    fn read_source(
        &self,
        _cycle_id: &str,
        _record_id: &str,
    ) -> CanonicalStoreResult<Option<StoredCanonicalSource>> {
        unreachable!("an append error must skip ordinary commit read_source")
    }

    fn read_cycle(&self, cycle_id: &str) -> CanonicalStoreResult<Vec<StoredCanonicalSource>> {
        self.cycle_reads.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .records
            .lock()
            .expect("ambiguous store lock must remain valid")
            .iter()
            .filter(|record| record.source().cycle_id() == cycle_id)
            .cloned()
            .collect())
    }

    fn read_head(&self, _cycle_id: &str) -> CanonicalStoreResult<Option<CanonicalCycleHead>> {
        unreachable!("an append error must skip ordinary commit read_head")
    }
}

impl CanonicalEvidenceStore for ExactInMemoryStore {
    fn commit(
        &self,
        command: &CanonicalSourceCommit,
    ) -> CanonicalStoreResult<CanonicalCommitReceipt> {
        let mut records = self.0.lock().expect("exact test store lock must remain available");
        if let Some(stored) = records
            .iter()
            .find(|record| record.source().record_id() == command.source().record_id())
        {
            assert!(stored.matches_commit(command), "exact replay command must match stored row",);
            return Ok(CanonicalCommitReceipt::new(
                CommitDisposition::AlreadyPresent,
                stored.order(),
                stored.source().envelope_hash(),
                stored.after_state(),
            ));
        }
        assert_eq!(command.expected_previous_order(), records.len() as u64);
        let order = NonZeroU64::new(records.len() as u64 + 1)
            .expect("appended test order must remain nonzero");
        let stored = StoredCanonicalSource::new(
            order,
            command.source().clone(),
            command.before_state(),
            command.after_state(),
            command.action().cloned(),
        );
        let receipt = CanonicalCommitReceipt::new(
            CommitDisposition::Appended,
            order,
            stored.source().envelope_hash(),
            stored.after_state(),
        );
        records.push(stored);
        Ok(receipt)
    }

    fn read_source(
        &self,
        cycle_id: &str,
        record_id: &str,
    ) -> CanonicalStoreResult<Option<StoredCanonicalSource>> {
        Ok(self
            .0
            .lock()
            .expect("exact test store lock must remain available")
            .iter()
            .find(|record| {
                record.source().cycle_id() == cycle_id && record.source().record_id() == record_id
            })
            .cloned())
    }

    fn read_cycle(&self, cycle_id: &str) -> CanonicalStoreResult<Vec<StoredCanonicalSource>> {
        Ok(self
            .0
            .lock()
            .expect("exact test store lock must remain available")
            .iter()
            .filter(|record| record.source().cycle_id() == cycle_id)
            .cloned()
            .collect())
    }

    fn read_head(&self, cycle_id: &str) -> CanonicalStoreResult<Option<CanonicalCycleHead>> {
        Ok(self
            .0
            .lock()
            .expect("exact test store lock must remain available")
            .iter()
            .rev()
            .find(|record| record.source().cycle_id() == cycle_id)
            .map(|record| CanonicalCycleHead::new(record.order(), record.after_state())))
    }
}

impl CanonicalEvidenceStore for CountingStore {
    fn commit(
        &self,
        _command: &CanonicalSourceCommit,
    ) -> CanonicalStoreResult<CanonicalCommitReceipt> {
        unreachable!("read-only resolver must not commit")
    }

    fn read_source(
        &self,
        _cycle_id: &str,
        _record_id: &str,
    ) -> CanonicalStoreResult<Option<StoredCanonicalSource>> {
        unreachable!("single-snapshot resolver must not read individual rows")
    }

    fn read_cycle(&self, _cycle_id: &str) -> CanonicalStoreResult<Vec<StoredCanonicalSource>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(self.1.clone())
    }

    fn read_head(&self, _cycle_id: &str) -> CanonicalStoreResult<Option<CanonicalCycleHead>> {
        unreachable!("single-snapshot resolver must not issue a second head read")
    }
}
