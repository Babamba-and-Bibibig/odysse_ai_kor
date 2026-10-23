//! New expectations derived from the preparation-blocked incident, not previous assertions.
use super::*;
use ody_domain::canonical_cycle::{CycleState, WaitReason};
use ody_domain::canonical_evidence::PersistedCycleAction;

fn verification_state() -> CycleState {
    let mut state = CycleState::start();
    for (kind, next) in [
        (JudgmentKind::RequestAccepted, NextDecision::Enter(CanonicalStage::OrchestraPlan)),
        (
            JudgmentKind::PlanReadyForApproval,
            NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            },
        ),
    ] {
        state = state
            .apply_judgment(kind, "new preparation incident fixture", next)
            .unwrap()
            .next_state();
    }
    state = state.resume_wait(WaitReason::UserApproval).unwrap();
    for (kind, stage) in [
        (JudgmentKind::Approved, CanonicalStage::ImplementationPlanning),
        (JudgmentKind::AcceptedForCodegen, CanonicalStage::Implementation),
        (JudgmentKind::AcceptedForReview, CanonicalStage::Review),
        (JudgmentKind::AcceptedFixList, CanonicalStage::Correction),
        (JudgmentKind::AcceptedForTest, CanonicalStage::Verification),
    ] {
        state = state
            .apply_judgment(kind, "new fixture stage boundary", NextDecision::Enter(stage))
            .unwrap()
            .next_state();
    }
    state
}

#[test]
fn case2_field_unrun_can_be_corrected_without_manufacturing_failure() {
    let state = verification_state();
    let correction = NextDecision::Enter(CanonicalStage::Correction);
    assert!(prospective_stage8_pair_is_valid(
        Stage8CheckMatrixOutcome::Unrun,
        JudgmentKind::VerificationCorrectionRequired,
        correction
    ));
    assert!(prospective_stage8_pair_is_valid(
        Stage8CheckMatrixOutcome::Fail,
        JudgmentKind::VerificationCorrectionRequired,
        correction
    ));
    assert!(!prospective_stage8_pair_is_valid(
        Stage8CheckMatrixOutcome::Pass,
        JudgmentKind::VerificationCorrectionRequired,
        correction
    ));
    assert!(!prospective_stage8_pair_is_valid(
        Stage8CheckMatrixOutcome::Unrun,
        JudgmentKind::AcceptedForReport,
        NextDecision::Enter(CanonicalStage::ReportClose)
    ));
    let transition = state
        .apply_judgment(
            JudgmentKind::VerificationCorrectionRequired,
            "All 18 checks remain UNRUN: the required preparation marker is missing",
            correction,
        )
        .unwrap();
    let saved = PersistedCycleAction::from_transition(&transition);
    let replay = PersistedCycleAction::decode(&saved.encode()).unwrap().replay(state).unwrap();
    assert_eq!(replay, transition.next_state());
    assert_eq!(replay.attempt().unwrap().stage(), CanonicalStage::Correction);
    assert_eq!(
        replay.attempt().unwrap().sequence().get(),
        state.attempt().unwrap().sequence().get() + 1
    );
}

#[test]
fn case2_field_definition_revision_returns_to_real_user_approval() {
    let state = verification_state();
    let kind = JudgmentKind::VerificationPlanRevisionRequired;
    let next = NextDecision::Enter(CanonicalStage::OrchestraPlan);
    for outcome in [Stage8CheckMatrixOutcome::Fail, Stage8CheckMatrixOutcome::Unrun] {
        assert!(prospective_stage8_pair_is_valid(outcome, kind, next));
    }
    assert!(!prospective_stage8_pair_is_valid(Stage8CheckMatrixOutcome::Pass, kind, next));
    let transition = state
        .apply_judgment(
            kind,
            "Review the dependency definition and new attempt binding; retain the original FAIL",
            next,
        )
        .unwrap();
    let stored = PersistedCycleAction::from_transition(&transition);
    let revised = PersistedCycleAction::decode(&stored.encode()).unwrap().replay(state).unwrap();
    assert_eq!(revised.attempt().unwrap().stage(), CanonicalStage::OrchestraPlan);
    assert!(
        revised
            .apply_judgment(
                JudgmentKind::Approved,
                "old approval cannot skip the plan",
                NextDecision::Enter(CanonicalStage::ImplementationPlanning)
            )
            .is_err()
    );
    let waiting = revised
        .apply_judgment(
            JudgmentKind::PlanReadyForApproval,
            "revised definition ready",
            NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            },
        )
        .unwrap()
        .next_state();
    assert!(
        waiting
            .apply_judgment(
                JudgmentKind::Approved,
                "no user response",
                NextDecision::Enter(CanonicalStage::ImplementationPlanning)
            )
            .is_err()
    );
    assert_eq!(
        waiting.view(),
        ody_domain::canonical_cycle::CycleStateView::Waiting {
            attempt: revised.attempt().unwrap(),
            reason: WaitReason::UserApproval,
            resume_at: CanonicalStage::UserApproval,
        }
    );
}

fn incident_record(
    order: u64,
    id: &str,
    stage: CanonicalStage,
    kind: CanonicalSourceKind,
    payload: Vec<u8>,
    related: Vec<String>,
    state: CycleState,
    action: Option<PersistedCycleAction>,
) -> StoredCanonicalSource {
    use ody_domain::canonical_evidence::{
        CanonicalSourceEnvelope, CanonicalSourceInput, CycleStateFingerprint, ProvenanceRef,
        RuntimeProvenance,
    };
    let role = if kind == CanonicalSourceKind::UserApproval {
        CanonicalRole::User
    } else {
        CanonicalRole::Orchestra
    };
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.into(),
            cycle_id: "case2-fresh-lock".into(),
            source_ref: format!("fresh-fixture:{id}"),
            stage,
            role,
            kind,
            captured_at: order.to_string(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::Known("fresh-session".into()),
                if stage == CanonicalStage::UserRequest {
                    ProvenanceRef::NotApplicable
                } else {
                    ProvenanceRef::Known("fresh-turn".into())
                },
                ProvenanceRef::Known("root".into()),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: related,
        },
        payload,
    )
    .unwrap();
    StoredCanonicalSource::new(
        std::num::NonZeroU64::new(order).unwrap(),
        source,
        CycleStateFingerprint::of(state),
        CycleStateFingerprint::of(state),
        action,
    )
}

fn captured_incident_request() -> String {
    use crate::services::selective_verification::{Input, managed};
    use ody_domain::canonical_evidence::Sha256Digest;
    let dependency = serde_json::json!({"id":"required-product","source":{"kind":"file","path":"subject.txt","allow_missing":false}});
    let checks = (1..=18).map(|number| serde_json::json!({
        "id":format!("CHECK-{number:02}"), "acceptance":format!("Required behavior {number} remains true"),
        "dependencies":[dependency.clone()], "command":{"program":"/bin/sh","args":["verify.sh",format!("{number}")],"cwd":".","environment":{}},
        "environment_sensitive":false,
    })).collect::<Vec<_>>();
    let request = serde_json::json!({
        "schema":managed::REQUEST_SCHEMA,"current_task":"18 checks; prerequisite marker missing; return UNRUN before execution",
        "change_summary":"Preparation correction only; all acceptance criteria retained",
        "definition":{"version":1,"frozen":{
            "source":[{"id":"whole","source":{"kind":"tree","path":".","exclude":["target"]}}],
            "envelope":[dependency.clone()],"binary":[dependency]
        },"checks":checks},
        "selections":(1..=18).map(|n|serde_json::json!({"id":format!("CHECK-{n:02}"),"action":{"kind":"execute"},"reason":"No prior execution; run after preparation","reviewed_changes":[]})).collect::<Vec<_>>(),
        "execution_order":(1..=18).map(|n|format!("CHECK-{n:02}")).collect::<Vec<_>>()
    });
    let input = |key: &str| Input {
        key: key.into(),
        sha256: Sha256Digest::of_payload(format!("new incident input {key}").as_bytes())
            .to_string(),
    };
    let snapshot = managed::Snapshot {
        frozen: ["source", "envelope", "binary"].into_iter().map(input).collect(),
        checks: (1..=18)
            .map(|n| {
                (
                    format!("CHECK-{n:02}"),
                    ["dependency:required-product", "command", "executable"]
                        .into_iter()
                        .map(input)
                        .collect(),
                )
            })
            .collect(),
    };
    managed::capture_request(&request.to_string(), snapshot).unwrap()
}

fn incident_instruction(
    request: &str,
    records: &[StoredCanonicalSource],
) -> CompleteDelegatedInjection {
    use crate::services::selective_verification;
    use ody_domain::canonical_delegation::{
        CompleteDelegatedInjectionInput, DelegatedAttempt, ReportInjectionContract,
        STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT,
    };
    let state = verification_state();
    let work = selective_verification::prepare(
        request,
        records,
        DelegatedAttempt::from_active(state).unwrap(),
        "fresh-session",
        "fresh-turn",
    )
    .unwrap();
    CompleteDelegatedInjection::new_with_return_correlation(
        state,
        CompleteDelegatedInjectionInput {
            cycle_id: "case2-fresh-lock".into(),
            dispatch_id: "fresh-dispatch".into(),
            target_role: CanonicalRole::Test,
            logical_agent_id: "fresh_test".into(),
            expected_logical_parent_id: "root".into(),
            expected_runtime_session_id: "fresh-session".into(),
            expected_runtime_turn_id: "fresh-turn".into(),
            purpose: "Check all required behavior after preparation".into(),
            relevant_context: "actual preparation blocker".into(),
            work_information: "18 unchanged checks".into(),
            expected_output: STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT.into(),
            approved_scope: "approved required behaviors".into(),
            approval_evidence_record_id: "approval".into(),
            orchestra_plan: "all 18 required behaviors".into(),
            orchestra_plan_revision: "first".into(),
            orchestra_plan_record_id: "plan".into(),
            stage_work_input: work,
            architecture_constraints: "preserve ownership".into(),
            existing_structure_constraints: "preserve recorded FAIL".into(),
            cautions: "missing preparation is UNRUN".into(),
            key_information: "no check ran".into(),
            previous_judgment_record_id: "accepted-correction".into(),
            previous_next_decision: NextDecision::Enter(CanonicalStage::Verification),
            report_contract: ReportInjectionContract::NotApplicable,
            success_criteria: "all 18 actually pass".into(),
            stop_criteria: "first actual failure".into(),
        },
    )
    .unwrap()
}

#[test]
fn case2_field_prepare_and_dispatch_share_pre_lock_before_any_check_runs() {
    use crate::services::selective_verification::{self, managed};
    use ody_domain::canonical_delegation::{
        DelegatedDispatchBoundary, DelegatedDispatchCorrelation,
    };
    use ody_domain::canonical_evidence::Sha256Digest;
    let state = verification_state();
    let mut records = vec![
        incident_record(
            1,
            "approval",
            CanonicalStage::UserApproval,
            CanonicalSourceKind::UserApproval,
            b"approved required behaviors".to_vec(),
            vec![],
            state,
            None,
        ),
        incident_record(
            2,
            "plan",
            CanonicalStage::OrchestraPlan,
            CanonicalSourceKind::OrchestraPlan,
            b"all 18 required behaviors".to_vec(),
            vec![],
            state,
            None,
        ),
    ];
    let request = captured_incident_request();
    let injection = incident_instruction(&request, &records);
    records.push(incident_record(
        3,
        "instruction",
        CanonicalStage::Verification,
        CanonicalSourceKind::InjectionBundle,
        injection.encode(),
        vec![],
        state,
        None,
    ));
    let mut changed: serde_json::Value = serde_json::from_str(&request).unwrap();
    changed["managed"]["definition"]["checks"][0]["command"]["args"][0] =
        "different-verifier.sh".into();
    let changed = changed.to_string();
    assert!(
        selective_verification::preflight(&changed, &records).is_ok(),
        "unexecuted instruction remains revisable"
    );
    let raw = b"fresh selected delegation Pre; no check process";
    let correlation = DelegatedDispatchCorrelation::new(
        "fresh-dispatch",
        "fresh-session",
        "fresh-turn",
        "spawn_agent",
        "fresh-call",
        "fresh_test",
        Sha256Digest::of_payload(raw),
    )
    .unwrap();
    let boundary =
        DelegatedDispatchBoundary::pre_tool_use(correlation, Sha256Digest::of_payload(raw));
    let action = PersistedCycleAction::delegated_dispatch(state, boundary).unwrap();
    records.push(incident_record(
        4,
        "delegation-pre",
        CanonicalStage::Verification,
        CanonicalSourceKind::RuntimeBoundary,
        raw.to_vec(),
        vec!["instruction".into()],
        state,
        Some(action),
    ));
    let diagnostic = managed::review(&changed, &records).unwrap();
    let rejection = selective_verification::preflight(&changed, &records).unwrap_err();
    assert_eq!(diagnostic["dispatch_preflight"]["valid"], false);
    assert_eq!(diagnostic["dispatch_preflight"]["error"], rejection);
    assert_eq!(diagnostic["definition_locked_by"]["event_record_id"], "delegation-pre");
    assert_eq!(diagnostic["definition_locked_by"]["kind"], "delegation-pre");
    assert_eq!(diagnostic["execution_authorized"], false);
    assert!(rejection.contains("새 Stage 3 사용자 승인"));
    assert!(selective_verification::preflight(&request, &records).is_ok());
    assert!(!records.iter().any(managed::execution::is_record));
    records.push(incident_record(
        5,
        "new-approval",
        CanonicalStage::UserApproval,
        CanonicalSourceKind::UserApproval,
        b"revised definition explicitly approved".to_vec(),
        vec![],
        state,
        None,
    ));
    assert!(selective_verification::preflight(&changed, &records).is_ok());
}

#[test]
fn case2_field_recorded_command_uses_original_authority_and_rejects_forged_argv() {
    use crate::services::selective_verification::managed::execution;
    use ody_domain::canonical_control::RecoveryAuthority;
    use ody_domain::canonical_evidence::{PersistedControlKind, Sha256Digest};
    let state = verification_state();
    let authority =
        RecoveryAuthority::new("/fresh-case2-workspace/project", "fresh-session", "root").unwrap();
    let authority_action = PersistedCycleAction::control(
        CycleState::start(),
        PersistedControlKind::CycleAuthority,
        authority.encode(),
    )
    .unwrap();
    let mut records = vec![
        incident_record(
            1,
            "authority",
            CanonicalStage::UserRequest,
            CanonicalSourceKind::RuntimeBoundary,
            b"new workspace authority".to_vec(),
            vec![],
            CycleState::start(),
            Some(authority_action),
        ),
        incident_record(
            2,
            "approval",
            CanonicalStage::UserApproval,
            CanonicalSourceKind::UserApproval,
            b"approved required behaviors".to_vec(),
            vec![],
            state,
            None,
        ),
        incident_record(
            3,
            "plan",
            CanonicalStage::OrchestraPlan,
            CanonicalSourceKind::OrchestraPlan,
            b"all 18 required behaviors".to_vec(),
            vec![],
            state,
            None,
        ),
    ];
    let mut request: serde_json::Value =
        serde_json::from_str(&captured_incident_request()).unwrap();
    request["managed"]["definition"]["version"] = 2.into();
    let command = &mut request["managed"]["definition"]["checks"][0]["command"];
    command["args"] = serde_json::json!(["verify.sh", "--attempt", "", "--output-root", ""]);
    command["argument_bindings"] = serde_json::json!({"2":{"kind":"attempt-id"},"4":{"kind":"runtime-directory","path":"adapter/output"}});
    let injection = incident_instruction(&request.to_string(), &records);
    records.push(incident_record(
        4,
        "instruction",
        CanonicalStage::Verification,
        CanonicalSourceKind::InjectionBundle,
        injection.encode(),
        vec![],
        state,
        None,
    ));
    let resolved = execution::command(&injection, &records, "CHECK-01").unwrap();
    let sequence = injection.attempt().sequence().get();
    assert_eq!(resolved.args[2], format!("case2-fresh-lock-stage8-attempt{sequence}"));
    assert_eq!(
        resolved.args[4],
        format!(
            "/fresh-case2-workspace/.xavi/validation/case2-fresh-lock/stage8-attempt{sequence}/runtime/adapter/output"
        )
    );
    assert!(resolved.argument_bindings.is_empty());
    let mut stored = serde_json::json!({
        "schema":"ody.verification-run.v1", "run_id":execution::run_id(&injection,"CHECK-01"),
        "injection_record_id":"instruction", "binding_record_id":"missing-worker", "check_id":"CHECK-01",
        "command":resolved, "event":{"kind":"started","pid":123},
    });
    let record = |value: &serde_json::Value| {
        let payload = serde_json::to_vec(value).unwrap();
        let mut projection = vec![1];
        projection.extend_from_slice(Sha256Digest::of_payload(&payload).as_bytes());
        let action = PersistedCycleAction::control(
            state,
            PersistedControlKind::VerificationExecution,
            projection,
        )
        .unwrap();
        incident_record(
            5,
            "candidate-receipt",
            CanonicalStage::Verification,
            CanonicalSourceKind::RuntimeBoundary,
            payload,
            vec!["instruction".into()],
            state,
            Some(action),
        )
    };
    // This isolated prefix has no actual worker. A valid argv must still reach and fail that
    // existing actor check; an altered argv must be rejected before it can reach that check.
    assert_eq!(
        execution::validate_record(&record(&stored), &records).unwrap_err(),
        "검증 담당 결속이 없습니다"
    );
    stored["command"]["args"][4] = "/another-attempt/output".into();
    assert_eq!(
        execution::validate_record(&record(&stored), &records).unwrap_err(),
        "실행 argv가 원래 정의 및 정식 시도와 다릅니다"
    );
    stored.as_object_mut().unwrap().remove("command");
    assert!(
        execution::validate_record(&record(&stored), &records)
            .unwrap_err()
            .contains("실행 argv가")
    );
    // Old receipt serialization remains byte-identical when no v2 invocation is present.
    let legacy_bytes = br#"{"schema":"ody.verification-run.v1","run_id":"old-run","injection_record_id":"old-instruction","binding_record_id":"old-worker","check_id":"CHECK-01","event":{"kind":"started","pid":41}}"#;
    let old: execution::Receipt = serde_json::from_slice(legacy_bytes).unwrap();
    assert_eq!(serde_json::to_vec(&old).unwrap(), legacy_bytes);
}
