use super::*;
mod managed_cases;
mod result_cases;
use ody_domain::canonical_cycle::{CycleState, JudgmentKind as J, NextDecision as N, WaitReason};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjectionInput, ReportInjectionContract, STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT,
    STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT,
};
use ody_domain::canonical_evidence::{
    CanonicalSourceEnvelope, CanonicalSourceInput, CycleStateFingerprint, ProvenanceRef,
    RuntimeProvenance, Sha256Digest,
};
use std::num::NonZeroU64;

// In-memory values for the direct selection/return boundaries. No DB, hooks, server, agent,
// installed product or executable synthetic job cycle is created by these tests.
fn state() -> CycleState {
    use CanonicalStage::*;
    let mut s = CycleState::start();
    s = s
        .apply_judgment(J::RequestAccepted, "fixture", N::Enter(OrchestraPlan))
        .unwrap()
        .next_state();
    s = s
        .apply_judgment(
            J::PlanReadyForApproval,
            "fixture",
            N::Wait { reason: WaitReason::UserApproval, resume_at: UserApproval },
        )
        .unwrap()
        .next_state();
    s = s.resume_wait(WaitReason::UserApproval).unwrap();
    for (kind, stage) in [
        (J::Approved, ImplementationPlanning),
        (J::AcceptedForCodegen, Implementation),
        (J::AcceptedForReview, Review),
        (J::AcceptedFixList, Correction),
        (J::AcceptedForTest, Verification),
    ] {
        s = s.apply_judgment(kind, "fixture", N::Enter(stage)).unwrap().next_state();
    }
    s
}

fn input(key: &str, bytes: &str) -> Input {
    Input { key: key.into(), sha256: Sha256Digest::of_payload(bytes.as_bytes()).to_string() }
}

fn request(count: usize) -> Work {
    Work {
        schema: REQUEST_SCHEMA.into(),
        current_task: "verify the approved behavior".into(),
        change_summary: "reviewed current source and callers".into(),
        frozen_inputs: vec![
            input("source", "product"),
            input("envelope", "all verifier bytes"),
            input("binary", "executable"),
        ],
        checks: (1..=count)
            .map(|i| Check {
                id: format!("C{i:02}"),
                acceptance: format!("requirement {i}"),
                inputs: vec![
                    input("binary", "executable"),
                    input("fixture", "data"),
                    input("config", "settings"),
                    input("helper", "shared"),
                    input(&format!("verifier#branch{i}"), "branch"),
                ],
                environment_sensitive: false,
                action: Action::Execute,
                reason: "new required check".into(),
                reviewed_changes: vec![],
            })
            .collect(),
        execution_order: (1..=count).map(|i| format!("C{i:02}")).collect(),
        verification_evidence_files: vec![],
        runtime_paths: None,
        binding: None,
        managed: None,
    }
}

fn push(
    records: &mut Vec<StoredCanonicalSource>,
    id: &str,
    kind: CanonicalSourceKind,
    payload: Vec<u8>,
    related: Vec<String>,
) {
    let known = |v| ProvenanceRef::known("fixture", v).unwrap();
    let child = kind == CanonicalSourceKind::AgentReturn;
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.into(),
            cycle_id: "cycle".into(),
            source_ref: format!("fixture:{id}"),
            stage: CanonicalStage::Verification,
            role: if child { CanonicalRole::Test } else { CanonicalRole::Orchestra },
            kind,
            captured_at: "fixture".into(),
            runtime: RuntimeProvenance::new(
                known("session"),
                known("turn"),
                known(if child { "worker" } else { "root" }),
                ProvenanceRef::Unavailable,
                if child { known("root") } else { ProvenanceRef::NotApplicable },
            ),
            related_source_record_ids: related,
        },
        payload,
    )
    .unwrap();
    let fingerprint = CycleStateFingerprint::of(state());
    records.push(StoredCanonicalSource::new(
        NonZeroU64::new(records.len() as u64 + 1).unwrap(),
        source,
        fingerprint,
        fingerprint,
        None,
    ));
}

fn foundation() -> Vec<StoredCanonicalSource> {
    let mut records = vec![];
    push(
        &mut records,
        "plan",
        CanonicalSourceKind::OrchestraPlan,
        b"approved plan".to_vec(),
        vec![],
    );
    push(
        &mut records,
        "approval",
        CanonicalSourceKind::UserApproval,
        b"scope".to_vec(),
        vec!["plan".into()],
    );
    records
}

fn injection(text: &str, selective: bool) -> CompleteDelegatedInjection {
    injection_at(state(), text, selective)
}

fn injection_at(current: CycleState, text: &str, selective: bool) -> CompleteDelegatedInjection {
    CompleteDelegatedInjection::new_with_return_correlation(
        current,
        CompleteDelegatedInjectionInput {
            cycle_id: "cycle".into(),
            dispatch_id: "dispatch".into(),
            target_role: CanonicalRole::Test,
            logical_agent_id: "worker".into(),
            expected_logical_parent_id: "root".into(),
            expected_runtime_session_id: "session".into(),
            expected_runtime_turn_id: "turn".into(),
            purpose: "verify".into(),
            relevant_context: "current evidence".into(),
            work_information: "current input".into(),
            expected_output: if selective {
                STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT
            } else {
                STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT
            }
            .into(),
            approved_scope: "scope".into(),
            approval_evidence_record_id: "approval".into(),
            orchestra_plan: "approved plan".into(),
            orchestra_plan_revision: "r1".into(),
            orchestra_plan_record_id: "plan".into(),
            stage_work_input: text.into(),
            architecture_constraints: "inward".into(),
            existing_structure_constraints: "preserve".into(),
            cautions: "stop at first failure".into(),
            key_information: "actual evidence".into(),
            previous_judgment_record_id: "judgment".into(),
            previous_next_decision: N::Enter(CanonicalStage::Verification),
            report_contract: ReportInjectionContract::NotApplicable,
            success_criteria: "all required checks".into(),
            stop_criteria: "first FAIL".into(),
        },
    )
    .unwrap()
}

fn prepared(work: &Work, records: &[StoredCanonicalSource]) -> (Work, CompleteDelegatedInjection) {
    let text = prepare(
        &serde_json::to_string(work).unwrap(),
        records,
        DelegatedAttempt::from_active(state()).unwrap(),
        "session",
        "turn",
    )
    .unwrap();
    let injection = injection(&text, true);
    validate_injection(&injection, records).unwrap();
    (decode(&text).unwrap().unwrap(), injection)
}

fn payload(
    work: &Work,
    injection: &CompleteDelegatedInjection,
    states: &[&str],
    executed: &[&str],
) -> String {
    let checks=work.checks.iter().zip(states).map(|(c,s)| {
        let basis=match &c.action {
            Action::Adopt { source } =>json!({"kind":"adopted","source":source}),
            _ if *s=="UNRUN" =>json!({"kind":"unrun"}),
            _=>json!({"kind":"executed"}),
        };
        json!({"id":c.id,"name":c.acceptance,"method":"direct command","actual_result":s,"basis":basis})
    }).collect::<Vec<_>>();
    let detail = json!({"schema":"xavi.stage8-report-evidence.v1","scope":"required checks","limitations":"none omitted",
        "checks":checks,"artifacts":[],"verification":{"schema":RESULT_SCHEMA,"frozen_before":work.frozen_inputs,
        "frozen_after":work.frozen_inputs,"executed":executed}});
    format!(
        "{}\nXAVI_STAGE8_CHECK_MATRIX_V1\n{}XAVI_STAGE8_CHECK_MATRIX_END_V1\n{detail}",
        injection.delegated_return_correlation_line(),
        work.checks
            .iter()
            .zip(states)
            .map(|(c, s)| format!("CHECK\t{}\t{s}\n", c.id))
            .collect::<String>()
    )
}

fn baseline(count: usize) -> (Vec<StoredCanonicalSource>, Work, SourceRef) {
    let mut records = foundation();
    let (work, inj) = prepared(&request(count), &records);
    push(
        &mut records,
        "injection-1",
        CanonicalSourceKind::InjectionBundle,
        inj.encode(),
        vec!["approval".into()],
    );
    let states = vec!["PASS"; count];
    let ids = work.execution_order.iter().map(String::as_str).collect::<Vec<_>>();
    push(
        &mut records,
        "return-1",
        CanonicalSourceKind::AgentReturn,
        payload(&work, &inj, &states, &ids).into_bytes(),
        vec!["injection-1".into(), "binding".into()],
    );
    let origin = SourceRef::of(records.last().unwrap());
    let mut next = request(count);
    next.execution_order.clear();
    for check in &mut next.checks {
        check.action = Action::Adopt { source: origin.clone() };
        check.reason = "reviewed changes: no impact on this check".into();
    }
    (records, next, origin)
}

fn push_followup_return(
    records: &mut Vec<StoredCanonicalSource>,
    id: &str,
    injection_id: &str,
    predecessor: &str,
    payload: Vec<u8>,
) {
    use ody_domain::canonical_delegation::followup::{
        DelegatedFollowupEvent, DelegatedFollowupEvidenceV1,
    };
    use ody_domain::canonical_evidence::{PersistedControlKind, PersistedCycleAction};
    let known = |value| ProvenanceRef::known("fixture", value).unwrap();
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.into(),
            cycle_id: "cycle".into(),
            source_ref: format!("fixture:{id}"),
            stage: CanonicalStage::Verification,
            role: CanonicalRole::Test,
            kind: CanonicalSourceKind::RuntimeBoundary,
            captured_at: "fixture".into(),
            runtime: RuntimeProvenance::new(
                known("session"),
                known(id),
                known("worker"),
                ProvenanceRef::Unavailable,
                known("root"),
            ),
            related_source_record_ids: vec![injection_id.into(), "followup-pre".into()],
        },
        payload,
    )
    .unwrap();
    let data = DelegatedFollowupEvidenceV1 {
        injection_id: injection_id.into(),
        predecessor_record_id: predecessor.into(),
        attempt_sequence: state().attempt().unwrap().sequence(),
        source_payload_hash: source.payload_hash(),
        event: DelegatedFollowupEvent::Returned { pre_id: "followup-pre".into() },
    };
    crate::services::delegated_lifecycle_service::followup::validate_source(
        state(),
        &source,
        &data,
    )
    .unwrap();
    let fingerprint = CycleStateFingerprint::of(state());
    records.push(StoredCanonicalSource::new(
        NonZeroU64::new(records.len() as u64 + 1).unwrap(),
        source,
        fingerprint,
        fingerprint,
        Some(
            PersistedCycleAction::control(
                state(),
                PersistedControlKind::DelegatedFollowup,
                data.encode(),
            )
            .unwrap(),
        ),
    ));
}

#[test]
fn followup_pass_is_visible_and_can_be_adopted_from_its_direct_source() {
    let (mut records, mut next, _) = baseline(1);
    let body = records.last().unwrap().source().payload().to_vec();
    push_followup_return(&mut records, "followup-pass", "injection-1", "return-1", body);
    let latest = SourceRef::of(records.last().unwrap());
    let view = current_view(&records).unwrap().unwrap();
    assert_eq!(view["return_record_id"], "followup-pass");
    assert_eq!(view["checks"][0]["origin"], serde_json::to_value(&latest).unwrap());
    next.checks[0].action = Action::Adopt { source: latest };
    prepared(&next, &records);
}

#[test]
fn latest_followup_failure_blocks_an_older_pass_and_updates_current_view() {
    let (mut records, next, _) = baseline(1);
    let injection = CompleteDelegatedInjection::decode(records[2].source().payload()).unwrap();
    let work = plan(&injection).unwrap().unwrap();
    let body = payload(&work, &injection, &["FAIL"], &["C01"]);
    push_followup_return(
        &mut records,
        "followup-fail",
        "injection-1",
        "return-1",
        body.into_bytes(),
    );
    assert!(preflight(&serde_json::to_string(&next).unwrap(), &records).is_err());
    let view = current_view(&records).unwrap().unwrap();
    assert_eq!(view["checks"][0]["state"], "Fail");
    assert!(view["checks"][0]["origin"].is_null());
}

#[test]
fn retained_recovery_failure_vetoes_reuse_without_becoming_an_accepted_return() {
    use ody_domain::canonical_evidence::PersistedControlKind;
    use ody_domain::canonical_recovery::runtime::{
        CompletedReturnSource, ReturnEvidenceKind, RuntimeRecoveryEvent, RuntimeRecoveryEvidence,
        RuntimeReturnProof,
    };
    let mut records = foundation();
    let (work, inj) = prepared(&request(2), &records);
    push(&mut records, "injection-1", CanonicalSourceKind::InjectionBundle, inj.encode(), vec![]);
    let original = payload(&work, &inj, &["PASS", "FAIL"], &["C01", "C02"]);
    push(
        &mut records,
        "return-1",
        CanonicalSourceKind::AgentReturn,
        original.clone().into_bytes(),
        vec!["injection-1".into(), "binding".into()],
    );
    let mut next = request(2);
    next.checks[0].action = Action::Adopt { source: SourceRef::of(records.last().unwrap()) };
    next.execution_order = vec!["C02".into()];
    assert!(preflight(&serde_json::to_string(&next).unwrap(), &records).is_ok());
    // This real completion cannot replace C02's formal FAIL, so recovery retains it as a proof.
    // Its C01 FAIL must still veto the older C01 PASS on the next attempt.
    let body = payload(&work, &inj, &["FAIL", "UNRUN"], &["C01"]).into_bytes();
    assert!(crate::services::delegated_lifecycle_service::followup::would_replace_actual_failure(
        &inj,
        original.as_bytes(),
        &body
    ));
    let owner = &records[2];
    let final_hash = Sha256Digest::of_payload(&body);
    let retained = CompletedReturnSource {
        original_evidence: b"selected native completion".to_vec(),
        final_payload: body,
    }
    .encode();
    let head = records.last().unwrap();
    let uuid = "00000000-0000-4000-8000-000000000001";
    let data = RuntimeRecoveryEvidence {
        head_id: head.source().record_id().into(),
        head_hash: head.source().envelope_hash(),
        source_hash: Sha256Digest::of_payload(&retained),
        event: RuntimeRecoveryEvent::ReturnProof(RuntimeReturnProof {
            injection_id: owner.source().record_id().into(),
            injection_hash: owner.source().payload_hash(),
            pre_id: "pre".into(),
            post_id: "post".into(),
            followup_pre_id: Some("followup-pre".into()),
            parent_session_id: "session".into(),
            parent_turn_id: "turn".into(),
            child_session_id: uuid.into(),
            child_turn_id: "later-turn".into(),
            child_agent_id: uuid.into(),
            agent_type: ProvenanceRef::Unavailable,
            final_hash,
            final_at: "fixture-final".into(),
            completed_at: "fixture-complete".into(),
            kind: ReturnEvidenceKind::NativeTurn,
        }),
    };
    data.validate().unwrap();
    push(
        &mut records,
        "retained-proof",
        CanonicalSourceKind::RuntimeBoundary,
        retained,
        crate::services::runtime_recovery_service::related_ids(&data),
    );
    let row = records.pop().unwrap();
    records.push(StoredCanonicalSource::new(
        row.order(),
        row.source().clone(),
        row.before_state(),
        row.after_state(),
        Some(
            PersistedCycleAction::control(
                state(),
                PersistedControlKind::RuntimeRecovery,
                data.encode(),
            )
            .unwrap(),
        ),
    ));
    assert!(preflight(&serde_json::to_string(&next).unwrap(), &records).is_err());
    let view = current_view(&records).unwrap().unwrap();
    assert_eq!(view["return_record_id"], "return-1");
    assert_eq!(view["checks"][0]["state"], "Pass");
    assert_eq!(view["checks"][0]["reuse_blocked_by"][0]["source"]["record_id"], "retained-proof");
    let mut invalid_source = next;
    invalid_source.checks[0].action =
        Action::Adopt { source: SourceRef::of(records.last().unwrap()) };
    assert!(preflight(&serde_json::to_string(&invalid_source).unwrap(), &records).is_err());
}

#[test]
fn unexecuted_preparation_can_be_corrected_but_executed_required_list_stays_fixed() {
    let mut records = foundation();
    let (work, injection) = prepared(&request(1), &records);
    push(
        &mut records,
        "preparation",
        CanonicalSourceKind::InjectionBundle,
        injection.encode(),
        vec![],
    );
    // The ordinary explicit Revise/owner check still authorizes a new reservation; preflight is pure.
    assert!(preflight(&serde_json::to_string(&request(2)).unwrap(), &records).is_ok());
    // Even without Post/return, an actual Pre may have effects: the list is already fixed.
    let mut pre_only = records.clone();
    push(
        &mut pre_only,
        "actual-pre",
        CanonicalSourceKind::RuntimeBoundary,
        b"actual dispatch".to_vec(),
        vec!["preparation".into()],
    );
    let pre = pre_only.pop().unwrap();
    use ody_domain::canonical_delegation::{
        DelegatedDispatchBoundary, DelegatedDispatchCorrelation,
    };
    let correlation = DelegatedDispatchCorrelation::new(
        "dispatch",
        "session",
        "turn",
        "spawn_agent",
        "call",
        "worker",
        pre.source().payload_hash(),
    )
    .unwrap();
    let action = PersistedCycleAction::delegated_dispatch(
        state(),
        DelegatedDispatchBoundary::pre_tool_use(correlation, pre.source().payload_hash()),
    )
    .unwrap();
    pre_only.push(StoredCanonicalSource::new(
        pre.order(),
        pre.source().clone(),
        pre.before_state(),
        pre.after_state(),
        Some(action),
    ));
    assert!(preflight(&serde_json::to_string(&request(2)).unwrap(), &pre_only).is_err());
    push(
        &mut records,
        "executed",
        CanonicalSourceKind::AgentReturn,
        payload(&work, &injection, &["PASS"], &["C01"]).into_bytes(),
        vec!["preparation".into(), "binding".into()],
    );
    assert!(preflight(&serde_json::to_string(&request(2)).unwrap(), &records).is_err());
}

#[test]
fn followup_cannot_hide_one_failed_check_behind_another_or_continue_after_failure() {
    use crate::services::delegated_lifecycle_service::followup::would_replace_actual_failure;
    let mut records = foundation();
    let (work, inj) = prepared(&request(2), &records);
    let first = payload(&work, &inj, &["FAIL", "UNRUN"], &["C01"]);
    let replacement = payload(&work, &inj, &["PASS", "FAIL"], &["C01", "C02"]);
    assert!(would_replace_actual_failure(&inj, first.as_bytes(), replacement.as_bytes()));
    let continued = payload(&work, &inj, &["FAIL", "PASS"], &["C01", "C02"]);
    assert!(would_replace_actual_failure(&inj, first.as_bytes(), continued.as_bytes()));
    let hidden = payload(&work, &inj, &["UNRUN", "UNRUN"], &[]);
    assert!(would_replace_actual_failure(&inj, first.as_bytes(), hidden.as_bytes()));
    let explanation_only =
        first.replace("required checks", "clarified evidence; no further execution");
    assert!(!would_replace_actual_failure(&inj, first.as_bytes(), explanation_only.as_bytes()));
    let legacy = injection("legacy free input", false);
    let legacy_payload = |body: &str| {
        format!(
            "{}\n{}",
            legacy.delegated_return_correlation_line(),
            body.split_once('\n').unwrap().1
        )
    };
    assert!(!would_replace_actual_failure(
        &legacy,
        legacy_payload(&first).as_bytes(),
        legacy_payload(&replacement).as_bytes()
    ));
    let all_pass = payload(&work, &inj, &["PASS", "PASS"], &["C01", "C02"]);
    assert!(would_replace_actual_failure(
        &legacy,
        legacy_payload(&first).as_bytes(),
        legacy_payload(&all_pass).as_bytes()
    ));
    push(&mut records, "injection-1", CanonicalSourceKind::InjectionBundle, inj.encode(), vec![]);
    push(
        &mut records,
        "return-1",
        CanonicalSourceKind::AgentReturn,
        first.into_bytes(),
        vec!["injection-1".into(), "binding".into()],
    );
    push_followup_return(
        &mut records,
        "invalid-followup",
        "injection-1",
        "return-1",
        replacement.into_bytes(),
    );
    let mut next = request(2);
    next.checks[0].action = Action::Adopt { source: SourceRef::of(records.last().unwrap()) };
    next.execution_order = vec!["C02".into()];
    assert!(
        preflight(&serde_json::to_string(&next).unwrap(), &records)
            .unwrap_err()
            .contains("같은 시도")
    );
}

#[test]
fn verifier_branch_change_runs_only_affected_check_and_preserves_whole_freeze() {
    let (records, mut next, _) = baseline(3);
    next.frozen_inputs[1] = input("envelope", "one verifier branch changed");
    next.checks[2].inputs[4] = input("verifier#branch3", "new branch");
    next.checks[2].action = Action::Execute;
    next.execution_order = vec!["C03".into()];
    let (work, inj) = prepared(&next, &records);
    let result =
        validate_return(&inj, payload(&work, &inj, &["PASS", "PASS", "PASS"], &["C03"]).as_bytes())
            .unwrap();
    assert_eq!(result.execution_summary().unwrap().executed, 1);
    assert_eq!(result.execution_summary().unwrap().adopted, 2);
    let bad = payload(&work, &inj, &["PASS", "PASS", "PASS"], &["C01", "C02", "C03"]);
    assert!(validate_return(&inj, bad.as_bytes()).unwrap_err().contains("선택한 순서"));
}

#[test]
fn shared_helper_binary_fixture_config_and_acceptance_invalidate_related_adoptions() {
    let (records, next, _) = baseline(2);
    for index in 0..5 {
        let mut changed = next.clone();
        changed.checks[0].inputs[index].sha256 = input("changed", "changed").sha256;
        assert!(
            preflight(&serde_json::to_string(&changed).unwrap(), &records)
                .unwrap_err()
                .contains("입력이 변경되었습니다")
        );
    }
    let mut changed = next.clone();
    changed.checks[0].acceptance.push_str(" revised");
    assert!(preflight(&serde_json::to_string(&changed).unwrap(), &records).is_err());
    // A shared helper expands only its consumers; selecting their executions resolves the mismatch.
    let mut changed = next;
    for check in &mut changed.checks {
        check.inputs[3] = input("helper", "new shared implementation");
        check.action = Action::Execute;
    }
    changed.execution_order = vec!["C01".into(), "C02".into()];
    prepared(&changed, &records);
}

#[test]
fn newer_fail_blocks_old_pass_even_after_input_a_b_a() {
    let (mut records, next, _) = baseline(1);
    let mut middle = request(1);
    middle.checks[0].inputs[0] = input("binary", "B");
    let (work, inj) = prepared(&middle, &records);
    push(
        &mut records,
        "injection-2",
        CanonicalSourceKind::InjectionBundle,
        inj.encode(),
        vec!["approval".into()],
    );
    push(
        &mut records,
        "failed-B",
        CanonicalSourceKind::AgentReturn,
        payload(&work, &inj, &["FAIL"], &["C01"]).into_bytes(),
        vec!["injection-2".into(), "binding".into()],
    );
    assert!(
        preflight(&serde_json::to_string(&next).unwrap(), &records)
            .unwrap_err()
            .contains("더 최신 FAIL")
    );
    assert!(
        String::from_utf8(records.last().unwrap().source().payload().to_vec())
            .unwrap()
            .contains("FAIL")
    );
}

#[test]
fn full_required_list_and_input_identity_cannot_be_reduced_or_duplicated() {
    let (records, next, _) = baseline(3);
    let mut missing = next.clone();
    missing.checks.pop();
    assert!(preflight(&serde_json::to_string(&missing).unwrap(), &records).is_err());
    let mut duplicate = next.clone();
    duplicate.checks[1] = duplicate.checks[0].clone();
    assert!(preflight(&serde_json::to_string(&duplicate).unwrap(), &records).is_err());
    let mut duplicate = next;
    let repeated = duplicate.checks[0].inputs[0].clone();
    duplicate.checks[0].inputs.push(repeated);
    assert!(preflight(&serde_json::to_string(&duplicate).unwrap(), &records).is_err());
}

#[test]
fn origin_hash_order_scope_and_owner_tampering_are_rejected() {
    let (records, next, _) = baseline(1);
    for field in ["record_id", "payload_sha256", "envelope_sha256", "order"] {
        let mut value = serde_json::to_value(&next).unwrap();
        value["checks"][0]["action"]["source"][field] =
            if field == "order" { json!(999) } else { json!("tampered") };
        assert!(preflight(&value.to_string(), &records).is_err());
    }
    let (work, _) = prepared(&next, &records);
    for field in ["cycle_id", "session", "turn", "attempt"] {
        let mut value = serde_json::to_value(&work).unwrap();
        value["binding"][field] = if field == "attempt" { json!(99) } else { json!("foreign") };
        assert!(validate_injection(&injection(&value.to_string(), true), &records).is_err());
    }
    let mut bad = work;
    bad.binding.as_mut().unwrap().cutoff.order = 1;
    assert!(
        validate_injection(&injection(&serde_json::to_string(&bad).unwrap(), true), &records)
            .is_err()
    );
}

#[test]
fn external_state_requires_current_execution_and_changes_need_explicit_review() {
    let (mut records, mut next, _) = baseline(1);
    next.checks[0].environment_sensitive = true;
    assert!(
        preflight(&serde_json::to_string(&next).unwrap(), &records)
            .unwrap_err()
            .contains("외부/GUI/OS")
    );
    next.checks[0].environment_sensitive = false;
    // Use an actual user boundary as an intervening relevant input, not fabricated file hashes.
    push(
        &mut records,
        "new-input",
        CanonicalSourceKind::UserBoundary,
        b"additional requirement clarification".to_vec(),
        vec![],
    );
    assert!(
        preflight(&serde_json::to_string(&next).unwrap(), &records)
            .unwrap_err()
            .contains("영향 검토")
    );
    next.checks[0].reviewed_changes = vec!["new-input".into()];
    prepared(&next, &records);
}

#[test]
fn approval_change_is_not_reusable_even_if_scope_text_returns_to_a() {
    let (mut records, mut next, _) = baseline(1);
    push(
        &mut records,
        "approval-B",
        CanonicalSourceKind::UserApproval,
        b"scope B".to_vec(),
        vec![],
    );
    push(
        &mut records,
        "approval-A-again",
        CanonicalSourceKind::UserApproval,
        b"scope".to_vec(),
        vec![],
    );
    next.checks[0].reviewed_changes = vec!["approval-B".into(), "approval-A-again".into()];
    assert!(
        preflight(&serde_json::to_string(&next).unwrap(), &records)
            .unwrap_err()
            .contains("승인 범위")
    );
}

#[test]
fn first_new_failure_preserves_adoptions_and_stops_remaining_new_checks() {
    let (records, mut next, _) = baseline(3);
    next.checks[1].action = Action::Execute;
    next.checks[2].action = Action::Execute;
    next.execution_order = vec!["C02".into(), "C03".into()];
    let (work, inj) = prepared(&next, &records);
    let good = payload(&work, &inj, &["PASS", "FAIL", "UNRUN"], &["C02"]);
    let summary = validate_return(&inj, good.as_bytes()).unwrap().execution_summary().unwrap();
    assert_eq!((summary.adopted, summary.executed, summary.unrun), (1, 1, 1));
    let continued = payload(&work, &inj, &["PASS", "FAIL", "PASS"], &["C02", "C03"]);
    assert!(
        validate_return(&inj, continued.as_bytes()).unwrap_err().contains("첫 필수 FAIL")
    );
    for input in &work.frozen_inputs {
        let mutated = good.replace(&input.sha256, &"f".repeat(64));
        assert!(validate_return(&inj, mutated.as_bytes()).unwrap_err().contains("시도 전체"));
    }
}

#[test]
fn sixteen_adoptions_two_executions_have_distinct_report_counts_and_exact_origins() {
    let (records, mut next, _) = baseline(18);
    for c in &mut next.checks[16..] {
        c.action = Action::Execute;
    }
    next.execution_order = vec!["C17".into(), "C18".into()];
    let (work, inj) = prepared(&next, &records);
    let raw = payload(&work, &inj, &["PASS"; 18], &["C17", "C18"]);
    let result = validate_return(&inj, raw.as_bytes()).unwrap();
    let summary = result.execution_summary().unwrap();
    assert_eq!((result.rows().len(), summary.adopted, summary.executed), (18, 16, 2));
    let mislabeled = raw.replace("\"kind\":\"adopted\"", "\"kind\":\"executed\"");
    assert!(validate_return(&inj, mislabeled.as_bytes()).is_err());
}

#[test]
fn fresh_preparation_is_stable_and_does_not_copy_prior_instructions() {
    let (records, next, _) = baseline(2);
    let (work, inj) = prepared(&next, &records);
    let encoded = serde_json::to_string(&next).unwrap();
    let before = records.iter().map(|r| r.source().envelope_hash()).collect::<Vec<_>>();
    let view = current_view(&records).unwrap();
    for _ in 0..4 {
        let (_, again) = prepared(&next, &records);
        assert_eq!(again.exact_prompt(), inj.exact_prompt());
        assert_eq!(current_view(&records).unwrap(), view);
    }
    assert_eq!(before, records.iter().map(|r| r.source().envelope_hash()).collect::<Vec<_>>());
    assert!(!inj.stage_work_input().contains("previous_verification"));

    let mut longer_history = records.clone();
    for n in 0..5 {
        push(
            &mut longer_history,
            &format!("unrelated-boundary-{n}"),
            CanonicalSourceKind::RuntimeBoundary,
            "OLD_INSTRUCTION_MUST_NOT_BE_COPIED".repeat(128).into_bytes(),
            vec![],
        );
    }
    let (_, bounded) = prepared(&next, &longer_history);
    assert!(!bounded.stage_work_input().contains("OLD_INSTRUCTION_MUST_NOT_BE_COPIED"));
    // Only the required current cutoff identity changes, not copies of the five prior bodies.
    assert!(bounded.stage_work_input().len().abs_diff(inj.stage_work_input().len()) < 100);

    assert!(preflight(&serde_json::to_string(&work).unwrap(), &records).is_err());
    let mut nested: Value = serde_json::from_str(&encoded).unwrap();
    nested["previous_verification"] = json!({"old":encoded});
    assert!(preflight(&nested.to_string(), &records).is_err());
}

#[test]
fn selective_runtime_paths_preserve_existing_array_declarations_and_path_authority() {
    use crate::services::control_boundary_service::{
        verification_evidence_files, verification_runtime_directories,
    };
    let records = foundation();
    let mut value = serde_json::to_value(request(1)).unwrap();
    let prefix =
        format!(".xavi/validation/cycle/stage8-attempt{}/", state().attempt().unwrap().sequence());
    value["runtime_paths"] = json!({
        "TMPDIR":format!("{prefix}tmp"), "runtime_root":format!("{prefix}runtime"),
        "input_roots":[format!("{prefix}runtime/input"),"/outside/unchanged"],
        "output_roots":[format!("{prefix}runtime/output")]
    });
    value["verification_evidence_files"] = json!(["execution/result.txt"]);
    let prepared = prepare(
        &value.to_string(),
        &records,
        DelegatedAttempt::from_active(state()).unwrap(),
        "session",
        "turn",
    )
    .unwrap();
    let bound: Value = serde_json::from_str(&prepared).unwrap();
    assert_eq!(bound["runtime_paths"], value["runtime_paths"]);
    let directories = verification_runtime_directories(
        &prepared,
        "/bootstrap",
        "cycle",
        state().attempt().unwrap().sequence().get(),
    );
    assert_eq!(directories.len(), 4);
    assert!(directories.iter().all(|path| path.starts_with(&prefix)));
    assert_eq!(
        verification_evidence_files(
            &prepared,
            "cycle",
            state().attempt().unwrap().sequence().get()
        )
        .unwrap(),
        vec![format!("{prefix}execution/result.txt")]
    );
    value["runtime_paths"]["input_roots"] = json!("not-an-array");
    assert!(preflight(&value.to_string(), &records).is_err());
}

#[test]
fn adopted_result_never_becomes_a_recursive_original_source() {
    let (mut records, next, origin) = baseline(1);
    let (work, inj) = prepared(&next, &records);
    push(
        &mut records,
        "injection-2",
        CanonicalSourceKind::InjectionBundle,
        inj.encode(),
        vec!["approval".into()],
    );
    push(
        &mut records,
        "return-2",
        CanonicalSourceKind::AgentReturn,
        payload(&work, &inj, &["PASS"], &[]).into_bytes(),
        vec!["injection-2".into(), "binding".into()],
    );
    let view = current_view(&records).unwrap().unwrap();
    assert_eq!(view["checks"][0]["origin"], serde_json::to_value(&origin).unwrap());
    let mut recursive = next.clone();
    recursive.checks[0].action = Action::Adopt { source: SourceRef::of(records.last().unwrap()) };
    assert!(
        preflight(&serde_json::to_string(&recursive).unwrap(), &records)
            .unwrap_err()
            .contains("원래 성공 실행")
    );
    prepared(&next, &records);
}

#[test]
fn legacy_free_input_and_exact_correlated_replay_remain_unchanged() {
    let records = foundation();
    for text in [
        "free text\nprevious_verification is ordinary prose",
        "[1,2]",
        "{\"previous_verification\":{\"old\":1}}",
    ] {
        assert_eq!(
            prepare(
                text,
                &records,
                DelegatedAttempt::from_active(state()).unwrap(),
                "session",
                "turn"
            )
            .unwrap(),
            text
        );
    }
    let inj = injection("legacy input", false);
    let raw = format!(
        "{}\nXAVI_STAGE8_CHECK_MATRIX_V1\nCHECK\told\tPASS\nXAVI_STAGE8_CHECK_MATRIX_END_V1\nlegacy exact bytes",
        inj.delegated_return_correlation_line()
    );
    let replay = CompleteDelegatedInjection::decode(&inj.encode()).unwrap();
    assert_eq!(replay.encode(), inj.encode());
    assert_eq!(replay.exact_prompt(), inj.exact_prompt());
    let matrix = validate_return(&replay, raw.as_bytes()).unwrap();
    assert!(matrix.execution_summary().is_none());
    assert_eq!(matrix.detailed_raw_evidence(), b"legacy exact bytes");
}
