//! Fresh Case3 unit scenarios built from production capture, injection and result producers.
//! No process, database or full-cycle replay is exercised by these in-memory records.
use super::*;
use ody_domain::canonical_cycle::{CycleState, JudgmentKind, NextDecision, WaitReason};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjectionInput, ReportInjectionContract,
    STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT,
};
use ody_domain::canonical_evidence::{
    CanonicalSourceEnvelope, CanonicalSourceInput, CycleStateFingerprint, PersistedControlKind,
    ProvenanceRef, RuntimeProvenance, Sha256Digest,
};
use ody_domain::canonical_recovery::runtime::{
    ReturnEvidenceKind, RuntimeRecoveryEvidence, RuntimeReturnProof,
};
use std::{cell::RefCell, num::NonZeroU64};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Visits {
    sensitive: [usize; 3],
    stable: [usize; 3],
}

thread_local! {
    static VISITS: RefCell<Option<Visits>> = const { RefCell::new(None) };
}

pub(super) fn visit(check: &Check, step: usize) {
    VISITS.with_borrow_mut(|active| {
        if let Some(counts) = active {
            let values = if check.environment_sensitive {
                &mut counts.sensitive
            } else {
                &mut counts.stable
            };
            values[step] += 1;
        }
    });
}

fn measured<T>(operation: impl FnOnce() -> T) -> (T, Visits) {
    VISITS.with_borrow_mut(|slot| *slot = Some(Visits::default()));
    let result = operation();
    let counts = VISITS.with_borrow_mut(|slot| slot.take().unwrap());
    (result, counts)
}

fn digest(text: &str) -> String {
    Sha256Digest::of_payload(text.as_bytes()).to_string()
}

fn verification_state() -> CycleState {
    use CanonicalStage as S;
    use JudgmentKind as J;
    let mut state = CycleState::start()
        .apply_judgment(J::RequestAccepted, "unit input", NextDecision::Enter(S::OrchestraPlan))
        .unwrap()
        .next_state()
        .apply_judgment(
            J::PlanReadyForApproval,
            "unit plan",
            NextDecision::Wait { reason: WaitReason::UserApproval, resume_at: S::UserApproval },
        )
        .unwrap()
        .next_state()
        .resume_wait(WaitReason::UserApproval)
        .unwrap();
    for (judgment, stage) in [
        (J::Approved, S::ImplementationPlanning),
        (J::AcceptedForCodegen, S::Implementation),
        (J::AcceptedForReview, S::Review),
        (J::AcceptedFixList, S::Correction),
        (J::AcceptedForTest, S::Verification),
    ] {
        state = state
            .apply_judgment(judgment, "unit state construction", NextDecision::Enter(stage))
            .unwrap()
            .next_state();
    }
    state
}

fn provenance(role: CanonicalRole) -> RuntimeProvenance {
    let worker = role == CanonicalRole::Test;
    RuntimeProvenance::new(
        ProvenanceRef::Known("case3-session".into()),
        ProvenanceRef::Known("case3-turn".into()),
        ProvenanceRef::Known(if worker { "case3-worker" } else { "case3-root" }.into()),
        ProvenanceRef::Unavailable,
        if worker {
            ProvenanceRef::Known("case3-root".into())
        } else {
            ProvenanceRef::NotApplicable
        },
    )
}

fn row(
    rows: &[StoredCanonicalSource],
    state: CycleState,
    id: &str,
    kind: CanonicalSourceKind,
    role: CanonicalRole,
    related: Vec<String>,
    payload: Vec<u8>,
    control: Option<(PersistedControlKind, Vec<u8>)>,
) -> StoredCanonicalSource {
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.into(),
            cycle_id: "case3-unit".into(),
            source_ref: if matches!(control, Some((PersistedControlKind::VerificationExecution, _)))
            {
                format!("program-verification:{id}")
            } else {
                format!("case3-unit:{id}")
            },
            stage: CanonicalStage::Verification,
            role,
            kind,
            captured_at: "2026-10-24T00:00:00Z".into(),
            runtime: provenance(role),
            related_source_record_ids: related,
        },
        payload,
    )
    .unwrap();
    StoredCanonicalSource::new(
        NonZeroU64::new(rows.len() as u64 + 1).unwrap(),
        source,
        CycleStateFingerprint::of(state),
        CycleStateFingerprint::of(state),
        control.map(|(kind, projection)| {
            PersistedCycleAction::control(state, kind, projection).unwrap()
        }),
    )
}

fn fresh(sensitivity: &[bool]) -> Work {
    let checks: Vec<_> = sensitivity.iter().enumerate().map(|(n, sensitive)| json!({
        "id":format!("case3-{n}"), "acceptance":format!("required observation {n}"),
        "dependencies":[{"id":"body","source":{"kind":"file","path":format!("check-{n}.txt"),"allow_missing":false}}],
        "command":{"program":"/unit/not-executed","args":[],"cwd":".","environment":{}},
        "environment_sensitive":sensitive,
    })).collect();
    let ids: Vec<_> = checks.iter().map(|check| check["id"].as_str().unwrap().to_owned()).collect();
    let source = json!({"id":"tree","source":{"kind":"tree","path":".","exclude":[]}});
    let raw = json!({"schema":REQUEST_SCHEMA,"current_task":"Case3 required inventory",
        "change_summary":"unit input observations", "definition":{"version":1,
        "frozen":{"source":[source.clone()],"envelope":[source.clone()],"binary":[source]},"checks":checks},
        "selections":ids.iter().map(|id| json!({"id":id,"action":{"kind":"execute"},
            "reason":"current observation required","reviewed_changes":[]})).collect::<Vec<_>>(),
        "execution_order":ids});
    let snapshot = Snapshot {
        frozen: ["source", "envelope", "binary"]
            .into_iter()
            .map(|key| Input { key: key.into(), sha256: digest(key) })
            .collect(),
        checks: ids
            .iter()
            .map(|id| {
                (
                    id.clone(),
                    ["dependency:body", "command", "executable"]
                        .into_iter()
                        .map(|key| Input {
                            key: key.into(),
                            sha256: digest(&format!("{id}/{key}")),
                        })
                        .collect(),
                )
            })
            .collect(),
    };
    decode(&capture_request(&raw.to_string(), snapshot).unwrap()).unwrap().unwrap()
}

fn issue(
    rows: &mut Vec<StoredCanonicalSource>,
    state: CycleState,
    request: &Work,
) -> CompleteDelegatedInjection {
    let stage_work_input = super::super::prepare(
        &serde_json::to_string(request).unwrap(),
        rows,
        DelegatedAttempt::from_active(state).unwrap(),
        "case3-session",
        "case3-turn",
    )
    .unwrap();
    let sequence = state.attempt().unwrap().sequence().get();
    let id = format!("case3-injection-{sequence}");
    let injection = CompleteDelegatedInjection::new_with_return_correlation(
        state,
        CompleteDelegatedInjectionInput {
            cycle_id: "case3-unit".into(),
            dispatch_id: id.clone(),
            target_role: CanonicalRole::Test,
            logical_agent_id: "case3-worker".into(),
            expected_logical_parent_id: "case3-root".into(),
            expected_runtime_session_id: "case3-session".into(),
            expected_runtime_turn_id: "case3-turn".into(),
            purpose: "Check candidate exclusion".into(),
            relevant_context: "Case3 unit boundary".into(),
            work_information: "Required checks with declared environmental dependency".into(),
            expected_output: STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT.into(),
            approved_scope: "Case3 unit checks".into(),
            approval_evidence_record_id: "case3-approval".into(),
            orchestra_plan: "Preserve the full required inventory".into(),
            orchestra_plan_revision: "case3-r1".into(),
            orchestra_plan_record_id: "case3-plan".into(),
            stage_work_input,
            architecture_constraints: "Application boundary only".into(),
            existing_structure_constraints: "Keep execution authority separate from candidates"
                .into(),
            cautions: "No real command is run".into(),
            key_information: "Fresh synthetic input observations".into(),
            previous_judgment_record_id: "case3-prior-judgment".into(),
            previous_next_decision: NextDecision::Enter(CanonicalStage::Verification),
            report_contract: ReportInjectionContract::NotApplicable,
            success_criteria: "Exact candidates and preserved execution guards".into(),
            stop_criteria: "Preserve failed assertions".into(),
        },
    )
    .unwrap();
    super::super::validate_injection(&injection, rows).unwrap();
    rows.push(row(
        rows,
        state,
        &id,
        CanonicalSourceKind::InjectionBundle,
        CanonicalRole::Orchestra,
        vec![],
        injection.encode(),
        None,
    ));
    rows.push(row(
        rows,
        state,
        &format!("{id}-binding"),
        CanonicalSourceKind::RuntimeIdentityBinding,
        CanonicalRole::Test,
        vec![id],
        b"unit binding identity".to_vec(),
        None,
    ));
    injection
}

fn receipt_row(
    rows: &[StoredCanonicalSource],
    state: CycleState,
    injection: &CompleteDelegatedInjection,
    check: &str,
    event: execution::Event,
) -> StoredCanonicalSource {
    let run_id = execution::run_id(injection, check);
    let event = serde_json::to_value(event).unwrap();
    let id = format!("{run_id}:{}", event["kind"].as_str().unwrap());
    let owner = injection.dispatch_id();
    let payload = serde_json::to_vec(&json!({"schema":"ody.verification-run.v1",
        "run_id":run_id,"injection_record_id":owner,"binding_record_id":format!("{owner}-binding"),
        "check_id":check,"event":event}))
    .unwrap();
    let projection = crate::services::code_change_evidence::projection(&payload);
    row(
        rows,
        state,
        &id,
        CanonicalSourceKind::RuntimeBoundary,
        CanonicalRole::Test,
        vec![owner.into(), format!("{owner}-binding")],
        payload,
        Some((PersistedControlKind::VerificationExecution, projection)),
    )
}

fn observe(
    rows: &mut Vec<StoredCanonicalSource>,
    state: CycleState,
    injection: &CompleteDelegatedInjection,
    check: &str,
    event: execution::Event,
) {
    rows.push(receipt_row(rows, state, injection, check, event));
}

fn finish(
    rows: &mut Vec<StoredCanonicalSource>,
    state: CycleState,
    injection: &CompleteDelegatedInjection,
    check: &str,
    exit_code: i32,
) {
    let snapshot = plan(injection).unwrap().unwrap().managed.unwrap().snapshot;
    let artifacts = execution::output_names(check)
        .into_iter()
        .map(|name| execution::Artifact {
            path: format!(
                ".xavi/validation/{}/stage8-attempt{}/{name}",
                injection.cycle_id(),
                injection.attempt().sequence()
            ),
            sha256: digest(&name),
        })
        .collect();
    observe(
        rows,
        state,
        injection,
        check,
        execution::Event::Finished {
            pid: 303,
            exit_code: Some(exit_code),
            after: Some(snapshot),
            artifacts,
            error: None,
        },
    );
}

fn seal(
    rows: &mut Vec<StoredCanonicalSource>,
    state: CycleState,
    injection: &CompleteDelegatedInjection,
) -> String {
    observe(
        rows,
        state,
        injection,
        execution::RESULT_CHECK,
        execution::Event::Sealed {
            after: plan(injection).unwrap().unwrap().managed.unwrap().snapshot,
        },
    );
    result(
        injection,
        rows,
        "Case3 synthetic required checks",
        "No process or full canonical replay",
    )
    .unwrap()
}

struct Scenario {
    rows: Vec<StoredCanonicalSource>,
    state: CycleState,
    request: Work,
    origin: SourceRef,
}

fn completed(sensitivity: &[bool]) -> Scenario {
    let state = verification_state();
    let mut rows = Vec::new();
    for (id, kind, role) in [
        ("case3-plan", CanonicalSourceKind::OrchestraPlan, CanonicalRole::Orchestra),
        ("case3-approval", CanonicalSourceKind::UserApproval, CanonicalRole::User),
    ] {
        rows.push(row(&rows, state, id, kind, role, vec![], id.as_bytes().to_vec(), None));
    }
    let request = fresh(sensitivity);
    let injection = issue(&mut rows, state, &request);
    for check in &request.checks {
        observe(
            &mut rows,
            state,
            &injection,
            &check.id,
            execution::Event::Reserved {
                before: request.managed.as_ref().unwrap().snapshot.clone(),
            },
        );
        observe(&mut rows, state, &injection, &check.id, execution::Event::Started { pid: 303 });
        finish(&mut rows, state, &injection, &check.id, 0);
    }
    let payload = seal(&mut rows, state, &injection);
    rows.push(row(
        &rows,
        state,
        "case3-original-pass",
        CanonicalSourceKind::AgentReturn,
        CanonicalRole::Test,
        vec![injection.dispatch_id().into()],
        payload.into_bytes(),
        None,
    ));
    let origin = SourceRef::of(rows.last().unwrap());
    Scenario { rows, state, request, origin }
}

fn adopt_stable(s: &Scenario) -> Work {
    let mut request = s.request.clone();
    for check in &mut request.checks {
        if !check.environment_sensitive {
            check.action = Action::Adopt { source: s.origin.clone() };
            check.reviewed_changes = changes(&s.rows, s.origin.order);
        }
    }
    request.execution_order = request
        .checks
        .iter()
        .filter(|c| c.action == Action::Execute)
        .map(|c| c.id.clone())
        .collect();
    request
}

fn retry(state: CycleState) -> CycleState {
    state
        .apply_judgment(JudgmentKind::RetryTest, "unit next attempt", NextDecision::RetryCurrent)
        .unwrap()
        .next_state()
}

#[test]
fn case3_environment_sensitive_history_search_is_absent_in_both_callers() {
    let sensitivity: Vec<_> = (0..19).map(|index| index >= 2).collect();
    let s = completed(&sensitivity);
    let request = adopt_stable(&s);
    let (output, counts) =
        measured(|| review(&serde_json::to_string(&request).unwrap(), &s.rows).unwrap());
    println!("Case3 candidate loop/matrix-request/receipt-validation entries: {counts:?}");
    assert_eq!(output["dispatch_preflight"]["valid"], true);
    assert_eq!(output["execution_authorized"], false);
    let checks = output["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 19);
    assert!(checks[..2].iter().all(|c| c["candidate"]["record_id"] == s.origin.record_id));
    assert!(checks[2..].iter().all(|c| c["candidate"].is_null()));
    assert!(counts.stable.iter().all(|n| *n > 0), "the history must actually be usable");
    assert_eq!(counts.sensitive, [0, 0, 0], "a forbidden candidate must not read past returns");
}

#[test]
fn case3_sensitive_adoption_and_changed_flags_still_fail() {
    let s = completed(&[true]);
    super::super::validate_selection(&s.request, &s.rows).unwrap();
    let mut adoption = s.request.clone();
    adoption.checks[0].action = Action::Adopt { source: s.origin.clone() };
    adoption.execution_order.clear();
    assert!(
        super::super::validate_selection(&adoption, &s.rows)
            .unwrap_err()
            .contains("현재 실행이 필요합니다")
    );
    let mut changed = s.request.clone();
    changed.checks[0].environment_sensitive = false;
    assert!(
        super::super::validate_selection(&changed, &s.rows)
            .unwrap_err()
            .contains("캡처된 정의와 다릅니다")
    );
    changed.managed.as_mut().unwrap().definition.checks[0].environment_sensitive = false;
    assert!(
        super::super::validate_selection(&changed, &s.rows)
            .unwrap_err()
            .contains("정의가 다음 근거로 고정")
    );
}

#[test]
fn case3_stable_pass_requires_review_or_a_real_input_change() {
    let mut s = completed(&[false]);
    assert!(
        super::super::validate_selection(&s.request, &s.rows)
            .unwrap_err()
            .contains("이미 재사용 가능한 PASS")
    );
    super::super::validate_selection(&adopt_stable(&s), &s.rows).unwrap();
    s.rows.push(row(
        &s.rows,
        s.state,
        "case3-new-user-input",
        CanonicalSourceKind::UserBoundary,
        CanonicalRole::User,
        vec![],
        b"Review this change".to_vec(),
        None,
    ));
    let mut adoption = adopt_stable(&s);
    adoption.checks[0].reviewed_changes.clear();
    let output = review(&serde_json::to_string(&adoption).unwrap(), &s.rows).unwrap();
    assert_eq!(output["checks"][0]["candidate"]["record_id"], s.origin.record_id);
    assert_eq!(output["dispatch_preflight"]["valid"], false);
    assert!(output["dispatch_preflight"]["error"].as_str().unwrap().contains("영향 검토"));
    super::super::validate_selection(&adopt_stable(&s), &s.rows).unwrap();
    let mut changed = s.request.clone();
    changed.checks[0].inputs[0].sha256 = digest("changed dependency");
    changed
        .managed
        .as_mut()
        .unwrap()
        .snapshot
        .checks
        .insert(changed.checks[0].id.clone(), changed.checks[0].inputs.clone());
    assert!(candidate(&changed, &changed.checks[0], &s.rows).unwrap().is_none());
    super::super::validate_selection(&changed, &s.rows).unwrap();
}

#[test]
fn case3_sensitive_candidate_none_preserves_unresolved_duplicate_and_first_fail_guards() {
    let mut s = completed(&[true, true]);
    let state = retry(s.state);
    let injection = issue(&mut s.rows, state, &s.request);
    allow_start(&injection, &s.rows, "case3-0").unwrap();
    let before = s.request.managed.as_ref().unwrap().snapshot.clone();
    observe(
        &mut s.rows,
        state,
        &injection,
        "case3-0",
        execution::Event::Reserved { before: before.clone() },
    );
    let output = review(&serde_json::to_string(&s.request).unwrap(), &s.rows).unwrap();
    assert!(output["checks"][0]["candidate"].is_null());
    assert!(output["checks"][0]["unresolved_run"].is_string());
    assert_eq!(output["execution_authorized"], false);
    assert!(
        output["dispatch_preflight"]["error"].as_str().unwrap().contains("미확정 실행")
    );
    let duplicate =
        receipt_row(&s.rows, state, &injection, "case3-0", execution::Event::Reserved { before });
    assert!(
        execution::validate_record(&duplicate, &s.rows)
            .unwrap_err()
            .contains("이미 시작 예약")
    );
    finish(&mut s.rows, state, &injection, "case3-0", 1);
    assert!(
        allow_start(&injection, &s.rows, "case3-1").unwrap_err().contains("이전 검사 실패")
    );
    let mut changed = s.request.managed.as_ref().unwrap().snapshot.clone();
    changed.frozen[0].sha256 = digest("unexpected input change");
    assert!(matches_snapshot(&injection, &changed).unwrap_err().contains("입력이 바뀌었습니다"));
}

#[test]
fn case3_later_return_retained_failure_and_execution_each_block_old_pass() {
    for mode in ["return", "retained", "receipt"] {
        let mut s = completed(&[false]);
        let mut changed = s.request.clone();
        changed.checks[0].inputs[0].sha256 = digest("later input B");
        changed
            .managed
            .as_mut()
            .unwrap()
            .snapshot
            .checks
            .insert("case3-0".into(), changed.checks[0].inputs.clone());
        let state = retry(s.state);
        let injection = issue(&mut s.rows, state, &changed);
        observe(
            &mut s.rows,
            state,
            &injection,
            "case3-0",
            execution::Event::Reserved {
                before: changed.managed.as_ref().unwrap().snapshot.clone(),
            },
        );
        finish(&mut s.rows, state, &injection, "case3-0", 1);
        if mode != "receipt" {
            let final_payload = seal(&mut s.rows, state, &injection).into_bytes();
            if mode == "return" {
                s.rows.push(row(
                    &s.rows,
                    state,
                    "case3-later-fail",
                    CanonicalSourceKind::AgentReturn,
                    CanonicalRole::Test,
                    vec![injection.dispatch_id().into()],
                    final_payload,
                    None,
                ));
            } else {
                let payload = CompletedReturnSource {
                    original_evidence: b"unit native final".to_vec(),
                    final_payload: final_payload.clone(),
                }
                .encode();
                let owner = s
                    .rows
                    .iter()
                    .find(|r| r.source().record_id() == injection.dispatch_id())
                    .unwrap();
                let head = s.rows.last().unwrap();
                let proof = RuntimeRecoveryEvidence {
                    head_id: head.source().record_id().into(),
                    head_hash: head.source().envelope_hash(),
                    source_hash: Sha256Digest::of_payload(&payload),
                    event: RuntimeRecoveryEvent::ReturnProof(RuntimeReturnProof {
                        injection_id: injection.dispatch_id().into(),
                        injection_hash: owner.source().payload_hash(),
                        pre_id: "case3-pre".into(),
                        post_id: "case3-post".into(),
                        followup_pre_id: None,
                        parent_session_id: "case3-session".into(),
                        parent_turn_id: "case3-turn".into(),
                        child_session_id: "12345678-1234-4234-8234-123456789012".into(),
                        child_agent_id: "12345678-1234-4234-8234-123456789012".into(),
                        child_turn_id: "case3-final".into(),
                        agent_type: ProvenanceRef::Unavailable,
                        final_hash: Sha256Digest::of_payload(&final_payload),
                        final_at: "2026-10-24T00:00:00Z".into(),
                        completed_at: "2026-10-24T00:00:01Z".into(),
                        kind: ReturnEvidenceKind::NativeTurn,
                    }),
                };
                proof.validate().unwrap();
                s.rows.push(row(
                    &s.rows,
                    state,
                    "case3-retained-fail",
                    CanonicalSourceKind::RuntimeBoundary,
                    CanonicalRole::Orchestra,
                    crate::services::runtime_recovery_service::related_ids(&proof),
                    payload,
                    Some((PersistedControlKind::RuntimeRecovery, proof.encode())),
                ));
            }
            let latest = s.rows.last().unwrap();
            let matrix = super::super::observed_matrix(&s.rows, latest).unwrap().unwrap();
            assert!(matrix.rows().iter().any(|check| {
                check.check_id() == "case3-0" && check.state() == Stage8CheckState::Fail
            }));
            assert_eq!(
                super::super::reuse_blockers(&s.rows, s.origin.order, "case3-0"),
                vec![json!({"source":SourceRef::of(latest),"reason":"newer-fail"})],
                "{mode}: decoded FAIL must be distinct from unclassifiable evidence"
            );
            let adoption = adopt_stable(&s);
            let error = validate_adoptions(&adoption, &s.rows).unwrap_err();
            assert!(error.contains("더 최신 FAIL"), "{mode}: {error}");
        }
        assert!(candidate(&s.request, &s.request.checks[0], &s.rows).unwrap().is_none(), "{mode}");
        let error = super::super::validate_selection(&adopt_stable(&s), &s.rows).unwrap_err();
        assert!(
            error.contains("더 최신 FAIL") || error.contains("이후 실제 실행이 실패"),
            "{mode}: {error}"
        );
    }
}
