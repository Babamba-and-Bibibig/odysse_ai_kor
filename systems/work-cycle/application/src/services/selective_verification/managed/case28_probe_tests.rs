use super::*;
use ody_domain::canonical_cycle::{CycleState, JudgmentKind, NextDecision, WaitReason};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjectionInput, ReportInjectionContract,
    STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT,
};
use ody_domain::canonical_evidence::{
    CanonicalSourceEnvelope, CanonicalSourceInput, CycleStateFingerprint, ProvenanceRef,
    RuntimeProvenance, Sha256Digest,
};

fn state() -> CycleState {
    let state = CycleState::start()
        .apply_judgment(
            JudgmentKind::RequestAccepted,
            "accepted fixture task",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .unwrap()
        .next_state();
    let mut state = state
        .apply_judgment(
            JudgmentKind::PlanReadyForApproval,
            "fixture plan",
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
            .apply_judgment(judgment, "fixture transition", NextDecision::Enter(stage))
            .unwrap()
            .next_state();
    }
    state
}

fn row(
    order: u64,
    id: &str,
    kind: CanonicalSourceKind,
    stage: CanonicalStage,
    payload: Vec<u8>,
    relations: Vec<String>,
) -> StoredCanonicalSource {
    let is_return = kind == CanonicalSourceKind::AgentReturn;
    let role = if is_return {
        CanonicalRole::Test
    } else if kind == CanonicalSourceKind::UserApproval || kind == CanonicalSourceKind::UserBoundary
    {
        CanonicalRole::User
    } else {
        CanonicalRole::Orchestra
    };
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.into(),
            cycle_id: "case28-cycle".into(),
            source_ref: format!("case28:{id}"),
            stage,
            role,
            kind,
            captured_at: format!("case28-time-{order}"),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::Known("case28-session".into()),
                ProvenanceRef::Known("case28-turn".into()),
                ProvenanceRef::Known(if is_return { "case28-test" } else { "case28-root" }.into()),
                if is_return {
                    ProvenanceRef::Known("case28-runtime".into())
                } else {
                    ProvenanceRef::NotApplicable
                },
                if is_return {
                    ProvenanceRef::Known("case28-root".into())
                } else {
                    ProvenanceRef::NotApplicable
                },
            ),
            related_source_record_ids: relations,
        },
        payload,
    )
    .unwrap();
    let fingerprint = CycleStateFingerprint::of(state());
    StoredCanonicalSource::new(order.try_into().unwrap(), source, fingerprint, fingerprint, None)
}

struct Evidence {
    records: Vec<StoredCanonicalSource>,
    work: Work,
    injection: CompleteDelegatedInjection,
}
impl Evidence {
    fn new() -> Self {
        let mut records = vec![
            row(
                1,
                "approval",
                CanonicalSourceKind::UserApproval,
                CanonicalStage::UserApproval,
                b"approved case28 scope".to_vec(),
                vec![],
            ),
            row(
                2,
                "plan",
                CanonicalSourceKind::OrchestraPlan,
                CanonicalStage::OrchestraPlan,
                b"plan nineteen checks".to_vec(),
                vec![],
            ),
        ];
        let frozen = ["source", "envelope", "binary"]
            .map(|key| Input {
                key: key.into(),
                sha256: Sha256Digest::of_payload(key.as_bytes()).to_string(),
            })
            .to_vec();
        let checks = (0..19)
            .map(|i| Check {
                id: format!("check-{i}"),
                acceptance: format!("observable result {i}"),
                inputs: vec![Input {
                    key: "semantic-input".into(),
                    sha256: Sha256Digest::of_payload(format!("input-{i}").as_bytes()).to_string(),
                }],
                environment_sensitive: false,
                action: Action::Execute,
                reason: "actual direct verification".into(),
                reviewed_changes: vec![],
            })
            .collect::<Vec<_>>();
        let work = Work {
            schema: super::super::PLAN_SCHEMA.into(),
            current_task: "nineteen independent assertions".into(),
            change_summary: "initial observed inputs".into(),
            frozen_inputs: frozen,
            execution_order: checks.iter().map(|c| c.id.clone()).collect(),
            checks,
            verification_evidence_files: vec![],
            runtime_paths: None,
            managed: None,
            binding: Some(Binding {
                cycle_id: "case28-cycle".into(),
                attempt: state().attempt().unwrap().sequence().get(),
                session: "case28-session".into(),
                turn: "case28-turn".into(),
                cutoff: SourceRef::of(&records[1]),
                approval: SourceRef::of(&records[0]),
                plan: SourceRef::of(&records[1]),
            }),
        };
        let injection = CompleteDelegatedInjection::new_with_return_correlation(
            state(),
            CompleteDelegatedInjectionInput {
                cycle_id: "case28-cycle".into(),
                dispatch_id: "case28-dispatch".into(),
                target_role: CanonicalRole::Test,
                logical_agent_id: "case28-test".into(),
                expected_logical_parent_id: "case28-root".into(),
                expected_runtime_session_id: "case28-session".into(),
                expected_runtime_turn_id: "case28-turn".into(),
                purpose: "verify required results".into(),
                relevant_context: "fresh case28 fixture".into(),
                work_information: "nineteen checks".into(),
                expected_output: STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT.into(),
                approved_scope: "approved case28 scope".into(),
                approval_evidence_record_id: "approval".into(),
                orchestra_plan: "plan nineteen checks".into(),
                orchestra_plan_revision: "revision-one".into(),
                orchestra_plan_record_id: "plan".into(),
                stage_work_input: serde_json::to_string(&work).unwrap(),
                architecture_constraints: "preserve evidence authority".into(),
                existing_structure_constraints: "preserve existing inputs".into(),
                cautions: "do not synthesize execution".into(),
                key_information: "exact nineteen results".into(),
                previous_judgment_record_id: "accepted-correction".into(),
                previous_next_decision: NextDecision::Enter(CanonicalStage::Verification),
                report_contract: ReportInjectionContract::NotApplicable,
                success_criteria: "every required result observed".into(),
                stop_criteria: "first required failure".into(),
            },
        )
        .unwrap();
        records.push(row(
            3,
            "instruction",
            CanonicalSourceKind::InjectionBundle,
            CanonicalStage::Verification,
            injection.encode(),
            vec![],
        ));
        let mut evidence = Self { records, work, injection };
        evidence.add_return("direct-pass", None);
        evidence
    }
    fn add_return(&mut self, id: &str, fail: Option<usize>) {
        let executed = self
            .work
            .execution_order
            .iter()
            .take(fail.map_or(19, |i| i + 1))
            .cloned()
            .collect::<Vec<_>>();
        let rows = self
            .work
            .checks
            .iter()
            .enumerate()
            .map(|(i, c)| {
                format!(
                    "CHECK\t{}\t{}\n",
                    c.id,
                    if Some(i) == fail {
                        "FAIL"
                    } else if fail.is_some_and(|f| i > f) {
                        "UNRUN"
                    } else {
                        "PASS"
                    }
                )
            })
            .collect::<String>();
        let details = json!({"schema":"xavi.stage8-report-evidence.v1", "scope":"nineteen local assertions", "limitations":"unit boundary, no host execution",
            "verification":{"schema":super::super::RESULT_SCHEMA,"frozen_before":self.work.frozen_inputs,
                "frozen_after":self.work.frozen_inputs,"executed":executed},
            "checks":self.work.checks.iter().enumerate().map(|(i,c)|json!({"id":c.id,"name":c.id,
                "method":"new direct fixture","actual_result":"observed row", "basis":{"kind":if fail.is_some_and(|f|i>f){"unrun"}else{"executed"}}})).collect::<Vec<_>>(),
            "artifacts":[]});
        let payload = format!(
            "{}\nXAVI_STAGE8_CHECK_MATRIX_V1\n{rows}XAVI_STAGE8_CHECK_MATRIX_END_V1\n{details}",
            self.injection.delegated_return_correlation_line()
        )
        .into_bytes();
        self.records.push(row(
            self.records.len() as u64 + 1,
            id,
            CanonicalSourceKind::AgentReturn,
            CanonicalStage::Verification,
            payload,
            vec!["instruction".into()],
        ));
    }
    fn current_check(&self, i: usize) -> Check {
        let mut check = self.work.checks[i].clone();
        check.action = Action::Undetermined;
        check
    }
}

#[test]
fn case28_target_probe_finds_direct_pass_without_adopting_unreviewed_user_input() {
    let mut evidence = Evidence::new();
    let origin = SourceRef::of(&evidence.records[3]);
    evidence.records.push(row(
        5,
        "later-question",
        CanonicalSourceKind::UserBoundary,
        CanonicalStage::Verification,
        b"status question".to_vec(),
        vec![],
    ));
    let mut check = evidence.current_check(7);
    assert!(candidate_source_is_reusable(&check, &origin, &evidence.records));
    check.action = Action::Adopt { source: origin.clone() };
    assert!(validate_adoption_checks(std::slice::from_ref(&check), &evidence.records).is_err());
    check.reviewed_changes = vec!["later-question".into()];
    assert!(validate_adoption_checks(std::slice::from_ref(&check), &evidence.records).is_ok());
    assert!(
        evidence
            .work
            .checks
            .iter()
            .all(|c| c.action == Action::Execute && c.reviewed_changes.is_empty())
    );
}

#[test]
fn case28_target_probe_keeps_input_acceptance_environment_and_reference_boundaries() {
    let evidence = Evidence::new();
    let origin = SourceRef::of(&evidence.records[3]);
    for mutation in 0..4 {
        let mut check = evidence.current_check(2);
        let mut reference = origin.clone();
        match mutation {
            0 => check.environment_sensitive = true,
            1 => check.acceptance.push_str("changed"),
            2 => check.inputs[0].sha256 = Sha256Digest::of_payload(b"new input").to_string(),
            _ => reference.order += 1,
        }
        assert!(
            !candidate_source_is_reusable(&check, &reference, &evidence.records),
            "mutation {mutation}"
        );
    }
}

#[test]
fn case28_later_failure_and_plan_or_approval_change_block_the_old_pass() {
    for kind in [
        CanonicalSourceKind::UserApproval,
        CanonicalSourceKind::OrchestraPlan,
        CanonicalSourceKind::AgentReturn,
    ] {
        let mut evidence = Evidence::new();
        let origin = SourceRef::of(&evidence.records[3]);
        if kind == CanonicalSourceKind::AgentReturn {
            evidence.add_return("later-failure", Some(2));
        } else {
            evidence.records.push(row(
                5,
                "changed-control",
                kind,
                CanonicalStage::UserApproval,
                b"changed plan or approval".to_vec(),
                vec![],
            ));
        }
        assert!(
            !candidate_source_is_reusable(&evidence.current_check(2), &origin, &evidence.records),
            "{kind:?}"
        );
    }
}

#[test]
fn case28_origins_keep_their_own_cutoffs_and_match_the_full_plan_probe() {
    let mut evidence = Evidence::new();
    let first = SourceRef::of(&evidence.records[3]);
    evidence.records.push(row(
        5,
        "between-returns",
        CanonicalSourceKind::UserBoundary,
        CanonicalStage::Verification,
        b"first question".to_vec(),
        vec![],
    ));
    evidence.add_return("second-pass", None);
    let second = SourceRef::of(&evidence.records[5]);
    evidence.records.push(row(
        7,
        "after-returns",
        CanonicalSourceKind::UserBoundary,
        CanonicalStage::Verification,
        b"second question".to_vec(),
        vec![],
    ));
    for origin in [&first, &second] {
        let expected = if origin == &first {
            vec!["between-returns".to_owned(), "after-returns".to_owned()]
        } else {
            vec!["after-returns".to_owned()]
        };
        assert_eq!(changes(&evidence.records, origin.order), expected);
        for index in 0..19 {
            let check = evidence.current_check(index);
            let mut full = evidence.work.clone();
            for item in &mut full.checks {
                item.action = if item.id == check.id {
                    Action::Adopt { source: origin.clone() }
                } else {
                    Action::Undetermined
                };
                item.reviewed_changes = expected.clone();
                if item.id != check.id {
                    item.acceptance = "unrelated current requirement changed".into();
                }
            }
            let whole = validate_adoptions(&full, &evidence.records);
            assert!(whole.is_ok());
            assert_eq!(
                candidate_source_is_reusable(&check, origin, &evidence.records),
                whole.is_ok()
            );
        }
    }
}
