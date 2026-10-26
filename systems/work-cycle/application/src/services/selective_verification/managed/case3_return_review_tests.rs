//! Independently constructed return-consumer inputs for the Case3 review.
//! No previous test helpers or fixtures are used. Formal recovery admission is out of scope.
use super::*;
use ody_domain::canonical_cycle::{CycleState, JudgmentKind, NextDecision, WaitReason};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjectionInput, ReportInjectionContract, STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT,
};
use ody_domain::canonical_evidence::{
    CanonicalSourceEnvelope, CanonicalSourceInput, CycleStateFingerprint, PersistedControlKind,
    ProvenanceRef, RuntimeProvenance, Sha256Digest,
};
use ody_domain::canonical_recovery::runtime::{
    ReturnEvidenceKind, RuntimeRecoveryEvidence, RuntimeReturnProof,
};
use std::num::NonZeroU64;

fn consumer_state() -> CycleState {
    use CanonicalStage as S;
    use JudgmentKind as J;
    let mut state = CycleState::start();
    while state.attempt().unwrap().stage() != S::Verification {
        let stage = state.attempt().unwrap().stage();
        if stage == S::OrchestraPlan {
            state = state
                .apply_judgment(
                    J::PlanReadyForApproval,
                    "consumer fixture",
                    NextDecision::Wait {
                        reason: WaitReason::UserApproval,
                        resume_at: S::UserApproval,
                    },
                )
                .unwrap()
                .next_state()
                .resume_wait(WaitReason::UserApproval)
                .unwrap();
            continue;
        }
        let judgment = match stage {
            S::UserRequest => J::RequestAccepted,
            S::UserApproval => J::Approved,
            S::ImplementationPlanning => J::AcceptedForCodegen,
            S::Implementation => J::AcceptedForReview,
            S::Review => J::AcceptedFixList,
            S::Correction => J::AcceptedForTest,
            _ => unreachable!(),
        };
        state = state
            .apply_judgment(
                judgment,
                "consumer fixture",
                NextDecision::Enter(stage.successor().unwrap()),
            )
            .unwrap()
            .next_state();
    }
    state
}

fn observation(outcome: &str, retained: bool, damaged: bool) -> Vec<StoredCanonicalSource> {
    let state = consumer_state();
    let injection = CompleteDelegatedInjection::new_with_return_correlation(
        state,
        CompleteDelegatedInjectionInput {
            cycle_id: "case3-review".into(),
            dispatch_id: "return-consumer".into(),
            target_role: CanonicalRole::Test,
            logical_agent_id: "review-worker".into(),
            expected_logical_parent_id: "review-parent".into(),
            expected_runtime_session_id: "review-session".into(),
            expected_runtime_turn_id: "review-turn".into(),
            purpose: "Distinguish failed results from unreadable results".into(),
            relevant_context: "Read-only result consumer".into(),
            work_information: "One required check".into(),
            expected_output: STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT.into(),
            approved_scope: "Return consumer unit boundary".into(),
            approval_evidence_record_id: "review-approval".into(),
            orchestra_plan: "Preserve actual failure reasons".into(),
            orchestra_plan_revision: "review-one".into(),
            orchestra_plan_record_id: "review-plan".into(),
            stage_work_input: "Return one check and exact observation evidence".into(),
            architecture_constraints: "No process or persistence".into(),
            existing_structure_constraints: "Use the current return codec".into(),
            cautions: "No formal recovery authority is claimed".into(),
            key_information: "Known final bytes and hashes".into(),
            previous_judgment_record_id: "review-judgment".into(),
            previous_next_decision: NextDecision::Enter(CanonicalStage::Verification),
            report_contract: ReportInjectionContract::NotApplicable,
            success_criteria: "Exact classification and source".into(),
            stop_criteria: "Reject malformed evidence".into(),
        },
    )
    .unwrap();
    let make =
        |order: u64, id: &str, kind, role, related: Vec<String>, payload: Vec<u8>, action| {
            let worker = role == CanonicalRole::Test;
            let source = CanonicalSourceEnvelope::new(
                CanonicalSourceInput {
                    record_id: id.into(),
                    cycle_id: "case3-review".into(),
                    source_ref: format!("review:{id}"),
                    stage: CanonicalStage::Verification,
                    role,
                    kind,
                    captured_at: "2026-10-24T00:00:00Z".into(),
                    runtime: RuntimeProvenance::new(
                        ProvenanceRef::Known("review-session".into()),
                        ProvenanceRef::Known("review-turn".into()),
                        ProvenanceRef::Known(
                            if worker { "review-worker" } else { "review-parent" }.into(),
                        ),
                        ProvenanceRef::Unavailable,
                        if worker {
                            ProvenanceRef::Known("review-parent".into())
                        } else {
                            ProvenanceRef::NotApplicable
                        },
                    ),
                    related_source_record_ids: related,
                },
                payload,
            )
            .unwrap();
            StoredCanonicalSource::new(
                NonZeroU64::new(order).unwrap(),
                source,
                CycleStateFingerprint::of(state),
                CycleStateFingerprint::of(state),
                action,
            )
        };
    let owner = make(
        1,
        "review-owner",
        CanonicalSourceKind::InjectionBundle,
        CanonicalRole::Orchestra,
        vec![],
        injection.encode(),
        None,
    );
    let detail = json!({"schema":"xavi.stage8-report-evidence.v1","scope":"One consumer check",
        "limitations":"No execution or recovery admission","checks":[{"id":"review-check",
        "name":"Recorded result","method":"Read exact final bytes","actual_result":outcome}],"artifacts":[]});
    let final_payload = if damaged {
        b"unreadable final, no matrix".to_vec()
    } else {
        format!("{}\nXAVI_STAGE8_CHECK_MATRIX_V1\nCHECK\treview-check\t{outcome}\nXAVI_STAGE8_CHECK_MATRIX_END_V1\n{detail}",
            injection.delegated_return_correlation_line()).into_bytes()
    };
    let final_record = if retained {
        let payload = CompletedReturnSource {
            original_evidence: b"fresh review native evidence".to_vec(),
            final_payload: final_payload.clone(),
        }
        .encode();
        let evidence = RuntimeRecoveryEvidence {
            head_id: "review-owner".into(),
            head_hash: owner.source().envelope_hash(),
            source_hash: Sha256Digest::of_payload(&payload),
            event: RuntimeRecoveryEvent::ReturnProof(RuntimeReturnProof {
                injection_id: "review-owner".into(),
                injection_hash: owner.source().payload_hash(),
                pre_id: "review-pre".into(),
                post_id: "review-post".into(),
                followup_pre_id: None,
                parent_session_id: "review-session".into(),
                parent_turn_id: "review-turn".into(),
                child_session_id: "abcdef12-abcd-4234-8234-123456789012".into(),
                child_agent_id: "abcdef12-abcd-4234-8234-123456789012".into(),
                child_turn_id: "review-final".into(),
                agent_type: ProvenanceRef::Unavailable,
                final_hash: Sha256Digest::of_payload(&final_payload),
                final_at: "2026-10-24T00:00:00Z".into(),
                completed_at: "2026-10-24T00:00:01Z".into(),
                kind: ReturnEvidenceKind::NativeTurn,
            }),
        };
        evidence.validate().unwrap();
        let action = PersistedCycleAction::control(
            state,
            PersistedControlKind::RuntimeRecovery,
            evidence.encode(),
        )
        .unwrap();
        make(
            2,
            "review-final",
            CanonicalSourceKind::RuntimeBoundary,
            CanonicalRole::Orchestra,
            crate::services::runtime_recovery_service::related_ids(&evidence),
            payload,
            Some(action),
        )
    } else {
        make(
            2,
            "review-final",
            CanonicalSourceKind::AgentReturn,
            CanonicalRole::Test,
            vec!["review-owner".into()],
            final_payload,
            None,
        )
    };
    vec![owner, final_record]
}

#[test]
fn case3_review_preserves_exact_fail_pass_and_unrun_classification() {
    for retained in [false, true] {
        for (outcome, expected) in [
            ("FAIL", Stage8CheckState::Fail),
            ("PASS", Stage8CheckState::Pass),
            ("UNRUN", Stage8CheckState::Unrun),
        ] {
            let rows = observation(outcome, retained, false);
            let last = rows.last().unwrap();
            let matrix = super::super::observed_matrix(&rows, last).unwrap().unwrap();
            assert_eq!(matrix.rows().len(), 1);
            assert_eq!(matrix.rows()[0].check_id(), "review-check");
            assert_eq!(matrix.rows()[0].state(), expected);
            let blockers = super::super::reuse_blockers(&rows, 1, "review-check");
            if outcome == "FAIL" {
                assert_eq!(
                    blockers,
                    vec![json!({"source":SourceRef::of(last),"reason":"newer-fail"})]
                );
            } else {
                assert!(blockers.is_empty(), "{outcome}, retained={retained}");
            }
        }
    }
}

#[test]
fn case3_review_keeps_unreadable_evidence_distinct_from_actual_fail() {
    for retained in [false, true] {
        let rows = observation("FAIL", retained, true);
        let last = rows.last().unwrap();
        assert!(super::super::observed_matrix(&rows, last).is_err());
        assert_eq!(
            super::super::reuse_blockers(&rows, 1, "review-check"),
            vec![json!({"source":SourceRef::of(last),"reason":"unclassifiable-verification"})]
        );
    }
}
