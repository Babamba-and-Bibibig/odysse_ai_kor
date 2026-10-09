use super::activity_trace::{c13_followup_pre, c13_hook, c13_review};
use super::runtime_recovery::{finish_current, reserve_current, review_payload, submit_review};
use super::*;
use serde_json::{Value, json};
use ody_application::services::delegated_lifecycle_service::followup::{
    self, CompletedFollowupDisposition,
};
use ody_application::services::runtime_recovery_service::{
    self as recovery, RuntimeRecoveryService,
};
use ody_domain::canonical_delegation::Stage9ReporterContractVersion;
use ody_domain::canonical_recovery::runtime::{
    CompletedReturnSource, ReturnEvidenceKind, RuntimeRecoveryEvent, RuntimeRecoveryEvidence,
    RuntimeReturnProof,
};

fn pending_failure(
    parent: &Path,
) -> (WaitingRecoveryFixture, ody_domain::canonical_delegation::ResultReceivedUnjudged) {
    let fixture = seed_report_fixture_with_stage8_result(parent, Some("FAIL"));
    let (records, state) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else {
        panic!("original FAIL")
    };
    c13_review(&fixture, &result, "case1-review");
    let mut pre = c13_followup_pre(result.bound(), "case1-followup");
    assert_ne!(c13_hook(&fixture, pre.clone())["hookSpecificOutput"]["permissionDecision"], "deny");
    pre["hook_event_name"] = json!("PostToolUse");
    pre["tool_response"] = json!({});
    assert!(!c13_hook(&fixture, pre).to_string().contains("실패"));
    (fixture, result)
}

// Application-boundary fixture: native task_complete selection is tested separately.
// These facts must still pass the production canonical lineage/actor/hash validators.
fn completed_source(
    fixture: &WaitingRecoveryFixture,
    status: &str,
) -> (CanonicalSourceEnvelope, RuntimeRecoveryEvidence, Vec<u8>) {
    let (records, state) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::FollowupPending(pending) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else {
        panic!("pending followup")
    };
    let bound = pending.bound();
    let reservation = bound.reservation();
    let injection = reservation.injection();
    let final_payload = format!("{}\nXAVI_STAGE8_CHECK_MATRIX_V1\nCHECK\tfocused\t{status}\nXAVI_STAGE8_CHECK_MATRIX_END_V1", injection.delegated_return_correlation_line()).into_bytes();
    let proof = RuntimeReturnProof {
        injection_id: reservation.injection_record_id().to_owned(),
        injection_hash: reservation.injection_hash(),
        pre_id: bound.pending_dispatch().pre_record_id().to_owned(),
        post_id: bound.pending_dispatch().post_record_id().to_owned(),
        followup_pre_id: Some(pending.pre().unwrap().record_id().to_owned()),
        parent_session_id: injection.expected_runtime_session_id().to_owned(),
        parent_turn_id: injection.expected_runtime_turn_id().to_owned(),
        child_session_id: bound.runtime_agent_id().to_owned(),
        child_agent_id: bound.runtime_agent_id().to_owned(),
        child_turn_id: "case1-completed-turn".to_owned(),
        agent_type: ProvenanceRef::known("agent_type", bound.runtime_agent_type().unwrap())
            .unwrap(),
        final_hash: Sha256Digest::of_payload(&final_payload),
        final_at: "2026-09-18T00:00:01Z".to_owned(),
        completed_at: "2026-09-18T00:00:02Z".to_owned(),
        kind: ReturnEvidenceKind::NativeTurn,
    };
    let id = format!("cycle-1-runtime-return-proof-{}", proof.semantic_hash());
    let payload = CompletedReturnSource {
        original_evidence: b"verified adapter output fixture".to_vec(),
        final_payload: final_payload.clone(),
    }
    .encode();
    let head = records.last().unwrap().source();
    let data = RuntimeRecoveryEvidence {
        head_id: head.record_id().to_owned(),
        head_hash: head.envelope_hash(),
        source_hash: Sha256Digest::of_payload(&payload),
        event: RuntimeRecoveryEvent::ReturnProof(proof),
    };
    let source = c21_report_close_source(
        id,
        CanonicalStage::Verification,
        CanonicalRole::Test,
        CanonicalSourceKind::RuntimeBoundary,
        c21_report_close_child_runtime(
            injection.logical_agent_id(),
            "case1-completed-turn",
            bound.runtime_agent_id(),
        ),
        recovery::related_ids(&data),
        payload,
    );
    (source, data, final_payload)
}

#[test]
fn case1_rejected_followup_requires_review_then_fresh_attempt_and_preserves_report_evidence() {
    let directory = TestDirectory::new();
    let (fixture, original) = pending_failure(&directory.0);
    let (source, data, response) = completed_source(&fixture, "PASS");
    let proof_id = source.record_id().to_owned();
    let service = DelegatedLifecycleService::new(
        CanonicalEvidenceStoreFactory.open_existing(&fixture.canonical).unwrap(),
    );
    assert!(matches!(service.incorporate_completed_return(source, data), Err(ody_application::services::delegated_lifecycle_service::DelegatedLifecycleError::FollowupWouldReplaceActualFailure)));
    let (before, state) = c18_snapshot(&fixture.canonical);
    let completed = followup::current_completed_return(&before, state).unwrap().unwrap();
    assert_eq!(completed.disposition, CompletedFollowupDisposition::WouldReplaceActualFailure);
    assert_eq!(completed.final_payload, response);
    let contract = NextOperationService::new(
        CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    assert_eq!(contract.operation(), Some(NextOperation::RuntimeRecovery));
    assert_eq!(contract.disposition(), ody_application::services::next_operation_service::NextOperationDisposition::DecisionRequired);
    assert_eq!(
        contract.runtime_recovery_context().unwrap().return_proof_id.as_deref(),
        Some(proof_id.as_str())
    );
    let review = review_payload(&fixture, "RetryStage", "Ended");
    let mut wrong: Value = serde_json::from_slice(&review).unwrap();
    wrong["evidence_ids"] = json!([original.bound().reservation().injection_record_id()]);
    let error = submit_review(&fixture, &serde_json::to_vec(&wrong).unwrap(), "wrong-proof-review")
        .unwrap_err();
    assert!(error.to_string().contains("PreEffectRejected"), "{error}");
    assert_eq!(case4_admission_state_count(&fixture, ".pre-effect-rejected.json"), 1);
    assert_eq!(case4_admission_state_count(&fixture, ".partial-or-unknown.json"), 0);
    assert_eq!(c18_snapshot(&fixture.canonical), (before.clone(), state));
    submit_review(&fixture, &review, "case1-retry-review").unwrap();
    let retried = c18_snapshot(&fixture.canonical);
    assert_eq!(
        retried.1.attempt().unwrap().sequence().get(),
        state.attempt().unwrap().sequence().get() + 1
    );
    RuntimeRecoveryService::new(
        CanonicalEvidenceStoreFactory.open_existing(&fixture.canonical).unwrap(),
    )
    .apply_reviewed_retry("cycle-1", "case1-retry-review")
    .unwrap();
    assert_eq!(c18_snapshot(&fixture.canonical), retried);
    assert_eq!(
        retried
            .0
            .iter()
            .find(|r| r.source().record_id() == original.return_record_id())
            .unwrap()
            .source()
            .payload(),
        original.exact_payload()
    );
    let injection =
        reserve_current(&fixture, "case1_new_test", "run the focused check for the fresh attempt");
    let new_return = finish_current(
        &fixture,
        &injection,
        "case1_new_test",
        "XAVI_STAGE8_CHECK_MATRIX_V1\nCHECK\tfocused\tPASS\nXAVI_STAGE8_CHECK_MATRIX_END_V1",
        "accepted-for-report",
    );
    assert_ne!(new_return, proof_id);
    assert_report_preserves_rejected_followup(&fixture, &proof_id, &response);
}

fn assert_report_preserves_rejected_followup(
    fixture: &WaitingRecoveryFixture,
    proof_id: &str,
    response: &[u8],
) {
    use ody_domain::project_history::CanonicalAnchorV1;
    use ody_report_runtime::project_cycle_catalog_reader::ProjectDevelopmentReportReader;
    let (records, _) = c18_snapshot(&fixture.canonical);
    let judgment = records.last().unwrap();
    let prefix =
        ody_application::services::canonical_evidence_service::CanonicalPrefixReadService::new(
            CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
        )
        .read_prefix("cycle-1", judgment.order(), judgment.source().record_id())
        .unwrap();
    let cutoff = CanonicalAnchorV1::new(
        judgment.source().record_id(),
        judgment.order().get(),
        judgment.source().envelope_hash(),
        judgment.after_state().digest(),
        1,
        prefix.digest(),
    )
    .unwrap();
    let reader =
        ProjectDevelopmentReportReader::open(&fixture.bootstrap_root, &fixture.project_root)
            .unwrap()
            .with_evidence_payload_filter(
                ody_project_system::codex_return_source::filtered_evidence_payload,
            );
    let input = reader
        .freeze_stage9_reporter_input("cycle-1", &cutoff, Stage9ReporterContractVersion::V3)
        .unwrap();
    let packet: Value = serde_json::from_str(input.serialized_handoff()).unwrap();
    let attempts = packet["attempts"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["stage"] == 8)
        .collect::<Vec<_>>();
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0]["stage8_check_matrix"]["outcome"], "fail");
    assert_eq!(attempts[1]["stage8_check_matrix"]["outcome"], "pass");
    let history = attempts[0]["delegated_followup_history"].to_string();
    assert!(history.contains(proof_id));
    assert!(history.contains("받았으나 채택되지 않은"));
    assert!(history.contains("case1-retry-review"));
    let details = attempts[0]["delegated_followup_history"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["detail"].as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        details
            .iter()
            .filter(|detail| detail.contains(std::str::from_utf8(response).unwrap()))
            .count(),
        1
    );
    assert!(!packet.to_string().contains("opaque-ciphertext"));
    assert_eq!(c18_snapshot(&fixture.canonical).0, records);
}

#[test]
fn case1_other_followup_returns_cannot_use_failure_rejection_retry() {
    for (status, disposition) in [
        ("FAIL", Some(CompletedFollowupDisposition::ReceivableUnjudged)),
        ("UNRUN", Some(CompletedFollowupDisposition::ReceivableUnjudged)),
        ("malformed", Some(CompletedFollowupDisposition::ReceivableUnjudged)),
    ] {
        let directory = TestDirectory::new();
        let (fixture, original) = pending_failure(&directory.0);
        let (source, data, _) = completed_source(&fixture, status);
        let (records, state) = c18_snapshot(&fixture.canonical);
        RuntimeRecoveryService::new(
            CanonicalEvidenceStoreFactory.open_existing(&fixture.canonical).unwrap(),
        )
        .append(state, records.len() as u64, source, data)
        .unwrap();
        let before = c18_snapshot(&fixture.canonical);
        let completed = followup::current_completed_return(&before.0, state).unwrap().unwrap();
        assert_eq!(Some(completed.disposition), disposition);
        if status == "malformed" {
            assert!(
                original
                    .bound()
                    .reservation()
                    .injection()
                    .decode_stage8_check_matrix_return(&completed.final_payload)
                    .is_err()
            );
        }
        let review = review_payload(&fixture, "RetryStage", "Ended");
        assert!(submit_review(&fixture, &review, "disallowed-retry").is_err());
        assert_eq!(c18_snapshot(&fixture.canonical), before);
    }
}
