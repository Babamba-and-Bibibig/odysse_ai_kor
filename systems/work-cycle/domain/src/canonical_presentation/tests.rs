use super::*;
use crate::canonical_cycle::{JudgmentKind, NextDecision, WaitReason};

fn final_report_state() -> CycleState {
    let mut state = CycleState::start();
    state = state
        .apply_judgment(
            JudgmentKind::RequestAccepted,
            "advance",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .unwrap()
        .next_state();
    state = state
        .apply_judgment(
            JudgmentKind::PlanReadyForApproval,
            "advance",
            NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            },
        )
        .unwrap()
        .next_state();
    state = state.resume_wait(WaitReason::UserApproval).expect("approval should resume");
    for (kind, next) in [
        (JudgmentKind::Approved, NextDecision::Enter(CanonicalStage::ImplementationPlanning)),
        (JudgmentKind::AcceptedForCodegen, NextDecision::Enter(CanonicalStage::Implementation)),
        (JudgmentKind::AcceptedForReview, NextDecision::Enter(CanonicalStage::Review)),
        (JudgmentKind::AcceptedFixList, NextDecision::Enter(CanonicalStage::Correction)),
        (JudgmentKind::AcceptedForTest, NextDecision::Enter(CanonicalStage::Verification)),
        (JudgmentKind::AcceptedForReport, NextDecision::Enter(CanonicalStage::ReportClose)),
        (JudgmentKind::AcceptedForCloseOperations, NextDecision::ContinueReportClose),
        (JudgmentKind::Stage9Complete, NextDecision::Enter(CanonicalStage::FinalReport)),
    ] {
        state = state.apply_judgment(kind, "advance", next).unwrap().next_state();
    }
    state
}

#[test]
fn presentation_codec_preserves_exact_success_and_non_success_facts() {
    let state = final_report_state();
    let evidence = ReportPresentationEvidence::new(
        state,
        ReportPresentationEvidenceInput {
            cycle_id: "cycle-1".to_owned(),
            publication_id: "publication-v1-abc".to_owned(),
            stage9_close_record_id: "report-close-1".to_owned(),
            stage9_judgment_record_id: "stage9-judgment-1".to_owned(),
            report_location:
                "/repo/.xavi/project-report/publications/publication-v1-abc/index.html".to_owned(),
            artifact_set_hash: Sha256Digest::of_payload(b"artifact-set"),
            server_url: Some("http://127.0.0.1:4173/index.html".to_owned()),
            server: PresentationAttempt::new(
                PresentationAttemptOutcome::Succeeded,
                "bounded server completed its TTL",
            )
            .unwrap(),
            browser_mode: PresentationBrowserMode::AppOwnedPrivateChrome,
            browser: PresentationAttempt::new(
                PresentationAttemptOutcome::Succeeded,
                "private Chrome launch accepted",
            )
            .unwrap(),
            server_ttl_seconds: NonZeroU64::new(3).unwrap(),
        },
    )
    .unwrap();
    assert!(evidence.succeeded());
    assert_eq!(ReportPresentationEvidence::decode(&evidence.encode()).unwrap(), evidence);

    let blocked = ReportPresentationEvidence::new(
        state,
        ReportPresentationEvidenceInput {
            server_url: None,
            server: PresentationAttempt::new(
                PresentationAttemptOutcome::Blocked,
                "trusted publication drifted",
            )
            .unwrap(),
            browser: PresentationAttempt::new(
                PresentationAttemptOutcome::Blocked,
                "browser launch skipped because no trusted URL was available",
            )
            .unwrap(),
            ..evidence.input.clone()
        },
    )
    .unwrap();
    assert!(!blocked.succeeded());
    assert_eq!(ReportPresentationEvidence::decode(&blocked.encode()).unwrap(), blocked);
}
