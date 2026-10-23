use ody_domain::canonical_cycle::{
    CanonicalStage, CycleState, JudgmentKind, NextDecision, WaitReason,
};
use ody_domain::canonical_delegation::ResultReceivedUnjudged;

use crate::services::delegated_lifecycle_service::validate_typed_judgment_with_evidence;

use super::super::{DecisionAlternative, ExpectedEffect, OfficialBoundary};

const RATIONALE: &str = "검증된 다음 작업 조회 후보";

pub(super) fn for_state(
    state: CycleState,
    result: Option<&ResultReceivedUnjudged>,
) -> Vec<DecisionAlternative> {
    for_state_with_records(state, result, &[])
}

pub(super) fn for_state_with_records(
    state: CycleState, result: Option<&ResultReceivedUnjudged>,
    records: &[crate::ports::canonical_evidence_store::StoredCanonicalSource],
) -> Vec<DecisionAlternative> {
    let stage = state.attempt().expect("활성 결정이 시도를 유지합니다").stage();
    candidates(stage)
        .iter()
        .filter_map(|&(kind, next)| {
            let domain_valid = state.apply_judgment(kind, RATIONALE, next).is_ok();
            let matrix_valid = result
                .is_none_or(|value| validate_typed_judgment_with_evidence(value, kind, next, records).is_ok());
            (domain_valid && matrix_valid).then_some(DecisionAlternative::new(
                kind,
                next,
                effect(stage, next),
            ))
        })
        .collect()
}

fn candidates(stage: CanonicalStage) -> &'static [(JudgmentKind, NextDecision)] {
    use JudgmentKind as J;
    use NextDecision as N;
    match stage {
        CanonicalStage::UserRequest => &[
            (J::RequestAccepted, N::Enter(CanonicalStage::OrchestraPlan)),
            (
                J::ClarificationRequired,
                N::Wait {
                    reason: WaitReason::UserClarification,
                    resume_at: CanonicalStage::UserRequest,
                },
            ),
        ],
        CanonicalStage::OrchestraPlan => &[
            (
                J::PlanReadyForApproval,
                N::Wait {
                    reason: WaitReason::UserApproval,
                    resume_at: CanonicalStage::UserApproval,
                },
            ),
            (J::PlanRevisionRequired, N::RetryCurrent),
        ],
        CanonicalStage::UserApproval => &[
            (J::Approved, N::Enter(CanonicalStage::ImplementationPlanning)),
            (J::CorrectionRequiresStage2, N::Enter(CanonicalStage::OrchestraPlan)),
            (
                J::ClarificationRequired,
                N::Wait {
                    reason: WaitReason::UserClarification,
                    resume_at: CanonicalStage::UserApproval,
                },
            ),
        ],
        CanonicalStage::ImplementationPlanning => &[
            (J::AcceptedForCodegen, N::Enter(CanonicalStage::Implementation)),
            (J::RetryPlanning, N::RetryCurrent),
            (J::Rejected, N::RemainBlocked),
        ],
        CanonicalStage::Implementation => &[
            (J::AcceptedForReview, N::Enter(CanonicalStage::Review)),
            (J::RetryCodegen, N::RetryCurrent),
            (J::Rejected, N::RemainBlocked),
        ],
        CanonicalStage::Review => &[
            (J::AcceptedFixList, N::Enter(CanonicalStage::Correction)),
            (J::RetryReview, N::RetryCurrent),
            (J::Rejected, N::RemainBlocked),
        ],
        CanonicalStage::Correction => &[
            (J::AcceptedForTest, N::Enter(CanonicalStage::Verification)),
            (J::RetryCorrection, N::RetryCurrent),
            (J::Rejected, N::RemainBlocked),
        ],
        CanonicalStage::Verification => &[
            (J::AcceptedForReport, N::Enter(CanonicalStage::ReportClose)),
            (J::VerificationCorrectionRequired, N::Enter(CanonicalStage::Correction)),
            (J::VerificationPlanRevisionRequired, N::Enter(CanonicalStage::OrchestraPlan)),
            (J::RetryTest, N::RetryCurrent),
        ],
        CanonicalStage::ReportClose => &[
            (J::AcceptedForCloseOperations, N::ContinueReportClose),
            (J::RetryReport, N::RetryCurrent),
            (J::Rejected, N::RemainBlocked),
        ],
        CanonicalStage::FinalReport => &[],
    }
}

fn effect(stage: CanonicalStage, next: NextDecision) -> ExpectedEffect {
    match next {
        NextDecision::Enter(next_stage) => ExpectedEffect::ResumeAt(next_stage),
        NextDecision::RetryCurrent => ExpectedEffect::ResumeAt(stage),
        NextDecision::Wait { .. } => {
            ExpectedEffect::AwaitExternalBoundary(OfficialBoundary::UserPrompt)
        }
        NextDecision::ContinueReportClose => ExpectedEffect::Stage9OutcomeDependent,
        _ => ExpectedEffect::JudgmentDependent,
    }
}
