use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::NonZeroU64;

use ody_application::ports::canonical_evidence_store::StoredCanonicalSource;
use ody_application::services::delegated_lifecycle_service::followup as delegated_followup;
use ody_application::services::stage_report_evidence_decoder::{
    decode_stage_review_finding_set_v1,
};
use ody_domain::canonical_cycle::{
    CanonicalStage, CycleState, CycleStateView, JudgmentKind, NextDecision, StageAttempt,
    WaitReason,
};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjection, Stage8CheckMatrix, Stage8CheckMatrixOutcome,
    Stage9ReporterContractVersion,
};
use ody_domain::canonical_evidence::{CanonicalSourceKind, PersistedCycleAction};
use ody_domain::project_history::{
    ContinuationDetectionModeV1, CycleContinuationProjectionV1, ReportableStageV1,
};
use ody_domain::project_report::{
    AttemptAuthorityV1, AttemptFragmentRoleV1, AttemptTimeline, CompletedStageAttemptV1,
    DelegatedInstructionAvailabilityV1, DelegatedInstructionV1, DeveloperOverview,
    DeveloperPresentationV1, DevelopmentEvidenceUnavailableOriginV1, EvidenceAvailability,
    EvidenceDisclosure, OrchestraDecisionV1, OrchestrationExchange, ReportEvidence,
    ReportEvidenceReference, SegmentBoundaryKindV1, SegmentBoundaryResultV1,
    SegmentCompletedResultV1, SegmentEntryOriginV1, SegmentEntryResultV1, SegmentResultV1,
    SegmentStageAttemptV1, SegmentSuccessorKindV1, SegmentSuccessorResultV1,
    Stage9DeveloperPresentationEntryInputV1, Stage9DeveloperPresentationSequenceV1,
    StageCodeChangeSetV1, StageReviewFindingSetV1, StageTimelineV2,
};

use super::super::{
    CycleProjectionDraft, advanced_record_evidence, factual_attempt_sequence, integrity,
    is_delegated_stage, not_observed_evidence, observed_for_record, observed_payload,
    project_attempt_disclosures, project_exchange_with_lineage, project_orchestra_decisions,
    report_model_error, source_kind_name, stage8_check_matrix,
};
use ody_application::ports::cycle_catalog_reader::CycleCatalogReadResult;

struct ReplayedSegmentRecord<'a> {
    record: &'a StoredCanonicalSource,
    records: &'a [StoredCanonicalSource],
    before: CycleState,
    after: CycleState,
}

enum LocalStage8Acceptance {
    None,
    Passed { attempt: SegmentStageAttemptV1, judgment: ReportEvidenceReference, rationale: String },
    Unavailable { reason: String, judgment_order: NonZeroU64 },
}

/// Projects a segment result from exact local replay before any V2 cross-segment authority
/// expansion. Entry and successor classification share the exact effective destination row.
pub(super) fn segment_result(
    draft: &CycleProjectionDraft,
    start_order: NonZeroU64,
    end_order: NonZeroU64,
    incoming: Option<&CycleContinuationProjectionV1>,
    outgoing: Option<(&CycleContinuationProjectionV1, &str)>,
) -> CycleCatalogReadResult<SegmentResultV1> {
    if start_order > end_order {
        return Err(integrity("구간 결과가 기준점 뒤에서 시작합니다"));
    }
    let replayed = replay_segment_records(draft)?;
    let entry_record = replayed
        .iter()
        .find(|item| item.record.order() == start_order)
        .ok_or_else(|| integrity("구간 결과 진입 행이 정식 재생에 없습니다"))?;
    let cutoff_record = replayed
        .iter()
        .find(|item| item.record.order() == end_order)
        .ok_or_else(|| integrity("구간 결과 기준점 행이 정식 재생에 없습니다"))?;
    let local = replayed
        .iter()
        .filter(|item| item.record.order() >= start_order && item.record.order() <= end_order)
        .collect::<Vec<_>>();
    if local.is_empty() {
        return Err(integrity("구간 결과에 기준점 내 정식 행이 없습니다"));
    }

    let entry = project_segment_entry(&replayed, entry_record, incoming)?;
    let stage8 = project_local_stage8_acceptance(&local)?;
    let completed = project_segment_completions(&local, &stage8)?;
    let (successor, exact_recovery_restart) = project_segment_successor(&replayed, outgoing)?;
    let boundary =
        project_segment_boundary(cutoff_record, &local, outgoing, exact_recovery_restart, &stage8)?;
    Ok(SegmentResultV1::new(entry, completed, boundary, successor))
}

fn replay_segment_records(
    draft: &CycleProjectionDraft,
) -> CycleCatalogReadResult<Vec<ReplayedSegmentRecord<'_>>> {
    let mut before = CycleState::start();
    let mut replayed = Vec::with_capacity(draft.snapshot.records().len());
    for record in draft.snapshot.records() {
        let after = record.validate_replay(before).map_err(|error| {
            integrity(format!(
                "구간 결과를 위해 기록 {:?}를 재생할 수 없습니다: {error}",
                record.source().record_id()
            ))
        })?;
        replayed.push(ReplayedSegmentRecord {
            record,
            records: draft.snapshot.records(),
            before,
            after,
        });
        before = after;
    }
    if before != draft.snapshot.state() {
        return Err(integrity(
            "구간 결과 재생이 검증된 정식 상태와 다릅니다",
        ));
    }
    Ok(replayed)
}

fn project_segment_entry(
    replayed: &[ReplayedSegmentRecord<'_>],
    entry: &ReplayedSegmentRecord<'_>,
    incoming: Option<&CycleContinuationProjectionV1>,
) -> CycleCatalogReadResult<SegmentEntryResultV1> {
    let Some(continuation) = incoming else {
        let attempt = source_stage_attempt(entry)?;
        return Ok(SegmentEntryResultV1::available(attempt, SegmentEntryOriginV1::FreshStart));
    };
    if continuation.detection_mode() == ContinuationDetectionModeV1::LegacyDetectedOnNextSession {
        return SegmentEntryResultV1::unavailable(
            "기존 형식 계속 진행으로 정확한 대상 진입의 출처를 증명할 수 없습니다",
        )
        .map_err(report_model_error);
    }
    let (anchor, destination) = effective_continuation_destination(replayed, continuation)?;
    if anchor.record.order() != entry.record.order() {
        return Err(integrity("들어오는 계속 진행이 구간 결과 진입 행과 다릅니다"));
    }
    let Some(attempt) = destination_stage_attempt(destination) else {
        return SegmentEntryResultV1::unavailable(
            "대상 진입 재생에 미종료 단계 시도가 없습니다",
        )
        .map_err(report_model_error);
    };
    let Some(origin) = destination_entry_origin(destination) else {
        return SegmentEntryResultV1::unavailable(
            "대상 진입 전이를 정확히 분류할 수 없습니다",
        )
        .map_err(report_model_error);
    };
    Ok(SegmentEntryResultV1::available(attempt, origin))
}

fn project_local_stage8_acceptance(
    local: &[&ReplayedSegmentRecord<'_>],
) -> CycleCatalogReadResult<LocalStage8Acceptance> {
    let accepted = local
        .iter()
        .copied()
        .filter(|item| {
            matches!(
                item.record.action(),
                Some(PersistedCycleAction::Judgment(action))
                    if item.record.source().stage() == CanonicalStage::Verification
                        && action.kind() == JudgmentKind::AcceptedForReport
                        && action.next() == NextDecision::Enter(CanonicalStage::ReportClose)
            )
        })
        .collect::<Vec<_>>();
    if accepted.len() > 1 {
        return Err(integrity(
            "기준점 내 한 구간에 채택된 Stage 8 판단이 여러 개 있습니다",
        ));
    }
    let Some(accepted) = accepted.first().copied() else {
        return Ok(LocalStage8Acceptance::None);
    };
    let Some(PersistedCycleAction::Judgment(action)) = accepted.record.action() else {
        unreachable!("채택된 Stage 8 선택에는 해당 판단 동작이 필요합니다")
    };
    let attempt_sequence = action.expected_attempt_sequence();
    let mut attempt_records = Vec::new();
    for item in local
        .iter()
        .copied()
        .filter(|item| item.record.source().stage() == CanonicalStage::Verification)
    {
        if attempt_sequence_from_replay(item)? == attempt_sequence.get() {
            attempt_records.push(item.record);
        }
    }
    let has_local_injection = attempt_records
        .iter()
        .any(|record| record.source().kind() == CanonicalSourceKind::InjectionBundle);
    let has_local_return =
        attempt_records.iter().any(|record| delegated_followup::is_return(record));
    if !has_local_injection || !has_local_return {
        return Ok(LocalStage8Acceptance::Unavailable {
            reason: "채택된 Stage 8 시도에 기준점 내 완전한 주입·반환 쌍이 없습니다"
                .to_owned(),
            judgment_order: accepted.record.order(),
        });
    }
    let matrix = stage8_check_matrix(attempt_sequence, &attempt_records, &attempt_records)?;
    let Some(matrix) = matrix else {
        return Ok(LocalStage8Acceptance::Unavailable {
            reason: "채택된 Stage 8 시도에 기준점 내 정형 검사표가 없습니다".to_owned(),
            judgment_order: accepted.record.order(),
        });
    };
    if matrix.outcome() != Stage8CheckMatrixOutcome::Pass {
        return Err(integrity(
            "AcceptedForReport가 기준점 내 미통과 Stage 8 검사표와 충돌합니다",
        ));
    }
    Ok(LocalStage8Acceptance::Passed {
        attempt: SegmentStageAttemptV1::new(
            action.expected_stage(),
            action.expected_attempt_sequence(),
        ),
        judgment: super::super::report_reference(accepted.record)?,
        rationale: action.rationale().to_owned(),
    })
}

fn project_segment_completions(
    local: &[&ReplayedSegmentRecord<'_>],
    stage8: &LocalStage8Acceptance,
) -> CycleCatalogReadResult<SegmentCompletedResultV1> {
    if let LocalStage8Acceptance::Unavailable { reason, .. } = stage8 {
        return SegmentCompletedResultV1::unavailable(reason.clone()).map_err(report_model_error);
    }
    let mut completed = Vec::new();
    for item in local {
        let Some(PersistedCycleAction::Judgment(action)) = item.record.action() else {
            continue;
        };
        if !is_positive_stage_completion(action) {
            continue;
        }
        if action.expected_stage() == CanonicalStage::Verification {
            let LocalStage8Acceptance::Passed { attempt, judgment, .. } = stage8 else {
                return Err(integrity(
                    "채택된 Stage 8 완료에 정확한 해당 검사표 결과가 없습니다",
                ));
            };
            completed.push(CompletedStageAttemptV1::new(*attempt, judgment.clone()));
        } else {
            completed.push(CompletedStageAttemptV1::new(
                SegmentStageAttemptV1::new(
                    action.expected_stage(),
                    action.expected_attempt_sequence(),
                ),
                super::super::report_reference(item.record)?,
            ));
        }
    }
    SegmentCompletedResultV1::available(completed).map_err(report_model_error)
}

fn project_segment_boundary(
    cutoff: &ReplayedSegmentRecord<'_>,
    local: &[&ReplayedSegmentRecord<'_>],
    outgoing: Option<(&CycleContinuationProjectionV1, &str)>,
    exact_recovery_restart: bool,
    stage8: &LocalStage8Acceptance,
) -> CycleCatalogReadResult<SegmentBoundaryResultV1> {
    if let Some(boundary) = project_cutoff_stage8_correction_failure(cutoff, local)? {
        return Ok(boundary);
    }

    match stage8 {
        LocalStage8Acceptance::Passed { attempt, judgment, rationale }
            if judgment.record_order() == cutoff.record.order() =>
        {
            return SegmentBoundaryResultV1::available(
                SegmentBoundaryKindV1::Stage8Succeeded,
                *attempt,
                rationale,
                judgment.clone(),
            )
            .map_err(report_model_error);
        }
        LocalStage8Acceptance::Unavailable { reason, judgment_order }
            if *judgment_order == cutoff.record.order() =>
        {
            return SegmentBoundaryResultV1::unavailable(reason.clone())
                .map_err(report_model_error);
        }
        _ => {}
    }

    let boundary_judgment = local.iter().rev().find_map(|item| match item.record.action() {
        Some(PersistedCycleAction::Judgment(action)) => Some((*item, action)),
        _ => None,
    });
    let continuation_reason = outgoing.map(|(continuation, _)| continuation.reason());
    match cutoff.after.view() {
        CycleStateView::Waiting { attempt, .. } => {
            let (source, reason) = boundary_judgment.map_or(
                (cutoff.record, "정식 시도가 구간 기준점에서 대기 중입니다"),
                |(item, action)| (item.record, action.rationale()),
            );
            boundary_available(SegmentBoundaryKindV1::Waiting, attempt, reason, source)
        }
        CycleStateView::Blocked(attempt) => {
            let (kind, source, reason) = boundary_judgment.map_or(
                (
                    SegmentBoundaryKindV1::Blocked,
                    cutoff.record,
                    "정식 시도가 구간 기준점에서 계속 차단되어 있습니다",
                ),
                |(item, action)| {
                    (
                        if action.kind() == JudgmentKind::Failed {
                            SegmentBoundaryKindV1::Failed
                        } else {
                            SegmentBoundaryKindV1::Blocked
                        },
                        item.record,
                        action.rationale(),
                    )
                },
            );
            boundary_available(kind, attempt, reason, source)
        }
        CycleStateView::InterruptHandoffPending(attempt) => {
            let (source, reason) = boundary_judgment.map_or(
                (cutoff.record, "구간 기준점에서 중단 인계가 계속 대기 중입니다"),
                |(item, action)| (item.record, action.rationale()),
            );
            boundary_available(SegmentBoundaryKindV1::Interrupted, attempt, reason, source)
        }
        CycleStateView::InterruptedHandoffComplete => {
            let Some((item, action)) = boundary_judgment else {
                return SegmentBoundaryResultV1::unavailable(
                    "완료된 중단에 기준점 내 판단 시도가 없습니다",
                )
                .map_err(report_model_error);
            };
            SegmentBoundaryResultV1::available(
                SegmentBoundaryKindV1::Interrupted,
                SegmentStageAttemptV1::new(
                    action.expected_stage(),
                    action.expected_attempt_sequence(),
                ),
                action.rationale(),
                super::super::report_reference(item.record)?,
            )
            .map_err(report_model_error)
        }
        CycleStateView::Active(attempt) | CycleStateView::ReportCloseOperations(attempt) => {
            let (source, reason) = if let Some(reason) = continuation_reason {
                (cutoff.record, reason)
            } else if let Some((item, action)) = boundary_judgment {
                (item.record, action.rationale())
            } else {
                (cutoff.record, "구간 기준점에서 정식 작업이 계속 활성 상태입니다")
            };
            let kind = if matches!(cutoff.after.view(), CycleStateView::Active(_)) {
                active_segment_boundary_kind(exact_recovery_restart)
            } else {
                SegmentBoundaryKindV1::InProgress
            };
            boundary_available(kind, attempt, reason, source)
        }
        CycleStateView::FinalClose
            if boundary_judgment
                .is_some_and(|(_, action)| action.kind() == JudgmentKind::FailureTerminated) =>
        {
            let (item, action) = boundary_judgment.expect("failure terminal judgment was checked");
            SegmentBoundaryResultV1::available(
                SegmentBoundaryKindV1::Failed,
                SegmentStageAttemptV1::new(
                    action.expected_stage(),
                    action.expected_attempt_sequence(),
                ),
                action.rationale(),
                super::super::report_reference(item.record)?,
            )
            .map_err(report_model_error)
        }
        CycleStateView::FinalClose => SegmentBoundaryResultV1::unavailable(
            "구간 기준점에 보고 가능한 미종료 단계 시도가 없습니다",
        )
        .map_err(report_model_error),
        _ => SegmentBoundaryResultV1::unavailable(
            "구간 기준점 상태가 지원되는 결과 조회 범위 밖입니다",
        )
        .map_err(report_model_error),
    }
}

fn active_segment_boundary_kind(exact_recovery_restart: bool) -> SegmentBoundaryKindV1 {
    if exact_recovery_restart {
        SegmentBoundaryKindV1::Interrupted
    } else {
        SegmentBoundaryKindV1::InProgress
    }
}

fn project_cutoff_stage8_correction_failure(
    cutoff: &ReplayedSegmentRecord<'_>,
    local: &[&ReplayedSegmentRecord<'_>],
) -> CycleCatalogReadResult<Option<SegmentBoundaryResultV1>> {
    let Some(PersistedCycleAction::Judgment(action)) = cutoff.record.action() else {
        return Ok(None);
    };
    if cutoff.record.source().stage() != CanonicalStage::Verification
        || cutoff.record.source().kind() != CanonicalSourceKind::OrchestraJudgment
        || action.expected_stage() != CanonicalStage::Verification
        || !is_stage8_correction_route(action.kind(), action.next())
    {
        return Ok(None);
    }

    let attempt_sequence = action.expected_attempt_sequence();
    let mut attempt_records = Vec::new();
    for item in local
        .iter()
        .copied()
        .filter(|item| item.record.source().stage() == CanonicalStage::Verification)
    {
        if attempt_sequence_from_replay(item)? == attempt_sequence.get() {
            attempt_records.push(item.record);
        }
    }
    let injection_count = attempt_records
        .iter()
        .filter(|record| record.source().kind() == CanonicalSourceKind::InjectionBundle)
        .count();
    let return_count = usize::from(
        delegated_followup::select_result(&attempt_records)
            .map_err(|error| integrity(error.to_string()))?
            .is_some(),
    );
    if injection_count > 1 || return_count > 1 {
        let _ = stage8_check_matrix(attempt_sequence, &attempt_records, &attempt_records)?;
        return Err(integrity(
            "Stage 8 정정 근거에 정확한 주입·반환 쌍 하나가 보존되지 않았습니다",
        ));
    }
    if injection_count != 1 || return_count != 1 {
        return SegmentBoundaryResultV1::unavailable(
            "Stage 8 정정 판단에 기준점 내 완전한 주입·반환 쌍이 없습니다",
        )
        .map(Some)
        .map_err(report_model_error);
    }

    let Some(matrix) = stage8_check_matrix(attempt_sequence, &attempt_records, &attempt_records)?
    else {
        return SegmentBoundaryResultV1::unavailable(
            "Stage 8 정정 판단에 기준점 내 정형 검사표가 없습니다",
        )
        .map(Some)
        .map_err(report_model_error);
    };
    SegmentBoundaryResultV1::available(
        stage8_correction_boundary_kind(matrix.outcome())?,
        SegmentStageAttemptV1::new(action.expected_stage(), attempt_sequence),
        action.rationale(),
        super::super::report_reference(cutoff.record)?,
    ).map(Some).map_err(report_model_error)
}

fn stage8_correction_boundary_kind(outcome: Stage8CheckMatrixOutcome) -> CycleCatalogReadResult<SegmentBoundaryKindV1> {
    match outcome {
        Stage8CheckMatrixOutcome::Fail => Ok(SegmentBoundaryKindV1::Failed),
        Stage8CheckMatrixOutcome::Unrun => Ok(SegmentBoundaryKindV1::InProgress),
        Stage8CheckMatrixOutcome::Pass => Err(integrity(
            "Stage 8 정정이 기준점 내 전체 PASS 검사표와 충돌합니다",
        )),
    }
}

fn is_stage8_correction_route(kind: JudgmentKind, next: NextDecision) -> bool {
    matches!((kind, next),
        (JudgmentKind::VerificationCorrectionRequired, NextDecision::Enter(CanonicalStage::Correction))
        | (JudgmentKind::VerificationPlanRevisionRequired, NextDecision::Enter(CanonicalStage::OrchestraPlan)))
}

#[test]
fn case2_field_unrun_correction_report_does_not_invent_failure_or_success() {
    assert_eq!(stage8_correction_boundary_kind(Stage8CheckMatrixOutcome::Unrun).unwrap(), SegmentBoundaryKindV1::InProgress);
    assert_eq!(stage8_correction_boundary_kind(Stage8CheckMatrixOutcome::Fail).unwrap(), SegmentBoundaryKindV1::Failed);
    assert!(stage8_correction_boundary_kind(Stage8CheckMatrixOutcome::Pass).is_err());
    assert!(is_stage8_correction_route(JudgmentKind::VerificationPlanRevisionRequired, NextDecision::Enter(CanonicalStage::OrchestraPlan)));
    assert!(is_stage8_correction_route(JudgmentKind::VerificationCorrectionRequired, NextDecision::Enter(CanonicalStage::Correction)));
    assert!(!is_stage8_correction_route(JudgmentKind::VerificationPlanRevisionRequired, NextDecision::Enter(CanonicalStage::ImplementationPlanning)));
    assert!(!is_stage8_correction_route(JudgmentKind::AcceptedForReport, NextDecision::Enter(CanonicalStage::OrchestraPlan)));
}

fn project_segment_successor(
    replayed: &[ReplayedSegmentRecord<'_>],
    outgoing: Option<(&CycleContinuationProjectionV1, &str)>,
) -> CycleCatalogReadResult<(SegmentSuccessorResultV1, bool)> {
    let Some((continuation, segment_id)) = outgoing else {
        let unavailable = SegmentSuccessorResultV1::unavailable(
            "이 보고 기준점에 정확한 다음 구간이 표시되지 않습니다",
        )
        .map_err(report_model_error)?;
        return Ok((unavailable, false));
    };
    if continuation.detection_mode() == ContinuationDetectionModeV1::LegacyDetectedOnNextSession {
        let unavailable = SegmentSuccessorResultV1::unavailable(
            "기존 형식 계속 진행으로 정확한 다음 시도를 증명할 수 없습니다",
        )
        .map_err(report_model_error)?;
        return Ok((unavailable, false));
    }
    if continuation.destination_segment_id() != segment_id {
        return Err(integrity(
            "구간 후속 식별 정보가 계속 진행 조회 상태와 다릅니다",
        ));
    }
    let (anchor, destination) = effective_continuation_destination(replayed, continuation)?;
    let Some(attempt) = destination_stage_attempt(destination) else {
        let unavailable = SegmentSuccessorResultV1::unavailable(
            "후속 대상 재생에 미종료 단계 시도가 없습니다",
        )
        .map_err(report_model_error)?;
        return Ok((unavailable, false));
    };
    let Some(kind) = destination_successor_kind(destination) else {
        let unavailable = SegmentSuccessorResultV1::unavailable(
            "후속 대상 전이를 정확히 분류할 수 없습니다",
        )
        .map_err(report_model_error)?;
        return Ok((unavailable, false));
    };
    let exact_recovery_restart = continuation.detection_mode()
        == ContinuationDetectionModeV1::DetectedOnNextSession
        && is_exact_direct_recovery_retry(anchor, destination);
    let successor = SegmentSuccessorResultV1::available(segment_id, attempt, kind)
        .map_err(report_model_error)?;
    Ok((successor, exact_recovery_restart))
}

fn effective_continuation_destination<'slice, 'record>(
    replayed: &'slice [ReplayedSegmentRecord<'record>],
    continuation: &CycleContinuationProjectionV1,
) -> CycleCatalogReadResult<(
    &'slice ReplayedSegmentRecord<'record>,
    &'slice ReplayedSegmentRecord<'record>,
)> {
    let destination_order = NonZeroU64::new(continuation.destination_entry_anchor().cycle_order())
        .ok_or_else(|| integrity("계속 진행 대상 진입 순번이 0입니다"))?;
    let anchor_index = replayed
        .iter()
        .position(|item| item.record.order() == destination_order)
        .ok_or_else(|| integrity("계속 진행 대상 행이 정식 재생에 없습니다"))?;
    let anchor = &replayed[anchor_index];
    if continuation.destination_entry_anchor().record_id() != anchor.record.source().record_id() {
        return Err(integrity(
            "계속 진행 대상 진입 식별 정보가 정식 재생과 다릅니다",
        ));
    }
    let Some(anchor_attempt) = destination_stage_attempt(anchor) else {
        return Ok((anchor, anchor));
    };
    validate_continuation_progress(continuation, anchor_attempt)?;

    let Some(candidate) = replayed.get(anchor_index + 1) else {
        return Ok((anchor, anchor));
    };
    if !is_exact_direct_recovery_retry(anchor, candidate) {
        return Ok((anchor, anchor));
    }
    let retry_before = candidate
        .before
        .attempt()
        .map(|attempt| SegmentStageAttemptV1::new(attempt.stage(), attempt.sequence()))
        .ok_or_else(|| integrity("직접 복구 재시도에 재생 전 시도가 없습니다"))?;
    validate_continuation_progress(continuation, retry_before)?;
    Ok((anchor, candidate))
}

fn is_exact_direct_recovery_retry(
    anchor: &ReplayedSegmentRecord<'_>,
    candidate: &ReplayedSegmentRecord<'_>,
) -> bool {
    let Some(PersistedCycleAction::Judgment(action)) = candidate.record.action() else {
        return false;
    };
    let (Some(anchor_after), Some(retry_before), Some(retry_after)) =
        (anchor.after.attempt(), candidate.before.attempt(), candidate.after.attempt())
    else {
        return false;
    };
    let Some(next_sequence) = retry_before.sequence().get().checked_add(1) else {
        return false;
    };
    anchor.record.source().kind() == CanonicalSourceKind::UserBoundary
        && anchor.record.action().is_none()
        && anchor.before == anchor.after
        && anchor.record.order().get().checked_add(1) == Some(candidate.record.order().get())
        && action.next() == NextDecision::RetryCurrent
        && action.expected_stage() == retry_before.stage()
        && action.expected_attempt_sequence() == retry_before.sequence()
        && anchor_after == retry_before
        && retry_after.stage() == retry_before.stage()
        && retry_after.sequence().get() == next_sequence
        && candidate
            .record
            .source()
            .related_source_record_ids()
            .last()
            .is_some_and(|record_id| record_id == anchor.record.source().record_id())
}

fn source_stage_attempt(
    item: &ReplayedSegmentRecord<'_>,
) -> CycleCatalogReadResult<SegmentStageAttemptV1> {
    let sequence = attempt_sequence_from_replay(item)?;
    Ok(SegmentStageAttemptV1::new(
        item.record.source().stage(),
        NonZeroU64::new(sequence).ok_or_else(|| integrity("구간 진입 시도가 0입니다"))?,
    ))
}

fn destination_stage_attempt(item: &ReplayedSegmentRecord<'_>) -> Option<SegmentStageAttemptV1> {
    item.after
        .attempt()
        .map(|attempt| SegmentStageAttemptV1::new(attempt.stage(), attempt.sequence()))
}

fn destination_entry_origin(item: &ReplayedSegmentRecord<'_>) -> Option<SegmentEntryOriginV1> {
    match item.record.action() {
        Some(PersistedCycleAction::WaitResume(_)) => Some(SegmentEntryOriginV1::ResumedWait),
        Some(PersistedCycleAction::Judgment(action)) if is_correction_route(action) => {
            Some(SegmentEntryOriginV1::Correction)
        }
        _ => match (item.before.attempt(), item.after.attempt()) {
            (Some(before), Some(after))
                if before.stage() == after.stage() && after.sequence() > before.sequence() =>
            {
                Some(SegmentEntryOriginV1::Restarted)
            }
            (Some(before), Some(after)) if before.stage() != after.stage() => {
                Some(SegmentEntryOriginV1::NormalAdvance)
            }
            _ => None,
        },
    }
}

fn destination_successor_kind(item: &ReplayedSegmentRecord<'_>) -> Option<SegmentSuccessorKindV1> {
    if matches!(
        item.record.action(),
        Some(PersistedCycleAction::Judgment(action)) if is_correction_route(action)
    ) {
        return Some(SegmentSuccessorKindV1::CorrectionRoute);
    }
    match (item.before.attempt(), item.after.attempt()) {
        (Some(before), Some(after)) if before.stage() == after.stage() => {
            if before.sequence() == after.sequence() {
                Some(SegmentSuccessorKindV1::SameAttemptContinuation)
            } else {
                Some(SegmentSuccessorKindV1::SameStageRestart)
            }
        }
        (Some(_), Some(_)) => Some(SegmentSuccessorKindV1::NextStage),
        _ => None,
    }
}

fn is_correction_route(action: &ody_domain::canonical_evidence::PersistedJudgmentAction) -> bool {
    matches!(
        (action.kind(), action.next()),
        (
            JudgmentKind::CorrectionRequiresStage2,
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
    ) || is_stage8_correction_route(action.kind(), action.next())
}

fn validate_continuation_progress(
    continuation: &CycleContinuationProjectionV1,
    attempt: SegmentStageAttemptV1,
) -> CycleCatalogReadResult<()> {
    let progress = continuation.progress();
    if progress.stage().code() != attempt.stage().number()
        || progress.attempt() != attempt.attempt_sequence().get()
    {
        return Err(integrity(
            "계속 진행 상태가 대상 이전 기록의 단계 시도와 다릅니다",
        ));
    }
    Ok(())
}

fn attempt_sequence_from_replay(item: &ReplayedSegmentRecord<'_>) -> CycleCatalogReadResult<u64> {
    attempt_sequence(item.before, item.after, item.record, item.records)
}

fn boundary_available(
    kind: SegmentBoundaryKindV1,
    attempt: StageAttempt,
    reason: &str,
    source: &StoredCanonicalSource,
) -> CycleCatalogReadResult<SegmentBoundaryResultV1> {
    SegmentBoundaryResultV1::available(
        kind,
        SegmentStageAttemptV1::new(attempt.stage(), attempt.sequence()),
        reason,
        super::super::report_reference(source)?,
    )
    .map_err(report_model_error)
}

fn is_positive_stage_completion(
    action: &ody_domain::canonical_evidence::PersistedJudgmentAction,
) -> bool {
    matches!(
        (action.expected_stage(), action.kind(), action.next()),
        (
            CanonicalStage::UserRequest,
            JudgmentKind::RequestAccepted,
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        ) | (
            CanonicalStage::OrchestraPlan,
            JudgmentKind::PlanReadyForApproval,
            NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            },
        ) | (
            CanonicalStage::UserApproval,
            JudgmentKind::Approved,
            NextDecision::Enter(CanonicalStage::ImplementationPlanning),
        ) | (
            CanonicalStage::ImplementationPlanning,
            JudgmentKind::AcceptedForCodegen,
            NextDecision::Enter(CanonicalStage::Implementation),
        ) | (
            CanonicalStage::Implementation,
            JudgmentKind::AcceptedForReview,
            NextDecision::Enter(CanonicalStage::Review),
        ) | (
            CanonicalStage::Review,
            JudgmentKind::AcceptedFixList,
            NextDecision::Enter(CanonicalStage::Correction),
        ) | (
            CanonicalStage::Correction,
            JudgmentKind::AcceptedForTest,
            NextDecision::Enter(CanonicalStage::Verification),
        ) | (
            CanonicalStage::Verification,
            JudgmentKind::AcceptedForReport,
            NextDecision::Enter(CanonicalStage::ReportClose),
        )
    )
}

pub(super) struct Stage9ReporterAttemptEvidence {
    pub(super) logical_cycle_id: String,
    pub(super) report_input_key: String,
    pub(super) stage: ReportableStageV1,
    pub(super) attempt_sequence: NonZeroU64,
    pub(super) source_evidence: Vec<ReportEvidence>,
    pub(super) followup_history: Vec<ReportEvidence>,
    pub(super) delegated_instruction_exact_prompt: Option<String>,
    pub(super) orchestration_exchange: Option<OrchestrationExchange>,
    pub(super) orchestra_decision: Option<OrchestraDecisionV1>,
    pub(super) orchestra_decisions: Vec<OrchestraDecisionV1>,
    pub(super) authority: Option<AttemptAuthorityV1>,
    pub(super) delegated_instruction: Option<DelegatedInstructionAvailabilityV1>,
    pub(super) code_change_set: Option<StageCodeChangeSetV1>,
    pub(super) review_finding_set: Option<StageReviewFindingSetV1>,
    pub(super) stage8_check_matrix: Option<Stage8CheckMatrix>,
}

#[derive(Debug, Clone)]
pub(super) struct ProjectionSegmentRange {
    report_input_key: String,
    start_order: NonZeroU64,
    end_order: NonZeroU64,
}

impl ProjectionSegmentRange {
    pub(super) fn new(
        report_input_key: String,
        start_order: NonZeroU64,
        end_order: NonZeroU64,
    ) -> Self {
        Self { report_input_key, start_order, end_order }
    }

    fn contains(&self, order: NonZeroU64) -> bool {
        order >= self.start_order && order <= self.end_order
    }
}

struct AttemptAuthorityEntry<'a> {
    full_lineage: Vec<&'a StoredCanonicalSource>,
    authority: AttemptAuthorityV1,
    include_code_change_set: bool,
    include_review_finding_set: bool,
}

pub(super) struct AttemptAuthorityIndex<'a> {
    entries: BTreeMap<(u8, u64), AttemptAuthorityEntry<'a>>,
}

impl<'a> AttemptAuthorityIndex<'a> {
    pub(super) fn build(
        draft: &'a CycleProjectionDraft,
        logical_cycle_id: &str,
        ranges: &[ProjectionSegmentRange],
    ) -> CycleCatalogReadResult<Self> {
        if ranges.is_empty() {
            return Err(integrity("시도 권한 색인에는 구간 범위가 하나 이상 필요합니다"));
        }
        let mut replay_state = CycleState::start();
        let mut grouped = BTreeMap::<
            (u8, u64),
            (Vec<&StoredCanonicalSource>, Vec<String>, BTreeMap<String, Vec<String>>),
        >::new();
        for record in draft.snapshot.records() {
            let next_state = record.validate_replay(replay_state).map_err(|error| {
                integrity(format!(
                    "시도 권한 색인을 위해 기록 {:?}를 재생할 수 없습니다: {error}",
                    record.source().record_id()
                ))
            })?;
            if record.source().stage().number() <= CanonicalStage::Verification.number() {
                let memberships = ranges
                    .iter()
                    .filter(|range| range.contains(record.order()))
                    .map(|range| range.report_input_key.clone())
                    .collect::<Vec<_>>();
                if !memberships.is_empty() {
                    let sequence = attempt_sequence(
                        replay_state,
                        next_state,
                        record,
                        draft.snapshot.records(),
                    )?;
                    let key = (record.source().stage().number(), sequence);
                    let entry = grouped.entry(key).or_default();
                    entry.0.push(record);
                    for membership in &memberships {
                        if !entry.1.contains(membership) {
                            entry.1.push(membership.clone());
                        }
                    }
                    entry.2.insert(record.source().record_id().to_owned(), memberships);
                }
            }
            replay_state = next_state;
        }
        if replay_state != draft.snapshot.state() {
            return Err(integrity(
                "시도 권한 색인 재생이 정식 상태와 다릅니다",
            ));
        }

        let mut entries = BTreeMap::new();
        for ((stage_code, attempt_sequence), (full_lineage, fragments, memberships)) in grouped {
            let authority_record = full_lineage
                .iter()
                .rev()
                .copied()
                .find(|record| matches!(record.action(), Some(PersistedCycleAction::Judgment(_))))
                .or_else(|| full_lineage.last().copied())
                .ok_or_else(|| integrity("시도 권한 계보가 비어 있습니다"))?;
            let owners = memberships
                .get(authority_record.source().record_id())
                .ok_or_else(|| integrity("시도 권한 기록에 보고 입력 소유자가 없습니다"))?;
            let [owner_report_input_key] = owners.as_slice() else {
                return Err(integrity(
                    "시도 권한 기록이 보고 입력 조각 0개 또는 여러 개에 속합니다",
                ));
            };
            let stage = ReportableStageV1::try_from_code(stage_code).map_err(|_| {
                integrity("시도 권한 단계가 Stage 1부터 Stage 8까지의 범위 밖입니다")
            })?;
            let attempt_sequence = NonZeroU64::new(attempt_sequence)
                .ok_or_else(|| integrity("시도 권한 순번이 0입니다"))?;
            let authority = AttemptAuthorityV1::new(
                logical_cycle_id,
                stage,
                attempt_sequence,
                owner_report_input_key.clone(),
                fragments,
                super::super::report_reference(authority_record)?,
            )
            .map_err(report_model_error)?;
            entries.insert(
                (stage_code, attempt_sequence.get()),
                AttemptAuthorityEntry {
                    full_lineage,
                    authority,
                    include_code_change_set: false,
                    include_review_finding_set: false,
                },
            );
        }
        select_typed_evidence(&mut entries)?;
        Ok(Self { entries })
    }

    fn entry(
        &self,
        stage: ReportableStageV1,
        attempt_sequence: NonZeroU64,
    ) -> CycleCatalogReadResult<&AttemptAuthorityEntry<'a>> {
        self.entries
            .get(&(stage.code(), attempt_sequence.get()))
            .ok_or_else(|| integrity("공유 권한 색인에 시도가 없습니다"))
    }

    fn fragment_role(
        &self,
        stage: ReportableStageV1,
        attempt_sequence: NonZeroU64,
        report_input_key: &str,
    ) -> CycleCatalogReadResult<AttemptFragmentRoleV1> {
        let entry = self.entry(stage, attempt_sequence)?;
        if entry.authority.owner_report_input_key() == report_input_key {
            return Ok(AttemptFragmentRoleV1::Authority(entry.authority.clone()));
        }
        if !entry.authority.lineage_report_input_keys().iter().any(|key| key == report_input_key) {
            return Err(integrity(
                "시도 권한 계보에 보고 입력 조각이 없습니다",
            ));
        }
        AttemptFragmentRoleV1::covered_by(
            entry.authority.owner_report_input_key(),
            entry.authority.authority_record().clone(),
        )
        .map_err(report_model_error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TypedEvidenceDisposition {
    Accepted,
    Retry,
    Other,
}

fn typed_evidence_disposition(
    stage: ReportableStageV1,
    full_lineage: &[&StoredCanonicalSource],
) -> TypedEvidenceDisposition {
    let Some(action) = full_lineage.iter().rev().find_map(|record| match record.action() {
        Some(PersistedCycleAction::Judgment(action)) => Some(action),
        _ => None,
    }) else {
        return TypedEvidenceDisposition::Other;
    };
    if matches!(
        (stage, action.kind(), action.next()),
        (
            ReportableStageV1::Stage5,
            JudgmentKind::AcceptedForReview,
            ody_domain::canonical_cycle::NextDecision::Enter(CanonicalStage::Review)
        ) | (
            ReportableStageV1::Stage6,
            JudgmentKind::AcceptedFixList,
            ody_domain::canonical_cycle::NextDecision::Enter(CanonicalStage::Correction)
        ) | (
            ReportableStageV1::Stage7,
            JudgmentKind::AcceptedForTest,
            ody_domain::canonical_cycle::NextDecision::Enter(CanonicalStage::Verification)
        )
    ) {
        TypedEvidenceDisposition::Accepted
    } else if matches!(
        (stage, action.kind(), action.next()),
        (
            ReportableStageV1::Stage5,
            JudgmentKind::RetryCodegen,
            ody_domain::canonical_cycle::NextDecision::RetryCurrent
        ) | (
            ReportableStageV1::Stage6,
            JudgmentKind::RetryReview,
            ody_domain::canonical_cycle::NextDecision::RetryCurrent
        ) | (
            ReportableStageV1::Stage7,
            JudgmentKind::RetryCorrection,
            ody_domain::canonical_cycle::NextDecision::RetryCurrent
        )
    ) {
        TypedEvidenceDisposition::Retry
    } else {
        TypedEvidenceDisposition::Other
    }
}

fn validate_exact_agent_return_source(
    full_lineage: &[&StoredCanonicalSource],
    source_reference: &ReportEvidenceReference,
) -> CycleCatalogReadResult<()> {
    let mut exact_returns = full_lineage.iter().copied().filter(|record| {
        delegated_followup::is_return(record)
            && record.order() == source_reference.record_order()
            && record.source().record_id() == source_reference.record_id()
            && record.source().source_ref() == source_reference.source_ref()
            && record.source().payload_hash() == source_reference.payload_hash()
    });
    let Some(_) = exact_returns.next() else {
        return Err(integrity("정형 근거 원문이 정식 AgentReturn으로 연결되지 않습니다"));
    };
    if exact_returns.next().is_some() {
        return Err(integrity(
            "정형 근거 원문이 여러 정식 AgentReturn 기록으로 연결됩니다",
        ));
    }
    Ok(())
}

fn select_typed_evidence(
    entries: &mut BTreeMap<(u8, u64), AttemptAuthorityEntry<'_>>,
) -> CycleCatalogReadResult<()> {
    for entry in entries.values_mut() {
        let stage = entry.authority.stage();
        if typed_evidence_disposition(stage, &entry.full_lineage) == TypedEvidenceDisposition::Other
        {
            continue;
        }
        let typed =
            typed_owner_evidence(stage, entry.authority.attempt_sequence(), &entry.full_lineage)?;
        if let Some(changes) = typed.code_change_set {
            validate_exact_agent_return_source(&entry.full_lineage, changes.source_reference())?;
            entry.include_code_change_set = true;
        }
        if let Some(review) = typed.review_finding_set {
            validate_exact_agent_return_source(&entry.full_lineage, review.source_reference())?;
            entry.include_review_finding_set = true;
        }
    }
    Ok(())
}

struct GroupedRange<'a> {
    grouped: BTreeMap<u8, BTreeMap<u64, Vec<&'a StoredCanonicalSource>>>,
    stage8_lineage: BTreeMap<u64, Vec<&'a StoredCanonicalSource>>,
    selected: Vec<&'a StoredCanonicalSource>,
}

pub(super) fn project_range_versioned(
    draft: &CycleProjectionDraft,
    start_order: NonZeroU64,
    end_order: NonZeroU64,
    logical_cycle_id: &str,
    report_input_key: &str,
    reporter_contract_version: Stage9ReporterContractVersion,
    presentation_cutoff: Option<u64>,
    authority_index: Option<&AttemptAuthorityIndex<'_>>,
    developer_presentations: &mut VecDeque<Stage9DeveloperPresentationEntryInputV1>,
) -> CycleCatalogReadResult<(Vec<StageTimelineV2>, Vec<EvidenceDisclosure>, DeveloperOverview)> {
    let GroupedRange { grouped, stage8_lineage, selected } =
        group_range(draft, start_order, end_order)?;

    let mut timelines = Vec::new();
    let mut disclosures = Vec::new();
    for (stage_code, grouped_attempts) in grouped {
        let stage = ReportableStageV1::try_from_code(stage_code)
            .map_err(|_| integrity("보고 가능한 단계 코드가 올바르지 않습니다"))?;
        let mut attempts = Vec::new();
        for (attempt_sequence, records) in grouped_attempts {
            let attempt_sequence = NonZeroU64::new(attempt_sequence)
                .ok_or_else(|| integrity("시도 순번이 0입니다"))?;
            let canonical_stage = records[0].source().stage();
            let authority_entry = if reporter_contract_version.uses_authority_owner() {
                Some(
                    authority_index
                        .ok_or_else(|| integrity("V2 보고 조회 상태에 권한 색인이 없습니다"))?
                        .entry(stage, attempt_sequence)?,
                )
            } else {
                None
            };
            let fragment_role =
                authority_entry
                    .map(|_| {
                        authority_index
                            .expect("V2 권한 항목에는 해당 색인이 필요합니다")
                            .fragment_role(stage, attempt_sequence, report_input_key)
                    })
                    .transpose()?;
            let is_owner =
                matches!(fragment_role.as_ref(), Some(AttemptFragmentRoleV1::Authority(_)));
            let projection_records = authority_entry
                .filter(|_| is_owner)
                .map_or(records.as_slice(), |entry| entry.full_lineage.as_slice());
            let (evidence, exchange, attempt_lineage) = attempt_source_projection(
                canonical_stage,
                attempt_sequence,
                projection_records,
                &stage8_lineage,
                reporter_contract_version.uses_authority_owner() && is_owner,
                draft.evidence_payload_filter,
                draft.snapshot.records(),
            )?;
            let attempt_disclosures = project_attempt_disclosures(&records)?;
            disclosures.extend(attempt_disclosures.iter().cloned());
            let developer_presentation = if matches!(
                fragment_role.as_ref(),
                Some(AttemptFragmentRoleV1::CoveredBy { .. })
            ) {
                None
            } else {
                // Later observations remain visible in the timeline, but were not reporter input.
                let presentation_evidence = evidence
                    .iter()
                    .filter(|evidence| {
                        presentation_cutoff.is_none_or(|cutoff| {
                            evidence
                                .reference()
                                .is_none_or(|reference| reference.record_order().get() <= cutoff)
                        })
                    })
                    .cloned()
                    .collect();
                bind_developer_presentation(
                    stage,
                    logical_cycle_id,
                    report_input_key,
                    attempt_sequence,
                    presentation_evidence,
                    developer_presentations,
                )?
            };
            let mut attempt = AttemptTimeline::new(
                attempt_sequence,
                evidence,
                exchange,
                developer_presentation,
                attempt_disclosures,
            )
            .map_err(report_model_error)?;
            if reporter_contract_version.uses_authority_owner() && is_owner {
                let mut typed = typed_owner_evidence(stage, attempt_sequence, projection_records)?;
                let authority_entry = authority_entry
                    .expect("V2 정형 소유자에는 항상 공유 권한 항목 하나가 있습니다");
                if !authority_entry.include_code_change_set {
                    typed.code_change_set = None;
                }
                if !authority_entry.include_review_finding_set {
                    typed.review_finding_set = None;
                }
                if let Some(instruction) = typed.delegated_instruction {
                    attempt = attempt.with_delegated_instruction(instruction);
                }
                if let Some(code_change_set) = typed.code_change_set {
                    attempt = attempt.with_code_change_set(code_change_set);
                }
                if let Some(review_finding_set) = typed.review_finding_set {
                    attempt = attempt.with_review_finding_set(review_finding_set);
                }
            }
            if !matches!(fragment_role.as_ref(), Some(AttemptFragmentRoleV1::CoveredBy { .. })) {
                let (decisions, selected) = project_orchestra_decisions(projection_records)?;
                attempt = attempt
                    .with_orchestra_decisions(decisions, selected)
                    .map_err(report_model_error)?;
            }
            if let Some(fragment_role) = fragment_role {
                attempt = attempt.with_fragment_role(fragment_role);
            }
            if canonical_stage == CanonicalStage::Verification
                && (reporter_contract_version == Stage9ReporterContractVersion::V1 || is_owner)
                && let Some(matrix) =
                    stage8_check_matrix(attempt_sequence, projection_records, attempt_lineage)?
            {
                attempt = attempt.with_stage8_check_matrix(matrix);
            }
            attempts.push(attempt);
        }
        timelines.push(StageTimelineV2::new(stage, attempts).map_err(report_model_error)?);
    }
    let overview = developer_overview(&timelines, &selected)?;
    Ok((timelines, disclosures, overview))
}

pub(super) fn stage9_reporter_attempts(
    draft: &CycleProjectionDraft,
    start_order: NonZeroU64,
    end_order: NonZeroU64,
    logical_cycle_id: &str,
    report_input_key: &str,
    reporter_contract_version: Stage9ReporterContractVersion,
    authority_index: Option<&AttemptAuthorityIndex<'_>>,
) -> CycleCatalogReadResult<Vec<Stage9ReporterAttemptEvidence>> {
    let GroupedRange { grouped, stage8_lineage, .. } = group_range(draft, start_order, end_order)?;
    let mut attempts = Vec::new();
    for (stage_code, grouped_attempts) in grouped {
        let stage = ReportableStageV1::try_from_code(stage_code)
            .map_err(|_| integrity("보고 가능한 단계 코드가 올바르지 않습니다"))?;
        if stage == ReportableStageV1::Stage9 {
            return Err(integrity(
                "보고 담당 이전의 Stage 9 근거 묶음에 Stage 9 근거가 있습니다",
            ));
        }
        for (attempt_sequence, records) in grouped_attempts {
            let attempt_sequence = NonZeroU64::new(attempt_sequence)
                .ok_or_else(|| integrity("시도 순번이 0입니다"))?;
            let authority_entry = if reporter_contract_version.uses_authority_owner() {
                Some(
                    authority_index
                        .ok_or_else(|| {
                            integrity("V2 보고 담당 조회 상태에 권한 색인이 없습니다")
                        })?
                        .entry(stage, attempt_sequence)?,
                )
            } else {
                None
            };
            if authority_entry
                .is_some_and(|entry| entry.authority.owner_report_input_key() != report_input_key)
            {
                continue;
            }
            let records =
                authority_entry.map_or(records.as_slice(), |entry| entry.full_lineage.as_slice());
            let canonical_stage = records[0].source().stage();
            let (source_evidence, orchestration_exchange, attempt_lineage) =
                attempt_source_projection(
                    canonical_stage,
                    attempt_sequence,
                    records,
                    &stage8_lineage,
                    reporter_contract_version.uses_authority_owner(),
                    draft.evidence_payload_filter,
                    draft.snapshot.records(),
                )?;
            let delegated_instruction_exact_prompt =
                ody_application::services::delegated_lifecycle_service::initial_review::select_injection(attempt_lineage)
                    .map_err(|error| integrity(error.to_string()))?
                    .map(|record| {
                        let injection = CompleteDelegatedInjection::decode(
                            record.source().payload(),
                        )
                        .map_err(|error| {
                            integrity(format!("위임 지시를 해독할 수 없습니다: {error}"))
                        })?;
                        String::from_utf8(injection.exact_prompt().to_vec()).map_err(|_| {
                            integrity("위임 지시의 정확한 지시문이 올바른 UTF-8이 아닙니다")
                        })
                    })
                    .transpose()?;
            let (orchestra_decisions, orchestra_decision) = project_orchestra_decisions(records)?;
            let mut typed = if reporter_contract_version.uses_authority_owner() {
                typed_owner_evidence(stage, attempt_sequence, records)?
            } else {
                TypedOwnerEvidence::default()
            };
            if let Some(authority_entry) = authority_entry {
                if !authority_entry.include_code_change_set {
                    typed.code_change_set = None;
                }
                if !authority_entry.include_review_finding_set {
                    typed.review_finding_set = None;
                }
            }
            let stage8_check_matrix = if reporter_contract_version.uses_authority_owner()
                && canonical_stage == CanonicalStage::Verification
            {
                stage8_check_matrix(attempt_sequence, records, attempt_lineage)?
            } else {
                None
            };
            attempts.push(Stage9ReporterAttemptEvidence {
                logical_cycle_id: logical_cycle_id.to_owned(),
                report_input_key: report_input_key.to_owned(),
                stage,
                attempt_sequence,
                source_evidence,
                followup_history: records
                    .iter()
                    .map(|record| {
                        if delegated_followup::decode(record)
                            .map_err(|e| integrity(e.to_string()))?
                            .is_some()
                        {
                            super::super::advanced_record_evidence(
                                record,
                                draft.evidence_payload_filter,
                                draft.snapshot.records(),
                            )
                            .map(Some)
                        } else {
                            super::super::recovery_record_evidence(record, draft.snapshot.records())
                        }
                    })
                    .filter_map(Result::transpose)
                    .collect::<Result<Vec<_>, _>>()?,
                delegated_instruction_exact_prompt,
                orchestration_exchange,
                orchestra_decision,
                orchestra_decisions,
                authority: authority_entry.map(|entry| entry.authority.clone()),
                delegated_instruction: typed.delegated_instruction,
                code_change_set: typed.code_change_set,
                review_finding_set: typed.review_finding_set,
                stage8_check_matrix,
            });
        }
    }
    Ok(attempts)
}

fn group_range(
    draft: &CycleProjectionDraft,
    start_order: NonZeroU64,
    end_order: NonZeroU64,
) -> CycleCatalogReadResult<GroupedRange<'_>> {
    if start_order > end_order {
        return Err(integrity("보고 구간이 기준점 뒤에서 시작합니다"));
    }
    let mut replay_state = CycleState::start();
    let mut grouped: BTreeMap<u8, BTreeMap<u64, Vec<&StoredCanonicalSource>>> = BTreeMap::new();
    let mut stage8_lineage = BTreeMap::<u64, Vec<&StoredCanonicalSource>>::new();
    let mut selected = Vec::new();
    let mut has_start = false;
    let mut has_end = false;
    let mut report_only = true;
    for record in draft.snapshot.records() {
        let next_state = record.validate_replay(replay_state).map_err(|error| {
            integrity(format!(
                "Stage 9 계층을 위해 기록 {:?}를 재생할 수 없습니다: {error}",
                record.source().record_id()
            ))
        })?;
        let needs_attempt = record.source().stage() == CanonicalStage::Verification
            || (record.order() >= start_order && record.order() <= end_order);
        let attempt = needs_attempt
            .then(|| attempt_sequence(replay_state, next_state, record, draft.snapshot.records()))
            .transpose()?;
        if record.source().stage() == CanonicalStage::Verification {
            let attempt = attempt.expect("Stage 8 기록에는 항상 시도 순번이 필요합니다");
            stage8_lineage.entry(attempt).or_default().push(record);
        }
        if record.order() >= start_order && record.order() <= end_order {
            has_start |= record.order() == start_order;
            has_end |= record.order() == end_order;
            report_only &= record.source().stage() == CanonicalStage::ReportClose
                && replay_state
                    .attempt()
                    .is_some_and(|attempt| attempt.stage() == CanonicalStage::ReportClose);
        }
        if record.order() >= start_order
            && record.order() <= end_order
            && record.source().stage().number() <= CanonicalStage::Verification.number()
        {
            let stage = ReportableStageV1::try_from_code(record.source().stage().number())
                .map_err(|_| integrity("Stage 1부터 Stage 8까지 중 알 수 없는 값이 나타났습니다"))?;
            let attempt = attempt.expect("선택된 기록에는 항상 시도 순번이 필요합니다");
            grouped.entry(stage.code()).or_default().entry(attempt).or_default().push(record);
            selected.push(record);
        }
        replay_state = next_state;
    }
    if replay_state != draft.snapshot.state() {
        return Err(integrity("계층 재생이 검증된 정식 상태와 다릅니다"));
    }
    if selected.is_empty() && !(has_start && has_end && report_only) {
        return Err(integrity("보고 구간에 Stage 1부터 Stage 8까지의 행이 없습니다"));
    }
    Ok(GroupedRange { grouped, stage8_lineage, selected })
}

fn attempt_source_projection<'a>(
    canonical_stage: CanonicalStage,
    attempt_sequence: NonZeroU64,
    records: &'a [&'a StoredCanonicalSource],
    stage8_lineage: &'a BTreeMap<u64, Vec<&'a StoredCanonicalSource>>,
    use_complete_stage8_records: bool,
    filter: super::super::EvidencePayloadFilter,
    all_records: &[StoredCanonicalSource],
) -> CycleCatalogReadResult<(
    Vec<ReportEvidence>,
    Option<OrchestrationExchange>,
    &'a [&'a StoredCanonicalSource],
)> {
    let evidence = records
        .iter()
        .map(|record| human_stage_evidence(record, filter, all_records))
        .collect::<Result<Vec<_>, _>>()?;
    let attempt_lineage =
        if canonical_stage == CanonicalStage::Verification && !use_complete_stage8_records {
            stage8_lineage.get(&attempt_sequence.get()).map_or(records, Vec::as_slice)
        } else {
            records
        };
    let exchange = is_delegated_stage(canonical_stage)
        .then(|| project_exchange_with_lineage(records, attempt_lineage))
        .transpose()?;
    Ok((evidence, exchange, attempt_lineage))
}

#[derive(Default)]
struct TypedOwnerEvidence {
    delegated_instruction: Option<DelegatedInstructionAvailabilityV1>,
    code_change_set: Option<StageCodeChangeSetV1>,
    review_finding_set: Option<StageReviewFindingSetV1>,
}

fn typed_owner_evidence(
    stage: ReportableStageV1,
    attempt_sequence: NonZeroU64,
    full_lineage: &[&StoredCanonicalSource],
) -> CycleCatalogReadResult<TypedOwnerEvidence> {
    if !(4..=8).contains(&stage.code()) {
        return Ok(TypedOwnerEvidence::default());
    }
    let selected_injection =
        ody_application::services::delegated_lifecycle_service::initial_review::select_injection(
            full_lineage,
        )
        .map_err(|error| integrity(error.to_string()))?;
    let returns = delegated_followup::select_result(full_lineage)
        .map_err(|error| integrity(error.to_string()))?
        .into_iter()
        .collect::<Vec<_>>();
    if returns.len() > 1 {
        return Err(integrity(
            "하나의 위임 시도에 주입 또는 반환 기록이 중복됐습니다",
        ));
    }
    let Some(injection_record) = selected_injection else {
        if !returns.is_empty() {
            return Err(integrity("위임 반환에 연관된 주입이 없습니다"));
        }
        return Ok(TypedOwnerEvidence {
            delegated_instruction: Some(
                DelegatedInstructionAvailabilityV1::unavailable(
                    DevelopmentEvidenceUnavailableOriginV1::Missing,
                    "위임 주입이 관측되지 않았습니다",
                )
                .map_err(report_model_error)?,
            ),
            ..TypedOwnerEvidence::default()
        });
    };
    let injection = match CompleteDelegatedInjection::decode(injection_record.source().payload()) {
        Ok(injection) => injection,
        Err(_) => {
            return Ok(TypedOwnerEvidence {
                delegated_instruction: Some(
                    DelegatedInstructionAvailabilityV1::unavailable(
                        DevelopmentEvidenceUnavailableOriginV1::Malformed,
                        "위임 주입을 정확히 해독하지 못했습니다",
                    )
                    .map_err(report_model_error)?,
                ),
                ..TypedOwnerEvidence::default()
            });
        }
    };
    if injection.attempt().stage().number() != stage.code()
        || injection.attempt().sequence() != attempt_sequence
    {
        return Err(integrity("위임 주입이 다른 단계 또는 시도에 속합니다"));
    }
    let delegated_instruction = DelegatedInstructionAvailabilityV1::Available(
        DelegatedInstructionV1::new(
            injection.target_role(),
            injection.purpose(),
            injection.work_information(),
            injection.approved_scope(),
            injection.success_criteria(),
            injection.stop_criteria(),
            super::super::report_reference(injection_record)?,
        )
        .map_err(report_model_error)?,
    );
    let Some(return_record) = returns.first().copied() else {
        return Ok(TypedOwnerEvidence {
            delegated_instruction: Some(delegated_instruction),
            ..TypedOwnerEvidence::default()
        });
    };
    let [return_injection_id, _binding_id] = return_record.source().related_source_record_ids()
    else {
        return Err(integrity("위임 반환에 정확한 주입과 연결 계보가 없습니다"));
    };
    if return_injection_id != injection_record.source().record_id()
        || return_record.source().stage().number() != stage.code()
    {
        return Err(integrity(
            "위임 정형 근거 반환이 이 정확한 시도 주입과 연관되지 않습니다",
        ));
    }
    let source_reference = super::super::report_reference(return_record)?;
    let disposition = typed_evidence_disposition(stage, full_lineage);
    let mut typed = TypedOwnerEvidence {
        delegated_instruction: Some(delegated_instruction),
        ..TypedOwnerEvidence::default()
    };
    match stage {
        ReportableStageV1::Stage5 | ReportableStageV1::Stage7 if injection.declares_stage_code_change_set_contract() => {
            typed.code_change_set = retain_decoded_typed_evidence(
                ody_application::services::code_change_evidence::decode_return(
                    &injection, full_lineage, return_record.source().payload(), source_reference),
                disposition, "저장된 코드 변경")?;
        }
        ReportableStageV1::Stage6 if injection.declares_stage_review_finding_set_contract() => {
            typed.review_finding_set = retain_decoded_typed_evidence(
                decode_stage_review_finding_set_v1(
                    Some(return_record.source().payload()),
                    &injection.delegated_return_correlation_line(),
                    source_reference,
                ),
                disposition,
                "Stage 6 review",
            )?;
        }
        _ => {}
    }
    Ok(typed)
}

fn retain_decoded_typed_evidence<T, E: std::fmt::Display>(
    decoded: Result<T, E>,
    disposition: TypedEvidenceDisposition,
    family: &'static str,
) -> CycleCatalogReadResult<Option<T>> {
    match decoded {
        Ok(value) => Ok(Some(value)),
        Err(_) if disposition == TypedEvidenceDisposition::Retry => Ok(None),
        Err(error) => Err(integrity(format!(
            "채택된 또는 재시도가 아닌 {family} 근거를 해독할 수 없습니다: {error}"
        ))),
    }
}

struct CanonicalAttemptSource<'a> {
    stage: u8,
    attempt_sequence: u64,
    record: &'a StoredCanonicalSource,
}

impl super::FrozenStage9ReporterInput {
    pub(in crate::project_cycle_catalog_reader) fn project_presentation_label(
        &self,
        draft: &CycleProjectionDraft,
        developer_presentations: Stage9DeveloperPresentationSequenceV1,
    ) -> CycleCatalogReadResult<Option<String>> {
        if !self.reporter_contract_version().uses_authority_owner() {
            return Ok(None);
        }
        let packet: serde_json::Value =
            serde_json::from_str(self.serialized_handoff()).map_err(|error| {
                integrity(format!("확정된 V2 보고 담당 입력을 해독할 수 없습니다: {error}"))
            })?;
        if packet.get("format_identifier").and_then(serde_json::Value::as_str)
            != Some(self.format_identifier())
            || packet.get("triggering_logical_cycle_id").and_then(serde_json::Value::as_str)
                != Some(draft.cycle_id.as_str())
        {
            return Err(integrity(
                "확정된 V2 보고 담당 입력이 해당 싸이클 연결과 다릅니다",
            ));
        }
        let attempts = packet
            .get("attempts")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| integrity("확정된 V2 보고 담당 입력에 시도 배열이 없습니다"))?;
        let entries = developer_presentations.into_entries();
        if attempts.is_empty() || attempts.len() != entries.len() {
            return Err(integrity(
                "채택된 V2 보고 담당 출력 개수가 확정된 시도 개수와 다릅니다",
            ));
        }

        let canonical_sources = canonical_reportable_attempt_sources(draft)?;
        let mut composite_keys = BTreeSet::new();
        let mut source_record_ids = BTreeSet::new();
        let mut bound_records = Vec::with_capacity(attempts.len());
        for (attempt, entry) in attempts.iter().zip(&entries) {
            bound_records.push(validate_frozen_attempt(
                &draft.cycle_id,
                self.reporter_contract_version(),
                attempt,
                entry,
                &canonical_sources,
                &mut composite_keys,
                &mut source_record_ids,
            )?);
        }

        let first_user_boundary = draft
            .snapshot
            .records()
            .iter()
            .find(|record| {
                record.source().stage() == CanonicalStage::UserRequest
                    && record.source().kind() == CanonicalSourceKind::UserBoundary
            })
            .ok_or_else(|| {
                integrity("채택된 V2 보고 담당 연결에 첫 Stage 1 UserBoundary가 없습니다")
            })?;
        let selected = bound_records
            .iter()
            .enumerate()
            .filter(|(_, records)| {
                records.iter().any(|record| {
                    record.source().record_id() == first_user_boundary.source().record_id()
                })
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        let [selected_index] = selected.as_slice() else {
            return Err(integrity(
                "확정된 V2 보고 담당 입력은 첫 UserBoundary를 정확히 하나의 시도에 연결해야 합니다",
            ));
        };
        let selected_attempt = &attempts[*selected_index];
        let report_input_key = selected_attempt
            .get("report_input_key")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| integrity("선택된 V2 Stage 1 시도에 보고 입력 키가 없습니다"))?
            .to_owned();
        let sequence = selected_attempt
            .get("attempt_sequence")
            .and_then(serde_json::Value::as_u64)
            .and_then(NonZeroU64::new)
            .ok_or_else(|| integrity("선택된 V2 Stage 1 시도 순번이 올바르지 않습니다"))?;
        if selected_attempt.get("stage").and_then(serde_json::Value::as_u64) != Some(1) {
            return Err(integrity("첫 UserBoundary 설명을 Stage 1이 소유하지 않습니다"));
        }
        let source_evidence = bound_records[*selected_index]
            .iter()
            .map(|record| {
                human_stage_evidence(
                    record,
                    draft.evidence_payload_filter,
                    draft.snapshot.records(),
                )
            })
            .collect::<CycleCatalogReadResult<Vec<_>>>()?;
        let entry = entries
            .into_iter()
            .nth(*selected_index)
            .expect("검증된 설명 개수에 선택된 항목이 포함됩니다");
        let presentation = bind_developer_presentation_entry(
            ReportableStageV1::Stage1,
            &draft.cycle_id,
            &report_input_key,
            sequence,
            source_evidence,
            entry,
        )?;
        if presentation
            .source_evidence()
            .iter()
            .filter(|evidence| {
                evidence.reference().is_some_and(|reference| {
                    reference.record_id() == first_user_boundary.source().record_id()
                })
            })
            .count()
            != 1
        {
            return Err(integrity(
                "선택된 Stage 1 설명이 첫 UserBoundary를 정확히 한 번 연결하지 않습니다",
            ));
        }
        Ok(presentation.one_line_summary_ko().map(str::to_owned))
    }
}

fn canonical_reportable_attempt_sources<'a>(
    draft: &'a CycleProjectionDraft,
) -> CycleCatalogReadResult<BTreeMap<&'a str, CanonicalAttemptSource<'a>>> {
    let mut replay_state = CycleState::start();
    let mut sources = BTreeMap::new();
    for record in draft.snapshot.records() {
        let next_state = record.validate_replay(replay_state).map_err(|error| {
            integrity(format!(
                "확정된 V2 원문 연결을 위해 기록 {:?}를 재생할 수 없습니다: {error}",
                record.source().record_id()
            ))
        })?;
        if record.source().stage().number() <= CanonicalStage::Verification.number() {
            let sequence =
                attempt_sequence(replay_state, next_state, record, draft.snapshot.records())?;
            if sources
                .insert(
                    record.source().record_id(),
                    CanonicalAttemptSource {
                        stage: record.source().stage().number(),
                        attempt_sequence: sequence,
                        record,
                    },
                )
                .is_some()
            {
                return Err(integrity("보고 가능한 정식 원문 식별 정보가 중복됐습니다"));
            }
        }
        replay_state = next_state;
    }
    if replay_state != draft.snapshot.state() {
        return Err(integrity("확정된 V2 원문 재생이 정식 상태와 다릅니다"));
    }
    Ok(sources)
}

fn validate_frozen_attempt<'a>(
    canonical_cycle_id: &str,
    reporter_contract_version: Stage9ReporterContractVersion,
    attempt: &serde_json::Value,
    entry: &Stage9DeveloperPresentationEntryInputV1,
    canonical_sources: &BTreeMap<&str, CanonicalAttemptSource<'a>>,
    composite_keys: &mut BTreeSet<(String, String, u64, u64)>,
    all_source_record_ids: &mut BTreeSet<String>,
) -> CycleCatalogReadResult<Vec<&'a StoredCanonicalSource>> {
    let logical_cycle_id = attempt
        .get("logical_cycle_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| integrity("확정된 V2 시도에 논리 싸이클이 없습니다"))?;
    let report_input_key = attempt
        .get("report_input_key")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| integrity("확정된 V2 시도에 보고 입력 키가 없습니다"))?;
    let stage = attempt
        .get("stage")
        .and_then(serde_json::Value::as_u64)
        .filter(|stage| (1..=8).contains(stage))
        .ok_or_else(|| integrity("확정된 V2 시도의 단계가 올바르지 않습니다"))?;
    let attempt_sequence = attempt
        .get("attempt_sequence")
        .and_then(serde_json::Value::as_u64)
        .filter(|sequence| *sequence != 0)
        .ok_or_else(|| integrity("확정된 V2 시도의 순번이 올바르지 않습니다"))?;
    if logical_cycle_id != canonical_cycle_id
        || entry.logical_cycle_id() != logical_cycle_id
        || entry.report_input_key() != report_input_key
        || u64::from(entry.stage().code()) != stage
        || entry.attempt_sequence().get() != attempt_sequence
        || !composite_keys.insert((
            logical_cycle_id.to_owned(),
            report_input_key.to_owned(),
            stage,
            attempt_sequence,
        ))
    {
        return Err(integrity(
            "채택된 V2 설명 키가 확정된 소유 시도와 다릅니다",
        ));
    }

    let source_ids = attempt
        .get("source_record_ids")
        .and_then(serde_json::Value::as_array)
        .filter(|ids| !ids.is_empty())
        .ok_or_else(|| integrity("확정된 V2 시도에 원문 기록 집합이 없습니다"))?;
    // V4 omits observed source wrappers for delegated stages. The immutable IDs still bind to
    // the validated canonical records below; older inputs and early stages retain exact refs.
    let compact_sources = reporter_contract_version == Stage9ReporterContractVersion::V4
        && stage >= 4;
    let source_evidence = attempt
        .get("source_evidence")
        .and_then(serde_json::Value::as_array)
        .filter(|evidence| {
            if compact_sources {
                evidence.iter().all(|source| {
                    matches!(source["availability"].as_str(),
                        Some("MISSING" | "NOT_OBSERVED" | "NOT_PROVIDER_ATTESTED" | "NOT_APPLICABLE"))
                })
            } else {
                evidence.len() == source_ids.len()
            }
        })
        .ok_or_else(|| integrity("확정된 V2 원문 근거 개수가 올바르지 않습니다"))?;
    if entry.source_record_ids().len() != source_ids.len() {
        return Err(integrity(
            "채택된 V2 설명 원문 개수가 확정된 입력과 다릅니다",
        ));
    }
    let mut records = Vec::with_capacity(source_ids.len());
    for (index, source_id) in source_ids.iter().enumerate() {
        let source_id = source_id
            .as_str()
            .ok_or_else(|| integrity("확정된 V2 원문 기록 식별 정보가 올바르지 않습니다"))?;
        let source = canonical_sources
            .get(source_id)
            .ok_or_else(|| integrity("확정된 V2 원문 기록 식별 정보가 정식 값이 아닙니다"))?;
        if entry.source_record_ids()[index].as_str() != source_id
            || !all_source_record_ids.insert(source_id.to_owned())
            || u64::from(source.stage) != stage
            || source.attempt_sequence != attempt_sequence
            || (!compact_sources
                && (source_evidence[index].get("availability").and_then(serde_json::Value::as_str)
                    != Some("OBSERVED")
                    || !frozen_reference_matches(source_evidence[index].get("reference"), source.record)))
        {
            return Err(integrity(
                "채택된 V2 설명 원문이 확정된 정식 근거와 다릅니다",
            ));
        }
        records.push(source.record);
    }

    let authority_record = records
        .iter()
        .rev()
        .copied()
        .find(|record| matches!(record.action(), Some(PersistedCycleAction::Judgment(_))))
        .or_else(|| records.last().copied())
        .ok_or_else(|| integrity("확정된 V2 권한 계보가 비어 있습니다"))?;
    let authority = attempt
        .get("authority")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| integrity("확정된 V2 시도에 권한 소유자가 없습니다"))?;
    let owner = authority.get("owner_report_input_key").and_then(serde_json::Value::as_str);
    let lineage = authority
        .get("lineage_report_input_keys")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| integrity("확정된 V2 권한에 보고 입력 계보가 없습니다"))?;
    let mut unique_lineage = BTreeSet::new();
    for value in lineage {
        let value = value
            .as_str()
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| integrity("확정된 V2 권한 계보 키가 올바르지 않습니다"))?;
        if !unique_lineage.insert(value) {
            return Err(integrity("확정된 V2 권한에 보고 입력 계보가 중복됐습니다"));
        }
    }
    if authority.get("logical_cycle_id").and_then(serde_json::Value::as_str)
        != Some(logical_cycle_id)
        || authority.get("stage").and_then(serde_json::Value::as_u64) != Some(stage)
        || authority.get("attempt_sequence").and_then(serde_json::Value::as_u64)
            != Some(attempt_sequence)
        || owner != Some(report_input_key)
        || !unique_lineage.contains(report_input_key)
        || !frozen_reference_matches(authority.get("authority_record"), authority_record)
    {
        return Err(integrity(
            "확정된 V2 권한 식별 정보·소유자·계보·원문이 일관되지 않습니다",
        ));
    }
    if matches!(authority_record.action(), Some(PersistedCycleAction::Judgment(_))) {
        let decisions = attempt
            .get("orchestra_decisions")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| integrity("확정된 V2 시도에 권한 결정 기록이 없습니다"))?;
        let last_reference = decisions.last().and_then(|decision| decision.get("source_reference"));
        if !frozen_reference_matches(last_reference, authority_record) {
            return Err(integrity("확정된 V2 권한이 최종 시도 결정과 다릅니다"));
        }
    }
    Ok(records)
}

fn frozen_reference_matches(
    value: Option<&serde_json::Value>,
    record: &StoredCanonicalSource,
) -> bool {
    let payload_hash = record.source().payload_hash().to_string();
    value.is_some_and(|reference| {
        reference.get("record_order").and_then(serde_json::Value::as_u64)
            == Some(record.order().get())
            && reference.get("record_id").and_then(serde_json::Value::as_str)
                == Some(record.source().record_id())
            && reference.get("source_ref").and_then(serde_json::Value::as_str)
                == Some(record.source().source_ref())
            && reference.get("payload_hash").and_then(serde_json::Value::as_str)
                == Some(payload_hash.as_str())
    })
}

fn bind_developer_presentation_entry(
    stage: ReportableStageV1,
    logical_cycle_id: &str,
    report_input_key: &str,
    attempt_sequence: NonZeroU64,
    source_evidence: Vec<ReportEvidence>,
    entry: Stage9DeveloperPresentationEntryInputV1,
) -> CycleCatalogReadResult<DeveloperPresentationV1> {
    if entry.logical_cycle_id() != logical_cycle_id
        || entry.report_input_key() != report_input_key
        || entry.stage() != stage
        || entry.attempt_sequence() != attempt_sequence
    {
        return Err(integrity(
            "Stage 9 개발자 설명 키가 표시된 시도와 다릅니다",
        ));
    }
    entry.into_developer_presentation(source_evidence).map_err(report_model_error)
}

fn bind_developer_presentation(
    stage: ReportableStageV1,
    logical_cycle_id: &str,
    report_input_key: &str,
    attempt_sequence: NonZeroU64,
    source_evidence: Vec<ReportEvidence>,
    developer_presentations: &mut VecDeque<Stage9DeveloperPresentationEntryInputV1>,
) -> CycleCatalogReadResult<Option<DeveloperPresentationV1>> {
    if stage == ReportableStageV1::Stage9 {
        return Ok(None);
    }
    let entry = developer_presentations
        .pop_front()
        .ok_or_else(|| integrity("Stage 9 보고 담당이 표시된 개발자 설명을 누락했습니다"))?;
    bind_developer_presentation_entry(
        stage,
        logical_cycle_id,
        report_input_key,
        attempt_sequence,
        source_evidence,
        entry,
    )
    .map(Some)
}

fn attempt_sequence(
    before: CycleState,
    after: CycleState,
    record: &StoredCanonicalSource,
    records: &[StoredCanonicalSource],
) -> CycleCatalogReadResult<u64> {
    factual_attempt_sequence(before, after, record, records).ok_or_else(|| {
        integrity(format!(
            "기록 {:?}에 실제 Stage {} 시도가 없습니다",
            record.source().record_id(),
            record.source().stage().number()
        ))
    })
}

fn developer_overview(
    timelines: &[StageTimelineV2],
    records: &[&StoredCanonicalSource],
) -> CycleCatalogReadResult<DeveloperOverview> {
    if records.is_empty() {
        let report_only = ReportEvidence::not_applicable(
            "이 대화에서는 보고서 작성만 수행했습니다. 새 개발·검사는 없습니다.",
        )
        .map_err(report_model_error)?;
        return Ok(DeveloperOverview::new(
            report_only.clone(),
            report_only.clone(),
            report_only.clone(),
            report_only.clone(),
            report_only.clone(),
            report_only,
        ));
    }
    let user_request = records
        .iter()
        .copied()
        .find(|record| {
            record.source().stage() == CanonicalStage::UserRequest
                && record.source().kind() == CanonicalSourceKind::UserBoundary
        })
        .map(|record| observed_payload(record, "Stage 1 사용자 요청"))
        .transpose()?
        .unwrap_or(not_observed_evidence("Stage 1 사용자 요청이 관측되지 않았습니다")?);
    let change_result = stage_summary(timelines, 5).cloned().map_or_else(
        || not_observed_evidence("Stage 5 구현 결과가 관측되지 않았습니다"),
        Ok,
    )?;
    let verification = stage_summary(timelines, 8).cloned().map_or_else(
        || not_observed_evidence("이 기준점에서 Stage 8 검증은 UNRUN입니다"),
        Ok,
    )?;
    let failure = records
        .iter()
        .copied()
        .find(|record| {
            matches!(
                record.action(),
                Some(PersistedCycleAction::Judgment(action))
                    if action.expected_stage() == CanonicalStage::Verification
                        && is_actual_verification_failure(action.kind())
            )
        })
        .map(|record| {
            advanced_record_evidence(record, super::super::unchanged_evidence_payload, &[])
        })
        .transpose()?
        .unwrap_or(not_observed_evidence("Failed 또는 Blocked Stage 8 판단이 관측되지 않았습니다")?);
    let unrun = if stage_summary(timelines, 8).is_none() {
        not_observed_evidence("UNRUN: 이 기준점에 Stage 8 근거가 없습니다")?
    } else {
        ReportEvidence::not_applicable("Stage 8 근거가 있습니다. 검증은 UNRUN이 아닙니다")
            .map_err(report_model_error)?
    };
    let residual_risk = ReportEvidence::not_observed(
        "Stage 1~8 근거에서 정형 잔여 위험 요약이 관측되지 않았습니다",
    )
    .map_err(report_model_error)?;
    Ok(DeveloperOverview::new(
        user_request,
        change_result,
        verification,
        failure,
        unrun,
        residual_risk,
    ))
}

fn human_stage_evidence(
    record: &StoredCanonicalSource,
    filter: super::super::EvidencePayloadFilter,
    all_records: &[StoredCanonicalSource],
) -> CycleCatalogReadResult<ReportEvidence> {
    if record.source().stage().number() > CanonicalStage::UserApproval.number() {
        return advanced_record_evidence(record, filter, all_records);
    }
    match record.source().kind() {
        CanonicalSourceKind::UserBoundary => {
            human_early_stage_payload(record, "Stage 1 사용자 요청")
        }
        CanonicalSourceKind::OrchestraPlan => {
            human_early_stage_payload(record, "Stage 2 오케스트라 계획")
        }
        CanonicalSourceKind::UserApproval => {
            human_early_stage_payload(record, "Stage 3 사용자 승인")
        }
        _ => {
            let detail = record.action().map_or_else(
                || format!("{} 근거가 기록됐습니다", source_kind_name(record.source().kind())),
                human_persisted_action_detail,
            );
            observed_for_record(record, detail)
        }
    }
}

fn human_early_stage_payload(
    record: &StoredCanonicalSource,
    label: &str,
) -> CycleCatalogReadResult<ReportEvidence> {
    let payload = observed_payload(record, label)?;
    let Some(action) = record.action() else {
        return Ok(payload);
    };
    observed_for_record(
        record,
        format!("{}\n{}", payload.detail(), human_persisted_action_detail(action)),
    )
}

fn human_persisted_action_detail(action: &PersistedCycleAction) -> String {
    match action {
        PersistedCycleAction::Judgment(action) => {
            human_judgment_detail(action.kind(), action.rationale(), action.next())
        }
        PersistedCycleAction::WaitResume(action) => {
            format!("대기·재개 {:?}가 기록됐습니다", action.reason())
        }
        PersistedCycleAction::Control(action) => {
            format!("제어 {:?}가 기록됐습니다", action.kind())
        }
        PersistedCycleAction::DelegatedDispatch(_) => {
            "위임 전달 경계가 기록됐습니다".to_owned()
        }
        PersistedCycleAction::DelegatedRuntimeStart(_) => {
            "위임 실행 시작이 기록됐습니다".to_owned()
        }
        PersistedCycleAction::DelegatedEarlyStop(_) => {
            "위임 조기 Stop이 기록됐습니다".to_owned()
        }
    }
}

fn human_judgment_detail(
    kind: JudgmentKind,
    rationale: &str,
    next: ody_domain::canonical_cycle::NextDecision,
) -> String {
    format!("오케스트라 판단 {kind:?}; 근거={rationale}; 다음={next:?}")
}

fn stage_summary(timelines: &[StageTimelineV2], stage_code: u8) -> Option<&ReportEvidence> {
    let attempt = timelines
        .iter()
        .find(|timeline| timeline.stage().code() == stage_code)?
        .attempts()
        .last()?;
    if let Some(exchange) = attempt.exchange() {
        if exchange.agent_return().availability() == EvidenceAvailability::Observed {
            return Some(exchange.agent_return());
        }
        if exchange.judgment().availability() == EvidenceAvailability::Observed {
            return Some(exchange.judgment());
        }
    }
    attempt.evidence().last()
}

const fn is_actual_verification_failure(kind: JudgmentKind) -> bool {
    matches!(kind, JudgmentKind::Failed | JudgmentKind::Blocked)
}

#[cfg(test)]
mod tests {
    use ody_application::ports::cycle_catalog_reader::CycleCatalogReadErrorKind;
    use ody_application::services::stage_report_evidence_decoder::{
        ResolvedStage7CorrectionSourceV1, stage7_work_input_for_new_reservation,
    };
    use ody_domain::canonical_cycle::{NextDecision, WaitReason};
    use ody_domain::canonical_delegation::{
        CompleteDelegatedInjectionInput, ReportInjectionContract,
        LEGACY_STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT as STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT, STAGE_REVIEW_FINDING_SET_OUTPUT_CONTRACT,
        STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT,
    };
    use ody_domain::canonical_evidence::{
        CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CycleStateFingerprint,
        PersistedCycleAction, ProvenanceRef, RuntimeProvenance, Sha256Digest,
    };
    use ody_domain::project_report::{
        DeveloperPresentationTransformationStatus, ReportEvidenceReference,
        Stage9DeveloperPresentationSequenceV1,
    };

    use super::*;

    fn stage_four_state() -> CycleState {
        let stage_two = CycleState::start()
            .apply_judgment(
                JudgmentKind::RequestAccepted,
                "request accepted",
                NextDecision::Enter(CanonicalStage::OrchestraPlan),
            )
            .expect("Stage 1 should enter Stage 2")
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
            .expect("Stage 2 should wait for approval")
            .next_state();
        let stage_three =
            waiting.resume_wait(WaitReason::UserApproval).expect("the approval wait should resume");
        stage_three
            .apply_judgment(
                JudgmentKind::Approved,
                "scope approved",
                NextDecision::Enter(CanonicalStage::ImplementationPlanning),
            )
            .expect("Stage 3 should enter Stage 4")
            .next_state()
    }

    fn accepted_delegated_stage(state: CycleState) -> CycleState {
        let stage = state.attempt().expect("the stage should be active").stage();
        let (kind, next) = match stage {
            CanonicalStage::ImplementationPlanning => (
                JudgmentKind::AcceptedForCodegen,
                NextDecision::Enter(CanonicalStage::Implementation),
            ),
            CanonicalStage::Implementation => {
                (JudgmentKind::AcceptedForReview, NextDecision::Enter(CanonicalStage::Review))
            }
            CanonicalStage::Review => {
                (JudgmentKind::AcceptedFixList, NextDecision::Enter(CanonicalStage::Correction))
            }
            CanonicalStage::Correction => {
                (JudgmentKind::AcceptedForTest, NextDecision::Enter(CanonicalStage::Verification))
            }
            _ => panic!("unexpected delegated test stage"),
        };
        state
            .apply_judgment(kind, "accepted", next)
            .expect("the delegated stage should advance")
            .next_state()
    }

    fn stage_eight_state() -> CycleState {
        accepted_delegated_stage(accepted_delegated_stage(accepted_delegated_stage(
            accepted_delegated_stage(stage_four_state()),
        )))
    }

    fn stage_eight_injection_input() -> CompleteDelegatedInjectionInput {
        CompleteDelegatedInjectionInput {
            cycle_id: "cycle-stage8-cross-segment".to_owned(),
            dispatch_id: "dispatch-stage8-1".to_owned(),
            target_role: CanonicalRole::Test,
            logical_agent_id: "test-agent-1".to_owned(),
            expected_logical_parent_id: "orchestra-1".to_owned(),
            expected_runtime_session_id: "runtime-session-1".to_owned(),
            expected_runtime_turn_id: "runtime-turn-1".to_owned(),
            purpose: "verify the approved implementation".to_owned(),
            relevant_context: "the validated triggering-cycle snapshot".to_owned(),
            work_information: "run the declared focused checks".to_owned(),
            expected_output: STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT.to_owned(),
            approved_scope: "read-only Stage 8 verification".to_owned(),
            approval_evidence_record_id: "approval-1".to_owned(),
            orchestra_plan: "verify after correction".to_owned(),
            orchestra_plan_revision: "plan-r1".to_owned(),
            orchestra_plan_record_id: "plan-1".to_owned(),
            stage_work_input: "produce the strict check matrix".to_owned(),
            architecture_constraints: "preserve inward dependency direction".to_owned(),
            existing_structure_constraints: "do not change persistent codecs".to_owned(),
            cautions: "do not infer an unrun check".to_owned(),
            key_information: "the return may cross a segment boundary".to_owned(),
            previous_judgment_record_id: "accepted-for-test-1".to_owned(),
            previous_next_decision: NextDecision::Enter(CanonicalStage::Verification),
            report_contract: ReportInjectionContract::NotApplicable,
            success_criteria: "every check has one typed result".to_owned(),
            stop_criteria: "stop on malformed correlation or matrix".to_owned(),
        }
    }

    fn stage_eight_injection() -> CompleteDelegatedInjection {
        CompleteDelegatedInjection::new_with_return_correlation(
            stage_eight_state(),
            stage_eight_injection_input(),
        )
        .expect("the Stage 8 injection should validate")
    }

    fn legacy_stage_eight_injection() -> CompleteDelegatedInjection {
        CompleteDelegatedInjection::new(stage_eight_state(), stage_eight_injection_input())
            .expect("the legacy Stage 8 injection should validate")
    }

    fn correlated_nonmatrix_stage_eight_injection() -> CompleteDelegatedInjection {
        let mut input = stage_eight_injection_input();
        input.expected_output = "return the exact human verification result".to_owned();
        CompleteDelegatedInjection::new_with_return_correlation(stage_eight_state(), input)
            .expect("the correlated nonmatrix Stage 8 injection should validate")
    }

    fn wrong_attempt_nondeclaring_stage_eight_injection() -> CompleteDelegatedInjection {
        let retry_state = stage_eight_state()
            .apply_judgment(
                JudgmentKind::RetryTest,
                "retry the Stage 8 checks",
                NextDecision::RetryCurrent,
            )
            .expect("Stage 8 should admit a retry attempt")
            .next_state();
        let mut input = stage_eight_injection_input();
        input.expected_output = "return the exact verification result".to_owned();
        input.previous_judgment_record_id = "retry-test-1".to_owned();
        input.previous_next_decision = NextDecision::RetryCurrent;
        CompleteDelegatedInjection::new(retry_state, input)
            .expect("the nondeclaring retry injection should validate")
    }

    #[allow(clippy::too_many_arguments)]
    fn stored_stage_eight_record_with_state(
        order: u64,
        record_id: &str,
        state: CycleState,
        after_state: CycleState,
        role: CanonicalRole,
        kind: CanonicalSourceKind,
        payload: Vec<u8>,
        related_source_record_ids: Vec<String>,
        action: Option<PersistedCycleAction>,
    ) -> StoredCanonicalSource {
        let source = CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: record_id.to_owned(),
                cycle_id: "cycle-stage8-cross-segment".to_owned(),
                source_ref: format!("test:{record_id}"),
                stage: CanonicalStage::Verification,
                role,
                kind,
                captured_at: format!("2026-08-16T00:00:{order:02}Z"),
                runtime: RuntimeProvenance::new(
                    ProvenanceRef::Unavailable,
                    ProvenanceRef::Unavailable,
                    ProvenanceRef::known("logical_agent_id", "test-agent-1")
                        .expect("the logical agent should validate"),
                    ProvenanceRef::Unavailable,
                    ProvenanceRef::Unavailable,
                ),
                related_source_record_ids,
            },
            payload,
        )
        .expect("the Stage 8 source should validate");
        StoredCanonicalSource::new(
            NonZeroU64::new(order).expect("the fixture order should be nonzero"),
            source,
            CycleStateFingerprint::of(state),
            CycleStateFingerprint::of(after_state),
            action,
        )
    }

    fn stored_stage_eight_record(
        order: u64,
        kind: CanonicalSourceKind,
        payload: Vec<u8>,
    ) -> StoredCanonicalSource {
        let state = stage_eight_state();
        stored_stage_eight_record_with_state(
            order,
            &format!("stage8-record-{order}"),
            state,
            state,
            CanonicalRole::Test,
            kind,
            payload,
            Vec::new(),
            None,
        )
    }

    #[test]
    fn same_attempt_destination_entry_is_unavailable_while_incremented_attempt_is_restarted() {
        let state = stage_eight_state();
        let same_attempt_record = stored_stage_eight_record_with_state(
            1,
            "same-attempt-entry",
            state,
            state,
            CanonicalRole::User,
            CanonicalSourceKind::UserBoundary,
            b"same attempt entry".to_vec(),
            Vec::new(),
            None,
        );
        let same_attempt = ReplayedSegmentRecord {
            record: &same_attempt_record,
            records: std::slice::from_ref(&same_attempt_record),
            before: state,
            after: state,
        };

        assert_eq!(destination_entry_origin(&same_attempt), None);
        assert_eq!(
            destination_successor_kind(&same_attempt),
            Some(SegmentSuccessorKindV1::SameAttemptContinuation),
        );
        assert_eq!(active_segment_boundary_kind(false), SegmentBoundaryKindV1::InProgress,);

        let retry_transition = state
            .apply_judgment(
                JudgmentKind::RetryTest,
                "restart the interrupted Stage 8 attempt",
                NextDecision::RetryCurrent,
            )
            .expect("Stage 8 should admit an exact retry");
        let retry_action = PersistedCycleAction::from_transition(&retry_transition);
        let retry_state = retry_transition.next_state();
        let retry_record = stored_stage_eight_record_with_state(
            2,
            "incremented-attempt-entry",
            state,
            retry_state,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraJudgment,
            b"restart the interrupted Stage 8 attempt".to_vec(),
            vec!["same-attempt-entry".to_owned()],
            Some(retry_action),
        );
        let restarted = ReplayedSegmentRecord {
            record: &retry_record,
            records: std::slice::from_ref(&retry_record),
            before: state,
            after: retry_state,
        };

        let exact_recovery_restart = is_exact_direct_recovery_retry(&same_attempt, &restarted);
        assert!(exact_recovery_restart);
        assert_eq!(destination_entry_origin(&restarted), Some(SegmentEntryOriginV1::Restarted),);
        assert_eq!(
            destination_successor_kind(&restarted),
            Some(SegmentSuccessorKindV1::SameStageRestart),
        );
        assert_eq!(
            active_segment_boundary_kind(exact_recovery_restart),
            SegmentBoundaryKindV1::Interrupted,
        );
    }

    #[test]
    fn exact_stage8_fail_correction_projects_failed_boundary_and_fails_closed_on_non_fail_evidence()
    {
        let project =
            |outcome: Option<&str>| -> CycleCatalogReadResult<Option<SegmentBoundaryResultV1>> {
                let state = stage_eight_state();
                let injection = stage_eight_injection();
                let injection_record = stored_stage_eight_record_with_state(
                    1,
                    "stage8-correction-injection",
                    state,
                    state,
                    CanonicalRole::Test,
                    CanonicalSourceKind::InjectionBundle,
                    injection.encode(),
                    Vec::new(),
                    None,
                );
                let mut records = vec![injection_record];
                if let Some(outcome) = outcome {
                    let returned = format!(
                        "{}\nXAVI_STAGE8_CHECK_MATRIX_V1\nCHECK\tfocused\t{outcome}\nXAVI_STAGE8_CHECK_MATRIX_END_V1",
                        injection.delegated_return_correlation_line(),
                    );
                    records.push(stored_stage_eight_record_with_state(
                        2,
                        "stage8-correction-return",
                        state,
                        state,
                        CanonicalRole::Test,
                        CanonicalSourceKind::AgentReturn,
                        returned.into_bytes(),
                        vec!["stage8-correction-injection".to_owned()],
                        None,
                    ));
                }
                let correction_transition = state
                    .apply_judgment(
                        JudgmentKind::VerificationCorrectionRequired,
                        "Stage 8 factual failure requires Stage 7 correction",
                        NextDecision::Enter(CanonicalStage::Correction),
                    )
                    .expect("Stage 8 FAIL should enter Stage 7 correction");
                let correction_action =
                    PersistedCycleAction::from_transition(&correction_transition);
                let correction_state = correction_transition.next_state();
                let correction_order = u64::try_from(records.len())
                    .expect("the fixture record count should fit u64")
                    + 1;
                let related_source_record_ids =
                    outcome.map_or_else(Vec::new, |_| vec!["stage8-correction-return".to_owned()]);
                records.push(stored_stage_eight_record_with_state(
                    correction_order,
                    "stage8-correction-judgment",
                    state,
                    correction_state,
                    CanonicalRole::Orchestra,
                    CanonicalSourceKind::OrchestraJudgment,
                    b"Stage 8 factual failure requires Stage 7 correction".to_vec(),
                    related_source_record_ids,
                    Some(correction_action),
                ));

                let cutoff_index = records.len() - 1;
                let replayed = records
                    .iter()
                    .enumerate()
                    .map(|(index, record)| ReplayedSegmentRecord {
                        record,
                        records: &records,
                        before: state,
                        after: if index == cutoff_index { correction_state } else { state },
                    })
                    .collect::<Vec<_>>();
                let local = replayed.iter().collect::<Vec<_>>();
                project_cutoff_stage8_correction_failure(&replayed[cutoff_index], &local)
            };

        let failed = project(Some("FAIL"))
            .expect("one strict FAIL matrix should project")
            .expect("the exact correction cutoff should produce a boundary");
        assert_eq!(failed.kind(), Some(SegmentBoundaryKindV1::Failed));
        assert_eq!(
            failed.attempt().expect("the failed boundary should retain its attempt").stage(),
            CanonicalStage::Verification,
        );
        assert_eq!(failed.reason(), Some("Stage 8 factual failure requires Stage 7 correction"),);
        assert_eq!(
            failed
                .source_reference()
                .expect("the failed boundary should retain its judgment")
                .record_id(),
            "stage8-correction-judgment",
        );

        let missing = project(None)
            .expect("missing evidence should remain a valid unavailable projection")
            .expect("the exact correction cutoff should produce a boundary");
        assert_eq!(missing.kind(), None);
        assert!(
            missing
                .unavailable_reason()
                .expect("missing evidence should retain a reason")
                .contains("주입·반환 쌍"),
        );

        let unrun = project(Some("UNRUN")).unwrap().unwrap();
        assert_eq!(unrun.kind(), Some(SegmentBoundaryKindV1::InProgress));
        for outcome in ["PASS"] {
            let error = project(Some(outcome))
                .expect_err("non-failing evidence must conflict with a correction judgment");
            assert_eq!(error.kind(), CycleCatalogReadErrorKind::Integrity);
        }
    }

    fn timeline(stage: ReportableStageV1, detail: &str) -> StageTimelineV2 {
        let evidence = ReportEvidence::not_observed(detail)
            .expect("test evidence should satisfy the report model");
        let developer_presentation = (stage != ReportableStageV1::Stage9).then(|| {
            ody_domain::project_report::DeveloperPresentationV1::unavailable(
                vec![evidence.clone()],
                "test presentation unavailable",
            )
            .expect("test presentation should satisfy the report model")
        });
        let attempt = AttemptTimeline::new(
            NonZeroU64::new(1).expect("one is nonzero"),
            vec![evidence],
            None,
            developer_presentation,
            Vec::new(),
        )
        .expect("test attempt should satisfy the report model");
        StageTimelineV2::new(stage, vec![attempt])
            .expect("test timeline should satisfy the report model")
    }

    fn presentation_evidence(record_id: &str, order: u64) -> ReportEvidence {
        let reference = ReportEvidenceReference::new(
            NonZeroU64::new(order).expect("test order is nonzero"),
            record_id,
            format!("canonical:{record_id}"),
            Sha256Digest::of_payload(record_id.as_bytes()),
        )
        .expect("test reference should satisfy the report model");
        ReportEvidence::observed(format!("raw {record_id}"), reference)
            .expect("test evidence should satisfy the report model")
    }

    #[test]
    fn v4_compacted_sources_bind_canonical_records_without_relaxing_legacy_or_authority_checks() {
        let record = stored_stage_eight_record(1, CanonicalSourceKind::AgentReturn, b"FAIL".to_vec());
        let cycle_id = record.source().cycle_id();
        let sequence = stage_eight_state().attempt().unwrap().sequence().get();
        let evidence = super::super::report_evidence_json(
            &observed_for_record(&record, "FAIL; subsequent checks UNRUN").unwrap(),
        );
        let mut attempt = serde_json::json!({
            "logical_cycle_id": cycle_id, "report_input_key": "first:segment-a",
            "stage": 8, "attempt_sequence": sequence,
            "source_record_ids": [record.source().record_id()], "source_evidence": [evidence],
            "authority": {"logical_cycle_id": cycle_id, "stage": 8,
                "attempt_sequence": sequence, "owner_report_input_key": "first:segment-a",
                "lineage_report_input_keys": ["first:segment-a"],
                "authority_record": evidence["reference"]}
        });
        let body = format!(concat!(
            "XAVI_STAGE9_DEVELOPER_PRESENTATIONS_V1\n",
            "FORMAT_IDENTIFIER\txavi.developer-presentation.v1\nLOCALE\tko-KR\nPRESENTATION\n",
            "LOGICAL_CYCLE_ID\t{}\nREPORT_INPUT_KEY\tfirst:segment-a\nSTAGE\t8\n",
            "ATTEMPT_SEQUENCE\t{}\nSOURCE_RECORD_ID\t{}\nTRANSFORMATION_STATUS\tUNAVAILABLE\n",
            "ONE_LINE_SUMMARY_KO\t-\nWORK_PERFORMED_KO\t-\nRATIONALE_KO\t-\n",
            "RESULT_AND_IMPACT_KO\t-\nVERIFICATION_KO\t-\nREMAINING_AND_NEXT_KO\t-\n",
            "UNAVAILABLE_REASON\tFAIL; subsequent checks UNRUN\nEND_PRESENTATION\n",
            "XAVI_STAGE9_DEVELOPER_PRESENTATIONS_END_V1"
        ), cycle_id, sequence, record.source().record_id());
        let entry = Stage9DeveloperPresentationSequenceV1::decode(body.as_bytes()).unwrap()
            .into_entries().pop().unwrap();
        let canonical = BTreeMap::from([(record.source().record_id(), CanonicalAttemptSource {
            stage: 8, attempt_sequence: sequence, record: &record,
        })]);
        let validate = |value: &serde_json::Value, version| {
            validate_frozen_attempt(cycle_id, version, value, &entry, &canonical,
                &mut BTreeSet::new(), &mut BTreeSet::new())
        };
        for version in [Stage9ReporterContractVersion::V2, Stage9ReporterContractVersion::V3] {
            assert!(validate(&attempt, version).is_ok());
            let mut changed = attempt.clone();
            changed["source_evidence"][0]["reference"]["payload_hash"] = serde_json::json!("wrong");
            assert!(validate(&changed, version).is_err());
        }
        super::super::compact_reporter_narrative(&mut attempt);
        assert_eq!(attempt["source_evidence"], serde_json::json!([]));
        let records = validate(&attempt, Stage9ReporterContractVersion::V4).unwrap();
        assert_eq!(records[0].source().payload(), b"FAIL");
        assert!(validate(&attempt, Stage9ReporterContractVersion::V3).is_err());
        for (pointer, value) in [
            ("/source_record_ids/0", serde_json::json!("unknown")),
            ("/attempt_sequence", serde_json::json!(sequence + 1)),
            ("/authority/authority_record/payload_hash", serde_json::json!("wrong")),
            ("/authority/owner_report_input_key", serde_json::json!("other")),
        ] {
            let mut changed = attempt.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            assert!(validate(&changed, Stage9ReporterContractVersion::V4).is_err(), "{pointer}");
        }
    }

    #[test]
    fn stage9_presentations_bind_available_and_unavailable_by_exact_segment_attempt_key() {
        let exact = concat!(
            "XAVI_STAGE9_DEVELOPER_PRESENTATIONS_V1\n",
            "FORMAT_IDENTIFIER\txavi.developer-presentation.v1\n",
            "LOCALE\tko-KR\n",
            "PRESENTATION\n",
            "LOGICAL_CYCLE_ID\tcycle-a\n",
            "REPORT_INPUT_KEY\tfirst:segment-a\n",
            "STAGE\t5\n",
            "ATTEMPT_SEQUENCE\t1\n",
            "SOURCE_RECORD_ID\treturn-a\n",
            "SOURCE_RECORD_ID\tjudgment-a\n",
            "SOURCE_RECORD_ID\trationale-a\n",
            "TRANSFORMATION_STATUS\tAVAILABLE\n",
            "ONE_LINE_SUMMARY_KO\t구현 결과와 오케스트라 판단을 함께 정리했다.\n",
            "WORK_PERFORMED_KO\t하위 에이전트가 구현 결과를 반환했다.\n",
            "RATIONALE_KO\t오케스트라는 저장된 근거를 바탕으로 결과를 채택했다.\n",
            "RESULT_AND_IMPACT_KO\t승인된 변경이 다음 검수 단계로 전달됐다.\n",
            "VERIFICATION_KO\t이 시점에는 별도 검증 결과가 기록되지 않았다.\n",
            "REMAINING_AND_NEXT_KO\t다음 단계에서 변경 내용을 검수한다.\n",
            "UNAVAILABLE_REASON\t-\n",
            "END_PRESENTATION\n",
            "PRESENTATION\n",
            "LOGICAL_CYCLE_ID\tcycle-a\n",
            "REPORT_INPUT_KEY\tfirst:segment-b\n",
            "STAGE\t5\n",
            "ATTEMPT_SEQUENCE\t1\n",
            "SOURCE_RECORD_ID\treturn-b\n",
            "TRANSFORMATION_STATUS\tUNAVAILABLE\n",
            "ONE_LINE_SUMMARY_KO\t-\n",
            "WORK_PERFORMED_KO\t-\n",
            "RATIONALE_KO\t-\n",
            "RESULT_AND_IMPACT_KO\t-\n",
            "VERIFICATION_KO\t-\n",
            "REMAINING_AND_NEXT_KO\t-\n",
            "UNAVAILABLE_REASON\t원문만으로 의미를 정확히 보존한 설명을 만들 수 없다.\n",
            "END_PRESENTATION\n",
            "XAVI_STAGE9_DEVELOPER_PRESENTATIONS_END_V1",
        );
        let sequence = Stage9DeveloperPresentationSequenceV1::decode(exact.as_bytes())
            .expect("the exact Stage 9 sequence should decode");
        let mut entries = std::collections::VecDeque::from(sequence.into_entries());
        let first_sources = vec![
            presentation_evidence("return-a", 1),
            presentation_evidence("judgment-a", 2),
            presentation_evidence("rationale-a", 3),
        ];
        let first = bind_developer_presentation(
            ReportableStageV1::Stage5,
            "cycle-a",
            "first:segment-a",
            NonZeroU64::MIN,
            first_sources,
            &mut entries,
        )
        .expect("the first exact segment-attempt should bind")
        .expect("Stage 5 should own one presentation");
        assert_eq!(
            first.transformation_status(),
            DeveloperPresentationTransformationStatus::Available,
        );
        assert_eq!(
            first
                .source_evidence()
                .iter()
                .map(|evidence| evidence.reference().expect("source is observed").record_id())
                .collect::<Vec<_>>(),
            ["return-a", "judgment-a", "rationale-a"],
        );

        let second = bind_developer_presentation(
            ReportableStageV1::Stage5,
            "cycle-a",
            "first:segment-b",
            NonZeroU64::MIN,
            vec![presentation_evidence("return-b", 4)],
            &mut entries,
        )
        .expect("the continued segment should use its distinct input key")
        .expect("Stage 5 should own one presentation");
        assert_eq!(
            second.transformation_status(),
            DeveloperPresentationTransformationStatus::Unavailable,
        );
        assert_eq!(
            second.unavailable_reason(),
            Some("원문만으로 의미를 정확히 보존한 설명을 만들 수 없다."),
        );
        assert!(entries.is_empty());

        let missing = bind_developer_presentation(
            ReportableStageV1::Stage5,
            "cycle-a",
            "first:segment-c",
            NonZeroU64::MIN,
            vec![presentation_evidence("return-c", 5)],
            &mut std::collections::VecDeque::new(),
        )
        .expect_err("a missing presentation must fail closed");
        assert_eq!(missing.kind(), CycleCatalogReadErrorKind::Integrity);

        let mismatched = Stage9DeveloperPresentationSequenceV1::decode(
            exact.replace("first:segment-a", "first:wrong-segment").as_bytes(),
        )
        .expect("the mismatched key is structurally valid");
        let mut mismatched_entries = std::collections::VecDeque::from(mismatched.into_entries());
        let mismatch = bind_developer_presentation(
            ReportableStageV1::Stage5,
            "cycle-a",
            "first:segment-a",
            NonZeroU64::MIN,
            vec![
                presentation_evidence("return-a", 1),
                presentation_evidence("judgment-a", 2),
                presentation_evidence("rationale-a", 3),
            ],
            &mut mismatched_entries,
        )
        .expect_err("a different segment identity must fail closed");
        assert_eq!(mismatch.kind(), CycleCatalogReadErrorKind::Integrity);
    }

    #[test]
    fn stage_five_summary_is_not_replaced_by_stage_seven() {
        let timelines = [
            timeline(ReportableStageV1::Stage5, "Stage 5 implementation result"),
            timeline(ReportableStageV1::Stage7, "Stage 7 no-change correction"),
        ];

        assert_eq!(
            stage_summary(&timelines, ReportableStageV1::Stage5.code())
                .expect("Stage 5 should be present")
                .detail(),
            "Stage 5 implementation result"
        );
    }

    #[test]
    fn retry_test_is_not_classified_as_an_actual_verification_failure() {
        assert!(!is_actual_verification_failure(JudgmentKind::RetryTest));
        assert!(is_actual_verification_failure(JudgmentKind::Failed));
        assert!(is_actual_verification_failure(JudgmentKind::Blocked));
    }

    #[test]
    fn stage5_and_stage7_change_sets_bind_only_to_correlated_returns() {
        let stored = |order: u64,
                      record_id: &str,
                      state: CycleState,
                      stage: CanonicalStage,
                      role: CanonicalRole,
                      kind: CanonicalSourceKind,
                      payload: Vec<u8>,
                      related_source_record_ids: Vec<String>| {
            let source = CanonicalSourceEnvelope::new(
                CanonicalSourceInput {
                    record_id: record_id.to_owned(),
                    cycle_id: "cycle-stage5-stage7-correlation".to_owned(),
                    source_ref: format!("test:{record_id}"),
                    stage,
                    role,
                    kind,
                    captured_at: format!("2026-08-25T00:00:{order:02}Z"),
                    runtime: RuntimeProvenance::new(
                        ProvenanceRef::Unavailable,
                        ProvenanceRef::Unavailable,
                        ProvenanceRef::known("logical_agent_id", format!("{record_id}-agent"))
                            .expect("the logical agent should validate"),
                        ProvenanceRef::Unavailable,
                        ProvenanceRef::Unavailable,
                    ),
                    related_source_record_ids,
                },
                payload,
            )
            .expect("the delegated test source should validate");
            let fingerprint = CycleStateFingerprint::of(state);
            StoredCanonicalSource::new(
                NonZeroU64::new(order).expect("the test order should be nonzero"),
                source,
                fingerprint,
                fingerprint,
                None,
            )
        };

        let stage5_state = accepted_delegated_stage(stage_four_state());
        let mut stage5_input = stage_eight_injection_input();
        stage5_input.dispatch_id = "dispatch-stage5-correlation".to_owned();
        stage5_input.target_role = CanonicalRole::Codegen;
        stage5_input.expected_output = STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT.to_owned();
        stage5_input.previous_judgment_record_id = "accepted-for-codegen-1".to_owned();
        stage5_input.previous_next_decision = NextDecision::Enter(CanonicalStage::Implementation);
        let stage5_injection =
            CompleteDelegatedInjection::new_with_return_correlation(stage5_state, stage5_input)
                .expect("the Stage 5 injection should validate");
        let stage5_attempt_sequence = stage5_injection.attempt().sequence();
        let stage5_injection_record = stored(
            1,
            "stage5-injection",
            stage5_state,
            CanonicalStage::Implementation,
            CanonicalRole::Codegen,
            CanonicalSourceKind::InjectionBundle,
            stage5_injection.encode(),
            Vec::new(),
        );
        let stage5_payload = format!(
            "{}\n{}\n{{\"schema\":\"xavi.stage-code-change-set.v1\",\"outcome\":\"no-change\",\"unavailable_reason\":null,\"correction_bases\":[],\"files\":[]}}",
            stage5_injection.delegated_return_correlation_line(),
            StageCodeChangeSetV1::HEADER,
        )
        .into_bytes();
        let stage5_return_record = stored(
            2,
            "stage5-return",
            stage5_state,
            CanonicalStage::Implementation,
            CanonicalRole::Codegen,
            CanonicalSourceKind::AgentReturn,
            stage5_payload.clone(),
            vec!["stage5-injection".to_owned(), "stage5-binding".to_owned()],
        );
        let stage5_wrong_return = stored(
            3,
            "stage5-wrong-return",
            stage5_state,
            CanonicalStage::Implementation,
            CanonicalRole::Codegen,
            CanonicalSourceKind::AgentReturn,
            stage5_payload,
            vec!["other-stage5-injection".to_owned(), "stage5-binding".to_owned()],
        );

        let stage5 = typed_owner_evidence(
            ReportableStageV1::Stage5,
            stage5_attempt_sequence,
            &[&stage5_injection_record, &stage5_return_record],
        )
        .expect("the exactly correlated Stage 5 return should decode");
        assert_eq!(
            stage5
                .code_change_set
                .expect("Stage 5 should own its exact change set")
                .source_reference()
                .record_id(),
            "stage5-return",
        );
        let stage5_error = typed_owner_evidence(
            ReportableStageV1::Stage5,
            stage5_attempt_sequence,
            &[&stage5_injection_record, &stage5_wrong_return],
        )
        .err()
        .expect("a Stage 5 return linked to another injection must fail closed");
        assert!(stage5_error.detail().contains("연관되지 않습니다"));

        let stage7_state = accepted_delegated_stage(accepted_delegated_stage(
            accepted_delegated_stage(stage_four_state()),
        ));
        let stage8_authority = presentation_evidence("stage8-correction-authority", 10);
        let correction_source = ResolvedStage7CorrectionSourceV1::from_stage8_verification(
            NonZeroU64::MIN,
            stage8_authority.reference().expect("the Stage 8 authority should be observed"),
        );
        let mut stage7_input = stage_eight_injection_input();
        stage7_input.dispatch_id = "dispatch-stage7-correlation".to_owned();
        stage7_input.target_role = CanonicalRole::Codegen;
        stage7_input.expected_output = STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT.to_owned();
        stage7_input.stage_work_input = stage7_work_input_for_new_reservation(
            "apply the exact selected correction",
            &correction_source,
        )
        .expect("the Stage 7 work input should validate");
        stage7_input.previous_judgment_record_id = "accepted-fix-list-1".to_owned();
        stage7_input.previous_next_decision = NextDecision::Enter(CanonicalStage::Correction);
        let stage7_injection =
            CompleteDelegatedInjection::new_with_return_correlation(stage7_state, stage7_input)
                .expect("the Stage 7 injection should validate");
        let stage7_attempt_sequence = stage7_injection.attempt().sequence();
        let stage7_injection_record = stored(
            4,
            "stage7-injection",
            stage7_state,
            CanonicalStage::Correction,
            CanonicalRole::Codegen,
            CanonicalSourceKind::InjectionBundle,
            stage7_injection.encode(),
            Vec::new(),
        );
        let stage7_payload = format!(
            "{}\n{}\n{{\"schema\":\"xavi.stage-code-change-set.v1\",\"outcome\":\"no-change\",\"unavailable_reason\":null,\"correction_bases\":[{{\"kind\":\"stage8-verification\",\"verification_attempt_sequence\":1,\"verification_return_record_id\":\"stage8-correction-authority\"}}],\"files\":[]}}",
            stage7_injection.delegated_return_correlation_line(),
            StageCodeChangeSetV1::HEADER,
        )
        .into_bytes();
        let stage7_return_record = stored(
            5,
            "stage7-return",
            stage7_state,
            CanonicalStage::Correction,
            CanonicalRole::Codegen,
            CanonicalSourceKind::AgentReturn,
            stage7_payload.clone(),
            vec!["stage7-injection".to_owned(), "stage7-binding".to_owned()],
        );
        let stage7_wrong_return = stored(
            6,
            "stage7-wrong-return",
            stage7_state,
            CanonicalStage::Correction,
            CanonicalRole::Codegen,
            CanonicalSourceKind::AgentReturn,
            stage7_payload,
            vec!["other-stage7-injection".to_owned(), "stage7-binding".to_owned()],
        );

        let stage7 = typed_owner_evidence(
            ReportableStageV1::Stage7,
            stage7_attempt_sequence,
            &[&stage7_injection_record, &stage7_return_record],
        )
        .expect("the exactly correlated Stage 7 return should decode");
        assert_eq!(
            stage7
                .code_change_set
                .expect("Stage 7 should own its exact change set")
                .source_reference()
                .record_id(),
            "stage7-return",
        );
        let stage7_error = typed_owner_evidence(
            ReportableStageV1::Stage7,
            stage7_attempt_sequence,
            &[&stage7_injection_record, &stage7_wrong_return],
        )
        .err()
        .expect("a Stage 7 return linked to another injection must fail closed");
        assert!(stage7_error.detail().contains("연관되지 않습니다"));
    }

    #[test]
    fn stage6_findings_bind_only_to_the_exact_review_attempt() {
        let stored = |order: u64,
                      record_id: &str,
                      state: CycleState,
                      payload: Vec<u8>,
                      related_source_record_ids: Vec<String>| {
            let source = CanonicalSourceEnvelope::new(
                CanonicalSourceInput {
                    record_id: record_id.to_owned(),
                    cycle_id: "cycle-stage6-attempt-correlation".to_owned(),
                    source_ref: format!("test:{record_id}"),
                    stage: CanonicalStage::Review,
                    role: CanonicalRole::Review,
                    kind: if related_source_record_ids.is_empty() {
                        CanonicalSourceKind::InjectionBundle
                    } else {
                        CanonicalSourceKind::AgentReturn
                    },
                    captured_at: format!("2026-08-25T00:01:{order:02}Z"),
                    runtime: RuntimeProvenance::new(
                        ProvenanceRef::Unavailable,
                        ProvenanceRef::Unavailable,
                        ProvenanceRef::known("logical_agent_id", format!("{record_id}-agent"))
                            .expect("the logical agent should validate"),
                        ProvenanceRef::Unavailable,
                        ProvenanceRef::Unavailable,
                    ),
                    related_source_record_ids,
                },
                payload,
            )
            .expect("the Stage 6 source should validate");
            let fingerprint = CycleStateFingerprint::of(state);
            StoredCanonicalSource::new(
                NonZeroU64::new(order).expect("the test order should be nonzero"),
                source,
                fingerprint,
                fingerprint,
                None,
            )
        };

        let stage6_state = accepted_delegated_stage(accepted_delegated_stage(stage_four_state()));
        let mut first_input = stage_eight_injection_input();
        first_input.dispatch_id = "dispatch-stage6-attempt-1".to_owned();
        first_input.target_role = CanonicalRole::Review;
        first_input.expected_output = STAGE_REVIEW_FINDING_SET_OUTPUT_CONTRACT.to_owned();
        first_input.previous_judgment_record_id = "accepted-for-review-1".to_owned();
        first_input.previous_next_decision = NextDecision::Enter(CanonicalStage::Review);
        let first_injection =
            CompleteDelegatedInjection::new_with_return_correlation(stage6_state, first_input)
                .expect("the first Stage 6 injection should validate");
        let first_attempt_sequence = first_injection.attempt().sequence();
        let first_injection_record =
            stored(1, "stage6-injection-1", stage6_state, first_injection.encode(), Vec::new());
        let first_return = format!(
            "{}\n{}\n{{\"schema\":\"xavi.stage-review-finding-set.v1\",\"outcome\":\"findings\",\"findings\":[{{\"finding_id\":\"finding-attempt-1\",\"severity\":\"high\",\"locations\":[{{\"path\":\"src/one.rs\",\"line_start\":1,\"line_end\":1}}],\"problem\":\"attempt one problem\",\"impact\":\"attempt one impact\",\"minimum_fix\":\"fix attempt one\"}}]}}",
            first_injection.delegated_return_correlation_line(),
            StageReviewFindingSetV1::HEADER,
        )
        .into_bytes();
        let first_return_record = stored(
            2,
            "stage6-return-1",
            stage6_state,
            first_return,
            vec!["stage6-injection-1".to_owned(), "stage6-binding-1".to_owned()],
        );

        let retry_state = stage6_state
            .apply_judgment(
                JudgmentKind::RetryReview,
                "retry the exact review attempt",
                NextDecision::RetryCurrent,
            )
            .expect("Stage 6 should admit a retry")
            .next_state();
        let mut retry_input = stage_eight_injection_input();
        retry_input.dispatch_id = "dispatch-stage6-attempt-2".to_owned();
        retry_input.target_role = CanonicalRole::Review;
        retry_input.expected_output = STAGE_REVIEW_FINDING_SET_OUTPUT_CONTRACT.to_owned();
        retry_input.previous_judgment_record_id = "retry-review-1".to_owned();
        retry_input.previous_next_decision = NextDecision::RetryCurrent;
        let retry_injection =
            CompleteDelegatedInjection::new_with_return_correlation(retry_state, retry_input)
                .expect("the retry Stage 6 injection should validate");
        let retry_attempt_sequence = retry_injection.attempt().sequence();
        let retry_injection_record =
            stored(3, "stage6-injection-2", retry_state, retry_injection.encode(), Vec::new());
        let retry_return = format!(
            "{}\n{}\n{{\"schema\":\"xavi.stage-review-finding-set.v1\",\"outcome\":\"findings\",\"findings\":[{{\"finding_id\":\"finding-attempt-2\",\"severity\":\"medium\",\"locations\":[{{\"path\":\"src/two.rs\",\"line_start\":2,\"line_end\":2}}],\"problem\":\"attempt two problem\",\"impact\":\"attempt two impact\",\"minimum_fix\":\"fix attempt two\"}}]}}",
            retry_injection.delegated_return_correlation_line(),
            StageReviewFindingSetV1::HEADER,
        )
        .into_bytes();
        let retry_return_record = stored(
            4,
            "stage6-return-2",
            retry_state,
            retry_return,
            vec!["stage6-injection-2".to_owned(), "stage6-binding-2".to_owned()],
        );

        let first = typed_owner_evidence(
            ReportableStageV1::Stage6,
            first_attempt_sequence,
            &[&first_injection_record, &first_return_record],
        )
        .expect("the first review attempt should decode")
        .review_finding_set
        .expect("the first attempt should own findings");
        assert_eq!(first.source_reference().record_id(), "stage6-return-1");
        assert_eq!(first.findings()[0].finding_id(), "finding-attempt-1");

        let retry = typed_owner_evidence(
            ReportableStageV1::Stage6,
            retry_attempt_sequence,
            &[&retry_injection_record, &retry_return_record],
        )
        .expect("the retry review attempt should decode")
        .review_finding_set
        .expect("the retry attempt should own its findings");
        assert_eq!(retry.source_reference().record_id(), "stage6-return-2");
        assert_eq!(retry.findings()[0].finding_id(), "finding-attempt-2");

        let cross_attempt = typed_owner_evidence(
            ReportableStageV1::Stage6,
            first_attempt_sequence,
            &[&first_injection_record, &retry_return_record],
        )
        .err()
        .expect("a return from another review attempt must fail closed");
        assert!(cross_attempt.detail().contains("연관되지 않습니다"));
    }

    #[test]
    fn split_segment_attempt_projects_full_lineage_once_on_judgment_owner() {
        let stored = |order: u64,
                      record_id: &str,
                      state: CycleState,
                      after_state: CycleState,
                      role: CanonicalRole,
                      kind: CanonicalSourceKind,
                      payload: Vec<u8>,
                      related_source_record_ids: Vec<String>,
                      action: Option<PersistedCycleAction>| {
            let source = CanonicalSourceEnvelope::new(
                CanonicalSourceInput {
                    record_id: record_id.to_owned(),
                    cycle_id: "cycle-split-attempt".to_owned(),
                    source_ref: format!("test:{record_id}"),
                    stage: CanonicalStage::Implementation,
                    role,
                    kind,
                    captured_at: format!("2026-08-25T00:02:{order:02}Z"),
                    runtime: RuntimeProvenance::new(
                        ProvenanceRef::Unavailable,
                        ProvenanceRef::Unavailable,
                        ProvenanceRef::known("logical_agent_id", format!("{record_id}-agent"))
                            .expect("the logical agent should validate"),
                        ProvenanceRef::Unavailable,
                        ProvenanceRef::Unavailable,
                    ),
                    related_source_record_ids,
                },
                payload,
            )
            .expect("the split-attempt source should validate");
            StoredCanonicalSource::new(
                NonZeroU64::new(order).expect("the test order should be nonzero"),
                source,
                CycleStateFingerprint::of(state),
                CycleStateFingerprint::of(after_state),
                action,
            )
        };

        let stage5_state = accepted_delegated_stage(stage_four_state());
        let mut input = stage_eight_injection_input();
        input.dispatch_id = "dispatch-split-stage5".to_owned();
        input.target_role = CanonicalRole::Codegen;
        input.expected_output = STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT.to_owned();
        input.previous_judgment_record_id = "accepted-for-codegen-split".to_owned();
        input.previous_next_decision = NextDecision::Enter(CanonicalStage::Implementation);
        let injection =
            CompleteDelegatedInjection::new_with_return_correlation(stage5_state, input)
                .expect("the split Stage 5 injection should validate");
        let attempt_sequence = injection.attempt().sequence();
        let injection_record = stored(
            1,
            "split-injection",
            stage5_state,
            stage5_state,
            CanonicalRole::Codegen,
            CanonicalSourceKind::InjectionBundle,
            injection.encode(),
            Vec::new(),
            None,
        );
        let mut returned = format!(
            "{}\n{}\n{{\"schema\":\"xavi.stage-code-change-set.v1\",\"outcome\":\"no-change\",\"unavailable_reason\":null,\"correction_bases\":[],\"files\":[]}}",
            injection.delegated_return_correlation_line(),
            StageCodeChangeSetV1::HEADER,
        )
        .into_bytes();
        let json_end = returned.len() - 1;
        returned.splice(json_end..json_end, vec![b' '; 9 * 1024 * 1024]);
        let return_record = stored(
            2,
            "split-return",
            stage5_state,
            stage5_state,
            CanonicalRole::Codegen,
            CanonicalSourceKind::AgentReturn,
            returned,
            vec!["split-injection".to_owned(), "split-binding".to_owned()],
            None,
        );
        let judgment_transition = stage5_state
            .apply_judgment(
                JudgmentKind::AcceptedForReview,
                "accept the exact split implementation result",
                NextDecision::Enter(CanonicalStage::Review),
            )
            .expect("the Stage 5 result should advance to review");
        let judgment_action = PersistedCycleAction::from_transition(&judgment_transition);
        let after_judgment = judgment_transition.next_state();
        let judgment_record = stored(
            3,
            "split-judgment",
            stage5_state,
            after_judgment,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraJudgment,
            b"accept the exact split implementation result".to_vec(),
            vec!["split-return".to_owned()],
            Some(judgment_action),
        );

        let authority = AttemptAuthorityV1::new(
            "cycle-split-attempt",
            ReportableStageV1::Stage5,
            attempt_sequence,
            "owner-segment",
            vec!["covered-segment".to_owned(), "owner-segment".to_owned()],
            super::super::super::report_reference(&judgment_record)
                .expect("the authority judgment should have a report reference"),
        )
        .expect("the split-attempt authority should validate");
        let mut index = AttemptAuthorityIndex {
            entries: BTreeMap::from([(
                (ReportableStageV1::Stage5.code(), attempt_sequence.get()),
                AttemptAuthorityEntry {
                    full_lineage: vec![&injection_record, &return_record, &judgment_record],
                    authority,
                    include_code_change_set: false,
                    include_review_finding_set: false,
                },
            )]),
        };
        select_typed_evidence(&mut index.entries).unwrap();
        assert!(index.entries.values().all(|entry| entry.include_code_change_set));
        let entry = index
            .entry(ReportableStageV1::Stage5, attempt_sequence)
            .expect("the shared attempt should be indexed");
        let owner_role = index
            .fragment_role(ReportableStageV1::Stage5, attempt_sequence, "owner-segment")
            .expect("the judgment segment should own the attempt");
        let covered_role = index
            .fragment_role(ReportableStageV1::Stage5, attempt_sequence, "covered-segment")
            .expect("the earlier segment should resolve to the owner");
        assert!(matches!(&owner_role, AttemptFragmentRoleV1::Authority(_)));
        assert!(covered_role.is_covered_by());
        assert_eq!(covered_role.owner_report_input_key(), "owner-segment");

        let owner_visible = [&return_record, &judgment_record];
        let covered_visible = [&injection_record];
        let owner_projection_records = if matches!(&owner_role, AttemptFragmentRoleV1::Authority(_))
        {
            entry.full_lineage.as_slice()
        } else {
            owner_visible.as_slice()
        };
        let covered_projection_records =
            if matches!(&covered_role, AttemptFragmentRoleV1::Authority(_)) {
                entry.full_lineage.as_slice()
            } else {
                covered_visible.as_slice()
            };
        let stage8_lineage = BTreeMap::new();
        let (owner_evidence, owner_exchange, _) = attempt_source_projection(
            CanonicalStage::Implementation,
            attempt_sequence,
            owner_projection_records,
            &stage8_lineage,
            true,
            super::super::super::unchanged_evidence_payload,
            &[],
        )
        .expect("the owner should project the full split lineage");
        let (covered_evidence, covered_exchange, _) = attempt_source_projection(
            CanonicalStage::Implementation,
            attempt_sequence,
            covered_projection_records,
            &stage8_lineage,
            true,
            super::super::super::unchanged_evidence_payload,
            &[],
        )
        .expect("the covered fragment should project only its visible evidence");

        let typed = typed_owner_evidence(
            ReportableStageV1::Stage5,
            attempt_sequence,
            owner_projection_records,
        )
        .expect("the authority owner should decode typed evidence");
        assert_eq!(
            validate_exact_agent_return_source(
                owner_projection_records,
                typed
                    .code_change_set
                    .as_ref()
                    .expect("the owner should have exact code changes")
                    .source_reference(),
            )
            .expect("the typed source should resolve to one exact return"),
            (),
        );
        let (decisions, selected) = project_orchestra_decisions(owner_projection_records)
            .expect("the authority owner should project the exact judgment");
        let mut owner = AttemptTimeline::new(
            attempt_sequence,
            owner_evidence,
            owner_exchange,
            None,
            Vec::new(),
        )
        .expect("the owner attempt should validate");
        owner = owner.with_delegated_instruction(
            typed.delegated_instruction.expect("the owner should have the delegated instruction"),
        );
        owner = owner.with_code_change_set(
            typed.code_change_set.expect("the owner should have the change set"),
        );
        owner = owner
            .with_orchestra_decisions(decisions, selected)
            .expect("the owner decision log should validate")
            .with_fragment_role(owner_role);
        let covered = AttemptTimeline::new(
            attempt_sequence,
            covered_evidence,
            covered_exchange,
            None,
            Vec::new(),
        )
        .expect("the covered attempt should validate")
        .with_fragment_role(covered_role);

        assert_eq!(
            owner
                .evidence()
                .iter()
                .map(|evidence| {
                    evidence.reference().expect("owner evidence should be observed").record_id()
                })
                .collect::<Vec<_>>(),
            ["split-injection", "split-return", "split-judgment"],
        );
        assert_eq!(
            covered
                .evidence()
                .iter()
                .map(|evidence| {
                    evidence.reference().expect("covered evidence should be observed").record_id()
                })
                .collect::<Vec<_>>(),
            ["split-injection"],
        );
        assert!(owner.delegated_instruction().is_some());
        assert!(owner.code_change_set().is_some());
        assert_eq!(owner.orchestra_decisions().len(), 1);
        assert!(owner.orchestra_decision().is_some());
        assert!(covered.delegated_instruction().is_none());
        assert!(covered.code_change_set().is_none());
        assert!(covered.review_finding_set().is_none());
        assert!(covered.orchestra_decision().is_none());
        assert!(covered.orchestra_decisions().is_empty());
    }

    #[test]
    fn early_stage_human_judgment_omits_raw_projection_markers() {
        let detail = human_judgment_detail(
            JudgmentKind::Approved,
            "approved facts were confirmed",
            ody_domain::canonical_cycle::NextDecision::Enter(
                CanonicalStage::ImplementationPlanning,
            ),
        );

        assert!(detail.contains("Approved"));
        assert!(detail.contains("approved facts were confirmed"));
        assert!(detail.contains("ImplementationPlanning"));
        for raw_marker in ["captured_at=", "related=[", "payload="] {
            assert!(!detail.contains(raw_marker));
        }
    }

    #[test]
    fn stage8_selective_return_preserves_counts_in_frozen_report_projection() {
        use ody_domain::canonical_delegation::STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT;
        use serde_json::json;

        // Authority/provenance validation belongs to lifecycle; this exercises its report consumer.
        let frozen = json!([
            {"key":"source","sha256":"a".repeat(64)},
            {"key":"envelope","sha256":"b".repeat(64)},
            {"key":"binary","sha256":"c".repeat(64)}
        ]);
        let origin = json!({"record_id":"original-return","order":1,
            "payload_sha256":"d".repeat(64),"envelope_sha256":"e".repeat(64)});
        let checks = (1..=18).map(|n| json!({
            "id":format!("C{n:02}"),"acceptance":"required result","inputs":frozen,
            "environment_sensitive":false,"action":if n<=16 {
                json!({"kind":"adopt","source":origin})
            } else {json!({"kind":"execute"})},
            "reason":"current impact reviewed","reviewed_changes":[]
        })).collect::<Vec<_>>();
        let work = json!({"schema":"ody.stage8-work-plan.v1",
            "current_task":"complete all 18 checks","change_summary":"two branches changed",
            "frozen_inputs":frozen,"checks":checks,"execution_order":["C17","C18"],
            "binding":{"cycle_id":"cycle-stage8-cross-segment","attempt":1,
                "session":"runtime-session-1","turn":"runtime-turn-1",
                "cutoff":origin,"approval":origin,"plan":origin}});
        let mut input = stage_eight_injection_input();
        input.expected_output = STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT.into();
        input.stage_work_input = work.to_string();
        let injection = CompleteDelegatedInjection::new_with_return_correlation(
            stage_eight_state(), input,
        ).unwrap();
        let details = json!({"schema":"xavi.stage8-report-evidence.v1",
            "scope":"all 18 required checks","limitations":"report consumer fixture",
            "checks":(1..=18).map(|n| json!({"id":format!("C{n:02}"),
                "name":"required result","method":"direct evidence","actual_result":"PASS",
                "basis":if n<=16 {json!({"kind":"adopted","source":origin})}
                    else {json!({"kind":"executed"})}})).collect::<Vec<_>>(),
            "artifacts":[],"verification":{"schema":"ody.stage8-execution.v1",
                "frozen_before":frozen,"frozen_after":frozen,"executed":["C17","C18"]}});
        let rows = (1..=18).map(|n| format!("CHECK\tC{n:02}\tPASS\n")).collect::<String>();
        let payload = format!("{}\nXAVI_STAGE8_CHECK_MATRIX_V1\n{rows}XAVI_STAGE8_CHECK_MATRIX_END_V1\n{details}",
            injection.delegated_return_correlation_line());
        let injection_record = stored_stage_eight_record(
            1, CanonicalSourceKind::InjectionBundle, injection.encode(),
        );
        let return_record = stored_stage_eight_record(
            2, CanonicalSourceKind::AgentReturn, payload.into_bytes(),
        );
        let matrix = stage8_check_matrix(injection.attempt().sequence(), &[&return_record],
            &[&injection_record, &return_record]).unwrap().unwrap();
        let report = super::super::stage8_check_matrix_json(&matrix);
        assert_eq!(report["execution_summary"], json!({"executed":2,"adopted":16,"unrun":0}));
        assert_eq!(report["rows"].as_array().unwrap().len(), 18);
        assert_eq!(report["detailed_raw_evidence"], details.to_string());
    }

    #[test]
    fn cross_segment_stage8_lineage_decodes_previous_injection_for_visible_return() {
        let previous_segment_injection = stage_eight_injection();
        let expected_human_return = "XAVI_STAGE8_CHECK_MATRIX_V1\nCHECK\tfocused\tPASS\nCHECK\tdeferred\tUNRUN\nXAVI_STAGE8_CHECK_MATRIX_END_V1";
        let current_segment_return = format!(
            "{}\n{expected_human_return}",
            previous_segment_injection.delegated_return_correlation_line(),
        );
        let human_return = super::super::super::human_agent_return_detail(
            Some(&previous_segment_injection),
            current_segment_return.as_bytes(),
        )
        .expect("a valid typed return should retain its exact body");
        let injection_record = stored_stage_eight_record(
            1,
            CanonicalSourceKind::InjectionBundle,
            previous_segment_injection.encode(),
        );
        let return_record = stored_stage_eight_record(
            2,
            CanonicalSourceKind::AgentReturn,
            current_segment_return.into_bytes(),
        );
        let visible_previous_segment = [&injection_record];
        let visible_current_segment = [&return_record];
        let full_attempt_lineage = [&injection_record, &return_record];

        let previous_segment_matrix = stage8_check_matrix(
            previous_segment_injection.attempt().sequence(),
            &visible_previous_segment,
            &full_attempt_lineage,
        )
        .expect("the injection segment should remain a valid projection");

        let matrix = stage8_check_matrix(
            previous_segment_injection.attempt().sequence(),
            &visible_current_segment,
            &full_attempt_lineage,
        )
        .expect("one exact cross-segment lineage should decode")
        .expect("the declared matrix should be projected onto the return segment");

        assert!(previous_segment_matrix.is_none());
        assert_eq!(matrix.rows().len(), 2);
        assert_eq!(
            matrix.outcome(),
            ody_domain::canonical_delegation::Stage8CheckMatrixOutcome::Unrun,
        );
        assert_eq!(human_return, expected_human_return);
        assert!(!human_return.contains("XAVI_DELEGATED_RETURN_V1"));
    }

    #[test]
    fn case15_revised_instruction_reaches_report_and_matrix_consumers() {
        use ody_domain::canonical_delegation::initial_review::{
            InitialDispatchReview, InitialReviewDecision,
        };
        use ody_domain::canonical_evidence::PersistedControlKind;
        let state = stage_eight_state();
        let original = stage_eight_injection();
        let refs = original.required_source_record_ids().into_iter().map(str::to_owned).collect();
        let first = stored_stage_eight_record_with_state(
            1,
            "initial",
            state,
            state,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::InjectionBundle,
            original.encode(),
            refs,
            None,
        );
        let payload = br#"{"decision":"Revise","summary":"reviewed original instruction","rationale":"the consumer boundary is missing"}"#.to_vec();
        let review_data = InitialDispatchReview {
            injection_id: "initial".into(),
            injection_hash: first.source().payload_hash(),
            attempt_sequence: original.attempt().sequence(),
            source_payload_hash: Sha256Digest::of_payload(&payload),
            decision: InitialReviewDecision::Revise,
            summary: "reviewed original instruction".into(),
            rationale: "the consumer boundary is missing".into(),
        };
        let review = stored_stage_eight_record_with_state(
            2,
            "review",
            state,
            state,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraJudgment,
            payload,
            vec!["initial".into()],
            Some(
                PersistedCycleAction::control(
                    state,
                    PersistedControlKind::InitialDispatchReview,
                    review_data.encode(),
                )
                .unwrap(),
            ),
        );
        let mut input = stage_eight_injection_input();
        input.dispatch_id = "revised-dispatch".into();
        input.purpose = "Verify the actual consumer boundary".into();
        let revised =
            CompleteDelegatedInjection::new_with_return_correlation(state, input).unwrap();
        let mut refs =
            revised.required_source_record_ids().into_iter().map(str::to_owned).collect::<Vec<_>>();
        refs.extend(["initial".into(), "review".into()]);
        let material = stored_stage_eight_record_with_state(
            3,
            "revised",
            state,
            state,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::InjectionBundle,
            revised.encode(),
            refs,
            None,
        );
        let result = stored_stage_eight_record_with_state(4,"result",state,state,CanonicalRole::Test,CanonicalSourceKind::AgentReturn,
            format!("{}\nXAVI_STAGE8_CHECK_MATRIX_V1\nCHECK\tconsumer\tPASS\nXAVI_STAGE8_CHECK_MATRIX_END_V1",revised.delegated_return_correlation_line()).into_bytes(),
            vec!["revised".into(),"binding".into()],None);
        let lineage = [&first, &review, &material, &result];
        let typed =
            typed_owner_evidence(ReportableStageV1::Stage8, revised.attempt().sequence(), &lineage)
                .unwrap();
        let Some(DelegatedInstructionAvailabilityV1::Available(instruction)) =
            typed.delegated_instruction
        else {
            panic!("revised instruction")
        };
        assert_eq!(instruction.purpose(), revised.purpose());
        assert_eq!(
            stage8_check_matrix(revised.attempt().sequence(), &[&result], &lineage)
                .unwrap()
                .unwrap()
                .outcome(),
            ody_domain::canonical_delegation::Stage8CheckMatrixOutcome::Pass
        );
    }

    #[test]
    fn cross_segment_stage8_lineage_rejects_tampered_return() {
        let previous_segment_injection = stage_eight_injection();
        let tampered_current_segment_return = b"XAVI_DELEGATED_RETURN_V1:tampered\nXAVI_STAGE8_CHECK_MATRIX_V1\nCHECK\tfocused\tPASS\nXAVI_STAGE8_CHECK_MATRIX_END_V1";
        let injection_record = stored_stage_eight_record(
            1,
            CanonicalSourceKind::InjectionBundle,
            previous_segment_injection.encode(),
        );
        let return_record = stored_stage_eight_record(
            2,
            CanonicalSourceKind::AgentReturn,
            tampered_current_segment_return.to_vec(),
        );
        let visible_previous_segment = [&injection_record];
        let visible_current_segment = [&return_record];
        let full_attempt_lineage = [&injection_record, &return_record];

        assert_eq!(
            super::super::super::human_agent_return_detail(
                Some(&previous_segment_injection),
                tampered_current_segment_return,
            ),
            None,
        );

        let previous_segment_error = stage8_check_matrix(
            previous_segment_injection.attempt().sequence(),
            &visible_previous_segment,
            &full_attempt_lineage,
        )
        .expect_err("a tampered later return must invalidate the full lineage");
        let tampered = stage8_check_matrix(
            previous_segment_injection.attempt().sequence(),
            &visible_current_segment,
            &full_attempt_lineage,
        )
        .expect_err("a tampered cross-segment return must fail closed");
        assert_eq!(previous_segment_error.kind(), CycleCatalogReadErrorKind::Integrity);
        assert_eq!(tampered.kind(), CycleCatalogReadErrorKind::Integrity);
    }

    #[test]
    fn split_duplicate_stage8_returns_are_an_integrity_error() {
        let injection = stage_eight_injection();
        let exact_return = format!(
            "{}\nXAVI_STAGE8_CHECK_MATRIX_V1\nCHECK\tfocused\tPASS\nXAVI_STAGE8_CHECK_MATRIX_END_V1",
            injection.delegated_return_correlation_line(),
        );
        let injection_record =
            stored_stage_eight_record(1, CanonicalSourceKind::InjectionBundle, injection.encode());
        let previous_segment_return = stored_stage_eight_record(
            2,
            CanonicalSourceKind::AgentReturn,
            exact_return.as_bytes().to_vec(),
        );
        let current_segment_return = stored_stage_eight_record(
            3,
            CanonicalSourceKind::AgentReturn,
            exact_return.into_bytes(),
        );
        let visible_current_segment = [&current_segment_return];
        let full_attempt_lineage =
            [&injection_record, &previous_segment_return, &current_segment_return];

        let error = stage8_check_matrix(
            injection.attempt().sequence(),
            &visible_current_segment,
            &full_attempt_lineage,
        )
        .expect_err("duplicate returns split across segments must fail closed");

        assert_eq!(error.kind(), CycleCatalogReadErrorKind::Integrity);
        assert!(error.detail().contains("여러 하위 담당 반환"));
    }

    #[test]
    fn split_duplicate_stage8_injections_are_an_integrity_error() {
        let injection = stage_eight_injection();
        let previous_segment_injection =
            stored_stage_eight_record(1, CanonicalSourceKind::InjectionBundle, injection.encode());
        let current_segment_injection =
            stored_stage_eight_record(2, CanonicalSourceKind::InjectionBundle, injection.encode());
        let visible_current_segment = [&current_segment_injection];
        let full_attempt_lineage = [&previous_segment_injection, &current_segment_injection];

        let error = stage8_check_matrix(
            injection.attempt().sequence(),
            &visible_current_segment,
            &full_attempt_lineage,
        )
        .expect_err("duplicate injections split across segments must fail closed");

        assert_eq!(error.kind(), CycleCatalogReadErrorKind::Integrity);
        assert!(error.detail().contains("여러 주입 묶음"));
    }

    #[test]
    fn visible_stage8_return_without_injection_is_an_integrity_error() {
        let return_record = stored_stage_eight_record(
            2,
            CanonicalSourceKind::AgentReturn,
            b"visible return without injection".to_vec(),
        );
        let visible_current_segment = [&return_record];
        let full_attempt_lineage = [&return_record];

        let error =
            stage8_check_matrix(NonZeroU64::MIN, &visible_current_segment, &full_attempt_lineage)
                .expect_err("a visible return without its injection must fail closed");

        assert_eq!(error.kind(), CycleCatalogReadErrorKind::Integrity);
        assert!(error.detail().contains("주입 묶음이 없습니다"));
    }

    #[test]
    fn wrong_attempt_nondeclaring_stage8_injection_is_an_integrity_error() {
        let wrong_attempt_injection = wrong_attempt_nondeclaring_stage_eight_injection();
        let injection_record = stored_stage_eight_record(
            1,
            CanonicalSourceKind::InjectionBundle,
            wrong_attempt_injection.encode(),
        );
        let visible_current_segment = [&injection_record];
        let full_attempt_lineage = [&injection_record];

        assert!(!wrong_attempt_injection.declares_stage8_check_matrix_contract());
        let error =
            stage8_check_matrix(NonZeroU64::MIN, &visible_current_segment, &full_attempt_lineage)
                .expect_err("a wrong-attempt injection must fail before its contract is inspected");

        assert_eq!(error.kind(), CycleCatalogReadErrorKind::Integrity);
        assert!(error.detail().contains("다른 단계 또는 시도"));
    }

    #[test]
    fn malformed_stage8_injection_without_return_is_an_integrity_error() {
        let malformed_injection = stored_stage_eight_record(
            1,
            CanonicalSourceKind::InjectionBundle,
            b"not-an-XDI1-injection".to_vec(),
        );
        let visible_current_segment = [&malformed_injection];
        let full_attempt_lineage = [&malformed_injection];

        let error =
            stage8_check_matrix(NonZeroU64::MIN, &visible_current_segment, &full_attempt_lineage)
                .expect_err(
                    "a malformed injection must fail before return availability is inspected",
                );

        assert_eq!(error.kind(), CycleCatalogReadErrorKind::Integrity);
        assert!(error.detail().contains("주입을 해독할 수 없습니다"));
    }

    #[test]
    fn stage8_lineage_without_return_is_none_only_for_zero_or_one_valid_injection() {
        let injection = stage_eight_injection();
        let injection_record =
            stored_stage_eight_record(1, CanonicalSourceKind::InjectionBundle, injection.encode());
        let visible_injection_segment = [&injection_record];
        let full_injection_lineage = [&injection_record];

        assert!(
            stage8_check_matrix(NonZeroU64::MIN, &[], &[])
                .expect("an empty lineage should remain UNRUN")
                .is_none()
        );
        assert!(
            stage8_check_matrix(
                injection.attempt().sequence(),
                &visible_injection_segment,
                &full_injection_lineage,
            )
            .expect("one valid injection without a return should remain UNRUN")
            .is_none()
        );
    }

    #[test]
    fn same_attempt_nonmatrix_lineage_keeps_human_return_without_a_matrix() {
        let injection = correlated_nonmatrix_stage_eight_injection();
        let exact_return = format!(
            "{}\nactual human verification result",
            injection.delegated_return_correlation_line(),
        );
        let injection_record =
            stored_stage_eight_record(1, CanonicalSourceKind::InjectionBundle, injection.encode());
        let return_record = stored_stage_eight_record(
            2,
            CanonicalSourceKind::AgentReturn,
            exact_return.as_bytes().to_vec(),
        );
        let visible_current_segment = [&return_record];
        let full_attempt_lineage = [&injection_record, &return_record];

        let matrix = stage8_check_matrix(
            injection.attempt().sequence(),
            &visible_current_segment,
            &full_attempt_lineage,
        )
        .expect("a valid nonmatrix lineage should remain valid");
        let human = super::super::super::human_agent_return_detail(
            Some(&injection),
            exact_return.as_bytes(),
        )
        .expect("the correlated nonmatrix return should retain its human text");

        assert!(matrix.is_none());
        assert_eq!(human, "actual human verification result");
    }

    #[test]
    fn legacy_noncorrelated_return_has_no_raw_human_projection() {
        let legacy_injection = legacy_stage_eight_injection();
        let raw_return = b"raw UTF-8 preview payload sha256 hash correlation";

        assert!(!legacy_injection.declares_delegated_return_correlation());
        assert_eq!(
            super::super::super::human_agent_return_detail(Some(&legacy_injection), raw_return,),
            None,
        );
    }
}
