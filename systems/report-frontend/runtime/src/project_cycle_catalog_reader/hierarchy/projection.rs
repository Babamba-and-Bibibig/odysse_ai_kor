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
    report_model_error, source_kind_name, stage8_check_matrix_at,
};
use ody_application::ports::cycle_catalog_reader::CycleCatalogReadResult;

struct ReplayedSegmentRecord<'a> {
    record: &'a StoredCanonicalSource,
    records: &'a [StoredCanonicalSource],
    before: CycleState,
    after: CycleState,
}

/// Positions and replay states belong only to this immutable report draft.
#[derive(Debug)]
pub(in crate::project_cycle_catalog_reader) struct ProjectionIndex {
    states: Vec<(CycleState, CycleState, Option<u64>)>,
    verification: BTreeMap<u64, Vec<usize>>,
}

impl ProjectionIndex {
    fn of(draft: &CycleProjectionDraft) -> CycleCatalogReadResult<&Self> {
        if let Some(index) = draft.projection.get() {
            return Ok(index);
        }
        let records = draft.snapshot.records();
        let mut states = Vec::with_capacity(records.len());
        let mut verification = BTreeMap::<u64, Vec<usize>>::new();
        let mut before = CycleState::start();
        for (i, row) in records.iter().enumerate() {
            let after = row.validate_replay(before).map_err(|e| integrity(e.to_string()))?;
            let sequence = factual_attempt_sequence(before, after, row, records);
            if row.source().stage() == CanonicalStage::Verification {
                verification
                    .entry(sequence.ok_or_else(|| integrity("검증 시도가 없습니다"))?)
                    .or_default()
                    .push(i);
            }
            states.push((before, after, sequence));
            before = after;
        }
        if before != draft.snapshot.state() {
            return Err(integrity("보고서 재생 결과가 검증된 작업싸이클 헤드와 다릅니다"));
        }
        Ok(draft.projection.get_or_init(|| Self { states, verification }))
    }

    fn range<'a>(
        &self,
        records: &'a [StoredCanonicalSource],
        start: u64,
        end: u64,
    ) -> Vec<ReplayedSegmentRecord<'a>> {
        let from = records.partition_point(|r| r.order().get() < start);
        let to = records.partition_point(|r| r.order().get() <= end);
        records[from..to]
            .iter()
            .zip(&self.states[from..to])
            .map(|(record, (before, after, _))| ReplayedSegmentRecord {
                record,
                records,
                before: *before,
                after: *after,
            })
            .collect()
    }
}

enum LocalStage8Acceptance {
    None,
    Passed { attempt: SegmentStageAttemptV1, judgment: ReportEvidenceReference, rationale: String },
    Incomplete { outcome: Stage8CheckMatrixOutcome, attempt: SegmentStageAttemptV1, judgment: ReportEvidenceReference, rationale: String },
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
        return Err(integrity("segment result starts after its cutoff"));
    }
    let index = ProjectionIndex::of(draft)?;
    let records = draft.snapshot.records();
    let rows = index.range(records, start_order.get(), end_order.get());
    let local: Vec<_> = rows.iter().collect();
    let entry_record = local
        .first()
        .copied()
        .filter(|r| r.record.order() == start_order)
        .ok_or_else(|| integrity("구간 진입 행이 없습니다"))?;
    let cutoff_record = local
        .last()
        .copied()
        .filter(|r| r.record.order() == end_order)
        .ok_or_else(|| integrity("구간 기준 시점 행이 없습니다"))?;
    let window = |continuation: &CycleContinuationProjectionV1| {
        let order = continuation.destination_entry_anchor().cycle_order();
        index.range(records, order, order.saturating_add(1))
    };
    let incoming_rows = incoming.map(window).unwrap_or_default();
    let entry = project_segment_entry(&incoming_rows, entry_record, incoming)?;
    let stage8 = project_local_stage8_acceptance(&local)?;
    let completed = project_segment_completions(&local, &stage8)?;
    let (successor, exact_recovery_restart) =
        project_segment_successor(&outgoing.map(|(c, _)| window(c)).unwrap_or_default(), outgoing)?;
    let boundary =
        project_segment_boundary(cutoff_record, &local, outgoing, exact_recovery_restart, &stage8)?;
    Ok(SegmentResultV1::new(entry, completed, boundary, successor))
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
            "레거시 연속 수행 기록으로는 도착 구간의 정확한 진입 유형을 입증할 수 없습니다",
        )
        .map_err(report_model_error);
    }
    let (anchor, destination) = effective_continuation_destination(replayed, continuation)?;
    if anchor.record.order() != entry.record.order() {
        return Err(integrity("incoming continuation differs from the segment-result entry row"));
    }
    let Some(attempt) = destination_stage_attempt(destination) else {
        return SegmentEntryResultV1::unavailable(
            "도착 구간 진입 재생에 비종결 단계 시도가 없습니다",
        )
        .map_err(report_model_error);
    };
    let Some(origin) = destination_entry_origin(destination) else {
        return SegmentEntryResultV1::unavailable(
            "도착 구간 진입 전환을 정확히 분류할 수 없습니다",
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
                        && action.kind().is_report_acceptance()
                        && action.next() == NextDecision::Enter(CanonicalStage::ReportClose)
            )
        })
        .collect::<Vec<_>>();
    if accepted.windows(2).any(|pair| !local.iter().any(|item|
        item.record.order() > pair[0].record.order()
            && item.record.order() < pair[1].record.order()
            && ody_application::services::stage_transition::is_record(item.record))) {
        return Err(integrity(
            "one cutoff-local segment contains multiple accepted Stage 8 judgments",
        ));
    }
    let Some(accepted) = accepted.last().copied() else {
        return Ok(LocalStage8Acceptance::None);
    };
    let Some(PersistedCycleAction::Judgment(action)) = accepted.record.action() else {
        unreachable!("accepted Stage 8 selection requires its judgment action")
    };
    let attempt_sequence = action.expected_attempt_sequence();
    let mut attempt_records = Vec::new();
    for item in local
        .iter()
        .copied()
        .filter(|item| item.record.order() <= accepted.record.order() && item.record.source().stage() == CanonicalStage::Verification)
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
            reason: "채택된 Stage 8 시도에 구간 기준점까지의 로컬 범위 내 완전한 주입/반환 쌍이 없습니다"
                .to_owned(),
            judgment_order: accepted.record.order(),
        });
    }
    let matrix = stage8_check_matrix_at(
        attempt_sequence,
        &attempt_records,
        &attempt_records,
        accepted.records,
        accepted.record.order().get(),
    )?;
    let Some(matrix) = matrix else {
        return Ok(LocalStage8Acceptance::Unavailable {
            reason: "채택된 Stage 8 시도에 구간 기준점까지의 로컬 범위 내 정형 검사 매트릭스가 없습니다".to_owned(),
            judgment_order: accepted.record.order(),
        });
    };
    if !matrix.outcome().accepts_report_judgment(action.kind(), action.next()) {
        return Err(integrity("Stage 8 report acceptance conflicts with its cutoff-local matrix"));
    }
    if !matrix.outcome().requirements_satisfied() {
        return Ok(LocalStage8Acceptance::Incomplete {
            outcome: matrix.outcome(),
            attempt: SegmentStageAttemptV1::new(action.expected_stage(), action.expected_attempt_sequence()),
            judgment: super::super::report_reference(accepted.record)?,
            rationale: action.rationale().to_owned(),
        });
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
                    "accepted Stage 8 completion lacks its exact local matrix result",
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
        LocalStage8Acceptance::Incomplete { outcome, attempt, judgment, rationale }
            if judgment.record_order() == cutoff.record.order() => {
                return SegmentBoundaryResultV1::available(
                    if *outcome == Stage8CheckMatrixOutcome::Fail { SegmentBoundaryKindV1::Failed }
                    else { SegmentBoundaryKindV1::InProgress },
                    *attempt, rationale, judgment.clone()).map_err(report_model_error);
            }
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
                (cutoff.record, "정본 시도가 구간 기준점에서 대기 중입니다"),
                |(item, action)| (item.record, action.rationale()),
            );
            boundary_available(SegmentBoundaryKindV1::Waiting, attempt, reason, source)
        }
        CycleStateView::Blocked(attempt) => {
            let (kind, source, reason) = boundary_judgment.map_or(
                (
                    SegmentBoundaryKindV1::Blocked,
                    cutoff.record,
                    "정본 시도가 구간 기준점에서 계속 차단된 상태입니다",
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
                (cutoff.record, "중단 인계가 구간 기준점에서 아직 대기 중입니다"),
                |(item, action)| (item.record, action.rationale()),
            );
            boundary_available(SegmentBoundaryKindV1::Interrupted, attempt, reason, source)
        }
        CycleStateView::InterruptedHandoffComplete => {
            let Some((item, action)) = boundary_judgment else {
                return SegmentBoundaryResultV1::unavailable(
                    "완료된 중단 처리에 구간 기준점까지의 로컬 범위 내 판정 시도가 없습니다",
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
                (cutoff.record, "정본 작업이 구간 기준점에서 계속 진행 중입니다")
            };
            let kind = if matches!(cutoff.after.view(), CycleStateView::Active(_)) {
                active_segment_boundary_kind(exact_recovery_restart)
            } else {
                SegmentBoundaryKindV1::InProgress
            };
            boundary_available(kind, attempt, reason, source)
        }
        CycleStateView::EarlyTerminated(attempt) => {
            let Some((item, action)) = boundary_judgment
                .filter(|(_, action)| action.kind() == JudgmentKind::PlanChangeTerminated)
            else {
                return SegmentBoundaryResultV1::unavailable(
                    "계획 변경 종료에 해당 마감 시점의 로컬 종료 판정이 없습니다",
                ).map_err(report_model_error);
            };
            boundary_available(SegmentBoundaryKindV1::EarlyTermination, attempt,
                action.rationale(), item.record)
        }
        CycleStateView::FinalClose
            if boundary_judgment
                .is_some_and(|(_, action)| matches!(action.kind(), JudgmentKind::FailureTerminated | JudgmentKind::OperationalFailureTerminated)) =>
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
            "구간 기준점에 보고 가능한 비종결 단계 시도가 없습니다",
        )
        .map_err(report_model_error),
        _ => SegmentBoundaryResultV1::unavailable(
            "구간 기준점의 상태가 지원하는 결과 투영 범위를 벗어납니다",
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
        let _ = stage8_check_matrix_at(
            attempt_sequence,
            &attempt_records,
            &attempt_records,
            cutoff.records,
            cutoff.record.order().get(),
        )?;
        return Err(integrity(
            "Stage 8 correction evidence did not retain one exact injection/return pair",
        ));
    }
    if injection_count != 1 || return_count != 1 {
        return SegmentBoundaryResultV1::unavailable(
            "Stage 8 수정 판정에 구간 기준점까지의 로컬 범위 내 완전한 주입/반환 쌍이 없습니다",
        )
        .map(Some)
        .map_err(report_model_error);
    }

    let Some(matrix) = stage8_check_matrix_at(
        attempt_sequence,
        &attempt_records,
        &attempt_records,
        cutoff.records,
        cutoff.record.order().get(),
    )?
    else {
        return SegmentBoundaryResultV1::unavailable(
            "8단계 수정 판단에 기준 시점까지의 구간 내 타입 지정 행렬이 없습니다",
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
        Stage8CheckMatrixOutcome::Pass | Stage8CheckMatrixOutcome::RequiredSetSatisfied => Err(integrity(
            "Stage 8 correction conflicts with satisfied active requirements in the cutoff-local matrix",
        )),
    }
}

fn is_stage8_correction_route(kind: JudgmentKind, next: NextDecision) -> bool {
    matches!((kind, next),
        (JudgmentKind::VerificationCorrectionRequired, NextDecision::Enter(CanonicalStage::Correction))
        | (JudgmentKind::VerificationPlanRevisionRequired, NextDecision::Enter(CanonicalStage::OrchestraPlan)))
}


fn project_segment_successor(
    replayed: &[ReplayedSegmentRecord<'_>],
    outgoing: Option<(&CycleContinuationProjectionV1, &str)>,
) -> CycleCatalogReadResult<(SegmentSuccessorResultV1, bool)> {
    let Some((continuation, segment_id)) = outgoing else {
        let unavailable = SegmentSuccessorResultV1::unavailable(
            "이 보고 기준점에서 정확한 후속 구간이 보이지 않습니다",
        )
        .map_err(report_model_error)?;
        return Ok((unavailable, false));
    };
    if continuation.detection_mode() == ContinuationDetectionModeV1::LegacyDetectedOnNextSession {
        let unavailable = SegmentSuccessorResultV1::unavailable(
            "레거시 연속 수행 기록으로는 정확한 후속 시도를 입증할 수 없습니다",
        )
        .map_err(report_model_error)?;
        return Ok((unavailable, false));
    }
    if continuation.destination_segment_id() != segment_id {
        return Err(integrity(
            "segment successor identity differs from its continuation projection",
        ));
    }
    let (anchor, destination) = effective_continuation_destination(replayed, continuation)?;
    let Some(attempt) = destination_stage_attempt(destination) else {
        let unavailable = SegmentSuccessorResultV1::unavailable(
            "후속 도착 구간 재생에 비종결 단계 시도가 없습니다",
        )
        .map_err(report_model_error)?;
        return Ok((unavailable, false));
    };
    let Some(kind) = destination_successor_kind(destination) else {
        let unavailable = SegmentSuccessorResultV1::unavailable(
            "후속 도착 구간의 전환을 정확히 분류할 수 없습니다",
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
        .ok_or_else(|| integrity("continuation destination entry order is zero"))?;
    let anchor_index = replayed
        .iter()
        .position(|item| item.record.order() == destination_order)
        .ok_or_else(|| integrity("continuation destination row is absent from canonical replay"))?;
    let anchor = &replayed[anchor_index];
    if continuation.destination_entry_anchor().record_id() != anchor.record.source().record_id() {
        return Err(integrity(
            "continuation destination entry identity differs from canonical replay",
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
        .ok_or_else(|| integrity("direct recovery retry has no replay-before attempt"))?;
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
        NonZeroU64::new(sequence).ok_or_else(|| integrity("segment entry attempt is zero"))?,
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
            "continuation progress differs from its destination-prefix stage attempt",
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
            return Err(integrity("attempt authority index requires one or more segment ranges"));
        }
        let index = ProjectionIndex::of(draft)?;
        let mut grouped = BTreeMap::<
            (u8, u64),
            (Vec<&StoredCanonicalSource>, Vec<String>, BTreeMap<String, Vec<String>>),
        >::new();
        for (record, (_, _, sequence)) in draft.snapshot.records().iter().zip(&index.states) {
            if record.source().stage().number() <= CanonicalStage::Verification.number() {
                let memberships = ranges
                    .iter()
                    .filter(|range| range.contains(record.order()))
                    .map(|range| range.report_input_key.clone())
                    .collect::<Vec<_>>();
                if !memberships.is_empty() {
                    let sequence =
                        sequence.ok_or_else(|| integrity("보고 가능한 시도가 없습니다"))?;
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
        }

        let mut entries = BTreeMap::new();
        for ((stage_code, attempt_sequence), (full_lineage, fragments, memberships)) in grouped {
            let authority_record = full_lineage
                .iter()
                .rev()
                .copied()
                .find(|record| matches!(record.action(), Some(PersistedCycleAction::Judgment(_))))
                .or_else(|| full_lineage.last().copied())
                .ok_or_else(|| integrity("attempt authority lineage is empty"))?;
            let owners = memberships
                .get(authority_record.source().record_id())
                .ok_or_else(|| integrity("attempt authority record has no report-input owner"))?;
            let [owner_report_input_key] = owners.as_slice() else {
                return Err(integrity(
                    "attempt authority record belongs to zero or multiple report-input fragments",
                ));
            };
            let stage = ReportableStageV1::try_from_code(stage_code).map_err(|_| {
                integrity("attempt authority stage is outside Stage 1 through Stage 8")
            })?;
            let attempt_sequence = NonZeroU64::new(attempt_sequence)
                .ok_or_else(|| integrity("attempt authority sequence is zero"))?;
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
            .ok_or_else(|| integrity("attempt is absent from the shared authority index"))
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
                "report-input fragment is absent from attempt authority lineage",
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
    PartialReport,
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
    } else if action.kind() == JudgmentKind::PartialWorkForReport
        && action.next() == ody_domain::canonical_cycle::NextDecision::Enter(CanonicalStage::ReportClose)
    {
        TypedEvidenceDisposition::PartialReport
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
        return Err(integrity("typed evidence source does not resolve to a canonical AgentReturn"));
    };
    if exact_returns.next().is_some() {
        return Err(integrity(
            "typed evidence source resolves to multiple canonical AgentReturn records",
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
            .map_err(|_| integrity("invalid reportable stage code"))?;
        let mut attempts = Vec::new();
        for (attempt_sequence, records) in grouped_attempts {
            let attempt_sequence = NonZeroU64::new(attempt_sequence)
                .ok_or_else(|| integrity("attempt sequence is zero"))?;
            let canonical_stage = records[0].source().stage();
            let authority_entry = if reporter_contract_version.uses_authority_owner() {
                Some(
                    authority_index
                        .ok_or_else(|| integrity("V2 report projection lacks its authority index"))?
                        .entry(stage, attempt_sequence)?,
                )
            } else {
                None
            };
            let fragment_role =
                authority_entry
                    .map(|_| {
                        authority_index
                            .expect("V2 authority entry requires its index")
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
                    .expect("a V2 typed owner always has one shared authority entry");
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
                    stage8_check_matrix_at(attempt_sequence, projection_records, attempt_lineage, draft.snapshot.records(), end_order.get())?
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
            .map_err(|_| integrity("invalid reportable stage code"))?;
        if stage == ReportableStageV1::Stage9 {
            return Err(integrity(
                "pre-reporter Stage 9 evidence packet contains Stage 9 evidence",
            ));
        }
        for (attempt_sequence, records) in grouped_attempts {
            let attempt_sequence = NonZeroU64::new(attempt_sequence)
                .ok_or_else(|| integrity("attempt sequence is zero"))?;
            let authority_entry = if reporter_contract_version.uses_authority_owner() {
                Some(
                    authority_index
                        .ok_or_else(|| {
                            integrity("V2 reporter projection lacks its authority index")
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
                            integrity(format!("delegated instruction cannot decode: {error}"))
                        })?;
                        String::from_utf8(injection.exact_prompt().to_vec()).map_err(|_| {
                            integrity("delegated instruction exact prompt is not valid UTF-8")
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
                stage8_check_matrix_at(
                    attempt_sequence,
                    records,
                    attempt_lineage,
                    draft.snapshot.records(),
                    end_order.get(),
                )?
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
        return Err(integrity("report segment starts after its cutoff"));
    }
    let index = ProjectionIndex::of(draft)?;
    let records = draft.snapshot.records();
    let from = records.partition_point(|r| r.order() < start_order);
    let to = records.partition_point(|r| r.order() <= end_order);
    let mut grouped: BTreeMap<u8, BTreeMap<u64, Vec<&StoredCanonicalSource>>> = BTreeMap::new();
    let mut stage8_lineage = BTreeMap::new();
    let mut selected = Vec::new();
    let has_start = records.get(from).is_some_and(|r| r.order() == start_order);
    let has_end = to > 0 && records[to - 1].order() == end_order;
    let mut report_only = true;
    for (record, (before, _, sequence)) in records[from..to].iter().zip(&index.states[from..to]) {
        let stage = record.source().stage();
        report_only &= stage == CanonicalStage::ReportClose
            && before.attempt().is_some_and(|a| a.stage() == stage);
        if stage.number() > CanonicalStage::Verification.number() {
            continue;
        }
        let attempt = sequence.ok_or_else(|| integrity("선택된 보고 시도가 없습니다"))?;
        if stage == CanonicalStage::Verification {
            stage8_lineage.entry(attempt).or_insert_with(|| {
                index.verification[&attempt].iter().map(|i| &records[*i]).collect()
            });
        }
        grouped.entry(stage.number()).or_default().entry(attempt).or_default().push(record);
        selected.push(record);
    }
    if selected.is_empty() && !(has_start && has_end && report_only) {
        return Err(integrity("report segment contains no Stage 1 through Stage 8 rows"));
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

pub(in crate::project_cycle_catalog_reader) fn reviewed_untyped_return(
    injection: &CompleteDelegatedInjection,
    full_lineage: &[&StoredCanonicalSource],
) -> CycleCatalogReadResult<bool> {
    let stage = ReportableStageV1::try_from_code(injection.attempt().stage().number())
        .map_err(|error| integrity(error.to_string()))?;
    if !matches!(typed_evidence_disposition(stage, full_lineage),
        TypedEvidenceDisposition::PartialReport | TypedEvidenceDisposition::Retry)
    {
        return Ok(false);
    }
    // A reviewed failure without a typed model must retain its correlated body.
    // Use the same lineage checks and model decision as both report projections.
    let typed = typed_owner_evidence(stage, injection.attempt().sequence(), full_lineage)?;
    Ok(typed.code_change_set.is_none() && typed.review_finding_set.is_none())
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
            "one delegated attempt contains duplicate injection or return records",
        ));
    }
    let Some(injection_record) = selected_injection else {
        if !returns.is_empty() {
            return Err(integrity("delegated return has no correlated injection"));
        }
        return Ok(TypedOwnerEvidence {
            delegated_instruction: Some(
                DelegatedInstructionAvailabilityV1::unavailable(
                    DevelopmentEvidenceUnavailableOriginV1::Missing,
                    "위임 지시 주입이 관측되지 않았습니다",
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
                        "위임 지시 주입을 정확히 디코딩할 수 없습니다",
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
        return Err(integrity("delegated injection belongs to a different stage or attempt"));
    }
    let delegated_instruction = DelegatedInstructionAvailabilityV1::Available(
        DelegatedInstructionV1::new(
            injection.target_role(),
            injection.purpose(),
            injection.work_information(),
            injection.approved_scope().ok_or_else(|| integrity("product-stage instruction has no actual approval"))?,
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
        return Err(integrity("delegated return lacks exact injection and binding lineage"));
    };
    if return_injection_id != injection_record.source().record_id()
        || return_record.source().stage().number() != stage.code()
    {
        return Err(integrity(
            "delegated typed evidence return is not correlated to this exact attempt injection",
        ));
    }
    let source_reference = super::super::report_reference(return_record)?;
    let disposition = typed_evidence_disposition(stage, full_lineage);
    let mut typed = TypedOwnerEvidence {
        delegated_instruction: Some(delegated_instruction),
        ..TypedOwnerEvidence::default()
    };
    if disposition == TypedEvidenceDisposition::PartialReport {
        // The canonical reader has validated the reporting judgment. Bind this
        // projection to its exact reviewed return before omitting a success model.
        // Both the timeline and reporter packet use this same decision; malformed
        // Accepted/Other evidence still reaches the strict decoders below.
        let entry = full_lineage.iter().rev()
            .find(|record| matches!(record.action(), Some(PersistedCycleAction::Judgment(_))))
            .ok_or_else(|| integrity("부분 보고서 투영에 해당 판단이 없습니다"))?;
        let partial = ody_application::services::partial_report::decode(entry.source())
            .map_err(|error| integrity(format!("부분 보고서 투영을 디코딩할 수 없습니다: {error}")))?;
        if partial.cycle != injection.cycle_id()
            || partial.from_stage != stage.code()
            || partial.from_attempt != attempt_sequence.get()
            || entry.source().cycle_id() != injection.cycle_id()
            || entry.source().stage().number() != stage.code()
            || return_record.source().cycle_id() != injection.cycle_id()
            || partial.request.reviewed_return.as_deref() != Some(return_record.source().record_id())
            || !partial.returns.contains(
                &ody_application::services::stage_transition::SourceRef::of(return_record))
        {
            return Err(integrity("부분 보고서 투영이 검토된 정확한 반환과 일치하지 않습니다"));
        }
        return Ok(typed);
    }
    match stage {
        ReportableStageV1::Stage5 | ReportableStageV1::Stage7 if injection.declares_stage_code_change_set_contract() => {
            typed.code_change_set = retain_decoded_typed_evidence(
                ody_application::services::code_change_evidence::decode_return(
                    &injection, full_lineage, return_record.source().payload(), source_reference),
                disposition, "stored code-change")?;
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
            "accepted or non-retry {family} evidence cannot decode: {error}"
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
                integrity(format!("frozen V2 reporter input cannot decode: {error}"))
            })?;
        if packet.get("format_identifier").and_then(serde_json::Value::as_str)
            != Some(self.format_identifier())
            || packet.get("triggering_logical_cycle_id").and_then(serde_json::Value::as_str)
                != Some(draft.cycle_id.as_str())
        {
            return Err(integrity(
                "frozen V2 reporter input differs from its triggering cycle binding",
            ));
        }
        let attempts = packet
            .get("attempts")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| integrity("frozen V2 reporter input lacks its attempt array"))?;
        let entries = developer_presentations.into_entries();
        if attempts.is_empty() || attempts.len() != entries.len() {
            return Err(integrity(
                "accepted V2 reporter output differs from its frozen attempt cardinality",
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
                integrity("accepted V2 reporter chain has no first Stage 1 UserBoundary")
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
                "frozen V2 reporter input must bind the first UserBoundary to exactly one attempt",
            ));
        };
        let selected_attempt = &attempts[*selected_index];
        let report_input_key = selected_attempt
            .get("report_input_key")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| integrity("selected V2 Stage 1 attempt lacks its report-input key"))?
            .to_owned();
        let sequence = selected_attempt
            .get("attempt_sequence")
            .and_then(serde_json::Value::as_u64)
            .and_then(NonZeroU64::new)
            .ok_or_else(|| integrity("selected V2 Stage 1 attempt sequence is invalid"))?;
        if selected_attempt.get("stage").and_then(serde_json::Value::as_u64) != Some(1) {
            return Err(integrity("the first UserBoundary presentation is not owned by Stage 1"));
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
            .expect("validated presentation cardinality contains the selected entry");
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
                "selected Stage 1 presentation does not bind the first UserBoundary exactly once",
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
                "record {:?} cannot replay for frozen V2 source binding: {error}",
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
                return Err(integrity("canonical reportable source identity is duplicated"));
            }
        }
        replay_state = next_state;
    }
    if replay_state != draft.snapshot.state() {
        return Err(integrity("frozen V2 source replay did not match the canonical snapshot"));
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
        .ok_or_else(|| integrity("frozen V2 attempt lacks its logical cycle"))?;
    let report_input_key = attempt
        .get("report_input_key")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| integrity("frozen V2 attempt lacks its report-input key"))?;
    let stage = attempt
        .get("stage")
        .and_then(serde_json::Value::as_u64)
        .filter(|stage| (1..=8).contains(stage))
        .ok_or_else(|| integrity("frozen V2 attempt stage is invalid"))?;
    let attempt_sequence = attempt
        .get("attempt_sequence")
        .and_then(serde_json::Value::as_u64)
        .filter(|sequence| *sequence != 0)
        .ok_or_else(|| integrity("frozen V2 attempt sequence is invalid"))?;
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
            "accepted V2 presentation key differs from its frozen owner attempt",
        ));
    }

    let source_ids = attempt
        .get("source_record_ids")
        .and_then(serde_json::Value::as_array)
        .filter(|ids| !ids.is_empty())
        .ok_or_else(|| integrity("frozen V2 attempt has no source-record set"))?;
    // V4 omits observed source wrappers for delegated stages. The immutable IDs still bind to
    // the validated canonical records below; older inputs and early stages retain exact refs.
    let compact_sources = matches!(reporter_contract_version.evidence_version(), Stage9ReporterContractVersion::V4 | Stage9ReporterContractVersion::V5 | Stage9ReporterContractVersion::V6 | Stage9ReporterContractVersion::V7)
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
        .ok_or_else(|| integrity("frozen V2 source evidence cardinality is invalid"))?;
    if entry.source_record_ids().len() != source_ids.len() {
        return Err(integrity(
            "accepted V2 presentation source cardinality differs from its frozen input",
        ));
    }
    let mut records = Vec::with_capacity(source_ids.len());
    for (index, source_id) in source_ids.iter().enumerate() {
        let source_id = source_id
            .as_str()
            .ok_or_else(|| integrity("frozen V2 source-record identity is invalid"))?;
        let source = canonical_sources
            .get(source_id)
            .ok_or_else(|| integrity("frozen V2 source-record identity is not canonical"))?;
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
                "accepted V2 presentation source differs from its canonical frozen evidence",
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
        .ok_or_else(|| integrity("frozen V2 authority lineage is empty"))?;
    let authority = attempt
        .get("authority")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| integrity("frozen V2 attempt has no authority owner"))?;
    let owner = authority.get("owner_report_input_key").and_then(serde_json::Value::as_str);
    let lineage = authority
        .get("lineage_report_input_keys")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| integrity("frozen V2 authority has no report-input lineage"))?;
    let mut unique_lineage = BTreeSet::new();
    for value in lineage {
        let value = value
            .as_str()
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| integrity("frozen V2 authority lineage key is invalid"))?;
        if !unique_lineage.insert(value) {
            return Err(integrity("frozen V2 authority contains duplicate report-input lineage"));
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
            "frozen V2 authority identity, owner, lineage, or source is inconsistent",
        ));
    }
    if matches!(authority_record.action(), Some(PersistedCycleAction::Judgment(_))) {
        let decisions = attempt
            .get("orchestra_decisions")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| integrity("frozen V2 attempt lacks its authority decision log"))?;
        let last_reference = decisions.last().and_then(|decision| decision.get("source_reference"));
        if !frozen_reference_matches(last_reference, authority_record) {
            return Err(integrity("frozen V2 authority differs from the final attempt decision"));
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
            "Stage 9 developer presentation key differs from the visible attempt",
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
        .ok_or_else(|| integrity("Stage 9 reporter omitted a visible developer presentation"))?;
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
            "record {:?} has no factual Stage {} attempt",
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
        || not_observed_evidence("이 기준점에서 Stage 8 검증은 UNRUN 상태였습니다"),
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
        .unwrap_or(not_observed_evidence("Failed 또는 Blocked인 Stage 8 판정이 관측되지 않았습니다")?);
    let unrun = if stage_summary(timelines, 8).is_none() {
        not_observed_evidence("UNRUN: 이 기준점에 Stage 8 근거가 없습니다")?
    } else {
        ReportEvidence::not_applicable("Stage 8 근거가 있으므로 검증은 UNRUN 상태가 아닙니다")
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
                || format!("{} 근거가 기록되었습니다", source_kind_name(record.source().kind())),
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
            format!("대기/재개 {:?}이(가) 기록되었습니다", action.reason())
        }
        PersistedCycleAction::Control(action) => {
            format!("제어 {:?}이(가) 기록되었습니다", action.kind())
        }
        PersistedCycleAction::DelegatedDispatch(_) => {
            "위임 전달 경계가 기록되었습니다".to_owned()
        }
        PersistedCycleAction::DelegatedRuntimeStart(_) => {
            "위임 런타임 시작이 기록되었습니다".to_owned()
        }
        PersistedCycleAction::DelegatedEarlyStop(_) => {
            "위임 실행의 조기 Stop이 기록되었습니다".to_owned()
        }
    }
}

fn human_judgment_detail(
    kind: JudgmentKind,
    rationale: &str,
    next: ody_domain::canonical_cycle::NextDecision,
) -> String {
    format!("오케스트라 판정 {kind:?}; rationale={rationale}; next={next:?}")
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
