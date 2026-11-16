//! Exact canonical-to-history composition for a detected next-session continuation.

use std::path::Path;

use ody_application::ports::canonical_evidence_store::{
    CanonicalCommitReceipt, StoredCanonicalSource,
};
use ody_application::ports::project_history_store::ProjectHistoryReader;
use ody_application::services::canonical_evidence_service::{
    CanonicalPrefixReadService,
};
use ody_application::services::close_lifecycle_service::CloseLifecycleService;
use ody_application::services::control_boundary_service::{
    recovery_handoff_record_is_exact, stored_recovery_source_is_exact,
};
use ody_application::services::delegated_lifecycle_service::{
    DelegatedLifecycleService, DurableDelegatedLifecycleView,
};
use ody_application::services::next_operation_service::{
    NextOperation, NextOperationDisposition, NextOperationService,
};
use ody_application::services::project_history_reconciliation_service::{
    DetectedCrossSessionContinuationInputV1, ProjectHistoryReconciliationService,
};
use ody_domain::canonical_cycle::{
    CanonicalStage, CycleState, CycleStateView, JudgmentKind, StageAttempt, WaitReason,
};
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceKind, PersistedCycleAction, Sha256Digest,
};
use ody_domain::project_history::{
    CanonicalAnchorV1, ContinuationDetectionModeV1, CycleContinuationProjectionV1,
    LifecyclePhaseV1, LifecycleStageV1, ProjectHistoryLifecycleV1, StageAttemptV1,
};
use ody_evidence_db::{CanonicalEvidenceStoreFactory, ProjectHistoryStoreFactory};

use super::{
    EntryResult, FirstAdmissionCompositionDisposition, lifecycle_disposition, resolve_history_path,
    validate_current_cycle_authority,
};
use crate::codex_hook_entrypoint::stored_source_is_formal_turn;

const LEGACY_CONTINUATION_REASON: &str =
    "continuation detected on the next formal session without a prior exit boundary";
const LEGACY_CONTINUATION_AUTHORITY: &str = "canonical admitted-formal-owner reconciliation";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecoveryHistoryAction {
    BindContinuation,
    PreservePublishedForFinalClose,
    RejectBeforeWrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecoveryPlan {
    history_action: RecoveryHistoryAction,
    rejection_reason: Option<&'static str>,
    preserve_head: Option<(u64, Sha256Digest)>,
}

impl RecoveryPlan {
    const fn bind_continuation() -> Self {
        Self {
            history_action: RecoveryHistoryAction::BindContinuation,
            rejection_reason: None,
            preserve_head: None,
        }
    }

    const fn preserve_published_for_final_close(
        canonical_head_order: u64,
        canonical_head_hash: Sha256Digest,
    ) -> Self {
        Self {
            history_action: RecoveryHistoryAction::PreservePublishedForFinalClose,
            rejection_reason: None,
            preserve_head: Some((canonical_head_order, canonical_head_hash)),
        }
    }

    const fn reject_before_write(reason: &'static str) -> Self {
        Self {
            history_action: RecoveryHistoryAction::RejectBeforeWrite,
            rejection_reason: Some(reason),
            preserve_head: None,
        }
    }

    pub(crate) const fn history_action(self) -> RecoveryHistoryAction {
        self.history_action
    }

    pub(crate) fn require_canonical_append_allowed(self) -> EntryResult<()> {
        if self.history_action == RecoveryHistoryAction::RejectBeforeWrite {
            return Err(format!(
                "정식 기록 추가 전에 세션 간 복구가 거부됐습니다: {}",
                self.rejection_reason.unwrap_or("지원하지 않는 복구 계획")
            )
            .into());
        }
        Ok(())
    }
}

pub(crate) struct RecoveryPlanFacts<'a> {
    pub(crate) logical_cycle_id: &'a str,
    pub(crate) canonical_cycle_id: &'a str,
    pub(crate) canonical_head_order: u64,
    pub(crate) canonical_head_hash: Sha256Digest,
    pub(crate) canonical_stage: Option<CanonicalStage>,
    pub(crate) canonical_disposition: NextOperationDisposition,
    pub(crate) canonical_operation: Option<NextOperation>,
    pub(crate) lifecycle_phase: LifecyclePhaseV1,
    pub(crate) latest_logical_cycle_id: Option<&'a str>,
    pub(crate) latest_segment_cycle_id: Option<&'a str>,
    pub(crate) latest_publication_cycle_id: Option<&'a str>,
}

pub(crate) struct RecoveryPlanningInput<'a> {
    pub(crate) bootstrap_root: &'a str,
    pub(crate) project_root: &'a str,
    pub(crate) root_logical_agent_id: &'a str,
    pub(crate) canonical_database: &'a Path,
    pub(crate) logical_cycle_id: &'a str,
}

pub(crate) fn classify_recovery_plan(facts: &RecoveryPlanFacts<'_>) -> RecoveryPlan {
    if facts.canonical_cycle_id != facts.logical_cycle_id {
        return RecoveryPlan::reject_before_write(
            "정식 다음 작업 계약이 다른 논리적 작업싸이클에 속합니다",
        );
    }
    if facts.latest_logical_cycle_id != Some(facts.logical_cycle_id)
        || facts.latest_segment_cycle_id != Some(facts.logical_cycle_id)
    {
        return RecoveryPlan::reject_before_write(
            "프로젝트 이력의 현재 작업싸이클이 정식 복구 권한 근거와 다릅니다",
        );
    }
    match facts.lifecycle_phase {
        LifecyclePhaseV1::Active => {
            if facts.canonical_stage == Some(CanonicalStage::FinalReport)
                && facts.canonical_disposition == NextOperationDisposition::Ready
                && facts.canonical_operation == Some(NextOperation::FinalClose)
            {
                return RecoveryPlan::reject_before_write(
                    "활성 프로젝트 이력은 정확한 FinalReport Ready FinalClose 계약을 결속할 수 없습니다",
                );
            }
            let supported_nonterminal = facts.canonical_stage.is_some()
                && !matches!(
                    facts.canonical_disposition,
                    NextOperationDisposition::Terminal
                        | NextOperationDisposition::OutsideCycle
                        | NextOperationDisposition::UnsupportedRecovery
                );
            if supported_nonterminal {
                RecoveryPlan::bind_continuation()
            } else {
                RecoveryPlan::reject_before_write(
                    "활성 프로젝트 이력에 지원되는 미종료 정식 계약이 없습니다",
                )
            }
        }
        LifecyclePhaseV1::Published => {
            if facts.latest_publication_cycle_id != Some(facts.logical_cycle_id) {
                return RecoveryPlan::reject_before_write(
                    "최신 9단계 게시물이 다른 논리적 작업싸이클에 속합니다",
                );
            }
            if facts.canonical_stage == Some(CanonicalStage::FinalReport)
                && facts.canonical_disposition == NextOperationDisposition::Ready
                && facts.canonical_operation == Some(NextOperation::FinalClose)
            {
                RecoveryPlan::preserve_published_for_final_close(
                    facts.canonical_head_order,
                    facts.canonical_head_hash,
                )
            } else {
                RecoveryPlan::reject_before_write(
                    "게시된 프로젝트 이력에는 정확한 FinalReport Ready FinalClose 계약이 필요합니다",
                )
            }
        }
        LifecyclePhaseV1::Paused => RecoveryPlan::reject_before_write(
            "일시 중지된 Project History는 동작 없는 런타임 인계를 수락할 수 없습니다",
        ),
        LifecyclePhaseV1::TerminalPrepared => RecoveryPlan::reject_before_write(
            "종료 준비 상태의 Project History는 런타임 복구를 수락할 수 없습니다",
        ),
        LifecyclePhaseV1::TerminalBound => RecoveryPlan::reject_before_write(
            "종료 결속 상태의 Project History는 런타임 복구를 수락할 수 없습니다",
        ),
        LifecyclePhaseV1::IndependentlyTerminated => RecoveryPlan::reject_before_write(
            "독립적으로 종료된 Project History는 종료 처리된 작업을 재개할 수 없습니다",
        ),
    }
}

pub(crate) fn plan_cross_session_recovery(
    input: &RecoveryPlanningInput<'_>,
) -> EntryResult<RecoveryPlan> {
    let canonical = CanonicalEvidenceStoreFactory::new().load_snapshot(input.canonical_database, input.logical_cycle_id)?;
    let contract = NextOperationService::project_snapshot(input.logical_cycle_id, &canonical)?;

    let history_path = resolve_history_path(input.bootstrap_root)?;
    let metadata = std::fs::symlink_metadata(&history_path)?;
    if !metadata.file_type().is_file() {
        return Err("세션 간 복구에는 기존 일반 이력 파일 하나가 필요합니다".into());
    }
    let store = ProjectHistoryStoreFactory::new().open_read_only(&history_path)?;
    let projects = store.read_project_ids()?;
    let [project_id] = projects.as_slice() else {
        return Err("세션 간 복구에는 저장된 프로젝트가 정확히 하나 필요합니다".into());
    };
    validate_current_cycle_authority(
        input.canonical_database,
        input.logical_cycle_id,
        input.project_root,
        input.root_logical_agent_id,
    )?;
    let lifecycle = store.read_lifecycle(project_id)?;
    Ok(classify_recovery_plan(&RecoveryPlanFacts {
        logical_cycle_id: input.logical_cycle_id,
        canonical_cycle_id: contract.cycle_id(),
        canonical_head_order: contract.snapshot_head_order(),
        canonical_head_hash: contract.snapshot_head_hash(),
        canonical_stage: contract.current_stage(),
        canonical_disposition: contract.disposition(),
        canonical_operation: contract.operation(),
        lifecycle_phase: lifecycle.phase(),
        latest_logical_cycle_id: lifecycle
            .state()
            .logical_cycles()
            .last()
            .map(|cycle| cycle.logical_cycle_id()),
        latest_segment_cycle_id: lifecycle
            .state()
            .segments()
            .last()
            .map(|segment| segment.logical_cycle_id()),
        latest_publication_cycle_id: lifecycle
            .stage9_snapshots()
            .last()
            .map(|snapshot| snapshot.triggering_cycle_id()),
    }))
}

pub(crate) struct DetectedContinuationCompositionInput<'a> {
    pub(crate) bootstrap_root: &'a str,
    pub(crate) project_root: &'a str,
    pub(crate) root_logical_agent_id: &'a str,
    pub(crate) canonical_database: &'a Path,
    pub(crate) logical_cycle_id: &'a str,
    pub(crate) source_owner_record_id: &'a str,
    pub(crate) destination_source: &'a CanonicalSourceEnvelope,
    pub(crate) destination_receipt: CanonicalCommitReceipt,
}

pub(crate) fn apply_recovery_plan(
    plan: RecoveryPlan,
    input: &DetectedContinuationCompositionInput<'_>,
) -> EntryResult<FirstAdmissionCompositionDisposition> {
    match plan.history_action() {
        RecoveryHistoryAction::BindContinuation => {
            persist_detected_cross_session_continuation(input)
        }
        RecoveryHistoryAction::PreservePublishedForFinalClose => {
            let receipt = input.destination_receipt;
            let destination_matches_receipt =
                receipt.envelope_hash() == input.destination_source.envelope_hash();
            let preserves_planned_head = plan.preserve_head.is_some_and(|(order, hash)| {
                (receipt.order().get() == order && receipt.envelope_hash() == hash)
                    || order.checked_add(1) == Some(receipt.order().get())
            });
            if !destination_matches_receipt || !preserves_planned_head {
                return Err(
                    "게시 상태의 복구 인계가 계획된 정식 기록의 최신 지점과 다릅니다".into()
                );
            }
            Ok(FirstAdmissionCompositionDisposition::AlreadyPresent)
        }
        RecoveryHistoryAction::RejectBeforeWrite => {
            plan.require_canonical_append_allowed()?;
            unreachable!("rejected recovery plan must fail before composition")
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn persist_detected_cross_session_continuation(
    input: &DetectedContinuationCompositionInput<'_>,
) -> EntryResult<FirstAdmissionCompositionDisposition> {
    let destination = input.destination_source;
    let runtime = destination.runtime();
    let destination_session_id = runtime
        .runtime_session_ref()
        .value()
        .ok_or("계속 진행하려면 대상 세션의 식별자가 알려져 있어야 합니다")?;
    let destination_turn_id = runtime
        .runtime_turn_ref()
        .value()
        .ok_or("계속 진행하려면 대상 턴의 식별자가 알려져 있어야 합니다")?;
    let destination_shape = (destination.role() == CanonicalRole::User
        && destination.kind() == CanonicalSourceKind::UserBoundary)
        || (destination.role() == CanonicalRole::User
            && destination.kind() == CanonicalSourceKind::FinalClose);
    if destination.cycle_id() != input.logical_cycle_id
        || !destination_shape
        || destination.runtime().logical_agent_id().value() != Some("xavi-user")
        || input.destination_receipt.envelope_hash() != destination.envelope_hash()
    {
        return Err("정식 계속 진행 대상이 타입이 지정된 수신 기록과 다릅니다".into());
    }

    let canonical = CanonicalEvidenceStoreFactory::new().load_snapshot(input.canonical_database, input.logical_cycle_id)?;
    let records = canonical.records();
    let destination_index = usize::try_from(input.destination_receipt.order().get() - 1)?;
    let stored_destination = records
        .get(destination_index)
        .filter(|stored| {
            stored.source() == destination
                && stored.order() == input.destination_receipt.order()
                && stored.after_state() == input.destination_receipt.state()
        })
        .ok_or("정식 계속 진행 대상의 정확한 재조회 결과가 다릅니다")?;
    let termination_destination = destination_index + 1 == records.len()
        && matches!(
            stored_destination.action(),
            Some(PersistedCycleAction::Judgment(action))
                if action.kind() == JudgmentKind::UserTerminated
        )
        && CloseLifecycleService::new(
            CanonicalEvidenceStoreFactory::new().open_read_only(input.canonical_database)?,
        )
        .validate_exact_user_termination_final_close(input.logical_cycle_id)
        .is_ok();
    let state_before = canonical
        .replay_before_source(input.destination_receipt.order(), destination.record_id())?;
    let destination_attempt = match state_before.view() {
        CycleStateView::Waiting { .. } if termination_destination => {
            state_before.attempt().ok_or("정식 계속 진행에 정확한 선행 기록 구간의 시도가 없습니다")?
        }
        CycleStateView::Waiting { reason, .. } => state_before
            .resume_wait(reason)?
            .attempt()
            .ok_or("정식 계속 진행의 대기에서 대상 시도가 생성되지 않았습니다")?,
        _ => {
            state_before.attempt().ok_or("정식 계속 진행에 정확한 선행 기록 구간의 시도가 없습니다")?
        }
    };
    if destination_attempt.stage() != destination.stage() {
        return Err("정식 계속 진행 단계가 정확한 선행 기록 구간의 상태와 다릅니다".into());
    }
    let progress = StageAttemptV1::new(
        lifecycle_stage(destination_attempt.stage()),
        destination_attempt.sequence().get(),
    )?;
    let recovery_prompt_destination = stored_recovery_source_is_exact(records, destination_index);
    let recovery_destination = recovery_handoff_record_is_exact(records, destination_index);
    let formal_destination = if recovery_prompt_destination {
        recovery_destination
    } else {
        stored_source_is_formal_turn(records, destination_index)
    };
    if !formal_destination && !termination_destination {
        return Err(
            "정식 계속 진행 대상이 정확한 정식 담당도 정확한 사용자 종료도 아닙니다"
                .into(),
        );
    }
    let predecessor = destination_index
        .checked_sub(1)
        .and_then(|index| records.get(index))
        .ok_or("정식 계속 진행에 직전 선행 기록이 없습니다")?;
    if formal_destination
        && !destination
            .related_source_record_ids()
            .first()
            .is_some_and(|related| related == predecessor.source().record_id())
    {
        return Err("정식 계속 진행에 직전 선행 기록이 포함돼 있지 않습니다".into());
    }
    let source_owner_index = (0..destination_index)
        .rev()
        .find(|position| stored_source_is_formal_turn(records, *position))
        .ok_or("정식 계속 진행에 정확한 이전 정식 담당이 없습니다")?;
    let source_owner = &records[source_owner_index];
    if source_owner.source().record_id() != input.source_owner_record_id {
        return Err("정식 계속 진행의 출발 원본이 최신의 정확한 정식 담당이 아닙니다".into());
    }
    let source_turn_id = source_owner
        .source()
        .runtime()
        .runtime_turn_ref()
        .value()
        .ok_or("계속 진행의 출발 담당에 런타임 턴 식별자가 없습니다")?;
    let source_session_id = source_owner
        .source()
        .runtime()
        .runtime_session_ref()
        .value()
        .ok_or("계속 진행의 출발 담당에 런타임 세션 식별자가 없습니다")?;
    if source_session_id == destination_session_id {
        return Err("감지된 세션 간 계속 진행이 출발 세션을 재사용했습니다".into());
    }

    let source_tail_anchor =
        stored_anchor(input.canonical_database, input.logical_cycle_id, predecessor)?;
    let destination_anchor =
        stored_anchor(input.canonical_database, input.logical_cycle_id, stored_destination)?;
    let description_prefix = if termination_destination {
        &records[..destination_index]
    } else {
        &records[..=destination_index]
    };
    let history_path = resolve_history_path(input.bootstrap_root)?;
    let metadata = std::fs::symlink_metadata(&history_path)?;
    if !metadata.file_type().is_file() {
        return Err("세션 간 계속 진행에는 기존 일반 이력 파일 하나가 필요합니다".into());
    }
    let store = ProjectHistoryStoreFactory::new().open_existing(&history_path)?;
    let projects = store.read_project_ids()?;
    let [project_id] = projects.as_slice() else {
        return Err("세션 간 계속 진행에는 저장된 프로젝트가 정확히 하나 필요합니다".into());
    };
    validate_current_cycle_authority(
        input.canonical_database,
        input.logical_cycle_id,
        input.project_root,
        input.root_logical_agent_id,
    )?;
    let exact_reason = exact_continuation_reason(
        description_prefix,
        state_before,
        destination_attempt,
        predecessor,
    )?;
    let exact_authority = exact_continuation_authority(
        source_owner.source(),
        destination,
        input.root_logical_agent_id,
        destination_session_id,
        destination_turn_id,
        formal_destination,
    );
    let lifecycle = store.read_lifecycle(project_id)?;
    let (continuation_reason, continuation_authority) = exact_replay_description_pair(
        &lifecycle,
        input.logical_cycle_id,
        source_session_id,
        source_turn_id,
        destination_session_id,
        destination_turn_id,
        &source_tail_anchor,
        &destination_anchor,
        progress,
        &exact_reason,
        &exact_authority,
    )?;
    let continuation = DetectedCrossSessionContinuationInputV1::new(
        destination.captured_at(),
        input.logical_cycle_id,
        source_session_id,
        source_turn_id,
        destination_session_id,
        destination_turn_id,
        source_tail_anchor.clone(),
        source_tail_anchor,
        destination_anchor,
        progress,
        continuation_reason,
        continuation_authority,
    );
    let receipt = ProjectHistoryReconciliationService::new(store)
        .reconcile_detected_cross_session(project_id, &continuation)?;
    Ok(lifecycle_disposition(receipt.disposition()))
}

fn exact_continuation_reason(
    destination_prefix: &[StoredCanonicalSource],
    state: CycleState,
    progress: StageAttempt,
    prior: &StoredCanonicalSource,
) -> EntryResult<String> {
    let stage_attempt =
        format!("Stage {} 시도 {}", stage_number(progress.stage()), progress.sequence().get());
    let detail = match state.view() {
        CycleStateView::Active(active) if stage_uses_delegated_lifecycle(active.stage()) => {
            let view = DelegatedLifecycleService::project_snapshot(destination_prefix, state)?;
            delegated_continuation_detail(destination_prefix, &view, prior)?
        }
        CycleStateView::Active(_) => canonical_continuation_detail(
            "Active",
            "위임되지 않은 정식 작업이 여전히 활성 상태입니다",
            prior,
        ),
        CycleStateView::ReportCloseOperations(_) => canonical_continuation_detail(
            "ReportCloseOperations",
            "9단계 마감 작업이 여전히 활성 상태입니다",
            prior,
        ),
        CycleStateView::Waiting { reason, resume_at, .. } => canonical_continuation_detail(
            &format!("Waiting({})", wait_reason_name(reason)?),
            &format!(
                "정식 진행 상태는 {}단계가 재개될 때까지 보존됩니다",
                stage_number(resume_at)
            ),
            prior,
        ),
        CycleStateView::Blocked(_) => canonical_continuation_detail(
            "Blocked",
            "정확한 비성공 판단이 아직 해결되지 않았습니다",
            prior,
        ),
        CycleStateView::InterruptHandoffPending(_) => canonical_continuation_detail(
            "InterruptHandoffPending",
            "중단 인계 작업이 아직 완료되지 않았습니다",
            prior,
        ),
        _ => {
            return Err("계속 진행 대상에 지원되는 미종료 선행 기록 구간 상태가 없습니다".into());
        }
    };
    Ok(format!("세션 간 복구에서 {stage_attempt} 보존: {detail}"))
}

fn delegated_continuation_detail(
    records: &[StoredCanonicalSource],
    view: &DurableDelegatedLifecycleView,
    prior: &StoredCanonicalSource,
) -> EntryResult<String> {
    let detail = match view {
        DurableDelegatedLifecycleView::FollowupPending(p) => format!(
            "후속 작업 진행 중: 검토한 반환 {}, 검토 {}, 전송 {}. 최초 위임과 기존 반환을 보존합니다.",
            p.predecessor_record_id(),
            p.review().record_id(),
            p.pre().map_or("미전송", |pre| pre.record_id()),
        ),
        DurableDelegatedLifecycleView::AwaitingInjection(_) => canonical_continuation_detail(
            "AwaitingInjection",
            "위임 전송 예약이 없습니다",
            prior,
        ),
        DurableDelegatedLifecycleView::DispatchReserved(reservation) => delegated_boundary_detail(
            records,
            "DispatchReserved",
            "선택된 Pre 전에 위임 전송이 예약됐습니다",
            reservation.injection().dispatch_id(),
            reservation.injection_record_id(),
            reservation.injection_record_id(),
        )?,
        DurableDelegatedLifecycleView::DispatchPreObserved(observed) => delegated_boundary_detail(
            records,
            "DispatchPreObserved",
            "선택된 Pre는 영구 저장됐으며 Post가 없습니다",
            observed.reservation().injection().dispatch_id(),
            observed.reservation().injection_record_id(),
            observed.pre_record_id(),
        )?,
        DurableDelegatedLifecycleView::RuntimeStartedAwaitingPost(started) => {
            delegated_boundary_detail(
                records,
                "RuntimeStartedAwaitingPost",
                "런타임 Start는 영구 저장됐으며 Post가 없습니다",
                started.observed_dispatch().reservation().injection().dispatch_id(),
                started.observed_dispatch().reservation().injection_record_id(),
                started.start_record_id(),
            )?
        }
        DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(stopped) => {
            delegated_boundary_detail(
                records,
                "EarlyStopReceivedAwaitingPost",
                "런타임 Stop은 영구 저장됐으며 Post가 없습니다",
                stopped.observed_dispatch().reservation().injection().dispatch_id(),
                stopped.observed_dispatch().reservation().injection_record_id(),
                stopped.stop_record_id(),
            )?
        }
        DurableDelegatedLifecycleView::DispatchPostObserved(pending) => delegated_boundary_detail(
            records,
            "DispatchPostObserved",
            "선택된 Pre/Post는 영구 저장됐으며 런타임 결속이 없습니다",
            pending.reservation().injection().dispatch_id(),
            pending.reservation().injection_record_id(),
            pending.post_record_id(),
        )?,
        DurableDelegatedLifecycleView::RuntimeBound(bound) => delegated_boundary_detail(
            records,
            "RuntimeBound",
            "런타임 결속은 영구 저장됐으며 위임 반환이 없습니다",
            bound.reservation().injection().dispatch_id(),
            bound.reservation().injection_record_id(),
            bound.binding_record_id(),
        )?,
        DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) => {
            let bound = result.bound();
            let return_source = exact_stored_source(records, result.return_record_id())?;
            format!(
                "phase=ResultReceivedUnjudged; cause=위임 반환은 영구 저장됐으며 오케스트라 \
                 판단이 없습니다; dispatch_id={}; injection_record_id={}; \
                 binding_record_id={}; return_record_id={}; return_source_ref={}",
                bound.reservation().injection().dispatch_id(),
                bound.reservation().injection_record_id(),
                bound.binding_record_id(),
                result.return_record_id(),
                return_source.source_ref(),
            )
        }
    };
    Ok(detail)
}

fn delegated_boundary_detail(
    records: &[StoredCanonicalSource],
    phase: &str,
    cause: &str,
    dispatch_id: &str,
    injection_record_id: &str,
    boundary_record_id: &str,
) -> EntryResult<String> {
    let boundary_source = exact_stored_source(records, boundary_record_id)?;
    Ok(format!(
        "phase={phase}; cause={cause}; dispatch_id={dispatch_id}; \
         injection_record_id={injection_record_id}; boundary_record_id={boundary_record_id}; \
         boundary_source_ref={}",
        boundary_source.source_ref(),
    ))
}

fn canonical_continuation_detail(
    phase: &str,
    cause: &str,
    prior: &StoredCanonicalSource,
) -> String {
    format!(
        "phase={phase}; cause={cause}; prior_record_id={}; prior_source_ref={}",
        prior.source().record_id(),
        prior.source().source_ref(),
    )
}

fn exact_stored_source<'a>(
    records: &'a [StoredCanonicalSource],
    record_id: &str,
) -> EntryResult<&'a CanonicalSourceEnvelope> {
    let mut matching = records.iter().filter(|record| record.source().record_id() == record_id);
    let source = matching
        .next()
        .ok_or("계속 진행 단계의 경계가 정확한 정식 선행 기록 구간에 없습니다")?;
    if matching.next().is_some() {
        return Err("계속 진행 단계의 경계가 정식 선행 기록 구간에서 모호합니다".into());
    }
    Ok(source.source())
}

fn exact_continuation_authority(
    source_owner: &CanonicalSourceEnvelope,
    destination: &CanonicalSourceEnvelope,
    root_logical_agent_id: &str,
    destination_session_id: &str,
    destination_turn_id: &str,
    formal_destination: bool,
) -> String {
    let destination_owner = if formal_destination {
        format!("destination_formal_owner_record_id={}", destination.record_id())
    } else {
        format!("destination_user_termination_record_id={}", destination.record_id())
    };
    format!(
        "정식 계속 진행 권한 근거: source_formal_owner_record_id={}; {destination_owner}; \
         root_logical_agent_id={root_logical_agent_id}; \
         destination_runtime_session_id={destination_session_id}; \
         destination_runtime_turn_id={destination_turn_id}",
        source_owner.record_id(),
    )
}

#[allow(clippy::too_many_arguments)]
fn exact_replay_description_pair(
    lifecycle: &ProjectHistoryLifecycleV1,
    logical_cycle_id: &str,
    source_session_id: &str,
    source_turn_id: &str,
    destination_session_id: &str,
    destination_turn_id: &str,
    source_tail_anchor: &CanonicalAnchorV1,
    destination_anchor: &CanonicalAnchorV1,
    progress: StageAttemptV1,
    exact_reason: &str,
    exact_authority: &str,
) -> EntryResult<(String, String)> {
    // Canonical typed state and authority have already admitted this continuation. This lookup
    // selects only the known description bytes needed for History idempotence; neither stored
    // description is parsed or used to admit, route, or transition recovery.
    let mut candidates = lifecycle
        .continuations()
        .iter()
        .filter(|continuation| {
            continuation.logical_cycle_id() == logical_cycle_id
                && continuation.destination_entry_anchor().record_id()
                    == destination_anchor.record_id()
        });
    let Some(existing) = candidates.next() else {
        return Ok((exact_reason.to_owned(), exact_authority.to_owned()));
    };
    if candidates.next().is_some() {
        return Err("세션 간 계속 진행에 대상 경계가 여러 개 있습니다".into());
    }
    if !existing_continuation_identity_matches(
        existing,
        logical_cycle_id,
        source_session_id,
        source_turn_id,
        destination_session_id,
        destination_turn_id,
        source_tail_anchor,
        destination_anchor,
        progress,
    ) {
        return Err("세션 간 계속 진행의 기존 타입 지정 경계가 다릅니다".into());
    }
    if existing.reason() == exact_reason && existing.authority() == exact_authority {
        return Ok((exact_reason.to_owned(), exact_authority.to_owned()));
    }
    if existing.reason() == LEGACY_CONTINUATION_REASON
        && existing.authority() == LEGACY_CONTINUATION_AUTHORITY
    {
        // The following reconciliation still reconstructs and byte-compares the complete event,
        // including reducer-derived segment identities and sequences.
        return Ok((
            LEGACY_CONTINUATION_REASON.to_owned(),
            LEGACY_CONTINUATION_AUTHORITY.to_owned(),
        ));
    }
    Err("세션 간 계속 진행의 기존 설명이 다릅니다".into())
}

#[allow(clippy::too_many_arguments)]
fn existing_continuation_identity_matches(
    existing: &CycleContinuationProjectionV1,
    logical_cycle_id: &str,
    source_session_id: &str,
    source_turn_id: &str,
    destination_session_id: &str,
    destination_turn_id: &str,
    source_tail_anchor: &CanonicalAnchorV1,
    destination_anchor: &CanonicalAnchorV1,
    progress: StageAttemptV1,
) -> bool {
    existing.logical_cycle_id() == logical_cycle_id
        && existing.source_session_id() == source_session_id
        && existing.source_turn_id() == source_turn_id
        && existing.destination_session_id() == destination_session_id
        && existing.destination_turn_id() == destination_turn_id
        && existing.source_exit_anchor() == source_tail_anchor
        && existing.source_last_anchor() == source_tail_anchor
        && existing.destination_entry_anchor() == destination_anchor
        && existing.progress() == progress
        && existing.detection_mode() == ContinuationDetectionModeV1::DetectedOnNextSession
}

fn wait_reason_name(reason: WaitReason) -> EntryResult<&'static str> {
    match reason {
        WaitReason::UserApproval => Ok("UserApproval"),
        WaitReason::UserClarification => Ok("UserClarification"),
        _ => Err("계속 진행의 대기 사유가 지원되지 않습니다".into()),
    }
}

const fn stage_uses_delegated_lifecycle(stage: CanonicalStage) -> bool {
    matches!(
        stage,
        CanonicalStage::ImplementationPlanning
            | CanonicalStage::Implementation
            | CanonicalStage::Review
            | CanonicalStage::Correction
            | CanonicalStage::Verification
            | CanonicalStage::ReportClose
    )
}

const fn stage_number(stage: CanonicalStage) -> u8 {
    match stage {
        CanonicalStage::UserRequest => 1,
        CanonicalStage::OrchestraPlan => 2,
        CanonicalStage::UserApproval => 3,
        CanonicalStage::ImplementationPlanning => 4,
        CanonicalStage::Implementation => 5,
        CanonicalStage::Review => 6,
        CanonicalStage::Correction => 7,
        CanonicalStage::Verification => 8,
        CanonicalStage::ReportClose => 9,
        CanonicalStage::FinalReport => 10,
    }
}

fn stored_anchor(
    canonical_database: &Path,
    logical_cycle_id: &str,
    stored: &StoredCanonicalSource,
) -> EntryResult<CanonicalAnchorV1> {
    let prefix = CanonicalPrefixReadService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(canonical_database)?,
    )
    .read_prefix(logical_cycle_id, stored.order(), stored.source().record_id())?;
    Ok(CanonicalAnchorV1::new(
        stored.source().record_id(),
        stored.order().get(),
        stored.source().envelope_hash(),
        stored.after_state().digest(),
        1,
        prefix.digest(),
    )?)
}

const fn lifecycle_stage(stage: CanonicalStage) -> LifecycleStageV1 {
    match stage {
        CanonicalStage::UserRequest => LifecycleStageV1::Stage1,
        CanonicalStage::OrchestraPlan => LifecycleStageV1::Stage2,
        CanonicalStage::UserApproval => LifecycleStageV1::Stage3,
        CanonicalStage::ImplementationPlanning => LifecycleStageV1::Stage4,
        CanonicalStage::Implementation => LifecycleStageV1::Stage5,
        CanonicalStage::Review => LifecycleStageV1::Stage6,
        CanonicalStage::Correction => LifecycleStageV1::Stage7,
        CanonicalStage::Verification => LifecycleStageV1::Stage8,
        CanonicalStage::ReportClose => LifecycleStageV1::Stage9,
        CanonicalStage::FinalReport => LifecycleStageV1::Stage10,
    }
}
