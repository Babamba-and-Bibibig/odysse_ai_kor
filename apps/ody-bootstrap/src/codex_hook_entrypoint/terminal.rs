use std::path::Path;

use ody_application::ports::project_history_store::ProjectHistoryReader;
use ody_application::services::canonical_evidence_service::CanonicalEvidenceService;
use ody_application::services::close_lifecycle_service::CloseLifecycleService;
use ody_application::services::control_boundary_service::ControlBoundaryService;
use ody_application::services::next_operation_service::{
    NextOperationExecutionConstraint, NextOperationService,
};
use ody_domain::canonical_control::{RecoveryIntegrity, StopDecision};
use ody_domain::canonical_cycle::JudgmentKind;
use ody_domain::canonical_evidence::{CanonicalSourceKind, PersistedCycleAction, Sha256Digest};
use ody_domain::project_history::LifecycleEventKindV1;
use ody_evidence_db::{CanonicalEvidenceStoreFactory, ProjectHistoryStoreFactory};
use ody_project_system::codex_hook::{
    ActiveStopContext, CodexHookInput, CodexHookResponse, CodexHookNoticeKind, route_stop_with_outcome,
};

use crate::project_history_entrypoint::{
    TerminalBindingCompositionInput, TerminalCompositionDisposition,
    TerminalPreparationCompositionInput, persist_terminal_bound, persist_terminal_prepared,
    read_user_termination_delivery_authority, require_exact_terminal_prepared,
};

use super::{
    EntryResult, RootContext, captured_at, open_control_read_only,
    validate_root_authority,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StopReleaseAuthority {
    FinalClose,
    PlanChange,
}

pub(super) struct StopBoundaryOutcome {
    response: CodexHookResponse,
    release_authority: Option<StopReleaseAuthority>,
    operational_failure: Option<String>,
}

impl StopBoundaryOutcome {
    pub(super) const fn new(
        response: CodexHookResponse,
        release_authority: Option<StopReleaseAuthority>,
    ) -> Self {
        Self { response, release_authority, operational_failure: None }
    }

    pub(super) const fn release_authority(&self) -> Option<StopReleaseAuthority> {
        self.release_authority
    }

    pub(super) fn into_response(self) -> CodexHookResponse {
        self.response
    }

    pub(super) fn append_notice(&mut self, notice: String) {
        self.response = super::project_documents::preserve_notice(self.response.clone(), notice);
    }

    fn terminal_failure(reason: impl Into<String>) -> Self {
        let reason = reason.into();
        Self { response: CodexHookResponse::Continue.with_notice_kind(CodexHookNoticeKind::Error, reason.clone()),
            release_authority: None, operational_failure: Some(reason) }
    }

    fn terminal_unresolved(reason: impl Into<String>) -> Self {
        Self::new(CodexHookResponse::Continue.with_notice_kind(CodexHookNoticeKind::Error, reason), None)
    }
}

pub(super) fn route_stop_boundary(
    input: &CodexHookInput,
    database: &Path,
    cycle_id: Option<&str>,
    root: Option<&RootContext<'_>>,
) -> EntryResult<CodexHookResponse> {
    Ok(route_stop_boundary_with_outcome(input, database, cycle_id, root)?.into_response())
}

pub(super) fn route_stop_after_recovery(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
    recovery: super::recover_returns::RecoveryInspection,
) -> EntryResult<StopBoundaryOutcome> {
    let mut outcome = route_stop_boundary_with_outcome(input, database, Some(root.cycle_id), Some(root))?;
    let mut notice = recovery.notice;
    if matches!(outcome.response.control_response(), CodexHookResponse::Block { .. } | CodexHookResponse::Continue)
        && let Some(head) = recovery.approval_wait_head
        && current_approval_wait_has_no_execution(input, database, root, head).unwrap_or(false)
    {
        outcome = StopBoundaryOutcome::new(CodexHookResponse::Continue.with_notice(
            format!("현재 담당의 실제 호스트 승인 대기입니다. 현재 응답만 종료하고 기존 담당의 결과·호스트 결정을 기다립니다. 싸이클·단계·승인·미완료 작업과 정식 반환 검토는 유지됩니다.\n{notice}")), None);
        notice.clear();
    }
    if recovery.recovery_failure_basis.is_some()
        // Ending an idle response must not hide an independently established
        // recovery failure. The exact current root/review/execution gates below
        // still decide whether this is failure rather than ordinary waiting.
        && matches!(outcome.response.control_response(), CodexHookResponse::Block { .. } | CodexHookResponse::Continue)
        && reviewed_recovery_has_no_execution(input, database, root).unwrap_or(false)
    {
        outcome = close_failed_cycle(
            input,
            database,
            root,
            &format!(
                // Factual failure evidence consumed after an actual root Stop, not an instruction to end a response.
                "정식 복구 검토 후 원래 실행 근거 회수에 실패했고 현재 허용된 실행이 없습니다. {notice}"
            ),
        )?;
        notice.clear();
    }
    if !notice.is_empty() {
        if let CodexHookResponse::WithNotice { notice: Some(current), .. } = &outcome.response {
            notice = format!("{current}\n{notice}");
        }
        let kind = outcome.response.notice_kind().unwrap_or(CodexHookNoticeKind::ActionRequired);
        outcome.response = outcome.response.with_notice_kind(kind, notice);
    }
    Ok(outcome)
}

pub(super) fn close_failed_cycle(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
    reason: &str,
) -> EntryResult<StopBoundaryOutcome> {
    // Callers have established an Ody progress failure, not a product FAIL or
    // ordinary wait. Preserve the original snapshot and terminate before docs,
    // canonical failure-close writes, History or external cancellation checks.
    input.stop().ok_or("장애 종료에는 실제 Stop이 필요합니다")?;
    let snapshot = CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?;
    if snapshot.state().is_terminal() {
        return Ok(StopBoundaryOutcome::terminal_unresolved("원래의 정식 종료 상태를 보존합니다."));
    }
    Ok(super::operational_exit::after_failed_stop(root, input, &snapshot,
        "confirmed-progress-failure", reason))
}

pub(super) fn failure_summary(state: ody_domain::canonical_cycle::CycleState, reason: &str) -> EntryResult<String> {
    let attempt = state.attempt().ok_or("실패 요약에는 미완료 시도가 필요합니다")?;
    Ok(format!("Ody 작업싸이클을 오류로 미완료 종료했습니다 (Stage {}). {reason}\n기존 작업 결과·실패·미완료 기록을 보존했습니다.", attempt.stage().number()))
}

fn current_approval_wait_has_no_execution(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
    head: (u64, Sha256Digest),
) -> EntryResult<bool> {
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?;
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
    validate_root_authority(root, &authority)?;
    if input.observed_runtime_agent_id().is_some()
        || super::root_formal_turn_status_in_records(input, snapshot.records()) != super::RootFormalTurnStatus::Current
        || snapshot.records().last().is_none_or(|record|
            (record.order().get(), record.source().envelope_hash()) != head)
    { return Ok(false); }
    let contract = NextOperationService::project_snapshot(root.cycle_id, &CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?)?;
    Ok((contract.snapshot_head_order(), contract.snapshot_head_hash()) == head
        && contract.operation().is_none()
        && contract.disposition() == ody_application::services::next_operation_service::NextOperationDisposition::AwaitExternalBoundary)
}

fn reviewed_recovery_has_no_execution(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
) -> EntryResult<bool> {
    use ody_application::services::delegated_lifecycle_service::{DelegatedLifecycleService, DurableDelegatedLifecycleView};
    use ody_application::services::next_operation_service::NextOperationDisposition;
    use ody_application::services::runtime_recovery_service;
    use ody_domain::canonical_recovery::runtime::RuntimeRecoveryEvent;
    let control = open_control_read_only(database)?;
    let authority = control.recovery_authority(root.cycle_id)?;
    validate_root_authority(root, &authority)?;
    if input.observed_runtime_agent_id().is_some()
        || input.runtime_session_id() != authority.runtime_session_id()
        || !matches!(control.recover(root.cycle_id, &authority)?.decide_stop(), Ok(StopDecision::WorkRemaining { .. }))
    { return Ok(false); }
    let contract = NextOperationService::project_snapshot(root.cycle_id, &CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?)?;
    if contract.operation().is_some()
        || !matches!(contract.disposition(), NextOperationDisposition::AwaitExternalBoundary | NextOperationDisposition::Blocked)
    { return Ok(false); }
    let snapshot = CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?;
    let records = snapshot.records();
    if super::root_formal_turn_status_in_records(input, records) != super::RootFormalTurnStatus::Current
        || records.last().is_none_or(|row| row.order().get() != contract.snapshot_head_order()
        || row.source().envelope_hash() != contract.snapshot_head_hash())
    { return Ok(false); }
    let view = DelegatedLifecycleService::project_snapshot(records, snapshot.state())?;
    let (injection_id, pre_id) = match &view {
        DurableDelegatedLifecycleView::RuntimeBound(bound) =>
            (bound.reservation().injection_record_id(), bound.pending_dispatch().pre_record_id()),
        DurableDelegatedLifecycleView::FollowupPending(pending) => match pending.pre() {
            Some(pre) => (pending.bound().reservation().injection_record_id(), pre.record_id()),
            None => return Ok(false),
        },
        _ => return Ok(false),
    };
    let owner = runtime_recovery_service::current_owner(records)?;
    let Some(pre_position) = records.iter().position(|row| row.source().record_id() == pre_id)
    else { return Ok(false); };
    Ok(records[pre_position + 1..].iter().any(|row| {
        runtime_recovery_service::decode(row).ok().flatten().is_some_and(|data| {
            matches!(data.event, RuntimeRecoveryEvent::RootReview(review)
                if review.injection_id.as_deref() == Some(injection_id)
                    && review.authority_id == owner.source().record_id())
        })
    }))
}

/// The caller has matched the actual Stop to an immutable operational-exit record and
/// the original terminal authority. Only remaining History is written here.
pub(super) fn reconcile_archived_terminal_history(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
) -> EntryResult<()> {
    if prepare_terminal_history(database, Some(root.cycle_id), Some(root))?
        == TerminalCompositionDisposition::NotTerminal
        || bind_terminal_history(input, database, root.cycle_id, root)?
            == TerminalCompositionDisposition::NotTerminal
    {
        return Err("오류 종료의 최종 이력이 아직 확인되지 않았습니다".into());
    }
    Ok(())
}

pub(super) fn route_stop_boundary_with_outcome(
    input: &CodexHookInput,
    database: &Path,
    cycle_id: Option<&str>,
    root: Option<&RootContext<'_>>,
) -> EntryResult<StopBoundaryOutcome> {
    let snapshot = cycle_id.map(|id| CanonicalEvidenceStoreFactory.load_snapshot(database, id)).transpose()?;
    if let (Some(snapshot), Some(root)) = (snapshot.as_ref(), root) {
        if matches!(snapshot.state().view(), ody_domain::canonical_cycle::CycleStateView::EarlyTerminated(_)) {
            // A terminal correction is immutable. Failed delivery/cleanup must not create a failure close.
            return route_plan_change_stop(input, database, root, snapshot);
        }
    }
    let result = route_stop_boundary_inner(input, database, cycle_id, root);
    if let (Some(root), Some(snapshot)) = (root, snapshot.as_ref()) {
        let error = match &result {
            Ok(outcome) => outcome.operational_failure.as_deref().map(str::to_owned),
            Err(error) => Some(error.to_string()),
        };
        if let Some(error) = error {
            return Ok(super::operational_exit::after_failed_stop(root, input, snapshot,
                "stop-terminal-reconciliation", &error));
        }
    }
    result
}

fn route_plan_change_stop(input: &CodexHookInput, database: &Path, root: &RootContext<'_>,
    snapshot: &ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot,
) -> EntryResult<StopBoundaryOutcome> {
    use ody_application::services::stage3_early_termination as early;
    let stop = input.stop().ok_or("계획 변경 종료 전달에는 실제 Stop이 필요합니다")?;
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
    validate_root_authority(root, &authority)?;
    let row = snapshot.records().last().ok_or("조기 종료 원본 기록이 없습니다")?;
    if stop.session_id() != authority.runtime_session_id() || input.observed_runtime_agent_id().is_some()
        || row.source().runtime().runtime_turn_ref().value() != Some(stop.turn_id()) {
        return Ok(StopBoundaryOutcome::new(CodexHookResponse::Continue, None));
    }
    early::validate_record(row, &snapshot.records()[..snapshot.records().len()-1])?;
    let reconciled = (|| -> EntryResult<()> {
        let contract = NextOperationService::project_snapshot(root.cycle_id, snapshot)?;
        let contract = super::constrain_next_operation_from_snapshot(contract, Path::new(root.bootstrap_root), snapshot, None)?;
        if contract.execution_constraint().is_some() {
            return Err("보호 명령의 실행·결과 확인이 남아 있습니다. 원래 실행 근거를 보존합니다".into());
        }
        if prepare_terminal_history(database, Some(root.cycle_id), Some(root))? == TerminalCompositionDisposition::NotTerminal
            || bind_terminal_history(input, database, root.cycle_id, root)? == TerminalCompositionDisposition::NotTerminal {
            return Err("조기 종료 History가 확인되지 않았습니다".into());
        }
        Ok(())
    })();
    match reconciled {
        Ok(()) => Ok(StopBoundaryOutcome::new(CodexHookResponse::Continue, Some(StopReleaseAuthority::PlanChange))),
        Err(error) => Ok(StopBoundaryOutcome::new(CodexHookResponse::Continue.with_notice_kind(CodexHookNoticeKind::Error,
            early::briefing(snapshot.records(), row, &format!("연결 정리 미완료: {error}. 같은 종료 기록을 유지하고 정리만 재시도해야 합니다."))?), None)),
    }
}

fn route_stop_boundary_inner(
    input: &CodexHookInput,
    database: &Path,
    cycle_id: Option<&str>,
    root: Option<&RootContext<'_>>,
) -> EntryResult<StopBoundaryOutcome> {
    let stop = input.stop().ok_or("Stop 라우팅에는 정확히 해당하는 공급자 경계가 필요합니다")?;
    let control = open_control_read_only(database)?;
    let (context, authority) = match cycle_id {
        Some(cycle_id) => {
            let snapshot = CanonicalEvidenceStoreFactory.load_snapshot(database, cycle_id)?;
            if let Some(root) = root {
                if let Some(outcome) = super::operational_failure::route(input, database, root, &snapshot)? { return Ok(outcome); }
            }
            let authority = match ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records()) {
                Ok(authority) => authority,
                Err(error) => {
                    return Ok(StopBoundaryOutcome::terminal_failure(format!(
                        "Ody Stop 복구 권한을 사용할 수 없습니다: {error:?}")));
                }
            };
            let active = ActiveStopContext::new(cycle_id, authority.clone())?;
            (Some(active), Some(authority))
        }
        None => (None, None),
    };
    let routed = route_stop_with_outcome(input, context.as_ref(), &control)?;
    let (selected_decision, selected_response) = (routed.decision(), routed.into_response());
    let prepare_terminal = match selected_decision {
        Some(StopDecision::WorkRemaining { .. }) => {
            if let (Some(cycle_id), Some(root)) = (cycle_id, root) {
                let snapshot = CanonicalEvidenceStoreFactory.load_snapshot(database, cycle_id)?;
                let records = snapshot.records();
                // An execution-end proof can enable RuntimeRecovery. Preserve that
                // review instead of turning a recoverable worker failure into FinalClose.
                if matches!(
                    snapshot.state().view(),
                    ody_domain::canonical_cycle::CycleStateView::Blocked(_)
                ) && super::root_formal_turn_status_in_records(input, &records)
                    == super::RootFormalTurnStatus::Current
                {
                    let contract = super::constrain_next_operation_from_snapshot(
                        NextOperationService::project_snapshot(cycle_id, &snapshot)?,
                        Path::new(root.bootstrap_root), &snapshot, None,
                    )?;
                    if contract.execution_constraint().is_some()
                        || contract.runtime_recovery_operation().is_some_and(|r| r.operation().is_some())
                        || ControlBoundaryService::operational_failure_pending_boundary(records, snapshot.state())?.is_some()
                    {
                        return Ok(StopBoundaryOutcome::new(selected_response, None));
                    }
                    if contract.operation() == Some(ody_application::services::next_operation_service::NextOperation::ReviewPartialReport) {
                        return Ok(StopBoundaryOutcome::new(CodexHookResponse::Block { reason:
                            "프로젝트 실패의 원래 근거와 미수행 역할을 partial-report로 검토하여 Stage 9 HTML 보고와 Stage 10 마감을 진행하세요. 프로젝트 FAIL을 Ody 고장으로 바꾸거나 이미 끝난 단계를 성공으로 표시하지 마세요. Ody 장애로 진행할 수 없을 때만 현재 root가 cycle failure-review --repo-root <BootstrapRoot>로 조회하세요. 종료 판단을 제출하면 즉시 실행이 중단됩니다.".into()
                        }, None));
                    }
                    let reason = records
                        .iter()
                        .rev()
                        .find_map(|record| match record.action() {
                            Some(PersistedCycleAction::Judgment(action))
                                if action.next()
                                    == ody_domain::canonical_cycle::NextDecision::RemainBlocked =>
                            {
                                Some(action.rationale())
                            }
                            _ => None,
                        })
                        // Fallback diagnosis for this actual root Stop; autonomous termination follows the documented fatal-error exception.
                        .unwrap_or("저장된 실패·차단 판단으로 작업싸이클을 완수하지 못했습니다.");
                    return close_failed_cycle(input, database, root, reason);
                }
                if root.cycle_id == cycle_id
                    && authority.as_ref().is_some_and(|authority|
                        validate_root_authority(root, authority).is_ok())
                    && input.runtime_turn_id().is_some()
                    && super::current_root_stop_requires_durable_decision(input, &records)?
                    && matches!(super::root_formal_turn_status_in_records(input, &records),
                        super::RootFormalTurnStatus::Casual)
                {
                    return Ok(StopBoundaryOutcome::new(
                        CodexHookResponse::Continue.with_notice(
                            format!("{} 응답 종료는 싸이클 종료·연결 해제·실행 재개가 아닙니다.", super::root_turn_recovery::WAITING),
                        ),
                        None,
                    ));
                }
                let constrained = (|| -> EntryResult<_> {
                    let contract = NextOperationService::project_snapshot(cycle_id, &snapshot)?;
                    super::constrain_next_operation_from_snapshot(
                        contract,
                        Path::new(root.bootstrap_root),
                        &snapshot,
                        None,
                    )
                })();
                match constrained {
                    Ok(contract) if contract.awaits_external_result() => {
                        return Ok(StopBoundaryOutcome::new(CodexHookResponse::Continue.with_notice(
                            "기존 실행·호스트 승인·담당 반환의 실제 결과를 기다립니다. 현재 응답 종료는 싸이클 종료·연결 해제가 아니며 새 실행이나 같은 상태의 재조회를 요구하지 않습니다."), None));
                    }
                    Ok(contract) if contract.execution_constraint().is_some() => {
                        if contract.execution_constraint()
                            == Some(NextOperationExecutionConstraint::ProtectedOperationEffectUnknown)
                            && contract.runtime_recovery_operation()
                                .is_none_or(|recovery| recovery.operation().is_none())
                        {
                            return close_unresolved_protected_effect(input, database, root, &contract);
                        }
                        return Ok(StopBoundaryOutcome::new(CodexHookResponse::Block {
                            reason: format!("{} {}",
                                contract.unavailable_reason().unwrap_or("보호 명령의 실행 상태를 확인해야 합니다."),
                                if contract.runtime_recovery_operation().is_some_and(|recovery| recovery.operation().is_some()) {
                                    "현재 상태에 제공된 정식 RuntimeRecovery를 먼저 검토하세요."
                                } else { "기존 실행·승인 대기를 유지합니다." }),
                        }, None));
                    }
                    Err(error) => {
                        return Ok(StopBoundaryOutcome::terminal_failure(format!(
                            "Ody Stop 실행 제약 검사 실패: {error}; 원래 실행 효과와 미완료 작업은 보존합니다."
                        )));
                    }
                    Ok(contract)
                        if matches!(&selected_response, CodexHookResponse::Block { .. })
                            && contract.operation().is_some()
                            && root.cycle_id == cycle_id
                            && input.observed_runtime_agent_id().is_none()
                            && authority.as_ref().is_some_and(|a| {
                                input.runtime_session_id() == a.runtime_session_id()
                                    && validate_root_authority(root, a).is_ok()
                            })
                            && super::root_formal_turn_status_in_records(input, records)
                                == super::RootFormalTurnStatus::Current =>
                    {
                        if let Some(response) = super::operational_failure::rejection_notice(
                            root, &snapshot, &contract,
                        ) {
                            return Ok(StopBoundaryOutcome::new(response, None));
                        }
                    }
                    _ => {}
                }
            }
            return Ok(StopBoundaryOutcome::new(selected_response, None));
        }
        Some(StopDecision::WaitingForUser) => {
            return Ok(StopBoundaryOutcome::new(selected_response, None));
        }
        Some(StopDecision::EarlyTerminated) => {
            return Err("조기 종료는 전용 전달 경로를 사용해야 합니다".into());
        }
        Some(StopDecision::InterruptedHandoffComplete) => {
            return Ok(StopBoundaryOutcome::new(selected_response, None));
        }
        Some(StopDecision::FinalClose) => true,
        None => {
            let ambiguous_current_root = match (cycle_id, root, authority.as_ref()) {
                (Some(cycle_id), Some(root), Some(authority)) => {
                    root.cycle_id == cycle_id
                        && validate_root_authority(root, authority).is_ok()
                        && input.runtime_session_id() == authority.runtime_session_id()
                        && input.observed_runtime_agent_id().is_none()
                        && matches!(
                            control.recover(cycle_id, authority),
                            Ok(recovered)
                                if recovered.recovery_integrity() == RecoveryIntegrity::Ambiguous
                        )
                }
                _ => false,
            };
            let exact_failure_close = matches!((cycle_id, root, authority.as_ref()), (Some(cycle_id), Some(root), Some(authority))
                if validate_root_authority(root, authority).is_ok()
                && input.runtime_session_id() == authority.runtime_session_id()
                && input.observed_runtime_agent_id().is_none()
                && CloseLifecycleService::new(CanonicalEvidenceStoreFactory.open_read_only(database)?)
                    .validate_exact_any_failure_termination_final_close(cycle_id).is_ok());
            if exact_failure_close {
                if prepare_terminal_history(database, cycle_id, root)?
                    == TerminalCompositionDisposition::NotTerminal
                {
                    return Ok(StopBoundaryOutcome::terminal_failure(
                        "Ody 오류 종료 이력 준비를 확인하지 못했습니다.",
                    ));
                }
                let root = root.ok_or("실패 종료에 루트가 없습니다")?;
                if bind_terminal_history(input, database, root.cycle_id, root)?
                    == TerminalCompositionDisposition::NotTerminal
                {
                    return Ok(StopBoundaryOutcome::terminal_failure(
                        "Ody 오류 종료 이력 결속을 확인하지 못했습니다.",
                    ));
                }
                return Ok(StopBoundaryOutcome::new(
                    CodexHookResponse::Continue,
                    Some(StopReleaseAuthority::FinalClose),
                ));
            }
            // Ending this response grants neither execution nor cycle release authority.
            // The explicit user-termination fallback still belongs only to the initial Stop.
            let exact_user_termination_fallback = !stop.stop_hook_active()
                && ambiguous_current_root
                && matches!((cycle_id, root), (Some(cycle_id), Some(root))
                if matches!(
                    exact_user_termination_terminal_prepared(database, cycle_id, root),
                    Ok(true)
                ));
            if !exact_user_termination_fallback {
                if ambiguous_current_root && let Some(root) = root {
                    return close_failed_cycle(
                        input,
                        database,
                        root,
                        // Preserve the observed recovery ambiguity in this Stop's failure record; this text grants no response-ending authority.
                        "저장된 실행·복구 근거가 불명확하여 자동 진행할 수 없습니다 (AmbiguousRecovery).",
                    );
                }
                return Ok(StopBoundaryOutcome::new(selected_response, None));
            }
            false
        }
    };
    if prepare_terminal {
        let preparation = match prepare_terminal_history(database, cycle_id, root) {
            Ok(disposition) => disposition,
            Err(error) => {
                return Ok(StopBoundaryOutcome::terminal_failure(format!(
                    "Ody 종료 준비 실패: {error}; 작업싸이클 연결 해제는 확인되지 않았습니다"
                )));
            }
        };
        if preparation == TerminalCompositionDisposition::NotTerminal {
            return Ok(StopBoundaryOutcome::terminal_failure(
                "Ody 최종 Stop에 정확한 프로젝트 이력 종료 준비가 없습니다",
            ));
        }
        if let (Some(cycle_id), Some(root)) = (cycle_id, root)
            && let Err(error) = exact_user_termination_terminal_prepared(database, cycle_id, root)
        {
            return Ok(StopBoundaryOutcome::terminal_failure(format!(
                "Ody 사용자 종료의 최종 출처 근거 검증 실패: {error}"
            )));
        }
    }
    let Some(cycle_id) = cycle_id else {
        return Ok(StopBoundaryOutcome::terminal_failure(
            "Ody 최종 Stop에 연결된 논리적 작업싸이클이 없습니다",
        ));
    };
    let Some(root) = root else {
        return Ok(StopBoundaryOutcome::terminal_failure(
            "Ody 최종 Stop에 프로젝트 이력 구성 권한이 없습니다",
        ));
    };
    match bind_terminal_history(input, database, cycle_id, root) {
        Ok(
            TerminalCompositionDisposition::Appended
            | TerminalCompositionDisposition::AlreadyPresent,
        ) => {
            let response =
                if prepare_terminal { selected_response } else { CodexHookResponse::Continue };
            Ok(StopBoundaryOutcome::new(response, Some(StopReleaseAuthority::FinalClose)))
        }
        Ok(TerminalCompositionDisposition::NotTerminal) => {
            Ok(StopBoundaryOutcome::terminal_failure(
                "Ody 최종 Stop에 정확한 프로젝트 이력 종료 결속이 없습니다",
            ))
        }
        Err(error) => Ok(StopBoundaryOutcome::terminal_failure(format!(
            "Ody 종료 결속 실패: {error}"
        ))),
    }
}

fn close_unresolved_protected_effect(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
    expected: &ody_application::services::next_operation_service::NextOperationContract,
) -> EntryResult<StopBoundaryOutcome> {
    let admissions = ody_project_system::codex_hook::BashAdmissionStore::new(root.bootstrap_root, root.cycle_id)?;
    let _lock = match admissions.try_cycle_control_lock() {
        Ok(lock) => lock,
        Err(ody_project_system::codex_hook::BashAdmissionError::ControlBusy) => return Ok(StopBoundaryOutcome::new(CodexHookResponse::Block {
            reason: "현재 제어 경계가 사용 중입니다. 원래 실행과 실제 대기를 보존합니다.".into(),
        }, None)),
        Err(error) => return Err(error.into()),
    };
    let snapshot = CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?;
    let contract = NextOperationService::project_snapshot(root.cycle_id, &snapshot)?;
    let contract = super::constrain_next_operation_from_snapshot(
        contract, Path::new(root.bootstrap_root), &snapshot, None,
    )?;
    if contract.snapshot_head_order() != expected.snapshot_head_order()
        || contract.snapshot_head_hash() != expected.snapshot_head_hash()
        || contract.execution_constraint() != Some(NextOperationExecutionConstraint::ProtectedOperationEffectUnknown)
        || contract.runtime_recovery_operation().is_some_and(|recovery| recovery.operation().is_some())
    {
        return Ok(StopBoundaryOutcome::new(CodexHookResponse::Block {
            reason: "종료 검토 중 실행 근거가 달라졌습니다. 현재 상태와 허용된 복구를 다시 확인하며 이전 근거로 오류 종료하지 않습니다.".into(),
        }, None));
    }
    close_failed_cycle(input, database, root,
        "보호 명령의 실행 결과가 확정되지 않아 안전하게 진행할 수 없으며 현재 허용된 실행·복구가 없습니다. 원래 실행 근거와 오류를 보존하고 해당 효과를 다시 실행하지 않았습니다.")
}

pub(super) fn bind_terminal_history(
    input: &CodexHookInput,
    database: &Path,
    cycle_id: &str,
    root: &RootContext<'_>,
) -> EntryResult<TerminalCompositionDisposition> {
    let stop = input.stop().ok_or("종료 결속에는 정확한 Stop 경계가 필요합니다")?;
    let stop_captured_at = captured_at();
    persist_terminal_bound(&TerminalBindingCompositionInput {
        bootstrap_root: root.bootstrap_root,
        project_root: root.project_root,
        canonical_database: database,
        root_logical_agent_id: root.logical_id,
        logical_cycle_id: cycle_id,
        captured_at: &stop_captured_at,
        runtime_session_id: stop.session_id(),
        runtime_turn_id: stop.turn_id(),
        stop_hook_active: stop.stop_hook_active(),
    })
}

pub(super) fn exact_user_termination_terminal_prepared(
    database: &Path,
    cycle_id: &str,
    root: &RootContext<'_>,
) -> EntryResult<bool> {
    let canonical = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(database)?,
    );
    let records = canonical.read_cycle(cycle_id)?;
    let final_close = records.last().ok_or("사용자 종료 확인에 FinalClose가 없습니다")?;
    if !matches!(
        final_close.action(),
        Some(PersistedCycleAction::Judgment(action))
            if action.kind() == JudgmentKind::UserTerminated
    ) {
        return Ok(false);
    }
    if final_close.source().kind() != CanonicalSourceKind::FinalClose {
        return Err("사용자 종료 확인에는 타입이 지정된 정확한 FinalClose가 필요합니다".into());
    }

    CloseLifecycleService::new(CanonicalEvidenceStoreFactory::new().open_read_only(database)?)
        .validate_exact_user_termination_final_close(cycle_id)?;
    let preparation = TerminalPreparationCompositionInput {
        bootstrap_root: root.bootstrap_root,
        project_root: root.project_root,
        canonical_database: database,
        root_logical_agent_id: root.logical_id,
        logical_cycle_id: cycle_id,
    };
    require_exact_terminal_prepared(&preparation)?;

    let history_path = Path::new(root.bootstrap_root).join(".xavi/bootstrap_history.sqlite3");
    let history = ProjectHistoryStoreFactory::new().open_read_only(&history_path)?;
    let project_ids = history.read_project_ids()?;
    let [project_id] = project_ids.as_slice() else {
        return Err("사용자 종료 확인에는 저장된 프로젝트가 정확히 하나 필요합니다".into());
    };
    let lifecycle = history.read_lifecycle(project_id)?;
    let mut prepared_events = lifecycle.events().iter().filter(|event| {
        event.kind() == LifecycleEventKindV1::LogicalCycleTerminalPrepared
            && event.logical_cycle_id() == Some(cycle_id)
    });
    let prepared_event =
        prepared_events.next().ok_or("사용자 종료 확인에 정확한 kind 7 사건이 없습니다")?;
    if prepared_events.next().is_some()
        || !terminal_preparation_provenance_matches(
            final_close.source().captured_at(),
            final_close.source().runtime().runtime_session_ref().value(),
            final_close.source().runtime().runtime_turn_ref().value(),
            prepared_event.captured_at(),
            prepared_event.runtime_session_id(),
            prepared_event.runtime_turn_id(),
        )
    {
        return Err("사용자 종료의 kind 7 출처 정보가 정식 FinalClose와 다릅니다".into());
    }
    Ok(true)
}

pub(super) fn terminal_preparation_provenance_matches(
    final_close_captured_at: &str,
    final_close_runtime_session: Option<&str>,
    final_close_runtime_turn: Option<&str>,
    prepared_captured_at: &str,
    prepared_runtime_session: &str,
    prepared_runtime_turn: &str,
) -> bool {
    matches!(
        (final_close_runtime_session, final_close_runtime_turn),
        (Some(session), Some(turn))
            if final_close_captured_at == prepared_captured_at
                && session == prepared_runtime_session
                && turn == prepared_runtime_turn
    )
}

pub(super) fn prepare_terminal_history(
    database: &Path,
    cycle_id: Option<&str>,
    root: Option<&RootContext<'_>>,
) -> EntryResult<TerminalCompositionDisposition> {
    let (Some(cycle_id), Some(root)) = (cycle_id, root) else {
        return Ok(TerminalCompositionDisposition::NotTerminal);
    };
    let records = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(database)?,
    ).read_cycle(cycle_id)?;
    if let Some(disposition) = super::termination::reconcile_stored_user_termination_history(database, root, &records)? {
        return Ok(disposition);
    }
    let input = TerminalPreparationCompositionInput {
        bootstrap_root: root.bootstrap_root,
        project_root: root.project_root,
        canonical_database: database,
        root_logical_agent_id: root.logical_id,
        logical_cycle_id: cycle_id,
    };
    if read_user_termination_delivery_authority(&input)?.is_some() {
        return Ok(TerminalCompositionDisposition::AlreadyPresent);
    }
    persist_terminal_prepared(&input)
}
