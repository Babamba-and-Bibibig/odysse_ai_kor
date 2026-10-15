use std::path::Path;

use ody_application::ports::project_history_store::ProjectHistoryReader;
use ody_application::services::canonical_evidence_service::CanonicalEvidenceService;
use ody_application::services::close_lifecycle_service::CloseLifecycleService;
use ody_application::services::next_operation_service::{
    NextOperationExecutionConstraint, NextOperationService,
};
use ody_domain::canonical_control::{RecoveryIntegrity, StopDecision};
use ody_domain::canonical_cycle::JudgmentKind;
use ody_domain::canonical_evidence::{CanonicalSourceKind, PersistedCycleAction};
use ody_domain::project_history::LifecycleEventKindV1;
use ody_evidence_db::{CanonicalEvidenceStoreFactory, ProjectHistoryStoreFactory};
use ody_project_system::codex_hook::{
    ActiveStopContext, CodexHookInput, CodexHookResponse, route_stop_with_outcome,
};

use crate::project_history_entrypoint::{
    TerminalBindingCompositionInput, TerminalCompositionDisposition,
    TerminalPreparationCompositionInput, persist_terminal_bound, persist_terminal_prepared,
    read_user_termination_delivery_authority, require_exact_terminal_prepared,
};

use super::{
    EntryResult, RootContext, captured_at, constrain_next_operation, open_control_read_only,
    validate_root_authority,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StopReleaseAuthority {
    FinalClose,
}

pub(super) struct StopBoundaryOutcome {
    response: CodexHookResponse,
    release_authority: Option<StopReleaseAuthority>,
}

impl StopBoundaryOutcome {
    const fn new(
        response: CodexHookResponse,
        release_authority: Option<StopReleaseAuthority>,
    ) -> Self {
        Self { response, release_authority }
    }

    pub(super) const fn release_authority(&self) -> Option<StopReleaseAuthority> {
        self.release_authority
    }

    pub(super) fn into_response(self) -> CodexHookResponse {
        self.response
    }

    fn terminal_unresolved(reason: impl Into<String>) -> Self {
        Self::new(CodexHookResponse::Continue.with_notice(reason), None)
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
    if recovery.failed
        && matches!(outcome.response.control_response(), CodexHookResponse::Block { .. })
        && reviewed_recovery_has_no_execution(input, database, root).unwrap_or(false)
    {
        outcome = StopBoundaryOutcome::new(CodexHookResponse::Continue, None);
        notice = format!(
            "Ody의 정식 복구 검토 뒤 원래 실행 근거 회수도 실패했고 현재 허용된 실행이 없습니다. 막힌 단계·오류·보존한 작업·남은 일을 알리고 사용자 선택을 기다리세요. 새 근거 없는 재시도·같은 설명 반복을 멈추고, 사용자가 작업_종료)로 미완료 종료한 뒤 유지보수에서 오류를 수정하고 남은 작업을 새 싸이클로 진행하도록 안내하세요. 현재 응답 종료는 싸이클 종료·모드 전환·재실행 권한이 아닙니다.\n{notice}"
        );
    }
    if !notice.is_empty() {
        outcome.response = outcome.response.with_notice(notice);
    }
    Ok(outcome)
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
    let contract = NextOperationService::new(CanonicalEvidenceStoreFactory.open_read_only(database)?)
        .inspect(root.cycle_id)?;
    if contract.operation().is_some()
        || !matches!(contract.disposition(), NextOperationDisposition::AwaitExternalBoundary | NextOperationDisposition::Blocked)
    { return Ok(false); }
    let snapshot = CanonicalEvidenceService::new(CanonicalEvidenceStoreFactory.open_read_only(database)?)
        .read_cycle_snapshot(root.cycle_id)?;
    let records = snapshot.records();
    if records.last().is_none_or(|row| row.order().get() != contract.snapshot_head_order()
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

pub(super) fn route_stop_boundary_with_outcome(
    input: &CodexHookInput,
    database: &Path,
    cycle_id: Option<&str>,
    root: Option<&RootContext<'_>>,
) -> EntryResult<StopBoundaryOutcome> {
    let stop = input.stop().ok_or("Stop 경로에는 정확한 제공자 경계가 필요합니다")?;
    let control = open_control_read_only(database)?;
    let (context, authority) = match cycle_id {
        Some(cycle_id) => {
            let authority = match control.recovery_authority(cycle_id) {
                Ok(authority) => authority,
                Err(error) => {
                    return Ok(StopBoundaryOutcome::new(
                        CodexHookResponse::Block {
                            reason: format!(
                                "Ody Stop 복구 권한을 사용할 수 없습니다: {error:?}"
                            ),
                        },
                        None,
                    ));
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
                let constraint = (|| -> EntryResult<_> {
                    let store =
                        ody_evidence_db::CanonicalEvidenceStoreFactory.open_read_only(database)?;
                    let contract = NextOperationService::new(store).inspect(cycle_id)?;
                    Ok(constrain_next_operation(
                        contract,
                        Path::new(root.bootstrap_root),
                        database,
                    )?
                    .execution_constraint())
                })();
                match constraint {
                    Ok(Some(NextOperationExecutionConstraint::UnresolvedSubmitJudgment)) => {
                        return Ok(StopBoundaryOutcome::new(
                            CodexHookResponse::Continue.with_notice(
                                "판단 실행 효과가 미확정입니다. 현재 응답을 마치고 실행 증거를 확인하세요. 작업싸이클의 종료나 재실행 허가는 아닙니다",
                            ),
                            None,
                        ));
                    }
                    Err(error) => {
                        return Ok(StopBoundaryOutcome::new(
                            CodexHookResponse::Continue.with_notice(format!(
                                "Ody Stop 실행 제약 검사 실패: {error}; 싸이클 상태는 변경되지 않았습니다"
                            )),
                            None,
                        ));
                    }
                    _ => {}
                }
            }
            return Ok(StopBoundaryOutcome::new(selected_response, None));
        }
        Some(StopDecision::WaitingForUser) => {
            return Ok(StopBoundaryOutcome::new(selected_response, None));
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
                let response = if ambiguous_current_root {
                    CodexHookResponse::Continue.with_notice(
                        "Ody AmbiguousRecovery: 자동 진행이 불가능하여 사용자 복구·종료 입력을 기다립니다. 실패 근거와 남은 일을 알리세요. 작업싸이클 연결·미완료 상태는 유지되며 재실행 권한은 부여하지 않습니다.",
                    )
                } else {
                    selected_response
                };
                return Ok(StopBoundaryOutcome::new(response, None));
            }
            false
        }
    };
    if prepare_terminal {
        let preparation = match prepare_terminal_history(database, cycle_id, root) {
            Ok(disposition) => disposition,
            Err(error) => {
                return Ok(StopBoundaryOutcome::terminal_unresolved(format!(
                    "Ody 종료 준비 실패: {error}; 싸이클 연결 해제는 확인되지 않았습니다"
                )));
            }
        };
        if preparation == TerminalCompositionDisposition::NotTerminal {
            return Ok(StopBoundaryOutcome::terminal_unresolved(
                "Ody 최종 Stop에 정확한 프로젝트 이력 종료 준비가 없습니다",
            ));
        }
        if let (Some(cycle_id), Some(root)) = (cycle_id, root)
            && let Err(error) = exact_user_termination_terminal_prepared(database, cycle_id, root)
        {
            return Ok(StopBoundaryOutcome::terminal_unresolved(format!(
                "Ody 사용자 종료의 종료 근거 확인 실패: {error}"
            )));
        }
    }
    let Some(cycle_id) = cycle_id else {
        return Ok(StopBoundaryOutcome::terminal_unresolved(
            "Ody 최종 Stop에 연결된 논리 싸이클이 없습니다",
        ));
    };
    let Some(root) = root else {
        return Ok(StopBoundaryOutcome::terminal_unresolved(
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
            Ok(StopBoundaryOutcome::terminal_unresolved(
                "Ody 최종 Stop에 정확한 프로젝트 이력 종료 연결이 없습니다",
            ))
        }
        Err(error) => Ok(StopBoundaryOutcome::terminal_unresolved(format!(
            "Ody 종료 연결 실패: {error}"
        ))),
    }
}

pub(super) fn bind_terminal_history(
    input: &CodexHookInput,
    database: &Path,
    cycle_id: &str,
    root: &RootContext<'_>,
) -> EntryResult<TerminalCompositionDisposition> {
    let stop = input.stop().ok_or("종료 연결에는 정확한 Stop 경계가 필요합니다")?;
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
    let final_close = records.last().ok_or("사용자 종료 검사에 FinalClose가 없습니다")?;
    if !matches!(
        final_close.action(),
        Some(PersistedCycleAction::Judgment(action))
            if action.kind() == JudgmentKind::UserTerminated
    ) {
        return Ok(false);
    }
    if final_close.source().kind() != CanonicalSourceKind::FinalClose {
        return Err("사용자 종료 검사에는 정확한 형식의 FinalClose가 필요합니다".into());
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
        return Err("사용자 종료 검사에는 저장된 프로젝트가 정확히 하나여야 합니다".into());
    };
    let lifecycle = history.read_lifecycle(project_id)?;
    let mut prepared_events = lifecycle.events().iter().filter(|event| {
        event.kind() == LifecycleEventKindV1::LogicalCycleTerminalPrepared
            && event.logical_cycle_id() == Some(cycle_id)
    });
    let prepared_event =
        prepared_events.next().ok_or("사용자 종료 검사에 정확한 종류 7 이벤트가 없습니다")?;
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
        return Err("사용자 종료 종류 7 근거가 정식 FinalClose와 다릅니다".into());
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
