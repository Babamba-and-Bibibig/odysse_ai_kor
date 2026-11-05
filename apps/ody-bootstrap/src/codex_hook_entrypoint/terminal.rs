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
    ActiveStopContext, CodexHookInput, CodexHookResponse, route_stop_with_outcome,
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
}

pub(super) struct StopBoundaryOutcome {
    response: CodexHookResponse,
    release_authority: Option<StopReleaseAuthority>,
}

impl StopBoundaryOutcome {
    pub(super) const fn new(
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
    if matches!(outcome.response.control_response(), CodexHookResponse::Block { .. })
        && let Some(head) = recovery.approval_wait_head
        && current_approval_wait_has_no_execution(input, database, root, head).unwrap_or(false)
    {
        outcome = StopBoundaryOutcome::new(CodexHookResponse::Block {
            reason: format!("현재 담당의 실제 호스트 승인 대기입니다. 미완료 최종 응답으로 끝내지 말고 사용자에게 요청과 확인 한계를 알린 뒤 기존 담당의 결과·호스트 결정을 기다리세요. 승인 화면이 보이지 않는다는 확인은 별도 장애이며, 같은 승인을 반복 요구하거나 승인·중단·재실행을 대신하지 마세요. 싸이클·단계·승인·미완료 작업과 정식 반환 검토는 유지됩니다.\n{notice}"),
        }, None);
        notice.clear();
    }
    if recovery.failed
        && matches!(outcome.response.control_response(), CodexHookResponse::Block { .. })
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
        outcome.response = outcome.response.with_notice(notice);
    }
    Ok(outcome)
}

pub(super) fn close_failed_cycle(
    input: &CodexHookInput,
    database: &Path,
    root: &RootContext<'_>,
    reason: &str,
) -> EntryResult<StopBoundaryOutcome> {
    use ody_domain::canonical_close::FailureTerminationEvidenceV1;
    use ody_domain::canonical_evidence::{
        CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, ProvenanceRef,
        RuntimeProvenance,
    };
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?;
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
    validate_root_authority(root, &authority)?;
    if input.observed_runtime_agent_id().is_some()
        || input.runtime_session_id() != authority.runtime_session_id()
        || super::root_formal_turn_status_in_records(input, snapshot.records())
            != super::RootFormalTurnStatus::Current
    {
        return Ok(StopBoundaryOutcome::terminal_unresolved(
            "Ody 오류 종료는 현재 정식 root Stop에서만 처리합니다.",
        ));
    }
    let stop = input.stop().ok_or("failure termination requires actual Stop")?;
    if snapshot.state().close_failed(reason).is_err() {
        return Ok(StopBoundaryOutcome::terminal_unresolved(
            "Ody 사용자 입력 대기·완료 상태는 오류로 자동 종료하지 않습니다.",
        ));
    }
    if let Some(reason) = super::project_documents::prepare(
        root, snapshot.records(), input, "failed", reason,
    )? {
        return Ok(StopBoundaryOutcome::new(CodexHookResponse::Block { reason }, None));
    }
    let reviewed = snapshot
        .records()
        .iter()
        .map(|row| row.source().record_id().to_owned())
        .collect::<Vec<_>>();
    let attempt =
        snapshot.state().attempt().ok_or("failure termination requires an unfinished attempt")?;
    let summary = failure_summary(snapshot.state(), reason)?;
    let evidence = FailureTerminationEvidenceV1::new(
        snapshot.state(),
        root.cycle_id,
        reviewed.clone(),
        input.raw().to_vec(),
        reason,
        &summary,
    )?;
    let hash = Sha256Digest::of_payload(input.raw());
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: format!("{}-codex-failure-termination-{hash}", root.cycle_id),
            cycle_id: root.cycle_id.to_owned(),
            source_ref: format!("{}:codex-failure-termination:{hash}", root.cycle_id),
            stage: attempt.stage(),
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::FinalClose,
            captured_at: captured_at(),
            runtime: RuntimeProvenance::new(
                super::known("runtime_session_ref", stop.session_id())?,
                super::known("runtime_turn_ref", stop.turn_id())?,
                super::known("logical_agent_id", root.logical_id)?,
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: reviewed,
        },
        evidence.encode(),
    )?;
    CloseLifecycleService::new(CanonicalEvidenceStoreFactory.open_existing(database)?)
        .final_close_failed(snapshot.state(), snapshot.records().len() as u64, source)?;
    // The same observed Stop supplies terminal binding; no user input or Stop is manufactured.
    let outcome =
        route_stop_boundary_with_outcome(input, database, Some(root.cycle_id), Some(root))?;
    let notice = if outcome.release_authority.is_some() {
        summary
    } else {
        format!(
            "Ody 오류 종료 기록은 저장됐지만 종료 이력 결속·연결 해제는 확인되지 않았습니다. {reason}\n{:?}",
            outcome.response
        )
    };
    Ok(StopBoundaryOutcome::new(outcome.response.with_notice(notice), outcome.release_authority))
}

pub(super) fn failure_summary(state: ody_domain::canonical_cycle::CycleState, reason: &str) -> EntryResult<String> {
    let attempt = state.attempt().ok_or("failure summary requires an unfinished attempt")?;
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

pub(super) fn route_stop_boundary_with_outcome(
    input: &CodexHookInput,
    database: &Path,
    cycle_id: Option<&str>,
    root: Option<&RootContext<'_>>,
) -> EntryResult<StopBoundaryOutcome> {
    let stop = input.stop().ok_or("Stop route requires its exact provider boundary")?;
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
                    return Ok(StopBoundaryOutcome::new(
                        CodexHookResponse::Block {
                            reason: format!(
                                "Ody Stop recovery authority is unavailable: {error:?}"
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
                        return Ok(StopBoundaryOutcome::new(
                            CodexHookResponse::Block { reason: format!(
                                "Ody Stop execution constraint inspection failed: {error}; cycle state was not changed. 조회 실패만으로 미완료 응답 종료를 허용하지 않습니다. 원래 실행 효과를 보존하고 정식 복구 경로를 확인하세요."
                            ) },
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
                    return Ok(StopBoundaryOutcome::terminal_unresolved(
                        "Ody 오류 종료 이력 준비를 확인하지 못했습니다.",
                    ));
                }
                let root = root.ok_or("failure close lacks root")?;
                if bind_terminal_history(input, database, root.cycle_id, root)?
                    == TerminalCompositionDisposition::NotTerminal
                {
                    return Ok(StopBoundaryOutcome::terminal_unresolved(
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
                return Ok(StopBoundaryOutcome::terminal_unresolved(format!(
                    "Ody terminal preparation failed: {error}; cycle release was not confirmed"
                )));
            }
        };
        if preparation == TerminalCompositionDisposition::NotTerminal {
            return Ok(StopBoundaryOutcome::terminal_unresolved(
                "Ody final Stop lacks an exact project-history terminal preparation",
            ));
        }
        if let (Some(cycle_id), Some(root)) = (cycle_id, root)
            && let Err(error) = exact_user_termination_terminal_prepared(database, cycle_id, root)
        {
            return Ok(StopBoundaryOutcome::terminal_unresolved(format!(
                "Ody user-termination terminal provenance failed: {error}"
            )));
        }
    }
    let Some(cycle_id) = cycle_id else {
        return Ok(StopBoundaryOutcome::terminal_unresolved(
            "Ody final Stop lacks a bound logical cycle",
        ));
    };
    let Some(root) = root else {
        return Ok(StopBoundaryOutcome::terminal_unresolved(
            "Ody final Stop lacks project-history composition authority",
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
                "Ody final Stop lacks an exact project-history terminal binding",
            ))
        }
        Err(error) => Ok(StopBoundaryOutcome::terminal_unresolved(format!(
            "Ody terminal binding failed: {error}"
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
        Err(error) => return Ok(StopBoundaryOutcome::new(CodexHookResponse::Block {
            reason: format!("보호 명령 상태를 종료에 결속하지 못했습니다: {error}. 기존 실행 상태를 보존하며 종료하지 않습니다."),
        }, None)),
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
    let stop = input.stop().ok_or("terminal binding requires its exact Stop boundary")?;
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
    let final_close = records.last().ok_or("user termination check lacks FinalClose")?;
    if !matches!(
        final_close.action(),
        Some(PersistedCycleAction::Judgment(action))
            if action.kind() == JudgmentKind::UserTerminated
    ) {
        return Ok(false);
    }
    if final_close.source().kind() != CanonicalSourceKind::FinalClose {
        return Err("user termination check requires the exact typed FinalClose".into());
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
        return Err("user termination check requires exactly one stored project".into());
    };
    let lifecycle = history.read_lifecycle(project_id)?;
    let mut prepared_events = lifecycle.events().iter().filter(|event| {
        event.kind() == LifecycleEventKindV1::LogicalCycleTerminalPrepared
            && event.logical_cycle_id() == Some(cycle_id)
    });
    let prepared_event =
        prepared_events.next().ok_or("user termination check lacks its exact kind 7 event")?;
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
        return Err("user termination kind 7 provenance differs from canonical FinalClose".into());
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
