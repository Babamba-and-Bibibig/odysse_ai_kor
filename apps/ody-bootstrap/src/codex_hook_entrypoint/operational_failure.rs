//! A confirmed Ody progress failure revokes execution before optional aftercare.
use super::*;
use ody_application::services::operational_failure_service as failure;

/// Only refine a current root's work-remaining notice. This cannot terminate
/// control, grant execution, or replace a wait or an unknown-effect boundary.
pub(super) fn rejection_notice(
    root: &RootContext<'_>,
    snapshot: &ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot,
    contract: &NextOperationContract,
) -> Option<CodexHookResponse> {
    use crate::operational_failure_entrypoint::{RejectedOperation, read_argv};
    let path = Path::new(root.bootstrap_root);
    let rejected = RejectedOperation::latest(path, root.cycle_id)?;
    if !rejected.is_current(snapshot, contract) {
        return None;
    }
    let argv = read_argv(&current_hook_executable().ok()?, path);
    let operation = contract.operation()?;
    Some(CodexHookResponse::Block {
        reason: format!(
            "현재 {operation:?} 요청이 실행 전에 거절됐습니다. 원래 오류와 기존 결과를 확인하고 입력 오류만 교정하세요. 같은 요청을 반복하지 마세요. Ody 장애로 진행할 수 없다면 현재 root의 검토 조회 argv={argv}. 조회는 종료나 실행 승인이 아닙니다. 실제 승인·검토·담당 반환 대기는 유지하세요."
        ),
    })
}

pub(super) fn route(
    input: &CodexHookInput,
    _database: &Path,
    root: &RootContext<'_>,
    snapshot: &ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot,
) -> EntryResult<Option<terminal::StopBoundaryOutcome>> {
    if snapshot.state().is_terminal()
        || matches!(snapshot.state().view(), CycleStateView::InterruptHandoffPending(_))
        || input.observed_runtime_agent_id().is_some()
    { return Ok(None); }
    let Some((review, data)) = failure::current_for_termination(snapshot.records(), snapshot.state())? else {
        return Ok(None);
    };
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
    validate_root_authority(root, &authority)?;
    if input.runtime_session_id() != authority.runtime_session_id()
        || root_formal_turn_status_in_records(input, snapshot.records()) != RootFormalTurnStatus::Current
    { return Ok(None); }
    let manager = ProjectCodexHookManager::new(root.bootstrap_root)?;
    let target = manager.resolve_dispatch_target()?;
    let association = manager.operational_exit_association(target.installation_id())?;
    if !matches!(&association, ProjectHookAssociation::Bound(cycle) if cycle == root.cycle_id) {
        return Ok(None);
    }
    let saved = manager.end_operational_failure(target.installation_id(), &association,
        &Sha256Digest::of_payload(input.raw()).to_string(), &data.reason,
        serde_json::json!({"classification":"ody_progress_impossible",
            "review_id":review.source().record_id(), "review_sha256":review.source().envelope_hash().to_string(),
            "head":snapshot.records().last().map(|r| r.source().record_id()),
            "original_stage":data.observation.stage, "unfinished":data.unfinished,
            "execution_cancellation":"unconfirmed", "history_completion":"not_performed",
            "documents":"unfinished"}));
    let notice = match saved {
        Ok(receipt) => format!("Ody 장애로 작업싸이클을 종료했습니다: {}. 남은 작업: {}. 공유 종료 기록 저장 완료; 연결 정리: {}. 외부 프로그램 중단은 미확인입니다. 문서·DB·History 처리를 종료 조건으로 요구하지 않습니다.",
            data.reason, data.unfinished, receipt.cleanup_error.as_deref().unwrap_or("완료")),
        Err(error) => format!("Ody 장애로 현재 제어 경로를 중단했습니다: {}. 공유 종료 기록 실패: {error}. 다른 프로세스·재시작 후 종료 효력과 외부 중단은 미확인입니다. 남은 작업: {}.", data.reason, data.unfinished),
    };
    let response = if input.stop().is_some() { CodexHookResponse::FinalizeRootStop { reason:notice } }
        else if input.is_pre_tool_use() { CodexHookResponse::DenyPreTool { reason:notice } }
        else if input.event_name() == "PermissionRequest" { CodexHookResponse::DenyPermission { message:notice } }
        else { CodexHookResponse::Continue.with_notice_kind(CodexHookNoticeKind::Error, notice) };
    Ok(Some(terminal::StopBoundaryOutcome::new(response, None)))
}
