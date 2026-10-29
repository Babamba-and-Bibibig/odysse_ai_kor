//! Error-only composition: retain the original rejection and reuse one canonical prefix.

use super::*;
use ody_application::ports::canonical_evidence_store::StoredCanonicalSource;
use ody_application::services::{
    canonical_evidence_service::CanonicalCycleSnapshot,
    next_operation_service::NextOperationService,
};


/// Used by both protected dispatch boundaries. Successful preparation pays no diagnostic cost.
pub(crate) fn dispatch_preparation<T>(project: &Path, database: &str,
    records: &[StoredCanonicalSource], prepare: impl FnOnce() -> Result<T>) -> Result<T> {
    prepare().map_err(|error| {
        let diagnostic = CanonicalCycleSnapshot::replay(records.to_vec())
            .map_err(|e| e.to_string())
            .and_then(|snapshot| describe(&snapshot, database, project).map_err(|e| e.to_string()));
        rejected(&error, diagnostic).into()
    })
}

pub(super) fn rejected(error: &dyn std::fmt::Display,
    diagnostic: std::result::Result<serde_json::Value, String>) -> String {
    let (recovery, diagnostic_error) = match diagnostic {
        Ok(value) => (Some(value), None),
        Err(error) => (None, Some(error)),
    };
    json!({"schema":"ody.verification-preparation-failure.v1","error":error.to_string(),
        "execution_authorized":false,"recovery":recovery,"diagnostic_error":diagnostic_error,
        "effect":"이번 요청이 검사를 예약하거나 실행하기 전에 입력 준비가 실패했습니다. 이전 실행의 상태를 분류하는 것은 아닙니다."}).to_string()
}

pub(crate) fn describe(snapshot: &CanonicalCycleSnapshot, database: &str, project: &Path)
    -> Result<serde_json::Value> {
    let records = snapshot.records();
    let head = records.last().ok_or("정식 최신 상태가 없습니다")?;
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(records)?;
    let root = project.parent().and_then(Path::to_str).ok_or("BootstrapRoot가 없습니다")?;
    let executable_path = crate::project_context::current_executable()?;
    let executable = executable_path.to_str().ok_or("실행파일 경로가 UTF-8이 아닙니다")?;
    let contract = NextOperationService::project_snapshot(head.source().cycle_id(), snapshot)?;
    // Reuse the existing unresolved-judgment guard, including its exact-head comparison.
    let contract = crate::codex_hook_entrypoint::constrain_next_operation(
        contract, Path::new(root), Path::new(database))?;
    let context = crate::next_operation_renderer::RenderContext {
        executable, database, repository_root: Some(root),
    };
    let mut operation: serde_json::Value = serde_json::from_str(
        &crate::next_operation_renderer::render_actionable(&contract, context)?)?;
    // Keep the actual next-action contract and prompt references, without copying old check input.
    for key in ["verification_view", "assistance", "observed_timing", "details_argv",
        "details_argv_bindings", "project_shell_command_usage"] {
        operation.as_object_mut().unwrap().remove(key);
    }
    let mut verification = managed::diagnostics::inspect(records, snapshot.state())?;
    if let Some(review) = contract.verification_view().and_then(|view| view.get("input_review"))
        .filter(|review| review.is_object()) {
        let mut review = review.clone();
        review.as_object_mut().unwrap().remove("instruction");
        review["read_argv"] = json!([executable,"verification","review-inputs","--repo-root",root,
            "--injection-record-id",review["injection_record_id"]]);
        verification["input_review"] = review;
    }
    for run in verification["runs"].as_array_mut().ok_or("실행 진단이 없습니다")? {
        run["status_argv"] = json!([executable,"verification","status","--repo-root",root,
            "--run-id",run["run_id"]]);
    }
    Ok(json!({"root":{"session_id":authority.runtime_session_id(),
        "logical_agent_id":authority.root_logical_agent_id()},
        "verification":verification,"next_operation":operation,
        "guidance":"이 스냅샷의 동작과 필수 입력을 사용하세요; 승인·입력 검토·담당 결과를 기다리는 상태는 대기로 유지합니다. 제출할 때 현재 권한을 다시 확인하세요. 진단은 실행 권한이나 호스트 권한을 부여하지 않습니다; 불확실한 명령을 재시도하거나 준비 실패만을 이유로 중단하지 마세요."}))
}
