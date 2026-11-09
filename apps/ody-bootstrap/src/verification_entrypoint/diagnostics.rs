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
        "execution_authorized":false,"query_grants_execution":false,
        "execution_authorized_deprecated":"This rejected query grants no new authority; it does not revoke an existing assignment",
        "recovery":recovery,"diagnostic_error":diagnostic_error,
        "effect":"Input preparation failed before this request reserved or ran a check. This does not classify earlier executions.",
        "next_action":"Report this blocker with the last actual result now. Correct the identified input directly under current authority; consume an existing pending result through its original session. Use recovery.next_operation for reporting or reviewed recovery. Do not cycle through status/help or new attempts for facts already provided; a preparation rejection alone is not an Ody failure."}).to_string()
}

pub(crate) fn describe(snapshot: &CanonicalCycleSnapshot, database: &str, project: &Path)
    -> Result<serde_json::Value> {
    let records = snapshot.records();
    let head = records.last().ok_or("canonical head absent")?;
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(records)?;
    let root = project.parent().and_then(Path::to_str).ok_or("BootstrapRoot absent")?;
    let executable_path = crate::project_context::current_executable()?;
    let executable = executable_path.to_str().ok_or("executable path is not UTF-8")?;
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
    for run in verification["runs"].as_array_mut().ok_or("run diagnostics absent")? {
        run["status_argv"] = json!([executable,"verification","status","--repo-root",root,
            "--run-id",run["run_id"]]);
    }
    Ok(json!({"root":{"session_id":authority.runtime_session_id(),
        "logical_agent_id":authority.root_logical_agent_id()},
        "verification":verification,"next_operation":operation,
        "guidance":"Use this snapshot's operation and required input; awaiting approval, input review or a worker result remains a wait. Recheck current authority at submission. Diagnostics grant no execution or host permission; do not retry an uncertain command or stop merely because preparation failed."}))
}
