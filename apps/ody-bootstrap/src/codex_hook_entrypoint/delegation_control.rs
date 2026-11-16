//! Root control of its current delegated worker.

use super::*;
use std::fs;
use ody_project_system::codex_hook::activity::ToolActivityKind;

/// Codex's documented v2 default maximum. This is a receive window, never an execution limit.
const DELEGATED_RECEIVE_WINDOW_MS: u64 = 3_600_000;

// Optional Ody setting for a host/user ceiling. Invalid or explicitly disabled
// settings preserve the caller's input; they never deny or approve a tool.
fn receive_window(bootstrap_root: &Path) -> Option<u64> {
    let path = bootstrap_root.join(".xavi/codex-hooks/wait-policy.json");
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(DELEGATED_RECEIVE_WINDOW_MS),
        Ok(metadata) if metadata.is_file() && metadata.len() <= 1024 => {
            let value: serde_json::Value = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
            let fields = value.as_object()?;
            if fields.len() != 1 { return None; }
            let maximum = fields.get("max_timeout_ms")?.as_u64()?;
            (10_000..=DELEGATED_RECEIVE_WINDOW_MS).contains(&maximum).then_some(maximum)
        }
        _ => None,
    }
}

pub(super) fn wait_scope(input: &CodexHookInput, window: u64) -> String {
    Sha256Digest::of_payload(serde_json::json!([
        input.runtime_session_id(), input.runtime_turn_id(), window,
    ]).to_string().as_bytes()).to_string()
}

pub(super) fn wait_call(input: &CodexHookInput) -> Option<String> {
    let tool = input.tool_activity()?;
    tool.delegated_wait_outcome()?;
    Some(Sha256Digest::of_payload(serde_json::json!([
        input.runtime_session_id(), input.runtime_turn_id(),
        input.observed_runtime_agent_id(), tool.call_id,
    ]).to_string().as_bytes()).to_string())
}

// A hook proposal is not evidence that the host accepted it. In particular a
// lower host maximum can reject a rewritten wait before producing any Post.
// Do not keep submitting the same unsupported proposal on every model response.
fn previous_wait_input_confirmed(
    input: &CodexHookInput,
    cycle_id: &str,
    bootstrap_root: &Path,
    window: u64,
) -> EntryResult<bool> {
    use ody_application::services::raw_evidence_read_service::RawEvidenceReadService;
    use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;
    use ody_project_system::codex_hook::activity::DelegatedWaitOutcome;
    let path = bootstrap_root.join(".xavi/development_trace.sqlite3");
    if !path.try_exists()? { return Ok(true); }
    let reader = RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(path)?);
    let Some(proposal) = reader.latest_cycle_kind_matching(cycle_id, "XaviPreToolDecision",
        "wait_rewrite_scope", &wait_scope(input, window))? else { return Ok(true) };
    let metadata: serde_json::Value = serde_json::from_str(&proposal.metadata_json_raw)?;
    let body: serde_json::Value = serde_json::from_str(&proposal.body)?;
    let tool = input.tool_activity().ok_or("missing wait input")?;
    if metadata["producer"] != "codex_hook" || body["decision"] != "allow_updated_input"
        || metadata["session_id"].as_str() != Some(input.runtime_session_id())
        || metadata["turn_id"].as_str() != input.runtime_turn_id()
        || body["updated_input"]["timeout_ms"].as_u64() != Some(window) {
        return Ok(false);
    }
    if metadata["tool_use_id"].as_str() == Some(tool.call_id) {
        return Ok(body["requested_input"] == *tool.input);
    }
    let Some(call) = metadata["wait_call"].as_str() else { return Ok(false) };
    let Some(post) = reader.latest_cycle_kind_matching(cycle_id, "PostToolUse", "wait_call", call)? else {
        return Ok(false);
    };
    let actual = CodexHookInput::read_stored(post.body.as_bytes())?;
    let Some(observed) = actual.tool_activity() else { return Ok(false) };
    Ok(wait_call(&actual).as_deref() == Some(call)
        && actual.observed_runtime_agent_id().is_none()
        && observed.input == &body["updated_input"]
        && matches!(observed.delegated_wait_outcome(), Some(
            DelegatedWaitOutcome::TimedOut | DelegatedWaitOutcome::Notification | DelegatedWaitOutcome::UserInput)))
}

pub(super) fn wait_input(
    input: &CodexHookInput,
    cycle_id: &str,
    snapshot: &ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot,
    bootstrap_root: &Path,
) -> EntryResult<Option<CodexHookResponse>> {
    use ody_project_system::codex_hook::activity::DelegatedWaitOutcome;
    if input.tool_activity().and_then(|tool| tool.delegated_wait_outcome())
        != Some(DelegatedWaitOutcome::Pending) { return Ok(None); }
    // A failed state read cannot silently become a new long wait. Optional
    // receive-window normalization still leaves malformed/disabled settings alone.
    // Required state-read errors reach the shared Ody failure boundary. They
    // must not become an endlessly repeatable wait denial.
    wait_input_checked(input, cycle_id, snapshot, bootstrap_root)
}

fn wait_input_checked(
    input: &CodexHookInput,
    cycle_id: &str,
    snapshot: &ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot,
    bootstrap_root: &Path,
) -> EntryResult<Option<CodexHookResponse>> {
    use ody_application::services::next_operation_service::{ExpectedEffect, NextOperationDisposition, OfficialBoundary};
    let Some(tool) = input.tool_activity() else { return Ok(None) };
    if input.observed_runtime_agent_id().is_some() {
        return Ok(None);
    }
    if snapshot.state().is_terminal() || matches!(snapshot.state().view(), CycleStateView::Blocked(_)) {
        return Ok(Some(CodexHookResponse::DenyPreTool { reason: "종료됐거나 복구가 필요한 싸이클에서 담당자를 다시 기다릴 수 없습니다".into() }));
    }
    // Ordinary Stage 3/user approval waiting is not a delegated execution.
    if DelegatedAttempt::from_active(snapshot.state()).is_err() { return Ok(None); }
    if root_formal_turn_status_in_records(input, snapshot.records()) != RootFormalTurnStatus::Current {
        return Ok(Some(CodexHookResponse::DenyPreTool { reason: "위임 대기는 현재 정식 root turn에서만 가능합니다".into() }));
    }
    let contract = NextOperationService::project_snapshot(cycle_id, snapshot)?;
    if contract.disposition() != NextOperationDisposition::AwaitExternalBoundary
        || contract.operation().is_some()
        || !matches!(contract.effect(), ExpectedEffect::AwaitExternalBoundary(
            OfficialBoundary::DelegatedPost | OfficialBoundary::DelegatedReturn)) {
        return Ok(Some(CodexHookResponse::DenyPreTool { reason:
            "추가 위임 대기 전에 현재 지시·반환 검토·복구 작업을 처리해야 합니다. 최신 next-operation을 확인하세요".into() }));
    }
    let view = DelegatedLifecycleService::project_snapshot(snapshot.records(), snapshot.state())?;
    if !view.awaiting_final_return() || view.injection().is_none() { return Ok(None); }
    let observation_denial = recover_returns::wait_denial(snapshot, bootstrap_root, cycle_id)
        .unwrap_or_else(|error| {
            eprintln!("Ody 담당 상태 관측 기록 확인 실패; 원래 대기 권한 검사는 유지합니다: {error}");
            None
        });
    if let Some(reason) = observation_denial {
        return Ok(Some(CodexHookResponse::DenyPreTool { reason }));
    }
    let Some(window) = receive_window(bootstrap_root) else { return Ok(None) };
    let Some(arguments) = tool.input.as_object() else { return Ok(None) };
    if let Some(value) = arguments.get("timeout_ms") {
        let Some(timeout) = value.as_u64() else { return Ok(None) };
        if timeout == 0 || timeout >= window { return Ok(None); }
    }
    if !previous_wait_input_confirmed(input, cycle_id, bootstrap_root, window).unwrap_or(false) {
        return Ok(None);
    }
    let mut updated_input = tool.input.clone();
    updated_input["timeout_ms"] = serde_json::json!(window);
    Ok(Some(CodexHookResponse::AllowPreToolWithUpdatedInput { updated_input }))
}

pub(super) fn target_matches(logical: &str, target: &str) -> bool {
    logical == target
        || validate_logical_task_handle(logical, target).is_ok()
        || logical.strip_prefix("/root/") == Some(target)
}

pub(super) fn end_interrupt_authorized(
    snapshot: &ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot,
    input: &CodexHookInput,
    request: &ody_project_system::project_codex_hooks::UserCycleStopRequestV1,
) -> EntryResult<bool> {
    if input.observed_runtime_agent_id().is_some()
        || request.session_id != input.runtime_session_id()
        || Some(request.turn_id.as_str()) != input.runtime_turn_id()
        || DelegatedAttempt::from_active(snapshot.state()).is_err()
    { return Ok(false); }
    let Some(tool) = input.tool_activity() else { return Ok(false) };
    if tool.kind != ToolActivityKind::InterruptAgent { return Ok(false); }
    let view = DelegatedLifecycleService::project_snapshot(snapshot.records(), snapshot.state())?;
    let target = tool.input.get("target").and_then(serde_json::Value::as_str);
    Ok(view.awaiting_final_return()
        && !matches!(view, DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(_))
        && target.is_some() && view.runtime_agent_id() == target
        && ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?.runtime_session_id()
            == input.runtime_session_id())
}

/// Select the original End receiver, never the currently connected cycle.
pub(super) fn end_interrupt_origin(
    manager: &ProjectCodexHookManager,
    installation: &str,
    input: &CodexHookInput,
) -> EntryResult<Option<(String, ody_project_system::project_codex_hooks::UserCycleStopRequestV1)>> {
    if input.observed_runtime_agent_id().is_some()
        || !input.tool_activity().is_some_and(|tool| tool.kind == ToolActivityKind::InterruptAgent)
    { return Ok(None); }
    let requests = manager.user_stop_requests(installation)?.into_iter().filter(|request|
        request.session_id == input.runtime_session_id()
            && Some(request.turn_id.as_str()) == input.runtime_turn_id()).collect::<Vec<_>>();
    let cycles = requests.iter().flat_map(|r|
        [r.active_cycle_id.as_deref(), r.pending_cycle_id.as_deref()].into_iter().flatten())
        .collect::<std::collections::BTreeSet<_>>();
    if cycles.is_empty() { return Ok(None); }
    if cycles.len() != 1 { return Err("End 중단 요청이 둘 이상의 원래 작업싸이클에 일치합니다".into()); }
    let cycle = cycles.into_iter().next().unwrap().to_owned();
    Ok(Some((cycle, requests.into_iter().next().unwrap())))
}

pub(super) fn detached_end_interrupt(
    manager: &ProjectCodexHookManager,
    installation: &str,
    association: &ProjectHookAssociation,
    bootstrap: &Path,
    input: &CodexHookInput,
) -> EntryResult<Option<CodexHookResponse>> {
    if !input.is_pre_tool_use() { return Ok(None); }
    let checked = (|| -> EntryResult<Option<bool>> {
        let Some((cycle, request)) = end_interrupt_origin(manager, installation, input)? else {
            return Ok(None);
        };
        if association != &ProjectHookAssociation::Unbound
            || input.working_directory().is_some_and(|cwd| cwd != bootstrap && cwd != bootstrap.join("project"))
        { return Ok(Some(false)); }
        let database = bootstrap.join(".xavi/cycles").join(&cycle).join("canonical.sqlite3");
        let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(&database, &cycle)?;
        let authority = ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
        Ok(Some(Path::new(authority.repository_root()) == bootstrap.join("project")
            && end_interrupt_authorized(&snapshot, input, &request)?))
    })();
    Ok(match checked {
        Ok(None) => None,
        Ok(Some(true)) => Some(CodexHookResponse::Continue),
        Ok(Some(false)) => Some(CodexHookResponse::DenyPreTool { reason:
            "End 중단 요청에는 새 작업싸이클 없이 정확히 원래 수신 주체와 아직 반환하지 않은 런타임 담당이 필요합니다".into() }),
        Err(error) => Some(CodexHookResponse::DenyPreTool { reason: format!(
            "End는 계속 유효합니다. 원래 중단 대상을 검증하지 못했습니다: {error}") }),
    })
}

pub(super) fn pre(args: &[String], input: &CodexHookInput) -> EntryResult<CodexHookResponse> {
    let pass = CodexHookResponse::Continue.without_notice();
    if args.is_empty() || !input.is_pre_tool_use() || input.runtime_turn_id().is_none() {
        return Ok(pass);
    }
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["repo-root", "installation-id"])?;
    let roots = resolve_hook_project_roots(options.required_non_blank("repo-root")?)?;
    let manager = ProjectCodexHookManager::new(roots.bootstrap_root().as_path())?;
    let installation = options.required_non_blank("installation-id")?;
    if manager.cached_command_is_exactly_disabled(installation)? {
        return Ok(pass);
    }
    if !matches!(
        manager.resolve_installed_association(installation)?,
        ProjectHookAssociation::Bound(_)
    ) {
        return Ok(pass);
    }
    let context = manager.resolve_installed_context(installation)?;
    validate_resolved_context_roots(
        &context,
        roots.bootstrap_root().as_path(),
        roots.project_root().as_path(),
    )?;
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(context.database_path(), context.cycle_id())?;
    let records = snapshot.records();
    let Some(tool) = input.tool_activity() else { return Ok(pass) };
    if tool.kind == ToolActivityKind::QueueOnly {
        return Ok(CodexHookResponse::DenyPreTool {
            reason: "Ody send_message 거부: 추가 통신에는 followup_task를 사용하세요".into(),
        });
    }
    let owner = root_formal_turn_status_in_records(input, records);
    let state = snapshot.state();
    if DelegatedAttempt::from_active(state).is_err() {
        return Ok(pass);
    }
    let view = DelegatedLifecycleService::project_snapshot(records, state)?;
    let Some(injection) = view.injection() else { return Ok(pass) };
    let Some(target) = tool.input.get("target").and_then(serde_json::Value::as_str) else {
        return Ok(pass);
    };
    if !target_matches(injection.logical_agent_id(), target)
        && view.runtime_agent_id() != Some(target)
    {
        return Ok(pass);
    }
    let waiting = view.awaiting_final_return();
    let end = manager.user_stop_requests(installation)?.into_iter().find(|request|
        request.contains_cycle(context.cycle_id()) && request.session_id == input.runtime_session_id()
            && Some(request.turn_id.as_str()) == input.runtime_turn_id());
    let end_owner = end.is_some() && input.observed_runtime_agent_id().is_none()
        && ControlBoundaryService::recovery_authority_from_snapshot(records)?.runtime_session_id() == input.runtime_session_id();
    if owner != RootFormalTurnStatus::Current && !end_owner {
        return Ok(CodexHookResponse::DenyPreTool {
            reason:
                "Ody 담당 조작 거부: 이전 루트는 현재 담당에게 새 지시나 중단을 요청할 수 없습니다"
                    .into(),
        });
    }
    if tool.kind == ToolActivityKind::InterruptAgent && waiting {
        if input.observed_runtime_agent_id().is_none()
            && !matches!(view, DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(_))
            && view.runtime_agent_id() == Some(target)
            && (end_owner || ody_application::services::delegated_restriction_service::active(records, injection)?.interrupt_requested) {
            return Ok(CodexHookResponse::Continue.with_notice("저장된 사용자 종료 요청 또는 철회에 따라 같은 담당의 중단을 요청합니다. 도구 응답은 프로세스 취소·실행 종료·최종 반환의 증거가 아니므로 원래 실행의 실제 관측과 반환을 확인하세요"));
        }
        return Ok(CodexHookResponse::DenyPreTool {
            reason: "Ody 담당 조작 거부: 실제 최종 반환까지 기다려야 합니다. 누락 사실은 별도로 기록하고, 반환 검토 뒤 후속 지시를 사용하세요".into(),
        });
    }
    Ok(pass)
}
