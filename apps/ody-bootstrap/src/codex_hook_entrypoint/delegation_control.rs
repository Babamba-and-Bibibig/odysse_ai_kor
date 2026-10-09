//! Root control of its current delegated worker.

use super::*;
use ody_project_system::codex_hook::activity::ToolActivityKind;

pub(super) fn target_matches(logical: &str, target: &str) -> bool {
    logical == target
        || validate_logical_task_handle(logical, target).is_ok()
        || logical.strip_prefix("/root/") == Some(target)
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
    let snapshot = open_evidence_read_only(context.database_path())?
        .read_cycle_snapshot(context.cycle_id())?;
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
    if owner != RootFormalTurnStatus::Current {
        return Ok(CodexHookResponse::DenyPreTool {
            reason:
                "Ody 담당 조작 거부: 이전 루트는 현재 담당에게 새 지시나 중단을 요청할 수 없습니다"
                    .into(),
        });
    }
    if tool.kind == ToolActivityKind::InterruptAgent && waiting {
        return Ok(CodexHookResponse::DenyPreTool {
            reason: "Ody 담당 조작 거부: 실제 최종 반환까지 기다려야 합니다. 누락 사실은 별도로 기록하고, 반환 검토 뒤 후속 지시를 사용하세요".into(),
        });
    }
    Ok(pass)
}
