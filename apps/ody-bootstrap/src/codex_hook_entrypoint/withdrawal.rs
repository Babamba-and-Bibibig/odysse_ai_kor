//! Compose stored user withdrawals with the exact current worker and actual hook boundary.

use super::*;
use ody_application::services::{
    canonical_evidence_service::CanonicalCycleSnapshot,
    delegated_restriction_service as restriction,
};
use ody_project_system::codex_hook::activity::ToolActivityKind;

// Permission observations retain their original non-mutating route. The only decision
// added here is enforcement of a withdrawal that has already been durably recorded.
pub(super) fn permission(
    args: &[String],
    input: &CodexHookInput,
    reads: &mut HookReadPhase,
) -> EntryResult<CodexHookResponse> {
    if input.event_name() != "PermissionRequest" || args.is_empty() {
        return Ok(CodexHookResponse::Continue);
    }
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["repo-root", "installation-id"])?;
    let root = resolve_installed_bootstrap_root(options.required_non_blank("repo-root")?)?;
    let manager = ProjectCodexHookManager::new(root.as_path())?;
    let installation = options.required_non_blank("installation-id")?;
    if manager.cached_command_is_exactly_disabled(installation)? {
        return Ok(CodexHookResponse::Continue);
    }
    let association = manager.resolve_installed_association(installation)?;
    if let Some(arguments) = super::verification_reads::exact(input, root.as_path())
        && arguments.get(2).map(String::as_str) == Some("read-result") {
        let options = CliOptions::parse(&arguments[3..])?;
        let cycle = options.required_non_blank("cycle-id")?;
        if !cycle.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
            return Ok(CodexHookResponse::DenyPermission { message: "invalid result cycle identity".into() });
        }
        let snapshot = reads.snapshot(&root.as_path().join(".xavi/cycles").join(cycle).join("canonical.sqlite3"), cycle)?;
        return Ok(if super::verification_reads::allowed(input, &snapshot, root.as_path())? {
            CodexHookResponse::Continue
        } else {
            CodexHookResponse::DenyPermission { message: "stored result reader differs from its original cycle authority".into() }
        });
    }
    let cycles: Vec<&str> = match &association {
        ProjectHookAssociation::Bound(cycle) | ProjectHookAssociation::Pending(cycle) => vec![cycle],
        ProjectHookAssociation::TerminalPending { active_cycle_id, pending_cycle_id } => vec![active_cycle_id, pending_cycle_id],
        ProjectHookAssociation::Unbound => vec![],
    };
    for cycle in cycles {
        if let Some(denial) = termination::stop_request_gate(&manager, installation, cycle, root.as_path(), input)? {
            return Ok(denial);
        }
    }
    let ProjectHookAssociation::Bound(cycle) = association else { return Ok(CodexHookResponse::Continue); };
    let snapshot = reads.snapshot(
        &root.as_path().join(".xavi/cycles").join(&cycle).join("canonical.sqlite3"),
        &cycle,
    )?;
    Ok(pre(input, &snapshot, root.as_path())?.unwrap_or(CodexHookResponse::Continue))
}

pub(super) fn pre(
    input: &CodexHookInput,
    snapshot: &CanonicalCycleSnapshot,
    root: &Path,
) -> EntryResult<Option<CodexHookResponse>> {
    if !input.is_pre_tool_use() && input.event_name() != "PermissionRequest" {
        return Ok(None);
    }
    if super::verification_reads::allowed(input, snapshot, root)? { return Ok(None); }
    if !snapshot.records().iter().any(restriction::is_record) {
        return Ok(None);
    }
    // The common actor check owns runtime identity. Post/Stop never pass through this gate.
    let child = product_effect::current_child(input, snapshot.records(), snapshot.state())?;
    let child = match child {
        Some(view) => Some(view),
        None if input.event_name() == "PermissionRequest"
            && input.observed_runtime_agent_id().is_none() =>
        {
            // Some permission observations omit agent_id. A unique durable child turn
            // can reduce authority, but never grants execution or control authority.
            let view =
                DelegatedLifecycleService::project_snapshot(snapshot.records(), snapshot.state())?;
            formal_activity_source(snapshot.records(), input)?
                .filter(|(source, role)| {
                    view.injection().is_some_and(|i| i.target_role() == *role)
                        && view.runtime_agent_id().is_some()
                        && source.runtime().runtime_agent_id().value() == view.runtime_agent_id()
                })
                .map(|_| view)
        }
        None => None,
    };
    let Some(view) = child else { return Ok(None) };
    let Some(injection) = view.injection() else { return Ok(None) };
    let active = restriction::active(snapshot.records(), injection)?;
    if !ody_project_system::codex_hook::withdrawal::denied(input, root, &active) {
        return Ok(None);
    }
    let reason = format!(
        "Ody 사용자 권한 철회: 이 새 요청은 저장된 제한에 해당하거나 제한 범위를 판별할 수 없습니다. 같은 담당의 delegation restriction을 읽고 철회되지 않은 작업과 기존 결과 수신만 계속하세요. 중단·취소 성공을 추정하지 마세요. 근거: {}",
        active.record_ids.join(", ")
    );
    Ok(Some(if input.event_name() == "PermissionRequest" {
        CodexHookResponse::DenyPermission { message: reason }
    } else {
        CodexHookResponse::DenyPreTool { reason }
    }))
}

pub(super) fn notice(
    input: &CodexHookInput,
    rows: &[StoredCanonicalSource],
    state: CycleState,
) -> EntryResult<bool> {
    let Some(tool) = input.tool_activity().filter(|t| t.kind == ToolActivityKind::TriggerTurn)
    else {
        return Ok(false);
    };
    if input.observed_runtime_agent_id().is_some() {
        return Ok(false);
    }
    let owner = root_formal_turn_status_in_records(input, rows);
    let target = tool.input.get("target").and_then(serde_json::Value::as_str).unwrap_or("");
    if input.is_pre_tool_use() {
        let view = DelegatedLifecycleService::project_snapshot(rows, state)?;
        let Some(injection) = view.injection() else { return Ok(false) };
        if !view.awaiting_final_return()
            || view.runtime_agent_id() != Some(target)
            || matches!(view, DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(_))
        {
            return Ok(false);
        }
        if restriction::active(rows, injection)?.record_ids.is_empty() {
            return Ok(false);
        }
        if owner != RootFormalTurnStatus::Current {
            return Err("사용자 철회 통지는 현재 정식 root만 보낼 수 있습니다".into());
        }
        return Ok(true);
    }
    if !input.is_post_tool_use()
        || !matches!(owner, RootFormalTurnStatus::Current | RootFormalTurnStatus::Superseded)
    {
        return Ok(false);
    }
    // A late notice observation is kept as raw evidence. It does not restart a returned
    // worker, change state, or claim that the host delivered/cancelled anything.
    let owners = rows
        .iter()
        .filter(|r| {
            !matches!(r.source().role(), CanonicalRole::Orchestra | CanonicalRole::User)
                && r.source().runtime().runtime_agent_id().value() == Some(target)
        })
        .filter_map(|r| r.source().related_source_record_ids().first().map(String::as_str))
        .collect::<std::collections::BTreeSet<_>>();
    for row in rows.iter().filter(|r| {
        r.source().kind() == CanonicalSourceKind::InjectionBundle
            && owners.contains(r.source().record_id())
    }) {
        let injection = CompleteDelegatedInjection::decode(row.source().payload())?;
        if !restriction::active(rows, &injection)?.record_ids.is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}
