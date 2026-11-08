//! One actor/provenance check for PreToolUse and PermissionRequest evidence reads.

use super::*;
use ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot;
use ody_application::services::selective_verification::managed::evidence;

pub(super) fn exact(input: &CodexHookInput, root: &Path) -> Option<Vec<String>> {
    if !input.is_pre_tool_use() && input.event_name() != "PermissionRequest" {
        return None;
    }
    let fields =
        input.bash_pre_tool().map(|b| b.tool_input()).or_else(|| input.permission_bash_input())?;
    if fields.get("stdin").is_some_and(|v| v.as_str() != Some("")) {
        return None;
    }
    let arguments = parse_single_shell_command(fields.get("command")?.as_str()?).ok()?;
    if arguments.first().map(String::as_str) != current_hook_executable().ok()?.to_str()
        || arguments.get(1).map(String::as_str) != Some("verification")
        || arguments.get(2).map(String::as_str) != Some("read-evidence")
    {
        return None;
    }
    let options = CliOptions::parse(&arguments[3..]).ok()?;
    crate::verification_entrypoint::evidence::validate_options(&options).ok()?;
    if options.value("repo-root").and_then(|p| std::fs::canonicalize(p).ok()).as_deref()
        != Some(root)
    {
        return None;
    }
    Some(arguments)
}

pub(super) fn allowed(
    input: &CodexHookInput,
    snapshot: &CanonicalCycleSnapshot,
    root: &Path,
) -> EntryResult<bool> {
    let Some(arguments) = exact(input, root) else { return Ok(false) };
    if snapshot.state().view() == CycleStateView::FinalClose {
        return Ok(false);
    }
    let records = snapshot.records();
    let is_root = input.observed_runtime_agent_id().is_none()
        && root_formal_turn_status_in_records(input, records) == RootFormalTurnStatus::Current;
    let delegate = if is_root {
        None
    } else {
        product_effect::current_child(input, records, snapshot.state())?
    };
    let injection = delegate.as_ref().and_then(|d| d.injection()).filter(|i| {
        i.target_role() == CanonicalRole::Test
            && i.attempt().stage() == CanonicalStage::Verification
    });
    let encoded = injection.map(CompleteDelegatedInjection::encode);
    let current_test = records
        .iter()
        .find(|r| {
            r.source().kind() == CanonicalSourceKind::InjectionBundle
                && encoded.as_deref() == Some(r.source().payload())
        })
        .map(|r| r.source().record_id());
    if !is_root && current_test.is_none() {
        return Ok(false);
    }
    let options = CliOptions::parse(&arguments[3..])?;
    let cycle = records.first().ok_or("evidence has no current cycle")?.source().cycle_id();
    Ok(evidence::resolve(
        records,
        cycle,
        options.required_non_blank("run-id")?,
        options.required_non_blank("path")?,
        path_text(root, "BootstrapRoot")?,
        current_test,
        is_root,
    )
    .is_ok())
}
