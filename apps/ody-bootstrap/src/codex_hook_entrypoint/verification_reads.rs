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
        || !matches!(arguments.get(2).map(String::as_str), Some("read-evidence" | "read-result"))
    {
        return None;
    }
    let options = CliOptions::parse(&arguments[3..]).ok()?;
    if arguments.get(2).map(String::as_str) == Some("read-result") {
        crate::verification_entrypoint::stored_result::validate_options(&options).ok()?;
    } else { crate::verification_entrypoint::evidence::validate_options(&options).ok()?; }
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
    let records = snapshot.records();
    let authority=ControlBoundaryService::recovery_authority_from_snapshot(records)?;
    let is_root = input.observed_runtime_agent_id().is_none()
        && authority.runtime_session_id() == input.runtime_session_id()
        && Path::new(authority.repository_root()) == root.join("project");
    let delegate = if is_root {
        None
    } else {
        product_effect::current_child(input, records, snapshot.state())?
    };
    if arguments.get(2).map(String::as_str) == Some("read-result") {
        let options = CliOptions::parse(&arguments[3..])?;
        let cycle = records.first().ok_or("result has no cycle")?.source().cycle_id();
        if options.value("cycle-id") != Some(cycle) { return Ok(false); }
        let selected = options.required_non_blank("injection-record-id")?;
        let owner = records.iter().find(|r| r.source().record_id() == selected
            && r.source().kind() == CanonicalSourceKind::InjectionBundle);
        let Some(owner) = owner else { return Ok(false) };
        let instruction = CompleteDelegatedInjection::decode(owner.source().payload())?;
        let report = delegate.as_ref().and_then(|d| d.injection())
            .is_some_and(|i| i.attempt().stage().number() == 9);
        let original_test = records.iter().any(|r| r.source().kind() == CanonicalSourceKind::RuntimeIdentityBinding
            && r.source().related_source_record_ids().iter().any(|id| id == selected)
            && r.source().runtime().runtime_agent_id().value() == input.observed_runtime_agent_id()
            && r.source().runtime().runtime_session_ref().value() == Some(input.runtime_session_id()));
        return Ok(instruction.attempt().stage() == CanonicalStage::Verification && (is_root || report || original_test));
    }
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
