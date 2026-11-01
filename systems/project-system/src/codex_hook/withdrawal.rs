//! Effect recognition for explicit withdrawals. Unknown tools never become safe by omission.

use super::{CodexHookInput, workspace_scope};
use ody_application::services::delegated_restriction_service::ActiveRestrictions;
use ody_domain::canonical_delegation::restriction::RestrictedEffect;
use std::path::Path;

/// Returns whether this new boundary is covered by the stored reduction in authority.
/// Existing results and empty native-session reads do not start another effect.
#[must_use]
pub fn denied(input: &CodexHookInput, root: &Path, restrictions: &ActiveRestrictions) -> bool {
    if restrictions.effects.is_empty() {
        return false;
    }
    if input.event_name() == "PermissionRequest" {
        return restrictions.execution_held();
    }
    if !input.is_pre_tool_use() {
        return false;
    }
    let Some(tool) = input.tool_activity() else { return false };
    if tool.tool_name == "write_stdin" {
        return !tool.input.get("chars").is_none_or(|v| v.as_str() == Some(""));
    }
    if matches!(
        tool.tool_name,
        "request_user_input" | "request_user_input_async" | "clock.sleep" | "clocksleep"
    ) || tool.delegated_wait_outcome().is_some()
        || workspace_scope::managed_read_only(input, root)
    {
        return false;
    }
    if matches!(tool.tool_name, "apply_patch" | "Write" | "Edit" | "write_file" | "edit_file") {
        return restrictions.effects.contains(&RestrictedEffect::ProductWrite);
    }
    // An arbitrary program/MCP/GUI tool may execute, request permission or write files.
    // No model-invented tool metadata or shell substring can prove otherwise.
    true
}
