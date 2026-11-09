//! Development-only source selection notice; never a canonical cycle action.
use super::*;
use serde_json::Value;

const NAME: &str = "ody document source sync";

fn eligible(input: &CodexHookInput, response: &CodexHookResponse) -> bool {
    if input.observed_runtime_agent_id().is_some() {
        return false;
    }
    let Ok(raw) = serde_json::from_slice::<Value>(input.raw()) else { return false };
    matches!(raw["hook_event_name"].as_str(), Some("PostToolUse" | "UserPromptSubmit"))
        && matches!(response.control_response(), CodexHookResponse::Continue
            | CodexHookResponse::AddUserPromptContext { .. }
            | CodexHookResponse::AddPostToolContext { .. })
}

fn development_root(args: &[String]) -> EntryResult<Option<PathBuf>> {
    let options = CliOptions::parse(args)?;
    let root = std::fs::canonicalize(options.required_non_blank("repo-root")?)?;
    if !root.join("distribution/document_sources.py").is_file()
        || !root.join("distribution/source-policy.json").is_file()
    {
        return Ok(None);
    }
    let status = ProjectCodexHookManager::new(&root)?.status()?;
    if status.active_cycle_id().is_some() || status.pending_cycle_id().is_some()
        || !matches!(status.state(), ProjectHookState::Configured | ProjectHookState::Disabled)
    {
        return Ok(None);
    }
    Ok(Some(root))
}

fn invoke(root: &Path, command: &str, session: &str, review_id: Option<u64>) -> EntryResult<Value> {
    let mut process = std::process::Command::new("python3");
    process.current_dir(root).arg(root.join("distribution/document_sources.py"))
        .args([command, "--session", session]);
    if let Some(id) = review_id { process.args(["--review-id", &id.to_string()]); }
    let output = process.output()?;
    if !output.status.success() {
        return Err(format!("문서 원본 상태 처리 실패: {}", String::from_utf8_lossy(&output.stderr)).into());
    }
    if output.stdout.is_empty() { return Ok(Value::Null); }
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn attach(response: CodexHookResponse, context: String, prompt: bool) -> CodexHookResponse {
    match response {
        CodexHookResponse::WithNotice { response, notice, kind } => CodexHookResponse::WithNotice {
            response: Box::new(attach(*response, context, prompt)), notice, kind },
        CodexHookResponse::Continue if prompt => CodexHookResponse::AddUserPromptContext { context },
        CodexHookResponse::Continue => CodexHookResponse::AddPostToolContext { context },
        CodexHookResponse::AddUserPromptContext { context: old } =>
            CodexHookResponse::AddUserPromptContext { context: format!("{context}\n{old}") },
        CodexHookResponse::AddPostToolContext { context: old } =>
            CodexHookResponse::AddPostToolContext { context: format!("{context}\n{old}") },
        other => other,
    }
}


pub(super) fn after_hook(args: &[String], input: &CodexHookInput, response: CodexHookResponse) -> CodexHookResponse {
    if !eligible(input, &response) { return response; }
    let result = (|| -> EntryResult<Option<Value>> {
        let Some(root) = development_root(args)? else { return Ok(None) };
        let notice = invoke(&root, "notice", input.runtime_session_id(), None)?;
        Ok((!notice.is_null()).then_some(notice))
    })();
    match result {
        Ok(Some(value)) => attach(response, value.to_string(), input.user_prompt().is_some()),
        Ok(None) => response,
        Err(error) => response.with_notice_kind(CodexHookNoticeKind::Error, format!("Ody 문서 원본 동기화 미완료: {error}")),
    }
}

pub(super) fn acknowledge_output(args: &[String], input: &CodexHookInput, response: &CodexHookResponse) -> EntryResult<()> {
    let context = match response.control_response() {
        CodexHookResponse::AddUserPromptContext { context } | CodexHookResponse::AddPostToolContext { context } => context,
        _ => return Ok(()),
    };
    for line in context.lines() {
        let Ok(value) = serde_json::from_str::<Value>(line) else { continue };
        if value["name"] != NAME || value["session"] != input.runtime_session_id() { continue; }
        let Some(root) = development_root(args)? else { return Ok(()) };
        invoke(&root, "acknowledge", input.runtime_session_id(), Some(
            value["review_id"].as_u64().ok_or("문서 알림 식별자가 없습니다")?))?;
    }
    Ok(())
}
