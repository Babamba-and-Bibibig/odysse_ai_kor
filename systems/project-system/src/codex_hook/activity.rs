//! Tool observations remain separate from canonical dispatch classification.

use super::{CodexHookInput, CodexHookResponse, ParsedHookEvent, Value};

impl CodexHookInput {
    /// Actual optional provider agent identity; never inferred from a message or task description.
    #[must_use]
    pub fn observed_runtime_agent_id(&self) -> Option<&str> { self.observed_agent_id.as_deref() }
}

/// Identifies one Ody receipt when the hook has no provider delivery ID.
/// This is neither a Codex event ID nor evidence that a runtime turn completed.
///
/// # Errors
/// Returns an I/O error when operating-system randomness is unavailable.
pub fn new_hook_receipt_id() -> Result<String, std::io::Error> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(std::io::Error::other)?;
    Ok(format!("xavi-hook-receipt-{}", super::Sha256Digest::of_payload(&bytes)))
}

/// Actual delivery semantics, without granting permission to send or create an agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolActivityKind {
    /// Initial agent creation.
    Spawn,
    /// Adds a message to an existing agent's queue.
    QueueOnly,
    /// Requests another turn on an existing agent.
    TriggerTurn,
    /// Interrupts an existing agent's execution.
    InterruptAgent,
    /// Other locally observed function tool.
    Ordinary,
}

pub(super) fn response_notice(
    response: &CodexHookResponse,
    input: &CodexHookInput,
) -> Option<String> {
    match response {
        CodexHookResponse::DenyPreTool { reason } | CodexHookResponse::Block { reason } => {
            return Some(format!(
                "{}: {}",
                if input.is_pre_tool_use() {
                    "실행 전 거부"
                } else {
                    "조건 미충족으로 계속 요청"
                },
                short_text(reason)
            ));
        }
        CodexHookResponse::DenyPermission { message } => {
            return Some(format!("권한 요청 거부: {}", short_text(message)));
        }
        CodexHookResponse::AllowPermission => return Some("권한 요청 허용".into()),
        CodexHookResponse::AllowPreToolWithUpdatedInput { .. } => return None,
        CodexHookResponse::AddPostToolContext { .. } => {
            return Some("실행 후 확인 결과 안내".into());
        }
        CodexHookResponse::FinalizeSubagentStop => return Some("담당 결과 수신 처리".into()),
        _ => {}
    }
    match &input.event {
        ParsedHookEvent::SessionStart(_) => Some("세션 시작".into()),
        ParsedHookEvent::UserPromptSubmit(_) => Some(
            if matches!(response, CodexHookResponse::Continue) {
                "일반 입력 확인"
            } else {
                "사용자 입력 처리 안내"
            }
            .into(),
        ),
        ParsedHookEvent::SubagentStart(_) => Some("담당 시작 알림 수신".into()),
        ParsedHookEvent::SubagentStop(boundary) if boundary.stop_hook_active == Some(true) => None,
        ParsedHookEvent::SubagentStop(_) => Some("담당 반환 알림 수신".into()),
        ParsedHookEvent::PreCompact(_) => Some("대화 요약 요청 수신".into()),
        ParsedHookEvent::PostCompact(_) => Some("대화 요약 후 작업 확인".into()),
        ParsedHookEvent::PermissionRequest(_) => Some("호스트 실행 권한 요청 수신(결정·사용자 응답 미확인)".into()),
        ParsedHookEvent::Interrupt(_) => Some("사용자 중단 요청 수신".into()),
        ParsedHookEvent::Stop(boundary) if boundary.stop_hook_active => None,
        ParsedHookEvent::Stop(_) => Some("응답 종료 허용".into()),
        _ => None,
    }
}

pub(super) fn short_text(text: &str) -> String {
    text.lines().next().unwrap_or_default().chars().take(160).collect()
}

impl ToolActivityKind {
    /// Stable provider-adapter classification stored alongside the actual tool name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Spawn => "spawn",
            Self::QueueOnly => "queue_only",
            Self::TriggerTurn => "trigger_turn",
            Self::InterruptAgent => "interrupt_agent",
            Self::Ordinary => "ordinary",
        }
    }
}

/// Borrowed actual request/result facts for any supported local tool, including child tools.
#[derive(Debug, Clone, Copy)]
pub struct ToolActivity<'a> {
    /// Hook event, distinguishing request from result.
    pub phase: &'static str,
    /// Producer call ID.
    pub call_id: &'a str,
    /// Original hook tool name.
    pub tool_name: &'a str,
    /// Exact parsed arguments; encrypted message fields remain opaque.
    pub input: &'a Value,
    /// Actual output, if this is a Post observation.
    pub response: Option<&'a Value>,
    /// Delivery kind, independent of canonical routing.
    pub kind: ToolActivityKind,
}

impl ToolActivity<'_> {
    /// Reports explicit structured result fields, never inferring failure from prose.
    #[must_use]
    pub fn failure_notice(self) -> Option<String> {
        let response = self.response?;
        if self.tool_name == "Bash"
            && let Some(code) = response.get("exit_code").and_then(Value::as_i64)
            && code != 0
        {
            return Some(format!("명령 실패: 반환된 종료 코드 {code}"));
        }
        (response.get("isError").and_then(Value::as_bool) == Some(true))
            .then(|| format!("{} 오류 결과 수신", self.tool_name))
    }
}

impl CodexHookInput {
    /// A delivered wait notification is a reason to inspect the original source,
    /// never evidence that any delegated execution completed or failed.
    #[must_use]
    pub fn has_delegated_wait_notification(&self) -> bool {
        let Some(tool) = self.tool_activity() else { return false };
        if tool.phase != "PostToolUse" || !matches!(tool.tool_name,
            "wait_agent" | "collaboration.wait_agent" | "collaboration_wait_agent"
                | "collaborationwait_agent")
        { return false; }
        let decoded;
        let response = match tool.response {
            Some(Value::String(text)) => {
                let Ok(value) = serde_json::from_str::<Value>(text) else { return false };
                decoded = value;
                &decoded
            }
            Some(response) => response,
            None => return false,
        };
        response.get("timed_out").and_then(Value::as_bool) == Some(false)
            && response.get("message").and_then(Value::as_str) == Some("Wait completed.")
    }

    /// Returns the actual hook name without interpreting a lifecycle result.
    #[must_use]
    pub const fn event_name(&self) -> &'static str {
        match &self.event {
            ParsedHookEvent::SessionStart(_) => "SessionStart",
            ParsedHookEvent::UserPromptSubmit(_) => "UserPromptSubmit",
            ParsedHookEvent::PreToolUse(_) => "PreToolUse",
            ParsedHookEvent::PostToolUse(_) => "PostToolUse",
            ParsedHookEvent::PermissionRequest(_) => "PermissionRequest",
            ParsedHookEvent::SubagentStart(_) => "SubagentStart",
            ParsedHookEvent::SubagentStop(_) => "SubagentStop",
            ParsedHookEvent::PreCompact(_) => "PreCompact",
            ParsedHookEvent::PostCompact(_) => "PostCompact",
            ParsedHookEvent::Stop(_) => "Stop",
            ParsedHookEvent::Interrupt(_) => "Interrupt",
        }
    }

    /// Observes generic tools even when their canonical route is a no-op.
    #[must_use]
    pub fn tool_activity(&self) -> Option<ToolActivity<'_>> {
        let (name, call, input, response) = match &self.event {
            ParsedHookEvent::PreToolUse(boundary) => {
                (&boundary.tool_name, &boundary.tool_use_id, &boundary.tool_input, None)
            }
            ParsedHookEvent::PostToolUse(boundary) => (
                &boundary.tool_name,
                &boundary.tool_use_id,
                &boundary.tool_input,
                Some(&boundary.tool_response),
            ),
            _ => return None,
        };
        let kind = match name.as_str() {
            "Agent"
            | "spawn_agent"
            | "collaboration.spawn_agent"
            | "collaboration_spawn_agent"
            | "collaborationspawn_agent" => ToolActivityKind::Spawn,
            "send_message"
            | "collaboration.send_message"
            | "collaboration_send_message"
            | "collaborationsend_message" => ToolActivityKind::QueueOnly,
            "followup_task"
            | "collaboration.followup_task"
            | "collaboration_followup_task"
            | "collaborationfollowup_task" => ToolActivityKind::TriggerTurn,
            "interrupt_agent"
            | "collaboration.interrupt_agent"
            | "collaboration_interrupt_agent"
            | "collaborationinterrupt_agent" => ToolActivityKind::InterruptAgent,
            _ => ToolActivityKind::Ordinary,
        };
        Some(ToolActivity {
            phase: self.event_name(),
            call_id: call,
            tool_name: name,
            input,
            response,
            kind,
        })
    }
}
