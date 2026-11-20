//! Shared stage labels; never a stage transition or execution authority.

use super::*;
use serde_json::Value;

pub(super) struct NoticeState {
    pub label: String,
    pub closeout: Option<project_documents::CloseoutNotice>,
}

impl NoticeState {
    pub(super) fn accept_user_closeout(
        &self,
        input: &CodexHookInput,
        response: CodexHookResponse,
    ) -> CodexHookResponse {
        if let Some(closeout) = &self.closeout
            && closeout.kind == "user" && closeout.owns(input)
            && matches!(response.control_response(), CodexHookResponse::AddUserPromptContext { .. })
            && input.user_prompt().is_some_and(|prompt| is_user_termination_prompt(prompt.prompt()))
        {
            response.with_notice(closeout.acceptance())
        } else {
            response
        }
    }

    pub(super) fn startup_closeout(&self, cycle: &str) -> Option<String> {
        self.closeout.as_ref().map(|closeout|
            format!("Ody 작업싸이클 {cycle}: {}. 기존 종료 요청·문서 마감 소유권을 보존했습니다. 세션 시작만으로 제품 작업이나 마감 소유권을 재개하지 않습니다.", closeout.label))
    }
}

pub(super) fn for_cycle(
    root: &RootContext<'_>,
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> EntryResult<NoticeState> {
    let closeout = project_documents::closeout_notice(root, records, state)?;
    let stage = state_label(state);
    let label = closeout.as_ref().map_or(stage.clone(), |notice|
        format!("{}\n종료 전 단계(이력): {stage}", notice.label));
    Ok(NoticeState { label, closeout })
}

/// Read after routing: a user request, document command or Stop can change the
/// purpose without changing the canonical Stage. Reuse the resolved stable snapshot.
pub(super) fn current_in_phase(args: &[String], reads: &mut HookReadPhase) -> EntryResult<NoticeState> {
    let options = CliOptions::parse(args)?;
    let root = resolve_hook_management_root(options.required_non_blank("repo-root")?)?;
    let manager = ProjectCodexHookManager::new(root.as_path())?;
    let installation = options.required_non_blank("installation-id")?;
    let label = match manager.resolve_installed_association(installation)? {
        ProjectHookAssociation::Unbound => "일반 모드",
        ProjectHookAssociation::Pending(_) => "시작 대기",
        ProjectHookAssociation::Bound(cycle)
        | ProjectHookAssociation::TerminalPending { active_cycle_id: cycle, .. } => {
            let context = reads.context_for_cycle(root.as_path(), installation, &cycle)?;
            let snapshot = context.snapshot();
            return for_cycle(&RootContext { observations: Default::default(),
                bootstrap_root: path_text(root.as_path(), "BootstrapRoot")?,
                project_root: context.project_root().ok_or("알림에 ProjectRoot가 없습니다")?,
                cycle_id: context.cycle_id(), logical_id: context.root_logical_agent_id(),
            }, snapshot.records(), snapshot.state());
        }
    };
    Ok(NoticeState { label: label.into(), closeout: None })
}


pub(super) fn encode_in_phase(
    args: &[String],
    input: &CodexHookInput,
    response: &CodexHookResponse,
    display: Option<&EntryResult<NoticeState>>,
    reads: &mut HookReadPhase,
) -> EntryResult<Vec<u8>> {
    let encoded = response.encode(input)?;
    // The startup handler already labels its observed state, including failures.
    // Preserve it and any attached compact context without another state read.
    if input.session_start().is_some() {
        return Ok(encoded);
    }
    decorate(encoded, || {
        match display {
            Some(Ok(display)) => Ok(display.label.clone()),
            Some(Err(error)) => Err(error.to_string().into()),
            None => Ok(current_in_phase(args, reads)?.label),
        }
    })
}

fn decorate(
    encoded: Vec<u8>,
    read_label: impl FnOnce() -> EntryResult<String>,
) -> EntryResult<Vec<u8>> {
    let mut value: Value = serde_json::from_slice(&encoded)?;
    let Some(notice) = value.get("systemMessage").and_then(Value::as_str) else {
        return Ok(encoded);
    };
    let label = read_label().unwrap_or_else(|error| format!("Stage 확인 불가: {error}"));
    value["systemMessage"] = Value::String(with_label(notice, &label));
    Ok(serde_json::to_vec(&value)?)
}

/// Only these direct response facts may open a terminal notice. Stage and judgment
/// notices are separately backed by the canonical delivery cursor.
pub(super) fn event_action(response: &CodexHookResponse) -> Option<&'static str> {
    match response.control_response() {
        CodexHookResponse::Block { .. } | CodexHookResponse::DenyPreTool { .. }
            | CodexHookResponse::DenyPermission { .. } => Some("차단 사유와 대상을 확인하고 허용된 다음 행동을 선택합니다."),
        CodexHookResponse::FinalizeRootStop { .. } => Some("확보한 결과와 남은 조건을 인계합니다."),
        _ => match response.notice_kind()? {
            CodexHookNoticeKind::Error => Some("오류의 영향 범위와 필요한 조치를 확인합니다."),
            CodexHookNoticeKind::AgentCreated => Some("새 담당의 실행 결과를 기다립니다."),
            CodexHookNoticeKind::StageEnded => Some("확보한 결과와 남은 조건을 인계합니다."),
            _ => None,
        }
    }
}

pub(super) fn ended(response: CodexHookResponse) -> CodexHookResponse {
    match response {
        CodexHookResponse::WithNotice { response, notice: Some(notice), .. } =>
            response.with_notice_kind(CodexHookNoticeKind::StageEnded, notice),
        other => other.with_notice_kind(CodexHookNoticeKind::StageEnded, "작업싸이클의 마지막 단계가 종료됐습니다."),
    }
}

pub(super) fn event_output(
    args: &[String], input: &CodexHookInput, response: &CodexHookResponse,
    display: Option<&EntryResult<NoticeState>>, reads: &mut HookReadPhase,
) -> EntryResult<Vec<u8>> {
    let Some(action) = event_action(response) else {
        return response.encode_silently(input).map_err(Into::into);
    };
    let encoded = encode_in_phase(args, input, response, display, reads)?;
    let mut value: Value = serde_json::from_slice(&encoded)?;
    if let Some(message) = value["systemMessage"].as_str() {
        let separator = if message.lines().count() >= 3 { " · " } else { "\n" };
        value["systemMessage"] = serde_json::json!(format!("{message}{separator}다음 행동: {action}"));
    }
    Ok(serde_json::to_vec(&value)?)
}

pub(super) fn with_label(notice: &str, label: &str) -> String {
    format!("{notice}\n현재 단계: {label}")
}

pub(super) fn unavailable_label() -> &'static str {
    "Stage 확인 불가"
}

pub(super) fn state_label(state: CycleState) -> String {
    if let Some(stage) = state.current_stage() {
        let phase = match state.view() {
            CycleStateView::Waiting { .. } => " · 대기",
            CycleStateView::Blocked(_) => " · 차단",
            CycleStateView::InterruptHandoffPending(_) => " · 중단 인계",
            _ => "",
        };
        format!(
            "Stage {} ({}){phase}",
            stage.number(),
            stage_work_name(stage)
        )
    } else {
        match state.view() {
            CycleStateView::FinalClose => "싸이클 종료 · 연결 해제 대기".into(),
            CycleStateView::InterruptedHandoffComplete => "중단 인계 완료".into(),
            _ => unavailable_label().into(),
        }
    }
}
