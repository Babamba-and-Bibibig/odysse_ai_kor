//! Human-only stage labels; never an additional model message or execution authority.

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
            return for_cycle(&RootContext {
                bootstrap_root: path_text(root.as_path(), "BootstrapRoot")?,
                project_root: context.project_root().ok_or("알림에 ProjectRoot가 없습니다")?,
                cycle_id: context.cycle_id(), logical_id: context.root_logical_agent_id(),
            }, snapshot.records(), snapshot.state());
        }
    };
    Ok(NoticeState { label: label.into(), closeout: None })
}

#[cfg(test)]
pub(super) fn encode(
    args: &[String],
    input: &CodexHookInput,
    response: &CodexHookResponse,
    display: Option<&EntryResult<NoticeState>>,
) -> EntryResult<Vec<u8>> {
    encode_in_phase(args, input, response, display, &mut HookReadPhase::default())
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

pub(super) fn with_label(notice: &str, label: &str) -> String {
    format!("{notice}\n현재 단계: {label}")
}

pub(super) fn state_label(state: CycleState) -> String {
    if let Some(attempt) = state.attempt() {
        let stage = match state.view() {
            CycleStateView::Waiting {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
                ..
            } => CanonicalStage::UserApproval,
            _ => attempt.stage(),
        };
        let phase = match state.view() {
            CycleStateView::Waiting { .. } => " · 대기",
            CycleStateView::Blocked(_) => " · 차단",
            CycleStateView::InterruptHandoffPending(_) => " · 중단 인계",
            _ => "",
        };
        format!(
            "Stage {}/10 · {} · 단계 실행 순번 {}{phase}",
            stage.number(),
            stage_work_name(stage),
            attempt.sequence()
        )
    } else {
        match state.view() {
            CycleStateView::FinalClose => "싸이클 종료 · 연결 해제 대기".into(),
            CycleStateView::InterruptedHandoffComplete => "중단 인계 완료".into(),
            _ => "Stage 확인 불가".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn case20_session_start_keeps_observed_stage_and_compact_context_without_lookup() {
        let input = CodexHookInput::parse(
            br#"{"session_id":"session","hook_event_name":"SessionStart","source":"compact"}"#
                .to_vec(),
        )
        .unwrap();
        let response =
            CodexHookResponse::AddSessionStartContext { context: "exact memory context".into() }
                .with_notice(with_label("startup observed Stage 4", "Stage 4/10 · 구체 계획"));
        let expected = response.encode(&input).unwrap();
        // Empty args could not resolve installation state; startup needs no second lookup.
        assert_eq!(encode(&[], &input, &response, None).unwrap(), expected);
    }

    #[test]
    fn case20_stage_notice_preserves_control_and_suppression_without_extra_reads() {
        let raw = br#"{"continue":true}"#.to_vec();
        assert_eq!(
            decorate(raw.clone(), || panic!("silent hooks must not query state")).unwrap(),
            raw
        );
        let value = json!({"systemMessage":"[Ody] original failure",
            "hookSpecificOutput":{"permissionDecision":"deny","permissionDecisionReason":"exact reason"},
            "additionalContext":"exact machine context"});
        for (label, expected) in [
            (Ok("Stage 8/10 · 검사".to_owned()), "Stage 8/10"),
            (Ok("일반 모드".to_owned()), "일반 모드"),
            (Err("read failed".into()), "Stage 확인 불가: read failed"),
        ] {
            let decorated = decorate(serde_json::to_vec(&value).unwrap(), || label).unwrap();
            let got: Value = serde_json::from_slice(&decorated).unwrap();
            assert_eq!(got["hookSpecificOutput"], value["hookSpecificOutput"]);
            assert_eq!(got["additionalContext"], value["additionalContext"]);
            assert!(
                got["systemMessage"]
                    .as_str()
                    .unwrap()
                    .starts_with("[Ody] original failure\n현재 단계: ")
            );
            assert!(got["systemMessage"].as_str().unwrap().contains(expected));
        }
    }

    #[test]
    fn case20_stage_notice_maps_every_canonical_stage() {
        use ody_domain::canonical_cycle::NextDecision;
        for (index, stage) in CanonicalStage::ALL.into_iter().enumerate() {
            assert_eq!(stage.number() as usize, index + 1);
            assert!(!stage_work_name(stage).is_empty());
            assert_ne!(stage_work_name(stage), "오케스트라");
        }
        assert!(state_label(CycleState::start()).starts_with("Stage 1/10 · 요청 접수"));
        let advance = |state: CycleState, kind, next| {
            state.apply_judgment(kind, "display fixture", next).unwrap().next_state()
        };
        let state = advance(
            CycleState::start(),
            JudgmentKind::RequestAccepted,
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        );
        assert!(state_label(state).starts_with("Stage 2/10"));
        let waiting = advance(
            state,
            JudgmentKind::PlanReadyForApproval,
            NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            },
        );
        assert!(state_label(waiting).starts_with("Stage 3/10 · 계획 승인"));
        assert!(state_label(waiting).ends_with("대기"));
        let mut state = waiting.resume_wait(WaitReason::UserApproval).unwrap();
        for (kind, stage) in [
            (JudgmentKind::Approved, CanonicalStage::ImplementationPlanning),
            (JudgmentKind::AcceptedForCodegen, CanonicalStage::Implementation),
            (JudgmentKind::AcceptedForReview, CanonicalStage::Review),
            (JudgmentKind::AcceptedFixList, CanonicalStage::Correction),
            (JudgmentKind::AcceptedForTest, CanonicalStage::Verification),
            (JudgmentKind::VerificationCorrectionRequired, CanonicalStage::Correction),
            (JudgmentKind::AcceptedForTest, CanonicalStage::Verification),
            (JudgmentKind::AcceptedForReport, CanonicalStage::ReportClose),
        ] {
            state = advance(state, kind, NextDecision::Enter(stage));
            assert!(state_label(state).starts_with(&format!("Stage {}/10", stage.number())));
        }
        state = advance(
            state,
            JudgmentKind::AcceptedForCloseOperations,
            NextDecision::ContinueReportClose,
        );
        state = advance(
            state,
            JudgmentKind::Stage9Complete,
            NextDecision::Enter(CanonicalStage::FinalReport),
        );
        assert!(state_label(state).starts_with("Stage 10/10 · 최종 전달"));
        state = advance(state, JudgmentKind::FinalCloseReady, NextDecision::FinalClose);
        assert_eq!(state_label(state), "싸이클 종료 · 연결 해제 대기");
    }
}
