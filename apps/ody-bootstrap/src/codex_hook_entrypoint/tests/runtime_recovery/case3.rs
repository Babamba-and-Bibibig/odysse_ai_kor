use super::*;
use crate::codex_hook_entrypoint::recover_returns;
use ody_project_system::codex_app_server::WorkerTurnObservation;
use ody_project_system::codex_hook::BashAdmissionStore;

pub(super) fn wait_event(message: &str, call: &str) -> Value {
    json!({"session_id":"session-old", "turn_id":"turn-stage4-owner",
        "hook_event_name":"PostToolUse", "tool_name":"collaboration.wait_agent",
        "tool_use_id":call, "tool_input":{"timeout_ms":3_600_000},
        "tool_response":{"timed_out":message == "Wait timed out.", "message":message}})
}

pub(super) fn next_wait(fixture: &WaitingRecoveryFixture, timeout: Value, call: &str) -> Value {
    let mut input = wait_event("Wait completed.", call);
    input["hook_event_name"] = json!("PreToolUse");
    input.as_object_mut().unwrap().remove("tool_response");
    input["tool_input"]["timeout_ms"] = timeout;
    c13_hook(fixture, input)
}

#[test]
fn case3_user_input_and_notification_recover_interruption_before_another_wait() {
    for message in ["Wait interrupted by new input.", "Wait completed."] {
        let directory = TestDirectory::new();
        let (fixture, sessions, _) = case7::incomplete(&directory);
        let before = c18_snapshot(&fixture.canonical);
        let input =
            CodexHookInput::parse(wait_event(message, "interrupted-wait").to_string()).unwrap();
        let observe = |agent: &str, parent: &str, turn: &str| {
            case7::observe(agent, parent, turn)
                .map(|value| value.map(WorkerTurnObservation::Interrupted))
        };
        let response = recover_returns::after_wait_with_observer(
            &input,
            &fixture.canonical,
            &c18_root(&fixture),
            || Ok(sessions.clone()),
            &observe,
        )
        .unwrap()
        .unwrap();
        assert!(format!("{response:?}").contains("담당 turn 중단을 기록"));
        let after = c18_snapshot(&fixture.canonical);
        assert_eq!(after.1, before.1);
        assert_eq!(&after.0[..before.0.len()], before.0.as_slice());
        let contract = NextOperationService::new(
            CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
        )
        .inspect("cycle-1")
        .unwrap();
        assert!(contract.runtime_recovery_context().unwrap().interruption_record_id.is_some());
        recover_returns::after_wait_with_observer(
            &input,
            &fixture.canonical,
            &c18_root(&fixture),
            || panic!("duplicate event must reuse its inspection"),
            &|_, _, _| panic!("duplicate event must not query host"),
        )
        .unwrap();
        assert_eq!(c18_snapshot(&fixture.canonical), after);
        for (index, timeout) in
            [json!(60_000), json!(3_600_000), json!(7_200_000), json!("invalid")]
                .into_iter()
                .enumerate()
        {
            let denied = next_wait(&fixture, timeout, &format!("next-{index}"));
            assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny", "{denied}");
        }
        let mut dialogue = wait_event(message, "question");
        dialogue["hook_event_name"] = json!("PreToolUse");
        dialogue["tool_name"] = json!("request_user_input_async");
        let allowed = c13_hook(&fixture, dialogue);
        assert_ne!(allowed["hookSpecificOutput"]["permissionDecision"], "deny", "{allowed}");
        assert_eq!(c18_snapshot(&fixture.canonical), after);
    }
}

#[test]
fn case3_observed_running_and_approval_wait_remain_distinct_from_unknown_and_errors() {
    for status in ["running", "approval", "unknown", "error"] {
        let directory = TestDirectory::new();
        let (fixture, sessions, _) = case7::incomplete(&directory);
        let before = c18_snapshot(&fixture.canonical);
        let input =
            CodexHookInput::parse(wait_event("Wait completed.", status).to_string()).unwrap();
        let status_owned = status.to_owned();
        let observe = move |agent: &str, parent: &str, turn: &str| {
            assert_eq!((agent, parent, turn), (CHILD, "session-old", CHILD_TURN));
            match status_owned.as_str() {
                "running" => Ok(Some(WorkerTurnObservation::Running)),
                "approval" => case7::waiting_for_approval(agent, parent, turn),
                "unknown" => Ok(None),
                _ => Err("host read unavailable".into()),
            }
        };
        let response = recover_returns::after_wait_with_observer(
            &input,
            &fixture.canonical,
            &c18_root(&fixture),
            || Ok(sessions.clone()),
            &observe,
        )
        .unwrap()
        .unwrap();
        assert_eq!(c18_snapshot(&fixture.canonical), before);
        assert_eq!(format!("{response:?}").contains("waitingOnApproval"), status == "approval");
        for (index, timeout) in
            [json!(60_000), json!(3_600_000), json!("invalid")].into_iter().enumerate()
        {
            let output = next_wait(&fixture, timeout, &format!("check-{index}"));
            assert_eq!(
                output["hookSpecificOutput"]["permissionDecision"] == "deny",
                matches!(status, "unknown" | "error"),
                "{status}: {output}"
            );
        }
        // An actual later observation may clear uncertainty; a timeout may not.
        let timeout =
            CodexHookInput::parse(wait_event("Wait timed out.", "timeout").to_string()).unwrap();
        assert!(
            recover_returns::after_wait_with_observer(
                &timeout,
                &fixture.canonical,
                &c18_root(&fixture),
                || panic!("timeout must not read native state"),
                &|_, _, _| panic!("timeout must not query host")
            )
            .unwrap()
            .is_none()
        );
        let later = CodexHookInput::parse(
            wait_event("Wait interrupted by new input.", "later").to_string(),
        )
        .unwrap();
        recover_returns::after_wait_with_observer(
            &later,
            &fixture.canonical,
            &c18_root(&fixture),
            || Ok(sessions.clone()),
            &|_, _, _| Ok(Some(WorkerTurnObservation::Running)),
        )
        .unwrap();
        assert_ne!(
            next_wait(&fixture, json!(3_600_000), "after-observation")["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );
        assert_eq!(c18_snapshot(&fixture.canonical), before);
    }
}

#[test]
fn case3_actual_new_prompt_connects_recovery_and_old_turn_cannot_overwrite_it() {
    let directory = TestDirectory::new();
    let (fixture, sessions, _) = case7::incomplete(&directory);
    let prompt = json!({"session_id":"session-old", "turn_id":"new-user-turn",
        "hook_event_name":"UserPromptSubmit", "prompt":"담당자가 중단됐는지 확인해"});
    // The real user caller attempts recovery even when this synthetic worker is
    // absent from the installed native sessions directory.
    let output = c13_hook(&fixture, prompt.clone());
    assert!(output.to_string().contains("반환 원문 복구 실패"), "{output}");
    let input = CodexHookInput::parse(prompt.to_string()).unwrap();
    // An explicit recovery may acquire evidence unavailable during the prompt;
    // replaying the same prompt is not another inspection event.
    recover_returns::inspect_with_observer(
        &fixture.canonical,
        &c18_root(&fixture),
        true,
        &sessions,
        Some(&|agent, parent, turn| {
            case7::observe(agent, parent, turn)
                .map(|value| value.map(WorkerTurnObservation::Interrupted))
        }),
    )
    .unwrap();
    recover_returns::after_event(
        &input,
        &fixture.canonical,
        &c18_root(&fixture),
        || panic!("same user prompt must not inspect twice"),
        &|_, _, _| panic!("duplicate prompt"),
    )
    .unwrap();
    let after = c18_snapshot(&fixture.canonical);
    let old = CodexHookInput::parse(
        wait_event("Wait interrupted by new input.", "late-old-post").to_string(),
    )
    .unwrap();
    assert!(
        recover_returns::after_wait_with_observer(
            &old,
            &fixture.canonical,
            &c18_root(&fixture),
            || panic!("superseded root must not inspect"),
            &|_, _, _| panic!("must not observe")
        )
        .unwrap()
        .is_none()
    );
    assert_eq!(c18_snapshot(&fixture.canonical), after);
}

#[test]
fn case3_completion_is_consumed_before_host_state_and_requires_return_review() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchPostObserved, None);
    let (sessions, _, final_text) =
        native_fixture(&fixture, Stage4RecoveryPhase::DispatchPostObserved);
    let input = CodexHookInput::parse(
        wait_event("Wait interrupted by new input.", "completed").to_string(),
    )
    .unwrap();
    recover_returns::after_wait_with_observer(
        &input,
        &fixture.canonical,
        &c18_root(&fixture),
        || Ok(sessions),
        &|_, _, _| panic!("actual completion precedes host status"),
    )
    .unwrap();
    let (records, state) = c18_snapshot(&fixture.canonical);
    assert!(matches!(
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap(),
        DurableDelegatedLifecycleView::ResultReceivedUnjudged(_)
    ));
    assert!(records.iter().any(|row| row.source().kind() == CanonicalSourceKind::AgentReturn
        && row.source().payload() == final_text.as_bytes()));
    let denied = next_wait(&fixture, json!(3_600_000), "after-completion");
    assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny", "{denied}");
}

#[test]
fn case3_state_read_failure_denies_wait_but_keeps_user_dialogue_available() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let before = c18_snapshot(&fixture.canonical);
    let path = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
    if path.exists() {
        fs::rename(&path, path.with_extension("saved")).unwrap();
    }
    fs::create_dir(&path).unwrap();
    for tool in ["collaboration.wait_agent", "request_user_input_async"] {
        let mut raw = wait_event("Wait completed.", tool);
        raw["hook_event_name"] = json!("PreToolUse");
        raw["tool_name"] = json!(tool);
        raw.as_object_mut().unwrap().remove("tool_response");
        let input = CodexHookInput::parse(raw.to_string()).unwrap();
        let response = crate::codex_hook_entrypoint::product_effect::root_case_or_dialogue(
            &input,
            &fixture.bootstrap_root,
            &fixture.project_root,
            "cycle-1",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            matches!(response, CodexHookResponse::DenyPreTool { .. }),
            tool == "collaboration.wait_agent",
            "{response:?}"
        );
    }
    assert_eq!(c18_snapshot(&fixture.canonical), before);
}

#[test]
fn case3_delayed_prompt_attachment_recovers_at_post_without_replacing_the_post() {
    let directory = TestDirectory::new();
    let (fixture, _, _) = case7::incomplete(&directory);
    let before = c18_snapshot(&fixture.canonical);
    let store = BashAdmissionStore::new(&fixture.bootstrap_root, "cycle-1").unwrap();
    let lock = store.try_cycle_control_lock().unwrap();
    let output = c13_hook(
        &fixture,
        json!({"session_id":"session-old", "turn_id":"delayed-user-turn",
        "hook_event_name":"UserPromptSubmit", "prompt":"현재 담당 상태를 확인해"}),
    );
    assert!(output.to_string().contains("보류"), "{output}");
    assert_eq!(c18_snapshot(&fixture.canonical), before);
    drop(lock);
    let response = crate::codex_hook_entrypoint::user_continuation::after_post(
        CodexHookResponse::Continue,
        &fixture.canonical,
        &c18_root(&fixture),
        &fixture.installation_id,
        "session-old",
    );
    assert!(matches!(response.control_response(), CodexHookResponse::Continue));
    assert!(format!("{response:?}").contains("반환 원문 복구 실패"), "{response:?}");
    let after = c18_snapshot(&fixture.canonical);
    assert_eq!(after.0.len(), before.0.len() + 1);
    assert_eq!(&after.0[..before.0.len()], before.0.as_slice());
    let replay = crate::codex_hook_entrypoint::user_continuation::after_post(
        CodexHookResponse::Continue,
        &fixture.canonical,
        &c18_root(&fixture),
        &fixture.installation_id,
        "session-old",
    );
    assert!(matches!(replay, CodexHookResponse::Continue));
    let mut wait = wait_event("Wait completed.", "after-delayed-prompt");
    wait["turn_id"] = json!("delayed-user-turn");
    wait["hook_event_name"] = json!("PreToolUse");
    let denied = c13_hook(&fixture, wait);
    assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny", "{denied}");
}
