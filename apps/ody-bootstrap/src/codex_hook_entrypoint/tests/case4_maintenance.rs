use super::activity_trace::c13_hook;
use super::*;
use serde_json::json;

#[test]
fn case4_report_root_reads_prior_declared_evidence_without_execution_authority() {
    let directory = TestDirectory::new();
    let fixture = seed_c21_report_close_fixture(&directory.0);
    let before = c18_snapshot(&fixture.canonical);
    assert_eq!(before.1.attempt().unwrap().stage(), CanonicalStage::ReportClose);
    let files = DelegatedLifecycleService::verification_evidence_read_files(&before.0).unwrap();
    assert_eq!(files.len(), 2);
    for file in &files {
        fs::create_dir_all(fixture.bootstrap_root.join(file).parent().unwrap()).unwrap();
        fs::write(fixture.bootstrap_root.join(file), "retained result").unwrap();
    }
    for (session, turn, agent, allowed) in [
        ("session-old", "turn-stage4-owner", None, true),
        ("session-old", "casual-turn", None, false),
        ("other-session", "turn-stage4-owner", None, false),
        (
            "session-old",
            "turn-c21-report-close-child-8",
            Some("019f8575-4b98-74a3-a569-8a2d8f89b208"),
            false,
        ),
    ] {
        for file in &files {
            let command = format!(
                "cd -- '{}' && cat '{}' | python3 -c 'import sys; print(sys.stdin.read())'",
                fixture.project_root.display(),
                fixture.bootstrap_root.join(file).display()
            );
            let event = json!({"session_id":session,"turn_id":turn,"agent_id":agent,
                "hook_event_name":"PreToolUse","cwd":fixture.bootstrap_root,"tool_name":"Bash",
                "tool_use_id":format!("read-{session}-{turn}-{file}"),"tool_input":{"command":command}});
            let response = c13_hook(&fixture, event);
            assert_eq!(
                response["hookSpecificOutput"]["permissionDecision"] != "deny",
                allowed,
                "{response}"
            );
        }
    }
    for command in [
        format!("echo changed > '{}'", fixture.bootstrap_root.join(&files[0]).display()),
        "cargo test".to_owned(),
    ] {
        let response = c13_hook(
            &fixture,
            json!({"session_id":"session-old","turn_id":"turn-stage4-owner",
            "hook_event_name":"PreToolUse","cwd":fixture.project_root,"tool_name":"Bash",
            "tool_use_id":command,"tool_input":{"command":command}}),
        );
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    }
    assert_eq!(c18_snapshot(&fixture.canonical), before);
}

#[test]
fn case4_terminal_memory_accepts_only_the_current_root_in_a_new_turn() {
    let directory = TestDirectory::new();
    let fixture = seed_c21_f_final_close_fixture(&directory.0, "case4-memory", &"7a".repeat(32));
    let before = c18_snapshot(&fixture.hook.canonical);
    let runtime = before.0.last().unwrap().source().runtime();
    let session = runtime.runtime_session_ref().value().unwrap();
    let final_turn = runtime.runtime_turn_ref().value().unwrap();
    let notes = json!({"title":"Case4","summary":"Current completed work","tags":["case4"],
        "sections":{"objective":"Keep working notes","scope":"Current cycle","decisions":[],
            "changes":[],"verification":"Focused hook check","remaining":[],
            "next_action":"Wait for the user","references":[]}})
    .to_string();
    let command = encode_single_shell_command(&[
        fixture.hook.executable.to_str().unwrap().to_owned(),
        "memory".into(),
        "save".into(),
        "--repo-root".into(),
        fixture.hook.bootstrap_root.to_str().unwrap().to_owned(),
        "--session-id".into(),
        session.to_owned(),
        "--task".into(),
        "case4".into(),
        "--input-json".into(),
        notes,
    ])
    .unwrap();
    for (actor_session, turn, agent, allowed) in [
        (session, "new-terminal-conversation", None, true),
        (session, final_turn, None, false),
        (session, "new-terminal-conversation", Some("child-id"), false),
        ("other-session", "new-terminal-conversation", None, false),
    ] {
        let response = c13_hook(
            &fixture.hook,
            json!({"session_id":actor_session,"turn_id":turn,
            "agent_id":agent,"cwd":fixture.hook.bootstrap_root,"hook_event_name":"PreToolUse",
            "tool_name":"Bash","tool_use_id":format!("memory-{actor_session}-{turn}-{agent:?}"),
            "tool_input":{"command":command}}),
        );
        assert_eq!(
            response["hookSpecificOutput"]["permissionDecision"] != "deny",
            allowed,
            "session={actor_session} turn={turn} agent={agent:?}: {response}"
        );
    }
    assert_eq!(c18_snapshot(&fixture.hook.canonical), before);
}

#[test]
fn case4_notice_pairs_the_actual_call_and_decision_and_suppresses_replay() {
    let control_input = CodexHookInput::parse(json!({"session_id":"root","turn_id":"t",
        "hook_event_name":"PreToolUse","tool_name":"Bash","tool_use_id":"protected-call",
        "tool_input":{"command":"/opt/bin/ody protected-cycle judge --admission-token private-one-use-value"}}).to_string()).unwrap();
    let denied = CodexHookResponse::DenyPreTool { reason: "existing denial".to_owned() }
        .with_notice("활동 기록 실패");
    let notice = super::super::activity_trace::tool_notice(&control_input, &denied, None).unwrap();
    assert!(notice.contains("judge") && notice.contains("활동 기록 실패"));
    assert!(!notice.contains("private-one-use-value"));
    let directory = TestDirectory::new();
    let fixture = seed_stage8_bound_fixture(&directory.0);
    let event = json!({"session_id":"session-old","turn_id":"turn-stage4-owner",
        "hook_event_name":"PreToolUse","cwd":fixture.project_root,"tool_name":"Bash",
        "tool_use_id":"case4-denied-build","tool_input":{"command":"cargo test"}});
    let response = c13_hook(&fixture, event.clone());
    assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny");
    let notice = response["systemMessage"].as_str().unwrap();
    for text in [
        "오케스트라",
        "Bash",
        "cargo test",
        "case4-denied-build",
        "수신 작업 폴더:",
        "판정: 실행 전 거부",
        "WrongActor",
    ] {
        assert!(notice.contains(text), "missing {text}: {notice}");
    }
    assert!(c13_hook(&fixture, event)["systemMessage"].is_null());
    let post = c13_hook(
        &fixture,
        json!({"session_id":"session-old","turn_id":"turn-stage4-owner",
        "hook_event_name":"PostToolUse","cwd":fixture.project_root,"tool_name":"Bash",
        "tool_use_id":"case4-read-result","tool_input":{"command":"cat README.md"},
        "tool_response":{"exit_code":0,"stdout":"record"}}),
    );
    assert!(post["systemMessage"].as_str().unwrap().contains("명령 종료 코드 0"));
    let wait = c13_hook(
        &fixture,
        json!({"session_id":"session-old","turn_id":"turn-stage4-owner",
        "hook_event_name":"PostToolUse","tool_name":"collaboration.wait_agent",
        "tool_use_id":"case4-wait","tool_input":{"timeout_ms":180000},
        "tool_response":{"completed":[]}}),
    );
    assert!(wait["systemMessage"].as_str().unwrap().contains("대기 호출의 응답"));
}
