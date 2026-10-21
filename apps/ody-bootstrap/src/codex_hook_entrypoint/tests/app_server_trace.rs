use super::*;
use serde_json::{Value, json};
use ody_application::ports::raw_evidence_reader::RawEvidenceReader;
use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;

fn hook(
    fixture: &WaitingRecoveryFixture,
    input: Value,
    reader: &mut impl FnMut(&str, &str) -> super::super::EntryResult<Vec<Value>>,
) -> Value {
    let bytes = serde_json::to_vec(&input).unwrap();
    let mut output = Vec::new();
    with_test_hook_executable(&fixture.executable, || {
        super::super::run_with_activity_reader(
            &[
                "handle-project".into(),
                "--repo-root".into(),
                fixture.bootstrap_root.to_str().unwrap().into(),
                "--installation-id".into(),
                fixture.installation_id.clone(),
            ],
            &mut bytes.as_slice(),
            &mut output,
            reader,
        )
    })
    .unwrap();
    if output.is_empty() { json!({}) } else { serde_json::from_slice(&output).unwrap() }
}

fn tool(turn: &str) -> Value {
    json!({"session_id":"session-old","turn_id":turn,
        "hook_event_name":"PreToolUse","tool_name":"Bash","tool_use_id":"observed-read",
        "tool_input":{"command":"rg source README.md"}})
}

fn items() -> Vec<Value> {
    vec![
        json!({"type":"agentMessage","id":"progress","phase":"commentary","text":"확인 중입니다."}),
        json!({"type":"webSearch","id":"search","query":"Codex hooks",
            "action":{"type":"search","queries":["Codex hooks"]},
            "results":[{"url":"https://learn.chatgpt.com/docs/hooks","text":"actual result"}]}),
        json!({"type":"agentMessage","id":"answer","text":"phase was not supplied"}),
        json!({"type":"reasoning","id":"private","encrypted_content":"opaque-must-not-be-stored"}),
    ]
}

#[test]
fn case1_app_server_non_wait_pre_and_permission_preserve_items_without_a_post() {
    for event in ["PreToolUse", "PermissionRequest"] {
        let directory = TestDirectory::new();
        let fixture = seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
        let before = c21_f_bytes(&fixture);
        let mut input = tool("turn-stage4-owner");
        input["hook_event_name"] = json!(event);
        input.as_object_mut().unwrap().remove("tool_response");
        let mut reads = 0;
        hook(&fixture, input, &mut |thread, turn| {
            reads += 1;
            assert_eq!((thread, turn), ("session-old", "turn-stage4-owner"));
            Ok(items())
        });
        assert_eq!(reads, 1, "{event} may have no later Post/Stop in this turn");
        let rows = SqliteRawEvidenceReader::open_read_only(fixture.bootstrap_root.join(".xavi/development_trace.sqlite3"))
            .unwrap().list_cycle("cycle-1").unwrap();
        assert_eq!(rows.iter().filter(|row| row.event_id.starts_with("codex-item-")).count(), 3);
        assert_eq!(c21_f_bytes(&fixture), before);
    }
}

#[test]
fn case1_app_server_652_wait_boundaries_defer_queries_without_losing_raw_or_items() {
    let directory = TestDirectory::new();
    let fixture = seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let before = c21_f_bytes(&fixture);
    let mut no_query = |_: &str, _: &str| -> super::super::EntryResult<Vec<Value>> {
        panic!("supplementary reader must not be invoked on the unchanged-wait path")
    };
    for call in 0..326 {
        for event in ["PreToolUse", "PostToolUse"] {
            let input = json!({"session_id":"session-old", "turn_id":"turn-stage4-owner",
                "hook_event_name":event, "tool_name":"collaboration.wait_agent", "tool_use_id":format!("wait-{call}"),
                "tool_input":{"timeout_ms":60_000}, "tool_response":{"timed_out":true, "message":"Wait timed out."}});
            hook(&fixture, input, &mut no_query);
        }
    }
    let rows = || SqliteRawEvidenceReader::open_read_only(fixture.bootstrap_root.join(".xavi/development_trace.sqlite3"))
        .unwrap().list_cycle("cycle-1").unwrap();
    let recorded = rows();
    assert_eq!(recorded.iter().filter(|r| matches!(r.kind_raw.as_str(), "PreToolUse" | "PostToolUse")
        && r.body.contains("collaboration.wait_agent")).count(), 652);
    assert!(!recorded.iter().any(|r| r.event_id.starts_with("codex-item-")));
    // The next real event retrieves the full original turn, including commentary/web
    // produced before the wait, with the existing exact-scope/version rules.
    let notification = json!({"session_id":"session-old", "turn_id":"turn-stage4-owner",
        "hook_event_name":"PostToolUse", "tool_name":"collaboration.wait_agent", "tool_use_id":"wait-arrived",
        "tool_input":{"timeout_ms":3_600_000}, "tool_response":{"timed_out":false,"message":"Wait completed."}});
    let mut reads = 0;
    hook(&fixture, notification, &mut |thread, turn| {
        reads += 1;
        assert_eq!((thread, turn), ("session-old", "turn-stage4-owner"));
        Ok(items())
    });
    assert_eq!(reads, 1);
    assert_eq!(rows().iter().filter(|r| r.event_id.starts_with("codex-item-")).count(), 3);
    assert_eq!(c21_f_bytes(&fixture), before);
}

#[test]
fn case6_app_server_trace_excludes_same_turn_prefix_before_admission() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let (records, _) = c18_snapshot(&fixture.canonical);
    let (_, first) = records
        .iter()
        .enumerate()
        .find(|(position, record)| {
            super::super::stored_source_is_root_control_turn(&records, *position)
                && record.source().runtime().runtime_session_ref().value() == Some("session-old")
        })
        .unwrap();
    let start = CodexHookInput::read_stored(first.source().payload()).unwrap();
    let turn = first.source().runtime().runtime_turn_ref().value().unwrap();
    let admission = json!({"type":"userMessage","id":"cycle-admission",
        "content":[{"type":"text","text":start.user_prompt().unwrap().prompt()}]});
    let mut snapshot = vec![
        json!({"type":"agentMessage","id":"ordinary-prefix","text":"outside-cycle prefix"}),
        json!({"type":"webSearch","id":"ordinary-search","query":"outside-cycle query"}),
        admission.clone(),
    ];
    snapshot.extend(items());
    let before = c21_f_bytes(&fixture);
    let input = tool(turn);
    hook(&fixture, input.clone(), &mut |_, _| Ok(snapshot.clone()));
    let path = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
    let read_rows = || {
        SqliteRawEvidenceReader::open_read_only(&path)
            .unwrap()
            .list_cycle("cycle-1")
            .unwrap()
            .into_iter()
            .filter(|row| row.event_id.starts_with("codex-item-"))
            .collect::<Vec<_>>()
    };
    let rows = read_rows();
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|row| !row.body.contains("outside-cycle")));
    let missing = hook(&fixture, input.clone(), &mut |_, _| Ok(items()));
    assert!(missing["systemMessage"].as_str().unwrap().contains("Codex 상태에 정확한 싸이클 실행 승인 메시지가 없습니다"));
    snapshot.push(admission);
    let ambiguous = hook(&fixture, input, &mut |_, _| Ok(snapshot.clone()));
    assert!(ambiguous["systemMessage"].as_str().unwrap().contains("Codex 상태의 싸이클 실행 승인 메시지가 모호합니다"));
    assert_eq!(read_rows(), rows);
    assert_eq!(c21_f_bytes(&fixture), before);
}

#[test]
fn case6_app_server_trace_preserves_versions_and_late_authority() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let canonical = c21_f_bytes(&fixture);
    let path = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
    let read_rows = || {
        SqliteRawEvidenceReader::open_read_only(&path)
            .unwrap()
            .list_cycle("cycle-1")
            .unwrap()
            .into_iter()
            .filter(|row| row.event_id.starts_with("codex-item-"))
            .collect::<Vec<_>>()
    };
    let mut reader = |thread: &str, turn: &str| {
        assert_eq!(thread, "session-old");
        assert_eq!(turn, "new-formal-turn");
        Ok(items())
    };
    let input = tool("new-formal-turn");
    let response = hook(&fixture, input.clone(), &mut reader);
    assert!(response["hookSpecificOutput"].is_null(), "observation must not grant authority: {response}");
    let first = read_rows();
    assert_eq!(first.len(), 3);
    assert!(first.iter().all(|row| row.role_name.as_deref() == Some("Unconfirmed")));
    assert!(first.iter().all(|row| !row.body.contains("opaque-must-not-be-stored")));
    let search = first.iter().find(|row| row.kind_raw == "CodexWebSearch").unwrap();
    assert!(search.body.contains("actual result"));
    let metadata: Value = serde_json::from_str(&search.metadata_json_raw).unwrap();
    assert_eq!(metadata["thread_id"], "session-old");
    assert_eq!(metadata["turn_id"], "new-formal-turn");
    assert!(metadata["authority_source_id"].is_null());
    assert_eq!(metadata["actor_status"], "scope_only");
    hook(&fixture, input.clone(), &mut reader);
    assert_eq!(read_rows(), first);
    assert_eq!(c21_f_bytes(&fixture), canonical);

    let mut no_prompt_read = |_: &str, _: &str| -> super::super::EntryResult<Vec<Value>> {
        panic!("prompt admission must not query an unmaterialized turn")
    };
    hook(
        &fixture,
        json!({"session_id":"session-old","turn_id":"new-formal-turn",
        "hook_event_name":"UserPromptSubmit","prompt":"진행 상황을 설명해줘"}),
        &mut no_prompt_read,
    );
    let attached = c21_f_bytes(&fixture);
    hook(&fixture, input.clone(), &mut reader);
    assert_eq!(read_rows(), first, "late authority must retain original observation provenance");

    let mut updated = items();
    updated[1]["results"][0]["text"] = json!("completed search result");
    let mut updated_reader = |_: &str, _: &str| Ok(updated.clone());
    hook(&fixture, input.clone(), &mut updated_reader);
    hook(&fixture, input, &mut updated_reader);
    let revised = read_rows();
    assert_eq!(revised.len(), 4, "only the changed observation adds a version");
    assert_eq!(&revised[..3], first.as_slice());
    assert_eq!(c21_f_bytes(&fixture), attached);
}

#[test]
fn case8_app_server_trace_selects_child_thread_and_observes_new_sessions() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let (records, state) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::RuntimeBound(bound) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else {
        panic!("bound child")
    };
    let before = c21_f_bytes(&fixture);
    let mut child = tool(bound.child_runtime_turn_id());
    child["agent_id"] = json!(bound.runtime_agent_id());
    let mut reads = 0;
    let mut reader = |thread: &str, turn: &str| {
        reads += 1;
        assert_eq!(thread, bound.runtime_agent_id());
        assert_ne!(thread, "session-old");
        assert_eq!(turn, bound.child_runtime_turn_id());
        Ok(items())
    };
    hook(&fixture, child, &mut reader);
    assert_eq!(reads, 1);
    let path = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
    let mut reads = 0;
    let mut reader = |thread: &str, turn: &str| {
        reads += 1;
        assert_eq!(thread, "outside-session");
        assert_eq!(turn, "turn-stage4-owner");
        Ok(items())
    };
    for event in ["PreToolUse", "PostToolUse", "Stop", "Interrupt", "PreCompact", "PostCompact"] {
        let mut outside = tool("turn-stage4-owner");
        outside["session_id"] = json!("outside-session");
        outside["hook_event_name"] = json!(event);
        outside["tool_response"] = json!({"exit_code":0});
        outside["stop_hook_active"] = json!(false);
        outside["last_assistant_message"] = json!("received answer");
        outside["trigger"] = json!("auto");
        hook(&fixture, outside, &mut reader);
    }
    assert_eq!(reads, 6, "non-wait Pre preserves its original collection boundary");
    let rows =
        SqliteRawEvidenceReader::open_read_only(path).unwrap().list_cycle("cycle-1").unwrap();
    let scoped = rows
        .iter()
        .filter(|row| {
            row.event_id.starts_with("codex-item-")
                && row.role_name.as_deref() == Some("Unconfirmed")
        })
        .collect::<Vec<_>>();
    assert_eq!(scoped.len(), 3, "repeated snapshots do not duplicate received items");
    for row in scoped {
        let metadata: Value = serde_json::from_str(&row.metadata_json_raw).unwrap();
        assert_eq!(metadata["thread_id"], "outside-session");
        assert_eq!(metadata["actor_status"], "scope_only");
        assert!(metadata["authority_source_id"].is_null());
    }
    assert_eq!(c21_f_bytes(&fixture), before);
}

#[test]
fn case6_app_server_trace_retains_early_child_without_granting_authority() {
    let directory = TestDirectory::new();
    let phase = Stage4RecoveryPhase::DispatchPreObserved;
    let fixture = seed_stage4_recovery_fixture(&directory.0, phase, None);
    let start: Value =
        serde_json::from_slice(&c18_subagent_raw(phase, "SubagentStart", None)).unwrap();
    let before = c21_f_bytes(&fixture);
    let mut child = tool(start["turn_id"].as_str().unwrap());
    child["agent_id"] = start["agent_id"].clone();
    let missing =
        hook(&fixture, child.clone(), &mut |_, _| panic!("unknown child must not be queried"));
    assert!(missing["systemMessage"].as_str().unwrap().contains("하위 담당 활동에 수신된 Start 또는 검증된 하위 스레드 연결이 없습니다"));
    activity_trace::c13_hook(&fixture, start.clone());
    let mut reads = 0;
    hook(&fixture, child.clone(), &mut |thread, turn| {
        reads += 1;
        assert_eq!(thread, start["agent_id"].as_str().unwrap());
        assert_eq!(turn, start["turn_id"].as_str().unwrap());
        Ok(items())
    });
    assert_eq!(reads, 1);
    let rows = SqliteRawEvidenceReader::open_read_only(
        fixture.bootstrap_root.join(".xavi/development_trace.sqlite3"),
    )
    .unwrap()
    .list_cycle("cycle-1")
    .unwrap();
    let observed: Vec<_> =
        rows.iter().filter(|row| row.event_id.starts_with("codex-item-")).collect();
    assert_eq!(observed.len(), 3);
    assert!(observed.iter().all(|row| row.role_name.as_deref() == Some("Unconfirmed")));
    child["tool_input"]["command"] = json!("cargo test");
    child["hook_event_name"] = json!("PreToolUse");
    let denied = hook(&fixture, child, &mut |_, _| Ok(items()));
    assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny");
    assert_eq!(c21_f_bytes(&fixture), before);
}

#[test]
fn case6_app_server_trace_failure_preserves_decisions_and_stop_collection() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let before = c21_f_bytes(&fixture);
    let mut failure = |_: &str, _: &str| -> super::super::EntryResult<Vec<Value>> {
        Err("host disconnected".into())
    };
    let mut denied = tool("turn-stage4-owner");
    denied["tool_input"]["command"] = json!("cargo test");
    denied["hook_event_name"] = json!("PreToolUse");
    let response = hook(&fixture, denied, &mut failure);
    assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(response["systemMessage"].as_str().unwrap().contains("host disconnected"));
    let mut post = tool("turn-stage4-owner");
    post["hook_event_name"] = json!("PostToolUse");
    post["tool_response"] = json!({"exit_code":1,"stderr":"original tool failure"});
    let response = hook(&fixture, post, &mut failure);
    assert!(
        response["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("원래 도구 결과")
    );
    assert!(response["hookSpecificOutput"].get("permissionDecision").is_none());
    let stop = json!({"session_id":"session-old","turn_id":"turn-stage4-owner",
        "hook_event_name":"Stop","stop_hook_active":false,"last_assistant_message":"final answer"});
    let mut reads = 0;
    hook(&fixture, stop, &mut |_, _| {
        reads += 1;
        Ok(items())
    });
    assert_eq!(reads, 1, "web-only turns must be collected at Stop");
    let rows = SqliteRawEvidenceReader::open_read_only(
        fixture.bootstrap_root.join(".xavi/development_trace.sqlite3"),
    )
    .unwrap()
    .list_cycle("cycle-1")
    .unwrap();
    assert!(rows.iter().any(|row| row.kind_raw == "Stop" && row.body.contains("final answer")));
    assert_eq!(rows.iter().filter(|row| row.event_id.starts_with("codex-item-")).count(), 3);
    assert_eq!(c21_f_bytes(&fixture), before);
}
