use super::*;
use serde_json::{Value, json};
use ody_application::ports::raw_evidence_reader::RawEvidenceReader;
use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;

#[test]
fn case1_unadmitted_denial_records_scope_without_authority_and_replays() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "unadmitted",
        &"a5".repeat(32),
        RecoveryFixtureState::OrchestraPlan,
    );
    let protected_paths = [
        &fixture.canonical,
        &fixture.bootstrap_root.join(".xavi/codex-hooks/receipt.json"),
        &fixture.bootstrap_root.join(".codex/hooks.json"),
    ];
    let protected_bytes = || protected_paths.map(|path| fs::read(path).unwrap());
    let before = protected_bytes();
    let history = fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    let history_before = fs::read(&history).ok();
    let installed = ProjectCodexHookManager::new(&fixture.bootstrap_root)
        .unwrap()
        .resolve_dispatch_target()
        .unwrap()
        .executable_path()
        .to_owned();
    let argv = case4_plan_argv(&fixture, &installed, b"plan submission");
    let mut event = json!({"session_id":"session-old", "turn_id":"unadmitted-turn",
        "hook_event_name":"PreToolUse", "tool_name":"Bash", "tool_use_id":"unadmitted-call",
        "tool_input":{"command":encode_single_shell_command(&argv).unwrap(), "message":"do-not-store"}});
    let path = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
    let count = || {
        if path.exists() {
            SqliteRawEvidenceReader::open_read_only(&path).unwrap().list_cycle("cycle-1").unwrap()
                .into_iter().filter(|row| row.kind_raw == "XaviPreToolDecision").collect::<Vec<_>>()
        } else {
            Vec::new()
        }
    };
    let baseline = count();
    for _ in 0..2 {
        let result = case4_run_hook(&fixture, &installed, event.clone());
        assert_eq!(result["hookSpecificOutput"]["permissionDecision"], "deny");
    }
    let rows = count();
    assert_eq!(rows.len(), baseline.len() + 1);
    let row = rows.last().unwrap();
    assert_eq!(row.role_name.as_deref(), Some("Unconfirmed"));
    assert_eq!(row.kind_raw, "XaviPreToolDecision");
    let metadata: Value = serde_json::from_str(&row.metadata_json_raw).unwrap();
    assert_eq!(metadata["actor_status"], "scope_only");
    assert!(metadata["authority_source_id"].is_null());
    assert!(metadata["logical_agent_id"].is_null());
    assert_eq!(metadata["turn_id"], "unadmitted-turn");
    assert_eq!(row.cycle_id, "cycle-1");
    assert_eq!(metadata["tool_name"], "Bash");
    assert!(!row.body.contains("do-not-store") && !row.metadata_json_raw.contains("do-not-store"));
    assert!(!row.body.contains(&encode_single_shell_command(&argv).unwrap()));
    assert_unrelated_targets_never_gain_authority(&fixture, &installed, &event, &argv, rows.len());
    fs::create_dir(path.with_extension("sqlite3-journal")).unwrap();
    event["tool_use_id"] = json!("diagnostic-write-failure");
    let denied = case4_run_hook(&fixture, &installed, event);
    assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(
        denied["hookSpecificOutput"]["permissionDecisionReason"].as_str().unwrap().contains("실행권 연결 대기")
    );
    assert!(denied["systemMessage"].as_str().unwrap().contains("활동 기록 실패"));
    assert_eq!(protected_bytes(), before);
    assert_eq!(fs::read(history).ok(), history_before);
}

fn assert_unrelated_targets_never_gain_authority(
    fixture: &WaitingRecoveryFixture,
    installed: &Path,
    event: &Value,
    argv: &[String],
    count: usize,
) {
    let mut wrong_cycle = argv.to_vec();
    let cycle = wrong_cycle.iter().position(|arg| arg == "--cycle-id").unwrap() + 1;
    wrong_cycle[cycle] = "another-cycle".to_owned();
    let mut wrong_db = argv.to_vec();
    let db = wrong_db.iter().position(|arg| arg == "--db").unwrap() + 1;
    wrong_db[db] = fixture.bootstrap_root.join("another.sqlite3").to_str().unwrap().to_owned();
    let mut status = argv.to_vec();
    status[2] = "status".to_owned();
    for (index, command) in [
        encode_single_shell_command(&wrong_cycle).unwrap(),
        encode_single_shell_command(&wrong_db).unwrap(),
        encode_single_shell_command(&status).unwrap(),
        "pwd".to_owned(),
        "echo 'unterminated".to_owned(),
    ]
    .into_iter()
    .enumerate()
    {
        let mut input = event.clone();
        input["tool_use_id"] = json!(format!("unrelated-{index}"));
        input["tool_input"]["command"] = json!(command);
        case4_run_hook(fixture, installed, input);
    }
    let rows = SqliteRawEvidenceReader::open_read_only(
        fixture.bootstrap_root.join(".xavi/development_trace.sqlite3"),
    )
    .unwrap()
    .list_cycle("cycle-1")
    .unwrap();
    let decisions = rows.iter().filter(|row| row.kind_raw == "XaviPreToolDecision").collect::<Vec<_>>();
    assert!(decisions.len() >= count);
    for row in decisions.into_iter().skip(count) {
        let metadata: Value = serde_json::from_str(&row.metadata_json_raw).unwrap();
        assert_eq!(metadata["actor_status"], "scope_only");
        assert!(metadata["authority_source_id"].is_null());
        assert!(metadata["logical_agent_id"].is_null());
        assert_eq!(row.role_name.as_deref(), Some("Unconfirmed"));
    }
}
