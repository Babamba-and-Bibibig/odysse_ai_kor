use super::*;

const INSTALLATION: &str = "1313131313131313131313131313131313131313131313131313131313131313";

#[test]
fn case13_known_session_termination_recovers_missing_history_on_actual_stop() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0, "case13-partial-end", INSTALLATION, RecoveryFixtureState::UserApproval,
    );
    let handoff = serde_json::to_vec(&serde_json::json!({
        "session_id":"session-new", "turn_id":"new-turn", "hook_event_name":"UserPromptSubmit",
        "cwd":fixture.bootstrap_root, "prompt":"continue reviewing the same task"
    })).unwrap();
    run_waiting_recovery_prompt(&fixture, &handoff);
    assert_eq!(c21_recovery_authority(&fixture).runtime_session_id(), "session-new");
    let end = serde_json::to_vec(&serde_json::json!({
        "session_id":"session-old", "turn_id":"end-turn", "hook_event_name":"UserPromptSubmit",
        "prompt":FORMAL_CYCLE_END_MARKER
    })).unwrap();
    let history = fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    let held = history.with_extension("held");
    fs::rename(&history, &held).unwrap();
    let interrupted = try_run_waiting_recovery_prompt(&fixture, &end);
    fs::rename(&held, &history).unwrap();
    assert!(interrupted.is_err());
    let (records, state) = c18_snapshot(&fixture.canonical);
    assert!(state.is_terminal());
    let canonical = fs::read(&fixture.canonical).unwrap();
    assert_eq!(c21_f_terminal_event_counts(&fixture), (0, 0));
    let question = serde_json::to_vec(&serde_json::json!({
        "session_id":"session-old", "turn_id":"later-question", "hook_event_name":"UserPromptSubmit",
        "prompt":"what remains?"
    })).unwrap();
    let notice = String::from_utf8(run_waiting_recovery_prompt(&fixture, &question)).unwrap();
    assert!(notice.contains("종료 기록은 저장되어 있으며"), "{notice}");
    assert!(notice.contains("실제 root Stop의 종료 이력 결속·자동 연결 해제"), "{notice}");
    assert!(!notice.contains("종료하려면 사용자 종료 키워드"));

    // Preserve a late return even though it can no longer be adopted by a closed attempt.
    let trace = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
    ody_application::services::raw_evidence_write_service::RawEvidenceWriteService::new(
        ody_evidence_db::development_trace::sqlite_raw_evidence_writer::SqliteRawEvidenceWriter::open(&trace).unwrap(),
    ).record(&ody_domain::raw_evidence::RawEvidenceInput {
        event_id:"case13-late-return".into(), cycle_id:"cycle-1".into(), user_turn_id:Some("late-turn".into()),
        kind:"CompletedNativeReturn".into(), role_name:"Test".into(), summary:"late completed return".into(),
        body:"{\"type\":\"event_msg\",\"payload\":{\"type\":\"task_complete\",\"last_agent_message\":\"completed after termination\"}}".into(),
        metadata_json:"{}".into(), received_at:"late-return-time".into(),
    }).unwrap();
    let retained = fs::read(&trace).unwrap();
    let root = RootContext {
        cycle_id:"cycle-1", bootstrap_root:fixture.bootstrap_root.to_str().unwrap(),
        project_root:fixture.project_root.to_str().unwrap(), logical_id:"orchestra",
    };
    let notice = super::super::recover_returns::run_with_sessions(
        &fixture.canonical, &root, true, &directory.0.join("missing-native-sessions"),
    ).unwrap();
    assert!(notice.is_empty());
    assert_eq!(fs::read(&trace).unwrap(), retained);
    let stop = c21_f_stop_raw("session-old", "end-turn", false, None);
    let response = run_waiting_recovery_prompt(&fixture, &stop);
    assert!(!String::from_utf8(response).unwrap().contains("복구 실패"));
    assert_eq!(c21_f_terminal_event_counts(&fixture), (1, 1));
    let manager = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap();
    assert_eq!(manager.resolve_installed_association(INSTALLATION).unwrap(), ProjectHookAssociation::Unbound);
    assert_eq!(fs::read(&fixture.canonical).unwrap(), canonical);
    assert_eq!(c18_snapshot(&fixture.canonical).0, records);
    let store = ProjectHistoryStoreFactory::new().open_read_only(&history).unwrap();
    let project = store.read_project_ids().unwrap().pop().unwrap();
    let lifecycle = store.read_lifecycle(&project).unwrap();
    assert_eq!(lifecycle.state().formal_sessions().len(), 2);
    assert_eq!(lifecycle.state().segments().len(), 3);
    assert_eq!(lifecycle.continuations().last().unwrap().destination_session_id(), "session-old");
}

#[test]
fn case13_workspace_boundary_controls_automatic_root_handoff() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0, "case13-workspace", INSTALLATION, RecoveryFixtureState::UserApproval,
    );
    let external = directory.0.join("internal-memories");
    fs::create_dir(&external).unwrap();
    let before = c18_snapshot(&fixture.canonical);
    let history_before = c21_history_shape(&fixture);
    let raw = serde_json::to_vec(&serde_json::json!({
        "session_id":"internal-session", "turn_id":"internal-turn", "hook_event_name":"UserPromptSubmit",
        "cwd":external, "prompt":"consolidate memories"
    })).unwrap();
    run_waiting_recovery_prompt(&fixture, &raw);
    assert_eq!(c18_snapshot(&fixture.canonical), before);
    assert_eq!(c21_history_shape(&fixture), history_before);
    assert_eq!(c21_recovery_authority(&fixture).runtime_session_id(), "session-old");
    let project_prompt = serde_json::to_vec(&serde_json::json!({
        "session_id":"project-session", "turn_id":"project-turn", "hook_event_name":"UserPromptSubmit",
        "cwd":fixture.project_root, "prompt":"continue reviewing the connected project"
    })).unwrap();
    run_waiting_recovery_prompt(&fixture, &project_prompt);
    assert_eq!(c21_recovery_authority(&fixture).runtime_session_id(), "project-session");
}
