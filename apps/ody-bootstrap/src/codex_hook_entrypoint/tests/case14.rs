use super::*;
use super::activity_trace::c13_hook;
use serde_json::json;

const INSTALLATION: &str = "1414141414141414141414141414141414141414141414141414141414141414";

#[test]
fn case14_duplicate_agent_is_rejected_before_execution_and_corrected_dispatch_replays() {
    let directory = TestDirectory::new();
    let fixture = seed_report_fixture_until(&directory.0, None, false, true);
    let installed = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap()
        .resolve_dispatch_target().unwrap().executable_path().to_path_buf();
    let (records, _) = c18_snapshot(&fixture.canonical);
    let earlier = records.iter().find(|record| {
        record.source().kind() == CanonicalSourceKind::InjectionBundle
    }).unwrap();
    let earlier = CompleteDelegatedInjection::decode(earlier.source().payload()).unwrap();
    let payload = br#"{"instructions":"Run the approved check","verification_evidence_files":["execution/result.json"]}"#;
    let contract = NextOperationService::new(
        CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
    ).inspect("cycle-1").unwrap();
    assert_eq!(contract.operation(), Some(NextOperation::ReserveDelegatedDispatch));
    let intent = operation_intent(&contract, RenderContext {
        executable: installed.to_str().unwrap(), database: fixture.canonical.to_str().unwrap(),
        repository_root: Some(fixture.bootstrap_root.to_str().unwrap()),
    }).unwrap();
    let mut argv = vec![installed.to_str().unwrap().to_owned()];
    argv.extend(intent.argv_slots().iter().enumerate().map(|(i, value)| {
        value.clone().unwrap_or_else(|| match intent.argv_slots()[i - 1].as_deref().unwrap() {
            "--record-id" => "case14-agent-injection".to_owned(),
            "--dispatch-id" => "case14-agent-dispatch".to_owned(),
            "--logical-agent-id" => earlier.logical_agent_id().to_owned(),
            "--purpose" => "Run the approved focused verification".to_owned(),
            "--stdin-sha256" => Sha256Digest::of_payload(payload).to_string(),
            "--stdin-byte-length" => payload.len().to_string(),
            option => panic!("unexpected unresolved input: {option}"),
        })
    }));
    let logical_index = argv.iter().position(|arg| arg == "--logical-agent-id").unwrap() + 1;
    let before = c21_f_bytes(&fixture);
    let mut committed = None;
    let mut stage_notices = 0;
    for (call, logical, success) in [
        ("duplicate-agent", earlier.logical_agent_id(), false),
        ("corrected-agent", "case14_verifier", true),
        ("replay-agent", "case14_verifier", true),
    ] {
        argv[logical_index] = logical.to_owned();
        let response = case4_run_hook(&fixture, &installed, json!({
            "session_id":"session-old", "turn_id":"turn-stage4-owner",
            "hook_event_name":"PreToolUse", "tool_name":"Bash", "tool_use_id":call,
            "tool_input":{"command":encode_single_shell_command(&argv).unwrap()},
        }));
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "allow", "{response}");
        let rewritten = response["hookSpecificOutput"]["updatedInput"].clone();
        let protected = parse_single_shell_command(rewritten["command"].as_str().unwrap()).unwrap();
        let result = with_test_hook_executable(&installed, || {
            run_protected_cycle_with_io(&protected[2..], &mut std::io::Cursor::new(payload))
        });
        if success {
            result.unwrap();
            let bytes = c21_f_bytes(&fixture);
            if let Some(previous) = &committed { assert_eq!(&bytes, previous); }
            committed = Some(bytes);
        } else {
            let error = result.unwrap_err().to_string();
            assert!(error.contains("PreEffectRejected"), "{error}");
            assert!(error.contains("logical agent identity"), "{error}");
            assert_eq!(c21_f_bytes(&fixture), before);
        }
        let post = case4_run_hook(&fixture, &installed, json!({
            "session_id":"session-old", "turn_id":"turn-stage4-owner",
            "hook_event_name":"PostToolUse", "tool_name":"Bash", "tool_use_id":call,
            "tool_input":rewritten, "tool_response":{"exit_code":if success {0} else {1}},
        }));
        if let Some(notice) = post["systemMessage"].as_str() {
            assert!(notice.contains("\n현재 단계: Stage 8/10"), "{post}");
            stage_notices += 1;
        }
    }
    assert!(stage_notices > 0, "actual Post responses must display the current stage");
    assert_eq!(c18_snapshot(&fixture.canonical).0.len(), records.len() + 1);
    assert_eq!(case4_admission_state_count(&fixture, ".pre-effect-rejected.json"), 1);
    assert_eq!(case4_admission_state_count(&fixture, ".fresh.json"), 1);
    assert_eq!(case4_admission_state_count(&fixture, ".replay.json"), 1);
}

#[test]
fn case14_verification_dispatch_delivers_execution_guidance_and_preserves_replay() {
    use ody_domain::canonical_delegation::read_delegated_prompt_fields;

    for work in [
        r#"{"instructions":"승인된 Rust 검사와 파일 검사를 실행한다","required_checks":["focused"],"verification_evidence_files":["execution/result.json"]}"#.as_bytes(),
        r#"{"instructions":"제공된 driver로 승인된 브라우저 검사를 실행한다","required_checks":["browser"],"verification_evidence_files":["execution/result.json"]}"#.as_bytes(),
    ] {
        let directory = TestDirectory::new();
        let fixture = seed_report_fixture_until(&directory.0, None, false, true);
        let args = [
            "dispatch", "--db", fixture.canonical.to_str().unwrap(), "--cycle-id", "cycle-1",
            "--record-id", "case14-verification-injection", "--dispatch-id", "case14-verification",
            "--logical-agent-id", "test", "--purpose", "Run the approved focused verification",
            "--repo-root", fixture.bootstrap_root.to_str().unwrap(),
        ].map(str::to_owned);
        crate::canonical_cycle_entrypoint::run_protected(&args, work.to_vec()).unwrap();
        let (records, _) = c18_snapshot(&fixture.canonical);
        let injection = CompleteDelegatedInjection::decode(records.last().unwrap().source().payload()).unwrap();
        assert!(injection.exact_prompt().starts_with(b"ODY_DELEGATED_PROMPT_V4\n"));
        let fields = read_delegated_prompt_fields(injection.exact_prompt()).unwrap();
        let cautions = fields.iter().find(|(key, _)| *key == "cautions").unwrap().1;
        for required in [
            "같은 도구 실행에서 구조화된 결과를 보존한다",
            "동일성과 해시는 도구 코드 안에서 비교하고",
            "모델에 보인 도구 출력으로 원문 바이트를 재구성하지 않는다",
            "기존 native session으로 완료나 다음 필수 확인점을 기다린다",
            "루트 전용 starter/00-05 시작 절차는 반복하지 마세요",
            "outer 60000ms, exec_command 30000ms, empty write_stdin 50000ms",
            "실행 중인 native 대기 주위에 1초 미만 functions.wait 폴링을 중첩하지 마세요",
            "요청하지 않은 제품 README/status/history 동기화를 추가하지 마세요",
            "호스트 Bash 훅은 생략할 수 있습니다",
            "현재 검사 담당만 정확한 현재 시도에 선언된 tmp/runtime 디렉터리와 선언된 증거 파일의 부모 디렉터리를 준비하고 사용할 수 있다",
            "필요한 호스트 실행 권한을 미리 요청한다",
            "승인된 작업에 브라우저 검증이 포함될 때만",
            "skills/ody_skills/references/browser-verification.md",
            "native session에서 실시간 검수 stdin을 열어 두고",
            "필수 검수 전이나 도중의 EOF는 입력 부재이며 통과한 확인점이 아니다",
            "입력이 닫힌 상태를 보존하여 진행 중·후속 검수 대기를 실패 처리한다",
            "실행권·승인·검수 입력에 경과 시간에 따른 만료를 추가하지 않는다",
        ] {
            assert!(cautions.contains(required), "worker prompt omitted: {required}");
            assert_eq!(cautions.matches(required).count(), 1);
        }
        let browser = include_str!("../../../../../skills/ody_skills/references/browser-verification.md");
        let starter = include_str!("../../../../../ody_doc/sub_agent/test/starter.md");
        assert!(starter.contains("브라우저 검증이 없으면 해당 상세 문서를 읽지 않는다"));
        assert!(starter.contains("skills/ody_skills/references/browser-verification.md"));
        for detail in ["CDP", "viewport", "고정 경로의 범위가 한정된 검증 driver 하나",
                       "prefix_rule`은 interpreter와 정확한 driver 경로로 한정",
                       "대기 중 및 후속 프로토콜 요청"] {
            assert!(!cautions.contains(detail), "브라우저 검증이 없는 지시에 브라우저 상세가 포함됨: {detail}");
            assert!(!starter.contains(detail), "공통 starter에 브라우저 상세가 포함됨: {detail}");
            assert!(browser.contains(detail), "조건부 브라우저 참조에 상세가 누락됨: {detail}");
        }
        // TMPDIR appears in both the concrete environment and the authorized runtime path list.
        assert!(cautions.contains(".xavi/validation/cycle-1/stage8-attempt8/tmp"));
        let stop = fields.iter().find(|(key, _)| *key == "stop_criteria").unwrap().1;
        assert!(stop.contains("inspect completion and exit_code before any dependent action"));
        assert!(stop.contains("never pass a checkpoint"));
        assert!(!fields.iter().any(|(key, _)| *key == "orchestra_plan"));
        crate::canonical_cycle_entrypoint::run_protected(&args, work.to_vec()).unwrap();
        assert_eq!(c18_snapshot(&fixture.canonical).0, records, "exact replay must preserve stored bytes");
    }
}

#[test]
fn case14_stored_return_judgment_uses_empty_stdin_and_preserves_exact_replay() {
    let directory = TestDirectory::new();
    let fixture = seed_stage4_recovery_fixture(
        &directory.0, Stage4RecoveryPhase::ResultReceivedUnjudged, None,
    );
    let installed = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap()
        .resolve_dispatch_target().unwrap().executable_path().to_path_buf();
    let (records, state) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else { panic!("fixture must have an exact unjudged return") };
    let contract = NextOperationService::new(
        CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
    ).inspect("cycle-1").unwrap();
    assert_eq!(contract.operation(), Some(NextOperation::SubmitJudgment));
    crate::next_operation_renderer::tests::assert_auxiliary_commands(&contract);
    assert!(!contract.inputs().iter().any(|input| input.name() == "exact_source_bytes"));
    let intent = operation_intent(&contract, RenderContext {
        executable: installed.to_str().unwrap(), database: fixture.canonical.to_str().unwrap(),
        repository_root: Some(fixture.bootstrap_root.to_str().unwrap()),
    }).unwrap();
    assert_eq!(intent.stdin_binding().unwrap().exact_byte_length(), Some(0));
    assert_eq!(intent.stdin_binding().unwrap().maximum_byte_length(), 0);
    let mut argv = vec![installed.to_str().unwrap().to_owned()];
    argv.extend(intent.argv_slots().iter().enumerate().map(|(i, value)| {
        value.clone().unwrap_or_else(|| match intent.argv_slots()[i - 1].as_deref().unwrap() {
            "--record-id" => "case14-stored-return-judgment".to_owned(),
            "--kind" => "accepted-for-codegen".to_owned(),
            "--rationale" => "exact received result reviewed against the instruction".to_owned(),
            option => panic!("unexpected unresolved input: {option}"),
        })
    }));
    let source_index = argv.iter().position(|arg| arg == "--source-record-id").unwrap() + 1;
    assert_eq!(argv[source_index], result.return_record_id());
    let before = c21_f_bytes(&fixture);
    let pre = |argv: &[String], call: &str| case4_run_hook(&fixture, &installed, json!({
        "session_id":"session-old", "turn_id":"turn-stage4-owner",
        "hook_event_name":"PreToolUse", "tool_name":"Bash", "tool_use_id":call,
        "tool_input":{"command":encode_single_shell_command(argv).unwrap()},
    }));
    let mut wrong = argv.clone();
    wrong[source_index] = "another-return".to_owned();
    assert_eq!(pre(&wrong, "wrong-return")["hookSpecificOutput"]["permissionDecision"], "deny");
    assert_eq!(c21_f_bytes(&fixture), before);
    for (call, bytes, success) in [
        ("unexpected-payload", b"extra".as_slice(), false),
        ("fresh-stored-return", b"".as_slice(), true),
        ("replay-stored-return", b"".as_slice(), true),
    ] {
        let response = pre(&argv, call);
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "allow", "{response}");
        let rewritten = response["hookSpecificOutput"]["updatedInput"].clone();
        let protected = parse_single_shell_command(rewritten["command"].as_str().unwrap()).unwrap();
        let executed = with_test_hook_executable(&installed, || {
            run_protected_cycle_with_io(&protected[2..], &mut std::io::Cursor::new(bytes))
        });
        if success {
            executed.unwrap();
        } else {
            assert!(executed.unwrap_err().to_string().contains("PreEffectRejected"));
            assert_eq!(c21_f_bytes(&fixture), before);
        }
        case4_run_hook(&fixture, &installed, json!({
            "session_id":"session-old", "turn_id":"turn-stage4-owner",
            "hook_event_name":"PostToolUse", "tool_name":"Bash", "tool_use_id":call,
            "tool_input":rewritten, "tool_response":{"exit_code":if success {0} else {1}},
        }));
    }
    let (after, state) = c18_snapshot(&fixture.canonical);
    assert_eq!(after.len(), records.len() + 1, "replay must not append another judgment");
    let judgment = after.last().unwrap();
    assert_eq!(judgment.source().payload(), result.exact_payload());
    assert_eq!(judgment.source().related_source_record_ids(), [result.return_record_id()]);
    assert_eq!(state.attempt().unwrap().stage(), CanonicalStage::Implementation);
    assert_eq!(case4_admission_state_count(&fixture, ".fresh.json"), 1);
    assert_eq!(case4_admission_state_count(&fixture, ".replay.json"), 1);
    assert_eq!(case4_admission_state_count(&fixture, ".pre-effect-rejected.json"), 1);
}

#[test]
fn case15_unlinked_root_stop_waits_for_input_but_connected_questions_keep_work_active() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let before = c21_f_bytes(&fixture);
    for active in [false, true, true] {
        let output = c13_hook(&fixture, json!({
            "session_id":"session-old", "turn_id":"interim-question-turn",
            "hook_event_name":"Stop", "stop_hook_active":active,
        }));
        assert!(output.get("decision").is_none(), "{output}");
        assert!(output["systemMessage"].as_str().unwrap().contains("정식 실행 turn"), "{output}");
        assert_eq!(c21_f_bytes(&fixture), before, "Stop must not replay delegated work");
    }
    for (session, turn, agent) in [
        ("unrelated-session", "interim-question-turn", None),
        ("session-old", "turn-child-runtime-bound", None),
        ("session-old", "interim-question-turn", Some("child-agent")),
    ] {
        let mut input = json!({"session_id":session, "turn_id":turn,
            "hook_event_name":"Stop", "stop_hook_active":false});
        if let Some(agent) = agent {
            input["agent_id"] = json!(agent);
        }
        let output = c13_hook(&fixture, input);
        assert!(output.get("decision").is_none(), "{output}");
        assert_eq!(c21_f_bytes(&fixture), before);
    }
    let question = c13_hook(&fixture, json!({
        "session_id":"session-old", "turn_id":"received-status-question",
        "hook_event_name":"UserPromptSubmit", "prompt":"현재 진행 상황을 알려줘",
    }));
    assert!(question.get("decision").is_none(), "{question}");
    let after_question = c21_f_bytes(&fixture);
    let waiting = c13_hook(&fixture, json!({
        "session_id":"session-old", "turn_id":"received-status-question",
        "hook_event_name":"PreToolUse", "tool_name":"collaborationwait_agent",
        "tool_use_id":"continue-wait-after-question", "tool_input":{"timeout_ms":300000},
    }));
    // This fixture has no native worker session. The real user prompt therefore records
    // an unknown worker state; continued conversation must not authorize another wait.
    assert_eq!(waiting["hookSpecificOutput"]["permissionDecision"], "deny", "{waiting}");
    assert!(waiting["hookSpecificOutput"]["permissionDecisionReason"].as_str().unwrap()
        .contains("활성/승인 대기 상태"), "{waiting}");
    let dialogue = c13_hook(&fixture, json!({
        "session_id":"session-old", "turn_id":"received-status-question",
        "hook_event_name":"PreToolUse", "tool_name":"request_user_input_async",
        "tool_use_id":"question-after-unknown-worker", "tool_input":{"questions":[{"title":"진행 상태를 확인했습니다."}]},
    }));
    assert_ne!(dialogue["hookSpecificOutput"]["permissionDecision"], "deny", "{dialogue}");
    let stop = c13_hook(&fixture, json!({
        "session_id":"session-old", "turn_id":"received-status-question",
        "hook_event_name":"Stop", "stop_hook_active":true,
    }));
    assert_eq!(stop["decision"], "block", "{stop}");
    assert_eq!(c21_f_bytes(&fixture), after_question);
    // An older admitted turn is superseded, not a new turn awaiting its first input.
    let stale = c13_hook(&fixture, json!({
        "session_id":"session-old", "turn_id":"turn-stage4-owner",
        "hook_event_name":"Stop", "stop_hook_active":true,
    }));
    assert_eq!(stale["decision"], "block", "{stale}");
    assert_eq!(c21_f_bytes(&fixture), after_question);
}

#[test]
fn case14_delivered_cycle_release_preserves_followup_work_and_allows_maintenance() {
    let directory = TestDirectory::new();
    let terminal = seed_c21_f_final_close_fixture(&directory.0, "case14-delivered", INSTALLATION);
    seed_c21_f_direct_terminal_bound(&terminal);
    let before = c21_f_bytes(&terminal.hook);
    let end = serde_json::to_vec(&serde_json::json!({
        "session_id":"session-old", "turn_id":"later-maintenance-turn",
        "hook_event_name":"UserPromptSubmit", "prompt":"종료하면 문서 수정해줘, 작업_종료) 이어서 진행해",
    }))
    .unwrap();
    let output = String::from_utf8(run_waiting_recovery_prompt(&terminal.hook, &end)).unwrap();
    assert!(output.contains("유지보수 모드"), "{output}");
    assert!(output.contains("후속 작업"), "{output}");
    assert!(!output.contains("final_user_summary_json"), "{output}");
    assert!(!output.contains("Reply to the user with exactly"), "{output}");
    let after = c21_f_bytes(&terminal.hook);
    assert_eq!(after[0], before[0], "canonical must stay frozen");
    assert_eq!(after[1], before[1], "delivered History must stay frozen");
    let manager = ProjectCodexHookManager::new(&terminal.hook.bootstrap_root).unwrap();
    assert_eq!(
        manager.resolve_installed_association(INSTALLATION).unwrap(),
        ProjectHookAssociation::Unbound
    );

    for (tool, input) in [
        ("Bash", serde_json::json!({"command":"cargo build --release -p ody-bootstrap"})),
        ("Read", serde_json::json!({"file_path":terminal.hook.project_root.join("README.md")})),
        ("Bash", serde_json::json!({"command":"sed -n '29,51p' README.md", "workdir":terminal.hook.project_root})),
        ("Read", serde_json::json!({"file_path":terminal.hook.bootstrap_root.parent().unwrap().join("ody-external/session.jsonl")})),
        ("Bash", serde_json::json!({"command":format!("cat '{}'", terminal.hook.bootstrap_root.parent().unwrap().join("ody-external/session.jsonl").display())})),
        (
            "apply_patch",
            serde_json::json!({"patch":"*** Begin Patch\n*** Update File: systems/report-frontend/web/app.js\n@@\n-old\n+new\n*** End Patch"}),
        ),
        (
            "apply_patch",
            serde_json::json!({"patch":"*** Begin Patch\n*** Update File: starter.md\n@@\n-old\n+new\n*** End Patch"}),
        ),
    ] {
        let raw = serde_json::to_vec(&serde_json::json!({
            "session_id":"session-old", "turn_id":"later-maintenance-turn",
            "hook_event_name":"PreToolUse", "tool_name":tool,
            "tool_use_id":format!("maintenance-{tool}"), "tool_input":input,
        }))
        .unwrap();
        assert_continue_response(&run_waiting_recovery_prompt(&terminal.hook, &raw), &raw);
    }
    for (tool, input) in [
        ("Bash", serde_json::json!({"command":"cargo test", "workdir":terminal.hook.project_root})),
        ("Bash", serde_json::json!({"command":"cat README.md > copy.md", "workdir":terminal.hook.project_root})),
        ("apply_patch", serde_json::json!({"patch":format!(
            "*** Begin Patch\n*** Update File: {}\n@@\n-a\n+b\n*** End Patch",
            terminal.hook.project_root.join("new.rs").display(),
        )})),
    ] {
        let raw = serde_json::to_vec(&serde_json::json!({
            "session_id":"session-old", "turn_id":"later-maintenance-turn",
            "hook_event_name":"PreToolUse", "tool_name":tool,
            "tool_use_id":format!("maintenance-project-denied-{tool}"), "tool_input":input,
        })).unwrap();
        let response: serde_json::Value = serde_json::from_slice(&run_waiting_recovery_prompt(&terminal.hook, &raw)).unwrap();
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
        assert!(response["systemMessage"].as_str().unwrap().contains("일반모드"));
    }
    for name in ["spawn_agent", "followup_task", "send_message", "interrupt_agent", "wait_agent", "list_agents", "collaborationwait_agent", "collaboration_list_agents"] {
        let raw = serde_json::to_vec(&json!({
            "session_id":"session-old", "turn_id":"later-maintenance-turn",
            "hook_event_name":"PreToolUse", "tool_name":name,
            "tool_use_id":format!("maintenance-agent-denied-{name}"),
            "tool_input":{"task_name":"ordinary", "message":"maintenance", "target":"other-agent"},
        })).unwrap();
        let response: serde_json::Value = serde_json::from_slice(&run_waiting_recovery_prompt(&terminal.hook, &raw)).unwrap();
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{name}: {response}");
        assert!(response["systemMessage"].as_str().unwrap().contains("하위 에이전트"));
    }
    let child = serde_json::to_vec(&json!({
        "session_id":"session-old", "turn_id":"old-child-turn", "agent_id":"old-child",
        "hook_event_name":"PreToolUse", "tool_name":"Read", "tool_use_id":"maintenance-old-child",
        "tool_input":{"file_path":terminal.hook.bootstrap_root.join("starter.md")},
    })).unwrap();
    let response: serde_json::Value = serde_json::from_slice(&run_waiting_recovery_prompt(&terminal.hook, &child)).unwrap();
    assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    let project_git = terminal.hook.project_root.join(".git");
    let displaced = terminal.hook.project_root.join("unavailable-git");
    fs::rename(&project_git, &displaced).unwrap();
    let raw = serde_json::to_vec(&json!({
        "session_id":"session-old", "turn_id":"later-maintenance-turn",
        "hook_event_name":"PreToolUse", "tool_name":"Bash", "tool_use_id":"maintenance-without-project-git",
        "tool_input":{"command":"cargo check -p ody-bootstrap"},
    })).unwrap();
    assert_continue_response(&run_waiting_recovery_prompt(&terminal.hook, &raw), &raw);
    for event in ["SessionStart", "UserPromptSubmit", "Stop"] {
        let raw = serde_json::to_vec(&json!({
            "session_id":"session-old", "turn_id":"later-maintenance-turn",
            "hook_event_name":event, "prompt":"Ody 유지보수", "source":"startup", "stop_hook_active":false,
        })).unwrap();
        assert_continue_response(&run_waiting_recovery_prompt(&terminal.hook, &raw), &raw);
    }
    fs::rename(displaced, project_git).unwrap();
    assert_eq!(c21_f_bytes(&terminal.hook), after);
}

#[test]
fn case14_cycle_scope_allows_only_current_root_case_additions_and_common_document_reads() {
    let directory = TestDirectory::new();
    let fixture = seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let before = c21_f_bytes(&fixture);
    fs::create_dir_all(fixture.bootstrap_root.join("ody_doc")).unwrap();
    let case_path = fixture.bootstrap_root.join("ody_doc/03_defects_and_cases.md");
    fs::write(&case_path, "original case record").unwrap();
    for agent in [None, Some("019f8575-4b98-74a3-a569-8a2d8f89b28d")] {
        for (tool, input, denied) in [
            ("Read", json!({"file_path":fixture.bootstrap_root.join("ody_doc/sub_agent/planning/starter.md")}), false),
            ("Bash", json!({"command":"wc -lc starter.md", "workdir":fixture.bootstrap_root}), false),
            ("Bash", json!({"command":"shasum -a 256 .xavi/codex-hooks/delegated-inputs/prompt.txt"}), false),
            ("Bash", json!({"command":"shasum -a 256 apps/ody-bootstrap/src/main.rs"}), true),
            ("Bash", json!({"command":"shasum -a 256 starter.md > copy.md"}), true),
            ("Read", json!({"file_path":fixture.bootstrap_root.join("apps/ody-bootstrap/src/main.rs")}), true),
            ("Write", json!({"file_path":fixture.bootstrap_root.join("starter.md"),"content":"changed"}), true),
            ("apply_patch", json!({"patch":"*** Begin Patch\n*** Update File: starter.md\n@@\n-old\n+new\n*** End Patch"}), true),
            ("apply_patch", json!({"patch":"*** Begin Patch\n*** Add File: Case_23_plan.md\n+new\n*** End Patch"}), true),
            ("apply_patch", json!({"patch":"*** Begin Patch\n*** Update File: ody_doc/03_case_history.md\n@@\n-old\n+new\n*** End Patch"}), true),
            ("apply_patch", json!({"patch":"*** Begin Patch\n*** Update File: ody_doc/03_defects_and_cases.md\n@@\n-original case record\n+rewritten case record\n*** End Patch"}), true),
            ("apply_patch", json!({"patch":"*** Begin Patch\n*** Delete File: ody_doc/03_defects_and_cases.md\n*** End Patch"}), true),
            ("apply_patch", json!({"patch":"*** Begin Patch\n*** Add File: ody_doc/03_defects_and_cases.md\n+replaced case record\n*** End Patch"}), true),
            ("apply_patch", json!({"patch":"*** Begin Patch\n*** Update File: ody_doc/03_defects_and_cases.md\n*** Move to: ody_doc/03_defects_and_cases.md\n@@\n original case record\n+new issue\n*** End Patch"}), true),
            ("apply_patch", json!({"patch":"*** Begin Patch\n*** Update File: ody_doc/05_read_before_path_that.md\n@@\n-old\n+new\n*** End Patch"}), true),
            ("apply_patch", json!({"patch":"*** Begin Patch\n*** Update File: ody_doc/../ody_doc/03_defects_and_cases.md\n@@\n-old\n+new\n*** End Patch"}), true),
            ("apply_patch", json!({"patch":"*** Begin Patch\n*** Update File: ody_doc/03_defects_and_cases.md\n@@\n-old\n+new\n*** Update File: starter.md\n@@\n-old\n+new\n*** End Patch"}), true),
            ("apply_patch", json!({"patch":"*** Begin Patch\n*** Update File: ody_doc/03_defects_and_cases.md\n*** Move to: project/case.md\n@@\n-old\n+new\n*** End Patch"}), true),
            ("apply_patch", json!({"patch":"*** Begin Patch\n*** Delete File: starter.md\n*** End Patch"}), true),
            ("apply_patch", json!({"patch":"*** Begin Patch\n*** Update File: starter.md\n*** Move to: project/starter.md\n@@\n-old\n+new\n*** End Patch"}), true),
            ("apply_patch", json!({"patch":"*** Begin Patch\n*** Update File: starter.md\n@@\n-old\n+new\n*** Update File: project/README.md\n@@\n-old\n+new\n*** End Patch"}), true),
            ("Bash", json!({"command":"printf new > starter.md"}), true),
            ("Bash", json!({"command":"printf new > ody_doc/03_defects_and_cases.md"}), true),
            ("Bash", json!({"command":"rm starter.md"}), true),
            ("Bash", json!({"command":"mv starter.md project/starter.md"}), true),
            ("Bash", json!({"command":"cargo test -p ody-bootstrap", "workdir":fixture.bootstrap_root}), true),
        ] {
            let response = c13_hook(&fixture, json!({
                "session_id":"session-old", "turn_id":"turn-stage4-owner", "agent_id":agent,
                "hook_event_name":"PreToolUse", "tool_name":tool,
                "tool_use_id":format!("scope-{agent:?}-{tool}-{denied}-{}",input), "tool_input":input,
            }));
            assert_eq!(response["hookSpecificOutput"]["permissionDecision"] == "deny", denied, "{response}");
            if denied { assert!(response["systemMessage"].as_str().unwrap().contains("작업싸이클")); }
        }
    }
    for (session, agent, denied) in [
        ("session-old", None, false),
        ("session-old", Some("019f8575-4b98-74a3-a569-8a2d8f89b28d"), true),
        ("unrelated-session", None, true),
    ] {
        for target in ["ody_doc/03_defects_and_cases.md", case_path.to_str().unwrap()] {
            let response = c13_hook(&fixture, json!({
                "session_id":session, "turn_id":"turn-stage4-owner", "agent_id":agent,
                "hook_event_name":"PreToolUse", "tool_name":"apply_patch",
                "tool_use_id":format!("case23-exact-case-{session}-{agent:?}-{target}"),
                "tool_input":{"patch":format!("*** Begin Patch\n*** Update File: {target}\n@@\n original case record\n+## New harness issue\n+- Observed problem and original failure evidence\n*** End Patch")},
            }));
            assert_eq!(response["hookSpecificOutput"]["permissionDecision"] == "deny", denied, "{response}");
        }
    }
    #[cfg(unix)]
    {
        let alias = fixture.bootstrap_root.join("case-alias.md");
        std::os::unix::fs::symlink(&case_path, &alias).unwrap();
        let hardlink = fixture.bootstrap_root.join("case-hardlink.md");
        fs::hard_link(&case_path, &hardlink).unwrap();
        for target in [alias.as_path(), case_path.as_path()] {
            let response = c13_hook(&fixture, json!({
                "session_id":"session-old", "turn_id":"turn-stage4-owner",
                "hook_event_name":"PreToolUse", "tool_name":"apply_patch",
                "tool_use_id":format!("case23-case-alias-{}",target.display()),
                "tool_input":{"patch":format!("*** Begin Patch\n*** Update File: {}\n@@\n original case record\n+new harness issue\n*** End Patch", target.display())},
            }));
            assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
        }
    }
    assert_eq!(fs::read_to_string(&case_path).unwrap(), "original case record");
    for agent in [None, Some("019f8575-4b98-74a3-a569-8a2d8f89b28d")] {
        for tool in ["request_user_input_async", "collaboration.wait_agent"] {
            let response = c13_hook(&fixture, json!({
                "session_id":"session-old", "turn_id":"turn-stage4-owner", "agent_id":agent,
                "hook_event_name":"PreToolUse", "tool_name":tool,
                "tool_use_id":format!("case23-dialogue-{agent:?}-{tool}"),
                "tool_input":if tool == "collaboration.wait_agent" { json!({"timeout_ms":180000}) }
                    else { json!({"questions":[{"title":"작업 범위를 확인합니다."}]}) },
            }));
            assert_eq!(response["hookSpecificOutput"]["permissionDecision"] == "deny", agent.is_some(), "{response}");
        }
    }
    for command in ["cycle status", "report status", "hook status", "trace list"] {
        let response = c13_hook(&fixture, json!({
            "session_id":"session-old", "turn_id":"turn-stage4-owner",
            "hook_event_name":"PreToolUse", "tool_name":"Bash", "tool_use_id":format!("ody-{command}"),
            "tool_input":{"command":format!("'{}' {command}", fixture.executable.display())},
        }));
        assert_ne!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    }
    let project_git = fixture.project_root.join(".git");
    let displaced = fixture.project_root.join("unavailable-git");
    fs::rename(&project_git, &displaced).unwrap();
    let response = c13_hook(&fixture, json!({
        "session_id":"session-old", "turn_id":"turn-stage4-owner",
        "hook_event_name":"PreToolUse", "tool_name":"Read", "tool_use_id":"mode-unavailable-read",
        "tool_input":{"file_path":fixture.project_root.join("source.rs")},
    }));
    fs::rename(displaced, project_git).unwrap();
    assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    assert_eq!(c21_f_bytes(&fixture), before);
}

#[test]
fn case14_undelivered_terminal_still_requires_its_exact_frozen_summary() {
    let directory = TestDirectory::new();
    let terminal = seed_c21_f_final_close_fixture(&directory.0, "case14-undelivered", INSTALLATION);
    let end = serde_json::to_vec(&serde_json::json!({
        "session_id":"session-old", "turn_id":"later-end-turn",
        "hook_event_name":"UserPromptSubmit", "prompt":"작업_종료) 현재 결과를 보존해줘",
    }))
    .unwrap();
    let output = String::from_utf8(run_waiting_recovery_prompt(&terminal.hook, &end)).unwrap();
    assert!(output.contains("final_user_summary_json"), "{output}");
    assert_eq!(
        ProjectCodexHookManager::new(&terminal.hook.bootstrap_root)
            .unwrap()
            .resolve_installed_association(INSTALLATION)
            .unwrap(),
        ProjectHookAssociation::Bound("cycle-1".to_owned()),
    );
    assert_eq!(c21_f_terminal_event_counts(&terminal.hook), (1, 0));
}
