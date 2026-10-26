use super::*;
use super::activity_trace::c13_hook;
use crate::codex_hook_entrypoint::inline_input_arguments;
use serde_json::json;

#[test]
fn case15_root_documents_and_communication_do_not_depend_on_delegated_replay() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0, "case15-root-tools", &"49".repeat(32), RecoveryFixtureState::Ambiguous,
    );
    let before = c21_f_bytes(&fixture);
    let cases = fixture.bootstrap_root.join("ody_doc/03_defects_and_cases.md");
    fs::create_dir_all(cases.parent().unwrap()).unwrap();
    fs::write(&cases, "old\n").unwrap();
    for (name, append_only) in [
        ("ody_doc/03_defects_and_cases.md", true),
        ("Case_15_plan.md", false),
        ("JOB_CYCLE_FLOW.md", false),
    ] {
        let patch = if append_only {
            format!("*** Begin Patch\n*** Update File: {}\n@@\n old\n+record\n*** End Patch", cases.display())
        } else {
            format!("*** Begin Patch\n*** Add File: {}\n+record\n*** End Patch", fixture.bootstrap_root.join(name).display())
        };
        for (session, agent, allowed) in [
            ("session-old", None, append_only), ("different-session", None, false),
            ("session-old", Some("child-id"), false),
        ] {
            let raw = serde_json::to_vec(&json!({
                "session_id":session, "turn_id":"turn-casual", "agent_id":agent,
                "cwd":fixture.bootstrap_root, "hook_event_name":"PreToolUse",
                "tool_name":"apply_patch", "tool_use_id":format!("doc-{name}-{session}-{agent:?}"),
                "tool_input":{"command":patch},
            })).unwrap();
            let response: serde_json::Value = serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, &raw)).unwrap();
            assert_eq!(response["hookSpecificOutput"]["permissionDecision"] != "deny", allowed, "{response}");
        }
    }
    for tool in ["request_user_input_async", "request_user_input", "clocksleep", "collaborationwait_agent"] {
        let raw = serde_json::to_vec(&json!({
            "session_id":"session-old", "turn_id":"turn-casual", "hook_event_name":"PreToolUse",
            "tool_name":tool, "tool_use_id":tool, "tool_input":{},
        })).unwrap();
        let response: serde_json::Value = serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, &raw)).unwrap();
        assert_ne!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    }
    assert_eq!(c21_f_bytes(&fixture), before);
}

#[test]
fn case15_static_help_needs_no_memory_or_cycle_authority() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0, "case15-help", &"4a".repeat(32), RecoveryFixtureState::Ambiguous,
    );
    let before = c21_f_bytes(&fixture);
    for command in ["memory save --help", "memory --help", "cycle --help"] {
        let raw = serde_json::to_vec(&json!({
            "session_id":"session-old", "turn_id":"turn-casual", "hook_event_name":"PreToolUse",
            "tool_name":"Bash", "tool_use_id":command,
            "tool_input":{"command":format!("'{}' {command}", fixture.executable.display())},
        })).unwrap();
        let response: serde_json::Value = serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, &raw)).unwrap();
        assert_ne!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    }
    assert_eq!(c21_f_bytes(&fixture), before);
    for command in ["memory save --help extra", "cycle dispatch --help", "protected-cycle --help"] {
        assert!(!crate::is_help_request(&command.split_whitespace().map(str::to_owned).collect::<Vec<_>>()));
    }
}

#[test]
fn case15_static_help_preserves_the_frozen_final_close_turn() {
    let directory = TestDirectory::new();
    let fixture = seed_c21_f_final_close_fixture(&directory.0, "case15-help-final", &"4d".repeat(32));
    let before = c21_f_bytes(&fixture.hook);
    let (records, _) = c18_snapshot(&fixture.hook.canonical);
    let owner = records.last().unwrap().source().runtime();
    let response = c13_hook(&fixture.hook, json!({
        "session_id":owner.runtime_session_ref().value().unwrap(),
        "turn_id":owner.runtime_turn_ref().value().unwrap(),
        "hook_event_name":"PreToolUse", "tool_name":"Bash", "tool_use_id":"help-after-final",
        "tool_input":{"command":format!("'{}' memory save --help", fixture.hook.executable.display())},
    }));
    assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    assert_eq!(c21_f_bytes(&fixture.hook), before);
}

#[test]
fn case15_document_exception_does_not_allow_mixed_writes_or_aliases() {
    let directory = TestDirectory::new();
    let fixture = seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    fs::create_dir_all(fixture.bootstrap_root.join("ody_doc")).unwrap();
    std::os::unix::fs::symlink(fixture.bootstrap_root.join("ody_doc"), fixture.bootstrap_root.join("alias")).unwrap();
    let before = c21_f_bytes(&fixture);
    for path in ["helper.md", "apps/helper.rs", "alias/03_defects_and_cases.md", "ody_doc/../starter.md"] {
        let response = c13_hook(&fixture, json!({
            "session_id":"session-old", "turn_id":"turn-stage4-owner", "cwd":fixture.bootstrap_root,
            "hook_event_name":"PreToolUse", "tool_name":"apply_patch", "tool_use_id":path,
            "tool_input":{"command":format!("*** Begin Patch\n*** Add File: {}\n+case\n*** Add File: {}\n+other\n*** End Patch",
                fixture.bootstrap_root.join("Case_15_plan.md").display(), fixture.bootstrap_root.join(path).display())},
        }));
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    }
    assert_eq!(c21_f_bytes(&fixture), before);
    let final_directory = TestDirectory::new();
    let terminal = seed_c21_f_final_close_fixture(&final_directory.0, "case15-frozen", &"4c".repeat(32));
    let (records, _) = c18_snapshot(&terminal.hook.canonical);
    let owner = records.last().unwrap().source().runtime();
    let response = c13_hook(&terminal.hook, json!({
        "session_id":owner.runtime_session_ref().value().unwrap(),"turn_id":owner.runtime_turn_ref().value().unwrap(),
        "hook_event_name":"PreToolUse","tool_name":"apply_patch","tool_use_id":"after-final",
        "tool_input":{"command":format!("*** Begin Patch\n*** Add File: {}\n+case\n*** End Patch", terminal.hook.bootstrap_root.join("Case_15_plan.md").display())},
    }));
    assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
}

#[test]
fn case15_inline_dispatch_uses_rendered_argv_and_preserves_exact_input() {
    let directory = TestDirectory::new();
    let fixture = seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::AwaitingInjection, None);
    let installed = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap()
        .resolve_dispatch_target().unwrap().executable_path().to_path_buf();
    let contract = NextOperationService::new(CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap())
        .inspect("cycle-1").unwrap();
    let rendered: serde_json::Value = serde_json::from_str(&crate::next_operation_renderer::render_actionable(
        &contract, RenderContext { executable:installed.to_str().unwrap(), database:fixture.canonical.to_str().unwrap(),
            repository_root:Some(fixture.bootstrap_root.to_str().unwrap()) },
    ).unwrap()).unwrap();
    let payload = format!("exact 한글 ' $ ` \\ CR\r\n{} tail", "검사".repeat(3400));
    assert_eq!(rendered["stdin"]["origin"], "InlineArgument");
    let slots = rendered["argv"].as_array().unwrap();
    let source_binding = rendered["argv_bindings"].as_array().unwrap().iter()
        .find(|binding| binding["input"] == rendered["stdin"]["input"]).unwrap();
    assert_eq!(source_binding["index"], slots.len() - 1);
    let mut argv = vec![installed.to_str().unwrap().to_owned()];
    argv.extend(slots.iter().enumerate().map(|(index, slot)| slot.as_str().map(str::to_owned).unwrap_or_else(|| {
        match slots[index - 1].as_str().unwrap() {
            "--record-id" => "case15-inline-source".into(),
            "--logical-agent-id" => "case15_inline".into(),
            "--purpose" => "Verify exact inline source delivery".into(),
            "--stdin-text" => payload.clone(),
            flag => panic!("unresolved {flag}"),
        }
    })));
    let command = encode_single_shell_command(&argv).unwrap();
    assert_eq!(parse_single_shell_command(&command).unwrap(), argv);
    let mut input = json!({"session_id":"session-old", "turn_id":"turn-stage4-owner",
        "hook_event_name":"PreToolUse","tool_name":"Bash","tool_use_id":"inline-source",
        "tool_input":{"command":command}});
    let admitted = case4_run_hook(&fixture, &installed, input.clone());
    assert_eq!(admitted["hookSpecificOutput"]["permissionDecision"], "allow", "{admitted}");
    input["tool_input"] = admitted["hookSpecificOutput"]["updatedInput"].clone();
    let protected = parse_single_shell_command(input["tool_input"]["command"].as_str().unwrap()).unwrap();
    with_test_hook_executable(&installed, || run_protected_cycle_with_io(&protected[2..], &mut Cursor::new([]))).unwrap();
    let (records, state) = c18_snapshot(&fixture.canonical);
    let view = DelegatedLifecycleService::project_snapshot(&records, state).unwrap();
    assert_eq!(view.injection().unwrap().stage_work_input(), payload);
    input["hook_event_name"] = json!("PostToolUse");
    input["tool_response"] = json!({"exit_code":0});
    case4_run_hook(&fixture, &installed, input);
    assert_eq!(c18_snapshot(&fixture.canonical).0, records);
    let hash_index = argv.iter().position(|arg| arg == "--stdin-sha256").unwrap();
    argv[hash_index + 1] = "0".repeat(64);
    assert!(inline_input_arguments(&argv).is_err());
}

#[test]
fn case15_known_return_projection_preserves_new_or_changed_results() {
    let directory = TestDirectory::new();
    let fixture = seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::ResultReceivedUnjudged, None);
    let original = crate::canonical_cycle_entrypoint::omission_report::inspect(
        fixture.canonical.to_str().unwrap(), "cycle-1", &fixture.bootstrap_root).unwrap();
    let payload = original["latest_final_return"]["exact_payload"].as_str().unwrap();
    let hash = Sha256Digest::of_payload(payload.as_bytes()).to_string();
    let mut known = original.clone();
    crate::canonical_cycle_entrypoint::omission_report::reference_known_return(&mut known, &hash).unwrap();
    assert_eq!(known["known_return_match"], true);
    assert!(known["latest_final_return"].get("exact_payload").is_none());
    assert_eq!(known["latest_final_return"]["record_id"], original["latest_final_return"]["record_id"]);
    assert_eq!(known["instructions"], original["instructions"]);
    assert_eq!(known["latest_final_return"]["reused_payload"]["byte_length"], payload.len());
    let mut unknown = original.clone();
    crate::canonical_cycle_entrypoint::omission_report::reference_known_return(&mut unknown, &"0".repeat(64)).unwrap();
    assert_eq!(unknown["known_return_match"], false);
    assert_eq!(unknown["latest_final_return"], original["latest_final_return"]);
}

#[test]
fn case15_inline_plan_rejects_extra_stdin_and_replays_without_new_records() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(&directory.0, "case15-inline-plan", &"4b".repeat(32), RecoveryFixtureState::OrchestraPlan);
    let installed = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap()
        .resolve_dispatch_target().unwrap().executable_path().to_path_buf();
    let payload = "계획 ' 원문\r\nlast";
    let mut argv = case4_plan_argv(&fixture, &installed, payload.as_bytes());
    for flag in ["--stdin-sha256", "--stdin-byte-length", "--plan-sha256", "--plan-byte-length"] {
        let slot = argv.iter().position(|arg| arg == flag).unwrap() + 1;
        argv[slot] = "auto".into();
    }
    argv.extend(["--stdin-text".into(), payload.into()]);
    let before = c18_snapshot(&fixture.canonical).0;
    let mut committed = None;
    for (call, extra, success) in [("extra", b"x".as_slice(), false), ("exact", b"".as_slice(), true), ("replay", b"".as_slice(), true)] {
        let mut input = json!({"session_id":"session-old","turn_id":"turn-old","hook_event_name":"PreToolUse",
            "tool_name":"Bash","tool_use_id":call,"tool_input":{"command":encode_single_shell_command(&argv).unwrap()}});
        let admitted = case4_run_hook(&fixture, &installed, input.clone());
        assert_eq!(admitted["hookSpecificOutput"]["permissionDecision"], "allow", "{admitted}");
        input["tool_input"] = admitted["hookSpecificOutput"]["updatedInput"].clone();
        let protected = parse_single_shell_command(input["tool_input"]["command"].as_str().unwrap()).unwrap();
        let outcome = with_test_hook_executable(&installed, || run_protected_cycle_with_io(&protected[2..], &mut Cursor::new(extra)));
        assert_eq!(outcome.is_ok(), success, "{outcome:?}");
        input["hook_event_name"] = json!("PostToolUse");
        input["tool_response"] = json!({"exit_code":if success {0} else {1}});
        case4_run_hook(&fixture, &installed, input);
        let records = c18_snapshot(&fixture.canonical).0;
        if !success { assert_eq!(records, before); }
        else if let Some(ref previous) = committed { assert_eq!(&records, previous); }
        else {
            let plan = DelegatedPlanAuthority::decode(records.last().unwrap().source().payload()).unwrap();
            assert_eq!(plan.orchestra_plan(), payload);
            committed = Some(records);
        }
    }
}

#[test]
fn case15_stored_plan_judgment_preserves_authority_bytes_and_replay() {
    for kind in ["plan-ready", "plan-revision-required"] {
        let directory = TestDirectory::new();
        let fixture = seed_recovery_fixture(
            &directory.0, "case15-stored-plan", &"4e".repeat(32), RecoveryFixtureState::OrchestraPlan,
        );
        let installed = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap()
            .resolve_dispatch_target().unwrap().executable_path().to_path_buf();
        let payload = "검토한 계획 ' 원문\r\nlast";
        let plan_args = ["plan", "--db", fixture.canonical.to_str().unwrap(), "--cycle-id", "cycle-1",
            "--record-id", "stored-plan", "--revision", "revision-1", "--plan-sha256",
            &Sha256Digest::of_payload(payload.as_bytes()).to_string(), "--plan-byte-length", &payload.len().to_string()]
            .map(str::to_owned);
        crate::canonical_cycle_entrypoint::run_protected(&plan_args, payload.as_bytes().to_vec()).unwrap();
        let (records, _) = c18_snapshot(&fixture.canonical);
        let contract = NextOperationService::new(
            CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
        ).inspect("cycle-1").unwrap();
        assert_eq!(contract.operation(), Some(NextOperation::SubmitJudgment));
        let intent = operation_intent(&contract, RenderContext {
            executable: installed.to_str().unwrap(), database: fixture.canonical.to_str().unwrap(),
            repository_root: Some(fixture.bootstrap_root.to_str().unwrap()),
        }).unwrap();
        assert_eq!(intent.stdin_binding().unwrap().exact_byte_length(), Some(0));
        assert_eq!(intent.stdin_binding().unwrap().maximum_byte_length(), 0);
        let mut argv = vec![installed.to_str().unwrap().to_owned()];
        argv.extend(intent.argv_slots().iter().enumerate().map(|(i, value)| {
            value.clone().unwrap_or_else(|| match intent.argv_slots()[i - 1].as_deref().unwrap() {
                "--record-id" => "stored-plan-judgment".to_owned(),
                "--kind" => kind.to_owned(),
                "--rationale" => "reviewed the exact current plan; preserve the explicit decision".to_owned(),
                option => panic!("unexpected unresolved input: {option}"),
            })
        }));
        let source_index = argv.iter().position(|arg| arg == "--source-record-id").unwrap() + 1;
        assert_eq!(argv[source_index], "stored-plan");
        let before = c21_f_bytes(&fixture);
        let pre = |argv: &[String], call: &str, session: &str| case4_run_hook(&fixture, &installed, json!({
            "session_id":session, "turn_id":"turn-old", "hook_event_name":"PreToolUse",
            "tool_name":"Bash", "tool_use_id":call,
            "tool_input":{"command":encode_single_shell_command(argv).unwrap()},
        }));
        let mut wrong = argv.clone();
        wrong[source_index] = records.first().unwrap().source().record_id().to_owned();
        assert_eq!(pre(&wrong, "wrong-source", "session-old")["hookSpecificOutput"]["permissionDecision"], "deny");
        let mut wrong_kind = argv.clone();
        let kind_index = wrong_kind.iter().position(|arg| arg == "--kind").unwrap() + 1;
        wrong_kind[kind_index] = "clarification-required".to_owned();
        assert_eq!(pre(&wrong_kind, "wrong-stage-decision", "session-old")["hookSpecificOutput"]["permissionDecision"], "deny");
        assert_eq!(pre(&argv, "wrong-owner", "different-session")["hookSpecificOutput"]["permissionDecision"], "deny");
        assert_eq!(c21_f_bytes(&fixture), before);
        for (call, extra, success) in [
            ("unexpected-payload", b"extra".as_slice(), false),
            ("fresh-stored-plan", b"".as_slice(), true),
            ("replay-stored-plan", b"".as_slice(), true),
        ] {
            let response = pre(&argv, call, "session-old");
            assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "allow", "{kind}: {response}");
            let rewritten = response["hookSpecificOutput"]["updatedInput"].clone();
            let protected = parse_single_shell_command(rewritten["command"].as_str().unwrap()).unwrap();
            let outcome = with_test_hook_executable(&installed, || {
                run_protected_cycle_with_io(&protected[2..], &mut Cursor::new(extra))
            });
            assert_eq!(outcome.is_ok(), success, "{kind}: {outcome:?}");
            if !success { assert_eq!(c21_f_bytes(&fixture), before); }
            case4_run_hook(&fixture, &installed, json!({
                "session_id":"session-old", "turn_id":"turn-old", "hook_event_name":"PostToolUse",
                "tool_name":"Bash", "tool_use_id":call, "tool_input":rewritten,
                "tool_response":{"exit_code":if success {0} else {1}},
            }));
        }
        let (after, state) = c18_snapshot(&fixture.canonical);
        assert_eq!(after.len(), records.len() + 1, "exact replay must not append another judgment");
        let judgment = after.last().unwrap();
        assert_eq!(judgment.source().payload(), payload.as_bytes());
        assert_eq!(judgment.source().related_source_record_ids(), ["stored-plan"]);
        match kind {
            "plan-ready" => assert!(matches!(state.view(), CycleStateView::Waiting {
                reason: WaitReason::UserApproval, ..
            })),
            _ => {
                let mut next_plan = plan_args.clone();
                next_plan[6] = "new-plan".to_owned();
                next_plan[8] = "revision-2".to_owned();
                crate::canonical_cycle_entrypoint::run_protected(&next_plan, payload.as_bytes().to_vec()).unwrap();
                let before_stale = c18_snapshot(&fixture.canonical).0;
                let stale = ["judge", "--db", fixture.canonical.to_str().unwrap(), "--cycle-id", "cycle-1",
                    "--record-id", "stale-judgment", "--kind", "plan-ready", "--rationale", "stale plan",
                    "--source-record-id", "stored-plan"].map(str::to_owned);
                let error = crate::canonical_cycle_entrypoint::run_protected(&stale, Vec::new()).unwrap_err();
                assert!(error.to_string().contains("현재 Stage 2 계획"), "{error}");
                assert_eq!(c18_snapshot(&fixture.canonical).0, before_stale);
            }
        }
    }
}

#[test]
fn case15_verification_environment_preserves_the_declared_runtime_paths() {
    let directory = TestDirectory::new();
    let fixture = seed_report_fixture_until(&directory.0, None, false, true);
    let temporary = fixture.project_root.join("target/custom-tmp");
    let args = ["dispatch", "--db", fixture.canonical.to_str().unwrap(), "--cycle-id", "cycle-1",
        "--record-id", "case15-paths", "--dispatch-id", "case15-paths-dispatch", "--logical-agent-id", "test",
        "--purpose", "Preserve approved runtime paths", "--repo-root", fixture.bootstrap_root.to_str().unwrap()].map(str::to_owned);
    let work = serde_json::to_vec(&json!({"instructions":"focused verification",
        "runtime_paths":{"TMPDIR":temporary,"product_generated":["approved-output"]},
        "verification_evidence_files":["execution/result.json"]})).unwrap();
    crate::canonical_cycle_entrypoint::run_protected(&args, work.clone()).unwrap();
    let (records, _) = c18_snapshot(&fixture.canonical);
    let injection = CompleteDelegatedInjection::decode(records.last().unwrap().source().payload()).unwrap();
    assert_eq!(injection.stage_work_input().as_bytes(), work);
    let fields = ody_domain::canonical_delegation::read_delegated_prompt_fields(injection.exact_prompt()).unwrap();
    let cautions = fields.iter().find(|(key, _)| *key == "cautions").unwrap().1;
    assert!(cautions.contains(temporary.to_str().unwrap()));
    assert!(cautions.contains("approved-output"));
    assert!(!cautions.contains("target/ody-verification"));
}

#[test]
fn case15_verification_environment_preserves_free_form_work_input_and_replay() {
    for work in ["기존 일반 텍스트 검사 지시\nKeep the exact input.", "[\"existing work item\"]"] {
        let directory = TestDirectory::new();
        let fixture = seed_report_fixture_until(&directory.0, None, false, true);
        let args = ["dispatch", "--db", fixture.canonical.to_str().unwrap(), "--cycle-id", "cycle-1",
            "--record-id", "case15-free-form", "--dispatch-id", "case15-free-form-dispatch", "--logical-agent-id", "test",
            "--purpose", "Preserve the existing verification input contract", "--repo-root", fixture.bootstrap_root.to_str().unwrap()].map(str::to_owned);
        crate::canonical_cycle_entrypoint::run_protected(&args, work.as_bytes().to_vec()).unwrap();
        let (records, _) = c18_snapshot(&fixture.canonical);
        let injection = CompleteDelegatedInjection::decode(records.last().unwrap().source().payload()).unwrap();
        assert_eq!(injection.stage_work_input(), work);
        let fields = ody_domain::canonical_delegation::read_delegated_prompt_fields(injection.exact_prompt()).unwrap();
        let cautions = fields.iter().find(|(key, _)| *key == "cautions").unwrap().1;
        assert!(cautions.contains(fixture.bootstrap_root.join(".xavi/validation/cycle-1/stage8-attempt8/tmp").to_str().unwrap()));
        crate::canonical_cycle_entrypoint::run_protected(&args, work.as_bytes().to_vec()).unwrap();
        assert_eq!(c18_snapshot(&fixture.canonical).0, records);
    }
}
