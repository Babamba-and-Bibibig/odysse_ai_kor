use super::*;
use serde_json::json;
use ody_application::ports::raw_evidence_reader::RawEvidenceReader;
use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;

fn case1_wait(arguments: serde_json::Value, call: &str) -> serde_json::Value {
    json!({"session_id":"session-old", "turn_id":"turn-stage4-owner",
        "hook_event_name":"PreToolUse", "tool_name":"collaboration.wait_agent",
        "tool_use_id":call, "tool_input":arguments})
}

#[test]
fn case1_wait_input_reaches_real_hook_and_keeps_request_decision_and_result_separate() {
    for phase in [Stage4RecoveryPhase::DispatchPreObserved, Stage4RecoveryPhase::RuntimeBound] {
        let directory = TestDirectory::new();
        let fixture = seed_stage4_recovery_fixture(&directory.0, phase, None);
        let before = c21_f_bytes(&fixture);
        for (index, arguments) in [json!({}), json!({"timeout_ms":60_000})].into_iter().enumerate() {
            let input = case1_wait(arguments.clone(), &format!("case1-wait-{index}"));
            let response = activity_trace::c13_hook(&fixture, input.clone());
            assert_eq!(response["hookSpecificOutput"]["updatedInput"], json!({"timeout_ms":3_600_000}), "{response}");
            assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "allow");
            // Host consumption is observed separately from the proposed input. An expiry
            // is still an expiry, not worker failure, approval, or permission to relaunch.
            let mut post = input.clone();
            post["hook_event_name"] = json!("PostToolUse");
            post["tool_input"] = response["hookSpecificOutput"]["updatedInput"].clone();
            post["tool_response"] = json!({"message":"Wait timed out.", "timed_out":true});
            activity_trace::c13_hook(&fixture, post);
            let rows = SqliteRawEvidenceReader::open_read_only(fixture.bootstrap_root.join(".xavi/development_trace.sqlite3"))
                .unwrap().list_cycle("cycle-1").unwrap();
            let decision = rows.iter().filter(|r| r.kind_raw == "XaviPreToolDecision")
                .map(|r| serde_json::from_str::<serde_json::Value>(&r.body).unwrap())
                .find(|v| v["requested_input"] == arguments).expect("recorded rewrite proposal");
            assert_eq!(decision["updated_input"], json!({"timeout_ms":3_600_000}));
            assert_eq!(decision["execution_confirmed"], false);
            assert!(rows.iter().filter(|r| r.kind_raw == "PreToolUse").any(|r|
                CodexHookInput::read_stored(r.body.as_bytes()).unwrap().tool_activity().unwrap().input == &arguments));
            assert_eq!(c21_f_bytes(&fixture), before);
        }
    }
}

#[test]
fn case1_wait_input_preserves_review_authority_and_non_wait_scopes() {
    for phase in [Stage4RecoveryPhase::AwaitingInjection, Stage4RecoveryPhase::DispatchReserved,
        Stage4RecoveryPhase::ResultReceivedUnjudged] {
        let directory = TestDirectory::new();
        let fixture = seed_stage4_recovery_fixture(&directory.0, phase, None);
        let before = c21_f_bytes(&fixture);
        let response = activity_trace::c13_hook(&fixture, case1_wait(json!({"timeout_ms":60_000}), "case1-no-wait"));
        assert!(response["hookSpecificOutput"]["updatedInput"].is_null(), "{response}");
        assert_eq!(c21_f_bytes(&fixture), before);
    }
    let directory = TestDirectory::new();
    let fixture = seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let before = c21_f_bytes(&fixture);
    let mut variants = Vec::new();
    for arguments in [json!({"timeout_ms":3_600_000}), json!({"timeout_ms":7_200_000}),
        json!({"timeout_ms":0}), json!({"timeout_ms":-1}), json!({"timeout_ms":"60000"})] {
        variants.push(case1_wait(arguments, "case1-preserve-input"));
    }
    let mut old_root = case1_wait(json!({"timeout_ms":60_000}), "case1-old-root");
    old_root["turn_id"] = json!("unowned-turn");
    variants.push(old_root);
    let mut child = case1_wait(json!({"timeout_ms":60_000}), "case1-child");
    child["agent_id"] = json!("unrelated-child");
    variants.push(child);
    let mut other_tool = case1_wait(json!({"timeout_ms":60_000}), "case1-other-tool");
    other_tool["tool_name"] = json!("clock.sleep");
    variants.push(other_tool);
    for (index, mut input) in variants.into_iter().enumerate() {
        input["tool_use_id"] = json!(format!("case1-excluded-{index}"));
        let response = activity_trace::c13_hook(&fixture, input);
        assert!(response["hookSpecificOutput"]["updatedInput"].is_null(), "{response}");
    }
    assert_eq!(c21_f_bytes(&fixture), before);
}

#[test]
fn case1_wait_input_respects_configured_host_user_ceiling_and_disable() {
    let directory = TestDirectory::new();
    let fixture = seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let before = c21_f_bytes(&fixture);
    let policy = fixture.bootstrap_root.join(".xavi/codex-hooks/wait-policy.json");
    for (index, (setting, expected)) in [
        (r#"{"max_timeout_ms":20000}"#, Some(20_000)),
        (r#"{"max_timeout_ms":10000}"#, None),
        (r#"{"max_timeout_ms":0}"#, None),
        (r#"{"max_timeout_ms":9000}"#, None),
        (r#"{"max_timeout_ms":3600001}"#, None),
        (r#"{"max_timeout_ms":"invalid"}"#, None),
        (r#"{"unknown_policy":true}"#, None),
    ].into_iter().enumerate() {
        fs::write(&policy, setting).unwrap();
        let response = activity_trace::c13_hook(&fixture, case1_wait(json!({"timeout_ms":10_000}), &format!("case1-config-{index}")));
        assert_eq!(response["hookSpecificOutput"]["updatedInput"]["timeout_ms"].as_u64(), expected, "{response}");
        assert_eq!(fs::read_to_string(&policy).unwrap(), setting);
        assert_eq!(c21_f_bytes(&fixture), before);
    }
}

#[test]
fn case1_wait_input_unconfirmed_or_rejected_proposal_is_not_repeated() {
    for observed in [None,
        Some((json!({"timeout_ms":60_000}), json!({"timed_out":true,"message":"Wait timed out."}))),
        Some((json!({"timeout_ms":3_600_000}), json!({"isError":true,"message":"unsupported wait limit"}))),
        Some((json!({"timeout_ms":3_600_000}), json!({"message":"unknown future response"}))),
    ] {
        let directory = TestDirectory::new();
        let fixture = seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
        let before = c21_f_bytes(&fixture);
        let first = case1_wait(json!({"timeout_ms":60_000}), "host-first");
        let response = activity_trace::c13_hook(&fixture, first.clone());
        assert_eq!(response["hookSpecificOutput"]["updatedInput"]["timeout_ms"], 3_600_000);
        // Exact re-delivery of the same hook remains idempotent before a Post exists.
        let replay = activity_trace::c13_hook(&fixture, first.clone());
        assert_eq!(replay["hookSpecificOutput"]["updatedInput"], response["hookSpecificOutput"]["updatedInput"]);
        if let Some((arguments, result)) = observed {
            let mut post = first;
            post["hook_event_name"] = json!("PostToolUse");
            post["tool_input"] = arguments;
            post["tool_response"] = result;
            activity_trace::c13_hook(&fixture, post);
        }
        for call in ["host-next", "host-next-again"] {
            let response = activity_trace::c13_hook(&fixture, case1_wait(json!({"timeout_ms":60_000}), call));
            assert!(response["hookSpecificOutput"]["updatedInput"].is_null(),
                "unconfirmed/failed proposal must not keep rewriting subsequent calls: {response}");
        }
        assert_eq!(c21_f_bytes(&fixture), before);
    }
}

#[test]
fn case1_wait_input_late_confirmation_and_lower_policy_use_actual_consumption() {
    let directory = TestDirectory::new();
    let fixture = seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let before = c21_f_bytes(&fixture);
    let first = case1_wait(json!({"timeout_ms":10_000}), "host-late-first");
    let proposed = activity_trace::c13_hook(&fixture, first.clone())["hookSpecificOutput"]["updatedInput"].clone();
    assert_eq!(proposed["timeout_ms"], 3_600_000);
    let unconfirmed = activity_trace::c13_hook(&fixture, case1_wait(json!({"timeout_ms":10_000}), "host-late-next"));
    assert!(unconfirmed["hookSpecificOutput"]["updatedInput"].is_null());
    let mut post = first;
    post["hook_event_name"] = json!("PostToolUse");
    post["tool_input"] = proposed;
    // This fixture tests actual receive-window consumption, not worker state.
    // User-input recovery and its real host observation are covered by Case3.
    post["tool_response"] = json!({"timed_out":true,"message":"Wait timed out."});
    activity_trace::c13_hook(&fixture, post);
    let confirmed = activity_trace::c13_hook(&fixture, case1_wait(json!({"timeout_ms":10_000}), "host-confirmed-next"));
    assert_eq!(confirmed["hookSpecificOutput"]["updatedInput"]["timeout_ms"], 3_600_000);
    // An explicitly corrected lower ceiling is a different proposal, even if the
    // preceding larger proposal never produced a Post. It does not replay that call.
    fs::write(fixture.bootstrap_root.join(".xavi/codex-hooks/wait-policy.json"), r#"{"max_timeout_ms":20000}"#).unwrap();
    let corrected = activity_trace::c13_hook(&fixture, case1_wait(json!({"timeout_ms":10_000}), "host-lower-ceiling"));
    assert_eq!(corrected["hookSpecificOutput"]["updatedInput"]["timeout_ms"], 20_000);
    assert_eq!(c21_f_bytes(&fixture), before);
}

#[test]
fn case1_wait_input_leaves_stage3_and_unbound_user_waits_unchanged() {
    for state in [RecoveryFixtureState::UserApproval, RecoveryFixtureState::UnboundUserApproval] {
        let directory = TestDirectory::new();
        let fixture = seed_recovery_fixture(&directory.0, "case1-user-wait", &"91".repeat(32), state);
        let before = c21_f_bytes(&fixture);
        let mut input = case1_wait(json!({"timeout_ms":60_000}), "case1-user-wait");
        input["turn_id"] = json!("turn-old");
        let response = activity_trace::c13_hook(&fixture, input);
        assert!(response["hookSpecificOutput"]["updatedInput"].is_null(), "{response}");
        assert_eq!(c21_f_bytes(&fixture), before);
    }
}

#[test]
fn case5_queue_message_denies_formal_session_turns() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let (records, state) = c18_snapshot(&fixture.canonical);
    let view = DelegatedLifecycleService::project_snapshot(&records, state).unwrap();
    let target = view.runtime_agent_id().unwrap();
    let recovery = json!({"session_id":"session-old", "turn_id":"new-owner-turn",
        "hook_event_name":"UserPromptSubmit", "prompt":format!("확인 후 {FORMAL_CYCLE_RECOVERY_MARKER} 이어가자")});
    let response = activity_trace::c13_hook(&fixture, recovery.clone());
    assert!(!response.to_string().contains("\"decision\":\"block\""), "{response}");
    let recovered = c18_snapshot(&fixture.canonical);
    assert_eq!(recovered.1, state);
    assert_eq!(
        recovered.0.last().unwrap().source().payload(),
        serde_json::to_vec(&recovery).unwrap()
    );
    for (turn, name, denied) in [
        ("new-owner-turn", "collaborationsend_message", true),
        ("turn-stage4-owner", "collaborationsend_message", true),
        ("casual-turn", "collaborationsend_message", true),
        ("new-owner-turn", "collaborationfollowup_task", true),
    ] {
        let event = json!({"session_id":"session-old", "turn_id":turn,
            "hook_event_name":"PreToolUse", "tool_name":name, "tool_use_id":format!("{turn}-{name}"),
            "tool_input":{"target":target, "message":"transport-message"}});
        let output = activity_trace::c13_hook(&fixture, event);
        assert_eq!(
            output["hookSpecificOutput"]["permissionDecision"] == "deny",
            denied,
            "{output}"
        );
    }
    assert_eq!(c18_snapshot(&fixture.canonical), recovered);
}

#[test]
fn case5_queue_message_denies_maintenance_delegation_without_canonical_read() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "case5-unbound-message",
        "9192939495969798999a9b9c9d9e9fa09192939495969798999a9b9c9d9e9fa0",
        RecoveryFixtureState::UnboundUserApproval,
    );
    let event = json!({"session_id":"session-old", "turn_id":"casual-turn",
        "hook_event_name":"PreToolUse", "tool_name":"send_message",
        "tool_use_id":"unbound-message", "tool_input":{"target":"worker", "message":"private"}});
    let journal = fixture.canonical.with_extension("sqlite3-journal");
    fs::create_dir(&journal).unwrap();
    let output = activity_trace::c13_hook(&fixture, event.clone());
    assert_eq!(output["hookSpecificOutput"]["permissionDecision"], "deny", "{output}");
    assert!(output["systemMessage"].as_str().unwrap().contains("일반모드"));
    fs::remove_dir(journal).unwrap();
    let mut followup = event;
    followup["tool_name"] = json!("followup_task");
    followup["tool_use_id"] = json!("unbound-followup");
    let output = activity_trace::c13_hook(&fixture, followup);
    assert_eq!(output["hookSpecificOutput"]["permissionDecision"], "deny", "{output}");
}

#[test]
fn case15_active_delegation_control_boundary() {
    for phase in [Stage4RecoveryPhase::DispatchPreObserved, Stage4RecoveryPhase::RuntimeBound] {
        let directory = TestDirectory::new();
        let fixture = seed_stage4_recovery_fixture(&directory.0, phase, None);
        let before = c21_f_bytes(&fixture);
        let (records, state) = c18_snapshot(&fixture.canonical);
        let view = DelegatedLifecycleService::project_snapshot(&records, state).unwrap();
        let logical = view.injection().unwrap().logical_agent_id();
        let mut targets = vec![logical.to_owned(), format!("/root/{logical}")];
        targets.extend(view.runtime_agent_id().map(str::to_owned));
        for (index, target) in targets.iter().enumerate() {
            for name in [
                "interrupt_agent",
                "collaboration.interrupt_agent",
                "collaboration_interrupt_agent",
                "collaborationinterrupt_agent",
                "collaborationsend_message",
            ] {
                let raw = json!({"session_id":"session-old", "turn_id":"turn-stage4-owner",
                    "hook_event_name":"PreToolUse", "tool_use_id":format!("c15-{index}-{name}"),
                    "tool_name":name, "tool_input":{"target":target,"message":"opaque"}});
                let output = activity_trace::c13_hook(&fixture, raw.clone());
                assert_eq!(
                    output["hookSpecificOutput"]["permissionDecision"] == "deny",
                    true,
                    "{output}"
                );
                let mut unrelated = raw;
                unrelated["tool_use_id"] = json!(format!("other-{index}-{name}"));
                unrelated["tool_input"]["target"] = json!(format!("other/{target}"));
                let unrelated = activity_trace::c13_hook(&fixture, unrelated);
                assert_eq!(
                    unrelated["hookSpecificOutput"]["permissionDecision"] == "deny",
                    name == "collaborationsend_message",
                    "{unrelated}"
                );
            }
        }
        let path = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
        let rows =
            SqliteRawEvidenceReader::open_read_only(&path).unwrap().list_cycle("cycle-1").unwrap();
        assert!(rows.iter().any(|row| row.summary == "PreToolUse interrupt_agent"));
        assert!(rows.iter().any(|row| row.body.contains("실제 최종 반환까지 기다려야 합니다")));
        fs::create_dir(path.with_extension("sqlite3-journal")).unwrap();
        for name in ["interrupt_agent", "send_message"] {
            let raw = json!({"session_id":"session-old", "turn_id":"turn-stage4-owner",
                "hook_event_name":"PreToolUse", "tool_use_id":format!("c15-write-failed-{name}"), "tool_name":name,
                "tool_input":{"target":logical, "message":"not-stored"}});
            let output = activity_trace::c13_hook(&fixture, raw);
            assert_eq!(
                output["hookSpecificOutput"]["permissionDecision"] == "deny",
                true,
                "{output}"
            );
            assert!(output["systemMessage"].as_str().unwrap().contains("활동 기록 실패"));
            assert!(!output.to_string().contains("not-stored"));
        }
        assert_eq!(c21_f_bytes(&fixture), before);
    }
}

#[test]
fn case5_queue_message_denies_aliases_targets_and_delegation_phases() {
    for phase in
        [Stage4RecoveryPhase::AwaitingInjection, Stage4RecoveryPhase::ResultReceivedUnjudged]
    {
        let directory = TestDirectory::new();
        let fixture = seed_stage4_recovery_fixture(&directory.0, phase, None);
        let before = c21_f_bytes(&fixture);
        for name in [
            "send_message",
            "collaboration.send_message",
            "collaboration_send_message",
            "collaborationsend_message",
        ] {
            for target in ["/root", "previous-worker", "unrelated-worker"] {
                let raw = json!({"session_id":"session-old", "turn_id":"turn-stage4-owner",
                    "hook_event_name":"PreToolUse", "tool_use_id":format!("{name}-{target}"),
                    "tool_name":name, "tool_input":{"target":target, "message":"private-body"}});
                let output = activity_trace::c13_hook(&fixture, raw.clone());
                assert_eq!(output["hookSpecificOutput"]["permissionDecision"], "deny");
                assert!(!output.to_string().contains("private-body"));
                let replay = activity_trace::c13_hook(&fixture, raw);
                assert_eq!(replay["hookSpecificOutput"]["permissionDecision"], "deny");
                assert!(replay.get("systemMessage").is_none());
            }
        }
        assert_eq!(c21_f_bytes(&fixture), before);
    }
}
