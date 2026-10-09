use super::*;
use serde_json::json;
use ody_application::ports::raw_evidence_reader::RawEvidenceReader;
use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;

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
