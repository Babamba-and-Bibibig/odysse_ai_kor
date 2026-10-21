use super::super::activity_trace::ActivityTrace;
use super::activity_trace::c13_hook;
use super::*;
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

const START: u128 = 1_000;
const INTERVAL: u128 = 300_000_000_000;

fn aged_fixture(directory: &TestDirectory) -> WaitingRecoveryFixture {
    let fixture = seed_recovery_fixture(
        &directory.0,
        "progress-real-hook",
        &"94".repeat(32),
        RecoveryFixtureState::Prepared,
    );
    let start = json!({"session_id":"session-old", "turn_id":"turn-old",
        "hook_event_name":"UserPromptSubmit", "prompt":format!("{FORMAL_CYCLE_START_MARKER} report fixture")});
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "progress-first-request".into(),
            cycle_id: "cycle-1".into(),
            source_ref: "test:progress-first-request".into(),
            stage: CanonicalStage::UserRequest,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: format!("unix-nanos:{}", now - INTERVAL - 60_000_000_000),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", "session-old").unwrap(),
                ProvenanceRef::known("runtime_turn_ref", "turn-old").unwrap(),
                ProvenanceRef::known("logical_agent_id", "xavi-user").unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: Vec::new(),
        },
        serde_json::to_vec(&start).unwrap(),
    )
    .unwrap();
    let authority =
        RecoveryAuthority::new(fixture.project_root.to_str().unwrap(), "session-old", "orchestra")
            .unwrap();
    ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory.open_existing(&fixture.canonical).unwrap(),
    ))
    .append_request("cycle-1", &source, &authority)
    .unwrap();
    reconcile_exact_formal_prompt_replay(
        &CodexHookInput::parse(serde_json::to_vec(&start).unwrap()).unwrap(),
        &fixture.canonical,
        &c18_root(&fixture),
    )
    .unwrap();
    fixture
}

fn delivered_reports(fixture: &WaitingRecoveryFixture) -> usize {
    use ody_application::ports::raw_evidence_reader::RawEvidenceReader;
    use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;
    SqliteRawEvidenceReader::open_read_only(
        fixture.bootstrap_root.join(".xavi/development_trace.sqlite3"),
    )
    .unwrap()
    .list_cycle("cycle-1")
    .unwrap()
    .iter()
    .filter(|row| row.kind_raw == "ProgressReportContextDelivered")
    .count()
}

#[test]
fn case21_progress_real_hook_output_failure_and_next_event_retry() {
    struct FailedOutput {
        fail_write: bool,
    }
    impl std::io::Write for FailedOutput {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.fail_write {
                Err(std::io::Error::other("test write failed"))
            } else {
                Ok(bytes.len())
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::other("test flush failed"))
        }
    }
    let directory = TestDirectory::new();
    let fixture = aged_fixture(&directory);
    let before = c21_f_bytes(&fixture);
    for (call, fail_write) in [("failed-write", true), ("failed-flush", false)] {
        let input = event("turn-old", call);
        let result = with_test_hook_executable(&fixture.executable, || {
            run_with_io(
                &[
                    "handle-project".into(),
                    "--repo-root".into(),
                    fixture.bootstrap_root.to_str().unwrap().into(),
                    "--installation-id".into(),
                    fixture.installation_id.clone(),
                ],
                &mut input.raw(),
                &mut FailedOutput { fail_write },
            )
        });
        assert!(result.unwrap_err().to_string().contains(if fail_write {
            "test write failed"
        } else {
            "test flush failed"
        }));
        assert_eq!(delivered_reports(&fixture), 0);
    }
    let input: Value = serde_json::from_slice(event("turn-old", "delivered").raw()).unwrap();
    let output = c13_hook(&fixture, input.clone());
    assert!(
        output["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("5분주기 중간보고")
    );
    assert_eq!(output["hookSpecificOutput"]["hookEventName"], "PostToolUse");
    assert_eq!(delivered_reports(&fixture), 1);
    for event in [input, serde_json::from_slice(event("turn-old", "fresh-event").raw()).unwrap()] {
        let output = c13_hook(&fixture, event);
        assert!(!output.to_string().contains("5분주기 중간보고"));
        assert_eq!(delivered_reports(&fixture), 1);
    }
    assert_eq!(c21_f_bytes(&fixture), before);
}

#[test]
fn case21_progress_real_pre_and_prompt_events_use_canonical_start() {
    for mut event in [
        json!({"session_id":"session-old", "turn_id":"turn-old", "hook_event_name":"PreToolUse",
            "tool_name":"Bash", "tool_use_id":"real-pre", "tool_input":{"command":"pwd"}}),
        json!({"session_id":"session-old", "turn_id":"turn-new", "hook_event_name":"UserPromptSubmit",
            "prompt":"Continue the already approved work"}),
    ] {
        let directory = TestDirectory::new();
        let fixture = aged_fixture(&directory);
        event["cwd"] = json!(fixture.project_root);
        let output = c13_hook(&fixture, event.clone());
        assert_ne!(output["decision"], "block", "{output}");
        assert_ne!(output["hookSpecificOutput"]["permissionDecision"], "deny", "{output}");
        assert_eq!(output["hookSpecificOutput"]["hookEventName"], event["hook_event_name"]);
        assert!(
            output["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .unwrap()
                .contains("5분주기 중간보고")
        );
        assert_eq!(delivered_reports(&fixture), 1);
    }
}

fn event(turn: &str, name: &str) -> CodexHookInput {
    CodexHookInput::parse(
        json!({"session_id":"session-old", "turn_id":turn,
        "hook_event_name":"PostToolUse", "tool_name":"Bash", "tool_use_id":name,
        "tool_input":{"command":"pwd"}, "tool_response":{"exit_code":0}})
        .to_string()
        .as_bytes(),
    )
    .unwrap()
}

fn trace(fixture: &WaitingRecoveryFixture, input: &CodexHookInput) -> ActivityTrace {
    let mut trace = with_test_hook_executable(&fixture.executable, || {
        ActivityTrace::resolve(
            &[
                "--repo-root".into(),
                fixture.bootstrap_root.to_str().unwrap().into(),
                "--installation-id".into(),
                fixture.installation_id.clone(),
            ],
            input,
        )
    })
    .unwrap()
    .unwrap();
    trace.observe_tool(input).unwrap();
    // The clock is injected; historical fixture timestamps need not be rewritten.
    trace.report_started_at = Some(START);
    trace
}

#[test]
fn case21_progress_boundary_output_retry_and_concurrent_dedup_preserve_control() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "progress",
        &"91".repeat(32),
        RecoveryFixtureState::OrchestraPlan,
    );
    let input = event("turn-old", "progress-event");
    let trace = trace(&fixture, &input);
    let before = c21_f_bytes(&fixture);
    let response =
        CodexHookResponse::AddPostToolContext { context: "original tool context".into() }
            .with_notice("original notice");
    let prepare = |now| trace.prepare_progress_report(&input, &response, Some(false), now).unwrap();
    for now in [START - 1, START, START + INTERVAL - 1] {
        assert!(prepare(now).is_none());
    }
    let draft = prepare(START + INTERVAL).unwrap();
    let original: Value = serde_json::from_slice(&response.encode(&input).unwrap()).unwrap();
    let output: Value =
        serde_json::from_slice(&draft.decorate(&serde_json::to_vec(&original).unwrap()).unwrap())
            .unwrap();
    assert_eq!(output["systemMessage"], original["systemMessage"]);
    assert_eq!(output["hookSpecificOutput"]["hookEventName"], "PostToolUse");
    assert!(
        output["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .starts_with("original tool context\n\n5분주기")
    );
    assert!(prepare(START + INTERVAL).is_none(), "concurrent output must not duplicate");
    drop(draft); // Failed stdout: no delivery receipt, next actual event can retry.
    let draft = prepare(START + INTERVAL + 1).unwrap();
    draft.acknowledge().unwrap();
    drop(draft);
    assert!(prepare(START + 2 * INTERVAL - 1).is_none());
    assert!(prepare(START + 4 * INTERVAL).is_none(), "time alone is not progress");
    assert!(prepare(START + 4 * INTERVAL + 1).is_none());
    assert_eq!(
        c21_f_bytes(&fixture),
        before,
        "reports must not mutate workflow/history/installation"
    );
}

fn wait_event(call: &str, phase: &str, response: Value) -> CodexHookInput {
    let mut value = json!({"session_id":"session-old", "turn_id":"turn-old",
        "hook_event_name":phase, "tool_name":"collaboration.wait_agent", "tool_use_id":call,
        "tool_input":{"timeout_ms":60000}});
    if phase == "PostToolUse" { value["tool_response"] = response; }
    CodexHookInput::parse(value.to_string().as_bytes()).unwrap()
}

#[test]
fn case1_progress_74_slots_of_unchanged_waits_keep_raw_without_more_reports() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0, "case1-wait", &"95".repeat(32), RecoveryFixtureState::UserApproval,
    );
    let response = CodexHookResponse::Continue;
    let before = c21_f_bytes(&fixture);
    for slot in 1..=74 {
        for phase in ["PreToolUse", "PostToolUse"] {
            let input = wait_event(&format!("wait-{slot}"), phase, json!({"timed_out":true,"message":"Wait timed out."}));
            let trace = trace(&fixture, &input);
            let report = trace.prepare_progress_report(
                &input, &response, Some(false), START + slot * INTERVAL,
            ).unwrap();
            if slot == 1 && phase == "PreToolUse" {
                report.unwrap().acknowledge().unwrap();
            } else {
                assert!(report.is_none(), "unchanged wait produced report at slot {slot}, {phase}");
            }
        }
    }
    use ody_application::ports::raw_evidence_reader::RawEvidenceReader;
    use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;
    let rows = SqliteRawEvidenceReader::open_read_only(
        fixture.bootstrap_root.join(".xavi/development_trace.sqlite3"),
    ).unwrap().list_cycle("cycle-1").unwrap();
    assert_eq!(rows.iter().filter(|row| matches!(row.kind_raw.as_str(), "PreToolUse" | "PostToolUse")).count(), 148);
    assert_eq!(delivered_reports(&fixture), 1);
    assert_eq!(c21_f_bytes(&fixture), before);
}

#[test]
fn case1_progress_pending_real_result_same_head_survives_frequency_limit() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0, "case1-pending", &"96".repeat(32), RecoveryFixtureState::OrchestraPlan,
    );
    let response = CodexHookResponse::Continue;
    let first = wait_event("first-wait", "PreToolUse", Value::Null);
    let first_trace = trace(&fixture, &first);
    first_trace.prepare_progress_report(&first, &response, Some(false), START + INTERVAL)
        .unwrap().unwrap().acknowledge().unwrap();
    let before = c21_f_bytes(&fixture);
    let result = event("turn-old", "actual-new-result");
    let result_trace = trace(&fixture, &result);
    assert!(result_trace.prepare_progress_report(&result, &response, Some(false), START + INTERVAL + 1)
        .unwrap().is_none());
    let wait = wait_event("next-wait", "PostToolUse", json!({"timed_out":true,"message":"Wait timed out."}));
    let wait_trace = trace(&fixture, &wait);
    wait_trace.prepare_progress_report(&wait, &response, Some(false), START + 2 * INTERVAL)
        .unwrap().unwrap().acknowledge().unwrap();
    assert!(wait_trace.prepare_progress_report(&wait, &response, Some(false), START + 3 * INTERVAL)
        .unwrap().is_none());
    assert_eq!(c21_f_bytes(&fixture), before);
    assert_eq!(delivered_reports(&fixture), 2);
}

#[test]
fn case1_progress_new_call_id_with_identical_result_is_not_new_information() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(&directory.0, "case1-same-result", &"90".repeat(32), RecoveryFixtureState::OrchestraPlan);
    let response = CodexHookResponse::Continue;
    let first = event("turn-old", "status-first-call");
    trace(&fixture, &first).prepare_progress_report(&first, &response, Some(false), START + INTERVAL)
        .unwrap().unwrap().acknowledge().unwrap();
    let repeated = event("turn-old", "status-another-call");
    assert!(trace(&fixture, &repeated).prepare_progress_report(&repeated, &response, Some(false), START + 2 * INTERVAL)
        .unwrap().is_none(), "a new transport call ID cannot make the same status result new information");
    assert_eq!(delivered_reports(&fixture), 1);
}

#[test]
fn case1_progress_transport_fields_do_not_make_an_identical_shell_result_new() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(&directory.0, "case1-transport", &"88".repeat(32), RecoveryFixtureState::OrchestraPlan);
    for (index, output) in ["unchanged", "unchanged", "changed"].into_iter().enumerate() {
        let mut value: Value = serde_json::from_slice(event("turn-old", &format!("transport-{index}")).raw()).unwrap();
        value["tool_response"] = json!({"exit_code":0,"output":output,"session_id":null,
            "chunk_id":format!("chunk-{index}"),"wall_time_seconds":index + 1,"original_token_count":index + 10});
        let input = CodexHookInput::parse(value.to_string().as_bytes()).unwrap();
        let report = trace(&fixture, &input).prepare_progress_report(&input, &CodexHookResponse::Continue,
            Some(false), START + (index as u128 + 1) * INTERVAL).unwrap();
        if index == 1 {
            assert!(report.is_none(), "shell transport metadata is not new work progress");
        } else { report.unwrap().acknowledge().unwrap(); }
    }
    assert_eq!(delivered_reports(&fixture), 2);
}

#[test]
fn case1_progress_state_return_is_new_but_late_redelivery_is_not() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(&directory.0, "case1-state-return", &"89".repeat(32), RecoveryFixtureState::OrchestraPlan);
    let before = c21_f_bytes(&fixture);
    let mut original = None;
    for (index, result) in ["A", "B", "A"].into_iter().enumerate() {
        let mut value: Value = serde_json::from_slice(event("turn-old", &format!("state-{index}")).raw()).unwrap();
        value["tool_response"] = json!({"exit_code":0,"output":result});
        if index == 0 { original = Some(value.clone()); }
        let input = CodexHookInput::parse(value.to_string().as_bytes()).unwrap();
        trace(&fixture, &input).prepare_progress_report(&input, &CodexHookResponse::Continue,
            Some(false), START + (index as u128 + 1) * INTERVAL).unwrap()
            .unwrap_or_else(|| panic!("actual transition to {result} was suppressed"))
            .acknowledge().unwrap();
    }
    let mut late = original.unwrap();
    late["delivery_detail"] = json!("same original call delivered late");
    let input = CodexHookInput::parse(late.to_string().as_bytes()).unwrap();
    assert!(trace(&fixture, &input).prepare_progress_report(&input, &CodexHookResponse::Continue,
        Some(false), START + 4 * INTERVAL).unwrap().is_none());
    assert_eq!(delivered_reports(&fixture), 3);
    assert_eq!(c21_f_bytes(&fixture), before);
}

#[test]
fn case1_progress_new_evidence_during_output_is_not_acknowledged_early() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0, "case1-race", &"97".repeat(32), RecoveryFixtureState::OrchestraPlan,
    );
    let response = CodexHookResponse::Continue;
    let first = event("turn-old", "first-result");
    let first_trace = trace(&fixture, &first);
    let draft = first_trace.prepare_progress_report(&first, &response, Some(false), START + INTERVAL)
        .unwrap().unwrap();
    let mut second: Value = serde_json::from_slice(event("turn-old", "arrived-during-output").raw()).unwrap();
    second["tool_response"]["output"] = json!("new observed result");
    let second = CodexHookInput::parse(second.to_string().as_bytes()).unwrap();
    let second_trace = trace(&fixture, &second);
    draft.acknowledge().unwrap();
    drop(draft);
    second_trace.prepare_progress_report(&second, &response, Some(false), START + 2 * INTERVAL)
        .unwrap().unwrap().acknowledge().unwrap();
    // A different hook delivery of the same tool/result cannot create new progress.
    let mut duplicate: Value = serde_json::from_slice(first.raw()).unwrap();
    duplicate["delivery_detail"] = json!("later transport receipt");
    let duplicate = CodexHookInput::parse(duplicate.to_string().as_bytes()).unwrap();
    let duplicate_trace = trace(&fixture, &duplicate);
    assert!(duplicate_trace.prepare_progress_report(&duplicate, &response, Some(false), START + 3 * INTERVAL)
        .unwrap().is_none());
    assert_eq!(delivered_reports(&fixture), 2);
}

fn store_raw(fixture: &WaitingRecoveryFixture, event: ody_domain::raw_evidence::RawEvidenceInput) {
    use ody_application::services::raw_evidence_write_service::RawEvidenceWriteService;
    use ody_evidence_db::development_trace::sqlite_raw_evidence_writer::SqliteRawEvidenceWriter;
    RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(
        fixture.bootstrap_root.join(".xavi/development_trace.sqlite3"),
    ).unwrap()).record(&event).unwrap();
}

#[test]
fn case1_progress_v1_receipt_and_parent_repetition_do_not_add_real_hook_context() {
    let directory = TestDirectory::new();
    let fixture = aged_fixture(&directory);
    let before = c21_f_bytes(&fixture);
    let snapshot = super::super::open_evidence_read_only(&fixture.canonical).unwrap().read_cycle_snapshot("cycle-1").unwrap();
    let head = snapshot.records().last().unwrap().source();
    let metadata = json!({"producer":"codex_hook", "slot":"0",
        "head":head.record_id(), "head_hash":head.envelope_hash().to_string()}).to_string();
    let legacy_id = format!("ody-progress-v1-{}-0", Sha256Digest::of_payload(b"cycle-1"));
    store_raw(&fixture, ody_domain::raw_evidence::RawEvidenceInput {
        event_id:legacy_id.clone(), cycle_id:"cycle-1".into(), user_turn_id:Some("turn-old".into()),
        kind:"ProgressReportContextDelivered".into(), role_name:"Orchestra".into(),
        summary:"legacy delivery".into(), body:"original legacy context".into(),
        metadata_json:metadata.clone(), received_at:"unix-nanos:1000".into(),
    });
    for i in 0..3 {
        store_raw(&fixture, ody_domain::raw_evidence::RawEvidenceInput {
            event_id:format!("parent-repeat-{i}"), cycle_id:"cycle-1".into(), user_turn_id:Some("turn-old".into()),
            kind:"CodexAgentMessage".into(), role_name:"Orchestra".into(),
            summary:"unchanged waiting".into(), body:"still waiting".into(),
            metadata_json:"{}".into(), received_at:format!("unix-nanos:{}", 1001 + i),
        });
        let input = wait_event(&format!("real-wait-{i}"), "PostToolUse",
            json!({"timed_out":true,"message":"Wait timed out."}));
        let output = c13_hook(&fixture, serde_json::from_slice(input.raw()).unwrap());
        assert!(!output.to_string().contains("5분주기 중간보고"), "{output}");
        assert_ne!(output["decision"], "block");
    }
    use ody_application::ports::raw_evidence_reader::RawEvidenceReader;
    use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;
    let stored = SqliteRawEvidenceReader::open_read_only(fixture.bootstrap_root.join(".xavi/development_trace.sqlite3"))
        .unwrap().show_cycle_event("cycle-1", &legacy_id).unwrap().unwrap();
    assert_eq!(stored.metadata_json_raw, metadata);
    assert_eq!(stored.body, "original legacy context");
    assert_eq!(delivered_reports(&fixture), 1);
    assert_eq!(c21_f_bytes(&fixture), before);
}

#[test]
fn case1_progress_new_permission_and_wait_notifications_remain_visible_once() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0, "case1-notices", &"98".repeat(32), RecoveryFixtureState::OrchestraPlan,
    );
    let response = CodexHookResponse::Continue;
    let wait = wait_event("initial", "PreToolUse", Value::Null);
    let wait_trace = trace(&fixture, &wait);
    wait_trace.prepare_progress_report(&wait, &response, Some(false), START + INTERVAL)
        .unwrap().unwrap().acknowledge().unwrap();
    let before = c21_f_bytes(&fixture);
    let permission = CodexHookInput::parse(json!({"session_id":"session-old", "turn_id":"turn-old",
        "hook_event_name":"PermissionRequest", "tool_name":"Bash", "tool_input":{"command":"pwd"}}).to_string().as_bytes()).unwrap();
    let permission_trace = trace(&fixture, &permission);
    permission_trace.observe_runtime_receipt(&permission).unwrap();
    wait_trace.prepare_progress_report(&wait, &response, Some(false), START + 2 * INTERVAL)
        .unwrap().unwrap().acknowledge().unwrap();
    permission_trace.observe_runtime_receipt(&permission).unwrap();
    assert!(wait_trace.prepare_progress_report(&wait, &response, Some(false), START + 3 * INTERVAL)
        .unwrap().is_none(), "same approval receipt is not new progress");
    for (slot, result) in [
        (4, json!({"timed_out":false,"message":"Wait completed."})),
        (5, json!({"timed_out":false,"message":"Wait interrupted by new input."})),
        (6, json!({"isError":true})),
    ] {
        let input = wait_event(&format!("notification-{slot}"), "PostToolUse", result);
        let trace = trace(&fixture, &input);
        trace.prepare_progress_report(&input, &response, Some(false), START + slot * INTERVAL)
            .unwrap().unwrap().acknowledge().unwrap();
    }
    let unknown = wait_event("unknown", "PostToolUse", json!("unexpected output"));
    let unknown_trace = trace(&fixture, &unknown);
    assert!(unknown_trace.prepare_progress_report(&unknown, &response, Some(false), START + 7 * INTERVAL)
        .unwrap().is_none());
    assert!(!unknown.has_delegated_wait_notification());
    assert_eq!(c21_f_bytes(&fixture), before);
    assert_eq!(delivered_reports(&fixture), 5);
}

#[test]
fn case21_progress_turn_handoff_replay_and_denial_do_not_reset_or_grant_authority() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "progress-turn",
        &"92".repeat(32),
        RecoveryFixtureState::OrchestraPlan,
    );
    let old = event("turn-old", "old-progress");
    let old_trace = trace(&fixture, &old);
    let response = CodexHookResponse::Continue;
    let now = START + INTERVAL;
    assert!(old_trace.prepare_progress_report(&old, &response, Some(true), now).unwrap().is_none());
    assert!(
        old_trace
            .prepare_progress_report(
                &old,
                &CodexHookResponse::Block { reason: "original block".into() },
                Some(false),
                now
            )
            .unwrap()
            .is_none()
    );
    let report =
        old_trace.prepare_progress_report(&old, &response, Some(false), now).unwrap().unwrap();
    report.acknowledge().unwrap();
    drop(report);
    c13_hook(
        &fixture,
        json!({"session_id":"session-old", "turn_id":"new-progress-turn",
        "hook_event_name":"UserPromptSubmit", "prompt":"Continue the already approved work"}),
    );
    let next = event("new-progress-turn", "new-progress");
    let mut next_trace = trace(&fixture, &next);
    assert!(
        next_trace.prepare_progress_report(&next, &response, Some(false), now).unwrap().is_none()
    );
    assert!(
        old_trace
            .prepare_progress_report(&old, &response, Some(false), now + INTERVAL)
            .unwrap()
            .is_none()
    );
    assert!(
        next_trace
            .prepare_progress_report(&next, &response, Some(false), now + INTERVAL)
            .unwrap()
            .is_some()
    );
    next_trace.report_started_at = None;
    assert!(
        next_trace
            .prepare_progress_report(&next, &response, Some(false), now + INTERVAL)
            .unwrap()
            .is_none()
    );
}

#[test]
fn case21_progress_wait_states_and_late_terminal_event_preserve_actual_state() {
    for state in [
        RecoveryFixtureState::UserApproval,
        RecoveryFixtureState::UserClarification,
        RecoveryFixtureState::BlockedUserRequest,
    ] {
        let directory = TestDirectory::new();
        let fixture = seed_recovery_fixture(&directory.0, "progress-wait", &"93".repeat(32), state);
        let input = event("turn-old", "wait-progress");
        let trace = trace(&fixture, &input);
        let before = c18_snapshot(&fixture.canonical);
        let response = CodexHookResponse::Continue;
        let report = trace
            .prepare_progress_report(&input, &response, Some(false), START + INTERVAL)
            .unwrap()
            .unwrap();
        report.acknowledge().unwrap();
        drop(report);
        assert_eq!(c18_snapshot(&fixture.canonical), before);
        if matches!(before.1.view(), CycleStateView::Blocked(_)) {
            let stop = c21_f_stop_input("session-old", "turn-old", false, None);
            super::super::terminal::close_failed_cycle(
                &stop,
                &fixture.canonical,
                &c18_root(&fixture),
                "existing blocked fixture",
            )
            .unwrap();
            assert!(c18_snapshot(&fixture.canonical).1.is_terminal());
            assert!(
                trace
                    .prepare_progress_report(&input, &response, Some(false), START + 2 * INTERVAL)
                    .unwrap()
                    .is_none()
            );
        }
    }
}
