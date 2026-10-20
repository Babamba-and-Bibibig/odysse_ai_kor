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
    let next = prepare(START + 4 * INTERVAL).unwrap();
    next.acknowledge().unwrap();
    drop(next);
    assert!(prepare(START + 4 * INTERVAL + 1).is_none());
    assert_eq!(
        c21_f_bytes(&fixture),
        before,
        "reports must not mutate workflow/history/installation"
    );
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
