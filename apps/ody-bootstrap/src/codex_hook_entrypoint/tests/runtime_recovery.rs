use super::activity_trace::c13_hook;
use super::*;
use serde_json::{Value, json};
use ody_application::ports::raw_evidence_reader::RawEvidenceReader;
use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;

mod case7;
mod case3;

const CHILD: &str = "019f8575-4b98-74a3-a569-8a2d8f89b28d";
const CHILD_TURN: &str = "turn-child-dispatch-post-observed";

fn native_fixture(
    fixture: &WaitingRecoveryFixture,
    phase: Stage4RecoveryPhase,
) -> (PathBuf, PathBuf, String) {
    let (records, state) = c18_snapshot(&fixture.canonical);
    let view = DelegatedLifecycleService::project_snapshot(&records, state).unwrap();
    let injection = view.injection().unwrap();
    let pre = records.iter().find(|r| matches!(r.action(), Some(PersistedCycleAction::DelegatedDispatch(a))
        if a.boundary().phase() == ody_domain::canonical_delegation::DelegatedDispatchPhase::PreToolUse)).unwrap();
    // Native evidence starts from the actual submitted fixture input, never the stored projection.
    let submitted = c18_stage4_tool_raw(phase, "PreToolUse");
    let raw: Value = serde_json::from_slice(&submitted).unwrap();
    assert!(
        CodexHookInput::parse(submitted).unwrap().matches_stored(pre.source().payload()).unwrap()
    );
    let sessions = fixture.bootstrap_root.join("native-fixture-sessions");
    fs::create_dir_all(&sessions).unwrap();
    let stamp = |second| format!("2026-09-14T00:00:{second:02}.000Z");
    let parent = vec![
        json!({"type":"session_meta","timestamp":stamp(0),"payload":{"id":"session-old","source":"cli"}}),
        json!({"type":"event_msg","timestamp":stamp(0),"payload":{"type":"task_started","turn_id":"turn-stage4-owner"}}),
        json!({"type":"response_item","timestamp":stamp(1),"payload":{"type":"function_call","namespace":"collaboration","name":"spawn_agent",
            "call_id":raw["tool_use_id"],"arguments":raw["tool_input"].to_string(),"internal_chat_message_metadata_passthrough":{"turn_id":"turn-stage4-owner"}}}),
        json!({"type":"response_item","timestamp":stamp(3),"payload":{"type":"function_call_output","call_id":raw["tool_use_id"],
            "output":json!({"agent_id":CHILD}).to_string(),"internal_chat_message_metadata_passthrough":{"turn_id":"turn-stage4-owner"}}}),
    ];
    let final_text =
        format!("{}\n수정 완료\n  그대로 유지 \n", injection.delegated_return_correlation_line());
    let child = vec![
        json!({"type":"session_meta","timestamp":stamp(2),"payload":{"id":CHILD,"agent_path":"/root/original_worker",
            "source":{"subagent":{"thread_spawn":{"parent_thread_id":"session-old","agent_path":"/root/original_worker","agent_role":null}}}}}),
        json!({"type":"event_msg","timestamp":stamp(2),"payload":{"type":"task_started","turn_id":CHILD_TURN}}),
        json!({"type":"response_item","timestamp":stamp(4),"payload":{"type":"message","role":"assistant","phase":"final_answer",
            "content":[{"type":"output_text","text":format!("{}\nolder blocked final",injection.delegated_return_correlation_line())}]}}),
        json!({"type":"response_item","timestamp":stamp(4),"payload":{"type":"reasoning","text":"DO_NOT_COPY_REASONING"}}),
        json!({"type":"response_item","timestamp":stamp(5),"payload":{"type":"message","role":"assistant","phase":"final_answer",
            "internal_chat_message_metadata_passthrough":{"turn_id":CHILD_TURN},"content":[{"type":"output_text","text":final_text}]}}),
        json!({"type":"event_msg","timestamp":stamp(6),"payload":{"type":"task_complete","turn_id":CHILD_TURN}}),
    ];
    write_jsonl(&sessions.join("rollout-test-session-old.jsonl"), &parent);
    let child_path = sessions.join(format!("rollout-test-{CHILD}.jsonl"));
    write_jsonl(&child_path, &child);
    (sessions, child_path, final_text)
}

fn write_jsonl(path: &Path, values: &[Value]) {
    fs::write(path, values.iter().map(|v| format!("{v}\n")).collect::<String>()).unwrap();
}

#[test]
fn case17_wait_notification_recovers_original_capacity_proof_without_stop_or_retry() {
    let directory = TestDirectory::new();
    let fixture = seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchPostObserved, None);
    let (sessions, child, _) = native_fixture(&fixture, Stage4RecoveryPhase::DispatchPostObserved);
    let mut lines: Vec<Value> = fs::read_to_string(&child).unwrap().lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|line| line["payload"]["type"] != "message").collect();
    lines.last_mut().unwrap()["payload"]["error"] = json!({
        "message":"Selected model is at capacity. Please try a different model.",
        "codex_error_info":"server_overloaded",
    });
    write_jsonl(&child, &lines);
    let (before, state) = c18_snapshot(&fixture.canonical);
    let root = c18_root(&fixture);
    let mut raw = json!({"session_id":"session-old", "turn_id":"turn-stage4-owner",
        "hook_event_name":"PostToolUse", "tool_name":"collaborationwait_agent",
        "tool_use_id":"case17-wait", "tool_input":{"timeout_ms":180000},
        "tool_response":json!({"message":"Wait completed.","timed_out":false}).to_string()});
    for (field, replacement) in [
        ("hook_event_name", json!("PreToolUse")),
        ("tool_name", json!("unrelated_tool")),
        ("agent_id", json!(CHILD)),
        ("tool_response", json!({"message":"Wait timed out.","timed_out":true})),
        ("tool_response", json!("Agent errored: capacity")),
    ] {
        let mut ignored = raw.clone(); ignored[field] = replacement;
        let input = CodexHookInput::parse(serde_json::to_vec(&ignored).unwrap()).unwrap();
        assert!(super::super::recover_returns::after_wait_notification(&input, &fixture.canonical,
            &root, || panic!("a timeout or unrelated tool must not poll native state"))
            .unwrap().is_none());
    }
    let notify = |raw: &Value| {
        let input = CodexHookInput::parse(serde_json::to_vec(raw).unwrap()).unwrap();
        super::super::recover_returns::after_wait_notification(&input, &fixture.canonical, &root,
            || Ok(sessions.clone())).unwrap()
    };
    let response = notify(&raw).unwrap();
    assert!(matches!(response, CodexHookResponse::AddPostToolContext { ref context }
        if context.contains("RuntimeRecovery") && context.contains("종료 증거")), "{response:?}");
    let (observed, after) = c18_snapshot(&fixture.canonical);
    assert_eq!(after, state);
    assert_eq!(&observed[..before.len()], before.as_slice());
    assert_eq!(observed.len(), before.len() + 2);
    let proof = ody_application::services::runtime_recovery_service::decode(&observed[before.len()])
        .unwrap().unwrap();
    assert!(matches!(proof.event, ody_domain::canonical_recovery::runtime::RuntimeRecoveryEvent::ExecutionEndProof(_)));
    assert!(String::from_utf8_lossy(observed[before.len()].source().payload()).contains("server_overloaded"));
    raw["tool_response"] = json!({"message":"Wait completed.","timed_out":false});
    notify(&raw);
    assert_eq!(c18_snapshot(&fixture.canonical).0, observed);
}

#[test]
fn case17_progress_notification_preserves_the_running_execution() {
    let directory = TestDirectory::new();
    let phase = Stage4RecoveryPhase::DispatchPostObserved;
    let fixture = seed_stage4_recovery_fixture(&directory.0, phase, None);
    let (sessions, child, _) = native_fixture(&fixture, phase);
    let root = c18_root(&fixture);
    let start = CodexHookInput::parse(c18_subagent_raw(phase, "SubagentStart", None)).unwrap();
    super::super::route_subagent_start(&start, &fixture.canonical, &root).unwrap();
    let mut lines: Vec<Value> = fs::read_to_string(&child).unwrap().lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap()).collect();
    lines.pop(); // A message is available, but its turn has not completed.
    write_jsonl(&child, &lines);
    let before = c18_snapshot(&fixture.canonical);
    assert!(matches!(DelegatedLifecycleService::project_snapshot(&before.0, before.1).unwrap(),
        ody_application::services::delegated_lifecycle_service::DurableDelegatedLifecycleView::RuntimeBound(_)));
    let input = CodexHookInput::parse(serde_json::to_vec(&json!({
        "session_id":"session-old", "turn_id":"turn-stage4-owner",
        "hook_event_name":"PostToolUse", "tool_name":"collaborationwait_agent",
        "tool_use_id":"case17-progress", "tool_input":{"timeout_ms":180000},
        "tool_response":{"message":"Wait completed.","timed_out":false},
    })).unwrap()).unwrap();
    let response = super::super::recover_returns::after_wait_with_observer(
        &input, &fixture.canonical, &root, || Ok(sessions),
        &|agent, parent, turn| {
            assert_eq!((agent, parent, turn), (CHILD, "session-old", CHILD_TURN));
            Ok(Some(ody_project_system::codex_app_server::WorkerTurnObservation::Running))
        }).unwrap().unwrap();
    assert!(matches!(response, CodexHookResponse::AddPostToolContext { ref context }
        if context.contains("활성 상태") && !context.contains("복구 실패")), "{response:?}");
    assert_eq!(c18_snapshot(&fixture.canonical), before);
}

#[test]
fn case15_native_completed_return_preserves_bytes_and_original_token_identity() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchPostObserved, None);
    let (before, state) = c18_snapshot(&fixture.canonical);
    let (sessions, child_path, final_text) =
        native_fixture(&fixture, Stage4RecoveryPhase::DispatchPostObserved);
    let notice = super::super::recover_returns::run_with_sessions(
        &fixture.canonical,
        &c18_root(&fixture),
        true,
        &sessions,
    )
    .unwrap();
    assert!(notice.contains("편입했습니다"), "{notice}");
    let (records, after) = c18_snapshot(&fixture.canonical);
    assert_eq!(after, state);
    assert_eq!(records.len(), before.len() + 3);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(returned) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else {
        panic!("최종 반환이 없습니다 return")
    };
    assert_eq!(returned.exact_payload(), final_text.as_bytes());
    assert_eq!(returned.bound().runtime_agent_type(), None);
    assert!(returned.bound().recovery_proof_id().is_some());
    let proof = &records[before.len()];
    let source = ody_domain::canonical_recovery::runtime::CompletedReturnSource::decode(
        proof.source().payload(),
    )
    .unwrap();
    assert!(
        !String::from_utf8(source.original_evidence).unwrap().contains("DO_NOT_COPY_REASONING")
    );
    let reader =
        ody_report_runtime::project_cycle_catalog_reader::ProjectCycleCatalogReader::open(
            &fixture.bootstrap_root,
        )
        .unwrap();
    let selected = reader
        .project_cycle_operational_token_selection(&fixture.project_root, "cycle-1", None)
        .unwrap()
        .0;
    assert!(selected.selected_scope().bindings().iter().any(|b| matches!(b.target(),
        ody_domain::operational_token_usage::OperationalTokenUsageTarget::Child { root_runtime_session_id, runtime_agent_id, child_runtime_turn_id, .. }
            if root_runtime_session_id == "session-old" && runtime_agent_id == CHILD && child_runtime_turn_id == CHILD_TURN)));
    use std::io::Write as _;
    fs::OpenOptions::new()
        .append(true)
        .open(child_path)
        .unwrap()
        .write_all(b"{later unrelated partial append")
        .unwrap();
    super::super::recover_returns::run_with_sessions(
        &fixture.canonical,
        &c18_root(&fixture),
        true,
        &sessions,
    )
    .unwrap();
    assert_eq!(c18_snapshot(&fixture.canonical).0, records);
    let mut replay: Value = serde_json::from_slice(&c18_subagent_raw(
        Stage4RecoveryPhase::DispatchPostObserved,
        "SubagentStop",
        Some(final_text),
    ))
    .unwrap();
    replay["stop_hook_active"] = json!(true);
    assert_eq!(c13_hook(&fixture, replay)["continue"], false);
    assert_eq!(c18_snapshot(&fixture.canonical).0, records);
}

#[test]
fn case15_stop_retained_before_compact_gate_and_active_delivery_is_not_discarded() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchPostObserved, None);
    let (_, state) = c18_snapshot(&fixture.canonical);
    let (sessions, _, final_text) =
        native_fixture(&fixture, Stage4RecoveryPhase::DispatchPostObserved);
    let pre = json!({"session_id":"session-old","turn_id":"turn-stage4-owner","hook_event_name":"PreCompact","trigger":"auto"});
    c13_hook(&fixture, pre);
    let (compacting, _) = c18_snapshot(&fixture.canonical);
    let mut stop: Value = serde_json::from_slice(&c18_subagent_raw(
        Stage4RecoveryPhase::DispatchPostObserved,
        "SubagentStop",
        Some(final_text),
    ))
    .unwrap();
    for active in [false, true, true] {
        stop["stop_hook_active"] = json!(active);
        let response = c13_hook(&fixture, stop.clone());
        assert_eq!(response["continue"], false, "{response}");
        assert_eq!(c18_snapshot(&fixture.canonical).0, compacting);
    }
    let rows = SqliteRawEvidenceReader::open_read_only(
        fixture.bootstrap_root.join(".xavi/development_trace.sqlite3"),
    )
    .unwrap()
    .list_cycle("cycle-1")
    .unwrap();
    assert_eq!(rows.iter().filter(|r| r.kind_raw == "SubagentStopReceipt").count(), 2);
    assert!(rows.iter().any(|r| r.kind_raw == "ReturnIncorporationFailed"));
    c13_hook(
        &fixture,
        json!({"session_id":"session-old","turn_id":"turn-stage4-owner","hook_event_name":"PostCompact","trigger":"auto"}),
    );
    let notice = super::super::recover_returns::run_with_sessions(
        &fixture.canonical,
        &c18_root(&fixture),
        false,
        &sessions,
    )
    .unwrap();
    assert!(notice.contains("편입했습니다"), "{notice}");
    assert_eq!(c18_snapshot(&fixture.canonical).1, state);
}

#[test]
fn case15_native_incomplete_turn_does_not_promote_an_earlier_final() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchPostObserved, None);
    let (sessions, child, _) = native_fixture(&fixture, Stage4RecoveryPhase::DispatchPostObserved);
    let mut lines: Vec<Value> = fs::read_to_string(&child)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    lines.pop();
    write_jsonl(&child, &lines);
    let before = c18_snapshot(&fixture.canonical);
    let notice = super::super::recover_returns::run_with_sessions(
        &fixture.canonical,
        &c18_root(&fixture),
        true,
        &sessions,
    )
    .unwrap();
    assert!(notice.contains("수신 대기"), "{notice}");
    assert_eq!(c18_snapshot(&fixture.canonical), before);
    lines.push(json!({"type":"event_msg","timestamp":"2026-09-14T00:00:06.000Z","payload":{"type":"task_complete","turn_id":"another-turn"}}));
    write_jsonl(&child, &lines);
    let notice = super::super::recover_returns::run_with_sessions(
        &fixture.canonical,
        &c18_root(&fixture),
        true,
        &sessions,
    )
    .unwrap();
    assert!(notice.contains("다른 하위 담당 턴"), "{notice}");
    assert_eq!(c18_snapshot(&fixture.canonical), before);
}

pub(super) fn review_payload(
    fixture: &WaitingRecoveryFixture,
    method: &str,
    execution: &str,
) -> Vec<u8> {
    let contract = NextOperationService::new(
        CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    let context = contract.runtime_recovery_context().unwrap();
    serde_json::to_vec(&json!({"head_id":context.head_id,"authority_id":context.authority_id,
        "head_order":context.head_order,"head_hash":context.head_hash,"stage":context.stage,"attempt_sequence":context.attempt_sequence,
        "injection_id":context.injection_id,"method":method,"execution":execution,
        "rationale":"reviewed the original incomplete assignment and selected only remaining work",
        "source_evidence":"inspected original instruction, actual execution records and source availability",
        "execution_evidence":"completion references below; an unconsumed reservation has no admitted execution",
        "effects":"fixture contains no product modifications or external publications",
        "remaining_work":"complete the original assigned work under a fresh reviewed instruction",
        "evidence_ids":context.evidence_ids})).unwrap()
}

pub(super) fn submit_review(
    fixture: &WaitingRecoveryFixture,
    payload: &[u8],
    id: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let contract = NextOperationService::new(
        CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    let review = contract.runtime_recovery_operation().unwrap();
    let (installed, mut input) =
        activity_trace::c13_admit_input(fixture, &review, payload, id, &format!("review-{id}"));
    let protected =
        parse_single_shell_command(input["tool_input"]["command"].as_str().unwrap()).unwrap();
    let result = with_test_hook_executable(&installed, || {
        run_protected_cycle_with_io(&protected[2..], &mut Cursor::new(payload))
    });
    input["hook_event_name"] = json!("PostToolUse");
    input["tool_response"] = json!({"exit_code":if result.is_ok() { 0 } else { 1 }});
    case4_run_hook(fixture, &installed, input);
    result
}

#[test]
fn case15_explicit_recovery_retry_is_protected_and_applied_once() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchReserved, None);
    let (before, state) = c18_snapshot(&fixture.canonical);
    let initial_bytes = fs::read(&fixture.canonical).unwrap();
    let payload = review_payload(&fixture, "RetryStage", "NotStarted");
    submit_review(&fixture, &payload, "explicit-retry").unwrap();
    let (records, retried) = c18_snapshot(&fixture.canonical);
    assert_eq!(records.len(), before.len() + 2);
    assert_eq!(retried.attempt().unwrap().stage(), state.attempt().unwrap().stage());
    assert_eq!(
        retried.attempt().unwrap().sequence().get(),
        state.attempt().unwrap().sequence().get() + 1
    );
    assert!(matches!(
        DelegatedLifecycleService::project_snapshot(&records, retried).unwrap(),
        DurableDelegatedLifecycleView::AwaitingInjection(_)
    ));
    let service = ody_application::services::runtime_recovery_service::RuntimeRecoveryService::new(
        CanonicalEvidenceStoreFactory.open_existing(&fixture.canonical).unwrap(),
    );
    service.apply_reviewed_retry("cycle-1", "explicit-retry").unwrap();
    assert_eq!(c18_snapshot(&fixture.canonical), (records.clone(), retried));
    let partial = fixture.canonical.with_file_name("partial-retry.sqlite3");
    fs::write(&partial, initial_bytes).unwrap();
    let failure = ody_application::services::runtime_recovery_service::RuntimeRecoveryService::new(
        FailReturnCommit {
            inner: CanonicalEvidenceStoreFactory.open_existing(&partial).unwrap(),
            kind: CanonicalSourceKind::OrchestraJudgment,
        },
    );
    let root_review = &records[before.len()];
    let projection =
        ody_application::services::runtime_recovery_service::decode(root_review).unwrap().unwrap();
    failure.append(state, before.len() as u64, root_review.source().clone(), projection).unwrap();
    assert!(
        failure
            .apply_reviewed_retry("cycle-1", "explicit-retry")
            .unwrap_err()
            .to_string()
            .contains("injected commit failure")
    );
    assert_eq!(c18_snapshot(&partial).0.len(), before.len() + 1);
    let resumed = ody_application::services::runtime_recovery_service::RuntimeRecoveryService::new(
        CanonicalEvidenceStoreFactory.open_existing(&partial).unwrap(),
    );
    resumed.apply_reviewed_retry("cycle-1", "explicit-retry").unwrap();
    resumed.apply_reviewed_retry("cycle-1", "explicit-retry").unwrap();
    assert_eq!(c18_snapshot(&partial), (records, retried));
}

#[test]
fn case15_recovery_rejects_unproved_completion_and_consumed_pre_not_started() {
    let directory = TestDirectory::new();
    for (phase, execution) in [
        (Stage4RecoveryPhase::DispatchPostObserved, "Ended"),
        (Stage4RecoveryPhase::DispatchPreObserved, "NotStarted"),
    ] {
        let fixture = seed_stage4_recovery_fixture(&directory.0, phase, None);
        let before = c18_snapshot(&fixture.canonical);
        let error = submit_review(
            &fixture,
            &review_payload(&fixture, "RetryStage", execution),
            "unproved-retry",
        )
        .unwrap_err();
        assert!(error.to_string().contains("완료"), "{error}");
        assert_eq!(c18_snapshot(&fixture.canonical), before);
    }
}

#[test]
fn case15_original_creation_rejection_allows_only_reviewed_once_retry() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchPreObserved, None);
    let (sessions, child, _) = native_fixture(&fixture, Stage4RecoveryPhase::DispatchPreObserved);
    fs::remove_file(child).unwrap();
    let parent = sessions.join("rollout-test-session-old.jsonl");
    let mut lines: Vec<Value> = fs::read_to_string(&parent)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let before = c18_snapshot(&fixture.canonical);
    let original_database = fs::read(&fixture.canonical).unwrap();
    for output in
        ["transport closed before a response", "{\"isError\":true,\"error\":\"unknown failure\"}"]
    {
        lines.last_mut().unwrap()["payload"]["output"] = json!(output);
        write_jsonl(&parent, &lines);
        super::super::recover_returns::run_with_sessions(
            &fixture.canonical,
            &c18_root(&fixture),
            true,
            &sessions,
        )
        .unwrap();
        assert!(c18_snapshot(&fixture.canonical) == before);
    }
    lines.last_mut().unwrap()["payload"]["output"] =
        json!("collab spawn failed: agent thread limit reached");
    write_jsonl(&parent, &lines);
    let notice = super::super::recover_returns::run_with_sessions(
        &fixture.canonical,
        &c18_root(&fixture),
        true,
        &sessions,
    )
    .unwrap();
    assert!(notice.contains("생성 거부"), "{notice}");
    let (rejected, state) = c18_snapshot(&fixture.canonical);
    assert_eq!(state, before.1);
    assert_eq!(rejected.len(), before.0.len() + 1);
    let raw_only = fixture.canonical.with_file_name("rejected-raw-only.sqlite3");
    fs::write(&raw_only, &original_database).unwrap();
    let resumed = super::super::recover_returns::run_with_sessions(
        &raw_only,
        &c18_root(&fixture),
        false,
        &sessions.join("missing"),
    )
    .unwrap();
    assert!(c18_snapshot(&raw_only).0 == rejected, "{resumed}");
    let data =
        ody_application::services::runtime_recovery_service::decode(rejected.last().unwrap())
            .unwrap()
            .unwrap();
    assert!(matches!(
        data.event,
        ody_domain::canonical_recovery::runtime::RuntimeRecoveryEvent::NonExecutionProof(_)
    ));
    // The exact durable rejection remains usable after the original native files disappear.
    let notice = super::super::recover_returns::run_with_sessions(
        &fixture.canonical,
        &c18_root(&fixture),
        true,
        &sessions.join("missing"),
    )
    .unwrap();
    assert!(notice.contains("root 검토"), "{notice}");
    assert!(c18_snapshot(&fixture.canonical).0 == rejected);
    let payload = review_payload(&fixture, "RetryStage", "NotStarted");
    submit_review(&fixture, &payload, "creation-rejected-retry").unwrap();
    let (retried, next) = c18_snapshot(&fixture.canonical);
    assert_eq!(next.attempt().unwrap().stage(), state.attempt().unwrap().stage());
    assert_eq!(
        next.attempt().unwrap().sequence().get(),
        state.attempt().unwrap().sequence().get() + 1
    );
    ody_application::services::runtime_recovery_service::RuntimeRecoveryService::new(
        CanonicalEvidenceStoreFactory.open_existing(&fixture.canonical).unwrap(),
    )
    .apply_reviewed_retry("cycle-1", "creation-rejected-retry")
    .unwrap();
    assert!(c18_snapshot(&fixture.canonical).0 == retried);
}

fn native_creation_rejection_fixture(fixture: &WaitingRecoveryFixture) -> PathBuf {
    let (sessions, child, _) = native_fixture(fixture, Stage4RecoveryPhase::DispatchPreObserved);
    fs::remove_file(child).unwrap();
    let parent = sessions.join("rollout-test-session-old.jsonl");
    let mut lines: Vec<Value> = fs::read_to_string(&parent)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    lines.last_mut().unwrap()["payload"]["output"] =
        json!("collab spawn failed: agent thread limit reached");
    write_jsonl(&parent, &lines);
    sessions
}

fn assert_case3_exact_recovery(fixture: &WaitingRecoveryFixture, state: CycleState) {
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
    ));
    let authority = c21_recovery_authority(fixture);
    let recovered = control.recover("cycle-1", &authority).unwrap();
    assert_eq!(recovered.recovery_integrity(), RecoveryIntegrity::Exact);
    assert_eq!(recovered.state(), state);
    let stop = control.inspect_stop("cycle-1", &authority).unwrap();
    assert_eq!(stop.recovery_integrity(), RecoveryIntegrity::Exact);
    assert_eq!(stop.state(), state);
    assert_eq!(
        stop.decision().unwrap(),
        ody_domain::canonical_control::StopDecision::work_remaining(
            state.attempt().unwrap().stage()
        )
    );
}

#[test]
fn case3_non_execution_proof_allows_same_and_cross_session_handoff() {
    use ody_application::services::runtime_recovery_service;
    use ody_domain::canonical_recovery::runtime::RuntimeRecoveryEvent;

    for session in ["session-old", "session-new"] {
        let directory = TestDirectory::new();
        let fixture = seed_stage4_recovery_fixture(
            &directory.0,
            Stage4RecoveryPhase::DispatchPreObserved,
            None,
        );
        let before = c18_snapshot(&fixture.canonical);
        let sessions = native_creation_rejection_fixture(&fixture);
        super::super::recover_returns::run_with_sessions(
            &fixture.canonical,
            &c18_root(&fixture),
            true,
            &sessions,
        )
        .unwrap();
        let (records, state) = c18_snapshot(&fixture.canonical);
        assert_eq!(state, before.1);
        assert_eq!(&records[..before.0.len()], before.0);
        assert_eq!(records.len(), before.0.len() + 1);
        let proof = records.last().unwrap();
        let data = runtime_recovery_service::decode(proof).unwrap().unwrap();
        assert!(matches!(data.event, RuntimeRecoveryEvent::NonExecutionProof(_)));
        assert_case3_exact_recovery(&fixture, state);
        let before_handoff = C21A1InvariantSnapshot::capture(&fixture);
        let original_view = DelegatedLifecycleService::project_snapshot(&records, state).unwrap();
        let raw = serde_json::to_vec(&json!({"session_id":session, "turn_id":"turn-case3-owner",
            "hook_event_name":"UserPromptSubmit", "prompt":FORMAL_CYCLE_RECOVERY_MARKER}))
        .unwrap();
        run_waiting_recovery_prompt(&fixture, &raw);
        let adopted = C21A1InvariantSnapshot::capture(&fixture);
        assert_eq!(adopted.state, state);
        assert_eq!(adopted.records.len(), records.len() + 1);
        assert_eq!(&adopted.records[..records.len()], records);
        assert_eq!(
            DelegatedLifecycleService::project_snapshot(&adopted.records, state).unwrap(),
            original_view
        );
        assert_eq!(adopted.association, ProjectHookAssociation::Bound("cycle-1".to_owned()));
        assert_eq!(adopted.association, before_handoff.association);
        assert_eq!(adopted.authority.runtime_session_id(), session);
        let handoff = adopted.records.last().unwrap().source();
        assert_eq!(handoff.payload(), raw);
        assert_eq!(handoff.runtime().runtime_turn_ref().value(), Some("turn-case3-owner"));
        assert_eq!(
            runtime_recovery_service::current_owner(&adopted.records).unwrap().source(),
            handoff
        );
        let added = usize::from(session != "session-old");
        assert_eq!(
            adopted.history_shape,
            (before_handoff.history_shape.0 + added, before_handoff.history_shape.1 + added)
        );
        if added == 0 {
            assert_eq!(adopted.history, before_handoff.history);
        }
        let context = runtime_recovery_service::context(&adopted.records, state).unwrap();
        assert_eq!(context.authority_id, handoff.record_id());
        assert!(context.evidence_ids.contains(&proof.source().record_id().to_owned()));
        let DurableDelegatedLifecycleView::DispatchPreObserved(pending) = &original_view else {
            panic!("expected original dispatch Pre")
        };
        assert_eq!(
            context.injection_id.as_deref(),
            Some(pending.reservation().injection_record_id())
        );
        assert_case3_exact_recovery(&fixture, state);
        run_waiting_recovery_prompt(&fixture, &raw);
        adopted.assert_preserved(&fixture, &adopted.records, state);

        let payload = review_payload(&fixture, "Continue", "NotStarted");
        submit_review(&fixture, &payload, "case3-new-owner-review").unwrap();
        let reviewed = C21A1InvariantSnapshot::capture(&fixture);
        assert_eq!(reviewed.records.len(), adopted.records.len() + 1);
        assert_eq!(&reviewed.records[..adopted.records.len()], adopted.records);
        let review = reviewed.records.last().unwrap();
        let RuntimeRecoveryEvent::RootReview(data) =
            runtime_recovery_service::decode(review).unwrap().unwrap().event
        else {
            panic!("expected current root review")
        };
        assert_eq!(data.authority_id, handoff.record_id());
        assert_eq!(review.source().runtime().runtime_session_ref().value(), Some(session));
        assert_eq!(review.source().runtime().runtime_turn_ref().value(), Some("turn-case3-owner"));
        adopted.assert_preserved(&fixture, &reviewed.records, state);
        assert_case3_exact_recovery(&fixture, state);

        // Render a valid current review command, then submit it from the superseded owner.
        let payload = review_payload(&fixture, "Continue", "NotStarted");
        let contract = NextOperationService::new(
            CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
        )
        .inspect("cycle-1")
        .unwrap();
        let operation = contract.runtime_recovery_operation().unwrap();
        let installed = ProjectCodexHookManager::new(&fixture.bootstrap_root)
            .unwrap()
            .resolve_dispatch_target()
            .unwrap()
            .executable_path()
            .to_path_buf();
        let intent = operation_intent(
            &operation,
            RenderContext {
                executable: installed.to_str().unwrap(),
                database: fixture.canonical.to_str().unwrap(),
                repository_root: Some(fixture.bootstrap_root.to_str().unwrap()),
            },
        )
        .unwrap();
        let mut argv = vec![installed.to_str().unwrap().to_owned()];
        argv.extend(intent.argv_slots().iter().enumerate().map(|(index, slot)| {
            slot.clone().unwrap_or_else(|| {
                match intent.argv_slots()[index - 1].as_deref().unwrap() {
                    "--record-id" => "case3-old-owner-review".to_owned(),
                    "--stdin-sha256" => Sha256Digest::of_payload(&payload).to_string(),
                    "--stdin-byte-length" => payload.len().to_string(),
                    other => panic!("unexpected review slot {other}"),
                }
            })
        }));
        let denied = case4_run_hook(
            &fixture,
            &installed,
            json!({
                "session_id":"session-old", "turn_id":"turn-stage4-owner", "hook_event_name":"PreToolUse",
                "tool_name":"Bash", "tool_use_id":"case3-old-review", "tool_input":{"command":encode_single_shell_command(&argv).unwrap()}
            }),
        );
        assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny", "{denied}");
        reviewed.assert_preserved(&fixture, &reviewed.records, state);
    }
}

#[test]
fn case3_late_non_execution_proof_keeps_original_owner() {
    use ody_application::services::runtime_recovery_service;
    use ody_domain::canonical_recovery::runtime::RuntimeRecoveryEvent;

    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchPreObserved, None);
    let sessions = native_creation_rejection_fixture(&fixture);
    let original = c18_snapshot(&fixture.canonical);
    let original_view =
        DelegatedLifecycleService::project_snapshot(&original.0, original.1).unwrap();
    let raw = serde_json::to_vec(&json!({"session_id":"session-new", "turn_id":"turn-case3-owner",
        "hook_event_name":"UserPromptSubmit", "prompt":FORMAL_CYCLE_RECOVERY_MARKER}))
    .unwrap();
    run_waiting_recovery_prompt(&fixture, &raw);
    let adopted = C21A1InvariantSnapshot::capture(&fixture);
    assert_eq!(adopted.records.len(), original.0.len() + 1);
    super::super::recover_returns::run_with_sessions(
        &fixture.canonical,
        &c18_root(&fixture),
        true,
        &sessions,
    )
    .unwrap();
    let (records, state) = c18_snapshot(&fixture.canonical);
    assert_eq!(state, original.1);
    assert_eq!(records.len(), adopted.records.len() + 1);
    assert_eq!(&records[..adopted.records.len()], adopted.records);
    let proof = records.last().unwrap();
    let RuntimeRecoveryEvent::NonExecutionProof(data) =
        runtime_recovery_service::decode(proof).unwrap().unwrap().event
    else {
        panic!("expected original creation rejection")
    };
    assert_eq!(data.parent_session_id, "session-old");
    assert_eq!(data.parent_turn_id, "turn-stage4-owner");
    assert_eq!(proof.source().runtime(), &c18_root_runtime());
    let DurableDelegatedLifecycleView::DispatchPreObserved(pending) = &original_view else {
        panic!("expected original dispatch Pre")
    };
    assert_eq!(data.injection_id, pending.reservation().injection_record_id());
    assert_eq!(data.pre_id, pending.pre_record_id());
    assert_eq!(
        runtime_recovery_service::current_owner(&records).unwrap(),
        adopted.records.last().unwrap()
    );
    assert_eq!(
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap(),
        original_view
    );
    adopted.assert_preserved(&fixture, &records, state);
    assert_case3_exact_recovery(&fixture, state);
    let next_raw =
        serde_json::to_vec(&json!({"session_id":"session-new", "turn_id":"turn-case3-next-owner",
        "hook_event_name":"UserPromptSubmit", "prompt":FORMAL_CYCLE_RECOVERY_MARKER}))
        .unwrap();
    run_waiting_recovery_prompt(&fixture, &next_raw);
    let next = c18_snapshot(&fixture.canonical);
    assert_eq!(next.0.len(), records.len() + 1);
    assert_eq!(&next.0[..records.len()], records);
    adopted.assert_preserved(&fixture, &next.0, state);
    assert_eq!(
        runtime_recovery_service::current_owner(&next.0)
            .unwrap()
            .source()
            .runtime()
            .runtime_turn_ref()
            .value(),
        Some("turn-case3-next-owner")
    );
    assert_case3_exact_recovery(&fixture, state);
}

#[test]
fn case3_non_execution_proof_rejects_wrong_identity_and_lineage() {
    use ody_application::services::runtime_recovery_service::{self, RuntimeRecoveryService};
    use ody_domain::canonical_recovery::runtime::RuntimeRecoveryEvent;

    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchPreObserved, None);
    let before = c18_snapshot(&fixture.canonical);
    let initial_database = fs::read(&fixture.canonical).unwrap();
    let sessions = native_creation_rejection_fixture(&fixture);
    super::super::recover_returns::run_with_sessions(
        &fixture.canonical,
        &c18_root(&fixture),
        true,
        &sessions,
    )
    .unwrap();
    let valid = c18_snapshot(&fixture.canonical).0.pop().unwrap();
    let projection = runtime_recovery_service::decode(&valid).unwrap().unwrap();
    let database = fixture.canonical.with_file_name("case3-invalid-proof.sqlite3");
    fs::write(&database, initial_database).unwrap();
    let service = RuntimeRecoveryService::new(
        CanonicalEvidenceStoreFactory.open_existing(&database).unwrap(),
    );
    for (session, logical) in [("session-old", "wrong-root"), ("wrong-session", "orchestra")] {
        let mut data = projection.clone();
        let RuntimeRecoveryEvent::NonExecutionProof(proof) = &mut data.event else {
            panic!("expected original creation rejection")
        };
        proof.parent_session_id = session.to_owned();
        let source = c21_report_close_source(
            valid.source().record_id(),
            valid.source().stage(),
            CanonicalRole::Orchestra,
            CanonicalSourceKind::RuntimeBoundary,
            RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", session).unwrap(),
                ProvenanceRef::known("runtime_turn_ref", "turn-stage4-owner").unwrap(),
                ProvenanceRef::known("logical_agent_id", logical).unwrap(),
                ProvenanceRef::Unavailable,
                ProvenanceRef::NotApplicable,
            ),
            runtime_recovery_service::related_ids(&data),
            valid.source().payload().to_vec(),
        );
        // Framing/hash/source checks pass; rejection must come from original dispatch lineage.
        runtime_recovery_service::validate_source(before.1, &source, &data).unwrap();
        let error = service.append(before.1, before.0.len() as u64, source, data).unwrap_err();
        assert!(error.to_string().contains("거부가 선택된 원래 전달의 미실행을 증명하지 않습니다"), "{error}");
        assert_eq!(c18_snapshot(&database), before);
    }
    service.append(before.1, before.0.len() as u64, valid.source().clone(), projection).unwrap();
    let (records, state) = c18_snapshot(&database);
    assert_eq!(state, before.1);
    assert_eq!(&records[..before.0.len()], before.0);
    assert_eq!(records.last(), Some(&valid));
    assert_eq!(records.len(), before.0.len() + 1);
}

#[test]
fn case15_actual_completion_without_final_requires_root_review_before_retry() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchPostObserved, None);
    let (sessions, child, late_final) =
        native_fixture(&fixture, Stage4RecoveryPhase::DispatchPostObserved);
    let lines: Vec<Value> = fs::read_to_string(&child)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str::<Value>(s).unwrap())
        .filter(|v| v["payload"]["type"] != "message")
        .collect();
    write_jsonl(&child, &lines);
    let (before, state) = c18_snapshot(&fixture.canonical);
    let original_database = fs::read(&fixture.canonical).unwrap();
    let notice = super::super::recover_returns::run_with_sessions(
        &fixture.canonical,
        &c18_root(&fixture),
        true,
        &sessions,
    )
    .unwrap();
    assert!(notice.contains("종료 증거") && notice.contains("root 검토"), "{notice}");
    let (observed, same) = c18_snapshot(&fixture.canonical);
    assert_eq!(same, state);
    assert_eq!(observed.len(), before.len() + 2);
    for proof_only in [false, true] {
        let partial =
            fixture.canonical.with_file_name(format!("ended-partial-{proof_only}.sqlite3"));
        fs::write(&partial, &original_database).unwrap();
        if proof_only {
            let row = &observed[before.len()];
            ody_application::services::runtime_recovery_service::RuntimeRecoveryService::new(
                CanonicalEvidenceStoreFactory.open_existing(&partial).unwrap(),
            )
            .append(
                state,
                before.len() as u64,
                row.source().clone(),
                ody_application::services::runtime_recovery_service::decode(row).unwrap().unwrap(),
            )
            .unwrap();
        }
        let notice = super::super::recover_returns::run_with_sessions(
            &partial,
            &c18_root(&fixture),
            false,
            &sessions.join("missing"),
        )
        .unwrap();
        assert!(c18_snapshot(&partial).0 == observed, "{notice}");
        if !proof_only {
            fs::remove_file(fixture.bootstrap_root.join(".xavi/development_trace.sqlite3"))
                .unwrap();
        }
    }

    let selection =
        ody_report_runtime::project_cycle_catalog_reader::ProjectCycleCatalogReader::open(
            &fixture.bootstrap_root,
        )
        .unwrap()
        .project_cycle_operational_token_selection(&fixture.project_root, "cycle-1", None)
        .unwrap()
        .0;
    assert!(selection.selected_scope().bindings().iter().any(|b| matches!(b.target(),
        ody_domain::operational_token_usage::OperationalTokenUsageTarget::Child { runtime_agent_id, child_runtime_turn_id, .. }
            if runtime_agent_id == CHILD && child_runtime_turn_id == CHILD_TURN)));
    assert!(matches!(
        DelegatedLifecycleService::project_snapshot(&observed, same).unwrap(),
        DurableDelegatedLifecycleView::RuntimeBound(_)
    ));
    let next = NextOperationService::new(CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap())
        .inspect("cycle-1").unwrap();
    assert_eq!(next.operation(), Some(NextOperation::RuntimeRecovery));
    assert_eq!(next.runtime_recovery_context().unwrap().execution_end_proof_id.as_deref(),
        Some(observed[before.len()].source().record_id()));
    super::super::recover_returns::run_with_sessions(
        &fixture.canonical,
        &c18_root(&fixture),
        true,
        &sessions,
    )
    .unwrap();
    assert_eq!(c18_snapshot(&fixture.canonical).0, observed);
    submit_review(
        &fixture,
        &review_payload(&fixture, "RetryStage", "Ended"),
        "reviewed-ended-retry",
    )
    .unwrap();
    assert_eq!(
        c18_snapshot(&fixture.canonical).1.attempt().unwrap().sequence().get(),
        state.attempt().unwrap().sequence().get() + 1
    );
    let replacement =
        reserve_current(&fixture, "case15_after_ended_retry", "review the remaining work");
    let before_delayed = c18_snapshot(&fixture.canonical);
    let delayed: Value = serde_json::from_slice(&c18_subagent_raw(
        Stage4RecoveryPhase::DispatchPostObserved,
        "SubagentStop",
        Some(late_final.clone()),
    ))
    .unwrap();
    c13_hook(&fixture, delayed.clone());
    let after_delayed = c18_snapshot(&fixture.canonical);
    assert_eq!(after_delayed.1, before_delayed.1);
    let view =
        DelegatedLifecycleService::project_snapshot(&after_delayed.0, after_delayed.1).unwrap();
    assert!(matches!(view, DurableDelegatedLifecycleView::DispatchReserved(ref current)
        if current.injection() == &replacement));
    assert!(super::super::recover_returns::trace_rows(&c18_root(&fixture)).unwrap().iter().any(
        |row| row.kind_raw == "SubagentStopReceipt"
            && serde_json::from_str::<Value>(&row.body).unwrap()["last_assistant_message"]
                == late_final
    ));
    c13_hook(&fixture, delayed);
    assert_eq!(c18_snapshot(&fixture.canonical), after_delayed);
}

struct FailReturnCommit<S> {
    inner: S,
    kind: CanonicalSourceKind,
}

impl<S: ody_application::ports::canonical_evidence_store::CanonicalEvidenceStore>
    ody_application::ports::canonical_evidence_store::CanonicalEvidenceStore
    for FailReturnCommit<S>
{
    fn commit(
        &self,
        command: &ody_application::ports::canonical_evidence_store::CanonicalSourceCommit,
    ) -> ody_application::ports::canonical_evidence_store::CanonicalStoreResult<
        ody_application::ports::canonical_evidence_store::CanonicalCommitReceipt,
    > {
        use ody_application::ports::canonical_evidence_store::{
            CanonicalStoreError, CanonicalStoreErrorKind,
        };
        if command.source().kind() == self.kind
            && (self.kind != CanonicalSourceKind::OrchestraJudgment
                || matches!(command.action(), Some(PersistedCycleAction::Judgment(_))))
        {
            return Err(CanonicalStoreError::new(
                CanonicalStoreErrorKind::Storage,
                "injected commit failure",
            ));
        }
        self.inner.commit(command)
    }
    fn read_source(
        &self,
        cycle: &str,
        id: &str,
    ) -> ody_application::ports::canonical_evidence_store::CanonicalStoreResult<
        Option<StoredCanonicalSource>,
    > {
        self.inner.read_source(cycle, id)
    }
    fn read_cycle(
        &self,
        cycle: &str,
    ) -> ody_application::ports::canonical_evidence_store::CanonicalStoreResult<
        Vec<StoredCanonicalSource>,
    > {
        self.inner.read_cycle(cycle)
    }
    fn read_head(
        &self,
        cycle: &str,
    ) -> ody_application::ports::canonical_evidence_store::CanonicalStoreResult<
        Option<ody_application::ports::canonical_evidence_store::CanonicalCycleHead>,
    > {
        self.inner.read_head(cycle)
    }
}

#[test]
fn case15_partial_proof_and_binding_resume_only_missing_return_commits() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchPostObserved, None);
    let (sessions, _, final_text) =
        native_fixture(&fixture, Stage4RecoveryPhase::DispatchPostObserved);
    let original_database = fs::read(&fixture.canonical).unwrap();
    let (before, state) = c18_snapshot(&fixture.canonical);
    super::super::recover_returns::run_with_sessions(
        &fixture.canonical,
        &c18_root(&fixture),
        true,
        &sessions,
    )
    .unwrap();
    let (completed, _) = c18_snapshot(&fixture.canonical);
    let proof_source = completed[before.len()].source().clone();
    let proof =
        ody_application::services::runtime_recovery_service::decode(&completed[before.len()])
            .unwrap()
            .unwrap();
    for (index, kind) in [
        CanonicalSourceKind::RuntimeBoundary,
        CanonicalSourceKind::RuntimeIdentityBinding,
        CanonicalSourceKind::AgentReturn,
    ]
    .into_iter()
    .enumerate()
    {
        let partial = fixture.canonical.with_file_name(format!("partial-{index}.sqlite3"));
        fs::write(&partial, &original_database).unwrap();
        let failing = DelegatedLifecycleService::new(FailReturnCommit {
            inner: CanonicalEvidenceStoreFactory.open_existing(&partial).unwrap(),
            kind,
        });
        assert!(
            failing
                .incorporate_completed_return(proof_source.clone(), proof.clone())
                .unwrap_err()
                .to_string()
                .contains("injected commit failure")
        );
        let persisted = c18_snapshot(&partial).0;
        assert_eq!(persisted.len(), before.len() + index);
        if index == 2 {
            use ody_domain::canonical_recovery::runtime::{
                CompletedReturnSource, RuntimeRecoveryEvent,
            };
            let mut changed = CompletedReturnSource::decode(proof_source.payload()).unwrap();
            changed.final_payload.extend_from_slice(b"changed after first completion");
            let payload = changed.encode();
            let mut projection = proof.clone();
            projection.head_id = persisted.last().unwrap().source().record_id().to_owned();
            projection.head_hash = persisted.last().unwrap().source().envelope_hash();
            projection.source_hash = Sha256Digest::of_payload(&payload);
            let RuntimeRecoveryEvent::ReturnProof(p) = &mut projection.event else {
                unreachable!()
            };
            p.final_hash = Sha256Digest::of_payload(&changed.final_payload);
            let id = format!("cycle-1-runtime-return-proof-{}", p.semantic_hash());
            let source = c21_report_close_source(
                id,
                proof_source.stage(),
                proof_source.role(),
                CanonicalSourceKind::RuntimeBoundary,
                proof_source.runtime().clone(),
                ody_application::services::runtime_recovery_service::related_ids(&projection),
                payload,
            );
            let error = DelegatedLifecycleService::new(
                CanonicalEvidenceStoreFactory.open_existing(&partial).unwrap(),
            )
            .incorporate_completed_return(source, projection)
            .unwrap_err();
            assert!(error.to_string().contains("최초 저장 증명"), "{error}");
            assert!(c18_snapshot(&partial).0 == persisted);
        }
        let resume = || {
            super::super::recover_returns::run_with_sessions(
                &partial,
                &c18_root(&fixture),
                false,
                &sessions.join("unavailable"),
            )
            .unwrap()
        };
        let notice = resume();
        let (records, after) = c18_snapshot(&partial);
        assert_eq!(after, state);
        assert!(
            records == completed,
            "{notice}; stored {} of {} rows",
            records.len(),
            completed.len()
        );
        assert_eq!(records.last().unwrap().source().payload(), final_text.as_bytes());
        resume();
        assert_eq!(c18_snapshot(&partial).0, records);
        if index == 0 {
            fs::remove_file(fixture.bootstrap_root.join(".xavi/development_trace.sqlite3"))
                .unwrap();
        }
    }
}

#[test]
fn case15_recovery_rejects_stale_head_and_cannot_skip_received_result_review() {
    let directory = TestDirectory::new();
    for phase in
        [Stage4RecoveryPhase::DispatchReserved, Stage4RecoveryPhase::ResultReceivedUnjudged]
    {
        let fixture = seed_stage4_recovery_fixture(&directory.0, phase, None);
        let before = c18_snapshot(&fixture.canonical);
        let mut payload: Value =
            serde_json::from_slice(&review_payload(&fixture, "RetryStage", "Ended")).unwrap();
        if matches!(phase, Stage4RecoveryPhase::DispatchReserved) {
            payload["head_hash"] = json!("stale");
        }
        let error = submit_review(
            &fixture,
            &serde_json::to_vec(&payload).unwrap(),
            "invalid-snapshot-review",
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("최신 상태") || error.to_string().contains("일반 루트 검토"),
            "{error}"
        );
        assert_eq!(c18_snapshot(&fixture.canonical), before);
    }
}

#[test]
fn case15_native_followup_uses_its_actual_pre_and_new_completed_turn() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchPostObserved, None);
    let (sessions, child, _) = native_fixture(&fixture, Stage4RecoveryPhase::DispatchPostObserved);
    super::super::recover_returns::run_with_sessions(
        &fixture.canonical,
        &c18_root(&fixture),
        true,
        &sessions,
    )
    .unwrap();
    let (records, state) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(first) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else {
        panic!("first return")
    };
    activity_trace::c13_review(&fixture, &first, "native-followup-review");
    let pre = activity_trace::c13_followup_pre(first.bound(), "native-followup-call");
    assert_ne!(c13_hook(&fixture, pre.clone())["hookSpecificOutput"]["permissionDecision"], "deny");
    let (before, _) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::FollowupPending(_) =
        DelegatedLifecycleService::project_snapshot(&before, state).unwrap()
    else {
        panic!("후속 Pre")
    };
    let actual = pre;
    let parent_path = sessions.join("rollout-test-session-old.jsonl");
    let mut parent: Vec<Value> = fs::read_to_string(&parent_path)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    parent.extend([
        json!({"type":"response_item","timestamp":"2026-09-14T00:00:20.000Z","payload":{"type":"function_call",
            "namespace":"collaboration","name":"followup_task","call_id":actual["tool_use_id"],"arguments":actual["tool_input"].to_string(),
            "internal_chat_message_metadata_passthrough":{"turn_id":"turn-stage4-owner"}}}),
        json!({"type":"response_item","timestamp":"2026-09-14T00:00:21.000Z","payload":{"type":"function_call_output",
            "call_id":actual["tool_use_id"],"output":"{}","internal_chat_message_metadata_passthrough":{"turn_id":"turn-stage4-owner"}}}),
    ]);
    write_jsonl(&parent_path, &parent);
    let final_text = format!(
        "{}\n원래 담당의 보완된 최종 결과\n",
        first.bound().reservation().injection().delegated_return_correlation_line()
    );
    let mut lines: Vec<Value> = fs::read_to_string(&child)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    lines.extend([
        json!({"type":"event_msg","timestamp":"2026-09-14T00:00:20.500Z","payload":{"type":"task_started","turn_id":"followup-turn"}}),
        json!({"type":"response_item","timestamp":"2026-09-14T00:00:24.000Z","payload":{"type":"message","role":"assistant","phase":"final_answer","content":[{"type":"output_text","text":final_text}]}}),
        json!({"type":"event_msg","timestamp":"2026-09-14T00:00:25.000Z","payload":{"type":"task_complete","turn_id":"followup-turn"}}),
    ]);
    write_jsonl(&child, &lines);
    let notice = super::super::recover_returns::run_with_sessions(
        &fixture.canonical,
        &c18_root(&fixture),
        true,
        &sessions,
    )
    .unwrap();
    assert!(notice.contains("편입했습니다"), "{notice}");
    let (after, same) = c18_snapshot(&fixture.canonical);
    assert_eq!(same, state);
    assert_eq!(after.len(), before.len() + 2);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(returned) =
        DelegatedLifecycleService::project_snapshot(&after, state).unwrap()
    else {
        panic!("followup return")
    };
    assert_eq!(returned.child_runtime_turn_id(), "followup-turn");
    assert_eq!(returned.exact_payload(), final_text.as_bytes());
    assert_eq!(returned.bound().binding_record_id(), first.bound().binding_record_id());
}

pub(super) fn reserve_current(
    fixture: &WaitingRecoveryFixture,
    id: &str,
    work: &str,
) -> CompleteDelegatedInjection {
    with_test_hook_executable(&fixture.executable, || {
        crate::canonical_cycle_entrypoint::reserve_dispatch_for_test(
            &[
                "--db".into(),
                fixture.canonical.to_str().unwrap().into(),
                "--repo-root".into(),
                fixture.bootstrap_root.to_str().unwrap().into(),
                "--cycle-id".into(),
                "cycle-1".into(),
                "--record-id".into(),
                id.into(),
                "--dispatch-id".into(),
                format!("dispatch-{id}"),
                "--logical-agent-id".into(),
                id.into(),
                "--purpose".into(),
                work.into(),
            ],
            work.as_bytes(),
        )
    })
    .unwrap();
    let (records, _) = c18_snapshot(&fixture.canonical);
    let injection =
        CompleteDelegatedInjection::decode(records.last().unwrap().source().payload()).unwrap();
    case15_review_initial(fixture, id, &format!("approve-{id}"), "Approve").unwrap();
    injection
}

pub(super) fn finish_current(
    fixture: &WaitingRecoveryFixture,
    injection: &CompleteDelegatedInjection,
    id: &str,
    body: &str,
    judgment: &str,
) -> String {
    finish_current_with_payload(fixture, injection, id,
        || format!("{}\n{body}", injection.delegated_return_correlation_line()), judgment)
}

pub(super) fn finish_current_with_payload(
    fixture: &WaitingRecoveryFixture,
    injection: &CompleteDelegatedInjection,
    id: &str,
    make_payload: impl FnOnce() -> String,
    judgment: &str,
) -> String {
    let agent = format!(
        "019f8575-4b98-74a3-a569-8a2d8f89{:02}{:02}",
        injection.attempt().stage().number(),
        injection.attempt().sequence().get()
    );
    let turn = format!("case15-{id}-child-turn");
    let mut pre = json!({"session_id":injection.expected_runtime_session_id(),"turn_id":injection.expected_runtime_turn_id(),
        "hook_event_name":"PreToolUse","tool_name":"spawn_agent","tool_use_id":format!("call-{id}"),
        "tool_input":{"task_name":injection.logical_agent_id(),"message":std::str::from_utf8(injection.exact_prompt()).unwrap()}});
    let response = c13_hook(fixture, pre.clone());
    assert_ne!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    pre["hook_event_name"] = json!("PostToolUse");
    pre["tool_response"] = json!({"agent_id":agent});
    c13_hook(fixture, pre);
    let mut stop = json!({"session_id":injection.expected_runtime_session_id(),"turn_id":turn,"agent_id":agent,
        "agent_type":"default","hook_event_name":"SubagentStart"});
    c13_hook(fixture, stop.clone());
    let payload = make_payload();
    stop["hook_event_name"] = json!("SubagentStop");
    stop["last_assistant_message"] = json!(payload);
    stop["stop_hook_active"] = json!(false);
    let response = c13_hook(fixture, stop);
    assert_eq!(response["continue"], false, "{response}");
    let (records, state) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else {
        panic!("new attempt return absent: {response}")
    };
    let return_id = result.return_record_id().to_owned();
    crate::canonical_cycle_entrypoint::run_protected(
        &[
            "judge".into(),
            "--db".into(),
            fixture.canonical.to_str().unwrap().into(),
            "--cycle-id".into(),
            "cycle-1".into(),
            "--record-id".into(),
            format!("judge-{id}"),
            "--kind".into(),
            judgment.into(),
            "--rationale".into(),
            "reviewed the exact remaining work result".into(),
        ],
        payload.into_bytes(),
    )
    .unwrap();
    return_id
}

#[test]
fn case15_stage7_retry_preserves_strict_input_and_stage8_fail_pass_cutoff() {
    use ody_report_runtime::project_cycle_catalog_reader::{
        ProjectCycleCatalogReader, ProjectDevelopmentReportReader,
    };
    let directory = TestDirectory::new();
    let fixture = seed_report_fixture_with_stage8_result(&directory.0, Some("FAIL"));
    let (failed, state) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(failure) =
        DelegatedLifecycleService::project_snapshot(&failed, state).unwrap()
    else {
        panic!("original FAIL")
    };
    crate::canonical_cycle_entrypoint::run_protected(
        &[
            "judge".into(),
            "--db".into(),
            fixture.canonical.to_str().unwrap().into(),
            "--cycle-id".into(),
            "cycle-1".into(),
            "--record-id".into(),
            "correct-original-fail".into(),
            "--kind".into(),
            "verification-correction-required".into(),
            "--rationale".into(),
            "correct the observed Stage 8 failure".into(),
        ],
        failure.exact_payload().to_vec(),
    )
    .unwrap();
    let original =
        reserve_current(&fixture, "case15_correction_original", "원래 보정 입력\n공백 보존  ");
    let mut review: Value =
        serde_json::from_slice(&review_payload(&fixture, "RetryStage", "NotStarted")).unwrap();
    review["effects"] =
        json!("prior accepted code changes remain; this reservation has no execution");
    review["remaining_work"] =
        json!("recheck the exact failed check under the original correction authority");
    submit_review(&fixture, &serde_json::to_vec(&review).unwrap(), "stage7-reviewed-retry")
        .unwrap();
    let current_work = format!(
        "{}\n{}",
        review["effects"].as_str().unwrap(),
        review["remaining_work"].as_str().unwrap()
    );
    let replacement = reserve_current(&fixture, "case15_correction_replacement", &current_work);
    assert_eq!(replacement.stage_work_input(), original.stage_work_input());
    assert_eq!(replacement.work_information(), current_work);
    assert!(std::str::from_utf8(replacement.exact_prompt()).unwrap().contains(&current_work));
    assert_eq!(replacement.attempt().sequence().get(), original.attempt().sequence().get() + 1);
    assert!(replacement.stage_work_input().contains(failure.return_record_id()));
    // New reservations require the current V3 capture/seal reference, while the
    // original FAIL and historical V1 sources remain unchanged.
    finish_current_with_payload(&fixture, &replacement, "correction-replacement",
        || case12::seed_return(&fixture, CanonicalStage::Correction), "accepted-for-test");
    let test = reserve_current(
        &fixture,
        "case15_verification_replacement",
        "verify the original failed check again",
    );
    let pass = finish_current(
        &fixture,
        &test,
        "verification-replacement",
        "XAVI_STAGE8_CHECK_MATRIX_V1\nCHECK\tfocused\tPASS\nXAVI_STAGE8_CHECK_MATRIX_END_V1",
        "accepted-for-report",
    );
    let accepted = c18_snapshot(&fixture.canonical);
    assert_eq!(accepted.1.attempt().unwrap().stage(), CanonicalStage::ReportClose);
    let head = accepted.0.last().unwrap();
    let prefix =
        ody_application::services::canonical_evidence_service::CanonicalPrefixReadService::new(
            CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
        )
        .read_prefix("cycle-1", head.order(), head.source().record_id())
        .unwrap();
    let cutoff = CanonicalAnchorV1::new(
        head.source().record_id(),
        head.order().get(),
        head.source().envelope_hash(),
        head.after_state().digest(),
        1,
        prefix.digest(),
    )
    .unwrap();
    let reader =
        ProjectDevelopmentReportReader::open(&fixture.bootstrap_root, &fixture.project_root)
            .unwrap();
    let frozen = reader
        .freeze_stage9_reporter_input(
            "cycle-1",
            &cutoff,
            ody_domain::canonical_delegation::Stage9ReporterContractVersion::V3,
        )
        .unwrap();
    let text = frozen.serialized_handoff();
    for expected in
        [failure.return_record_id(), pass.as_str(), "FAIL", "PASS", "stage7-reviewed-retry"]
    {
        assert!(text.contains(expected), "missing {expected}");
    }
    let delayed = json!({"session_id":"session-old","turn_id":failure.child_runtime_turn_id(),"agent_id":failure.bound().runtime_agent_id(),
        "agent_type":"default","hook_event_name":"SubagentStop","stop_hook_active":true,"last_assistant_message":std::str::from_utf8(failure.exact_payload()).unwrap()});
    c13_hook(&fixture, delayed);
    assert!(c18_snapshot(&fixture.canonical) == accepted);
    assert_eq!(
        reader
            .freeze_stage9_reporter_input(
                "cycle-1",
                &cutoff,
                ody_domain::canonical_delegation::Stage9ReporterContractVersion::V3
            )
            .unwrap()
            .serialized_handoff(),
        text
    );
    // A delayed completed-source proof for the already received FAIL belongs to its original attempt.
    use ody_domain::canonical_recovery::runtime::{
        CompletedReturnSource, ReturnEvidenceKind, RuntimeRecoveryEvent, RuntimeRecoveryEvidence,
        RuntimeReturnProof,
    };
    let original = failure.bound().reservation();
    let proof = RuntimeReturnProof {
        injection_id: original.injection_record_id().to_owned(),
        injection_hash: original.injection_hash(),
        pre_id: failure.bound().pending_dispatch().pre_record_id().to_owned(),
        post_id: failure.bound().pending_dispatch().post_record_id().to_owned(),
        followup_pre_id: None,
        parent_session_id: original.injection().expected_runtime_session_id().to_owned(),
        parent_turn_id: original.injection().expected_runtime_turn_id().to_owned(),
        child_session_id: failure.bound().runtime_agent_id().to_owned(),
        child_turn_id: failure.child_runtime_turn_id().to_owned(),
        child_agent_id: failure.bound().runtime_agent_id().to_owned(),
        agent_type: ProvenanceRef::known("agent_type", "default").unwrap(),
        final_hash: Sha256Digest::of_payload(failure.exact_payload()),
        final_at: "2026-09-14T00:00:05.000Z".into(),
        completed_at: "2026-09-14T00:00:06.000Z".into(),
        kind: ReturnEvidenceKind::NativeTurn,
    };
    let id = format!("cycle-1-runtime-return-proof-{}", proof.semantic_hash());
    let payload = CompletedReturnSource {
        original_evidence: b"fixture retained original completed FAIL evidence".to_vec(),
        final_payload: failure.exact_payload().to_vec(),
    }
    .encode();
    let data = RuntimeRecoveryEvidence {
        head_id: head.source().record_id().to_owned(),
        head_hash: head.source().envelope_hash(),
        source_hash: Sha256Digest::of_payload(&payload),
        event: RuntimeRecoveryEvent::ReturnProof(proof),
    };
    let source = c21_report_close_source(
        id,
        CanonicalStage::Verification,
        CanonicalRole::Test,
        CanonicalSourceKind::RuntimeBoundary,
        failed.last().unwrap().source().runtime().clone(),
        ody_application::services::runtime_recovery_service::related_ids(&data),
        payload,
    );
    DelegatedLifecycleService::new(
        CanonicalEvidenceStoreFactory.open_existing(&fixture.canonical).unwrap(),
    )
    .incorporate_completed_return(source, data)
    .unwrap();
    use ody_application::ports::cycle_catalog_reader::CycleCatalogReader;
    let cycles =
        ProjectCycleCatalogReader::open(&fixture.bootstrap_root).unwrap().read_cycles().unwrap();
    assert_eq!(cycles.len(), 1);
    assert_eq!(
        reader
            .freeze_stage9_reporter_input(
                "cycle-1",
                &cutoff,
                ody_domain::canonical_delegation::Stage9ReporterContractVersion::V3
            )
            .unwrap()
            .serialized_handoff(),
        text
    );
    let selection = ProjectCycleCatalogReader::open(&fixture.bootstrap_root)
        .unwrap()
        .project_cycle_operational_token_selection(&fixture.project_root, "cycle-1", None)
        .unwrap()
        .0;
    assert_eq!(selection.selected_scope().bindings().iter().filter(|b| matches!(b.target(), ody_domain::operational_token_usage::OperationalTokenUsageTarget::Child { runtime_agent_id, .. }
        if runtime_agent_id == failure.bound().runtime_agent_id())).count(), 1);
    let packet: Value = serde_json::from_str(text).unwrap();
    let mut presentation = "XAVI_STAGE9_DEVELOPER_PRESENTATIONS_V3\nFORMAT_IDENTIFIER\txavi.developer-presentation.v3\nLOCALE\tko-KR\n".to_owned();
    for entry in 1..=packet["entry_count"].as_u64().unwrap() {
        presentation.push_str(&format!("PRESENTATION\nENTRY\t{entry}\nTRANSFORMATION_STATUS\tAVAILABLE\nONE_LINE_SUMMARY_KO\t원래 기록을 보존했다.\nWORK_PERFORMED_KO\t실패와 재시도 결과를 확인했다.\nRATIONALE_KO\t정확한 근거를 사용했다.\nRESULT_AND_IMPACT_KO\t보고 기준점을 유지했다.\nVERIFICATION_KO\t저장 결과를 대조했다.\nREMAINING_AND_NEXT_KO\t게시와 종료를 확인한다.\nUNAVAILABLE_REASON\t-\nEND_PRESENTATION\n"));
    }
    presentation.push_str("XAVI_STAGE9_DEVELOPER_PRESENTATIONS_END_V3");
    let reporter = reserve_current(
        &fixture,
        "case15_reporter",
        "explain the frozen recovery and verification evidence",
    );
    finish_current(&fixture, &reporter, "reporter", &presentation, "accepted-for-close-operations");
    for command in ["report-close", "stage9-close", "final-close"] {
        let mut args = vec![
            command.into(),
            "--db".into(),
            fixture.canonical.to_str().unwrap().into(),
            "--cycle-id".into(),
            "cycle-1".into(),
            "--record-id".into(),
            format!("case15-{command}"),
            "--repo-root".into(),
            fixture.bootstrap_root.to_str().unwrap().into(),
        ];
        let input = if command == "final-close" {
            args.extend(["--rationale".into(), "reviewed the published 복구 근거".into()]);
            "원래 실패와 재시도를 보존하고 새 검증 결과를 게시했다.".as_bytes().to_vec()
        } else {
            Vec::new()
        };
        with_test_hook_executable(&fixture.executable, || {
            crate::canonical_cycle_entrypoint::run_protected(&args, input.clone())
        })
        .unwrap();
        let committed = c18_snapshot(&fixture.canonical);
        with_test_hook_executable(&fixture.executable, || {
            crate::canonical_cycle_entrypoint::run_protected(&args, input)
        })
        .unwrap();
        assert!(c18_snapshot(&fixture.canonical) == committed);
    }
    assert_eq!(c18_snapshot(&fixture.canonical).1.view(), CycleStateView::FinalClose);
}

#[test]
#[ignore = "explicit read-only inspection of an existing original runtime source"]
fn case15_inspect_original_native_source_from_environment() {
    let database =
        PathBuf::from(std::env::var_os("ODY_CASE15_NATIVE_DB").expect("explicit database"));
    let sessions =
        PathBuf::from(std::env::var_os("ODY_CASE15_NATIVE_SESSIONS").expect("explicit sessions"));
    let id = std::env::var("ODY_CASE15_NATIVE_INJECTION").expect("explicit instruction");
    let cycle = std::env::var("ODY_CASE15_NATIVE_CYCLE").expect("explicit cycle");
    let expected_hash = std::env::var("ODY_CASE15_NATIVE_FINAL_HASH").ok();
    let followup_pre_id = std::env::var("ODY_CASE15_NATIVE_FOLLOWUP_PRE").ok();
    let followup_post_id = std::env::var("ODY_CASE15_NATIVE_FOLLOWUP_POST").ok();
    let bytes = fs::read(&database).unwrap();
    let read = || {
        let service = CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory.open_read_only(&database).unwrap(),
        );
        (service.read_cycle(&cycle).unwrap(), service.replay_cycle(&cycle).unwrap())
    };
    let (records, state) = read();
    let injection = records.iter().find(|r| r.source().record_id() == id).unwrap().source();
    let pre = records.iter().find(|r| matches!(r.action(), Some(PersistedCycleAction::DelegatedDispatch(a))
        if a.boundary().phase() == ody_domain::canonical_delegation::DelegatedDispatchPhase::PreToolUse)
        && r.source().related_source_record_ids().first().is_some_and(|id| id == injection.record_id())).unwrap().source();
    if std::env::var("ODY_CASE15_NATIVE_KIND").ok().as_deref() == Some("creation-rejection") {
        let (proof, evidence) =
            ody_project_system::codex_return_source::select_creation_rejection(
                &sessions, injection, pre, None,
            )
            .unwrap()
            .unwrap();
        assert_eq!(proof.pre_id, pre.record_id());
        assert_eq!(proof.injection_hash, injection.payload_hash());
        assert_eq!(fs::read(&database).unwrap(), bytes);
        assert_eq!(read(), (records, state));
        println!(
            "read-only original rejection: parent {}, turn {}, call {}, rejected {}, source bytes {}",
            proof.parent_session_id,
            proof.parent_turn_id,
            proof.call_id,
            proof.rejected_at,
            evidence.len()
        );
        return;
    }
    let post = records.iter().find(|r| matches!(r.action(), Some(PersistedCycleAction::DelegatedDispatch(a))
        if a.boundary().phase() == ody_domain::canonical_delegation::DelegatedDispatchPhase::PostToolUse)
        && r.source().related_source_record_ids() == [pre.record_id()]).unwrap().source();
    let selected = ody_project_system::codex_return_source::select(
        &ody_project_system::codex_return_source::ReturnSourceRequest {
            sessions_root: &sessions,
            injection_source: injection,
            pre,
            post,
            observed_agent_id: None,
            observed_turn_id: None,
            observed_agent_type: None,
            followup_pre: followup_pre_id.as_ref().map(|id| records.iter().find(|r| r.source().record_id() == id).unwrap().source()),
            followup_post: followup_post_id.as_ref().map(|id| records.iter().find(|r| r.source().record_id() == id).unwrap().source()),
        },
    )
    .unwrap()
    .unwrap();
    if std::env::var("ODY_CASE15_NATIVE_KIND").ok().as_deref() == Some("execution-end") {
        let ody_project_system::codex_return_source::SelectedCompletion::WithoutReturn(proof, evidence) = selected
        else { panic!("failed execution was promoted to a result") };
        assert_eq!(Some(proof.child_turn_id.clone()), std::env::var("ODY_CASE15_NATIVE_TURN").ok());
        assert_eq!(proof.followup_pre_id, followup_pre_id);
        assert!(proof.source_issue.contains("server_overloaded"));
        assert_eq!(fs::read(&database).unwrap(), bytes);
        assert_eq!(read(), (records, state));
        println!("read-only actual failure: child {}, turn {}, completion {}, evidence bytes {}, issue {}",
            proof.child_session_id, proof.child_turn_id, proof.completed_at, evidence.len(), proof.source_issue);
        return;
    }
    let ody_project_system::codex_return_source::SelectedCompletion::Return(selected) = selected
    else {
        panic!("original final unavailable")
    };
    assert_eq!(selected.proof.final_hash.to_string(), expected_hash.expect("expected original final hash"));
    assert_eq!(
        selected.proof.agent_type,
        ody_domain::canonical_evidence::ProvenanceRef::Unavailable
    );
    assert_eq!(fs::read(&database).unwrap(), bytes);
    assert_eq!(read(), (records, state));
    println!(
        "read-only original selection: child {}, turn {}, final bytes {}, sha256 {}",
        selected.proof.child_session_id,
        selected.proof.child_turn_id,
        selected.source.final_payload.len(),
        selected.proof.final_hash
    );
}
