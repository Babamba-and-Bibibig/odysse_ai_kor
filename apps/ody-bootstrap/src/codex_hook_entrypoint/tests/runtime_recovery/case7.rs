use super::*;
use crate::codex_hook_entrypoint::{EntryResult, followup, recover_returns, terminal};
use ody_application::services::delegated_lifecycle_service::followup as lifecycle;
use ody_application::services::runtime_recovery_service;
use ody_domain::canonical_recovery::runtime::RuntimeRecoveryEvent;

pub(super) fn incomplete(directory: &TestDirectory) -> (WaitingRecoveryFixture, PathBuf, PathBuf) {
    let phase = Stage4RecoveryPhase::DispatchPostObserved;
    let fixture = seed_stage4_recovery_fixture(&directory.0, phase, None);
    let (sessions, child, _) = native_fixture(&fixture, phase);
    let mut lines = read_lines(&child);
    lines.truncate(4); // Includes an earlier final without task_complete: never a result.
    write_jsonl(&child, &lines);
    c13_hook(
        &fixture,
        serde_json::from_slice(&c18_subagent_raw(phase, "SubagentStart", None)).unwrap(),
    );
    (fixture, sessions, child)
}

fn read_lines(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

pub(super) fn observe(agent: &str, parent: &str, turn: &str) -> EntryResult<Option<Vec<u8>>> {
    assert_eq!(agent, CHILD);
    assert_eq!(parent, "session-old");
    ody_project_system::codex_app_server::select_interrupted_turn(
        &json!({"thread":{
            "id":agent,"parentThreadId":parent,"status":{"type":"notLoaded"},
            "source":{"subAgent":{"thread_spawn":{"parent_thread_id":parent}}},
            "turns":[{"id":turn,"status":"interrupted","completedAt":null,"items":[]}]
        }}),
        agent,
        parent,
        turn,
    )
}

fn recover(fixture: &WaitingRecoveryFixture, sessions: &Path) -> String {
    recover_returns::run_with_observer(
        &fixture.canonical,
        &c18_root(fixture),
        true,
        sessions,
        Some(&|agent, parent, turn| observe(agent, parent, turn)
            .map(|value| value.map(ody_project_system::codex_app_server::WorkerTurnObservation::Interrupted))),
    )
    .unwrap()
}

fn continued(fixture: &WaitingRecoveryFixture, id: &str) -> lifecycle::PendingDelegatedFollowup {
    let mut review: Value =
        serde_json::from_slice(&review_payload(fixture, "Continue", "Unresolved")).unwrap();
    let contract = NextOperationService::new(
        CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    let context = contract.runtime_recovery_context().unwrap();
    review["evidence_ids"] = json!([context.injection_id, context.interruption_record_id]);
    review["remaining_work"] = json!(
        "Inspect existing tool artifacts and effects; do not repeat completed work; finish the original assignment."
    );
    submit_review(fixture, &serde_json::to_vec(&review).unwrap(), id).unwrap();
    let (records, state) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::FollowupPending(pending) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else {
        panic!("Continue must reserve the same worker")
    };
    assert_eq!(pending.instruction(), review["remaining_work"].as_str().unwrap());
    assert_eq!(pending.bound().runtime_agent_id(), CHILD);
    pending
}

fn admit(
    fixture: &WaitingRecoveryFixture,
    pending: &lifecycle::PendingDelegatedFollowup,
    call: &str,
) -> Value {
    let raw = activity_trace::c13_followup_pre(pending.bound(), call);
    let input = CodexHookInput::parse(serde_json::to_vec(&raw).unwrap()).unwrap();
    let response =
        followup::pre_with_observer(&input, &fixture.canonical, &c18_root(fixture), &observe)
            .unwrap();
    assert!(!matches!(response, CodexHookResponse::DenyPreTool { .. }), "{response:?}");
    raw
}

fn append_followup(
    sessions: &Path,
    child: &Path,
    pre: &Value,
    turn: &str,
    second: u8,
    final_text: Option<&str>,
) {
    let stamp = |delta| format!("2026-09-14T00:00:{:02}.000Z", second + delta);
    let parent_path = sessions.join("rollout-test-session-old.jsonl");
    let mut parent = read_lines(&parent_path);
    parent.extend([
        json!({"type":"response_item","timestamp":stamp(0),"payload":{"type":"function_call","namespace":"collaboration","name":"followup_task","call_id":pre["tool_use_id"],"arguments":pre["tool_input"].to_string(),"internal_chat_message_metadata_passthrough":{"turn_id":"turn-stage4-owner"}}}),
        json!({"type":"response_item","timestamp":stamp(2),"payload":{"type":"function_call_output","call_id":pre["tool_use_id"],"output":"{}","internal_chat_message_metadata_passthrough":{"turn_id":"turn-stage4-owner"}}}),
    ]);
    write_jsonl(&parent_path, &parent);
    let mut lines = read_lines(child);
    lines.push(json!({"type":"event_msg","timestamp":stamp(1),"payload":{"type":"task_started","turn_id":turn}}));
    if let Some(text) = final_text {
        lines.extend([
            json!({"type":"response_item","timestamp":stamp(3),"payload":{"type":"message","role":"assistant","phase":"final_answer","content":[{"type":"output_text","text":text}]}}),
            json!({"type":"event_msg","timestamp":stamp(4),"payload":{"type":"task_complete","turn_id":turn}}),
        ]);
    }
    write_jsonl(child, &lines);
}

#[test]
fn case7_interrupted_without_final_resumes_same_worker_and_admits_only_actual_new_return() {
    let directory = TestDirectory::new();
    let (fixture, sessions, child) = incomplete(&directory);
    let (before, state) = c18_snapshot(&fixture.canonical);
    assert!(recover(&fixture, &sessions).contains("중단"));
    let observed = c18_snapshot(&fixture.canonical).0;
    assert_eq!(observed.len(), before.len() + 1);
    assert!(matches!(
        runtime_recovery_service::decode(observed.last().unwrap()).unwrap().unwrap().event,
        RuntimeRecoveryEvent::InterruptedTurn(_)
    ));
    assert!(matches!(
        DelegatedLifecycleService::project_snapshot(&observed, state).unwrap(),
        DurableDelegatedLifecycleView::RuntimeBound(_)
    ));
    let next = NextOperationService::new(
        CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    assert_eq!(next.operation(), Some(NextOperation::RuntimeRecovery));
    recover(&fixture, &sessions);
    assert_eq!(c18_snapshot(&fixture.canonical).0, observed);
    let ended = review_payload(&fixture, "RetryStage", "Ended");
    assert!(submit_review(&fixture, &ended, "unproved-end").is_err());
    let pending = continued(&fixture, "continue-interrupted");
    assert!(pending.previous().is_none());
    let before_pre = c18_snapshot(&fixture.canonical).0;
    let review_context =
        ody_application::services::delegated_lifecycle_service::review_context::inspect(
            &before_pre,
            state,
        )
        .unwrap();
    assert!(review_context["latest_final_return"].is_null());
    assert_eq!(
        review_context["instructions"].as_array().unwrap().last().unwrap()["instruction"],
        pending.instruction()
    );
    let raw = activity_trace::c13_followup_pre(pending.bound(), "case7-call");
    let input = CodexHookInput::parse(serde_json::to_vec(&raw).unwrap()).unwrap();
    let denied =
        followup::pre_with_observer(&input, &fixture.canonical, &c18_root(&fixture), &|_, _, _| {
            Ok(None)
        })
        .unwrap();
    assert!(matches!(denied, CodexHookResponse::DenyPreTool { .. }));
    assert_eq!(c18_snapshot(&fixture.canonical).0, before_pre);
    let pre = admit(&fixture, &pending, "case7-call");
    let after_pre = c18_snapshot(&fixture.canonical).0;
    admit(&fixture, &pending, "case7-call");
    assert_eq!(c18_snapshot(&fixture.canonical).0, after_pre);
    let final_text = format!(
        "{}\nReconciled actual effects and completed remaining work",
        pending.bound().reservation().injection().delegated_return_correlation_line()
    );
    append_followup(&sessions, &child, &pre, "resumed-turn", 20, Some(&final_text));
    let notice = recover(&fixture, &sessions);
    assert!(notice.contains("편입했습니다"), "{notice}");
    let (records, after) = c18_snapshot(&fixture.canonical);
    assert_eq!(after, state);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else {
        panic!("actual new return")
    };
    assert_eq!(result.bound(), pending.bound());
    assert_eq!(result.child_runtime_turn_id(), "resumed-turn");
    assert_eq!(result.exact_payload(), final_text.as_bytes());
    assert_eq!(records.iter().filter(|r| lifecycle::is_return(r)).count(), 1);
    assert_eq!(
        lifecycle::select_result(&records.iter().collect::<Vec<_>>())
            .unwrap()
            .unwrap()
            .source()
            .record_id(),
        result.return_record_id()
    );
}

#[test]
fn case7_late_original_final_supersedes_an_unused_continuation() {
    let directory = TestDirectory::new();
    let (fixture, sessions, child) = incomplete(&directory);
    recover(&fixture, &sessions);
    let pending = continued(&fixture, "late-continue");
    let mut lines = read_lines(&child);
    let text = format!(
        "{}\nlate actual original return",
        pending.bound().reservation().injection().delegated_return_correlation_line()
    );
    lines.extend([
        json!({"type":"response_item","timestamp":"2026-09-14T00:00:10.000Z","payload":{"type":"message","role":"assistant","phase":"final_answer","content":[{"type":"output_text","text":text}]}}),
        json!({"type":"event_msg","timestamp":"2026-09-14T00:00:11.000Z","payload":{"type":"task_complete","turn_id":CHILD_TURN}}),
    ]);
    write_jsonl(&child, &lines);
    let notice = recover(&fixture, &sessions);
    assert!(notice.contains("편입했습니다"), "{notice}");
    let (records, state) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else {
        panic!("late original return")
    };
    assert_eq!(result.child_runtime_turn_id(), CHILD_TURN);
    assert_eq!(result.exact_payload(), text.as_bytes());
    let raw = activity_trace::c13_followup_pre(pending.bound(), "unused-call");
    let input = CodexHookInput::parse(serde_json::to_vec(&raw).unwrap()).unwrap();
    assert!(matches!(
        followup::pre_with_observer(&input, &fixture.canonical, &c18_root(&fixture), &observe)
            .unwrap(),
        CodexHookResponse::DenyPreTool { .. }
    ));
    assert_eq!(c18_snapshot(&fixture.canonical).0, records);
}

#[test]
fn case7_repeated_interruption_keeps_prior_result_lineage() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchPostObserved, None);
    let (sessions, child, _) = native_fixture(&fixture, Stage4RecoveryPhase::DispatchPostObserved);
    recover(&fixture, &sessions);
    let (records, state) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(original) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else {
        panic!("original")
    };
    activity_trace::c13_review(&fixture, &original, "normal-review");
    let pre = activity_trace::c13_followup_pre(original.bound(), "normal-followup");
    assert_ne!(c13_hook(&fixture, pre.clone())["hookSpecificOutput"]["permissionDecision"], "deny");
    append_followup(&sessions, &child, &pre, "interrupted-followup", 20, None);
    assert!(recover(&fixture, &sessions).contains("중단"));
    let continuation = continued(&fixture, "continue-followup");
    assert_eq!(continuation.previous().unwrap(), &original);
    let pre = admit(&fixture, &continuation, "second-followup");
    append_followup(&sessions, &child, &pre, "interrupted-again", 30, None);
    assert!(recover(&fixture, &sessions).contains("중단"));
    let continuation = continued(&fixture, "continue-again");
    let pre = admit(&fixture, &continuation, "third-followup");
    let text = format!(
        "{}\nactual latest final",
        original.bound().reservation().injection().delegated_return_correlation_line()
    );
    append_followup(&sessions, &child, &pre, "final-followup", 40, Some(&text));
    assert!(recover(&fixture, &sessions).contains("편입했습니다"));
    let (records, after) = c18_snapshot(&fixture.canonical);
    assert_eq!(after, state);
    let selected = lifecycle::select_result(&records.iter().collect::<Vec<_>>()).unwrap().unwrap();
    assert_eq!(selected.source().runtime().runtime_turn_ref().value(), Some("final-followup"));
    assert_eq!(records.iter().filter(|r| lifecycle::is_return(r)).count(), 2);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else {
        panic!("latest result")
    };
    assert_eq!(result.return_record_id(), selected.source().record_id());
}

#[test]
fn case7_late_original_return_after_dispatch_does_not_replace_the_running_followup() {
    let directory = TestDirectory::new();
    let (fixture, sessions, child) = incomplete(&directory);
    recover(&fixture, &sessions);
    let pending = continued(&fixture, "running-continue");
    let pre = admit(&fixture, &pending, "running-call");
    let line = pending.bound().reservation().injection().delegated_return_correlation_line();
    let stop: Value = serde_json::from_slice(&c18_subagent_raw(
        Stage4RecoveryPhase::DispatchPostObserved,
        "SubagentStop",
        Some(format!("{line}\nlate original result")),
    ))
    .unwrap();
    let response = c13_hook(&fixture, stop);
    let (records, state) = c18_snapshot(&fixture.canonical);
    assert_eq!(records.iter().filter(|r| lifecycle::is_return(r)).count(), 1, "{response}");
    assert!(matches!(
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap(),
        DurableDelegatedLifecycleView::FollowupPending(_)
    ));
    let text = format!("{line}\ncurrent continuation result");
    append_followup(&sessions, &child, &pre, "continued-after-late", 20, Some(&text));
    let notice = recover(&fixture, &sessions);
    assert!(notice.contains("편입했습니다"), "{notice}");
    let (records, _) = c18_snapshot(&fixture.canonical);
    assert_eq!(records.iter().filter(|r| lifecycle::is_return(r)).count(), 2);
    assert_eq!(
        lifecycle::select_result(&records.iter().collect::<Vec<_>>())
            .unwrap()
            .unwrap()
            .source()
            .payload(),
        text.as_bytes()
    );
}

#[test]
fn case7_another_parent_cannot_continue_and_a_new_original_parent_turn_must_review_again() {
    for session in ["session-old", "session-new"] {
        let directory = TestDirectory::new();
        let (fixture, sessions, _) = incomplete(&directory);
        recover(&fixture, &sessions);
        let pending = continued(&fixture, "before-handoff");
        let raw = serde_json::to_vec(&json!({"session_id":session,"turn_id":"new-owner-turn",
            "hook_event_name":"UserPromptSubmit","prompt":FORMAL_CYCLE_RECOVERY_MARKER}))
        .unwrap();
        run_waiting_recovery_prompt(&fixture, &raw);
        let (records, state) = c18_snapshot(&fixture.canonical);
        let context = runtime_recovery_service::context(&records, state).unwrap();
        assert_eq!(context.continuation_requires_original_parent, Some(session != "session-old"));
        let mut pre = activity_trace::c13_followup_pre(pending.bound(), "wrong-owner");
        pre["session_id"] = json!(session);
        pre["turn_id"] = json!("new-owner-turn");
        let input = CodexHookInput::parse(serde_json::to_vec(&pre).unwrap()).unwrap();
        assert!(matches!(
            followup::pre_with_observer(&input, &fixture.canonical, &c18_root(&fixture), &observe)
                .unwrap(),
            CodexHookResponse::DenyPreTool { .. }
        ));
        assert_eq!(c18_snapshot(&fixture.canonical).0, records);
        let review = review_payload(&fixture, "Continue", "Unresolved");
        let result = submit_review(&fixture, &review, "handoff-review");
        if session == "session-old" {
            result.unwrap();
            let response = followup::pre_with_observer(
                &input,
                &fixture.canonical,
                &c18_root(&fixture),
                &observe,
            )
            .unwrap();
            assert!(!matches!(response, CodexHookResponse::DenyPreTool { .. }), "{response:?}");
        } else {
            assert!(result.unwrap_err().to_string().contains("원래 상위 세션"));
            assert_eq!(c18_snapshot(&fixture.canonical).0, records);
        }
    }
}

#[test]
fn case7_late_interrupted_followup_final_cancels_its_unused_continuation() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchPostObserved, None);
    let (sessions, child, _) = native_fixture(&fixture, Stage4RecoveryPhase::DispatchPostObserved);
    recover(&fixture, &sessions);
    let (records, state) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(original) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else {
        panic!("original result")
    };
    activity_trace::c13_review(&fixture, &original, "normal-before-late");
    let pre = activity_trace::c13_followup_pre(original.bound(), "interrupted-before-late");
    assert_ne!(c13_hook(&fixture, pre.clone())["hookSpecificOutput"]["permissionDecision"], "deny");
    append_followup(&sessions, &child, &pre, "late-followup-turn", 20, None);
    recover(&fixture, &sessions);
    let continuation = continued(&fixture, "unused-late-continuation");
    assert!(continuation.interrupted_pre_id().is_some());
    let text = format!(
        "{}\nlate actual followup",
        original.bound().reservation().injection().delegated_return_correlation_line()
    );
    let mut lines = read_lines(&child);
    lines.extend([
        json!({"type":"response_item","timestamp":"2026-09-14T00:00:25.000Z","payload":{"type":"message","role":"assistant","phase":"final_answer","content":[{"type":"output_text","text":text}]}}),
        json!({"type":"event_msg","timestamp":"2026-09-14T00:00:26.000Z","payload":{"type":"task_complete","turn_id":"late-followup-turn"}}),
    ]);
    write_jsonl(&child, &lines);
    let notice = recover(&fixture, &sessions);
    assert!(notice.contains("편입했습니다"), "{notice}");
    let (records, after) = c18_snapshot(&fixture.canonical);
    assert_eq!(after, state);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else {
        panic!("late followup final must cancel unused continuation")
    };
    assert_eq!(result.exact_payload(), text.as_bytes());
    assert_eq!(
        lifecycle::select_result(&records.iter().collect::<Vec<_>>())
            .unwrap()
            .unwrap()
            .source()
            .record_id(),
        result.return_record_id()
    );
}

#[test]
fn case15_failed_followup_completion_selects_its_own_proof_and_reviewed_retry() {
    let directory = TestDirectory::new();
    let fixture = seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchPostObserved, None);
    let (sessions, child, _) = native_fixture(&fixture, Stage4RecoveryPhase::DispatchPostObserved);
    recover(&fixture, &sessions);
    let (original_rows, state) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(original) =
        DelegatedLifecycleService::project_snapshot(&original_rows, state).unwrap()
    else { panic!("original return") };
    activity_trace::c13_review(&fixture, &original, "before-capacity-failure");
    let pre = activity_trace::c13_followup_pre(original.bound(), "capacity-call");
    assert_ne!(c13_hook(&fixture, pre.clone())["hookSpecificOutput"]["permissionDecision"], "deny");
    let mut post = pre.clone();
    post["hook_event_name"] = json!("PostToolUse");
    post["tool_response"] = json!("");
    c13_hook(&fixture, post);
    append_followup(&sessions, &child, &pre, "capacity-turn", 20, None);
    let parent_path = sessions.join("rollout-test-session-old.jsonl");
    let mut parent = read_lines(&parent_path);
    parent.last_mut().unwrap()["payload"]["output"] = json!("");
    write_jsonl(&parent_path, &parent);
    let mut lines = read_lines(&child);
    lines.push(json!({"type":"event_msg","timestamp":"2026-09-14T00:00:23.000Z",
        "payload":{"type":"task_complete","turn_id":"capacity-turn",
        "error":{"message":"Selected model is at capacity. Please try a different model.","codex_error_info":"server_overloaded"}}}));
    write_jsonl(&child, &lines);
    let notice = recover(&fixture, &sessions);
    assert!(notice.contains("server_overloaded"), "{notice}");
    let (ended, same) = c18_snapshot(&fixture.canonical);
    assert_eq!(same, state);
    let proof = runtime_recovery_service::current_execution_end(&ended, state).unwrap().unwrap();
    let RuntimeRecoveryEvent::ExecutionEndProof(end) = runtime_recovery_service::decode(proof).unwrap().unwrap().event
    else { panic!("actual completion") };
    assert_eq!(end.child_turn_id, "capacity-turn");
    assert!(end.followup_pre_id.is_some());
    assert_eq!(ended.iter().filter(|r| lifecycle::is_return(r)).count(), 1);
    assert_eq!(lifecycle::select_result(&ended.iter().collect::<Vec<_>>()).unwrap().unwrap().source().payload(), original.exact_payload());
    let next = NextOperationService::new(CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap()).inspect("cycle-1").unwrap();
    assert_eq!(next.operation(), Some(NextOperation::RuntimeRecovery));
    assert_eq!(next.runtime_recovery_context().unwrap().execution_end_proof_id.as_deref(), Some(proof.source().record_id()));
    let mut consumed = pre.clone();
    consumed["tool_use_id"] = json!("unreserved-retry");
    assert_eq!(c13_hook(&fixture, consumed)["hookSpecificOutput"]["permissionDecision"], "deny");
    let mut unproved: Value = serde_json::from_slice(&review_payload(&fixture, "RetryStage", "Ended")).unwrap();
    unproved["evidence_ids"] = json!([end.injection_id]);
    assert!(submit_review(&fixture, &serde_json::to_vec(&unproved).unwrap(), "unproved-capacity").is_err());
    // A new root can review actual ended evidence without taking over the old worker tree.
    let raw = serde_json::to_vec(&json!({"session_id":"session-new","turn_id":"new-root-turn",
        "hook_event_name":"UserPromptSubmit","prompt":FORMAL_CYCLE_RECOVERY_MARKER})).unwrap();
    run_waiting_recovery_prompt(&fixture, &raw);
    submit_review(&fixture, &review_payload(&fixture, "RetryStage", "Ended"), "reviewed-capacity-retry").unwrap();
    let (after, retry) = c18_snapshot(&fixture.canonical);
    assert_eq!(retry.attempt().unwrap().sequence().get(), state.attempt().unwrap().sequence().get() + 1);
    assert!(runtime_recovery_service::current_execution_end(&after, retry).unwrap().is_none());
    assert_eq!(after.iter().filter(|r| lifecycle::is_return(r)).count(), 1);
}

#[test]
fn case15_failed_host_without_native_completion_remains_unresolved_and_resumes_same_worker() {
    let directory = TestDirectory::new();
    let (fixture, sessions, _) = incomplete(&directory);
    let failed = |agent: &str, parent: &str, turn: &str| {
        ody_project_system::codex_app_server::select_interrupted_turn(
            &json!({"thread":{"id":agent,"parentThreadId":parent,
                "source":{"subAgent":{"thread_spawn":{"parent_thread_id":parent}}},
                "status":{"type":"systemError"}, "turns":[{"id":turn,"status":"failed",
                    "error":{"message":"Selected model is at capacity."},"items":[]} ]}}), agent, parent, turn)
    };
    assert!(recover_returns::run_with_observer(&fixture.canonical, &c18_root(&fixture), true,
        &sessions, Some(&move |agent, parent, turn| failed(agent, parent, turn)
            .map(|value| value.map(ody_project_system::codex_app_server::WorkerTurnObservation::Interrupted))))
        .unwrap().contains("중단"));
    let (rows, state) = c18_snapshot(&fixture.canonical);
    assert!(runtime_recovery_service::current_execution_end(&rows, state).unwrap().is_none());
    assert!(submit_review(&fixture, &review_payload(&fixture,"RetryStage","Ended"), "false-end").is_err());
    let pending = continued(&fixture, "reviewed-failed-continuation");
    let raw = activity_trace::c13_followup_pre(pending.bound(), "continue-failed-worker");
    let input = CodexHookInput::parse(serde_json::to_vec(&raw).unwrap()).unwrap();
    assert!(!matches!(followup::pre_with_observer(&input, &fixture.canonical, &c18_root(&fixture), &failed).unwrap(),
        CodexHookResponse::DenyPreTool { .. }));
    let (rows, after) = c18_snapshot(&fixture.canonical);
    assert_eq!(after, state);
    assert_eq!(rows.iter().filter(|r| lifecycle::is_return(r)).count(), 0);
}

#[test]
fn case22_failed_native_completion_preserves_available_recovery_and_partial_final() {
    let directory = TestDirectory::new();
    let fixture = seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchPostObserved, None);
    let (sessions, child, _) = native_fixture(&fixture, Stage4RecoveryPhase::DispatchPostObserved);
    let mut lines = read_lines(&child);
    lines.last_mut().unwrap()["payload"]["error"] = json!({
        "message":"Selected model is at capacity.", "codex_error_info":"server_overloaded"});
    write_jsonl(&child, &lines);
    let original = fs::read(&child).unwrap();
    let state = c18_snapshot(&fixture.canonical).1;
    let notice = recover(&fixture, &sessions);
    assert!(notice.contains("server_overloaded"), "{notice}");
    let (records, after) = c18_snapshot(&fixture.canonical);
    assert_eq!(after, state);
    assert!(!records.iter().any(lifecycle::is_return));
    let proof = runtime_recovery_service::current_execution_end(&records, state).unwrap().unwrap();
    assert!(String::from_utf8_lossy(proof.source().payload()).contains("server_overloaded"));
    assert_eq!(fs::read(&child).unwrap(), original);
    let next = NextOperationService::new(CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap())
        .inspect("cycle-1").unwrap();
    assert_eq!(next.operation(), Some(NextOperation::RuntimeRecovery));
    for repeat in [false, true] {
        let stop = c21_f_stop_input("session-old", "turn-stage4-owner", repeat, None);
        let outcome = terminal::route_stop_after_recovery(&stop, &fixture.canonical, &c18_root(&fixture),
            recover_returns::inspect_with_observer(&fixture.canonical, &c18_root(&fixture), true, &sessions, None).unwrap()).unwrap();
        assert!(outcome.release_authority().is_none());
        assert!(matches!(outcome.into_response().control_response(), CodexHookResponse::Block { .. }));
        assert_eq!(c18_snapshot(&fixture.canonical), (records.clone(), state));
    }
    assert_eq!(c21_f_terminal_event_counts(&fixture), (0, 0));
    submit_review(&fixture, &review_payload(&fixture, "RetryStage", "Ended"), "review-failed-completion").unwrap();
    let (after_review, retry) = c18_snapshot(&fixture.canonical);
    assert_eq!(retry.attempt().unwrap().sequence().get(), state.attempt().unwrap().sequence().get() + 1);
    assert!(!after_review.iter().any(lifecycle::is_return));
    assert_eq!(fs::read(&child).unwrap(), original);
}

#[test]
fn case15_late_failure_before_continuation_dispatch_requires_a_new_review() {
    for was_followup in [false, true] {
        let directory = TestDirectory::new();
        let (fixture, sessions, child) = if was_followup {
            let fixture = seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchPostObserved, None);
            let (sessions, child, _) = native_fixture(&fixture, Stage4RecoveryPhase::DispatchPostObserved);
            recover(&fixture, &sessions);
            let (records, state) = c18_snapshot(&fixture.canonical);
            let DurableDelegatedLifecycleView::ResultReceivedUnjudged(original) =
                DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
            else { panic!("original result") };
            activity_trace::c13_review(&fixture, &original, "before-late-failure");
            let pre = activity_trace::c13_followup_pre(original.bound(), "will-fail-late");
            assert_ne!(c13_hook(&fixture, pre.clone())["hookSpecificOutput"]["permissionDecision"], "deny");
            append_followup(&sessions, &child, &pre, "late-failed-followup", 20, None);
            (fixture, sessions, child)
        } else { incomplete(&directory) };
        recover(&fixture, &sessions);
        let pending = continued(&fixture, "continue-before-late-failure");
        let mut lines = read_lines(&child);
        lines.push(json!({"type":"event_msg","timestamp":"2026-09-14T00:00:30.000Z",
            "payload":{"type":"task_complete","turn_id":pending.predecessor_turn_id(),
                "error":{"message":"Selected model is at capacity.","codex_error_info":"server_overloaded"}}}));
        write_jsonl(&child, &lines);
        assert!(recover(&fixture, &sessions).contains("server_overloaded"));
        let before = c18_snapshot(&fixture.canonical);
        if let Some(id) = pending.interrupted_pre_id() {
            let original_pre = before.0.iter().find(|row| row.source().record_id() == id).unwrap();
            let replay = CodexHookInput::read_stored(original_pre.source().payload()).unwrap();
            let response = followup::pre_with_observer(&replay, &fixture.canonical, &c18_root(&fixture), &observe).unwrap();
            assert!(!matches!(response.control_response(), CodexHookResponse::DenyPreTool { .. }), "{response:?}");
            assert_eq!(c18_snapshot(&fixture.canonical), before);
        }
        let contract = NextOperationService::new(CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap())
            .inspect("cycle-1").unwrap();
        let raw = activity_trace::c13_followup_pre(pending.bound(), "stale-unused-continuation");
        let input = CodexHookInput::parse(serde_json::to_vec(&raw).unwrap()).unwrap();
        let response = followup::pre_with_observer(&input, &fixture.canonical, &c18_root(&fixture), &observe).unwrap();
        assert!(matches!(response.control_response(), CodexHookResponse::DenyPreTool { .. }),
            "late failure (followup={was_followup}): operation {:?}, response {response:?}", contract.operation());
        assert_eq!(c18_snapshot(&fixture.canonical), before);
        assert_eq!(contract.operation(), Some(NextOperation::RuntimeRecovery));
        let proof = runtime_recovery_service::current_execution_end(&before.0, before.1).unwrap().unwrap();
        assert_eq!(contract.runtime_recovery_context().unwrap().execution_end_proof_id.as_deref(), Some(proof.source().record_id()));
        submit_review(&fixture, &review_payload(&fixture, "RetryStage", "Ended"), "review-late-failure").unwrap();
        let (records, state) = c18_snapshot(&fixture.canonical);
        assert_eq!(state.attempt().unwrap().sequence().get(), before.1.attempt().unwrap().sequence().get() + 1);
        assert_eq!(records.iter().filter(|row| lifecycle::is_return(row)).count(), usize::from(was_followup));
        assert!(runtime_recovery_service::current_execution_end(&records, state).unwrap().is_none());
    }
}

#[test]
fn case18_stop_closes_only_after_reviewed_recovery_actually_fails() {
    let directory = TestDirectory::new();
    let (fixture, sessions, _) = incomplete(&directory);
    let root = c18_root(&fixture);
    let missing = sessions.join("missing-original-source");
    let stop = |session: &str, agent: Option<&str>, repeat| {
        let mut value = json!({"session_id":session,"turn_id":"turn-stage4-owner",
            "hook_event_name":"Stop","stop_hook_active":repeat});
        if let Some(agent) = agent { value["agent_id"] = json!(agent); }
        CodexHookInput::parse(serde_json::to_vec(&value).unwrap()).unwrap()
    };
    let inspect = || recover_returns::inspect_with_observer(&fixture.canonical, &root, true, &missing, None).unwrap();
    let failure = inspect();
    assert!(failure.failed);
    let before = c18_snapshot(&fixture.canonical);
    let outcome = crate::codex_hook_entrypoint::terminal::route_stop_after_recovery(
        &stop("session-old", None, false), &fixture.canonical, &root, failure).unwrap();
    assert!(outcome.release_authority().is_none());
    let response = outcome.into_response();
    assert!(matches!(response.control_response(), CodexHookResponse::Block { .. }), "{response:?}");
    assert_eq!(c18_snapshot(&fixture.canonical), before);
    submit_review(&fixture, &review_payload(&fixture, "Continue", "Unresolved"), "review-unavailable-runtime").unwrap();
    let reviewed = c18_snapshot(&fixture.canonical);
    for (session, agent) in [("unrelated", None), ("session-old", Some(CHILD))] {
        let outcome = terminal::route_stop_after_recovery(&stop(session, agent, false), &fixture.canonical, &root, inspect()).unwrap();
        assert!(outcome.release_authority().is_none());
        assert_eq!(c18_snapshot(&fixture.canonical), reviewed);
    }
    // A successful inspection after a review is still normal unfinished work.
    let response = terminal::route_stop_after_recovery(&stop("session-old", None, true), &fixture.canonical, &root,
        recover_returns::inspect_with_observer(&fixture.canonical, &root, true, &sessions, None).unwrap()).unwrap().into_response();
    assert!(matches!(response.control_response(), CodexHookResponse::Block { .. }), "{response:?}");
    assert_eq!(c18_snapshot(&fixture.canonical), reviewed);
    let mut closed = None;
    for repeat in [false, true] {
        let outcome = terminal::route_stop_after_recovery(&stop("session-old", None, repeat), &fixture.canonical, &root, inspect()).unwrap();
        assert_eq!(outcome.release_authority(), Some(StopReleaseAuthority::FinalClose));
        let (records, state) = c18_snapshot(&fixture.canonical);
        assert_eq!(state.view(), CycleStateView::FinalClose);
        assert_eq!(&records[..reviewed.0.len()], reviewed.0.as_slice());
        assert_eq!(records.len(), reviewed.0.len() + 1);
        if let Some(bytes) = &closed { assert_eq!(&c21_f_bytes(&fixture), bytes); }
        closed = Some(c21_f_bytes(&fixture));
    }
}

#[test]
fn case3_late_original_stop_does_not_replace_current_followup_observation() {
    let directory = TestDirectory::new();
    let (fixture, sessions, child) = incomplete(&directory);
    recover(&fixture, &sessions);
    let pending = continued(&fixture, "case3-followup");
    let pre = admit(&fixture, &pending, "case3-followup-call");
    append_followup(&sessions, &child, &pre, "current-followup-turn", 20, None);
    let line = pending.bound().reservation().injection().delegated_return_correlation_line();
    let stop = CodexHookInput::parse(c18_subagent_raw(Stage4RecoveryPhase::DispatchPostObserved,
        "SubagentStop", Some(format!("{line}\nold final without native completion")))).unwrap();
    crate::codex_hook_entrypoint::retained_returns::retain(
        &stop, &fixture.canonical, &c18_root(&fixture)).unwrap();
    let before = c18_snapshot(&fixture.canonical);
    let input = CodexHookInput::parse(super::case3::wait_event(
        "Wait interrupted by new input.", "case3-followup-event").to_string()).unwrap();
    let response = recover_returns::after_wait_with_observer(&input, &fixture.canonical,
        &c18_root(&fixture), || Ok(sessions.clone()), &|agent, parent, turn| {
            assert_eq!((agent, parent, turn), (CHILD, "session-old", "current-followup-turn"));
            waiting_for_approval(agent, parent, turn)
        }).unwrap().unwrap();
    assert!(format!("{response:?}").contains("waitingOnApproval"));
    assert_eq!(c18_snapshot(&fixture.canonical), before);
    let output = super::case3::next_wait(&fixture, json!(3_600_000), "case3-followup-wait");
    assert_ne!(output["hookSpecificOutput"]["permissionDecision"], "deny", "{output}");
}

pub(super) fn waiting_for_approval(agent: &str, parent: &str, turn: &str)
    -> EntryResult<Option<ody_project_system::codex_app_server::WorkerTurnObservation>> {
    ody_project_system::codex_app_server::select_worker_turn(&json!({"thread":{
        "id":agent,"parentThreadId":parent,
        "source":{"subAgent":{"thread_spawn":{"parent_thread_id":parent}}},
        "status":{"type":"active","activeFlags":["waitingOnApproval"]},
        "turns":[{"id":turn,"status":"inProgress","items":[]}]
    }}), agent, parent, turn)
}

#[test]
fn case18_failure_close_excludes_superseded_root_turns() {
    let directory = TestDirectory::new();
    let (fixture, sessions, _) = incomplete(&directory);
    let root = c18_root(&fixture);
    c13_hook(&fixture, json!({"session_id":"session-old","turn_id":"new-user-turn",
        "hook_event_name":"UserPromptSubmit","prompt":"현재 진행 상황을 알려줘"}));
    submit_review(&fixture, &review_payload(&fixture, "Continue", "Unresolved"),
        "review-after-new-user-input").unwrap();
    let before = c21_f_bytes(&fixture);
    for (turn, may_wait) in [("turn-stage4-owner", false), ("new-user-turn", true)] {
        for repeat in [false, true] {
            let value = json!({"session_id":"session-old", "turn_id":turn,
                "hook_event_name":"Stop","stop_hook_active":repeat});
            let input = CodexHookInput::parse(serde_json::to_vec(&value).unwrap()).unwrap();
            let inspection = recover_returns::inspect_with_observer(&fixture.canonical, &root,
                true, &sessions.join("missing-original-source"), None).unwrap();
            if c18_snapshot(&fixture.canonical).1.view() != CycleStateView::FinalClose { assert!(inspection.failed); }
            let outcome = terminal::route_stop_after_recovery(&input, &fixture.canonical,
                &root, inspection).unwrap();
            assert_eq!(outcome.release_authority().is_some(), may_wait);
            let response = outcome.into_response();
            assert_eq!(matches!(response.control_response(), CodexHookResponse::Continue), may_wait, "turn={turn:?}, repeat={repeat}: {response:?}");
            if may_wait {
                assert_eq!(c18_snapshot(&fixture.canonical).1.view(), CycleStateView::FinalClose);
                assert_eq!(c21_f_terminal_event_counts(&fixture), (1, 1));
            } else {
                assert_eq!(c21_f_bytes(&fixture), before);
            }
        }
    }
}

#[test]
fn case22_exact_host_approval_wait_blocks_final_without_completion_or_release() {
    let directory = TestDirectory::new();
    let (fixture, sessions, _) = incomplete(&directory);
    let command = "ps -axo pid,ppid,lstart,command";
    let pre = json!({"session_id":"session-old","turn_id":CHILD_TURN,"agent_id":CHILD,
        "hook_event_name":"PreToolUse","tool_name":"Bash","tool_use_id":"host-process-read",
        "tool_input":{"command":command,"description":"Read existing worker processes"}});
    c13_hook(&fixture, pre.clone());
    let mut permission = pre.clone();
    permission["hook_event_name"] = json!("PermissionRequest");
    permission.as_object_mut().unwrap().remove("tool_use_id");
    c13_hook(&fixture, permission.clone());
    // Exact repeated receipts do not manufacture a second command or decision.
    c13_hook(&fixture, permission);
    let root = c18_root(&fixture);
    let inspect = || recover_returns::inspect_with_observer(&fixture.canonical, &root, true,
        &sessions, Some(&waiting_for_approval)).unwrap();
    let stop = |session: &str, turn: &str, agent: Option<&str>, repeat| {
        let mut value = json!({"session_id":session,"turn_id":turn,
            "hook_event_name":"Stop","stop_hook_active":repeat});
        if let Some(agent) = agent { value["agent_id"] = json!(agent); }
        CodexHookInput::parse(serde_json::to_vec(&value).unwrap()).unwrap()
    };
    let before = c21_f_bytes(&fixture);
    for repeat in [false, true, true] {
        let inspection = inspect();
        assert!(!inspection.failed);
        assert!(inspection.approval_wait_head.is_some());
        assert!(inspection.notice.contains(command), "{}", inspection.notice);
        assert!(inspection.notice.contains("host-process-read"));
        let outcome = terminal::route_stop_after_recovery(
            &stop("session-old", "turn-stage4-owner", None, repeat),
            &fixture.canonical, &root, inspection).unwrap();
        assert!(outcome.release_authority().is_none());
        let response = outcome.into_response();
        assert!(matches!(response.control_response(), CodexHookResponse::Block { .. }), "{response:?}");
        assert!(format!("{response:?}").contains("현재 담당의 실제 호스트 승인 대기"));
        assert_eq!(c21_f_bytes(&fixture), before);
    }
    for (session, agent) in [("unrelated", None), ("session-old", Some(CHILD))] {
        let response = terminal::route_stop_after_recovery(
            &stop(session, "turn-stage4-owner", agent, false),
            &fixture.canonical, &root, inspect()).unwrap().into_response();
        assert!(!format!("{response:?}").contains("현재 담당의 실제 호스트 승인 대기"));
    }
    let no_host_observation = recover_returns::inspect_with_observer(&fixture.canonical, &root,
        true, &sessions, None).unwrap();
    assert!(no_host_observation.approval_wait_head.is_none());
    let response = terminal::route_stop_after_recovery(
        &stop("session-old", "turn-stage4-owner", None, true), &fixture.canonical, &root,
        no_host_observation).unwrap().into_response();
    assert!(matches!(response.control_response(), CodexHookResponse::Block { .. }));

    let mut post = pre.clone();
    post["hook_event_name"] = json!("PostToolUse");
    post["tool_response"] = json!({"exit_code":0});
    c13_hook(&fixture, post);
    let after_post = inspect();
    assert!(after_post.approval_wait_head.is_some());
    assert!(after_post.notice.contains("도구 결과가 이미 있어"), "{}", after_post.notice);
    assert!(!after_post.notice.contains(command), "completed request must not be presented as pending");

    // The same command in two real calls remains ambiguous; never pick the first.
    let mut second = pre;
    second["tool_use_id"] = json!("another-process-read");
    c13_hook(&fixture, second);
    assert!(inspect().notice.contains("요청 상세 연결 미확인"));
    let old_inspection = inspect();
    c13_hook(&fixture, json!({"session_id":"session-old","turn_id":"new-user-turn",
        "hook_event_name":"UserPromptSubmit","prompt":"현재 상태를 알려줘"}));
    let after_input = c21_f_bytes(&fixture);
    let response = terminal::route_stop_after_recovery(
        &stop("session-old", "new-user-turn", None, true), &fixture.canonical, &root,
        old_inspection).unwrap().into_response();
    assert!(matches!(response.control_response(), CodexHookResponse::Block { .. }));
    assert_eq!(c21_f_bytes(&fixture), after_input);
}

#[test]
fn case15_approval_wait_does_not_bypass_available_recovery() {
    let directory = TestDirectory::new();
    let (fixture, sessions, _) = incomplete(&directory);
    recover(&fixture, &sessions);
    let root = c18_root(&fixture);
    let before = c21_f_bytes(&fixture);
    let inspection = recover_returns::inspect_with_observer(&fixture.canonical, &root,
        true, &sessions, Some(&waiting_for_approval)).unwrap();
    assert!(inspection.approval_wait_head.is_some());
    let contract = NextOperationService::new(CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap())
        .inspect("cycle-1").unwrap();
    assert_eq!(contract.operation(), Some(NextOperation::RuntimeRecovery));
    let input = CodexHookInput::parse(serde_json::to_vec(&json!({"session_id":"session-old",
        "turn_id":"turn-stage4-owner","hook_event_name":"Stop","stop_hook_active":true})).unwrap()).unwrap();
    let outcome = terminal::route_stop_after_recovery(&input, &fixture.canonical, &root,
        inspection).unwrap();
    assert!(outcome.release_authority().is_none());
    assert!(matches!(outcome.into_response().control_response(), CodexHookResponse::Block { .. }));
    assert_eq!(c21_f_bytes(&fixture), before);
}

#[test]
fn case22_stdin_approval_details_use_observed_request_identity_without_new_pre() {
    let directory = TestDirectory::new();
    let (fixture, sessions, _) = incomplete(&directory);
    let root = c18_root(&fixture);
    let pre = json!({"session_id":"session-old", "turn_id":CHILD_TURN, "agent_id":CHILD,
        "hook_event_name":"PreToolUse", "tool_name":"Bash", "tool_use_id":"original-exec",
        "tool_input":{"command":"node visual-driver.cjs"}});
    c13_hook(&fixture, pre.clone());
    let request = |id: &str| json!({"session_id":"session-old", "turn_id":CHILD_TURN, "agent_id":CHILD,
        "hook_event_name":"PermissionRequest", "tool_name":"write_stdin", "tool_input":{
            "session_id":68100, "chars":"PASS reviewed images\n", "parent_call_id":"original-exec",
            "approval_id":id, "sandbox_permissions":"require_escalated"}});
    c13_hook(&fixture, request("stdin-first"));
    c13_hook(&fixture, request("stdin-second"));
    c13_hook(&fixture, request("stdin-second"));
    let before = c21_f_bytes(&fixture);
    let inspection = recover_returns::inspect_with_observer(&fixture.canonical, &root, true,
        &sessions, Some(&waiting_for_approval)).unwrap();
    assert!(inspection.approval_wait_head.is_some());
    for expected in ["2건", "write_stdin", "stdin-second", "original-exec", "68100", "현재 미결 UI 항목인지는 확인되지"] {
        assert!(inspection.notice.contains(expected), "{expected}: {}", inspection.notice);
    }
    assert!(!inspection.notice.contains("stdin-first"));
    assert_eq!(c21_f_bytes(&fixture), before);
    let rows = recover_returns::trace_rows(&root).unwrap();
    let unrelated = recover_returns::approval_wait_notice(&rows, "other-parent", CHILD, CHILD_TURN);
    assert!(!unrelated.contains("stdin-second"));
    let mut damaged = rows.clone();
    damaged.iter_mut().find(|row| row.kind_raw == "PermissionRequest").unwrap().content_hash = Some("invalid".into());
    let notice = recover_returns::approval_wait_notice(&damaged, "session-old", CHILD, CHILD_TURN);
    assert!(notice.contains("hash 미확인"));
    assert!(!notice.contains("stdin-second"));
    let mut post = pre;
    post["hook_event_name"] = json!("PostToolUse");
    post["tool_response"] = json!({"exit_code":0});
    c13_hook(&fixture, post);
    let rows = recover_returns::trace_rows(&root).unwrap();
    let notice = recover_returns::approval_wait_notice(&rows, "session-old", CHILD, CHILD_TURN);
    assert!(notice.contains("원래 실행의 도구 결과가 이미 있어"));
    assert!(!notice.contains("stdin-second"));
}

#[test]
fn case15_followup_approval_wait_yields_to_actual_completion() {
    let directory = TestDirectory::new();
    let (fixture, sessions, child) = incomplete(&directory);
    recover(&fixture, &sessions);
    let pending = continued(&fixture, "review-before-host-wait");
    let pre = admit(&fixture, &pending, "followup-before-host-wait");
    append_followup(&sessions, &child, &pre, "resumed-approval-turn", 20, None);
    let root = c18_root(&fixture);
    let before_wait = c21_f_bytes(&fixture);
    let waiting = recover_returns::inspect_with_observer(&fixture.canonical, &root,
        true, &sessions, Some(&|agent, parent, turn| {
            assert_eq!((agent, parent, turn), (CHILD, "session-old", "resumed-approval-turn"));
            waiting_for_approval(agent, parent, turn)
        })).unwrap();
    assert!(!waiting.failed, "{}", waiting.notice);
    assert!(waiting.approval_wait_head.is_some());
    assert_eq!(c21_f_bytes(&fixture), before_wait);

    let final_text = format!("{}\nCompleted remaining work after the host response",
        pending.bound().reservation().injection().delegated_return_correlation_line());
    let mut lines = read_lines(&child);
    lines.extend([
        json!({"type":"response_item","timestamp":"2026-09-14T00:00:30.000Z",
            "payload":{"type":"message","role":"assistant","phase":"final_answer",
                "content":[{"type":"output_text","text":final_text}]}}),
        json!({"type":"event_msg","timestamp":"2026-09-14T00:00:31.000Z",
            "payload":{"type":"task_complete","turn_id":"resumed-approval-turn"}}),
    ]);
    write_jsonl(&child, &lines);
    let completed = recover_returns::inspect_with_observer(&fixture.canonical, &root,
        true, &sessions, Some(&|_, _, _| panic!("actual completion must not re-observe approval waiting"))).unwrap();
    assert!(!completed.failed, "{}", completed.notice);
    assert!(completed.approval_wait_head.is_none());
    let (records, state) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else { panic!("completed followup must await its own review"); };
    assert_eq!(result.child_runtime_turn_id(), "resumed-approval-turn");
    assert_eq!(result.exact_payload(), final_text.as_bytes());
    let before_stop = c21_f_bytes(&fixture);
    let input = CodexHookInput::parse(serde_json::to_vec(&json!({"session_id":"session-old",
        "turn_id":"turn-stage4-owner","hook_event_name":"Stop","stop_hook_active":true})).unwrap()).unwrap();
    let outcome = terminal::route_stop_after_recovery(&input, &fixture.canonical, &root,
        waiting).unwrap();
    assert!(outcome.release_authority().is_none());
    assert!(matches!(outcome.into_response().control_response(), CodexHookResponse::Block { .. }));
    assert_eq!(c21_f_bytes(&fixture), before_stop);
}

#[test]
fn case15_unlinked_root_can_report_interruption_before_any_recovery_review() {
    let directory = TestDirectory::new();
    let (fixture, sessions, _) = incomplete(&directory);
    recover(&fixture, &sessions);
    let contract = NextOperationService::new(CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap())
        .inspect("cycle-1").unwrap();
    assert!(contract.operation().is_some(), "the blocked root can still see a recovery operation");
    let before = c21_f_bytes(&fixture);
    for repeat in [false, true, true] {
        let output = c13_hook(&fixture, json!({"session_id":"session-old","turn_id":"daemon-unlinked-turn",
            "hook_event_name":"Stop","stop_hook_active":repeat}));
        assert!(output.get("decision").is_none(), "{output}");
        assert!(output["systemMessage"].as_str().unwrap().contains("정식 실행 turn"));
        assert_eq!(c21_f_bytes(&fixture), before);
    }
    let output = c13_hook(&fixture, json!({"session_id":"session-old","turn_id":"turn-stage4-owner",
        "hook_event_name":"Stop","stop_hook_active":true}));
    assert_eq!(output["decision"], "block");
    assert_eq!(c21_f_bytes(&fixture), before);
}
