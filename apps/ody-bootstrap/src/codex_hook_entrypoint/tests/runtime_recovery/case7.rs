use super::*;
use crate::codex_hook_entrypoint::{EntryResult, followup, recover_returns};
use ody_application::services::delegated_lifecycle_service::followup as lifecycle;
use ody_application::services::runtime_recovery_service;
use ody_domain::canonical_recovery::runtime::RuntimeRecoveryEvent;

fn incomplete(directory: &TestDirectory) -> (WaitingRecoveryFixture, PathBuf, PathBuf) {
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

fn observe(agent: &str, parent: &str, turn: &str) -> EntryResult<Option<Vec<u8>>> {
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
        Some(&observe),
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
            assert!(result.unwrap_err().to_string().contains("원래 상위 담당"));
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
