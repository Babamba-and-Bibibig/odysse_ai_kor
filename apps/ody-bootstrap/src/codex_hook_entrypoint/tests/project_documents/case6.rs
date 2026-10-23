use super::*;

fn end_prompt() -> CodexHookInput {
    CodexHookInput::parse(
        json!({"hook_event_name":"UserPromptSubmit", "session_id":"session-old",
        "turn_id":"turn-end", "prompt":FORMAL_CYCLE_END_MARKER})
        .to_string()
        .as_bytes(),
    )
    .unwrap()
}

fn supplemental_prompt(turn: &str, prompt: &str) -> CodexHookInput {
    CodexHookInput::parse(
        json!({"hook_event_name":"UserPromptSubmit", "session_id":"session-old",
        "turn_id":turn, "prompt":prompt})
        .to_string()
        .as_bytes(),
    )
    .unwrap()
}

fn fail_hook_output(fixture: &WaitingRecoveryFixture, input: &CodexHookInput) {
    struct BrokenOutput;
    impl std::io::Write for BrokenOutput {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("actual stdout failure"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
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
            &mut BrokenOutput,
        )
    });
    assert!(result.is_err());
}

#[test]
fn case6_new_input_preserves_already_updated_document_baseline() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "case6-baseline",
        &"61".repeat(32),
        RecoveryFixtureState::UserApproval,
    );
    seed_documents(&fixture);
    let end = end_prompt();
    run_waiting_recovery_prompt(&fixture, end.raw());
    let original = docs::pending(&root(&fixture), &records(&fixture), &end).unwrap().unwrap();
    finish(&fixture, &end);
    let hashes = docs::documents(&root(&fixture)).unwrap();
    let next = supplemental_prompt("turn-followup", "문서에는 미검사 항목도 남겨줘");
    run_waiting_recovery_prompt(&fixture, next.raw());
    let pending = docs::pending(&root(&fixture), &records(&fixture), &next).unwrap().unwrap();
    assert_eq!(pending["documents"], original["documents"], "a prompt is not new product work");
    assert!(
        docs::finish(&root(&fixture), &pending, finish_review(&root(&fixture), &pending)).is_ok()
    );
    assert_eq!(
        docs::documents(&root(&fixture)).unwrap(),
        hashes,
        "no artificial second document edit"
    );
}

#[test]
fn case6_repeated_hook_uses_delivered_ender_reference() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "case6-context",
        &"62".repeat(32),
        RecoveryFixtureState::UserApproval,
    );
    seed_documents(&fixture);
    let end = end_prompt();
    let first = String::from_utf8(run_waiting_recovery_prompt(&fixture, end.raw())).unwrap();
    assert!(first.contains("Product ender.md"));
    let stop = c21_f_stop_input("session-old", "turn-end", true, None);
    let repeated = String::from_utf8(run_waiting_recovery_prompt(&fixture, stop.raw())).unwrap();
    assert!(
        !repeated.contains("Product ender.md"),
        "already delivered ender must not be reprinted"
    );
    assert!(repeated.contains("project-docs") && repeated.contains("finish"));
    assert!(repeated.contains("block"), "still requires actual document completion");
}

#[test]
fn case6_independent_request_is_delivered_only_after_actual_terminal_release() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "case6-followup",
        &"63".repeat(32),
        RecoveryFixtureState::UserApproval,
    );
    seed_documents(&fixture);
    let end = end_prompt();
    run_waiting_recovery_prompt(&fixture, end.raw());
    let supplemental = supplemental_prompt("turn-docs", "FAIL 항목은 문서에 남겨줘");
    run_waiting_recovery_prompt(&fixture, supplemental.raw());
    let followup = supplemental_prompt("turn-followup", "종료한 뒤 Ody 오류의 원인을 조사해줘");
    run_waiting_recovery_prompt(&fixture, followup.raw());
    let root = root(&fixture);
    let before = records(&fixture);
    let pending = docs::pending(&root, &before, &followup).unwrap().unwrap();
    fs::write(
        fixture.project_root.join("doc/02_recent_changes.md"),
        "Actual result; FAIL and UNRUN retained.\n",
    )
    .unwrap();
    let mut review = finish_review(&root, &pending);
    assert_eq!(review["requests"].as_array().unwrap().len(), 2);
    review["requests"][1]["disposition"] = json!("after_closeout");
    review["requests"][1]["reason"] =
        json!("The user separately authorized an Ody investigation after closing");
    let result = docs::finish(&root, &pending, review).unwrap();
    let preview = docs::delivery_result(&root, &fixture.canonical, &pending, result).unwrap();
    assert_eq!(records(&fixture), before, "review does not perform termination or follow-up work");
    let stop = c21_f_stop_input(
        "session-old",
        "turn-followup",
        true,
        preview["final_user_summary_json"].as_str(),
    );
    let response: Value =
        serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, stop.raw())).unwrap();
    assert_eq!(
        response["decision"], "block",
        "the real Stop must carry the already authorized follow-up"
    );
    let reason = response["reason"].as_str().unwrap();
    assert!(reason.contains("종료한 뒤 Ody 오류의 원인을 조사해줘"));
    assert!(!reason.contains("FAIL 항목은 문서에 남겨줘"));
    assert!(reason.contains("새 제품 변경은 정식 새 작업싸이클"));
    let manager = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap();
    assert_eq!(
        manager.resolve_installed_association(&fixture.installation_id).unwrap(),
        ProjectHookAssociation::Unbound
    );
    let after = records(&fixture);
    assert_eq!(after.len(), before.len() + 1);
    let terminal =
        UserTerminationEvidenceV1::decode(after.last().unwrap().source().payload()).unwrap();
    assert_eq!(terminal.exact_user_request(), end.raw());
    assert_eq!(terminal.user_summary_input(), preview["final_user_summary_json"].as_str().unwrap());
    let replay: Value =
        serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, stop.raw())).unwrap();
    assert_ne!(replay["decision"], "block", "do not dispatch an already delivered request again");
    assert_eq!(records(&fixture), after);
}

#[test]
fn case6_same_turn_inputs_preserve_order_and_require_exact_request_judgments() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "case6-same-turn",
        &"64".repeat(32),
        RecoveryFixtureState::UserApproval,
    );
    seed_documents(&fixture);
    let end = end_prompt();
    run_waiting_recovery_prompt(&fixture, end.raw());
    let first = supplemental_prompt("turn-end", "실패를 문서에 남겨줘");
    run_waiting_recovery_prompt(&fixture, first.raw());
    let second = supplemental_prompt("turn-end", "종료 후 Ody 원인 조사도 해줘");
    run_waiting_recovery_prompt(&fixture, second.raw());
    let root = root(&fixture);
    let before = records(&fixture);
    let pending = docs::pending(&root, &before, &second).unwrap().unwrap();
    let sources = docs::request_sources(&root, &pending).unwrap();
    assert_eq!(
        sources.iter().map(|s| s["prompt"].as_str().unwrap()).collect::<Vec<_>>(),
        vec!["실패를 문서에 남겨줘", "종료 후 Ody 원인 조사도 해줘"]
    );
    run_waiting_recovery_prompt(&fixture, first.raw());
    assert_eq!(
        docs::pending(&root, &before, &second).unwrap().unwrap(),
        pending,
        "old input replay cannot reclaim ownership"
    );
    fs::write(fixture.project_root.join("doc/02_recent_changes.md"), "Updated actual result\n")
        .unwrap();
    let valid = finish_review(&root, &pending);
    let mut missing = valid.clone();
    missing.as_object_mut().unwrap().remove("requests");
    assert!(docs::finish(&root, &pending, missing).is_err());
    let mut partial = valid.clone();
    partial["requests"].as_array_mut().unwrap().pop();
    assert!(docs::finish(&root, &pending, partial).is_err());
    let mut forged = valid.clone();
    forged["requests"][0]["source_id"] = json!("another-input");
    assert!(docs::finish(&root, &pending, forged).is_err());
    let mut duplicate = valid.clone();
    duplicate["requests"][1] = duplicate["requests"][0].clone();
    assert!(docs::finish(&root, &pending, duplicate).is_err());
    assert!(docs::finish(&root, &pending, valid).is_ok());
    assert_eq!(records(&fixture), before);
}

#[test]
fn case6_prepared_context_is_not_delivery_and_changed_ender_is_reread() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "case6-output-failure",
        &"65".repeat(32),
        RecoveryFixtureState::UserApproval,
    );
    seed_documents(&fixture);
    let end = end_prompt();
    fail_hook_output(&fixture, &end);
    let replay = String::from_utf8(run_waiting_recovery_prompt(&fixture, end.raw())).unwrap();
    assert!(replay.contains("Product ender.md"), "failed output cannot suppress needed input");
    let root = root(&fixture);
    let pending = docs::pending(&root, &records(&fixture), &end).unwrap().unwrap();
    fs::write(
        fixture.project_root.join("doc/ender.md"),
        "# Changed ender\nRead the current instructions.\n",
    )
    .unwrap();
    fs::write(fixture.project_root.join("doc/02_recent_changes.md"), "Actual final work\n")
        .unwrap();
    assert!(docs::finish(&root, &pending, finish_review(&root, &pending)).is_err());
    let stop = c21_f_stop_input("session-old", "turn-end", true, None);
    let changed = String::from_utf8(run_waiting_recovery_prompt(&fixture, stop.raw())).unwrap();
    assert!(changed.contains("Changed ender"));
    assert!(docs::finish(&root, &pending, finish_review(&root, &pending)).is_ok());
}

#[test]
fn case6_failed_handoff_output_recovers_after_release_without_reclosing() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "case6-relay-output",
        &"66".repeat(32),
        RecoveryFixtureState::UserApproval,
    );
    seed_documents(&fixture);
    let end = end_prompt();
    run_waiting_recovery_prompt(&fixture, end.raw());
    let followup = supplemental_prompt("turn-followup", "종료 뒤 Ody 결함을 조사해줘");
    run_waiting_recovery_prompt(&fixture, followup.raw());
    fs::write(fixture.project_root.join("doc/02_recent_changes.md"), "Actual final result\n")
        .unwrap();
    let root = root(&fixture);
    let pending = docs::pending(&root, &records(&fixture), &followup).unwrap().unwrap();
    let mut review = finish_review(&root, &pending);
    review["requests"][0]["disposition"] = json!("after_closeout");
    let result = docs::finish(&root, &pending, review).unwrap();
    let preview = docs::delivery_result(&root, &fixture.canonical, &pending, result).unwrap();
    let stop = c21_f_stop_input(
        "session-old",
        "turn-followup",
        true,
        preview["final_user_summary_json"].as_str(),
    );
    fail_hook_output(&fixture, &stop);
    let after = records(&fixture);
    assert_eq!(after.last().unwrap().source().kind(), CanonicalSourceKind::FinalClose);
    let other = c21_f_stop_input("unrelated-session", "turn-followup", true, None);
    let unrelated = String::from_utf8(run_waiting_recovery_prompt(&fixture, other.raw())).unwrap();
    assert!(!unrelated.contains("종료 뒤 Ody 결함"));
    let replay: Value =
        serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, stop.raw())).unwrap();
    assert_eq!(replay["decision"], "block");
    assert!(replay["reason"].as_str().unwrap().contains("종료 뒤 Ody 결함을 조사해줘"));
    assert_eq!(records(&fixture), after, "retry output only; never repeat terminal effects");
    let repeated: Value =
        serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, stop.raw())).unwrap();
    assert_ne!(repeated["decision"], "block");
}

#[test]
fn case6_compact_resume_requires_the_actual_ender_again() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "case6-compact",
        &"67".repeat(32),
        RecoveryFixtureState::UserApproval,
    );
    seed_documents(&fixture);
    let end = end_prompt();
    run_waiting_recovery_prompt(&fixture, end.raw());
    let stop = c21_f_stop_input("session-old", "turn-end", true, None);
    let repeated = String::from_utf8(run_waiting_recovery_prompt(&fixture, stop.raw())).unwrap();
    assert!(!repeated.contains("Product ender.md"));
    let compact =
        json!({"hook_event_name":"SessionStart", "session_id":"session-old", "source":"compact"})
            .to_string();
    run_waiting_recovery_prompt(&fixture, compact.as_bytes());
    let resumed = String::from_utf8(run_waiting_recovery_prompt(&fixture, stop.raw())).unwrap();
    assert!(
        resumed.contains("Product ender.md"),
        "old output is not retained model context after compact"
    );
}

#[test]
fn case6_host_handoff_is_not_a_new_user_control_command() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "case6-host-context",
        &"68".repeat(32),
        RecoveryFixtureState::UserApproval,
    );
    seed_documents(&fixture);
    let end = supplemental_prompt(
        "turn-end",
        &format!("{FORMAL_CYCLE_END_MARKER} 종료 뒤 Ody 원인을 조사해줘"),
    );
    run_waiting_recovery_prompt(&fixture, end.raw());
    fs::write(fixture.project_root.join("doc/02_recent_changes.md"), "Actual final result\n")
        .unwrap();
    let root = root(&fixture);
    let pending = docs::pending(&root, &records(&fixture), &end).unwrap().unwrap();
    let mut review = finish_review(&root, &pending);
    review["requests"][0]["disposition"] = json!("after_closeout");
    let result = docs::finish(&root, &pending, review).unwrap();
    let preview = docs::delivery_result(&root, &fixture.canonical, &pending, result).unwrap();
    let stop = c21_f_stop_input(
        "session-old",
        "turn-end",
        true,
        preview["final_user_summary_json"].as_str(),
    );
    let response: Value =
        serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, stop.raw())).unwrap();
    let handoff = response["reason"].as_str().unwrap();
    assert!(handoff.contains(FORMAL_CYCLE_END_MARKER), "the exact original request remains data");
    let after = records(&fixture);
    // The documented host contract can send the Stop reason as its continuation prompt.
    let continuation = supplemental_prompt("host-continuation", handoff);
    let result: Value =
        serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, continuation.raw())).unwrap();
    assert!(result.get("decision").is_none());
    assert_eq!(
        records(&fixture),
        after,
        "the host continuation cannot become new canonical user authority"
    );
    assert_eq!(
        ProjectCodexHookManager::new(&fixture.bootstrap_root)
            .unwrap()
            .resolve_installed_association(&fixture.installation_id)
            .unwrap(),
        ProjectHookAssociation::Unbound
    );
}

#[test]
fn case6_failure_closeout_relays_work_without_changing_failure_evidence() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "case6-failed-relay",
        &"69".repeat(32),
        RecoveryFixtureState::BlockedUserRequest,
    );
    seed_documents(&fixture);
    let work = json!({"hook_event_name":"PostToolUse", "session_id":"session-old", "turn_id":"turn-old",
        "tool_name":"Bash", "tool_use_id":"actual-project-read", "tool_input":{"command":format!("cat {}/README.md", fixture.project_root.display())},
        "tool_response":{"exit_code":0,"output":"product evidence"}}).to_string();
    run_waiting_recovery_prompt(&fixture, work.as_bytes());
    let original_stop = c21_f_stop_input("session-old", "turn-old", false, None);
    run_waiting_recovery_prompt(&fixture, original_stop.raw());
    let root = root(&fixture);
    let original = docs::pending(&root, &records(&fixture), &original_stop).unwrap().unwrap();
    let followup = supplemental_prompt("turn-followup", "실패 종료 뒤 Ody 문제를 조사해줘");
    run_waiting_recovery_prompt(&fixture, followup.raw());
    let pending = docs::pending(&root, &records(&fixture), &followup).unwrap().unwrap();
    fs::write(
        fixture.project_root.join("doc/02_recent_changes.md"),
        "Original FAIL retained; pending work UNRUN.\n",
    )
    .unwrap();
    let mut review = finish_review(&root, &pending);
    review["requests"][0]["disposition"] = json!("after_closeout");
    let result = docs::finish(&root, &pending, review).unwrap();
    let preview = docs::delivery_result(&root, &fixture.canonical, &pending, result).unwrap();
    let stop = c21_f_stop_input(
        "session-old",
        "turn-followup",
        true,
        preview["final_user_summary_json"].as_str(),
    );
    let response: Value =
        serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, stop.raw())).unwrap();
    assert_eq!(response["decision"], "block");
    let after = records(&fixture);
    let failed = ody_domain::canonical_close::FailureTerminationEvidenceV1::decode(
        after.last().unwrap().source().payload(),
    )
    .unwrap();
    assert_eq!(failed.reason(), original["reason"].as_str().unwrap());
    assert_eq!(failed.exact_stop(), stop.raw());
    assert_eq!(failed.user_summary_input(), preview["final_user_summary_json"].as_str().unwrap());
}
