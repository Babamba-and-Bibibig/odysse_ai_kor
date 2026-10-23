use super::super::project_documents as docs;
use super::*;
use ody_application::ports::raw_evidence_reader::RawEvidenceReader;
use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;
use ody_project_system::codex_hook::product_effect::{
    PROJECT_DOCUMENT_FILES, is_project_document_patch,
};
use serde_json::{Value, json};

mod case6;

fn seed_documents(fixture: &WaitingRecoveryFixture) {
    fs::create_dir_all(fixture.project_root.join("doc")).unwrap();
    for name in PROJECT_DOCUMENT_FILES {
        fs::write(
            fixture.project_root.join("doc").join(name),
            format!("# Product {name}\nProduct-only facts.\n"),
        )
        .unwrap();
    }
    fs::write(fixture.bootstrap_root.join("ender.md"), "HARNESS MANUAL ONLY\n").unwrap();
}

fn root(fixture: &WaitingRecoveryFixture) -> RootContext<'_> {
    RootContext {
        cycle_id: "cycle-1",
        bootstrap_root: fixture.bootstrap_root.to_str().unwrap(),
        project_root: fixture.project_root.to_str().unwrap(),
        logical_id: "orchestra",
    }
}

fn records(fixture: &WaitingRecoveryFixture) -> Vec<StoredCanonicalSource> {
    super::super::open_evidence_read_only(&fixture.canonical)
        .unwrap()
        .read_cycle("cycle-1")
        .unwrap()
}

fn finish_review(root: &RootContext<'_>, pending: &Value) -> Value {
    let files = docs::documents(root).unwrap();
    json!({"summary":"Product result, original FAIL/UNRUN and next work retained",
        "documents":PROJECT_DOCUMENT_FILES.iter().map(|name| json!({
            "path":name, "disposition":if files[name] == pending["documents"][name] { "unchanged" } else { "updated" },
            "reason":if files[name] == pending["documents"][name] { "Reviewed; this document's role has no changed facts" } else { "Recorded actual project result" },
        })).collect::<Vec<_>>(),
        "requests":docs::request_sources(root, pending).unwrap().iter().map(|source| json!({
            "source_id":source["source_id"], "disposition":"closeout", "reason":"This fixture asks only for document closeout"
        })).collect::<Vec<_>>()})
}

fn finish(fixture: &WaitingRecoveryFixture, input: &CodexHookInput) -> Value {
    let root = root(fixture);
    let pending = docs::pending(&root, &records(fixture), input).unwrap().unwrap();
    assert!(
        docs::finish(&root, &pending, finish_review(&root, &pending)).is_err(),
        "must update recent results before completion"
    );
    fs::write(
        fixture.project_root.join("doc/02_recent_changes.md"),
        "# Actual product result\nOriginal FAIL retained; next check UNRUN.\n",
    )
    .unwrap();
    let review = finish_review(&root, &pending);
    let result = docs::finish(&root, &pending, review.clone()).unwrap();
    assert_eq!(result["status"], "complete");
    assert_eq!(docs::finish(&root, &pending, review).unwrap()["status"], "already_complete");
    result
}

fn patch_input(
    fixture: &WaitingRecoveryFixture,
    target: &str,
    agent: Option<&str>,
) -> CodexHookInput {
    CodexHookInput::parse(json!({"hook_event_name":"PreToolUse", "session_id":"session-old", "turn_id":"turn-old",
        "agent_id":agent, "cwd":fixture.project_root, "tool_use_id":"docs-patch", "tool_name":"apply_patch",
        "tool_input":{"input":format!("*** Begin Patch\n*** Update File: {target}\n@@\n-old\n+new\n*** End Patch")}}).to_string().as_bytes()).unwrap()
}

#[test]
fn project_document_start_is_distinct_per_cycle_and_replays_without_rewriting() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "doc-start-cycles",
        &"31".repeat(32),
        RecoveryFixtureState::Prepared,
    );
    seed_documents(&fixture);
    let first = root(&fixture);
    let second = RootContext { cycle_id: "cycle-2", ..root(&fixture) };
    let input = CodexHookInput::parse(
        json!({"hook_event_name":"UserPromptSubmit", "session_id":"session-old",
        "turn_id":"turn-old", "prompt":format!("{FORMAL_CYCLE_START_MARKER} product request")})
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let trace_path = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
    let read = |cycle| {
        SqliteRawEvidenceReader::open_read_only(&trace_path).unwrap().list_cycle(cycle).unwrap()
    };
    assert!(docs::start_context(&first, &input).unwrap().contains("Product starter.md"));
    let original = read(first.cycle_id);
    assert_eq!(original.len(), 1);
    assert!(docs::start_context(&second, &input).unwrap().contains("Product starter.md"));
    let second_original = read(second.cycle_id);
    assert_eq!(second_original.len(), 1);
    assert_ne!(original[0].event_id, second_original[0].event_id);
    docs::start_context(&first, &input).unwrap();
    docs::start_context(&second, &input).unwrap();
    assert_eq!(read(first.cycle_id), original);
    assert_eq!(read(second.cycle_id), second_original);
    fs::remove_dir_all(fixture.project_root.join("doc")).unwrap();
    assert!(docs::start_context(&second, &input).is_err());
}

#[test]
fn project_document_start_preserves_legacy_receipt_and_allows_the_next_cycle() {
    use ody_application::ports::raw_evidence_writer::RawEvidenceWriter;
    use ody_domain::raw_evidence::RawEvidenceInput;
    use ody_evidence_db::development_trace::sqlite_raw_evidence_writer::SqliteRawEvidenceWriter;

    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "doc-start-legacy",
        &"31".repeat(32),
        RecoveryFixtureState::Prepared,
    );
    seed_documents(&fixture);
    let first = root(&fixture);
    let input = CodexHookInput::parse(
        json!({"hook_event_name":"UserPromptSubmit", "session_id":"session-old",
        "turn_id":"turn-old", "prompt":format!("{FORMAL_CYCLE_START_MARKER} product request")})
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let path = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
    let body = json!({"phase":"start", "session":"session-old", "turn":"turn-old",
        "documents":docs::documents(&first).unwrap(),
        "starter":fs::read_to_string(fixture.project_root.join("doc/starter.md")).unwrap()})
        .to_string();
    let legacy = RawEvidenceInput {
        event_id: "project-documents-start-v1".to_owned(),
        cycle_id: first.cycle_id.to_owned(),
        user_turn_id: Some("turn-old".to_owned()),
        kind: "ProjectDocuments".to_owned(),
        role_name: "Orchestra".to_owned(),
        summary: "start".to_owned(),
        metadata_json: json!({"producer":"project_document_lifecycle_v1",
            "body_sha256":Sha256Digest::of_payload(body.as_bytes()).to_string()}).to_string(),
        body,
        received_at: super::super::captured_at(),
    };
    SqliteRawEvidenceWriter::open(&path).unwrap().append(&legacy).unwrap();
    let reader = SqliteRawEvidenceReader::open_read_only(&path).unwrap();
    let original = reader.list_cycle(first.cycle_id).unwrap();
    docs::start_context(&first, &input).unwrap();
    assert_eq!(reader.list_cycle(first.cycle_id).unwrap(), original);
    let second = RootContext { cycle_id: "cycle-2", ..root(&fixture) };
    docs::start_context(&second, &input).unwrap();
    assert_eq!(reader.list_cycle(second.cycle_id).unwrap().len(), 1);
    assert_eq!(reader.list_cycle(first.cycle_id).unwrap(), original);
    fs::remove_dir_all(fixture.project_root.join("doc")).unwrap();
    assert!(docs::start_context(&first, &input).is_err());
}

#[test]
fn project_document_start_delivers_real_project_text_without_harness_ender() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "doc-start",
        &"31".repeat(32),
        RecoveryFixtureState::Prepared,
    );
    seed_documents(&fixture);
    let input = CodexHookInput::parse(
        json!({"hook_event_name":"UserPromptSubmit", "session_id":"session-old",
        "turn_id":"turn-old", "prompt":format!("{FORMAL_CYCLE_START_MARKER} product request")})
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let response = route_user_prompt(&input, &fixture.canonical, &root(&fixture)).unwrap();
    let text = String::from_utf8(response.encode(&input).unwrap()).unwrap();
    assert!(text.contains("Product starter.md") && text.contains("프로젝트 문서 자동 시작"));
    assert!(!text.contains("HARNESS MANUAL ONLY"));
    let original = docs::documents(&root(&fixture)).unwrap();
    assert!(
        docs::prepare(&root(&fixture), &records(&fixture), &input, "user", "no work")
            .unwrap()
            .is_none()
    );
    assert_eq!(docs::documents(&root(&fixture)).unwrap(), original);
    fs::remove_file(fixture.project_root.join("doc/starter.md")).unwrap();
    assert!(
        docs::start_context(&root(&fixture), &input).is_err(),
        "initialized documents must not silently disable"
    );
}

#[test]
fn project_document_normal_closeout_requires_updates_and_invalidates_later_changes() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "doc-normal",
        &"32".repeat(32),
        RecoveryFixtureState::UserApproval,
    );
    seed_documents(&fixture);
    let root = root(&fixture);
    let input = c21_f_stop_input("session-old", "turn-old", false, None);
    let before = records(&fixture);
    let gate = || {
        docs::require_normal_closeout(
            &fixture.bootstrap_root,
            &fixture.project_root,
            "cycle-1",
            &before,
            "session-old",
            "turn-old",
        )
    };
    assert!(gate().is_err());
    let context =
        docs::prepare(&root, &before, &input, "normal", "normal result").unwrap().unwrap();
    assert!(context.contains("Product ender.md") && !context.contains("HARNESS MANUAL ONLY"));
    assert!(gate().is_err());
    finish(&fixture, &input);
    assert!(gate().is_ok());
    assert!(docs::prepare(&root, &before, &input, "normal", "normal result").unwrap().is_none());
    fs::write(fixture.project_root.join("doc/03_defects_and_cases.md"), "New unresolved problem\n")
        .unwrap();
    assert!(gate().is_err());
    assert_eq!(records(&fixture), before, "document receipts must not advance canonical stages");
    assert_eq!(
        fs::read_to_string(fixture.bootstrap_root.join("ender.md")).unwrap(),
        "HARNESS MANUAL ONLY\n"
    );
}

#[test]
fn project_document_closeout_rejects_mixed_paths_links_children_and_incomplete_review() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "doc-scope",
        &"33".repeat(32),
        RecoveryFixtureState::UserApproval,
    );
    seed_documents(&fixture);
    let root = root(&fixture);
    let stop = c21_f_stop_input("session-old", "turn-old", false, None);
    let records = records(&fixture);
    docs::prepare(&root, &records, &stop, "normal", "normal result").unwrap();
    let good = patch_input(&fixture, "doc/02_recent_changes.md", None);
    assert!(is_project_document_patch(&good, &fixture.project_root));
    assert!(matches!(
        docs::pre(&root, &records, &good, None).unwrap(),
        Some(CodexHookResponse::Continue)
    ));
    for path in [
        "src/lib.rs",
        "../starter.md",
        "doc/../starter.md",
        "doc/02_recent_changes.md\n*** Update File: ../starter.md",
        "doc/02_recent_changes.md\n*** Move to: doc/03_defects_and_cases.md",
    ] {
        let input = patch_input(&fixture, path, None);
        assert!(!is_project_document_patch(&input, &fixture.project_root), "{path}");
        assert!(matches!(
            docs::pre(&root, &records, &input, None).unwrap(),
            Some(CodexHookResponse::DenyPreTool { .. })
        ));
    }
    let child = patch_input(&fixture, "doc/02_recent_changes.md", Some("unrelated-child"));
    assert!(
        docs::pre(&root, &records, &child, None).unwrap().is_none(),
        "child does not gain root closeout exception"
    );
    let pending = docs::pending(&root, &records, &stop).unwrap().unwrap();
    let mut review = finish_review(&root, &pending);
    review["documents"].as_array_mut().unwrap().pop();
    assert!(docs::finish(&root, &pending, review).is_err());
    #[cfg(unix)]
    {
        fs::remove_file(fixture.project_root.join("doc/02_recent_changes.md")).unwrap();
        std::os::unix::fs::symlink(
            fixture.bootstrap_root.join("starter.md"),
            fixture.project_root.join("doc/02_recent_changes.md"),
        )
        .unwrap();
        assert!(!is_project_document_patch(&good, &fixture.project_root));
        assert!(docs::documents(&root).is_err());
        fs::remove_file(fixture.project_root.join("doc/02_recent_changes.md")).unwrap();
        fs::hard_link(
            fixture.bootstrap_root.join("starter.md"),
            fixture.project_root.join("doc/02_recent_changes.md"),
        )
        .unwrap();
        assert!(!is_project_document_patch(&good, &fixture.project_root));
        assert!(docs::documents(&root).is_err());
    }
}

#[test]
fn project_document_user_end_defers_terminal_write_until_actual_updates_and_stop() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "doc-user-end",
        &"34".repeat(32),
        RecoveryFixtureState::UserApproval,
    );
    seed_documents(&fixture);
    let before = records(&fixture);
    let raw = json!({"hook_event_name":"UserPromptSubmit", "session_id":"session-old",
        "turn_id":"turn-end", "prompt":FORMAL_CYCLE_END_MARKER})
    .to_string();
    let response =
        String::from_utf8(run_waiting_recovery_prompt(&fixture, raw.as_bytes())).unwrap();
    assert!(response.contains("프로젝트 문서 자동 마감 대기"), "{response}");
    assert_eq!(records(&fixture), before);
    let stop = c21_f_stop_input("session-old", "turn-end", true, None);
    let response = String::from_utf8(run_waiting_recovery_prompt(&fixture, stop.raw())).unwrap();
    assert!(response.contains("block"));
    assert_eq!(records(&fixture), before);
    finish(&fixture, &stop);
    let pending = docs::pending(&root(&fixture), &records(&fixture), &stop).unwrap().unwrap();
    let preview = docs::delivery_result(
        &root(&fixture),
        &fixture.canonical,
        &pending,
        json!({"status":"complete"}),
    )
    .unwrap();
    let response = String::from_utf8(run_waiting_recovery_prompt(&fixture, stop.raw())).unwrap();
    assert!(!response.contains("\"decision\":\"block\""), "{response}");
    let after = records(&fixture);
    assert_eq!(after.len(), before.len() + 1);
    assert_eq!(after.last().unwrap().source().kind(), CanonicalSourceKind::FinalClose);
    let termination =
        UserTerminationEvidenceV1::decode(after.last().unwrap().source().payload()).unwrap();
    assert_eq!(termination.exact_user_request(), raw.as_bytes());
    assert_eq!(
        termination.user_summary_input(),
        preview["final_user_summary_json"].as_str().unwrap()
    );
    let doc_hashes = docs::documents(&root(&fixture)).unwrap();
    run_waiting_recovery_prompt(&fixture, stop.raw());
    assert_eq!(records(&fixture), after);
    assert_eq!(docs::documents(&root(&fixture)).unwrap(), doc_hashes);
}

#[test]
fn project_document_error_stop_before_stage10_preserves_failure_and_updates_before_release() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "doc-failed",
        &"35".repeat(32),
        RecoveryFixtureState::BlockedUserRequest,
    );
    seed_documents(&fixture);
    let work = json!({"hook_event_name":"PostToolUse", "session_id":"session-old", "turn_id":"turn-old",
        "tool_name":"Bash", "tool_use_id":"actual-project-investigation", "tool_input":{"command":format!("cat {}/README.md", fixture.project_root.display())},
        "tool_response":{"exit_code":0,"output":"product investigation result"}}).to_string();
    run_waiting_recovery_prompt(&fixture, work.as_bytes());
    let before = records(&fixture);
    let first = c21_f_stop_input("session-old", "turn-old", false, None);
    let response = String::from_utf8(run_waiting_recovery_prompt(&fixture, first.raw())).unwrap();
    assert!(response.contains("프로젝트 문서 자동 마감 대기"), "{response}");
    assert_eq!(records(&fixture), before);
    let pending = docs::pending(&root(&fixture), &before, &first).unwrap().unwrap();
    finish(&fixture, &first);
    let preview = docs::delivery_result(
        &root(&fixture),
        &fixture.canonical,
        &pending,
        json!({"status":"complete"}),
    )
    .unwrap();
    let next = c21_f_stop_input("session-old", "turn-old", true, None);
    run_waiting_recovery_prompt(&fixture, next.raw());
    let after = records(&fixture);
    assert_eq!(after.len(), before.len() + 1);
    let failed = ody_domain::canonical_close::FailureTerminationEvidenceV1::decode(
        after.last().unwrap().source().payload(),
    )
    .unwrap();
    assert_eq!(failed.reason(), pending["reason"].as_str().unwrap());
    assert_eq!(failed.exact_stop(), next.raw(), "종료 결속은 실제 마지막 Stop을 사용합니다");
    assert!(failed.user_summary_input().contains("Stage 1"));
    assert_eq!(failed.user_summary_input(), preview["final_user_summary_json"].as_str().unwrap());
}

#[test]
fn project_document_waits_never_start_closeout() {
    for state in [RecoveryFixtureState::UserApproval, RecoveryFixtureState::UserClarification] {
        let directory = TestDirectory::new();
        let fixture = seed_recovery_fixture(&directory.0, "doc-wait", &"36".repeat(32), state);
        seed_documents(&fixture);
        let input = c21_f_stop_input("session-old", "turn-old", true, None);
        run_waiting_recovery_prompt(&fixture, input.raw());
        assert!(docs::pending(&root(&fixture), &records(&fixture), &input).unwrap().is_none());
    }
}

#[test]
fn project_document_missing_ender_keeps_pending_and_requires_actual_reread() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "doc-missing",
        &"37".repeat(32),
        RecoveryFixtureState::UserApproval,
    );
    seed_documents(&fixture);
    fs::remove_file(fixture.project_root.join("doc/ender.md")).unwrap();
    let root = root(&fixture);
    let input = c21_f_stop_input("session-old", "turn-old", false, None);
    let records = records(&fixture);
    let context =
        docs::prepare(&root, &records, &input, "normal", "normal result").unwrap().unwrap();
    assert!(context.contains("마감 미완료") && !context.contains("HARNESS MANUAL ONLY"));
    let status = context.lines().find_map(|line| {
        let argv = parse_single_shell_command(line).ok()?;
        (argv.get(1).map(String::as_str) == Some("project-docs")
            && argv.get(2).map(String::as_str) == Some("status")).then_some(argv)
    }).expect("missing ender guidance must include the complete status command");
    for (flag, value) in [("--repo-root", root.bootstrap_root), ("--cycle-id", "cycle-1"),
        ("--session-id", "session-old"), ("--turn-id", "turn-old")] {
        assert!(status.windows(2).any(|pair| pair[0] == flag && pair[1] == value));
    }
    let pending = docs::pending(&root, &records, &input).unwrap().unwrap();
    fs::write(
        fixture.project_root.join("doc/ender.md"),
        "# Restored product ender\nKeep actual failures.\n",
    )
    .unwrap();
    fs::write(
        fixture.project_root.join("doc/02_recent_changes.md"),
        "# Actual result\nUNRUN retained.\n",
    )
    .unwrap();
    let error = docs::finish(&root, &pending, finish_review(&root, &pending)).unwrap_err().to_string();
    assert!(error.contains("현재 프로젝트 ender 본문"));
    assert!(error.lines().any(|line| parse_single_shell_command(line).ok().as_ref() == Some(&status)));
    assert!(
        docs::prepare(&root, &records, &input, "normal", "normal result")
            .unwrap()
            .unwrap()
            .contains("Restored product ender")
    );
    assert_eq!(
        docs::finish(&root, &pending, finish_review(&root, &pending)).unwrap()["status"],
        "complete"
    );
}

#[test]
fn project_document_actual_pre_hook_grants_only_pending_root_document_scope() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "doc-pre",
        &"38".repeat(32),
        RecoveryFixtureState::UserApproval,
    );
    seed_documents(&fixture);
    let root = root(&fixture);
    let good = patch_input(&fixture, "doc/02_recent_changes.md", None);
    let response: Value =
        serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, good.raw())).unwrap();
    assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    let stop = c21_f_stop_input("session-old", "turn-old", false, None);
    docs::prepare(&root, &records(&fixture), &stop, "normal", "normal result").unwrap();
    for (path, agent, allowed) in [
        ("doc/02_recent_changes.md", None, true),
        ("src/main.rs", None, false),
        ("doc/02_recent_changes.md", Some("child"), false),
    ] {
        let input = patch_input(&fixture, path, agent);
        let response: Value =
            serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, input.raw())).unwrap();
        assert_eq!(
            response["hookSpecificOutput"]["permissionDecision"] != "deny",
            allowed,
            "{response}"
        );
    }
    let command = encode_single_shell_command(&[
        fixture.executable.to_str().unwrap().into(),
        "project-docs".into(),
        "status".into(),
        "--repo-root".into(),
        fixture.bootstrap_root.to_str().unwrap().into(),
        "--cycle-id".into(),
        "cycle-1".into(),
        "--session-id".into(),
        "session-old".into(),
        "--turn-id".into(),
        "turn-old".into(),
    ])
    .unwrap();
    for (turn, allowed) in [("turn-old", true), ("unrelated-turn", false)] {
        let raw =
            json!({"hook_event_name":"PreToolUse", "session_id":"session-old", "turn_id":turn,
            "tool_name":"Bash", "tool_use_id":"doc-status", "tool_input":{"command":command}})
            .to_string();
        let response: Value =
            serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, raw.as_bytes())).unwrap();
        assert_eq!(
            response["hookSpecificOutput"]["permissionDecision"] != "deny",
            allowed,
            "{response}"
        );
    }
}

#[test]
fn project_document_late_head_keeps_user_end_and_requires_fresh_review() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "doc-late",
        &"39".repeat(32),
        RecoveryFixtureState::OrchestraPlan,
    );
    seed_documents(&fixture);
    let service = super::super::open_evidence(&fixture.canonical).unwrap();
    let append_plan = |revision: u64| {
        let records = records(&fixture);
        let state = service.replay_cycle("cycle-1").unwrap();
        let source = CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: format!("document-plan-{revision}"),
                cycle_id: "cycle-1".into(),
                source_ref: format!("test:document-plan-{revision}"),
                stage: CanonicalStage::OrchestraPlan,
                role: CanonicalRole::Orchestra,
                kind: CanonicalSourceKind::OrchestraPlan,
                captured_at: format!("unix-nanos:{}", revision + 2),
                runtime: records[1].source().runtime().clone(),
                related_source_record_ids: vec![
                    records.last().unwrap().source().record_id().into(),
                ],
            },
            DelegatedPlanAuthority::new("product plan evidence", format!("revision-{revision}"))
                .unwrap()
                .encode(),
        )
        .unwrap();
        service.append_source(state, records.len() as u64, source).unwrap();
    };
    append_plan(1);
    let normal_stop = c21_f_stop_input("session-old", "turn-old", false, None);
    docs::prepare(&root(&fixture), &records(&fixture), &normal_stop, "normal", "normal closeout").unwrap();
    let normal = docs::pending(&root(&fixture), &records(&fixture), &normal_stop).unwrap().unwrap();
    append_plan(2);
    let refreshed = docs::pending(&root(&fixture), &records(&fixture), &normal_stop).unwrap().unwrap();
    assert_ne!(refreshed["id"], normal["id"]);
    assert_eq!(refreshed["documents"], normal["documents"]);
    assert!(docs::request_sources(&root(&fixture), &refreshed).unwrap().is_empty(),
        "a late canonical record must not invent a new request from the original order");
    let end = CodexHookInput::parse(
        json!({"hook_event_name":"UserPromptSubmit", "session_id":"session-old",
        "turn_id":"turn-end", "prompt":FORMAL_CYCLE_END_MARKER})
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    run_waiting_recovery_prompt(&fixture, end.raw());
    let before = records(&fixture);
    let previous = docs::pending(&root(&fixture), &before, &end).unwrap().unwrap();
    append_plan(3);
    let after = records(&fixture);
    let current = docs::pending(&root(&fixture), &after, &end).unwrap().unwrap();
    assert_ne!(current["id"], previous["id"]);
    assert_eq!(current["trigger"], previous["trigger"]);
    assert_eq!(current["kind"], "user");
    assert_eq!(current["supersedes"], previous["id"]);
    let stop = c21_f_stop_input("session-old", "turn-end", true, None);
    let response = String::from_utf8(run_waiting_recovery_prompt(&fixture, stop.raw())).unwrap();
    assert!(response.contains("프로젝트 문서 자동 마감 대기"), "{response}");
    finish(&fixture, &stop);
    run_waiting_recovery_prompt(&fixture, stop.raw());
    assert_eq!(records(&fixture).last().unwrap().source().kind(), CanonicalSourceKind::FinalClose);
}

#[test]
fn project_document_user_end_survives_new_same_session_input() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "doc-end-new-turn",
        &"40".repeat(32),
        RecoveryFixtureState::UserApproval,
    );
    seed_documents(&fixture);
    let end = json!({"hook_event_name":"UserPromptSubmit", "session_id":"session-old",
        "turn_id":"turn-end", "prompt":FORMAL_CYCLE_END_MARKER})
    .to_string();
    run_waiting_recovery_prompt(&fixture, end.as_bytes());
    let before = records(&fixture);
    let continuation = json!({"hook_event_name":"UserPromptSubmit", "session_id":"session-old",
        "turn_id":"turn-docs", "prompt":"문서에는 아직 검사하지 않은 항목도 남겨줘"})
    .to_string();
    let response =
        String::from_utf8(run_waiting_recovery_prompt(&fixture, continuation.as_bytes())).unwrap();
    assert!(response.contains("프로젝트 문서 자동 마감 대기"), "{response}");
    assert_eq!(
        records(&fixture),
        before,
        "user-end closeout continuation grants only document scope"
    );
    let stop = c21_f_stop_input("session-old", "turn-docs", true, None);
    let pending = docs::pending(&root(&fixture), &before, &stop).unwrap().unwrap();
    assert_eq!(pending["trigger"], end);
    assert_eq!(pending["continuation_prompt"], continuation);
    let old_stop = c21_f_stop_input("session-old", "turn-end", true, None);
    let unknown_stop = c21_f_stop_input("session-old", "invented-turn", true, None);
    assert!(docs::pending(&root(&fixture), &before, &old_stop).unwrap().is_none());
    assert!(docs::pending(&root(&fixture), &before, &unknown_stop).unwrap().is_none());
    finish(&fixture, &stop);
    let response = String::from_utf8(run_waiting_recovery_prompt(&fixture, stop.raw())).unwrap();
    assert!(!response.contains("\"decision\":\"block\""), "{response}");
    let after = records(&fixture);
    let evidence =
        UserTerminationEvidenceV1::decode(after.last().unwrap().source().payload()).unwrap();
    assert_eq!(evidence.exact_user_request(), end.as_bytes());
    assert_eq!(after.len(), before.len() + 1);
}

#[test]
fn project_document_failed_closeout_survives_real_root_continuation() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "doc-error-new-turn",
        &"41".repeat(32),
        RecoveryFixtureState::BlockedUserRequest,
    );
    seed_documents(&fixture);
    let work = json!({"hook_event_name":"PostToolUse", "session_id":"session-old", "turn_id":"turn-old",
        "tool_name":"Bash", "tool_use_id":"project-read", "tool_input":{"command":format!("cat {}/README.md", fixture.project_root.display())},
        "tool_response":{"exit_code":0,"output":"investigated"}}).to_string();
    run_waiting_recovery_prompt(&fixture, work.as_bytes());
    let original_stop = c21_f_stop_input("session-old", "turn-old", false, None);
    run_waiting_recovery_prompt(&fixture, original_stop.raw());
    let old = docs::pending(&root(&fixture), &records(&fixture), &original_stop).unwrap().unwrap();
    let continuation = json!({"hook_event_name":"UserPromptSubmit", "session_id":"session-old",
        "turn_id":"turn-docs", "prompt":"실패 원인도 문서에 남겨줘"})
    .to_string();
    let response =
        String::from_utf8(run_waiting_recovery_prompt(&fixture, continuation.as_bytes())).unwrap();
    assert!(response.contains("프로젝트 문서 자동 마감 대기"), "{response}");
    let stop = c21_f_stop_input("session-old", "turn-docs", true, None);
    let pending = docs::pending(&root(&fixture), &records(&fixture), &stop).unwrap().unwrap();
    assert_eq!(pending["reason"], old["reason"]);
    assert_eq!(pending["trigger"], old["trigger"]);
    assert_eq!(
        super::super::root_formal_turn_status_in_records(&stop, &records(&fixture)),
        super::super::RootFormalTurnStatus::Current
    );
    finish(&fixture, &stop);
    run_waiting_recovery_prompt(&fixture, stop.raw());
    let after = records(&fixture);
    let evidence = ody_domain::canonical_close::FailureTerminationEvidenceV1::decode(
        after.last().unwrap().source().payload(),
    )
    .unwrap();
    assert_eq!(evidence.reason(), old["reason"].as_str().unwrap());
    assert_eq!(evidence.exact_stop(), stop.raw());
}

#[test]
fn project_document_failure_supersedes_normal_closeout_without_reusing_completion() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "doc-kind-transition",
        &"42".repeat(32),
        RecoveryFixtureState::UserApproval,
    );
    seed_documents(&fixture);
    let input = c21_f_stop_input("session-old", "turn-old", false, None);
    let root = root(&fixture);
    let before = records(&fixture);
    docs::prepare(&root, &before, &input, "normal", "normal result").unwrap();
    finish(&fixture, &input);
    assert!(
        docs::prepare(&root, &before, &input, "failed", "actual failure after normal preparation")
            .unwrap()
            .is_some()
    );
    let pending = docs::pending(&root, &before, &input).unwrap().unwrap();
    assert_eq!(pending["kind"], "failed");
    assert_eq!(pending["reason"], "actual failure after normal preparation");
    assert!(docs::finish(&root, &pending, finish_review(&root, &pending)).is_err());
    assert!(
        docs::require_normal_closeout(
            &fixture.bootstrap_root,
            &fixture.project_root,
            "cycle-1",
            &before,
            "session-old",
            "turn-old"
        )
        .is_err()
    );
}

#[test]
fn project_document_user_end_new_session_requires_real_authorization_and_revokes_old_actor() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "doc-new-session-end",
        &"43".repeat(32),
        RecoveryFixtureState::UserApproval,
    );
    seed_documents(&fixture);
    let old_end = json!({"hook_event_name":"UserPromptSubmit", "session_id":"session-old",
        "turn_id":"turn-end", "prompt":FORMAL_CYCLE_END_MARKER})
    .to_string();
    run_waiting_recovery_prompt(&fixture, old_end.as_bytes());
    let before = records(&fixture);
    let casual = json!({"hook_event_name":"UserPromptSubmit", "session_id":"session-new",
        "turn_id":"turn-casual", "prompt":"현황 알려줘"})
    .to_string();
    let response =
        String::from_utf8(run_waiting_recovery_prompt(&fixture, casual.as_bytes())).unwrap();
    assert!(response.contains("이전 세션의 사용자 종료 요청"), "{response}");
    assert_eq!(records(&fixture), before);
    let end = json!({"hook_event_name":"UserPromptSubmit", "session_id":"session-new",
        "turn_id":"turn-end-new", "prompt":FORMAL_CYCLE_END_MARKER})
    .to_string();
    run_waiting_recovery_prompt(&fixture, end.as_bytes());
    let old_stop = c21_f_stop_input("session-old", "turn-end", true, None);
    assert!(docs::pending(&root(&fixture), &before, &old_stop).unwrap().is_none());
    let stop = c21_f_stop_input("session-new", "turn-end-new", true, None);
    finish(&fixture, &stop);
    let response = String::from_utf8(run_waiting_recovery_prompt(&fixture, stop.raw())).unwrap();
    assert!(!response.contains("\"decision\":\"block\""), "{response}");
    let after = records(&fixture);
    let evidence =
        UserTerminationEvidenceV1::decode(after.last().unwrap().source().payload()).unwrap();
    assert_eq!(evidence.exact_user_request(), end.as_bytes());
}

#[test]
fn project_document_existing_formal_handoff_carries_pending_normal_closeout() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "doc-formal-handoff",
        &"44".repeat(32),
        RecoveryFixtureState::UserApproval,
    );
    seed_documents(&fixture);
    let input = c21_f_stop_input("session-old", "turn-old", false, None);
    docs::prepare(&root(&fixture), &records(&fixture), &input, "normal", "normal result").unwrap();
    let handoff = json!({"hook_event_name":"UserPromptSubmit", "session_id":"session-new",
        "turn_id":"turn-new", "prompt":"현재 진행을 이어서 확인해줘"})
    .to_string();
    run_waiting_recovery_prompt(&fixture, handoff.as_bytes());
    let new_stop = c21_f_stop_input("session-new", "turn-new", true, None);
    let after = records(&fixture);
    assert_eq!(
        super::super::root_formal_turn_status_in_records(&new_stop, &after),
        super::super::RootFormalTurnStatus::Current
    );
    let pending = docs::pending(&root(&fixture), &after, &new_stop).unwrap().unwrap();
    assert_eq!(pending["kind"], "normal");
    assert_eq!(pending["session"], "session-new");
    assert_eq!(pending["continuation_prompt"], handoff);
    assert!(docs::pending(&root(&fixture), &after, &input).unwrap().is_none());
}
