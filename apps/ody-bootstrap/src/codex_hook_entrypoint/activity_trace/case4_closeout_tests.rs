//! Fresh Case4 acceptance cases. No historical test fixture or expected output is reused.
use super::*;
use ody_application::services::raw_evidence_read_service::RawEvidenceReadService;
use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

const FILES: [&str; 9] = [
    "starter.md",
    "ender.md",
    "00_base_code_structrue.md",
    "01_full_implementation_plan.md",
    "02_recent_changes.md",
    "03_defects_and_cases.md",
    "03_case_history.md",
    "04_next_session_work.md",
    "05_read_before_path_that.md",
];
static SERIAL: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    base: PathBuf,
    project: PathBuf,
    db: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

impl Fixture {
    fn new() -> Self {
        let base = std::env::temp_dir().join(format!(
            "ody-case4-notices-{}-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(base.join("project/doc")).unwrap();
        let base = fs::canonicalize(base).unwrap();
        let project = base.join("project");
        for file in FILES {
            fs::write(
                project.join("doc").join(file),
                format!("# {file}\noriginal product record\n"),
            )
            .unwrap();
        }
        fs::create_dir_all(base.join(".xavi")).unwrap();
        fs::create_dir_all(base.join("ody_doc")).unwrap();
        fs::write(base.join("ody_doc/03_defects_and_cases.md"), "# Ody cases\n").unwrap();
        let db = prepare_empty_cycle(&base, "notice-case").unwrap();
        let fixture = Self { base, project, db };
        let evidence = open_evidence(&fixture.db).unwrap();
        let start = fixture.prompt("turn-a", "작업_시작) 문서 마감 알림을 검증한다");
        let control = open_control(&fixture.db).unwrap();
        control
            .append_request(
                "notice-case",
                &fixture.source(
                    "request",
                    CanonicalStage::UserRequest,
                    CanonicalRole::User,
                    CanonicalSourceKind::UserBoundary,
                    start.raw().to_vec(),
                ),
                &RecoveryAuthority::new(
                    fixture.project.to_str().unwrap(),
                    "session-a",
                    "orchestra",
                )
                .unwrap(),
            )
            .unwrap();
        let state = evidence
            .append_judgment(
                CycleState::start(),
                1,
                fixture.source(
                    "accepted",
                    CanonicalStage::UserRequest,
                    CanonicalRole::Orchestra,
                    CanonicalSourceKind::OrchestraJudgment,
                    b"request accepted for this focused fixture".to_vec(),
                ),
                JudgmentKind::RequestAccepted,
                "accept requested work",
                NextDecision::Enter(CanonicalStage::OrchestraPlan),
            )
            .unwrap()
            .into_parts()
            .1
            .next_state();
        evidence
            .append_source(
                state,
                2,
                fixture.source(
                    "plan",
                    CanonicalStage::OrchestraPlan,
                    CanonicalRole::Orchestra,
                    CanonicalSourceKind::OrchestraPlan,
                    b"Product work investigated; FAIL/UNRUN remain unchanged".to_vec(),
                ),
            )
            .unwrap();
        fixture
    }

    fn source(
        &self,
        id: &str,
        stage: CanonicalStage,
        role: CanonicalRole,
        kind: CanonicalSourceKind,
        payload: Vec<u8>,
    ) -> CanonicalSourceEnvelope {
        CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: id.into(),
                cycle_id: "notice-case".into(),
                source_ref: format!("case4/{id}"),
                stage,
                role,
                kind,
                captured_at: "unix-nanos:1".into(),
                runtime: RuntimeProvenance::new(
                    known("session", "session-a").unwrap(),
                    known("turn", "turn-a").unwrap(),
                    known("logical", "orchestra").unwrap(),
                    ProvenanceRef::NotApplicable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids: match id {
                    "accepted" => vec!["request".into()],
                    "plan" => vec!["accepted".into()],
                    _ => vec![],
                },
            },
            payload,
        )
        .unwrap()
    }

    fn root(&self) -> RootContext<'_> {
        RootContext {
            bootstrap_root: self.base.to_str().unwrap(),
            project_root: self.project.to_str().unwrap(),
            cycle_id: "notice-case",
            logical_id: "orchestra",
        }
    }

    fn context(&self) -> ResolvedProjectHookContext {
        // Only an isolated receipt fixture is installed; this payload is never executed.
        let payload = self.base.join("fixture-payload");
        fs::write(&payload, b"Case4 isolated hook context; never execute").unwrap();
        let manager = ProjectCodexHookManager::new(&self.base).unwrap();
        let installation = "44".repeat(32);
        let plan = manager.setup_plan(&payload, &installation).unwrap();
        manager
            .setup(&ProjectHookSetupInput {
                source_executable: payload,
                installation_id: installation.clone(),
                candidate_sha256: plan.candidate_sha256,
                legacy_repair_database_path: Some(self.db.clone()),
                legacy_repair_cycle_id: Some("notice-case".into()),
            })
            .unwrap();
        manager.resolve_installed_context(&installation).unwrap()
    }

    fn prompt(&self, turn: &str, prompt: &str) -> CodexHookInput {
        CodexHookInput::parse(
            json!({"hook_event_name":"UserPromptSubmit", "session_id":"session-a",
            "turn_id":turn, "cwd":self.project, "prompt":prompt})
            .to_string()
            .into_bytes(),
        )
        .unwrap()
    }

    fn snapshot(
        &self,
    ) -> ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot {
        open_evidence_read_only(&self.db).unwrap().read_cycle_snapshot("notice-case").unwrap()
    }

    fn begin(&self, turn: &str) -> Value {
        let input = self.prompt(turn, "작업_종료) 문서 마감 후 끝내줘");
        project_documents::prepare(
            &self.root(),
            self.snapshot().records(),
            &input,
            "user",
            "사용자 종료 요청",
        )
        .unwrap()
        .unwrap();
        project_documents::pending(&self.root(), self.snapshot().records(), &input)
            .unwrap()
            .unwrap()
    }

    fn display(&self) -> stage_notice::NoticeState {
        let snapshot = self.snapshot();
        stage_notice::for_cycle(&self.root(), snapshot.records(), snapshot.state()).unwrap()
    }

    fn trace(&self) -> ActivityTrace {
        ActivityTrace {
            path: self.base.join(".xavi/development_trace.sqlite3"),
            database: self.db.clone(),
            cycle: "notice-case".into(),
            actor: self.snapshot().records()[0].source().clone(),
            role: CanonicalRole::Orchestra,
            scope_only: false,
            root_logical_id: "orchestra".into(),
            admission_prompt: None,
            report_started_at: Some(1),
        }
    }

    fn tool(
        &self,
        phase: &str,
        turn: &str,
        call: &str,
        name: &str,
        input: Value,
        response: Value,
    ) -> CodexHookInput {
        CodexHookInput::parse(
            json!({"hook_event_name":phase, "session_id":"session-a", "turn_id":turn,
            "cwd":self.base, "tool_use_id":call, "tool_name":name, "tool_input":input,
            "tool_response":response})
            .to_string()
            .into_bytes(),
        )
        .unwrap()
    }

    fn patch(&self, path: &Path, key: &str) -> CodexHookInput {
        self.tool("PostToolUse", "turn-a", "patch-1", "apply_patch",
            json!({key:format!("*** Begin Patch\n*** Update File: {}\n@@\n+added\n*** End Patch", path.display())}),
            json!({"exit_code":0}))
    }

    fn finish(&self, pending: &Value) {
        fs::write(
            self.project.join("doc/02_recent_changes.md"),
            "# Product result\nOriginal FAIL/UNRUN retained.\n",
        )
        .unwrap();
        let entries = FILES
            .iter()
            .map(|name| {
                json!({"path":name,
            "disposition":if *name == "02_recent_changes.md" { "updated" } else { "unchanged" },
            "reason":"Reviewed this product document against the actual work"})
            })
            .collect::<Vec<_>>();
        let trigger = pending["trigger"].as_str().unwrap();
        let mut requests = vec![
            json!({"source_id":Sha256Digest::of_payload(trigger.as_bytes()).to_string(),
            "disposition":"closeout", "reason":"The actual input asks only to finish project documents before stopping"}),
        ];
        if let Some(extra) = pending["continuation_prompt"].as_str() {
            requests.push(json!({"source_id":Sha256Digest::of_payload(extra.as_bytes()).to_string(),
                "disposition":"after_closeout", "reason":"This test input also explicitly requests an Ody explanation after closure"}));
        }
        project_documents::finish(&self.root(), pending, json!({"summary":"Documented completed work and remaining FAIL/UNRUN", "documents":entries,
            "requests":requests})).unwrap();
    }

    fn raw_count(&self) -> usize {
        RawEvidenceReadService::new(
            SqliteRawEvidenceReader::open_read_only(
                self.base.join(".xavi/development_trace.sqlite3"),
            )
            .unwrap(),
        )
        .list_cycle("notice-case")
        .unwrap()
        .len()
    }
}

#[test]
fn case4_closeout_pending_is_primary_and_display_is_read_only() {
    let f = Fixture::new();
    f.begin("turn-a");
    let before = f.snapshot();
    let rows = f.raw_count();
    let display = f.display();
    assert!(display.label.starts_with("제품 작업 중단됨 / 종료 문서 마감 중"));
    assert!(display.label.contains("종료 전 단계(이력): Stage 2/10"));
    let input = f.prompt("turn-a", "작업_종료)");
    let closeout = display.closeout.as_ref().unwrap();
    assert!(closeout.owns(&input));
    let response = display.accept_user_closeout(
        &input,
        CodexHookResponse::AddUserPromptContext {
            context: "existing model document context".into(),
        },
    );
    let encoded: Value = serde_json::from_slice(
        &stage_notice::encode(&[], &input, &response, Some(&Ok(display))).unwrap(),
    )
    .unwrap();
    assert!(encoded["systemMessage"].as_str().unwrap().contains("종료 요청을 수락했습니다"));
    assert_eq!(
        encoded["hookSpecificOutput"]["additionalContext"],
        "existing model document context"
    );
    assert_eq!(f.snapshot(), before);
    assert_eq!(f.raw_count(), rows);
}

#[test]
fn case4_closeout_patch_paths_and_purposes_survive_all_native_input_keys() {
    let f = Fixture::new();
    f.begin("turn-a");
    let trace = f.trace();
    let display = f.display();
    for key in ["command", "input", "patch"] {
        for (path, purpose) in [
            (f.project.join("doc/02_recent_changes.md"), "프로젝트 종료 문서 갱신"),
            (f.base.join("ody_doc/03_defects_and_cases.md"), "요청된 Ody 장애 Case 기록"),
        ] {
            let input = f.patch(&path, key);
            let notice = tool_notice_with_closeout(
                &input,
                &CodexHookResponse::Continue,
                Some(&trace),
                display.closeout.as_ref(),
            )
            .unwrap();
            assert!(notice.starts_with(purpose), "{notice}");
            assert!(notice.contains(path.to_str().unwrap()), "{notice}");
            assert!(!notice.contains("*** Begin Patch"));
            assert!(!notice.contains("+added"));
        }
    }
}

#[test]
fn case4_closeout_reads_and_searches_describe_review_without_claiming_completion() {
    let f = Fixture::new();
    f.begin("turn-a");
    let trace = f.trace();
    let display = f.display();
    for command in [
        "sed -n '1,20p' project/doc/ender.md",
        "rg -n 'FAIL' project/doc",
        "cat project/doc/02_recent_changes.md",
    ] {
        let input = f.tool(
            "PostToolUse",
            "turn-a",
            command,
            "Bash",
            json!({"command":command}),
            json!({"exit_code":0}),
        );
        let notice = tool_notice_with_closeout(
            &input,
            &CodexHookResponse::Continue,
            Some(&trace),
            display.closeout.as_ref(),
        )
        .unwrap();
        assert!(notice.starts_with("종료 문서 검토:"));
        assert!(notice.contains("확인할 차례"));
        assert!(!display.closeout.as_ref().unwrap().complete);
    }
}

#[test]
fn case4_closeout_completion_is_hash_bound_and_precedes_terminal_state() {
    let f = Fixture::new();
    let pending = f.begin("turn-a");
    f.finish(&pending);
    let display = f.display();
    assert!(display.closeout.unwrap().complete);
    assert!(display.label.contains("실제 Stop의 종료 확정 대기"));
    assert!(!f.snapshot().state().is_terminal());
    fs::write(f.project.join("doc/00_base_code_structrue.md"), "changed after review").unwrap();
    assert!(!f.display().closeout.unwrap().complete);
    assert!(!project_documents::completed(&f.root(), &pending).unwrap());
    let snapshot = f.snapshot();
    let terminal = snapshot
        .state()
        .close_user_requested("actual termination boundary is handled separately")
        .unwrap()
        .next_state();
    let display = stage_notice::for_cycle(&f.root(), snapshot.records(), terminal).unwrap();
    assert!(display.closeout.is_none());
    assert!(display.label.contains("싸이클 종료"));
}

#[test]
fn case4_closeout_missing_document_names_the_blocker_and_failed_review_stays_pending() {
    let f = Fixture::new();
    let pending = f.begin("turn-a");
    assert!(
        project_documents::finish(&f.root(), &pending, json!({"summary":"review", "documents":[]}))
            .is_err()
    );
    fs::remove_file(f.project.join("doc/04_next_session_work.md")).unwrap();
    let display = f.display();
    assert!(display.label.contains("마감 미완료"));
    assert!(display.label.contains("04_next_session_work.md"));
    assert!(!display.closeout.unwrap().complete);
    assert!(project_documents::finish(&f.root(), &pending, json!({})).is_err());
}

#[test]
fn case4_closeout_late_head_requires_review_and_display_does_not_rebase_it() {
    let f = Fixture::new();
    let pending = f.begin("turn-a");
    f.finish(&pending);
    let snapshot = f.snapshot();
    open_evidence(&f.db)
        .unwrap()
        .append_source(
            snapshot.state(),
            3,
            f.source(
                "late-plan",
                CanonicalStage::OrchestraPlan,
                CanonicalRole::Orchestra,
                CanonicalSourceKind::OrchestraPlan,
                b"late evidence changes the reviewed head".to_vec(),
            ),
        )
        .unwrap();
    let count = f.raw_count();
    let display = f.display();
    assert!(display.label.contains("종료 문서 재검토 필요"));
    assert!(!display.closeout.unwrap().complete);
    assert_eq!(f.raw_count(), count);
    let input = f.prompt("turn-a", "작업_종료)");
    let refreshed =
        project_documents::pending(&f.root(), f.snapshot().records(), &input).unwrap().unwrap();
    assert_ne!(refreshed["id"], pending["id"]);
    assert_eq!(refreshed["documents"], pending["documents"]);
}

#[test]
fn case4_closeout_another_owner_cannot_inherit_display_authority_or_patch_permission() {
    let f = Fixture::new();
    f.begin("turn-a");
    f.begin("turn-b");
    let display = f.display();
    let old = f.prompt("turn-a", "previous owner");
    let current = f.prompt("turn-b", "current closeout owner");
    assert!(!display.closeout.as_ref().unwrap().owns(&old));
    assert!(display.closeout.as_ref().unwrap().owns(&current));
    assert!(project_documents::pending(&f.root(), f.snapshot().records(), &old).unwrap().is_none());
    let input = f.tool("PreToolUse", "turn-a", "old-write", "apply_patch", json!({"command":
        format!("*** Begin Patch\n*** Update File: {}/doc/ender.md\n@@\n+wrong owner\n*** End Patch", f.project.display())}), Value::Null);
    assert!(matches!(
        project_documents::pre(&f.root(), f.snapshot().records(), &input, None).unwrap(),
        Some(CodexHookResponse::DenyPreTool { .. })
    ));
}

#[test]
fn case4_closeout_notice_does_not_widen_document_patch_or_delegation_permission() {
    let f = Fixture::new();
    f.begin("turn-a");
    let before = f.snapshot();
    for (path, allowed) in
        [(f.project.join("doc/ender.md"), true), (f.project.join("src/main.rs"), false)]
    {
        let input = f.tool("PreToolUse", "turn-a", "write", "apply_patch", json!({"command":
            format!("*** Begin Patch\n*** Update File: {}\n@@\n+change\n*** End Patch", path.display())}), Value::Null);
        let response =
            project_documents::pre(&f.root(), before.records(), &input, None).unwrap().unwrap();
        assert_eq!(matches!(response, CodexHookResponse::Continue), allowed);
        let display = f.display();
        let encoded: Value = serde_json::from_slice(
            &stage_notice::encode(&[], &input, &response, Some(&Ok(display))).unwrap(),
        )
        .unwrap();
        if !allowed {
            assert_eq!(encoded["hookSpecificOutput"]["permissionDecision"], "deny");
        }
    }
    let spawn = f.tool(
        "PreToolUse",
        "turn-a",
        "spawn",
        "spawn_agent",
        json!({"task_name":"new-work", "message":"run product checks"}),
        Value::Null,
    );
    assert!(matches!(
        project_documents::pre(&f.root(), before.records(), &spawn, None).unwrap(),
        Some(CodexHookResponse::DenyPreTool { .. })
    ));
    assert_eq!(f.snapshot(), before);
}

#[test]
fn case4_closeout_periodic_notice_consumes_new_evidence_once() {
    let f = Fixture::new();
    f.begin("turn-a");
    let trace = f.trace();
    let post = f.tool(
        "PostToolUse",
        "turn-a",
        "read-1",
        "Bash",
        json!({"command":"cat project/doc/ender.md"}),
        json!({"exit_code":0,"output":"reviewed input"}),
    );
    trace.observe_tool(&post).unwrap();
    let report = trace
        .prepare_progress_report(&post, &CodexHookResponse::Continue, Some(false), 301_000_000_001)
        .unwrap()
        .unwrap();
    let encoded: Value = serde_json::from_slice(&report.decorate(b"{}").unwrap()).unwrap();
    assert!(
        encoded["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("제품 작업 중단됨 / 종료 문서 마감 중")
    );
    report.acknowledge().unwrap();
    drop(report);
    assert!(matches!(trace.observe_tool(&post).unwrap(), Some(RawEvidenceAppend::Replayed(_))));
    assert!(
        trace
            .prepare_progress_report(
                &post,
                &CodexHookResponse::Continue,
                Some(true),
                601_000_000_001
            )
            .unwrap()
            .is_none()
    );
    let next = f.tool(
        "PreToolUse",
        "turn-a",
        "next-read",
        "Bash",
        json!({"command":"cat project/doc/ender.md"}),
        Value::Null,
    );
    assert!(
        trace
            .prepare_progress_report(
                &next,
                &CodexHookResponse::Continue,
                Some(false),
                901_000_000_001
            )
            .unwrap()
            .is_none()
    );
}

#[test]
fn case4_closeout_patch_summary_handles_move_mixed_files_and_hidden_payload() {
    let f = Fixture::new();
    let trace = f.trace();
    let input = f.tool("PostToolUse", "turn-a", "mixed", "apply_patch", json!({"input":
        "*** Begin Patch\n*** Update File: a.md\n*** Move to: b.md\n@@\n+--admission-token private-value\n*** Add File: c.md\n+hidden content\n*** End Patch"}), json!({"exit_code":0}));
    let notice = tool_notice(&input, &CodexHookResponse::Continue, Some(&trace)).unwrap();
    for path in ["a.md", "b.md", "c.md"] {
        assert!(notice.contains(path));
    }
    assert!(!notice.contains("private-value"));
    assert!(!notice.contains("hidden content"));
    assert!(
        tool_notice(&input, &CodexHookResponse::Continue.without_notice(), Some(&trace)).is_none()
    );
}

#[test]
fn case4_closeout_finish_failure_identifies_the_actual_reason() {
    let f = Fixture::new();
    f.begin("turn-a");
    let trace = f.trace();
    let display = f.display();
    let input = f.tool("PostToolUse", "turn-a", "finish-failed", "Bash",
        json!({"command":"/tmp/ody project-docs finish --input-json '{}'"}),
        json!({"exit_code":1,"stderr":"문서 검토가 실제 바이트와 다르거나 이유가 없습니다: 04_next_session_work.md"}));
    let notice = tool_notice_with_closeout(
        &input,
        &CodexHookResponse::Continue,
        Some(&trace),
        display.closeout.as_ref(),
    )
    .unwrap();
    assert!(notice.contains("04_next_session_work.md"), "{notice}");
    assert!(notice.contains("실제 바이트와 다르"), "{notice}");
    assert!(!display.closeout.unwrap().complete);
}

#[test]
fn case4_closeout_product_execution_and_test_stay_denied() {
    let f = Fixture::new();
    f.begin("turn-a");
    let snapshot = f.snapshot();
    for command in ["cargo run", "cargo test", "cargo build"] {
        let input = f.tool(
            "PreToolUse",
            "turn-a",
            command,
            "Bash",
            json!({"command":command,"workdir":f.project}),
            Value::Null,
        );
        let effect =
            ody_project_system::codex_hook::product_effect::classify(&input, &f.base, &f.project);
        let response = product_effect::pre(
            &input,
            &snapshot,
            &effect,
            "notice-case",
            &f.base,
            &f.project,
            None,
        )
        .unwrap();
        assert!(
            response.as_ref().is_some_and(|response| matches!(
                response.control_response(),
                CodexHookResponse::DenyPreTool { .. }
            )),
            "{command}: effect={effect:?}, response={response:?}"
        );
    }
}

#[test]
fn case4_closeout_candidate_query_is_cycle_kind_summary_and_cursor_specific() {
    let f = Fixture::new();
    let pending = f.begin("turn-a");
    let path = f.base.join(".xavi/development_trace.sqlite3");
    let reader =
        RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(&path).unwrap());
    let original = reader
        .latest_cycle_summary("notice-case", "ProjectDocuments", "closeout_pending", None)
        .unwrap()
        .unwrap();
    assert_eq!(original.event_id, pending["id"].as_str().unwrap());
    assert!(
        reader
            .latest_cycle_summary(
                "notice-case",
                "ProjectDocuments",
                "closeout_pending",
                Some(original.row_id)
            )
            .unwrap()
            .is_none()
    );
    assert!(
        reader
            .latest_cycle_summary("another-cycle", "ProjectDocuments", "closeout_pending", None)
            .unwrap()
            .is_none()
    );
    assert!(
        reader
            .latest_cycle_summary("notice-case", "PostToolUse", "closeout_pending", None)
            .unwrap()
            .is_none()
    );
    let mut unrelated = pending.clone();
    unrelated["id"] = json!("foreign-head");
    unrelated["head"] = json!("not-in-this-prefix");
    let body = unrelated.to_string();
    RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(&path).unwrap()).record(&RawEvidenceInput {
        event_id:"foreign-head".into(), cycle_id:"notice-case".into(), user_turn_id:Some("turn-a".into()),
        kind:"ProjectDocuments".into(), role_name:"Orchestra".into(), summary:"closeout_pending".into(),
        metadata_json:json!({"producer":"project_document_lifecycle_v1", "body_sha256":Sha256Digest::of_payload(body.as_bytes()).to_string()}).to_string(),
        body, received_at:"unix-nanos:2".into(),
    }).unwrap();
    assert_eq!(
        reader
            .latest_cycle_summary("notice-case", "ProjectDocuments", "closeout_pending", None)
            .unwrap()
            .unwrap()
            .event_id,
        "foreign-head"
    );
    assert!(f.display().closeout.unwrap().owns(&f.prompt("turn-a", "current")));
    assert_eq!(
        project_documents::pending(
            &f.root(),
            f.snapshot().records(),
            &f.prompt("turn-a", "current")
        )
        .unwrap()
        .unwrap()["id"],
        pending["id"]
    );
}

#[test]
fn case4_closeout_startup_and_acceptance_cannot_turn_unrelated_input_into_authority() {
    let f = Fixture::new();
    f.begin("turn-a");
    let display = f.display();
    let startup = display.startup_closeout("notice-case").unwrap();
    assert!(startup.contains("제품 작업 중단됨 / 종료 문서 마감 중"));
    assert!(startup.contains("세션 시작만으로 제품 작업이나 마감 소유권을 재개하지 않습니다"));
    for input in [f.prompt("turn-a", "진행 상황 알려줘"), f.prompt("turn-b", "작업_종료)")]
    {
        let response =
            CodexHookResponse::AddUserPromptContext { context: "original context".into() };
        let expected = response.encode(&input).unwrap();
        assert_eq!(
            display.accept_user_closeout(&input, response).encode(&input).unwrap(),
            expected
        );
    }
    let input = f.prompt("turn-a", "작업_종료)");
    let denied = CodexHookResponse::Block { reason: "actual admission failure".into() };
    let expected = denied.encode(&input).unwrap();
    assert_eq!(display.accept_user_closeout(&input, denied).encode(&input).unwrap(), expected);
}

#[test]
fn case4_closeout_supplement_and_post_terminal_request_keep_original_authority() {
    use ody_application::services::close_lifecycle_service::CloseLifecycleService;
    use ody_domain::canonical_close::UserTerminationOutcomeV1;
    let f = Fixture::new();
    let original = f.begin("turn-a");
    let context = f.context();
    let snapshot = f.snapshot();
    let extra =
        f.prompt("turn-b", "마감 문서에는 원래 FAIL을 남기고, 종료 뒤에는 Ody 문제를 설명해줘");
    let response =
        project_documents::continue_on_prompt(&f.root(), &context, &extra, &"44".repeat(32))
            .unwrap()
            .unwrap();
    assert!(matches!(response.control_response(), CodexHookResponse::AddUserPromptContext { .. }));
    assert_eq!(f.snapshot(), snapshot);
    let pending =
        project_documents::pending(&f.root(), snapshot.records(), &extra).unwrap().unwrap();
    assert_eq!(pending["trigger"], original["trigger"]);
    assert_eq!(pending["documents"], original["documents"]);
    assert!(f.display().closeout.unwrap().owns(&extra));
    let count = f.raw_count();
    project_documents::continue_on_prompt(&f.root(), &context, &extra, &"44".repeat(32)).unwrap();
    assert_eq!(f.raw_count(), count);
    f.finish(&pending);
    assert!(f.display().label.contains("실제 Stop의 종료 확정 대기"));

    // Exercise the changed pending-record reader at the existing post-terminal
    // consumer boundary. This is not a host Stop/History/install acceptance test.
    let closer = CloseLifecycleService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_existing(&f.db).unwrap(),
    );
    let summary = closer.derive_user_termination_summary("notice-case").unwrap();
    let reviewed = snapshot
        .records()
        .iter()
        .map(|row| row.source().record_id().to_owned())
        .collect::<Vec<_>>();
    let evidence = UserTerminationEvidenceV1::new(
        snapshot.state(),
        "notice-case",
        reviewed.clone(),
        original["trigger"].as_str().unwrap().as_bytes().to_vec(),
        UserTerminationOutcomeV1::UserTerminated,
        summary,
        "user requested closure; original FAIL/UNRUN retained",
    )
    .unwrap();
    let request_hash = Sha256Digest::of_payload(original["trigger"].as_str().unwrap().as_bytes());
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: format!("notice-case-codex-user-termination-{request_hash}"),
            cycle_id: "notice-case".into(),
            source_ref: format!("notice-case:codex-user-termination:{request_hash}"),
            stage: CanonicalStage::OrchestraPlan,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::FinalClose,
            captured_at: "unix-nanos:10".into(),
            runtime: RuntimeProvenance::new(
                known("session", "session-a").unwrap(),
                known("turn", "turn-a").unwrap(),
                known("logical", "xavi-user").unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: reviewed,
        },
        evidence.encode(),
    )
    .unwrap();
    closer
        .final_close_user_requested(snapshot.state(), snapshot.records().len() as u64, source)
        .unwrap();
    let terminal = f.snapshot();
    assert!(terminal.state().is_terminal());
    assert!(f.display().closeout.is_none());
    let stop = CodexHookInput::parse(
        json!({"hook_event_name":"Stop", "session_id":"session-a",
        "turn_id":"turn-b", "stop_hook_active":false})
        .to_string()
        .into_bytes(),
    )
    .unwrap();
    let response =
        project_documents::after_release(&f.root(), &f.db, &stop, CodexHookResponse::Continue)
            .unwrap();
    let text = String::from_utf8(response.encode(&stop).unwrap()).unwrap();
    assert!(text.contains("종료 뒤에는 Ody 문제를 설명해줘"));
    assert!(text.contains("전달은 업무 완료가 아닙니다"));
    assert!(project_documents::pending(&f.root(), terminal.records(), &extra).unwrap().is_none());
    assert_eq!(f.snapshot(), terminal);
}
