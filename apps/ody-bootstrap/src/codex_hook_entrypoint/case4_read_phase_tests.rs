//! Fresh caller-level inputs for the Case4 read ownership change.
#[path = "rereview_read_tests.rs"]
mod rereview_read_tests;
use super::*;
use ody_application::services::raw_evidence_read_service::RawEvidenceReadService;
use ody_application::services::raw_evidence_write_service::RawEvidenceWriteService;
use ody_domain::raw_evidence::RawEvidenceInput;
use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;
use ody_evidence_db::development_trace::sqlite_raw_evidence_writer::SqliteRawEvidenceWriter;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

static NEXT: AtomicU64 = AtomicU64::new(0);
const CYCLE: &str = "case4-hook-cycle";
const SESSION: &str = "case4-observed-session";

struct Workspace {
    bootstrap: PathBuf,
    executable: PathBuf,
    database: PathBuf,
    installation: String,
}

impl Workspace {
    fn new() -> Self {
        let bootstrap = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "ody-case4-hook-{}-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        let executable = bootstrap.join("target/case4-input-executable");
        let database = bootstrap.join(".xavi/cycles").join(CYCLE).join("canonical.sqlite3");
        for directory in [
            bootstrap.join("project"),
            executable.parent().unwrap().to_owned(),
            database.parent().unwrap().to_owned(),
        ] {
            std::fs::create_dir_all(directory).unwrap();
        }
        for repo in [&bootstrap, &bootstrap.join("project")] {
            assert!(
                Command::new("git").args(["init", "--quiet"]).arg(repo).status().unwrap().success()
            );
        }
        // Exactly the production root markers; these are owned synthetic Ody inputs.
        for name in [
            "Cargo.toml",
            "Cargo.lock",
            "starter.md",
            "JOB_CYCLE_FLOW.md",
            "apps/ody-bootstrap/Cargo.toml",
            "systems/project-system/Cargo.toml",
        ] {
            let path = bootstrap.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "Case4 newly constructed root marker\n").unwrap();
        }
        std::fs::write(&executable, b"Case4 fixture payload: never executed\n").unwrap();
        drop(ody_evidence_db::CanonicalEvidenceStoreFactory.create_new(&database).unwrap());
        let workspace = Self { bootstrap, executable, database, installation: "c4".repeat(32) };
        let request = workspace.source("initial", None);
        workspace.control().append_request(CYCLE, &request, &workspace.authority()).unwrap();
        let manager = ProjectCodexHookManager::new(&workspace.bootstrap).unwrap();
        let plan = manager.setup_plan(&workspace.executable, &workspace.installation).unwrap();
        manager
            .setup(&ProjectHookSetupInput {
                source_executable: workspace.executable.clone(),
                installation_id: workspace.installation.clone(),
                candidate_sha256: plan.candidate_sha256,
                legacy_repair_database_path: Some(workspace.database.clone()),
                legacy_repair_cycle_id: Some(CYCLE.into()),
            })
            .unwrap();
        workspace
    }

    fn args(&self) -> Vec<String> {
        vec![
            "--repo-root".into(),
            self.bootstrap.to_str().unwrap().into(),
            "--installation-id".into(),
            self.installation.clone(),
        ]
    }

    fn control(&self) -> ControlBoundaryService {
        ControlBoundaryService::new(CanonicalEvidenceService::new(
            ody_evidence_db::CanonicalEvidenceStoreFactory.open_existing(&self.database).unwrap(),
        ))
    }

    fn authority(&self) -> RecoveryAuthority {
        RecoveryAuthority::new(
            self.bootstrap.join("project").to_str().unwrap(),
            SESSION,
            "orchestra",
        )
        .unwrap()
    }

    fn source(&self, turn: &str, parent: Option<&str>) -> CanonicalSourceEnvelope {
        let prompt = if parent.is_some() {
            "방금 기록을 확인하고 이어서 검토해 주세요"
        } else {
            "작업_시작) 요청 구간의 조회 소유권 검토"
        };
        let payload = serde_json::to_vec(&json!({"hook_event_name":"UserPromptSubmit",
            "session_id":SESSION, "turn_id":turn, "prompt":prompt}))
        .unwrap();
        let hash = Sha256Digest::of_payload(&payload);
        let id = if parent.is_some() {
            format!("{CYCLE}-codex-user-continuation-{hash}")
        } else {
            "case4-original-request".into()
        };
        CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: id.clone(),
                cycle_id: CYCLE.into(),
                source_ref: format!("case4-input:{id}"),
                stage: CanonicalStage::UserRequest,
                role: CanonicalRole::User,
                kind: CanonicalSourceKind::UserBoundary,
                captured_at: "unix-nanos:1".into(),
                runtime: RuntimeProvenance::new(
                    ProvenanceRef::known("runtime_session_ref", SESSION).unwrap(),
                    ProvenanceRef::known("runtime_turn_ref", turn).unwrap(),
                    ProvenanceRef::known("logical_agent_id", "xavi-user").unwrap(),
                    ProvenanceRef::NotApplicable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids: parent.map(str::to_owned).into_iter().collect(),
            },
            payload,
        )
        .unwrap()
    }

    fn append(&self, turn: &str) {
        let before = ody_evidence_db::CanonicalEvidenceStoreFactory
            .load_snapshot(&self.database, CYCLE)
            .unwrap();
        let source = self.source(turn, Some(before.records().last().unwrap().source().record_id()));
        self.control().append_user_continuation(CYCLE, &source, &self.authority()).unwrap();
    }

    fn raw(&self) -> RawEvidenceReadService {
        RawEvidenceReadService::new(
            SqliteRawEvidenceReader::open_read_only(
                self.bootstrap.join(".xavi/development_trace.sqlite3"),
            )
            .unwrap(),
        )
    }

    fn start(&self) -> Vec<u8> {
        serde_json::to_vec(&json!({"hook_event_name":"SessionStart", "session_id":SESSION,
            "source":"startup", "cwd":self.bootstrap.join("project")}))
        .unwrap()
    }

    fn run_start(&self) -> (Value, usize) {
        self.run_input(&self.start(), &mut |_, _| {
            panic!("SessionStart must not collect app-server history")
        })
    }

    fn run_input(
        &self,
        raw: &[u8],
        history: &mut impl FnMut(&str, &str) -> EntryResult<Vec<Value>>,
    ) -> (Value, usize) {
        let mut output = Vec::new();
        read_phase::CASE4_LOADS.with(|count| count.set(0));
        with_test_hook_executable(&self.executable, || {
            handle_project(&self.args(), &mut &raw[..], &mut output, history)
        })
        .unwrap();
        (
            serde_json::from_slice(&output).unwrap(),
            read_phase::CASE4_LOADS.with(|count| count.get()),
        )
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.bootstrap);
    }
}

#[test]
fn case4_hook_session_start_shares_notice_and_raw_receipt_and_rechecks_next_call() {
    let workspace = Workspace::new();
    let canonical_bytes = std::fs::read(&workspace.database).unwrap();
    let started = Instant::now();
    let (response, loads) = workspace.run_start();
    let elapsed = started.elapsed();
    assert_eq!(loads, 1);
    assert!(response["systemMessage"].as_str().unwrap().contains("Stage 1"), "{response}");
    assert!(
        response.get("hookSpecificOutput").is_none(),
        "startup must not add model context: {response}"
    );
    let first = workspace
        .raw()
        .latest_cycle_summary(CYCLE, "SessionStart", "SessionStart 미연결 훅 입력 수신", None)
        .unwrap()
        .unwrap();
    assert_eq!(first.body.as_bytes(), workspace.start());
    assert_eq!(std::fs::read(&workspace.database).unwrap(), canonical_bytes);
    let (second, second_loads) = workspace.run_start();
    assert_eq!(second, response);
    assert_eq!(second_loads, 1);
    let last = workspace
        .raw()
        .latest_cycle_summary(CYCLE, "SessionStart", "SessionStart 미연결 훅 입력 수신", None)
        .unwrap()
        .unwrap();
    assert_ne!(last.event_id, first.event_id, "separate arrivals retain separate raw receipts");
    println!(
        "Case4 real SessionStart entrypoint: {loads} phase snapshot load, {elapsed:?}, {} output bytes; host/token cost unmeasured",
        response.to_string().len()
    );
}

#[test]
fn case4_hook_effect_boundary_refreshes_and_selection_cannot_leak_authority() {
    let workspace = Workspace::new();
    with_test_hook_executable(&workspace.executable, || {
        let mut reads = HookReadPhase::for_hook(&workspace.args());
        read_phase::CASE4_LOADS.with(|count| count.set(0));
        // Snapshot-first observers must populate the same context used by stage labels.
        let initial = reads.snapshot(&workspace.database, CYCLE).unwrap();
        let context = reads.context(&workspace.bootstrap, &workspace.installation).unwrap();
        assert!(Arc::ptr_eq(&initial, &context.shared_snapshot()));
        assert_eq!(read_phase::CASE4_LOADS.with(|count| count.get()), 1);
        workspace.append("after-external-append");
        assert_eq!(initial.records().len(), 1);
        reads.clear();
        let after = reads.context(&workspace.bootstrap, &workspace.installation).unwrap();
        assert_eq!(after.snapshot().records().len(), 2);
        assert!(!Arc::ptr_eq(&initial, &after.shared_snapshot()));
        assert_eq!(read_phase::CASE4_LOADS.with(|count| count.get()), 2);
        let other = reads.snapshot(&workspace.database, "unused-cycle").unwrap();
        assert!(other.records().is_empty());
        let restored = reads.context(&workspace.bootstrap, &workspace.installation).unwrap();
        assert_eq!(restored.snapshot().records().len(), 2);
        assert!(!Arc::ptr_eq(&other, &restored.shared_snapshot()));
        assert!(reads.context(&workspace.bootstrap, &"e5".repeat(32)).is_err());
    });
}

#[test]
fn case4_hook_same_head_raw_closeout_is_visible_without_canonical_reload() {
    let workspace = Workspace::new();
    with_test_hook_executable(&workspace.executable, || {
        let args = workspace.args();
        let mut reads = HookReadPhase::for_hook(&args);
        read_phase::CASE4_LOADS.with(|count| count.set(0));
        assert!(stage_notice::current_in_phase(&args, &mut reads).unwrap().closeout.is_none());
        let before = reads.snapshot(&workspace.database, CYCLE).unwrap();
        let head = before.records().last().unwrap().source().envelope_hash().to_string();
        let bytes = std::fs::read(&workspace.database).unwrap();
        // Exercise the independent raw lifecycle contract; this is not a canonical append.
        let body = json!({"id":"case4-closeout-new", "phase":"closeout_pending", "kind":"user",
            "session":SESSION, "turn":"end-request", "head":head})
        .to_string();
        RawEvidenceWriteService::new(
            SqliteRawEvidenceWriter::open(
                workspace.bootstrap.join(".xavi/development_trace.sqlite3"),
            )
            .unwrap(),
        )
        .record(&RawEvidenceInput {
            event_id: "case4-closeout-new".into(),
            cycle_id: CYCLE.into(),
            user_turn_id: Some("end-request".into()),
            kind: "ProjectDocuments".into(),
            role_name: "Orchestra".into(),
            summary: "closeout_pending".into(),
            metadata_json: json!({"producer":"project_document_lifecycle_v1",
                "body_sha256":Sha256Digest::of_payload(body.as_bytes()).to_string()})
            .to_string(),
            body,
            received_at: "unix-nanos:2".into(),
        })
        .unwrap();
        let display = stage_notice::current_in_phase(&args, &mut reads).unwrap();
        assert!(display.label.contains("제품 작업 중단됨"));
        assert_eq!(display.closeout.unwrap().kind, "user");
        assert_eq!(read_phase::CASE4_LOADS.with(|count| count.get()), 1);
        assert!(Arc::ptr_eq(&before, &reads.snapshot(&workspace.database, CYCLE).unwrap()));
        assert_eq!(std::fs::read(&workspace.database).unwrap(), bytes);
    });
}

#[test]
fn case4_hook_next_request_rejects_unchanged_head_payload_tampering() {
    let workspace = Workspace::new();
    assert_eq!(workspace.run_start().1, 1);
    let connection = rusqlite::Connection::open(&workspace.database).unwrap();
    let trigger: String = connection
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name='canonical_sources_no_update'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    connection
        .execute_batch(
            "DROP TRIGGER canonical_sources_no_update; UPDATE canonical_sources SET payload=x'00'",
        )
        .unwrap();
    connection.execute_batch(&trigger).unwrap();
    let order: u64 = connection
        .query_row("SELECT last_order FROM cycle_heads WHERE cycle_id=?1", [CYCLE], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(order, 1);
    drop(connection);
    let (response, _) = workspace.run_start();
    let notice = response["systemMessage"].as_str().unwrap();
    assert!(
        notice.contains("Integrity")
            && !notice.contains("schema")
            && !notice.contains("Stage 1/10"),
        "{response}"
    );
    assert!(response.get("hookSpecificOutput").is_none());
}

#[test]
fn case4_hook_user_append_refreshes_post_route_trace_and_replay_adds_no_second_record() {
    let workspace = Workspace::new();
    let input = workspace.source("new-user-turn", Some("payload-only"));
    let (response, loads) = workspace.run_input(input.payload(), &mut |_, _| Ok(Vec::new()));
    assert!(response.to_string().contains("정식 턴에 연결"), "{response}");
    assert_eq!(loads, 3, "before routing, routing, after routing");
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory
        .load_snapshot(&workspace.database, CYCLE)
        .unwrap();
    assert_eq!(snapshot.records().len(), 2);
    let head = snapshot.records().last().unwrap().source();
    assert_eq!(head.payload(), input.payload());
    let trace =
        workspace.raw().latest_cycle_kind(CYCLE, "UserPromptSubmit", None).unwrap().unwrap();
    let metadata: Value = serde_json::from_str(&trace.metadata_json_raw).unwrap();
    assert_eq!(metadata["canonical_source_ids"], json!([head.record_id()]));
    assert_eq!(trace.body.as_bytes(), input.payload());
    let _replayed = workspace.run_input(input.payload(), &mut |_, _| Ok(Vec::new()));
    let repeated = ody_evidence_db::CanonicalEvidenceStoreFactory
        .load_snapshot(&workspace.database, CYCLE)
        .unwrap();
    assert_eq!(repeated, snapshot);
}

#[test]
fn case4_hook_post_tool_replay_does_not_repeat_report_context_or_change_canonical_bytes() {
    let workspace = Workspace::new();
    let original = std::fs::read(&workspace.database).unwrap();
    let post = serde_json::to_vec(&json!({"hook_event_name":"PostToolUse", "session_id":SESSION,
        "turn_id":"initial", "tool_name":"Read", "tool_use_id":"case4-read-result",
        "tool_input":{"file_path":workspace.bootstrap.join("project/notes.txt")},
        "tool_response":{"output":"실제 수신으로 취급할 새 테스트 결과"}}))
    .unwrap();
    let (first, first_loads) = workspace.run_input(&post, &mut |_, _| Ok(Vec::new()));
    assert_eq!(first_loads, 3, "post routing label and reporting must share the last interval");
    assert!(!first.to_string().contains("활동 기록 실패"), "{first}");
    let report = workspace
        .raw()
        .latest_cycle_kind(CYCLE, "ProgressReportContextDelivered", None)
        .unwrap()
        .unwrap();
    let (second, _) = workspace.run_input(&post, &mut |_, _| Ok(Vec::new()));
    assert!(second.get("systemMessage").is_none(), "exact replay must stay silent: {second}");
    assert!(
        second.get("hookSpecificOutput").is_none(),
        "exact replay must not resend model context: {second}"
    );
    let after = workspace
        .raw()
        .latest_cycle_kind(CYCLE, "ProgressReportContextDelivered", None)
        .unwrap()
        .unwrap();
    assert_eq!(after, report);
    assert_eq!(std::fs::read(&workspace.database).unwrap(), original);
}

#[test]
fn case4_hook_execution_constraint_rechecks_head_after_projection() {
    let workspace = Workspace::new();
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory
        .load_snapshot(&workspace.database, CYCLE)
        .unwrap();
    let contract = NextOperationService::project_snapshot(CYCLE, &snapshot).unwrap();
    assert_eq!(contract.operation(), Some(NextOperation::SubmitJudgment));
    workspace.append("changed-before-constraint");
    let error =
        constrain_next_operation(contract, &workspace.bootstrap, &workspace.database).unwrap_err();
    assert!(error.to_string().contains("snapshot changed"), "{error}");
}

#[test]
fn case4_hook_failed_stdout_flush_never_records_report_delivery() {
    struct FailedFlush(Vec<u8>);
    impl Write for FailedFlush {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::other("Case4 output transport failed"))
        }
    }
    let workspace = Workspace::new();
    let post = serde_json::to_vec(&json!({"hook_event_name":"PostToolUse", "session_id":SESSION,
        "turn_id":"initial", "tool_name":"Read", "tool_use_id":"case4-output-not-delivered",
        "tool_input":{"file_path":workspace.bootstrap.join("project/pending.txt")},
        "tool_response":{"output":"출력 전달 실패를 검사하는 실제 입력"}}))
    .unwrap();
    let mut stdout = FailedFlush(Vec::new());
    let error = with_test_hook_executable(&workspace.executable, || {
        handle_project(&workspace.args(), &mut post.as_slice(), &mut stdout, &mut |_, _| {
            Ok(Vec::new())
        })
    })
    .unwrap_err();
    assert!(error.to_string().contains("output transport failed"));
    let attempted: Value = serde_json::from_slice(&stdout.0).unwrap();
    assert!(
        attempted.get("hookSpecificOutput").is_some(),
        "report was actually prepared: {attempted}"
    );
    assert!(workspace.raw().latest_cycle_kind(CYCLE, "PostToolUse", None).unwrap().is_some());
    assert!(
        workspace
            .raw()
            .latest_cycle_kind(CYCLE, "ProgressReportContextDelivered", None)
            .unwrap()
            .is_none()
    );
}

#[test]
fn case4_hook_pre_tool_denial_and_stop_preserve_stage_one_authority() {
    let workspace = Workspace::new();
    let before = ody_evidence_db::CanonicalEvidenceStoreFactory
        .load_snapshot(&workspace.database, CYCLE)
        .unwrap();
    let write = serde_json::to_vec(&json!({"hook_event_name":"PreToolUse", "session_id":SESSION,
        "turn_id":"initial", "tool_name":"apply_patch", "tool_use_id":"case4-unassigned-write",
        "cwd":workspace.bootstrap.join("project"),
        "tool_input":{"command":format!("*** Begin Patch\n*** Add File: {}\n+must not execute\n*** End Patch", workspace.bootstrap.join("project/not-authorized.txt").display())}})).unwrap();
    let (denied, _) = workspace.run_input(&write, &mut |_, _| Ok(Vec::new()));
    assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny", "{denied}");
    let stop = serde_json::to_vec(&json!({"hook_event_name":"Stop", "session_id":SESSION,
        "turn_id":"initial", "stop_hook_active":false}))
    .unwrap();
    let (blocked, _) = workspace.run_input(&stop, &mut |_, _| Ok(Vec::new()));
    assert_eq!(blocked["decision"], "block", "{blocked}");
    let after = ody_evidence_db::CanonicalEvidenceStoreFactory
        .load_snapshot(&workspace.database, CYCLE)
        .unwrap();
    assert_eq!(after, before);
    assert!(!workspace.bootstrap.join("project/not-authorized.txt").exists());
}
