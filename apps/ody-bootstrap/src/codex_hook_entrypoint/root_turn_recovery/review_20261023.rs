//! Fresh return-review cases; independent of the earlier incident test fixtures.
use super::*;
use ody_application::services::raw_evidence_write_service::RawEvidenceWriteService;
use ody_domain::raw_evidence::RawEvidenceInput;
use ody_evidence_db::development_trace::sqlite_raw_evidence_writer::SqliteRawEvidenceWriter;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering};

const CYCLE: &str = "root-review-20261023";
const SESSION: &str = "review-parent-session";
const FIRST: &str = "review-authorized-turn";
static SERIAL: AtomicU64 = AtomicU64::new(0);

struct ReviewWorkspace {
    directory: PathBuf,
    database: PathBuf,
}
impl ReviewWorkspace {
    fn create() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "ody-root-review-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let directory = dir.canonicalize().unwrap();
        std::fs::create_dir(directory.join("product")).unwrap();
        let cycle_dir = directory.join(".xavi/cycles").join(CYCLE);
        std::fs::create_dir_all(&cycle_dir).unwrap();
        let database = cycle_dir.join("canonical.sqlite3");
        let db = ody_evidence_db::CanonicalEvidenceStoreFactory.create_new(&database).unwrap();
        let control = ControlBoundaryService::new(CanonicalEvidenceService::new(db));
        let authority = RecoveryAuthority::new(
            directory.join("product").to_str().unwrap(),
            SESSION,
            "review-orchestra",
        )
        .unwrap();
        let request=CanonicalSourceEnvelope::new(CanonicalSourceInput {
            record_id:"review-initial-request".into(),cycle_id:CYCLE.into(),source_ref:"review-user-observation".into(),
            stage:CanonicalStage::UserRequest,role:CanonicalRole::User,kind:CanonicalSourceKind::UserBoundary,
            captured_at:"2026-10-23T09:00:00Z".into(),
            runtime:RuntimeProvenance::new(known("runtime_session_ref",SESSION).unwrap(),known("runtime_turn_ref",FIRST).unwrap(),
                known("logical_agent_id","xavi-user").unwrap(),ProvenanceRef::NotApplicable,ProvenanceRef::NotApplicable),
            related_source_record_ids:Vec::new(),
        },json!({"hook_event_name":"UserPromptSubmit","session_id":SESSION,"turn_id":FIRST,"prompt":"작업_시작) review the authorized work"}).to_string().into_bytes()).unwrap();
        control.append_request(CYCLE, &request, &authority).unwrap();
        Self { directory, database }
    }
    fn using_root<T>(&self, f: impl FnOnce(&RootContext<'_>) -> T) -> T {
        let product = self.directory.join("product");
        f(&RootContext {
            cycle_id: CYCLE,
            bootstrap_root: self.directory.to_str().unwrap(),
            project_root: product.to_str().unwrap(),
            logical_id: "review-orchestra",
        })
    }
    fn records(&self) -> Vec<StoredCanonicalSource> {
        open_evidence_read_only(&self.database).unwrap().read_cycle(CYCLE).unwrap()
    }
    fn connect(&self, input: &CodexHookInput, host: Value) -> EntryResult<bool> {
        self.using_root(|root| attach_with_reader(input, &self.database, root, |_, _| Ok(host)))
    }
    fn append_prompt(&self, turn: &str) -> CanonicalSourceEnvelope {
        let before = self.records();
        let raw = json!({"hook_event_name":"UserPromptSubmit", "session_id":SESSION,
            "turn_id":turn, "prompt":"현재 결과를 검토하고 남은 범위만 진행해"})
        .to_string()
        .into_bytes();
        let hash = Sha256Digest::of_payload(&raw);
        let prompt = CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: format!("{CYCLE}-codex-user-continuation-{hash}"),
                cycle_id: CYCLE.into(),
                source_ref: format!("review-actual-prompt-{turn}"),
                stage: CanonicalStage::UserRequest,
                role: CanonicalRole::User,
                kind: CanonicalSourceKind::UserBoundary,
                captured_at: "2026-10-23T09:03:00Z".into(),
                runtime: RuntimeProvenance::new(
                    known("runtime_session_ref", SESSION).unwrap(),
                    known("runtime_turn_ref", turn).unwrap(),
                    known("logical_agent_id", "xavi-user").unwrap(),
                    ProvenanceRef::NotApplicable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids: vec![before.last().unwrap().source().record_id().into()],
            },
            raw,
        )
        .unwrap();
        let control = open_control(&self.database).unwrap();
        control
            .append_user_continuation(CYCLE, &prompt, &control.recovery_authority(CYCLE).unwrap())
            .unwrap();
        prompt
    }
    fn closeout_receipt(&self, kind: &str) {
        let head = self.records().last().unwrap().source().envelope_hash().to_string();
        self.closeout_receipt_at_head(kind, &head);
    }
    fn closeout_receipt_at_head(&self, kind: &str, head: &str) {
        std::fs::create_dir_all(self.directory.join("product/doc")).unwrap();
        let body=json!({"id":"review-closeout-original","phase":"closeout_pending","kind":kind,
            "session":SESSION,"turn":FIRST,"head":head,"documents":{},"reason":"already authorized closeout",
            "trigger":json!({"hook_event_name":"Stop","session_id":SESSION,"turn_id":FIRST}).to_string()}).to_string();
        RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(self.directory.join(".xavi/development_trace.sqlite3")).unwrap()).record(&RawEvidenceInput {
            event_id:"review-closeout-original".into(),cycle_id:CYCLE.into(),user_turn_id:Some(FIRST.into()),kind:"ProjectDocuments".into(),role_name:"Orchestra".into(),
            summary:"closeout_pending".into(),metadata_json:json!({"producer":"project_document_lifecycle_v1","body_sha256":Sha256Digest::of_payload(body.as_bytes()).to_string()}).to_string(),
            body,received_at:"2026-10-23T09:01:00Z".into(),
        }).unwrap();
    }
}
impl Drop for ReviewWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn observed(event: &str, turn: &str) -> CodexHookInput {
    let mut input = json!({"hook_event_name":event,"session_id":SESSION,"turn_id":turn});
    if event == "PreToolUse" {
        input["tool_name"] = json!("Bash");
        input["tool_use_id"] = json!(format!("call-{turn}"));
        input["tool_input"] = json!({"command":"pwd"});
    } else {
        input["stop_hook_active"] = json!(false);
        input["last_assistant_message"] = json!("review pending");
    }
    CodexHookInput::parse(input.to_string().as_bytes()).unwrap()
}
fn observation(previous: &str, target: &str, chain: &str) -> Value {
    json!({"id":SESSION,"sessionId":SESSION,"parentThreadId":null,"source":"vscode","status":{"type":"active"},
        "turns":[{"id":previous,"rootTurnId":chain,"status":"interrupted","items":[]},
                 {"id":target,"rootTurnId":chain,"status":"inProgress","items":[]}]})
}

#[test]
fn case3_review_closeout_owned_by_previous_turn_blocks_automatic_connection() {
    for kind in ["user", "failed", "normal"] {
        for event in ["PreToolUse", "Stop"] {
            let workspace = ReviewWorkspace::create();
            workspace.closeout_receipt(kind);
            let before = workspace.records();
            workspace.using_root(|root| {
            assert!(project_documents::pending(root,&before,&observed(event,FIRST)).unwrap().is_some());
            let connected=attach_with_reader(&observed(event,"review-recovery"),&workspace.database,root,|_,_| {
                panic!("{kind}/{event}: existing closeout must stop root recovery before host access")
            }).unwrap();
            assert!(!connected);
        });
            assert_eq!(workspace.records(), before);
        }
    }
}

#[test]
fn case3_review_closeout_arriving_during_host_read_prevents_commit() {
    for kind in ["user", "failed", "normal"] {
        let workspace = ReviewWorkspace::create();
        let before = workspace.records();
        workspace.using_root(|root| {
            let result = attach_with_reader(
                &observed("PreToolUse", "review-recovery"),
                &workspace.database,
                root,
                |_, _| {
                    workspace.closeout_receipt(kind);
                    Ok(observation(FIRST, "review-recovery", FIRST))
                },
            )
            .unwrap();
            assert!(!result, "{kind}: a closeout intent cannot acquire a fresh product-work root");
        });
        assert_eq!(workspace.records(), before);
    }
}

#[test]
fn case3_review_late_closeout_never_treats_recovery_evidence_as_a_user_prompt() {
    for kind in ["user", "failed", "normal"] {
        let workspace = ReviewWorkspace::create();
        let old_head = workspace.records().last().unwrap().source().envelope_hash().to_string();
        let input = observed("PreToolUse", "review-recovery");
        assert!(workspace.connect(&input, observation(FIRST, "review-recovery", FIRST)).unwrap());
        // The closeout writer retained its old head before the automatic connection committed.
        workspace.closeout_receipt_at_head(kind, &old_head);
        let current = workspace.records();
        workspace.using_root(|root| {
            assert!(
                project_documents::pending(root, &current, &input).unwrap().is_none(),
                "a root recovery is not an actual prompt that can transfer document ownership"
            );
            let patch = CodexHookInput::parse(json!({"hook_event_name":"PreToolUse", "session_id":SESSION,
                "turn_id":"review-recovery", "tool_name":"apply_patch", "tool_use_id":"late-root-edit",
                "tool_input":{"patch":"*** Begin Patch\n*** Add File: product/unapproved.txt\n+late edit\n*** End Patch"}})
                .to_string().as_bytes()).unwrap();
            assert!(matches!(project_documents::pre(root, &current, &patch, None).unwrap(),
                Some(CodexHookResponse::DenyPreTool { .. })),
                "a current root without closeout ownership must not continue work through the ordinary gate");
        });
        assert_eq!(workspace.records(), current);
        workspace.append_prompt("actual-closeout-continuation");
        let next = workspace.records();
        workspace.using_root(|root| {
            let input = observed("PreToolUse", "actual-closeout-continuation");
            let pending = project_documents::pending(root, &next, &input).unwrap().unwrap();
            assert_eq!(pending["kind"], kind);
            assert_eq!(pending["turn"], "actual-closeout-continuation");
            let args = [
                "ody",
                "project-docs",
                "status",
                "--repo-root",
                root.bootstrap_root,
                "--cycle-id",
                CYCLE,
                "--session-id",
                SESSION,
                "--turn-id",
                "actual-closeout-continuation",
            ]
            .map(str::to_owned);
            assert!(
                matches!(
                    project_documents::pre(root, &next, &input, Some(&args)).unwrap(),
                    Some(CodexHookResponse::Continue)
                ),
                "a real user boundary must still continue the original closeout"
            );
        });
    }
}

#[test]
fn case3_review_later_recovery_preserves_the_previously_recorded_work_chain() {
    let workspace = ReviewWorkspace::create();
    assert!(
        workspace
            .connect(
                &observed("PreToolUse", "recovered-a"),
                observation(FIRST, "recovered-a", FIRST)
            )
            .unwrap()
    );
    let before = workspace.records();
    assert!(
        workspace
            .connect(
                &observed("PreToolUse", "recovered-b"),
                observation("recovered-a", "recovered-b", "unrelated-root-chain")
            )
            .is_err(),
        "a known predecessor cannot silently change its original rootTurnId"
    );
    assert_eq!(workspace.records(), before);
}

#[test]
fn case3_review_actual_user_boundary_can_start_a_new_chain_without_reviving_old_turn() {
    let workspace = ReviewWorkspace::create();
    assert!(
        workspace
            .connect(
                &observed("PreToolUse", "recovered-a"),
                observation(FIRST, "recovered-a", FIRST)
            )
            .unwrap()
    );
    let before = workspace.records();
    let prompt = workspace.append_prompt("new-real-user-turn");
    let control = open_control(&workspace.database).unwrap();
    let authority = control.recovery_authority(CYCLE).unwrap();
    workspace.using_root(|root| {
        assert!(
            !attach_with_reader(
                &observed("PreToolUse", "recovered-a"),
                &workspace.database,
                root,
                |_, _| panic!("superseded root must not query host")
            )
            .unwrap()
        )
    });
    assert!(
        workspace
            .connect(
                &observed("PreToolUse", "recovered-b"),
                observation("new-real-user-turn", "recovered-b", "new-real-user-turn")
            )
            .unwrap()
    );
    let current = workspace.records();
    control.append_user_continuation(CYCLE, &prompt, &authority).unwrap();
    assert_eq!(
        workspace.records(),
        current,
        "exact old prompt replay cannot move the current root back"
    );
    assert_eq!(
        root_formal_turn_status_in_records(&observed("Stop", "recovered-b"), &current),
        RootFormalTurnStatus::Current
    );
    assert_eq!(current.last().unwrap().after_state(), before.last().unwrap().after_state());
}

#[test]
fn case3_review_repeated_recovery_replays_without_changing_state_or_prior_records() {
    let workspace = ReviewWorkspace::create();
    let initial = workspace.records();
    let mut previous = FIRST.to_owned();
    for index in 0..12 {
        let target = format!("recovered-{index}");
        let before = workspace.records();
        assert!(
            workspace
                .connect(&observed("PreToolUse", &target), observation(&previous, &target, FIRST))
                .unwrap()
        );
        let after = workspace.records();
        assert_eq!(&after[..before.len()], before.as_slice());
        assert_eq!(after.last().unwrap().after_state(), initial.last().unwrap().after_state());
        assert_eq!(
            root_formal_turn_status_in_records(&observed("Stop", &target), &after),
            RootFormalTurnStatus::Current
        );
        assert_eq!(
            root_formal_turn_status_in_records(&observed("Stop", &previous), &after),
            RootFormalTurnStatus::Superseded
        );
        previous = target;
    }
    assert_eq!(workspace.records().len(), initial.len() + 12);
}

#[test]
fn case3_review_pending_is_rejected_but_running_and_unknown_admissions_survive() {
    use ody_project_system::codex_hook::{
        BashAdmission, BashAdmissionExecutionKind, BashStdinExpectation,
    };
    for execution_state in ["pending", "executing", "unknown"] {
        let workspace = ReviewWorkspace::create();
        let before = workspace.records();
        let head = before.last().unwrap();
        let store = BashAdmissionStore::new(&workspace.directory, CYCLE).unwrap();
        let input = observed("PreToolUse", FIRST);
        let admission = BashAdmission::new(
            "1".repeat(64),
            "2".repeat(64),
            "3".repeat(64),
            input.bash_pre_tool().unwrap(),
            workspace.directory.clone(),
            workspace.directory.join("ody"),
            workspace.directory.join("product"),
            workspace.database.clone(),
            CYCLE,
            head.order().get(),
            head.source().envelope_hash().to_string(),
            BashAdmissionExecutionKind::FreshExecution,
            "SubmitJudgment",
            vec!["ody".into(), "judge".into()],
            vec!["ody".into(), "execute-protected".into()],
            BashStdinExpectation::new(Sha256Digest::of_payload(b"").to_string(), 0, 0).unwrap(),
        )
        .unwrap();
        let token = "f".repeat(64);
        let issued = store.issue(&admission, &token).unwrap();
        let id = issued.admission_id();
        if execution_state != "pending" {
            store.begin_execution(id, &token).unwrap();
        }
        if execution_state == "unknown" {
            store.mark_indeterminate(id).unwrap();
        }
        assert!(
            workspace
                .connect(
                    &observed("PreToolUse", "review-recovery"),
                    observation(FIRST, "review-recovery", FIRST)
                )
                .unwrap()
        );
        let after = workspace.records();
        assert_eq!(&after[..before.len()], before.as_slice());
        assert!(store.load_pending(id).unwrap().is_none());
        assert_eq!(
            store
                .unresolved_submit_judgment(
                    head.order().get(),
                    &head.source().envelope_hash().to_string()
                )
                .unwrap(),
            execution_state != "pending"
        );
        if execution_state == "pending" {
            let current = after.last().unwrap();
            let fresh = observed("PreToolUse", "review-recovery");
            let new = BashAdmission::new(
                "1".repeat(64),
                "2".repeat(64),
                "3".repeat(64),
                fresh.bash_pre_tool().unwrap(),
                workspace.directory.clone(),
                workspace.directory.join("ody"),
                workspace.directory.join("product"),
                workspace.database.clone(),
                CYCLE,
                current.order().get(),
                current.source().envelope_hash().to_string(),
                BashAdmissionExecutionKind::FreshExecution,
                "SubmitJudgment",
                vec!["ody".into(), "judge".into()],
                vec!["ody".into(), "execute-protected".into()],
                BashStdinExpectation::new(Sha256Digest::of_payload(b"").to_string(), 0, 0).unwrap(),
            )
            .unwrap();
            let new_issue = store.issue(&new, &"e".repeat(64)).unwrap();
            assert!(!workspace.connect(&fresh, Value::Null).unwrap());
            assert_eq!(store.load_pending(new_issue.admission_id()).unwrap(), Some(new));
        }
    }
}
