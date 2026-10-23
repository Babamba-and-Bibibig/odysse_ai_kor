//! New incident-based checks. No earlier test fixtures or test helpers are used.
use super::*;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering};

const SESSION: &str = "case3-parent";
const ORIGINAL: &str = "case3-original";
const RECOVERED: &str = "case3-recovered";
static SERIAL: AtomicU64 = AtomicU64::new(0);

struct Incident {
    directory: PathBuf,
    database: PathBuf,
}
impl Incident {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "ody-case3-new-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        let directory = std::fs::canonicalize(directory).unwrap();
        std::fs::create_dir(directory.join("project")).unwrap();
        let cycle_directory = directory.join(".xavi/cycles/case3-cycle");
        std::fs::create_dir_all(&cycle_directory).unwrap();
        let database = cycle_directory.join("canonical.sqlite3");
        let store = ody_evidence_db::CanonicalEvidenceStoreFactory.create_new(&database).unwrap();
        let authority = RecoveryAuthority::new(
            directory.join("project").to_str().unwrap(),
            SESSION,
            "case3-root",
        )
        .unwrap();
        let control = ControlBoundaryService::new(CanonicalEvidenceService::new(store));
        let input = json!({"hook_event_name":"UserPromptSubmit","session_id":SESSION,"turn_id":ORIGINAL,"prompt":"작업_시작) keep the existing task and its outcomes"});
        let source = CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: "case3-request".into(),
                cycle_id: "case3-cycle".into(),
                source_ref: "actual-request".into(),
                stage: CanonicalStage::UserRequest,
                role: CanonicalRole::User,
                kind: CanonicalSourceKind::UserBoundary,
                captured_at: "2026-10-23T05:00:00Z".into(),
                runtime: RuntimeProvenance::new(
                    known("runtime_session_ref", SESSION).unwrap(),
                    known("runtime_turn_ref", ORIGINAL).unwrap(),
                    known("logical_agent_id", "xavi-user").unwrap(),
                    ProvenanceRef::NotApplicable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids: vec![],
            },
            serde_json::to_vec(&input).unwrap(),
        )
        .unwrap();
        control.append_request("case3-cycle", &source, &authority).unwrap();
        Self { directory, database }
    }
    fn with_root<T>(&self, action: impl FnOnce(&RootContext<'_>) -> T) -> T {
        let product = self.directory.join("project");
        action(&RootContext {
            cycle_id: "case3-cycle",
            bootstrap_root: self.directory.to_str().unwrap(),
            project_root: product.to_str().unwrap(),
            logical_id: "case3-root",
        })
    }
    fn rows(&self) -> Vec<StoredCanonicalSource> {
        open_evidence_read_only(&self.database).unwrap().read_cycle("case3-cycle").unwrap()
    }
    fn connect(&self, input: &CodexHookInput, host: Value) -> EntryResult<bool> {
        self.with_root(|root| {
            attach_with_reader(input, &self.database, root, |session, previous| {
                assert_eq!(session, SESSION);
                assert_eq!(previous, ORIGINAL);
                Ok(host)
            })
        })
    }
    fn user_input(&self, turn: &str) {
        let rows = self.rows();
        let raw=serde_json::to_vec(&json!({"hook_event_name":"UserPromptSubmit","session_id":SESSION,"turn_id":turn,"prompt":"현재 상태를 설명하고 진행해"})).unwrap();
        let hash = Sha256Digest::of_payload(&raw);
        let source = CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: format!("case3-cycle-codex-user-continuation-{hash}"),
                cycle_id: "case3-cycle".into(),
                source_ref: format!("user-{hash}"),
                stage: CanonicalStage::UserRequest,
                role: CanonicalRole::User,
                kind: CanonicalSourceKind::UserBoundary,
                captured_at: "2026-10-23T05:30:00Z".into(),
                runtime: RuntimeProvenance::new(
                    known("runtime_session_ref", SESSION).unwrap(),
                    known("runtime_turn_ref", turn).unwrap(),
                    known("logical_agent_id", "xavi-user").unwrap(),
                    ProvenanceRef::NotApplicable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids: vec![rows.last().unwrap().source().record_id().into()],
            },
            raw,
        )
        .unwrap();
        let control = open_control(&self.database).unwrap();
        let authority = control.recovery_authority("case3-cycle").unwrap();
        control.append_user_continuation("case3-cycle", &source, &authority).unwrap();
    }
}
impl Drop for Incident {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn hook(event: &str, turn: &str) -> CodexHookInput {
    let mut value = json!({"hook_event_name":event,"session_id":SESSION,"turn_id":turn});
    if event == "PreToolUse" {
        value["tool_name"] = json!("Bash");
        value["tool_use_id"] = json!(format!("read-{turn}"));
        value["tool_input"] = json!({"command":"pwd"});
    } else {
        value["stop_hook_active"] = json!(false);
        value["last_assistant_message"] = json!("Recovery is still unfinished");
    }
    CodexHookInput::parse(serde_json::to_vec(&value).unwrap()).unwrap()
}
fn host() -> Value {
    json!({"id":SESSION,"sessionId":SESSION,"parentThreadId":null,"source":"vscode","status":{"type":"active"},
        "turns":[{"id":ORIGINAL,"rootTurnId":ORIGINAL,"status":"interrupted","items":[{"type":"userMessage","id":"request"}]},
            {"id":RECOVERED,"rootTurnId":ORIGINAL,"status":"inProgress","items":[{"type":"agentMessage","id":"recovery-note"}]}]})
}

#[test]
fn case3_field_reconnects_without_user_prompt_and_preserves_prefix_and_next_action() {
    let case = Incident::new();
    let before = case.rows();
    let input = hook("PreToolUse", RECOVERED);
    let operation = NextOperationService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_read_only(&case.database).unwrap(),
    )
    .inspect("case3-cycle")
    .unwrap();
    assert_eq!(root_formal_turn_status_in_records(&input, &before), RootFormalTurnStatus::Casual);
    assert!(case.connect(&input, host()).unwrap());
    let after = case.rows();
    assert_eq!(&after[..before.len()], before.as_slice());
    assert_eq!(after.len(), before.len() + 1);
    let saved = after.last().unwrap();
    assert!(contract::record_is_exact(saved, &before));
    assert_eq!(saved.before_state(), saved.after_state());
    assert_eq!(saved.source().kind(), CanonicalSourceKind::RuntimeBoundary);
    assert_eq!(root_formal_turn_status_in_records(&input, &after), RootFormalTurnStatus::Current);
    let current = NextOperationService::new(
        ody_evidence_db::CanonicalEvidenceStoreFactory.open_read_only(&case.database).unwrap(),
    )
    .inspect("case3-cycle")
    .unwrap();
    assert_eq!(operation.operation(), current.operation());
    let control = open_control(&case.database).unwrap();
    let authority = control.recovery_authority("case3-cycle").unwrap();
    control.append_root_turn_recovery("case3-cycle", saved.source(), &authority).unwrap();
    assert_eq!(case.rows(), after, "exact canonical replay must not append a second recovery");
}

#[test]
fn case3_field_stop_recovers_then_retains_unfinished_work_guard() {
    let case = Incident::new();
    let stop = hook("Stop", RECOVERED);
    assert!(case.connect(&stop, host()).unwrap());
    case.with_root(|root| {
        let outcome = terminal::route_stop_boundary_with_outcome(
            &stop,
            &case.database,
            Some(root.cycle_id),
            Some(root),
        )
        .unwrap();
        assert!(outcome.release_authority().is_none());
        assert!(matches!(
            outcome.into_response().control_response(),
            CodexHookResponse::Block { .. }
        ));
    });
    assert_eq!(
        root_formal_turn_status_in_records(&hook("Stop", ORIGINAL), &case.rows()),
        RootFormalTurnStatus::Superseded
    );
}

#[test]
fn case3_field_repeated_recovery_and_already_connected_turn_need_no_new_user_input() {
    let case = Incident::new();
    let first = hook("PreToolUse", RECOVERED);
    assert!(case.connect(&first, host()).unwrap());
    let before = case.rows();
    case.with_root(|root| {
        assert!(
            !attach_with_reader(&first, &case.database, root, |_, _| panic!(
                "connected turn must not query host"
            ))
            .unwrap()
        )
    });
    assert_eq!(before, case.rows());
    let next = hook("PreToolUse", "case3-second-recovery");
    let mut second = host();
    second["turns"][1]["status"] = json!("interrupted");
    second["turns"].as_array_mut().unwrap().push(json!({"id":"case3-second-recovery","rootTurnId":ORIGINAL,"status":"inProgress","items":[]}));
    case.with_root(|root| {
        assert!(
            attach_with_reader(&next, &case.database, root, |_, previous| {
                assert_eq!(previous, RECOVERED);
                Ok(second)
            })
            .unwrap()
        )
    });
    assert_eq!(
        root_formal_turn_status_in_records(&first, &case.rows()),
        RootFormalTurnStatus::Superseded
    );
    assert_eq!(
        root_formal_turn_status_in_records(&next, &case.rows()),
        RootFormalTurnStatus::Current
    );
}

#[test]
fn case3_field_rejects_unproven_lineage_without_changing_any_saved_fact() {
    let mutations: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        ("other session", Box::new(|h| h["sessionId"] = json!("another"))),
        ("other thread", Box::new(|h| h["id"] = json!("another"))),
        ("child", Box::new(|h| h["parentThreadId"] = json!("parent"))),
        (
            "unknown parent",
            Box::new(|h| {
                h.as_object_mut().unwrap().remove("parentThreadId");
            }),
        ),
        ("subagent source", Box::new(|h| h["source"] = json!({"subAgent":{}}))),
        ("unrelated chain", Box::new(|h| h["turns"][1]["rootTurnId"] = json!("other-root"))),
        ("completed predecessor", Box::new(|h| h["turns"][0]["status"] = json!("completed"))),
        ("active predecessor", Box::new(|h| h["turns"][0]["status"] = json!("inProgress"))),
        (
            "real new user",
            Box::new(|h| h["turns"][1]["items"] = json!([{"type":"userMessage","id":"new-user"}])),
        ),
        ("stale target", Box::new(|h| h["turns"][1]["status"] = json!("completed"))),
        (
            "missing lineage",
            Box::new(|h| {
                h["turns"][1].as_object_mut().unwrap().remove("rootTurnId");
            }),
        ),
        (
            "duplicate turn",
            Box::new(|h| {
                let t = h["turns"][1].clone();
                h["turns"].as_array_mut().unwrap().push(t);
            }),
        ),
        ("unloaded host", Box::new(|h| h["status"]["type"] = json!("notLoaded"))),
        (
            "unloaded items",
            Box::new(|h| {
                h["turns"][1].as_object_mut().unwrap().remove("items");
            }),
        ),
        ("summary items", Box::new(|h| h["turns"][1]["itemsView"] = json!("summary"))),
        ("not loaded items", Box::new(|h| h["turns"][1]["itemsView"] = json!("notLoaded"))),
    ];
    for (label, mutate) in mutations {
        let case = Incident::new();
        let before = case.rows();
        let mut evidence = host();
        mutate(&mut evidence);
        assert!(case.connect(&hook("PreToolUse", RECOVERED), evidence).is_err(), "{label}");
        assert_eq!(case.rows(), before, "{label} changed canonical evidence");
    }
}

#[test]
fn case3_field_new_user_input_supersedes_old_recovery_and_is_not_requested_again() {
    let case = Incident::new();
    case.user_input("new-user-turn");
    let before = case.rows();
    case.with_root(|root| {
        assert!(
            !attach_with_reader(
                &hook("PreToolUse", "new-user-turn"),
                &case.database,
                root,
                |_, _| panic!("already linked input")
            )
            .unwrap()
        )
    });
    case.with_root(|root| {
        assert!(
            attach_with_reader(&hook("PreToolUse", RECOVERED), &case.database, root, |_, p| {
                assert_eq!(p, "new-user-turn");
                Ok(host())
            })
            .is_err()
        )
    });
    assert_eq!(case.rows(), before);
}

#[test]
fn case3_field_changed_head_and_host_error_never_authorize_or_reexecute() {
    let case = Incident::new();
    let before = case.rows();
    let input = hook("PreToolUse", RECOVERED);
    case.with_root(|root| {
        assert!(
            attach_with_reader(&input, &case.database, root, |_, _| Err("host read failed".into()))
                .is_err()
        )
    });
    assert_eq!(before, case.rows());
    case.with_root(|root| {
        assert!(
            attach_with_reader(&input, &case.database, root, |_, _| {
                case.user_input("newer-user");
                Ok(host())
            })
            .is_err()
        )
    });
    let after = case.rows();
    assert_eq!(after.len(), before.len() + 1);
    assert_eq!(after.last().unwrap().source().role(), CanonicalRole::User);
    assert_ne!(root_formal_turn_status_in_records(&input, &after), RootFormalTurnStatus::Current);
}

#[test]
fn case3_field_public_projection_keeps_lineage_and_excludes_message_bodies() {
    let mut original = host();
    original["turns"][0]["items"][0]["content"] = json!([{"text":"private task body"}]);
    let response = json!({"thread":original});
    let selected =
        ody_project_system::codex_app_server::root_turn_history(&response, SESSION, ORIGINAL)
            .unwrap();
    assert_eq!(selected["turns"][1]["rootTurnId"], ORIGINAL);
    assert_eq!(selected["turns"][0]["items"][0]["type"], "userMessage");
    assert!(!selected.to_string().contains("private task body"));
    assert!(
        ody_project_system::codex_app_server::root_turn_history(&response, "different", ORIGINAL)
            .is_err()
    );
    for view in ["summary", "notLoaded"] {
        let mut partial = response.clone();
        partial["thread"]["turns"][1]["itemsView"] = json!(view);
        assert!(
            ody_project_system::codex_app_server::root_turn_history(&partial, SESSION, ORIGINAL)
                .is_err()
        );
    }
    let mut full = response;
    full["thread"]["turns"][1]["itemsView"] = json!("full");
    let full =
        ody_project_system::codex_app_server::root_turn_history(&full, SESSION, ORIGINAL).unwrap();
    assert_eq!(full["turns"][1]["itemsView"], "full");
}

#[test]
fn case3_field_terminal_and_unrelated_hook_identities_do_not_gain_authority() {
    let final_state =
        CycleState::start().close_user_requested("actual user termination").unwrap().next_state();
    assert!(contract::stage(final_state).is_none());
    let case = Incident::new();
    let before = case.rows();
    for extra in [json!({"session_id":"different-session"}), json!({"agent_id":"child-agent"})] {
        let mut input: Value = serde_json::from_slice(hook("PreToolUse", RECOVERED).raw()).unwrap();
        for (key, value) in extra.as_object().unwrap() {
            input[key] = value.clone();
        }
        let input = CodexHookInput::parse(serde_json::to_vec(&input).unwrap()).unwrap();
        case.with_root(|root| {
            assert!(
                !attach_with_reader(&input, &case.database, root, |_, _| panic!(
                    "unrelated hook must not inspect the parent"
                ))
                .unwrap()
            )
        });
    }
    assert_eq!(before, case.rows());
}

#[test]
fn case3_field_user_receipt_captured_during_recovery_remains_connectable() {
    use ody_application::services::raw_evidence_write_service::RawEvidenceWriteService;
    use ody_domain::raw_evidence::RawEvidenceInput;
    use ody_evidence_db::development_trace::sqlite_raw_evidence_writer::SqliteRawEvidenceWriter;
    let case = Incident::new();
    let before = case.rows();
    let authority_id=before.iter().find(|r|matches!(r.action(),Some(PersistedCycleAction::Control(a)) if a.kind()==PersistedControlKind::CycleAuthority)).unwrap().source().record_id();
    let captured_root = contract::latest_root(&before).unwrap().source().record_id();
    let raw=json!({"hook_event_name":"UserPromptSubmit","session_id":SESSION,"turn_id":"user-during-recovery","prompt":"현재 결과를 확인하고 계속해"}).to_string();
    let hash = Sha256Digest::of_payload(raw.as_bytes()).to_string();
    case.with_root(|root| {
        assert!(attach_with_reader(&hook("PreToolUse",RECOVERED),&case.database,root,|_,_| {
            // A real prompt receipt arrives after the host snapshot and before the root commit.
            RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(case.directory.join(".xavi/development_trace.sqlite3")).unwrap()).record(&RawEvidenceInput {
                event_id:format!("case3-cycle-codex-user-continuation-receipt-{hash}"),cycle_id:root.cycle_id.into(),user_turn_id:Some("user-during-recovery".into()),
                kind:"UserContinuationReceipt".into(),role_name:"User".into(),summary:"actual prompt during recovery".into(),body:raw.clone(),
                metadata_json:json!({"producer":"codex_hook","source_kind":"user_continuation_receipt","input_hash":hash,"session_id":SESSION,"turn_id":"user-during-recovery",
                    "installation_id":"case3-installation","project_root":root.project_root,"repository_root":root.bootstrap_root,"root_logical_id":root.logical_id,
                    "capture_authority_source_id":authority_id,"captured_root_record_id":captured_root}).to_string(),received_at:"2026-10-23T05:30:00Z".into(),
            }).unwrap();
            Ok(host())
        }).unwrap());
        let connected=user_continuation::attach_pending(&case.database,root,"case3-installation",SESSION).unwrap().expect("the actual user must supersede the automatic recovery");
        assert_eq!(connected.raw(),raw.as_bytes());
        assert_eq!(root_formal_turn_status_in_records(&connected,&case.rows()),RootFormalTurnStatus::Current);
    });
    let after = case.rows();
    assert_eq!(&after[..before.len()], before.as_slice());
    assert_eq!(
        after.len(),
        before.len() + 2,
        "one host connection and one actual prompt, no execution"
    );
}

// This fixture is newly written for the original incident. Its only external input is
// a read-only canonical DB. All prospective actions stay in this validated memory store.
#[derive(Clone)]
struct OriginalPrefix(std::sync::Arc<std::sync::Mutex<Vec<StoredCanonicalSource>>>);
use ody_application::ports::canonical_evidence_store::{
    CanonicalCommitReceipt, CanonicalCycleHead, CanonicalEvidenceStore, CanonicalSourceCommit,
    CanonicalStoreResult, CommitDisposition,
};
impl CanonicalEvidenceStore for OriginalPrefix {
    fn commit(
        &self,
        command: &CanonicalSourceCommit,
    ) -> CanonicalStoreResult<CanonicalCommitReceipt> {
        let mut rows = self.0.lock().unwrap();
        if let Some(old) =
            rows.iter().find(|row| row.source().record_id() == command.source().record_id())
        {
            assert!(old.matches_commit(command));
            return Ok(CanonicalCommitReceipt::new(
                CommitDisposition::AlreadyPresent,
                old.order(),
                old.source().envelope_hash(),
                old.after_state(),
            ));
        }
        assert_eq!(command.expected_previous_order(), rows.len() as u64);
        let state = rows
            .iter()
            .try_fold(CycleState::start(), |state, row| row.validate_replay(state))
            .unwrap();
        let row = StoredCanonicalSource::new(
            std::num::NonZeroU64::new(rows.len() as u64 + 1).unwrap(),
            command.source().clone(),
            command.before_state(),
            command.after_state(),
            command.action().cloned(),
        );
        row.validate_replay(state).unwrap();
        row.validate_direct_lineage(&rows).unwrap();
        let receipt = CanonicalCommitReceipt::new(
            CommitDisposition::Appended,
            row.order(),
            row.source().envelope_hash(),
            row.after_state(),
        );
        rows.push(row);
        Ok(receipt)
    }
    fn read_cycle(&self, cycle: &str) -> CanonicalStoreResult<Vec<StoredCanonicalSource>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.source().cycle_id() == cycle)
            .cloned()
            .collect())
    }
    fn read_source(
        &self,
        cycle: &str,
        id: &str,
    ) -> CanonicalStoreResult<Option<StoredCanonicalSource>> {
        Ok(self.read_cycle(cycle)?.into_iter().find(|r| r.source().record_id() == id))
    }
    fn read_head(&self, cycle: &str) -> CanonicalStoreResult<Option<CanonicalCycleHead>> {
        Ok(self
            .read_cycle(cycle)?
            .last()
            .map(|r| CanonicalCycleHead::new(r.order(), r.after_state())))
    }
}

#[test]
#[ignore = "requires ODY_CASE3_ORIGINAL_DB pointing to the read-only incident canonical DB"]
fn case3_original_stage8_return_and_closed_cycle() {
    let path = PathBuf::from(
        std::env::var("ODY_CASE3_ORIGINAL_DB")
            .expect("provide original incident DB for this read-only test"),
    );
    let cycle = path.parent().unwrap().file_name().unwrap().to_str().unwrap();
    let original = open_evidence_read_only(&path).unwrap().read_cycle(cycle).unwrap();
    let prefix = original[..77].to_vec();
    let state = prefix
        .iter()
        .try_fold(CycleState::start(), |state, row| row.validate_replay(state))
        .unwrap();
    assert_eq!(state.attempt().unwrap().stage(), CanonicalStage::Verification);
    let view = DelegatedLifecycleService::project_snapshot(&prefix, state).unwrap();
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) = view else {
        panic!("incident order77 must contain the stored unjudged result")
    };
    let return_id = result.return_record_id().to_owned();
    let saved_return = prefix.iter().find(|r| r.source().record_id() == return_id).unwrap().clone();
    let authority = ControlBoundaryService::recovery_authority_from_snapshot(&prefix).unwrap();
    let previous = contract::latest_root(&prefix).unwrap();
    let session = authority.runtime_session_id();
    let turn = previous.source().runtime().runtime_turn_ref().value().unwrap();
    let new_turn = "case3-read-only-fixture-recovery";
    let runtime = RuntimeProvenance::new(
        known("runtime_session_ref", session).unwrap(),
        known("runtime_turn_ref", new_turn).unwrap(),
        known("logical_agent_id", authority.root_logical_agent_id()).unwrap(),
        ProvenanceRef::Unavailable,
        ProvenanceRef::NotApplicable,
    );
    let payload=serde_json::to_vec(&json!({"schema":contract::SCHEMA,"previous_root_record_id":previous.source().record_id(),
        "hook_input":json!({"hook_event_name":"PreToolUse","session_id":session,"turn_id":new_turn,"tool_name":"Bash","tool_use_id":"read-current-state","tool_input":{"command":"pwd"}}).to_string(),
        "host":{"id":session,"sessionId":session,"parentThreadId":null,"source":"vscode","status":{"type":"active"},"turns":[
            {"id":turn,"rootTurnId":turn,"status":"interrupted","items":[{"type":"userMessage"}]},
            {"id":new_turn,"rootTurnId":turn,"status":"inProgress","items":[]}]}})).unwrap();
    let hash = Sha256Digest::of_payload(&payload);
    let recovery = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: format!("{cycle}-codex-root-turn-recovery-{hash}"),
            cycle_id: cycle.into(),
            source_ref: format!("incident-recovery-{hash}"),
            stage: CanonicalStage::Verification,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::RuntimeBoundary,
            captured_at: "2026-10-23T05:31:29Z".into(),
            runtime: runtime.clone(),
            related_source_record_ids: vec![prefix.last().unwrap().source().record_id().into()],
        },
        payload,
    )
    .unwrap();
    let store = OriginalPrefix(std::sync::Arc::new(std::sync::Mutex::new(prefix.clone())));
    ControlBoundaryService::new(CanonicalEvidenceService::new(store.clone()))
        .append_root_turn_recovery(cycle, &recovery, &authority)
        .unwrap();
    let after = store.read_cycle(cycle).unwrap();
    let current = NextOperationService::new(store.clone()).inspect(cycle).unwrap();
    assert_eq!(
        current.operation(),
        Some(ody_application::services::next_operation_service::NextOperation::SubmitJudgment)
    );
    let judgment=CanonicalSourceEnvelope::new(CanonicalSourceInput {
        record_id:"case3-reviewed-original-failure".into(),cycle_id:cycle.into(),source_ref:"new-root-review-of-existing-fail".into(),stage:CanonicalStage::Verification,
        role:CanonicalRole::Orchestra,kind:CanonicalSourceKind::OrchestraJudgment,captured_at:"2026-10-23T05:32:00Z".into(),runtime,
        related_source_record_ids:vec![return_id.clone(),recovery.record_id().into()],
    },b"Review the stored 1 PASS / 1 FAIL / 16 UNRUN; request the approved correction without rerunning tests.".to_vec()).unwrap();
    let reviewed = DelegatedLifecycleService::new(store.clone())
        .judge_result(
            state,
            after.len() as u64,
            judgment,
            JudgmentKind::VerificationCorrectionRequired,
            "existing failure needs correction",
            ody_domain::canonical_cycle::NextDecision::Enter(CanonicalStage::Correction),
        )
        .unwrap();
    assert_eq!(
        reviewed.transition().next_state().attempt().unwrap().stage(),
        CanonicalStage::Correction
    );
    let final_rows = store.read_cycle(cycle).unwrap();
    assert_eq!(&final_rows[..77], prefix.as_slice());
    assert_eq!(store.read_source(cycle, &return_id).unwrap().unwrap(), saved_return);
    assert_eq!(final_rows.len(), 79, "only root continuity and its explicit review may be added");

    // Reorder only prospective receipt timing: the same original return arrives after
    // root continuity. Its bytes, worker identity, action and direct parent stay exact.
    let pending_prefix = original[..76].to_vec();
    let pending =
        OriginalPrefix(std::sync::Arc::new(std::sync::Mutex::new(pending_prefix.clone())));
    let pending_recovery = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: recovery.record_id().into(),
            cycle_id: cycle.into(),
            source_ref: recovery.source_ref().into(),
            stage: CanonicalStage::Verification,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::RuntimeBoundary,
            captured_at: recovery.captured_at().into(),
            runtime: recovery.runtime().clone(),
            related_source_record_ids: vec![
                pending_prefix.last().unwrap().source().record_id().into(),
            ],
        },
        recovery.payload().to_vec(),
    )
    .unwrap();
    ControlBoundaryService::new(CanonicalEvidenceService::new(pending.clone()))
        .append_root_turn_recovery(cycle, &pending_recovery, &authority)
        .unwrap();
    let mut late_rows = pending.read_cycle(cycle).unwrap();
    let late = StoredCanonicalSource::new(
        std::num::NonZeroU64::new(78).unwrap(),
        saved_return.source().clone(),
        saved_return.before_state(),
        saved_return.after_state(),
        saved_return.action().cloned(),
    );
    assert_eq!(late.validate_replay(state).unwrap(), state);
    late.validate_direct_lineage(&late_rows).unwrap();
    late_rows.push(late);
    let late_view = DelegatedLifecycleService::project_snapshot(&late_rows, state).unwrap();
    assert!(matches!(late_view, DurableDelegatedLifecycleView::ResultReceivedUnjudged(result)
        if result.return_record_id() == return_id));
    assert_eq!(&late_rows[..76], pending_prefix.as_slice());
    let closed = OriginalPrefix(std::sync::Arc::new(std::sync::Mutex::new(original.clone())));
    assert!(
        ControlBoundaryService::new(CanonicalEvidenceService::new(closed.clone()))
            .append_root_turn_recovery(cycle, &recovery, &authority)
            .is_err()
    );
    assert_eq!(
        closed.read_cycle(cycle).unwrap(),
        original,
        "the real closed cycle cannot be resumed"
    );
}
