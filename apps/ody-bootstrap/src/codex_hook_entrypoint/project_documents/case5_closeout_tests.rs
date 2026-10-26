//! Independent Case5 inputs: real canonical/raw producers and isolated document files.
use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const SESSION: &str = "9c550001-0000-4000-8000-000000000001";
const OTHER_SESSION: &str = "9c550001-0000-4000-8000-000000000002";
const CYCLE: &str = "case5-closeout-current-contract";
static SERIAL: AtomicU64 = AtomicU64::new(0);

struct Case5Workspace {
    directory: PathBuf,
    project: PathBuf,
    database: PathBuf,
    installation: String,
}

impl Drop for Case5Workspace {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.directory).expect("remove only this test's isolated workspace");
    }
}

impl Case5Workspace {
    fn new() -> EntryResult<Self> {
        let directory = std::env::temp_dir().canonicalize()?.join(format!(
            "ody-case5-closeout-{}-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
            SERIAL.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&directory)?;
        fs::create_dir(directory.join(".xavi"))?;
        let project = directory.join("project");
        fs::create_dir_all(project.join("doc"))?;
        for name in PROJECT_DOCUMENT_FILES {
            fs::write(
                project.join("doc").join(name),
                format!("# {name}\nInitial product record.\n"),
            )?;
        }
        // Installation trust is exercised with a small inert payload; it is never executed.
        let executable = directory.join("fixture-payload");
        fs::write(&executable, b"#!/bin/sh\nexit 0\n")?;
        let installation =
            Sha256Digest::of_payload(directory.as_os_str().as_encoded_bytes()).to_string();
        let manager = ProjectCodexHookManager::new(&directory)?;
        let plan = manager.setup_plan(&executable, &installation)?;
        manager.setup(&ProjectHookSetupInput {
            source_executable: executable,
            installation_id: installation.clone(),
            candidate_sha256: plan.candidate_sha256,
            legacy_repair_database_path: None,
            legacy_repair_cycle_id: None,
        })?;
        manager.bind_initial_cycle(&installation, CYCLE, |cycle| {
            prepare_empty_cycle(&directory, cycle)
        })?;
        let database = directory.join(".xavi/cycles").join(CYCLE).join("canonical.sqlite3");
        let workspace = Self { directory, project, database, installation };
        let initial = workspace.prompt(
            SESSION,
            "initial-request",
            &format!("{FORMAL_CYCLE_START_MARKER} inspect the product specification"),
        )?;
        let source = CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: "case5-original-request".into(),
                cycle_id: CYCLE.into(),
                source_ref: "case5:actual-initial-request".into(),
                stage: CanonicalStage::UserRequest,
                role: CanonicalRole::User,
                kind: CanonicalSourceKind::UserBoundary,
                captured_at: "2026-10-25T00:00:00Z".into(),
                runtime: RuntimeProvenance::new(
                    known("session", SESSION)?,
                    known("turn", "initial-request")?,
                    known("logical", "xavi-user")?,
                    ProvenanceRef::NotApplicable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids: vec![],
            },
            initial.raw().to_vec(),
        )?;
        let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
            ody_evidence_db::CanonicalEvidenceStoreFactory.open_existing(&workspace.database)?,
        ));
        let authority =
            RecoveryAuthority::new(workspace.project.to_str().unwrap(), SESSION, "orchestra")?;
        let receipt = control.append_request(CYCLE, &source, &authority)?;
        persist_first_admission(&FirstAdmissionCompositionInput {
            bootstrap_root: workspace.directory.to_str().unwrap(),
            project_root: workspace.project.to_str().unwrap(),
            canonical_database: &workspace.database,
            root_logical_agent_id: "orchestra",
            logical_cycle_id: CYCLE,
            prompt: initial.user_prompt().unwrap().prompt(),
            source: &source,
            receipt,
        })?;
        let observation = json!({
            "hook_event_name":"PostToolUse", "session_id":SESSION,
            "turn_id":"initial-request", "cwd":workspace.project,
            "tool_name":"Bash", "tool_use_id":"case5-product-read",
            "tool_input":{"command":"cat doc/00_base_code_structrue.md"},
            "tool_response":{"exit_code":0,"stdout":"Initial product record."},
        });
        RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(
            workspace.directory.join(".xavi/development_trace.sqlite3"),
        )?)
        .record(&RawEvidenceInput {
            event_id: "case5-successful-product-read".into(),
            cycle_id: CYCLE.into(),
            user_turn_id: Some("initial-request".into()),
            kind: "PostToolUse".into(),
            role_name: "Orchestra".into(),
            summary: "successful specification read".into(),
            body: observation.to_string(),
            metadata_json: json!({"authority_source_id":source.record_id()}).to_string(),
            received_at: "2026-10-25T00:00:01Z".into(),
        })?;
        Ok(workspace)
    }

    fn root(&self) -> RootContext<'_> {
        RootContext {
            bootstrap_root: self.directory.to_str().unwrap(),
            project_root: self.project.to_str().unwrap(),
            cycle_id: CYCLE,
            logical_id: "orchestra",
        }
    }

    fn prompt(&self, session: &str, turn: &str, text: &str) -> EntryResult<CodexHookInput> {
        Ok(CodexHookInput::parse(
            json!({
                "hook_event_name":"UserPromptSubmit", "session_id":session,
                "turn_id":turn, "cwd":self.directory, "prompt":text,
            })
            .to_string()
            .into_bytes(),
        )?)
    }

    fn context(&self) -> EntryResult<ResolvedProjectHookContext> {
        Ok(ProjectCodexHookManager::new(&self.directory)?
            .resolve_installed_context(&self.installation)?)
    }

    fn begin(&self) -> EntryResult<(CodexHookInput, Value)> {
        let input = self.prompt(SESSION, "first-end", FORMAL_CYCLE_END_MARKER)?;
        let context = self.context()?;
        assert!(
            prepare(
                &self.root(),
                context.snapshot().records(),
                &input,
                "user",
                "user requested termination"
            )?
            .is_some()
        );
        let pending = pending(&self.root(), context.snapshot().records(), &input)?.unwrap();
        Ok((input, pending))
    }

    fn supplement(&self, text: &str) -> EntryResult<Value> {
        let input = self.prompt(SESSION, "supplement", text)?;
        let context = self.context()?;
        assert!(
            continue_on_prompt_in_snapshot(
                &self.root(),
                &context,
                &input,
                &self.installation,
                context.snapshot()
            )?
            .is_some()
        );
        Ok(pending(&self.root(), context.snapshot().records(), &input)?.unwrap())
    }

    fn repeat_end(&self, session: &str) -> EntryResult<Value> {
        let input = self.prompt(session, "repeat-end", FORMAL_CYCLE_END_MARKER)?;
        let context = self.context()?;
        prepare(
            &self.root(),
            context.snapshot().records(),
            &input,
            "user",
            "user requested termination",
        )?;
        Ok(pending(&self.root(), context.snapshot().records(), &input)?.unwrap())
    }

    fn update_recent(&self) -> EntryResult<()> {
        fs::write(
            self.project.join("doc/02_recent_changes.md"),
            "# Final work\nSpecification read; implementation and verification remain unrun.\n",
        )?;
        Ok(())
    }

    fn review(&self, pending: &Value) -> EntryResult<Value> {
        let entries = PROJECT_DOCUMENT_FILES.iter().map(|name| json!({
            "path":name,
            "disposition":if *name == "02_recent_changes.md" { "updated" } else { "unchanged" },
            "reason":if *name == "02_recent_changes.md" { "Recorded the actual completed reading and unrun work." } else { "This investigation did not change this document's subject." },
        })).collect::<Vec<_>>();
        let requests = requests::sources(&self.root(), pending)?.iter().map(|source| json!({
            "source_id":source["source_id"], "disposition":"after_closeout",
            "reason":"Retain this actual supplemental question for an answer after termination.",
        })).collect::<Vec<_>>();
        Ok(
            json!({"summary":"Read the specification; no implementation or verification ran.", "documents":entries,"requests":requests}),
        )
    }

    fn finish_and_summary(&self, pending: &Value) -> EntryResult<String> {
        let result = finish(&self.root(), pending, self.review(pending)?)?;
        assert_eq!(result["status"], "complete");
        let delivery = delivery_result(&self.root(), &self.database, pending, result)?;
        Ok(delivery["final_user_summary_json"].as_str().unwrap().to_owned())
    }

    fn stop(&self, session: &str, turn: &str, summary: &str) -> EntryResult<CodexHookInput> {
        Ok(CodexHookInput::parse(
            json!({
                "hook_event_name":"Stop", "session_id":session, "turn_id":turn,
                "cwd":self.directory, "stop_hook_active":false,
                "last_assistant_message":summary,
            })
            .to_string()
            .into_bytes(),
        )?)
    }

    fn late_observation(&self) -> EntryResult<()> {
        let input = self.prompt(
            SESSION,
            "initial-request",
            "An additional observation arrived during document review.",
        )?;
        let context = self.context()?;
        let source = CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: format!(
                    "{CYCLE}-codex-user-continuation-{}",
                    Sha256Digest::of_payload(input.raw())
                ),
                cycle_id: CYCLE.into(),
                source_ref: "case5:late-user-observation".into(),
                stage: CanonicalStage::UserRequest,
                role: CanonicalRole::User,
                kind: CanonicalSourceKind::UserBoundary,
                captured_at: "2026-10-25T00:00:05Z".into(),
                runtime: RuntimeProvenance::new(
                    known("session", SESSION)?,
                    known("turn", "initial-request")?,
                    known("logical", "xavi-user")?,
                    ProvenanceRef::NotApplicable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids: vec![
                    context.snapshot().records().last().unwrap().source().record_id().to_owned(),
                ],
            },
            input.raw().to_vec(),
        )?;
        ControlBoundaryService::new(CanonicalEvidenceService::new(
            ody_evidence_db::CanonicalEvidenceStoreFactory.open_existing(&self.database)?,
        ))
        .append_user_continuation(
            CYCLE,
            &source,
            &RecoveryAuthority::new(self.project.to_str().unwrap(), SESSION, "orchestra")?,
        )?;
        Ok(())
    }

    fn assert_single_terminal(&self) -> EntryResult<()> {
        use ody_application::ports::project_history_store::ProjectHistoryReader;
        use ody_domain::project_history::LifecycleEventKindV1;
        let context = self.context()?;
        assert!(context.cycle_state().is_terminal());
        assert_eq!(
            context
                .snapshot()
                .records()
                .iter()
                .filter(|r| r.source().kind() == CanonicalSourceKind::FinalClose)
                .count(),
            1
        );
        let history = ody_evidence_db::ProjectHistoryStoreFactory
            .open_read_only(&self.directory.join(".xavi/bootstrap_history.sqlite3"))?;
        let ids = history.read_project_ids()?;
        let lifecycle = history.read_lifecycle(&ids[0])?;
        assert_eq!(
            lifecycle
                .events()
                .iter()
                .filter(|e| e.kind() == LifecycleEventKindV1::LogicalCycleTerminalPrepared)
                .count(),
            1
        );
        assert_eq!(
            lifecycle
                .events()
                .iter()
                .filter(|e| e.kind() == LifecycleEventKindV1::LogicalCycleTerminalBound)
                .count(),
            1
        );
        Ok(())
    }
}

#[test]
fn case5_closeout_same_session_repeat_preserves_original_document_change() -> EntryResult<()> {
    let workspace = Case5Workspace::new()?;
    let (original, baseline) = workspace.begin()?;
    workspace.supplement("Please retain the unfinished verification results.")?;
    fs::write(
        workspace.project.join("doc/02_recent_changes.md"),
        "# Final work\nInvestigation done; verification was not run.\n",
    )?;
    let repeated = workspace.repeat_end(SESSION)?;
    assert_eq!(
        repeated["documents"], baseline["documents"],
        "another End must not require another artificial document edit"
    );
    assert_eq!(repeated["trigger"].as_str().unwrap().as_bytes(), original.raw());
    assert!(repeated["supersedes"].as_str().is_some());
    Ok(())
}

#[test]
fn case5_closeout_new_session_end_preserves_requests_for_later_delivery() -> EntryResult<()> {
    let workspace = Case5Workspace::new()?;
    workspace.begin()?;
    let prior = workspace.supplement("After closeout, explain the unresolved input issue.")?;
    let repeated = workspace.repeat_end(OTHER_SESSION)?;
    let sources = requests::sources(&workspace.root(), &repeated)?;
    assert!(sources.iter().any(|source| source["prompt"] == "After closeout, explain the unresolved input issue."), "the next session's End must retain the earlier independent request");
    assert_eq!(repeated["supersedes"], prior["id"]);
    let trigger = CodexHookInput::parse(repeated["trigger"].as_str().unwrap().as_bytes())?;
    assert_eq!(trigger.runtime_session_id(), OTHER_SESSION);
    Ok(())
}

#[test]
fn case5_closeout_supplement_already_preserves_baseline_and_scope() -> EntryResult<()> {
    let workspace = Case5Workspace::new()?;
    let (_, baseline) = workspace.begin()?;
    fs::write(
        workspace.project.join("doc/02_recent_changes.md"),
        "# Work\nFinished reading the specification.\n",
    )?;
    let continued = workspace.supplement("Which work remains?")?;
    assert_eq!(continued["documents"], baseline["documents"]);
    assert_eq!(continued["trigger"], baseline["trigger"]);
    assert_eq!(continued["supersedes"], baseline["id"]);
    let outsider = workspace.prompt(OTHER_SESSION, "unapproved", "Continue")?;
    let context = workspace.context()?;
    let reply = continue_on_prompt_in_snapshot(
        &workspace.root(),
        &context,
        &outsider,
        &workspace.installation,
        context.snapshot(),
    )?
    .unwrap();
    assert!(
        matches!(reply, CodexHookResponse::AddUserPromptContext { context } if context.contains(FORMAL_CYCLE_END_MARKER))
    );
    assert!(pending(&workspace.root(), context.snapshot().records(), &outsider)?.is_none());
    assert_eq!(context.cycle_state(), CycleState::start());
    Ok(())
}

#[test]
fn case5_closeout_same_session_finishes_once_and_delivers_retained_request() -> EntryResult<()> {
    let workspace = Case5Workspace::new()?;
    let (original, _) = workspace.begin()?;
    workspace.supplement("Explain the remaining issue after closing this cycle.")?;
    workspace.update_recent()?;
    let closing = workspace.repeat_end(SESSION)?;
    let summary = workspace.finish_and_summary(&closing)?;
    assert!(
        !workspace.context()?.cycle_state().is_terminal(),
        "document completion must not terminate the cycle"
    );
    let old_stop = workspace.stop(SESSION, "first-end", &summary)?;
    assert!(resume_stop(&workspace.context()?, &workspace.root(), &old_stop)?.is_none());
    let stop = workspace.stop(SESSION, "repeat-end", &summary)?;
    let context = workspace.context()?;
    let outcome = resume_stop(&context, &workspace.root(), &stop)?.unwrap();
    assert!(outcome.release_authority().is_some(), "{:?}", outcome.into_response());
    workspace.assert_single_terminal()?;
    let final_records = workspace.context()?;
    let terminal = final_records.snapshot().records().last().unwrap();
    let proof = UserTerminationEvidenceV1::decode(terminal.source().payload())?;
    assert_eq!(proof.exact_user_request(), original.raw());
    let repeated = terminal::route_stop_boundary_with_outcome(
        &stop,
        &workspace.database,
        Some(CYCLE),
        Some(&workspace.root()),
    )?;
    assert!(repeated.release_authority().is_some());
    workspace.assert_single_terminal()?;
    let manager = ProjectCodexHookManager::new(&workspace.directory)?;
    release_terminal_cycle_after_stop(
        &manager,
        &workspace.installation,
        &context,
        &stop,
        &workspace.root(),
        repeated.release_authority(),
    )?;
    assert_eq!(
        manager.resolve_installed_association(&workspace.installation)?,
        ProjectHookAssociation::Unbound
    );
    let response =
        after_release(&workspace.root(), &workspace.database, &stop, repeated.into_response())?;
    let CodexHookResponse::Block { reason } = response.control_response() else {
        panic!("missing follow-up delivery")
    };
    assert!(reason.contains("Explain the remaining issue after closing this cycle."));
    context_delivery::acknowledge_context(&workspace.root(), reason)?;
    let again =
        after_release(&workspace.root(), &workspace.database, &stop, CodexHookResponse::Continue)?;
    assert!(matches!(again.control_response(), CodexHookResponse::Continue));
    Ok(())
}

#[test]
fn case5_closeout_cross_session_finishes_with_new_actual_authorization() -> EntryResult<()> {
    let workspace = Case5Workspace::new()?;
    workspace.begin()?;
    workspace.supplement("Keep the previous question for the next response.")?;
    workspace.update_recent()?;
    let closing = workspace.repeat_end(OTHER_SESSION)?;
    let summary = workspace.finish_and_summary(&closing)?;
    let stop = workspace.stop(OTHER_SESSION, "repeat-end", &summary)?;
    let outcome = resume_stop(&workspace.context()?, &workspace.root(), &stop)?.unwrap();
    assert!(outcome.release_authority().is_some(), "{:?}", outcome.into_response());
    workspace.assert_single_terminal()?;
    let context = workspace.context()?;
    let proof = UserTerminationEvidenceV1::decode(
        context.snapshot().records().last().unwrap().source().payload(),
    )?;
    let request = CodexHookInput::parse(proof.exact_user_request())?;
    assert_eq!(request.runtime_session_id(), OTHER_SESSION);
    assert!(
        requests::sources(&workspace.root(), &closing)?.iter().any(|v| v["session"] == SESSION)
    );
    Ok(())
}

#[test]
fn case5_closeout_old_replay_cannot_steal_new_owner_or_duplicate_receipts() -> EntryResult<()> {
    let workspace = Case5Workspace::new()?;
    let (original, baseline) = workspace.begin()?;
    let current = workspace.supplement("Retain the actual incomplete work.")?;
    let context = workspace.context()?;
    let rows_before = RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(
        workspace.directory.join(".xavi/development_trace.sqlite3"),
    )?)
    .list_cycle(CYCLE)?
    .len();
    for _ in 0..2 {
        prepare(
            &workspace.root(),
            context.snapshot().records(),
            &original,
            "user",
            "user requested termination",
        )?;
    }
    let rows_after = RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(
        workspace.directory.join(".xavi/development_trace.sqlite3"),
    )?)
    .list_cycle(CYCLE)?
    .len();
    assert_eq!(rows_after, rows_before);
    assert!(pending(&workspace.root(), context.snapshot().records(), &original)?.is_none());
    assert_eq!(
        latest_pending(&workspace.root(), context.snapshot().records())?.unwrap()["id"],
        current["id"]
    );
    assert_eq!(current["documents"], baseline["documents"]);
    Ok(())
}

#[test]
fn case5_closeout_late_head_and_changed_documents_require_fresh_completion() -> EntryResult<()> {
    let workspace = Case5Workspace::new()?;
    let (_, first) = workspace.begin()?;
    workspace.update_recent()?;
    let summary = workspace.finish_and_summary(&first)?;
    let before = workspace.context()?;
    let stop = workspace.stop(SESSION, "first-end", &summary)?;
    workspace.late_observation()?;
    let blocked = resume_stop(&before, &workspace.root(), &stop)?.unwrap();
    assert!(blocked.release_authority().is_none());
    assert!(matches!(blocked.into_response().control_response(), CodexHookResponse::Block { .. }));
    let current = workspace.context()?;
    let renewed = pending(&workspace.root(), current.snapshot().records(), &stop)?.unwrap();
    assert_ne!(renewed["head"], first["head"]);
    assert_eq!(renewed["documents"], first["documents"]);
    workspace.finish_and_summary(&renewed)?;
    fs::write(
        workspace.project.join("doc/02_recent_changes.md"),
        "# Final work\nAn additional actual result was recorded after confirmation.\n",
    )?;
    let blocked = resume_stop(&current, &workspace.root(), &stop)?.unwrap();
    assert!(blocked.release_authority().is_none());
    assert!(!workspace.context()?.cycle_state().is_terminal());
    workspace.finish_and_summary(&renewed)?;
    let closed = resume_stop(&workspace.context()?, &workspace.root(), &stop)?.unwrap();
    assert!(closed.release_authority().is_some(), "{:?}", closed.into_response());
    workspace.assert_single_terminal()?;
    Ok(())
}

#[test]
fn case5_closeout_end_route_uses_selected_snapshot_and_rejects_wrong_cycle() -> EntryResult<()> {
    let workspace = Case5Workspace::new()?;
    let manager = ProjectCodexHookManager::new(&workspace.directory)?;
    let mut reads = HookReadPhase::default();
    let selected = reads.context_for_cycle(&workspace.directory, &workspace.installation, CYCLE)?;
    let input = workspace.prompt(SESSION, "end-route", FORMAL_CYCLE_END_MARKER)?;
    let reply = termination::route_cycle_end_request(
        &manager,
        &workspace.directory,
        &workspace.project,
        &workspace.installation,
        &ProjectHookAssociation::Bound(CYCLE.into()),
        &input,
        &mut reads,
    )?;
    assert!(matches!(reply, CodexHookResponse::AddUserPromptContext { .. }));
    let after = reads.snapshot(&workspace.database, CYCLE)?;
    assert!(std::sync::Arc::ptr_eq(&selected.shared_snapshot(), &after));
    assert!(
        termination::route_cycle_end_request(
            &manager,
            &workspace.directory,
            &workspace.project,
            &workspace.installation,
            &ProjectHookAssociation::Bound("different-cycle".into()),
            &input,
            &mut reads
        )
        .is_err()
    );
    let current = manager.resolve_current_installed_context()?;
    assert_eq!(
        current.snapshot().records().last().unwrap().source().envelope_hash(),
        selected.snapshot().records().last().unwrap().source().envelope_hash()
    );
    fs::write(workspace.directory.join(".codex/hooks.json"), "{}")?;
    assert!(manager.resolve_current_installed_context().is_err());
    assert!(manager.resolve_installed_context(&workspace.installation).is_err());
    Ok(())
}

#[test]
fn case5_closeout_actual_end_preserves_baseline_when_prior_kind_changes() -> EntryResult<()> {
    for prior_kind in ["normal", "failed"] {
        let workspace = Case5Workspace::new()?;
        let context = workspace.context()?;
        // Exercise the document boundary after its caller has selected a closeout kind.
        // This does not assert a completed normal cycle or fabricate a failure judgment.
        let initial_stop =
            workspace.stop(SESSION, "initial-request", "Document review is pending.")?;
        prepare(
            &workspace.root(),
            context.snapshot().records(),
            &initial_stop,
            prior_kind,
            "prior closeout needs document review",
        )?;
        let prior =
            pending(&workspace.root(), context.snapshot().records(), &initial_stop)?.unwrap();
        workspace.update_recent()?;
        let closing = workspace.repeat_end(SESSION)?;
        assert_eq!(closing["kind"], "user");
        assert_eq!(closing["documents"], prior["documents"]);
        assert_eq!(closing["supersedes"], prior["id"]);
        let trigger = CodexHookInput::parse(closing["trigger"].as_str().unwrap().as_bytes())?;
        assert_eq!(trigger.user_prompt().unwrap().prompt(), FORMAL_CYCLE_END_MARKER);
        let summary = workspace.finish_and_summary(&closing)?;
        let stop = workspace.stop(SESSION, "repeat-end", &summary)?;
        let closed = resume_stop(&workspace.context()?, &workspace.root(), &stop)?.unwrap();
        assert!(closed.release_authority().is_some(), "{:?}", closed.into_response());
        workspace.assert_single_terminal()?;
    }
    Ok(())
}

#[test]
fn case5_closeout_end_without_project_documents_still_requires_actual_stop() -> EntryResult<()> {
    let workspace = Case5Workspace::new()?;
    fs::remove_dir_all(workspace.project.join("doc"))?;
    let manager = ProjectCodexHookManager::new(&workspace.directory)?;
    let mut reads = HookReadPhase::default();
    let input = workspace.prompt(SESSION, "direct-end", FORMAL_CYCLE_END_MARKER)?;
    termination::route_cycle_end_request(
        &manager,
        &workspace.directory,
        &workspace.project,
        &workspace.installation,
        &ProjectHookAssociation::Bound(CYCLE.into()),
        &input,
        &mut reads,
    )?;
    let context = workspace.context()?;
    let records = context.snapshot().records();
    assert_eq!(
        records
            .iter()
            .filter(|record| record.source().kind() == CanonicalSourceKind::FinalClose)
            .count(),
        1
    );
    let proof = UserTerminationEvidenceV1::decode(records.last().unwrap().source().payload())?;
    assert_eq!(proof.exact_user_request(), input.raw());
    assert_eq!(
        manager.resolve_installed_association(&workspace.installation)?,
        ProjectHookAssociation::Bound(CYCLE.into())
    );
    let stop = workspace.stop(SESSION, "direct-end", proof.user_summary_input())?;
    let outcome = terminal::route_stop_boundary_with_outcome(
        &stop,
        &workspace.database,
        Some(CYCLE),
        Some(&workspace.root()),
    )?;
    assert!(outcome.release_authority().is_some(), "{:?}", outcome.into_response());
    workspace.assert_single_terminal()?;
    release_terminal_cycle_after_stop(
        &manager,
        &workspace.installation,
        &context,
        &stop,
        &workspace.root(),
        outcome.release_authority(),
    )?;
    assert_eq!(
        manager.resolve_installed_association(&workspace.installation)?,
        ProjectHookAssociation::Unbound
    );
    Ok(())
}

#[test]
fn case5_closeout_review_end_replay_after_finish_keeps_stop_boundary() -> EntryResult<()> {
    for (session, repeated) in [(SESSION, false), (SESSION, true), (OTHER_SESSION, true)] {
        let workspace = Case5Workspace::new()?;
        let (original_end, initial) = workspace.begin()?;
        let (replayed, closing) = if repeated {
            workspace.supplement("Preserve this question until the actual cycle termination.")?;
            let closing = workspace.repeat_end(session)?;
            (workspace.prompt(session, "repeat-end", FORMAL_CYCLE_END_MARKER)?, closing)
        } else {
            (workspace.prompt(session, "first-end", FORMAL_CYCLE_END_MARKER)?, initial)
        };
        workspace.update_recent()?;
        let summary = workspace.finish_and_summary(&closing)?;
        let manager = ProjectCodexHookManager::new(&workspace.directory)?;
        let before = workspace.context()?;
        termination::route_cycle_end_request(
            &manager,
            &workspace.directory,
            &workspace.project,
            &workspace.installation,
            &ProjectHookAssociation::Bound(CYCLE.into()),
            &replayed,
            &mut HookReadPhase::default(),
        )?;
        let after = workspace.context()?;
        assert!(
            !after.cycle_state().is_terminal(),
            "completed documents must await Stop even when End is replayed: session={session}, repeated={repeated}"
        );
        assert_eq!(after.snapshot().records().len(), before.snapshot().records().len());
        let retained = pending(&workspace.root(), after.snapshot().records(), &replayed)?.unwrap();
        assert_eq!(retained["id"], closing["id"]);
        assert!(completed(&workspace.root(), &retained)?);
        let stop = workspace.stop(session, replayed.runtime_turn_id().unwrap(), &summary)?;
        let outcome = resume_stop(&after, &workspace.root(), &stop)?.unwrap();
        assert!(outcome.release_authority().is_some(), "{:?}", outcome.into_response());
        workspace.assert_single_terminal()?;
        let terminal = workspace.context()?;
        let proof = UserTerminationEvidenceV1::decode(
            terminal.snapshot().records().last().unwrap().source().payload(),
        )?;
        let expected = if session == SESSION { original_end.raw() } else { replayed.raw() };
        assert_eq!(proof.exact_user_request(), expected);
        release_terminal_cycle_after_stop(
            &manager,
            &workspace.installation,
            &terminal,
            &stop,
            &workspace.root(),
            outcome.release_authority(),
        )?;
        assert_eq!(
            manager.resolve_installed_association(&workspace.installation)?,
            ProjectHookAssociation::Unbound
        );
    }
    Ok(())
}

#[test]
fn case5_closeout_review_completed_other_kinds_return_to_original_caller() -> EntryResult<()> {
    for kind in ["normal", "failed"] {
        let workspace = Case5Workspace::new()?;
        let context = workspace.context()?;
        let trigger = workspace.stop(SESSION, "initial-request", "Review the final documents.")?;
        prepare(
            &workspace.root(),
            context.snapshot().records(),
            &trigger,
            kind,
            "document boundary review",
        )?;
        let receipt = pending(&workspace.root(), context.snapshot().records(), &trigger)?.unwrap();
        workspace.update_recent()?;
        assert_eq!(
            finish(&workspace.root(), &receipt, workspace.review(&receipt)?)?["status"],
            "complete"
        );
        assert!(
            prepare(
                &workspace.root(),
                context.snapshot().records(),
                &trigger,
                kind,
                "document boundary review"
            )?
            .is_none()
        );
        assert!(!workspace.context()?.cycle_state().is_terminal());
    }
    Ok(())
}

#[test]
#[ignore = "Run with ODY_CASE5_TEST_BINARY pointing to a freshly built ody and --include-ignored"]
fn case5_closeout_actual_cli_status_finish_and_stop() -> EntryResult<()> {
    let binary = PathBuf::from(
        std::env::var_os("ODY_CASE5_TEST_BINARY")
            .ok_or("set ODY_CASE5_TEST_BINARY to the newly built binary")?,
    )
    .canonicalize()?;
    let workspace = Case5Workspace::new()?;
    for directory in [&workspace.directory, &workspace.project] {
        let output =
            std::process::Command::new("git").arg("init").arg("--quiet").arg(directory).output()?;
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    }
    for name in [
        "Cargo.toml",
        "Cargo.lock",
        "starter.md",
        "JOB_CYCLE_FLOW.md",
        "apps/ody-bootstrap/Cargo.toml",
        "systems/project-system/Cargo.toml",
    ] {
        let path = workspace.directory.join(name);
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(path, "Case5 isolated bootstrap marker\n")?;
    }
    let manager = ProjectCodexHookManager::new(&workspace.directory)?;
    let plan = manager.setup_plan(&binary, &workspace.installation)?;
    let installed = manager.setup(&ProjectHookSetupInput {
        source_executable: binary,
        installation_id: workspace.installation.clone(),
        candidate_sha256: plan.candidate_sha256,
        legacy_repair_database_path: None,
        legacy_repair_cycle_id: None,
    })?;
    workspace.begin()?;
    workspace.supplement("Explain the incomplete work after closing.")?;
    workspace.update_recent()?;
    let closing = workspace.repeat_end(SESSION)?;
    let invoke = |operation: &str,
                  session: &str,
                  review: Option<&str>|
     -> EntryResult<std::process::Output> {
        let mut command = std::process::Command::new(installed.executable_path());
        command
            .args([
                "project-docs",
                operation,
                "--repo-root",
                workspace.directory.to_str().unwrap(),
                "--cycle-id",
                CYCLE,
                "--session-id",
                SESSION,
                "--turn-id",
                "repeat-end",
            ])
            .env("CODEX_THREAD_ID", session)
            .current_dir(&workspace.directory);
        if let Some(review) = review {
            command.args(["--input-json", review]);
        }
        Ok(command.output()?)
    };
    let denied = invoke("status", OTHER_SESSION, None)?;
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("actual bound root session/cycle"));
    let started = std::time::Instant::now();
    let status = invoke("status", SESSION, None)?;
    let status_elapsed = started.elapsed();
    assert!(status.status.success(), "{}", String::from_utf8_lossy(&status.stderr));
    let text = String::from_utf8(status.stdout)?;
    assert!(text.contains("Explain the incomplete work after closing."));
    assert!(text.contains("project-docs") && text.contains("finish"));
    let review = workspace.review(&closing)?.to_string();
    let result = invoke("finish", SESSION, Some(&review))?;
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    let result: Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(result["status"], "complete");
    assert!(!workspace.context()?.cycle_state().is_terminal());
    let stop = workspace.stop(
        SESSION,
        "repeat-end",
        result["final_user_summary_json"].as_str().unwrap(),
    )?;
    let context = workspace.context()?;
    let outcome = resume_stop(&context, &workspace.root(), &stop)?.unwrap();
    assert!(outcome.release_authority().is_some(), "{:?}", outcome.into_response());
    workspace.assert_single_terminal()?;
    release_terminal_cycle_after_stop(
        &manager,
        &workspace.installation,
        &context,
        &stop,
        &workspace.root(),
        Some(terminal::StopReleaseAuthority::FinalClose),
    )?;
    assert_eq!(
        manager.resolve_installed_association(&workspace.installation)?,
        ProjectHookAssociation::Unbound
    );
    eprintln!(
        "Case5 actual CLI status: {:?}, {} output bytes; isolated fixture, no host latency comparison",
        status_elapsed,
        text.len()
    );
    Ok(())
}
