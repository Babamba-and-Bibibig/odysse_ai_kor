//! Fresh direct boundary checks for the second Case4 review. No installed hook or product run.
use super::*;
use ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot;
use ody_application::services::raw_evidence_read_service::RawEvidenceReadService;
use ody_domain::canonical_delegation::DelegatedPlanAuthority;
use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;
use ody_project_system::codex_hook::product_effect::PROJECT_DOCUMENT_FILES;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

const CYCLE: &str = "case4-review";
const SESSION: &str = "review-parent-session";
const FORMAL_TURN: &str = "development-turn";
const CLOSEOUT_TURN: &str = "user-closeout-turn";
const FIVE_MINUTES: u128 = 300_000_000_000;
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct ReviewWorkspace {
    base: PathBuf,
    project: PathBuf,
    database: PathBuf,
}

impl Drop for ReviewWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

impl ReviewWorkspace {
    fn create() -> EntryResult<Self> {
        let path = std::env::temp_dir().join(format!(
            "ody-case4-review-{}-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path)?;
        let base = path.canonicalize()?;
        let project = base.join("project");
        fs::create_dir_all(project.join("doc"))?;
        for file in PROJECT_DOCUMENT_FILES {
            fs::write(project.join("doc").join(file), format!("# {file}\nReview baseline.\n"))?;
        }
        let database = prepare_empty_cycle(&base, CYCLE)?;
        let fixture = Self { base, project, database };
        let request = fixture.prompt(FORMAL_TURN, FORMAL_CYCLE_START_MARKER)?;
        open_control(&fixture.database)?.append_request(
            CYCLE,
            &fixture.source(
                "request",
                CanonicalSourceKind::UserBoundary,
                CanonicalRole::User,
                CanonicalStage::UserRequest,
                &[],
                request.raw().to_vec(),
            )?,
            &RecoveryAuthority::new(fixture.project.to_str().unwrap(), SESSION, "orchestra")?,
        )?;
        open_evidence(&fixture.database)?.append_judgment(
            CycleState::start(),
            1,
            fixture.source(
                "accepted",
                CanonicalSourceKind::OrchestraJudgment,
                CanonicalRole::Orchestra,
                CanonicalStage::UserRequest,
                &["request"],
                b"request accepted".to_vec(),
            )?,
            JudgmentKind::RequestAccepted,
            "direct closeout boundary setup",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )?;
        fixture.append_plan("plan")?;
        Ok(fixture)
    }

    fn source(
        &self,
        id: &str,
        kind: CanonicalSourceKind,
        role: CanonicalRole,
        stage: CanonicalStage,
        related: &[&str],
        payload: Vec<u8>,
    ) -> EntryResult<CanonicalSourceEnvelope> {
        Ok(CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: id.into(),
                cycle_id: CYCLE.into(),
                source_ref: format!("{CYCLE}:{id}"),
                stage,
                role,
                kind,
                captured_at: "unix-nanos:1".into(),
                runtime: RuntimeProvenance::new(
                    known("runtime_session_ref", SESSION)?,
                    known("runtime_turn_ref", FORMAL_TURN)?,
                    known(
                        "logical_agent_id",
                        if role == CanonicalRole::User { "xavi-user" } else { "orchestra" },
                    )?,
                    ProvenanceRef::NotApplicable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids: related.iter().map(|id| (*id).into()).collect(),
            },
            payload,
        )?)
    }

    fn append_plan(&self, id: &str) -> EntryResult<()> {
        let before = self.snapshot()?;
        let head = before.records().last().unwrap().source().record_id();
        open_evidence(&self.database)?.append_source(
            before.state(),
            before.records().len() as u64,
            self.source(
                id,
                CanonicalSourceKind::OrchestraPlan,
                CanonicalRole::Orchestra,
                CanonicalStage::OrchestraPlan,
                &[head],
                DelegatedPlanAuthority::new("Review direct document-closeout boundaries", id)?
                    .encode(),
            )?,
        )?;
        Ok(())
    }

    fn snapshot(&self) -> EntryResult<CanonicalCycleSnapshot> {
        Ok(open_evidence_read_only(&self.database)?.read_cycle_snapshot(CYCLE)?)
    }

    fn root(&self) -> RootContext<'_> {
        RootContext {
            bootstrap_root: self.base.to_str().unwrap(),
            project_root: self.project.to_str().unwrap(),
            cycle_id: CYCLE,
            logical_id: "orchestra",
        }
    }

    fn prompt(&self, turn: &str, prompt: &str) -> EntryResult<CodexHookInput> {
        Ok(CodexHookInput::parse(serde_json::to_vec(&json!({
            "hook_event_name":"UserPromptSubmit", "session_id":SESSION, "turn_id":turn,
            "cwd":self.project, "prompt":prompt,
        }))?)?)
    }

    fn begin(&self, turn: &str, kind: &str) -> EntryResult<()> {
        let snapshot = self.snapshot()?;
        let prompt = self.prompt(turn, FORMAL_CYCLE_END_MARKER)?;
        assert!(
            project_documents::prepare(
                &self.root(),
                snapshot.records(),
                &prompt,
                kind,
                "direct review of accepted closeout"
            )?
            .is_some()
        );
        Ok(())
    }

    fn tool(&self, turn: &str, call: &str, output: &str) -> EntryResult<CodexHookInput> {
        Ok(CodexHookInput::parse(serde_json::to_vec(&json!({
            "hook_event_name":"PostToolUse", "session_id":SESSION, "turn_id":turn,
            "cwd":self.project, "tool_name":"Bash", "tool_use_id":call,
            "tool_input":{"command":"cat doc/02_recent_changes.md", "workdir":self.project},
            "tool_response":{"exit_code":0,"output":output},
        }))?)?)
    }

    fn trace(&self, input: &CodexHookInput) -> EntryResult<ActivityTrace> {
        let snapshot = self.snapshot()?;
        let exact = formal_activity_source(snapshot.records(), input)?;
        // The stored root anchors observations; absence of an exact turn stays scope-only.
        let (actor, role) =
            exact.unwrap_or((snapshot.records()[0].source(), CanonicalRole::Orchestra));
        Ok(ActivityTrace {
            path: self.base.join(".xavi/development_trace.sqlite3"),
            database: self.database.clone(),
            cycle: CYCLE.into(),
            actor: actor.clone(),
            role,
            scope_only: exact.is_none(),
            root_logical_id: "orchestra".into(),
            admission_prompt: None,
            report_started_at: Some(1),
        })
    }

    fn rows(&self) -> EntryResult<Vec<ody_domain::raw_evidence::RawEvidenceRecord>> {
        Ok(RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(
            self.base.join(".xavi/development_trace.sqlite3"),
        )?)
        .list_cycle(CYCLE)?)
    }

    fn pre(&self, turn: &str, name: &str, args: Value) -> EntryResult<CodexHookInput> {
        Ok(CodexHookInput::parse(serde_json::to_vec(&json!({
            "hook_event_name":"PreToolUse", "session_id":SESSION, "turn_id":turn,
            "cwd":self.project, "tool_name":name, "tool_use_id":"review-pre", "tool_input":args,
        }))?)?)
    }
}

#[test]
fn case4_review_new_closeout_turn_can_report_without_formal_execution_authority() -> EntryResult<()>
{
    let work = ReviewWorkspace::create()?;
    work.begin(CLOSEOUT_TURN, "user")?;
    let input = work.tool(CLOSEOUT_TURN, "read-1", "new document result")?;
    let trace = work.trace(&input)?;
    assert!(trace.scope_only);
    assert_ne!(
        root_formal_turn_status_in_records(&input, work.snapshot()?.records()),
        RootFormalTurnStatus::Current
    );
    let before = work.snapshot()?;
    trace.observe_tool(&input)?;
    let report = trace
        .prepare_progress_report(
            &input,
            &CodexHookResponse::Continue,
            Some(false),
            FIVE_MINUTES + 1,
        )?
        .expect("the actual closeout owner must receive document-progress context in its new turn");
    let encoded: Value =
        serde_json::from_slice(&report.decorate(&CodexHookResponse::Continue.encode(&input)?)?)?;
    assert!(
        encoded["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("제품 작업 중단됨 / 종료 문서 마감 중")
    );
    report.acknowledge()?;
    assert_eq!(
        work.snapshot()?,
        before,
        "reporting cannot attach a canonical root or advance a stage"
    );
    Ok(())
}

#[test]
fn case4_review_closeout_observation_preserves_unconfirmed_actor_and_original_body()
-> EntryResult<()> {
    let work = ReviewWorkspace::create()?;
    work.begin(CLOSEOUT_TURN, "user")?;
    let input = work.tool(CLOSEOUT_TURN, "read-2", "FAIL and UNRUN remain original evidence")?;
    work.trace(&input)?.observe_tool(&input)?;
    let rows = work.rows()?;
    let event = rows.iter().find(|row| row.kind_raw == "PostToolUse").unwrap();
    let metadata: Value = serde_json::from_str(&event.metadata_json_raw)?;
    assert_eq!(event.body.as_bytes(), input.raw());
    assert_eq!(metadata["actor_status"], "scope_only");
    assert!(metadata["authority_source_id"].is_null());
    assert!(metadata["logical_agent_id"].is_null());
    assert!(
        metadata["progress_evidence"].is_string(),
        "document owner observations need meaningful-result identity"
    );
    assert!(metadata["project_closeout_id"].is_string());
    Ok(())
}

#[test]
fn case4_review_missing_entire_document_directory_keeps_pending_and_failed_display()
-> EntryResult<()> {
    let work = ReviewWorkspace::create()?;
    work.begin(CLOSEOUT_TURN, "user")?;
    fs::rename(work.project.join("doc"), work.project.join("saved-doc"))?;
    let snapshot = work.snapshot()?;
    let before = work.rows()?.len();
    let display =
        super::super::stage_notice::for_cycle(&work.root(), snapshot.records(), snapshot.state())?;
    assert!(
        display.closeout.is_some(),
        "a stored closeout cannot disappear with its document directory"
    );
    assert!(display.label.contains("마감 미완료"));
    assert!(display.label.contains("project/doc/ender.md"));
    assert!(project_documents::has_pending_closeout(&work.root(), snapshot.records())?);
    let prompt = work.prompt(CLOSEOUT_TURN, FORMAL_CYCLE_END_MARKER)?;
    let pending = project_documents::pending(&work.root(), snapshot.records(), &prompt)?.unwrap();
    assert!(!project_documents::completed(&work.root(), &pending)?);
    assert!(project_documents::finish(&work.root(), &pending, json!({})).is_err());
    assert_eq!(
        work.rows()?.len(),
        before,
        "display and missing-file checks must not write receipts"
    );
    Ok(())
}

#[test]
fn case4_review_missing_directory_cannot_bypass_preparation_or_normal_finalclose() -> EntryResult<()>
{
    let work = ReviewWorkspace::create()?;
    work.begin(FORMAL_TURN, "normal")?;
    fs::rename(work.project.join("doc"), work.project.join("saved-doc"))?;
    let snapshot = work.snapshot()?;
    let prompt = work.prompt(FORMAL_TURN, FORMAL_CYCLE_END_MARKER)?;
    assert!(
        project_documents::prepare(
            &work.root(),
            snapshot.records(),
            &prompt,
            "normal",
            "continued review"
        )?
        .is_some(),
        "missing documents cannot turn an existing closeout into an unconfigured project"
    );
    assert!(
        project_documents::require_normal_closeout(
            &work.base,
            &work.project,
            CYCLE,
            snapshot.records(),
            SESSION,
            FORMAL_TURN
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn case4_review_reporting_keeps_frequency_delivery_and_result_change_rules() -> EntryResult<()> {
    let work = ReviewWorkspace::create()?;
    work.begin(CLOSEOUT_TURN, "user")?;
    let a = work.tool(CLOSEOUT_TURN, "a", "A")?;
    let trace = work.trace(&a)?;
    let report = |input: &CodexHookInput, slot: u128| {
        trace.prepare_progress_report(
            input,
            &CodexHookResponse::Continue,
            Some(false),
            slot * FIVE_MINUTES + 1,
        )
    };
    assert!(report(&a, 1)?.is_none(), "time or pending alone is not document progress");
    trace.observe_tool(&a)?;
    assert!(report(&a, 0)?.is_none());
    let first = report(&a, 1)?.unwrap();
    first.acknowledge()?;
    drop(first);
    assert!(report(&a, 1)?.is_none());
    assert!(report(&a, 2)?.is_none(), "no new result in a later slot");
    let repeated = work.tool(CLOSEOUT_TURN, "new-call-same-result", "A")?;
    trace.observe_tool(&repeated)?;
    assert!(report(&repeated, 2)?.is_none());
    let b = work.tool(CLOSEOUT_TURN, "b", "B")?;
    trace.observe_tool(&b)?;
    assert!(report(&b, 1)?.is_none(), "a delivered slot remains closed");
    let changed = report(&b, 2)?.unwrap();
    changed.acknowledge()?;
    drop(changed);
    assert!(matches!(trace.observe_tool(&a)?, Some(RawEvidenceAppend::Replayed(_))));
    assert!(report(&a, 3)?.is_none(), "redelivery of the earlier A is not a new B-to-A result");
    let fresh_a = work.tool(CLOSEOUT_TURN, "a-after-b", "A")?;
    trace.observe_tool(&fresh_a)?;
    let changed_back = report(&fresh_a, 3)?.unwrap();
    changed_back.acknowledge()?;
    drop(changed_back);
    assert!(
        trace
            .prepare_progress_report(
                &fresh_a,
                &CodexHookResponse::Continue,
                Some(true),
                4 * FIVE_MINUTES + 1
            )?
            .is_none()
    );
    assert_eq!(
        work.rows()?.iter().filter(|row| row.kind_raw == "ProgressReportContextDelivered").count(),
        3
    );
    Ok(())
}

#[test]
fn case4_review_owner_transfer_does_not_promote_other_turns_or_rewrite_observations()
-> EntryResult<()> {
    let work = ReviewWorkspace::create()?;
    work.begin(CLOSEOUT_TURN, "user")?;
    let old = work.tool(CLOSEOUT_TURN, "owner-old-result", "old owner's document work")?;
    let old_trace = work.trace(&old)?;
    old_trace.observe_tool(&old)?;
    let saved = work.rows()?.into_iter().find(|row| row.kind_raw == "PostToolUse").unwrap();
    let snapshot = work.snapshot()?;
    for (turn, session, child) in [
        (FORMAL_TURN, SESSION, None),
        ("automatic-turn", SESSION, None),
        (CLOSEOUT_TURN, "another-session", None),
        (CLOSEOUT_TURN, SESSION, Some("child-id")),
    ] {
        let mut value: Value = serde_json::from_slice(old.raw())?;
        value["turn_id"] = json!(turn);
        value["session_id"] = json!(session);
        if let Some(child) = child {
            value["agent_id"] = json!(child);
        }
        let unrelated = CodexHookInput::parse(serde_json::to_vec(&value)?)?;
        assert!(
            project_documents::closeout_observation(
                &work.root(),
                snapshot.records(),
                snapshot.state(),
                &unrelated
            )?
            .is_none()
        );
        assert!(
            work.trace(&unrelated)?
                .prepare_progress_report(
                    &unrelated,
                    &CodexHookResponse::Continue,
                    Some(false),
                    FIVE_MINUTES + 1
                )?
                .is_none()
        );
    }
    work.begin("replacement-user-closeout", "user")?;
    assert!(
        old_trace
            .prepare_progress_report(
                &old,
                &CodexHookResponse::Continue,
                Some(false),
                FIVE_MINUTES + 1
            )?
            .is_none()
    );
    let next =
        work.tool("replacement-user-closeout", "replacement-read", "next owner's document work")?;
    let next_trace = work.trace(&next)?;
    assert!(
        next_trace
            .prepare_progress_report(
                &next,
                &CodexHookResponse::Continue,
                Some(false),
                FIVE_MINUTES + 1
            )?
            .is_none(),
        "new owner must not receive the old scope-only result as its own work"
    );
    next_trace.observe_tool(&next)?;
    assert!(
        next_trace
            .prepare_progress_report(
                &next,
                &CodexHookResponse::Continue,
                Some(false),
                FIVE_MINUTES + 1
            )?
            .is_some()
    );
    assert!(matches!(old_trace.observe_tool(&old)?, Some(RawEvidenceAppend::Replayed(_))));
    let preserved = work.rows()?.into_iter().find(|row| row.event_id == saved.event_id).unwrap();
    assert_eq!(preserved.body, saved.body);
    assert_eq!(preserved.metadata_json_raw, saved.metadata_json_raw);
    assert_eq!(work.snapshot()?, snapshot);
    Ok(())
}

#[test]
fn case4_review_late_head_requires_actual_rebase_before_reporting_and_keeps_baseline()
-> EntryResult<()> {
    let work = ReviewWorkspace::create()?;
    work.begin(CLOSEOUT_TURN, "user")?;
    let input = work.tool(CLOSEOUT_TURN, "before-late-head", "document observation")?;
    let trace = work.trace(&input)?;
    trace.observe_tool(&input)?;
    let original =
        project_documents::pending(&work.root(), work.snapshot()?.records(), &input)?.unwrap();
    work.append_plan("late-canonical-plan")?;
    let snapshot = work.snapshot()?;
    let rows_before = work.rows()?.len();
    let display =
        super::super::stage_notice::for_cycle(&work.root(), snapshot.records(), snapshot.state())?;
    assert!(display.label.contains("종료 문서 재검토 필요"));
    assert!(!display.closeout.unwrap().owns(&input));
    assert!(
        trace
            .prepare_progress_report(
                &input,
                &CodexHookResponse::Continue,
                Some(false),
                FIVE_MINUTES + 1
            )?
            .is_none()
    );
    assert_eq!(work.rows()?.len(), rows_before, "display cannot rebase the pending head");
    let rebound = project_documents::pending(&work.root(), snapshot.records(), &input)?.unwrap();
    assert_ne!(rebound["id"], original["id"]);
    assert_eq!(rebound["documents"], original["documents"]);
    assert_eq!(rebound["trigger"], original["trigger"]);
    assert!(
        trace
            .prepare_progress_report(
                &input,
                &CodexHookResponse::Continue,
                Some(false),
                FIVE_MINUTES + 1
            )?
            .is_none(),
        "the earlier head's result cannot become a fresh review"
    );
    let new =
        work.tool(CLOSEOUT_TURN, "after-late-head", "review against the new canonical head")?;
    trace.observe_tool(&new)?;
    assert!(
        trace
            .prepare_progress_report(
                &new,
                &CodexHookResponse::Continue,
                Some(false),
                FIVE_MINUTES + 1
            )?
            .is_some()
    );
    Ok(())
}

#[test]
fn case4_review_report_permission_never_grants_product_execution_or_unrelated_writes()
-> EntryResult<()> {
    let work = ReviewWorkspace::create()?;
    work.begin(CLOSEOUT_TURN, "user")?;
    let post = work.tool(CLOSEOUT_TURN, "document-result", "document read")?;
    let trace = work.trace(&post)?;
    trace.observe_tool(&post)?;
    let report = trace
        .prepare_progress_report(
            &post,
            &CodexHookResponse::Continue,
            Some(false),
            FIVE_MINUTES + 1,
        )?
        .unwrap();
    report.acknowledge()?;
    drop(report);
    let snapshot = work.snapshot()?;
    for command in ["cargo run", "cargo test", "cargo build"] {
        let input =
            work.pre(CLOSEOUT_TURN, "Bash", json!({"command":command,"workdir":work.project}))?;
        let observation = ody_project_system::codex_hook::product_effect::classify(
            &input,
            &work.base,
            &work.project,
        );
        let decision = super::super::product_effect::pre(
            &input,
            &snapshot,
            &observation,
            CYCLE,
            &work.base,
            &work.project,
            None,
        )?;
        assert!(
            matches!(
                decision.as_ref().map(CodexHookResponse::control_response),
                Some(CodexHookResponse::DenyPreTool { .. })
            ),
            "{command}"
        );
    }
    for (name, args) in [
        (
            "apply_patch",
            json!({"patch":"*** Begin Patch\n*** Add File: src/new.rs\n+fn main() {}\n*** End Patch"}),
        ),
        ("spawn_agent", json!({"task_name":"extra","message":"more implementation"})),
    ] {
        let input = work.pre(CLOSEOUT_TURN, name, args)?;
        let decision = project_documents::pre(&work.root(), snapshot.records(), &input, None)?;
        assert!(matches!(
            decision.as_ref().map(CodexHookResponse::control_response),
            Some(CodexHookResponse::DenyPreTool { .. })
        ));
    }
    let patch = work.pre(CLOSEOUT_TURN, "apply_patch", json!({"patch":format!(
        "*** Begin Patch\n*** Update File: {}\n@@\n-Review baseline.\n+Reviewed closeout.\n*** End Patch", work.project.join("doc/02_recent_changes.md").display())}))?;
    assert!(matches!(
        project_documents::pre(&work.root(), snapshot.records(), &patch, None)?,
        Some(CodexHookResponse::Continue)
    ));
    fs::rename(work.project.join("doc"), work.project.join("saved-doc"))?;
    let old_root_patch = work.pre(
        FORMAL_TURN,
        "apply_patch",
        json!({"patch":"*** Begin Patch\n*** Add File: src/other.rs\n+wrong\n*** End Patch"}),
    )?;
    assert!(matches!(
        project_documents::pre(&work.root(), snapshot.records(), &old_root_patch, None)?,
        Some(CodexHookResponse::DenyPreTool { .. })
    ));
    assert_eq!(work.snapshot()?, snapshot);
    Ok(())
}

#[test]
fn case4_review_permission_observation_is_reportable_without_approval_or_denial_changes()
-> EntryResult<()> {
    let work = ReviewWorkspace::create()?;
    work.begin(CLOSEOUT_TURN, "user")?;
    let request = CodexHookInput::parse(serde_json::to_vec(&json!({
        "hook_event_name":"PermissionRequest", "session_id":SESSION, "turn_id":CLOSEOUT_TURN,
        "cwd":work.project, "tool_name":"Bash", "tool_use_id":"permission-read",
        "tool_input":{"command":"cat doc/ender.md"},
    }))?)?;
    let trace = work.trace(&request)?;
    let snapshot = work.snapshot()?;
    trace.observe_runtime_receipt(&request)?;
    let next = work.pre(CLOSEOUT_TURN, "Bash", json!({"command":"cat doc/ender.md"}))?;
    let report = trace
        .prepare_progress_report(
            &next,
            &CodexHookResponse::Continue,
            Some(false),
            FIVE_MINUTES + 1,
        )?
        .unwrap();
    let output: Value =
        serde_json::from_slice(&report.decorate(&CodexHookResponse::Continue.encode(&next)?)?)?;
    let context = output["hookSpecificOutput"]["additionalContext"].as_str().unwrap();
    assert!(context.contains("PermissionRequest"));
    assert!(context.contains("PASS나 담당 완료를 추정하지 마세요"));
    drop(report);
    let denied = CodexHookResponse::DenyPreTool { reason: "still forbidden".into() };
    assert!(
        trace.prepare_progress_report(&next, &denied, Some(false), FIVE_MINUTES + 1)?.is_none()
    );
    assert!(
        matches!(denied.control_response(), CodexHookResponse::DenyPreTool { reason } if reason == "still forbidden")
    );
    assert_eq!(work.snapshot()?, snapshot);
    Ok(())
}

#[test]
fn case4_review_unconfigured_project_and_ordinary_formal_reporting_keep_existing_behavior()
-> EntryResult<()> {
    let work = ReviewWorkspace::create()?;
    fs::rename(work.project.join("doc"), work.project.join("saved-doc"))?;
    let snapshot = work.snapshot()?;
    let end = work.prompt(CLOSEOUT_TURN, FORMAL_CYCLE_END_MARKER)?;
    assert!(
        project_documents::prepare(
            &work.root(),
            snapshot.records(),
            &end,
            "user",
            "no configured documents"
        )?
        .is_none()
    );
    project_documents::require_normal_closeout(
        &work.base,
        &work.project,
        CYCLE,
        snapshot.records(),
        SESSION,
        FORMAL_TURN,
    )?;
    let display =
        super::super::stage_notice::for_cycle(&work.root(), snapshot.records(), snapshot.state())?;
    assert!(display.closeout.is_none());
    let casual = work.tool(CLOSEOUT_TURN, "unowned", "not a closeout owner")?;
    let casual_trace = work.trace(&casual)?;
    casual_trace.observe_tool(&casual)?;
    assert!(
        casual_trace
            .prepare_progress_report(
                &casual,
                &CodexHookResponse::Continue,
                Some(false),
                FIVE_MINUTES + 1
            )?
            .is_none()
    );
    let formal = work.tool(FORMAL_TURN, "formal", "actual formal result")?;
    let formal_trace = work.trace(&formal)?;
    assert!(!formal_trace.scope_only);
    formal_trace.observe_tool(&formal)?;
    let report = formal_trace
        .prepare_progress_report(
            &formal,
            &CodexHookResponse::Continue,
            Some(false),
            FIVE_MINUTES + 1,
        )?
        .unwrap();
    let encoded: Value =
        serde_json::from_slice(&report.decorate(&CodexHookResponse::Continue.encode(&formal)?)?)?;
    assert!(
        !encoded["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("제품 작업 중단됨")
    );
    assert_eq!(work.snapshot()?, snapshot);
    Ok(())
}

#[test]
fn case4_review_complete_documents_wait_for_stop_and_current_hash_changes_revoke_completion()
-> EntryResult<()> {
    let work = ReviewWorkspace::create()?;
    work.begin(CLOSEOUT_TURN, "user")?;
    let prompt = work.prompt(CLOSEOUT_TURN, FORMAL_CYCLE_END_MARKER)?;
    let snapshot = work.snapshot()?;
    let pending = project_documents::pending(&work.root(), snapshot.records(), &prompt)?.unwrap();
    fs::write(
        work.project.join("doc/02_recent_changes.md"),
        "# Actual closeout\nUser stopped the product work; remaining checks are UNRUN.\n",
    )?;
    let review = json!({
        "summary":"Preserved unfinished work and updated the final product record.", "requests":[],
        "documents": PROJECT_DOCUMENT_FILES.iter().map(|name| json!({
            "path":name,
            "disposition":if *name == "02_recent_changes.md" { "updated" } else { "unchanged" },
            "reason":if *name == "02_recent_changes.md" { "Recorded actual unfinished closeout" } else { "Current product facts remain unchanged" },
        })).collect::<Vec<_>>()
    });
    assert_eq!(project_documents::finish(&work.root(), &pending, review)?["status"], "complete");
    let complete =
        super::super::stage_notice::for_cycle(&work.root(), snapshot.records(), snapshot.state())?;
    assert!(complete.closeout.as_ref().unwrap().complete);
    assert!(complete.label.contains("실제 Stop의 종료 확정 대기"));
    assert_eq!(work.snapshot()?, snapshot, "document completion is not FinalClose");
    assert!(
        project_documents::require_normal_closeout(
            &work.base,
            &work.project,
            CYCLE,
            snapshot.records(),
            SESSION,
            CLOSEOUT_TURN
        )
        .is_err(),
        "a user closeout cannot become normal FinalClose"
    );
    let post = work.tool(CLOSEOUT_TURN, "finish-result", "document finish complete")?;
    let trace = work.trace(&post)?;
    trace.observe_tool(&post)?;
    let report = trace
        .prepare_progress_report(
            &post,
            &CodexHookResponse::Continue,
            Some(false),
            FIVE_MINUTES + 1,
        )?
        .unwrap();
    let output: Value =
        serde_json::from_slice(&report.decorate(&CodexHookResponse::Continue.encode(&post)?)?)?;
    assert!(
        output["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("실제 Stop의 종료 확정 대기")
    );
    drop(report);
    fs::write(
        work.project.join("doc/ender.md"),
        "Changed ender instructions must be reviewed again.\n",
    )?;
    let changed =
        super::super::stage_notice::for_cycle(&work.root(), snapshot.records(), snapshot.state())?;
    assert!(!changed.closeout.unwrap().complete);
    assert!(!project_documents::completed(&work.root(), &pending)?);
    fs::rename(work.project.join("doc"), work.project.join("saved-doc"))?;
    let missing =
        super::super::stage_notice::for_cycle(&work.root(), snapshot.records(), snapshot.state())?;
    assert!(missing.label.contains("마감 미완료"));
    assert!(!missing.closeout.unwrap().complete);
    assert_eq!(work.snapshot()?, snapshot);
    Ok(())
}

#[test]
fn case4_review_new_owner_acceptance_startup_and_patch_notice_use_same_closeout_state()
-> EntryResult<()> {
    let work = ReviewWorkspace::create()?;
    work.begin(CLOSEOUT_TURN, "user")?;
    let snapshot = work.snapshot()?;
    let display =
        super::super::stage_notice::for_cycle(&work.root(), snapshot.records(), snapshot.state())?;
    let input = work.prompt(CLOSEOUT_TURN, FORMAL_CYCLE_END_MARKER)?;
    let original =
        CodexHookResponse::AddUserPromptContext { context: "actual document work only".into() };
    let accepted = display.accept_user_closeout(&input, original);
    assert!(
        matches!(accepted.control_response(), CodexHookResponse::AddUserPromptContext { context } if context == "actual document work only")
    );
    let output: Value = serde_json::from_slice(&super::super::stage_notice::encode(
        &[],
        &input,
        &accepted,
        Some(&Ok(display)),
    )?)?;
    assert!(output["systemMessage"].as_str().unwrap().contains("종료 요청을 수락했습니다"));
    assert!(output["systemMessage"].as_str().unwrap().contains("종료 전 단계(이력)"));
    let display =
        super::super::stage_notice::for_cycle(&work.root(), snapshot.records(), snapshot.state())?;
    assert!(display.startup_closeout(CYCLE).unwrap().contains("제품 작업 중단됨"));
    let post = CodexHookInput::parse(serde_json::to_vec(&json!({
        "hook_event_name":"PostToolUse", "session_id":SESSION, "turn_id":CLOSEOUT_TURN,
        "cwd":work.project, "tool_name":"apply_patch", "tool_use_id":"patch-document",
        "tool_input":{"input":format!("*** Begin Patch\n*** Update File: {}\n@@\n-Review baseline.\n+PATCH_BODY_PRIVATE_REVIEW\n*** End Patch", work.project.join("doc/02_recent_changes.md").display())},
        "tool_response":{"output":"document updated","exit_code":0},
    }))?)?;
    let notice = tool_notice_with_closeout(
        &post,
        &CodexHookResponse::Continue,
        Some(&work.trace(&post)?),
        display.closeout.as_ref(),
    )
    .unwrap();
    assert!(notice.contains("프로젝트 종료 문서 갱신"));
    assert!(notice.contains("02_recent_changes.md"));
    assert!(!notice.contains("PATCH_BODY_PRIVATE_REVIEW"));
    assert!(!notice.contains("*** Begin Patch"));
    assert_eq!(work.snapshot()?, snapshot);
    Ok(())
}

#[test]
fn case4_review_compound_document_reads_keep_closeout_purpose_without_parser_permissions()
-> EntryResult<()> {
    let work = ReviewWorkspace::create()?;
    work.begin(CLOSEOUT_TURN, "user")?;
    let snapshot = work.snapshot()?;
    let display =
        super::super::stage_notice::for_cycle(&work.root(), snapshot.records(), snapshot.state())?;
    let basic = work.tool(CLOSEOUT_TURN, "compound-read", "document sections and matches")?;
    let mut value: Value = serde_json::from_slice(basic.raw())?;
    value["tool_input"]["command"] =
        json!("sed -n '1,20p' doc/ender.md\nrg -n 'UNRUN' doc/02_recent_changes.md");
    let input = CodexHookInput::parse(serde_json::to_vec(&value)?)?;
    let notice = tool_notice_with_closeout(
        &input,
        &CodexHookResponse::Continue,
        Some(&work.trace(&input)?),
        display.closeout.as_ref(),
    )
    .unwrap();
    assert!(notice.lines().next().unwrap().contains("종료 문서"));
    assert!(
        parse_single_shell_command(value["tool_input"]["command"].as_str().unwrap()).is_err(),
        "display cannot relax the single-command admission parser"
    );
    assert_eq!(work.snapshot()?, snapshot);
    Ok(())
}
