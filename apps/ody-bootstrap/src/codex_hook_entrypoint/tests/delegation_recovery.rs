use super::super::{EntryResult, captured_at, root_boundary_provenance};
use super::*;
use serde_json::{Value, json};
use ody_application::services::delegation_recovery_service::{
    DelegationRecoveryContract, project_recovery,
};

fn contract(fixture: &WaitingRecoveryFixture) -> DelegationRecoveryContract {
    let (records, state) = c18_snapshot(&fixture.canonical);
    project_recovery(&records, state).unwrap().unwrap()
}

fn submit(
    fixture: &WaitingRecoveryFixture,
    id: &str,
    action: &str,
    fields: Value,
) -> super::super::EntryResult<crate::canonical_cycle_entrypoint::ProtectedMutationOutcome> {
    let current = contract(fixture);
    let mut value = json!({ "schema": "xavi-delegation-recovery-v1", "action": action,
        "first_failure_id": current.first_failure_id.as_deref().unwrap_or(id), "injection_id": current.injection_id });
    value.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
    // Seed the historical format through its unchanged validator, outside active command admission.
    let raw = serde_json::to_vec(&value).unwrap();
    let (kind, related) =
        ody_application::services::delegation_recovery_service::submission_metadata(
            &raw, id, action,
        )?;
    let (records, state) = c18_snapshot(&fixture.canonical);
    let authority = c21_recovery_authority(fixture);
    let turn = crate::canonical_cycle_entrypoint::durable_root_turn(&records, &authority)?;
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.into(),
            cycle_id: "cycle-1".into(),
            source_ref: format!("legacy-fixture:{id}"),
            stage: state.attempt().unwrap().stage(),
            role: CanonicalRole::Orchestra,
            kind,
            captured_at: captured_at(),
            runtime: root_boundary_provenance(&authority, turn)?,
            related_source_record_ids: related,
        },
        raw,
    )?;
    let receipt =
        ody_application::services::delegation_recovery_service::DelegationRecoveryService::new(
            CanonicalEvidenceStoreFactory.open_existing(&fixture.canonical)?,
        )
        .submit(state, records.len() as u64, source)?;
    Ok(match receipt.disposition() {
        CommitDisposition::Appended => {
            crate::canonical_cycle_entrypoint::ProtectedMutationOutcome::FreshExecution
        }
        CommitDisposition::AlreadyPresent => {
            crate::canonical_cycle_entrypoint::ProtectedMutationOutcome::ExactStoredReplay
        }
    })
}

fn submission_args(fixture: &WaitingRecoveryFixture, id: &str, action: &str) -> Vec<String> {
    vec![
        "delegation-recovery".into(),
        "--db".into(),
        fixture.canonical.to_str().unwrap().into(),
        "--cycle-id".into(),
        "cycle-1".into(),
        "--record-id".into(),
        id.into(),
        "--action".into(),
        action.into(),
    ]
}

fn failure(fixture: &WaitingRecoveryFixture, id: &str) {
    let refs = contract(fixture).references;
    let error = "collab spawn failed: agent thread limit reached";
    submit(fixture, id, "observe-failure", json!({ "pre_id": refs.pre_id, "call_id": refs.call_id, "tool": refs.tool,
        "error": error, "error_sha256": Sha256Digest::of_payload(error.as_bytes()).to_string(),
        "error_byte_length": error.len(), "cause": "capacity", "rationale": "actual capacity rejection",
        "observation": "native spawn call returned this exact error" })).unwrap();
}

fn reserve_spawn(fixture: &WaitingRecoveryFixture, id: &str) {
    crate::canonical_cycle_entrypoint::reserve_dispatch_for_test(
        &[
            "--db".into(),
            fixture.canonical.to_str().unwrap().into(),
            "--cycle-id".into(),
            "cycle-1".into(),
            "--record-id".into(),
            id.into(),
            "--dispatch-id".into(),
            format!("dispatch-{id}"),
            "--logical-agent-id".into(),
            format!("planning_{id}"),
            "--purpose".into(),
            "preserve approved planning work".into(),
        ],
        b"preserve approved planning work",
    )
    .unwrap();
    let (records, _) = c18_snapshot(&fixture.canonical);
    let injection =
        CompleteDelegatedInjection::decode(records.last().unwrap().source().payload()).unwrap();
    case15_review_initial(fixture, id, &format!("initial-approval-{id}"), "Approve").unwrap();
    run_waiting_recovery_prompt(fixture, &serde_json::to_vec(&json!({ "hook_event_name": "PreToolUse",
        "session_id": injection.expected_runtime_session_id(), "turn_id": injection.expected_runtime_turn_id(),
        "tool_name": "spawn_agent", "tool_use_id": format!("call-{id}"),
        "tool_input": { "task_name": injection.logical_agent_id(), "message": std::str::from_utf8(injection.exact_prompt()).unwrap() }
    })).unwrap());
}

fn seed_failure(parent: &Path) -> WaitingRecoveryFixture {
    seed_failure_at_next_stage(parent, false)
}

fn seed_failure_at_next_stage(parent: &Path, advance: bool) -> WaitingRecoveryFixture {
    let fixture =
        seed_stage4_recovery_fixture(parent, Stage4RecoveryPhase::ResultReceivedUnjudged, None);
    let (records, state) = c18_snapshot(&fixture.canonical);
    let returned = records.last().unwrap().source();
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "prior_judgment".into(),
            cycle_id: "cycle-1".into(),
            source_ref: "test:prior_judgment".into(),
            stage: CanonicalStage::ImplementationPlanning,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::OrchestraJudgment,
            captured_at: "unix-nanos:1".into(),
            runtime: c18_root_runtime(),
            related_source_record_ids: vec![returned.record_id().to_owned()],
        },
        b"root requests another planning attempt".to_vec(),
    )
    .unwrap();
    DelegatedLifecycleService::new(
        CanonicalEvidenceStoreFactory.open_existing(&fixture.canonical).unwrap(),
    )
    .judge_result(
        state,
        records.len() as u64,
        source,
        if advance { JudgmentKind::AcceptedForCodegen } else { JudgmentKind::RetryPlanning },
        "root requests another planning attempt",
        if advance {
            NextDecision::Enter(CanonicalStage::Implementation)
        } else {
            NextDecision::RetryCurrent
        },
    )
    .unwrap();
    reserve_spawn(&fixture, "failed_spawn");
    failure(&fixture, "failure");
    fixture
}

fn reserve_cleanup(
    fixture: &WaitingRecoveryFixture,
) -> ody_application::services::delegation_recovery_service::CleanupLaunch {
    let selected = contract(fixture).targets.into_iter().next().unwrap();
    submit(fixture, "cleanup", "reserve-cleanup", json!({ "return_id": selected.return_id,
        "judgment_id": selected.judgment_id, "correlation": "cleanup-correlation", "observation": "native worker status completed" })).unwrap();
    contract(fixture).cleanup.unwrap()
}

fn cleanup_tool(
    launch: &ody_application::services::delegation_recovery_service::CleanupLaunch,
    event: &str,
) -> Vec<u8> {
    serde_json::to_vec(&json!({ "hook_event_name": event, "session_id": "session-old", "turn_id": "turn-stage4-owner",
        "tool_name": "followup_task", "tool_use_id": "cleanup-call", "tool_response": "",
        "tool_input": { "target": launch.target, "message": launch.message } })).unwrap()
}

fn cleanup_stop(
    launch: &ody_application::services::delegation_recovery_service::CleanupLaunch,
) -> Vec<u8> {
    serde_json::to_vec(&json!({ "hook_event_name": "SubagentStop", "session_id": "session-old",
        "turn_id": "cleanup-child-turn", "agent_id": launch.target, "agent_type": "default", "stop_hook_active": false,
        "last_assistant_message": launch.message.split_once("Return only this exact receipt:\n").unwrap().1 })).unwrap()
}

// Old callback fixtures verify the stored codec and lineage. The production hook no longer launches cleanup.
fn legacy_callback_fixture(fixture: &WaitingRecoveryFixture, raw: &[u8]) -> EntryResult<()> {
    use ody_application::services::delegation_recovery_service::{
        DelegationRecoveryService, prepare_cleanup_callback,
    };
    let (records, _) = c18_snapshot(&fixture.canonical);
    let callback = prepare_cleanup_callback(&records, "cycle-1", raw, &captured_at())?
        .ok_or("not a historical cleanup callback")?;
    DelegationRecoveryService::new(
        CanonicalEvidenceStoreFactory.open_existing(&fixture.canonical)?,
    )
    .observe(callback.state, callback.order, callback.source, callback.projection)?;
    Ok(())
}

#[test]
fn case8_cleanup_callbacks_reopen_and_retry_once_in_either_order() {
    for stop_first in [false, true] {
        let directory = TestDirectory::new();
        let fixture = seed_failure_at_next_stage(&directory.0, stop_first);
        let (original, state) = c18_snapshot(&fixture.canonical);
        let launch = reserve_cleanup(&fixture);
        let pre = cleanup_tool(&launch, "PreToolUse");
        legacy_callback_fixture(&fixture, &pre).unwrap();
        assert_eq!(contract(&fixture).phase, "CleanupInFlight");
        let count = c18_snapshot(&fixture.canonical).0.len();
        let denied = run_waiting_recovery_prompt(&fixture, &pre);
        assert!(String::from_utf8(denied).unwrap().contains("deny"));
        assert_eq!(c18_snapshot(&fixture.canonical).0.len(), count);
        let post = cleanup_tool(&launch, "PostToolUse");
        let stop = cleanup_stop(&launch);
        let callbacks = if stop_first { [&stop, &post] } else { [&post, &stop] };
        for (index, raw) in callbacks.into_iter().enumerate() {
            legacy_callback_fixture(&fixture, raw).unwrap();
            assert_eq!(
                contract(&fixture).phase,
                if index == 0 { "CleanupEvidencePartial" } else { "CleanupReceiptObserved" }
            );
            let count = c18_snapshot(&fixture.canonical).0.len();
            run_waiting_recovery_prompt(&fixture, raw);
            assert_eq!(c18_snapshot(&fixture.canonical).0.len(), count);
        }
        let refs = contract(&fixture).references;
        submit(&fixture, "completion", "confirm-completion", json!({ "reservation_id": refs.reservation_id,
            "post_id": refs.post_id, "stop_id": refs.stop_id, "observation": "native cleanup child completed" })).unwrap();
        let (completed, unchanged) = c18_snapshot(&fixture.canonical);
        let database = rusqlite::Connection::open_with_flags(
            &fixture.canonical,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let physical_kind: i64 = database
            .query_row(
                "SELECT kind FROM canonical_sources WHERE record_id = 'failure'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(physical_kind, 7);
        assert_eq!(unchanged, state);
        let recovered = ControlBoundaryService::new(CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
        ))
        .recover("cycle-1", &c21_recovery_authority(&fixture))
        .unwrap();
        assert_eq!(recovered.recovery_integrity(), RecoveryIntegrity::Exact);
        assert_eq!(recovered.state(), state);
        assert_eq!(&completed[..original.len()], &original);
        assert_eq!(
            completed
                .iter()
                .filter(|r| r.source().kind() == CanonicalSourceKind::AgentReturn)
                .count(),
            1
        );
        assert_eq!(
            completed
                .iter()
                .filter(|r| r.source().kind() == CanonicalSourceKind::RuntimeIdentityBinding)
                .count(),
            1
        );
        assert_eq!(
            completed
                .iter()
                .find(|r| r.source().record_id() == refs.stop_id.as_deref().unwrap())
                .unwrap()
                .source()
                .role(),
            CanonicalRole::Planning
        );
        submit(&fixture, "retry", "retry", json!({ "completion_id": "completion", "rationale": "retry once after native completion" })).unwrap();
        let (retried, retry_state) = c18_snapshot(&fixture.canonical);
        assert_eq!(retry_state.attempt().unwrap().stage(), state.attempt().unwrap().stage());
        assert_eq!(
            retry_state.attempt().unwrap().sequence().get(),
            state.attempt().unwrap().sequence().get() + 1
        );
        assert_eq!(
            crate::canonical_cycle_entrypoint::run_protected(
                &submission_args(&fixture, "retry", "retry"),
                retried.last().unwrap().source().payload().to_vec()
            )
            .unwrap(),
            crate::canonical_cycle_entrypoint::ProtectedMutationOutcome::ExactStoredReplay
        );
        assert_eq!(c18_snapshot(&fixture.canonical), (retried, retry_state));
        reserve_spawn(&fixture, "regenerated_spawn");
        assert_eq!(contract(&fixture).first_failure_id.as_deref(), Some("failure"));
        failure(&fixture, "second_failure");
        assert_eq!(contract(&fixture).phase, "RecoveryHalted");
        assert!(contract(&fixture).actions.is_empty());
    }
}

#[test]
fn case8_cleanup_rejects_changed_callbacks_and_completion_before_evidence() {
    let directory = TestDirectory::new();
    let fixture = seed_failure(&directory.0);
    let launch = reserve_cleanup(&fixture);
    let before = c18_snapshot(&fixture.canonical);
    assert!(
        submit(
            &fixture,
            "premature",
            "confirm-completion",
            json!({ "reservation_id": "cleanup",
        "post_id": "absent-post", "stop_id": "absent-stop", "observation": "unproven" })
        )
        .is_err()
    );
    let mut changed: Value = serde_json::from_slice(&cleanup_tool(&launch, "PreToolUse")).unwrap();
    changed["tool_input"]["message"] = json!("resume original planning work");
    let denied = run_waiting_recovery_prompt(&fixture, &serde_json::to_vec(&changed).unwrap());
    assert!(String::from_utf8(denied).unwrap().contains("deny"));
    assert_eq!(c18_snapshot(&fixture.canonical), before);
    legacy_callback_fixture(&fixture, &cleanup_tool(&launch, "PreToolUse")).unwrap();
    let before = c18_snapshot(&fixture.canonical);
    for (field, value) in [
        ("turn_id", json!("turn-child-result-received-unjudged")),
        ("last_assistant_message", json!("wrong receipt")),
        ("stop_hook_active", json!(true)),
    ] {
        let mut raw: Value = serde_json::from_slice(&cleanup_stop(&launch)).unwrap();
        raw[field] = value;
        assert!(legacy_callback_fixture(&fixture, &serde_json::to_vec(&raw).unwrap()).is_err());
        assert_eq!(c18_snapshot(&fixture.canonical), before);
    }
    let mut post: Value = serde_json::from_slice(&cleanup_tool(&launch, "PostToolUse")).unwrap();
    post["tool_response"] = json!({"agent_id": launch.target});
    assert!(legacy_callback_fixture(&fixture, &serde_json::to_vec(&post).unwrap()).is_err());
    assert_eq!(c18_snapshot(&fixture.canonical), before);
    assert!(
        submit(
            &fixture,
            "early_retry",
            "retry",
            json!({ "completion_id": "absent", "rationale": "not complete" })
        )
        .is_err()
    );
    submit(&fixture, "halt", "halt", json!({ "rationale": "uncertain native completion" }))
        .unwrap();
    legacy_callback_fixture(&fixture, &cleanup_tool(&launch, "PostToolUse")).unwrap();
    legacy_callback_fixture(&fixture, &cleanup_stop(&launch)).unwrap();
    assert_eq!(contract(&fixture).phase, "RecoveryHalted");
    assert!(contract(&fixture).actions.is_empty());
}

#[test]
fn case8_new_formal_owner_cannot_inherit_cleanup_or_reset_failure_lineage() {
    let directory = TestDirectory::new();
    let fixture = seed_failure(&directory.0);
    let launch = reserve_cleanup(&fixture);
    run_waiting_recovery_prompt(&fixture, &c21_same_session_recovery_raw("new-case8-owner"));
    let before = c18_snapshot(&fixture.canonical);
    let denied = run_waiting_recovery_prompt(&fixture, &cleanup_tool(&launch, "PreToolUse"));
    assert!(String::from_utf8(denied).unwrap().contains("deny"));
    assert_eq!(c18_snapshot(&fixture.canonical), before);
    assert_eq!(contract(&fixture).first_failure_id.as_deref(), Some("failure"));
    assert_eq!(contract(&fixture).phase, "RecoveryHalted");
    assert!(contract(&fixture).actions.is_empty());
    let (records, state) = c18_snapshot(&fixture.canonical);
    assert_eq!(state, before.1);
    assert!(matches!(
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap(),
        DurableDelegatedLifecycleView::DispatchPreObserved(_)
    ));
    assert!(case15_review_initial(&fixture, "failed_spawn", "new-owner-revise", "Revise").is_err());
    assert_eq!(c18_snapshot(&fixture.canonical), before);
}

#[test]
fn case8_failure_requires_exact_error_and_pre_without_success_evidence() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchPreObserved, None);
    let current = contract(&fixture);
    let error = "actual error";
    let fields = json!({ "pre_id": current.references.pre_id, "call_id": current.references.call_id,
        "tool": current.references.tool, "error": error, "error_sha256": Sha256Digest::of_payload(error.as_bytes()).to_string(),
        "error_byte_length": error.len(), "cause": "unknown", "rationale": "cause is not proven", "observation": "native error returned" });
    let before = c18_snapshot(&fixture.canonical);
    for (key, value) in [
        ("error_sha256", json!("00".repeat(32))),
        ("error_byte_length", json!(0)),
        ("call_id", json!("different-call")),
        ("pre_id", json!("missing")),
        ("error", json!("")),
    ] {
        let mut invalid = fields.clone();
        invalid[key] = value;
        assert!(submit(&fixture, "invalid", "observe-failure", invalid).is_err());
        assert_eq!(c18_snapshot(&fixture.canonical), before);
    }
    run_waiting_recovery_prompt(
        &fixture,
        &c18_stage4_tool_raw(Stage4RecoveryPhase::DispatchPreObserved, "PostToolUse"),
    );
    let (records, state) = c18_snapshot(&fixture.canonical);
    assert!(project_recovery(&records, state).unwrap().is_none());
    let mut input = fields;
    input.as_object_mut().unwrap().extend(
        json!({ "schema": "xavi-delegation-recovery-v1", "action": "observe-failure",
        "first_failure_id": "too_late", "injection_id": current.injection_id })
        .as_object()
        .unwrap()
        .clone(),
    );
    assert!(
        crate::canonical_cycle_entrypoint::run_protected(
            &submission_args(&fixture, "too_late", "observe-failure"),
            serde_json::to_vec(&input).unwrap()
        )
        .is_err()
    );
    assert_eq!(c18_snapshot(&fixture.canonical), (records, state));
}

#[test]
fn case13_trace_legacy_recovery_has_no_active_cleanup_command_or_followup_permission() {
    let directory = TestDirectory::new();
    let fixture = seed_failure(&directory.0);
    let launch = reserve_cleanup(&fixture);
    let before = c18_snapshot(&fixture.canonical);
    let next = NextOperationService::new(
        CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    let context = RenderContext {
        executable: "/fixture/ody-bootstrap",
        database: fixture.canonical.to_str().unwrap(),
        repository_root: Some(fixture.bootstrap_root.to_str().unwrap()),
    };
    let rendered: Value =
        serde_json::from_str(&crate::next_operation_renderer::render(&next, context)).unwrap();
    assert_eq!(rendered["delegation_recovery"]["phase"], "CleanupReserved");
    assert_eq!(rendered["delegation_recovery"]["actions"], json!([]));
    assert!(rendered["delegation_recovery"]["cleanup"].is_null());
    for tool in ["send_message", "followup_task"] {
        let mut raw: Value = serde_json::from_slice(&cleanup_tool(&launch, "PreToolUse")).unwrap();
        raw["tool_name"] = json!(tool);
        raw["tool_use_id"] = json!(format!("retired-{tool}"));
        raw["tool_input"]["message"] = json!("encrypted-opaque-payload");
        let denied: Value = serde_json::from_slice(&run_waiting_recovery_prompt(
            &fixture,
            &serde_json::to_vec(&raw).unwrap(),
        ))
        .unwrap();
        // A completed historical target does not authorize a fresh dispatch through either tool.
        assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny");
        if tool == "followup_task" {
            assert!(
                denied["systemMessage"].as_str().unwrap().contains("최신 최종 반환에 대한 검토")
            );
        }
    }
    let raw = json!({"schema":"xavi-delegation-recovery-v1","action":"halt",
        "first_failure_id":"failure","injection_id":contract(&fixture).injection_id,
        "rationale":"new legacy policy must not run"});
    let error = crate::canonical_cycle_entrypoint::run_protected(
        &submission_args(&fixture, "new_legacy_action", "halt"),
        serde_json::to_vec(&raw).unwrap(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("replay-only"));
    assert_eq!(c18_snapshot(&fixture.canonical), before);
}
