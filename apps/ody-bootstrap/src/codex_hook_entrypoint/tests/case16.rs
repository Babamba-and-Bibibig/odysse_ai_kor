use super::*;
use serde_json::json;

#[test]
fn case16_observed_timing_replays_correction_and_reapproval() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(&directory.0, "case16-timing",
        "9192939495969798999a9b9c9d9e9fa09192939495969798999a9b9c9d9e9fa0",
        RecoveryFixtureState::UserApproval);
    let evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap());
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&fixture.canonical).unwrap()));
    let nanos = |value: &str| value.strip_prefix("unix-nanos:").unwrap().parse::<u128>().unwrap();
    let mut elapsed_total = 0_u128;
    for (index, operation, revision) in [(0, "correct", "revision-1"), (1, "approve", "revision-2")] {
        let before = evidence.read_cycle_snapshot("cycle-1").unwrap();
        let start = before.records().last().unwrap().source();
        let start_id = start.record_id().to_owned();
        let start_at = nanos(start.captured_at());
        let open = before.observed_timing();
        assert!(open["stage3_approval_waits"][index]["end"].is_null());
        assert!(open["stage3_approval_wait_nanoseconds"].is_null());

        let turn = format!("turn-case16-{operation}");
        let raw = serde_json::to_vec(&json!({
            "session_id":"session-old", "turn_id":turn, "hook_event_name":"UserPromptSubmit",
            "prompt":format!("{FORMAL_CYCLE_PLAN_DECISION_MARKER} {operation} the current plan"),
        })).unwrap();
        run_waiting_recovery_prompt(&fixture, &raw);
        let received = evidence.read_cycle_snapshot("cycle-1").unwrap();
        let captured = received.records().last().unwrap().source();
        assert_eq!(captured.kind(), CanonicalSourceKind::UserBoundary);
        let end_at = nanos(captured.captured_at());
        elapsed_total += end_at.checked_sub(start_at).unwrap();
        let decision_id = format!("case16-{operation}");
        let args = [operation, "--db", fixture.canonical.to_str().unwrap(), "--cycle-id", "cycle-1",
            "--record-id", &decision_id, "--revision", revision, "--approved-scope", "timing review"]
            .map(str::to_owned);
        crate::canonical_cycle_entrypoint::run_protected(&args, Vec::new()).unwrap();
        let resumed = evidence.read_cycle_snapshot("cycle-1").unwrap();
        let timing = resumed.observed_timing();
        assert_eq!(timing["stage3_approval_waits"].as_array().unwrap().len(), index + 1);
        assert_eq!(timing["stage3_approval_waits"][index]["start"]["record_id"], start_id);
        assert_eq!(timing["stage3_approval_waits"][index]["end"]["record_id"], decision_id);
        assert_eq!(timing["stage3_approval_waits"][index]["end"]["captured_at"], captured.captured_at());
        assert_eq!(timing["stage3_approval_wait_nanoseconds"], elapsed_total.to_string());
        let request_at = nanos(resumed.records().first().unwrap().source().captured_at());
        assert_eq!(timing["request_to_cutoff_nanoseconds"], (end_at - request_at).to_string());
        if index == 1 { break; }

        let root_source = |id: &str, offset, stage, kind, related: &str, payload: Vec<u8>| {
            CanonicalSourceEnvelope::new(CanonicalSourceInput {
                record_id: id.to_owned(), cycle_id: "cycle-1".to_owned(),
                source_ref: format!("test:{id}"), stage, role: CanonicalRole::Orchestra, kind,
                captured_at: format!("unix-nanos:{}", end_at + offset),
                runtime: c18_root_runtime_for_turn(&turn),
                related_source_record_ids: vec![related.to_owned()],
            }, payload).unwrap()
        };
        control.append_nondelegated_judgment("cycle-1",
            root_source("case16-revise", 1, CanonicalStage::UserApproval,
                CanonicalSourceKind::OrchestraJudgment, &decision_id, b"revise plan".to_vec()),
            JudgmentKind::CorrectionRequiresStage2, "revise plan",
            NextDecision::Enter(CanonicalStage::OrchestraPlan)).unwrap();
        control.append_plan("cycle-1",
            &root_source("case16-plan2", 2, CanonicalStage::OrchestraPlan,
                CanonicalSourceKind::OrchestraPlan, "case16-revise",
                DelegatedPlanAuthority::new("revised timing plan", "revision-2").unwrap().encode())).unwrap();
        control.append_nondelegated_judgment("cycle-1",
            root_source("case16-wait2", 3, CanonicalStage::OrchestraPlan,
                CanonicalSourceKind::OrchestraJudgment, "case16-plan2", b"ready again".to_vec()),
            JudgmentKind::PlanReadyForApproval, "ready again",
            NextDecision::Wait { reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval }).unwrap();
    }
}

#[test]
#[ignore = "read-only comparison against the retained Case16 canonical DB"]
fn case16_archived_timing_matches_the_recorded_observation_intervals() {
    let database = std::env::var("ODY_CASE16_CANONICAL_DB").unwrap();
    let cycle = std::env::var("ODY_CASE16_CYCLE_ID").unwrap();
    let store = ody_evidence_db::CanonicalEvidenceStoreFactory.open_read_only(&database).unwrap();
    let snapshot = ody_application::services::canonical_evidence_service::CanonicalEvidenceService::new(store)
        .read_cycle_snapshot(&cycle).unwrap();
    let timing = snapshot.observed_timing();
    assert_eq!(timing["cutoff"]["record_order"], 61);
    assert_eq!(timing["request_to_cutoff_nanoseconds"], "6773769005000");
    assert_eq!(timing["stage3_approval_wait_nanoseconds"], "29816760000");
    assert_eq!(timing["stage3_approval_waits"].as_array().unwrap().len(), 1);
    assert_eq!(timing["stage3_approval_waits"][0]["start"]["record_order"], 4);
    assert_eq!(timing["stage3_approval_waits"][0]["end"]["record_order"], 6);
    let contract = NextOperationService::project_snapshot(&cycle, &snapshot).unwrap();
    let rendered = crate::next_operation_renderer::render_actionable(&contract,
        crate::next_operation_renderer::RenderContext {
            executable: "ody-bootstrap", database: &database, repository_root: None,
        }).unwrap();
    let rendered: serde_json::Value = serde_json::from_str(&rendered).unwrap();
    assert_eq!(rendered["observed_timing"], timing);
    println!("Case16 canonical cutoff61: request-to-cutoff=6773.769005s; Stage3 observed wait=29.816760s");
}

#[test]
fn case16_runtime_guidance_matches_the_stored_input_and_scope_consumer() {
    use ody_application::services::control_boundary_service::verification_runtime_directories;
    use ody_project_system::codex_hook::workspace_scope::{self, WorkspaceMode};

    for key in ["runtime_root", "runtime"] {
        let directory = TestDirectory::new();
        let fixture = seed_report_fixture_until(&directory.0, None, false, true);
        let relative = ".xavi/validation/cycle-1/stage8-attempt8/runtime";
        let runtime = fixture.bootstrap_root.join(relative);
        let work = json!({"runtime_paths":{key:runtime}}).to_string();
        let args = ["dispatch", "--db", fixture.canonical.to_str().unwrap(), "--cycle-id", "cycle-1",
            "--record-id", "case16-runtime", "--dispatch-id", "case16-runtime-dispatch",
            "--logical-agent-id", "test", "--purpose", "Verify runtime declaration scope",
            "--repo-root", fixture.bootstrap_root.to_str().unwrap()].map(str::to_owned);
        crate::canonical_cycle_entrypoint::run_protected(&args, work.as_bytes().to_vec()).unwrap();
        let (records, _) = c18_snapshot(&fixture.canonical);
        let injection = CompleteDelegatedInjection::decode(records.last().unwrap().source().payload()).unwrap();
        assert_eq!(injection.stage_work_input(), work);
        let directories = verification_runtime_directories(injection.stage_work_input(),
            fixture.bootstrap_root.to_str().unwrap(), "cycle-1", 8);
        assert_eq!(directories.contains(&relative.to_owned()), key == "runtime_root");
        let fields = ody_domain::canonical_delegation::read_delegated_prompt_fields(injection.exact_prompt()).unwrap();
        let cautions = fields.iter().find(|(name, _)| *name == "cautions").unwrap().1;
        assert!(cautions.contains(&format!("effective Ody runtime directories relative to BootstrapRoot: {}",
            serde_json::to_string(&directories).unwrap())));
        assert!(cautions.contains("runtime is not a supported key"));
        for may_create in [true, false] {
            let input = CodexHookInput::parse(serde_json::to_vec(&json!({
                "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse",
                "tool_name":"Bash", "tool_use_id":"runtime", "cwd":fixture.project_root,
                "tool_input":{"command":format!("mkdir -p '{}'", runtime.display())},
            })).unwrap()).unwrap();
            assert_eq!(workspace_scope::pre(&input, &fixture.bootstrap_root, &fixture.project_root,
                WorkspaceMode::WorkCycle, &[], &[], &directories, may_create).is_none(),
                key == "runtime_root" && may_create);
        }
        crate::canonical_cycle_entrypoint::run_protected(&args, work.as_bytes().to_vec()).unwrap();
        assert_eq!(c18_snapshot(&fixture.canonical).0, records);
    }
}
