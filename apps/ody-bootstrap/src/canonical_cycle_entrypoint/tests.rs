use std::cell::RefCell;
use std::fs;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;
use ody_application::ports::canonical_evidence_store::{
    CanonicalCommitReceipt, CanonicalEvidenceStore, CommitDisposition,
};
use ody_application::services::canonical_evidence_service::CanonicalEvidenceService;
use ody_application::services::control_boundary_service::ControlBoundaryService;
use ody_domain::canonical_close::{
    FinalReportEvidence, FinalReportEvidenceInput, FinalReportOutcome,
    Stage10ReportAccessObservationV1, Stage10ReportAccessUnavailableCodeV1,
};
use ody_domain::canonical_control::{PlanAuthorityLink, RecoveryAuthority, RecoveryIntegrity};
use ody_domain::canonical_cycle::{
    CanonicalStage, CycleState, JudgmentKind, NextDecision, WaitReason,
};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjection, CompleteDelegatedInjectionInput, DelegatedPlanAuthority,
    ReportInjectionContract, STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT,
    STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V2, Stage9ReporterContractVersion,
};
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
    CycleStateFingerprint, PersistedCycleAction, ProvenanceRef, RuntimeProvenance, Sha256Digest,
};
use ody_evidence_db::canonical_evidence::sqlite_canonical_evidence_store::SqliteCanonicalEvidenceStore;
use ody_project_system::codex_hook::{ActiveCycleContext, CodexHookInput, route_compact};

use crate::next_operation_renderer::RenderContext;
use crate::next_operation_renderer::tests::{
    CYCLE_ID, counting_store, final_report_state, launch_fixture, rendered_final_close_for_test,
};

use crate::CliOptions;

use super::{
    FinalCloseCompletion, PlanDecision, PromptExpectation, ProtectedMutationOutcome,
    append_current_final_close, append_plan_decision, delegated_execution_contract,
    exact_summary_body, judgment, nondelegated_mutation_subject, nondelegated_replay_source,
    normal_final_close_fields, require_non_terminal_plan_stdin, run, stage9_reporter_declaration,
    stored_dispatch_injection, validate_exact_plan_input, validate_final_close_replay_fields,
    write_exact_prompt, write_final_close_completion, write_status,
};

static CASE13_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

struct Case13Database {
    directory: PathBuf,
    path: PathBuf,
}

impl Case13Database {
    fn new() -> Self {
        let sequence = CASE13_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir()
            .join(format!("ody-case13-entrypoint-{}-{sequence}", std::process::id()));
        fs::create_dir(&directory).expect("Case 13 test directory should be created");
        let path = directory.join("canonical.sqlite3");
        Self { directory, path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Case13Database {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn case13_source(
    record_id: &str,
    stage: CanonicalStage,
    role: CanonicalRole,
    kind: CanonicalSourceKind,
    related: &[&str],
    payload: Vec<u8>,
) -> CanonicalSourceEnvelope {
    CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: record_id.to_owned(),
            cycle_id: "case13-cycle".to_owned(),
            source_ref: format!("case13:{record_id}"),
            stage,
            role,
            kind,
            captured_at: format!("2026-08-23T12:00:{record_id}+09:00"),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", "case13-session").unwrap(),
                ProvenanceRef::known("runtime_turn_ref", format!("turn:{record_id}")).unwrap(),
                ProvenanceRef::known(
                    "logical_agent_id",
                    if role == CanonicalRole::User { "case13-user" } else { "case13-root" },
                )
                .unwrap(),
                if role == CanonicalRole::User {
                    ProvenanceRef::NotApplicable
                } else {
                    ProvenanceRef::Unavailable
                },
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: related.iter().map(|value| (*value).to_owned()).collect(),
        },
        payload,
    )
    .unwrap()
}

fn case13_stage_two_control(
    database: &Case13Database,
) -> (ControlBoundaryService, RecoveryAuthority) {
    let authority = RecoveryAuthority::new("/case13", "case13-session", "case13-root").unwrap();
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::create_new(database.path()).unwrap(),
    ));
    control
        .append_request(
            "case13-cycle",
            &case13_source(
                "request",
                CanonicalStage::UserRequest,
                CanonicalRole::User,
                CanonicalSourceKind::UserBoundary,
                &[],
                b"case13 request".to_vec(),
            ),
            &authority,
        )
        .unwrap();
    control
        .append_nondelegated_judgment(
            "case13-cycle",
            case13_source(
                "request-judgment",
                CanonicalStage::UserRequest,
                CanonicalRole::Orchestra,
                CanonicalSourceKind::OrchestraJudgment,
                &["request"],
                b"accepted".to_vec(),
            ),
            JudgmentKind::RequestAccepted,
            "accepted",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .unwrap();
    (control, authority)
}

#[test]
fn status_preserves_keys_from_one_inspect() {
    let (store, reads) = counting_store(Vec::new());
    let mut output = Vec::new();
    write_status(
        store,
        "status-cycle",
        RenderContext {
            executable: "/opt/ody/ody-bootstrap",
            database: "/tmp/status.sqlite3",
            repository_root: None,
        },
        false,
        &mut output,
    )
    .expect("empty snapshot status should render");
    assert_eq!(reads.load(Ordering::SeqCst), 1);

    let value: Value = serde_json::from_slice(&output).expect("status output must be JSON");
    assert_eq!(value["cycle_id"], "status-cycle");
    assert_eq!(value["row_count"], 0);
    assert_eq!(value["state"], format!("{:?}", CycleState::start().view()));
    assert_eq!(value["next_operation"]["schema"], "xavi.next_operation.v1");
    assert_eq!(value["next_operation"]["snapshot"]["head_order"], 0);
    assert_eq!(
        value["next_operation"]["refresh_argv"],
        serde_json::json!([
            "cycle",
            "status",
            "--db",
            "/tmp/status.sqlite3",
            "--cycle-id",
            "status-cycle",
            "--repo-root",
            null,
            "--format",
            "actionable"
        ])
    );
    assert_eq!(
        value["next_operation"]["refresh_argv_bindings"][0],
        serde_json::json!({
            "index": 7,
            "input": "repository_root",
            "origin": "Known",
            "choices": [],
            "resolved": false,
            "value": null,
            "omission_span": {"start": 6, "end_exclusive": 8}
        })
    );
}

#[test]
fn judgment_accepts_boundary_choices_with_exact_next_decisions() {
    assert_eq!(
        judgment("clarification-required", CanonicalStage::Review)
            .expect("clarification must be a valid parser choice"),
        (
            JudgmentKind::ClarificationRequired,
            NextDecision::Wait {
                reason: WaitReason::UserClarification,
                resume_at: CanonicalStage::Review,
            },
        )
    );
}

#[test]
fn plan_stdin_guard_rejects_terminal_and_allows_non_terminal_input() {
    let error = require_non_terminal_plan_stdin(true)
        .expect_err("interactive plan stdin must fail closed before any read");
    assert_eq!(error.to_string(), "cycle plan stdin must be a non-terminal pipe or redirection");
    require_non_terminal_plan_stdin(false)
        .expect("a non-terminal pipe keeps the exact existing byte-input path available");
}

#[test]
fn case4_public_cycle_route_rejects_every_mutation_before_dispatch() {
    for command in [
        "create",
        "plan",
        "judge",
        "approve",
        "correct",
        "dispatch",
        "delegation-recovery",
        "report-close",
        "stage9-close",
        "report-presentation",
        "final-close",
    ] {
        let error = run(&[command.to_owned()])
            .expect_err("public cycle mutation must fail closed before option parsing");
        assert_eq!(
            error.to_string(),
            format!("싸이클 변경 명령 {command:?}에는 보호 훅의 실행 승인이 필요합니다")
        );
    }
}

#[test]
fn case4_protected_mutation_outcome_distinguishes_fresh_and_exact_replay_receipts() {
    for (disposition, expected) in [
        (CommitDisposition::Appended, ProtectedMutationOutcome::FreshExecution),
        (CommitDisposition::AlreadyPresent, ProtectedMutationOutcome::ExactStoredReplay),
    ] {
        let receipt = CanonicalCommitReceipt::new(
            disposition,
            NonZeroU64::new(1).unwrap(),
            Sha256Digest::of_payload(b"protected-outcome"),
            CycleStateFingerprint::of(CycleState::start()),
        );
        assert_eq!(ProtectedMutationOutcome::from_receipt(receipt), expected);
    }
}

#[test]
fn exact_plan_input_accepts_unicode_and_newline_bytes() {
    let raw_plan = "로컬 AI 에이전트 최소 틀\n의존성은 안쪽으로 향한다.\n".as_bytes().to_vec();
    let expected_sha256 = Sha256Digest::of_payload(&raw_plan).to_string();

    let plan = validate_exact_plan_input(
        raw_plan.clone(),
        &expected_sha256,
        raw_plan.len(),
        "stage2-plan-v2",
    )
    .expect("the exact authoritative Unicode and newline bytes must validate");

    assert_eq!(plan.orchestra_plan().as_bytes(), raw_plan);
}

#[test]
fn exact_plan_input_rejects_wrong_byte_length_before_hash_validation() {
    let raw_plan = "계획\n".as_bytes().to_vec();
    let expected_sha256 = Sha256Digest::of_payload(&raw_plan).to_string();

    let error = validate_exact_plan_input(
        raw_plan.clone(),
        &expected_sha256,
        raw_plan.len() + 1,
        "stage2-plan-v2",
    )
    .expect_err("a changed byte length must fail closed");

    assert_eq!(error.to_string(), "cycle plan stdin byte length does not match --plan-byte-length");
}

#[test]
fn exact_plan_input_rejects_same_length_changed_bytes_by_hash() {
    let authoritative = b"plan v1\n";
    let transported = b"plan v2\n".to_vec();
    assert_eq!(transported.len(), authoritative.len());
    let expected_sha256 = Sha256Digest::of_payload(authoritative).to_string();

    let error = validate_exact_plan_input(
        transported.clone(),
        &expected_sha256,
        transported.len(),
        "stage2-plan-v2",
    )
    .expect_err("same-length changed bytes must fail the digest check");

    assert_eq!(error.to_string(), "cycle plan stdin SHA-256 does not match --plan-sha256");
}

#[test]
fn nondelegated_plan_replay_preserves_stored_relation_before_new_semantics() {
    let database = Case13Database::new();
    let authority = RecoveryAuthority::new("/case13", "case13-session", "case13-root").unwrap();
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::create_new(database.path()).unwrap(),
    ));
    let request = case13_source(
        "request",
        CanonicalStage::UserRequest,
        CanonicalRole::User,
        CanonicalSourceKind::UserBoundary,
        &[],
        b"case13 request".to_vec(),
    );
    control.append_request("case13-cycle", &request, &authority).unwrap();
    let stage_two = control
        .append_nondelegated_judgment(
            "case13-cycle",
            case13_source(
                "request-judgment",
                CanonicalStage::UserRequest,
                CanonicalRole::Orchestra,
                CanonicalSourceKind::OrchestraJudgment,
                &["request"],
                b"accepted".to_vec(),
            ),
            JudgmentKind::RequestAccepted,
            "accepted",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .unwrap()
        .transition()
        .next_state();

    let pre = CodexHookInput::parse(
        br#"{"session_id":"case13-session","turn_id":"turn:compact","hook_event_name":"PreCompact","trigger":"auto"}"#,
    )
    .unwrap();
    let pre_context =
        ActiveCycleContext::new("case13-cycle", CanonicalStage::OrchestraPlan, "request-judgment")
            .unwrap();
    route_compact(&pre, Some(&pre_context), "2026-08-23T12:10:00+09:00", &control).unwrap();
    let evidence = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    );
    let pre_id = evidence
        .read_cycle("case13-cycle")
        .unwrap()
        .last()
        .unwrap()
        .source()
        .record_id()
        .to_owned();
    drop(evidence);
    let post = CodexHookInput::parse(
        br#"{"session_id":"case13-session","turn_id":"turn:compact","hook_event_name":"PostCompact","trigger":"auto"}"#,
    )
    .unwrap();
    let post_context =
        ActiveCycleContext::new("case13-cycle", CanonicalStage::OrchestraPlan, pre_id).unwrap();
    route_compact(&post, Some(&post_context), "2026-08-23T12:10:01+09:00", &control).unwrap();
    drop(control);

    let evidence = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    );
    let records = evidence.read_cycle("case13-cycle").unwrap();
    let physical_post = records.last().unwrap().source().record_id().to_owned();
    assert_eq!(
        nondelegated_mutation_subject(&records, records.len()).unwrap().source().record_id(),
        "request-judgment",
    );

    let semantic_plan = case13_source(
        "semantic-plan",
        CanonicalStage::OrchestraPlan,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraPlan,
        &["request-judgment"],
        DelegatedPlanAuthority::new("semantic plan", "r1").unwrap().encode(),
    );
    ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    ))
    .append_plan("case13-cycle", &semantic_plan)
    .unwrap();
    let records = evidence.read_cycle("case13-cycle").unwrap();
    assert_eq!(
        records.last().unwrap().source().related_source_record_ids(),
        ["request-judgment".to_owned()],
    );

    let historical_payload = DelegatedPlanAuthority::new("historical plan", "r1").unwrap().encode();
    let stored_plan = case13_source(
        "stored-plan",
        CanonicalStage::OrchestraPlan,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraPlan,
        &[&physical_post],
        historical_payload.clone(),
    );
    evidence.append_source(stage_two, 5, stored_plan).unwrap();
    let records = evidence.read_cycle("case13-cycle").unwrap();
    let existing = &records[5];
    let replay = nondelegated_replay_source(
        existing,
        "stored-plan",
        "case13-cycle",
        CanonicalStage::OrchestraPlan,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraPlan,
        historical_payload,
    )
    .unwrap();
    assert_eq!(replay.related_source_record_ids(), existing.source().related_source_record_ids(),);
    assert_eq!(replay.captured_at(), existing.source().captured_at());
    assert_eq!(replay.runtime(), existing.source().runtime());
    assert_eq!(replay.source_ref(), existing.source().source_ref());
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    ));
    assert_eq!(
        control.append_plan("case13-cycle", &replay).unwrap().disposition(),
        CommitDisposition::AlreadyPresent,
    );
    let changed = nondelegated_replay_source(
        existing,
        "stored-plan",
        "case13-cycle",
        CanonicalStage::OrchestraPlan,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraPlan,
        DelegatedPlanAuthority::new("changed plan", "r1").unwrap().encode(),
    )
    .unwrap();
    assert!(control.append_plan("case13-cycle", &changed).is_err());
    assert_eq!(physical_post, existing.source().related_source_record_ids()[0]);
}

#[test]
fn stage_two_retry_plan_requires_current_activation_and_recovers_exactly() {
    let database = Case13Database::new();
    let authority = RecoveryAuthority::new("/case13", "case13-session", "case13-root").unwrap();
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::create_new(database.path()).unwrap(),
    ));
    control
        .append_request(
            "case13-cycle",
            &case13_source(
                "request",
                CanonicalStage::UserRequest,
                CanonicalRole::User,
                CanonicalSourceKind::UserBoundary,
                &[],
                b"case13 request".to_vec(),
            ),
            &authority,
        )
        .unwrap();
    control
        .append_nondelegated_judgment(
            "case13-cycle",
            case13_source(
                "request-judgment",
                CanonicalStage::UserRequest,
                CanonicalRole::Orchestra,
                CanonicalSourceKind::OrchestraJudgment,
                &["request"],
                b"accepted".to_vec(),
            ),
            JudgmentKind::RequestAccepted,
            "accepted",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .unwrap();
    control
        .append_plan(
            "case13-cycle",
            &case13_source(
                "plan-v1",
                CanonicalStage::OrchestraPlan,
                CanonicalRole::Orchestra,
                CanonicalSourceKind::OrchestraPlan,
                &["request-judgment"],
                DelegatedPlanAuthority::new("plan v1", "r1").unwrap().encode(),
            ),
        )
        .unwrap();
    control
        .append_nondelegated_judgment(
            "case13-cycle",
            case13_source(
                "plan-revision-required",
                CanonicalStage::OrchestraPlan,
                CanonicalRole::Orchestra,
                CanonicalSourceKind::OrchestraJudgment,
                &["plan-v1"],
                b"revise the plan".to_vec(),
            ),
            JudgmentKind::PlanRevisionRequired,
            "revise the plan",
            NextDecision::RetryCurrent,
        )
        .unwrap();

    let stale = case13_source(
        "plan-v2-stale",
        CanonicalStage::OrchestraPlan,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraPlan,
        &["request-judgment"],
        DelegatedPlanAuthority::new("plan v2", "r2").unwrap().encode(),
    );
    assert!(
        control.append_plan("case13-cycle", &stale).is_err(),
        "a prior Stage 2 activation must not authorize the current retry attempt",
    );

    let exact = case13_source(
        "plan-v2",
        CanonicalStage::OrchestraPlan,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraPlan,
        &["plan-revision-required"],
        DelegatedPlanAuthority::new("plan v2", "r2").unwrap().encode(),
    );
    assert_eq!(
        control.append_plan("case13-cycle", &exact).unwrap().disposition(),
        CommitDisposition::Appended,
    );
    let recovered = control.recover("case13-cycle", &authority).unwrap();
    assert_eq!(recovered.recovery_integrity(), RecoveryIntegrity::Exact);
    assert!(matches!(
        recovered.state().view(),
        ody_domain::canonical_cycle::CycleStateView::Active(attempt)
            if attempt.stage() == CanonicalStage::OrchestraPlan
    ));
}

#[test]
fn stage_two_plan_after_user_correction_requires_current_activation_and_recovers_exactly() {
    let database = Case13Database::new();
    let (control, authority) = case13_stage_two_control(&database);
    control
        .append_plan(
            "case13-cycle",
            &case13_source(
                "plan-v1",
                CanonicalStage::OrchestraPlan,
                CanonicalRole::Orchestra,
                CanonicalSourceKind::OrchestraPlan,
                &["request-judgment"],
                DelegatedPlanAuthority::new("plan v1", "r1").unwrap().encode(),
            ),
        )
        .unwrap();
    control
        .append_nondelegated_judgment(
            "case13-cycle",
            case13_source(
                "plan-ready",
                CanonicalStage::OrchestraPlan,
                CanonicalRole::Orchestra,
                CanonicalSourceKind::OrchestraJudgment,
                &["plan-v1"],
                b"plan ready".to_vec(),
            ),
            JudgmentKind::PlanReadyForApproval,
            "plan ready",
            NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            },
        )
        .unwrap();
    let pending = case13_source(
        "pending-correction",
        CanonicalStage::UserApproval,
        CanonicalRole::User,
        CanonicalSourceKind::UserBoundary,
        &["plan-ready", "plan-v1"],
        r#"{"session_id":"case13-session","turn_id":"turn:pending-correction","hook_event_name":"UserPromptSubmit","prompt":"작업_계속) 계획 수정"}"#
            .as_bytes()
            .to_vec(),
    );
    control.capture_plan_decision("case13-cycle", &pending).unwrap();
    let correction = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "correction".to_owned(),
            cycle_id: "case13-cycle".to_owned(),
            source_ref: "case13:correction".to_owned(),
            stage: CanonicalStage::UserApproval,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: pending.captured_at().to_owned(),
            runtime: pending.runtime().clone(),
            related_source_record_ids: vec![
                "plan-ready".to_owned(),
                "plan-v1".to_owned(),
                "pending-correction".to_owned(),
            ],
        },
        pending.payload().to_vec(),
    )
    .unwrap();
    control
        .resume_correction(
            "case13-cycle",
            correction,
            &PlanAuthorityLink::new("plan-v1", "r1", "corrected scope").unwrap(),
        )
        .unwrap();
    control
        .append_nondelegated_judgment(
            "case13-cycle",
            case13_source(
                "correction-requires-stage2",
                CanonicalStage::UserApproval,
                CanonicalRole::Orchestra,
                CanonicalSourceKind::OrchestraJudgment,
                &["correction"],
                b"return to Stage 2".to_vec(),
            ),
            JudgmentKind::CorrectionRequiresStage2,
            "return to Stage 2",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .unwrap();

    let stale = case13_source(
        "plan-v2-stale",
        CanonicalStage::OrchestraPlan,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraPlan,
        &["request-judgment"],
        DelegatedPlanAuthority::new("plan v2", "r2").unwrap().encode(),
    );
    assert!(
        control.append_plan("case13-cycle", &stale).is_err(),
        "the initial Stage 2 activation must not authorize the corrected Stage 2 plan",
    );

    let exact = case13_source(
        "plan-v2",
        CanonicalStage::OrchestraPlan,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraPlan,
        &["correction-requires-stage2"],
        DelegatedPlanAuthority::new("plan v2", "r2").unwrap().encode(),
    );
    assert_eq!(
        control.append_plan("case13-cycle", &exact).unwrap().disposition(),
        CommitDisposition::Appended,
    );
    let recovered = control.recover("case13-cycle", &authority).unwrap();
    assert_eq!(recovered.recovery_integrity(), RecoveryIntegrity::Exact);
}

#[test]
fn nondelegated_judgment_replay_preserves_stored_relation_and_conflicts_on_changes() {
    let database = Case13Database::new();
    let authority = RecoveryAuthority::new("/case13", "case13-session", "case13-root").unwrap();
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::create_new(database.path()).unwrap(),
    ));
    control
        .append_request(
            "case13-cycle",
            &case13_source(
                "request",
                CanonicalStage::UserRequest,
                CanonicalRole::User,
                CanonicalSourceKind::UserBoundary,
                &[],
                b"case13 request".to_vec(),
            ),
            &authority,
        )
        .unwrap();
    drop(control);
    let stored_payload = b"historical judgment".to_vec();
    let stored = case13_source(
        "stored-judgment",
        CanonicalStage::UserRequest,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraJudgment,
        &["request", "request"],
        stored_payload.clone(),
    );
    CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    )
    .append_judgment(
        CycleState::start(),
        1,
        stored,
        JudgmentKind::RequestAccepted,
        "historical action",
        NextDecision::Enter(CanonicalStage::OrchestraPlan),
    )
    .unwrap();
    let records = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    )
    .read_cycle("case13-cycle")
    .unwrap();
    let existing = &records[1];
    let replay = nondelegated_replay_source(
        existing,
        "stored-judgment",
        "case13-cycle",
        CanonicalStage::UserRequest,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraJudgment,
        stored_payload,
    )
    .unwrap();
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    ));
    assert_eq!(
        control
            .append_nondelegated_judgment(
                "case13-cycle",
                replay.clone(),
                JudgmentKind::RequestAccepted,
                "historical action",
                NextDecision::Enter(CanonicalStage::OrchestraPlan),
            )
            .unwrap()
            .receipt()
            .disposition(),
        CommitDisposition::AlreadyPresent,
    );
    let changed_payload = nondelegated_replay_source(
        existing,
        "stored-judgment",
        "case13-cycle",
        CanonicalStage::UserRequest,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraJudgment,
        b"changed payload".to_vec(),
    )
    .unwrap();
    assert!(
        control
            .append_nondelegated_judgment(
                "case13-cycle",
                changed_payload,
                JudgmentKind::RequestAccepted,
                "historical action",
                NextDecision::Enter(CanonicalStage::OrchestraPlan),
            )
            .is_err()
    );
    assert!(
        control
            .append_nondelegated_judgment(
                "case13-cycle",
                replay,
                JudgmentKind::ClarificationRequired,
                "changed action",
                NextDecision::Wait {
                    reason: WaitReason::UserClarification,
                    resume_at: CanonicalStage::UserRequest,
                },
            )
            .is_err()
    );
}

#[test]
fn plan_decision_entry_replays_exact_and_rejects_changed_action_or_link() {
    let database = Case13Database::new();
    let authority = RecoveryAuthority::new("/case13", "case13-session", "case13-root").unwrap();
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::create_new(database.path()).unwrap(),
    ));
    control
        .append_request(
            "case13-cycle",
            &case13_source(
                "request",
                CanonicalStage::UserRequest,
                CanonicalRole::User,
                CanonicalSourceKind::UserBoundary,
                &[],
                b"case13 request".to_vec(),
            ),
            &authority,
        )
        .unwrap();
    control
        .append_nondelegated_judgment(
            "case13-cycle",
            case13_source(
                "request-judgment",
                CanonicalStage::UserRequest,
                CanonicalRole::Orchestra,
                CanonicalSourceKind::OrchestraJudgment,
                &["request"],
                b"accepted".to_vec(),
            ),
            JudgmentKind::RequestAccepted,
            "accepted",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .unwrap();
    control
        .append_plan(
            "case13-cycle",
            &case13_source(
                "plan",
                CanonicalStage::OrchestraPlan,
                CanonicalRole::Orchestra,
                CanonicalSourceKind::OrchestraPlan,
                &["request-judgment"],
                DelegatedPlanAuthority::new("case13 plan", "r1").unwrap().encode(),
            ),
        )
        .unwrap();
    control
        .append_nondelegated_judgment(
            "case13-cycle",
            case13_source(
                "plan-ready",
                CanonicalStage::OrchestraPlan,
                CanonicalRole::Orchestra,
                CanonicalSourceKind::OrchestraJudgment,
                &["plan"],
                b"plan ready".to_vec(),
            ),
            JudgmentKind::PlanReadyForApproval,
            "plan ready",
            NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            },
        )
        .unwrap();
    let pending = case13_source(
        "pending",
        CanonicalStage::UserApproval,
        CanonicalRole::User,
        CanonicalSourceKind::UserBoundary,
        &["plan-ready", "plan"],
        r#"{"session_id":"case13-session","turn_id":"turn:pending","hook_event_name":"UserPromptSubmit","prompt":"작업_계속) 승인"}"#.as_bytes().to_vec(),
    );
    control.capture_plan_decision("case13-cycle", &pending).unwrap();
    let approval = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "approval".to_owned(),
            cycle_id: "case13-cycle".to_owned(),
            source_ref: "case13:approval".to_owned(),
            stage: CanonicalStage::UserApproval,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserApproval,
            captured_at: pending.captured_at().to_owned(),
            runtime: pending.runtime().clone(),
            related_source_record_ids: vec![
                "plan-ready".to_owned(),
                "plan".to_owned(),
                "pending".to_owned(),
            ],
        },
        pending.payload().to_vec(),
    )
    .unwrap();
    control
        .resume_approval(
            "case13-cycle",
            approval,
            &PlanAuthorityLink::new("plan", "r1", "approved scope").unwrap(),
        )
        .unwrap();
    drop(control);

    let args = |scope: &str| {
        [
            "--db",
            database.path().to_str().unwrap(),
            "--cycle-id",
            "case13-cycle",
            "--record-id",
            "approval",
            "--revision",
            "r1",
            "--approved-scope",
            scope,
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>()
    };
    append_plan_decision(&args("approved scope"), PlanDecision::Approval).unwrap();
    assert!(append_plan_decision(&args("approved scope"), PlanDecision::Correction).is_err());
    assert!(append_plan_decision(&args("changed scope"), PlanDecision::Approval).is_err());
    assert_eq!(
        CanonicalEvidenceService::new(
            SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
        )
        .read_cycle("case13-cycle")
        .unwrap()
        .len(),
        6,
    );
}

#[test]
fn prompt_outputs_exact_bytes_and_rejects_stale_contract() {
    let fixture = launch_fixture();
    let expected = PromptExpectation {
        snapshot_head_order: fixture.records.len() as u64,
        snapshot_head_hash: fixture.snapshot_head_hash.clone(),
        dispatch_id: fixture.dispatch_id.clone(),
        injection_record_id: fixture.injection_record_id.clone(),
        prompt_sha256: fixture.prompt_sha256.clone(),
        prompt_byte_length: fixture.exact_prompt.len(),
    };
    let (store, reads) = counting_store(fixture.records.clone());
    let mut output = Vec::new();
    write_exact_prompt(store, CYCLE_ID, &expected, None, false, &mut output)
        .expect("matching six-field expectation should expose the exact prompt");
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(output, fixture.exact_prompt);
    let injection = stored_dispatch_injection(fixture.records.last().unwrap().source()).unwrap();
    let fields_files = Case13Database::new();
    for root in [Some(fields_files.directory.as_path()), None] {
        let (store, reads) = counting_store(fixture.records.clone());
        let mut output = Vec::new();
        write_exact_prompt(store, CYCLE_ID, &expected, root, true, &mut output).unwrap();
        let fields: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(fields["fields"]["stage_work_input"], injection.stage_work_input());
        assert_eq!(fields["fields"]["expected_output"], injection.expected_output());
        assert_eq!(fields["prompt_sha256"], fixture.prompt_sha256);
        assert_eq!(fields["prompt_byte_length"], fixture.exact_prompt.len());
        assert!(
            fields.get("prompt_file").is_none(),
            "content review must not request another file read"
        );
        assert_eq!(reads.load(Ordering::SeqCst), 1);
    }

    let mut stale_expectations = Vec::new();
    let files = Case13Database::new();
    let mut stale = expected.clone();
    stale.snapshot_head_order += 1;
    stale_expectations.push(stale);
    let mut stale = expected.clone();
    stale.snapshot_head_hash.push('0');
    stale_expectations.push(stale);
    let mut stale = expected.clone();
    stale.dispatch_id.push_str("-stale");
    stale_expectations.push(stale);
    let mut stale = expected.clone();
    stale.injection_record_id.push_str("-stale");
    stale_expectations.push(stale);
    let mut stale = expected.clone();
    stale.prompt_sha256.push('0');
    stale_expectations.push(stale);
    let mut stale = expected.clone();
    stale.prompt_byte_length += 1;
    stale_expectations.push(stale);

    for stale in stale_expectations {
        for (root, include_fields) in [
            (None, false),
            (None, true),
            (Some(files.directory.as_path()), false),
            (Some(files.directory.as_path()), true),
        ] {
            let (store, reads) = counting_store(fixture.records.clone());
            let mut output = Vec::new();
            let error =
                write_exact_prompt(store, CYCLE_ID, &stale, root, include_fields, &mut output)
                    .expect_err("one changed binding field must fail closed");
            assert_eq!(error.to_string(), "다음 작업 계약이 오래됐습니다");
            assert!(output.is_empty());
            assert_eq!(reads.load(Ordering::SeqCst), 1);
            assert!(!files.directory.join(".xavi").exists());
        }
    }
}

#[test]
fn prompt_file_reference_restores_exact_reservation_bytes_without_canonical_writes() {
    let fixture = launch_fixture();
    let files = Case13Database::new();
    let stored = fixture.records.last().unwrap();
    let injection = stored_dispatch_injection(stored.source()).unwrap();
    let receipt = CanonicalCommitReceipt::new(
        CommitDisposition::AlreadyPresent,
        stored.order(),
        stored.source().envelope_hash(),
        stored.after_state(),
    );
    let mut reservation_output = Vec::new();
    super::write_dispatch_reservation(
        CYCLE_ID,
        &injection,
        &receipt,
        Some(&files.directory),
        &mut reservation_output,
    )
    .unwrap();
    let reservation: Value = serde_json::from_slice(&reservation_output).unwrap();
    let file = PathBuf::from(reservation["prompt_file"]["path"].as_str().unwrap());
    assert_eq!(
        file,
        files
            .directory
            .join(".xavi/codex-hooks/delegated-inputs")
            .join(format!("{}.txt", fixture.prompt_sha256))
    );
    assert_eq!(fs::read(&file).unwrap(), fixture.exact_prompt);
    assert_eq!(reservation["purpose"], injection.purpose());
    assert!(reservation.get("exact_prompt").is_none());
    assert_ne!(reservation["prompt_file"]["sha256"], fixture.injection_hash);

    let project = files.directory.join("project");
    fs::create_dir(&project).unwrap();
    let canonical_root = fs::canonicalize(&files.directory).unwrap();
    let canonical_project = fs::canonicalize(&project).unwrap();
    let prefix = reservation["prompt_file"]["shell_command_prefix"].as_str().unwrap();
    let event = ody_project_system::codex_hook::CodexHookInput::parse(serde_json::to_vec(&serde_json::json!({
        "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse",
        "tool_name":"Bash", "tool_use_id":"prompt-reader", "cwd":files.directory,
        "tool_input":{"command":format!("{prefix}python3 -c 'print(1)'")},
    })).unwrap()).unwrap();
    assert!(ody_project_system::codex_hook::workspace_scope::pre(
        &event, &canonical_root, &canonical_project,
        ody_project_system::codex_hook::workspace_scope::WorkspaceMode::WorkCycle, &[], &[], &[], false,
    ).is_none(), "published shell prefix must work with actual command-only host input");
    fs::remove_dir(&project).unwrap();

    let expected = PromptExpectation {
        snapshot_head_order: fixture.records.len() as u64,
        snapshot_head_hash: fixture.snapshot_head_hash.clone(),
        dispatch_id: fixture.dispatch_id.clone(),
        injection_record_id: fixture.injection_record_id.clone(),
        prompt_sha256: fixture.prompt_sha256.clone(),
        prompt_byte_length: fixture.exact_prompt.len(),
    };
    for remove in [false, true] {
        if remove {
            fs::remove_file(&file).unwrap();
        } else {
            fs::write(&file, b"changed cache").unwrap();
        }
        let (store, reads) = counting_store(fixture.records.clone());
        let mut output = Vec::new();
        write_exact_prompt(store, CYCLE_ID, &expected, Some(&files.directory), false, &mut output)
            .unwrap();
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        assert_eq!(fs::read(&file).unwrap(), fixture.exact_prompt);
        let reference: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(reference["prompt_file"], reservation["prompt_file"]);
        assert_eq!(reference["purpose"], injection.purpose());
        assert!(reference.get("exact_prompt").is_none());
    }
    assert!(!files.directory.join("project").exists());
}

#[test]
fn prompt_file_rejects_hash_mismatch_and_redirected_cache_paths() {
    let files = Case13Database::new();
    let prompt = "원문\nkeep exact bytes\r\n".as_bytes();
    let hash = Sha256Digest::of_payload(prompt);
    let error = crate::delegated_prompt_file::materialize(
        &files.directory,
        prompt,
        Sha256Digest::of_payload(b"injection"),
    )
    .unwrap_err();
    assert!(error.to_string().contains("expected SHA-256"));
    assert!(!files.directory.join(".xavi").exists());

    crate::delegated_prompt_file::materialize(&files.directory, prompt, hash).unwrap();
    let path = crate::delegated_prompt_file::path(&files.directory, hash);
    assert_eq!(fs::read(&path).unwrap(), prompt);
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(
        crate::delegated_prompt_file::materialize(&files.directory, prompt, hash)
            .unwrap_err()
            .to_string()
            .contains("regular non-symlink file")
    );
    fs::remove_dir(&path).unwrap();
    #[cfg(unix)]
    {
        let outside = files.directory.join("outside.txt");
        fs::write(&outside, b"preserve outside file").unwrap();
        std::os::unix::fs::symlink(&outside, &path).unwrap();
        assert!(crate::delegated_prompt_file::materialize(&files.directory, prompt, hash).is_err());
        assert_eq!(fs::read(outside).unwrap(), b"preserve outside file");
        fs::remove_file(&path).unwrap();
        let cache_directory = path.parent().unwrap();
        fs::remove_dir(cache_directory).unwrap();
        std::os::unix::fs::symlink(&files.directory, cache_directory).unwrap();
        assert!(crate::delegated_prompt_file::materialize(&files.directory, prompt, hash).is_err());
        assert!(!files.directory.join(format!("{hash}.txt")).exists());
    }
}

#[test]
fn stored_dispatch_replay_preserves_new_and_old_full_input_and_prompt_bytes() {
    let fixture = launch_fixture();
    let stored = fixture
        .records
        .iter()
        .find(|record| record.source().record_id() == fixture.injection_record_id)
        .expect("launch fixture must retain its injection source");
    let current = stored_dispatch_injection(stored.source()).unwrap();
    assert_eq!(current.encode(), stored.source().payload());
    assert_eq!(current.exact_prompt(), fixture.exact_prompt);
    assert_eq!(
        CompleteDelegatedInjection::decode(stored.source().payload()).unwrap().stage_work_input(),
        current.stage_work_input(),
    );

    let stage_two = CycleState::start()
        .apply_judgment(
            JudgmentKind::RequestAccepted,
            "accepted",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .unwrap()
        .next_state();
    let waiting = stage_two
        .apply_judgment(
            JudgmentKind::PlanReadyForApproval,
            "ready",
            NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            },
        )
        .unwrap()
        .next_state();
    let stage_four = waiting
        .resume_wait(WaitReason::UserApproval)
        .unwrap()
        .apply_judgment(
            JudgmentKind::Approved,
            "approved",
            NextDecision::Enter(CanonicalStage::ImplementationPlanning),
        )
        .unwrap()
        .next_state();
    let stage_five = stage_four
        .apply_judgment(
            JudgmentKind::AcceptedForCodegen,
            "codegen",
            NextDecision::Enter(CanonicalStage::Implementation),
        )
        .unwrap()
        .next_state();
    let legacy = CompleteDelegatedInjection::new(
        stage_five,
        CompleteDelegatedInjectionInput {
            cycle_id: "case13-cycle".to_owned(),
            dispatch_id: "legacy-dispatch".to_owned(),
            target_role: CanonicalRole::Codegen,
            logical_agent_id: "legacy_code".to_owned(),
            expected_logical_parent_id: "case13-root".to_owned(),
            expected_runtime_session_id: "case13-session".to_owned(),
            expected_runtime_turn_id: "turn:legacy".to_owned(),
            purpose: "legacy purpose".to_owned(),
            relevant_context: "legacy context".to_owned(),
            work_information: "legacy caller input\nwith exact bytes".to_owned(),
            expected_output: "legacy output".to_owned(),
            approved_scope: "legacy scope".to_owned(),
            approval_evidence_record_id: "legacy-approval".to_owned(),
            orchestra_plan: "legacy plan".to_owned(),
            orchestra_plan_revision: "legacy-r1".to_owned(),
            orchestra_plan_record_id: "legacy-plan".to_owned(),
            stage_work_input: "legacy caller input\nwith exact bytes".to_owned(),
            architecture_constraints: "dependencies inward".to_owned(),
            existing_structure_constraints: "preserve structure".to_owned(),
            cautions: "legacy caution".to_owned(),
            key_information: "legacy key information".to_owned(),
            previous_judgment_record_id: "legacy-codegen".to_owned(),
            previous_next_decision: NextDecision::Enter(CanonicalStage::Implementation),
            report_contract: ReportInjectionContract::NotApplicable,
            success_criteria: "legacy success".to_owned(),
            stop_criteria: "legacy stop".to_owned(),
        },
    )
    .unwrap();
    let legacy_source = case13_source(
        "legacy-injection",
        CanonicalStage::Implementation,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::InjectionBundle,
        &["legacy-codegen"],
        legacy.encode(),
    );
    let replayed = stored_dispatch_injection(&legacy_source).unwrap();
    assert_eq!(replayed.encode(), legacy_source.payload());
    assert_eq!(replayed.work_information(), "legacy caller input\nwith exact bytes");
    assert_eq!(replayed.stage_work_input(), legacy.stage_work_input());
    assert_eq!(replayed.exact_prompt(), legacy.exact_prompt());
    let files = Case13Database::new();
    for injection in [&current, &replayed] {
        crate::delegated_prompt_file::materialize(
            &files.directory, injection.exact_prompt(), injection.prompt_hash(),
        ).unwrap();
        let file = crate::delegated_prompt_file::path(&files.directory, injection.prompt_hash());
        assert_eq!(fs::read(file).unwrap(), injection.exact_prompt());
    }

    let mut stage_nine = stage_five;
    for (kind, next) in [
        (JudgmentKind::AcceptedForReview, NextDecision::Enter(CanonicalStage::Review)),
        (JudgmentKind::AcceptedFixList, NextDecision::Enter(CanonicalStage::Correction)),
        (JudgmentKind::AcceptedForTest, NextDecision::Enter(CanonicalStage::Verification)),
        (JudgmentKind::AcceptedForReport, NextDecision::Enter(CanonicalStage::ReportClose)),
    ] {
        stage_nine = stage_nine
            .apply_judgment(kind, "advance historical V1 reporter fixture", next)
            .unwrap()
            .next_state();
    }
    let historical_v1_handoff =
        "XAVI_STAGE9_REPORTER_FILE_HANDOFF_V1\nREPORTER_INPUT_FILE_PATH\t/exact/stored/v1.md\n";
    let historical_v1 = CompleteDelegatedInjection::new_with_return_correlation(
        stage_nine,
        CompleteDelegatedInjectionInput {
            cycle_id: "case13-cycle".to_owned(),
            dispatch_id: "historical-v1-report".to_owned(),
            target_role: CanonicalRole::CycleReport,
            logical_agent_id: "historical_report".to_owned(),
            expected_logical_parent_id: "case13-root".to_owned(),
            expected_runtime_session_id: "case13-session".to_owned(),
            expected_runtime_turn_id: "turn:historical-report".to_owned(),
            purpose: "historical reporter".to_owned(),
            relevant_context: "historical context".to_owned(),
            work_information: "xavi.stage9-reporter-evidence.v1".to_owned(),
            expected_output: STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT.to_owned(),
            approved_scope: "historical scope".to_owned(),
            approval_evidence_record_id: "legacy-approval".to_owned(),
            orchestra_plan: "legacy plan".to_owned(),
            orchestra_plan_revision: "legacy-r1".to_owned(),
            orchestra_plan_record_id: "legacy-plan".to_owned(),
            stage_work_input: historical_v1_handoff.to_owned(),
            architecture_constraints: "dependencies inward".to_owned(),
            existing_structure_constraints: "preserve structure".to_owned(),
            cautions: "historical caution".to_owned(),
            key_information: "historical key information".to_owned(),
            previous_judgment_record_id: "accepted-stage8".to_owned(),
            previous_next_decision: NextDecision::Enter(CanonicalStage::ReportClose),
            report_contract: ReportInjectionContract::required(
                "accepted-stage8-canonical-prefix",
                "no-code-change",
                "explicit-unavailable",
                "structured-data-only",
                "not-applicable",
            ),
            success_criteria: "historical success".to_owned(),
            stop_criteria: "historical stop".to_owned(),
        },
    )
    .unwrap();
    let historical_source = case13_source(
        "historical-v1-injection",
        CanonicalStage::ReportClose,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::InjectionBundle,
        &["accepted-stage8"],
        historical_v1.encode(),
    );
    let replayed_v1 = stored_dispatch_injection(&historical_source).unwrap();
    assert_eq!(replayed_v1.encode(), historical_source.payload());
    assert_eq!(replayed_v1.stage_work_input(), historical_v1_handoff);
    assert_eq!(
        replayed_v1.stage9_reporter_contract_version(),
        Some(ody_domain::canonical_delegation::Stage9ReporterContractVersion::V1)
    );
}

#[test]
fn selected_stage9_version_drives_format_and_output_declaration() {
    for (version, expected_format, expected_output) in [
        (
            Stage9ReporterContractVersion::V1,
            "xavi.stage9-reporter-evidence.v1",
            STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT,
        ),
        (
            Stage9ReporterContractVersion::V2,
            "xavi.stage9-reporter-evidence.v2",
            STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V2,
        ),
        (
            Stage9ReporterContractVersion::V3,
            "xavi.stage9-reporter-evidence.v3",
            ody_domain::canonical_delegation::STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V3,
        ),
        (
            Stage9ReporterContractVersion::V4,
            "xavi.stage9-reporter-evidence.v4",
            ody_domain::canonical_delegation::STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V4,
        ),
    ] {
        assert_eq!(stage9_reporter_declaration(version), (expected_format, expected_output));
        assert_eq!(
            delegated_execution_contract(CanonicalStage::ReportClose, Some(version)).unwrap().0,
            expected_output
        );
    }
    assert!(delegated_execution_contract(CanonicalStage::ReportClose, None).is_err());
    assert!(
        delegated_execution_contract(
            CanonicalStage::Implementation,
            Some(Stage9ReporterContractVersion::V2),
        )
        .is_err()
    );
}

#[test]
fn blocked_stage8_accepted_for_report_is_rejected_without_append() {
    let stage_two = CycleState::start()
        .apply_judgment(
            JudgmentKind::RequestAccepted,
            "request accepted",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .unwrap()
        .next_state();
    let waiting = stage_two
        .apply_judgment(
            JudgmentKind::PlanReadyForApproval,
            "plan ready",
            NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            },
        )
        .unwrap()
        .next_state();
    let mut stage_eight = waiting.resume_wait(WaitReason::UserApproval).unwrap();
    for (kind, next) in [
        (JudgmentKind::Approved, NextDecision::Enter(CanonicalStage::ImplementationPlanning)),
        (JudgmentKind::AcceptedForCodegen, NextDecision::Enter(CanonicalStage::Implementation)),
        (JudgmentKind::AcceptedForReview, NextDecision::Enter(CanonicalStage::Review)),
        (JudgmentKind::AcceptedFixList, NextDecision::Enter(CanonicalStage::Correction)),
        (JudgmentKind::AcceptedForTest, NextDecision::Enter(CanonicalStage::Verification)),
    ] {
        stage_eight = stage_eight
            .apply_judgment(kind, "advance focused blocked-state fixture", next)
            .unwrap()
            .next_state();
    }

    let retry = stage_eight
        .apply_judgment(
            JudgmentKind::RetryTest,
            "historical Stage 8 failure",
            NextDecision::RetryCurrent,
        )
        .unwrap();
    let mut legacy_action_bytes = PersistedCycleAction::from_transition(&retry).encode();
    assert_eq!(legacy_action_bytes[14], 18, "fixture starts as RetryTest");
    assert_eq!(legacy_action_bytes.last(), Some(&2), "fixture starts as RetryCurrent");
    legacy_action_bytes[14] = 25;
    *legacy_action_bytes.last_mut().unwrap() = 5;
    let blocked = PersistedCycleAction::decode(&legacy_action_bytes)
        .unwrap()
        .replay(stage_eight)
        .expect("exact historical Failed/RemainBlocked bytes should rehydrate Blocked Stage 8");
    assert!(matches!(
        blocked.view(),
        ody_domain::canonical_cycle::CycleStateView::Blocked(attempt)
            if attempt.stage() == CanonicalStage::Verification
    ));

    let database = Case13Database::new();
    let store = SqliteCanonicalEvidenceStore::create_new(database.path()).unwrap();
    let before_records = store.read_cycle("case13-cycle").unwrap();
    let before_head = store.read_head("case13-cycle").unwrap();
    drop(store);
    let (kind, next) = judgment("accepted-for-report", CanonicalStage::Verification).unwrap();
    let error = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    )
    .append_judgment(
        blocked,
        0,
        case13_source(
            "blocked-stage8-accepted-for-report",
            CanonicalStage::Verification,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraJudgment,
            &["historical-stage8-failure"],
            b"accepted blocked verification".to_vec(),
        ),
        kind,
        "accepted blocked verification",
        next,
    )
    .expect_err("Blocked Verification cannot enter ReportClose through the nondelegated gate");
    assert!(error.to_string().contains("does not accept another judgment"));

    let store = SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap();
    assert_eq!(store.read_cycle("case13-cycle").unwrap(), before_records);
    assert_eq!(store.read_head("case13-cycle").unwrap(), before_head);
}

#[test]
fn normal_final_close_derives_complete_without_caller_outcome() {
    let database = "/bootstrap/.xavi/cycles/renderer-cycle/canonical.sqlite3";
    let args = [
        "--db",
        database,
        "--cycle-id",
        CYCLE_ID,
        "--record-id",
        "final-close",
        "--repo-root",
        "/bootstrap",
        "--rationale",
        "accepted required checks are complete",
        "--residual-risk",
        "fresh runtime remains UNRUN",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    let options = CliOptions::parse(&args).expect("normal FinalClose options must parse");

    let (outcome, missing_evidence, residual_risks) = normal_final_close_fields(&options)
        .expect("normal FinalClose must derive its factual completion fields");

    assert_eq!(outcome, FinalReportOutcome::Complete);
    assert!(missing_evidence.is_empty());
    assert_eq!(residual_risks, ["fresh runtime remains UNRUN"]);

    let rendered = rendered_final_close_for_test(database, "/bootstrap");
    let head_hash = rendered["snapshot"]["head_hash"].as_str().expect("head hash must render");
    assert_eq!(
        rendered["argv"],
        serde_json::json!([
            "cycle",
            "final-close",
            "--db",
            database,
            "--cycle-id",
            CYCLE_ID,
            "--snapshot-head-order",
            "1",
            "--snapshot-head-hash",
            head_hash,
            "--record-id",
            null,
            "--rationale",
            null,
            "--residual-risk",
            null,
            "--repo-root",
            "/bootstrap",
            "--stdin-sha256",
            null,
            "--stdin-byte-length",
            null,
            "--stdin-maximum-byte-length",
            (4 * 1024 * 1024).to_string(),
            "--stdin-require-eof",
            "true"
        ]),
    );
    let argv = rendered["argv"].as_array().expect("FinalClose rendering must contain argv");
    assert!(argv.iter().all(|token| token.as_str() != Some("--outcome")));
    assert!(argv.iter().all(|token| token.as_str() != Some("--missing-evidence")),);
    assert_eq!(rendered["stdin"]["input"], "summary_body");

    for (flag, value) in
        [("--outcome", "complete"), ("--missing-evidence", "fresh runtime remains UNRUN")]
    {
        let mut supplied = args.clone();
        supplied.extend([flag.to_owned(), value.to_owned()]);
        let options = CliOptions::parse(&supplied).expect("legacy option syntax must parse");
        let error = normal_final_close_fields(&options)
            .expect_err("new FinalClose must reject caller-owned factual completion fields");
        assert!(error.to_string().contains("exact replay of a durable FinalClose"));
    }
}

#[test]
fn case20_final_close_composite_orders_once_and_writes_typed_unavailable_completion() {
    let state = final_report_state();
    let input = FinalReportEvidenceInput {
        cycle_id: CYCLE_ID.to_owned(),
        stage9_close_record_id: "stage9-close".to_owned(),
        stage9_judgment_record_id: "stage9-complete".to_owned(),
        presentation: None,
        reviewed_source_record_ids: vec!["stage9-close".to_owned(), "stage9-complete".to_owned()],
        artifact_manifest_hash: Sha256Digest::of_payload(b"manifest"),
        outcome: FinalReportOutcome::Complete,
        report_location: "/bootstrap/.xavi/reports/current/index.html".to_owned(),
        rationale: "exact FinalClose graph is complete".to_owned(),
        user_summary_input: "summary body".to_owned(),
        missing_evidence: Vec::new(),
        residual_risks: Vec::new(),
    };
    let base = FinalReportEvidence::new(state, input.clone())
        .expect("server-independent FinalClose test input must validate");
    let source_input = CanonicalSourceInput {
        record_id: "final-close".to_owned(),
        cycle_id: CYCLE_ID.to_owned(),
        source_ref: "xavi-bootstrap:final-close:base".to_owned(),
        stage: CanonicalStage::FinalReport,
        role: CanonicalRole::Orchestra,
        kind: CanonicalSourceKind::FinalClose,
        captured_at: "2026-08-30T00:00:00+09:00".to_owned(),
        runtime: RuntimeProvenance::new(
            ProvenanceRef::known("runtime_session_ref", "case20-session").unwrap(),
            ProvenanceRef::known("runtime_turn_ref", "case20-turn").unwrap(),
            ProvenanceRef::known("logical_agent_id", "case20-root").unwrap(),
            ProvenanceRef::Unavailable,
            ProvenanceRef::NotApplicable,
        ),
        related_source_record_ids: input.reviewed_source_record_ids.clone(),
    };
    let base_source = CanonicalSourceEnvelope::new(source_input.clone(), base.encode()).unwrap();
    let observation = Stage10ReportAccessObservationV1::unavailable(
        Stage10ReportAccessUnavailableCodeV1::CurrentUnavailable,
        "report server readiness timed out",
        "publication-close",
    )
    .expect("Unavailable remains a valid factual Stage 10 observation");
    let calls = RefCell::new(Vec::new());
    let prepared_metadata = RefCell::new(None::<CanonicalSourceInput>);

    let completion = append_current_final_close(
        state,
        input,
        base_source,
        |source| {
            calls.borrow_mut().push("prepare");
            let prepared = FinalReportEvidence::decode(source.payload())?;
            assert!(prepared.report_access().is_none());
            *prepared_metadata.borrow_mut() = Some(source.input().clone());
            Ok("prepared-token")
        },
        |prepared| {
            calls.borrow_mut().push("acquire");
            assert_eq!(*prepared, "prepared-token");
            Ok(observation.clone())
        },
        |prepared, source| {
            calls.borrow_mut().push("append");
            assert_eq!(prepared, "prepared-token");
            assert_eq!(prepared_metadata.borrow().as_ref(), Some(source.input()));
            assert_eq!(&source.payload()[..4], b"XFC3");
            let evidence = FinalReportEvidence::decode(source.payload())?;
            let (kind, next) = evidence.judgment();
            let transition = state.apply_judgment(kind, evidence.rationale(), next)?;
            Ok(FinalCloseCompletion {
                receipt: CanonicalCommitReceipt::new(
                    CommitDisposition::Appended,
                    NonZeroU64::new(1).unwrap(),
                    source.envelope_hash(),
                    CycleStateFingerprint::of(transition.next_state()),
                ),
                observation: evidence.report_access().cloned(),
                frozen_user_response: evidence
                    .frozen_user_response()
                    .expect("XFC3 must freeze its exact response")
                    .to_owned(),
            })
        },
    )
    .expect("Unavailable observation must not fail the FinalClose composite");

    assert_eq!(calls.borrow().as_slice(), &["prepare", "acquire", "append"]);
    assert_eq!(completion.receipt().disposition(), CommitDisposition::Appended);
    assert_eq!(completion.observation(), Some(&observation));
    assert_eq!(
        completion.frozen_user_response(),
        "summary body\n\nOdy HTML 보고서 서버 확인 오류: report server readiness timed out",
    );
    let receipt = completion.receipt();
    let mut output = Vec::new();
    write_final_close_completion(completion, &mut output)
        .expect("typed FinalClose completion must be writable byte-exact");
    assert_eq!(
        String::from_utf8(output).unwrap(),
        format!(
            "{{\"schema\":\"xavi.final_close_completion.v1\",\"version\":1,\
             \"receipt\":{{\"disposition\":\"Appended\",\"order\":1,\"envelope_hash\":\"{}\",\
             \"state_fingerprint\":\"{}\"}},\
             \"report_access\":{{\"kind\":\"Unavailable\",\"stable_code\":\"CurrentUnavailable\",\
             \"exact_detail\":\"report server readiness timed out\",\
             \"expected_publication_id\":\"publication-close\"}},\
             \"frozen_user_response\":\"summary body\\n\\nOdy HTML 보고서 서버 확인 오류: report server readiness timed out\"}}",
            receipt.envelope_hash(),
            receipt.state().digest(),
        ),
    );
}

#[test]
fn case20_final_close_completion_json_covers_ready_replay_and_historical_fallback() {
    let final_state = final_report_state()
        .apply_judgment(
            JudgmentKind::FinalCloseReady,
            "serialize typed FinalClose completion",
            NextDecision::FinalClose,
        )
        .unwrap()
        .next_state();
    let state_fingerprint = CycleStateFingerprint::of(final_state);
    let ready_hash = Sha256Digest::of_payload(b"ready-replay-envelope");
    let ready = Stage10ReportAccessObservationV1::ready(
        "http://127.0.0.1:4173/index.html",
        "publication-close",
        Sha256Digest::of_payload(b"current-pointer"),
    )
    .unwrap();
    let mut ready_output = Vec::new();
    write_final_close_completion(
        FinalCloseCompletion {
            receipt: CanonicalCommitReceipt::new(
                CommitDisposition::AlreadyPresent,
                NonZeroU64::new(12).unwrap(),
                ready_hash,
                state_fingerprint,
            ),
            observation: Some(ready),
            frozen_user_response:
                "summary body\n\nOdy HTML 보고서: http://127.0.0.1:4173/index.html".to_owned(),
        },
        &mut ready_output,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(ready_output).unwrap(),
        format!(
            "{{\"schema\":\"xavi.final_close_completion.v1\",\"version\":1,\
             \"receipt\":{{\"disposition\":\"AlreadyPresent\",\"order\":12,\
             \"envelope_hash\":\"{ready_hash}\",\"state_fingerprint\":\"{}\"}},\
             \"report_access\":{{\"kind\":\"Ready\",\"scope\":\"ProjectCurrentAtFinalClose\",\
             \"project_report_url\":\"http://127.0.0.1:4173/index.html\",\
             \"publication_id\":\"publication-close\",\"current_pointer_sha256\":\"{}\"}},\
             \"frozen_user_response\":\"summary body\\n\\nOdy HTML 보고서: http://127.0.0.1:4173/index.html\"}}",
            state_fingerprint.digest(),
            Sha256Digest::of_payload(b"current-pointer"),
        ),
    );

    let historical_hash = Sha256Digest::of_payload(b"historical-replay-envelope");
    let mut historical_output = Vec::new();
    write_final_close_completion(
        FinalCloseCompletion {
            receipt: CanonicalCommitReceipt::new(
                CommitDisposition::AlreadyPresent,
                NonZeroU64::new(9).unwrap(),
                historical_hash,
                state_fingerprint,
            ),
            observation: None,
            frozen_user_response: "historical summary body".to_owned(),
        },
        &mut historical_output,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(historical_output).unwrap(),
        format!(
            "{{\"schema\":\"xavi.final_close_completion.v1\",\"version\":1,\
             \"receipt\":{{\"disposition\":\"AlreadyPresent\",\"order\":9,\
             \"envelope_hash\":\"{historical_hash}\",\"state_fingerprint\":\"{}\"}},\
             \"report_access\":null,\"frozen_user_response\":\"historical summary body\"}}",
            state_fingerprint.digest(),
        ),
    );
}

#[test]
fn case20_xfc3_replay_rejects_each_nonexact_semantic_field_before_application_replay() {
    let state = final_report_state();
    let input = FinalReportEvidenceInput {
        cycle_id: CYCLE_ID.to_owned(),
        stage9_close_record_id: "stage9-close".to_owned(),
        stage9_judgment_record_id: "stage9-complete".to_owned(),
        presentation: None,
        reviewed_source_record_ids: vec!["stage9-close".to_owned()],
        artifact_manifest_hash: Sha256Digest::of_payload(b"manifest"),
        outcome: FinalReportOutcome::Incomplete,
        report_location: "/bootstrap/.xavi/reports/current/index.html".to_owned(),
        rationale: " exact rationale ".to_owned(),
        user_summary_input: "summary body".to_owned(),
        missing_evidence: vec![" exact missing evidence ".to_owned()],
        residual_risks: vec![" exact residual risk ".to_owned()],
    };
    let observation = Stage10ReportAccessObservationV1::unavailable(
        Stage10ReportAccessUnavailableCodeV1::CurrentUnavailable,
        "report server readiness timed out",
        "publication-close",
    )
    .unwrap();
    let frozen = observation.compose_v1(&input.user_summary_input).unwrap();
    let stored =
        FinalReportEvidence::new_current(state, input.clone(), observation, frozen).unwrap();
    let exact_args = [
        "--rationale",
        " exact rationale ",
        "--outcome",
        "incomplete",
        "--missing-evidence",
        " exact missing evidence ",
        "--residual-risk",
        " exact residual risk ",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    let exact = CliOptions::parse(&exact_args).unwrap();
    validate_final_close_replay_fields(&exact, "summary body", &stored).unwrap();

    for (summary_body, args, expected_error) in [
        (
            "summary body ",
            exact_args.clone(),
            "final-close replay summary body differs from the durable input",
        ),
        ("summary body", Vec::new(), "missing --rationale"),
        (
            "summary body",
            ["--rationale", "exact rationale"].into_iter().map(str::to_owned).collect(),
            "final-close replay rationale differs from the durable input",
        ),
        (
            "summary body",
            ["--rationale", " exact rationale ", "--outcome", "blocked"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            "final-close replay outcome differs from the durable outcome",
        ),
        (
            "summary body",
            ["--rationale", " exact rationale ", "--missing-evidence", "exact missing evidence"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            "final-close replay missing evidence differs from the durable input",
        ),
        (
            "summary body",
            ["--rationale", " exact rationale ", "--residual-risk", "exact residual risk"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            "final-close replay residual risk differs from the durable input",
        ),
    ] {
        let options = CliOptions::parse(&args).unwrap();
        let error =
            validate_final_close_replay_fields(&options, summary_body, &stored).unwrap_err();
        assert_eq!(error.to_string(), expected_error);
    }

    let historical = FinalReportEvidence::new(state, input).unwrap();
    let historical_args = [
        "--outcome",
        "incomplete",
        "--missing-evidence",
        "different historical optional field",
        "--residual-risk",
        "different historical optional field",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    let historical_options = CliOptions::parse(&historical_args).unwrap();
    validate_final_close_replay_fields(&historical_options, "summary body", &historical)
        .expect("historical XFC1/XFC2 replay keeps its outcome-and-body comparison rules");
}

#[test]
fn case20_final_close_summary_body_validation_preserves_exact_utf8_bytes() {
    assert_eq!(exact_summary_body("  요약 본문\n".as_bytes().to_vec()).unwrap(), "  요약 본문\n",);
    assert_eq!(
        exact_summary_body(b" \n\t".to_vec()).unwrap_err().to_string(),
        "final close summary body must not be blank",
    );
    assert_eq!(
        exact_summary_body(vec![u8::MAX]).unwrap_err().to_string(),
        "final close stdin must be exact UTF-8 summary body",
    );
}
