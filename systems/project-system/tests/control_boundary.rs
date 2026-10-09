//! Disposable proof for provider-neutral control boundaries.

use std::fs;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::Connection;
use ody_application::ports::canonical_evidence_store::{
    CanonicalStoreErrorKind, CommitDisposition, StoredCanonicalSource,
};
use ody_application::services::canonical_evidence_service::{
    CanonicalEvidenceService, CanonicalEvidenceServiceError,
};
use ody_application::services::control_boundary_service::{
    ControlBoundaryService, PermissionRequestOutcome,
};
use ody_domain::canonical_control::{
    CompactCheckpoint, CompactContinuity, PermissionDecision, PlanAuthorityLink, RecoveryAuthority,
    RecoveryIntegrity, ScopeImpact, StopDecision, StopDenied,
};
use ody_domain::canonical_cycle::{
    CanonicalStage, CycleState, JudgmentKind, NextDecision, WaitReason,
};
use ody_domain::canonical_delegation::DelegatedPlanAuthority;
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
    CycleStateFingerprint, PersistedControlKind, PersistedCycleAction, ProvenanceRef,
    RuntimeProvenance,
};
use ody_evidence_db::canonical_evidence::sqlite_canonical_evidence_store::SqliteCanonicalEvidenceStore;
use ody_project_system::codex_hook::{
    ActiveCycleContext, ActiveStopContext, CodexHookAdapterError, CodexHookInput,
    CodexHookResponse, CompactRouteOutcome, route_compact, route_stop, route_stop_with_outcome,
};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

struct DisposableDatabase {
    directory: PathBuf,
    path: PathBuf,
}

impl DisposableDatabase {
    fn new(label: &str) -> Self {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir()
            .join(format!("ody-control-boundary-{label}-{}-{sequence}", std::process::id()));
        fs::create_dir(&directory).expect("disposable test directory should be created");
        let path = directory.join("canonical-evidence.sqlite3");
        Self { directory, path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DisposableDatabase {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn runtime(turn: &str, logical_agent: &str, user_boundary: bool) -> RuntimeProvenance {
    runtime_in_session("session:cycle-control", turn, logical_agent, user_boundary)
}

fn runtime_in_session(
    session: &str,
    turn: &str,
    logical_agent: &str,
    user_boundary: bool,
) -> RuntimeProvenance {
    RuntimeProvenance::new(
        ProvenanceRef::known("runtime_session_ref", session)
            .expect("session reference should validate"),
        ProvenanceRef::known("runtime_turn_ref", turn).expect("turn reference should validate"),
        ProvenanceRef::known("logical_agent_id", logical_agent)
            .expect("logical user should validate"),
        if user_boundary { ProvenanceRef::NotApplicable } else { ProvenanceRef::Unavailable },
        ProvenanceRef::NotApplicable,
    )
}

fn source(
    record_id: &str,
    stage: CanonicalStage,
    role: CanonicalRole,
    kind: CanonicalSourceKind,
    turn: &str,
    related: &[&str],
    raw: Vec<u8>,
) -> CanonicalSourceEnvelope {
    source_with_runtime(
        record_id,
        stage,
        role,
        kind,
        runtime(
            turn,
            if role == CanonicalRole::User { "user-1" } else { "orchestra-1" },
            role == CanonicalRole::User,
        ),
        related,
        raw,
    )
}

fn source_with_runtime(
    record_id: &str,
    stage: CanonicalStage,
    role: CanonicalRole,
    kind: CanonicalSourceKind,
    runtime: RuntimeProvenance,
    related: &[&str],
    raw: Vec<u8>,
) -> CanonicalSourceEnvelope {
    CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: record_id.to_owned(),
            cycle_id: "cycle-control".to_owned(),
            source_ref: format!("runtime:{record_id}"),
            stage,
            role,
            kind,
            captured_at: format!("2026-07-17T00:00:{record_id}+09:00"),
            runtime,
            related_source_record_ids: related.iter().map(|value| (*value).to_owned()).collect(),
        },
        raw,
    )
    .expect("exact source should validate")
}

fn assert_compact_round_trip(
    path: &Path,
    stage: CanonicalStage,
    previous_record_id: &str,
    turn_id: &str,
) {
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(path).unwrap(),
    ));
    let pre_raw = format!(
        r#"{{"session_id":"session:cycle-control","turn_id":"{turn_id}","hook_event_name":"PreCompact","trigger":"auto"}}"#
    );
    let pre = CodexHookInput::parse(pre_raw.as_bytes()).unwrap();
    let pre_context = ActiveCycleContext::new("cycle-control", stage, previous_record_id).unwrap();
    route_compact(&pre, Some(&pre_context), "2026-07-18T00:00:00+09:00", &control).unwrap();
    let pre_record_id =
        CanonicalEvidenceService::new(SqliteCanonicalEvidenceStore::open_existing(path).unwrap())
            .read_cycle("cycle-control")
            .unwrap()
            .last()
            .unwrap()
            .source()
            .record_id()
            .to_owned();
    let post_raw = format!(
        r#"{{"session_id":"session:cycle-control","turn_id":"{turn_id}","hook_event_name":"PostCompact","trigger":"auto"}}"#
    );
    let post = CodexHookInput::parse(post_raw.as_bytes()).unwrap();
    let post_context = ActiveCycleContext::new("cycle-control", stage, pre_record_id).unwrap();
    route_compact(&post, Some(&post_context), "2026-07-18T00:00:01+09:00", &control).unwrap();
    assert_eq!(
        control.recover("cycle-control", &recovery_authority()).unwrap().compact_continuity(),
        CompactContinuity::Matched
    );
}

fn exact_user_request(raw: Vec<u8>) -> CanonicalSourceEnvelope {
    source(
        "request-raw",
        CanonicalStage::UserRequest,
        CanonicalRole::User,
        CanonicalSourceKind::UserBoundary,
        "turn:request",
        &[],
        raw,
    )
}

fn recovery_authority() -> RecoveryAuthority {
    RecoveryAuthority::new("/repo/control", "session:cycle-control", "orchestra-1")
        .expect("recovery authority should validate")
}

fn judgment_source(
    record_id: &str,
    stage: CanonicalStage,
    related: &[&str],
) -> CanonicalSourceEnvelope {
    source(
        record_id,
        stage,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraJudgment,
        "turn:orchestra",
        related,
        format!("judgment:{record_id}").into_bytes(),
    )
}

fn seed_waiting_for_approval(path: &Path) -> CycleState {
    let request = exact_user_request(b"build the approved scope".to_vec());
    let store = SqliteCanonicalEvidenceStore::create_new(path)
        .expect("disposable canonical store should open");
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(store));
    control
        .append_request("cycle-control", &request, &recovery_authority())
        .expect("request should append through the control gate");
    let stage_two = control
        .append_nondelegated_judgment(
            "cycle-control",
            judgment_source("request-accepted", CanonicalStage::UserRequest, &["request-raw"]),
            JudgmentKind::RequestAccepted,
            "request accepted",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .expect("request judgment should append")
        .transition()
        .next_state();
    assert_eq!(stage_two.attempt().unwrap().stage(), CanonicalStage::OrchestraPlan);
    let plan = source(
        "plan",
        CanonicalStage::OrchestraPlan,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraPlan,
        "turn:orchestra",
        &["request-accepted"],
        DelegatedPlanAuthority::new("overall plan", "r1")
            .expect("plan authority should validate")
            .encode(),
    );
    control.append_plan("cycle-control", &plan).expect("plan should append");
    control
        .append_nondelegated_judgment(
            "cycle-control",
            judgment_source("plan-ready", CanonicalStage::OrchestraPlan, &["plan"]),
            JudgmentKind::PlanReadyForApproval,
            "plan ready",
            NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            },
        )
        .expect("plan-ready judgment should append")
        .transition()
        .next_state()
}

fn seed_stage_four(path: &Path) -> CycleState {
    seed_waiting_for_approval(path);
    let approval = source(
        "approval-raw",
        CanonicalStage::UserApproval,
        CanonicalRole::User,
        CanonicalSourceKind::UserApproval,
        "turn:approval",
        &["plan-ready", "plan"],
        b"approve exact scope".to_vec(),
    );
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(path)
            .expect("disposable canonical store should reopen"),
    ));
    let stage_three = control
        .resume_approval(
            "cycle-control",
            approval,
            &PlanAuthorityLink::new("plan", "r1", "approved scope")
                .expect("approval link should validate"),
        )
        .expect("approval should resume Stage 3")
        .next_state();
    assert_eq!(stage_three.attempt().unwrap().stage(), CanonicalStage::UserApproval);
    control
        .append_nondelegated_judgment(
            "cycle-control",
            judgment_source("approval-judgment", CanonicalStage::UserApproval, &["approval-raw"]),
            JudgmentKind::Approved,
            "exact scope approved",
            NextDecision::Enter(CanonicalStage::ImplementationPlanning),
        )
        .expect("approval judgment should enter Stage 4")
        .transition()
        .next_state()
}

#[test]
#[allow(clippy::too_many_lines)]
fn compact_round_trip_preserves_a_pending_permission_gate() {
    let database = DisposableDatabase::new("permission-compact");
    seed_stage_four(database.path());
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    ));
    let permission = source(
        "permission-before-compact",
        CanonicalStage::ImplementationPlanning,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraJudgment,
        "turn:permission",
        &["approval-raw"],
        b"expand approved scope".to_vec(),
    );
    assert!(matches!(
        control
            .begin_permission(
                "cycle-control",
                &permission,
                "approved scope + external",
                ScopeImpact::ExternalImpactExpansion,
            )
            .unwrap(),
        PermissionRequestOutcome::Waiting(_)
    ));

    let pre = CodexHookInput::parse(
        br#"{"session_id":"session:cycle-control","turn_id":"turn:permission-compact","hook_event_name":"PreCompact","trigger":"auto"}"#,
    )
    .unwrap();
    let pre_context = ActiveCycleContext::new(
        "cycle-control",
        CanonicalStage::ImplementationPlanning,
        "permission-before-compact",
    )
    .unwrap();
    route_compact(&pre, Some(&pre_context), "2026-07-18T10:30:00+09:00", &control).unwrap();
    let pre_record_id = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    )
    .read_cycle("cycle-control")
    .unwrap()
    .last()
    .unwrap()
    .source()
    .record_id()
    .to_owned();
    let post = CodexHookInput::parse(
        br#"{"session_id":"session:cycle-control","turn_id":"turn:permission-compact","hook_event_name":"PostCompact","trigger":"auto"}"#,
    )
    .unwrap();
    let post_context = ActiveCycleContext::new(
        "cycle-control",
        CanonicalStage::ImplementationPlanning,
        &pre_record_id,
    )
    .unwrap();
    let CompactRouteOutcome::Committed(post_receipt) =
        route_compact(&post, Some(&post_context), "2026-07-18T10:30:01+09:00", &control).unwrap()
    else {
        panic!("active post-compact must commit")
    };

    let recovered = control.recover("cycle-control", &recovery_authority()).unwrap();
    assert_eq!(recovered.compact_continuity(), CompactContinuity::Matched);
    assert_eq!(
        recovered.pending_permission().unwrap().request_record_id(),
        "permission-before-compact"
    );
    let stop = CodexHookInput::parse(
        br#"{"session_id":"session:cycle-control","turn_id":"turn:permission-stop","hook_event_name":"Stop","stop_hook_active":true}"#,
    ).unwrap();
    let context = ActiveStopContext::new("cycle-control", recovery_authority()).unwrap();
    let response = route_stop_with_outcome(&stop, Some(&context), &control).unwrap().into_response();
    let encoded: serde_json::Value = serde_json::from_slice(&response.encode(&stop).unwrap()).unwrap();
    assert!(encoded.get("decision").is_none());
    assert!(encoded["systemMessage"].as_str().unwrap().contains("권한 결정"));
    assert_eq!(
        recovered.decide_stop(),
        Ok(StopDecision::WorkRemaining {
            current_stage: CanonicalStage::ImplementationPlanning,
            remaining_stages: 7,
        }),
    );
    drop(control);

    let evidence = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    );
    let post_record_id = evidence
        .read_cycle("cycle-control")
        .unwrap()
        .last()
        .unwrap()
        .source()
        .record_id()
        .to_owned();
    let blocked = evidence.append_source(
        recovered.state(),
        post_receipt.order().get(),
        source(
            "blocked-after-permission-compact",
            CanonicalStage::ImplementationPlanning,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraPlan,
            "turn:blocked",
            &[&post_record_id],
            b"permission remains pending".to_vec(),
        ),
    );
    assert!(matches!(
        blocked,
        Err(CanonicalEvidenceServiceError::Store(error))
            if error.kind() == CanonicalStoreErrorKind::ControlGateClosed
    ));
    drop(evidence);

    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    ));
    assert!(
        control
            .decide_permission(
                "cycle-control",
                source(
                    "permission-after-compact",
                    CanonicalStage::ImplementationPlanning,
                    CanonicalRole::User,
                    CanonicalSourceKind::UserBoundary,
                    "turn:permission-decision",
                    &["permission-before-compact"],
                    b"allow expansion".to_vec(),
                ),
                "permission-before-compact",
                PermissionDecision::Allowed,
            )
            .unwrap()
            .is_some()
    );
    let recovered = control.recover("cycle-control", &recovery_authority()).unwrap();
    assert_eq!(recovered.pending_permission(), None);
    assert_eq!(recovered.compact_continuity(), CompactContinuity::Matched);
}

#[test]
fn compact_checkpoint_supports_preapproval_active_and_waiting_stages() {
    let stage_one_database = DisposableDatabase::new("compact-stage-one");
    let request = exact_user_request(b"stage one request".to_vec());
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::create_new(stage_one_database.path()).unwrap(),
    ));
    control.append_request("cycle-control", &request, &recovery_authority()).unwrap();
    drop(control);
    assert_compact_round_trip(
        stage_one_database.path(),
        CanonicalStage::UserRequest,
        "request-raw",
        "turn:compact-stage-one",
    );

    let approval_wait_database = DisposableDatabase::new("compact-approval-wait");
    let waiting = seed_waiting_for_approval(approval_wait_database.path());
    let waiting_stage = waiting.attempt().expect("waiting state keeps its attempt").stage();
    assert_compact_round_trip(
        approval_wait_database.path(),
        waiting_stage,
        "plan-ready",
        "turn:compact-approval-wait",
    );
}

#[test]
fn stop_router_preserves_durable_decisions_on_initial_and_repeated_stop() {
    let active_database = DisposableDatabase::new("stop-router-active");
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::create_new(active_database.path()).unwrap(),
    ));
    control
        .append_request(
            "cycle-control",
            &exact_user_request(b"active request".to_vec()),
            &recovery_authority(),
        )
        .unwrap();
    let stop = CodexHookInput::parse(
        br#"{"session_id":"session:cycle-control","turn_id":"turn:stop","hook_event_name":"Stop","stop_hook_active":false}"#,
    )
    .unwrap();
    let context = ActiveStopContext::new("cycle-control", recovery_authority()).unwrap();
    let recursive = CodexHookInput::parse(
        br#"{"session_id":"session:cycle-control","turn_id":"turn:stop","hook_event_name":"Stop","stop_hook_active":true}"#,
    )
    .unwrap();
    let canonical_before = fs::read(active_database.path()).unwrap();
    for input in [&stop, &recursive, &recursive] {
        assert_eq!(route_stop(input, None, &control).unwrap(), CodexHookResponse::Continue);
        let outcome = route_stop_with_outcome(input, Some(&context), &control).unwrap();
        assert_eq!(
            outcome.decision(),
            Some(StopDecision::WorkRemaining {
                current_stage: CanonicalStage::UserRequest,
                remaining_stages: 10,
            }),
        );
        let response = outcome.into_response();
        assert!(matches!(&response, CodexHookResponse::Block { reason }
            if reason.contains("Stage9") && reason.contains("Stage10")));
        let encoded: serde_json::Value =
            serde_json::from_slice(&response.encode(input).unwrap()).unwrap();
        assert_eq!(encoded["decision"], "block");
        assert_eq!(fs::read(active_database.path()).unwrap(), canonical_before);
    }
    let mismatched = ActiveStopContext::new(
        "cycle-control",
        RecoveryAuthority::new("/repo/control", "different-session", "orchestra-1").unwrap(),
    )
    .unwrap();
    for input in [&stop, &recursive] {
        let outcome = route_stop_with_outcome(input, Some(&mismatched), &control).unwrap();
        assert_eq!(outcome.decision(), None);
        assert!(matches!(
            outcome.into_response(),
            CodexHookResponse::Block { reason } if reason.contains("AmbiguousRecovery")
        ));
        assert_eq!(fs::read(active_database.path()).unwrap(), canonical_before);
    }

    let waiting_database = DisposableDatabase::new("stop-router-waiting");
    seed_waiting_for_approval(waiting_database.path());
    let waiting_control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(waiting_database.path()).unwrap(),
    ));
    let waiting_before = fs::read(waiting_database.path()).unwrap();
    for input in [&stop, &recursive] {
        let outcome = route_stop_with_outcome(input, Some(&context), &waiting_control).unwrap();
        assert_eq!(outcome.decision(), Some(StopDecision::WaitingForUser));
        assert_eq!(outcome.into_response(), CodexHookResponse::Continue);
        assert_eq!(fs::read(waiting_database.path()).unwrap(), waiting_before);
    }

    let broken_database = DisposableDatabase::new("stop-router-store-failure");
    let broken_control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::create_new(broken_database.path()).unwrap(),
    ));
    Connection::open(broken_database.path())
        .unwrap()
        .execute_batch("DROP TABLE canonical_sources;")
        .unwrap();
    let broken_before = fs::read(broken_database.path()).unwrap();
    for input in [&stop, &recursive] {
        let outcome = route_stop_with_outcome(input, Some(&context), &broken_control).unwrap();
        assert_eq!(outcome.decision(), None);
        assert!(matches!(
            outcome.into_response(),
            CodexHookResponse::Block { reason } if reason.contains("recovery failed closed")
        ));
        assert_eq!(fs::read(broken_database.path()).unwrap(), broken_before);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn compact_checkpoint_is_derived_and_post_success_is_durable() {
    let database = DisposableDatabase::new("compact-success");
    seed_stage_four(database.path());
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    ));
    let pre_raw = br#"{"session_id":"session:cycle-control","turn_id":"turn:compact","transcript_path":"ignored","cwd":"/repo/control","hook_event_name":"PreCompact","model":"ignored","trigger":"manual"}"#;
    let pre = CodexHookInput::parse(pre_raw).unwrap();
    let pre_context = ActiveCycleContext::new(
        "cycle-control",
        CanonicalStage::ImplementationPlanning,
        "approval-judgment",
    )
    .unwrap();
    let non_compact = CodexHookInput::parse(
        br#"{"session_id":"session:cycle-control","turn_id":"turn:compact","hook_event_name":"UserPromptSubmit","prompt":"not compact"}"#,
    )
    .unwrap();
    assert!(matches!(
        route_compact(&non_compact, None, "2026-07-17T23:02:43+09:00", &control,),
        Err(CodexHookAdapterError::WrongEvent)
    ));
    assert_eq!(
        route_compact(&pre, None, "2026-07-17T23:02:43+09:00", &control,).unwrap(),
        CompactRouteOutcome::InactiveNoOp
    );
    let CompactRouteOutcome::Committed(pre_receipt) =
        route_compact(&pre, Some(&pre_context), "2026-07-17T23:02:43+09:00", &control)
            .expect("pre checkpoint should append")
    else {
        panic!("active compact must commit")
    };
    let CompactRouteOutcome::Committed(replayed_pre) =
        route_compact(&pre, Some(&pre_context), "2026-07-17T23:02:43+09:00", &control)
            .expect("exact pre retry should be idempotent")
    else {
        panic!("active compact retry must return a receipt")
    };
    assert_eq!(replayed_pre.disposition(), CommitDisposition::AlreadyPresent);
    assert_eq!(replayed_pre.order(), pre_receipt.order());
    let pending = control.recover("cycle-control", &recovery_authority()).unwrap();
    assert_eq!(pending.compact_continuity(), CompactContinuity::Pending);
    assert_eq!(pending.decide_stop(), Err(StopDenied::CompactMismatch));
    drop(control);

    let evidence = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    );
    let blocked_write = source(
        "blocked-by-pre-compact",
        CanonicalStage::ImplementationPlanning,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraPlan,
        "turn:blocked",
        &["pre-compact"],
        b"must wait for post compact".to_vec(),
    );
    assert!(matches!(
        evidence.append_source(pending.state(), pre_receipt.order().get(), blocked_write),
        Err(CanonicalEvidenceServiceError::Store(error))
            if error.kind() == CanonicalStoreErrorKind::ControlGateClosed
    ));
    drop(evidence);

    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    ));

    let pre_record_id = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    )
    .read_cycle("cycle-control")
    .unwrap()
    .last()
    .unwrap()
    .source()
    .record_id()
    .to_owned();
    let post_raw = br#"{"session_id":"session:cycle-control","turn_id":"turn:compact","transcript_path":"ignored","cwd":"/repo/control","hook_event_name":"PostCompact","model":"ignored","trigger":"manual"}"#;
    let post = CodexHookInput::parse(post_raw).unwrap();
    let post_context = ActiveCycleContext::new(
        "cycle-control",
        CanonicalStage::ImplementationPlanning,
        pre_record_id,
    )
    .unwrap();
    let CompactRouteOutcome::Committed(post_receipt) =
        route_compact(&post, Some(&post_context), "2026-07-17T23:02:47+09:00", &control)
            .expect("exact continuity should append")
    else {
        panic!("active post compact must commit")
    };
    let CompactRouteOutcome::Committed(replayed_post) =
        route_compact(&post, Some(&post_context), "2026-07-17T23:02:47+09:00", &control)
            .expect("exact post retry should be idempotent")
    else {
        panic!("active post compact retry must return a receipt")
    };
    assert_eq!(post_receipt.disposition(), CommitDisposition::Appended);
    assert_eq!(replayed_post.disposition(), CommitDisposition::AlreadyPresent);
    assert_eq!(replayed_post.order(), post_receipt.order());
    let proved = control.recover("cycle-control", &recovery_authority()).unwrap();
    assert_eq!(proved.compact_continuity(), CompactContinuity::Matched);
    assert_eq!(
        proved.decide_stop(),
        Ok(StopDecision::WorkRemaining {
            current_stage: CanonicalStage::ImplementationPlanning,
            remaining_stages: 7,
        }),
    );
    drop(control);

    let reopened = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    );
    let records = reopened.read_cycle("cycle-control").unwrap();
    let pre = &records[6];
    let post = &records[7];
    assert_eq!(pre.source().payload(), pre_raw);
    assert_eq!(post.source().payload(), post_raw);
    assert_eq!(pre.source().kind(), CanonicalSourceKind::RuntimeBoundary);
    assert_eq!(post.source().kind(), CanonicalSourceKind::RuntimeBoundary);
    assert_eq!(pre.source().runtime().logical_agent_id(), &ProvenanceRef::Unavailable);
    assert_eq!(pre.source().runtime().runtime_agent_id(), &ProvenanceRef::Unavailable);
    let Some(PersistedCycleAction::Control(pre_action)) = pre.action() else {
        panic!("pre checkpoint action should be durable")
    };
    let Some(PersistedCycleAction::Control(post_action)) = post.action() else {
        panic!("post proof action should be durable")
    };
    assert_eq!(pre_action.kind(), PersistedControlKind::PreCompact);
    assert_eq!(post_action.kind(), PersistedControlKind::PostCompact);
    assert_eq!(pre_action.projection_payload(), post_action.projection_payload());
}

#[test]
fn compact_correlation_mismatch_appends_nothing_and_keeps_stop_closed() {
    let database = DisposableDatabase::new("compact-mismatch");
    seed_stage_four(database.path());
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    ));
    let pre = CodexHookInput::parse(
        br#"{"session_id":"session:cycle-control","turn_id":"turn:compact","hook_event_name":"PreCompact","trigger":"manual"}"#,
    )
    .unwrap();
    let pre_context = ActiveCycleContext::new(
        "cycle-control",
        CanonicalStage::ImplementationPlanning,
        "approval-judgment",
    )
    .unwrap();
    route_compact(&pre, Some(&pre_context), "2026-07-17T23:02:43+09:00", &control).unwrap();
    let pre_record_id = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    )
    .read_cycle("cycle-control")
    .unwrap()
    .last()
    .unwrap()
    .source()
    .record_id()
    .to_owned();
    let mismatched_post = CodexHookInput::parse(
        br#"{"session_id":"session:cycle-control","turn_id":"turn:compact","hook_event_name":"PostCompact","trigger":"auto"}"#,
    )
    .unwrap();
    let post_context = ActiveCycleContext::new(
        "cycle-control",
        CanonicalStage::ImplementationPlanning,
        pre_record_id,
    )
    .unwrap();
    assert!(route_compact(
        &mismatched_post,
        Some(&post_context),
        "2026-07-17T23:02:47+09:00",
        &control,
    )
    .is_err());
    let recovered = control.recover("cycle-control", &recovery_authority()).unwrap();
    assert_eq!(recovered.compact_continuity(), CompactContinuity::Pending);
    assert_eq!(recovered.decide_stop(), Err(StopDenied::CompactMismatch));
    drop(control);

    let reopened = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    );
    assert_eq!(
        reopened.read_cycle("cycle-control").unwrap().len(),
        7,
        "failed post-compact proof must leave only the durable pre-checkpoint"
    );
}

#[test]
fn stage_three_compact_suffix_closes_with_exact_recovery() {
    let database = DisposableDatabase::new("stage-three-settled-suffix");
    seed_waiting_for_approval(database.path());
    let decision_raw = r#"{"session_id":"session:cycle-control","turn_id":"turn:plan-decision","hook_event_name":"UserPromptSubmit","prompt":"작업_계속) 승인"}"#.as_bytes();
    let pending = source(
        "pending-plan-decision",
        CanonicalStage::UserApproval,
        CanonicalRole::User,
        CanonicalSourceKind::UserBoundary,
        "turn:plan-decision",
        &["plan-ready", "plan"],
        decision_raw.to_vec(),
    );
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    ));
    control.capture_plan_decision("cycle-control", &pending).unwrap();
    drop(control);
    assert_compact_round_trip(
        database.path(),
        CanonicalStage::OrchestraPlan,
        "pending-plan-decision",
        "turn:pending-compact",
    );

    let approval = source(
        "approval-after-compact",
        CanonicalStage::UserApproval,
        CanonicalRole::User,
        CanonicalSourceKind::UserApproval,
        "turn:plan-decision",
        &["plan-ready", "plan", "pending-plan-decision"],
        decision_raw.to_vec(),
    );
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    ));
    control
        .resume_approval(
            "cycle-control",
            approval,
            &PlanAuthorityLink::new("plan", "r1", "approved scope").unwrap(),
        )
        .unwrap();
    drop(control);
    assert_compact_round_trip(
        database.path(),
        CanonicalStage::UserApproval,
        "approval-after-compact",
        "turn:approval-compact",
    );

    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    ));
    control
        .append_nondelegated_judgment(
            "cycle-control",
            judgment_source(
                "approval-judgment-after-compact",
                CanonicalStage::UserApproval,
                &["approval-after-compact"],
            ),
            JudgmentKind::Approved,
            "approval remains semantic after compact",
            NextDecision::Enter(CanonicalStage::ImplementationPlanning),
        )
        .unwrap();
    let records = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    )
    .read_cycle("cycle-control")
    .unwrap();
    assert_eq!(records.len(), 11);
    assert_eq!(
        records.last().unwrap().source().related_source_record_ids(),
        ["approval-after-compact".to_owned()],
    );
    assert_eq!(
        control.recover("cycle-control", &recovery_authority()).unwrap().recovery_integrity(),
        RecoveryIntegrity::Exact,
    );
}

#[test]
fn settled_control_suffix_mixes_compact_and_recovery_without_changing_stage_dependency() {
    let database = DisposableDatabase::new("settled-suffix-mix");
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::create_new(database.path()).unwrap(),
    ));
    control
        .append_request(
            "cycle-control",
            &exact_user_request(b"semantic request".to_vec()),
            &recovery_authority(),
        )
        .unwrap();
    drop(control);
    assert_compact_round_trip(
        database.path(),
        CanonicalStage::UserRequest,
        "request-raw",
        "turn:first-compact",
    );

    let evidence = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    );
    let first_post = evidence
        .read_cycle("cycle-control")
        .unwrap()
        .last()
        .unwrap()
        .source()
        .record_id()
        .to_owned();
    drop(evidence);
    let next_authority =
        RecoveryAuthority::new("/repo/control", "session:recovered", "orchestra-1").unwrap();
    let recovery_raw = r#"{"session_id":"session:recovered","turn_id":"turn:recovery","hook_event_name":"UserPromptSubmit","prompt":"작업_복구)"}"#.as_bytes();
    let recovery = source_with_runtime(
        "stage1-recovery",
        CanonicalStage::UserRequest,
        CanonicalRole::User,
        CanonicalSourceKind::UserBoundary,
        runtime_in_session("session:recovered", "turn:recovery", "user-1", true),
        &[&first_post],
        recovery_raw.to_vec(),
    );
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    ));
    control.append_runtime_handoff("cycle-control", &recovery, &next_authority).unwrap();

    let pre_raw = br#"{"session_id":"session:recovered","turn_id":"turn:second-compact","hook_event_name":"PreCompact","trigger":"auto"}"#;
    let pre = CodexHookInput::parse(pre_raw).unwrap();
    let pre_context =
        ActiveCycleContext::new("cycle-control", CanonicalStage::UserRequest, "stage1-recovery")
            .unwrap();
    route_compact(&pre, Some(&pre_context), "2026-08-23T10:00:00+09:00", &control).unwrap();
    let evidence = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    );
    let second_pre = evidence
        .read_cycle("cycle-control")
        .unwrap()
        .last()
        .unwrap()
        .source()
        .record_id()
        .to_owned();
    drop(evidence);
    let post_raw = br#"{"session_id":"session:recovered","turn_id":"turn:second-compact","hook_event_name":"PostCompact","trigger":"auto"}"#;
    let post = CodexHookInput::parse(post_raw).unwrap();
    let post_context =
        ActiveCycleContext::new("cycle-control", CanonicalStage::UserRequest, second_pre).unwrap();
    route_compact(&post, Some(&post_context), "2026-08-23T10:00:01+09:00", &control).unwrap();

    let judgment = source_with_runtime(
        "semantic-request-judgment",
        CanonicalStage::UserRequest,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraJudgment,
        runtime_in_session("session:recovered", "turn:judgment", "orchestra-1", false),
        &["request-raw"],
        b"semantic request accepted".to_vec(),
    );
    let receipt = control
        .append_nondelegated_judgment(
            "cycle-control",
            judgment,
            JudgmentKind::RequestAccepted,
            "request accepted after settled suffix",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .unwrap()
        .receipt();
    assert_eq!(receipt.order().get(), 7);

    let records = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    )
    .read_cycle("cycle-control")
    .unwrap();
    let appended = records.last().unwrap();
    assert_eq!(appended.source().related_source_record_ids(), ["request-raw".to_owned()]);
    assert_ne!(records[5].source().record_id(), "request-raw");
    let recovered = control.recover("cycle-control", &next_authority).unwrap();
    assert_eq!(recovered.recovery_integrity(), RecoveryIntegrity::Exact);
    assert_eq!(recovered.compact_continuity(), CompactContinuity::Matched);
}

#[test]
fn settled_control_suffix_rejects_incomplete_pair_without_mutation() {
    let database = DisposableDatabase::new("settled-suffix-incomplete");
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::create_new(database.path()).unwrap(),
    ));
    control
        .append_request(
            "cycle-control",
            &exact_user_request(b"request before incomplete compact".to_vec()),
            &recovery_authority(),
        )
        .unwrap();
    let pre = CodexHookInput::parse(
        br#"{"session_id":"session:cycle-control","turn_id":"turn:incomplete","hook_event_name":"PreCompact","trigger":"auto"}"#,
    )
    .unwrap();
    let context =
        ActiveCycleContext::new("cycle-control", CanonicalStage::UserRequest, "request-raw")
            .unwrap();
    route_compact(&pre, Some(&context), "2026-08-23T11:00:00+09:00", &control).unwrap();

    let before = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    )
    .read_cycle("cycle-control")
    .unwrap()
    .len();
    let rejected = control.append_nondelegated_judgment(
        "cycle-control",
        judgment_source(
            "rejected-after-incomplete-compact",
            CanonicalStage::UserRequest,
            &["request-raw"],
        ),
        JudgmentKind::RequestAccepted,
        "must not cross an incomplete compact",
        NextDecision::Enter(CanonicalStage::OrchestraPlan),
    );
    assert!(rejected.is_err());
    let after = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    )
    .read_cycle("cycle-control")
    .unwrap()
    .len();
    assert_eq!((before, after), (2, 2));
}

#[test]
fn exact_replay_preserves_malformed_historical_relation_without_reinterpretation() {
    let database = DisposableDatabase::new("settled-suffix-malformed-replay");
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::create_new(database.path()).unwrap(),
    ));
    control
        .append_request(
            "cycle-control",
            &exact_user_request(b"historical request".to_vec()),
            &recovery_authority(),
        )
        .unwrap();
    drop(control);
    assert_compact_round_trip(
        database.path(),
        CanonicalStage::UserRequest,
        "request-raw",
        "turn:historical-compact",
    );

    let evidence = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    );
    let records = evidence.read_cycle("cycle-control").unwrap();
    let physical_post = records.last().unwrap().source().record_id().to_owned();
    let malformed = judgment_source(
        "historical-malformed-judgment",
        CanonicalStage::UserRequest,
        &[&physical_post],
    );
    evidence
        .append_judgment(
            CycleState::start(),
            3,
            malformed.clone(),
            JudgmentKind::RequestAccepted,
            "historical physical-head relation",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .unwrap();
    drop(evidence);

    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    ));
    assert_eq!(
        control.recover("cycle-control", &recovery_authority()).unwrap().recovery_integrity(),
        RecoveryIntegrity::Ambiguous,
    );
    let replay = control
        .append_nondelegated_judgment(
            "cycle-control",
            malformed.clone(),
            JudgmentKind::RequestAccepted,
            "historical physical-head relation",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .unwrap()
        .receipt();
    assert_eq!(replay.disposition(), CommitDisposition::AlreadyPresent);
    assert_eq!(replay.order().get(), 4);

    let changed_relation = judgment_source(
        "historical-malformed-judgment",
        CanonicalStage::UserRequest,
        &["request-raw"],
    );
    assert!(
        control
            .append_nondelegated_judgment(
                "cycle-control",
                changed_relation,
                JudgmentKind::RequestAccepted,
                "historical physical-head relation",
                NextDecision::Enter(CanonicalStage::OrchestraPlan),
            )
            .is_err()
    );
    assert!(
        control
            .append_nondelegated_judgment(
                "cycle-control",
                malformed,
                JudgmentKind::ClarificationRequired,
                "changed action",
                NextDecision::Wait {
                    reason: WaitReason::UserClarification,
                    resume_at: CanonicalStage::UserRequest,
                },
            )
            .is_err()
    );
    let records = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    )
    .read_cycle("cycle-control")
    .unwrap();
    assert_eq!(records.len(), 4);
    assert_eq!(records.last().unwrap().source().related_source_record_ids(), [physical_post],);
    assert_eq!(
        control.recover("cycle-control", &recovery_authority()).unwrap().recovery_integrity(),
        RecoveryIntegrity::Ambiguous,
    );
}

#[test]
fn recovery_with_extra_relation_cannot_authorize_mutation() {
    let database = DisposableDatabase::new("recovery-extra-relation");
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::create_new(database.path()).unwrap(),
    ));
    control
        .append_request(
            "cycle-control",
            &exact_user_request(b"request before malformed recovery".to_vec()),
            &recovery_authority(),
        )
        .unwrap();
    drop(control);

    let malformed_recovery = source_with_runtime(
        "recovery-with-extra-relation",
        CanonicalStage::UserRequest,
        CanonicalRole::User,
        CanonicalSourceKind::UserBoundary,
        runtime_in_session("session:recovered", "turn:recovery", "user-1", true),
        &["request-raw", "request-raw"],
        r#"{"session_id":"session:recovered","turn_id":"turn:recovery","hook_event_name":"UserPromptSubmit","prompt":"작업_복구)"}"#.as_bytes().to_vec(),
    );
    CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    )
    .append_source(CycleState::start(), 1, malformed_recovery)
    .unwrap();

    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    ));
    let before = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    )
    .read_cycle("cycle-control")
    .unwrap()
    .len();
    let candidate = source_with_runtime(
        "judgment-after-malformed-recovery",
        CanonicalStage::UserRequest,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraJudgment,
        runtime_in_session("session:recovered", "turn:judgment", "orchestra-1", false),
        &["request-raw"],
        b"must not be authorized".to_vec(),
    );
    assert!(
        control
            .append_nondelegated_judgment(
                "cycle-control",
                candidate,
                JudgmentKind::RequestAccepted,
                "malformed recovery cannot authorize a write",
                NextDecision::Enter(CanonicalStage::OrchestraPlan),
            )
            .is_err()
    );
    let after = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    )
    .read_cycle("cycle-control")
    .unwrap()
    .len();
    assert_eq!((before, after), (2, 2));
}

#[test]
fn matching_fabricated_compact_checkpoints_do_not_settle_a_suffix() {
    let database = DisposableDatabase::new("fabricated-compact-checkpoint");
    let waiting = seed_waiting_for_approval(database.path());
    assert_compact_round_trip(
        database.path(),
        waiting.attempt().unwrap().stage(),
        "plan-ready",
        "turn:fabricated-checkpoint",
    );
    let mut records = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database.path()).unwrap(),
    )
    .read_cycle("cycle-control")
    .unwrap();
    let pre_position = records.len() - 2;
    let post_position = records.len() - 1;
    let restart_pointer = records[pre_position - 1].source().record_id().to_owned();
    let fabricated =
        CompactCheckpoint::new(waiting, None, None, None, None, None, restart_pointer).unwrap();
    let pre = &records[pre_position];
    let fabricated_pre = StoredCanonicalSource::new(
        pre.order(),
        pre.source().clone(),
        pre.before_state(),
        pre.after_state(),
        Some(
            PersistedCycleAction::control(
                waiting,
                PersistedControlKind::PreCompact,
                fabricated.encode(),
            )
            .unwrap(),
        ),
    );
    let post = &records[post_position];
    let fabricated_post = StoredCanonicalSource::new(
        post.order(),
        post.source().clone(),
        post.before_state(),
        post.after_state(),
        Some(
            PersistedCycleAction::control(
                waiting,
                PersistedControlKind::PostCompact,
                fabricated.encode(),
            )
            .unwrap(),
        ),
    );
    records[pre_position] = fabricated_pre;
    records[post_position] = fabricated_post;

    let pending = source(
        "pending-after-fabricated-compact",
        CanonicalStage::UserApproval,
        CanonicalRole::User,
        CanonicalSourceKind::UserBoundary,
        "turn:plan-decision",
        &["plan-ready", "plan"],
        r#"{"session_id":"session:cycle-control","turn_id":"turn:plan-decision","hook_event_name":"UserPromptSubmit","prompt":"작업_계속) 승인"}"#.as_bytes().to_vec(),
    );
    let pending = StoredCanonicalSource::new(
        NonZeroU64::new(records.last().unwrap().order().get() + 1).unwrap(),
        pending,
        CycleStateFingerprint::of(waiting),
        CycleStateFingerprint::of(waiting),
        None,
    );
    assert!(pending.validate_direct_lineage(&records).is_err());
}

#[test]
fn stop_progress_counts_current_unfinished_stage_through_stage_ten() {
    for (current_stage, remaining_stages) in [
        (CanonicalStage::UserRequest, 10),
        (CanonicalStage::OrchestraPlan, 9),
        (CanonicalStage::UserApproval, 8),
        (CanonicalStage::ImplementationPlanning, 7),
        (CanonicalStage::Implementation, 6),
        (CanonicalStage::Review, 5),
        (CanonicalStage::Correction, 4),
        (CanonicalStage::Verification, 3),
        (CanonicalStage::ReportClose, 2),
        (CanonicalStage::FinalReport, 1),
    ] {
        assert_eq!(
            StopDecision::work_remaining(current_stage),
            StopDecision::WorkRemaining { current_stage, remaining_stages },
        );
    }

    for decision in [
        StopDecision::WaitingForUser,
        StopDecision::InterruptedHandoffComplete,
        StopDecision::FinalClose,
    ] {
        assert!(!matches!(decision, StopDecision::WorkRemaining { .. }));
    }
}
