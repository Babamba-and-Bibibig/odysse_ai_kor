use std::fs;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;
use ody_application::ports::canonical_evidence_store::StoredCanonicalSource;
use ody_application::ports::cycle_catalog_reader::CycleCatalogReadErrorKind;
use ody_application::ports::token_ledger_reader::{
    SelectedTokenDiscoveryRequest, SelectedTokenReader, SelectedTokenSnapshot,
    SessionTokenSnapshotRequest, TokenLedgerReadResult,
};
use ody_application::services::canonical_evidence_service::{
    CanonicalEvidenceService, CanonicalPrefixReadService,
};
use ody_application::services::close_lifecycle_service::CloseLifecycleService;
use ody_application::services::control_boundary_service::ControlBoundaryService;
use ody_application::services::delegated_lifecycle_service::{
    DelegatedLifecycleService, DurableDelegatedDispatchBoundary,
};
use ody_application::services::first_admission_service::{
    FirstAdmissionInputV1, FirstAdmissionService,
};
use ody_application::services::operational_token_usage_service::{
    OperationalSelectedTokenBinding,
    OperationalSelectedTokenPartition, OperationalSelectedTokenScope,
    OperationalTokenObservationService,
};
use ody_application::services::stage_report_evidence_decoder::{
    ResolvedStage7CorrectionSourceV1, decode_stage_review_finding_set_v1,
    stage7_work_input_for_new_reservation,
};
use ody_domain::canonical_control::{PlanAuthorityLink, RecoveryAuthority};
use ody_domain::canonical_close::{
    CloseCheck, CloseCheckOutcome, ReportArtifactEvidence, ReportArtifactKind,
    ReportCloseEvidence, ReportCloseEvidenceInput, ReportCloseOutcome, Stage9PublicationBinding,
};
use ody_domain::canonical_cycle::{
    CanonicalStage, CycleState, JudgmentKind, NextDecision, WaitReason,
};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjection, CompleteDelegatedInjectionInput, DelegatedDispatchBoundary,
    DelegatedDispatchCorrelation, DelegatedPlanAuthority, ReportInjectionContract,
    RuntimeIdentityCandidate, RuntimeStartBoundary, STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT,
    STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V2, LEGACY_STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT as STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT,
    STAGE_REVIEW_FINDING_SET_OUTPUT_CONTRACT,
};
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
    CycleStateFingerprint, PersistedCycleAction, ProvenanceRef, RuntimeProvenance, Sha256Digest,
};
use ody_domain::operational_token_usage::{OperationalTokenUsage, OperationalTokenUsageTarget};
use ody_domain::project_history::{
    CANONICAL_EVIDENCE_APPLICATION_ID_V1, CANONICAL_EVIDENCE_USER_VERSION_V1,
    CanonicalAnchorV1, CanonicalDatabaseIdentityV1, ProjectHistoryLifecycleV1,
    SegmentEntryInputV1, Stage9ArtifactSetV1, Stage9PublicationInputIdentityV1,
    Stage9PublicationInputV1, Stage9SnapshotV1,
};
use ody_domain::project_report::ReportEvidenceReference;

use super::{
    NamedOperationalTokenSelection, ProjectCycleCatalogReader,
    project_named_selection, reconcile_child_binding,
};

const CYCLE_ID: &str = "cycle-c17-token-attribution";
const ROOT_LOGICAL_AGENT: &str = "fixture-root";
const ROOT_SESSION_A: &str = "10000000-0000-4000-8000-000000000001";
const ROOT_SESSION_B: &str = "10000000-0000-4000-8000-000000000002";
const ROOT_TURN_REQUEST: &str = "root-request";
const ROOT_TURN_APPROVAL: &str = "root-approval";
const ROOT_TURN_RECOVERY: &str = "root-recovery";
const CHILDREN: [(&str, &str, &str); 5] = [
    (
        "stage4-worker",
        "20000000-0000-4000-8000-000000000004",
        "child-stage4",
    ),
    (
        "stage5-worker",
        "20000000-0000-4000-8000-000000000005",
        "child-stage5",
    ),
    (
        "stage6-worker",
        "20000000-0000-4000-8000-000000000006",
        "child-stage6",
    ),
    (
        "stage7-worker",
        "20000000-0000-4000-8000-000000000007",
        "child-stage7",
    ),
    (
        "stage8-worker",
        "20000000-0000-4000-8000-000000000008",
        "child-stage8",
    ),
];
const G1_STAGE9_REPORTER: (&str, &str, &str) = (
    "stage9-worker",
    "20000000-0000-4000-8000-000000000009",
    "child-stage9",
);
static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(1);

struct FixtureRoot(Option<PathBuf>);

impl FixtureRoot {
    fn new() -> Self {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("fixture time should follow the Unix epoch")
            .as_nanos();
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let temporary_parent =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../target/tmp");
        fs::create_dir_all(&temporary_parent)
            .expect("the repository-local fixture parent should exist");
        let root = temporary_parent.join(format!(
            "ody-c17-token-attribution-{}-{timestamp}-{sequence}",
            std::process::id(),
        ));
        fs::create_dir(&root).expect("the fixture child should be created once");
        Self(Some(root))
    }

    fn path(&self) -> &Path {
        self.0.as_deref().expect("the fixture child should still exist")
    }


}

impl Drop for FixtureRoot {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = fs::remove_dir_all(path);
        }
    }
}

struct CanonicalFixture {
    root: FixtureRoot,
    cutoff: CanonicalAnchorV1,
}

#[derive(Clone, Copy)]
enum ReturnBody {
    Opaque,
    CodeNoChange,
    ReviewNoFindings,
    CorrectionNoChange,
    CheckPass,
    DeveloperPresentations,
}

struct StageOutcome {
    judgment_record_id: String,
    return_source: CanonicalSourceEnvelope,
    return_order: NonZeroU64,
    correlation_line: String,
}

#[allow(clippy::too_many_arguments)]
fn source(
    record_id: impl Into<String>,
    stage: CanonicalStage,
    role: CanonicalRole,
    kind: CanonicalSourceKind,
    runtime: RuntimeProvenance,
    related: Vec<String>,
    payload: impl Into<Vec<u8>>,
) -> CanonicalSourceEnvelope {
    let record_id = record_id.into();
    CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            source_ref: format!("fixture:{record_id}"),
            record_id,
            cycle_id: CYCLE_ID.to_owned(),
            stage,
            role,
            kind,
            captured_at: "2026-08-28T00:00:00Z".to_owned(),
            runtime,
            related_source_record_ids: related,
        },
        payload,
    )
    .expect("canonical fixture source should validate")
}

fn known(field: &'static str, value: &str) -> ProvenanceRef {
    ProvenanceRef::known(field, value).expect("fixture provenance should validate")
}

fn orchestra_runtime(session: &str, turn: &str) -> RuntimeProvenance {
    RuntimeProvenance::new(
        known("runtime_session_id", session),
        known("runtime_turn_id", turn),
        known("logical_agent_id", ROOT_LOGICAL_AGENT),
        ProvenanceRef::Unavailable,
        ProvenanceRef::NotApplicable,
    )
}

fn user_runtime(session: &str, turn: &str) -> RuntimeProvenance {
    RuntimeProvenance::new(
        known("runtime_session_id", session),
        known("runtime_turn_id", turn),
        known("logical_agent_id", "xavi-user"),
        ProvenanceRef::NotApplicable,
        ProvenanceRef::NotApplicable,
    )
}

fn user_prompt_payload(session: &str, turn: &str, prompt: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "hook_event_name":"UserPromptSubmit",
        "session_id":session,
        "turn_id":turn,
        "prompt":prompt,
    }))
    .expect("formal user prompt payload should encode")
}

fn child_runtime(task: &str, agent: &str, turn: &str) -> RuntimeProvenance {
    RuntimeProvenance::new(
        known("runtime_session_id", ROOT_SESSION_B),
        known("runtime_turn_id", turn),
        known("logical_agent_id", task),
        known("runtime_agent_id", agent),
        known("parent_logical_agent_id", ROOT_LOGICAL_AGENT),
    )
}

fn build_canonical_fixture() -> CanonicalFixture {
    let root = FixtureRoot::new();
    let cycle_directory = root.path().join(".xavi").join("cycles").join(CYCLE_ID);
    fs::create_dir_all(&cycle_directory).expect("canonical cycle directory should be created");
    let database = cycle_directory.join("canonical.sqlite3");
    let store = ody_evidence_db::CanonicalEvidenceStoreFactory::new()
        .create_new(&database)
        .expect("정식 데이터베이스 should be created by the production factory");
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(store));
    let repository_root = root.path().to_str().expect("fixture root should be UTF-8");
    let recovery_a = RecoveryAuthority::new(repository_root, ROOT_SESSION_A, ROOT_LOGICAL_AGENT)
        .expect("initial recovery authority should validate");

    let request = source(
        "request",
        CanonicalStage::UserRequest,
        CanonicalRole::User,
        CanonicalSourceKind::UserBoundary,
        user_runtime(ROOT_SESSION_A, ROOT_TURN_REQUEST),
        Vec::new(),
        user_prompt_payload(ROOT_SESSION_A, ROOT_TURN_REQUEST, "작업_시작)"),
    );
    control
        .append_request(CYCLE_ID, &request, &recovery_a)
        .expect("Stage 1 request should pass the public gate");
    let request_judgment = source(
        "request-judgment",
        CanonicalStage::UserRequest,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraJudgment,
        orchestra_runtime(ROOT_SESSION_A, ROOT_TURN_REQUEST),
        vec!["request".to_owned()],
        b"request accepted".to_vec(),
    );
    control
        .append_nondelegated_judgment(
            CYCLE_ID,
            request_judgment,
            JudgmentKind::RequestAccepted,
            "request accepted",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .expect("Stage 1 judgment should pass the public gate");

    let plan_authority = DelegatedPlanAuthority::new("fixture plan", "fixture-plan-r1")
        .expect("plan authority should validate");
    let plan = source(
        "plan",
        CanonicalStage::OrchestraPlan,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraPlan,
        orchestra_runtime(ROOT_SESSION_A, ROOT_TURN_REQUEST),
        vec!["request-judgment".to_owned()],
        plan_authority.encode(),
    );
    control
        .append_plan(CYCLE_ID, &plan)
        .expect("Stage 2 plan should pass the public gate");
    let plan_judgment = source(
        "plan-judgment",
        CanonicalStage::OrchestraPlan,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraJudgment,
        orchestra_runtime(ROOT_SESSION_A, ROOT_TURN_REQUEST),
        vec!["plan".to_owned()],
        b"plan ready".to_vec(),
    );
    control
        .append_nondelegated_judgment(
            CYCLE_ID,
            plan_judgment,
            JudgmentKind::PlanReadyForApproval,
            "plan ready",
            NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            },
        )
        .expect("Stage 2 judgment should pass the public gate");

    let approval_raw = user_prompt_payload(
        ROOT_SESSION_A,
        ROOT_TURN_APPROVAL,
        "작업_계속) approve fixture scope",
    );
    let pending_approval = source(
        "approval-pending",
        CanonicalStage::UserApproval,
        CanonicalRole::User,
        CanonicalSourceKind::UserBoundary,
        user_runtime(ROOT_SESSION_A, ROOT_TURN_APPROVAL),
        vec!["plan-judgment".to_owned(), "plan".to_owned()],
        approval_raw.clone(),
    );
    control
        .capture_plan_decision(CYCLE_ID, &pending_approval)
        .expect("Stage 3 raw approval should pass the public capture gate");
    let approval = source(
        "approval",
        CanonicalStage::UserApproval,
        CanonicalRole::User,
        CanonicalSourceKind::UserApproval,
        user_runtime(ROOT_SESSION_A, ROOT_TURN_APPROVAL),
        vec![
            "plan-judgment".to_owned(),
            "plan".to_owned(),
            "approval-pending".to_owned(),
        ],
        approval_raw,
    );
    let approval_link = PlanAuthorityLink::new("plan", "fixture-plan-r1", "fixture scope")
        .expect("approval link should validate");
    control
        .resume_approval(CYCLE_ID, approval, &approval_link)
        .expect("Stage 3 approval should pass the public resume gate");
    let approval_judgment = source(
        "approval-judgment",
        CanonicalStage::UserApproval,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraJudgment,
        orchestra_runtime(ROOT_SESSION_A, ROOT_TURN_APPROVAL),
        vec!["approval".to_owned()],
        b"approved".to_vec(),
    );
    let approved = control
        .append_nondelegated_judgment(
            CYCLE_ID,
            approval_judgment,
            JudgmentKind::Approved,
            "approved",
            NextDecision::Enter(CanonicalStage::ImplementationPlanning),
        )
        .expect("Stage 3 judgment should pass the public gate");
    let mut state = approved.transition().next_state();

    let recovery_b = RecoveryAuthority::new(repository_root, ROOT_SESSION_B, ROOT_LOGICAL_AGENT)
        .expect("handoff recovery authority should validate");
    let handoff = source(
        "recovery-handoff",
        CanonicalStage::ImplementationPlanning,
        CanonicalRole::User,
        CanonicalSourceKind::UserBoundary,
        user_runtime(ROOT_SESSION_B, ROOT_TURN_RECOVERY),
        vec!["approval-judgment".to_owned()],
        user_prompt_payload(ROOT_SESSION_B, ROOT_TURN_RECOVERY, "작업_복구)"),
    );
    let mut order = control
        .append_runtime_handoff(CYCLE_ID, &handoff, &recovery_b)
        .expect("the public recovery handoff gate should admit the new root session")
        .order()
        .get();
    drop(control);

    let store = ody_evidence_db::CanonicalEvidenceStoreFactory::new()
        .open_existing(&database)
        .expect("delegated lifecycle should open the existing 정식 데이터베이스");
    let delegated = DelegatedLifecycleService::new(store);
    let stage4 = append_stage(
        &delegated,
        &mut state,
        &mut order,
        "approval-judgment",
        4,
        ReturnBody::Opaque,
        "fixture Stage 4 work",
        true,
    );
    let stage5 = append_stage(
        &delegated,
        &mut state,
        &mut order,
        &stage4.judgment_record_id,
        5,
        ReturnBody::CodeNoChange,
        "fixture Stage 5 work",
        false,
    );
    let stage6 = append_stage(
        &delegated,
        &mut state,
        &mut order,
        &stage5.judgment_record_id,
        6,
        ReturnBody::ReviewNoFindings,
        "fixture Stage 6 work",
        false,
    );
    let review_reference = ReportEvidenceReference::new(
        stage6.return_order,
        stage6.return_source.record_id(),
        stage6.return_source.source_ref(),
        stage6.return_source.payload_hash(),
    )
    .expect("Stage 6 source reference should validate");
    let review = decode_stage_review_finding_set_v1(
        Some(stage6.return_source.payload()),
        &stage6.correlation_line,
        review_reference,
    )
    .expect("the production Stage 6 decoder should accept the fixture return");
    let correction_source =
        ResolvedStage7CorrectionSourceV1::from_stage6_review(NonZeroU64::MIN, &review);
    let stage7_work = stage7_work_input_for_new_reservation(
        "preserve the accepted no-findings authority",
        &correction_source,
    )
    .expect("the production Stage 7 work-input builder should accept the authority");
    let stage7 = append_stage(
        &delegated,
        &mut state,
        &mut order,
        &stage6.judgment_record_id,
        7,
        ReturnBody::CorrectionNoChange,
        &stage7_work,
        false,
    );
    let stage8 = append_stage(
        &delegated,
        &mut state,
        &mut order,
        &stage7.judgment_record_id,
        8,
        ReturnBody::CheckPass,
        "fixture Stage 8 work",
        false,
    );
    assert_eq!(stage8.judgment_record_id, "stage8-judgment");
    drop(delegated);

    let store = ody_evidence_db::CanonicalEvidenceStoreFactory::new()
        .open_read_only(&database)
        .expect("the final canonical snapshot should open read-only");
    let snapshot = CanonicalEvidenceService::new(store)
        .read_cycle_snapshot(CYCLE_ID)
        .expect("the production snapshot service should replay Stage 1 through Stage 8");
    let cutoff_record = snapshot
        .records()
        .iter()
        .find(|record| record.source().record_id() == stage8.judgment_record_id.as_str())
        .expect("Stage 8 cutoff should exist");
    assert_eq!(cutoff_record.source().record_id(), "stage8-judgment");
    let store = ody_evidence_db::CanonicalEvidenceStoreFactory::new()
        .open_read_only(&database)
        .expect("the prefix source should open read-only");
    let prefix = CanonicalPrefixReadService::new(store)
        .read_prefix(CYCLE_ID, cutoff_record.order(), cutoff_record.source().record_id())
        .expect("the production prefix service should derive the exact Stage 8 digest");
    let cutoff = CanonicalAnchorV1::new(
        cutoff_record.source().record_id(),
        cutoff_record.order().get(),
        cutoff_record.source().envelope_hash(),
        cutoff_record.after_state().digest(),
        1,
        prefix.digest(),
    )
    .expect("the exact Stage 8 anchor should validate");
    CanonicalFixture { root, cutoff }
}

#[allow(clippy::too_many_arguments)]
fn append_stage(
    service: &DelegatedLifecycleService,
    state: &mut CycleState,
    order: &mut u64,
    previous_judgment_record_id: &str,
    stage_number: u8,
    return_body: ReturnBody,
    stage_work_input: &str,
    early_start: bool,
) -> StageOutcome {
    let stage = state.attempt().expect("delegated stage should be active").stage();
    assert_eq!(stage.number(), stage_number);
    let index = usize::from(stage_number - 4);
    let (task, runtime_agent, child_turn) = if stage == CanonicalStage::ReportClose {
        G1_STAGE9_REPORTER
    } else {
        CHILDREN[index]
    };
    let role = match stage {
        CanonicalStage::ImplementationPlanning => CanonicalRole::Planning,
        CanonicalStage::Implementation | CanonicalStage::Correction => CanonicalRole::Codegen,
        CanonicalStage::Review => CanonicalRole::Review,
        CanonicalStage::Verification => CanonicalRole::Test,
        CanonicalStage::ReportClose => CanonicalRole::CycleReport,
        _ => panic!("fixture stage is not delegated Stage 4 through Stage 9"),
    };
    let expected_output = match return_body {
        ReturnBody::Opaque => "return the exact implementation plan",
        ReturnBody::CodeNoChange | ReturnBody::CorrectionNoChange => {
            STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT
        }
        ReturnBody::ReviewNoFindings => STAGE_REVIEW_FINDING_SET_OUTPUT_CONTRACT,
        ReturnBody::CheckPass => STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT,
        ReturnBody::DeveloperPresentations => STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V2,
    };
    let dispatch_id = format!("stage{stage_number}-dispatch");
    let injection_id = format!("stage{stage_number}-injection");
    let pre_id = format!("stage{stage_number}-pre");
    let post_id = format!("stage{stage_number}-post");
    let binding_id = if early_start {
        format!("stage{stage_number}-start")
    } else {
        format!("stage{stage_number}-binding")
    };
    let return_id = format!("stage{stage_number}-return");
    let judgment_id = format!("stage{stage_number}-judgment");
    let injection = CompleteDelegatedInjection::new_with_return_correlation(
        *state,
        CompleteDelegatedInjectionInput {
            cycle_id: CYCLE_ID.to_owned(),
            dispatch_id: dispatch_id.clone(),
            target_role: role,
            logical_agent_id: task.to_owned(),
            expected_logical_parent_id: ROOT_LOGICAL_AGENT.to_owned(),
            expected_runtime_session_id: ROOT_SESSION_B.to_owned(),
            expected_runtime_turn_id: ROOT_TURN_RECOVERY.to_owned(),
            purpose: format!("complete canonical Stage {stage_number}"),
            relevant_context: "the accepted canonical prefix".to_owned(),
            work_information: "perform the exact delegated fixture operation".to_owned(),
            expected_output: expected_output.to_owned(),
            approved_scope: "fixture scope".to_owned(),
            approval_evidence_record_id: "approval".to_owned(),
            orchestra_plan: "fixture plan".to_owned(),
            orchestra_plan_revision: "fixture-plan-r1".to_owned(),
            orchestra_plan_record_id: "plan".to_owned(),
            stage_work_input: stage_work_input.to_owned(),
            architecture_constraints: "preserve inward dependency direction".to_owned(),
            existing_structure_constraints: "use public lifecycle gates".to_owned(),
            cautions: "do not infer token ownership".to_owned(),
            key_information: "bind the exact runtime child".to_owned(),
            previous_judgment_record_id: previous_judgment_record_id.to_owned(),
            previous_next_decision: NextDecision::Enter(stage),
            report_contract: if stage == CanonicalStage::ReportClose {
                ReportInjectionContract::required(
                    "typed Stage 8 cutoff",
                    "typed code changes",
                    "typed missing evidence",
                    "내용 기반 게시본",
                    "matching server and browser",
                )
            } else {
                ReportInjectionContract::NotApplicable
            },
            success_criteria: "the exact typed result is accepted".to_owned(),
            stop_criteria: "stop on any lineage mismatch".to_owned(),
        },
    )
    .expect("delegated injection should validate");
    let injection_source = source(
        injection_id.clone(),
        stage,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::InjectionBundle,
        orchestra_runtime(ROOT_SESSION_B, ROOT_TURN_RECOVERY),
        injection
            .required_source_record_ids()
            .into_iter()
            .map(str::to_owned)
            .collect(),
        injection.encode(),
    );
    *order = service
        .reserve_dispatch(*state, *order, injection_source, injection.clone())
        .expect("the production reservation gate should append the injection")
        .receipt()
        .order()
        .get();

    let review_id = format!("stage{stage_number}-initial-approval");
    let review_payload = serde_json::to_vec(&json!({
        "decision": "Approve", "summary": "Checked the exact delegated instruction",
        "rationale": "Purpose, scope, prerequisites and output agree with the canonical plan",
    })).unwrap();
    let review = ody_domain::canonical_delegation::initial_review::InitialDispatchReview {
        injection_id: injection_id.clone(), injection_hash: Sha256Digest::of_payload(&injection.encode()),
        attempt_sequence: injection.attempt().sequence(),
        source_payload_hash: Sha256Digest::of_payload(&review_payload),
        decision: ody_domain::canonical_delegation::initial_review::InitialReviewDecision::Approve,
        summary: "Checked the exact delegated instruction".into(),
        rationale: "Purpose, scope, prerequisites and output agree with the canonical plan".into(),
    };
    *order = service.append_initial_review(*state, *order, source(
        review_id.clone(), stage, CanonicalRole::Orchestra, CanonicalSourceKind::OrchestraJudgment,
        orchestra_runtime(ROOT_SESSION_B, ROOT_TURN_RECOVERY), vec![injection_id.clone()], review_payload,
    ), review).expect("the production initial review should approve this exact material").order().get();

    let correlation = DelegatedDispatchCorrelation::new(
        dispatch_id,
        ROOT_SESSION_B,
        ROOT_TURN_RECOVERY,
        "spawn_agent",
        format!("stage{stage_number}-tool-use"),
        task,
        Sha256Digest::of_payload(format!("stage{stage_number}-input").as_bytes()),
    )
    .expect("dispatch correlation should validate");
    let pre_raw = format!("stage{stage_number} selected Pre").into_bytes();
    let pre_boundary =
        DelegatedDispatchBoundary::pre_tool_use(correlation.clone(), Sha256Digest::of_payload(&pre_raw));
    let pre_source = source(
        pre_id.clone(),
        stage,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::RuntimeBoundary,
        orchestra_runtime(ROOT_SESSION_B, ROOT_TURN_RECOVERY),
        vec![injection_id.clone(), review_id],
        pre_raw,
    );
    let (receipt, pre_phase) = service
        .observe_pre_tool_use(*state, *order, pre_source, pre_boundary)
        .expect("the production Pre gate should append the selected boundary")
        .into_parts();
    *order = receipt.order().get();
    let DurableDelegatedDispatchBoundary::PreObserved(_observed) = pre_phase else {
        panic!("the Pre gate should return the observed phase")
    };

    let started = if early_start {
        let start_raw = format!("stage{stage_number} early Start").into_bytes();
        let start_boundary = RuntimeStartBoundary::new(
            Sha256Digest::of_payload(&start_raw),
            ROOT_SESSION_B,
            child_turn,
            runtime_agent,
            "default",
        )
        .expect("early runtime Start should validate");
        let start_source = source(
            binding_id.clone(),
            stage,
            role,
            CanonicalSourceKind::RuntimeBoundary,
            child_runtime(task, runtime_agent, child_turn),
            vec![injection_id.clone(), pre_id.clone()],
            start_raw,
        );
        let appended = service
            .observe_runtime_start(*state, *order, start_source, start_boundary)
            .expect("the production early Start gate should append the runtime identity");
        *order = appended.receipt().order().get();
        Some(appended.started().clone())
    } else {
        None
    };

    let post_raw = format!("stage{stage_number} selected Post").into_bytes();
    let post_boundary = DelegatedDispatchBoundary::post_tool_use(
        correlation,
        Sha256Digest::of_payload(&post_raw),
        task,
        Sha256Digest::of_payload(format!("stage{stage_number}-response").as_bytes()),
    )
    .expect("selected Post should validate");
    let post_source = source(
        post_id.clone(),
        stage,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::RuntimeBoundary,
        orchestra_runtime(ROOT_SESSION_B, ROOT_TURN_RECOVERY),
        vec![pre_id],
        post_raw,
    );
    let (receipt, post_phase) = service
        .observe_post_tool_use(*state, *order, post_source, post_boundary.clone())
        .expect("the production Post gate should append the correlated boundary")
        .into_parts();
    *order = receipt.order().get();
    let DurableDelegatedDispatchBoundary::PostObserved(pending) = post_phase else {
        panic!("the Post gate should return the pending phase")
    };
    let pending = *pending;
    let _bound = if let Some(started) = started {
        started
            .correlate_post_tool_use(post_id.clone(), post_boundary)
            .expect("the early Start path should correlate its later Post")
    } else {
        let candidate = RuntimeIdentityCandidate {
            runtime_session_id: known("runtime_session_id", ROOT_SESSION_B),
            child_runtime_turn_id: known("child_runtime_turn_id", child_turn),
            runtime_agent_id: known("runtime_agent_id", runtime_agent),
            runtime_agent_type: known("runtime_agent_type", "default"),
        };
        let bound = pending
            .bind_runtime(&binding_id, &candidate)
            .expect("the runtime identity should bind to the correlated Post");
        let binding_source = source(
            binding_id.clone(),
            stage,
            role,
            CanonicalSourceKind::RuntimeIdentityBinding,
            child_runtime(task, runtime_agent, child_turn),
            vec![injection_id.clone(), post_id.clone()],
            bound.encode(),
        );
        *order = service
            .bind_runtime(*state, *order, binding_source)
            .expect("the production binding gate should append the runtime identity")
            .receipt()
            .order()
            .get();
        bound
    };

    let correlation_line = injection.delegated_return_correlation_line();
    let return_payload = match return_body {
        ReturnBody::Opaque => format!("{correlation_line}\nimplementation plan ready"),
        ReturnBody::CodeNoChange => format!(
            "{correlation_line}\nXAVI_STAGE_CODE_CHANGE_SET_V1\n\
             {{\"schema\":\"xavi.stage-code-change-set.v1\",\"outcome\":\"no-change\",\
             \"unavailable_reason\":null,\"correction_bases\":[],\"files\":[]}}"
        ),
        ReturnBody::ReviewNoFindings => format!(
            "{correlation_line}\nXAVI_STAGE_REVIEW_FINDING_SET_V1\n\
             {{\"schema\":\"xavi.stage-review-finding-set.v1\",\"outcome\":\"no-findings\",\
             \"findings\":[]}}"
        ),
        ReturnBody::CorrectionNoChange => format!(
            "{correlation_line}\nXAVI_STAGE_CODE_CHANGE_SET_V1\n\
             {{\"schema\":\"xavi.stage-code-change-set.v1\",\"outcome\":\"no-change\",\
             \"unavailable_reason\":null,\"correction_bases\":[{{\"kind\":\"stage6-no-findings\",\
             \"review_attempt_sequence\":1,\"review_return_record_id\":\"stage6-return\"}}],\
             \"files\":[]}}"
        ),
        ReturnBody::CheckPass => format!(
            "{correlation_line}\nXAVI_STAGE8_CHECK_MATRIX_V1\n\
             CHECK\tfocused\tPASS\nXAVI_STAGE8_CHECK_MATRIX_END_V1"
        ),
        ReturnBody::DeveloperPresentations => format!(
            "{correlation_line}\nXAVI_STAGE9_DEVELOPER_PRESENTATIONS_V1\n\
             FORMAT_IDENTIFIER\txavi.developer-presentation.v1\nLOCALE\tko-KR\nPRESENTATION\n\
             LOGICAL_CYCLE_ID\t{CYCLE_ID}\nREPORT_INPUT_KEY\tfirst:g1-public-boundary\n\
             STAGE\t8\nATTEMPT_SEQUENCE\t1\nSOURCE_RECORD_ID\tstage8-return\n\
             TRANSFORMATION_STATUS\tAVAILABLE\nONE_LINE_SUMMARY_KO\t검증 결과를 보고 경계에 연결했다.\n\
             WORK_PERFORMED_KO\t정확한 검증 반환을 사용했다.\nRATIONALE_KO\t저장된 결과만 채택했다.\n\
             RESULT_AND_IMPACT_KO\t보고서 준비를 진행할 수 있다.\nVERIFICATION_KO\t집중 검사 상태를 보존했다.\n\
             REMAINING_AND_NEXT_KO\t정확한 게시 경계를 확인한다.\nUNAVAILABLE_REASON\t-\n\
             END_PRESENTATION\nXAVI_STAGE9_DEVELOPER_PRESENTATIONS_END_V1"
        ),
    }
    .into_bytes();
    let return_source = source(
        return_id.clone(),
        stage,
        role,
        CanonicalSourceKind::AgentReturn,
        child_runtime(task, runtime_agent, child_turn),
        vec![injection_id, binding_id],
        return_payload,
    );
    let returned = service
        .receive_return(*state, *order, return_source.clone())
        .expect("the production return gate should append the exact child result");
    *order = returned.receipt().order().get();
    let return_order = returned.receipt().order();
    let (judgment, next) = match stage {
        CanonicalStage::ImplementationPlanning => (
            JudgmentKind::AcceptedForCodegen,
            NextDecision::Enter(CanonicalStage::Implementation),
        ),
        CanonicalStage::Implementation => (
            JudgmentKind::AcceptedForReview,
            NextDecision::Enter(CanonicalStage::Review),
        ),
        CanonicalStage::Review => (
            JudgmentKind::AcceptedFixList,
            NextDecision::Enter(CanonicalStage::Correction),
        ),
        CanonicalStage::Correction => (
            JudgmentKind::AcceptedForTest,
            NextDecision::Enter(CanonicalStage::Verification),
        ),
        CanonicalStage::Verification => (
            JudgmentKind::AcceptedForReport,
            NextDecision::Enter(CanonicalStage::ReportClose),
        ),
        CanonicalStage::ReportClose => (
            JudgmentKind::AcceptedForCloseOperations,
            NextDecision::ContinueReportClose,
        ),
        _ => unreachable!("only Stage 4 through Stage 9 reach this fixture"),
    };
    let judgment_source = source(
        judgment_id.clone(),
        stage,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraJudgment,
        orchestra_runtime(ROOT_SESSION_B, ROOT_TURN_RECOVERY),
        vec![return_id],
        format!("accepted Stage {stage_number}").into_bytes(),
    );
    let accepted = service
        .judge_result(
            *state,
            *order,
            judgment_source,
            judgment,
            format!("accepted Stage {stage_number}"),
            next,
        )
        .expect("the production judgment gate should accept the exact delegated result");
    *order = accepted.receipt().order().get();
    *state = accepted.transition().next_state();
    StageOutcome {
        judgment_record_id: judgment_id,
        return_source,
        return_order,
        correlation_line,
    }
}

const G1_PUBLICATION_ID: &str = "publication-c21-g1";
const G1_ROOT_TURN_STAGE9: &str = "root-stage9-exact";
const G1_ROOT_TURN_FINAL: &str = "root-stage10-final-close";
const G1_REPORTER_TASK: &str = "cycle-report-worker";
const G1_REPORTER_AGENT: &str = "30000000-0000-4000-8000-000000000009";
const G1_REPORTER_TURN: &str = "child-stage9-report";

struct G1PublicationContext {
    lifecycle: ProjectHistoryLifecycleV1,
    artifacts: Stage9ArtifactSetV1,
    inputs: Vec<Stage9PublicationInputV1>,
}

fn g1_publication_context(
    canonical: &CanonicalFixture,
    visible_cutoff: CanonicalAnchorV1,
) -> G1PublicationContext {
    let history_path = canonical.root.path().join("g1-public-boundary-history.sqlite3");
    let store = ody_evidence_db::ProjectHistoryStoreFactory::new()
        .create_new(&history_path)
        .expect("G1 public-boundary Project History should open");
    let entry = SegmentEntryInputV1::new(
        visible_cutoff.record_id(),
        visible_cutoff.cycle_order(),
        visible_cutoff.envelope_hash(),
        visible_cutoff.after_state_hash(),
        visible_cutoff.prefix_digest_version(),
        visible_cutoff.prefix_digest(),
    )
    .expect("G1 public-boundary segment entry should validate");
    let entry_anchor = CanonicalAnchorV1::from_segment_entry(&entry);
    let raw = user_prompt_payload(
        ROOT_SESSION_B,
        ROOT_TURN_RECOVERY,
        "작업_시작) G1 public boundary",
    );
    let admission = FirstAdmissionInputV1::new(
        "작업_시작) G1 public boundary",
        raw.clone(),
        Sha256Digest::of_payload(&raw),
        canonical
            .root
            .path()
            .to_str()
            .expect("G1 fixture root should be UTF-8"),
        ROOT_LOGICAL_AGENT,
        ROOT_SESSION_B,
        ROOT_TURN_RECOVERY,
        "2026-09-02T12:00:00+09:00",
        CYCLE_ID,
        entry,
    )
    .expect("G1 public-boundary admission should validate");
    let admitted = FirstAdmissionService::new(store)
        .commit(&admission)
        .expect("G1 public-boundary admission should persist");
    let lifecycle = ProjectHistoryLifecycleV1::from_first_admission(admitted.bundle())
        .expect("G1 public-boundary lifecycle should replay");
    let segment = lifecycle
        .state()
        .segments()
        .last()
        .expect("G1 public-boundary segment should exist");
    let input = Stage9PublicationInputV1::new(
        Stage9PublicationInputIdentityV1::first_class(segment.segment_id())
            .expect("G1 segment identity should validate"),
        CanonicalDatabaseIdentityV1::new(
            CANONICAL_EVIDENCE_APPLICATION_ID_V1,
            CANONICAL_EVIDENCE_USER_VERSION_V1,
            CYCLE_ID,
        )
        .expect("G1 정식 데이터베이스 identity should validate"),
        entry_anchor,
        visible_cutoff,
    )
    .expect("G1 publication input should validate");
    G1PublicationContext {
        lifecycle,
        artifacts: Stage9ArtifactSetV1::new(
            Sha256Digest::of_payload(b"g1-index"),
            Sha256Digest::of_payload(b"g1-manifest"),
            Sha256Digest::of_payload(b"g1-styles"),
            Sha256Digest::of_payload(b"g1-script"),
            Sha256Digest::of_payload(b"g1-assets-v1"),
        ),
        inputs: vec![input],
    }
}

fn g1_stage9_snapshot(
    context: &G1PublicationContext,
    report_close_anchor: CanonicalAnchorV1,
) -> Stage9SnapshotV1 {
    let event = context
        .lifecycle
        .publish_stage9(
            "2026-09-02T12:01:00+09:00",
            ROOT_SESSION_B,
            G1_ROOT_TURN_STAGE9,
            context.artifacts.clone(),
            report_close_anchor,
            context.inputs.clone(),
        )
        .expect("G1 typed Stage9Snapshot event should validate");
    context
        .lifecycle
        .apply(&event)
        .expect("G1 Stage9Snapshot event should apply")
        .into_lifecycle()
        .stage9_snapshots()
        .first()
        .expect("G1 Stage9Snapshot should be retained")
        .clone()
}

fn g1_synthetic_anchor(record_id: &str, order: u64) -> CanonicalAnchorV1 {
    CanonicalAnchorV1::new(
        record_id,
        order,
        Sha256Digest::of_payload(format!("{record_id}-envelope").as_bytes()),
        Sha256Digest::of_payload(format!("{record_id}-state").as_bytes()),
        1,
        Sha256Digest::of_payload(format!("{record_id}-prefix").as_bytes()),
    )
    .expect("G1 synthetic mismatch anchor should validate")
}

fn g1_report_artifacts(artifacts: &Stage9ArtifactSetV1) -> Vec<ReportArtifactEvidence> {
    ReportArtifactKind::CURRENT
        .into_iter()
        .zip([
            artifacts.index_sha256(),
            artifacts.manifest_sha256(),
            artifacts.styles_sha256(),
            artifacts.script_sha256(),
        ])
        .map(|(kind, hash)| {
            ReportArtifactEvidence::new(
                kind,
                format!("/g1/{}", kind.file_name()),
                hash,
                Some(hash),
                Some(hash),
            )
            .expect("G1 report artifact should validate")
        })
        .collect()
}

fn g1_passed(detail: &str) -> CloseCheck {
    CloseCheck::new(CloseCheckOutcome::Passed, detail)
        .expect("G1 passed close check should validate")
}

fn g1_stage9_state() -> CycleState {
    let transition = |state: CycleState, kind, next| {
        state
            .apply_judgment(kind, "G1 typed transition", next)
            .expect("G1 typed transition should validate")
            .next_state()
    };
    let state = transition(
        CycleState::start(),
        JudgmentKind::RequestAccepted,
        NextDecision::Enter(CanonicalStage::OrchestraPlan),
    );
    let state = transition(
        state,
        JudgmentKind::PlanReadyForApproval,
        NextDecision::Wait {
            reason: WaitReason::UserApproval,
            resume_at: CanonicalStage::UserApproval,
        },
    )
    .resume_wait(WaitReason::UserApproval)
    .expect("G1 approval wait should resume");
    let state = transition(
        state,
        JudgmentKind::Approved,
        NextDecision::Enter(CanonicalStage::ImplementationPlanning),
    );
    let state = transition(
        state,
        JudgmentKind::AcceptedForCodegen,
        NextDecision::Enter(CanonicalStage::Implementation),
    );
    let state = transition(
        state,
        JudgmentKind::AcceptedForReview,
        NextDecision::Enter(CanonicalStage::Review),
    );
    let state = transition(
        state,
        JudgmentKind::AcceptedFixList,
        NextDecision::Enter(CanonicalStage::Correction),
    );
    let state = transition(
        state,
        JudgmentKind::AcceptedForTest,
        NextDecision::Enter(CanonicalStage::Verification),
    );
    transition(
        state,
        JudgmentKind::AcceptedForReport,
        NextDecision::Enter(CanonicalStage::ReportClose),
    )
}

fn g1_push_record(
    records: &mut Vec<StoredCanonicalSource>,
    state: CycleState,
    source: CanonicalSourceEnvelope,
    action: Option<PersistedCycleAction>,
) {
    let order = u64::try_from(records.len())
        .expect("G1 record count should fit u64")
        .checked_add(1)
        .and_then(NonZeroU64::new)
        .expect("G1 record order should be nonzero");
    let fingerprint = CycleStateFingerprint::of(state);
    records.push(StoredCanonicalSource::new(
        order,
        source,
        fingerprint,
        fingerprint,
        action,
    ));
}

#[allow(clippy::too_many_arguments)]
fn g1_push_orchestra_record(
    records: &mut Vec<StoredCanonicalSource>,
    state: CycleState,
    record_id: &str,
    stage: CanonicalStage,
    kind: CanonicalSourceKind,
    session: &str,
    turn: &str,
    related: Vec<String>,
) {
    g1_push_record(
        records,
        state,
        source(
            record_id,
            stage,
            CanonicalRole::Orchestra,
            kind,
            orchestra_runtime(session, turn),
            related,
            record_id.as_bytes().to_vec(),
        ),
        None,
    );
}

fn g1_push_recovery_record(
    records: &mut Vec<StoredCanonicalSource>,
    state: CycleState,
    record_id: &str,
    session: &str,
    turn: &str,
    prompt: &str,
) {
    g1_push_record(
        records,
        state,
        source(
            record_id,
            CanonicalStage::ReportClose,
            CanonicalRole::User,
            CanonicalSourceKind::UserBoundary,
            user_runtime(session, turn),
            Vec::new(),
            user_prompt_payload(session, turn, prompt),
        ),
        None,
    );
}

fn g1_root_binding(session: &str, turn: &str) -> OperationalSelectedTokenBinding {
    OperationalSelectedTokenBinding::new(
        OperationalTokenUsageTarget::root(session, turn)
            .expect("G1 literal root target should validate"),
        OperationalSelectedTokenPartition::Orchestra,
        None,
    )
    .expect("G1 literal root binding should validate")
}

fn g1_child_target(agent: &str, turn: &str, task: &str) -> OperationalTokenUsageTarget {
    OperationalTokenUsageTarget::child(ROOT_SESSION_B, agent, turn, task)
        .expect("G1 literal child target should validate")
}

fn g1_child_binding(
    target: OperationalTokenUsageTarget,
    role: CanonicalRole,
    parent_turn: &str,
) -> OperationalSelectedTokenBinding {
    OperationalSelectedTokenBinding::new(
        target,
        OperationalSelectedTokenPartition::Role(role),
        Some(parent_turn.to_owned()),
    )
    .expect("G1 literal child binding should validate")
}

fn g1_record_anchor(records: &[StoredCanonicalSource], index: usize) -> CanonicalAnchorV1 {
    let record = &records[index];
    CanonicalAnchorV1::new(
        record.source().record_id(),
        record.order().get(),
        record.source().envelope_hash(),
        record.after_state().digest(),
        1,
        Sha256Digest::of_payload(
            format!("g1-prefix-{}", record.order()).as_bytes(),
        ),
    )
    .expect("G1 anchor should validate")
}

fn g1_append_child_authority(records: &mut Vec<StoredCanonicalSource>, state: CycleState, suffix: &str) -> (String, Sha256Digest, String) {
    let dispatch_id = format!("g1-authority-{suffix}-dispatch");
    let injection_id = format!("g1-authority-{suffix}-injection");
    let pre_id = format!("g1-authority-{suffix}-pre");
    let post_id = format!("g1-authority-{suffix}-post");
    let binding_id = format!("g1-authority-{suffix}-binding");
    let injection = CompleteDelegatedInjection::new_with_return_correlation(
        state,
        CompleteDelegatedInjectionInput {
            cycle_id: CYCLE_ID.to_owned(),
            dispatch_id: dispatch_id.clone(),
            target_role: CanonicalRole::CycleReport,
            logical_agent_id: G1_REPORTER_TASK.to_owned(),
            expected_logical_parent_id: ROOT_LOGICAL_AGENT.to_owned(),
            expected_runtime_session_id: ROOT_SESSION_B.to_owned(),
            expected_runtime_turn_id: G1_ROOT_TURN_STAGE9.to_owned(),
            purpose: format!("project exact named authority {suffix}"),
            relevant_context: "typed child-authority context".to_owned(),
            work_information: "build the Stage 9 report".to_owned(),
            expected_output: STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V2.to_owned(),
            approved_scope: "G1 exact scope".to_owned(),
            approval_evidence_record_id: "approval".to_owned(),
            orchestra_plan: "fixture plan".to_owned(),
            orchestra_plan_revision: "fixture-plan-r1".to_owned(),
            orchestra_plan_record_id: "plan".to_owned(),
            stage_work_input: "typed Stage 9 input".to_owned(),
            architecture_constraints: "preserve inward dependencies".to_owned(),
            existing_structure_constraints: "reuse the canonical graph".to_owned(),
            cautions: "do not infer authority from projection".to_owned(),
            key_information: "bind the exact CycleReport UUID".to_owned(),
            previous_judgment_record_id: "stage8-judgment".to_owned(),
            previous_next_decision: NextDecision::Enter(CanonicalStage::ReportClose),
            report_contract: ReportInjectionContract::required("typed Stage 8 cutoff", "typed code changes", "typed missing evidence", "내용 기반 게시본", "matching server and browser"),
            success_criteria: "exact named publication ready".to_owned(),
            stop_criteria: "stop on any typed mismatch".to_owned(),
        },
    )
    .expect("G1 child-authority injection should validate");
    let injection_source = source(
        injection_id.clone(), CanonicalStage::ReportClose, CanonicalRole::Orchestra,
        CanonicalSourceKind::InjectionBundle,
        orchestra_runtime(ROOT_SESSION_B, G1_ROOT_TURN_STAGE9),
        injection.required_source_record_ids().into_iter().map(str::to_owned).collect(),
        injection.encode(),
    );
    g1_push_record(records, state, injection_source, None);
    let reservation = ody_domain::canonical_delegation::DispatchReservation::new(
        injection, injection_id.clone(),
    )
    .expect("G1 child-authority reservation should validate");
    let correlation = DelegatedDispatchCorrelation::new(
        dispatch_id, ROOT_SESSION_B, G1_ROOT_TURN_STAGE9, "spawn_agent",
        format!("g1-authority-{suffix}-tool-use"), G1_REPORTER_TASK,
        Sha256Digest::of_payload(format!("g1-authority-{suffix}-input").as_bytes()),
    )
    .expect("G1 child-authority correlation should validate");
    let pre_raw = format!("G1 child authority {suffix} Pre").into_bytes();
    let pre = DelegatedDispatchBoundary::pre_tool_use(
        correlation.clone(), Sha256Digest::of_payload(&pre_raw),
    );
    let observed = reservation.observe_pre_tool_use(pre_id.clone(), pre.clone())
        .expect("G1 child-authority Pre should correlate");
    let pre_source = source(
        pre_id.clone(), CanonicalStage::ReportClose, CanonicalRole::Orchestra,
        CanonicalSourceKind::RuntimeBoundary,
        orchestra_runtime(ROOT_SESSION_B, G1_ROOT_TURN_STAGE9),
        vec![injection_id.clone()], pre_raw,
    );
    g1_push_record(records, state, pre_source, Some(
        PersistedCycleAction::delegated_dispatch(state, pre)
            .expect("G1 child-authority Pre action should validate"),
    ));
    let post_raw = format!("G1 child authority {suffix} Post").into_bytes();
    let post = DelegatedDispatchBoundary::post_tool_use(
        correlation, Sha256Digest::of_payload(&post_raw), G1_REPORTER_TASK,
        Sha256Digest::of_payload(format!("g1-authority-{suffix}-response").as_bytes()),
    )
    .expect("G1 child-authority Post should validate");
    let pending = observed.correlate_post_tool_use(post_id.clone(), post.clone())
        .expect("G1 child-authority Post should correlate");
    let post_source = source(
        post_id.clone(), CanonicalStage::ReportClose, CanonicalRole::Orchestra,
        CanonicalSourceKind::RuntimeBoundary,
        orchestra_runtime(ROOT_SESSION_B, G1_ROOT_TURN_STAGE9), vec![pre_id], post_raw,
    );
    g1_push_record(records, state, post_source, Some(
        PersistedCycleAction::delegated_dispatch(state, post)
            .expect("G1 child-authority Post action should validate"),
    ));
    let bound = pending.bind_runtime(binding_id.clone(), &RuntimeIdentityCandidate {
        runtime_session_id: known("runtime_session_id", ROOT_SESSION_B),
        child_runtime_turn_id: known("child_runtime_turn_id", G1_REPORTER_TURN),
        runtime_agent_id: known("runtime_agent_id", G1_REPORTER_AGENT),
        runtime_agent_type: known("runtime_agent_type", "default"),
    }).expect("G1 child-authority runtime should bind");
    let binding_source = source(
        binding_id.clone(), CanonicalStage::ReportClose, CanonicalRole::CycleReport,
        CanonicalSourceKind::RuntimeIdentityBinding,
        child_runtime(G1_REPORTER_TASK, G1_REPORTER_AGENT, G1_REPORTER_TURN),
        vec![injection_id.clone(), post_id], bound.encode(),
    );
    let injection_hash = reservation.injection_hash();
    g1_push_record(records, state, binding_source, None);
    (injection_id, injection_hash, binding_id)
}

fn g1_scalar_usage(total: u64) -> OperationalTokenUsage {
    OperationalTokenUsage::new(total, 0, 0, 0, 0, total)
        .expect("G1 scalar usage should validate")
}

fn g1_provided_reading(
    target: OperationalTokenUsageTarget, observed: OperationalTokenUsage,
) -> (OperationalTokenUsageTarget, TokenLedgerReadResult<OperationalTokenUsage>) {
    (target, Ok(observed))
}

struct G1FixedRecordingReader {
    selected_requests: Mutex<Vec<SelectedTokenDiscoveryRequest>>,
    selected_read: TokenLedgerReadResult<SelectedTokenSnapshot>,
}

impl G1FixedRecordingReader {
    fn new(
        selected_read: TokenLedgerReadResult<SelectedTokenSnapshot>,
    ) -> Self {
        Self {
            selected_requests: Mutex::new(Vec::new()),
            selected_read,
        }
    }

    fn selected_requests(&self) -> Vec<SelectedTokenDiscoveryRequest> {
        self.selected_requests
            .lock()
            .expect("G1 selected request lock")
            .clone()
    }
}

impl SelectedTokenReader for G1FixedRecordingReader {
    fn read_selected_token_snapshot(
        &self,
        request: &SelectedTokenDiscoveryRequest,
    ) -> TokenLedgerReadResult<SelectedTokenSnapshot> {
        self.selected_requests
            .lock()
            .expect("G1 selected request lock")
            .push(request.clone());
        self.selected_read.clone()
    }


}

fn assert_g1_selection_requests(
    selection: &NamedOperationalTokenSelection,
    expected_sessions: &[SessionTokenSnapshotRequest],
    expected_bindings: &[OperationalSelectedTokenBinding],
) {
    let reader = G1FixedRecordingReader::new(
        Err(ody_application::ports::token_ledger_reader::TokenLedgerReadError::source_unavailable()),
    );
    let observation = OperationalTokenObservationService::new(&reader)
        .observe(selection.selected_scope());
    let expected_selected_request = SelectedTokenDiscoveryRequest::new(
        expected_bindings
            .iter()
            .map(|binding| binding.discovery_item().clone())
            .collect(),
    )
    .expect("G1 literal selected request should validate");
    assert_eq!(selection.session_requests(), expected_sessions);
    assert_eq!(reader.selected_requests(), vec![expected_selected_request]);
    assert!(matches!(
        observation.selected(),
        Err(_)
    ));
}

#[test]
fn segment_selection_requires_child_return_before_handoff() {
    use super::segments::{segment_token_scope, segment_token_windows};
    use ody_application::ports::token_ledger_reader::SegmentTokenRange;
    for returned in [false, true] {
        let mut records = Vec::new();
        g1_push_orchestra_record(&mut records, CycleState::start(), "old-root",
            CanonicalStage::Implementation, CanonicalSourceKind::RuntimeBoundary,
            ROOT_SESSION_B, ROOT_TURN_APPROVAL, Vec::new());
        for (id, kind) in [("child-start", CanonicalSourceKind::RuntimeIdentityBinding),
            ("child-last", if returned { CanonicalSourceKind::AgentReturn }
                else { CanonicalSourceKind::RuntimeBoundary })] {
            g1_push_record(&mut records, CycleState::start(), source(id,
                CanonicalStage::Implementation, CanonicalRole::Codegen, kind,
                child_runtime("worker", G1_REPORTER_AGENT, G1_REPORTER_TURN), Vec::new(), id), None);
        }
        g1_push_orchestra_record(&mut records, CycleState::start(), "new-root",
            CanonicalStage::Implementation, CanonicalSourceKind::RuntimeBoundary,
            ROOT_SESSION_A, ROOT_TURN_RECOVERY, Vec::new());
        let bindings = vec![g1_root_binding(ROOT_SESSION_B, ROOT_TURN_APPROVAL),
            g1_child_binding(g1_child_target(G1_REPORTER_AGENT, G1_REPORTER_TURN, "worker"),
                CanonicalRole::Codegen, ROOT_TURN_APPROVAL),
            g1_root_binding(ROOT_SESSION_A, ROOT_TURN_RECOVERY)];
        let start = g1_record_anchor(&records, 0);
        let end = g1_record_anchor(&records, 2);
        let cutoff = g1_record_anchor(&records, 3);
        let scope = OperationalSelectedTokenScope::new(CYCLE_ID, cutoff.clone(), bindings.clone()).unwrap();
        let old = segment_token_scope(&records, ROOT_SESSION_B, &start, &end, &scope);
        let new = segment_token_scope(&records, ROOT_SESSION_A, &cutoff, &cutoff, &scope);
        assert_eq!(old.is_some(), returned, "unfinished child must not inflate the old segment");
        assert_eq!(new.is_some(), returned, "unfinished child must not disappear from the new segment");
        if returned {
            assert_eq!(old.unwrap().bindings(), &bindings[..2]);
            assert_eq!(new.unwrap().bindings(), &bindings[2..]);
        } else {
            let boundary = Some((end.clone(), cutoff.clone()));
            let old = segment_token_windows(&records, ROOT_SESSION_B, &start, &end, &scope, None, boundary.clone()).unwrap();
            let new = segment_token_windows(&records, ROOT_SESSION_A, &cutoff, &cutoff, &scope, boundary.clone(), None).unwrap();
            assert_eq!(old, vec![(bindings[0].discovery_item().clone(), SegmentTokenRange::Whole),
                (bindings[1].discovery_item().clone(), SegmentTokenRange::Child { start: None, end: boundary.clone() })]);
            assert_eq!(new, vec![(bindings[1].discovery_item().clone(), SegmentTokenRange::Child { start: boundary, end: None }),
                (bindings[2].discovery_item().clone(), SegmentTokenRange::Whole),
                (bindings[0].discovery_item().clone(), SegmentTokenRange::IdentityOnly)]);
        }
        let open = OperationalSelectedTokenScope::new(CYCLE_ID, end.clone(), bindings[..2].to_vec()).unwrap();
        assert_eq!(segment_token_scope(&records[..3], ROOT_SESSION_B, &start, &end, &open)
            .unwrap().bindings(), &bindings[..2]);
    }
}

#[test]
fn c21_g1a_same_child_binding_and_authority_coalesce_once() {
    let binding = g1_child_binding(
        g1_child_target(G1_REPORTER_AGENT, G1_REPORTER_TURN, G1_REPORTER_TASK),
        CanonicalRole::CycleReport,
        G1_ROOT_TURN_STAGE9,
    );
    let authority = (
        "g1-coalesce-injection".to_owned(),
        Sha256Digest::of_payload(b"g1-coalesce-injection"),
        "g1-coalesce-binding".to_owned(),
    );
    let mut child_authorities = Vec::new();
    let mut bindings = Vec::new();
    reconcile_child_binding(
        &mut child_authorities,
        &mut bindings,
        binding.clone(),
        authority.clone(),
    )
    .expect("G1 first child authority should insert");
    reconcile_child_binding(
        &mut child_authorities,
        &mut bindings,
        binding.clone(),
        authority.clone(),
    )
    .expect("G1 identical child authority should coalesce");
    assert_eq!(child_authorities, vec![(binding.clone(), authority)]);
    assert_eq!(bindings, vec![binding]);
}

#[test]
fn c21_g1a_public_named_publication_boundary_requires_exact_prepared_report_close() {
    let canonical = build_canonical_fixture();
    let catalog = ProjectCycleCatalogReader::open(canonical.root.path())
        .expect("G1 public-boundary catalog should open");
    let draft = catalog
        .read_exact_draft(CYCLE_ID)
        .expect("G1 public-boundary Stage 8 prefix should read");
    let mut state = draft.snapshot.state();
    let mut order = draft
        .snapshot
        .records()
        .last()
        .expect("G1 public-boundary Stage 8 head should exist")
        .order()
        .get();
    drop(catalog);

    let database = canonical
        .root
        .path()
        .join(".xavi/cycles")
        .join(CYCLE_ID)
        .join("canonical.sqlite3");
    let store = ody_evidence_db::CanonicalEvidenceStoreFactory::new()
        .open_existing(&database)
        .expect("G1 public-boundary Stage 9 store should open");
    let delegated = DelegatedLifecycleService::new(store);
    let stage9 = append_stage(
        &delegated,
        &mut state,
        &mut order,
        "stage8-judgment",
        9,
        ReturnBody::DeveloperPresentations,
        "G1 public named-publication boundary",
        false,
    );
    assert_eq!(stage9.judgment_record_id, "stage9-judgment");
    drop(delegated);

    let context = g1_publication_context(&canonical, canonical.cutoff.clone());
    let pending_anchor = g1_synthetic_anchor(
        "g1-public-report-close-pending",
        order.checked_add(1).expect("G1 ReportClose order should fit"),
    );
    let pending_snapshot = g1_stage9_snapshot(&context, pending_anchor);
    let publication = Stage9PublicationBinding::new(
        pending_snapshot.publication_id(),
        pending_snapshot.input_snapshot_hash(),
        pending_snapshot.artifact_set().aggregate_digest(),
        pending_snapshot.artifact_set().asset_version(),
    )
    .expect("G1 ReportClose publication binding should validate");

    let catalog = ProjectCycleCatalogReader::open(canonical.root.path())
        .expect("G1 public-boundary reporter catalog should open");
    let reporter = catalog
        .read_exact_draft(CYCLE_ID)
        .expect("G1 durable Stage 9 reporter prefix should read");
    let reporter_records = reporter.snapshot.records();
    let injection_hash = reporter_records
        .iter()
        .find(|record| record.source().record_id() == "stage9-injection")
        .expect("G1 durable Stage 9 injection should exist")
        .source()
        .payload_hash();
    let audited = reporter_records
        .iter()
        .map(|record| record.source().record_id().to_owned())
        .collect::<Vec<_>>();
    let report = ReportCloseEvidence::new(
        reporter.snapshot.state(),
        ReportCloseEvidenceInput {
            cycle_id: CYCLE_ID.to_owned(),
            reporter_injection_record_id: "stage9-injection".to_owned(),
            reporter_injection_hash: injection_hash,
            reporter_return_record_id: "stage9-return".to_owned(),
            reporter_judgment_record_id: "stage9-judgment".to_owned(),
            audited_source_record_ids: audited.clone(),
            publication: Some(publication),
            artifacts: g1_report_artifacts(&context.artifacts),
            code_change: g1_passed("G1 code-change input is exact"),
            evidence_audit: g1_passed("G1 canonical evidence is complete"),
            publish: g1_passed("G1 publication is prepared"),
            readiness: g1_passed("G1 publication binding matches"),
            server: None,
            server_lifecycle: None,
            browser: None,
            missing_evidence: Vec::new(),
            rationale: "G1 exact named publication is prepared".to_owned(),
        },
    )
    .expect("G1 Prepared ReportClose should validate");
    assert_eq!(report.outcome(), ReportCloseOutcome::Prepared);
    let report_source = source(
        "g1-public-report-close",
        CanonicalStage::ReportClose,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::ReportClose,
        orchestra_runtime(ROOT_SESSION_B, ROOT_TURN_RECOVERY),
        audited,
        report.encode(),
    );
    drop(catalog);
    let store = ody_evidence_db::CanonicalEvidenceStoreFactory::new()
        .open_existing(&database)
        .expect("G1 public-boundary close store should open");
    CloseLifecycleService::new(store)
        .record_report_close(state, order, report_source)
        .expect("G1 Prepared ReportClose should persist through the public close gate");

    let catalog = ProjectCycleCatalogReader::open(canonical.root.path())
        .expect("G1 public-boundary final catalog should open");
    let closed = catalog
        .read_exact_draft(CYCLE_ID)
        .expect("G1 durable Prepared ReportClose should read");
    let report_record = closed
        .snapshot
        .records()
        .iter()
        .find(|record| record.source().record_id() == "g1-public-report-close")
        .expect("G1 durable ReportClose should exist");
    let exact_anchor = crate::project_cycle_catalog_reader::hierarchy::exact_anchor(
        &closed,
        report_record.order(),
    )
    .expect("G1 durable ReportClose anchor should derive");
    let exact_snapshot = g1_stage9_snapshot(&context, exact_anchor.clone());
    assert_eq!(pending_snapshot.publication_id(), exact_snapshot.publication_id());

    let selected = catalog
        .project_named_operational_token_selection(&exact_snapshot)
        .expect("G1 exact public named-publication boundary should project");
    assert_eq!(selected.publication_id(), exact_snapshot.publication_id());
    assert_eq!(selected.logical_cycle_id(), CYCLE_ID);
    assert_eq!(selected.report_close_anchor(), &exact_anchor);

    let mismatched_snapshot = g1_stage9_snapshot(
        &context,
        g1_synthetic_anchor("g1-wrong-report-close", exact_anchor.cycle_order()),
    );
    let error = catalog
        .project_named_operational_token_selection(&mismatched_snapshot)
        .expect_err("G1 wrong named ReportClose anchor must produce no selection");
    assert_eq!(error.kind(), CycleCatalogReadErrorKind::Integrity);
}

#[test]
fn c21_g1a_1a_same_session_recovered_root_is_selected_once() {
    let state = g1_stage9_state();
    let mut records = Vec::new();
    g1_push_orchestra_record(
        &mut records,
        state,
        "g1-a1a-prior-root",
        CanonicalStage::Verification,
        CanonicalSourceKind::OrchestraJudgment,
        ROOT_SESSION_A,
        "g1-a1a-prior-turn",
        Vec::new(),
    );
    g1_push_recovery_record(
        &mut records,
        state,
        "g1-a1a-recovery",
        ROOT_SESSION_A,
        "g1-a1a-recovered-turn",
        "작업_복구) G1 same-session recovery",
    );
    g1_push_orchestra_record(
        &mut records,
        state,
        "g1-a1a-report-close",
        CanonicalStage::ReportClose,
        CanonicalSourceKind::ReportClose,
        ROOT_SESSION_A,
        "g1-a1a-recovered-turn",
        vec!["g1-a1a-recovery".to_owned()],
    );
    let report_anchor = g1_record_anchor(&records, 2);
    let before_projection = records.clone();
    let selection = project_named_selection(
        G1_PUBLICATION_ID,
        CYCLE_ID,
        report_anchor.clone(),
        report_anchor,
        &records,
    )
    .expect("G1 same-session recovery should select");
    let expected_bindings = vec![
        g1_root_binding(ROOT_SESSION_A, "g1-a1a-prior-turn"),
        g1_root_binding(ROOT_SESSION_A, "g1-a1a-recovered-turn"),
    ];
    let expected_sessions = vec![
        SessionTokenSnapshotRequest::new(ROOT_SESSION_A)
            .expect("G1 same-session request should validate"),
    ];
    assert_eq!(selection.selected_scope().bindings(), expected_bindings.as_slice());
    assert_eq!(selection.session_requests(), expected_sessions.as_slice());
    assert_g1_selection_requests(&selection, &expected_sessions, &expected_bindings);
    assert_eq!(records, before_projection);
}

#[test]
fn c21_g1a_1b_cross_session_recovered_root_is_selected_once() {
    let state = g1_stage9_state();
    let mut records = Vec::new();
    g1_push_orchestra_record(
        &mut records,
        state,
        "g1-a1b-prior-root",
        CanonicalStage::Verification,
        CanonicalSourceKind::OrchestraJudgment,
        ROOT_SESSION_A,
        "g1-a1b-prior-turn",
        Vec::new(),
    );
    g1_push_recovery_record(
        &mut records,
        state,
        "g1-a1b-recovery",
        ROOT_SESSION_B,
        "g1-a1b-recovered-turn",
        "작업_복구) G1 cross-session recovery",
    );
    g1_push_orchestra_record(
        &mut records,
        state,
        "g1-a1b-report-close",
        CanonicalStage::ReportClose,
        CanonicalSourceKind::ReportClose,
        ROOT_SESSION_B,
        "g1-a1b-recovered-turn",
        vec!["g1-a1b-recovery".to_owned()],
    );
    let report_anchor = g1_record_anchor(&records, 2);
    let selection = project_named_selection(
        G1_PUBLICATION_ID,
        CYCLE_ID,
        report_anchor.clone(),
        report_anchor,
        &records,
    )
    .expect("G1 cross-session recovery should select");
    let expected_bindings = vec![
        g1_root_binding(ROOT_SESSION_A, "g1-a1b-prior-turn"),
        g1_root_binding(ROOT_SESSION_B, "g1-a1b-recovered-turn"),
    ];
    let expected_sessions = vec![
        SessionTokenSnapshotRequest::new(ROOT_SESSION_A)
            .expect("G1 prior session request should validate"),
        SessionTokenSnapshotRequest::new(ROOT_SESSION_B)
            .expect("G1 recovered session request should validate"),
    ];
    assert_eq!(selection.selected_scope().bindings(), expected_bindings.as_slice());
    assert_eq!(selection.session_requests(), expected_sessions.as_slice());
    assert_g1_selection_requests(&selection, &expected_sessions, &expected_bindings);
}

#[test]
fn c21_g1a_2_representative_active_stage8_root_uses_typed_provenance() {
    let state = g1_stage9_state();
    let mut records = Vec::new();
    for (record_id, stage, kind) in [
        (
            "g1-a2-stage8-root",
            CanonicalStage::Verification,
            CanonicalSourceKind::OrchestraJudgment,
        ),
        (
            "g1-a2-report-close",
            CanonicalStage::ReportClose,
            CanonicalSourceKind::ReportClose,
        ),
    ] {
        g1_push_orchestra_record(
            &mut records,
            state,
            record_id,
            stage,
            kind,
            ROOT_SESSION_B,
            "g1-a2-stage8-root-turn",
            Vec::new(),
        );
    }
    let report_anchor = g1_record_anchor(&records, 1);
    let selection = project_named_selection(
        G1_PUBLICATION_ID,
        CYCLE_ID,
        report_anchor.clone(),
        report_anchor,
        &records,
    )
    .expect("G1 representative Stage 8 root should select");
    let expected_bindings = vec![g1_root_binding(
        ROOT_SESSION_B,
        "g1-a2-stage8-root-turn",
    )];
    let expected_sessions = vec![
        SessionTokenSnapshotRequest::new(ROOT_SESSION_B)
            .expect("G1 representative Stage 8 session should validate"),
    ];
    assert_eq!(selection.selected_scope().bindings(), expected_bindings.as_slice());
    assert_eq!(selection.session_requests(), expected_sessions.as_slice());
    assert_g1_selection_requests(&selection, &expected_sessions, &expected_bindings);
}

#[test]
fn c21_g1a_3_stage9_cycle_report_projects_exact_parent_role_task_and_uuid() {
    let state = g1_stage9_state();
    let mut records = Vec::new();
    let (_, _, binding_id) =
        g1_append_child_authority(&mut records, state, "positive");
    g1_push_orchestra_record(
        &mut records,
        state,
        "g1-a3-report-close",
        CanonicalStage::ReportClose,
        CanonicalSourceKind::ReportClose,
        ROOT_SESSION_B,
        G1_ROOT_TURN_STAGE9,
        vec![binding_id],
    );
    let report_anchor = g1_record_anchor(&records, records.len() - 1);
    let selection = project_named_selection(
        G1_PUBLICATION_ID,
        CYCLE_ID,
        report_anchor.clone(),
        report_anchor,
        &records,
    )
    .expect("G1 independent Stage 9 reporter should select");
    let child_target =
        g1_child_target(G1_REPORTER_AGENT, G1_REPORTER_TURN, G1_REPORTER_TASK);
    let expected_bindings = vec![
        g1_root_binding(ROOT_SESSION_B, G1_ROOT_TURN_STAGE9),
        g1_child_binding(child_target, CanonicalRole::CycleReport, G1_ROOT_TURN_STAGE9),
    ];
    let expected_sessions = vec![
        SessionTokenSnapshotRequest::new(ROOT_SESSION_B)
            .expect("G1 Stage 9 session should validate"),
    ];
    assert_eq!(selection.selected_scope().bindings(), expected_bindings.as_slice());
    assert_eq!(selection.session_requests(), expected_sessions.as_slice());
    assert_g1_selection_requests(&selection, &expected_sessions, &expected_bindings);
}

#[test]
fn c21_g1a_conflicting_child_authorities_for_one_runtime_target_fail_integrity() {
    let canonical = build_canonical_fixture();
    let draft = ProjectCycleCatalogReader::open(canonical.root.path())
        .expect("G1 authority-conflict catalog should open")
        .read_exact_draft(CYCLE_ID)
        .expect("G1 authority-conflict Stage 8 prefix should read");
    let state = draft.snapshot.state();
    assert_eq!(state, g1_stage9_state());
    let mut records = draft.snapshot.into_records();
    let first = g1_append_child_authority(&mut records, state, "first");
    let second = g1_append_child_authority(&mut records, state, "second");
    assert_ne!(first.0, second.0);
    assert_ne!(first.1, second.1);
    assert_ne!(first.2, second.2);

    let report_source = source(
        "g1-conflict-report-close", CanonicalStage::ReportClose, CanonicalRole::Orchestra,
        CanonicalSourceKind::ReportClose,
        orchestra_runtime(ROOT_SESSION_B, G1_ROOT_TURN_STAGE9),
        vec![first.2, second.2], b"G1 authority-conflict ReportClose".to_vec(),
    );
    g1_push_record(&mut records, state, report_source, None);
    let report_anchor = g1_record_anchor(&records, records.len() - 1);
    let error = project_named_selection(
        G1_PUBLICATION_ID, CYCLE_ID, report_anchor.clone(), report_anchor, &records,
    )
    .expect_err("G1 conflicting child authorities must produce no named selection");
    assert_eq!(error.kind(), CycleCatalogReadErrorKind::Integrity);
    assert!(error.detail().contains("conflicting child authorities"), "{error}");
}

#[test]
fn c21_g1a_4_stage10_and_final_close_same_root_coalesces_once() {
    let state = g1_stage9_state();
    let mut records = Vec::new();
    for (record_id, kind) in [
        ("g1-a4-report-close", CanonicalSourceKind::ReportClose),
        (
            "g1-a4-report-presentation",
            CanonicalSourceKind::ReportPresentation,
        ),
        ("g1-a4-final-close", CanonicalSourceKind::FinalClose),
    ] {
        g1_push_orchestra_record(
            &mut records,
            state,
            record_id,
            if kind == CanonicalSourceKind::ReportClose {
                CanonicalStage::ReportClose
            } else {
                CanonicalStage::FinalReport
            },
            kind,
            ROOT_SESSION_B,
            G1_ROOT_TURN_FINAL,
            Vec::new(),
        );
    }
    let report_anchor = g1_record_anchor(&records, 0);
    let observation_cutoff = g1_record_anchor(&records, 2);
    let selection = project_named_selection(
        G1_PUBLICATION_ID,
        CYCLE_ID,
        report_anchor,
        observation_cutoff,
        &records,
    )
    .expect("G1 Stage 10 and FinalClose root should coalesce");
    let expected_bindings = vec![g1_root_binding(ROOT_SESSION_B, G1_ROOT_TURN_FINAL)];
    let expected_sessions = vec![
        SessionTokenSnapshotRequest::new(ROOT_SESSION_B)
            .expect("G1 final root session should validate"),
    ];
    assert_eq!(selection.selected_scope().bindings(), expected_bindings.as_slice());
    assert_eq!(selection.session_requests(), expected_sessions.as_slice());
    assert_g1_selection_requests(&selection, &expected_sessions, &expected_bindings);
}

#[test]
fn c21_g1a_5_selector_request_and_provided_value_targets_are_exact() {
    let state = g1_stage9_state();
    let mut records = Vec::new();
    let (_, _, binding_id) = g1_append_child_authority(&mut records, state, "a5");
    g1_push_orchestra_record(
        &mut records,
        state,
        "g1-a5-report-close",
        CanonicalStage::ReportClose,
        CanonicalSourceKind::ReportClose,
        ROOT_SESSION_B,
        G1_ROOT_TURN_STAGE9,
        vec![binding_id],
    );
    let report_anchor = g1_record_anchor(&records, records.len() - 1);
    let selection = project_named_selection(
        G1_PUBLICATION_ID,
        CYCLE_ID,
        report_anchor.clone(),
        report_anchor,
        &records,
    )
    .expect("G1 canonical root and bound child should select");
    let root_target = OperationalTokenUsageTarget::root(ROOT_SESSION_B, G1_ROOT_TURN_STAGE9)
        .expect("G1 A5 root target should validate");
    let child_target =
        g1_child_target(G1_REPORTER_AGENT, G1_REPORTER_TURN, G1_REPORTER_TASK);
    let expected_bindings = vec![
        g1_root_binding(ROOT_SESSION_B, G1_ROOT_TURN_STAGE9),
        g1_child_binding(
            child_target.clone(),
            CanonicalRole::CycleReport,
            G1_ROOT_TURN_STAGE9,
        ),
    ];
    let expected_sessions = vec![
        SessionTokenSnapshotRequest::new(ROOT_SESSION_B)
            .expect("G1 A5 session should validate"),
    ];
    assert_eq!(selection.selected_scope().bindings(), expected_bindings.as_slice());
    assert_eq!(selection.session_requests(), expected_sessions.as_slice());
    let expected_targets = vec![root_target.clone(), child_target.clone()];

    let fixed_selected = SelectedTokenSnapshot::new(
        vec![
            g1_provided_reading(root_target, g1_scalar_usage(1)),
            g1_provided_reading(child_target, g1_scalar_usage(1)),
        ],
    );
    let reader = G1FixedRecordingReader::new(
        Ok(fixed_selected),
    );
    let observation = OperationalTokenObservationService::new(&reader)
        .observe(selection.selected_scope());
    let expected_request = SelectedTokenDiscoveryRequest::new(
        expected_bindings
            .iter()
            .map(|binding| binding.discovery_item().clone())
            .collect(),
    )
    .expect("G1 A5 literal selected request should validate");
    assert_eq!(reader.selected_requests(), vec![expected_request]);
    let exact = match observation.selected() {
        Ok(exact) => exact,
        other => panic!("G1 A5 selected result should be exact: {other:?}"),
    };
    assert_eq!(exact.cycle().known_usage().total(), expected_targets.len() as u64);
    assert_eq!(exact.cycle().missing_count(), 0);
}

#[test]
fn c21_g1a_6_provided_values_fold_orchestra_roles_and_cycle() {
    let root_target = OperationalTokenUsageTarget::root(ROOT_SESSION_B, "g1-a6-root")
        .expect("G1 A6 root target should validate");
    let planning_target = g1_child_target(
        "40000000-0000-4000-8000-000000000001",
        "g1-a6-planning-turn",
        "g1-a6-planning-task",
    );
    let codegen_target = g1_child_target(
        "40000000-0000-4000-8000-000000000002",
        "g1-a6-codegen-turn",
        "g1-a6-codegen-task",
    );
    let report_target = g1_child_target(
        "40000000-0000-4000-8000-000000000003",
        "g1-a6-report-turn",
        "g1-a6-report-task",
    );
    let bindings = vec![
        g1_root_binding(ROOT_SESSION_B, "g1-a6-root"),
        g1_child_binding(
            planning_target.clone(),
            CanonicalRole::Planning,
            "g1-a6-root",
        ),
        g1_child_binding(
            codegen_target.clone(),
            CanonicalRole::Codegen,
            "g1-a6-root",
        ),
        g1_child_binding(
            report_target.clone(),
            CanonicalRole::CycleReport,
            "g1-a6-root",
        ),
    ];
    let scope = OperationalSelectedTokenScope::new(
        CYCLE_ID,
        g1_synthetic_anchor("g1-a6-cutoff", 1),
        bindings.clone(),
    )
    .expect("G1 A6 literal scope should validate");
    let fixed_selected = SelectedTokenSnapshot::new(
        vec![
            g1_provided_reading(root_target, g1_scalar_usage(2)),
            g1_provided_reading(planning_target, g1_scalar_usage(3)),
            g1_provided_reading(codegen_target, g1_scalar_usage(5)),
            g1_provided_reading(report_target, g1_scalar_usage(7)),
        ],
    );
    let reader = G1FixedRecordingReader::new(
        Ok(fixed_selected),
    );
    let observation = OperationalTokenObservationService::new(&reader).observe(&scope);
    let expected_request = SelectedTokenDiscoveryRequest::new(
        bindings
            .iter()
            .map(|binding| binding.discovery_item().clone())
            .collect(),
    )
    .expect("G1 A6 literal selected request should validate");
    assert_eq!(reader.selected_requests(), vec![expected_request]);
    let exact = match observation.selected() {
        Ok(exact) => exact,
        other => panic!("G1 A6 literal fold should be exact: {other:?}"),
    };
    assert_eq!(
        exact.roles()
            .iter()
            .map(|(role, usage)| (*role, usage.known_usage().total()))
            .collect::<Vec<_>>(),
        vec![
            (CanonicalRole::Planning, 3),
            (CanonicalRole::Codegen, 5),
            (CanonicalRole::CycleReport, 7),
        ],
    );
    assert_eq!(exact.orchestra().known_usage().total(), 2);
    assert_eq!(exact.cycle().known_usage().total(), 17);
    assert_eq!(exact.cycle().missing_count(), 0);
}
