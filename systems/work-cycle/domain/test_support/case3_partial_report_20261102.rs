// Fresh Case3 disposable canonical ledger. Included only by focused tests.
use ody_application::{
    ports::canonical_evidence_store::CanonicalSourceCommit,
    services::{
        canonical_evidence_service::CanonicalEvidenceService,
        control_boundary_service::{
            ControlBoundaryService, ProductEffect, ProductEffectActor, product_effect_gate,
        },
        delegated_lifecycle_service::DelegatedLifecycleService,
        partial_report::{self, OmittedRole, ReasonKind, Request},
    },
};
use ody_domain::{
    canonical_control::{PlanAuthorityLink, RecoveryAuthority},
    canonical_cycle::{
        CanonicalStage as Stage, CycleState, JudgmentKind as J, NextDecision as N, WaitReason,
    },
    canonical_delegation::{
        CompleteDelegatedInjection, DelegatedInjectionAuthority, DelegatedInjectionData,
        DelegatedPlanAuthority, ReportInjectionContract,
        STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V7,
    },
    canonical_evidence::{
        CanonicalRole as R, CanonicalSourceEnvelope, CanonicalSourceInput,
        CanonicalSourceKind as K, PersistedCycleAction, ProvenanceRef, RuntimeProvenance,
    },
};
use ody_evidence_db::{
    CanonicalEvidenceStoreFactory,
    canonical_evidence::sqlite_canonical_evidence_store::SqliteCanonicalEvidenceStore,
};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
static ID: AtomicU64 = AtomicU64::new(0);
const CYCLE: &str = "partial-case3";
struct Ledger(PathBuf);
impl Drop for Ledger {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
impl Ledger {
    fn db(&self) -> PathBuf {
        self.0.join("evidence.sqlite3")
    }
    fn service(&self) -> CanonicalEvidenceService {
        CanonicalEvidenceService::new(
            SqliteCanonicalEvidenceStore::open_existing(self.db()).unwrap(),
        )
    }
    fn control(&self) -> ControlBoundaryService {
        ControlBoundaryService::new(self.service())
    }
    fn snapshot(
        &self,
    ) -> ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot {
        CanonicalEvidenceStoreFactory.load_snapshot(self.db(), CYCLE).unwrap()
    }
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ody-case3-{}-{}-{}",
            module_path!().replace("::", "-"),
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        let case = Self(path);
        let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
            SqliteCanonicalEvidenceStore::create_new(case.db()).unwrap(),
        ));
        control
            .append_request(
                CYCLE,
                &source(
                    "intake",
                    Stage::UserRequest,
                    K::UserBoundary,
                    &[],
                    b"Assess the supplied module; source material was not provided".to_vec(),
                ),
                &RecoveryAuthority::new("/case3/project", "case3-session", "case3-root").unwrap(),
            )
            .unwrap();
        case
    }
    fn judgment(&self, id: &str, stage: Stage, related: &str, kind: J, next: N) {
        self.control()
            .append_nondelegated_judgment(
                CYCLE,
                source(id, stage, K::OrchestraJudgment, &[related], b"explicit decision".to_vec()),
                kind,
                "explicit decision",
                next,
            )
            .unwrap();
    }
    fn prepare_approval(&self) {
        self.judgment(
            "accepted",
            Stage::UserRequest,
            "intake",
            J::RequestAccepted,
            N::Enter(Stage::OrchestraPlan),
        );
        self.control()
            .append_plan(
                CYCLE,
                &source(
                    "plan",
                    Stage::OrchestraPlan,
                    K::OrchestraPlan,
                    &["accepted"],
                    DelegatedPlanAuthority::new("Assess only supplied material", "r1")
                        .unwrap()
                        .encode(),
                ),
            )
            .unwrap();
        self.judgment(
            "wait",
            Stage::OrchestraPlan,
            "plan",
            J::PlanReadyForApproval,
            N::Wait { reason: WaitReason::UserApproval, resume_at: Stage::UserApproval },
        );
    }
    fn approve(&self) {
        let raw=serde_json::to_vec(&serde_json::json!({"hook_event_name":"UserPromptSubmit","session_id":"case3-session","turn_id":"case3-turn","prompt":&format!("{case3_continue} Approve this assessment", case3_continue = ody_domain::cycle_prompt::CONTINUE)})).unwrap();
        self.control()
            .capture_plan_decision(
                CYCLE,
                &source(
                    "approval-prompt",
                    Stage::UserApproval,
                    K::UserBoundary,
                    &["wait", "plan"],
                    raw.clone(),
                ),
            )
            .unwrap();
        self.control()
            .resume_approval(
                CYCLE,
                source(
                    "approval",
                    Stage::UserApproval,
                    K::UserApproval,
                    &["wait", "plan", "approval-prompt"],
                    raw,
                ),
                &PlanAuthorityLink::new("plan", "r1", "assessment only").unwrap(),
            )
            .unwrap();
        self.judgment(
            "approved",
            Stage::UserApproval,
            "approval",
            J::Approved,
            N::Enter(Stage::ImplementationPlanning),
        );
    }
    fn request(&self) -> Request {
        let snapshot = self.snapshot();
        let rows = snapshot.records();
        let stage = snapshot.state().attempt().unwrap().stage().number();
        let root =
            ody_application::services::control_boundary_service::root_turn_recovery::latest_root(
                rows,
            )
            .unwrap();
        Request {
            head_record_id: rows.last().unwrap().source().record_id().into(),
            root_record_id: root.source().record_id().into(),
            classification: ReasonKind::ProjectWorkIncomplete,
            reason:
                "Actual intake identifies unavailable required material; report unperformed roles"
                    .into(),
            evidence: vec!["intake".into()],
            reviewed_return: None,
            omitted_roles: (stage..=8)
                .map(|stage| OmittedRole {
                    stage,
                    reason: "Required original module was not supplied".into(),
                    evidence: vec!["intake".into()],
                })
                .collect(),
        }
    }
    fn enter(&self, request: &Request) -> Result<(), String> {
        let snapshot = self.snapshot();
        partial_report::append(
            &self.service(),
            snapshot.records(),
            snapshot.state(),
            "partial-entry",
            &serde_json::to_vec(request).unwrap(),
            "unix-nanos:3",
        )
    }
}
fn source(
    id: &str,
    stage: Stage,
    kind: K,
    related: &[&str],
    body: Vec<u8>,
) -> CanonicalSourceEnvelope {
    let user = matches!(kind, K::UserBoundary | K::UserApproval);
    let known = |value: &str| ProvenanceRef::known("actual", value).unwrap();
    CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.into(),
            cycle_id: CYCLE.into(),
            source_ref: format!("case3:{id}"),
            stage,
            role: if user { R::User } else { R::Orchestra },
            kind,
            captured_at: "unix-nanos:3".into(),
            runtime: RuntimeProvenance::new(
                known("case3-session"),
                known("case3-turn"),
                known(if user { "case3-user" } else { "case3-root" }),
                if user { ProvenanceRef::NotApplicable } else { ProvenanceRef::Unavailable },
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: related.iter().map(|id| (*id).into()).collect(),
        },
        body,
    )
    .unwrap()
}
fn report_input(case: &Ledger) -> DelegatedInjectionData {
    let snapshot = case.snapshot();
    let entry = snapshot.records().iter().find(|r| partial_report::is_record(r)).unwrap();
    let data = partial_report::decode(entry.source()).unwrap();
    base_input(DelegatedInjectionAuthority::ReportOnly {
        report_entry_record_id: "partial-entry".into(),
        intake_record_id: "intake".into(),
        approved: partial_report::approved_authority(&data, snapshot.records()).unwrap(),
    })
}
fn base_input(authority: DelegatedInjectionAuthority) -> DelegatedInjectionData {
    DelegatedInjectionData {
        cycle_id: CYCLE.into(),
        dispatch_id: "case3-report-dispatch".into(),
        target_role: R::CycleReport,
        logical_agent_id: "case3-reporter".into(),
        expected_logical_parent_id: "case3-root".into(),
        expected_runtime_session_id: "case3-session".into(),
        expected_runtime_turn_id: "case3-turn".into(),
        purpose: "Report only actual incomplete assessment".into(),
        relevant_context: "actual intake and partial-report entry".into(),
        work_information: "xavi.stage9-reporter-evidence.v7".into(),
        expected_output: STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT_V7.into(),
        authority,
        stage_work_input:
            "Frozen actual intake; no plan, approval or Stage8 matrix is manufactured".into(),
        architecture_constraints: "domain rules remain independent".into(),
        existing_structure_constraints: "preserve prior evidence".into(),
        cautions: "no product execution".into(),
        key_information: "remaining roles were not performed".into(),
        previous_judgment_record_id: "partial-entry".into(),
        previous_next_decision: N::Enter(Stage::ReportClose),
        report_contract: ReportInjectionContract::required(
            "partial-entry",
            "only actual code evidence",
            "list actual missing work",
            "existing dedicated publication",
            "existing report access",
        ),
        success_criteria: "exact factual reporting".into(),
        stop_criteria: "preserve Ody failures".into(),
    }
}

fn bind_reporter(case: &Ledger) -> CompleteDelegatedInjection {
    use ody_domain::canonical_delegation::{
        DelegatedDispatchBoundary, DelegatedDispatchCorrelation, DispatchReservation,
        RuntimeIdentityCandidate,
    };
    use ody_domain::canonical_evidence::Sha256Digest;
    let snapshot = case.snapshot();
    let state = snapshot.state();
    let previous_order = snapshot.records().len() as u64;
    let instruction =
        CompleteDelegatedInjection::new_with_authority(state, report_input(case)).unwrap();
    let service = DelegatedLifecycleService::new(
        SqliteCanonicalEvidenceStore::open_existing(case.db()).unwrap(),
    );
    service
        .reserve_dispatch(
            state,
            previous_order + 0,
            source(
                "instruction",
                Stage::ReportClose,
                K::InjectionBundle,
                &instruction.required_source_record_ids(),
                instruction.encode(),
            ),
            instruction.clone(),
        )
        .unwrap();
    let correlation = DelegatedDispatchCorrelation::new(
        instruction.dispatch_id(),
        "case3-session",
        "case3-turn",
        "spawn_agent",
        "report-call",
        "case3-reporter",
        Sha256Digest::of_payload(b"report request"),
    )
    .unwrap();
    let pre = DelegatedDispatchBoundary::pre_tool_use(
        correlation.clone(),
        Sha256Digest::of_payload(b"report pre"),
    );
    service
        .observe_pre_tool_use(
            state,
            previous_order + 1,
            source(
                "pre",
                Stage::ReportClose,
                K::RuntimeBoundary,
                &["instruction"],
                b"report pre".to_vec(),
            ),
            pre.clone(),
        )
        .unwrap();
    let post = DelegatedDispatchBoundary::post_tool_use(
        correlation,
        Sha256Digest::of_payload(b"report post"),
        "report-task",
        Sha256Digest::of_payload(b"opaque task"),
    )
    .unwrap();
    service
        .observe_post_tool_use(
            state,
            previous_order + 2,
            source(
                "post",
                Stage::ReportClose,
                K::RuntimeBoundary,
                &["pre"],
                b"report post".to_vec(),
            ),
            post.clone(),
        )
        .unwrap();
    let observed = DispatchReservation::new(instruction.clone(), "instruction")
        .unwrap()
        .observe_pre_tool_use("pre", pre)
        .unwrap();
    let pending = observed.correlate_post_tool_use("post", post).unwrap();
    let known = |v: &str| ProvenanceRef::known("actual", v).unwrap();
    let agent = "ab85f3a9-445a-4b88-9683-755a513e86c1";
    let bound = pending
        .bind_runtime(
            "binding",
            &RuntimeIdentityCandidate {
                runtime_session_id: known("case3-session"),
                child_runtime_turn_id: known("report-turn"),
                runtime_agent_id: known(agent),
                runtime_agent_type: known("report"),
            },
        )
        .unwrap();
    let worker = |id: &str, kind: K, related: Vec<String>, payload: Vec<u8>| {
        CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: id.into(),
                cycle_id: CYCLE.into(),
                source_ref: format!("case3:{id}"),
                stage: Stage::ReportClose,
                role: R::CycleReport,
                kind,
                captured_at: "unix-nanos:4".into(),
                runtime: RuntimeProvenance::new(
                    known("case3-session"),
                    known("report-turn"),
                    known("case3-reporter"),
                    known(agent),
                    known("case3-root"),
                ),
                related_source_record_ids: related,
            },
            payload,
        )
        .unwrap()
    };
    service
        .bind_runtime(
            state,
            previous_order + 3,
            worker(
                "binding",
                K::RuntimeIdentityBinding,
                vec!["instruction".into(), "post".into()],
                bound.encode(),
            ),
        )
        .unwrap();
    instruction
}
