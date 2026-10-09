use std::num::NonZeroU64;

use ody_domain::canonical_close::{
    CloseCheck, CloseCheckOutcome, FinalReportEvidence, FinalReportEvidenceInput,
    FinalReportOutcome, FinalReportPresentationRef, ReportArtifactEvidence, ReportArtifactKind,
    ReportCloseEvidence, ReportCloseEvidenceInput, Stage10ReportAccessObservationV1,
    Stage10ReportAccessUnavailableCodeV1, Stage9CommittedReceiptV1,
    Stage9PublicationBinding, Stage9PublicationOutcomeEvidenceV1, Stage9PublicationOutcomeV1,
};
use ody_domain::canonical_control::{
    PermissionBoundary, PermissionDecision, RecoveryAuthority, ScopeImpact,
};
use ody_domain::canonical_cycle::{
    CanonicalStage, CycleState, JudgmentKind, NextDecision, WaitReason,
};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjection, CompleteDelegatedInjectionInput, DelegatedApprovalAuthority,
    DelegatedAttempt, DelegatedDispatchBoundary, DelegatedDispatchCorrelation,
    DelegatedPlanAuthority, DispatchReservation, ReportInjectionContract, RuntimeIdentityCandidate,
    STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT, STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT,
};
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
    CycleStateFingerprint, PersistedControlKind, PersistedCycleAction, ProvenanceRef,
    RuntimeProvenance, Sha256Digest,
};
use ody_domain::canonical_presentation::{
    PresentationAttempt, PresentationAttemptOutcome, PresentationBrowserMode,
    ReportPresentationEvidence, ReportPresentationEvidenceInput,
};
use ody_domain::project_history::{
    CANONICAL_EVIDENCE_APPLICATION_ID_V1, CANONICAL_EVIDENCE_USER_VERSION_V1, CanonicalAnchorV1,
    Stage9ArtifactSetV1,
};
use ody_domain::project_history_hash::{CanonicalPrefixRecordV1, CanonicalPrefixV1};

use crate::ports::canonical_evidence_store::StoredCanonicalSource;
use crate::services::canonical_evidence_service::replay_ordered_records;

const CYCLE_ID: &str = "close-cycle";
const SESSION_ID: &str = "close-session";
const ROOT_TURN_ID: &str = "close-root-turn";
const ROOT_LOGICAL_ID: &str = "close-root";
const USER_LOGICAL_ID: &str = "close-user";
const APPROVAL_ID: &str = "approval";
const PLAN_ID: &str = "plan";
const PLAN: &str = "project the exact close lifecycle";
const PLAN_REVISION: &str = "close-plan-v1";
const APPROVED_SCOPE: &str = "close projection fixture";

pub(super) struct CloseFixture {
    pub(super) awaiting_report_close: Vec<StoredCanonicalSource>,
    pub(super) awaiting_stage9_judgment: Vec<StoredCanonicalSource>,
    pub(super) awaiting_stage9_judgment_after_permission: Vec<StoredCanonicalSource>,
    pub(super) awaiting_presentation: Vec<StoredCanonicalSource>,
    pub(super) presentation_recorded: Vec<StoredCanonicalSource>,
    pub(super) final_close_without_presentation_source: CanonicalSourceEnvelope,
    pub(super) final_close_source: CanonicalSourceEnvelope,
    pub(super) current_final_close_source: CanonicalSourceEnvelope,
    pub(super) unavailable_final_close_source: CanonicalSourceEnvelope,
    pub(super) wrong_ready_publication_final_close_source: CanonicalSourceEnvelope,
    pub(super) wrong_pointer_final_close_source: CanonicalSourceEnvelope,
    pub(super) wrong_unavailable_publication_final_close_source: CanonicalSourceEnvelope,
}

pub(super) fn build() -> CloseFixture {
    build_with_presentation("report-close", PresentationAttemptOutcome::Succeeded, "PASS")
}

pub(super) fn build_with_stage8_check_outcome(stage8_check_outcome: &str) -> CloseFixture {
    build_with_presentation(
        "report-close",
        PresentationAttemptOutcome::Succeeded,
        stage8_check_outcome,
    )
}

pub(super) fn build_with_presentation_close_record_id(
    presentation_close_record_id: &str,
) -> CloseFixture {
    build_with_presentation(
        presentation_close_record_id,
        PresentationAttemptOutcome::Succeeded,
        "PASS",
    )
}

pub(super) fn build_report_close_after_recovery() -> (
    Vec<StoredCanonicalSource>,
    CanonicalSourceEnvelope,
) {
    let fixture = build();
    let mut records = fixture.awaiting_report_close;
    let state = replay_ordered_records(&records).expect("Stage 9 reporter prefix must replay");
    let reporter_injection_hash = records
        .iter()
        .find(|record| record.source().record_id() == "injection-9")
        .map(|record| record.source().payload_hash())
        .expect("Stage 9 reporter injection must exist");
    append_recovery_handoff(
        &mut records,
        state,
        "report-close-recovery",
        "close-recovery-session-1",
        "close-recovery-turn-1",
    );

    let (artifacts, _, publication, _) = publication_fixture();
    let audited = record_ids(&records);
    let report = ReportCloseEvidence::new(
        state,
        ReportCloseEvidenceInput {
            cycle_id: CYCLE_ID.to_owned(),
            reporter_injection_record_id: "injection-9".to_owned(),
            reporter_injection_hash,
            reporter_return_record_id: "return-9".to_owned(),
            reporter_judgment_record_id: "judgment-9".to_owned(),
            audited_source_record_ids: audited.clone(),
            publication: Some(publication),
            artifacts,
            code_change: passed("code change evidence is exact"),
            evidence_audit: passed("canonical evidence is complete"),
            publish: passed("publication committed"),
            readiness: passed("publication readback matched"),
            server: None,
            server_lifecycle: None,
            browser: None,
            missing_evidence: Vec::new(),
            rationale: "report close is prepared after exact recovery".to_owned(),
        },
    )
    .expect("recovered report close fixture must validate");
    let source = envelope(
        "report-close-after-recovery",
        CanonicalStage::ReportClose,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::ReportClose,
        root_runtime_at("close-recovery-session-1", "close-recovery-turn-1"),
        audited,
        report.encode(),
    );
    (records, source)
}

pub(super) fn build_final_close_after_two_recoveries() -> (
    Vec<StoredCanonicalSource>,
    CanonicalSourceEnvelope,
    CanonicalSourceEnvelope,
) {
    let fixture = build();
    let mut records = fixture.awaiting_presentation;
    let state = replay_ordered_records(&records).expect("Stage 9 completion prefix must replay");
    append_recovery_handoff(
        &mut records,
        state,
        "final-close-recovery-1",
        "close-recovery-session-1",
        "close-recovery-turn-1",
    );
    append_recovery_handoff(
        &mut records,
        state,
        "final-close-recovery-2",
        "close-recovery-session-2",
        "close-recovery-turn-2",
    );

    let report = records
        .iter()
        .find(|record| record.source().kind() == CanonicalSourceKind::ReportClose)
        .map(|record| ReportCloseEvidence::decode(record.source().payload()))
        .expect("recovered final prefix must contain ReportClose")
        .expect("recovered final prefix ReportClose must decode");
    let reviewed = record_ids(&records);
    let input = FinalReportEvidenceInput {
        cycle_id: CYCLE_ID.to_owned(),
        stage9_close_record_id: "report-close".to_owned(),
        stage9_judgment_record_id: "stage9-complete".to_owned(),
        presentation: None,
        reviewed_source_record_ids: reviewed.clone(),
        artifact_manifest_hash: report.artifact_manifest_hash(),
        outcome: FinalReportOutcome::Complete,
        report_location: report
            .report_location()
            .expect("prepared ReportClose must have a report location")
            .to_owned(),
        rationale: "final close facts are complete after exact recoveries".to_owned(),
        user_summary_input: "final report is ready".to_owned(),
        missing_evidence: Vec::new(),
        residual_risks: Vec::new(),
    };
    let report_access = Stage10ReportAccessObservationV1::ready(
        "http://127.0.0.1:4173/index.html",
        "publication-close",
        digest("current-pointer"),
    )
    .expect("current report access fixture must validate");
    let frozen = report_access
        .compose_v1(&input.user_summary_input)
        .expect("current response fixture must compose");
    let final_evidence = FinalReportEvidence::new_current(
        state,
        input,
        report_access,
        frozen,
    )
    .expect("recovered final close fixture must validate");
    let encoded = final_evidence.encode();
    let stale_source = envelope(
        "final-close-after-stale-recovery",
        CanonicalStage::FinalReport,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::FinalClose,
        root_runtime_at("close-recovery-session-1", "close-recovery-turn-1"),
        reviewed.clone(),
        encoded.clone(),
    );
    let latest_source = envelope(
        "final-close-after-recoveries",
        CanonicalStage::FinalReport,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::FinalClose,
        root_runtime_at("close-recovery-session-2", "close-recovery-turn-2"),
        reviewed,
        encoded,
    );
    (records, stale_source, latest_source)
}

fn build_with_presentation(
    presentation_close_record_id: &str,
    browser_outcome: PresentationAttemptOutcome,
    stage8_check_outcome: &str,
) -> CloseFixture {
    assert!(
        matches!(stage8_check_outcome, "PASS" | "FAIL" | "UNRUN"),
        "Stage 8 close fixture outcome must be one typed matrix value",
    );
    let (mut records, mut state, mut previous_id, mut previous_next) = foundation();
    let mut reporter = None;
    for (kind, next) in [
        (JudgmentKind::AcceptedForCodegen, NextDecision::Enter(CanonicalStage::Implementation)),
        (JudgmentKind::AcceptedForReview, NextDecision::Enter(CanonicalStage::Review)),
        (JudgmentKind::AcceptedFixList, NextDecision::Enter(CanonicalStage::Correction)),
        (JudgmentKind::AcceptedForTest, NextDecision::Enter(CanonicalStage::Verification)),
        (JudgmentKind::AcceptedForReport, NextDecision::Enter(CanonicalStage::ReportClose)),
        (JudgmentKind::AcceptedForCloseOperations, NextDecision::ContinueReportClose),
    ] {
        let step = delegated_step(
            &mut records,
            state,
            &previous_id,
            previous_next,
            kind,
            next,
            stage8_check_outcome,
        );
        state = step.state;
        previous_id = step.judgment_id.clone();
        previous_next = next;
        reporter = Some(step);
    }
    let reporter = reporter.expect("Stage 9 reporter fixture must exist");
    let awaiting_report_close = records.clone();

    let (artifacts, artifact_set, publication, report_location) = publication_fixture();
    let audited = record_ids(&records);
    let report = ReportCloseEvidence::new(
        state,
        ReportCloseEvidenceInput {
            cycle_id: CYCLE_ID.to_owned(),
            reporter_injection_record_id: reporter.injection_id,
            reporter_injection_hash: reporter.injection_hash,
            reporter_return_record_id: reporter.return_id,
            reporter_judgment_record_id: reporter.judgment_id,
            audited_source_record_ids: audited.clone(),
            publication: Some(publication.clone()),
            artifacts,
            code_change: passed("code change evidence is exact"),
            evidence_audit: passed("canonical evidence is complete"),
            publish: passed("publication committed"),
            readiness: passed("publication readback matched"),
            server: None,
            server_lifecycle: None,
            browser: None,
            missing_evidence: Vec::new(),
            rationale: "report close is prepared".to_owned(),
        },
    )
    .expect("report close fixture must validate");
    push(
        &mut records,
        envelope(
            "report-close",
            CanonicalStage::ReportClose,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::ReportClose,
            root_runtime(),
            audited,
            report.encode(),
        ),
        state,
        state,
        None,
    );
    let awaiting_stage9_judgment = records.clone();
    let mut awaiting_stage9_judgment_after_permission = records.clone();
    append_settled_permission(&mut awaiting_stage9_judgment_after_permission, state);

    let anchor = last_anchor(&records);
    let receipt = Stage9CommittedReceiptV1::new(
        "project-close",
        "publication-event",
        1,
        digest("publication-event"),
        digest("publication-state"),
        publication.publication_id(),
        digest("current-pointer"),
        artifact_set,
    )
    .expect("publication receipt fixture must validate");
    let current_publication_id = receipt.current_publication_id().to_owned();
    let current_pointer_sha256 = receipt.current_pointer_sha256();
    let outcome = Stage9PublicationOutcomeEvidenceV1::new(
        state,
        CYCLE_ID,
        anchor,
        publication.clone(),
        Stage9PublicationOutcomeV1::Committed(receipt),
        "publication readback is exact",
    )
    .expect("Stage 9 outcome fixture must validate");
    let transition = state
        .apply_judgment(
            JudgmentKind::Stage9Complete,
            outcome.rationale(),
            NextDecision::Enter(CanonicalStage::FinalReport),
        )
        .expect("Stage 9 close must enter FinalReport");
    let final_report = transition.next_state();
    push(
        &mut records,
        envelope(
            "stage9-complete",
            CanonicalStage::ReportClose,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraJudgment,
            root_runtime(),
            vec!["report-close".to_owned()],
            outcome.encode(),
        ),
        state,
        final_report,
        Some(PersistedCycleAction::from_transition(&transition)),
    );
    let awaiting_presentation = records.clone();
    let reviewed_without_presentation = record_ids(&records);
    let final_without_presentation_input = FinalReportEvidenceInput {
            cycle_id: CYCLE_ID.to_owned(),
            stage9_close_record_id: "report-close".to_owned(),
            stage9_judgment_record_id: "stage9-complete".to_owned(),
            presentation: None,
            reviewed_source_record_ids: reviewed_without_presentation.clone(),
            artifact_manifest_hash: report.artifact_manifest_hash(),
            outcome: FinalReportOutcome::Complete,
            report_location: report_location.clone(),
            rationale: "final close facts are complete without presentation".to_owned(),
            user_summary_input: "final report is ready".to_owned(),
            missing_evidence: Vec::new(),
            residual_risks: Vec::new(),
        };
    let final_without_presentation = FinalReportEvidence::new(
        final_report,
        final_without_presentation_input.clone(),
    )
    .expect("presentation-free final close fixture must validate");
    let final_close_without_presentation_source = envelope(
        "final-close-without-presentation",
        CanonicalStage::FinalReport,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::FinalClose,
        root_runtime(),
        reviewed_without_presentation.clone(),
        final_without_presentation.encode(),
    );
    let current_source = |report_access: Stage10ReportAccessObservationV1| {
        let frozen = report_access
            .compose_v1(&final_without_presentation_input.user_summary_input)
            .expect("current response fixture must compose");
        let evidence = FinalReportEvidence::new_current(
            final_report,
            final_without_presentation_input.clone(),
            report_access,
            frozen,
        )
        .expect("current final close fixture must validate");
        envelope(
            "final-close-without-presentation",
            CanonicalStage::FinalReport,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::FinalClose,
            root_runtime(),
            reviewed_without_presentation.clone(),
            evidence.encode(),
        )
    };
    let current_final_close_source = current_source(
        Stage10ReportAccessObservationV1::ready(
            "http://127.0.0.1:4173/index.html",
            current_publication_id.clone(),
            current_pointer_sha256,
        )
        .expect("current report access fixture must validate"),
    );
    let unavailable_final_close_source = current_source(
        Stage10ReportAccessObservationV1::unavailable(
            Stage10ReportAccessUnavailableCodeV1::ServerLifecycleUnavailable,
            "report server readiness timed out",
            current_publication_id.clone(),
        )
        .expect("unavailable report access fixture must validate"),
    );
    let wrong_ready_publication_final_close_source = current_source(
        Stage10ReportAccessObservationV1::ready(
            "http://127.0.0.1:4173/index.html",
            "publication-wrong",
            current_pointer_sha256,
        )
        .expect("wrong Ready publication remains structurally valid"),
    );
    let wrong_pointer_final_close_source = current_source(
        Stage10ReportAccessObservationV1::ready(
            "http://127.0.0.1:4173/index.html",
            current_publication_id.clone(),
            digest("wrong-current-pointer"),
        )
        .expect("wrong-pointer observation remains structurally valid"),
    );
    let wrong_unavailable_publication_final_close_source = current_source(
        Stage10ReportAccessObservationV1::unavailable(
            Stage10ReportAccessUnavailableCodeV1::ServerLifecycleUnavailable,
            "report server readiness timed out",
            "publication-wrong",
        )
        .expect("wrong unavailable publication remains structurally valid"),
    );

    let presentation = ReportPresentationEvidence::new(
        final_report,
        ReportPresentationEvidenceInput {
            cycle_id: CYCLE_ID.to_owned(),
            publication_id: publication.publication_id().to_owned(),
            stage9_close_record_id: presentation_close_record_id.to_owned(),
            stage9_judgment_record_id: "stage9-complete".to_owned(),
            report_location: report_location.clone(),
            artifact_set_hash: publication.artifact_set_hash(),
            server_url: Some("http://127.0.0.1:4173/index.html".to_owned()),
            server: PresentationAttempt::new(
                PresentationAttemptOutcome::Succeeded,
                "bounded server completed",
            )
            .expect("server attempt fixture must validate"),
            browser_mode: PresentationBrowserMode::AppOwnedPrivateChrome,
            browser: PresentationAttempt::new(
                browser_outcome,
                match browser_outcome {
                    PresentationAttemptOutcome::Succeeded => "private browser launch completed",
                    PresentationAttemptOutcome::Failed => "private browser launch failed",
                    PresentationAttemptOutcome::Blocked => "private browser launch blocked",
                },
            )
            .expect("browser attempt fixture must validate"),
            server_ttl_seconds: NonZeroU64::new(3).expect("fixture TTL must be nonzero"),
        },
    )
    .expect("presentation fixture must validate");
    push(
        &mut records,
        envelope(
            "presentation",
            CanonicalStage::FinalReport,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::ReportPresentation,
            root_runtime(),
            vec![presentation_close_record_id.to_owned(), "stage9-complete".to_owned()],
            presentation.encode(),
        ),
        final_report,
        final_report,
        None,
    );
    let presentation_record = records.last().expect("presentation fixture must be stored");
    let reviewed = record_ids(&records);
    let final_evidence = FinalReportEvidence::new(
        final_report,
        FinalReportEvidenceInput {
            cycle_id: CYCLE_ID.to_owned(),
            stage9_close_record_id: "report-close".to_owned(),
            stage9_judgment_record_id: "stage9-complete".to_owned(),
            presentation: Some(
                FinalReportPresentationRef::new(
                    presentation_record.source().record_id(),
                    presentation_record.source().payload_hash(),
                )
                .expect("final presentation reference must validate"),
            ),
            reviewed_source_record_ids: reviewed.clone(),
            artifact_manifest_hash: report.artifact_manifest_hash(),
            outcome: FinalReportOutcome::Complete,
            report_location: report_location.clone(),
            rationale: "final close facts are complete".to_owned(),
            user_summary_input: "final report is ready".to_owned(),
            missing_evidence: Vec::new(),
            residual_risks: Vec::new(),
        },
    )
    .expect("final close fixture must validate");
    let final_close_source = envelope(
        "final-close",
        CanonicalStage::FinalReport,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::FinalClose,
        root_runtime(),
        reviewed,
        final_evidence.encode(),
    );
    CloseFixture {
        awaiting_report_close,
        awaiting_stage9_judgment,
        awaiting_stage9_judgment_after_permission,
        awaiting_presentation,
        presentation_recorded: records,
        final_close_without_presentation_source,
        final_close_source,
        current_final_close_source,
        unavailable_final_close_source,
        wrong_ready_publication_final_close_source,
        wrong_pointer_final_close_source,
        wrong_unavailable_publication_final_close_source,
    }
}

fn append_recovery_handoff(
    records: &mut Vec<StoredCanonicalSource>,
    state: CycleState,
    record_id: &str,
    session_id: &str,
    turn_id: &str,
) {
    let predecessor = records
        .last()
        .map(|record| record.source().record_id().to_owned())
        .expect("recovery handoff must have a predecessor");
    let payload = serde_json::to_vec(&serde_json::json!({
        "hook_event_name": "UserPromptSubmit",
        "session_id": session_id,
        "turn_id": turn_id,
        "prompt": "작업_복구)",
    }))
    .expect("recovery handoff payload must encode");
    push(
        records,
        envelope(
            record_id,
            state.attempt().expect("recovery state must remain active").stage(),
            CanonicalRole::User,
            CanonicalSourceKind::UserBoundary,
            user_runtime_at(session_id, turn_id),
            vec![predecessor],
            payload,
        ),
        state,
        state,
        None,
    );
}

fn append_settled_permission(records: &mut Vec<StoredCanonicalSource>, state: CycleState) {
    let requested_scope = "publish one external close notice";
    let request = PermissionBoundary::new(
        APPROVED_SCOPE,
        requested_scope,
        ScopeImpact::ExternalImpactExpansion,
        PermissionDecision::Waiting,
        None,
    )
    .expect("permission request fixture must validate");
    let request_action = PersistedCycleAction::control(
        state,
        PersistedControlKind::PermissionRequest,
        request.encode(),
    )
    .expect("permission request action fixture must validate");
    push(
        records,
        envelope(
            "permission-request",
            CanonicalStage::ReportClose,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraJudgment,
            root_runtime(),
            vec![APPROVAL_ID.to_owned()],
            b"request expanded close publication".to_vec(),
        ),
        state,
        state,
        Some(request_action),
    );

    let decision = PermissionBoundary::new(
        APPROVED_SCOPE,
        requested_scope,
        ScopeImpact::ExternalImpactExpansion,
        PermissionDecision::Allowed,
        Some("permission-decision".to_owned()),
    )
    .expect("permission decision fixture must validate");
    let decision_action = PersistedCycleAction::control(
        state,
        PersistedControlKind::PermissionDecision,
        decision.encode(),
    )
    .expect("permission decision action fixture must validate");
    push(
        records,
        envelope(
            "permission-decision",
            CanonicalStage::ReportClose,
            CanonicalRole::User,
            CanonicalSourceKind::UserBoundary,
            user_runtime(),
            vec!["permission-request".to_owned()],
            b"allow expanded close publication".to_vec(),
        ),
        state,
        state,
        Some(decision_action),
    );
}

struct DelegatedStep {
    state: CycleState,
    injection_id: String,
    injection_hash: Sha256Digest,
    return_id: String,
    judgment_id: String,
}

fn delegated_step(
    records: &mut Vec<StoredCanonicalSource>,
    state: CycleState,
    previous_id: &str,
    previous_next: NextDecision,
    kind: JudgmentKind,
    next: NextDecision,
    stage8_check_outcome: &str,
) -> DelegatedStep {
    let attempt =
        DelegatedAttempt::from_active(state).expect("delegated fixture stage must be active");
    let stage = attempt.stage();
    let suffix = stage.number();
    let injection_id = format!("injection-{suffix}");
    let pre_id = format!("pre-{suffix}");
    let post_id = format!("post-{suffix}");
    let binding_id = format!("binding-{suffix}");
    let return_id = format!("return-{suffix}");
    let judgment_id = format!("judgment-{suffix}");
    let logical_agent_id = format!("worker-{suffix}");
    let child_turn_id = format!("child-turn-{suffix}");
    let runtime_agent_id = format!("019f7062-fcce-7270-aa8b-97b61c8aba{suffix:02}");
    let expected_output = if stage == CanonicalStage::Verification {
        STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT.to_owned()
    } else if stage == CanonicalStage::ReportClose {
        STAGE9_DEVELOPER_PRESENTATION_OUTPUT_CONTRACT.to_owned()
    } else {
        "return exact delegated result".to_owned()
    };
    let report_contract = if stage == CanonicalStage::ReportClose {
        ReportInjectionContract::required(
            "exact canonical cutoff",
            "retain code change evidence",
            "list every missing source",
            "publish and read back exact artifacts",
            "use one matching bounded loopback server",
        )
    } else {
        ReportInjectionContract::NotApplicable
    };
    let injection = CompleteDelegatedInjection::new_with_return_correlation(
        state,
        CompleteDelegatedInjectionInput {
            cycle_id: CYCLE_ID.to_owned(),
            dispatch_id: format!("dispatch-{suffix}"),
            target_role: attempt.expected_role(),
            logical_agent_id: logical_agent_id.clone(),
            expected_logical_parent_id: ROOT_LOGICAL_ID.to_owned(),
            expected_runtime_session_id: SESSION_ID.to_owned(),
            expected_runtime_turn_id: ROOT_TURN_ID.to_owned(),
            purpose: format!("complete Stage {suffix}"),
            relevant_context: "cumulative exact close fixture".to_owned(),
            work_information: "produce one accepted delegated result".to_owned(),
            expected_output,
            approved_scope: APPROVED_SCOPE.to_owned(),
            approval_evidence_record_id: APPROVAL_ID.to_owned(),
            orchestra_plan: PLAN.to_owned(),
            orchestra_plan_revision: PLAN_REVISION.to_owned(),
            orchestra_plan_record_id: PLAN_ID.to_owned(),
            stage_work_input: format!("Stage {suffix} input"),
            architecture_constraints: "reuse canonical domain contracts".to_owned(),
            existing_structure_constraints: "preserve exact evidence lineage".to_owned(),
            cautions: "fail closed on mismatch".to_owned(),
            key_information: "one cumulative valid prefix".to_owned(),
            previous_judgment_record_id: previous_id.to_owned(),
            previous_next_decision: previous_next,
            report_contract,
            success_criteria: "exact result is accepted".to_owned(),
            stop_criteria: "stop on invalid evidence".to_owned(),
        },
    )
    .expect("delegated injection fixture must validate");
    let injection_bytes = injection.encode();
    let injection_hash = Sha256Digest::of_payload(&injection_bytes);
    push(
        records,
        envelope(
            &injection_id,
            stage,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::InjectionBundle,
            root_runtime(),
            injection.required_source_record_ids().into_iter().map(str::to_owned).collect(),
            injection_bytes,
        ),
        state,
        state,
        None,
    );

    let reservation = DispatchReservation::new(injection.clone(), &injection_id)
        .expect("dispatch reservation fixture must validate");
    let correlation = DelegatedDispatchCorrelation::new(
        injection.dispatch_id(),
        SESSION_ID,
        ROOT_TURN_ID,
        "collaborationspawn_agent",
        format!("tool-{suffix}"),
        &logical_agent_id,
        digest(&format!("tool-input-{suffix}")),
    )
    .expect("dispatch correlation fixture must validate");
    let pre_raw = format!("pre-raw-{suffix}").into_bytes();
    let pre = DelegatedDispatchBoundary::pre_tool_use(
        correlation.clone(),
        Sha256Digest::of_payload(&pre_raw),
    );
    let observed =
        reservation.observe_pre_tool_use(&pre_id, pre.clone()).expect("Pre fixture must validate");
    push(
        records,
        envelope(
            &pre_id,
            stage,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::RuntimeBoundary,
            root_runtime(),
            vec![injection_id.clone()],
            pre_raw,
        ),
        state,
        state,
        Some(
            PersistedCycleAction::delegated_dispatch(state, pre)
                .expect("Pre action fixture must validate"),
        ),
    );
    let post_raw = format!("post-raw-{suffix}").into_bytes();
    let post = DelegatedDispatchBoundary::post_tool_use(
        correlation,
        Sha256Digest::of_payload(&post_raw),
        format!("task-handle-{suffix}"),
        digest(&format!("post-response-{suffix}")),
    )
    .expect("Post fixture must validate");
    let pending = observed
        .correlate_post_tool_use(&post_id, post.clone())
        .expect("Post correlation fixture must validate");
    push(
        records,
        envelope(
            &post_id,
            stage,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::RuntimeBoundary,
            root_runtime(),
            vec![pre_id],
            post_raw,
        ),
        state,
        state,
        Some(
            PersistedCycleAction::delegated_dispatch(state, post)
                .expect("Post action fixture must validate"),
        ),
    );

    let candidate = RuntimeIdentityCandidate {
        runtime_session_id: known("runtime_session_id", SESSION_ID),
        child_runtime_turn_id: known("child_runtime_turn_id", &child_turn_id),
        runtime_agent_id: known("runtime_agent_id", &runtime_agent_id),
        runtime_agent_type: known("runtime_agent_type", "default"),
    };
    let bound = pending
        .bind_runtime(&binding_id, &candidate)
        .expect("runtime binding fixture must validate");
    let child_runtime = child_runtime(&logical_agent_id, &child_turn_id, &runtime_agent_id);
    push(
        records,
        envelope(
            &binding_id,
            stage,
            attempt.expected_role(),
            CanonicalSourceKind::RuntimeIdentityBinding,
            child_runtime.clone(),
            vec![injection_id.clone(), post_id],
            bound.encode(),
        ),
        state,
        state,
        None,
    );
    let exact_return = if stage == CanonicalStage::Verification {
        format!(
            "{}\nXAVI_STAGE8_CHECK_MATRIX_V1\nCHECK\tfocused\t{stage8_check_outcome}\nXAVI_STAGE8_CHECK_MATRIX_END_V1",
            injection.delegated_return_correlation_line(),
        )
    } else if stage == CanonicalStage::ReportClose {
        format!(
            "{}\nXAVI_STAGE9_DEVELOPER_PRESENTATIONS_V1\nFORMAT_IDENTIFIER\txavi.developer-presentation.v1\nLOCALE\tko-KR\nPRESENTATION\nLOGICAL_CYCLE_ID\t{CYCLE_ID}\nREPORT_INPUT_KEY\tfirst:fixture-segment\nSTAGE\t8\nATTEMPT_SEQUENCE\t1\nSOURCE_RECORD_ID\treturn-8\nTRANSFORMATION_STATUS\tAVAILABLE\nONE_LINE_SUMMARY_KO\t검증 결과가 보고 단계에 전달됐다.\nWORK_PERFORMED_KO\t하위 에이전트가 검증 결과를 반환했다.\nRATIONALE_KO\t오케스트라가 저장된 검증 결과를 채택했다.\nRESULT_AND_IMPACT_KO\t보고서 작성 단계로 진행할 수 있게 됐다.\nVERIFICATION_KO\t집중 검사의 상태를 원본 그대로 보존했다.\nREMAINING_AND_NEXT_KO\t보고서를 생성하고 종료 판단을 이어간다.\nUNAVAILABLE_REASON\t-\nEND_PRESENTATION\nXAVI_STAGE9_DEVELOPER_PRESENTATIONS_END_V1",
            injection.delegated_return_correlation_line(),
        )
    } else {
        format!("{}\naccepted Stage {suffix}", injection.delegated_return_correlation_line())
    };
    bound
        .receive_return(
            &return_id,
            &candidate.runtime_session_id,
            &candidate.child_runtime_turn_id,
            &candidate.runtime_agent_id,
            exact_return.as_bytes().to_vec(),
        )
        .expect("delegated return fixture must validate");
    push(
        records,
        envelope(
            &return_id,
            stage,
            attempt.expected_role(),
            CanonicalSourceKind::AgentReturn,
            child_runtime,
            vec![injection_id.clone(), binding_id],
            exact_return.into_bytes(),
        ),
        state,
        state,
        None,
    );
    let transition = state
        .apply_judgment(kind, "accepted delegated result", next)
        .expect("delegated fixture judgment must validate");
    push(
        records,
        envelope(
            &judgment_id,
            stage,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraJudgment,
            root_runtime(),
            vec![return_id.clone()],
            format!("accepted judgment {suffix}").into_bytes(),
        ),
        state,
        transition.next_state(),
        Some(PersistedCycleAction::from_transition(&transition)),
    );
    DelegatedStep {
        state: transition.next_state(),
        injection_id,
        injection_hash,
        return_id,
        judgment_id,
    }
}

fn foundation() -> (Vec<StoredCanonicalSource>, CycleState, String, NextDecision) {
    let mut records = Vec::new();
    let start = CycleState::start();
    let recovery = RecoveryAuthority::new("/repo", SESSION_ID, ROOT_LOGICAL_ID)
        .expect("recovery authority fixture must validate");
    let authority = PersistedCycleAction::control(
        start,
        PersistedControlKind::CycleAuthority,
        recovery.encode(),
    )
    .expect("cycle authority action fixture must validate");
    push(
        &mut records,
        envelope(
            "request",
            CanonicalStage::UserRequest,
            CanonicalRole::User,
            CanonicalSourceKind::UserBoundary,
            user_runtime(),
            Vec::new(),
            b"1work-cycle request".to_vec(),
        ),
        start,
        start,
        Some(authority),
    );
    let accepted = start
        .apply_judgment(
            JudgmentKind::RequestAccepted,
            "request accepted",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .expect("request fixture must advance");
    let stage_two = accepted.next_state();
    push_judgment(&mut records, "request-accepted", "request", start, &accepted);

    let plan = DelegatedPlanAuthority::new(PLAN, PLAN_REVISION)
        .expect("plan authority fixture must validate");
    push(
        &mut records,
        envelope(
            PLAN_ID,
            CanonicalStage::OrchestraPlan,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraPlan,
            root_runtime(),
            vec!["request-accepted".to_owned()],
            plan.encode(),
        ),
        stage_two,
        stage_two,
        None,
    );
    let ready = stage_two
        .apply_judgment(
            JudgmentKind::PlanReadyForApproval,
            "plan ready",
            NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            },
        )
        .expect("plan fixture must wait");
    let waiting = ready.next_state();
    push_judgment(&mut records, "plan-ready", PLAN_ID, stage_two, &ready);

    let approval = DelegatedApprovalAuthority::new(APPROVED_SCOPE)
        .expect("approval authority fixture must validate");
    let resume = PersistedCycleAction::approval_wait_resume(waiting, approval.encode())
        .expect("approval resume action fixture must validate");
    let stage_three =
        waiting.resume_wait(WaitReason::UserApproval).expect("approval fixture must resume");
    push(
        &mut records,
        envelope(
            APPROVAL_ID,
            CanonicalStage::UserApproval,
            CanonicalRole::User,
            CanonicalSourceKind::UserApproval,
            user_runtime(),
            vec!["plan-ready".to_owned(), PLAN_ID.to_owned()],
            b"approved scope".to_vec(),
        ),
        waiting,
        stage_three,
        Some(resume),
    );
    let next = NextDecision::Enter(CanonicalStage::ImplementationPlanning);
    let approved = stage_three
        .apply_judgment(JudgmentKind::Approved, "scope approved", next)
        .expect("approval fixture must enter Stage 4");
    push_judgment(&mut records, "approved", APPROVAL_ID, stage_three, &approved);
    (records, approved.next_state(), "approved".to_owned(), next)
}

fn push_judgment(
    records: &mut Vec<StoredCanonicalSource>,
    id: &str,
    related: &str,
    before: CycleState,
    transition: &ody_domain::canonical_cycle::StateTransition,
) {
    push(
        records,
        envelope(
            id,
            before.attempt().expect("judgment state must have an attempt").stage(),
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraJudgment,
            root_runtime(),
            vec![related.to_owned()],
            format!("judgment:{id}").into_bytes(),
        ),
        before,
        transition.next_state(),
        Some(PersistedCycleAction::from_transition(transition)),
    );
}

fn publication_fixture()
-> (Vec<ReportArtifactEvidence>, Stage9ArtifactSetV1, Stage9PublicationBinding, String) {
    let hashes = [digest("index"), digest("manifest"), digest("styles"), digest("app")];
    let asset_version = digest("asset-version");
    let artifact_set =
        Stage9ArtifactSetV1::new(hashes[0], hashes[1], hashes[2], hashes[3], asset_version);
    let publication = Stage9PublicationBinding::new(
        "publication-close",
        digest("input-snapshot"),
        artifact_set.aggregate_digest(),
        asset_version,
    )
    .expect("publication binding fixture must validate");
    let artifacts = ReportArtifactKind::CURRENT
        .into_iter()
        .zip(hashes)
        .map(|(kind, hash)| {
            ReportArtifactEvidence::new(
                kind,
                format!("/reports/{}", kind.file_name()),
                hash,
                Some(hash),
                Some(hash),
            )
            .expect("artifact fixture must validate")
        })
        .collect();
    (artifacts, artifact_set, publication, "/reports/index.html".to_owned())
}

fn last_anchor(records: &[StoredCanonicalSource]) -> CanonicalAnchorV1 {
    let mut prefix = CanonicalPrefixV1::genesis(
        CANONICAL_EVIDENCE_APPLICATION_ID_V1,
        CANONICAL_EVIDENCE_USER_VERSION_V1,
        CYCLE_ID,
    )
    .expect("canonical prefix fixture must validate");
    for record in records {
        let action = record.action().map(PersistedCycleAction::encode);
        let input = CanonicalPrefixRecordV1::new(
            record.order().get(),
            record.source().record_id(),
            record.source().envelope_hash(),
            record.before_state().digest(),
            record.after_state().digest(),
            action.as_deref(),
        )
        .expect("canonical prefix row fixture must validate");
        prefix = prefix.advance(&input).expect("canonical prefix order must advance");
    }
    let last = records.last().expect("report prefix must be nonempty");
    CanonicalAnchorV1::new(
        last.source().record_id(),
        last.order().get(),
        last.source().envelope_hash(),
        last.after_state().digest(),
        1,
        prefix.digest(),
    )
    .expect("canonical report anchor fixture must validate")
}

fn record_ids(records: &[StoredCanonicalSource]) -> Vec<String> {
    records.iter().map(|record| record.source().record_id().to_owned()).collect()
}

fn passed(detail: &str) -> CloseCheck {
    CloseCheck::new(CloseCheckOutcome::Passed, detail)
        .expect("passed close check fixture must validate")
}

fn push(
    records: &mut Vec<StoredCanonicalSource>,
    source: CanonicalSourceEnvelope,
    before: CycleState,
    after: CycleState,
    action: Option<PersistedCycleAction>,
) {
    let order = NonZeroU64::new(records.len() as u64 + 1).expect("fixture order must be nonzero");
    records.push(StoredCanonicalSource::new(
        order,
        source,
        CycleStateFingerprint::of(before),
        CycleStateFingerprint::of(after),
        action,
    ));
}

fn envelope(
    record_id: &str,
    stage: CanonicalStage,
    role: CanonicalRole,
    kind: CanonicalSourceKind,
    runtime: RuntimeProvenance,
    related_source_record_ids: Vec<String>,
    payload: Vec<u8>,
) -> CanonicalSourceEnvelope {
    CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: record_id.to_owned(),
            cycle_id: CYCLE_ID.to_owned(),
            source_ref: format!("fixture:{record_id}"),
            stage,
            role,
            kind,
            captured_at: "fixture-time".to_owned(),
            runtime,
            related_source_record_ids,
        },
        payload,
    )
    .expect("canonical source fixture must validate")
}

fn user_runtime() -> RuntimeProvenance {
    user_runtime_at(SESSION_ID, "close-user-turn")
}

fn user_runtime_at(session_id: &str, turn_id: &str) -> RuntimeProvenance {
    RuntimeProvenance::new(
        known("runtime_session_id", session_id),
        known("runtime_turn_id", turn_id),
        known("logical_agent_id", USER_LOGICAL_ID),
        ProvenanceRef::NotApplicable,
        ProvenanceRef::NotApplicable,
    )
}

fn root_runtime() -> RuntimeProvenance {
    root_runtime_at(SESSION_ID, ROOT_TURN_ID)
}

fn root_runtime_at(session_id: &str, turn_id: &str) -> RuntimeProvenance {
    RuntimeProvenance::new(
        known("runtime_session_id", session_id),
        known("runtime_turn_id", turn_id),
        known("logical_agent_id", ROOT_LOGICAL_ID),
        ProvenanceRef::Unavailable,
        ProvenanceRef::NotApplicable,
    )
}

fn child_runtime(logical: &str, turn: &str, agent: &str) -> RuntimeProvenance {
    RuntimeProvenance::new(
        known("runtime_session_id", SESSION_ID),
        known("runtime_turn_id", turn),
        known("logical_agent_id", logical),
        known("runtime_agent_id", agent),
        known("parent_logical_agent_id", ROOT_LOGICAL_ID),
    )
}

fn known(field: &'static str, value: &str) -> ProvenanceRef {
    ProvenanceRef::known(field, value).expect("known fixture provenance must validate")
}

fn digest(value: &str) -> Sha256Digest {
    Sha256Digest::of_payload(value.as_bytes())
}
