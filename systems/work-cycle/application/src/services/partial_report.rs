//! Evidence-bound reporting of partial work. No product authority is created here.
use super::{
    canonical_evidence_service::{CanonicalEvidenceService, replay_ordered_records},
    control_boundary_service::{self, root_turn_recovery::latest_root},
    delegated_lifecycle_service::{
        DelegatedLifecycleService, DurableDelegatedLifecycleView, ValidatedDelegatedPrefix,
    },
    stage_transition::SourceRef,
};
use crate::ports::canonical_evidence_store::StoredCanonicalSource;
use ody_domain::{
    canonical_cycle::{CanonicalStage, CycleState, CycleStateView, JudgmentKind, NextDecision},
    canonical_delegation::{
        ApprovedDelegationAuthority, DelegatedApprovalAuthority, DelegatedPlanAuthority,
    },
    canonical_evidence::{
        CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
        CycleStateFingerprint, PersistedCycleAction, PersistedJudgmentAction, ProvenanceRef,
        RuntimeProvenance,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeSet, num::NonZeroU64};
type Result<T> = std::result::Result<T, String>;

/// The root's explicit classification; absence of data is not a failure classification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReasonKind {
    /// A real project problem prevents the remaining roles.
    ProjectWorkIncomplete,
    /// The actual request/plan correction cannot proceed under approval.
    PlanNotApproved,
}
/// An unperformed role with its actual evidence and explanation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OmittedRole {
    /// Stage, including the unfinished current role.
    pub stage: u8,
    /// Why the role was not completed.
    pub reason: String,
    /// Original evidence identities, not manufactured returns.
    pub evidence: Vec<String>,
}
/// Review input. Exact head/root are supplied by preparation and checked at append.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Actual head inspected by the root.
    pub head_record_id: String,
    /// Actual current root inspected by the root.
    pub root_record_id: String,
    /// Semantic classification, never inferred from missing records.
    pub classification: ReasonKind,
    /// Explicit rationale for reporting the original unfinished work.
    pub reason: String,
    /// Original input/observation/return evidence behind that rationale.
    pub evidence: Vec<String>,
    /// Exact current return, required when a worker has actually returned.
    pub reviewed_return: Option<String>,
    /// Every unfinished role through Stage8; no synthetic completed stages.
    pub omitted_roles: Vec<OmittedRole>,
}
/// Immutable reporting entry, generated from one validated canonical prefix.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartialReport {
    schema: String,
    /// Original cycle.
    pub cycle: String,
    /// Actual departure stage and attempt.
    pub from_stage: u8,
    /// Actual departure attempt.
    pub from_attempt: u64,
    /// Exact inspected prefix.
    pub head: SourceRef,
    /// Current root, with original provenance.
    pub root: SourceRef,
    /// Actual admitted request.
    pub intake: SourceRef,
    /// Actual plan only if present.
    pub plan: Option<SourceRef>,
    /// Actual matching approval only if present.
    pub approval: Option<SourceRef>,
    /// Actual returned work, retaining all earlier attempts.
    pub returns: Vec<SourceRef>,
    /// Actual original evidence selected by the root.
    pub evidence: Vec<SourceRef>,
    /// Exact semantic review.
    pub request: Request,
}
fn require(ok: bool, why: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(why.into()) }
}
/// Identifies the dedicated reporting judgment, not a string in arbitrary evidence.
pub fn is_record(row: &StoredCanonicalSource) -> bool {
    matches!(row.action(), Some(PersistedCycleAction::Judgment(a)) if a.kind() == JudgmentKind::PartialWorkForReport)
}
/// Decodes the explicit version without accepting an absent or synthetic Stage8 matrix.
pub fn decode(source: &CanonicalSourceEnvelope) -> Result<PartialReport> {
    let data: PartialReport =
        serde_json::from_slice(source.payload()).map_err(|e| e.to_string())?;
    validate_shape(&data)?;
    Ok(data)
}
fn author(rows: &[StoredCanonicalSource]) -> Result<RuntimeProvenance> {
    let root = latest_root(rows).ok_or("partial report requires a current root")?;
    let authority =
        control_boundary_service::exact_recovery_authority(rows).map_err(|e| e.to_string())?;
    Ok(RuntimeProvenance::new(
        root.source().runtime().runtime_session_ref().clone(),
        root.source().runtime().runtime_turn_ref().clone(),
        ProvenanceRef::known("root_logical_agent_id", authority.root_logical_agent_id())
            .map_err(|e| e.to_string())?,
        ProvenanceRef::Unavailable,
        ProvenanceRef::NotApplicable,
    ))
}
fn view(
    rows: &[StoredCanonicalSource],
    state: CycleState,
) -> Result<Option<DurableDelegatedLifecycleView>> {
    if matches!(state.view(), CycleStateView::Active(a) | CycleStateView::Blocked(a) if (4..=8).contains(&a.stage().number())) {
        DelegatedLifecycleService::project_reporting_snapshot(rows, state)
            .map(Some)
            .map_err(|e| e.to_string())
    } else {
        Ok(None)
    }
}
fn build(
    rows: &[StoredCanonicalSource],
    state: CycleState,
    request: Request,
    current: Option<&DurableDelegatedLifecycleView>,
) -> Result<PartialReport> {
    state
        .apply_judgment(
            JudgmentKind::PartialWorkForReport,
            &request.reason,
            NextDecision::Enter(CanonicalStage::ReportClose),
        )
        .map_err(|e| e.to_string())?;
    let attempt = state.attempt().ok_or("partial-report departure absent")?;
    let head = rows.last().ok_or("partial report requires admitted evidence")?;
    let root = latest_root(rows).ok_or("partial report requires the current formal root")?;
    require(
        head.source().record_id() == request.head_record_id
            && root.source().record_id() == request.root_record_id,
        "partial-report head or root changed; inspect the current evidence",
    )?;
    require(
        control_boundary_service::foundation_authority_is_exact(rows),
        "partial-report foundation is not exact",
    )?;
    require(
        super::operational_failure_service::latest(rows).is_none(),
        "preserve the reviewed Ody failure and its dedicated termination path",
    )?;
    require(
        control_boundary_service::pending_permission(rows).map_err(|e| e.to_string())?.is_none(),
        "preserve the actual permission wait",
    )?;
    match current {
        None | Some(DurableDelegatedLifecycleView::AwaitingInjection(_)) => {
            require(request.reviewed_return.is_none(), "there is no current return to review")?
        }
        Some(DurableDelegatedLifecycleView::ResultReceivedUnjudged(result)) => {
            require(
                request.reviewed_return.as_deref() == Some(result.return_record_id()),
                "review the exact current worker return",
            )?;
            let injection = result.bound().reservation().injection();
            require(
                !super::delegated_restriction_service::active(rows, injection)?.execution_held(),
                "preserve explicit withdrawal and its existing control path",
            )?;
        }
        _ => {
            return Err(
                "preserve reserved, running or unsettled worker execution and followup".into()
            );
        }
    }
    require(
        request.classification != ReasonKind::PlanNotApproved || attempt.stage().number() <= 3,
        "unapproved-plan classification cannot replace approved product work",
    )?;
    require(
        !request.evidence.is_empty(),
        "partial report needs actual evidence, not missing data",
    )?;
    let mut ids = BTreeSet::new();
    let mut evidence = Vec::new();
    for id in &request.evidence {
        require(ids.insert(id.as_str()), "duplicate partial-report evidence")?;
        let row = rows
            .iter()
            .find(|r| r.source().record_id() == id)
            .ok_or("partial-report evidence absent")?;
        require(
            matches!(
                row.source().kind(),
                CanonicalSourceKind::UserBoundary
                    | CanonicalSourceKind::AgentReturn
                    | CanonicalSourceKind::RuntimeBoundary
                    | CanonicalSourceKind::OrchestraJudgment
            ),
            "partial-report evidence has no actual input/return/observation",
        )?;
        evidence.push(SourceRef::of(row));
    }
    let mut omitted = BTreeSet::new();
    for role in &request.omitted_roles {
        require(
            omitted.insert(role.stage)
                && !role.reason.trim().is_empty()
                && !role.evidence.is_empty()
                && role.evidence.iter().all(|id| ids.contains(id.as_str())),
            "each unperformed role needs an exact distinct stage, reason and real evidence",
        )?;
    }
    require(
        omitted == (attempt.stage().number()..=8).collect(),
        "list every unfinished role through Stage8 without inventing completion",
    )?;
    let intake = rows
        .iter()
        .find(|r| {
            r.source().stage() == CanonicalStage::UserRequest
                && r.source().kind() == CanonicalSourceKind::UserBoundary
                && r.source().role() == CanonicalRole::User
        })
        .ok_or("partial report has no actual user intake")?;
    let plan = rows.iter().rev().find(|r| r.source().kind() == CanonicalSourceKind::OrchestraPlan);
    let approval = rows.iter().rev().find(|r| {
        r.source().kind() == CanonicalSourceKind::UserApproval
            && plan.is_some_and(|p| p.order() < r.order())
    });
    if attempt.stage().number() >= 4 {
        require(
            plan.is_some() && approval.is_some(),
            "approved partial work lost its original plan/approval",
        )?;
    }
    Ok(PartialReport {
        schema: "ody.partial-report.v1".into(),
        cycle: head.source().cycle_id().into(),
        from_stage: attempt.stage().number(),
        from_attempt: attempt.sequence().get(),
        head: SourceRef::of(head),
        root: SourceRef::of(root),
        intake: SourceRef::of(intake),
        plan: plan.map(SourceRef::of),
        approval: approval.map(SourceRef::of),
        returns: rows
            .iter()
            .filter(|r| {
                r.source().kind() == CanonicalSourceKind::AgentReturn
                    || super::delegated_lifecycle_service::followup::is_return(r)
            })
            .map(SourceRef::of)
            .collect(),
        evidence,
        request,
    })
}
fn refs(data: &PartialReport) -> Vec<String> {
    let mut ids = Vec::new();
    for r in [&data.head, &data.root, &data.intake]
        .into_iter()
        .chain(data.plan.iter())
        .chain(data.approval.iter())
        .chain(data.returns.iter())
        .chain(data.evidence.iter())
    {
        if !ids.contains(&r.record_id) {
            ids.push(r.record_id.clone());
        }
    }
    ids
}
/// Checks the structural action/source contract at the commit boundary.
pub fn validate_source(
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    action: &PersistedJudgmentAction,
) -> Result<()> {
    let data = decode(source)?;
    let attempt = state.attempt().ok_or("partial-report source has no attempt")?;
    require(
        source.stage() == attempt.stage()
            && source.role() == CanonicalRole::Orchestra
            && source.kind() == CanonicalSourceKind::OrchestraJudgment
            && source.cycle_id() == data.cycle
            && data.from_stage == attempt.stage().number()
            && data.from_attempt == attempt.sequence().get()
            && action.kind() == JudgmentKind::PartialWorkForReport
            && action.next() == NextDecision::Enter(CanonicalStage::ReportClose)
            && action.rationale() == data.request.reason
            && source.related_source_record_ids() == refs(&data),
        "partial-report action/source/entry disagree",
    )
}
fn validate(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
    state: CycleState,
    current: Option<&DurableDelegatedLifecycleView>,
) -> Result<()> {
    let Some(PersistedCycleAction::Judgment(action)) = record.action() else {
        return Err("partial-report action absent".into());
    };
    validate_source(state, record.source(), action)?;
    let data = decode(record.source())?;
    require(
        data == build(prior, state, data.request.clone(), current)?,
        "partial-report references or actual work changed",
    )?;
    require(
        record.source().runtime() == &author(prior)?,
        "partial-report author is not the current root",
    )
}
/// Revalidates persisted partial work without changing historical state or evidence.
pub fn validate_record(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> Result<()> {
    let state = replay_ordered_records(prior).map_err(|e| e.to_string())?;
    validate(record, prior, state, view(prior, state)?.as_ref())
}
pub(crate) fn validate_record_from_prefix(
    record: &StoredCanonicalSource,
    prior: &ValidatedDelegatedPrefix<'_>,
    state: CycleState,
) -> Result<()> {
    let current = if state.attempt().is_some_and(|a| (4..=8).contains(&a.stage().number())) {
        Some(prior.reporting_view().map_err(|e| e.to_string())?)
    } else {
        None
    };
    validate(record, prior.records(), state, current.as_ref())
}
/// Verifies semantic input before protected execution begins.
pub fn preflight(rows: &[StoredCanonicalSource], state: CycleState, bytes: &[u8]) -> Result<()> {
    require(!super::stage3_early_termination::requires_early_termination(rows), "Stage3 correction requires early-terminate")?;
    let request = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    build(rows, state, request, view(rows, state)?.as_ref()).map(|_| ())
}
/// Atomically appends the dedicated judgment through the existing canonical store.
pub fn append(
    service: &CanonicalEvidenceService,
    rows: &[StoredCanonicalSource],
    state: CycleState,
    id: &str,
    bytes: &[u8],
    at: &str,
) -> Result<()> {
    require(!super::stage3_early_termination::requires_early_termination(rows), "Stage3 correction requires early-terminate")?;
    let request = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let current = view(rows, state)?;
    let data = build(rows, state, request, current.as_ref())?;
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.into(),
            cycle_id: data.cycle.clone(),
            source_ref: format!("partial-report:{id}"),
            stage: state.attempt().unwrap().stage(),
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::OrchestraJudgment,
            captured_at: at.into(),
            runtime: author(rows)?,
            related_source_record_ids: refs(&data),
        },
        serde_json::to_vec(&data).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let transition = state
        .apply_judgment(
            JudgmentKind::PartialWorkForReport,
            &data.request.reason,
            NextDecision::Enter(CanonicalStage::ReportClose),
        )
        .map_err(|e| e.to_string())?;
    let candidate = StoredCanonicalSource::new(
        NonZeroU64::new(data.head.order.checked_add(1).ok_or("order overflow")?).unwrap(),
        source.clone(),
        CycleStateFingerprint::of(state),
        CycleStateFingerprint::of(transition.next_state()),
        Some(PersistedCycleAction::from_transition(&transition)),
    );
    validate(&candidate, rows, state, current.as_ref())?;
    service
        .append_partial_report(state, data.head.order, source, data.request.reason)
        .map_err(|e| e.to_string())?;
    Ok(())
}
/// Read-only review shape and actual head/root; does not authorize execution.
pub fn describe(rows: &[StoredCanonicalSource], state: CycleState) -> Result<Value> {
    let current = view(rows, state)?;
    let reviewed_return = match &current {
        Some(DurableDelegatedLifecycleView::ResultReceivedUnjudged(result)) => {
            Some(result.return_record_id())
        }
        _ => None,
    };
    let settled = match &current {
        None | Some(DurableDelegatedLifecycleView::AwaitingInjection(_)) => true,
        Some(DurableDelegatedLifecycleView::ResultReceivedUnjudged(result)) => {
            !super::delegated_restriction_service::active(
                rows,
                result.bound().reservation().injection(),
            )?
            .execution_held()
        }
        _ => false,
    };
    let ready = state
        .apply_judgment(
            JudgmentKind::PartialWorkForReport,
            "prepare",
            NextDecision::Enter(CanonicalStage::ReportClose),
        )
        .is_ok()
        && settled
        && control_boundary_service::foundation_authority_is_exact(rows)
        && super::operational_failure_service::latest(rows).is_none()
        && control_boundary_service::pending_permission(rows).map_err(|e| e.to_string())?.is_none();
    Ok(
        json!({"schema":"ody.partial-report.v1", "eligible_state":ready, "execution_authorized":false,
        "head":rows.last().map(SourceRef::of), "root":latest_root(rows).map(SourceRef::of),
        "request_shape":{"head_record_id":rows.last().map(|r|r.source().record_id()), "root_record_id":latest_root(rows).map(|r|r.source().record_id()),
        "classification":"project-work-incomplete", "reason":"", "evidence":[], "reviewed_return":reviewed_return,
        "omitted_roles":state.attempt().map(|a|(a.stage().number()..=8).map(|stage|json!({"stage":stage,"reason":"","evidence":[]})).collect::<Vec<_>>())}}),
    )
}
/// Returns the actual optional product approval recorded in this reporting entry.
pub fn approved_authority(
    data: &PartialReport,
    rows: &[StoredCanonicalSource],
) -> Result<Option<ApprovedDelegationAuthority>> {
    let Some(approval_ref) = &data.approval else { return Ok(None) };
    let approval = approval_ref.resolve(rows)?;
    let plan = data.plan.as_ref().ok_or("approval lacks its plan")?.resolve(rows)?;
    let Some(PersistedCycleAction::WaitResume(action)) = approval.action() else {
        return Err("partial-report approval has no exact action".into());
    };
    let approved = DelegatedApprovalAuthority::decode(
        action.authority_payload().ok_or("approval payload absent")?,
    )
    .map_err(|e| e.to_string())?;
    let plan_data =
        DelegatedPlanAuthority::decode(plan.source().payload()).map_err(|e| e.to_string())?;
    Ok(Some(ApprovedDelegationAuthority {
        approved_scope: approved.approved_scope().into(),
        approval_evidence_record_id: approval.source().record_id().into(),
        orchestra_plan: plan_data.orchestra_plan().into(),
        orchestra_plan_revision: plan_data.orchestra_plan_revision().into(),
        orchestra_plan_record_id: plan.source().record_id().into(),
    }))
}

/// Validates only the explicitly typed report-only path. Product approval checks remain separate.
pub(crate) fn validate_injection(
    injection: &ody_domain::canonical_delegation::CompleteDelegatedInjection,
    rows: &[StoredCanonicalSource],
) -> super::delegated_lifecycle_service::DelegatedLifecycleResult<()> {
    use super::delegated_lifecycle_service::DelegatedLifecycleError;
    use ody_domain::canonical_delegation::{
        DelegatedInjectionAuthority, Stage9ReporterContractVersion,
    };
    let validate = || -> Result<()> {
        let DelegatedInjectionAuthority::ReportOnly {
            report_entry_record_id,
            intake_record_id,
            approved,
        } = injection.authority()
        else {
            return Err("not report-only authority".into());
        };
        let entry = super::stage_transition::report_verification_basis(rows)?;
        require(
            is_record(entry)
                && entry.source().record_id() == report_entry_record_id
                && injection.attempt().stage() == CanonicalStage::ReportClose
                && injection.target_role() == CanonicalRole::CycleReport
                && injection.stage9_reporter_contract_version().map(|v| v.evidence_version())
                    == Some(Stage9ReporterContractVersion::V7),
            "report-only instruction differs from its dedicated entry/version",
        )?;
        let data = decode(entry.source())?;
        require(
            control_boundary_service::foundation_authority_is_exact(rows),
            "report-only foundation is not exact",
        )?;
        require(
            data.cycle == injection.cycle_id()
                && data.intake.record_id == *intake_record_id
                && approved_authority(&data, rows)? == *approved,
            "report-only intake or approval evidence changed",
        )?;
        let root = latest_root(rows).ok_or("report-only current root absent")?;
        let authority =
            control_boundary_service::exact_recovery_authority(rows).map_err(|e| e.to_string())?;
        require(
            root.source().runtime().runtime_session_ref().value()
                == Some(injection.expected_runtime_session_id())
                && root.source().runtime().runtime_turn_ref().value()
                    == Some(injection.expected_runtime_turn_id())
                && authority.root_logical_agent_id() == injection.expected_logical_parent_id(),
            "report-only current root identity changed",
        )?;
        let previous = rows
            .iter()
            .find(|r| r.source().record_id() == injection.previous_judgment_record_id())
            .ok_or("report-only previous judgment absent")?;
        require(
            previous.after_state() == injection.state_fingerprint()
                && matches!(previous.action(), Some(PersistedCycleAction::Judgment(a)) if a.next() == injection.previous_next_decision())
                && super::delegated_lifecycle_service::has_ancestor(
                    rows,
                    previous.source().record_id(),
                    report_entry_record_id,
                ),
            "report-only previous judgment does not authorize this attempt",
        )?;
        Ok(())
    };
    validate().map_err(|_| {
        DelegatedLifecycleError::InvalidSource("invalid explicit partial-report authority")
    })
}

/// Pure shape validation shared by frozen readers; canonical readers also compare exact source data.
pub fn validate_shape(data: &PartialReport) -> Result<()> {
    require(
        data.schema == "ody.partial-report.v1"
            && (1..=8).contains(&data.from_stage)
            && data.from_attempt > 0
            && !data.request.reason.trim().is_empty()
            && data.request.head_record_id == data.head.record_id
            && data.request.root_record_id == data.root.record_id
            && !data.evidence.is_empty(),
        "invalid partial-report shape or review binding",
    )?;
    let evidence = data.evidence.iter().map(|r| r.record_id.as_str()).collect::<BTreeSet<_>>();
    require(
        evidence.len() == data.evidence.len()
            && data.request.evidence.iter().map(String::as_str).collect::<BTreeSet<_>>()
                == evidence,
        "partial-report evidence identities changed",
    )?;
    let roles = data.request.omitted_roles.iter().map(|r| r.stage).collect::<BTreeSet<_>>();
    require(
        roles == (data.from_stage..=8).collect()
            && roles.len() == data.request.omitted_roles.len()
            && data.request.omitted_roles.iter().all(|r| {
                !r.reason.trim().is_empty()
                    && !r.evidence.is_empty()
                    && r.evidence.iter().all(|id| evidence.contains(id.as_str()))
            }),
        "partial-report omitted role evidence changed",
    )
}
