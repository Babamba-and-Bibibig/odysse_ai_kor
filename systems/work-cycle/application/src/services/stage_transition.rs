//! Reviewed reentry of an existing cycle. The ledger remains the sole state authority.
//! Preparation, append and replay share the same evidence contract; IO stays in adapters.

use super::{
    canonical_evidence_service::{CanonicalEvidenceService, replay_ordered_records},
    control_boundary_service::{exact_recovery_authority, root_turn_recovery::latest_root},
    delegated_lifecycle_service::{
        DelegatedLifecycleService, DurableDelegatedLifecycleView, ValidatedDelegatedPrefix,
    },
};
use crate::ports::canonical_evidence_store::StoredCanonicalSource;
use ody_domain::{
    canonical_cycle::{CanonicalStage, CycleState, CycleStateView, JudgmentKind, NextDecision},
    canonical_evidence::{
        CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
        CycleStateFingerprint, PersistedCycleAction, ProvenanceRef, RuntimeProvenance,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

type Result<T> = std::result::Result<T, String>;
const SCHEMA: &str = "ody.stage-transition.v1";
const REVISION_SCHEMA: &str = "ody.stage-transition.v2";
use super::selective_verification::managed::revision;

/// Exact reference derived from the immutable canonical snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRef {
    /// Original identity.
    pub record_id: String,
    /// Original cycle-local order.
    pub order: u64,
    /// Original payload digest.
    pub payload_sha256: String,
    /// Original envelope digest.
    pub envelope_sha256: String,
}

impl SourceRef {
    /// Derives a reference without asking the caller to transcribe hashes.
    pub fn of(row: &StoredCanonicalSource) -> Self {
        Self {
            record_id: row.source().record_id().into(),
            order: row.order().get(),
            payload_sha256: row.source().payload_hash().to_string(),
            envelope_sha256: row.source().envelope_hash().to_string(),
        }
    }

    /// Resolves an exact earlier row, including its immutable envelope.
    pub fn resolve<'a>(
        &self,
        rows: &'a [StoredCanonicalSource],
    ) -> Result<&'a StoredCanonicalSource> {
        let index = usize::try_from(self.order.checked_sub(1).ok_or("invalid source order")?)
            .map_err(|_| "source order overflow")?;
        rows.get(index)
            .filter(|r| Self::of(r) == *self)
            .ok_or_else(|| "transition source is absent or changed".into())
    }
}

/// The root's interpretation of the change, not an automatic classification of prose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChangeKind {
    /// Remaining work inside the existing approval.
    ScopedWork,
    /// Preparation needed before an existing task can continue.
    Preparation,
    /// Correct a report without pretending its original publication never happened.
    ReportCorrection,
    /// Return to planning and obtain fresh Stage 3 approval.
    FullReplan,
}

/// An explicit review of an artifact or an affected dependency.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactReview {
    /// Existing canonical judgment or affected source identity.
    pub record_id: String,
    /// Why it remains usable, or what must be reconsidered.
    pub reason: String,
}

/// A remaining task inside the selected approval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemainingWork {
    /// Stage responsible for this task.
    pub stage: u8,
    /// Concrete work and its dependencies.
    pub work: String,
}

/// A late finding reviewed by the root, retained as its own source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    /// Stable identity inside this transition.
    pub id: String,
    /// Actual issue and required correction.
    pub detail: String,
}

/// Caller-owned semantic decisions. Identity and hashes are derived by the service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Destination stage; same-stage work receives a fresh attempt.
    pub target: u8,
    /// Scope classification.
    pub change_kind: ChangeKind,
    /// Explicit judgment rationale.
    pub reason: String,
    /// Real input, observation or return behind the decision.
    pub basis: Vec<String>,
    /// Review of the current actual return, when one exists.
    pub current_assignment_review: Option<ArtifactReview>,
    /// Accepted results deliberately retained for the remaining work.
    pub retained_artifacts: Vec<ArtifactReview>,
    /// Original sources whose dependent work must be reconsidered.
    pub affected_dependencies: Vec<ArtifactReview>,
    /// Remaining approved work.
    pub remaining_work: Vec<RemainingWork>,
    /// Late findings used by a Stage 7 correction.
    #[serde(default)]
    pub findings: Vec<Finding>,
    /// Optional narrow revision stored atomically with Stage 7 preparation or fresh Stage 8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_revision: Option<revision::Request>,
}

/// Versioned, atomic transition evidence. Prior records are never rewritten.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transition {
    schema: String,
    /// Original cycle.
    pub cycle: String,
    /// Actual departure stage.
    pub from_stage: u8,
    /// Actual departure attempt.
    pub from_attempt: u64,
    /// Allocated next attempt.
    pub next_attempt: u64,
    /// Exact original head.
    pub head: SourceRef,
    /// Current root authority.
    pub actor: SourceRef,
    /// Existing user approval.
    pub approval: SourceRef,
    /// Existing approved plan.
    pub plan: SourceRef,
    /// Root decisions.
    pub request: Request,
    /// Complete ordered evidence set for the decisions.
    pub evidence: Vec<SourceRef>,
    /// Explicit withdrawals remain binding after reentry.
    pub inherited_restrictions: Vec<SourceRef>,
    /// Exact accepted verification used for a report-only reentry.
    pub report_basis: Option<SourceRef>,
    /// Earlier normal close records remain part of the history.
    pub superseded_close: Vec<SourceRef>,
    /// Version two only: program-derived definition lineage and exclusions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_revision: Option<revision::Revision>,
}

fn require(ok: bool, message: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(message.into()) }
}

/// Resolves the typed destination without accepting unspecified numeric stages.
pub fn stage(number: u8) -> Result<CanonicalStage> {
    match number {
        2 => Ok(CanonicalStage::OrchestraPlan),
        4 => Ok(CanonicalStage::ImplementationPlanning),
        5 => Ok(CanonicalStage::Implementation),
        6 => Ok(CanonicalStage::Review),
        7 => Ok(CanonicalStage::Correction),
        8 => Ok(CanonicalStage::Verification),
        9 => Ok(CanonicalStage::ReportClose),
        _ => Err("reentry destination must be Stage 2 or 4 through 9".into()),
    }
}

/// Identifies the action, never an incidental occurrence of a string in raw output.
pub fn is_record(row: &StoredCanonicalSource) -> bool {
    matches!(row.action(), Some(PersistedCycleAction::Judgment(a))
        if a.kind() == JudgmentKind::StageTransitionReviewed)
}

/// Decodes only the new version; old judgments retain their original codecs.
pub fn decode(source: &CanonicalSourceEnvelope) -> Result<Transition> {
    let data: Transition = serde_json::from_slice(source.payload()).map_err(|e| e.to_string())?;
    require(matches!(data.schema.as_str(), SCHEMA | REVISION_SCHEMA), "unknown stage transition version")?;
    let raw: Value = serde_json::from_slice(source.payload()).map_err(|e| e.to_string())?;
    require(if data.schema == SCHEMA {
        raw.get("verification_revision").is_none()
            && raw["request"].get("verification_revision").is_none()
    } else { data.verification_revision.is_some() && data.request.verification_revision.is_some() },
        "transition version and verification revision differ")?;
    Ok(data)
}

fn row<'a>(rows: &'a [StoredCanonicalSource], id: &str) -> Result<&'a StoredCanonicalSource> {
    rows.iter().find(|r| r.source().record_id() == id).ok_or_else(|| format!("source absent: {id}"))
}

fn newest(
    rows: &[StoredCanonicalSource],
    kind: CanonicalSourceKind,
) -> Result<&StoredCanonicalSource> {
    rows.iter().rev().find(|r| r.source().kind() == kind).ok_or_else(|| format!("missing {kind:?}"))
}

fn accepted(row: &StoredCanonicalSource) -> bool {
    matches!(row.action(), Some(PersistedCycleAction::Judgment(a)) if matches!(a.kind(),
        JudgmentKind::AcceptedForCodegen | JudgmentKind::AcceptedForReview |
        JudgmentKind::AcceptedFixList | JudgmentKind::AcceptedForTest |
        JudgmentKind::AcceptedForReport | JudgmentKind::AcceptedIncompleteForReport))
}

fn prerequisites(target: u8) -> &'static [u8] {
    match target {
        5 => &[4],
        6 | 7 => &[4, 5],
        8 => &[4, 5, 6, 7],
        9 => &[4, 5, 6, 7, 8],
        _ => &[],
    }
}

fn latest_return_orders(rows: &[StoredCanonicalSource]) -> BTreeMap<u8, NonZeroU64> {
    let mut latest = BTreeMap::new();
    for row in rows.iter().filter(|r| {
        r.source().kind() == CanonicalSourceKind::AgentReturn
            || super::delegated_lifecycle_service::followup::is_return(r)
    }) {
        latest.insert(row.source().stage().number(), row.order());
    }
    latest
}

fn refs(data: &Transition) -> Vec<String> {
    let mut ids = Vec::new();
    for item in [&data.head, &data.actor, &data.approval, &data.plan]
        .into_iter()
        .chain(data.evidence.iter())
        .chain(data.inherited_restrictions.iter())
        .chain(data.report_basis.iter())
        .chain(data.superseded_close.iter())
    {
        if !ids.contains(&item.record_id) {
            ids.push(item.record_id.clone());
        }
    }
    if let Some(revision) = &data.verification_revision {
        for item in [&revision.parent, &revision.locked_by].into_iter()
            .chain(revision.exclusions.iter().map(|e| &e.user_input)) {
            if !ids.contains(&item.record_id) { ids.push(item.record_id.clone()); }
        }
    }
    ids
}

fn author(rows: &[StoredCanonicalSource]) -> Result<RuntimeProvenance> {
    let root = latest_root(rows).ok_or("transition requires the current formal root")?;
    let authority = exact_recovery_authority(rows).map_err(|e| e.to_string())?;
    Ok(RuntimeProvenance::new(
        root.source().runtime().runtime_session_ref().clone(),
        root.source().runtime().runtime_turn_ref().clone(),
        ProvenanceRef::known("root_logical_agent_id", authority.root_logical_agent_id())
            .map_err(|e| e.to_string())?,
        ProvenanceRef::Unavailable,
        ProvenanceRef::NotApplicable,
    ))
}

fn assignment(request: &Request, view: Option<&DurableDelegatedLifecycleView>) -> Result<()> {
    match view {
        None | Some(DurableDelegatedLifecycleView::AwaitingInjection(_)) => require(
            request.current_assignment_review.is_none(),
            "there is no current return to review",
        ),
        Some(DurableDelegatedLifecycleView::DispatchReserved(_)) => require(
            request.current_assignment_review.is_none(),
            "unstarted reservation has no return",
        ),
        Some(DurableDelegatedLifecycleView::ResultReceivedUnjudged(result)) => require(
            request.current_assignment_review.as_ref().is_some_and(|review| {
                review.record_id == result.return_record_id() && !review.reason.trim().is_empty()
            }),
            "review the exact current actual return before reentry",
        ),
        _ => Err("current worker execution or followup is unsettled; preserve its wait and return"
            .into()),
    }
}

fn build(
    rows: &[StoredCanonicalSource],
    state: CycleState,
    request: Request,
    view: Option<&DurableDelegatedLifecycleView>,
    next_state: CycleState,
) -> Result<Transition> {
    require(!rows.iter().any(super::partial_report::is_record),
        "partial-report authority permits report followup/RetryReport only; it cannot reopen product stages")?;
    assignment(&request, view)?;
    // Reviewing changed inputs stops the old attempt; only an explicit stored revision
    // may retain the approval for a new Stage 8 attempt.
    let injection = match view {
        Some(DurableDelegatedLifecycleView::DispatchReserved(reservation)) => {
            Some(reservation.injection())
        }
        Some(DurableDelegatedLifecycleView::ResultReceivedUnjudged(result)) => {
            Some(result.bound().reservation().injection())
        }
        _ => None,
    };
    if let Some(injection) = injection.filter(|injection| {
        injection.attempt().stage() == CanonicalStage::Verification
            && super::selective_verification::managed::is_managed(injection.stage_work_input())
    }) {
        use super::selective_verification::managed::{execution, input_review};
        if request.verification_revision.is_some() || execution::uses_input_review(injection, rows)? {
            input_review::require_reviewed(injection, rows)?;
        }
        require(
            !input_review::changed(injection, rows)? || request.target == 2 || request.verification_revision.is_some(),
            "changed verification inputs require a new approved plan",
        )?;
    }
    require(
        !request.basis.is_empty() && !request.remaining_work.is_empty(),
        "transition requires actual evidence and remaining work",
    )?;
    require(
        (request.target == 2) == (request.change_kind == ChangeKind::FullReplan),
        "full replan must return to Stage 2 and obtain new approval",
    )?;
    require(
        request.change_kind != ChangeKind::ReportCorrection || request.target == 9,
        "report correction must select Stage 9",
    )?;
    require(request.verification_revision.is_none()
        || (matches!(request.target, 7 | 8) && matches!(request.change_kind, ChangeKind::ScopedWork | ChangeKind::Preparation)),
        "a narrow definition revision must enter Stage 7 preparation or fresh Stage 8 within the existing approval")?;
    require(
        request.remaining_work.iter().all(|work| {
            !work.work.trim().is_empty()
                && (4..=10).contains(&work.stage)
                && (request.target == 2 || work.stage >= request.target)
        }),
        "remaining work must not skip a required earlier stage",
    )?;
    let mut finding_ids = BTreeSet::new();
    require(
        request.findings.iter().all(|f| {
            !f.id.trim().is_empty() && !f.detail.trim().is_empty() && finding_ids.insert(&f.id)
        }),
        "finding identities and details must be nonblank and distinct",
    )?;
    let approval = newest(rows, CanonicalSourceKind::UserApproval)?;
    let plan = newest(rows, CanonicalSourceKind::OrchestraPlan)?;
    require(plan.order() < approval.order(), "latest plan has not received user approval")?;
    let mut selected = BTreeSet::new();
    let latest_returns = latest_return_orders(rows);
    let mut evidence_ids = request.basis.clone();
    for id in &request.basis {
        let source = row(rows, id)?;
        require(
            matches!(
                source.source().kind(),
                CanonicalSourceKind::UserBoundary
                    | CanonicalSourceKind::AgentReturn
                    | CanonicalSourceKind::OrchestraJudgment
                    | CanonicalSourceKind::RuntimeBoundary
            ),
            "transition basis must be an actual input, return, review or observation",
        )?;
    }
    for review in &request.retained_artifacts {
        let source = row(rows, &review.record_id)?;
        require(
            accepted(source)
                && source.order() > approval.order()
                && !review.reason.trim().is_empty(),
            "retained artifact needs an accepted result under this approval",
        )?;
        require(
            selected.insert(source.source().stage().number()),
            "select only one accepted artifact per stage",
        )?;
        // A newer actual result cannot be hidden by selecting an old acceptance.
        require(
            latest_returns
                .get(&source.source().stage().number())
                .is_none_or(|order| *order < source.order()),
            "retained acceptance is superseded by a newer actual return",
        )?;
        evidence_ids.push(review.record_id.clone());
        evidence_ids.extend(source.source().related_source_record_ids().iter().cloned());
    }
    for affected in &request.affected_dependencies {
        let source = row(rows, &affected.record_id)?;
        require(!affected.reason.trim().is_empty(), "affected dependency requires a review")?;
        require(
            !request.retained_artifacts.iter().any(|item| item.record_id == affected.record_id),
            "an affected artifact cannot also be retained",
        )?;
        require(
            request.target == 2 || source.source().stage().number() >= request.target,
            "return to the earliest affected stage before using its dependents",
        )?;
        evidence_ids.push(affected.record_id.clone());
    }
    let required = prerequisites(request.target);
    require(
        required.iter().all(|s| selected.contains(s)),
        "destination lacks explicitly retained prerequisite artifacts",
    )?;
    if request.target == 7 {
        require(
            selected.contains(&6) || !request.findings.is_empty(),
            "correction requires an accepted review or exact late findings",
        )?;
    }
    if let Some(review) = &request.current_assignment_review {
        evidence_ids.push(review.record_id.clone());
    }
    let evidence_set = evidence_ids.iter().map(String::as_str).collect::<BTreeSet<_>>();
    let evidence = rows
        .iter()
        .filter(|r| evidence_set.contains(r.source().record_id()))
        .map(SourceRef::of)
        .collect::<Vec<_>>();
    for id in evidence_ids {
        row(rows, &id)?;
    }
    let report_basis = request
        .retained_artifacts
        .iter()
        .filter_map(|item| row(rows, &item.record_id).ok())
        .find(|r| r.source().stage() == CanonicalStage::Verification)
        .map(SourceRef::of);
    let from = state.attempt().ok_or("transition has no source attempt")?;
    let verification_revision = request.verification_revision.as_ref().map(|r| revision::build(rows, r)).transpose()?;
    let data = Transition {
        schema: if verification_revision.is_some() { REVISION_SCHEMA } else { SCHEMA }.into(),
        cycle: approval.source().cycle_id().into(),
        from_stage: from.stage().number(),
        from_attempt: from.sequence().get(),
        next_attempt: next_state
            .attempt()
            .ok_or("target attempt absent")?
            .sequence()
            .get(),
        head: SourceRef::of(rows.last().ok_or("transition prefix absent")?),
        actor: SourceRef::of(latest_root(rows).ok_or("transition root absent")?),
        approval: SourceRef::of(approval),
        plan: SourceRef::of(plan),
        request,
        evidence,
        inherited_restrictions: rows
            .iter()
            .filter(|r| super::delegated_restriction_service::is_record(r))
            .map(SourceRef::of)
            .collect(),
        report_basis,
        superseded_close: rows
            .iter()
            .filter(|r| r.source().kind() == CanonicalSourceKind::ReportClose)
            .map(SourceRef::of)
            .collect(),
        verification_revision,
    };
    require(
        !rows.iter().any(|r| {
            matches!(r.action(), Some(PersistedCycleAction::Judgment(a))
        if a.kind().is_termination())
        }),
        "a user or failure close cannot be reopened",
    )?;
    Ok(data)
}

fn view(
    rows: &[StoredCanonicalSource],
    state: CycleState,
) -> Result<Option<DurableDelegatedLifecycleView>> {
    if matches!(state.view(), CycleStateView::Active(a) if (4..=9).contains(&a.stage().number())) {
        DelegatedLifecycleService::project_snapshot(rows, state)
            .map(Some)
            .map_err(|e| e.to_string())
    } else {
        Ok(None)
    }
}

/// Checks the payload/action agreement without consulting IO or reinterpreting old rows.
pub fn validate_source(
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    action: &ody_domain::canonical_evidence::PersistedJudgmentAction,
) -> Result<()> {
    let data = decode(source)?;
    let attempt = state.attempt().ok_or("transition source is terminal")?;
    validate_transition_source(&data, source, action, attempt.stage(), attempt.sequence().get())
}

fn validate_transition_source(
    data: &Transition, source: &CanonicalSourceEnvelope,
    action: &ody_domain::canonical_evidence::PersistedJudgmentAction,
    from: CanonicalStage, attempt: u64,
) -> Result<()> {
    require(
        source.stage() == from
            && source.role() == CanonicalRole::Orchestra
            && source.kind() == CanonicalSourceKind::OrchestraJudgment
            && source.cycle_id() == data.cycle
            && data.from_stage == from.number()
            && data.from_attempt == attempt
            && Some(data.next_attempt) == data.from_attempt.checked_add(1)
            && action.kind() == JudgmentKind::StageTransitionReviewed
            && action.next() == NextDecision::Enter(stage(data.request.target)?)
            && action.rationale() == data.request.reason
            && source.related_source_record_ids() == refs(data),
        "transition payload, source and action differ",
    )
}

fn validate(
    record: &StoredCanonicalSource,
    rows: &[StoredCanonicalSource],
    state: CycleState,
    view: Option<&DurableDelegatedLifecycleView>,
) -> Result<()> {
    let data = decode(record.source())?;
    let Some(PersistedCycleAction::Judgment(action)) = record.action() else {
        return Err("transition has no judgment".into());
    };
    let attempt = state.attempt().ok_or("transition source is terminal")?;
    validate_transition_source(&data, record.source(), action, attempt.stage(), attempt.sequence().get())?;
    require(
        data == build(rows, state, data.request.clone(), view, action.replay_transition(state).map_err(|e| e.to_string())?.next_state())?,
        "transition references, selection or inherited restrictions changed",
    )?;
    require(record.source().runtime() == &author(rows)?, "transition actor is not the current root")
}

/// Revalidates the same contract for persisted records.
pub fn validate_record(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> Result<()> {
    let state = replay_ordered_records(prior).map_err(|e| e.to_string())?;
    let view = view(prior, state)?;
    validate(record, prior, state, view.as_ref())
}

pub(crate) fn validate_record_from_prefix(
    record: &StoredCanonicalSource,
    prefix: &ValidatedDelegatedPrefix<'_>,
    state: CycleState,
) -> Result<()> {
    let view = if matches!(state.view(), CycleStateView::Active(a) if (4..=9).contains(&a.stage().number()))
    {
        Some(prefix.view().map_err(|e| e.to_string())?)
    } else {
        None
    };
    validate(record, prefix.records(), state, view.as_ref())
}

/// Prepares and atomically appends an evidence-bound transition under the adapter's control lock.
pub fn append(
    service: &CanonicalEvidenceService,
    rows: &[StoredCanonicalSource],
    state: CycleState,
    expected_head_id: &str,
    expected_root_id: &str,
    record_id: &str,
    request_json: &[u8],
    at: &str,
) -> Result<String> {
    let request: Request = serde_json::from_slice(request_json).map_err(|e| e.to_string())?;
    require(
        rows.last().is_some_and(|r| r.source().record_id() == expected_head_id)
            && latest_root(rows).is_some_and(|r| r.source().record_id() == expected_root_id),
        "transition head or current root changed; refresh the preparation",
    )?;
    let view = view(rows, state)?;
    let next_state = state.apply_judgment(JudgmentKind::StageTransitionReviewed,
        &request.reason, NextDecision::Enter(stage(request.target)?)).map_err(|e| e.to_string())?.next_state();
    let data = build(rows, state, request, view.as_ref(), next_state)?;
    let payload = serde_json::to_vec(&data).map_err(|e| e.to_string())?;
    let id = record_id.to_owned();
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.clone(),
            cycle_id: data.cycle.clone(),
            source_ref: format!("reviewed-transition:{id}"),
            stage: state.attempt().ok_or("source attempt absent")?.stage(),
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::OrchestraJudgment,
            captured_at: at.into(),
            runtime: author(rows)?,
            related_source_record_ids: refs(&data),
        },
        payload,
    )
    .map_err(|e| e.to_string())?;
    let target = stage(data.request.target)?;
    let transition = state
        .apply_judgment(
            JudgmentKind::StageTransitionReviewed,
            &data.request.reason,
            NextDecision::Enter(target),
        )
        .map_err(|e| e.to_string())?;
    let candidate = StoredCanonicalSource::new(
        NonZeroU64::new(data.head.order.checked_add(1).ok_or("source order overflow")?).unwrap(),
        source.clone(),
        CycleStateFingerprint::of(state),
        CycleStateFingerprint::of(transition.next_state()),
        Some(PersistedCycleAction::from_transition(&transition)),
    );
    validate(&candidate, rows, state, view.as_ref())?;
    service
        .append_stage_transition(state, data.head.order, source, data.request.reason, target)
        .map_err(|e| e.to_string())?;
    Ok(id)
}

/// Read-only preparation: references and missing semantic reviews, never execution authority.
pub fn describe(rows: &[StoredCanonicalSource], state: CycleState) -> Result<Value> {
    let current_view = view(rows, state)?;
    let settled = matches!(
        current_view,
        None | Some(DurableDelegatedLifecycleView::AwaitingInjection(_))
            | Some(DurableDelegatedLifecycleView::DispatchReserved(_))
            | Some(DurableDelegatedLifecycleView::ResultReceivedUnjudged(_))
    );
    let candidates = [2, 4, 5, 6, 7, 8, 9]
        .into_iter()
        .filter(|number| {
            settled && !rows.iter().any(super::partial_report::is_record)
                && state
                    .apply_judgment(
                        JudgmentKind::StageTransitionReviewed,
                        "prepare",
                        NextDecision::Enter(stage(*number).unwrap()),
                    )
                    .is_ok()
        })
        .collect::<Vec<_>>();
    let approval =
        rows.iter().rev().find(|r| r.source().kind() == CanonicalSourceKind::UserApproval);
    let latest_returns = latest_return_orders(rows);
    let available = rows
        .iter()
        .filter(|row| {
            accepted(row)
                && approval.is_some_and(|approval| row.order() > approval.order())
                && latest_returns
                    .get(&row.source().stage().number())
                    .is_none_or(|order| *order < row.order())
        })
        .collect::<Vec<_>>();
    Ok(json!({
        "schema": SCHEMA, "head": rows.last().map(SourceRef::of),
        "root": latest_root(rows).map(SourceRef::of), "targets": candidates,
        "target_requirements": candidates.iter().map(|target| json!({"target":target,
            "required_retained_stages":prerequisites(*target),
            "missing_accepted_stages":prerequisites(*target).iter().filter(|stage|
                !available.iter().any(|r| r.source().stage().number() == **stage)).collect::<Vec<_>>(),
            "requires_review_or_late_findings":*target == 7,
            "requires_new_plan_and_approval":*target == 2,
        })).collect::<Vec<_>>(),
        "authority_note":"Structural destinations are forward or same-stage only. They still require actual approval, dependency and current-return review; preparation grants no execution authority. Earlier-stage work and changed goals must be reported as unperformed; a new cycle requires the user's real Start.",
        "current_assignment_settled": settled,
        "current_return": match &current_view {
            Some(DurableDelegatedLifecycleView::ResultReceivedUnjudged(result)) => Some(result.return_record_id()),
            _ => None,
        },
        "accepted_artifacts": available.into_iter().map(SourceRef::of).collect::<Vec<_>>(),
        "required_reviews": ["basis", "current_assignment_review", "retained_artifacts",
            "affected_dependencies", "remaining_work"],
        "verification_revision": {"transition_schema":REVISION_SCHEMA,
            "request_schema":super::selective_verification::managed::REVISION_REQUEST_SCHEMA,
            "current": if approval.is_some() { revision::latest_revision(rows)?.map(|(reference, revision)|
                json!({"reference":reference,"definition":revision.definition,"coverage":revision::coverage(&revision)})) } else {None},
            "request_fields":["definition","changes:[{check_id,reason}]","exclusions:[{check_id,selector,user_input_record_id,reason,limitation}]","scope_reason"],
            "note":"A reviewed same-stage target 8 scoped-work/preparation transition may store a narrow definition revision without changing goals or acceptance. Product/fixture edits and earlier-stage preparation are unperformed work for reporting. The fresh Stage 8 uses v3 with definition_revision set to the stored transition. Whole exclusions remain UNRUN; no earlier-stage transition or automatic new cycle is authorized."},
        "request_shape": {"target": candidates.first().copied(), "change_kind": "scoped-work", "reason": "explicit current-role reason",
            "basis": ["actual input or return record_id"], "current_assignment_review": null, "retained_artifacts": [],
            "affected_dependencies": [], "remaining_work": [], "findings": []},
        "nested_field_examples": {
            "current_assignment_review": {"record_id":"actual current return record_id","reason":"what was reviewed"},
            "retained_artifacts":[{"record_id":"actual accepted judgment record_id","reason":"why it remains valid"}],
            "affected_dependencies":[{"record_id":"actual affected source record_id","reason":"what changed"}],
            "remaining_work":[{"stage":state.attempt().map(|a| a.stage().number()),"work":"remaining work in this role"}],
            "findings":[{"id":"stable finding id","detail":"actual issue within the destination role"}]
        },
    }))
}

/// Performs the append's complete semantic check before consuming protected admission.
pub fn preflight(rows: &[StoredCanonicalSource], state: CycleState, bytes: &[u8]) -> Result<()> {
    let request: Request = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let next_state = state.apply_judgment(JudgmentKind::StageTransitionReviewed,
        &request.reason, NextDecision::Enter(stage(request.target)?)).map_err(|e| e.to_string())?.next_state();
    let current = view(rows, state)?;
    build(rows, state, request, current.as_ref(), next_state).map(|_| ())
}

/// Returns the transition that activated the current attempt, through later control rows.
pub fn activation(
    rows: &[StoredCanonicalSource],
    state: CycleState,
) -> Result<Option<(&StoredCanonicalSource, Transition)>> {
    rows.iter()
        .rev()
        .find(|r| is_record(r) && r.after_state() == CycleStateFingerprint::of(state))
        .map(|row| decode(row.source()).map(|data| (row, data)))
        .transpose()
}

/// The real returned source explicitly reviewed by this transition.
pub fn reviews_return(record: &StoredCanonicalSource, id: &str) -> bool {
    is_record(record)
        && decode(record.source()).is_ok_and(|data| {
            data.request.current_assignment_review.is_some_and(|review| review.record_id == id)
        })
}

/// The catalog already has a replay-validated snapshot. Match the exact
/// reviewed return, not an incidental basis/retention link to another attempt.
pub fn reviews_verification_reentry(
    judgment: &StoredCanonicalSource, returned: &StoredCanonicalSource,
    canonical: &[StoredCanonicalSource],
) -> bool {
    let Some(PersistedCycleAction::Judgment(action)) = judgment.action() else { return false };
    if action.kind() != JudgmentKind::StageTransitionReviewed
        || action.expected_stage() != CanonicalStage::Verification
        || action.next() != NextDecision::Enter(CanonicalStage::Verification)
        || judgment.order() <= returned.order()
        || SourceRef::of(judgment).resolve(canonical).ok() != Some(judgment) {
        return false;
    }
    let Ok(data) = decode(judgment.source()) else { return false };
    validate_transition_source(&data, judgment.source(), action, action.expected_stage(),
        action.expected_attempt_sequence().get()).is_ok()
        && data.head.order.checked_add(1) == Some(judgment.order().get())
        && data.head.resolve(canonical).is_ok()
        && data.request.current_assignment_review.as_ref().is_some_and(|review|
            review.record_id == returned.source().record_id() && !review.reason.trim().is_empty())
        && data.evidence.contains(&SourceRef::of(returned))
}

/// Resolves the accepted verification or explicit partial-work basis of report activation.
pub fn report_verification_basis(rows: &[StoredCanonicalSource]) -> Result<&StoredCanonicalSource> {
    let activation = rows.iter().rev().find(|r| matches!(r.action(),
        Some(PersistedCycleAction::Judgment(action)) if action.next() == NextDecision::Enter(CanonicalStage::ReportClose)
            && matches!(action.kind(), JudgmentKind::AcceptedForReport | JudgmentKind::AcceptedIncompleteForReport | JudgmentKind::StageTransitionReviewed | JudgmentKind::PartialWorkForReport)))
        .ok_or("report has no activation judgment")?;
    if is_record(activation) {
        let data = decode(activation.source())?;
        data.report_basis.ok_or("report transition lacks its selected verification")?.resolve(rows)
    } else {
        Ok(activation)
    }
}

/// Start of the current close epoch, without discarding old close evidence.
pub fn report_epoch_start(rows: &[StoredCanonicalSource]) -> usize {
    rows.iter().rposition(is_record).map_or(0, |position| position + 1)
}

/// Freezes the report's current attempt and selected evidence separately from its Stage 8 cutoff.
pub fn report_reentry_binding(
    rows: &[StoredCanonicalSource],
    report_attempt: u64,
) -> Result<Value> {
    let transition =
        rows.iter().rev().find(|r| is_record(r)).ok_or("report reentry transition absent")?;
    let data = decode(transition.source())?;
    let basis = report_verification_basis(rows)?;
    let approval = newest(rows, CanonicalSourceKind::UserApproval)?;
    let mut stages = BTreeSet::new();
    let mut artifacts = rows
        .iter()
        .rev()
        .filter(|r| {
            r.order() > approval.order()
                && accepted(r)
                && stages.insert(r.source().stage().number())
        })
        .map(SourceRef::of)
        .collect::<Vec<_>>();
    artifacts.reverse();
    Ok(json!({"report_attempt": report_attempt, "transition": SourceRef::of(transition),
        "transition_review": data, "selected_verification": SourceRef::of(basis), "selected_artifacts": artifacts}))
}

fn full_instruction_context(data: &Transition) -> Result<String> {
    Ok(format!(
        "stage_transition_context={}",
        serde_json::to_string(data).map_err(|error| error.to_string())?
    ))
}

/// The validated Stage 8 work input carries the exact active definition.
/// Preserve all transition decisions, including the full definitions of checks
/// excluded from that input. Never project this view into the stored transition.
pub fn instruction_context(data: &Transition) -> Result<String> {
    let Some(revision) = data.verification_revision.as_ref().filter(|_| data.request.target == 8) else {
        return full_instruction_context(data);
    };
    let request = &data.request;
    let submitted = request.verification_revision.as_ref().ok_or("missing revision request")?;
    let active = revision.definition.checks.iter().map(|c| (&c.id, c)).collect::<BTreeMap<_, _>>();
    let mut inactive = Vec::new();
    for check in &revision.required {
        match active.get(&check.id) {
            Some(current) => require(*current == check, "required check differs from active definition")?,
            None => inactive.push(check),
        }
    }
    require(submitted.definition == revision.definition && submitted.changes == revision.changes
        && submitted.scope_reason == revision.scope_reason
        && submitted.exclusions.iter().eq(revision.exclusions.iter().map(|e| &e.request)),
        "revision request differs from the stored selection")?;
    let view = json!({
        "schema":"ody.stage8-transition-context.v1",
        "cycle":data.cycle, "from_stage":data.from_stage, "from_attempt":data.from_attempt,
        "next_attempt":data.next_attempt, "head":data.head, "actor":data.actor,
        "approval":data.approval, "plan":data.plan, "evidence":data.evidence,
        "inherited_restrictions":data.inherited_restrictions, "report_basis":data.report_basis,
        "superseded_close":data.superseded_close,
        "request":{
            "target":request.target, "change_kind":request.change_kind, "reason":request.reason,
            "basis":request.basis, "current_assignment_review":request.current_assignment_review,
            "retained_artifacts":request.retained_artifacts, "affected_dependencies":request.affected_dependencies,
            "remaining_work":request.remaining_work, "findings":request.findings,
        },
        "verification_revision":{
            "number":revision.number, "parent":revision.parent, "locked_by":revision.locked_by,
            "transition_id_field":"stage_work_input.managed.definition_revision",
            "active_definition_field":"stage_work_input.managed.definition",
            "required":revision.required.iter().map(|c| &c.id).collect::<Vec<_>>(),
            "inactive_definitions":inactive, "changes":revision.changes,
            "exclusions":revision.exclusions, "scope_reason":revision.scope_reason,
        }
    });
    Ok(format!("stage_transition_context={view}"))
}

/// Historical instructions included the exact unabridged transition. Only
/// reconstruct that large alternative when reading one of those instructions.
pub(super) fn has_instruction_context(data: &Transition, cautions: &str) -> Result<bool> {
    if cautions.contains(&instruction_context(data)?) {
        return Ok(true);
    }
    Ok(data.request.target == 8 && data.verification_revision.is_some()
        && cautions.contains(&full_instruction_context(data)?))
}
