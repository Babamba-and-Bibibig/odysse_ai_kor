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
        let index = usize::try_from(self.order.checked_sub(1).ok_or("올바르지 않은 원문 순번")?)
            .map_err(|_| "원문 순번 오버플로")?;
        rows.get(index)
            .filter(|r| Self::of(r) == *self)
            .ok_or_else(|| "전환 원문이 없거나 변경되었습니다".into())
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
        _ => Err("재진입 목적 단계는 Stage 2 또는 Stage 4부터 9까지여야 합니다".into()),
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
    require(matches!(data.schema.as_str(), SCHEMA | REVISION_SCHEMA), "알 수 없는 단계 전환 버전")?;
    let raw: Value = serde_json::from_slice(source.payload()).map_err(|e| e.to_string())?;
    require(if data.schema == SCHEMA {
        raw.get("verification_revision").is_none()
            && raw["request"].get("verification_revision").is_none()
    } else { data.verification_revision.is_some() && data.request.verification_revision.is_some() },
        "전환 버전과 검증 개정이 다릅니다")?;
    Ok(data)
}

fn row<'a>(rows: &'a [StoredCanonicalSource], id: &str) -> Result<&'a StoredCanonicalSource> {
    rows.iter().find(|r| r.source().record_id() == id).ok_or_else(|| format!("원문이 없습니다: {id}"))
}

fn newest(
    rows: &[StoredCanonicalSource],
    kind: CanonicalSourceKind,
) -> Result<&StoredCanonicalSource> {
    rows.iter().rev().find(|r| r.source().kind() == kind).ok_or_else(|| format!("{kind:?} 누락"))
}

fn accepted(row: &StoredCanonicalSource) -> bool {
    matches!(row.action(), Some(PersistedCycleAction::Judgment(a)) if matches!(a.kind(),
        JudgmentKind::AcceptedForCodegen | JudgmentKind::AcceptedForReview |
        JudgmentKind::AcceptedFixList | JudgmentKind::AcceptedForTest |
        JudgmentKind::AcceptedForReport))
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
    let root = latest_root(rows).ok_or("전환에는 현재 정식 루트가 필요합니다")?;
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
            "검토할 현재 반환이 없습니다",
        ),
        Some(DurableDelegatedLifecycleView::DispatchReserved(_)) => require(
            request.current_assignment_review.is_none(),
            "시작하지 않은 예약에는 반환이 없습니다",
        ),
        Some(DurableDelegatedLifecycleView::ResultReceivedUnjudged(result)) => require(
            request.current_assignment_review.as_ref().is_some_and(|review| {
                review.record_id == result.return_record_id() && !review.reason.trim().is_empty()
            }),
            "재진입 전에 정확한 현재 실제 반환을 검토하세요",
        ),
        _ => Err("현재 담당의 실행 또는 후속 작업이 아직 확정되지 않았습니다. 대기와 반환을 유지하세요"
            .into()),
    }
}

fn build(
    rows: &[StoredCanonicalSource],
    state: CycleState,
    request: Request,
    view: Option<&DurableDelegatedLifecycleView>,
) -> Result<Transition> {
    let target = stage(request.target)?;
    let transition = state
        .apply_judgment(
            JudgmentKind::StageTransitionReviewed,
            &request.reason,
            NextDecision::Enter(target),
        )
        .map_err(|e| e.to_string())?;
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
            "검증 입력이 바뀌면 새로 승인된 계획이 필요합니다",
        )?;
    }
    require(
        !request.basis.is_empty() && !request.remaining_work.is_empty(),
        "전환에는 실제 근거와 남은 작업이 필요합니다",
    )?;
    require(
        (request.target == 2) == (request.change_kind == ChangeKind::FullReplan),
        "전체 재계획은 Stage 2로 돌아가 새 승인을 받아야 합니다",
    )?;
    require(
        request.change_kind != ChangeKind::ReportCorrection || request.target == 9,
        "보고 정정은 Stage 9를 선택해야 합니다",
    )?;
    require(request.verification_revision.is_none()
        || (matches!(request.target, 7 | 8) && matches!(request.change_kind, ChangeKind::ScopedWork | ChangeKind::Preparation)),
        "좁은 범위의 정의 개정은 기존 승인 범위 안에서 Stage 7 준비 또는 새 Stage 8로 진입해야 합니다")?;
    require(
        request.remaining_work.iter().all(|work| {
            !work.work.trim().is_empty()
                && (4..=10).contains(&work.stage)
                && (request.target == 2 || work.stage >= request.target)
        }),
        "남은 작업은 필수 선행 단계를 건너뛰면 안 됩니다",
    )?;
    let mut finding_ids = BTreeSet::new();
    require(
        request.findings.iter().all(|f| {
            !f.id.trim().is_empty() && !f.detail.trim().is_empty() && finding_ids.insert(&f.id)
        }),
        "지적 식별자와 상세는 공백뿐이면 안 되며 서로 중복되지 않아야 합니다",
    )?;
    let approval = newest(rows, CanonicalSourceKind::UserApproval)?;
    let plan = newest(rows, CanonicalSourceKind::OrchestraPlan)?;
    require(plan.order() < approval.order(), "최신 계획에 사용자 승인이 없습니다")?;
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
            "전환 근거는 실제 입력·반환·검토·관측이어야 합니다",
        )?;
    }
    for review in &request.retained_artifacts {
        let source = row(rows, &review.record_id)?;
        require(
            accepted(source)
                && source.order() > approval.order()
                && !review.reason.trim().is_empty(),
            "보존할 산출물에는 이 승인하에서 채택된 결과가 필요합니다",
        )?;
        require(
            selected.insert(source.source().stage().number()),
            "단계마다 채택된 산출물을 하나만 선택하세요",
        )?;
        // A newer actual result cannot be hidden by selecting an old acceptance.
        require(
            latest_returns
                .get(&source.source().stage().number())
                .is_none_or(|order| *order < source.order()),
            "보존 대상으로 선택한 채택은 더 새로운 실제 반환으로 대체되었습니다",
        )?;
        evidence_ids.push(review.record_id.clone());
        evidence_ids.extend(source.source().related_source_record_ids().iter().cloned());
    }
    for affected in &request.affected_dependencies {
        let source = row(rows, &affected.record_id)?;
        require(!affected.reason.trim().is_empty(), "영향을 받은 의존성은 검토가 필요합니다")?;
        require(
            !request.retained_artifacts.iter().any(|item| item.record_id == affected.record_id),
            "영향을 받은 산출물을 동시에 보존 대상으로 삼을 수 없습니다",
        )?;
        require(
            request.target == 2 || source.source().stage().number() >= request.target,
            "의존 산출물을 사용하기 전에 영향을 받은 가장 이른 단계로 돌아가세요",
        )?;
        evidence_ids.push(affected.record_id.clone());
    }
    let required = prerequisites(request.target);
    require(
        required.iter().all(|s| selected.contains(s)),
        "목적 단계에 명시적으로 보존된 선행 필수 산출물이 없습니다",
    )?;
    if request.target == 7 {
        require(
            selected.contains(&6) || !request.findings.is_empty(),
            "정정에는 채택된 검토 또는 정확한 후발 지적이 필요합니다",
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
    let from = state.attempt().ok_or("전환에 출발 시도가 없습니다")?;
    let verification_revision = request.verification_revision.as_ref().map(|r| revision::build(rows, r)).transpose()?;
    let data = Transition {
        schema: if verification_revision.is_some() { REVISION_SCHEMA } else { SCHEMA }.into(),
        cycle: approval.source().cycle_id().into(),
        from_stage: from.stage().number(),
        from_attempt: from.sequence().get(),
        next_attempt: transition
            .next_state()
            .attempt()
            .ok_or("대상 시도가 없습니다")?
            .sequence()
            .get(),
        head: SourceRef::of(rows.last().ok_or("전환의 선행 기록이 없습니다")?),
        actor: SourceRef::of(latest_root(rows).ok_or("전환 루트가 없습니다")?),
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
        "사용자 종료 또는 실패 종료를 다시 열 수 없습니다",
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
    let attempt = state.attempt().ok_or("전환의 출발 상태가 종료 상태입니다")?;
    require(
        source.stage() == attempt.stage()
            && source.role() == CanonicalRole::Orchestra
            && source.kind() == CanonicalSourceKind::OrchestraJudgment
            && source.cycle_id() == data.cycle
            && data.from_stage == attempt.stage().number()
            && data.from_attempt == attempt.sequence().get()
            && Some(data.next_attempt) == data.from_attempt.checked_add(1)
            && action.kind() == JudgmentKind::StageTransitionReviewed
            && action.next() == NextDecision::Enter(stage(data.request.target)?)
            && action.rationale() == data.request.reason
            && source.related_source_record_ids() == refs(&data),
        "전환 본문·원문·동작이 서로 다릅니다",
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
        return Err("전환에 판단이 없습니다".into());
    };
    validate_source(state, record.source(), action)?;
    require(
        data == build(rows, state, data.request.clone(), view)?,
        "전환 참조·선택·상속된 제한이 변경되었습니다",
    )?;
    require(record.source().runtime() == &author(rows)?, "전환 행위자가 현재 루트가 아닙니다")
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
        "전환의 head 또는 현재 루트가 변경되었습니다. 준비를 갱신하세요",
    )?;
    let view = view(rows, state)?;
    let data = build(rows, state, request, view.as_ref())?;
    let payload = serde_json::to_vec(&data).map_err(|e| e.to_string())?;
    let id = record_id.to_owned();
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.clone(),
            cycle_id: data.cycle.clone(),
            source_ref: format!("reviewed-transition:{id}"),
            stage: state.attempt().ok_or("출발 시도가 없습니다")?.stage(),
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
        NonZeroU64::new(data.head.order.checked_add(1).ok_or("원문 순번 오버플로")?).unwrap(),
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
            settled
                && state
                    .apply_judgment(
                        JudgmentKind::StageTransitionReviewed,
                        "준비",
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
        "authority_note":"구조상 목적 단계로 이동하려면 범위·의존성·현재 반환을 명시적으로 검토해야 합니다. 이 준비는 실행 권한을 부여하지 않습니다.",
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
            "note":"좁은 범위의 정의 개정을 저장하려면 검토된 target 8 scoped-work/preparation 전환을 사용하고, 준비를 먼저 변경해야 하면 target 7을 사용하세요. 다음 Stage 8에는 definition_revision을 해당 전환 기록 ID로 설정한 새 v3 요청을 사용하세요. 전체 제외는 UNRUN으로 유지하세요. 새로운 목표·아키텍처·수용 조건에는 target 2/full-replan과 Stage 3 승인이 필요합니다."},
        "request_shape": {"target": 7, "change_kind": "scoped-work", "reason": "",
            "basis": [], "current_assignment_review": null, "retained_artifacts": [],
            "affected_dependencies": [], "remaining_work": [], "findings": []},
    }))
}

/// Performs the append's complete semantic check before consuming protected admission.
pub fn preflight(rows: &[StoredCanonicalSource], state: CycleState, bytes: &[u8]) -> Result<()> {
    let request = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let current = view(rows, state)?;
    build(rows, state, request, current.as_ref()).map(|_| ())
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

/// Resolves the accepted verification selected by the current report activation.
pub fn report_verification_basis(rows: &[StoredCanonicalSource]) -> Result<&StoredCanonicalSource> {
    let activation = rows.iter().rev().find(|r| matches!(r.action(),
        Some(PersistedCycleAction::Judgment(action)) if action.next() == NextDecision::Enter(CanonicalStage::ReportClose)
            && matches!(action.kind(), JudgmentKind::AcceptedForReport | JudgmentKind::StageTransitionReviewed)))
        .ok_or("보고에 활성화 판단이 없습니다")?;
    if is_record(activation) {
        let data = decode(activation.source())?;
        data.report_basis.ok_or("보고 전환에 선택된 검증이 없습니다")?.resolve(rows)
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
        rows.iter().rev().find(|r| is_record(r)).ok_or("보고 재진입 전환이 없습니다")?;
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

/// Exact context handed to a new worker, including retained original sources and withdrawals.
pub fn instruction_context(data: &Transition) -> Result<String> {
    Ok(format!(
        "stage_transition_context={}",
        serde_json::to_string(data).map_err(|error| error.to_string())?
    ))
}
