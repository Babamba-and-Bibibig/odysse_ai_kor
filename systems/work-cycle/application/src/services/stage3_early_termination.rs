//! Exact Stage 3 correction closure. No approval, reporting or product authority is created.
use super::{
    canonical_evidence_service::{CanonicalEvidenceService, replay_ordered_records},
    control_boundary_service::{self, root_turn_recovery::latest_root},
    stage_transition::SourceRef,
};
use crate::ports::canonical_evidence_store::StoredCanonicalSource;
use ody_domain::{
    canonical_cycle::{CanonicalStage, CycleState, JudgmentKind, NextDecision, WaitReason},
    canonical_delegation::DelegatedPlanAuthority,
    canonical_evidence::{
        CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
        PersistedCycleAction, PersistedJudgmentAction, ProvenanceRef, RuntimeProvenance,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
type Result<T> = std::result::Result<T, String>;

/// Explicit root review of the actual correction; prepared references are checked at append.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Inspected physical head.
    pub head_record_id: String,
    /// Current formal root.
    pub root_record_id: String,
    /// Actual admitted correction, never a question/approval.
    pub correction_record_id: String,
    /// Original exact plan identity.
    pub plan_record_id: String,
    /// Original plan revision.
    pub plan_revision: String,
    /// Why this correction requires a new cycle.
    pub reason: String,
    /// Concrete changed work, also used verbatim for the copyable new Start request.
    pub changed_plan: String,
}
/// Durable terminal evidence, generated from exact sources rather than caller-supplied quotations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    schema: String,
    /// Original cycle and Stage 3 attempt.
    pub cycle: String,
    /// Original attempt sequence.
    pub attempt: u64,
    /// Exact inspected head.
    pub head: SourceRef,
    /// Exact current root.
    pub root: SourceRef,
    /// Original plan including revision and payload digest.
    pub plan: SourceRef,
    /// Actual correction raw source.
    pub correction: SourceRef,
    /// Validated explicit review.
    pub request: Request,
}
fn require(ok: bool, message: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(message.into()) }
}
/// Identifies only the typed terminal action.
pub fn is_record(row: &StoredCanonicalSource) -> bool {
    matches!(row.action(), Some(PersistedCycleAction::Judgment(a)) if a.kind() == JudgmentKind::PlanChangeTerminated)
}
/// Decodes the exact evidence version.
pub fn decode(source: &CanonicalSourceEnvelope) -> Result<Evidence> {
    let data: Evidence = serde_json::from_slice(source.payload()).map_err(|e| e.to_string())?;
    require(
        data.schema == "ody.stage3-early-termination.v1",
        "unsupported early termination evidence",
    )?;
    Ok(data)
}
fn author(rows: &[StoredCanonicalSource]) -> Result<RuntimeProvenance> {
    let root = latest_root(rows).ok_or("early termination requires current root")?;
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
/// Identifies the settled real correction that must use the new terminal path on new writes.
pub fn requires_early_termination(rows: &[StoredCanonicalSource]) -> bool {
    control_boundary_service::resolve_settled_control_suffix(rows).is_ok_and(|boundary| {
        let row = boundary.semantic_subject();
        row.source().kind() == CanonicalSourceKind::UserBoundary
            && row.source().stage() == CanonicalStage::UserApproval
            && matches!(row.action(), Some(PersistedCycleAction::WaitResume(a)) if a.reason() == WaitReason::UserApproval)
    })
}
fn correction(rows: &[StoredCanonicalSource], state: CycleState) -> Result<&StoredCanonicalSource> {
    state.close_plan_change("inspect correction").map_err(|e| e.to_string())?;
    require(
        control_boundary_service::foundation_authority_is_exact(rows),
        "early termination requires exact foundation",
    )?;
    require(
        super::operational_failure_service::latest(rows).is_none()
            && control_boundary_service::pending_permission(rows)
                .map_err(|e| e.to_string())?
                .is_none(),
        "preserve the existing failure or permission boundary",
    )?;
    let boundary = control_boundary_service::resolve_settled_control_suffix(rows)
        .map_err(|e| e.to_string())?;
    let row = boundary.semantic_subject();
    require(
        row.source().kind() == CanonicalSourceKind::UserBoundary
            && row.source().role() == CanonicalRole::User
            && row.source().stage() == CanonicalStage::UserApproval
            && matches!(row.action(), Some(PersistedCycleAction::WaitResume(a)) if a.reason() == WaitReason::UserApproval),
        "early termination requires the actual Stage 3 plan correction",
    )?;
    Ok(row)
}
fn plan<'a>(
    rows: &'a [StoredCanonicalSource],
    correction: &StoredCanonicalSource,
) -> Result<&'a StoredCanonicalSource> {
    let id =
        correction.source().related_source_record_ids().get(1).ok_or("correction plan absent")?;
    rows.iter()
        .rev()
        .find(|r| r.source().kind() == CanonicalSourceKind::OrchestraPlan)
        .filter(|r| r.source().record_id() == id)
        .ok_or_else(|| "correction latest plan mismatch".into())
}
fn build(rows: &[StoredCanonicalSource], state: CycleState, request: Request) -> Result<Evidence> {
    let correction = correction(rows, state)?;
    let plan = plan(rows, correction)?;
    let original =
        DelegatedPlanAuthority::decode(plan.source().payload()).map_err(|e| e.to_string())?;
    let head = rows.last().ok_or("early termination head absent")?;
    let root = latest_root(rows).ok_or("early termination root absent")?;
    require(
        request.head_record_id == head.source().record_id()
            && request.root_record_id == root.source().record_id()
            && request.correction_record_id == correction.source().record_id()
            && request.plan_record_id == plan.source().record_id()
            && request.plan_revision == original.orchestra_plan_revision(),
        "early termination head/root/correction/plan mismatch",
    )?;
    require(
        !request.reason.trim().is_empty() && !request.changed_plan.trim().is_empty(),
        "reason and concrete changed plan are required",
    )?;
    Ok(Evidence {
        schema: "ody.stage3-early-termination.v1".into(),
        cycle: head.source().cycle_id().into(),
        attempt: state.attempt().unwrap().sequence().get(),
        head: SourceRef::of(head),
        root: SourceRef::of(root),
        plan: SourceRef::of(plan),
        correction: SourceRef::of(correction),
        request,
    })
}
fn refs(data: &Evidence) -> Vec<String> {
    let mut refs = Vec::new();
    for r in [&data.head, &data.root, &data.plan, &data.correction] {
        if !refs.contains(&r.record_id) {
            refs.push(r.record_id.clone());
        }
    }
    refs
}
/// Validates the typed action at the sealed commit boundary.
pub fn validate_source(
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    action: &PersistedJudgmentAction,
) -> Result<()> {
    let data = decode(source)?;
    state.close_plan_change(&data.request.reason).map_err(|e| e.to_string())?;
    require(
        source.kind() == CanonicalSourceKind::OrchestraJudgment
            && source.role() == CanonicalRole::Orchestra
            && source.stage() == CanonicalStage::UserApproval
            && source.cycle_id() == data.cycle
            && state.attempt().unwrap().sequence().get() == data.attempt
            && source.related_source_record_ids() == refs(&data)
            && action.kind() == JudgmentKind::PlanChangeTerminated
            && action.next() == NextDecision::EarlyTerminate
            && action.rationale() == data.request.reason,
        "early termination action/source mismatch",
    )
}
/// Revalidates exact stored sources without rewriting historical actions.
pub fn validate_record(row: &StoredCanonicalSource, prior: &[StoredCanonicalSource]) -> Result<()> {
    let state = replay_ordered_records(prior).map_err(|e| e.to_string())?;
    let Some(PersistedCycleAction::Judgment(action)) = row.action() else {
        return Err("early termination action absent".into());
    };
    validate_source(state, row.source(), action)?;
    let data = decode(row.source())?;
    require(
        data == build(prior, state, data.request.clone())?
            && row.source().runtime() == &author(prior)?,
        "early termination evidence or current root changed",
    )
}
/// Checks new input before protected execution begins.
pub fn preflight(rows: &[StoredCanonicalSource], state: CycleState, bytes: &[u8]) -> Result<()> {
    build(rows, state, serde_json::from_slice(bytes).map_err(|e| e.to_string())?).map(|_| ())
}
/// Atomically persists the distinct terminal state through the canonical store.
pub fn append(
    service: &CanonicalEvidenceService,
    rows: &[StoredCanonicalSource],
    state: CycleState,
    id: &str,
    bytes: &[u8],
    at: &str,
) -> Result<()> {
    let data = build(rows, state, serde_json::from_slice(bytes).map_err(|e| e.to_string())?)?;
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.into(),
            cycle_id: data.cycle.clone(),
            source_ref: format!("stage3-early-termination:{id}"),
            stage: CanonicalStage::UserApproval,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::OrchestraJudgment,
            captured_at: at.into(),
            runtime: author(rows)?,
            related_source_record_ids: refs(&data),
        },
        serde_json::to_vec(&data).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    service
        .append_plan_change_termination(state, data.head.order, source, data.request.reason)
        .map_err(|e| e.to_string())?;
    Ok(())
}
fn correction_text(source: &CanonicalSourceEnvelope) -> Result<String> {
    // The control service verifies the wait, plan and (for hook input) captured prompt links.
    // A direct two-link correction is already user text, even if it looks like JSON.
    if let [_, _] = source.related_source_record_ids() {
        return Ok(String::from_utf8_lossy(source.payload()).into_owned());
    }
    #[derive(Deserialize)]
    struct Submission {
        prompt: String,
    }
    serde_json::from_slice::<Submission>(source.payload())
        .map(|submission| submission.prompt)
        .map_err(|error| error.to_string())
}

/// Presents the original user text and exact review references, without authorizing execution.
pub fn describe(rows: &[StoredCanonicalSource], state: CycleState) -> Result<Value> {
    let c = correction(rows, state)?;
    let p = plan(rows, c)?;
    let original =
        DelegatedPlanAuthority::decode(p.source().payload()).map_err(|e| e.to_string())?;
    Ok(json!({"schema":"ody.stage3-early-termination.v1", "execution_authorized":false,
        "original_plan":original.orchestra_plan(), "actual_user_correction":correction_text(c.source())?,
        "request_shape": {"head_record_id":rows.last().map(|r|r.source().record_id()),
            "root_record_id":latest_root(rows).map(|r|r.source().record_id()), "correction_record_id":c.source().record_id(),
            "plan_record_id":p.source().record_id(), "plan_revision":original.orchestra_plan_revision(),
            "reason":"", "changed_plan":""}}))
}
/// Renders five required parts from canonical sources, with a truthful cleanup status.
pub fn briefing(
    rows: &[StoredCanonicalSource],
    row: &StoredCanonicalSource,
    cleanup: &str,
) -> Result<String> {
    render(rows, row, cleanup, correction_text)
}

/// Reproduce the exact pre-existing bytes hashed by history preparation, binding and recovery.
/// This includes the original transport payload and must never be displayed to a user.
pub fn history_binding_text(
    rows: &[StoredCanonicalSource],
    row: &StoredCanonicalSource,
    cleanup: &str,
) -> Result<String> {
    render(rows, row, cleanup, |source| {
        std::str::from_utf8(source.payload()).map(str::to_owned).map_err(|error| error.to_string())
    })
}

fn render(
    rows: &[StoredCanonicalSource],
    row: &StoredCanonicalSource,
    cleanup: &str,
    correction: fn(&CanonicalSourceEnvelope) -> Result<String>,
) -> Result<String> {
    let data = decode(row.source())?;
    let original = DelegatedPlanAuthority::decode(data.plan.resolve(rows)?.source().payload())
        .map_err(|e| e.to_string())?;
    let request = correction(data.correction.resolve(rows)?.source())?;
    Ok(format!(
        "1. 최초 계획\n{}\n\n2. 실제 사용자 변경 요청\n{}\n\n3. 변경 계획\n{}\n\n4. Stage3 조기 종료\n사유: {}\nDB 상태: EarlyTerminated (Stage3 시도 {}, 기록 {}, 시각 {}). {}\n\n5. 새 작업 시작\n다음 요청을 새 채팅 입력으로 직접 보내세요. 자동으로 시작하지 않습니다.\n\njob_cycle start) {}",
        original.orchestra_plan(),
        request,
        data.request.changed_plan,
        data.request.reason,
        data.attempt,
        row.source().record_id(),
        row.source().captured_at(),
        cleanup,
        data.request.changed_plan
    ))
}
