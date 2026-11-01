//! Root interpretation of new user inputs, separate from the immutable verification plan.
//! This records a judgment, never infers meaning from prompt text or grants a new attempt.

use super::*;
use crate::services::{
    canonical_evidence_service::CanonicalEvidenceService,
    control_boundary_service::{exact_recovery_authority, root_turn_recovery::latest_root},
};
use ody_domain::canonical_cycle::CycleState;
use ody_domain::canonical_evidence::{
    CanonicalSourceEnvelope, CanonicalSourceInput, CycleStateFingerprint, PersistedControlKind,
    ProvenanceRef, RuntimeProvenance,
};

const LEGACY_SCHEMA: &str = "ody.verification-input-review.v1";
const SCHEMA: &str = "ody.verification-input-review.v2";




/// Exact fact notification; it never contains a replacement command or work instruction.
pub fn notice_message(record_id: &str) -> String {
    format!(
        "Ody 입력 검토가 기록되었습니다: {record_id}. 원래 배정의 현재 verification review-inputs 상태를 읽으세요. 변경 없음으로 검토된 경우에만 아직 예약되지 않은 검사를 계속하세요. change-required이면 관측을 보존하고 반환하여 루트가 좁은 범위의 정의 개정 또는 전체 재계획을 검토하게 하세요. 이 알림은 지시·시도·실행 권한·완료된 결과를 변경하지 않습니다."
    )
}

/// Readable-message lookup retained for historical formatting consumers/tests.
/// Host delivery authorization uses ready_notice, not plaintext equality.
pub fn notice_record<'a>(
    records: &'a [StoredCanonicalSource],
    message: &str,
) -> Option<&'a StoredCanonicalSource> {
    records.iter().rev().find(|r| is_record(r) && notice_message(r.source().record_id()) == message)
}

/// The message is tied to the original instruction, including on delayed Post observations.
pub fn notice_injection(record: &StoredCanonicalSource) -> Result<String> {
    Ok(decode(record)?.injection.record_id)
}

fn return_of(record: &StoredCanonicalSource, injection_record_id: &str) -> bool {
    followup::is_return(record)
        && record.source().related_source_record_ids().first().map(String::as_str)
            == Some(injection_record_id)
}

/// An original return closes this fact-notice route even while a formal followup is running.
/// A delayed Post still records delivery; it never starts another execution.
pub fn original_returned(injection_record_id: &str, records: &[StoredCanonicalSource]) -> bool {
    records.iter().any(|r| return_of(r, injection_record_id))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Decision {
    ContinueUnchanged,
    ChangeRequired,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    through: String,
    decision: Decision,
    reason: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Review {
    schema: String,
    injection: SourceRef,
    root: SourceRef,
    inputs: Vec<SourceRef>,
    decision: Decision,
    reason: String,
}

/// A separate typed control preserves every historical execution receipt and wire tag.
pub fn is_record(record: &StoredCanonicalSource) -> bool {
    matches!(record.action(), Some(PersistedCycleAction::Control(a))
        if a.kind() == PersistedControlKind::VerificationInputReview)
}

fn decode(record: &StoredCanonicalSource) -> Result<Review> {
    require(is_record(record), "입력 영향 검토가 아닙니다")?;
    let data: Review =
        serde_json::from_slice(record.source().payload()).map_err(|e| e.to_string())?;
    require(
        matches!(data.schema.as_str(), SCHEMA | LEGACY_SCHEMA),
        "알 수 없는 입력 영향 검토 스키마입니다",
    )?;
    Ok(data)
}

/// The boundary supplies the admitted turn, while authority supplies the author.
/// A user boundary remains the review's source, never its Orchestra identity.
fn author_runtime(
    root: &StoredCanonicalSource,
    records: &[StoredCanonicalSource],
) -> Result<RuntimeProvenance> {
    let authority = exact_recovery_authority(records).map_err(|error| error.to_string())?;
    let boundary = root.source().runtime();
    require(
        boundary.runtime_session_ref().value() == Some(authority.runtime_session_id())
            && boundary.runtime_turn_ref().value().is_some(),
        "입력 검토 경계가 현재 루트 세션과 다르거나 해당 턴이 없습니다",
    )?;
    Ok(RuntimeProvenance::new(
        boundary.runtime_session_ref().clone(),
        boundary.runtime_turn_ref().clone(),
        ProvenanceRef::known("root_logical_agent_id", authority.root_logical_agent_id())
            .map_err(|error| error.to_string())?,
        ProvenanceRef::Unavailable,
        ProvenanceRef::NotApplicable,
    ))
}

fn inputs<'a>(
    injection: &CompleteDelegatedInjection,
    context: &ValidationContext<'a>,
) -> Result<Vec<&'a StoredCanonicalSource>> {
    let work = context.plan(injection)?.ok_or("관리형 계획이 없습니다")?;
    let cutoff = work.binding.as_ref().ok_or("계획 기준점이 없습니다")?.cutoff.order;
    Ok(context.records()
        .iter()
        .filter(|r| {
            r.order().get() > cutoff && r.source().kind() == CanonicalSourceKind::UserBoundary
        })
        .collect())
}

fn owner<'a>(
    injection: &CompleteDelegatedInjection,
    context: &ValidationContext<'a>,
) -> Result<&'a StoredCanonicalSource> {
    if let Some(owner) = context.cached_instruction_owner(injection) {
        return Ok(owner);
    }
    let encoded = injection.encode();
    let owner = context.records()
        .iter()
        .rev()
        .find(|r| {
            r.source().kind() == CanonicalSourceKind::InjectionBundle
                && r.source().payload() == encoded
        })
        .ok_or("지시가 없습니다")?;
    // Cache only the actual stored instruction after the exact-byte ownership match.
    context.instruction(owner).map_err(|error| error.to_string())?;
    Ok(owner)
}

/// One immutable-prefix analysis shared by all facts in a view or start decision.
/// Exact SourceRefs remain authoritative; no hash-only or cross-snapshot cache is added.
struct Assessment<'a> {
    owner: &'a StoredCanonicalSource,
    inputs: Vec<&'a StoredCanonicalSource>,
    pending: Vec<&'a StoredCanonicalSource>,
    changed: bool,
    returned: bool,
    sealed: bool,
    last_review_record_id: Option<&'a str>,
}

impl<'a> Assessment<'a> {
    fn read(
        injection: &CompleteDelegatedInjection,
        records: &'a [StoredCanonicalSource],
    ) -> Result<Self> {
        let context = ValidationContext::new(records);
        let owner = owner(injection, &context)?;
        let owner_ref = SourceRef::of(owner);
        let inputs = inputs(injection, &context)?;
        let mut reviewed = Vec::new();
        let mut changed = false;
        let mut returned = false;
        let mut sealed = false;
        // The runner's stable key closes the whole attempt, including any same-attempt
        // instruction revision. An alternate owner cannot hide an existing result seal.
        let result_run = execution::run_id(injection, execution::RESULT_CHECK);
        let seal_id = format!("{result_run}:sealed");
        let mut last_review_record_id = None;
        for record in records {
            if is_record(record) {
                let data = decode(record)?;
                if data.injection == owner_ref {
                    reviewed.extend(data.inputs);
                    changed |= data.decision == Decision::ChangeRequired;
                    last_review_record_id = Some(record.source().record_id());
                }
            }
            returned |= return_of(record, owner.source().record_id());
            if record.source().record_id() == seal_id && execution::is_record(record) {
                let receipt = context.receipt(record)?;
                sealed = receipt.run_id == result_run && receipt.check_id == execution::RESULT_CHECK
                    && matches!(receipt.event, execution::Event::Sealed { .. });
            }
        }
        let pending =
            inputs.iter().copied().filter(|row| !reviewed.contains(&SourceRef::of(row))).collect();
        Ok(Self { owner, inputs, pending, changed, returned, sealed, last_review_record_id })
    }

    fn require_reviewed(&self) -> Result<()> {
        require(
            self.pending.is_empty(),
            "awaiting-input-review: 이 작업을 계속하기 전에 현재 루트가 새 입력의 영향을 기록해야 합니다",
        )
    }

    fn require_unchanged(&self) -> Result<()> {
        require(!self.returned, "작업이 이미 반환됐습니다; 검토는 작업을 재시작하지 않습니다")?;
        require(
            !self.changed,
            "사용자 입력으로 검증 과제가 바뀝니다; 결과를 보존하고 정식 반환·개정 경로를 사용하세요",
        )?;
        self.require_reviewed()
    }
}

fn pending<'a>(
    injection: &CompleteDelegatedInjection,
    records: &'a [StoredCanonicalSource],
) -> Result<Vec<&'a StoredCanonicalSource>> {
    Ok(Assessment::read(injection, records)?.pending)
}

/// Returns only the new exact input bodies that still require the root's interpretation.
pub fn view(
    injection: &CompleteDelegatedInjection,
    records: &[StoredCanonicalSource],
) -> Result<Value> {
    let assessment = Assessment::read(injection, records)?;
    let owner = assessment.owner;
    let pending = &assessment.pending;
    let changed = assessment.changed;
    let closed = assessment.returned;
    Ok(json!({"state":if !pending.is_empty() {"awaiting-input-review"}
        else if changed {"change-required"} else {"reviewed"},
        "change_required":changed,
        "assignment_returned":closed,
        "assignment_sealed":assessment.sealed,
        "last_review_record_id":assessment.last_review_record_id,
        "injection_record_id":owner.source().record_id(),
        "pending":pending.iter().map(|r| json!({"source":SourceRef::of(r),
            "original_input":String::from_utf8_lossy(r.source().payload())})).collect::<Vec<_>>(),
        "instruction":"현재 루트는 이 입력을 읽고 input-json {through: last input record_id, decision: continue-unchanged or change-required, reason: explicit impact judgment}로 verification review-inputs를 사용합니다. 검토 대기는 제품 실패·최종 반환·새 시도·완료된 검사 재실행 허가가 아닙니다. awaiting-input-review 상태이며 assignment_sealed와 assignment_returned가 모두 false일 때 원래 Stage 8 담당은 폴링 없이 루트의 저장된 검토 알림을 기다릴 수 있습니다. assignment_sealed가 true이면 새 입력이 검토 대기 중이어도 원래 result 명령으로 불변 최종 결과를 조회하세요. 알림을 기다리거나 검사를 재개하지 마세요. 루트는 판단 전에 해당 입력을 검토해야 합니다. 대기 전에 검토가 끝났다면 기다리지 말고 즉시 이 상태를 읽으세요. followup_task 알림은 깨우기 위한 힌트일 뿐입니다. 본문을 권한 근거로 삼지 말고 원래 배정을 읽으세요. send_message는 절대 사용하지 마세요. 변경 없음으로 검토되었고 assignment_sealed와 assignment_returned가 모두 false일 때만 기존 실행 보호 조건하에서 원래의 아직 예약되지 않은 검사를 계속할 수 있습니다. change-required이면 관측을 보존하고 반환하여 루트가 좁은 범위의 정의 개정 또는 전체 재계획을 검토하게 하세요. 실제 반환 뒤의 검토는 판단만을 위한 것이며 배정을 재시작할 수 없습니다."}))
}

/// Read-only disposition for the original worker's mailbox wait, never execution authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerWaitState {
    /// New inputs still need the current root's explicit impact judgment.
    AwaitingReview,
    /// The current review can be consumed immediately; do not wait for a duplicate notice.
    Reviewed,
    /// The root changed the task; preserve results for the existing revision path.
    ChangeRequired,
    /// The result was already sealed; waiting must not reopen execution.
    Sealed,
    /// The original assignment already returned, even if a followup now exists.
    Returned,
}

/// Projects one immutable prefix without returning user-input bodies or reading storage again.
pub fn worker_wait_state(
    injection: &CompleteDelegatedInjection,
    records: &[StoredCanonicalSource],
) -> Result<WorkerWaitState> {
    let a = Assessment::read(injection, records)?;
    Ok(a.wait_state())
}

impl Assessment<'_> {
    fn wait_state(&self) -> WorkerWaitState {
        if self.returned { WorkerWaitState::Returned }
        else if self.sealed { WorkerWaitState::Sealed }
        else if !self.pending.is_empty() { WorkerWaitState::AwaitingReview }
        else if self.changed { WorkerWaitState::ChangeRequired }
        else { WorkerWaitState::Reviewed }
    }
}

/// An immutable stored judgment is the notice authority; transport text is not.
/// An unfinished review, seal or original return cannot open this route.
pub fn ready_notice<'a>(
    injection: &CompleteDelegatedInjection,
    records: &'a [StoredCanonicalSource],
) -> Result<Option<&'a str>> {
    let a = Assessment::read(injection, records)?;
    Ok(matches!(a.wait_state(), WorkerWaitState::Reviewed | WorkerWaitState::ChangeRequired)
        .then_some(a.last_review_record_id).flatten())
}

/// No new execution may consume an unreviewed, changed, or already returned instruction.
pub fn require_unchanged(
    injection: &CompleteDelegatedInjection,
    records: &[StoredCanonicalSource],
) -> Result<()> {
    Assessment::read(injection, records)?.require_unchanged()
}

/// A changed task still preserves the actual old-task results for formal revision.
pub fn changed(
    injection: &CompleteDelegatedInjection,
    records: &[StoredCanonicalSource],
) -> Result<bool> {
    Ok(Assessment::read(injection, records)?.changed)
}

/// Sealing observations does not authorize another product execution.
pub fn require_reviewed(
    injection: &CompleteDelegatedInjection,
    records: &[StoredCanonicalSource],
) -> Result<()> {
    Assessment::read(injection, records)?.require_reviewed()
}

/// Extend the live projection only; the saved instruction and original review remain immutable.
pub(super) fn apply(
    injection: &CompleteDelegatedInjection,
    records: &[StoredCanonicalSource],
    work: &mut Work,
) -> Result<()> {
    let assessment = Assessment::read(injection, records)?;
    assessment.require_unchanged()?;
    let reviewed = assessment.inputs;
    for check in &mut work.checks {
        if let Action::Adopt { source } = &check.action {
            for row in &reviewed {
                if row.order().get() > source.order
                    && !check.reviewed_changes.iter().any(|id| id == row.source().record_id())
                {
                    check.reviewed_changes.push(row.source().record_id().into());
                }
            }
        }
    }
    Ok(())
}

/// Validate identity and interpretation coverage against its original canonical prefix.
pub fn validate_record(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> Result<()> {
    validate_record_inner(record, prior)
        .map_err(|error| format!("입력 검토 {}: {error}", record.source().record_id()))
}

fn validate_record_inner(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> Result<()> {
    let context = ValidationContext::new(prior);
    let data = decode(record)?;
    let owner = source(prior, &data.injection)?;
    let injection = context.instruction(owner).map_err(|e| e.to_string())?;
    require(
        is_managed(injection.stage_work_input())
            && owner.source().kind() == CanonicalSourceKind::InjectionBundle,
        "입력 검토에는 관리형 지시가 필요합니다",
    )?;
    let root = latest_root(prior).ok_or("현재 루트가 없습니다")?;
    let head = prior.last().ok_or("검토할 이전 기록이 없습니다")?;
    let s = record.source();
    // Keep historical v1 bytes readable under their original contract. Recovery still
    // requires exact root provenance, so a copied user identity gains no execution right.
    let author = if data.schema == LEGACY_SCHEMA {
        root.source().runtime().clone()
    } else {
        author_runtime(root, prior)?
    };
    require(
        data.root == SourceRef::of(root)
            && s.runtime() == &author
            && s.role() == CanonicalRole::Orchestra
            && s.kind() == CanonicalSourceKind::RuntimeBoundary
            && s.stage() == CanonicalStage::Verification
            && s.cycle_id() == injection.cycle_id()
            && record.before_state() == injection.state_fingerprint()
            && record.after_state() == record.before_state()
            && head.after_state() == record.before_state()
            && prior
                .iter()
                .rev()
                .find(|r| r.source().kind() == CanonicalSourceKind::InjectionBundle)
                .is_some_and(|r| r.source().record_id() == owner.source().record_id()),
        "현재 작업의 입력 검토가 현재 루트에서 제출되지 않았습니다",
    )?;
    require(
        nonblank(&data.reason) && !data.inputs.is_empty(),
        "입력 검토에는 정확한 입력들과 이유가 필요합니다",
    )?;
    let through = source(prior, data.inputs.last().unwrap())?.order();
    let expected: Vec<_> = pending(&injection, prior)?
        .into_iter()
        .filter(|r| r.order() <= through)
        .map(SourceRef::of)
        .collect();
    require(
        data.inputs == expected,
        "입력 검토에서 미검토 입력이 누락·중복·변경됐습니다",
    )?;
    let id = format!("verification-input-review-{}", s.payload_hash());
    let mut related = vec![data.injection.record_id, data.root.record_id];
    for input in data.inputs {
        if !related.contains(&input.record_id) {
            related.push(input.record_id);
        }
    }
    require(
        s.record_id() == id
            && s.source_ref() == format!("root-input-review:{id}")
            && s.related_source_record_ids() == related,
        "입력 검토의 식별 정보 또는 계보가 다릅니다",
    )
}

/// Writes a root judgment through the ordinary append/validation/CAS path.
pub fn append(
    service: &CanonicalEvidenceService,
    records: &[StoredCanonicalSource],
    state: CycleState,
    injection: &CompleteDelegatedInjection,
    request: &str,
    captured_at: &str,
) -> Result<String> {
    let request: Request = serde_json::from_str(request).map_err(|e| e.to_string())?;
    let context = ValidationContext::new(records);
    let assessment = Assessment::read(injection, records)?;
    let root = latest_root(records).ok_or("현재 루트가 없습니다")?;
    let owner = assessment.owner;
    require(
        CycleStateFingerprint::of(state) == injection.state_fingerprint()
            && records.last().is_some_and(|r| r.after_state() == injection.state_fingerprint())
            && records
                .iter()
                .rev()
                .find(|r| r.source().kind() == CanonicalSourceKind::InjectionBundle)
                .is_some_and(|r| r.source().record_id() == owner.source().record_id()),
        "현재 작업에 대한 입력 검토가 아닙니다",
    )?;
    let pending = assessment.pending;
    let through = if let Some(row) =
        pending.iter().find(|r| r.source().record_id() == request.through)
    {
        row.order()
    } else {
        // A lost response may replay the exact stored judgment, never rewrite it or
        // claim that later inputs have also been reviewed.
        for record in records.iter().rev().filter(|r| is_record(r)) {
            let data = decode(record)?;
            if data.injection == SourceRef::of(owner)
                && data.root == SourceRef::of(root)
                && data.inputs.last().is_some_and(|r| r.record_id == request.through)
                && data.decision == request.decision
                && data.reason == request.reason
            {
                return Ok(record.source().record_id().into());
            }
        }
        return Err(
            "검토의 through는 미검토 입력 또는 같은 루트의 정확한 검토 재전달을 가리켜야 합니다".into()
        );
    };
    let data = Review {
        schema: SCHEMA.into(),
        injection: SourceRef::of(owner),
        root: SourceRef::of(root),
        inputs: pending.into_iter().filter(|r| r.order() <= through).map(SourceRef::of).collect(),
        decision: request.decision,
        reason: request.reason,
    };
    let payload = serde_json::to_vec(&data).map_err(|e| e.to_string())?;
    let id = format!(
        "verification-input-review-{}",
        ody_domain::canonical_evidence::Sha256Digest::of_payload(&payload)
    );
    let mut related = vec![data.injection.record_id.clone(), data.root.record_id.clone()];
    for input in &data.inputs {
        if !related.contains(&input.record_id) {
            related.push(input.record_id.clone());
        }
    }
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.clone(),
            cycle_id: injection.cycle_id().into(),
            source_ref: format!("root-input-review:{id}"),
            stage: CanonicalStage::Verification,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::RuntimeBoundary,
            captured_at: captured_at.into(),
            runtime: author_runtime(root, records)?,
            related_source_record_ids: related,
        },
        payload,
    )
    .map_err(|e| e.to_string())?;
    let projection = crate::services::code_change_evidence::projection(source.payload());
    let order = records.last().ok_or("검토할 이전 기록이 비어 있습니다")?.order().get();
    let candidate = StoredCanonicalSource::new(
        std::num::NonZeroU64::new(order + 1).ok_or("순번이 범위를 초과했습니다")?,
        source.clone(),
        CycleStateFingerprint::of(state),
        CycleStateFingerprint::of(state),
        Some(
            PersistedCycleAction::control(
                state,
                PersistedControlKind::VerificationInputReview,
                projection.clone(),
            )
            .map_err(|e| e.to_string())?,
        ),
    );
    validate_record(&candidate, records)?;
    // A store read/write must never inherit success from this borrowed prefix.
    drop(context);
    service
        .append_control_action(
            state,
            order,
            source,
            PersistedControlKind::VerificationInputReview,
            projection,
        )
        .map_err(|e| e.to_string())?;
    Ok(id)
}
