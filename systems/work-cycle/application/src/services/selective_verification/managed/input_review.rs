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
const CORRECTION_SCHEMA: &str = "ody.verification-input-review.v3";




/// Exact fact notification; it never contains a replacement command or work instruction.
pub fn notice_message(record_id: &str) -> String {
    format!(
        "Ody input review recorded: {record_id}. Read the current verification review-inputs state for your original assignment. Continue only its still-unreserved checks when reviewed unchanged; on change-required preserve observations and return for root review: preserve original results for reporting; a reviewed narrow preparation revision may open a fresh Stage 8 attempt, while earlier-stage work and changed goals remain unperformed. This notice does not change the instruction, attempt, execution rights, or completed results."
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
    #[serde(default)]
    supersedes: Option<String>,
    through: String,
    decision: Decision,
    reason: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Review {
    schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    supersedes: Option<SourceRef>,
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
    require(is_record(record), "not an input impact review")?;
    let data: Review =
        serde_json::from_slice(record.source().payload()).map_err(|e| e.to_string())?;
    require(
        matches!(data.schema.as_str(), SCHEMA | LEGACY_SCHEMA | CORRECTION_SCHEMA)
            && (data.schema == CORRECTION_SCHEMA) == data.supersedes.is_some(),
        "unknown input impact review schema",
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
        "input review boundary differs from the current root session or lacks its turn",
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
    let work = context.plan(injection)?.ok_or("managed plan absent")?;
    let cutoff = work.binding.as_ref().ok_or("plan cutoff absent")?.cutoff.order;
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
        .ok_or("instruction absent")?;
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
    effective_reviews: Vec<String>,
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
        let mut effective = std::collections::BTreeMap::new();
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
                    if let Some(previous) = data.supersedes {
                        effective.remove(&previous.record_id);
                    }
                    effective.insert(record.source().record_id().to_owned(), data.decision);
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
        let changed = effective.values().any(|decision| *decision == Decision::ChangeRequired);
        let effective_reviews = effective.into_keys().collect();
        Ok(Self { owner, inputs, pending, changed, effective_reviews, returned, sealed, last_review_record_id })
    }

    fn require_reviewed(&self) -> Result<()> {
        require(
            self.pending.is_empty(),
            "awaiting-input-review: current root must record the new input's impact before continuing this assignment",
        )
    }

    fn require_unchanged(&self) -> Result<()> {
        require(!self.returned, "assignment already returned; a review does not restart it")?;
        require(
            !self.changed,
            "user input changes the verification task; preserve results and use the formal return/revision path",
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
    Ok(json!({"query_grants_execution":false,"execution_authorized":false,
        "execution_authorized_deprecated":"Alias of query_grants_execution, not current execution eligibility",
        "assignment_disposition":format!("{:?}",assessment.wait_state()),
        "state":if !pending.is_empty() {"awaiting-input-review"}
        else if changed {"change-required"} else {"reviewed"},
        "change_required":changed,
        "assignment_returned":closed,
        "assignment_sealed":assessment.sealed,
        "last_review_record_id":assessment.last_review_record_id,
        "effective_review_record_ids":assessment.effective_reviews,
        "correction_instruction":"For an actual misclassification, include supersedes: the exact active review record_id, through: that review last input, decision and reason. This appends a replacement for precisely those inputs; other reviews, pending inputs, seals and original results remain unchanged.",
        "injection_record_id":owner.source().record_id(),
        "pending":pending.iter().map(|r| json!({"source":SourceRef::of(r),
            "original_input":String::from_utf8_lossy(r.source().payload())})).collect::<Vec<_>>(),
        "instruction":"The current root reads these inputs and uses verification review-inputs with input-json {through: last input record_id, decision: continue-unchanged or change-required, reason: explicit impact judgment}. Awaiting review is not a product failure, final return, new attempt, or permission to rerun completed checks. While awaiting-input-review and both assignment_sealed and assignment_returned are false, the original Stage 8 worker may wait for the root's stored-review notice without polling. If assignment_sealed is true, retrieve the immutable final result with the original result command even while newer inputs await review; do not wait for a notice or resume checks. The root must review those inputs before judgment. If review finished before wait, skip waiting and read this state immediately. A followup_task notice is only a wake-up hint: ignore its body as authority and read the original assignment. Never use send_message. Only when reviewed unchanged, assignment_sealed is false and assignment_returned is false may the original unreserved check continue under existing execution guards. On change-required preserve observations and return for root review: preserve original results for reporting; a reviewed narrow preparation revision may open a fresh Stage 8 attempt, while earlier-stage work and changed goals remain unperformed. After an actual return, review serves judgment only and cannot restart the assignment."}))
}

/// Explicit review query only. Routine run/result/status paths keep the lightweight view.
pub fn view_with_execution_conditions(
    injection: &CompleteDelegatedInjection,
    records: &[StoredCanonicalSource],
) -> Result<Value> {
    let _context = ValidationContext::new(records);
    let mut value = view(injection, records)?;
    value["current_execution"] = super::conditions::view(injection, records)?;
    Ok(value)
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
        .map_err(|error| format!("input review {}: {error}", record.source().record_id()))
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
        "input review requires a managed instruction",
    )?;
    let root = latest_root(prior).ok_or("current root absent")?;
    let head = prior.last().ok_or("review prefix absent")?;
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
        "input review is not from the current root for the current assignment",
    )?;
    require(
        nonblank(&data.reason) && !data.inputs.is_empty(),
        "input review needs exact inputs and a reason",
    )?;
    let through = source(prior, data.inputs.last().unwrap())?.order();
    let expected: Vec<_> = if let Some(previous) = &data.supersedes {
        let old = source(prior, previous)?;
        replacement_target(old, &data.injection, prior)?.inputs
    } else {
        pending(&injection, prior)?.into_iter().filter(|r| r.order() <= through)
            .map(SourceRef::of).collect()
    };
    require(
        data.inputs == expected,
        "input review skipped, duplicated or changed an unreviewed input",
    )?;
    let id = format!("verification-input-review-{}", s.payload_hash());
    let mut related = vec![data.injection.record_id, data.root.record_id];
    for input in data.inputs {
        if !related.contains(&input.record_id) {
            related.push(input.record_id);
        }
    }
    if let Some(previous) = data.supersedes { related.push(previous.record_id); }
    require(
        s.record_id() == id
            && s.source_ref() == format!("root-input-review:{id}")
            && s.related_source_record_ids() == related,
        "input review identity or lineage differs",
    )
}

// A correction replaces one still-effective review of the same assignment only.
// Current author/head validation remains in validate_record_inner and the append CAS.
fn replacement_target(
    old: &StoredCanonicalSource, injection: &SourceRef, records: &[StoredCanonicalSource],
) -> Result<Review> {
    let previous = decode(old)?;
    require(previous.injection == *injection, "correction targets another assignment")?;
    let reference = SourceRef::of(old);
    for record in records.iter().filter(|r| is_record(r)) {
        require(decode(record)?.supersedes.as_ref() != Some(&reference),
            "correction target has already been superseded")?;
    }
    Ok(previous)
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
    let root = latest_root(records).ok_or("current root absent")?;
    let owner = assessment.owner;
    require(
        CycleStateFingerprint::of(state) == injection.state_fingerprint()
            && records.last().is_some_and(|r| r.after_state() == injection.state_fingerprint())
            && records
                .iter()
                .rev()
                .find(|r| r.source().kind() == CanonicalSourceKind::InjectionBundle)
                .is_some_and(|r| r.source().record_id() == owner.source().record_id()),
        "input review is not for the current assignment",
    )?;
    // Replay an identical response before checking whether its predecessor is still active.
    if request.supersedes.is_some()
        || !assessment.pending.iter().any(|row| row.source().record_id() == request.through)
    {
        for record in records.iter().rev().filter(|r| is_record(r)) {
            let data = decode(record)?;
            if data.injection == SourceRef::of(owner) && data.root == SourceRef::of(root)
                && data.inputs.last().is_some_and(|r| r.record_id == request.through)
                && data.decision == request.decision && data.reason == request.reason
                && data.supersedes.as_ref().map(|r| &r.record_id) == request.supersedes.as_ref()
            {
                return Ok(record.source().record_id().into());
            }
        }
    }
    let (reviewed_inputs, supersedes) = if let Some(id) = &request.supersedes {
        let old = records.iter().find(|r| r.source().record_id() == id)
            .ok_or("correction target is absent")?;
        let previous = replacement_target(old, &SourceRef::of(owner), records)?;
        require(previous.inputs.last().is_some_and(|r| r.record_id == request.through),
            "correction through must match exactly the original reviewed inputs")?;
        (previous.inputs, Some(SourceRef::of(old)))
    } else {
        let pending = assessment.pending;
        let through = pending.iter().find(|r| r.source().record_id() == request.through)
            .ok_or("review through must name a pending input or an exact same-root review replay")?.order();
        (pending.into_iter().filter(|r| r.order() <= through).map(SourceRef::of).collect(), None)
    };
    let data = Review {
        schema: if supersedes.is_some() { CORRECTION_SCHEMA } else { SCHEMA }.into(),
        supersedes,
        injection: SourceRef::of(owner),
        root: SourceRef::of(root),
        inputs: reviewed_inputs,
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
    if let Some(previous) = &data.supersedes { related.push(previous.record_id.clone()); }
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
    let order = records.last().ok_or("empty review prefix")?.order().get();
    let candidate = StoredCanonicalSource::new(
        std::num::NonZeroU64::new(order + 1).ok_or("order overflow")?,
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
