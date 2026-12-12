//! Binds an explicit root diagnosis to an adapter-observed Ody failure, never to error wording.
use super::{
    canonical_evidence_service::{CanonicalEvidenceService, replay_ordered_records},
    control_boundary_service::{exact_recovery_authority, root_turn_recovery::latest_root},
};
use crate::ports::canonical_evidence_store::StoredCanonicalSource;
use ody_domain::{
    canonical_close::{FailureDocumentOutcome, FailureTerminationEvidenceV2},
    canonical_cycle::CycleState,
    canonical_evidence::{
        CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
        CycleStateFingerprint, PersistedControlKind, PersistedCycleAction, ProvenanceRef,
        RuntimeProvenance, Sha256Digest,
    },
    raw_evidence::RawEvidenceRecord,
};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU64;
type Result<T> = std::result::Result<T, String>;
/// Kind emitted only by the Ody failure observation adapter.
pub const OBSERVATION_KIND: &str = "ody.operational-failure.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Immutable canonical evidence identity.
pub struct EvidenceRef {
    /// Exact source record identity.
    pub id: String,
    /// Original canonical order.
    pub order: u64,
    /// Exact envelope SHA-256.
    pub sha256: String,
}
impl EvidenceRef {
    /// Captures an exact source reference.
    pub fn of(row: &StoredCanonicalSource) -> Self {
        Self {
            id: row.source().record_id().into(),
            order: row.order().get(),
            sha256: row.source().envelope_hash().to_string(),
        }
    }
    fn resolve<'a>(&self, rows: &'a [StoredCanonicalSource]) -> Result<&'a StoredCanonicalSource> {
        rows.iter()
            .find(|r| EvidenceRef::of(r) == *self)
            .ok_or("failure evidence reference changed".into())
    }
}
/// Adapter-owned operation category; root classification is a separate submitted judgment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailurePoint {
    /// Protected canonical operation after execution began.
    ProtectedOperation,
    /// Actual Ody hook or Stop inspection failure.
    StopInspection,
    /// Product document closeout dependency failure.
    DocumentCloseout,
    /// Canonical failure close write or validation failed.
    CanonicalClose,
    /// Canonical close exists; History binding failed.
    TerminalHistory,
    /// Terminal History exists; association release failed.
    AssociationRelease,
    /// Already released cycle; pending user request delivery failed.
    PostReleaseDelivery,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
/// Storage or execution effect at the observed failure.
pub enum FailureEffect {
    /// Started effect whose final result is unknown.
    Unknown,
    /// Typed storage result proves no commit.
    ConfirmedNoCommit,
    /// The earlier canonical operation is already committed.
    Committed,
    /// Execution never began.
    NotStarted,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Typed observation produced at an actual Ody error boundary.
pub struct OperationalFailureObservationV1 {
    /// Versioned observation or review schema.
    pub schema: String,
    /// Original logical cycle.
    pub cycle_id: String,
    /// Formal root provenance at this decision boundary.
    pub root: EvidenceRef,
    /// Last validated canonical head.
    pub head: EvidenceRef,
    /// Original runtime session.
    pub session_id: String,
    /// Original runtime turn.
    pub turn_id: String,
    /// Original state fingerprint, including waiting reason.
    pub state_sha256: String,
    /// Original unfinished stage number.
    pub stage: u8,
    /// Original attempt sequence.
    pub attempt: u64,
    /// Adapter-owned failure location.
    pub point: FailurePoint,
    /// Failed or admitted Ody operation; never arbitrary execution authority.
    pub operation: String,
    /// Original call or Stop identity.
    pub event_ref: String,
    /// Observed error, with credentials removed by the adapter.
    pub error: String,
    /// Known or uncertain persistence effect.
    pub effect: FailureEffect,
}
impl OperationalFailureObservationV1 {
    /// Validates the immutable evidence shape and its original provenance.
    pub fn validate(&self, rows: &[StoredCanonicalSource]) -> Result<()> {
        self.validate_fields()?;
        self.head.resolve(rows)?;
        let prior = rows.get(..self.head.order as usize).ok_or("failure head past canonical records")?;
        self.root.resolve(prior)?;
        let state = replay_ordered_records(prior).map_err(|e| e.to_string())?;
        require(
            self.matches_tip(prior, state),
            "failure observation differs from its original root/state",
        )
    }

    /// For read-only advice at an already validated tip. Historical review
    /// still validates the original prefix independently via `validate`.
    pub fn matches_snapshot(
        &self,
        snapshot: &super::canonical_evidence_service::CanonicalCycleSnapshot,
    ) -> bool {
        self.validate_fields().is_ok() && self.matches_tip(snapshot.records(), snapshot.state())
    }

    fn validate_fields(&self) -> Result<()> {
        require(
            self.schema == OBSERVATION_KIND
                && text(&self.operation)
                && text(&self.event_ref)
                && text(&self.error)
                && text(&self.session_id)
                && text(&self.turn_id),
            "invalid failure observation",
        )
    }

    fn matches_tip(&self, rows: &[StoredCanonicalSource], state: CycleState) -> bool {
        rows.last().is_some_and(|head| {
            head.source().cycle_id() == self.cycle_id && EvidenceRef::of(head) == self.head
        }) && latest_root(rows).is_some_and(|root| {
            EvidenceRef::of(root) == self.root
                && root.source().runtime().runtime_session_ref().value() == Some(&self.session_id)
                && root.source().runtime().runtime_turn_ref().value() == Some(&self.turn_id)
        }) && self.state_sha256 == CycleStateFingerprint::of(state).digest().to_string()
            && state
                .attempt()
                .is_some_and(|a| a.stage().number() == self.stage && a.sequence().get() == self.attempt)
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
/// Root judgment of failure ownership and progress.
pub enum FailureClassification {
    /// Root has reviewed an actual Ody operational failure with no legal progress.
    OdyProgressImpossible,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
/// Explicit diagnosis submitted by the current root.
pub struct FailureReviewRequest {
    /// Stored raw observation identity.
    pub observation_id: String,
    /// Explicit root classification; never inferred from error text.
    pub classification: FailureClassification,
    /// Explicit root diagnosis of the unavailable Ody operation.
    pub reason: String,
    /// Work left incomplete by the failure.
    pub unfinished: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// State-neutral root review with frozen original observation.
pub struct OperationalFailureReviewV1 {
    /// Versioned observation or review schema.
    pub schema: String,
    /// Formal root provenance at this decision boundary.
    pub root: EvidenceRef,
    /// Last validated canonical head.
    pub head: EvidenceRef,
    /// Original state fingerprint, including waiting reason.
    pub state_sha256: String,
    /// Stored raw observation identity.
    pub observation_id: String,
    /// Digest of the exact adapter observation body.
    pub observation_sha256: String,
    /// Frozen original adapter observation for historical validation.
    pub observation: OperationalFailureObservationV1,
    /// Explicit root classification; never inferred from error text.
    pub classification: FailureClassification,
    /// Explicit root diagnosis of the unavailable Ody operation.
    pub reason: String,
    /// Work left incomplete by the failure.
    pub unfinished: String,
}
fn text(s: &str) -> bool {
    !s.trim().is_empty() && !s.contains('\0')
}
fn require(ok: bool, why: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(why.into()) }
}
/// Identifies the dedicated state-neutral failure review.
pub fn is_record(row: &StoredCanonicalSource) -> bool {
    matches!(row.action(), Some(PersistedCycleAction::Control(a)) if a.kind() == PersistedControlKind::OperationalFailureReview)
}
fn author(rows: &[StoredCanonicalSource]) -> Result<RuntimeProvenance> {
    let root = latest_root(rows).ok_or("failure review needs current root")?;
    let authority = exact_recovery_authority(rows).map_err(|e| e.to_string())?;
    Ok(RuntimeProvenance::new(
        root.source().runtime().runtime_session_ref().clone(),
        root.source().runtime().runtime_turn_ref().clone(),
        ProvenanceRef::known("root", authority.root_logical_agent_id())
            .map_err(|e| e.to_string())?,
        ProvenanceRef::Unavailable,
        ProvenanceRef::NotApplicable,
    ))
}
fn related(data: &OperationalFailureReviewV1) -> Vec<String> {
    let mut ids = vec![data.root.id.clone()];
    for id in [&data.head.id, &data.observation.root.id, &data.observation.head.id] {
        if !ids.contains(id) {
            ids.push(id.clone());
        }
    }
    ids
}
/// Validates a review against its immutable canonical prefix.
pub fn validate_record(row: &StoredCanonicalSource, prior: &[StoredCanonicalSource]) -> Result<()> {
    require(is_record(row), "not an operational failure review")?;
    let data: OperationalFailureReviewV1 =
        serde_json::from_slice(row.source().payload()).map_err(|e| e.to_string())?;
    let state = replay_ordered_records(prior).map_err(|e| e.to_string())?;
    data.observation.validate(prior)?;
    let raw = serde_json::to_vec(&data.observation).map_err(|e| e.to_string())?;
    require(
        data.schema == "ody.operational-failure-review.v1"
            && text(&data.reason)
            && text(&data.unfinished)
            && text(&data.observation_id)
            && Sha256Digest::of_payload(&raw).to_string() == data.observation_sha256
            && prior.last().is_some_and(|r| EvidenceRef::of(r) == data.head)
            && latest_root(prior).is_some_and(|r| EvidenceRef::of(r) == data.root)
            && data.state_sha256 == CycleStateFingerprint::of(state).digest().to_string()
            && data.observation.state_sha256 == data.state_sha256
            && row.source().cycle_id() == data.observation.cycle_id
            && row.source().runtime() == &author(prior)?
            && row.source().role() == CanonicalRole::Orchestra
            && row.source().kind() == CanonicalSourceKind::RuntimeBoundary
            && state.attempt().is_some_and(|a| a.stage() == row.source().stage())
            && state.close_operational_failure(&data.reason).is_ok()
            && row.before_state() == CycleStateFingerprint::of(state)
            && row.after_state() == row.before_state()
            && row.source().related_source_record_ids() == related(&data),
        "failure review changed authority or original observation",
    )
}
/// The raw adapter must return the exact stored observation; this service freezes it for replay.
pub fn append(
    service: &CanonicalEvidenceService,
    rows: &[StoredCanonicalSource],
    state: CycleState,
    expected_root_id: &str,
    request: FailureReviewRequest,
    raw: &RawEvidenceRecord,
    at: &str,
) -> Result<String> {
    require(
        raw.event_id == request.observation_id && raw.kind_raw == OBSERVATION_KIND,
        "failure review needs an adapter-recorded Ody observation",
    )?;
    let observation: OperationalFailureObservationV1 =
        serde_json::from_str(&raw.body).map_err(|e| e.to_string())?;
    require(
        serde_json::to_string(&observation).map_err(|e| e.to_string())? == raw.body
            && raw.cycle_id == observation.cycle_id,
        "failure raw observation differs",
    )?;
    let root = latest_root(rows).ok_or("current failure review root absent")?;
    require(root.source().record_id() == expected_root_id, "failure review root changed")?;
    // An exact resubmission returns its existing record without creating a second diagnosis.
    if let Some(old) = rows.iter().rev().find(|r| is_record(r)) {
        let data: OperationalFailureReviewV1 =
            serde_json::from_slice(old.source().payload()).map_err(|e| e.to_string())?;
        if data.root == EvidenceRef::of(root)
            && data.observation_id == request.observation_id
            && rows.last() == Some(old)
        {
            require(
                data.reason == request.reason
                    && data.unfinished == request.unfinished
                    && data.observation_sha256
                        == Sha256Digest::of_payload(raw.body.as_bytes()).to_string(),
                "failure review replay changed diagnosis",
            )?;
            return Ok(old.source().record_id().into());
        }
    }
    let data = OperationalFailureReviewV1 {
        schema: "ody.operational-failure-review.v1".into(),
        root: EvidenceRef::of(root),
        head: EvidenceRef::of(rows.last().ok_or("failure prefix absent")?),
        state_sha256: CycleStateFingerprint::of(state).digest().to_string(),
        observation_id: raw.event_id.clone(),
        observation_sha256: Sha256Digest::of_payload(raw.body.as_bytes()).to_string(),
        observation,
        classification: request.classification,
        reason: request.reason,
        unfinished: request.unfinished,
    };
    let payload = serde_json::to_vec(&data).map_err(|e| e.to_string())?;
    let id = format!("operational-failure-review-{}", Sha256Digest::of_payload(&payload));
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.clone(),
            cycle_id: raw.cycle_id.clone(),
            source_ref: format!("ody-failure-review:{id}"),
            stage: state.attempt().ok_or("no active failure attempt")?.stage(),
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::RuntimeBoundary,
            captured_at: at.into(),
            runtime: author(rows)?,
            related_source_record_ids: related(&data),
        },
        payload,
    )
    .map_err(|e| e.to_string())?;
    let projection = super::code_change_evidence::projection(source.payload());
    let candidate = StoredCanonicalSource::new(
        NonZeroU64::new(rows.len() as u64 + 1).unwrap(),
        source.clone(),
        CycleStateFingerprint::of(state),
        CycleStateFingerprint::of(state),
        Some(
            PersistedCycleAction::control(
                state,
                PersistedControlKind::OperationalFailureReview,
                projection.clone(),
            )
            .map_err(|e| e.to_string())?,
        ),
    );
    validate_record(&candidate, rows)?;
    service
        .append_control_action(
            state,
            rows.len() as u64,
            source,
            PersistedControlKind::OperationalFailureReview,
            projection,
        )
        .map_err(|e| e.to_string())?;
    Ok(id)
}
/// Any recorded review stops new work. A changed owner/head needs a fresh review before closing.
pub fn latest(rows: &[StoredCanonicalSource]) -> Option<&StoredCanonicalSource> {
    rows.iter().rev().find(|r| is_record(r))
}
/// Selects the current root review; rejects stale owner, head or state.
pub fn current(
    rows: &[StoredCanonicalSource],
    state: CycleState,
) -> Result<Option<(&StoredCanonicalSource, OperationalFailureReviewV1)>> {
    let Some(row) = latest(rows) else { return Ok(None) };
    let data: OperationalFailureReviewV1 =
        serde_json::from_slice(row.source().payload()).map_err(|e| e.to_string())?;
    require(review_is_current(rows, state, row, &data),
        "failure review became stale; current root must review latest evidence")?;
    Ok(Some((row, data)))
}
fn review_is_current(rows: &[StoredCanonicalSource], state: CycleState,
    row: &StoredCanonicalSource, data: &OperationalFailureReviewV1) -> bool {
    latest_root(rows).is_some_and(|r| EvidenceRef::of(r) == data.root)
        && data.state_sha256 == CycleStateFingerprint::of(state).digest().to_string()
        && rows.last().is_some_and(|head| head.source().record_id() == row.source().record_id())
}
/// Old reviews remain historical evidence; they cannot terminate a newer owner or state.
pub fn current_for_termination(rows: &[StoredCanonicalSource], state: CycleState)
    -> Result<Option<(&StoredCanonicalSource, OperationalFailureReviewV1)>> {
    let Some(row) = latest(rows) else { return Ok(None) };
    let data: OperationalFailureReviewV1 = serde_json::from_slice(row.source().payload())
        .map_err(|e| e.to_string())?;
    Ok(review_is_current(rows, state, row, &data).then_some((row, data)))
}
/// Binds a new close to the exact current review and execution facts.
pub fn validate_close(
    rows: &[StoredCanonicalSource],
    state: CycleState,
    evidence: &FailureTerminationEvidenceV2,
) -> Result<()> {
    let (review, data) =
        current(rows, state)?.ok_or("operational close lacks a current failure review")?;
    require(super::control_boundary_service::ControlBoundaryService::operational_failure_pending_boundary(rows, state)?.is_none(),
        "operational close cannot cancel actual execution or permission waiting")?;
    require(
        evidence.review_id == review.source().record_id()
            && evidence.review_sha256 == review.source().envelope_hash().to_string()
            && evidence.reason == data.reason
            && evidence.summary.contains(&data.unfinished),
        "failure close changed its review",
    )?;
    // External effects are frozen by the adapter; reject contradictory running/pending facts in the codec.
    for fact in &evidence.admissions {
        require(
            rows.iter().any(|r| {
                r.order().get() == fact.head_order
                    && r.source().envelope_hash().to_string() == fact.head_hash
            }),
            "failure admission has another canonical head",
        )?;
    }
    if let FailureDocumentOutcome::Unavailable { observation_id, .. } = &evidence.documents {
        require(text(observation_id), "document failure reference absent")?;
    }
    Ok(())
}
