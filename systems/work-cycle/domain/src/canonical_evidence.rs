//! Provider-neutral exact-source evidence values for the canonical work cycle.
//!
//! This module owns exact-byte hashing, source provenance, source/projection type separation,
//! cycle-state fingerprints, and replayable state actions. It does not know about `SQLite`, Codex
//! payloads, filesystem paths, hooks, reports, or the preserved development-trace database.

use std::fmt;
use std::num::NonZeroU64;

use sha2::{Digest as _, Sha256};

use crate::canonical_control::{
    CompactCheckpoint, PermissionBoundary, PermissionDecision, RecoveryAuthority, ScopeImpact,
};
use crate::canonical_cycle::{
    CanonicalStage, CycleState, CycleStateView, JudgmentKind, NextDecision, StateTransition,
    TransitionError, WaitReason,
};
use crate::canonical_delegation::{
    DelegatedApprovalAuthority, DelegatedAttempt, DelegatedDispatchBoundary, EarlyStopBoundary,
    RuntimeStartBoundary,
};
use crate::canonical_recovery::PostJudgmentRecoveryEvidence;
use crate::canonical_recovery::delegation::DelegationRecoveryEvidence;

const ACTION_CODEC_MAGIC: &[u8; 4] = b"XCA1";
const SOURCE_HASH_DOMAIN: &[u8] = b"xavi:canonical-source-envelope:sha256:v1";
const PROJECTION_HASH_DOMAIN: &[u8] = b"xavi:canonical-projection:sha256:v1";
const STATE_HASH_DOMAIN: &[u8] = b"xavi:canonical-cycle-state:sha256:v1";

/// A fixed SHA-256 digest used by the v1 canonical-evidence contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// Computes SHA-256 over the exact payload bytes without text normalization.
    #[must_use]
    pub fn of_payload(payload: &[u8]) -> Self {
        Self(Sha256::digest(payload).into())
    }

    /// Restores a stored digest after validating its exact byte length.
    ///
    /// # Errors
    ///
    /// Returns an error unless `bytes` contains exactly 32 bytes.
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, EvidenceValidationError> {
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| EvidenceValidationError::InvalidDigestLength(bytes.len()))?;
        Ok(Self(bytes))
    }

    /// Returns the exact 32 digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Whether a runtime-provenance reference is known, unavailable, or inapplicable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ProvenanceRef {
    /// The runtime supplied the exact reference.
    Known(String),
    /// The reference applies, but the runtime did not supply a stable value.
    Unavailable,
    /// The reference does not apply to this source producer.
    NotApplicable,
}

impl ProvenanceRef {
    /// Creates a known reference without trimming or normalizing it.
    ///
    /// # Errors
    ///
    /// Returns an error for blank or NUL-containing values.
    pub fn known(
        field: &'static str,
        value: impl Into<String>,
    ) -> Result<Self, EvidenceValidationError> {
        let value = value.into();
        validate_identifier(field, &value)?;
        Ok(Self::Known(value))
    }

    /// Returns the known value, if the runtime supplied one.
    #[must_use]
    pub fn value(&self) -> Option<&str> {
        match self {
            Self::Known(value) => Some(value),
            Self::Unavailable | Self::NotApplicable => None,
        }
    }
}

/// Runtime and logical identity provenance retained with one exact source.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RuntimeProvenance {
    runtime_session_ref: ProvenanceRef,
    runtime_turn_ref: ProvenanceRef,
    logical_agent_id: ProvenanceRef,
    runtime_agent_id: ProvenanceRef,
    parent_logical_agent_id: ProvenanceRef,
}

impl RuntimeProvenance {
    /// Creates provenance without inventing missing runtime identities.
    #[must_use]
    pub const fn new(
        runtime_session_ref: ProvenanceRef,
        runtime_turn_ref: ProvenanceRef,
        logical_agent_id: ProvenanceRef,
        runtime_agent_id: ProvenanceRef,
        parent_logical_agent_id: ProvenanceRef,
    ) -> Self {
        Self {
            runtime_session_ref,
            runtime_turn_ref,
            logical_agent_id,
            runtime_agent_id,
            parent_logical_agent_id,
        }
    }

    /// Returns the runtime session reference status.
    #[must_use]
    pub const fn runtime_session_ref(&self) -> &ProvenanceRef {
        &self.runtime_session_ref
    }

    /// Returns the runtime turn reference status.
    #[must_use]
    pub const fn runtime_turn_ref(&self) -> &ProvenanceRef {
        &self.runtime_turn_ref
    }

    /// Returns the logical agent identity status.
    #[must_use]
    pub const fn logical_agent_id(&self) -> &ProvenanceRef {
        &self.logical_agent_id
    }

    /// Returns the actual runtime agent identity status.
    #[must_use]
    pub const fn runtime_agent_id(&self) -> &ProvenanceRef {
        &self.runtime_agent_id
    }

    /// Returns the logical parent identity status.
    #[must_use]
    pub const fn parent_logical_agent_id(&self) -> &ProvenanceRef {
        &self.parent_logical_agent_id
    }
}

/// Canonical responsibility that produced an exact source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanonicalRole {
    /// User-originated source.
    User,
    /// Root orchestra source or judgment.
    Orchestra,
    /// Stage 4 planning source.
    Planning,
    /// Stage 5 or Stage 7 code-generation source.
    Codegen,
    /// Stage 6 review source.
    Review,
    /// Stage 8 verification source.
    Test,
    /// Stage 9 report source.
    CycleReport,
}

/// Canonical semantic class of an exact source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanonicalSourceKind {
    /// User request, correction, approval, clarification, or interruption raw.
    UserBoundary,
    /// Orchestra overall plan and self-check.
    OrchestraPlan,
    /// User approval scope linked to a plan revision.
    UserApproval,
    /// Complete delegated-stage injection bundle.
    InjectionBundle,
    /// Actual runtime identity and injection binding result.
    RuntimeIdentityBinding,
    /// Exact delegated-agent return.
    AgentReturn,
    /// Orchestra judgment, rationale, and next decision.
    OrchestraJudgment,
    /// Exact provider-runtime control boundary without a stage transition or judgment claim.
    RuntimeBoundary,
    /// Stage 9 report build or close-operation result.
    ReportClose,
    /// Stage 10 final close judgment or summary source.
    FinalClose,
    /// Stage 10 read-only presentation of one trusted Stage 9 publication.
    ReportPresentation,
}

/// Input metadata for a new exact canonical source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalSourceInput {
    /// Stable per-cycle replay identity for this canonical record.
    pub record_id: String,
    /// Harness-internal cycle identity.
    pub cycle_id: String,
    /// Stable reference to the actual originating boundary or artifact.
    pub source_ref: String,
    /// Canonical stage linked to the source.
    pub stage: CanonicalStage,
    /// Responsibility that produced the source.
    pub role: CanonicalRole,
    /// Semantic source class.
    pub kind: CanonicalSourceKind,
    /// Exact source/provenance timestamp text supplied by the boundary.
    pub captured_at: String,
    /// Runtime and logical identity provenance.
    pub runtime: RuntimeProvenance,
    /// Earlier canonical source record IDs referenced by this source.
    pub related_source_record_ids: Vec<String>,
}

/// Validated exact canonical source envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalSourceEnvelope {
    input: CanonicalSourceInput,
    payload: Vec<u8>,
    payload_hash: Sha256Digest,
    envelope_hash: Sha256Digest,
}

impl CanonicalSourceEnvelope {
    /// Creates an exact source envelope and computes its v1 hashes.
    ///
    /// # Errors
    ///
    /// Returns an error for blank or NUL-containing identifiers, source references, timestamps, or
    /// related record IDs.
    pub fn new(
        input: CanonicalSourceInput,
        payload: impl Into<Vec<u8>>,
    ) -> Result<Self, EvidenceValidationError> {
        validate_source_input(&input)?;
        let payload = payload.into();
        let payload_hash = Sha256Digest::of_payload(&payload);
        let envelope_hash = hash_source_envelope(&input, payload_hash);
        Ok(Self { input, payload, payload_hash, envelope_hash })
    }

    /// Reconstructs a stored envelope and verifies both stored hashes.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid metadata or a payload/envelope hash mismatch.
    pub fn from_stored(
        input: CanonicalSourceInput,
        payload: Vec<u8>,
        stored_payload_hash: Sha256Digest,
        stored_envelope_hash: Sha256Digest,
    ) -> Result<Self, EvidenceValidationError> {
        let envelope = Self::new(input, payload)?;
        if envelope.payload_hash != stored_payload_hash {
            return Err(EvidenceValidationError::PayloadHashMismatch);
        }
        if envelope.envelope_hash != stored_envelope_hash {
            return Err(EvidenceValidationError::EnvelopeHashMismatch);
        }
        Ok(envelope)
    }

    /// Returns the stable per-cycle replay identity.
    #[must_use]
    pub fn record_id(&self) -> &str {
        &self.input.record_id
    }

    /// Returns the harness-internal cycle identity.
    #[must_use]
    pub fn cycle_id(&self) -> &str {
        &self.input.cycle_id
    }

    /// Returns the exact originating source reference.
    #[must_use]
    pub fn source_ref(&self) -> &str {
        &self.input.source_ref
    }

    /// Returns the linked canonical stage.
    #[must_use]
    pub const fn stage(&self) -> CanonicalStage {
        self.input.stage
    }

    /// Returns the source producer responsibility.
    #[must_use]
    pub const fn role(&self) -> CanonicalRole {
        self.input.role
    }

    /// Returns the exact source semantic class.
    #[must_use]
    pub const fn kind(&self) -> CanonicalSourceKind {
        self.input.kind
    }

    /// Returns the preserved timestamp text.
    #[must_use]
    pub fn captured_at(&self) -> &str {
        &self.input.captured_at
    }

    /// Returns the exact runtime/logical provenance.
    #[must_use]
    pub const fn runtime(&self) -> &RuntimeProvenance {
        &self.input.runtime
    }

    /// Returns linked earlier source record IDs in their supplied order.
    #[must_use]
    pub fn related_source_record_ids(&self) -> &[String] {
        &self.input.related_source_record_ids
    }

    /// Returns the exact opaque source bytes.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Returns SHA-256 of the exact payload bytes.
    #[must_use]
    pub const fn payload_hash(&self) -> Sha256Digest {
        self.payload_hash
    }

    /// Returns the domain-separated v1 hash of immutable envelope metadata and payload hash.
    #[must_use]
    pub const fn envelope_hash(&self) -> Sha256Digest {
        self.envelope_hash
    }

    /// Returns a cloneable validated metadata value for persistence adapters.
    #[must_use]
    pub fn input(&self) -> &CanonicalSourceInput {
        &self.input
    }
}

/// Non-source projection class kept separate from [`CanonicalSourceEnvelope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProjectionKind {
    /// General derived value.
    Derived,
    /// Summary projection.
    Summary,
    /// User-facing display projection.
    Display,
}

/// Validated derived projection that can never be passed to the exact-source writer type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedProjection {
    projection_id: String,
    cycle_id: String,
    kind: ProjectionKind,
    source_record_ids: Vec<String>,
    captured_at: String,
    payload: Vec<u8>,
    payload_hash: Sha256Digest,
    projection_hash: Sha256Digest,
}

impl DerivedProjection {
    /// Creates a projection linked to one or more existing exact source records.
    ///
    /// # Errors
    ///
    /// Returns an error for blank identifiers/timestamp or an empty source lineage.
    pub fn new(
        projection_id: impl Into<String>,
        cycle_id: impl Into<String>,
        kind: ProjectionKind,
        source_record_ids: Vec<String>,
        captured_at: impl Into<String>,
        payload: impl Into<Vec<u8>>,
    ) -> Result<Self, EvidenceValidationError> {
        let projection_id = projection_id.into();
        let cycle_id = cycle_id.into();
        let captured_at = captured_at.into();
        validate_identifier("projection_id", &projection_id)?;
        validate_identifier("cycle_id", &cycle_id)?;
        validate_identifier("captured_at", &captured_at)?;
        if source_record_ids.is_empty() {
            return Err(EvidenceValidationError::ProjectionSourceRequired);
        }
        for source_record_id in &source_record_ids {
            validate_identifier("source_record_id", source_record_id)?;
        }
        let payload = payload.into();
        let payload_hash = Sha256Digest::of_payload(&payload);
        let projection_hash = hash_projection(
            &projection_id,
            &cycle_id,
            kind,
            &source_record_ids,
            &captured_at,
            payload_hash,
        );
        Ok(Self {
            projection_id,
            cycle_id,
            kind,
            source_record_ids,
            captured_at,
            payload,
            payload_hash,
            projection_hash,
        })
    }

    /// Returns the projection identity.
    #[must_use]
    pub fn projection_id(&self) -> &str {
        &self.projection_id
    }

    /// Returns the linked cycle identity.
    #[must_use]
    pub fn cycle_id(&self) -> &str {
        &self.cycle_id
    }

    /// Returns the projection class.
    #[must_use]
    pub const fn kind(&self) -> ProjectionKind {
        self.kind
    }

    /// Returns the exact source-record lineage.
    #[must_use]
    pub fn source_record_ids(&self) -> &[String] {
        &self.source_record_ids
    }

    /// Returns the projection timestamp text.
    #[must_use]
    pub fn captured_at(&self) -> &str {
        &self.captured_at
    }

    /// Returns the projection bytes, which are not source bytes.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Returns SHA-256 of the projection payload.
    #[must_use]
    pub const fn payload_hash(&self) -> Sha256Digest {
        self.payload_hash
    }

    /// Returns the v1 projection hash including exact source lineage.
    #[must_use]
    pub const fn projection_hash(&self) -> Sha256Digest {
        self.projection_hash
    }
}

/// Stable v1 fingerprint of one sealed canonical cycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CycleStateFingerprint(Sha256Digest);

impl CycleStateFingerprint {
    /// Computes a domain-separated fingerprint without exposing state constructors.
    #[must_use]
    pub fn of(state: CycleState) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(STATE_HASH_DOMAIN);
        encode_state_view(&mut hasher, state.view());
        Self(Sha256Digest(hasher.finalize().into()))
    }

    /// Restores a stored fingerprint after validating its byte length.
    ///
    /// # Errors
    ///
    /// Returns an error unless `bytes` contains exactly 32 bytes.
    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, EvidenceValidationError> {
        Ok(Self(Sha256Digest::try_from_slice(bytes)?))
    }

    /// Returns the exact fingerprint digest.
    #[must_use]
    pub const fn digest(self) -> Sha256Digest {
        self.0
    }
}

/// Replayable state action persisted atomically with exact source evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersistedCycleAction {
    /// One validated orchestra judgment.
    Judgment(PersistedJudgmentAction),
    /// Satisfaction of one exact user wait.
    WaitResume(PersistedWaitResumeAction),
    /// A typed control projection that intentionally leaves the cycle state unchanged.
    Control(PersistedControlAction),
    /// One selected delegated Pre/Post projection that leaves cycle state unchanged.
    DelegatedDispatch(Box<PersistedDelegatedDispatchAction>),
    /// One actual delegated runtime Start projection that leaves cycle state unchanged.
    DelegatedRuntimeStart(Box<PersistedDelegatedRuntimeStartAction>),
    /// One delegated runtime Stop received before Post that leaves cycle state unchanged.
    DelegatedEarlyStop(Box<PersistedDelegatedEarlyStopAction>),
}

/// Provider-neutral control projections persisted beside, but never instead of, exact raw bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PersistedControlKind {
    /// Explicit root interpretation of new Stage 8 inputs (codec tag 16).
    VerificationInputReview,
    /// Host-proven continuation of the same root work chain; never a user approval (tag 15).
    RootTurnRecovery,
    /// Exact same-session user prompt that changes the current root turn without changing state.
    UserContinuation,
    /// Program-retained before/after code evidence; does not advance the cycle.
    CodeChangeEvidence,
    /// Program-observed Stage 8 execution, without a stage transition (codec tag 14).
    VerificationExecution,
    /// Original runtime return proof or explicit root recovery review (codec tag 11).
    RuntimeRecovery,
    /// Review of stored initial instruction material before launch (codec tag 10).
    InitialDispatchReview,
    /// Review and subsequent execution of the same delegated assignment (codec tag 9).
    DelegatedFollowup,
    /// Repository, session, and logical-root authority for the initial or blocked handoff epoch.
    CycleAuthority,
    /// Exact user interruption classified without copying its raw payload.
    Interruption,
    /// A real scope, security, or external-impact expansion is waiting for a user decision.
    PermissionRequest,
    /// The exact user permission decision for a linked expansion request.
    PermissionDecision,
    /// The durable authority checkpoint captured immediately before compaction.
    PreCompact,
    /// The continuity proof captured after recovery from compaction.
    PostCompact,
    /// State-neutral recovery after a delegated return and retry judgment are already durable.
    PostJudgmentRecovery,
    /// Actual spawn failure and bounded operational cleanup observations, without stage progress.
    DelegationRecovery,
}

impl PersistedCycleAction {
    /// Captures a validated judgment transition for durable replay.
    #[must_use]
    pub fn from_transition(transition: &StateTransition) -> Self {
        let judgment = transition.judgment();
        let attempt = judgment.attempt();
        Self::Judgment(PersistedJudgmentAction {
            expected_stage: attempt.stage(),
            expected_attempt_sequence: attempt.sequence(),
            kind: judgment.kind(),
            rationale: judgment.rationale().to_owned(),
            next: judgment.next(),
        })
    }

    /// Captures a clarification resume only from an exact clarification wait.
    ///
    /// # Errors
    ///
    /// Returns an error unless `state` is waiting for user clarification.
    pub fn clarification_wait_resume(state: CycleState) -> Result<Self, EvidenceValidationError> {
        let CycleStateView::Waiting { attempt, reason: WaitReason::UserClarification, .. } =
            state.view()
        else {
            return Err(EvidenceValidationError::InvalidWaitResumeClaim);
        };
        Ok(Self::WaitResume(PersistedWaitResumeAction {
            expected_stage: attempt.stage(),
            expected_attempt_sequence: attempt.sequence(),
            reason: WaitReason::UserClarification,
            authority_payload: None,
        }))
    }

    /// Captures an approval wait resume together with its typed authority projection.
    ///
    /// The exact user bytes remain in the source envelope. `authority_payload` is stored in the
    /// separate action column so raw source and derived approval authority cannot replace each
    /// other.
    ///
    /// # Errors
    ///
    /// Returns an error unless the state is waiting for user approval and the authority payload is
    /// nonempty.
    pub fn approval_wait_resume(
        state: CycleState,
        authority_payload: impl Into<Vec<u8>>,
    ) -> Result<Self, EvidenceValidationError> {
        let authority_payload = authority_payload.into();
        if DelegatedApprovalAuthority::decode(&authority_payload).is_err() {
            return Err(EvidenceValidationError::InvalidWaitResumeClaim);
        }
        let CycleStateView::Waiting { attempt, reason: WaitReason::UserApproval, .. } =
            state.view()
        else {
            return Err(EvidenceValidationError::InvalidWaitResumeClaim);
        };
        Ok(Self::WaitResume(PersistedWaitResumeAction {
            expected_stage: attempt.stage(),
            expected_attempt_sequence: attempt.sequence(),
            reason: WaitReason::UserApproval,
            authority_payload: Some(authority_payload),
        }))
    }

    /// Binds a typed control projection to the current exact stage attempt without changing state.
    ///
    /// Exact runtime or user bytes belong in the source envelope. The projection belongs in the
    /// separate action column so neither representation replaces the other.
    ///
    /// # Errors
    ///
    /// Returns an error for a terminal state or an empty projection payload.
    pub fn control(
        state: CycleState,
        kind: PersistedControlKind,
        projection_payload: impl Into<Vec<u8>>,
    ) -> Result<Self, EvidenceValidationError> {
        let projection_payload = projection_payload.into();
        let attempt = state.attempt().ok_or(EvidenceValidationError::InvalidControlAction)?;
        validate_control_projection(kind, &projection_payload)?;
        validate_control_state(state, kind)?;
        Ok(Self::Control(PersistedControlAction {
            expected_stage: attempt.stage(),
            expected_attempt_sequence: attempt.sequence(),
            kind,
            projection_payload,
        }))
    }

    /// Binds a typed delegated Pre/Post projection to the active Stage 4 through Stage 9 attempt.
    ///
    /// Exact provider bytes remain in the source envelope. This action stores only the
    /// provider-neutral fields needed to replay and correlate the selected dispatch boundary.
    ///
    /// # Errors
    ///
    /// Returns an error unless a delegated stage is currently active.
    pub fn delegated_dispatch(
        state: CycleState,
        boundary: DelegatedDispatchBoundary,
    ) -> Result<Self, EvidenceValidationError> {
        let attempt = DelegatedAttempt::from_active(state)
            .map_err(|_| EvidenceValidationError::InvalidDelegatedDispatchAction)?;
        Ok(Self::DelegatedDispatch(Box::new(PersistedDelegatedDispatchAction {
            expected_stage: attempt.stage(),
            expected_attempt_sequence: attempt.sequence(),
            boundary,
        })))
    }

    /// Binds one typed actual runtime Start projection to an active delegated attempt.
    ///
    /// Exact provider bytes remain in the source envelope. The projection is stored separately so
    /// an early Start can be correlated after the selected Post arrives.
    ///
    /// # Errors
    ///
    /// Returns an error unless a delegated stage is currently active.
    pub fn delegated_runtime_start(
        state: CycleState,
        boundary: RuntimeStartBoundary,
    ) -> Result<Self, EvidenceValidationError> {
        let attempt = DelegatedAttempt::from_active(state)
            .map_err(|_| EvidenceValidationError::InvalidDelegatedDispatchAction)?;
        Ok(Self::DelegatedRuntimeStart(Box::new(PersistedDelegatedRuntimeStartAction {
            expected_stage: attempt.stage(),
            expected_attempt_sequence: attempt.sequence(),
            boundary,
        })))
    }

    /// Binds one typed early runtime Stop projection to an active delegated attempt.
    ///
    /// Exact provider bytes remain in the source envelope. The projection is stored separately so
    /// a Stop that precedes the selected Post is not misrepresented as a runtime Start.
    ///
    /// # Errors
    ///
    /// Returns an error unless a delegated stage is currently active.
    pub fn delegated_early_stop(
        state: CycleState,
        boundary: EarlyStopBoundary,
    ) -> Result<Self, EvidenceValidationError> {
        let attempt = DelegatedAttempt::from_active(state)
            .map_err(|_| EvidenceValidationError::InvalidDelegatedDispatchAction)?;
        Ok(Self::DelegatedEarlyStop(Box::new(PersistedDelegatedEarlyStopAction {
            expected_stage: attempt.stage(),
            expected_attempt_sequence: attempt.sequence(),
            boundary,
        })))
    }

    /// Encodes this action with the explicit `XCA1` codec for adapter storage.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(ACTION_CODEC_MAGIC);
        match self {
            Self::Judgment(action) => {
                output.push(1);
                encode_expected_attempt(
                    &mut output,
                    action.expected_stage,
                    action.expected_attempt_sequence,
                );
                output.push(judgment_kind_code(action.kind));
                encode_bytes(&mut output, action.rationale.as_bytes());
                encode_next_decision(&mut output, action.next);
            }
            Self::WaitResume(action) => {
                output.push(2);
                encode_expected_attempt(
                    &mut output,
                    action.expected_stage,
                    action.expected_attempt_sequence,
                );
                output.push(wait_reason_code(action.reason));
                output.push(u8::from(action.authority_payload.is_some()));
                if let Some(authority_payload) = &action.authority_payload {
                    encode_bytes(&mut output, authority_payload);
                }
            }
            Self::Control(action) => {
                output.push(3);
                encode_expected_attempt(
                    &mut output,
                    action.expected_stage,
                    action.expected_attempt_sequence,
                );
                output.push(control_kind_code(action.kind));
                encode_bytes(&mut output, &action.projection_payload);
            }
            Self::DelegatedDispatch(action) => {
                output.push(4);
                encode_expected_attempt(
                    &mut output,
                    action.expected_stage,
                    action.expected_attempt_sequence,
                );
                encode_bytes(&mut output, &action.boundary.encode());
            }
            Self::DelegatedRuntimeStart(action) => {
                output.push(5);
                encode_expected_attempt(
                    &mut output,
                    action.expected_stage,
                    action.expected_attempt_sequence,
                );
                encode_bytes(&mut output, &action.boundary.encode());
            }
            Self::DelegatedEarlyStop(action) => {
                output.push(6);
                encode_expected_attempt(
                    &mut output,
                    action.expected_stage,
                    action.expected_attempt_sequence,
                );
                encode_bytes(&mut output, &action.boundary.encode());
            }
        }
        output
    }

    /// Decodes and validates an action stored by the `XCA1` codec.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid version, tags, UTF-8, lengths, rationale, or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, EvidenceValidationError> {
        let mut reader = ActionReader::new(bytes);
        if reader.take(ACTION_CODEC_MAGIC.len())? != ACTION_CODEC_MAGIC {
            return Err(EvidenceValidationError::InvalidActionEncoding);
        }
        let action = match reader.read_u8()? {
            1 => {
                let (expected_stage, expected_attempt_sequence) =
                    decode_expected_attempt(&mut reader)?;
                let kind = decode_judgment_kind(reader.read_u8()?)?;
                let rationale = reader.read_string()?;
                if rationale.trim().is_empty() {
                    return Err(EvidenceValidationError::BlankField("rationale"));
                }
                let next = decode_next_decision(&mut reader)?;
                Self::Judgment(PersistedJudgmentAction {
                    expected_stage,
                    expected_attempt_sequence,
                    kind,
                    rationale,
                    next,
                })
            }
            2 => {
                let (expected_stage, expected_attempt_sequence) =
                    decode_expected_attempt(&mut reader)?;
                let reason = decode_wait_reason(reader.read_u8()?)?;
                let authority_payload = if reader.is_empty() {
                    // XCA1 originally ended immediately after `reason`. Keep those rows readable;
                    // new approval actions can only be encoded with nonempty authority bytes.
                    None
                } else {
                    match reader.read_u8()? {
                        0 if reason == WaitReason::UserClarification => None,
                        0 => return Err(EvidenceValidationError::InvalidWaitResumeClaim),
                        1 => {
                            let payload = reader.read_bytes()?.to_vec();
                            if payload.is_empty() {
                                return Err(EvidenceValidationError::InvalidWaitResumeClaim);
                            }
                            if reason == WaitReason::UserApproval
                                && DelegatedApprovalAuthority::decode(&payload).is_err()
                            {
                                return Err(EvidenceValidationError::InvalidWaitResumeClaim);
                            }
                            Some(payload)
                        }
                        _ => return Err(EvidenceValidationError::InvalidActionEncoding),
                    }
                };
                Self::WaitResume(PersistedWaitResumeAction {
                    expected_stage,
                    expected_attempt_sequence,
                    reason,
                    authority_payload,
                })
            }
            3 => {
                let (expected_stage, expected_attempt_sequence) =
                    decode_expected_attempt(&mut reader)?;
                let kind = decode_control_kind(reader.read_u8()?)?;
                let projection_payload = reader.read_bytes()?.to_vec();
                validate_control_projection(kind, &projection_payload)?;
                Self::Control(PersistedControlAction {
                    expected_stage,
                    expected_attempt_sequence,
                    kind,
                    projection_payload,
                })
            }
            4 => {
                let (expected_stage, expected_attempt_sequence) =
                    decode_expected_attempt(&mut reader)?;
                let boundary = DelegatedDispatchBoundary::decode(reader.read_bytes()?)
                    .map_err(|_| EvidenceValidationError::InvalidDelegatedDispatchAction)?;
                Self::DelegatedDispatch(Box::new(PersistedDelegatedDispatchAction {
                    expected_stage,
                    expected_attempt_sequence,
                    boundary,
                }))
            }
            5 => {
                let (expected_stage, expected_attempt_sequence) =
                    decode_expected_attempt(&mut reader)?;
                let boundary = RuntimeStartBoundary::decode(reader.read_bytes()?)
                    .map_err(|_| EvidenceValidationError::InvalidDelegatedDispatchAction)?;
                Self::DelegatedRuntimeStart(Box::new(PersistedDelegatedRuntimeStartAction {
                    expected_stage,
                    expected_attempt_sequence,
                    boundary,
                }))
            }
            6 => decode_delegated_early_stop_action(&mut reader)?,
            _ => return Err(EvidenceValidationError::InvalidActionEncoding),
        };
        if !reader.is_empty() {
            return Err(EvidenceValidationError::InvalidActionEncoding);
        }
        Ok(action)
    }

    /// Replays this action against the supplied sealed state.
    ///
    /// # Errors
    ///
    /// Returns an error for an attempt mismatch or an illegal domain transition.
    pub fn replay(&self, state: CycleState) -> Result<CycleState, ReplayActionError> {
        let expected = self.expected_attempt();
        let actual = state.attempt().ok_or(ReplayActionError::AttemptMismatch)?;
        if actual.stage() != expected.0 || actual.sequence() != expected.1 {
            return Err(ReplayActionError::AttemptMismatch);
        }
        match self {
            Self::Judgment(action)
                if matches!(state.view(), CycleStateView::Blocked(attempt)
                    if attempt.stage() == CanonicalStage::ImplementationPlanning)
                    && action.kind == JudgmentKind::RetryPlanning
                    && action.next == NextDecision::RetryCurrent =>
            {
                state
                    .recover_stage4_timeout_misclassification(action.rationale.clone())
                    .map(|transition| transition.next_state())
                    .map_err(ReplayActionError::Transition)
            }
            Self::Judgment(action)
                if matches!(state.view(), CycleStateView::Blocked(attempt)
                    if attempt.stage() == CanonicalStage::ReportClose)
                    && action.kind == JudgmentKind::FinalCloseReady
                    && action.next == NextDecision::FinalClose =>
            {
                state
                    .close_non_success(action.rationale.clone())
                    .map(|transition| transition.next_state())
                    .map_err(ReplayActionError::Transition)
            }
            Self::Judgment(action)
                if action.kind == JudgmentKind::UserTerminated
                    && action.next == NextDecision::FinalClose =>
            {
                state
                    .close_user_requested(action.rationale.clone())
                    .map(|transition| transition.next_state())
                    .map_err(ReplayActionError::Transition)
            }
            Self::Judgment(action)
                if action.kind == JudgmentKind::FailureTerminated
                    && action.next == NextDecision::FinalClose =>
            {
                state
                    .close_failed(action.rationale.clone())
                    .map(|transition| transition.next_state())
                    .map_err(ReplayActionError::Transition)
            }
            Self::Judgment(action)
                if matches!(state.view(), CycleStateView::Active(attempt)
                    if attempt.stage() == CanonicalStage::Verification)
                    && action.kind == JudgmentKind::Failed
                    && action.next == NextDecision::RemainBlocked =>
            {
                state
                    .replay_legacy_stage8_failed_block(action.kind, &action.rationale, action.next)
                    .map_err(ReplayActionError::Transition)
            }
            Self::Judgment(action) => state
                .apply_judgment(action.kind, action.rationale.clone(), action.next)
                .map(|transition| transition.next_state())
                .map_err(ReplayActionError::Transition),
            Self::WaitResume(action) => {
                state.resume_wait(action.reason).map_err(ReplayActionError::Transition)
            }
            Self::Control(action) => {
                validate_control_state(state, action.kind)
                    .map_err(|_| ReplayActionError::InvalidControlAction)?;
                Ok(state)
            }
            Self::DelegatedDispatch(_) => {
                DelegatedAttempt::from_active(state)
                    .map_err(|_| ReplayActionError::InvalidDelegatedDispatchAction)?;
                Ok(state)
            }
            Self::DelegatedRuntimeStart(_) => {
                DelegatedAttempt::from_active(state)
                    .map_err(|_| ReplayActionError::InvalidDelegatedDispatchAction)?;
                Ok(state)
            }
            Self::DelegatedEarlyStop(_) => {
                DelegatedAttempt::from_active(state)
                    .map_err(|_| ReplayActionError::InvalidDelegatedDispatchAction)?;
                Ok(state)
            }
        }
    }

    fn expected_attempt(&self) -> (CanonicalStage, NonZeroU64) {
        match self {
            Self::Judgment(action) => (action.expected_stage, action.expected_attempt_sequence),
            Self::WaitResume(action) => (action.expected_stage, action.expected_attempt_sequence),
            Self::Control(action) => (action.expected_stage, action.expected_attempt_sequence),
            Self::DelegatedDispatch(action) => {
                (action.expected_stage, action.expected_attempt_sequence)
            }
            Self::DelegatedRuntimeStart(action) => {
                (action.expected_stage, action.expected_attempt_sequence)
            }
            Self::DelegatedEarlyStop(action) => {
                (action.expected_stage, action.expected_attempt_sequence)
            }
        }
    }
}

fn decode_delegated_early_stop_action(
    reader: &mut ActionReader<'_>,
) -> Result<PersistedCycleAction, EvidenceValidationError> {
    let (expected_stage, expected_attempt_sequence) = decode_expected_attempt(reader)?;
    let boundary = EarlyStopBoundary::decode(reader.read_bytes()?)
        .map_err(|_| EvidenceValidationError::InvalidDelegatedDispatchAction)?;
    Ok(PersistedCycleAction::DelegatedEarlyStop(Box::new(PersistedDelegatedEarlyStopAction {
        expected_stage,
        expected_attempt_sequence,
        boundary,
    })))
}

fn validate_control_projection(
    kind: PersistedControlKind,
    payload: &[u8],
) -> Result<(), EvidenceValidationError> {
    let valid =
        match kind {
            PersistedControlKind::CodeChangeEvidence | PersistedControlKind::VerificationExecution
            | PersistedControlKind::VerificationInputReview => payload.len() == 33 && payload[0] == 1,
            PersistedControlKind::CycleAuthority | PersistedControlKind::UserContinuation
            | PersistedControlKind::RootTurnRecovery => {
                RecoveryAuthority::decode(payload).is_ok()
            }
            PersistedControlKind::Interruption => payload == [1],
            PersistedControlKind::PermissionRequest => PermissionBoundary::decode(payload)
                .is_ok_and(|boundary| {
                    boundary.impact() != ScopeImpact::WithinApprovedScope
                        && boundary.decision() == PermissionDecision::Waiting
                }),
            PersistedControlKind::PermissionDecision => PermissionBoundary::decode(payload)
                .is_ok_and(|boundary| {
                    matches!(
                        boundary.decision(),
                        PermissionDecision::Allowed | PermissionDecision::Denied
                    )
                }),
            PersistedControlKind::PreCompact | PersistedControlKind::PostCompact => {
                CompactCheckpoint::decode(payload).is_ok()
            }
            PersistedControlKind::PostJudgmentRecovery => {
                PostJudgmentRecoveryEvidence::decode(payload).is_ok()
            }
            PersistedControlKind::DelegationRecovery => {
                DelegationRecoveryEvidence::decode(payload).is_ok()
            }
            PersistedControlKind::DelegatedFollowup => {
                crate::canonical_delegation::followup::DelegatedFollowupEvidenceV1::decode(payload)
                    .is_ok()
            }
            PersistedControlKind::InitialDispatchReview => {
                crate::canonical_delegation::initial_review::InitialDispatchReview::decode(payload)
                    .is_ok()
            }
            PersistedControlKind::RuntimeRecovery => {
                crate::canonical_recovery::runtime::RuntimeRecoveryEvidence::decode(payload).is_ok()
            }
        };
    if valid { Ok(()) } else { Err(EvidenceValidationError::InvalidControlAction) }
}

fn validate_control_state(
    state: CycleState,
    kind: PersistedControlKind,
) -> Result<(), EvidenceValidationError> {
    let valid = match kind {
        PersistedControlKind::VerificationInputReview => matches!(state.view(), CycleStateView::Active(a) if a.stage() == CanonicalStage::Verification),
        PersistedControlKind::RootTurnRecovery => matches!(state.view(),
            CycleStateView::Active(_) | CycleStateView::Waiting { .. }
            | CycleStateView::ReportCloseOperations(_)),
        PersistedControlKind::VerificationExecution => matches!(state.view(), CycleStateView::Active(_) | CycleStateView::Waiting { .. } | CycleStateView::Blocked(_)),
        PersistedControlKind::CodeChangeEvidence => matches!(state.view(), CycleStateView::Active(attempt) if matches!(attempt.stage(), CanonicalStage::Implementation | CanonicalStage::Correction)),
        PersistedControlKind::UserContinuation => matches!(
            state.view(),
            CycleStateView::Active(_)
                | CycleStateView::ReportCloseOperations(_)
                | CycleStateView::Waiting { .. }
                | CycleStateView::Blocked(_)
        ),
        PersistedControlKind::CycleAuthority => {
            // A blocked handoff changes only the root runtime authority. The application
            // control/lifecycle gates independently prove the exact eligible prefix, recovery
            // marker, lineage, and fresh formal-root pair before this state-neutral action exists.
            state == CycleState::start() || matches!(state.view(), CycleStateView::Blocked(_))
        }
        PersistedControlKind::Interruption => matches!(
            state.view(),
            CycleStateView::Active(_)
                | CycleStateView::ReportCloseOperations(_)
                | CycleStateView::Waiting { .. }
        ),
        PersistedControlKind::PermissionRequest | PersistedControlKind::PermissionDecision => {
            matches!(
                state.view(),
                CycleStateView::Active(_) | CycleStateView::ReportCloseOperations(_)
            )
        }
        PersistedControlKind::PreCompact | PersistedControlKind::PostCompact => matches!(
            state.view(),
            CycleStateView::Active(_)
                | CycleStateView::ReportCloseOperations(_)
                | CycleStateView::Waiting { .. }
        ),
        PersistedControlKind::PostJudgmentRecovery => DelegatedAttempt::from_active(state).is_ok(),
        PersistedControlKind::DelegationRecovery => DelegatedAttempt::from_active(state).is_ok(),
        PersistedControlKind::InitialDispatchReview => DelegatedAttempt::from_active(state).is_ok(),
        PersistedControlKind::RuntimeRecovery => matches!(
            state.view(),
            CycleStateView::Active(_)
                | CycleStateView::ReportCloseOperations(_)
                | CycleStateView::Waiting { .. }
                | CycleStateView::Blocked(_)
        ),
        // Only an exact delayed followup receipt may retain an earlier assignment here.
        // The application gate still requires active delegation for review, Pre and return.
        PersistedControlKind::DelegatedFollowup => matches!(
            state.view(),
            CycleStateView::Active(_)
                | CycleStateView::ReportCloseOperations(_)
                | CycleStateView::Waiting { .. }
                | CycleStateView::Blocked(_)
        ),
    };
    if valid { Ok(()) } else { Err(EvidenceValidationError::InvalidControlAction) }
}

/// Stored fields for one orchestra judgment action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedJudgmentAction {
    expected_stage: CanonicalStage,
    expected_attempt_sequence: NonZeroU64,
    kind: JudgmentKind,
    rationale: String,
    next: NextDecision,
}

impl PersistedJudgmentAction {
    /// Returns the stage expected before replay.
    #[must_use]
    pub const fn expected_stage(&self) -> CanonicalStage {
        self.expected_stage
    }

    /// Returns the cycle-local attempt sequence expected before replay.
    #[must_use]
    pub const fn expected_attempt_sequence(&self) -> NonZeroU64 {
        self.expected_attempt_sequence
    }

    /// Returns the exact judgment kind.
    #[must_use]
    pub const fn kind(&self) -> JudgmentKind {
        self.kind
    }

    /// Returns the exact rationale text.
    #[must_use]
    pub fn rationale(&self) -> &str {
        &self.rationale
    }

    /// Returns the exact next decision.
    #[must_use]
    pub const fn next(&self) -> NextDecision {
        self.next
    }
}

/// Stored fields for one exact wait-resume action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedWaitResumeAction {
    expected_stage: CanonicalStage,
    expected_attempt_sequence: NonZeroU64,
    reason: WaitReason,
    authority_payload: Option<Vec<u8>>,
}

impl PersistedWaitResumeAction {
    /// Returns the stage expected before replay.
    #[must_use]
    pub const fn expected_stage(&self) -> CanonicalStage {
        self.expected_stage
    }

    /// Returns the attempt sequence expected before replay.
    #[must_use]
    pub const fn expected_attempt_sequence(&self) -> NonZeroU64 {
        self.expected_attempt_sequence
    }

    /// Returns the exact satisfied wait reason.
    #[must_use]
    pub const fn reason(&self) -> WaitReason {
        self.reason
    }

    /// Returns the typed authority projection stored separately from exact user raw bytes.
    #[must_use]
    pub fn authority_payload(&self) -> Option<&[u8]> {
        self.authority_payload.as_deref()
    }
}

/// Stored fields for one no-state-change control projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedControlAction {
    expected_stage: CanonicalStage,
    expected_attempt_sequence: NonZeroU64,
    kind: PersistedControlKind,
    projection_payload: Vec<u8>,
}

impl PersistedControlAction {
    /// Returns the stage expected before replay.
    #[must_use]
    pub const fn expected_stage(&self) -> CanonicalStage {
        self.expected_stage
    }

    /// Returns the attempt sequence expected before replay.
    #[must_use]
    pub const fn expected_attempt_sequence(&self) -> NonZeroU64 {
        self.expected_attempt_sequence
    }

    /// Returns the exact control projection kind.
    #[must_use]
    pub const fn kind(&self) -> PersistedControlKind {
        self.kind
    }

    /// Returns the typed projection bytes stored separately from exact source raw.
    #[must_use]
    pub fn projection_payload(&self) -> &[u8] {
        &self.projection_payload
    }
}

/// Stored fields for one selected delegated Pre/Post boundary action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedDelegatedDispatchAction {
    expected_stage: CanonicalStage,
    expected_attempt_sequence: NonZeroU64,
    boundary: DelegatedDispatchBoundary,
}

/// Stored fields for one actual delegated runtime Start action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedDelegatedRuntimeStartAction {
    expected_stage: CanonicalStage,
    expected_attempt_sequence: NonZeroU64,
    boundary: RuntimeStartBoundary,
}

/// Stored fields for one delegated runtime Stop received before selected Post.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedDelegatedEarlyStopAction {
    expected_stage: CanonicalStage,
    expected_attempt_sequence: NonZeroU64,
    boundary: EarlyStopBoundary,
}

impl PersistedDelegatedEarlyStopAction {
    /// Returns the active stage expected before replay.
    #[must_use]
    pub const fn expected_stage(&self) -> CanonicalStage {
        self.expected_stage
    }

    /// Returns the active attempt sequence expected before replay.
    #[must_use]
    pub const fn expected_attempt_sequence(&self) -> NonZeroU64 {
        self.expected_attempt_sequence
    }

    /// Returns the typed early-Stop projection stored beside exact provider raw bytes.
    #[must_use]
    pub const fn boundary(&self) -> &EarlyStopBoundary {
        &self.boundary
    }
}

impl PersistedDelegatedRuntimeStartAction {
    /// Returns the active stage expected before replay.
    #[must_use]
    pub const fn expected_stage(&self) -> CanonicalStage {
        self.expected_stage
    }

    /// Returns the active attempt sequence expected before replay.
    #[must_use]
    pub const fn expected_attempt_sequence(&self) -> NonZeroU64 {
        self.expected_attempt_sequence
    }

    /// Returns the typed runtime-start projection stored beside exact provider raw bytes.
    #[must_use]
    pub const fn boundary(&self) -> &RuntimeStartBoundary {
        &self.boundary
    }
}

impl PersistedDelegatedDispatchAction {
    /// Returns the active stage expected before replay.
    #[must_use]
    pub const fn expected_stage(&self) -> CanonicalStage {
        self.expected_stage
    }

    /// Returns the active attempt sequence expected before replay.
    #[must_use]
    pub const fn expected_attempt_sequence(&self) -> NonZeroU64 {
        self.expected_attempt_sequence
    }

    /// Returns the typed selected-tool projection stored beside exact provider raw bytes.
    #[must_use]
    pub const fn boundary(&self) -> &DelegatedDispatchBoundary {
        &self.boundary
    }
}

/// Failure to replay a stored cycle action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayActionError {
    /// The replay stream does not match the current stage attempt.
    AttemptMismatch,
    /// The stored action is illegal for the current state.
    Transition(TransitionError),
    /// A stored control kind is illegal for the current state.
    InvalidControlAction,
    /// A stored delegated dispatch boundary is illegal for the current state.
    InvalidDelegatedDispatchAction,
}

impl fmt::Display for ReplayActionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AttemptMismatch => {
                formatter.write_str("저장된 동작 시도가 상태와 다릅니다")
            }
            Self::Transition(error) => {
                write!(formatter, "저장된 동작 전이 실패: {error}")
            }
            Self::InvalidControlAction => {
                formatter.write_str("저장된 제어 동작이 상태와 다릅니다")
            }
            Self::InvalidDelegatedDispatchAction => {
                formatter.write_str("저장된 위임 전달 동작이 상태와 다릅니다")
            }
        }
    }
}

impl std::error::Error for ReplayActionError {}

/// Failure to construct or restore exact canonical evidence values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceValidationError {
    /// A required field was empty or whitespace-only.
    BlankField(&'static str),
    /// An identifier or timestamp contained a NUL byte.
    NulByte(&'static str),
    /// A stored digest had an invalid byte length.
    InvalidDigestLength(usize),
    /// Stored exact payload bytes do not match their payload hash.
    PayloadHashMismatch,
    /// Stored immutable envelope fields do not match their envelope hash.
    EnvelopeHashMismatch,
    /// A derived projection did not reference any exact source record.
    ProjectionSourceRequired,
    /// A wait-resume action did not match an exact waiting state.
    InvalidWaitResumeClaim,
    /// A control action was empty or had no current stage attempt to bind.
    InvalidControlAction,
    /// A delegated dispatch action was malformed or had no active delegated attempt.
    InvalidDelegatedDispatchAction,
    /// Stored action bytes do not conform to the explicit v1 codec.
    InvalidActionEncoding,
}

impl fmt::Display for EvidenceValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlankField(field) => write!(formatter, "{field}는 비어 있을 수 없습니다"),
            Self::NulByte(field) => write!(formatter, "{field}에 NUL 바이트가 포함될 수 없습니다"),
            Self::InvalidDigestLength(length) => {
                write!(formatter, "SHA-256 해시는 32바이트여야 합니다; 실제 {length}")
            }
            Self::PayloadHashMismatch => formatter.write_str("정확한 본문 해시 불일치"),
            Self::EnvelopeHashMismatch => formatter.write_str("정식 봉투 해시 불일치"),
            Self::ProjectionSourceRequired => {
                formatter.write_str("파생 조회 상태에는 원문 기록이 하나 이상 필요합니다")
            }
            Self::InvalidWaitResumeClaim => {
                formatter.write_str("대기 재개 주장이 대기 상태와 다릅니다")
            }
            Self::InvalidControlAction => {
                formatter.write_str("제어 동작에는 단계 시도와 정형 본문이 필요합니다")
            }
            Self::InvalidDelegatedDispatchAction => {
                formatter.write_str("위임 전달 동작에는 활성 정형 경계가 필요합니다")
            }
            Self::InvalidActionEncoding => {
                formatter.write_str("저장된 싸이클 동작의 v1 인코딩이 올바르지 않습니다")
            }
        }
    }
}

impl std::error::Error for EvidenceValidationError {}

fn validate_source_input(input: &CanonicalSourceInput) -> Result<(), EvidenceValidationError> {
    validate_identifier("record_id", &input.record_id)?;
    validate_identifier("cycle_id", &input.cycle_id)?;
    validate_identifier("source_ref", &input.source_ref)?;
    validate_identifier("captured_at", &input.captured_at)?;
    for related in &input.related_source_record_ids {
        validate_identifier("related_source_record_id", related)?;
    }
    for (field, reference) in [
        ("runtime_session_ref", input.runtime.runtime_session_ref()),
        ("runtime_turn_ref", input.runtime.runtime_turn_ref()),
        ("logical_agent_id", input.runtime.logical_agent_id()),
        ("runtime_agent_id", input.runtime.runtime_agent_id()),
        ("parent_logical_agent_id", input.runtime.parent_logical_agent_id()),
    ] {
        if let ProvenanceRef::Known(value) = reference {
            validate_identifier(field, value)?;
        }
    }
    Ok(())
}

fn validate_identifier(field: &'static str, value: &str) -> Result<(), EvidenceValidationError> {
    if value.trim().is_empty() {
        return Err(EvidenceValidationError::BlankField(field));
    }
    if value.contains('\0') {
        return Err(EvidenceValidationError::NulByte(field));
    }
    Ok(())
}

fn hash_source_envelope(input: &CanonicalSourceInput, payload_hash: Sha256Digest) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(SOURCE_HASH_DOMAIN);
    hash_field(&mut hasher, 1, input.record_id.as_bytes());
    hash_field(&mut hasher, 2, input.cycle_id.as_bytes());
    hash_field(&mut hasher, 3, input.source_ref.as_bytes());
    hash_field(&mut hasher, 4, &[input.stage.number()]);
    hash_field(&mut hasher, 5, &[role_code(input.role)]);
    hash_field(&mut hasher, 6, &[source_kind_code(input.kind)]);
    hash_field(&mut hasher, 7, input.captured_at.as_bytes());
    hash_provenance(&mut hasher, &input.runtime);
    hash_string_list(&mut hasher, 20, &input.related_source_record_ids);
    hash_field(&mut hasher, 21, payload_hash.as_bytes());
    Sha256Digest(hasher.finalize().into())
}

fn hash_projection(
    projection_id: &str,
    cycle_id: &str,
    kind: ProjectionKind,
    source_record_ids: &[String],
    captured_at: &str,
    payload_hash: Sha256Digest,
) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(PROJECTION_HASH_DOMAIN);
    hash_field(&mut hasher, 1, projection_id.as_bytes());
    hash_field(&mut hasher, 2, cycle_id.as_bytes());
    hash_field(&mut hasher, 3, &[projection_kind_code(kind)]);
    hash_string_list(&mut hasher, 4, source_record_ids);
    hash_field(&mut hasher, 5, captured_at.as_bytes());
    hash_field(&mut hasher, 6, payload_hash.as_bytes());
    Sha256Digest(hasher.finalize().into())
}

fn hash_provenance(hasher: &mut Sha256, provenance: &RuntimeProvenance) {
    for (tag, reference) in [
        (8, provenance.runtime_session_ref()),
        (10, provenance.runtime_turn_ref()),
        (12, provenance.logical_agent_id()),
        (14, provenance.runtime_agent_id()),
        (16, provenance.parent_logical_agent_id()),
    ] {
        let status = match reference {
            ProvenanceRef::Known(_) => 1,
            ProvenanceRef::Unavailable => 2,
            ProvenanceRef::NotApplicable => 3,
        };
        hash_field(hasher, tag, &[status]);
        if let ProvenanceRef::Known(value) = reference {
            hash_field(hasher, tag + 1, value.as_bytes());
        } else {
            hash_field(hasher, tag + 1, &[]);
        }
    }
}

fn hash_string_list(hasher: &mut Sha256, tag: u8, values: &[String]) {
    hash_field(
        hasher,
        tag,
        &u64::try_from(values.len()).expect("usize는 항상 u64 범위에 들어갑니다").to_be_bytes(),
    );
    for value in values {
        hash_field(hasher, tag.saturating_add(1), value.as_bytes());
    }
}

fn hash_field(hasher: &mut Sha256, tag: u8, value: &[u8]) {
    hasher.update([tag]);
    hasher.update(u64::try_from(value.len()).expect("usize는 항상 u64 범위에 들어갑니다").to_be_bytes());
    hasher.update(value);
}

fn encode_state_view(hasher: &mut Sha256, view: CycleStateView) {
    match view {
        CycleStateView::Active(attempt) => {
            hasher.update([1]);
            encode_attempt_hash(hasher, attempt.stage(), attempt.sequence());
        }
        CycleStateView::ReportCloseOperations(attempt) => {
            hasher.update([2]);
            encode_attempt_hash(hasher, attempt.stage(), attempt.sequence());
        }
        CycleStateView::Waiting { attempt, reason, resume_at } => {
            hasher.update([3]);
            encode_attempt_hash(hasher, attempt.stage(), attempt.sequence());
            hasher.update([wait_reason_code(reason), resume_at.number()]);
        }
        CycleStateView::Blocked(attempt) => {
            hasher.update([4]);
            encode_attempt_hash(hasher, attempt.stage(), attempt.sequence());
        }
        CycleStateView::InterruptHandoffPending(attempt) => {
            hasher.update([5]);
            encode_attempt_hash(hasher, attempt.stage(), attempt.sequence());
        }
        CycleStateView::InterruptedHandoffComplete => hasher.update([6]),
        CycleStateView::FinalClose => hasher.update([8]),
    }
}

fn encode_attempt_hash(hasher: &mut Sha256, stage: CanonicalStage, sequence: NonZeroU64) {
    hasher.update([stage.number()]);
    hasher.update(sequence.get().to_be_bytes());
}

fn encode_expected_attempt(output: &mut Vec<u8>, stage: CanonicalStage, sequence: NonZeroU64) {
    output.push(stage.number());
    output.extend_from_slice(&sequence.get().to_be_bytes());
}

fn decode_expected_attempt(
    reader: &mut ActionReader<'_>,
) -> Result<(CanonicalStage, NonZeroU64), EvidenceValidationError> {
    let stage = decode_stage(reader.read_u8()?)?;
    let sequence = NonZeroU64::new(reader.read_u64()?)
        .ok_or(EvidenceValidationError::InvalidActionEncoding)?;
    Ok((stage, sequence))
}

fn encode_next_decision(output: &mut Vec<u8>, next: NextDecision) {
    match next {
        NextDecision::Enter(stage) => output.extend_from_slice(&[1, stage.number()]),
        NextDecision::RetryCurrent => output.push(2),
        NextDecision::ContinueReportClose => output.push(3),
        NextDecision::Wait { reason, resume_at } => {
            output.extend_from_slice(&[4, wait_reason_code(reason), resume_at.number()]);
        }
        NextDecision::RemainBlocked => output.push(5),
        NextDecision::BeginInterruptedHandoff => output.push(7),
        NextDecision::InterruptedHandoffComplete => output.push(8),
        NextDecision::FinalClose => output.push(9),
    }
}

fn decode_next_decision(
    reader: &mut ActionReader<'_>,
) -> Result<NextDecision, EvidenceValidationError> {
    match reader.read_u8()? {
        1 => Ok(NextDecision::Enter(decode_stage(reader.read_u8()?)?)),
        2 => Ok(NextDecision::RetryCurrent),
        3 => Ok(NextDecision::ContinueReportClose),
        4 => Ok(NextDecision::Wait {
            reason: decode_wait_reason(reader.read_u8()?)?,
            resume_at: decode_stage(reader.read_u8()?)?,
        }),
        5 => Ok(NextDecision::RemainBlocked),
        7 => Ok(NextDecision::BeginInterruptedHandoff),
        8 => Ok(NextDecision::InterruptedHandoffComplete),
        9 => Ok(NextDecision::FinalClose),
        _ => Err(EvidenceValidationError::InvalidActionEncoding),
    }
}

fn encode_bytes(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(
        &u64::try_from(value.len()).expect("usize는 항상 u64 범위에 들어갑니다").to_be_bytes(),
    );
    output.extend_from_slice(value);
}

struct ActionReader<'a> {
    remaining: &'a [u8],
}

impl<'a> ActionReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], EvidenceValidationError> {
        if self.remaining.len() < length {
            return Err(EvidenceValidationError::InvalidActionEncoding);
        }
        let (value, remaining) = self.remaining.split_at(length);
        self.remaining = remaining;
        Ok(value)
    }

    fn read_u8(&mut self) -> Result<u8, EvidenceValidationError> {
        Ok(self.take(1)?[0])
    }

    fn read_u64(&mut self) -> Result<u64, EvidenceValidationError> {
        let bytes: [u8; 8] =
            self.take(8)?.try_into().map_err(|_| EvidenceValidationError::InvalidActionEncoding)?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn read_string(&mut self) -> Result<String, EvidenceValidationError> {
        let length = usize::try_from(self.read_u64()?)
            .map_err(|_| EvidenceValidationError::InvalidActionEncoding)?;
        String::from_utf8(self.take(length)?.to_vec())
            .map_err(|_| EvidenceValidationError::InvalidActionEncoding)
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], EvidenceValidationError> {
        let length = usize::try_from(self.read_u64()?)
            .map_err(|_| EvidenceValidationError::InvalidActionEncoding)?;
        self.take(length)
    }

    const fn is_empty(&self) -> bool {
        self.remaining.is_empty()
    }
}

const fn role_code(role: CanonicalRole) -> u8 {
    match role {
        CanonicalRole::User => 1,
        CanonicalRole::Orchestra => 2,
        CanonicalRole::Planning => 3,
        CanonicalRole::Codegen => 4,
        CanonicalRole::Review => 5,
        CanonicalRole::Test => 6,
        CanonicalRole::CycleReport => 7,
    }
}

const fn source_kind_code(kind: CanonicalSourceKind) -> u8 {
    match kind {
        CanonicalSourceKind::UserBoundary => 1,
        CanonicalSourceKind::OrchestraPlan => 2,
        CanonicalSourceKind::UserApproval => 3,
        CanonicalSourceKind::InjectionBundle => 4,
        CanonicalSourceKind::RuntimeIdentityBinding => 5,
        CanonicalSourceKind::AgentReturn => 6,
        CanonicalSourceKind::OrchestraJudgment => 7,
        CanonicalSourceKind::ReportClose => 8,
        CanonicalSourceKind::FinalClose => 9,
        CanonicalSourceKind::RuntimeBoundary => 10,
        CanonicalSourceKind::ReportPresentation => 11,
    }
}

const fn projection_kind_code(kind: ProjectionKind) -> u8 {
    match kind {
        ProjectionKind::Derived => 1,
        ProjectionKind::Summary => 2,
        ProjectionKind::Display => 3,
    }
}

const fn wait_reason_code(reason: WaitReason) -> u8 {
    match reason {
        WaitReason::UserClarification => 1,
        WaitReason::UserApproval => 2,
    }
}

fn decode_wait_reason(code: u8) -> Result<WaitReason, EvidenceValidationError> {
    match code {
        1 => Ok(WaitReason::UserClarification),
        2 => Ok(WaitReason::UserApproval),
        _ => Err(EvidenceValidationError::InvalidActionEncoding),
    }
}

const fn control_kind_code(kind: PersistedControlKind) -> u8 {
    match kind {
        PersistedControlKind::VerificationExecution => 14,
        PersistedControlKind::CodeChangeEvidence => 13,
        PersistedControlKind::UserContinuation => 12,
        PersistedControlKind::RootTurnRecovery => 15,
        PersistedControlKind::VerificationInputReview => 16,
        PersistedControlKind::CycleAuthority => 1,
        PersistedControlKind::Interruption => 2,
        PersistedControlKind::PermissionRequest => 3,
        PersistedControlKind::PermissionDecision => 4,
        PersistedControlKind::PreCompact => 5,
        PersistedControlKind::PostCompact => 6,
        PersistedControlKind::PostJudgmentRecovery => 7,
        PersistedControlKind::DelegationRecovery => 8,
        PersistedControlKind::DelegatedFollowup => 9,
        PersistedControlKind::InitialDispatchReview => 10,
        PersistedControlKind::RuntimeRecovery => 11,
    }
}

fn decode_control_kind(code: u8) -> Result<PersistedControlKind, EvidenceValidationError> {
    match code {
        14 => Ok(PersistedControlKind::VerificationExecution),
        13 => Ok(PersistedControlKind::CodeChangeEvidence),
        12 => Ok(PersistedControlKind::UserContinuation),
        15 => Ok(PersistedControlKind::RootTurnRecovery),
        16 => Ok(PersistedControlKind::VerificationInputReview),
        1 => Ok(PersistedControlKind::CycleAuthority),
        2 => Ok(PersistedControlKind::Interruption),
        3 => Ok(PersistedControlKind::PermissionRequest),
        4 => Ok(PersistedControlKind::PermissionDecision),
        5 => Ok(PersistedControlKind::PreCompact),
        6 => Ok(PersistedControlKind::PostCompact),
        7 => Ok(PersistedControlKind::PostJudgmentRecovery),
        8 => Ok(PersistedControlKind::DelegationRecovery),
        9 => Ok(PersistedControlKind::DelegatedFollowup),
        10 => Ok(PersistedControlKind::InitialDispatchReview),
        11 => Ok(PersistedControlKind::RuntimeRecovery),
        _ => Err(EvidenceValidationError::InvalidActionEncoding),
    }
}

fn decode_stage(code: u8) -> Result<CanonicalStage, EvidenceValidationError> {
    match code {
        1 => Ok(CanonicalStage::UserRequest),
        2 => Ok(CanonicalStage::OrchestraPlan),
        3 => Ok(CanonicalStage::UserApproval),
        4 => Ok(CanonicalStage::ImplementationPlanning),
        5 => Ok(CanonicalStage::Implementation),
        6 => Ok(CanonicalStage::Review),
        7 => Ok(CanonicalStage::Correction),
        8 => Ok(CanonicalStage::Verification),
        9 => Ok(CanonicalStage::ReportClose),
        10 => Ok(CanonicalStage::FinalReport),
        _ => Err(EvidenceValidationError::InvalidActionEncoding),
    }
}

const fn judgment_kind_code(kind: JudgmentKind) -> u8 {
    match kind {
        JudgmentKind::RequestAccepted => 1,
        JudgmentKind::ClarificationRequired => 2,
        JudgmentKind::InterruptReceived => 3,
        JudgmentKind::PlanReadyForApproval => 5,
        JudgmentKind::PlanRevisionRequired => 6,
        JudgmentKind::Approved => 7,
        JudgmentKind::CorrectionRequiresStage2 => 8,
        JudgmentKind::AcceptedForCodegen => 9,
        JudgmentKind::RetryPlanning => 10,
        JudgmentKind::AcceptedForReview => 11,
        JudgmentKind::RetryCodegen => 12,
        JudgmentKind::AcceptedFixList => 13,
        JudgmentKind::RetryReview => 14,
        JudgmentKind::AcceptedForTest => 15,
        JudgmentKind::RetryCorrection => 16,
        JudgmentKind::AcceptedForReport => 17,
        JudgmentKind::RetryTest => 18,
        JudgmentKind::AcceptedForCloseOperations => 19,
        JudgmentKind::RetryReport => 20,
        JudgmentKind::Rejected => 21,
        JudgmentKind::Stage9Complete => 22,
        JudgmentKind::Stage9Incomplete => 23,
        JudgmentKind::Blocked => 24,
        JudgmentKind::Failed => 25,
        JudgmentKind::Incomplete => 26,
        JudgmentKind::InterruptedHandoffReady => 27,
        JudgmentKind::FinalCloseReady => 28,
        JudgmentKind::UserTerminated => 29,
        JudgmentKind::FailureTerminated => 31,
        JudgmentKind::VerificationCorrectionRequired => 30,
        JudgmentKind::VerificationPlanRevisionRequired => 32,
    }
}

fn decode_judgment_kind(code: u8) -> Result<JudgmentKind, EvidenceValidationError> {
    match code {
        1 => Ok(JudgmentKind::RequestAccepted),
        2 => Ok(JudgmentKind::ClarificationRequired),
        3 => Ok(JudgmentKind::InterruptReceived),
        5 => Ok(JudgmentKind::PlanReadyForApproval),
        6 => Ok(JudgmentKind::PlanRevisionRequired),
        7 => Ok(JudgmentKind::Approved),
        8 => Ok(JudgmentKind::CorrectionRequiresStage2),
        9 => Ok(JudgmentKind::AcceptedForCodegen),
        10 => Ok(JudgmentKind::RetryPlanning),
        11 => Ok(JudgmentKind::AcceptedForReview),
        12 => Ok(JudgmentKind::RetryCodegen),
        13 => Ok(JudgmentKind::AcceptedFixList),
        14 => Ok(JudgmentKind::RetryReview),
        15 => Ok(JudgmentKind::AcceptedForTest),
        16 => Ok(JudgmentKind::RetryCorrection),
        17 => Ok(JudgmentKind::AcceptedForReport),
        18 => Ok(JudgmentKind::RetryTest),
        19 => Ok(JudgmentKind::AcceptedForCloseOperations),
        20 => Ok(JudgmentKind::RetryReport),
        21 => Ok(JudgmentKind::Rejected),
        22 => Ok(JudgmentKind::Stage9Complete),
        23 => Ok(JudgmentKind::Stage9Incomplete),
        24 => Ok(JudgmentKind::Blocked),
        25 => Ok(JudgmentKind::Failed),
        26 => Ok(JudgmentKind::Incomplete),
        27 => Ok(JudgmentKind::InterruptedHandoffReady),
        28 => Ok(JudgmentKind::FinalCloseReady),
        29 => Ok(JudgmentKind::UserTerminated),
        31 => Ok(JudgmentKind::FailureTerminated),
        30 => Ok(JudgmentKind::VerificationCorrectionRequired),
        32 => Ok(JudgmentKind::VerificationPlanRevisionRequired),
        _ => Err(EvidenceValidationError::InvalidActionEncoding),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical_recovery::{
        OutOfBandWorkspaceChange, OutOfBandWorkspaceChangeInput, PostJudgmentRecoveryEvidenceInput,
    };

    fn provenance() -> RuntimeProvenance {
        RuntimeProvenance::new(
            ProvenanceRef::known("runtime_session_ref", "session-runtime-1").expect("known"),
            ProvenanceRef::Unavailable,
            ProvenanceRef::known("logical_agent_id", "orchestra").expect("known"),
            ProvenanceRef::Unavailable,
            ProvenanceRef::NotApplicable,
        )
    }

    fn source(payload: &[u8]) -> CanonicalSourceEnvelope {
        CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: "record-1".to_owned(),
                cycle_id: "cycle-1".to_owned(),
                source_ref: "runtime:user:turn-1".to_owned(),
                stage: CanonicalStage::UserRequest,
                role: CanonicalRole::User,
                kind: CanonicalSourceKind::UserBoundary,
                captured_at: "2026-07-17T00:00:00.123456789+09:00".to_owned(),
                runtime: provenance(),
                related_source_record_ids: Vec::new(),
            },
            payload.to_vec(),
        )
        .expect("source should validate")
    }

    fn active_verification() -> CycleState {
        let stage_two = CycleState::start()
            .apply_judgment(
                JudgmentKind::RequestAccepted,
                "request accepted",
                NextDecision::Enter(CanonicalStage::OrchestraPlan),
            )
            .expect("Stage 1 should enter Stage 2")
            .next_state();
        let approval_wait = stage_two
            .apply_judgment(
                JudgmentKind::PlanReadyForApproval,
                "plan ready",
                NextDecision::Wait {
                    reason: WaitReason::UserApproval,
                    resume_at: CanonicalStage::UserApproval,
                },
            )
            .expect("Stage 2 should wait for approval")
            .next_state();
        let mut state = approval_wait
            .resume_wait(WaitReason::UserApproval)
            .expect("approval should enter Stage 3")
            .apply_judgment(
                JudgmentKind::Approved,
                "scope approved",
                NextDecision::Enter(CanonicalStage::ImplementationPlanning),
            )
            .expect("Stage 3 should enter Stage 4")
            .next_state();
        for (kind, next) in [
            (JudgmentKind::AcceptedForCodegen, NextDecision::Enter(CanonicalStage::Implementation)),
            (JudgmentKind::AcceptedForReview, NextDecision::Enter(CanonicalStage::Review)),
            (JudgmentKind::AcceptedFixList, NextDecision::Enter(CanonicalStage::Correction)),
            (JudgmentKind::AcceptedForTest, NextDecision::Enter(CanonicalStage::Verification)),
        ] {
            state = state
                .apply_judgment(kind, "accepted", next)
                .expect("delegated stage should advance")
                .next_state();
        }
        state
    }

    #[test]
    fn payload_hash_uses_the_known_sha256_vector_without_normalization() {
        assert_eq!(
            Sha256Digest::of_payload(b"abc").to_string(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_ne!(Sha256Digest::of_payload(b"a\r\nb"), Sha256Digest::of_payload(b"a\nb"));
    }

    #[test]
    fn exact_binary_source_round_trips_and_metadata_changes_change_envelope_hash() {
        let payload = b"nul:\0 invalid:\xff crlf:\r\n trailing: ".to_vec();
        let source = source(&payload);
        assert_eq!(source.payload(), payload);

        let restored = CanonicalSourceEnvelope::from_stored(
            source.input().clone(),
            payload,
            source.payload_hash(),
            source.envelope_hash(),
        )
        .expect("stored hashes should validate");
        assert_eq!(restored, source);

        let mut changed_input = source.input().clone();
        changed_input.source_ref.push_str("-changed");
        let changed = CanonicalSourceEnvelope::new(changed_input, source.payload().to_vec())
            .expect("changed source remains structurally valid");
        assert_eq!(changed.payload_hash(), source.payload_hash());
        assert_ne!(changed.envelope_hash(), source.envelope_hash());
    }

    #[test]
    fn judgment_and_wait_actions_round_trip_and_replay() {
        let start = CycleState::start();
        let transition = start
            .apply_judgment(
                JudgmentKind::RequestAccepted,
                "exact rationale",
                NextDecision::Enter(CanonicalStage::OrchestraPlan),
            )
            .expect("request transition should validate");
        let action = PersistedCycleAction::from_transition(&transition);
        let decoded =
            PersistedCycleAction::decode(&action.encode()).expect("action codec round trip");
        assert_eq!(decoded, action);
        assert_eq!(decoded.replay(start).expect("judgment should replay"), transition.next_state());

        let waiting = transition
            .next_state()
            .apply_judgment(
                JudgmentKind::PlanReadyForApproval,
                "plan ready",
                NextDecision::Wait {
                    reason: WaitReason::UserApproval,
                    resume_at: CanonicalStage::UserApproval,
                },
            )
            .expect("plan wait should validate")
            .next_state();
        let approval_authority =
            DelegatedApprovalAuthority::new("approved scope").expect("authority should validate");
        let resume =
            PersistedCycleAction::approval_wait_resume(waiting, approval_authority.encode())
                .expect("matching approval wait resume should validate");
        let decoded =
            PersistedCycleAction::decode(&resume.encode()).expect("resume codec round trip");
        assert_eq!(decoded, resume);
        let PersistedCycleAction::WaitResume(resume_action) = &decoded else {
            panic!("approval resume should decode as a wait-resume action");
        };
        assert_eq!(resume_action.authority_payload(), Some(approval_authority.encode().as_slice()));
        assert_eq!(
            decoded.replay(waiting).expect("wait should replay"),
            waiting.resume_wait(WaitReason::UserApproval).expect("wait resumes")
        );

        let control = PersistedCycleAction::control(
            start,
            PersistedControlKind::CycleAuthority,
            RecoveryAuthority::new("/repo", "session", "orchestra")
                .expect("recovery authority should validate")
                .encode(),
        )
        .expect("typed control projection should validate");
        let decoded =
            PersistedCycleAction::decode(&control.encode()).expect("control codec round trip");
        assert_eq!(decoded, control);
        assert_eq!(decoded.replay(start).expect("control replay should be a no-op"), start);
        assert_eq!(
            PersistedCycleAction::control(start, PersistedControlKind::PreCompact, Vec::new()),
            Err(EvidenceValidationError::InvalidControlAction)
        );
    }

    #[test]
    fn legacy_stage8_failed_block_replays_but_new_transition_is_rejected() {
        let verification = active_verification();
        let attempt = verification.attempt().expect("Stage 8 retains an attempt");
        assert_eq!(
            verification.apply_judgment(
                JudgmentKind::Failed,
                "historical Stage 8 failure",
                NextDecision::RemainBlocked,
            ),
            Err(TransitionError::InvalidJudgmentDecision)
        );

        let legacy = PersistedCycleAction::Judgment(PersistedJudgmentAction {
            expected_stage: CanonicalStage::Verification,
            expected_attempt_sequence: attempt.sequence(),
            kind: JudgmentKind::Failed,
            rationale: "historical Stage 8 failure".to_owned(),
            next: NextDecision::RemainBlocked,
        });
        let decoded = PersistedCycleAction::decode(&legacy.encode())
            .expect("the historical XCA1 action should remain decodable");
        assert_eq!(decoded, legacy);
        assert_eq!(
            decoded.replay(verification).expect("the exact historical action should replay").view(),
            CycleStateView::Blocked(attempt)
        );

        let wrong_pair = PersistedCycleAction::Judgment(PersistedJudgmentAction {
            expected_stage: CanonicalStage::Verification,
            expected_attempt_sequence: attempt.sequence(),
            kind: JudgmentKind::Blocked,
            rationale: "not the historical pair".to_owned(),
            next: NextDecision::RemainBlocked,
        });
        assert_eq!(
            wrong_pair.replay(verification),
            Err(ReplayActionError::Transition(TransitionError::InvalidJudgmentDecision))
        );

        let wrong_attempt = PersistedCycleAction::Judgment(PersistedJudgmentAction {
            expected_stage: CanonicalStage::Verification,
            expected_attempt_sequence: NonZeroU64::new(attempt.sequence().get() + 1)
                .expect("the test sequence remains nonzero"),
            kind: JudgmentKind::Failed,
            rationale: "historical Stage 8 failure".to_owned(),
            next: NextDecision::RemainBlocked,
        });
        assert_eq!(wrong_attempt.replay(verification), Err(ReplayActionError::AttemptMismatch));
    }

    #[test]
    fn post_judgment_recovery_control_is_code_seven_and_state_neutral() {
        let stage_two = CycleState::start()
            .apply_judgment(
                JudgmentKind::RequestAccepted,
                "request accepted",
                NextDecision::Enter(CanonicalStage::OrchestraPlan),
            )
            .expect("request transition")
            .next_state();
        let approval_wait = stage_two
            .apply_judgment(
                JudgmentKind::PlanReadyForApproval,
                "plan ready",
                NextDecision::Wait {
                    reason: WaitReason::UserApproval,
                    resume_at: CanonicalStage::UserApproval,
                },
            )
            .expect("approval wait")
            .next_state();
        let stage_three =
            approval_wait.resume_wait(WaitReason::UserApproval).expect("approval wait resumes");
        let stage_four = stage_three
            .apply_judgment(
                JudgmentKind::Approved,
                "scope approved",
                NextDecision::Enter(CanonicalStage::ImplementationPlanning),
            )
            .expect("approval transition")
            .next_state();
        let active_retry = stage_four
            .apply_judgment(
                JudgmentKind::RetryPlanning,
                "retry with preserved work",
                NextDecision::RetryCurrent,
            )
            .expect("retry transition")
            .next_state();
        let change = OutOfBandWorkspaceChange::new(OutOfBandWorkspaceChangeInput {
            actor_logical_id: "orchestra".to_owned(),
            path: "starter.md".to_owned(),
            summary: "added the approved recovery policy line".to_owned(),
            exact_patch: b"+recovery policy\n".to_vec(),
            before_file_sha256: None,
            after_file_sha256: Sha256Digest::of_payload(b"after"),
        })
        .expect("workspace change should validate");
        let recovery = PostJudgmentRecoveryEvidence::new(PostJudgmentRecoveryEvidenceInput {
            repository_root: "/repo".to_owned(),
            cycle_id: "cycle-1".to_owned(),
            stage: CanonicalStage::ImplementationPlanning,
            judged_attempt_sequence: stage_four.attempt().expect("attempt").sequence(),
            active_attempt_sequence: active_retry.attempt().expect("attempt").sequence(),
            agent_return_order: NonZeroU64::new(40).unwrap(),
            agent_return_record_id: "planning-return".to_owned(),
            agent_return_envelope_hash: Sha256Digest::of_payload(b"return"),
            judgment_order: NonZeroU64::new(41).unwrap(),
            judgment_record_id: "retry-planning-judgment".to_owned(),
            judgment_envelope_hash: Sha256Digest::of_payload(b"judgment"),
            runtime_session_id: "session-1".to_owned(),
            predecessor_root_turn_id: "root-turn-1".to_owned(),
            predecessor_termination_detail: "root exited after durable judgment".to_owned(),
            exact_recovery_checkpoint: b"{\"state\":\"blocked_restart\"}".to_vec(),
            out_of_band_workspace_changes: vec![change],
        })
        .expect("post-judgment 복구 근거 should validate");

        let action = PersistedCycleAction::control(
            active_retry,
            PersistedControlKind::PostJudgmentRecovery,
            recovery.encode(),
        )
        .expect("active delegated retry should accept 복구 근거");
        let encoded = action.encode();
        assert_eq!(encoded[14], 7);
        let decoded =
            PersistedCycleAction::decode(&encoded).expect("recovery control should round trip");
        assert_eq!(decoded, action);
        assert_eq!(decoded.replay(active_retry).expect("recovery control replay"), active_retry);
        assert_eq!(
            PersistedCycleAction::control(
                CycleState::start(),
                PersistedControlKind::PostJudgmentRecovery,
                recovery.encode(),
            ),
            Err(EvidenceValidationError::InvalidControlAction)
        );
    }

    #[test]
    fn state_fingerprints_change_across_every_structural_transition() {
        let start = CycleState::start();
        let stage_two = start
            .apply_judgment(
                JudgmentKind::RequestAccepted,
                "accepted",
                NextDecision::Enter(CanonicalStage::OrchestraPlan),
            )
            .expect("transition")
            .next_state();
        let waiting = stage_two
            .apply_judgment(
                JudgmentKind::PlanReadyForApproval,
                "ready",
                NextDecision::Wait {
                    reason: WaitReason::UserApproval,
                    resume_at: CanonicalStage::UserApproval,
                },
            )
            .expect("wait")
            .next_state();
        assert_ne!(CycleStateFingerprint::of(start), CycleStateFingerprint::of(stage_two));
        assert_ne!(CycleStateFingerprint::of(stage_two), CycleStateFingerprint::of(waiting));
    }

    #[test]
    fn blank_and_nul_identifiers_fail_without_normalization() {
        assert_eq!(
            ProvenanceRef::known("runtime_session_ref", " \t "),
            Err(EvidenceValidationError::BlankField("runtime_session_ref"))
        );
        assert_eq!(
            ProvenanceRef::known("runtime_session_ref", "bad\0session"),
            Err(EvidenceValidationError::NulByte("runtime_session_ref"))
        );
    }

    #[test]
    fn source_validation_rejects_invalid_directly_constructed_known_provenance() {
        let mut input = source(b"payload").input().clone();
        input.runtime = RuntimeProvenance::new(
            ProvenanceRef::Known("  ".to_owned()),
            ProvenanceRef::Unavailable,
            ProvenanceRef::NotApplicable,
            ProvenanceRef::NotApplicable,
            ProvenanceRef::NotApplicable,
        );

        assert_eq!(
            CanonicalSourceEnvelope::new(input, b"payload".to_vec()),
            Err(EvidenceValidationError::BlankField("runtime_session_ref"))
        );
    }

    fn codec_judgment(
        stage: CanonicalStage,
        kind: JudgmentKind,
        rationale: &str,
        next: NextDecision,
    ) -> PersistedCycleAction {
        PersistedCycleAction::Judgment(PersistedJudgmentAction {
            expected_stage: stage,
            expected_attempt_sequence: NonZeroU64::new(7).expect("test sequence is non-zero"),
            kind,
            rationale: rationale.to_owned(),
            next,
        })
    }

    fn codec_early_stop() -> PersistedCycleAction {
        let boundary = EarlyStopBoundary::new(
            Sha256Digest::of_payload(b"exact Stop raw"),
            "runtime-session-1",
            "child-turn-1",
            "019f8575-4b98-74a3-a569-8a2d8f89b28d",
            "default",
        )
        .expect("early Stop boundary should validate");
        PersistedCycleAction::DelegatedEarlyStop(Box::new(PersistedDelegatedEarlyStopAction {
            expected_stage: CanonicalStage::ImplementationPlanning,
            expected_attempt_sequence: NonZeroU64::new(7).expect("test sequence is non-zero"),
            boundary,
        }))
    }

    #[test]
    fn early_stop_action_uses_additive_tag_six_and_round_trips() {
        let action = codec_early_stop();

        let encoded = action.encode();

        assert_eq!(encoded[4], 6);
        assert_eq!(
            PersistedCycleAction::decode(&encoded).expect("early Stop action should decode"),
            action
        );
    }

    #[test]
    fn action_codec_pins_legacy_xca1_outer_tags_to_their_original_variants() {
        fn assert_legacy_tag(action: &PersistedCycleAction, legacy_tag: u8) {
            let mut frame = action.encode();
            assert_eq!(frame[4], legacy_tag, "encoder changed legacy outer tag");
            frame[4] = legacy_tag;
            assert_eq!(
                &PersistedCycleAction::decode(&frame)
                    .expect("literal legacy outer tag should remain readable"),
                action
            );
        }

        let judgment = codec_judgment(
            CanonicalStage::UserRequest,
            JudgmentKind::RequestAccepted,
            "legacy-tag-1",
            NextDecision::RetryCurrent,
        );
        let control = PersistedCycleAction::Control(PersistedControlAction {
            expected_stage: CanonicalStage::ImplementationPlanning,
            expected_attempt_sequence: NonZeroU64::new(7).expect("test sequence is non-zero"),
            kind: PersistedControlKind::Interruption,
            projection_payload: vec![1],
        });
        let correlation = crate::canonical_delegation::DelegatedDispatchCorrelation::new(
            "legacy-dispatch",
            "runtime-session-1",
            "parent-turn-1",
            "spawn_agent",
            "tool-use-1",
            "logical-agent-1",
            Sha256Digest::of_payload(b"opaque input"),
        )
        .expect("dispatch correlation should validate");
        let dispatch =
            PersistedCycleAction::DelegatedDispatch(Box::new(PersistedDelegatedDispatchAction {
                expected_stage: CanonicalStage::ImplementationPlanning,
                expected_attempt_sequence: NonZeroU64::new(7).expect("test sequence is non-zero"),
                boundary: DelegatedDispatchBoundary::pre_tool_use(
                    correlation,
                    Sha256Digest::of_payload(b"exact Pre raw"),
                ),
            }));
        let runtime_start = PersistedCycleAction::DelegatedRuntimeStart(Box::new(
            PersistedDelegatedRuntimeStartAction {
                expected_stage: CanonicalStage::ImplementationPlanning,
                expected_attempt_sequence: NonZeroU64::new(7).expect("test sequence is non-zero"),
                boundary: RuntimeStartBoundary::new(
                    Sha256Digest::of_payload(b"exact Start raw"),
                    "runtime-session-1",
                    "child-turn-1",
                    "019f8575-4b98-74a3-a569-8a2d8f89b28d",
                    "default",
                )
                .expect("runtime Start boundary should validate"),
            },
        ));

        assert_legacy_tag(&judgment, 1);
        assert_legacy_tag(&control, 3);
        assert_legacy_tag(&dispatch, 4);
        assert_legacy_tag(&runtime_start, 5);
    }

    #[test]
    fn case8_control_codec_preserves_legacy_codes_and_state_neutral_projection() {
        use crate::canonical_recovery::delegation::{
            DelegationRecoveryEvent, DelegationRecoveryEvidence,
        };
        let state = active_verification();
        let projection = DelegationRecoveryEvidence::new(
            "failure".into(),
            "injection".into(),
            Sha256Digest::of_payload(b"exact native bytes"),
            DelegationRecoveryEvent::Halt { rationale: "native evidence is incomplete".into() },
        )
        .unwrap();
        let action = PersistedCycleAction::control(
            state,
            PersistedControlKind::DelegationRecovery,
            projection.encode(),
        )
        .unwrap();
        let encoded = action.encode();
        assert_eq!(encoded[4], 3);
        assert_eq!(encoded[14], 8);
        assert_eq!(PersistedCycleAction::decode(&encoded).unwrap().replay(state).unwrap(), state);
        for (kind, code) in [
            (PersistedControlKind::CycleAuthority, 1),
            (PersistedControlKind::Interruption, 2),
            (PersistedControlKind::PermissionRequest, 3),
            (PersistedControlKind::PermissionDecision, 4),
            (PersistedControlKind::PreCompact, 5),
            (PersistedControlKind::PostCompact, 6),
            (PersistedControlKind::PostJudgmentRecovery, 7),
        ] {
            assert_eq!(super::control_kind_code(kind), code);
            assert_eq!(super::decode_control_kind(code).unwrap(), kind);
        }
        let valid = projection.encode();
        for length in 0..valid.len() {
            assert!(DelegationRecoveryEvidence::decode(&valid[..length]).is_err());
        }
        let mut trailing = valid;
        trailing.push(0);
        assert!(DelegationRecoveryEvidence::decode(&trailing).is_err());
        assert!(
            PersistedCycleAction::control(
                CycleState::start(),
                PersistedControlKind::DelegationRecovery,
                projection.encode()
            )
            .is_err()
        );
    }

    #[test]
    fn case15_runtime_recovery_codec_is_state_neutral_and_keeps_existing_codes() {
        use crate::canonical_recovery::runtime::*;
        let state = active_verification();
        let projection = RuntimeRecoveryEvidence {
            head_id: "original-head".into(),
            head_hash: Sha256Digest::of_payload(b"head envelope"),
            source_hash: Sha256Digest::of_payload(b"explicit root input"),
            event: RuntimeRecoveryEvent::RootReview(RuntimeRecoveryReview {
                authority_id: "current-owner".into(),
                injection_id: Some("original-instruction".into()),
                attempt_sequence: state.attempt().unwrap().sequence(),
                method: RuntimeRecoveryMethod::Continue,
                rationale: "continue original work".into(),
                source_evidence: "original records".into(),
                execution_evidence: "not yet established".into(),
                execution: ExecutionDisposition::Unresolved,
                effects: "inspected original artifacts".into(),
                remaining_work: "original pending work".into(),
                evidence_ids: vec!["original-instruction".into()],
            }),
        };
        let action = PersistedCycleAction::control(
            state,
            PersistedControlKind::RuntimeRecovery,
            projection.encode(),
        )
        .unwrap();
        let encoded = action.encode();
        assert_eq!(encoded[4], 3);
        assert_eq!(encoded[14], 11);
        assert_eq!(PersistedCycleAction::decode(&encoded).unwrap().replay(state).unwrap(), state);
        assert_eq!(RuntimeRecoveryEvidence::decode(&projection.encode()).unwrap(), projection);
        for code in 1..=10 {
            assert_eq!(super::control_kind_code(super::decode_control_kind(code).unwrap()), code);
        }
        let valid = projection.encode();
        for end in 0..valid.len() {
            assert!(RuntimeRecoveryEvidence::decode(&valid[..end]).is_err());
        }
        let mut trailing = valid;
        trailing.push(0);
        assert!(RuntimeRecoveryEvidence::decode(&trailing).is_err());
    }

    #[test]
    fn early_stop_action_rejects_truncated_trailing_and_corrupt_nested_xes1_frames() {
        const NESTED_LENGTH_OFFSET: usize = 14;
        const NESTED_FRAME_OFFSET: usize = 22;

        fn replace_nested_length(frame: &mut [u8], length: usize) {
            frame[NESTED_LENGTH_OFFSET..NESTED_FRAME_OFFSET].copy_from_slice(
                &u64::try_from(length).expect("test length fits u64").to_be_bytes(),
            );
        }

        fn assert_invalid_nested(frame: &[u8]) {
            assert_eq!(
                PersistedCycleAction::decode(frame),
                Err(EvidenceValidationError::InvalidDelegatedDispatchAction)
            );
        }

        let valid = codec_early_stop().encode();
        assert_eq!(valid[4], 6);
        assert_eq!(&valid[NESTED_FRAME_OFFSET..NESTED_FRAME_OFFSET + 4], b"XES1");

        for truncated_length in 0..valid.len() {
            assert!(PersistedCycleAction::decode(&valid[..truncated_length]).is_err());
        }

        let mut outer_trailing = valid.clone();
        outer_trailing.push(0);
        assert_eq!(
            PersistedCycleAction::decode(&outer_trailing),
            Err(EvidenceValidationError::InvalidActionEncoding)
        );

        let nested_length = valid.len() - NESTED_FRAME_OFFSET;
        let mut nested_truncated = valid[..valid.len() - 1].to_vec();
        replace_nested_length(&mut nested_truncated, nested_length - 1);
        assert_invalid_nested(&nested_truncated);

        let mut nested_trailing = valid.clone();
        nested_trailing.push(0);
        replace_nested_length(&mut nested_trailing, nested_length + 1);
        assert_invalid_nested(&nested_trailing);

        let mut nested_corrupt = valid;
        nested_corrupt[NESTED_FRAME_OFFSET] ^= 0xff;
        assert_invalid_nested(&nested_corrupt);
    }

    #[test]
    fn action_codec_pins_every_judgment_and_stage_wire_code() {
        let judgment_codes = [
            (JudgmentKind::RequestAccepted, 1),
            (JudgmentKind::ClarificationRequired, 2),
            (JudgmentKind::InterruptReceived, 3),
            (JudgmentKind::PlanReadyForApproval, 5),
            (JudgmentKind::PlanRevisionRequired, 6),
            (JudgmentKind::Approved, 7),
            (JudgmentKind::CorrectionRequiresStage2, 8),
            (JudgmentKind::AcceptedForCodegen, 9),
            (JudgmentKind::RetryPlanning, 10),
            (JudgmentKind::AcceptedForReview, 11),
            (JudgmentKind::RetryCodegen, 12),
            (JudgmentKind::AcceptedFixList, 13),
            (JudgmentKind::RetryReview, 14),
            (JudgmentKind::AcceptedForTest, 15),
            (JudgmentKind::RetryCorrection, 16),
            (JudgmentKind::AcceptedForReport, 17),
            (JudgmentKind::RetryTest, 18),
            (JudgmentKind::AcceptedForCloseOperations, 19),
            (JudgmentKind::RetryReport, 20),
            (JudgmentKind::Rejected, 21),
            (JudgmentKind::Stage9Complete, 22),
            (JudgmentKind::Stage9Incomplete, 23),
            (JudgmentKind::Blocked, 24),
            (JudgmentKind::Failed, 25),
            (JudgmentKind::Incomplete, 26),
            (JudgmentKind::InterruptedHandoffReady, 27),
            (JudgmentKind::FinalCloseReady, 28),
            (JudgmentKind::UserTerminated, 29),
            (JudgmentKind::VerificationCorrectionRequired, 30),
            (JudgmentKind::FailureTerminated, 31),
        ];
        for (kind, expected_code) in judgment_codes {
            let action = codec_judgment(
                CanonicalStage::UserRequest,
                kind,
                "wire-code",
                NextDecision::RetryCurrent,
            );
            let encoded = action.encode();
            assert_eq!(encoded[14], expected_code, "wrong wire code for {kind:?}");
            assert_eq!(
                PersistedCycleAction::decode(&encoded).expect("judgment code should decode"),
                action
            );
        }

        for stage in CanonicalStage::ALL {
            let action = codec_judgment(
                stage,
                JudgmentKind::RequestAccepted,
                "stage-code",
                NextDecision::RetryCurrent,
            );
            let encoded = action.encode();
            assert_eq!(encoded[5], stage.number(), "wrong wire code for {stage:?}");
            assert_eq!(
                PersistedCycleAction::decode(&encoded).expect("stage code should decode"),
                action
            );
        }
    }

    #[test]
    fn user_termination_action_round_trips_and_replays_through_the_dedicated_transition() {
        let state = CycleState::start();
        let transition = state
            .close_user_requested("the exact user requested termination")
            .expect("active work is user-closable");
        let action = PersistedCycleAction::from_transition(&transition);
        let encoded = action.encode();
        assert_eq!(encoded[14], 29);
        let decoded = PersistedCycleAction::decode(&encoded).expect("action should decode");
        assert_eq!(decoded, action);
        assert_eq!(
            decoded.replay(state).expect("dedicated user termination should replay").view(),
            CycleStateView::FinalClose
        );
    }

    #[test]
    fn action_codec_pins_every_next_decision_and_wait_reason_wire_code() {
        let next_codes = [
            (NextDecision::Enter(CanonicalStage::Verification), vec![1, 8]),
            (NextDecision::RetryCurrent, vec![2]),
            (NextDecision::ContinueReportClose, vec![3]),
            (
                NextDecision::Wait {
                    reason: WaitReason::UserClarification,
                    resume_at: CanonicalStage::UserRequest,
                },
                vec![4, 1, 1],
            ),
            (
                NextDecision::Wait {
                    reason: WaitReason::UserApproval,
                    resume_at: CanonicalStage::UserApproval,
                },
                vec![4, 2, 3],
            ),
            (NextDecision::RemainBlocked, vec![5]),
            (NextDecision::BeginInterruptedHandoff, vec![7]),
            (NextDecision::InterruptedHandoffComplete, vec![8]),
            (NextDecision::FinalClose, vec![9]),
        ];
        let rationale = "next-code";
        for (next, expected_suffix) in next_codes {
            let action = codec_judgment(
                CanonicalStage::UserRequest,
                JudgmentKind::RequestAccepted,
                rationale,
                next,
            );
            let encoded = action.encode();
            let next_offset = 23 + rationale.len();
            assert_eq!(&encoded[next_offset..], expected_suffix, "wrong wire code for {next:?}");
            assert_eq!(
                PersistedCycleAction::decode(&encoded).expect("next decision should decode"),
                action
            );
        }

        for (reason, expected_code) in
            [(WaitReason::UserClarification, 1), (WaitReason::UserApproval, 2)]
        {
            let approval_authority = DelegatedApprovalAuthority::new("scope")
                .expect("approval authority should validate")
                .encode();
            let action = PersistedCycleAction::WaitResume(PersistedWaitResumeAction {
                expected_stage: CanonicalStage::UserRequest,
                expected_attempt_sequence: NonZeroU64::MIN,
                reason,
                authority_payload: (reason == WaitReason::UserApproval)
                    .then_some(approval_authority),
            });
            let encoded = action.encode();
            assert_eq!(encoded[4], 2);
            assert_eq!(encoded[14], expected_code, "wrong wire code for {reason:?}");
            assert_eq!(
                PersistedCycleAction::decode(&encoded).expect("wait reason should decode"),
                action
            );
        }
    }

    #[test]
    fn action_codec_rejects_malformed_and_noncanonical_frames() {
        fn assert_invalid(bytes: &[u8]) {
            assert_eq!(
                PersistedCycleAction::decode(bytes),
                Err(EvidenceValidationError::InvalidActionEncoding)
            );
        }

        let valid = codec_judgment(
            CanonicalStage::UserRequest,
            JudgmentKind::RequestAccepted,
            "x",
            NextDecision::RetryCurrent,
        )
        .encode();

        for truncated_length in 0..valid.len() {
            assert_invalid(&valid[..truncated_length]);
        }

        let mut wrong_magic = valid.clone();
        wrong_magic[0] ^= 0xff;
        assert_invalid(&wrong_magic);

        let mut trailing = valid.clone();
        trailing.push(0);
        assert_invalid(&trailing);

        for (offset, invalid_tag) in [(4, 0), (5, 0), (14, 0), (24, 0)] {
            let mut invalid = valid.clone();
            invalid[offset] = invalid_tag;
            assert_invalid(&invalid);
        }

        let mut zero_sequence = valid.clone();
        zero_sequence[6..14].fill(0);
        assert_invalid(&zero_sequence);

        let mut invalid_utf8 = valid.clone();
        invalid_utf8[23] = 0xff;
        assert_invalid(&invalid_utf8);

        let blank_rationale = codec_judgment(
            CanonicalStage::UserRequest,
            JudgmentKind::RequestAccepted,
            " \t ",
            NextDecision::RetryCurrent,
        )
        .encode();
        assert_eq!(
            PersistedCycleAction::decode(&blank_rationale),
            Err(EvidenceValidationError::BlankField("rationale"))
        );

        let mut invalid_wait = codec_judgment(
            CanonicalStage::UserRequest,
            JudgmentKind::RequestAccepted,
            "wait",
            NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            },
        )
        .encode();
        let wait_offset = 23 + "wait".len();
        invalid_wait[wait_offset + 1] = 0;
        assert_invalid(&invalid_wait);
        invalid_wait[wait_offset + 1] = 2;
        invalid_wait[wait_offset + 2] = 0;
        assert_invalid(&invalid_wait);

        let mut invalid_wait_resume = PersistedCycleAction::WaitResume(PersistedWaitResumeAction {
            expected_stage: CanonicalStage::UserRequest,
            expected_attempt_sequence: NonZeroU64::MIN,
            reason: WaitReason::UserApproval,
            authority_payload: None,
        })
        .encode();
        assert_eq!(
            PersistedCycleAction::decode(&invalid_wait_resume),
            Err(EvidenceValidationError::InvalidWaitResumeClaim)
        );
        invalid_wait_resume[14] = 0;
        assert_invalid(&invalid_wait_resume);
    }

    #[test]
    fn action_codec_keeps_legacy_xca1_wait_resume_readable() {
        let legacy = [b'X', b'C', b'A', b'1', 2, 1, 0, 0, 0, 0, 0, 0, 0, 1, 2];
        let decoded = PersistedCycleAction::decode(&legacy).expect("legacy XCA1 should decode");
        let PersistedCycleAction::WaitResume(action) = decoded else {
            panic!("legacy tag 2 should remain a wait resume")
        };
        assert_eq!(action.reason(), WaitReason::UserApproval);
        assert_eq!(action.authority_payload(), None);
    }

    #[test]
    fn envelope_hash_distinguishes_provenance_status_and_related_source_order() {
        fn envelope_with_session(reference: ProvenanceRef) -> CanonicalSourceEnvelope {
            let mut input = source(b"same-payload").input().clone();
            input.runtime = RuntimeProvenance::new(
                reference,
                ProvenanceRef::Unavailable,
                ProvenanceRef::known("logical_agent_id", "orchestra").expect("known"),
                ProvenanceRef::Unavailable,
                ProvenanceRef::NotApplicable,
            );
            CanonicalSourceEnvelope::new(input, b"same-payload".to_vec()).expect("valid source")
        }

        let known = envelope_with_session(
            ProvenanceRef::known("runtime_session_ref", "session-known").expect("known"),
        );
        let unavailable = envelope_with_session(ProvenanceRef::Unavailable);
        let not_applicable = envelope_with_session(ProvenanceRef::NotApplicable);
        assert_ne!(known.envelope_hash(), unavailable.envelope_hash());
        assert_ne!(known.envelope_hash(), not_applicable.envelope_hash());
        assert_ne!(unavailable.envelope_hash(), not_applicable.envelope_hash());

        let mut first_input = source(b"same-payload").input().clone();
        first_input.related_source_record_ids = vec!["source-a".to_owned(), "source-b".to_owned()];
        let mut reversed_input = first_input.clone();
        reversed_input.related_source_record_ids.reverse();
        let first = CanonicalSourceEnvelope::new(first_input, b"same-payload".to_vec())
            .expect("ordered lineage should validate");
        let reversed = CanonicalSourceEnvelope::new(reversed_input, b"same-payload".to_vec())
            .expect("reversed lineage should validate");
        assert_ne!(first.envelope_hash(), reversed.envelope_hash());
    }

    #[test]
    fn full_source_envelope_hash_has_a_stable_v1_golden_vector() {
        let envelope = CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: "golden-record-01".to_owned(),
                cycle_id: "golden-cycle-01".to_owned(),
                source_ref: "runtime:subagent-stop:tool-99".to_owned(),
                stage: CanonicalStage::Verification,
                role: CanonicalRole::Test,
                kind: CanonicalSourceKind::AgentReturn,
                captured_at: "2026-07-17T03:04:05.123456789+09:00".to_owned(),
                runtime: RuntimeProvenance::new(
                    ProvenanceRef::known("runtime_session_ref", "session-runtime-golden")
                        .expect("known"),
                    ProvenanceRef::known("runtime_turn_ref", "turn-runtime-golden").expect("known"),
                    ProvenanceRef::known("logical_agent_id", "test-agent").expect("known"),
                    ProvenanceRef::known("runtime_agent_id", "runtime-agent-99").expect("known"),
                    ProvenanceRef::known("parent_logical_agent_id", "orchestra").expect("known"),
                ),
                related_source_record_ids: vec![
                    "source-plan-01".to_owned(),
                    "source-injection-02".to_owned(),
                ],
            },
            vec![0x00, 0xff, b'\r', b'\n', 0x80, b'X'],
        )
        .expect("golden source should validate");

        assert_eq!(
            envelope.envelope_hash().to_string(),
            "d15d571db7cd04df394d51097bd891770d409064de06eb02de8689465d656f52"
        );
    }
}
