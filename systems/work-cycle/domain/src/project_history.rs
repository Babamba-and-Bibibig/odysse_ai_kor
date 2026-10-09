//! Deterministic first-admission identity and reducer contracts.
//!
//! This module owns the first formal-admission domain values only. It does not open databases,
//! inspect repositories, read clocks, or mutate hook/runtime state.

mod first_admission_bundle;
mod first_admission_codec;
mod first_admission_head;
mod first_admission_projection;
mod first_admission_provenance;
mod first_admission_storage;
mod lifecycle;
mod lifecycle_projection;
mod projection_codec;
mod stage9_projection;

pub use first_admission_bundle::{
    FirstAdmissionBundleV1, FirstAdmissionDispositionError, FirstAdmissionDispositionV1,
    FirstAdmissionHeadV1, FirstAdmissionStoredIntegrityError, FirstAdmissionStoredV1,
    evaluate_first_admission_v1,
};
pub use first_admission_codec::FirstAdmissionPayloadV1;
pub use first_admission_projection::{
    FirstAdmissionProjectionSetV1, first_admission_projection_crosswalk_v1,
};
use first_admission_storage::FirstAdmissionEventEnvelopeV1;
pub use first_admission_storage::{FirstAdmissionStorageBytesV1, open_first_admission_stored_v1};
pub use lifecycle::{
    CANONICAL_EVIDENCE_APPLICATION_ID_V1, CANONICAL_EVIDENCE_USER_VERSION_V1, CanonicalAnchorV1,
    CanonicalDatabaseIdentityV1, ContinuationDetectionModeV1, CycleContinuationProjectionV1,
    LifecycleApplyV1, LifecycleDispositionV1, LifecycleEventKindV1, LifecycleEventV1,
    LifecyclePhaseV1, LifecycleStageV1, OrdinaryLifecycleBoundaryV1,
    OrdinaryLifecycleObservationV1, OrdinaryStageRowObservationV1, ProjectHistoryLifecycleError,
    ProjectHistoryLifecycleV1, ReportableStageV1, STAGE9_RENDERER_FORMAT_VERSION_V2,
    SegmentPauseV1, Stage9ArtifactSetV1, Stage9PublicationInputIdentityV1,
    Stage9PublicationInputV1, Stage9SnapshotV1, StageAttemptV1, TerminalBoundV1,
    TerminalPreparationBasisV1, TerminalPreparedV1,
};
pub use lifecycle_projection::ProjectHistoryProjectionRowsV1;
pub use projection_codec::{
    FirstAdmissionProjectionKindV1, FirstAdmissionProjectionV1, ProjectHistoryProjectionColumnsV1,
    ProjectHistoryProjectionRowV1,
};

use std::fmt;

use crate::canonical_evidence::Sha256Digest;

const CODEC_VERSION: u16 = 1;
const PROVIDER_USER_PROMPT_SUBMIT: u16 = 1;
const ORIGIN_SEGMENT_KIND: u16 = 1;
const ANCHOR_ROLE_SEGMENT_ENTRY: u16 = 1;

const FIRST_ADMISSION_BOUNDARY_DOMAIN: &[u8] = b"xavi.first-formal-admission-boundary.v1";
const PROJECT_ID_DOMAIN: &[u8] = b"xavi.bootstrap-project-id.v1";
const ORIGIN_SEGMENT_ID_DOMAIN: &[u8] = b"xavi.origin-cycle-segment-id.v1";
const CONTINUATION_SEGMENT_ID_DOMAIN: &[u8] = b"xavi.continuation-cycle-segment-id.v1";
const PROJECT_EVENT_ID_DOMAIN: &[u8] = b"xavi.project-event-id.v1";
const PROJECT_REGISTERED_BOUNDARY_DOMAIN: &[u8] = b"xavi.project-registered-boundary.v1";
const FORMAL_SESSION_BOUNDARY_DOMAIN: &[u8] = b"xavi.first-formal-session-observed-boundary.v1";
const LOGICAL_CYCLE_BOUNDARY_DOMAIN: &[u8] = b"xavi.first-logical-cycle-opened-boundary.v1";
const STATE_CODEC_DOMAIN: &[u8] = b"xavi.project-history-state.v1";
const STATE_DIGEST_DOMAIN: &[u8] = b"xavi.project-history-state-digest.v1";

/// The three project-event kinds admitted by the first-admission reducer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FirstAdmissionEventKind {
    /// Registers the project identity.
    ProjectRegistered,
    /// Registers the first formal runtime session.
    FormalSessionObserved,
    /// Opens the first logical cycle and its origin segment.
    LogicalCycleOpened,
}

impl FirstAdmissionEventKind {
    pub(crate) const fn code(self) -> u16 {
        match self {
            Self::ProjectRegistered => 1,
            Self::FormalSessionObserved => 2,
            Self::LogicalCycleOpened => 3,
        }
    }

    pub(crate) const fn from_code(code: u16) -> Option<Self> {
        match code {
            1 => Some(Self::ProjectRegistered),
            2 => Some(Self::FormalSessionObserved),
            3 => Some(Self::LogicalCycleOpened),
            _ => None,
        }
    }
}

/// Deterministic identities for one first formal admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstAdmissionIdsV1 {
    boundary_id: String,
    boundary_digest: Sha256Digest,
    project_id: String,
    origin_segment_id: String,
    project_registered_event_id: String,
    formal_session_observed_event_id: String,
    logical_cycle_opened_event_id: String,
}

impl FirstAdmissionIdsV1 {
    /// Derives all first-admission IDs from stable provider and canonical identities.
    ///
    /// # Errors
    /// Returns an error for blank or NUL-containing identity text.
    pub fn derive(
        runtime_session_id: &str,
        runtime_turn_id: &str,
        logical_cycle_id: &str,
    ) -> Result<Self, ProjectHistoryError> {
        validate_text("runtime_session_id", runtime_session_id)?;
        validate_text("runtime_turn_id", runtime_turn_id)?;
        validate_text("logical_cycle_id", logical_cycle_id)?;

        let boundary_bytes = encode_fields(&[
            FIRST_ADMISSION_BOUNDARY_DOMAIN,
            &CODEC_VERSION.to_be_bytes(),
            &PROVIDER_USER_PROMPT_SUBMIT.to_be_bytes(),
            runtime_session_id.as_bytes(),
            runtime_turn_id.as_bytes(),
        ]);
        let boundary_digest = Sha256Digest::of_payload(&boundary_bytes);
        let boundary_id = prefixed_id("admission-v1-", boundary_digest);

        let project_digest = Sha256Digest::of_payload(&encode_fields(&[
            PROJECT_ID_DOMAIN,
            &CODEC_VERSION.to_be_bytes(),
            boundary_digest.as_bytes(),
        ]));
        let project_id = prefixed_id("project-v1-", project_digest);

        let origin_segment_digest = Sha256Digest::of_payload(&encode_fields(&[
            ORIGIN_SEGMENT_ID_DOMAIN,
            &CODEC_VERSION.to_be_bytes(),
            project_id.as_bytes(),
            logical_cycle_id.as_bytes(),
            runtime_session_id.as_bytes(),
            &ORIGIN_SEGMENT_KIND.to_be_bytes(),
        ]));
        let origin_segment_id = prefixed_id("segment-v1-", origin_segment_digest);

        let project_registered_boundary = encode_fields(&[
            PROJECT_REGISTERED_BOUNDARY_DOMAIN,
            &CODEC_VERSION.to_be_bytes(),
            boundary_digest.as_bytes(),
        ]);
        let formal_session_boundary = encode_fields(&[
            FORMAL_SESSION_BOUNDARY_DOMAIN,
            &CODEC_VERSION.to_be_bytes(),
            runtime_session_id.as_bytes(),
        ]);
        let logical_cycle_boundary = encode_fields(&[
            LOGICAL_CYCLE_BOUNDARY_DOMAIN,
            &CODEC_VERSION.to_be_bytes(),
            logical_cycle_id.as_bytes(),
        ]);

        Ok(Self {
            boundary_id,
            boundary_digest,
            project_registered_event_id: derive_event_id(
                &project_id,
                FirstAdmissionEventKind::ProjectRegistered,
                &project_registered_boundary,
            ),
            formal_session_observed_event_id: derive_event_id(
                &project_id,
                FirstAdmissionEventKind::FormalSessionObserved,
                &formal_session_boundary,
            ),
            logical_cycle_opened_event_id: derive_event_id(
                &project_id,
                FirstAdmissionEventKind::LogicalCycleOpened,
                &logical_cycle_boundary,
            ),
            project_id,
            origin_segment_id,
        })
    }

    /// Returns the stable first-admission boundary ID.
    #[must_use]
    pub fn boundary_id(&self) -> &str {
        &self.boundary_id
    }

    /// Returns the raw first-admission boundary digest.
    #[must_use]
    pub const fn boundary_digest(&self) -> Sha256Digest {
        self.boundary_digest
    }

    /// Returns the derived project ID.
    #[must_use]
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    /// Returns the deterministic origin-segment ID.
    #[must_use]
    pub fn origin_segment_id(&self) -> &str {
        &self.origin_segment_id
    }

    /// Returns the `ProjectRegistered` event ID.
    #[must_use]
    pub fn project_registered_event_id(&self) -> &str {
        &self.project_registered_event_id
    }

    /// Returns the first `FormalSessionObserved` event ID.
    #[must_use]
    pub fn formal_session_observed_event_id(&self) -> &str {
        &self.formal_session_observed_event_id
    }

    /// Returns the first `LogicalCycleOpened` event ID.
    #[must_use]
    pub fn logical_cycle_opened_event_id(&self) -> &str {
        &self.logical_cycle_opened_event_id
    }
}

/// Logical segment-entry values consumed by the first-admission reducer.
///
/// This remains the reducer's validated logical input, not the durable payload type itself.
/// `FirstAdmissionPayloadV1` wraps these values; durable envelope and store construction remain
/// outside this domain slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentEntryInputV1 {
    record_id: String,
    cycle_order: u64,
    envelope_hash: Sha256Digest,
    after_state_hash: Sha256Digest,
    prefix_digest_version: u16,
    prefix_digest: Sha256Digest,
}

impl SegmentEntryInputV1 {
    /// Creates exact logical values for the origin segment entry anchor.
    ///
    /// # Errors
    /// Returns an error for blank text, NUL text, zero order, or a non-V1 prefix version.
    pub fn new(
        canonical_record_id: impl Into<String>,
        canonical_cycle_order: u64,
        canonical_envelope_hash: Sha256Digest,
        canonical_after_state_hash: Sha256Digest,
        canonical_prefix_digest_version: u16,
        canonical_prefix_digest: Sha256Digest,
    ) -> Result<Self, ProjectHistoryError> {
        let value = Self {
            record_id: canonical_record_id.into(),
            cycle_order: canonical_cycle_order,
            envelope_hash: canonical_envelope_hash,
            after_state_hash: canonical_after_state_hash,
            prefix_digest_version: canonical_prefix_digest_version,
            prefix_digest: canonical_prefix_digest,
        };
        validate_text("canonical_record_id", &value.record_id)?;
        if value.cycle_order == 0 || value.prefix_digest_version != CODEC_VERSION {
            return Err(ProjectHistoryError::ZeroSequenceOrVersion);
        }
        Ok(value)
    }

    /// Returns the first canonical request record ID.
    #[must_use]
    pub fn canonical_record_id(&self) -> &str {
        &self.record_id
    }

    /// Returns the first canonical request order.
    #[must_use]
    pub const fn canonical_cycle_order(&self) -> u64 {
        self.cycle_order
    }

    /// Returns the first canonical request envelope hash.
    #[must_use]
    pub const fn canonical_envelope_hash(&self) -> Sha256Digest {
        self.envelope_hash
    }

    /// Returns the canonical cycle after-state hash at the entry anchor.
    #[must_use]
    pub const fn canonical_after_state_hash(&self) -> Sha256Digest {
        self.after_state_hash
    }

    /// Returns the canonical prefix-digest format version.
    #[must_use]
    pub const fn canonical_prefix_digest_version(&self) -> u16 {
        self.prefix_digest_version
    }

    /// Returns the canonical prefix digest at the entry anchor.
    #[must_use]
    pub const fn canonical_prefix_digest(&self) -> Sha256Digest {
        self.prefix_digest
    }
}

/// A formal runtime session retained in project-history state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormalSessionStateV1 {
    runtime_session_id: String,
    project_session_sequence: u64,
}

impl FormalSessionStateV1 {
    /// Returns the runtime session identity.
    #[must_use]
    pub fn runtime_session_id(&self) -> &str {
        &self.runtime_session_id
    }

    /// Returns the project-local session sequence.
    #[must_use]
    pub const fn project_session_sequence(&self) -> u64 {
        self.project_session_sequence
    }
}

/// A logical work cycle retained in project-history state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogicalCycleStateV1 {
    logical_cycle_id: String,
    project_cycle_sequence: u64,
}

impl LogicalCycleStateV1 {
    /// Returns the logical cycle identity.
    #[must_use]
    pub fn logical_cycle_id(&self) -> &str {
        &self.logical_cycle_id
    }

    /// Returns the project-local cycle sequence.
    #[must_use]
    pub const fn project_cycle_sequence(&self) -> u64 {
        self.project_cycle_sequence
    }
}

/// A runtime-session segment of one logical work cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CycleSegmentStateV1 {
    segment_id: String,
    logical_cycle_id: String,
    runtime_session_id: String,
    session_work_sequence: u64,
    cycle_segment_sequence: u64,
    continued_from_segment_id: Option<String>,
}

impl CycleSegmentStateV1 {
    /// Returns the segment identity.
    #[must_use]
    pub fn segment_id(&self) -> &str {
        &self.segment_id
    }

    /// Returns the owning logical cycle identity.
    #[must_use]
    pub fn logical_cycle_id(&self) -> &str {
        &self.logical_cycle_id
    }

    /// Returns the observing runtime session identity.
    #[must_use]
    pub fn runtime_session_id(&self) -> &str {
        &self.runtime_session_id
    }

    /// Returns the session-local work sequence.
    #[must_use]
    pub const fn session_work_sequence(&self) -> u64 {
        self.session_work_sequence
    }

    /// Returns the cycle-local segment sequence.
    #[must_use]
    pub const fn cycle_segment_sequence(&self) -> u64 {
        self.cycle_segment_sequence
    }

    /// Returns the preceding segment for a continuation.
    #[must_use]
    pub fn continued_from_segment_id(&self) -> Option<&str> {
        self.continued_from_segment_id.as_deref()
    }
}

/// Canonical entry anchor retained for one cycle segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentEntryAnchorStateV1 {
    logical_cycle_id: String,
    segment_id: String,
    canonical_record_id: String,
    canonical_cycle_order: u64,
    canonical_envelope_hash: Sha256Digest,
    canonical_after_state_hash: Sha256Digest,
    canonical_prefix_digest_version: u16,
    canonical_prefix_digest: Sha256Digest,
}

impl SegmentEntryAnchorStateV1 {
    /// Returns the anchored logical cycle.
    #[must_use]
    pub fn logical_cycle_id(&self) -> &str {
        &self.logical_cycle_id
    }

    /// Returns the anchored segment.
    #[must_use]
    pub fn segment_id(&self) -> &str {
        &self.segment_id
    }

    /// Returns the canonical record ID.
    #[must_use]
    pub fn canonical_record_id(&self) -> &str {
        &self.canonical_record_id
    }

    /// Returns the canonical cycle order.
    #[must_use]
    pub const fn canonical_cycle_order(&self) -> u64 {
        self.canonical_cycle_order
    }

    /// Returns the canonical envelope hash.
    #[must_use]
    pub const fn canonical_envelope_hash(&self) -> Sha256Digest {
        self.canonical_envelope_hash
    }

    /// Returns the canonical cycle after-state hash.
    #[must_use]
    pub const fn canonical_after_state_hash(&self) -> Sha256Digest {
        self.canonical_after_state_hash
    }

    /// Returns the canonical prefix-digest version.
    #[must_use]
    pub const fn canonical_prefix_digest_version(&self) -> u16 {
        self.canonical_prefix_digest_version
    }

    /// Returns the canonical prefix digest.
    #[must_use]
    pub const fn canonical_prefix_digest(&self) -> Sha256Digest {
        self.canonical_prefix_digest
    }
}

/// A validated logical input for one first-admission reducer transition.
///
/// This is deliberately not the durable project-event envelope. The later storage slice must
/// construct it only after exact event bytes and replay disposition have been validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstAdmissionReducerInputV1 {
    transition: FirstAdmissionTransitionV1,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FirstAdmissionTransitionV1 {
    ProjectRegistered {
        project_id: String,
    },
    FormalSessionObserved {
        project_id: String,
        runtime_session_id: String,
    },
    LogicalCycleOpened {
        project_id: String,
        runtime_session_id: String,
        logical_cycle_id: String,
        segment_id: String,
        anchor: SegmentEntryInputV1,
    },
}

impl FirstAdmissionReducerInputV1 {
    /// Creates a validated `ProjectRegistered` transition input.
    ///
    /// # Errors
    /// Returns an error for invalid identity text.
    pub fn project_registered(project_id: impl Into<String>) -> Result<Self, ProjectHistoryError> {
        let project_id = project_id.into();
        validate_text("project_id", &project_id)?;
        Ok(Self { transition: FirstAdmissionTransitionV1::ProjectRegistered { project_id } })
    }

    /// Creates a validated `FormalSessionObserved` transition input.
    ///
    /// # Errors
    /// Returns an error for invalid identity text.
    pub fn formal_session_observed(
        project_id: impl Into<String>,
        runtime_session_id: impl Into<String>,
    ) -> Result<Self, ProjectHistoryError> {
        let project_id = project_id.into();
        let runtime_session_id = runtime_session_id.into();
        validate_text("project_id", &project_id)?;
        validate_text("runtime_session_id", &runtime_session_id)?;
        Ok(Self {
            transition: FirstAdmissionTransitionV1::FormalSessionObserved {
                project_id,
                runtime_session_id,
            },
        })
    }

    /// Creates a validated `LogicalCycleOpened` transition input.
    ///
    /// # Errors
    /// Returns an error for invalid identity text.
    pub fn logical_cycle_opened(
        project_id: impl Into<String>,
        runtime_session_id: impl Into<String>,
        logical_cycle_id: impl Into<String>,
        segment_id: impl Into<String>,
        anchor: SegmentEntryInputV1,
    ) -> Result<Self, ProjectHistoryError> {
        let project_id = project_id.into();
        let runtime_session_id = runtime_session_id.into();
        let logical_cycle_id = logical_cycle_id.into();
        let segment_id = segment_id.into();
        validate_text("project_id", &project_id)?;
        validate_text("runtime_session_id", &runtime_session_id)?;
        validate_text("logical_cycle_id", &logical_cycle_id)?;
        validate_text("segment_id", &segment_id)?;
        Ok(Self {
            transition: FirstAdmissionTransitionV1::LogicalCycleOpened {
                project_id,
                runtime_session_id,
                logical_cycle_id,
                segment_id,
                anchor,
            },
        })
    }
}

/// Canonical reducer state for the first project-history admission.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProjectHistoryStateV1 {
    registered_project_id: Option<String>,
    formal_sessions: Vec<FormalSessionStateV1>,
    logical_cycles: Vec<LogicalCycleStateV1>,
    segments: Vec<CycleSegmentStateV1>,
    segment_entry_anchors: Vec<SegmentEntryAnchorStateV1>,
}

impl ProjectHistoryStateV1 {
    /// Returns the empty project-scoped genesis state.
    #[must_use]
    pub const fn genesis() -> Self {
        Self {
            registered_project_id: None,
            formal_sessions: Vec::new(),
            logical_cycles: Vec::new(),
            segments: Vec::new(),
            segment_entry_anchors: Vec::new(),
        }
    }

    /// Returns the registered project identity.
    #[must_use]
    pub fn registered_project_id(&self) -> Option<&str> {
        self.registered_project_id.as_deref()
    }

    /// Returns formal sessions in canonical project sequence.
    #[must_use]
    pub fn formal_sessions(&self) -> &[FormalSessionStateV1] {
        &self.formal_sessions
    }

    /// Returns logical cycles in canonical project sequence.
    #[must_use]
    pub fn logical_cycles(&self) -> &[LogicalCycleStateV1] {
        &self.logical_cycles
    }

    /// Returns segments in canonical cycle/segment sequence.
    #[must_use]
    pub fn segments(&self) -> &[CycleSegmentStateV1] {
        &self.segments
    }

    /// Returns one canonical entry anchor per segment in segment order.
    #[must_use]
    pub fn segment_entry_anchors(&self) -> &[SegmentEntryAnchorStateV1] {
        &self.segment_entry_anchors
    }

    /// Applies one of the three first-admission reducer inputs as a pure transition.
    ///
    /// # Errors
    /// Returns an error unless the candidate project and input are the exact next legal transition.
    pub fn apply(
        &self,
        candidate_project_id: &str,
        input: &FirstAdmissionReducerInputV1,
    ) -> Result<Self, ProjectHistoryError> {
        self.validate()?;
        validate_text("candidate_project_id", candidate_project_id)?;
        let input_project_id = match &input.transition {
            FirstAdmissionTransitionV1::ProjectRegistered { project_id }
            | FirstAdmissionTransitionV1::FormalSessionObserved { project_id, .. }
            | FirstAdmissionTransitionV1::LogicalCycleOpened { project_id, .. } => project_id,
        };
        if input_project_id != candidate_project_id {
            return Err(ProjectHistoryError::IllegalTransition);
        }
        match &input.transition {
            FirstAdmissionTransitionV1::ProjectRegistered { project_id } => {
                if self.registered_project_id.is_some()
                    || !self.formal_sessions.is_empty()
                    || !self.logical_cycles.is_empty()
                    || !self.segments.is_empty()
                    || !self.segment_entry_anchors.is_empty()
                {
                    return Err(ProjectHistoryError::IllegalTransition);
                }
                let mut next = self.clone();
                next.registered_project_id = Some(project_id.clone());
                next.validate()?;
                Ok(next)
            }
            FirstAdmissionTransitionV1::FormalSessionObserved {
                project_id,
                runtime_session_id,
            } => {
                if self.registered_project_id.as_deref() != Some(project_id)
                    || !self.formal_sessions.is_empty()
                    || !self.logical_cycles.is_empty()
                    || !self.segments.is_empty()
                    || !self.segment_entry_anchors.is_empty()
                {
                    return Err(ProjectHistoryError::IllegalTransition);
                }
                let mut next = self.clone();
                next.formal_sessions.push(FormalSessionStateV1 {
                    runtime_session_id: runtime_session_id.clone(),
                    project_session_sequence: 1,
                });
                next.validate()?;
                Ok(next)
            }
            FirstAdmissionTransitionV1::LogicalCycleOpened {
                project_id,
                runtime_session_id,
                logical_cycle_id,
                segment_id,
                anchor,
            } => {
                if self.registered_project_id.as_deref() != Some(project_id)
                    || self.formal_sessions.as_slice()
                        != [FormalSessionStateV1 {
                            runtime_session_id: runtime_session_id.clone(),
                            project_session_sequence: 1,
                        }]
                    || !self.logical_cycles.is_empty()
                    || !self.segments.is_empty()
                    || !self.segment_entry_anchors.is_empty()
                    || derive_origin_segment_id(project_id, logical_cycle_id, runtime_session_id)
                        != *segment_id
                {
                    return Err(ProjectHistoryError::IllegalTransition);
                }

                let mut next = self.clone();
                next.logical_cycles.push(LogicalCycleStateV1 {
                    logical_cycle_id: logical_cycle_id.clone(),
                    project_cycle_sequence: 1,
                });
                next.segments.push(CycleSegmentStateV1 {
                    segment_id: segment_id.clone(),
                    logical_cycle_id: logical_cycle_id.clone(),
                    runtime_session_id: runtime_session_id.clone(),
                    session_work_sequence: 1,
                    cycle_segment_sequence: 1,
                    continued_from_segment_id: None,
                });
                next.segment_entry_anchors.push(SegmentEntryAnchorStateV1 {
                    logical_cycle_id: logical_cycle_id.clone(),
                    segment_id: segment_id.clone(),
                    canonical_record_id: anchor.record_id.clone(),
                    canonical_cycle_order: anchor.cycle_order,
                    canonical_envelope_hash: anchor.envelope_hash,
                    canonical_after_state_hash: anchor.after_state_hash,
                    canonical_prefix_digest_version: anchor.prefix_digest_version,
                    canonical_prefix_digest: anchor.prefix_digest,
                });
                next.validate()?;
                Ok(next)
            }
        }
    }

    /// Encodes the exact canonical state bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        debug_assert!(self.validate().is_ok());
        encode_fields(&[
            STATE_CODEC_DOMAIN,
            &CODEC_VERSION.to_be_bytes(),
            &encode_optional_text(self.registered_project_id.as_deref()),
            &encode_list(self.formal_sessions.iter().map(encode_formal_session)),
            &encode_list(self.logical_cycles.iter().map(encode_logical_cycle)),
            &encode_list(self.segments.iter().map(encode_segment)),
            &encode_list(self.segment_entry_anchors.iter().map(encode_anchor)),
        ])
    }

    /// Decodes strict canonical state bytes and validates all references and ordering.
    ///
    /// # Errors
    /// Returns an error for malformed bytes or an invalid state relationship.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProjectHistoryError> {
        let mut reader = FieldReader::new(bytes);
        expect_exact(reader.field(1)?, STATE_CODEC_DOMAIN)?;
        expect_u16(reader.field(2)?, CODEC_VERSION)?;
        let value = Self {
            registered_project_id: decode_optional_text("registered_project_id", reader.field(3)?)?,
            formal_sessions: decode_list(reader.field(4)?, decode_formal_session)?,
            logical_cycles: decode_list(reader.field(5)?, decode_logical_cycle)?,
            segments: decode_list(reader.field(6)?, decode_segment)?,
            segment_entry_anchors: decode_list(reader.field(7)?, decode_anchor)?,
        };
        reader.finish()?;
        value.validate()?;
        ensure_canonical(bytes, &value.encode())?;
        Ok(value)
    }

    /// Computes the project-scoped reducer digest for this exact state.
    ///
    /// # Errors
    /// Returns an error for invalid or mismatched project identity text.
    pub fn digest(&self, candidate_project_id: &str) -> Result<Sha256Digest, ProjectHistoryError> {
        validate_text("candidate_project_id", candidate_project_id)?;
        if self
            .registered_project_id
            .as_deref()
            .is_some_and(|registered| registered != candidate_project_id)
        {
            return Err(ProjectHistoryError::InvalidState);
        }
        Ok(Sha256Digest::of_payload(&encode_fields(&[
            STATE_DIGEST_DOMAIN,
            &CODEC_VERSION.to_be_bytes(),
            candidate_project_id.as_bytes(),
            &self.encode(),
        ])))
    }

    fn validate(&self) -> Result<(), ProjectHistoryError> {
        if let Some(project_id) = &self.registered_project_id {
            validate_text("registered_project_id", project_id)?;
        } else if !self.formal_sessions.is_empty()
            || !self.logical_cycles.is_empty()
            || !self.segments.is_empty()
            || !self.segment_entry_anchors.is_empty()
        {
            return Err(ProjectHistoryError::InvalidState);
        }

        validate_sessions(&self.formal_sessions)?;
        validate_cycles(&self.logical_cycles)?;
        validate_segments(&self.formal_sessions, &self.logical_cycles, &self.segments)?;
        validate_anchors(&self.logical_cycles, &self.segments, &self.segment_entry_anchors)
    }
}

/// Failure to construct, encode, decode, or reduce project-history values.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProjectHistoryError {
    /// Required text was empty or whitespace only.
    Blank(&'static str),
    /// Required text contained NUL.
    Nul(&'static str),
    /// Bytes did not use the exact canonical encoding.
    InvalidEncoding,
    /// A sequence was zero or a version was not the exact supported version.
    ZeroSequenceOrVersion,
    /// State relationships, uniqueness, or canonical order were invalid.
    InvalidState,
    /// The event was not the exact next legal reducer transition.
    IllegalTransition,
}

impl fmt::Display for ProjectHistoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blank(field) => write!(formatter, "{field}는 비어 있을 수 없습니다"),
            Self::Nul(field) => write!(formatter, "{field}에 NUL이 포함될 수 없습니다"),
            Self::InvalidEncoding => formatter.write_str("프로젝트 이력 인코딩이 올바르지 않습니다"),
            Self::ZeroSequenceOrVersion => {
                formatter.write_str("프로젝트 이력 순번 또는 버전이 올바르지 않습니다")
            }
            Self::InvalidState => formatter.write_str("프로젝트 이력 상태가 올바르지 않습니다"),
            Self::IllegalTransition => formatter.write_str("허용되지 않는 프로젝트 이력 전이입니다"),
        }
    }
}

impl std::error::Error for ProjectHistoryError {}

fn derive_origin_segment_id(
    project_id: &str,
    logical_cycle_id: &str,
    runtime_session_id: &str,
) -> String {
    let digest = Sha256Digest::of_payload(&encode_fields(&[
        ORIGIN_SEGMENT_ID_DOMAIN,
        &CODEC_VERSION.to_be_bytes(),
        project_id.as_bytes(),
        logical_cycle_id.as_bytes(),
        runtime_session_id.as_bytes(),
        &ORIGIN_SEGMENT_KIND.to_be_bytes(),
    ]));
    prefixed_id("segment-v1-", digest)
}

fn derive_event_id(
    project_id: &str,
    kind: FirstAdmissionEventKind,
    stable_boundary: &[u8],
) -> String {
    derive_project_event_id_v1(project_id, kind.code(), stable_boundary)
}

pub(crate) fn derive_project_event_id_v1(
    project_id: &str,
    kind_code: u16,
    stable_boundary: &[u8],
) -> String {
    let digest = Sha256Digest::of_payload(&encode_fields(&[
        PROJECT_EVENT_ID_DOMAIN,
        &CODEC_VERSION.to_be_bytes(),
        project_id.as_bytes(),
        &kind_code.to_be_bytes(),
        stable_boundary,
    ]));
    prefixed_id("event-v1-", digest)
}

pub(crate) fn derive_continuation_segment_id_v1(
    project_id: &str,
    logical_cycle_id: &str,
    previous_segment_id: &str,
    destination_session_id: &str,
    destination_turn_id: &str,
) -> String {
    let digest = Sha256Digest::of_payload(&encode_fields(&[
        CONTINUATION_SEGMENT_ID_DOMAIN,
        &CODEC_VERSION.to_be_bytes(),
        project_id.as_bytes(),
        logical_cycle_id.as_bytes(),
        previous_segment_id.as_bytes(),
        destination_session_id.as_bytes(),
        destination_turn_id.as_bytes(),
    ]));
    prefixed_id("segment-v1-", digest)
}

fn prefixed_id(prefix: &str, digest: Sha256Digest) -> String {
    format!("{prefix}{digest}")
}

fn validate_sessions(sessions: &[FormalSessionStateV1]) -> Result<(), ProjectHistoryError> {
    for (index, session) in sessions.iter().enumerate() {
        validate_text("runtime_session_id", &session.runtime_session_id)?;
        let expected_sequence =
            u64::try_from(index + 1).map_err(|_| ProjectHistoryError::InvalidState)?;
        if session.project_session_sequence != expected_sequence
            || sessions[..index]
                .iter()
                .any(|other| other.runtime_session_id == session.runtime_session_id)
        {
            return Err(ProjectHistoryError::InvalidState);
        }
    }
    Ok(())
}

fn validate_cycles(cycles: &[LogicalCycleStateV1]) -> Result<(), ProjectHistoryError> {
    for (index, cycle) in cycles.iter().enumerate() {
        validate_text("logical_cycle_id", &cycle.logical_cycle_id)?;
        let expected_sequence =
            u64::try_from(index + 1).map_err(|_| ProjectHistoryError::InvalidState)?;
        if cycle.project_cycle_sequence != expected_sequence
            || cycles[..index].iter().any(|other| other.logical_cycle_id == cycle.logical_cycle_id)
        {
            return Err(ProjectHistoryError::InvalidState);
        }
    }
    Ok(())
}

fn validate_segments(
    sessions: &[FormalSessionStateV1],
    cycles: &[LogicalCycleStateV1],
    segments: &[CycleSegmentStateV1],
) -> Result<(), ProjectHistoryError> {
    let mut previous_order = None;
    for (index, segment) in segments.iter().enumerate() {
        validate_text("segment_id", &segment.segment_id)?;
        validate_text("logical_cycle_id", &segment.logical_cycle_id)?;
        validate_text("runtime_session_id", &segment.runtime_session_id)?;
        let cycle_sequence = cycles
            .iter()
            .find(|cycle| cycle.logical_cycle_id == segment.logical_cycle_id)
            .map(|cycle| cycle.project_cycle_sequence)
            .ok_or(ProjectHistoryError::InvalidState)?;
        let expected_session_sequence = u64::try_from(
            segments[..index]
                .iter()
                .filter(|previous| previous.runtime_session_id == segment.runtime_session_id)
                .count()
                + 1,
        )
        .map_err(|_| ProjectHistoryError::InvalidState)?;
        let expected_cycle_sequence = u64::try_from(
            segments[..index]
                .iter()
                .filter(|previous| previous.logical_cycle_id == segment.logical_cycle_id)
                .count()
                + 1,
        )
        .map_err(|_| ProjectHistoryError::InvalidState)?;
        if !sessions.iter().any(|session| session.runtime_session_id == segment.runtime_session_id)
            || segment.session_work_sequence != expected_session_sequence
            || segment.cycle_segment_sequence != expected_cycle_sequence
            || segments[..index].iter().any(|other| {
                other.segment_id == segment.segment_id
                    || (other.runtime_session_id == segment.runtime_session_id
                        && other.session_work_sequence == segment.session_work_sequence)
                    || (other.logical_cycle_id == segment.logical_cycle_id
                        && other.cycle_segment_sequence == segment.cycle_segment_sequence)
            })
        {
            return Err(ProjectHistoryError::InvalidState);
        }
        let order = (cycle_sequence, segment.cycle_segment_sequence);
        if previous_order.is_some_and(|previous| previous >= order) {
            return Err(ProjectHistoryError::InvalidState);
        }
        previous_order = Some(order);

        if let Some(previous_segment_id) = segment.continued_from_segment_id.as_deref() {
            validate_text("continued_from_segment_id", previous_segment_id)?;
        }
        let expected_predecessor = segments[..index].iter().find(|previous| {
            previous.logical_cycle_id == segment.logical_cycle_id
                && previous
                    .cycle_segment_sequence
                    .checked_add(1)
                    .is_some_and(|sequence| sequence == segment.cycle_segment_sequence)
        });
        if match expected_predecessor {
            None => segment.continued_from_segment_id.is_some(),
            Some(previous) => {
                segment.continued_from_segment_id.as_deref() != Some(previous.segment_id.as_str())
            }
        } {
            return Err(ProjectHistoryError::InvalidState);
        }
    }
    Ok(())
}

fn validate_anchors(
    cycles: &[LogicalCycleStateV1],
    segments: &[CycleSegmentStateV1],
    anchors: &[SegmentEntryAnchorStateV1],
) -> Result<(), ProjectHistoryError> {
    if anchors.len() != segments.len() {
        return Err(ProjectHistoryError::InvalidState);
    }
    if cycles.iter().any(|cycle| {
        !segments.iter().any(|segment| segment.logical_cycle_id == cycle.logical_cycle_id)
    }) {
        return Err(ProjectHistoryError::InvalidState);
    }
    for (segment, anchor) in segments.iter().zip(anchors) {
        validate_text("canonical_record_id", &anchor.canonical_record_id)?;
        if anchor.logical_cycle_id != segment.logical_cycle_id
            || anchor.segment_id != segment.segment_id
            || anchor.canonical_cycle_order == 0
            || anchor.canonical_prefix_digest_version != CODEC_VERSION
            || !cycles.iter().any(|cycle| cycle.logical_cycle_id == anchor.logical_cycle_id)
        {
            return Err(ProjectHistoryError::InvalidState);
        }
    }
    Ok(())
}

fn encode_formal_session(value: &FormalSessionStateV1) -> Vec<u8> {
    encode_fields(&[
        value.runtime_session_id.as_bytes(),
        &value.project_session_sequence.to_be_bytes(),
    ])
}

fn decode_formal_session(bytes: &[u8]) -> Result<FormalSessionStateV1, ProjectHistoryError> {
    let mut reader = FieldReader::new(bytes);
    let value = FormalSessionStateV1 {
        runtime_session_id: decode_text("runtime_session_id", reader.field(1)?)?,
        project_session_sequence: decode_u64(reader.field(2)?)?,
    };
    reader.finish()?;
    Ok(value)
}

fn encode_logical_cycle(value: &LogicalCycleStateV1) -> Vec<u8> {
    encode_fields(&[value.logical_cycle_id.as_bytes(), &value.project_cycle_sequence.to_be_bytes()])
}

fn decode_logical_cycle(bytes: &[u8]) -> Result<LogicalCycleStateV1, ProjectHistoryError> {
    let mut reader = FieldReader::new(bytes);
    let value = LogicalCycleStateV1 {
        logical_cycle_id: decode_text("logical_cycle_id", reader.field(1)?)?,
        project_cycle_sequence: decode_u64(reader.field(2)?)?,
    };
    reader.finish()?;
    Ok(value)
}

fn encode_segment(value: &CycleSegmentStateV1) -> Vec<u8> {
    encode_fields(&[
        value.segment_id.as_bytes(),
        value.logical_cycle_id.as_bytes(),
        value.runtime_session_id.as_bytes(),
        &value.session_work_sequence.to_be_bytes(),
        &value.cycle_segment_sequence.to_be_bytes(),
        &encode_optional_text(value.continued_from_segment_id.as_deref()),
    ])
}

fn decode_segment(bytes: &[u8]) -> Result<CycleSegmentStateV1, ProjectHistoryError> {
    let mut reader = FieldReader::new(bytes);
    let value = CycleSegmentStateV1 {
        segment_id: decode_text("segment_id", reader.field(1)?)?,
        logical_cycle_id: decode_text("logical_cycle_id", reader.field(2)?)?,
        runtime_session_id: decode_text("runtime_session_id", reader.field(3)?)?,
        session_work_sequence: decode_u64(reader.field(4)?)?,
        cycle_segment_sequence: decode_u64(reader.field(5)?)?,
        continued_from_segment_id: decode_optional_text(
            "continued_from_segment_id",
            reader.field(6)?,
        )?,
    };
    reader.finish()?;
    Ok(value)
}

fn encode_anchor(value: &SegmentEntryAnchorStateV1) -> Vec<u8> {
    encode_fields(&[
        value.logical_cycle_id.as_bytes(),
        value.segment_id.as_bytes(),
        &ANCHOR_ROLE_SEGMENT_ENTRY.to_be_bytes(),
        value.canonical_record_id.as_bytes(),
        &value.canonical_cycle_order.to_be_bytes(),
        value.canonical_envelope_hash.as_bytes(),
        value.canonical_after_state_hash.as_bytes(),
        &value.canonical_prefix_digest_version.to_be_bytes(),
        value.canonical_prefix_digest.as_bytes(),
    ])
}

fn decode_anchor(bytes: &[u8]) -> Result<SegmentEntryAnchorStateV1, ProjectHistoryError> {
    let mut reader = FieldReader::new(bytes);
    let logical_cycle_id = decode_text("logical_cycle_id", reader.field(1)?)?;
    let segment_id = decode_text("segment_id", reader.field(2)?)?;
    expect_u16(reader.field(3)?, ANCHOR_ROLE_SEGMENT_ENTRY)?;
    let value = SegmentEntryAnchorStateV1 {
        logical_cycle_id,
        segment_id,
        canonical_record_id: decode_text("canonical_record_id", reader.field(4)?)?,
        canonical_cycle_order: decode_u64(reader.field(5)?)?,
        canonical_envelope_hash: decode_digest(reader.field(6)?)?,
        canonical_after_state_hash: decode_digest(reader.field(7)?)?,
        canonical_prefix_digest_version: decode_u16(reader.field(8)?)?,
        canonical_prefix_digest: decode_digest(reader.field(9)?)?,
    };
    reader.finish()?;
    Ok(value)
}

fn encode_fields(fields: &[&[u8]]) -> Vec<u8> {
    let capacity = fields.iter().map(|field| field.len() + 10).sum();
    let mut output = Vec::with_capacity(capacity);
    for (index, field) in fields.iter().enumerate() {
        let tag = u16::try_from(index + 1).expect("프로젝트 이력 필드 태그는 u16 범위여야 합니다");
        output.extend_from_slice(&tag.to_be_bytes());
        output.extend_from_slice(
            &u64::try_from(field.len())
                .expect("프로젝트 이력 필드 길이는 u64 범위여야 합니다")
                .to_be_bytes(),
        );
        output.extend_from_slice(field);
    }
    output
}

fn encode_optional_text(value: Option<&str>) -> Vec<u8> {
    match value {
        None => vec![0],
        Some(value) => {
            let mut output = Vec::with_capacity(value.len() + 9);
            output.push(1);
            output.extend_from_slice(
                &u64::try_from(value.len())
                    .expect("프로젝트 이력 선택 항목 길이는 u64 범위여야 합니다")
                    .to_be_bytes(),
            );
            output.extend_from_slice(value.as_bytes());
            output
        }
    }
}

fn decode_optional_text(
    field: &'static str,
    bytes: &[u8],
) -> Result<Option<String>, ProjectHistoryError> {
    match bytes.first().copied() {
        Some(0) if bytes.len() == 1 => Ok(None),
        Some(1) => {
            let length_bytes = bytes.get(1..9).ok_or(ProjectHistoryError::InvalidEncoding)?;
            let length = usize::try_from(u64::from_be_bytes(
                length_bytes.try_into().map_err(|_| ProjectHistoryError::InvalidEncoding)?,
            ))
            .map_err(|_| ProjectHistoryError::InvalidEncoding)?;
            let value = bytes.get(9..).ok_or(ProjectHistoryError::InvalidEncoding)?;
            if value.len() != length {
                return Err(ProjectHistoryError::InvalidEncoding);
            }
            Ok(Some(decode_text(field, value)?))
        }
        _ => Err(ProjectHistoryError::InvalidEncoding),
    }
}

fn encode_list(items: impl Iterator<Item = Vec<u8>>) -> Vec<u8> {
    let items: Vec<Vec<u8>> = items.collect();
    let mut output = Vec::new();
    output.extend_from_slice(
        &u64::try_from(items.len()).expect("프로젝트 이력 목록 개수는 u64 범위여야 합니다").to_be_bytes(),
    );
    for item in items {
        output.extend_from_slice(
            &u64::try_from(item.len())
                .expect("프로젝트 이력 목록 항목 길이는 u64 범위여야 합니다")
                .to_be_bytes(),
        );
        output.extend_from_slice(&item);
    }
    output
}

fn decode_list<T>(
    bytes: &[u8],
    decode_item: fn(&[u8]) -> Result<T, ProjectHistoryError>,
) -> Result<Vec<T>, ProjectHistoryError> {
    let mut reader = ByteReader::new(bytes);
    let count = reader.u64()?;
    if count > u64::try_from(bytes.len()).map_err(|_| ProjectHistoryError::InvalidEncoding)? {
        return Err(ProjectHistoryError::InvalidEncoding);
    }
    let mut values = Vec::new();
    for _ in 0..count {
        values.push(decode_item(reader.length_delimited()?)?);
    }
    reader.finish()?;
    Ok(values)
}

fn validate_text(field: &'static str, value: &str) -> Result<(), ProjectHistoryError> {
    if value.trim().is_empty() {
        Err(ProjectHistoryError::Blank(field))
    } else if value.contains('\0') {
        Err(ProjectHistoryError::Nul(field))
    } else {
        Ok(())
    }
}

fn decode_text(field: &'static str, bytes: &[u8]) -> Result<String, ProjectHistoryError> {
    let value =
        String::from_utf8(bytes.to_vec()).map_err(|_| ProjectHistoryError::InvalidEncoding)?;
    validate_text(field, &value)?;
    Ok(value)
}

fn decode_digest(bytes: &[u8]) -> Result<Sha256Digest, ProjectHistoryError> {
    Sha256Digest::try_from_slice(bytes).map_err(|_| ProjectHistoryError::InvalidEncoding)
}

fn decode_u16(bytes: &[u8]) -> Result<u16, ProjectHistoryError> {
    Ok(u16::from_be_bytes(bytes.try_into().map_err(|_| ProjectHistoryError::InvalidEncoding)?))
}

fn decode_u64(bytes: &[u8]) -> Result<u64, ProjectHistoryError> {
    Ok(u64::from_be_bytes(bytes.try_into().map_err(|_| ProjectHistoryError::InvalidEncoding)?))
}

fn expect_exact(actual: &[u8], expected: &[u8]) -> Result<(), ProjectHistoryError> {
    if actual == expected { Ok(()) } else { Err(ProjectHistoryError::InvalidEncoding) }
}

fn expect_u16(actual: &[u8], expected: u16) -> Result<(), ProjectHistoryError> {
    if decode_u16(actual)? == expected { Ok(()) } else { Err(ProjectHistoryError::InvalidEncoding) }
}

fn ensure_canonical(actual: &[u8], expected: &[u8]) -> Result<(), ProjectHistoryError> {
    if actual == expected { Ok(()) } else { Err(ProjectHistoryError::InvalidEncoding) }
}

struct FieldReader<'a> {
    reader: ByteReader<'a>,
}

impl<'a> FieldReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { reader: ByteReader::new(bytes) }
    }

    fn field(&mut self, expected_tag: u16) -> Result<&'a [u8], ProjectHistoryError> {
        if self.reader.u16()? != expected_tag {
            return Err(ProjectHistoryError::InvalidEncoding);
        }
        self.reader.length_delimited()
    }

    fn finish(self) -> Result<(), ProjectHistoryError> {
        self.reader.finish()
    }
}

struct ByteReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> ByteReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], ProjectHistoryError> {
        let end = self.position.checked_add(length).ok_or(ProjectHistoryError::InvalidEncoding)?;
        let value =
            self.bytes.get(self.position..end).ok_or(ProjectHistoryError::InvalidEncoding)?;
        self.position = end;
        Ok(value)
    }

    fn u16(&mut self) -> Result<u16, ProjectHistoryError> {
        decode_u16(self.take(2)?)
    }

    fn u64(&mut self) -> Result<u64, ProjectHistoryError> {
        decode_u64(self.take(8)?)
    }

    fn length_delimited(&mut self) -> Result<&'a [u8], ProjectHistoryError> {
        let length =
            usize::try_from(self.u64()?).map_err(|_| ProjectHistoryError::InvalidEncoding)?;
        self.take(length)
    }

    fn finish(self) -> Result<(), ProjectHistoryError> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(ProjectHistoryError::InvalidEncoding)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anchor() -> SegmentEntryInputV1 {
        SegmentEntryInputV1::new(
            "record-1",
            1,
            Sha256Digest::of_payload(b"envelope"),
            Sha256Digest::of_payload(b"canonical after state"),
            1,
            Sha256Digest::of_payload(b"prefix"),
        )
        .unwrap()
    }

    fn reduced_state() -> (FirstAdmissionIdsV1, ProjectHistoryStateV1) {
        let ids = FirstAdmissionIdsV1::derive("session-1", "turn-1", "cycle-1").unwrap();
        let registered =
            FirstAdmissionReducerInputV1::project_registered(ids.project_id()).unwrap();
        let observed =
            FirstAdmissionReducerInputV1::formal_session_observed(ids.project_id(), "session-1")
                .unwrap();
        let opened = FirstAdmissionReducerInputV1::logical_cycle_opened(
            ids.project_id(),
            "session-1",
            "cycle-1",
            ids.origin_segment_id(),
            anchor(),
        )
        .unwrap();
        let state = ProjectHistoryStateV1::genesis()
            .apply(ids.project_id(), &registered)
            .unwrap()
            .apply(ids.project_id(), &observed)
            .unwrap()
            .apply(ids.project_id(), &opened)
            .unwrap();
        (ids, state)
    }

    #[test]
    fn derives_stable_ids_and_reduces_the_three_event_admission() {
        let (ids, state) = reduced_state();
        assert_eq!(ids, FirstAdmissionIdsV1::derive("session-1", "turn-1", "cycle-1").unwrap());
        assert_eq!(state.registered_project_id(), Some(ids.project_id()));
        assert_eq!(state.formal_sessions()[0].project_session_sequence(), 1);
        assert_eq!(state.logical_cycles()[0].project_cycle_sequence(), 1);
        assert_eq!(state.segments()[0].session_work_sequence(), 1);
        assert_eq!(state.segments()[0].cycle_segment_sequence(), 1);
        assert_eq!(state.segments()[0].continued_from_segment_id(), None);
        assert_ne!(
            ProjectHistoryStateV1::genesis().digest(ids.project_id()).unwrap(),
            state.digest(ids.project_id()).unwrap()
        );
    }

    #[test]
    fn state_codec_round_trips_genesis_and_reduced_state() {
        let genesis = ProjectHistoryStateV1::genesis();
        assert_eq!(ProjectHistoryStateV1::decode(&genesis.encode()), Ok(genesis));
        let (_, state) = reduced_state();
        assert_eq!(ProjectHistoryStateV1::decode(&state.encode()), Ok(state));
    }

    #[test]
    fn reducer_rejects_out_of_order_and_duplicate_events() {
        let ids = FirstAdmissionIdsV1::derive("session-1", "turn-1", "cycle-1").unwrap();
        let registered =
            FirstAdmissionReducerInputV1::project_registered(ids.project_id()).unwrap();
        let observed =
            FirstAdmissionReducerInputV1::formal_session_observed(ids.project_id(), "session-1")
                .unwrap();
        assert_eq!(
            ProjectHistoryStateV1::genesis().apply(ids.project_id(), &observed),
            Err(ProjectHistoryError::IllegalTransition)
        );
        let registered_state =
            ProjectHistoryStateV1::genesis().apply(ids.project_id(), &registered).unwrap();
        assert_eq!(
            registered_state.apply(ids.project_id(), &registered),
            Err(ProjectHistoryError::IllegalTransition)
        );
    }

    #[test]
    fn strict_codecs_reject_changed_tags_and_trailing_bytes() {
        let mut changed_tag = ProjectHistoryStateV1::genesis().encode();
        changed_tag[1] = 2;
        assert_eq!(
            ProjectHistoryStateV1::decode(&changed_tag),
            Err(ProjectHistoryError::InvalidEncoding)
        );

        let (_, state) = reduced_state();
        let mut trailing = state.encode();
        trailing.push(0);
        assert_eq!(
            ProjectHistoryStateV1::decode(&trailing),
            Err(ProjectHistoryError::InvalidEncoding)
        );
    }
}
