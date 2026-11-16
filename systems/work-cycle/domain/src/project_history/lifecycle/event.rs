//! Strict post-admission project event envelopes.

use super::{
    CanonicalAnchorV1, CycleContinuationProjectionV1, IndependentTerminationV1, ProjectHistoryLifecycleError, SegmentPauseV1,
    Stage9SnapshotV1, TerminalBoundV1, TerminalPreparedV1, VERSION,
};
use crate::canonical_evidence::{ProvenanceRef, Sha256Digest};
use crate::project_history::{
    FieldReader, decode_digest, decode_text, decode_u16, decode_u64, derive_project_event_id_v1,
    encode_fields, ensure_canonical, expect_exact, expect_u16, validate_text,
};
use crate::project_history_hash::{LaterProjectEventHashInputV1, later_project_event_hash_v1};

const EVENT_CODEC_DOMAIN: &[u8] = b"xavi.project-history-later-event.v1";

/// Stable project-event kinds used after the first three-event admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum LifecycleEventKindV1 {
    /// Observes one later top-level formal runtime session.
    FormalSessionObserved = 2,
    /// Opens a later logical cycle and origin segment.
    LogicalCycleOpened = 3,
    /// Explicitly pauses a segment as incomplete.
    CycleSegmentPausedIncomplete = 4,
    /// Binds a continuation segment to its immediate predecessor.
    CycleContinuationBound = 5,
    /// Publishes a frozen Stage 9 projection.
    Stage9ProjectionPublished = 6,
    /// Records canonical `FinalClose` and frozen final text.
    LogicalCycleTerminalPrepared = 7,
    /// Binds exact automatic Stop evidence.
    LogicalCycleTerminalBound = 8,
    /// Reopens published work from an exact canonical reviewed transition.
    ReportRevisionOpened = 9,
    /// Observes an authenticated independent stop, without canonical completion or actual Stop.
    IndependentTerminationObserved = 10,
}

impl LifecycleEventKindV1 {
    /// Returns the stable project-event kind code.
    #[must_use]
    pub const fn code(self) -> u16 {
        self as u16
    }

    fn from_code(code: u16) -> Result<Self, ProjectHistoryLifecycleError> {
        match code {
            10 => Ok(Self::IndependentTerminationObserved),
            9 => Ok(Self::ReportRevisionOpened),
            2 => Ok(Self::FormalSessionObserved),
            3 => Ok(Self::LogicalCycleOpened),
            4 => Ok(Self::CycleSegmentPausedIncomplete),
            5 => Ok(Self::CycleContinuationBound),
            6 => Ok(Self::Stage9ProjectionPublished),
            7 => Ok(Self::LogicalCycleTerminalPrepared),
            8 => Ok(Self::LogicalCycleTerminalBound),
            _ => Err(ProjectHistoryLifecycleError::InvalidEncoding),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum MutationV1 {
    IndependentTermination { segment_id: String, termination: IndependentTerminationV1 },
    Reopen { logical_cycle_id: String, segment_id: String, publication_id: String, transition: CanonicalAnchorV1 },
    ObserveSession { runtime_session_id: String, project_session_sequence: u64 },
    OpenCycle { logical_cycle_id: String, segment_id: String, entry_anchor: CanonicalAnchorV1 },
    Pause(SegmentPauseV1),
    Continue(CycleContinuationProjectionV1),
    Publish { segment_id: String, snapshot: Stage9SnapshotV1 },
    Prepare { segment_id: String, prepared: TerminalPreparedV1 },
    Bind { segment_id: String, bound: TerminalBoundV1 },
}

impl MutationV1 {
    pub(super) const fn kind(&self) -> LifecycleEventKindV1 {
        match self {
            Self::IndependentTermination { .. } => LifecycleEventKindV1::IndependentTerminationObserved,
            Self::Reopen { .. } => LifecycleEventKindV1::ReportRevisionOpened,
            Self::ObserveSession { .. } => LifecycleEventKindV1::FormalSessionObserved,
            Self::OpenCycle { .. } => LifecycleEventKindV1::LogicalCycleOpened,
            Self::Pause(_) => LifecycleEventKindV1::CycleSegmentPausedIncomplete,
            Self::Continue(_) => LifecycleEventKindV1::CycleContinuationBound,
            Self::Publish { .. } => LifecycleEventKindV1::Stage9ProjectionPublished,
            Self::Prepare { .. } => LifecycleEventKindV1::LogicalCycleTerminalPrepared,
            Self::Bind { .. } => LifecycleEventKindV1::LogicalCycleTerminalBound,
        }
    }

    pub(super) fn scope(&self) -> (Option<&str>, Option<&str>) {
        match self {
            Self::IndependentTermination { segment_id, termination } => (Some(termination.logical_cycle_id()), Some(segment_id)),
            Self::Reopen { logical_cycle_id, segment_id, .. } => (Some(logical_cycle_id), Some(segment_id)),
            Self::ObserveSession { .. } => (None, None),
            Self::OpenCycle { logical_cycle_id, segment_id, .. } => {
                (Some(logical_cycle_id), Some(segment_id))
            }
            Self::Pause(value) => (Some(value.logical_cycle_id()), Some(value.segment_id())),
            Self::Continue(value) => {
                (Some(value.logical_cycle_id()), Some(value.destination_segment_id()))
            }
            Self::Publish { segment_id, snapshot } => {
                (Some(snapshot.triggering_cycle_id()), Some(segment_id))
            }
            Self::Prepare { segment_id, prepared } => {
                (Some(prepared.logical_cycle_id()), Some(segment_id))
            }
            Self::Bind { segment_id, bound } => (Some(bound.logical_cycle_id()), Some(segment_id)),
        }
    }

    fn identity_boundary(&self) -> Vec<u8> {
        match self {
            Self::IndependentTermination { termination, .. } => encode_fields(&[
                termination.logical_cycle_id().as_bytes(), termination.record_sha256().as_bytes(),
            ]),
            Self::Reopen { logical_cycle_id, transition, .. } => encode_fields(&[
                logical_cycle_id.as_bytes(), transition.record_id().as_bytes(),
            ]),
            Self::ObserveSession { runtime_session_id, .. } => {
                encode_fields(&[runtime_session_id.as_bytes()])
            }
            Self::OpenCycle { logical_cycle_id, .. } => {
                encode_fields(&[logical_cycle_id.as_bytes()])
            }
            Self::Pause(value) => {
                encode_fields(&[value.logical_cycle_id().as_bytes(), value.segment_id().as_bytes()])
            }
            Self::Continue(value) => encode_fields(&[
                value.logical_cycle_id().as_bytes(),
                value.source_segment_id().as_bytes(),
                value.destination_session_id().as_bytes(),
                value.destination_turn_id().as_bytes(),
            ]),
            Self::Publish { snapshot, .. } => encode_fields(&[
                snapshot.triggering_cycle_id().as_bytes(),
                snapshot.publication_id().as_bytes(),
            ]),
            Self::Prepare { prepared, .. } => encode_fields(&[
                prepared.logical_cycle_id().as_bytes(),
                prepared.prepared_id().as_bytes(),
            ]),
            Self::Bind { bound, .. } => encode_fields(&[
                bound.logical_cycle_id().as_bytes(),
                bound.prepared_id().as_bytes(),
            ]),
        }
    }

    pub(super) fn payload(&self) -> Vec<u8> {
        match self {
            Self::IndependentTermination { segment_id, termination } => encode_fields(&[
                segment_id.as_bytes(), &termination.encode(),
            ]),
            Self::Reopen { logical_cycle_id, segment_id, publication_id, transition } => encode_fields(&[
                logical_cycle_id.as_bytes(), segment_id.as_bytes(), publication_id.as_bytes(), &transition.encode(),
            ]),
            Self::ObserveSession { runtime_session_id, project_session_sequence } => {
                encode_fields(&[
                    runtime_session_id.as_bytes(),
                    &project_session_sequence.to_be_bytes(),
                ])
            }
            Self::OpenCycle { logical_cycle_id, segment_id, entry_anchor } => encode_fields(&[
                logical_cycle_id.as_bytes(),
                segment_id.as_bytes(),
                &entry_anchor.encode(),
            ]),
            Self::Pause(value) => value.encode(),
            Self::Continue(value) => value.encode(),
            Self::Publish { segment_id, snapshot } => {
                encode_fields(&[segment_id.as_bytes(), &snapshot.encode()])
            }
            Self::Prepare { segment_id, prepared } => {
                encode_fields(&[segment_id.as_bytes(), &prepared.encode()])
            }
            Self::Bind { segment_id, bound } => {
                encode_fields(&[segment_id.as_bytes(), &bound.encode()])
            }
        }
    }

    fn decode(
        kind: LifecycleEventKindV1,
        bytes: &[u8],
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        match kind {
            LifecycleEventKindV1::IndependentTerminationObserved => {
                let mut reader = FieldReader::new(bytes);
                let value = Self::IndependentTermination {
                    segment_id: decode_text("segment_id", reader.field(1)?)?,
                    termination: IndependentTerminationV1::decode(reader.field(2)?)?,
                };
                reader.finish()?;
                Ok(value)
            }
            LifecycleEventKindV1::ReportRevisionOpened => {
                let mut reader = FieldReader::new(bytes);
                let value = Self::Reopen {
                    logical_cycle_id: decode_text("logical_cycle_id", reader.field(1)?)?,
                    segment_id: decode_text("segment_id", reader.field(2)?)?,
                    publication_id: decode_text("publication_id", reader.field(3)?)?,
                    transition: CanonicalAnchorV1::decode(reader.field(4)?)?,
                };
                reader.finish()?;
                Ok(value)
            }
            LifecycleEventKindV1::FormalSessionObserved => {
                let mut reader = FieldReader::new(bytes);
                let value = Self::ObserveSession {
                    runtime_session_id: decode_text("runtime_session_id", reader.field(1)?)?,
                    project_session_sequence: decode_u64(reader.field(2)?)?,
                };
                reader.finish()?;
                Ok(value)
            }
            LifecycleEventKindV1::LogicalCycleOpened => {
                let mut reader = FieldReader::new(bytes);
                let value = Self::OpenCycle {
                    logical_cycle_id: decode_text("logical_cycle_id", reader.field(1)?)?,
                    segment_id: decode_text("segment_id", reader.field(2)?)?,
                    entry_anchor: CanonicalAnchorV1::decode(reader.field(3)?)?,
                };
                reader.finish()?;
                Ok(value)
            }
            LifecycleEventKindV1::CycleSegmentPausedIncomplete => {
                Ok(Self::Pause(SegmentPauseV1::decode(bytes)?))
            }
            LifecycleEventKindV1::CycleContinuationBound => {
                Ok(Self::Continue(CycleContinuationProjectionV1::decode(bytes)?))
            }
            LifecycleEventKindV1::Stage9ProjectionPublished => {
                let mut reader = FieldReader::new(bytes);
                let value = Self::Publish {
                    segment_id: decode_text("segment_id", reader.field(1)?)?,
                    snapshot: Stage9SnapshotV1::decode(reader.field(2)?)?,
                };
                reader.finish()?;
                Ok(value)
            }
            LifecycleEventKindV1::LogicalCycleTerminalPrepared => {
                let mut reader = FieldReader::new(bytes);
                let value = Self::Prepare {
                    segment_id: decode_text("segment_id", reader.field(1)?)?,
                    prepared: TerminalPreparedV1::decode(reader.field(2)?)?,
                };
                reader.finish()?;
                Ok(value)
            }
            LifecycleEventKindV1::LogicalCycleTerminalBound => {
                let mut reader = FieldReader::new(bytes);
                let value = Self::Bind {
                    segment_id: decode_text("segment_id", reader.field(1)?)?,
                    bound: TerminalBoundV1::decode(reader.field(2)?)?,
                };
                reader.finish()?;
                Ok(value)
            }
        }
    }
}

/// One strict post-admission envelope in the shared project event hash chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleEventV1 {
    project_id: String,
    event_id: String,
    project_order: u64,
    captured_at: String,
    runtime_session_id: String,
    runtime_turn_id: String,
    logical_cycle_id: Option<String>,
    segment_id: Option<String>,
    previous_event_hash: Sha256Digest,
    before_state_hash: Sha256Digest,
    after_state_hash: Sha256Digest,
    mutation: MutationV1,
    event_hash: Sha256Digest,
}

impl LifecycleEventV1 {
    /// Exact independent exit evidence, if this event observes one.
    #[must_use]
    pub fn independent_termination(&self) -> Option<&IndependentTerminationV1> {
        match &self.mutation {
            MutationV1::IndependentTermination { termination, .. } => Some(termination),
            _ => None,
        }
    }
    /// Exact transition that reopened an immutable publication.
    pub fn report_revision_anchor(&self) -> Option<&CanonicalAnchorV1> {
        match &self.mutation { MutationV1::Reopen { transition, .. } => Some(transition), _ => None }
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        project_id: &str,
        project_order: u64,
        captured_at: &str,
        runtime_session_id: &str,
        runtime_turn_id: &str,
        previous_event_hash: Sha256Digest,
        before_state_hash: Sha256Digest,
        after_state_hash: Sha256Digest,
        mutation: MutationV1,
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        validate_text("project_id", project_id)?;
        validate_text("captured_at", captured_at)?;
        validate_text("runtime_session_id", runtime_session_id)?;
        validate_text("runtime_turn_id", runtime_turn_id)?;
        if let MutationV1::ObserveSession {
            runtime_session_id: observed_session_id,
            project_session_sequence,
        } = &mutation
        {
            if observed_session_id != runtime_session_id || *project_session_sequence == 0 {
                return Err(ProjectHistoryLifecycleError::IllegalTransition);
            }
        }
        let (logical_cycle_id, segment_id) = mutation.scope();
        let event_id = derive_project_event_id_v1(
            project_id,
            mutation.kind().code(),
            &mutation.identity_boundary(),
        );
        let session = ProvenanceRef::Known(runtime_session_id.to_owned());
        let turn = ProvenanceRef::Known(runtime_turn_id.to_owned());
        let payload = mutation.payload();
        let event_hash = later_project_event_hash_v1(
            project_id,
            previous_event_hash,
            &LaterProjectEventHashInputV1 {
                event_id: &event_id,
                project_order,
                event_kind_code: mutation.kind().code(),
                captured_at,
                runtime_session: &session,
                runtime_turn: &turn,
                logical_cycle_id,
                segment_id,
                before_state_hash,
                after_state_hash,
                payload: &payload,
            },
        )?;
        Ok(Self {
            project_id: project_id.to_owned(),
            event_id,
            project_order,
            captured_at: captured_at.to_owned(),
            runtime_session_id: runtime_session_id.to_owned(),
            runtime_turn_id: runtime_turn_id.to_owned(),
            logical_cycle_id: logical_cycle_id.map(str::to_owned),
            segment_id: segment_id.map(str::to_owned),
            previous_event_hash,
            before_state_hash,
            after_state_hash,
            mutation,
            event_hash,
        })
    }

    /// Returns the owning project identity.
    #[must_use]
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    /// Returns the stable event identity.
    #[must_use]
    pub fn event_id(&self) -> &str {
        &self.event_id
    }

    /// Returns the one-based project event order.
    #[must_use]
    pub const fn project_order(&self) -> u64 {
        self.project_order
    }

    /// Returns the typed event kind.
    #[must_use]
    pub const fn kind(&self) -> LifecycleEventKindV1 {
        self.mutation.kind()
    }

    /// Returns the exact captured-at value stored in the event envelope.
    #[must_use]
    pub fn captured_at(&self) -> &str {
        &self.captured_at
    }

    /// Returns the known runtime session identity stored in the event envelope.
    #[must_use]
    pub fn runtime_session_id(&self) -> &str {
        &self.runtime_session_id
    }

    /// Returns the known runtime turn identity stored in the event envelope.
    #[must_use]
    pub fn runtime_turn_id(&self) -> &str {
        &self.runtime_turn_id
    }

    /// Returns the optional logical-cycle scope stored in the event envelope.
    #[must_use]
    pub fn logical_cycle_id(&self) -> Option<&str> {
        self.logical_cycle_id.as_deref()
    }

    /// Returns the optional cycle-segment scope stored in the event envelope.
    #[must_use]
    pub fn segment_id(&self) -> Option<&str> {
        self.segment_id.as_deref()
    }

    /// Returns the exact canonical mutation payload stored in the event envelope.
    #[must_use]
    pub fn mutation_payload(&self) -> Vec<u8> {
        self.mutation.payload()
    }

    /// Returns the preceding project event hash.
    #[must_use]
    pub const fn previous_event_hash(&self) -> Sha256Digest {
        self.previous_event_hash
    }

    /// Returns the reducer state hash before this event.
    #[must_use]
    pub const fn before_state_hash(&self) -> Sha256Digest {
        self.before_state_hash
    }

    /// Returns the reducer state hash after this event.
    #[must_use]
    pub const fn after_state_hash(&self) -> Sha256Digest {
        self.after_state_hash
    }

    /// Returns this event's shared-domain project event hash.
    #[must_use]
    pub const fn hash(&self) -> Sha256Digest {
        self.event_hash
    }

    /// Encodes strict canonical later-event bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode_fields(&[
            EVENT_CODEC_DOMAIN,
            &VERSION.to_be_bytes(),
            self.project_id.as_bytes(),
            self.event_id.as_bytes(),
            &self.project_order.to_be_bytes(),
            &self.kind().code().to_be_bytes(),
            self.captured_at.as_bytes(),
            self.runtime_session_id.as_bytes(),
            self.runtime_turn_id.as_bytes(),
            self.logical_cycle_id.as_deref().unwrap_or_default().as_bytes(),
            self.segment_id.as_deref().unwrap_or_default().as_bytes(),
            self.previous_event_hash.as_bytes(),
            self.before_state_hash.as_bytes(),
            self.after_state_hash.as_bytes(),
            &self.mutation.payload(),
            self.event_hash.as_bytes(),
        ])
    }

    /// Decodes strict bytes and rechecks event identity and hash.
    ///
    /// # Errors
    /// Returns an error for malformed, noncanonical, or hash-inconsistent bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProjectHistoryLifecycleError> {
        let mut reader = FieldReader::new(bytes);
        expect_exact(reader.field(1)?, EVENT_CODEC_DOMAIN)?;
        expect_u16(reader.field(2)?, VERSION)?;
        let project_id = decode_text("project_id", reader.field(3)?)?;
        let stored_event_id = decode_text("event_id", reader.field(4)?)?;
        let project_order = decode_u64(reader.field(5)?)?;
        let kind = LifecycleEventKindV1::from_code(decode_u16(reader.field(6)?)?)?;
        let captured_at = decode_text("captured_at", reader.field(7)?)?;
        let runtime_session_id = decode_text("runtime_session_id", reader.field(8)?)?;
        let runtime_turn_id = decode_text("runtime_turn_id", reader.field(9)?)?;
        let stored_cycle_id = decode_scope("logical_cycle_id", reader.field(10)?)?;
        let stored_segment_id = decode_scope("segment_id", reader.field(11)?)?;
        let previous_event_hash = decode_digest(reader.field(12)?)?;
        let before_state_hash = decode_digest(reader.field(13)?)?;
        let after_state_hash = decode_digest(reader.field(14)?)?;
        let mutation = MutationV1::decode(kind, reader.field(15)?)?;
        let stored_event_hash = decode_digest(reader.field(16)?)?;
        reader.finish()?;
        let value = Self::new(
            &project_id,
            project_order,
            &captured_at,
            &runtime_session_id,
            &runtime_turn_id,
            previous_event_hash,
            before_state_hash,
            after_state_hash,
            mutation,
        )?;
        if value.event_id != stored_event_id
            || value.logical_cycle_id != stored_cycle_id
            || value.segment_id != stored_segment_id
            || value.event_hash != stored_event_hash
        {
            return Err(ProjectHistoryLifecycleError::InvalidEncoding);
        }
        ensure_canonical(bytes, &value.encode())?;
        Ok(value)
    }

    pub(super) const fn mutation(&self) -> &MutationV1 {
        &self.mutation
    }
}

fn decode_scope(
    field: &'static str,
    bytes: &[u8],
) -> Result<Option<String>, ProjectHistoryLifecycleError> {
    if bytes.is_empty() { Ok(None) } else { Ok(Some(decode_text(field, bytes)?)) }
}
