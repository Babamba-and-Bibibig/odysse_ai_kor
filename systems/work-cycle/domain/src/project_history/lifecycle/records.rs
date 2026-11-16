//! Immutable continuation and terminal lifecycle records.

use super::{CanonicalAnchorV1, ProjectHistoryLifecycleError, StageAttemptV1};
use crate::canonical_evidence::Sha256Digest;
use crate::project_history::{
    FieldReader, decode_digest, decode_text, decode_u64, encode_fields, validate_text,
};

const NON_SUCCESS_TERMINAL_PREPARED_MAGIC: &[u8; 4] = b"XTP2";
const PLAN_CHANGE_TERMINAL_PREPARED_MAGIC: &[u8; 4] = b"XTP5";
const FAILURE_TERMINATED_TERMINAL_PREPARED_MAGIC: &[u8; 4] = b"XTP4";
const USER_TERMINATED_TERMINAL_PREPARED_MAGIC: &[u8; 4] = b"XTP3";

/// How an incomplete source segment was detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ContinuationDetectionModeV1 {
    /// An explicit durable pause event preceded continuation.
    ExplicitPause = 1,
    /// Historical detected-next-session bytes written before the exact-tail contract existed.
    ///
    /// This value remains decodable so append-only evidence can be released without rewriting it,
    /// but the public lifecycle composer never creates new events with this mode.
    LegacyDetectedOnNextSession = 2,
    /// The incomplete exit was first detected on the next formal session and its exact source tail
    /// is the destination entry's immediate canonical predecessor.
    DetectedOnNextSession = 3,
}

impl ContinuationDetectionModeV1 {
    pub(super) const fn code(self) -> u8 {
        self as u8
    }

    pub(super) fn from_code(code: u8) -> Result<Self, ProjectHistoryLifecycleError> {
        match code {
            1 => Ok(Self::ExplicitPause),
            2 => Ok(Self::LegacyDetectedOnNextSession),
            3 => Ok(Self::DetectedOnNextSession),
            _ => Err(ProjectHistoryLifecycleError::InvalidEncoding),
        }
    }
}

/// Exact evidence that explicitly closes one source segment as incomplete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentPauseV1 {
    logical_cycle_id: String,
    segment_id: String,
    source_session_id: String,
    source_turn_id: String,
    source_exit_anchor: CanonicalAnchorV1,
    source_last_anchor: CanonicalAnchorV1,
    progress: StageAttemptV1,
    reason: String,
    authority: String,
}

impl SegmentPauseV1 {
    /// Creates an explicit incomplete-segment record.
    ///
    /// # Errors
    /// Returns an error for invalid identity text or an exit before the last source row.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        logical_cycle_id: impl Into<String>,
        segment_id: impl Into<String>,
        source_session_id: impl Into<String>,
        source_turn_id: impl Into<String>,
        source_exit_anchor: CanonicalAnchorV1,
        source_last_anchor: CanonicalAnchorV1,
        progress: StageAttemptV1,
        reason: impl Into<String>,
        authority: impl Into<String>,
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        let value = Self {
            logical_cycle_id: logical_cycle_id.into(),
            segment_id: segment_id.into(),
            source_session_id: source_session_id.into(),
            source_turn_id: source_turn_id.into(),
            source_exit_anchor,
            source_last_anchor,
            progress,
            reason: reason.into(),
            authority: authority.into(),
        };
        value.validate()?;
        Ok(value)
    }

    /// Returns the logical cycle identity.
    #[must_use]
    pub fn logical_cycle_id(&self) -> &str {
        &self.logical_cycle_id
    }

    /// Returns the incomplete segment identity.
    #[must_use]
    pub fn segment_id(&self) -> &str {
        &self.segment_id
    }

    /// Returns the source runtime session identity.
    #[must_use]
    pub fn source_session_id(&self) -> &str {
        &self.source_session_id
    }

    /// Returns the source runtime turn identity.
    #[must_use]
    pub fn source_turn_id(&self) -> &str {
        &self.source_turn_id
    }

    /// Returns the explicit source-exit anchor.
    #[must_use]
    pub const fn source_exit_anchor(&self) -> &CanonicalAnchorV1 {
        &self.source_exit_anchor
    }

    /// Returns the last canonical source anchor.
    #[must_use]
    pub const fn source_last_anchor(&self) -> &CanonicalAnchorV1 {
        &self.source_last_anchor
    }

    /// Returns the frozen Stage and attempt.
    #[must_use]
    pub const fn progress(&self) -> StageAttemptV1 {
        self.progress
    }

    /// Returns the exact pause reason.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// Returns the exact durable authority.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        encode_fields(&[
            self.logical_cycle_id.as_bytes(),
            self.segment_id.as_bytes(),
            self.source_session_id.as_bytes(),
            self.source_turn_id.as_bytes(),
            &self.source_exit_anchor.encode(),
            &self.source_last_anchor.encode(),
            &self.progress.encode(),
            self.reason.as_bytes(),
            self.authority.as_bytes(),
        ])
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self, ProjectHistoryLifecycleError> {
        let mut reader = FieldReader::new(bytes);
        let value = Self::new(
            decode_text("logical_cycle_id", reader.field(1)?)?,
            decode_text("segment_id", reader.field(2)?)?,
            decode_text("source_session_id", reader.field(3)?)?,
            decode_text("source_turn_id", reader.field(4)?)?,
            CanonicalAnchorV1::decode(reader.field(5)?)?,
            CanonicalAnchorV1::decode(reader.field(6)?)?,
            StageAttemptV1::decode(reader.field(7)?)?,
            decode_text("continuation_reason", reader.field(8)?)?,
            decode_text("continuation_authority", reader.field(9)?)?,
        )?;
        reader.finish()?;
        Ok(value)
    }

    fn validate(&self) -> Result<(), ProjectHistoryLifecycleError> {
        for (field, value) in [
            ("logical_cycle_id", self.logical_cycle_id.as_str()),
            ("segment_id", self.segment_id.as_str()),
            ("source_session_id", self.source_session_id.as_str()),
            ("source_turn_id", self.source_turn_id.as_str()),
            ("continuation_reason", self.reason.as_str()),
            ("continuation_authority", self.authority.as_str()),
        ] {
            validate_text(field, value)?;
        }
        if self.source_exit_anchor.cycle_order() < self.source_last_anchor.cycle_order() {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        Ok(())
    }
}

/// Immutable continuation crosswalk consumed by the later S2 store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CycleContinuationProjectionV1 {
    logical_cycle_id: String,
    source_segment_id: String,
    destination_segment_id: String,
    source_session_id: String,
    source_turn_id: String,
    destination_session_id: String,
    destination_turn_id: String,
    destination_project_session_sequence: u64,
    destination_session_work_sequence: u64,
    destination_cycle_segment_sequence: u64,
    source_exit_anchor: CanonicalAnchorV1,
    source_last_anchor: CanonicalAnchorV1,
    destination_entry_anchor: CanonicalAnchorV1,
    progress: StageAttemptV1,
    reason: String,
    authority: String,
    detection_mode: ContinuationDetectionModeV1,
}

impl CycleContinuationProjectionV1 {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        logical_cycle_id: String,
        source_segment_id: String,
        destination_segment_id: String,
        source_session_id: String,
        source_turn_id: String,
        destination_session_id: String,
        destination_turn_id: String,
        destination_project_session_sequence: u64,
        destination_session_work_sequence: u64,
        destination_cycle_segment_sequence: u64,
        source_exit_anchor: CanonicalAnchorV1,
        source_last_anchor: CanonicalAnchorV1,
        destination_entry_anchor: CanonicalAnchorV1,
        progress: StageAttemptV1,
        reason: String,
        authority: String,
        detection_mode: ContinuationDetectionModeV1,
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        let value = Self {
            logical_cycle_id,
            source_segment_id,
            destination_segment_id,
            source_session_id,
            source_turn_id,
            destination_session_id,
            destination_turn_id,
            destination_project_session_sequence,
            destination_session_work_sequence,
            destination_cycle_segment_sequence,
            source_exit_anchor,
            source_last_anchor,
            destination_entry_anchor,
            progress,
            reason,
            authority,
            detection_mode,
        };
        value.validate()?;
        Ok(value)
    }

    /// Returns the logical cycle identity.
    #[must_use]
    pub fn logical_cycle_id(&self) -> &str {
        &self.logical_cycle_id
    }

    /// Returns the exact immediate predecessor segment.
    #[must_use]
    pub fn source_segment_id(&self) -> &str {
        &self.source_segment_id
    }

    /// Returns the derived continuation segment identity.
    #[must_use]
    pub fn destination_segment_id(&self) -> &str {
        &self.destination_segment_id
    }

    /// Returns the source runtime session identity.
    #[must_use]
    pub fn source_session_id(&self) -> &str {
        &self.source_session_id
    }

    /// Returns the source runtime turn identity.
    #[must_use]
    pub fn source_turn_id(&self) -> &str {
        &self.source_turn_id
    }

    /// Returns the known destination runtime session identity.
    #[must_use]
    pub fn destination_session_id(&self) -> &str {
        &self.destination_session_id
    }

    /// Returns the known destination runtime turn identity.
    #[must_use]
    pub fn destination_turn_id(&self) -> &str {
        &self.destination_turn_id
    }

    /// Returns the destination project-session sequence.
    #[must_use]
    pub const fn destination_project_session_sequence(&self) -> u64 {
        self.destination_project_session_sequence
    }

    /// Returns the destination session-local work sequence.
    #[must_use]
    pub const fn destination_session_work_sequence(&self) -> u64 {
        self.destination_session_work_sequence
    }

    /// Returns the destination cycle-local segment sequence.
    #[must_use]
    pub const fn destination_cycle_segment_sequence(&self) -> u64 {
        self.destination_cycle_segment_sequence
    }

    /// Returns the source exit anchor.
    #[must_use]
    pub const fn source_exit_anchor(&self) -> &CanonicalAnchorV1 {
        &self.source_exit_anchor
    }

    /// Returns the last source canonical anchor.
    #[must_use]
    pub const fn source_last_anchor(&self) -> &CanonicalAnchorV1 {
        &self.source_last_anchor
    }

    /// Returns the destination entry anchor.
    #[must_use]
    pub const fn destination_entry_anchor(&self) -> &CanonicalAnchorV1 {
        &self.destination_entry_anchor
    }

    /// Returns the Stage and attempt at interruption.
    #[must_use]
    pub const fn progress(&self) -> StageAttemptV1 {
        self.progress
    }

    /// Returns the exact continuation reason.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// Returns the exact continuation authority.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// Returns how the source exit was detected.
    #[must_use]
    pub const fn detection_mode(&self) -> ContinuationDetectionModeV1 {
        self.detection_mode
    }

    /// Returns the mode-specific canonical cutoff for the source segment.
    #[must_use]
    pub const fn source_segment_cutoff_anchor(&self) -> &CanonicalAnchorV1 {
        match self.detection_mode {
            ContinuationDetectionModeV1::ExplicitPause => &self.source_exit_anchor,
            ContinuationDetectionModeV1::LegacyDetectedOnNextSession
            | ContinuationDetectionModeV1::DetectedOnNextSession => &self.source_last_anchor,
        }
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        encode_fields(&[
            self.logical_cycle_id.as_bytes(),
            self.source_segment_id.as_bytes(),
            self.destination_segment_id.as_bytes(),
            self.source_session_id.as_bytes(),
            self.source_turn_id.as_bytes(),
            self.destination_session_id.as_bytes(),
            self.destination_turn_id.as_bytes(),
            &self.destination_project_session_sequence.to_be_bytes(),
            &self.destination_session_work_sequence.to_be_bytes(),
            &self.destination_cycle_segment_sequence.to_be_bytes(),
            &self.source_exit_anchor.encode(),
            &self.source_last_anchor.encode(),
            &self.destination_entry_anchor.encode(),
            &self.progress.encode(),
            self.reason.as_bytes(),
            self.authority.as_bytes(),
            &[self.detection_mode.code()],
        ])
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self, ProjectHistoryLifecycleError> {
        let mut reader = FieldReader::new(bytes);
        let logical_cycle_id = decode_text("logical_cycle_id", reader.field(1)?)?;
        let source_segment_id = decode_text("source_segment_id", reader.field(2)?)?;
        let destination_segment_id = decode_text("destination_segment_id", reader.field(3)?)?;
        let source_session_id = decode_text("source_session_id", reader.field(4)?)?;
        let source_turn_id = decode_text("source_turn_id", reader.field(5)?)?;
        let destination_session_id = decode_text("destination_session_id", reader.field(6)?)?;
        let destination_turn_id = decode_text("destination_turn_id", reader.field(7)?)?;
        let project_sequence = decode_u64(reader.field(8)?)?;
        let work_sequence = decode_u64(reader.field(9)?)?;
        let segment_sequence = decode_u64(reader.field(10)?)?;
        let source_exit_anchor = CanonicalAnchorV1::decode(reader.field(11)?)?;
        let source_last_anchor = CanonicalAnchorV1::decode(reader.field(12)?)?;
        let destination_entry_anchor = CanonicalAnchorV1::decode(reader.field(13)?)?;
        let progress = StageAttemptV1::decode(reader.field(14)?)?;
        let reason = decode_text("continuation_reason", reader.field(15)?)?;
        let authority = decode_text("continuation_authority", reader.field(16)?)?;
        let mode_bytes = reader.field(17)?;
        let [mode_code] = mode_bytes else {
            return Err(ProjectHistoryLifecycleError::InvalidEncoding);
        };
        reader.finish()?;
        Self::new(
            logical_cycle_id,
            source_segment_id,
            destination_segment_id,
            source_session_id,
            source_turn_id,
            destination_session_id,
            destination_turn_id,
            project_sequence,
            work_sequence,
            segment_sequence,
            source_exit_anchor,
            source_last_anchor,
            destination_entry_anchor,
            progress,
            reason,
            authority,
            ContinuationDetectionModeV1::from_code(*mode_code)?,
        )
    }

    fn validate(&self) -> Result<(), ProjectHistoryLifecycleError> {
        for (field, value) in [
            ("logical_cycle_id", self.logical_cycle_id.as_str()),
            ("source_segment_id", self.source_segment_id.as_str()),
            ("destination_segment_id", self.destination_segment_id.as_str()),
            ("source_session_id", self.source_session_id.as_str()),
            ("source_turn_id", self.source_turn_id.as_str()),
            ("destination_session_id", self.destination_session_id.as_str()),
            ("destination_turn_id", self.destination_turn_id.as_str()),
            ("continuation_reason", self.reason.as_str()),
            ("continuation_authority", self.authority.as_str()),
        ] {
            validate_text(field, value)?;
        }
        let detected_tail_is_exact = self.detection_mode
            != ContinuationDetectionModeV1::DetectedOnNextSession
            || (self.source_exit_anchor == self.source_last_anchor
                && self.source_last_anchor.cycle_order().checked_add(1)
                    == Some(self.destination_entry_anchor.cycle_order()));
        if self.source_session_id == self.destination_session_id
            || self.source_segment_id == self.destination_segment_id
            || self.destination_project_session_sequence == 0
            || self.destination_session_work_sequence == 0
            || self.destination_cycle_segment_sequence < 2
            || self.source_exit_anchor.cycle_order() < self.source_last_anchor.cycle_order()
            || self.destination_entry_anchor.cycle_order() <= self.source_exit_anchor.cycle_order()
            || !detected_tail_is_exact
        {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        Ok(())
    }
}

/// Frozen Stage 10 preparation evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalPreparedV1 {
    prepared_id: String,
    basis: TerminalPreparationBasisV1,
    logical_cycle_id: String,
    final_close_anchor: CanonicalAnchorV1,
    frozen_final_text_sha256: Sha256Digest,
}

/// Durable reason that permits one Project History terminal preparation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalPreparationBasisV1 {
    /// Normal success path backed by an exact Stage 9 publication.
    Published {
        /// Exact Stage 9 publication identity.
        publication_id: String,
    },
    /// User-authorized non-success path backed by the exact permanent Stage 9 blocker.
    NonSuccess {
        /// Exact permanent Stage 9 blocking judgment.
        blocking_judgment_anchor: CanonicalAnchorV1,
        /// Explicit user authority for non-success release.
        authorization: String,
        /// Truthful non-success reason.
        reason: String,
    },
    /// Generic user-requested termination of the latest active logical cycle.
    UserTerminated {
        /// Exact nonblank user authorization supplied at the termination boundary.
        authorization: String,
    },
    /// Automatic failure close, with its original failure reason.
    FailureTerminated {
        /// Reason completion was impossible.
        reason: String,
    },
    /// Stage 3 ended for a corrected plan, without report publication.
    PlanChangeTerminated {
        /// Original correction reason.
        reason: String,
    },
}

impl TerminalPreparedV1 {
    /// Creates terminal preparation evidence.
    ///
    /// # Errors
    /// Returns an error for invalid identity text.
    pub(super) fn new(
        prepared_id: impl Into<String>,
        publication_id: impl Into<String>,
        logical_cycle_id: impl Into<String>,
        final_close_anchor: CanonicalAnchorV1,
        frozen_final_text_sha256: Sha256Digest,
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        let value = Self {
            prepared_id: prepared_id.into(),
            basis: TerminalPreparationBasisV1::Published { publication_id: publication_id.into() },
            logical_cycle_id: logical_cycle_id.into(),
            final_close_anchor,
            frozen_final_text_sha256,
        };
        value.validate()?;
        Ok(value)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn new_non_success(
        prepared_id: impl Into<String>,
        logical_cycle_id: impl Into<String>,
        final_close_anchor: CanonicalAnchorV1,
        frozen_final_text_sha256: Sha256Digest,
        blocking_judgment_anchor: CanonicalAnchorV1,
        authorization: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        let value = Self {
            prepared_id: prepared_id.into(),
            basis: TerminalPreparationBasisV1::NonSuccess {
                blocking_judgment_anchor,
                authorization: authorization.into(),
                reason: reason.into(),
            },
            logical_cycle_id: logical_cycle_id.into(),
            final_close_anchor,
            frozen_final_text_sha256,
        };
        value.validate()?;
        Ok(value)
    }

    pub(super) fn new_user_terminated(
        prepared_id: impl Into<String>,
        logical_cycle_id: impl Into<String>,
        final_close_anchor: CanonicalAnchorV1,
        frozen_final_text_sha256: Sha256Digest,
        authorization: impl Into<String>,
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        let value = Self {
            prepared_id: prepared_id.into(),
            basis: TerminalPreparationBasisV1::UserTerminated {
                authorization: authorization.into(),
            },
            logical_cycle_id: logical_cycle_id.into(),
            final_close_anchor,
            frozen_final_text_sha256,
        };
        value.validate()?;
        Ok(value)
    }

    pub(super) fn new_failure_terminated(
        prepared_id: impl Into<String>,
        logical_cycle_id: impl Into<String>,
        final_close_anchor: CanonicalAnchorV1,
        frozen_final_text_sha256: Sha256Digest,
        reason: impl Into<String>,
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        let value = Self {
            prepared_id: prepared_id.into(),
            basis: TerminalPreparationBasisV1::FailureTerminated { reason: reason.into() },
            logical_cycle_id: logical_cycle_id.into(),
            final_close_anchor,
            frozen_final_text_sha256,
        };
        value.validate()?;
        Ok(value)
    }

    /// Records an explicit Stage 3 plan-change terminal basis.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new_plan_change_terminated(
        prepared_id: impl Into<String>,
        logical_cycle_id: impl Into<String>,
        final_close_anchor: CanonicalAnchorV1,
        frozen_final_text_sha256: Sha256Digest,
        reason: impl Into<String>,
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        let value = Self {
            prepared_id: prepared_id.into(),
            basis: TerminalPreparationBasisV1::PlanChangeTerminated { reason: reason.into() },
            logical_cycle_id: logical_cycle_id.into(),
            final_close_anchor,
            frozen_final_text_sha256,
        };
        value.validate()?;
        Ok(value)
    }

    fn validate(&self) -> Result<(), ProjectHistoryLifecycleError> {
        validate_text("prepared_id", &self.prepared_id)?;
        validate_text("logical_cycle_id", &self.logical_cycle_id)?;
        match &self.basis {
            TerminalPreparationBasisV1::Published { publication_id } => {
                validate_text("publication_id", publication_id)?;
            }
            TerminalPreparationBasisV1::NonSuccess {
                blocking_judgment_anchor,
                authorization,
                reason,
            } => {
                validate_text("non_success_authorization", authorization)?;
                validate_text("non_success_reason", reason)?;
                if blocking_judgment_anchor.cycle_order() >= self.final_close_anchor.cycle_order() {
                    return Err(ProjectHistoryLifecycleError::IllegalTransition);
                }
            }
            TerminalPreparationBasisV1::UserTerminated { authorization } => {
                validate_text("user_terminated_authorization", authorization)?;
            }
            TerminalPreparationBasisV1::PlanChangeTerminated { reason }
            | TerminalPreparationBasisV1::FailureTerminated { reason } => {
                validate_text("failure_terminated_reason", reason)?;
            }
        }
        Ok(())
    }

    /// Returns the stable preparation identity.
    #[must_use]
    pub fn prepared_id(&self) -> &str {
        &self.prepared_id
    }

    /// Returns the terminal preparation basis.
    #[must_use]
    pub const fn basis(&self) -> &TerminalPreparationBasisV1 {
        &self.basis
    }

    /// Returns the referenced Stage 9 publication identity on the normal success path.
    #[must_use]
    pub fn publication_id(&self) -> Option<&str> {
        match &self.basis {
            TerminalPreparationBasisV1::Published { publication_id } => Some(publication_id),
            TerminalPreparationBasisV1::NonSuccess { .. }
            | TerminalPreparationBasisV1::UserTerminated { .. }
            | TerminalPreparationBasisV1::FailureTerminated { .. }
            | TerminalPreparationBasisV1::PlanChangeTerminated { .. } => None,
        }
    }

    /// Returns the terminal logical cycle identity.
    #[must_use]
    pub fn logical_cycle_id(&self) -> &str {
        &self.logical_cycle_id
    }

    /// Returns the exact canonical `FinalClose` anchor.
    #[must_use]
    pub const fn final_close_anchor(&self) -> &CanonicalAnchorV1 {
        &self.final_close_anchor
    }

    /// Returns the frozen final-text SHA-256.
    #[must_use]
    pub const fn frozen_final_text_sha256(&self) -> Sha256Digest {
        self.frozen_final_text_sha256
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        match &self.basis {
            TerminalPreparationBasisV1::Published { publication_id } => encode_fields(&[
                self.prepared_id.as_bytes(),
                publication_id.as_bytes(),
                self.logical_cycle_id.as_bytes(),
                &self.final_close_anchor.encode(),
                self.frozen_final_text_sha256.as_bytes(),
            ]),
            TerminalPreparationBasisV1::NonSuccess {
                blocking_judgment_anchor,
                authorization,
                reason,
            } => {
                let mut output = NON_SUCCESS_TERMINAL_PREPARED_MAGIC.to_vec();
                output.extend_from_slice(&encode_fields(&[
                    self.prepared_id.as_bytes(),
                    self.logical_cycle_id.as_bytes(),
                    &self.final_close_anchor.encode(),
                    self.frozen_final_text_sha256.as_bytes(),
                    &blocking_judgment_anchor.encode(),
                    authorization.as_bytes(),
                    reason.as_bytes(),
                ]));
                output
            }
            TerminalPreparationBasisV1::UserTerminated { authorization } => {
                let mut output = USER_TERMINATED_TERMINAL_PREPARED_MAGIC.to_vec();
                output.extend_from_slice(&encode_fields(&[
                    self.prepared_id.as_bytes(),
                    self.logical_cycle_id.as_bytes(),
                    &self.final_close_anchor.encode(),
                    self.frozen_final_text_sha256.as_bytes(),
                    authorization.as_bytes(),
                ]));
                output
            }
            TerminalPreparationBasisV1::FailureTerminated { reason } => {
                let mut output = FAILURE_TERMINATED_TERMINAL_PREPARED_MAGIC.to_vec();
                output.extend_from_slice(&encode_fields(&[
                    self.prepared_id.as_bytes(),
                    self.logical_cycle_id.as_bytes(),
                    &self.final_close_anchor.encode(),
                    self.frozen_final_text_sha256.as_bytes(),
                    reason.as_bytes(),
                ]));
                output
            }
            TerminalPreparationBasisV1::PlanChangeTerminated { reason } => {
                let mut output = PLAN_CHANGE_TERMINAL_PREPARED_MAGIC.to_vec();
                output.extend_from_slice(&encode_fields(&[
                    self.prepared_id.as_bytes(),
                    self.logical_cycle_id.as_bytes(),
                    &self.final_close_anchor.encode(),
                    self.frozen_final_text_sha256.as_bytes(),
                    reason.as_bytes(),
                ]));
                output
            }
        }
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self, ProjectHistoryLifecycleError> {
        if let Some(bytes) = bytes.strip_prefix(PLAN_CHANGE_TERMINAL_PREPARED_MAGIC) {
            let mut reader = FieldReader::new(bytes);
            let value = Self::new_plan_change_terminated(
                decode_text("prepared_id", reader.field(1)?)?,
                decode_text("logical_cycle_id", reader.field(2)?)?,
                CanonicalAnchorV1::decode(reader.field(3)?)?,
                decode_digest(reader.field(4)?)?,
                decode_text("plan_change_terminated_reason", reader.field(5)?)?,
            )?;
            reader.finish()?;
            return Ok(value);
        }
        if let Some(bytes) = bytes.strip_prefix(FAILURE_TERMINATED_TERMINAL_PREPARED_MAGIC) {
            let mut reader = FieldReader::new(bytes);
            let value = Self::new_failure_terminated(
                decode_text("prepared_id", reader.field(1)?)?,
                decode_text("logical_cycle_id", reader.field(2)?)?,
                CanonicalAnchorV1::decode(reader.field(3)?)?,
                decode_digest(reader.field(4)?)?,
                decode_text("failure_terminated_reason", reader.field(5)?)?,
            )?;
            reader.finish()?;
            return Ok(value);
        }
        if let Some(bytes) = bytes.strip_prefix(USER_TERMINATED_TERMINAL_PREPARED_MAGIC) {
            let mut reader = FieldReader::new(bytes);
            let value = Self::new_user_terminated(
                decode_text("prepared_id", reader.field(1)?)?,
                decode_text("logical_cycle_id", reader.field(2)?)?,
                CanonicalAnchorV1::decode(reader.field(3)?)?,
                decode_digest(reader.field(4)?)?,
                decode_text("user_terminated_authorization", reader.field(5)?)?,
            )?;
            reader.finish()?;
            return Ok(value);
        }
        if let Some(bytes) = bytes.strip_prefix(NON_SUCCESS_TERMINAL_PREPARED_MAGIC) {
            let mut reader = FieldReader::new(bytes);
            let value = Self::new_non_success(
                decode_text("prepared_id", reader.field(1)?)?,
                decode_text("logical_cycle_id", reader.field(2)?)?,
                CanonicalAnchorV1::decode(reader.field(3)?)?,
                decode_digest(reader.field(4)?)?,
                CanonicalAnchorV1::decode(reader.field(5)?)?,
                decode_text("non_success_authorization", reader.field(6)?)?,
                decode_text("non_success_reason", reader.field(7)?)?,
            )?;
            reader.finish()?;
            return Ok(value);
        }
        let mut reader = FieldReader::new(bytes);
        let value = Self::new(
            decode_text("prepared_id", reader.field(1)?)?,
            decode_text("publication_id", reader.field(2)?)?,
            decode_text("logical_cycle_id", reader.field(3)?)?,
            CanonicalAnchorV1::decode(reader.field(4)?)?,
            decode_digest(reader.field(5)?)?,
        )?;
        reader.finish()?;
        Ok(value)
    }
}

/// Structural automatic Stop evidence that releases one terminal cycle association.
///
/// The preparation identity, logical cycle, canonical `FinalClose` anchor, and frozen final-text
/// digest come from durable terminal preparation. Runtime session and turn identify only the Stop
/// invocation that appended this record; they are not terminal authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalBoundV1 {
    prepared_id: String,
    logical_cycle_id: String,
    runtime_session_id: String,
    runtime_turn_id: String,
    terminal_anchor: CanonicalAnchorV1,
    message_sha256: Sha256Digest,
}

impl TerminalBoundV1 {
    /// Creates structural terminal Stop evidence.
    ///
    /// # Errors
    /// Returns an error for invalid identity text.
    pub(super) fn new(
        prepared_id: impl Into<String>,
        logical_cycle_id: impl Into<String>,
        runtime_session_id: impl Into<String>,
        runtime_turn_id: impl Into<String>,
        terminal_anchor: CanonicalAnchorV1,
        frozen_final_text_sha256: Sha256Digest,
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        let value = Self {
            prepared_id: prepared_id.into(),
            logical_cycle_id: logical_cycle_id.into(),
            runtime_session_id: runtime_session_id.into(),
            runtime_turn_id: runtime_turn_id.into(),
            terminal_anchor,
            message_sha256: frozen_final_text_sha256,
        };
        for (field, text) in [
            ("prepared_id", value.prepared_id.as_str()),
            ("logical_cycle_id", value.logical_cycle_id.as_str()),
            ("runtime_session_id", value.runtime_session_id.as_str()),
            ("runtime_turn_id", value.runtime_turn_id.as_str()),
        ] {
            validate_text(field, text)?;
        }
        Ok(value)
    }

    /// Returns the matched preparation identity.
    #[must_use]
    pub fn prepared_id(&self) -> &str {
        &self.prepared_id
    }

    /// Returns the terminal logical cycle identity.
    #[must_use]
    pub fn logical_cycle_id(&self) -> &str {
        &self.logical_cycle_id
    }

    /// Returns the runtime session provenance of the appending Stop invocation.
    #[must_use]
    pub fn runtime_session_id(&self) -> &str {
        &self.runtime_session_id
    }

    /// Returns the runtime turn provenance of the appending Stop invocation.
    #[must_use]
    pub fn runtime_turn_id(&self) -> &str {
        &self.runtime_turn_id
    }

    /// Returns the exact canonical `FinalClose` anchor reused by this terminal binding.
    #[must_use]
    pub const fn terminal_anchor(&self) -> &CanonicalAnchorV1 {
        &self.terminal_anchor
    }

    /// Returns the frozen final-text digest copied from terminal preparation.
    ///
    /// The `message_sha256` name and wire position are retained for v1 codec compatibility.
    #[must_use]
    pub const fn message_sha256(&self) -> Sha256Digest {
        self.message_sha256
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        encode_fields(&[
            self.prepared_id.as_bytes(),
            self.logical_cycle_id.as_bytes(),
            self.runtime_session_id.as_bytes(),
            self.runtime_turn_id.as_bytes(),
            &self.terminal_anchor.encode(),
            self.message_sha256.as_bytes(),
        ])
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self, ProjectHistoryLifecycleError> {
        let mut reader = FieldReader::new(bytes);
        let value = Self::new(
            decode_text("prepared_id", reader.field(1)?)?,
            decode_text("logical_cycle_id", reader.field(2)?)?,
            decode_text("runtime_session_id", reader.field(3)?)?,
            decode_text("runtime_turn_id", reader.field(4)?)?,
            CanonicalAnchorV1::decode(reader.field(5)?)?,
            decode_digest(reader.field(6)?)?,
        )?;
        reader.finish()?;
        Ok(value)
    }
}
