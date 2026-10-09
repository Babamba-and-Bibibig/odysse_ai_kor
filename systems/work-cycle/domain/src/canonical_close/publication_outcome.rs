//! Exact post-preparation Stage 9 publication outcome evidence.

use std::num::NonZeroU64;

use crate::canonical_cycle::{
    CanonicalStage, CycleState, CycleStateView, JudgmentKind, NextDecision,
};
use crate::canonical_evidence::Sha256Digest;
use crate::project_history::{CanonicalAnchorV1, Stage9ArtifactSetV1};

use super::{
    CloseEvidenceError, Reader, Stage9PublicationBinding, put_bytes, put_string, put_u64,
    validate_text,
};

const MAGIC: &[u8; 4] = b"XPO1";

/// Exact Project History and `current` readback proving a committed Stage 9 publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage9CommittedReceiptV1 {
    project_id: String,
    event_id: String,
    project_order: NonZeroU64,
    event_hash: Sha256Digest,
    state_hash: Sha256Digest,
    current_publication_id: String,
    current_pointer_sha256: Sha256Digest,
    current_artifact_set: Stage9ArtifactSetV1,
}

impl Stage9CommittedReceiptV1 {
    /// Creates exact external-commit readback.
    ///
    /// # Errors
    /// Returns an error for blank identities or zero project order.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        project_id: impl Into<String>,
        event_id: impl Into<String>,
        project_order: u64,
        event_hash: Sha256Digest,
        state_hash: Sha256Digest,
        current_publication_id: impl Into<String>,
        current_pointer_sha256: Sha256Digest,
        current_artifact_set: Stage9ArtifactSetV1,
    ) -> Result<Self, CloseEvidenceError> {
        let value = Self {
            project_id: project_id.into(),
            event_id: event_id.into(),
            project_order: NonZeroU64::new(project_order)
                .ok_or(CloseEvidenceError::InvalidEncoding)?,
            event_hash,
            state_hash,
            current_publication_id: current_publication_id.into(),
            current_pointer_sha256,
            current_artifact_set,
        };
        for (field, text) in [
            ("project_id", value.project_id.as_str()),
            ("project_event_id", value.event_id.as_str()),
            ("current_publication_id", value.current_publication_id.as_str()),
        ] {
            validate_text(field, text)?;
        }
        Ok(value)
    }

    #[must_use]
    /// Returns the registered Project History identity.
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    #[must_use]
    /// Returns the committed Stage 9 project-event identity.
    pub fn event_id(&self) -> &str {
        &self.event_id
    }

    #[must_use]
    /// Returns the committed project-event order.
    pub const fn project_order(&self) -> NonZeroU64 {
        self.project_order
    }

    #[must_use]
    /// Returns the committed project-event hash.
    pub const fn event_hash(&self) -> Sha256Digest {
        self.event_hash
    }

    #[must_use]
    /// Returns the reducer state hash after the project event.
    pub const fn state_hash(&self) -> Sha256Digest {
        self.state_hash
    }

    #[must_use]
    /// Returns the publication selected by exact `current` readback.
    pub fn current_publication_id(&self) -> &str {
        &self.current_publication_id
    }

    #[must_use]
    /// Returns the digest of the exact `current` pointer bytes.
    pub const fn current_pointer_sha256(&self) -> Sha256Digest {
        self.current_pointer_sha256
    }

    #[must_use]
    /// Returns the exact artifact set selected by `current`.
    pub const fn current_artifact_set(&self) -> &Stage9ArtifactSetV1 {
        &self.current_artifact_set
    }
}

/// Immutable Project History cutoff conflict proving that prepared publication cannot commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage9PermanentRejectionV1 {
    project_id: String,
    history_order: NonZeroU64,
    history_event_hash: Sha256Digest,
    history_state_hash: Sha256Digest,
    segment_id: String,
    supplied_cutoff: CanonicalAnchorV1,
    durable_cutoff: CanonicalAnchorV1,
}

impl Stage9PermanentRejectionV1 {
    /// Creates one exact immutable cutoff rejection.
    ///
    /// # Errors
    /// Returns an error unless the identities are nonblank and the two cutoff anchors differ.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        project_id: impl Into<String>,
        history_order: u64,
        history_event_hash: Sha256Digest,
        history_state_hash: Sha256Digest,
        segment_id: impl Into<String>,
        supplied_cutoff: CanonicalAnchorV1,
        durable_cutoff: CanonicalAnchorV1,
    ) -> Result<Self, CloseEvidenceError> {
        let value = Self {
            project_id: project_id.into(),
            history_order: NonZeroU64::new(history_order)
                .ok_or(CloseEvidenceError::InvalidEncoding)?,
            history_event_hash,
            history_state_hash,
            segment_id: segment_id.into(),
            supplied_cutoff,
            durable_cutoff,
        };
        validate_text("project_id", &value.project_id)?;
        validate_text("segment_id", &value.segment_id)?;
        if value.supplied_cutoff == value.durable_cutoff {
            return Err(CloseEvidenceError::InvalidEncoding);
        }
        Ok(value)
    }

    #[must_use]
    /// Returns the registered Project History identity.
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    #[must_use]
    /// Returns the immutable Project History head order used for classification.
    pub const fn history_order(&self) -> NonZeroU64 {
        self.history_order
    }

    #[must_use]
    /// Returns the immutable Project History head event hash.
    pub const fn history_event_hash(&self) -> Sha256Digest {
        self.history_event_hash
    }

    #[must_use]
    /// Returns the immutable Project History head state hash.
    pub const fn history_state_hash(&self) -> Sha256Digest {
        self.history_state_hash
    }

    #[must_use]
    /// Returns the source segment whose cutoff conflicts.
    pub fn segment_id(&self) -> &str {
        &self.segment_id
    }

    #[must_use]
    /// Returns the cutoff supplied by the prepared report input.
    pub const fn supplied_cutoff(&self) -> &CanonicalAnchorV1 {
        &self.supplied_cutoff
    }

    #[must_use]
    /// Returns the cutoff fixed by durable continuation evidence.
    pub const fn durable_cutoff(&self) -> &CanonicalAnchorV1 {
        &self.durable_cutoff
    }
}

/// Post-preparation Stage 9 outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stage9PublicationOutcomeV1 {
    /// Project History and `current` both passed exact readback.
    Committed(Stage9CommittedReceiptV1),
    /// Immutable prepared inputs conflict with the durable lifecycle cutoff.
    PermanentlyRejected(Stage9PermanentRejectionV1),
}

/// Typed payload for the only public Stage 9 close judgment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage9PublicationOutcomeEvidenceV1 {
    attempt_sequence: NonZeroU64,
    cycle_id: String,
    report_close_anchor: CanonicalAnchorV1,
    publication: Stage9PublicationBinding,
    outcome: Stage9PublicationOutcomeV1,
    rationale: String,
}

impl Stage9PublicationOutcomeEvidenceV1 {
    /// Creates a Stage 9 publication outcome bound to the active close attempt.
    ///
    /// # Errors
    /// Returns an error for state, identity, or committed-readback mismatches.
    pub fn new(
        state: CycleState,
        cycle_id: impl Into<String>,
        report_close_anchor: CanonicalAnchorV1,
        publication: Stage9PublicationBinding,
        outcome: Stage9PublicationOutcomeV1,
        rationale: impl Into<String>,
    ) -> Result<Self, CloseEvidenceError> {
        let CycleStateView::ReportCloseOperations(attempt) = state.view() else {
            return Err(CloseEvidenceError::StateMismatch);
        };
        let value = Self {
            attempt_sequence: attempt.sequence(),
            cycle_id: cycle_id.into(),
            report_close_anchor,
            publication,
            outcome,
            rationale: rationale.into(),
        };
        value.validate()?;
        Ok(value)
    }

    fn from_parts(
        attempt_sequence: NonZeroU64,
        cycle_id: String,
        report_close_anchor: CanonicalAnchorV1,
        publication: Stage9PublicationBinding,
        outcome: Stage9PublicationOutcomeV1,
        rationale: String,
    ) -> Result<Self, CloseEvidenceError> {
        let value = Self {
            attempt_sequence,
            cycle_id,
            report_close_anchor,
            publication,
            outcome,
            rationale,
        };
        value.validate()?;
        Ok(value)
    }

    fn validate(&self) -> Result<(), CloseEvidenceError> {
        validate_text("cycle_id", &self.cycle_id)?;
        validate_text("stage9_publication_rationale", &self.rationale)?;
        if let Stage9PublicationOutcomeV1::Committed(receipt) = &self.outcome
            && (receipt.current_publication_id() != self.publication.publication_id()
                || receipt.current_artifact_set().aggregate_digest()
                    != self.publication.artifact_set_hash()
                || receipt.current_artifact_set().asset_version()
                    != self.publication.asset_version())
        {
            return Err(CloseEvidenceError::InvalidEncoding);
        }
        Ok(())
    }

    #[must_use]
    /// Returns whether the payload names the exact active `ReportClose` attempt.
    pub fn matches_state(&self, state: CycleState) -> bool {
        matches!(
            state.view(),
            CycleStateView::ReportCloseOperations(attempt)
                if attempt.stage() == CanonicalStage::ReportClose
                    && attempt.sequence() == self.attempt_sequence
        )
    }

    #[must_use]
    /// Returns the logical cycle identity.
    pub fn cycle_id(&self) -> &str {
        &self.cycle_id
    }

    #[must_use]
    /// Returns the exact canonical `ReportClose` anchor.
    pub const fn report_close_anchor(&self) -> &CanonicalAnchorV1 {
        &self.report_close_anchor
    }

    #[must_use]
    /// Returns the immutable local publication binding.
    pub const fn publication(&self) -> &Stage9PublicationBinding {
        &self.publication
    }

    #[must_use]
    /// Returns the observed external publication outcome.
    pub const fn outcome(&self) -> &Stage9PublicationOutcomeV1 {
        &self.outcome
    }

    #[must_use]
    /// Returns the factual judgment rationale.
    pub fn rationale(&self) -> &str {
        &self.rationale
    }

    #[must_use]
    /// Derives the sole judgment allowed by the observed outcome.
    pub const fn judgment(&self) -> (JudgmentKind, NextDecision) {
        match self.outcome {
            Stage9PublicationOutcomeV1::Committed(_) => {
                (JudgmentKind::Stage9Complete, NextDecision::Enter(CanonicalStage::FinalReport))
            }
            Stage9PublicationOutcomeV1::PermanentlyRejected(_) => {
                (JudgmentKind::Stage9Incomplete, NextDecision::RemainBlocked)
            }
        }
    }

    #[must_use]
    /// Encodes strict Stage 9 outcome bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(MAGIC);
        put_u64(&mut output, self.attempt_sequence.get());
        put_string(&mut output, &self.cycle_id);
        put_bytes(&mut output, &self.report_close_anchor.encode());
        encode_binding(&mut output, &self.publication);
        match &self.outcome {
            Stage9PublicationOutcomeV1::Committed(receipt) => {
                output.push(1);
                put_string(&mut output, receipt.project_id());
                put_string(&mut output, receipt.event_id());
                put_u64(&mut output, receipt.project_order().get());
                output.extend_from_slice(receipt.event_hash().as_bytes());
                output.extend_from_slice(receipt.state_hash().as_bytes());
                put_string(&mut output, receipt.current_publication_id());
                output.extend_from_slice(receipt.current_pointer_sha256().as_bytes());
                put_bytes(&mut output, &receipt.current_artifact_set().encode());
            }
            Stage9PublicationOutcomeV1::PermanentlyRejected(rejection) => {
                output.push(2);
                put_string(&mut output, rejection.project_id());
                put_u64(&mut output, rejection.history_order().get());
                output.extend_from_slice(rejection.history_event_hash().as_bytes());
                output.extend_from_slice(rejection.history_state_hash().as_bytes());
                put_string(&mut output, rejection.segment_id());
                put_bytes(&mut output, &rejection.supplied_cutoff().encode());
                put_bytes(&mut output, &rejection.durable_cutoff().encode());
            }
        }
        put_string(&mut output, &self.rationale);
        output
    }

    /// Decodes strict Stage 9 publication outcome bytes.
    ///
    /// # Errors
    /// Returns an error for malformed, contradictory, or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CloseEvidenceError> {
        let mut reader = Reader::new(bytes);
        if reader.take(MAGIC.len())? != MAGIC {
            return Err(CloseEvidenceError::InvalidEncoding);
        }
        let attempt_sequence =
            NonZeroU64::new(reader.read_u64()?).ok_or(CloseEvidenceError::InvalidEncoding)?;
        let cycle_id = reader.read_string()?;
        let report_close_anchor = CanonicalAnchorV1::decode(reader.read_bytes()?)
            .map_err(|_| CloseEvidenceError::InvalidEncoding)?;
        let publication = decode_binding(&mut reader)?;
        let outcome = match reader.read_u8()? {
            1 => Stage9PublicationOutcomeV1::Committed(Stage9CommittedReceiptV1::new(
                reader.read_string()?,
                reader.read_string()?,
                reader.read_u64()?,
                reader.read_digest()?,
                reader.read_digest()?,
                reader.read_string()?,
                reader.read_digest()?,
                Stage9ArtifactSetV1::decode(reader.read_bytes()?)
                    .map_err(|_| CloseEvidenceError::InvalidEncoding)?,
            )?),
            2 => Stage9PublicationOutcomeV1::PermanentlyRejected(Stage9PermanentRejectionV1::new(
                reader.read_string()?,
                reader.read_u64()?,
                reader.read_digest()?,
                reader.read_digest()?,
                reader.read_string()?,
                CanonicalAnchorV1::decode(reader.read_bytes()?)
                    .map_err(|_| CloseEvidenceError::InvalidEncoding)?,
                CanonicalAnchorV1::decode(reader.read_bytes()?)
                    .map_err(|_| CloseEvidenceError::InvalidEncoding)?,
            )?),
            _ => return Err(CloseEvidenceError::InvalidEncoding),
        };
        let rationale = reader.read_string()?;
        if !reader.is_empty() {
            return Err(CloseEvidenceError::InvalidEncoding);
        }
        Self::from_parts(
            attempt_sequence,
            cycle_id,
            report_close_anchor,
            publication,
            outcome,
            rationale,
        )
    }
}

fn encode_binding(output: &mut Vec<u8>, binding: &Stage9PublicationBinding) {
    put_string(output, binding.publication_id());
    output.extend_from_slice(binding.input_snapshot_hash().as_bytes());
    output.extend_from_slice(binding.artifact_set_hash().as_bytes());
    output.extend_from_slice(binding.asset_version().as_bytes());
}

fn decode_binding(reader: &mut Reader<'_>) -> Result<Stage9PublicationBinding, CloseEvidenceError> {
    Stage9PublicationBinding::new(
        reader.read_string()?,
        reader.read_digest()?,
        reader.read_digest()?,
        reader.read_digest()?,
    )
}
