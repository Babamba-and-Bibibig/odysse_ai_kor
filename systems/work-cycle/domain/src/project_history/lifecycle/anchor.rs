//! Canonical anchors and typed no-mutation observations.

use super::{ProjectHistoryLifecycleError, VERSION};
use crate::canonical_evidence::Sha256Digest;
use crate::project_history::{
    FieldReader, SegmentEntryInputV1, decode_digest, decode_text, decode_u16, decode_u64,
    encode_fields, ensure_canonical, expect_exact, expect_u16,
};

const ANCHOR_DOMAIN: &[u8] = b"xavi.project-history-canonical-anchor.v1";

/// Exact canonical record identity and prefix state used by a lifecycle boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalAnchorV1 {
    record_id: String,
    cycle_order: u64,
    envelope_hash: Sha256Digest,
    after_state_hash: Sha256Digest,
    prefix_digest_version: u16,
    prefix_digest: Sha256Digest,
}

impl CanonicalAnchorV1 {
    /// Creates a strict V1 canonical anchor.
    ///
    /// # Errors
    /// Returns an error for invalid text, zero order, or a non-V1 prefix version.
    pub fn new(
        record_id: impl Into<String>,
        cycle_order: u64,
        envelope_hash: Sha256Digest,
        after_state_hash: Sha256Digest,
        prefix_digest_version: u16,
        prefix_digest: Sha256Digest,
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        let record_id = record_id.into();
        SegmentEntryInputV1::new(
            record_id.clone(),
            cycle_order,
            envelope_hash,
            after_state_hash,
            prefix_digest_version,
            prefix_digest,
        )?;
        Ok(Self {
            record_id,
            cycle_order,
            envelope_hash,
            after_state_hash,
            prefix_digest_version,
            prefix_digest,
        })
    }

    /// Copies an existing validated segment-entry anchor.
    #[must_use]
    pub fn from_segment_entry(value: &SegmentEntryInputV1) -> Self {
        Self {
            record_id: value.canonical_record_id().to_owned(),
            cycle_order: value.canonical_cycle_order(),
            envelope_hash: value.canonical_envelope_hash(),
            after_state_hash: value.canonical_after_state_hash(),
            prefix_digest_version: value.canonical_prefix_digest_version(),
            prefix_digest: value.canonical_prefix_digest(),
        }
    }

    /// Returns the canonical record identity.
    #[must_use]
    pub fn record_id(&self) -> &str {
        &self.record_id
    }

    /// Returns the one-based canonical cycle order.
    #[must_use]
    pub const fn cycle_order(&self) -> u64 {
        self.cycle_order
    }

    /// Returns the canonical envelope hash.
    #[must_use]
    pub const fn envelope_hash(&self) -> Sha256Digest {
        self.envelope_hash
    }

    /// Returns the canonical after-state hash.
    #[must_use]
    pub const fn after_state_hash(&self) -> Sha256Digest {
        self.after_state_hash
    }

    /// Returns the canonical prefix-digest version.
    #[must_use]
    pub const fn prefix_digest_version(&self) -> u16 {
        self.prefix_digest_version
    }

    /// Returns the canonical prefix digest.
    #[must_use]
    pub const fn prefix_digest(&self) -> Sha256Digest {
        self.prefix_digest
    }

    /// Encodes strict canonical anchor bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode_fields(&[
            ANCHOR_DOMAIN,
            &VERSION.to_be_bytes(),
            self.record_id.as_bytes(),
            &self.cycle_order.to_be_bytes(),
            self.envelope_hash.as_bytes(),
            self.after_state_hash.as_bytes(),
            &self.prefix_digest_version.to_be_bytes(),
            self.prefix_digest.as_bytes(),
        ])
    }

    /// Decodes strict canonical anchor bytes.
    ///
    /// # Errors
    /// Returns an error for malformed or noncanonical bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProjectHistoryLifecycleError> {
        let mut reader = FieldReader::new(bytes);
        expect_exact(reader.field(1)?, ANCHOR_DOMAIN)?;
        expect_u16(reader.field(2)?, VERSION)?;
        let value = Self::new(
            decode_text("canonical_record_id", reader.field(3)?)?,
            decode_u64(reader.field(4)?)?,
            decode_digest(reader.field(5)?)?,
            decode_digest(reader.field(6)?)?,
            decode_u16(reader.field(7)?)?,
            decode_digest(reader.field(8)?)?,
        )?;
        reader.finish()?;
        ensure_canonical(bytes, &value.encode())?;
        Ok(value)
    }

    pub(super) fn to_segment_entry(
        &self,
    ) -> Result<SegmentEntryInputV1, ProjectHistoryLifecycleError> {
        Ok(SegmentEntryInputV1::new(
            self.record_id.clone(),
            self.cycle_order,
            self.envelope_hash,
            self.after_state_hash,
            self.prefix_digest_version,
            self.prefix_digest,
        )?)
    }
}

/// One of the ten work-cycle stages used by continuation evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum LifecycleStageV1 {
    /// Stage 1.
    Stage1 = 1,
    /// Stage 2.
    Stage2,
    /// Stage 3.
    Stage3,
    /// Stage 4.
    Stage4,
    /// Stage 5.
    Stage5,
    /// Stage 6.
    Stage6,
    /// Stage 7.
    Stage7,
    /// Stage 8.
    Stage8,
    /// Stage 9.
    Stage9,
    /// Stage 10.
    Stage10,
}

impl LifecycleStageV1 {
    /// Returns the stable one-based code.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub(super) fn from_code(code: u8) -> Result<Self, ProjectHistoryLifecycleError> {
        const ALL: [LifecycleStageV1; 10] = [
            LifecycleStageV1::Stage1,
            LifecycleStageV1::Stage2,
            LifecycleStageV1::Stage3,
            LifecycleStageV1::Stage4,
            LifecycleStageV1::Stage5,
            LifecycleStageV1::Stage6,
            LifecycleStageV1::Stage7,
            LifecycleStageV1::Stage8,
            LifecycleStageV1::Stage9,
            LifecycleStageV1::Stage10,
        ];
        ALL.get(usize::from(code.saturating_sub(1)))
            .copied()
            .filter(|stage| stage.code() == code)
            .ok_or(ProjectHistoryLifecycleError::InvalidEncoding)
    }
}

/// Exact stage and positive attempt retained at a continuation boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageAttemptV1 {
    stage: LifecycleStageV1,
    attempt: u64,
}

impl StageAttemptV1 {
    /// Creates a stage/attempt pair.
    ///
    /// # Errors
    /// Returns an error when `attempt` is zero.
    pub fn new(
        stage: LifecycleStageV1,
        attempt: u64,
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        if attempt == 0 {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        Ok(Self { stage, attempt })
    }

    /// Returns the stage.
    #[must_use]
    pub const fn stage(self) -> LifecycleStageV1 {
        self.stage
    }

    /// Returns the positive attempt.
    #[must_use]
    pub const fn attempt(self) -> u64 {
        self.attempt
    }

    pub(super) fn encode(self) -> Vec<u8> {
        encode_fields(&[&[self.stage.code()], &self.attempt.to_be_bytes()])
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self, ProjectHistoryLifecycleError> {
        let mut reader = FieldReader::new(bytes);
        let stage_bytes = reader.field(1)?;
        let [stage_code] = stage_bytes else {
            return Err(ProjectHistoryLifecycleError::InvalidEncoding);
        };
        let value =
            Self::new(LifecycleStageV1::from_code(*stage_code)?, decode_u64(reader.field(2)?)?)?;
        reader.finish()?;
        Ok(value)
    }
}
