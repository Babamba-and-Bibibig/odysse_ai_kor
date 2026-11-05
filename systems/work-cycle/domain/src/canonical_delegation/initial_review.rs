//! Explicit review of stored instruction material before its first execution.

use super::{CodecKind, DelegationError, Reader, put_string, validate_text};
use crate::canonical_evidence::Sha256Digest;
use std::num::NonZeroU64;

/// The root's semantic decision, distinct from a Stage acceptance judgment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitialReviewDecision {
    /// The reviewed material is ready for one initial execution.
    Approve,
    /// New material must replace this unexecuted preparation and be reviewed again.
    Revise,
}

/// State-neutral review bound to the exact stored instruction and original submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialDispatchReview {
    /// The stored instruction reviewed by the root.
    pub injection_id: String,
    /// Hash of that immutable instruction payload.
    pub injection_hash: Sha256Digest,
    /// The existing attempt, unchanged by review or preparation revision.
    pub attempt_sequence: NonZeroU64,
    /// Hash of the root's submitted review bytes.
    pub source_payload_hash: Sha256Digest,
    /// The root's explicit decision.
    pub decision: InitialReviewDecision,
    /// Public review conclusions about purpose, information, scope and completion.
    pub summary: String,
    /// Evidence and unresolved issues considered by the root.
    pub rationale: String,
}

impl InitialDispatchReview {
    /// Checks required structure without judging the adequacy of the root's reasoning.
    /// # Errors
    /// Rejects blank or NUL-containing identifiers and review text.
    pub fn validate(&self) -> Result<(), DelegationError> {
        validate_text("initial review instruction", &self.injection_id)?;
        validate_text("initial review summary", &self.summary)?;
        validate_text("initial review rationale", &self.rationale)
    }

    /// Encodes a new review without changing historical instruction or control bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = b"XIR1".to_vec();
        put_string(&mut out, &self.injection_id);
        out.extend_from_slice(self.injection_hash.as_bytes());
        out.extend_from_slice(&self.attempt_sequence.get().to_be_bytes());
        out.extend_from_slice(self.source_payload_hash.as_bytes());
        out.push(match self.decision {
            InitialReviewDecision::Approve => 1,
            InitialReviewDecision::Revise => 2,
        });
        put_string(&mut out, &self.summary);
        put_string(&mut out, &self.rationale);
        out
    }

    /// Restores the exact versioned projection and rejects trailing bytes.
    /// # Errors
    /// Rejects malformed encodings or invalid required fields.
    pub fn decode(bytes: &[u8]) -> Result<Self, DelegationError> {
        let invalid = || DelegationError::InvalidInitialReviewEncoding;
        let mut reader = Reader::new(bytes, CodecKind::InitialReview);
        if reader.take(4)? != b"XIR1" {
            return Err(invalid());
        }
        let injection_id = reader.string()?;
        let injection_hash =
            Sha256Digest::try_from_slice(reader.take(32)?).map_err(|_| invalid())?;
        let sequence = u64::from_be_bytes(reader.take(8)?.try_into().map_err(|_| invalid())?);
        let attempt_sequence = NonZeroU64::new(sequence).ok_or_else(invalid)?;
        let source_payload_hash =
            Sha256Digest::try_from_slice(reader.take(32)?).map_err(|_| invalid())?;
        let decision = match reader.u8()? {
            1 => InitialReviewDecision::Approve,
            2 => InitialReviewDecision::Revise,
            _ => return Err(invalid()),
        };
        let value = Self {
            injection_id,
            injection_hash,
            attempt_sequence,
            source_payload_hash,
            decision,
            summary: reader.string()?,
            rationale: reader.string()?,
        };
        if !reader.is_empty() {
            return Err(invalid());
        }
        value.validate()?;
        Ok(value)
    }
}
