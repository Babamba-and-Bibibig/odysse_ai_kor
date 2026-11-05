//! State-neutral review and one subsequent execution of the same delegated assignment.

use super::{CodecKind, DelegationError, Reader, put_string, validate_text};
use crate::canonical_evidence::Sha256Digest;
use std::num::NonZeroU64;

/// One observed boundary or explicit orchestra review, without changing Stage or attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DelegatedFollowupEvent {
    /// Review of the latest final return and the next instruction for that same assignment.
    Review {
        /// What the orchestra concluded from the exact referenced return.
        summary: String,
        /// Why another execution of this assignment is needed.
        rationale: String,
        /// The orchestra's instruction; provider ciphertext is recorded separately.
        instruction: String,
    },
    /// An actual tool call consumes this review's single dispatch reservation.
    Pre {
        /// Exact review source being consumed.
        review_id: String,
        /// Provider call identity, scoped by the source's parent session and turn.
        call_id: String,
        /// Actual selected target; never inferred from instruction text.
        target: String,
    },
    /// The provider returned a receipt for that exact call.
    Post {
        /// Exact Pre source.
        pre_id: String,
        /// Same provider call identity as Pre.
        call_id: String,
        /// Whether the actual receipt reported an error.
        failed: bool,
    },
    /// The same worker returned its final answer on a new actual child turn.
    Returned {
        /// The unique preceding call for this worker and assignment.
        pre_id: String,
    },
}

/// Versioned lineage projection. Its source retains the exact submitted/observed bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedFollowupEvidenceV1 {
    /// Original assignment, retained across all followups of this attempt.
    pub injection_id: String,
    /// Exact final return or interruption observation reviewed before this execution.
    pub predecessor_record_id: String,
    /// Original assignment attempt, including when a delayed Post arrives after judgment.
    pub attempt_sequence: NonZeroU64,
    /// Hash of the exact source bytes from which this projection was produced.
    pub source_payload_hash: Sha256Digest,
    /// The single fact represented by this source.
    pub event: DelegatedFollowupEvent,
}

impl DelegatedFollowupEvidenceV1 {
    /// Validates the provider-independent values and their explicit source hash.
    ///
    /// # Errors
    /// Rejects blank/NUL identities, empty reviews/instructions and invalid text.
    pub fn validate(&self) -> Result<(), DelegationError> {
        validate_text("followup injection", &self.injection_id)?;
        validate_text("followup predecessor", &self.predecessor_record_id)?;
        match &self.event {
            DelegatedFollowupEvent::Review { summary, rationale, instruction } => {
                validate_text("followup review", summary)?;
                validate_text("followup rationale", rationale)?;
                validate_text("followup instruction", instruction)?;
            }
            DelegatedFollowupEvent::Pre { review_id, call_id, target } => {
                validate_text("followup review ID", review_id)?;
                validate_text("followup call ID", call_id)?;
                validate_text("followup target", target)?;
            }
            DelegatedFollowupEvent::Post { pre_id, call_id, .. } => {
                validate_text("followup Pre ID", pre_id)?;
                validate_text("followup call ID", call_id)?;
            }
            DelegatedFollowupEvent::Returned { pre_id, .. } => {
                validate_text("followup Pre ID", pre_id)?;
            }
        }
        Ok(())
    }

    /// Encodes this projection without changing any historical delegation/control codec.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = b"XDF1".to_vec();
        put_string(&mut out, &self.injection_id);
        put_string(&mut out, &self.predecessor_record_id);
        out.extend_from_slice(&self.attempt_sequence.get().to_be_bytes());
        out.extend_from_slice(self.source_payload_hash.as_bytes());
        match &self.event {
            DelegatedFollowupEvent::Review { summary, rationale, instruction } => {
                out.push(1);
                for value in [summary, rationale, instruction] {
                    put_string(&mut out, value);
                }
            }
            DelegatedFollowupEvent::Pre { review_id, call_id, target } => {
                out.push(2);
                for value in [review_id, call_id, target] {
                    put_string(&mut out, value);
                }
            }
            DelegatedFollowupEvent::Post { pre_id, call_id, failed } => {
                out.push(3);
                put_string(&mut out, pre_id);
                put_string(&mut out, call_id);
                out.push(u8::from(*failed));
            }
            DelegatedFollowupEvent::Returned { pre_id } => {
                out.push(4);
                put_string(&mut out, pre_id);
            }
        }
        out
    }

    /// Restores one exact versioned projection, rejecting trailing bytes.
    ///
    /// # Errors
    /// Rejects malformed encodings and invalid required values.
    pub fn decode(bytes: &[u8]) -> Result<Self, DelegationError> {
        let mut r = Reader::new(bytes, CodecKind::Followup);
        if r.take(4)? != b"XDF1" {
            return Err(DelegationError::InvalidFollowupEncoding);
        }
        let injection_id = r.string()?;
        let predecessor_record_id = r.string()?;
        let sequence = u64::from_be_bytes(
            r.take(8)?.try_into().map_err(|_| DelegationError::InvalidFollowupEncoding)?,
        );
        let attempt_sequence =
            NonZeroU64::new(sequence).ok_or(DelegationError::InvalidFollowupEncoding)?;
        let hash: [u8; 32] =
            r.take(32)?.try_into().map_err(|_| DelegationError::InvalidFollowupEncoding)?;
        let event = match r.u8()? {
            1 => DelegatedFollowupEvent::Review {
                summary: r.string()?,
                rationale: r.string()?,
                instruction: r.string()?,
            },
            2 => DelegatedFollowupEvent::Pre {
                review_id: r.string()?,
                call_id: r.string()?,
                target: r.string()?,
            },
            3 => DelegatedFollowupEvent::Post {
                pre_id: r.string()?,
                call_id: r.string()?,
                failed: match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(DelegationError::InvalidFollowupEncoding),
                },
            },
            4 => DelegatedFollowupEvent::Returned { pre_id: r.string()? },
            _ => return Err(DelegationError::InvalidFollowupEncoding),
        };
        if !r.is_empty() {
            return Err(DelegationError::InvalidFollowupEncoding);
        }
        let value = Self {
            injection_id,
            predecessor_record_id,
            attempt_sequence,
            source_payload_hash: Sha256Digest::try_from_slice(&hash)
                .map_err(|_| DelegationError::InvalidFollowupEncoding)?,
            event,
        };
        value.validate()?;
        Ok(value)
    }
}
