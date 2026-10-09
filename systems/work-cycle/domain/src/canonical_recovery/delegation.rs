//! Typed, state-neutral observations for one bounded delegation recovery.

use super::{CanonicalRecoveryEvidenceError as Error, Reader, put_string, validate_text};
use crate::canonical_evidence::Sha256Digest;

const MAGIC: &[u8; 4] = b"XDR1";

/// One observed event, not proof that provider execution resources were released.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DelegationRecoveryEvent {
    /// A root-submitted actual spawn rejection and its explicit classification.
    Failure {
        /// Selected spawn Pre record.
        pre_id: String,
        /// Actual rejected call.
        call_id: String,
        /// Actual selected tool.
        tool: String,
        /// Exact returned error text.
        error: String,
        /// `capacity`, `other`, or `unknown`; never an inferred provider error code.
        cause: String,
        /// Root's reason for its classification.
        rationale: String,
        /// Provenance of the root's observation.
        observation: String,
    },
    /// One already judged worker selected for operational cleanup only.
    Reserve {
        /// Worker's original formal result.
        return_id: String,
        /// Root judgment of that result.
        judgment_id: String,
        /// Fresh cleanup receipt correlation.
        correlation: String,
        /// Root's actual native completed-worker observation.
        observation: String,
    },
    /// First and only consumption of the selected cleanup call.
    Pre {
        /// Cleanup reservation.
        reservation_id: String,
        /// Actual followup call identity.
        call_id: String,
    },
    /// Successful request acceptance; an empty response is valid.
    Post {
        /// Cleanup reservation.
        reservation_id: String,
        /// Consumed cleanup Pre.
        pre_id: String,
        /// Actual followup call identity.
        call_id: String,
    },
    /// Correlated cleanup receipt from a new turn of the selected worker.
    Stop {
        /// Cleanup reservation.
        reservation_id: String,
        /// Consumed cleanup Pre.
        pre_id: String,
        /// Actual new child turn, distinct from the original work turn.
        child_turn_id: String,
    },
    /// Root's native completion observation, linked to both independent callbacks.
    Completion {
        /// Cleanup reservation.
        reservation_id: String,
        /// Successful request acceptance.
        post_id: String,
        /// New-turn cleanup receipt.
        stop_id: String,
        /// Actual native completion and selected-worker status observed by the root.
        observation: String,
    },
    /// Preserve an unresolved or exhausted recovery without changing cycle outcome.
    Halt {
        /// Direct reason to stop automatic recovery.
        rationale: String,
    },
}

impl DelegationRecoveryEvent {
    /// Stable event name used by the operational projection.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Failure { .. } => "failure",
            Self::Reserve { .. } => "reserve",
            Self::Pre { .. } => "pre",
            Self::Post { .. } => "post",
            Self::Stop { .. } => "stop",
            Self::Completion { .. } => "completion",
            Self::Halt { .. } => "halt",
        }
    }

    fn parts(&self) -> (u8, Vec<&str>) {
        match self {
            Self::Failure { pre_id, call_id, tool, error, cause, rationale, observation } => {
                (1, vec![pre_id, call_id, tool, error, cause, rationale, observation])
            }
            Self::Reserve { return_id, judgment_id, correlation, observation } => {
                (2, vec![return_id, judgment_id, correlation, observation])
            }
            Self::Pre { reservation_id, call_id } => (3, vec![reservation_id, call_id]),
            Self::Post { reservation_id, pre_id, call_id } => {
                (4, vec![reservation_id, pre_id, call_id])
            }
            Self::Stop { reservation_id, pre_id, child_turn_id } => {
                (5, vec![reservation_id, pre_id, child_turn_id])
            }
            Self::Completion { reservation_id, post_id, stop_id, observation } => {
                (6, vec![reservation_id, post_id, stop_id, observation])
            }
            Self::Halt { rationale } => (7, vec![rationale]),
        }
    }
}

/// A validated projection sealed to the exact raw source, original failure and injection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationRecoveryEvidence {
    first_failure_id: String,
    injection_id: String,
    raw_hash: Sha256Digest,
    event: DelegationRecoveryEvent,
}

impl DelegationRecoveryEvidence {
    /// Validates the closed v1 event shape without interpreting native provider state.
    ///
    /// # Errors
    /// Rejects blank/NUL fields, invalid classifications and fields too long for the v1 codec.
    pub fn new(
        first_failure_id: String,
        injection_id: String,
        raw_hash: Sha256Digest,
        event: DelegationRecoveryEvent,
    ) -> Result<Self, Error> {
        validate_text("first_failure_id", &first_failure_id)?;
        validate_text("injection_id", &injection_id)?;
        for value in event.parts().1 {
            validate_text("delegation_recovery_field", value)?;
        }
        if let DelegationRecoveryEvent::Failure { cause, .. } = &event
            && !matches!(cause.as_str(), "capacity" | "other" | "unknown")
        {
            return Err(Error::InvalidEncoding);
        }
        Ok(Self { first_failure_id, injection_id, raw_hash, event })
    }

    /// Original failure identity; attempt changes do not reset this recovery's allowance.
    #[must_use]
    pub fn first_failure_id(&self) -> &str {
        &self.first_failure_id
    }

    /// Failed injection to which this observation belongs.
    #[must_use]
    pub fn injection_id(&self) -> &str {
        &self.injection_id
    }

    /// Hash of the exact root submission or actual callback source.
    #[must_use]
    pub const fn raw_hash(&self) -> Sha256Digest {
        self.raw_hash
    }

    /// Typed observed event.
    #[must_use]
    pub const fn event(&self) -> &DelegationRecoveryEvent {
        &self.event
    }

    /// Encodes the validated v1 projection separately from the raw source.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        put_string(&mut bytes, &self.first_failure_id);
        put_string(&mut bytes, &self.injection_id);
        bytes.extend_from_slice(self.raw_hash.as_bytes());
        let (code, fields) = self.event.parts();
        bytes.push(code);
        for field in fields {
            put_string(&mut bytes, field);
        }
        bytes
    }

    /// Decodes one exact projection and rechecks constructor invariants.
    ///
    /// # Errors
    /// Rejects unknown event tags, truncation, trailing bytes and invalid fields.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes);
        if reader.take(MAGIC.len())? != MAGIC {
            return Err(Error::InvalidEncoding);
        }
        let first_failure_id = reader.string()?;
        let injection_id = reader.string()?;
        let raw_hash = reader.digest()?;
        let event = match reader.u8()? {
            1 => DelegationRecoveryEvent::Failure {
                pre_id: reader.string()?,
                call_id: reader.string()?,
                tool: reader.string()?,
                error: reader.string()?,
                cause: reader.string()?,
                rationale: reader.string()?,
                observation: reader.string()?,
            },
            2 => DelegationRecoveryEvent::Reserve {
                return_id: reader.string()?,
                judgment_id: reader.string()?,
                correlation: reader.string()?,
                observation: reader.string()?,
            },
            3 => DelegationRecoveryEvent::Pre {
                reservation_id: reader.string()?,
                call_id: reader.string()?,
            },
            4 => DelegationRecoveryEvent::Post {
                reservation_id: reader.string()?,
                pre_id: reader.string()?,
                call_id: reader.string()?,
            },
            5 => DelegationRecoveryEvent::Stop {
                reservation_id: reader.string()?,
                pre_id: reader.string()?,
                child_turn_id: reader.string()?,
            },
            6 => DelegationRecoveryEvent::Completion {
                reservation_id: reader.string()?,
                post_id: reader.string()?,
                stop_id: reader.string()?,
                observation: reader.string()?,
            },
            7 => DelegationRecoveryEvent::Halt { rationale: reader.string()? },
            _ => return Err(Error::InvalidEncoding),
        };
        if !reader.is_empty() {
            return Err(Error::InvalidEncoding);
        }
        Self::new(first_failure_id, injection_id, raw_hash, event)
    }
}
