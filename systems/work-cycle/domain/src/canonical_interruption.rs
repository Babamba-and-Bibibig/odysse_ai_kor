//! Typed durable checkpoint for one truthfully completed interrupted handoff.

use std::fmt;
use std::num::NonZeroU64;

use crate::canonical_cycle::CanonicalStage;
use crate::canonical_evidence::{EvidenceValidationError, Sha256Digest};

const INTERRUPTED_HANDOFF_MAGIC: &[u8; 4] = b"XIH1";

/// Constructor fields for one exact interrupted-handoff checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterruptedHandoffEvidenceInput {
    /// Repository authority bound when the cycle opened.
    pub repository_root: String,
    /// Exact canonical cycle identity.
    pub cycle_id: String,
    /// Durable location from which the interrupted work can be resumed.
    pub restart_pointer: String,
    /// Stage at which the interruption was received.
    pub interrupted_stage: CanonicalStage,
    /// Cycle-local stage-attempt sequence.
    pub interrupted_attempt_sequence: NonZeroU64,
    /// Canonical order immediately before the interruption raw.
    pub previous_order: NonZeroU64,
    /// Record immediately before the interruption raw.
    pub previous_record_id: String,
    /// Exact envelope hash of the preceding record.
    pub previous_envelope_hash: Sha256Digest,
    /// Canonical order of the exact interruption raw.
    pub interruption_order: NonZeroU64,
    /// Record identity of the exact interruption raw.
    pub interruption_record_id: String,
    /// Exact envelope hash binding raw bytes and their provenance.
    pub interruption_envelope_hash: Sha256Digest,
    /// Runtime session shared by the interruption and root handoff.
    pub runtime_session_id: String,
    /// Exact runtime turn that delivered the user interruption.
    pub user_turn_id: String,
    /// Exact root runtime turn that produced the handoff judgments.
    pub root_turn_id: String,
    /// Logical root-agent authority bound when the cycle opened.
    pub root_logical_agent_id: String,
    /// Canonical order of the handoff-pending judgment.
    pub handoff_order: NonZeroU64,
    /// Record identity of the handoff-pending judgment.
    pub handoff_record_id: String,
    /// Exact envelope hash of the handoff-pending judgment.
    pub handoff_envelope_hash: Sha256Digest,
    /// Replay identity reserved for the completing judgment.
    pub completion_record_id: String,
}

/// Exact checkpoint stored in the completing interrupted-handoff judgment.
///
/// The completing envelope cannot contain its own hash. Instead this value binds the immediately
/// preceding record, exact interruption raw envelope, handoff-pending envelope, runtime identity,
/// stage attempt, and the completing record identity. Application verification additionally checks
/// the completing envelope and its direct lineage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterruptedHandoffEvidence {
    input: InterruptedHandoffEvidenceInput,
}

impl InterruptedHandoffEvidence {
    /// Creates one exact, directly ordered interrupted-handoff checkpoint.
    ///
    /// # Errors
    /// Returns an error for invalid text, non-consecutive order, or reused record identities.
    pub fn new(
        input: InterruptedHandoffEvidenceInput,
    ) -> Result<Self, InterruptedHandoffEvidenceError> {
        for (field, value) in [
            ("repository_root", input.repository_root.as_str()),
            ("cycle_id", input.cycle_id.as_str()),
            ("restart_pointer", input.restart_pointer.as_str()),
            ("previous_record_id", input.previous_record_id.as_str()),
            ("interruption_record_id", input.interruption_record_id.as_str()),
            ("runtime_session_id", input.runtime_session_id.as_str()),
            ("user_turn_id", input.user_turn_id.as_str()),
            ("root_turn_id", input.root_turn_id.as_str()),
            ("root_logical_agent_id", input.root_logical_agent_id.as_str()),
            ("handoff_record_id", input.handoff_record_id.as_str()),
            ("completion_record_id", input.completion_record_id.as_str()),
        ] {
            validate_text(field, value)?;
        }
        let interruption_order =
            input.previous_order.get().checked_add(1).and_then(NonZeroU64::new);
        let handoff_order = input.interruption_order.get().checked_add(1).and_then(NonZeroU64::new);
        if interruption_order != Some(input.interruption_order)
            || handoff_order != Some(input.handoff_order)
        {
            return Err(InterruptedHandoffEvidenceError::NonConsecutiveOrder);
        }
        if input.previous_record_id == input.interruption_record_id
            || input.previous_record_id == input.handoff_record_id
            || input.previous_record_id == input.completion_record_id
            || input.interruption_record_id == input.handoff_record_id
            || input.interruption_record_id == input.completion_record_id
            || input.handoff_record_id == input.completion_record_id
        {
            return Err(InterruptedHandoffEvidenceError::ReusedRecordId);
        }
        Ok(Self { input })
    }

    /// Encodes this checkpoint using canonical `XIH1` bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = INTERRUPTED_HANDOFF_MAGIC.to_vec();
        put_string(&mut output, &self.input.repository_root);
        put_string(&mut output, &self.input.cycle_id);
        put_string(&mut output, &self.input.restart_pointer);
        output.push(self.input.interrupted_stage.number());
        output.extend_from_slice(&self.input.interrupted_attempt_sequence.get().to_be_bytes());
        output.extend_from_slice(&self.input.previous_order.get().to_be_bytes());
        put_string(&mut output, &self.input.previous_record_id);
        output.extend_from_slice(self.input.previous_envelope_hash.as_bytes());
        output.extend_from_slice(&self.input.interruption_order.get().to_be_bytes());
        put_string(&mut output, &self.input.interruption_record_id);
        output.extend_from_slice(self.input.interruption_envelope_hash.as_bytes());
        put_string(&mut output, &self.input.runtime_session_id);
        put_string(&mut output, &self.input.user_turn_id);
        put_string(&mut output, &self.input.root_turn_id);
        put_string(&mut output, &self.input.root_logical_agent_id);
        output.extend_from_slice(&self.input.handoff_order.get().to_be_bytes());
        put_string(&mut output, &self.input.handoff_record_id);
        output.extend_from_slice(self.input.handoff_envelope_hash.as_bytes());
        put_string(&mut output, &self.input.completion_record_id);
        output
    }

    /// Decodes canonical `XIH1` bytes and re-applies all constructor invariants.
    ///
    /// # Errors
    /// Returns an error for malformed, noncanonical, or contradictory bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, InterruptedHandoffEvidenceError> {
        let mut reader = Reader::new(bytes);
        if reader.take(INTERRUPTED_HANDOFF_MAGIC.len())? != INTERRUPTED_HANDOFF_MAGIC {
            return Err(InterruptedHandoffEvidenceError::InvalidEncoding);
        }
        let repository_root = reader.string()?;
        let cycle_id = reader.string()?;
        let restart_pointer = reader.string()?;
        let interrupted_stage = CanonicalStage::ALL
            .get(usize::from(reader.u8()?).saturating_sub(1))
            .copied()
            .ok_or(InterruptedHandoffEvidenceError::InvalidEncoding)?;
        let interrupted_attempt_sequence = reader.nonzero_u64()?;
        let previous_order = reader.nonzero_u64()?;
        let previous_record_id = reader.string()?;
        let previous_envelope_hash = Sha256Digest::try_from_slice(reader.take(32)?)?;
        let interruption_order = reader.nonzero_u64()?;
        let interruption_record_id = reader.string()?;
        let interruption_envelope_hash = Sha256Digest::try_from_slice(reader.take(32)?)?;
        let runtime_session_id = reader.string()?;
        let user_turn_id = reader.string()?;
        let root_turn_id = reader.string()?;
        let root_logical_agent_id = reader.string()?;
        let handoff_order = reader.nonzero_u64()?;
        let handoff_record_id = reader.string()?;
        let handoff_envelope_hash = Sha256Digest::try_from_slice(reader.take(32)?)?;
        let completion_record_id = reader.string()?;
        if !reader.is_empty() {
            return Err(InterruptedHandoffEvidenceError::InvalidEncoding);
        }
        let value = Self::new(InterruptedHandoffEvidenceInput {
            repository_root,
            cycle_id,
            restart_pointer,
            interrupted_stage,
            interrupted_attempt_sequence,
            previous_order,
            previous_record_id,
            previous_envelope_hash,
            interruption_order,
            interruption_record_id,
            interruption_envelope_hash,
            runtime_session_id,
            user_turn_id,
            root_turn_id,
            root_logical_agent_id,
            handoff_order,
            handoff_record_id,
            handoff_envelope_hash,
            completion_record_id,
        })?;
        if value.encode() != bytes {
            return Err(InterruptedHandoffEvidenceError::InvalidEncoding);
        }
        Ok(value)
    }

    /// Returns the repository authority.
    #[must_use]
    pub fn repository_root(&self) -> &str {
        &self.input.repository_root
    }

    /// Returns the cycle identity.
    #[must_use]
    pub fn cycle_id(&self) -> &str {
        &self.input.cycle_id
    }

    /// Returns the durable restart pointer.
    #[must_use]
    pub fn restart_pointer(&self) -> &str {
        &self.input.restart_pointer
    }

    /// Returns the interrupted stage.
    #[must_use]
    pub const fn interrupted_stage(&self) -> CanonicalStage {
        self.input.interrupted_stage
    }

    /// Returns the interrupted attempt sequence.
    #[must_use]
    pub const fn interrupted_attempt_sequence(&self) -> NonZeroU64 {
        self.input.interrupted_attempt_sequence
    }

    /// Returns the preceding canonical order.
    #[must_use]
    pub const fn previous_order(&self) -> NonZeroU64 {
        self.input.previous_order
    }

    /// Returns the preceding record identity.
    #[must_use]
    pub fn previous_record_id(&self) -> &str {
        &self.input.previous_record_id
    }

    /// Returns the preceding envelope hash.
    #[must_use]
    pub const fn previous_envelope_hash(&self) -> Sha256Digest {
        self.input.previous_envelope_hash
    }

    /// Returns the interruption raw order.
    #[must_use]
    pub const fn interruption_order(&self) -> NonZeroU64 {
        self.input.interruption_order
    }

    /// Returns the interruption raw record identity.
    #[must_use]
    pub fn interruption_record_id(&self) -> &str {
        &self.input.interruption_record_id
    }

    /// Returns the interruption raw envelope hash.
    #[must_use]
    pub const fn interruption_envelope_hash(&self) -> Sha256Digest {
        self.input.interruption_envelope_hash
    }

    /// Returns the exact runtime session.
    #[must_use]
    pub fn runtime_session_id(&self) -> &str {
        &self.input.runtime_session_id
    }

    /// Returns the user interruption turn.
    #[must_use]
    pub fn user_turn_id(&self) -> &str {
        &self.input.user_turn_id
    }

    /// Returns the root judgment turn.
    #[must_use]
    pub fn root_turn_id(&self) -> &str {
        &self.input.root_turn_id
    }

    /// Returns the logical root-agent authority.
    #[must_use]
    pub fn root_logical_agent_id(&self) -> &str {
        &self.input.root_logical_agent_id
    }

    /// Returns the handoff-pending judgment order.
    #[must_use]
    pub const fn handoff_order(&self) -> NonZeroU64 {
        self.input.handoff_order
    }

    /// Returns the handoff-pending judgment identity.
    #[must_use]
    pub fn handoff_record_id(&self) -> &str {
        &self.input.handoff_record_id
    }

    /// Returns the handoff-pending envelope hash.
    #[must_use]
    pub const fn handoff_envelope_hash(&self) -> Sha256Digest {
        self.input.handoff_envelope_hash
    }

    /// Returns the completing judgment replay identity.
    #[must_use]
    pub fn completion_record_id(&self) -> &str {
        &self.input.completion_record_id
    }
}

/// Validation failure for typed interrupted-handoff evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterruptedHandoffEvidenceError {
    /// A required field is blank.
    Blank(&'static str),
    /// A required field contains NUL.
    Nul(&'static str),
    /// A length-prefixed field cannot be encoded canonically.
    TooLong(&'static str),
    /// The three handoff rows are not directly consecutive.
    NonConsecutiveOrder,
    /// Two distinct handoff positions reused one record identity.
    ReusedRecordId,
    /// Binary input is malformed or noncanonical.
    InvalidEncoding,
    /// A stored digest had the wrong length.
    Evidence(EvidenceValidationError),
}

impl From<EvidenceValidationError> for InterruptedHandoffEvidenceError {
    fn from(value: EvidenceValidationError) -> Self {
        Self::Evidence(value)
    }
}

impl fmt::Display for InterruptedHandoffEvidenceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for InterruptedHandoffEvidenceError {}

fn validate_text(field: &'static str, value: &str) -> Result<(), InterruptedHandoffEvidenceError> {
    if value.trim().is_empty() {
        Err(InterruptedHandoffEvidenceError::Blank(field))
    } else if value.contains('\0') {
        Err(InterruptedHandoffEvidenceError::Nul(field))
    } else if u32::try_from(value.len()).is_err() {
        Err(InterruptedHandoffEvidenceError::TooLong(field))
    } else {
        Ok(())
    }
}

fn put_string(output: &mut Vec<u8>, value: &str) {
    let length = u32::try_from(value.len()).expect("검증된 XIH1 텍스트 길이는 u32 범위여야 합니다");
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value.as_bytes());
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], InterruptedHandoffEvidenceError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(InterruptedHandoffEvidenceError::InvalidEncoding)?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or(InterruptedHandoffEvidenceError::InvalidEncoding)?;
        self.position = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, InterruptedHandoffEvidenceError> {
        Ok(self.take(1)?[0])
    }

    fn nonzero_u64(&mut self) -> Result<NonZeroU64, InterruptedHandoffEvidenceError> {
        let value = u64::from_be_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| InterruptedHandoffEvidenceError::InvalidEncoding)?,
        );
        NonZeroU64::new(value).ok_or(InterruptedHandoffEvidenceError::InvalidEncoding)
    }

    fn string(&mut self) -> Result<String, InterruptedHandoffEvidenceError> {
        let length = u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| InterruptedHandoffEvidenceError::InvalidEncoding)?,
        ) as usize;
        String::from_utf8(self.take(length)?.to_vec())
            .map_err(|_| InterruptedHandoffEvidenceError::InvalidEncoding)
    }

    const fn is_empty(&self) -> bool {
        self.position == self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence() -> InterruptedHandoffEvidence {
        InterruptedHandoffEvidence::new(InterruptedHandoffEvidenceInput {
            repository_root: "/repo".to_owned(),
            cycle_id: "cycle-1".to_owned(),
            restart_pointer: "/repo/.xavi/evidence.sqlite3#cycle-1".to_owned(),
            interrupted_stage: CanonicalStage::Review,
            interrupted_attempt_sequence: NonZeroU64::new(7).unwrap(),
            previous_order: NonZeroU64::new(20).unwrap(),
            previous_record_id: "review-judgment".to_owned(),
            previous_envelope_hash: Sha256Digest::of_payload(b"previous"),
            interruption_order: NonZeroU64::new(21).unwrap(),
            interruption_record_id: "interruption".to_owned(),
            interruption_envelope_hash: Sha256Digest::of_payload(b"interruption"),
            runtime_session_id: "session-1".to_owned(),
            user_turn_id: "turn-user".to_owned(),
            root_turn_id: "turn-root".to_owned(),
            root_logical_agent_id: "orchestra-1".to_owned(),
            handoff_order: NonZeroU64::new(22).unwrap(),
            handoff_record_id: "handoff".to_owned(),
            handoff_envelope_hash: Sha256Digest::of_payload(b"handoff"),
            completion_record_id: "handoff-complete".to_owned(),
        })
        .unwrap()
    }

    #[test]
    fn interrupted_handoff_evidence_round_trips_canonically() {
        let evidence = evidence();
        assert_eq!(InterruptedHandoffEvidence::decode(&evidence.encode()).unwrap(), evidence);
        let mut trailing = evidence.encode();
        trailing.push(0);
        assert_eq!(
            InterruptedHandoffEvidence::decode(&trailing),
            Err(InterruptedHandoffEvidenceError::InvalidEncoding)
        );
    }

    #[test]
    fn interrupted_handoff_evidence_requires_direct_order() {
        let mut input = evidence().input;
        input.handoff_order = NonZeroU64::new(24).unwrap();
        assert_eq!(
            InterruptedHandoffEvidence::new(input),
            Err(InterruptedHandoffEvidenceError::NonConsecutiveOrder)
        );
    }
}
