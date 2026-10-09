//! Delegation recovery observations and read-only historical post-judgment recovery evidence.
//!
//! Historical rows bind a durable return/judgment pair, retry attempt, predecessor failure, and
//! retrospectively disclosed workspace changes. Current orchestration does not create these values;
//! the model remains to decode and validate existing `XPR1`/`XOW1` bytes.
//! Current bounded generation recovery uses the independent [`delegation`] model.

use std::fmt;
use std::num::NonZeroU64;

use crate::canonical_cycle::CanonicalStage;
use crate::canonical_evidence::{EvidenceValidationError, Sha256Digest};

pub mod delegation;
pub mod runtime;

const OUT_OF_BAND_WORKSPACE_CHANGE_MAGIC: &[u8; 4] = b"XOW1";
const POST_JUDGMENT_RECOVERY_MAGIC: &[u8; 4] = b"XPR1";

/// Constructor fields for one retrospectively disclosed, non-hook-observed workspace change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutOfBandWorkspaceChangeInput {
    /// Logical actor that disclosed making the change.
    pub actor_logical_id: String,
    /// Repository-relative or canonical absolute path exactly as disclosed.
    pub path: String,
    /// Human-readable factual summary of the change.
    pub summary: String,
    /// Exact patch bytes retained for later truthful reporting.
    pub exact_patch: Vec<u8>,
    /// Content digest before the change, when that value was actually available.
    pub before_file_sha256: Option<Sha256Digest>,
    /// Content digest after the disclosed change.
    pub after_file_sha256: Sha256Digest,
}

/// A workspace change disclosed after it occurred outside selected hook observation.
///
/// The type deliberately has no `hook_observed` input. Every value means that hook observation was
/// absent and that the actor disclosed the change retrospectively. Callers must not use this type
/// for changes that have normal selected-tool evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutOfBandWorkspaceChange {
    input: OutOfBandWorkspaceChangeInput,
}

impl OutOfBandWorkspaceChange {
    /// Validates and seals one retrospectively disclosed workspace change.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid text, empty or oversized patch bytes, or equal known before
    /// and after content digests.
    pub fn new(
        input: OutOfBandWorkspaceChangeInput,
    ) -> Result<Self, CanonicalRecoveryEvidenceError> {
        for (field, value) in [
            ("actor_logical_id", input.actor_logical_id.as_str()),
            ("path", input.path.as_str()),
            ("summary", input.summary.as_str()),
        ] {
            validate_text(field, value)?;
        }
        validate_exact_bytes("exact_patch", &input.exact_patch)?;
        if input.before_file_sha256 == Some(input.after_file_sha256) {
            return Err(CanonicalRecoveryEvidenceError::UnchangedFileDigest);
        }
        Ok(Self { input })
    }

    /// Encodes this change using canonical `XOW1` bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = OUT_OF_BAND_WORKSPACE_CHANGE_MAGIC.to_vec();
        put_string(&mut output, &self.input.actor_logical_id);
        put_string(&mut output, &self.input.path);
        put_string(&mut output, &self.input.summary);
        put_bytes(&mut output, &self.input.exact_patch);
        output.push(u8::from(self.input.before_file_sha256.is_some()));
        if let Some(before) = self.input.before_file_sha256 {
            output.extend_from_slice(before.as_bytes());
        }
        output.extend_from_slice(self.input.after_file_sha256.as_bytes());
        output
    }

    /// Decodes canonical `XOW1` bytes and re-applies all constructor invariants.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, noncanonical, or contradictory bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CanonicalRecoveryEvidenceError> {
        let mut reader = Reader::new(bytes);
        if reader.take(OUT_OF_BAND_WORKSPACE_CHANGE_MAGIC.len())?
            != OUT_OF_BAND_WORKSPACE_CHANGE_MAGIC
        {
            return Err(CanonicalRecoveryEvidenceError::InvalidEncoding);
        }
        let actor_logical_id = reader.string()?;
        let path = reader.string()?;
        let summary = reader.string()?;
        let exact_patch = reader.bytes()?;
        let before_file_sha256 = match reader.u8()? {
            0 => None,
            1 => Some(reader.digest()?),
            _ => return Err(CanonicalRecoveryEvidenceError::InvalidEncoding),
        };
        let after_file_sha256 = reader.digest()?;
        if !reader.is_empty() {
            return Err(CanonicalRecoveryEvidenceError::InvalidEncoding);
        }
        let value = Self::new(OutOfBandWorkspaceChangeInput {
            actor_logical_id,
            path,
            summary,
            exact_patch,
            before_file_sha256,
            after_file_sha256,
        })?;
        if value.encode() != bytes {
            return Err(CanonicalRecoveryEvidenceError::InvalidEncoding);
        }
        Ok(value)
    }

    /// Returns the exact disclosed path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.input.path
    }
}

/// Constructor fields for one post-judgment same-cycle recovery checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostJudgmentRecoveryEvidenceInput {
    /// Canonical repository authority for the recovered cycle.
    pub repository_root: String,
    /// Exact canonical cycle identity.
    pub cycle_id: String,
    /// Delegated stage whose retry judgment is already durable.
    pub stage: CanonicalStage,
    /// Attempt sequence judged by the durable retry judgment.
    pub judged_attempt_sequence: NonZeroU64,
    /// Already active retry attempt that recovery must continue without incrementing again.
    pub active_attempt_sequence: NonZeroU64,
    /// Canonical order of the exact delegated-agent return.
    pub agent_return_order: NonZeroU64,
    /// Record identity of the exact delegated-agent return.
    pub agent_return_record_id: String,
    /// Envelope hash of the exact delegated-agent return.
    pub agent_return_envelope_hash: Sha256Digest,
    /// Canonical order of the already durable retry judgment.
    pub judgment_order: NonZeroU64,
    /// Record identity of the already durable retry judgment.
    pub judgment_record_id: String,
    /// Envelope hash of the already durable retry judgment.
    pub judgment_envelope_hash: Sha256Digest,
    /// Runtime session shared by the predecessor and resumed root.
    pub runtime_session_id: String,
    /// Exact predecessor root runtime turn, when the runtime identifies roots by turn.
    pub predecessor_root_turn_id: String,
    /// Exact observed predecessor termination detail.
    pub predecessor_termination_detail: String,
    /// Exact opaque supervisor/runtime recovery checkpoint bytes.
    pub exact_recovery_checkpoint: Vec<u8>,
    /// Workspace changes made outside selected hook observation and disclosed after the fact.
    pub out_of_band_workspace_changes: Vec<OutOfBandWorkspaceChange>,
}

/// Evidence that resumes the already active retry attempt after its predecessor root terminated.
///
/// This value is state-neutral: it never authorizes another retry judgment, a second attempt
/// increment, deletion of existing work, or creation of a new cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostJudgmentRecoveryEvidence {
    input: PostJudgmentRecoveryEvidenceInput,
}

impl PostJudgmentRecoveryEvidence {
    /// Validates and seals one exact post-judgment recovery checkpoint.
    ///
    /// # Errors
    ///
    /// Returns an error unless the return directly precedes the judgment, the active attempt is
    /// the judgment's one consecutive retry, the stage is delegated, and all evidence is
    /// canonically encodable.
    pub fn new(
        input: PostJudgmentRecoveryEvidenceInput,
    ) -> Result<Self, CanonicalRecoveryEvidenceError> {
        for (field, value) in [
            ("repository_root", input.repository_root.as_str()),
            ("cycle_id", input.cycle_id.as_str()),
            ("agent_return_record_id", input.agent_return_record_id.as_str()),
            ("judgment_record_id", input.judgment_record_id.as_str()),
            ("runtime_session_id", input.runtime_session_id.as_str()),
            ("predecessor_root_turn_id", input.predecessor_root_turn_id.as_str()),
            ("predecessor_termination_detail", input.predecessor_termination_detail.as_str()),
        ] {
            validate_text(field, value)?;
        }
        if !is_delegated_stage(input.stage) {
            return Err(CanonicalRecoveryEvidenceError::InvalidRecoveryStage);
        }
        let expected_active_attempt =
            input.judged_attempt_sequence.get().checked_add(1).and_then(NonZeroU64::new);
        if expected_active_attempt != Some(input.active_attempt_sequence) {
            return Err(CanonicalRecoveryEvidenceError::NonConsecutiveAttempt);
        }
        let expected_judgment_order =
            input.agent_return_order.get().checked_add(1).and_then(NonZeroU64::new);
        if expected_judgment_order != Some(input.judgment_order) {
            return Err(CanonicalRecoveryEvidenceError::NonConsecutiveOrder);
        }
        if input.agent_return_record_id == input.judgment_record_id {
            return Err(CanonicalRecoveryEvidenceError::ReusedRecordId);
        }
        validate_exact_bytes("exact_recovery_checkpoint", &input.exact_recovery_checkpoint)?;
        if u32::try_from(input.out_of_band_workspace_changes.len()).is_err() {
            return Err(CanonicalRecoveryEvidenceError::TooLong("out_of_band_workspace_changes"));
        }
        for (index, change) in input.out_of_band_workspace_changes.iter().enumerate() {
            if input.out_of_band_workspace_changes[..index]
                .iter()
                .any(|previous| previous.path() == change.path())
            {
                return Err(CanonicalRecoveryEvidenceError::DuplicateWorkspacePath);
            }
            if u32::try_from(change.encode().len()).is_err() {
                return Err(CanonicalRecoveryEvidenceError::TooLong(
                    "out_of_band_workspace_change",
                ));
            }
        }
        Ok(Self { input })
    }

    /// Encodes this checkpoint using canonical `XPR1` bytes.
    ///
    /// # Panics
    ///
    /// Panics only if the private validated workspace-change count invariant is broken internally.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = POST_JUDGMENT_RECOVERY_MAGIC.to_vec();
        put_string(&mut output, &self.input.repository_root);
        put_string(&mut output, &self.input.cycle_id);
        output.push(self.input.stage.number());
        output.extend_from_slice(&self.input.judged_attempt_sequence.get().to_be_bytes());
        output.extend_from_slice(&self.input.active_attempt_sequence.get().to_be_bytes());
        output.extend_from_slice(&self.input.agent_return_order.get().to_be_bytes());
        put_string(&mut output, &self.input.agent_return_record_id);
        output.extend_from_slice(self.input.agent_return_envelope_hash.as_bytes());
        output.extend_from_slice(&self.input.judgment_order.get().to_be_bytes());
        put_string(&mut output, &self.input.judgment_record_id);
        output.extend_from_slice(self.input.judgment_envelope_hash.as_bytes());
        put_string(&mut output, &self.input.runtime_session_id);
        put_string(&mut output, &self.input.predecessor_root_turn_id);
        put_string(&mut output, &self.input.predecessor_termination_detail);
        put_bytes(&mut output, &self.input.exact_recovery_checkpoint);
        let change_count = u32::try_from(self.input.out_of_band_workspace_changes.len())
            .expect("검증된 XPR1 변경 개수는 u32 범위여야 합니다");
        output.extend_from_slice(&change_count.to_be_bytes());
        for change in &self.input.out_of_band_workspace_changes {
            put_bytes(&mut output, &change.encode());
        }
        output
    }

    /// Decodes canonical `XPR1` bytes and re-applies all constructor invariants.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, noncanonical, or contradictory bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CanonicalRecoveryEvidenceError> {
        let mut reader = Reader::new(bytes);
        if reader.take(POST_JUDGMENT_RECOVERY_MAGIC.len())? != POST_JUDGMENT_RECOVERY_MAGIC {
            return Err(CanonicalRecoveryEvidenceError::InvalidEncoding);
        }
        let repository_root = reader.string()?;
        let cycle_id = reader.string()?;
        let stage = decode_stage(reader.u8()?)?;
        let judged_attempt_sequence = reader.nonzero_u64()?;
        let active_attempt_sequence = reader.nonzero_u64()?;
        let agent_return_order = reader.nonzero_u64()?;
        let agent_return_record_id = reader.string()?;
        let agent_return_envelope_hash = reader.digest()?;
        let judgment_order = reader.nonzero_u64()?;
        let judgment_record_id = reader.string()?;
        let judgment_envelope_hash = reader.digest()?;
        let runtime_session_id = reader.string()?;
        let predecessor_root_turn_id = reader.string()?;
        let predecessor_termination_detail = reader.string()?;
        let exact_recovery_checkpoint = reader.bytes()?;
        let change_count = reader.u32()?;
        let mut out_of_band_workspace_changes = Vec::new();
        for _ in 0..change_count {
            out_of_band_workspace_changes.push(OutOfBandWorkspaceChange::decode(&reader.bytes()?)?);
        }
        if !reader.is_empty() {
            return Err(CanonicalRecoveryEvidenceError::InvalidEncoding);
        }
        let value = Self::new(PostJudgmentRecoveryEvidenceInput {
            repository_root,
            cycle_id,
            stage,
            judged_attempt_sequence,
            active_attempt_sequence,
            agent_return_order,
            agent_return_record_id,
            agent_return_envelope_hash,
            judgment_order,
            judgment_record_id,
            judgment_envelope_hash,
            runtime_session_id,
            predecessor_root_turn_id,
            predecessor_termination_detail,
            exact_recovery_checkpoint,
            out_of_band_workspace_changes,
        })?;
        if value.encode() != bytes {
            return Err(CanonicalRecoveryEvidenceError::InvalidEncoding);
        }
        Ok(value)
    }

    /// Returns the exact cycle identity.
    #[must_use]
    pub fn cycle_id(&self) -> &str {
        &self.input.cycle_id
    }

    /// Returns the delegated stage being resumed.
    #[must_use]
    pub const fn stage(&self) -> CanonicalStage {
        self.input.stage
    }

    /// Returns the attempt sequence consumed by the durable retry judgment.
    #[must_use]
    pub const fn judged_attempt_sequence(&self) -> NonZeroU64 {
        self.input.judged_attempt_sequence
    }

    /// Returns the active attempt that recovery must continue without incrementing.
    #[must_use]
    pub const fn active_attempt_sequence(&self) -> NonZeroU64 {
        self.input.active_attempt_sequence
    }

    /// Returns the canonical order of the exact delegated-agent return.
    #[must_use]
    pub const fn agent_return_order(&self) -> NonZeroU64 {
        self.input.agent_return_order
    }

    /// Returns the exact delegated-agent return record identity.
    #[must_use]
    pub fn agent_return_record_id(&self) -> &str {
        &self.input.agent_return_record_id
    }

    /// Returns the exact delegated-agent return envelope hash.
    #[must_use]
    pub const fn agent_return_envelope_hash(&self) -> Sha256Digest {
        self.input.agent_return_envelope_hash
    }

    /// Returns the canonical order of the already durable retry judgment.
    #[must_use]
    pub const fn judgment_order(&self) -> NonZeroU64 {
        self.input.judgment_order
    }

    /// Returns the already durable retry judgment record identity.
    #[must_use]
    pub fn judgment_record_id(&self) -> &str {
        &self.input.judgment_record_id
    }

    /// Returns the already durable retry judgment envelope hash.
    #[must_use]
    pub const fn judgment_envelope_hash(&self) -> Sha256Digest {
        self.input.judgment_envelope_hash
    }

    /// Returns the runtime session shared by predecessor and resumed root.
    #[must_use]
    pub fn runtime_session_id(&self) -> &str {
        &self.input.runtime_session_id
    }

    /// Returns the exact predecessor root runtime turn.
    #[must_use]
    pub fn predecessor_root_turn_id(&self) -> &str {
        &self.input.predecessor_root_turn_id
    }

    /// Returns the exact opaque recovery checkpoint bytes.
    #[must_use]
    pub fn exact_recovery_checkpoint(&self) -> &[u8] {
        &self.input.exact_recovery_checkpoint
    }
}

/// Validation failure for canonical post-judgment recovery evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalRecoveryEvidenceError {
    /// A required text field is blank.
    Blank(&'static str),
    /// A required text field contains NUL.
    Nul(&'static str),
    /// A length-prefixed field cannot be encoded canonically.
    TooLong(&'static str),
    /// Required exact byte evidence is empty.
    EmptyExactBytes(&'static str),
    /// A known pre-change digest equals the post-change digest.
    UnchangedFileDigest,
    /// The recovery stage is not one of delegated Stages 4 through 9.
    InvalidRecoveryStage,
    /// The active attempt is not the one consecutive retry created by the judgment.
    NonConsecutiveAttempt,
    /// The exact agent return does not directly precede the retry judgment.
    NonConsecutiveOrder,
    /// The return and judgment reused one record identity.
    ReusedRecordId,
    /// More than one disclosed workspace change names the same path.
    DuplicateWorkspacePath,
    /// Binary input is malformed or noncanonical.
    InvalidEncoding,
    /// A stored digest had the wrong length.
    Evidence(EvidenceValidationError),
}

impl From<EvidenceValidationError> for CanonicalRecoveryEvidenceError {
    fn from(value: EvidenceValidationError) -> Self {
        Self::Evidence(value)
    }
}

impl fmt::Display for CanonicalRecoveryEvidenceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for CanonicalRecoveryEvidenceError {}

const fn is_delegated_stage(stage: CanonicalStage) -> bool {
    matches!(
        stage,
        CanonicalStage::ImplementationPlanning
            | CanonicalStage::Implementation
            | CanonicalStage::Review
            | CanonicalStage::Correction
            | CanonicalStage::Verification
            | CanonicalStage::ReportClose
    )
}

fn decode_stage(code: u8) -> Result<CanonicalStage, CanonicalRecoveryEvidenceError> {
    let index =
        usize::from(code).checked_sub(1).ok_or(CanonicalRecoveryEvidenceError::InvalidEncoding)?;
    CanonicalStage::ALL.get(index).copied().ok_or(CanonicalRecoveryEvidenceError::InvalidEncoding)
}

fn validate_text(field: &'static str, value: &str) -> Result<(), CanonicalRecoveryEvidenceError> {
    if value.trim().is_empty() {
        Err(CanonicalRecoveryEvidenceError::Blank(field))
    } else if value.contains('\0') {
        Err(CanonicalRecoveryEvidenceError::Nul(field))
    } else if u32::try_from(value.len()).is_err() {
        Err(CanonicalRecoveryEvidenceError::TooLong(field))
    } else {
        Ok(())
    }
}

fn validate_exact_bytes(
    field: &'static str,
    value: &[u8],
) -> Result<(), CanonicalRecoveryEvidenceError> {
    if value.is_empty() {
        Err(CanonicalRecoveryEvidenceError::EmptyExactBytes(field))
    } else if u32::try_from(value.len()).is_err() {
        Err(CanonicalRecoveryEvidenceError::TooLong(field))
    } else {
        Ok(())
    }
}

fn put_string(output: &mut Vec<u8>, value: &str) {
    put_bytes(output, value.as_bytes());
}

fn put_bytes(output: &mut Vec<u8>, value: &[u8]) {
    let length =
        u32::try_from(value.len()).expect("검증된 정식 복구 길이는 u32 범위여야 합니다");
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value);
}

struct Reader<'a> {
    remaining: &'a [u8],
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], CanonicalRecoveryEvidenceError> {
        let (value, remaining) = self
            .remaining
            .split_at_checked(length)
            .ok_or(CanonicalRecoveryEvidenceError::InvalidEncoding)?;
        self.remaining = remaining;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, CanonicalRecoveryEvidenceError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, CanonicalRecoveryEvidenceError> {
        Ok(u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| CanonicalRecoveryEvidenceError::InvalidEncoding)?,
        ))
    }

    fn nonzero_u64(&mut self) -> Result<NonZeroU64, CanonicalRecoveryEvidenceError> {
        let value = u64::from_be_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| CanonicalRecoveryEvidenceError::InvalidEncoding)?,
        );
        NonZeroU64::new(value).ok_or(CanonicalRecoveryEvidenceError::InvalidEncoding)
    }

    fn bytes(&mut self) -> Result<Vec<u8>, CanonicalRecoveryEvidenceError> {
        let length = usize::try_from(self.u32()?)
            .map_err(|_| CanonicalRecoveryEvidenceError::InvalidEncoding)?;
        Ok(self.take(length)?.to_vec())
    }

    fn string(&mut self) -> Result<String, CanonicalRecoveryEvidenceError> {
        String::from_utf8(self.bytes()?)
            .map_err(|_| CanonicalRecoveryEvidenceError::InvalidEncoding)
    }

    fn digest(&mut self) -> Result<Sha256Digest, CanonicalRecoveryEvidenceError> {
        Ok(Sha256Digest::try_from_slice(self.take(32)?)?)
    }

    const fn is_empty(&self) -> bool {
        self.remaining.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace_change(path: &str) -> OutOfBandWorkspaceChange {
        OutOfBandWorkspaceChange::new(OutOfBandWorkspaceChangeInput {
            actor_logical_id: "orchestra".to_owned(),
            path: path.to_owned(),
            summary: "added the approved recovery policy line".to_owned(),
            exact_patch: b"+recovery policy\n".to_vec(),
            before_file_sha256: None,
            after_file_sha256: Sha256Digest::of_payload(b"after"),
        })
        .expect("workspace change should validate")
    }

    fn recovery_evidence() -> PostJudgmentRecoveryEvidence {
        PostJudgmentRecoveryEvidence::new(PostJudgmentRecoveryEvidenceInput {
            repository_root: "/repo".to_owned(),
            cycle_id: "cycle-1".to_owned(),
            stage: CanonicalStage::Verification,
            judged_attempt_sequence: NonZeroU64::new(8).unwrap(),
            active_attempt_sequence: NonZeroU64::new(9).unwrap(),
            agent_return_order: NonZeroU64::new(40).unwrap(),
            agent_return_record_id: "stage-8-return".to_owned(),
            agent_return_envelope_hash: Sha256Digest::of_payload(b"return"),
            judgment_order: NonZeroU64::new(41).unwrap(),
            judgment_record_id: "stage-8-retry-judgment".to_owned(),
            judgment_envelope_hash: Sha256Digest::of_payload(b"judgment"),
            runtime_session_id: "session-1".to_owned(),
            predecessor_root_turn_id: "root-turn-1".to_owned(),
            predecessor_termination_detail: "root exited after durable retry judgment".to_owned(),
            exact_recovery_checkpoint: b"{\"state\":\"blocked_restart\"}".to_vec(),
            out_of_band_workspace_changes: vec![workspace_change("starter.md")],
        })
        .expect("복구 근거 should validate")
    }

    #[test]
    fn out_of_band_workspace_change_round_trips_binary_patch_canonically() {
        let mut change = workspace_change("starter.md");
        change.input.exact_patch.extend_from_slice(&[0, 0xff, b'\r', b'\n']);
        let encoded = change.encode();
        let decoded = OutOfBandWorkspaceChange::decode(&encoded).expect("change should round trip");
        assert_eq!(decoded, change);

        let mut trailing = encoded;
        trailing.push(0);
        assert_eq!(
            OutOfBandWorkspaceChange::decode(&trailing),
            Err(CanonicalRecoveryEvidenceError::InvalidEncoding)
        );
    }

    #[test]
    fn out_of_band_workspace_change_rejects_empty_or_unchanged_content_claims() {
        let digest = Sha256Digest::of_payload(b"same");
        let mut input = workspace_change("starter.md").input;
        input.exact_patch.clear();
        assert_eq!(
            OutOfBandWorkspaceChange::new(input),
            Err(CanonicalRecoveryEvidenceError::EmptyExactBytes("exact_patch"))
        );

        let mut input = workspace_change("starter.md").input;
        input.before_file_sha256 = Some(digest);
        input.after_file_sha256 = digest;
        assert_eq!(
            OutOfBandWorkspaceChange::new(input),
            Err(CanonicalRecoveryEvidenceError::UnchangedFileDigest)
        );
    }

    #[test]
    fn post_judgment_recovery_round_trips_and_preserves_existing_attempt() {
        let evidence = recovery_evidence();
        let encoded = evidence.encode();
        let decoded =
            PostJudgmentRecoveryEvidence::decode(&encoded).expect("recovery should round trip");
        assert_eq!(decoded, evidence);
        assert_eq!(decoded.judged_attempt_sequence().get(), 8);
        assert_eq!(decoded.active_attempt_sequence().get(), 9);

        let mut trailing = encoded;
        trailing.push(0);
        assert_eq!(
            PostJudgmentRecoveryEvidence::decode(&trailing),
            Err(CanonicalRecoveryEvidenceError::InvalidEncoding)
        );
    }

    #[test]
    fn post_judgment_recovery_rejects_new_attempt_or_ambiguous_change_path() {
        let mut input = recovery_evidence().input;
        input.active_attempt_sequence = NonZeroU64::new(10).unwrap();
        assert_eq!(
            PostJudgmentRecoveryEvidence::new(input),
            Err(CanonicalRecoveryEvidenceError::NonConsecutiveAttempt)
        );

        let mut input = recovery_evidence().input;
        input.out_of_band_workspace_changes.push(workspace_change("starter.md"));
        assert_eq!(
            PostJudgmentRecoveryEvidence::new(input),
            Err(CanonicalRecoveryEvidenceError::DuplicateWorkspacePath)
        );
    }

    #[test]
    fn post_judgment_recovery_rejects_non_delegated_stage_and_nonconsecutive_order() {
        let mut input = recovery_evidence().input;
        input.stage = CanonicalStage::FinalReport;
        assert_eq!(
            PostJudgmentRecoveryEvidence::new(input),
            Err(CanonicalRecoveryEvidenceError::InvalidRecoveryStage)
        );

        let mut input = recovery_evidence().input;
        input.judgment_order = NonZeroU64::new(42).unwrap();
        assert_eq!(
            PostJudgmentRecoveryEvidence::new(input),
            Err(CanonicalRecoveryEvidenceError::NonConsecutiveOrder)
        );
    }
}
