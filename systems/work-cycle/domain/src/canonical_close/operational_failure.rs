//! Frozen operational failure facts. Historical decoding never reads mutable host files.
use super::{CloseEvidenceError, FailureTerminationEvidenceV1};
use crate::canonical_cycle::{CycleState, JudgmentKind, NextDecision};
use crate::canonical_evidence::CycleStateFingerprint;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
/// Execution states retained at failure inspection.
pub enum FailureExecutionState {
    /// Admitted but not started; cannot authorize failure close.
    Pending,
    /// Already running; cannot authorize failure close.
    Executing,
    /// Started effect whose final result is unknown.
    Unknown,
}

/// Identity retained from the file adapter; neither command tokens nor secret argv are copied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailureAdmissionFact {
    /// Identity of the original protected execution record.
    pub admission_id: String,
    /// Failed or admitted Ody operation; never arbitrary execution authority.
    pub operation: String,
    /// Original canonical head order.
    pub head_order: u64,
    /// Original head envelope digest.
    pub head_hash: String,
    /// Original runtime session.
    pub session_id: String,
    /// Original runtime turn.
    pub turn_id: String,
    /// Original tool invocation identity.
    pub tool_use_id: String,
    /// Observed execution state.
    pub state: FailureExecutionState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
/// Document completion and unavailable dependency are separate results.
pub enum FailureDocumentOutcome {
    /// Required documents were closed through the existing workflow.
    Completed,
    /// No product work or configured closeout required document changes.
    NotRequired,
    /// Actual document dependency failure, recorded independently of the original error.
    Unavailable {
        /// Actual raw error observation identity.
        observation_id: String,
        /// Digest of its immutable body.
        observation_sha256: String,
    },
}

/// A separately tagged close; V1's prohibition on closing Waiting is unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailureTerminationEvidenceV2 {
    /// Original logical cycle.
    pub cycle_id: String,
    /// Original unfinished stage number.
    pub stage: u8,
    /// Original attempt sequence.
    pub attempt: u64,
    /// Original state fingerprint, including waiting reason.
    pub state_sha256: String,
    /// Ordered source prefix retained by the close.
    pub reviewed: Vec<String>,
    /// Validated root review record identity.
    pub review_id: String,
    /// Exact root review envelope digest.
    pub review_sha256: String,
    /// Actual current root Stop bytes.
    pub exact_stop: Vec<u8>,
    /// Immutable observed execution facts, without credentials.
    pub admissions: Vec<FailureAdmissionFact>,
    /// Actual document closeout result.
    pub documents: FailureDocumentOutcome,
    /// Explicit root diagnosis of the unavailable Ody operation.
    pub reason: String,
    /// Frozen factual failure summary.
    pub summary: String,
}
impl FailureTerminationEvidenceV2 {
    /// Validates the immutable evidence shape and its original provenance.
    pub fn validate(&self) -> Result<(), CloseEvidenceError> {
        let invalid = || CloseEvidenceError::InvalidEncoding;
        if !(1..=10).contains(&self.stage)
            || self.attempt == 0
            || self.exact_stop.is_empty()
            || !hash(&self.state_sha256)
            || !hash(&self.review_sha256)
            || self.reviewed.is_empty()
            || !self.reviewed.contains(&self.review_id)
            || [&self.cycle_id, &self.review_id, &self.reason, &self.summary]
                .iter()
                .any(|v| !text(v))
            || self.reviewed.iter().any(|v| !text(v))
            || self.reviewed.iter().collect::<std::collections::BTreeSet<_>>().len()
                != self.reviewed.len()
            || self.admissions.iter().any(|a| {
                !hash(&a.admission_id)
                    || !hash(&a.head_hash)
                    || a.head_order == 0
                    || [&a.operation, &a.session_id, &a.turn_id, &a.tool_use_id]
                        .iter()
                        .any(|v| !text(v))
                    || a.state != FailureExecutionState::Unknown
            })
            || self
                .admissions
                .iter()
                .map(|a| &a.admission_id)
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != self.admissions.len()
        {
            return Err(invalid());
        }
        if let FailureDocumentOutcome::Unavailable { observation_id, observation_sha256 } =
            &self.documents
            && (!text(observation_id) || !hash(observation_sha256))
        {
            return Err(invalid());
        }
        Ok(())
    }
    /// Compares the complete original unfinished state.
    pub fn matches_state(&self, state: CycleState) -> bool {
        state.close_operational_failure(&self.reason).is_ok()
            && self.state_sha256 == CycleStateFingerprint::of(state).digest().to_string()
            && state.attempt().is_some_and(|a| {
                a.stage().number() == self.stage && a.sequence().get() == self.attempt
            })
    }
    /// Encodes this version without changing historical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = b"XFT2".to_vec();
        bytes.extend(
            serde_json::to_vec(self).expect("failure evidence contains serializable values"),
        );
        bytes
    }
    /// Decodes strict versioned evidence, rejecting malformed or noncanonical data.
    pub fn decode(bytes: &[u8]) -> Result<Self, CloseEvidenceError> {
        let value: Self = serde_json::from_slice(
            bytes.strip_prefix(b"XFT2").ok_or(CloseEvidenceError::InvalidEncoding)?,
        )
        .map_err(|_| CloseEvidenceError::InvalidEncoding)?;
        value.validate()?;
        if value.encode() != bytes {
            return Err(CloseEvidenceError::InvalidEncoding);
        }
        Ok(value)
    }
}
fn text(s: &str) -> bool {
    !s.trim().is_empty() && !s.contains('\0')
}
fn hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Version-aware read facade; old bytes retain their old meaning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailureTerminationEvidence {
    /// Historical non-wait failure close.
    V1(FailureTerminationEvidenceV1),
    /// Reviewed operational failure close.
    V2(FailureTerminationEvidenceV2),
}
impl FailureTerminationEvidence {
    /// Decodes strict versioned evidence, rejecting malformed or noncanonical data.
    pub fn decode(bytes: &[u8]) -> Result<Self, CloseEvidenceError> {
        if bytes.starts_with(b"XFT2") {
            FailureTerminationEvidenceV2::decode(bytes).map(Self::V2)
        } else {
            FailureTerminationEvidenceV1::decode(bytes).map(Self::V1)
        }
    }
    /// Returns the original failure diagnosis.
    pub fn reason(&self) -> &str {
        match self {
            Self::V1(v) => v.reason(),
            Self::V2(v) => &v.reason,
        }
    }
    /// Returns the frozen factual summary.
    pub fn user_summary_input(&self) -> &str {
        match self {
            Self::V1(v) => v.user_summary_input(),
            Self::V2(v) => &v.summary,
        }
    }
    /// Returns the original cycle identity.
    pub fn cycle_id(&self) -> &str {
        match self {
            Self::V1(v) => v.cycle_id(),
            Self::V2(v) => &v.cycle_id,
        }
    }
    /// Returns the exact retained prefix.
    pub fn reviewed_source_record_ids(&self) -> &[String] {
        match self {
            Self::V1(v) => v.reviewed_source_record_ids(),
            Self::V2(v) => &v.reviewed,
        }
    }
    /// Returns actual Stop bytes.
    pub fn exact_stop(&self) -> &[u8] {
        match self {
            Self::V1(v) => v.exact_stop(),
            Self::V2(v) => &v.exact_stop,
        }
    }
    /// Compares the complete original unfinished state.
    pub fn matches_state(&self, state: CycleState) -> bool {
        match self {
            Self::V1(v) => v.matches_state(state),
            Self::V2(v) => v.matches_state(state),
        }
    }
    /// Returns the version-specific terminal judgment.
    pub fn judgment(&self) -> (JudgmentKind, NextDecision) {
        match self {
            Self::V1(v) => v.judgment(),
            Self::V2(_) => (JudgmentKind::OperationalFailureTerminated, NextDecision::FinalClose),
        }
    }
    /// Encodes this version without changing historical bytes.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::V1(v) => v.encode(),
            Self::V2(v) => v.encode(),
        }
    }
}
