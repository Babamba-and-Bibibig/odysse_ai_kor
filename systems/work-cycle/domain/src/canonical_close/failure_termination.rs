//! A failed cycle closed at an observed root boundary, without claiming user termination.

use super::{
    CloseEvidenceError, Reader, put_bytes, put_string, put_strings, put_u64,
    validate_identifier_list, validate_text,
};
use crate::canonical_cycle::{CycleState, JudgmentKind, NextDecision};

const MAGIC: &[u8; 4] = b"XFT1";

/// Immutable failure, unfinished attempt, reviewed prefix and actual provider Stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailureTerminationEvidenceV1 {
    stage: u8,
    attempt: u64,
    cycle_id: String,
    reviewed: Vec<String>,
    exact_stop: Vec<u8>,
    reason: String,
    summary: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical_cycle::{CanonicalStage, CycleStateView, WaitReason};
    use crate::canonical_evidence::PersistedCycleAction;

    #[test]
    fn failure_close_codec_preserves_error_and_never_becomes_user_termination_or_success() {
        let state = CycleState::start();
        let evidence = FailureTerminationEvidenceV1::new(
            state,
            "cycle",
            vec!["request".into()],
            b"actual Stop".to_vec(),
            "worker failed",
            "unfinished work remains",
        )
        .unwrap();
        assert_eq!(FailureTerminationEvidenceV1::decode(&evidence.encode()).unwrap(), evidence);
        let transition = state.close_failed(evidence.reason()).unwrap();
        assert_eq!(transition.judgment().kind(), JudgmentKind::FailureTerminated);
        let action = PersistedCycleAction::from_transition(&transition);
        assert_eq!(
            PersistedCycleAction::decode(&action.encode()).unwrap().replay(state).unwrap().view(),
            CycleStateView::FinalClose
        );
        let mut trailing = evidence.encode();
        trailing.push(0);
        assert!(FailureTerminationEvidenceV1::decode(&trailing).is_err());
        let waiting = state
            .apply_judgment(
                JudgmentKind::ClarificationRequired,
                "needs input",
                NextDecision::Wait {
                    reason: WaitReason::UserClarification,
                    resume_at: CanonicalStage::UserRequest,
                },
            )
            .unwrap()
            .next_state();
        assert!(waiting.close_failed("user has not answered").is_err());
        assert!(transition.next_state().close_failed("duplicate").is_err());
    }
}

impl FailureTerminationEvidenceV1 {
    /// Creates a failure close. Waiting and already terminal states cannot be closed this way.
    /// # Errors
    /// Rejects invalid state, missing evidence or blank text.
    pub fn new(
        state: CycleState,
        cycle_id: impl Into<String>,
        reviewed: Vec<String>,
        exact_stop: Vec<u8>,
        reason: impl Into<String>,
        summary: impl Into<String>,
    ) -> Result<Self, CloseEvidenceError> {
        let reason = reason.into();
        state.close_failed(reason.clone()).map_err(|_| CloseEvidenceError::StateMismatch)?;
        let attempt = state.attempt().ok_or(CloseEvidenceError::StateMismatch)?;
        let value = Self {
            stage: attempt.stage().number(),
            attempt: attempt.sequence().get(),
            cycle_id: cycle_id.into(),
            reviewed,
            exact_stop,
            reason,
            summary: summary.into(),
        };
        value.validate()?;
        Ok(value)
    }

    fn validate(&self) -> Result<(), CloseEvidenceError> {
        if !(1..=10).contains(&self.stage) || self.attempt == 0 || self.exact_stop.is_empty() {
            return Err(CloseEvidenceError::InvalidEncoding);
        }
        validate_text("cycle_id", &self.cycle_id)?;
        validate_identifier_list("reviewed_source_record_id", &self.reviewed)?;
        validate_text("failure_reason", &self.reason)?;
        validate_text("failure_summary", &self.summary)
    }

    /// Exact unfinished attempt; no stage was completed by this close.
    #[must_use]
    pub fn matches_state(&self, state: CycleState) -> bool {
        state.close_failed(&self.reason).is_ok()
            && state.attempt().is_some_and(|attempt| {
                attempt.stage().number() == self.stage && attempt.sequence().get() == self.attempt
            })
    }
    /// Logical cycle identity.
    #[must_use]
    pub fn cycle_id(&self) -> &str {
        &self.cycle_id
    }
    /// Full ordered source prefix retained by this close.
    #[must_use]
    pub fn reviewed_source_record_ids(&self) -> &[String] {
        &self.reviewed
    }
    /// Actual root Stop payload, not a synthesized user request.
    #[must_use]
    pub fn exact_stop(&self) -> &[u8] {
        &self.exact_stop
    }
    /// Observed failure that prevented completion.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }
    /// Frozen factual failure summary.
    #[must_use]
    pub fn user_summary_input(&self) -> &str {
        &self.summary
    }
    /// Failure close does not imply successful Stage 10 or user termination.
    #[must_use]
    pub const fn judgment(&self) -> (JudgmentKind, NextDecision) {
        (JudgmentKind::FailureTerminated, NextDecision::FinalClose)
    }
    /// Encodes the new payload without changing any existing terminal codec.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.push(self.stage);
        put_u64(&mut bytes, self.attempt);
        put_string(&mut bytes, &self.cycle_id);
        put_strings(&mut bytes, &self.reviewed);
        put_bytes(&mut bytes, &self.exact_stop);
        put_string(&mut bytes, &self.reason);
        put_string(&mut bytes, &self.summary);
        bytes
    }
    /// Decodes strict failure evidence.
    /// # Errors
    /// Rejects malformed or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CloseEvidenceError> {
        let mut reader = Reader::new(bytes);
        if reader.take(4)? != MAGIC {
            return Err(CloseEvidenceError::InvalidEncoding);
        }
        let value = Self {
            stage: reader.read_u8()?,
            attempt: reader.read_u64()?,
            cycle_id: reader.read_string()?,
            reviewed: reader.read_strings()?,
            exact_stop: reader.read_bytes()?.to_vec(),
            reason: reader.read_string()?,
            summary: reader.read_string()?,
        };
        if !reader.is_empty() {
            return Err(CloseEvidenceError::InvalidEncoding);
        }
        value.validate()?;
        Ok(value)
    }
}
