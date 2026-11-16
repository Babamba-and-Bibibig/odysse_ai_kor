//! Typed provider-neutral evidence for an exact user-requested terminal close.

use std::num::NonZeroU64;

use crate::canonical_cycle::{
    CanonicalStage, CycleState, CycleStateView, JudgmentKind, NextDecision, StageAttempt,
};

use super::{
    CloseEvidenceError, Reader, put_bytes, put_string, put_strings, put_u64,
    validate_identifier_list, validate_text,
};

const MAGIC: &[u8; 4] = b"XUT1";

/// Sole truthful outcome for an exact user-requested terminal close.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserTerminationOutcomeV1 {
    /// The user explicitly ended the nonterminal work cycle.
    UserTerminated,
}

/// Exact provider-neutral evidence for one user-requested terminal close.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserTerminationEvidenceV1 {
    interrupted_stage: CanonicalStage,
    attempt_sequence: NonZeroU64,
    cycle_id: String,
    reviewed_source_record_ids: Vec<String>,
    exact_user_request: Vec<u8>,
    outcome: UserTerminationOutcomeV1,
    user_summary_input: String,
    rationale: String,
}

impl UserTerminationEvidenceV1 {
    /// Creates exact user-termination evidence from a closable nonterminal state.
    ///
    /// Provider payload parsing and termination-keyword validation belong to the application
    /// boundary. This domain value preserves the exact request bytes without interpreting them.
    ///
    /// # Errors
    /// Returns an error for a state that cannot be user-terminated or malformed evidence fields.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        state: CycleState,
        cycle_id: impl Into<String>,
        reviewed_source_record_ids: Vec<String>,
        exact_user_request: impl Into<Vec<u8>>,
        outcome: UserTerminationOutcomeV1,
        user_summary_input: impl Into<String>,
        rationale: impl Into<String>,
    ) -> Result<Self, CloseEvidenceError> {
        let attempt = termination_attempt(state).ok_or(CloseEvidenceError::StateMismatch)?;
        Self::from_parts(
            attempt.stage(),
            attempt.sequence(),
            cycle_id.into(),
            reviewed_source_record_ids,
            exact_user_request.into(),
            outcome,
            user_summary_input.into(),
            rationale.into(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_parts(
        interrupted_stage: CanonicalStage,
        attempt_sequence: NonZeroU64,
        cycle_id: String,
        reviewed_source_record_ids: Vec<String>,
        exact_user_request: Vec<u8>,
        outcome: UserTerminationOutcomeV1,
        user_summary_input: String,
        rationale: String,
    ) -> Result<Self, CloseEvidenceError> {
        validate_text("cycle_id", &cycle_id)?;
        validate_identifier_list("reviewed_source_record_id", &reviewed_source_record_ids)?;
        if exact_user_request.is_empty() {
            return Err(CloseEvidenceError::EmptyCollection("exact_user_request"));
        }
        validate_text("user_summary_input", &user_summary_input)?;
        validate_text("user_termination_rationale", &rationale)?;
        Ok(Self {
            interrupted_stage,
            attempt_sequence,
            cycle_id,
            reviewed_source_record_ids,
            exact_user_request,
            outcome,
            user_summary_input,
            rationale,
        })
    }

    /// Returns whether this evidence names the exact closable stage attempt.
    #[must_use]
    pub fn matches_state(&self, state: CycleState) -> bool {
        termination_attempt(state).is_some_and(|attempt| {
            attempt.stage() == self.interrupted_stage && attempt.sequence() == self.attempt_sequence
        })
    }

    /// Returns the canonical stage active when termination was requested.
    #[must_use]
    pub const fn interrupted_stage(&self) -> CanonicalStage {
        self.interrupted_stage
    }

    /// Returns the cycle-local attempt sequence active when termination was requested.
    #[must_use]
    pub const fn attempt_sequence(&self) -> NonZeroU64 {
        self.attempt_sequence
    }

    /// Returns the logical cycle identity.
    #[must_use]
    pub fn cycle_id(&self) -> &str {
        &self.cycle_id
    }

    /// Returns every canonical source reviewed before termination.
    #[must_use]
    pub fn reviewed_source_record_ids(&self) -> &[String] {
        &self.reviewed_source_record_ids
    }

    /// Returns the exact uninterpreted user-request bytes.
    #[must_use]
    pub fn exact_user_request(&self) -> &[u8] {
        &self.exact_user_request
    }

    /// Returns the typed user-termination outcome.
    #[must_use]
    pub const fn outcome(&self) -> UserTerminationOutcomeV1 {
        self.outcome
    }

    /// Returns the exact assistant summary that the delivery boundary must verify.
    #[must_use]
    pub fn user_summary_input(&self) -> &str {
        &self.user_summary_input
    }

    /// Returns the structural user-termination rationale.
    #[must_use]
    pub fn rationale(&self) -> &str {
        &self.rationale
    }

    /// Returns the dedicated structural judgment for a user-requested close.
    #[must_use]
    pub const fn judgment(&self) -> (JudgmentKind, NextDecision) {
        (JudgmentKind::UserTerminated, NextDecision::FinalClose)
    }

    /// Encodes strict user-termination evidence bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(MAGIC);
        output.push(self.interrupted_stage.number());
        put_u64(&mut output, self.attempt_sequence.get());
        put_string(&mut output, &self.cycle_id);
        put_strings(&mut output, &self.reviewed_source_record_ids);
        put_bytes(&mut output, &self.exact_user_request);
        output.push(match self.outcome {
            UserTerminationOutcomeV1::UserTerminated => 1,
        });
        put_string(&mut output, &self.user_summary_input);
        put_string(&mut output, &self.rationale);
        output
    }

    /// Decodes strict user-termination evidence bytes.
    ///
    /// # Errors
    /// Returns an error for malformed, contradictory, or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CloseEvidenceError> {
        let mut reader = Reader::new(bytes);
        if reader.take(MAGIC.len())? != MAGIC {
            return Err(CloseEvidenceError::InvalidEncoding);
        }
        let interrupted_stage = decode_stage(reader.read_u8()?)?;
        let attempt_sequence =
            NonZeroU64::new(reader.read_u64()?).ok_or(CloseEvidenceError::InvalidEncoding)?;
        let cycle_id = reader.read_string()?;
        let reviewed_source_record_ids = reader.read_strings()?;
        let exact_user_request = reader.read_bytes()?.to_vec();
        let outcome = match reader.read_u8()? {
            1 => UserTerminationOutcomeV1::UserTerminated,
            _ => return Err(CloseEvidenceError::InvalidEncoding),
        };
        let user_summary_input = reader.read_string()?;
        let rationale = reader.read_string()?;
        if !reader.is_empty() {
            return Err(CloseEvidenceError::InvalidEncoding);
        }
        Self::from_parts(
            interrupted_stage,
            attempt_sequence,
            cycle_id,
            reviewed_source_record_ids,
            exact_user_request,
            outcome,
            user_summary_input,
            rationale,
        )
    }
}

fn termination_attempt(state: CycleState) -> Option<StageAttempt> {
    match state.view() {
        CycleStateView::Active(attempt)
        | CycleStateView::ReportCloseOperations(attempt)
        | CycleStateView::Waiting { attempt, .. }
        | CycleStateView::Blocked(attempt)
        | CycleStateView::InterruptHandoffPending(attempt) => Some(attempt),
        CycleStateView::InterruptedHandoffComplete | CycleStateView::FinalClose | CycleStateView::EarlyTerminated(_) => None,
    }
}

fn decode_stage(code: u8) -> Result<CanonicalStage, CloseEvidenceError> {
    match code {
        1 => Ok(CanonicalStage::UserRequest),
        2 => Ok(CanonicalStage::OrchestraPlan),
        3 => Ok(CanonicalStage::UserApproval),
        4 => Ok(CanonicalStage::ImplementationPlanning),
        5 => Ok(CanonicalStage::Implementation),
        6 => Ok(CanonicalStage::Review),
        7 => Ok(CanonicalStage::Correction),
        8 => Ok(CanonicalStage::Verification),
        9 => Ok(CanonicalStage::ReportClose),
        10 => Ok(CanonicalStage::FinalReport),
        _ => Err(CloseEvidenceError::InvalidEncoding),
    }
}
