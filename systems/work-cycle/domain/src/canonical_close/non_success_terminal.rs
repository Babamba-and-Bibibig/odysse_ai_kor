//! Typed user-authorized non-success terminal evidence.

use std::num::NonZeroU64;

use crate::canonical_cycle::{
    CanonicalStage, CycleState, CycleStateView, JudgmentKind, NextDecision,
};
use crate::project_history::CanonicalAnchorV1;

use super::{
    CloseEvidenceError, Reader, put_bytes, put_string, put_strings, put_u64,
    validate_identifier_list, validate_text,
};

const MAGIC: &[u8; 4] = b"XNT1";

/// Truthful non-success reason for one structurally terminal cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonSuccessTerminalOutcomeV1 {
    /// The user explicitly abandoned the nonterminal work after a typed blocker.
    UserAbandoned,
}

/// Exact payload consumed only by the typed non-success close boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonSuccessTerminalEvidenceV1 {
    attempt_sequence: NonZeroU64,
    cycle_id: String,
    report_close_record_id: String,
    blocking_judgment_anchor: CanonicalAnchorV1,
    reviewed_source_record_ids: Vec<String>,
    outcome: NonSuccessTerminalOutcomeV1,
    authorization: String,
    reason: String,
    user_summary_input: String,
    rationale: String,
}

impl NonSuccessTerminalEvidenceV1 {
    /// Creates an exact non-success terminal payload from a blocked Stage 9 attempt.
    ///
    /// # Errors
    /// Returns an error for the wrong state or malformed identities and text.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        state: CycleState,
        cycle_id: impl Into<String>,
        report_close_record_id: impl Into<String>,
        blocking_judgment_anchor: CanonicalAnchorV1,
        reviewed_source_record_ids: Vec<String>,
        outcome: NonSuccessTerminalOutcomeV1,
        authorization: impl Into<String>,
        reason: impl Into<String>,
        user_summary_input: impl Into<String>,
        rationale: impl Into<String>,
    ) -> Result<Self, CloseEvidenceError> {
        let CycleStateView::Blocked(attempt) = state.view() else {
            return Err(CloseEvidenceError::StateMismatch);
        };
        if attempt.stage() != CanonicalStage::ReportClose {
            return Err(CloseEvidenceError::StateMismatch);
        }
        Self::from_parts(
            attempt.sequence(),
            cycle_id.into(),
            report_close_record_id.into(),
            blocking_judgment_anchor,
            reviewed_source_record_ids,
            outcome,
            authorization.into(),
            reason.into(),
            user_summary_input.into(),
            rationale.into(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_parts(
        attempt_sequence: NonZeroU64,
        cycle_id: String,
        report_close_record_id: String,
        blocking_judgment_anchor: CanonicalAnchorV1,
        reviewed_source_record_ids: Vec<String>,
        outcome: NonSuccessTerminalOutcomeV1,
        authorization: String,
        reason: String,
        user_summary_input: String,
        rationale: String,
    ) -> Result<Self, CloseEvidenceError> {
        for (field, text) in [
            ("cycle_id", cycle_id.as_str()),
            ("report_close_record_id", report_close_record_id.as_str()),
            ("non_success_authorization", authorization.as_str()),
            ("non_success_reason", reason.as_str()),
            ("user_summary_input", user_summary_input.as_str()),
            ("non_success_rationale", rationale.as_str()),
        ] {
            validate_text(field, text)?;
        }
        validate_identifier_list("reviewed_source_record_id", &reviewed_source_record_ids)?;
        if reviewed_source_record_ids.last().map(String::as_str)
            != Some(blocking_judgment_anchor.record_id())
            || !reviewed_source_record_ids
                .iter()
                .any(|record_id| record_id == &report_close_record_id)
        {
            return Err(CloseEvidenceError::InvalidEncoding);
        }
        Ok(Self {
            attempt_sequence,
            cycle_id,
            report_close_record_id,
            blocking_judgment_anchor,
            reviewed_source_record_ids,
            outcome,
            authorization,
            reason,
            user_summary_input,
            rationale,
        })
    }

    #[must_use]
    /// Returns whether the payload names the exact blocked `ReportClose` attempt.
    pub fn matches_state(&self, state: CycleState) -> bool {
        matches!(
            state.view(),
            CycleStateView::Blocked(attempt)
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
    /// Returns the prepared `ReportClose` record identity.
    pub fn report_close_record_id(&self) -> &str {
        &self.report_close_record_id
    }

    #[must_use]
    /// Returns the exact permanent Stage 9 blocking judgment anchor.
    pub const fn blocking_judgment_anchor(&self) -> &CanonicalAnchorV1 {
        &self.blocking_judgment_anchor
    }

    #[must_use]
    /// Returns every canonical source reviewed before terminalization.
    pub fn reviewed_source_record_ids(&self) -> &[String] {
        &self.reviewed_source_record_ids
    }

    #[must_use]
    /// Returns the typed non-success terminal outcome.
    pub const fn outcome(&self) -> NonSuccessTerminalOutcomeV1 {
        self.outcome
    }

    #[must_use]
    /// Returns the explicit user authority text.
    pub fn authorization(&self) -> &str {
        &self.authorization
    }

    #[must_use]
    /// Returns the truthful non-success reason.
    pub fn reason(&self) -> &str {
        &self.reason
    }

    #[must_use]
    /// Returns the exact assistant summary that Stop must deliver.
    pub fn user_summary_input(&self) -> &str {
        &self.user_summary_input
    }

    #[must_use]
    /// Returns the structural close rationale.
    pub fn rationale(&self) -> &str {
        &self.rationale
    }

    #[must_use]
    /// Returns the sole structural judgment for a validated non-success close.
    pub const fn judgment(&self) -> (JudgmentKind, NextDecision) {
        (JudgmentKind::FinalCloseReady, NextDecision::FinalClose)
    }

    #[must_use]
    /// Encodes strict non-success terminal bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(MAGIC);
        put_u64(&mut output, self.attempt_sequence.get());
        put_string(&mut output, &self.cycle_id);
        put_string(&mut output, &self.report_close_record_id);
        put_bytes(&mut output, &self.blocking_judgment_anchor.encode());
        put_strings(&mut output, &self.reviewed_source_record_ids);
        output.push(match self.outcome {
            NonSuccessTerminalOutcomeV1::UserAbandoned => 1,
        });
        put_string(&mut output, &self.authorization);
        put_string(&mut output, &self.reason);
        put_string(&mut output, &self.user_summary_input);
        put_string(&mut output, &self.rationale);
        output
    }

    /// Decodes strict non-success terminal bytes.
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
        let report_close_record_id = reader.read_string()?;
        let blocking_judgment_anchor = CanonicalAnchorV1::decode(reader.read_bytes()?)
            .map_err(|_| CloseEvidenceError::InvalidEncoding)?;
        let reviewed_source_record_ids = reader.read_strings()?;
        let outcome = match reader.read_u8()? {
            1 => NonSuccessTerminalOutcomeV1::UserAbandoned,
            _ => return Err(CloseEvidenceError::InvalidEncoding),
        };
        let authorization = reader.read_string()?;
        let reason = reader.read_string()?;
        let user_summary_input = reader.read_string()?;
        let rationale = reader.read_string()?;
        if !reader.is_empty() {
            return Err(CloseEvidenceError::InvalidEncoding);
        }
        Self::from_parts(
            attempt_sequence,
            cycle_id,
            report_close_record_id,
            blocking_judgment_anchor,
            reviewed_source_record_ids,
            outcome,
            authorization,
            reason,
            user_summary_input,
            rationale,
        )
    }
}
