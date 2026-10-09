//! Typed Stage 10 observation of an existing trusted Stage 9 publication.
//!
//! This value records an already-attempted bounded loopback presentation. It does not build,
//! publish, refresh, or mutate report artifacts, and a successful browser outcome means only that
//! the app-owned private Chrome launch was accepted. It does not claim provider delivery or a
//! browser-rendered byte observation.

use std::fmt;
use std::num::NonZeroU64;

use crate::canonical_cycle::{CanonicalStage, CycleState, CycleStateView};
use crate::canonical_evidence::Sha256Digest;

mod codec;

#[cfg(test)]
mod tests;

/// Immediate outcome of one bounded presentation operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PresentationAttemptOutcome {
    /// The immediately observable operation completed successfully.
    Succeeded,
    /// The operation ran and returned a concrete failure.
    Failed,
    /// A missing or untrusted prerequisite prevented the operation.
    Blocked,
}

/// One factual server or browser-launch result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentationAttempt {
    outcome: PresentationAttemptOutcome,
    detail: String,
}

impl PresentationAttempt {
    /// Creates one factual attempt result.
    ///
    /// # Errors
    /// Returns an error when the detail is blank or contains NUL.
    pub fn new(
        outcome: PresentationAttemptOutcome,
        detail: impl Into<String>,
    ) -> Result<Self, ReportPresentationError> {
        let detail = detail.into();
        validate_text("presentation_attempt_detail", &detail)?;
        Ok(Self { outcome, detail })
    }

    /// Returns the factual outcome.
    #[must_use]
    pub const fn outcome(&self) -> PresentationAttemptOutcome {
        self.outcome
    }

    /// Returns the exact captured detail.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// Closed browser boundary admitted by the Stage 10 presentation path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PresentationBrowserMode {
    /// Repository application launching Chrome with a private/incognito window argument.
    AppOwnedPrivateChrome,
}

/// Caller fields for one exact Stage 10 presentation observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportPresentationEvidenceInput {
    /// Harness-internal cycle identity.
    pub cycle_id: String,
    /// Deterministic trusted Stage 9 publication identity.
    pub publication_id: String,
    /// Exact Stage 9 report-close aggregate identity.
    pub stage9_close_record_id: String,
    /// Exact Stage 9 completion judgment identity.
    pub stage9_judgment_record_id: String,
    /// Existing content-addressed `index.html` location.
    pub report_location: String,
    /// Aggregate hash of the exact four-file artifact set and asset version.
    pub artifact_set_hash: Sha256Digest,
    /// Bound loopback URL when server startup succeeded.
    pub server_url: Option<String>,
    /// Bounded loopback server result, including its completed TTL lifecycle.
    pub server: PresentationAttempt,
    /// App-owned browser mode.
    pub browser_mode: PresentationBrowserMode,
    /// Immediate private-browser launch result.
    pub browser: PresentationAttempt,
    /// Non-zero bounded server lifetime used for this attempt.
    pub server_ttl_seconds: NonZeroU64,
}

/// Typed exact payload for one Stage 10 read-only report presentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportPresentationEvidence {
    attempt_sequence: NonZeroU64,
    input: ReportPresentationEvidenceInput,
}

impl ReportPresentationEvidence {
    /// Validates one presentation observation against the active Stage 10 attempt.
    ///
    /// # Errors
    /// Returns an error unless Stage 10 is active and all facts are canonical and consistent.
    pub fn new(
        state: CycleState,
        input: ReportPresentationEvidenceInput,
    ) -> Result<Self, ReportPresentationError> {
        let CycleStateView::Active(attempt) = state.view() else {
            return Err(ReportPresentationError::StateMismatch);
        };
        if attempt.stage() != CanonicalStage::FinalReport {
            return Err(ReportPresentationError::StateMismatch);
        }
        Self::from_parts(attempt.sequence(), input)
    }

    fn from_parts(
        attempt_sequence: NonZeroU64,
        input: ReportPresentationEvidenceInput,
    ) -> Result<Self, ReportPresentationError> {
        validate_text("cycle_id", &input.cycle_id)?;
        validate_text("publication_id", &input.publication_id)?;
        validate_text("stage9_close_record_id", &input.stage9_close_record_id)?;
        validate_text("stage9_judgment_record_id", &input.stage9_judgment_record_id)?;
        validate_text("report_location", &input.report_location)?;
        if let Some(url) = input.server_url.as_deref() {
            validate_text("server_url", url)?;
        }
        if input.server.outcome() == PresentationAttemptOutcome::Succeeded
            && input.server_url.is_none()
        {
            return Err(ReportPresentationError::ContradictoryOutcome(
                "successful server requires its loopback URL",
            ));
        }
        if input.browser.outcome() == PresentationAttemptOutcome::Succeeded
            && input.server_url.is_none()
        {
            return Err(ReportPresentationError::ContradictoryOutcome(
                "successful browser launch requires a bound report URL",
            ));
        }
        Ok(Self { attempt_sequence, input })
    }

    /// Returns whether this payload belongs to the exact active Stage 10 attempt.
    #[must_use]
    pub fn matches_state(&self, state: CycleState) -> bool {
        matches!(
            state.view(),
            CycleStateView::Active(attempt)
                if attempt.stage() == CanonicalStage::FinalReport
                    && attempt.sequence() == self.attempt_sequence
        )
    }

    /// Returns the cycle identity.
    #[must_use]
    pub fn cycle_id(&self) -> &str {
        &self.input.cycle_id
    }

    /// Returns the deterministic publication identity.
    #[must_use]
    pub fn publication_id(&self) -> &str {
        &self.input.publication_id
    }

    /// Returns the Stage 9 report-close aggregate identity.
    #[must_use]
    pub fn stage9_close_record_id(&self) -> &str {
        &self.input.stage9_close_record_id
    }

    /// Returns the Stage 9 completion judgment identity.
    #[must_use]
    pub fn stage9_judgment_record_id(&self) -> &str {
        &self.input.stage9_judgment_record_id
    }

    /// Returns the existing content-addressed report location.
    #[must_use]
    pub fn report_location(&self) -> &str {
        &self.input.report_location
    }

    /// Returns the aggregate artifact-set hash.
    #[must_use]
    pub const fn artifact_set_hash(&self) -> Sha256Digest {
        self.input.artifact_set_hash
    }

    /// Returns the bound server URL, when startup succeeded.
    #[must_use]
    pub fn server_url(&self) -> Option<&str> {
        self.input.server_url.as_deref()
    }

    /// Returns the completed bounded-server attempt.
    #[must_use]
    pub const fn server(&self) -> &PresentationAttempt {
        &self.input.server
    }

    /// Returns the closed browser mode.
    #[must_use]
    pub const fn browser_mode(&self) -> PresentationBrowserMode {
        self.input.browser_mode
    }

    /// Returns the immediate browser-launch attempt.
    #[must_use]
    pub const fn browser(&self) -> &PresentationAttempt {
        &self.input.browser
    }

    /// Returns the bounded server lifetime used for this attempt.
    #[must_use]
    pub const fn server_ttl_seconds(&self) -> NonZeroU64 {
        self.input.server_ttl_seconds
    }

    /// Returns whether both immediately observable presentation operations succeeded.
    #[must_use]
    pub fn succeeded(&self) -> bool {
        self.input.server.outcome() == PresentationAttemptOutcome::Succeeded
            && self.input.browser.outcome() == PresentationAttemptOutcome::Succeeded
            && self.input.server_url.is_some()
    }
}

/// Invalid Stage 10 presentation evidence or payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportPresentationError {
    /// The supplied state is not the active Stage 10 attempt.
    StateMismatch,
    /// A required value is blank.
    Blank(&'static str),
    /// A value contains NUL.
    Nul(&'static str),
    /// A factual outcome contradicts its accompanying observation.
    ContradictoryOutcome(&'static str),
    /// The deterministic binary payload is malformed or noncanonical.
    InvalidEncoding,
}

impl fmt::Display for ReportPresentationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for ReportPresentationError {}

fn validate_text(field: &'static str, value: &str) -> Result<(), ReportPresentationError> {
    if value.trim().is_empty() {
        return Err(ReportPresentationError::Blank(field));
    }
    if value.contains('\0') {
        return Err(ReportPresentationError::Nul(field));
    }
    Ok(())
}
