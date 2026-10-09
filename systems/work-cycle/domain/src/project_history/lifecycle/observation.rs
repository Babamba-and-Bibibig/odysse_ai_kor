//! Typed lifecycle inputs that deliberately cause no mutation.

use super::{CanonicalAnchorV1, ProjectHistoryLifecycleError, StageAttemptV1};
use crate::project_history::validate_text;

/// Ordinary provider boundary that does not mutate lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrdinaryLifecycleBoundaryV1 {
    /// An ordinary nonterminal Stop observation.
    OrdinaryStop,
    /// A `PreCompact` observation.
    PreCompact,
    /// A `PostCompact` observation.
    PostCompact,
}

/// An ordinary canonical Stage row that is not a required lifecycle anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrdinaryStageRowObservationV1 {
    logical_cycle_id: String,
    segment_id: String,
    progress: StageAttemptV1,
    anchor: CanonicalAnchorV1,
}

impl OrdinaryStageRowObservationV1 {
    /// Creates a typed ordinary Stage-row observation.
    ///
    /// # Errors
    /// Returns an error for invalid cycle or segment identity text.
    pub fn new(
        logical_cycle_id: impl Into<String>,
        segment_id: impl Into<String>,
        progress: StageAttemptV1,
        anchor: CanonicalAnchorV1,
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        let logical_cycle_id = logical_cycle_id.into();
        let segment_id = segment_id.into();
        validate_text("logical_cycle_id", &logical_cycle_id)?;
        validate_text("segment_id", &segment_id)?;
        Ok(Self { logical_cycle_id, segment_id, progress, anchor })
    }

    /// Returns the logical cycle identity.
    #[must_use]
    pub fn logical_cycle_id(&self) -> &str {
        &self.logical_cycle_id
    }

    /// Returns the segment identity.
    #[must_use]
    pub fn segment_id(&self) -> &str {
        &self.segment_id
    }

    /// Returns the observed stage and attempt.
    #[must_use]
    pub const fn progress(&self) -> StageAttemptV1 {
        self.progress
    }

    /// Returns the ordinary row's canonical anchor.
    #[must_use]
    pub const fn anchor(&self) -> &CanonicalAnchorV1 {
        &self.anchor
    }
}

/// Typed observation guaranteed to produce no lifecycle mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrdinaryLifecycleObservationV1 {
    /// An ordinary provider boundary.
    Boundary(OrdinaryLifecycleBoundaryV1),
    /// An ordinary Stage canonical row.
    StageRow(OrdinaryStageRowObservationV1),
}
