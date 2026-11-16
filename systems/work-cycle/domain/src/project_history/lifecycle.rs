//! Pure post-admission project-history lifecycle contracts.

mod anchor;
mod event;
mod independent_termination;
mod observation;
mod publication_artifact;
mod publication_database;
mod publication_identity;
mod publication_input;
mod publication_stage;
mod publication_validation;
mod records;
mod snapshot;
mod state;

pub use anchor::{CanonicalAnchorV1, LifecycleStageV1, StageAttemptV1};
pub use event::{LifecycleEventKindV1, LifecycleEventV1};
pub use independent_termination::IndependentTerminationV1;
pub use observation::{
    OrdinaryLifecycleBoundaryV1, OrdinaryLifecycleObservationV1, OrdinaryStageRowObservationV1,
};
pub use publication_artifact::Stage9ArtifactSetV1;
pub use publication_database::{
    CANONICAL_EVIDENCE_APPLICATION_ID_V1, CANONICAL_EVIDENCE_USER_VERSION_V1,
    CanonicalDatabaseIdentityV1,
};
pub use publication_identity::STAGE9_RENDERER_FORMAT_VERSION_V2;
pub use publication_input::{Stage9PublicationInputIdentityV1, Stage9PublicationInputV1};
pub use publication_stage::ReportableStageV1;
pub use records::{
    ContinuationDetectionModeV1, CycleContinuationProjectionV1, SegmentPauseV1, TerminalBoundV1,
    TerminalPreparationBasisV1, TerminalPreparedV1,
};
pub use snapshot::Stage9SnapshotV1;
pub use state::{
    LifecycleApplyV1, LifecycleDispositionV1, LifecyclePhaseV1, ProjectHistoryLifecycleV1,
};

use super::ProjectHistoryError;
use std::fmt;

pub(super) const VERSION: u16 = 1;

/// Failure to construct, decode, replay, or reduce a lifecycle value.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProjectHistoryLifecycleError {
    /// The supplied origin was not an exact validated three-event admission.
    InvalidFirstAdmission,
    /// Bytes were malformed or not the exact canonical encoding.
    InvalidEncoding,
    /// The event was not the exact next legal transition.
    IllegalTransition,
    /// A prepared Stage 9 input names a cutoff that contradicts immutable continuation evidence.
    PublicationCutoffMismatch {
        /// Segment whose prepared and durable cutoffs disagree.
        segment_id: String,
        /// Cutoff supplied by the prepared report input.
        supplied: Box<CanonicalAnchorV1>,
        /// Cutoff fixed by the durable continuation mode.
        durable: Box<CanonicalAnchorV1>,
    },
    /// A stored event identity was replayed with different bytes.
    ConflictingReplay,
    /// A shared project-history value was invalid.
    Base(ProjectHistoryError),
}

impl From<ProjectHistoryError> for ProjectHistoryLifecycleError {
    fn from(value: ProjectHistoryError) -> Self {
        if value == ProjectHistoryError::InvalidEncoding {
            Self::InvalidEncoding
        } else {
            Self::Base(value)
        }
    }
}

impl fmt::Display for ProjectHistoryLifecycleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "project-history lifecycle error: {self:?}")
    }
}

impl std::error::Error for ProjectHistoryLifecycleError {}
