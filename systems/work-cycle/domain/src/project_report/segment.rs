use std::num::NonZeroU64;

use crate::canonical_cycle::CanonicalStage;
use crate::project_history::CanonicalAnchorV1;

use super::{
    DeveloperOverview, EvidenceDisclosure, ProjectReportValidationError, ReportEvidenceReference,
    ReportInputIdentity, SegmentEntrance, SegmentExit, SequenceEvidence, StageTimelineV2,
    validate_text,
};

/// One exact canonical stage attempt retained by the segment-result projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SegmentStageAttemptV1 {
    stage: CanonicalStage,
    attempt_sequence: NonZeroU64,
}

impl SegmentStageAttemptV1 {
    /// Creates one already-validated positive stage attempt.
    #[must_use]
    pub const fn new(stage: CanonicalStage, attempt_sequence: NonZeroU64) -> Self {
        Self { stage, attempt_sequence }
    }

    /// Returns the canonical stage.
    #[must_use]
    pub const fn stage(&self) -> CanonicalStage {
        self.stage
    }

    /// Returns the cycle-local attempt sequence.
    #[must_use]
    pub const fn attempt_sequence(&self) -> NonZeroU64 {
        self.attempt_sequence
    }
}

/// Exact reason that one first-class segment began at its entry anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SegmentEntryOriginV1 {
    /// A positive judgment advanced to the next stage.
    NormalAdvance,
    /// This is the first segment of a newly admitted cycle.
    FreshStart,
    /// Cross-session recovery retained or retried the current stage.
    Restarted,
    /// A typed correction judgment routed back to its designated earlier stage.
    Correction,
    /// An exact user wait resumed at its recorded destination stage.
    ResumedWait,
}

/// Entry attempt and origin, or a truthful reason that exact entry evidence is unavailable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SegmentEntryResultV1 {
    /// Exact first-class entry evidence.
    Available {
        /// Stage attempt active at the entry boundary.
        attempt: SegmentStageAttemptV1,
        /// Exact transition class that produced the entry.
        origin: SegmentEntryOriginV1,
    },
    /// Entry evidence cannot be projected without invention.
    Unavailable {
        /// Human-readable fail-closed reason.
        reason: String,
    },
}

impl SegmentEntryResultV1 {
    /// Creates exact entry evidence.
    #[must_use]
    pub const fn available(
        attempt: SegmentStageAttemptV1,
        origin: SegmentEntryOriginV1,
    ) -> Self {
        Self::Available { attempt, origin }
    }

    /// Creates a truthful unavailable entry.
    ///
    /// # Errors
    /// Returns an error when the reason is blank or contains NUL.
    pub fn unavailable(reason: impl Into<String>) -> Result<Self, ProjectReportValidationError> {
        let reason = reason.into();
        validate_text("segment_entry_unavailable_reason", &reason)?;
        Ok(Self::Unavailable { reason })
    }

    /// Returns the exact entry attempt when available.
    #[must_use]
    pub const fn attempt(&self) -> Option<&SegmentStageAttemptV1> {
        match self {
            Self::Available { attempt, .. } => Some(attempt),
            Self::Unavailable { .. } => None,
        }
    }

    /// Returns the exact entry origin when available.
    #[must_use]
    pub const fn origin(&self) -> Option<SegmentEntryOriginV1> {
        match self {
            Self::Available { origin, .. } => Some(*origin),
            Self::Unavailable { .. } => None,
        }
    }

    /// Returns the fail-closed reason only when unavailable.
    #[must_use]
    pub fn unavailable_reason(&self) -> Option<&str> {
        match self {
            Self::Available { .. } => None,
            Self::Unavailable { reason } => Some(reason),
        }
    }
}

/// One locally completed stage attempt and its exact accepted judgment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedStageAttemptV1 {
    attempt: SegmentStageAttemptV1,
    accepted_judgment: ReportEvidenceReference,
}

impl CompletedStageAttemptV1 {
    /// Creates one exact local completion.
    #[must_use]
    pub fn new(
        attempt: SegmentStageAttemptV1,
        accepted_judgment: ReportEvidenceReference,
    ) -> Self {
        Self { attempt, accepted_judgment }
    }

    /// Returns the completed stage attempt.
    #[must_use]
    pub const fn attempt(&self) -> &SegmentStageAttemptV1 {
        &self.attempt
    }

    /// Returns the accepted judgment that completed this attempt.
    #[must_use]
    pub const fn accepted_judgment(&self) -> &ReportEvidenceReference {
        &self.accepted_judgment
    }
}

/// Actual local completions, or a truthful reason the complete list is unavailable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SegmentCompletedResultV1 {
    /// Exact accepted completions in canonical record order.
    Available(Vec<CompletedStageAttemptV1>),
    /// The complete local result cannot be projected without invention.
    Unavailable {
        /// Human-readable fail-closed reason.
        reason: String,
    },
}

impl SegmentCompletedResultV1 {
    /// Creates a canonically ordered local completion list.
    ///
    /// # Errors
    /// Returns an error when accepted judgment references are not strictly ordered.
    pub fn available(
        completed: Vec<CompletedStageAttemptV1>,
    ) -> Result<Self, ProjectReportValidationError> {
        if completed.windows(2).any(|pair| {
            pair[0].accepted_judgment().record_order()
                >= pair[1].accepted_judgment().record_order()
        }) {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "segment completions must preserve strict canonical judgment order",
            ));
        }
        Ok(Self::Available(completed))
    }

    /// Creates a truthful unavailable completion list.
    ///
    /// # Errors
    /// Returns an error when the reason is blank or contains NUL.
    pub fn unavailable(reason: impl Into<String>) -> Result<Self, ProjectReportValidationError> {
        let reason = reason.into();
        validate_text("segment_completed_unavailable_reason", &reason)?;
        Ok(Self::Unavailable { reason })
    }

    /// Returns exact completions when available.
    #[must_use]
    pub fn completed(&self) -> Option<&[CompletedStageAttemptV1]> {
        match self {
            Self::Available(completed) => Some(completed),
            Self::Unavailable { .. } => None,
        }
    }

    /// Returns the fail-closed reason only when unavailable.
    #[must_use]
    pub fn unavailable_reason(&self) -> Option<&str> {
        match self {
            Self::Available(_) => None,
            Self::Unavailable { reason } => Some(reason),
        }
    }
}

/// Factual state at one segment's exact canonical cutoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SegmentBoundaryKindV1 {
    /// Canonical work remains active.
    InProgress,
    /// The exact source attempt is waiting for user input.
    Waiting,
    /// The cycle entered an interruption boundary.
    Interrupted,
    /// The unapproved Stage 3 plan was closed after an actual user correction.
    EarlyTermination,
    /// The cutoff retains an exact failed judgment.
    Failed,
    /// The cutoff remains fail-closed at a blocked judgment.
    Blocked,
    /// Stage 8 has both a passing matrix and its accepted report judgment.
    Stage8Succeeded,
}

/// Exact cutoff boundary, or a truthful reason it is unavailable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SegmentBoundaryResultV1 {
    /// Exact boundary evidence.
    Available {
        /// Factual cutoff class.
        kind: SegmentBoundaryKindV1,
        /// Stage attempt retained by the boundary.
        attempt: SegmentStageAttemptV1,
        /// Exact factual reason or judgment rationale.
        reason: String,
        /// Canonical record supporting the boundary.
        source_reference: ReportEvidenceReference,
    },
    /// Boundary evidence cannot be projected without invention.
    Unavailable {
        /// Human-readable fail-closed reason.
        reason: String,
    },
}

impl SegmentBoundaryResultV1 {
    /// Creates an exact boundary.
    ///
    /// # Errors
    /// Returns an error when the reason is blank or contains NUL.
    pub fn available(
        kind: SegmentBoundaryKindV1,
        attempt: SegmentStageAttemptV1,
        reason: impl Into<String>,
        source_reference: ReportEvidenceReference,
    ) -> Result<Self, ProjectReportValidationError> {
        let reason = reason.into();
        validate_text("segment_boundary_reason", &reason)?;
        Ok(Self::Available { kind, attempt, reason, source_reference })
    }

    /// Creates a truthful unavailable boundary.
    ///
    /// # Errors
    /// Returns an error when the reason is blank or contains NUL.
    pub fn unavailable(reason: impl Into<String>) -> Result<Self, ProjectReportValidationError> {
        let reason = reason.into();
        validate_text("segment_boundary_unavailable_reason", &reason)?;
        Ok(Self::Unavailable { reason })
    }

    /// Returns the exact boundary kind when available.
    #[must_use]
    pub const fn kind(&self) -> Option<SegmentBoundaryKindV1> {
        match self {
            Self::Available { kind, .. } => Some(*kind),
            Self::Unavailable { .. } => None,
        }
    }

    /// Returns the exact boundary attempt when available.
    #[must_use]
    pub const fn attempt(&self) -> Option<&SegmentStageAttemptV1> {
        match self {
            Self::Available { attempt, .. } => Some(attempt),
            Self::Unavailable { .. } => None,
        }
    }

    /// Returns the factual reason when available.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Available { reason, .. } => Some(reason),
            Self::Unavailable { .. } => None,
        }
    }

    /// Returns the exact source reference when available.
    #[must_use]
    pub const fn source_reference(&self) -> Option<&ReportEvidenceReference> {
        match self {
            Self::Available { source_reference, .. } => Some(source_reference),
            Self::Unavailable { .. } => None,
        }
    }

    /// Returns the fail-closed reason only when unavailable.
    #[must_use]
    pub fn unavailable_reason(&self) -> Option<&str> {
        match self {
            Self::Available { .. } => None,
            Self::Unavailable { reason } => Some(reason),
        }
    }
}

/// Exact transition from one source segment to its immediate successor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SegmentSuccessorKindV1 {
    /// The destination allocates the next attempt of the same stage.
    SameStageRestart,
    /// The destination enters the next normal stage.
    NextStage,
    /// A typed correction judgment routes back to its designated earlier stage.
    CorrectionRoute,
    /// The destination continues the same stage attempt in a new segment.
    SameAttemptContinuation,
}

/// Exact successor edge, or a truthful reason no edge can be claimed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SegmentSuccessorResultV1 {
    /// Exact immediate successor evidence.
    Available {
        /// Durable destination segment identity.
        segment_id: String,
        /// Destination attempt derived from destination-prefix replay.
        attempt: SegmentStageAttemptV1,
        /// Exact transition class.
        kind: SegmentSuccessorKindV1,
    },
    /// No exact successor can be projected.
    Unavailable {
        /// Human-readable fail-closed reason.
        reason: String,
    },
}

impl SegmentSuccessorResultV1 {
    /// Creates one exact successor edge.
    ///
    /// # Errors
    /// Returns an error for a blank or NUL-containing segment identity.
    pub fn available(
        segment_id: impl Into<String>,
        attempt: SegmentStageAttemptV1,
        kind: SegmentSuccessorKindV1,
    ) -> Result<Self, ProjectReportValidationError> {
        let segment_id = segment_id.into();
        validate_text("segment_successor_id", &segment_id)?;
        Ok(Self::Available { segment_id, attempt, kind })
    }

    /// Creates a truthful unavailable successor.
    ///
    /// # Errors
    /// Returns an error when the reason is blank or contains NUL.
    pub fn unavailable(reason: impl Into<String>) -> Result<Self, ProjectReportValidationError> {
        let reason = reason.into();
        validate_text("segment_successor_unavailable_reason", &reason)?;
        Ok(Self::Unavailable { reason })
    }

    /// Returns the durable successor identity when available.
    #[must_use]
    pub fn segment_id(&self) -> Option<&str> {
        match self {
            Self::Available { segment_id, .. } => Some(segment_id),
            Self::Unavailable { .. } => None,
        }
    }

    /// Returns the exact destination attempt when available.
    #[must_use]
    pub const fn attempt(&self) -> Option<&SegmentStageAttemptV1> {
        match self {
            Self::Available { attempt, .. } => Some(attempt),
            Self::Unavailable { .. } => None,
        }
    }

    /// Returns the exact successor kind when available.
    #[must_use]
    pub const fn kind(&self) -> Option<SegmentSuccessorKindV1> {
        match self {
            Self::Available { kind, .. } => Some(*kind),
            Self::Unavailable { .. } => None,
        }
    }

    /// Returns the fail-closed reason only when unavailable.
    #[must_use]
    pub fn unavailable_reason(&self) -> Option<&str> {
        match self {
            Self::Available { .. } => None,
            Self::Unavailable { reason } => Some(reason),
        }
    }
}

/// Immutable cutoff-local result for one first-class segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentResultV1 {
    entry: SegmentEntryResultV1,
    completed: SegmentCompletedResultV1,
    boundary: SegmentBoundaryResultV1,
    successor: SegmentSuccessorResultV1,
}

impl SegmentResultV1 {
    /// Stable nested manifest identifier.
    pub const FORMAT_IDENTIFIER: &'static str = "xavi.segment-result.v1";

    /// Creates one immutable segment result from independently fail-closed fields.
    #[must_use]
    pub fn new(
        entry: SegmentEntryResultV1,
        completed: SegmentCompletedResultV1,
        boundary: SegmentBoundaryResultV1,
        successor: SegmentSuccessorResultV1,
    ) -> Self {
        Self { entry, completed, boundary, successor }
    }

    /// Creates a result whose complete evidence contract is unavailable.
    ///
    /// # Errors
    /// Returns an error when the reason is blank or contains NUL.
    pub fn unavailable(reason: impl Into<String>) -> Result<Self, ProjectReportValidationError> {
        let reason = reason.into();
        validate_text("segment_result_unavailable_reason", &reason)?;
        Ok(Self::new(
            SegmentEntryResultV1::unavailable(reason.clone())?,
            SegmentCompletedResultV1::unavailable(reason.clone())?,
            SegmentBoundaryResultV1::unavailable(reason.clone())?,
            SegmentSuccessorResultV1::unavailable(reason)?,
        ))
    }

    /// Returns entry attempt and origin availability.
    #[must_use]
    pub const fn entry(&self) -> &SegmentEntryResultV1 {
        &self.entry
    }

    /// Returns actual local completion availability.
    #[must_use]
    pub const fn completed(&self) -> &SegmentCompletedResultV1 {
        &self.completed
    }

    /// Returns exact cutoff-boundary availability.
    #[must_use]
    pub const fn boundary(&self) -> &SegmentBoundaryResultV1 {
        &self.boundary
    }

    /// Returns exact successor-edge availability.
    #[must_use]
    pub const fn successor(&self) -> &SegmentSuccessorResultV1 {
        &self.successor
    }

    pub(super) fn is_fully_unavailable(&self) -> bool {
        matches!(&self.entry, SegmentEntryResultV1::Unavailable { .. })
            && matches!(&self.completed, SegmentCompletedResultV1::Unavailable { .. })
            && matches!(&self.boundary, SegmentBoundaryResultV1::Unavailable { .. })
            && matches!(&self.successor, SegmentSuccessorResultV1::Unavailable { .. })
    }
}

/// One Stage 9-visible cycle segment in a formal session or legacy group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CycleSegmentReport {
    logical_cycle_id: String,
    project_cycle_sequence: SequenceEvidence,
    input_identity: ReportInputIdentity,
    session_work_sequence: SequenceEvidence,
    cycle_segment_sequence: SequenceEvidence,
    entrance: SegmentEntrance,
    exit: SegmentExit,
    entry_anchor: CanonicalAnchorV1,
    cutoff: CanonicalAnchorV1,
    segment_result: SegmentResultV1,
    overview: DeveloperOverview,
    stages: Vec<StageTimelineV2>,
    disclosures: Vec<EvidenceDisclosure>,
}

impl CycleSegmentReport {
    /// Creates and validates one deterministic segment report.
    ///
    /// # Errors
    ///
    /// Returns an error when identity, sequence, entrance, anchor, or stage invariants fail.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        logical_cycle_id: impl Into<String>,
        project_cycle_sequence: SequenceEvidence,
        input_identity: ReportInputIdentity,
        session_work_sequence: SequenceEvidence,
        cycle_segment_sequence: SequenceEvidence,
        entrance: SegmentEntrance,
        exit: SegmentExit,
        entry_anchor: CanonicalAnchorV1,
        cutoff: CanonicalAnchorV1,
        overview: DeveloperOverview,
        stages: Vec<StageTimelineV2>,
        disclosures: Vec<EvidenceDisclosure>,
    ) -> Result<Self, ProjectReportValidationError> {
        let unavailable_reason = if input_identity.is_legacy() {
            "legacy range has no exact first-class segment result"
        } else {
            "segment result was not projected by this compatibility constructor"
        };
        Self::new_with_segment_result(
            logical_cycle_id,
            project_cycle_sequence,
            input_identity,
            session_work_sequence,
            cycle_segment_sequence,
            entrance,
            exit,
            entry_anchor,
            cutoff,
            SegmentResultV1::unavailable(unavailable_reason)?,
            overview,
            stages,
            disclosures,
        )
    }

    /// Creates and validates one deterministic segment report with its additive result projection.
    ///
    /// # Errors
    /// Returns an error when identity, sequence, continuation, anchor, or stage invariants fail.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_segment_result(
        logical_cycle_id: impl Into<String>,
        project_cycle_sequence: SequenceEvidence,
        input_identity: ReportInputIdentity,
        session_work_sequence: SequenceEvidence,
        cycle_segment_sequence: SequenceEvidence,
        entrance: SegmentEntrance,
        exit: SegmentExit,
        entry_anchor: CanonicalAnchorV1,
        cutoff: CanonicalAnchorV1,
        segment_result: SegmentResultV1,
        overview: DeveloperOverview,
        mut stages: Vec<StageTimelineV2>,
        disclosures: Vec<EvidenceDisclosure>,
    ) -> Result<Self, ProjectReportValidationError> {
        let logical_cycle_id = logical_cycle_id.into();
        validate_text("logical_cycle_id", &logical_cycle_id)?;
        input_identity.validate()?;
        for sequence in [&project_cycle_sequence, &session_work_sequence, &cycle_segment_sequence] {
            sequence.validate()?;
        }
        entrance.validate()?;
        exit.validate()?;

        let first_class = !input_identity.is_legacy();
        let sequences = [&project_cycle_sequence, &session_work_sequence, &cycle_segment_sequence];
        let all_observed = sequences.into_iter().all(SequenceEvidence::is_observed);
        let any_observed = sequences.into_iter().any(SequenceEvidence::is_observed);
        if (first_class && !all_observed) || (!first_class && any_observed) {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "first-class segments require observed sequences and legacy ranges forbid them",
            ));
        }
        if entry_anchor.cycle_order() > cutoff.cycle_order() {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "segment entry anchor follows its cutoff",
            ));
        }

        if let ReportInputIdentity::LegacyRange { cycle_id, start_order, end_order, .. } =
            &input_identity
        {
            if cycle_id != &logical_cycle_id
                || entry_anchor.cycle_order() != start_order.get()
                || cutoff.cycle_order() != end_order.get()
            {
                return Err(ProjectReportValidationError::InvalidHierarchy(
                    "legacy identity and anchors must match its exact canonical range",
                ));
            }
            if !matches!(&entrance, SegmentEntrance::UnsequencedLegacy) {
                return Err(ProjectReportValidationError::InvalidHierarchy(
                    "legacy ranges require an unsequenced entrance",
                ));
            }
            if matches!(&exit, SegmentExit::ContinuesTo { .. }) {
                return Err(ProjectReportValidationError::InvalidHierarchy(
                    "legacy ranges cannot claim a first-class successor",
                ));
            }
            if !segment_result.is_fully_unavailable() {
                return Err(ProjectReportValidationError::InvalidHierarchy(
                    "legacy ranges require an unavailable segment result",
                ));
            }
        }

        if first_class {
            if matches!(&entrance, SegmentEntrance::UnsequencedLegacy) {
                return Err(ProjectReportValidationError::InvalidHierarchy(
                    "first-class segments cannot use an unsequenced legacy entrance",
                ));
            }
            let Some(segment_sequence) = cycle_segment_sequence.value() else {
                return Err(ProjectReportValidationError::InvalidHierarchy(
                    "first-class segment sequence is unavailable",
                ));
            };
            let entrance_matches = matches!(
                (&entrance, segment_sequence.get()),
                (SegmentEntrance::Origin, 1) | (SegmentEntrance::ContinuedFrom { .. }, 2..)
            );
            if !entrance_matches {
                return Err(ProjectReportValidationError::InvalidHierarchy(
                    "first-class entrance differs from cycle-segment sequence",
                ));
            }
            let entry_origin_matches = match (&entrance, segment_result.entry().origin()) {
                (SegmentEntrance::Origin, Some(SegmentEntryOriginV1::FreshStart)) | (_, None) => {
                    true
                }
                (SegmentEntrance::ContinuedFrom { .. }, Some(origin)) => {
                    origin != SegmentEntryOriginV1::FreshStart
                }
                _ => false,
            };
            if !entry_origin_matches {
                return Err(ProjectReportValidationError::InvalidHierarchy(
                    "segment entry origin differs from its first-class entrance",
                ));
            }
            match (&exit, segment_result.successor().segment_id()) {
                (SegmentExit::ContinuesTo { segment_id }, Some(result_id))
                    if segment_id == result_id => {}
                (SegmentExit::ContinuesTo { .. }, None) => {}
                (
                    SegmentExit::InProgress
                    | SegmentExit::Incomplete
                    | SegmentExit::Stage9SnapshotCutoff,
                    None,
                ) => {}
                _ => {
                    return Err(ProjectReportValidationError::InvalidHierarchy(
                        "segment successor result differs from its first-class exit",
                    ));
                }
            }
        }

        stages.sort_by_key(|timeline| timeline.stage().code());
        if let Some(pair) = stages.windows(2).find(|pair| pair[0].stage() == pair[1].stage()) {
            return Err(ProjectReportValidationError::DuplicateStage(pair[0].stage().code()));
        }
        Ok(Self {
            logical_cycle_id,
            project_cycle_sequence,
            input_identity,
            session_work_sequence,
            cycle_segment_sequence,
            entrance,
            exit,
            entry_anchor,
            cutoff,
            segment_result,
            overview,
            stages,
            disclosures,
        })
    }

    /// Returns the logical-cycle identity.
    #[must_use]
    pub fn logical_cycle_id(&self) -> &str {
        &self.logical_cycle_id
    }

    /// Returns project-local cycle sequence evidence.
    #[must_use]
    pub const fn project_cycle_sequence(&self) -> &SequenceEvidence {
        &self.project_cycle_sequence
    }

    /// Returns the exact-one input identity.
    #[must_use]
    pub const fn input_identity(&self) -> &ReportInputIdentity {
        &self.input_identity
    }

    /// Returns session-local work sequence evidence.
    #[must_use]
    pub const fn session_work_sequence(&self) -> &SequenceEvidence {
        &self.session_work_sequence
    }

    /// Returns cycle-local segment sequence evidence.
    #[must_use]
    pub const fn cycle_segment_sequence(&self) -> &SequenceEvidence {
        &self.cycle_segment_sequence
    }

    /// Returns how the segment entered.
    #[must_use]
    pub const fn entrance(&self) -> &SegmentEntrance {
        &self.entrance
    }

    /// Returns the Stage 9-visible segment exit.
    #[must_use]
    pub const fn exit(&self) -> &SegmentExit {
        &self.exit
    }

    /// Returns the exact canonical segment-entry anchor.
    #[must_use]
    pub const fn entry_anchor(&self) -> &CanonicalAnchorV1 {
        &self.entry_anchor
    }

    /// Returns the segment's exact canonical cutoff.
    #[must_use]
    pub const fn cutoff(&self) -> &CanonicalAnchorV1 {
        &self.cutoff
    }

    /// Returns the additive cutoff-local segment result.
    #[must_use]
    pub const fn segment_result(&self) -> &SegmentResultV1 {
        &self.segment_result
    }

    /// Returns the human-first overview.
    #[must_use]
    pub const fn overview(&self) -> &DeveloperOverview {
        &self.overview
    }

    /// Returns Stage 1 through Stage 9 timelines.
    #[must_use]
    pub fn stages(&self) -> &[StageTimelineV2] {
        &self.stages
    }

    /// Returns visible disclosures.
    #[must_use]
    pub fn disclosures(&self) -> &[EvidenceDisclosure] {
        &self.disclosures
    }
}
