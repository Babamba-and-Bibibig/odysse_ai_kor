use std::num::NonZeroU64;

use super::{ProjectReportValidationError, validate_text};

/// Provenance of one report ordering value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SequenceEvidence {
    /// A first-class project-history sequence.
    Observed(NonZeroU64),
    /// A legacy sequence derived from disclosed evidence.
    LegacyDerived {
        /// Positive ordering value derived from the disclosed source.
        value: NonZeroU64,
        /// Human-readable evidence basis used for the derivation.
        basis: String,
    },
    /// No defensible sequence is available.
    Unavailable {
        /// Human-readable reason that ordering evidence is unavailable.
        reason: String,
    },
}

impl SequenceEvidence {
    /// Creates legacy-derived sequence evidence.
    ///
    /// # Errors
    ///
    /// Returns an error when the derivation basis is blank or contains NUL.
    pub fn legacy_derived(
        value: NonZeroU64,
        basis: impl Into<String>,
    ) -> Result<Self, ProjectReportValidationError> {
        let basis = basis.into();
        validate_text("legacy_sequence_basis", &basis)?;
        Ok(Self::LegacyDerived { value, basis })
    }

    /// Creates unavailable sequence evidence.
    ///
    /// # Errors
    ///
    /// Returns an error when the reason is blank or contains NUL.
    pub fn unavailable(reason: impl Into<String>) -> Result<Self, ProjectReportValidationError> {
        let reason = reason.into();
        validate_text("sequence_unavailable_reason", &reason)?;
        Ok(Self::Unavailable { reason })
    }

    /// Returns the positive value when one exists.
    #[must_use]
    pub const fn value(&self) -> Option<NonZeroU64> {
        match self {
            Self::Observed(value) | Self::LegacyDerived { value, .. } => Some(*value),
            Self::Unavailable { .. } => None,
        }
    }

    /// Returns whether this is first-class observed evidence.
    #[must_use]
    pub const fn is_observed(&self) -> bool {
        matches!(self, Self::Observed(_))
    }

    /// Returns whether the sequence is unavailable.
    #[must_use]
    pub const fn is_unavailable(&self) -> bool {
        matches!(self, Self::Unavailable { .. })
    }

    pub(super) fn validate(&self) -> Result<(), ProjectReportValidationError> {
        match self {
            Self::Observed(_) => Ok(()),
            Self::LegacyDerived { basis, .. } => validate_text("legacy_sequence_basis", basis),
            Self::Unavailable { reason } => validate_text("sequence_unavailable_reason", reason),
        }
    }

    pub(super) fn sort_key(&self) -> (u8, u64, &str) {
        match self {
            Self::Observed(value) => (0, value.get(), ""),
            Self::LegacyDerived { value, basis } => (1, value.get(), basis),
            Self::Unavailable { reason } => (2, 0, reason),
        }
    }
}

/// Exact identity of one first-class segment or one legacy canonical range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportInputIdentity {
    /// A project-history segment with an exact durable identity.
    FirstClassSegment {
        /// Durable first-class segment identity.
        segment_id: String,
    },
    /// A legacy range without a fabricated segment identity.
    LegacyRange {
        /// Logical-cycle identity to which the legacy range belongs.
        cycle_id: String,
        /// Exact first canonical order included in the range.
        start_order: NonZeroU64,
        /// Exact last canonical order included in the range.
        end_order: NonZeroU64,
        /// Human-readable source provenance for the range.
        provenance: String,
        /// Human-readable basis used to derive the range.
        basis: String,
    },
}

impl ReportInputIdentity {
    /// Creates a first-class segment identity.
    ///
    /// # Errors
    ///
    /// Returns an error when the segment identity is blank or contains NUL.
    pub fn first_class(
        segment_id: impl Into<String>,
    ) -> Result<Self, ProjectReportValidationError> {
        let segment_id = segment_id.into();
        validate_text("segment_id", &segment_id)?;
        Ok(Self::FirstClassSegment { segment_id })
    }

    /// Creates an exact legacy range and its provenance.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid text or a range whose start follows its end.
    pub fn legacy_range(
        cycle_id: impl Into<String>,
        start_order: NonZeroU64,
        end_order: NonZeroU64,
        provenance: impl Into<String>,
        basis: impl Into<String>,
    ) -> Result<Self, ProjectReportValidationError> {
        let value = Self::LegacyRange {
            cycle_id: cycle_id.into(),
            start_order,
            end_order,
            provenance: provenance.into(),
            basis: basis.into(),
        };
        value.validate()?;
        Ok(value)
    }

    /// Returns the real segment identity only for first-class input.
    #[must_use]
    pub fn segment_id(&self) -> Option<&str> {
        match self {
            Self::FirstClassSegment { segment_id } => Some(segment_id),
            Self::LegacyRange { .. } => None,
        }
    }

    /// Returns whether this input is legacy evidence.
    #[must_use]
    pub const fn is_legacy(&self) -> bool {
        matches!(self, Self::LegacyRange { .. })
    }

    pub(super) fn validate(&self) -> Result<(), ProjectReportValidationError> {
        match self {
            Self::FirstClassSegment { segment_id } => validate_text("segment_id", segment_id),
            Self::LegacyRange { cycle_id, start_order, end_order, provenance, basis } => {
                validate_text("legacy_cycle_id", cycle_id)?;
                validate_text("legacy_provenance", provenance)?;
                validate_text("legacy_derivation_basis", basis)?;
                if start_order > end_order {
                    return Err(ProjectReportValidationError::InvalidHierarchy(
                        "legacy range starts after it ends",
                    ));
                }
                Ok(())
            }
        }
    }

    /// Returns the stable identity key used by Stage 9 developer-presentation entries.
    ///
    /// First-class inputs use `first:<segment-id>`. Legacy inputs retain the exact
    /// `legacy:<cycle-id>:<start>:<end>` range key.
    #[must_use]
    pub fn key(&self) -> String {
        match self {
            Self::FirstClassSegment { segment_id } => format!("first:{segment_id}"),
            Self::LegacyRange { cycle_id, start_order, end_order, .. } => {
                format!("legacy:{cycle_id}:{}:{}", start_order.get(), end_order.get())
            }
        }
    }
}

/// How one report segment begins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SegmentEntrance {
    /// The origin segment of a first-class logical cycle.
    Origin,
    /// A first-class segment continued from its exact immediate predecessor.
    ContinuedFrom {
        /// Durable identity of the immediate predecessor segment.
        segment_id: String,
    },
    /// A legacy range for which no origin or continuation relation is defensible.
    UnsequencedLegacy,
}

impl SegmentEntrance {
    /// Creates a continued-from entrance.
    ///
    /// # Errors
    ///
    /// Returns an error when the predecessor segment identity is blank or contains NUL.
    pub fn continued_from(
        segment_id: impl Into<String>,
    ) -> Result<Self, ProjectReportValidationError> {
        let segment_id = segment_id.into();
        validate_text("continued_from_segment_id", &segment_id)?;
        Ok(Self::ContinuedFrom { segment_id })
    }

    pub(super) fn validate(&self) -> Result<(), ProjectReportValidationError> {
        match self {
            Self::ContinuedFrom { segment_id } => {
                validate_text("continued_from_segment_id", segment_id)
            }
            Self::Origin | Self::UnsequencedLegacy => Ok(()),
        }
    }
}

/// Stage 9-visible state at the end of one report segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SegmentExit {
    /// The segment remains in progress at this snapshot.
    InProgress,
    /// The segment is incomplete without a proved successor.
    Incomplete,
    /// The segment continues in the exact next segment.
    ContinuesTo {
        /// Durable identity of the exact successor segment.
        segment_id: String,
    },
    /// The triggering segment ends at the Stage 9 input cutoff.
    Stage9SnapshotCutoff,
}

impl SegmentExit {
    /// Creates a continues-to exit.
    ///
    /// # Errors
    ///
    /// Returns an error when the successor segment identity is blank or contains NUL.
    pub fn continues_to(
        segment_id: impl Into<String>,
    ) -> Result<Self, ProjectReportValidationError> {
        let segment_id = segment_id.into();
        validate_text("continues_to_segment_id", &segment_id)?;
        Ok(Self::ContinuesTo { segment_id })
    }

    pub(super) fn validate(&self) -> Result<(), ProjectReportValidationError> {
        match self {
            Self::ContinuesTo { segment_id } => {
                validate_text("continues_to_segment_id", segment_id)
            }
            Self::InProgress | Self::Incomplete | Self::Stage9SnapshotCutoff => Ok(()),
        }
    }
}
