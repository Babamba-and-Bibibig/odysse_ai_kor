use std::collections::BTreeSet;

use super::{CycleSegmentReport, ProjectReportValidationError, SequenceEvidence, validate_text};

/// One formal runtime session and its ordered cycle segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormalSessionReport {
    session_id: String,
    project_sequence: SequenceEvidence,
    segments: Vec<CycleSegmentReport>,
}

impl FormalSessionReport {
    /// Creates a nonempty deterministically ordered session report.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid identity, sequence, provenance, or duplicate segments.
    pub fn new(
        session_id: impl Into<String>,
        project_sequence: SequenceEvidence,
        mut segments: Vec<CycleSegmentReport>,
    ) -> Result<Self, ProjectReportValidationError> {
        let session_id = session_id.into();
        validate_text("session_id", &session_id)?;
        project_sequence.validate()?;
        if project_sequence.is_unavailable() || segments.is_empty() {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "정식 세션에는 순번과 하나 이상의 구간이 필요합니다",
            ));
        }
        segments.sort_by(|left, right| {
            left.session_work_sequence()
                .sort_key()
                .cmp(&right.session_work_sequence().sort_key())
                .then_with(|| left.input_identity().key().cmp(&right.input_identity().key()))
        });
        let mut identities = BTreeSet::new();
        let mut sequences = BTreeSet::new();
        let mut has_first_class = false;
        for segment in &segments {
            let identity = segment.input_identity().key();
            if !identities.insert(identity.clone()) {
                return Err(ProjectReportValidationError::DuplicateHierarchyIdentity(
                    "segment", identity,
                ));
            }
            if let Some(sequence) = segment.session_work_sequence().value()
                && !sequences.insert(sequence.get())
            {
                return Err(ProjectReportValidationError::DuplicateHierarchySequence(
                    "세션 작업",
                    sequence.get(),
                ));
            }
            let legacy = segment.input_identity().is_legacy();
            has_first_class |= !legacy;
            if !project_sequence.is_observed() && !legacy {
                return Err(ProjectReportValidationError::InvalidHierarchy(
                    "세션과 구간 순번 근거가 다릅니다",
                ));
            }
            if legacy
                && [
                    segment.project_cycle_sequence(),
                    segment.session_work_sequence(),
                    segment.cycle_segment_sequence(),
                ]
                .into_iter()
                .any(SequenceEvidence::is_unavailable)
            {
                return Err(ProjectReportValidationError::InvalidHierarchy(
                    "정식 세션에는 순번 있는 기존 형식 범위가 필요합니다",
                ));
            }
        }
        if project_sequence.is_observed() && !has_first_class {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "관측된 세션에는 정식 구간이 하나 이상 필요합니다",
            ));
        }
        Ok(Self { session_id, project_sequence, segments })
    }

    /// Returns the runtime session identity.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Returns project-local session sequence evidence.
    #[must_use]
    pub const fn project_sequence(&self) -> &SequenceEvidence {
        &self.project_sequence
    }

    /// Returns ordered session segments.
    #[must_use]
    pub fn segments(&self) -> &[CycleSegmentReport] {
        &self.segments
    }
}

/// Legacy ranges whose session ordering is unavailable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyReportGroup {
    label: String,
    segments: Vec<CycleSegmentReport>,
}

impl LegacyReportGroup {
    /// Creates a separate unsequenced legacy group.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid labels, non-legacy input, known sequences, or duplicates.
    pub fn new(
        label: impl Into<String>,
        mut segments: Vec<CycleSegmentReport>,
    ) -> Result<Self, ProjectReportValidationError> {
        let label = label.into();
        validate_text("legacy_group_label", &label)?;
        if segments.is_empty()
            || segments.iter().any(|segment| {
                !segment.input_identity().is_legacy()
                    || !segment.project_cycle_sequence().is_unavailable()
                    || !segment.session_work_sequence().is_unavailable()
                    || !segment.cycle_segment_sequence().is_unavailable()
            })
        {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "기존 형식 묶음에는 완전히 순번 없는 기존 형식 범위만 필요합니다",
            ));
        }
        segments.sort_by_key(|segment| segment.input_identity().key());
        let mut identities = BTreeSet::new();
        for segment in &segments {
            let identity = segment.input_identity().key();
            if !identities.insert(identity.clone()) {
                return Err(ProjectReportValidationError::DuplicateHierarchyIdentity(
                    "기존 형식 범위",
                    identity,
                ));
            }
        }
        Ok(Self { label, segments })
    }

    /// Returns the disclosed group label.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Returns deterministic unsequenced legacy ranges.
    #[must_use]
    pub fn segments(&self) -> &[CycleSegmentReport] {
        &self.segments
    }
}
