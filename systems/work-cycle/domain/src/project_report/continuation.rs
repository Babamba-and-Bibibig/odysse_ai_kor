use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use super::{
    CycleSegmentReport, FormalSessionReport, ProjectReportValidationError, SegmentEntrance,
    SegmentExit,
};

pub(super) fn validate_first_class_continuations(
    sessions: &[FormalSessionReport],
) -> Result<(), ProjectReportValidationError> {
    let mut cycles: BTreeMap<&str, Vec<&CycleSegmentReport>> = BTreeMap::new();
    for segment in sessions.iter().flat_map(FormalSessionReport::segments) {
        if !segment.input_identity().is_legacy() {
            cycles.entry(segment.logical_cycle_id()).or_default().push(segment);
        }
    }

    let mut project_cycle_sequences = BTreeSet::new();
    for segments in cycles.values_mut() {
        segments.sort_by_key(|segment| {
            segment
                .cycle_segment_sequence()
                .value()
                .expect("first-class segment sequence was validated")
        });
        let project_cycle_sequence = segments[0]
            .project_cycle_sequence()
            .value()
            .expect("first-class project cycle sequence was validated");
        if !project_cycle_sequences.insert(project_cycle_sequence.get()) {
            return Err(ProjectReportValidationError::DuplicateHierarchySequence(
                "project cycle",
                project_cycle_sequence.get(),
            ));
        }
        validate_cycle(segments)?;
    }
    Ok(())
}

fn validate_cycle(segments: &[&CycleSegmentReport]) -> Result<(), ProjectReportValidationError> {
    let expected_project_cycle_sequence = segments[0]
        .project_cycle_sequence()
        .value()
        .expect("first-class project cycle sequence was validated");
    let mut expected_segment_sequence = 1_u64;

    for (index, segment) in segments.iter().enumerate() {
        if segment.project_cycle_sequence().value() != Some(expected_project_cycle_sequence) {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "one logical cycle has conflicting project cycle sequences",
            ));
        }
        if segment.cycle_segment_sequence().value().map(NonZeroU64::get)
            != Some(expected_segment_sequence)
        {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "cycle segment sequences must be contiguous from one",
            ));
        }

        if index == 0 {
            if !matches!(segment.entrance(), SegmentEntrance::Origin) {
                return Err(ProjectReportValidationError::InvalidHierarchy(
                    "cycle segment sequence one must be the origin",
                ));
            }
        } else {
            validate_adjacent_pair(segments[index - 1], segment)?;
        }

        expected_segment_sequence = expected_segment_sequence.checked_add(1).ok_or(
            ProjectReportValidationError::InvalidHierarchy(
                "cycle segment sequence exceeds the supported range",
            ),
        )?;
    }

    if matches!(segments.last().expect("cycle is nonempty").exit(), SegmentExit::ContinuesTo { .. })
    {
        return Err(ProjectReportValidationError::InvalidHierarchy(
            "last visible cycle segment points to an absent successor",
        ));
    }
    Ok(())
}

fn validate_adjacent_pair(
    previous: &CycleSegmentReport,
    current: &CycleSegmentReport,
) -> Result<(), ProjectReportValidationError> {
    let previous_id =
        previous.input_identity().segment_id().expect("first-class segment identity was validated");
    let current_id =
        current.input_identity().segment_id().expect("first-class segment identity was validated");

    let entrance_matches = matches!(
        current.entrance(),
        SegmentEntrance::ContinuedFrom { segment_id } if segment_id == previous_id
    );
    let exit_matches = matches!(
        previous.exit(),
        SegmentExit::ContinuesTo { segment_id } if segment_id == current_id
    );
    if !entrance_matches || !exit_matches {
        return Err(ProjectReportValidationError::InvalidHierarchy(
            "continued segments require reciprocal immediate-predecessor identities",
        ));
    }

    if let (Some(successor_id), Some(successor_attempt), Some(entry_attempt)) = (
        previous.segment_result().successor().segment_id(),
        previous.segment_result().successor().attempt(),
        current.segment_result().entry().attempt(),
    ) && (successor_id != current_id || successor_attempt != entry_attempt)
    {
        return Err(ProjectReportValidationError::InvalidHierarchy(
            "continued segment result requires reciprocal destination identity and attempt",
        ));
    }

    if previous.cutoff().cycle_order() >= current.entry_anchor().cycle_order() {
        return Err(ProjectReportValidationError::InvalidHierarchy(
            "continued segment publication ranges must be canonically ordered and nonoverlapping",
        ));
    }
    Ok(())
}
