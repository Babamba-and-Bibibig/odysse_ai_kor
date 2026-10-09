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
                .expect("정식 구간 순번을 검증했습니다")
        });
        let project_cycle_sequence = segments[0]
            .project_cycle_sequence()
            .value()
            .expect("정식 프로젝트 싸이클 순번을 검증했습니다");
        if !project_cycle_sequences.insert(project_cycle_sequence.get()) {
            return Err(ProjectReportValidationError::DuplicateHierarchySequence(
                "프로젝트 싸이클",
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
        .expect("정식 프로젝트 싸이클 순번을 검증했습니다");
    let mut expected_segment_sequence = 1_u64;

    for (index, segment) in segments.iter().enumerate() {
        if segment.project_cycle_sequence().value() != Some(expected_project_cycle_sequence) {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "하나의 논리 싸이클에 충돌하는 프로젝트 싸이클 순번이 있습니다",
            ));
        }
        if segment.cycle_segment_sequence().value().map(NonZeroU64::get)
            != Some(expected_segment_sequence)
        {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "싸이클 구간 순번은 1부터 연속이어야 합니다",
            ));
        }

        if index == 0 {
            if !matches!(segment.entrance(), SegmentEntrance::Origin) {
                return Err(ProjectReportValidationError::InvalidHierarchy(
                    "싸이클 구간 순번 1은 최초 구간이어야 합니다",
                ));
            }
        } else {
            validate_adjacent_pair(segments[index - 1], segment)?;
        }

        expected_segment_sequence = expected_segment_sequence.checked_add(1).ok_or(
            ProjectReportValidationError::InvalidHierarchy(
                "싸이클 구간 순번이 지원 범위를 초과합니다",
            ),
        )?;
    }

    if matches!(segments.last().expect("싸이클이 비어 있지 않습니다").exit(), SegmentExit::ContinuesTo { .. })
    {
        return Err(ProjectReportValidationError::InvalidHierarchy(
            "마지막 표시 싸이클 구간이 없는 후속 구간을 가리킵니다",
        ));
    }
    Ok(())
}

fn validate_adjacent_pair(
    previous: &CycleSegmentReport,
    current: &CycleSegmentReport,
) -> Result<(), ProjectReportValidationError> {
    let previous_id =
        previous.input_identity().segment_id().expect("정식 구간 식별 정보를 검증했습니다");
    let current_id =
        current.input_identity().segment_id().expect("정식 구간 식별 정보를 검증했습니다");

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
            "이어진 구간에는 서로 대응하는 바로 이전 구간 식별 정보가 필요합니다",
        ));
    }

    if let (Some(successor_id), Some(successor_attempt), Some(entry_attempt)) = (
        previous.segment_result().successor().segment_id(),
        previous.segment_result().successor().attempt(),
        current.segment_result().entry().attempt(),
    ) && (successor_id != current_id || successor_attempt != entry_attempt)
    {
        return Err(ProjectReportValidationError::InvalidHierarchy(
            "이어진 구간 결과에는 서로 대응하는 대상 식별 정보와 시도가 필요합니다",
        ));
    }

    if previous.cutoff().cycle_order() >= current.entry_anchor().cycle_order() {
        return Err(ProjectReportValidationError::InvalidHierarchy(
            "이어진 구간 게시 범위는 정식 순서이며 겹치지 않아야 합니다",
        ));
    }
    Ok(())
}
