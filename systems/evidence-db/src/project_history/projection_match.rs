use ody_domain::project_history::ProjectHistoryProjectionColumnsV1;

use super::projection_snapshot::ProjectionColumns;
use super::stage9_projection_snapshot::stage9_columns_match;

pub(super) fn projection_columns_match(
    actual: &ProjectionColumns,
    expected: &ProjectHistoryProjectionColumnsV1,
) -> bool {
    match (actual, expected) {
        (
            ProjectionColumns::Project(actual_project_id, actual_event_id),
            ProjectHistoryProjectionColumnsV1::Project { project_id, registered_event_id },
        ) => actual_project_id == project_id && actual_event_id == registered_event_id,
        (
            ProjectionColumns::Session(
                actual_project_id,
                actual_session_id,
                actual_sequence,
                actual_event_id,
            ),
            ProjectHistoryProjectionColumnsV1::FormalSession {
                project_id,
                runtime_session_id,
                project_session_sequence,
                first_observed_event_id,
            },
        ) => {
            actual_project_id == project_id
                && actual_session_id == runtime_session_id
                && u64::try_from(*actual_sequence).ok() == Some(*project_session_sequence)
                && actual_event_id == first_observed_event_id
        }
        (
            ProjectionColumns::Cycle(
                actual_project_id,
                actual_cycle_id,
                actual_sequence,
                actual_event_id,
            ),
            ProjectHistoryProjectionColumnsV1::LogicalWorkCycle {
                project_id,
                logical_cycle_id,
                project_cycle_sequence,
                opened_event_id,
            },
        ) => {
            actual_project_id == project_id
                && actual_cycle_id == logical_cycle_id
                && u64::try_from(*actual_sequence).ok() == Some(*project_cycle_sequence)
                && actual_event_id == opened_event_id
        }
        (
            ProjectionColumns::Segment(..),
            ProjectHistoryProjectionColumnsV1::CycleSessionSegment { .. },
        ) => segment_columns_match(actual, expected),
        (
            ProjectionColumns::Anchor(..),
            ProjectHistoryProjectionColumnsV1::CanonicalAnchor { .. },
        ) => anchor_columns_match(actual, expected),
        (
            ProjectionColumns::Stage9Publication(..)
            | ProjectionColumns::Stage9PublicationInput(..),
            ProjectHistoryProjectionColumnsV1::Stage9Publication { .. }
            | ProjectHistoryProjectionColumnsV1::Stage9PublicationInput { .. },
        ) => stage9_columns_match(actual, expected),
        _ => false,
    }
}

fn segment_columns_match(
    actual: &ProjectionColumns,
    expected: &ProjectHistoryProjectionColumnsV1,
) -> bool {
    let (
        ProjectionColumns::Segment(
            actual_project_id,
            actual_segment_id,
            actual_cycle_id,
            actual_session_id,
            actual_session_sequence,
            actual_cycle_sequence,
            actual_predecessor,
            actual_event_id,
        ),
        ProjectHistoryProjectionColumnsV1::CycleSessionSegment {
            project_id,
            segment_id,
            logical_cycle_id,
            runtime_session_id,
            session_work_sequence,
            cycle_segment_sequence,
            continued_from_segment_id,
            opened_event_id,
        },
    ) = (actual, expected)
    else {
        return false;
    };
    actual_project_id == project_id
        && actual_segment_id == segment_id
        && actual_cycle_id == logical_cycle_id
        && actual_session_id == runtime_session_id
        && u64::try_from(*actual_session_sequence).ok() == Some(*session_work_sequence)
        && u64::try_from(*actual_cycle_sequence).ok() == Some(*cycle_segment_sequence)
        && actual_predecessor == continued_from_segment_id
        && actual_event_id == opened_event_id
}

fn anchor_columns_match(
    actual: &ProjectionColumns,
    expected: &ProjectHistoryProjectionColumnsV1,
) -> bool {
    let (
        ProjectionColumns::Anchor(
            actual_project_id,
            actual_cycle_id,
            actual_segment_id,
            actual_role,
            actual_record_id,
            actual_order,
            actual_envelope_hash,
            actual_state_hash,
            actual_prefix_version,
            actual_prefix_digest,
            actual_event_id,
        ),
        ProjectHistoryProjectionColumnsV1::CanonicalAnchor {
            project_id,
            logical_cycle_id,
            segment_id,
            anchor_role,
            canonical_record_id,
            canonical_cycle_order,
            canonical_envelope_hash,
            canonical_after_state_hash,
            canonical_prefix_digest_version,
            canonical_prefix_digest,
            project_event_id,
        },
    ) = (actual, expected)
    else {
        return false;
    };
    actual_project_id == project_id
        && actual_cycle_id == logical_cycle_id
        && actual_segment_id == segment_id
        && u16::try_from(*actual_role).ok() == Some(*anchor_role)
        && actual_record_id == canonical_record_id
        && u64::try_from(*actual_order).ok() == Some(*canonical_cycle_order)
        && actual_envelope_hash.as_slice() == canonical_envelope_hash.as_bytes()
        && actual_state_hash.as_slice() == canonical_after_state_hash.as_bytes()
        && u16::try_from(*actual_prefix_version).ok() == Some(*canonical_prefix_digest_version)
        && actual_prefix_digest.as_slice() == canonical_prefix_digest.as_bytes()
        && actual_event_id == project_event_id
}
