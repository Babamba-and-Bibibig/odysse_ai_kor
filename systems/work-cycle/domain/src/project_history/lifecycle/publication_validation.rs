//! Cross-input validation against the frozen project-history hierarchy.

use super::{CanonicalAnchorV1, ProjectHistoryLifecycleError, Stage9PublicationInputV1};
use crate::project_history::{ProjectHistoryStateV1, SegmentEntryAnchorStateV1};

pub(super) fn validate_live_publication_inputs(
    history: &ProjectHistoryStateV1,
    triggering_cycle_id: &str,
    inputs: &[Stage9PublicationInputV1],
) -> Result<(), ProjectHistoryLifecycleError> {
    if history.segment_entry_anchors().len() != history.segments().len()
        || inputs.iter().any(|input| {
            input.identity().segment_id().is_none()
                || input.identity().legacy_fields().is_some()
                || input.database().cycle_id() != triggering_cycle_id
        })
    {
        return Err(ProjectHistoryLifecycleError::IllegalTransition);
    }

    let cycle_segments = history
        .segments()
        .iter()
        .zip(history.segment_entry_anchors())
        .filter(|(segment, _)| segment.logical_cycle_id() == triggering_cycle_id)
        .collect::<Vec<_>>();
    if inputs.len() != cycle_segments.len() {
        return Err(ProjectHistoryLifecycleError::IllegalTransition);
    }

    for (index, (input, (segment, entry))) in inputs.iter().zip(cycle_segments.iter()).enumerate() {
        if input.identity().segment_id() != Some(segment.segment_id())
            || !entry_matches(input.entry_anchor(), entry)
            || cycle_segments.get(index + 1).is_some_and(|(_, next_entry)| {
                input.visible_cutoff_anchor().cycle_order() >= next_entry.canonical_cycle_order()
            })
        {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
    }
    Ok(())
}

pub(super) fn validate_historical_snapshot_inputs(
    history: &ProjectHistoryStateV1,
    inputs: &[Stage9PublicationInputV1],
) -> Result<(), ProjectHistoryLifecycleError> {
    let first_class_count =
        inputs.iter().take_while(|input| input.identity().segment_id().is_some()).count();
    if first_class_count != history.segments().len()
        || history.segment_entry_anchors().len() != history.segments().len()
        || inputs[first_class_count..]
            .iter()
            .any(|input| input.identity().legacy_fields().is_none())
    {
        return Err(ProjectHistoryLifecycleError::IllegalTransition);
    }

    for (index, ((input, segment), entry)) in inputs[..first_class_count]
        .iter()
        .zip(history.segments())
        .zip(history.segment_entry_anchors())
        .enumerate()
    {
        if input.identity().segment_id() != Some(segment.segment_id())
            || input.database().cycle_id() != segment.logical_cycle_id()
            || !entry_matches(input.entry_anchor(), entry)
        {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        let next_same_cycle_entry = history
            .segments()
            .iter()
            .zip(history.segment_entry_anchors())
            .skip(index + 1)
            .find(|(candidate, _)| candidate.logical_cycle_id() == segment.logical_cycle_id())
            .map(|(_, next)| next.canonical_cycle_order());
        if next_same_cycle_entry
            .is_some_and(|order| input.visible_cutoff_anchor().cycle_order() >= order)
        {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
    }

    let legacy = &inputs[first_class_count..];
    for legacy_input in legacy {
        let (legacy_cycle, legacy_start, legacy_end, _, _) = legacy_key(legacy_input)?;
        if inputs[..first_class_count].iter().any(|first_class| {
            first_class.database().cycle_id() == legacy_cycle
                && ranges_overlap(
                    legacy_start,
                    legacy_end,
                    first_class.entry_anchor().cycle_order(),
                    first_class.visible_cutoff_anchor().cycle_order(),
                )
        }) {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
    }
    for pair in legacy.windows(2) {
        let left = legacy_key(&pair[0])?;
        let right = legacy_key(&pair[1])?;
        if left >= right || (left.0 == right.0 && left.2 >= right.1) {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
    }
    Ok(())
}

const fn ranges_overlap(left_start: u64, left_end: u64, right_start: u64, right_end: u64) -> bool {
    left_start <= right_end && right_start <= left_end
}

pub(super) fn validate_trigger_report_close(
    triggering_cycle_id: &str,
    report_close_anchor: &CanonicalAnchorV1,
    inputs: &[Stage9PublicationInputV1],
) -> Result<(), ProjectHistoryLifecycleError> {
    let mut triggering_inputs =
        inputs.iter().filter(|input| input.database().cycle_id() == triggering_cycle_id).peekable();
    if triggering_inputs.peek().is_none()
        || triggering_inputs.any(|input| {
            input.visible_cutoff_anchor().cycle_order() >= report_close_anchor.cycle_order()
        })
    {
        return Err(ProjectHistoryLifecycleError::IllegalTransition);
    }
    Ok(())
}

fn entry_matches(anchor: &CanonicalAnchorV1, entry: &SegmentEntryAnchorStateV1) -> bool {
    anchor.record_id() == entry.canonical_record_id()
        && anchor.cycle_order() == entry.canonical_cycle_order()
        && anchor.envelope_hash() == entry.canonical_envelope_hash()
        && anchor.after_state_hash() == entry.canonical_after_state_hash()
        && anchor.prefix_digest_version() == entry.canonical_prefix_digest_version()
        && anchor.prefix_digest() == entry.canonical_prefix_digest()
}

fn legacy_key(
    input: &Stage9PublicationInputV1,
) -> Result<(&str, u64, u64, &str, &str), ProjectHistoryLifecycleError> {
    input.identity().legacy_fields().ok_or(ProjectHistoryLifecycleError::IllegalTransition)
}
