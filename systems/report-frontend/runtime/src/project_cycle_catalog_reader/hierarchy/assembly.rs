//! Project-history-backed session and segment assembly.

use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU64;

use ody_domain::project_history::{
    CanonicalAnchorV1, ContinuationDetectionModeV1, CycleContinuationProjectionV1,
    CycleSegmentStateV1, ProjectHistoryLifecycleV1, SegmentEntryAnchorStateV1,
};
use ody_domain::canonical_delegation::Stage9ReporterContractVersion;
use ody_domain::project_report::{
    CycleSegmentReport, FormalSessionReport, ReportInputIdentity, SegmentEntrance, SegmentExit,
    SegmentResultV1, SequenceEvidence, Stage9DeveloperPresentationEntryInputV1,
    Stage9DeveloperPresentationSequenceV1, Stage9ReportBoundary,
};

use super::{
    CycleProjectionDraft, exact_anchor, integrity, last_reportable_order, positive, projection,
};
use ody_application::ports::cycle_catalog_reader::CycleCatalogReadResult;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FirstClassCoverage {
    first_entry_order: NonZeroU64,
    project_cycle_sequence: NonZeroU64,
}

struct FirstClassSegmentContext<'a> {
    segment: &'a CycleSegmentStateV1,
    entry: &'a SegmentEntryAnchorStateV1,
    draft: &'a CycleProjectionDraft,
}

struct ResolvedFirstClassSegment {
    entry_order: NonZeroU64,
    cutoff_order: NonZeroU64,
    actual_entry: CanonicalAnchorV1,
    cutoff: CanonicalAnchorV1,
    report_input: ReportInputIdentity,
    entrance: SegmentEntrance,
    exit: SegmentExit,
    segment_result: SegmentResultV1,
}

struct PreparedFirstClassSegment<'a> {
    context: FirstClassSegmentContext<'a>,
    resolved: ResolvedFirstClassSegment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReporterSegmentScope {
    FullContext,
    CutoffOwner,
    Excluded,
}

impl ReporterSegmentScope {
    pub(super) fn resolver_segments<'a, T>(
        self,
        all_segments: &'a [T],
        cutoff_owner_index: usize,
    ) -> Option<&'a [T]> {
        match self {
            Self::FullContext => Some(all_segments),
            Self::CutoffOwner => Some(&all_segments[..=cutoff_owner_index]),
            Self::Excluded => None,
        }
    }
}

pub(super) fn reporter_cutoff_owner_sequence(
    segments: impl IntoIterator<Item = (u64, u64)>,
    cutoff_order: NonZeroU64,
) -> Option<u64> {
    segments
        .into_iter()
        .filter_map(|(segment_sequence, entry_order)| {
            (entry_order <= cutoff_order.get()).then_some(segment_sequence)
        })
        .max()
}

pub(super) const fn reporter_segment_scope(
    segment_sequence: u64,
    entry_order: u64,
    cutoff_owner_sequence: u64,
    cutoff_order: NonZeroU64,
) -> ReporterSegmentScope {
    if entry_order > cutoff_order.get() {
        ReporterSegmentScope::Excluded
    } else if segment_sequence == cutoff_owner_sequence {
        ReporterSegmentScope::CutoffOwner
    } else {
        ReporterSegmentScope::FullContext
    }
}

impl FirstClassCoverage {
    pub(super) const fn new(
        first_entry_order: NonZeroU64,
        project_cycle_sequence: NonZeroU64,
    ) -> Self {
        Self { first_entry_order, project_cycle_sequence }
    }

    pub(super) const fn first_entry_order(self) -> NonZeroU64 {
        self.first_entry_order
    }

    pub(super) const fn project_cycle_sequence(self) -> NonZeroU64 {
        self.project_cycle_sequence
    }
}

pub(super) fn first_class_sessions(
    drafts: &BTreeMap<String, CycleProjectionDraft>,
    lifecycle: &ProjectHistoryLifecycleV1,
    boundary: &Stage9ReportBoundary,
    reporter_contract_version: Stage9ReporterContractVersion,
    presentation_cutoff: Option<u64>,
    developer_presentations: Stage9DeveloperPresentationSequenceV1,
) -> CycleCatalogReadResult<(Vec<FormalSessionReport>, BTreeMap<String, FirstClassCoverage>)> {
    let state = lifecycle.state();
    let (segments, represented) =
        first_class_segments(drafts, lifecycle, boundary.triggering_cycle_id())?;
    let mut prepared = Vec::new();
    for context in segments {
        let resolved = resolve_first_class_segment(
            state.segments(),
            state.segment_entry_anchors(),
            lifecycle.continuations(),
            context.segment,
            context.entry,
            context.draft,
            boundary.triggering_cycle_id(),
            boundary.cutoff(),
        )?;
        prepared.push(PreparedFirstClassSegment { context, resolved });
    }
    let ranges = prepared
        .iter()
        .map(|item| {
            projection::ProjectionSegmentRange::new(
                item.resolved.report_input.key(),
                item.resolved.entry_order,
                item.resolved.cutoff_order,
            )
        })
        .collect::<Vec<_>>();
    let authority_index = if reporter_contract_version.uses_authority_owner() {
        let draft = prepared
            .first()
            .map(|item| item.context.draft)
            .ok_or_else(|| integrity("first-class report contains no segment"))?;
        Some(projection::AttemptAuthorityIndex::build(
            draft,
            boundary.triggering_cycle_id(),
            &ranges,
        )?)
    } else {
        None
    };
    let mut by_session: BTreeMap<&str, Vec<CycleSegmentReport>> = BTreeMap::new();
    let mut developer_presentations = VecDeque::from(developer_presentations.into_entries());
    for item in prepared {
        let context = item.context;
        let report = build_first_class_segment(
            state.logical_cycles(),
            context.segment,
            context.draft,
            item.resolved,
            reporter_contract_version,
            presentation_cutoff,
            authority_index.as_ref(),
            &mut developer_presentations,
        )?;
        by_session.entry(context.segment.runtime_session_id()).or_default().push(report);
    }
    if !developer_presentations.is_empty() {
        return Err(integrity(
            "Stage 9 reporter supplied developer presentations outside the visible hierarchy",
        ));
    }
    let mut sessions = Vec::new();
    for session in state.formal_sessions() {
        let Some(segments) = by_session.remove(session.runtime_session_id()) else {
            continue;
        };
        sessions.push(
            FormalSessionReport::new(
                session.runtime_session_id(),
                SequenceEvidence::Observed(positive(
                    session.project_session_sequence(),
                    "project session sequence",
                )?),
                segments,
            )
            .map_err(super::super::report_model_error)?,
        );
    }
    if !by_session.is_empty() {
        return Err(integrity("cycle segment refers to an unknown formal session"));
    }
    Ok((sessions, represented))
}

pub(super) fn first_class_reporter_attempts(
    drafts: &BTreeMap<String, CycleProjectionDraft>,
    lifecycle: &ProjectHistoryLifecycleV1,
    triggering_cycle_id: &str,
    canonical_cutoff: &CanonicalAnchorV1,
    reporter_contract_version: Stage9ReporterContractVersion,
) -> CycleCatalogReadResult<Vec<projection::Stage9ReporterAttemptEvidence>> {
    let state = lifecycle.state();
    let (segments, represented) = first_class_segments(drafts, lifecycle, triggering_cycle_id)?;
    if !represented.contains_key(triggering_cycle_id) {
        return Err(integrity(
            "triggering Stage 9 cycle is not a first-class project-history segment",
        ));
    }
    let cutoff_order = positive(canonical_cutoff.cycle_order(), "Stage 9 cutoff order")?;
    let cutoff_owner_sequence = reporter_cutoff_owner_sequence(
        segments.iter().map(|context| {
            (
                context.segment.cycle_segment_sequence(),
                context.entry.canonical_cycle_order(),
            )
        }),
        cutoff_order,
    )
    .ok_or_else(|| integrity("Stage 9 cutoff precedes every first-class segment entry"))?;
    let cutoff_owner_segment_id = segments
        .iter()
        .find(|context| {
            context.segment.cycle_segment_sequence() == cutoff_owner_sequence
                && context.entry.canonical_cycle_order() <= cutoff_order.get()
        })
        .map(|context| context.segment.segment_id())
        .ok_or_else(|| integrity("Stage 9 cutoff owner segment is unavailable"))?;
    let cutoff_owner_index = state
        .segments()
        .iter()
        .position(|segment| segment.segment_id() == cutoff_owner_segment_id)
        .ok_or_else(|| integrity("Stage 9 cutoff owner is absent from project history"))?;
    let mut prepared = Vec::new();
    for context in segments {
        let scope = reporter_segment_scope(
            context.segment.cycle_segment_sequence(),
            context.entry.canonical_cycle_order(),
            cutoff_owner_sequence,
            cutoff_order,
        );
        let Some(resolver_segments) =
            scope.resolver_segments(state.segments(), cutoff_owner_index)
        else {
            continue;
        };
        let resolved = resolve_first_class_segment(
            resolver_segments,
            state.segment_entry_anchors(),
            lifecycle.continuations(),
            context.segment,
            context.entry,
            context.draft,
            triggering_cycle_id,
            canonical_cutoff,
        )?;
        prepared.push(PreparedFirstClassSegment { context, resolved });
    }
    let ranges = prepared
        .iter()
        .map(|item| {
            projection::ProjectionSegmentRange::new(
                item.resolved.report_input.key(),
                item.resolved.entry_order,
                item.resolved.cutoff_order,
            )
        })
        .collect::<Vec<_>>();
    let authority_index = if reporter_contract_version.uses_authority_owner() {
        let draft = prepared
            .first()
            .map(|item| item.context.draft)
            .ok_or_else(|| integrity("Stage 9 reporter contains no visible segment"))?;
        Some(projection::AttemptAuthorityIndex::build(
            draft,
            triggering_cycle_id,
            &ranges,
        )?)
    } else {
        None
    };
    let mut attempts = Vec::new();
    for item in prepared {
        attempts.extend(projection::stage9_reporter_attempts(
            item.context.draft,
            item.resolved.entry_order,
            item.resolved.cutoff_order,
            item.context.segment.logical_cycle_id(),
            &item.resolved.report_input.key(),
            reporter_contract_version,
            authority_index.as_ref(),
        )?);
    }
    Ok(attempts)
}

fn first_class_segments<'a>(
    drafts: &'a BTreeMap<String, CycleProjectionDraft>,
    lifecycle: &'a ProjectHistoryLifecycleV1,
    triggering_cycle_id: &str,
) -> CycleCatalogReadResult<(Vec<FirstClassSegmentContext<'a>>, BTreeMap<String, FirstClassCoverage>)>
{
    let state = lifecycle.state();
    if state.segments().len() != state.segment_entry_anchors().len() {
        return Err(integrity("project-history segment and entry-anchor counts differ"));
    }
    if lifecycle.continuations().len()
        != state
            .segments()
            .iter()
            .filter(|segment| segment.continued_from_segment_id().is_some())
            .count()
    {
        return Err(integrity("project-history continuation and continued-segment counts differ"));
    }
    let entries = state
        .segment_entry_anchors()
        .iter()
        .map(|entry| (entry.segment_id(), entry))
        .collect::<BTreeMap<_, _>>();
    let mut represented = BTreeMap::<String, FirstClassCoverage>::new();
    let mut contexts = Vec::new();
    for segment in
        state.segments().iter().filter(|segment| segment.logical_cycle_id() == triggering_cycle_id)
    {
        let draft = drafts.get(segment.logical_cycle_id()).ok_or_else(|| {
            integrity(format!(
                "project-history cycle {:?} has no canonical database",
                segment.logical_cycle_id()
            ))
        })?;
        let entry = entries
            .get(segment.segment_id())
            .copied()
            .ok_or_else(|| integrity("project-history segment has no entry anchor"))?;
        let entry_order = positive(entry.canonical_cycle_order(), "segment entry order")?;
        let logical_cycle = state
            .logical_cycles()
            .iter()
            .find(|cycle| cycle.logical_cycle_id() == segment.logical_cycle_id())
            .ok_or_else(|| integrity("segment refers to an unknown logical cycle"))?;
        let project_cycle_sequence =
            positive(logical_cycle.project_cycle_sequence(), "project cycle sequence")?;
        if let Some(coverage) = represented.get_mut(segment.logical_cycle_id()) {
            if coverage.project_cycle_sequence() != project_cycle_sequence {
                return Err(integrity(
                    "one represented logical cycle has conflicting project cycle sequences",
                ));
            }
            if entry_order < coverage.first_entry_order() {
                coverage.first_entry_order = entry_order;
            }
        } else {
            represented.insert(
                segment.logical_cycle_id().to_owned(),
                FirstClassCoverage::new(entry_order, project_cycle_sequence),
            );
        }
        contexts.push(FirstClassSegmentContext { segment, entry, draft });
    }
    Ok((contexts, represented))
}

#[allow(clippy::too_many_arguments)]
fn build_first_class_segment(
    all_cycles: &[ody_domain::project_history::LogicalCycleStateV1],
    segment: &CycleSegmentStateV1,
    draft: &CycleProjectionDraft,
    resolved: ResolvedFirstClassSegment,
    reporter_contract_version: Stage9ReporterContractVersion,
    presentation_cutoff: Option<u64>,
    authority_index: Option<&projection::AttemptAuthorityIndex<'_>>,
    developer_presentations: &mut VecDeque<Stage9DeveloperPresentationEntryInputV1>,
) -> CycleCatalogReadResult<CycleSegmentReport> {
    let logical_cycle = all_cycles
        .iter()
        .find(|cycle| cycle.logical_cycle_id() == segment.logical_cycle_id())
        .ok_or_else(|| integrity("segment refers to an unknown logical cycle"))?;
    let (stages, disclosures, overview) = projection::project_range_versioned(
        draft,
        resolved.entry_order,
        resolved.cutoff_order,
        segment.logical_cycle_id(),
        &resolved.report_input.key(),
        reporter_contract_version,
        presentation_cutoff,
        authority_index,
        developer_presentations,
    )?;
    CycleSegmentReport::new_with_segment_result(
        segment.logical_cycle_id(),
        SequenceEvidence::Observed(positive(
            logical_cycle.project_cycle_sequence(),
            "project cycle sequence",
        )?),
        resolved.report_input,
        SequenceEvidence::Observed(positive(
            segment.session_work_sequence(),
            "session work sequence",
        )?),
        SequenceEvidence::Observed(positive(
            segment.cycle_segment_sequence(),
            "cycle segment sequence",
        )?),
        resolved.entrance,
        resolved.exit,
        resolved.actual_entry,
        resolved.cutoff,
        resolved.segment_result,
        overview,
        stages,
        disclosures,
    )
    .map_err(super::super::report_model_error)
}

#[allow(clippy::too_many_arguments)]
fn resolve_first_class_segment(
    all_segments: &[CycleSegmentStateV1],
    all_entries: &[SegmentEntryAnchorStateV1],
    continuations: &[CycleContinuationProjectionV1],
    segment: &CycleSegmentStateV1,
    entry: &SegmentEntryAnchorStateV1,
    draft: &CycleProjectionDraft,
    triggering_cycle_id: &str,
    canonical_cutoff: &CanonicalAnchorV1,
) -> CycleCatalogReadResult<ResolvedFirstClassSegment> {
    if entry.logical_cycle_id() != segment.logical_cycle_id() {
        return Err(integrity("segment entry anchor has a different logical cycle"));
    }
    let entry_order = positive(entry.canonical_cycle_order(), "segment entry order")?;
    let actual_entry = exact_anchor(draft, entry_order)?;
    if actual_entry != stored_anchor(entry)? {
        return Err(integrity(
            "project-history segment entry anchor does not match canonical evidence",
        ));
    }
    let incoming = incoming_continuation(all_segments, all_entries, continuations, segment, draft)?;
    let next = all_segments.iter().find(|candidate| {
        candidate.logical_cycle_id() == segment.logical_cycle_id()
            && candidate.cycle_segment_sequence()
                == segment.cycle_segment_sequence().saturating_add(1)
    });
    let (cutoff_order, outgoing) = if let Some(next) = next {
        let (cutoff_order, continuation) =
            continuation_cutoff(continuations, segment, next, all_entries, draft)?;
        (cutoff_order, Some((continuation, next.segment_id())))
    } else if segment.logical_cycle_id() == triggering_cycle_id {
        (
            positive(canonical_cutoff.cycle_order(), "Stage 9 cutoff order")?,
            None,
        )
    } else {
        (last_reportable_order(draft)?, None)
    };
    if segment.logical_cycle_id() == triggering_cycle_id
        && next.is_some()
        && canonical_cutoff.cycle_order() <= cutoff_order.get()
    {
        return Err(integrity("Stage 9 boundary belongs to a superseded cycle segment"));
    }
    if cutoff_order < entry_order {
        return Err(integrity("segment cutoff precedes its entry anchor"));
    }
    let cutoff = exact_anchor(draft, cutoff_order)?;
    if segment.logical_cycle_id() == triggering_cycle_id
        && canonical_cutoff.cycle_order() >= entry_order.get()
        && next.is_none()
        && cutoff != *canonical_cutoff
    {
        return Err(integrity("caller-supplied Stage 9 cutoff does not match canonical evidence"));
    }
    let entrance = segment.continued_from_segment_id().map_or_else(
        || Ok(SegmentEntrance::Origin),
        |previous| {
            SegmentEntrance::continued_from(previous).map_err(super::super::report_model_error)
        },
    )?;
    let exit = if let Some(next) = next {
        SegmentExit::continues_to(next.segment_id()).map_err(super::super::report_model_error)?
    } else if segment.logical_cycle_id() == triggering_cycle_id {
        SegmentExit::Stage9SnapshotCutoff
    } else {
        SegmentExit::Incomplete
    };
    let report_input = ReportInputIdentity::first_class(segment.segment_id())
        .map_err(super::super::report_model_error)?;
    let segment_result =
        projection::segment_result(draft, entry_order, cutoff_order, incoming, outgoing)?;
    Ok(ResolvedFirstClassSegment {
        entry_order,
        cutoff_order,
        actual_entry,
        cutoff,
        report_input,
        entrance,
        exit,
        segment_result,
    })
}

pub(in super::super) fn incoming_continuation<'a>(
    all_segments: &[CycleSegmentStateV1],
    entries: &[SegmentEntryAnchorStateV1],
    continuations: &'a [CycleContinuationProjectionV1],
    destination: &CycleSegmentStateV1,
    draft: &CycleProjectionDraft,
) -> CycleCatalogReadResult<Option<&'a CycleContinuationProjectionV1>> {
    let matching = continuations
        .iter()
        .filter(|continuation| continuation.destination_segment_id() == destination.segment_id())
        .collect::<Vec<_>>();
    let Some(source_id) = destination.continued_from_segment_id() else {
        if !matching.is_empty() {
            return Err(integrity(
                "origin segment unexpectedly has an incoming continuation projection",
            ));
        }
        return Ok(None);
    };
    let [continuation] = matching.as_slice() else {
        return Err(integrity(
            "continued destination segment requires one exact incoming continuation",
        ));
    };
    let source = all_segments
        .iter()
        .find(|candidate| candidate.segment_id() == source_id)
        .ok_or_else(|| integrity("incoming continuation source segment is unavailable"))?;
    let entry = entries
        .iter()
        .find(|candidate| candidate.segment_id() == destination.segment_id())
        .ok_or_else(|| integrity("incoming continuation destination entry is unavailable"))?;
    let stored_destination = stored_anchor(entry)?;
    let destination_order = positive(
        continuation.destination_entry_anchor().cycle_order(),
        "incoming continuation destination order",
    )?;
    if continuation.logical_cycle_id() != destination.logical_cycle_id()
        || continuation.logical_cycle_id() != source.logical_cycle_id()
        || continuation.source_segment_id() != source.segment_id()
        || continuation.source_session_id() != source.runtime_session_id()
        || continuation.destination_session_id() != destination.runtime_session_id()
        || continuation.destination_session_work_sequence()
            != destination.session_work_sequence()
        || continuation.destination_cycle_segment_sequence()
            != destination.cycle_segment_sequence()
        || continuation.destination_entry_anchor() != &stored_destination
        || exact_anchor(draft, destination_order)? != stored_destination
    {
        return Err(integrity(
            "incoming continuation differs from its reciprocal segment and entry anchor",
        ));
    }
    Ok(Some(*continuation))
}

pub(in super::super) fn continuation_cutoff<'a>(
    continuations: &'a [CycleContinuationProjectionV1],
    source: &CycleSegmentStateV1,
    destination: &CycleSegmentStateV1,
    entries: &[SegmentEntryAnchorStateV1],
    draft: &CycleProjectionDraft,
) -> CycleCatalogReadResult<(NonZeroU64, &'a CycleContinuationProjectionV1)> {
    let matching = continuations
        .iter()
        .filter(|continuation| continuation.source_segment_id() == source.segment_id())
        .collect::<Vec<_>>();
    let [continuation] = matching.as_slice() else {
        return Err(integrity(
            "continued source segment requires one exact continuation projection",
        ));
    };
    let destination_entry = entries
        .iter()
        .find(|entry| entry.segment_id() == destination.segment_id())
        .ok_or_else(|| integrity("next segment entry is unavailable"))?;
    let stored_destination = stored_anchor(destination_entry)?;
    if continuation.logical_cycle_id() != source.logical_cycle_id()
        || continuation.logical_cycle_id() != destination.logical_cycle_id()
        || continuation.destination_segment_id() != destination.segment_id()
        || destination.continued_from_segment_id() != Some(source.segment_id())
        || continuation.source_session_id() != source.runtime_session_id()
        || continuation.destination_session_id() != destination.runtime_session_id()
        || continuation.destination_entry_anchor() != &stored_destination
    {
        return Err(integrity(
            "continued segment hierarchy differs from its continuation projection",
        ));
    }
    let source_exit_order = positive(
        continuation.source_exit_anchor().cycle_order(),
        "continuation source exit order",
    )?;
    let source_last_order = positive(
        continuation.source_last_anchor().cycle_order(),
        "continuation source last order",
    )?;
    let destination_order = positive(
        continuation.destination_entry_anchor().cycle_order(),
        "continuation destination order",
    )?;
    if exact_anchor(draft, source_exit_order)? != *continuation.source_exit_anchor()
        || exact_anchor(draft, source_last_order)? != *continuation.source_last_anchor()
        || exact_anchor(draft, destination_order)? != *continuation.destination_entry_anchor()
    {
        return Err(integrity("continuation anchor differs from exact canonical evidence"));
    }
    match continuation.detection_mode() {
        ContinuationDetectionModeV1::DetectedOnNextSession => {
            if continuation.source_exit_anchor() != continuation.source_last_anchor()
                || source_last_order.get().checked_add(1) != Some(destination_order.get())
            {
                return Err(integrity(
                    "detected continuation lacks its exact destination-predecessor tail",
                ));
            }
            Ok((source_last_order, *continuation))
        }
        ContinuationDetectionModeV1::ExplicitPause => Ok((source_exit_order, *continuation)),
        ContinuationDetectionModeV1::LegacyDetectedOnNextSession => Ok((
            positive(
                destination_order
                    .get()
                    .checked_sub(1)
                    .ok_or_else(|| integrity("legacy continuation entry order underflow"))?,
                "legacy continuation inferred cutoff order",
            )?,
            *continuation,
        )),
    }
}

pub(in super::super) fn stored_anchor(entry: &SegmentEntryAnchorStateV1) -> CycleCatalogReadResult<CanonicalAnchorV1> {
    CanonicalAnchorV1::new(
        entry.canonical_record_id(),
        entry.canonical_cycle_order(),
        entry.canonical_envelope_hash(),
        entry.canonical_after_state_hash(),
        entry.canonical_prefix_digest_version(),
        entry.canonical_prefix_digest(),
    )
    .map_err(|error| integrity(format!("stored segment anchor is invalid: {error}")))
}
