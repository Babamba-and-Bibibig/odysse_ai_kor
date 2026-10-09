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
            .ok_or_else(|| integrity("정식 보고서에 구간이 없습니다"))?;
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
            "Stage 9 보고 담당이 표시 계층 밖의 개발자 설명을 제공했습니다",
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
                    "프로젝트 세션 순번",
                )?),
                segments,
            )
            .map_err(super::super::report_model_error)?,
        );
    }
    if !by_session.is_empty() {
        return Err(integrity("싸이클 구간이 알 수 없는 정식 세션을 참조합니다"));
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
            "Stage 9를 발생시킨 싸이클이 정식 프로젝트 이력 구간이 아닙니다",
        ));
    }
    let cutoff_order = positive(canonical_cutoff.cycle_order(), "Stage 9 기준점 순번")?;
    let cutoff_owner_sequence = reporter_cutoff_owner_sequence(
        segments.iter().map(|context| {
            (
                context.segment.cycle_segment_sequence(),
                context.entry.canonical_cycle_order(),
            )
        }),
        cutoff_order,
    )
    .ok_or_else(|| integrity("Stage 9 기준점이 모든 정식 구간 진입보다 앞섭니다"))?;
    let cutoff_owner_segment_id = segments
        .iter()
        .find(|context| {
            context.segment.cycle_segment_sequence() == cutoff_owner_sequence
                && context.entry.canonical_cycle_order() <= cutoff_order.get()
        })
        .map(|context| context.segment.segment_id())
        .ok_or_else(|| integrity("Stage 9 기준점 소유 구간을 사용할 수 없습니다"))?;
    let cutoff_owner_index = state
        .segments()
        .iter()
        .position(|segment| segment.segment_id() == cutoff_owner_segment_id)
        .ok_or_else(|| integrity("Stage 9 기준점 소유자가 프로젝트 이력에 없습니다"))?;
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
            .ok_or_else(|| integrity("Stage 9 보고 담당에 표시 가능한 구간이 없습니다"))?;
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
        return Err(integrity("프로젝트 이력 구간 개수와 진입 기준점 개수가 다릅니다"));
    }
    if lifecycle.continuations().len()
        != state
            .segments()
            .iter()
            .filter(|segment| segment.continued_from_segment_id().is_some())
            .count()
    {
        return Err(integrity("프로젝트 이력 계속 진행 개수와 이어진 구간 개수가 다릅니다"));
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
                "프로젝트 이력 싸이클 {:?}에 정식 데이터베이스가 없습니다",
                segment.logical_cycle_id()
            ))
        })?;
        let entry = entries
            .get(segment.segment_id())
            .copied()
            .ok_or_else(|| integrity("프로젝트 이력 구간에 진입 기준점이 없습니다"))?;
        let entry_order = positive(entry.canonical_cycle_order(), "구간 진입 순번")?;
        let logical_cycle = state
            .logical_cycles()
            .iter()
            .find(|cycle| cycle.logical_cycle_id() == segment.logical_cycle_id())
            .ok_or_else(|| integrity("구간이 알 수 없는 논리 싸이클을 참조합니다"))?;
        let project_cycle_sequence =
            positive(logical_cycle.project_cycle_sequence(), "프로젝트 싸이클 순번")?;
        if let Some(coverage) = represented.get_mut(segment.logical_cycle_id()) {
            if coverage.project_cycle_sequence() != project_cycle_sequence {
                return Err(integrity(
                    "표시된 하나의 논리 싸이클에 충돌하는 프로젝트 싸이클 순번이 있습니다",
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
        .ok_or_else(|| integrity("구간이 알 수 없는 논리 싸이클을 참조합니다"))?;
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
            "프로젝트 싸이클 순번",
        )?),
        resolved.report_input,
        SequenceEvidence::Observed(positive(
            segment.session_work_sequence(),
            "세션 작업 순번",
        )?),
        SequenceEvidence::Observed(positive(
            segment.cycle_segment_sequence(),
            "싸이클 구간 순번",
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
        return Err(integrity("구간 진입 기준점의 논리 싸이클이 다릅니다"));
    }
    let entry_order = positive(entry.canonical_cycle_order(), "구간 진입 순번")?;
    let actual_entry = exact_anchor(draft, entry_order)?;
    if actual_entry != stored_anchor(entry)? {
        return Err(integrity(
            "프로젝트 이력 구간 진입 기준점이 정식 근거와 다릅니다",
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
            positive(canonical_cutoff.cycle_order(), "Stage 9 기준점 순번")?,
            None,
        )
    } else {
        (last_reportable_order(draft)?, None)
    };
    if segment.logical_cycle_id() == triggering_cycle_id
        && next.is_some()
        && canonical_cutoff.cycle_order() <= cutoff_order.get()
    {
        return Err(integrity("Stage 9 경계가 대체된 싸이클 구간에 속합니다"));
    }
    if cutoff_order < entry_order {
        return Err(integrity("구간 기준점이 진입 기준점보다 앞섭니다"));
    }
    let cutoff = exact_anchor(draft, cutoff_order)?;
    if segment.logical_cycle_id() == triggering_cycle_id
        && canonical_cutoff.cycle_order() >= entry_order.get()
        && next.is_none()
        && cutoff != *canonical_cutoff
    {
        return Err(integrity("호출자가 제공한 Stage 9 기준점이 정식 근거와 다릅니다"));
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
                "최초 구간에 예상하지 않은 들어오는 계속 진행 조회 상태가 있습니다",
            ));
        }
        return Ok(None);
    };
    let [continuation] = matching.as_slice() else {
        return Err(integrity(
            "이어진 대상 구간에는 정확한 들어오는 계속 진행 하나가 필요합니다",
        ));
    };
    let source = all_segments
        .iter()
        .find(|candidate| candidate.segment_id() == source_id)
        .ok_or_else(|| integrity("들어오는 계속 진행 원본 구간을 사용할 수 없습니다"))?;
    let entry = entries
        .iter()
        .find(|candidate| candidate.segment_id() == destination.segment_id())
        .ok_or_else(|| integrity("들어오는 계속 진행 대상 진입을 사용할 수 없습니다"))?;
    let stored_destination = stored_anchor(entry)?;
    let destination_order = positive(
        continuation.destination_entry_anchor().cycle_order(),
        "들어오는 계속 진행 대상 순번",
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
            "들어오는 계속 진행이 대응 구간 및 진입 기준점과 다릅니다",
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
            "이어진 원본 구간에는 정확한 계속 진행 조회 상태 하나가 필요합니다",
        ));
    };
    let destination_entry = entries
        .iter()
        .find(|entry| entry.segment_id() == destination.segment_id())
        .ok_or_else(|| integrity("다음 구간 진입을 사용할 수 없습니다"))?;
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
            "이어진 구간 계층이 계속 진행 조회 상태와 다릅니다",
        ));
    }
    let source_exit_order = positive(
        continuation.source_exit_anchor().cycle_order(),
        "계속 진행 원본 종료 순번",
    )?;
    let source_last_order = positive(
        continuation.source_last_anchor().cycle_order(),
        "계속 진행 원본 마지막 순번",
    )?;
    let destination_order = positive(
        continuation.destination_entry_anchor().cycle_order(),
        "계속 진행 대상 순번",
    )?;
    if exact_anchor(draft, source_exit_order)? != *continuation.source_exit_anchor()
        || exact_anchor(draft, source_last_order)? != *continuation.source_last_anchor()
        || exact_anchor(draft, destination_order)? != *continuation.destination_entry_anchor()
    {
        return Err(integrity("계속 진행 기준점이 정확한 정식 근거와 다릅니다"));
    }
    match continuation.detection_mode() {
        ContinuationDetectionModeV1::DetectedOnNextSession => {
            if continuation.source_exit_anchor() != continuation.source_last_anchor()
                || source_last_order.get().checked_add(1) != Some(destination_order.get())
            {
                return Err(integrity(
                    "감지된 계속 진행에 정확한 대상 이전 기록의 끝이 없습니다",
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
                    .ok_or_else(|| integrity("기존 형식 계속 진행 진입 순번 하한 초과"))?,
                "기존 형식 계속 진행의 추론된 기준점 순번",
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
    .map_err(|error| integrity(format!("저장된 구간 기준점이 올바르지 않습니다: {error}")))
}
