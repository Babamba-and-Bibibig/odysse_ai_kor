use std::collections::{BTreeMap, BTreeSet};

use crate::canonical_cycle::JudgmentKind;
use crate::operational_token_usage::OperationalTokenExecutionIntervals;

use super::continuation::validate_first_class_continuations;
use super::{
    AttemptFragmentRoleV1, AttemptTimeline, CycleSegmentReport, FormalSessionReport,
    LegacyReportGroup, ProjectHistoryReportCutoff, ProjectReportValidationError,
    Stage9ReportBoundary, validate_text,
};

/// Stage 9-produced project report arranged as project, formal session, segment, and Stage 1~8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectDevelopmentReport {
    project_id: String,
    stage9_boundary: Stage9ReportBoundary,
    history_cutoff: ProjectHistoryReportCutoff,
    sessions: Vec<FormalSessionReport>,
    unsequenced_legacy: Vec<LegacyReportGroup>,
    stage1_through_stage8_token_intervals: Option<OperationalTokenExecutionIntervals>,
    logical_cycle_count: usize,
    first_class_segment_count: usize,
    legacy_range_count: usize,
}

impl ProjectDevelopmentReport {
    /// Creates and deterministically orders one complete V2 report model.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid project identity, duplicate hierarchy values, or a missing
    /// triggering boundary.
    pub fn new(
        project_id: impl Into<String>,
        stage9_boundary: Stage9ReportBoundary,
        history_cutoff: ProjectHistoryReportCutoff,
        sessions: Vec<FormalSessionReport>,
        unsequenced_legacy: Vec<LegacyReportGroup>,
    ) -> Result<Self, ProjectReportValidationError> {
        Self::new_with_stage1_through_stage8_token_intervals(
            project_id,
            stage9_boundary,
            history_cutoff,
            sessions,
            unsequenced_legacy,
            None,
        )
    }

    /// Creates a complete report and attaches an immutable Stage 1 through Stage 8 token snapshot.
    ///
    /// Historical callers may pass `None`; when present, the intervals must belong to the
    /// triggering cycle and end at an accepted Stage 8 boundary before the Stage 9 reporter
    /// judgment boundary used for this report.
    ///
    /// # Errors
    /// Returns an error for the same hierarchy failures as [`Self::new`] or for a mismatched token
    /// interval cycle, judgment, or boundary order.
    pub fn new_with_stage1_through_stage8_token_intervals(
        project_id: impl Into<String>,
        stage9_boundary: Stage9ReportBoundary,
        history_cutoff: ProjectHistoryReportCutoff,
        mut sessions: Vec<FormalSessionReport>,
        mut unsequenced_legacy: Vec<LegacyReportGroup>,
        stage1_through_stage8_token_intervals: Option<OperationalTokenExecutionIntervals>,
    ) -> Result<Self, ProjectReportValidationError> {
        let project_id = project_id.into();
        validate_text("project_id", &project_id)?;
        if history_cutoff != stage9_boundary.history_cutoff() {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "보고 이력 기준점이 Stage 9 입력 경계와 다릅니다",
            ));
        }
        if let Some(intervals) = &stage1_through_stage8_token_intervals {
            let final_interval = intervals.intervals().last().ok_or(
                ProjectReportValidationError::InvalidHierarchy(
                    "보고 토큰 구간이 비어 있습니다",
                ),
            )?;
            if intervals.logical_cycle_id() != stage9_boundary.triggering_cycle_id()
                || final_interval.cutoff_judgment() != JudgmentKind::AcceptedForReport
                || final_interval.cutoff_anchor().cycle_order()
                    >= stage9_boundary.cutoff().cycle_order()
            {
                return Err(ProjectReportValidationError::InvalidHierarchy(
                    "보고 토큰 구간이 해당 싸이클과 다르거나 Stage 9 경계보다 앞서지 않습니다",
                ));
            }
        }
        sessions.sort_by(|left, right| {
            left.project_sequence()
                .sort_key()
                .cmp(&right.project_sequence().sort_key())
                .then_with(|| left.session_id().cmp(right.session_id()))
        });
        unsequenced_legacy.sort_by(|left, right| left.label().cmp(right.label()));

        let mut session_ids = BTreeSet::new();
        let mut session_sequences = BTreeSet::new();
        let mut segment_ids = BTreeSet::new();
        let mut legacy_ids = BTreeSet::new();
        let mut cycle_ids = BTreeSet::new();
        let mut first_class_segment_count = 0;
        let mut legacy_range_count = 0;
        let mut boundary_found = false;
        for session in &sessions {
            if !session_ids.insert(session.session_id().to_owned()) {
                return Err(ProjectReportValidationError::DuplicateHierarchyIdentity(
                    "session",
                    session.session_id().to_owned(),
                ));
            }
            if let Some(sequence) = session.project_sequence().value()
                && !session_sequences.insert(sequence.get())
            {
                return Err(ProjectReportValidationError::DuplicateHierarchySequence(
                    "프로젝트 세션",
                    sequence.get(),
                ));
            }
            for segment in session.segments() {
                collect_segment(
                    segment,
                    &stage9_boundary,
                    &mut segment_ids,
                    &mut legacy_ids,
                    &mut cycle_ids,
                    &mut first_class_segment_count,
                    &mut legacy_range_count,
                    &mut boundary_found,
                )?;
            }
        }

        let mut group_labels = BTreeSet::new();
        for group in &unsequenced_legacy {
            if !group_labels.insert(group.label().to_owned()) {
                return Err(ProjectReportValidationError::DuplicateHierarchyIdentity(
                    "기존 형식 묶음",
                    group.label().to_owned(),
                ));
            }
            for segment in group.segments() {
                collect_segment(
                    segment,
                    &stage9_boundary,
                    &mut segment_ids,
                    &mut legacy_ids,
                    &mut cycle_ids,
                    &mut first_class_segment_count,
                    &mut legacy_range_count,
                    &mut boundary_found,
                )?;
            }
        }
        validate_first_class_continuations(&sessions)?;
        validate_attempt_fragment_authority(&sessions, &unsequenced_legacy)?;
        if !boundary_found {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "보고 입력에 해당 싸이클 기준점이 없습니다",
            ));
        }
        Ok(Self {
            project_id,
            stage9_boundary,
            history_cutoff,
            sessions,
            unsequenced_legacy,
            stage1_through_stage8_token_intervals,
            logical_cycle_count: cycle_ids.len(),
            first_class_segment_count,
            legacy_range_count,
        })
    }

    /// Returns the stored project identity.
    #[must_use]
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    /// Returns the exact triggering Stage 9 boundary.
    #[must_use]
    pub const fn stage9_boundary(&self) -> &Stage9ReportBoundary {
        &self.stage9_boundary
    }

    /// Returns the exact project-history cutoff.
    #[must_use]
    pub const fn history_cutoff(&self) -> ProjectHistoryReportCutoff {
        self.history_cutoff
    }

    /// Returns deterministic formal sessions.
    #[must_use]
    pub fn sessions(&self) -> &[FormalSessionReport] {
        &self.sessions
    }

    /// Returns separate unsequenced legacy groups.
    #[must_use]
    pub fn unsequenced_legacy(&self) -> &[LegacyReportGroup] {
        &self.unsequenced_legacy
    }

    /// Returns immutable Stage 1 through Stage 8 execution intervals when frozen by Stage 9.
    #[must_use]
    pub const fn stage1_through_stage8_token_intervals(
        &self,
    ) -> Option<&OperationalTokenExecutionIntervals> {
        self.stage1_through_stage8_token_intervals.as_ref()
    }

    /// Returns the formal-session count.
    #[must_use]
    pub fn formal_session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Returns the unique logical-cycle count.
    #[must_use]
    pub const fn logical_cycle_count(&self) -> usize {
        self.logical_cycle_count
    }

    /// Returns the first-class segment count.
    #[must_use]
    pub const fn first_class_segment_count(&self) -> usize {
        self.first_class_segment_count
    }

    /// Returns the legacy-range count.
    #[must_use]
    pub const fn legacy_range_count(&self) -> usize {
        self.legacy_range_count
    }
}

#[derive(Debug)]
struct AttemptFragment<'a> {
    report_input_key: String,
    attempt: &'a AttemptTimeline,
}

fn validate_attempt_fragment_authority(
    sessions: &[FormalSessionReport],
    unsequenced_legacy: &[LegacyReportGroup],
) -> Result<(), ProjectReportValidationError> {
    let mut groups = BTreeMap::<(String, u8, u64), Vec<AttemptFragment<'_>>>::new();
    for segment in sessions.iter().flat_map(|session| session.segments()) {
        collect_attempt_fragments(segment, &mut groups);
    }
    for segment in unsequenced_legacy.iter().flat_map(|group| group.segments()) {
        collect_attempt_fragments(segment, &mut groups);
    }
    for ((logical_cycle_id, stage, attempt_sequence), fragments) in groups {
        validate_attempt_fragment_group(
            &logical_cycle_id,
            stage,
            attempt_sequence,
            &fragments,
        )?;
    }
    Ok(())
}

fn collect_attempt_fragments<'a>(
    segment: &'a CycleSegmentReport,
    groups: &mut BTreeMap<(String, u8, u64), Vec<AttemptFragment<'a>>>,
) {
    let report_input_key = segment.input_identity().key();
    for stage in segment.stages() {
        for attempt in stage.attempts() {
            groups
                .entry((
                    segment.logical_cycle_id().to_owned(),
                    stage.stage().code(),
                    attempt.sequence().get(),
                ))
                .or_default()
                .push(AttemptFragment { report_input_key: report_input_key.clone(), attempt });
        }
    }
}

fn validate_attempt_fragment_group(
    logical_cycle_id: &str,
    stage: u8,
    attempt_sequence: u64,
    fragments: &[AttemptFragment<'_>],
) -> Result<(), ProjectReportValidationError> {
    let role_count = fragments.iter().filter(|fragment| fragment.attempt.fragment_role().is_some()).count();
    if role_count == 0 {
        return Ok(());
    }
    if role_count != fragments.len() {
        return Err(ProjectReportValidationError::InvalidHierarchy(
            "하나의 논리 시도에서 역할 없는 V1과 권한을 반영한 V2 조각 역할을 혼합할 수 없습니다",
        ));
    }

    let authority_fragments = fragments
        .iter()
        .filter(|fragment| {
            matches!(fragment.attempt.fragment_role(), Some(AttemptFragmentRoleV1::Authority(_)))
        })
        .collect::<Vec<_>>();
    if authority_fragments.len() != 1 {
        return Err(ProjectReportValidationError::InvalidHierarchy(
            "권한을 반영한 논리 시도에는 권한 소유자가 정확히 하나여야 합니다",
        ));
    }
    let authority_fragment = authority_fragments[0];
    let Some(AttemptFragmentRoleV1::Authority(authority)) =
        authority_fragment.attempt.fragment_role()
    else {
        unreachable!("정확히 하나의 권한 필터가 이 유형을 확정했습니다")
    };
    if authority.logical_cycle_id() != logical_cycle_id
        || authority.stage().code() != stage
        || authority.attempt_sequence().get() != attempt_sequence
        || authority.owner_report_input_key() != authority_fragment.report_input_key
    {
        return Err(ProjectReportValidationError::InvalidHierarchy(
            "시도 권한 식별 정보가 소유 보고 조각과 다릅니다",
        ));
    }

    for fragment in fragments {
        if !authority
            .lineage_report_input_keys()
            .iter()
            .any(|key| key == &fragment.report_input_key)
        {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "시도 권한 계보에서 포함된 보고 입력 조각이 누락됐습니다",
            ));
        }
        match fragment.attempt.fragment_role() {
            Some(AttemptFragmentRoleV1::Authority(candidate)) => {
                if candidate != authority || fragment.report_input_key != authority.owner_report_input_key() {
                    return Err(ProjectReportValidationError::InvalidHierarchy(
                        "시도 권한 소유자가 정확한 권한 계약과 다릅니다",
                    ));
                }
            }
            Some(covered @ AttemptFragmentRoleV1::CoveredBy { .. }) => {
                if covered.owner_report_input_key() != authority.owner_report_input_key()
                    || covered.authority_record() != authority.authority_record()
                {
                    return Err(ProjectReportValidationError::InvalidHierarchy(
                        "포함된 시도 조각이 정확한 권한 소유자로 연결되지 않습니다",
                    ));
                }
                if fragment.attempt.developer_presentation().is_some()
                    || fragment.attempt.stage8_check_matrix().is_some()
                    || fragment.attempt.delegated_instruction().is_some()
                    || fragment.attempt.code_change_set().is_some()
                    || fragment.attempt.review_finding_set().is_some()
                    || fragment.attempt.orchestra_decision().is_some()
                    || !fragment.attempt.orchestra_decisions().is_empty()
                {
                    return Err(ProjectReportValidationError::InvalidHierarchy(
                        "포함된 시도 조각은 설명이나 정형 근거를 소유할 수 없습니다",
                    ));
                }
            }
            None => unreachable!("V1/V2 혼합 역할은 위에서 거부됐습니다"),
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn collect_segment(
    segment: &CycleSegmentReport,
    boundary: &Stage9ReportBoundary,
    segment_ids: &mut BTreeSet<String>,
    legacy_ids: &mut BTreeSet<String>,
    cycle_ids: &mut BTreeSet<String>,
    first_class_count: &mut usize,
    legacy_count: &mut usize,
    boundary_found: &mut bool,
) -> Result<(), ProjectReportValidationError> {
    cycle_ids.insert(segment.logical_cycle_id().to_owned());
    *boundary_found |= segment.logical_cycle_id() == boundary.triggering_cycle_id()
        && segment.cutoff() == boundary.cutoff();
    let key = segment.input_identity().key();
    if segment.input_identity().is_legacy() {
        if !legacy_ids.insert(key.clone()) {
            return Err(ProjectReportValidationError::DuplicateHierarchyIdentity(
                "기존 형식 범위",
                key,
            ));
        }
        *legacy_count += 1;
    } else {
        if !segment_ids.insert(key.clone()) {
            return Err(ProjectReportValidationError::DuplicateHierarchyIdentity("segment", key));
        }
        *first_class_count += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use crate::canonical_evidence::Sha256Digest;
    use crate::project_history::ReportableStageV1;

    use super::super::{
        AttemptAuthorityV1, AttemptFragmentRoleV1, DeveloperPresentationV1, OrchestraDecisionV1,
        ReportEvidence, ReportEvidenceReference,
    };
    use super::*;

    fn nonzero(value: u64) -> NonZeroU64 {
        NonZeroU64::new(value).expect("fixture should be nonzero")
    }

    fn reference(order: u64, id: &str) -> ReportEvidenceReference {
        ReportEvidenceReference::new(
            nonzero(order),
            id,
            format!("canonical://record/{id}"),
            Sha256Digest::of_payload(id.as_bytes()),
        )
        .expect("fixture reference should validate")
    }

    fn attempt(role: AttemptFragmentRoleV1, presentation: bool) -> AttemptTimeline {
        let evidence = ReportEvidence::missing("fixture raw evidence is unavailable")
            .expect("fixture evidence should validate");
        let presentation = presentation.then(|| {
            DeveloperPresentationV1::unavailable(
                vec![evidence.clone()],
                "fixture presentation unavailable",
            )
            .expect("fixture presentation should validate")
        });
        AttemptTimeline::new(nonzero(1), vec![evidence], None, presentation, Vec::new())
            .expect("fixture attempt should validate")
            .with_fragment_role(role)
    }

    #[test]
    fn v2_covered_fragments_require_one_matching_authority_owner_and_no_presentation() {
        let authority_record = reference(1, "authority-1");
        let authority = AttemptAuthorityV1::new(
            "cycle-1",
            ReportableStageV1::Stage5,
            nonzero(1),
            "input-owner",
            vec!["input-owner".to_owned(), "input-covered".to_owned()],
            authority_record.clone(),
        )
        .expect("authority should validate");
        let owner = attempt(AttemptFragmentRoleV1::Authority(authority), true);
        let covered_role = AttemptFragmentRoleV1::covered_by(
            "input-owner",
            authority_record.clone(),
        )
        .expect("covered role should validate");
        let covered = attempt(covered_role.clone(), false);
        let valid = [
            AttemptFragment { report_input_key: "input-owner".to_owned(), attempt: &owner },
            AttemptFragment { report_input_key: "input-covered".to_owned(), attempt: &covered },
        ];
        validate_attempt_fragment_group("cycle-1", 5, 1, &valid)
            .expect("one exact owner and covered fragment should validate");

        let no_owner = [AttemptFragment {
            report_input_key: "input-covered".to_owned(),
            attempt: &covered,
        }];
        assert!(validate_attempt_fragment_group("cycle-1", 5, 1, &no_owner).is_err());

        let mismatched = attempt(
            AttemptFragmentRoleV1::covered_by("another-owner", authority_record)
                .expect("covered role should validate structurally"),
            false,
        );
        let wrong_owner = [
            AttemptFragment { report_input_key: "input-owner".to_owned(), attempt: &owner },
            AttemptFragment {
                report_input_key: "input-covered".to_owned(),
                attempt: &mismatched,
            },
        ];
        assert!(validate_attempt_fragment_group("cycle-1", 5, 1, &wrong_owner).is_err());

        let covered_with_presentation = attempt(covered_role, true);
        let duplicate_body = [
            AttemptFragment { report_input_key: "input-owner".to_owned(), attempt: &owner },
            AttemptFragment {
                report_input_key: "input-covered".to_owned(),
                attempt: &covered_with_presentation,
            },
        ];
        assert!(validate_attempt_fragment_group("cycle-1", 5, 1, &duplicate_body).is_err());
    }

    #[test]
    fn development_covered_owner_rejects_covered_decision_log() {
        use crate::canonical_cycle::{JudgmentKind, NextDecision};

        let authority_record = reference(1, "authority-1");
        let authority = AttemptAuthorityV1::new(
            "cycle-1",
            ReportableStageV1::Stage5,
            nonzero(1),
            "input-owner",
            vec!["input-owner".to_owned(), "input-covered".to_owned()],
            authority_record.clone(),
        )
        .unwrap();
        let owner = attempt(AttemptFragmentRoleV1::Authority(authority), true);
        let decision = OrchestraDecisionV1::new(
            JudgmentKind::AcceptedForReview,
            "accepted",
            NextDecision::Enter(crate::canonical_cycle::CanonicalStage::Review),
            reference(2, "decision-1"),
        )
        .unwrap();
        let covered = attempt(
            AttemptFragmentRoleV1::covered_by("input-owner", authority_record).unwrap(),
            false,
        )
        .with_orchestra_decisions(vec![decision.clone()], Some(decision))
        .unwrap();
        let fragments = [
            AttemptFragment { report_input_key: "input-owner".to_owned(), attempt: &owner },
            AttemptFragment { report_input_key: "input-covered".to_owned(), attempt: &covered },
        ];

        assert!(validate_attempt_fragment_group("cycle-1", 5, 1, &fragments).is_err());
    }
}
