//! Project History-backed library read model for a project overview.
//!
//! Membership and ordering are derived only from one strictly replayed
//! [`ProjectHistoryLifecycleV1`]. Report artifact inspection may classify a frozen Stage 9
//! publication as available or unavailable, but it cannot add, remove, or reorder projects,
//! sessions, logical cycles, or segments.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use crate::canonical_evidence::Sha256Digest;
use crate::project_history::{
    CanonicalAnchorV1, CycleSegmentStateV1, LifecyclePhaseV1, ProjectHistoryLifecycleV1,
    Stage9ArtifactSetV1, Stage9SnapshotV1,
};

use super::{ProjectReportValidationError, validate_text};

/// One immutable project overview assembled from the replayed Project History lifecycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectOverview {
    project_id: String,
    logical_cycles: Vec<ProjectOverviewCycle>,
    formal_sessions: Vec<ProjectOverviewFormalSession>,
}

impl ProjectOverview {
    /// Assembles membership and sequence exclusively from Project History lifecycle state.
    ///
    /// The inspector is called exactly once for each Stage 9 snapshot, in project logical-cycle
    /// order. It may only classify that snapshot's derived artifact reference; cycles without a
    /// snapshot are always `NotPublished`.
    ///
    /// Publication inspection is deliberately infallible: one cycle-local artifact failure can
    /// only become that cycle's `Unavailable` node. The returned error is therefore reserved for
    /// contradictory Project History membership or lifecycle relationships.
    pub fn from_lifecycle(
        lifecycle: &ProjectHistoryLifecycleV1,
        mut inspect_publication: impl FnMut(&Stage9SnapshotV1) -> ProjectOverviewPublicationInspection,
    ) -> Result<Self, ProjectReportValidationError> {
        let state = lifecycle.state();
        let project_id = state
            .registered_project_id()
            .ok_or(ProjectReportValidationError::InvalidHierarchy(
                "프로젝트 이력에 등록된 프로젝트가 없습니다",
            ))?
            .to_owned();
        validate_text("project_id", &project_id)?;

        let mut snapshots = BTreeMap::new();
        for snapshot in lifecycle.stage9_snapshots() {
            if snapshot.project_id() != project_id {
                return Err(ProjectReportValidationError::InvalidHierarchy(
                    "Stage 9 상태가 다른 프로젝트에 속합니다",
                ));
            }
            if snapshots.insert(snapshot.triggering_cycle_id().to_owned(), snapshot).is_some() {
                return Err(ProjectReportValidationError::DuplicateHierarchyIdentity(
                    "개요 게시본 싸이클",
                    snapshot.triggering_cycle_id().to_owned(),
                ));
            }
        }

        let cycle_count = state.logical_cycles().len();
        if cycle_count == 0 {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "프로젝트 이력에 논리 싸이클이 없습니다",
            ));
        }
        let mut cycle_references = Vec::with_capacity(cycle_count);
        let mut logical_cycles = Vec::with_capacity(cycle_count);
        let mut cycle_ids = BTreeSet::new();
        let mut cycle_sequences = BTreeSet::new();
        for (index, cycle) in state.logical_cycles().iter().enumerate() {
            let reference = ProjectOverviewCycleReference::from_lifecycle(
                cycle.logical_cycle_id(),
                cycle.project_cycle_sequence(),
            )?;
            if !cycle_ids.insert(reference.logical_cycle_id().to_owned()) {
                return Err(ProjectReportValidationError::DuplicateHierarchyIdentity(
                    "개요 논리 싸이클",
                    reference.logical_cycle_id().to_owned(),
                ));
            }
            if !cycle_sequences.insert(reference.project_cycle_sequence().get()) {
                return Err(ProjectReportValidationError::DuplicateHierarchySequence(
                    "개요 논리 싸이클",
                    reference.project_cycle_sequence().get(),
                ));
            }
            let publication = match snapshots.remove(reference.logical_cycle_id()) {
                Some(snapshot) => {
                    let publication_reference =
                        ProjectOverviewPublicationReference::from_stage9_snapshot(snapshot);
                    match inspect_publication(snapshot).unavailable_reason {
                        None => {
                            ProjectOverviewPublicationAvailability::Available(publication_reference)
                        }
                        Some(reason) => ProjectOverviewPublicationAvailability::Unavailable {
                            reference: publication_reference,
                            reason: reason.to_owned(),
                        },
                    }
                }
                None => ProjectOverviewPublicationAvailability::NotPublished,
            };
            let status = if index + 1 == cycle_count {
                ProjectOverviewCycleStatus::from(lifecycle.phase())
            } else {
                ProjectOverviewCycleStatus::TerminalBound
            };
            cycle_references.push(reference.clone());
            logical_cycles.push(ProjectOverviewCycle { reference, status, publication });
        }
        if !snapshots.is_empty() {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "Stage 9 상태가 등록되지 않은 논리 싸이클을 참조합니다",
            ));
        }

        let mut formal_sessions = Vec::with_capacity(state.formal_sessions().len());
        let mut session_ids = BTreeSet::new();
        let mut session_sequences = BTreeSet::new();
        let mut represented_segment_ids = BTreeSet::new();
        for session in state.formal_sessions() {
            validate_text("runtime_session_id", session.runtime_session_id())?;
            let sequence = nonzero(
                session.project_session_sequence(),
                "프로젝트 이력에 0인 정식 세션 순번이 있습니다",
            )?;
            if !session_ids.insert(session.runtime_session_id().to_owned()) {
                return Err(ProjectReportValidationError::DuplicateHierarchyIdentity(
                    "개요 정식 세션",
                    session.runtime_session_id().to_owned(),
                ));
            }
            if !session_sequences.insert(sequence.get()) {
                return Err(ProjectReportValidationError::DuplicateHierarchySequence(
                    "개요 정식 세션",
                    sequence.get(),
                ));
            }

            let mut cycle_relationships = Vec::new();
            for cycle_reference in &cycle_references {
                let mut segments = state
                    .segments()
                    .iter()
                    .filter(|segment| {
                        segment.runtime_session_id() == session.runtime_session_id()
                            && segment.logical_cycle_id() == cycle_reference.logical_cycle_id()
                    })
                    .map(ProjectOverviewSegmentRelationship::from_lifecycle)
                    .collect::<Result<Vec<_>, _>>()?;
                segments.sort_by_key(|segment| segment.cycle_segment_sequence());
                if segments.is_empty() {
                    continue;
                }
                for segment in &segments {
                    if !represented_segment_ids.insert(segment.segment_id().to_owned()) {
                        return Err(ProjectReportValidationError::DuplicateHierarchyIdentity(
                            "개요 구간",
                            segment.segment_id().to_owned(),
                        ));
                    }
                }
                cycle_relationships
                    .push(ProjectOverviewSessionCycle { cycle: cycle_reference.clone(), segments });
            }
            formal_sessions.push(ProjectOverviewFormalSession {
                runtime_session_id: session.runtime_session_id().to_owned(),
                project_session_sequence: sequence,
                cycle_relationships,
            });
        }
        if represented_segment_ids.len() != state.segments().len() {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "프로젝트 이력 구간이 등록된 세션·싸이클에 속하지 않습니다",
            ));
        }
        for cycle in &cycle_references {
            if !formal_sessions.iter().any(|session| {
                session
                    .cycle_relationships()
                    .iter()
                    .any(|relationship| relationship.cycle() == cycle)
            }) {
                return Err(ProjectReportValidationError::InvalidHierarchy(
                    "프로젝트 이력 논리 싸이클에 세션 구간이 없습니다",
                ));
            }
        }

        Ok(Self { project_id, logical_cycles, formal_sessions })
    }

    /// Returns the Project History-owned project identity.
    #[must_use]
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    /// Returns every logical cycle exactly once in Project History sequence.
    #[must_use]
    pub fn logical_cycles(&self) -> &[ProjectOverviewCycle] {
        &self.logical_cycles
    }

    /// Returns every formal session in Project History sequence.
    #[must_use]
    pub fn formal_sessions(&self) -> &[ProjectOverviewFormalSession] {
        &self.formal_sessions
    }
}

/// Stable logical-cycle identity reused under every related formal session.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProjectOverviewCycleReference {
    logical_cycle_id: String,
    project_cycle_sequence: NonZeroU64,
}

impl ProjectOverviewCycleReference {
    fn from_lifecycle(
        logical_cycle_id: &str,
        project_cycle_sequence: u64,
    ) -> Result<Self, ProjectReportValidationError> {
        validate_text("logical_cycle_id", logical_cycle_id)?;
        Ok(Self {
            logical_cycle_id: logical_cycle_id.to_owned(),
            project_cycle_sequence: nonzero(
                project_cycle_sequence,
                "프로젝트 이력에 0인 논리 싸이클 순번이 있습니다",
            )?,
        })
    }

    /// Returns the durable logical-cycle identity.
    #[must_use]
    pub fn logical_cycle_id(&self) -> &str {
        &self.logical_cycle_id
    }

    /// Returns the project-local logical-cycle sequence.
    #[must_use]
    pub const fn project_cycle_sequence(&self) -> NonZeroU64 {
        self.project_cycle_sequence
    }
}

/// Explicit overview status for one logical cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProjectOverviewCycleStatus {
    /// The latest cycle may accept formal work.
    Active,
    /// The latest cycle is waiting for a continuation.
    Paused,
    /// The latest cycle has frozen its Stage 9 publication.
    Published,
    /// The latest cycle has frozen Stage 10 preparation but is not Stop-bound.
    TerminalPrepared,
    /// The cycle is terminally Stop-bound.
    TerminalBound,
}

impl From<LifecyclePhaseV1> for ProjectOverviewCycleStatus {
    fn from(value: LifecyclePhaseV1) -> Self {
        match value {
            LifecyclePhaseV1::Active => Self::Active,
            LifecyclePhaseV1::Paused => Self::Paused,
            LifecyclePhaseV1::Published => Self::Published,
            LifecyclePhaseV1::TerminalPrepared => Self::TerminalPrepared,
            LifecyclePhaseV1::TerminalBound => Self::TerminalBound,
        }
    }
}

/// One logical cycle and its independently inspected Stage 9 publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectOverviewCycle {
    reference: ProjectOverviewCycleReference,
    status: ProjectOverviewCycleStatus,
    publication: ProjectOverviewPublicationAvailability,
}

impl ProjectOverviewCycle {
    /// Returns the Project History-owned cycle reference.
    #[must_use]
    pub const fn reference(&self) -> &ProjectOverviewCycleReference {
        &self.reference
    }

    /// Returns the explicit lifecycle-derived cycle status.
    #[must_use]
    pub const fn status(&self) -> ProjectOverviewCycleStatus {
        self.status
    }

    /// Returns this cycle's independent publication availability node.
    #[must_use]
    pub const fn publication(&self) -> &ProjectOverviewPublicationAvailability {
        &self.publication
    }
}

/// Exact immutable publication facts derived only from a Project History Stage 9 snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectOverviewPublicationReference {
    publication_id: String,
    renderer_format_version: u16,
    artifact_set: Stage9ArtifactSetV1,
    artifact_set_hash: Sha256Digest,
    report_close_anchor: CanonicalAnchorV1,
    input_snapshot_hash: Sha256Digest,
}

impl ProjectOverviewPublicationReference {
    /// Derives the exact overview reference from one validated Stage 9 snapshot.
    #[must_use]
    pub fn from_stage9_snapshot(snapshot: &Stage9SnapshotV1) -> Self {
        Self {
            publication_id: snapshot.publication_id().to_owned(),
            renderer_format_version: snapshot.renderer_format_version(),
            artifact_set: snapshot.artifact_set().clone(),
            artifact_set_hash: snapshot.artifact_set().aggregate_digest(),
            report_close_anchor: snapshot.report_close_anchor().clone(),
            input_snapshot_hash: snapshot.input_snapshot_hash(),
        }
    }

    /// Returns the deterministic Stage 9 publication identity.
    #[must_use]
    pub fn publication_id(&self) -> &str {
        &self.publication_id
    }

    /// Returns the renderer format frozen into the Stage 9 snapshot.
    #[must_use]
    pub const fn renderer_format_version(&self) -> u16 {
        self.renderer_format_version
    }

    /// Returns the exact expected fixed artifact set.
    #[must_use]
    pub const fn artifact_set(&self) -> &Stage9ArtifactSetV1 {
        &self.artifact_set
    }

    /// Returns the aggregate hash of the fixed artifact set.
    #[must_use]
    pub const fn artifact_set_hash(&self) -> Sha256Digest {
        self.artifact_set_hash
    }

    /// Returns the exact canonical `ReportClose` anchor.
    #[must_use]
    pub const fn report_close_anchor(&self) -> &CanonicalAnchorV1 {
        &self.report_close_anchor
    }

    /// Returns the hash of the ordered Stage 9 input set.
    #[must_use]
    pub const fn input_snapshot_hash(&self) -> Sha256Digest {
        self.input_snapshot_hash
    }
}

/// Artifact availability for exactly one registered logical cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectOverviewPublicationAvailability {
    /// Project History has no Stage 9 snapshot for this cycle.
    NotPublished,
    /// All frozen artifact paths and hashes verified independently.
    Available(ProjectOverviewPublicationReference),
    /// A Stage 9 snapshot exists, but its own artifact verification failed.
    Unavailable {
        /// Exact facts preserved from the Stage 9 snapshot despite artifact failure.
        reference: ProjectOverviewPublicationReference,
        /// Stable validated reason for this cycle-local failure.
        reason: String,
    },
}

impl ProjectOverviewPublicationAvailability {
    /// Returns the Stage 9 reference for either published state.
    #[must_use]
    pub const fn reference(&self) -> Option<&ProjectOverviewPublicationReference> {
        match self {
            Self::NotPublished => None,
            Self::Available(reference) | Self::Unavailable { reference, .. } => Some(reference),
        }
    }

    /// Returns a reason only for an unavailable frozen publication.
    #[must_use]
    pub fn unavailable_reason(&self) -> Option<&str> {
        match self {
            Self::Unavailable { reason, .. } => Some(reason),
            Self::NotPublished | Self::Available(_) => None,
        }
    }
}

/// Checked result supplied by the outer artifact inspector for one Stage 9 snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectOverviewPublicationInspection {
    unavailable_reason: Option<&'static str>,
}

impl ProjectOverviewPublicationInspection {
    /// Reports that the snapshot's own artifact set verified exactly.
    #[must_use]
    pub const fn available() -> Self {
        Self { unavailable_reason: None }
    }

    /// Reports that the publication identifier in Project History is not canonical.
    #[must_use]
    pub const fn unavailable_noncanonical_publication_id() -> Self {
        Self::unavailable("게시본 식별자가 정식 값이 아닙니다")
    }

    /// Reports that the opened artifact receipt differs from the Stage 9 snapshot.
    #[must_use]
    pub const fn unavailable_receipt_mismatch() -> Self {
        Self::unavailable("게시본 산출물 수신이 Stage 9 상태와 다릅니다")
    }

    /// Reports an invalid identifier or artifact expectation at the artifact-store boundary.
    #[must_use]
    pub const fn unavailable_invalid_expectation() -> Self {
        Self::unavailable("게시본 식별자 또는 예상 산출물이 올바르지 않습니다")
    }

    /// Reports rejection of the publication artifact path boundary.
    #[must_use]
    pub const fn unavailable_unsafe_path() -> Self {
        Self::unavailable("게시본 산출물 경로의 안전 경계 검증 실패")
    }

    /// Reports publication artifact bytes that differ from the Stage 9 snapshot.
    #[must_use]
    pub const fn unavailable_artifact_drift() -> Self {
        Self::unavailable("게시본 산출물 바이트가 Stage 9 상태와 다릅니다")
    }

    /// Reports a publication artifact set that cannot be read.
    #[must_use]
    pub const fn unavailable_missing_or_unreadable() -> Self {
        Self::unavailable("게시본 산출물 집합이 없거나 읽을 수 없습니다")
    }

    /// Reports an artifact verification protocol failure.
    #[must_use]
    pub const fn unavailable_verification_failure() -> Self {
        Self::unavailable("게시본 산출물 검증 실패")
    }

    const fn unavailable(reason: &'static str) -> Self {
        Self { unavailable_reason: Some(reason) }
    }
}

/// One formal runtime session and its session-local cycle/segment relationships.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectOverviewFormalSession {
    runtime_session_id: String,
    project_session_sequence: NonZeroU64,
    cycle_relationships: Vec<ProjectOverviewSessionCycle>,
}

impl ProjectOverviewFormalSession {
    /// Returns the durable runtime-session identity.
    #[must_use]
    pub fn runtime_session_id(&self) -> &str {
        &self.runtime_session_id
    }

    /// Returns the project-local formal-session sequence.
    #[must_use]
    pub const fn project_session_sequence(&self) -> NonZeroU64 {
        self.project_session_sequence
    }

    /// Returns only logical cycles with one or more segments in this session.
    #[must_use]
    pub fn cycle_relationships(&self) -> &[ProjectOverviewSessionCycle] {
        &self.cycle_relationships
    }
}

/// The same logical-cycle reference paired with only this session's segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectOverviewSessionCycle {
    cycle: ProjectOverviewCycleReference,
    segments: Vec<ProjectOverviewSegmentRelationship>,
}

impl ProjectOverviewSessionCycle {
    /// Returns the same project-level logical-cycle reference used by every related session.
    #[must_use]
    pub const fn cycle(&self) -> &ProjectOverviewCycleReference {
        &self.cycle
    }

    /// Returns only this session's segment relationships for that logical cycle.
    #[must_use]
    pub fn segments(&self) -> &[ProjectOverviewSegmentRelationship] {
        &self.segments
    }
}

/// One durable segment relationship as retained by Project History state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectOverviewSegmentRelationship {
    segment_id: String,
    session_work_sequence: NonZeroU64,
    cycle_segment_sequence: NonZeroU64,
    continued_from_segment_id: Option<String>,
}

impl ProjectOverviewSegmentRelationship {
    fn from_lifecycle(segment: &CycleSegmentStateV1) -> Result<Self, ProjectReportValidationError> {
        validate_text("segment_id", segment.segment_id())?;
        if let Some(predecessor) = segment.continued_from_segment_id() {
            validate_text("continued_from_segment_id", predecessor)?;
        }
        Ok(Self {
            segment_id: segment.segment_id().to_owned(),
            session_work_sequence: nonzero(
                segment.session_work_sequence(),
                "프로젝트 이력에 0인 세션 작업 순번이 있습니다",
            )?,
            cycle_segment_sequence: nonzero(
                segment.cycle_segment_sequence(),
                "프로젝트 이력에 0인 싸이클 구간 순번이 있습니다",
            )?,
            continued_from_segment_id: segment.continued_from_segment_id().map(str::to_owned),
        })
    }

    /// Returns the durable segment identity.
    #[must_use]
    pub fn segment_id(&self) -> &str {
        &self.segment_id
    }

    /// Returns the work sequence within this formal session.
    #[must_use]
    pub const fn session_work_sequence(&self) -> NonZeroU64 {
        self.session_work_sequence
    }

    /// Returns the segment sequence within this logical cycle.
    #[must_use]
    pub const fn cycle_segment_sequence(&self) -> NonZeroU64 {
        self.cycle_segment_sequence
    }

    /// Returns the exact immediate predecessor for a continuation segment.
    #[must_use]
    pub fn continued_from_segment_id(&self) -> Option<&str> {
        self.continued_from_segment_id.as_deref()
    }
}

fn nonzero(value: u64, detail: &'static str) -> Result<NonZeroU64, ProjectReportValidationError> {
    NonZeroU64::new(value).ok_or(ProjectReportValidationError::InvalidHierarchy(detail))
}

#[cfg(test)]
mod tests {
    use crate::canonical_evidence::{ProvenanceRef, Sha256Digest};
    use crate::project_history::{
        CanonicalAnchorV1, ContinuationDetectionModeV1, FirstAdmissionBundleV1,
        FirstAdmissionEventKind, FirstAdmissionIdsV1, FirstAdmissionPayloadV1,
        FirstAdmissionReducerInputV1, LifecycleStageV1, ProjectHistoryLifecycleV1,
        ProjectHistoryStateV1, SegmentEntryInputV1, StageAttemptV1,
    };
    use crate::project_history_hash::ProjectEventHashInputV1;

    use super::*;

    const CAPTURED_AT: &str = "2026-08-05T00:00:00+09:00";

    fn anchor(order: u64) -> CanonicalAnchorV1 {
        CanonicalAnchorV1::new(
            format!("record-{order}"),
            order,
            Sha256Digest::of_payload(format!("envelope-{order}").as_bytes()),
            Sha256Digest::of_payload(format!("state-{order}").as_bytes()),
            1,
            Sha256Digest::of_payload(format!("prefix-{order}").as_bytes()),
        )
        .expect("test anchor should validate")
    }

    fn origin() -> ProjectHistoryLifecycleV1 {
        let ids = FirstAdmissionIdsV1::derive("session-1", "turn-1", "cycle-1")
            .expect("test identities should derive");
        let entry = SegmentEntryInputV1::new(
            "record-1",
            1,
            Sha256Digest::of_payload(b"envelope"),
            Sha256Digest::of_payload(b"canonical-after"),
            1,
            Sha256Digest::of_payload(b"prefix"),
        )
        .expect("test entry should validate");
        let payloads = [
            FirstAdmissionPayloadV1::project_registered(
                "exact prompt",
                Sha256Digest::of_payload(b"raw-hook"),
                "/verified/root",
                "root-agent-1",
            )
            .expect("test payload should validate")
            .encode(),
            FirstAdmissionPayloadV1::formal_session_observed(ids.boundary_id())
                .expect("test payload should validate")
                .encode(),
            FirstAdmissionPayloadV1::logical_cycle_opened(entry.clone()).encode(),
        ];
        let reducers = [
            FirstAdmissionReducerInputV1::project_registered(ids.project_id())
                .expect("test reducer should validate"),
            FirstAdmissionReducerInputV1::formal_session_observed(ids.project_id(), "session-1")
                .expect("test reducer should validate"),
            FirstAdmissionReducerInputV1::logical_cycle_opened(
                ids.project_id(),
                "session-1",
                "cycle-1",
                ids.origin_segment_id(),
                entry,
            )
            .expect("test reducer should validate"),
        ];
        let state_0 = ProjectHistoryStateV1::genesis();
        let state_1 = state_0
            .apply(ids.project_id(), &reducers[0])
            .expect("project registration should apply");
        let state_2 = state_1
            .apply(ids.project_id(), &reducers[1])
            .expect("session observation should apply");
        let state_3 =
            state_2.apply(ids.project_id(), &reducers[2]).expect("cycle open should apply");
        let states = [state_0, state_1, state_2, state_3];
        let session = ProvenanceRef::Known("session-1".to_owned());
        let turn = ProvenanceRef::Known("turn-1".to_owned());
        let make_event =
            |event_id, order, kind, cycle_id, segment_id, index: usize| ProjectEventHashInputV1 {
                event_id,
                project_order: order,
                event_kind: kind,
                captured_at: CAPTURED_AT,
                runtime_session: &session,
                runtime_turn: &turn,
                logical_cycle_id: cycle_id,
                segment_id,
                before_state_hash: states[index]
                    .digest(ids.project_id())
                    .expect("test state should hash"),
                after_state_hash: states[index + 1]
                    .digest(ids.project_id())
                    .expect("test state should hash"),
                payload: &payloads[index],
            };
        let events = [
            make_event(
                ids.project_registered_event_id(),
                1,
                FirstAdmissionEventKind::ProjectRegistered,
                None,
                None,
                0,
            ),
            make_event(
                ids.formal_session_observed_event_id(),
                2,
                FirstAdmissionEventKind::FormalSessionObserved,
                None,
                None,
                1,
            ),
            make_event(
                ids.logical_cycle_opened_event_id(),
                3,
                FirstAdmissionEventKind::LogicalCycleOpened,
                Some("cycle-1"),
                Some(ids.origin_segment_id()),
                2,
            ),
        ];
        let bundle = FirstAdmissionBundleV1::new(
            ids.project_id(),
            &events,
            [&reducers[0], &reducers[1], &reducers[2]],
            [&states[0], &states[1], &states[2], &states[3]],
        )
        .expect("test first admission should validate");
        ProjectHistoryLifecycleV1::from_first_admission(&bundle)
            .expect("test lifecycle should initialize")
    }

    fn applied(
        lifecycle: &ProjectHistoryLifecycleV1,
        event: &crate::project_history::LifecycleEventV1,
    ) -> ProjectHistoryLifecycleV1 {
        lifecycle.apply(event).expect("test event should apply").into_lifecycle()
    }

    #[test]
    fn lifecycle_factory_reuses_one_cycle_reference_across_session_segments() {
        let active = origin();
        let pause = active
            .pause_segment(
                CAPTURED_AT,
                "source-turn",
                anchor(2),
                anchor(2),
                StageAttemptV1::new(LifecycleStageV1::Stage7, 1)
                    .expect("test progress should validate"),
                "handoff",
                "authority",
            )
            .expect("test pause should build");
        let paused = applied(&active, &pause);
        let observe = paused
            .observe_formal_session(CAPTURED_AT, "session-2", "destination-turn")
            .expect("test session should build");
        let observed = applied(&paused, &observe);
        let continuation = observed
            .continue_cycle(
                CAPTURED_AT,
                "source-turn",
                "session-2",
                "destination-turn",
                anchor(2),
                anchor(2),
                anchor(3),
                StageAttemptV1::new(LifecycleStageV1::Stage7, 1)
                    .expect("test progress should validate"),
                "handoff",
                "authority",
                ContinuationDetectionModeV1::ExplicitPause,
            )
            .expect("test continuation should build");
        let continued = applied(&observed, &continuation);

        let overview = ProjectOverview::from_lifecycle(&continued, |_| {
            panic!("an unpublished lifecycle must not inspect artifacts")
        })
        .expect("overview should assemble");

        assert_eq!(overview.logical_cycles().len(), 1);
        assert_eq!(overview.formal_sessions().len(), 2);
        let first = overview.formal_sessions()[0].cycle_relationships()[0].cycle();
        let second = overview.formal_sessions()[1].cycle_relationships()[0].cycle();
        assert_eq!(first, second);
        assert_eq!(first, overview.logical_cycles()[0].reference());
        assert_eq!(
            overview.formal_sessions()[1].cycle_relationships()[0].segments()[0]
                .continued_from_segment_id(),
            Some(overview.formal_sessions()[0].cycle_relationships()[0].segments()[0].segment_id())
        );
        assert_eq!(
            overview.logical_cycles()[0].publication(),
            &ProjectOverviewPublicationAvailability::NotPublished
        );
    }

    #[test]
    fn unavailable_publication_inspection_uses_only_stable_nonblank_reasons() {
        let inspections = [
            ProjectOverviewPublicationInspection::unavailable_noncanonical_publication_id(),
            ProjectOverviewPublicationInspection::unavailable_receipt_mismatch(),
            ProjectOverviewPublicationInspection::unavailable_invalid_expectation(),
            ProjectOverviewPublicationInspection::unavailable_unsafe_path(),
            ProjectOverviewPublicationInspection::unavailable_artifact_drift(),
            ProjectOverviewPublicationInspection::unavailable_missing_or_unreadable(),
            ProjectOverviewPublicationInspection::unavailable_verification_failure(),
        ];

        for inspection in inspections {
            let reason = inspection
                .unavailable_reason
                .expect("unavailable inspection should contain a reason");
            assert!(!reason.trim().is_empty());
            assert!(!reason.contains('\0'));
        }
    }
}
