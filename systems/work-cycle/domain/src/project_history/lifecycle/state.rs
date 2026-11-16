//! Immutable lifecycle reducer and aggregate replay.

use super::event::MutationV1;
use super::publication_identity::{derive_stage9_publication_id_v1, stage9_input_snapshot_hash_v1};
use super::publication_validation::validate_live_publication_inputs;
use super::{
    CanonicalAnchorV1, ContinuationDetectionModeV1, CycleContinuationProjectionV1,
    IndependentTerminationV1, LifecycleEventKindV1, LifecycleEventV1, OrdinaryLifecycleObservationV1,
    ProjectHistoryLifecycleError, SegmentPauseV1, Stage9ArtifactSetV1, Stage9PublicationInputV1,
    Stage9SnapshotV1, StageAttemptV1, TerminalBoundV1, TerminalPreparationBasisV1,
    TerminalPreparedV1, VERSION,
};
use crate::canonical_evidence::Sha256Digest;
use crate::project_history::{
    ByteReader, CycleSegmentStateV1, FieldReader, FirstAdmissionBundleV1, FormalSessionStateV1,
    LogicalCycleStateV1, ProjectHistoryStateV1, SegmentEntryAnchorStateV1, decode_digest,
    decode_text, decode_u64, derive_continuation_segment_id_v1, derive_origin_segment_id,
    encode_fields, encode_list, ensure_canonical, expect_exact, expect_u16, validate_text,
};

const AGGREGATE_DOMAIN: &[u8] = b"xavi.project-history-lifecycle-aggregate.v1";
const AGGREGATE_DIGEST_DOMAIN: &[u8] = b"xavi.project-history-lifecycle-aggregate-digest.v1";
const REDUCER_DIGEST_DOMAIN: &[u8] = b"xavi.project-history-later-state-digest.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LifecycleApplyMode {
    Live,
    StoredReplay,
}

/// Current lifecycle phase for the latest logical cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecyclePhaseV1 {
    /// A segment may accept ordinary work or an explicit pause.
    Active,
    /// An explicit incomplete pause is waiting for continuation.
    Paused,
    /// Stage 9 input and artifact bytes are frozen.
    Published,
    /// `FinalClose` and final text are frozen, but Stop is not bound.
    TerminalPrepared,
    /// Exact automatic Stop evidence released the cycle association.
    TerminalBound,
    /// A verified independent stop revoked execution, without FinalClose or actual Stop binding.
    IndependentlyTerminated,
}

impl LifecyclePhaseV1 {
    const fn code(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Paused => 2,
            Self::Published => 3,
            Self::TerminalPrepared => 4,
            Self::TerminalBound => 5,
            Self::IndependentlyTerminated => 6,
        }
    }
}

/// Result category for a lifecycle event or typed observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleDispositionV1 {
    /// A new event was reduced.
    Applied,
    /// The exact stored event was replayed without mutation.
    AlreadyPresent,
    /// A typed ordinary observation caused no mutation.
    NoMutation,
}

/// Immutable result of applying or replaying one strict lifecycle event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleApplyV1 {
    lifecycle: ProjectHistoryLifecycleV1,
    disposition: LifecycleDispositionV1,
}

impl LifecycleApplyV1 {
    /// Returns whether the input applied, replayed, or caused no mutation.
    #[must_use]
    pub const fn disposition(&self) -> LifecycleDispositionV1 {
        self.disposition
    }

    /// Borrows the resulting aggregate.
    #[must_use]
    pub const fn lifecycle(&self) -> &ProjectHistoryLifecycleV1 {
        &self.lifecycle
    }

    /// Consumes the result and returns the aggregate.
    #[must_use]
    pub fn into_lifecycle(self) -> ProjectHistoryLifecycleV1 {
        self.lifecycle
    }
}

/// Pure aggregate anchored to an exact validated first-admission bundle and E3 head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectHistoryLifecycleV1 {
    first_admission: FirstAdmissionBundleV1,
    state: ProjectHistoryStateV1,
    phase: LifecyclePhaseV1,
    head_order: u64,
    head_event_hash: Sha256Digest,
    head_state_hash: Sha256Digest,
    segment_entry_turn_ids: Vec<String>,
    pauses: Vec<SegmentPauseV1>,
    continuations: Vec<CycleContinuationProjectionV1>,
    publications: Vec<Stage9SnapshotV1>,
    terminal_preparations: Vec<TerminalPreparedV1>,
    terminal_bounds: Vec<TerminalBoundV1>,
    events: Vec<LifecycleEventV1>,
}

impl ProjectHistoryLifecycleV1 {
    /// Initializes from a fully validated first-admission bundle and its exact E3 head.
    ///
    /// # Errors
    /// Returns an error unless the bundle ends at order 3 with matching state/hash identity.
    pub fn from_first_admission(
        first_admission: &FirstAdmissionBundleV1,
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        let head = first_admission.head();
        let state = first_admission.final_state().clone();
        let origin_event = first_admission
            .events()
            .nth(2)
            .ok_or(ProjectHistoryLifecycleError::InvalidFirstAdmission)?;
        let origin_turn_id = origin_event
            .runtime_turn
            .value()
            .ok_or(ProjectHistoryLifecycleError::InvalidFirstAdmission)?;
        let valid = head.project_order() == 3
            && head.project_id() == first_admission.project_id()
            && state.registered_project_id() == Some(first_admission.project_id())
            && state.formal_sessions().len() == 1
            && state.logical_cycles().len() == 1
            && state.segments().len() == 1
            && state.segment_entry_anchors().len() == 1
            && state.segments()[0].continued_from_segment_id().is_none()
            && state.digest(first_admission.project_id())? == head.state_hash();
        if !valid {
            return Err(ProjectHistoryLifecycleError::InvalidFirstAdmission);
        }
        Ok(Self {
            first_admission: first_admission.clone(),
            state,
            phase: LifecyclePhaseV1::Active,
            head_order: head.project_order(),
            head_event_hash: head.event_hash(),
            head_state_hash: head.state_hash(),
            segment_entry_turn_ids: vec![origin_turn_id.to_owned()],
            pauses: Vec::new(),
            continuations: Vec::new(),
            publications: Vec::new(),
            terminal_preparations: Vec::new(),
            terminal_bounds: Vec::new(),
            events: Vec::new(),
        })
    }

    /// Returns the exact validated first-admission bundle.
    #[must_use]
    pub const fn first_admission(&self) -> &FirstAdmissionBundleV1 {
        &self.first_admission
    }

    /// Returns the current project-history reducer projection.
    #[must_use]
    pub const fn state(&self) -> &ProjectHistoryStateV1 {
        &self.state
    }

    /// Returns the current lifecycle phase.
    #[must_use]
    pub const fn phase(&self) -> LifecyclePhaseV1 {
        self.phase
    }

    /// Returns the current project event order.
    #[must_use]
    pub const fn head_order(&self) -> u64 {
        self.head_order
    }

    /// Returns the current project event hash.
    #[must_use]
    pub const fn head_event_hash(&self) -> Sha256Digest {
        self.head_event_hash
    }

    /// Returns the current reducer-state hash.
    #[must_use]
    pub const fn head_state_hash(&self) -> Sha256Digest {
        self.head_state_hash
    }

    /// Returns all post-admission project events in order.
    #[must_use]
    pub fn events(&self) -> &[LifecycleEventV1] {
        &self.events
    }

    /// Returns immutable continuation crosswalk rows.
    #[must_use]
    pub fn continuations(&self) -> &[CycleContinuationProjectionV1] {
        &self.continuations
    }

    /// Returns all frozen Stage 9 snapshots.
    #[must_use]
    pub fn stage9_snapshots(&self) -> &[Stage9SnapshotV1] {
        &self.publications
    }

    /// Returns the current cycle's terminal preparation, when present.
    #[must_use]
    pub fn current_terminal_prepared(&self) -> Option<&TerminalPreparedV1> {
        matches!(self.phase, LifecyclePhaseV1::TerminalPrepared | LifecyclePhaseV1::TerminalBound)
            .then(|| self.terminal_preparations.last())
            .flatten()
    }

    /// Returns the current cycle's exact terminal binding, when present.
    #[must_use]
    pub fn current_terminal_bound(&self) -> Option<&TerminalBoundV1> {
        (self.phase == LifecyclePhaseV1::TerminalBound)
            .then(|| self.terminal_bounds.last())
            .flatten()
    }

    /// Observes the adapter-authenticated independent exit of this exact predecessor.
    /// The observation's caller/time are not substituted for the original End or Stop.
    ///
    /// # Errors
    /// Rejects another cycle, an invalid cutoff, or an already finalized predecessor.
    pub fn observe_independent_termination(
        &self,
        captured_at: &str,
        runtime_session_id: &str,
        runtime_turn_id: &str,
        termination: IndependentTerminationV1,
    ) -> Result<LifecycleEventV1, ProjectHistoryLifecycleError> {
        self.build_event(captured_at, runtime_session_id, runtime_turn_id,
            MutationV1::IndependentTermination {
                segment_id: self.current_segment()?.segment_id().to_owned(), termination,
            })
    }

    /// Creates the exact next event for one unseen top-level formal session.
    ///
    /// # Errors
    /// Returns an error for a reused session or a lifecycle phase that cannot register a
    /// continuation destination or next-cycle session.
    pub fn observe_formal_session(
        &self,
        captured_at: &str,
        runtime_session_id: &str,
        runtime_turn_id: &str,
    ) -> Result<LifecycleEventV1, ProjectHistoryLifecycleError> {
        self.build_event(
            captured_at,
            runtime_session_id,
            runtime_turn_id,
            MutationV1::ObserveSession {
                runtime_session_id: runtime_session_id.to_owned(),
                project_session_sequence: next_len(self.state.formal_sessions())?,
            },
        )
    }

    /// Creates the exact next explicit pause event without mutating this aggregate.
    ///
    /// # Errors
    /// Returns an error unless the latest cycle and segment are active.
    #[allow(clippy::too_many_arguments)]
    pub fn pause_segment(
        &self,
        captured_at: &str,
        source_turn_id: &str,
        source_exit_anchor: CanonicalAnchorV1,
        source_last_anchor: CanonicalAnchorV1,
        progress: StageAttemptV1,
        reason: &str,
        authority: &str,
    ) -> Result<LifecycleEventV1, ProjectHistoryLifecycleError> {
        let segment = self.current_segment()?;
        let pause = SegmentPauseV1::new(
            segment.logical_cycle_id(),
            segment.segment_id(),
            segment.runtime_session_id(),
            source_turn_id,
            source_exit_anchor,
            source_last_anchor,
            progress,
            reason,
            authority,
        )?;
        self.build_event(
            captured_at,
            segment.runtime_session_id(),
            source_turn_id,
            MutationV1::Pause(pause),
        )
    }

    /// Creates the exact next cross-session continuation event.
    ///
    /// # Errors
    /// Returns an error for a non-immediate predecessor, unknown source or destination,
    /// wrong pause evidence, or an illegal lifecycle phase.
    #[allow(clippy::too_many_arguments)]
    pub fn continue_cycle(
        &self,
        captured_at: &str,
        source_turn_id: &str,
        destination_session_id: &str,
        destination_turn_id: &str,
        source_exit_anchor: CanonicalAnchorV1,
        source_last_anchor: CanonicalAnchorV1,
        destination_entry_anchor: CanonicalAnchorV1,
        progress: StageAttemptV1,
        reason: &str,
        authority: &str,
        detection_mode: ContinuationDetectionModeV1,
    ) -> Result<LifecycleEventV1, ProjectHistoryLifecycleError> {
        if detection_mode == ContinuationDetectionModeV1::LegacyDetectedOnNextSession {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        let source = self.current_segment()?;
        let destination_session = self
            .state
            .formal_sessions()
            .iter()
            .find(|session| session.runtime_session_id() == destination_session_id)
            .ok_or(ProjectHistoryLifecycleError::IllegalTransition)?;
        let destination_segment_id = derive_continuation_segment_id_v1(
            self.project_id(),
            source.logical_cycle_id(),
            source.segment_id(),
            destination_session_id,
            destination_turn_id,
        );
        let projection = CycleContinuationProjectionV1::new(
            source.logical_cycle_id().to_owned(),
            source.segment_id().to_owned(),
            destination_segment_id,
            source.runtime_session_id().to_owned(),
            source_turn_id.to_owned(),
            destination_session_id.to_owned(),
            destination_turn_id.to_owned(),
            destination_session.project_session_sequence(),
            next_session_work_sequence(&self.state, destination_session_id)?,
            next_cycle_segment_sequence(&self.state, source.logical_cycle_id())?,
            source_exit_anchor,
            source_last_anchor,
            destination_entry_anchor,
            progress,
            reason.to_owned(),
            authority.to_owned(),
            detection_mode,
        )?;
        self.build_event(
            captured_at,
            destination_session_id,
            destination_turn_id,
            MutationV1::Continue(projection),
        )
    }

    /// Derives the exact ordered publication-input hash before canonical `ReportClose`.
    ///
    /// # Errors
    /// Returns an error unless the active lifecycle and full ordered input set agree.
    pub fn derive_stage9_input_snapshot_hash(
        &self,
        inputs: &[Stage9PublicationInputV1],
    ) -> Result<Sha256Digest, ProjectHistoryLifecycleError> {
        self.validate_stage9_inputs(inputs)?;
        Ok(stage9_input_snapshot_hash_v1(inputs))
    }

    /// Derives the Stage 9 publication identity before artifact rendering and `ReportClose`.
    ///
    /// # Errors
    /// Returns an error unless the active lifecycle and full ordered input set agree.
    pub fn derive_stage9_publication_id(
        &self,
        inputs: &[Stage9PublicationInputV1],
        asset_version: Sha256Digest,
    ) -> Result<String, ProjectHistoryLifecycleError> {
        let segment = self.validate_stage9_inputs(inputs)?;
        Ok(derive_stage9_publication_id_v1(
            self.project_id(),
            segment.logical_cycle_id(),
            self.head_order,
            self.head_event_hash,
            self.head_state_hash,
            inputs,
            asset_version,
        ))
    }

    /// Creates a Stage 9 publication event whose deterministic snapshot precedes the event itself.
    ///
    /// # Errors
    /// Returns an error unless the active current segment, full input set, artifacts, and exact
    /// canonical `ReportClose` anchor agree.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_stage9(
        &self,
        captured_at: &str,
        runtime_session_id: &str,
        runtime_turn_id: &str,
        artifact_set: Stage9ArtifactSetV1,
        report_close_anchor: CanonicalAnchorV1,
        inputs: Vec<Stage9PublicationInputV1>,
    ) -> Result<LifecycleEventV1, ProjectHistoryLifecycleError> {
        let segment = self.validate_stage9_inputs(&inputs)?;
        let snapshot = Stage9SnapshotV1::new(
            self.project_id(),
            segment.logical_cycle_id(),
            self.head_order,
            self.head_event_hash,
            self.head_state_hash,
            artifact_set,
            report_close_anchor,
            self.state.clone(),
            inputs,
        )?;
        self.build_event(
            captured_at,
            runtime_session_id,
            runtime_turn_id,
            MutationV1::Publish { segment_id: segment.segment_id().to_owned(), snapshot },
        )
    }

    /// Reopens only a published current segment; final preparation and Stop remain terminal.
    pub fn reopen_report(
        &self, captured_at: &str, runtime_session_id: &str, runtime_turn_id: &str,
        transition: CanonicalAnchorV1,
    ) -> Result<LifecycleEventV1, ProjectHistoryLifecycleError> {
        let segment = self.current_segment()?;
        let publication = self.publications.last().ok_or(ProjectHistoryLifecycleError::IllegalTransition)?;
        self.build_event(captured_at, runtime_session_id, runtime_turn_id, MutationV1::Reopen {
            logical_cycle_id: segment.logical_cycle_id().into(), segment_id: segment.segment_id().into(),
            publication_id: publication.publication_id().into(), transition,
        })
    }

    fn validate_stage9_inputs(
        &self,
        inputs: &[Stage9PublicationInputV1],
    ) -> Result<&CycleSegmentStateV1, ProjectHistoryLifecycleError> {
        let segment = self.current_segment()?;
        if self.phase != LifecyclePhaseV1::Active {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        validate_live_publication_inputs(&self.state, segment.logical_cycle_id(), inputs)?;
        Ok(segment)
    }

    /// Creates Stage 10 preparation with exact `FinalClose` and frozen final-text hash.
    ///
    /// # Errors
    /// Returns an error unless Stage 9 is frozen for the current cycle.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_terminal(
        &self,
        captured_at: &str,
        runtime_session_id: &str,
        runtime_turn_id: &str,
        prepared_id: &str,
        final_close_anchor: CanonicalAnchorV1,
        frozen_final_text: &str,
    ) -> Result<LifecycleEventV1, ProjectHistoryLifecycleError> {
        validate_text("frozen_final_text", frozen_final_text)?;
        let segment = self.current_segment()?;
        let publication =
            self.publications.last().ok_or(ProjectHistoryLifecycleError::IllegalTransition)?;
        let prepared = TerminalPreparedV1::new(
            prepared_id,
            publication.publication_id(),
            segment.logical_cycle_id(),
            final_close_anchor,
            Sha256Digest::of_payload(frozen_final_text.as_bytes()),
        )?;
        self.build_event(
            captured_at,
            runtime_session_id,
            runtime_turn_id,
            MutationV1::Prepare { segment_id: segment.segment_id().to_owned(), prepared },
        )
    }

    /// Creates a user-authorized non-success terminal preparation without a false publication.
    ///
    /// # Errors
    /// Returns an error unless the latest logical cycle remains active and the blocking judgment
    /// precedes the exact canonical non-success `FinalClose` anchor.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_non_success_terminal(
        &self,
        captured_at: &str,
        runtime_session_id: &str,
        runtime_turn_id: &str,
        prepared_id: &str,
        final_close_anchor: CanonicalAnchorV1,
        frozen_final_text: &str,
        blocking_judgment_anchor: CanonicalAnchorV1,
        authorization: &str,
        reason: &str,
    ) -> Result<LifecycleEventV1, ProjectHistoryLifecycleError> {
        validate_text("frozen_final_text", frozen_final_text)?;
        let segment = self.current_segment()?;
        let prepared = TerminalPreparedV1::new_non_success(
            prepared_id,
            segment.logical_cycle_id(),
            final_close_anchor,
            Sha256Digest::of_payload(frozen_final_text.as_bytes()),
            blocking_judgment_anchor,
            authorization,
            reason,
        )?;
        self.build_event(
            captured_at,
            runtime_session_id,
            runtime_turn_id,
            MutationV1::Prepare { segment_id: segment.segment_id().to_owned(), prepared },
        )
    }

    /// Creates a generic user-requested terminal preparation for the latest nonterminal cycle.
    ///
    /// # Errors
    /// Returns an error unless the latest logical cycle is active, paused, or published; the exact
    /// authorization is nonblank; and the canonical `FinalClose` follows the current segment entry.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_user_terminated_terminal(
        &self,
        captured_at: &str,
        runtime_session_id: &str,
        runtime_turn_id: &str,
        prepared_id: &str,
        final_close_anchor: CanonicalAnchorV1,
        frozen_final_text: &str,
        authorization: &str,
    ) -> Result<LifecycleEventV1, ProjectHistoryLifecycleError> {
        validate_text("frozen_final_text", frozen_final_text)?;
        let segment = self.current_segment()?;
        let prepared = TerminalPreparedV1::new_user_terminated(
            prepared_id,
            segment.logical_cycle_id(),
            final_close_anchor,
            Sha256Digest::of_payload(frozen_final_text.as_bytes()),
            authorization,
        )?;
        self.build_event(
            captured_at,
            runtime_session_id,
            runtime_turn_id,
            MutationV1::Prepare { segment_id: segment.segment_id().to_owned(), prepared },
        )
    }

    /// Creates a failure terminal preparation for the latest nonterminal cycle.
    ///
    /// # Errors
    /// Returns an error unless the latest logical cycle is active, paused, or published; the exact
    /// reason is nonblank; and the canonical `FinalClose` follows the current segment entry.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_failure_terminated_terminal(
        &self,
        captured_at: &str,
        runtime_session_id: &str,
        runtime_turn_id: &str,
        prepared_id: &str,
        final_close_anchor: CanonicalAnchorV1,
        frozen_final_text: &str,
        reason: &str,
    ) -> Result<LifecycleEventV1, ProjectHistoryLifecycleError> {
        validate_text("frozen_final_text", frozen_final_text)?;
        let segment = self.current_segment()?;
        let prepared = TerminalPreparedV1::new_failure_terminated(
            prepared_id,
            segment.logical_cycle_id(),
            final_close_anchor,
            Sha256Digest::of_payload(frozen_final_text.as_bytes()),
            reason,
        )?;
        self.build_event(
            captured_at,
            runtime_session_id,
            runtime_turn_id,
            MutationV1::Prepare { segment_id: segment.segment_id().to_owned(), prepared },
        )
    }

    /// Records an explicit Stage 3 plan-change terminal basis.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_plan_change_terminated_terminal(
        &self,
        captured_at: &str,
        runtime_session_id: &str,
        runtime_turn_id: &str,
        prepared_id: &str,
        final_close_anchor: CanonicalAnchorV1,
        frozen_final_text: &str,
        reason: &str,
    ) -> Result<LifecycleEventV1, ProjectHistoryLifecycleError> {
        validate_text("frozen_final_text", frozen_final_text)?;
        let segment = self.current_segment()?;
        let prepared = TerminalPreparedV1::new_plan_change_terminated(
            prepared_id,
            segment.logical_cycle_id(),
            final_close_anchor,
            Sha256Digest::of_payload(frozen_final_text.as_bytes()),
            reason,
        )?;
        self.build_event(
            captured_at,
            runtime_session_id,
            runtime_turn_id,
            MutationV1::Prepare { segment_id: segment.segment_id().to_owned(), prepared },
        )
    }

    /// Creates structural terminal binding from the durable terminal preparation.
    ///
    /// # Errors
    /// Returns an error for a wrong preparation, anchor, cycle, or nonterminal phase.
    pub fn bind_terminal_structural(
        &self,
        captured_at: &str,
        runtime_session_id: &str,
        runtime_turn_id: &str,
        terminal_anchor: CanonicalAnchorV1,
    ) -> Result<LifecycleEventV1, ProjectHistoryLifecycleError> {
        let segment = self.current_segment()?;
        let prepared = self
            .terminal_preparations
            .last()
            .ok_or(ProjectHistoryLifecycleError::IllegalTransition)?;
        if self.phase != LifecyclePhaseV1::TerminalPrepared
            || prepared.logical_cycle_id() != segment.logical_cycle_id()
            || prepared.final_close_anchor() != &terminal_anchor
        {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        let bound = TerminalBoundV1::new(
            prepared.prepared_id(),
            prepared.logical_cycle_id(),
            runtime_session_id,
            runtime_turn_id,
            terminal_anchor,
            prepared.frozen_final_text_sha256(),
        )?;
        self.build_event(
            captured_at,
            runtime_session_id,
            runtime_turn_id,
            MutationV1::Bind { segment_id: segment.segment_id().to_owned(), bound },
        )
    }

    /// Compatibility entrypoint for callers compiled against the former delivery-message API.
    ///
    /// The delivery message is not terminal authority and is intentionally ignored.
    ///
    /// # Errors
    /// Returns an error for a wrong preparation, anchor, cycle, or nonterminal phase.
    pub fn bind_terminal(
        &self,
        captured_at: &str,
        runtime_session_id: &str,
        runtime_turn_id: &str,
        terminal_anchor: CanonicalAnchorV1,
        _delivery_message: &str,
    ) -> Result<LifecycleEventV1, ProjectHistoryLifecycleError> {
        self.bind_terminal_structural(
            captured_at,
            runtime_session_id,
            runtime_turn_id,
            terminal_anchor,
        )
    }

    /// Creates a later logical-cycle open only after exact terminal binding.
    ///
    /// # Errors
    /// Returns an error unless the prior cycle is bound and the session is known.
    pub fn open_next_cycle(
        &self,
        captured_at: &str,
        runtime_session_id: &str,
        runtime_turn_id: &str,
        logical_cycle_id: &str,
        entry_anchor: CanonicalAnchorV1,
    ) -> Result<LifecycleEventV1, ProjectHistoryLifecycleError> {
        let segment_id =
            derive_origin_segment_id(self.project_id(), logical_cycle_id, runtime_session_id);
        self.build_event(
            captured_at,
            runtime_session_id,
            runtime_turn_id,
            MutationV1::OpenCycle {
                logical_cycle_id: logical_cycle_id.to_owned(),
                segment_id,
                entry_anchor,
            },
        )
    }

    /// Applies a strict event or returns exact replay without mutation.
    ///
    /// # Errors
    /// Returns an error for conflicts, gaps, wrong hashes, or illegal transitions.
    pub fn apply(
        &self,
        event: &LifecycleEventV1,
    ) -> Result<LifecycleApplyV1, ProjectHistoryLifecycleError> {
        self.apply_with_mode(event, LifecycleApplyMode::Live)
    }

    /// Replays one exact event from a previously stored project-history prefix.
    ///
    /// # Errors
    /// Returns an error for conflicts, gaps, wrong hashes, invalid stored codecs, or illegal
    /// transitions.
    pub fn replay_stored(
        &self,
        event: &LifecycleEventV1,
    ) -> Result<LifecycleApplyV1, ProjectHistoryLifecycleError> {
        self.apply_with_mode(event, LifecycleApplyMode::StoredReplay)
    }

    fn apply_with_mode(
        &self,
        event: &LifecycleEventV1,
        mode: LifecycleApplyMode,
    ) -> Result<LifecycleApplyV1, ProjectHistoryLifecycleError> {
        validate_mutation_for_mode(event.mutation(), mode)?;
        if let Some(stored) =
            self.events.iter().find(|stored| stored.event_id() == event.event_id())
        {
            if stored.encode() == event.encode() {
                return Ok(LifecycleApplyV1 {
                    lifecycle: self.clone(),
                    disposition: LifecycleDispositionV1::AlreadyPresent,
                });
            }
            return Err(ProjectHistoryLifecycleError::ConflictingReplay);
        }
        if event.project_id() != self.project_id()
            || self.head_order.checked_add(1) != Some(event.project_order())
            || event.previous_event_hash() != self.head_event_hash
            || event.before_state_hash() != self.head_state_hash
        {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        let mut next = self.clone();
        next.reduce(event.mutation(), event.runtime_session_id(), event.runtime_turn_id())?;
        let after_state_hash = next.reducer_state_digest();
        if after_state_hash != event.after_state_hash() {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        next.head_order = event.project_order();
        next.head_event_hash = event.hash();
        next.head_state_hash = after_state_hash;
        next.events.push(event.clone());
        Ok(LifecycleApplyV1 { lifecycle: next, disposition: LifecycleDispositionV1::Applied })
    }

    /// Observes an ordinary boundary or a Stage row without cloning or mutating this aggregate.
    ///
    /// # Errors
    /// Returns an error when a Stage row references an unknown cycle/segment pair.
    pub fn observe(
        &self,
        observation: &OrdinaryLifecycleObservationV1,
    ) -> Result<LifecycleDispositionV1, ProjectHistoryLifecycleError> {
        if let OrdinaryLifecycleObservationV1::StageRow(row) = observation {
            let known_segment = self.state.segments().iter().any(|segment| {
                segment.logical_cycle_id() == row.logical_cycle_id()
                    && segment.segment_id() == row.segment_id()
            });
            if !known_segment {
                return Err(ProjectHistoryLifecycleError::IllegalTransition);
            }
        }
        Ok(LifecycleDispositionV1::NoMutation)
    }

    /// Encodes strict aggregate bytes anchored to the supplied first admission.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode_fields(&[
            AGGREGATE_DOMAIN,
            &VERSION.to_be_bytes(),
            self.project_id().as_bytes(),
            &self.first_admission.head().project_order().to_be_bytes(),
            self.first_admission.head().event_hash().as_bytes(),
            self.first_admission.head().state_hash().as_bytes(),
            &encode_list(self.events.iter().map(LifecycleEventV1::encode)),
        ])
    }

    /// Decodes strict aggregate bytes by replaying from the exact supplied origin bundle.
    ///
    /// # Errors
    /// Returns an error for a different origin, malformed bytes, or any replay failure.
    pub fn decode(
        first_admission: &FirstAdmissionBundleV1,
        bytes: &[u8],
    ) -> Result<Self, ProjectHistoryLifecycleError> {
        let mut reader = FieldReader::new(bytes);
        expect_exact(reader.field(1)?, AGGREGATE_DOMAIN)?;
        expect_u16(reader.field(2)?, VERSION)?;
        let project_id = decode_text("project_id", reader.field(3)?)?;
        let origin_order = decode_u64(reader.field(4)?)?;
        let origin_event_hash = decode_digest(reader.field(5)?)?;
        let origin_state_hash = decode_digest(reader.field(6)?)?;
        let events = decode_events(reader.field(7)?)?;
        reader.finish()?;
        let origin = first_admission.head();
        if project_id != first_admission.project_id()
            || origin_order != origin.project_order()
            || origin_event_hash != origin.event_hash()
            || origin_state_hash != origin.state_hash()
        {
            return Err(ProjectHistoryLifecycleError::InvalidFirstAdmission);
        }
        let mut value = Self::from_first_admission(first_admission)?;
        for event in events {
            value = value.replay_stored(&event)?.into_lifecycle();
        }
        ensure_canonical(bytes, &value.encode())?;
        Ok(value)
    }

    /// Returns a digest of strict aggregate bytes.
    #[must_use]
    pub fn digest(&self) -> Sha256Digest {
        Sha256Digest::of_payload(&encode_fields(&[
            AGGREGATE_DIGEST_DOMAIN,
            &VERSION.to_be_bytes(),
            &self.encode(),
        ]))
    }

    fn project_id(&self) -> &str {
        self.state.registered_project_id().expect("validated project")
    }

    fn current_segment(&self) -> Result<&CycleSegmentStateV1, ProjectHistoryLifecycleError> {
        self.state.segments().last().ok_or(ProjectHistoryLifecycleError::IllegalTransition)
    }

    /// A session observation whose work boundary has not yet been committed.
    /// Independent termination ends that old pending boundary without deleting its observation.
    #[must_use]
    pub fn pending_formal_session(&self) -> Option<(&str, &str)> {
        let event = self.events.last()?;
        let MutationV1::ObserveSession { runtime_session_id, project_session_sequence } =
            event.mutation()
        else {
            return None;
        };
        let session = self.state.formal_sessions().iter().find(|session| {
            session.runtime_session_id() == runtime_session_id
                && session.project_session_sequence() == *project_session_sequence
        })?;
        if self
            .state
            .segments()
            .iter()
            .any(|segment| segment.runtime_session_id() == runtime_session_id)
        {
            return None;
        }
        Some((session.runtime_session_id(), event.runtime_turn_id()))
    }

    fn build_event(
        &self,
        captured_at: &str,
        runtime_session_id: &str,
        runtime_turn_id: &str,
        mutation: MutationV1,
    ) -> Result<LifecycleEventV1, ProjectHistoryLifecycleError> {
        validate_mutation_for_mode(&mutation, LifecycleApplyMode::Live)?;
        let mut candidate = self.clone();
        candidate.reduce(&mutation, runtime_session_id, runtime_turn_id)?;
        LifecycleEventV1::new(
            self.project_id(),
            self.head_order
                .checked_add(1)
                .ok_or(ProjectHistoryLifecycleError::IllegalTransition)?,
            captured_at,
            runtime_session_id,
            runtime_turn_id,
            self.head_event_hash,
            self.head_state_hash,
            candidate.reducer_state_digest(),
            mutation,
        )
    }

    fn reduce(
        &mut self,
        mutation: &MutationV1,
        runtime_session_id: &str,
        runtime_turn_id: &str,
    ) -> Result<(), ProjectHistoryLifecycleError> {
        if let Some((pending_session_id, pending_turn_id)) = self
            .pending_formal_session()
            .map(|(session_id, turn_id)| (session_id.to_owned(), turn_id.to_owned()))
        {
            let consumes_pending = match mutation {
                MutationV1::IndependentTermination { .. } => true,
                MutationV1::ObserveSession { .. }
                    if self.phase == LifecyclePhaseV1::IndependentlyTerminated => true,
                MutationV1::OpenCycle { .. } => {
                    self.phase == LifecyclePhaseV1::IndependentlyTerminated
                        || (runtime_session_id == pending_session_id && runtime_turn_id == pending_turn_id)
                }
                MutationV1::Continue(continuation) => {
                    continuation.destination_session_id() == pending_session_id
                        && continuation.destination_turn_id() == pending_turn_id
                        && runtime_session_id == pending_session_id
                        && runtime_turn_id == pending_turn_id
                }
                _ => false,
            };
            if !consumes_pending {
                return Err(ProjectHistoryLifecycleError::IllegalTransition);
            }
        }
        match mutation {
            MutationV1::IndependentTermination { segment_id, termination } => {
                let segment = self.current_segment()?;
                let entry = self.state.segment_entry_anchors().last()
                    .ok_or(ProjectHistoryLifecycleError::IllegalTransition)?;
                let cutoff = termination.cutoff();
                let fits_cutoff = |anchor: &CanonicalAnchorV1| {
                    anchor.cycle_order() < cutoff.cycle_order() || anchor == cutoff
                };
                if !matches!(self.phase, LifecyclePhaseV1::Active | LifecyclePhaseV1::Paused
                    | LifecyclePhaseV1::Published | LifecyclePhaseV1::TerminalPrepared)
                    || segment.segment_id() != segment_id
                    || segment.logical_cycle_id() != termination.logical_cycle_id()
                    || cutoff.cycle_order() < entry.canonical_cycle_order()
                    || (cutoff.cycle_order() == entry.canonical_cycle_order()
                        && (cutoff.record_id() != entry.canonical_record_id()
                            || cutoff.envelope_hash() != entry.canonical_envelope_hash()
                            || cutoff.after_state_hash() != entry.canonical_after_state_hash()
                            || cutoff.prefix_digest() != entry.canonical_prefix_digest()))
                    || self.publications.iter().any(|snapshot| {
                        snapshot.triggering_cycle_id() == termination.logical_cycle_id()
                            && !fits_cutoff(snapshot.report_close_anchor())
                    })
                    || self.current_terminal_prepared().is_some_and(|prepared|
                        !fits_cutoff(prepared.final_close_anchor()))
                    || self.pauses.iter().any(|pause| pause.segment_id() == segment_id
                        && (!fits_cutoff(pause.source_exit_anchor()) || !fits_cutoff(pause.source_last_anchor())))
                {
                    return Err(ProjectHistoryLifecycleError::IllegalTransition);
                }
                self.phase = LifecyclePhaseV1::IndependentlyTerminated;
                Ok(())
            }
            MutationV1::Reopen { logical_cycle_id, segment_id, publication_id, transition } => {
                let segment = self.current_segment()?;
                let published = self.publications.last().ok_or(ProjectHistoryLifecycleError::IllegalTransition)?;
                if self.phase != LifecyclePhaseV1::Published
                    || segment.logical_cycle_id() != logical_cycle_id
                    || segment.segment_id() != segment_id
                    || segment.runtime_session_id() != runtime_session_id
                    || published.publication_id() != publication_id
                    || transition.cycle_order() <= published.report_close_anchor().cycle_order()
                    || self.events.iter().any(|event| event.logical_cycle_id() == Some(logical_cycle_id)
                        && event.report_revision_anchor().is_some_and(|anchor| anchor.record_id() == transition.record_id()))
                { return Err(ProjectHistoryLifecycleError::IllegalTransition); }
                self.phase = LifecyclePhaseV1::Active;
                Ok(())
            }
            MutationV1::ObserveSession {
                runtime_session_id: observed_session_id,
                project_session_sequence,
            } => self.reduce_observe_session(
                runtime_session_id,
                observed_session_id,
                *project_session_sequence,
            ),
            MutationV1::OpenCycle { logical_cycle_id, segment_id, entry_anchor } => self
                .reduce_open_cycle(
                    runtime_session_id,
                    runtime_turn_id,
                    logical_cycle_id,
                    segment_id,
                    entry_anchor,
                ),
            MutationV1::Pause(pause) => {
                self.reduce_pause(runtime_session_id, runtime_turn_id, pause)
            }
            MutationV1::Continue(continuation) => {
                self.reduce_continuation(runtime_session_id, runtime_turn_id, continuation)
            }
            MutationV1::Publish { segment_id, snapshot } => {
                self.reduce_publication(runtime_session_id, runtime_turn_id, segment_id, snapshot)
            }
            MutationV1::Prepare { segment_id, prepared } => {
                self.reduce_preparation(runtime_session_id, runtime_turn_id, segment_id, prepared)
            }
            MutationV1::Bind { segment_id, bound } => {
                self.reduce_terminal_bound(runtime_session_id, runtime_turn_id, segment_id, bound)
            }
        }
    }

    fn reduce_observe_session(
        &mut self,
        runtime_session_id: &str,
        observed_session_id: &str,
        project_session_sequence: u64,
    ) -> Result<(), ProjectHistoryLifecycleError> {
        if !matches!(
            self.phase,
            LifecyclePhaseV1::Active | LifecyclePhaseV1::Paused | LifecyclePhaseV1::TerminalBound
                | LifecyclePhaseV1::IndependentlyTerminated
        ) || observed_session_id != runtime_session_id
            || (self.pending_formal_session().is_some()
                && self.phase != LifecyclePhaseV1::IndependentlyTerminated)
            || self
                .state
                .formal_sessions()
                .iter()
                .any(|session| session.runtime_session_id() == observed_session_id)
            || project_session_sequence != next_len(self.state.formal_sessions())?
        {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        self.state.formal_sessions.push(FormalSessionStateV1 {
            runtime_session_id: observed_session_id.to_owned(),
            project_session_sequence,
        });
        self.state.validate()?;
        Ok(())
    }

    fn reduce_open_cycle(
        &mut self,
        runtime_session_id: &str,
        runtime_turn_id: &str,
        logical_cycle_id: &str,
        segment_id: &str,
        entry_anchor: &CanonicalAnchorV1,
    ) -> Result<(), ProjectHistoryLifecycleError> {
        let current_session_id = self.current_segment()?.runtime_session_id();
        let opening_session_is_valid = self.phase == LifecyclePhaseV1::IndependentlyTerminated
            || self.pending_formal_session().map_or(
            current_session_id == runtime_session_id,
            |(pending_session_id, pending_turn_id)| {
                pending_session_id == runtime_session_id && pending_turn_id == runtime_turn_id
            },
        );
        if !matches!(self.phase, LifecyclePhaseV1::TerminalBound | LifecyclePhaseV1::IndependentlyTerminated)
            || !opening_session_is_valid
            || !self
                .state
                .formal_sessions()
                .iter()
                .any(|session| session.runtime_session_id() == runtime_session_id)
            || self
                .state
                .logical_cycles()
                .iter()
                .any(|cycle| cycle.logical_cycle_id() == logical_cycle_id)
            || segment_id
                != derive_origin_segment_id(self.project_id(), logical_cycle_id, runtime_session_id)
        {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        let project_cycle_sequence = next_len(self.state.logical_cycles())?;
        self.state.logical_cycles.push(LogicalCycleStateV1 {
            logical_cycle_id: logical_cycle_id.to_owned(),
            project_cycle_sequence,
        });
        self.push_segment(
            runtime_session_id,
            runtime_turn_id,
            logical_cycle_id,
            segment_id,
            None,
            entry_anchor,
        )?;
        self.phase = LifecyclePhaseV1::Active;
        self.state.validate()?;
        Ok(())
    }

    fn reduce_pause(
        &mut self,
        runtime_session_id: &str,
        runtime_turn_id: &str,
        pause: &SegmentPauseV1,
    ) -> Result<(), ProjectHistoryLifecycleError> {
        let segment = self.current_segment()?;
        let segment_entry_order = self
            .state
            .segment_entry_anchors()
            .last()
            .ok_or(ProjectHistoryLifecycleError::IllegalTransition)?
            .canonical_cycle_order();
        if self.phase != LifecyclePhaseV1::Active
            || pause.logical_cycle_id() != segment.logical_cycle_id()
            || pause.segment_id() != segment.segment_id()
            || pause.source_session_id() != segment.runtime_session_id()
            || pause.source_session_id() != runtime_session_id
            || pause.source_turn_id() != runtime_turn_id
            || segment_entry_order > pause.source_last_anchor().cycle_order()
        {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        self.pauses.push(pause.clone());
        self.phase = LifecyclePhaseV1::Paused;
        Ok(())
    }

    fn reduce_continuation(
        &mut self,
        runtime_session_id: &str,
        runtime_turn_id: &str,
        continuation: &CycleContinuationProjectionV1,
    ) -> Result<(), ProjectHistoryLifecycleError> {
        let source = self.current_segment()?.clone();
        let source_entry_order = self
            .state
            .segment_entry_anchors()
            .last()
            .ok_or(ProjectHistoryLifecycleError::IllegalTransition)?
            .canonical_cycle_order();
        let expected_segment_id = derive_continuation_segment_id_v1(
            self.project_id(),
            source.logical_cycle_id(),
            source.segment_id(),
            continuation.destination_session_id(),
            continuation.destination_turn_id(),
        );
        let destination_is_admitted = match self.pending_formal_session() {
            Some((pending_session_id, pending_turn_id)) => {
                pending_session_id == continuation.destination_session_id()
                    && pending_turn_id == continuation.destination_turn_id()
            }
            None => self.state.segments().iter().any(|segment| {
                segment.runtime_session_id() == continuation.destination_session_id()
            }),
        };
        let common_valid = destination_is_admitted
            && continuation.destination_session_id() != source.runtime_session_id()
            && continuation.logical_cycle_id() == source.logical_cycle_id()
            && continuation.source_segment_id() == source.segment_id()
            && continuation.source_session_id() == source.runtime_session_id()
            && continuation.destination_session_id() == runtime_session_id
            && continuation.destination_turn_id() == runtime_turn_id
            && continuation.destination_segment_id() == expected_segment_id
            && self.state.formal_sessions().iter().any(|session| {
                session.runtime_session_id() == continuation.destination_session_id()
                    && session.project_session_sequence()
                        == continuation.destination_project_session_sequence()
            })
            && continuation.destination_session_work_sequence()
                == next_session_work_sequence(&self.state, continuation.destination_session_id())?
            && continuation.destination_cycle_segment_sequence()
                == next_cycle_segment_sequence(&self.state, source.logical_cycle_id())?
            && source_entry_order <= continuation.source_last_anchor().cycle_order();
        let mode_valid = match continuation.detection_mode() {
            ContinuationDetectionModeV1::ExplicitPause => {
                self.phase == LifecyclePhaseV1::Paused
                    && self.pauses.last().is_some_and(|pause| {
                        pause.logical_cycle_id() == continuation.logical_cycle_id()
                            && pause.segment_id() == continuation.source_segment_id()
                            && pause.source_session_id() == continuation.source_session_id()
                            && pause.source_turn_id() == continuation.source_turn_id()
                            && pause.source_exit_anchor() == continuation.source_exit_anchor()
                            && pause.source_last_anchor() == continuation.source_last_anchor()
                            && pause.progress() == continuation.progress()
                            && pause.reason() == continuation.reason()
                            && pause.authority() == continuation.authority()
                    })
            }
            ContinuationDetectionModeV1::DetectedOnNextSession => {
                self.phase == LifecyclePhaseV1::Active
                    && continuation.source_exit_anchor() == continuation.source_last_anchor()
                    && continuation.source_last_anchor().cycle_order().checked_add(1)
                        == Some(continuation.destination_entry_anchor().cycle_order())
            }
            ContinuationDetectionModeV1::LegacyDetectedOnNextSession => {
                self.phase == LifecyclePhaseV1::Active
            }
        };
        if !common_valid || !mode_valid {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        self.push_segment(
            continuation.destination_session_id(),
            continuation.destination_turn_id(),
            continuation.logical_cycle_id(),
            continuation.destination_segment_id(),
            Some(continuation.source_segment_id().to_owned()),
            continuation.destination_entry_anchor(),
        )?;
        self.continuations.push(continuation.clone());
        self.phase = LifecyclePhaseV1::Active;
        self.state.validate()?;
        Ok(())
    }

    fn reduce_publication(
        &mut self,
        runtime_session_id: &str,
        _runtime_turn_id: &str,
        segment_id: &str,
        snapshot: &Stage9SnapshotV1,
    ) -> Result<(), ProjectHistoryLifecycleError> {
        let segment = self.current_segment()?;
        if self.phase != LifecyclePhaseV1::Active
            || segment.segment_id() != segment_id
            || segment.runtime_session_id() != runtime_session_id
            || self
                .publications
                .iter()
                .any(|publication| publication.publication_id() == snapshot.publication_id())
            || snapshot.project_id() != self.project_id()
            || snapshot.triggering_cycle_id() != segment.logical_cycle_id()
            || snapshot.pre_publication_order() != self.head_order
            || snapshot.pre_publication_event_hash() != self.head_event_hash
            || snapshot.pre_publication_state_hash() != self.head_state_hash
            || snapshot.history() != &self.state
        {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        self.validate_publication_cutoffs(snapshot)?;
        self.publications.push(snapshot.clone());
        self.phase = LifecyclePhaseV1::Published;
        Ok(())
    }

    fn validate_publication_cutoffs(
        &self,
        snapshot: &Stage9SnapshotV1,
    ) -> Result<(), ProjectHistoryLifecycleError> {
        for input in snapshot.inputs() {
            let Some(segment_id) = input.identity().segment_id() else { continue };
            let continuations = self
                .continuations
                .iter()
                .filter(|continuation| continuation.source_segment_id() == segment_id)
                .collect::<Vec<_>>();
            if let [continuation] = continuations.as_slice() {
                let durable = continuation.source_segment_cutoff_anchor();
                if input.visible_cutoff_anchor() != durable {
                    return Err(ProjectHistoryLifecycleError::PublicationCutoffMismatch {
                        segment_id: segment_id.to_owned(),
                        supplied: Box::new(input.visible_cutoff_anchor().clone()),
                        durable: Box::new(durable.clone()),
                    });
                }
            }
            if continuations.len() > 1 {
                return Err(ProjectHistoryLifecycleError::IllegalTransition);
            }
        }

        let carries_prior_cycle_inputs = snapshot
            .inputs()
            .iter()
            .any(|input| input.database().cycle_id() != snapshot.triggering_cycle_id());
        if carries_prior_cycle_inputs {
            for event in self.events.iter().filter(|event| event.independent_termination().is_some()) {
                let termination = event.independent_termination().expect("filtered independent termination");
                for input in snapshot.inputs().iter().filter(|input|
                    input.database().cycle_id() == termination.logical_cycle_id()
                        && (input.identity().segment_id().is_none()
                            || input.identity().segment_id() == event.segment_id())) {
                    if input.visible_cutoff_anchor() != termination.cutoff() {
                        return Err(ProjectHistoryLifecycleError::IllegalTransition);
                    }
                }
            }
            let terminal_inputs_unchanged = self.terminal_bounds.iter().all(|bound| {
                let Some(prepared) = self
                    .terminal_preparations
                    .iter()
                    .find(|prepared| prepared.prepared_id() == bound.prepared_id())
                else {
                    return false;
                };
                match prepared.basis() {
                    TerminalPreparationBasisV1::Published { publication_id } => {
                        let Some(frozen) = self
                            .publications
                            .iter()
                            .find(|publication| publication.publication_id() == publication_id)
                        else {
                            return false;
                        };
                        frozen
                            .inputs()
                            .iter()
                            .filter(|input| input.database().cycle_id() == bound.logical_cycle_id())
                            .eq(snapshot.inputs().iter().filter(|input| {
                                input.database().cycle_id() == bound.logical_cycle_id()
                            }))
                    }
                    TerminalPreparationBasisV1::NonSuccess { .. }
                    | TerminalPreparationBasisV1::UserTerminated { .. }
                    | TerminalPreparationBasisV1::FailureTerminated { .. }
                    | TerminalPreparationBasisV1::PlanChangeTerminated { .. } => {
                        let mut inputs = snapshot.inputs().iter().filter(|input| {
                            input.database().cycle_id() == bound.logical_cycle_id()
                        });
                        let Some(first) = inputs.next() else { return false };
                        first.visible_cutoff_anchor() == prepared.final_close_anchor()
                            && inputs.all(|input| {
                                input.visible_cutoff_anchor() == prepared.final_close_anchor()
                            })
                    }
                }
            });
            if !terminal_inputs_unchanged {
                return Err(ProjectHistoryLifecycleError::IllegalTransition);
            }
        }
        Ok(())
    }

    fn reduce_preparation(
        &mut self,
        runtime_session_id: &str,
        runtime_turn_id: &str,
        segment_id: &str,
        prepared: &TerminalPreparedV1,
    ) -> Result<(), ProjectHistoryLifecycleError> {
        let segment = self.current_segment()?;
        if segment.segment_id() != segment_id
            || self
                .terminal_preparations
                .iter()
                .any(|stored| stored.prepared_id() == prepared.prepared_id())
            || prepared.logical_cycle_id() != segment.logical_cycle_id()
            || (segment.runtime_session_id() != runtime_session_id
                && !matches!(prepared.basis(), TerminalPreparationBasisV1::Published { .. }))
        {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        let valid_basis = match prepared.basis() {
            TerminalPreparationBasisV1::Published { publication_id } => {
                self.phase == LifecyclePhaseV1::Published
                    && self.publications.last().is_some_and(|snapshot| {
                        snapshot.publication_id() == publication_id
                            && snapshot.triggering_cycle_id() == prepared.logical_cycle_id()
                            && snapshot.report_close_anchor().cycle_order()
                                < prepared.final_close_anchor().cycle_order()
                            && snapshot
                                .inputs()
                                .iter()
                                .filter(|input| {
                                    input.database().cycle_id() == prepared.logical_cycle_id()
                                })
                                .all(|input| {
                                    input.visible_cutoff_anchor().cycle_order()
                                        < prepared.final_close_anchor().cycle_order()
                                })
                    })
            }
            TerminalPreparationBasisV1::NonSuccess { blocking_judgment_anchor, .. } => {
                self.phase == LifecyclePhaseV1::Active
                    && !self.publications.iter().any(|snapshot| {
                        snapshot.triggering_cycle_id() == prepared.logical_cycle_id()
                    })
                    && blocking_judgment_anchor.cycle_order()
                        < prepared.final_close_anchor().cycle_order()
            }
            TerminalPreparationBasisV1::UserTerminated { .. }
            | TerminalPreparationBasisV1::FailureTerminated { .. }
                    | TerminalPreparationBasisV1::PlanChangeTerminated { .. } => {
                let latest_cycle = self.state.logical_cycles().last();
                let entry = self.state.segment_entry_anchors().last();
                let exact_detected_final_close_entry = entry.is_some_and(|entry| {
                    self.continuations.last().is_some_and(|continuation| {
                        continuation.detection_mode()
                            == ContinuationDetectionModeV1::DetectedOnNextSession
                            && continuation.logical_cycle_id() == prepared.logical_cycle_id()
                            && continuation.destination_segment_id() == segment.segment_id()
                            && continuation.destination_session_id() == segment.runtime_session_id()
                            && continuation.destination_turn_id() == runtime_turn_id
                            && continuation.destination_entry_anchor()
                                == prepared.final_close_anchor()
                            && entry.canonical_record_id()
                                == prepared.final_close_anchor().record_id()
                            && entry.canonical_cycle_order()
                                == prepared.final_close_anchor().cycle_order()
                            && entry.canonical_envelope_hash()
                                == prepared.final_close_anchor().envelope_hash()
                            && entry.canonical_after_state_hash()
                                == prepared.final_close_anchor().after_state_hash()
                            && entry.canonical_prefix_digest_version()
                                == prepared.final_close_anchor().prefix_digest_version()
                            && entry.canonical_prefix_digest()
                                == prepared.final_close_anchor().prefix_digest()
                    })
                });
                matches!(
                    self.phase,
                    LifecyclePhaseV1::Active
                        | LifecyclePhaseV1::Paused
                        | LifecyclePhaseV1::Published
                ) && latest_cycle
                    .is_some_and(|cycle| cycle.logical_cycle_id() == prepared.logical_cycle_id())
                    && entry.is_some_and(|anchor| {
                        anchor.logical_cycle_id() == prepared.logical_cycle_id()
                            && anchor.segment_id() == segment.segment_id()
                            && (anchor.canonical_cycle_order()
                                < prepared.final_close_anchor().cycle_order()
                                || exact_detected_final_close_entry)
                    })
            }
        };
        if !valid_basis {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        self.terminal_preparations.push(prepared.clone());
        self.phase = LifecyclePhaseV1::TerminalPrepared;
        Ok(())
    }

    fn reduce_terminal_bound(
        &mut self,
        runtime_session_id: &str,
        runtime_turn_id: &str,
        segment_id: &str,
        bound: &TerminalBoundV1,
    ) -> Result<(), ProjectHistoryLifecycleError> {
        let segment = self.current_segment()?;
        let prepared = self.terminal_preparations.last();
        let prepared_event = self.events.last();
        if self.phase != LifecyclePhaseV1::TerminalPrepared
            || segment.segment_id() != segment_id
            || self.terminal_bounds.iter().any(|stored| stored.prepared_id() == bound.prepared_id())
            || bound.logical_cycle_id() != segment.logical_cycle_id()
            || bound.runtime_session_id() != runtime_session_id
            || bound.runtime_turn_id() != runtime_turn_id
            || !prepared.is_some_and(|prepared| {
                prepared.prepared_id() == bound.prepared_id()
                    && prepared.logical_cycle_id() == bound.logical_cycle_id()
                    && prepared.frozen_final_text_sha256() == bound.message_sha256()
                    && prepared.final_close_anchor() == bound.terminal_anchor()
            })
            || !prepared_event.is_some_and(|event| {
                event.kind() == LifecycleEventKindV1::LogicalCycleTerminalPrepared
                    && event.logical_cycle_id() == Some(bound.logical_cycle_id())
                    && event.segment_id() == Some(segment_id)
            })
        {
            return Err(ProjectHistoryLifecycleError::IllegalTransition);
        }
        self.terminal_bounds.push(bound.clone());
        self.phase = LifecyclePhaseV1::TerminalBound;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn push_segment(
        &mut self,
        runtime_session_id: &str,
        runtime_turn_id: &str,
        logical_cycle_id: &str,
        segment_id: &str,
        predecessor: Option<String>,
        entry_anchor: &CanonicalAnchorV1,
    ) -> Result<(), ProjectHistoryLifecycleError> {
        let session_work_sequence = u64::try_from(
            self.state
                .segments()
                .iter()
                .filter(|segment| segment.runtime_session_id() == runtime_session_id)
                .count()
                + 1,
        )
        .map_err(|_| ProjectHistoryLifecycleError::IllegalTransition)?;
        let cycle_segment_sequence = next_cycle_segment_sequence(&self.state, logical_cycle_id)?;
        self.state.segments.push(CycleSegmentStateV1 {
            segment_id: segment_id.to_owned(),
            logical_cycle_id: logical_cycle_id.to_owned(),
            runtime_session_id: runtime_session_id.to_owned(),
            session_work_sequence,
            cycle_segment_sequence,
            continued_from_segment_id: predecessor,
        });
        let entry = entry_anchor.to_segment_entry()?;
        self.state.segment_entry_anchors.push(SegmentEntryAnchorStateV1 {
            logical_cycle_id: logical_cycle_id.to_owned(),
            segment_id: segment_id.to_owned(),
            canonical_record_id: entry.canonical_record_id().to_owned(),
            canonical_cycle_order: entry.canonical_cycle_order(),
            canonical_envelope_hash: entry.canonical_envelope_hash(),
            canonical_after_state_hash: entry.canonical_after_state_hash(),
            canonical_prefix_digest_version: entry.canonical_prefix_digest_version(),
            canonical_prefix_digest: entry.canonical_prefix_digest(),
        });
        self.segment_entry_turn_ids.push(runtime_turn_id.to_owned());
        Ok(())
    }

    fn reducer_state_digest(&self) -> Sha256Digest {
        let phase = [self.phase.code()];
        Sha256Digest::of_payload(&encode_fields(&[
            REDUCER_DIGEST_DOMAIN,
            &VERSION.to_be_bytes(),
            self.project_id().as_bytes(),
            &self.state.encode(),
            &phase,
            &encode_list(self.segment_entry_turn_ids.iter().map(|turn| turn.as_bytes().to_vec())),
            &encode_list(self.pauses.iter().map(SegmentPauseV1::encode)),
            &encode_list(self.continuations.iter().map(CycleContinuationProjectionV1::encode)),
            &encode_list(self.publications.iter().map(Stage9SnapshotV1::encode)),
            &encode_list(self.terminal_preparations.iter().map(TerminalPreparedV1::encode)),
            &encode_list(self.terminal_bounds.iter().map(TerminalBoundV1::encode)),
        ]))
    }
}

fn validate_mutation_for_mode(
    mutation: &MutationV1,
    mode: LifecycleApplyMode,
) -> Result<(), ProjectHistoryLifecycleError> {
    let MutationV1::Publish { snapshot, .. } = mutation else {
        return Ok(());
    };
    match mode {
        LifecycleApplyMode::Live => snapshot.validate_live(),
        LifecycleApplyMode::StoredReplay => snapshot.validate_stored_replay(),
    }
}

fn next_len<T>(values: &[T]) -> Result<u64, ProjectHistoryLifecycleError> {
    u64::try_from(values.len() + 1).map_err(|_| ProjectHistoryLifecycleError::IllegalTransition)
}

fn next_cycle_segment_sequence(
    state: &ProjectHistoryStateV1,
    logical_cycle_id: &str,
) -> Result<u64, ProjectHistoryLifecycleError> {
    u64::try_from(
        state
            .segments()
            .iter()
            .filter(|segment| segment.logical_cycle_id() == logical_cycle_id)
            .count()
            + 1,
    )
    .map_err(|_| ProjectHistoryLifecycleError::IllegalTransition)
}

fn next_session_work_sequence(
    state: &ProjectHistoryStateV1,
    runtime_session_id: &str,
) -> Result<u64, ProjectHistoryLifecycleError> {
    u64::try_from(
        state
            .segments()
            .iter()
            .filter(|segment| segment.runtime_session_id() == runtime_session_id)
            .count()
            + 1,
    )
    .map_err(|_| ProjectHistoryLifecycleError::IllegalTransition)
}

fn decode_events(bytes: &[u8]) -> Result<Vec<LifecycleEventV1>, ProjectHistoryLifecycleError> {
    let mut reader = ByteReader::new(bytes);
    let count = reader.u64()?;
    if count
        > u64::try_from(bytes.len()).map_err(|_| ProjectHistoryLifecycleError::InvalidEncoding)?
    {
        return Err(ProjectHistoryLifecycleError::InvalidEncoding);
    }
    let mut events = Vec::new();
    for _ in 0..count {
        events.push(LifecycleEventV1::decode(reader.length_delimited()?)?);
    }
    reader.finish()?;
    Ok(events)
}
