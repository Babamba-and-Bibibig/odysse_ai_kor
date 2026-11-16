//! Reconciles typed canonical observations with durable project history.

use std::fmt;

use ody_domain::project_history::{
    CanonicalAnchorV1, ContinuationDetectionModeV1, IndependentTerminationV1, LifecycleApplyV1, LifecycleDispositionV1,
    LifecycleEventV1, LifecyclePhaseV1, OrdinaryLifecycleObservationV1, ProjectHistoryLifecycleError, StageAttemptV1,
};

use crate::ports::project_history_store::{
    LifecycleCommitReceipt, ProjectHistoryStore, ProjectHistoryStoreError,
};

use super::project_history_reconciliation_replay::{
    exact_existing_continuation, exact_existing_cycle_open, verify_existing_session_observation,
};

/// Exact inputs for a continuation first detected in a later runtime session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedCrossSessionContinuationInputV1 {
    pub(super) captured_at: String,
    pub(super) source_logical_cycle_id: String,
    pub(super) source_session_id: String,
    pub(super) source_turn_id: String,
    pub(super) destination_session_id: String,
    pub(super) destination_turn_id: String,
    pub(super) source_exit_anchor: CanonicalAnchorV1,
    pub(super) source_last_anchor: CanonicalAnchorV1,
    pub(super) destination_entry_anchor: CanonicalAnchorV1,
    pub(super) progress: StageAttemptV1,
    pub(super) reason: String,
    pub(super) authority: String,
}

impl DetectedCrossSessionContinuationInputV1 {
    /// Creates one typed detected-continuation input; the domain validates it during reduction.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        captured_at: impl Into<String>,
        source_logical_cycle_id: impl Into<String>,
        source_session_id: impl Into<String>,
        source_turn_id: impl Into<String>,
        destination_session_id: impl Into<String>,
        destination_turn_id: impl Into<String>,
        source_exit_anchor: CanonicalAnchorV1,
        source_last_anchor: CanonicalAnchorV1,
        destination_entry_anchor: CanonicalAnchorV1,
        progress: StageAttemptV1,
        reason: impl Into<String>,
        authority: impl Into<String>,
    ) -> Self {
        Self {
            captured_at: captured_at.into(),
            source_logical_cycle_id: source_logical_cycle_id.into(),
            source_session_id: source_session_id.into(),
            source_turn_id: source_turn_id.into(),
            destination_session_id: destination_session_id.into(),
            destination_turn_id: destination_turn_id.into(),
            source_exit_anchor,
            source_last_anchor,
            destination_entry_anchor,
            progress,
            reason: reason.into(),
            authority: authority.into(),
        }
    }
}

/// Exact inputs for opening a later cycle in either the current or one newly observed session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SameSessionNextCycleInputV1 {
    pub(super) captured_at: String,
    pub(super) runtime_session_id: String,
    pub(super) runtime_turn_id: String,
    pub(super) logical_cycle_id: String,
    pub(super) entry_anchor: CanonicalAnchorV1,
}

impl SameSessionNextCycleInputV1 {
    /// Creates one typed next-cycle input; terminal state and session identity remain domain checks.
    #[must_use]
    pub fn new(
        captured_at: impl Into<String>,
        runtime_session_id: impl Into<String>,
        runtime_turn_id: impl Into<String>,
        logical_cycle_id: impl Into<String>,
        entry_anchor: CanonicalAnchorV1,
    ) -> Self {
        Self {
            captured_at: captured_at.into(),
            runtime_session_id: runtime_session_id.into(),
            runtime_turn_id: runtime_turn_id.into(),
            logical_cycle_id: logical_cycle_id.into(),
            entry_anchor,
        }
    }
}

/// Coordinates strict lifecycle replay with one-event durable commits.
pub struct ProjectHistoryReconciliationService {
    store: Box<dyn ProjectHistoryStore>,
}

impl ProjectHistoryReconciliationService {
    /// Records an adapter-verified independent exit without fabricating FinalClose or Stop.
    /// Exact later deliveries reuse the first observation and its original provenance.
    ///
    /// # Errors
    /// Rejects different evidence for the same cycle or invalid predecessor/state/store data.
    pub fn reconcile_independent_termination(
        &self,
        project_id: &str,
        captured_at: &str,
        runtime_session_id: &str,
        runtime_turn_id: &str,
        termination: &IndependentTerminationV1,
    ) -> ProjectHistoryReconciliationResult<LifecycleCommitReceipt> {
        let lifecycle = self.store.read_lifecycle(project_id)?;
        if let Some(event) = lifecycle.events().iter().find(|event|
            event.independent_termination().is_some_and(|stored|
                stored.logical_cycle_id() == termination.logical_cycle_id())) {
            if event.independent_termination() != Some(termination) {
                return Err(ProjectHistoryLifecycleError::ConflictingReplay.into());
            }
            return self.commit_and_verify(event);
        }
        let event = lifecycle.observe_independent_termination(captured_at,
            runtime_session_id, runtime_turn_id, termination.clone())?;
        self.commit_and_verify(&event)
    }
    /// Creates the reconciliation use case over one project-history store.
    #[must_use]
    pub fn new(store: impl ProjectHistoryStore + 'static) -> Self {
        Self { store: Box::new(store) }
    }

    /// Validates an ordinary boundary or Stage row without writing project history.
    ///
    /// # Errors
    /// Returns a store/domain error or fails closed if the domain does not return `NoMutation`.
    pub fn reconcile_ordinary(
        &self,
        project_id: &str,
        observation: &OrdinaryLifecycleObservationV1,
    ) -> ProjectHistoryReconciliationResult<LifecycleDispositionV1> {
        let lifecycle = self.store.read_lifecycle(project_id)?;
        let disposition = lifecycle.observe(observation)?;
        if disposition != LifecycleDispositionV1::NoMutation {
            return Err(ProjectHistoryReconciliationError::ExactReadbackMismatch);
        }
        Ok(disposition)
    }

    /// Observes a missing destination session and immediately binds its detected continuation.
    ///
    /// The two durable writes are deliberately separate. If execution ends after session
    /// observation, an exact retry recognizes that event and safely resumes with the continuation.
    ///
    /// # Errors
    /// Returns an error for a conflicting prior boundary, illegal transition, or store failure.
    pub fn reconcile_detected_cross_session(
        &self,
        project_id: &str,
        input: &DetectedCrossSessionContinuationInputV1,
    ) -> ProjectHistoryReconciliationResult<LifecycleCommitReceipt> {
        let lifecycle = self.store.read_lifecycle(project_id)?;
        if let Some(event) = exact_existing_continuation(&lifecycle, input)? {
            return self.commit_and_verify(&event);
        }

        let current_source = lifecycle
            .state()
            .segments()
            .last()
            .ok_or(ProjectHistoryLifecycleError::IllegalTransition)?;
        if current_source.logical_cycle_id() != input.source_logical_cycle_id {
            return Err(ProjectHistoryReconciliationError::ExistingBoundaryMismatch(
                "cross-session continuation source logical cycle",
            ));
        }
        if current_source.runtime_session_id() != input.source_session_id {
            return Err(ProjectHistoryReconciliationError::ExistingBoundaryMismatch(
                "cross-session continuation source session",
            ));
        }

        let destination_is_known = lifecycle
            .state()
            .formal_sessions()
            .iter()
            .any(|session| session.runtime_session_id() == input.destination_session_id);
        let observation = if destination_is_known {
            // Reuse a prior session's first observation. A fresh, unconsumed
            // observation still belongs to this continuation's exact replay.
            if !lifecycle.state().segments().iter().any(|segment| {
                segment.runtime_session_id() == input.destination_session_id
            }) {
                verify_existing_session_observation(&lifecycle, input)?;
            }
            None
        } else {
            Some(lifecycle.observe_formal_session(
                &input.captured_at,
                &input.destination_session_id,
                &input.destination_turn_id,
            )?)
        };
        let hypothetical = observation
            .as_ref()
            .map(|event| lifecycle.apply(event).map(LifecycleApplyV1::into_lifecycle))
            .transpose()?;
        let observed = hypothetical.as_ref().unwrap_or(&lifecycle);
        let continuation = observed.continue_cycle(
            &input.captured_at,
            &input.source_turn_id,
            &input.destination_session_id,
            &input.destination_turn_id,
            input.source_exit_anchor.clone(),
            input.source_last_anchor.clone(),
            input.destination_entry_anchor.clone(),
            input.progress,
            &input.reason,
            &input.authority,
            ContinuationDetectionModeV1::DetectedOnNextSession,
        )?;
        if let Some(observation) = observation {
            self.commit_and_verify(&observation)?;
        }
        self.commit_and_verify(&continuation)
    }

    /// Opens a later cycle after normal Stop binding or authenticated independent termination.
    ///
    /// A fresh destination session is observed first as a separate idempotent event. A retry after
    /// that first write consumes the exact pending observation and resumes the cycle open.
    ///
    /// # Errors
    /// Returns an error for a conflicting replay, nonterminal prior cycle, or store failure.
    pub fn reconcile_same_session_next_cycle(
        &self,
        project_id: &str,
        input: &SameSessionNextCycleInputV1,
    ) -> ProjectHistoryReconciliationResult<LifecycleCommitReceipt> {
        let lifecycle = self.store.read_lifecycle(project_id)?;
        if lifecycle
            .state()
            .logical_cycles()
            .iter()
            .any(|cycle| cycle.logical_cycle_id() == input.logical_cycle_id)
        {
            let event = exact_existing_cycle_open(&lifecycle, input)?;
            return self.commit_and_verify(&event);
        }
        let state = lifecycle.state();
        let current_session_id = state
            .segments()
            .last()
            .ok_or(ProjectHistoryLifecycleError::IllegalTransition)?
            .runtime_session_id();
        // Independent termination retires work, not the immutable fact that a session was seen.
        // A failed later admission may leave only an observation. Preserve it while allowing a
        // fresh actual Start to choose its own session/turn instead of replaying that old input.
        let independently_terminated = lifecycle.phase() == LifecyclePhaseV1::IndependentlyTerminated;
        let pending_session = if independently_terminated { None } else { lifecycle.pending_formal_session() };
        let destination_is_known = state
            .formal_sessions()
            .iter()
            .any(|session| session.runtime_session_id() == input.runtime_session_id);
        let observation = if current_session_id == input.runtime_session_id {
            if pending_session.is_some() {
                return Err(ProjectHistoryLifecycleError::IllegalTransition.into());
            }
            None
        } else if destination_is_known {
            if !matches!(pending_session, Some((session, _)) if session == input.runtime_session_id)
                && !(pending_session.is_none() && lifecycle.phase() == LifecyclePhaseV1::IndependentlyTerminated)
            {
                return Err(ProjectHistoryLifecycleError::IllegalTransition.into());
            }
            None
        } else {
            if pending_session.is_some() {
                return Err(ProjectHistoryLifecycleError::IllegalTransition.into());
            }
            Some(lifecycle.observe_formal_session(
                &input.captured_at,
                &input.runtime_session_id,
                &input.runtime_turn_id,
            )?)
        };
        let hypothetical = observation
            .as_ref()
            .map(|event| lifecycle.apply(event).map(LifecycleApplyV1::into_lifecycle))
            .transpose()?;
        let observed = hypothetical.as_ref().unwrap_or(&lifecycle);
        let event = observed.open_next_cycle(
            &input.captured_at,
            &input.runtime_session_id,
            &input.runtime_turn_id,
            &input.logical_cycle_id,
            input.entry_anchor.clone(),
        )?;
        if let Some(observation) = observation {
            self.commit_and_verify(&observation)?;
        }
        self.commit_and_verify(&event)
    }

    fn commit_and_verify(
        &self,
        event: &LifecycleEventV1,
    ) -> ProjectHistoryReconciliationResult<LifecycleCommitReceipt> {
        let receipt = self.store.commit_lifecycle_event(event)?;
        let exact_event = receipt.event().encode() == event.encode();
        let event_is_present = receipt.lifecycle().events().iter().any(|stored| {
            stored.event_id() == event.event_id() && stored.encode() == event.encode()
        });
        if !exact_event || !event_is_present {
            return Err(ProjectHistoryReconciliationError::ExactReadbackMismatch);
        }
        Ok(receipt)
    }
}

/// Failure to reconcile one typed project-history observation.
#[derive(Debug)]
pub enum ProjectHistoryReconciliationError {
    /// Strict lifecycle construction or replay failed.
    Domain(ProjectHistoryLifecycleError),
    /// Durable project-history access failed.
    Store(ProjectHistoryStoreError),
    /// An existing logical boundary differs in immutable input or event bytes.
    ExistingBoundaryMismatch(&'static str),
    /// A store receipt or immediate readback did not preserve exact event/result bytes.
    ExactReadbackMismatch,
}

impl From<ProjectHistoryLifecycleError> for ProjectHistoryReconciliationError {
    fn from(error: ProjectHistoryLifecycleError) -> Self {
        Self::Domain(error)
    }
}

impl From<ProjectHistoryStoreError> for ProjectHistoryReconciliationError {
    fn from(error: ProjectHistoryStoreError) -> Self {
        Self::Store(error)
    }
}

impl fmt::Display for ProjectHistoryReconciliationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(error) => write!(formatter, "project-history lifecycle failed: {error}"),
            Self::Store(error) => write!(formatter, "project-history store failed: {error}"),
            Self::ExistingBoundaryMismatch(boundary) => {
                write!(formatter, "existing {boundary} differs from exact supplied input")
            }
            Self::ExactReadbackMismatch => {
                formatter.write_str("project-history exact readback mismatch")
            }
        }
    }
}

impl std::error::Error for ProjectHistoryReconciliationError {}

/// Project-history reconciliation result.
pub type ProjectHistoryReconciliationResult<T> = Result<T, ProjectHistoryReconciliationError>;
