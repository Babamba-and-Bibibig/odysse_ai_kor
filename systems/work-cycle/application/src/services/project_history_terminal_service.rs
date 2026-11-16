//! Reconciles exact terminal preparation and Stop binding with durable project history.

use std::fmt;

use ody_domain::project_history::{
    CanonicalAnchorV1, LifecycleEventKindV1, LifecycleEventV1, ProjectHistoryLifecycleError,
    ProjectHistoryLifecycleV1,
};

use crate::ports::project_history_store::{
    LifecycleCommitReceipt, ProjectHistoryStore, ProjectHistoryStoreError,
};

/// Exact inputs frozen from one durable canonical `FinalClose` source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalPreparedInputV1 {
    captured_at: String,
    runtime_session_id: String,
    runtime_turn_id: String,
    prepared_id: String,
    final_close_anchor: CanonicalAnchorV1,
    frozen_final_text: String,
    basis: TerminalPreparedInputBasisV1,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TerminalPreparedInputBasisV1 {
    Published,
    NonSuccess {
        blocking_judgment_anchor: CanonicalAnchorV1,
        authorization: String,
        reason: String,
    },
    UserTerminated {
        authorization: String,
    },
    FailureTerminated {
        reason: String,
    },
    PlanChangeTerminated { reason: String },
}

impl TerminalPreparedInputV1 {
    /// Creates terminal-preparation input; the domain validates it against the published lifecycle.
    #[must_use]
    pub fn new(
        captured_at: impl Into<String>,
        runtime_session_id: impl Into<String>,
        runtime_turn_id: impl Into<String>,
        prepared_id: impl Into<String>,
        final_close_anchor: CanonicalAnchorV1,
        frozen_final_text: impl Into<String>,
    ) -> Self {
        Self {
            captured_at: captured_at.into(),
            runtime_session_id: runtime_session_id.into(),
            runtime_turn_id: runtime_turn_id.into(),
            prepared_id: prepared_id.into(),
            final_close_anchor,
            frozen_final_text: frozen_final_text.into(),
            basis: TerminalPreparedInputBasisV1::Published,
        }
    }

    /// Creates a non-success preparation input from the exact blocking judgment and user authority.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new_non_success(
        captured_at: impl Into<String>,
        runtime_session_id: impl Into<String>,
        runtime_turn_id: impl Into<String>,
        prepared_id: impl Into<String>,
        final_close_anchor: CanonicalAnchorV1,
        frozen_final_text: impl Into<String>,
        blocking_judgment_anchor: CanonicalAnchorV1,
        authorization: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            captured_at: captured_at.into(),
            runtime_session_id: runtime_session_id.into(),
            runtime_turn_id: runtime_turn_id.into(),
            prepared_id: prepared_id.into(),
            final_close_anchor,
            frozen_final_text: frozen_final_text.into(),
            basis: TerminalPreparedInputBasisV1::NonSuccess {
                blocking_judgment_anchor,
                authorization: authorization.into(),
                reason: reason.into(),
            },
        }
    }

    /// Creates a generic user-requested preparation input with exact nonblank authorization.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new_user_terminated(
        captured_at: impl Into<String>,
        runtime_session_id: impl Into<String>,
        runtime_turn_id: impl Into<String>,
        prepared_id: impl Into<String>,
        final_close_anchor: CanonicalAnchorV1,
        frozen_final_text: impl Into<String>,
        authorization: impl Into<String>,
    ) -> Self {
        Self {
            captured_at: captured_at.into(),
            runtime_session_id: runtime_session_id.into(),
            runtime_turn_id: runtime_turn_id.into(),
            prepared_id: prepared_id.into(),
            final_close_anchor,
            frozen_final_text: frozen_final_text.into(),
            basis: TerminalPreparedInputBasisV1::UserTerminated {
                authorization: authorization.into(),
            },
        }
    }
    /// Creates a failure preparation input with exact nonblank reason.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new_failure_terminated(
        captured_at: impl Into<String>,
        runtime_session_id: impl Into<String>,
        runtime_turn_id: impl Into<String>,
        prepared_id: impl Into<String>,
        final_close_anchor: CanonicalAnchorV1,
        frozen_final_text: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            captured_at: captured_at.into(),
            runtime_session_id: runtime_session_id.into(),
            runtime_turn_id: runtime_turn_id.into(),
            prepared_id: prepared_id.into(),
            final_close_anchor,
            frozen_final_text: frozen_final_text.into(),
            basis: TerminalPreparedInputBasisV1::FailureTerminated { reason: reason.into() },
        }
    }

    /// Records an explicit Stage 3 plan-change terminal basis.
    #[allow(clippy::too_many_arguments)]
    pub fn new_plan_change_terminated(
        captured_at: impl Into<String>,
        runtime_session_id: impl Into<String>,
        runtime_turn_id: impl Into<String>,
        prepared_id: impl Into<String>,
        final_close_anchor: CanonicalAnchorV1,
        frozen_final_text: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            captured_at: captured_at.into(),
            runtime_session_id: runtime_session_id.into(),
            runtime_turn_id: runtime_turn_id.into(),
            prepared_id: prepared_id.into(),
            final_close_anchor,
            frozen_final_text: frozen_final_text.into(),
            basis: TerminalPreparedInputBasisV1::PlanChangeTerminated { reason: reason.into() },
        }
    }
}

/// Structural inputs plus append provenance observed at one provider Stop boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalBoundInputV1 {
    captured_at: String,
    prepared_id: String,
    runtime_session_id: String,
    runtime_turn_id: String,
    final_close_anchor: CanonicalAnchorV1,
}

impl TerminalBoundInputV1 {
    /// Creates terminal-binding input; exact replay does not depend on a new wall-clock value.
    #[must_use]
    pub fn new(
        captured_at: impl Into<String>,
        prepared_id: impl Into<String>,
        runtime_session_id: impl Into<String>,
        runtime_turn_id: impl Into<String>,
        final_close_anchor: CanonicalAnchorV1,
    ) -> Self {
        Self {
            captured_at: captured_at.into(),
            prepared_id: prepared_id.into(),
            runtime_session_id: runtime_session_id.into(),
            runtime_turn_id: runtime_turn_id.into(),
            final_close_anchor,
        }
    }
}

/// Coordinates idempotent terminal events over one project-history store.
pub struct ProjectHistoryTerminalService {
    store: Box<dyn ProjectHistoryStore>,
}

impl ProjectHistoryTerminalService {
    /// Creates the terminal reconciliation use case.
    #[must_use]
    pub fn new(store: impl ProjectHistoryStore + 'static) -> Self {
        Self { store: Box::new(store) }
    }

    /// Appends or exactly replays one `LogicalCycleTerminalPrepared` event.
    ///
    /// # Errors
    /// Returns an error for a non-published lifecycle, changed replay fields, or store failure.
    pub fn reconcile_terminal_prepared(
        &self,
        project_id: &str,
        input: &TerminalPreparedInputV1,
    ) -> ProjectHistoryTerminalResult<LifecycleCommitReceipt> {
        let lifecycle = self.store.read_lifecycle(project_id)?;
        if let Some(event) = exact_existing_prepared(&lifecycle, input)? {
            return self.commit_and_verify(&event);
        }
        let event = build_prepared(&lifecycle, input, &input.captured_at)?;
        self.commit_and_verify(&event)
    }

    /// Appends or exactly replays one `LogicalCycleTerminalBound` event.
    ///
    /// Exact replay recommits the stored event bytes. A repeated Stop therefore does not rewrite
    /// the original capture, runtime-session, or runtime-turn provenance.
    ///
    /// # Errors
    /// Returns an error for changed structural preparation or anchor fields, or store failure.
    pub fn reconcile_terminal_bound(
        &self,
        project_id: &str,
        input: &TerminalBoundInputV1,
    ) -> ProjectHistoryTerminalResult<LifecycleCommitReceipt> {
        let lifecycle = self.store.read_lifecycle(project_id)?;
        if let Some(event) = exact_existing_bound(&lifecycle, input)? {
            return self.commit_and_verify(&event);
        }
        let event = build_bound(&lifecycle, input, &input.captured_at)?;
        self.commit_and_verify(&event)
    }

    fn commit_and_verify(
        &self,
        event: &LifecycleEventV1,
    ) -> ProjectHistoryTerminalResult<LifecycleCommitReceipt> {
        let receipt = self.store.commit_lifecycle_event(event)?;
        let exact_event = receipt.event().encode() == event.encode();
        let event_is_present = receipt.lifecycle().events().iter().any(|stored| {
            stored.event_id() == event.event_id() && stored.encode() == event.encode()
        });
        if !exact_event || !event_is_present {
            return Err(ProjectHistoryTerminalError::ExactReadbackMismatch);
        }
        Ok(receipt)
    }
}

fn exact_existing_prepared(
    lifecycle: &ProjectHistoryLifecycleV1,
    input: &TerminalPreparedInputV1,
) -> ProjectHistoryTerminalResult<Option<LifecycleEventV1>> {
    let mut before = ProjectHistoryLifecycleV1::from_first_admission(lifecycle.first_admission())?;
    for stored in lifecycle.events() {
        if stored.kind() == LifecycleEventKindV1::LogicalCycleTerminalPrepared
            && let Ok(expected) = build_prepared(&before, input, &input.captured_at)
            && expected.event_id() == stored.event_id()
        {
            return exact_or_mismatch(expected, stored, "terminal preparation").map(Some);
        }
        before = before.replay_stored(stored)?.into_lifecycle();
    }
    Ok(None)
}

fn exact_existing_bound(
    lifecycle: &ProjectHistoryLifecycleV1,
    input: &TerminalBoundInputV1,
) -> ProjectHistoryTerminalResult<Option<LifecycleEventV1>> {
    let mut before = ProjectHistoryLifecycleV1::from_first_admission(lifecycle.first_admission())?;
    for stored in lifecycle.events() {
        let after = before.replay_stored(stored)?.into_lifecycle();
        if stored.kind() == LifecycleEventKindV1::LogicalCycleTerminalBound {
            let bound = after
                .current_terminal_bound()
                .ok_or(ProjectHistoryLifecycleError::IllegalTransition)?;
            if bound.prepared_id() == input.prepared_id.as_str() {
                let prepared = after
                    .current_terminal_prepared()
                    .ok_or(ProjectHistoryLifecycleError::IllegalTransition)?;
                if prepared.prepared_id() != bound.prepared_id()
                    || prepared.logical_cycle_id() != bound.logical_cycle_id()
                    || prepared.final_close_anchor() != &input.final_close_anchor
                    || bound.terminal_anchor() != &input.final_close_anchor
                    || prepared.frozen_final_text_sha256() != bound.message_sha256()
                {
                    return Err(ProjectHistoryTerminalError::ExistingBoundaryMismatch(
                        "terminal binding",
                    ));
                }
                return Ok(Some(stored.clone()));
            }
        }
        before = after;
    }
    Ok(None)
}

fn build_prepared(
    lifecycle: &ProjectHistoryLifecycleV1,
    input: &TerminalPreparedInputV1,
    captured_at: &str,
) -> Result<LifecycleEventV1, ProjectHistoryLifecycleError> {
    match &input.basis {
        TerminalPreparedInputBasisV1::Published => lifecycle.prepare_terminal(
            captured_at,
            &input.runtime_session_id,
            &input.runtime_turn_id,
            &input.prepared_id,
            input.final_close_anchor.clone(),
            &input.frozen_final_text,
        ),
        TerminalPreparedInputBasisV1::NonSuccess {
            blocking_judgment_anchor,
            authorization,
            reason,
        } => lifecycle.prepare_non_success_terminal(
            captured_at,
            &input.runtime_session_id,
            &input.runtime_turn_id,
            &input.prepared_id,
            input.final_close_anchor.clone(),
            &input.frozen_final_text,
            blocking_judgment_anchor.clone(),
            authorization,
            reason,
        ),
        TerminalPreparedInputBasisV1::UserTerminated { authorization } => lifecycle
            .prepare_user_terminated_terminal(
                captured_at,
                &input.runtime_session_id,
                &input.runtime_turn_id,
                &input.prepared_id,
                input.final_close_anchor.clone(),
                &input.frozen_final_text,
                authorization,
            ),
        TerminalPreparedInputBasisV1::FailureTerminated { reason } => lifecycle
            .prepare_failure_terminated_terminal(
                captured_at,
                &input.runtime_session_id,
                &input.runtime_turn_id,
                &input.prepared_id,
                input.final_close_anchor.clone(),
                &input.frozen_final_text,
                reason,
            ),
        TerminalPreparedInputBasisV1::PlanChangeTerminated { reason } => lifecycle
            .prepare_plan_change_terminated_terminal(
                captured_at,
                &input.runtime_session_id,
                &input.runtime_turn_id,
                &input.prepared_id,
                input.final_close_anchor.clone(),
                &input.frozen_final_text,
                reason,
            ),
    }
}

fn build_bound(
    lifecycle: &ProjectHistoryLifecycleV1,
    input: &TerminalBoundInputV1,
    captured_at: &str,
) -> Result<LifecycleEventV1, ProjectHistoryLifecycleError> {
    if lifecycle
        .current_terminal_prepared()
        .map(ody_domain::project_history::TerminalPreparedV1::prepared_id)
        != Some(input.prepared_id.as_str())
    {
        return Err(ProjectHistoryLifecycleError::IllegalTransition);
    }
    lifecycle.bind_terminal_structural(
        captured_at,
        &input.runtime_session_id,
        &input.runtime_turn_id,
        input.final_close_anchor.clone(),
    )
}

fn exact_or_mismatch(
    expected: LifecycleEventV1,
    stored: &LifecycleEventV1,
    boundary: &'static str,
) -> ProjectHistoryTerminalResult<LifecycleEventV1> {
    if expected.encode() == stored.encode() {
        Ok(expected)
    } else {
        Err(ProjectHistoryTerminalError::ExistingBoundaryMismatch(boundary))
    }
}

/// Failure to reconcile one terminal project-history boundary.
#[derive(Debug)]
pub enum ProjectHistoryTerminalError {
    /// Strict lifecycle construction or replay failed.
    Domain(ProjectHistoryLifecycleError),
    /// Durable project-history access failed.
    Store(ProjectHistoryStoreError),
    /// An existing stable boundary differs in immutable input bytes.
    ExistingBoundaryMismatch(&'static str),
    /// A store receipt did not preserve the exact event bytes.
    ExactReadbackMismatch,
}

impl From<ProjectHistoryLifecycleError> for ProjectHistoryTerminalError {
    fn from(error: ProjectHistoryLifecycleError) -> Self {
        Self::Domain(error)
    }
}

impl From<ProjectHistoryStoreError> for ProjectHistoryTerminalError {
    fn from(error: ProjectHistoryStoreError) -> Self {
        Self::Store(error)
    }
}

impl fmt::Display for ProjectHistoryTerminalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(error) => write!(formatter, "project-history terminal failed: {error}"),
            Self::Store(error) => write!(formatter, "project-history store failed: {error}"),
            Self::ExistingBoundaryMismatch(boundary) => {
                write!(formatter, "existing {boundary} differs from exact supplied input")
            }
            Self::ExactReadbackMismatch => {
                formatter.write_str("project-history terminal exact readback mismatch")
            }
        }
    }
}

impl std::error::Error for ProjectHistoryTerminalError {}

/// Terminal reconciliation result.
pub type ProjectHistoryTerminalResult<T> = Result<T, ProjectHistoryTerminalError>;
