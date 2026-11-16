//! Persistence port for exact canonical source evidence.

use std::fmt;
use std::num::NonZeroU64;

use crate::services::delegation_recovery_service;
use ody_domain::canonical_close::{
    FinalReportEvidence, NonSuccessTerminalEvidenceV1, ReportCloseEvidence,
    Stage9PublicationOutcomeEvidenceV1, UserTerminationEvidenceV1,
};
use ody_domain::canonical_control::{
    CompactCheckpoint, PermissionBoundary, PermissionDecision, RecoveryAuthority,
};
use ody_domain::canonical_cycle::{
    CanonicalStage, CycleState, CycleStateView, JudgmentKind, NextDecision, WaitReason,
};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjection, DelegatedApprovalAuthority, DelegatedAttempt, DelegationError,
    DelegatedDispatchBoundary, DelegatedDispatchPhase, DelegatedPlanAuthority, DispatchReservation,
    EarlyStopBoundary, ObservedDelegatedDispatch, RuntimeStartBoundary,
};
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceKind, CycleStateFingerprint,
    PersistedControlKind, PersistedCycleAction, PersistedJudgmentAction, ProvenanceRef,
    ReplayActionError, Sha256Digest,
};
use ody_domain::canonical_presentation::ReportPresentationEvidence;
use ody_domain::canonical_recovery::PostJudgmentRecoveryEvidence;
use ody_domain::canonical_recovery::delegation::DelegationRecoveryEvidence;


/// One atomic exact-source persistence command.
#[derive(Debug, PartialEq, Eq)]
pub struct CanonicalSourceCommit {
    expected_previous_order: u64,
    source: CanonicalSourceEnvelope,
    before_state: CycleStateFingerprint,
    after_state: CycleStateFingerprint,
    action: Option<PersistedCycleAction>,
    // In-memory constructor provenance only; never serialized into canonical evidence.
    actionless_handoff: bool,
}

impl CanonicalSourceCommit {
    /// Creates an evidence-only append that does not change canonical cycle state.
    ///
    /// # Errors
    ///
    /// Returns an error when the source stage does not match the active attempt, a judgment source
    /// is supplied without its required atomic action, or a delegated lifecycle source attempts to
    /// bypass the delegated application gate.
    pub fn evidence_only(
        expected_previous_order: u64,
        state: CycleState,
        source: CanonicalSourceEnvelope,
    ) -> Result<Self, CanonicalCommitValidationError> {
        if matches!(state.view(), CycleStateView::Waiting { .. }) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "waiting-state evidence requires a dedicated application gate",
            ));
        }
        if is_delegated_lifecycle_source(source.kind()) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "delegated lifecycle source requires the delegated application gate",
            ));
        }
        if is_close_lifecycle_source(source.kind()) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "close source requires the close lifecycle application gate",
            ));
        }
        Self::evidence_only_internal(expected_previous_order, state, source)
    }

    pub(crate) fn pending_plan_decision_evidence_only(
        expected_previous_order: u64,
        state: CycleState,
        source: CanonicalSourceEnvelope,
    ) -> Result<Self, CanonicalCommitValidationError> {
        validate_pending_plan_decision_source(state, &source)?;
        let state = CycleStateFingerprint::of(state);
        Ok(Self {
            expected_previous_order,
            source,
            before_state: state,
            after_state: state,
            action: None,
            actionless_handoff: false,
        })
    }

    pub(crate) fn actionless_runtime_handoff_evidence_only(
        expected_previous_order: u64,
        state: CycleState,
        source: CanonicalSourceEnvelope,
    ) -> Result<Self, CanonicalCommitValidationError> {
        validate_actionless_runtime_handoff_source(state, &source)?;
        let state = CycleStateFingerprint::of(state);
        Ok(Self {
            expected_previous_order,
            source,
            before_state: state,
            after_state: state,
            action: None,
            actionless_handoff: true,
        })
    }

    pub(crate) fn delegated_evidence_only(
        expected_previous_order: u64,
        state: CycleState,
        source: CanonicalSourceEnvelope,
    ) -> Result<Self, CanonicalCommitValidationError> {
        if !is_active_delegated_stage(state) || !is_delegated_lifecycle_source(source.kind()) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "delegated source command requires an active Stage 4 through Stage 9 attempt",
            ));
        }
        Self::evidence_only_internal(expected_previous_order, state, source)
    }

    pub(crate) fn close_evidence_only(
        expected_previous_order: u64,
        state: CycleState,
        source: CanonicalSourceEnvelope,
    ) -> Result<Self, CanonicalCommitValidationError> {
        let valid = match (state.view(), source.kind()) {
            (CycleStateView::ReportCloseOperations(_), CanonicalSourceKind::ReportClose) => true,
            (CycleStateView::Active(attempt), CanonicalSourceKind::ReportPresentation) => {
                attempt.stage() == CanonicalStage::FinalReport
            }
            _ => false,
        };
        if !valid {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "evidence-only close command requires active Stage 9 report evidence or Stage 10 presentation evidence",
            ));
        }
        Self::evidence_only_internal(expected_previous_order, state, source)
    }

    fn evidence_only_internal(
        expected_previous_order: u64,
        state: CycleState,
        source: CanonicalSourceEnvelope,
    ) -> Result<Self, CanonicalCommitValidationError> {
        validate_evidence_only_source(state, &source)?;
        let state = CycleStateFingerprint::of(state);
        Ok(Self {
            expected_previous_order,
            source,
            before_state: state,
            after_state: state,
            action: None,
            actionless_handoff: false,
        })
    }

    /// Creates an atomic source-plus-action append after revalidating the supplied action result.
    ///
    /// The source payload remains opaque exact bytes. This constructor binds the source metadata,
    /// typed action, and state fingerprints atomically; it does not claim to parse provider-specific
    /// payload prose. A later outer adapter must pass the actual raw plus its parsed candidate, and
    /// provider-neutral application ingress/policy must correlate the same boundary and reject
    /// semantic disagreement.
    ///
    /// # Errors
    ///
    /// Returns an error when replaying `action` from `before` does not produce `after` or an active
    /// delegated-stage judgment attempts to bypass the delegated application gate.
    pub fn with_action(
        expected_previous_order: u64,
        before: CycleState,
        after: CycleState,
        source: CanonicalSourceEnvelope,
        action: PersistedCycleAction,
    ) -> Result<Self, CanonicalCommitValidationError> {
        if is_stage4_timeout_correction_action(before, &action) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "blocked Stage 4 timeout correction requires its dedicated recovery gate",
            ));
        }
        match &action {
            PersistedCycleAction::Control(_) => {
                return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                    "control action requires the control application gate",
                ));
            }
            PersistedCycleAction::WaitResume(_) => {
                return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                    "wait resume requires the control application gate",
                ));
            }
            PersistedCycleAction::DelegatedDispatch(_) => {
                return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                    "delegated dispatch action requires the delegated lifecycle gate",
                ));
            }
            PersistedCycleAction::DelegatedRuntimeStart(_) => {
                return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                    "delegated runtime-start action requires the delegated lifecycle gate",
                ));
            }
            PersistedCycleAction::DelegatedEarlyStop(_) => {
                return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                    "delegated early-stop action requires the delegated lifecycle gate",
                ));
            }
            PersistedCycleAction::Judgment(judgment)
                if judgment.kind() == JudgmentKind::InterruptReceived =>
            {
                return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                    "interruption judgment requires the interruption control gate",
                ));
            }
            PersistedCycleAction::Judgment(judgment) if judgment.kind().is_termination() => {
                return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                    "terminal interruption requires the dedicated close gate",
                ));
            }
            PersistedCycleAction::Judgment(judgment)
                if matches!(judgment.kind(), JudgmentKind::StageTransitionReviewed | JudgmentKind::PartialWorkForReport) =>
            {
                return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                    "reviewed stage transition requires its dedicated application gate",
                ));
            }
            PersistedCycleAction::Judgment(_) => {}
        }
        if is_active_delegated_judgment(before, &action) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "active Stage 4 through Stage 9 judgment requires the delegated application gate",
            ));
        }
        if is_close_lifecycle_judgment(before, &action) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "Stage 9 close or Stage 10 judgment requires the close lifecycle application gate",
            ));
        }
        Self::with_action_internal(expected_previous_order, before, after, source, action)
    }

    pub(crate) fn plan_change_with_action(expected_previous_order: u64, before: CycleState,
        after: CycleState, source: CanonicalSourceEnvelope, action: PersistedCycleAction,
    ) -> Result<Self, CanonicalCommitValidationError> {
        if !matches!(&action, PersistedCycleAction::Judgment(j) if j.kind() == JudgmentKind::PlanChangeTerminated) {
            return Err(lineage_mismatch("plan correction requires its typed terminal action"));
        }
        Self::with_action_internal(expected_previous_order, before, after, source, action)
    }

    pub(crate) fn partial_report_with_action(
        expected_previous_order: u64, before: CycleState, after: CycleState,
        source: CanonicalSourceEnvelope, action: PersistedCycleAction,
    ) -> Result<Self, CanonicalCommitValidationError> {
        if !matches!(&action, PersistedCycleAction::Judgment(j) if j.kind() == JudgmentKind::PartialWorkForReport) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch("partial report requires its typed judgment"));
        }
        Self::with_action_internal(expected_previous_order, before, after, source, action)
    }

    pub(crate) fn stage_transition_with_action(
        expected_previous_order: u64,
        before: CycleState,
        after: CycleState,
        source: CanonicalSourceEnvelope,
        action: PersistedCycleAction,
    ) -> Result<Self, CanonicalCommitValidationError> {
        if !matches!(&action, PersistedCycleAction::Judgment(j)
            if j.kind() == JudgmentKind::StageTransitionReviewed)
        {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "stage transition requires its typed judgment",
            ));
        }
        Self::with_action_internal(expected_previous_order, before, after, source, action)
    }

    pub(crate) fn stage4_timeout_correction_with_action(
        expected_previous_order: u64,
        before: CycleState,
        after: CycleState,
        source: CanonicalSourceEnvelope,
        action: PersistedCycleAction,
    ) -> Result<Self, CanonicalCommitValidationError> {
        if !is_stage4_timeout_correction_action(before, &action) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "Stage 4 timeout correction requires the exact blocked retry action",
            ));
        }
        Self::with_action_internal(expected_previous_order, before, after, source, action)
    }

    pub(crate) fn approval_with_action(
        expected_previous_order: u64,
        before: CycleState,
        after: CycleState,
        source: CanonicalSourceEnvelope,
        action: PersistedCycleAction,
    ) -> Result<Self, CanonicalCommitValidationError> {
        if !matches!(
            &action,
            PersistedCycleAction::WaitResume(resume)
                if resume.reason() == WaitReason::UserApproval
                    && resume.authority_payload().is_some()
        ) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "approval command requires nonempty typed authority",
            ));
        }
        Self::with_action_internal(expected_previous_order, before, after, source, action)
    }

    pub(crate) fn clarification_with_action(
        expected_previous_order: u64,
        before: CycleState,
        after: CycleState,
        source: CanonicalSourceEnvelope,
        action: PersistedCycleAction,
    ) -> Result<Self, CanonicalCommitValidationError> {
        if !matches!(
            &action,
            PersistedCycleAction::WaitResume(resume)
                if resume.reason() == WaitReason::UserClarification
                    && resume.authority_payload().is_none()
        ) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "clarification command requires the exact authority-free wait resume",
            ));
        }
        Self::with_action_internal(expected_previous_order, before, after, source, action)
    }

    pub(crate) fn interruption_with_action(
        expected_previous_order: u64,
        before: CycleState,
        after: CycleState,
        source: CanonicalSourceEnvelope,
        action: PersistedCycleAction,
    ) -> Result<Self, CanonicalCommitValidationError> {
        if !matches!(
            &action,
            PersistedCycleAction::Judgment(judgment)
                if judgment.kind() == JudgmentKind::InterruptReceived
        ) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "interruption command requires the exact interrupt judgment",
            ));
        }
        Self::with_action_internal(expected_previous_order, before, after, source, action)
    }

    pub(crate) fn control_with_action(
        expected_previous_order: u64,
        state: CycleState,
        source: CanonicalSourceEnvelope,
        action: PersistedCycleAction,
    ) -> Result<Self, CanonicalCommitValidationError> {
        if !matches!(&action, PersistedCycleAction::Control(_)) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "control command requires a typed control action",
            ));
        }
        Self::with_action_internal(expected_previous_order, state, state, source, action)
    }

    pub(crate) fn delegated_with_action(
        expected_previous_order: u64,
        before: CycleState,
        after: CycleState,
        source: CanonicalSourceEnvelope,
        action: PersistedCycleAction,
    ) -> Result<Self, CanonicalCommitValidationError> {
        if matches!(
            &action,
            PersistedCycleAction::Judgment(judgment)
                if matches!(
                    judgment.kind(),
                    JudgmentKind::InterruptReceived | JudgmentKind::UserTerminated | JudgmentKind::FailureTerminated | JudgmentKind::OperationalFailureTerminated | JudgmentKind::StageTransitionReviewed | JudgmentKind::PartialWorkForReport
                )
        ) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "delegated result cannot replace an interruption or user-termination boundary",
            ));
        }
        if !is_active_delegated_judgment(before, &action) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "delegated judgment command requires an active Stage 4 through Stage 9 judgment",
            ));
        }
        Self::with_action_internal(expected_previous_order, before, after, source, action)
    }

    pub(crate) fn delegated_boundary_with_action(
        expected_previous_order: u64,
        state: CycleState,
        source: CanonicalSourceEnvelope,
        action: PersistedCycleAction,
    ) -> Result<Self, CanonicalCommitValidationError> {
        if !is_active_delegated_stage(state)
            || !matches!(
                &action,
                PersistedCycleAction::DelegatedDispatch(_)
                    | PersistedCycleAction::DelegatedRuntimeStart(_)
                    | PersistedCycleAction::DelegatedEarlyStop(_)
            )
        {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "delegated boundary command requires an active typed dispatch action",
            ));
        }
        Self::with_action_internal(expected_previous_order, state, state, source, action)
    }

    pub(crate) fn close_with_action(
        expected_previous_order: u64,
        before: CycleState,
        after: CycleState,
        source: CanonicalSourceEnvelope,
        action: PersistedCycleAction,
    ) -> Result<Self, CanonicalCommitValidationError> {
        let valid = match (before.view(), &action) {
            (
                CycleStateView::ReportCloseOperations(_),
                PersistedCycleAction::Judgment(judgment),
            ) => {
                source.kind() == CanonicalSourceKind::OrchestraJudgment
                    && source.related_source_record_ids().len() == 1
                    && matches!(
                        judgment.kind(),
                        JudgmentKind::Stage9Complete
                            | JudgmentKind::Stage9Incomplete
                            | JudgmentKind::Blocked
                    )
            }
            (CycleStateView::Active(attempt), PersistedCycleAction::Judgment(judgment))
                if attempt.stage() == CanonicalStage::FinalReport =>
            {
                source.kind() == CanonicalSourceKind::FinalClose
                    && matches!(
                        judgment.kind(),
                        JudgmentKind::FinalCloseReady
                            | JudgmentKind::Failed
                            | JudgmentKind::Blocked
                            | JudgmentKind::Incomplete
                    )
            }
            (CycleStateView::Blocked(attempt), PersistedCycleAction::Judgment(judgment))
                if attempt.stage() == CanonicalStage::ReportClose =>
            {
                source.kind() == CanonicalSourceKind::FinalClose
                    && judgment.kind() == JudgmentKind::FinalCloseReady
                    && judgment.next() == ody_domain::canonical_cycle::NextDecision::FinalClose
            }
            _ => false,
        };
        if !valid {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "close judgment command requires the state-specific typed close source and judgment",
            ));
        }
        Self::with_action_internal(expected_previous_order, before, after, source, action)
    }

    pub(crate) fn user_termination_with_action(
        expected_previous_order: u64,
        before: CycleState,
        after: CycleState,
        source: CanonicalSourceEnvelope,
        action: PersistedCycleAction,
    ) -> Result<Self, CanonicalCommitValidationError> {
        if !matches!(
            &action,
            PersistedCycleAction::Judgment(judgment)
                if judgment.kind() == JudgmentKind::UserTerminated
                    && judgment.next()
                        == ody_domain::canonical_cycle::NextDecision::FinalClose
        ) || source.kind() != CanonicalSourceKind::FinalClose
            || before.attempt().is_none()
            || after.view() != CycleStateView::FinalClose
        {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "user termination requires one typed nonterminal-to-FinalClose action",
            ));
        }
        Self::with_action_internal(expected_previous_order, before, after, source, action)
    }

    pub(crate) fn failure_termination_with_action(
        expected_previous_order: u64,
        before: CycleState,
        after: CycleState,
        source: CanonicalSourceEnvelope,
        action: PersistedCycleAction,
    ) -> Result<Self, CanonicalCommitValidationError> {
        if !matches!(&action, PersistedCycleAction::Judgment(judgment)
            if matches!(judgment.kind(), JudgmentKind::FailureTerminated | JudgmentKind::OperationalFailureTerminated)
            && judgment.next() == ody_domain::canonical_cycle::NextDecision::FinalClose)
            || source.kind() != CanonicalSourceKind::FinalClose
            || after.view() != CycleStateView::FinalClose
        {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "failure close requires its exact terminal action",
            ));
        }
        Self::with_action_internal(expected_previous_order, before, after, source, action)
    }

    fn with_action_internal(
        expected_previous_order: u64,
        before: CycleState,
        after: CycleState,
        source: CanonicalSourceEnvelope,
        action: PersistedCycleAction,
    ) -> Result<Self, CanonicalCommitValidationError> {
        let replayed = action.replay(before)?;
        if replayed != after {
            return Err(CanonicalCommitValidationError::ActionResultMismatch);
        }
        validate_action_source(before, &source, &action)?;
        Ok(Self {
            expected_previous_order,
            source,
            before_state: CycleStateFingerprint::of(before),
            after_state: CycleStateFingerprint::of(after),
            action: Some(action),
            actionless_handoff: false,
        })
    }

    /// Checks prospective progress only after the store has excluded exact stored replay.
    /// Constructing a commit from a decoded historical action never grants a new backward write.
    pub fn validate_new_progress(&self) -> Result<(), CanonicalCommitValidationError> {
        use ody_domain::canonical_cycle::validate_forward_decision;
        if self.actionless_handoff && !exact_runtime_handoff_user_prompt_source(&self.source) {
            return Err(lineage_mismatch("new runtime handoff requires the current edition prompt"));
        }
        if let Some(PersistedCycleAction::Control(action)) = self.action() {
            if action.kind() == PersistedControlKind::UserContinuation
                && !crate::services::control_boundary_service::current_user_continuation_source(
                    &self.source, action.projection_payload())
            {
                return Err(lineage_mismatch("new continuation requires the current edition prompt"));
            }
        }
        let direction = match self.action() {
            Some(PersistedCycleAction::Judgment(action)) =>
                validate_forward_decision(Some(action.expected_stage()), action.next()),
            Some(PersistedCycleAction::WaitResume(action)) =>
                validate_forward_decision(Some(action.expected_stage()), NextDecision::Enter(self.source.stage())),
            _ => Ok(()),
        };
        direction.map_err(|_| CanonicalCommitValidationError::SourceSemanticMismatch(
            "new progress cannot return to an earlier stage; preserve original work for reporting",
        ))
    }

    /// Returns the expected last committed per-cycle order.
    #[must_use]
    pub const fn expected_previous_order(&self) -> u64 {
        self.expected_previous_order
    }

    /// Returns the exact source to append.
    #[must_use]
    pub const fn source(&self) -> &CanonicalSourceEnvelope {
        &self.source
    }

    /// Returns the expected state fingerprint before the append.
    #[must_use]
    pub const fn before_state(&self) -> CycleStateFingerprint {
        self.before_state
    }

    /// Returns the state fingerprint to commit atomically with the source.
    #[must_use]
    pub const fn after_state(&self) -> CycleStateFingerprint {
        self.after_state
    }

    /// Returns the optional replayable state action.
    #[must_use]
    pub const fn action(&self) -> Option<&PersistedCycleAction> {
        self.action.as_ref()
    }
}

/// A canonical source read back in store-assigned cycle order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCanonicalSource {
    order: NonZeroU64,
    source: CanonicalSourceEnvelope,
    before_state: CycleStateFingerprint,
    after_state: CycleStateFingerprint,
    action: Option<PersistedCycleAction>,
}

impl StoredCanonicalSource {
    /// Creates a typed readback value from adapter-validated storage values.
    #[must_use]
    pub const fn new(
        order: NonZeroU64,
        source: CanonicalSourceEnvelope,
        before_state: CycleStateFingerprint,
        after_state: CycleStateFingerprint,
        action: Option<PersistedCycleAction>,
    ) -> Self {
        Self { order, source, before_state, after_state, action }
    }

    /// Returns the store-assigned per-cycle order.
    #[must_use]
    pub const fn order(&self) -> NonZeroU64 {
        self.order
    }

    /// Returns the exact source envelope.
    #[must_use]
    pub const fn source(&self) -> &CanonicalSourceEnvelope {
        &self.source
    }

    /// Returns the state fingerprint before this append.
    #[must_use]
    pub const fn before_state(&self) -> CycleStateFingerprint {
        self.before_state
    }

    /// Returns the state fingerprint after this append.
    #[must_use]
    pub const fn after_state(&self) -> CycleStateFingerprint {
        self.after_state
    }

    /// Returns the optional state action committed with this source.
    #[must_use]
    pub const fn action(&self) -> Option<&PersistedCycleAction> {
        self.action.as_ref()
    }

    /// Returns whether every immutable persisted field matches an append command.
    ///
    /// `expected_previous_order` is deliberately excluded: an exact delayed replay keeps the
    /// original receipt even when later records have advanced the cycle head.
    #[must_use]
    pub fn matches_commit(&self, commit: &CanonicalSourceCommit) -> bool {
        self.source == commit.source
            && self.before_state == commit.before_state
            && self.after_state == commit.after_state
            && self.action == commit.action
    }

    /// Replays and validates this stored source without creating a new commit command.
    ///
    /// This read-side validation admits previously committed delegated lifecycle records while the
    /// public command constructors remain unable to mint delegated writes.
    ///
    /// # Errors
    ///
    /// Returns an error when the stored state fingerprints, source semantics, or replayed action do
    /// not match `before` exactly.
    pub fn validate_replay(
        &self,
        before: CycleState,
    ) -> Result<CycleState, CanonicalCommitValidationError> {
        if self.before_state != CycleStateFingerprint::of(before) {
            return Err(CanonicalCommitValidationError::StoredStateMismatch);
        }
        let after = if let Some(action) = &self.action {
            validate_action_source(before, &self.source, action)?;
            action.replay(before)?
        } else if actionless_runtime_handoff_stage(before).is_some()
            && self.source.related_source_record_ids().len() == 1
        {
            validate_stored_actionless_runtime_handoff_source(before, &self.source)?;
            before
        } else {
            validate_evidence_only_source(before, &self.source)?;
            before
        };
        if self.after_state != CycleStateFingerprint::of(after) {
            return Err(CanonicalCommitValidationError::StoredStateMismatch);
        }
        Ok(after)
    }

    /// Validates direct cross-record lineage that cannot be proved from one row in isolation.
    ///
    /// # Errors
    ///
    /// Returns an error when a selected delegated Pre does not reference one earlier injection,
    /// or a selected Post does not reference its exact correlated earlier Pre.
    pub fn validate_direct_lineage(
        &self,
        prior: &[StoredCanonicalSource],
    ) -> Result<(), CanonicalCommitValidationError> {
        validate_direct_lineage(self, prior)
    }

    /// Validates every record's lineage against its exact earlier prefix.
    /// Successful delegated prefix projections are shared only during this immutable read.
    ///
    /// # Errors
    /// Returns the first invalid direct lineage; no validation result survives this call.
    pub fn validate_ordered_lineage(
        records: &[Self],
    ) -> Result<(), CanonicalCommitValidationError> {
        let _memo =
            crate::services::delegated_lifecycle_service::DelegatedValidationMemoFrame::enter(
                records,
            );
        let mut authority = None;
        for (position, record) in records.iter().enumerate() {
            validate_direct_lineage_with_authority(
                record,
                &records[..position],
                authority.as_ref(),
            )?;
            let epoch_candidate = matches!(record.action(), Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::CycleAuthority)
                || matches!(record.action(), Some(PersistedCycleAction::Judgment(action))
                    if action.kind() == JudgmentKind::UserTerminated)
                || matches!(record.action(), Some(PersistedCycleAction::WaitResume(action))
                    if action.reason() == WaitReason::UserClarification)
                || record.action().is_none()
                    && record.source().role() == CanonicalRole::User
                    && record.source().kind() == CanonicalSourceKind::UserBoundary;
            if epoch_candidate {
                authority = crate::services::control_boundary_service::exact_recovery_authority(
                    &records[..=position],
                )
                .ok();
            }
        }
        Ok(())
    }
}

/// One validated canonical source paired with its exact stored action bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalPrefixRecord {
    /// Returns the validated typed source.
    pub source: StoredCanonicalSource,
    /// Exact action BLOB, without re-encoding the typed action.
    pub action_bytes: Option<Vec<u8>>,
}

/// One validated canonical database prefix ending at an exact anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalPrefixSnapshot {
    /// Validated `SQLite` application identity.
    pub application_id: u32,
    /// Validated `SQLite` schema version.
    pub user_version: u32,
    /// Ordered records through the exact anchor.
    pub records: Vec<CanonicalPrefixRecord>,
}

fn validate_direct_lineage(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> Result<(), CanonicalCommitValidationError> {
    let authority = if matches!(record.action(), Some(PersistedCycleAction::Control(action))
        if action.kind() == PersistedControlKind::UserContinuation)
    {
        crate::services::control_boundary_service::exact_recovery_authority(prior).ok()
    } else {
        None
    };
    validate_direct_lineage_with_authority(record, prior, authority.as_ref())
}

fn validate_direct_lineage_with_authority(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
    authority: Option<&RecoveryAuthority>,
) -> Result<(), CanonicalCommitValidationError> {
    if crate::services::operational_failure_service::is_record(record) {
        return crate::services::operational_failure_service::validate_record(record, prior)
            .map_err(|_| lineage_mismatch("invalid operational failure review"));
    }
    if crate::services::stage3_early_termination::is_record(record) {
        return crate::services::stage3_early_termination::validate_record(record, prior)
            .map_err(|_| lineage_mismatch("invalid Stage3 early termination"));
    }
    if crate::services::partial_report::is_record(record) {
        return crate::services::partial_report::validate_record(record, prior)
            .map_err(|_| lineage_mismatch("invalid partial-report entry"));
    }
    if crate::services::stage_transition::is_record(record) {
        return crate::services::stage_transition::validate_record(record, prior)
            .map_err(|_| lineage_mismatch("invalid reviewed stage transition"));
    }
    if crate::services::control_boundary_service::root_turn_recovery::is_record(record) {
        return crate::services::control_boundary_service::root_turn_recovery::record_is_exact(record, prior)
            .then_some(())
            .ok_or_else(|| lineage_mismatch("invalid root turn recovery lineage"));
    }
    if matches!(record.action(), Some(PersistedCycleAction::Judgment(action)) if matches!(action.kind(), JudgmentKind::FailureTerminated | JudgmentKind::OperationalFailureTerminated))
    {
        let evidence = ody_domain::canonical_close::FailureTerminationEvidence::decode(
            record.source().payload(),
        )
        .map_err(|_| lineage_mismatch("invalid failure close payload"))?;
        return crate::services::close_lifecycle_service::validate_failure_termination_source(
            prior,
            crate::services::canonical_evidence_service::replay_ordered_records(prior)
                .map_err(|_| lineage_mismatch("invalid failure close prefix"))?,
            record.source(),
            &evidence,
        )
        .map_err(|_| lineage_mismatch("invalid failure close lineage or runtime provenance"));
    }
    if crate::services::code_change_evidence::is_record(record) {
        return crate::services::code_change_evidence::validate_record(record, prior)
            .map_err(|error| CanonicalCommitValidationError::StoredCodeEvidenceInvalid(error.to_string()));
    }
    if crate::services::selective_verification::managed::execution::is_record(record) {
        return crate::services::selective_verification::managed::execution::validate_record(record, prior)
            .map_err(|_| lineage_mismatch("invalid verification execution lineage or content"));
    }
    if crate::services::selective_verification::managed::input_review::is_record(record) {
        return crate::services::selective_verification::managed::input_review::validate_record(record, prior)
            .map_err(|_| lineage_mismatch("invalid verification input review lineage or content"));
    }
    if matches!(record.action(), Some(PersistedCycleAction::Control(action))
        if action.kind() == PersistedControlKind::UserContinuation)
    {
        return authority
            .is_some_and(|authority| {
                crate::services::control_boundary_service::continuation_record_matches_authority(
                    record, prior, authority,
                )
            })
            .then_some(())
            .ok_or_else(|| lineage_mismatch("invalid user continuation lineage"));
    }
    if crate::services::runtime_recovery_service::is_retry(record) {
        return crate::services::runtime_recovery_service::validate_retry(record, prior)
            .map_err(|error| lineage_mismatch(error.0));
    }
    if matches!(record.action(), Some(PersistedCycleAction::Control(action))
        if action.kind() == PersistedControlKind::RuntimeRecovery)
    {
        return crate::services::runtime_recovery_service::validate_record(record, prior)
            .map_err(|error| lineage_mismatch(error.0));
    }
    if matches!(record.action(), Some(PersistedCycleAction::Control(action))
        if action.kind() == PersistedControlKind::InitialDispatchReview)
    {
        return crate::services::delegated_lifecycle_service::initial_review::validate_record(
            record, prior,
        )
        .map_err(|_| lineage_mismatch("invalid initial dispatch review lineage"));
    }
    if matches!(record.action(), Some(PersistedCycleAction::Control(action))
        if action.kind() == PersistedControlKind::DelegatedFollowup)
    {
        return crate::services::delegated_lifecycle_service::followup::validate_record(
            record, prior,
        )
        .map_err(|_| lineage_mismatch("invalid delegated followup lineage"));
    }
    if matches!(record.action(), Some(PersistedCycleAction::Control(action))
        if action.kind() == PersistedControlKind::DelegationRecovery)
        || delegation_recovery_service::is_recovery_retry(record)
    {
        return delegation_recovery_service::validate_recovery_record(record, prior)
            .map_err(|error| lineage_mismatch(error.0));
    }
    if is_stored_runtime_handoff(record) {
        return validate_runtime_handoff_lineage(record, prior);
    }
    let Some(action) = record.action() else {
        return if is_pending_plan_decision(record) {
            validate_pending_plan_decision_lineage(record, prior)
        } else {
            Ok(())
        };
    };
    if matches!(
        action,
        PersistedCycleAction::WaitResume(resume)
            if resume.reason() == WaitReason::UserApproval
                && record.source.related_source_record_ids().len() == 3
    ) {
        return validate_pending_plan_decision_consumption(record, prior);
    }
    if let PersistedCycleAction::Control(control) = action
        && control.kind() == PersistedControlKind::PostJudgmentRecovery
    {
        return validate_post_judgment_recovery_lineage(
            record,
            prior,
            control.projection_payload(),
        );
    }
    if let PersistedCycleAction::DelegatedRuntimeStart(action) = action {
        return validate_runtime_start_lineage(record, prior, action.boundary());
    }
    if let PersistedCycleAction::DelegatedEarlyStop(action) = action {
        return validate_early_stop_lineage(record, prior, action.boundary());
    }
    let PersistedCycleAction::DelegatedDispatch(action) = action else { return Ok(()) };
    let Some(parent_id) = record.source.related_source_record_ids().first() else {
        return Err(lineage_mismatch("delegated boundary must reference its direct parent"));
    };
    if action.boundary().phase() == DelegatedDispatchPhase::PostToolUse
        && record.source.related_source_record_ids().len() != 1
    {
        return Err(lineage_mismatch("delegated Post must have exactly one direct parent"));
    }
    let parent = prior
        .iter()
        .find(|candidate| {
            candidate.source.cycle_id() == record.source.cycle_id()
                && candidate.source.record_id() == parent_id
        })
        .ok_or_else(|| lineage_mismatch("delegated boundary parent is missing or not earlier"))?;
    let correlated = match action.boundary().phase() {
        DelegatedDispatchPhase::PreToolUse => reconstruct_pre(record, prior)?.is_some(),
        DelegatedDispatchPhase::PostToolUse => reconstruct_pre(parent, prior)?.is_some_and(|pre| {
            pre.correlate_post_tool_use(record.source.record_id(), action.boundary().clone())
                .is_ok()
        }),
    };
    if !correlated || has_prior_direct_child(prior, action.boundary().phase(), parent_id) {
        return Err(lineage_mismatch(
            "delegated Pre/Post direct lineage does not match its typed parent source",
        ));
    }
    Ok(())
}

fn is_pending_plan_decision(record: &StoredCanonicalSource) -> bool {
    record.action().is_none()
        && record.source.stage() == CanonicalStage::UserApproval
        && record.source.role() == CanonicalRole::User
        && record.source.kind() == CanonicalSourceKind::UserBoundary
        && record.source.related_source_record_ids().len() == 2
}

fn is_stored_actionless_runtime_handoff(record: &StoredCanonicalSource) -> bool {
    record.action().is_none() && is_stored_runtime_handoff(record)
}

fn is_stored_runtime_handoff(record: &StoredCanonicalSource) -> bool {
    let disposition_is_exact = record.action().is_none()
        || matches!(
            record.action(),
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::CycleAuthority
        );
    disposition_is_exact
        && record.source.role() == CanonicalRole::User
        && record.source.kind() == CanonicalSourceKind::UserBoundary
        && record.source.related_source_record_ids().len() == 1
        && stored_runtime_handoff_user_prompt_source(record.source())
}

fn validate_runtime_handoff_lineage(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> Result<(), CanonicalCommitValidationError> {
    let [predecessor_id] = record.source.related_source_record_ids() else {
        return Err(lineage_mismatch("runtime handoff must reference its immediate predecessor"));
    };
    let predecessor = prior
        .last()
        .filter(|candidate| candidate.source.record_id() == predecessor_id)
        .ok_or_else(|| lineage_mismatch("runtime handoff must directly follow its predecessor"))?;
    let previous_user = prior
        .iter()
        .rev()
        .find(|candidate| {
            candidate.source.role() == CanonicalRole::User
                && candidate.source.kind() == CanonicalSourceKind::UserBoundary
        })
        .ok_or_else(|| lineage_mismatch("runtime handoff lacks a prior cycle user"))?;
    let cycle_user = prior
        .iter()
        .find(|candidate| {
            candidate.source.stage() == CanonicalStage::UserRequest
                && candidate.source.role() == CanonicalRole::User
                && candidate.source.kind() == CanonicalSourceKind::UserBoundary
        })
        .ok_or_else(|| lineage_mismatch("runtime handoff lacks cycle-user authority"))?;
    let previous_session = previous_user.source.runtime().runtime_session_ref().value();
    let previous_turn = previous_user.source.runtime().runtime_turn_ref().value();
    let incoming_session = record.source.runtime().runtime_session_ref().value();
    let incoming_turn = record.source.runtime().runtime_turn_ref().value();
    let same_session_without_new_turn = previous_session == incoming_session
        && (previous_turn.is_none() || previous_turn == incoming_turn);
    let actionful_authority_is_exact = match record.action() {
        None => true,
        Some(PersistedCycleAction::Control(action)) => {
            let foundation = prior.iter().find_map(|candidate| {
                let Some(PersistedCycleAction::Control(candidate_action)) = candidate.action()
                else {
                    return None;
                };
                if candidate_action.kind() == PersistedControlKind::CycleAuthority {
                    RecoveryAuthority::decode(candidate_action.projection_payload()).ok()
                } else {
                    None
                }
            });
            let next = RecoveryAuthority::decode(action.projection_payload()).ok();
            matches!((foundation, next), (Some(foundation), Some(next))
                if previous_session != incoming_session
                    && incoming_session == Some(next.runtime_session_id())
                    && foundation.repository_root() == next.repository_root()
                    && foundation.root_logical_agent_id() == next.root_logical_agent_id())
        }
        _ => false,
    };
    if previous_session.is_none()
        || same_session_without_new_turn
        || !actionful_authority_is_exact
        || record.source.runtime().logical_agent_id()
            != cycle_user.source.runtime().logical_agent_id()
        || record.before_state() != predecessor.after_state()
        || record.before_state() != record.after_state()
    {
        return Err(lineage_mismatch(
            "runtime handoff must preserve state and introduce one exact new formal-root pair",
        ));
    }
    Ok(())
}

fn settled_control_semantic_position(records: &[StoredCanonicalSource]) -> Option<usize> {
    let mut semantic_end = records.len();
    let mut continuation_authority = None;
    loop {
        let position = semantic_end.checked_sub(1)?;
        let prefix = &records[..semantic_end];
        if settled_recovery_handoff_is_exact(prefix, position) {
            semantic_end = position;
            continuation_authority = None;
            continue;
        }
        match prefix[position].action() {
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::OperationalFailureReview =>
            {
                crate::services::operational_failure_service::validate_record(
                    &prefix[position], &prefix[..position],
                ).ok()?;
                semantic_end = position;
            }
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::RootTurnRecovery =>
            {
                crate::services::control_boundary_service::root_turn_recovery::record_is_exact(
                    &prefix[position], &prefix[..position],
                ).then_some(())?;
                semantic_end = position;
            }
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::UserContinuation =>
            {
                if continuation_authority.is_none() {
                    continuation_authority =
                        crate::services::control_boundary_service::exact_recovery_authority(
                            &prefix[..position],
                        )
                        .ok();
                }
                continuation_authority.as_ref().is_some_and(|authority| {
                    crate::services::control_boundary_service::continuation_record_matches_authority(
                        &prefix[position], &prefix[..position], authority,
                    )
                }).then_some(())?;
                semantic_end = position;
            }
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::RuntimeRecovery =>
            {
                crate::services::runtime_recovery_service::validate_record(
                    &prefix[position],
                    &prefix[..position],
                )
                .ok()?;
                semantic_end = position;
            }
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::DelegationRecovery =>
            {
                delegation_recovery_service::validate_recovery_record(
                    &prefix[position],
                    &prefix[..position],
                )
                .ok()?;
                semantic_end = position;
            }
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::PostCompact =>
            {
                let pre_position = position.checked_sub(1)?;
                if !settled_compact_pair_is_exact(prefix, pre_position, position) {
                    return None;
                }
                semantic_end = pre_position;
            }
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::PreCompact =>
            {
                return None;
            }
            Some(PersistedCycleAction::Control(action))
                if action.kind() != PersistedControlKind::CycleAuthority =>
            {
                return None;
            }
            _ if prefix[position].source().kind() == CanonicalSourceKind::RuntimeBoundary => {
                return None;
            }
            _ => break,
        }
    }
    semantic_end.checked_sub(1)
}

fn settled_recovery_handoff_is_exact(records: &[StoredCanonicalSource], position: usize) -> bool {
    let Some(record) = records.get(position) else { return false };
    let Some(prior) = records.get(..position) else { return false };
    is_stored_actionless_runtime_handoff(record)
        && validate_runtime_handoff_lineage(record, prior).is_ok()
}

fn checkpoint_from_durable_prefix(records: &[StoredCanonicalSource]) -> Option<CompactCheckpoint> {
    let last = records.last()?;
    let mut state = CycleState::start();
    let mut last_order = 0_u64;
    for (position, record) in records.iter().enumerate() {
        let expected_order = last_order.checked_add(1)?;
        if record.order().get() != expected_order
            || record.validate_direct_lineage(&records[..position]).is_err()
        {
            return None;
        }
        state = record.validate_replay(state).ok()?;
        last_order = expected_order;
    }

    let exact_plan = |record: &&StoredCanonicalSource| {
        record.source().stage() == CanonicalStage::OrchestraPlan
            && record.source().role() == CanonicalRole::Orchestra
            && record.source().kind() == CanonicalSourceKind::OrchestraPlan
            && record.action().is_none()
            && DelegatedPlanAuthority::decode(record.source().payload()).is_ok()
    };
    let latest_judgment =
        records.iter().enumerate().rev().find_map(|(position, record)| match record.action() {
            Some(action @ PersistedCycleAction::Judgment(_)) => {
                Some((position, record, action.encode()))
            }
            _ => None,
        });
    let approved_judgment_position = records.iter().rposition(|record| {
        matches!(
            record.action(),
            Some(PersistedCycleAction::Judgment(action))
                if action.kind() == JudgmentKind::Approved
        )
    });
    let approved = if let Some(judgment_position) = approved_judgment_position {
        let approval = records[..judgment_position].iter().rev().find(|record| {
            record.source().kind() == CanonicalSourceKind::UserApproval
                && matches!(
                    record.action(),
                    Some(PersistedCycleAction::WaitResume(action))
                        if action.reason() == WaitReason::UserApproval
                )
        })?;
        let Some(PersistedCycleAction::WaitResume(action)) = approval.action() else {
            return None;
        };
        let authority = DelegatedApprovalAuthority::decode(action.authority_payload()?).ok()?;
        let mut plans = approval
            .source()
            .related_source_record_ids()
            .iter()
            .filter_map(|id| records.iter().find(|record| record.source().record_id() == id))
            .filter(exact_plan);
        let plan = plans.next()?;
        if plans.next().is_some() {
            return None;
        }
        Some((approval, plan, authority))
    } else {
        None
    };

    let mut authority_bytes = Vec::new();
    if let Some((approval, plan, _)) = &approved {
        authority_bytes.extend_from_slice(approval.source().envelope_hash().as_bytes());
        authority_bytes.extend_from_slice(plan.source().envelope_hash().as_bytes());
    } else if let Some(plan) = records.iter().rev().find(exact_plan) {
        authority_bytes.extend_from_slice(plan.source().envelope_hash().as_bytes());
    }
    if let Some((_, judgment, _)) = &latest_judgment {
        authority_bytes.extend_from_slice(judgment.source().envelope_hash().as_bytes());
    }

    let execution_binding = latest_judgment.as_ref().and_then(|(position, _, _)| {
        records[position + 1..]
            .iter()
            .rev()
            .find(|record| record.source().kind() == CanonicalSourceKind::RuntimeIdentityBinding)
            .map(|record| record.source().envelope_hash())
    });

    let mut pending_permission = None::<(&str, PermissionBoundary)>;
    for record in records {
        if matches!(
            record.action(),
            Some(PersistedCycleAction::Judgment(action))
                if action.kind().is_termination()
        ) {
            pending_permission = None;
            continue;
        }
        let Some(PersistedCycleAction::Control(action)) = record.action() else {
            continue;
        };
        match action.kind() {
            PersistedControlKind::PermissionRequest => {
                if pending_permission.is_some() {
                    return None;
                }
                let boundary = PermissionBoundary::decode(action.projection_payload()).ok()?;
                let (approval, _, approved_authority) = approved.as_ref()?;
                if record.source().related_source_record_ids()
                    != [approval.source().record_id().to_owned()]
                    || boundary.current_scope() != approved_authority.approved_scope()
                {
                    return None;
                }
                pending_permission = Some((record.source().record_id(), boundary));
            }
            PersistedControlKind::PermissionDecision => {
                let (request_record_id, pending) = pending_permission.take()?;
                let decision = PermissionBoundary::decode(action.projection_payload()).ok()?;
                if record.source().related_source_record_ids() != [request_record_id.to_owned()]
                    || !matches!(
                        decision.decision(),
                        PermissionDecision::Allowed | PermissionDecision::Denied
                    )
                    || decision.current_scope() != pending.current_scope()
                    || decision.requested_scope() != pending.requested_scope()
                    || decision.impact() != pending.impact()
                    || (decision.decision() == PermissionDecision::Allowed
                        && decision.decision_record_id() != Some(record.source().record_id()))
                {
                    return None;
                }
            }
            PersistedControlKind::Interruption => pending_permission = None,
            _ => {}
        }
    }
    let pending_boundary = if let Some((_, boundary)) = pending_permission {
        Some(boundary.encode())
    } else {
        let mut unjudged = records.iter().filter(|candidate| {
            crate::services::delegated_lifecycle_service::followup::is_return(candidate)
                && !records.iter().any(|record| {
                    if crate::services::delegated_lifecycle_service::followup::reviews_result(
                        record,
                        candidate.source().record_id(),
                    ) {
                        return true;
                    }
                    let Some(PersistedCycleAction::Judgment(action)) = record.action() else {
                        return false;
                    };
                    match record.source().related_source_record_ids() {
                        related if action.kind().is_termination() => {
                            related.iter().any(|related| related == candidate.source().record_id())
                        }
                        [related] => related == candidate.source().record_id(),
                        [_, related] if action.kind() == JudgmentKind::InterruptReceived => {
                            related == candidate.source().record_id()
                        }
                        _ => false,
                    }
                })
        });
        let candidate = unjudged.next();
        if unjudged.next().is_some() {
            return None;
        }
        candidate.map(|record| record.source().envelope_hash().as_bytes().to_vec())
    };

    CompactCheckpoint::new(
        state,
        approved.as_ref().map(|(_, _, authority)| authority.approved_scope().as_bytes()),
        (!authority_bytes.is_empty()).then_some(authority_bytes.as_slice()),
        execution_binding.as_ref().map(|hash| hash.as_bytes().as_slice()),
        pending_boundary.as_deref(),
        latest_judgment.as_ref().map(|(_, _, action)| action.as_slice()),
        last.source().record_id(),
    )
    .ok()
}

fn settled_compact_pair_is_exact(
    records: &[StoredCanonicalSource],
    pre_position: usize,
    post_position: usize,
) -> bool {
    if pre_position.checked_add(1) != Some(post_position)
        || post_position.checked_add(1) != Some(records.len())
    {
        return false;
    }
    let Some(previous_position) = pre_position.checked_sub(1) else { return false };
    let previous = &records[previous_position];
    let pre = &records[pre_position];
    let post = &records[post_position];
    let Some(PersistedCycleAction::Control(pre_action)) = pre.action() else { return false };
    let Some(PersistedCycleAction::Control(post_action)) = post.action() else { return false };
    if pre_action.kind() != PersistedControlKind::PreCompact
        || post_action.kind() != PersistedControlKind::PostCompact
    {
        return false;
    }
    let Ok(before_checkpoint) = CompactCheckpoint::decode(pre_action.projection_payload()) else {
        return false;
    };
    let Ok(after_checkpoint) = CompactCheckpoint::decode(post_action.projection_payload()) else {
        return false;
    };
    let Some(expected_checkpoint) = checkpoint_from_durable_prefix(&records[..pre_position]) else {
        return false;
    };
    let current_session = records[..pre_position]
        .iter()
        .rev()
        .find(|candidate| {
            candidate.source().role() == CanonicalRole::User
                && candidate.source().kind() == CanonicalSourceKind::UserBoundary
        })
        .and_then(|candidate| candidate.source().runtime().runtime_session_ref().value());
    previous.order().get().checked_add(1) == Some(pre.order().get())
        && pre.order().get().checked_add(1) == Some(post.order().get())
        && previous.source().cycle_id() == pre.source().cycle_id()
        && pre.source().cycle_id() == post.source().cycle_id()
        && pre.source().stage() == post.source().stage()
        && pre_action.expected_stage() == pre.source().stage()
        && post_action.expected_stage() == post.source().stage()
        && pre_action.expected_attempt_sequence() == post_action.expected_attempt_sequence()
        && pre.source().role() == CanonicalRole::Orchestra
        && post.source().role() == CanonicalRole::Orchestra
        && pre.source().kind() == CanonicalSourceKind::RuntimeBoundary
        && post.source().kind() == CanonicalSourceKind::RuntimeBoundary
        && !pre.source().payload().is_empty()
        && !post.source().payload().is_empty()
        && pre.source().source_ref() == post.source().source_ref()
        && pre.source().runtime() == post.source().runtime()
        && current_session.is_some()
        && pre.source().runtime().runtime_session_ref().value() == current_session
        && pre.source().runtime().runtime_turn_ref().value().is_some()
        && pre.source().runtime().logical_agent_id() == &ProvenanceRef::Unavailable
        && pre.source().runtime().runtime_agent_id() == &ProvenanceRef::Unavailable
        && pre.source().runtime().parent_logical_agent_id() == &ProvenanceRef::NotApplicable
        && pre.source().related_source_record_ids() == [previous.source().record_id().to_owned()]
        && post.source().related_source_record_ids() == [pre.source().record_id().to_owned()]
        && previous.after_state() == pre.before_state()
        && pre.before_state() == pre.after_state()
        && pre.after_state() == post.before_state()
        && post.before_state() == post.after_state()
        && before_checkpoint == expected_checkpoint
        && after_checkpoint == expected_checkpoint
}

fn consumes_pending_plan_decision(
    pending: &StoredCanonicalSource,
    next: &StoredCanonicalSource,
) -> bool {
    if !is_pending_plan_decision(pending) {
        return false;
    }
    let [pending_wait_id, pending_plan_id] = pending.source.related_source_record_ids() else {
        return false;
    };
    let [next_wait_id, next_plan_id, next_pending_id] = next.source.related_source_record_ids()
    else {
        return false;
    };
    matches!(
        next.action(),
        Some(PersistedCycleAction::WaitResume(resume))
            if resume.reason() == WaitReason::UserApproval
    ) && next_wait_id == pending_wait_id
        && next_plan_id == pending_plan_id
        && next_pending_id == pending.source.record_id()
        && next.source.payload() == pending.source.payload()
        && next.source.runtime() == pending.source.runtime()
}

fn has_unconsumed_pending_plan_decision(prior: &[StoredCanonicalSource]) -> bool {
    prior.iter().enumerate().any(|(index, pending)| {
        is_pending_plan_decision(pending)
            && !prior.iter().enumerate().skip(index + 1).any(|(next_position, next)| {
                consumes_pending_plan_decision(pending, next)
                    && settled_control_semantic_position(&prior[..next_position]) == Some(index)
            })
    })
}

fn validate_pending_plan_decision_lineage(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> Result<(), CanonicalCommitValidationError> {
    let [wait_id, plan_id] = record.source.related_source_record_ids() else {
        return Err(lineage_mismatch(
            "pending plan decision must reference one wait judgment and its plan",
        ));
    };
    let wait_position = prior
        .iter()
        .position(|candidate| candidate.source.record_id() == wait_id)
        .ok_or_else(|| lineage_mismatch("pending plan decision wait is missing"))?;
    let wait = &prior[wait_position];
    if settled_control_semantic_position(prior) != Some(wait_position) {
        return Err(lineage_mismatch(
            "pending plan decision may follow only its wait and exact settled control suffix",
        ));
    }
    let Some(PersistedCycleAction::Judgment(wait_action)) = wait.action() else {
        return Err(lineage_mismatch("pending plan decision wait lacks its judgment"));
    };
    let plan = prior
        .iter()
        .find(|candidate| candidate.source.record_id() == plan_id)
        .ok_or_else(|| lineage_mismatch("pending plan decision plan is missing"))?;
    let cycle_user = prior
        .iter()
        .find(|candidate| {
            candidate.source.stage() == CanonicalStage::UserRequest
                && candidate.source.role() == CanonicalRole::User
                && candidate.source.kind() == CanonicalSourceKind::UserBoundary
        })
        .ok_or_else(|| lineage_mismatch("pending plan decision cycle authority is missing"))?;
    let exact_wait = wait_action.kind() == JudgmentKind::PlanReadyForApproval
        && wait_action.next()
            == ody_domain::canonical_cycle::NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            }
        && wait.source.related_source_record_ids() == [plan_id.to_owned()];
    let exact_plan = plan.source.stage() == CanonicalStage::OrchestraPlan
        && plan.source.role() == CanonicalRole::Orchestra
        && plan.source.kind() == CanonicalSourceKind::OrchestraPlan
        && plan.action().is_none()
        && plan.before_state() == wait.before_state()
        && DelegatedPlanAuthority::decode(plan.source.payload()).is_ok();
    let exact_runtime = record.source.runtime().runtime_session_ref().value().is_some()
        && record.source.runtime().logical_agent_id()
            == cycle_user.source.runtime().logical_agent_id()
        && record.source.runtime().runtime_turn_ref().value().is_some()
        && record.source.runtime().runtime_agent_id() == &ProvenanceRef::NotApplicable
        && record.source.runtime().parent_logical_agent_id() == &ProvenanceRef::NotApplicable;
    let same_session = prior
        .iter()
        .rev()
        .find(|candidate| {
            candidate.source.role() == CanonicalRole::User
                && candidate.source.kind() == CanonicalSourceKind::UserBoundary
        })
        .is_some_and(|current_user| {
            current_user.source.runtime().runtime_session_ref().value()
                == record.source.runtime().runtime_session_ref().value()
        });
    if !exact_wait
        || !exact_plan
        || !exact_runtime
        || !same_session
        || record.source.payload().is_empty()
        || record.before_state() != wait.after_state()
        || record.before_state() != record.after_state()
        || has_unconsumed_pending_plan_decision(prior)
    {
        return Err(lineage_mismatch(
            "pending plan decision does not uniquely match the actual user boundary",
        ));
    }
    Ok(())
}

fn validate_pending_plan_decision_consumption(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> Result<(), CanonicalCommitValidationError> {
    let [_, _, _] = record.source.related_source_record_ids() else {
        return Err(lineage_mismatch(
            "plan decision must reference its wait, plan, and pending prompt",
        ));
    };
    let pending_position = settled_control_semantic_position(prior)
        .ok_or_else(|| lineage_mismatch("plan decision pending prompt is missing"))?;
    let pending = &prior[pending_position];
    if !consumes_pending_plan_decision(pending, record) {
        return Err(lineage_mismatch("plan decision does not consume the exact pending prompt"));
    }
    validate_pending_plan_decision_lineage(pending, &prior[..pending_position])
}

fn validate_post_judgment_recovery_lineage(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
    payload: &[u8],
) -> Result<(), CanonicalCommitValidationError> {
    let evidence = PostJudgmentRecoveryEvidence::decode(payload)
        .map_err(|_| lineage_mismatch("post-judgment recovery has invalid typed evidence"))?;
    let return_position = prior
        .iter()
        .position(|candidate| {
            candidate.order() == evidence.agent_return_order()
                && candidate.source().record_id() == evidence.agent_return_record_id()
                && candidate.source().envelope_hash() == evidence.agent_return_envelope_hash()
        })
        .ok_or_else(|| lineage_mismatch("post-judgment recovery agent return is missing"))?;
    let judgment_position = return_position
        .checked_add(1)
        .ok_or_else(|| lineage_mismatch("post-judgment recovery lineage overflow"))?;
    let agent_return = &prior[return_position];
    let judgment = prior
        .get(judgment_position)
        .filter(|candidate| {
            candidate.order() == evidence.judgment_order()
                && candidate.source().record_id() == evidence.judgment_record_id()
                && candidate.source().envelope_hash() == evidence.judgment_envelope_hash()
        })
        .ok_or_else(|| {
            lineage_mismatch(
                "post-judgment recovery judgment does not directly follow its exact return",
            )
        })?;
    let Some(PersistedCycleAction::Judgment(judgment_action)) = judgment.action() else {
        return Err(lineage_mismatch(
            "post-judgment recovery parent has no durable judgment action",
        ));
    };
    let direct_recovery_order = judgment.order().get().checked_add(1) == Some(record.order().get());
    let exact_return = agent_return.source().cycle_id() == evidence.cycle_id()
        && agent_return.source().stage() == evidence.stage()
        && expected_delegated_role(evidence.stage()) == Some(agent_return.source().role())
        && crate::services::delegated_lifecycle_service::followup::is_return(agent_return)
        && agent_return.before_state() == agent_return.after_state()
        && agent_return.after_state() == judgment.before_state()
        && agent_return.source().runtime().runtime_session_ref().value()
            == Some(evidence.runtime_session_id())
        && agent_return.source().runtime().runtime_agent_id().value().is_some()
        && agent_return.source().runtime().parent_logical_agent_id()
            == judgment.source().runtime().logical_agent_id();
    let exact_judgment = judgment.source().cycle_id() == evidence.cycle_id()
        && judgment.source().stage() == evidence.stage()
        && judgment.source().role() == CanonicalRole::Orchestra
        && judgment.source().kind() == CanonicalSourceKind::OrchestraJudgment
        && judgment.source().related_source_record_ids()
            == [evidence.agent_return_record_id().to_owned()]
        && judgment_action.expected_stage() == evidence.stage()
        && judgment_action.expected_attempt_sequence() == evidence.judged_attempt_sequence()
        && expected_retry_kind(evidence.stage()) == Some(judgment_action.kind())
        && judgment_action.next() == ody_domain::canonical_cycle::NextDecision::RetryCurrent
        && judgment.source().runtime().runtime_agent_id() == &ProvenanceRef::Unavailable
        && judgment.source().runtime().parent_logical_agent_id() == &ProvenanceRef::NotApplicable;
    let exact_recovery = record.source().related_source_record_ids()
        == [evidence.judgment_record_id().to_owned()]
        && record.source().runtime().runtime_session_ref().value()
            == Some(evidence.runtime_session_id())
        && record.source().runtime().runtime_turn_ref().value()
            == Some(evidence.predecessor_root_turn_id())
        && judgment.source().runtime().runtime_session_ref().value()
            == Some(evidence.runtime_session_id())
        && judgment.source().runtime().runtime_turn_ref().value()
            == Some(evidence.predecessor_root_turn_id())
        && record.source().runtime().logical_agent_id()
            == judgment.source().runtime().logical_agent_id()
        && judgment.after_state() == record.before_state();
    let duplicate_child = prior.iter().any(|candidate| {
        matches!(
            candidate.action(),
            Some(PersistedCycleAction::Control(control))
                if control.kind() == PersistedControlKind::PostJudgmentRecovery
                    && candidate.source().related_source_record_ids()
                        == [evidence.judgment_record_id().to_owned()]
        )
    });
    if !direct_recovery_order
        || !exact_return
        || !exact_judgment
        || !exact_recovery
        || duplicate_child
    {
        return Err(lineage_mismatch(
            "post-judgment recovery does not uniquely consume the exact return/judgment chain",
        ));
    }
    Ok(())
}

const fn expected_retry_kind(stage: CanonicalStage) -> Option<JudgmentKind> {
    match stage {
        CanonicalStage::ImplementationPlanning => Some(JudgmentKind::RetryPlanning),
        CanonicalStage::Implementation => Some(JudgmentKind::RetryCodegen),
        CanonicalStage::Review => Some(JudgmentKind::RetryReview),
        CanonicalStage::Correction => Some(JudgmentKind::RetryCorrection),
        CanonicalStage::Verification => Some(JudgmentKind::RetryTest),
        CanonicalStage::ReportClose => Some(JudgmentKind::RetryReport),
        CanonicalStage::UserRequest
        | CanonicalStage::OrchestraPlan
        | CanonicalStage::UserApproval
        | CanonicalStage::FinalReport => None,
    }
}

const fn expected_delegated_role(stage: CanonicalStage) -> Option<CanonicalRole> {
    match stage {
        CanonicalStage::ImplementationPlanning => Some(CanonicalRole::Planning),
        CanonicalStage::Implementation | CanonicalStage::Correction => Some(CanonicalRole::Codegen),
        CanonicalStage::Review => Some(CanonicalRole::Review),
        CanonicalStage::Verification => Some(CanonicalRole::Test),
        CanonicalStage::ReportClose => Some(CanonicalRole::CycleReport),
        CanonicalStage::UserRequest
        | CanonicalStage::OrchestraPlan
        | CanonicalStage::UserApproval
        | CanonicalStage::FinalReport => None,
    }
}

fn validate_runtime_start_lineage(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
    boundary: &RuntimeStartBoundary,
) -> Result<(), CanonicalCommitValidationError> {
    let [injection_id, pre_id] = record.source.related_source_record_ids() else {
        return Err(lineage_mismatch(
            "delegated runtime Start must reference one injection and one selected Pre",
        ));
    };
    let pre = prior
        .iter()
        .find(|candidate| {
            candidate.source.cycle_id() == record.source.cycle_id()
                && candidate.source.record_id() == pre_id
        })
        .map(|candidate| reconstruct_pre(candidate, prior))
        .transpose()?.flatten()
        .ok_or_else(|| lineage_mismatch("delegated runtime Start selected Pre is missing"))?;
    let correlated = pre.reservation().injection_record_id() == injection_id
        && pre.observe_runtime_start(record.source.record_id(), boundary.clone()).is_ok();
    let duplicated = prior.iter().any(|candidate| {
        matches!(candidate.action(), Some(PersistedCycleAction::DelegatedRuntimeStart(_)))
            && candidate.source.related_source_record_ids()
                == [injection_id.clone(), pre_id.clone()]
    });
    if !correlated || duplicated {
        return Err(lineage_mismatch(
            "delegated runtime Start does not uniquely correlate with its typed selected Pre",
        ));
    }
    Ok(())
}

fn validate_early_stop_lineage(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
    boundary: &EarlyStopBoundary,
) -> Result<(), CanonicalCommitValidationError> {
    let [injection_id, pre_id] = record.source.related_source_record_ids() else {
        return Err(lineage_mismatch(
            "delegated early Stop must reference one injection and one selected Pre",
        ));
    };
    let pre = prior
        .iter()
        .find(|candidate| {
            candidate.source.cycle_id() == record.source.cycle_id()
                && candidate.source.record_id() == pre_id
        })
        .map(|candidate| reconstruct_pre(candidate, prior))
        .transpose()?.flatten()
        .ok_or_else(|| lineage_mismatch("delegated early Stop selected Pre is missing"))?;
    let correlated = pre.reservation().injection_record_id() == injection_id
        && pre.observe_early_stop(record.source.record_id(), boundary.clone()).is_ok();
    let duplicated = prior.iter().any(|candidate| {
        matches!(candidate.action(), Some(PersistedCycleAction::DelegatedEarlyStop(_)))
            && candidate.source.related_source_record_ids()
                == [injection_id.clone(), pre_id.clone()]
    });
    if !correlated || duplicated {
        return Err(lineage_mismatch(
            "delegated early Stop does not uniquely correlate with its typed selected Pre",
        ));
    }
    Ok(())
}

fn reconstruct_pre(
    pre_record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> Result<Option<ObservedDelegatedDispatch>, CanonicalCommitValidationError> {
    let Some(PersistedCycleAction::DelegatedDispatch(action)) = pre_record.action() else {
        return Ok(None);
    };
    if action.boundary().phase() != DelegatedDispatchPhase::PreToolUse {
        return Ok(None);
    }
    let Some(injection_id) = pre_record.source.related_source_record_ids().first() else {
        return Ok(None);
    };
    let end = prior
        .iter()
        .position(|r| r.source().record_id() == pre_record.source().record_id())
        .unwrap_or(prior.len());
    let Some(injection_record) = prior.iter().find(|candidate| {
        candidate.source.cycle_id() == pre_record.source.cycle_id()
            && candidate.source.record_id() == injection_id
            && candidate.source.kind() == CanonicalSourceKind::InjectionBundle
            && candidate.action.is_none()
    }) else {
        return Ok(None);
    };
    let context = crate::services::selective_verification::validation_context::ValidationContext::new(prior);
    let injection = context.instruction(injection_record).map_err(|source| {
        CanonicalCommitValidationError::StoredInstructionDecode {
            detail: format!(
                "cycle={} order={} record={} parent_order={} parent={} format={:?} stage={}",
                pre_record.source().cycle_id(), pre_record.order(), pre_record.source().record_id(),
                injection_record.order(), injection_record.source().record_id(),
                String::from_utf8_lossy(injection_record.source().payload().get(..4).unwrap_or_default()),
                injection_record.source().stage().number(),
            ),
            source,
        }
    })?;
    if !injection_matches_source(&injection, injection_record.source())
        || crate::services::delegated_lifecycle_service::initial_review::validate_pre_authority(
            pre_record.source(), &prior[..end], true,
        ).is_err()
    {
        return Ok(None);
    }
    Ok(DispatchReservation::new((*injection).clone(), injection_record.source.record_id())
        .ok()
        .and_then(|reservation| reservation
            .observe_pre_tool_use(pre_record.source.record_id(), action.boundary().clone()).ok()))
}

fn injection_matches_source(
    injection: &CompleteDelegatedInjection,
    source: &CanonicalSourceEnvelope,
) -> bool {
    source.cycle_id() == injection.cycle_id()
        && source.stage() == injection.attempt().stage()
        && source.role() == CanonicalRole::Orchestra
        && source.kind() == CanonicalSourceKind::InjectionBundle
        && source.payload() == injection.encode()
        && source.runtime().runtime_session_ref().value()
            == Some(injection.expected_runtime_session_id())
        && source.runtime().runtime_turn_ref().value() == Some(injection.expected_runtime_turn_id())
        && source.runtime().logical_agent_id().value()
            == Some(injection.expected_logical_parent_id())
        && source.runtime().runtime_agent_id() == &ProvenanceRef::Unavailable
        && source.runtime().parent_logical_agent_id() == &ProvenanceRef::NotApplicable
        && crate::services::delegated_lifecycle_service::initial_review::revision_refs(
            source, injection,
        )
        .is_ok()
}

fn has_prior_direct_child(
    prior: &[StoredCanonicalSource],
    phase: DelegatedDispatchPhase,
    parent_id: &str,
) -> bool {
    prior.iter().any(|candidate| {
        matches!(
            candidate.action(),
            Some(PersistedCycleAction::DelegatedDispatch(action))
                if action.boundary().phase() == phase
                    && candidate.source.related_source_record_ids().first().map(String::as_str) == Some(parent_id)
        )
    })
}

fn lineage_mismatch(detail: &'static str) -> CanonicalCommitValidationError {
    CanonicalCommitValidationError::SourceSemanticMismatch(detail)
}

/// Current persistent head for one exact cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalCycleHead {
    last_order: NonZeroU64,
    state: CycleStateFingerprint,
}

impl CanonicalCycleHead {
    /// Creates a typed head from adapter-validated values.
    #[must_use]
    pub const fn new(last_order: NonZeroU64, state: CycleStateFingerprint) -> Self {
        Self { last_order, state }
    }

    /// Returns the last committed per-cycle evidence order.
    #[must_use]
    pub const fn last_order(self) -> NonZeroU64 {
        self.last_order
    }

    /// Returns the current committed cycle-state fingerprint.
    #[must_use]
    pub const fn state(self) -> CycleStateFingerprint {
        self.state
    }
}

/// Whether a commit appended a row or matched an exact prior commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitDisposition {
    /// A new source and head update committed.
    Appended,
    /// An exact idempotent replay returned the original receipt.
    AlreadyPresent,
}

/// Immutable receipt returned only after exact transactional readback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalCommitReceipt {
    disposition: CommitDisposition,
    order: NonZeroU64,
    envelope_hash: Sha256Digest,
    state: CycleStateFingerprint,
}

impl CanonicalCommitReceipt {
    /// Creates a receipt from adapter-verified committed values.
    #[must_use]
    pub const fn new(
        disposition: CommitDisposition,
        order: NonZeroU64,
        envelope_hash: Sha256Digest,
        state: CycleStateFingerprint,
    ) -> Self {
        Self { disposition, order, envelope_hash, state }
    }

    /// Returns whether the operation appended or replayed exactly.
    #[must_use]
    pub const fn disposition(self) -> CommitDisposition {
        self.disposition
    }

    /// Returns the stable original per-cycle order.
    #[must_use]
    pub const fn order(self) -> NonZeroU64 {
        self.order
    }

    /// Returns the committed exact-envelope hash.
    #[must_use]
    pub const fn envelope_hash(self) -> Sha256Digest {
        self.envelope_hash
    }

    /// Returns the committed cycle-state fingerprint.
    #[must_use]
    pub const fn state(self) -> CycleStateFingerprint {
        self.state
    }
}

/// Stable high-level classification of a canonical store failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalStoreErrorKind {
    /// Same replay identity was reused with different immutable content.
    ConflictingReplay,
    /// The expected cycle order or state head was stale or out of order.
    StaleHead,
    /// Required related source evidence does not exist in the same cycle.
    MissingRelatedSource,
    /// A pending permission or compact boundary forbids this next canonical write.
    ControlGateClosed,
    /// Stored bytes, hashes, schema, or transactional readback failed integrity checks.
    Integrity,
    /// Underlying storage operation failed.
    Storage,
}

/// What an adapter proved about one failed canonical append.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalCommitEffect {
    /// No conclusive effect evidence is available; the caller must not retry.
    Unknown,
    /// The transaction was rolled back and its exact source/head readback stayed unchanged.
    ConfirmedNoCommit,
}

/// Persistence failure with a stable kind and adapter detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalStoreError {
    kind: CanonicalStoreErrorKind,
    detail: String,
    commit_effect: CanonicalCommitEffect,
    compact_pending: bool,
}

impl CanonicalStoreError {
    /// Creates an adapter failure without exposing adapter-specific error types in the port.
    #[must_use]
    pub fn new(kind: CanonicalStoreErrorKind, detail: impl Into<String>) -> Self {
        Self { kind, detail: detail.into(), commit_effect: CanonicalCommitEffect::Unknown, compact_pending: false }
    }

    /// Identifies the exact compact gate without making its diagnostic text a retry protocol.
    /// This is transient adapter evidence, never a persisted control or execution grant.
    #[must_use]
    pub fn pending_compact() -> Self {
        Self {
            kind: CanonicalStoreErrorKind::ControlGateClosed,
            detail: "pending pre-compact checkpoint requires its exact post-compact continuation".into(),
            commit_effect: CanonicalCommitEffect::Unknown,
            compact_pending: true,
        }
    }

    /// True only for a producer-identified compact gate, not other closed gates.
    #[must_use]
    pub const fn is_compact_pending(&self) -> bool { self.compact_pending }

    /// Adds adapter-proven transaction evidence to an otherwise unchanged failure.
    #[must_use]
    pub fn with_commit_effect(mut self, commit_effect: CanonicalCommitEffect) -> Self {
        self.commit_effect = commit_effect;
        self
    }

    /// Returns the proven effect classification; legacy errors default to Unknown.
    #[must_use]
    pub const fn commit_effect(&self) -> CanonicalCommitEffect {
        self.commit_effect
    }

    /// Returns the stable failure classification.
    #[must_use]
    pub const fn kind(&self) -> CanonicalStoreErrorKind {
        self.kind
    }

    /// Returns the adapter detail.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for CanonicalStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?}: {}", self.kind, self.detail)
    }
}

impl std::error::Error for CanonicalStoreError {}

/// Store result type.
pub type CanonicalStoreResult<T> = Result<T, CanonicalStoreError>;

/// Append/readback/CAS boundary for exact canonical source evidence.
pub trait CanonicalEvidenceStore: Send + Sync {
    /// Atomically appends one exact source and optional state action, or returns an exact replay.
    ///
    /// The store must resolve an existing `(cycle_id, record_id)` before checking the current head.
    /// Equal immutable content returns the original receipt regardless of the caller's now-stale
    /// `expected_previous_order`; different content is a conflicting replay. A new write must
    /// remain blocked between permission request/decision, pre/post compact, and
    /// interruption/handoff-judgment pairs. A new first append requires order zero and the
    /// fingerprint of [`CycleState::start`].
    ///
    /// # Errors
    ///
    /// Returns a typed conflict, stale-head, integrity, linkage, or storage error without mutation
    /// on failure.
    fn commit(
        &self,
        command: &CanonicalSourceCommit,
    ) -> CanonicalStoreResult<CanonicalCommitReceipt>;

    /// Reads one exact source only when cycle and record identities both match.
    ///
    /// # Errors
    ///
    /// Returns an integrity or storage error rather than reconstructed/fallback source data.
    fn read_source(
        &self,
        cycle_id: &str,
        record_id: &str,
    ) -> CanonicalStoreResult<Option<StoredCanonicalSource>>;

    /// Reads all exact sources for one cycle in store-assigned canonical order.
    ///
    /// The returned records must come from one stable snapshot whose final source and replayed
    /// state match the cycle head observed in that same snapshot. Callers may therefore replay the
    /// returned stream without performing a second, race-prone head read.
    ///
    /// # Errors
    ///
    /// Returns an integrity or storage error when exact ordered readback cannot be proved.
    fn read_cycle(&self, cycle_id: &str) -> CanonicalStoreResult<Vec<StoredCanonicalSource>>;

    /// Reads the current per-cycle order and state fingerprint.
    ///
    /// # Errors
    ///
    /// Returns an integrity or storage error when the head cannot be read exactly.
    fn read_head(&self, cycle_id: &str) -> CanonicalStoreResult<Option<CanonicalCycleHead>>;
}

/// Additive read capability for exact canonical-prefix hashing.
pub trait CanonicalPrefixSnapshotReader: Send + Sync {
    /// Reads a validated exact prefix or returns an error without partial data.
    ///
    /// # Errors
    ///
    /// Returns an integrity or storage error when the exact anchored prefix cannot be proved.
    fn read_prefix_snapshot(
        &self,
        logical_cycle_id: &str,
        anchor_order: NonZeroU64,
        anchor_record_id: &str,
    ) -> CanonicalStoreResult<CanonicalPrefixSnapshot>;
}

/// Invalid in-memory atomic command construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalCommitValidationError {
    /// Stored action could not legally replay from the supplied before state.
    Replay(ReplayActionError),
    /// Replayed action did not produce the supplied after state.
    ActionResultMismatch,
    /// Stored before/after fingerprints did not match exact domain replay.
    StoredStateMismatch,
    /// The exact source metadata does not describe the state action it would accompany.
    SourceSemanticMismatch(&'static str),
    /// Exact code-evidence coordinates and original validation failure.
    StoredCodeEvidenceInvalid(String),
    /// Exact instruction decoding failed, independently of parent/correlation validity.
    StoredInstructionDecode {
        /// Exact source and parent coordinates at the failed boundary.
        detail: String,
        /// Original strict injection decoding failure.
        source: DelegationError,
    },
}

impl From<ReplayActionError> for CanonicalCommitValidationError {
    fn from(error: ReplayActionError) -> Self {
        Self::Replay(error)
    }
}

impl fmt::Display for CanonicalCommitValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Replay(error) => write!(formatter, "atomic action replay failed: {error}"),
            Self::ActionResultMismatch => {
                formatter.write_str("atomic action result does not match supplied after state")
            }
            Self::StoredStateMismatch => {
                formatter.write_str("stored source state fingerprint does not match exact replay")
            }
            Self::SourceSemanticMismatch(detail) => {
                write!(formatter, "canonical source/action semantic mismatch: {detail}")
            }
            Self::StoredCodeEvidenceInvalid(detail) => formatter.write_str(detail),
            Self::StoredInstructionDecode { detail, source } => {
                write!(formatter, "stored delegated instruction decode failed: {detail}: {source:?}: {source}")
            }
        }
    }
}

impl std::error::Error for CanonicalCommitValidationError {}

fn validate_action_source(
    before: CycleState,
    source: &CanonicalSourceEnvelope,
    action: &PersistedCycleAction,
) -> Result<(), CanonicalCommitValidationError> {
    match action {
        PersistedCycleAction::Judgment(judgment) => {
            validate_judgment_source(before, source, judgment)?;
        }
        PersistedCycleAction::WaitResume(_) => {
            let CycleStateView::Waiting { reason, resume_at, .. } = before.view() else {
                return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                    "wait-resume source requires the matching waiting state",
                ));
            };
            let kind_matches = match reason {
                WaitReason::UserApproval => matches!(
                    source.kind(),
                    CanonicalSourceKind::UserApproval | CanonicalSourceKind::UserBoundary
                ),
                WaitReason::UserClarification => source.kind() == CanonicalSourceKind::UserBoundary,
                _ => {
                    return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                        "wait-resume source uses an unsupported wait reason",
                    ));
                }
            };
            if source.stage() != resume_at || source.role() != CanonicalRole::User || !kind_matches
            {
                return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                    "wait-resume source must be the exact user boundary for the resume stage",
                ));
            }
        }
        PersistedCycleAction::Control(control) => {
            validate_control_source(before, source, control.kind(), control.projection_payload())?;
        }
        PersistedCycleAction::DelegatedDispatch(action) => {
            validate_delegated_dispatch_source(before, source, action.boundary())?;
        }
        PersistedCycleAction::DelegatedRuntimeStart(action) => {
            validate_delegated_runtime_start_source(before, source, action.boundary())?;
        }
        PersistedCycleAction::DelegatedEarlyStop(action) => {
            validate_delegated_early_stop_source(before, source, action.boundary())?;
        }
    }
    Ok(())
}

fn validate_judgment_source(
    before: CycleState,
    source: &CanonicalSourceEnvelope,
    judgment: &PersistedJudgmentAction,
) -> Result<(), CanonicalCommitValidationError> {
    if judgment.kind() == JudgmentKind::PlanChangeTerminated {
        return crate::services::stage3_early_termination::validate_source(before, source, judgment)
            .map_err(|_| lineage_mismatch("invalid Stage3 early termination source"));
    }
    if judgment.kind() == JudgmentKind::PartialWorkForReport {
        return crate::services::partial_report::validate_source(before, source, judgment)
            .map_err(|_| lineage_mismatch("invalid partial-report source"));
    }
    if judgment.kind() == JudgmentKind::StageTransitionReviewed {
        return crate::services::stage_transition::validate_source(before, source, judgment)
            .map_err(|_| lineage_mismatch("invalid stage transition source"));
    }
    let attempt =
        before.attempt().ok_or(CanonicalCommitValidationError::SourceSemanticMismatch(
            "judgment source requires an active cycle attempt",
        ))?;
    if matches!(judgment.kind(), JudgmentKind::FailureTerminated | JudgmentKind::OperationalFailureTerminated) {
        let evidence =
            ody_domain::canonical_close::FailureTerminationEvidence::decode(source.payload())
                .map_err(|_| {
                    CanonicalCommitValidationError::SourceSemanticMismatch(
                        "invalid failure close evidence",
                    )
                })?;
        if source.stage() != attempt.stage()
            || source.role() != CanonicalRole::Orchestra
            || source.kind() != CanonicalSourceKind::FinalClose
            || !evidence.matches_state(before)
            || source.cycle_id() != evidence.cycle_id()
            || source.related_source_record_ids() != evidence.reviewed_source_record_ids()
            || evidence.reason() != judgment.rationale()
            || evidence.judgment() != (judgment.kind(), judgment.next())
        {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "failure close source and action differ",
            ));
        }
        return Ok(());
    }
    if judgment.kind() == JudgmentKind::UserTerminated {
        return validate_user_termination_judgment_source(
            before,
            attempt.stage(),
            source,
            judgment,
        );
    }
    if matches!(before.view(), CycleStateView::ReportCloseOperations(_))
        && source.kind() == CanonicalSourceKind::OrchestraJudgment
    {
        let evidence =
            Stage9PublicationOutcomeEvidenceV1::decode(source.payload()).map_err(|_| {
                CanonicalCommitValidationError::SourceSemanticMismatch(
                    "Stage 9 judgment requires typed publication outcome evidence",
                )
            })?;
        if source.stage() != CanonicalStage::ReportClose
            || source.role() != CanonicalRole::Orchestra
            || !evidence.matches_state(before)
            || source.cycle_id() != evidence.cycle_id()
            || source.related_source_record_ids().len() != 1
            || evidence.rationale() != judgment.rationale()
            || evidence.judgment() != (judgment.kind(), judgment.next())
        {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "Stage 9 publication outcome and atomic judgment must match exactly",
            ));
        }
        return Ok(());
    }
    if matches!(before.view(), CycleStateView::Blocked(blocked)
        if blocked.stage() == CanonicalStage::ReportClose)
        && source.kind() == CanonicalSourceKind::FinalClose
    {
        let evidence = NonSuccessTerminalEvidenceV1::decode(source.payload()).map_err(|_| {
            CanonicalCommitValidationError::SourceSemanticMismatch(
                "blocked Stage 9 final close requires typed non-success evidence",
            )
        })?;
        if source.stage() != CanonicalStage::ReportClose
            || source.role() != CanonicalRole::Orchestra
            || !evidence.matches_state(before)
            || source.cycle_id() != evidence.cycle_id()
            || source.related_source_record_ids() != evidence.reviewed_source_record_ids()
            || evidence.rationale() != judgment.rationale()
            || evidence.judgment() != (judgment.kind(), judgment.next())
        {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "non-success close source, authority, and atomic judgment must match exactly",
            ));
        }
        return Ok(());
    }
    if attempt.stage() == CanonicalStage::FinalReport
        && source.kind() == CanonicalSourceKind::FinalClose
    {
        let evidence = FinalReportEvidence::decode(source.payload()).map_err(|_| {
            CanonicalCommitValidationError::SourceSemanticMismatch(
                "final-close judgment requires a valid typed final-report payload",
            )
        })?;
        if source.stage() != CanonicalStage::FinalReport
            || source.role() != CanonicalRole::Orchestra
            || !evidence.matches_state(before)
            || source.cycle_id() != evidence.cycle_id()
            || source.related_source_record_ids() != evidence.reviewed_source_record_ids()
            || evidence.rationale() != judgment.rationale()
            || evidence.judgment() != (judgment.kind(), judgment.next())
        {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "final-close source, factual outcome, and atomic judgment must match exactly",
            ));
        }
        return Ok(());
    }
    if source.stage() != attempt.stage()
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::OrchestraJudgment
    {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "judgment source must match the current stage and orchestra judgment role",
        ));
    }
    Ok(())
}

fn validate_user_termination_judgment_source(
    before: CycleState,
    expected_stage: CanonicalStage,
    source: &CanonicalSourceEnvelope,
    judgment: &PersistedJudgmentAction,
) -> Result<(), CanonicalCommitValidationError> {
    let evidence = UserTerminationEvidenceV1::decode(source.payload()).map_err(|_| {
        CanonicalCommitValidationError::SourceSemanticMismatch(
            "user termination requires valid typed termination evidence",
        )
    })?;
    if source.stage() != expected_stage
        || source.role() != CanonicalRole::User
        || source.kind() != CanonicalSourceKind::FinalClose
        || !evidence.matches_state(before)
        || source.cycle_id() != evidence.cycle_id()
        || source.related_source_record_ids() != evidence.reviewed_source_record_ids()
        || evidence.rationale() != judgment.rationale()
        || evidence.judgment() != (judgment.kind(), judgment.next())
    {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "user-termination source, exact evidence, and atomic judgment must match",
        ));
    }
    Ok(())
}

fn validate_control_source(
    before: CycleState,
    source: &CanonicalSourceEnvelope,
    kind: PersistedControlKind,
    payload: &[u8],
) -> Result<(), CanonicalCommitValidationError> {
    if kind == PersistedControlKind::RootTurnRecovery {
        return crate::services::control_boundary_service::root_turn_recovery::validate_source(before, source, payload)
            .then_some(())
            .ok_or_else(|| lineage_mismatch("invalid root turn recovery source"));
    }
    if kind == PersistedControlKind::UserContinuation {
        return crate::services::control_boundary_service::validate_user_continuation_source(
            before, source, payload,
        )
        .then_some(())
        .ok_or_else(|| lineage_mismatch("invalid user continuation source"));
    }
    if kind == PersistedControlKind::RuntimeRecovery {
        let data =
            ody_domain::canonical_recovery::runtime::RuntimeRecoveryEvidence::decode(payload)
                .map_err(|_| lineage_mismatch("invalid runtime recovery projection"))?;
        return crate::services::runtime_recovery_service::validate_source(before, source, &data)
            .map_err(|error| lineage_mismatch(error.0));
    }
    if kind == PersistedControlKind::InitialDispatchReview {
        let data =
            ody_domain::canonical_delegation::initial_review::InitialDispatchReview::decode(
                payload,
            )
            .map_err(|_| lineage_mismatch("invalid initial review projection"))?;
        return crate::services::delegated_lifecycle_service::initial_review::validate_source(
            before, source, &data,
        )
        .map_err(|_| lineage_mismatch("invalid initial review source"));
    }
    if kind == PersistedControlKind::DelegatedFollowup {
        let data =
            ody_domain::canonical_delegation::followup::DelegatedFollowupEvidenceV1::decode(
                payload,
            )
            .map_err(|_| lineage_mismatch("invalid followup projection"))?;
        return crate::services::delegated_lifecycle_service::followup::validate_source(
            before, source, &data,
        )
        .map_err(|_| lineage_mismatch("invalid followup source"));
    }
    if kind == PersistedControlKind::DelegationRecovery {
        let data = DelegationRecoveryEvidence::decode(payload)
            .map_err(|_| lineage_mismatch("invalid delegation recovery projection"))?;
        return delegation_recovery_service::validate_recovery_source(before, source, &data)
            .map_err(|error| lineage_mismatch(error.0));
    }
    if kind == PersistedControlKind::OperationalFailureReview {
        if payload != crate::services::code_change_evidence::projection_from_hash(source.payload_hash())
            || source.role() != CanonicalRole::Orchestra || source.kind() != CanonicalSourceKind::RuntimeBoundary
            || before.attempt().is_none_or(|a| source.stage() != a.stage()) {
            return Err(lineage_mismatch("operational failure review differs from root source"));
        }
        return Ok(());
    }
    if kind == PersistedControlKind::DelegatedRestriction {
        if payload != crate::services::code_change_evidence::projection_from_hash(source.payload_hash())
            || !(4..=9).contains(&source.stage().number()) || source.role() != CanonicalRole::Orchestra
            || source.kind() != CanonicalSourceKind::RuntimeBoundary {
            return Err(lineage_mismatch("withdrawal source differs from its exact root judgment"));
        }
        return Ok(());
    }
    if kind == PersistedControlKind::VerificationInputReview {
        if payload != crate::services::code_change_evidence::projection_from_hash(source.payload_hash())
            || source.stage() != CanonicalStage::Verification || source.role() != CanonicalRole::Orchestra
            || source.kind() != CanonicalSourceKind::RuntimeBoundary {
            return Err(lineage_mismatch("input review source differs from its exact root judgment"));
        }
        return Ok(());
    }
    if kind == PersistedControlKind::VerificationExecution {
        // A late actual completion keeps its original Stage 8 identity even if the root
        // has since entered another attempt. The typed receipt validator checks that lineage.
        if payload != crate::services::code_change_evidence::projection_from_hash(source.payload_hash())
            || source.stage() != CanonicalStage::Verification || source.role() != CanonicalRole::Test
            || source.kind() != CanonicalSourceKind::RuntimeBoundary {
            return Err(lineage_mismatch("verification execution source differs from its exact facts"));
        }
        return Ok(());
    }
    let attempt =
        before.attempt().ok_or(CanonicalCommitValidationError::SourceSemanticMismatch(
            "control source requires an active cycle attempt",
        ))?;
    if kind == PersistedControlKind::PostJudgmentRecovery {
        return validate_post_judgment_recovery_source(before, source, payload);
    }
    let expected = match kind {
        PersistedControlKind::RootTurnRecovery => unreachable!("root turn recovery was validated above"),
        PersistedControlKind::VerificationExecution | PersistedControlKind::VerificationInputReview | PersistedControlKind::DelegatedRestriction | PersistedControlKind::OperationalFailureReview => {
            unreachable!("verification execution returned through its typed source validator")
        }
        PersistedControlKind::CodeChangeEvidence => {
            if payload != crate::services::code_change_evidence::projection_from_hash(source.payload_hash()) {
                return Err(lineage_mismatch("code evidence projection differs from exact bytes"));
            }
            (CanonicalRole::Codegen, CanonicalSourceKind::RuntimeBoundary)
        }
        PersistedControlKind::CycleAuthority if source.role() == CanonicalRole::Orchestra => {
            (CanonicalRole::Orchestra, CanonicalSourceKind::RuntimeBoundary)
        }
        PersistedControlKind::CycleAuthority
        | PersistedControlKind::UserContinuation
        | PersistedControlKind::Interruption
        | PersistedControlKind::PermissionDecision => {
            (CanonicalRole::User, CanonicalSourceKind::UserBoundary)
        }
        PersistedControlKind::PermissionRequest => {
            (CanonicalRole::Orchestra, CanonicalSourceKind::OrchestraJudgment)
        }
        PersistedControlKind::PreCompact | PersistedControlKind::PostCompact => {
            (CanonicalRole::Orchestra, CanonicalSourceKind::RuntimeBoundary)
        }
        PersistedControlKind::PostJudgmentRecovery => {
            unreachable!("post-judgment recovery returned through its typed source validator")
        }
        PersistedControlKind::DelegationRecovery => {
            unreachable!("typed recovery validator returned")
        }
        PersistedControlKind::DelegatedFollowup => {
            unreachable!("typed followup validator returned")
        }
        PersistedControlKind::InitialDispatchReview => {
            unreachable!("typed initial review validator returned")
        }
        PersistedControlKind::RuntimeRecovery => {
            unreachable!("typed runtime recovery validator returned")
        }
    };
    if source.stage() != attempt.stage()
        || source.role() != expected.0
        || source.kind() != expected.1
    {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "control source metadata does not match its typed control action",
        ));
    }
    Ok(())
}

fn validate_post_judgment_recovery_source(
    before: CycleState,
    source: &CanonicalSourceEnvelope,
    payload: &[u8],
) -> Result<(), CanonicalCommitValidationError> {
    let evidence = PostJudgmentRecoveryEvidence::decode(payload).map_err(|_| {
        CanonicalCommitValidationError::SourceSemanticMismatch(
            "post-judgment recovery requires valid typed evidence",
        )
    })?;
    let attempt = DelegatedAttempt::from_active(before).map_err(|_| {
        CanonicalCommitValidationError::SourceSemanticMismatch(
            "post-judgment recovery requires an active delegated attempt",
        )
    })?;
    if source.cycle_id() != evidence.cycle_id()
        || source.stage() != attempt.stage()
        || evidence.stage() != attempt.stage()
        || evidence.active_attempt_sequence() != attempt.sequence()
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::RuntimeBoundary
        || source.payload() != evidence.exact_recovery_checkpoint()
        || source.related_source_record_ids() != [evidence.judgment_record_id().to_owned()]
        || source.runtime().runtime_session_ref().value() != Some(evidence.runtime_session_id())
        || source.runtime().runtime_turn_ref().value() != Some(evidence.predecessor_root_turn_id())
        || source.runtime().logical_agent_id().value().is_none()
        || source.runtime().runtime_agent_id() != &ProvenanceRef::Unavailable
        || source.runtime().parent_logical_agent_id() != &ProvenanceRef::NotApplicable
    {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "post-judgment recovery source, state, exact checkpoint, provenance, and evidence must match",
        ));
    }
    Ok(())
}

fn validate_delegated_runtime_start_source(
    before: CycleState,
    source: &CanonicalSourceEnvelope,
    boundary: &RuntimeStartBoundary,
) -> Result<(), CanonicalCommitValidationError> {
    let attempt = DelegatedAttempt::from_active(before).map_err(|_| {
        CanonicalCommitValidationError::SourceSemanticMismatch(
            "delegated runtime Start requires an active delegated attempt",
        )
    })?;
    if source.stage() != attempt.stage()
        || source.role() != attempt.expected_role()
        || source.kind() != CanonicalSourceKind::RuntimeBoundary
        || source.payload_hash() != boundary.raw_payload_hash()
        || source.runtime().runtime_session_ref().value() != Some(boundary.runtime_session_id())
        || source.runtime().runtime_turn_ref().value() != Some(boundary.child_runtime_turn_id())
        || source.runtime().runtime_agent_id().value() != Some(boundary.runtime_agent_id())
        || source.related_source_record_ids().len() != 2
    {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "delegated runtime Start metadata, exact raw hash, identity, or lineage does not match its typed action",
        ));
    }
    Ok(())
}

fn validate_delegated_early_stop_source(
    before: CycleState,
    source: &CanonicalSourceEnvelope,
    boundary: &EarlyStopBoundary,
) -> Result<(), CanonicalCommitValidationError> {
    let attempt = DelegatedAttempt::from_active(before).map_err(|_| {
        CanonicalCommitValidationError::SourceSemanticMismatch(
            "delegated early Stop requires an active delegated attempt",
        )
    })?;
    if source.stage() != attempt.stage()
        || source.role() != attempt.expected_role()
        || source.kind() != CanonicalSourceKind::RuntimeBoundary
        || source.payload_hash() != boundary.raw_payload_hash()
        || source.runtime().runtime_session_ref().value() != Some(boundary.runtime_session_id())
        || source.runtime().runtime_turn_ref().value() != Some(boundary.child_runtime_turn_id())
        || source.runtime().runtime_agent_id().value() != Some(boundary.runtime_agent_id())
        || source.related_source_record_ids().len() != 2
    {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "delegated early Stop metadata, exact raw hash, identity, or lineage does not match its typed action",
        ));
    }
    Ok(())
}

fn validate_delegated_dispatch_source(
    before: CycleState,
    source: &CanonicalSourceEnvelope,
    boundary: &DelegatedDispatchBoundary,
) -> Result<(), CanonicalCommitValidationError> {
    let attempt =
        before.attempt().ok_or(CanonicalCommitValidationError::SourceSemanticMismatch(
            "delegated boundary source requires an active cycle attempt",
        ))?;
    if !is_active_delegated_stage(before)
        || source.stage() != attempt.stage()
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::RuntimeBoundary
        || source.payload_hash() != boundary.raw_payload_hash()
        || source.runtime().runtime_session_ref().value()
            != Some(boundary.correlation().runtime_session_id())
        || source.runtime().runtime_turn_ref().value()
            != Some(boundary.correlation().parent_runtime_turn_id())
        || match boundary.phase() {
            DelegatedDispatchPhase::PreToolUse => {
                !matches!(source.related_source_record_ids().len(), 1 | 2)
            }
            DelegatedDispatchPhase::PostToolUse => source.related_source_record_ids().len() != 1,
        }
    {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "delegated boundary source metadata, exact raw hash, correlation, or direct lineage does not match its typed action",
        ));
    }
    Ok(())
}

fn validate_evidence_only_source(
    state: CycleState,
    source: &CanonicalSourceEnvelope,
) -> Result<(), CanonicalCommitValidationError> {
    if is_delegated_lifecycle_source(source.kind()) && !is_active_delegated_stage(state) {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "delegated lifecycle source requires an active Stage 4 through Stage 9 attempt",
        ));
    }
    match source.kind() {
        CanonicalSourceKind::ReportClose => {
            let evidence = ReportCloseEvidence::decode(source.payload()).map_err(|_| {
                CanonicalCommitValidationError::SourceSemanticMismatch(
                    "report-close source requires a valid typed Stage 9 payload",
                )
            })?;
            if source.stage() != CanonicalStage::ReportClose
                || source.role() != CanonicalRole::Orchestra
                || !matches!(state.view(), CycleStateView::ReportCloseOperations(_))
                || !evidence.matches_state(state)
                || source.cycle_id() != evidence.cycle_id()
                || source.related_source_record_ids() != evidence.audited_source_record_ids()
            {
                return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                    "report-close source must be typed orchestra evidence for active Stage 9 close operations",
                ));
            }
        }
        CanonicalSourceKind::FinalClose => {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "final-close evidence requires its atomic factual judgment action",
            ));
        }
        CanonicalSourceKind::ReportPresentation => {
            let evidence = ReportPresentationEvidence::decode(source.payload()).map_err(|_| {
                CanonicalCommitValidationError::SourceSemanticMismatch(
                    "report-presentation source requires valid typed Stage 10 evidence",
                )
            })?;
            let related = [
                evidence.stage9_close_record_id().to_owned(),
                evidence.stage9_judgment_record_id().to_owned(),
            ];
            if source.stage() != CanonicalStage::FinalReport
                || source.role() != CanonicalRole::Orchestra
                || !evidence.matches_state(state)
                || source.cycle_id() != evidence.cycle_id()
                || source.related_source_record_ids() != related
            {
                return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                    "report-presentation source must bind the active Stage 10 attempt and exact Stage 9 lineage",
                ));
            }
        }
        _ => {}
    }
    if matches!(
        state.view(),
        CycleStateView::Waiting {
            reason: WaitReason::UserApproval,
            resume_at: CanonicalStage::UserApproval,
            ..
        }
    ) {
        return validate_pending_plan_decision_source(state, source);
    }
    let (CycleStateView::Active(attempt) | CycleStateView::ReportCloseOperations(attempt)) =
        state.view()
    else {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "evidence-only source requires an active cycle state",
        ));
    };
    if source.stage() != attempt.stage() {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "evidence-only source stage must match the active cycle attempt",
        ));
    }
    if matches!(
        source.kind(),
        CanonicalSourceKind::OrchestraJudgment | CanonicalSourceKind::RuntimeBoundary
    ) {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "orchestra judgment or runtime boundary source requires its atomic action",
        ));
    }
    Ok(())
}

fn validate_actionless_runtime_handoff_source(
    state: CycleState,
    source: &CanonicalSourceEnvelope,
) -> Result<(), CanonicalCommitValidationError> {
    let Some(handoff_stage) = actionless_runtime_handoff_stage(state) else {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "actionless runtime handoff requires a supported waiting or recoverable blocked state",
        ));
    };
    if source.stage() != handoff_stage
        || source.role() != CanonicalRole::User
        || source.kind() != CanonicalSourceKind::UserBoundary
        || source.related_source_record_ids().len() != 1
        || !stored_runtime_handoff_user_prompt_source(source)
    {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "actionless runtime handoff requires one exact runtime user boundary",
        ));
    }
    Ok(())
}

fn validate_stored_actionless_runtime_handoff_source(
    state: CycleState,
    source: &CanonicalSourceEnvelope,
) -> Result<(), CanonicalCommitValidationError> {
    let Some(handoff_stage) = actionless_runtime_handoff_stage(state) else {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "stored actionless runtime handoff requires a supported waiting or recoverable blocked state",
        ));
    };
    if source.stage() != handoff_stage
        || source.role() != CanonicalRole::User
        || source.kind() != CanonicalSourceKind::UserBoundary
        || source.related_source_record_ids().len() != 1
        || !stored_runtime_handoff_user_prompt_source(source)
    {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "stored actionless runtime handoff is not exact runtime evidence",
        ));
    }
    Ok(())
}

fn actionless_runtime_handoff_stage(state: CycleState) -> Option<CanonicalStage> {
    match state.view() {
        CycleStateView::Waiting { reason, resume_at, .. }
            if matches!(reason, WaitReason::UserApproval | WaitReason::UserClarification) =>
        {
            Some(resume_at)
        }
        CycleStateView::Blocked(attempt) => Some(attempt.stage()),
        _ => None,
    }
}

fn exact_runtime_handoff_user_prompt_source(source: &CanonicalSourceEnvelope) -> bool {
    exact_runtime_handoff_with_markers(source, ody_domain::cycle_prompt::CURRENT, false)
}

fn stored_runtime_handoff_user_prompt_source(source: &CanonicalSourceEnvelope) -> bool {
    use ody_domain::cycle_prompt::{CURRENT, STORED_PROFILES};
    [CURRENT].into_iter().chain(STORED_PROFILES)
        .any(|markers| exact_runtime_handoff_with_markers(source, markers, true))
}

fn exact_runtime_handoff_with_markers(
    source: &CanonicalSourceEnvelope,
    markers: ody_domain::cycle_prompt::PromptMarkers,
    stored: bool,
) -> bool {
    exact_user_prompt_source(source, |prompt| {
        if stored { markers.stored_only(prompt, ody_domain::cycle_prompt::Action::Recover) }
        else { markers.only(prompt, ody_domain::cycle_prompt::Action::Recover) }
    }) || exact_automatic_runtime_handoff_with_markers(source, markers, stored)
}

/// The local envelope contract; its cross-session lineage is checked by the control service.
pub(crate) fn exact_automatic_runtime_handoff_with_markers(
    source: &CanonicalSourceEnvelope,
    markers: ody_domain::cycle_prompt::PromptMarkers,
    stored: bool,
) -> bool {
    let hash = Sha256Digest::of_payload(source.payload());
    source.record_id() == format!("{}-codex-runtime-handoff-{hash}", source.cycle_id())
        && source.source_ref() == format!("{}:codex-runtime-handoff:{hash}", source.cycle_id())
        && serde_json::from_slice::<serde_json::Value>(source.payload())
            .is_ok_and(|payload| payload.get("agent_id").is_none_or(serde_json::Value::is_null))
        && exact_user_prompt_source(source, |prompt| {
            exact_nonblank_runtime_text(prompt)
                && if stored { markers.stored_plain(prompt) } else { markers.plain(prompt) }
        })
}

fn exact_user_prompt_source(
    source: &CanonicalSourceEnvelope,
    prompt_matches: impl FnOnce(&str) -> bool,
) -> bool {
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(source.payload()) else {
        return false;
    };
    let Some(payload) = payload.as_object() else { return false };
    let session_id = payload.get("session_id").and_then(serde_json::Value::as_str);
    let turn_id = payload.get("turn_id").and_then(serde_json::Value::as_str);
    let prompt = payload.get("prompt").and_then(serde_json::Value::as_str);
    payload.get("hook_event_name").and_then(serde_json::Value::as_str) == Some("UserPromptSubmit")
        && session_id.is_some_and(exact_nonblank_runtime_text)
        && turn_id.is_some_and(exact_nonblank_runtime_text)
        && prompt.is_some_and(prompt_matches)
        && session_id == source.runtime().runtime_session_ref().value()
        && turn_id == source.runtime().runtime_turn_ref().value()
        && source.runtime().logical_agent_id().value().is_some_and(exact_nonblank_runtime_text)
        && source.runtime().runtime_agent_id() == &ProvenanceRef::NotApplicable
        && source.runtime().parent_logical_agent_id() == &ProvenanceRef::NotApplicable
}

fn exact_nonblank_runtime_text(value: &str) -> bool {
    !value.trim().is_empty() && !value.contains('\0')
}

fn validate_pending_plan_decision_source(
    state: CycleState,
    source: &CanonicalSourceEnvelope,
) -> Result<(), CanonicalCommitValidationError> {
    let waiting = matches!(
        state.view(),
        CycleStateView::Waiting {
            reason: WaitReason::UserApproval,
            resume_at: CanonicalStage::UserApproval,
            ..
        }
    );
    if !waiting
        || source.stage() != CanonicalStage::UserApproval
        || source.role() != CanonicalRole::User
        || source.kind() != CanonicalSourceKind::UserBoundary
        || source.payload().is_empty()
        || source.related_source_record_ids().len() != 2
    {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "pending plan decision must be the exact Stage 3 user prompt for its wait and plan",
        ));
    }
    Ok(())
}

pub(crate) fn is_delegated_lifecycle_source(kind: CanonicalSourceKind) -> bool {
    matches!(
        kind,
        CanonicalSourceKind::InjectionBundle
            | CanonicalSourceKind::RuntimeIdentityBinding
            | CanonicalSourceKind::AgentReturn
    )
}

pub(crate) fn is_close_lifecycle_source(kind: CanonicalSourceKind) -> bool {
    matches!(
        kind,
        CanonicalSourceKind::ReportClose
            | CanonicalSourceKind::ReportPresentation
            | CanonicalSourceKind::FinalClose
    )
}

pub(crate) fn is_close_lifecycle_state(state: CycleState) -> bool {
    match state.view() {
        CycleStateView::ReportCloseOperations(_) => true,
        CycleStateView::Active(attempt) => attempt.stage() == CanonicalStage::FinalReport,
        CycleStateView::Blocked(attempt) => attempt.stage() == CanonicalStage::ReportClose,
        _ => false,
    }
}

pub(crate) fn is_active_delegated_stage(state: CycleState) -> bool {
    matches!(
        state.view(),
        CycleStateView::Active(attempt)
            if matches!(
                attempt.stage(),
                ody_domain::canonical_cycle::CanonicalStage::ImplementationPlanning
                    | ody_domain::canonical_cycle::CanonicalStage::Implementation
                    | ody_domain::canonical_cycle::CanonicalStage::Review
                    | ody_domain::canonical_cycle::CanonicalStage::Correction
                    | ody_domain::canonical_cycle::CanonicalStage::Verification
                    | ody_domain::canonical_cycle::CanonicalStage::ReportClose
            )
    )
}

fn is_active_delegated_judgment(state: CycleState, action: &PersistedCycleAction) -> bool {
    is_active_delegated_stage(state) && matches!(action, PersistedCycleAction::Judgment(_))
}

fn is_stage4_timeout_correction_action(state: CycleState, action: &PersistedCycleAction) -> bool {
    matches!(
        (state.view(), action),
        (
            CycleStateView::Blocked(attempt),
            PersistedCycleAction::Judgment(judgment),
        ) if attempt.stage() == CanonicalStage::ImplementationPlanning
            && judgment.kind() == JudgmentKind::RetryPlanning
            && judgment.next() == ody_domain::canonical_cycle::NextDecision::RetryCurrent
    )
}

fn is_close_lifecycle_judgment(state: CycleState, action: &PersistedCycleAction) -> bool {
    is_close_lifecycle_state(state) && matches!(action, PersistedCycleAction::Judgment(_))
}
