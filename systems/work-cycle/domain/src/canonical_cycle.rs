//! Provider-neutral state and transition rules for the canonical work cycle.
//!
//! This module deliberately knows nothing about hooks, runtime payloads, persistence, reports, or
//! the preserved raw-evidence database. Those concerns belong to later implementation slices.
//! Consequently, this first slice validates structural judgment/decision legality only. A
//! `ready`, `complete`, or `satisfied` input is still a caller claim until later evidence and
//! application boundaries prove it; component tests here are not runtime verification.

use std::fmt;
use std::num::NonZeroU64;

/// One of the ten canonical work-cycle stages, in their approved order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CanonicalStage {
    /// Stage 1: receive and classify the user's exact request.
    UserRequest = 1,
    /// Stage 2: prepare and self-check the orchestra's overall plan.
    OrchestraPlan = 2,
    /// Stage 3: receive the user's approval or correction.
    UserApproval = 3,
    /// Stage 4: produce the concrete implementation plan.
    ImplementationPlanning = 4,
    /// Stage 5: implement the accepted plan.
    Implementation = 5,
    /// Stage 6: independently review the implementation and produce the fix list.
    Review = 6,
    /// Stage 7: apply the accepted fix list, including an explicit no-change result.
    Correction = 7,
    /// Stage 8: write and run meaningful verification.
    Verification = 8,
    /// Stage 9: build the report and perform report-close operations.
    ReportClose = 9,
    /// Stage 10: make the orchestra's final factual judgment and user report.
    FinalReport = 10,
}

impl CanonicalStage {
    /// All canonical stages in their approved order.
    pub const ALL: [Self; 10] = [
        Self::UserRequest,
        Self::OrchestraPlan,
        Self::UserApproval,
        Self::ImplementationPlanning,
        Self::Implementation,
        Self::Review,
        Self::Correction,
        Self::Verification,
        Self::ReportClose,
        Self::FinalReport,
    ];

    /// Returns the one-based canonical stage number.
    #[must_use]
    pub const fn number(self) -> u8 {
        self as u8
    }

    /// Returns the next stage in the approved order, if one exists.
    #[must_use]
    pub const fn successor(self) -> Option<Self> {
        match self {
            Self::UserRequest => Some(Self::OrchestraPlan),
            Self::OrchestraPlan => Some(Self::UserApproval),
            Self::UserApproval => Some(Self::ImplementationPlanning),
            Self::ImplementationPlanning => Some(Self::Implementation),
            Self::Implementation => Some(Self::Review),
            Self::Review => Some(Self::Correction),
            Self::Correction => Some(Self::Verification),
            Self::Verification => Some(Self::ReportClose),
            Self::ReportClose => Some(Self::FinalReport),
            Self::FinalReport => None,
        }
    }
}

/// Identity of one attempt to execute a canonical stage.
///
/// The sequence is a cycle-local, non-zero logical order for stage entries and retries. It is not a
/// persistent evidence identifier or event order; allocation, replay, and atomicity belong to the
/// later evidence slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StageAttempt {
    stage: CanonicalStage,
    sequence: NonZeroU64,
}

impl StageAttempt {
    const fn new(stage: CanonicalStage, sequence: NonZeroU64) -> Self {
        Self { stage, sequence }
    }

    /// Returns the canonical stage.
    #[must_use]
    pub const fn stage(self) -> CanonicalStage {
        self.stage
    }

    /// Returns this attempt's cycle-local logical sequence.
    #[must_use]
    pub const fn sequence(self) -> NonZeroU64 {
        self.sequence
    }

    fn next_attempt(self, stage: CanonicalStage) -> Result<Self, TransitionError> {
        let sequence = self
            .sequence
            .get()
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(TransitionError::AttemptSequenceOverflow)?;
        Ok(Self::new(stage, sequence))
    }
}

/// Provider-neutral classification of an orchestra judgment.
///
/// Acceptance and retry judgments retain their stage-specific canonical meaning instead of being
/// collapsed into generic success or retry labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum JudgmentKind {
    /// The Stage 1 user request was accepted as a canonical-cycle request.
    RequestAccepted,
    /// More user clarification is required before progress.
    ClarificationRequired,
    /// The user requested interruption of the active work.
    InterruptReceived,
    /// The Stage 2 plan is ready to wait for user approval.
    PlanReadyForApproval,
    /// Stage 2 needs a revised plan attempt.
    PlanRevisionRequired,
    /// The user approved the current Stage 2 plan.
    Approved,
    /// The Stage 3 correction requires a return to Stage 2.
    CorrectionRequiresStage2,
    /// Stage 4 planning was accepted for code generation.
    AcceptedForCodegen,
    /// Stage 4 needs another planning attempt.
    RetryPlanning,
    /// Stage 5 implementation was accepted for review.
    AcceptedForReview,
    /// Stage 5 needs another code-generation attempt.
    RetryCodegen,
    /// Stage 6 review produced an accepted fix list or explicit empty-list/no-change decision.
    AcceptedFixList,
    /// Stage 6 needs another review attempt.
    RetryReview,
    /// Stage 7 correction was accepted for testing.
    AcceptedForTest,
    /// Stage 7 needs another correction attempt.
    RetryCorrection,
    /// Stage 8 verification was accepted for report generation.
    AcceptedForReport,
    /// A valid Stage 8 FAIL/UNRUN is accepted for truthful reporting, not product completion.
    AcceptedIncompleteForReport,
    /// Evidence-bound partial work report; never grants product execution authority.
    PartialWorkForReport,
    /// Stage 8 needs another test attempt.
    RetryTest,
    /// Stage 9 reporter output was accepted for close operations.
    AcceptedForCloseOperations,
    /// Stage 9 needs another reporter attempt.
    RetryReport,
    /// A Stage 4 through Stage 7 or Stage 9 reporter result was explicitly rejected.
    Rejected,
    /// Stage 9 close operations completed and may enter Stage 10.
    Stage9Complete,
    /// Stage 9 close operations are incomplete.
    Stage9Incomplete,
    /// Progress is blocked and must not be represented as success or a normal terminal close.
    Blocked,
    /// Stage 10 truthfully failed, or an exact stored legacy Stage 8 failure is being decoded.
    Failed,
    /// Stage 10 is incomplete.
    Incomplete,
    /// The caller claims the required interruption handoff and restart checkpoint are complete.
    InterruptedHandoffReady,
    /// The caller claims Stage 10 has the evidence required for a normal final close.
    FinalCloseReady,
    /// Exact user authority requested a truthful terminal close from a closable nonterminal state.
    UserTerminated,
    /// A recorded failure prevented completion; no user termination was manufactured.
    FailureTerminated,
    /// Reviewed Ody operational failure, including a failed waiting boundary (tag 34).
    OperationalFailureTerminated,
    /// Stage 3 ended for an evidence-bound plan correction, without product execution.
    PlanChangeTerminated,
    /// Stage 8 failed or could not run and requires a new Stage 7 correction attempt.
    VerificationCorrectionRequired,
    /// A reviewed Stage 8 result requires a revised plan and fresh Stage 3 user approval.
    VerificationPlanRevisionRequired,
    /// An evidence-bound review selects a new attempt without discarding earlier work.
    StageTransitionReviewed,
}

impl JudgmentKind {
    /// Identifies a reviewed Stage 8 reporting boundary; its matrix determines product success.
    #[must_use]
    pub const fn is_report_acceptance(self) -> bool {
        matches!(self, Self::AcceptedForReport | Self::AcceptedIncompleteForReport)
    }

    /// Identifies a report cutoff; partial work is not acceptance of a Stage8 matrix.
    #[must_use]
    pub const fn is_reporting_basis(self) -> bool {
        self.is_report_acceptance() || matches!(self, Self::PartialWorkForReport)
    }

    /// A terminal barrier preserves pending work without accepting a delegated result.
    #[must_use]
    pub const fn is_termination(self) -> bool {
        matches!(self, Self::UserTerminated | Self::FailureTerminated | Self::OperationalFailureTerminated | Self::PlanChangeTerminated)
    }
}

/// A provider-neutral reason for waiting on user input in this first state-core slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WaitReason {
    /// The current Stage 1 or Stage 3 boundary needs user clarification.
    UserClarification,
    /// Stage 2 is waiting for approval before Stage 3 can run.
    UserApproval,
}

/// The exact next action selected by the orchestra after a judgment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NextDecision {
    /// Enter the specified canonical stage immediately.
    Enter(CanonicalStage),
    /// Retry the current stage with the next cycle-local attempt sequence.
    RetryCurrent,
    /// Continue from the Stage 9 reporter result to Stage 9 close operations.
    ContinueReportClose,
    /// Wait without pretending that the resume stage has already executed.
    Wait {
        /// The exact reason for the wait.
        reason: WaitReason,
        /// The stage that may resume after the required user input arrives.
        resume_at: CanonicalStage,
    },
    /// Remain fail-closed without advancing or reporting a normal terminal close.
    ///
    /// This control effect preserves the exact non-success [`JudgmentKind`]; it does not decide the
    /// later recovery, reapproval, or new-cycle path.
    RemainBlocked,
    /// Begin the required interruption handoff and durable-checkpoint work.
    BeginInterruptedHandoff,
    /// Finish a structurally valid non-success interruption after its handoff-ready claim.
    InterruptedHandoffComplete,
    /// Finish a structurally valid normal close after a final-close-ready claim.
    FinalClose,
    /// Finish the corrected Stage 3 plan without report stages.
    EarlyTerminate,
}

/// Read-only view of the current provider-neutral cycle state.
///
/// Constructing this value does not construct a usable [`CycleState`]; only validated domain
/// transitions can create or change the actual state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CycleStateView {
    /// A numbered canonical stage is active.
    Active(StageAttempt),
    /// The Stage 9 reporter result was accepted and close operations are active.
    ReportCloseOperations(StageAttempt),
    /// Progress is waiting for exact user input.
    Waiting {
        /// The stage attempt that produced the wait.
        attempt: StageAttempt,
        /// The exact reason for waiting.
        reason: WaitReason,
        /// The stage that may resume after the wait is satisfied.
        resume_at: CanonicalStage,
    },
    /// Progress is fail-closed at the recorded attempt while retaining the exact source judgment.
    Blocked(StageAttempt),
    /// Interruption handoff and durable checkpoint work remain pending.
    InterruptHandoffPending(StageAttempt),
    /// A non-success interruption was structurally admitted after a handoff-ready claim.
    InterruptedHandoffComplete,
    /// A normal final close was structurally admitted; later evidence proves runtime readiness.
    FinalClose,
    /// A plan correction ended Stage 3, retaining the original attempt.
    EarlyTerminated(StageAttempt),
}

/// Validated provider-neutral state of a canonical cycle.
///
/// Its representation is sealed so callers cannot directly manufacture active, waiting, blocked,
/// or terminal states. The later persistence slice may add a checked rehydration boundary without
/// exposing these constructors.
///
/// ```compile_fail
/// use ody_domain::canonical_cycle::{CycleState, CycleStateView};
///
/// let _forged = CycleState { view: CycleStateView::FinalClose };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CycleState {
    view: CycleStateView,
}

impl CycleState {
    /// Creates the initial active Stage 1 state with logical sequence 1.
    #[must_use]
    pub const fn start() -> Self {
        Self::from_view(CycleStateView::Active(StageAttempt::new(
            CanonicalStage::UserRequest,
            NonZeroU64::MIN,
        )))
    }

    /// Returns the read-only view of this validated state.
    #[must_use]
    pub const fn view(self) -> CycleStateView {
        self.view
    }

    /// Stage presented to the user, including the approval wait before its active attempt.
    #[must_use]
    pub fn current_stage(self) -> Option<CanonicalStage> {
        match self.view {
            CycleStateView::Waiting {
                reason: WaitReason::UserApproval, resume_at: CanonicalStage::UserApproval, ..
            } => Some(CanonicalStage::UserApproval),
            _ => self.attempt().map(StageAttempt::stage),
        }
    }

    /// Returns the stage attempt retained by an active, waiting, blocked, or interrupted state.
    #[must_use]
    pub const fn attempt(self) -> Option<StageAttempt> {
        match self.view {
            CycleStateView::Active(attempt)
            | CycleStateView::ReportCloseOperations(attempt)
            | CycleStateView::Blocked(attempt)
            | CycleStateView::InterruptHandoffPending(attempt)
            | CycleStateView::EarlyTerminated(attempt)
            | CycleStateView::Waiting { attempt, .. } => Some(attempt),
            CycleStateView::InterruptedHandoffComplete | CycleStateView::FinalClose => None,
        }
    }

    /// Returns whether this state is one of the two structurally admitted terminal outcomes.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self.view, CycleStateView::InterruptedHandoffComplete | CycleStateView::FinalClose | CycleStateView::EarlyTerminated(_))
    }

    /// Validates and applies one orchestra judgment and next decision.
    ///
    /// The original rationale is preserved after rejecting blank-only values. Unspecified plan
    /// edges fail closed with [`TransitionError::InvalidJudgmentDecision`].
    ///
    /// # Errors
    ///
    /// Returns an error for blank rationale, an inactive state, an illegal judgment/decision pair,
    /// or an attempt-sequence overflow.
    pub fn apply_judgment(
        self,
        kind: JudgmentKind,
        rationale: impl Into<String>,
        next: NextDecision,
    ) -> Result<StateTransition, TransitionError> {
        let transition = self.replay_judgment(kind, rationale, next)?;
        validate_forward_decision(self.attempt().map(|a| a.stage()), next)?;
        Ok(transition)
    }

    // Stored actions retain their original semantics. New writes must separately pass
    // validate_forward_decision, including writes assembled from a decoded old action.
    pub(crate) fn replay_judgment(
        self,
        kind: JudgmentKind,
        rationale: impl Into<String>,
        next: NextDecision,
    ) -> Result<StateTransition, TransitionError> {
        let rationale = rationale.into();
        if rationale.trim().is_empty() {
            return Err(TransitionError::BlankRationale);
        }

        let (attempt, next_state) = match self.view {
            CycleStateView::Active(attempt) => {
                (attempt, transition_from_active(attempt, kind, next)?)
            }
            CycleStateView::ReportCloseOperations(attempt) => {
                (attempt, if kind == JudgmentKind::StageTransitionReviewed {
                    reviewed_stage_transition(attempt, next)?
                } else {
                    transition_from_report_close(attempt, kind, next)?
                })
            }
            CycleStateView::InterruptHandoffPending(attempt) => {
                let next_state = match (kind, next) {
                    (
                        JudgmentKind::InterruptedHandoffReady,
                        NextDecision::InterruptedHandoffComplete,
                    ) => Self::from_view(CycleStateView::InterruptedHandoffComplete),
                    (JudgmentKind::Blocked, NextDecision::RemainBlocked) => {
                        Self::from_view(CycleStateView::Blocked(attempt))
                    }
                    _ => return Err(TransitionError::InvalidJudgmentDecision),
                };
                (attempt, next_state)
            }
            CycleStateView::Waiting { attempt, .. } => {
                let next_state = match (kind, next) {
                    (JudgmentKind::InterruptReceived, NextDecision::BeginInterruptedHandoff) => {
                        Self::from_view(CycleStateView::InterruptHandoffPending(attempt))
                    }
                    (JudgmentKind::Blocked, NextDecision::RemainBlocked) => {
                        Self::from_view(CycleStateView::Blocked(attempt))
                    }
                    _ => return Err(TransitionError::StateDoesNotAcceptJudgment),
                };
                (attempt, next_state)
            }
            CycleStateView::Blocked(attempt) => {
                // Reporting an explicitly reviewed project failure does not resume product work.
                // The application validates original returns, unsettled execution and permissions.
                if kind != JudgmentKind::PartialWorkForReport || attempt.stage().number() > 8
                    || next != NextDecision::Enter(CanonicalStage::ReportClose) {
                    return Err(TransitionError::StateDoesNotAcceptJudgment);
                }
                (attempt, enter_immediate(attempt, CanonicalStage::ReportClose)?)
            }
            CycleStateView::InterruptedHandoffComplete | CycleStateView::FinalClose | CycleStateView::EarlyTerminated(_) => {
                return Err(TransitionError::StateDoesNotAcceptJudgment);
            }
        };

        Ok(StateTransition {
            judgment: OrchestraJudgment { attempt, kind, rationale, next },
            next_state,
        })
    }

    /// Corrects the one historical Stage 4 timeout-count misclassification.
    ///
    /// This is deliberately separate from [`Self::apply_judgment`]: the normal blocked-state
    /// transition table remains fail-closed. The application recovery gate must independently
    /// prove the exact historical timeout row and fresh user-authority handoff before persisting
    /// this transition.
    ///
    /// # Errors
    ///
    /// Returns an error unless this state is blocked at Stage 4, the rationale is nonblank, and a
    /// next attempt sequence can be allocated.
    pub fn recover_stage4_timeout_misclassification(
        self,
        rationale: impl Into<String>,
    ) -> Result<StateTransition, TransitionError> {
        let rationale = rationale.into();
        if rationale.trim().is_empty() {
            return Err(TransitionError::BlankRationale);
        }
        let CycleStateView::Blocked(attempt) = self.view else {
            return Err(TransitionError::StateDoesNotAcceptJudgment);
        };
        if attempt.stage() != CanonicalStage::ImplementationPlanning {
            return Err(TransitionError::StateDoesNotAcceptJudgment);
        }
        Ok(StateTransition {
            judgment: OrchestraJudgment {
                attempt,
                kind: JudgmentKind::RetryPlanning,
                rationale,
                next: NextDecision::RetryCurrent,
            },
            next_state: Self::from_view(CycleStateView::Active(
                attempt.next_attempt(CanonicalStage::ImplementationPlanning)?,
            )),
        })
    }

    /// Truthfully closes one blocked Stage 9 attempt through the dedicated non-success boundary.
    ///
    /// This transition is deliberately unavailable through [`Self::apply_judgment`]. Callers must
    /// first validate typed user authority and the exact blocking publication judgment before they
    /// persist its ordinary `FinalCloseReady -> FinalClose` structural action.
    ///
    /// # Errors
    /// Returns an error unless this is a blocked `ReportClose` attempt and the rationale is nonblank.
    pub fn close_non_success(
        self,
        rationale: impl Into<String>,
    ) -> Result<StateTransition, TransitionError> {
        let rationale = rationale.into();
        if rationale.trim().is_empty() {
            return Err(TransitionError::BlankRationale);
        }
        let CycleStateView::Blocked(attempt) = self.view else {
            return Err(TransitionError::StateDoesNotAcceptJudgment);
        };
        if attempt.stage() != CanonicalStage::ReportClose {
            return Err(TransitionError::StateDoesNotAcceptJudgment);
        }
        Ok(StateTransition {
            judgment: OrchestraJudgment {
                attempt,
                kind: JudgmentKind::FinalCloseReady,
                rationale,
                next: NextDecision::FinalClose,
            },
            next_state: Self::from_view(CycleStateView::FinalClose),
        })
    }

    /// Truthfully closes any attempt-bearing nonterminal cycle at user request.
    ///
    /// This transition is deliberately unavailable through [`Self::apply_judgment`]. The
    /// application layer must first validate and persist exact user-termination evidence before it
    /// stores the dedicated `UserTerminated -> FinalClose` structural action.
    ///
    /// # Errors
    /// Returns an error for blank rationale or an already-terminal state.
    pub fn close_user_requested(
        self,
        rationale: impl Into<String>,
    ) -> Result<StateTransition, TransitionError> {
        let rationale = rationale.into();
        if rationale.trim().is_empty() {
            return Err(TransitionError::BlankRationale);
        }
        let attempt = match self.view {
            CycleStateView::Active(attempt)
            | CycleStateView::ReportCloseOperations(attempt)
            | CycleStateView::Waiting { attempt, .. }
            | CycleStateView::Blocked(attempt)
            | CycleStateView::InterruptHandoffPending(attempt) => attempt,
            CycleStateView::InterruptedHandoffComplete | CycleStateView::FinalClose | CycleStateView::EarlyTerminated(_) => {
                return Err(TransitionError::StateDoesNotAcceptJudgment);
            }
        };
        Ok(StateTransition {
            judgment: OrchestraJudgment {
                attempt,
                kind: JudgmentKind::UserTerminated,
                rationale,
                next: NextDecision::FinalClose,
            },
            next_state: Self::from_view(CycleStateView::FinalClose),
        })
    }

    /// Ends only active Stage 3; the application gate proves the actual correction and plan.
    /// # Errors
    /// Rejects other stages, waits, terminal states and blank reasons.
    pub fn close_plan_change(self, rationale: impl Into<String>) -> Result<StateTransition, TransitionError> {
        let CycleStateView::Active(attempt) = self.view else {
            return Err(TransitionError::StateDoesNotAcceptJudgment);
        };
        if attempt.stage() != CanonicalStage::UserApproval {
            return Err(TransitionError::InvalidJudgmentDecision);
        }
        let rationale = rationale.into();
        if rationale.trim().is_empty() { return Err(TransitionError::BlankRationale); }
        Ok(StateTransition {
            judgment: OrchestraJudgment { attempt, kind: JudgmentKind::PlanChangeTerminated,
                rationale, next: NextDecision::EarlyTerminate },
            next_state: Self::from_view(CycleStateView::EarlyTerminated(attempt)),
        })
    }

    /// Closes an unfinished attempt after a validated failure at the actual root Stop.
    /// # Errors
    /// Rejects user waits, completed handoffs, terminal states and blank rationale.
    pub fn close_failed(
        self,
        rationale: impl Into<String>,
    ) -> Result<StateTransition, TransitionError> {
        if matches!(self.view, CycleStateView::Waiting { .. }) {
            return Err(TransitionError::StateDoesNotAcceptJudgment);
        }
        let mut transition = self.close_user_requested(rationale)?;
        transition.judgment.kind = JudgmentKind::FailureTerminated;
        Ok(transition)
    }

    /// Closes a reviewed operational failure. Only the dedicated evidence service may persist it.
    /// # Errors
    /// Rejects terminal/handoff states and blank rationale; normal waits require separate proof.
    pub fn close_operational_failure(self, rationale: impl Into<String>) -> Result<StateTransition, TransitionError> {
        if !matches!(self.view, CycleStateView::Active(_) | CycleStateView::Waiting { .. }
            | CycleStateView::Blocked(_) | CycleStateView::ReportCloseOperations(_)) {
            return Err(TransitionError::StateDoesNotAcceptJudgment);
        }
        let mut transition = self.close_user_requested(rationale)?;
        transition.judgment.kind = JudgmentKind::OperationalFailureTerminated;
        Ok(transition)
    }

    /// Rehydrates the one historical Stage 8 `Failed / RemainBlocked` action.
    ///
    /// This crate-only boundary exists solely for persisted-action replay. New judgments must use
    /// [`Self::apply_judgment`], whose prospective Stage 8 policy rejects this legacy pair.
    pub(crate) fn replay_legacy_stage8_failed_block(
        self,
        kind: JudgmentKind,
        rationale: &str,
        next: NextDecision,
    ) -> Result<Self, TransitionError> {
        if rationale.trim().is_empty() {
            return Err(TransitionError::BlankRationale);
        }
        match (self.view, kind, next) {
            (
                CycleStateView::Active(attempt),
                JudgmentKind::Failed,
                NextDecision::RemainBlocked,
            ) if attempt.stage() == CanonicalStage::Verification => {
                Ok(Self::from_view(CycleStateView::Blocked(attempt)))
            }
            _ => Err(TransitionError::InvalidJudgmentDecision),
        }
    }

    /// Resumes an exact user wait at its prevalidated target stage.
    ///
    /// This method validates only the state-machine claim that the recorded reason was satisfied.
    /// The later ingress/evidence slice must prove and persist the actual user boundary before it
    /// calls this method.
    ///
    /// # Errors
    ///
    /// Returns an error when the state is not waiting, the supplied reason does not match the
    /// recorded wait, or allocating the resumed stage attempt would overflow.
    pub fn resume_wait(self, satisfied: WaitReason) -> Result<Self, TransitionError> {
        match self.view {
            CycleStateView::Waiting { attempt, reason, resume_at } if reason == satisfied => {
                enter_immediate(attempt, resume_at)
            }
            CycleStateView::Waiting { .. } => Err(TransitionError::WaitReasonMismatch),
            _ => Err(TransitionError::StateDoesNotAcceptWaitResume),
        }
    }

    const fn from_view(view: CycleStateView) -> Self {
        Self { view }
    }
}

/// New progress never enters an earlier stage; observations and historical replay are separate.
/// This pure policy does not grant authority for any otherwise invalid transition.
pub fn validate_forward_decision(
    current: Option<CanonicalStage>,
    next: NextDecision,
) -> Result<(), TransitionError> {
    let target = match next {
        NextDecision::Enter(stage) | NextDecision::Wait { resume_at: stage, .. } => Some(stage),
        _ => None,
    };
    if let Some(target) = target {
        if current.is_none_or(|stage| target.number() < stage.number()) {
            return Err(TransitionError::InvalidJudgmentDecision);
        }
    }
    Ok(())
}

fn transition_from_active(
    attempt: StageAttempt,
    kind: JudgmentKind,
    next: NextDecision,
) -> Result<CycleState, TransitionError> {
    if kind == JudgmentKind::PartialWorkForReport {
        return if attempt.stage().number() <= 7
            && next == NextDecision::Enter(CanonicalStage::ReportClose) {
            enter_immediate(attempt, CanonicalStage::ReportClose)
        } else { Err(TransitionError::InvalidJudgmentDecision) };
    }
    if kind == JudgmentKind::StageTransitionReviewed {
        return reviewed_stage_transition(attempt, next);
    }
    if let Some(state) = cross_cutting_transition(attempt, kind, next) {
        return Ok(state);
    }

    match attempt.stage() {
        CanonicalStage::UserRequest => transition_from_user_request(attempt, kind, next),
        CanonicalStage::OrchestraPlan => transition_from_orchestra_plan(attempt, kind, next),
        CanonicalStage::UserApproval => transition_from_user_approval(attempt, kind, next),
        CanonicalStage::ImplementationPlanning
        | CanonicalStage::Implementation
        | CanonicalStage::Review
        | CanonicalStage::Correction
        | CanonicalStage::Verification
        | CanonicalStage::ReportClose => transition_from_delegated_stage(attempt, kind, next),
        CanonicalStage::FinalReport => transition_from_final_report(attempt, kind, next),
    }
}

// This table admits structure only. Application validation must prove the current owner,
// settled work, original approval, retained artifacts and the exact transition payload.
fn reviewed_stage_transition(
    attempt: StageAttempt,
    next: NextDecision,
) -> Result<CycleState, TransitionError> {
    let NextDecision::Enter(target) = next else {
        return Err(TransitionError::InvalidJudgmentDecision);
    };
    if attempt.stage().number() < 4
        || !matches!(target.number(), 2 | 4..=9)
    {
        return Err(TransitionError::InvalidJudgmentDecision);
    }
    enter_immediate(attempt, target)
}

fn cross_cutting_transition(
    attempt: StageAttempt,
    kind: JudgmentKind,
    next: NextDecision,
) -> Option<CycleState> {
    match (kind, next) {
        (JudgmentKind::InterruptReceived, NextDecision::BeginInterruptedHandoff) => {
            Some(CycleState::from_view(CycleStateView::InterruptHandoffPending(attempt)))
        }
        (JudgmentKind::Blocked, NextDecision::RemainBlocked)
            if attempt.stage() != CanonicalStage::Verification =>
        {
            Some(CycleState::from_view(CycleStateView::Blocked(attempt)))
        }
        _ => None,
    }
}

fn transition_from_user_request(
    attempt: StageAttempt,
    kind: JudgmentKind,
    next: NextDecision,
) -> Result<CycleState, TransitionError> {
    match (kind, next) {
        (JudgmentKind::RequestAccepted, NextDecision::Enter(CanonicalStage::OrchestraPlan)) => {
            enter_immediate(attempt, CanonicalStage::OrchestraPlan)
        }
        (
            JudgmentKind::ClarificationRequired,
            NextDecision::Wait {
                reason: WaitReason::UserClarification,
                resume_at: CanonicalStage::UserRequest,
            },
        ) => Ok(CycleState::from_view(CycleStateView::Waiting {
            attempt,
            reason: WaitReason::UserClarification,
            resume_at: CanonicalStage::UserRequest,
        })),
        _ => Err(TransitionError::InvalidJudgmentDecision),
    }
}

fn transition_from_orchestra_plan(
    attempt: StageAttempt,
    kind: JudgmentKind,
    next: NextDecision,
) -> Result<CycleState, TransitionError> {
    match (kind, next) {
        (
            JudgmentKind::PlanReadyForApproval,
            NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            },
        ) => Ok(CycleState::from_view(CycleStateView::Waiting {
            attempt,
            reason: WaitReason::UserApproval,
            resume_at: CanonicalStage::UserApproval,
        })),
        (JudgmentKind::PlanRevisionRequired, NextDecision::RetryCurrent) => {
            retry_immediate(attempt)
        }
        _ => Err(TransitionError::InvalidJudgmentDecision),
    }
}

fn transition_from_user_approval(
    attempt: StageAttempt,
    kind: JudgmentKind,
    next: NextDecision,
) -> Result<CycleState, TransitionError> {
    match (kind, next) {
        (JudgmentKind::Approved, NextDecision::Enter(CanonicalStage::ImplementationPlanning)) => {
            enter_immediate(attempt, CanonicalStage::ImplementationPlanning)
        }
        (
            JudgmentKind::CorrectionRequiresStage2,
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        ) => enter_immediate(attempt, CanonicalStage::OrchestraPlan),
        (
            JudgmentKind::ClarificationRequired,
            NextDecision::Wait {
                reason: WaitReason::UserClarification,
                resume_at: CanonicalStage::UserApproval,
            },
        ) => Ok(CycleState::from_view(CycleStateView::Waiting {
            attempt,
            reason: WaitReason::UserClarification,
            resume_at: CanonicalStage::UserApproval,
        })),
        _ => Err(TransitionError::InvalidJudgmentDecision),
    }
}

fn transition_from_delegated_stage(
    attempt: StageAttempt,
    kind: JudgmentKind,
    next: NextDecision,
) -> Result<CycleState, TransitionError> {
    let stage = attempt.stage();

    match (stage, kind, next) {
        (
            CanonicalStage::ImplementationPlanning,
            JudgmentKind::AcceptedForCodegen,
            NextDecision::Enter(CanonicalStage::Implementation),
        ) => enter_immediate(attempt, CanonicalStage::Implementation),
        (
            CanonicalStage::Implementation,
            JudgmentKind::AcceptedForReview,
            NextDecision::Enter(CanonicalStage::Review),
        ) => enter_immediate(attempt, CanonicalStage::Review),
        (
            CanonicalStage::Review,
            JudgmentKind::AcceptedFixList,
            NextDecision::Enter(CanonicalStage::Correction),
        ) => enter_immediate(attempt, CanonicalStage::Correction),
        (
            CanonicalStage::Correction,
            JudgmentKind::AcceptedForTest,
            NextDecision::Enter(CanonicalStage::Verification),
        ) => enter_immediate(attempt, CanonicalStage::Verification),
        (
            CanonicalStage::Verification,
            JudgmentKind::AcceptedForReport | JudgmentKind::AcceptedIncompleteForReport,
            NextDecision::Enter(CanonicalStage::ReportClose),
        ) => enter_immediate(attempt, CanonicalStage::ReportClose),
        (
            CanonicalStage::Verification,
            JudgmentKind::VerificationCorrectionRequired,
            NextDecision::Enter(CanonicalStage::Correction),
        ) => enter_immediate(attempt, CanonicalStage::Correction),
        (
            CanonicalStage::Verification,
            JudgmentKind::VerificationPlanRevisionRequired,
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        ) => enter_immediate(attempt, CanonicalStage::OrchestraPlan),
        (
            CanonicalStage::ReportClose,
            JudgmentKind::AcceptedForCloseOperations,
            NextDecision::ContinueReportClose,
        ) => Ok(CycleState::from_view(CycleStateView::ReportCloseOperations(attempt))),
        (
            CanonicalStage::ImplementationPlanning,
            JudgmentKind::RetryPlanning,
            NextDecision::RetryCurrent,
        )
        | (
            CanonicalStage::Implementation,
            JudgmentKind::RetryCodegen,
            NextDecision::RetryCurrent,
        )
        | (CanonicalStage::Review, JudgmentKind::RetryReview, NextDecision::RetryCurrent)
        | (CanonicalStage::Correction, JudgmentKind::RetryCorrection, NextDecision::RetryCurrent)
        | (CanonicalStage::Verification, JudgmentKind::RetryTest, NextDecision::RetryCurrent)
        | (CanonicalStage::ReportClose, JudgmentKind::RetryReport, NextDecision::RetryCurrent) => {
            retry_immediate(attempt)
        }
        (
            CanonicalStage::ImplementationPlanning
            | CanonicalStage::Implementation
            | CanonicalStage::Review
            | CanonicalStage::Correction
            | CanonicalStage::ReportClose,
            JudgmentKind::Rejected,
            NextDecision::RemainBlocked,
        ) => {
            Ok(CycleState::from_view(CycleStateView::Blocked(attempt)))
        }
        _ => Err(TransitionError::InvalidJudgmentDecision),
    }
}

fn transition_from_final_report(
    attempt: StageAttempt,
    kind: JudgmentKind,
    next: NextDecision,
) -> Result<CycleState, TransitionError> {
    match (kind, next) {
        (
            JudgmentKind::Failed | JudgmentKind::Blocked | JudgmentKind::Incomplete,
            NextDecision::RemainBlocked,
        ) => Ok(CycleState::from_view(CycleStateView::Blocked(attempt))),
        (JudgmentKind::FinalCloseReady, NextDecision::FinalClose) => {
            Ok(CycleState::from_view(CycleStateView::FinalClose))
        }
        _ => Err(TransitionError::InvalidJudgmentDecision),
    }
}

fn transition_from_report_close(
    attempt: StageAttempt,
    kind: JudgmentKind,
    next: NextDecision,
) -> Result<CycleState, TransitionError> {
    if attempt.stage() != CanonicalStage::ReportClose {
        return Err(TransitionError::InvalidJudgmentDecision);
    }

    match (kind, next) {
        (JudgmentKind::Stage9Complete, NextDecision::Enter(CanonicalStage::FinalReport)) => {
            enter_immediate(attempt, CanonicalStage::FinalReport)
        }
        (JudgmentKind::Stage9Incomplete | JudgmentKind::Blocked, NextDecision::RemainBlocked) => {
            Ok(CycleState::from_view(CycleStateView::Blocked(attempt)))
        }
        (JudgmentKind::InterruptReceived, NextDecision::BeginInterruptedHandoff) => {
            Ok(CycleState::from_view(CycleStateView::InterruptHandoffPending(attempt)))
        }
        _ => Err(TransitionError::InvalidJudgmentDecision),
    }
}

fn enter_immediate(
    current: StageAttempt,
    target: CanonicalStage,
) -> Result<CycleState, TransitionError> {
    Ok(CycleState::from_view(CycleStateView::Active(current.next_attempt(target)?)))
}

fn retry_immediate(current: StageAttempt) -> Result<CycleState, TransitionError> {
    enter_immediate(current, current.stage())
}

/// One structurally validated orchestra judgment.
///
/// The later evidence/application slices remain responsible for proving that the supplied
/// rationale and readiness claims are factually supported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrchestraJudgment {
    attempt: StageAttempt,
    kind: JudgmentKind,
    rationale: String,
    next: NextDecision,
}

impl OrchestraJudgment {
    /// Returns the stage attempt judged by the orchestra.
    #[must_use]
    pub const fn attempt(&self) -> StageAttempt {
        self.attempt
    }

    /// Returns the provider-neutral judgment kind.
    #[must_use]
    pub const fn kind(&self) -> JudgmentKind {
        self.kind
    }

    /// Returns the exact rationale supplied when the judgment was created.
    #[must_use]
    pub fn rationale(&self) -> &str {
        &self.rationale
    }

    /// Returns the validated next decision.
    #[must_use]
    pub const fn next(&self) -> NextDecision {
        self.next
    }
}

/// Result of validating and applying one orchestra judgment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateTransition {
    judgment: OrchestraJudgment,
    next_state: CycleState,
}

impl StateTransition {
    /// Returns the validated judgment.
    #[must_use]
    pub const fn judgment(&self) -> &OrchestraJudgment {
        &self.judgment
    }

    /// Returns the state produced by the judgment.
    #[must_use]
    pub const fn next_state(&self) -> CycleState {
        self.next_state
    }

    /// Splits the transition into its validated judgment and resulting state.
    #[must_use]
    pub fn into_parts(self) -> (OrchestraJudgment, CycleState) {
        (self.judgment, self.next_state)
    }
}

/// Failure to create a legal provider-neutral state transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransitionError {
    /// Judgment rationale was empty or contained only whitespace.
    BlankRationale,
    /// The current state cannot accept the supplied judgment.
    StateDoesNotAcceptJudgment,
    /// The current state is not a wait that can be resumed.
    StateDoesNotAcceptWaitResume,
    /// The claimed satisfied wait reason differs from the recorded reason.
    WaitReasonMismatch,
    /// The judgment and next decision are not a legal pair for the current state.
    InvalidJudgmentDecision,
    /// Incrementing the cycle-local attempt sequence would overflow.
    AttemptSequenceOverflow,
}

impl fmt::Display for TransitionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::BlankRationale => "orchestra judgment rationale must not be blank",
            Self::StateDoesNotAcceptJudgment => {
                "the current cycle state does not accept another judgment"
            }
            Self::StateDoesNotAcceptWaitResume => {
                "the current cycle state does not accept a wait-resume claim"
            }
            Self::WaitReasonMismatch => {
                "the satisfied wait reason does not match the recorded wait"
            }
            Self::InvalidJudgmentDecision => {
                "the orchestra judgment and next decision are illegal for the current state"
            }
            Self::AttemptSequenceOverflow => "stage-attempt sequence overflowed",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for TransitionError {}
