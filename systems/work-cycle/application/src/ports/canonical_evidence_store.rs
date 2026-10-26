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
    CanonicalStage, CycleState, CycleStateView, JudgmentKind, WaitReason,
};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjection, DelegatedApprovalAuthority, DelegatedAttempt,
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
                "대기 상태 근거에는 전용 적용 조건이 필요합니다",
            ));
        }
        if is_delegated_lifecycle_source(source.kind()) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "위임 수명주기 원문에는 위임 적용 조건이 필요합니다",
            ));
        }
        if is_close_lifecycle_source(source.kind()) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "마감 원문에는 마감 수명주기 적용 조건이 필요합니다",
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
        })
    }

    pub(crate) fn delegated_evidence_only(
        expected_previous_order: u64,
        state: CycleState,
        source: CanonicalSourceEnvelope,
    ) -> Result<Self, CanonicalCommitValidationError> {
        if !is_active_delegated_stage(state) || !is_delegated_lifecycle_source(source.kind()) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "위임 원문 명령에는 활성 Stage 4부터 Stage 9까지의 시도가 필요합니다",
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
                "근거 전용 마감 명령에는 활성 Stage 9 보고 근거 또는 Stage 10 표시 근거가 필요합니다",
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
                "차단된 Stage 4 제한 시간 정정에는 전용 복구 조건이 필요합니다",
            ));
        }
        match &action {
            PersistedCycleAction::Control(_) => {
                return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                    "제어 동작에는 제어 적용 조건이 필요합니다",
                ));
            }
            PersistedCycleAction::WaitResume(_) => {
                return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                    "대기 재개에는 제어 적용 조건이 필요합니다",
                ));
            }
            PersistedCycleAction::DelegatedDispatch(_) => {
                return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                    "위임 전달 동작에는 위임 수명주기 조건이 필요합니다",
                ));
            }
            PersistedCycleAction::DelegatedRuntimeStart(_) => {
                return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                    "위임 실행 시작 동작에는 위임 수명주기 조건이 필요합니다",
                ));
            }
            PersistedCycleAction::DelegatedEarlyStop(_) => {
                return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                    "위임 조기 중단 동작에는 위임 수명주기 조건이 필요합니다",
                ));
            }
            PersistedCycleAction::Judgment(judgment)
                if judgment.kind() == JudgmentKind::InterruptReceived =>
            {
                return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                    "중단 판단에는 중단 제어 조건이 필요합니다",
                ));
            }
            PersistedCycleAction::Judgment(judgment) if judgment.kind().is_termination() => {
                return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                    "종료 중단에는 전용 종료 관문이 필요합니다",
                ));
            }
            PersistedCycleAction::Judgment(_) => {}
        }
        if is_active_delegated_judgment(before, &action) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "활성 Stage 4부터 Stage 9까지의 판단에는 위임 적용 조건이 필요합니다",
            ));
        }
        if is_close_lifecycle_judgment(before, &action) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "Stage 9 마감 또는 Stage 10 판단에는 마감 수명주기 적용 조건이 필요합니다",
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
                "Stage 4 제한 시간 정정에는 정확한 차단 재시도 동작이 필요합니다",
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
                "승인 명령에는 비어 있지 않은 정형 권한이 필요합니다",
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
                "추가 확인 명령에는 정확한 권한 없는 대기 재개가 필요합니다",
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
                "중단 명령에는 정확한 중단 판단이 필요합니다",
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
                "제어 명령에는 정형 제어 동작이 필요합니다",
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
                    JudgmentKind::InterruptReceived | JudgmentKind::UserTerminated | JudgmentKind::FailureTerminated
                )
        ) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "위임 결과가 중단 또는 사용자 종료 경계를 대체할 수 없습니다",
            ));
        }
        if !is_active_delegated_judgment(before, &action) {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "위임 판단 명령에는 활성 Stage 4부터 Stage 9까지의 판단이 필요합니다",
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
                "위임 경계 명령에는 활성 정형 전달 동작이 필요합니다",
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
                "마감 판단 명령에는 상태별 정형 마감 원문과 판단이 필요합니다",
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
                "사용자 종료에는 미종료에서 FinalClose로 가는 정형 동작 하나가 필요합니다",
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
            if judgment.kind() == JudgmentKind::FailureTerminated
            && judgment.next() == ody_domain::canonical_cycle::NextDecision::FinalClose)
            || source.kind() != CanonicalSourceKind::FinalClose
            || after.view() != CycleStateView::FinalClose
        {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "실패 종료에는 정확히 일치하는 종료 action이 필요합니다",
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
        })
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
    if crate::services::control_boundary_service::root_turn_recovery::is_record(record) {
        return crate::services::control_boundary_service::root_turn_recovery::record_is_exact(record, prior)
            .then_some(())
            .ok_or_else(|| lineage_mismatch("root 턴 복구 계보가 유효하지 않습니다"));
    }
    if matches!(record.action(), Some(PersistedCycleAction::Judgment(action)) if action.kind() == JudgmentKind::FailureTerminated)
    {
        let evidence = ody_domain::canonical_close::FailureTerminationEvidenceV1::decode(
            record.source().payload(),
        )
        .map_err(|_| lineage_mismatch("잘못된 실패 종료 payload입니다"))?;
        return crate::services::close_lifecycle_service::validate_failure_termination_source(
            prior,
            crate::services::canonical_evidence_service::replay_ordered_records(prior)
                .map_err(|_| lineage_mismatch("잘못된 실패 종료 prefix입니다"))?,
            record.source(),
            &evidence,
        )
        .map_err(|_| lineage_mismatch("실패 종료의 계보 또는 runtime 출처가 잘못됐습니다"));
    }
    if crate::services::code_change_evidence::is_record(record) {
        return crate::services::code_change_evidence::validate_record(record, prior)
            .map_err(|_| lineage_mismatch("코드 근거의 계보 또는 내용이 유효하지 않습니다"));
    }
    if crate::services::selective_verification::managed::execution::is_record(record) {
        return crate::services::selective_verification::managed::execution::validate_record(record, prior)
            .map_err(|_| lineage_mismatch("잘못된 검증 실행 계보 또는 내용입니다"));
    }
    if crate::services::selective_verification::managed::input_review::is_record(record) {
        return crate::services::selective_verification::managed::input_review::validate_record(record, prior)
            .map_err(|_| lineage_mismatch("검증 입력 검토의 계보 또는 내용이 올바르지 않습니다"));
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
            .ok_or_else(|| lineage_mismatch("사용자 계속 진행 계보가 올바르지 않습니다"));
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
        .map_err(|_| lineage_mismatch("최초 전달 검토 계보가 올바르지 않습니다"));
    }
    if matches!(record.action(), Some(PersistedCycleAction::Control(action))
        if action.kind() == PersistedControlKind::DelegatedFollowup)
    {
        return crate::services::delegated_lifecycle_service::followup::validate_record(
            record, prior,
        )
        .map_err(|_| lineage_mismatch("위임 후속 계보가 올바르지 않습니다"));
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
        return Err(lineage_mismatch("위임 경계는 직속 상위 기록을 참조해야 합니다"));
    };
    if action.boundary().phase() == DelegatedDispatchPhase::PostToolUse
        && record.source.related_source_record_ids().len() != 1
    {
        return Err(lineage_mismatch("위임 Post에는 직속 상위 기록이 정확히 하나여야 합니다"));
    }
    let parent = prior
        .iter()
        .find(|candidate| {
            candidate.source.cycle_id() == record.source.cycle_id()
                && candidate.source.record_id() == parent_id
        })
        .ok_or_else(|| lineage_mismatch("위임 경계 상위 기록이 없거나 이전 순서가 아닙니다"))?;
    let correlated = match action.boundary().phase() {
        DelegatedDispatchPhase::PreToolUse => reconstruct_pre(record, prior).is_some(),
        DelegatedDispatchPhase::PostToolUse => reconstruct_pre(parent, prior).is_some_and(|pre| {
            pre.correlate_post_tool_use(record.source.record_id(), action.boundary().clone())
                .is_ok()
        }),
    };
    if !correlated || has_prior_direct_child(prior, action.boundary().phase(), parent_id) {
        return Err(lineage_mismatch(
            "위임 Pre/Post 직접 계보가 정형 상위 원문과 다릅니다",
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
        && exact_runtime_handoff_user_prompt_source(record.source())
}

fn validate_runtime_handoff_lineage(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> Result<(), CanonicalCommitValidationError> {
    let [predecessor_id] = record.source.related_source_record_ids() else {
        return Err(lineage_mismatch("실행 인계는 바로 이전 기록을 참조해야 합니다"));
    };
    let predecessor = prior
        .last()
        .filter(|candidate| candidate.source.record_id() == predecessor_id)
        .ok_or_else(|| lineage_mismatch("실행 인계는 이전 기록 바로 뒤에 와야 합니다"))?;
    let previous_user = prior
        .iter()
        .rev()
        .find(|candidate| {
            candidate.source.role() == CanonicalRole::User
                && candidate.source.kind() == CanonicalSourceKind::UserBoundary
        })
        .ok_or_else(|| lineage_mismatch("실행 인계에 이전 싸이클 사용자가 없습니다"))?;
    let cycle_user = prior
        .iter()
        .find(|candidate| {
            candidate.source.stage() == CanonicalStage::UserRequest
                && candidate.source.role() == CanonicalRole::User
                && candidate.source.kind() == CanonicalSourceKind::UserBoundary
        })
        .ok_or_else(|| lineage_mismatch("실행 인계에 싸이클 사용자 권한이 없습니다"))?;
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
            "실행 인계는 상태를 보존하고 정확한 새 정식 루트 쌍 하나를 도입해야 합니다",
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
            "대기 중인 계획 결정은 대기 판단 하나와 해당 계획을 참조해야 합니다",
        ));
    };
    let wait_position = prior
        .iter()
        .position(|candidate| candidate.source.record_id() == wait_id)
        .ok_or_else(|| lineage_mismatch("대기 중인 계획 결정의 대기가 없습니다"))?;
    let wait = &prior[wait_position];
    if settled_control_semantic_position(prior) != Some(wait_position) {
        return Err(lineage_mismatch(
            "대기 중인 계획 결정은 해당 대기와 정확히 확정된 제어 후속 기록 뒤에만 올 수 있습니다",
        ));
    }
    let Some(PersistedCycleAction::Judgment(wait_action)) = wait.action() else {
        return Err(lineage_mismatch("대기 중인 계획 결정의 대기에 판단이 없습니다"));
    };
    let plan = prior
        .iter()
        .find(|candidate| candidate.source.record_id() == plan_id)
        .ok_or_else(|| lineage_mismatch("대기 중인 계획 결정의 계획이 없습니다"))?;
    let cycle_user = prior
        .iter()
        .find(|candidate| {
            candidate.source.stage() == CanonicalStage::UserRequest
                && candidate.source.role() == CanonicalRole::User
                && candidate.source.kind() == CanonicalSourceKind::UserBoundary
        })
        .ok_or_else(|| lineage_mismatch("대기 중인 계획 결정의 싸이클 권한이 없습니다"))?;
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
            "대기 중인 계획 결정이 실제 사용자 경계와 유일하게 일치하지 않습니다",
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
            "계획 결정은 해당 대기·계획·대기 입력을 참조해야 합니다",
        ));
    };
    let pending_position = settled_control_semantic_position(prior)
        .ok_or_else(|| lineage_mismatch("계획 결정의 대기 입력이 없습니다"))?;
    let pending = &prior[pending_position];
    if !consumes_pending_plan_decision(pending, record) {
        return Err(lineage_mismatch("계획 결정이 정확한 대기 입력을 사용하지 않습니다"));
    }
    validate_pending_plan_decision_lineage(pending, &prior[..pending_position])
}

fn validate_post_judgment_recovery_lineage(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
    payload: &[u8],
) -> Result<(), CanonicalCommitValidationError> {
    let evidence = PostJudgmentRecoveryEvidence::decode(payload)
        .map_err(|_| lineage_mismatch("판단 후 복구의 정형 근거가 올바르지 않습니다"))?;
    let return_position = prior
        .iter()
        .position(|candidate| {
            candidate.order() == evidence.agent_return_order()
                && candidate.source().record_id() == evidence.agent_return_record_id()
                && candidate.source().envelope_hash() == evidence.agent_return_envelope_hash()
        })
        .ok_or_else(|| lineage_mismatch("판단 후 복구의 담당 반환이 없습니다"))?;
    let judgment_position = return_position
        .checked_add(1)
        .ok_or_else(|| lineage_mismatch("판단 후 복구 계보 범위 초과"))?;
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
                "판단 후 복구 판단이 정확한 반환 바로 뒤에 오지 않습니다",
            )
        })?;
    let Some(PersistedCycleAction::Judgment(judgment_action)) = judgment.action() else {
        return Err(lineage_mismatch(
            "판단 후 복구의 상위 기록에 저장된 판단 동작이 없습니다",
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
            "판단 후 복구가 정확한 반환·판단 연결을 유일하게 사용하지 않습니다",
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
            "위임 실행 Start는 주입 하나와 선택된 Pre 하나를 참조해야 합니다",
        ));
    };
    let pre = prior
        .iter()
        .find(|candidate| {
            candidate.source.cycle_id() == record.source.cycle_id()
                && candidate.source.record_id() == pre_id
        })
        .and_then(|candidate| reconstruct_pre(candidate, prior))
        .ok_or_else(|| lineage_mismatch("위임 실행 Start에 선택된 Pre가 없습니다"))?;
    let correlated = pre.reservation().injection_record_id() == injection_id
        && pre.observe_runtime_start(record.source.record_id(), boundary.clone()).is_ok();
    let duplicated = prior.iter().any(|candidate| {
        matches!(candidate.action(), Some(PersistedCycleAction::DelegatedRuntimeStart(_)))
            && candidate.source.related_source_record_ids()
                == [injection_id.clone(), pre_id.clone()]
    });
    if !correlated || duplicated {
        return Err(lineage_mismatch(
            "위임 실행 Start가 선택된 정형 Pre와 유일하게 연관되지 않습니다",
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
            "위임 조기 Stop은 주입 하나와 선택된 Pre 하나를 참조해야 합니다",
        ));
    };
    let pre = prior
        .iter()
        .find(|candidate| {
            candidate.source.cycle_id() == record.source.cycle_id()
                && candidate.source.record_id() == pre_id
        })
        .and_then(|candidate| reconstruct_pre(candidate, prior))
        .ok_or_else(|| lineage_mismatch("위임 조기 Stop에 선택된 Pre가 없습니다"))?;
    let correlated = pre.reservation().injection_record_id() == injection_id
        && pre.observe_early_stop(record.source.record_id(), boundary.clone()).is_ok();
    let duplicated = prior.iter().any(|candidate| {
        matches!(candidate.action(), Some(PersistedCycleAction::DelegatedEarlyStop(_)))
            && candidate.source.related_source_record_ids()
                == [injection_id.clone(), pre_id.clone()]
    });
    if !correlated || duplicated {
        return Err(lineage_mismatch(
            "위임 조기 Stop이 선택된 정형 Pre와 유일하게 연관되지 않습니다",
        ));
    }
    Ok(())
}

fn reconstruct_pre(
    pre_record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> Option<ObservedDelegatedDispatch> {
    let Some(PersistedCycleAction::DelegatedDispatch(action)) = pre_record.action() else {
        return None;
    };
    if action.boundary().phase() != DelegatedDispatchPhase::PreToolUse {
        return None;
    }
    let Some(injection_id) = pre_record.source.related_source_record_ids().first() else {
        return None;
    };
    let end = prior
        .iter()
        .position(|r| r.source().record_id() == pre_record.source().record_id())
        .unwrap_or(prior.len());
    crate::services::delegated_lifecycle_service::initial_review::validate_pre_authority(
        pre_record.source(),
        &prior[..end],
        true,
    )
    .ok()?;
    let injection_record = prior.iter().find(|candidate| {
        candidate.source.cycle_id() == pre_record.source.cycle_id()
            && candidate.source.record_id() == injection_id
            && candidate.source.kind() == CanonicalSourceKind::InjectionBundle
            && candidate.action.is_none()
    })?;
    let context = crate::services::selective_verification::validation_context::ValidationContext::new(prior);
    let injection = context.instruction(injection_record).ok()?;
    if !injection_matches_source(&injection, injection_record.source()) {
        return None;
    }
    DispatchReservation::new((*injection).clone(), injection_record.source.record_id())
        .ok()?
        .observe_pre_tool_use(pre_record.source.record_id(), action.boundary().clone())
        .ok()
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
}

impl CanonicalStoreError {
    /// Creates an adapter failure without exposing adapter-specific error types in the port.
    #[must_use]
    pub fn new(kind: CanonicalStoreErrorKind, detail: impl Into<String>) -> Self {
        Self { kind, detail: detail.into(), commit_effect: CanonicalCommitEffect::Unknown }
    }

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
}

impl From<ReplayActionError> for CanonicalCommitValidationError {
    fn from(error: ReplayActionError) -> Self {
        Self::Replay(error)
    }
}

impl fmt::Display for CanonicalCommitValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Replay(error) => write!(formatter, "원자적 동작 재생 실패: {error}"),
            Self::ActionResultMismatch => {
                formatter.write_str("원자적 동작 결과가 제공된 이후 상태와 다릅니다")
            }
            Self::StoredStateMismatch => {
                formatter.write_str("저장된 원문 상태 지문이 정확한 재생과 다릅니다")
            }
            Self::SourceSemanticMismatch(detail) => {
                write!(formatter, "정식 원문·동작 의미 불일치: {detail}")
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
                    "대기 재개 원문에는 일치하는 대기 상태가 필요합니다",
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
                        "대기 재개 원문이 지원하지 않는 대기 사유를 사용합니다",
                    ));
                }
            };
            if source.stage() != resume_at || source.role() != CanonicalRole::User || !kind_matches
            {
                return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                    "대기 재개 원문은 재개 단계의 정확한 사용자 경계여야 합니다",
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
    let attempt =
        before.attempt().ok_or(CanonicalCommitValidationError::SourceSemanticMismatch(
            "판단 원문에는 활성 싸이클 시도가 필요합니다",
        ))?;
    if judgment.kind() == JudgmentKind::FailureTerminated {
        let evidence =
            ody_domain::canonical_close::FailureTerminationEvidenceV1::decode(source.payload())
                .map_err(|_| {
                    CanonicalCommitValidationError::SourceSemanticMismatch(
                        "잘못된 실패 종료 근거입니다",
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
                "실패 종료 source와 action이 다릅니다",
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
                    "Stage 9 판단에는 정형 게시 결과 근거가 필요합니다",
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
                "Stage 9 게시 결과와 원자적 판단이 정확히 일치해야 합니다",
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
                "차단된 Stage 9 최종 마감에는 정형 비성공 근거가 필요합니다",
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
                "비성공 마감 원문·권한·원자적 판단이 정확히 일치해야 합니다",
            ));
        }
        return Ok(());
    }
    if attempt.stage() == CanonicalStage::FinalReport
        && source.kind() == CanonicalSourceKind::FinalClose
    {
        let evidence = FinalReportEvidence::decode(source.payload()).map_err(|_| {
            CanonicalCommitValidationError::SourceSemanticMismatch(
                "최종 마감 판단에는 올바른 정형 최종 보고 본문이 필요합니다",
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
                "최종 마감 원문·실제 결과·원자적 판단이 정확히 일치해야 합니다",
            ));
        }
        return Ok(());
    }
    if source.stage() != attempt.stage()
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::OrchestraJudgment
    {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "판단 원문은 현재 단계와 오케스트라 판단 역할에 일치해야 합니다",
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
            "사용자 종료에는 올바른 정형 종료 근거가 필요합니다",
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
            "사용자 종료 원문·정확한 근거·원자적 판단이 일치해야 합니다",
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
            .ok_or_else(|| lineage_mismatch("root 턴 복구 원문이 유효하지 않습니다"));
    }
    if kind == PersistedControlKind::UserContinuation {
        return crate::services::control_boundary_service::validate_user_continuation_source(
            before, source, payload,
        )
        .then_some(())
        .ok_or_else(|| lineage_mismatch("사용자 계속 진행 원문이 올바르지 않습니다"));
    }
    if kind == PersistedControlKind::RuntimeRecovery {
        let data =
            ody_domain::canonical_recovery::runtime::RuntimeRecoveryEvidence::decode(payload)
                .map_err(|_| lineage_mismatch("실행 복구 조회 상태가 올바르지 않습니다"))?;
        return crate::services::runtime_recovery_service::validate_source(before, source, &data)
            .map_err(|error| lineage_mismatch(error.0));
    }
    if kind == PersistedControlKind::InitialDispatchReview {
        let data =
            ody_domain::canonical_delegation::initial_review::InitialDispatchReview::decode(
                payload,
            )
            .map_err(|_| lineage_mismatch("최초 검토 조회 상태가 올바르지 않습니다"))?;
        return crate::services::delegated_lifecycle_service::initial_review::validate_source(
            before, source, &data,
        )
        .map_err(|_| lineage_mismatch("최초 검토 원문이 올바르지 않습니다"));
    }
    if kind == PersistedControlKind::DelegatedFollowup {
        let data =
            ody_domain::canonical_delegation::followup::DelegatedFollowupEvidenceV1::decode(
                payload,
            )
            .map_err(|_| lineage_mismatch("후속 조회 상태가 올바르지 않습니다"))?;
        return crate::services::delegated_lifecycle_service::followup::validate_source(
            before, source, &data,
        )
        .map_err(|_| lineage_mismatch("후속 원문이 올바르지 않습니다"));
    }
    if kind == PersistedControlKind::DelegationRecovery {
        let data = DelegationRecoveryEvidence::decode(payload)
            .map_err(|_| lineage_mismatch("위임 복구 조회 상태가 올바르지 않습니다"))?;
        return delegation_recovery_service::validate_recovery_source(before, source, &data)
            .map_err(|error| lineage_mismatch(error.0));
    }
    if kind == PersistedControlKind::VerificationInputReview {
        if payload != crate::services::code_change_evidence::projection_from_hash(source.payload_hash())
            || source.stage() != CanonicalStage::Verification || source.role() != CanonicalRole::Orchestra
            || source.kind() != CanonicalSourceKind::RuntimeBoundary {
            return Err(lineage_mismatch("입력 검토 원문이 정확한 루트 판단과 다릅니다"));
        }
        return Ok(());
    }
    if kind == PersistedControlKind::VerificationExecution {
        // A late actual completion keeps its original Stage 8 identity even if the root
        // has since entered another attempt. The typed receipt validator checks that lineage.
        if payload != crate::services::code_change_evidence::projection_from_hash(source.payload_hash())
            || source.stage() != CanonicalStage::Verification || source.role() != CanonicalRole::Test
            || source.kind() != CanonicalSourceKind::RuntimeBoundary {
            return Err(lineage_mismatch("검증 실행 출처가 정확한 실행 사실과 다릅니다"));
        }
        return Ok(());
    }
    let attempt =
        before.attempt().ok_or(CanonicalCommitValidationError::SourceSemanticMismatch(
            "제어 원문에는 활성 싸이클 시도가 필요합니다",
        ))?;
    if kind == PersistedControlKind::PostJudgmentRecovery {
        return validate_post_judgment_recovery_source(before, source, payload);
    }
    let expected = match kind {
        PersistedControlKind::RootTurnRecovery => unreachable!("root turn recovery was validated above"),
        PersistedControlKind::VerificationExecution | PersistedControlKind::VerificationInputReview => {
            unreachable!("검증 실행은 해당 타입의 출처 검증기를 통해 반환됐습니다")
        }
        PersistedControlKind::CodeChangeEvidence => {
            if payload != crate::services::code_change_evidence::projection_from_hash(source.payload_hash()) {
                return Err(lineage_mismatch("코드 근거의 파생 표현이 정확한 바이트와 다릅니다"));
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
            unreachable!("판단 후 복구가 정형 원문 검증기를 통해 반환됐습니다")
        }
        PersistedControlKind::DelegationRecovery => {
            unreachable!("정형 복구 검증기가 반환됐습니다")
        }
        PersistedControlKind::DelegatedFollowup => {
            unreachable!("정형 후속 검증기가 반환됐습니다")
        }
        PersistedControlKind::InitialDispatchReview => {
            unreachable!("정형 최초 검토 검증기가 반환됐습니다")
        }
        PersistedControlKind::RuntimeRecovery => {
            unreachable!("정형 실행 복구 검증기가 반환됐습니다")
        }
    };
    if source.stage() != attempt.stage()
        || source.role() != expected.0
        || source.kind() != expected.1
    {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "제어 원문 메타데이터가 정형 제어 동작과 다릅니다",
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
            "판단 후 복구에는 올바른 정형 근거가 필요합니다",
        )
    })?;
    let attempt = DelegatedAttempt::from_active(before).map_err(|_| {
        CanonicalCommitValidationError::SourceSemanticMismatch(
            "판단 후 복구에는 활성 위임 시도가 필요합니다",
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
            "판단 후 복구 원문·상태·정확한 확인점·출처·근거가 일치해야 합니다",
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
            "위임 실행 Start에는 활성 위임 시도가 필요합니다",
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
            "위임 실행 Start의 메타데이터·정확한 원본 해시·식별 정보·계보가 정형 동작과 다릅니다",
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
            "위임 조기 Stop에는 활성 위임 시도가 필요합니다",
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
            "위임 조기 Stop의 메타데이터·정확한 원본 해시·식별 정보·계보가 정형 동작과 다릅니다",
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
            "위임 경계 원문에는 활성 싸이클 시도가 필요합니다",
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
            "위임 경계 원문의 메타데이터·정확한 원본 해시·상관관계·직접 계보가 정형 동작과 다릅니다",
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
            "위임 수명주기 원문에는 활성 Stage 4부터 Stage 9까지의 시도가 필요합니다",
        ));
    }
    match source.kind() {
        CanonicalSourceKind::ReportClose => {
            let evidence = ReportCloseEvidence::decode(source.payload()).map_err(|_| {
                CanonicalCommitValidationError::SourceSemanticMismatch(
                    "보고 마감 원문에는 올바른 정형 Stage 9 본문이 필요합니다",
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
                    "보고 마감 원문은 활성 Stage 9 마감 작업의 정형 오케스트라 근거여야 합니다",
                ));
            }
        }
        CanonicalSourceKind::FinalClose => {
            return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
                "최종 마감 근거에는 원자적인 실제 판단 동작이 필요합니다",
            ));
        }
        CanonicalSourceKind::ReportPresentation => {
            let evidence = ReportPresentationEvidence::decode(source.payload()).map_err(|_| {
                CanonicalCommitValidationError::SourceSemanticMismatch(
                    "보고 표시 원문에는 올바른 정형 Stage 10 근거가 필요합니다",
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
                    "보고 표시 원문은 활성 Stage 10 시도와 정확한 Stage 9 계보를 연결해야 합니다",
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
            "근거 전용 원문에는 활성 싸이클 상태가 필요합니다",
        ));
    };
    if source.stage() != attempt.stage() {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "근거 전용 원문의 단계는 활성 싸이클 시도와 일치해야 합니다",
        ));
    }
    if matches!(
        source.kind(),
        CanonicalSourceKind::OrchestraJudgment | CanonicalSourceKind::RuntimeBoundary
    ) {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "오케스트라 판단 또는 실행 경계 원문에는 해당 원자적 동작이 필요합니다",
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
            "동작 없는 실행 인계에는 지원되는 대기 또는 복구 가능한 차단 상태가 필요합니다",
        ));
    };
    if source.stage() != handoff_stage
        || source.role() != CanonicalRole::User
        || source.kind() != CanonicalSourceKind::UserBoundary
        || source.related_source_record_ids().len() != 1
        || !exact_runtime_handoff_user_prompt_source(source)
    {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "동작 없는 실행 인계에는 정확한 실행 사용자 경계 하나가 필요합니다",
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
            "저장된 동작 없는 실행 인계에는 지원되는 대기 또는 복구 가능한 차단 상태가 필요합니다",
        ));
    };
    if source.stage() != handoff_stage
        || source.role() != CanonicalRole::User
        || source.kind() != CanonicalSourceKind::UserBoundary
        || source.related_source_record_ids().len() != 1
        || !exact_runtime_handoff_user_prompt_source(source)
    {
        return Err(CanonicalCommitValidationError::SourceSemanticMismatch(
            "저장된 동작 없는 실행 인계가 정확한 실행 근거가 아닙니다",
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
    exact_user_prompt_source(source, |prompt| {
        prompt.contains("작업_복구)")
            && !["작업_시작)", "작업_계속)", "작업_종료)"]
                .iter()
                .any(|marker| prompt.contains(marker))
    }) || exact_automatic_runtime_handoff_source(source)
}

/// The local envelope contract; its cross-session lineage is checked by the control service.
pub(crate) fn exact_automatic_runtime_handoff_source(source: &CanonicalSourceEnvelope) -> bool {
    let hash = Sha256Digest::of_payload(source.payload());
    source.record_id() == format!("{}-codex-runtime-handoff-{hash}", source.cycle_id())
        && source.source_ref() == format!("{}:codex-runtime-handoff:{hash}", source.cycle_id())
        && serde_json::from_slice::<serde_json::Value>(source.payload())
            .is_ok_and(|payload| payload.get("agent_id").is_none_or(serde_json::Value::is_null))
        && exact_user_prompt_source(source, |prompt| {
            exact_nonblank_runtime_text(prompt)
                && ![
                    "작업_시작)",
                    "작업_계속)",
                    "작업_복구)",
                    "작업_종료)",
                ]
                .iter()
                .any(|marker| prompt.contains(marker))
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
            "대기 중인 계획 결정은 해당 대기·계획의 정확한 Stage 3 사용자 입력이어야 합니다",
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

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use ody_domain::canonical_cycle::{CanonicalStage, JudgmentKind, NextDecision};
    use ody_domain::canonical_delegation::{
        CompleteDelegatedInjection, CompleteDelegatedInjectionInput, DelegatedApprovalAuthority,
        DelegatedDispatchBoundary, DelegatedDispatchCorrelation, DispatchReservation,
        ReportInjectionContract, RuntimeIdentityCandidate, STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT,
    };
    use ody_domain::canonical_evidence::{
        CanonicalSourceInput, PersistedControlKind, ProvenanceRef, RuntimeProvenance,
    };

    use crate::services::canonical_evidence_service::CanonicalEvidenceService;
    use crate::services::delegated_lifecycle_service::{
        persisted_operational_interruption_transition_for_test,
        prospective_operational_interruption_transition_for_test,
        validate_persisted_stage8_record_for_test, validate_stage8_judgment_before_commit_for_test,
        validate_typed_judgment_mutation,
    };

    fn stage_four() -> CycleState {
        let stage_two = CycleState::start()
            .apply_judgment(
                JudgmentKind::RequestAccepted,
                "request accepted",
                NextDecision::Enter(CanonicalStage::OrchestraPlan),
            )
            .expect("Stage 1 should enter Stage 2")
            .next_state();
        let waiting = stage_two
            .apply_judgment(
                JudgmentKind::PlanReadyForApproval,
                "plan ready",
                NextDecision::Wait {
                    reason: WaitReason::UserApproval,
                    resume_at: CanonicalStage::UserApproval,
                },
            )
            .expect("Stage 2 should wait for approval")
            .next_state();
        let stage_three =
            waiting.resume_wait(WaitReason::UserApproval).expect("approval wait should resume");
        stage_three
            .apply_judgment(
                JudgmentKind::Approved,
                "scope approved",
                NextDecision::Enter(CanonicalStage::ImplementationPlanning),
            )
            .expect("Stage 3 should enter Stage 4")
            .next_state()
    }

    fn report_close_states() -> (CycleState, CycleState) {
        let mut state = stage_four();
        for (kind, next) in [
            (JudgmentKind::AcceptedForCodegen, NextDecision::Enter(CanonicalStage::Implementation)),
            (JudgmentKind::AcceptedForReview, NextDecision::Enter(CanonicalStage::Review)),
            (JudgmentKind::AcceptedFixList, NextDecision::Enter(CanonicalStage::Correction)),
            (JudgmentKind::AcceptedForTest, NextDecision::Enter(CanonicalStage::Verification)),
            (JudgmentKind::AcceptedForReport, NextDecision::Enter(CanonicalStage::ReportClose)),
        ] {
            state = state
                .apply_judgment(kind, "accepted test stage", next)
                .expect("delegated test stage should advance")
                .next_state();
        }
        let reporter = state;
        let close_operations = reporter
            .apply_judgment(
                JudgmentKind::AcceptedForCloseOperations,
                "report accepted",
                NextDecision::ContinueReportClose,
            )
            .expect("Stage 9 reporter should enter close operations")
            .next_state();
        (reporter, close_operations)
    }

    fn stage_eight() -> CycleState {
        let mut state = stage_four();
        for (kind, next) in [
            (JudgmentKind::AcceptedForCodegen, NextDecision::Enter(CanonicalStage::Implementation)),
            (JudgmentKind::AcceptedForReview, NextDecision::Enter(CanonicalStage::Review)),
            (JudgmentKind::AcceptedFixList, NextDecision::Enter(CanonicalStage::Correction)),
            (JudgmentKind::AcceptedForTest, NextDecision::Enter(CanonicalStage::Verification)),
        ] {
            state = state
                .apply_judgment(kind, "accepted test stage", next)
                .expect("delegated test stage should advance")
                .next_state();
        }
        state
    }

    fn stage8_result(
        declares_matrix: bool,
        row: &str,
    ) -> ody_domain::canonical_delegation::ResultReceivedUnjudged {
        let state = stage_eight();
        let mut input = CompleteDelegatedInjectionInput {
            cycle_id: "persisted-stage8-cycle".to_owned(),
            dispatch_id: "persisted-stage8-dispatch".to_owned(),
            target_role: CanonicalRole::Test,
            logical_agent_id: "persisted-stage8-agent".to_owned(),
            expected_logical_parent_id: "persisted-stage8-root".to_owned(),
            expected_runtime_session_id: "persisted-stage8-session".to_owned(),
            expected_runtime_turn_id: "persisted-stage8-root-turn".to_owned(),
            purpose: "validate persisted Stage 8 policy".to_owned(),
            relevant_context: "one typed result".to_owned(),
            work_information: "return exact check evidence".to_owned(),
            expected_output: "opaque exact return".to_owned(),
            approved_scope: "persisted policy fixture".to_owned(),
            approval_evidence_record_id: "approval-stage8".to_owned(),
            orchestra_plan: "validate persisted policy".to_owned(),
            orchestra_plan_revision: "persisted-policy-v1".to_owned(),
            orchestra_plan_record_id: "plan-stage8".to_owned(),
            stage_work_input: "Stage 8 input".to_owned(),
            architecture_constraints: "reuse typed domain contracts".to_owned(),
            existing_structure_constraints: "preserve historical bytes".to_owned(),
            cautions: "reject prospective legacy pairs".to_owned(),
            key_information: "FAIL has one exact persisted compatibility pair".to_owned(),
            previous_judgment_record_id: "judgment-stage7".to_owned(),
            previous_next_decision: NextDecision::Enter(CanonicalStage::Verification),
            report_contract: ReportInjectionContract::NotApplicable,
            success_criteria: "policy matrix is exact".to_owned(),
            stop_criteria: "stop on malformed evidence".to_owned(),
        };
        if declares_matrix {
            input.expected_output = STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT.to_owned();
        }
        let injection = CompleteDelegatedInjection::new_with_return_correlation(state, input)
            .expect("Stage 8 injection should validate");
        let reservation = DispatchReservation::new(injection.clone(), "injection-stage8")
            .expect("Stage 8 reservation should validate");
        let correlation = DelegatedDispatchCorrelation::new(
            injection.dispatch_id(),
            injection.expected_runtime_session_id(),
            injection.expected_runtime_turn_id(),
            "collaborationspawn_agent",
            "tool-stage8",
            injection.logical_agent_id(),
            Sha256Digest::of_payload(b"tool input"),
        )
        .expect("Stage 8 correlation should validate");
        let pre = DelegatedDispatchBoundary::pre_tool_use(
            correlation.clone(),
            Sha256Digest::of_payload(b"pre raw"),
        );
        let observed = reservation
            .observe_pre_tool_use("pre-stage8", pre)
            .expect("Stage 8 Pre should validate");
        let post = DelegatedDispatchBoundary::post_tool_use(
            correlation,
            Sha256Digest::of_payload(b"post raw"),
            "task-handle-stage8",
            Sha256Digest::of_payload(b"post response"),
        )
        .expect("Stage 8 Post should validate");
        let pending = observed
            .correlate_post_tool_use("post-stage8", post)
            .expect("Stage 8 Post should correlate");
        let candidate = RuntimeIdentityCandidate {
            runtime_session_id: known("runtime_session_id", "persisted-stage8-session"),
            child_runtime_turn_id: known("child_runtime_turn_id", "stage8-child-turn"),
            runtime_agent_id: known("runtime_agent_id", "019f7062-fcce-7270-aa8b-97b61c8aba14"),
            runtime_agent_type: known("runtime_agent_type", "default"),
        };
        let bound = pending
            .bind_runtime("binding-stage8", &candidate)
            .expect("Stage 8 binding should validate");
        let payload = if declares_matrix {
            format!(
                "{}\nXAVI_STAGE8_CHECK_MATRIX_V1\n{row}\nXAVI_STAGE8_CHECK_MATRIX_END_V1",
                injection.delegated_return_correlation_line(),
            )
        } else {
            format!("{}\n{row}", injection.delegated_return_correlation_line())
        };
        bound
            .receive_return(
                "return-stage8",
                &candidate.runtime_session_id,
                &candidate.child_runtime_turn_id,
                &candidate.runtime_agent_id,
                payload.into_bytes(),
            )
            .expect("Stage 8 return should validate")
    }

    fn known(field: &'static str, value: &str) -> ProvenanceRef {
        ProvenanceRef::known(field, value).expect("known fixture identity should validate")
    }

    fn stored_stage8_judgment(
        result: &ody_domain::canonical_delegation::ResultReceivedUnjudged,
        kind: JudgmentKind,
        next: NextDecision,
        source_kind: CanonicalSourceKind,
        related_source_record_ids: Vec<String>,
    ) -> (StoredCanonicalSource, Vec<u8>, CycleState, CycleState) {
        let before = stage_eight();
        let action_bytes = if kind == JudgmentKind::Failed && next == NextDecision::RemainBlocked {
            let retry = before
                .apply_judgment(
                    JudgmentKind::RetryTest,
                    "focused persisted Stage 8 judgment",
                    NextDecision::RetryCurrent,
                )
                .expect("Stage 8 retry fixture should validate");
            let mut bytes = PersistedCycleAction::from_transition(&retry).encode();
            assert_eq!(bytes[14], 18, "fixture starts as RetryTest");
            assert_eq!(bytes.last(), Some(&2), "fixture starts as RetryCurrent");
            bytes[14] = 25;
            *bytes.last_mut().expect("action has a next-decision byte") = 5;
            bytes
        } else {
            let transition = before
                .apply_judgment(kind, "focused persisted Stage 8 judgment", next)
                .expect("prospective Stage 8 fixture pair should validate structurally");
            PersistedCycleAction::from_transition(&transition).encode()
        };
        let action = PersistedCycleAction::decode(&action_bytes)
            .expect("persisted Stage 8 action bytes should decode");
        let after = action.replay(before).expect("persisted Stage 8 action should replay");
        let injection = result.bound().reservation().injection();
        let source = CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: "judgment-stage8".to_owned(),
                cycle_id: injection.cycle_id().to_owned(),
                source_ref: "test:persisted-stage8-judgment".to_owned(),
                stage: CanonicalStage::Verification,
                role: CanonicalRole::Orchestra,
                kind: source_kind,
                captured_at: "persisted-stage8-judgment-time".to_owned(),
                runtime: RuntimeProvenance::new(
                    known("runtime_session_ref", injection.expected_runtime_session_id()),
                    known("runtime_turn_ref", injection.expected_runtime_turn_id()),
                    known("logical_agent_id", injection.expected_logical_parent_id()),
                    ProvenanceRef::Unavailable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids,
            },
            b"focused persisted Stage 8 judgment".to_vec(),
        )
        .expect("persisted Stage 8 judgment source should validate");
        let record = StoredCanonicalSource::new(
            NonZeroU64::MIN,
            source,
            CycleStateFingerprint::of(before),
            CycleStateFingerprint::of(after),
            Some(action),
        );
        (record, action_bytes, before, after)
    }

    #[derive(Clone)]
    struct PanicOnCommitStore(Arc<AtomicUsize>);

    impl CanonicalEvidenceStore for PanicOnCommitStore {
        fn commit(
            &self,
            _command: &CanonicalSourceCommit,
        ) -> CanonicalStoreResult<CanonicalCommitReceipt> {
            self.0.fetch_add(1, Ordering::SeqCst);
            panic!("rejected Stage 8 judgment must not reach commit")
        }

        fn read_source(
            &self,
            _cycle_id: &str,
            _record_id: &str,
        ) -> CanonicalStoreResult<Option<StoredCanonicalSource>> {
            panic!("focused pre-commit test must not read a source")
        }

        fn read_cycle(&self, _cycle_id: &str) -> CanonicalStoreResult<Vec<StoredCanonicalSource>> {
            panic!("focused pre-commit test must not read a cycle")
        }

        fn read_head(&self, _cycle_id: &str) -> CanonicalStoreResult<Option<CanonicalCycleHead>> {
            panic!("focused pre-commit test must not read a head")
        }
    }

    pub(crate) fn source(
        stage: CanonicalStage,
        role: CanonicalRole,
        kind: CanonicalSourceKind,
    ) -> CanonicalSourceEnvelope {
        CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: format!("record-{kind:?}"),
                cycle_id: "cycle-1".to_owned(),
                source_ref: format!("test:{kind:?}"),
                stage,
                role,
                kind,
                captured_at: "time-1".to_owned(),
                runtime: RuntimeProvenance::new(
                    ProvenanceRef::NotApplicable,
                    ProvenanceRef::NotApplicable,
                    ProvenanceRef::NotApplicable,
                    ProvenanceRef::NotApplicable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids: Vec::new(),
            },
            b"exact payload".to_vec(),
        )
        .expect("test source should be valid")
    }

    #[test]
    fn persisted_stage8_rows_accept_new_pairs_and_only_exact_typed_fail_legacy() {
        let pass = stage8_result(true, "CHECK\tfocused\tPASS");
        let fail = stage8_result(true, "CHECK\tfocused\tFAIL");
        let unrun = stage8_result(true, "CHECK\tfocused\tUNRUN");
        let malformed = stage8_result(true, "CHECK\tfocused\tSUCCESS");
        let opaque = stage8_result(false, "opaque historical return");

        for (result, kind, next) in [
            (
                &pass,
                JudgmentKind::AcceptedForReport,
                NextDecision::Enter(CanonicalStage::ReportClose),
            ),
            (
                &fail,
                JudgmentKind::VerificationCorrectionRequired,
                NextDecision::Enter(CanonicalStage::Correction),
            ),
            (&fail, JudgmentKind::RetryTest, NextDecision::RetryCurrent),
            (&unrun, JudgmentKind::RetryTest, NextDecision::RetryCurrent),
            (&malformed, JudgmentKind::RetryTest, NextDecision::RetryCurrent),
            (&opaque, JudgmentKind::RetryTest, NextDecision::RetryCurrent),
            (&fail, JudgmentKind::Failed, NextDecision::RemainBlocked),
        ] {
            let (record, action_bytes, before, after) = stored_stage8_judgment(
                result,
                kind,
                next,
                CanonicalSourceKind::OrchestraJudgment,
                vec![result.return_record_id().to_owned()],
            );
            let decoded_action = PersistedCycleAction::decode(&action_bytes).unwrap();
            assert_eq!(record.action(), Some(&decoded_action));
            assert_eq!(record.validate_direct_lineage(&[]), Ok(()));
            assert_eq!(record.validate_replay(before), Ok(after));
            assert_eq!(
                validate_persisted_stage8_record_for_test(
                    &record,
                    &[],
                    before,
                    result,
                    &action_bytes,
                )
                .expect("persisted Stage 8 row should replay through the exact validator"),
                after,
            );
        }

        assert!(
            validate_typed_judgment_mutation(
                &fail,
                JudgmentKind::Failed,
                NextDecision::RemainBlocked,
            )
            .is_err(),
            "persisted compatibility must not mint a new legacy append",
        );

        let (wrong_outcome, wrong_outcome_bytes, before, _) = stored_stage8_judgment(
            &pass,
            JudgmentKind::Failed,
            NextDecision::RemainBlocked,
            CanonicalSourceKind::OrchestraJudgment,
            vec![pass.return_record_id().to_owned()],
        );
        assert!(
            validate_persisted_stage8_record_for_test(
                &wrong_outcome,
                &[],
                before,
                &pass,
                &wrong_outcome_bytes,
            )
            .is_err(),
            "legacy Failed requires the exact typed FAIL raw outcome",
        );

        let (wrong_source, wrong_source_bytes, before, _) = stored_stage8_judgment(
            &fail,
            JudgmentKind::Failed,
            NextDecision::RemainBlocked,
            CanonicalSourceKind::AgentReturn,
            vec![fail.return_record_id().to_owned()],
        );
        assert!(
            validate_persisted_stage8_record_for_test(
                &wrong_source,
                &[],
                before,
                &fail,
                &wrong_source_bytes,
            )
            .is_err(),
            "persisted compatibility requires an orchestra-judgment source",
        );

        let (wrong_lineage, wrong_lineage_bytes, before, _) = stored_stage8_judgment(
            &fail,
            JudgmentKind::Failed,
            NextDecision::RemainBlocked,
            CanonicalSourceKind::OrchestraJudgment,
            vec!["wrong-return-lineage".to_owned()],
        );
        assert!(
            validate_persisted_stage8_record_for_test(
                &wrong_lineage,
                &[],
                before,
                &fail,
                &wrong_lineage_bytes,
            )
            .is_err(),
            "persisted compatibility requires the direct raw-return lineage",
        );

        let (valid, mut wrong_action_bytes, before, after) = stored_stage8_judgment(
            &fail,
            JudgmentKind::Failed,
            NextDecision::RemainBlocked,
            CanonicalSourceKind::OrchestraJudgment,
            vec![fail.return_record_id().to_owned()],
        );
        *wrong_action_bytes.last_mut().unwrap() = 2;
        assert!(
            validate_persisted_stage8_record_for_test(
                &valid,
                &[],
                before,
                &fail,
                &wrong_action_bytes,
            )
            .is_err(),
            "persisted compatibility requires the exact stored action bytes",
        );
        let wrong_fingerprint = StoredCanonicalSource::new(
            valid.order(),
            valid.source().clone(),
            valid.before_state(),
            CycleStateFingerprint::of(before),
            valid.action().cloned(),
        );
        assert_ne!(CycleStateFingerprint::of(before), CycleStateFingerprint::of(after));
        assert!(
            validate_persisted_stage8_record_for_test(
                &wrong_fingerprint,
                &[],
                before,
                &fail,
                &valid.action().unwrap().encode(),
            )
            .is_err(),
            "persisted compatibility requires the exact before/after replay fingerprints",
        );
    }

    #[test]
    fn direct_stage8_failed_judgment_is_rejected_without_append() {
        let fail = stage8_result(true, "CHECK\tfocused\tFAIL");
        let state = stage_eight();
        let source = CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: "direct-stage8-failed".to_owned(),
                cycle_id: "persisted-stage8-cycle".to_owned(),
                source_ref: "test:direct-stage8-failed".to_owned(),
                stage: CanonicalStage::Verification,
                role: CanonicalRole::Orchestra,
                kind: CanonicalSourceKind::OrchestraJudgment,
                captured_at: "direct-stage8-failed-time".to_owned(),
                runtime: RuntimeProvenance::new(
                    known("runtime_session_ref", "persisted-stage8-session"),
                    known("runtime_turn_ref", "persisted-stage8-root-turn"),
                    known("logical_agent_id", "persisted-stage8-root"),
                    ProvenanceRef::Unavailable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids: vec![fail.return_record_id().to_owned()],
            },
            b"direct Stage 8 failed judgment".to_vec(),
        )
        .unwrap();
        let commits = Arc::new(AtomicUsize::new(0));
        let evidence = CanonicalEvidenceService::new(PanicOnCommitStore(Arc::clone(&commits)));
        assert!(
            validate_stage8_judgment_before_commit_for_test(
                &evidence,
                state,
                0,
                source,
                &fail,
                JudgmentKind::Failed,
                NextDecision::RemainBlocked,
            )
            .is_err(),
        );
        assert_eq!(commits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn blocked_verification_handoff_is_actionless_same_session_and_actionful_cross_session() {
        let fail = stage8_result(true, "CHECK\tfocused\tFAIL");
        let (_, _, _, blocked) = stored_stage8_judgment(
            &fail,
            JudgmentKind::Failed,
            NextDecision::RemainBlocked,
            CanonicalSourceKind::OrchestraJudgment,
            vec![fail.return_record_id().to_owned()],
        );
        let handoff = |record_id: &str, session_id: &str, turn_id: &str| {
            let payload = serde_json::to_vec(&serde_json::json!({
                "session_id": session_id,
                "turn_id": turn_id,
                "hook_event_name": "UserPromptSubmit",
                "prompt": "작업_복구)",
            }))
            .unwrap();
            CanonicalSourceEnvelope::new(
                CanonicalSourceInput {
                    record_id: record_id.to_owned(),
                    cycle_id: "persisted-stage8-cycle".to_owned(),
                    source_ref: format!("test:{record_id}"),
                    stage: CanonicalStage::Verification,
                    role: CanonicalRole::User,
                    kind: CanonicalSourceKind::UserBoundary,
                    captured_at: format!("time:{record_id}"),
                    runtime: RuntimeProvenance::new(
                        known("runtime_session_ref", session_id),
                        known("runtime_turn_ref", turn_id),
                        known("logical_agent_id", "persisted-stage8-user"),
                        ProvenanceRef::NotApplicable,
                        ProvenanceRef::NotApplicable,
                    ),
                    related_source_record_ids: vec!["judgment-stage8".to_owned()],
                },
                payload,
            )
            .unwrap()
        };

        let same_session = CanonicalSourceCommit::actionless_runtime_handoff_evidence_only(
            1,
            blocked,
            handoff("same-session-handoff", "persisted-stage8-session", "new-root-turn"),
        )
        .unwrap();
        assert_eq!(same_session.action(), None);
        assert_eq!(same_session.before_state(), same_session.after_state());

        let next_authority = ody_domain::canonical_control::RecoveryAuthority::new(
            "/persisted-stage8",
            "new-runtime-session",
            "persisted-stage8-root",
        )
        .unwrap();
        let action = PersistedCycleAction::control(
            blocked,
            PersistedControlKind::CycleAuthority,
            next_authority.encode(),
        )
        .unwrap();
        let cross_session = CanonicalSourceCommit::control_with_action(
            1,
            blocked,
            handoff("cross-session-handoff", "new-runtime-session", "new-root-turn"),
            action,
        )
        .unwrap();
        assert!(matches!(
            cross_session.action(),
            Some(PersistedCycleAction::Control(control))
                if control.kind() == PersistedControlKind::CycleAuthority
        ));
        assert_eq!(cross_session.before_state(), cross_session.after_state());
    }

    #[test]
    fn stage8_operational_interruption_is_prospective_retry_only() {
        assert_eq!(
            prospective_operational_interruption_transition_for_test(
                CanonicalStage::Verification,
                0,
            )
            .expect("the first exact Stage 8 interruption should retry"),
            (JudgmentKind::RetryTest, NextDecision::RetryCurrent),
        );
        assert!(
            prospective_operational_interruption_transition_for_test(
                CanonicalStage::Verification,
                1,
            )
            .is_err(),
            "a duplicate exact Stage 8 interruption must fail before append",
        );
        assert_eq!(
            persisted_operational_interruption_transition_for_test(CanonicalStage::Verification, 2,),
            (JudgmentKind::Failed, NextDecision::RemainBlocked),
            "historical Stage 8 operational bytes must retain their decoder mapping",
        );
        assert_eq!(
            prospective_operational_interruption_transition_for_test(
                CanonicalStage::Implementation,
                1,
            )
            .expect("non-Stage 8 historical prospective behavior should remain unchanged"),
            (JudgmentKind::Rejected, NextDecision::RemainBlocked),
        );
    }

    #[test]
    fn public_command_constructors_reject_delegated_write_paths() {
        let state = stage_four();
        for kind in [
            CanonicalSourceKind::InjectionBundle,
            CanonicalSourceKind::RuntimeIdentityBinding,
            CanonicalSourceKind::AgentReturn,
        ] {
            assert!(matches!(
                CanonicalSourceCommit::evidence_only(
                    0,
                    state,
                    source(CanonicalStage::ImplementationPlanning, CanonicalRole::Planning, kind),
                ),
                Err(CanonicalCommitValidationError::SourceSemanticMismatch(_))
            ));
        }

        let transition = state
            .apply_judgment(
                JudgmentKind::AcceptedForCodegen,
                "plan accepted",
                NextDecision::Enter(CanonicalStage::Implementation),
            )
            .expect("Stage 4 judgment should be valid");
        let action = PersistedCycleAction::from_transition(&transition);
        assert!(matches!(
            CanonicalSourceCommit::with_action(
                0,
                state,
                transition.next_state(),
                source(
                    CanonicalStage::ImplementationPlanning,
                    CanonicalRole::Orchestra,
                    CanonicalSourceKind::OrchestraJudgment,
                ),
                action,
            ),
            Err(CanonicalCommitValidationError::SourceSemanticMismatch(_))
        ));

        let control = PersistedCycleAction::control(
            CycleState::start(),
            PersistedControlKind::CycleAuthority,
            ody_domain::canonical_control::RecoveryAuthority::new("/repo", "session", "orchestra")
                .expect("recovery authority should validate")
                .encode(),
        )
        .expect("control action should validate in the domain");
        assert!(matches!(
            CanonicalSourceCommit::with_action(
                0,
                CycleState::start(),
                CycleState::start(),
                source(
                    CanonicalStage::UserRequest,
                    CanonicalRole::User,
                    CanonicalSourceKind::UserBoundary,
                ),
                control,
            ),
            Err(CanonicalCommitValidationError::SourceSemanticMismatch(_))
        ));
    }

    #[test]
    fn public_command_constructor_rejects_typed_approval_resume() {
        let stage_two = CycleState::start()
            .apply_judgment(
                JudgmentKind::RequestAccepted,
                "request accepted",
                NextDecision::Enter(CanonicalStage::OrchestraPlan),
            )
            .unwrap()
            .next_state();
        let waiting = stage_two
            .apply_judgment(
                JudgmentKind::PlanReadyForApproval,
                "plan ready",
                NextDecision::Wait {
                    reason: WaitReason::UserApproval,
                    resume_at: CanonicalStage::UserApproval,
                },
            )
            .unwrap()
            .next_state();
        let resumed = waiting.resume_wait(WaitReason::UserApproval).unwrap();
        let action = PersistedCycleAction::approval_wait_resume(
            waiting,
            DelegatedApprovalAuthority::new("approved scope").unwrap().encode(),
        )
        .unwrap();

        assert!(matches!(
            CanonicalSourceCommit::with_action(
                0,
                waiting,
                resumed,
                source(
                    CanonicalStage::UserApproval,
                    CanonicalRole::User,
                    CanonicalSourceKind::UserApproval,
                ),
                action,
            ),
            Err(CanonicalCommitValidationError::SourceSemanticMismatch(_))
        ));
    }

    #[test]
    fn internal_delegated_commands_and_stored_replay_keep_separate_authority() {
        let state = stage_four();
        let injection = source(
            CanonicalStage::ImplementationPlanning,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::InjectionBundle,
        );
        let injection_command =
            CanonicalSourceCommit::delegated_evidence_only(0, state, injection.clone())
                .expect("internal delegated source should mint a command");
        assert!(injection_command.action().is_none());
        let stored_injection = StoredCanonicalSource::new(
            NonZeroU64::MIN,
            injection,
            CycleStateFingerprint::of(state),
            CycleStateFingerprint::of(state),
            None,
        );
        assert_eq!(stored_injection.validate_replay(state), Ok(state));

        let transition = state
            .apply_judgment(
                JudgmentKind::AcceptedForCodegen,
                "plan accepted",
                NextDecision::Enter(CanonicalStage::Implementation),
            )
            .expect("Stage 4 judgment should be valid");
        let action = PersistedCycleAction::from_transition(&transition);
        let judgment = source(
            CanonicalStage::ImplementationPlanning,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraJudgment,
        );
        CanonicalSourceCommit::delegated_with_action(
            1,
            state,
            transition.next_state(),
            judgment.clone(),
            action.clone(),
        )
        .expect("internal delegated judgment should mint a command");
        let stored_judgment = StoredCanonicalSource::new(
            NonZeroU64::new(2).expect("two is nonzero"),
            judgment,
            CycleStateFingerprint::of(state),
            CycleStateFingerprint::of(transition.next_state()),
            Some(action),
        );
        assert_eq!(stored_judgment.validate_replay(state), Ok(transition.next_state()));
    }

    #[test]
    fn public_command_constructor_cannot_bypass_the_close_lifecycle_gate() {
        let (reporter, close_operations) = report_close_states();
        let report_close = source(
            CanonicalStage::ReportClose,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::ReportClose,
        );

        assert!(matches!(
            CanonicalSourceCommit::evidence_only(0, reporter, report_close.clone()),
            Err(CanonicalCommitValidationError::SourceSemanticMismatch(_))
        ));
        assert!(matches!(
            CanonicalSourceCommit::evidence_only(0, close_operations, report_close.clone()),
            Err(CanonicalCommitValidationError::SourceSemanticMismatch(_))
        ));

        let stored_reporter_record = StoredCanonicalSource::new(
            NonZeroU64::MIN,
            report_close,
            CycleStateFingerprint::of(reporter),
            CycleStateFingerprint::of(reporter),
            None,
        );
        assert!(matches!(
            stored_reporter_record.validate_replay(reporter),
            Err(CanonicalCommitValidationError::SourceSemanticMismatch(_))
        ));

        let final_report = close_operations
            .apply_judgment(
                JudgmentKind::Stage9Complete,
                "close complete",
                NextDecision::Enter(CanonicalStage::FinalReport),
            )
            .unwrap()
            .next_state();
        let final_transition = final_report
            .apply_judgment(
                JudgmentKind::FinalCloseReady,
                "final close ready",
                NextDecision::FinalClose,
            )
            .unwrap();
        assert!(matches!(
            CanonicalSourceCommit::with_action(
                0,
                final_report,
                final_transition.next_state(),
                source(
                    CanonicalStage::FinalReport,
                    CanonicalRole::Orchestra,
                    CanonicalSourceKind::FinalClose,
                ),
                PersistedCycleAction::from_transition(&final_transition),
            ),
            Err(CanonicalCommitValidationError::SourceSemanticMismatch(_))
        ));
    }
}
