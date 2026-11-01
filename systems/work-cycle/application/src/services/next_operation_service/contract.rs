use std::num::NonZeroU64;

use ody_domain::canonical_cycle::{CanonicalStage, CycleStateView};
use ody_domain::canonical_cycle::{JudgmentKind, NextDecision};
use ody_domain::canonical_evidence::{CanonicalRole, Sha256Digest};

use crate::services::delegated_lifecycle_service::DurableDispatchReservation;

macro_rules! getter {
    ($doc:literal, $name:ident, $type:ty, $field:ident $(.$accessor:ident())?) => {
        #[doc = $doc]
        #[must_use]
        pub fn $name(&self) -> $type {
            self.$field$(.$accessor())?
        }
    };
}

/// High-level availability of the next official operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextOperationDisposition {
    /// The projected operation can be executed immediately with the described inputs.
    Ready,
    /// Canonical progress requires choosing and submitting one projected judgment alternative.
    DecisionRequired,
    /// Progress is paused until the named external lifecycle boundary is observed.
    AwaitExternalBoundary,
    /// The canonical state is waiting for an explicit user prompt or decision.
    WaitingForUser,
    /// The cycle cannot advance while its recorded blocking condition remains unresolved.
    Blocked,
    /// The cycle has reached a terminal state and has no further official operation.
    Terminal,
    /// The snapshot does not represent an associated canonical work cycle.
    OutsideCycle,
    /// The snapshot has no safely supported recovery operation in this projector.
    UnsupportedRecovery,
}

/// Verified execution constraint supplied by the outer admission boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextOperationExecutionConstraint {
    /// The current head's judgment effect remains pending or uncertain.
    UnresolvedSubmitJudgment,
    /// A protected operation is awaiting execution, including host approval.
    ProtectedOperationPending,
    /// A protected operation is still executing; an observed final result is required.
    ProtectedOperationExecuting,
    /// An observed protected execution has an unresolved effect and cannot be repeated.
    ProtectedOperationEffectUnknown,
}

/// One provider-neutral operation that a caller may explicitly execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextOperation {
    /// Review existing authority and artifacts before entering another stage attempt.
    ReviewStageTransition,
    /// Submit an explicit current-root runtime recovery review at this exact head.
    RuntimeRecovery,
    /// Append the orchestra's plan evidence for the current attempt without advancing its state.
    AppendOrchestraPlan,
    /// Submit a canonical judgment selected from the contract's alternatives.
    SubmitJudgment,
    /// Submit the user's plan decision at the user-approval boundary.
    SubmitPlanDecision,
    /// Accept an observed user answer and resume the exact clarification wait.
    ResumeClarification,
    /// Persist the exact delegated-dispatch reservation required before launch.
    ReserveDelegatedDispatch,
    /// Review the stored initial instruction before authorizing its first dispatch.
    ReviewDelegatedDispatch,
    /// Record an explicit omission observation without changing canonical state.
    RecordDelegationOmission,
    /// Review the latest final return and reserve one followup of the same assignment.
    ReserveDelegatedFollowup,
    /// Send the already reviewed instruction to its existing worker exactly once.
    LaunchReservedFollowup,
    /// Launch the already reserved delegation using its immutable launch contract.
    LaunchReservedDelegation,
    /// Record completion evidence for the report-close stage.
    RecordReportClose,
    /// Submit the Stage 9 close judgment that determines the subsequent close path.
    JudgeStage9Close,
    /// Replay one already-durable legacy report-presentation record exactly.
    RecordReportPresentation,
    /// Commit the canonical terminal close after final delivery requirements are satisfied.
    FinalClose,
    /// Re-read durable state to report whether a recorded blocker or wait has changed.
    RefreshStatus,
    /// Submit a conditional, bounded delegation recovery action from this exact snapshot.
    DelegationRecovery,
}

/// Execution environment and repetition requirement for one projected operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextOperationExecutionRequirement {
    /// The operation uses the standard execution path without additional host constraints.
    Standard,
    /// The operation must execute in its admitted formal root turn without a user boundary.
    SameAdmittedFormalRootTurnWithoutUserBoundary,
    /// The root must select the actual answer observed in this clarification turn.
    SameObservedClarificationRootTurn,
}

/// Official external boundary required before canonical progress can continue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfficialBoundary {
    /// A user-originated prompt must supply the next approval or decision.
    UserPrompt,
    /// The delegated call's official pre-execution event must be durably observed.
    DelegatedPre,
    /// The delegated call's official post-execution event must be durably observed.
    DelegatedPost,
    /// The correlated delegated runtime must report that it has started.
    DelegatedRuntimeStart,
    /// The correlated delegated runtime must report that it has stopped.
    DelegatedRuntimeStop,
    /// The correlated delegated worker's result must be durably returned.
    DelegatedReturn,
    /// The root final-delivery stop event must confirm the delivered report.
    FinalDeliveryStop,
}

/// Provenance expected for one operation input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequiredInputOrigin {
    /// The value is already determined by the canonical snapshot or projected contract.
    Known,
    /// The executing caller must generate a fresh value that satisfies the stated constraints.
    CallerGenerated,
    /// The caller must make a meaning-dependent choice rather than derive a mechanical value.
    SemanticChoice,
    /// The value must come from the exact external event payload received on standard input.
    StdinPayload,
    /// The operation permits the value to be omitted when it is not applicable.
    Optional,
}

/// State effect expected after an explicit operation or decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedEffect {
    /// The operation may append evidence while leaving the canonical state unchanged.
    StateUnchanged,
    /// The resulting state transition is determined by the submitted judgment alternative.
    JudgmentDependent,
    /// Successful completion resumes the canonical workflow at the specified stage.
    ResumeAt(CanonicalStage),
    /// Canonical progress remains paused until the specified external boundary is observed.
    AwaitExternalBoundary(OfficialBoundary),
    /// The resulting close transition depends on the submitted Stage 9 outcome.
    Stage9OutcomeDependent,
    /// Successful completion moves the cycle into its terminal final-close state.
    FinalClose,
    /// The projected action is observational and must not mutate canonical evidence or state.
    NoMutation,
}

/// Typed description of one caller-supplied value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredInput {
    name: String,
    origin: RequiredInputOrigin,
    required: bool,
    format: String,
    non_blank: bool,
    allowed_values: Vec<String>,
    constraints: Vec<String>,
}

impl RequiredInput {
    pub(super) fn with_known_value(mut self, value: String) -> Self {
        self.origin = RequiredInputOrigin::Known;
        self.allowed_values = vec![value];
        self
    }

    /// Assembles one input specification from its provenance and validation rules.
    ///
    /// Text values are converted to owned strings, while allowed values and constraints retain
    /// their supplied ordering.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: impl Into<String>,
        origin: RequiredInputOrigin,
        required: bool,
        format: impl Into<String>,
        non_blank: bool,
        allowed_values: Vec<String>,
        constraints: Vec<String>,
    ) -> Self {
        Self {
            name: name.into(),
            origin,
            required,
            format: format.into(),
            non_blank,
            allowed_values,
            constraints,
        }
    }

    getter!(
        "이 값을 제공할 때 사용하는 작업 수준 식별자를 반환합니다.",
        name,
        &str,
        name.as_str()
    );
    getter!(
        "값의 출처를 결정하는 근거 규칙을 반환합니다.",
        origin,
        RequiredInputOrigin,
        origin
    );
    getter!(
        "값을 생략하면 작업 입력이 무효가 되는지 알립니다.",
        required,
        bool,
        required
    );
    getter!(
        "값에 필요한 구문 또는 인코딩 설명을 반환합니다.",
        format,
        &str,
        format.as_str()
    );
    getter!(
        "빈 값 또는 공백만 있는 값이 금지되는지 알립니다.",
        non_blank,
        bool,
        non_blank
    );
    getter!(
        "값이 집합으로 제한되면 허용된 모든 리터럴 선택지를 반환합니다.",
        allowed_values,
        &[String],
        allowed_values.as_slice()
    );
    getter!(
        "형식과 허용 값 외에 적용되는 추가 검증 규칙을 반환합니다.",
        constraints,
        &[String],
        constraints.as_slice()
    );
}

/// One explicit judgment choice and its exact control result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecisionAlternative {
    judgment: JudgmentKind,
    decision: NextDecision,
    effect: ExpectedEffect,
}

impl DecisionAlternative {
    /// Binds one admissible judgment to its canonical decision and projected state effect.
    #[must_use]
    pub const fn new(
        judgment: JudgmentKind,
        decision: NextDecision,
        effect: ExpectedEffect,
    ) -> Self {
        Self { judgment, decision, effect }
    }

    getter!(
        "이 대안을 선택할 때 제출할 정확한 도메인 판단을 반환합니다.",
        judgment,
        JudgmentKind,
        judgment
    );
    getter!(
        "해당 판단이 생성하는 정식 제어 흐름 결정을 반환합니다.",
        decision,
        NextDecision,
        decision
    );
    getter!(
        "이 대안을 선택했을 때 예상되는 상태 효과를 반환합니다.",
        effect,
        ExpectedEffect,
        effect
    );
}

/// Exact launch payload copied from one durable dispatch reservation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationLaunchContract {
    dispatch_id: String,
    injection_record_id: String,
    injection_hash: Sha256Digest,
    logical_agent_id: String,
    expected_logical_parent_id: String,
    expected_runtime_session_id: String,
    expected_runtime_turn_id: String,
    target_role: CanonicalRole,
    purpose: String,
    exact_prompt: Vec<u8>,
    prompt_hash: Sha256Digest,
    prompt_byte_length: usize,
    expected_boundary: OfficialBoundary,
}

impl DelegationLaunchContract {
    /// Copies every launch-critical value from the durable reservation without normalization.
    #[must_use]
    pub fn from_reservation(reservation: &DurableDispatchReservation) -> Self {
        let injection = reservation.injection();
        Self::from_exact_parts(
            injection.dispatch_id().to_owned(),
            reservation.injection_record_id().to_owned(),
            reservation.injection_hash(),
            injection.logical_agent_id().to_owned(),
            injection.expected_logical_parent_id().to_owned(),
            injection.expected_runtime_session_id().to_owned(),
            injection.expected_runtime_turn_id().to_owned(),
            injection.target_role(),
            injection.purpose().to_owned(),
            injection.exact_prompt().to_vec(),
            injection.prompt_hash(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn from_exact_parts(
        dispatch_id: String,
        injection_record_id: String,
        injection_hash: Sha256Digest,
        logical_agent_id: String,
        expected_logical_parent_id: String,
        expected_runtime_session_id: String,
        expected_runtime_turn_id: String,
        target_role: CanonicalRole,
        purpose: String,
        exact_prompt: Vec<u8>,
        prompt_hash: Sha256Digest,
    ) -> Self {
        let prompt_byte_length = exact_prompt.len();
        Self {
            dispatch_id,
            injection_record_id,
            injection_hash,
            logical_agent_id,
            expected_logical_parent_id,
            expected_runtime_session_id,
            expected_runtime_turn_id,
            target_role,
            purpose,
            exact_prompt,
            prompt_hash,
            prompt_byte_length,
            expected_boundary: OfficialBoundary::DelegatedPre,
        }
    }

    getter!(
        "실행 시 사용해야 하는 저장된 예약 식별자를 반환합니다.",
        dispatch_id,
        &str,
        dispatch_id.as_str()
    );
    getter!(
        "예약된 주입의 저장 기록 식별자를 반환합니다.",
        injection_record_id,
        &str,
        injection_record_id.as_str()
    );
    getter!(
        "예약된 주입에 기록된 해시를 반환합니다.",
        injection_hash,
        Sha256Digest,
        injection_hash
    );
    getter!(
        "위임받은 담당에게 배정된 논리 식별 정보를 반환합니다.",
        logical_agent_id,
        &str,
        logical_agent_id.as_str()
    );
    getter!(
        "실행 상관관계에 필요한 논리 상위 식별 정보를 반환합니다.",
        expected_logical_parent_id,
        &str,
        expected_logical_parent_id.as_str()
    );
    getter!(
        "승인된 정식 루트 턴을 소유한 실행 세션을 반환합니다.",
        expected_runtime_session_id,
        &str,
        expected_runtime_session_id.as_str()
    );
    getter!(
        "위임을 시작해야 하는 승인된 정식 루트 턴을 반환합니다.",
        expected_runtime_turn_id,
        &str,
        expected_runtime_turn_id.as_str()
    );
    getter!(
        "위임받은 담당이 맡아야 하는 정식 역할을 반환합니다.",
        target_role,
        CanonicalRole,
        target_role
    );
    getter!(
        "저장된 예약에서 복사한 불변 지시문 바이트를 반환합니다.",
        exact_prompt,
        &[u8],
        exact_prompt.as_slice()
    );
    getter!(
        "위임 AI가 예약에 작성한 정확한 목적을 반환합니다.",
        purpose,
        &str,
        purpose.as_str()
    );
    getter!(
        "정확한 위임 지시문 바이트 검증에 쓰는 해시를 반환합니다.",
        prompt_hash,
        Sha256Digest,
        prompt_hash
    );
    getter!(
        "실행 검증에서 지시문 해시와 함께 쓰는 예상 바이트 길이를 반환합니다.",
        prompt_byte_length,
        usize,
        prompt_byte_length
    );
    getter!(
        "이 실행에 예상되는 첫 공식 수명주기 경계를 반환합니다.",
        expected_boundary,
        OfficialBoundary,
        expected_boundary
    );
}

/// Complete passive description of the next official action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextOperationContract {
    followup_result_record_id: Option<String>,
    followup_launch: Option<(String, String)>,
    cycle_id: String,
    snapshot_head_order: u64,
    snapshot_head_hash: Sha256Digest,
    current_state: CycleStateView,
    current_stage: Option<CanonicalStage>,
    current_attempt: Option<NonZeroU64>,
    disposition: NextOperationDisposition,
    execution_constraint: Option<NextOperationExecutionConstraint>,
    runtime_recovery_constraint: Option<NextOperationExecutionConstraint>,
    omission_report_constraint: Option<NextOperationExecutionConstraint>,
    operation: Option<NextOperation>,
    inputs: Vec<RequiredInput>,
    alternatives: Vec<DecisionAlternative>,
    return_validation_error: Option<String>,
    boundary: Option<OfficialBoundary>,
    effect: ExpectedEffect,
    launch: Option<DelegationLaunchContract>,
    preparation: Option<DelegationLaunchContract>,
    omission_report_available: bool,
    pub(super) runtime_recovery_context: Option<crate::services::runtime_recovery_service::RuntimeRecoveryContext>,
    unavailable_reason: Option<String>,
    pub(super) delegation_recovery: Option<crate::services::delegation_recovery_service::DelegationRecoveryContract>,
    pub(super) observed_timing: Option<serde_json::Value>,
    pub(super) verification_view: Option<serde_json::Value>,
}

impl NextOperationContract {
    /// Complete current verification list with direct original result references, without past prompts.
    #[must_use]
    pub fn verification_view(&self) -> Option<&serde_json::Value> {
        self.verification_view.as_ref()
    }
    /// Recorded intervals supplied for final delivery, separate from execution/approval timing.
    #[must_use]
    pub fn observed_timing(&self) -> Option<&serde_json::Value> {
        self.observed_timing.as_ref()
    }

    /// Applies an outer execution constraint without changing canonical state or its head.
    #[must_use]
    pub fn with_execution_constraint(mut self, constraint: NextOperationExecutionConstraint) -> Self {
        if self.operation.is_some_and(|operation| operation != NextOperation::RefreshStatus)
            && (constraint != NextOperationExecutionConstraint::UnresolvedSubmitJudgment
                || self.operation == Some(NextOperation::SubmitJudgment))
        {
            self.execution_constraint = Some(constraint);
            self.disposition = NextOperationDisposition::Blocked;
            self.operation = None;
            self.inputs.clear();
            self.alternatives.clear();
            self.launch = None;
            self.followup_result_record_id = None;
            self.followup_launch = None;
            self.delegation_recovery = None;
            self.effect = ExpectedEffect::NoMutation;
            self.unavailable_reason = Some(match constraint {
                NextOperationExecutionConstraint::ProtectedOperationPending =>
                    "보호 명령이 실행 전 대기 중입니다. 기존 승인·실행 결과를 기다리며 같은 효과를 새 명령으로 중복 실행하지 마세요.",
                NextOperationExecutionConstraint::ProtectedOperationExecuting =>
                    "보호 명령이 실행 중입니다. 기존 실행의 실제 결과를 기다리며 중복 실행하거나 오류 종료하지 마세요.",
                NextOperationExecutionConstraint::ProtectedOperationEffectUnknown =>
                    "보호 명령의 실행 결과가 확정되지 않았습니다. 원래 오류·실행 근거를 보존하고 같은 효과를 새 ID나 새 head로 다시 실행하지 마세요.",
                NextOperationExecutionConstraint::UnresolvedSubmitJudgment =>
                    "SubmitJudgment 실행 효과가 미확정입니다. 원래 실행 종료와 정확한 저장 증거를 대조하는 reconciliation 전에는 재실행할 수 없습니다.",
            }.to_owned());
        }
        self
    }

    /// Preserves independent recovery/reporting while constraining their own uncertain effects.
    #[must_use]
    pub fn with_auxiliary_execution_constraints(
        mut self,
        runtime_recovery: Option<NextOperationExecutionConstraint>,
        omission_report: Option<NextOperationExecutionConstraint>,
    ) -> Self {
        self.runtime_recovery_constraint = runtime_recovery;
        self.omission_report_constraint = omission_report;
        self
    }

    /// Assembles a passive next-operation projection anchored to one canonical snapshot head.
    ///
    /// The constructor preserves the supplied operation inputs, alternatives, boundary, effect,
    /// launch payload, and unavailability detail without executing or validating the operation.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cycle_id: impl Into<String>,
        snapshot_head_order: u64,
        snapshot_head_hash: Sha256Digest,
        current_state: CycleStateView,
        current_stage: Option<CanonicalStage>,
        current_attempt: Option<NonZeroU64>,
        disposition: NextOperationDisposition,
        operation: Option<NextOperation>,
        inputs: Vec<RequiredInput>,
        alternatives: Vec<DecisionAlternative>,
        boundary: Option<OfficialBoundary>,
        effect: ExpectedEffect,
        launch: Option<DelegationLaunchContract>,
        unavailable_reason: Option<String>,
    ) -> Self {
        Self {
            followup_result_record_id: None,
            followup_launch: None,
            cycle_id: cycle_id.into(),
            snapshot_head_order,
            snapshot_head_hash,
            current_state,
            current_stage,
            current_attempt,
            disposition,
            execution_constraint: None,
            runtime_recovery_constraint: None,
            omission_report_constraint: None,
            operation,
            inputs,
            alternatives,
            return_validation_error: None,
            boundary,
            effect,
            launch,
            preparation: None,
            omission_report_available: false,
            runtime_recovery_context: None,
            unavailable_reason,
            delegation_recovery: None,
            observed_timing: None,
            verification_view: None,
        }
    }

    pub(super) fn with_followup_review(mut self, result_id: &str) -> Self {
        self.followup_result_record_id = Some(result_id.to_owned());
        self
    }

    pub(super) fn with_judgment_source(mut self, source_id: &str) -> Self {
        self.inputs.retain(|input| input.name() != "exact_source_bytes");
        self.inputs.push(RequiredInput::new(
            "source_record_id",
            RequiredInputOrigin::Known,
            true,
            "canonical_record_id",
            true,
            vec![source_id.to_owned()],
            vec!["정확히 저장된 현재 계획 또는 미판정 반환을 사용하세요. 내용을 검토하고 명시적 판단과 근거를 제공하세요. 바이트를 다시 전송하지 마세요.".to_owned()],
        ));
        self
    }

    pub(super) fn with_return_validation_error(mut self, error: Option<String>) -> Self {
        self.return_validation_error = error;
        self
    }

    pub(super) fn with_preparation(mut self, preparation: DelegationLaunchContract) -> Self {
        self.preparation = Some(preparation);
        self
    }

    /// Immutable prepared instruction available for reading before launch approval.
    #[must_use]
    pub fn preparation(&self) -> Option<&DelegationLaunchContract> { self.preparation.as_ref() }

    pub(super) fn with_omission_report(mut self, available: bool) -> Self {
        self.omission_report_available = available;
        self
    }

    /// Optional explicit submission alongside the current canonical operation or wait.
    #[must_use]
    pub fn omission_report_operation(&self) -> Option<Self> {
        if !self.omission_report_available { return None; }
        let mut report = self.clone();
        if report.execution_constraint.is_some() { report.unavailable_reason = None; }
        report.execution_constraint = None;
        report.operation = Some(NextOperation::RecordDelegationOmission);
        report.disposition = NextOperationDisposition::Ready;
        report.omission_report_available = false;
        report.alternatives.clear();
        report.followup_result_record_id = None;
        report.followup_launch = None;
        report.launch = None;
        report.preparation = None;
        report.delegation_recovery = None;
        report.runtime_recovery_context = None;
        report.boundary = None;
        report.effect = ExpectedEffect::StateUnchanged;
        report.inputs = super::resolver::inputs_for_operation(report.operation, report.current_stage, &[]);
        Some(match self.omission_report_constraint {
            Some(constraint) => report.with_execution_constraint(constraint),
            None => report,
        })
    }

    pub(super) fn with_followup_launch(mut self, target: &str, instruction: &str) -> Self {
        self.followup_launch = Some((target.to_owned(), instruction.to_owned()));
        self
    }

    /// Exact latest result available for same-assignment review in this snapshot.
    #[must_use]
    pub fn followup_result_record_id(&self) -> Option<&str> { self.followup_result_record_id.as_deref() }

    /// Actual worker target and the root's submitted next instruction.
    #[must_use]
    pub fn followup_launch(&self) -> Option<(&str, &str)> {
        self.followup_launch.as_ref().map(|(target, instruction)| (target.as_str(), instruction.as_str()))
    }

    /// Offers revision of an issued, unexecuted instruction without requiring self-approval.
    #[must_use]
    pub fn initial_review_operation(&self) -> Option<Self> {
        if self.operation != Some(NextOperation::LaunchReservedDelegation) { return None; }
        let mut review = self.clone();
        review.preparation = review.launch.take();
        review.operation = Some(NextOperation::ReviewDelegatedDispatch);
        review.disposition = NextOperationDisposition::DecisionRequired;
        review.boundary = None;
        review.effect = ExpectedEffect::StateUnchanged;
        review.inputs = super::resolver::inputs_for_operation(review.operation, review.current_stage, &[]);
        Some(review)
    }

    /// An optional transition preserves every pending/executing-effect constraint.
    #[must_use]
    pub fn stage_transition_operation(&self) -> Option<Self> {
        if self.execution_constraint.is_some()
            || !matches!(self.disposition, NextOperationDisposition::Ready | NextOperationDisposition::DecisionRequired)
            || !self.current_stage.is_some_and(|stage| stage.number() >= 4)
            || !matches!(self.operation, Some(NextOperation::ReserveDelegatedDispatch
                | NextOperation::LaunchReservedDelegation | NextOperation::SubmitJudgment
                | NextOperation::RecordReportClose | NextOperation::JudgeStage9Close
                | NextOperation::FinalClose))
        { return None; }
        let mut review = self.clone();
        review.operation = Some(NextOperation::ReviewStageTransition);
        review.disposition = NextOperationDisposition::DecisionRequired;
        review.alternatives.clear();
        review.boundary = None;
        review.launch = None;
        review.preparation = None;
        review.followup_result_record_id = None;
        review.followup_launch = None;
        review.runtime_recovery_context = None;
        review.delegation_recovery = None;
        review.omission_report_available = false;
        review.effect = ExpectedEffect::JudgmentDependent;
        review.inputs = super::resolver::inputs_for_operation(review.operation, review.current_stage, &[]);
        Some(review)
    }

    /// The optional review command uses the same snapshot, input DTO and admission renderer.
    #[must_use]
    pub fn followup_review_operation(&self) -> Option<Self> {
        if self.operation != Some(NextOperation::SubmitJudgment) || self.followup_result_record_id.is_none() { return None; }
        let mut review = self.clone();
        review.operation = Some(NextOperation::ReserveDelegatedFollowup);
        review.disposition = NextOperationDisposition::Ready;
        review.alternatives.clear();
        review.inputs = super::resolver::inputs_for_operation(review.operation, review.current_stage, &[]);
        review.effect = ExpectedEffect::StateUnchanged;
        review.runtime_recovery_context = None;
        Some(review)
    }

    /// Optional explicit recovery uses the same head, formal owner and protected stdin path.
    #[must_use]
    pub fn runtime_recovery_operation(&self) -> Option<Self> {
        self.runtime_recovery_context.as_ref()?;
        let mut review = self.clone();
        review.operation = Some(NextOperation::RuntimeRecovery);
        if review.execution_constraint.is_some() { review.unavailable_reason = None; }
        review.execution_constraint = None;
        review.disposition = NextOperationDisposition::Ready;
        review.runtime_recovery_context = None;
        review.omission_report_available = false;
        review.followup_result_record_id = None;
        review.followup_launch = None;
        review.launch = None;
        review.preparation = None;
        review.delegation_recovery = None;
        review.boundary = None;
        review.alternatives.clear();
        review.effect = ExpectedEffect::StateUnchanged;
        review.inputs = super::resolver::inputs_for_operation(review.operation, review.current_stage, &[]);
        Some(match self.runtime_recovery_constraint {
            Some(constraint) => review.with_execution_constraint(constraint),
            None => review,
        })
    }

    /// Exact read-only references used to prepare the optional recovery submission.
    #[must_use]
    pub fn runtime_recovery_context(&self) -> Option<&crate::services::runtime_recovery_service::RuntimeRecoveryContext> {
        self.runtime_recovery_context.as_ref()
    }

    getter!(
        "조회 상태의 정식 싸이클 식별자를 반환합니다.",
        cycle_id,
        &str,
        cycle_id.as_str()
    );
    getter!(
        "상태에 포함된 마지막 근거 기록 순번을 반환하며 비어 있으면 0을 반환합니다.",
        snapshot_head_order,
        u64,
        snapshot_head_order
    );
    getter!(
        "조회된 최신 상태를 식별하는 해시를 반환합니다.",
        snapshot_head_hash,
        Sha256Digest,
        snapshot_head_hash
    );
    getter!(
        "조회 시 관측된 정식 상태 보기를 반환합니다.",
        current_state,
        CycleStateView,
        current_state
    );
    getter!(
        "현재 상태에 시도가 있으면 활성 정식 단계를 반환합니다.",
        current_stage,
        Option<CanonicalStage>,
        current_stage
    );
    getter!(
        "현재 상태에 시도가 있으면 활성 시도 순번을 반환합니다.",
        current_attempt,
        Option<NonZeroU64>,
        current_attempt
    );
    getter!(
        "다음 공식 동작의 상위 가용성 분류를 반환합니다.",
        disposition,
        NextOperationDisposition,
        disposition
    );
    getter!(
        "이 조회에 적용된 검증된 외부 실행 제약을 반환합니다.",
        execution_constraint,
        Option<NextOperationExecutionConstraint>,
        execution_constraint
    );
    getter!(
        "사용 가능한 경우 호출자가 실행할 수 있는 정확한 정식 작업을 반환합니다.",
        operation,
        Option<NextOperation>,
        operation
    );
    /// Returns the host-turn requirement for executing the projected operation.
    #[must_use]
    pub const fn execution_requirement(&self) -> NextOperationExecutionRequirement {
        match self.operation {
            Some(NextOperation::ResumeClarification) => {
                NextOperationExecutionRequirement::SameObservedClarificationRootTurn
            }
            None | Some(NextOperation::RefreshStatus) => {
                NextOperationExecutionRequirement::Standard
            }
            Some(NextOperation::AppendOrchestraPlan)
            | Some(NextOperation::ReviewStageTransition)
            | Some(NextOperation::RuntimeRecovery)
            | Some(NextOperation::SubmitJudgment)
            | Some(NextOperation::SubmitPlanDecision)
            | Some(NextOperation::ReserveDelegatedDispatch)
            | Some(NextOperation::ReviewDelegatedDispatch)
            | Some(NextOperation::RecordDelegationOmission)
            | Some(NextOperation::ReserveDelegatedFollowup)
            | Some(NextOperation::LaunchReservedFollowup)
            | Some(NextOperation::LaunchReservedDelegation)
            | Some(NextOperation::RecordReportClose)
            | Some(NextOperation::JudgeStage9Close)
            | Some(NextOperation::RecordReportPresentation)
            | Some(NextOperation::DelegationRecovery)
            | Some(NextOperation::FinalClose) => {
                NextOperationExecutionRequirement::SameAdmittedFormalRootTurnWithoutUserBoundary
            }
        }
    }
    /// Returns conditional recovery alongside the unchanged normal operation.
    #[must_use]
    pub fn delegation_recovery(&self) -> Option<&crate::services::delegation_recovery_service::DelegationRecoveryContract> {
        self.delegation_recovery.as_ref()
    }
    getter!(
        "조회된 작업을 실행하기 위해 호출자가 제공해야 하는 값을 반환합니다.",
        inputs,
        &[RequiredInput],
        inputs.as_slice()
    );
    getter!(
        "처리에 결정이 필요하면 허용되는 판단 선택지를 반환합니다.",
        alternatives,
        &[DecisionAlternative],
        alternatives.as_slice()
    );
    getter!(
        "정식 진행을 계속하기 전에 기다리는 공식 외부 경계를 반환합니다.",
        boundary,
        Option<OfficialBoundary>,
        boundary
    );
    getter!(
        "작업 또는 결정 후 예상되는 정식 상태 효과를 반환합니다.",
        effect,
        ExpectedEffect,
        effect
    );
    getter!(
        "위임 실행에 필요한 예약 기반 불변 본문을 반환합니다.",
        launch,
        Option<&DelegationLaunchContract>,
        launch.as_ref()
    );
    getter!(
        "이 상태에서 지원되는 작업을 제시할 수 없는 이유를 반환합니다.",
        unavailable_reason,
        Option<&str>,
        unavailable_reason.as_deref()
    );
    getter!(
        "최신 위임 반환을 채택할 수 없는 이유를 반환합니다. 다른 대안은 가능할 수 있습니다.",
        return_validation_error,
        Option<&str>,
        return_validation_error.as_deref()
    );
}
