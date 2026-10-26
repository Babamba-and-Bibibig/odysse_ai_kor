//! Typed application gate for the delegated Stage 4 through Stage 9 lifecycle.

use std::fmt;
use std::num::NonZeroU64;
use std::rc::Rc;

use ody_domain::canonical_control::RecoveryAuthority;
use ody_domain::canonical_cycle::{
    CanonicalStage, CycleState, CycleStateView, JudgmentKind, NextDecision, WaitReason,
};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjection, DelegatedApprovalAuthority, DelegatedAttempt,
    DelegatedDispatchBoundary, DelegatedDispatchPhase, DelegatedPlanAuthority, DelegationError,
    DispatchReservation, EarlyStopBoundary, ObservedDelegatedDispatch, ObservedEarlyStop,
    ObservedRuntimeStart, PendingDelegatedDispatch, ResultReceivedUnjudged, RuntimeBoundDispatch,
    RuntimeStartBoundary, Stage8CheckMatrixOutcome,
};
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
    CycleStateFingerprint, PersistedControlKind, PersistedCycleAction, ProvenanceRef, Sha256Digest,
};
use ody_domain::project_report::ReportEvidenceReference;

use crate::ports::canonical_evidence_store::{
    CanonicalCommitReceipt, CanonicalEvidenceStore, StoredCanonicalSource,
};
use crate::runtime_interruption_checkpoint::{
    DelegatedStageRuntimeRecoveryPhase, RuntimeInterruptionCheckpoint,
    RuntimeInterruptionCheckpointInput, RuntimeInterruptionClass,
};
use crate::services::canonical_evidence_service::{
    CanonicalEvidenceService, CanonicalEvidenceServiceError, JudgmentAppend,
};
use crate::services::close_stream_validation::AcceptedStage9ReporterProof;
use crate::services::control_boundary_service::{
    active_formal_owner_record_is_exact, exact_recovery_authority,
    formal_owner_handoff_record_is_exact, user_continuation_record_is_exact,
};
use crate::services::stage_report_evidence_decoder::{
    StageReportEvidenceDecodeError, StageReportEvidenceKind,
    decode_stage_review_finding_set_v1,
};

const OPERATIONAL_INTERRUPTION_JUDGMENT_MAGIC: &[u8; 4] = b"XOJ1";
const DISPATCH_PRE_TIMEOUT_MILLIS: u64 = 60_000;

pub mod followup;
pub mod initial_review;
pub mod return_ingestion;
pub mod review_context;

#[cfg(test)]
mod case2_prefix_tests;

/// Durable delegated phase reconstructed by the application persistence gate.
#[derive(Debug, PartialEq, Eq)]
pub enum DurableDelegatedLifecycleView {
    /// No injection has been committed for this active delegated attempt.
    AwaitingInjection(DelegatedAttempt),
    /// Exact injection is durable and represented by an application-owned dispatch capability.
    DispatchReserved(DurableDispatchReservation),
    /// Selected Pre is durable and waiting for its exact Post.
    DispatchPreObserved(ObservedDelegatedDispatch),
    /// Actual runtime Start is durable while the selected Post is still pending.
    RuntimeStartedAwaitingPost(ObservedRuntimeStart),
    /// Exact runtime Stop is durable while the selected Post is still pending.
    EarlyStopReceivedAwaitingPost(ObservedEarlyStop),
    /// Selected Pre/Post are correlated and waiting for the actual Start UUID.
    DispatchPostObserved(PendingDelegatedDispatch),
    /// Actual runtime start UUID/session/child-turn identity is durably bound.
    RuntimeBound(RuntimeBoundDispatch),
    /// Exact raw return is durable and still awaits explicit orchestra judgment.
    ResultReceivedUnjudged(ResultReceivedUnjudged),
    /// The latest final return was reviewed and its single followup has not fully returned.
    FollowupPending(followup::PendingDelegatedFollowup),
}

impl DurableDelegatedLifecycleView {
    /// Returns the instruction selected by the validated assignment lineage.
    #[must_use]
    pub fn injection(&self) -> Option<&CompleteDelegatedInjection> {
        delegated_view_injection(self)
    }

    /// Returns an observed runtime identity, never an identity inferred from a task name.
    #[must_use]
    pub fn runtime_agent_id(&self) -> Option<&str> {
        match self {
            Self::RuntimeStartedAwaitingPost(start) => Some(start.boundary().runtime_agent_id()),
            Self::EarlyStopReceivedAwaitingPost(stop) => Some(stop.boundary().runtime_agent_id()),
            Self::DispatchPostObserved(post) => post.post_boundary().runtime_agent_candidate(),
            Self::RuntimeBound(bound) => Some(bound.runtime_agent_id()),
            Self::ResultReceivedUnjudged(result) => Some(result.bound().runtime_agent_id()),
            Self::FollowupPending(pending) => Some(pending.bound().runtime_agent_id()),
            _ => None,
        }
    }

    /// Whether an admitted execution still lacks its own final return.
    #[must_use]
    pub fn awaiting_final_return(&self) -> bool {
        match self {
            Self::AwaitingInjection(_)
            | Self::DispatchReserved(_)
            | Self::ResultReceivedUnjudged(_) => false,
            Self::FollowupPending(pending) => pending.pre().is_some(),
            _ => true,
        }
    }
}

/// Exact checkpoint for one delegated dispatch that stopped before its next boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchPreTimeoutRecovery {
    repository_root: String,
    expected_pre_record_id: Option<String>,
    expected_tool_use_id: Option<String>,
    exact_checkpoint: Vec<u8>,
    last_error: String,
}

/// Read-only result for the one known historical Stage 4 timeout correction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage4TimeoutCorrectionPreflight {
    blocked_judgment_record_id: String,
    handoff_record_id: Option<String>,
    expected_previous_order: u64,
}

impl Stage4TimeoutCorrectionPreflight {
    /// Returns the exact historical blocked judgment that must remain immutable.
    #[must_use]
    pub fn blocked_judgment_record_id(&self) -> &str {
        &self.blocked_judgment_record_id
    }

    /// Returns the exact new-formal-root handoff when it is already durable.
    #[must_use]
    pub fn handoff_record_id(&self) -> Option<&str> {
        self.handoff_record_id.as_deref()
    }

    /// Returns the exact durable order observed by this read-only preflight.
    #[must_use]
    pub const fn expected_previous_order(&self) -> u64 {
        self.expected_previous_order
    }

    /// Returns whether the caller must append the new-formal-root handoff before correction.
    #[must_use]
    pub const fn requires_handoff(&self) -> bool {
        self.handoff_record_id.is_none()
    }
}

impl DispatchPreTimeoutRecovery {
    /// Validates exact caller-supplied selected-Pre failure evidence.
    /// # Errors
    /// Returns an error for blank identities, NUL, non-UTF-8, or empty evidence.
    pub fn new(
        repository_root: impl Into<String>,
        expected_pre_record_id: impl Into<String>,
        expected_tool_use_id: impl Into<String>,
        exact_checkpoint: impl Into<Vec<u8>>,
    ) -> DelegatedLifecycleResult<Self> {
        Self::validated(
            repository_root.into(),
            Some(expected_pre_record_id.into()),
            Some(expected_tool_use_id.into()),
            exact_checkpoint.into(),
        )
    }

    /// Creates exact recovery evidence for an expired reservation that never reached selected Pre.
    /// # Errors
    /// Returns an error for invalid repository or checkpoint evidence.
    pub fn reserved(
        repository_root: impl Into<String>,
        exact_checkpoint: impl Into<Vec<u8>>,
    ) -> DelegatedLifecycleResult<Self> {
        Self::validated(repository_root.into(), None, None, exact_checkpoint.into())
    }

    fn validated(
        repository_root: String,
        expected_pre_record_id: Option<String>,
        expected_tool_use_id: Option<String>,
        exact_checkpoint: Vec<u8>,
    ) -> DelegatedLifecycleResult<Self> {
        validate_recovery_text("repository_root", &repository_root)?;
        for (field, value) in [
            ("expected_pre_record_id", expected_pre_record_id.as_deref()),
            ("expected_tool_use_id", expected_tool_use_id.as_deref()),
        ] {
            if let Some(value) = value {
                validate_recovery_text(field, value)?;
            }
        }
        let last_error = std::str::from_utf8(&exact_checkpoint)
            .map_err(|_| {
                DelegatedLifecycleError::InvalidSource(
                    "전달 Pre 제한 시간 확인점은 정확한 UTF-8 제공자 오류 바이트여야 합니다",
                )
            })?
            .to_owned();
        validate_recovery_text("last_error", &last_error)?;
        Ok(Self {
            repository_root,
            expected_pre_record_id,
            expected_tool_use_id,
            exact_checkpoint,
            last_error,
        })
    }
}

/// Read-only representation of a historical operational-interruption judgment.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OperationalInterruptionJudgment {
    checkpoint: RuntimeInterruptionCheckpoint,
    kind: JudgmentKind,
    next: NextDecision,
    rationale: String,
}

impl OperationalInterruptionJudgment {
    fn from_checkpoint(checkpoint: RuntimeInterruptionCheckpoint) -> Self {
        let (kind, next) =
            operational_interruption_transition(checkpoint.stage(), checkpoint.retry_count());
        let rationale = operational_interruption_rationale(&checkpoint, kind, next);
        Self { checkpoint, kind, next, rationale }
    }

    const fn checkpoint(&self) -> &RuntimeInterruptionCheckpoint {
        &self.checkpoint
    }

    const fn kind(&self) -> JudgmentKind {
        self.kind
    }

    const fn next(&self) -> NextDecision {
        self.next
    }

    fn rationale(&self) -> &str {
        &self.rationale
    }

    fn encode(&self) -> Vec<u8> {
        let checkpoint = self.checkpoint.encode();
        let mut output = Vec::new();
        output.extend_from_slice(OPERATIONAL_INTERRUPTION_JUDGMENT_MAGIC);
        encode_operational_bytes(&mut output, &checkpoint);
        output.push(operational_judgment_kind_code(self.kind));
        output.push(operational_next_code(self.next));
        encode_operational_bytes(&mut output, self.rationale.as_bytes());
        output
    }

    fn decode(bytes: &[u8]) -> DelegatedLifecycleResult<Self> {
        let mut reader = OperationalJudgmentReader::new(bytes);
        if reader.read_exact(4)? != OPERATIONAL_INTERRUPTION_JUDGMENT_MAGIC {
            return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
                "작업 중단 판단에 정확한 정형 v1 본문이 없습니다",
            ));
        }
        let checkpoint =
            RuntimeInterruptionCheckpoint::decode(&reader.read_bytes()?).map_err(|_| {
                DelegatedLifecycleError::PersistedLifecycleInvalid(
                    "작업 중단 확인점 형식이 잘못됐습니다",
                )
            })?;
        let kind = operational_judgment_kind_from_code(reader.read_u8()?)?;
        let next = operational_next_from_code(reader.read_u8()?)?;
        let rationale = reader.read_string()?;
        if !reader.is_finished() {
            return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
                "작업 중단 판단 뒤에 남는 바이트가 있습니다",
            ));
        }
        let expected = Self::from_checkpoint(checkpoint);
        if expected.kind != kind || expected.next != next || expected.rationale != rationale {
            return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
                "작업 중단 결정 또는 근거가 결정적이지 않습니다",
            ));
        }
        Ok(expected)
    }

    fn has_codec_magic(bytes: &[u8]) -> bool {
        bytes.starts_with(OPERATIONAL_INTERRUPTION_JUDGMENT_MAGIC)
    }
}

/// Coordinates complete injection, runtime binding, exact return, and orchestra judgment.
pub struct DelegatedLifecycleService {
    evidence: CanonicalEvidenceService,
}

impl DelegatedLifecycleService {
    /// Creates the lifecycle use case from the existing exact-evidence store port.
    #[must_use]
    pub fn new(store: impl CanonicalEvidenceStore + 'static) -> Self {
        Self { evidence: CanonicalEvidenceService::new(store) }
    }

    /// Reconstructs the durable lifecycle phase for the currently active delegated attempt.
    ///
    /// The sealed cycle state is replayed independently before lifecycle source semantics are
    /// projected. Any mismatch, malformed phase order, duplicate phase, or broken lineage fails
    /// closed instead of being summarized into a usable phase.
    ///
    /// # Errors
    ///
    /// Returns an error for state replay mismatch, store/readback failure, or malformed delegated
    /// source ordering, identity, payload, or lineage.
    pub fn project(
        &self,
        cycle_id: &str,
        state: CycleState,
    ) -> DelegatedLifecycleResult<DurableDelegatedLifecycleView> {
        let records = self.evidence.read_cycle(cycle_id)?;
        Self::project_snapshot(&records, state)
    }

    /// Reconstructs the exact delegated phase from a caller-supplied, already ordered canonical
    /// snapshot without mutating either canonical evidence or lifecycle state.
    ///
    /// # Errors
    ///
    /// Returns an error when the snapshot is malformed or its replayed state differs from `state`.
    pub fn project_snapshot(
        records: &[StoredCanonicalSource],
        state: CycleState,
    ) -> DelegatedLifecycleResult<DurableDelegatedLifecycleView> {
        let validated = validate_records(records)?;
        if validated.final_state != state {
            return Err(DelegatedLifecycleError::PersistedStateMismatch);
        }
        validated.view(state)
    }

    /// Selects the executing worker's binding through verified Start/Post lineage.
    /// A Start received before Post is itself the binding source once Post arrives.
    ///
    /// # Errors
    /// Rejects incomplete dispatches, inactive followups and another instruction.
    pub fn executing_code_binding<'a>(
        records: &'a [StoredCanonicalSource],
        injection_id: &str,
    ) -> DelegatedLifecycleResult<&'a StoredCanonicalSource> {
        let validated = validate_records(records)?;
        executing_binding_from_validated(records, &validated, injection_id)
    }

    /// Exact evidence files declared by verified Stage 8 instructions in this cycle.
    /// These historical paths grant read access only; callers must prove the current actor.
    ///
    /// # Errors
    /// Rejects malformed lifecycle history or evidence declarations.
    pub fn verification_evidence_read_files(
        records: &[StoredCanonicalSource],
    ) -> DelegatedLifecycleResult<Vec<String>> {
        let validated = validate_records(records)?;
        let mut files = std::collections::BTreeSet::new();
        for reservation in validated.reservations.iter() {
            let injection = reservation.injection();
            if injection.attempt().stage() == CanonicalStage::Verification {
                files.extend(crate::services::control_boundary_service::verification_evidence_files(
                    injection.stage_work_input(), injection.cycle_id(), injection.attempt().sequence().get(),
                ).map_err(DelegatedLifecycleError::InvalidSource)?);
            }
        }
        Ok(files.into_iter().collect())
    }

    /// Resolves a child activity turn through the existing validated dispatch/start lineage.
    /// This read grants no dispatch, return, or stage-transition authority.
    ///
    /// # Errors
    /// Rejects malformed lineage and ambiguous runtime ownership.
    pub fn activity_source<'a>(
        records: &'a [StoredCanonicalSource],
        session: &str,
        turn: &str,
        observed_agent_id: Option<&str>,
    ) -> DelegatedLifecycleResult<Option<&'a CanonicalSourceEnvelope>> {
        let validated = validate_records(records)?;
        let mut ids = validated
            .bindings
            .iter()
            .filter(|bound| {
                bound.runtime_session_id() == session && bound.child_runtime_turn_id() == turn
            })
            .map(RuntimeBoundDispatch::binding_record_id)
            .collect::<Vec<_>>();
        if ids.is_empty() {
            ids = validated
                .runtime_starts
                .iter()
                .filter(|started| {
                    started.boundary().runtime_session_id() == session
                        && started.boundary().child_runtime_turn_id() == turn
                })
                .map(ObservedRuntimeStart::start_record_id)
                .collect();
        }
        if ids.is_empty() {
            ids = validated
                .early_stops
                .iter()
                .filter(|stopped| {
                    stopped.boundary().runtime_session_id() == session
                        && stopped.boundary().child_runtime_turn_id() == turn
                })
                .map(ObservedEarlyStop::stop_record_id)
                .collect();
        }
        if ids.is_empty() {
            ids = validated
                .followups
                .iter()
                .filter_map(|p| p.returned())
                .filter(|r| {
                    r.bound().runtime_session_id() == session && r.child_runtime_turn_id() == turn
                })
                .map(ResultReceivedUnjudged::return_record_id)
                .collect();
        }
        if ids.is_empty() {
            ids = validated
                .followups
                .iter()
                .filter(|p| !p.complete() && p.pre().is_some())
                .filter(|p| {
                    let bound = p.bound();
                    let exact_agent =
                        observed_agent_id.is_some_and(|id| bound.matches_runtime_agent_id(id));
                    let child_session = bound.matches_runtime_agent_id(session);
                    (child_session || (exact_agent && bound.runtime_session_id() == session))
                        && turn != p.predecessor_turn_id()
                        && !validated.followups.iter().filter_map(|old| old.returned()).any(|old| {
                            old.bound().runtime_agent_id() == bound.runtime_agent_id()
                                && old.child_runtime_turn_id() == turn
                        })
                })
                .map(|p| p.bound().binding_record_id())
                .collect();
        }
        match ids.as_slice() {
            [] => Ok(None),
            [id] => Ok(records
                .iter()
                .find(|record| record.source().record_id() == *id)
                .map(StoredCanonicalSource::source)),
            _ => Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
                "활동 실행 턴의 위임 소유권이 모호합니다",
            )),
        }
    }

    /// Atomically persists a complete injection and returns dispatch permission only after exact
    /// readback succeeds.
    ///
    /// # Errors
    ///
    /// Returns an error unless the current attempt awaits this exact complete injection and all
    /// authority references, source metadata, persistence, and exact readback checks succeed.
    pub fn reserve_dispatch(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        injection: CompleteDelegatedInjection,
    ) -> DelegatedLifecycleResult<DispatchReservationAppend> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let view = Self::phase_for_mutation(state, expected_previous_order, &source, &records)?;
        let prior = &records[..records
            .iter()
            .position(|r| r.source().record_id() == source.record_id())
            .unwrap_or(records.len())];
        match view {
            DurableDelegatedLifecycleView::AwaitingInjection(attempt)
                if attempt == injection.attempt() => {}
            DurableDelegatedLifecycleView::DispatchReserved(ref reservation)
                if reservation.injection().attempt() == injection.attempt()
                    && initial_review::validate_revision(&source, &injection, prior)?.is_some() => {
            }
            _ => {
                return Err(DelegatedLifecycleError::LifecycleConflict(
                    "전달에는 다른 저장 주입이 없는 시도가 필요합니다",
                ));
            }
        }
        validate_injection_source(&source, &injection, prior)?;
        validate_delegated_identities_are_fresh(
            injection.attempt(),
            injection.dispatch_id(),
            injection.logical_agent_id(),
            prior,
        )?;
        let injection_record_id = source.record_id().to_owned();
        let receipt =
            self.evidence.append_delegated_source(state, expected_previous_order, source)?;
        let reservation = DispatchReservation::new(injection, injection_record_id)?;
        Ok(DispatchReservationAppend {
            receipt,
            reservation: DurableDispatchReservation::new(reservation),
        })
    }

    /// Persists one selected delegated Pre boundary beside its exact provider raw bytes.
    ///
    /// # Errors
    ///
    /// Returns an error unless one durable injection is awaiting Pre and the typed projection,
    /// exact source hash, metadata, lineage, persistence, and readback all match.
    pub fn observe_pre_tool_use(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        boundary: DelegatedDispatchBoundary,
    ) -> DelegatedLifecycleResult<DelegatedDispatchBoundaryAppend> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let view = Self::phase_for_mutation(state, expected_previous_order, &source, &records)?;
        let position = records.iter().position(|r| r.source().record_id() == source.record_id());
        let prior = &records[..position.unwrap_or(records.len())];
        reject_superseded_dispatch_runtime(prior, &view)?;
        let observed = match view {
            DurableDelegatedLifecycleView::DispatchReserved(reservation) => {
                reservation.contract().observe_pre_tool_use(source.record_id(), boundary.clone())?
            }
            _ => {
                return Err(DelegatedLifecycleError::LifecycleConflict(
                    "선택된 Pre에는 저장된 전달 예약 하나가 필요합니다",
                ));
            }
        };
        validate_pre_source(&source, &observed)?;
        initial_review::validate_pre_authority(&source, prior, position.is_some())?;
        let receipt = self.evidence.append_delegated_boundary(
            state,
            expected_previous_order,
            source,
            boundary,
        )?;
        Ok(DelegatedDispatchBoundaryAppend::pre(receipt, observed))
    }

    /// Persists one selected delegated Post after exact correlation with its durable Pre.
    ///
    /// # Errors
    ///
    /// Returns an error unless exactly one durable Pre is awaiting Post and every correlation,
    /// source hash, metadata, lineage, persistence, and readback check succeeds.
    pub fn observe_post_tool_use(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        boundary: DelegatedDispatchBoundary,
    ) -> DelegatedLifecycleResult<DelegatedDispatchBoundaryAppend> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let view = Self::phase_for_mutation(state, expected_previous_order, &source, &records)?;
        reject_superseded_dispatch_runtime(&records, &view)?;
        let pending = match view {
            DurableDelegatedLifecycleView::DispatchPreObserved(observed) => {
                observed.correlate_post_tool_use(source.record_id(), boundary.clone())?
            }
            DurableDelegatedLifecycleView::RuntimeStartedAwaitingPost(started) => started
                .observed_dispatch()
                .correlate_post_tool_use(source.record_id(), boundary.clone())?,
            DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(stopped) => {
                stopped.correlate_post_tool_use(source.record_id(), boundary.clone())?
            }
            _ => {
                return Err(DelegatedLifecycleError::LifecycleConflict(
                    "선택된 Post에는 저장된 미대응 Pre 하나가 필요합니다",
                ));
            }
        };
        let validated = validate_records(&records)?;
        if let Some(started) = validated
            .runtime_starts
            .iter()
            .find(|started| started.observed_dispatch().pre_record_id() == pending.pre_record_id())
        {
            started.correlate_post_tool_use(source.record_id(), boundary.clone())?;
        }
        if let Some(stopped) = validated
            .early_stops
            .iter()
            .find(|stopped| stopped.observed_dispatch().pre_record_id() == pending.pre_record_id())
        {
            stopped.correlate_post_tool_use(source.record_id(), boundary.clone())?;
        }
        validate_post_source(&source, &pending)?;
        let receipt = self.evidence.append_delegated_boundary(
            state,
            expected_previous_order,
            source,
            boundary,
        )?;
        Ok(DelegatedDispatchBoundaryAppend::post(receipt, pending))
    }

    /// Persists one actual runtime Start that arrived after selected Pre but before selected Post.
    ///
    /// # Errors
    ///
    /// Returns an error unless exactly one durable selected Pre is awaiting Post and the raw
    /// source, typed runtime identity, lineage, UUID uniqueness, persistence, and readback match.
    pub fn observe_runtime_start(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        boundary: RuntimeStartBoundary,
    ) -> DelegatedLifecycleResult<RuntimeStartAppend> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let view = Self::phase_for_mutation(state, expected_previous_order, &source, &records)?;
        reject_superseded_dispatch_runtime(&records, &view)?;
        let started = match view {
            DurableDelegatedLifecycleView::DispatchPreObserved(observed) => {
                observed.observe_runtime_start(source.record_id(), boundary.clone())?
            }
            _ => {
                return Err(DelegatedLifecycleError::LifecycleConflict(
                    "조기 실행 Start에는 Post를 기다리는 저장된 선택 Pre 하나가 필요합니다",
                ));
            }
        };
        let validated = validate_records(&records)?;
        if validated.runtime_starts.iter().any(|existing| {
            existing.start_record_id() != started.start_record_id()
                && existing.boundary().runtime_agent_id() == started.boundary().runtime_agent_id()
        }) || validated.early_stops.iter().any(|existing| {
            existing.stop_record_id() != started.start_record_id()
                && existing.boundary().runtime_agent_id() == started.boundary().runtime_agent_id()
        }) || validated.bindings.iter().any(|existing| {
            existing.binding_record_id() != started.start_record_id()
                && existing.runtime_agent_id() == started.boundary().runtime_agent_id()
        }) {
            return Err(DelegatedLifecycleError::LifecycleConflict(
                "하나의 싸이클은 여러 위임 전달에서 실행 에이전트 UUID를 재사용할 수 없습니다",
            ));
        }
        validate_runtime_start_source(&source, &started)?;
        let receipt = self.evidence.append_delegated_runtime_start(
            state,
            expected_previous_order,
            source,
            boundary,
        )?;
        Ok(RuntimeStartAppend { receipt, started })
    }

    /// Persists one actual runtime Stop that arrived after selected Pre but before selected Post.
    ///
    /// # Errors
    ///
    /// Returns an error unless exactly one durable selected Pre is awaiting Post and the raw
    /// source, typed runtime identity, lineage, UUID uniqueness, persistence, and readback match.
    pub fn observe_early_stop(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        boundary: EarlyStopBoundary,
    ) -> DelegatedLifecycleResult<EarlyStopAppend> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let view = Self::phase_for_mutation(state, expected_previous_order, &source, &records)?;
        reject_superseded_dispatch_runtime(&records, &view)?;
        let stopped = match view {
            DurableDelegatedLifecycleView::DispatchPreObserved(observed) => {
                observed.observe_early_stop(source.record_id(), boundary.clone())?
            }
            DurableDelegatedLifecycleView::RuntimeStartedAwaitingPost(started) => {
                started.observe_early_stop(source.record_id(), boundary.clone())?
            }
            _ => {
                return Err(DelegatedLifecycleError::LifecycleConflict(
                    "조기 실행 Stop에는 Post를 기다리는 저장된 선택 Pre 하나가 필요합니다",
                ));
            }
        };
        let validated = validate_records(&records)?;
        if validated.early_stops.iter().any(|existing| {
            existing.stop_record_id() != stopped.stop_record_id()
                && existing.boundary().runtime_agent_id() == stopped.boundary().runtime_agent_id()
        }) || validated.runtime_starts.iter().any(|existing| {
            existing.observed_dispatch().pre_record_id()
                != stopped.observed_dispatch().pre_record_id()
                && existing.boundary().runtime_agent_id() == stopped.boundary().runtime_agent_id()
        }) || validated.bindings.iter().any(|existing| {
            existing.binding_record_id() != stopped.stop_record_id()
                && existing.runtime_agent_id() == stopped.boundary().runtime_agent_id()
        }) {
            return Err(DelegatedLifecycleError::LifecycleConflict(
                "하나의 싸이클은 여러 위임 전달에서 실행 에이전트 UUID를 재사용할 수 없습니다",
            ));
        }
        validate_early_stop_source(&source, &stopped)?;
        let receipt = self.evidence.append_delegated_early_stop(
            state,
            expected_previous_order,
            source,
            boundary,
        )?;
        Ok(EarlyStopAppend { receipt, stopped })
    }

    /// Persists the actual runtime Start UUID after one exact Pre/Post correlation.
    ///
    /// # Errors
    ///
    /// Returns an error unless exactly one correlated Post is pending and the exact binding
    /// source, runtime session/child turn/UUID/type, persistence, and readback all validate.
    pub fn bind_runtime(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
    ) -> DelegatedLifecycleResult<RuntimeBindingAppend> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let view = Self::phase_for_mutation(state, expected_previous_order, &source, &records)?;
        reject_superseded_dispatch_runtime(&records, &view)?;
        let bound = match view {
            DurableDelegatedLifecycleView::DispatchPostObserved(pending) => {
                RuntimeBoundDispatch::decode(&pending, source.payload())?
            }
            DurableDelegatedLifecycleView::RuntimeBound(bound)
                if bound.binding_record_id() == source.record_id() =>
            {
                let decoded =
                    RuntimeBoundDispatch::decode(bound.pending_dispatch(), source.payload())?;
                if decoded != bound {
                    return Err(DelegatedLifecycleError::LifecycleConflict(
                        "실행 연결 재생이 저장된 연결과 다릅니다",
                    ));
                }
                decoded
            }
            _ => {
                return Err(DelegatedLifecycleError::LifecycleConflict(
                    "실행 연결에는 저장된 미대응 연관 Post 하나가 필요합니다",
                ));
            }
        };
        let validated = validate_records(&records)?;
        if validated.bindings.iter().any(|existing| {
            existing.binding_record_id() != bound.binding_record_id()
                && existing.runtime_agent_id() == bound.runtime_agent_id()
        }) {
            return Err(DelegatedLifecycleError::LifecycleConflict(
                "하나의 싸이클은 같은 실행 에이전트 UUID를 여러 전달에 연결할 수 없습니다",
            ));
        }
        if let Some(stopped) = validated.early_stops.iter().find(|stopped| {
            stopped.observed_dispatch().pre_record_id() == bound.pending_dispatch().pre_record_id()
        }) {
            let expected =
                stopped.bind_runtime(bound.pending_dispatch(), bound.binding_record_id())?;
            if !same_bound_identity(&expected, &bound) {
                return Err(DelegatedLifecycleError::LifecycleConflict(
                    "실행 연결이 저장된 조기 Stop 식별 정보와 다릅니다",
                ));
            }
        }
        validate_binding_source(&source, &bound)?;
        super::runtime_recovery_service::validate_binding(&bound, &records)
            .map_err(|error| DelegatedLifecycleError::InvalidSource(error.0))?;
        let receipt =
            self.evidence.append_delegated_source(state, expected_previous_order, source)?;
        Ok(RuntimeBindingAppend { receipt, bound })
    }

    /// Persists the exact delegated-agent return while leaving the cycle at
    /// `result_received_unjudged`.
    ///
    /// # Errors
    ///
    /// Returns an error unless the matching runtime binding is durable and the return identity,
    /// lineage, exact payload, persistence, and readback all validate.
    pub fn receive_return(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
    ) -> DelegatedLifecycleResult<AgentReturnAppend> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let view = Self::phase_for_mutation(state, expected_previous_order, &source, &records)?;
        reject_superseded_dispatch_runtime(&records, &view)?;
        let result = match view {
            DurableDelegatedLifecycleView::RuntimeBound(bound) => {
                receive_from_source(&bound, &source)?
            }
            DurableDelegatedLifecycleView::FollowupPending(pending)
                if pending.interruption_id().is_some() && pending.previous().is_none() =>
            {
                // A delayed original final remains attributable after interruption review.
                // The collector cancels only an unused continuation; an issued call remains pending.
                receive_from_source(pending.bound(), &source)?
            }
            DurableDelegatedLifecycleView::ResultReceivedUnjudged(result)
                if result.return_record_id() == source.record_id() =>
            {
                let decoded = receive_from_source(result.bound(), &source)?;
                if decoded != result {
                    return Err(DelegatedLifecycleError::LifecycleConflict(
                        "담당 반환 재생이 저장된 원본 반환과 다릅니다",
                    ));
                }
                decoded
            }
            _ => {
                return Err(DelegatedLifecycleError::LifecycleConflict(
                    "담당 반환에는 일치하는 저장 실행 연결이 필요합니다",
                ));
            }
        };
        validate_return_source(&source, &result)?;
        let receipt =
            self.evidence.append_delegated_source(state, expected_previous_order, source)?;
        Ok(AgentReturnAppend { receipt, result })
    }

    /// Persists an explicit orchestra judgment and cycle transition only after the exact return is
    /// durably projected as unjudged.
    ///
    /// # Errors
    ///
    /// Returns an error unless one exact unjudged return exists and the judgment lineage,
    /// transition, atomic persistence, and exact readback all validate.
    pub fn judge_result(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        kind: JudgmentKind,
        rationale: impl Into<String>,
        next: NextDecision,
    ) -> DelegatedLifecycleResult<JudgmentAppend> {
        let rationale = rationale.into();
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let view = Self::phase_for_mutation(state, expected_previous_order, &source, &records)?;
        let DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) = view else {
            return Err(DelegatedLifecycleError::LifecycleConflict(
                "오케스트라 판단에는 정확한 미판정 반환 하나가 필요합니다",
            ));
        };
        validate_judgment_source(&source, &result, kind == JudgmentKind::RetryReport, &records)?;
        validate_typed_judgment_mutation_with_records(&result, kind, next, &records)?;
        let expected_transition = result.judge(state, kind, rationale.clone(), next)?;
        let appended = self.evidence.append_delegated_judgment(
            state,
            expected_previous_order,
            source,
            kind,
            rationale,
            next,
        )?;
        if appended.transition() != &expected_transition {
            return Err(DelegatedLifecycleError::JudgmentTransitionMismatch);
        }
        Ok(appended)
    }

    /// Restarts one incomplete delegated dispatch after an exact newer formal owner was admitted.
    /// This path never claims a timeout or process exit: the durable user boundary is the recovery
    /// authority, and the exact incomplete phase is rechecked immediately before CAS.
    ///
    /// # Errors
    /// Returns an error unless the current phase is one of the six incomplete runtime phases, the
    /// continuation is the direct canonical head, and the retry consumes its exact lineage.
    pub fn restart_incomplete_dispatch(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
    ) -> DelegatedLifecycleResult<JudgmentAppend> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let position = records
            .iter()
            .position(|record| record.source().record_id() == source.record_id())
            .unwrap_or(records.len());
        let prefix = &records[..position];
        let validated = validate_records(prefix)?;
        if validated.final_state != state {
            return Err(DelegatedLifecycleError::PersistedStateMismatch);
        }
        if position == records.len() && validated.last_order != expected_previous_order {
            return Err(DelegatedLifecycleError::LifecycleConflict(
                "예상 이전 순번이 정식 대체 이전 기록과 다릅니다",
            ));
        }
        let view = validated.view(state)?;
        let boundary = operational_boundary(&view)?;
        let continuation = prefix.last().ok_or(DelegatedLifecycleError::InvalidSource(
            "위임 복구 재시작에 정확한 사용자 계속 진행이 없습니다",
        ))?;
        let kind = retry_judgment_kind(boundary.injection.attempt().stage())?;
        let rationale =
            recovery_restart_rationale(&boundary, continuation.source().record_id(), kind);
        validate_recovery_restart_source(
            prefix,
            &source,
            state,
            &boundary,
            continuation,
            kind,
            &rationale,
        )?;
        let expected_transition = state
            .apply_judgment(kind, rationale.clone(), NextDecision::RetryCurrent)
            .map_err(DelegationError::from)?;
        let appended = self.evidence.append_delegated_judgment(
            state,
            expected_previous_order,
            source,
            kind,
            rationale,
            NextDecision::RetryCurrent,
        )?;
        if appended.transition() != &expected_transition {
            return Err(DelegatedLifecycleError::JudgmentTransitionMismatch);
        }
        Ok(appended)
    }

    /// Dispositions one reservation after its fixed next-boundary timeout.
    /// # Errors
    /// Fails unless phase, timeout, authority, lineage, transition, and readback are exact.
    pub fn recover_dispatch_pre_timeout(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source_input: CanonicalSourceInput,
        recovery: DispatchPreTimeoutRecovery,
    ) -> DelegatedLifecycleResult<JudgmentAppend> {
        let records = self.evidence.read_cycle(&source_input.cycle_id)?;
        let position = records
            .iter()
            .position(|record| record.source().record_id() == source_input.record_id)
            .unwrap_or(records.len());
        let prefix = &records[..position];
        let validated = validate_records(prefix)?;
        if validated.final_state != state {
            return Err(DelegatedLifecycleError::PersistedStateMismatch);
        }
        if validated.last_order != expected_previous_order {
            return Err(DelegatedLifecycleError::LifecycleConflict(
                "예상 이전 순번이 전달 제한 시간 이전 기록과 다릅니다",
            ));
        }
        let view = validated.view(state)?;
        let boundary = operational_boundary(&view)?;
        let judgment =
            dispatch_timeout_judgment(prefix, &view, &boundary, &source_input, recovery)?;
        let source = CanonicalSourceEnvelope::new(source_input, judgment.encode())
            .map_err(DelegationError::from)?;
        validate_operational_judgment_source(prefix, &source, &judgment, &boundary)?;
        let expected_transition = state
            .apply_judgment(judgment.kind(), judgment.rationale(), judgment.next())
            .map_err(DelegationError::from)?;
        let appended = self.evidence.append_delegated_judgment(
            state,
            expected_previous_order,
            source,
            judgment.kind(),
            judgment.rationale(),
            judgment.next(),
        )?;
        if appended.transition() != &expected_transition {
            return Err(DelegatedLifecycleError::JudgmentTransitionMismatch);
        }
        Ok(appended)
    }

    /// Checks the exact durable phase and fixed timeout without writing evidence.
    ///
    /// Callers that must compose this recovery with another append-only store use this before
    /// committing the authority handoff. The full recovery still revalidates every source field
    /// and transition at commit time.
    ///
    /// # Errors
    /// Fails unless the supplied state, order, durable phase, and fixed deadline are exact.
    pub fn preflight_dispatch_pre_timeout(
        &self,
        cycle_id: &str,
        state: CycleState,
        expected_previous_order: u64,
        recovery_captured_at: &str,
        recovery: &DispatchPreTimeoutRecovery,
    ) -> DelegatedLifecycleResult<()> {
        let records = self.evidence.read_cycle(cycle_id)?;
        let validated = validate_records(&records)?;
        if validated.final_state != state {
            return Err(DelegatedLifecycleError::PersistedStateMismatch);
        }
        if validated.last_order != expected_previous_order {
            return Err(DelegatedLifecycleError::LifecycleConflict(
                "예상 이전 순번이 전달 제한 시간 사전 점검과 다릅니다",
            ));
        }
        let view = validated.view(state)?;
        let boundary = operational_boundary(&view)?;
        let prior_interruptions = matching_operational_interruption_count(&records, &boundary);
        validate_prospective_operational_interruption_count(
            boundary.injection.attempt().stage(),
            prior_interruptions,
        )?;
        dispatch_timeout_deadline(&records, &view, &boundary, recovery, recovery_captured_at)?;
        Ok(())
    }

    /// Identifies the exact historical Stage 4 cross-dispatch timeout misclassification.
    ///
    /// Both the blocked judgment head and the one-row new-formal-root handoff partial state are
    /// recognized. This method never appends or rewrites evidence.
    ///
    /// # Errors
    /// Returns an error unless the complete prefix proves the one known correction shape.
    pub fn preflight_stage4_timeout_correction(
        &self,
        cycle_id: &str,
    ) -> DelegatedLifecycleResult<Stage4TimeoutCorrectionPreflight> {
        let records = self.evidence.read_cycle(cycle_id)?;
        let context = stage4_timeout_correction_context(&records)?;
        Ok(context.preflight())
    }

    /// Appends the one dedicated correction after its exact new-formal-root handoff.
    ///
    /// State, order, action, and rationale are derived from the validated prefix. Replaying the
    /// exact same source returns the store's `AlreadyPresent` receipt without another write.
    ///
    /// # Errors
    /// Returns an error for any nonmatching historical row, partial handoff, raw payload, lineage,
    /// runtime authority, or replay.
    pub fn append_stage4_timeout_correction(
        &self,
        source: CanonicalSourceEnvelope,
    ) -> DelegatedLifecycleResult<JudgmentAppend> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let position = records
            .iter()
            .position(|record| record.source().record_id() == source.record_id())
            .unwrap_or(records.len());
        let prefix = &records[..position];
        let context = stage4_timeout_correction_context(prefix)?;
        validate_stage4_timeout_correction_source(prefix, &source, &context)?;
        let rationale = stage4_timeout_correction_rationale(&context)?;
        self.evidence
            .append_stage4_timeout_correction(
                context.state,
                context.expected_previous_order,
                source,
                rationale,
            )
            .map_err(DelegatedLifecycleError::from)
    }

    fn phase_for_mutation(
        state: CycleState,
        expected_previous_order: u64,
        source: &CanonicalSourceEnvelope,
        records: &[StoredCanonicalSource],
    ) -> DelegatedLifecycleResult<DurableDelegatedLifecycleView> {
        let validated = validate_records(records)?;
        let Some(position) =
            records.iter().position(|record| record.source().record_id() == source.record_id())
        else {
            if validated.final_state != state {
                return Err(DelegatedLifecycleError::PersistedStateMismatch);
            }
            if validated.last_order != expected_previous_order {
                return Err(DelegatedLifecycleError::StaleSnapshot);
            }
            return validated.view(state);
        };

        let prefix = validate_records(&records[..position])?;
        if prefix.final_state != state {
            return Err(DelegatedLifecycleError::PersistedStateMismatch);
        }
        prefix.view(state)
    }
}

#[derive(Clone)]
struct ValidatedDelegatedStream {
    final_state: CycleState,
    last_order: u64,
    reservations: Rc<Vec<DispatchReservation>>,
    replaced_injections: Vec<String>,
    pre_observations: Rc<Vec<ObservedDelegatedDispatch>>,
    runtime_starts: Rc<Vec<ObservedRuntimeStart>>,
    early_stops: Rc<Vec<ObservedEarlyStop>>,
    pending_dispatches: Rc<Vec<PendingDelegatedDispatch>>,
    bindings: Rc<Vec<RuntimeBoundDispatch>>,
    results: Rc<Vec<ResultReceivedUnjudged>>,
    followups: Rc<Vec<followup::PendingDelegatedFollowup>>,
}

impl ValidatedDelegatedStream {
    #[allow(clippy::too_many_lines)]
    fn view(&self, state: CycleState) -> DelegatedLifecycleResult<DurableDelegatedLifecycleView> {
        let current_attempt = DelegatedAttempt::from_active(state)?;
        if let Some(pending) = self.followups.iter().rev().find(|p| {
            p.bound().reservation().injection().attempt() == current_attempt && !p.complete()
        }) {
            return Ok(DurableDelegatedLifecycleView::FollowupPending(pending.clone()));
        }
        let reservations = self
            .reservations
            .iter()
            .filter(|reservation| {
                reservation.injection().attempt() == current_attempt
                    && !self
                        .replaced_injections
                        .iter()
                        .any(|id| id == reservation.injection_record_id())
            })
            .collect::<Vec<_>>();
        let [] = reservations.as_slice() else {
            let [reservation] = reservations.as_slice() else {
                return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
                    "현재 시도의 전달 예약이 모호합니다",
                ));
            };
            let pre_observations = self
                .pre_observations
                .iter()
                .filter(|observed| {
                    observed.reservation().injection_record_id()
                        == reservation.injection_record_id()
                })
                .collect::<Vec<_>>();
            let [] = pre_observations.as_slice() else {
                let [observed] = pre_observations.as_slice() else {
                    return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
                        "현재 시도의 선택된 Pre 경계가 모호합니다",
                    ));
                };
                let pending_dispatches = self
                    .pending_dispatches
                    .iter()
                    .filter(|pending| pending.pre_record_id() == observed.pre_record_id())
                    .collect::<Vec<_>>();
                let [] = pending_dispatches.as_slice() else {
                    let [pending] = pending_dispatches.as_slice() else {
                        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
                            "현재 시도의 연관된 Post 경계가 모호합니다",
                        ));
                    };
                    let bindings = self
                        .bindings
                        .iter()
                        .filter(|binding| {
                            binding.pending_dispatch().post_record_id() == pending.post_record_id()
                        })
                        .collect::<Vec<_>>();
                    let [] = bindings.as_slice() else {
                        let [bound] = bindings.as_slice() else {
                            return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
                                "현재 시도의 실행 연결이 모호합니다",
                            ));
                        };
                        let results = self
                            .results
                            .iter()
                            .filter(|result| {
                                result.bound().binding_record_id() == bound.binding_record_id()
                            })
                            .collect::<Vec<_>>();
                        return match results.as_slice() {
                            [] => Ok(DurableDelegatedLifecycleView::RuntimeBound((*bound).clone())),
                            [result] => Ok(DurableDelegatedLifecycleView::ResultReceivedUnjudged(
                                (*result).clone(),
                            )),
                            _ => Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
                                "현재 시도의 원본 반환이 모호합니다",
                            )),
                        };
                    };
                    return Ok(DurableDelegatedLifecycleView::DispatchPostObserved(
                        (*pending).clone(),
                    ));
                };
                let runtime_starts = self
                    .runtime_starts
                    .iter()
                    .filter(|started| {
                        started.observed_dispatch().pre_record_id() == observed.pre_record_id()
                    })
                    .collect::<Vec<_>>();
                let early_stops = self
                    .early_stops
                    .iter()
                    .filter(|stopped| {
                        stopped.observed_dispatch().pre_record_id() == observed.pre_record_id()
                    })
                    .collect::<Vec<_>>();
                return match (runtime_starts.as_slice(), early_stops.as_slice()) {
                    ([], []) => {
                        Ok(DurableDelegatedLifecycleView::DispatchPreObserved((*observed).clone()))
                    }
                    ([started], []) => {
                        Ok(DurableDelegatedLifecycleView::RuntimeStartedAwaitingPost(
                            (*started).clone(),
                        ))
                    }
                    ([], [stopped]) | ([_], [stopped]) => {
                        Ok(DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(
                            (*stopped).clone(),
                        ))
                    }
                    _ => Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
                        "현재 시도의 조기 실행 경계가 모호합니다",
                    )),
                };
            };
            let bindings = self
                .bindings
                .iter()
                .filter(|binding| {
                    binding.reservation().injection_record_id() == reservation.injection_record_id()
                })
                .collect::<Vec<_>>();
            if !bindings.is_empty() {
                return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
                    "저장된 선택 Pre/Post 상관관계 없이 실행 연결이 존재합니다",
                ));
            }
            return Ok(DurableDelegatedLifecycleView::DispatchReserved(
                DurableDispatchReservation::new((*reservation).clone()),
            ));
        };
        Ok(DurableDelegatedLifecycleView::AwaitingInjection(current_attempt))
    }
}

/// Proof of the completed delegated prefix, constructed only inside its ordered validator.
/// The current row has not been admitted and cannot manufacture this capability.
pub(crate) struct ValidatedDelegatedPrefix<'a> {
    records: &'a [StoredCanonicalSource],
    stream: ValidatedDelegatedStream,
}

impl<'a> ValidatedDelegatedPrefix<'a> {
    pub(crate) fn records(&self) -> &'a [StoredCanonicalSource] { self.records }

    pub(crate) fn executing_binding(&self, injection_id: &str) -> DelegatedLifecycleResult<&'a StoredCanonicalSource> {
        // Initial-review replacement selection has the same historical cutoff as the old full
        // projection. It is resolved only when this receipt actually requires a current actor.
        let stream = ValidatedDelegatedStream {
            replaced_injections: initial_review::replaced_injection_ids(self.records)?,
            ..self.stream.clone()
        };
        executing_binding_from_validated(self.records, &stream, injection_id)
    }
}

fn executing_binding_from_validated<'a>(
    records: &'a [StoredCanonicalSource],
    validated: &ValidatedDelegatedStream,
    injection_id: &str,
) -> DelegatedLifecycleResult<&'a StoredCanonicalSource> {
    let bound = match validated.view(validated.final_state)? {
        DurableDelegatedLifecycleView::RuntimeBound(bound) => bound,
        DurableDelegatedLifecycleView::FollowupPending(pending)
            if pending.pre().is_some() && !pending.post_failed() =>
        {
            pending.bound().clone()
        }
        _ => return Err(DelegatedLifecycleError::InvalidSource(
            "코드 근거에는 현재 실행 중인 담당이 필요합니다",
        )),
    };
    if bound.reservation().injection_record_id() != injection_id {
        return Err(DelegatedLifecycleError::InvalidSource(
            "코드 근거가 다른 지시를 선택했습니다",
        ));
    }
    records.iter().find(|row| row.source().record_id() == bound.binding_record_id())
        .ok_or(DelegatedLifecycleError::InvalidSource("코드 근거 binding이 없습니다"))
}

#[derive(Default)]
struct DelegatedValidationMemo {
    depth: usize,
    snapshot: (usize, usize),
    entries: Vec<((usize, usize), Rc<ValidatedDelegatedStream>)>,
    foundation_authorities: Vec<((usize, usize), bool)>,
    replay_states: Vec<((usize, usize), CycleState)>,
    recovery_authorities: Vec<((usize, usize), RecoveryAuthority)>,
    code_evidence_validations: Vec<(usize, usize)>,
    decoded_code_evidence: Vec<(usize, Rc<super::code_change_evidence::Evidence>)>,
    verification: Rc<std::cell::RefCell<super::selective_verification::validation_context::VerificationMemo>>,
    #[cfg(test)]
    evaluation_counts: (usize, usize),
    #[cfg(test)]
    delegated_row_evaluations: usize,
}

thread_local! {
    static DELEGATED_VALIDATION_MEMO: std::cell::RefCell<DelegatedValidationMemo> =
        std::cell::RefCell::new(DelegatedValidationMemo::default());
}

pub(crate) struct DelegatedValidationMemoFrame<'a> {
    key: (usize, usize),
    cacheable: bool,
    // Keep the root allocation immutably borrowed until its cached prefixes are discarded.
    _records: &'a [StoredCanonicalSource],
}

impl<'a> DelegatedValidationMemoFrame<'a> {
    pub(crate) fn verification_storage(&self) -> (
        (usize, usize),
        Rc<std::cell::RefCell<super::selective_verification::validation_context::VerificationMemo>>,
    ) {
        if !self.cacheable {
            return (self.key, Rc::default());
        }
        DELEGATED_VALIDATION_MEMO.with(|memo| {
            let memo = memo.borrow();
            (memo.snapshot, Rc::clone(&memo.verification))
        })
    }

    /// Reuse decoded bytes only while the owning immutable root snapshot is borrowed.
    /// A candidate/independent allocation and a failed decode are never retained.
    pub(super) fn decoded_code_evidence<E>(
        record: &StoredCanonicalSource,
        decode: impl FnOnce() -> Result<super::code_change_evidence::Evidence, E>,
    ) -> Result<Rc<super::code_change_evidence::Evidence>, E> {
        let key = DELEGATED_VALIDATION_MEMO.with(|memo| {
            let memo = memo.borrow();
            let address = record as *const StoredCanonicalSource as usize;
            let offset = address.checked_sub(memo.snapshot.0)?;
            let width = std::mem::size_of::<StoredCanonicalSource>();
            (memo.depth > 0 && offset % width == 0 && offset / width < memo.snapshot.1)
                .then_some(address)
        });
        if let Some(key) = key
            && let Some(decoded) = DELEGATED_VALIDATION_MEMO.with(|memo| {
                memo.borrow().decoded_code_evidence.iter()
                    .find(|(stored, _)| *stored == key).map(|(_, value)| Rc::clone(value))
            })
        {
            return Ok(decoded);
        }
        let decoded = Rc::new(decode()?);
        if let Some(key) = key {
            DELEGATED_VALIDATION_MEMO.with(|memo| {
                memo.borrow_mut().decoded_code_evidence.push((key, Rc::clone(&decoded)));
            });
        }
        Ok(decoded)
    }

    pub(crate) fn enter(records: &'a [StoredCanonicalSource]) -> Self {
        let key = (records.as_ptr() as usize, records.len());
        let cacheable = DELEGATED_VALIDATION_MEMO.with(|memo| {
            let mut memo = memo.borrow_mut();
            if memo.depth == 0 {
                *memo = DelegatedValidationMemo { snapshot: key, ..Default::default() };
            }
            memo.depth += 1;
            // A nested, independently allocated snapshot can be dropped before the root frame.
            // Never retain its address or reuse its results in this root's memo.
            key.0 == memo.snapshot.0 && key.1 <= memo.snapshot.1
        });
        Self { key, cacheable, _records: records }
    }

    pub(crate) fn code_evidence<E>(
        &self, record: &StoredCanonicalSource, validate: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), E> {
        // The next record must itself belong to the root frame's immutable allocation.
        // Stack candidates and independently allocated snapshots are never retained.
        let eligible = self.cacheable && DELEGATED_VALIDATION_MEMO.with(|memo| {
            let memo=memo.borrow();
            self.key.1 < memo.snapshot.1
                && self.key.0.checked_add(self.key.1 * std::mem::size_of::<StoredCanonicalSource>())
                    == Some(record as *const StoredCanonicalSource as usize)
        });
        if !eligible { return validate(); }
        if DELEGATED_VALIDATION_MEMO.with(|memo| memo.borrow().code_evidence_validations.contains(&self.key)) {
            return Ok(());
        }
        validate()?;
        DELEGATED_VALIDATION_MEMO.with(|memo| memo.borrow_mut().code_evidence_validations.push(self.key));
        Ok(())
    }

    fn cached(&self) -> Option<Rc<ValidatedDelegatedStream>> {
        if !self.cacheable {
            return None;
        }
        DELEGATED_VALIDATION_MEMO.with(|memo| {
            let memo = memo.borrow();
            memo.entries
                .iter()
                .find(|(candidate, _)| *candidate == self.key)
                .map(|(_, validated)| Rc::clone(validated))
        })
    }

    fn longest_cached_prefix(&self) -> Option<Rc<ValidatedDelegatedStream>> {
        if !self.cacheable {
            return None;
        }
        DELEGATED_VALIDATION_MEMO.with(|memo| {
            memo.borrow().entries.iter()
                .filter(|(key, _)| key.0 == self.key.0 && key.1 < self.key.1)
                .max_by_key(|(key, _)| key.1)
                .map(|(_, validated)| Rc::clone(validated))
        })
    }

    pub(crate) fn foundation_authority(&self, validate: impl FnOnce() -> bool) -> bool {
        if !self.cacheable {
            return validate();
        }
        let cached = DELEGATED_VALIDATION_MEMO.with(|memo| {
            memo.borrow()
                .foundation_authorities
                .iter()
                .find(|(key, _)| *key == self.key)
                .map(|(_, valid)| *valid)
        });
        if let Some(valid) = cached {
            return valid;
        }
        let valid = validate();
        DELEGATED_VALIDATION_MEMO.with(|memo| {
            memo.borrow_mut().foundation_authorities.push((self.key, valid));
        });
        valid
    }

    pub(crate) fn replay_state<E>(
        &self,
        validate: impl FnOnce() -> Result<CycleState, E>,
    ) -> Result<CycleState, E> {
        if !self.cacheable {
            return validate();
        }
        let cached = DELEGATED_VALIDATION_MEMO.with(|memo| {
            memo.borrow()
                .replay_states
                .iter()
                .find(|(key, _)| *key == self.key)
                .map(|(_, state)| *state)
        });
        if let Some(state) = cached {
            return Ok(state);
        }
        #[cfg(test)]
        DELEGATED_VALIDATION_MEMO.with(|memo| memo.borrow_mut().evaluation_counts.0 += 1);
        let state = validate()?;
        DELEGATED_VALIDATION_MEMO.with(|memo| {
            memo.borrow_mut().replay_states.push((self.key, state));
        });
        Ok(state)
    }

    pub(crate) fn recovery_authority<E>(
        &self,
        validate: impl FnOnce() -> Result<RecoveryAuthority, E>,
    ) -> Result<RecoveryAuthority, E> {
        if !self.cacheable {
            return validate();
        }
        let cached = DELEGATED_VALIDATION_MEMO.with(|memo| {
            memo.borrow()
                .recovery_authorities
                .iter()
                .find(|(key, _)| *key == self.key)
                .map(|(_, authority)| authority.clone())
        });
        if let Some(authority) = cached {
            return Ok(authority);
        }
        #[cfg(test)]
        DELEGATED_VALIDATION_MEMO.with(|memo| memo.borrow_mut().evaluation_counts.1 += 1);
        let authority = validate()?;
        DELEGATED_VALIDATION_MEMO.with(|memo| {
            memo.borrow_mut().recovery_authorities.push((self.key, authority.clone()));
        });
        Ok(authority)
    }

    #[cfg(test)]
    pub(crate) fn evaluation_counts(&self) -> (usize, usize) {
        DELEGATED_VALIDATION_MEMO.with(|memo| memo.borrow().evaluation_counts)
    }

    #[cfg(test)]
    pub(crate) fn delegated_row_evaluations(&self) -> usize {
        DELEGATED_VALIDATION_MEMO.with(|memo| memo.borrow().delegated_row_evaluations)
    }

    fn store(&self, validated: &Rc<ValidatedDelegatedStream>) {
        if !self.cacheable {
            return;
        }
        DELEGATED_VALIDATION_MEMO.with(|memo| {
            let mut memo = memo.borrow_mut();
            if !memo.entries.iter().any(|(candidate, _)| *candidate == self.key) {
                memo.entries.push((self.key, Rc::clone(validated)));
            }
        });
    }
}

impl Drop for DelegatedValidationMemoFrame<'_> {
    fn drop(&mut self) {
        DELEGATED_VALIDATION_MEMO.with(|memo| {
            let mut memo = memo.borrow_mut();
            debug_assert!(memo.depth > 0);
            memo.depth = memo.depth.saturating_sub(1);
            if memo.depth == 0 {
                *memo = DelegatedValidationMemo::default();
            }
        });
    }
}

fn validate_records(
    records: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<Rc<ValidatedDelegatedStream>> {
    // Authority validation may re-enter delegated projection for an earlier handoff prefix.
    // Memoizing successful prefixes for only this top-level immutable snapshot preserves the
    // exact validation result while preventing the same prefix tree from being replayed again.
    let memo_frame = DelegatedValidationMemoFrame::enter(records);
    if let Some(validated) = memo_frame.cached() {
        return Ok(validated);
    }
    let validated = Rc::new(validate_records_uncached(records, memo_frame.longest_cached_prefix())?);
    memo_frame.store(&validated);
    Ok(validated)
}

#[allow(clippy::too_many_lines)]
fn validate_records_uncached(
    records: &[StoredCanonicalSource],
    previous: Option<Rc<ValidatedDelegatedStream>>,
) -> DelegatedLifecycleResult<ValidatedDelegatedStream> {
    // Only an exact prefix of this borrowed allocation can reach this branch.
    // Share unchanged collections; copy only the collection receiving a new observation.
    // Followup changes cannot mutate an older prefix's projection.
    let ValidatedDelegatedStream {
        final_state: mut state, mut last_order, mut reservations, mut pre_observations,
        mut runtime_starts, mut early_stops, mut pending_dispatches, mut bindings,
        mut results, mut followups, ..
    } = previous.map_or_else(|| ValidatedDelegatedStream {
        final_state: CycleState::start(), last_order: 0, reservations: Rc::default(),
        replaced_injections: Vec::new(), pre_observations: Rc::default(),
        runtime_starts: Rc::default(), early_stops: Rc::default(), pending_dispatches: Rc::default(),
        bindings: Rc::default(), results: Rc::default(), followups: Rc::default(),
    }, |previous| (*previous).clone());
    let first_unvalidated = usize::try_from(last_order)
        .map_err(|_| DelegatedLifecycleError::PersistedLifecycleInvalid("prefix 순서 값이 범위를 초과했습니다"))?;

    for (position, record) in records.iter().enumerate().skip(first_unvalidated) {
        #[cfg(test)]
        DELEGATED_VALIDATION_MEMO.with(|memo| memo.borrow_mut().delegated_row_evaluations += 1);
        if super::code_change_evidence::is_record(record) {
            super::code_change_evidence::validate_record(record, &records[..position])
                .map_err(|_| DelegatedLifecycleError::PersistedLifecycleInvalid("유효하지 않은 프로그램 생성 코드 근거입니다"))?;
        }
        if super::selective_verification::managed::input_review::is_record(record) {
            super::selective_verification::managed::input_review::validate_record(record, &records[..position])
                .map_err(|_| DelegatedLifecycleError::PersistedLifecycleInvalid("검증 입력 검토가 올바르지 않습니다"))?;
        }
        if super::selective_verification::managed::execution::is_record(record) {
            let prefix = ValidatedDelegatedPrefix {
                records: &records[..position],
                stream: ValidatedDelegatedStream {
                    final_state: state, last_order, replaced_injections: Vec::new(),
                    reservations: Rc::clone(&reservations), pre_observations: Rc::clone(&pre_observations),
                    runtime_starts: Rc::clone(&runtime_starts), early_stops: Rc::clone(&early_stops),
                    pending_dispatches: Rc::clone(&pending_dispatches), bindings: Rc::clone(&bindings),
                    results: Rc::clone(&results), followups: Rc::clone(&followups),
                },
            };
            super::selective_verification::managed::execution::validate_record_from_prefix(record, &prefix)
                .map_err(|_| DelegatedLifecycleError::PersistedLifecycleInvalid("잘못된 관리형 검증 실행입니다"))?;
        }
        if super::runtime_recovery_service::decode(record)
            .map_err(|error| DelegatedLifecycleError::PersistedLifecycleInvalid(error.0))?
            .is_some()
        {
            super::runtime_recovery_service::validate_record(record, &records[..position])
                .map_err(|error| DelegatedLifecycleError::PersistedLifecycleInvalid(error.0))?;
        }
        if initial_review::decode(record)?.is_some() {
            initial_review::validate_record(record, &records[..position])?;
        }
        if matches!(record.action(), Some(PersistedCycleAction::Control(action))
            if action.kind() == PersistedControlKind::DelegationRecovery)
        {
            super::delegation_recovery_service::validate_recovery_record(
                record,
                &records[..position],
            )
            .map_err(|error| DelegatedLifecycleError::PersistedLifecycleInvalid(error.0))?;
        }
        let expected_order = last_order
            .checked_add(1)
            .ok_or(DelegatedLifecycleError::PersistedLifecycleInvalid("싸이클 순번이 범위를 초과했습니다"))?;
        if record.order().get() != expected_order
            || record.before_state() != CycleStateFingerprint::of(state)
        {
            return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
                "cycle order or before-state fingerprint is invalid",
            ));
        }

        match record.source().kind() {
            CanonicalSourceKind::InjectionBundle => {
                collect_injection(record, state, &records[..position], Rc::make_mut(&mut reservations))?;
            }
            CanonicalSourceKind::RuntimeIdentityBinding => {
                collect_binding(record, &pending_dispatches, &early_stops, Rc::make_mut(&mut bindings))?;
                if let Some(bound) = bindings.last() {
                    super::runtime_recovery_service::validate_binding(bound, &records[..position])
                        .map_err(|error| {
                            DelegatedLifecycleError::PersistedLifecycleInvalid(error.0)
                        })?;
                }
            }
            CanonicalSourceKind::AgentReturn => {
                collect_return(record, &bindings, Rc::make_mut(&mut results))?;
            }
            _ => {}
        }
        if let Some(PersistedCycleAction::DelegatedDispatch(action)) = record.action() {
            match action.boundary().phase() {
                DelegatedDispatchPhase::PreToolUse => {
                    collect_pre_observation(
                        record,
                        &records[..position],
                        &reservations,
                        Rc::make_mut(&mut pre_observations),
                    )?;
                }
                DelegatedDispatchPhase::PostToolUse => {
                    collect_post_observation(
                        record,
                        &pre_observations,
                        &runtime_starts,
                        &early_stops,
                        Rc::make_mut(&mut pending_dispatches),
                        Rc::make_mut(&mut bindings),
                    )?;
                }
            }
        }
        if matches!(record.action(), Some(PersistedCycleAction::DelegatedRuntimeStart(_))) {
            collect_runtime_start(
                record,
                &pre_observations,
                &pending_dispatches,
                Rc::make_mut(&mut runtime_starts),
            )?;
        }
        if matches!(record.action(), Some(PersistedCycleAction::DelegatedEarlyStop(_))) {
            collect_early_stop(
                record,
                &pre_observations,
                &pending_dispatches,
                &runtime_starts,
                Rc::make_mut(&mut early_stops),
            )?;
        }

        if DelegatedAttempt::from_active(state).is_ok()
            && matches!(record.action(), Some(PersistedCycleAction::Judgment(_)))
        {
            if followups.iter().any(|p| {
                !p.complete() && p.bound().reservation().injection().attempt().matches_state(state)
            }) && !matches!(record.action(), Some(PersistedCycleAction::Judgment(action))
                    if matches!(action.kind(), JudgmentKind::InterruptReceived | JudgmentKind::UserTerminated | JudgmentKind::FailureTerminated))
                && !OperationalInterruptionJudgment::has_codec_magic(record.source().payload())
                && !super::runtime_recovery_service::is_retry(record)
            {
                return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
                    "a pending followup cannot be judged using its predecessor return",
                ));
            }
            if matches!(
                record.action(),
                Some(PersistedCycleAction::Judgment(action))
                    if action.kind() == JudgmentKind::InterruptReceived
            ) {
                validate_persisted_interruption_judgment(record, &records[..position], &results)?;
            } else if matches!(
                record.action(),
                Some(PersistedCycleAction::Judgment(action))
                    if action.kind().is_termination()
            ) {
                // The dedicated canonical close gate validates the typed XUT1/XFT1 payload and complete
                // reviewed prefix. It is a structural terminal barrier, not a delegated result.
            } else if super::runtime_recovery_service::is_retry(record) {
                super::runtime_recovery_service::validate_retry(record, &records[..position])
                    .map_err(|error| DelegatedLifecycleError::PersistedLifecycleInvalid(error.0))?;
            } else if super::delegation_recovery_service::is_recovery_retry(record) {
                super::delegation_recovery_service::validate_recovery_record(
                    record,
                    &records[..position],
                )
                .map_err(|error| DelegatedLifecycleError::PersistedLifecycleInvalid(error.0))?;
            } else if OperationalInterruptionJudgment::has_codec_magic(record.source().payload()) {
                validate_persisted_operational_interruption_judgment(
                    &records[..position],
                    record,
                    state,
                    &reservations,
                    &pre_observations,
                    &runtime_starts,
                    &early_stops,
                    &pending_dispatches,
                    &bindings,
                    &results,
                    &followups,
                )?;
            } else if is_formal_supersession_judgment(record, &records[..position]) {
                validate_persisted_formal_supersession_judgment(
                    record,
                    &records[..position],
                    state,
                )?;
            } else {
                validate_persisted_delegated_judgment(
                    record,
                    &records[..position],
                    state,
                    &reservations,
                    &results,
                )?;
            }
        }
        followup::collect(record, state, &records[..position], &mut results, &mut followups)?;
        let next_state = record.validate_replay(state).map_err(|_| {
            DelegatedLifecycleError::PersistedLifecycleInvalid(
                "stored cycle record cannot replay from its validated before state",
            )
        })?;
        if record.after_state() != CycleStateFingerprint::of(next_state) {
            return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
                "after-state fingerprint does not match replayed state",
            ));
        }
        state = next_state;
        last_order = expected_order;
    }

    Ok(ValidatedDelegatedStream {
        final_state: state,
        last_order,
        reservations,
        replaced_injections: initial_review::replaced_injection_ids(records)?,
        pre_observations,
        runtime_starts,
        early_stops,
        pending_dispatches,
        bindings,
        results,
        followups,
    })
}

struct Stage4TimeoutCorrectionContext {
    state: CycleState,
    expected_previous_order: u64,
    blocked_judgment_record_id: String,
    handoff_record_id: Option<String>,
    dispatch_id: String,
    injection_record_id: String,
    phase_only_prior_count: usize,
}

const STAGE4_TIMEOUT_CORRECTION_BLOCKED_ORDER: u64 = 19;
const STAGE4_TIMEOUT_CORRECTION_HANDOFF_ORDER: u64 = 20;

impl Stage4TimeoutCorrectionContext {
    fn preflight(&self) -> Stage4TimeoutCorrectionPreflight {
        Stage4TimeoutCorrectionPreflight {
            blocked_judgment_record_id: self.blocked_judgment_record_id.clone(),
            handoff_record_id: self.handoff_record_id.clone(),
            expected_previous_order: self.expected_previous_order,
        }
    }
}

/// Returns whether an exact blocked Stage 4 prefix may receive its one authority handoff.
///
/// This crate-private pure predicate is used by the control boundary while validating that
/// handoff. A prefix that already contains the handoff deliberately returns false.
pub(crate) fn stage4_timeout_correction_handoff_is_eligible(
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> bool {
    stage4_timeout_correction_context(records)
        .is_ok_and(|context| context.state == state && context.handoff_record_id.is_none())
}

#[allow(clippy::too_many_lines)]
fn stage4_timeout_correction_context(
    records: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<Stage4TimeoutCorrectionContext> {
    let handoff_position = match records.len() {
        19 => None,
        20 if records.last().is_some_and(|record| {
            record.order().get() == STAGE4_TIMEOUT_CORRECTION_HANDOFF_ORDER
        }) =>
        {
            Some(19)
        }
        _ => {
            return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
                "Stage 4 timeout correction requires the exact historical order 19 block and optional order 20 recovery handoff",
            ));
        }
    };
    let validated = validate_records(records)?;
    let CycleStateView::Blocked(blocked_attempt) = validated.final_state.view() else {
        return Err(DelegatedLifecycleError::LifecycleConflict(
            "Stage 4 timeout correction requires the exact blocked state",
        ));
    };
    if blocked_attempt.stage() != CanonicalStage::ImplementationPlanning {
        return Err(DelegatedLifecycleError::LifecycleConflict(
            "Stage 4 timeout correction requires blocked implementation planning",
        ));
    }

    let target_position = 18;
    let target = &records[target_position];
    if target.order().get() != STAGE4_TIMEOUT_CORRECTION_BLOCKED_ORDER {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "Stage 4 timeout correction target is not canonical order 19",
        ));
    }
    let Some(PersistedCycleAction::Judgment(action)) = target.action() else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "Stage 4 timeout correction target has no judgment action",
        ));
    };
    let judgment = OperationalInterruptionJudgment::decode(target.source().payload())?;
    let checkpoint = judgment.checkpoint();
    if checkpoint.stage() != CanonicalStage::ImplementationPlanning
        || checkpoint.recovery_phase() != DelegatedStageRuntimeRecoveryPhase::DispatchPostObserved
        || checkpoint.interruption_class() != RuntimeInterruptionClass::DeadlineExceeded
        || checkpoint.retry_count() != 2
        || judgment.kind() != JudgmentKind::Rejected
        || judgment.next() != NextDecision::RemainBlocked
        || action.kind() != JudgmentKind::Rejected
        || action.next() != NextDecision::RemainBlocked
        || action.rationale() != judgment.rationale()
    {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "Stage 4 timeout correction target is not the exact legacy blocked timeout",
        ));
    }

    let before_target = validate_records(&records[..target_position])?;
    let CycleStateView::Active(target_attempt) = before_target.final_state.view() else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "Stage 4 timeout correction target did not block an active attempt",
        ));
    };
    if target_attempt.stage() != CanonicalStage::ImplementationPlanning
        || target_attempt != blocked_attempt
    {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "Stage 4 timeout correction target attempt differs from the blocked attempt",
        ));
    }
    let [injection_id, post_id] = target.source().related_source_record_ids() else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "Stage 4 timeout correction target has no exact injection/Post lineage",
        ));
    };
    let reservation = before_target
        .reservations
        .iter()
        .find(|reservation| {
            reservation.injection_record_id() == injection_id
                && reservation.injection().dispatch_id() == checkpoint.dispatch_id()
                && reservation.injection().attempt().stage() == checkpoint.stage()
        })
        .ok_or(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "Stage 4 timeout correction injection/dispatch lineage is missing",
        ))?;
    if checkpoint.injection_record_id() != reservation.injection_record_id()
        || !before_target.pending_dispatches.iter().any(|pending| {
            pending.reservation().injection_record_id() == injection_id
                && pending.post_record_id() == post_id
        })
        || !matches!(
            before_target.view(before_target.final_state)?,
            DurableDelegatedLifecycleView::DispatchPostObserved(ref pending)
                if pending.reservation().injection_record_id() == injection_id
                    && pending.post_record_id() == post_id
        )
    {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "Stage 4 timeout correction does not target the exact current Post",
        ));
    }
    let mut exact_key_prior_count = 0_usize;
    let mut phase_only_prior_count = 0_usize;
    for prior in &records[..target_position] {
        if !matches!(prior.action(), Some(PersistedCycleAction::Judgment(_))) {
            continue;
        }
        let Ok(prior) = OperationalInterruptionJudgment::decode(prior.source().payload()) else {
            continue;
        };
        let prior = prior.checkpoint();
        if prior.recovery_phase() == checkpoint.recovery_phase() {
            phase_only_prior_count += 1;
            if prior.stage() == checkpoint.stage()
                && prior.dispatch_id() == checkpoint.dispatch_id()
                && prior.injection_record_id() == checkpoint.injection_record_id()
            {
                exact_key_prior_count += 1;
            }
        }
    }
    let legacy_retry_count =
        u32::try_from(phase_only_prior_count).ok().and_then(|count| count.checked_add(1));
    if exact_key_prior_count != 0
        || phase_only_prior_count == 0
        || legacy_retry_count != Some(checkpoint.retry_count())
    {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "Stage 4 timeout correction lacks the cross-dispatch count mismatch proof",
        ));
    }

    let handoff_record_id = if let Some(position) = handoff_position {
        let handoff = &records[position];
        validate_stage4_timeout_correction_handoff(
            records,
            position,
            target.source().cycle_id(),
            target.source().record_id(),
        )?;
        Some(handoff.source().record_id().to_owned())
    } else {
        None
    };

    Ok(Stage4TimeoutCorrectionContext {
        state: validated.final_state,
        expected_previous_order: validated.last_order,
        blocked_judgment_record_id: target.source().record_id().to_owned(),
        handoff_record_id,
        dispatch_id: checkpoint.dispatch_id().to_owned(),
        injection_record_id: checkpoint.injection_record_id().to_owned(),
        phase_only_prior_count,
    })
}

fn validate_stage4_timeout_correction_handoff(
    records: &[StoredCanonicalSource],
    position: usize,
    cycle_id: &str,
    blocked_judgment_record_id: &str,
) -> DelegatedLifecycleResult<()> {
    let handoff =
        records.get(position).ok_or(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "Stage 4 timeout correction handoff is missing",
        ))?;
    let prefix =
        records.get(..position).ok_or(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "Stage 4 timeout correction handoff has no direct prefix",
        ))?;
    let previous_authority = latest_recovery_authority(prefix)?;
    let authority = match handoff.action() {
        None => previous_authority.clone(),
        Some(PersistedCycleAction::Control(action))
            if action.kind() == PersistedControlKind::CycleAuthority =>
        {
            RecoveryAuthority::decode(action.projection_payload()).map_err(|_| {
                DelegatedLifecycleError::PersistedLifecycleInvalid(
                    "Stage 4 timeout correction handoff authority is malformed",
                )
            })?
        }
        _ => {
            return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
                "Stage 4 timeout correction handoff has no exact authority disposition",
            ));
        }
    };
    let runtime = handoff.source().runtime();
    let user_logical_agent_id = prefix
        .iter()
        .find(|record| is_exact_user_request(record))
        .and_then(|record| record.source().runtime().logical_agent_id().value())
        .ok_or(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "Stage 4 timeout correction has no exact cycle user identity",
        ))?;
    let same_session_actionless = handoff.action().is_none()
        && authority == previous_authority
        && runtime.runtime_session_ref().value() == Some(previous_authority.runtime_session_id());
    let cross_session_actionful = matches!(
        handoff.action(),
        Some(PersistedCycleAction::Control(action))
            if action.kind() == PersistedControlKind::CycleAuthority
    ) && authority.runtime_session_id()
        != previous_authority.runtime_session_id();
    if !formal_owner_handoff_record_is_exact(records, position)
        || !(same_session_actionless || cross_session_actionful)
        || handoff.source().cycle_id() != cycle_id
        || handoff.source().stage() != CanonicalStage::ImplementationPlanning
        || handoff.source().role() != CanonicalRole::User
        || handoff.source().kind() != CanonicalSourceKind::UserBoundary
        || handoff.source().payload().is_empty()
        || handoff.source().related_source_record_ids() != [blocked_judgment_record_id.to_owned()]
        || runtime.runtime_session_ref().value() != Some(authority.runtime_session_id())
        || runtime.runtime_turn_ref().value().is_none()
        || runtime.logical_agent_id().value() != Some(user_logical_agent_id)
        || runtime.runtime_agent_id() != &ProvenanceRef::NotApplicable
        || runtime.parent_logical_agent_id() != &ProvenanceRef::NotApplicable
        || authority.repository_root() != previous_authority.repository_root()
        || authority.root_logical_agent_id() != previous_authority.root_logical_agent_id()
    {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "Stage 4 timeout correction requires one exact same-authority or cross-session recovery handoff",
        ));
    }
    Ok(())
}

fn validate_stage4_timeout_correction_source(
    prefix: &[StoredCanonicalSource],
    source: &CanonicalSourceEnvelope,
    context: &Stage4TimeoutCorrectionContext,
) -> DelegatedLifecycleResult<()> {
    let handoff_id =
        context.handoff_record_id.as_deref().ok_or(DelegatedLifecycleError::LifecycleConflict(
            "Stage 4 timeout correction requires its new-formal-root handoff first",
        ))?;
    let handoff = prefix.last().filter(|record| record.source().record_id() == handoff_id).ok_or(
        DelegatedLifecycleError::PersistedLifecycleInvalid(
            "Stage 4 timeout correction handoff is not immediately before the correction",
        ),
    )?;
    let authority = latest_recovery_authority(prefix)?;
    let handoff_runtime = handoff.source().runtime();
    let runtime = source.runtime();
    if source.cycle_id() != handoff.source().cycle_id()
        || source.stage() != CanonicalStage::ImplementationPlanning
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::OrchestraJudgment
        || source.payload() != handoff.source().payload()
        || source.captured_at() != handoff.source().captured_at()
        || source.related_source_record_ids()
            != [context.blocked_judgment_record_id.clone(), handoff_id.to_owned()]
        || runtime.runtime_session_ref() != handoff_runtime.runtime_session_ref()
        || runtime.runtime_turn_ref() != handoff_runtime.runtime_turn_ref()
        || runtime.runtime_session_ref().value() != Some(authority.runtime_session_id())
        || runtime.logical_agent_id().value() != Some(authority.root_logical_agent_id())
        || runtime.runtime_agent_id() != &ProvenanceRef::Unavailable
        || runtime.parent_logical_agent_id() != &ProvenanceRef::NotApplicable
    {
        return Err(DelegatedLifecycleError::InvalidSource(
            "Stage 4 timeout correction source differs from its exact handoff raw, lineage, or runtime authority",
        ));
    }
    Ok(())
}

fn stage4_timeout_correction_rationale(
    context: &Stage4TimeoutCorrectionContext,
) -> DelegatedLifecycleResult<String> {
    let handoff_id =
        context.handoff_record_id.as_deref().ok_or(DelegatedLifecycleError::LifecycleConflict(
            "Stage 4 timeout correction rationale requires a durable handoff",
        ))?;
    Ok(format!(
        "corrected historical Stage 4 timeout count: dispatch_id={}; injection_record_id={}; \
         phase=dispatch_post_observed; prior_exact_key_count=0; prior_phase_only_count={}; \
         blocked_judgment_record_id={}; handoff_record_id={}; decision=RetryPlanning/RetryCurrent",
        context.dispatch_id,
        context.injection_record_id,
        context.phase_only_prior_count,
        context.blocked_judgment_record_id,
        handoff_id,
    ))
}

fn validate_persisted_interruption_judgment(
    judgment: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
    results: &[ResultReceivedUnjudged],
) -> DelegatedLifecycleResult<()> {
    let interruption = prior.last().ok_or(DelegatedLifecycleError::PersistedLifecycleInvalid(
        "interruption judgment has no immediately preceding raw boundary",
    ))?;
    if !matches!(
        interruption.action(),
        Some(PersistedCycleAction::Control(action))
            if action.kind() == PersistedControlKind::Interruption
    ) {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "interruption judgment does not consume its exact raw boundary",
        ));
    }
    let mut unjudged = results.iter().filter(|result| {
        !prior.iter().any(|record| judgment_disposes_return(record, result.return_record_id()))
    });
    let result = unjudged.next();
    if unjudged.next().is_some() {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "interruption judgment has ambiguous unjudged returns",
        ));
    }
    let mut expected = vec![interruption.source().record_id().to_owned()];
    if let Some(result) = result {
        expected.push(result.return_record_id().to_owned());
    }
    if judgment.source().related_source_record_ids() != expected {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "interruption judgment does not disposition the exact pending return",
        ));
    }
    Ok(())
}

fn is_formal_supersession_judgment(
    judgment: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> bool {
    let Some(continuation) = prior.last() else { return false };
    active_formal_owner_record_is_exact(prior, prior.len() - 1)
        && judgment.source().payload() == continuation.source().payload()
        && judgment
            .source()
            .related_source_record_ids()
            .last()
            .is_some_and(|record_id| record_id == continuation.source().record_id())
}

/// Returns the exact incomplete injection selected by a validated new-formal-root retry.
///
/// # Errors
/// Rejects malformed supersession judgments and incomplete delegated lineage.
pub fn incomplete_injection_for_formal_retry(
    records: &[StoredCanonicalSource],
    judgment: &StoredCanonicalSource,
) -> DelegatedLifecycleResult<Option<CompleteDelegatedInjection>> {
    let Some(position) =
        records.iter().position(|row| row.source().record_id() == judgment.source().record_id())
    else {
        return Ok(None);
    };
    let prior = &records[..position];
    if !is_formal_supersession_judgment(judgment, prior) {
        return Ok(None);
    }
    let state = prior
        .iter()
        .try_fold(CycleState::start(), |state, row| row.validate_replay(state))
        .map_err(|_| {
            DelegatedLifecycleError::PersistedLifecycleInvalid("formal retry prefix cannot replay")
        })?;
    validate_persisted_formal_supersession_judgment(judgment, prior, state)?;
    let view = validate_records(prior)?.view(state)?;
    Ok(Some(operational_boundary(&view)?.injection.clone()))
}

fn validate_persisted_formal_supersession_judgment(
    judgment: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
    state: CycleState,
) -> DelegatedLifecycleResult<()> {
    let Some(PersistedCycleAction::Judgment(action)) = judgment.action() else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "formal supersession source has no exact judgment action",
        ));
    };
    let attempt = DelegatedAttempt::from_active(state)?;
    let view = validate_records(prior)?.view(state)?;
    let boundary = operational_boundary(&view).map_err(|_| {
        DelegatedLifecycleError::PersistedLifecycleInvalid(
            "delegated recovery restart has no exact incomplete runtime phase",
        )
    })?;
    if boundary.injection.attempt() != attempt {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "delegated recovery restart attempt differs from its exact runtime phase",
        ));
    }
    let continuation = prior.last().ok_or(DelegatedLifecycleError::PersistedLifecycleInvalid(
        "위임 복구 재시작에 정확한 사용자 계속 진행이 없습니다",
    ))?;
    let kind = retry_judgment_kind(attempt.stage())?;
    let rationale = recovery_restart_rationale(&boundary, continuation.source().record_id(), kind);
    if action.kind() != kind
        || action.next() != NextDecision::RetryCurrent
        || action.rationale() != rationale
    {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "formal supersession action differs from its deterministic retry",
        ));
    }
    validate_recovery_restart_source(
        prior,
        judgment.source(),
        state,
        &boundary,
        continuation,
        kind,
        &rationale,
    )
    .map_err(|_| {
        DelegatedLifecycleError::PersistedLifecycleInvalid(
            "delegated recovery restart does not consume the exact runtime phase and owner boundary",
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn validate_persisted_operational_interruption_judgment(
    prefix: &[StoredCanonicalSource],
    record: &StoredCanonicalSource,
    state: CycleState,
    reservations: &[DispatchReservation],
    pre_observations: &[ObservedDelegatedDispatch],
    runtime_starts: &[ObservedRuntimeStart],
    early_stops: &[ObservedEarlyStop],
    pending_dispatches: &[PendingDelegatedDispatch],
    bindings: &[RuntimeBoundDispatch],
    results: &[ResultReceivedUnjudged],
    followups: &[followup::PendingDelegatedFollowup],
) -> DelegatedLifecycleResult<()> {
    let Some(PersistedCycleAction::Judgment(action)) = record.action() else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "operational interruption source has no exact judgment action",
        ));
    };
    let judgment = OperationalInterruptionJudgment::decode(record.source().payload())?;
    if action.kind() != judgment.kind()
        || action.next() != judgment.next()
        || action.rationale() != judgment.rationale()
    {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "operational interruption payload and judgment action differ",
        ));
    }
    let current = ValidatedDelegatedStream {
        final_state: state,
        last_order: 0,
        reservations: reservations.to_vec().into(),
        replaced_injections: initial_review::replaced_injection_ids(prefix)?,
        pre_observations: pre_observations.to_vec().into(),
        runtime_starts: runtime_starts.to_vec().into(),
        early_stops: early_stops.to_vec().into(),
        pending_dispatches: pending_dispatches.to_vec().into(),
        bindings: bindings.to_vec().into(),
        results: results.to_vec().into(),
        followups: followups.to_vec().into(),
    };
    let view = current.view(state)?;
    let boundary = operational_boundary(&view)?;
    validate_operational_judgment_source(prefix, record.source(), &judgment, &boundary).map_err(
        |_| {
            DelegatedLifecycleError::PersistedLifecycleInvalid(
                "operational interruption does not match the exact current reservation and boundary",
            )
        },
    )?;
    validate_persisted_operational_retry_count(prefix, record, &judgment, &boundary)
}

fn validate_persisted_operational_retry_count(
    prefix: &[StoredCanonicalSource],
    record: &StoredCanonicalSource,
    judgment: &OperationalInterruptionJudgment,
    boundary: &OperationalBoundary<'_>,
) -> DelegatedLifecycleResult<()> {
    let prior_interruptions = matching_operational_interruption_count(prefix, boundary);
    let expected_retry_count =
        u32::try_from(prior_interruptions).ok().and_then(|count| count.checked_add(1));
    let checkpoint = judgment.checkpoint();
    let exact_stage4_cross_dispatch_legacy = record.order().get()
        == STAGE4_TIMEOUT_CORRECTION_BLOCKED_ORDER
        && checkpoint.stage() == CanonicalStage::ImplementationPlanning
        && checkpoint.recovery_phase() == DelegatedStageRuntimeRecoveryPhase::DispatchPostObserved
        && checkpoint.retry_count() == 2
        && prior_interruptions == 0
        && prefix
            .iter()
            .filter(|prior| {
                matches!(prior.action(), Some(PersistedCycleAction::Judgment(_)))
                    && OperationalInterruptionJudgment::decode(prior.source().payload()).is_ok_and(
                        |prior| {
                            prior.checkpoint().recovery_phase()
                                == DelegatedStageRuntimeRecoveryPhase::DispatchPostObserved
                        },
                    )
            })
            .count()
            == 1;
    if expected_retry_count != Some(checkpoint.retry_count()) && !exact_stage4_cross_dispatch_legacy
    {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "operational interruption retry count differs from its exact prior boundary prefix",
        ));
    }
    Ok(())
}

pub(crate) fn has_exact_unjudged_return(
    records: &[StoredCanonicalSource],
    final_state: CycleState,
) -> DelegatedLifecycleResult<bool> {
    let validated = validate_records(records)?;
    if validated.final_state != final_state {
        return Err(DelegatedLifecycleError::PersistedStateMismatch);
    }
    Ok(has_unjudged_return(&validated, records))
}

fn judgment_disposes_return(record: &StoredCanonicalSource, return_id: &str) -> bool {
    if followup::reviews_result(record, return_id) {
        return true;
    }
    let Some(PersistedCycleAction::Judgment(action)) = record.action() else {
        return false;
    };
    match record.source().related_source_record_ids() {
        related if action.kind().is_termination() => {
            related.iter().any(|related| related == return_id)
        }
        [related] => related == return_id,
        [_, related] if action.kind() == JudgmentKind::InterruptReceived => related == return_id,
        _ => false,
    }
}

/// Recovery facts derived from one delegated-stream validation pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DelegatedRecoveryStatus {
    pub(crate) unjudged_return: bool,
    pub(crate) active_subagent_wait: bool,
}

pub(crate) fn delegated_recovery_status(
    records: &[StoredCanonicalSource],
    final_state: CycleState,
) -> DelegatedLifecycleResult<DelegatedRecoveryStatus> {
    let validated = validate_records(records)?;
    if validated.final_state != final_state {
        return Err(DelegatedLifecycleError::PersistedStateMismatch);
    }
    Ok(DelegatedRecoveryStatus {
        unjudged_return: has_unjudged_return(&validated, records),
        active_subagent_wait: has_active_subagent_wait(&validated, final_state)?,
    })
}

fn has_unjudged_return(
    validated: &ValidatedDelegatedStream,
    records: &[StoredCanonicalSource],
) -> bool {
    validated.results.iter().any(|result| {
        !records.iter().any(|record| judgment_disposes_return(record, result.return_record_id()))
    })
}

fn has_active_subagent_wait(
    validated: &ValidatedDelegatedStream,
    final_state: CycleState,
) -> DelegatedLifecycleResult<bool> {
    if DelegatedAttempt::from_active(final_state).is_err() {
        return Ok(false);
    }
    // A durable Start/binding proves historical child identity, not current process liveness.
    // Revalidate the current lifecycle phase, but never authorize a live wait without an outer
    // provider/process observation that this application service does not currently possess.
    let _ = validated.view(final_state)?;
    Ok(false)
}

/// Revalidates the complete delegated Stage 9 reporter chain retained by close operations.
///
/// This deliberately reuses the same injection authority, runtime binding, exact return, and
/// judgment projection used by the dispatch lifecycle instead of reconstructing a weaker close-only
/// approximation.
pub(crate) fn validate_accepted_stage9_reporter(
    records: &[StoredCanonicalSource],
    final_state: CycleState,
    injection_record_id: &str,
    return_record_id: &str,
    judgment_record_id: &str,
) -> DelegatedLifecycleResult<(AcceptedStage9ReporterProof, Stage8CheckMatrixOutcome)> {
    let validated = validate_records(records)?;
    let CycleStateView::ReportCloseOperations(attempt) = final_state.view() else {
        return Err(DelegatedLifecycleError::PersistedStateMismatch);
    };
    if attempt.stage() != CanonicalStage::ReportClose || validated.final_state != final_state {
        return Err(DelegatedLifecycleError::PersistedStateMismatch);
    }
    let reservation = validated
        .reservations
        .iter()
        .find(|reservation| {
            reservation.injection_record_id() == injection_record_id
                && reservation.injection().attempt().stage() == CanonicalStage::ReportClose
                && reservation.injection().attempt().sequence() == attempt.sequence()
        })
        .ok_or(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "accepted Stage 9 reporter has no exact dispatch reservation",
        ))?;
    let result = validated
        .results
        .iter()
        .find(|result| {
            result.return_record_id() == return_record_id
                && result.bound().reservation().injection_record_id()
                    == reservation.injection_record_id()
        })
        .ok_or(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "accepted Stage 9 reporter has no exact runtime-bound return",
        ))?;
    let judgment = find_record(records, judgment_record_id)?;
    let judgment_position = records
        .iter()
        .position(|record| record.source().record_id() == judgment_record_id)
        .ok_or(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "accepted Stage 9 reporter judgment position is missing",
        ))?;
    let Some(PersistedCycleAction::Judgment(action)) = judgment.action() else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "accepted Stage 9 reporter has no exact judgment action",
        ));
    };
    if action.kind() != JudgmentKind::AcceptedForCloseOperations
        || action.next() != NextDecision::ContinueReportClose
        || judgment.source().related_source_record_ids().first().map(String::as_str)
            != Some(result.return_record_id())
    {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "Stage 9 close operations do not descend from the exact accepted reporter result",
        ));
    }
    let mut accepted_stage8_judgments = records.iter().filter(|record| {
        record.source().stage() == CanonicalStage::Verification
            && matches!(
                record.action(),
                Some(PersistedCycleAction::Judgment(action))
                    if action.kind() == JudgmentKind::AcceptedForReport
                        && action.next() == NextDecision::Enter(CanonicalStage::ReportClose)
            )
    });
    let stage8_judgment = accepted_stage8_judgments.next().ok_or(
        DelegatedLifecycleError::PersistedLifecycleInvalid(
            "accepted Stage 9 reporter has no exact accepted Stage 8 judgment",
        ),
    )?;
    if accepted_stage8_judgments.next().is_some() {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "accepted Stage 9 reporter has ambiguous accepted Stage 8 judgments",
        ));
    }
    let stage8_return_record_id =
        stage8_judgment.source().related_source_record_ids().first().ok_or(
            DelegatedLifecycleError::PersistedLifecycleInvalid(
                "accepted Stage 8 judgment has no exact raw return",
            ),
        )?;
    let stage8_result = validated
        .results
        .iter()
        .find(|result| result.return_record_id() == stage8_return_record_id.as_str())
        .ok_or(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "accepted Stage 8 judgment has no replayed exact raw return",
        ))?;
    let stage8_outcome =
        validate_accepted_stage8_judgment(stage8_result, stage8_judgment, records)?;
    if stage8_outcome != Stage8CheckMatrixOutcome::Pass {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "accepted Stage 9 reporter does not descend from an exact Stage 8 PASS matrix",
        ));
    }
    result.stage9_presentation_return().map_err(|_| {
        DelegatedLifecycleError::PersistedLifecycleInvalid(
            "accepted Stage 9 reporter lacks its exact developer-presentation sequence",
        )
    })?;
    Ok((
        AcceptedStage9ReporterProof::new(
            records,
            result.clone(),
            reservation.injection_hash(),
            judgment.source().runtime().clone(),
            judgment_position,
        ),
        stage8_outcome,
    ))
}

/// Revalidates the unique accepted reporter attached to the current Stage 9 close attempt.
pub(crate) fn validate_current_accepted_stage9_reporter(
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> DelegatedLifecycleResult<(AcceptedStage9ReporterProof, Stage8CheckMatrixOutcome)> {
    let validated = validate_records(records)?;
    let CycleStateView::ReportCloseOperations(attempt) = state.view() else {
        return Err(DelegatedLifecycleError::PersistedStateMismatch);
    };
    if validated.final_state != state || attempt.stage() != CanonicalStage::ReportClose {
        return Err(DelegatedLifecycleError::PersistedStateMismatch);
    }
    let reservations = validated
        .reservations
        .iter()
        .filter(|reservation| {
            let injection = reservation.injection();
            injection.attempt().stage() == CanonicalStage::ReportClose
                && injection.attempt().sequence() == attempt.sequence()
        })
        .collect::<Vec<_>>();
    let [reservation] = reservations.as_slice() else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "current Stage 9 attempt must have one exact reporter reservation",
        ));
    };
    let results = validated
        .results
        .iter()
        .filter(|result| {
            result.bound().reservation().injection_record_id() == reservation.injection_record_id()
        })
        .collect::<Vec<_>>();
    let [result] = results.as_slice() else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "current Stage 9 attempt must have one exact reporter return",
        ));
    };
    let judgments = records
        .iter()
        .filter(|record| {
            matches!(
                record.action(),
                Some(PersistedCycleAction::Judgment(action))
                    if action.expected_stage() == CanonicalStage::ReportClose
                        && action.expected_attempt_sequence() == attempt.sequence()
                        && action.kind() == JudgmentKind::AcceptedForCloseOperations
                        && action.next() == NextDecision::ContinueReportClose
            )
        })
        .collect::<Vec<_>>();
    let [judgment] = judgments.as_slice() else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "current Stage 9 attempt must have one exact accepted reporter judgment",
        ));
    };
    validate_accepted_stage9_reporter(
        records,
        state,
        reservation.injection_record_id(),
        result.return_record_id(),
        judgment.source().record_id(),
    )
}

fn collect_injection(
    record: &StoredCanonicalSource,
    state: CycleState,
    prior_records: &[StoredCanonicalSource],
    reservations: &mut Vec<DispatchReservation>,
) -> DelegatedLifecycleResult<()> {
    let context = super::selective_verification::validation_context::ValidationContext::new(prior_records);
    let injection = context.instruction(record)?;
    if !injection.attempt().matches_state(state)
        || injection.state_fingerprint() != CycleStateFingerprint::of(state)
    {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "injection attempt or state fingerprint does not match its ordered before state",
        ));
    }
    validate_injection_source(record.source(), &injection, prior_records)?;
    validate_delegated_identities_are_fresh(
        injection.attempt(),
        injection.dispatch_id(),
        injection.logical_agent_id(),
        prior_records,
    )?;
    reservations.push(DispatchReservation::new((*injection).clone(), record.source().record_id())?);
    Ok(())
}

fn collect_pre_observation(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
    reservations: &[DispatchReservation],
    observations: &mut Vec<ObservedDelegatedDispatch>,
) -> DelegatedLifecycleResult<()> {
    let Some(PersistedCycleAction::DelegatedDispatch(action)) = record.action() else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "selected Pre lacks its typed delegated boundary action",
        ));
    };
    initial_review::validate_pre_authority(record.source(), prior, true)?;
    let Some(injection_record_id) = record.source().related_source_record_ids().first() else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "selected Pre must directly reference one injection",
        ));
    };
    let reservation = reservations
        .iter()
        .find(|reservation| reservation.injection_record_id() == injection_record_id)
        .ok_or(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "selected Pre references no earlier typed injection",
        ))?;
    if observations.iter().any(|existing| {
        existing.reservation().injection_record_id() == reservation.injection_record_id()
    }) {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "one dispatch has multiple selected Pre boundaries",
        ));
    }
    let observed =
        reservation.observe_pre_tool_use(record.source().record_id(), action.boundary().clone())?;
    validate_pre_source(record.source(), &observed)?;
    observations.push(observed);
    Ok(())
}

fn collect_post_observation(
    record: &StoredCanonicalSource,
    observations: &[ObservedDelegatedDispatch],
    runtime_starts: &[ObservedRuntimeStart],
    early_stops: &[ObservedEarlyStop],
    pending_dispatches: &mut Vec<PendingDelegatedDispatch>,
    bindings: &mut Vec<RuntimeBoundDispatch>,
) -> DelegatedLifecycleResult<()> {
    let Some(PersistedCycleAction::DelegatedDispatch(action)) = record.action() else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "selected Post lacks its typed delegated boundary action",
        ));
    };
    let [pre_record_id] = record.source().related_source_record_ids() else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "selected Post must directly reference one selected Pre",
        ));
    };
    let observed = observations
        .iter()
        .find(|observed| observed.pre_record_id() == pre_record_id)
        .ok_or(DelegatedLifecycleError::PersistedLifecycleInvalid(
        "selected Post references no earlier selected Pre",
    ))?;
    if pending_dispatches.iter().any(|pending| pending.pre_record_id() == observed.pre_record_id())
    {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "one selected Pre has multiple correlated Post boundaries",
        ));
    }
    let pending =
        observed.correlate_post_tool_use(record.source().record_id(), action.boundary().clone())?;
    validate_post_source(record.source(), &pending)?;
    if let Some(started) = runtime_starts
        .iter()
        .find(|started| started.observed_dispatch().pre_record_id() == pending.pre_record_id())
    {
        let bound = started
            .correlate_post_tool_use(record.source().record_id(), action.boundary().clone())?;
        if bindings.iter().any(|existing| {
            existing.runtime_agent_id() == bound.runtime_agent_id()
                || existing.pending_dispatch().post_record_id()
                    == bound.pending_dispatch().post_record_id()
        }) {
            return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
                "early runtime Start produces a duplicate binding",
            ));
        }
        bindings.push(bound);
    }
    if let Some(stopped) = early_stops
        .iter()
        .find(|stopped| stopped.observed_dispatch().pre_record_id() == pending.pre_record_id())
    {
        stopped.correlate_post_tool_use(record.source().record_id(), action.boundary().clone())?;
    }
    pending_dispatches.push(pending);
    Ok(())
}

fn collect_runtime_start(
    record: &StoredCanonicalSource,
    observations: &[ObservedDelegatedDispatch],
    pending_dispatches: &[PendingDelegatedDispatch],
    runtime_starts: &mut Vec<ObservedRuntimeStart>,
) -> DelegatedLifecycleResult<()> {
    let Some(PersistedCycleAction::DelegatedRuntimeStart(action)) = record.action() else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "runtime Start lacks its typed delegated action",
        ));
    };
    let [injection_record_id, pre_record_id] = record.source().related_source_record_ids() else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "runtime Start must directly reference injection and selected Pre",
        ));
    };
    let observed = observations
        .iter()
        .find(|observed| {
            observed.reservation().injection_record_id() == injection_record_id
                && observed.pre_record_id() == pre_record_id
        })
        .ok_or(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "runtime Start references no earlier selected Pre",
        ))?;
    if pending_dispatches.iter().any(|pending| pending.pre_record_id() == observed.pre_record_id())
    {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "typed early runtime Start cannot follow the selected Post",
        ));
    }
    if runtime_starts.iter().any(|existing| {
        existing.observed_dispatch().pre_record_id() == observed.pre_record_id()
            || existing.boundary().runtime_agent_id() == action.boundary().runtime_agent_id()
    }) {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "one selected Pre or runtime UUID has multiple runtime Start boundaries",
        ));
    }
    let started =
        observed.observe_runtime_start(record.source().record_id(), action.boundary().clone())?;
    validate_runtime_start_source(record.source(), &started)?;
    runtime_starts.push(started);
    Ok(())
}

fn collect_early_stop(
    record: &StoredCanonicalSource,
    observations: &[ObservedDelegatedDispatch],
    pending_dispatches: &[PendingDelegatedDispatch],
    runtime_starts: &[ObservedRuntimeStart],
    early_stops: &mut Vec<ObservedEarlyStop>,
) -> DelegatedLifecycleResult<()> {
    let Some(PersistedCycleAction::DelegatedEarlyStop(action)) = record.action() else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "early Stop lacks its typed delegated action",
        ));
    };
    let [injection_record_id, pre_record_id] = record.source().related_source_record_ids() else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "early Stop must directly reference injection and selected Pre",
        ));
    };
    let observed = observations
        .iter()
        .find(|observed| {
            observed.reservation().injection_record_id() == injection_record_id
                && observed.pre_record_id() == pre_record_id
        })
        .ok_or(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "early Stop references no earlier selected Pre",
        ))?;
    if pending_dispatches.iter().any(|pending| pending.pre_record_id() == observed.pre_record_id())
    {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "typed early Stop cannot follow the selected Post",
        ));
    }
    if runtime_starts.iter().any(|existing| {
        existing.observed_dispatch().pre_record_id() != observed.pre_record_id()
            && existing.boundary().runtime_agent_id() == action.boundary().runtime_agent_id()
    }) || early_stops.iter().any(|existing| {
        existing.observed_dispatch().pre_record_id() == observed.pre_record_id()
            || existing.boundary().runtime_agent_id() == action.boundary().runtime_agent_id()
    }) {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "one selected Pre or runtime UUID has multiple early runtime boundaries",
        ));
    }
    let stopped =
        observed.observe_early_stop(record.source().record_id(), action.boundary().clone())?;
    if let Some(started) = runtime_starts
        .iter()
        .find(|s| s.observed_dispatch().pre_record_id() == observed.pre_record_id())
    {
        started.observe_early_stop(record.source().record_id(), action.boundary().clone())?;
    }
    validate_early_stop_source(record.source(), &stopped)?;
    early_stops.push(stopped);
    Ok(())
}

fn collect_binding(
    record: &StoredCanonicalSource,
    pending_dispatches: &[PendingDelegatedDispatch],
    early_stops: &[ObservedEarlyStop],
    bindings: &mut Vec<RuntimeBoundDispatch>,
) -> DelegatedLifecycleResult<()> {
    let [injection_record_id, post_record_id] = record.source().related_source_record_ids() else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "runtime binding must directly reference injection and correlated Post",
        ));
    };
    let pending = pending_dispatches
        .iter()
        .find(|pending| {
            pending.reservation().injection_record_id() == injection_record_id
                && pending.post_record_id() == post_record_id
        })
        .ok_or(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "runtime binding references no earlier correlated Post",
        ))?;
    if bindings
        .iter()
        .any(|binding| binding.pending_dispatch().post_record_id() == pending.post_record_id())
    {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "one correlated Post has multiple runtime bindings",
        ));
    }
    let bound = RuntimeBoundDispatch::decode(pending, record.source().payload())?;
    if let Some(stopped) = early_stops
        .iter()
        .find(|stopped| stopped.observed_dispatch().pre_record_id() == pending.pre_record_id())
    {
        let expected = stopped.bind_runtime(pending, bound.binding_record_id())?;
        if !same_bound_identity(&expected, &bound) {
            return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
                "실행 연결이 저장된 조기 Stop 식별 정보와 다릅니다",
            ));
        }
    }
    if bindings.iter().any(|existing| existing.runtime_agent_id() == bound.runtime_agent_id()) {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "one cycle reuses a runtime agent UUID across delegated dispatches",
        ));
    }
    validate_binding_source(record.source(), &bound)?;
    bindings.push(bound);
    Ok(())
}

fn same_bound_identity(left: &RuntimeBoundDispatch, right: &RuntimeBoundDispatch) -> bool {
    left.pending_dispatch() == right.pending_dispatch()
        && left.binding_record_id() == right.binding_record_id()
        && left.runtime_session_id() == right.runtime_session_id()
        && left.child_runtime_turn_id() == right.child_runtime_turn_id()
        && left.runtime_agent_id() == right.runtime_agent_id()
        && left.runtime_agent_type() == right.runtime_agent_type()
}

fn collect_return(
    record: &StoredCanonicalSource,
    bindings: &[RuntimeBoundDispatch],
    results: &mut Vec<ResultReceivedUnjudged>,
) -> DelegatedLifecycleResult<()> {
    let [injection_record_id, binding_record_id] = record.source().related_source_record_ids()
    else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "agent return must directly reference injection and binding",
        ));
    };
    let bound = bindings
        .iter()
        .find(|binding| {
            binding.reservation().injection_record_id() == injection_record_id
                && binding.binding_record_id() == binding_record_id
        })
        .ok_or(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "agent return references no earlier typed runtime binding",
        ))?;
    if results.iter().any(|result| result.bound().binding_record_id() == binding_record_id) {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "one runtime binding has multiple raw returns",
        ));
    }
    let result = receive_from_source(bound, record.source())?;
    validate_return_source(record.source(), &result)?;
    results.push(result);
    Ok(())
}

fn validate_injection_source(
    source: &CanonicalSourceEnvelope,
    injection: &CompleteDelegatedInjection,
    records: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<()> {
    if source.cycle_id() != injection.cycle_id()
        || source.stage() != injection.attempt().stage()
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::InjectionBundle
        || source.payload() != injection.encode()
        || source.runtime().runtime_session_ref().value()
            != Some(injection.expected_runtime_session_id())
        || source.runtime().runtime_turn_ref().value() != Some(injection.expected_runtime_turn_id())
        || source.runtime().logical_agent_id().value()
            != Some(injection.expected_logical_parent_id())
        || !matches!(source.runtime().runtime_agent_id(), ProvenanceRef::Unavailable)
        || !matches!(source.runtime().parent_logical_agent_id(), ProvenanceRef::NotApplicable)
    {
        return Err(DelegatedLifecycleError::InvalidSource(
            "injection metadata, payload, role, or expected identity does not match",
        ));
    }
    let reviewed_revision = initial_review::validate_revision(source, injection, records)?;

    validate_injection_authority(injection, records, reviewed_revision.is_some())?;
    super::selective_verification::validate_injection(injection, records)
        .map_err(|_| DelegatedLifecycleError::InvalidSource("선택 검증 계획의 범위, 기준점, 소유자 또는 PASS 근거가 유효하지 않습니다"))?;
    if !latest_delegated_formal_owner(records).is_none_or(|owner| {
        owner.runtime().runtime_session_ref().value()
            == Some(injection.expected_runtime_session_id())
            && owner.runtime().runtime_turn_ref().value()
                == Some(injection.expected_runtime_turn_id())
    }) {
        return Err(DelegatedLifecycleError::InvalidSource(
            "injection owner differs from the latest admitted formal boundary",
        ));
    }
    Ok(())
}

fn latest_delegated_formal_owner_record(
    records: &[StoredCanonicalSource],
) -> Option<&StoredCanonicalSource> {
    records
        .iter()
        .enumerate()
        .rev()
        .find(|(position, record)| {
            formal_owner_handoff_record_is_exact(records, *position)
                || user_continuation_record_is_exact(record, &records[..*position])
                || super::control_boundary_service::root_turn_recovery::record_is_exact(record, &records[..*position])
        })
        .map(|(_, record)| record)
}

fn latest_delegated_formal_owner(
    records: &[StoredCanonicalSource],
) -> Option<&CanonicalSourceEnvelope> {
    latest_delegated_formal_owner_record(records).map(StoredCanonicalSource::source)
}

fn delegated_view_injection(
    view: &DurableDelegatedLifecycleView,
) -> Option<&CompleteDelegatedInjection> {
    Some(match view {
        DurableDelegatedLifecycleView::FollowupPending(p) => p.bound().reservation().injection(),
        DurableDelegatedLifecycleView::AwaitingInjection(_) => return None,
        DurableDelegatedLifecycleView::DispatchReserved(reservation) => reservation.injection(),
        DurableDelegatedLifecycleView::DispatchPreObserved(observed) => {
            observed.reservation().injection()
        }
        DurableDelegatedLifecycleView::RuntimeStartedAwaitingPost(started) => {
            started.observed_dispatch().reservation().injection()
        }
        DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(stopped) => {
            stopped.observed_dispatch().reservation().injection()
        }
        DurableDelegatedLifecycleView::DispatchPostObserved(pending) => {
            pending.reservation().injection()
        }
        DurableDelegatedLifecycleView::RuntimeBound(bound) => bound.reservation().injection(),
        DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) => {
            result.bound().reservation().injection()
        }
    })
}

fn reject_superseded_dispatch_runtime(
    records: &[StoredCanonicalSource],
    view: &DurableDelegatedLifecycleView,
) -> DelegatedLifecycleResult<()> {
    // An admitted Pre retains the worker's event provenance across formal owner handoff.
    // Only a new Pre must be issued from material reviewed by the current owner.
    if !matches!(view, DurableDelegatedLifecycleView::DispatchReserved(_)) {
        return Ok(());
    }
    let Some(owner) = latest_delegated_formal_owner(records) else { return Ok(()) };
    let Some(injection) = delegated_view_injection(view) else { return Ok(()) };
    if owner.runtime().runtime_session_ref().value()
        != Some(injection.expected_runtime_session_id())
        || owner.runtime().runtime_turn_ref().value() != Some(injection.expected_runtime_turn_id())
    {
        return Err(DelegatedLifecycleError::LifecycleConflict(
            "delegated runtime event belongs to a superseded formal root turn",
        ));
    }
    Ok(())
}

/// Checks dispatch identity before execution and again at reservation/replay boundaries.
/// Same-attempt revisions and exact replays retain their logical identity.
///
/// # Errors
/// Rejects a reused dispatch ID or a logical agent ID belonging to another attempt.
pub fn validate_delegated_identities_are_fresh(
    attempt: DelegatedAttempt,
    dispatch_id: &str,
    logical_agent_id: &str,
    records: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<()> {
    for record in records
        .iter()
        .filter(|record| record.source().kind() == CanonicalSourceKind::InjectionBundle)
    {
        let existing = CompleteDelegatedInjection::decode(record.source().payload())?;
        if existing.dispatch_id() == dispatch_id {
            return Err(DelegatedLifecycleError::LifecycleConflict(
                "one cycle reuses a delegated dispatch identity; use a fresh dispatch ID after Revise",
            ));
        }
        if existing.attempt() != attempt && existing.logical_agent_id() == logical_agent_id {
            return Err(DelegatedLifecycleError::LifecycleConflict(
                "one cycle cannot reuse a logical agent identity across delegated dispatches",
            ));
        }
    }
    Ok(())
}

fn validate_injection_authority(
    injection: &CompleteDelegatedInjection,
    records: &[StoredCanonicalSource],
    reviewed_revision: bool,
) -> DelegatedLifecycleResult<()> {
    if !crate::services::control_boundary_service::foundation_authority_is_exact(records) {
        return Err(DelegatedLifecycleError::InvalidSource(
            "delegated injection requires the exact Stage 1 through Stage 3 authority chain",
        ));
    }
    let approval = find_record(records, injection.approval_evidence_record_id())?;
    if !is_exact_approval(approval) {
        return Err(DelegatedLifecycleError::InvalidSource(
            "approval evidence is not the exact Stage 3 user-approval wait resume",
        ));
    }
    validate_approval_producer(approval, records)?;
    let Some(PersistedCycleAction::WaitResume(approval_action)) = approval.action() else {
        return Err(DelegatedLifecycleError::InvalidSource(
            "approval evidence has no exact wait-resume authority action",
        ));
    };
    let approval_authority = DelegatedApprovalAuthority::decode(
        approval_action.authority_payload().ok_or(DelegatedLifecycleError::InvalidSource(
            "approval wait-resume action has no durable scope authority",
        ))?,
    )?;
    if approval_authority.approved_scope() != injection.approved_scope() {
        return Err(DelegatedLifecycleError::InvalidSource(
            "injected scope differs from the exact user-approval authority payload",
        ));
    }
    let plan = find_record(records, injection.orchestra_plan_record_id())?;
    if !is_exact_plan(plan) {
        return Err(DelegatedLifecycleError::InvalidSource(
            "plan reference is not exact Stage 2 orchestra authority evidence",
        ));
    }
    let plan_authority = DelegatedPlanAuthority::decode(plan.source().payload())?;
    if plan_authority.orchestra_plan() != injection.orchestra_plan()
        || plan_authority.orchestra_plan_revision() != injection.orchestra_plan_revision()
    {
        return Err(DelegatedLifecycleError::InvalidSource(
            "injected plan or revision differs from the exact orchestra-plan authority payload",
        ));
    }
    let previous = find_record(records, injection.previous_judgment_record_id())?;
    if injection.attempt().stage() == CanonicalStage::Correction
        && let Some(original) =
            crate::services::delegation_recovery_service::recovery_injection_for_retry(
                records, previous,
            )
            .map_err(|_| {
                DelegatedLifecycleError::InvalidSource("invalid Stage 7 generation retry authority")
            })?
    {
        if crate::services::delegation_recovery_service::preserved_stage7_work_input(&original)
            .map_or(true, |input| input != injection.stage_work_input())
        {
            return Err(DelegatedLifecycleError::InvalidSource(
                "Stage 7 generation retry changed its strict original work input",
            ));
        }
    }
    let Some(PersistedCycleAction::Judgment(action)) = previous.action() else {
        return Err(DelegatedLifecycleError::InvalidSource(
            "previous judgment reference has no persisted judgment action",
        ));
    };
    if previous.source().kind() != CanonicalSourceKind::OrchestraJudgment
        || previous.source().role() != CanonicalRole::Orchestra
        // A validated revision retains its predecessor's exact approval/plan/judgment chain.
        // The explicit Revise review and current-owner check authorize the new runtime actor.
        || (!reviewed_revision && !previous_judgment_authorizes_injection(records, previous, injection))
        || action.next() != injection.previous_next_decision()
        || previous.after_state() != injection.state_fingerprint()
        || !has_ancestor(
            records,
            injection.previous_judgment_record_id(),
            injection.approval_evidence_record_id(),
        )
        || !has_ancestor(
            records,
            injection.previous_judgment_record_id(),
            injection.orchestra_plan_record_id(),
        )
        || !has_ancestor(
            records,
            injection.approval_evidence_record_id(),
            injection.orchestra_plan_record_id(),
        )
    {
        return Err(DelegatedLifecycleError::InvalidSource(
            "previous judgment does not authorize the attempt from the selected approval and plan",
        ));
    }
    let latest_approval =
        latest_ancestor(records, injection.previous_judgment_record_id(), |record| {
            is_exact_approval(record)
        })
        .ok_or(DelegatedLifecycleError::InvalidSource(
            "previous judgment has no exact user approval ancestor",
        ))?;
    let latest_plan = latest_ancestor(records, injection.previous_judgment_record_id(), |record| {
        is_exact_plan(record)
    })
    .ok_or(DelegatedLifecycleError::InvalidSource(
        "previous judgment has no exact orchestra plan ancestor",
    ))?;
    if latest_approval.source().record_id() != injection.approval_evidence_record_id()
        || latest_plan.source().record_id() != injection.orchestra_plan_record_id()
    {
        return Err(DelegatedLifecycleError::InvalidSource(
            "injection does not name the latest approved plan authority in its judgment ancestry",
        ));
    }
    Ok(())
}

fn previous_judgment_authorizes_injection(
    records: &[StoredCanonicalSource],
    previous: &StoredCanonicalSource,
    injection: &CompleteDelegatedInjection,
) -> bool {
    if is_expected_orchestra_authority(previous.source(), injection, false) {
        return true;
    }
    let Some(previous_position) = records
        .iter()
        .position(|record| record.source().record_id() == previous.source().record_id())
    else {
        return false;
    };
    let first_owner_position = previous_position + 1;
    let Some(owners) = records.get(first_owner_position..) else {
        return false;
    };
    let Some(owner) = owners.last() else {
        return false;
    };
    owners.iter().enumerate().all(|(offset, owner)| {
        formal_owner_handoff_record_is_exact(records, first_owner_position + offset)
            && owner.source().stage() == injection.attempt().stage()
    }) && active_formal_owner_record_is_exact(records, records.len() - 1)
        && owner.source().runtime().runtime_session_ref().value()
            == Some(injection.expected_runtime_session_id())
        && owner.source().runtime().runtime_turn_ref().value()
            == Some(injection.expected_runtime_turn_id())
}

fn validate_approval_producer(
    approval: &StoredCanonicalSource,
    records: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<()> {
    let request = latest_ancestor(records, approval.source().record_id(), |record| {
        is_exact_user_request(record)
    })
    .ok_or(DelegatedLifecycleError::InvalidSource(
        "approval has no exact Stage 1 user-request authority ancestor",
    ))?;
    let approval_runtime = approval.source().runtime();
    let request_runtime = request.source().runtime();
    if request_runtime.runtime_session_ref().value().is_none()
        || approval_runtime.runtime_session_ref().value().is_none()
        || request_runtime.logical_agent_id().value().is_none()
        || request_runtime.logical_agent_id() != approval_runtime.logical_agent_id()
        || request_runtime.runtime_turn_ref().value().is_none()
        || approval_runtime.runtime_turn_ref().value().is_none()
        || !matches!(request_runtime.runtime_agent_id(), ProvenanceRef::NotApplicable)
        || !matches!(approval_runtime.runtime_agent_id(), ProvenanceRef::NotApplicable)
        || !matches!(request_runtime.parent_logical_agent_id(), ProvenanceRef::NotApplicable)
        || !matches!(approval_runtime.parent_logical_agent_id(), ProvenanceRef::NotApplicable)
    {
        return Err(DelegatedLifecycleError::InvalidSource(
            "approval producer does not match its Stage 1 cycle user",
        ));
    }
    Ok(())
}

fn is_exact_user_request(record: &StoredCanonicalSource) -> bool {
    let exact_foundation = matches!(
        record.action(),
        Some(PersistedCycleAction::Control(action))
            if action.kind() == PersistedControlKind::CycleAuthority
    ) || (record.action().is_none()
        && record.source().related_source_record_ids().len() == 1);
    record.source().stage() == CanonicalStage::UserRequest
        && record.source().kind() == CanonicalSourceKind::UserBoundary
        && record.source().role() == CanonicalRole::User
        && exact_foundation
}

fn is_exact_approval(record: &StoredCanonicalSource) -> bool {
    record.source().stage() == CanonicalStage::UserApproval
        && record.source().kind() == CanonicalSourceKind::UserApproval
        && record.source().role() == CanonicalRole::User
        && matches!(
            record.action(),
            Some(PersistedCycleAction::WaitResume(action))
                if action.reason() == WaitReason::UserApproval
                    && action.authority_payload().is_some()
        )
}

fn is_exact_plan(record: &StoredCanonicalSource) -> bool {
    record.source().stage() == CanonicalStage::OrchestraPlan
        && record.source().kind() == CanonicalSourceKind::OrchestraPlan
        && record.source().role() == CanonicalRole::Orchestra
        && record.action().is_none()
}

fn latest_ancestor<'a>(
    records: &'a [StoredCanonicalSource],
    start: &str,
    predicate: impl Fn(&StoredCanonicalSource) -> bool,
) -> Option<&'a StoredCanonicalSource> {
    records
        .iter()
        .filter(|record| predicate(record))
        .filter(|record| has_ancestor(records, start, record.source().record_id()))
        .max_by_key(|record| record.order())
}

fn validate_pre_source(
    source: &CanonicalSourceEnvelope,
    observed: &ObservedDelegatedDispatch,
) -> DelegatedLifecycleResult<()> {
    let injection = observed.reservation().injection();
    let boundary = observed.boundary();
    if boundary.phase() != DelegatedDispatchPhase::PreToolUse
        || source.record_id() != observed.pre_record_id()
        || source.cycle_id() != injection.cycle_id()
        || source.stage() != injection.attempt().stage()
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::RuntimeBoundary
        || source.payload_hash() != boundary.raw_payload_hash()
        || source.runtime().runtime_session_ref().value()
            != Some(boundary.correlation().runtime_session_id())
        || source.runtime().runtime_turn_ref().value()
            != Some(boundary.correlation().parent_runtime_turn_id())
        || source.runtime().logical_agent_id().value()
            != Some(injection.expected_logical_parent_id())
        || source.runtime().runtime_agent_id() != &ProvenanceRef::Unavailable
        || source.runtime().parent_logical_agent_id() != &ProvenanceRef::NotApplicable
        || !matches!(source.related_source_record_ids().len(), 1 | 2)
        || source.related_source_record_ids().first().map(String::as_str)
            != Some(observed.reservation().injection_record_id())
    {
        return Err(DelegatedLifecycleError::InvalidSource(
            "selected Pre metadata, exact raw hash, or injection lineage does not match",
        ));
    }
    Ok(())
}

fn validate_post_source(
    source: &CanonicalSourceEnvelope,
    pending: &PendingDelegatedDispatch,
) -> DelegatedLifecycleResult<()> {
    let injection = pending.reservation().injection();
    let boundary = pending.post_boundary();
    if boundary.phase() != DelegatedDispatchPhase::PostToolUse
        || source.record_id() != pending.post_record_id()
        || source.cycle_id() != injection.cycle_id()
        || source.stage() != injection.attempt().stage()
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::RuntimeBoundary
        || source.payload_hash() != boundary.raw_payload_hash()
        || source.runtime().runtime_session_ref().value()
            != Some(boundary.correlation().runtime_session_id())
        || source.runtime().runtime_turn_ref().value()
            != Some(boundary.correlation().parent_runtime_turn_id())
        || source.runtime().logical_agent_id().value()
            != Some(injection.expected_logical_parent_id())
        || source.runtime().runtime_agent_id() != &ProvenanceRef::Unavailable
        || source.runtime().parent_logical_agent_id() != &ProvenanceRef::NotApplicable
        || source.related_source_record_ids() != [pending.pre_record_id().to_owned()]
    {
        return Err(DelegatedLifecycleError::InvalidSource(
            "selected Post metadata, exact raw hash, or Pre lineage does not match",
        ));
    }
    Ok(())
}

fn validate_runtime_start_source(
    source: &CanonicalSourceEnvelope,
    started: &ObservedRuntimeStart,
) -> DelegatedLifecycleResult<()> {
    let observed = started.observed_dispatch();
    let injection = observed.reservation().injection();
    let boundary = started.boundary();
    if source.record_id() != started.start_record_id()
        || source.cycle_id() != injection.cycle_id()
        || source.stage() != injection.attempt().stage()
        || source.role() != injection.target_role()
        || source.kind() != CanonicalSourceKind::RuntimeBoundary
        || source.payload_hash() != boundary.raw_payload_hash()
        || source.runtime().runtime_session_ref().value() != Some(boundary.runtime_session_id())
        || source.runtime().runtime_turn_ref().value() != Some(boundary.child_runtime_turn_id())
        || source.runtime().logical_agent_id().value() != Some(injection.logical_agent_id())
        || source.runtime().runtime_agent_id().value() != Some(boundary.runtime_agent_id())
        || source.runtime().parent_logical_agent_id().value()
            != Some(injection.expected_logical_parent_id())
        || source.related_source_record_ids()
            != [
                observed.reservation().injection_record_id().to_owned(),
                observed.pre_record_id().to_owned(),
            ]
    {
        return Err(DelegatedLifecycleError::InvalidSource(
            "runtime Start metadata, exact raw hash, identity, or Pre lineage does not match",
        ));
    }
    Ok(())
}

fn validate_early_stop_source(
    source: &CanonicalSourceEnvelope,
    stopped: &ObservedEarlyStop,
) -> DelegatedLifecycleResult<()> {
    let observed = stopped.observed_dispatch();
    let injection = observed.reservation().injection();
    let boundary = stopped.boundary();
    if source.record_id() != stopped.stop_record_id()
        || source.cycle_id() != injection.cycle_id()
        || source.stage() != injection.attempt().stage()
        || source.role() != injection.target_role()
        || source.kind() != CanonicalSourceKind::RuntimeBoundary
        || source.payload_hash() != boundary.raw_payload_hash()
        || source.runtime().runtime_session_ref().value() != Some(boundary.runtime_session_id())
        || source.runtime().runtime_turn_ref().value() != Some(boundary.child_runtime_turn_id())
        || source.runtime().logical_agent_id().value() != Some(injection.logical_agent_id())
        || source.runtime().runtime_agent_id().value() != Some(boundary.runtime_agent_id())
        || source.runtime().parent_logical_agent_id().value()
            != Some(injection.expected_logical_parent_id())
        || source.related_source_record_ids()
            != [
                observed.reservation().injection_record_id().to_owned(),
                observed.pre_record_id().to_owned(),
            ]
    {
        return Err(DelegatedLifecycleError::InvalidSource(
            "early Stop metadata, exact raw hash, identity, or Pre lineage does not match",
        ));
    }
    Ok(())
}

fn validate_binding_source(
    source: &CanonicalSourceEnvelope,
    bound: &RuntimeBoundDispatch,
) -> DelegatedLifecycleResult<()> {
    let injection = bound.reservation().injection();
    if source.record_id() != bound.binding_record_id()
        || source.cycle_id() != injection.cycle_id()
        || source.stage() != injection.attempt().stage()
        || source.role() != injection.target_role()
        || source.kind() != CanonicalSourceKind::RuntimeIdentityBinding
        || source.payload() != bound.encode()
        || source.runtime().runtime_session_ref().value() != Some(bound.runtime_session_id())
        || source.runtime().runtime_turn_ref().value() != Some(bound.child_runtime_turn_id())
        || source.runtime().logical_agent_id().value() != Some(injection.logical_agent_id())
        || source.runtime().runtime_agent_id().value() != Some(bound.runtime_agent_id())
        || source.runtime().parent_logical_agent_id().value()
            != Some(injection.expected_logical_parent_id())
        || source.related_source_record_ids()
            != [
                bound.reservation().injection_record_id().to_owned(),
                bound.pending_dispatch().post_record_id().to_owned(),
            ]
    {
        return Err(DelegatedLifecycleError::InvalidSource(
            "runtime binding metadata, payload, identity, or lineage does not match",
        ));
    }
    Ok(())
}

fn receive_from_source(
    bound: &RuntimeBoundDispatch,
    source: &CanonicalSourceEnvelope,
) -> DelegatedLifecycleResult<ResultReceivedUnjudged> {
    Ok(bound.receive_return(
        source.record_id(),
        source.runtime().runtime_session_ref(),
        source.runtime().runtime_turn_ref(),
        source.runtime().runtime_agent_id(),
        source.payload().to_vec(),
    )?)
}

fn validate_return_source(
    source: &CanonicalSourceEnvelope,
    result: &ResultReceivedUnjudged,
) -> DelegatedLifecycleResult<()> {
    let bound = result.bound();
    let injection = bound.reservation().injection();
    if source.record_id() != result.return_record_id()
        || source.cycle_id() != injection.cycle_id()
        || source.stage() != injection.attempt().stage()
        || source.role() != injection.target_role()
        || source.kind() != CanonicalSourceKind::AgentReturn
        || source.payload() != result.exact_payload()
        || source.runtime().runtime_session_ref().value() != Some(bound.runtime_session_id())
        || source.runtime().runtime_turn_ref().value() != Some(bound.child_runtime_turn_id())
        || source.runtime().logical_agent_id().value() != Some(injection.logical_agent_id())
        || source.runtime().runtime_agent_id().value() != Some(bound.runtime_agent_id())
        || source.runtime().parent_logical_agent_id().value()
            != Some(injection.expected_logical_parent_id())
        || source.related_source_record_ids()
            != [
                bound.reservation().injection_record_id().to_owned(),
                bound.binding_record_id().to_owned(),
            ]
    {
        return Err(DelegatedLifecycleError::InvalidSource(
            "agent return metadata, exact payload, identity, or lineage does not match",
        ));
    }
    Ok(())
}

fn validate_judgment_source(
    source: &CanonicalSourceEnvelope,
    result: &ResultReceivedUnjudged,
    recovered_report_retry: bool,
    records: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<()> {
    let injection = result.bound().reservation().injection();
    let latest_owner = latest_delegated_formal_owner(records);
    let adopted_owner = latest_owner.filter(|owner| {
        owner.runtime().runtime_session_ref().value()
            != Some(injection.expected_runtime_session_id())
            || owner.runtime().runtime_turn_ref().value()
                != Some(injection.expected_runtime_turn_id())
    });
    let adoption_is_after_injection = adopted_owner.is_none_or(|owner| {
        let injection_position = records.iter().position(|record| {
            record.source().record_id() == result.bound().reservation().injection_record_id()
        });
        let owner_position =
            records.iter().position(|record| record.source().record_id() == owner.record_id());
        matches!((injection_position, owner_position), (Some(injection), Some(owner)) if owner > injection)
    });
    let authority_matches = adopted_owner.map_or_else(
        || {
            is_expected_orchestra_authority(source, injection, false)
                && latest_owner.is_none_or(|owner| {
                    source.runtime().runtime_session_ref() == owner.runtime().runtime_session_ref()
                        && source.runtime().runtime_turn_ref() == owner.runtime().runtime_turn_ref()
                })
        },
        |owner| is_adopted_orchestra_authority(source, injection, owner),
    );
    let expected_related = adopted_owner.map_or_else(
        || vec![result.return_record_id().to_owned()],
        |owner| vec![result.return_record_id().to_owned(), owner.record_id().to_owned()],
    );
    if OperationalInterruptionJudgment::has_codec_magic(source.payload())
        || source.cycle_id() != injection.cycle_id()
        || source.stage() != injection.attempt().stage()
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::OrchestraJudgment
        || !authority_matches
        || !adoption_is_after_injection
        || (recovered_report_retry && source.stage() != CanonicalStage::ReportClose)
        || source.related_source_record_ids() != expected_related
    {
        return Err(DelegatedLifecycleError::InvalidSource(
            "orchestra judgment must directly consume the current exact raw return",
        ));
    }
    Ok(())
}

pub(crate) fn validate_typed_judgment_mutation(
    result: &ResultReceivedUnjudged,
    kind: JudgmentKind,
    next: NextDecision,
) -> DelegatedLifecycleResult<()> {
    validate_typed_judgment_with_evidence(result, kind, next, &[])
}

pub(crate) fn validate_typed_judgment_with_evidence(
    result: &ResultReceivedUnjudged, kind: JudgmentKind, next: NextDecision,
    records: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<()> {
    let injection = result.bound().reservation().injection();
    if matches!(
        injection.attempt().stage(),
        CanonicalStage::Implementation | CanonicalStage::Review | CanonicalStage::Correction
    ) {
        return validate_future_report_evidence_judgment(result, kind, next, records);
    }
    if injection.attempt().stage() == CanonicalStage::ReportClose {
        if kind == JudgmentKind::AcceptedForCloseOperations
            && next == NextDecision::ContinueReportClose
        {
            result.stage9_presentation_return()?;
        }
        return Ok(());
    }
    if injection.attempt().stage() != CanonicalStage::Verification {
        return Ok(());
    }
    validate_prospective_stage8_judgment(result, kind, next, records)
}

fn validate_future_report_evidence_judgment(
    result: &ResultReceivedUnjudged,
    kind: JudgmentKind,
    next: NextDecision,
    records: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<()> {
    let stage = result.bound().reservation().injection().attempt().stage();
    if validate_future_report_evidence_return(result, records).is_ok()
        || stage_specific_report_retry(stage, kind, next)
    {
        Ok(())
    } else {
        Err(DelegatedLifecycleError::LifecycleConflict(
            "missing, malformed, or undeclared Stage 5/6/7 report evidence permits only its stage-specific retry",
        ))
    }
}

pub(crate) fn validate_future_report_evidence_return(
    result: &ResultReceivedUnjudged,
    records: &[StoredCanonicalSource],
) -> Result<(), StageReportEvidenceDecodeError> {
    let injection = result.bound().reservation().injection();
    let stage = injection.attempt().stage();
    let kind = match stage {
        CanonicalStage::Implementation | CanonicalStage::Correction => {
            StageReportEvidenceKind::CodeChange
        }
        CanonicalStage::Review => StageReportEvidenceKind::ReviewFinding,
        _ => return Ok(()),
    };
    let (return_order, return_source_ref) = records.iter()
        .find(|record| record.source().record_id() == result.return_record_id())
        .map(|record| (record.order(), record.source().source_ref().to_owned()))
        .unwrap_or_else(|| (NonZeroU64::MIN, format!("canonical-return:{}", result.return_record_id())));
    let source_reference = ReportEvidenceReference::new(
        return_order,
        result.return_record_id(),
        return_source_ref,
        result.payload_hash(),
    )
    .map_err(|error| StageReportEvidenceDecodeError::Malformed {
        kind,
        detail: error.to_string(),
    })?;
    match stage {
        CanonicalStage::Implementation | CanonicalStage::Correction
            if injection.declares_stage_code_change_set_contract() => {
            super::code_change_evidence::decode_return(injection, &records.iter().collect::<Vec<_>>(),
                result.exact_payload(), source_reference).map(|_| ())
        }
        CanonicalStage::Review if injection.declares_stage_review_finding_set_contract() => {
            decode_stage_review_finding_set_v1(
                Some(result.exact_payload()),
                &injection.delegated_return_correlation_line(),
                source_reference,
            )
            .map(|_| ())
        }
        _ => Err(StageReportEvidenceDecodeError::Missing {
            kind,
            detail: format!(
                "Stage {} injection does not declare its structured return contract",
                stage.number()
            ),
        }),
    }
}

fn validate_typed_judgment_mutation_with_records(
    result: &ResultReceivedUnjudged,
    kind: JudgmentKind,
    next: NextDecision,
    records: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<()> {
    validate_typed_judgment_with_evidence(result, kind, next, records)?;
    if is_accepted_report_evidence_judgment(
        result.bound().reservation().injection().attempt().stage(),
        kind,
        next,
    ) {
        validate_accepted_report_evidence(records)?;
    }
    Ok(())
}

fn validate_accepted_report_evidence(
    records: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<()> {
    for judgment_record in records {
        let Some(PersistedCycleAction::Judgment(action)) = judgment_record.action() else {
            continue;
        };
        let stage = action.expected_stage();
        if !is_accepted_report_evidence_judgment(stage, action.kind(), action.next()) {
            continue;
        }
        let Some(return_record_id) = judgment_record.source().related_source_record_ids().first()
        else {
            return Err(DelegatedLifecycleError::LifecycleConflict(
                "accepted report judgment has no exact return lineage",
            ));
        };
        let return_record = records
            .iter()
            .find(|record| record.source().record_id() == return_record_id)
            .ok_or(DelegatedLifecycleError::LifecycleConflict(
                "accepted report judgment return is absent",
            ))?;
        let Some(injection_record_id) = return_record.source().related_source_record_ids().first()
        else {
            return Err(DelegatedLifecycleError::LifecycleConflict(
                "accepted report return has no exact injection lineage",
            ));
        };
        let injection_record = records
            .iter()
            .find(|record| record.source().record_id() == injection_record_id)
            .ok_or(DelegatedLifecycleError::LifecycleConflict(
                "accepted report return injection is absent",
            ))?;
        let injection = CompleteDelegatedInjection::decode(injection_record.source().payload())
            .map_err(|_| {
                DelegatedLifecycleError::LifecycleConflict(
                    "accepted report return injection cannot decode exactly",
                )
            })?;
        if injection.attempt().stage() != stage
            || injection.attempt().sequence() != action.expected_attempt_sequence()
            || return_record.source().stage() != stage
        {
            return Err(DelegatedLifecycleError::LifecycleConflict(
                "accepted report evidence belongs to a different stage or attempt",
            ));
        }
        let source_reference = ReportEvidenceReference::new(
            return_record.order(),
            return_record.source().record_id(),
            return_record.source().source_ref(),
            return_record.source().payload_hash(),
        )
        .map_err(|_| {
            DelegatedLifecycleError::LifecycleConflict(
                "accepted report evidence source reference is invalid",
            )
        })?;
        match stage {
            CanonicalStage::Implementation | CanonicalStage::Correction
                if injection.declares_stage_code_change_set_contract() => {
                super::code_change_evidence::decode_return(&injection, &records.iter().collect::<Vec<_>>(),
                    return_record.source().payload(), source_reference).map_err(|_| {
                    DelegatedLifecycleError::LifecycleConflict("이전에 채택한 코드 근거를 정확히 해석할 수 없습니다")
                })?;
            }
            CanonicalStage::Review if injection.declares_stage_review_finding_set_contract() => {
                decode_stage_review_finding_set_v1(
                    Some(return_record.source().payload()),
                    &injection.delegated_return_correlation_line(),
                    source_reference,
                )
                .map_err(|_| {
                    DelegatedLifecycleError::LifecycleConflict(
                        "prior accepted Stage 6 evidence cannot decode exactly",
                    )
                })?;
            }
            CanonicalStage::Implementation
            | CanonicalStage::Review
            | CanonicalStage::Correction => {
                // Historical accepted results predate typed report declarations.
            }
            _ => {}
        }
    }
    Ok(())
}

const fn is_accepted_report_evidence_judgment(
    stage: CanonicalStage,
    kind: JudgmentKind,
    next: NextDecision,
) -> bool {
    matches!(
        (stage, kind, next),
        (
            CanonicalStage::Implementation,
            JudgmentKind::AcceptedForReview,
            NextDecision::Enter(CanonicalStage::Review)
        ) | (
            CanonicalStage::Review,
            JudgmentKind::AcceptedFixList,
            NextDecision::Enter(CanonicalStage::Correction)
        ) | (
            CanonicalStage::Correction,
            JudgmentKind::AcceptedForTest,
            NextDecision::Enter(CanonicalStage::Verification)
        )
    )
}

fn stage_specific_report_retry(
    stage: CanonicalStage,
    kind: JudgmentKind,
    next: NextDecision,
) -> bool {
    next == NextDecision::RetryCurrent
        && matches!(
            (stage, kind),
            (CanonicalStage::Implementation, JudgmentKind::RetryCodegen)
                | (CanonicalStage::Review, JudgmentKind::RetryReview)
                | (CanonicalStage::Correction, JudgmentKind::RetryCorrection)
        )
}

#[cfg(test)]
mod c15_2_tests {
    use ody_domain::canonical_delegation::{
        CompleteDelegatedInjectionInput, DelegatedDispatchBoundary, DelegatedDispatchCorrelation,
        DispatchReservation, ReportInjectionContract, ResultReceivedUnjudged,
        RuntimeIdentityCandidate, LEGACY_STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT as STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT,
    };

    use super::*;

    fn stage_five_state() -> CycleState {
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
        waiting
            .resume_wait(WaitReason::UserApproval)
            .unwrap()
            .apply_judgment(
                JudgmentKind::Approved,
                "approved",
                NextDecision::Enter(CanonicalStage::ImplementationPlanning),
            )
            .unwrap()
            .next_state()
            .apply_judgment(
                JudgmentKind::AcceptedForCodegen,
                "implementation plan accepted",
                NextDecision::Enter(CanonicalStage::Implementation),
            )
            .unwrap()
            .next_state()
    }

    fn stage_five_injection() -> CompleteDelegatedInjection {
        stage_five_injection_for(STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT)
    }

    fn stage_five_injection_for(contract: &str) -> CompleteDelegatedInjection {
        CompleteDelegatedInjection::new_with_return_correlation(
            stage_five_state(),
            CompleteDelegatedInjectionInput {
                cycle_id: "c15-2-lifecycle".to_owned(),
                dispatch_id: "dispatch-stage5-1".to_owned(),
                target_role: CanonicalRole::Codegen,
                logical_agent_id: "code-agent-1".to_owned(),
                expected_logical_parent_id: "orchestra-1".to_owned(),
                expected_runtime_session_id: "runtime-session-1".to_owned(),
                expected_runtime_turn_id: "runtime-turn-1".to_owned(),
                purpose: "implement approved scope".to_owned(),
                relevant_context: "current canonical attempt".to_owned(),
                work_information: "apply the approved minimum patch".to_owned(),
                expected_output: contract.to_owned(),
                approved_scope: "one focused file".to_owned(),
                approval_evidence_record_id: "approval-1".to_owned(),
                orchestra_plan: "approved plan".to_owned(),
                orchestra_plan_revision: "plan-r1".to_owned(),
                orchestra_plan_record_id: "plan-1".to_owned(),
                stage_work_input: "implement the approved change".to_owned(),
                architecture_constraints: "dependencies point inward".to_owned(),
                existing_structure_constraints: "preserve existing callers".to_owned(),
                cautions: "do not infer worktree state".to_owned(),
                key_information: "return exact structured evidence".to_owned(),
                previous_judgment_record_id: "accepted-codegen-1".to_owned(),
                previous_next_decision: NextDecision::Enter(CanonicalStage::Implementation),
                report_contract: ReportInjectionContract::NotApplicable,
                success_criteria: "strict result decodes".to_owned(),
                stop_criteria: "stop on contract mismatch".to_owned(),
            },
        )
        .unwrap()
    }

    fn stage_five_result(payload: Vec<u8>) -> ResultReceivedUnjudged {
        stage_five_result_for(stage_five_injection(), payload)
    }

    fn stage_five_result_for(injection: CompleteDelegatedInjection, payload: Vec<u8>) -> ResultReceivedUnjudged {
        let reservation =
            DispatchReservation::new(injection.clone(), "injection-stage5-1").unwrap();
        let correlation = DelegatedDispatchCorrelation::new(
            injection.dispatch_id(),
            injection.expected_runtime_session_id(),
            injection.expected_runtime_turn_id(),
            "spawn_agent",
            "tool-stage5-1",
            injection.logical_agent_id(),
            Sha256Digest::of_payload(b"opaque input"),
        )
        .unwrap();
        let observed = reservation
            .observe_pre_tool_use(
                "pre-stage5-1",
                DelegatedDispatchBoundary::pre_tool_use(
                    correlation.clone(),
                    Sha256Digest::of_payload(b"pre raw"),
                ),
            )
            .unwrap();
        let pending = observed
            .correlate_post_tool_use(
                "post-stage5-1",
                DelegatedDispatchBoundary::post_tool_use(
                    correlation,
                    Sha256Digest::of_payload(b"post raw"),
                    "logical-task-stage5-1",
                    Sha256Digest::of_payload(b"post response"),
                )
                .unwrap(),
            )
            .unwrap();
        let runtime_session =
            ProvenanceRef::known("runtime_session_id", "runtime-session-1").unwrap();
        let child_turn =
            ProvenanceRef::known("child_runtime_turn_id", "runtime-child-turn-1").unwrap();
        let runtime_agent =
            ProvenanceRef::known("runtime_agent_id", "019f7062-fcce-7270-aa8b-97b61c8aba14")
                .unwrap();
        let bound = pending
            .bind_runtime(
                "binding-stage5-1",
                &RuntimeIdentityCandidate {
                    runtime_session_id: runtime_session.clone(),
                    child_runtime_turn_id: child_turn.clone(),
                    runtime_agent_id: runtime_agent.clone(),
                    runtime_agent_type: ProvenanceRef::known("runtime_agent_type", "default")
                        .unwrap(),
                },
            )
            .unwrap();
        bound
            .receive_return(
                "return-stage5-1",
                &runtime_session,
                &child_turn,
                &runtime_agent,
                payload,
            )
            .unwrap()
    }

    #[test]
    fn future_malformed_report_evidence_is_preserved_unjudged_and_permits_only_retry() {
        let malformed = b"future malformed Stage 5 evidence\n".to_vec();
        let result = stage_five_result(malformed.clone());

        assert_eq!(result.exact_payload(), malformed);
        assert!(
            validate_typed_judgment_mutation(
                &result,
                JudgmentKind::AcceptedForReview,
                NextDecision::Enter(CanonicalStage::Review),
            )
            .is_err()
        );
        assert!(
            validate_typed_judgment_mutation(
                &result,
                JudgmentKind::RetryReview,
                NextDecision::RetryCurrent,
            )
            .is_err()
        );
        validate_typed_judgment_mutation(
            &result,
            JudgmentKind::RetryCodegen,
            NextDecision::RetryCurrent,
        )
        .expect("the exact Stage 5 retry is the only permitted judgment");
        assert_eq!(result.exact_payload(), malformed);
    }

    #[test]
    fn explicit_unavailable_can_advance() {
        let payload = format!(
            "{}\nXAVI_STAGE_CODE_CHANGE_SET_V1\n{{\"schema\":\"xavi.stage-code-change-set.v1\",\"outcome\":\"unavailable\",\"unavailable_reason\":{{\"code\":\"binary-change\",\"detail\":\"binary change cannot be represented\"}},\"correction_bases\":[],\"files\":[]}}",
            stage_five_injection().delegated_return_correlation_line(),
        );
        let result = stage_five_result(payload.into_bytes());
        validate_typed_judgment_mutation(
            &result,
            JudgmentKind::AcceptedForReview,
            NextDecision::Enter(CanonicalStage::Review),
        )
        .expect("producer-declared unavailable is a valid positive branch");
    }

    #[test]
    fn new_instruction_accepts_binary_file_inventory_but_rejects_whole_set_loss() {
        let injection = stage_five_injection_for(ody_domain::canonical_delegation::STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT);
        assert_eq!(injection.stage_code_change_contract_version(), Some(ody_domain::project_report::StageCodeChangeVersion::V2));
        let body = serde_json::json!({"schema":"xavi.stage-code-change-set.v2","outcome":"changed",
            "unavailable_reason":null,"correction_bases":[],"files":[{"path":"assets/logo.png",
            "change_kind":"added","language":"binary","reason":"brand","before_sha256":null,
            "after_sha256":"a".repeat(64),"hunks":[],"diff_unavailable_reason":{"code":"binary-change","detail":"PNG"}}]});
        let payload = |header: &str, body: &serde_json::Value| format!("{}\n{header}\n{body}", injection.delegated_return_correlation_line()).into_bytes();
        let good = stage_five_result_for(injection.clone(), payload("XAVI_STAGE_CODE_CHANGE_SET_V2", &body));
        validate_typed_judgment_mutation(&good, JudgmentKind::AcceptedForReview,
            NextDecision::Enter(CanonicalStage::Review)).unwrap();
        let lost = serde_json::json!({"schema":"xavi.stage-code-change-set.v2","outcome":"unavailable",
            "unavailable_reason":{"code":"binary-change","detail":"PNG"},"correction_bases":[],"files":[]});
        for bad in [payload("XAVI_STAGE_CODE_CHANGE_SET_V2", &lost), payload("XAVI_STAGE_CODE_CHANGE_SET_V1", &body)] {
            let result = stage_five_result_for(injection.clone(), bad.clone());
            assert!(validate_typed_judgment_mutation(&result, JudgmentKind::AcceptedForReview,
                NextDecision::Enter(CanonicalStage::Review)).is_err());
            assert_eq!(result.exact_payload(), bad);
        }
    }
}

pub(super) fn validate_accepted_stage8_judgment(
    result: &ResultReceivedUnjudged,
    judgment: &StoredCanonicalSource,
    records: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<Stage8CheckMatrixOutcome> {
    let Some(PersistedCycleAction::Judgment(action)) = judgment.action() else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid("수락된 판단이 없습니다"));
    };
    let position = records.iter().position(|r| r == judgment).ok_or(
        DelegatedLifecycleError::PersistedLifecycleInvalid("수락된 판단이 이 정식 기록에 없습니다"))?;
    validate_typed_stage8_judgment(result, action.kind(), action.next(), &records[..position])
}

fn validate_typed_stage8_judgment(
    result: &ResultReceivedUnjudged,
    kind: JudgmentKind,
    next: NextDecision,
    records: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<Stage8CheckMatrixOutcome> {
    let matrix = super::selective_verification::validate_return_with_records(
        result.bound().reservation().injection(), result.exact_payload(), records).map_err(|_| {
        DelegatedLifecycleError::LifecycleConflict(
            "Stage 8 judgment requires the exact declared check matrix",
        )
    })?;
    let outcome = matrix.outcome();
    if !stage8_pair_with_input_review(result.bound().reservation().injection(), records, outcome, kind, next)? {
        return Err(DelegatedLifecycleError::LifecycleConflict(
            "Stage 8 judgment pair does not match the derived check-matrix outcome",
        ));
    }
    Ok(outcome)
}

fn validate_prospective_stage8_judgment(
    result: &ResultReceivedUnjudged,
    kind: JudgmentKind,
    next: NextDecision,
    records: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<()> {
    if super::selective_verification::managed::is_managed(result.bound().reservation().injection().stage_work_input()) {
        super::selective_verification::managed::input_review::require_reviewed(
            result.bound().reservation().injection(), records)
            .map_err(|_| DelegatedLifecycleError::LifecycleConflict("구형 영수증을 포함해 새 판단 전에 현재 루트가 새 입력을 검토해야 합니다"))?;
    }
    validate_recorded_stage8_judgment(result, kind, next, records)
}

fn validate_recorded_stage8_judgment(
    result: &ResultReceivedUnjudged,
    kind: JudgmentKind,
    next: NextDecision,
    records: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<()> {
    let retry = kind == JudgmentKind::RetryTest && next == NextDecision::RetryCurrent;
    let injection = result.bound().reservation().injection();
    if !injection.declares_stage8_check_matrix_contract() {
        return if retry {
            Ok(())
        } else {
            Err(DelegatedLifecycleError::LifecycleConflict(
                "an opaque historical Stage 8 return permits only RetryTest/RetryCurrent mutation",
            ))
        };
    }
    let Ok(matrix) = super::selective_verification::validate_return_with_records(injection, result.exact_payload(), records) else {
        return if retry {
            Ok(())
        } else {
            Err(DelegatedLifecycleError::LifecycleConflict(
                "a malformed declared Stage 8 return permits only RetryTest/RetryCurrent mutation",
            ))
        };
    };
    if stage8_pair_with_input_review(injection, records, matrix.outcome(), kind, next)? {
        Ok(())
    } else {
        Err(DelegatedLifecycleError::LifecycleConflict(
            "Stage 8 judgment pair does not match the derived check-matrix outcome",
        ))
    }
}

fn validate_persisted_typed_judgment_mutation(
    result: &ResultReceivedUnjudged,
    kind: JudgmentKind,
    next: NextDecision,
    records: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<()> {
    let injection = result.bound().reservation().injection();
    let stage = injection.attempt().stage();
    if matches!(
        stage,
        CanonicalStage::Implementation | CanonicalStage::Review | CanonicalStage::Correction
    ) && !injection.declares_stage_code_change_set_contract()
        && !injection.declares_stage_review_finding_set_contract()
    {
        // Historical injections predate the typed declaration and retain their exact replay.
        return Ok(());
    }
    if stage != CanonicalStage::Verification {
        return validate_typed_judgment_mutation(result, kind, next);
    }
    if kind == JudgmentKind::Failed && next == NextDecision::RemainBlocked {
        let injection = result.bound().reservation().injection();
        if !injection.declares_stage8_check_matrix_contract()
            || !matches!(
                super::selective_verification::validate_return_with_records(injection, result.exact_payload(), records).map(|matrix| matrix.outcome()),
                Ok(Stage8CheckMatrixOutcome::Fail)
            )
        {
            return Err(DelegatedLifecycleError::LifecycleConflict(
                "legacy Stage 8 Failed/RemainBlocked requires an exact declared FAIL matrix",
            ));
        }
        return Ok(());
    }
    validate_recorded_stage8_judgment(result, kind, next, records)
}

pub(super) fn stage8_pair_with_input_review(
    injection: &CompleteDelegatedInjection,
    records: &[StoredCanonicalSource],
    outcome: Stage8CheckMatrixOutcome,
    kind: JudgmentKind,
    next: NextDecision,
) -> DelegatedLifecycleResult<bool> {
    if super::selective_verification::managed::execution::uses_input_review(injection, records)
        .map_err(|_| DelegatedLifecycleError::LifecycleConflict("실행 영수증이 올바르지 않습니다"))?
    {
        super::selective_verification::managed::input_review::require_reviewed(injection, records)
            .map_err(|_| DelegatedLifecycleError::LifecycleConflict("이 반환을 판단하기 전에 현재 루트가 새 입력을 검토해야 합니다"))?;
    }
    if super::selective_verification::managed::is_managed(injection.stage_work_input())
        && super::selective_verification::managed::input_review::changed(injection, records)
            .map_err(|_| DelegatedLifecycleError::LifecycleConflict("입력 영향 검토가 올바르지 않습니다"))?
    {
        // An explicit changed task needs a new approved plan even if all old-task checks
        // had already passed. Preserve that PASS rather than inventing FAIL or rerunning it.
        return Ok(kind == JudgmentKind::VerificationPlanRevisionRequired
            && next == NextDecision::Enter(CanonicalStage::OrchestraPlan));
    }
    Ok(prospective_stage8_pair_is_valid(outcome, kind, next))
}

const fn prospective_stage8_pair_is_valid(
    outcome: Stage8CheckMatrixOutcome,
    kind: JudgmentKind,
    next: NextDecision,
) -> bool {
    matches!(
        (outcome, kind, next),
        (
            Stage8CheckMatrixOutcome::Pass,
            JudgmentKind::AcceptedForReport,
            NextDecision::Enter(CanonicalStage::ReportClose)
        ) | (
            Stage8CheckMatrixOutcome::Fail | Stage8CheckMatrixOutcome::Unrun,
            JudgmentKind::VerificationCorrectionRequired,
            NextDecision::Enter(CanonicalStage::Correction)
        ) | (
            Stage8CheckMatrixOutcome::Fail | Stage8CheckMatrixOutcome::Unrun,
            JudgmentKind::VerificationPlanRevisionRequired,
            NextDecision::Enter(CanonicalStage::OrchestraPlan)
        ) | (
            Stage8CheckMatrixOutcome::Fail | Stage8CheckMatrixOutcome::Unrun,
            JudgmentKind::RetryTest,
            NextDecision::RetryCurrent
        )
    )
}

fn is_adopted_orchestra_authority(
    source: &CanonicalSourceEnvelope,
    injection: &CompleteDelegatedInjection,
    owner: &CanonicalSourceEnvelope,
) -> bool {
    source.runtime().runtime_session_ref() == owner.runtime().runtime_session_ref()
        && source.runtime().runtime_turn_ref() == owner.runtime().runtime_turn_ref()
        && source.runtime().logical_agent_id().value()
            == Some(injection.expected_logical_parent_id())
        && matches!(source.runtime().runtime_agent_id(), ProvenanceRef::Unavailable)
        && matches!(source.runtime().parent_logical_agent_id(), ProvenanceRef::NotApplicable)
}

struct OperationalBoundary<'a> {
    injection: &'a CompleteDelegatedInjection,
    injection_record_id: &'a str,
    phase: DelegatedStageRuntimeRecoveryPhase,
    exact_lineage: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn validate_recovery_restart_source(
    prefix: &[StoredCanonicalSource],
    source: &CanonicalSourceEnvelope,
    state: CycleState,
    boundary: &OperationalBoundary<'_>,
    continuation: &StoredCanonicalSource,
    kind: JudgmentKind,
    rationale: &str,
) -> DelegatedLifecycleResult<()> {
    let injection = boundary.injection;
    let predecessor = prefix.len().checked_sub(2).and_then(|index| prefix.get(index)).ok_or(
        DelegatedLifecycleError::InvalidSource(
            "delegated recovery continuation lacks its direct predecessor",
        ),
    )?;
    let authority = latest_recovery_authority(prefix)?;
    let expected_related = recovery_restart_lineage(boundary, continuation.source().record_id());
    if !injection.attempt().matches_state(state)
        || !active_formal_owner_record_is_exact(prefix, prefix.len().saturating_sub(1))
        || continuation.action().is_some()
        || continuation.source().cycle_id() != injection.cycle_id()
        || continuation.source().stage() != injection.attempt().stage()
        || continuation.source().role() != CanonicalRole::User
        || continuation.source().kind() != CanonicalSourceKind::UserBoundary
        || continuation.source().payload().is_empty()
        || continuation.source().related_source_record_ids()
            != [predecessor.source().record_id().to_owned()]
        || source.cycle_id() != injection.cycle_id()
        || source.stage() != injection.attempt().stage()
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::OrchestraJudgment
        || source.payload() != continuation.source().payload()
        || source.captured_at() != continuation.source().captured_at()
        || source.related_source_record_ids() != expected_related
        || source.runtime().runtime_session_ref()
            != continuation.source().runtime().runtime_session_ref()
        || source.runtime().runtime_turn_ref() != continuation.source().runtime().runtime_turn_ref()
        || source.runtime().runtime_session_ref().value() != Some(authority.runtime_session_id())
        || source.runtime().logical_agent_id().value() != Some(authority.root_logical_agent_id())
        || authority.root_logical_agent_id() != injection.expected_logical_parent_id()
        || source.runtime().runtime_agent_id() != &ProvenanceRef::Unavailable
        || source.runtime().parent_logical_agent_id() != &ProvenanceRef::NotApplicable
        || kind != retry_judgment_kind(injection.attempt().stage())?
        || rationale
            != recovery_restart_rationale(boundary, continuation.source().record_id(), kind)
    {
        return Err(DelegatedLifecycleError::InvalidSource(
            "delegated recovery restart differs from its exact runtime phase or owner boundary",
        ));
    }
    Ok(())
}

fn retry_judgment_kind(stage: CanonicalStage) -> DelegatedLifecycleResult<JudgmentKind> {
    match stage {
        CanonicalStage::ImplementationPlanning => Ok(JudgmentKind::RetryPlanning),
        CanonicalStage::Implementation => Ok(JudgmentKind::RetryCodegen),
        CanonicalStage::Review => Ok(JudgmentKind::RetryReview),
        CanonicalStage::Correction => Ok(JudgmentKind::RetryCorrection),
        CanonicalStage::Verification => Ok(JudgmentKind::RetryTest),
        CanonicalStage::ReportClose => Ok(JudgmentKind::RetryReport),
        CanonicalStage::UserRequest
        | CanonicalStage::OrchestraPlan
        | CanonicalStage::UserApproval
        | CanonicalStage::FinalReport => Err(DelegatedLifecycleError::LifecycleConflict(
            "formal supersession requires an active delegated stage",
        )),
    }
}

fn recovery_restart_lineage(
    boundary: &OperationalBoundary<'_>,
    continuation_record_id: &str,
) -> Vec<String> {
    let mut lineage = boundary.exact_lineage.clone();
    lineage.push(continuation_record_id.to_owned());
    lineage
}

fn recovery_restart_rationale(
    boundary: &OperationalBoundary<'_>,
    continuation_record_id: &str,
    kind: JudgmentKind,
) -> String {
    format!(
        "new-formal-root recovery restarted incomplete delegated work: phase={}; dispatch_id={}; \
         injection_record_id={}; boundary_record_id={}; continuation_record_id={continuation_record_id}; \
         decision={kind:?}/RetryCurrent",
        recovery_phase_name(boundary.phase),
        boundary.injection.dispatch_id(),
        boundary.injection_record_id,
        boundary.exact_lineage.last().map_or(boundary.injection_record_id, String::as_str),
    )
}

const fn recovery_phase_name(phase: DelegatedStageRuntimeRecoveryPhase) -> &'static str {
    match phase {
        DelegatedStageRuntimeRecoveryPhase::DispatchReserved => "DispatchReserved",
        DelegatedStageRuntimeRecoveryPhase::DispatchPreObserved => "DispatchPreObserved",
        DelegatedStageRuntimeRecoveryPhase::RuntimeStartedAwaitingPost => {
            "RuntimeStartedAwaitingPost"
        }
        DelegatedStageRuntimeRecoveryPhase::EarlyStopReceivedAwaitingPost => {
            "EarlyStopReceivedAwaitingPost"
        }
        DelegatedStageRuntimeRecoveryPhase::DispatchPostObserved => "DispatchPostObserved",
        DelegatedStageRuntimeRecoveryPhase::RuntimeBound => "RuntimeBound",
        DelegatedStageRuntimeRecoveryPhase::FollowupPending => "FollowupPending",
    }
}

fn dispatch_timeout_judgment(
    prefix: &[StoredCanonicalSource],
    view: &DurableDelegatedLifecycleView,
    boundary: &OperationalBoundary<'_>,
    source_input: &CanonicalSourceInput,
    recovery: DispatchPreTimeoutRecovery,
) -> DelegatedLifecycleResult<OperationalInterruptionJudgment> {
    let deadline_unix_millis =
        dispatch_timeout_deadline(prefix, view, boundary, &recovery, &source_input.captured_at)?;
    let prior_interruptions = matching_operational_interruption_count(prefix, boundary);
    validate_prospective_operational_interruption_count(
        boundary.injection.attempt().stage(),
        prior_interruptions,
    )?;
    let retry_count =
        u32::try_from(prior_interruptions).ok().and_then(|count| count.checked_add(1)).ok_or(
            DelegatedLifecycleError::LifecycleConflict("dispatch timeout retry count overflowed"),
        )?;
    let injection = boundary.injection;
    let authority = latest_recovery_authority(prefix)?;
    if recovery.repository_root != authority.repository_root() {
        return Err(DelegatedLifecycleError::InvalidSource(
            "dispatch timeout repository differs from the latest durable authority",
        ));
    }
    let runtime_session_id = source_input
        .runtime
        .runtime_session_ref()
        .value()
        .ok_or(DelegatedLifecycleError::InvalidSource(
            "dispatch timeout recovery requires a known root runtime session",
        ))?
        .to_owned();
    let parent_runtime_turn_id = source_input
        .runtime
        .runtime_turn_ref()
        .value()
        .ok_or(DelegatedLifecycleError::InvalidSource(
            "dispatch timeout recovery requires a known root runtime turn",
        ))?
        .to_owned();
    let checkpoint = RuntimeInterruptionCheckpoint::new(RuntimeInterruptionCheckpointInput {
        cycle_id: injection.cycle_id().to_owned(),
        repository_root: recovery.repository_root,
        dispatch_id: injection.dispatch_id().to_owned(),
        injection_record_id: boundary.injection_record_id.to_owned(),
        stage: injection.attempt().stage(),
        recovery_phase: boundary.phase,
        interruption_class: RuntimeInterruptionClass::DeadlineExceeded,
        deadline_unix_millis,
        retry_count,
        last_error: recovery.last_error,
        exact_checkpoint_digest: Sha256Digest::of_payload(&recovery.exact_checkpoint),
        exact_checkpoint: recovery.exact_checkpoint,
        context: crate::runtime_interruption_checkpoint::RuntimeParentContext {
            runtime_session_id,
            parent_runtime_turn_id,
            captured_at: source_input.captured_at.clone(),
        },
    })
    .map_err(|_| {
        DelegatedLifecycleError::InvalidSource("dispatch timeout recovery checkpoint is invalid")
    })?;
    Ok(OperationalInterruptionJudgment::from_checkpoint(checkpoint))
}

fn dispatch_timeout_deadline(
    prefix: &[StoredCanonicalSource],
    view: &DurableDelegatedLifecycleView,
    boundary: &OperationalBoundary<'_>,
    recovery: &DispatchPreTimeoutRecovery,
    recovery_captured_at: &str,
) -> DelegatedLifecycleResult<u64> {
    let timeout_record_id = match (
        view,
        recovery.expected_pre_record_id.as_deref(),
        recovery.expected_tool_use_id.as_deref(),
    ) {
        (DurableDelegatedLifecycleView::DispatchReserved(_), None, None) => {
            boundary.injection_record_id
        }
        (DurableDelegatedLifecycleView::RuntimeBound(bound), None, None) => {
            bound.binding_record_id()
        }
        (DurableDelegatedLifecycleView::FollowupPending(pending), None, None) => {
            pending.post().or_else(|| pending.pre()).unwrap_or_else(|| pending.review()).record_id()
        }
        (DurableDelegatedLifecycleView::DispatchPreObserved(observed), Some(pre), Some(tool))
            if observed.pre_record_id() == pre
                && observed.boundary().correlation().tool_use_id() == tool =>
        {
            observed.pre_record_id()
        }
        (DurableDelegatedLifecycleView::DispatchPostObserved(pending), None, None) => {
            pending.post_record_id()
        }
        (DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(stopped), None, None) => {
            stopped.stop_record_id()
        }
        _ => {
            return Err(DelegatedLifecycleError::LifecycleConflict(
                "dispatch timeout recovery differs from the exact durable phase",
            ));
        }
    };
    let timeout_source = prefix
        .iter()
        .find(|record| record.source().record_id() == timeout_record_id)
        .ok_or(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "dispatch timeout recovery cannot find its durable boundary source",
        ))?;
    let boundary_millis = unix_nanos_millis(timeout_source.source().captured_at())?;
    let recovery_millis = unix_nanos_millis(recovery_captured_at)?;
    let deadline_unix_millis = boundary_millis.checked_add(DISPATCH_PRE_TIMEOUT_MILLIS).ok_or(
        DelegatedLifecycleError::LifecycleConflict(
            "dispatch timeout deadline calculation overflowed",
        ),
    )?;
    if recovery_millis < deadline_unix_millis {
        return Err(DelegatedLifecycleError::LifecycleConflict(
            "dispatch timeout recovery was requested before the fixed deadline",
        ));
    }
    Ok(deadline_unix_millis)
}

fn operational_boundary(
    view: &DurableDelegatedLifecycleView,
) -> DelegatedLifecycleResult<OperationalBoundary<'_>> {
    match view {
        DurableDelegatedLifecycleView::DispatchReserved(reservation) => {
            let injection_record_id = reservation.injection_record_id();
            Ok(OperationalBoundary {
                injection: reservation.injection(),
                injection_record_id,
                phase: DelegatedStageRuntimeRecoveryPhase::DispatchReserved,
                exact_lineage: vec![injection_record_id.to_owned()],
            })
        }
        DurableDelegatedLifecycleView::DispatchPreObserved(observed) => {
            let reservation = observed.reservation();
            Ok(OperationalBoundary {
                injection: reservation.injection(),
                injection_record_id: reservation.injection_record_id(),
                phase: DelegatedStageRuntimeRecoveryPhase::DispatchPreObserved,
                exact_lineage: vec![
                    reservation.injection_record_id().to_owned(),
                    observed.pre_record_id().to_owned(),
                ],
            })
        }
        DurableDelegatedLifecycleView::RuntimeStartedAwaitingPost(started) => {
            let reservation = started.observed_dispatch().reservation();
            Ok(OperationalBoundary {
                injection: reservation.injection(),
                injection_record_id: reservation.injection_record_id(),
                phase: DelegatedStageRuntimeRecoveryPhase::RuntimeStartedAwaitingPost,
                exact_lineage: vec![
                    reservation.injection_record_id().to_owned(),
                    started.start_record_id().to_owned(),
                ],
            })
        }
        DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(stopped) => {
            let reservation = stopped.observed_dispatch().reservation();
            Ok(OperationalBoundary {
                injection: reservation.injection(),
                injection_record_id: reservation.injection_record_id(),
                phase: DelegatedStageRuntimeRecoveryPhase::EarlyStopReceivedAwaitingPost,
                exact_lineage: vec![
                    reservation.injection_record_id().to_owned(),
                    stopped.stop_record_id().to_owned(),
                ],
            })
        }
        DurableDelegatedLifecycleView::DispatchPostObserved(pending) => {
            let reservation = pending.reservation();
            Ok(OperationalBoundary {
                injection: reservation.injection(),
                injection_record_id: reservation.injection_record_id(),
                phase: DelegatedStageRuntimeRecoveryPhase::DispatchPostObserved,
                exact_lineage: vec![
                    reservation.injection_record_id().to_owned(),
                    pending.post_record_id().to_owned(),
                ],
            })
        }
        DurableDelegatedLifecycleView::RuntimeBound(bound) => {
            let reservation = bound.reservation();
            Ok(OperationalBoundary {
                injection: reservation.injection(),
                injection_record_id: reservation.injection_record_id(),
                phase: DelegatedStageRuntimeRecoveryPhase::RuntimeBound,
                exact_lineage: vec![
                    reservation.injection_record_id().to_owned(),
                    bound.binding_record_id().to_owned(),
                ],
            })
        }
        DurableDelegatedLifecycleView::FollowupPending(pending) => {
            let reservation = pending.bound().reservation();
            let mut exact_lineage = vec![
                reservation.injection_record_id().to_owned(),
                pending.review().record_id().to_owned(),
            ];
            if let Some(pre) = pending.pre() {
                exact_lineage.push(pre.record_id().to_owned());
            }
            if let Some(post) = pending.post() {
                exact_lineage.push(post.record_id().to_owned());
            }
            Ok(OperationalBoundary {
                injection: reservation.injection(),
                injection_record_id: reservation.injection_record_id(),
                phase: DelegatedStageRuntimeRecoveryPhase::FollowupPending,
                exact_lineage,
            })
        }
        DurableDelegatedLifecycleView::AwaitingInjection(_)
        | DurableDelegatedLifecycleView::ResultReceivedUnjudged(_) => {
            Err(DelegatedLifecycleError::LifecycleConflict(
                "operational interruption requires an exact current runtime prefix without a return",
            ))
        }
    }
}

fn validate_operational_judgment_source(
    prefix: &[StoredCanonicalSource],
    source: &CanonicalSourceEnvelope,
    judgment: &OperationalInterruptionJudgment,
    boundary: &OperationalBoundary<'_>,
) -> DelegatedLifecycleResult<()> {
    let checkpoint = judgment.checkpoint();
    let injection = boundary.injection;
    let context = checkpoint.context();
    let authority = latest_recovery_authority(prefix)?;
    let boundary_record_id =
        boundary.exact_lineage.last().ok_or(DelegatedLifecycleError::InvalidSource(
            "operational interruption has no exact timeout boundary",
        ))?;
    let boundary_record = prefix
        .iter()
        .find(|record| record.source().record_id() == boundary_record_id)
        .ok_or(DelegatedLifecycleError::InvalidSource(
            "operational interruption exact timeout boundary is missing",
        ))?;
    let expected_deadline = unix_nanos_millis(boundary_record.source().captured_at())?
        .checked_add(DISPATCH_PRE_TIMEOUT_MILLIS)
        .ok_or(DelegatedLifecycleError::InvalidSource(
            "operational interruption deadline overflowed",
        ))?;
    let recovery_captured_at = unix_nanos_millis(source.captured_at())?;
    let exact_checkpoint_error =
        std::str::from_utf8(&checkpoint.exact_checkpoint).map_err(|_| {
            DelegatedLifecycleError::InvalidSource(
                "operational interruption checkpoint error is not exact UTF-8",
            )
        })?;
    if checkpoint.repository_root != authority.repository_root()
        || checkpoint.deadline_unix_millis() != expected_deadline
        || recovery_captured_at < expected_deadline
        || checkpoint.last_error() != exact_checkpoint_error
    {
        return Err(DelegatedLifecycleError::InvalidSource(
            "operational interruption repository, deadline, or exact checkpoint error differs from its producer boundary",
        ));
    }
    let exact_runtime_bound_handoff = boundary.phase
        != DelegatedStageRuntimeRecoveryPhase::RuntimeBound
        || prefix.last().is_some_and(|record| {
            record.action().is_none()
                && record.source().role() == CanonicalRole::User
                && record.source().kind() == CanonicalSourceKind::UserBoundary
                && record.source().runtime().runtime_session_ref().value()
                    == Some(context.runtime_session_id.as_str())
                && record.source().runtime().runtime_turn_ref().value()
                    == Some(context.parent_runtime_turn_id.as_str())
        });
    if checkpoint.cycle_id() != injection.cycle_id()
        || checkpoint.dispatch_id() != injection.dispatch_id()
        || checkpoint.injection_record_id() != boundary.injection_record_id
        || checkpoint.stage() != injection.attempt().stage()
        || checkpoint.recovery_phase() != boundary.phase
        || source.cycle_id() != injection.cycle_id()
        || source.stage() != injection.attempt().stage()
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::OrchestraJudgment
        || source.payload() != judgment.encode()
        || source.related_source_record_ids() != boundary.exact_lineage
        || source.captured_at() != context.captured_at
        || context.runtime_session_id != authority.runtime_session_id()
        || source.runtime().runtime_session_ref().value()
            != Some(context.runtime_session_id.as_str())
        || source.runtime().runtime_turn_ref().value()
            != Some(context.parent_runtime_turn_id.as_str())
        || source.runtime().logical_agent_id().value() != Some(authority.root_logical_agent_id())
        || authority.root_logical_agent_id() != injection.expected_logical_parent_id()
        || source.runtime().runtime_agent_id() != &ProvenanceRef::Unavailable
        || source.runtime().parent_logical_agent_id() != &ProvenanceRef::NotApplicable
        || !exact_runtime_bound_handoff
    {
        return Err(DelegatedLifecycleError::InvalidSource(
            "operational interruption checkpoint, context, payload, or latest-boundary lineage differs",
        ));
    }
    Ok(())
}

fn latest_recovery_authority(
    records: &[StoredCanonicalSource],
) -> DelegatedLifecycleResult<RecoveryAuthority> {
    exact_recovery_authority(records).map_err(|_| {
        DelegatedLifecycleError::InvalidSource(
            "operational interruption requires one exact durable recovery authority stream",
        )
    })
}

fn is_expected_orchestra_authority(
    source: &CanonicalSourceEnvelope,
    injection: &CompleteDelegatedInjection,
    require_exact_turn: bool,
) -> bool {
    source.runtime().runtime_session_ref().value() == Some(injection.expected_runtime_session_id())
        && if require_exact_turn {
            source.runtime().runtime_turn_ref().value()
                == Some(injection.expected_runtime_turn_id())
        } else {
            source.runtime().runtime_turn_ref().value().is_some()
        }
        && source.runtime().logical_agent_id().value()
            == Some(injection.expected_logical_parent_id())
        && matches!(source.runtime().runtime_agent_id(), ProvenanceRef::Unavailable)
        && matches!(source.runtime().parent_logical_agent_id(), ProvenanceRef::NotApplicable)
}

fn validate_persisted_delegated_judgment(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
    state: CycleState,
    reservations: &[DispatchReservation],
    results: &[ResultReceivedUnjudged],
) -> DelegatedLifecycleResult<()> {
    let Some(PersistedCycleAction::Judgment(action)) = record.action() else {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "active delegated state may only change through an orchestra judgment",
        ));
    };
    let attempt = DelegatedAttempt::from_active(state)?;
    let result = results
        .iter()
        .find(|result| {
            record
                .source()
                .related_source_record_ids()
                .first()
                .is_some_and(|id| id == result.return_record_id())
        })
        .ok_or(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "delegated judgment has no exact raw return",
        ))?;
    let reservation = reservations
        .iter()
        .find(|reservation| {
            reservation.injection_record_id() == result.bound().reservation().injection_record_id()
                && reservation.injection().attempt() == attempt
                && reservation.injection().state_fingerprint() == CycleStateFingerprint::of(state)
        })
        .ok_or(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "delegated result judgment has no exact dispatch reservation",
        ))?;
    validate_judgment_source(
        record.source(),
        result,
        action.kind() == JudgmentKind::RetryReport,
        prior,
    )
    .map_err(|_| {
        DelegatedLifecycleError::PersistedLifecycleInvalid(
            "delegated judgment does not consume only its exact raw return",
        )
    })?;
    if reservation.injection().stage_code_change_contract_version()
        == Some(ody_domain::project_report::StageCodeChangeVersion::V3)
    {
        validate_typed_judgment_with_evidence(result, action.kind(), action.next(), prior)?;
    }
    let delegated_stage = reservation.injection().attempt().stage();
    if delegated_stage == CanonicalStage::Verification
        || delegated_stage == CanonicalStage::ReportClose
    {
        validate_persisted_typed_judgment_mutation(result, action.kind(), action.next(), prior).map_err(
            |_| {
                DelegatedLifecycleError::PersistedLifecycleInvalid(
                    "typed delegated judgment does not match its exact result contract",
                )
            },
        )?;
    }
    Ok(())
}

fn has_ancestor(records: &[StoredCanonicalSource], start: &str, ancestor: &str) -> bool {
    let mut pending = vec![start.to_owned()];
    let mut visited = Vec::<String>::new();
    while let Some(record_id) = pending.pop() {
        if record_id == ancestor {
            return true;
        }
        if visited.iter().any(|visited_id| visited_id == &record_id) {
            continue;
        }
        visited.push(record_id.clone());
        let Some(record) = records.iter().find(|record| record.source().record_id() == record_id)
        else {
            return false;
        };
        pending.extend(record.source().related_source_record_ids().iter().cloned());
    }
    false
}

fn find_record<'a>(
    records: &'a [StoredCanonicalSource],
    record_id: &str,
) -> DelegatedLifecycleResult<&'a StoredCanonicalSource> {
    records
        .iter()
        .find(|record| record.source().record_id() == record_id)
        .ok_or(DelegatedLifecycleError::InvalidSource("required related source record is missing"))
}

/// Dispatch capability issued only after exact injection commit and readback.
#[derive(Debug, PartialEq, Eq)]
pub struct DurableDispatchReservation {
    reservation: DispatchReservation,
}

impl DurableDispatchReservation {
    fn new(reservation: DispatchReservation) -> Self {
        Self { reservation }
    }

    fn contract(&self) -> &DispatchReservation {
        &self.reservation
    }

    /// Returns the exact committed injection contract.
    #[must_use]
    pub const fn injection(&self) -> &CompleteDelegatedInjection {
        self.reservation.injection()
    }

    /// Returns the durable injection source record identity.
    #[must_use]
    pub fn injection_record_id(&self) -> &str {
        self.reservation.injection_record_id()
    }

    /// Returns the exact committed injection payload hash.
    #[must_use]
    pub const fn injection_hash(&self) -> ody_domain::canonical_evidence::Sha256Digest {
        self.reservation.injection_hash()
    }
}

#[cfg(test)]
pub(crate) fn durable_dispatch_reservation_for_test(
    injection: CompleteDelegatedInjection,
    injection_record_id: &str,
) -> Result<DurableDispatchReservation, DelegationError> {
    Ok(DurableDispatchReservation::new(DispatchReservation::new(injection, injection_record_id)?))
}

/// Durable selected-tool phase returned after exact append/readback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DurableDelegatedDispatchBoundary {
    /// Selected Pre is durable and awaits Post.
    PreObserved(Box<ObservedDelegatedDispatch>),
    /// Selected Post is correlated and awaits Start.
    PostObserved(Box<PendingDelegatedDispatch>),
}

/// Result of a durable selected Pre/Post boundary append.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedDispatchBoundaryAppend {
    receipt: CanonicalCommitReceipt,
    boundary: DurableDelegatedDispatchBoundary,
}

impl DelegatedDispatchBoundaryAppend {
    fn pre(receipt: CanonicalCommitReceipt, observed: ObservedDelegatedDispatch) -> Self {
        Self {
            receipt,
            boundary: DurableDelegatedDispatchBoundary::PreObserved(Box::new(observed)),
        }
    }

    fn post(receipt: CanonicalCommitReceipt, pending: PendingDelegatedDispatch) -> Self {
        Self {
            receipt,
            boundary: DurableDelegatedDispatchBoundary::PostObserved(Box::new(pending)),
        }
    }

    /// Returns the exact append or replay receipt.
    #[must_use]
    pub const fn receipt(&self) -> CanonicalCommitReceipt {
        self.receipt
    }

    /// Returns the durable selected-tool phase.
    #[must_use]
    pub const fn boundary(&self) -> &DurableDelegatedDispatchBoundary {
        &self.boundary
    }

    /// Splits the append result into receipt and durable phase.
    #[must_use]
    pub fn into_parts(self) -> (CanonicalCommitReceipt, DurableDelegatedDispatchBoundary) {
        (self.receipt, self.boundary)
    }
}

/// Result of a durable early runtime-Start append.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeStartAppend {
    receipt: CanonicalCommitReceipt,
    started: ObservedRuntimeStart,
}

impl RuntimeStartAppend {
    /// Returns the exact append or replay receipt.
    #[must_use]
    pub const fn receipt(&self) -> CanonicalCommitReceipt {
        self.receipt
    }

    /// Returns the validated early runtime Start.
    #[must_use]
    pub const fn started(&self) -> &ObservedRuntimeStart {
        &self.started
    }

    /// Splits the result into its receipt and validated runtime Start.
    #[must_use]
    pub fn into_parts(self) -> (CanonicalCommitReceipt, ObservedRuntimeStart) {
        (self.receipt, self.started)
    }
}

/// Result of a durable early runtime-Stop append.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EarlyStopAppend {
    receipt: CanonicalCommitReceipt,
    stopped: ObservedEarlyStop,
}

impl EarlyStopAppend {
    /// Returns the exact append or replay receipt.
    #[must_use]
    pub const fn receipt(&self) -> CanonicalCommitReceipt {
        self.receipt
    }

    /// Returns the validated early runtime Stop.
    #[must_use]
    pub const fn stopped(&self) -> &ObservedEarlyStop {
        &self.stopped
    }

    /// Splits the result into its receipt and validated early Stop.
    #[must_use]
    pub fn into_parts(self) -> (CanonicalCommitReceipt, ObservedEarlyStop) {
        (self.receipt, self.stopped)
    }
}

/// Result of a durable complete-injection append.
#[derive(Debug, PartialEq, Eq)]
pub struct DispatchReservationAppend {
    receipt: CanonicalCommitReceipt,
    reservation: DurableDispatchReservation,
}

impl DispatchReservationAppend {
    /// Returns the exact append or replay receipt.
    #[must_use]
    pub const fn receipt(&self) -> CanonicalCommitReceipt {
        self.receipt
    }

    /// Returns dispatch permission bound to the durable injection source.
    #[must_use]
    pub const fn reservation(&self) -> &DurableDispatchReservation {
        &self.reservation
    }

    /// Splits the result into its receipt and dispatch permission.
    #[must_use]
    pub fn into_parts(self) -> (CanonicalCommitReceipt, DurableDispatchReservation) {
        (self.receipt, self.reservation)
    }
}

/// Result of a durable runtime-identity binding append.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeBindingAppend {
    receipt: CanonicalCommitReceipt,
    bound: RuntimeBoundDispatch,
}

impl RuntimeBindingAppend {
    /// Returns the exact append or replay receipt.
    #[must_use]
    pub const fn receipt(&self) -> CanonicalCommitReceipt {
        self.receipt
    }

    /// Returns the validated runtime-bound dispatch.
    #[must_use]
    pub const fn bound(&self) -> &RuntimeBoundDispatch {
        &self.bound
    }

    /// Splits the result into its receipt and bound dispatch.
    #[must_use]
    pub fn into_parts(self) -> (CanonicalCommitReceipt, RuntimeBoundDispatch) {
        (self.receipt, self.bound)
    }
}

/// Result of a durable exact raw-return append.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentReturnAppend {
    receipt: CanonicalCommitReceipt,
    result: ResultReceivedUnjudged,
}

impl AgentReturnAppend {
    /// Returns the exact append or replay receipt.
    #[must_use]
    pub const fn receipt(&self) -> CanonicalCommitReceipt {
        self.receipt
    }

    /// Returns the durable but explicitly unjudged raw return.
    #[must_use]
    pub const fn result(&self) -> &ResultReceivedUnjudged {
        &self.result
    }

    /// Splits the result into its receipt and unjudged return.
    #[must_use]
    pub fn into_parts(self) -> (CanonicalCommitReceipt, ResultReceivedUnjudged) {
        (self.receipt, self.result)
    }
}

fn operational_interruption_transition(
    stage: CanonicalStage,
    retry_count: u32,
) -> (JudgmentKind, NextDecision) {
    if retry_count == 1 {
        let kind = match stage {
            CanonicalStage::ImplementationPlanning => JudgmentKind::RetryPlanning,
            CanonicalStage::Implementation => JudgmentKind::RetryCodegen,
            CanonicalStage::Review => JudgmentKind::RetryReview,
            CanonicalStage::Correction => JudgmentKind::RetryCorrection,
            CanonicalStage::Verification => JudgmentKind::RetryTest,
            CanonicalStage::ReportClose => JudgmentKind::RetryReport,
            _ => unreachable!("runtime interruption checkpoint accepts only delegated stages"),
        };
        return (kind, NextDecision::RetryCurrent);
    }
    let kind = if stage == CanonicalStage::Verification {
        JudgmentKind::Failed
    } else {
        JudgmentKind::Rejected
    };
    (kind, NextDecision::RemainBlocked)
}

fn matching_operational_interruption_count(
    prefix: &[StoredCanonicalSource],
    boundary: &OperationalBoundary<'_>,
) -> usize {
    prefix
        .iter()
        .filter(|record| {
            matches!(record.action(), Some(PersistedCycleAction::Judgment(_)))
                && OperationalInterruptionJudgment::decode(record.source().payload()).is_ok_and(
                    |prior| {
                        prior.checkpoint().dispatch_id() == boundary.injection.dispatch_id()
                            && prior.checkpoint().injection_record_id()
                                == boundary.injection_record_id
                            && prior.checkpoint().recovery_phase() == boundary.phase
                    },
                )
        })
        .count()
}

fn validate_prospective_operational_interruption_count(
    stage: CanonicalStage,
    prior_interruptions: usize,
) -> DelegatedLifecycleResult<()> {
    if stage == CanonicalStage::Verification && prior_interruptions != 0 {
        return Err(DelegatedLifecycleError::LifecycleConflict(
            "a prospective Stage 8 operational interruption permits only the first exact-boundary retry",
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn validate_persisted_stage8_record_for_test(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
    before: CycleState,
    result: &ResultReceivedUnjudged,
    action_bytes: &[u8],
) -> DelegatedLifecycleResult<CycleState> {
    let decoded_action = PersistedCycleAction::decode(action_bytes).map_err(|_| {
        DelegatedLifecycleError::PersistedLifecycleInvalid(
            "persisted Stage 8 judgment action bytes are malformed",
        )
    })?;
    if record.action() != Some(&decoded_action) {
        return Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "persisted Stage 8 judgment action bytes differ from the stored action",
        ));
    }
    record.validate_direct_lineage(prior).map_err(|_| {
        DelegatedLifecycleError::PersistedLifecycleInvalid(
            "persisted Stage 8 judgment direct lineage is invalid",
        )
    })?;
    let after = record.validate_replay(before).map_err(|_| {
        DelegatedLifecycleError::PersistedLifecycleInvalid(
            "persisted Stage 8 judgment fingerprints or replay are invalid",
        )
    })?;
    validate_persisted_delegated_judgment(
        record,
        prior,
        before,
        std::slice::from_ref(result.bound().reservation()),
        std::slice::from_ref(result),
    )?;
    Ok(after)
}

#[cfg(test)]
pub(crate) fn validate_stage8_judgment_before_commit_for_test(
    evidence: &CanonicalEvidenceService,
    state: CycleState,
    expected_previous_order: u64,
    source: CanonicalSourceEnvelope,
    result: &ResultReceivedUnjudged,
    kind: JudgmentKind,
    next: NextDecision,
) -> DelegatedLifecycleResult<()> {
    validate_typed_judgment_mutation(result, kind, next)?;
    evidence.append_delegated_judgment(
        state,
        expected_previous_order,
        source,
        kind,
        "focused Stage 8 judgment",
        next,
    )?;
    Ok(())
}

#[cfg(test)]
pub(crate) fn prospective_operational_interruption_transition_for_test(
    stage: CanonicalStage,
    prior_interruptions: usize,
) -> DelegatedLifecycleResult<(JudgmentKind, NextDecision)> {
    validate_prospective_operational_interruption_count(stage, prior_interruptions)?;
    let retry_count =
        u32::try_from(prior_interruptions).ok().and_then(|count| count.checked_add(1)).ok_or(
            DelegatedLifecycleError::LifecycleConflict("dispatch timeout retry count overflowed"),
        )?;
    Ok(operational_interruption_transition(stage, retry_count))
}

#[cfg(test)]
pub(crate) fn persisted_operational_interruption_transition_for_test(
    stage: CanonicalStage,
    retry_count: u32,
) -> (JudgmentKind, NextDecision) {
    operational_interruption_transition(stage, retry_count)
}

fn validate_recovery_text(_field: &'static str, value: &str) -> DelegatedLifecycleResult<()> {
    if value.trim().is_empty() || value.contains('\0') {
        Err(DelegatedLifecycleError::InvalidSource(
            "dispatch Pre timeout recovery contains an invalid required field",
        ))
    } else {
        Ok(())
    }
}

fn unix_nanos_millis(value: &str) -> DelegatedLifecycleResult<u64> {
    let nanos = value
        .strip_prefix("unix-nanos:")
        .ok_or(DelegatedLifecycleError::InvalidSource(
            "dispatch timeout recovery requires unix-nanos timestamps",
        ))?
        .parse::<u128>()
        .map_err(|_| {
            DelegatedLifecycleError::InvalidSource(
                "dispatch timeout recovery timestamp is malformed",
            )
        })?;
    u64::try_from(nanos / 1_000_000).map_err(|_| {
        DelegatedLifecycleError::InvalidSource(
            "dispatch timeout recovery timestamp does not fit Unix milliseconds",
        )
    })
}

fn operational_interruption_rationale(
    checkpoint: &RuntimeInterruptionCheckpoint,
    kind: JudgmentKind,
    next: NextDecision,
) -> String {
    format!(
        "confirmed runtime interruption: stage={}; phase={}; class={}; \
         deadline_unix_millis={}; retry_count={}; checkpoint_sha256={}; \
         decision={kind:?}/{next:?}; last_error={}",
        checkpoint.stage().number(),
        operational_phase_name(checkpoint.recovery_phase()),
        operational_class_name(checkpoint.interruption_class()),
        checkpoint.deadline_unix_millis(),
        checkpoint.retry_count(),
        checkpoint.exact_checkpoint_digest(),
        checkpoint.last_error(),
    )
}

const fn operational_phase_name(phase: DelegatedStageRuntimeRecoveryPhase) -> &'static str {
    match phase {
        DelegatedStageRuntimeRecoveryPhase::DispatchReserved => "dispatch_reserved",
        DelegatedStageRuntimeRecoveryPhase::DispatchPreObserved => "dispatch_pre_observed",
        DelegatedStageRuntimeRecoveryPhase::RuntimeStartedAwaitingPost => {
            "runtime_started_awaiting_post"
        }
        DelegatedStageRuntimeRecoveryPhase::EarlyStopReceivedAwaitingPost => {
            "early_stop_received_awaiting_post"
        }
        DelegatedStageRuntimeRecoveryPhase::DispatchPostObserved => "dispatch_post_observed",
        DelegatedStageRuntimeRecoveryPhase::RuntimeBound => "runtime_bound",
        DelegatedStageRuntimeRecoveryPhase::FollowupPending => "followup_pending",
    }
}

const fn operational_class_name(class: RuntimeInterruptionClass) -> &'static str {
    match class {
        RuntimeInterruptionClass::DeadlineExceeded => "deadline_exceeded",
        RuntimeInterruptionClass::RootProcessExited => "root_process_exited",
        RuntimeInterruptionClass::ChildProcessExited => "child_process_exited",
    }
}

const fn operational_judgment_kind_code(kind: JudgmentKind) -> u8 {
    match kind {
        JudgmentKind::RetryPlanning => 1,
        JudgmentKind::RetryCodegen => 2,
        JudgmentKind::RetryReview => 3,
        JudgmentKind::RetryCorrection => 4,
        JudgmentKind::RetryTest => 5,
        JudgmentKind::RetryReport => 6,
        JudgmentKind::Rejected => 7,
        JudgmentKind::Failed => 8,
        _ => 0,
    }
}

fn operational_judgment_kind_from_code(code: u8) -> DelegatedLifecycleResult<JudgmentKind> {
    match code {
        1 => Ok(JudgmentKind::RetryPlanning),
        2 => Ok(JudgmentKind::RetryCodegen),
        3 => Ok(JudgmentKind::RetryReview),
        4 => Ok(JudgmentKind::RetryCorrection),
        5 => Ok(JudgmentKind::RetryTest),
        6 => Ok(JudgmentKind::RetryReport),
        7 => Ok(JudgmentKind::Rejected),
        8 => Ok(JudgmentKind::Failed),
        _ => Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "operational interruption judgment kind code is invalid",
        )),
    }
}

const fn operational_next_code(next: NextDecision) -> u8 {
    match next {
        NextDecision::RetryCurrent => 1,
        NextDecision::RemainBlocked => 2,
        _ => 0,
    }
}

fn operational_next_from_code(code: u8) -> DelegatedLifecycleResult<NextDecision> {
    match code {
        1 => Ok(NextDecision::RetryCurrent),
        2 => Ok(NextDecision::RemainBlocked),
        _ => Err(DelegatedLifecycleError::PersistedLifecycleInvalid(
            "operational interruption next-decision code is invalid",
        )),
    }
}

fn encode_operational_bytes(output: &mut Vec<u8>, value: &[u8]) {
    let length = u64::try_from(value.len()).expect("operational payload 필드 길이 fits u64");
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value);
}

struct OperationalJudgmentReader<'a> {
    bytes: &'a [u8],
    cursor: usize,
}

impl<'a> OperationalJudgmentReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, cursor: 0 }
    }

    fn read_exact(&mut self, length: usize) -> DelegatedLifecycleResult<&'a [u8]> {
        let end = self.cursor.checked_add(length).ok_or(
            DelegatedLifecycleError::PersistedLifecycleInvalid(
                "operational interruption judgment length overflow",
            ),
        )?;
        let value = self.bytes.get(self.cursor..end).ok_or(
            DelegatedLifecycleError::PersistedLifecycleInvalid(
                "operational interruption judgment is truncated",
            ),
        )?;
        self.cursor = end;
        Ok(value)
    }

    fn read_u8(&mut self) -> DelegatedLifecycleResult<u8> {
        self.read_exact(1)?.first().copied().ok_or(
            DelegatedLifecycleError::PersistedLifecycleInvalid(
                "operational interruption judgment is truncated",
            ),
        )
    }

    fn read_u64(&mut self) -> DelegatedLifecycleResult<u64> {
        let bytes: [u8; 8] = self.read_exact(8)?.try_into().map_err(|_| {
            DelegatedLifecycleError::PersistedLifecycleInvalid(
                "operational interruption judgment length is malformed",
            )
        })?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn read_bytes(&mut self) -> DelegatedLifecycleResult<Vec<u8>> {
        let length = usize::try_from(self.read_u64()?).map_err(|_| {
            DelegatedLifecycleError::PersistedLifecycleInvalid(
                "operational interruption judgment field is too large",
            )
        })?;
        Ok(self.read_exact(length)?.to_vec())
    }

    fn read_string(&mut self) -> DelegatedLifecycleResult<String> {
        String::from_utf8(self.read_bytes()?).map_err(|_| {
            DelegatedLifecycleError::PersistedLifecycleInvalid(
                "operational interruption rationale is not UTF-8",
            )
        })
    }

    const fn is_finished(&self) -> bool {
        self.cursor == self.bytes.len()
    }
}

/// Delegated lifecycle application failure.
#[derive(Debug)]
pub enum DelegatedLifecycleError {
    /// A provider-neutral delegated contract rejected the input.
    Delegation(DelegationError),
    /// The exact evidence service rejected persistence or replay.
    Evidence(CanonicalEvidenceServiceError),
    /// Exact source metadata or lineage does not match its typed phase.
    InvalidSource(&'static str),
    /// The requested mutation is illegal for the durable lifecycle phase.
    LifecycleConflict(&'static str),
    /// Another append advanced the snapshot before this mutation could begin.
    StaleSnapshot,
    /// The supplied state differs from independently replayed durable state.
    PersistedStateMismatch,
    /// The persisted lifecycle source stream is malformed or ambiguous.
    PersistedLifecycleInvalid(&'static str),
    /// An otherwise valid followup would replace an actual verification failure with success.
    FollowupWouldReplaceActualFailure,
    /// The transition returned after commit differed from the prevalidated judgment.
    JudgmentTransitionMismatch,
}

impl From<DelegationError> for DelegatedLifecycleError {
    fn from(error: DelegationError) -> Self {
        Self::Delegation(error)
    }
}

impl From<CanonicalEvidenceServiceError> for DelegatedLifecycleError {
    fn from(error: CanonicalEvidenceServiceError) -> Self {
        Self::Evidence(error)
    }
}

impl fmt::Display for DelegatedLifecycleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Delegation(error) => write!(formatter, "delegated contract failed: {error}"),
            Self::Evidence(error) => write!(formatter, "delegated evidence failed: {error}"),
            Self::InvalidSource(detail) => write!(formatter, "invalid delegated source: {detail}"),
            Self::LifecycleConflict(detail) => {
                write!(formatter, "delegated lifecycle conflict: {detail}")
            }
            Self::StaleSnapshot => formatter.write_str(
                "delegated lifecycle conflict: expected previous order does not match the durable snapshot",
            ),
            Self::PersistedStateMismatch => {
                formatter.write_str("supplied state differs from durable cycle replay")
            }
            Self::PersistedLifecycleInvalid(detail) => {
                write!(formatter, "persisted delegated lifecycle is invalid: {detail}")
            }
            Self::FollowupWouldReplaceActualFailure => formatter.write_str(
                "a followup cannot replace an actual Stage 8 FAIL with PASS in the same attempt",
            ),
            Self::JudgmentTransitionMismatch => formatter
                .write_str("persisted delegated judgment transition differs from validation"),
        }
    }
}

impl std::error::Error for DelegatedLifecycleError {}

/// Delegated lifecycle result type.
pub type DelegatedLifecycleResult<T> = Result<T, DelegatedLifecycleError>;

#[cfg(test)]
#[path = "case2_stage8_recovery_20261023.rs"]
mod case2_stage8_recovery_20261023;
