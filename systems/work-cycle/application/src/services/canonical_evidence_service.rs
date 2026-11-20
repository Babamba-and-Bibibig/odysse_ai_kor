//! Append, exact-readback, and replay use cases for canonical source evidence.

use std::fmt;

use ody_domain::canonical_cycle::{
    CanonicalStage, CycleState, JudgmentKind, NextDecision, StateTransition, TransitionError, WaitReason,
};
use ody_domain::canonical_delegation::{
    DelegatedDispatchBoundary, EarlyStopBoundary, RuntimeStartBoundary,
};
use ody_domain::canonical_evidence::{
    CanonicalSourceEnvelope, EvidenceValidationError, PersistedControlKind, PersistedCycleAction,
    ReplayActionError,
};
use ody_domain::project_history_hash::{CanonicalPrefixRecordV1, CanonicalPrefixV1};

use crate::ports::canonical_evidence_store::{
    CanonicalCommitReceipt, CanonicalCommitValidationError, CanonicalEvidenceStore,
    CanonicalPrefixSnapshotReader, CanonicalSourceCommit, CanonicalStoreError,
    StoredCanonicalSource, is_active_delegated_stage, is_close_lifecycle_source,
    is_close_lifecycle_state, is_delegated_lifecycle_source,
};

/// One stable canonical-store snapshot and the state replayed from exactly those records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalCycleSnapshot {
    records: Vec<StoredCanonicalSource>,
    state: CycleState,
    stage_changes: Vec<(u64, CanonicalStage)>,
    decision_orders: Vec<usize>,
}

fn observed_nanoseconds(start: &str, end: &str) -> Option<u128> {
    let parse = |value: &str| value.strip_prefix("unix-nanos:")?.parse::<u128>().ok();
    parse(end)?.checked_sub(parse(start)?)
}

impl CanonicalCycleSnapshot {
    /// Validates and replays owned records without consulting storage again.
    /// Storage adapters must additionally verify their schema and same-read cycle head.
    /// This does not assert that a later independent read has the same authority.
    ///
    /// # Errors
    /// Returns the existing replay or lineage error; no unchecked state can be supplied.
    pub fn replay(records: Vec<StoredCanonicalSource>) -> CanonicalEvidenceServiceResult<Self> {
        let mut stage_changes = Vec::new();
        let mut decision_orders = Vec::new();
        let state = {
            let _memo = super::delegated_lifecycle_service::DelegatedValidationMemoFrame::enter(&records);
            replay_ordered_records_uncached(&records, |row, before, after| {
                let order = row.order().get();
                if matches!(row.action(), Some(PersistedCycleAction::Judgment(_) | PersistedCycleAction::WaitResume(_)))
                    || matches!(row.action(), Some(PersistedCycleAction::Control(control))
                        if matches!(control.kind(), PersistedControlKind::VerificationInputReview
                            | PersistedControlKind::PermissionDecision | PersistedControlKind::DelegatedRestriction
                            | PersistedControlKind::OperationalFailureReview))
                {
                    decision_orders.push((order - 1) as usize);
                }
                if let Some(stage) = after.current_stage()
                    && before.current_stage() != Some(stage)
                {
                    stage_changes.push((order, stage));
                }
            })?
        };
        Ok(Self { records, state, stage_changes, decision_orders })
    }

    /// Returns actual stage changes strictly after the supplied canonical record order.
    pub fn stage_changes_after(&self, order: u64) -> impl Iterator<Item = CanonicalStage> + '_ {
        let first = self.stage_changes.partition_point(|(at, _)| *at <= order);
        self.stage_changes[first..].iter().map(|(_, stage)| *stage)
    }

    /// Returns validated judgments and substantive root decisions after a delivered canonical order.
    pub fn report_decisions_after(&self, order: u64) -> impl DoubleEndedIterator<Item = &StoredCanonicalSource> + ExactSizeIterator {
        let first = self.decision_orders.partition_point(|&index| (index as u64) < order);
        self.decision_orders[first..].iter().map(|&index| &self.records[index])
    }

    /// Returns exact records in canonical store order.
    #[must_use]
    pub fn records(&self) -> &[StoredCanonicalSource] {
        &self.records
    }

    /// Returns the state replayed from the same exact records.
    #[must_use]
    pub const fn state(&self) -> CycleState {
        self.state
    }

    /// Consumes the snapshot and returns its exact records.
    #[must_use]
    pub fn into_records(self) -> Vec<StoredCanonicalSource> {
        self.records
    }

    /// Projects stored observation intervals without treating them as execution or delivery times.
    #[must_use]
    pub fn observed_timing(&self) -> serde_json::Value {
        use serde_json::json;
        use ody_domain::canonical_evidence::CanonicalSourceKind;
        let point = |record: &StoredCanonicalSource| json!({
            "record_id": record.source().record_id(), "record_order": record.order().get(),
            "captured_at": record.source().captured_at(),
        });
        let first = self.records.iter().find(|record| record.source().stage().number() == 1
            && record.source().kind() == CanonicalSourceKind::UserBoundary);
        let last = self.records.last();
        let mut waits = Vec::new();
        let mut pending = None;
        let mut total = Some(0_u128);
        for record in &self.records {
            if matches!(record.action(), Some(PersistedCycleAction::Judgment(action))
                if matches!(action.next(), NextDecision::Wait { reason: WaitReason::UserApproval, .. }))
            {
                waits.push(json!({"start": point(record), "end": null, "elapsed_nanoseconds": null}));
                pending = Some((waits.len() - 1, record.source().captured_at()));
            } else if matches!(record.action(), Some(PersistedCycleAction::WaitResume(action))
                if action.reason() == WaitReason::UserApproval)
            {
                if let Some((index, start)) = pending.take() {
                    let elapsed = observed_nanoseconds(start, record.source().captured_at());
                    waits[index]["end"] = point(record);
                    waits[index]["elapsed_nanoseconds"] = json!(elapsed.map(|value| value.to_string()));
                    total = total.zip(elapsed).and_then(|(sum, elapsed)| sum.checked_add(elapsed));
                }
            }
        }
        if waits.is_empty() || waits.iter().any(|wait| wait["end"].is_null()) { total = None; }
        json!({
            "basis": "canonical captured_at; nanoseconds are decimal strings",
            "request": first.map(point), "cutoff": last.map(point),
            "request_to_cutoff_nanoseconds": first.zip(last).and_then(|(start, end)|
                observed_nanoseconds(start.source().captured_at(), end.source().captured_at()))
                .map(|value| value.to_string()),
            "stage3_approval_waits": waits,
            "stage3_approval_wait_nanoseconds": total.map(|value| value.to_string()),
            "scope_note": "Stored request-to-cutoff and Stage3 wait observations only. Final response delivery, host approval decisions, program execution and HTTP timing are not measured here. Token usage retains its own canonical cutoff and provider observation time.",
        })
    }

    /// Replays the exact state immediately before one stored source in this same snapshot.
    ///
    /// # Errors
    /// Returns an error when the supplied order/identity does not select the exact snapshot row or
    /// when its validated prefix cannot replay.
    pub fn replay_before_source(
        &self,
        order: std::num::NonZeroU64,
        record_id: &str,
    ) -> CanonicalEvidenceServiceResult<CycleState> {
        let index = usize::try_from(order.get() - 1)
            .map_err(|_| CanonicalEvidenceServiceError::ExactReadbackMismatch)?;
        if !matches!(
            self.records.get(index),
            Some(record) if record.order() == order && record.source().record_id() == record_id
        ) {
            return Err(CanonicalEvidenceServiceError::ExactReadbackMismatch);
        }
        replay_ordered_records(&self.records[..index])
    }
}

/// Computes D0/Dn from one exact read-only snapshot.
pub struct CanonicalPrefixReadService {
    reader: Box<dyn CanonicalPrefixSnapshotReader>,
}

impl CanonicalPrefixReadService {
    /// Creates the use case.
    #[must_use]
    pub fn new(reader: impl CanonicalPrefixSnapshotReader + 'static) -> Self {
        Self { reader: Box::new(reader) }
    }

    /// Reads through the exact anchor and returns its prefix.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid cycle ID, store failure, or mismatched snapshot anchor.
    pub fn read_prefix(
        &self,
        logical_cycle_id: &str,
        anchor_order: std::num::NonZeroU64,
        anchor_record_id: &str,
    ) -> CanonicalEvidenceServiceResult<CanonicalPrefixV1> {
        validate_cycle_id(logical_cycle_id)?;
        let snapshot =
            self.reader.read_prefix_snapshot(logical_cycle_id, anchor_order, anchor_record_id)?;
        if !matches!(
            snapshot.records.last(),
            Some(record) if record.source.order() == anchor_order
                && record.source.source().record_id() == anchor_record_id
        ) {
            return Err(CanonicalEvidenceServiceError::ExactReadbackMismatch);
        }
        let mut prefix = CanonicalPrefixV1::genesis(
            snapshot.application_id,
            snapshot.user_version,
            logical_cycle_id,
        )
        .map_err(|_| CanonicalEvidenceServiceError::ExactReadbackMismatch)?;
        for record in snapshot.records {
            let source = record.source;
            let input = CanonicalPrefixRecordV1::new(
                source.order().get(),
                source.source().record_id(),
                source.source().envelope_hash(),
                source.before_state().digest(),
                source.after_state().digest(),
                record.action_bytes.as_deref(),
            )
            .map_err(|_| CanonicalEvidenceServiceError::ExactReadbackMismatch)?;
            prefix = prefix
                .advance(&input)
                .map_err(|_| CanonicalEvidenceServiceError::ExactReadbackMismatch)?;
        }
        Ok(prefix)
    }
}

/// Coordinates state legality with atomic source persistence and exact readback.
pub struct CanonicalEvidenceService {
    store: Box<dyn CanonicalEvidenceStore>,
}

impl CanonicalEvidenceService {
    /// Creates the use case from its outbound canonical evidence store.
    #[must_use]
    pub fn new(store: impl CanonicalEvidenceStore + 'static) -> Self {
        Self { store: Box::new(store) }
    }

    /// Appends exact source evidence without changing canonical cycle state.
    ///
    /// # Errors
    ///
    /// Returns an error for a store failure or any exact post-commit readback mismatch.
    pub fn append_source(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
    ) -> CanonicalEvidenceServiceResult<CanonicalCommitReceipt> {
        if is_delegated_lifecycle_source(source.kind()) {
            return Err(CanonicalEvidenceServiceError::DelegatedLifecycleRequired);
        }
        if is_close_lifecycle_source(source.kind()) {
            return Err(CanonicalEvidenceServiceError::CloseLifecycleRequired);
        }
        let command = CanonicalSourceCommit::evidence_only(expected_previous_order, state, source)?;
        self.commit_and_verify(&command)
    }

    pub(crate) fn append_control_action(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        kind: PersistedControlKind,
        projection_payload: impl Into<Vec<u8>>,
    ) -> CanonicalEvidenceServiceResult<CanonicalCommitReceipt> {
        let action = PersistedCycleAction::control(state, kind, projection_payload)?;
        let command = CanonicalSourceCommit::control_with_action(
            expected_previous_order,
            state,
            source,
            action,
        )?;
        self.commit_and_verify(&command)
    }

    pub(crate) fn append_pending_plan_decision(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
    ) -> CanonicalEvidenceServiceResult<CanonicalCommitReceipt> {
        let command = CanonicalSourceCommit::pending_plan_decision_evidence_only(
            expected_previous_order,
            state,
            source,
        )?;
        self.commit_and_verify(&command)
    }

    pub(crate) fn append_actionless_runtime_handoff_source(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
    ) -> CanonicalEvidenceServiceResult<CanonicalCommitReceipt> {
        let command = CanonicalSourceCommit::actionless_runtime_handoff_evidence_only(
            expected_previous_order,
            state,
            source,
        )?;
        self.commit_and_verify(&command)
    }

    pub(crate) fn append_delegated_source(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
    ) -> CanonicalEvidenceServiceResult<CanonicalCommitReceipt> {
        if !is_delegated_lifecycle_source(source.kind()) {
            return Err(CanonicalEvidenceServiceError::DelegatedLifecycleRequired);
        }
        let command =
            CanonicalSourceCommit::delegated_evidence_only(expected_previous_order, state, source)?;
        self.commit_and_verify(&command)
    }

    pub(crate) fn append_delegated_boundary(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        boundary: DelegatedDispatchBoundary,
    ) -> CanonicalEvidenceServiceResult<CanonicalCommitReceipt> {
        let action = PersistedCycleAction::delegated_dispatch(state, boundary)?;
        let command = CanonicalSourceCommit::delegated_boundary_with_action(
            expected_previous_order,
            state,
            source,
            action,
        )?;
        self.commit_and_verify(&command)
    }

    pub(crate) fn append_delegated_runtime_start(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        boundary: RuntimeStartBoundary,
    ) -> CanonicalEvidenceServiceResult<CanonicalCommitReceipt> {
        let action = PersistedCycleAction::delegated_runtime_start(state, boundary)?;
        let command = CanonicalSourceCommit::delegated_boundary_with_action(
            expected_previous_order,
            state,
            source,
            action,
        )?;
        self.commit_and_verify(&command)
    }

    pub(crate) fn append_delegated_early_stop(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        boundary: EarlyStopBoundary,
    ) -> CanonicalEvidenceServiceResult<CanonicalCommitReceipt> {
        let action = PersistedCycleAction::delegated_early_stop(state, boundary)?;
        let command = CanonicalSourceCommit::delegated_boundary_with_action(
            expected_previous_order,
            state,
            source,
            action,
        )?;
        self.commit_and_verify(&command)
    }

    pub(crate) fn append_close_source(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
    ) -> CanonicalEvidenceServiceResult<CanonicalCommitReceipt> {
        let valid = match (state.view(), source.kind()) {
            (
                ody_domain::canonical_cycle::CycleStateView::ReportCloseOperations(_),
                ody_domain::canonical_evidence::CanonicalSourceKind::ReportClose,
            ) => true,
            (
                ody_domain::canonical_cycle::CycleStateView::Active(attempt),
                ody_domain::canonical_evidence::CanonicalSourceKind::ReportPresentation,
            ) => attempt.stage() == ody_domain::canonical_cycle::CanonicalStage::FinalReport,
            _ => false,
        };
        if !valid {
            return Err(CanonicalEvidenceServiceError::CloseLifecycleRequired);
        }
        let command =
            CanonicalSourceCommit::close_evidence_only(expected_previous_order, state, source)?;
        self.commit_and_verify(&command)
    }

    /// Applies one legal orchestra judgment and atomically persists its exact source and action.
    ///
    /// # Errors
    ///
    /// Returns an error for an illegal transition, invalid atomic command, store failure, or exact
    /// post-commit readback mismatch. The returned next state is not exposed on persistence failure.
    pub fn append_judgment(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        kind: JudgmentKind,
        rationale: impl Into<String>,
        next: NextDecision,
    ) -> CanonicalEvidenceServiceResult<JudgmentAppend> {
        if matches!(
            state.view(),
            ody_domain::canonical_cycle::CycleStateView::Blocked(attempt)
                if attempt.stage()
                    == ody_domain::canonical_cycle::CanonicalStage::ImplementationPlanning
                    && kind == JudgmentKind::RetryPlanning
                    && next == NextDecision::RetryCurrent
        ) {
            return Err(CanonicalEvidenceServiceError::DelegatedLifecycleRequired);
        }
        if is_active_delegated_stage(state) {
            return Err(CanonicalEvidenceServiceError::DelegatedLifecycleRequired);
        }
        if is_close_lifecycle_state(state) {
            return Err(CanonicalEvidenceServiceError::CloseLifecycleRequired);
        }
        let transition = self.judgment_transition(state, &source, kind, rationale.into(), next)?;
        let action = PersistedCycleAction::from_transition(&transition);
        let command = CanonicalSourceCommit::with_action(
            expected_previous_order,
            state,
            transition.next_state(),
            source,
            action,
        )?;
        self.finish_judgment_append(&command, transition)
    }

    pub(crate) fn append_plan_change_termination(
        &self, state: CycleState, expected_previous_order: u64,
        source: CanonicalSourceEnvelope, rationale: String,
    ) -> CanonicalEvidenceServiceResult<JudgmentAppend> {
        let transition = state.close_plan_change(rationale)?;
        let command = CanonicalSourceCommit::plan_change_with_action(expected_previous_order, state,
            transition.next_state(), source, PersistedCycleAction::from_transition(&transition))?;
        self.finish_judgment_append(&command, transition)
    }

    pub(crate) fn append_partial_report(
        &self, state: CycleState, expected_previous_order: u64,
        source: CanonicalSourceEnvelope, rationale: String,
    ) -> CanonicalEvidenceServiceResult<JudgmentAppend> {
        let transition = state.apply_judgment(JudgmentKind::PartialWorkForReport, rationale,
            NextDecision::Enter(ody_domain::canonical_cycle::CanonicalStage::ReportClose))?;
        let command = CanonicalSourceCommit::partial_report_with_action(expected_previous_order, state,
            transition.next_state(), source, PersistedCycleAction::from_transition(&transition))?;
        self.finish_judgment_append(&command, transition)
    }

    pub(crate) fn append_stage_transition(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        rationale: String,
        target: ody_domain::canonical_cycle::CanonicalStage,
    ) -> CanonicalEvidenceServiceResult<JudgmentAppend> {
        let transition = state.apply_judgment(
            JudgmentKind::StageTransitionReviewed, rationale, NextDecision::Enter(target),
        )?;
        let command = CanonicalSourceCommit::stage_transition_with_action(
            expected_previous_order, state, transition.next_state(), source,
            PersistedCycleAction::from_transition(&transition),
        )?;
        self.finish_judgment_append(&command, transition)
    }

    pub(crate) fn append_stage4_timeout_correction(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        rationale: impl Into<String>,
    ) -> CanonicalEvidenceServiceResult<JudgmentAppend> {
        let transition = state.recover_stage4_timeout_misclassification(rationale)?;
        let action = PersistedCycleAction::from_transition(&transition);
        let command = CanonicalSourceCommit::stage4_timeout_correction_with_action(
            expected_previous_order,
            state,
            transition.next_state(),
            source,
            action,
        )?;
        self.finish_judgment_append(&command, transition)
    }

    pub(crate) fn append_interruption_judgment(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        rationale: impl Into<String>,
    ) -> CanonicalEvidenceServiceResult<JudgmentAppend> {
        let transition = state.apply_judgment(
            JudgmentKind::InterruptReceived,
            rationale,
            NextDecision::BeginInterruptedHandoff,
        )?;
        let action = PersistedCycleAction::from_transition(&transition);
        let command = CanonicalSourceCommit::interruption_with_action(
            expected_previous_order,
            state,
            transition.next_state(),
            source,
            action,
        )?;
        self.finish_judgment_append(&command, transition)
    }

    pub(crate) fn append_delegated_judgment(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        kind: JudgmentKind,
        rationale: impl Into<String>,
        next: NextDecision,
    ) -> CanonicalEvidenceServiceResult<JudgmentAppend> {
        if !is_active_delegated_stage(state) {
            return Err(CanonicalEvidenceServiceError::DelegatedLifecycleRequired);
        }
        let transition = self.judgment_transition(state, &source, kind, rationale.into(), next)?;
        let action = PersistedCycleAction::from_transition(&transition);
        let command = CanonicalSourceCommit::delegated_with_action(
            expected_previous_order,
            state,
            transition.next_state(),
            source,
            action,
        )?;
        self.finish_judgment_append(&command, transition)
    }

    pub(crate) fn append_close_judgment(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        kind: JudgmentKind,
        rationale: impl Into<String>,
        next: NextDecision,
    ) -> CanonicalEvidenceServiceResult<JudgmentAppend> {
        if !is_close_lifecycle_state(state) {
            return Err(CanonicalEvidenceServiceError::CloseLifecycleRequired);
        }
        let transition = self.judgment_transition(state, &source, kind, rationale.into(), next)?;
        let action = PersistedCycleAction::from_transition(&transition);
        let command = CanonicalSourceCommit::close_with_action(
            expected_previous_order,
            state,
            transition.next_state(),
            source,
            action,
        )?;
        self.finish_judgment_append(&command, transition)
    }

    pub(crate) fn append_non_success_close(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        rationale: impl Into<String>,
    ) -> CanonicalEvidenceServiceResult<JudgmentAppend> {
        if !matches!(
            state.view(),
            ody_domain::canonical_cycle::CycleStateView::Blocked(attempt)
                if attempt.stage() == ody_domain::canonical_cycle::CanonicalStage::ReportClose
        ) {
            return Err(CanonicalEvidenceServiceError::CloseLifecycleRequired);
        }
        let transition = state.close_non_success(rationale)?;
        let action = PersistedCycleAction::from_transition(&transition);
        let command = CanonicalSourceCommit::close_with_action(
            expected_previous_order,
            state,
            transition.next_state(),
            source,
            action,
        )?;
        self.finish_judgment_append(&command, transition)
    }

    pub(crate) fn append_user_termination_close(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        rationale: impl Into<String>,
    ) -> CanonicalEvidenceServiceResult<JudgmentAppend> {
        let transition = state.close_user_requested(rationale)?;
        let action = PersistedCycleAction::from_transition(&transition);
        let command = CanonicalSourceCommit::user_termination_with_action(
            expected_previous_order,
            state,
            transition.next_state(),
            source,
            action,
        )?;
        self.finish_judgment_append(&command, transition)
    }

    pub(crate) fn append_failure_termination_close(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        rationale: impl Into<String>,
        operational: bool,
    ) -> CanonicalEvidenceServiceResult<JudgmentAppend> {
        let transition = if operational { state.close_operational_failure(rationale)? } else { state.close_failed(rationale)? };
        let action = PersistedCycleAction::from_transition(&transition);
        let command = CanonicalSourceCommit::failure_termination_with_action(
            expected_previous_order,
            state,
            transition.next_state(),
            source,
            action,
        )?;
        self.finish_judgment_append(&command, transition)
    }

    // A rejected new direction may only redeliver an exact existing source/action.
    // Normal forward writes do not add a store read; the adapter independently gates append.
    fn judgment_transition(
        &self, state: CycleState, source: &CanonicalSourceEnvelope,
        kind: JudgmentKind, rationale: String, next: NextDecision,
    ) -> CanonicalEvidenceServiceResult<StateTransition> {
        match state.apply_judgment(kind, rationale.clone(), next) {
            Ok(transition) => Ok(transition),
            Err(error) => {
                if let Some(stored) = self.store.read_source(source.cycle_id(), source.record_id())? {
                    if stored.source() == source {
                        if let Some(PersistedCycleAction::Judgment(action)) = stored.action() {
                            if action.kind() == kind && action.rationale() == rationale && action.next() == next {
                                return Ok(action.replay_transition(state)?);
                            }
                        }
                    }
                }
                Err(error.into())
            }
        }
    }

    fn finish_judgment_append(
        &self,
        command: &CanonicalSourceCommit,
        transition: StateTransition,
    ) -> CanonicalEvidenceServiceResult<JudgmentAppend> {
        let receipt = self.commit_and_verify(command)?;
        Ok(JudgmentAppend { receipt, transition })
    }

    pub(crate) fn resume_clarification_wait(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
    ) -> CanonicalEvidenceServiceResult<WaitResumeAppend> {
        let action = PersistedCycleAction::clarification_wait_resume(state)?;
        let next_state = state.resume_wait(WaitReason::UserClarification)?;
        let command = CanonicalSourceCommit::clarification_with_action(
            expected_previous_order,
            state,
            next_state,
            source,
            action,
        )?;
        let receipt = self.commit_and_verify(&command)?;
        Ok(WaitResumeAppend { receipt, next_state })
    }

    pub(crate) fn resume_approval_wait(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        authority_payload: impl Into<Vec<u8>>,
    ) -> CanonicalEvidenceServiceResult<WaitResumeAppend> {
        let action = PersistedCycleAction::approval_wait_resume(state, authority_payload)?;
        let next_state = state.resume_wait(WaitReason::UserApproval)?;
        let command = CanonicalSourceCommit::approval_with_action(
            expected_previous_order,
            state,
            next_state,
            source,
            action,
        )?;
        let receipt = self.commit_and_verify(&command)?;
        Ok(WaitResumeAppend { receipt, next_state })
    }

    /// Replays one complete ordered cycle stream from the sealed Stage 1 start state.
    ///
    /// Stored state snapshots are not trusted: every action is re-applied through the domain state
    /// machine and checked against its before/after fingerprints. The store's `read_cycle` contract
    /// proves that the returned stream and persistent head came from one stable snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error for blank cycle identity, missing/gapped order, action mismatch, fingerprint
    /// mismatch, inconsistent head, or a store failure.
    pub fn replay_cycle(&self, cycle_id: &str) -> CanonicalEvidenceServiceResult<CycleState> {
        Ok(self.read_cycle_snapshot(cycle_id)?.state())
    }

    /// Reads and replays one cycle from exactly one stable store snapshot.
    ///
    /// This boundary prevents a caller from combining records from one `read_cycle` call with
    /// state replayed from a later database read.
    ///
    /// # Errors
    ///
    /// Returns an error for blank cycle identity, missing/gapped order, action mismatch,
    /// fingerprint mismatch, inconsistent head, or a store failure.
    pub fn read_cycle_snapshot(
        &self,
        cycle_id: &str,
    ) -> CanonicalEvidenceServiceResult<CanonicalCycleSnapshot> {
        validate_cycle_id(cycle_id)?;
        let records = self.store.read_cycle(cycle_id)?;
        CanonicalCycleSnapshot::replay(records)
    }

    /// Reads all exact source records in canonical per-cycle order.
    ///
    /// # Errors
    ///
    /// Returns an error for blank cycle identity or a store failure.
    pub fn read_cycle(
        &self,
        cycle_id: &str,
    ) -> CanonicalEvidenceServiceResult<Vec<StoredCanonicalSource>> {
        validate_cycle_id(cycle_id)?;
        Ok(self.store.read_cycle(cycle_id)?)
    }

    fn commit_and_verify(
        &self,
        command: &CanonicalSourceCommit,
    ) -> CanonicalEvidenceServiceResult<CanonicalCommitReceipt> {
        let receipt = self.store.commit(command)?;
        match self.verify_exact_commit_readback(command, receipt) {
            Ok(()) => Ok(receipt),
            // COMMIT has already succeeded. A transient read failure must be checked again;
            // neither attempt repeats the append or grants retry authority on failure.
            Err(CanonicalEvidenceServiceError::Store(_)) => {
                self.verify_exact_commit_readback(command, receipt)?;
                Ok(receipt)
            }
            Err(error) => Err(error),
        }
    }

    fn verify_exact_commit_readback(
        &self,
        command: &CanonicalSourceCommit,
        receipt: CanonicalCommitReceipt,
    ) -> CanonicalEvidenceServiceResult<()> {
        let stored = self
            .store
            .read_source(command.source().cycle_id(), command.source().record_id())?
            .ok_or(CanonicalEvidenceServiceError::ExactReadbackMismatch)?;
        if stored.order() != receipt.order()
            || stored.source().envelope_hash() != receipt.envelope_hash()
            || stored.after_state() != receipt.state()
            || !stored.matches_commit(command)
        {
            return Err(CanonicalEvidenceServiceError::ExactReadbackMismatch);
        }
        let head = self
            .store
            .read_head(command.source().cycle_id())?
            .ok_or(CanonicalEvidenceServiceError::ExactReadbackMismatch)?;
        if head.last_order().get() < receipt.order().get()
            || (head.last_order() == receipt.order() && head.state() != receipt.state())
        {
            return Err(CanonicalEvidenceServiceError::ExactReadbackMismatch);
        }
        Ok(())
    }
}

pub(crate) fn replay_ordered_records(
    stored: &[StoredCanonicalSource],
) -> CanonicalEvidenceServiceResult<CycleState> {
    let memo = super::delegated_lifecycle_service::DelegatedValidationMemoFrame::enter(stored);
    memo.replay_state(|| replay_ordered_records_uncached(stored, |_, _, _| {}))
}

fn replay_ordered_records_uncached(
    stored: &[StoredCanonicalSource],
    mut observe_change: impl FnMut(&StoredCanonicalSource, CycleState, CycleState),
) -> CanonicalEvidenceServiceResult<CycleState> {
    let mut state = CycleState::start();
    let mut last_order = 0_u64;
    for record in stored {
        let expected_order =
            last_order.checked_add(1).ok_or(CanonicalEvidenceServiceError::ReplayOrderMismatch)?;
        if record.order().get() != expected_order {
            return Err(CanonicalEvidenceServiceError::ReplayOrderMismatch);
        }
        let after = record.validate_replay(state)?;
        observe_change(record, state, after);
        state = after;
        last_order = expected_order;
    }
    StoredCanonicalSource::validate_ordered_lineage(stored)?;
    Ok(state)
}

/// Result of an atomic judgment-source append.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgmentAppend {
    receipt: CanonicalCommitReceipt,
    transition: StateTransition,
}

impl JudgmentAppend {
    /// Returns the durable append receipt.
    #[must_use]
    pub const fn receipt(&self) -> CanonicalCommitReceipt {
        self.receipt
    }

    /// Returns the validated transition only after persistence and exact readback succeeded.
    #[must_use]
    pub const fn transition(&self) -> &StateTransition {
        &self.transition
    }

    /// Splits the append into its receipt and validated transition.
    #[must_use]
    pub fn into_parts(self) -> (CanonicalCommitReceipt, StateTransition) {
        (self.receipt, self.transition)
    }
}

/// Result of an atomic wait-resume source append.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitResumeAppend {
    receipt: CanonicalCommitReceipt,
    next_state: CycleState,
}

impl WaitResumeAppend {
    /// Returns the durable append receipt.
    #[must_use]
    pub const fn receipt(self) -> CanonicalCommitReceipt {
        self.receipt
    }

    /// Returns the resumed state only after persistence and exact readback succeeded.
    #[must_use]
    pub const fn next_state(self) -> CycleState {
        self.next_state
    }
}

/// Canonical evidence use-case failure.
#[derive(Debug)]
pub enum CanonicalEvidenceServiceError {
    /// The domain rejected a judgment or wait transition.
    Transition(TransitionError),
    /// Exact source/action values failed validation.
    Evidence(EvidenceValidationError),
    /// Atomic command construction failed its replay check.
    Commit(CanonicalCommitValidationError),
    /// Persistence adapter failure.
    Store(CanonicalStoreError),
    /// Stored replay action did not match the current sealed state.
    ReplayAction(ReplayActionError),
    /// Post-commit exact readback differed from the append command or receipt.
    ExactReadbackMismatch,
    /// Stored per-cycle orders were not contiguous from one.
    ReplayOrderMismatch,
    /// Stored before/after fingerprints did not match domain replay.
    ReplayStateMismatch,
    /// Persistent head did not match the last replayed source and state.
    ReplayHeadMismatch,
    /// Requested cycle identity was blank or contained NUL.
    InvalidCycleId,
    /// A delegated-stage source or judgment attempted to bypass the typed lifecycle gate.
    DelegatedLifecycleRequired,
    /// A Stage 9 close or Stage 10 source/judgment attempted to bypass the typed close gate.
    CloseLifecycleRequired,
}

impl From<TransitionError> for CanonicalEvidenceServiceError {
    fn from(error: TransitionError) -> Self {
        Self::Transition(error)
    }
}

impl From<EvidenceValidationError> for CanonicalEvidenceServiceError {
    fn from(error: EvidenceValidationError) -> Self {
        Self::Evidence(error)
    }
}

impl From<CanonicalCommitValidationError> for CanonicalEvidenceServiceError {
    fn from(error: CanonicalCommitValidationError) -> Self {
        Self::Commit(error)
    }
}

impl From<CanonicalStoreError> for CanonicalEvidenceServiceError {
    fn from(error: CanonicalStoreError) -> Self {
        Self::Store(error)
    }
}

impl From<ReplayActionError> for CanonicalEvidenceServiceError {
    fn from(error: ReplayActionError) -> Self {
        Self::ReplayAction(error)
    }
}

impl fmt::Display for CanonicalEvidenceServiceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transition(error) => write!(formatter, "canonical transition failed: {error}"),
            Self::Evidence(error) => write!(formatter, "canonical evidence is invalid: {error}"),
            Self::Commit(error) => write!(formatter, "canonical commit is invalid: {error}"),
            Self::Store(error) => write!(formatter, "canonical evidence store failed: {error}"),
            Self::ReplayAction(error) => {
                write!(formatter, "canonical action replay failed: {error}")
            }
            Self::ExactReadbackMismatch => {
                formatter.write_str("canonical source exact readback mismatch")
            }
            Self::ReplayOrderMismatch => {
                formatter.write_str("canonical source replay order mismatch")
            }
            Self::ReplayStateMismatch => {
                formatter.write_str("canonical source replay state mismatch")
            }
            Self::ReplayHeadMismatch => {
                formatter.write_str("canonical source replay head mismatch")
            }
            Self::InvalidCycleId => formatter.write_str("cycle_id must be nonblank and NUL-free"),
            Self::DelegatedLifecycleRequired => formatter
                .write_str("delegated-stage evidence must use the delegated lifecycle service"),
            Self::CloseLifecycleRequired => formatter.write_str(
                "Stage 9 close and Stage 10 evidence must use the close lifecycle service",
            ),
        }
    }
}

impl std::error::Error for CanonicalEvidenceServiceError {}

/// Canonical evidence use-case result.
pub type CanonicalEvidenceServiceResult<T> = Result<T, CanonicalEvidenceServiceError>;

fn validate_cycle_id(cycle_id: &str) -> CanonicalEvidenceServiceResult<()> {
    if cycle_id.trim().is_empty() || cycle_id.contains('\0') {
        Err(CanonicalEvidenceServiceError::InvalidCycleId)
    } else {
        Ok(())
    }
}
