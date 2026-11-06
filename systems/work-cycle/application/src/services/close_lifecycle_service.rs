//! Typed application gate for Stage 9 report close and Stage 10 factual final close.

use std::fmt;

pub(crate) use super::close_stream_validation::validate_failure_termination_source;

use ody_domain::canonical_close::{
    CloseEvidenceError, FinalReportEvidence, NonSuccessTerminalEvidenceV1, ReportCloseEvidence,
    Stage9CommittedReceiptV1, Stage9PublicationOutcomeEvidenceV1, UserTerminationEvidenceV1,
};
use ody_domain::canonical_cycle::{CanonicalStage, CycleState, CycleStateView};
use ody_domain::canonical_delegation::ResultReceivedUnjudged;
use ody_domain::canonical_evidence::{
    CanonicalSourceEnvelope, CanonicalSourceKind, PersistedCycleAction,
};
use ody_domain::canonical_presentation::{ReportPresentationError, ReportPresentationEvidence};

use crate::ports::canonical_evidence_store::{
    CanonicalCommitReceipt, CanonicalEvidenceStore, CanonicalSourceCommit, CommitDisposition,
    StoredCanonicalSource,
};
use crate::services::canonical_evidence_service::{
    CanonicalCycleSnapshot, CanonicalEvidenceService, CanonicalEvidenceServiceError, JudgmentAppend,
    replay_ordered_records,
};
use crate::services::close_stream_validation::{
    AcceptedStage9ReporterProof, CloseStreamProofs, CloseStreamValidationError,
    EXACT_USER_TERMINATION_MARKER_VALUE, SettledControlStreamProof,
    StreamPrefixIdentity,
    derive_user_termination_summary, exact_final_close, exact_non_success_final_close,
    exact_user_termination_final_close, inspect_report_close, validate_final_source,
    validate_non_success_terminal_source, validate_presentation_source,
    validate_report_close_source, validate_stage9_close_judgment, validate_user_termination_source,
};
use crate::services::control_boundary_service::validate_complete_control_continuity;
use crate::services::delegated_lifecycle_service::{
    DelegatedLifecycleError, validate_accepted_stage9_reporter,
    validate_current_accepted_stage9_reporter,
};

/// The exact marker required within a user work-cycle termination request.
pub const EXACT_USER_TERMINATION_MARKER: &str = EXACT_USER_TERMINATION_MARKER_VALUE;

/// Shares the termination marker and conflict rules with durable source validation.
#[must_use]
pub fn is_user_termination_prompt(prompt: &str) -> bool {
    crate::services::close_stream_validation::is_user_termination_prompt(prompt)
}

/// Read-only exact phase of normal Stage 9 close and structural Stage 10 close.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DurableCloseLifecycleView {
    AwaitingReportClose,
    AwaitingStage9Judgment,
    FinalCloseReady,
}

/// Stage 9 close evidence returned only after persistence and exact readback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportCloseAppend {
    receipt: CanonicalCommitReceipt,
    evidence: ReportCloseEvidence,
}

impl ReportCloseAppend {
    /// Returns the durable append receipt.
    #[must_use]
    pub const fn receipt(&self) -> CanonicalCommitReceipt {
        self.receipt
    }

    /// Returns the typed Stage 9 evidence read from the exact source payload.
    #[must_use]
    pub const fn evidence(&self) -> &ReportCloseEvidence {
        &self.evidence
    }
}

/// Stage 10 presentation observation returned only after persistence and exact readback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportPresentationAppend {
    receipt: CanonicalCommitReceipt,
    evidence: ReportPresentationEvidence,
}

impl ReportPresentationAppend {
    /// Returns the durable append receipt.
    #[must_use]
    pub const fn receipt(&self) -> CanonicalCommitReceipt {
        self.receipt
    }

    /// Returns the exact typed presentation evidence read from the source payload.
    #[must_use]
    pub const fn evidence(&self) -> &ReportPresentationEvidence {
        &self.evidence
    }
}

/// Atomic Stage 10 factual source plus its derived final judgment.
#[derive(Debug, PartialEq, Eq)]
pub struct FinalCloseAppend {
    receipt: CanonicalCommitReceipt,
    transition: ody_domain::canonical_cycle::StateTransition,
    evidence: FinalReportEvidence,
}

/// Read-only proof of one exact current FinalClose candidate and immutable prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedFinalClose {
    state: CycleState,
    expected_previous_order: u64,
    prefix: StreamPrefixIdentity,
    metadata_source: CanonicalSourceEnvelope,
    base_evidence: FinalReportEvidence,
    committed: Stage9CommittedReceiptV1,
}

impl PreparedFinalClose {
    /// Returns the exact committed publication expected by Stage 10 acquisition.
    #[must_use]
    pub fn current_publication_id(&self) -> &str {
        self.committed.current_publication_id()
    }

    /// Returns the exact committed Current pointer digest expected after acquisition.
    #[must_use]
    pub fn current_pointer_sha256(&self) -> ody_domain::canonical_evidence::Sha256Digest {
        self.committed.current_pointer_sha256()
    }
}

/// Atomic user-authorized non-success terminal source and its structural close transition.
#[derive(Debug, PartialEq, Eq)]
pub struct NonSuccessCloseAppend {
    appended: JudgmentAppend,
    evidence: NonSuccessTerminalEvidenceV1,
}

/// Atomic exact user request and its truthful non-success terminal transition.
#[derive(Debug, PartialEq, Eq)]
pub struct UserTerminationCloseAppend {
    appended: JudgmentAppend,
    evidence: UserTerminationEvidenceV1,
}

impl UserTerminationCloseAppend {
    /// Returns the durable append receipt.
    #[must_use]
    pub const fn receipt(&self) -> CanonicalCommitReceipt {
        self.appended.receipt()
    }

    /// Returns the validated terminal transition.
    #[must_use]
    pub const fn transition(&self) -> &ody_domain::canonical_cycle::StateTransition {
        self.appended.transition()
    }

    /// Returns the exact typed user-termination evidence.
    #[must_use]
    pub const fn evidence(&self) -> &UserTerminationEvidenceV1 {
        &self.evidence
    }
}

impl NonSuccessCloseAppend {
    /// Returns the durable append receipt.
    #[must_use]
    pub const fn receipt(&self) -> CanonicalCommitReceipt {
        self.appended.receipt()
    }

    /// Returns the validated structural transition.
    #[must_use]
    pub const fn transition(&self) -> &ody_domain::canonical_cycle::StateTransition {
        self.appended.transition()
    }

    /// Returns the exact non-success evidence.
    #[must_use]
    pub const fn evidence(&self) -> &NonSuccessTerminalEvidenceV1 {
        &self.evidence
    }
}

impl FinalCloseAppend {
    fn from_judgment_append(appended: JudgmentAppend, evidence: FinalReportEvidence) -> Self {
        let (receipt, transition) = appended.into_parts();
        Self { receipt, transition, evidence }
    }

    /// Returns the atomic append receipt.
    #[must_use]
    pub const fn receipt(&self) -> CanonicalCommitReceipt {
        self.receipt
    }

    /// Returns the validated transition made durable with the factual source.
    #[must_use]
    pub const fn transition(&self) -> &ody_domain::canonical_cycle::StateTransition {
        &self.transition
    }

    /// Returns the exact prepared user-summary input without claiming it was delivered.
    #[must_use]
    pub fn user_summary_input(&self) -> &str {
        self.evidence.user_summary_input()
    }

    /// Returns the stored XFC3 response, with historical XFC1/XFC2 replay fallback.
    #[must_use]
    pub fn frozen_user_response(&self) -> &str {
        self.evidence
            .frozen_user_response()
            .unwrap_or_else(|| self.evidence.user_summary_input())
    }

    /// Returns the factual Stage 10 evidence.
    #[must_use]
    pub const fn evidence(&self) -> &FinalReportEvidence {
        &self.evidence
    }
}

/// Coordinates durable Stage 9 close evidence and Stage 10 factual close.
pub struct CloseLifecycleService {
    evidence: CanonicalEvidenceService,
}

impl CloseLifecycleService {
    /// Closes a failed attempt from its exact root Stop while retaining the entire prior stream.
    /// # Errors
    /// Rejects stale heads, waits, mismatched root provenance and malformed failure evidence.
    pub fn final_close_failed(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
    ) -> CloseLifecycleResult<JudgmentAppend> {
        use ody_domain::canonical_close::FailureTerminationEvidence;
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let prefix = mutation_prefix(&records, &source, expected_previous_order)?;
        if replay_ordered_records(prefix)? != state {
            return Err(CloseLifecycleError::PersistedStateMismatch);
        }
        let evidence = FailureTerminationEvidence::decode(source.payload())?;
        validate_failure_termination_source(prefix, state, &source, &evidence)?;
        Ok(self.evidence.append_failure_termination_close(
            state,
            expected_previous_order,
            source,
            evidence.reason(),
            matches!(evidence, FailureTerminationEvidence::V2(_)),
        )?)
    }

    /// Reads exact failure closure independently of Stage 9 publication or user termination.
    /// # Errors
    /// Rejects malformed terminal source, action, prefix or runtime provenance.
    pub fn validate_exact_failure_termination_final_close(
        &self,
        cycle_id: &str,
    ) -> CloseLifecycleResult<ody_domain::canonical_close::FailureTerminationEvidenceV1> {
        match self.validate_exact_any_failure_termination_final_close(cycle_id)? {
            ody_domain::canonical_close::FailureTerminationEvidence::V1(value) => Ok(value),
            _ => Err(CloseLifecycleError::PersistedStateMismatch),
        }
    }

    /// Reads either terminal failure version without changing historical meaning.
    pub fn validate_exact_any_failure_termination_final_close(&self, cycle_id: &str)
        -> CloseLifecycleResult<ody_domain::canonical_close::FailureTerminationEvidence> {
        Ok(super::close_stream_validation::exact_failure_termination_final_close(&self.evidence.read_cycle(cycle_id)?)?)
    }

    /// Creates the close lifecycle from the existing exact-evidence store port.
    #[must_use]
    pub fn new(store: impl CanonicalEvidenceStore + 'static) -> Self {
        Self { evidence: CanonicalEvidenceService::new(store) }
    }

    /// Projects one already-replayed immutable snapshot without reading or writing storage.
    pub(crate) fn project_snapshot(
        records: &[StoredCanonicalSource],
        state: CycleState,
    ) -> CloseLifecycleResult<DurableCloseLifecycleView> {
        if replay_ordered_records(records)? != state {
            return Err(CloseLifecycleError::PersistedStateMismatch);
        }
        let report_close_state = matches!(state.view(), CycleStateView::ReportCloseOperations(_));
        let final_report_state = matches!(
            state.view(),
            CycleStateView::Active(attempt) if attempt.stage() == CanonicalStage::FinalReport
        );
        if !report_close_state && !final_report_state {
            return Err(CloseLifecycleError::PersistedStateMismatch);
        }
        let _ = settled_control_proof(records)?;
        let report_positions = records
            .iter()
            .enumerate()
            .skip(super::stage_transition::report_epoch_start(records))
            .filter_map(|(position, record)| {
                (record.source().kind() == CanonicalSourceKind::ReportClose).then_some(position)
            })
            .collect::<Vec<_>>();
        let report_position = match report_positions.as_slice() {
            [] if report_close_state => {
                let _ = validate_current_accepted_stage9_reporter(records, state)?;
                return Ok(DurableCloseLifecycleView::AwaitingReportClose);
            }
            [] => return Err(CloseLifecycleError::MissingReportCloseEvidence),
            [position] => *position,
            _ => return Err(CloseLifecycleError::DuplicateClosePhase),
        };
        let context = inspect_report_close(records)?;
        let report_record = &records[report_position];
        let report_prefix = &records[..report_position];
        let (report_control, reporter) =
            report_prefix_proofs(report_prefix, context.before_state(), context.evidence())?;
        validate_report_close_source(
            report_prefix,
            context.before_state(),
            report_record.source(),
            context.evidence(),
            &report_control,
            &reporter,
        )?;
        if report_record.action().is_some() {
            return Err(CloseLifecycleError::InvalidCloseSource);
        }
        let judgment_positions = records
            .iter()
            .enumerate()
            .skip(report_position + 1)
            .filter_map(|(position, record)| {
                matches!(
                    record.action(),
                    Some(PersistedCycleAction::Judgment(action))
                        if action.expected_stage() == CanonicalStage::ReportClose
                )
                .then_some(position)
            })
            .collect::<Vec<_>>();
        let judgment_position = match judgment_positions.as_slice() {
            [] if report_close_state => {
                return Ok(DurableCloseLifecycleView::AwaitingStage9Judgment);
            }
            [] => return Err(CloseLifecycleError::MissingStage9Completion),
            [position] => *position,
            _ => return Err(CloseLifecycleError::InvalidCloseJudgment),
        };
        validate_stored_stage9_judgment(records, judgment_position)?;
        if !final_report_state {
            return Err(CloseLifecycleError::PersistedStateMismatch);
        }
        let presentation_positions = records
            .iter()
            .enumerate()
            .skip(super::stage_transition::report_epoch_start(records))
            .filter_map(|(position, record)| {
                (record.source().kind() == CanonicalSourceKind::ReportPresentation)
                    .then_some(position)
            })
            .collect::<Vec<_>>();
        match presentation_positions.as_slice() {
            [] => Ok(DurableCloseLifecycleView::FinalCloseReady),
            [position] => {
                validate_stored_presentation(records, *position)?;
                Ok(DurableCloseLifecycleView::FinalCloseReady)
            }
            _ => Err(CloseLifecycleError::DuplicatePresentation),
        }
    }

    /// Revalidates the exact accepted Stage 9 reporter chain without appending evidence.
    ///
    /// `expected_prefix_order` is the number of canonical rows before `ReportClose`. This keeps
    /// recovery on the same immutable reporter prefix instead of accepting a later judgment.
    ///
    /// # Errors
    /// Returns an error unless the prefix replays to `state` and the supplied record identities
    /// form the exact runtime-bound reporter injection, return, and accepted judgment chain that
    /// descends from an exact typed Stage 8 matrix and matching reporting judgment.
    pub fn validate_stage9_reporter_acceptance(
        &self,
        cycle_id: &str,
        state: CycleState,
        expected_prefix_order: u64,
        injection_record_id: &str,
        return_record_id: &str,
        judgment_record_id: &str,
    ) -> CloseLifecycleResult<ResultReceivedUnjudged> {
        let records = self.evidence.read_cycle(cycle_id)?;
        let prefix_len = usize::try_from(expected_prefix_order)
            .map_err(|_| CloseLifecycleError::ExpectedOrderMismatch)?;
        let prefix = records.get(..prefix_len).ok_or(CloseLifecycleError::ExpectedOrderMismatch)?;
        if replay_ordered_records(prefix)? != state {
            return Err(CloseLifecycleError::PersistedStateMismatch);
        }
        let (reporter, _) = validate_accepted_stage9_reporter(
            prefix,
            state,
            injection_record_id,
            return_record_id,
            judgment_record_id,
        )?;
        Ok(reporter.accepted_result().clone())
    }

    /// Persists one complete typed Stage 9 close aggregate after exact reporter-chain validation.
    ///
    /// The aggregate must audit every earlier durable record in canonical order and bind the exact
    /// Stage 9 injection/report contract, reporter return, and accepted reporter judgment. Its
    /// derived outcome may be complete, incomplete, or blocked; this method does not advance state.
    ///
    /// # Errors
    /// Returns an error for any state, order, payload, contract, runtime, or lineage mismatch.
    pub fn record_report_close(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
    ) -> CloseLifecycleResult<ReportCloseAppend> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let prefix = mutation_prefix(&records, &source, expected_previous_order)?;
        let replayed = replay_ordered_records(prefix)?;
        if replayed != state {
            return Err(CloseLifecycleError::PersistedStateMismatch);
        }
        let evidence = ReportCloseEvidence::decode(source.payload())?;
        let (control, reporter) = report_prefix_proofs(prefix, state, &evidence)?;
        validate_report_close_source(prefix, state, &source, &evidence, &control, &reporter)?;
        let receipt = self.evidence.append_close_source(state, expected_previous_order, source)?;
        Ok(ReportCloseAppend { receipt, evidence })
    }

    /// Derives and atomically persists the only Stage 9 judgment supported by durable close facts.
    ///
    /// # Errors
    /// Returns an error unless the unique exact close aggregate is valid, every later control row
    /// belongs to a complete no-state-change control stream, and the judgment source directly
    /// references only that aggregate.
    pub fn judge_stage9_close(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
    ) -> CloseLifecycleResult<JudgmentAppend> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let prefix = mutation_prefix(&records, &source, expected_previous_order)?;
        let replayed = replay_ordered_records(prefix)?;
        if replayed != state {
            return Err(CloseLifecycleError::PersistedStateMismatch);
        }
        let context = inspect_report_close(prefix)?;
        let report_prefix = &prefix[..context.position()];
        let (report_control, reporter) =
            report_prefix_proofs(report_prefix, context.before_state(), context.evidence())?;
        let full_control = settled_control_proof(prefix)?;
        let proofs = CloseStreamProofs::new(report_control, reporter, full_control);
        let outcome = Stage9PublicationOutcomeEvidenceV1::decode(source.payload())?;
        validate_stage9_close_judgment(prefix, state, &source, &outcome, &context, &proofs)?;
        let (kind, next) = outcome.judgment();
        Ok(self.evidence.append_close_judgment(
            state,
            expected_previous_order,
            source,
            kind,
            outcome.rationale(),
            next,
        )?)
    }

    /// Replays one already-persisted typed presentation result before factual final close.
    ///
    /// Historical success and typed non-success are admitted only when the exact immutable source
    /// already exists at `expected_previous_order`. This compatibility operation never creates a
    /// new presentation row and does not change cycle state.
    ///
    /// # Errors
    /// Returns an error for a novel or conflicting source, missing publication binding, duplicate
    /// presentation, invalid Stage 9 lineage, state/order mismatch, or exact-readback failure.
    pub fn record_presentation(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
    ) -> CloseLifecycleResult<ReportPresentationAppend> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let position = records
            .iter()
            .position(|record| record.source().record_id() == source.record_id())
            .ok_or(CloseLifecycleError::InvalidPresentationSource)?;
        if position as u64 != expected_previous_order {
            return Err(CloseLifecycleError::ExpectedOrderMismatch);
        }
        let stored = &records[position];
        if stored.source() != &source || stored.action().is_some() {
            return Err(CloseLifecycleError::InvalidPresentationSource);
        }
        let prefix = &records[..position];
        let replayed = replay_ordered_records(prefix)?;
        if replayed != state {
            return Err(CloseLifecycleError::PersistedStateMismatch);
        }
        let presentation = ReportPresentationEvidence::decode(source.payload())?;
        let context = inspect_report_close(prefix)?;
        let report_prefix = &prefix[..context.position()];
        let (report_control, reporter) =
            report_prefix_proofs(report_prefix, context.before_state(), context.evidence())?;
        let full_control = settled_control_proof(prefix)?;
        let proofs = CloseStreamProofs::new(report_control, reporter, full_control);
        validate_presentation_source(prefix, state, &source, &presentation, &context, &proofs)?;
        let receipt = self.evidence.append_close_source(state, expected_previous_order, source)?;
        if receipt.disposition() != CommitDisposition::AlreadyPresent {
            return Err(CloseLifecycleError::InvalidPresentationSource);
        }
        Ok(ReportPresentationAppend { receipt, evidence: presentation })
    }

    /// Validates a server-independent FinalClose base against one exact prefix without writing.
    ///
    /// # Errors
    /// Returns an error unless the draft is presentation-free XFC1 with exact Stage 9 lineage.
    pub fn prepare_final_close(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
    ) -> CloseLifecycleResult<PreparedFinalClose> {
        let evidence = FinalReportEvidence::decode(source.payload())?;
        if evidence.report_access().is_some() || evidence.presentation().is_some() {
            return Err(CloseLifecycleError::InvalidFinalSource);
        }
        self.prepare_final_close_evidence(state, expected_previous_order, source, evidence)
    }

    /// Appends a separately composed XFC3 while its prepared base and prefix remain unchanged.
    pub fn append_prepared_final_close(
        &self,
        prepared: PreparedFinalClose,
        source: CanonicalSourceEnvelope,
    ) -> CloseLifecycleResult<FinalCloseAppend> {
        if !same_source_metadata(&prepared.metadata_source, &source) {
            return Err(CloseLifecycleError::InvalidFinalSource);
        }
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let prefix = mutation_prefix(&records, &source, prepared.expected_previous_order)?;
        if !prepared.prefix.matches(prefix) || replay_ordered_records(prefix)? != prepared.state {
            return Err(CloseLifecycleError::InvalidFinalSource);
        }
        let evidence = FinalReportEvidence::decode(source.payload())?;
        if evidence.report_access().is_none()
            || evidence.frozen_user_response().is_none()
            || evidence.clone().into_server_independent_base() != prepared.base_evidence
        {
            return Err(CloseLifecycleError::InvalidFinalSource);
        }
        let committed = validate_final_close_candidate(prefix, prepared.state, &source, &evidence)?;
        if committed.current_publication_id() != prepared.current_publication_id()
            || committed.current_pointer_sha256() != prepared.current_pointer_sha256()
        {
            return Err(CloseLifecycleError::InvalidStage9Publication);
        }
        let (kind, next) = evidence.judgment();
        let transition = prepared.state.apply_judgment(kind, evidence.rationale(), next).map_err(
            |error| {
                CloseLifecycleError::Evidence(CanonicalEvidenceServiceError::Transition(error))
            },
        )?;
        let command = CanonicalSourceCommit::close_with_action(
            prepared.expected_previous_order,
            prepared.state,
            transition.next_state(),
            source.clone(),
            PersistedCycleAction::from_transition(&transition),
        )
        .map_err(|error| {
            CloseLifecycleError::Evidence(CanonicalEvidenceServiceError::Commit(error))
        })?;
        let appended = self.evidence.append_close_judgment(
            prepared.state,
            prepared.expected_previous_order,
            source,
            kind,
            evidence.rationale(),
            next,
        );
        match appended {
            Ok(appended) => Ok(FinalCloseAppend::from_judgment_append(appended, evidence)),
            Err(error) => {
                let original = CloseLifecycleError::Evidence(error);
                let readback = self.evidence.read_cycle(command.source().cycle_id());
                match readback.ok().and_then(|records| {
                    converge_failed_final_close_append(
                        &records,
                        &prepared,
                        &command,
                        transition,
                        evidence,
                    )
                }) {
                    Some(converged) => Ok(converged),
                    None => Err(original),
                }
            }
        }
    }

    /// Atomically persists a Stage 10 factual source and the only judgment supported by its outcome.
    ///
    /// Complete, failed, blocked, and incomplete remain distinct factual outcomes while all use the
    /// same structural `FinalCloseReady -> FinalClose` transition after the exact report and summary
    /// are complete. The prepared short summary remains an input for a later user-facing send; this
    /// method does not claim delivery.
    ///
    /// # Errors
    /// Returns an error unless exact Stage 1 through Stage 9 readback, Stage 9 completion lineage,
    /// manifest hash, source metadata, runtime, and final outcome all match.
    pub fn final_close(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
    ) -> CloseLifecycleResult<FinalCloseAppend> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        if let Some(position) = records
            .iter()
            .position(|record| record.source().record_id() == source.record_id())
        {
            return self.replay_stored_final_close(
                &records,
                position,
                state,
                expected_previous_order,
                source,
            );
        }
        let evidence = FinalReportEvidence::decode(source.payload())?;
        if evidence.report_access().is_none() {
            let _ = self.prepare_final_close_evidence(
                state,
                expected_previous_order,
                source,
                evidence,
            )?;
            return Err(CloseLifecycleError::InvalidFinalSource);
        }
        let base_evidence = evidence.into_server_independent_base();
        let prepared = self.prepare_final_close_evidence(
            state,
            expected_previous_order,
            source.clone(),
            base_evidence,
        )?;
        self.append_prepared_final_close(prepared, source)
    }

    fn prepare_final_close_evidence(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
        base_evidence: FinalReportEvidence,
    ) -> CloseLifecycleResult<PreparedFinalClose> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let prefix = mutation_prefix(&records, &source, expected_previous_order)?;
        if replay_ordered_records(prefix)? != state {
            return Err(CloseLifecycleError::PersistedStateMismatch);
        }
        let committed = validate_final_close_candidate(prefix, state, &source, &base_evidence)?;
        Ok(PreparedFinalClose {
            state,
            expected_previous_order,
            prefix: StreamPrefixIdentity::new(prefix),
            metadata_source: source,
            base_evidence,
            committed,
        })
    }

    fn replay_stored_final_close(
        &self,
        records: &[StoredCanonicalSource],
        position: usize,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
    ) -> CloseLifecycleResult<FinalCloseAppend> {
        if position as u64 != expected_previous_order {
            return Err(CloseLifecycleError::ExpectedOrderMismatch);
        }
        if records[position].source() != &source {
            return Err(CloseLifecycleError::InvalidFinalSource);
        }
        let prefix = &records[..position];
        if replay_ordered_records(prefix)? != state {
            return Err(CloseLifecycleError::PersistedStateMismatch);
        }
        let evidence = FinalReportEvidence::decode(source.payload())?;
        let _ = validate_final_close_candidate(prefix, state, &source, &evidence)?;
        let (kind, next) = evidence.judgment();
        let appended = self.evidence.append_close_judgment(
            state,
            expected_previous_order,
            source,
            kind,
            evidence.rationale(),
            next,
        )?;
        if appended.receipt().disposition() != CommitDisposition::AlreadyPresent {
            return Err(CloseLifecycleError::InvalidFinalSource);
        }
        Ok(FinalCloseAppend::from_judgment_append(appended, evidence))
    }

    /// Atomically terminalizes one permanently rejected Stage 9 attempt without claiming success.
    ///
    /// # Errors
    /// Returns an error unless the exact `ReportClose` preparation and its typed permanent
    /// publication rejection are the complete reviewed prefix and the payload carries explicit
    /// non-success authority.
    pub fn final_close_non_success(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
    ) -> CloseLifecycleResult<NonSuccessCloseAppend> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let prefix = mutation_prefix(&records, &source, expected_previous_order)?;
        let replayed = replay_ordered_records(prefix)?;
        if replayed != state {
            return Err(CloseLifecycleError::PersistedStateMismatch);
        }
        let evidence = NonSuccessTerminalEvidenceV1::decode(source.payload())?;
        let context = inspect_report_close(prefix)?;
        let report_prefix = &prefix[..context.position()];
        let (report_control, reporter) =
            report_prefix_proofs(report_prefix, context.before_state(), context.evidence())?;
        validate_non_success_terminal_source(
            prefix,
            state,
            &source,
            &evidence,
            &context,
            &report_control,
            &reporter,
        )?;
        let appended = self.evidence.append_non_success_close(
            state,
            expected_previous_order,
            source,
            evidence.rationale(),
        )?;
        Ok(NonSuccessCloseAppend { appended, evidence })
    }

    /// Atomically closes any nonterminal cycle from one exact user termination request.
    ///
    /// # Errors
    /// Returns an error unless the raw request, runtime session/turn, complete reviewed prefix,
    /// deterministic summary, source identity, and dedicated structural action all match exactly.
    pub fn final_close_user_requested(
        &self,
        state: CycleState,
        expected_previous_order: u64,
        source: CanonicalSourceEnvelope,
    ) -> CloseLifecycleResult<UserTerminationCloseAppend> {
        let records = self.evidence.read_cycle(source.cycle_id())?;
        let prefix = mutation_prefix(&records, &source, expected_previous_order)?;
        let replayed = replay_ordered_records(prefix)?;
        if replayed != state {
            return Err(CloseLifecycleError::PersistedStateMismatch);
        }
        let evidence = UserTerminationEvidenceV1::decode(source.payload())?;
        validate_user_termination_source(prefix, state, &source, &evidence)?;
        if prefix.len() == records.len() {
            let current_prompt = serde_json::from_slice::<serde_json::Value>(evidence.exact_user_request())
                .ok().and_then(|raw| raw.get("prompt").and_then(serde_json::Value::as_str).map(str::to_owned));
            if current_prompt.as_deref().is_none_or(|prompt| !is_user_termination_prompt(prompt))
                || evidence.user_summary_input() != derive_user_termination_summary(prefix)?
            {
                return Err(CloseStreamValidationError::InvalidFinalSource.into());
            }
        }
        let appended = self.evidence.append_user_termination_close(
            state,
            expected_previous_order,
            source,
            evidence.rationale(),
        )?;
        Ok(UserTerminationCloseAppend { appended, evidence })
    }

    /// Derives the only user-facing summary accepted for a termination source.
    ///
    /// # Errors
    /// Returns an error when the exact first request cannot be reconstructed from the cycle.
    pub fn derive_user_termination_summary(&self, cycle_id: &str) -> CloseLifecycleResult<String> {
        let records = self.evidence.read_cycle(cycle_id)?;
        Ok(derive_user_termination_summary(&records)?)
    }

    /// Projects the exact termination summary from an already validated, immutable observation.
    /// This does not authorize a write or replace final-close validation at commit.
    ///
    /// # Errors
    /// Returns an error if the snapshot has no exact original user request.
    pub fn user_termination_summary_from_snapshot(
        snapshot: &CanonicalCycleSnapshot,
    ) -> CloseLifecycleResult<String> {
        Ok(derive_user_termination_summary(snapshot.records())?)
    }

    /// Reconstructs whether one ordered durable stream contains an exact normal final close.
    ///
    /// This is intentionally stricter than observing structural `CycleStateView::FinalClose`.
    ///
    /// # Errors
    /// Returns an error when the ordered stream cannot replay or its close graph is malformed.
    pub fn validate_exact_final_close(
        &self,
        cycle_id: &str,
    ) -> CloseLifecycleResult<FinalReportEvidence> {
        let records = self.evidence.read_cycle(cycle_id)?;
        let prefix = records
            .get(..records.len().checked_sub(1).ok_or(CloseLifecycleError::FinalCloseNotProved)?)
            .ok_or(CloseLifecycleError::FinalCloseNotProved)?;
        let context = inspect_report_close(prefix)?;
        let report_prefix = &prefix[..context.position()];
        let (report_control, reporter) =
            report_prefix_proofs(report_prefix, context.before_state(), context.evidence())?;
        let full_control = settled_control_proof(prefix)?;
        let proofs = CloseStreamProofs::new(report_control, reporter, full_control);
        Ok(exact_final_close(&records, &context, &proofs)?)
    }

    /// Reconstructs whether one ordered durable stream contains an exact non-success final close.
    ///
    /// # Errors
    /// Returns an error when the stream lacks the unique prepared report, permanent publication
    /// rejection, explicit non-success authority, or exact structural final close.
    pub fn validate_exact_non_success_final_close(
        &self,
        cycle_id: &str,
    ) -> CloseLifecycleResult<NonSuccessTerminalEvidenceV1> {
        let records = self.evidence.read_cycle(cycle_id)?;
        let prefix = records
            .get(..records.len().checked_sub(1).ok_or(CloseLifecycleError::FinalCloseNotProved)?)
            .ok_or(CloseLifecycleError::FinalCloseNotProved)?;
        let context = inspect_report_close(prefix)?;
        let report_prefix = &prefix[..context.position()];
        let (report_control, reporter) =
            report_prefix_proofs(report_prefix, context.before_state(), context.evidence())?;
        Ok(exact_non_success_final_close(&records, &context, &report_control, &reporter)?)
    }

    /// Reconstructs one exact generic user-requested terminal close.
    ///
    /// # Errors
    /// Returns an error when the terminal source/action/raw request graph is incomplete or invalid.
    pub fn validate_exact_user_termination_final_close(
        &self,
        cycle_id: &str,
    ) -> CloseLifecycleResult<UserTerminationEvidenceV1> {
        let records = self.evidence.read_cycle(cycle_id)?;
        Ok(exact_user_termination_final_close(&records)?)
    }
}

fn validate_stored_stage9_judgment(
    records: &[StoredCanonicalSource],
    position: usize,
) -> CloseLifecycleResult<()> {
    let prefix = &records[..position];
    let state = replay_ordered_records(prefix)?;
    let context = inspect_report_close(prefix)?;
    let report_prefix = &prefix[..context.position()];
    let (report_control, reporter) =
        report_prefix_proofs(report_prefix, context.before_state(), context.evidence())?;
    let full_control = settled_control_proof(prefix)?;
    let proofs = CloseStreamProofs::new(report_control, reporter, full_control);
    let record = &records[position];
    let outcome = Stage9PublicationOutcomeEvidenceV1::decode(record.source().payload())?;
    validate_stage9_close_judgment(prefix, state, record.source(), &outcome, &context, &proofs)?;
    let Some(PersistedCycleAction::Judgment(action)) = record.action() else {
        return Err(CloseLifecycleError::InvalidCloseJudgment);
    };
    let (kind, next) = outcome.judgment();
    if action.kind() != kind || action.next() != next {
        return Err(CloseLifecycleError::InvalidCloseJudgment);
    }
    Ok(())
}

fn validate_stored_presentation(
    records: &[StoredCanonicalSource],
    position: usize,
) -> CloseLifecycleResult<()> {
    let prefix = &records[..position];
    let state = replay_ordered_records(prefix)?;
    let context = inspect_report_close(prefix)?;
    let report_prefix = &prefix[..context.position()];
    let (report_control, reporter) =
        report_prefix_proofs(report_prefix, context.before_state(), context.evidence())?;
    let full_control = settled_control_proof(prefix)?;
    let proofs = CloseStreamProofs::new(report_control, reporter, full_control);
    let record = &records[position];
    let evidence = ReportPresentationEvidence::decode(record.source().payload())?;
    validate_presentation_source(prefix, state, record.source(), &evidence, &context, &proofs)?;
    if record.action().is_some() {
        return Err(CloseLifecycleError::InvalidPresentationSource);
    }
    Ok(())
}

fn report_prefix_proofs(
    prefix: &[StoredCanonicalSource],
    state: CycleState,
    evidence: &ReportCloseEvidence,
) -> CloseLifecycleResult<(SettledControlStreamProof, AcceptedStage9ReporterProof)> {
    let control = settled_control_proof(prefix)?;
    let (reporter, _) = validate_accepted_stage9_reporter(
        prefix,
        state,
        evidence.reporter_injection_record_id(),
        evidence.reporter_return_record_id(),
        evidence.reporter_judgment_record_id(),
    )?;
    Ok((control, reporter))
}

fn settled_control_proof(
    records: &[StoredCanonicalSource],
) -> CloseLifecycleResult<SettledControlStreamProof> {
    validate_complete_control_continuity(records)
        .map_err(|_| CloseLifecycleError::InvalidInterveningControl)
}

fn validate_final_close_candidate(
    prefix: &[StoredCanonicalSource],
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    evidence: &FinalReportEvidence,
) -> CloseLifecycleResult<Stage9CommittedReceiptV1> {
    let context = inspect_report_close(prefix)?;
    let report_prefix = &prefix[..context.position()];
    let (report_control, reporter) =
        report_prefix_proofs(report_prefix, context.before_state(), context.evidence())?;
    let full_control = settled_control_proof(prefix)?;
    let proofs = CloseStreamProofs::new(report_control, reporter, full_control);
    Ok(validate_final_source(prefix, state, source, evidence, &context, &proofs)?)
}

fn converge_failed_final_close_append(
    records: &[StoredCanonicalSource],
    prepared: &PreparedFinalClose,
    command: &CanonicalSourceCommit,
    transition: ody_domain::canonical_cycle::StateTransition,
    attempted_evidence: FinalReportEvidence,
) -> Option<FinalCloseAppend> {
    let position = usize::try_from(prepared.expected_previous_order).ok()?;
    if records.len() != position.checked_add(1)? {
        return None;
    }
    let prefix = records.get(..position)?;
    let stored = records.get(position)?;
    if !prepared.prefix.matches(prefix)
        || replay_ordered_records(prefix).ok()? != prepared.state
        || !stored.matches_commit(command)
    {
        return None;
    }
    let stored_evidence = FinalReportEvidence::decode(stored.source().payload()).ok()?;
    if stored_evidence != attempted_evidence
        || stored_evidence.report_access().is_none()
        || stored_evidence.frozen_user_response().is_none()
        || stored_evidence.clone().into_server_independent_base() != prepared.base_evidence
    {
        return None;
    }
    let committed = validate_final_close_candidate(
        prefix,
        prepared.state,
        stored.source(),
        &stored_evidence,
    )
    .ok()?;
    if committed.current_publication_id() != prepared.current_publication_id()
        || committed.current_pointer_sha256() != prepared.current_pointer_sha256()
    {
        return None;
    }
    Some(FinalCloseAppend {
        receipt: CanonicalCommitReceipt::new(
            CommitDisposition::AlreadyPresent,
            stored.order(),
            stored.source().envelope_hash(),
            stored.after_state(),
        ),
        transition,
        evidence: stored_evidence,
    })
}

fn same_source_metadata(
    base: &CanonicalSourceEnvelope,
    current: &CanonicalSourceEnvelope,
) -> bool {
    base.record_id() == current.record_id()
        && base.cycle_id() == current.cycle_id()
        && base.source_ref() == current.source_ref()
        && base.stage() == current.stage()
        && base.role() == current.role()
        && base.kind() == current.kind()
        && base.captured_at() == current.captured_at()
        && base.runtime() == current.runtime()
        && base.related_source_record_ids() == current.related_source_record_ids()
}

fn mutation_prefix<'a>(
    records: &'a [StoredCanonicalSource],
    source: &CanonicalSourceEnvelope,
    expected_previous_order: u64,
) -> CloseLifecycleResult<&'a [StoredCanonicalSource]> {
    if let Some(position) =
        records.iter().position(|record| record.source().record_id() == source.record_id())
    {
        if position as u64 != expected_previous_order {
            return Err(CloseLifecycleError::ExpectedOrderMismatch);
        }
        return Ok(&records[..position]);
    }
    if records.len() as u64 != expected_previous_order {
        return Err(CloseLifecycleError::ExpectedOrderMismatch);
    }
    Ok(records)
}

/// Close lifecycle failure.
#[derive(Debug)]
pub enum CloseLifecycleError {
    /// Exact evidence persistence or replay failed.
    Evidence(CanonicalEvidenceServiceError),
    /// Typed close payload validation failed.
    CloseEvidence(CloseEvidenceError),
    /// Typed Stage 10 presentation payload validation failed.
    PresentationEvidence(ReportPresentationError),
    /// Durable delegated reporter-chain reconstruction failed.
    DelegatedLifecycle(DelegatedLifecycleError),
    /// Caller state differs from durable replay.
    PersistedStateMismatch,
    /// Caller order differs from the exact mutation prefix.
    ExpectedOrderMismatch,
    /// Stage 9 close source metadata or state is invalid.
    InvalidCloseSource,
    /// Stage 9 did not audit and relate the exact durable prefix.
    InvalidCloseLineage,
    /// A different Stage 9 close aggregate already exists for this attempt.
    DuplicateClosePhase,
    /// Rows between close phases are not complete permitted no-state-change control pairs.
    InvalidInterveningControl,
    /// Accepted reporter judgment is malformed or mismatched.
    InvalidReporterJudgment,
    /// Exact reporter injection or report contract is invalid.
    InvalidReporterInjection,
    /// Stage 9 aggregate is absent.
    MissingReportCloseEvidence,
    /// Stage 9 close judgment source is invalid.
    InvalidCloseJudgment,
    /// Stage 10 source metadata or state is invalid.
    InvalidFinalSource,
    /// Stage 10 did not review and relate the exact Stage 1 through Stage 9 prefix.
    InvalidFinalLineage,
    /// Exact Stage 9 completion judgment is absent.
    MissingStage9Completion,
    /// Stage 9 completion, aggregate, or manifest is invalid.
    InvalidStage9Completion,
    /// Stage 10 presentation source metadata or state is invalid.
    InvalidPresentationSource,
    /// Stage 10 presentation does not bind the exact Stage 9 graph.
    InvalidPresentationLineage,
    /// Stage 9 evidence does not carry the expected trusted publication.
    InvalidStage9Publication,
    /// A current content-addressed final close lacks presentation evidence.
    MissingPresentation,
    /// More than one Stage 10 presentation exists.
    DuplicatePresentation,
    /// Structural terminal state lacks an exact complete final-close graph.
    FinalCloseNotProved,
}

impl From<CanonicalEvidenceServiceError> for CloseLifecycleError {
    fn from(error: CanonicalEvidenceServiceError) -> Self {
        Self::Evidence(error)
    }
}

impl From<CloseEvidenceError> for CloseLifecycleError {
    fn from(error: CloseEvidenceError) -> Self {
        Self::CloseEvidence(error)
    }
}

impl From<ReportPresentationError> for CloseLifecycleError {
    fn from(error: ReportPresentationError) -> Self {
        Self::PresentationEvidence(error)
    }
}

impl From<DelegatedLifecycleError> for CloseLifecycleError {
    fn from(error: DelegatedLifecycleError) -> Self {
        Self::DelegatedLifecycle(error)
    }
}

impl From<CloseStreamValidationError> for CloseLifecycleError {
    fn from(error: CloseStreamValidationError) -> Self {
        match error {
            CloseStreamValidationError::Evidence(error) => Self::Evidence(error),
            CloseStreamValidationError::CloseEvidence(error) => Self::CloseEvidence(error),
            CloseStreamValidationError::InvalidCloseSource => Self::InvalidCloseSource,
            CloseStreamValidationError::InvalidCloseLineage => Self::InvalidCloseLineage,
            CloseStreamValidationError::DuplicateClosePhase => Self::DuplicateClosePhase,
            CloseStreamValidationError::InvalidInterveningControl => {
                Self::InvalidInterveningControl
            }
            CloseStreamValidationError::InvalidReporterJudgment => Self::InvalidReporterJudgment,
            CloseStreamValidationError::InvalidReporterInjection => Self::InvalidReporterInjection,
            CloseStreamValidationError::MissingReportCloseEvidence => {
                Self::MissingReportCloseEvidence
            }
            CloseStreamValidationError::InvalidCloseJudgment => Self::InvalidCloseJudgment,
            CloseStreamValidationError::InvalidFinalSource => Self::InvalidFinalSource,
            CloseStreamValidationError::InvalidFinalLineage => Self::InvalidFinalLineage,
            CloseStreamValidationError::MissingStage9Completion => Self::MissingStage9Completion,
            CloseStreamValidationError::InvalidStage9Completion => Self::InvalidStage9Completion,
            CloseStreamValidationError::InvalidPresentationSource => {
                Self::InvalidPresentationSource
            }
            CloseStreamValidationError::InvalidPresentationLineage => {
                Self::InvalidPresentationLineage
            }
            CloseStreamValidationError::InvalidStage9Publication => Self::InvalidStage9Publication,
            CloseStreamValidationError::MissingPresentation => Self::MissingPresentation,
            CloseStreamValidationError::DuplicatePresentation => Self::DuplicatePresentation,
            CloseStreamValidationError::FinalCloseNotProved => Self::FinalCloseNotProved,
        }
    }
}

impl fmt::Display for CloseLifecycleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for CloseLifecycleError {}

/// Close lifecycle result.
pub type CloseLifecycleResult<T> = Result<T, CloseLifecycleError>;
