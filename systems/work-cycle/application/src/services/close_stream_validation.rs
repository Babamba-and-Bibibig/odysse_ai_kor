//! Pure validation of immutable Stage 9 and Stage 10 close-stream graphs.

mod failure_termination;
pub(crate) use failure_termination::{exact_failure_termination_final_close, validate_failure_termination_source};

use ody_domain::canonical_close::{
    CloseEvidenceError, FinalReportEvidence, NonSuccessTerminalEvidenceV1, ReportCloseEvidence,
    ReportCloseOutcome, Stage9CommittedReceiptV1, Stage9PublicationOutcomeEvidenceV1,
    Stage9PublicationOutcomeV1, Stage10ReportAccessObservationV1, UserTerminationEvidenceV1,
};
use ody_domain::canonical_cycle::{
    CanonicalStage, CycleState, CycleStateView, JudgmentKind, NextDecision,
};
use ody_domain::canonical_delegation::ResultReceivedUnjudged;
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceKind, PersistedControlKind,
    PersistedCycleAction, ProvenanceRef, RuntimeProvenance, Sha256Digest,
};
use ody_domain::canonical_presentation::{ReportPresentationError, ReportPresentationEvidence};
use ody_domain::project_history::{
    CANONICAL_EVIDENCE_APPLICATION_ID_V1, CANONICAL_EVIDENCE_USER_VERSION_V1, CanonicalAnchorV1,
};
use ody_domain::project_history_hash::{CanonicalPrefixRecordV1, CanonicalPrefixV1};

use crate::ports::canonical_evidence_store::StoredCanonicalSource;
use crate::services::canonical_evidence_service::{
    CanonicalEvidenceServiceError, replay_ordered_records,
};
use crate::services::control_boundary_service::current_formal_root_record_is_exact;

pub(crate) const EXACT_USER_TERMINATION_MARKER_VALUE: &str = ody_domain::cycle_prompt::END;
const FORMAL_CYCLE_START_MARKER: &str = ody_domain::cycle_prompt::START;

/// The exact marker may have surrounding prose, but conflicting control markers
/// must remain invalid at both ingress and durable replay.
pub(crate) fn is_user_termination_prompt(prompt: &str) -> bool {
    ody_domain::cycle_prompt::CURRENT.only(prompt, ody_domain::cycle_prompt::Action::End)
}
const MAX_TASK_CHARACTERS: usize = 160;

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordIdentity {
    order: u64,
    envelope_hash: Sha256Digest,
    before_state: Sha256Digest,
    after_state: Sha256Digest,
    action: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StreamPrefixIdentity(Vec<RecordIdentity>);

impl StreamPrefixIdentity {
    pub(crate) fn new(records: &[StoredCanonicalSource]) -> Self {
        Self(
            records
                .iter()
                .map(|record| RecordIdentity {
                    order: record.order().get(),
                    envelope_hash: record.source().envelope_hash(),
                    before_state: record.before_state().digest(),
                    after_state: record.after_state().digest(),
                    action: record.action().map(PersistedCycleAction::encode),
                })
                .collect(),
        )
    }

    pub(crate) fn matches(&self, records: &[StoredCanonicalSource]) -> bool {
        self == &Self::new(records)
    }
}

/// Proof that permission, interruption, and compact streams are exact and settled for one prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SettledControlStreamProof {
    prefix: StreamPrefixIdentity,
}

impl SettledControlStreamProof {
    pub(crate) fn new(records: &[StoredCanonicalSource]) -> Self {
        Self { prefix: StreamPrefixIdentity::new(records) }
    }

    fn matches(&self, records: &[StoredCanonicalSource]) -> bool {
        self.prefix.matches(records)
    }
}

/// Proof of the exact accepted Stage 9 delegated reporter relation for one prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AcceptedStage9ReporterProof {
    prefix: StreamPrefixIdentity,
    accepted_result: ResultReceivedUnjudged,
    injection_hash: Sha256Digest,
    judgment_runtime: RuntimeProvenance,
    judgment_position: usize,
}

impl AcceptedStage9ReporterProof {
    pub(crate) fn new(
        records: &[StoredCanonicalSource],
        accepted_result: ResultReceivedUnjudged,
        injection_hash: Sha256Digest,
        judgment_runtime: RuntimeProvenance,
        judgment_position: usize,
    ) -> Self {
        Self {
            prefix: StreamPrefixIdentity::new(records),
            accepted_result,
            injection_hash,
            judgment_runtime,
            judgment_position,
        }
    }

    pub(crate) const fn accepted_result(&self) -> &ResultReceivedUnjudged {
        &self.accepted_result
    }

    fn matches(&self, records: &[StoredCanonicalSource]) -> bool {
        self.prefix.matches(records) && self.judgment_position < records.len()
    }
}

/// Proof bundle for a report prefix and its containing Stage 9 or Stage 10 prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CloseStreamProofs {
    report_control: SettledControlStreamProof,
    reporter: AcceptedStage9ReporterProof,
    full_control: SettledControlStreamProof,
}

impl CloseStreamProofs {
    pub(crate) const fn new(
        report_control: SettledControlStreamProof,
        reporter: AcceptedStage9ReporterProof,
        full_control: SettledControlStreamProof,
    ) -> Self {
        Self { report_control, reporter, full_control }
    }
}

/// Read-only position and payload of the unique Stage 9 close aggregate in one stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReportCloseContext {
    stream: StreamPrefixIdentity,
    position: usize,
    before_state: CycleState,
    evidence: ReportCloseEvidence,
}

impl ReportCloseContext {
    pub(crate) const fn position(&self) -> usize {
        self.position
    }

    pub(crate) const fn before_state(&self) -> CycleState {
        self.before_state
    }

    pub(crate) const fn evidence(&self) -> &ReportCloseEvidence {
        &self.evidence
    }

    fn matches(&self, records: &[StoredCanonicalSource]) -> bool {
        self.stream.matches(records) && self.position < records.len()
    }
}

/// Locates and decodes the unique Stage 9 close aggregate without accepting it yet.
pub(crate) fn inspect_report_close(
    records: &[StoredCanonicalSource],
) -> CloseStreamValidationResult<ReportCloseContext> {
    let position = unique_report_close_position(records)?;
    let before_state = replay_ordered_records(&records[..position])?;
    let evidence = ReportCloseEvidence::decode(records[position].source().payload())?;
    Ok(ReportCloseContext {
        stream: StreamPrefixIdentity::new(records),
        position,
        before_state,
        evidence,
    })
}

/// Validates one not-yet-appended Stage 9 aggregate against its exact durable prefix.
pub(crate) fn validate_report_close_source(
    prefix: &[StoredCanonicalSource],
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    evidence: &ReportCloseEvidence,
    control: &SettledControlStreamProof,
    reporter: &AcceptedStage9ReporterProof,
) -> CloseStreamValidationResult<()> {
    if !control.matches(prefix) {
        return Err(CloseStreamValidationError::InvalidInterveningControl);
    }
    if !reporter.matches(prefix) {
        return Err(CloseStreamValidationError::InvalidReporterJudgment);
    }
    if !matches!(state.view(), CycleStateView::ReportCloseOperations(_))
        || source.cycle_id() != evidence.cycle_id()
        || source.stage() != CanonicalStage::ReportClose
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::ReportClose
        || !evidence.matches_state(state)
    {
        return Err(CloseStreamValidationError::InvalidCloseSource);
    }
    if prefix.iter().skip(super::stage_transition::report_epoch_start(prefix))
        .any(|record| record.source().kind() == CanonicalSourceKind::ReportClose) {
        return Err(CloseStreamValidationError::DuplicateClosePhase);
    }
    let audited = record_ids(prefix);
    if evidence.audited_source_record_ids() != audited
        || source.related_source_record_ids() != audited
    {
        return Err(CloseStreamValidationError::InvalidCloseLineage);
    }
    if !close_source_runtime_matches(
        prefix,
        reporter.judgment_position,
        source.runtime(),
        &reporter.judgment_runtime,
    ) {
        return Err(CloseStreamValidationError::InvalidReporterJudgment);
    }
    if reporter.injection_hash != evidence.reporter_injection_hash() {
        return Err(CloseStreamValidationError::InvalidReporterInjection);
    }
    validate_intervening_control_rows(prefix, reporter.judgment_position + 1, prefix.len())
}

/// Validates the exact Stage 9 close judgment source and its already-durable aggregate.
pub(crate) fn validate_stage9_close_judgment(
    prefix: &[StoredCanonicalSource],
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    outcome: &Stage9PublicationOutcomeEvidenceV1,
    context: &ReportCloseContext,
    proofs: &CloseStreamProofs,
) -> CloseStreamValidationResult<()> {
    if !context.matches(prefix) || !proofs.full_control.matches(prefix) {
        return Err(CloseStreamValidationError::InvalidInterveningControl);
    }
    let report_record = &prefix[context.position];
    validate_report_close_source(
        &prefix[..context.position],
        context.before_state,
        report_record.source(),
        &context.evidence,
        &proofs.report_control,
        &proofs.reporter,
    )?;
    validate_intervening_control_rows(prefix, context.position + 1, prefix.len())?;
    validate_stage9_judgment_source(
        prefix,
        state,
        source,
        report_record,
        &context.evidence,
        outcome,
    )
    .map(|_| ())
}

/// Validates a user-authorized non-success close against the exact permanent Stage 9 blocker.
pub(crate) fn validate_non_success_terminal_source(
    prefix: &[StoredCanonicalSource],
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    evidence: &NonSuccessTerminalEvidenceV1,
    context: &ReportCloseContext,
    report_control: &SettledControlStreamProof,
    reporter: &AcceptedStage9ReporterProof,
) -> CloseStreamValidationResult<()> {
    if !context.matches(prefix)
        || !matches!(
            state.view(),
            CycleStateView::Blocked(attempt) if attempt.stage() == CanonicalStage::ReportClose
        )
        || source.cycle_id() != evidence.cycle_id()
        || source.stage() != CanonicalStage::ReportClose
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::FinalClose
        || !evidence.matches_state(state)
    {
        return Err(CloseStreamValidationError::InvalidFinalSource);
    }
    let reviewed = record_ids(prefix);
    if evidence.reviewed_source_record_ids() != reviewed
        || source.related_source_record_ids() != reviewed
    {
        return Err(CloseStreamValidationError::InvalidFinalLineage);
    }
    let report_record = &prefix[context.position];
    if report_record.source().record_id() != evidence.report_close_record_id() {
        return Err(CloseStreamValidationError::InvalidFinalLineage);
    }
    validate_report_close_source(
        &prefix[..context.position],
        context.before_state,
        report_record.source(),
        &context.evidence,
        report_control,
        reporter,
    )?;
    let mut blocking_position =
        prefix.len().checked_sub(1).ok_or(CloseStreamValidationError::MissingStage9Completion)?;
    while matches!(prefix[blocking_position].action(), Some(PersistedCycleAction::Control(action))
        if matches!(action.kind(), PersistedControlKind::UserContinuation | PersistedControlKind::RootTurnRecovery))
    {
        if !super::control_boundary_service::user_continuation_record_is_exact(
            &prefix[blocking_position],
            &prefix[..blocking_position],
        ) && !super::control_boundary_service::root_turn_recovery::record_is_exact(
            &prefix[blocking_position], &prefix[..blocking_position],
        ) {
            return Err(CloseStreamValidationError::InvalidInterveningControl);
        }
        blocking_position = blocking_position
            .checked_sub(1)
            .ok_or(CloseStreamValidationError::MissingStage9Completion)?;
    }
    if blocking_position <= context.position {
        return Err(CloseStreamValidationError::MissingStage9Completion);
    }
    let blocking = &prefix[blocking_position];
    let Some(PersistedCycleAction::Judgment(action)) = blocking.action() else {
        return Err(CloseStreamValidationError::MissingStage9Completion);
    };
    let outcome = Stage9PublicationOutcomeEvidenceV1::decode(blocking.source().payload())
        .map_err(|_| CloseStreamValidationError::InvalidStage9Completion)?;
    validate_stage9_judgment_source(
        &prefix[..blocking_position],
        context.before_state,
        blocking.source(),
        report_record,
        &context.evidence,
        &outcome,
    )
    .map_err(|_| CloseStreamValidationError::InvalidStage9Completion)?;
    let exact_blocking_anchor = canonical_anchor(prefix, blocking_position)?;
    if !matches!(outcome.outcome(), Stage9PublicationOutcomeV1::PermanentlyRejected(_))
        || action.kind() != JudgmentKind::Stage9Incomplete
        || action.next() != NextDecision::RemainBlocked
        || evidence.blocking_judgment_anchor() != &exact_blocking_anchor
        || !close_source_runtime_matches(
            prefix,
            blocking_position,
            source.runtime(),
            blocking.source().runtime(),
        )
    {
        return Err(CloseStreamValidationError::InvalidStage9Completion);
    }
    validate_intervening_control_rows(prefix, context.position + 1, blocking_position)
}

/// Validates one exact user-requested terminal close independently of Stage 9 publication.
pub(crate) fn validate_user_termination_source(
    prefix: &[StoredCanonicalSource],
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    evidence: &UserTerminationEvidenceV1,
) -> CloseStreamValidationResult<()> {
    let attempt = state.attempt().ok_or(CloseStreamValidationError::InvalidFinalSource)?;
    if source.cycle_id() != evidence.cycle_id()
        || source.stage() != attempt.stage()
        || source.role() != CanonicalRole::User
        || source.kind() != CanonicalSourceKind::FinalClose
        || !evidence.matches_state(state)
    {
        return Err(CloseStreamValidationError::InvalidFinalSource);
    }
    let reviewed = record_ids(prefix);
    if reviewed.is_empty()
        || evidence.reviewed_source_record_ids() != reviewed
        || source.related_source_record_ids() != reviewed
    {
        return Err(CloseStreamValidationError::InvalidFinalLineage);
    }
    if !stored_termination_summary_matches(prefix, evidence.user_summary_input())? {
        return Err(CloseStreamValidationError::InvalidFinalSource);
    }
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(evidence.exact_user_request())
    else {
        return Err(CloseStreamValidationError::InvalidFinalSource);
    };
    let Some(payload) = payload.as_object() else {
        return Err(CloseStreamValidationError::InvalidFinalSource);
    };
    let session_id = payload.get("session_id").and_then(serde_json::Value::as_str);
    let turn_id = payload.get("turn_id").and_then(serde_json::Value::as_str);
    let prompt = payload.get("prompt").and_then(serde_json::Value::as_str);
    let raw_hash = Sha256Digest::of_payload(evidence.exact_user_request());
    let runtime = source.runtime();
    if payload.get("hook_event_name").and_then(serde_json::Value::as_str)
        != Some("UserPromptSubmit")
        || !session_id.is_some_and(exact_nonblank_text)
        || !turn_id.is_some_and(exact_nonblank_text)
        || prompt.is_none_or(|prompt| {
            !ody_domain::cycle_prompt::CURRENT.stored_only(prompt, ody_domain::cycle_prompt::Action::End)
                && !ody_domain::cycle_prompt::STORED_PROFILES.iter()
                    .any(|markers| markers.stored_only(prompt, ody_domain::cycle_prompt::Action::End))
        })
        || session_id != runtime.runtime_session_ref().value()
        || turn_id != runtime.runtime_turn_ref().value()
        || runtime.logical_agent_id().value() != Some("xavi-user")
        || runtime.runtime_agent_id() != &ProvenanceRef::NotApplicable
        || runtime.parent_logical_agent_id() != &ProvenanceRef::NotApplicable
        || source.record_id() != format!("{}-codex-user-termination-{raw_hash}", source.cycle_id())
        || source.source_ref() != format!("{}:codex-user-termination:{raw_hash}", source.cycle_id())
    {
        return Err(CloseStreamValidationError::InvalidFinalSource);
    }
    Ok(())
}

pub(crate) fn derive_user_termination_summary(
    records: &[StoredCanonicalSource],
) -> CloseStreamValidationResult<String> {
    let concise = ody_domain::cycle_prompt::stored_task_description(&initial_task_prompt(records)?);
    Ok(format!("작업싸이클을 종료했습니다: {concise} (사용자 요청으로 미완료 종료)"))
}

fn stored_termination_summary_matches(
    records: &[StoredCanonicalSource],
    summary: &str,
) -> CloseStreamValidationResult<bool> {
    let prompt = initial_task_prompt(records)?;
    let concise = ody_domain::cycle_prompt::stored_task_description(&prompt);
    if summary == format!("작업싸이클을 종료했습니다: {concise} (사용자 요청으로 미완료 종료)") {
        return Ok(true);
    }
    // Preserve the exact previous current-edition algorithm as well as wire profiles.
    let previous = termination_task(&prompt, FORMAL_CYCLE_START_MARKER,
        &ody_domain::cycle_prompt::stored_task_description(""));
    if summary == format!("작업싸이클을 종료했습니다: {previous} (사용자 요청으로 미완료 종료)") {
        return Ok(true);
    }
    // Exact formats from published editions. Never translate these stored bytes.
    for (start, prefix, suffix, absent) in [
        ("1작업싸이클 시작)", "작업싸이클을 종료했습니다: ", " (사용자 요청으로 미완료 종료)", "최초 시작 입력에 작업 설명 없음"),
        ("작업_시작)", "작업싸이클을 종료했습니다: ", " (사용자 요청으로 미완료 종료)", "최초 시작 입력에 작업 설명 없음"),
        ("job_cycle start)", "Job cycle ended: ", " (ended unfinished at the user’s request)", "No task description in the initial start input"),
    ] {
        if summary == format!("{prefix}{}{suffix}", termination_task(&prompt, start, absent))
            || summary == format!("{prefix}{concise}{suffix}") {
            return Ok(true);
        }
    }
    Ok(false)
}


fn termination_task(prompt: &str, start: &str, absent: &str) -> String {
    // Historical byte validation only. Keep the original replacement and truncation.
    let task = prompt.replacen(start, "", 1);
    let normalized = task.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        return absent.into();
    }
    let mut characters = normalized.chars();
    let mut concise = characters.by_ref().take(MAX_TASK_CHARACTERS).collect::<String>();
    if characters.next().is_some() { concise.push('…'); }
    concise
}

fn initial_task_prompt(records: &[StoredCanonicalSource]) -> CloseStreamValidationResult<String> {
    let first_request = records
        .iter()
        .find(|record| {
            record.source().stage() == CanonicalStage::UserRequest
                && record.source().role() == CanonicalRole::User
                && record.source().kind() == CanonicalSourceKind::UserBoundary
        })
        .ok_or(CloseStreamValidationError::InvalidFinalLineage)?;
    serde_json::from_slice::<serde_json::Value>(first_request.source().payload())
        .ok()
        .and_then(|value| {
            value.get("prompt").and_then(serde_json::Value::as_str).map(str::to_owned)
        })
        .or_else(|| std::str::from_utf8(first_request.source().payload()).ok().map(str::to_owned))
        .ok_or(CloseStreamValidationError::InvalidFinalLineage)
}

/// Validates one not-yet-appended Stage 10 presentation against its trusted Stage 9 publication.
pub(crate) fn validate_presentation_source(
    prefix: &[StoredCanonicalSource],
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    evidence: &ReportPresentationEvidence,
    context: &ReportCloseContext,
    proofs: &CloseStreamProofs,
) -> CloseStreamValidationResult<()> {
    if !context.matches(prefix) || !proofs.full_control.matches(prefix) {
        return Err(CloseStreamValidationError::InvalidInterveningControl);
    }
    if !matches!(
        state.view(),
        CycleStateView::Active(attempt) if attempt.stage() == CanonicalStage::FinalReport
    ) || source.cycle_id() != evidence.cycle_id()
        || source.stage() != CanonicalStage::FinalReport
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::ReportPresentation
        || !evidence.matches_state(state)
    {
        return Err(CloseStreamValidationError::InvalidPresentationSource);
    }
    if prefix.iter().skip(super::stage_transition::report_epoch_start(prefix))
        .any(|record| record.source().kind() == CanonicalSourceKind::ReportPresentation)
    {
        return Err(CloseStreamValidationError::DuplicatePresentation);
    }
    let report_record = &prefix[context.position];
    if report_record.source().record_id() != evidence.stage9_close_record_id() {
        return Err(CloseStreamValidationError::InvalidPresentationLineage);
    }
    let stage9_position = prefix
        .iter()
        .position(|record| record.source().record_id() == evidence.stage9_judgment_record_id())
        .ok_or(CloseStreamValidationError::MissingStage9Completion)?;
    let stage9_judgment = &prefix[stage9_position];
    let Some(PersistedCycleAction::Judgment(stage9_action)) = stage9_judgment.action() else {
        return Err(CloseStreamValidationError::MissingStage9Completion);
    };
    let related = [
        evidence.stage9_close_record_id().to_owned(),
        evidence.stage9_judgment_record_id().to_owned(),
    ];
    if context.position >= stage9_position
        || source.related_source_record_ids() != related
        || !close_source_runtime_matches(
            prefix,
            stage9_position,
            source.runtime(),
            stage9_judgment.source().runtime(),
        )
        || stage9_action.kind() != JudgmentKind::Stage9Complete
        || stage9_action.next() != NextDecision::Enter(CanonicalStage::FinalReport)
    {
        return Err(CloseStreamValidationError::InvalidPresentationLineage);
    }
    let stage9_outcome =
        Stage9PublicationOutcomeEvidenceV1::decode(stage9_judgment.source().payload())
            .map_err(|_| CloseStreamValidationError::InvalidStage9Completion)?;
    validate_stage9_judgment_source(
        &prefix[..stage9_position],
        context.before_state,
        stage9_judgment.source(),
        report_record,
        &context.evidence,
        &stage9_outcome,
    )
    .map_err(|_| CloseStreamValidationError::InvalidStage9Completion)?;
    if !matches!(stage9_outcome.outcome(), Stage9PublicationOutcomeV1::Committed(_)) {
        return Err(CloseStreamValidationError::InvalidStage9Completion);
    }
    validate_report_close_source(
        &prefix[..context.position],
        context.before_state,
        report_record.source(),
        &context.evidence,
        &proofs.report_control,
        &proofs.reporter,
    )?;
    validate_intervening_control_rows(prefix, context.position + 1, stage9_position)?;
    validate_intervening_control_rows(prefix, stage9_position + 1, prefix.len())?;
    let publication = context
        .evidence
        .publication()
        .ok_or(CloseStreamValidationError::InvalidStage9Publication)?;
    if context.evidence.outcome() != ReportCloseOutcome::Prepared
        || publication.publication_id() != evidence.publication_id()
        || publication.artifact_set_hash() != evidence.artifact_set_hash()
        || context.evidence.report_location() != Some(evidence.report_location())
    {
        return Err(CloseStreamValidationError::InvalidStage9Publication);
    }
    Ok(())
}

/// Validates one Stage 10 source against the exact reviewed Stage 9 graph.
pub(crate) fn validate_final_source(
    prefix: &[StoredCanonicalSource],
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    evidence: &FinalReportEvidence,
    context: &ReportCloseContext,
    proofs: &CloseStreamProofs,
) -> CloseStreamValidationResult<Stage9CommittedReceiptV1> {
    if !context.matches(prefix) || !proofs.full_control.matches(prefix) {
        return Err(CloseStreamValidationError::InvalidInterveningControl);
    }
    if !matches!(
        state.view(),
        CycleStateView::Active(attempt) if attempt.stage() == CanonicalStage::FinalReport
    ) || source.cycle_id() != evidence.cycle_id()
        || source.stage() != CanonicalStage::FinalReport
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::FinalClose
        || !evidence.matches_state(state)
    {
        return Err(CloseStreamValidationError::InvalidFinalSource);
    }
    let reviewed = record_ids(prefix);
    if evidence.reviewed_source_record_ids() != reviewed
        || source.related_source_record_ids() != reviewed
    {
        return Err(CloseStreamValidationError::InvalidFinalLineage);
    }

    let stage9_position = prefix
        .iter()
        .position(|record| record.source().record_id() == evidence.stage9_judgment_record_id())
        .ok_or(CloseStreamValidationError::MissingStage9Completion)?;
    let stage9_judgment = &prefix[stage9_position];
    let Some(PersistedCycleAction::Judgment(stage9_action)) = stage9_judgment.action() else {
        return Err(CloseStreamValidationError::MissingStage9Completion);
    };
    if context.position >= stage9_position
        || prefix[context.position].source().record_id() != evidence.stage9_close_record_id()
    {
        return Err(CloseStreamValidationError::InvalidStage9Completion);
    }
    let report_record = &prefix[context.position];
    let stage9_outcome =
        Stage9PublicationOutcomeEvidenceV1::decode(stage9_judgment.source().payload())
            .map_err(|_| CloseStreamValidationError::InvalidStage9Completion)?;
    validate_stage9_judgment_source(
        &prefix[..stage9_position],
        context.before_state,
        stage9_judgment.source(),
        report_record,
        &context.evidence,
        &stage9_outcome,
    )
    .map_err(|_| CloseStreamValidationError::InvalidStage9Completion)?;
    let Stage9PublicationOutcomeV1::Committed(committed) = stage9_outcome.outcome() else {
        return Err(CloseStreamValidationError::InvalidStage9Completion);
    };
    if stage9_action.kind() != JudgmentKind::Stage9Complete
        || stage9_action.next() != NextDecision::Enter(CanonicalStage::FinalReport)
        || !close_source_runtime_matches(
            prefix,
            stage9_position,
            source.runtime(),
            stage9_judgment.source().runtime(),
        )
    {
        return Err(CloseStreamValidationError::InvalidStage9Completion);
    }
    if let Some(observation) = evidence.report_access() {
        let binding_matches = match observation {
            Stage10ReportAccessObservationV1::Ready {
                publication_id,
                current_pointer_sha256,
                ..
            } => {
                publication_id == committed.current_publication_id()
                    && *current_pointer_sha256 == committed.current_pointer_sha256()
            }
            Stage10ReportAccessObservationV1::Unavailable { expected_publication_id, .. } => {
                expected_publication_id == committed.current_publication_id()
            }
        };
        if !binding_matches {
            return Err(CloseStreamValidationError::InvalidStage9Publication);
        }
    }
    if evidence.presentation().is_some() {
        let publication = context
            .evidence
            .publication()
            .ok_or(CloseStreamValidationError::InvalidStage9Publication)?;
        validate_final_presentation(
            prefix,
            stage9_position,
            stage9_judgment,
            report_record.source().record_id(),
            evidence,
            publication.publication_id(),
            publication.artifact_set_hash(),
            context.evidence.report_location(),
        )?;
    } else {
        let presentation_count = prefix
            .iter()
            .skip(super::stage_transition::report_epoch_start(prefix))
            .filter(|record| record.source().kind() == CanonicalSourceKind::ReportPresentation)
            .count();
        match presentation_count {
            0 => validate_intervening_control_rows(prefix, stage9_position + 1, prefix.len())?,
            1 => return Err(CloseStreamValidationError::InvalidPresentationLineage),
            _ => return Err(CloseStreamValidationError::DuplicatePresentation),
        }
    }
    validate_report_close_source(
        &prefix[..context.position],
        context.before_state,
        report_record.source(),
        &context.evidence,
        &proofs.report_control,
        &proofs.reporter,
    )?;
    validate_intervening_control_rows(prefix, context.position + 1, stage9_position)?;
    if context.evidence.outcome() != ReportCloseOutcome::Prepared
        || context.evidence.artifact_manifest_hash() != evidence.artifact_manifest_hash()
        || context.evidence.report_location() != Some(evidence.report_location())
    {
        return Err(CloseStreamValidationError::InvalidStage9Completion);
    }
    Ok(committed.clone())
}

fn validate_final_presentation(
    prefix: &[StoredCanonicalSource],
    stage9_position: usize,
    stage9_judgment: &StoredCanonicalSource,
    report_close_record_id: &str,
    final_evidence: &FinalReportEvidence,
    publication_id: &str,
    artifact_set_hash: Sha256Digest,
    report_location: Option<&str>,
) -> CloseStreamValidationResult<()> {
    let reference =
        final_evidence.presentation().ok_or(CloseStreamValidationError::MissingPresentation)?;
    let positions = prefix
        .iter()
        .enumerate()
        .skip(super::stage_transition::report_epoch_start(prefix))
        .filter(|(_, record)| record.source().kind() == CanonicalSourceKind::ReportPresentation)
        .map(|(position, _)| position)
        .collect::<Vec<_>>();
    let [presentation_position] = positions.as_slice() else {
        return Err(if positions.is_empty() {
            CloseStreamValidationError::MissingPresentation
        } else {
            CloseStreamValidationError::DuplicatePresentation
        });
    };
    if *presentation_position <= stage9_position {
        return Err(CloseStreamValidationError::InvalidPresentationLineage);
    }
    validate_intervening_control_rows(prefix, stage9_position + 1, *presentation_position)?;
    validate_intervening_control_rows(prefix, *presentation_position + 1, prefix.len())?;
    let record = &prefix[*presentation_position];
    let presentation = ReportPresentationEvidence::decode(record.source().payload())?;
    let related = [
        presentation.stage9_close_record_id().to_owned(),
        presentation.stage9_judgment_record_id().to_owned(),
    ];
    let before = replay_ordered_records(&prefix[..*presentation_position])?;
    if record.source().record_id() != reference.record_id()
        || record.source().payload_hash() != reference.payload_hash()
        || record.source().cycle_id() != final_evidence.cycle_id()
        || record.source().stage() != CanonicalStage::FinalReport
        || record.source().role() != CanonicalRole::Orchestra
        || !presentation.matches_state(before)
        || presentation.stage9_close_record_id() != report_close_record_id
        || presentation.stage9_judgment_record_id() != stage9_judgment.source().record_id()
        || !close_source_runtime_matches(
            &prefix[..*presentation_position],
            stage9_position,
            record.source().runtime(),
            stage9_judgment.source().runtime(),
        )
        || record.source().related_source_record_ids() != related
        || presentation.publication_id() != publication_id
        || presentation.artifact_set_hash() != artifact_set_hash
        || report_location != Some(presentation.report_location())
    {
        return Err(CloseStreamValidationError::InvalidPresentationLineage);
    }
    Ok(())
}

/// Reconstructs an exact factual final close from an immutable ordered stream.
pub(crate) fn exact_final_close(
    records: &[StoredCanonicalSource],
    context: &ReportCloseContext,
    proofs: &CloseStreamProofs,
) -> CloseStreamValidationResult<FinalReportEvidence> {
    let state = replay_ordered_records(records)?;
    if state.view() != CycleStateView::FinalClose {
        return Err(CloseStreamValidationError::FinalCloseNotProved);
    }
    let final_record = records.last().ok_or(CloseStreamValidationError::FinalCloseNotProved)?;
    let Some(PersistedCycleAction::Judgment(action)) = final_record.action() else {
        return Err(CloseStreamValidationError::FinalCloseNotProved);
    };
    if action.kind() != JudgmentKind::FinalCloseReady || action.next() != NextDecision::FinalClose {
        return Err(CloseStreamValidationError::FinalCloseNotProved);
    }
    let prefix = &records[..records.len() - 1];
    let before = replay_ordered_records(prefix)?;
    let evidence = FinalReportEvidence::decode(final_record.source().payload())?;
    let _ =
        validate_final_source(prefix, before, final_record.source(), &evidence, context, proofs)?;
    Ok(evidence)
}

/// Reconstructs an exact user-authorized non-success final close.
pub(crate) fn exact_non_success_final_close(
    records: &[StoredCanonicalSource],
    context: &ReportCloseContext,
    report_control: &SettledControlStreamProof,
    reporter: &AcceptedStage9ReporterProof,
) -> CloseStreamValidationResult<NonSuccessTerminalEvidenceV1> {
    let state = replay_ordered_records(records)?;
    if state.view() != CycleStateView::FinalClose {
        return Err(CloseStreamValidationError::FinalCloseNotProved);
    }
    let final_record = records.last().ok_or(CloseStreamValidationError::FinalCloseNotProved)?;
    let Some(PersistedCycleAction::Judgment(action)) = final_record.action() else {
        return Err(CloseStreamValidationError::FinalCloseNotProved);
    };
    if action.kind() != JudgmentKind::FinalCloseReady || action.next() != NextDecision::FinalClose {
        return Err(CloseStreamValidationError::FinalCloseNotProved);
    }
    let prefix = &records[..records.len() - 1];
    let before = replay_ordered_records(prefix)?;
    let evidence = NonSuccessTerminalEvidenceV1::decode(final_record.source().payload())?;
    validate_non_success_terminal_source(
        prefix,
        before,
        final_record.source(),
        &evidence,
        context,
        report_control,
        reporter,
    )?;
    Ok(evidence)
}

/// Reconstructs an exact user-requested final close from any nonterminal stage.
pub(crate) fn exact_user_termination_final_close(
    records: &[StoredCanonicalSource],
) -> CloseStreamValidationResult<UserTerminationEvidenceV1> {
    let state = replay_ordered_records(records)?;
    if state.view() != CycleStateView::FinalClose {
        return Err(CloseStreamValidationError::FinalCloseNotProved);
    }
    let final_record = records.last().ok_or(CloseStreamValidationError::FinalCloseNotProved)?;
    let Some(PersistedCycleAction::Judgment(action)) = final_record.action() else {
        return Err(CloseStreamValidationError::FinalCloseNotProved);
    };
    if action.kind() != JudgmentKind::UserTerminated || action.next() != NextDecision::FinalClose {
        return Err(CloseStreamValidationError::FinalCloseNotProved);
    }
    let prefix = &records[..records.len() - 1];
    let before = replay_ordered_records(prefix)?;
    let evidence = UserTerminationEvidenceV1::decode(final_record.source().payload())?;
    validate_user_termination_source(prefix, before, final_record.source(), &evidence)?;
    Ok(evidence)
}

fn validate_stage9_judgment_source<'a>(
    records: &[StoredCanonicalSource],
    state: CycleState,
    source: &CanonicalSourceEnvelope,
    report_record: &StoredCanonicalSource,
    report: &ReportCloseEvidence,
    evidence: &'a Stage9PublicationOutcomeEvidenceV1,
) -> CloseStreamValidationResult<&'a Stage9PublicationOutcomeEvidenceV1> {
    let report_position = records
        .iter()
        .position(|record| record.order() == report_record.order())
        .ok_or(CloseStreamValidationError::InvalidCloseJudgment)?;
    let exact_anchor = canonical_anchor(records, report_position)?;
    let publication =
        report.publication().ok_or(CloseStreamValidationError::InvalidStage9Publication)?;
    if source.cycle_id() != report_record.source().cycle_id()
        || source.stage() != CanonicalStage::ReportClose
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::OrchestraJudgment
        || !close_source_runtime_matches(
            records,
            report_position,
            source.runtime(),
            report_record.source().runtime(),
        )
        || source.related_source_record_ids() != [report_record.source().record_id().to_owned()]
        || source.cycle_id() != evidence.cycle_id()
        || !evidence.matches_state(state)
        || evidence.report_close_anchor() != &exact_anchor
        || evidence.publication() != publication
        || report.outcome() != ReportCloseOutcome::Prepared
    {
        return Err(CloseStreamValidationError::InvalidCloseJudgment);
    }
    Ok(evidence)
}

fn canonical_anchor(
    records: &[StoredCanonicalSource],
    position: usize,
) -> CloseStreamValidationResult<CanonicalAnchorV1> {
    let selected = records.get(position).ok_or(CloseStreamValidationError::InvalidCloseJudgment)?;
    let mut prefix = CanonicalPrefixV1::genesis(
        CANONICAL_EVIDENCE_APPLICATION_ID_V1,
        CANONICAL_EVIDENCE_USER_VERSION_V1,
        selected.source().cycle_id(),
    )
    .map_err(|_| CloseStreamValidationError::InvalidCloseJudgment)?;
    for record in &records[..=position] {
        let action = record.action().map(PersistedCycleAction::encode);
        let input = CanonicalPrefixRecordV1::new(
            record.order().get(),
            record.source().record_id(),
            record.source().envelope_hash(),
            record.before_state().digest(),
            record.after_state().digest(),
            action.as_deref(),
        )
        .map_err(|_| CloseStreamValidationError::InvalidCloseJudgment)?;
        prefix =
            prefix.advance(&input).map_err(|_| CloseStreamValidationError::InvalidCloseJudgment)?;
    }
    CanonicalAnchorV1::new(
        selected.source().record_id(),
        selected.order().get(),
        selected.source().envelope_hash(),
        selected.after_state().digest(),
        1,
        prefix.digest(),
    )
    .map_err(|_| CloseStreamValidationError::InvalidCloseJudgment)
}

fn unique_report_close_position(
    records: &[StoredCanonicalSource],
) -> CloseStreamValidationResult<usize> {
    let mut positions = records.iter().enumerate()
        .skip(super::stage_transition::report_epoch_start(records)).filter_map(|(position, record)| {
        (record.source().kind() == CanonicalSourceKind::ReportClose).then_some(position)
    });
    let position =
        positions.next().ok_or(CloseStreamValidationError::MissingReportCloseEvidence)?;
    if positions.next().is_some() {
        return Err(CloseStreamValidationError::DuplicateClosePhase);
    }
    Ok(position)
}

fn validate_intervening_control_rows(
    records: &[StoredCanonicalSource],
    start: usize,
    end: usize,
) -> CloseStreamValidationResult<()> {
    let Some(suffix) = records.get(start..end) else {
        return Err(CloseStreamValidationError::InvalidInterveningControl);
    };
    for (offset, record) in suffix.iter().enumerate() {
        let position = start + offset;
        let Some(action) = record.action() else {
            if current_formal_root_record_is_exact(records, position) {
                continue;
            }
            return Err(CloseStreamValidationError::InvalidInterveningControl);
        };
        let PersistedCycleAction::Control(control) = action else {
            return Err(CloseStreamValidationError::InvalidInterveningControl);
        };
        match control.kind() {
            PersistedControlKind::RootTurnRecovery => {
                if !super::control_boundary_service::root_turn_recovery::record_is_exact(record, &records[..position]) {
                    return Err(CloseStreamValidationError::InvalidInterveningControl);
                }
            }
            PersistedControlKind::UserContinuation => {
                if !super::control_boundary_service::user_continuation_record_is_exact(
                    record,
                    &records[..position],
                ) {
                    return Err(CloseStreamValidationError::InvalidInterveningControl);
                }
            }
            PersistedControlKind::RuntimeRecovery => {
                super::runtime_recovery_service::validate_record(record, &records[..position])
                    .map_err(|_| CloseStreamValidationError::InvalidInterveningControl)?;
            }
            PersistedControlKind::InitialDispatchReview => {
                super::delegated_lifecycle_service::initial_review::validate_record(
                    record,
                    &records[..position],
                )
                .map_err(|_| CloseStreamValidationError::InvalidInterveningControl)?;
            }
            PersistedControlKind::DelegatedFollowup => {
                super::delegated_lifecycle_service::followup::validate_record(
                    record,
                    &records[..position],
                )
                .map_err(|_| CloseStreamValidationError::InvalidInterveningControl)?;
            }
            PersistedControlKind::DelegationRecovery => {
                super::delegation_recovery_service::validate_recovery_record(
                    record,
                    &records[..position],
                )
                .map_err(|_| CloseStreamValidationError::InvalidInterveningControl)?;
            }
            PersistedControlKind::PermissionRequest
            | PersistedControlKind::PermissionDecision
            | PersistedControlKind::PreCompact
            | PersistedControlKind::PostCompact
            | PersistedControlKind::PostJudgmentRecovery => {}
            PersistedControlKind::OperationalFailureReview | PersistedControlKind::DelegatedRestriction | PersistedControlKind::VerificationInputReview | PersistedControlKind::VerificationExecution | PersistedControlKind::CodeChangeEvidence
            | PersistedControlKind::CycleAuthority | PersistedControlKind::Interruption => {
                return Err(CloseStreamValidationError::InvalidInterveningControl);
            }
        }
    }
    Ok(())
}

fn close_source_runtime_matches(
    records: &[StoredCanonicalSource],
    boundary_position: usize,
    source_runtime: &RuntimeProvenance,
    orchestra_runtime: &RuntimeProvenance,
) -> bool {
    let latest_handoff = (boundary_position + 1..records.len())
        .rev()
        .find(|position| current_formal_root_record_is_exact(records, *position));
    let Some(position) = latest_handoff else {
        return source_runtime == orchestra_runtime;
    };
    let handoff_runtime = records[position].source().runtime();
    source_runtime.runtime_session_ref() == handoff_runtime.runtime_session_ref()
        && source_runtime.runtime_turn_ref() == handoff_runtime.runtime_turn_ref()
        && source_runtime.logical_agent_id() == orchestra_runtime.logical_agent_id()
        && source_runtime.runtime_agent_id() == orchestra_runtime.runtime_agent_id()
        && source_runtime.parent_logical_agent_id() == orchestra_runtime.parent_logical_agent_id()
}

fn exact_nonblank_text(value: &str) -> bool {
    !value.trim().is_empty() && !value.contains('\0')
}

fn record_ids(records: &[StoredCanonicalSource]) -> Vec<String> {
    records.iter().map(|record| record.source().record_id().to_owned()).collect()
}

/// Semantic failure while validating an immutable close stream.
#[derive(Debug)]
pub(crate) enum CloseStreamValidationError {
    Evidence(CanonicalEvidenceServiceError),
    CloseEvidence(CloseEvidenceError),
    InvalidCloseSource,
    InvalidCloseLineage,
    DuplicateClosePhase,
    InvalidInterveningControl,
    InvalidReporterJudgment,
    InvalidReporterInjection,
    MissingReportCloseEvidence,
    InvalidCloseJudgment,
    InvalidFinalSource,
    InvalidFinalLineage,
    MissingStage9Completion,
    InvalidStage9Completion,
    InvalidPresentationSource,
    InvalidPresentationLineage,
    InvalidStage9Publication,
    MissingPresentation,
    DuplicatePresentation,
    FinalCloseNotProved,
}

impl From<CanonicalEvidenceServiceError> for CloseStreamValidationError {
    fn from(error: CanonicalEvidenceServiceError) -> Self {
        Self::Evidence(error)
    }
}

impl From<CloseEvidenceError> for CloseStreamValidationError {
    fn from(error: CloseEvidenceError) -> Self {
        Self::CloseEvidence(error)
    }
}

impl From<ReportPresentationError> for CloseStreamValidationError {
    fn from(error: ReportPresentationError) -> Self {
        let _ = error;
        Self::InvalidPresentationSource
    }
}

pub(crate) type CloseStreamValidationResult<T> = Result<T, CloseStreamValidationError>;
