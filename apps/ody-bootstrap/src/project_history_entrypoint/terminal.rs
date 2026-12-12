use std::path::Path;

use ody_application::ports::canonical_evidence_store::{
    CanonicalCommitReceipt, CommitDisposition,
};
use ody_application::ports::project_history_store::{
    LifecycleCommitDisposition, ProjectHistoryReader,
};
use ody_application::services::canonical_evidence_service::CanonicalEvidenceService;
use ody_application::services::close_lifecycle_service::{
    CloseLifecycleService, EXACT_USER_TERMINATION_MARKER,
};
use ody_application::services::project_history_terminal_service::{
    ProjectHistoryTerminalService, TerminalBoundInputV1, TerminalPreparedInputV1,
};
use ody_domain::canonical_close::{
    FinalReportEvidence, FinalReportOutcome, NonSuccessTerminalEvidenceV1, ReportCloseEvidence,
};
use ody_domain::canonical_cycle::{CanonicalStage, CycleStateView, JudgmentKind};
use ody_domain::canonical_evidence::{
    CanonicalSourceEnvelope, CanonicalSourceKind, PersistedCycleAction, Sha256Digest,
};
use ody_domain::project_history::{
    CanonicalAnchorV1, LifecycleEventKindV1, TerminalPreparationBasisV1,
};
use ody_evidence_db::{CanonicalEvidenceStoreFactory, ProjectHistoryStoreFactory};

use super::{
    EntryResult, canonical_anchor, resolve_history_path, validate_current_cycle_authority,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminalCompositionDisposition {
    NotTerminal,
    Appended,
    AlreadyPresent,
}

pub(crate) struct TerminalPreparationCompositionInput<'a> {
    pub(crate) bootstrap_root: &'a str,
    pub(crate) project_root: &'a str,
    pub(crate) canonical_database: &'a Path,
    pub(crate) root_logical_agent_id: &'a str,
    pub(crate) logical_cycle_id: &'a str,
}

pub(crate) struct UserTerminationDeliveryPreparationInput<'a> {
    pub(crate) bootstrap_root: &'a str,
    pub(crate) project_root: &'a str,
    pub(crate) canonical_database: &'a Path,
    pub(crate) root_logical_agent_id: &'a str,
    pub(crate) logical_cycle_id: &'a str,
    pub(crate) runtime_session_id: &'a str,
    pub(crate) runtime_turn_id: &'a str,
}

pub(crate) struct UserTerminationDeliveryAuthority {
    runtime_session_id: String,
}

impl UserTerminationDeliveryAuthority {
    pub(crate) fn matches_session(&self, runtime_session_id: &str) -> bool {
        self.runtime_session_id == runtime_session_id
    }
}

pub(crate) struct TerminalBindingCompositionInput<'a> {
    pub(crate) bootstrap_root: &'a str,
    pub(crate) project_root: &'a str,
    pub(crate) canonical_database: &'a Path,
    pub(crate) root_logical_agent_id: &'a str,
    pub(crate) logical_cycle_id: &'a str,
    pub(crate) captured_at: &'a str,
    pub(crate) runtime_session_id: &'a str,
    pub(crate) runtime_turn_id: &'a str,
    pub(crate) stop_hook_active: bool,
}

pub(crate) fn persist_terminal_prepared(
    input: &TerminalPreparationCompositionInput<'_>,
) -> EntryResult<TerminalCompositionDisposition> {
    let Some(final_close) = read_final_close(input.canonical_database, input.logical_cycle_id)?
    else {
        return Ok(TerminalCompositionDisposition::NotTerminal);
    };
    let (store, project_id) = open_owned_history(
        input.bootstrap_root,
        input.canonical_database,
        input.logical_cycle_id,
        input.project_root,
        input.root_logical_agent_id,
    )?;
    let prepared_id = final_close.prepared_id();
    let captured_at = final_close.source.captured_at().to_owned();
    let terminal = match final_close.basis {
        FinalCloseBasis::FinalReport { .. } => TerminalPreparedInputV1::new(
            captured_at,
            final_close.runtime_session_id,
            final_close.runtime_turn_id,
            prepared_id,
            final_close.anchor,
            final_close.final_text,
        ),
        FinalCloseBasis::NonSuccess { blocking_judgment_anchor, authorization, reason } => {
            TerminalPreparedInputV1::new_non_success(
                captured_at,
                final_close.runtime_session_id,
                final_close.runtime_turn_id,
                prepared_id,
                final_close.anchor,
                final_close.final_text,
                blocking_judgment_anchor,
                authorization,
                reason,
            )
        }
        FinalCloseBasis::UserTerminated { authorization } => {
            TerminalPreparedInputV1::new_user_terminated(
                captured_at,
                final_close.runtime_session_id,
                final_close.runtime_turn_id,
                prepared_id,
                final_close.anchor,
                final_close.final_text,
                authorization,
            )
        }
        FinalCloseBasis::FailureTerminated { reason } => {
            TerminalPreparedInputV1::new_failure_terminated(
                captured_at,
                final_close.runtime_session_id,
                final_close.runtime_turn_id,
                prepared_id,
                final_close.anchor,
                final_close.final_text,
                reason,
            )
        }
        FinalCloseBasis::PlanChangeTerminated { reason } => {
            TerminalPreparedInputV1::new_plan_change_terminated(
                captured_at,
                final_close.runtime_session_id,
                final_close.runtime_turn_id,
                prepared_id,
                final_close.anchor,
                final_close.final_text,
                reason,
            )
        }
    };
    let receipt = ProjectHistoryTerminalService::new(store)
        .reconcile_terminal_prepared(&project_id, &terminal)?;
    Ok(disposition(receipt.disposition()))
}

pub(crate) fn persist_user_termination_delivery_prepared(
    input: &UserTerminationDeliveryPreparationInput<'_>,
) -> EntryResult<TerminalCompositionDisposition> {
    persist_recoverable_terminal_delivery_prepared(input)
}

fn persist_recoverable_terminal_delivery_prepared(
    input: &UserTerminationDeliveryPreparationInput<'_>,
) -> EntryResult<TerminalCompositionDisposition> {
    let composition = TerminalPreparationCompositionInput {
        bootstrap_root: input.bootstrap_root,
        project_root: input.project_root,
        canonical_database: input.canonical_database,
        root_logical_agent_id: input.root_logical_agent_id,
        logical_cycle_id: input.logical_cycle_id,
    };
    if let Some(authority) = read_recoverable_terminal_delivery_authority(&composition)? {
        return if authority.matches_session(input.runtime_session_id) {
            Ok(TerminalCompositionDisposition::AlreadyPresent)
        } else {
            Err("terminal delivery recovery session differs from durable preparation".into())
        };
    }
    let final_close = read_final_close(input.canonical_database, input.logical_cycle_id)?
        .ok_or("terminal delivery recovery requires one exact canonical FinalClose")?;
    let prepared_id = final_close.prepared_id();
    let captured_at = final_close.source.captured_at().to_owned();
    let terminal = match final_close.basis {
        FinalCloseBasis::FinalReport { outcome: FinalReportOutcome::Incomplete, .. } => {
            TerminalPreparedInputV1::new(
                captured_at,
                input.runtime_session_id,
                input.runtime_turn_id,
                prepared_id,
                final_close.anchor,
                final_close.final_text,
            )
        }
        FinalCloseBasis::FinalReport { .. } => {
            return Err("terminal delivery recovery requires a recoverable FinalClose".into());
        }
        FinalCloseBasis::NonSuccess { blocking_judgment_anchor, authorization, reason } => {
            TerminalPreparedInputV1::new_non_success(
                captured_at,
                input.runtime_session_id,
                input.runtime_turn_id,
                prepared_id,
                final_close.anchor,
                final_close.final_text,
                blocking_judgment_anchor,
                authorization,
                reason,
            )
        }
        FinalCloseBasis::UserTerminated { authorization } => {
            TerminalPreparedInputV1::new_user_terminated(
                captured_at,
                input.runtime_session_id,
                input.runtime_turn_id,
                prepared_id,
                final_close.anchor,
                final_close.final_text,
                authorization,
            )
        }
        FinalCloseBasis::FailureTerminated { reason } => {
            TerminalPreparedInputV1::new_failure_terminated(
                captured_at,
                input.runtime_session_id,
                input.runtime_turn_id,
                prepared_id,
                final_close.anchor,
                final_close.final_text,
                reason,
            )
        }
        FinalCloseBasis::PlanChangeTerminated { reason } => {
            TerminalPreparedInputV1::new_plan_change_terminated(
                captured_at,
                input.runtime_session_id,
                input.runtime_turn_id,
                prepared_id,
                final_close.anchor,
                final_close.final_text,
                reason,
            )
        }
    };
    let (store, project_id) = open_owned_history(
        input.bootstrap_root,
        input.canonical_database,
        input.logical_cycle_id,
        input.project_root,
        input.root_logical_agent_id,
    )?;
    let receipt = ProjectHistoryTerminalService::new(store)
        .reconcile_terminal_prepared(&project_id, &terminal)?;
    Ok(disposition(receipt.disposition()))
}

pub(crate) fn read_user_termination_delivery_authority(
    input: &TerminalPreparationCompositionInput<'_>,
) -> EntryResult<Option<UserTerminationDeliveryAuthority>> {
    read_recoverable_terminal_delivery_authority(input)
}

pub(crate) fn require_exact_terminal_prepared(
    input: &TerminalPreparationCompositionInput<'_>,
) -> EntryResult<()> {
    let final_close = read_final_close(input.canonical_database, input.logical_cycle_id)?
        .ok_or("terminal association recovery requires one exact canonical FinalClose")?;
    let (reader, project_id) = open_owned_history_read_only(
        input.bootstrap_root,
        input.canonical_database,
        input.logical_cycle_id,
        input.project_root,
        input.root_logical_agent_id,
    )?;
    let lifecycle = reader.read_lifecycle(&project_id)?;
    let prepared = lifecycle
        .current_terminal_prepared()
        .ok_or("terminal association recovery requires an existing terminal preparation")?;
    let prepared_id = final_close.prepared_id();
    let matching_events = lifecycle
        .events()
        .iter()
        .filter(|event| {
            event.kind() == LifecycleEventKindV1::LogicalCycleTerminalPrepared
                && event.logical_cycle_id() == Some(input.logical_cycle_id)
        })
        .count();
    if matching_events != 1
        || prepared.logical_cycle_id() != input.logical_cycle_id
        || prepared.prepared_id() != prepared_id.as_str()
        || prepared.final_close_anchor() != &final_close.anchor
        || prepared.frozen_final_text_sha256()
            != Sha256Digest::of_payload(final_close.final_text.as_bytes())
        || !final_close.basis.matches_exact_prepared_basis(prepared.basis())
    {
        return Err(
            "terminal association recovery preparation differs from canonical FinalClose".into()
        );
    }
    Ok(())
}

fn read_recoverable_terminal_delivery_authority(
    input: &TerminalPreparationCompositionInput<'_>,
) -> EntryResult<Option<UserTerminationDeliveryAuthority>> {
    let Some(final_close) = read_final_close(input.canonical_database, input.logical_cycle_id)?
    else {
        return Ok(None);
    };
    if !final_close.basis.supports_delivery_recovery() {
        return Ok(None);
    }
    let (reader, project_id) = open_owned_history_read_only(
        input.bootstrap_root,
        input.canonical_database,
        input.logical_cycle_id,
        input.project_root,
        input.root_logical_agent_id,
    )?;
    let lifecycle = reader.read_lifecycle(&project_id)?;
    let Some(prepared) = lifecycle.current_terminal_prepared() else {
        return Ok(None);
    };
    let prepared_event = lifecycle
        .events()
        .iter()
        .rev()
        .find(|event| {
            event.kind() == LifecycleEventKindV1::LogicalCycleTerminalPrepared
                && event.logical_cycle_id() == Some(input.logical_cycle_id)
        })
        .ok_or("current terminal delivery preparation lacks its durable lifecycle event")?;
    let prepared_id = final_close.prepared_id();
    let exact_basis = final_close.basis.matches_recoverable_prepared_basis(prepared.basis());
    if prepared.logical_cycle_id() != input.logical_cycle_id
        || prepared.prepared_id() != prepared_id.as_str()
        || prepared.final_close_anchor() != &final_close.anchor
        || prepared.frozen_final_text_sha256()
            != Sha256Digest::of_payload(final_close.final_text.as_bytes())
        || !exact_basis
    {
        return Err(
            "terminal delivery recovery preparation differs from canonical FinalClose".into()
        );
    }
    Ok(Some(UserTerminationDeliveryAuthority {
        runtime_session_id: prepared_event.runtime_session_id().to_owned(),
    }))
}

pub(crate) fn persist_terminal_bound(
    input: &TerminalBindingCompositionInput<'_>,
) -> EntryResult<TerminalCompositionDisposition> {
    let Some(final_close) = read_final_close(input.canonical_database, input.logical_cycle_id)?
    else {
        if input.stop_hook_active {
            return Ok(TerminalCompositionDisposition::NotTerminal);
        }
        return Err("terminal binding requires one exact canonical FinalClose".into());
    };
    let (reader, project_id) = open_owned_history_read_only(
        input.bootstrap_root,
        input.canonical_database,
        input.logical_cycle_id,
        input.project_root,
        input.root_logical_agent_id,
    )?;
    let lifecycle = reader.read_lifecycle(&project_id)?;
    let Some(prepared) = lifecycle.current_terminal_prepared() else {
        if input.stop_hook_active {
            return Ok(TerminalCompositionDisposition::NotTerminal);
        }
        return Err("terminal Stop lacks its durable terminal preparation".into());
    };
    let prepared_id = final_close.prepared_id();
    if prepared.logical_cycle_id() != input.logical_cycle_id
        || prepared.prepared_id() != prepared_id.as_str()
        || prepared.final_close_anchor() != &final_close.anchor
        || prepared.frozen_final_text_sha256()
            != Sha256Digest::of_payload(final_close.final_text.as_bytes())
        || !final_close.basis.matches_exact_prepared_basis(prepared.basis())
    {
        return Err("existing terminal preparation differs from canonical FinalClose".into());
    }
    let (store, project_id) = open_owned_history(
        input.bootstrap_root,
        input.canonical_database,
        input.logical_cycle_id,
        input.project_root,
        input.root_logical_agent_id,
    )?;
    let terminal = TerminalBoundInputV1::new(
        input.captured_at,
        prepared_id,
        input.runtime_session_id,
        input.runtime_turn_id,
        final_close.anchor,
    );
    let receipt = ProjectHistoryTerminalService::new(store)
        .reconcile_terminal_bound(&project_id, &terminal)?;
    Ok(disposition(receipt.disposition()))
}

struct FinalCloseReadback {
    source: CanonicalSourceEnvelope,
    anchor: CanonicalAnchorV1,
    runtime_session_id: String,
    runtime_turn_id: String,
    final_text: String,
    basis: FinalCloseBasis,
}

enum FinalCloseBasis {
    FinalReport {
        outcome: FinalReportOutcome,
        publication_id: String,
    },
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

impl FinalCloseBasis {
    fn supports_delivery_recovery(&self) -> bool {
        matches!(
            self,
            Self::FinalReport { outcome: FinalReportOutcome::Incomplete, .. }
                | Self::NonSuccess { .. }
                | Self::UserTerminated { .. }
        )
    }

    fn matches_recoverable_prepared_basis(&self, basis: &TerminalPreparationBasisV1) -> bool {
        match (self, basis) {
            (
                Self::FinalReport {
                    outcome: FinalReportOutcome::Incomplete,
                    publication_id: expected,
                },
                TerminalPreparationBasisV1::Published { publication_id: stored },
            ) => expected == stored,
            (
                Self::NonSuccess {
                    blocking_judgment_anchor: expected_anchor,
                    authorization: expected_authorization,
                    reason: expected_reason,
                },
                TerminalPreparationBasisV1::NonSuccess {
                    blocking_judgment_anchor: stored_anchor,
                    authorization: stored_authorization,
                    reason: stored_reason,
                },
            ) => {
                expected_anchor == stored_anchor
                    && expected_authorization == stored_authorization
                    && expected_reason == stored_reason
            }
            (
                Self::UserTerminated { authorization: expected },
                TerminalPreparationBasisV1::UserTerminated { authorization: stored },
            ) => expected == stored,
            _ => false,
        }
    }

    fn matches_exact_prepared_basis(&self, basis: &TerminalPreparationBasisV1) -> bool {
        match (self, basis) {
            (
                Self::FinalReport { publication_id: expected, .. },
                TerminalPreparationBasisV1::Published { publication_id: stored },
            ) => expected == stored,
            (
                Self::FailureTerminated { reason: expected },
                TerminalPreparationBasisV1::FailureTerminated { reason: stored },
            ) => expected == stored,
            (
                Self::PlanChangeTerminated { reason: expected },
                TerminalPreparationBasisV1::PlanChangeTerminated { reason: stored },
            ) => expected == stored,
            _ => self.matches_recoverable_prepared_basis(basis),
        }
    }
}

impl FinalCloseReadback {
    fn prepared_id(&self) -> String {
        format!("terminal-prepared-v1-{}", self.source.envelope_hash())
    }
}

fn final_report_terminal_preparation_text(final_report: &FinalReportEvidence) -> &str {
    final_report.frozen_user_response().unwrap_or_else(|| final_report.user_summary_input())
}

fn read_final_close(
    canonical_database: &Path,
    logical_cycle_id: &str,
) -> EntryResult<Option<FinalCloseReadback>> {
    let evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(canonical_database)?,
    );
    let state = evidence.replay_cycle(logical_cycle_id)?;
    if !matches!(state.view(), CycleStateView::FinalClose | CycleStateView::EarlyTerminated(_)) {
        return Ok(None);
    }
    let records = evidence.read_cycle(logical_cycle_id)?;
    let stored = records.last().ok_or("terminal canonical cycle has no FinalClose source")?;
    let source = stored.source();
    let early = ody_application::services::stage3_early_termination::is_record(stored);
    if source.cycle_id() != logical_cycle_id || (!early && source.kind() != CanonicalSourceKind::FinalClose) {
        return Err("terminal canonical head is not the exact FinalClose source".into());
    }
    let runtime_session_id = source
        .runtime()
        .runtime_session_ref()
        .value()
        .ok_or("FinalClose requires known runtime session identity")?
        .to_owned();
    let runtime_turn_id = source
        .runtime()
        .runtime_turn_ref()
        .value()
        .ok_or("FinalClose requires known runtime turn identity")?
        .to_owned();
    let user_terminated = matches!(
        stored.action(),
        Some(PersistedCycleAction::Judgment(action))
            if action.kind() == JudgmentKind::UserTerminated
    );
    let failure_terminated = matches!(stored.action(), Some(PersistedCycleAction::Judgment(action))
        if matches!(action.kind(), JudgmentKind::FailureTerminated | JudgmentKind::OperationalFailureTerminated));
    let (final_text, basis) = if early {
        use ody_application::services::stage3_early_termination as early;
        early::validate_record(stored, &records[..records.len() - 1])?;
        (early::history_binding_text(&records, stored, "연결 정리와 전달 여부는 별도 영수증으로 확인합니다.")?,
            FinalCloseBasis::PlanChangeTerminated { reason: early::decode(source)?.request.reason })
    } else if failure_terminated {
        let failed = CloseLifecycleService::new(
            CanonicalEvidenceStoreFactory::new().open_read_only(canonical_database)?,
        )
        .validate_exact_any_failure_termination_final_close(logical_cycle_id)?;
        (
            failed.user_summary_input().to_owned(),
            FinalCloseBasis::FailureTerminated { reason: failed.reason().to_owned() },
        )
    } else if user_terminated {
        let terminated = CloseLifecycleService::new(
            CanonicalEvidenceStoreFactory::new().open_read_only(canonical_database)?,
        )
        .validate_exact_user_termination_final_close(logical_cycle_id)?;
        (
            terminated.user_summary_input().to_owned(),
            FinalCloseBasis::UserTerminated {
                authorization: EXACT_USER_TERMINATION_MARKER.to_owned(),
            },
        )
    } else {
        match source.stage() {
            CanonicalStage::FinalReport => {
                let final_report = CloseLifecycleService::new(
                    CanonicalEvidenceStoreFactory::new().open_read_only(canonical_database)?,
                )
                .validate_exact_final_close(logical_cycle_id)?;
                let report_close = records
                    .iter()
                    .find(|record| {
                        record.source().record_id() == final_report.stage9_close_record_id()
                    })
                    .ok_or("FinalReport lacks its exact Stage 9 close source")?;
                let report = ReportCloseEvidence::decode(report_close.source().payload())?;
                let publication_id = report
                    .publication()
                    .ok_or("FinalReport Stage 9 close lacks its publication identity")?
                    .publication_id()
                    .to_owned();
                (
                    final_report_terminal_preparation_text(&final_report).to_owned(),
                    FinalCloseBasis::FinalReport {
                        outcome: final_report.outcome(),
                        publication_id,
                    },
                )
            }
            CanonicalStage::ReportClose => {
                let non_success: NonSuccessTerminalEvidenceV1 = CloseLifecycleService::new(
                    CanonicalEvidenceStoreFactory::new().open_read_only(canonical_database)?,
                )
                .validate_exact_non_success_final_close(logical_cycle_id)?;
                (
                    non_success.user_summary_input().to_owned(),
                    FinalCloseBasis::NonSuccess {
                        blocking_judgment_anchor: non_success.blocking_judgment_anchor().clone(),
                        authorization: non_success.authorization().to_owned(),
                        reason: non_success.reason().to_owned(),
                    },
                )
            }
            _ => return Err("terminal canonical FinalClose uses an unsupported stage".into()),
        }
    };
    let receipt = CanonicalCommitReceipt::new(
        CommitDisposition::AlreadyPresent,
        stored.order(),
        source.envelope_hash(),
        stored.after_state(),
    );
    let anchor = canonical_anchor(canonical_database, logical_cycle_id, source, receipt)?;
    Ok(Some(FinalCloseReadback {
        source: source.clone(),
        anchor,
        runtime_session_id,
        runtime_turn_id,
        final_text,
        basis,
    }))
}

fn open_owned_history(
    bootstrap_root: &str,
    canonical_database: &Path,
    logical_cycle_id: &str,
    project_root: &str,
    root_logical_agent_id: &str,
) -> EntryResult<(ody_evidence_db::project_history::SqliteProjectHistoryStore, String)> {
    let history_path = resolve_history_path(bootstrap_root)?;
    let store = ProjectHistoryStoreFactory::new().open_existing(&history_path)?;
    let projects = store.read_project_ids()?;
    let [project_id] = projects.as_slice() else {
        return Err("terminal composition requires exactly one stored project".into());
    };
    validate_current_cycle_authority(
        canonical_database,
        logical_cycle_id,
        project_root,
        root_logical_agent_id,
    )?;
    Ok((store, project_id.to_owned()))
}

fn open_owned_history_read_only(
    bootstrap_root: &str,
    canonical_database: &Path,
    logical_cycle_id: &str,
    project_root: &str,
    root_logical_agent_id: &str,
) -> EntryResult<(ody_evidence_db::project_history::SqliteProjectHistoryReader, String)> {
    let history_path = resolve_history_path(bootstrap_root)?;
    let reader = ProjectHistoryStoreFactory::new().open_read_only(&history_path)?;
    let projects = reader.read_project_ids()?;
    let [project_id] = projects.as_slice() else {
        return Err("terminal composition requires exactly one stored project".into());
    };
    validate_current_cycle_authority(
        canonical_database,
        logical_cycle_id,
        project_root,
        root_logical_agent_id,
    )?;
    Ok((reader, project_id.to_owned()))
}

fn disposition(value: LifecycleCommitDisposition) -> TerminalCompositionDisposition {
    match value {
        LifecycleCommitDisposition::Appended => TerminalCompositionDisposition::Appended,
        LifecycleCommitDisposition::AlreadyPresent => {
            TerminalCompositionDisposition::AlreadyPresent
        }
    }
}
