//! First-admission composition after one canonical Stage 1 commit.

use std::error::Error;
use std::path::{Path, PathBuf};

use ody_application::ports::canonical_evidence_store::CanonicalCommitReceipt;
use ody_application::ports::project_history_store::{
    FirstAdmissionCommitDisposition, LifecycleCommitDisposition, ProjectHistoryReader,
    ProjectHistoryStore,
};
use ody_application::services::canonical_evidence_service::CanonicalPrefixReadService;
use ody_application::services::control_boundary_service::ControlBoundaryService;
use ody_application::services::first_admission_service::{
    FirstAdmissionInputV1, FirstAdmissionService,
};
use ody_application::services::project_history_publication_service::{
    ProjectHistoryPublicationService, Stage9PublicationCommitInputV1,
};
use ody_application::services::project_history_reconciliation_service::{
    ProjectHistoryReconciliationService, SameSessionNextCycleInputV1,
};
use ody_domain::canonical_cycle::CanonicalStage;
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceKind,
};
use ody_domain::project_history::{
    CanonicalAnchorV1, FirstAdmissionIdsV1, LifecycleEventV1, LifecyclePhaseV1,
    ProjectHistoryLifecycleError, SegmentEntryInputV1, Stage9ArtifactSetV1,
    Stage9PublicationInputV1, Stage9SnapshotV1,
};
use ody_evidence_db::{CanonicalEvidenceStoreFactory, ProjectHistoryStoreFactory};

type EntryResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

const PROJECT_HISTORY_PATH: &str = ".xavi/bootstrap_history.sqlite3";

mod continuation;
pub(crate) use continuation::{
    DetectedContinuationCompositionInput, RecoveryPlanningInput, apply_recovery_plan,
    persist_detected_cross_session_continuation, plan_cross_session_recovery,
};
#[cfg(test)]
pub(crate) use continuation::{RecoveryHistoryAction, RecoveryPlanFacts, classify_recovery_plan};
mod terminal;
pub(crate) use terminal::{
    TerminalBindingCompositionInput, TerminalCompositionDisposition,
    TerminalPreparationCompositionInput, UserTerminationDeliveryPreparationInput,
    persist_terminal_bound, persist_terminal_prepared, persist_user_termination_delivery_prepared,
    read_user_termination_delivery_authority, require_exact_terminal_prepared,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FirstAdmissionCompositionDisposition {
    Appended,
    AlreadyPresent,
}

pub(crate) struct FirstAdmissionCompositionInput<'a> {
    pub(crate) bootstrap_root: &'a str,
    pub(crate) project_root: &'a str,
    pub(crate) canonical_database: &'a Path,
    pub(crate) root_logical_agent_id: &'a str,
    pub(crate) logical_cycle_id: &'a str,
    pub(crate) prompt: &'a str,
    pub(crate) source: &'a CanonicalSourceEnvelope,
    pub(crate) receipt: CanonicalCommitReceipt,
}

pub(crate) struct Stage9PublicationCompositionInput<'a> {
    pub(crate) bootstrap_root: &'a str,
    pub(crate) project_root: &'a str,
    pub(crate) canonical_database: &'a Path,
    pub(crate) logical_cycle_id: &'a str,
    pub(crate) captured_at: &'a str,
    pub(crate) runtime_session_id: &'a str,
    pub(crate) runtime_turn_id: &'a str,
    pub(crate) report_close_source: &'a CanonicalSourceEnvelope,
    pub(crate) report_close_receipt: CanonicalCommitReceipt,
    pub(crate) artifact_set: Stage9ArtifactSetV1,
    pub(crate) inputs: Vec<Stage9PublicationInputV1>,
}

pub(crate) enum Stage9PublicationCompositionOutcome {
    Committed {
        project_id: String,
        event: Box<LifecycleEventV1>,
        snapshot: Box<Stage9SnapshotV1>,
        trusted_publication_ids: Vec<String>,
    },
    PermanentlyRejected {
        project_id: String,
        history_order: u64,
        history_event_hash: ody_domain::canonical_evidence::Sha256Digest,
        history_state_hash: ody_domain::canonical_evidence::Sha256Digest,
        segment_id: String,
        supplied_cutoff: Box<CanonicalAnchorV1>,
        durable_cutoff: Box<CanonicalAnchorV1>,
    },
}

pub(crate) fn persist_stage9_publication(
    input: Stage9PublicationCompositionInput<'_>,
) -> EntryResult<Stage9PublicationCompositionOutcome> {
    if input.report_close_source.cycle_id() != input.logical_cycle_id
        || input.report_close_source.stage() != CanonicalStage::ReportClose
        || input.report_close_source.kind() != CanonicalSourceKind::ReportClose
    {
        return Err("Stage 9 publication requires its exact canonical ReportClose source".into());
    }
    let root_logical_agent_id = input
        .report_close_source
        .runtime()
        .logical_agent_id()
        .value()
        .ok_or("Stage 9 ReportClose requires known root logical-agent identity")?;
    let report_close_anchor = canonical_anchor(
        input.canonical_database,
        input.logical_cycle_id,
        input.report_close_source,
        input.report_close_receipt,
    )?;
    let history_path = resolve_history_path(input.bootstrap_root)?;
    let store = ProjectHistoryStoreFactory::new().open_existing(&history_path)?;
    let project_ids = store.read_project_ids()?;
    let [project_id] = project_ids.as_slice() else {
        return Err("Stage 9 publication requires exactly one project-history identity".into());
    };
    validate_current_cycle_authority(
        input.canonical_database,
        input.logical_cycle_id,
        input.project_root,
        root_logical_agent_id,
    )?;
    let lifecycle = store.read_lifecycle(project_id)?;
    let exact_report_close_already_published = lifecycle
        .stage9_snapshots()
        .iter()
        .any(|snapshot| snapshot.report_close_anchor() == &report_close_anchor);
    if !exact_report_close_already_published {
        match lifecycle.publish_stage9(
            input.captured_at,
            input.runtime_session_id,
            input.runtime_turn_id,
            input.artifact_set.clone(),
            report_close_anchor.clone(),
            input.inputs.clone(),
        ) {
            Ok(_) => {}
            Err(ProjectHistoryLifecycleError::PublicationCutoffMismatch {
                segment_id,
                supplied,
                durable,
            }) => {
                return Ok(Stage9PublicationCompositionOutcome::PermanentlyRejected {
                    project_id: project_id.to_owned(),
                    history_order: lifecycle.head_order(),
                    history_event_hash: lifecycle.head_event_hash(),
                    history_state_hash: lifecycle.head_state_hash(),
                    segment_id,
                    supplied_cutoff: supplied,
                    durable_cutoff: durable,
                });
            }
            Err(error) => return Err(error.into()),
        }
    }
    let commit = Stage9PublicationCommitInputV1::new(
        input.captured_at,
        input.runtime_session_id,
        input.runtime_turn_id,
        input.artifact_set,
        report_close_anchor,
        input.inputs,
    );
    validate_current_cycle_authority(
        input.canonical_database,
        input.logical_cycle_id,
        input.project_root,
        root_logical_agent_id,
    )?;
    let receipt = ProjectHistoryPublicationService::new(store).reconcile(project_id, &commit)?;
    let event = receipt.event().clone();
    let snapshot = receipt
        .lifecycle()
        .stage9_snapshots()
        .last()
        .ok_or("Stage 9 project-history receipt lacks its publication snapshot")?
        .clone();
    let trusted_publication_ids = receipt
        .lifecycle()
        .stage9_snapshots()
        .iter()
        .rev()
        .take(2)
        .map(|stored| stored.publication_id().to_owned())
        .collect();
    Ok(Stage9PublicationCompositionOutcome::Committed {
        project_id: project_id.to_owned(),
        event: Box::new(event),
        snapshot: Box::new(snapshot),
        trusted_publication_ids,
    })
}

pub(crate) fn persist_first_admission(
    input: &FirstAdmissionCompositionInput<'_>,
) -> EntryResult<FirstAdmissionCompositionDisposition> {
    validate_canonical_origin(input)?;
    validate_current_cycle_authority(
        input.canonical_database,
        input.logical_cycle_id,
        input.project_root,
        input.root_logical_agent_id,
    )?;
    let runtime = input.source.runtime();
    let runtime_session_id = runtime
        .runtime_session_ref()
        .value()
        .ok_or("first admission requires known 실행 세션 식별 정보")?;
    let runtime_turn_id = runtime
        .runtime_turn_ref()
        .value()
        .ok_or("first admission requires known runtime turn identity")?;
    let ids =
        FirstAdmissionIdsV1::derive(runtime_session_id, runtime_turn_id, input.logical_cycle_id)?;
    let entry_anchor = canonical_anchor(
        input.canonical_database,
        input.logical_cycle_id,
        input.source,
        input.receipt,
    )?;
    let segment_entry = SegmentEntryInputV1::new(
        entry_anchor.record_id(),
        entry_anchor.cycle_order(),
        entry_anchor.envelope_hash(),
        entry_anchor.after_state_hash(),
        entry_anchor.prefix_digest_version(),
        entry_anchor.prefix_digest(),
    )?;
    let admission = FirstAdmissionInputV1::new(
        input.prompt,
        input.source.payload(),
        input.source.payload_hash(),
        input.project_root,
        input.root_logical_agent_id,
        runtime_session_id,
        runtime_turn_id,
        input.source.captured_at(),
        input.logical_cycle_id,
        segment_entry,
    )?;
    let history_path = resolve_history_path(input.bootstrap_root)?;
    let factory = ProjectHistoryStoreFactory::new();
    match std::fs::symlink_metadata(&history_path) {
        Ok(metadata) if metadata.file_type().is_file() => {
            let store = factory.open_existing(&history_path)?;
            let projects = store.read_project_ids()?;
            match projects.as_slice() {
                [] => commit_first_admission(store, &admission),
                [project_id] if project_id == ids.project_id() => {
                    commit_first_admission(store, &admission)
                }
                [project_id] => {
                    let next_cycle = SameSessionNextCycleInputV1::new(
                        input.source.captured_at(),
                        runtime_session_id,
                        runtime_turn_id,
                        input.logical_cycle_id,
                        entry_anchor,
                    );
                    let receipt = ProjectHistoryReconciliationService::new(store)
                        .reconcile_same_session_next_cycle(project_id, &next_cycle)?;
                    Ok(lifecycle_disposition(receipt.disposition()))
                }
                _ => Err("프로젝트 이력 데이터베이스 contains ambiguous project identities".into()),
            }
        }
        Ok(_) => {
            Err(format!("프로젝트 이력 경로가 일반 파일 하나가 아닙니다: {}", history_path.display())
                .into())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            commit_first_admission(factory.create_new(&history_path)?, &admission)
        }
        Err(error) => Err(format!(
            "project-history path cannot be inspected at {}: {error}",
            history_path.display()
        )
        .into()),
    }
}

pub(crate) fn require_terminal_bound_for_next_cycle(
    bootstrap_root: &str,
    canonical_database: &Path,
    project_root: &str,
    prior_logical_cycle_id: &str,
    root_logical_agent_id: &str,
    _destination_session_id: &str,
) -> EntryResult<()> {
    let history_path = resolve_history_path(bootstrap_root)?;
    let reader = ProjectHistoryStoreFactory::new().open_read_only(&history_path)?;
    let projects = reader.read_project_ids()?;
    let [project_id] = projects.as_slice() else {
        return Err("next-cycle preflight requires exactly one stored project".into());
    };
    validate_current_cycle_authority(
        canonical_database,
        prior_logical_cycle_id,
        project_root,
        root_logical_agent_id,
    )?;
    let lifecycle = reader.read_lifecycle(project_id)?;
    let terminal = lifecycle
        .current_terminal_bound()
        .filter(|bound| bound.logical_cycle_id() == prior_logical_cycle_id);
    if lifecycle.phase() != LifecyclePhaseV1::TerminalBound || terminal.is_none() {
        return Err("next-cycle preflight requires the prior exact TerminalBound event".into());
    }
    Ok(())
}

fn commit_first_admission(
    store: impl ProjectHistoryStore + 'static,
    admission: &FirstAdmissionInputV1,
) -> EntryResult<FirstAdmissionCompositionDisposition> {
    let receipt = FirstAdmissionService::new(store).commit(admission)?;
    Ok(match receipt.disposition() {
        FirstAdmissionCommitDisposition::Appended => FirstAdmissionCompositionDisposition::Appended,
        FirstAdmissionCommitDisposition::AlreadyPresent => {
            FirstAdmissionCompositionDisposition::AlreadyPresent
        }
    })
}

fn lifecycle_disposition(
    disposition: LifecycleCommitDisposition,
) -> FirstAdmissionCompositionDisposition {
    match disposition {
        LifecycleCommitDisposition::Appended => FirstAdmissionCompositionDisposition::Appended,
        LifecycleCommitDisposition::AlreadyPresent => {
            FirstAdmissionCompositionDisposition::AlreadyPresent
        }
    }
}

fn validate_current_cycle_authority(
    canonical_database: &Path,
    logical_cycle_id: &str,
    project_root: &str,
    root_logical_agent_id: &str,
) -> EntryResult<()> {
    let authority = ControlBoundaryService::new(
        ody_application::services::canonical_evidence_service::CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory::new().open_read_only(canonical_database)?,
        ),
    )
    .recovery_authority(logical_cycle_id)?;
    if authority.repository_root() != project_root
        || authority.root_logical_agent_id() != root_logical_agent_id
    {
        return Err("current composition differs from durable cycle recovery authority".into());
    }
    Ok(())
}

pub(crate) fn canonical_anchor(
    canonical_database: &Path,
    logical_cycle_id: &str,
    source: &CanonicalSourceEnvelope,
    receipt: CanonicalCommitReceipt,
) -> EntryResult<CanonicalAnchorV1> {
    let prefix = CanonicalPrefixReadService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(canonical_database)?,
    )
    .read_prefix(logical_cycle_id, receipt.order(), source.record_id())?;
    Ok(CanonicalAnchorV1::new(
        source.record_id(),
        receipt.order().get(),
        receipt.envelope_hash(),
        receipt.state().digest(),
        1,
        prefix.digest(),
    )?)
}

fn resolve_history_path(bootstrap_root: &str) -> EntryResult<PathBuf> {
    let root = std::fs::canonicalize(bootstrap_root)?;
    let ody_root = root.join(".xavi");
    let metadata = std::fs::symlink_metadata(&ody_root)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("project-history parent must be one plain .xavi directory".into());
    }
    let canonical_ody = std::fs::canonicalize(&ody_root)?;
    if canonical_ody != root.join(".xavi") {
        return Err("project-history parent escapes the verified 저장소 루트".into());
    }
    Ok(root.join(PROJECT_HISTORY_PATH))
}

fn validate_canonical_origin(input: &FirstAdmissionCompositionInput<'_>) -> EntryResult<()> {
    let source = input.source;
    if source.cycle_id() != input.logical_cycle_id
        || source.stage() != CanonicalStage::UserRequest
        || source.role() != CanonicalRole::User
        || source.kind() != CanonicalSourceKind::UserBoundary
        || source.runtime().logical_agent_id().value() != Some("xavi-user")
        || input.receipt.envelope_hash() != source.envelope_hash()
    {
        return Err("canonical first-admission origin differs from its exact receipt".into());
    }
    Ok(())
}
