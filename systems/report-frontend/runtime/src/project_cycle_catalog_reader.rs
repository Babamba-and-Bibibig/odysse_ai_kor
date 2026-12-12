//! Read-only project-wide canonical-cycle discovery and report projection.
//!
//! This physical-only adapter treats `<BootstrapRoot>/.xavi/cycles/*/canonical.sqlite3` as
//! immutable input. It
//! validates every filesystem component and exact database identity before projecting provider-
//! neutral report values. It never creates a cycle, changes a schema, or writes report artifacts.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

use ody_application::ports::canonical_evidence_store::{
    CanonicalStoreError, CanonicalStoreErrorKind, StoredCanonicalSource,
};
use ody_application::ports::cycle_catalog_reader::{
    CycleCatalogReadError, CycleCatalogReadErrorKind, CycleCatalogReadResult, CycleCatalogReader,
};
use ody_application::services::canonical_evidence_service::{
    CanonicalCycleSnapshot,
};
use ody_application::services::control_boundary_service::ControlBoundaryService;
use ody_application::services::delegated_lifecycle_service::followup as delegated_followup;
use ody_domain::canonical_close::{
    FinalReportEvidence, FinalReportOutcome, ReportCloseEvidence, UserTerminationEvidenceV1,
};
use ody_domain::canonical_cycle::{
    CanonicalStage, CycleState, CycleStateView, JudgmentKind, NextDecision,
};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjection, DelegatedDispatchPhase, DelegatedPlanAuthority, Stage8CheckMatrix,
    Stage9ReporterContractVersion,
};
use ody_domain::canonical_evidence::{
    CanonicalSourceKind, PersistedControlKind, PersistedCycleAction, ProvenanceRef, Sha256Digest,
};
use ody_domain::project_report::{
    AttemptTimeline, CycleDevelopmentStatus, CycleReportHead, CycleReportStatus,
    CycleReportSummary, CycleReportSummaryInput, EvidenceDisclosure, EvidenceDisclosureKind,
    OrchestraDecisionV1, OrchestrationExchange, ProjectReportValidationError, ReportEvidence,
    ReportEvidenceReference, StageTimeline,
};

const MAX_VISIBLE_PAYLOAD_CHARS: usize = 8 * 1024;
const HUMAN_AGENT_RETURN_UNAVAILABLE_DETAIL: &str =
    "child 반환 record는 관측되었지만 strict 상관 검증을 통과한 UTF-8 원문은 사용할 수 없습니다";
const STRICT_STAGE5_AGENT_RETURN_DETAIL: &str =
    "엄격한 Stage 5 코드 변경 반환 본문은 상세 Authority의 code_changes에만 표시됩니다";
const STRICT_STAGE6_AGENT_RETURN_DETAIL: &str =
    "엄격한 Stage 6 검토 반환 본문은 상세 Authority의 review_findings에만 표시됩니다";
const STRICT_STAGE7_AGENT_RETURN_DETAIL: &str =
    "엄격한 Stage 7 코드 변경 반환 본문은 상세 Authority의 code_changes에만 표시됩니다";
const STAGE9_REPORTER_HANDOFF_HEADER: &str = "XAVI_STAGE9_REPORTER_FILE_HANDOFF_V1";
const STAGE9_REPORTER_JSON_BEGIN: &str = "<!-- XAVI_STAGE9_REPORTER_JSON_BEGIN -->";
const STAGE9_REPORTER_JSON_END: &str = "<!-- XAVI_STAGE9_REPORTER_JSON_END -->";

mod hierarchy;
mod overview;
mod progress;
mod token_attribution;

pub use hierarchy::{FrozenStage9ReporterInput, ProjectDevelopmentReportReader};
pub use overview::ProjectHistoryOverviewReader;
pub use token_attribution::{CycleOperationalTokenSelection, NamedOperationalTokenSelection};

/// Pure provider-owned formatting at the report-copy boundary; canonical identity stays intact.
pub type EvidencePayloadFilter =
    fn(&[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>;

/// Adapter supplies verified terminal facts; this reader never interprets host identity.
pub type TerminalControlReader = fn(&Path, &str) -> Result<Option<(bool, String)>, Box<dyn std::error::Error + Send + Sync>>;
fn no_terminal_control(_: &Path, _: &str) -> Result<Option<(bool, String)>, Box<dyn std::error::Error + Send + Sync>> { Ok(None) }

fn unchanged_evidence_payload(
    bytes: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    Ok(bytes.to_vec())
}

/// BootstrapRoot-scoped, physical-only immutable canonical-cycle catalog adapter.
#[derive(Debug, Clone)]
pub struct ProjectCycleCatalogReader {
    bootstrap_cycles_root: PathBuf,
    evidence_payload_filter: EvidencePayloadFilter,
    terminal_control_reader: TerminalControlReader,
}

impl ProjectCycleCatalogReader {
    /// Opens one BootstrapRoot's existing plain `.xavi/cycles` boundary.
    ///
    /// This validates only the BootstrapRoot boundary. Individual cycle directories and databases
    /// are re-discovered and revalidated on every [`CycleCatalogReader::read_cycles`] so a stale
    /// adapter cannot silently ignore a newly added or replaced entry.
    ///
    /// # Errors
    ///
    /// Returns `Unavailable` when the required BootstrapRoot boundary is absent and `Rejected`
    /// when a boundary component is a symlink or another non-plain directory.
    pub fn open(bootstrap_root: impl AsRef<Path>) -> CycleCatalogReadResult<Self> {
        let bootstrap_root = require_plain_directory(
            bootstrap_root.as_ref(),
            "BootstrapRoot",
            CycleCatalogReadErrorKind::Unavailable,
        )?;
        let ody_root = require_plain_directory(
            &bootstrap_root.join(".xavi"),
            "BootstrapRoot .xavi 디렉터리",
            CycleCatalogReadErrorKind::Unavailable,
        )?;
        let bootstrap_cycles_root = require_plain_directory(
            &ody_root.join("cycles"),
            "BootstrapRoot 작업싸이클 디렉터리",
            CycleCatalogReadErrorKind::Unavailable,
        )?;
        require_direct_child(&ody_root, &bootstrap_cycles_root, "BootstrapRoot 작업싸이클 디렉터리")?;
        Ok(Self { bootstrap_cycles_root, evidence_payload_filter: unchanged_evidence_payload, terminal_control_reader: no_terminal_control })
    }

    /// Uses the same independently authenticated terminal state as execution control.
    #[must_use]
    pub fn with_terminal_control_reader(mut self, reader: TerminalControlReader) -> Self {
        self.terminal_control_reader = reader;
        self
    }

    fn terminal_control(&self,cycle:&str)->CycleCatalogReadResult<Option<(bool,String)>> {
        let root=self.bootstrap_cycles_root.parent().and_then(Path::parent)
            .ok_or_else(||integrity("작업싸이클 루트에 BootstrapRoot가 없습니다"))?;
        (self.terminal_control_reader)(root,cycle)
            .map_err(|error|integrity(format!("종료 제어를 사용할 수 없습니다: {error}")))
    }

    /// Supplies formatting for new report copies without changing stored canonical evidence.
    #[must_use]
    pub fn with_evidence_payload_filter(mut self, filter: EvidencePayloadFilter) -> Self {
        self.evidence_payload_filter = filter;
        self
    }

    /// Validates V3 source binding before a caller accepts the raw reporter result.
    ///
    /// # Errors
    /// Rejects mismatched frozen input, cutoff, source identities, ordering or cardinality.
    pub fn validate_stage9_reporter_result(
        &self,
        result: &ody_domain::canonical_delegation::ResultReceivedUnjudged,
    ) -> CycleCatalogReadResult<()> {
        let injection = result.bound().reservation().injection();
        let draft = self.read_exact_draft(injection.cycle_id())?;
        let frozen = read_frozen_authority_reporter_input(&draft, injection)?;
        let output = result
            .stage9_presentation_return()
            .map_err(|error| integrity(format!("보고 담당 반환을 디코딩할 수 없습니다: {error}")))?;
        let presentations = frozen.bind_presentations(output)?;
        frozen.project_presentation_label(&draft, presentations)?;
        Ok(())
    }

    /// Requires one safely selected cycle's durable authority to own the selected ProjectRoot.
    ///
    /// The first Project History admission records historical origin evidence. Current ownership
    /// comes from the exact canonical authority epoch of the cycle being read.
    ///
    /// # Errors
    /// Returns an availability, rejected-boundary, or integrity error when the exact canonical
    /// cycle cannot be selected read-only or its authority does not name the selected ProjectRoot.
    pub fn require_project_root_authority(
        &self,
        cycle_id: &str,
        project_root: impl AsRef<Path>,
    ) -> CycleCatalogReadResult<()> {
        let draft = self.read_exact_draft(cycle_id)?;
        self.require_draft_project_root_authority(&draft, project_root.as_ref())
    }

    fn require_draft_project_root_authority(
        &self,
        draft: &CycleProjectionDraft,
        project_root: &Path,
    ) -> CycleCatalogReadResult<()> {
        let cycle_id = &draft.cycle_id;
        let project_root =
            project_root.to_str().ok_or_else(|| integrity("ProjectRoot가 유효한 UTF-8이 아닙니다"))?;
        let authority =
            ControlBoundaryService::recovery_authority_from_snapshot(draft.snapshot.records())
                .map_err(|error| {
                    integrity(format!(
                        "작업싸이클 {cycle_id:?}의 복구 권한을 재구성할 수 없습니다: {error}"
                    ))
                })?;
        if authority.repository_root() != project_root {
            return Err(integrity(
                "정본 작업싸이클 권한이 선택한 ProjectRoot와 다릅니다",
            ));
        }
        Ok(())
    }

    fn discover_databases(&self) -> CycleCatalogReadResult<Vec<DiscoveredDatabase>> {
        let mut databases = Vec::new();
        let entries = fs::read_dir(&self.bootstrap_cycles_root).map_err(|error| {
            unavailable(format!(
                "프로젝트 작업싸이클 디렉터리를 경로 {}에서 읽을 수 없습니다: {error}",
                self.bootstrap_cycles_root.display()
            ))
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                unavailable(format!("프로젝트 작업싸이클 디렉터리 항목을 읽을 수 없습니다: {error}"))
            })?;
            let directory_id = entry
                .file_name()
                .into_string()
                .map_err(|_| rejected("프로젝트 작업싸이클 디렉터리 이름이 유효한 UTF-8이 아닙니다"))?;
            validate_directory_identity(&directory_id)?;
            let cycle_directory = require_plain_directory(
                &entry.path(),
                "정식 작업싸이클 항목",
                CycleCatalogReadErrorKind::Rejected,
            )?;
            require_direct_child(
                &self.bootstrap_cycles_root,
                &cycle_directory,
                "정식 작업싸이클 항목",
            )?;
            let database_path = require_plain_file(
                &cycle_directory.join("canonical.sqlite3"),
                "정식 작업싸이클 정본 데이터베이스",
            )?;
            require_direct_child(
                &cycle_directory,
                &database_path,
                "정식 작업싸이클 정본 데이터베이스",
            )?;
            databases.push(DiscoveredDatabase { directory_id, database_path });
        }
        databases.sort_by(|left, right| left.directory_id.cmp(&right.directory_id));
        Ok(databases)
    }

    fn read_draft(
        &self,
        discovered: &DiscoveredDatabase,
    ) -> CycleCatalogReadResult<Option<CycleProjectionDraft>> {
        let cycle_id = &discovered.directory_id;
        let (records, prefix_digests) = ody_evidence_db::CanonicalEvidenceStoreFactory
            .load_report_cycle(&discovered.database_path, cycle_id)
            .map_err(|error| {
                store_error(
                    format!("보고서 데이터베이스를 읽을 수 없습니다: {}", discovered.database_path.display()),
                    error,
                )
            })?;
        if records.is_empty() {
            return Ok(None);
        }
        let snapshot = CanonicalCycleSnapshot::replay(records).map_err(|error| {
            integrity(format!("작업싸이클 {cycle_id:?}을 읽고 재생할 수 없습니다: {error}"))
        })?;
        let first_captured_at = snapshot
            .records()
            .first()
            .map(|record| record.source().captured_at().to_owned())
            .ok_or_else(|| {
                integrity(format!("작업싸이클 {cycle_id:?}에 식별자는 있지만 정본 기록이 없습니다"))
            })?;
        Ok(Some(CycleProjectionDraft {
            projection: Default::default(),
            prefix_digests,
            database_path: discovered.database_path.clone(),
            first_captured_at,
            cycle_id: cycle_id.to_owned(),
            snapshot,
            evidence_payload_filter: self.evidence_payload_filter,
        }))
    }

    fn read_ordered_drafts(&self) -> CycleCatalogReadResult<Vec<CycleProjectionDraft>> {
        let mut identities = HashSet::new();
        let mut drafts = Vec::new();
        for discovered in self.discover_databases()? {
            let Some(draft) = self.read_draft(&discovered)? else {
                continue;
            };
            if !identities.insert(draft.cycle_id.clone()) {
                return Err(integrity(format!(
                    "정본 작업싸이클 식별자 {:?}이(가) 중복됩니다",
                    draft.cycle_id
                )));
            }
            drafts.push(draft);
        }
        drafts.sort_by(|left, right| {
            left.first_captured_at
                .cmp(&right.first_captured_at)
                .then_with(|| left.cycle_id.cmp(&right.cycle_id))
        });
        Ok(drafts)
    }

    fn read_exact_draft(&self, cycle_id: &str) -> CycleCatalogReadResult<CycleProjectionDraft> {
        validate_directory_identity(cycle_id)?;
        let cycle_directory = require_plain_directory(
            &self.bootstrap_cycles_root.join(cycle_id),
            "정식 작업싸이클 항목",
            CycleCatalogReadErrorKind::Unavailable,
        )?;
        require_direct_child(&self.bootstrap_cycles_root, &cycle_directory, "정식 작업싸이클 항목")?;
        let database_path = require_plain_file(
            &cycle_directory.join("canonical.sqlite3"),
            "정식 작업싸이클 정본 데이터베이스",
        )?;
        require_direct_child(&cycle_directory, &database_path, "정식 작업싸이클 정본 데이터베이스")?;
        self.read_draft(&DiscoveredDatabase { directory_id: cycle_id.to_owned(), database_path })?
            .ok_or_else(|| integrity(format!("작업싸이클 {cycle_id:?}에 정본 기록이 없습니다")))
    }
}

impl CycleCatalogReader for ProjectCycleCatalogReader {
    fn read_cycles(&self) -> CycleCatalogReadResult<Vec<CycleReportSummary>> {
        self.read_ordered_drafts()?
            .into_iter()
            .enumerate()
            .map(|(index, draft)| {
                let sequence = u64::try_from(index)
                    .ok()
                    .and_then(|index| index.checked_add(1))
                    .and_then(NonZeroU64::new)
                    .ok_or_else(|| integrity("프로젝트 작업싸이클 표시 순번이 오버플로했습니다"))?;
                let summary = project_cycle(sequence, &draft)?;
                match self.terminal_control(&draft.cycle_id)? {
                    Some((user_requested, detail)) => summary.with_terminal_control(user_requested, detail).map_err(report_model_error),
                    None => Ok(summary),
                }
            })
            .collect()
    }
}

#[derive(Debug)]
struct DiscoveredDatabase {
    directory_id: String,
    database_path: PathBuf,
}

#[derive(Debug)]
struct CycleProjectionDraft {
    projection: std::cell::OnceCell<hierarchy::ProjectionIndex>,
    prefix_digests: Vec<ody_domain::canonical_evidence::Sha256Digest>,
    database_path: PathBuf,
    first_captured_at: String,
    cycle_id: String,
    snapshot: CanonicalCycleSnapshot,
    evidence_payload_filter: EvidencePayloadFilter,
}

fn project_cycle(
    sequence: NonZeroU64,
    draft: &CycleProjectionDraft,
) -> CycleCatalogReadResult<CycleReportSummary> {
    let records = draft.snapshot.records();
    let (stages, mut disclosures) =
        project_stages(records, draft.snapshot.state(), draft.evidence_payload_filter)?;
    let user_request = records
        .iter()
        .find(|record| {
            record.source().stage() == CanonicalStage::UserRequest
                && record.source().kind() == CanonicalSourceKind::UserBoundary
        })
        .map(|record| observed_payload(record, "Stage 1 사용자 경계"))
        .transpose()?
        .unwrap_or(not_observed_evidence("Stage 1의 user-boundary 출처가 관측되지 않았습니다")?);
    let final_close_record = records
        .iter()
        .rev()
        .find(|record| record.source().kind() == CanonicalSourceKind::FinalClose || ody_application::services::stage3_early_termination::is_record(record));
    let final_close = final_close_record
        .map(|record| observed_payload(record, if is_operational_failure_termination(record) {
            "원래 단계에서 발생한 Ody 운영 실패"
        } else if ody_application::services::stage3_early_termination::is_record(record) {
            "Stage 3 계획 변경 조기 종료"
        } else { "Stage 10 FinalClose" }))
        .transpose()?
        .unwrap_or(match draft.snapshot.state().view() {
            CycleStateView::InterruptedHandoffComplete => {
                not_applicable_evidence("실제 중단 상태를 반영한 종결에는 Stage 10 FinalClose가 없습니다")?
            }
            _ => not_observed_evidence("Stage 10 FinalClose가 관측되지 않았습니다")?,
        });
    let final_outcome = final_close_record
        .filter(|row| !ody_application::services::stage3_early_termination::is_record(row))
        .map(final_close_outcome).transpose()?;

    append_close_disclosures(records, &mut disclosures)?;
    append_partial_report_disclosures(records, &mut disclosures)?;

    let status = classify_status(draft.snapshot.state(), &disclosures, final_outcome);
    let development_status = match project_development_status(records, &stages, status) {
        Some(CycleReportStatus::Complete | CycleReportStatus::CompleteWithDisclosures) => {
            CycleDevelopmentStatus::Complete
        }
        Some(CycleReportStatus::Failed) => CycleDevelopmentStatus::Failed,
        Some(CycleReportStatus::Interrupted) => CycleDevelopmentStatus::Interrupted,
        Some(CycleReportStatus::Blocked) => CycleDevelopmentStatus::Blocked,
        Some(CycleReportStatus::Incomplete | CycleReportStatus::EarlyTermination) => CycleDevelopmentStatus::Incomplete,
        None => CycleDevelopmentStatus::Unavailable,
    };
    let presentation_label = project_presentation_label(&draft)?;
    let stage9_artifact_manifest_hash = project_stage9_artifact_manifest_hash(records)?;
    let row_count = NonZeroU64::new(
        u64::try_from(records.len()).map_err(|_| integrity("정본 행 수가 u64 범위를 초과합니다"))?,
    )
    .ok_or_else(|| integrity("정본 작업싸이클에는 기록이 하나 이상 있어야 합니다"))?;
    let head_hash = records.last().expect("nonzero row count was checked").after_state().digest();

    CycleReportSummary::new(CycleReportSummaryInput {
        sequence,
        cycle_id: draft.cycle_id.clone(),
        presentation_label,
        status,
        head: CycleReportHead::new(row_count, head_hash),
        stage9_artifact_manifest_hash,
        user_request,
        final_close,
        stages,
        disclosures,
    })
    .map(|summary| summary.with_development_status(development_status))
    .map_err(report_model_error)
}

fn project_development_status(
    records: &[StoredCanonicalSource],
    stages: &[StageTimeline],
    cycle_status: CycleReportStatus,
) -> Option<CycleReportStatus> {
    let last = records
        .iter()
        .rev()
        .find(|record| record.source().stage().number() <= CanonicalStage::Verification.number()
            && !is_operational_failure_termination(record)
            && !ody_application::services::operational_failure_service::is_record(record))?;
    if ody_application::services::partial_report::is_record(last) {
        return Some(CycleReportStatus::Incomplete);
    }
    if let Some(PersistedCycleAction::Judgment(judgment)) = last.action()
        && judgment.kind().is_report_acceptance()
        && judgment.next() == NextDecision::Enter(CanonicalStage::ReportClose)
    {
        let stage8 = stages.iter().find(|stage| stage.stage() == CanonicalStage::Verification)?;
        if last.source().stage() != CanonicalStage::Verification
            || !stage8.accepted_for_report(&report_reference(last).ok()?) { return None; }
        return Some(match stage8.attempts().last()?.stage8_check_matrix()?.outcome() {
            ody_domain::canonical_delegation::Stage8CheckMatrixOutcome::Fail => CycleReportStatus::Failed,
            ody_domain::canonical_delegation::Stage8CheckMatrixOutcome::Unrun => CycleReportStatus::Incomplete,
            _ => CycleReportStatus::Complete,
        });
    }
    if records.last().is_some_and(is_operational_failure_termination) {
        // An Ody failure is not evidence of a failed product check. Keep actual matrix results.
        let failed_check = stages.iter().find(|stage| stage.stage() == CanonicalStage::Verification)
            .and_then(|stage| stage.attempts().last())
            .and_then(|attempt| attempt.stage8_check_matrix())
            .is_some_and(|matrix| matrix.outcome() == ody_domain::canonical_delegation::Stage8CheckMatrixOutcome::Fail);
        return Some(if failed_check { CycleReportStatus::Failed } else { CycleReportStatus::Incomplete });
    }
    // A later correction/retry invalidates the earlier development completion. Report-only
    // failures never reach this branch after an exact accepted Stage 8 boundary.
    Some(match cycle_status {
        CycleReportStatus::Failed => CycleReportStatus::Failed,
        CycleReportStatus::Interrupted => CycleReportStatus::Interrupted,
        CycleReportStatus::Blocked => CycleReportStatus::Blocked,
        CycleReportStatus::Incomplete | CycleReportStatus::EarlyTermination => CycleReportStatus::Incomplete,
        CycleReportStatus::Complete | CycleReportStatus::CompleteWithDisclosures => return None,
    })
}

fn project_presentation_label(
    draft: &CycleProjectionDraft,
) -> CycleCatalogReadResult<Option<String>> {
    let Some((injection, return_record)) = accepted_authority_stage9_reporter(draft)? else {
        return Ok(None);
    };
    let frozen_input = read_frozen_authority_reporter_input(draft, &injection)?;
    let presentations = injection
        .decode_stage9_presentation_return(return_record.source().payload())
        .map_err(|error| {
            integrity(format!("채택된 V2 Stage 9 개발자용 설명을 디코딩할 수 없습니다: {error}"))
        })?;
    let presentations = frozen_input.bind_presentations(presentations)?;
    frozen_input.project_presentation_label(draft, presentations)
}

fn accepted_authority_stage9_reporter(
    draft: &CycleProjectionDraft,
) -> CycleCatalogReadResult<Option<(CompleteDelegatedInjection, &StoredCanonicalSource)>> {
    let mut replay_state = CycleState::start();
    let mut stage9_attempts = BTreeMap::<u64, Vec<&StoredCanonicalSource>>::new();
    for record in draft.snapshot.records() {
        let next_state = record.validate_replay(replay_state).map_err(|error| {
            integrity(format!(
                "기록 {:?}을(를) 과거 표시 제목을 위해 재생할 수 없습니다: {error}",
                record.source().record_id()
            ))
        })?;
        if record.source().stage() == CanonicalStage::ReportClose {
            let sequence = factual_attempt_sequence(
                replay_state,
                next_state,
                record,
                draft.snapshot.records(),
            )
            .ok_or_else(|| {
                integrity(format!(
                    "Stage 9 기록 {:?}에 실제 시도가 없습니다",
                    record.source().record_id()
                ))
            })?;
            stage9_attempts.entry(sequence).or_default().push(record);
        }
        replay_state = next_state;
    }
    if replay_state != draft.snapshot.state() {
        return Err(integrity(
            "과거 설명 재생 결과가 정본 스냅샷과 일치하지 않습니다",
        ));
    }

    let mut accepted_v2 = Vec::new();
    for (attempt_sequence, records) in stage9_attempts {
        let accepted = records
            .iter()
            .copied()
            .filter(|record| {
                matches!(
                    record.action(),
                    Some(PersistedCycleAction::Judgment(action))
                        if action.kind() == JudgmentKind::AcceptedForCloseOperations
                            && action.next() == NextDecision::ContinueReportClose
                )
            })
            .collect::<Vec<_>>();
        if accepted.is_empty() {
            continue;
        }
        let injection_records = ody_application::services::delegated_lifecycle_service::initial_review::select_injection(&records)
            .map_err(|error| integrity(error.to_string()))?.into_iter().collect::<Vec<_>>();
        let contains_v2 = injection_records.iter().any(|record| {
            CompleteDelegatedInjection::decode(record.source().payload()).is_ok_and(|injection| {
                injection
                    .stage9_reporter_contract_version()
                    .is_some_and(Stage9ReporterContractVersion::uses_authority_owner)
            })
        });
        if !contains_v2 {
            continue;
        }
        if accepted.len() != 1 || injection_records.len() != 1 {
            return Err(integrity(
                "채택된 V2 Stage 9 시도에 채택 또는 주입 근거가 중복됩니다",
            ));
        }
        let injection = CompleteDelegatedInjection::decode(injection_records[0].source().payload())
            .map_err(|error| {
                integrity(format!("채택된 V2 Stage 9 주입을 디코딩할 수 없습니다: {error}"))
            })?;
        if injection.cycle_id() != draft.cycle_id.as_str()
            || injection.attempt().stage() != CanonicalStage::ReportClose
            || injection.attempt().sequence().get() != attempt_sequence
            || !injection
                .stage9_reporter_contract_version()
                .is_some_and(Stage9ReporterContractVersion::uses_authority_owner)
        {
            return Err(integrity(
                "채택된 V2 Stage 9 주입이 정본 작업싸이클 시도와 다릅니다",
            ));
        }
        let returns = delegated_followup::select_result(&records)
            .map_err(|error| integrity(error.to_string()))?
            .into_iter()
            .collect::<Vec<_>>();
        let return_source_matches = returns.first().is_some_and(|return_record| {
            matches!(
                return_record.source().related_source_record_ids(),
                [injection_record_id, _]
                    if injection_record_id == injection_records[0].source().record_id()
            )
        });
        let acceptance_source_matches =
            accepted[0].source().related_source_record_ids().first().is_some_and(|record_id| {
                returns.first().is_some_and(|record| record_id == record.source().record_id())
            });
        if accepted[0].source().kind() != CanonicalSourceKind::OrchestraJudgment
            || returns.len() != 1
            || !return_source_matches
            || !acceptance_source_matches
            || injection_records[0].order() >= returns[0].order()
            || returns[0].order() >= accepted[0].order()
        {
            return Err(integrity(
                "채택된 V2 Stage 9 주입·반환·채택이 정확히 연결되지 않았거나 순서가 올바르지 않습니다",
            ));
        }
        accepted_v2.push((injection, returns[0]));
    }
    match accepted_v2.len() {
        0 => Ok(None),
        1 => Ok(accepted_v2.pop()),
        _ => {
            Err(integrity("정본 작업싸이클에 채택된 V2 Stage 9 보고 담당 체인이 여러 개 있습니다"))
        }
    }
}

fn factual_attempt_sequence(
    before: CycleState,
    after: CycleState,
    record: &StoredCanonicalSource,
    records: &[StoredCanonicalSource],
) -> Option<u64> {
    if ody_application::services::selective_verification::managed::execution::is_record(record) {
        let receipt = ody_application::services::selective_verification::managed::execution::decode(record).ok()?;
        let owner = records.iter().find(|r| r.source().record_id() == receipt.injection_record_id)?;
        let injection = CompleteDelegatedInjection::decode(owner.source().payload()).ok()?;
        return Some(injection.attempt().sequence().get());
    }
    if let Some(data) = ody_application::services::runtime_recovery_service::decode(record).ok()? {
        use ody_domain::canonical_recovery::runtime::RuntimeRecoveryEvent;
        let original = match data.event {
            RuntimeRecoveryEvent::ReturnProof(p) => Some((p.injection_id, p.injection_hash)),
            RuntimeRecoveryEvent::ExecutionEndProof(p) => Some((p.injection_id, p.injection_hash)),
            RuntimeRecoveryEvent::NonExecutionProof(p) => Some((p.injection_id, p.injection_hash)),
            RuntimeRecoveryEvent::RootReview(_) | RuntimeRecoveryEvent::InterruptedTurn(_) => None,
        };
        if let Some((id, hash)) = original {
            let source = records.iter().find(|r| r.source().record_id() == id)?.source();
            if source.kind() != CanonicalSourceKind::InjectionBundle
                || source.payload_hash() != hash
            {
                return None;
            }
            let injection = CompleteDelegatedInjection::decode(source.payload()).ok()?;
            return (injection.attempt().stage() == record.source().stage())
                .then_some(injection.attempt().sequence().get());
        }
    }

    if let Some(data) = delegated_followup::decode(record).ok().flatten() {
        return Some(data.attempt_sequence.get());
    }
    let stage = record.source().stage();
    before
        .attempt()
        .filter(|attempt| attempt.stage() == stage)
        .or_else(|| after.attempt().filter(|attempt| attempt.stage() == stage))
        .map(|attempt| attempt.sequence().get())
        .or_else(|| match before.view() {
            CycleStateView::Waiting { attempt, resume_at, .. } if resume_at == stage => {
                attempt.sequence().get().checked_add(1)
            }
            _ => None,
        })
}


fn stage8_check_matrix_at(
    attempt_sequence: NonZeroU64,
    visible_records: &[&StoredCanonicalSource],
    attempt_lineage: &[&StoredCanonicalSource],
    canonical: &[StoredCanonicalSource],
    visible_cutoff: u64,
) -> CycleCatalogReadResult<Option<Stage8CheckMatrix>> {
    let lineage_returns = delegated_followup::select_result(attempt_lineage)
        .map_err(|_| integrity("하나의 8단계 시도 계보에 여러 하위 작업자 반환이 있습니다"))?
        .into_iter()
        .collect::<Vec<_>>();
    let visible_returns = delegated_followup::select_result(visible_records)
        .map_err(|_| integrity("표시된 하나의 8단계 시도에 여러 하위 작업자 반환이 있습니다"))?
        .into_iter()
        .collect::<Vec<_>>();
    let selected_injection = ody_application::services::delegated_lifecycle_service::initial_review::select_injection(attempt_lineage)
        .map_err(|error| integrity(format!("하나의 8단계 시도 계보에 여러 주입 번들이 있거나 유효하지 않은 개정이 있습니다: {error}")))?;
    if lineage_returns.len() > 1 {
        return Err(integrity("하나의 8단계 시도 계보에 여러 하위 작업자 반환이 있습니다"));
    }
    let injection = selected_injection
        .map(|record| {
            CompleteDelegatedInjection::decode(record.source().payload())
                .map_err(|error| integrity(format!("8단계 주입을 디코딩할 수 없습니다: {error}")))
        })
        .transpose()?;
    if let Some(injection) = &injection {
        let injection_attempt = injection.attempt();
        if injection_attempt.stage() != CanonicalStage::Verification
            || injection_attempt.sequence() != attempt_sequence
        {
            return Err(integrity(
                "8단계 시도 계보에 다른 단계 또는 시도의 주입이 있습니다",
            ));
        }
    }
    if lineage_returns.is_empty() {
        if !visible_returns.is_empty() {
            return Err(integrity(
                "표시된 8단계 반환이 해당 시도의 전체 계보에 없습니다",
            ));
        }
        return Ok(None);
    }
    let return_record = lineage_returns[0];
    let Some(injection) = injection else {
        return Err(integrity(
            "8단계 시도 반환의 전체 계보에 주입 번들이 없습니다",
        ));
    };
    let matrix = if injection.declares_stage8_check_matrix_contract() {
        use ody_application::services::selective_verification::{
            managed::stored_result, report_return_basis,
        };
        let basis =
            report_return_basis(canonical, return_record, attempt_sequence).map_err(integrity)?;
        // A covered fragment must still reject an invalid full-lineage return. A visible return
        // can only use the evidence available at that segment's immutable cutoff.
        let basis = if !visible_returns.is_empty()
            && basis.last().is_some_and(|r| r.order().get() > visible_cutoff)
        {
            let end = canonical.partition_point(|r| r.order().get() <= visible_cutoff);
            report_return_basis(&canonical[..end], return_record, attempt_sequence)
                .map_err(integrity)?
        } else {
            basis
        };
        match ody_application::services::selective_verification::validate_return_with_records(
            &injection,
            return_record.source().payload(),
            basis,
        ) {
            Ok(matrix) => Some(matrix),
            Err(_) if !stored_result::is_reference(return_record.source().payload())
                && injection.decode_stage8_check_matrix_return(return_record.source().payload()).is_err()
                && reviewed_stage8_retry(&injection, selected_injection.unwrap(), return_record, attempt_lineage, canonical) => None,
            Err(error) => return Err(integrity(format!(
                "Stage 8 형식 지정 검사 행렬을 해독할 수 없습니다: {error} (시도 {attempt_sequence}, 반환 {}, 순서 {})",
                return_record.source().record_id(), return_record.order()))),
        }
    } else {
        None
    };
    match visible_returns.as_slice() {
        [] => return Ok(None),
        [visible_return] if std::ptr::eq(*visible_return, return_record) => {}
        [_] => {
            return Err(integrity(
                "표시된 8단계 반환이 해당 시도의 전체 계보에 있는 반환과 다릅니다",
            ));
        }
        _ => {
            return Err(integrity("표시된 하나의 8단계 시도에 여러 하위 작업자 반환이 있습니다"));
        }
    }
    Ok(matrix)
}

/// A rejected-format return is still evidence. Only its exact reviewed retry may
/// omit the matrix; a decodable matrix with invalid execution receipts must fail.
fn reviewed_stage8_retry(
    injection: &CompleteDelegatedInjection,
    instruction: &StoredCanonicalSource,
    returned: &StoredCanonicalSource,
    lineage: &[&StoredCanonicalSource],
    canonical: &[StoredCanonicalSource],
) -> bool {
    let Some(judgment) = lineage.iter().rev()
        .find(|record| matches!(record.action(), Some(PersistedCycleAction::Judgment(_))))
    else { return false };
    let Some(PersistedCycleAction::Judgment(action)) = judgment.action() else { return false };
    let related = returned.source().related_source_record_ids();
    let correlated = action.expected_stage() == CanonicalStage::Verification
        && action.expected_attempt_sequence() == injection.attempt().sequence()
        && judgment.source().cycle_id() == injection.cycle_id()
        && judgment.source().stage() == CanonicalStage::Verification
        && judgment.source().role() == ody_domain::canonical_evidence::CanonicalRole::Orchestra
        && judgment.order() > returned.order()
        && returned.source().cycle_id() == injection.cycle_id()
        && returned.source().stage() == CanonicalStage::Verification
        && related.len() == 2
        && related[0] == instruction.source().record_id()
        && lineage.iter().any(|record| record.source().record_id() == related[1])
        && injection.exact_return_matches_delegated_correlation(returned.source().payload());
    if !correlated { return false; }
    if action.kind() == JudgmentKind::RetryTest {
        return action.next() == NextDecision::RetryCurrent
            && judgment.source().related_source_record_ids() == [returned.source().record_id()];
    }
    use ody_application::services::{selective_verification::managed::execution, stage_transition};
    // A reviewed Stage 8 reentry has several exact evidence links. Preserve its
    // unsealed factual return, never excuse a missing or damaged sealed result.
    stage_transition::reviews_verification_reentry(judgment, returned, canonical)
        && lineage.iter().any(|row| row.source().record_id() == related[1]
            && row.source().kind() == CanonicalSourceKind::RuntimeIdentityBinding
            && row.source().related_source_record_ids().first() == Some(&related[0])
            && instruction.order() < row.order() && row.order() < returned.order())
        && lineage.iter().filter(|row| execution::is_record(row)).all(|row| {
            execution::decode(row).is_ok_and(|receipt| receipt.injection_record_id != related[0]
                || !matches!(receipt.event, execution::Event::Sealed { .. } | execution::Event::ResultPublished { .. }))
        })
}

fn read_frozen_authority_reporter_input(
    draft: &CycleProjectionDraft,
    injection: &CompleteDelegatedInjection,
) -> CycleCatalogReadResult<FrozenStage9ReporterInput> {
    let version = injection
        .stage9_reporter_contract_version()
        .filter(|version| version.uses_authority_owner())
        .ok_or_else(|| integrity("보고 담당 입력에 권한 인식 선언이 없습니다"))?;
    let format = hierarchy::reporter_input_format_identifier(version);
    let version_wire = hierarchy::reporter_contract_version_wire_value(version);
    if injection.work_information() != format {
        return Err(integrity(
            "채택된 V2 Stage 9 주입의 보고 담당 입력 형식이 다릅니다",
        ));
    }
    let handoff = injection.stage_work_input();
    if handoff.lines().next() != Some(STAGE9_REPORTER_HANDOFF_HEADER)
        || historical_handoff_field(handoff, "REPORTER_CONTRACT_VERSION")? != version_wire
        || historical_handoff_field(handoff, "REPORTER_INPUT_FORMAT_IDENTIFIER")? != format
        || historical_handoff_field(handoff, "LOGICAL_CYCLE_ID")? != draft.cycle_id.as_str()
    {
        return Err(integrity(
            "채택된 V2 Stage 9 인계가 작업싸이클 또는 버전 연결 정보와 다릅니다",
        ));
    }
    let attempt_sequence = historical_handoff_field(handoff, "STAGE9_ATTEMPT_SEQUENCE")?;
    let expected_attempt_sequence = injection.attempt().sequence().get().to_string();
    if attempt_sequence != expected_attempt_sequence.as_str() {
        return Err(integrity("채택된 V2 Stage 9 인계의 시도 순번이 다릅니다"));
    }
    let expected_stage8_prefix =
        historical_handoff_field(handoff, version.cutoff_field())?;
    let expected_hash = historical_handoff_field(handoff, "REPORTER_INPUT_FILE_SHA256")?;
    let expected_length_text =
        historical_handoff_field(handoff, "REPORTER_INPUT_FILE_BYTE_LENGTH")?;
    let expected_length = expected_length_text
        .parse::<u64>()
        .map_err(|_| integrity("채택된 V2 보고 담당 입력의 바이트 길이가 올바르지 않습니다"))?;
    let canonical_expected_length = expected_length.to_string();
    if expected_length_text != canonical_expected_length.as_str() {
        return Err(integrity("채택된 V2 보고 담당 입력의 바이트 길이가 정규 표기가 아닙니다"));
    }
    let requested_path =
        PathBuf::from(historical_handoff_field(handoff, "REPORTER_INPUT_FILE_PATH")?);
    let cycle_root = draft
        .database_path
        .parent()
        .ok_or_else(|| integrity("정본 작업싸이클 데이터베이스에 작업싸이클 디렉터리가 없습니다"))?;
    let canonical_path = require_plain_file(&requested_path, "채택된 V2 보고 담당 입력")?;
    if requested_path != canonical_path {
        return Err(integrity("채택된 V2 보고 담당 입력 경로가 정규 경로가 아닙니다"));
    }
    require_direct_child(cycle_root, &canonical_path, "채택된 V2 보고 담당 입력")?;
    let expected_file_name = format!("stage9-reporter-input-{expected_hash}.md");
    if canonical_path.file_name().and_then(|value| value.to_str())
        != Some(expected_file_name.as_str())
    {
        return Err(integrity(
            "채택된 V2 보고 담당 입력 파일명이 선언된 해시와 다릅니다",
        ));
    }
    let bytes = fs::read(&canonical_path).map_err(|error| {
        unavailable(format!("채택된 V2 보고 담당 입력을 읽을 수 없습니다: {error}"))
    })?;
    let observed_length = u64::try_from(bytes.len())
        .map_err(|_| integrity("채택된 V2 보고 담당 입력 길이가 u64 범위를 초과합니다"))?;
    if observed_length != expected_length
        || Sha256Digest::of_payload(&bytes).to_string() != expected_hash
    {
        return Err(integrity("채택된 V2 보고 담당 입력이 정확한 인계 연결 정보와 다릅니다"));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| integrity("채택된 V2 보고 담당 입력이 유효한 UTF-8이 아닙니다"))?;
    if text.matches(STAGE9_REPORTER_JSON_BEGIN).count() != 1
        || text.matches(STAGE9_REPORTER_JSON_END).count() != 1
    {
        return Err(integrity("채택된 V2 보고 담당 입력의 JSON 마커가 올바르지 않습니다"));
    }
    let (_, after_begin) = text
        .split_once(STAGE9_REPORTER_JSON_BEGIN)
        .ok_or_else(|| integrity("채택된 V2 보고 담당 입력에 JSON 시작 마커가 없습니다"))?;
    let (serialized_handoff, _) = after_begin
        .split_once(STAGE9_REPORTER_JSON_END)
        .ok_or_else(|| integrity("채택된 V2 보고 담당 입력에 JSON 종료 마커가 없습니다"))?;
    let encoded: serde_json::Value =
        serde_json::from_str(serialized_handoff.trim()).map_err(|error| {
            integrity(format!("채택된 V2 보고 담당 입력의 JSON이 올바르지 않습니다: {error}"))
        })?;
    if version.evidence_version() == ody_domain::canonical_delegation::Stage9ReporterContractVersion::V5 {
        let rows = draft.snapshot.records();
        let position = rows.iter().position(|row| row.source().kind() == CanonicalSourceKind::InjectionBundle
            && row.source().payload() == injection.encode()).ok_or_else(|| integrity("보고 지시 주입이 없습니다"))?;
        let expected = ody_application::services::stage_transition::report_reentry_binding(
            &rows[..position], injection.attempt().sequence().get()).map_err(integrity)?;
        if encoded["report_reentry"] != expected {
            return Err(integrity("보고 재진입 선택이 해당 지시 주입 직전의 정확한 기록 범위와 다릅니다"));
        }
    }
    let frozen_boundary = encoded
        .get("pre_reporter_boundary")
        .and_then(|boundary| boundary.get("canonical"))
        .ok_or_else(|| integrity("채택된 V2 보고 담당 입력에 고정된 경계가 없습니다"))?;
    let frozen_cutoff_record_id = frozen_boundary
        .get("record_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| integrity("채택된 V2 보고 담당 입력의 기준점 식별자가 올바르지 않습니다"))?;
    let cutoff_record = draft
        .snapshot
        .records()
        .iter()
        .find(|record| record.source().record_id() == frozen_cutoff_record_id)
        .ok_or_else(|| integrity("채택된 V2 보고 담당 입력의 기준점이 정본 기록에 없습니다"))?;
    let accepted_for_report = matches!(
        cutoff_record.action(),
        Some(PersistedCycleAction::Judgment(action))
            if action.kind().is_reporting_basis()
                && action.next() == NextDecision::Enter(CanonicalStage::ReportClose)
    );
    if matches!(cutoff_record.action(), Some(PersistedCycleAction::Judgment(action))
        if action.kind() == JudgmentKind::AcceptedIncompleteForReport)
        != (version.evidence_version() == ody_domain::canonical_delegation::Stage9ReporterContractVersion::V6) {
        return Err(integrity("저장된 보고 담당 버전이 해당 Stage 8 보고 판정과 다릅니다"));
    }
    let partial = version.evidence_version() == ody_domain::canonical_delegation::Stage9ReporterContractVersion::V7;
    if partial != ody_application::services::partial_report::is_record(cutoff_record) {
        return Err(integrity("저장된 보고 담당 버전이 부분 보고 권한과 다릅니다"));
    }
    if partial && encoded["partial_report"] != hierarchy::partial_report_binding(cutoff_record)? {
        return Err(integrity("저장된 부분 보고 근거가 정본 출처와 다릅니다"));
    }
    let cutoff_envelope_hash = cutoff_record.source().envelope_hash().to_string();
    let cutoff_after_state_hash = cutoff_record.after_state().digest().to_string();
    if (!partial && cutoff_record.source().stage() != CanonicalStage::Verification)
        || cutoff_record.source().kind() != CanonicalSourceKind::OrchestraJudgment
        || !accepted_for_report
        || frozen_boundary.get("record_id").and_then(serde_json::Value::as_str)
            != Some(cutoff_record.source().record_id())
        || frozen_boundary.get("cycle_order").and_then(serde_json::Value::as_u64)
            != Some(cutoff_record.order().get())
        || frozen_boundary.get("envelope_hash").and_then(serde_json::Value::as_str)
            != Some(cutoff_envelope_hash.as_str())
        || frozen_boundary.get("after_state_hash").and_then(serde_json::Value::as_str)
            != Some(cutoff_after_state_hash.as_str())
        || frozen_boundary.get("prefix_digest").and_then(serde_json::Value::as_str)
            != Some(expected_stage8_prefix)
    {
        return Err(integrity("채택된 V2 보고 담당 입력이 정확한 Stage 8 기준점과 다릅니다"));
    }
    FrozenStage9ReporterInput::new(version, format, serialized_handoff.trim())
}

fn historical_handoff_field<'a>(handoff: &'a str, field: &str) -> CycleCatalogReadResult<&'a str> {
    let prefix = format!("{field}\t");
    let mut values = handoff.lines().filter_map(|line| line.strip_prefix(&prefix));
    let value = values.next();
    if values.next().is_some() || value.is_none_or(|value| value.is_empty()) {
        return Err(integrity(format!(
            "채택된 V2 Stage 9 인계에 중복되거나 비어 있는 유효하지 않은 필드가 있습니다: {field}"
        )));
    }
    Ok(value.expect("the nonempty handoff field was checked"))
}

fn final_close_outcome(
    record: &StoredCanonicalSource,
) -> CycleCatalogReadResult<FinalReportOutcome> {
    if is_failure_termination(record) {
        ody_domain::canonical_close::FailureTerminationEvidence::decode(record.source().payload())
            .map(|_| FinalReportOutcome::Failed)
            .map_err(|error| integrity(format!("실패 FinalClose를 디코딩할 수 없습니다: {error}")))
    } else if is_user_termination(record) {
        UserTerminationEvidenceV1::decode(record.source().payload())
            .map(|_| FinalReportOutcome::Incomplete)
            .map_err(|error| integrity(format!("사용자가 요청한 FinalClose를 디코딩할 수 없습니다: {error}")))
    } else {
        FinalReportEvidence::decode(record.source().payload())
            .map(|evidence| evidence.outcome())
            .map_err(|error| integrity(format!("Stage 10 FinalClose를 디코딩할 수 없습니다: {error}")))
    }
}

fn is_failure_termination(record: &StoredCanonicalSource) -> bool {
    matches!(record.action(), Some(PersistedCycleAction::Judgment(action)) if matches!(action.kind(), JudgmentKind::FailureTerminated | JudgmentKind::OperationalFailureTerminated))
}

fn is_operational_failure_termination(record: &StoredCanonicalSource) -> bool {
    matches!(record.action(), Some(PersistedCycleAction::Judgment(action)) if action.kind() == JudgmentKind::OperationalFailureTerminated)
}

fn is_user_termination(record: &StoredCanonicalSource) -> bool {
    matches!(
        record.action(),
        Some(PersistedCycleAction::Judgment(action))
            if action.kind() == JudgmentKind::UserTerminated
    )
}

fn project_stages(
    records: &[StoredCanonicalSource],
    expected_final_state: CycleState,
    filter: EvidencePayloadFilter,
) -> CycleCatalogReadResult<(Vec<StageTimeline>, Vec<EvidenceDisclosure>)> {
    let mut replay_state = CycleState::start();
    let mut grouped: BTreeMap<(u8, u64), Vec<&StoredCanonicalSource>> = BTreeMap::new();
    for record in records {
        let next_state = record.validate_replay(replay_state).map_err(|error| {
            integrity(format!(
                "기록 {:?}을(를) 보고 투영을 위해 재생할 수 없습니다: {error}",
                record.source().record_id()
            ))
        })?;
        let record_stage = record.source().stage();
        let attempt_sequence = factual_attempt_sequence(replay_state, next_state, record, records)
            .ok_or_else(|| {
                integrity(format!(
                    "기록 {:?}을(를) 실제 Stage {} 시도에 배정할 수 없습니다",
                    record.source().record_id(),
                    record_stage.number()
                ))
            })?;
        grouped.entry((record_stage.number(), attempt_sequence)).or_default().push(record);
        replay_state = next_state;
    }
    if replay_state != expected_final_state {
        return Err(integrity(
            "보고 투영 재생 결과가 검증된 작업싸이클 스냅샷 상태와 일치하지 않습니다",
        ));
    }

    let mut stages: BTreeMap<u8, (CanonicalStage, Vec<AttemptTimeline>)> = BTreeMap::new();
    let mut cycle_disclosures = Vec::new();
    for ((_stage_number, attempt_sequence), attempt_records) in grouped {
        let record_stage = attempt_records
            .first()
            .expect("grouped attempt must contain a record")
            .source()
            .stage();
        let evidence = attempt_records
            .iter()
            .map(|record| advanced_record_evidence(record, filter, records))
            .collect::<Result<Vec<_>, _>>()?;
        let exchange = if is_delegated_stage(record_stage) {
            Some(project_exchange(&attempt_records)?)
        } else {
            None
        };
        let attempt_disclosures = project_attempt_disclosures(&attempt_records)?;
        cycle_disclosures.extend(attempt_disclosures.iter().cloned());
        let attempt_sequence = NonZeroU64::new(attempt_sequence)
            .expect("attempt sequence originated from a nonzero domain value");
        let mut attempt =
            AttemptTimeline::new(attempt_sequence, evidence, exchange, None, attempt_disclosures)
                .map_err(report_model_error)?;
        if record_stage.number() <= CanonicalStage::Verification.number() {
            let (decisions, selected) = project_orchestra_decisions(&attempt_records)?;
            attempt = attempt
                .with_orchestra_decisions(decisions, selected)
                .map_err(report_model_error)?;
        }
        if record_stage == CanonicalStage::Verification
            && let Some(matrix) =
                stage8_check_matrix_at(attempt_sequence, &attempt_records, &attempt_records, records, u64::MAX)?
        {
            attempt = attempt.with_stage8_check_matrix(matrix);
        }
        stages
            .entry(record_stage.number())
            .or_insert_with(|| (record_stage, Vec::new()))
            .1
            .push(attempt);
    }

    let stages = stages
        .into_values()
        .map(|(stage, attempts)| StageTimeline::new(stage, attempts).map_err(report_model_error))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((stages, cycle_disclosures))
}

fn project_exchange(
    records: &[&StoredCanonicalSource],
) -> CycleCatalogReadResult<OrchestrationExchange> {
    project_exchange_with_lineage(records, records)
}

fn project_exchange_with_lineage(
    records: &[&StoredCanonicalSource],
    attempt_lineage: &[&StoredCanonicalSource],
) -> CycleCatalogReadResult<OrchestrationExchange> {
    let injection =
        ody_application::services::delegated_lifecycle_service::initial_review::select_injection(
            attempt_lineage,
        )
        .map_err(|error| integrity(error.to_string()))?
        .filter(|selected| {
            records
                .iter()
                .any(|record| record.source().record_id() == selected.source().record_id())
        })
        .map(|record| observed_for_record(record, human_payload_detail(record)))
        .transpose()?
        .unwrap_or(not_observed_evidence("위임 지시 주입 경계가 관측되지 않았습니다")?);
    let pre = find_dispatch(records, DelegatedDispatchPhase::PreToolUse);
    let post = find_dispatch(records, DelegatedDispatchPhase::PostToolUse);
    let judgment_record = records
        .iter()
        .copied()
        .find(|record| matches!(record.action(), Some(PersistedCycleAction::Judgment(_))));

    let pre_hook = pre
        .map(|record| observed_for_record(record, dispatch_detail(record)))
        .transpose()?
        .unwrap_or(not_observed_evidence(
            "선택된 위임 PreToolUse 경계가 관측되지 않았습니다",
        )?);
    let post_hook = post
        .map(|record| observed_for_record(record, dispatch_detail(record)))
        .transpose()?
        .unwrap_or(not_observed_evidence(
            "상관관계가 확인된 위임 PostToolUse 경계가 관측되지 않았습니다",
        )?);
    let logical_task = pre
        .or(post)
        .map(|record| {
            let Some(PersistedCycleAction::DelegatedDispatch(action)) = record.action() else {
                unreachable!("dispatch lookup returned a non-dispatch record")
            };
            observed_for_record(
                record,
                format!("논리 작업 {}", action.boundary().correlation().logical_task_name()),
            )
        })
        .transpose()?
        .unwrap_or(not_observed_evidence("위임 논리 작업 식별자가 관측되지 않았습니다")?);
    let runtime_identity = project_runtime_identity(records)?;
    let agent_return = project_agent_return(records, attempt_lineage)?;
    let (judgment, rationale, next_decision) = if let Some(record) = judgment_record {
        let Some(PersistedCycleAction::Judgment(action)) = record.action() else {
            unreachable!("judgment lookup returned a different action")
        };
        (
            observed_for_record(record, format!("{:?}", action.kind()))?,
            observed_for_record(record, action.rationale().to_owned())?,
            observed_for_record(record, next_decision_detail(action.next()))?,
        )
    } else {
        (
            not_observed_evidence("오케스트라 판정이 관측되지 않았습니다")?,
            not_observed_evidence("오케스트라 판단 근거가 관측되지 않았습니다")?,
            not_observed_evidence("오케스트라의 다음 결정이 관측되지 않았습니다")?,
        )
    };

    Ok(OrchestrationExchange::new(
        injection,
        pre_hook,
        post_hook,
        logical_task,
        runtime_identity,
        agent_return,
        judgment,
        rationale,
        next_decision,
    ))
}

fn project_agent_return(
    records: &[&StoredCanonicalSource],
    attempt_lineage: &[&StoredCanonicalSource],
) -> CycleCatalogReadResult<ReportEvidence> {
    let Some(return_record) =
        delegated_followup::select_result(records).map_err(|error| integrity(error.to_string()))?
    else {
        return not_observed_evidence("위임된 하위 에이전트의 반환이 관측되지 않았습니다");
    };
    let injection =
        ody_application::services::delegated_lifecycle_service::initial_review::select_injection(
            attempt_lineage,
        )
        .map_err(|error| integrity(error.to_string()))?
        .and_then(|record| CompleteDelegatedInjection::decode(record.source().payload()).ok());
    if let Some(injection) = injection.as_ref() {
        if let Some(detail) = strict_typed_agent_return_detail(injection) {
            if !hierarchy::reviewed_untyped_return(injection, attempt_lineage)? {
                return observed_for_record(return_record, detail);
            }
        }
    }
    let detail = human_agent_return_detail(injection.as_ref(), return_record.source().payload());
    let Some(detail) = detail else {
        return not_observed_evidence(HUMAN_AGENT_RETURN_UNAVAILABLE_DETAIL);
    };
    observed_for_record(return_record, detail)
}

fn strict_typed_agent_return_detail(
    injection: &CompleteDelegatedInjection,
) -> Option<&'static str> {
    match injection.attempt().stage() {
        CanonicalStage::Implementation if injection.declares_stage_code_change_set_contract() => {
            Some(STRICT_STAGE5_AGENT_RETURN_DETAIL)
        }
        CanonicalStage::Review if injection.declares_stage_review_finding_set_contract() => {
            Some(STRICT_STAGE6_AGENT_RETURN_DETAIL)
        }
        CanonicalStage::Correction if injection.declares_stage_code_change_set_contract() => {
            Some(STRICT_STAGE7_AGENT_RETURN_DETAIL)
        }
        _ => None,
    }
}

fn human_agent_return_detail(
    injection: Option<&CompleteDelegatedInjection>,
    exact_payload: &[u8],
) -> Option<String> {
    let injection = injection?;
    if !injection.declares_delegated_return_correlation() {
        return None;
    }
    let correlation_line = injection.delegated_return_correlation_line();
    correlated_human_detail(&correlation_line, exact_payload)
}

fn correlated_human_detail(correlation_line: &str, exact_payload: &[u8]) -> Option<String> {
    let body = strip_exact_correlation_line(correlation_line, exact_payload)?;
    let text = std::str::from_utf8(body).ok()?;
    if text.contains('\0') {
        return None;
    }
    Some(text.to_owned())
}

fn strip_exact_correlation_line<'a>(
    correlation_line: &str,
    exact_payload: &'a [u8],
) -> Option<&'a [u8]> {
    let remaining = exact_payload.strip_prefix(correlation_line.as_bytes())?;
    remaining.strip_prefix(b"\n").or_else(|| remaining.is_empty().then_some(remaining))
}

fn project_runtime_identity(
    records: &[&StoredCanonicalSource],
) -> CycleCatalogReadResult<ReportEvidence> {
    if let Some(record) = records.iter().copied().find(|record| {
        matches!(record.action(), Some(PersistedCycleAction::DelegatedRuntimeStart(_)))
    }) {
        let Some(PersistedCycleAction::DelegatedRuntimeStart(action)) = record.action() else {
            unreachable!("runtime-start lookup returned a different action")
        };
        let boundary = action.boundary();
        observed_for_record(
            record,
            format!(
                "런타임 에이전트 {} type={} child_turn={}",
                boundary.runtime_agent_id(),
                boundary.runtime_agent_type(),
                boundary.child_runtime_turn_id()
            ),
        )
    } else if let Some(record) = records
        .iter()
        .copied()
        .find(|record| matches!(record.action(), Some(PersistedCycleAction::DelegatedEarlyStop(_))))
    {
        let Some(PersistedCycleAction::DelegatedEarlyStop(action)) = record.action() else {
            unreachable!("early-stop lookup returned a different action")
        };
        let boundary = action.boundary();
        observed_for_record(
            record,
            format!(
                "조기 Stop 발생, 런타임 에이전트 {} type={} child_turn={}",
                boundary.runtime_agent_id(),
                boundary.runtime_agent_type(),
                boundary.child_runtime_turn_id()
            ),
        )
    } else {
        project_unbound_runtime_identity(records)
    }
}

fn project_unbound_runtime_identity(
    records: &[&StoredCanonicalSource],
) -> CycleCatalogReadResult<ReportEvidence> {
    let binding = find_kind(records, CanonicalSourceKind::RuntimeIdentityBinding);
    if let Some(record) = binding {
        return match record.source().runtime().runtime_agent_id() {
            ProvenanceRef::Known(value) => {
                observed_for_record(record, format!("런타임 에이전트 {value}"))
            }
            ProvenanceRef::Unavailable => ReportEvidence::not_provider_attested(
                "제공자가 안정적인 위임 런타임 에이전트 식별자를 보증하지 않았습니다",
            )
            .map_err(report_model_error),
            ProvenanceRef::NotApplicable => ReportEvidence::not_applicable(
                "런타임 에이전트 식별자는 이 경계에 적용되지 않습니다",
            )
            .map_err(report_model_error),
        };
    }
    ReportEvidence::not_observed("위임 런타임 시작이 관측되지 않았습니다")
        .map_err(report_model_error)
}

fn project_attempt_disclosures(
    records: &[&StoredCanonicalSource],
) -> CycleCatalogReadResult<Vec<EvidenceDisclosure>> {
    let mut disclosures = Vec::new();
    for record in records {
        let detail = match record.action() {
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::RuntimeRecovery =>
            {
                use ody_domain::canonical_recovery::runtime::{
                    RuntimeRecoveryEvent, RuntimeRecoveryEvidence,
                };
                let recovery = RuntimeRecoveryEvidence::decode(action.projection_payload())
                    .map_err(|error| {
                        integrity(format!("런타임 복구 공개 정보가 올바르지 않습니다: {error}"))
                    })?;
                Some(match recovery.event {
                    RuntimeRecoveryEvent::InterruptedTurn(observation) => format!(
                        "작업자 턴이 중단됨: 지시 {}, 연결 {}, 턴 {}; 도구 영향 미확정; 완료 또는 재시도 권한 없음",
                        observation.injection_id, observation.binding_id, observation.child_turn_id
                    ),
                    RuntimeRecoveryEvent::NonExecutionProof(proof) => format!(
                        "원래 생성이 실행 전에 거부됨: 지시 {}, 부모 {}, 턴 {}, 호출 {}, 거부 시각 {}",
                        proof.injection_id,
                        proof.parent_session_id,
                        proof.parent_turn_id,
                        proof.call_id,
                        proof.rejected_at
                    ),
                    RuntimeRecoveryEvent::ReturnProof(proof) => format!(
                        "원래 완료 반환이 복구됨: 지시 {}, 하위 에이전트 {}, 턴 {}, 최종 응답 시각 {}, 완료 시각 {}; 제공자 유형 {}",
                        proof.injection_id,
                        proof.child_agent_id,
                        proof.child_turn_id,
                        proof.final_at,
                        proof.completed_at,
                        proof.agent_type.value().unwrap_or("확인 불가")
                    ),
                    RuntimeRecoveryEvent::RootReview(review) => format!(
                        "루트 런타임 복구 {:?}: {}; 출처: {}; 실행: {}; 영향: {}; 남은 작업: {}",
                        review.method,
                        review.rationale,
                        review.source_evidence,
                        review.execution_evidence,
                        review.effects,
                        review.remaining_work
                    ),
                    RuntimeRecoveryEvent::ExecutionEndProof(proof) => format!(
                        "복구 가능한 최종 응답 없이 원래 실행이 완료됨: 지시 {}, 하위 세션 {}, 턴 {}, 완료 시각 {}; {}",
                        proof.injection_id,
                        proof.child_session_id,
                        proof.child_turn_id,
                        proof.completed_at,
                        proof.source_issue
                    ),
                })
            }
            Some(PersistedCycleAction::Control(action))
                if action.kind() == PersistedControlKind::PostJudgmentRecovery =>
            {
                Some("판정 후 운영 복구가 기록되었습니다".to_owned())
            }
            Some(PersistedCycleAction::Judgment(action))
                if action.next() == NextDecision::RetryCurrent =>
            {
                Some(format!("{:?}이(가) RetryCurrent를 선택함: {}", action.kind(), action.rationale()))
            }
            _ => None,
        };
        if let Some(detail) = detail {
            disclosures.push(
                EvidenceDisclosure::new(
                    EvidenceDisclosureKind::OperationalRecovery,
                    detail,
                    vec![report_reference(record)?],
                )
                .map_err(report_model_error)?,
            );
        }
    }
    Ok(disclosures)
}

fn append_partial_report_disclosures(
    records: &[StoredCanonicalSource],
    disclosures: &mut Vec<EvidenceDisclosure>,
) -> CycleCatalogReadResult<()> {
    for record in records.iter().filter(|r| ody_application::services::partial_report::is_record(r)) {
        let data = ody_application::services::partial_report::decode(record.source()).map_err(integrity)?;
        for omitted in data.request.omitted_roles {
            let mut refs = vec![report_reference(record)?];
            for id in omitted.evidence {
                let evidence = records.iter().find(|r| r.source().record_id() == id)
                    .ok_or_else(|| integrity("부분 보고의 생략 근거가 없습니다"))?;
                refs.push(report_reference(evidence)?);
            }
            disclosures.push(EvidenceDisclosure::new(EvidenceDisclosureKind::Other,
                format!("Stage {} 미완료: {}", omitted.stage, omitted.reason), refs)
                .map_err(report_model_error)?);
        }
    }
    Ok(())
}

fn append_close_disclosures(
    records: &[StoredCanonicalSource],
    disclosures: &mut Vec<EvidenceDisclosure>,
) -> CycleCatalogReadResult<()> {
    for record in records {
        if record.source().kind() == CanonicalSourceKind::ReportClose
            && let Ok(report) = ReportCloseEvidence::decode(record.source().payload())
        {
            for missing in report.missing_evidence() {
                disclosures.push(
                    EvidenceDisclosure::new(
                        EvidenceDisclosureKind::MissingEvidence,
                        missing.clone(),
                        vec![report_reference(record)?],
                    )
                    .map_err(report_model_error)?,
                );
            }
        }
        if (record.source().kind() == CanonicalSourceKind::FinalClose || ody_application::services::stage3_early_termination::is_record(record))
            && let Ok(report) = FinalReportEvidence::decode(record.source().payload())
        {
            for missing in report.missing_evidence() {
                disclosures.push(
                    EvidenceDisclosure::new(
                        EvidenceDisclosureKind::MissingEvidence,
                        missing.clone(),
                        vec![report_reference(record)?],
                    )
                    .map_err(report_model_error)?,
                );
            }
            for risk in report.residual_risks() {
                disclosures.push(
                    EvidenceDisclosure::new(
                        EvidenceDisclosureKind::Other,
                        risk.clone(),
                        vec![report_reference(record)?],
                    )
                    .map_err(report_model_error)?,
                );
            }
        }
    }
    Ok(())
}

fn project_stage9_artifact_manifest_hash(
    records: &[StoredCanonicalSource],
) -> CycleCatalogReadResult<Option<Sha256Digest>> {
    let final_hash = records
        .iter()
        .rev()
        .find(|record| record.source().kind() == CanonicalSourceKind::FinalClose || ody_application::services::stage3_early_termination::is_record(record))
        .and_then(|record| FinalReportEvidence::decode(record.source().payload()).ok())
        .map(|report| report.artifact_manifest_hash());
    let report_hash = latest_report_close(records)
        .and_then(|record| ReportCloseEvidence::decode(record.source().payload()).ok())
        .map(|report| report.artifact_manifest_hash());
    if let (Some(final_hash), Some(report_hash)) = (final_hash, report_hash)
        && final_hash != report_hash
    {
        return Err(integrity(
            "Stage 10 산출물 매니페스트 해시가 최신 Stage 9 마감 근거와 일치하지 않습니다",
        ));
    }
    Ok(final_hash.or(report_hash))
}

fn latest_report_close(records: &[StoredCanonicalSource]) -> Option<&StoredCanonicalSource> {
    records.iter().rev().find(|record| record.source().kind() == CanonicalSourceKind::ReportClose)
}

fn classify_status(
    state: CycleState,
    disclosures: &[EvidenceDisclosure],
    final_outcome: Option<FinalReportOutcome>,
) -> CycleReportStatus {
    let audit_affecting_disclosure = disclosures.iter().any(|disclosure| {
        matches!(
            disclosure.kind(),
            EvidenceDisclosureKind::MissingEvidence
                | EvidenceDisclosureKind::TraceGap
                | EvidenceDisclosureKind::OperationalRecovery
        )
    });
    match (state.view(), final_outcome) {
        (CycleStateView::EarlyTerminated(_), _) => CycleReportStatus::EarlyTermination,
        (CycleStateView::FinalClose, Some(FinalReportOutcome::Failed)) => CycleReportStatus::Failed,
        (CycleStateView::FinalClose, Some(FinalReportOutcome::Blocked)) => {
            CycleReportStatus::Blocked
        }
        (CycleStateView::FinalClose, Some(FinalReportOutcome::Incomplete)) => {
            CycleReportStatus::Incomplete
        }
        (CycleStateView::FinalClose, Some(FinalReportOutcome::Complete))
            if audit_affecting_disclosure =>
        {
            CycleReportStatus::CompleteWithDisclosures
        }
        (CycleStateView::FinalClose, Some(FinalReportOutcome::Complete)) => {
            CycleReportStatus::Complete
        }
        (CycleStateView::InterruptedHandoffComplete, _) => CycleReportStatus::Interrupted,
        (CycleStateView::Blocked(_), _) => CycleReportStatus::Blocked,
        _ => CycleReportStatus::Incomplete,
    }
}

fn advanced_record_evidence(
    record: &StoredCanonicalSource,
    filter: EvidencePayloadFilter,
    records: &[StoredCanonicalSource],
) -> CycleCatalogReadResult<ReportEvidence> {
    if ody_application::services::code_change_evidence::is_record(record) {
        return observed_for_record(record, "프로그램이 보존한 코드 스냅샷과 계산한 차이입니다. 선택 검토에는 정확한 근거 참조를 사용하세요.".to_owned());
    }
    if let Some(evidence) = recovery_record_evidence(record, records)? {
        return Ok(evidence);
    }
    let related = if record.source().related_source_record_ids().is_empty() {
        "없음".to_owned()
    } else {
        record.source().related_source_record_ids().join(", ")
    };
    let payload = if delegated_followup::is_return(record) {
        "strict 상관 검증을 통과한 child 반환만 전용 원문 영역에 표시됩니다".to_owned()
    } else {
        let payload = filter(record.source().payload())
            .map_err(|error| integrity(format!("근거 서식 처리 실패: {error}")))?;
        payload_detail(&payload, record.source().payload_hash())
    };
    let followup = delegated_followup::decode(record)
        .map_err(|error| integrity(error.to_string()))?
        .map(|data| {
            use ody_domain::canonical_delegation::followup::DelegatedFollowupEvent as Event;
            let event = match data.event {
                Event::Review { .. } => "review",
                Event::Pre { .. } => "dispatch",
                Event::Post { failed: true, .. } => "transmission_failed",
                Event::Post { failed: false, .. } => "receipt",
                Event::Returned { .. } => "final_return",
            };
            format!(
                " followup={event} assignment={} predecessor={}",
                data.injection_id, data.predecessor_record_id
            )
        })
        .unwrap_or_default();
    observed_for_record(
        record,
        format!(
            "kind={} captured_at={} action={} related=[{}] payload={}{}",
            source_kind_name(record.source().kind()),
            record.source().captured_at(),
            action_detail(record.action()),
            related,
            payload,
            followup,
        ),
    )
}

fn recovery_record_evidence(
    record: &StoredCanonicalSource,
    records: &[StoredCanonicalSource],
) -> CycleCatalogReadResult<Option<ReportEvidence>> {
    use ody_domain::canonical_recovery::runtime::RuntimeRecoveryEvent;
    let Some(data) = ody_application::services::runtime_recovery_service::decode(record)
        .map_err(|e| integrity(e.to_string()))?
    else {
        return Ok(None);
    };
    let detail = match data.event {
        RuntimeRecoveryEvent::ReturnProof(_) => {
            let Some(completed) =
                delegated_followup::completed_return(records, record.source().record_id())
                    .map_err(|e| integrity(e.to_string()))?
            else {
                return Ok(None);
            };
            if completed.disposition
                != delegated_followup::CompletedFollowupDisposition::WouldReplaceActualFailure
            {
                return Ok(None);
            }
            let response = String::from_utf8(completed.final_payload)
                .map_err(|_| integrity("완료된 후속 응답이 UTF-8이 아닙니다"))?;
            format!(
                "받았으나 채택되지 않은 완료 응답. 채택 규칙 판정: 같은 시도의 실제 FAIL을 후속 PASS로 대체할 수 없음. 기존 FAIL 결과를 유지함.\n응답 원문:\n{response}"
            )
        }
        RuntimeRecoveryEvent::RootReview(_) => format!(
            "오케스트라의 복구 판단과 제출 근거 원문:\n{}",
            visible_exact_text(record.source().payload())
        ),
        _ => return Ok(None),
    };
    observed_for_record(record, detail).map(Some)
}

fn observed_payload(
    record: &StoredCanonicalSource,
    label: &str,
) -> CycleCatalogReadResult<ReportEvidence> {
    observed_for_record(record, format!("{label}: {}", human_payload_detail(record)))
}

fn human_payload_detail(record: &StoredCanonicalSource) -> String {
    match record.source().kind() {
        CanonicalSourceKind::UserBoundary | CanonicalSourceKind::UserApproval => {
            prompt_from_provider_json(record.source().payload())
                .unwrap_or_else(|| visible_exact_text(record.source().payload()))
        }
        CanonicalSourceKind::InjectionBundle => {
            CompleteDelegatedInjection::decode(record.source().payload()).ok().map_or_else(
                || payload_detail(record.source().payload(), record.source().payload_hash()),
                |injection| visible_exact_text(injection.exact_prompt()),
            )
        }
        CanonicalSourceKind::OrchestraPlan => DelegatedPlanAuthority::decode(
            record.source().payload(),
        )
        .map_or_else(
            |_| format!("계획 형식을 해독할 수 없음 ({} bytes)", record.source().payload().len()),
            |plan| plan.orchestra_plan().to_owned(),
        ),
        CanonicalSourceKind::FinalClose => {
            if is_failure_termination(record) {
                ody_domain::canonical_close::FailureTerminationEvidence::decode(
                    record.source().payload(),
                )
                .ok()
                .map_or_else(
                    || payload_detail(record.source().payload(), record.source().payload_hash()),
                    |failed| {
                        format!(
                            "outcome=Failed; reason={}; user_summary={}",
                            failed.reason(),
                            failed.user_summary_input()
                        )
                    },
                )
            } else if is_user_termination(record) {
                UserTerminationEvidenceV1::decode(record.source().payload()).ok().map_or_else(
                    || payload_detail(record.source().payload(), record.source().payload_hash()),
                    |terminated| {
                        format!(
                            "outcome=UserTerminated; interrupted_stage={}; rationale={}; \
                             user_summary={}",
                            terminated.interrupted_stage().number(),
                            terminated.rationale(),
                            terminated.user_summary_input()
                        )
                    },
                )
            } else {
                FinalReportEvidence::decode(record.source().payload()).ok().map_or_else(
                    || payload_detail(record.source().payload(), record.source().payload_hash()),
                    |report| {
                        format!(
                            "outcome={:?}; rationale={}; user_summary={}; report_location={}; \
                             missing_evidence=[{}]; residual_risks=[{}]",
                            report.outcome(),
                            report.rationale(),
                            report.user_summary_input(),
                            report.report_location(),
                            report.missing_evidence().join(", "),
                            report.residual_risks().join(", ")
                        )
                    },
                )
            }
        }
        CanonicalSourceKind::AgentReturn
        | CanonicalSourceKind::OrchestraJudgment
        | CanonicalSourceKind::RuntimeBoundary
        | CanonicalSourceKind::RuntimeIdentityBinding
        | CanonicalSourceKind::ReportClose
        | CanonicalSourceKind::ReportPresentation => {
            payload_detail(record.source().payload(), record.source().payload_hash())
        }
    }
}

fn prompt_from_provider_json(payload: &[u8]) -> Option<String> {
    let value = serde_json::from_slice::<serde_json::Value>(payload).ok()?;
    let prompt = value.as_object()?.get("prompt")?.as_str()?;
    Some(visible_exact_text(prompt.as_bytes()))
}

fn visible_exact_text(payload: &[u8]) -> String {
    let Ok(text) = std::str::from_utf8(payload) else {
        return format!("해석할 수 없는 바이너리 페이로드 ({}바이트)", payload.len());
    };
    text.replace('\0', "\\0")
}

fn observed_for_record(
    record: &StoredCanonicalSource,
    detail: impl Into<String>,
) -> CycleCatalogReadResult<ReportEvidence> {
    ReportEvidence::observed(detail, report_reference(record)?).map_err(report_model_error)
}

pub(super) fn report_reference(
    record: &StoredCanonicalSource,
) -> CycleCatalogReadResult<ReportEvidenceReference> {
    ReportEvidenceReference::new(
        record.order(),
        record.source().record_id(),
        record.source().source_ref(),
        record.source().payload_hash(),
    )
    .map_err(report_model_error)
}

pub(super) fn project_orchestra_decisions(
    records: &[&StoredCanonicalSource],
) -> CycleCatalogReadResult<(Vec<OrchestraDecisionV1>, Option<OrchestraDecisionV1>)> {
    let mut decisions = Vec::new();
    let mut selected = None;
    for record in records.iter().copied() {
        let Some(PersistedCycleAction::Judgment(action)) = record.action() else {
            continue;
        };
        let decision = OrchestraDecisionV1::new(
            action.kind(),
            action.rationale(),
            action.next(),
            report_reference(record)?,
        )
        .map_err(report_model_error)?;
        if matches!(
            action.next(),
            NextDecision::Enter(_) | NextDecision::ContinueReportClose | NextDecision::Wait { .. }
        ) {
            selected = Some(decision.clone());
        }
        decisions.push(decision);
    }
    Ok((decisions, selected))
}

fn find_kind<'a>(
    records: &'a [&StoredCanonicalSource],
    kind: CanonicalSourceKind,
) -> Option<&'a StoredCanonicalSource> {
    records.iter().copied().find(|record| record.source().kind() == kind)
}

fn find_dispatch<'a>(
    records: &'a [&'a StoredCanonicalSource],
    phase: DelegatedDispatchPhase,
) -> Option<&'a StoredCanonicalSource> {
    records.iter().copied().find(|record| {
        matches!(
            record.action(),
            Some(PersistedCycleAction::DelegatedDispatch(action))
                if action.boundary().phase() == phase
        )
    })
}

fn dispatch_detail(record: &StoredCanonicalSource) -> String {
    let Some(PersistedCycleAction::DelegatedDispatch(action)) = record.action() else {
        return "정형 정보가 없는 위임 전달 경계".to_owned();
    };
    let boundary = action.boundary();
    let correlation = boundary.correlation();
    format!(
        "{:?} dispatch={} tool={} tool_use_id={} logical_task={} opaque_input_sha256={}",
        boundary.phase(),
        correlation.dispatch_id(),
        correlation.tool_name(),
        correlation.tool_use_id(),
        correlation.logical_task_name(),
        correlation.opaque_tool_input_hash()
    )
}

fn action_detail(action: Option<&PersistedCycleAction>) -> String {
    match action {
        None => "근거 전용".to_owned(),
        Some(PersistedCycleAction::Judgment(action)) => format!(
            "판정 {:?}; rationale={}; next={}",
            action.kind(),
            action.rationale(),
            next_decision_detail(action.next())
        ),
        Some(PersistedCycleAction::WaitResume(action)) => {
            format!("wait-resume {:?}", action.reason())
        }
        Some(PersistedCycleAction::Control(action)) => {
            format!("제어 {:?}", action.kind())
        }
        Some(action @ PersistedCycleAction::DelegatedDispatch(_)) => {
            dispatch_detail_from_action(action)
        }
        Some(PersistedCycleAction::DelegatedRuntimeStart(action)) => format!(
            "runtime-start agent={} child_turn={}",
            action.boundary().runtime_agent_id(),
            action.boundary().child_runtime_turn_id()
        ),
        Some(PersistedCycleAction::DelegatedEarlyStop(action)) => format!(
            "early-stop agent={} child_turn={}",
            action.boundary().runtime_agent_id(),
            action.boundary().child_runtime_turn_id()
        ),
    }
}

fn dispatch_detail_from_action(action: &PersistedCycleAction) -> String {
    let PersistedCycleAction::DelegatedDispatch(action) = action else {
        return "정형 정보가 없는 위임 전달 경계".to_owned();
    };
    let boundary = action.boundary();
    format!(
        "{:?} dispatch={} tool_use_id={} logical_task={}",
        boundary.phase(),
        boundary.correlation().dispatch_id(),
        boundary.correlation().tool_use_id(),
        boundary.correlation().logical_task_name()
    )
}

fn next_decision_detail(next: NextDecision) -> String {
    format!("{next:?}")
}

fn payload_detail(payload: &[u8], payload_hash: Sha256Digest) -> String {
    let Ok(text) = std::str::from_utf8(payload) else {
        return format!("해석할 수 없는 바이너리 페이로드 ({}바이트, sha256={payload_hash})", payload.len());
    };
    let escaped_nul = text.replace('\0', "\\0");
    let mut characters = escaped_nul.chars();
    let preview = characters.by_ref().take(MAX_VISIBLE_PAYLOAD_CHARS).collect::<String>();
    if characters.next().is_none() {
        format!("UTF-8 페이로드 ({}바이트): {preview}", payload.len())
    } else {
        format!(
            "UTF-8 페이로드 ({}바이트, 미리 보기 {}자, sha256={payload_hash}): {preview}",
            payload.len(),
            MAX_VISIBLE_PAYLOAD_CHARS
        )
    }
}

fn source_kind_name(kind: CanonicalSourceKind) -> &'static str {
    match kind {
        CanonicalSourceKind::UserBoundary => "user-boundary",
        CanonicalSourceKind::OrchestraPlan => "orchestra-plan",
        CanonicalSourceKind::UserApproval => "user-approval",
        CanonicalSourceKind::InjectionBundle => "injection-bundle",
        CanonicalSourceKind::RuntimeIdentityBinding => "runtime-identity-binding",
        CanonicalSourceKind::AgentReturn => "agent-return",
        CanonicalSourceKind::OrchestraJudgment => "orchestra-judgment",
        CanonicalSourceKind::RuntimeBoundary => "runtime-boundary",
        CanonicalSourceKind::ReportClose => "report-close",
        CanonicalSourceKind::FinalClose => "final-close",
        CanonicalSourceKind::ReportPresentation => "report-presentation",
    }
}

fn is_delegated_stage(stage: CanonicalStage) -> bool {
    matches!(
        stage,
        CanonicalStage::ImplementationPlanning
            | CanonicalStage::Implementation
            | CanonicalStage::Review
            | CanonicalStage::Correction
            | CanonicalStage::Verification
            | CanonicalStage::ReportClose
    )
}

fn require_plain_directory(
    path: &Path,
    label: &str,
    missing_kind: CycleCatalogReadErrorKind,
) -> CycleCatalogReadResult<PathBuf> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        CycleCatalogReadError::new(
            missing_kind,
            format!("{label} 사용 불가 (경로 {}): {error}", path.display()),
        )
    })?;
    if !metadata.file_type().is_dir() {
        return Err(rejected(format!("{label}이(가) 심볼릭 링크가 아닌 일반 디렉터리가 아닙니다: {}", path.display())));
    }
    fs::canonicalize(path).map_err(|error| {
        unavailable(format!("{label}의 경로 {}을(를) 정규화할 수 없습니다: {error}", path.display()))
    })
}

fn require_plain_file(path: &Path, label: &str) -> CycleCatalogReadResult<PathBuf> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        unavailable(format!("{label} 사용 불가 (경로 {}): {error}", path.display()))
    })?;
    if !metadata.file_type().is_file() {
        return Err(rejected(format!("{label}이(가) 심볼릭 링크가 아닌 일반 파일이 아닙니다: {}", path.display())));
    }
    fs::canonicalize(path).map_err(|error| {
        unavailable(format!("{label}의 경로 {}을(를) 정규화할 수 없습니다: {error}", path.display()))
    })
}

fn require_direct_child(parent: &Path, child: &Path, label: &str) -> CycleCatalogReadResult<()> {
    if child.parent() != Some(parent) || !child.starts_with(parent) {
        return Err(rejected(format!(
            "{label}이(가) 예상 상위 경로 {}을(를) 벗어납니다; 관측된 경로 {}",
            parent.display(),
            child.display()
        )));
    }
    Ok(())
}

fn validate_directory_identity(identity: &str) -> CycleCatalogReadResult<()> {
    if identity.trim().is_empty() || identity.contains('\0') || identity == "." || identity == ".."
    {
        return Err(rejected("정식 작업싸이클 디렉터리 식별자가 올바르지 않습니다"));
    }
    Ok(())
}

#[allow(clippy::needless_pass_by_value)]
fn store_error(context: String, error: CanonicalStoreError) -> CycleCatalogReadError {
    let kind = match error.kind() {
        CanonicalStoreErrorKind::Storage => CycleCatalogReadErrorKind::Unavailable,
        CanonicalStoreErrorKind::ConflictingReplay
        | CanonicalStoreErrorKind::StaleHead
        | CanonicalStoreErrorKind::MissingRelatedSource
        | CanonicalStoreErrorKind::ControlGateClosed
        | CanonicalStoreErrorKind::Integrity => CycleCatalogReadErrorKind::Integrity,
    };
    CycleCatalogReadError::new(kind, format!("{context}: {error}"))
}

#[allow(clippy::needless_pass_by_value)]
fn report_model_error(error: ProjectReportValidationError) -> CycleCatalogReadError {
    integrity(format!("정본 보고 투영이 올바르지 않습니다: {error}"))
}

fn not_observed_evidence(detail: impl Into<String>) -> CycleCatalogReadResult<ReportEvidence> {
    ReportEvidence::not_observed(detail).map_err(report_model_error)
}

fn not_applicable_evidence(detail: impl Into<String>) -> CycleCatalogReadResult<ReportEvidence> {
    ReportEvidence::not_applicable(detail).map_err(report_model_error)
}

fn unavailable(detail: impl Into<String>) -> CycleCatalogReadError {
    CycleCatalogReadError::new(CycleCatalogReadErrorKind::Unavailable, detail)
}

fn integrity(detail: impl Into<String>) -> CycleCatalogReadError {
    CycleCatalogReadError::new(CycleCatalogReadErrorKind::Integrity, detail)
}

fn rejected(detail: impl Into<String>) -> CycleCatalogReadError {
    CycleCatalogReadError::new(CycleCatalogReadErrorKind::Rejected, detail)
}
