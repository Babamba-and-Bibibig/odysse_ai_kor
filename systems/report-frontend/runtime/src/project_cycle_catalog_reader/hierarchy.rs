//! Read-only assembly of the Stage 9 project/session/segment hierarchy.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

use ody_application::ports::cycle_catalog_reader::{CycleCatalogReadResult, Stage9ReportReader};
use ody_application::ports::project_history_store::ProjectHistoryReader;
use ody_application::services::canonical_evidence_service::CanonicalPrefixReadService;
use ody_domain::canonical_cycle::{CanonicalStage, JudgmentKind, NextDecision};
use ody_domain::canonical_delegation::Stage9ReporterContractVersion;
use ody_domain::canonical_evidence::{CanonicalSourceKind, PersistedCycleAction, Sha256Digest};
use ody_domain::operational_token_usage::OperationalTokenExecutionIntervals;
use ody_domain::project_history::{
    CANONICAL_EVIDENCE_APPLICATION_ID_V1, CANONICAL_EVIDENCE_USER_VERSION_V1, CanonicalAnchorV1,
    CanonicalDatabaseIdentityV1, LifecyclePhaseV1, ProjectHistoryLifecycleV1,
};
use ody_domain::project_report::{
    AdoptedCycleHead, AdoptionSnapshot, EvidenceAvailability, OrchestrationExchange,
    ProjectDevelopmentReport, ProjectHistoryReportCutoff, ReportEvidence,
    Stage9DeveloperPresentationReturn, Stage9DeveloperPresentationSequenceV1,
    Stage9PresentationBindingV3, Stage9ReportBoundary,
};

use super::{
    CycleProjectionDraft, ProjectCycleCatalogReader, integrity, require_direct_child,
    require_plain_directory, require_plain_file,
};

pub(super) mod assembly;
mod projection;
mod token_interval_codec;

const STAGE9_REPORTER_INPUT_FORMAT_V1: &str = "xavi.stage9-reporter-evidence.v1";
const STAGE9_REPORTER_INPUT_FORMAT_V2: &str = "xavi.stage9-reporter-evidence.v2";
const STAGE9_REPORTER_INPUT_FORMAT_V3: &str = "xavi.stage9-reporter-evidence.v3";
const STAGE9_REPORTER_INPUT_FORMAT_V4: &str = "xavi.stage9-reporter-evidence.v4";
const STAGE9_REPORTER_HANDOFF_HEADER: &str = "XAVI_STAGE9_REPORTER_FILE_HANDOFF_V1";
const STAGE9_REPORTER_JSON_BEGIN: &str = "<!-- XAVI_STAGE9_REPORTER_JSON_BEGIN -->";
const STAGE9_REPORTER_JSON_END: &str = "<!-- XAVI_STAGE9_REPORTER_JSON_END -->";

/// One immutable Stage 9 reporter input whose selected contract version remains attached to the
/// exact serialized handoff bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenStage9ReporterInput {
    reporter_contract_version: Stage9ReporterContractVersion,
    format_identifier: String,
    serialized_handoff: String,
    triggering_logical_cycle_id: Option<String>,
    pre_reporter_anchor: Option<CanonicalAnchorV1>,
    stage1_through_stage8_token_intervals: Option<OperationalTokenExecutionIntervals>,
}

impl FrozenStage9ReporterInput {
    /// Binds one serialized reporter handoff to its selected version and exact format.
    ///
    /// # Errors
    /// Returns an integrity error when the explicit format or encoded top-level format differs
    /// from the selected version.
    pub fn new(
        reporter_contract_version: Stage9ReporterContractVersion,
        format_identifier: impl Into<String>,
        serialized_handoff: impl Into<String>,
    ) -> CycleCatalogReadResult<Self> {
        let format_identifier = format_identifier.into();
        let serialized_handoff = serialized_handoff.into();
        let expected_format = reporter_input_format_identifier(reporter_contract_version);
        let encoded: serde_json::Value = serde_json::from_str(&serialized_handoff)
            .map_err(|error| integrity(format!("Stage 9 보고 담당 입력을 해독할 수 없습니다: {error}")))?;
        if format_identifier != expected_format
            || encoded.get("format_identifier").and_then(serde_json::Value::as_str)
                != Some(expected_format)
        {
            return Err(integrity("Stage 9 보고 담당 입력 버전과 형식 식별자가 다릅니다"));
        }
        let stage1_through_stage8_token_intervals = encoded
            .get("stage1_through_stage8_token_intervals")
            .map(token_interval_codec::decode)
            .transpose()?;
        let requires_inner_binding = reporter_contract_version.uses_authority_owner()
            || stage1_through_stage8_token_intervals.is_some();
        let (triggering_logical_cycle_id, pre_reporter_anchor) = if requires_inner_binding {
            let triggering_logical_cycle_id = encoded
                .get("triggering_logical_cycle_id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    integrity("Stage 9 보고 담당 입력에 해당 논리 싸이클이 없습니다")
                })?
                .to_owned();
            let pre_reporter_anchor = encoded
                .pointer("/pre_reporter_boundary/canonical")
                .ok_or_else(|| integrity("Stage 9 보고 담당 입력에 정식 경계가 없습니다"))
                .and_then(token_interval_codec::decode_anchor)?;
            (Some(triggering_logical_cycle_id), Some(pre_reporter_anchor))
        } else {
            (None, None)
        };
        if let Some(intervals) = &stage1_through_stage8_token_intervals {
            let (Some(triggering_cycle_id), Some(pre_reporter_anchor)) =
                (triggering_logical_cycle_id.as_deref(), pre_reporter_anchor.as_ref())
            else {
                return Err(integrity(
                    "토큰 정보를 담은 Stage 9 보고 담당 입력에 정식 연결이 없습니다",
                ));
            };
            validate_token_interval_binding(intervals, triggering_cycle_id, pre_reporter_anchor)?;
        }
        Ok(Self {
            reporter_contract_version,
            format_identifier,
            serialized_handoff,
            triggering_logical_cycle_id,
            pre_reporter_anchor,
            stage1_through_stage8_token_intervals,
        })
    }

    /// Returns the contract version selected before the reporter input was frozen.
    #[must_use]
    pub const fn reporter_contract_version(&self) -> Stage9ReporterContractVersion {
        self.reporter_contract_version
    }

    /// Returns the exact reporter-input format identifier bound to the selected version.
    #[must_use]
    pub fn format_identifier(&self) -> &str {
        &self.format_identifier
    }

    /// Returns the exact serialized reporter handoff JSON.
    #[must_use]
    pub fn serialized_handoff(&self) -> &str {
        &self.serialized_handoff
    }

    pub(in crate::project_cycle_catalog_reader) fn bind_presentations(
        &self,
        output: Stage9DeveloperPresentationReturn,
    ) -> CycleCatalogReadResult<Stage9DeveloperPresentationSequenceV1> {
        let compact = match (self.reporter_contract_version, output) {
            (
                Stage9ReporterContractVersion::V1 | Stage9ReporterContractVersion::V2,
                Stage9DeveloperPresentationReturn::Full(sequence),
            ) => return Ok(sequence),
            (
                Stage9ReporterContractVersion::V3 | Stage9ReporterContractVersion::V4,
                Stage9DeveloperPresentationReturn::Compact(sequence),
            ) => sequence,
            _ => return Err(integrity("보고 담당 반환이 확정된 입력 버전과 다릅니다")),
        };
        let packet: serde_json::Value = serde_json::from_str(self.serialized_handoff())
            .map_err(|error| integrity(format!("간결한 보고 담당 입력을 해독할 수 없습니다: {error}")))?;
        let attempts = packet["attempts"]
            .as_array()
            .ok_or_else(|| integrity("간결한 보고 담당 입력에 순서가 있는 항목이 없습니다"))?;
        let mut bindings = Vec::with_capacity(attempts.len());
        for (index, attempt) in attempts.iter().enumerate() {
            if attempt["entry"].as_u64() != Some((index + 1) as u64) {
                return Err(integrity("간결한 보고 담당 항목 번호가 확정된 순서와 다릅니다"));
            }
            let text = |key: &str| {
                attempt[key]
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| integrity(format!("간결한 보고 담당 항목에 {key}가 없습니다")))
            };
            if attempt["logical_cycle_id"].as_str() != self.triggering_logical_cycle_id() {
                return Err(integrity("간결한 보고 담당 항목이 다른 싸이클에 속합니다"));
            }
            let stage = attempt["stage"]
                .as_u64()
                .and_then(|value| u8::try_from(value).ok())
                .and_then(|value| {
                    ody_domain::project_history::ReportableStageV1::try_from_code(value).ok()
                })
                .ok_or_else(|| integrity("간결한 보고 담당 항목의 단계가 올바르지 않습니다"))?;
            let attempt_sequence =
                attempt["attempt_sequence"]
                    .as_u64()
                    .and_then(NonZeroU64::new)
                    .ok_or_else(|| integrity("간결한 보고 담당 항목의 시도가 올바르지 않습니다"))?;
            let source_record_ids = attempt["source_record_ids"]
                .as_array()
                .ok_or_else(|| integrity("간결한 보고 담당 항목에 원문 식별 정보가 없습니다"))?
                .iter()
                .map(|id| {
                    id.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| integrity("간결한 보고 담당 원문 식별 정보가 올바르지 않습니다"))
                })
                .collect::<CycleCatalogReadResult<Vec<_>>>()?;
            bindings.push(Stage9PresentationBindingV3 {
                logical_cycle_id: text("logical_cycle_id")?,
                report_input_key: text("report_input_key")?,
                stage,
                attempt_sequence,
                source_record_ids,
            });
        }
        compact.bind(bindings).map_err(super::report_model_error)
    }

    fn triggering_logical_cycle_id(&self) -> Option<&str> {
        self.triggering_logical_cycle_id.as_deref()
    }

    fn pre_reporter_anchor(&self) -> Option<&CanonicalAnchorV1> {
        self.pre_reporter_anchor.as_ref()
    }

    /// Returns decoded immutable execution intervals when the stored handoff contains them.
    #[must_use]
    pub const fn stage1_through_stage8_token_intervals(
        &self,
    ) -> Option<&OperationalTokenExecutionIntervals> {
        self.stage1_through_stage8_token_intervals.as_ref()
    }

    fn into_stage1_through_stage8_token_intervals(
        self,
    ) -> Option<OperationalTokenExecutionIntervals> {
        self.stage1_through_stage8_token_intervals
    }
}

fn validate_token_interval_binding(
    intervals: &OperationalTokenExecutionIntervals,
    triggering_cycle_id: &str,
    pre_reporter_anchor: &CanonicalAnchorV1,
) -> CycleCatalogReadResult<()> {
    let final_interval = intervals
        .intervals()
        .last()
        .ok_or_else(|| integrity("Stage 9 토큰 구간이 비어 있습니다"))?;
    if intervals.logical_cycle_id() != triggering_cycle_id
        || final_interval.cutoff_judgment() != JudgmentKind::AcceptedForReport
        || final_interval.cutoff_anchor() != pre_reporter_anchor
    {
        return Err(integrity(
            "Stage 9 토큰 구간이 해당 싸이클 또는 최종 Stage 8 기준점과 다릅니다",
        ));
    }
    Ok(())
}

pub(super) const fn reporter_input_format_identifier(
    version: Stage9ReporterContractVersion,
) -> &'static str {
    match version {
        Stage9ReporterContractVersion::V1 => STAGE9_REPORTER_INPUT_FORMAT_V1,
        Stage9ReporterContractVersion::V2 => STAGE9_REPORTER_INPUT_FORMAT_V2,
        Stage9ReporterContractVersion::V3 => STAGE9_REPORTER_INPUT_FORMAT_V3,
        Stage9ReporterContractVersion::V4 => STAGE9_REPORTER_INPUT_FORMAT_V4,
    }
}

pub(super) const fn reporter_contract_version_wire_value(
    version: Stage9ReporterContractVersion,
) -> &'static str {
    match version {
        Stage9ReporterContractVersion::V1 => "v1",
        Stage9ReporterContractVersion::V2 => "v2",
        Stage9ReporterContractVersion::V3 => "v3",
        Stage9ReporterContractVersion::V4 => "v4",
    }
}

/// BootstrapRoot-backed reader for one ProjectRoot-owned Stage 9 hierarchy snapshot.
#[derive(Debug, Clone)]
pub struct ProjectDevelopmentReportReader {
    bootstrap_root: PathBuf,
    project_root: PathBuf,
    cycles: ProjectCycleCatalogReader,
}

impl ProjectDevelopmentReportReader {
    /// Opens Bootstrap-owned physical state for one already-resolved ProjectRoot identity.
    ///
    /// # Errors
    /// Returns an availability or boundary error when BootstrapRoot cannot be read safely.
    pub fn open(
        bootstrap_root: impl AsRef<Path>,
        project_root: impl AsRef<Path>,
    ) -> CycleCatalogReadResult<Self> {
        let bootstrap_root = require_plain_directory(
            bootstrap_root.as_ref(),
            "BootstrapRoot",
            ody_application::ports::cycle_catalog_reader::CycleCatalogReadErrorKind::Unavailable,
        )?;
        let project_root = project_root.as_ref().to_path_buf();
        let cycles = ProjectCycleCatalogReader::open(&bootstrap_root)?;
        Ok(Self { bootstrap_root, project_root, cycles })
    }

    /// Supplies provider formatting for newly produced report evidence.
    #[must_use]
    pub fn with_evidence_payload_filter(mut self, filter: super::EvidencePayloadFilter) -> Self {
        self.cycles = self.cycles.with_evidence_payload_filter(filter);
        self
    }

    /// Freezes the triggering canonical head and project-history beside the Stage 9 cutoff.
    ///
    /// This only returns an immutable input value; it does not write a publication or artifact.
    ///
    /// # Errors
    /// Returns an integrity error when project history cannot be read or the boundary is invalid.
    pub fn freeze_current_boundary(
        &self,
        triggering_cycle_id: impl Into<String>,
        canonical_cutoff: CanonicalAnchorV1,
    ) -> CycleCatalogReadResult<AdoptionSnapshot> {
        let triggering_cycle_id = triggering_cycle_id.into();
        let (_, lifecycle) = self.read_history(&triggering_cycle_id)?;
        let history_cutoff = history_cutoff(&lifecycle)?;
        require_triggering_cycle_membership(&lifecycle, &triggering_cycle_id)?;
        let boundary = Stage9ReportBoundary::new(
            triggering_cycle_id.as_str(),
            canonical_cutoff,
            history_cutoff,
        )
        .map_err(super::report_model_error)?;
        let draft = self.cycles.read_exact_draft(&triggering_cycle_id)?;
        adoption_snapshot(boundary, std::slice::from_ref(&draft))
    }

    /// Reads the exact Stage 1 through Stage 8 evidence used by the Stage 9 reporter delegation.
    ///
    /// The returned JSON is data-only input. It contains the Project History segment identity,
    /// canonical source references, raw evidence projection, child return, and orchestra judgment
    /// as separate fields. It does not render or publish a report.
    ///
    /// # Errors
    /// Returns an integrity error unless the supplied cutoff is the exact accepted Stage 8 judgment
    /// that entered Stage 9 and every visible segment can be projected from immutable evidence.
    pub fn freeze_stage9_reporter_input(
        &self,
        triggering_cycle_id: &str,
        canonical_cutoff: &CanonicalAnchorV1,
        reporter_contract_version: Stage9ReporterContractVersion,
    ) -> CycleCatalogReadResult<FrozenStage9ReporterInput> {
        let (_, lifecycle) = self.read_history(triggering_cycle_id)?;
        let project_history_cutoff = history_cutoff(&lifecycle)?;
        require_triggering_cycle_membership(&lifecycle, triggering_cycle_id)?;
        let draft = self.cycles.read_exact_draft(triggering_cycle_id)?;
        validate_stage9_reporter_boundary(&draft, canonical_cutoff)?;
        let drafts = BTreeMap::from([(draft.cycle_id.clone(), draft)]);
        let attempts = assembly::first_class_reporter_attempts(
            &drafts,
            &lifecycle,
            triggering_cycle_id,
            canonical_cutoff,
            reporter_contract_version,
        )?;
        if attempts.is_empty() {
            return Err(integrity(
                "Stage 9 보고 담당 입력에 Stage 1부터 Stage 8까지의 시도가 없습니다",
            ));
        }
        encode_stage9_reporter_input(
            triggering_cycle_id,
            canonical_cutoff,
            project_history_cutoff,
            reporter_contract_version,
            &attempts,
        )
    }

    fn read_history(
        &self,
        triggering_cycle_id: &str,
    ) -> CycleCatalogReadResult<(String, ProjectHistoryLifecycleV1)> {
        let ody_root = require_plain_directory(
            &self.bootstrap_root.join(".xavi"),
            "BootstrapRoot .xavi 디렉터리",
            ody_application::ports::cycle_catalog_reader::CycleCatalogReadErrorKind::Unavailable,
        )?;
        let history_path = require_plain_file(
            &ody_root.join("bootstrap_history.sqlite3"),
            "프로젝트 이력 데이터베이스",
        )?;
        require_direct_child(&ody_root, &history_path, "프로젝트 이력 데이터베이스")?;
        let reader = ody_evidence_db::ProjectHistoryStoreFactory::new()
            .open_read_only(&history_path)
            .map_err(|error| {
                integrity(format!("프로젝트 이력을 읽기 전용으로 열 수 없습니다: {error}"))
            })?;
        let project_ids = reader
            .read_project_ids()
            .map_err(|error| integrity(format!("프로젝트 식별 정보를 읽을 수 없습니다: {error}")))?;
        let [project_id] = project_ids.as_slice() else {
            return Err(integrity(format!(
                "프로젝트 이력에는 프로젝트가 정확히 하나여야 합니다; 관측 개수 {}",
                project_ids.len()
            )));
        };
        let lifecycle = reader
            .read_lifecycle(project_id)
            .map_err(|error| integrity(format!("프로젝트 이력을 재생할 수 없습니다: {error}")))?;
        self.cycles.require_project_root_authority(triggering_cycle_id, &self.project_root)?;
        Ok((project_id.clone(), lifecycle))
    }
}

fn validate_stored_reporter_handoff(
    bootstrap_root: &Path,
    triggering_cycle_id: &str,
    reporter_contract_version: Stage9ReporterContractVersion,
    stored_reporter_format_identifier: &str,
    stored_reporter_handoff: &str,
) -> CycleCatalogReadResult<FrozenStage9ReporterInput> {
    if stored_reporter_handoff.lines().next() != Some(STAGE9_REPORTER_HANDOFF_HEADER) {
        return Err(integrity("저장된 Stage 9 보고 담당 인계 헤더가 올바르지 않습니다"));
    }
    let file_path = required_handoff_field(stored_reporter_handoff, "REPORTER_INPUT_FILE_PATH")?;
    let expected_hash =
        required_handoff_field(stored_reporter_handoff, "REPORTER_INPUT_FILE_SHA256")?;
    let expected_length =
        required_handoff_field(stored_reporter_handoff, "REPORTER_INPUT_FILE_BYTE_LENGTH")?
            .parse::<u64>()
            .map_err(|_| integrity("저장된 Stage 9 보고 담당 인계 바이트 길이가 올바르지 않습니다"))?;
    if required_handoff_field(stored_reporter_handoff, "LOGICAL_CYCLE_ID")? != triggering_cycle_id {
        return Err(integrity("저장된 Stage 9 보고 담당 인계의 논리 싸이클이 다릅니다"));
    }
    let stored_version =
        optional_handoff_field(stored_reporter_handoff, "REPORTER_CONTRACT_VERSION")?;
    let stored_format =
        optional_handoff_field(stored_reporter_handoff, "REPORTER_INPUT_FORMAT_IDENTIFIER")?;

    let ody_root = require_plain_directory(
        &bootstrap_root.join(".xavi"),
        "BootstrapRoot .xavi 디렉터리",
        ody_application::ports::cycle_catalog_reader::CycleCatalogReadErrorKind::Unavailable,
    )?;
    let cycles_root = require_plain_directory(
        &ody_root.join("cycles"),
        "BootstrapRoot 싸이클 디렉터리",
        ody_application::ports::cycle_catalog_reader::CycleCatalogReadErrorKind::Unavailable,
    )?;
    require_direct_child(&ody_root, &cycles_root, "BootstrapRoot 싸이클 디렉터리")?;
    let cycle_root = require_plain_directory(
        &cycles_root.join(triggering_cycle_id),
        "Stage 9 보고 담당 싸이클 디렉터리",
        ody_application::ports::cycle_catalog_reader::CycleCatalogReadErrorKind::Unavailable,
    )?;
    require_direct_child(&cycles_root, &cycle_root, "Stage 9 보고 담당 싸이클 디렉터리")?;
    let requested_path = PathBuf::from(file_path);
    let canonical_path = require_plain_file(&requested_path, "저장된 Stage 9 보고 담당 입력")?;
    if requested_path != canonical_path {
        return Err(integrity("저장된 Stage 9 보고 담당 입력 경로가 정식 경로가 아닙니다"));
    }
    require_direct_child(&cycle_root, &canonical_path, "저장된 Stage 9 보고 담당 입력")?;
    let expected_file_name = format!("stage9-reporter-input-{expected_hash}.md");
    if canonical_path.file_name().and_then(|value| value.to_str())
        != Some(expected_file_name.as_str())
    {
        return Err(integrity(
            "저장된 Stage 9 보고 담당 입력 파일 이름이 선언된 해시와 다릅니다",
        ));
    }
    let bytes = fs::read(&canonical_path).map_err(|error| {
        integrity(format!("저장된 Stage 9 보고 담당 입력을 읽을 수 없습니다: {error}"))
    })?;
    let observed_length = u64::try_from(bytes.len())
        .map_err(|_| integrity("저장된 Stage 9 보고 담당 입력 길이가 u64 범위를 초과합니다"))?;
    if observed_length != expected_length
        || Sha256Digest::of_payload(&bytes).to_string() != expected_hash
    {
        return Err(integrity(
            "저장된 Stage 9 보고 담당 입력이 정확한 인계 연결과 다릅니다",
        ));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| integrity("저장된 Stage 9 보고 담당 입력이 올바른 UTF-8이 아닙니다"))?;
    if text.matches(STAGE9_REPORTER_JSON_BEGIN).count() != 1
        || text.matches(STAGE9_REPORTER_JSON_END).count() != 1
    {
        return Err(integrity("저장된 Stage 9 보고 담당 입력의 JSON 표식이 올바르지 않습니다"));
    }
    let (_, after_begin) = text
        .split_once(STAGE9_REPORTER_JSON_BEGIN)
        .ok_or_else(|| integrity("저장된 Stage 9 보고 담당 입력에 JSON 시작 표식이 없습니다"))?;
    let (serialized_handoff, _) = after_begin
        .split_once(STAGE9_REPORTER_JSON_END)
        .ok_or_else(|| integrity("저장된 Stage 9 보고 담당 입력에 JSON 끝 표식이 없습니다"))?;
    let encoded: serde_json::Value =
        serde_json::from_str(serialized_handoff.trim()).map_err(|error| {
            integrity(format!("저장된 Stage 9 보고 담당 입력 JSON이 올바르지 않습니다: {error}"))
        })?;
    let frozen_format = encoded
        .get("format_identifier")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| integrity("저장된 Stage 9 보고 담당 입력에 형식 식별자가 없습니다"))?;
    validate_reporter_binding_values(
        reporter_contract_version,
        stored_reporter_format_identifier,
        stored_version,
        stored_format,
        frozen_format,
    )?;
    let frozen = FrozenStage9ReporterInput::new(
        reporter_contract_version,
        stored_reporter_format_identifier,
        serialized_handoff.trim(),
    )?;
    if reporter_contract_version.uses_authority_owner() {
        if frozen.triggering_logical_cycle_id() != Some(triggering_cycle_id) {
            return Err(integrity(
                "저장된 Stage 9 보고 담당 입력의 내부 논리 싸이클이 다릅니다",
            ));
        }
        let accepted_stage8_cutoff = required_handoff_field(
            stored_reporter_handoff,
            "ACCEPTED_STAGE8_CUTOFF_PREFIX_SHA256",
        )?;
        if frozen
            .pre_reporter_anchor()
            .is_none_or(|anchor| anchor.prefix_digest().to_string() != accepted_stage8_cutoff)
        {
            return Err(integrity(
                "저장된 Stage 9 보고 담당 입력의 채택된 Stage 8 기준점이 다릅니다",
            ));
        }
    }
    Ok(frozen)
}

fn required_handoff_field<'a>(handoff: &'a str, field: &str) -> CycleCatalogReadResult<&'a str> {
    optional_handoff_field(handoff, field)?
        .ok_or_else(|| integrity(format!("저장된 Stage 9 보고 담당 인계에 {field}가 없습니다")))
}

fn optional_handoff_field<'a>(
    handoff: &'a str,
    field: &str,
) -> CycleCatalogReadResult<Option<&'a str>> {
    let prefix = format!("{field}\t");
    let mut values = handoff.lines().filter_map(|line| line.strip_prefix(&prefix));
    let value = values.next();
    if values.next().is_some() || value.is_some_and(|value| value.is_empty()) {
        return Err(integrity(format!(
            "저장된 Stage 9 보고 담당 인계의 {field}가 잘못 중복되거나 비어 있습니다",
        )));
    }
    Ok(value)
}

fn validate_reporter_binding_values(
    reporter_contract_version: Stage9ReporterContractVersion,
    stored_reporter_format_identifier: &str,
    stored_version: Option<&str>,
    stored_format: Option<&str>,
    frozen_format: &str,
) -> CycleCatalogReadResult<()> {
    let expected_version = reporter_contract_version_wire_value(reporter_contract_version);
    let expected_format = reporter_input_format_identifier(reporter_contract_version);
    match (stored_version, stored_format) {
        (None, None) if reporter_contract_version == Stage9ReporterContractVersion::V1 => {}
        (Some(version), Some(format))
            if version == expected_version && format == expected_format => {}
        _ => {
            return Err(integrity(
                "저장된 Stage 9 보고 담당 인계 연결이 채택된 결과 버전과 다릅니다",
            ));
        }
    }
    if stored_reporter_format_identifier != expected_format || frozen_format != expected_format {
        return Err(integrity(
            "저장된 Stage 9 보고 담당 선언 또는 입력 형식이 채택된 결과 버전과 다릅니다",
        ));
    }
    Ok(())
}

impl Stage9ReportReader for ProjectDevelopmentReportReader {
    fn read_report(
        &self,
        adoption: &AdoptionSnapshot,
        reporter_contract_version: Stage9ReporterContractVersion,
        stored_reporter_format_identifier: &str,
        stored_reporter_handoff: &str,
        developer_presentations: Stage9DeveloperPresentationReturn,
    ) -> CycleCatalogReadResult<ProjectDevelopmentReport> {
        let boundary = adoption.boundary();
        let frozen_reporter_input = validate_stored_reporter_handoff(
            &self.bootstrap_root,
            boundary.triggering_cycle_id(),
            reporter_contract_version,
            stored_reporter_format_identifier,
            stored_reporter_handoff,
        )?;
        let (project_id, current_lifecycle) = self.read_history(boundary.triggering_cycle_id())?;
        let lifecycle = lifecycle_at_cutoff(&current_lifecycle, boundary.history_cutoff())?;
        let history_cutoff = history_cutoff(&lifecycle)?;
        require_triggering_cycle_membership(&lifecycle, boundary.triggering_cycle_id())?;
        let draft = self.cycles.read_exact_draft(boundary.triggering_cycle_id())?;
        if reporter_contract_version.uses_authority_owner() {
            validate_stage9_reporter_boundary(
                &draft,
                frozen_reporter_input.pre_reporter_anchor().ok_or_else(|| {
                    integrity("저장된 Stage 9 보고 담당 입력에 채택된 Stage 8 경계가 없습니다")
                })?,
            )?;
        }
        let developer_presentations =
            frozen_reporter_input.bind_presentations(developer_presentations)?;
        if reporter_contract_version.uses_compact_entries() {
            frozen_reporter_input
                .project_presentation_label(&draft, developer_presentations.clone())?;
        }
        let observed_adoption = adoption_snapshot(boundary.clone(), std::slice::from_ref(&draft))?;
        verify_adoption(adoption, &observed_adoption)?;
        let drafts = BTreeMap::from([(draft.cycle_id.clone(), draft)]);
        validate_canonical_boundary(&drafts, boundary)?;
        let (sessions, represented) = assembly::first_class_sessions(
            &drafts,
            &lifecycle,
            boundary,
            reporter_contract_version,
            frozen_reporter_input.pre_reporter_anchor().map(CanonicalAnchorV1::cycle_order),
            developer_presentations,
        )?;
        if !represented.contains_key(boundary.triggering_cycle_id()) {
            return Err(integrity(
                "Stage 9를 발생시킨 싸이클이 정식 프로젝트 이력 구간이 아닙니다",
            ));
        }
        ProjectDevelopmentReport::new_with_stage1_through_stage8_token_intervals(
            project_id,
            boundary.clone(),
            history_cutoff,
            sessions,
            Vec::new(),
            frozen_reporter_input.into_stage1_through_stage8_token_intervals(),
        )
        .map_err(super::report_model_error)
    }
}

fn require_triggering_cycle_membership(
    lifecycle: &ProjectHistoryLifecycleV1,
    triggering_cycle_id: &str,
) -> CycleCatalogReadResult<()> {
    let state = lifecycle.state();
    let current_segment_matches = state
        .segments()
        .last()
        .is_some_and(|segment| segment.logical_cycle_id() == triggering_cycle_id);
    if lifecycle.phase() != LifecyclePhaseV1::Active || !current_segment_matches {
        return Err(integrity(
            "Stage 9를 발생시킨 싸이클이 현재 활성 프로젝트 이력 구간이 아닙니다",
        ));
    }
    Ok(())
}

fn adoption_snapshot(
    boundary: Stage9ReportBoundary,
    drafts: &[CycleProjectionDraft],
) -> CycleCatalogReadResult<AdoptionSnapshot> {
    let cycle_heads = drafts
        .iter()
        .map(|draft| {
            let last_order = draft
                .snapshot
                .records()
                .last()
                .ok_or_else(|| integrity("채택된 정식 싸이클이 비어 있습니다"))?
                .order();
            let database = CanonicalDatabaseIdentityV1::new(
                CANONICAL_EVIDENCE_APPLICATION_ID_V1,
                CANONICAL_EVIDENCE_USER_VERSION_V1,
                &draft.cycle_id,
            )
            .map_err(|error| {
                integrity(format!("정식 데이터베이스 식별 정보가 올바르지 않습니다: {error}"))
            })?;
            Ok(AdoptedCycleHead::new(database, exact_anchor(draft, last_order)?))
        })
        .collect::<CycleCatalogReadResult<Vec<_>>>()?;
    AdoptionSnapshot::new(boundary, cycle_heads).map_err(super::report_model_error)
}

fn verify_adoption(
    expected: &AdoptionSnapshot,
    observed: &AdoptionSnapshot,
) -> CycleCatalogReadResult<()> {
    if expected.logical_snapshot_hash() != observed.logical_snapshot_hash()
        || expected.cycle_heads() != observed.cycle_heads()
    {
        return Err(integrity(
            "채택 후 정식 싸이클 집합 또는 정확한 전체 싸이클 최신 상태가 변경됐습니다",
        ));
    }
    Ok(())
}

fn history_cutoff(
    lifecycle: &ProjectHistoryLifecycleV1,
) -> CycleCatalogReadResult<ProjectHistoryReportCutoff> {
    Ok(ProjectHistoryReportCutoff::new(
        positive(lifecycle.head_order(), "프로젝트 이력 기준점 순번")?,
        lifecycle.head_event_hash(),
        lifecycle.head_state_hash(),
    ))
}

fn lifecycle_at_cutoff(
    current: &ProjectHistoryLifecycleV1,
    cutoff: ProjectHistoryReportCutoff,
) -> CycleCatalogReadResult<ProjectHistoryLifecycleV1> {
    let event_count = cutoff
        .order()
        .get()
        .checked_sub(3)
        .ok_or_else(|| integrity("프로젝트 이력 기준점이 최초 실행 승인보다 앞섭니다"))?;
    let event_count = usize::try_from(event_count)
        .map_err(|_| integrity("프로젝트 이력 기준점 이벤트 개수가 usize 범위를 초과합니다"))?;
    if event_count > current.events().len() {
        return Err(integrity("프로젝트 이력 기준점이 검증된 최신 상태보다 뒤에 있습니다"));
    }
    let mut frozen = ProjectHistoryLifecycleV1::from_first_admission(current.first_admission())
        .map_err(|error| integrity(format!("프로젝트 이력 최초 기록을 재생할 수 없습니다: {error}")))?;
    for event in current.events().iter().take(event_count) {
        frozen = frozen
            .replay_stored(event)
            .map_err(|error| integrity(format!("프로젝트 이력 이전 기록을 재생할 수 없습니다: {error}")))?
            .into_lifecycle();
    }
    if history_cutoff(&frozen)? != cutoff {
        return Err(integrity("프로젝트 이력 기준점 해시가 정확한 이전 기록과 다릅니다"));
    }
    Ok(frozen)
}

fn validate_canonical_boundary(
    drafts: &BTreeMap<String, CycleProjectionDraft>,
    boundary: &Stage9ReportBoundary,
) -> CycleCatalogReadResult<()> {
    let draft = drafts
        .get(boundary.triggering_cycle_id())
        .ok_or_else(|| integrity("Stage 9를 발생시킨 싸이클에 정식 데이터베이스가 없습니다"))?;
    let order = positive(boundary.cutoff().cycle_order(), "Stage 9 기준점 순번")?;
    let record = draft
        .snapshot
        .records()
        .iter()
        .find(|record| record.order() == order)
        .ok_or_else(|| integrity("Stage 9 기준점 기록이 없습니다"))?;
    let accepted_reporter_judgment = matches!(
        record.action(),
        Some(PersistedCycleAction::Judgment(action))
            if action.kind() == JudgmentKind::AcceptedForCloseOperations
                && action.next() == NextDecision::ContinueReportClose
    );
    if record.source().stage() != CanonicalStage::ReportClose
        || record.source().kind() != CanonicalSourceKind::OrchestraJudgment
        || !accepted_reporter_judgment
    {
        return Err(integrity(
            "Stage 9 기준점은 정확히 채택된 보고 담당 판단 경계여야 합니다",
        ));
    }
    if exact_anchor(draft, order)? != *boundary.cutoff() {
        return Err(integrity("Stage 9 기준점이 정식 근거와 다릅니다"));
    }
    Ok(())
}

fn validate_stage9_reporter_boundary(
    draft: &CycleProjectionDraft,
    cutoff: &CanonicalAnchorV1,
) -> CycleCatalogReadResult<()> {
    let order = positive(cutoff.cycle_order(), "Stage 8 보고 담당 입력 기준점 순번")?;
    let record = draft
        .snapshot
        .records()
        .iter()
        .find(|record| record.order() == order)
        .ok_or_else(|| integrity("Stage 8 보고 담당 입력 기준점 기록이 없습니다"))?;
    let accepted_for_report = matches!(
        record.action(),
        Some(PersistedCycleAction::Judgment(action))
            if action.kind() == JudgmentKind::AcceptedForReport
                && action.next() == NextDecision::Enter(CanonicalStage::ReportClose)
    );
    if record.source().stage() != CanonicalStage::Verification
        || record.source().kind() != CanonicalSourceKind::OrchestraJudgment
        || !accepted_for_report
    {
        return Err(integrity(
            "Stage 9 보고 담당 입력 기준점은 정확히 채택된 Stage 8 판단이어야 합니다",
        ));
    }
    if exact_anchor(draft, order)? != *cutoff {
        return Err(integrity(
            "Stage 9 보고 담당 입력 기준점이 정식 근거와 다릅니다",
        ));
    }
    Ok(())
}

fn encode_stage9_reporter_input(
    triggering_cycle_id: &str,
    canonical_cutoff: &CanonicalAnchorV1,
    history_cutoff: ProjectHistoryReportCutoff,
    reporter_contract_version: Stage9ReporterContractVersion,
    attempts: &[projection::Stage9ReporterAttemptEvidence],
) -> CycleCatalogReadResult<FrozenStage9ReporterInput> {
    encode_stage9_reporter_input_inner(
        triggering_cycle_id,
        canonical_cutoff,
        history_cutoff,
        reporter_contract_version,
        attempts,
    )
}

fn encode_stage9_reporter_input_inner(
    triggering_cycle_id: &str,
    canonical_cutoff: &CanonicalAnchorV1,
    history_cutoff: ProjectHistoryReportCutoff,
    reporter_contract_version: Stage9ReporterContractVersion,
    attempts: &[projection::Stage9ReporterAttemptEvidence],
) -> CycleCatalogReadResult<FrozenStage9ReporterInput> {
    let mut keys = BTreeSet::new();
    let mut source_record_ids = BTreeSet::new();
    for attempt in attempts {
        if attempt.logical_cycle_id != triggering_cycle_id
            || attempt.stage == ody_domain::project_history::ReportableStageV1::Stage9
            || attempt.source_evidence.is_empty()
            || !keys.insert((
                attempt.logical_cycle_id.as_str(),
                attempt.report_input_key.as_str(),
                attempt.stage.code(),
                attempt.attempt_sequence.get(),
            ))
            || attempt.source_evidence.iter().any(|evidence| {
                evidence.reference().is_none_or(|reference| {
                    !source_record_ids.insert(reference.record_id().to_owned())
                })
            })
        {
            return Err(integrity(
                "Stage 9 보고 담당 입력의 시도 키 또는 원문 기록 집합이 올바르지 않습니다",
            ));
        }
    }
    let attempts = attempts
        .iter()
        .enumerate()
        .map(|(index, attempt)| {
            let mut value = reporter_attempt_json(attempt, reporter_contract_version);
            if reporter_contract_version.uses_compact_entries() {
                compact_reporter_attempt(&mut value, index + 1);
            }
            if reporter_contract_version == Stage9ReporterContractVersion::V4 {
                compact_reporter_narrative(&mut value);
            }
            value
        })
        .collect::<Vec<_>>();
    let format_identifier = reporter_input_format_identifier(reporter_contract_version);
    let mut packet = serde_json::json!({
        "format_identifier": format_identifier,
        "triggering_logical_cycle_id": triggering_cycle_id,
        "pre_reporter_boundary": {
            "canonical": {
                "record_id": canonical_cutoff.record_id(),
                "cycle_order": canonical_cutoff.cycle_order(),
                "envelope_hash": canonical_cutoff.envelope_hash().to_string(),
                "after_state_hash": canonical_cutoff.after_state_hash().to_string(),
                "prefix_digest_version": canonical_cutoff.prefix_digest_version(),
                "prefix_digest": canonical_cutoff.prefix_digest().to_string(),
            },
            "project_history": {
                "order": history_cutoff.order().get(),
                "event_hash": history_cutoff.event_hash().to_string(),
                "state_hash": history_cutoff.state_hash().to_string(),
            },
        },
        "attempts": attempts,
    });
    if reporter_contract_version.uses_compact_entries() {
        // Reading aids use the already validated identities; the lists retain binding authority.
        packet["entry_count"] = serde_json::json!(keys.len());
        packet["source_record_count"] = serde_json::json!(source_record_ids.len());
    }
    let serialized_handoff = serialize_reporter_packet(&packet, reporter_contract_version)?;
    FrozenStage9ReporterInput::new(reporter_contract_version, format_identifier, serialized_handoff)
}

fn serialize_reporter_packet(
    packet: &serde_json::Value,
    reporter_contract_version: Stage9ReporterContractVersion,
) -> CycleCatalogReadResult<String> {
    if reporter_contract_version.uses_compact_entries() {
        // Separate JSON fields into bounded lines without indentation inflating the worker input.
        serde_json::to_string_pretty(packet)
            .map(|text| text.lines().map(str::trim_start).collect::<Vec<_>>().join("\n"))
    } else {
        serde_json::to_string(packet)
    }
    .map_err(|error| integrity(format!("Stage 9 보고 담당 입력을 인코딩할 수 없습니다: {error}")))
}

// V3 keeps the V2 factual projections. Canonical source wrappers and duplicated prompts are
// binding evidence, not additional narrative facts; the final report still reads their originals.
fn compact_reporter_attempt(value: &mut serde_json::Value, entry: usize) {
    value["entry"] = serde_json::json!(entry);
    if value["stage"].as_u64().is_some_and(|stage| stage >= 4) {
        if let Some(evidence) = value["source_evidence"].as_array_mut() {
            for source in evidence {
                if let Some(source) = source.as_object_mut() {
                    source.remove("detail");
                }
            }
        }
    }
    if value["delegated_instruction"]["availability"].as_str() == Some("available") {
        value.as_object_mut().expect("시도 객체").remove("delegated_instruction_exact_prompt");
        if let Some(exchange) = value["orchestration_exchange"].as_object_mut() {
            exchange.remove("injection");
        }
    }
    if value["orchestra_decisions"].as_array().is_some_and(|decisions| !decisions.is_empty()) {
        value.as_object_mut().expect("시도 객체").remove("orchestra_decision");
        if let Some(exchange) = value["orchestration_exchange"].as_object_mut() {
            for key in ["orchestra_judgment", "orchestra_rationale", "next_decision"] {
                exchange.remove(key);
            }
        }
    }
}

// V4 is a narrative input, not the final report's evidence store. Keep the exact outcome,
// attribution and decision facts; assembly still obtains instructions and patches from canonical.
fn compact_reporter_narrative(value: &mut serde_json::Value) {
    if value["stage"].as_u64().is_some_and(|stage| stage >= 4) {
        if let Some(sources) = value["source_evidence"].as_array_mut() {
            // Observed identities already occur once in source_record_ids. Never discard an
            // unavailable observation or use absence as evidence that a step succeeded.
            sources.retain(|source| source["availability"].as_str() != Some("OBSERVED"));
        }
    }
    if value["delegated_instruction"]["availability"].as_str() == Some("available") {
        if let Some(instruction) = value["delegated_instruction"].as_object_mut() {
            instruction.remove("stage_work_information");
        }
    }
    if let Some(files) =
        value.pointer_mut("/code_change_set/files").and_then(serde_json::Value::as_array_mut)
    {
        for file in files {
            if let Some(file) = file.as_object_mut() {
                // File, kind, reason and the change-set source retain narrative attribution.
                for key in ["hunks", "before_sha256", "after_sha256"] {
                    file.remove(key);
                }
            }
        }
    }
    // The typed matrix and correlated raw return sometimes contain the same detailed evidence.
    // Remove only the redundant copy; an independent detail must remain visible to the reporter.
    let duplicated_detail = value["orchestration_exchange"]["child_return"]["availability"]
        .as_str()
        == Some("OBSERVED")
        && value["stage8_check_matrix"]["detailed_raw_evidence"]
            .as_str()
            .zip(value["orchestration_exchange"]["child_return"]["detail"].as_str())
            .is_some_and(|(detail, raw)| !detail.is_empty() && raw.contains(detail));
    if duplicated_detail {
        if let Some(matrix) = value["stage8_check_matrix"].as_object_mut() {
            matrix.remove("detailed_raw_evidence");
        }
    }
}

fn reporter_attempt_json(
    attempt: &projection::Stage9ReporterAttemptEvidence,
    reporter_contract_version: Stage9ReporterContractVersion,
) -> serde_json::Value {
    let source_record_ids = attempt
        .source_evidence
        .iter()
        .filter_map(ReportEvidence::reference)
        .map(|reference| reference.record_id())
        .collect::<Vec<_>>();
    let source_evidence =
        attempt.source_evidence.iter().map(report_evidence_json).collect::<Vec<_>>();
    let mut value = serde_json::json!({
        "logical_cycle_id": attempt.logical_cycle_id,
        "report_input_key": attempt.report_input_key,
        "stage": attempt.stage.code(),
        "attempt_sequence": attempt.attempt_sequence.get(),
        "source_record_ids": source_record_ids,
        "source_evidence": source_evidence,
        "delegated_instruction_exact_prompt": attempt.delegated_instruction_exact_prompt,
        "orchestration_exchange": attempt
            .orchestration_exchange
            .as_ref()
            .map(orchestration_exchange_json),
    });
    if !attempt.followup_history.is_empty() {
        value["delegated_followup_history"] = serde_json::Value::Array(
            attempt.followup_history.iter().map(report_evidence_json).collect(),
        );
    }
    if reporter_contract_version.uses_authority_owner() {
        value["orchestra_decision"] = attempt
            .orchestra_decision
            .as_ref()
            .map(orchestra_decision_json)
            .unwrap_or(serde_json::Value::Null);
        value["orchestra_decisions"] = serde_json::Value::Array(
            attempt.orchestra_decisions.iter().map(orchestra_decision_json).collect(),
        );
        value["authority"] = attempt
            .authority
            .as_ref()
            .map(attempt_authority_json)
            .unwrap_or(serde_json::Value::Null);
        value["delegated_instruction"] = attempt
            .delegated_instruction
            .as_ref()
            .map(delegated_instruction_json)
            .unwrap_or(serde_json::Value::Null);
        value["code_change_set"] = attempt
            .code_change_set
            .as_ref()
            .map(code_change_set_json)
            .unwrap_or(serde_json::Value::Null);
        value["review_finding_set"] = attempt
            .review_finding_set
            .as_ref()
            .map(review_finding_set_json)
            .unwrap_or(serde_json::Value::Null);
        value["stage8_check_matrix"] = attempt
            .stage8_check_matrix
            .as_ref()
            .map(stage8_check_matrix_json)
            .unwrap_or(serde_json::Value::Null);
    }
    value
}

fn report_reference_json(
    reference: &ody_domain::project_report::ReportEvidenceReference,
) -> serde_json::Value {
    serde_json::json!({
        "record_order": reference.record_order().get(),
        "record_id": reference.record_id(),
        "source_ref": reference.source_ref(),
        "payload_hash": reference.payload_hash().to_string(),
    })
}

fn attempt_authority_json(
    authority: &ody_domain::project_report::AttemptAuthorityV1,
) -> serde_json::Value {
    serde_json::json!({
        "logical_cycle_id": authority.logical_cycle_id(),
        "stage": authority.stage().code(),
        "attempt_sequence": authority.attempt_sequence().get(),
        "owner_report_input_key": authority.owner_report_input_key(),
        "lineage_report_input_keys": authority.lineage_report_input_keys(),
        "authority_record": report_reference_json(authority.authority_record()),
    })
}

fn delegated_instruction_json(
    instruction: &ody_domain::project_report::DelegatedInstructionAvailabilityV1,
) -> serde_json::Value {
    use ody_domain::project_report::DelegatedInstructionAvailabilityV1;

    match instruction {
        DelegatedInstructionAvailabilityV1::Available(instruction) => serde_json::json!({
            "availability": "available",
            "target_role": format!("{:?}", instruction.target_role()),
            "purpose": instruction.purpose(),
            "stage_work_information": instruction.stage_work_information(),
            "approved_scope": instruction.approved_scope(),
            "success_criteria": instruction.success_criteria(),
            "stop_criteria": instruction.stop_criteria(),
            "source_reference": report_reference_json(instruction.source_reference()),
        }),
        DelegatedInstructionAvailabilityV1::Unavailable { origin, reason } => {
            serde_json::json!({
                "availability": "unavailable",
                "origin": format!("{origin:?}"),
                "reason": reason,
            })
        }
        DelegatedInstructionAvailabilityV1::NotApplicable => serde_json::json!({
            "availability": "not-applicable",
        }),
    }
}

fn code_change_set_json(
    changes: &ody_domain::project_report::StageCodeChangeSetV1,
) -> serde_json::Value {
    let correction_bases =
        changes.correction_bases().iter().map(code_correction_basis_json).collect::<Vec<_>>();
    let files = changes.files().iter().map(|file| {
        let mut value = code_change_file_json(file);
        if changes.version() == ody_domain::project_report::StageCodeChangeVersion::V2 {
            value["diff_unavailable_reason"] = file.diff_unavailable_reason()
                .map(|reason| serde_json::json!({"code": reason.code().as_wire_value(), "detail": reason.detail()}))
                .unwrap_or(serde_json::Value::Null);
        }
        value
    }).collect::<Vec<_>>();
    serde_json::json!({
        "format_identifier": changes.format_identifier(),
        "outcome": changes.outcome().as_wire_value(),
        "unavailable_reason": changes.unavailable_reason().map(|reason| serde_json::json!({
            "code": reason.code().as_wire_value(),
            "detail": reason.detail(),
        })),
        "correction_bases": correction_bases,
        "files": files,
        "source_reference": report_reference_json(changes.source_reference()),
    })
}

fn code_correction_basis_json(
    basis: &ody_domain::project_report::StageCodeCorrectionBasisV1,
) -> serde_json::Value {
    use ody_domain::project_report::StageCodeCorrectionBasisV1;

    match basis {
        StageCodeCorrectionBasisV1::Stage6Finding {
            review_attempt_sequence,
            review_return_record_id,
            finding_id,
        } => serde_json::json!({
            "kind": "stage6-finding",
            "review_attempt_sequence": review_attempt_sequence.get(),
            "review_return_record_id": review_return_record_id,
            "finding_id": finding_id,
        }),
        StageCodeCorrectionBasisV1::Stage6NoFindings {
            review_attempt_sequence,
            review_return_record_id,
        } => serde_json::json!({
            "kind": "stage6-no-findings",
            "review_attempt_sequence": review_attempt_sequence.get(),
            "review_return_record_id": review_return_record_id,
        }),
        StageCodeCorrectionBasisV1::Stage8Verification {
            verification_attempt_sequence,
            verification_return_record_id,
        } => serde_json::json!({
            "kind": "stage8-verification",
            "verification_attempt_sequence": verification_attempt_sequence.get(),
            "verification_return_record_id": verification_return_record_id,
        }),
    }
}

fn code_change_file_json(
    file: &ody_domain::project_report::StageCodeChangeFileV1,
) -> serde_json::Value {
    let hunks = file
        .hunks()
        .iter()
        .map(|hunk| {
            let lines = hunk
                .lines()
                .iter()
                .map(|line| {
                    serde_json::json!({
                        "kind": line.kind().as_wire_value(),
                        "old_line": line.old_line().map(NonZeroU64::get),
                        "new_line": line.new_line().map(NonZeroU64::get),
                        "text": line.text(),
                    })
                })
                .collect::<Vec<_>>();
            serde_json::json!({
                "old_start": hunk.old_start(),
                "old_count": hunk.old_count(),
                "new_start": hunk.new_start(),
                "new_count": hunk.new_count(),
                "lines": lines,
            })
        })
        .collect::<Vec<_>>();
    serde_json::json!({
        "path": file.path().as_str(),
        "change_kind": file.change_kind().as_wire_value(),
        "language": file.language(),
        "reason": file.reason(),
        "before_sha256": file.before_sha256().map(|hash| hash.as_str()),
        "after_sha256": file.after_sha256().map(|hash| hash.as_str()),
        "hunks": hunks,
    })
}

fn review_finding_set_json(
    review: &ody_domain::project_report::StageReviewFindingSetV1,
) -> serde_json::Value {
    let findings = review
        .findings()
        .iter()
        .map(|finding| {
            let locations = finding
                .locations()
                .iter()
                .map(|location| {
                    serde_json::json!({
                        "path": location.path().as_str(),
                        "line_start": location.line_start().map(NonZeroU64::get),
                        "line_end": location.line_end().map(NonZeroU64::get),
                    })
                })
                .collect::<Vec<_>>();
            serde_json::json!({
                "finding_id": finding.finding_id(),
                "severity": finding.severity().as_wire_value(),
                "locations": locations,
                "problem": finding.problem(),
                "impact": finding.impact(),
                "minimum_fix": finding.minimum_fix(),
            })
        })
        .collect::<Vec<_>>();
    serde_json::json!({
        "format_identifier": ody_domain::project_report::StageReviewFindingSetV1::FORMAT_IDENTIFIER,
        "outcome": review.outcome().as_wire_value(),
        "findings": findings,
        "source_reference": report_reference_json(review.source_reference()),
    })
}

fn stage8_check_matrix_json(
    matrix: &ody_domain::canonical_delegation::Stage8CheckMatrix,
) -> serde_json::Value {
    use ody_domain::canonical_delegation::{Stage8CheckMatrixOutcome, Stage8CheckState};

    let state = |state| match state {
        Stage8CheckState::Pass => "pass",
        Stage8CheckState::Fail => "fail",
        Stage8CheckState::Unrun => "unrun",
    };
    let outcome = match matrix.outcome() {
        Stage8CheckMatrixOutcome::Pass => "pass",
        Stage8CheckMatrixOutcome::Fail => "fail",
        Stage8CheckMatrixOutcome::Unrun => "unrun",
    };
    let mut value = serde_json::json!({
        "rows": matrix.rows().iter().map(|row| serde_json::json!({
            "check_id": row.check_id(),
            "state": state(row.state()),
        })).collect::<Vec<_>>(),
        "outcome": outcome,
        "detailed_raw_evidence": std::str::from_utf8(matrix.detailed_raw_evidence()).ok(),
    });
    if let Some(s) = matrix.execution_summary() {
        value["execution_summary"] = serde_json::json!({"executed":s.executed, "adopted":s.adopted, "unrun":s.unrun});
    }
    value
}

fn orchestra_decision_json(
    decision: &ody_domain::project_report::OrchestraDecisionV1,
) -> serde_json::Value {
    serde_json::json!({
        "source_reference": report_reference_json(decision.source_reference()),
        "kind": format!("{:?}", decision.kind()),
        "rationale": decision.rationale(),
        "next": format!("{:?}", decision.next()),
    })
}

fn orchestration_exchange_json(exchange: &OrchestrationExchange) -> serde_json::Value {
    serde_json::json!({
        "injection": report_evidence_json(exchange.injection()),
        "pre_hook": report_evidence_json(exchange.pre_hook()),
        "post_hook": report_evidence_json(exchange.post_hook()),
        "logical_task": report_evidence_json(exchange.logical_task()),
        "runtime_identity": report_evidence_json(exchange.runtime_identity()),
        "child_return": report_evidence_json(exchange.agent_return()),
        "orchestra_judgment": report_evidence_json(exchange.judgment()),
        "orchestra_rationale": report_evidence_json(exchange.rationale()),
        "next_decision": report_evidence_json(exchange.next_decision()),
    })
}

fn report_evidence_json(evidence: &ReportEvidence) -> serde_json::Value {
    let reference = evidence.reference().map(|reference| {
        serde_json::json!({
            "record_order": reference.record_order().get(),
            "record_id": reference.record_id(),
            "source_ref": reference.source_ref(),
            "payload_hash": reference.payload_hash().to_string(),
        })
    });
    serde_json::json!({
        "availability": evidence_availability_name(evidence.availability()),
        "detail": evidence.detail(),
        "reference": reference,
    })
}

const fn evidence_availability_name(availability: EvidenceAvailability) -> &'static str {
    match availability {
        EvidenceAvailability::Observed => "OBSERVED",
        EvidenceAvailability::Missing => "MISSING",
        EvidenceAvailability::NotObserved => "NOT_OBSERVED",
        EvidenceAvailability::NotProviderAttested => "NOT_PROVIDER_ATTESTED",
        EvidenceAvailability::NotApplicable => "NOT_APPLICABLE",
    }
}

pub(super) fn exact_anchor(
    draft: &CycleProjectionDraft,
    order: NonZeroU64,
) -> CycleCatalogReadResult<CanonicalAnchorV1> {
    let record = draft
        .snapshot
        .records()
        .iter()
        .find(|record| record.order() == order)
        .ok_or_else(|| {
            integrity(format!("싸이클 {:?}의 순번 {}에 정식 행이 없습니다", draft.cycle_id, order))
        })?;
    let store = ody_evidence_db::CanonicalEvidenceStoreFactory::new()
        .open_read_only(&draft.database_path)
        .map_err(|error| integrity(format!("정식 이전 원문을 열 수 없습니다: {error}")))?;
    let prefix = CanonicalPrefixReadService::new(store)
        .read_prefix(&draft.cycle_id, order, record.source().record_id())
        .map_err(|error| integrity(format!("정식 이전 기록을 읽을 수 없습니다: {error}")))?;
    CanonicalAnchorV1::new(
        record.source().record_id(),
        order.get(),
        record.source().envelope_hash(),
        record.after_state().digest(),
        1,
        prefix.digest(),
    )
    .map_err(|error| integrity(format!("정식 기준점이 올바르지 않습니다: {error}")))
}

pub(super) fn last_reportable_order(
    draft: &CycleProjectionDraft,
) -> CycleCatalogReadResult<NonZeroU64> {
    let mut reportable = None;
    let mut post_report_scope_seen = false;
    for record in draft.snapshot.records() {
        if record.source().stage().number() > CanonicalStage::Verification.number() {
            post_report_scope_seen = true;
        } else {
            if post_report_scope_seen {
                return Err(integrity("Stage 9 또는 Stage 10 뒤에 Stage 1~8 근거가 나타납니다"));
            }
            reportable = Some(record.order());
        }
    }
    reportable.ok_or_else(|| integrity("정식 싸이클에 Stage 1~8 근거가 없습니다"))
}

pub(super) fn positive(value: u64, label: &str) -> CycleCatalogReadResult<NonZeroU64> {
    NonZeroU64::new(value).ok_or_else(|| integrity(format!("{label}이 0입니다")))
}

#[cfg(test)]
mod tests {
    use ody_domain::canonical_evidence::Sha256Digest;
    use ody_domain::project_history::ReportableStageV1;
    use ody_domain::project_report::ReportEvidenceReference;

    use super::*;

    #[test]
    fn binary_file_survives_reporter_projection_and_compaction() {
        use ody_domain::project_report::*;

        let reference = ReportEvidenceReference::new(
            std::num::NonZeroU64::MIN,
            "return",
            "canonical:return",
            Sha256Digest::of_payload(b"return"),
        )
        .unwrap();
        let file = StageCodeChangeFileV1::with_diff_availability(
            DevelopmentEvidencePathV1::new("assets/logo.png").unwrap(),
            StageCodeFileChangeKindV1::Added,
            "binary",
            "provided brand",
            None,
            Some(StageCodeChangeHashV1::new("a".repeat(64)).unwrap()),
            Vec::new(),
            Some(StageCodeChangeUnavailableReasonV1::new(
                StageCodeChangeUnavailableReasonCodeV1::BinaryChange,
                "PNG image",
            ).unwrap()),
        )
        .unwrap();
        let changes = StageCodeChangeSetV1::for_version(
            StageCodeChangeVersion::V2,
            StageCodeChangeOutcomeV1::Changed,
            None,
            Vec::new(),
            vec![file],
            reference.clone(),
        )
        .unwrap();
        let mut value = serde_json::json!({"code_change_set": code_change_set_json(&changes)});
        assert_eq!(value["code_change_set"]["format_identifier"], "xavi.stage-code-change-set.v2");
        assert_eq!(value["code_change_set"]["files"][0]["after_sha256"], "a".repeat(64));
        compact_reporter_narrative(&mut value);
        let files = value["code_change_set"]["files"].as_array().unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0]["path"], "assets/logo.png");
        assert_eq!(files[0]["diff_unavailable_reason"]["code"], "binary-change");
        assert_eq!(files[0]["diff_unavailable_reason"]["detail"], "PNG image");
        assert_eq!(value["code_change_set"]["source_reference"], report_reference_json(&reference));

        let legacy = StageCodeChangeSetV1::new(
            StageCodeChangeOutcomeV1::NoChange, None, Vec::new(), Vec::new(), reference,
        ).unwrap();
        assert_eq!(code_change_set_json(&legacy)["format_identifier"], "xavi.stage-code-change-set.v1");
    }

    // Exercise the production projection/serializer on a retained input without reopening a
    // terminated cycle or requiring that historical project to be currently active.
    #[test]
    #[ignore = "set ODY_REPORTER_INPUT_FILE to a retained V3 Stage 9 input"]
    fn archived_reporter_input_preserves_facts_and_reduces_model_input() {
        let path = PathBuf::from(std::env::var("ODY_REPORTER_INPUT_FILE").unwrap());
        let original = fs::read(&path).unwrap();
        let text = std::str::from_utf8(&original).unwrap();
        let mut packet: serde_json::Value = serde_json::from_str(
            text.split_once(STAGE9_REPORTER_JSON_BEGIN)
                .unwrap()
                .1
                .split_once(STAGE9_REPORTER_JSON_END)
                .unwrap()
                .0,
        )
        .unwrap();
        assert_eq!(packet["format_identifier"], STAGE9_REPORTER_INPUT_FORMAT_V3);
        let before = serialize_reporter_packet(&packet, Stage9ReporterContractVersion::V3).unwrap();
        let original_entries = packet["attempts"].as_array().unwrap().clone();
        for (old, new) in original_entries.iter().zip(packet["attempts"].as_array_mut().unwrap()) {
            compact_reporter_narrative(new);
            for key in [
                "entry",
                "logical_cycle_id",
                "report_input_key",
                "stage",
                "attempt_sequence",
                "source_record_ids",
                "orchestra_decisions",
                "orchestration_exchange",
                "review_finding_set",
                "delegated_followup_history",
            ] {
                assert_eq!(old[key], new[key], "entry {} {key}", old["entry"]);
            }
            assert_eq!(old["stage8_check_matrix"]["rows"], new["stage8_check_matrix"]["rows"]);
            assert_eq!(
                old["stage8_check_matrix"]["outcome"],
                new["stage8_check_matrix"]["outcome"]
            );
            if old["code_change_set"].is_null() {
                assert!(new["code_change_set"].is_null());
            }
        }
        packet["format_identifier"] = serde_json::json!(STAGE9_REPORTER_INPUT_FORMAT_V4);
        let after = serialize_reporter_packet(&packet, Stage9ReporterContractVersion::V4).unwrap();
        FrozenStage9ReporterInput::new(
            Stage9ReporterContractVersion::V4,
            STAGE9_REPORTER_INPUT_FORMAT_V4,
            &after,
        )
        .unwrap();
        assert!(after.len() < before.len());
        assert_eq!(fs::read(&path).unwrap(), original);
        println!(
            "entries={} v3_json_bytes={} v4_json_bytes={}",
            original_entries.len(),
            before.len(),
            after.len()
        );
    }

    fn anchor(cycle_id: &str, order: u64, state: &str) -> CanonicalAnchorV1 {
        CanonicalAnchorV1::new(
            format!("{cycle_id}-record-{order}"),
            order,
            Sha256Digest::of_payload(format!("{cycle_id}-envelope-{order}").as_bytes()),
            Sha256Digest::of_payload(state.as_bytes()),
            1,
            Sha256Digest::of_payload(format!("{cycle_id}-prefix-{order}").as_bytes()),
        )
        .unwrap()
    }

    #[test]
    #[ignore = "set ODY_REPORTER_ARCHIVE_ROOT and ODY_REPORTER_ARCHIVE_CYCLE to retained evidence"]
    fn archived_v4_reporter_return_passes_the_production_acceptance_consumer() {
        use ody_domain::canonical_delegation::CompleteDelegatedInjection;
        let root = PathBuf::from(std::env::var("ODY_REPORTER_ARCHIVE_ROOT").unwrap());
        let cycle_id = std::env::var("ODY_REPORTER_ARCHIVE_CYCLE").unwrap();
        let reader = ProjectCycleCatalogReader::open(&root).unwrap();
        let draft = reader.read_exact_draft(&cycle_id).unwrap();
        let injections = draft.snapshot.records().iter()
            .filter(|record| record.source().kind() == CanonicalSourceKind::InjectionBundle)
            .filter_map(|record| CompleteDelegatedInjection::decode(record.source().payload()).ok())
            .filter(|injection| injection.stage9_reporter_contract_version() == Some(Stage9ReporterContractVersion::V4))
            .collect::<Vec<_>>();
        assert_eq!(injections.len(), 1);
        let injection = &injections[0];
        let frozen = super::super::read_frozen_authority_reporter_input(&draft, injection).unwrap();
        let returns = draft.snapshot.records().iter()
            .filter(|record| record.source().stage() == CanonicalStage::ReportClose
                && record.source().kind() == CanonicalSourceKind::AgentReturn)
            .map(|record| injection.decode_stage9_presentation_return(record.source().payload()).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(returns.len(), 1);
        let presentations = frozen.bind_presentations(returns.into_iter().next().unwrap()).unwrap();
        let entry_count = presentations.entries().len();
        frozen.project_presentation_label(&draft, presentations).unwrap();
        println!("validated {entry_count} retained entries against canonical evidence; no judgment or publication executed");
    }

    fn database(cycle_id: &str) -> CanonicalDatabaseIdentityV1 {
        CanonicalDatabaseIdentityV1::new(
            CANONICAL_EVIDENCE_APPLICATION_ID_V1,
            CANONICAL_EVIDENCE_USER_VERSION_V1,
            cycle_id,
        )
        .unwrap()
    }

    fn boundary() -> Stage9ReportBoundary {
        Stage9ReportBoundary::new(
            "cycle-a",
            anchor("cycle-a", 1, "unchanged-state"),
            ProjectHistoryReportCutoff::new(
                NonZeroU64::new(3).unwrap(),
                Sha256Digest::of_payload(b"history-event"),
                Sha256Digest::of_payload(b"history-state"),
            ),
        )
        .unwrap()
    }

    fn snapshot(heads: Vec<(&str, CanonicalAnchorV1)>) -> AdoptionSnapshot {
        AdoptionSnapshot::new(
            boundary(),
            heads
                .into_iter()
                .map(|(cycle_id, head)| AdoptedCycleHead::new(database(cycle_id), head))
                .collect(),
        )
        .unwrap()
    }

    fn observed(order: u64, record_id: &str, detail: &str) -> ReportEvidence {
        ReportEvidence::observed(
            detail,
            ReportEvidenceReference::new(
                NonZeroU64::new(order).unwrap(),
                record_id,
                format!("canonical:{record_id}"),
                Sha256Digest::of_payload(record_id.as_bytes()),
            )
            .unwrap(),
        )
        .unwrap()
    }

    fn unavailable(detail: &str) -> ReportEvidence {
        ReportEvidence::not_observed(detail).unwrap()
    }

    #[test]
    fn narrative_input_preserves_results_and_independent_details() {
        let mut value = serde_json::json!({
            "entry": 1, "stage": 8, "source_record_ids": ["return", "judgment"],
            "source_evidence": [
                {"availability":"OBSERVED", "reference":{"record_id":"return"}},
                {"availability":"MISSING", "detail":"provider start unavailable"}
            ],
            "delegated_instruction":{"availability":"available", "purpose":"verify output",
                "approved_scope":"fixture only", "success_criteria":"exact bytes",
                "stop_criteria":"first required failure", "stage_work_information":"large execution input"},
            "code_change_set":{"outcome":"changed", "files":[{"path":"a.rs", "reason":"fix missing check",
                "change_kind":"modified", "hunks":[{"lines":[{"text":"original patch"}]}],
                "before_sha256":"before", "after_sha256":"after"}]},
            "orchestration_exchange":{"child_return":{"availability":"OBSERVED", "detail":"raw: FAIL before retry"}},
            "stage8_check_matrix":{"outcome":"fail", "rows":[{"check_id":"one","state":"fail"},
                {"check_id":"two","state":"unrun"}], "detailed_raw_evidence":"FAIL before retry"},
            "orchestra_decisions":[{"kind":"RetryTest","rationale":"repair evidence capture"}],
            "delegated_followup_history":[{"detail":"previous unavailable return"}]
        });
        let original = value.clone();
        compact_reporter_narrative(&mut value);
        for field in [
            "entry",
            "source_record_ids",
            "orchestration_exchange",
            "orchestra_decisions",
            "delegated_followup_history",
        ] {
            assert_eq!(value[field], original[field]);
        }
        assert_eq!(value["source_evidence"][0]["detail"], "provider start unavailable");
        for field in ["purpose", "approved_scope", "success_criteria", "stop_criteria"] {
            assert_eq!(
                value["delegated_instruction"][field],
                original["delegated_instruction"][field]
            );
        }
        assert!(value["delegated_instruction"].get("stage_work_information").is_none());
        assert_eq!(value["code_change_set"]["files"][0]["reason"], "fix missing check");
        assert!(value["code_change_set"]["files"][0].get("hunks").is_none());
        assert_eq!(value["stage8_check_matrix"]["rows"], original["stage8_check_matrix"]["rows"]);
        assert_eq!(value["stage8_check_matrix"]["outcome"], "fail");
        assert!(value["stage8_check_matrix"].get("detailed_raw_evidence").is_none());
        value["stage8_check_matrix"]["detailed_raw_evidence"] =
            serde_json::json!("independent evidence");
        compact_reporter_narrative(&mut value);
        assert_eq!(value["stage8_check_matrix"]["detailed_raw_evidence"], "independent evidence");
        value["code_change_set"] = serde_json::Value::Null;
        value["orchestration_exchange"]["child_return"]["availability"] =
            serde_json::json!("MISSING");
        value["stage8_check_matrix"]["detailed_raw_evidence"] =
            serde_json::json!("FAIL before retry");
        compact_reporter_narrative(&mut value);
        assert!(value["code_change_set"].is_null());
        assert_eq!(value["stage8_check_matrix"]["detailed_raw_evidence"], "FAIL before retry");
        // The final report's source projection is untouched by the derived narrative view.
        assert_eq!(
            original["code_change_set"]["files"][0]["hunks"][0]["lines"][0]["text"],
            "original patch"
        );
    }

    #[test]
    fn compact_report_return_binds_exact_input_entries() {
        use ody_domain::project_report::Stage9CompactPresentationSequenceV3;
        let hash = Sha256Digest::of_payload(b"fixture").to_string();
        let mut packet = serde_json::json!({
            "format_identifier": STAGE9_REPORTER_INPUT_FORMAT_V3,
            "triggering_logical_cycle_id": "cycle-a",
            "pre_reporter_boundary": {"canonical": {
                "record_id": "cutoff", "cycle_order": 4, "envelope_hash": hash,
                "after_state_hash": hash, "prefix_digest_version": 1, "prefix_digest": hash
            }},
            "attempts": [{"logical_cycle_id": "cycle-a", "report_input_key": "first:segment-a",
                "stage": 5, "attempt_sequence": 1, "source_record_ids": ["return-a", "judgment-a"],
                "source_evidence": [{"detail": "duplicate execution wrapper", "reference": {"record_id": "return-a"}}],
                "delegated_instruction": {"availability": "available", "stage_work_information": "change only A; not B"},
                "delegated_instruction_exact_prompt": "duplicated full prompt",
                "orchestration_exchange": {"injection": "duplicate", "child_return": "FAIL; later verification UNRUN"},
                "orchestra_decisions": [{"kind": "AcceptedForReview", "rationale": "compile only"}],
                "code_change_set": {"files": [{"path": "a.rs", "hunks": [{"text": "if !ready { return; }"}]}]},
                "review_finding_set": {"outcome": "findings", "findings": ["keep negation"]},
                "stage8_check_matrix": {"outcome": "unrun"}
            }]
        });
        let original = packet["attempts"][0].clone();
        compact_reporter_attempt(&mut packet["attempts"][0], 1);
        for field in [
            "source_record_ids",
            "delegated_instruction",
            "orchestra_decisions",
            "code_change_set",
            "review_finding_set",
            "stage8_check_matrix",
        ] {
            assert_eq!(packet["attempts"][0][field], original[field]);
        }
        assert_eq!(
            packet["attempts"][0]["orchestration_exchange"]["child_return"],
            original["orchestration_exchange"]["child_return"]
        );
        let body = concat!(
            "XAVI_STAGE9_DEVELOPER_PRESENTATIONS_V3\nFORMAT_IDENTIFIER\txavi.developer-presentation.v3\n",
            "LOCALE\tko-KR\nPRESENTATION\nENTRY\t1\nTRANSFORMATION_STATUS\tUNAVAILABLE\n",
            "ONE_LINE_SUMMARY_KO\t-\nWORK_PERFORMED_KO\t-\nRATIONALE_KO\t-\nRESULT_AND_IMPACT_KO\t-\n",
            "VERIFICATION_KO\t-\nREMAINING_AND_NEXT_KO\t-\nUNAVAILABLE_REASON\tFAIL; verification UNRUN\n",
            "END_PRESENTATION\nXAVI_STAGE9_DEVELOPER_PRESENTATIONS_END_V3"
        );
        let output = || {
            Stage9DeveloperPresentationReturn::Compact(
                Stage9CompactPresentationSequenceV3::decode(body.as_bytes()).unwrap(),
            )
        };
        let freeze = |packet: &serde_json::Value| {
            FrozenStage9ReporterInput::new(
                Stage9ReporterContractVersion::V3,
                STAGE9_REPORTER_INPUT_FORMAT_V3,
                packet.to_string(),
            )
            .unwrap()
        };
        let sequence = freeze(&packet).bind_presentations(output()).unwrap();
        let mut narrative = packet.clone();
        narrative["format_identifier"] = serde_json::json!(STAGE9_REPORTER_INPUT_FORMAT_V4);
        compact_reporter_narrative(&mut narrative["attempts"][0]);
        let freeze_narrative = |packet: &serde_json::Value| {
            FrozenStage9ReporterInput::new(Stage9ReporterContractVersion::V4,
                STAGE9_REPORTER_INPUT_FORMAT_V4, packet.to_string()).unwrap()
        };
        assert_eq!(freeze_narrative(&narrative).bind_presentations(output()).unwrap(), sequence);
        let entry = sequence.into_entries().pop().unwrap();
        assert_eq!(entry.report_input_key(), "first:segment-a");
        assert_eq!(entry.source_record_ids(), ["return-a", "judgment-a"]);
        let presentation = entry
            .into_developer_presentation(vec![
                observed(1, "return-a", "FAIL"),
                observed(2, "judgment-a", "verification UNRUN"),
            ])
            .unwrap();
        assert_eq!(presentation.unavailable_reason(), Some("FAIL; verification UNRUN"));
        for (field, bad) in [
            ("entry", serde_json::json!(2)),
            ("logical_cycle_id", serde_json::json!("other-cycle")),
            ("source_record_ids", serde_json::json!(["same", "same"])),
        ] {
            let mut changed = packet.clone();
            changed["attempts"][0][field] = bad;
            assert!(freeze(&changed).bind_presentations(output()).is_err());
            changed["format_identifier"] = serde_json::json!(STAGE9_REPORTER_INPUT_FORMAT_V4);
            assert!(freeze_narrative(&changed).bind_presentations(output()).is_err());
        }
        let mut missing = packet.clone();
        missing["attempts"] = serde_json::json!([]);
        assert!(freeze(&missing).bind_presentations(output()).is_err());
        packet["attempts"][0]["entry"] = serde_json::json!(1);
        assert!(
            Stage9CompactPresentationSequenceV3::decode(
                body.replace("ENTRY\t1", "ENTRY\t1\nENTRY\t1").as_bytes()
            )
            .is_err()
        );
    }

    #[test]
    fn adoption_verification_accepts_the_exact_same_snapshot() {
        let expected = snapshot(vec![("cycle-a", anchor("cycle-a", 1, "unchanged-state"))]);
        let observed = snapshot(vec![("cycle-a", anchor("cycle-a", 1, "unchanged-state"))]);

        verify_adoption(&expected, &observed).unwrap();
    }

    #[test]
    fn adoption_verification_rejects_evidence_only_head_append() {
        let expected = snapshot(vec![("cycle-a", anchor("cycle-a", 1, "unchanged-state"))]);
        let observed = snapshot(vec![("cycle-a", anchor("cycle-a", 2, "unchanged-state"))]);

        let error = verify_adoption(&expected, &observed).unwrap_err();

        assert_eq!(
            error.kind(),
            ody_application::ports::cycle_catalog_reader::CycleCatalogReadErrorKind::Integrity
        );
        assert!(error.detail().contains("정확한 전체 싸이클 최신 상태가 변경됐습니다"));
    }

    #[test]
    fn adoption_verification_rejects_cycle_set_change() {
        let expected = snapshot(vec![("cycle-a", anchor("cycle-a", 1, "unchanged-state"))]);
        let observed = snapshot(vec![
            ("cycle-b", anchor("cycle-b", 1, "cycle-b-state")),
            ("cycle-a", anchor("cycle-a", 1, "unchanged-state")),
        ]);

        let error = verify_adoption(&expected, &observed).unwrap_err();

        assert!(error.detail().contains("정식 싸이클 집합"));
    }

    #[test]
    fn selected_version_freezes_matching_input_and_rejects_mismatch() {
        let child_return = observed(1, "return-8", "raw Stage 8 child return");
        let orchestra_judgment = observed(2, "judgment-8", "AcceptedForReport");
        let orchestra_rationale = observed(3, "judgment-rationale-8", "verified checks accepted");
        let exchange = OrchestrationExchange::new(
            unavailable("injection unavailable"),
            unavailable("pre hook unavailable"),
            unavailable("post hook unavailable"),
            unavailable("logical task unavailable"),
            unavailable("runtime identity unavailable"),
            child_return.clone(),
            orchestra_judgment.clone(),
            orchestra_rationale,
            unavailable("next decision unavailable"),
        );
        let attempts = vec![projection::Stage9ReporterAttemptEvidence {
            logical_cycle_id: "cycle-a".to_owned(),
            report_input_key: "first:segment-a".to_owned(),
            stage: ReportableStageV1::Stage8,
            attempt_sequence: NonZeroU64::new(1).unwrap(),
            source_evidence: vec![child_return, orchestra_judgment],
            followup_history: Vec::new(),
            delegated_instruction_exact_prompt: Some("exact delegated instruction".to_owned()),
            orchestration_exchange: Some(exchange),
            orchestra_decision: None,
            orchestra_decisions: Vec::new(),
            authority: None,
            delegated_instruction: None,
            code_change_set: None,
            review_finding_set: None,
            stage8_check_matrix: None,
        }];
        let cutoff = anchor("cycle-a", 8, "stage9-active");
        let history_cutoff = ProjectHistoryReportCutoff::new(
            NonZeroU64::new(3).unwrap(),
            Sha256Digest::of_payload(b"history-event"),
            Sha256Digest::of_payload(b"history-state"),
        );

        let encoded = encode_stage9_reporter_input(
            "cycle-a",
            &cutoff,
            history_cutoff,
            Stage9ReporterContractVersion::V1,
            &attempts,
        )
        .unwrap();
        let value: serde_json::Value = serde_json::from_str(encoded.serialized_handoff()).unwrap();

        assert_eq!(encoded.reporter_contract_version(), Stage9ReporterContractVersion::V1);
        assert_eq!(encoded.format_identifier(), STAGE9_REPORTER_INPUT_FORMAT_V1);
        assert_eq!(value["format_identifier"], "xavi.stage9-reporter-evidence.v1");
        assert_eq!(value["pre_reporter_boundary"]["canonical"]["record_id"], cutoff.record_id());
        assert_eq!(
            value["attempts"][0]["source_record_ids"],
            serde_json::json!(["return-8", "judgment-8"])
        );
        assert_eq!(
            value["attempts"][0]["orchestration_exchange"]["child_return"]["detail"],
            "raw Stage 8 child return"
        );
        assert_eq!(
            value["attempts"][0]["delegated_instruction_exact_prompt"],
            "exact delegated instruction"
        );
        assert_eq!(
            value["attempts"][0]["orchestration_exchange"]["orchestra_judgment"]["detail"],
            "AcceptedForReport"
        );
        assert_eq!(
            encoded,
            encode_stage9_reporter_input(
                "cycle-a",
                &cutoff,
                history_cutoff,
                Stage9ReporterContractVersion::V1,
                &attempts,
            )
            .unwrap()
        );

        let encoded_v2 = encode_stage9_reporter_input(
            "cycle-a",
            &cutoff,
            history_cutoff,
            Stage9ReporterContractVersion::V2,
            &attempts,
        )
        .unwrap();
        let value_v2: serde_json::Value =
            serde_json::from_str(encoded_v2.serialized_handoff()).unwrap();
        assert_eq!(encoded_v2.reporter_contract_version(), Stage9ReporterContractVersion::V2);
        assert_eq!(encoded_v2.format_identifier(), STAGE9_REPORTER_INPUT_FORMAT_V2);
        assert_eq!(value_v2["format_identifier"], STAGE9_REPORTER_INPUT_FORMAT_V2);
        assert!(value_v2["attempts"][0].get("orchestra_decisions").is_some());
        for (version, format, observed_sources) in [
            (Stage9ReporterContractVersion::V3, STAGE9_REPORTER_INPUT_FORMAT_V3, 2),
            (Stage9ReporterContractVersion::V4, STAGE9_REPORTER_INPUT_FORMAT_V4, 0),
        ] {
            let compact =
                encode_stage9_reporter_input("cycle-a", &cutoff, history_cutoff, version, &attempts)
                    .unwrap();
            let compact_value: serde_json::Value =
                serde_json::from_str(compact.serialized_handoff()).unwrap();
            assert_eq!(compact.reporter_contract_version(), version);
            assert_eq!(compact.format_identifier(), format);
            assert_eq!(compact_value["entry_count"], 1);
            assert_eq!(compact_value["attempts"][0]["entry"], 1);
            assert_eq!(
                compact_value["attempts"][0]["source_record_ids"],
                value["attempts"][0]["source_record_ids"]
            );
            assert_eq!(
                compact_value["attempts"][0]["orchestration_exchange"]["child_return"],
                value["attempts"][0]["orchestration_exchange"]["child_return"]
            );
            assert_eq!(
                compact_value["attempts"][0]["source_evidence"].as_array().unwrap().len(),
                observed_sources
            );
        }
        validate_reporter_binding_values(
            Stage9ReporterContractVersion::V1,
            STAGE9_REPORTER_INPUT_FORMAT_V1,
            None,
            None,
            STAGE9_REPORTER_INPUT_FORMAT_V1,
        )
        .expect("historical V1 handoff remains valid without new binding lines");
        validate_reporter_binding_values(
            Stage9ReporterContractVersion::V2,
            STAGE9_REPORTER_INPUT_FORMAT_V2,
            Some("v2"),
            Some(STAGE9_REPORTER_INPUT_FORMAT_V2),
            STAGE9_REPORTER_INPUT_FORMAT_V2,
        )
        .expect("V2 handoff and frozen input should share one binding");
        assert!(
            validate_reporter_binding_values(
                Stage9ReporterContractVersion::V2,
                STAGE9_REPORTER_INPUT_FORMAT_V2,
                Some("v1"),
                Some(STAGE9_REPORTER_INPUT_FORMAT_V1),
                STAGE9_REPORTER_INPUT_FORMAT_V2,
            )
            .is_err()
        );
        assert!(
            validate_reporter_binding_values(
                Stage9ReporterContractVersion::V2,
                STAGE9_REPORTER_INPUT_FORMAT_V1,
                Some("v2"),
                Some(STAGE9_REPORTER_INPUT_FORMAT_V2),
                STAGE9_REPORTER_INPUT_FORMAT_V2,
            )
            .is_err()
        );
        assert!(
            FrozenStage9ReporterInput::new(
                Stage9ReporterContractVersion::V2,
                STAGE9_REPORTER_INPUT_FORMAT_V1,
                encoded_v2.serialized_handoff(),
            )
            .is_err()
        );
        assert!(
            FrozenStage9ReporterInput::new(
                Stage9ReporterContractVersion::V2,
                STAGE9_REPORTER_INPUT_FORMAT_V2,
                encoded.serialized_handoff(),
            )
            .is_err()
        );
    }

    #[test]
    fn first_class_reporter_attempts_excludes_recovery_after_cutoff_and_truncates_predecessor() {
        let cutoff_order = NonZeroU64::new(88).unwrap();
        let owner_sequence =
            assembly::reporter_cutoff_owner_sequence([(1, 1), (2, 40), (3, 92)], cutoff_order)
                .unwrap();
        assert_eq!(owner_sequence, 2);

        let all_segments = ["earlier", "predecessor", "recovery"];
        let earlier = assembly::reporter_segment_scope(1, 1, owner_sequence, cutoff_order);
        let predecessor = assembly::reporter_segment_scope(2, 40, owner_sequence, cutoff_order);
        let recovery = assembly::reporter_segment_scope(3, 92, owner_sequence, cutoff_order);

        assert_eq!(earlier, assembly::ReporterSegmentScope::FullContext);
        assert_eq!(earlier.resolver_segments(&all_segments, 1), Some(all_segments.as_slice()));
        assert_eq!(predecessor, assembly::ReporterSegmentScope::CutoffOwner);
        assert_eq!(predecessor.resolver_segments(&all_segments, 1), Some(&all_segments[..=1]));
        assert_eq!(recovery, assembly::ReporterSegmentScope::Excluded);
        assert_eq!(recovery.resolver_segments(&all_segments, 1), None);
    }
}
