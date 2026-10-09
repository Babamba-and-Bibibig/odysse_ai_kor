//! Formal Stage 9 preparation and exact recovery helpers.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::num::NonZeroU64;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ody_application::ports::project_history_store::ProjectHistoryReader;
use ody_application::services::project_report_catalog_service::{
    ProjectDevelopmentReportService, ProjectOverviewService, ProjectReportCatalogService,
};
use ody_domain::canonical_close::{
    ReportArtifactEvidence, ReportArtifactKind, ReportCloseEvidence, Stage9PublicationBinding,
};
use ody_domain::canonical_delegation::{ResultReceivedUnjudged, Stage9ReporterContractVersion};
use ody_domain::canonical_evidence::Sha256Digest;
use ody_domain::project_history::{
    CanonicalAnchorV1, ProjectHistoryLifecycleV1, ProjectHistoryStateV1, Stage9ArtifactSetV1,
    Stage9PublicationInputV1,
};
use ody_domain::project_report::{ProjectDevelopmentReport, ProjectOverview};
use ody_evidence_db::ProjectHistoryStoreFactory;
use ody_report_frontend::ProjectDevelopmentReportRenderer;
use ody_report_runtime::content_addressed_report::{
    ContentAddressedProjectReportStore, ProjectReportFileExpectations, ProjectReportPublicationId,
};
use ody_report_runtime::project_cycle_catalog_reader::{
    FrozenStage9ReporterInput, ProjectCycleCatalogReader, ProjectDevelopmentReportReader,
    ProjectHistoryOverviewReader,
};
use ody_report_runtime::project_report_runtime::{
    ProjectReportDataBundle, PublishedProjectReport,
};

type Stage9Result<T> = Result<T, Box<dyn Error + Send + Sync>>;

static NEXT_REPORTER_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

mod inputs;
use inputs::publication_inputs;

/// Fully verified pending artifact result produced only by the formal Stage 9 caller.
pub(super) struct PreparedStage9Publication {
    pub(super) published: PublishedProjectReport,
    pub(super) input_snapshot_hash: ody_domain::canonical_evidence::Sha256Digest,
    pub(super) artifact_set: Stage9ArtifactSetV1,
}

pub(super) struct CanonicalPublicationOpenRequest {
    pub(super) report_root: PathBuf,
    pub(super) publication_id: ProjectReportPublicationId,
    pub(super) expected: ProjectReportFileExpectations,
}

/// Exact new-reservation reporter handoff kept bound to the version and format selected before
/// freezing. Stored reservation replay bypasses this value and reuses its durable injection bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreparedStage9ReporterHandoff {
    reporter_contract_version: Stage9ReporterContractVersion,
    format_identifier: String,
    stage_work_input: String,
}

impl PreparedStage9ReporterHandoff {
    pub(crate) const fn reporter_contract_version(&self) -> Stage9ReporterContractVersion {
        self.reporter_contract_version
    }

    pub(crate) fn format_identifier(&self) -> &str {
        &self.format_identifier
    }

    pub(crate) fn stage_work_input(&self) -> &str {
        &self.stage_work_input
    }
}

/// Freezes Stage 1 through Stage 8 evidence into one verified cycle-local reporter handoff file.
pub(super) fn prepare_reporter_handoff(
    bootstrap_root: &Path,
    project_root: &Path,
    triggering_cycle_id: &str,
    attempt_sequence: NonZeroU64,
    canonical_cutoff: &CanonicalAnchorV1,
    reporter_contract_version: Stage9ReporterContractVersion,
) -> Stage9Result<PreparedStage9ReporterHandoff> {
    let reader = ProjectDevelopmentReportReader::open(bootstrap_root, project_root)?
        .with_evidence_payload_filter(
            ody_project_system::codex_return_source::filtered_evidence_payload,
        );
    let reporter_input = reader.freeze_stage9_reporter_input(
        triggering_cycle_id,
        canonical_cutoff,
        reporter_contract_version,
    )?;
    if reporter_input.reporter_contract_version() != reporter_contract_version {
        return Err("확정된 Stage 9 보고 담당 입력이 요청한 계약 버전을 변경했습니다".into());
    }
    materialize_reporter_handoff(
        bootstrap_root,
        triggering_cycle_id,
        attempt_sequence,
        canonical_cutoff,
        &reporter_input,
    )
}

fn materialize_reporter_handoff(
    bootstrap_root: &Path,
    triggering_cycle_id: &str,
    attempt_sequence: NonZeroU64,
    canonical_cutoff: &CanonicalAnchorV1,
    reporter_input: &FrozenStage9ReporterInput,
) -> Stage9Result<PreparedStage9ReporterHandoff> {
    require_safe_cycle_component(triggering_cycle_id)?;
    let canonical_bootstrap_root = fs::canonicalize(bootstrap_root)?;
    let ody_root = require_plain_directory(&canonical_bootstrap_root.join(".xavi"))?;
    let cycles_root = require_plain_directory(&ody_root.join("cycles"))?;
    let cycle_root = require_plain_directory(&cycles_root.join(triggering_cycle_id))?;
    if cycle_root.parent() != Some(cycles_root.as_path()) {
        return Err("Stage 9 보고 담당 입력 디렉터리가 정식 싸이클의 직속 하위 경로가 아닙니다".into());
    }

    let contents = format!(
        "# Ody Stage 9 보고 담당 입력\n\n`XAVI_STAGE9_REPORTER_INPUT_FILE_V1`\n\nStage 9 보고 담당 반환을 작성하기 전에 이 파일을 처음부터 끝까지 읽으세요. 아래의 정확히 한정된 Stage 1부터 Stage 8까지의 근거 JSON만 사용하세요. 이 파일을 수정하거나 포함되지 않은 근거를 추정하지 마세요.\n\n## 정확히 한정된 근거 JSON\n\n<!-- XAVI_STAGE9_REPORTER_JSON_BEGIN -->\n{}\n<!-- XAVI_STAGE9_REPORTER_JSON_END -->\n",
        reporter_input.serialized_handoff(),
    );
    let contents = contents.into_bytes();
    let content_sha256 = Sha256Digest::of_payload(&contents);
    let file_name = format!("stage9-reporter-input-{content_sha256}.md");
    let handoff_path = cycle_root.join(&file_name);

    let (temp_path, mut temp_file) = loop {
        let temp_sequence = NEXT_REPORTER_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temp_file_name = format!(".{file_name}.tmp-{}-{temp_sequence}", std::process::id());
        let temp_path = cycle_root.join(temp_file_name);
        match OpenOptions::new().read(true).write(true).create_new(true).open(&temp_path) {
            Ok(file) => break (temp_path, file),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    };

    let publish_result = (|| -> Stage9Result<(PathBuf, u64)> {
        temp_file.write_all(&contents)?;
        temp_file.sync_all()?;

        let temp_metadata = temp_file.metadata()?;
        if !temp_metadata.file_type().is_file() {
            return Err("Stage 9 보고 담당 입력의 임시 인계가 일반 파일이 아닙니다".into());
        }
        let expected_byte_length = u64::try_from(contents.len())
            .map_err(|_| "Stage 9 보고 담당 입력의 바이트 길이가 지원 범위를 초과합니다")?;
        temp_file.seek(SeekFrom::Start(0))?;
        let mut temp_readback = Vec::new();
        temp_file.read_to_end(&mut temp_readback)?;
        if temp_readback != contents
            || temp_metadata.len() != expected_byte_length
            || Sha256Digest::of_payload(&temp_readback) != content_sha256
        {
            return Err(
                "Stage 9 보고 담당 입력 재조회가 임시 인계와 다릅니다".into()
            );
        }

        let temp_path_metadata = fs::symlink_metadata(&temp_path)?;
        if temp_path_metadata.file_type().is_symlink() || !temp_path_metadata.file_type().is_file()
        {
            return Err(
                "Stage 9 보고 담당 입력의 임시 인계는 심볼릭 링크가 아닌 일반 파일 하나여야 합니다"
                    .into(),
            );
        }
        let canonical_temp_path = fs::canonicalize(&temp_path)?;
        if canonical_temp_path.parent() != Some(cycle_root.as_path())
            || canonical_temp_path.file_name() != temp_path.file_name()
        {
            return Err(
                "Stage 9 보고 담당 입력의 임시 인계가 정식 싸이클의 직속 하위 경로가 아닙니다"
                    .into(),
            );
        }

        match fs::hard_link(&temp_path, &handoff_path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }

        let metadata = fs::symlink_metadata(&handoff_path)?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            return Err("Stage 9 보고 담당 입력은 심볼릭 링크가 아닌 일반 파일 하나여야 합니다".into());
        }
        let canonical_handoff_path = fs::canonicalize(&handoff_path)?;
        if canonical_handoff_path.parent() != Some(cycle_root.as_path())
            || canonical_handoff_path.file_name().and_then(|value| value.to_str())
                != Some(file_name.as_str())
        {
            return Err("Stage 9 보고 담당 입력이 정식 싸이클의 직속 하위 경로가 아닙니다".into());
        }
        let readback = fs::read(&canonical_handoff_path)?;
        let readback_byte_length = u64::try_from(readback.len())
            .map_err(|_| "Stage 9 보고 담당 입력의 바이트 길이가 지원 범위를 초과합니다")?;
        if readback != contents
            || readback_byte_length != metadata.len()
            || Sha256Digest::of_payload(&readback) != content_sha256
        {
            return Err(
                "Stage 9 보고 담당 입력 재조회가 파일 인계와 다릅니다".into()
            );
        }
        Ok((canonical_handoff_path, readback_byte_length))
    })();
    drop(temp_file);
    let _ = fs::remove_file(&temp_path);
    let (canonical_handoff_path, readback_byte_length) = publish_result?;

    let handoff_path_text =
        canonical_handoff_path.to_str().ok_or("Stage 9 보고 담당 입력 경로가 올바른 UTF-8이 아닙니다")?;
    let reporter_contract_version = reporter_input.reporter_contract_version();
    let version_wire_value = match reporter_contract_version {
        Stage9ReporterContractVersion::V1 => "v1",
        Stage9ReporterContractVersion::V2 => "v2",
        Stage9ReporterContractVersion::V3 => "v3",
        Stage9ReporterContractVersion::V4 => "v4",
    };
    let format_identifier = reporter_input.format_identifier();
    let stage_work_input = format!(
        "XAVI_STAGE9_REPORTER_FILE_HANDOFF_V1\n\
         ROLE_STARTER_PATH\tody_doc/sub_agent/report/starter.md\n\
         REPORTER_CONTRACT_VERSION\t{version_wire_value}\n\
         REPORTER_INPUT_FORMAT_IDENTIFIER\t{format_identifier}\n\
         REPORTER_INPUT_FILE_PATH\t{handoff_path_text}\n\
         REPORTER_INPUT_FILE_SHA256\t{content_sha256}\n\
         REPORTER_INPUT_FILE_BYTE_LENGTH\t{}\n\
         LOGICAL_CYCLE_ID\t{triggering_cycle_id}\n\
         STAGE9_ATTEMPT_SEQUENCE\t{}\n\
         ACCEPTED_STAGE8_CUTOFF_PREFIX_SHA256\t{}\n\
         REQUIRED_ACTION\t역할 시작 지침과 보고 담당 입력 파일을 빠짐없이 읽으세요. 버전·형식·경로·SHA-256·바이트 길이·싸이클·시도·기준점이 다르면 보고하지 말고 중단하세요.\n",
        readback_byte_length,
        attempt_sequence.get(),
        canonical_cutoff.prefix_digest(),
    );
    validate_prepared_reporter_handoff(
        reporter_contract_version,
        format_identifier,
        &stage_work_input,
    )?;
    Ok(PreparedStage9ReporterHandoff {
        reporter_contract_version,
        format_identifier: format_identifier.to_owned(),
        stage_work_input,
    })
}

fn validate_prepared_reporter_handoff(
    reporter_contract_version: Stage9ReporterContractVersion,
    format_identifier: &str,
    stage_work_input: &str,
) -> Stage9Result<()> {
    let expected_version = match reporter_contract_version {
        Stage9ReporterContractVersion::V1 => "v1",
        Stage9ReporterContractVersion::V2 => "v2",
        Stage9ReporterContractVersion::V3 => "v3",
        Stage9ReporterContractVersion::V4 => "v4",
    };
    let version_values = stage_work_input
        .lines()
        .filter_map(|line| line.strip_prefix("REPORTER_CONTRACT_VERSION\t"))
        .collect::<Vec<_>>();
    let format_values = stage_work_input
        .lines()
        .filter_map(|line| line.strip_prefix("REPORTER_INPUT_FORMAT_IDENTIFIER\t"))
        .collect::<Vec<_>>();
    if version_values.len() != 1
        || version_values.first().copied() != Some(expected_version)
        || format_values.len() != 1
        || format_values.first().copied() != Some(format_identifier)
    {
        return Err(
            "준비된 Stage 9 보고 담당 요청이 확정된 버전 연결과 다릅니다".into()
        );
    }
    Ok(())
}

fn require_plain_directory(path: &Path) -> Stage9Result<PathBuf> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
        return Err(format!(
            "Stage 9 보고 담당 입력의 상위 경로가 일반 디렉터리가 아닙니다: {}",
            path.display()
        )
        .into());
    }
    let canonical = fs::canonicalize(path)?;
    if canonical != path {
        return Err(
            format!("Stage 9 보고 담당 입력의 상위 경로가 정식 경로가 아닙니다: {}", path.display()).into()
        );
    }
    Ok(canonical)
}

fn require_safe_cycle_component(value: &str) -> Stage9Result<()> {
    let mut components = Path::new(value).components();
    if value.trim().is_empty()
        || value != value.trim()
        || value.contains(['/', '\\', '\0'])
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        || !matches!(components.next(), Some(Component::Normal(component)) if component.to_str() == Some(value))
        || components.next().is_some()
    {
        return Err("Stage 9 보고 담당 싸이클 식별 정보가 안전한 단일 경로 요소가 아닙니다".into());
    }
    Ok(())
}

/// Builds deterministic bytes and prepares one immutable content-addressed publication.
pub(super) fn prepare(
    bootstrap_root: &Path,
    project_root: &Path,
    triggering_cycle_id: &str,
    canonical_cutoff: CanonicalAnchorV1,
    reporter_result: &ResultReceivedUnjudged,
) -> Stage9Result<PreparedStage9Publication> {
    let reader = ProjectDevelopmentReportReader::open(bootstrap_root, project_root)?
        .with_evidence_payload_filter(
            ody_project_system::codex_return_source::filtered_evidence_payload,
        );
    let adoption = reader.freeze_current_boundary(triggering_cycle_id, canonical_cutoff)?;
    let report = ProjectDevelopmentReportService::new(reader).build(&adoption, reporter_result)?;
    let overview_reader = ProjectHistoryOverviewReader::open(bootstrap_root, project_root)?;
    let overview = ProjectOverviewService::new(overview_reader).build()?;
    let catalog_reader = ProjectCycleCatalogReader::open(bootstrap_root)?
        .with_evidence_payload_filter(
            ody_project_system::codex_return_source::filtered_evidence_payload,
        );
    let catalog = ProjectReportCatalogService::new(catalog_reader).build(overview.project_id())?;
    let (project_id, lifecycle) = read_history(bootstrap_root, project_root, triggering_cycle_id)?;
    require_same_history_cutoff(&report, &lifecycle)?;
    require_overview_membership(&report, &overview, &project_id, triggering_cycle_id)?;
    let inputs = publication_inputs(&report, &lifecycle)?;
    let input_snapshot_hash = lifecycle.derive_stage9_input_snapshot_hash(&inputs)?;
    let rendered = ProjectDevelopmentReportRenderer.render(&report, &overview, &catalog)?;
    let frontend = rendered.frontend_identity();
    let bundle = ProjectReportDataBundle::new(
        rendered.report_json(),
        frontend.shell_sha256(),
        frontend.styles_sha256(),
        frontend.script_sha256(),
        frontend.asset_version(),
    )?;
    let publication_id =
        lifecycle.derive_stage9_publication_id(&inputs, rendered.asset_version())?;
    let publication_id = ProjectReportPublicationId::parse(&publication_id)?;
    let runtime_session_id = completion_session_id(lifecycle.state(), triggering_cycle_id)?;
    let store = ContentAddressedProjectReportStore::for_cycle(
        bootstrap_root,
        project_root,
        runtime_session_id,
        triggering_cycle_id,
    )?;
    let published = store.prepare(&publication_id, &bundle)?;
    let artifact_set = artifact_set(&published);
    if published.publication_id() != Some(publication_id.as_str()) {
        return Err("준비된 Stage 9 게시본 식별 정보가 정확한 수신과 다릅니다".into());
    }
    Ok(PreparedStage9Publication { published, input_snapshot_hash, artifact_set })
}

/// Reconstructs the immutable input set without rendering or writing report files.
pub(super) fn recover_inputs(
    bootstrap_root: &Path,
    project_root: &Path,
    triggering_cycle_id: &str,
    canonical_cutoff: CanonicalAnchorV1,
    reporter_result: &ResultReceivedUnjudged,
    binding: &Stage9PublicationBinding,
) -> Stage9Result<Vec<Stage9PublicationInputV1>> {
    let (_, lifecycle) = read_history(bootstrap_root, project_root, triggering_cycle_id)?;
    let reader = ProjectDevelopmentReportReader::open(bootstrap_root, project_root)?
        .with_evidence_payload_filter(
            ody_project_system::codex_return_source::filtered_evidence_payload,
        );
    let adoption = reader.freeze_current_boundary(triggering_cycle_id, canonical_cutoff.clone())?;
    let report = ProjectDevelopmentReportService::new(reader).build(&adoption, reporter_result)?;
    require_same_history_cutoff(&report, &lifecycle)?;
    let inputs = publication_inputs(&report, &lifecycle)?;
    if let Some(snapshot) = lifecycle
        .stage9_snapshots()
        .iter()
        .find(|snapshot| snapshot.publication_id() == binding.publication_id())
    {
        snapshot.validate_formal_live()?;
        if snapshot.triggering_cycle_id() != triggering_cycle_id
            || snapshot.report_close_anchor() != &canonical_cutoff
        {
            return Err(
                "저장된 Stage 9 게시본 상태가 요청한 싸이클 또는 기준점과 다릅니다".into(),
            );
        }
        if snapshot.input_snapshot_hash() != binding.input_snapshot_hash()
            || snapshot.artifact_set().aggregate_digest() != binding.artifact_set_hash()
            || snapshot.artifact_set().asset_version() != binding.asset_version()
            || snapshot.inputs() != inputs
        {
            return Err("저장된 Stage 9 게시본 상태가 정식 연결과 다릅니다".into());
        }
        return Ok(inputs);
    }

    if lifecycle.derive_stage9_input_snapshot_hash(&inputs)? != binding.input_snapshot_hash()
        || lifecycle.derive_stage9_publication_id(&inputs, binding.asset_version())?
            != binding.publication_id()
    {
        return Err("복구된 Stage 9 입력 집합이 정식 게시본 연결과 다릅니다".into());
    }
    Ok(inputs)
}

/// Opens one exact canonical-bound publication without rendering or writing.
pub(super) fn open_existing(
    bootstrap_root: &Path,
    report: &ReportCloseEvidence,
) -> Stage9Result<PublishedProjectReport> {
    let request = canonical_publication_open_request(bootstrap_root, report)?;
    let published = ContentAddressedProjectReportStore::open_existing_read_only(
        bootstrap_root,
        &request.report_root,
        &request.publication_id,
        request.expected,
    )?;
    let binding = report
        .publication()
        .ok_or("Stage 9 보고 마감에 내용 기반 게시본 연결이 없습니다")?;
    let stored = artifact_set(&published);
    if stored.aggregate_digest() != binding.artifact_set_hash() {
        return Err("기존 Stage 9 산출물 집합이 정식 연결과 다릅니다".into());
    }
    Ok(published)
}

pub(super) fn canonical_publication_open_request(
    bootstrap_root: &Path,
    report: &ReportCloseEvidence,
) -> Stage9Result<CanonicalPublicationOpenRequest> {
    let binding = report
        .publication()
        .ok_or("Stage 9 보고 마감에 내용 기반 게시본 연결이 없습니다")?;
    let publication_id = ProjectReportPublicationId::parse(binding.publication_id())?;
    let expected = expectations(report, binding.asset_version())?;
    let report_root = report_root_from_artifacts(
        bootstrap_root,
        report.cycle_id(),
        report.artifacts(),
        &publication_id,
    )?;
    Ok(CanonicalPublicationOpenRequest { report_root, publication_id, expected })
}

/// Reconstructs one exact historical open contract from its validated Project History snapshot.
pub(super) fn historical_publication_open_request(
    bootstrap_root: &Path,
    report: &ReportCloseEvidence,
    historical_artifact_set: &Stage9ArtifactSetV1,
) -> Stage9Result<CanonicalPublicationOpenRequest> {
    let binding = report
        .publication()
        .ok_or("Stage 9 보고 마감에 내용 기반 게시본 연결이 없습니다")?;
    if binding.artifact_set_hash() != historical_artifact_set.aggregate_digest()
        || binding.asset_version() != historical_artifact_set.asset_version()
    {
        return Err("과거 Stage 9 산출물 집합이 정식 연결과 다릅니다".into());
    }
    let publication_id = ProjectReportPublicationId::parse(binding.publication_id())?;
    let expected = historical_expectations(report.artifacts(), historical_artifact_set)?;
    let report_root = report_root_from_artifacts(
        bootstrap_root,
        report.cycle_id(),
        report.artifacts(),
        &publication_id,
    )?;
    Ok(CanonicalPublicationOpenRequest { report_root, publication_id, expected })
}

fn report_root_from_artifacts(
    bootstrap_root: &Path,
    triggering_cycle_id: &str,
    artifacts: &[ReportArtifactEvidence],
    publication_id: &ProjectReportPublicationId,
) -> Stage9Result<PathBuf> {
    let publication_root = if artifacts
        .iter()
        .any(|artifact| artifact.kind() == ReportArtifactKind::ReportDataJson)
    {
        let [artifact] = artifacts else {
            return Err("Stage 9 데이터 게시본에는 정확한 산출물 위치 하나가 필요합니다".into());
        };
        if artifact.kind() != ReportArtifactKind::ReportDataJson {
            return Err("Stage 9 데이터 게시본 산출물 종류가 report.json이 아닙니다".into());
        }
        let path = exact_artifact_path(artifact)?;
        let root =
            path.parent().ok_or("Stage 9 report.json 산출물에 게시본 디렉터리가 없습니다")?;
        if path != root.join("report.json") {
            return Err("Stage 9 report.json 산출물이 게시본의 직속 하위 파일이 아닙니다".into());
        }
        root.to_path_buf()
    } else {
        if artifacts.len() != ReportArtifactKind::CURRENT.len() {
            return Err("기존 Stage 9 게시본에는 정확한 네 파일 집합이 필요합니다".into());
        }
        let index = exact_artifact_path_for_kind(artifacts, ReportArtifactKind::IndexHtml)?;
        let manifest = exact_artifact_path_for_kind(artifacts, ReportArtifactKind::ManifestJson)?;
        let styles = exact_artifact_path_for_kind(artifacts, ReportArtifactKind::StylesCss)?;
        let script = exact_artifact_path_for_kind(artifacts, ReportArtifactKind::AppJs)?;
        let root = index.parent().ok_or("Stage 9 색인 산출물에 게시본 디렉터리가 없습니다")?;
        if index != root.join("index.html")
            || manifest != root.join("manifest.json")
            || styles != root.join("assets/styles.css")
            || script != root.join("assets/app.js")
        {
            return Err("기존 Stage 9 산출물 위치가 정확히 같은 배치를 공유하지 않습니다".into());
        }
        root.to_path_buf()
    };

    if publication_root.file_name().and_then(|value| value.to_str())
        != Some(publication_id.as_str())
    {
        return Err("Stage 9 산출물 게시본 디렉터리가 연결과 다릅니다".into());
    }
    let publications_root =
        publication_root.parent().ok_or("Stage 9 게시본에 publications 디렉터리가 없습니다")?;
    if publications_root.file_name().and_then(|value| value.to_str()) != Some("publications") {
        return Err("Stage 9 게시본이 publications의 직속 하위 경로가 아닙니다".into());
    }
    let report_root =
        publications_root.parent().ok_or("Stage 9 게시본에 보고서 루트가 없습니다")?.to_path_buf();
    require_matching_automatic_cycle(bootstrap_root, &report_root, triggering_cycle_id)?;
    Ok(report_root)
}

fn exact_artifact_path_for_kind(
    artifacts: &[ReportArtifactEvidence],
    kind: ReportArtifactKind,
) -> Stage9Result<PathBuf> {
    let mut matching = artifacts.iter().filter(|artifact| artifact.kind() == kind);
    let artifact = matching
        .next()
        .ok_or_else(|| format!("Stage 9 게시본에 {kind:?} 산출물 하나가 없습니다"))?;
    if matching.next().is_some() {
        return Err(format!("Stage 9 게시본에 {kind:?} 산출물이 중복됐습니다").into());
    }
    exact_artifact_path(artifact)
}

fn exact_artifact_path(artifact: &ReportArtifactEvidence) -> Stage9Result<PathBuf> {
    let path = PathBuf::from(artifact.location());
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err("Stage 9 산출물 위치가 정규화된 절대 경로 하나가 아닙니다".into());
    }
    Ok(path)
}

fn require_matching_automatic_cycle(
    bootstrap_root: &Path,
    report_root: &Path,
    triggering_cycle_id: &str,
) -> Stage9Result<()> {
    let sessions_root = bootstrap_root.join(".xavi/projects/project/sessions");
    let Ok(relative) = report_root.strip_prefix(&sessions_root) else {
        return Ok(());
    };
    let components = relative.components().collect::<Vec<_>>();
    let [
        Component::Normal(_runtime_session_id),
        Component::Normal(cycles),
        Component::Normal(cycle_id),
        Component::Normal(html_report),
    ] = components.as_slice()
    else {
        return Err("Stage 9 자동 산출물 루트의 세션·싸이클 배치가 올바르지 않습니다".into());
    };
    if *cycles != "cycles"
        || *html_report != "html-report"
        || cycle_id.to_str() != Some(triggering_cycle_id)
    {
        return Err("Stage 9 자동 산출물 루트가 해당 싸이클과 다릅니다".into());
    }
    Ok(())
}

pub(super) fn promote_current(
    bootstrap_root: &Path,
    published: &PublishedProjectReport,
    trusted_publication_ids: &[String],
) -> Stage9Result<()> {
    let store = ContentAddressedProjectReportStore::from_published(bootstrap_root, published)?;
    if let Some(current) = store.load_current_if_present()? {
        let current_id = current
            .publication_id()
            .ok_or("현재 게시본 포인터가 기존 형식의 보고서를 선택했습니다")?;
        if !trusted_publication_ids.iter().any(|trusted| trusted == current_id) {
            return Err("현재 게시본 포인터의 기준이 프로젝트 이력에 없습니다".into());
        }
    }
    store.promote_current(published)?;
    Ok(())
}

pub(super) fn completion_session_id<'a>(
    history: &'a ProjectHistoryStateV1,
    triggering_cycle_id: &str,
) -> Stage9Result<&'a str> {
    history
        .segments()
        .iter()
        .filter(|segment| segment.logical_cycle_id() == triggering_cycle_id)
        .max_by_key(|segment| segment.cycle_segment_sequence())
        .map(|segment| segment.runtime_session_id())
        .ok_or_else(|| "Stage 9를 발생시킨 싸이클에 프로젝트 이력 세션 구간이 없습니다".into())
}

pub(super) fn artifact_set(published: &PublishedProjectReport) -> Stage9ArtifactSetV1 {
    Stage9ArtifactSetV1::new(
        published.index_sha256(),
        published.manifest_sha256(),
        published.styles_sha256(),
        published.script_sha256(),
        published.asset_version(),
    )
}

fn expectations(
    report: &ReportCloseEvidence,
    asset_version: ody_domain::canonical_evidence::Sha256Digest,
) -> Stage9Result<ProjectReportFileExpectations> {
    if let Some(data) = report
        .artifacts()
        .iter()
        .find(|artifact| artifact.kind() == ReportArtifactKind::ReportDataJson)
    {
        if report.artifacts().len() != 1
            || data.published_hash() != Some(data.built_hash())
            || data.readback_hash() != Some(data.built_hash())
        {
            return Err("Stage 9 보고 데이터에 정확한 단일 산출물 재조회가 없습니다".into());
        }
        let frontend = ProjectDevelopmentReportRenderer::fixed_frontend().identity();
        if frontend.asset_version() != asset_version {
            return Err("Stage 9 고정 화면 버전이 정식 연결과 다릅니다".into());
        }
        return Ok(ProjectReportFileExpectations::data_only(
            frontend.shell_sha256(),
            data.built_hash(),
            frontend.styles_sha256(),
            frontend.script_sha256(),
            asset_version,
        ));
    }
    let hash = |kind| -> Stage9Result<_> {
        let artifact = report
            .artifacts()
            .iter()
            .find(|artifact| artifact.kind() == kind)
            .ok_or_else(|| format!("Stage 9 보고서에 필수 {kind:?} 산출물이 없습니다"))?;
        if artifact.published_hash() != Some(artifact.built_hash())
            || artifact.readback_hash() != Some(artifact.built_hash())
        {
            return Err(format!("Stage 9 {kind:?} 산출물에 정확한 해시 재조회가 없습니다").into());
        }
        Ok(artifact.built_hash())
    };
    Ok(ProjectReportFileExpectations::legacy_bundled(
        hash(ReportArtifactKind::IndexHtml)?,
        hash(ReportArtifactKind::ManifestJson)?,
        hash(ReportArtifactKind::StylesCss)?,
        hash(ReportArtifactKind::AppJs)?,
        asset_version,
    ))
}

fn historical_expectations(
    artifacts: &[ReportArtifactEvidence],
    historical_artifact_set: &Stage9ArtifactSetV1,
) -> Stage9Result<ProjectReportFileExpectations> {
    if let Some(data) =
        artifacts.iter().find(|artifact| artifact.kind() == ReportArtifactKind::ReportDataJson)
    {
        if artifacts.len() != ReportArtifactKind::DATA_ONLY_CURRENT.len()
            || data.published_hash() != Some(data.built_hash())
            || data.readback_hash() != Some(data.built_hash())
        {
            return Err(
                "과거 Stage 9 보고 데이터에 정확한 단일 산출물 재조회가 없습니다".into()
            );
        }
        if data.built_hash() != historical_artifact_set.manifest_sha256() {
            return Err(
                "과거 Stage 9 보고 데이터가 프로젝트 이력 상태 명세의 항목과 다릅니다"
                    .into(),
            );
        }
        return Ok(ProjectReportFileExpectations::data_only(
            historical_artifact_set.index_sha256(),
            historical_artifact_set.manifest_sha256(),
            historical_artifact_set.styles_sha256(),
            historical_artifact_set.script_sha256(),
            historical_artifact_set.asset_version(),
        ));
    }

    if artifacts.len() != ReportArtifactKind::CURRENT.len() {
        return Err("과거의 기존 Stage 9 게시본이 정확한 네 파일 집합이 아닙니다".into());
    }
    let exact_snapshot_hash = |kind, snapshot_hash| -> Stage9Result<_> {
        let mut matching = artifacts.iter().filter(|artifact| artifact.kind() == kind);
        let artifact = matching
            .next()
            .ok_or_else(|| format!("과거 Stage 9 보고서에 필수 {kind:?} 산출물이 없습니다"))?;
        if matching.next().is_some() {
            return Err(
                format!("과거 Stage 9 보고서에 {kind:?} 산출물이 중복됐습니다").into()
            );
        }
        if artifact.published_hash() != Some(artifact.built_hash())
            || artifact.readback_hash() != Some(artifact.built_hash())
        {
            return Err(
                format!("과거 Stage 9 {kind:?} 산출물에 정확한 해시 재조회가 없습니다").into()
            );
        }
        if artifact.built_hash() != snapshot_hash {
            return Err(format!(
                "과거 Stage 9 {kind:?} 산출물이 프로젝트 이력 상태와 다릅니다"
            )
            .into());
        }
        Ok(snapshot_hash)
    };
    Ok(ProjectReportFileExpectations::legacy_bundled(
        exact_snapshot_hash(ReportArtifactKind::IndexHtml, historical_artifact_set.index_sha256())?,
        exact_snapshot_hash(
            ReportArtifactKind::ManifestJson,
            historical_artifact_set.manifest_sha256(),
        )?,
        exact_snapshot_hash(
            ReportArtifactKind::StylesCss,
            historical_artifact_set.styles_sha256(),
        )?,
        exact_snapshot_hash(ReportArtifactKind::AppJs, historical_artifact_set.script_sha256())?,
        historical_artifact_set.asset_version(),
    ))
}

fn read_history(
    bootstrap_root: &Path,
    project_root: &Path,
    triggering_cycle_id: &str,
) -> Stage9Result<(String, ProjectHistoryLifecycleV1)> {
    ProjectCycleCatalogReader::open(bootstrap_root)?
        .with_evidence_payload_filter(
            ody_project_system::codex_return_source::filtered_evidence_payload,
        )
        .require_project_root_authority(triggering_cycle_id, project_root)?;
    let history_path = bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    let reader = ProjectHistoryStoreFactory::new().open_read_only(&history_path)?;
    let project_ids = reader.read_project_ids()?;
    let [project_id] = project_ids.as_slice() else {
        return Err("Stage 9에는 프로젝트 이력 식별 정보가 정확히 하나여야 합니다".into());
    };
    let lifecycle = reader.read_lifecycle(project_id)?;
    Ok((project_id.clone(), lifecycle))
}

fn require_same_history_cutoff(
    report: &ProjectDevelopmentReport,
    lifecycle: &ProjectHistoryLifecycleV1,
) -> Stage9Result<()> {
    let cutoff = report.history_cutoff();
    if report.project_id() != lifecycle.state().registered_project_id().unwrap_or("")
        || cutoff.order().get() != lifecycle.head_order()
        || cutoff.event_hash() != lifecycle.head_event_hash()
        || cutoff.state_hash() != lifecycle.head_state_hash()
    {
        return Err("보고 입력과 현재 프로젝트 이력 기준점이 다릅니다".into());
    }
    Ok(())
}

fn require_overview_membership(
    report: &ProjectDevelopmentReport,
    overview: &ProjectOverview,
    project_id: &str,
    triggering_cycle_id: &str,
) -> Stage9Result<()> {
    if overview.project_id() != project_id || report.project_id() != project_id {
        return Err("Stage 9 보고서와 프로젝트 개요가 다른 프로젝트에 속합니다".into());
    }
    if report.stage9_boundary().triggering_cycle_id() != triggering_cycle_id
        || !overview
            .logical_cycles()
            .iter()
            .any(|cycle| cycle.reference().logical_cycle_id() == triggering_cycle_id)
    {
        return Err("Stage 9를 발생시킨 싸이클이 프로젝트 개요에 포함되지 않습니다".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestRoot(PathBuf);

    impl TestRoot {
        fn new(label: &str) -> Self {
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("test clock must follow the Unix epoch")
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "ody-stage9-reporter-handoff-{label}-{}-{unique}",
                std::process::id()
            ));
            fs::create_dir(&root).expect("isolated Stage 9 reporter test root must be created");
            Self(
                fs::canonicalize(root)
                    .expect("isolated Stage 9 reporter test root must have one canonical path"),
            )
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn frozen_input(version: Stage9ReporterContractVersion) -> FrozenStage9ReporterInput {
        let format_identifier = match version {
            Stage9ReporterContractVersion::V1 => "xavi.stage9-reporter-evidence.v1",
            Stage9ReporterContractVersion::V2 => "xavi.stage9-reporter-evidence.v2",
            Stage9ReporterContractVersion::V3 => "xavi.stage9-reporter-evidence.v3",
            Stage9ReporterContractVersion::V4 => "xavi.stage9-reporter-evidence.v4",
        };
        let cutoff = CanonicalAnchorV1::new(
            "stage8-accepted",
            8,
            Sha256Digest::of_payload(b"envelope"),
            Sha256Digest::of_payload(b"after-state"),
            1,
            Sha256Digest::of_payload(b"accepted Stage 8 cutoff"),
        )
        .expect("test Stage 8 cutoff must be valid");
        FrozenStage9ReporterInput::new(
            version,
            format_identifier,
            serde_json::json!({
                "format_identifier": format_identifier,
                "triggering_logical_cycle_id": "cycle-7",
                "pre_reporter_boundary": {
                    "canonical": {
                        "record_id": cutoff.record_id(),
                        "cycle_order": cutoff.cycle_order(),
                        "envelope_hash": cutoff.envelope_hash().to_string(),
                        "after_state_hash": cutoff.after_state_hash().to_string(),
                        "prefix_digest_version": cutoff.prefix_digest_version(),
                        "prefix_digest": cutoff.prefix_digest().to_string(),
                    }
                },
                "attempts": [],
            })
            .to_string(),
        )
        .expect("test reporter input must bind its exact version")
    }

    #[test]
    fn stage9_reporter_handoff_materializes_cycle_local_file_and_replays_exact_bytes() {
        for version in [Stage9ReporterContractVersion::V1, Stage9ReporterContractVersion::V2,
            Stage9ReporterContractVersion::V3, Stage9ReporterContractVersion::V4] {
            assert_reporter_handoff_round_trip(version);
        }
    }

    fn assert_reporter_handoff_round_trip(version: Stage9ReporterContractVersion) {
        let root = TestRoot::new("exact-replay");
        let cycle_root = root.path().join(".xavi/cycles/cycle-7");
        fs::create_dir_all(&cycle_root).expect("cycle-local reporter directory must be created");
        let cutoff_digest = Sha256Digest::of_payload(b"accepted Stage 8 cutoff");
        let cutoff = CanonicalAnchorV1::new(
            "stage8-accepted",
            8,
            Sha256Digest::of_payload(b"envelope"),
            Sha256Digest::of_payload(b"after-state"),
            1,
            cutoff_digest,
        )
        .expect("test Stage 8 cutoff must be valid");
        let reporter_input = frozen_input(version);
        let attempt_sequence = NonZeroU64::new(9).expect("test attempt must be nonzero");

        let first = materialize_reporter_handoff(
            root.path(),
            "cycle-7",
            attempt_sequence,
            &cutoff,
            &reporter_input,
        )
        .expect("first Stage 9 reporter handoff must be materialized");
        let replay = materialize_reporter_handoff(
            root.path(),
            "cycle-7",
            attempt_sequence,
            &cutoff,
            &reporter_input,
        )
        .expect("exact Stage 9 reporter handoff replay must be accepted");

        assert_eq!(replay, first);
        let first_request = first.stage_work_input();
        assert_eq!(first.reporter_contract_version(), version);
        assert_eq!(first.format_identifier(), reporter_input.format_identifier());
        assert!(first_request.contains("XAVI_STAGE9_REPORTER_FILE_HANDOFF_V1"));
        assert!(
            first_request.contains("ROLE_STARTER_PATH\tody_doc/sub_agent/report/starter.md\n")
        );
        assert!(!first_request.contains("docs/agent/roles/"));
        assert!(
            first_request.contains(&format!("REPORTER_INPUT_FORMAT_IDENTIFIER\t{}", reporter_input.format_identifier()))
        );
        let mismatched_request = first_request.replace(
            reporter_input.format_identifier(),
            "xavi.stage9-reporter-evidence.invalid",
        );
        assert!(
            validate_prepared_reporter_handoff(
                version,
                reporter_input.format_identifier(),
                &mismatched_request,
            )
            .is_err()
        );
        let duplicate_request = format!("{first_request}REPORTER_CONTRACT_VERSION\tv1\n");
        assert!(
            validate_prepared_reporter_handoff(
                version,
                reporter_input.format_identifier(),
                &duplicate_request,
            )
            .is_err()
        );
        assert!(first_request.len() < 4_096);
        assert!(!first_request.contains(reporter_input.serialized_handoff()));
        assert!(
            first_request
                .contains(&format!("ACCEPTED_STAGE8_CUTOFF_PREFIX_SHA256\t{cutoff_digest}"))
        );
        let path_text = first_request
            .lines()
            .find_map(|line| line.strip_prefix("REPORTER_INPUT_FILE_PATH\t"))
            .expect("handoff must contain its exact absolute file path");
        let path = PathBuf::from(path_text);
        assert_eq!(path.parent(), Some(cycle_root.as_path()));
        let bytes = fs::read(&path).expect("reporter input handoff must have exact readback bytes");
        assert!(
            bytes
                .windows(reporter_input.serialized_handoff().len())
                .any(|window| window == reporter_input.serialized_handoff().as_bytes())
        );
        assert!(first_request.contains(&format!(
            "REPORTER_INPUT_FILE_SHA256\t{}",
            Sha256Digest::of_payload(&bytes)
        )));
        assert!(
            first_request.contains(&format!("REPORTER_INPUT_FILE_BYTE_LENGTH\t{}", bytes.len()))
        );

        fs::write(&path, b"tampered reporter input")
            .expect("test must be able to replace its owned reporter input");
        let error = materialize_reporter_handoff(
            root.path(),
            "cycle-7",
            attempt_sequence,
            &cutoff,
            &reporter_input,
        )
        .expect_err("a conflicting existing reporter input must fail closed");
        assert!(error.to_string().contains("exact readback differs"));
    }

    #[test]
    fn stage9_reporter_handoff_rejects_unsafe_cycle_components() {
        let root = TestRoot::new("unsafe-cycle-component");
        let cutoff = CanonicalAnchorV1::new(
            "stage8-accepted",
            8,
            Sha256Digest::of_payload(b"envelope"),
            Sha256Digest::of_payload(b"after-state"),
            1,
            Sha256Digest::of_payload(b"accepted Stage 8 cutoff"),
        )
        .expect("test Stage 8 cutoff must be valid");
        let attempt_sequence = NonZeroU64::new(9).expect("test attempt must be nonzero");
        let reporter_input = frozen_input(Stage9ReporterContractVersion::V2);

        for unsafe_cycle_id in ["", ".", "..", "../cycle-7", "cycle-7/child", " cycle-7"] {
            let error = materialize_reporter_handoff(
                root.path(),
                unsafe_cycle_id,
                attempt_sequence,
                &cutoff,
                &reporter_input,
            )
            .expect_err("an unsafe reporter cycle component must fail closed");
            assert!(error.to_string().contains("one safe path component"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn stage9_reporter_handoff_rejects_existing_final_symlink() {
        use std::os::unix::fs::symlink;

        let root = TestRoot::new("final-symlink");
        let cycle_root = root.path().join(".xavi/cycles/cycle-7");
        fs::create_dir_all(&cycle_root).expect("cycle-local reporter directory must be created");
        let cutoff = CanonicalAnchorV1::new(
            "stage8-accepted",
            8,
            Sha256Digest::of_payload(b"envelope"),
            Sha256Digest::of_payload(b"after-state"),
            1,
            Sha256Digest::of_payload(b"accepted Stage 8 cutoff"),
        )
        .expect("test Stage 8 cutoff must be valid");
        let attempt_sequence = NonZeroU64::new(9).expect("test attempt must be nonzero");
        let reporter_input = frozen_input(Stage9ReporterContractVersion::V2);

        let first = materialize_reporter_handoff(
            root.path(),
            "cycle-7",
            attempt_sequence,
            &cutoff,
            &reporter_input,
        )
        .expect("first Stage 9 reporter handoff must be materialized");
        let final_path = PathBuf::from(
            first
                .stage_work_input()
                .lines()
                .find_map(|line| line.strip_prefix("REPORTER_INPUT_FILE_PATH\t"))
                .expect("handoff must contain its exact absolute file path"),
        );
        fs::remove_file(&final_path).expect("test must remove its owned final handoff");
        let symlink_target = cycle_root.join("symlink-target");
        fs::write(&symlink_target, b"not the reporter input")
            .expect("test symlink target must be created");
        symlink(&symlink_target, &final_path).expect("test final symlink must be created");

        let error = materialize_reporter_handoff(
            root.path(),
            "cycle-7",
            attempt_sequence,
            &cutoff,
            &reporter_input,
        )
        .expect_err("an existing reporter final symlink must fail closed");
        assert!(error.to_string().contains("regular non-symlink file"));
    }

    #[test]
    fn canonical_artifact_location_selects_original_session_publication() {
        let bootstrap_root = Path::new("/bootstrap");
        let publication_id = ProjectReportPublicationId::from_digest(Sha256Digest::of_payload(
            b"session-a-publication",
        ));
        let report_root = bootstrap_root
            .join(".xavi/projects/project/sessions/session-a/cycles/cycle-7/html-report");
        let artifact_path =
            report_root.join("publications").join(publication_id.as_str()).join("report.json");
        let hash = Sha256Digest::of_payload(b"immutable report data");
        let artifacts = [ReportArtifactEvidence::new(
            ReportArtifactKind::ReportDataJson,
            artifact_path.to_str().expect("test path must be UTF-8"),
            hash,
            Some(hash),
            Some(hash),
        )
        .expect("test artifact must be valid")];

        assert_eq!(
            report_root_from_artifacts(bootstrap_root, "cycle-7", &artifacts, &publication_id,)
                .expect("canonical artifact location must retain its original session"),
            report_root
        );
        assert!(
            report_root_from_artifacts(
                bootstrap_root,
                "different-cycle",
                &artifacts,
                &publication_id,
            )
            .is_err()
        );
    }

    #[test]
    fn historical_data_only_expectations_accept_frontend_set_different_from_current_renderer() {
        let current_frontend = ProjectDevelopmentReportRenderer::fixed_frontend().identity();
        let report_data_hash = Sha256Digest::of_payload(b"historical report data");
        let historical_artifact_set = Stage9ArtifactSetV1::new(
            Sha256Digest::of_payload(b"historical shell"),
            report_data_hash,
            Sha256Digest::of_payload(b"historical styles"),
            Sha256Digest::of_payload(b"historical script"),
            Sha256Digest::of_payload(b"historical asset version"),
        );
        assert_ne!(historical_artifact_set.index_sha256(), current_frontend.shell_sha256());
        assert_ne!(historical_artifact_set.styles_sha256(), current_frontend.styles_sha256());
        assert_ne!(historical_artifact_set.script_sha256(), current_frontend.script_sha256());
        assert_ne!(historical_artifact_set.asset_version(), current_frontend.asset_version());
        let artifacts = [ReportArtifactEvidence::new(
            ReportArtifactKind::ReportDataJson,
            "/bootstrap/reports/publications/historical/report.json",
            report_data_hash,
            Some(report_data_hash),
            Some(report_data_hash),
        )
        .expect("historical report-data artifact must be valid")];

        let expected = historical_expectations(&artifacts, &historical_artifact_set)
            .expect("historical frontend identity must come from the snapshot");

        assert_eq!(
            expected,
            ProjectReportFileExpectations::data_only(
                historical_artifact_set.index_sha256(),
                historical_artifact_set.manifest_sha256(),
                historical_artifact_set.styles_sha256(),
                historical_artifact_set.script_sha256(),
                historical_artifact_set.asset_version(),
            )
        );
    }

    #[test]
    fn historical_data_only_expectations_reject_report_data_snapshot_mismatch() {
        let report_data_hash = Sha256Digest::of_payload(b"physical historical report data");
        let historical_artifact_set = Stage9ArtifactSetV1::new(
            Sha256Digest::of_payload(b"historical shell"),
            Sha256Digest::of_payload(b"different historical report data"),
            Sha256Digest::of_payload(b"historical styles"),
            Sha256Digest::of_payload(b"historical script"),
            Sha256Digest::of_payload(b"historical asset version"),
        );
        let artifacts = [ReportArtifactEvidence::new(
            ReportArtifactKind::ReportDataJson,
            "/bootstrap/reports/publications/historical/report.json",
            report_data_hash,
            Some(report_data_hash),
            Some(report_data_hash),
        )
        .expect("historical report-data artifact must be valid")];

        let error = historical_expectations(&artifacts, &historical_artifact_set)
            .expect_err("report-data drift from the snapshot manifest slot must fail closed");

        assert!(error.to_string().contains("differs from project-history snapshot manifest slot"));
    }
}
