//! Formal Stage 9 preparation and exact recovery helpers.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::num::NonZeroU64;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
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

/// No file is created until the protected dispatch has begun execution.
pub(crate) struct ReporterFilePlan {
    pub(crate) handoff: PreparedStage9ReporterHandoff,
    path: PathBuf,
    contents: Vec<u8>,
    hash: Sha256Digest,
}

pub(crate) struct ReporterDispatchInput {
    pub(crate) file: ReporterFilePlan,
    history: ody_domain::project_report::ProjectHistoryReportCutoff,
    projected: ody_domain::project_report::ProjectHistoryReportCutoff,
}

impl ReporterDispatchInput {
    pub(crate) fn needs_reconciliation(&self) -> bool {
        self.projected != self.history
    }
    pub(crate) fn check_history(
        &self,
        root: &Path,
        after_reconciliation: bool,
    ) -> Stage9Result<()> {
        let current = super::trust::read_single_project_lifecycle(root)?;
        let cutoff = if after_reconciliation { self.projected } else { self.history };
        if cutoff.order().get() != current.head_order()
            || cutoff.event_hash() != current.head_event_hash()
            || cutoff.state_hash() != current.head_state_hash()
        {
            return Err("report history changed after preparation".into());
        }
        Ok(())
    }
}

pub(crate) fn plan_reporter_dispatch(
    bootstrap_root: &Path,
    project_root: &Path,
    triggering_cycle_id: &str,
    attempt_sequence: NonZeroU64,
    canonical_cutoff: &CanonicalAnchorV1,
    version: Stage9ReporterContractVersion,
) -> Stage9Result<ReporterDispatchInput> {
    let reader = ProjectDevelopmentReportReader::open(bootstrap_root, project_root)?
        .with_evidence_payload_filter(
            ody_project_system::codex_return_source::filtered_evidence_payload,
        );
    let (frozen, history, projected) = reader.freeze_dispatch_input(
        triggering_cycle_id,
        canonical_cutoff,
        version,
        attempt_sequence,
    )?;
    let file = plan_reporter_file(
        bootstrap_root,
        triggering_cycle_id,
        attempt_sequence,
        canonical_cutoff,
        &frozen,
    )?;
    Ok(ReporterDispatchInput { file, history, projected })
}



fn plan_reporter_file(
    bootstrap_root: &Path,
    triggering_cycle_id: &str,
    attempt_sequence: NonZeroU64,
    canonical_cutoff: &CanonicalAnchorV1,
    reporter_input: &FrozenStage9ReporterInput,
) -> Stage9Result<ReporterFilePlan> {
    require_safe_cycle_component(triggering_cycle_id)?;
    let canonical_bootstrap_root = fs::canonicalize(bootstrap_root)?;
    let ody_root = require_plain_directory(&canonical_bootstrap_root.join(".xavi"))?;
    let cycles_root = require_plain_directory(&ody_root.join("cycles"))?;
    let cycle_root = require_plain_directory(&cycles_root.join(triggering_cycle_id))?;
    if cycle_root.parent() != Some(cycles_root.as_path()) {
        return Err("Stage 9 reporter input directory is not a canonical direct cycle child".into());
    }

    let contents = format!(
        "# Ody Stage 9 Reporter Input\n\n\
         `XAVI_STAGE9_REPORTER_INPUT_FILE_V1`\n\n\
         Read this file from beginning to end before producing the Stage 9 reporter return. \
         Use only the exact bounded Stage 1 through Stage 8 evidence JSON below. Do not modify \
         this file or infer evidence that it does not contain.\n\n\
         ## Exact bounded evidence JSON\n\n\
         <!-- XAVI_STAGE9_REPORTER_JSON_BEGIN -->\n\
         {}\n\
         <!-- XAVI_STAGE9_REPORTER_JSON_END -->\n",
        reporter_input.serialized_handoff(),
    );
    let contents = contents.into_bytes();
    let content_sha256 = Sha256Digest::of_payload(&contents);
    let file_name = format!("stage9-reporter-input-{content_sha256}.md");
    let handoff_path = cycle_root.join(&file_name);

    let handoff_path_text =
        handoff_path.to_str().ok_or("Stage 9 reporter input path is not valid UTF-8")?;
    let readback_byte_length = contents.len();
    let reporter_contract_version = reporter_input.reporter_contract_version();
    let version_wire_value = match reporter_contract_version {
        Stage9ReporterContractVersion::V1 => "v1",
        Stage9ReporterContractVersion::V2 => "v2",
        Stage9ReporterContractVersion::V3 => "v3",
        Stage9ReporterContractVersion::V4 => "v4",
        Stage9ReporterContractVersion::V5 => "v5",
        Stage9ReporterContractVersion::V6 => "v6",
        Stage9ReporterContractVersion::V7 => "v7",
        Stage9ReporterContractVersion::V8 => "v8",
        Stage9ReporterContractVersion::V9 => "v9",
        Stage9ReporterContractVersion::V10 => "v10",
        Stage9ReporterContractVersion::V11 => "v11",
    };
    let format_identifier = reporter_input.format_identifier();
    let cutoff_field = reporter_contract_version.cutoff_field();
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
         {cutoff_field}\t{}\n\
         REQUIRED_ACTION\tRead the role starter and reporter input file completely; stop without reporting if version, format, path, SHA-256, byte length, cycle, attempt, or cutoff differs.\n",
        readback_byte_length,
        attempt_sequence.get(),
        canonical_cutoff.prefix_digest(),
    );
    validate_prepared_reporter_handoff(
        reporter_contract_version,
        format_identifier,
        &stage_work_input,
    )?;
    Ok(ReporterFilePlan {
        path: handoff_path,
        contents,
        hash: content_sha256,
        handoff: PreparedStage9ReporterHandoff {
            reporter_contract_version,
            format_identifier: format_identifier.to_owned(),
            stage_work_input,
        },
    })
}

impl ReporterFilePlan {
pub(crate) fn publish(&self) -> Stage9Result<()> {
    let handoff_path=&self.path;
    let cycle_root=require_plain_directory(handoff_path.parent().ok_or("missing report parent")?)?;
    if cycle_root!=handoff_path.parent().unwrap() {return Err("report parent changed".into());}
    let file_name=handoff_path.file_name().and_then(|v|v.to_str()).ok_or("invalid report file name")?;
    let contents=self.contents.as_slice();
    let content_sha256=self.hash;
    let (temp_path, mut temp_file) = loop {
        let temp_sequence = NEXT_REPORTER_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temp_file_name = format!(".{file_name}.tmp-{}-{temp_sequence}", std::process::id());
        let temp_path = cycle_root.join(temp_file_name);
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        match options.open(&temp_path) {
            Ok(file) => break (temp_path, file),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    };

    let publish_result = (|| -> Stage9Result<()> {
        temp_file.write_all(contents)?;
        temp_file.sync_all()?;

        let temp_metadata = temp_file.metadata()?;
        if !temp_metadata.file_type().is_file() {
            return Err("Stage 9 reporter input temporary handoff is not a regular file".into());
        }
        temp_file.seek(SeekFrom::Start(0))?;
        if !verify_file_bytes(&mut temp_file, contents, content_sha256)? {
            return Err(
                "Stage 9 reporter input exact readback differs from its temporary handoff".into()
            );
        }

        let temp_path_metadata = fs::symlink_metadata(&temp_path)?;
        if temp_path_metadata.file_type().is_symlink() || !temp_path_metadata.file_type().is_file()
        {
            return Err(
                "Stage 9 reporter input temporary handoff must be one regular non-symlink file"
                    .into(),
            );
        }
        let canonical_temp_path = fs::canonicalize(&temp_path)?;
        if canonical_temp_path.parent() != Some(cycle_root.as_path())
            || canonical_temp_path.file_name() != temp_path.file_name()
        {
            return Err(
                "Stage 9 reporter input temporary handoff is not the canonical direct cycle child"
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
            return Err("Stage 9 reporter input must be one regular non-symlink file".into());
        }
        let canonical_handoff_path = fs::canonicalize(&handoff_path)?;
        if canonical_handoff_path.parent() != Some(cycle_root.as_path())
            || canonical_handoff_path.file_name().and_then(|value| value.to_str())
                != Some(file_name)
        {
            return Err("Stage 9 reporter input is not the canonical direct cycle child".into());
        }
        let mut published = fs::File::open(&canonical_handoff_path)?;
        if !verify_file_bytes(&mut published, contents, content_sha256)? {
            return Err(
                "Stage 9 reporter input exact readback differs from its file handoff".into()
            );
        }
        fs::File::open(&cycle_root)?.sync_all()?;
        Ok(())
    })();
    drop(temp_file);
    let _ = fs::remove_file(&temp_path);
    publish_result
}
}

/// Verify the actual file at each publication boundary without duplicating the packet in memory.
fn verify_file_bytes(
    file: &mut fs::File,
    contents: &[u8],
    hash: Sha256Digest,
) -> Stage9Result<bool> {
    use sha2::{Digest, Sha256};
    if file.metadata()?.len() != u64::try_from(contents.len())? {
        return Ok(false);
    }
    let mut buffer = [0_u8; 32 * 1024];
    let mut digest = Sha256::new();
    for expected in contents.chunks(buffer.len()) {
        let read = &mut buffer[..expected.len()];
        file.read_exact(read)?;
        if read != expected {
            return Ok(false);
        }
        digest.update(read);
    }
    Ok(file.read(&mut buffer[..1])? == 0 && digest.finalize().as_slice() == hash.as_bytes())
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
        Stage9ReporterContractVersion::V5 => "v5",
        Stage9ReporterContractVersion::V6 => "v6",
        Stage9ReporterContractVersion::V7 => "v7",
        Stage9ReporterContractVersion::V8 => "v8",
        Stage9ReporterContractVersion::V9 => "v9",
        Stage9ReporterContractVersion::V10 => "v10",
        Stage9ReporterContractVersion::V11 => "v11",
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
            "prepared Stage 9 reporter request differs from its frozen version binding".into()
        );
    }
    Ok(())
}

fn require_plain_directory(path: &Path) -> Stage9Result<PathBuf> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
        return Err(format!(
            "Stage 9 reporter input parent is not a plain directory: {}",
            path.display()
        )
        .into());
    }
    let canonical = fs::canonicalize(path)?;
    if canonical != path {
        return Err(
            format!("Stage 9 reporter input parent is not canonical: {}", path.display()).into()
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
        return Err("Stage 9 reporter cycle identity is not one safe path component".into());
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
    let catalog_reader = ProjectCycleCatalogReader::open(bootstrap_root)?.with_terminal_control_reader(crate::project_report_entrypoint::terminal_control)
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
        return Err("prepared Stage 9 publication identity differs from its exact receipt".into());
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
                "stored Stage 9 publication snapshot differs from requested cycle or cutoff".into(),
            );
        }
        if snapshot.input_snapshot_hash() != binding.input_snapshot_hash()
            || snapshot.artifact_set().aggregate_digest() != binding.artifact_set_hash()
            || snapshot.artifact_set().asset_version() != binding.asset_version()
            || snapshot.inputs() != inputs
        {
            return Err("stored Stage 9 publication snapshot differs from canonical binding".into());
        }
        return Ok(inputs);
    }

    if lifecycle.derive_stage9_input_snapshot_hash(&inputs)? != binding.input_snapshot_hash()
        || lifecycle.derive_stage9_publication_id(&inputs, binding.asset_version())?
            != binding.publication_id()
    {
        return Err("recovered Stage 9 input set differs from canonical publication binding".into());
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
        .ok_or("Stage 9 report close lacks its content-addressed publication binding")?;
    let stored = artifact_set(&published);
    if stored.aggregate_digest() != binding.artifact_set_hash() {
        return Err("existing Stage 9 artifact set differs from canonical binding".into());
    }
    Ok(published)
}

pub(super) fn canonical_publication_open_request(
    bootstrap_root: &Path,
    report: &ReportCloseEvidence,
) -> Stage9Result<CanonicalPublicationOpenRequest> {
    let binding = report
        .publication()
        .ok_or("Stage 9 report close lacks its content-addressed publication binding")?;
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
        .ok_or("Stage 9 report close lacks its content-addressed publication binding")?;
    if binding.artifact_set_hash() != historical_artifact_set.aggregate_digest()
        || binding.asset_version() != historical_artifact_set.asset_version()
    {
        return Err("historical Stage 9 artifact set differs from canonical binding".into());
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
            return Err("Stage 9 data publication must have one exact artifact location".into());
        };
        if artifact.kind() != ReportArtifactKind::ReportDataJson {
            return Err("Stage 9 data publication artifact kind is not report.json".into());
        }
        let path = exact_artifact_path(artifact)?;
        let root =
            path.parent().ok_or("Stage 9 report.json artifact has no publication directory")?;
        if path != root.join("report.json") {
            return Err("Stage 9 report.json artifact is not the direct publication child".into());
        }
        root.to_path_buf()
    } else {
        if artifacts.len() != ReportArtifactKind::CURRENT.len() {
            return Err("Stage 9 legacy publication must have the exact four-file set".into());
        }
        let index = exact_artifact_path_for_kind(artifacts, ReportArtifactKind::IndexHtml)?;
        let manifest = exact_artifact_path_for_kind(artifacts, ReportArtifactKind::ManifestJson)?;
        let styles = exact_artifact_path_for_kind(artifacts, ReportArtifactKind::StylesCss)?;
        let script = exact_artifact_path_for_kind(artifacts, ReportArtifactKind::AppJs)?;
        let root = index.parent().ok_or("Stage 9 index artifact has no publication directory")?;
        if index != root.join("index.html")
            || manifest != root.join("manifest.json")
            || styles != root.join("assets/styles.css")
            || script != root.join("assets/app.js")
        {
            return Err("Stage 9 legacy artifact locations do not share one exact layout".into());
        }
        root.to_path_buf()
    };

    if publication_root.file_name().and_then(|value| value.to_str())
        != Some(publication_id.as_str())
    {
        return Err("Stage 9 artifact publication directory differs from its binding".into());
    }
    let publications_root =
        publication_root.parent().ok_or("Stage 9 publication has no publications directory")?;
    if publications_root.file_name().and_then(|value| value.to_str()) != Some("publications") {
        return Err("Stage 9 publication is not a direct publications child".into());
    }
    let report_root =
        publications_root.parent().ok_or("Stage 9 publication has no report root")?.to_path_buf();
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
        .ok_or_else(|| format!("Stage 9 publication lacks one {kind:?} artifact"))?;
    if matching.next().is_some() {
        return Err(format!("Stage 9 publication contains duplicate {kind:?} artifacts").into());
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
        return Err("Stage 9 artifact location is not one absolute normalized path".into());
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
        return Err("Stage 9 automatic artifact root has an invalid session/cycle layout".into());
    };
    if *cycles != "cycles"
        || *html_report != "html-report"
        || cycle_id.to_str() != Some(triggering_cycle_id)
    {
        return Err("Stage 9 automatic artifact root differs from its triggering cycle".into());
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
            .ok_or("current publication pointer selected a legacy report")?;
        if !trusted_publication_ids.iter().any(|trusted| trusted == current_id) {
            return Err("current publication pointer is not anchored by project history".into());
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
        .ok_or_else(|| "triggering Stage 9 cycle has no Project History session segment".into())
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
            return Err("Stage 9 report data lacks exact single-artifact readback".into());
        }
        let frontend = ProjectDevelopmentReportRenderer::fixed_frontend().identity();
        if frontend.asset_version() != asset_version {
            return Err("Stage 9 fixed frontend version differs from canonical binding".into());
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
            .ok_or_else(|| format!("Stage 9 report lacks required {kind:?} artifact"))?;
        if artifact.published_hash() != Some(artifact.built_hash())
            || artifact.readback_hash() != Some(artifact.built_hash())
        {
            return Err(format!("Stage 9 {kind:?} artifact lacks exact hash readback").into());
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
                "historical Stage 9 report data lacks exact single-artifact readback".into()
            );
        }
        if data.built_hash() != historical_artifact_set.manifest_sha256() {
            return Err(
                "historical Stage 9 report data differs from project-history snapshot manifest slot"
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
        return Err("historical Stage 9 legacy publication is not the exact four-file set".into());
    }
    let exact_snapshot_hash = |kind, snapshot_hash| -> Stage9Result<_> {
        let mut matching = artifacts.iter().filter(|artifact| artifact.kind() == kind);
        let artifact = matching
            .next()
            .ok_or_else(|| format!("historical Stage 9 report lacks required {kind:?} artifact"))?;
        if matching.next().is_some() {
            return Err(
                format!("historical Stage 9 report contains duplicate {kind:?} artifacts").into()
            );
        }
        if artifact.published_hash() != Some(artifact.built_hash())
            || artifact.readback_hash() != Some(artifact.built_hash())
        {
            return Err(
                format!("historical Stage 9 {kind:?} artifact lacks exact hash readback").into()
            );
        }
        if artifact.built_hash() != snapshot_hash {
            return Err(format!(
                "historical Stage 9 {kind:?} artifact differs from project-history snapshot"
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
    ProjectCycleCatalogReader::open(bootstrap_root)?.with_terminal_control_reader(crate::project_report_entrypoint::terminal_control)
        .with_evidence_payload_filter(
            ody_project_system::codex_return_source::filtered_evidence_payload,
        )
        .require_project_root_authority(triggering_cycle_id, project_root)?;
    let history_path = bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    let reader = ProjectHistoryStoreFactory::new().open_read_only(&history_path)?;
    let project_ids = reader.read_project_ids()?;
    let [project_id] = project_ids.as_slice() else {
        return Err("Stage 9 requires exactly one project-history identity".into());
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
        return Err("report input and current project-history cutoff differ".into());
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
        return Err("Stage 9 report and Project Overview belong to different projects".into());
    }
    if report.stage9_boundary().triggering_cycle_id() != triggering_cycle_id
        || !overview
            .logical_cycles()
            .iter()
            .any(|cycle| cycle.reference().logical_cycle_id() == triggering_cycle_id)
    {
        return Err("triggering Stage 9 cycle is absent from Project Overview membership".into());
    }
    Ok(())
}
