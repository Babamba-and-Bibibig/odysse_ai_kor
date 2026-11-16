//! Formal Stage 9 publication and persistent read-only trusted report presentation.

use std::error::Error;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::process::Command;

use ody_domain::canonical_close::{
    ReportArtifactKind, ReportCloseEvidence, Stage10ReportAccessObservationV1,
};
use ody_domain::canonical_delegation::{ResultReceivedUnjudged, Stage9ReporterContractVersion};
use ody_domain::canonical_evidence::Sha256Digest;
use ody_domain::project_history::{
    CanonicalAnchorV1, Stage9ArtifactSetV1, Stage9PublicationInputV1,
};
use ody_report_runtime::project_report_runtime::PublishedProjectReport;

mod evidence;
mod code_supplement;
mod server_lifecycle;
mod stage9;
mod trust;

pub(crate) use server_lifecycle::require_report_execution_environment;
pub(crate) use stage9::PreparedStage9ReporterHandoff;
pub(crate) use trust::operational_token_reader;

type CliResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

#[cfg(target_os = "linux")]
const PRIVATE_CHROME_PATHS: &[&str] = &[
    "/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium", "/usr/bin/chromium-browser",
];
#[cfg(not(target_os = "linux"))]
const PRIVATE_CHROME_PATHS: &[&str] = &["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"];

/// Readback-verified pending Stage 9 publication and its exact frozen inputs.
pub(crate) struct ProjectReportDelivery {
    pub(crate) published: PublishedProjectReport,
    input_snapshot_hash: Sha256Digest,
    artifact_set: Stage9ArtifactSetV1,
}

impl ProjectReportDelivery {
    /// Returns the deterministic publication identity.
    pub(crate) fn publication_id(&self) -> CliResult<&str> {
        self.published
            .publication_id()
            .ok_or_else(|| "formal Stage 9 receipt lacks a content-addressed identity".into())
    }

    /// Returns the complete ordered input snapshot hash.
    pub(crate) const fn input_snapshot_hash(&self) -> Sha256Digest {
        self.input_snapshot_hash
    }

    /// Returns the exact domain artifact set.
    pub(crate) const fn artifact_set(&self) -> &Stage9ArtifactSetV1 {
        &self.artifact_set
    }

    /// Returns the sole publication-specific data observation for canonical Stage 9 evidence.
    pub(crate) fn artifacts(&self) -> [(ReportArtifactKind, PathBuf, Sha256Digest); 1] {
        artifacts(&self.published)
    }
}

/// Runs the existing-only public report CLI.
pub(crate) fn run(command: &str, args: &[String]) -> CliResult<()> {
    match command {
        "supplement-code" => code_supplement::run(args),
        "project-build" => Err(
            "unrestricted project-build is disabled; only formal Stage 9 may prepare a publication"
                .into(),
        ),
        _ => server_lifecycle::run(command, args),
    }
}

/// Builds and exact-readback prepares one formal Stage 9 pending publication.
pub(crate) fn prepare_stage9(
    bootstrap_root: &Path,
    project_root: &Path,
    triggering_cycle_id: &str,
    canonical_cutoff: CanonicalAnchorV1,
    reporter_result: &ResultReceivedUnjudged,
) -> CliResult<ProjectReportDelivery> {
    let prepared = stage9::prepare(
        bootstrap_root,
        project_root,
        triggering_cycle_id,
        canonical_cutoff,
        reporter_result,
    )?;
    Ok(ProjectReportDelivery {
        published: prepared.published,
        input_snapshot_hash: prepared.input_snapshot_hash,
        artifact_set: prepared.artifact_set,
    })
}

/// Freezes the Stage 1 through Stage 8 packet and returns its verified file handoff.
pub(crate) fn prepare_stage9_reporter_handoff(
    bootstrap_root: &Path,
    project_root: &Path,
    triggering_cycle_id: &str,
    attempt_sequence: NonZeroU64,
    canonical_cutoff: &CanonicalAnchorV1,
    reporter_contract_version: Stage9ReporterContractVersion,
) -> CliResult<PreparedStage9ReporterHandoff> {
    stage9::prepare_reporter_handoff(
        bootstrap_root,
        project_root,
        triggering_cycle_id,
        attempt_sequence,
        canonical_cutoff,
        reporter_contract_version,
    )
}

/// Reconstructs the original input bytes for canonical-only or history-without-pointer recovery.
pub(crate) fn recover_stage9_inputs(
    bootstrap_root: &Path,
    project_root: &Path,
    triggering_cycle_id: &str,
    canonical_cutoff: CanonicalAnchorV1,
    reporter_result: &ResultReceivedUnjudged,
    binding: &ody_domain::canonical_close::Stage9PublicationBinding,
) -> CliResult<Vec<Stage9PublicationInputV1>> {
    stage9::recover_inputs(
        bootstrap_root,
        project_root,
        triggering_cycle_id,
        canonical_cutoff,
        reporter_result,
        binding,
    )
}

/// Opens exact files referenced by already-durable canonical Stage 9 evidence with zero writes.
pub(crate) fn open_existing_stage9(
    bootstrap_root: &Path,
    report: &ReportCloseEvidence,
) -> CliResult<PublishedProjectReport> {
    stage9::open_existing(bootstrap_root, report)
}

/// Promotes a fully cross-validated publication as the last mutation in the Stage 9 protocol.
pub(crate) fn promote_stage9(
    bootstrap_root: &Path,
    published: &PublishedProjectReport,
    trusted_publication_ids: &[String],
) -> CliResult<()> {
    stage9::promote_current(bootstrap_root, published, trusted_publication_ids)
}

/// Reconstructs the exact trusted `current` publication after Project History commit.
pub(crate) fn load_current_stage9(
    bootstrap_root: &Path,
    project_root: &Path,
    required_cycle_id: &str,
) -> CliResult<(PublishedProjectReport, Sha256Digest)> {
    let (trusted, pointer_sha256) = trust::load_current_with_pointer_sha256(
        bootstrap_root,
        project_root,
        Some(required_cycle_id),
    )?;
    Ok((trusted.published, pointer_sha256))
}

/// Exposes the verified Stage 9 selection after commit readback and before canonical Committed.
pub(crate) fn publish_stage9_selection(
    bootstrap_root: &Path,
    published: &PublishedProjectReport,
    pointer_sha256: Sha256Digest,
) -> CliResult<()> {
    ody_report_runtime::content_addressed_report::ContentAddressedProjectReportStore::from_published(
        bootstrap_root, published,
    )?.promote_project_current(published, pointer_sha256)?;
    Ok(())
}

/// Reconstructs exact trusted `current` plus pointer digest when current exists.
pub(crate) fn load_current_stage9_if_present(
    bootstrap_root: &Path,
    project_root: &Path,
    required_cycle_id: &str,
) -> CliResult<Option<(PublishedProjectReport, Sha256Digest)>> {
    let current = trust::load_current_with_pointer_sha256_if_present(
        bootstrap_root,
        project_root,
        Some(required_cycle_id),
    )?;
    Ok(current.map(|(trusted, pointer_sha256)| (trusted.published, pointer_sha256)))
}

/// Acquires the exact pre-FinalClose project-report endpoint without producing CLI output.
pub(crate) fn acquire_stage10_report_access(
    bootstrap_root: &Path,
    project_root: &Path,
    bootstrap_root_argument: &str,
    required_cycle_id: &str,
    expected_publication_id: &str,
    expected_current_pointer_sha256: Sha256Digest,
) -> CliResult<Stage10ReportAccessObservationV1> {
    server_lifecycle::acquire_stage10_report_access(
        bootstrap_root,
        project_root,
        bootstrap_root_argument,
        required_cycle_id,
        expected_publication_id,
        expected_current_pointer_sha256,
    )
}

/// Testable boundary for the sole allowed app-owned private browser launcher.
pub(crate) trait PrivateBrowserLauncher {
    fn launch_private(&self, url: &str) -> Result<(), String>;
}

struct ChromePrivateBrowserLauncher;

impl PrivateBrowserLauncher for ChromePrivateBrowserLauncher {
    fn launch_private(&self, url: &str) -> Result<(), String> {
        let executable = PRIVATE_CHROME_PATHS.iter().copied()
            .find(|path| Path::new(path).is_file()).unwrap_or(PRIVATE_CHROME_PATHS[0]);
        private_browser_command(executable, url)
            .spawn()
            .map(|_| ())
            .map_err(|error| format!("private Chrome/Chromium launch failed: {error}"))
    }
}

fn private_browser_command(executable: &str, url: &str) -> Command {
    let mut command = Command::new(executable);
    command.args(["--incognito", "--new-window", url]);
    command
}


/// BootstrapRoot-scoped report lifecycle guard held across rollback stop and artifact cleanup.
pub(crate) struct RollbackReportLifecycleGuard(server_lifecycle::ReportLifecycleGuard);

/// Acquires the report lifecycle boundary after hook rollback preflight succeeds.
pub(crate) fn lock_for_rollback(bootstrap_root: &Path) -> CliResult<RollbackReportLifecycleGuard> {
    Ok(RollbackReportLifecycleGuard(server_lifecycle::ReportLifecycleGuard::acquire(
        bootstrap_root,
    )?))
}

/// Stops the exact persistent report-server identity under the caller-held lifecycle guard.
pub(crate) fn stop_for_rollback_locked(
    bootstrap_root: &Path,
    guard: &RollbackReportLifecycleGuard,
) -> CliResult<()> {
    server_lifecycle::stop_for_rollback_locked(bootstrap_root, &guard.0)
}

/// Requires exact missing report-server state immediately before hook artifact cleanup.
pub(crate) fn require_stopped_for_rollback_locked(
    bootstrap_root: &Path,
    guard: &RollbackReportLifecycleGuard,
) -> CliResult<()> {
    server_lifecycle::require_stopped_for_rollback_locked(bootstrap_root, &guard.0)
}

fn artifacts(
    published: &PublishedProjectReport,
) -> [(ReportArtifactKind, PathBuf, Sha256Digest); 1] {
    [(
        ReportArtifactKind::ReportDataJson,
        published.report_data_path(),
        published.report_data_sha256(),
    )]
}

/// Host identity stays in project-system; report runtime consumes only verified facts.
pub(crate) fn terminal_control(root: &Path, cycle: &str) -> CliResult<Option<(bool, String)>> {
    use ody_project_system::project_codex_hooks::ProjectCodexHookManager;
    if !root.join(".xavi/codex-hooks/receipt.json").exists() { return Ok(None); }
    let manager = ProjectCodexHookManager::new(root)?;
    let target = manager.resolve_dispatch_target()?;
    if let Some(exit) = manager.read_operational_exit(target.installation_id(), cycle)? {
        return Ok(Some((exit.evidence["classification"] == "user_termination",
            format!("종료됨: {}. 종료 기록 {}. DB·History 후처리 및 외부 중단은 별도 확인 대상입니다.", exit.reason, exit.sha256()?))));
    }
    Ok(manager.user_stop_request_for_cycle(target.installation_id(), cycle)?.map(|request|
        (true, format!("사용자 종료됨. 종료 입력 {} 보존. 후속 공유 표시·DB·History·외부 중단은 미확인입니다.", request.request_id))))
}
