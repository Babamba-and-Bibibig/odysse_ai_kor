//! Read-only Project History replay and cycle-local publication verification for Project Overview.

use std::path::{Path, PathBuf};

use ody_application::ports::cycle_catalog_reader::{
    CycleCatalogReadError, CycleCatalogReadErrorKind, CycleCatalogReadResult, ProjectOverviewReader,
};
use ody_application::ports::project_history_store::{
    ProjectHistoryReader, ProjectHistoryStoreError, ProjectHistoryStoreErrorKind,
};
use ody_domain::project_history::Stage9SnapshotV1;
use ody_domain::project_report::{
    ProjectOverview, ProjectOverviewPublicationInspection, ProjectReportValidationError,
};

use crate::content_addressed_report::{
    ContentAddressedProjectReportStore, ProjectReportFileExpectations, ProjectReportPublicationId,
};
use crate::project_report_runtime::ProjectReportRuntimeError;

use super::{
    ProjectCycleCatalogReader, integrity, rejected, require_direct_child, require_plain_directory,
    require_plain_file, unavailable,
};

/// BootstrapRoot-backed library reader for one ProjectRoot-owned history and frozen publication.
#[derive(Debug, Clone)]
pub struct ProjectHistoryOverviewReader {
    history_path: PathBuf,
    project_root: PathBuf,
    cycles: ProjectCycleCatalogReader,
    report_store: ContentAddressedProjectReportStore,
}

impl ProjectHistoryOverviewReader {
    /// Opens Bootstrap-owned Project History and report artifacts for one resolved ProjectRoot.
    ///
    /// This opens only the current/latest segment's exact canonical database for its durable
    /// ProjectRoot authority. It does not inventory unrelated cycles, consult a `current` pointer,
    /// render bytes, or bind a production caller.
    ///
    /// # Errors
    /// Returns a typed availability or rejected-boundary error when BootstrapRoot or Project
    /// History file is absent, symlinked, or outside its exact parent.
    pub fn open(
        bootstrap_root: impl AsRef<Path>,
        project_root: impl AsRef<Path>,
    ) -> CycleCatalogReadResult<Self> {
        let bootstrap_root = require_plain_directory(
            bootstrap_root.as_ref(),
            "BootstrapRoot",
            CycleCatalogReadErrorKind::Unavailable,
        )?;
        let ody_root = require_plain_directory(
            &bootstrap_root.join(".xavi"),
            "BootstrapRoot .xavi directory",
            CycleCatalogReadErrorKind::Unavailable,
        )?;
        require_direct_child(&bootstrap_root, &ody_root, "BootstrapRoot .xavi directory")?;
        let history_path = require_plain_file(
            &ody_root.join("bootstrap_history.sqlite3"),
            "project-history database",
        )?;
        require_direct_child(&ody_root, &history_path, "project-history database")?;
        let report_store = ContentAddressedProjectReportStore::new(&bootstrap_root)
            .map_err(report_store_boundary_error)?;
        let cycles = ProjectCycleCatalogReader::open(&bootstrap_root)?;
        Ok(Self {
            history_path,
            project_root: project_root.as_ref().to_path_buf(),
            cycles,
            report_store,
        })
    }

    fn read_lifecycle(
        &self,
    ) -> CycleCatalogReadResult<ody_domain::project_history::ProjectHistoryLifecycleV1> {
        let reader = ody_evidence_db::ProjectHistoryStoreFactory::new()
            .open_read_only(&self.history_path)
            .map_err(project_history_error)?;
        let project_ids = reader.read_project_ids().map_err(project_history_error)?;
        let [project_id] = project_ids.as_slice() else {
            return Err(integrity(format!(
                "Project History must contain exactly one project; observed {}",
                project_ids.len()
            )));
        };
        let lifecycle = reader.read_lifecycle(project_id).map_err(project_history_error)?;
        if lifecycle.state().registered_project_id() != Some(project_id.as_str()) {
            return Err(integrity(
                "Project History replayed lifecycle does not match its registered project",
            ));
        }
        let current_cycle_id = lifecycle
            .state()
            .segments()
            .last()
            .ok_or_else(|| integrity("Project History has no current or latest cycle segment"))?
            .logical_cycle_id();
        self.cycles.require_project_root_authority(current_cycle_id, &self.project_root)?;
        Ok(lifecycle)
    }
}

impl ProjectOverviewReader for ProjectHistoryOverviewReader {
    fn read_overview(&self) -> CycleCatalogReadResult<ProjectOverview> {
        let lifecycle = self.read_lifecycle()?;
        ProjectOverview::from_lifecycle(&lifecycle, |snapshot| {
            inspect_publication(&self.report_store, snapshot)
        })
        .map_err(overview_model_error)
    }
}

fn inspect_publication(
    store: &ContentAddressedProjectReportStore,
    snapshot: &Stage9SnapshotV1,
) -> ProjectOverviewPublicationInspection {
    let publication_id = match ProjectReportPublicationId::parse(snapshot.publication_id()) {
        Ok(publication_id) => publication_id,
        Err(_) => {
            return ProjectOverviewPublicationInspection::unavailable_noncanonical_publication_id();
        }
    };
    let artifacts = snapshot.artifact_set();
    let expected = ProjectReportFileExpectations::new(
        artifacts.index_sha256(),
        artifacts.manifest_sha256(),
        artifacts.styles_sha256(),
        artifacts.script_sha256(),
        artifacts.asset_version(),
    );
    match store.open_existing(&publication_id, expected) {
        Ok(receipt)
            if receipt.publication_id() == Some(snapshot.publication_id())
                && receipt.artifact_sha256() == artifacts.aggregate_digest() =>
        {
            ProjectOverviewPublicationInspection::available()
        }
        Ok(_) => ProjectOverviewPublicationInspection::unavailable_receipt_mismatch(),
        Err(error) => publication_failure_inspection(&error),
    }
}

fn publication_failure_inspection(
    error: &ProjectReportRuntimeError,
) -> ProjectOverviewPublicationInspection {
    match error {
        ProjectReportRuntimeError::InvalidInput(_) => {
            ProjectOverviewPublicationInspection::unavailable_invalid_expectation()
        }
        ProjectReportRuntimeError::UnsafePath(_) => {
            ProjectOverviewPublicationInspection::unavailable_unsafe_path()
        }
        ProjectReportRuntimeError::Integrity(_) => {
            ProjectOverviewPublicationInspection::unavailable_artifact_drift()
        }
        ProjectReportRuntimeError::Io(_) => {
            ProjectOverviewPublicationInspection::unavailable_missing_or_unreadable()
        }
        ProjectReportRuntimeError::Protocol(_) => {
            ProjectOverviewPublicationInspection::unavailable_verification_failure()
        }
    }
}

fn project_history_error(error: ProjectHistoryStoreError) -> CycleCatalogReadError {
    let kind = match error.kind() {
        ProjectHistoryStoreErrorKind::Storage => CycleCatalogReadErrorKind::Unavailable,
        ProjectHistoryStoreErrorKind::FirstAdmissionBundleConflict
        | ProjectHistoryStoreErrorKind::ConflictingReplay
        | ProjectHistoryStoreErrorKind::StaleHead
        | ProjectHistoryStoreErrorKind::IllegalTransition
        | ProjectHistoryStoreErrorKind::Integrity => CycleCatalogReadErrorKind::Integrity,
    };
    CycleCatalogReadError::new(kind, format!("Project History read failed: {error}"))
}

fn report_store_boundary_error(error: ProjectReportRuntimeError) -> CycleCatalogReadError {
    match error {
        ProjectReportRuntimeError::InvalidInput(_) | ProjectReportRuntimeError::UnsafePath(_) => {
            rejected(format!("project report store boundary was rejected: {error}"))
        }
        ProjectReportRuntimeError::Io(_) => {
            unavailable(format!("project report store boundary is unavailable: {error}"))
        }
        ProjectReportRuntimeError::Integrity(_) | ProjectReportRuntimeError::Protocol(_) => {
            integrity(format!("project report store boundary is inconsistent: {error}"))
        }
    }
}

fn overview_model_error(error: ProjectReportValidationError) -> CycleCatalogReadError {
    integrity(format!("Project Overview membership is invalid: {error}"))
}
