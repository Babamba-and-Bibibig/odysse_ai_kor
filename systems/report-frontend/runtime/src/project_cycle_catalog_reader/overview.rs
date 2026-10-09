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
            "BootstrapRoot .xavi 디렉터리",
            CycleCatalogReadErrorKind::Unavailable,
        )?;
        require_direct_child(&bootstrap_root, &ody_root, "BootstrapRoot .xavi 디렉터리")?;
        let history_path = require_plain_file(
            &ody_root.join("bootstrap_history.sqlite3"),
            "프로젝트 이력 데이터베이스",
        )?;
        require_direct_child(&ody_root, &history_path, "프로젝트 이력 데이터베이스")?;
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
                "프로젝트 이력에는 프로젝트가 정확히 하나여야 합니다; 관측 개수 {}",
                project_ids.len()
            )));
        };
        let lifecycle = reader.read_lifecycle(project_id).map_err(project_history_error)?;
        if lifecycle.state().registered_project_id() != Some(project_id.as_str()) {
            return Err(integrity(
                "프로젝트 이력의 재생된 수명주기가 등록된 프로젝트와 다릅니다",
            ));
        }
        let current_cycle_id = lifecycle
            .state()
            .segments()
            .last()
            .ok_or_else(|| integrity("프로젝트 이력에 현재 또는 최신 싸이클 구간이 없습니다"))?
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
    CycleCatalogReadError::new(kind, format!("프로젝트 이력 읽기 실패: {error}"))
}

fn report_store_boundary_error(error: ProjectReportRuntimeError) -> CycleCatalogReadError {
    match error {
        ProjectReportRuntimeError::InvalidInput(_) | ProjectReportRuntimeError::UnsafePath(_) => {
            rejected(format!("프로젝트 보고서 저장소 경계가 거부됐습니다: {error}"))
        }
        ProjectReportRuntimeError::Io(_) => {
            unavailable(format!("프로젝트 보고서 저장소 경계를 사용할 수 없습니다: {error}"))
        }
        ProjectReportRuntimeError::Integrity(_) | ProjectReportRuntimeError::Protocol(_) => {
            integrity(format!("프로젝트 보고서 저장소 경계가 일관되지 않습니다: {error}"))
        }
    }
}

fn overview_model_error(error: ProjectReportValidationError) -> CycleCatalogReadError {
    integrity(format!("프로젝트 개요 소속이 올바르지 않습니다: {error}"))
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    #[test]
    fn publication_failure_inspection_is_stable_and_does_not_expose_adapter_detail() {
        let integrity_error = ProjectReportRuntimeError::Integrity(
            "cycle-one-secret-path-and-drift-detail".to_owned(),
        );
        let missing_error = ProjectReportRuntimeError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            "cycle-two-secret-path",
        ));

        assert_eq!(
            publication_failure_inspection(&integrity_error),
            ProjectOverviewPublicationInspection::unavailable_artifact_drift()
        );
        assert_eq!(
            publication_failure_inspection(&missing_error),
            ProjectOverviewPublicationInspection::unavailable_missing_or_unreadable()
        );
    }
}
