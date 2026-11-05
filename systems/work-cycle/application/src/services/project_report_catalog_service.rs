//! Project-wide read-only report catalog use case.

use std::fmt;

use ody_domain::canonical_delegation::ResultReceivedUnjudged;
use ody_domain::project_report::{
    AdoptionSnapshot, ProjectDevelopmentReport, ProjectOverview, ProjectReportCatalog,
    ProjectReportValidationError,
};

use crate::ports::cycle_catalog_reader::{
    CycleCatalogReadError, CycleCatalogReadErrorKind, CycleCatalogReadResult, CycleCatalogReader,
    ProjectOverviewReader, Stage9ReportReader,
};

/// Builds one deterministic project catalog from a read-only cycle source.
pub struct ProjectReportCatalogService {
    reader: Box<dyn CycleCatalogReader>,
}

impl ProjectReportCatalogService {
    /// Creates the use case from its read-only outbound port.
    #[must_use]
    pub fn new(reader: impl CycleCatalogReader + 'static) -> Self {
        Self { reader: Box::new(reader) }
    }

    /// Reads all cycles and validates one deterministic catalog.
    ///
    /// # Errors
    ///
    /// Returns a reader failure or a provider-neutral catalog validation error.
    pub fn build(
        &self,
        project_id: impl Into<String>,
    ) -> ProjectReportCatalogResult<ProjectReportCatalog> {
        let cycles = self.reader.read_cycles()?;
        Ok(ProjectReportCatalog::new(project_id, cycles)?)
    }
}

/// Reads one validated Stage 9 hierarchy at an exact whole-cycle adoption snapshot.
pub struct ProjectDevelopmentReportService {
    reader: Box<dyn Stage9ReportReader>,
}

impl ProjectDevelopmentReportService {
    /// Creates the use case from its exact-adoption read-only port.
    #[must_use]
    pub fn new(reader: impl Stage9ReportReader + 'static) -> Self {
        Self { reader: Box::new(reader) }
    }

    /// Delegates the exact adoption snapshot and returns the validated report unchanged.
    ///
    /// # Errors
    ///
    /// Returns the reader's typed availability, integrity, or rejection failure.
    pub fn build(
        &self,
        adoption: &AdoptionSnapshot,
        accepted_stage9_result: &ResultReceivedUnjudged,
    ) -> CycleCatalogReadResult<ProjectDevelopmentReport> {
        let injection = accepted_stage9_result.bound().reservation().injection();
        let (reporter_contract_version, stored_reporter_format_identifier, stored_reporter_handoff) =
            require_bound_reporter_contract(
                accepted_stage9_result.stage9_reporter_contract_version(),
                injection.work_information(),
                injection.stage_work_input(),
            )?;
        let developer_presentations =
            accepted_stage9_result.stage9_presentation_return().map_err(|error| {
                CycleCatalogReadError::new(
                    CycleCatalogReadErrorKind::Integrity,
                    format!("accepted Stage 9 reporter output is invalid: {error}"),
                )
            })?;
        self.reader.read_report(
            adoption,
            reporter_contract_version,
            stored_reporter_format_identifier,
            stored_reporter_handoff,
            developer_presentations,
        )
    }
}

fn require_bound_reporter_contract<'a>(
    version: Option<ody_domain::canonical_delegation::Stage9ReporterContractVersion>,
    stored_reporter_format_identifier: &'a str,
    stored_reporter_handoff: &'a str,
) -> CycleCatalogReadResult<(
    ody_domain::canonical_delegation::Stage9ReporterContractVersion,
    &'a str,
    &'a str,
)> {
    let version = version.ok_or_else(|| {
        CycleCatalogReadError::new(
            CycleCatalogReadErrorKind::Integrity,
            "accepted Stage 9 reporter result has no exact bound contract version",
        )
    })?;
    if stored_reporter_format_identifier.trim().is_empty()
        || stored_reporter_handoff.trim().is_empty()
    {
        return Err(CycleCatalogReadError::new(
            CycleCatalogReadErrorKind::Integrity,
            "accepted Stage 9 reporter result has no stored format or handoff binding",
        ));
    }
    Ok((version, stored_reporter_format_identifier, stored_reporter_handoff))
}


/// Reads one Project History-backed overview without activating a renderer, CLI, or server.
pub struct ProjectOverviewService {
    reader: Box<dyn ProjectOverviewReader>,
}

impl ProjectOverviewService {
    /// Creates the library use case from its read-only outbound port.
    #[must_use]
    pub fn new(reader: impl ProjectOverviewReader + 'static) -> Self {
        Self { reader: Box::new(reader) }
    }

    /// Returns the reader's validated overview unchanged.
    ///
    /// # Errors
    /// Returns the reader's typed project-history availability, integrity, or rejection failure.
    pub fn build(&self) -> CycleCatalogReadResult<ProjectOverview> {
        self.reader.read_overview()
    }
}

/// Project report catalog use-case failure.
#[derive(Debug)]
pub enum ProjectReportCatalogError {
    /// The read-only cycle source failed.
    Reader(CycleCatalogReadError),
    /// The provider-neutral catalog was internally inconsistent.
    Validation(ProjectReportValidationError),
}

impl From<CycleCatalogReadError> for ProjectReportCatalogError {
    fn from(error: CycleCatalogReadError) -> Self {
        Self::Reader(error)
    }
}

impl From<ProjectReportValidationError> for ProjectReportCatalogError {
    fn from(error: ProjectReportValidationError) -> Self {
        Self::Validation(error)
    }
}

impl fmt::Display for ProjectReportCatalogError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reader(error) => write!(formatter, "project cycle catalog read failed: {error}"),
            Self::Validation(error) => {
                write!(formatter, "project report catalog is invalid: {error}")
            }
        }
    }
}

impl std::error::Error for ProjectReportCatalogError {}

/// Result returned by the project report catalog use case.
pub type ProjectReportCatalogResult<T> = Result<T, ProjectReportCatalogError>;
