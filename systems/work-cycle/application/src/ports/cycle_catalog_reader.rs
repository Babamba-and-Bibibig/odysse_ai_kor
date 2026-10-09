//! Read-only port for project-level formal-cycle report entries.

use std::fmt;

use ody_domain::project_report::{
    AdoptionSnapshot, CycleReportSummary, ProjectDevelopmentReport, ProjectOverview,
    Stage9DeveloperPresentationReturn,
};
use ody_domain::canonical_delegation::Stage9ReporterContractVersion;

/// Read-only source of already validated cycle report summaries.
pub trait CycleCatalogReader: Send + Sync {
    /// Reads every formal cycle without filtering terminal, interrupted, blocked, or incomplete
    /// entries.
    ///
    /// # Errors
    ///
    /// Returns a typed availability, integrity, or input rejection error. Implementations must not
    /// mutate canonical evidence while reading.
    fn read_cycles(&self) -> CycleCatalogReadResult<Vec<CycleReportSummary>>;
}

/// Read-only source of one exact Stage 9 project-development report.
pub trait Stage9ReportReader: Send + Sync {
    /// Reads the validated hierarchy only while every adopted canonical cycle remains exact.
    ///
    /// # Errors
    ///
    /// Returns a typed availability, integrity, or input rejection error. Implementations must not
    /// mutate canonical or project-history evidence while reading.
    fn read_report(
        &self,
        adoption: &AdoptionSnapshot,
        reporter_contract_version: Stage9ReporterContractVersion,
        stored_reporter_format_identifier: &str,
        stored_reporter_handoff: &str,
        developer_presentations: Stage9DeveloperPresentationReturn,
    ) -> CycleCatalogReadResult<ProjectDevelopmentReport>;
}

/// Read-only source of one Project History-backed library overview.
pub trait ProjectOverviewReader: Send + Sync {
    /// Reads the complete registered project/session/cycle/segment hierarchy and independently
    /// classifies each frozen Stage 9 publication artifact set.
    ///
    /// # Errors
    /// Returns a typed whole-read error only when Project History, its membership, or the project
    /// boundary cannot be opened and replayed consistently. One publication artifact failure must
    /// remain inside that cycle's overview availability node.
    fn read_overview(&self) -> CycleCatalogReadResult<ProjectOverview>;
}

/// Stable classification of a project cycle catalog read failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CycleCatalogReadErrorKind {
    /// The project or its evidence source is unavailable.
    Unavailable,
    /// Stored identity, ordering, schema, or exact evidence failed validation.
    Integrity,
    /// The requested project boundary was rejected.
    Rejected,
}

/// Read-only cycle catalog adapter failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CycleCatalogReadError {
    kind: CycleCatalogReadErrorKind,
    detail: String,
}

impl CycleCatalogReadError {
    /// Creates a typed read failure.
    #[must_use]
    pub fn new(kind: CycleCatalogReadErrorKind, detail: impl Into<String>) -> Self {
        Self { kind, detail: detail.into() }
    }

    /// Returns the stable failure classification.
    #[must_use]
    pub const fn kind(&self) -> CycleCatalogReadErrorKind {
        self.kind
    }

    /// Returns adapter detail without changing its classification.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for CycleCatalogReadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?}: {}", self.kind, self.detail)
    }
}

impl std::error::Error for CycleCatalogReadError {}

/// Result returned by a read-only project cycle catalog adapter.
pub type CycleCatalogReadResult<T> = Result<T, CycleCatalogReadError>;
