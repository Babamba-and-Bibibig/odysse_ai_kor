//! Stage 9-owned renderer for the project-wide Stage 1 through Stage 8 human report.

use std::collections::BTreeSet;

use ody_domain::project_report::{
    ProjectDevelopmentReport, ProjectOverview, ProjectReportCatalog,
};

use super::{
    fixed_report_frontend, FixedReportFrontend, RenderedProjectReport, ReportFrontendError,
    ReportFrontendResult,
};

mod manifest;
mod support;

use manifest::render_report_data;

/// Stateless renderer for Project History navigation and Stage 1 through Stage 8 human flow.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProjectDevelopmentReportRenderer;

impl ProjectDevelopmentReportRenderer {
    /// Returns the one compile-time frontend reused by the persistent report server.
    #[must_use]
    pub fn fixed_frontend() -> FixedReportFrontend {
        fixed_report_frontend()
    }

    /// Serializes deterministic versioned report data without generating frontend code.
    ///
    /// # Errors
    /// Returns an error for project-identity mismatch, an ambiguous cycle join, or deterministic
    /// structured-data formatting failure.
    pub fn render(
        &self,
        report: &ProjectDevelopmentReport,
        overview: &ProjectOverview,
        catalog: &ProjectReportCatalog,
    ) -> ReportFrontendResult<RenderedProjectReport> {
        if report.project_id() != overview.project_id()
            || report.project_id() != catalog.project_id()
        {
            return Err(ReportFrontendError::ProjectIdentityMismatch);
        }
        let mut catalog_cycle_ids = BTreeSet::new();
        for summary in catalog.cycles() {
            if !catalog_cycle_ids.insert(summary.cycle_id()) {
                return Err(ReportFrontendError::AmbiguousCycleSummary(
                    summary.cycle_id().to_owned(),
                ));
            }
        }
        let frontend = fixed_report_frontend().identity();
        let report_json = render_report_data(report, overview, catalog, frontend)?.into_bytes();
        Ok(RenderedProjectReport { report_json, frontend })
    }
}

pub(super) fn fixed_frontend_asset_version() -> ody_domain::canonical_evidence::Sha256Digest {
    support::frontend_asset_version()
}
