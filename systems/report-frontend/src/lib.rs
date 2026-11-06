//! Reusable project-report frontend.
//!
//! The frontend owns one versioned HTML shell, shared CSS, minimum JavaScript, and deterministic
//! rendering from inward report data. It does not read `SQLite`, walk repositories, publish files,
//! open sockets, or start browsers.


mod renderer;

pub use renderer::{
    FixedReportFrontend, FixedReportFrontendIdentity, ProjectDevelopmentReportRenderer,
    RenderedProjectReport, ReportFrontendError, ReportFrontendResult, fixed_report_frontend,
};
