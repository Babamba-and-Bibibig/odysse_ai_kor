use std::fmt;

use ody_domain::canonical_evidence::Sha256Digest;

const SHELL: &str = include_str!("../web/shell.html");
const STYLES: &str = include_str!("../web/styles.css");
const SCRIPT: &str = include_str!("../web/app.js");

mod v2;
pub use v2::ProjectDevelopmentReportRenderer;

/// Exact producer identity recorded when the compile-time frontend renders report data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedReportFrontendIdentity {
    asset_version: Sha256Digest,
    shell_sha256: Sha256Digest,
    styles_sha256: Sha256Digest,
    script_sha256: Sha256Digest,
}

impl FixedReportFrontendIdentity {
    /// Returns the content-derived version of the complete fixed frontend.
    #[must_use]
    pub const fn asset_version(self) -> Sha256Digest {
        self.asset_version
    }

    /// Returns the exact compile-time shell digest.
    #[must_use]
    pub const fn shell_sha256(self) -> Sha256Digest {
        self.shell_sha256
    }

    /// Returns the exact compile-time stylesheet digest.
    #[must_use]
    pub const fn styles_sha256(self) -> Sha256Digest {
        self.styles_sha256
    }

    /// Returns the exact compile-time script digest.
    #[must_use]
    pub const fn script_sha256(self) -> Sha256Digest {
        self.script_sha256
    }
}

/// Borrowed compile-time frontend bytes shared by the persistent report server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedReportFrontend {
    identity: FixedReportFrontendIdentity,
}

impl FixedReportFrontend {
    /// Returns the fixed shell used for both current and named publications.
    #[must_use]
    pub const fn shell_html(self) -> &'static [u8] {
        SHELL.as_bytes()
    }

    /// Returns the fixed stylesheet used for both current and named publications.
    #[must_use]
    pub const fn styles_css(self) -> &'static [u8] {
        STYLES.as_bytes()
    }

    /// Returns the fixed data renderer used for both current and named publications.
    #[must_use]
    pub const fn app_js(self) -> &'static [u8] {
        SCRIPT.as_bytes()
    }

    /// Returns the immutable identity of these exact frontend bytes.
    #[must_use]
    pub const fn identity(self) -> FixedReportFrontendIdentity {
        self.identity
    }
}

/// Returns the one compile-time frontend contract shared by every publication.
#[must_use]
pub fn fixed_report_frontend() -> FixedReportFrontend {
    FixedReportFrontend {
        identity: FixedReportFrontendIdentity {
            asset_version: v2::fixed_frontend_asset_version(),
            shell_sha256: Sha256Digest::of_payload(SHELL.as_bytes()),
            styles_sha256: Sha256Digest::of_payload(STYLES.as_bytes()),
            script_sha256: Sha256Digest::of_payload(SCRIPT.as_bytes()),
        },
    }
}

/// Deterministic versioned data plus the exact frontend producer provenance for one publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedProjectReport {
    report_json: Vec<u8>,
    frontend: FixedReportFrontendIdentity,
}

impl RenderedProjectReport {
    /// Returns the sole publication-specific structured data artifact.
    #[must_use]
    pub fn report_json(&self) -> &[u8] {
        &self.report_json
    }

    /// Returns the exact frontend identity that produced this report data.
    ///
    /// This is immutable producer provenance, not a requirement that a compatible persistent
    /// server use those historical frontend bytes.
    #[must_use]
    pub const fn frontend_identity(&self) -> FixedReportFrontendIdentity {
        self.frontend
    }

    /// Returns the content-derived asset version of the frontend that produced this report.
    #[must_use]
    pub const fn asset_version(&self) -> Sha256Digest {
        self.frontend.asset_version()
    }
}

fn json_string(value: &str) -> String {
    let mut output = String::with_capacity(value.len() + 2);
    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            value if value.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(output, "\\u{:04x}", u32::from(value));
            }
            value => output.push(value),
        }
    }
    output.push('"');
    output
}

/// Reusable report frontend rendering failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportFrontendError {
    /// The report, Project History overview, and catalog do not name one exact project.
    ProjectIdentityMismatch,
    /// More than one catalog summary claimed the same logical-cycle join identity.
    AmbiguousCycleSummary(String),
    /// In-memory deterministic structured-data formatting failed.
    Formatting,
}

impl From<fmt::Error> for ReportFrontendError {
    fn from(_: fmt::Error) -> Self {
        Self::Formatting
    }
}

impl fmt::Display for ReportFrontendError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProjectIdentityMismatch => formatter.write_str(
                "report frontend inputs do not name one exact project identity",
            ),
            Self::AmbiguousCycleSummary(cycle_id) => write!(
                formatter,
                "report frontend catalog contains an ambiguous summary for cycle {cycle_id:?}"
            ),
            Self::Formatting => {
                formatter.write_str("report frontend deterministic data formatting failed")
            }
        }
    }
}

impl std::error::Error for ReportFrontendError {}

/// Result returned by the reusable report frontend.
pub type ReportFrontendResult<T> = Result<T, ReportFrontendError>;
