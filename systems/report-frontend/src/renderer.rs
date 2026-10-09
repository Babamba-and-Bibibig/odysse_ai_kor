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
                "보고서 화면 입력이 정확한 단일 프로젝트 식별 정보를 지정하지 않습니다",
            ),
            Self::AmbiguousCycleSummary(cycle_id) => write!(
                formatter,
                "보고서 화면 목록에 싸이클 {cycle_id:?}의 모호한 요약이 있습니다"
            ),
            Self::Formatting => {
                formatter.write_str("보고서 화면의 결정적 데이터 형식화 실패")
            }
        }
    }
}

impl std::error::Error for ReportFrontendError {}

/// Result returned by the reusable report frontend.
pub type ReportFrontendResult<T> = Result<T, ReportFrontendError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_frontend_identity_matches_the_one_compile_time_shell_css_and_script() {
        let frontend = fixed_report_frontend();
        let identity = frontend.identity();

        assert_eq!(identity.shell_sha256(), Sha256Digest::of_payload(frontend.shell_html()));
        assert_eq!(identity.styles_sha256(), Sha256Digest::of_payload(frontend.styles_css()));
        assert_eq!(identity.script_sha256(), Sha256Digest::of_payload(frontend.app_js()));
        assert!(frontend
            .shell_html()
            .windows(b"/frontend/styles.css".len())
            .any(|value| { value == b"/frontend/styles.css" }));
        assert!(frontend
            .shell_html()
            .windows(b"/frontend/app.js".len())
            .any(|value| { value == b"/frontend/app.js" }));
        assert!(!frontend.shell_html().windows(2).any(|value| value == b"{{"));
        assert!(frontend
            .app_js()
            .windows(b"/report.json".len())
            .any(|value| { value == b"/report.json" }));
        assert!(!frontend
            .app_js()
            .windows(b"innerHTML".len())
            .any(|value| { value == b"innerHTML" }));
        let script = std::str::from_utf8(frontend.app_js())
            .expect("fixed frontend script must be UTF-8");
        for marker in [
            "stage1_through_stage8_status",
            "segment_result",
            "구현 파일",
            "검수 지적",
            "정정 파일",
            "검증 결과",
            "이 세션의 단계별 작업 기록이 없습니다.",
        ] {
            assert!(script.contains(marker));
        }
    }

    #[test]
    fn fixed_frontend_declares_the_pre_c15_attempt_compatibility_gate() {
        let script = std::str::from_utf8(fixed_report_frontend().app_js())
            .expect("fixed frontend script must be UTF-8");
        let helper = concat!(
            "function isPreC15Attempt(attempt) {\n",
            "    const markers = [\"attempt_fragment_role\", \"orchestra_decision\", \"orchestra_decisions\", \"delegated_instruction\", \"code_changes\", \"review_findings\"];\n",
            "    return isRecord(attempt) && markers.every((key) => !Object.prototype.hasOwnProperty.call(attempt, key));\n",
            "  }",
        );

        assert!(script.contains(helper));
        assert!(script.contains("if (!isPreC15Attempt(attempt)) validateNativeAttemptShape("));
        assert!(script.contains("logicalAttempt.fragments.every((fragment) => isPreC15Attempt(fragment.attempt))"));
        assert!(script.contains("if (preC15Attempt && logicalAttempt.fragments.length === 1"));
        assert!(script.contains("const recoverable = preC15Attempt && logicalAttempt.fragments.length > 1"));
        assert!(!script.contains("if (!legacyMode) validateNativeAttemptShape"));
    }

    #[test]
    fn fixed_frontend_shell_and_responsive_layout_contracts_match_assets() {
        let frontend = fixed_report_frontend();
        let shell = std::str::from_utf8(frontend.shell_html())
            .expect("fixed frontend shell must be UTF-8");
        let styles = std::str::from_utf8(frontend.styles_css())
            .expect("fixed frontend CSS must be UTF-8");
        let script = std::str::from_utf8(frontend.app_js())
            .expect("fixed frontend script must be UTF-8");

        assert_eq!(shell.match_indices("<main").count(), 1);
        assert_eq!(shell.match_indices("</main>").count(), 1);
        assert!(shell.contains("class=\"skip-link\" href=\"#report-content\""));
        assert!(shell.contains("<main id=\"report-content\" class=\"report-layout\" tabindex=\"-1\">"));
        assert!(script.contains(concat!(
            "skipLink.addEventListener(\"click\", (event) => {\n",
            "    event.preventDefault();\n",
            "    reportContent.focus();\n",
            "  });",
        )));
        let loading_id = shell
            .find("id=\"report-loading\"")
            .expect("loading state must exist");
        let loading_start = shell[..loading_id]
            .rfind('<')
            .expect("loading state must have an opening tag");
        let loading_end = loading_id
            + shell[loading_id..]
                .find('>')
                .expect("loading state opening tag must close");
        assert!(shell[loading_start..=loading_end].contains(" hidden"));
        assert!(shell.contains("<noscript>"));
        assert!(shell.contains("</noscript>"));

        let compact_styles = styles
            .chars()
            .filter(|character| !character.is_whitespace())
            .collect::<String>();
        assert!(compact_styles.contains("#report-root>.report-app-grid"));
        assert!(compact_styles.contains("@media(max-width:1100px)"));
        assert!(compact_styles.contains("@media(max-width:640px)"));
        assert!(compact_styles.contains("@media(forced-colors:active)"));
        assert!(script.contains("function validateDirectionalSegments(index)"));
        assert!(script.contains("function parseRoute(hash)"));
        assert!(script.contains("history.replaceState(null, \"\", `#cycle/${selection.cycle.sequence}`)"));
        assert!(
            script.contains("window.addEventListener(\"hashchange\", () => applyRoute(true))")
        );
        assert!(script
            .contains("fetch(`/publications/${encodeURIComponent(publicationIdValue)}/report.json`"));
    }
}
