//! Provider-neutral Stage 9 close-operation and Stage 10 final-report evidence.
//!
//! These values describe already observed close results. They neither inspect report files nor
//! claim that a server, browser, or user-delivery boundary ran. Outer adapters must capture those
//! facts; the application layer binds the resulting exact source to durable canonical lineage.

use std::collections::HashSet;
use std::fmt;
use std::num::NonZeroU64;

use crate::canonical_cycle::{
    CanonicalStage, CycleState, CycleStateView, JudgmentKind, NextDecision,
};
use crate::canonical_evidence::Sha256Digest;

mod non_success_terminal;
mod failure_termination;
pub use failure_termination::FailureTerminationEvidenceV1;
mod operational_failure;
pub use operational_failure::{FailureTerminationEvidence, FailureTerminationEvidenceV2, FailureAdmissionFact, FailureExecutionState, FailureDocumentOutcome};
mod publication_outcome;
mod user_termination;

pub use non_success_terminal::{NonSuccessTerminalEvidenceV1, NonSuccessTerminalOutcomeV1};
pub use publication_outcome::{
    Stage9CommittedReceiptV1, Stage9PermanentRejectionV1, Stage9PublicationOutcomeEvidenceV1,
    Stage9PublicationOutcomeV1,
};
pub use user_termination::{UserTerminationEvidenceV1, UserTerminationOutcomeV1};

const REPORT_CLOSE_MAGIC: &[u8; 4] = b"XRC2";
const REPORT_CLOSE_LIFECYCLE_MAGIC: &[u8; 4] = b"XRC3";
const REPORT_CLOSE_PUBLICATION_MAGIC: &[u8; 4] = b"XRC4";
const FINAL_REPORT_MAGIC: &[u8; 4] = b"XFC1";
const FINAL_REPORT_PRESENTATION_MAGIC: &[u8; 4] = b"XFC2";
const FINAL_REPORT_ACCESS_MAGIC: &[u8; 4] = b"XFC3";
const REPORT_ACCESS_DETAIL_MAX_BYTES: usize = 16_384;
const REPORT_READY_LABEL: &str = "Ody HTML 보고서:";
const REPORT_UNAVAILABLE_LABEL: &str = "Ody HTML 보고서 서버 확인 오류:";
const LEGACY_REPORT_READY_LABEL: &str = "Xavi HTML 보고서:";
const LEGACY_REPORT_UNAVAILABLE_LABEL: &str = "Xavi HTML 보고서 서버 확인 오류:";
// Published XFC3 wire labels are historical data, independent of this edition's
// current display language. Never translate or rewrite these stored formats.
const HISTORICAL_REPORT_LABELS: &[(&str, &str)] = &[
    ("Ody HTML 보고서:", "Ody HTML 보고서 서버 확인 오류:"),
    ("Ody HTML report:", "Ody HTML report server verification error:"),
    (LEGACY_REPORT_READY_LABEL, LEGACY_REPORT_UNAVAILABLE_LABEL),
];

/// Result of one factual close-operation check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloseCheckOutcome {
    /// The captured observation satisfied the exact contract.
    Passed,
    /// The check ran and did not satisfy the contract.
    Failed,
    /// The check could not complete because a concrete prerequisite was unavailable.
    Blocked,
}

/// One close-operation result with a nonempty factual detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseCheck {
    outcome: CloseCheckOutcome,
    detail: String,
}

impl CloseCheck {
    /// Creates one explicit check result.
    ///
    /// # Errors
    /// Returns an error when `detail` is blank or contains NUL.
    pub fn new(
        outcome: CloseCheckOutcome,
        detail: impl Into<String>,
    ) -> Result<Self, CloseEvidenceError> {
        let detail = detail.into();
        validate_text("check_detail", &detail)?;
        Ok(Self { outcome, detail })
    }

    /// Returns the factual outcome.
    #[must_use]
    pub const fn outcome(&self) -> CloseCheckOutcome {
        self.outcome
    }

    /// Returns the exact captured detail.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// Required Stage 9 report artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReportArtifactKind {
    /// Main cycle report.
    IndexHtml,
    /// Exact code-diff view.
    DiffHtml,
    /// Structured report projection.
    ReportJson,
    /// Exact raw-evidence export.
    RawJson,
    /// Evidence and completeness audit.
    AuditJson,
    /// Context handoff source.
    ContextMarkdown,
    /// Finalized project-report manifest.
    ManifestJson,
    /// Shared project-report stylesheet.
    StylesCss,
    /// Shared project-report application script.
    AppJs,
    /// Immutable structured data consumed by the fixed project-report frontend.
    ReportDataJson,
}

impl ReportArtifactKind {
    /// Historical six-artifact set retained for exact decode compatibility.
    pub const ALL: [Self; 6] = [
        Self::IndexHtml,
        Self::DiffHtml,
        Self::ReportJson,
        Self::RawJson,
        Self::AuditJson,
        Self::ContextMarkdown,
    ];

    /// Current project-report artifact set.
    pub const CURRENT: [Self; 4] =
        [Self::IndexHtml, Self::ManifestJson, Self::StylesCss, Self::AppJs];

    /// Current data-only publication set. The frontend shell and assets are server-owned.
    pub const DATA_ONLY_CURRENT: [Self; 1] = [Self::ReportDataJson];

    const ENCODING_ORDER: [Self; 10] = [
        Self::IndexHtml,
        Self::DiffHtml,
        Self::ReportJson,
        Self::RawJson,
        Self::AuditJson,
        Self::ContextMarkdown,
        Self::ManifestJson,
        Self::StylesCss,
        Self::AppJs,
        Self::ReportDataJson,
    ];

    /// Required artifact file name.
    #[must_use]
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::IndexHtml => "index.html",
            Self::DiffHtml => "diff.html",
            Self::ReportJson => "report.json",
            Self::RawJson => "raw.json",
            Self::AuditJson => "audit.json",
            Self::ContextMarkdown => "context.md",
            Self::ManifestJson => "manifest.json",
            Self::StylesCss => "styles.css",
            Self::AppJs => "app.js",
            Self::ReportDataJson => "report.json",
        }
    }
}

/// Built, published, and read-back hashes for one report artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportArtifactEvidence {
    kind: ReportArtifactKind,
    location: String,
    built_hash: Sha256Digest,
    published_hash: Option<Sha256Digest>,
    readback_hash: Option<Sha256Digest>,
}

impl ReportArtifactEvidence {
    /// Creates one exact artifact observation.
    ///
    /// Missing or mismatched published/readback hashes remain representable as truthful incomplete
    /// evidence. They simply cannot contribute to a complete Stage 9 result.
    ///
    /// # Errors
    /// Returns an error when `location` is blank or contains NUL.
    pub fn new(
        kind: ReportArtifactKind,
        location: impl Into<String>,
        built_hash: Sha256Digest,
        published_hash: Option<Sha256Digest>,
        readback_hash: Option<Sha256Digest>,
    ) -> Result<Self, CloseEvidenceError> {
        let location = location.into();
        validate_text("artifact_location", &location)?;
        if !location_matches_artifact(&location, kind.file_name()) {
            return Err(CloseEvidenceError::ArtifactLocationMismatch);
        }
        Ok(Self { kind, location, built_hash, published_hash, readback_hash })
    }

    /// Returns the artifact kind.
    #[must_use]
    pub const fn kind(&self) -> ReportArtifactKind {
        self.kind
    }

    /// Returns the exact artifact location.
    #[must_use]
    pub fn location(&self) -> &str {
        &self.location
    }

    /// Returns the built-content hash.
    #[must_use]
    pub const fn built_hash(&self) -> Sha256Digest {
        self.built_hash
    }

    /// Returns the published-content hash, when publish readback supplied one.
    #[must_use]
    pub const fn published_hash(&self) -> Option<Sha256Digest> {
        self.published_hash
    }

    /// Returns the final exact-readback hash, when available.
    #[must_use]
    pub const fn readback_hash(&self) -> Option<Sha256Digest> {
        self.readback_hash
    }

    fn is_exact(&self) -> bool {
        self.published_hash == Some(self.built_hash) && self.readback_hash == Some(self.built_hash)
    }
}

/// Matching server and port observation for the published report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportServerEvidence {
    expected_server: String,
    expected_port: NonZeroU64,
    observed_server: Option<String>,
    observed_port: Option<NonZeroU64>,
    check: CloseCheck,
}

impl ReportServerEvidence {
    /// Creates one server/port observation.
    ///
    /// A passed result must carry an exact expected/observed match. Failed and blocked results may
    /// retain a missing or different observation for truthful diagnosis.
    ///
    /// # Errors
    /// Returns an error for invalid text, a port above `u16::MAX`, or a contradictory passed claim.
    pub fn new(
        expected_server: impl Into<String>,
        expected_port: NonZeroU64,
        observed_server: Option<String>,
        observed_port: Option<NonZeroU64>,
        check: CloseCheck,
    ) -> Result<Self, CloseEvidenceError> {
        let expected_server = expected_server.into();
        validate_text("expected_server", &expected_server)?;
        validate_optional_text("observed_server", observed_server.as_deref())?;
        validate_port(expected_port)?;
        if let Some(port) = observed_port {
            validate_port(port)?;
        }
        if check.outcome == CloseCheckOutcome::Passed
            && (observed_server.as_deref() != Some(expected_server.as_str())
                || observed_port != Some(expected_port))
        {
            return Err(CloseEvidenceError::ContradictoryPassedClaim("server_and_port"));
        }
        Ok(Self { expected_server, expected_port, observed_server, observed_port, check })
    }

    /// Returns the expected server identity.
    #[must_use]
    pub fn expected_server(&self) -> &str {
        &self.expected_server
    }

    /// Returns the expected port.
    #[must_use]
    pub const fn expected_port(&self) -> NonZeroU64 {
        self.expected_port
    }

    /// Returns the observed server identity.
    #[must_use]
    pub fn observed_server(&self) -> Option<&str> {
        self.observed_server.as_deref()
    }

    /// Returns the observed port.
    #[must_use]
    pub const fn observed_port(&self) -> Option<NonZeroU64> {
        self.observed_port
    }

    /// Returns the factual match check.
    #[must_use]
    pub const fn check(&self) -> &CloseCheck {
        &self.check
    }
}

/// Durable ownership and bounded-lifetime evidence for one live report server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportServerLifecycleEvidence {
    owner_id: String,
    receipt_hash: Sha256Digest,
    expires_at_unix_seconds: NonZeroU64,
    stop_location: String,
}

impl ReportServerLifecycleEvidence {
    /// Creates one exact server-lifecycle observation.
    ///
    /// The containing [`ReportCloseEvidence`] additionally binds `stop_location` to the passed
    /// report-server host and port. Keeping that correlation at aggregate construction prevents a
    /// detached lifecycle receipt from being accepted beside a different server observation.
    ///
    /// # Errors
    /// Returns an error when the owner identity or stop location is blank or contains NUL.
    pub fn new(
        owner_id: impl Into<String>,
        receipt_hash: Sha256Digest,
        expires_at_unix_seconds: NonZeroU64,
        stop_location: impl Into<String>,
    ) -> Result<Self, CloseEvidenceError> {
        let owner_id = owner_id.into();
        let stop_location = stop_location.into();
        validate_text("server_lifecycle_owner_id", &owner_id)?;
        validate_text("server_lifecycle_stop_location", &stop_location)?;
        Ok(Self { owner_id, receipt_hash, expires_at_unix_seconds, stop_location })
    }

    /// Returns the runtime-owned lifecycle identity.
    #[must_use]
    pub fn owner_id(&self) -> &str {
        &self.owner_id
    }

    /// Returns the exact durable lifecycle receipt hash.
    #[must_use]
    pub const fn receipt_hash(&self) -> Sha256Digest {
        self.receipt_hash
    }

    /// Returns the bounded server-expiry time as Unix seconds.
    #[must_use]
    pub const fn expires_at_unix_seconds(&self) -> NonZeroU64 {
        self.expires_at_unix_seconds
    }

    /// Returns the exact URL used to stop this report server.
    #[must_use]
    pub fn stop_location(&self) -> &str {
        &self.stop_location
    }
}

/// Browser observation proving which exact cycle report was rendered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportBrowserEvidence {
    expected_report_location: String,
    observed_report_location: Option<String>,
    observed_cycle_id: Option<String>,
    rendered_content_hash: Option<Sha256Digest>,
    check: CloseCheck,
}

/// Exact content-addressed publication facts bound into current Stage 9 evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage9PublicationBinding {
    publication_id: String,
    input_snapshot_hash: Sha256Digest,
    artifact_set_hash: Sha256Digest,
    asset_version: Sha256Digest,
}

impl Stage9PublicationBinding {
    /// Creates one deterministic publication binding.
    ///
    /// # Errors
    /// Returns an error when the publication identity is blank or contains NUL.
    pub fn new(
        publication_id: impl Into<String>,
        input_snapshot_hash: Sha256Digest,
        artifact_set_hash: Sha256Digest,
        asset_version: Sha256Digest,
    ) -> Result<Self, CloseEvidenceError> {
        let publication_id = publication_id.into();
        validate_text("publication_id", &publication_id)?;
        Ok(Self { publication_id, input_snapshot_hash, artifact_set_hash, asset_version })
    }

    /// Returns the deterministic publication identity.
    #[must_use]
    pub fn publication_id(&self) -> &str {
        &self.publication_id
    }

    /// Returns the deterministic hash of the complete ordered input snapshot.
    #[must_use]
    pub const fn input_snapshot_hash(&self) -> Sha256Digest {
        self.input_snapshot_hash
    }

    /// Returns the aggregate hash of the four artifacts and asset version.
    #[must_use]
    pub const fn artifact_set_hash(&self) -> Sha256Digest {
        self.artifact_set_hash
    }

    /// Returns the renderer-owned asset version committed by the publication identity.
    #[must_use]
    pub const fn asset_version(&self) -> Sha256Digest {
        self.asset_version
    }
}

impl ReportBrowserEvidence {
    /// Creates one browser observation.
    ///
    /// # Errors
    /// Returns an error for invalid text or when a passed observation does not name `cycle_id`
    /// and retain the exact rendered-content hash.
    pub fn new(
        cycle_id: &str,
        expected_report_location: impl Into<String>,
        observed_report_location: Option<String>,
        observed_cycle_id: Option<String>,
        rendered_content_hash: Option<Sha256Digest>,
        check: CloseCheck,
    ) -> Result<Self, CloseEvidenceError> {
        validate_text("cycle_id", cycle_id)?;
        let expected_report_location = expected_report_location.into();
        validate_text("browser_expected_report_location", &expected_report_location)?;
        validate_optional_text(
            "browser_observed_report_location",
            observed_report_location.as_deref(),
        )?;
        validate_optional_text("observed_cycle_id", observed_cycle_id.as_deref())?;
        if check.outcome == CloseCheckOutcome::Passed {
            if observed_report_location.as_deref() != Some(expected_report_location.as_str()) {
                return Err(CloseEvidenceError::ContradictoryPassedClaim("browser_location"));
            }
            if observed_cycle_id.as_deref() != Some(cycle_id) {
                return Err(CloseEvidenceError::ContradictoryPassedClaim("browser_cycle"));
            }
            if rendered_content_hash.is_none() {
                return Err(CloseEvidenceError::ContradictoryPassedClaim(
                    "browser_rendered_content",
                ));
            }
        }
        Ok(Self {
            expected_report_location,
            observed_report_location,
            observed_cycle_id,
            rendered_content_hash,
            check,
        })
    }

    /// Returns the report location the browser was expected to render.
    #[must_use]
    pub fn expected_report_location(&self) -> &str {
        &self.expected_report_location
    }

    /// Returns the report location actually observed by the browser, when navigation occurred.
    #[must_use]
    pub fn observed_report_location(&self) -> Option<&str> {
        self.observed_report_location.as_deref()
    }

    /// Returns the cycle identity observed in the rendered report.
    #[must_use]
    pub fn observed_cycle_id(&self) -> Option<&str> {
        self.observed_cycle_id.as_deref()
    }

    /// Returns the exact bytes hash observed after browser rendering.
    #[must_use]
    pub const fn rendered_content_hash(&self) -> Option<Sha256Digest> {
        self.rendered_content_hash
    }

    /// Returns the browser check.
    #[must_use]
    pub const fn check(&self) -> &CloseCheck {
        &self.check
    }
}

/// Caller fields for one exact Stage 9 close-operation source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportCloseEvidenceInput {
    /// Harness-internal cycle identity.
    pub cycle_id: String,
    /// Exact Stage 9 complete-injection source carrying the report contract.
    pub reporter_injection_record_id: String,
    /// Hash of that exact complete-injection payload.
    pub reporter_injection_hash: Sha256Digest,
    /// Exact Stage 9 reporter return used by the accepted report judgment.
    pub reporter_return_record_id: String,
    /// Exact `AcceptedForCloseOperations` judgment.
    pub reporter_judgment_record_id: String,
    /// Every durable source audited for this report, in canonical cycle order.
    pub audited_source_record_ids: Vec<String>,
    /// Current content-addressed publication identity and exact snapshot hashes.
    ///
    /// Historical `XRC2` and `XRC3` payloads do not carry this field.
    pub publication: Option<Stage9PublicationBinding>,
    /// Observed required artifacts; missing kinds remain an incomplete result.
    pub artifacts: Vec<ReportArtifactEvidence>,
    /// Code-change evidence audit.
    pub code_change: CloseCheck,
    /// Exact-source and missing-evidence audit.
    pub evidence_audit: CloseCheck,
    /// Publish operation result.
    pub publish: CloseCheck,
    /// Readiness endpoint result.
    pub readiness: CloseCheck,
    /// Historical matching server and port observation.
    pub server: Option<ReportServerEvidence>,
    /// Durable owner, receipt, bounded expiry, and stop URL for a live report server.
    ///
    /// Legacy controlled proofs may omit this and retain their deterministic `XRC2` encoding.
    pub server_lifecycle: Option<ReportServerLifecycleEvidence>,
    /// Exact-cycle browser observation.
    pub browser: Option<ReportBrowserEvidence>,
    /// Explicit missing evidence; empty means none was found.
    pub missing_evidence: Vec<String>,
    /// Factual rationale to persist with the Stage 9 judgment.
    pub rationale: String,
}

/// Factual Stage 9 close classification derived from the complete evidence value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReportCloseOutcome {
    /// Every required local artifact/input preparation fact is present and exact.
    ///
    /// This does not claim Project History publication or `current` promotion.
    Prepared,
    /// Evidence is present but one or more required facts are missing or failed.
    Incomplete,
    /// A concrete prerequisite blocked at least one required check.
    Blocked,
}

/// Typed exact payload for one Stage 9 close-operation aggregate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportCloseEvidence {
    attempt_sequence: NonZeroU64,
    input: ReportCloseEvidenceInput,
    artifact_manifest_hash: Sha256Digest,
}

impl ReportCloseEvidence {
    /// Validates one Stage 9 close-operation aggregate against the sealed state.
    ///
    /// # Errors
    /// Returns an error unless Stage 9 close operations are active and all supplied values are
    /// structurally canonical and noncontradictory.
    pub fn new(
        state: CycleState,
        input: ReportCloseEvidenceInput,
    ) -> Result<Self, CloseEvidenceError> {
        let CycleStateView::ReportCloseOperations(attempt) = state.view() else {
            return Err(CloseEvidenceError::StateMismatch);
        };
        if attempt.stage() != CanonicalStage::ReportClose {
            return Err(CloseEvidenceError::StateMismatch);
        }
        Self::from_parts(attempt.sequence(), input, None)
    }

    fn from_parts(
        attempt_sequence: NonZeroU64,
        input: ReportCloseEvidenceInput,
        encoded_manifest_hash: Option<Sha256Digest>,
    ) -> Result<Self, CloseEvidenceError> {
        validate_text("cycle_id", &input.cycle_id)?;
        validate_text("reporter_injection_record_id", &input.reporter_injection_record_id)?;
        validate_text("reporter_return_record_id", &input.reporter_return_record_id)?;
        validate_text("reporter_judgment_record_id", &input.reporter_judgment_record_id)?;
        validate_identifier_list("audited_source_record_id", &input.audited_source_record_ids)?;
        validate_text_list("missing_evidence", &input.missing_evidence)?;
        validate_text("rationale", &input.rationale)?;
        let profile = artifact_profile(&input.artifacts)?;
        let profile_fields_match = match profile {
            ReportArtifactProfile::Legacy => {
                input.publication.is_none() && input.server.is_some() && input.browser.is_some()
            }
            ReportArtifactProfile::Bundled | ReportArtifactProfile::DataOnly => {
                input.publication.is_some()
                    && input.server.is_none()
                    && input.server_lifecycle.is_none()
                    && input.browser.is_none()
            }
        };
        if !profile_fields_match {
            return Err(CloseEvidenceError::InvalidEncoding);
        }
        let mut artifact_kinds = HashSet::new();
        let mut artifact_locations = HashSet::new();
        let mut previous_artifact_position = None;
        for artifact in &input.artifacts {
            if !artifact_kinds.insert(artifact.kind) {
                return Err(CloseEvidenceError::DuplicateValue("artifact_kind"));
            }
            if !artifact_locations.insert(artifact.location.as_str()) {
                return Err(CloseEvidenceError::DuplicateValue("artifact_location"));
            }
            let position = ReportArtifactKind::ENCODING_ORDER
                .iter()
                .position(|kind| *kind == artifact.kind)
                .expect("every report artifact kind belongs to the closed set");
            if previous_artifact_position.is_some_and(|previous| position <= previous) {
                return Err(CloseEvidenceError::NonCanonicalArtifactOrder);
            }
            previous_artifact_position = Some(position);
        }
        validate_live_report_observations(&input)?;
        let artifact_manifest_hash = hash_artifact_manifest(&input.artifacts);
        if encoded_manifest_hash.is_some_and(|hash| hash != artifact_manifest_hash) {
            return Err(CloseEvidenceError::ManifestHashMismatch);
        }
        Ok(Self { attempt_sequence, input, artifact_manifest_hash })
    }

    /// Decodes a legacy `XRC2` payload without lifecycle evidence or an `XRC3` payload with it.
    ///
    /// # Errors
    /// Returns an error for malformed, noncanonical, contradictory, or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CloseEvidenceError> {
        let mut reader = Reader::new(bytes);
        let magic = reader.take(REPORT_CLOSE_MAGIC.len())?;
        let (has_server_lifecycle, has_publication) = if magic == REPORT_CLOSE_MAGIC {
            (false, false)
        } else if magic == REPORT_CLOSE_LIFECYCLE_MAGIC {
            (true, false)
        } else if magic == REPORT_CLOSE_PUBLICATION_MAGIC {
            (false, true)
        } else {
            return Err(CloseEvidenceError::InvalidEncoding);
        };
        let attempt_sequence = read_nonzero(&mut reader)?;
        let cycle_id = reader.read_string()?;
        let reporter_injection_record_id = reader.read_string()?;
        let reporter_injection_hash = reader.read_digest()?;
        let reporter_return_record_id = reader.read_string()?;
        let reporter_judgment_record_id = reader.read_string()?;
        let audited_source_record_ids = reader.read_strings()?;
        let artifacts = decode_report_artifacts(&mut reader)?;
        let encoded_manifest_hash = reader.read_digest()?;
        let publication =
            if has_publication { Some(decode_publication_binding(&mut reader)?) } else { None };
        let code_change = reader.read_check()?;
        let evidence_audit = reader.read_check()?;
        let publish = reader.read_check()?;
        let readiness = reader.read_check()?;
        let (server, server_lifecycle, browser) = match artifact_profile(&artifacts)? {
            ReportArtifactProfile::Bundled | ReportArtifactProfile::DataOnly
                if has_server_lifecycle =>
            {
                return Err(CloseEvidenceError::InvalidEncoding);
            }
            ReportArtifactProfile::Bundled | ReportArtifactProfile::DataOnly => (None, None, None),
            ReportArtifactProfile::Legacy => {
                let server = Some(ReportServerEvidence::new(
                    reader.read_string()?,
                    read_nonzero(&mut reader)?,
                    reader.read_optional_string()?,
                    reader.read_optional_nonzero()?,
                    reader.read_check()?,
                )?);
                let lifecycle = if has_server_lifecycle {
                    Some(ReportServerLifecycleEvidence::new(
                        reader.read_string()?,
                        reader.read_digest()?,
                        read_nonzero(&mut reader)?,
                        reader.read_string()?,
                    )?)
                } else {
                    None
                };
                let browser = Some(ReportBrowserEvidence::new(
                    &cycle_id,
                    reader.read_string()?,
                    reader.read_optional_string()?,
                    reader.read_optional_string()?,
                    reader.read_optional_digest()?,
                    reader.read_check()?,
                )?);
                (server, lifecycle, browser)
            }
        };
        let missing_evidence = reader.read_strings()?;
        let rationale = reader.read_string()?;
        if !reader.is_empty() {
            return Err(CloseEvidenceError::InvalidEncoding);
        }
        Self::from_parts(
            attempt_sequence,
            ReportCloseEvidenceInput {
                cycle_id,
                reporter_injection_record_id,
                reporter_injection_hash,
                reporter_return_record_id,
                reporter_judgment_record_id,
                audited_source_record_ids,
                publication,
                artifacts,
                code_change,
                evidence_audit,
                publish,
                readiness,
                server,
                server_lifecycle,
                browser,
                missing_evidence,
                rationale,
            },
            Some(encoded_manifest_hash),
        )
    }

    /// Encodes historical values as `XRC2`/`XRC3` and current publication bindings as `XRC4`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(if self.input.publication.is_some() {
            REPORT_CLOSE_PUBLICATION_MAGIC
        } else if self.input.server_lifecycle.is_some() {
            REPORT_CLOSE_LIFECYCLE_MAGIC
        } else {
            REPORT_CLOSE_MAGIC
        });
        put_u64(&mut output, self.attempt_sequence.get());
        put_string(&mut output, &self.input.cycle_id);
        put_string(&mut output, &self.input.reporter_injection_record_id);
        output.extend_from_slice(self.input.reporter_injection_hash.as_bytes());
        put_string(&mut output, &self.input.reporter_return_record_id);
        put_string(&mut output, &self.input.reporter_judgment_record_id);
        put_strings(&mut output, &self.input.audited_source_record_ids);
        put_u32(&mut output, self.input.artifacts.len());
        for artifact in &self.input.artifacts {
            output.push(artifact_kind_code(artifact.kind));
            put_string(&mut output, &artifact.location);
            output.extend_from_slice(artifact.built_hash.as_bytes());
            put_optional_digest(&mut output, artifact.published_hash);
            put_optional_digest(&mut output, artifact.readback_hash);
        }
        output.extend_from_slice(self.artifact_manifest_hash.as_bytes());
        if let Some(publication) = &self.input.publication {
            put_string(&mut output, publication.publication_id());
            output.extend_from_slice(publication.input_snapshot_hash().as_bytes());
            output.extend_from_slice(publication.artifact_set_hash().as_bytes());
            output.extend_from_slice(publication.asset_version().as_bytes());
        }
        put_check(&mut output, &self.input.code_change);
        put_check(&mut output, &self.input.evidence_audit);
        put_check(&mut output, &self.input.publish);
        put_check(&mut output, &self.input.readiness);
        if let (Some(server), Some(browser)) = (&self.input.server, &self.input.browser) {
            put_string(&mut output, &server.expected_server);
            put_u64(&mut output, server.expected_port.get());
            put_optional_string(&mut output, server.observed_server.as_deref());
            put_optional_nonzero(&mut output, server.observed_port);
            put_check(&mut output, &server.check);
            if let Some(lifecycle) = &self.input.server_lifecycle {
                put_string(&mut output, &lifecycle.owner_id);
                output.extend_from_slice(lifecycle.receipt_hash.as_bytes());
                put_u64(&mut output, lifecycle.expires_at_unix_seconds.get());
                put_string(&mut output, &lifecycle.stop_location);
            }
            put_string(&mut output, &browser.expected_report_location);
            put_optional_string(&mut output, browser.observed_report_location.as_deref());
            put_optional_string(&mut output, browser.observed_cycle_id.as_deref());
            put_optional_digest(&mut output, browser.rendered_content_hash);
            put_check(&mut output, &browser.check);
        }
        put_strings(&mut output, &self.input.missing_evidence);
        put_string(&mut output, &self.input.rationale);
        output
    }

    /// Returns whether this payload belongs to the exact current Stage 9 close attempt.
    #[must_use]
    pub fn matches_state(&self, state: CycleState) -> bool {
        matches!(
            state.view(),
            CycleStateView::ReportCloseOperations(attempt)
                if attempt.stage() == CanonicalStage::ReportClose
                    && attempt.sequence() == self.attempt_sequence
        )
    }

    /// Returns the cycle identity.
    #[must_use]
    pub fn cycle_id(&self) -> &str {
        &self.input.cycle_id
    }

    /// Returns the exact Stage 9 reporter injection identity.
    #[must_use]
    pub fn reporter_injection_record_id(&self) -> &str {
        &self.input.reporter_injection_record_id
    }

    /// Returns the exact Stage 9 reporter injection payload hash.
    #[must_use]
    pub const fn reporter_injection_hash(&self) -> Sha256Digest {
        self.input.reporter_injection_hash
    }

    /// Returns the reporter return record identity.
    #[must_use]
    pub fn reporter_return_record_id(&self) -> &str {
        &self.input.reporter_return_record_id
    }

    /// Returns the accepted reporter judgment identity.
    #[must_use]
    pub fn reporter_judgment_record_id(&self) -> &str {
        &self.input.reporter_judgment_record_id
    }

    /// Returns every audited source identity in canonical order.
    #[must_use]
    pub fn audited_source_record_ids(&self) -> &[String] {
        &self.input.audited_source_record_ids
    }

    /// Returns the current content-addressed publication binding, when present.
    #[must_use]
    pub const fn publication(&self) -> Option<&Stage9PublicationBinding> {
        self.input.publication.as_ref()
    }

    /// Returns the required artifact observations.
    #[must_use]
    pub fn artifacts(&self) -> &[ReportArtifactEvidence] {
        &self.input.artifacts
    }

    /// Returns the durable live-server lifecycle evidence when the report retained one.
    #[must_use]
    pub const fn server_lifecycle(&self) -> Option<&ReportServerLifecycleEvidence> {
        self.input.server_lifecycle.as_ref()
    }

    /// Returns the deterministic manifest hash over exact artifact observations.
    #[must_use]
    pub const fn artifact_manifest_hash(&self) -> Sha256Digest {
        self.artifact_manifest_hash
    }

    /// Returns explicit missing evidence.
    #[must_use]
    pub fn missing_evidence(&self) -> &[String] {
        &self.input.missing_evidence
    }

    /// Returns the factual Stage 9 rationale.
    #[must_use]
    pub fn rationale(&self) -> &str {
        &self.input.rationale
    }

    /// Returns the report location the browser was expected to render.
    #[must_use]
    pub fn expected_report_location(&self) -> Option<&str> {
        self.input.browser.as_ref().map_or_else(
            || self.report_location(),
            |browser| Some(browser.expected_report_location()),
        )
    }

    /// Returns the Stage 9 primary report artifact location.
    #[must_use]
    pub fn report_location(&self) -> Option<&str> {
        self.input
            .artifacts
            .iter()
            .find(|artifact| {
                artifact.kind == ReportArtifactKind::IndexHtml
                    || artifact.kind == ReportArtifactKind::ReportDataJson
            })
            .map(ReportArtifactEvidence::location)
    }

    /// Returns the report location actually observed by the browser, when navigation occurred.
    #[must_use]
    pub fn observed_report_location(&self) -> Option<&str> {
        self.input.browser.as_ref().and_then(ReportBrowserEvidence::observed_report_location)
    }

    /// Returns the cycle identity observed in the rendered browser marker.
    #[must_use]
    pub fn observed_browser_cycle_id(&self) -> Option<&str> {
        self.input.browser.as_ref().and_then(ReportBrowserEvidence::observed_cycle_id)
    }

    /// Returns the rendered-content hash observed in the browser marker.
    #[must_use]
    pub fn browser_rendered_content_hash(&self) -> Option<Sha256Digest> {
        self.input.browser.as_ref().and_then(ReportBrowserEvidence::rendered_content_hash)
    }

    /// Returns the factual browser close check.
    #[must_use]
    pub const fn browser_check(&self) -> Option<&CloseCheck> {
        match &self.input.browser {
            Some(browser) => Some(browser.check()),
            None => None,
        }
    }

    /// Derives the only truthful Stage 9 classification admitted by this aggregate.
    #[must_use]
    pub fn outcome(&self) -> ReportCloseOutcome {
        let mut checks = vec![
            &self.input.code_change,
            &self.input.evidence_audit,
            &self.input.publish,
            &self.input.readiness,
        ];
        checks.extend(self.input.server.as_ref().map(ReportServerEvidence::check));
        checks.extend(self.input.browser.as_ref().map(ReportBrowserEvidence::check));
        if checks.iter().any(|check| check.outcome == CloseCheckOutcome::Blocked) {
            return ReportCloseOutcome::Blocked;
        }
        let required = match artifact_profile(&self.input.artifacts) {
            Ok(ReportArtifactProfile::Legacy) => ReportArtifactKind::ALL.as_slice(),
            Ok(ReportArtifactProfile::Bundled) => ReportArtifactKind::CURRENT.as_slice(),
            Ok(ReportArtifactProfile::DataOnly) => ReportArtifactKind::DATA_ONLY_CURRENT.as_slice(),
            Err(_) => return ReportCloseOutcome::Incomplete,
        };
        let exact_artifact_set = required
            .iter()
            .all(|required| self.input.artifacts.iter().any(|artifact| artifact.kind == *required))
            && self.input.artifacts.len() == required.len();
        if !exact_artifact_set
            || self.input.artifacts.iter().any(|artifact| !artifact.is_exact())
            || checks.iter().any(|check| check.outcome != CloseCheckOutcome::Passed)
            || !self.input.missing_evidence.is_empty()
        {
            ReportCloseOutcome::Incomplete
        } else {
            ReportCloseOutcome::Prepared
        }
    }
}

/// Factual Stage 10 outcome retained separately from its structural judgment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FinalReportOutcome {
    /// Exact Stage 1 through Stage 9 readback and final-report requirements are complete.
    Complete,
    /// The final factual judgment is failure.
    Failed,
    /// A concrete prerequisite blocks final completion.
    Blocked,
    /// Required final evidence is incomplete.
    Incomplete,
}
/// Stable reason for an unavailable Stage 10 project-report endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Stage10ReportAccessUnavailableCodeV1 {
    /// A required-cycle or latest Current binding differed from the FinalClose binding.
    CurrentBindingChanged = 1,
    /// A required-cycle or latest Current binding could not be read.
    CurrentUnavailable = 2,
    /// Starting or observing the report server failed with bounded exact detail.
    ServerLifecycleUnavailable = 3,
    /// Server lifecycle error detail exceeded the bound and was replaced by length and digest.
    ServerErrorDetailOversize = 4,
}
/// Fixed scope of a ready Stage 10 report-access observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stage10ReportAccessScopeV1 {
    /// The project's Current endpoint and committed binding observed at FinalClose.
    ProjectCurrentAtFinalClose,
}
/// Provider-neutral observation of project-report access at FinalClose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stage10ReportAccessObservationV1 {
    /// The exact project Current endpoint and its committed binding were observed.
    Ready {
        /// Fixed observation scope for the project Current endpoint at FinalClose.
        scope: Stage10ReportAccessScopeV1,
        /// Validated loopback URL of the project report index.
        project_report_url: String,
        /// Publication identity committed by the observed Current binding.
        publication_id: String,
        /// Digest of the observed Current pointer bytes.
        current_pointer_sha256: Sha256Digest,
    },
    /// Report access was unavailable without changing the factual work outcome.
    Unavailable {
        /// Stable classification of the access failure.
        stable_code: Stage10ReportAccessUnavailableCodeV1,
        /// Nonempty bounded failure detail retained for the user response.
        exact_detail: String,
        /// Publication identity whose Current binding was expected.
        expected_publication_id: String,
    },
}
impl Stage10ReportAccessObservationV1 {
    /// Creates the only accepted project Current URL shape.
    pub fn ready(
        project_report_url: impl Into<String>,
        publication_id: impl Into<String>,
        current_pointer_sha256: Sha256Digest,
    ) -> Result<Self, CloseEvidenceError> {
        let project_report_url = project_report_url.into();
        let publication_id = publication_id.into();
        let value = Self::Ready { scope: Stage10ReportAccessScopeV1::ProjectCurrentAtFinalClose, project_report_url, publication_id, current_pointer_sha256 };
        value.validate()?;
        Ok(value)
    }
    /// Creates one stable unavailable observation with exact bounded detail.
    pub fn unavailable(
        stable_code: Stage10ReportAccessUnavailableCodeV1,
        exact_detail: impl Into<String>,
        expected_publication_id: impl Into<String>,
    ) -> Result<Self, CloseEvidenceError> {
        let exact_detail = exact_detail.into();
        let expected_publication_id = expected_publication_id.into();
        let value = Self::Unavailable { stable_code, exact_detail, expected_publication_id };
        value.validate()?;
        Ok(value)
    }
    /// Composes the exact v1 user response without rewriting summary-body bytes.
    pub fn compose_v1(&self, summary_body: &str) -> Result<String, CloseEvidenceError> {
        self.compose_with_labels(summary_body, REPORT_READY_LABEL, REPORT_UNAVAILABLE_LABEL)
    }
    fn compose_with_labels(
        &self,
        summary_body: &str,
        ready_label: &str,
        unavailable_label: &str,
    ) -> Result<String, CloseEvidenceError> {
        self.validate()?;
        validate_text("user_summary_input", summary_body)?;
        if summary_body.contains(ready_label)
            || summary_body.contains(unavailable_label)
        {
            return Err(CloseEvidenceError::InvalidEncoding);
        }
        let (label, value) = match self {
            Self::Ready { project_report_url, .. } => (ready_label, project_report_url),
            Self::Unavailable { exact_detail, .. } => (unavailable_label, exact_detail),
        };
        Ok(format!("{summary_body}\n\n{label} {value}"))
    }
    fn validate(&self) -> Result<(), CloseEvidenceError> {
        match self {
            Self::Ready { project_report_url, publication_id, .. } =>
                validate_project_report_url(project_report_url)
                    .and_then(|()| validate_text("report_access_publication_id", publication_id)),
            Self::Unavailable { exact_detail, expected_publication_id, .. } => {
                validate_text("report_access_exact_detail", exact_detail)?;
                if exact_detail.len() > REPORT_ACCESS_DETAIL_MAX_BYTES {
                    return Err(CloseEvidenceError::InvalidEncoding);
                }
                validate_text("report_access_expected_publication_id", expected_publication_id)
            }
        }
    }
}
/// Exact Stage 10 presentation record referenced by the final factual source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalReportPresentationRef {
    record_id: String,
    payload_hash: Sha256Digest,
}

impl FinalReportPresentationRef {
    /// Creates one exact presentation reference.
    ///
    /// # Errors
    /// Returns an error when the record identity is blank or contains NUL.
    pub fn new(
        record_id: impl Into<String>,
        payload_hash: Sha256Digest,
    ) -> Result<Self, CloseEvidenceError> {
        let record_id = record_id.into();
        validate_text("presentation_record_id", &record_id)?;
        Ok(Self { record_id, payload_hash })
    }

    /// Returns the exact presentation record identity.
    #[must_use]
    pub fn record_id(&self) -> &str {
        &self.record_id
    }

    /// Returns the exact presentation payload hash.
    #[must_use]
    pub const fn payload_hash(&self) -> Sha256Digest {
        self.payload_hash
    }
}

/// Caller fields for one exact Stage 10 final-report source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalReportEvidenceInput {
    /// Harness-internal cycle identity.
    pub cycle_id: String,
    /// Stage 9 close aggregate record identity.
    pub stage9_close_record_id: String,
    /// Exact `Stage9Complete` judgment identity.
    pub stage9_judgment_record_id: String,
    /// Exact pre-FinalClose presentation reference.
    ///
    /// Historical `XFC1` payloads do not carry this field.
    pub presentation: Option<FinalReportPresentationRef>,
    /// Every Stage 1 through Stage 9 source reviewed, in canonical order.
    pub reviewed_source_record_ids: Vec<String>,
    /// Manifest hash read back from the accepted Stage 9 evidence.
    pub artifact_manifest_hash: Sha256Digest,
    /// Factual final outcome.
    pub outcome: FinalReportOutcome,
    /// Exact Stage 9 primary report artifact location.
    pub report_location: String,
    /// Factual final rationale.
    pub rationale: String,
    /// Prepared short user-summary input. This is not a delivery claim.
    pub user_summary_input: String,
    /// Explicit missing evidence.
    pub missing_evidence: Vec<String>,
    /// Explicit residual risks, including an empty list when none are known.
    pub residual_risks: Vec<String>,
}

/// Typed exact payload for one Stage 10 factual final report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalReportEvidence {
    attempt_sequence: NonZeroU64,
    input: FinalReportEvidenceInput,
    report_access: Option<Stage10ReportAccessObservationV1>,
    frozen_user_response: Option<String>,
}

impl FinalReportEvidence {
    /// Validates one Stage 10 final-report input against the sealed state.
    ///
    /// # Errors
    /// Returns an error unless Stage 10 is active and all fields are canonical. A complete outcome
    /// cannot retain missing evidence.
    pub fn new(
        state: CycleState,
        input: FinalReportEvidenceInput,
    ) -> Result<Self, CloseEvidenceError> {
        let CycleStateView::Active(attempt) = state.view() else {
            return Err(CloseEvidenceError::StateMismatch);
        };
        if attempt.stage() != CanonicalStage::FinalReport {
            return Err(CloseEvidenceError::StateMismatch);
        }
        Self::from_parts(attempt.sequence(), input)
    }
    /// Creates a current XFC3 value while preserving `user_summary_input` as summary-body only.
    pub fn new_current(
        state: CycleState,
        input: FinalReportEvidenceInput,
        report_access: Stage10ReportAccessObservationV1,
        frozen_user_response: impl Into<String>,
    ) -> Result<Self, CloseEvidenceError> {
        let CycleStateView::Active(attempt) = state.view() else {
            return Err(CloseEvidenceError::StateMismatch);
        };
        if attempt.stage() != CanonicalStage::FinalReport || input.presentation.is_some() {
            return Err(CloseEvidenceError::StateMismatch);
        }
        Self::from_current_parts(attempt.sequence(), input, report_access, frozen_user_response.into())
    }
    fn from_parts(
        attempt_sequence: NonZeroU64,
        input: FinalReportEvidenceInput,
    ) -> Result<Self, CloseEvidenceError> {
        validate_text("cycle_id", &input.cycle_id)?;
        validate_text("stage9_close_record_id", &input.stage9_close_record_id)?;
        validate_text("stage9_judgment_record_id", &input.stage9_judgment_record_id)?;
        validate_identifier_list("reviewed_source_record_id", &input.reviewed_source_record_ids)?;
        validate_text("report_location", &input.report_location)?;
        validate_text("rationale", &input.rationale)?;
        validate_text("user_summary_input", &input.user_summary_input)?;
        validate_text_list("missing_evidence", &input.missing_evidence)?;
        validate_text_list("residual_risks", &input.residual_risks)?;
        if input.outcome == FinalReportOutcome::Complete && !input.missing_evidence.is_empty() {
            return Err(CloseEvidenceError::CompleteWithMissingEvidence);
        }
        Ok(Self {
            attempt_sequence,
            input,
            report_access: None,
            frozen_user_response: None,
        })
    }
    fn from_current_parts(
        attempt_sequence: NonZeroU64,
        input: FinalReportEvidenceInput,
        report_access: Stage10ReportAccessObservationV1,
        frozen_user_response: String,
    ) -> Result<Self, CloseEvidenceError> {
        report_access.validate()?;
        let mut evidence = Self::from_parts(attempt_sequence, input)?;
        // Validate the complete response under a known published format, retaining
        // its original bytes. New CLI generation still uses compose_v1 and compares
        // that exact value with the durable completion at the bootstrap boundary.
        let current_labels = (REPORT_READY_LABEL, REPORT_UNAVAILABLE_LABEL);
        let matches = |(ready, unavailable)| report_access.compose_with_labels(
            evidence.user_summary_input(), ready, unavailable,
        ).is_ok_and(|expected| expected == frozen_user_response);
        if !matches(current_labels)
            && !HISTORICAL_REPORT_LABELS.iter().copied()
                .filter(|labels| *labels != current_labels).any(matches)
        {
            return Err(CloseEvidenceError::InvalidEncoding);
        }
        evidence.report_access = Some(report_access);
        evidence.frozen_user_response = Some(frozen_user_response);
        Ok(evidence)
    }
    /// Decodes historical XFC1/XFC2 payloads or one current report-access-bound XFC3 payload.
    ///
    /// # Errors
    /// Returns an error for malformed, noncanonical, contradictory, or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CloseEvidenceError> {
        let mut reader = Reader::new(bytes);
        let magic = reader.take(FINAL_REPORT_MAGIC.len())?;
        let (has_presentation, has_report_access) = if magic == FINAL_REPORT_MAGIC {
            (false, false)
        } else if magic == FINAL_REPORT_PRESENTATION_MAGIC { (true, false) }
        else if magic == FINAL_REPORT_ACCESS_MAGIC { (false, true) }
        else { return Err(CloseEvidenceError::InvalidEncoding); };
        let attempt_sequence = read_nonzero(&mut reader)?;
        let cycle_id = reader.read_string()?;
        let stage9_close_record_id = reader.read_string()?;
        let stage9_judgment_record_id = reader.read_string()?;
        let presentation = if has_presentation {
            Some(FinalReportPresentationRef::new(reader.read_string()?, reader.read_digest()?)?)
        } else {
            None
        };
        let input = FinalReportEvidenceInput {
            cycle_id,
            stage9_close_record_id,
            stage9_judgment_record_id,
            presentation,
            reviewed_source_record_ids: reader.read_strings()?,
            artifact_manifest_hash: reader.read_digest()?,
            outcome: decode_final_outcome(reader.read_u8()?)?,
            report_location: reader.read_string()?,
            rationale: reader.read_string()?,
            user_summary_input: reader.read_string()?,
            missing_evidence: reader.read_strings()?,
            residual_risks: reader.read_strings()?,
        };
        let current = if has_report_access {
            Some((decode_report_access(&mut reader)?, reader.read_string()?))
        } else {
            None
        };
        if !reader.is_empty() {
            return Err(CloseEvidenceError::InvalidEncoding);
        }
        match current {
            Some((report_access, frozen)) => {
                Self::from_current_parts(attempt_sequence, input, report_access, frozen)
            }
            None => Self::from_parts(attempt_sequence, input),
        }
    }

    /// Encodes historical XFC1/XFC2 values unchanged and current values as XFC3.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = Vec::new();
        output.extend_from_slice(if self.report_access.is_some() {
            FINAL_REPORT_ACCESS_MAGIC
        } else if self.input.presentation.is_some() {
            FINAL_REPORT_PRESENTATION_MAGIC
        } else {
            FINAL_REPORT_MAGIC
        });
        put_u64(&mut output, self.attempt_sequence.get());
        put_string(&mut output, &self.input.cycle_id);
        put_string(&mut output, &self.input.stage9_close_record_id);
        put_string(&mut output, &self.input.stage9_judgment_record_id);
        if let Some(presentation) = &self.input.presentation {
            put_string(&mut output, presentation.record_id());
            output.extend_from_slice(presentation.payload_hash().as_bytes());
        }
        put_strings(&mut output, &self.input.reviewed_source_record_ids);
        output.extend_from_slice(self.input.artifact_manifest_hash.as_bytes());
        output.push(final_outcome_code(self.input.outcome));
        put_string(&mut output, &self.input.report_location);
        put_string(&mut output, &self.input.rationale);
        put_string(&mut output, &self.input.user_summary_input);
        put_strings(&mut output, &self.input.missing_evidence);
        put_strings(&mut output, &self.input.residual_risks);
        if let Some(report_access) = &self.report_access {
            encode_report_access(&mut output, report_access);
            put_string(
                &mut output,
                self.frozen_user_response
                    .as_deref()
                    .expect("XFC3 validation must bind its frozen response"),
            );
        }
        output
    }

    /// Returns whether this payload belongs to the exact current Stage 10 attempt.
    #[must_use]
    pub fn matches_state(&self, state: CycleState) -> bool {
        matches!(
            state.view(),
            CycleStateView::Active(attempt)
                if attempt.stage() == CanonicalStage::FinalReport
                    && attempt.sequence() == self.attempt_sequence
        )
    }

    /// Returns the cycle identity.
    #[must_use]
    pub fn cycle_id(&self) -> &str {
        &self.input.cycle_id
    }

    /// Returns the Stage 9 close aggregate identity.
    #[must_use]
    pub fn stage9_close_record_id(&self) -> &str {
        &self.input.stage9_close_record_id
    }

    /// Returns the exact Stage 9 completion judgment identity.
    #[must_use]
    pub fn stage9_judgment_record_id(&self) -> &str {
        &self.input.stage9_judgment_record_id
    }

    /// Returns the exact pre-FinalClose presentation reference, when present.
    #[must_use]
    pub const fn presentation(&self) -> Option<&FinalReportPresentationRef> {
        self.input.presentation.as_ref()
    }

    /// Returns every reviewed source identity in canonical order.
    #[must_use]
    pub fn reviewed_source_record_ids(&self) -> &[String] {
        &self.input.reviewed_source_record_ids
    }

    /// Returns the Stage 9 artifact manifest hash read back for final judgment.
    #[must_use]
    pub const fn artifact_manifest_hash(&self) -> Sha256Digest {
        self.input.artifact_manifest_hash
    }

    /// Returns the factual final outcome.
    #[must_use]
    pub const fn outcome(&self) -> FinalReportOutcome {
        self.input.outcome
    }

    /// Returns the exact report location.
    #[must_use]
    pub fn report_location(&self) -> &str {
        &self.input.report_location
    }

    /// Returns the factual final rationale.
    #[must_use]
    pub fn rationale(&self) -> &str {
        &self.input.rationale
    }

    /// Returns the prepared user-summary input without claiming delivery.
    #[must_use]
    pub fn user_summary_input(&self) -> &str {
        &self.input.user_summary_input
    }
    /// Removes only the server observation while retaining the exact attempt and factual input.
    #[must_use]
    pub fn into_server_independent_base(mut self) -> Self {
        self.report_access = None;
        self.frozen_user_response = None;
        self
    }
    /// Returns the XFC3 report-access observation, absent for historical XFC1/XFC2 values.
    #[must_use]
    pub const fn report_access(&self) -> Option<&Stage10ReportAccessObservationV1> {
        self.report_access.as_ref()
    }
    /// Returns the stored XFC3 response, absent for historical XFC1/XFC2 values.
    #[must_use]
    pub fn frozen_user_response(&self) -> Option<&str> {
        self.frozen_user_response.as_deref()
    }
    /// Returns explicit missing evidence.
    #[must_use]
    pub fn missing_evidence(&self) -> &[String] {
        &self.input.missing_evidence
    }

    /// Returns explicit residual risks.
    #[must_use]
    pub fn residual_risks(&self) -> &[String] {
        &self.input.residual_risks
    }

    /// Returns the only judgment/decision pair supported by the factual final outcome.
    #[must_use]
    pub const fn judgment(&self) -> (JudgmentKind, NextDecision) {
        (JudgmentKind::FinalCloseReady, NextDecision::FinalClose)
    }
}

/// Invalid close evidence or binary payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseEvidenceError {
    /// The supplied sealed state is not the required close phase.
    StateMismatch,
    /// A required value is blank.
    Blank(&'static str),
    /// A value contains NUL.
    Nul(&'static str),
    /// A required collection is empty.
    EmptyCollection(&'static str),
    /// An identifier or artifact kind is duplicated.
    DuplicateValue(&'static str),
    /// A passed result contradicts its exact observation.
    ContradictoryPassedClaim(&'static str),
    /// A supplied report port is outside the valid `u16` range.
    InvalidPort,
    /// An artifact kind does not match the exact final location component.
    ArtifactLocationMismatch,
    /// Artifact observations do not follow the fixed v1 artifact order.
    NonCanonicalArtifactOrder,
    /// The encoded artifact manifest hash does not match its exact entries.
    ManifestHashMismatch,
    /// A complete final result retained explicit missing evidence.
    CompleteWithMissingEvidence,
    /// Binary input is malformed or noncanonical.
    InvalidEncoding,
}

impl fmt::Display for CloseEvidenceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for CloseEvidenceError {}

fn validate_text(field: &'static str, value: &str) -> Result<(), CloseEvidenceError> {
    if value.trim().is_empty() {
        Err(CloseEvidenceError::Blank(field))
    } else if value.contains('\0') {
        Err(CloseEvidenceError::Nul(field))
    } else {
        Ok(())
    }
}

fn validate_optional_text(
    field: &'static str,
    value: Option<&str>,
) -> Result<(), CloseEvidenceError> {
    if let Some(value) = value {
        validate_text(field, value)?;
    }
    Ok(())
}

fn validate_text_list(field: &'static str, values: &[String]) -> Result<(), CloseEvidenceError> {
    for value in values {
        validate_text(field, value)?;
    }
    Ok(())
}

fn validate_identifier_list(
    field: &'static str,
    values: &[String],
) -> Result<(), CloseEvidenceError> {
    if values.is_empty() {
        return Err(CloseEvidenceError::EmptyCollection(field));
    }
    validate_text_list(field, values)?;
    let mut unique = HashSet::new();
    if values.iter().any(|value| !unique.insert(value.as_str())) {
        return Err(CloseEvidenceError::DuplicateValue(field));
    }
    Ok(())
}

fn validate_port(port: NonZeroU64) -> Result<(), CloseEvidenceError> {
    u16::try_from(port.get()).map(|_| ()).map_err(|_| CloseEvidenceError::InvalidPort)
}

fn location_matches_artifact(location: &str, file_name: &str) -> bool {
    location == file_name
        || location
            .strip_suffix(file_name)
            .is_some_and(|prefix| prefix.ends_with('/') || prefix.ends_with('\\'))
}

fn report_location_matches_server(report_location: &str, server: &str, port: NonZeroU64) -> bool {
    let Some(remainder) = report_location
        .strip_prefix("http://")
        .or_else(|| report_location.strip_prefix("https://"))
    else {
        return false;
    };
    let authority_end = remainder.find(['/', '?', '#']).unwrap_or(remainder.len());
    let expected_authority = format!("{server}:{}", port.get());
    remainder[..authority_end] == expected_authority
}

fn decode_report_artifacts(
    reader: &mut Reader<'_>,
) -> Result<Vec<ReportArtifactEvidence>, CloseEvidenceError> {
    let artifact_count = reader.read_u32()?;
    let mut artifacts = Vec::with_capacity(
        usize::try_from(artifact_count).unwrap_or(0).min(reader.remaining_len()),
    );
    for _ in 0..artifact_count {
        artifacts.push(ReportArtifactEvidence::new(
            decode_artifact_kind(reader.read_u8()?)?,
            reader.read_string()?,
            reader.read_digest()?,
            reader.read_optional_digest()?,
            reader.read_optional_digest()?,
        )?);
    }
    Ok(artifacts)
}

fn decode_publication_binding(
    reader: &mut Reader<'_>,
) -> Result<Stage9PublicationBinding, CloseEvidenceError> {
    Stage9PublicationBinding::new(
        reader.read_string()?,
        reader.read_digest()?,
        reader.read_digest()?,
        reader.read_digest()?,
    )
}

fn validate_live_report_observations(
    input: &ReportCloseEvidenceInput,
) -> Result<(), CloseEvidenceError> {
    if input.browser.as_ref().is_some_and(|browser| {
        browser.check.outcome == CloseCheckOutcome::Passed
            && browser.observed_cycle_id.as_deref() != Some(input.cycle_id.as_str())
    }) {
        return Err(CloseEvidenceError::ContradictoryPassedClaim("browser_cycle"));
    }
    if let Some(browser) =
        input.browser.as_ref().filter(|browser| browser.check.outcome == CloseCheckOutcome::Passed)
    {
        let observed = browser
            .observed_report_location
            .as_deref()
            .ok_or(CloseEvidenceError::ContradictoryPassedClaim("browser_location"))?;
        let index = input
            .artifacts
            .iter()
            .find(|artifact| artifact.kind == ReportArtifactKind::IndexHtml)
            .ok_or(CloseEvidenceError::ContradictoryPassedClaim("browser_index_artifact"))?;
        if browser.expected_report_location != index.location
            || observed != index.location
            || browser.rendered_content_hash != index.readback_hash
        {
            return Err(CloseEvidenceError::ContradictoryPassedClaim("browser_index_readback"));
        }
        if let Some(server_evidence) =
            input.server.as_ref().filter(|server| server.check.outcome == CloseCheckOutcome::Passed)
        {
            let (Some(server), Some(port)) =
                (server_evidence.observed_server.as_deref(), server_evidence.observed_port)
            else {
                return Err(CloseEvidenceError::ContradictoryPassedClaim(
                    "browser_server_endpoint",
                ));
            };
            if !report_location_matches_server(observed, server, port) {
                return Err(CloseEvidenceError::ContradictoryPassedClaim(
                    "browser_server_endpoint",
                ));
            }
        }
    }
    if let Some(lifecycle) = &input.server_lifecycle {
        validate_text("server_lifecycle_owner_id", &lifecycle.owner_id)?;
        validate_text("server_lifecycle_stop_location", &lifecycle.stop_location)?;
        if let Some(server_evidence) =
            input.server.as_ref().filter(|server| server.check.outcome == CloseCheckOutcome::Passed)
        {
            let (Some(server), Some(port)) =
                (server_evidence.observed_server.as_deref(), server_evidence.observed_port)
            else {
                return Err(CloseEvidenceError::ContradictoryPassedClaim(
                    "lifecycle_server_endpoint",
                ));
            };
            if !report_location_matches_server(&lifecycle.stop_location, server, port) {
                return Err(CloseEvidenceError::ContradictoryPassedClaim(
                    "lifecycle_server_endpoint",
                ));
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum ReportArtifactProfile {
    Legacy,
    Bundled,
    DataOnly,
}

fn artifact_profile(
    artifacts: &[ReportArtifactEvidence],
) -> Result<ReportArtifactProfile, CloseEvidenceError> {
    let legacy = artifacts.iter().any(|artifact| {
        matches!(
            artifact.kind,
            ReportArtifactKind::DiffHtml
                | ReportArtifactKind::ReportJson
                | ReportArtifactKind::RawJson
                | ReportArtifactKind::AuditJson
                | ReportArtifactKind::ContextMarkdown
        )
    });
    let current = artifacts.iter().any(|artifact| {
        matches!(
            artifact.kind,
            ReportArtifactKind::ManifestJson
                | ReportArtifactKind::StylesCss
                | ReportArtifactKind::AppJs
        )
    });
    let data_only =
        artifacts.iter().any(|artifact| artifact.kind == ReportArtifactKind::ReportDataJson);
    match (legacy, current, data_only) {
        (_, _, true) if legacy || current => Err(CloseEvidenceError::InvalidEncoding),
        (_, _, true) => Ok(ReportArtifactProfile::DataOnly),
        (true, true, false) => Err(CloseEvidenceError::InvalidEncoding),
        (false, true, false) => Ok(ReportArtifactProfile::Bundled),
        _ => Ok(ReportArtifactProfile::Legacy),
    }
}

fn hash_artifact_manifest(artifacts: &[ReportArtifactEvidence]) -> Sha256Digest {
    let mut bytes = Vec::new();
    put_u32(&mut bytes, artifacts.len());
    for artifact in artifacts {
        bytes.push(artifact_kind_code(artifact.kind));
        put_string(&mut bytes, &artifact.location);
        bytes.extend_from_slice(artifact.built_hash.as_bytes());
        put_optional_digest(&mut bytes, artifact.published_hash);
        put_optional_digest(&mut bytes, artifact.readback_hash);
    }
    Sha256Digest::of_payload(&bytes)
}

const fn artifact_kind_code(kind: ReportArtifactKind) -> u8 {
    match kind {
        ReportArtifactKind::IndexHtml => 1,
        ReportArtifactKind::DiffHtml => 2,
        ReportArtifactKind::ReportJson => 3,
        ReportArtifactKind::RawJson => 4,
        ReportArtifactKind::AuditJson => 5,
        ReportArtifactKind::ContextMarkdown => 6,
        ReportArtifactKind::ManifestJson => 7,
        ReportArtifactKind::StylesCss => 8,
        ReportArtifactKind::AppJs => 9,
        ReportArtifactKind::ReportDataJson => 10,
    }
}

fn decode_artifact_kind(code: u8) -> Result<ReportArtifactKind, CloseEvidenceError> {
    match code {
        1 => Ok(ReportArtifactKind::IndexHtml),
        2 => Ok(ReportArtifactKind::DiffHtml),
        3 => Ok(ReportArtifactKind::ReportJson),
        4 => Ok(ReportArtifactKind::RawJson),
        5 => Ok(ReportArtifactKind::AuditJson),
        6 => Ok(ReportArtifactKind::ContextMarkdown),
        7 => Ok(ReportArtifactKind::ManifestJson),
        8 => Ok(ReportArtifactKind::StylesCss),
        9 => Ok(ReportArtifactKind::AppJs),
        10 => Ok(ReportArtifactKind::ReportDataJson),
        _ => Err(CloseEvidenceError::InvalidEncoding),
    }
}

const fn check_outcome_code(outcome: CloseCheckOutcome) -> u8 {
    match outcome {
        CloseCheckOutcome::Passed => 1,
        CloseCheckOutcome::Failed => 2,
        CloseCheckOutcome::Blocked => 3,
    }
}

fn decode_check_outcome(code: u8) -> Result<CloseCheckOutcome, CloseEvidenceError> {
    match code {
        1 => Ok(CloseCheckOutcome::Passed),
        2 => Ok(CloseCheckOutcome::Failed),
        3 => Ok(CloseCheckOutcome::Blocked),
        _ => Err(CloseEvidenceError::InvalidEncoding),
    }
}

const fn final_outcome_code(outcome: FinalReportOutcome) -> u8 {
    match outcome {
        FinalReportOutcome::Complete => 1,
        FinalReportOutcome::Failed => 2,
        FinalReportOutcome::Blocked => 3,
        FinalReportOutcome::Incomplete => 4,
    }
}

fn decode_final_outcome(code: u8) -> Result<FinalReportOutcome, CloseEvidenceError> {
    match code {
        1 => Ok(FinalReportOutcome::Complete),
        2 => Ok(FinalReportOutcome::Failed),
        3 => Ok(FinalReportOutcome::Blocked),
        4 => Ok(FinalReportOutcome::Incomplete),
        _ => Err(CloseEvidenceError::InvalidEncoding),
    }
}
fn validate_project_report_url(value: &str) -> Result<(), CloseEvidenceError> {
    let port = value
        .strip_prefix("http://127.0.0.1:")
        .and_then(|value| value.strip_suffix("/index.html"))
        .and_then(|value| value.parse::<u16>().ok().map(|port| (value, port)));
    if !matches!(port, Some((raw, port)) if port != 0 && raw == port.to_string()) {
        return Err(CloseEvidenceError::InvalidEncoding);
    }
    Ok(())
}
fn encode_report_access(output: &mut Vec<u8>, value: &Stage10ReportAccessObservationV1) {
    match value {
        Stage10ReportAccessObservationV1::Ready {
            project_report_url, publication_id, current_pointer_sha256, ..
        } => {
            output.push(1);
            put_string(output, project_report_url);
            put_string(output, publication_id);
            output.extend_from_slice(current_pointer_sha256.as_bytes());
        }
        Stage10ReportAccessObservationV1::Unavailable {
            stable_code, exact_detail, expected_publication_id,
        } => {
            output.extend_from_slice(&[2, *stable_code as u8]);
            put_string(output, exact_detail);
            put_string(output, expected_publication_id);
        }
    }
}
fn decode_report_access(
    reader: &mut Reader<'_>,
) -> Result<Stage10ReportAccessObservationV1, CloseEvidenceError> {
    match reader.read_u8()? {
        1 => Stage10ReportAccessObservationV1::ready(
            reader.read_string()?, reader.read_string()?, reader.read_digest()?,
        ),
        2 => {
            let code = match reader.read_u8()? {
                1 => Stage10ReportAccessUnavailableCodeV1::CurrentBindingChanged,
                2 => Stage10ReportAccessUnavailableCodeV1::CurrentUnavailable,
                3 => Stage10ReportAccessUnavailableCodeV1::ServerLifecycleUnavailable,
                4 => Stage10ReportAccessUnavailableCodeV1::ServerErrorDetailOversize,
                _ => return Err(CloseEvidenceError::InvalidEncoding),
            };
            Stage10ReportAccessObservationV1::unavailable(
                code,
                reader.read_string()?,
                reader.read_string()?,
            )
        }
        _ => Err(CloseEvidenceError::InvalidEncoding),
    }
}
fn put_u32(output: &mut Vec<u8>, value: usize) {
    output.extend_from_slice(
        &u32::try_from(value).expect("close payload collection length must fit u32").to_be_bytes(),
    );
}

fn put_u64(output: &mut Vec<u8>, value: u64) {
    output.extend_from_slice(&value.to_be_bytes());
}

fn put_bytes(output: &mut Vec<u8>, value: &[u8]) {
    put_u32(output, value.len());
    output.extend_from_slice(value);
}

fn put_string(output: &mut Vec<u8>, value: &str) {
    put_bytes(output, value.as_bytes());
}

fn put_strings(output: &mut Vec<u8>, values: &[String]) {
    put_u32(output, values.len());
    for value in values {
        put_string(output, value);
    }
}

fn put_optional_string(output: &mut Vec<u8>, value: Option<&str>) {
    output.push(u8::from(value.is_some()));
    if let Some(value) = value {
        put_string(output, value);
    }
}

fn put_optional_digest(output: &mut Vec<u8>, value: Option<Sha256Digest>) {
    output.push(u8::from(value.is_some()));
    if let Some(value) = value {
        output.extend_from_slice(value.as_bytes());
    }
}

fn put_optional_nonzero(output: &mut Vec<u8>, value: Option<NonZeroU64>) {
    output.push(u8::from(value.is_some()));
    if let Some(value) = value {
        put_u64(output, value.get());
    }
}

fn put_check(output: &mut Vec<u8>, check: &CloseCheck) {
    output.push(check_outcome_code(check.outcome));
    put_string(output, &check.detail);
}

fn read_nonzero(reader: &mut Reader<'_>) -> Result<NonZeroU64, CloseEvidenceError> {
    NonZeroU64::new(reader.read_u64()?).ok_or(CloseEvidenceError::InvalidEncoding)
}

struct Reader<'a> {
    remaining: &'a [u8],
}

impl<'a> Reader<'a> {
    const fn new(remaining: &'a [u8]) -> Self {
        Self { remaining }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], CloseEvidenceError> {
        if self.remaining.len() < length {
            return Err(CloseEvidenceError::InvalidEncoding);
        }
        let (value, remaining) = self.remaining.split_at(length);
        self.remaining = remaining;
        Ok(value)
    }

    fn read_u8(&mut self) -> Result<u8, CloseEvidenceError> {
        Ok(self.take(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32, CloseEvidenceError> {
        let bytes: [u8; 4] =
            self.take(4)?.try_into().map_err(|_| CloseEvidenceError::InvalidEncoding)?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn read_u64(&mut self) -> Result<u64, CloseEvidenceError> {
        let bytes: [u8; 8] =
            self.take(8)?.try_into().map_err(|_| CloseEvidenceError::InvalidEncoding)?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], CloseEvidenceError> {
        let length =
            usize::try_from(self.read_u32()?).map_err(|_| CloseEvidenceError::InvalidEncoding)?;
        self.take(length)
    }

    fn read_string(&mut self) -> Result<String, CloseEvidenceError> {
        String::from_utf8(self.read_bytes()?.to_vec())
            .map_err(|_| CloseEvidenceError::InvalidEncoding)
    }

    fn read_strings(&mut self) -> Result<Vec<String>, CloseEvidenceError> {
        let count = self.read_u32()?;
        let mut values =
            Vec::with_capacity(usize::try_from(count).unwrap_or(0).min(self.remaining.len()));
        for _ in 0..count {
            values.push(self.read_string()?);
        }
        Ok(values)
    }

    fn read_digest(&mut self) -> Result<Sha256Digest, CloseEvidenceError> {
        Sha256Digest::try_from_slice(self.take(32)?)
            .map_err(|_| CloseEvidenceError::InvalidEncoding)
    }

    fn read_optional_string(&mut self) -> Result<Option<String>, CloseEvidenceError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_string()?)),
            _ => Err(CloseEvidenceError::InvalidEncoding),
        }
    }

    fn read_optional_digest(&mut self) -> Result<Option<Sha256Digest>, CloseEvidenceError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_digest()?)),
            _ => Err(CloseEvidenceError::InvalidEncoding),
        }
    }

    fn read_optional_nonzero(&mut self) -> Result<Option<NonZeroU64>, CloseEvidenceError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(read_nonzero(self)?)),
            _ => Err(CloseEvidenceError::InvalidEncoding),
        }
    }

    fn read_check(&mut self) -> Result<CloseCheck, CloseEvidenceError> {
        CloseCheck::new(decode_check_outcome(self.read_u8()?)?, self.read_string()?)
    }

    const fn is_empty(&self) -> bool {
        self.remaining.is_empty()
    }

    const fn remaining_len(&self) -> usize {
        self.remaining.len()
    }
}
