use std::collections::BTreeSet;
use std::num::NonZeroU64;

use crate::canonical_cycle::{JudgmentKind, NextDecision};
use crate::canonical_evidence::CanonicalRole;
use crate::project_history::ReportableStageV1;

use super::{ProjectReportValidationError, ReportEvidenceReference, validate_text};

/// The exact contract selected by the stored Stage 5/7 instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageCodeChangeVersion {
    /// Original all-text file contract, retained for exact historical replay.
    V1,
    /// File inventory is independent of each file's line-diff availability.
    V2,
    /// Short return referencing program-retained full canonical evidence.
    V3,
    /// Short reference to program evidence with reviewed transition findings.
    V4,
    /// Program-owned full change set underlying V4 (never a worker return contract).
    StoredV3,
}

impl StageCodeChangeVersion {
    /// Whether the worker must return a reference to sealed program evidence.
    pub const fn is_stored_reference(self) -> bool {
        matches!(self, Self::V3 | Self::V4)
    }
    /// Exact wire header selected by the durable instruction.
    pub const fn header(self) -> &'static str {
        match self {
            Self::V1 => "XAVI_STAGE_CODE_CHANGE_SET_V1",
            Self::V3 => "XAVI_STAGE_CODE_CHANGE_REFERENCE_V1",
            Self::V4 => "XAVI_STAGE_CODE_CHANGE_REFERENCE_V2",
            Self::StoredV3 => "XAVI_STAGE_CODE_CHANGE_SET_V3",
            Self::V2 => "XAVI_STAGE_CODE_CHANGE_SET_V2",
        }
    }

    /// Exact JSON schema identifier paired with that header.
    pub const fn format_identifier(self) -> &'static str {
        match self {
            Self::V1 => "xavi.stage-code-change-set.v1",
            Self::V3 => "xavi.stage-code-change-reference.v1",
            Self::V4 => "xavi.stage-code-change-reference.v2",
            Self::StoredV3 => "xavi.stage-code-change-set.v3",
            Self::V2 => "xavi.stage-code-change-set.v2",
        }
    }
}

/// Stable outcome declared by a Stage 5 or Stage 7 code-change set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StageCodeChangeOutcomeV1 {
    /// One or more exact file changes are present.
    Changed,
    /// The producer explicitly reports that it made no file change.
    NoChange,
    /// The producer cannot represent the change under the V1 wire contract.
    Unavailable,
}

impl StageCodeChangeOutcomeV1 {
    /// Returns the exact wire value.
    #[must_use]
    pub const fn as_wire_value(self) -> &'static str {
        match self {
            Self::Changed => "changed",
            Self::NoChange => "no-change",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Exact producer-declared reason why code-change metadata is unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StageCodeChangeUnavailableReasonCodeV1 {
    /// At least one changed file is binary.
    BinaryChange,
    /// The producer cannot faithfully express the changed lines.
    UnrepresentableLines,
    /// The exact result exceeds the delegated return boundary.
    ExceedsReturnBound,
}

impl StageCodeChangeUnavailableReasonCodeV1 {
    /// Returns the exact wire value.
    #[must_use]
    pub const fn as_wire_value(self) -> &'static str {
        match self {
            Self::BinaryChange => "binary-change",
            Self::UnrepresentableLines => "unrepresentable-lines",
            Self::ExceedsReturnBound => "exceeds-return-bound",
        }
    }
}

/// Typed producer-declared code-change unavailability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageCodeChangeUnavailableReasonV1 {
    code: StageCodeChangeUnavailableReasonCodeV1,
    detail: String,
}

impl StageCodeChangeUnavailableReasonV1 {
    /// Creates an exact producer-declared reason.
    ///
    /// # Errors
    ///
    /// Returns an error when `detail` is blank or contains NUL.
    pub fn new(
        code: StageCodeChangeUnavailableReasonCodeV1,
        detail: impl Into<String>,
    ) -> Result<Self, ProjectReportValidationError> {
        let detail = detail.into();
        validate_text("code_change_unavailable_detail", &detail)?;
        Ok(Self { code, detail })
    }

    /// Returns the stable reason code.
    #[must_use]
    pub const fn code(&self) -> StageCodeChangeUnavailableReasonCodeV1 {
        self.code
    }

    /// Returns the exact producer detail.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// One exact lower-case SHA-256 value from the code-change wire contract.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageCodeChangeHashV1(String);

impl StageCodeChangeHashV1 {
    /// Validates one canonical 64-character lower-case hexadecimal SHA-256 value.
    ///
    /// # Errors
    ///
    /// Returns an error for any noncanonical digest text.
    pub fn new(value: impl Into<String>) -> Result<Self, ProjectReportValidationError> {
        let value = value.into();
        if value.len() != 64
            || !value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "a code-change SHA-256 must be 64 lower-case hexadecimal characters",
            ));
        }
        Ok(Self(value))
    }

    /// Returns the exact canonical wire value.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One normalized repository-relative path used by development evidence.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DevelopmentEvidencePathV1(String);

impl DevelopmentEvidencePathV1 {
    /// Validates one slash-delimited repository-relative path without normalization.
    ///
    /// # Errors
    ///
    /// Returns an error for blank, absolute, control-containing, backslash-containing, or
    /// dot-segment paths.
    pub fn new(value: impl Into<String>) -> Result<Self, ProjectReportValidationError> {
        let value = value.into();
        if value.is_empty()
            || value.trim() != value
            || value.starts_with('/')
            || value.ends_with('/')
            || value.contains('\\')
            || value.chars().any(char::is_control)
            || value.split('/').any(|component| {
                component.is_empty() || component == "." || component == ".."
            })
        {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "a development-evidence path must be an exact normalized repository-relative path",
            ));
        }
        Ok(Self(value))
    }

    /// Returns the exact path.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Exact file-level change kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StageCodeFileChangeKindV1 {
    /// A new file was added.
    Added,
    /// An existing file was modified.
    Modified,
    /// An existing file was deleted.
    Deleted,
}

impl StageCodeFileChangeKindV1 {
    /// Returns the exact wire value.
    #[must_use]
    pub const fn as_wire_value(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
        }
    }
}

/// Exact line kind in one code-change hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StageCodeChangeLineKindV1 {
    /// A line exists on both sides.
    Context,
    /// A line exists only after the change.
    Addition,
    /// A line exists only before the change.
    Deletion,
}

impl StageCodeChangeLineKindV1 {
    /// Returns the exact wire value.
    #[must_use]
    pub const fn as_wire_value(self) -> &'static str {
        match self {
            Self::Context => "context",
            Self::Addition => "addition",
            Self::Deletion => "deletion",
        }
    }
}

/// One exact decoded line in a code-change hunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageCodeChangeLineV1 {
    kind: StageCodeChangeLineKindV1,
    old_line: Option<NonZeroU64>,
    new_line: Option<NonZeroU64>,
    text: String,
}

impl StageCodeChangeLineV1 {
    /// Creates one line while enforcing the required-nullable line-number contract.
    ///
    /// # Errors
    ///
    /// Returns an error when line-number presence differs from `kind` or the exact line text
    /// contains a line ending or NUL.
    pub fn new(
        kind: StageCodeChangeLineKindV1,
        old_line: Option<NonZeroU64>,
        new_line: Option<NonZeroU64>,
        text: impl Into<String>,
    ) -> Result<Self, ProjectReportValidationError> {
        let valid_numbers = match kind {
            StageCodeChangeLineKindV1::Context => old_line.is_some() && new_line.is_some(),
            StageCodeChangeLineKindV1::Addition => old_line.is_none() && new_line.is_some(),
            StageCodeChangeLineKindV1::Deletion => old_line.is_some() && new_line.is_none(),
        };
        if !valid_numbers {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "code-change line numbers do not match the line kind",
            ));
        }
        let text = text.into();
        if text.chars().any(|character| matches!(character, '\0' | '\r' | '\n')) {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "code-change line text must contain exactly one logical line",
            ));
        }
        Ok(Self { kind, old_line, new_line, text })
    }

    /// Returns the line kind.
    #[must_use]
    pub const fn kind(&self) -> StageCodeChangeLineKindV1 {
        self.kind
    }

    /// Returns the old line number when applicable.
    #[must_use]
    pub const fn old_line(&self) -> Option<NonZeroU64> {
        self.old_line
    }

    /// Returns the new line number when applicable.
    #[must_use]
    pub const fn new_line(&self) -> Option<NonZeroU64> {
        self.new_line
    }

    /// Returns the exact line text without a line ending.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }
}

/// One exact decoded hunk in a changed file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageCodeChangeHunkV1 {
    old_start: u64,
    old_count: u64,
    new_start: u64,
    new_count: u64,
    lines: Vec<StageCodeChangeLineV1>,
}

impl StageCodeChangeHunkV1 {
    /// Creates a hunk whose line sequence exactly realizes both declared ranges.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty hunk, a count mismatch, a discontinuous line number, or
    /// integer overflow.
    pub fn new(
        old_start: u64,
        old_count: u64,
        new_start: u64,
        new_count: u64,
        lines: Vec<StageCodeChangeLineV1>,
    ) -> Result<Self, ProjectReportValidationError> {
        if lines.is_empty() {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "a code-change hunk requires one or more lines",
            ));
        }
        let mut old_cursor = old_start;
        let mut new_cursor = new_start;
        let mut observed_old = 0_u64;
        let mut observed_new = 0_u64;
        for line in &lines {
            if let Some(old_line) = line.old_line() {
                if old_line.get() != old_cursor {
                    return Err(ProjectReportValidationError::InvalidHierarchy(
                        "a code-change hunk has a discontinuous old line number",
                    ));
                }
                old_cursor = old_cursor.checked_add(1).ok_or(
                    ProjectReportValidationError::InvalidHierarchy(
                        "a code-change hunk line number overflowed",
                    ),
                )?;
                observed_old += 1;
            }
            if let Some(new_line) = line.new_line() {
                if new_line.get() != new_cursor {
                    return Err(ProjectReportValidationError::InvalidHierarchy(
                        "a code-change hunk has a discontinuous new line number",
                    ));
                }
                new_cursor = new_cursor.checked_add(1).ok_or(
                    ProjectReportValidationError::InvalidHierarchy(
                        "a code-change hunk line number overflowed",
                    ),
                )?;
                observed_new += 1;
            }
        }
        if observed_old != old_count || observed_new != new_count {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "a code-change hunk line count differs from its declared ranges",
            ));
        }
        Ok(Self { old_start, old_count, new_start, new_count, lines })
    }

    /// Returns the old-side starting line.
    #[must_use]
    pub const fn old_start(&self) -> u64 {
        self.old_start
    }

    /// Returns the old-side line count.
    #[must_use]
    pub const fn old_count(&self) -> u64 {
        self.old_count
    }

    /// Returns the new-side starting line.
    #[must_use]
    pub const fn new_start(&self) -> u64 {
        self.new_start
    }

    /// Returns the new-side line count.
    #[must_use]
    pub const fn new_count(&self) -> u64 {
        self.new_count
    }

    /// Returns exact hunk lines in wire order.
    #[must_use]
    pub fn lines(&self) -> &[StageCodeChangeLineV1] {
        &self.lines
    }
}

/// One exact changed file and its content hashes and hunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageCodeChangeFileV1 {
    path: DevelopmentEvidencePathV1,
    change_kind: StageCodeFileChangeKindV1,
    language: String,
    reason: String,
    before_sha256: Option<StageCodeChangeHashV1>,
    after_sha256: Option<StageCodeChangeHashV1>,
    hunks: Vec<StageCodeChangeHunkV1>,
    diff_unavailable_reason: Option<StageCodeChangeUnavailableReasonV1>,
}

impl StageCodeChangeFileV1 {
    /// Creates one changed file with hash presence matching its change kind.
    ///
    /// # Errors
    ///
    /// Returns an error for blank metadata, absent hunks, or an invalid before/after hash pair.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        path: DevelopmentEvidencePathV1,
        change_kind: StageCodeFileChangeKindV1,
        language: impl Into<String>,
        reason: impl Into<String>,
        before_sha256: Option<StageCodeChangeHashV1>,
        after_sha256: Option<StageCodeChangeHashV1>,
        hunks: Vec<StageCodeChangeHunkV1>,
    ) -> Result<Self, ProjectReportValidationError> {
        Self::with_diff_availability(path, change_kind, language, reason, before_sha256,
            after_sha256, hunks, None)
    }

    /// Keeps file identity even when this file's line diff cannot be represented.
    #[allow(clippy::too_many_arguments)]
    pub fn with_diff_availability(
        path: DevelopmentEvidencePathV1,
        change_kind: StageCodeFileChangeKindV1,
        language: impl Into<String>,
        reason: impl Into<String>,
        before_sha256: Option<StageCodeChangeHashV1>,
        after_sha256: Option<StageCodeChangeHashV1>,
        hunks: Vec<StageCodeChangeHunkV1>,
        diff_unavailable_reason: Option<StageCodeChangeUnavailableReasonV1>,
    ) -> Result<Self, ProjectReportValidationError> {
        let language = language.into();
        let reason = reason.into();
        validate_text("code_change_language", &language)?;
        validate_text("code_change_reason", &reason)?;
        if hunks.is_empty() != diff_unavailable_reason.is_some() {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "a changed file requires either hunks or an explicit unavailable diff reason",
            ));
        }
        let valid_hashes = match change_kind {
            StageCodeFileChangeKindV1::Added => {
                before_sha256.is_none() && after_sha256.is_some()
            }
            StageCodeFileChangeKindV1::Modified => {
                before_sha256.is_some() && after_sha256.is_some()
            }
            StageCodeFileChangeKindV1::Deleted => {
                before_sha256.is_some() && after_sha256.is_none()
            }
        };
        if !valid_hashes {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "code-change before/after hashes do not match the file change kind",
            ));
        }
        Ok(Self {
            path,
            change_kind,
            language,
            reason,
            before_sha256,
            after_sha256,
            hunks,
            diff_unavailable_reason,
        })
    }

    /// Why this file has no line diff; its identity and hashes remain available.
    #[must_use]
    pub const fn diff_unavailable_reason(&self) -> Option<&StageCodeChangeUnavailableReasonV1> {
        self.diff_unavailable_reason.as_ref()
    }

    /// Returns the exact repository-relative path.
    #[must_use]
    pub const fn path(&self) -> &DevelopmentEvidencePathV1 {
        &self.path
    }

    /// Returns the file change kind.
    #[must_use]
    pub const fn change_kind(&self) -> StageCodeFileChangeKindV1 {
        self.change_kind
    }

    /// Returns the producer-declared language.
    #[must_use]
    pub fn language(&self) -> &str {
        &self.language
    }

    /// Returns the producer-declared reason.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// Returns the exact old-content digest when applicable.
    #[must_use]
    pub const fn before_sha256(&self) -> Option<&StageCodeChangeHashV1> {
        self.before_sha256.as_ref()
    }

    /// Returns the exact new-content digest when applicable.
    #[must_use]
    pub const fn after_sha256(&self) -> Option<&StageCodeChangeHashV1> {
        self.after_sha256.as_ref()
    }

    /// Returns exact hunks in producer order.
    #[must_use]
    pub fn hunks(&self) -> &[StageCodeChangeHunkV1] {
        &self.hunks
    }
}

/// Exact accepted source authorizing a Stage 7 correction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageCodeCorrectionBasisV1 {
    /// A late finding in an immutable reviewed stage transition.
    TransitionFinding {
        /// Exact canonical transition identity.
        transition_record_id: String,
        /// Exact transition order.
        transition_order: NonZeroU64,
        /// Exact payload digest.
        transition_payload_sha256: String,
        /// Exact envelope digest.
        transition_envelope_sha256: String,
        /// Finding identity inside that transition.
        finding_id: String,
    },
    /// One accepted Stage 6 finding.
    Stage6Finding {
        /// Stage 6 attempt sequence.
        review_attempt_sequence: NonZeroU64,
        /// Exact Stage 6 return record.
        review_return_record_id: String,
        /// Exact finding identity.
        finding_id: String,
    },
    /// An accepted Stage 6 no-findings result.
    Stage6NoFindings {
        /// Stage 6 attempt sequence.
        review_attempt_sequence: NonZeroU64,
        /// Exact Stage 6 return record.
        review_return_record_id: String,
    },
    /// One exact Stage 8 verification return selected for correction.
    Stage8Verification {
        /// Stage 8 attempt sequence.
        verification_attempt_sequence: NonZeroU64,
        /// Exact Stage 8 return record.
        verification_return_record_id: String,
    },
}

impl StageCodeCorrectionBasisV1 {
    /// Creates a `stage6-finding` basis.
    pub fn stage6_finding(
        review_attempt_sequence: NonZeroU64,
        review_return_record_id: impl Into<String>,
        finding_id: impl Into<String>,
    ) -> Result<Self, ProjectReportValidationError> {
        let review_return_record_id = review_return_record_id.into();
        let finding_id = finding_id.into();
        validate_wire_id("review_return_record_id", &review_return_record_id)?;
        validate_wire_id("finding_id", &finding_id)?;
        Ok(Self::Stage6Finding {
            review_attempt_sequence,
            review_return_record_id,
            finding_id,
        })
    }

    /// Creates a `stage6-no-findings` basis.
    pub fn stage6_no_findings(
        review_attempt_sequence: NonZeroU64,
        review_return_record_id: impl Into<String>,
    ) -> Result<Self, ProjectReportValidationError> {
        let review_return_record_id = review_return_record_id.into();
        validate_wire_id("review_return_record_id", &review_return_record_id)?;
        Ok(Self::Stage6NoFindings { review_attempt_sequence, review_return_record_id })
    }

    /// Creates a `stage8-verification` basis.
    pub fn stage8_verification(
        verification_attempt_sequence: NonZeroU64,
        verification_return_record_id: impl Into<String>,
    ) -> Result<Self, ProjectReportValidationError> {
        let verification_return_record_id = verification_return_record_id.into();
        validate_wire_id("verification_return_record_id", &verification_return_record_id)?;
        Ok(Self::Stage8Verification {
            verification_attempt_sequence,
            verification_return_record_id,
        })
    }
}

/// Strict Stage 5/7 code-change metadata retained with its exact source reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageCodeChangeSetV1 {
    version: StageCodeChangeVersion,
    outcome: StageCodeChangeOutcomeV1,
    unavailable_reason: Option<StageCodeChangeUnavailableReasonV1>,
    correction_bases: Vec<StageCodeCorrectionBasisV1>,
    files: Vec<StageCodeChangeFileV1>,
    source_reference: ReportEvidenceReference,
}

impl StageCodeChangeSetV1 {
    /// Stable schema identifier declared on the wire.
    pub const FORMAT_IDENTIFIER: &str = "xavi.stage-code-change-set.v1";
    /// Exact wire header.
    pub const HEADER: &str = "XAVI_STAGE_CODE_CHANGE_SET_V1";

    /// Creates a set and validates the exact outcome/nullability/cardinality relationships.
    ///
    /// # Errors
    ///
    /// Returns an error for mismatched unavailable reason/files, duplicate files, or duplicate
    /// correction bases.
    pub fn new(
        outcome: StageCodeChangeOutcomeV1,
        unavailable_reason: Option<StageCodeChangeUnavailableReasonV1>,
        correction_bases: Vec<StageCodeCorrectionBasisV1>,
        files: Vec<StageCodeChangeFileV1>,
        source_reference: ReportEvidenceReference,
    ) -> Result<Self, ProjectReportValidationError> {
        Self::for_version(StageCodeChangeVersion::V1, outcome, unavailable_reason,
            correction_bases, files, source_reference)
    }

    /// Validates the file inventory under the exact instruction's version.
    pub fn for_version(
        version: StageCodeChangeVersion,
        outcome: StageCodeChangeOutcomeV1,
        unavailable_reason: Option<StageCodeChangeUnavailableReasonV1>,
        correction_bases: Vec<StageCodeCorrectionBasisV1>,
        files: Vec<StageCodeChangeFileV1>,
        source_reference: ReportEvidenceReference,
    ) -> Result<Self, ProjectReportValidationError> {
        if matches!(version, StageCodeChangeVersion::V3 | StageCodeChangeVersion::V4) {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "reference evidence must resolve to its declared stored change set",
            ));
        }
        if version == StageCodeChangeVersion::V1
            && files.iter().any(|file| file.diff_unavailable_reason().is_some())
        {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "V1 code changes cannot contain unavailable file diffs",
            ));
        }
        if matches!(version, StageCodeChangeVersion::V2 | StageCodeChangeVersion::StoredV3)
            && unavailable_reason.as_ref().is_some_and(|reason|
                reason.code() == StageCodeChangeUnavailableReasonCodeV1::BinaryChange)
        {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "a binary file must retain its file entry instead of making the set unavailable",
            ));
        }
        let valid_shape = match outcome {
            StageCodeChangeOutcomeV1::Changed => {
                unavailable_reason.is_none() && !files.is_empty()
            }
            StageCodeChangeOutcomeV1::NoChange => {
                unavailable_reason.is_none() && files.is_empty()
            }
            StageCodeChangeOutcomeV1::Unavailable => {
                unavailable_reason.is_some() && files.is_empty()
            }
        };
        if !valid_shape {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "code-change outcome does not match unavailable_reason and files",
            ));
        }
        let mut paths = BTreeSet::new();
        if files.iter().any(|file| !paths.insert(file.path().as_str().to_owned())) {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "a code-change set contains a duplicate file path",
            ));
        }
        if correction_bases
            .iter()
            .enumerate()
            .any(|(index, basis)| correction_bases[..index].contains(basis))
        {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "a code-change set contains a duplicate correction basis",
            ));
        }
        let mut stage6_authority: Option<(NonZeroU64, &str)> = None;
        let mut stage6_finding = false;
        let mut stage6_no_findings = false;
        let mut stage8_count = 0_usize;
        let mut transition_authority = None;
        for basis in &correction_bases {
            match basis {
                StageCodeCorrectionBasisV1::TransitionFinding {
                    transition_record_id, transition_order, transition_payload_sha256,
                    transition_envelope_sha256, finding_id,
                } => {
                    validate_wire_id("transition_record_id", transition_record_id)?;
                    validate_wire_id("finding_id", finding_id)?;
                    let key = (transition_record_id, transition_order, transition_payload_sha256, transition_envelope_sha256);
                    if version != StageCodeChangeVersion::StoredV3
                        || [transition_payload_sha256, transition_envelope_sha256].iter().any(|hash|
                            hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
                        || transition_authority.is_some_and(|old| old != key)
                    {
                        return Err(ProjectReportValidationError::InvalidHierarchy("invalid or mixed transition finding authority"));
                    }
                    transition_authority = Some(key);
                }
                StageCodeCorrectionBasisV1::Stage6Finding {
                    review_attempt_sequence,
                    review_return_record_id,
                    ..
                } => {
                    stage6_finding = true;
                    if let Some((attempt, record_id)) = stage6_authority {
                        if attempt != *review_attempt_sequence
                            || record_id != review_return_record_id.as_str()
                        {
                            return Err(ProjectReportValidationError::InvalidHierarchy(
                                "Stage 6 correction bases require one attempt and return",
                            ));
                        }
                    } else {
                        stage6_authority =
                            Some((*review_attempt_sequence, review_return_record_id));
                    }
                }
                StageCodeCorrectionBasisV1::Stage6NoFindings {
                    review_attempt_sequence,
                    review_return_record_id,
                } => {
                    stage6_no_findings = true;
                    if let Some((attempt, record_id)) = stage6_authority {
                        if attempt != *review_attempt_sequence
                            || record_id != review_return_record_id.as_str()
                        {
                            return Err(ProjectReportValidationError::InvalidHierarchy(
                                "Stage 6 correction bases require one attempt and return",
                            ));
                        }
                    } else {
                        stage6_authority =
                            Some((*review_attempt_sequence, review_return_record_id));
                    }
                }
                StageCodeCorrectionBasisV1::Stage8Verification { .. } => {
                    stage8_count += 1;
                }
            }
        }
        if transition_authority.is_some() && (stage6_authority.is_some() || stage8_count > 0) {
            return Err(ProjectReportValidationError::InvalidHierarchy("transition findings cannot be mixed with historical correction bases"));
        }
        if stage8_count > 0 && stage6_authority.is_some() {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "a code-change set cannot mix Stage 6 and Stage 8 authority",
            ));
        }
        if stage8_count > 1 {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "Stage 8 correction authority requires exactly one return",
            ));
        }
        if stage6_finding && stage6_no_findings {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "Stage 6 findings and no-findings authority cannot be mixed",
            ));
        }
        Ok(Self { version, outcome, unavailable_reason, correction_bases, files, source_reference })
    }

    /// Contract version of the retained return.
    #[must_use]
    pub const fn version(&self) -> StageCodeChangeVersion {
        self.version
    }

    /// Schema identifier to preserve when rendering this return.
    #[must_use]
    pub const fn format_identifier(&self) -> &'static str {
        self.version.format_identifier()
    }

    /// Returns the producer-declared outcome.
    #[must_use]
    pub const fn outcome(&self) -> StageCodeChangeOutcomeV1 {
        self.outcome
    }

    /// Returns the typed producer-declared reason only for `unavailable`.
    #[must_use]
    pub const fn unavailable_reason(&self) -> Option<&StageCodeChangeUnavailableReasonV1> {
        self.unavailable_reason.as_ref()
    }

    /// Returns exact accepted correction bases in wire order.
    #[must_use]
    pub fn correction_bases(&self) -> &[StageCodeCorrectionBasisV1] {
        &self.correction_bases
    }

    /// Returns exact files in wire order.
    #[must_use]
    pub fn files(&self) -> &[StageCodeChangeFileV1] {
        &self.files
    }

    /// Returns the exact producer return source.
    #[must_use]
    pub const fn source_reference(&self) -> &ReportEvidenceReference {
        &self.source_reference
    }
}

/// Stable Stage 6 review severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StageReviewFindingSeverityV1 {
    /// The result cannot safely advance.
    Blocker,
    /// A high-impact correctness issue.
    High,
    /// A material but non-blocking issue.
    Medium,
    /// A narrowly scoped low-impact issue.
    Low,
}

impl StageReviewFindingSeverityV1 {
    /// Returns the exact wire value.
    #[must_use]
    pub const fn as_wire_value(self) -> &'static str {
        match self {
            Self::Blocker => "blocker",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// One exact file or line-range location for a Stage 6 finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageReviewFindingLocationV1 {
    path: DevelopmentEvidencePathV1,
    line_start: Option<NonZeroU64>,
    line_end: Option<NonZeroU64>,
}

impl StageReviewFindingLocationV1 {
    /// Creates a file-level or closed line-range location.
    ///
    /// # Errors
    ///
    /// Returns an error unless both line bounds are null or both are present with start <= end.
    pub fn new(
        path: DevelopmentEvidencePathV1,
        line_start: Option<NonZeroU64>,
        line_end: Option<NonZeroU64>,
    ) -> Result<Self, ProjectReportValidationError> {
        match (line_start, line_end) {
            (None, None) => {}
            (Some(start), Some(end)) if start <= end => {}
            _ => {
                return Err(ProjectReportValidationError::InvalidHierarchy(
                    "review finding location must be a file or one ordered closed line range",
                ));
            }
        }
        Ok(Self { path, line_start, line_end })
    }

    /// Returns the exact path.
    #[must_use]
    pub const fn path(&self) -> &DevelopmentEvidencePathV1 {
        &self.path
    }

    /// Returns the inclusive start line when line-scoped.
    #[must_use]
    pub const fn line_start(&self) -> Option<NonZeroU64> {
        self.line_start
    }

    /// Returns the inclusive end line when line-scoped.
    #[must_use]
    pub const fn line_end(&self) -> Option<NonZeroU64> {
        self.line_end
    }
}

/// One exact Stage 6 review finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageReviewFindingV1 {
    finding_id: String,
    severity: StageReviewFindingSeverityV1,
    locations: Vec<StageReviewFindingLocationV1>,
    problem: String,
    impact: String,
    minimum_fix: String,
}

impl StageReviewFindingV1 {
    /// Creates one finding with exact identity, locations, and minimum correction.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid identity, duplicate locations, or blank text.
    pub fn new(
        finding_id: impl Into<String>,
        severity: StageReviewFindingSeverityV1,
        locations: Vec<StageReviewFindingLocationV1>,
        problem: impl Into<String>,
        impact: impl Into<String>,
        minimum_fix: impl Into<String>,
    ) -> Result<Self, ProjectReportValidationError> {
        let finding_id = finding_id.into();
        let problem = problem.into();
        let impact = impact.into();
        let minimum_fix = minimum_fix.into();
        validate_wire_id("finding_id", &finding_id)?;
        validate_text("review_finding_problem", &problem)?;
        validate_text("review_finding_impact", &impact)?;
        validate_text("review_finding_minimum_fix", &minimum_fix)?;
        if locations
            .iter()
            .enumerate()
            .any(|(index, location)| locations[..index].contains(location))
        {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "a review finding contains a duplicate location",
            ));
        }
        Ok(Self { finding_id, severity, locations, problem, impact, minimum_fix })
    }

    /// Returns the exact finding identity.
    #[must_use]
    pub fn finding_id(&self) -> &str {
        &self.finding_id
    }

    /// Returns the severity.
    #[must_use]
    pub const fn severity(&self) -> StageReviewFindingSeverityV1 {
        self.severity
    }

    /// Returns exact locations in wire order.
    #[must_use]
    pub fn locations(&self) -> &[StageReviewFindingLocationV1] {
        &self.locations
    }

    /// Returns the exact problem statement.
    #[must_use]
    pub fn problem(&self) -> &str {
        &self.problem
    }

    /// Returns the exact impact statement.
    #[must_use]
    pub fn impact(&self) -> &str {
        &self.impact
    }

    /// Returns the exact minimum fix.
    #[must_use]
    pub fn minimum_fix(&self) -> &str {
        &self.minimum_fix
    }
}

/// Stable Stage 6 review-set outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StageReviewFindingOutcomeV1 {
    /// The reviewer found no accepted issue.
    NoFindings,
    /// One or more exact findings are present.
    Findings,
}

impl StageReviewFindingOutcomeV1 {
    /// Returns the exact wire value.
    #[must_use]
    pub const fn as_wire_value(self) -> &'static str {
        match self {
            Self::NoFindings => "no-findings",
            Self::Findings => "findings",
        }
    }
}

/// Strict Stage 6 review-finding metadata retained with its exact source reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageReviewFindingSetV1 {
    outcome: StageReviewFindingOutcomeV1,
    findings: Vec<StageReviewFindingV1>,
    source_reference: ReportEvidenceReference,
}

impl StageReviewFindingSetV1 {
    /// Stable schema identifier declared on the wire.
    pub const FORMAT_IDENTIFIER: &str = "xavi.stage-review-finding-set.v1";
    /// Exact wire header.
    pub const HEADER: &str = "XAVI_STAGE_REVIEW_FINDING_SET_V1";

    /// Creates a review set whose finding cardinality exactly matches its outcome.
    ///
    /// # Errors
    ///
    /// Returns an error for an outcome/cardinality mismatch or duplicate finding identity.
    pub fn new(
        outcome: StageReviewFindingOutcomeV1,
        findings: Vec<StageReviewFindingV1>,
        source_reference: ReportEvidenceReference,
    ) -> Result<Self, ProjectReportValidationError> {
        let valid_shape = match outcome {
            StageReviewFindingOutcomeV1::NoFindings => findings.is_empty(),
            StageReviewFindingOutcomeV1::Findings => !findings.is_empty(),
        };
        if !valid_shape {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "review-finding outcome does not match findings cardinality",
            ));
        }
        let mut finding_ids = BTreeSet::new();
        if findings
            .iter()
            .any(|finding| !finding_ids.insert(finding.finding_id().to_owned()))
        {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "a review-finding set contains a duplicate finding identity",
            ));
        }
        Ok(Self { outcome, findings, source_reference })
    }

    /// Returns the exact outcome.
    #[must_use]
    pub const fn outcome(&self) -> StageReviewFindingOutcomeV1 {
        self.outcome
    }

    /// Returns findings in exact wire order.
    #[must_use]
    pub fn findings(&self) -> &[StageReviewFindingV1] {
        &self.findings
    }

    /// Returns the exact producer return source.
    #[must_use]
    pub const fn source_reference(&self) -> &ReportEvidenceReference {
        &self.source_reference
    }
}

/// Typed orchestra judgment and next decision retained separately from delegated output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrchestraDecisionV1 {
    kind: JudgmentKind,
    rationale: String,
    next: NextDecision,
    source_reference: ReportEvidenceReference,
}

impl OrchestraDecisionV1 {
    /// Creates one exact orchestra decision projection.
    ///
    /// # Errors
    ///
    /// Returns an error when the exact persisted rationale is blank or contains NUL.
    pub fn new(
        kind: JudgmentKind,
        rationale: impl Into<String>,
        next: NextDecision,
        source_reference: ReportEvidenceReference,
    ) -> Result<Self, ProjectReportValidationError> {
        let rationale = rationale.into();
        validate_text("orchestra_decision_rationale", &rationale)?;
        Ok(Self { kind, rationale, next, source_reference })
    }

    /// Returns the exact judgment kind.
    #[must_use]
    pub const fn kind(&self) -> JudgmentKind {
        self.kind
    }

    /// Returns the exact persisted judgment rationale without normalization.
    #[must_use]
    pub fn rationale(&self) -> &str {
        &self.rationale
    }

    /// Returns the exact next decision.
    #[must_use]
    pub const fn next(&self) -> NextDecision {
        self.next
    }

    /// Returns the exact judgment source.
    #[must_use]
    pub const fn source_reference(&self) -> &ReportEvidenceReference {
        &self.source_reference
    }
}

/// Exact Stage 4 through Stage 8 delegated instruction projected from its durable injection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedInstructionV1 {
    target_role: CanonicalRole,
    purpose: String,
    stage_work_information: String,
    approved_scope: String,
    success_criteria: String,
    stop_criteria: String,
    source_reference: ReportEvidenceReference,
}

impl DelegatedInstructionV1 {
    /// Creates one complete delegated-instruction projection.
    ///
    /// # Errors
    ///
    /// Returns an error when any exact text field is blank or contains NUL.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        target_role: CanonicalRole,
        purpose: impl Into<String>,
        stage_work_information: impl Into<String>,
        approved_scope: impl Into<String>,
        success_criteria: impl Into<String>,
        stop_criteria: impl Into<String>,
        source_reference: ReportEvidenceReference,
    ) -> Result<Self, ProjectReportValidationError> {
        let purpose = purpose.into();
        let stage_work_information = stage_work_information.into();
        let approved_scope = approved_scope.into();
        let success_criteria = success_criteria.into();
        let stop_criteria = stop_criteria.into();
        for (field, value) in [
            ("delegated_instruction_purpose", purpose.as_str()),
            ("delegated_instruction_stage_work_information", stage_work_information.as_str()),
            ("delegated_instruction_approved_scope", approved_scope.as_str()),
            ("delegated_instruction_success_criteria", success_criteria.as_str()),
            ("delegated_instruction_stop_criteria", stop_criteria.as_str()),
        ] {
            validate_text(field, value)?;
        }
        Ok(Self {
            target_role,
            purpose,
            stage_work_information,
            approved_scope,
            success_criteria,
            stop_criteria,
            source_reference,
        })
    }

    /// Returns the delegated role.
    #[must_use]
    pub const fn target_role(&self) -> CanonicalRole {
        self.target_role
    }

    /// Returns the exact purpose.
    #[must_use]
    pub fn purpose(&self) -> &str {
        &self.purpose
    }

    /// Returns the exact stage work information.
    #[must_use]
    pub fn stage_work_information(&self) -> &str {
        &self.stage_work_information
    }

    /// Returns the exact approved scope.
    #[must_use]
    pub fn approved_scope(&self) -> &str {
        &self.approved_scope
    }

    /// Returns the exact success criteria.
    #[must_use]
    pub fn success_criteria(&self) -> &str {
        &self.success_criteria
    }

    /// Returns the exact stop criteria.
    #[must_use]
    pub fn stop_criteria(&self) -> &str {
        &self.stop_criteria
    }

    /// Returns the exact injection source.
    #[must_use]
    pub const fn source_reference(&self) -> &ReportEvidenceReference {
        &self.source_reference
    }
}

/// Truthful reason why a typed report projection is unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DevelopmentEvidenceUnavailableOriginV1 {
    /// The delegated producer explicitly declared an unavailable typed outcome.
    ProducerDeclared,
    /// Historical evidence predates this contract.
    LegacyAbsent,
    /// The expected exact source is missing.
    Missing,
    /// The exact source is present but malformed.
    Malformed,
    /// The exact source was rejected as oversized without truncation.
    Oversized,
    /// A non-authority aggregate fragment deliberately excludes the typed body.
    AggregateExcluded,
}

/// Availability of one Stage 4 through Stage 8 delegated instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DelegatedInstructionAvailabilityV1 {
    /// A complete instruction was reconstructed.
    Available(DelegatedInstructionV1),
    /// The instruction is unavailable for an explicit reason.
    Unavailable {
        /// Stable origin of the absence.
        origin: DevelopmentEvidenceUnavailableOriginV1,
        /// Exact nonblank reason; no partial body is retained here.
        reason: String,
    },
    /// Delegated instruction does not apply to this attempt.
    NotApplicable,
}

impl DelegatedInstructionAvailabilityV1 {
    /// Creates an explicit unavailable value without retaining a truncated partial body.
    ///
    /// # Errors
    ///
    /// Returns an error when the reason is blank or contains NUL.
    pub fn unavailable(
        origin: DevelopmentEvidenceUnavailableOriginV1,
        reason: impl Into<String>,
    ) -> Result<Self, ProjectReportValidationError> {
        let reason = reason.into();
        validate_text("delegated_instruction_unavailable_reason", &reason)?;
        Ok(Self::Unavailable { origin, reason })
    }

    /// Returns the available instruction when present.
    #[must_use]
    pub const fn instruction(&self) -> Option<&DelegatedInstructionV1> {
        match self {
            Self::Available(instruction) => Some(instruction),
            Self::Unavailable { .. } | Self::NotApplicable => None,
        }
    }

    /// Returns the unavailability origin when explicitly unavailable.
    #[must_use]
    pub const fn unavailable_origin(&self) -> Option<DevelopmentEvidenceUnavailableOriginV1> {
        match self {
            Self::Unavailable { origin, .. } => Some(*origin),
            Self::Available(_) | Self::NotApplicable => None,
        }
    }

    /// Returns the exact unavailability reason.
    #[must_use]
    pub fn unavailable_reason(&self) -> Option<&str> {
        match self {
            Self::Unavailable { reason, .. } => Some(reason),
            Self::Available(_) | Self::NotApplicable => None,
        }
    }
}

/// Exact owner contract for one logical attempt repeated across report-input fragments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptAuthorityV1 {
    logical_cycle_id: String,
    stage: ReportableStageV1,
    attempt_sequence: NonZeroU64,
    owner_report_input_key: String,
    lineage_report_input_keys: Vec<String>,
    authority_record: ReportEvidenceReference,
}

impl AttemptAuthorityV1 {
    /// Creates one attempt authority with a unique lineage containing its owner.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid identifiers, empty/duplicate lineage, or missing owner lineage.
    pub fn new(
        logical_cycle_id: impl Into<String>,
        stage: ReportableStageV1,
        attempt_sequence: NonZeroU64,
        owner_report_input_key: impl Into<String>,
        lineage_report_input_keys: Vec<String>,
        authority_record: ReportEvidenceReference,
    ) -> Result<Self, ProjectReportValidationError> {
        let logical_cycle_id = logical_cycle_id.into();
        let owner_report_input_key = owner_report_input_key.into();
        validate_text("authority_logical_cycle_id", &logical_cycle_id)?;
        validate_text("authority_owner_report_input_key", &owner_report_input_key)?;
        if lineage_report_input_keys.is_empty() {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "attempt authority requires nonempty report-input lineage",
            ));
        }
        let mut lineage = BTreeSet::new();
        for key in &lineage_report_input_keys {
            validate_text("authority_lineage_report_input_key", key)?;
            if !lineage.insert(key.clone()) {
                return Err(ProjectReportValidationError::InvalidHierarchy(
                    "attempt authority contains duplicate report-input lineage",
                ));
            }
        }
        if !lineage.contains(&owner_report_input_key) {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "attempt authority lineage does not contain its owner report-input key",
            ));
        }
        Ok(Self {
            logical_cycle_id,
            stage,
            attempt_sequence,
            owner_report_input_key,
            lineage_report_input_keys,
            authority_record,
        })
    }

    /// Returns the exact logical cycle.
    #[must_use]
    pub fn logical_cycle_id(&self) -> &str {
        &self.logical_cycle_id
    }

    /// Returns the exact reportable stage.
    #[must_use]
    pub const fn stage(&self) -> ReportableStageV1 {
        self.stage
    }

    /// Returns the exact logical attempt sequence.
    #[must_use]
    pub const fn attempt_sequence(&self) -> NonZeroU64 {
        self.attempt_sequence
    }

    /// Returns the only report input allowed to own typed attempt evidence.
    #[must_use]
    pub fn owner_report_input_key(&self) -> &str {
        &self.owner_report_input_key
    }

    /// Returns exact report-input lineage in declared order.
    #[must_use]
    pub fn lineage_report_input_keys(&self) -> &[String] {
        &self.lineage_report_input_keys
    }

    /// Returns the exact authority source record.
    #[must_use]
    pub const fn authority_record(&self) -> &ReportEvidenceReference {
        &self.authority_record
    }
}

/// Fragment role for a future authority-aware Stage 9 reporter input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptFragmentRoleV1 {
    /// This fragment is the exact typed-evidence owner.
    Authority(AttemptAuthorityV1),
    /// This fragment resolves to the named owner and authority source.
    CoveredBy {
        /// Exact owning report-input key.
        owner_report_input_key: String,
        /// Exact authority source record.
        authority_record: ReportEvidenceReference,
    },
}

impl AttemptFragmentRoleV1 {
    /// Creates a covered fragment reference.
    ///
    /// # Errors
    ///
    /// Returns an error for a blank or NUL-containing owner key.
    pub fn covered_by(
        owner_report_input_key: impl Into<String>,
        authority_record: ReportEvidenceReference,
    ) -> Result<Self, ProjectReportValidationError> {
        let owner_report_input_key = owner_report_input_key.into();
        validate_text("covered_owner_report_input_key", &owner_report_input_key)?;
        Ok(Self::CoveredBy { owner_report_input_key, authority_record })
    }

    /// Returns authority details only for the owner fragment.
    #[must_use]
    pub const fn authority(&self) -> Option<&AttemptAuthorityV1> {
        match self {
            Self::Authority(authority) => Some(authority),
            Self::CoveredBy { .. } => None,
        }
    }

    /// Returns the exact owner report-input key.
    #[must_use]
    pub fn owner_report_input_key(&self) -> &str {
        match self {
            Self::Authority(authority) => authority.owner_report_input_key(),
            Self::CoveredBy { owner_report_input_key, .. } => owner_report_input_key,
        }
    }

    /// Returns the exact authority source record.
    #[must_use]
    pub const fn authority_record(&self) -> &ReportEvidenceReference {
        match self {
            Self::Authority(authority) => authority.authority_record(),
            Self::CoveredBy { authority_record, .. } => authority_record,
        }
    }

    /// Returns whether this fragment delegates ownership to another report input.
    #[must_use]
    pub const fn is_covered_by(&self) -> bool {
        matches!(self, Self::CoveredBy { .. })
    }
}

fn validate_wire_id(
    field: &'static str,
    value: &str,
) -> Result<(), ProjectReportValidationError> {
    if value.is_empty()
        || value.trim() != value
        || value == "-"
        || value.chars().any(char::is_control)
    {
        return Err(ProjectReportValidationError::InvalidHierarchy(match field {
            "finding_id" => "a finding ID must be an exact nonblank one-line wire value",
            "review_return_record_id" => {
                "a review return record ID must be an exact nonblank one-line wire value"
            }
            "verification_return_record_id" => {
                "a verification return record ID must be an exact nonblank one-line wire value"
            }
            _ => "a development-evidence ID must be an exact nonblank one-line wire value",
        }));
    }
    Ok(())
}
