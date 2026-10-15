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
}

impl StageCodeChangeVersion {
    /// Exact wire header selected by the durable instruction.
    pub const fn header(self) -> &'static str {
        match self {
            Self::V1 => "XAVI_STAGE_CODE_CHANGE_SET_V1",
            Self::V3 => "XAVI_STAGE_CODE_CHANGE_REFERENCE_V1",
            Self::V2 => "XAVI_STAGE_CODE_CHANGE_SET_V2",
        }
    }

    /// Exact JSON schema identifier paired with that header.
    pub const fn format_identifier(self) -> &'static str {
        match self {
            Self::V1 => "xavi.stage-code-change-set.v1",
            Self::V3 => "xavi.stage-code-change-reference.v1",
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
                "코드 변경 SHA-256은 소문자 16진수 64자리여야 합니다",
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
                "개발 근거 경로는 정확히 정규화된 저장소 기준 상대 경로여야 합니다",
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
                "코드 변경 줄 번호가 줄 종류와 다릅니다",
            ));
        }
        let text = text.into();
        if text.chars().any(|character| matches!(character, '\0' | '\r' | '\n')) {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "코드 변경 줄 내용에는 논리 줄이 정확히 하나여야 합니다",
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
                "코드 변경 구간에는 줄이 하나 이상 필요합니다",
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
                        "코드 변경 구간의 이전 줄 번호가 연속되지 않습니다",
                    ));
                }
                old_cursor = old_cursor.checked_add(1).ok_or(
                    ProjectReportValidationError::InvalidHierarchy(
                        "코드 변경 구간 줄 번호 범위를 초과했습니다",
                    ),
                )?;
                observed_old += 1;
            }
            if let Some(new_line) = line.new_line() {
                if new_line.get() != new_cursor {
                    return Err(ProjectReportValidationError::InvalidHierarchy(
                        "코드 변경 구간의 이후 줄 번호가 연속되지 않습니다",
                    ));
                }
                new_cursor = new_cursor.checked_add(1).ok_or(
                    ProjectReportValidationError::InvalidHierarchy(
                        "코드 변경 구간 줄 번호 범위를 초과했습니다",
                    ),
                )?;
                observed_new += 1;
            }
        }
        if observed_old != old_count || observed_new != new_count {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "코드 변경 구간 줄 개수가 선언된 범위와 다릅니다",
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
                "변경 파일에는 변경 구간 또는 명시적인 비교 미제공 사유가 필요합니다",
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
                "코드 변경 이전·이후 해시가 파일 변경 종류와 다릅니다",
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
        if version == StageCodeChangeVersion::V3 {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "참조 근거는 저장된 V2 변경 집합으로 해석되어야 합니다",
            ));
        }
        if version == StageCodeChangeVersion::V1
            && files.iter().any(|file| file.diff_unavailable_reason().is_some())
        {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "V1 코드 변경에는 미제공 파일 비교가 포함될 수 없습니다",
            ));
        }
        if version == StageCodeChangeVersion::V2
            && unavailable_reason.as_ref().is_some_and(|reason|
                reason.code() == StageCodeChangeUnavailableReasonCodeV1::BinaryChange)
        {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "바이너리 파일 때문에 전체 집합을 미제공으로 만들지 말고 해당 파일 항목을 유지해야 합니다",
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
                "코드 변경 결과가 unavailable_reason 및 files와 다릅니다",
            ));
        }
        let mut paths = BTreeSet::new();
        if files.iter().any(|file| !paths.insert(file.path().as_str().to_owned())) {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "코드 변경 집합에 파일 경로가 중복됐습니다",
            ));
        }
        if correction_bases
            .iter()
            .enumerate()
            .any(|(index, basis)| correction_bases[..index].contains(basis))
        {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "코드 변경 집합에 정정 근거가 중복됐습니다",
            ));
        }
        let mut stage6_authority: Option<(NonZeroU64, &str)> = None;
        let mut stage6_finding = false;
        let mut stage6_no_findings = false;
        let mut stage8_count = 0_usize;
        for basis in &correction_bases {
            match basis {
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
                                "Stage 6 정정 근거에는 시도와 반환 하나가 필요합니다",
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
                                "Stage 6 정정 근거에는 시도와 반환 하나가 필요합니다",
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
        if stage8_count > 0 && stage6_authority.is_some() {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "코드 변경 집합에서 Stage 6과 Stage 8 권한을 혼합할 수 없습니다",
            ));
        }
        if stage8_count > 1 {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "Stage 8 정정 권한에는 반환이 정확히 하나여야 합니다",
            ));
        }
        if stage6_finding && stage6_no_findings {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "Stage 6의 지적 있음과 지적 없음 권한은 혼합할 수 없습니다",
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
                    "검토 지적 위치는 파일 또는 순서 있는 닫힌 줄 범위 하나여야 합니다",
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
                "검토 지적에 위치가 중복됐습니다",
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
                "검토 지적 결과가 지적 개수와 다릅니다",
            ));
        }
        let mut finding_ids = BTreeSet::new();
        if findings
            .iter()
            .any(|finding| !finding_ids.insert(finding.finding_id().to_owned()))
        {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "검토 지적 집합에 지적 식별 정보가 중복됐습니다",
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
                "시도 권한에는 비어 있지 않은 보고 입력 계보가 필요합니다",
            ));
        }
        let mut lineage = BTreeSet::new();
        for key in &lineage_report_input_keys {
            validate_text("authority_lineage_report_input_key", key)?;
            if !lineage.insert(key.clone()) {
                return Err(ProjectReportValidationError::InvalidHierarchy(
                    "시도 권한에 보고 입력 계보가 중복됐습니다",
                ));
            }
        }
        if !lineage.contains(&owner_report_input_key) {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "시도 권한 계보에 소유 보고 입력 키가 없습니다",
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
            "finding_id" => "지적 식별자는 정확하고 비어 있지 않은 한 줄 전송 값이어야 합니다",
            "review_return_record_id" => {
                "검토 반환 기록 식별자는 정확하고 비어 있지 않은 한 줄 전송 값이어야 합니다"
            }
            "verification_return_record_id" => {
                "검증 반환 기록 식별자는 정확하고 비어 있지 않은 한 줄 전송 값이어야 합니다"
            }
            _ => "개발 근거 식별자는 정확하고 비어 있지 않은 한 줄 전송 값이어야 합니다",
        }));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::canonical_evidence::Sha256Digest;

    use super::*;

    fn nonzero(value: u64) -> NonZeroU64 {
        NonZeroU64::new(value).expect("fixture should be nonzero")
    }

    fn source(order: u64, record_id: &str) -> ReportEvidenceReference {
        ReportEvidenceReference::new(
            nonzero(order),
            record_id,
            format!("canonical://record/{record_id}"),
            Sha256Digest::of_payload(record_id.as_bytes()),
        )
        .expect("fixture source should validate")
    }

    fn hash(byte: char) -> StageCodeChangeHashV1 {
        StageCodeChangeHashV1::new(byte.to_string().repeat(64))
            .expect("fixture hash should validate")
    }

    #[test]
    fn code_change_set_validates_wire_hashes_hunks_lines_and_explicit_unavailable() {
        let path = DevelopmentEvidencePathV1::new("src/lib.rs")
            .expect("relative path should validate");
        let lines = vec![
            StageCodeChangeLineV1::new(
                StageCodeChangeLineKindV1::Deletion,
                Some(nonzero(4)),
                None,
                "old",
            )
            .expect("deletion should validate"),
            StageCodeChangeLineV1::new(
                StageCodeChangeLineKindV1::Addition,
                None,
                Some(nonzero(4)),
                "new",
            )
            .expect("addition should validate"),
        ];
        let hunk = StageCodeChangeHunkV1::new(4, 1, 4, 1, lines)
            .expect("exact hunk counts should validate");
        let file = StageCodeChangeFileV1::new(
            path,
            StageCodeFileChangeKindV1::Modified,
            "rust",
            "replace exact value",
            Some(hash('a')),
            Some(hash('b')),
            vec![hunk.clone()],
        )
        .expect("modified hashes should validate");
        let changed = StageCodeChangeSetV1::new(
            StageCodeChangeOutcomeV1::Changed,
            None,
            Vec::new(),
            vec![file],
            source(1, "return-5"),
        )
        .expect("changed set should validate");
        assert_eq!(changed.files()[0].hunks()[0].lines().len(), 2);

        assert!(StageCodeChangeHashV1::new("A".repeat(64)).is_err());
        assert!(StageCodeChangeHunkV1::new(4, 2, 4, 1, hunk.lines().to_vec()).is_err());
        assert!(
            StageCodeChangeLineV1::new(
                StageCodeChangeLineKindV1::Addition,
                Some(nonzero(4)),
                Some(nonzero(4)),
                "mixed",
            )
            .is_err()
        );

        let unavailable_reason = StageCodeChangeUnavailableReasonV1::new(
            StageCodeChangeUnavailableReasonCodeV1::BinaryChange,
            "binary file has no faithful line representation",
        )
        .expect("explicit reason should validate");
        let unavailable = StageCodeChangeSetV1::new(
            StageCodeChangeOutcomeV1::Unavailable,
            Some(unavailable_reason),
            Vec::new(),
            Vec::new(),
            source(2, "return-7"),
        )
        .expect("explicit unavailable should validate");
        assert_eq!(unavailable.outcome(), StageCodeChangeOutcomeV1::Unavailable);
        assert!(
            StageCodeChangeSetV1::new(
                StageCodeChangeOutcomeV1::Unavailable,
                None,
                Vec::new(),
                Vec::new(),
                source(3, "return-invalid"),
            )
            .is_err()
        );
    }

    #[test]
    fn code_change_set_rejects_incoherent_correction_authority() {
        let attempt = nonzero(2);
        let cases = [
            vec![
                StageCodeCorrectionBasisV1::stage6_finding(attempt, "review-1", "F-1")
                    .unwrap(),
                StageCodeCorrectionBasisV1::stage8_verification(attempt, "verify-1").unwrap(),
            ],
            vec![
                StageCodeCorrectionBasisV1::stage6_finding(attempt, "review-1", "F-1")
                    .unwrap(),
                StageCodeCorrectionBasisV1::stage6_finding(attempt, "review-2", "F-2")
                    .unwrap(),
            ],
            vec![
                StageCodeCorrectionBasisV1::stage6_no_findings(attempt, "review-1").unwrap(),
                StageCodeCorrectionBasisV1::stage6_finding(attempt, "review-1", "F-1")
                    .unwrap(),
            ],
            vec![
                StageCodeCorrectionBasisV1::stage8_verification(attempt, "verify-1").unwrap(),
                StageCodeCorrectionBasisV1::stage8_verification(attempt, "verify-2").unwrap(),
            ],
        ];
        for (index, bases) in cases.into_iter().enumerate() {
            assert!(
                StageCodeChangeSetV1::new(
                    StageCodeChangeOutcomeV1::NoChange,
                    None,
                    bases,
                    Vec::new(),
                    source(10 + index as u64, &format!("invalid-{index}")),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn review_finding_set_validates_exact_wire_ids_locations_and_no_findings() {
        let location = StageReviewFindingLocationV1::new(
            DevelopmentEvidencePathV1::new("src/review.rs")
                .expect("relative path should validate"),
            Some(nonzero(8)),
            Some(nonzero(11)),
        )
        .expect("closed location should validate");
        let finding = StageReviewFindingV1::new(
            "F-1",
            StageReviewFindingSeverityV1::High,
            vec![location],
            "the branch drops an exact source",
            "the report can claim incomplete evidence",
            "retain the source and fail closed",
        )
        .expect("finding should validate");
        let architectural_finding = StageReviewFindingV1::new(
            "F-2",
            StageReviewFindingSeverityV1::Low,
            Vec::new(),
            "the boundary ownership is ambiguous",
            "the implementation can diverge across layers",
            "assign one owning layer",
        )
        .expect("architectural finding without locations should validate");
        assert!(architectural_finding.locations().is_empty());
        let findings = StageReviewFindingSetV1::new(
            StageReviewFindingOutcomeV1::Findings,
            vec![finding],
            source(4, "return-6"),
        )
        .expect("finding outcome should validate");
        assert_eq!(findings.findings()[0].finding_id(), "F-1");

        let no_findings = StageReviewFindingSetV1::new(
            StageReviewFindingOutcomeV1::NoFindings,
            Vec::new(),
            source(5, "return-6-none"),
        )
        .expect("no-findings should require an empty array");
        assert!(no_findings.findings().is_empty());
        assert!(
            StageReviewFindingV1::new(
                " F-2",
                StageReviewFindingSeverityV1::Low,
                vec![StageReviewFindingLocationV1::new(
                    DevelopmentEvidencePathV1::new("src/lib.rs").expect("path"),
                    None,
                    None,
                )
                .expect("file location")],
                "problem",
                "impact",
                "fix",
            )
            .is_err()
        );
        assert!(
            StageReviewFindingLocationV1::new(
                DevelopmentEvidencePathV1::new("src/lib.rs").expect("path"),
                Some(nonzero(9)),
                None,
            )
            .is_err()
        );
        assert!(
            StageReviewFindingSetV1::new(
                StageReviewFindingOutcomeV1::NoFindings,
                findings.findings().to_vec(),
                source(6, "return-invalid"),
            )
            .is_err()
        );
    }
}
