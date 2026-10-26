//! Strict Stage 5 through Stage 7 structured-return decoding.
//!
//! This boundary accepts only the correlation line and structured contract declared by the
//! durable injection. It deliberately has no prose, code-fence, or worktree reconstruction path.

use std::error::Error;
use std::fmt;
use std::num::NonZeroU64;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use ody_domain::canonical_delegation::{STAGE7_WORK_INPUT_SCHEMA_V1, STAGE7_WORK_INPUT_V1};
use ody_domain::project_report::{
    DevelopmentEvidencePathV1, ReportEvidenceReference, StageCodeChangeFileV1,
    StageCodeChangeHashV1, StageCodeChangeHunkV1, StageCodeChangeLineKindV1,
    StageCodeChangeLineV1, StageCodeChangeOutcomeV1, StageCodeChangeSetV1,
    StageCodeChangeUnavailableReasonCodeV1, StageCodeChangeUnavailableReasonV1, StageCodeChangeVersion,
    StageCodeCorrectionBasisV1, StageCodeFileChangeKindV1, StageReviewFindingLocationV1,
    StageReviewFindingOutcomeV1, StageReviewFindingSetV1, StageReviewFindingSeverityV1,
    StageReviewFindingV1,
};

/// Structured-return family whose exact byte contract failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageReportEvidenceKind {
    /// Stage 5 or Stage 7 code-change evidence.
    CodeChange,
    /// Stage 6 independent-review findings.
    ReviewFinding,
    /// Root-produced Stage 7 authority envelope.
    Stage7WorkInput,
}

/// Typed failure kept separate from a producer-declared unavailable code-change result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageReportEvidenceDecodeError {
    /// No return/source was available to decode.
    Absent(StageReportEvidenceKind),
    /// A required line, JSON key, or required value was missing.
    Missing {
        /// Contract family.
        kind: StageReportEvidenceKind,
        /// Exact local diagnostic.
        detail: String,
    },
    /// The bytes did not match the one strict wire format.
    Malformed {
        /// Contract family.
        kind: StageReportEvidenceKind,
        /// Exact local diagnostic.
        detail: String,
    },
}

impl fmt::Display for StageReportEvidenceDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent(kind) => write!(formatter, "{kind:?} 근거가 없습니다"),
            Self::Missing { kind, detail } => {
                write!(formatter, "{kind:?} 근거에 필수 데이터가 없습니다: {detail}")
            }
            Self::Malformed { kind, detail } => {
                write!(formatter, "{kind:?} 근거 형식이 잘못됐습니다: {detail}")
            }
        }
    }
}

impl Error for StageReportEvidenceDecodeError {}

/// Decodes one future Stage 5/7 code-change return and attaches its canonical source identity.
///
/// The delegated producer supplies no canonical record ID, order, source reference, or hash;
/// those values enter only through `source_reference` after exact wire validation.
///
/// # Errors
///
/// Returns a typed absent, missing or malformed failure. A contract-valid producer
/// `unavailable` outcome is returned as [`StageCodeChangeOutcomeV1::Unavailable`], not an error.
fn decode_stage_code_change_set(
    exact_payload: Option<&[u8]>,
    expected_correlation_line: &str,
    source_reference: ReportEvidenceReference,
    version: StageCodeChangeVersion,
) -> Result<StageCodeChangeSetV1, StageReportEvidenceDecodeError> {
    if version == StageCodeChangeVersion::V3 {
        return malformed(StageReportEvidenceKind::CodeChange,
            "참조형 코드 근거는 inline JSON이 아니라 정식 기록에서 해석해야 합니다");
    }
    let json = exact_structured_body(
        exact_payload,
        expected_correlation_line,
        version.header(),
        StageReportEvidenceKind::CodeChange,
    )?;
    let wire = decode_one_json_object::<CodeChangeSetWire>(
        json,
        StageReportEvidenceKind::CodeChange,
    )?;
    code_change_set_from_wire(wire, source_reference, version)
}

/// Decodes a Stage 5 return, which cannot claim any correction authority.
///
/// # Errors
///
/// Returns the strict wire failure or rejects any nonempty correction basis.
pub fn decode_stage5_code_change_set_v1(
    exact_payload: Option<&[u8]>,
    expected_correlation_line: &str,
    source_reference: ReportEvidenceReference,
) -> Result<StageCodeChangeSetV1, StageReportEvidenceDecodeError> {
    decode_stage5_code_change_set_for_contract(exact_payload, expected_correlation_line,
        source_reference, StageCodeChangeVersion::V1)
}

/// Decodes the exact version declared by the stored implementation instruction.
pub fn decode_stage5_code_change_set_for_contract(
    exact_payload: Option<&[u8]>,
    expected_correlation_line: &str,
    source_reference: ReportEvidenceReference,
    version: StageCodeChangeVersion,
) -> Result<StageCodeChangeSetV1, StageReportEvidenceDecodeError> {
    let decoded = decode_stage_code_change_set(
        exact_payload,
        expected_correlation_line,
        source_reference,
        version,
    )?;
    if !decoded.correction_bases().is_empty() {
        return malformed(
            StageReportEvidenceKind::CodeChange,
            "Stage 5 코드 변경 근거는 정정 근거를 주장할 수 없습니다",
        );
    }
    Ok(decoded)
}

/// Decodes a Stage 7 return only when it names the root-selected authority exactly.
///
/// # Errors
///
/// Returns the strict wire failure or an exact authority mismatch.
pub fn decode_stage7_code_change_set_v1(
    exact_payload: Option<&[u8]>,
    expected_correlation_line: &str,
    source_reference: ReportEvidenceReference,
    correction_source: &ResolvedStage7CorrectionSourceV1,
) -> Result<StageCodeChangeSetV1, StageReportEvidenceDecodeError> {
    decode_stage7_code_change_set_for_contract(exact_payload, expected_correlation_line,
        source_reference, correction_source, StageCodeChangeVersion::V1)
}

/// Decodes the instruction's version without weakening the selected correction authority.
pub fn decode_stage7_code_change_set_for_contract(
    exact_payload: Option<&[u8]>,
    expected_correlation_line: &str,
    source_reference: ReportEvidenceReference,
    correction_source: &ResolvedStage7CorrectionSourceV1,
    version: StageCodeChangeVersion,
) -> Result<StageCodeChangeSetV1, StageReportEvidenceDecodeError> {
    let decoded = decode_stage_code_change_set(
        exact_payload,
        expected_correlation_line,
        source_reference,
        version,
    )?;
    validate_stage7_returned_correction_bases(&decoded, correction_source)?;
    Ok(decoded)
}

/// Decodes one future Stage 6 finding return and attaches its canonical source identity.
///
/// # Errors
///
/// Returns a typed absent, missing or malformed failure. No prose or inferred
/// worktree finding is accepted.
pub fn decode_stage_review_finding_set_v1(
    exact_payload: Option<&[u8]>,
    expected_correlation_line: &str,
    source_reference: ReportEvidenceReference,
) -> Result<StageReviewFindingSetV1, StageReportEvidenceDecodeError> {
    let json = exact_structured_body(
        exact_payload,
        expected_correlation_line,
        StageReviewFindingSetV1::HEADER,
        StageReportEvidenceKind::ReviewFinding,
    )?;
    let wire = decode_one_json_object::<ReviewFindingSetWire>(
        json,
        StageReportEvidenceKind::ReviewFinding,
    )?;
    review_finding_set_from_wire(wire, source_reference)
}

/// One root-resolved authority source for a new Stage 7 reservation.
///
/// Canonical IDs are held privately and appear only in the root-produced Stage 7 envelope; they
/// are never requested from the delegated producer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedStage7CorrectionSourceV1 {
    wire: Stage7CorrectionSourceWire,
}

impl ResolvedStage7CorrectionSourceV1 {
    /// Exact accepted return whose findings or failed checks motivate this correction.
    #[must_use]
    pub fn return_record_id(&self) -> &str {
        match &self.wire {
            Stage7CorrectionSourceWire::Stage6Review { return_record_id, .. }
            | Stage7CorrectionSourceWire::Stage8Verification { return_record_id, .. } => return_record_id,
        }
    }
    /// Resolves the exact Stage 6 return selected by its accepted orchestra judgment.
    #[must_use]
    pub fn from_stage6_review(
        attempt_sequence: NonZeroU64,
        review: &StageReviewFindingSetV1,
    ) -> Self {
        let (outcome, finding_ids) = match review.outcome() {
            StageReviewFindingOutcomeV1::NoFindings => {
                (ReviewOutcomeWire::NoFindings, Vec::new())
            }
            StageReviewFindingOutcomeV1::Findings => (
                ReviewOutcomeWire::Findings,
                review.findings().iter().map(|finding| finding.finding_id().to_owned()).collect(),
            ),
        };
        Self {
            wire: Stage7CorrectionSourceWire::Stage6Review {
                attempt_sequence: attempt_sequence.get(),
                return_record_id: review.source_reference().record_id().to_owned(),
                outcome,
                finding_ids,
            },
        }
    }

    /// Resolves the exact Stage 8 verification return selected by the orchestra.
    #[must_use]
    pub fn from_stage8_verification(
        attempt_sequence: NonZeroU64,
        source_reference: &ReportEvidenceReference,
    ) -> Self {
        Self {
            wire: Stage7CorrectionSourceWire::Stage8Verification {
                attempt_sequence: attempt_sequence.get(),
                return_record_id: source_reference.record_id().to_owned(),
            },
        }
    }

    fn from_wire(
        wire: Stage7CorrectionSourceWire,
    ) -> Result<Self, StageReportEvidenceDecodeError> {
        let resolved = Self { wire };
        resolved.allowed_bases()?;
        Ok(resolved)
    }

    /// Produces the root-selected correction bases for the machine code evidence writer.
    pub fn code_change_bases_json(&self) -> Result<serde_json::Value, StageReportEvidenceDecodeError> {
        use StageCodeCorrectionBasisV1::*;
        Ok(serde_json::Value::Array(self.allowed_bases()?.iter().map(|basis| match basis {
            Stage6Finding { review_attempt_sequence, review_return_record_id, finding_id } => serde_json::json!({
                "kind":"stage6-finding", "review_attempt_sequence":review_attempt_sequence.get(),
                "review_return_record_id":review_return_record_id, "finding_id":finding_id}),
            Stage6NoFindings { review_attempt_sequence, review_return_record_id } => serde_json::json!({
                "kind":"stage6-no-findings", "review_attempt_sequence":review_attempt_sequence.get(),
                "review_return_record_id":review_return_record_id}),
            Stage8Verification { verification_attempt_sequence, verification_return_record_id } => serde_json::json!({
                "kind":"stage8-verification", "verification_attempt_sequence":verification_attempt_sequence.get(),
                "verification_return_record_id":verification_return_record_id}),
        }).collect()))
    }

    fn allowed_bases(
        &self,
    ) -> Result<Vec<StageCodeCorrectionBasisV1>, StageReportEvidenceDecodeError> {
        let bases = match &self.wire {
            Stage7CorrectionSourceWire::Stage6Review {
                attempt_sequence,
                return_record_id,
                outcome,
                finding_ids,
            } => {
                let attempt = nonzero(
                    StageReportEvidenceKind::Stage7WorkInput,
                    "attempt_sequence",
                    *attempt_sequence,
                )?;
                match outcome {
                    ReviewOutcomeWire::NoFindings => {
                        if !finding_ids.is_empty() {
                            return malformed(
                                StageReportEvidenceKind::Stage7WorkInput,
                                "지적 없음 정정 원문에는 지적 식별자가 없어야 합니다",
                            );
                        }
                        vec![StageCodeCorrectionBasisV1::stage6_no_findings(
                            attempt,
                            return_record_id.clone(),
                        )
                        .map_err(|error| {
                            domain_error(StageReportEvidenceKind::Stage7WorkInput, error)
                        })?]
                    }
                    ReviewOutcomeWire::Findings => {
                        if finding_ids.is_empty() {
                            return malformed(
                                StageReportEvidenceKind::Stage7WorkInput,
                                "지적 사항 정정 원문에는 지적 식별자가 필요합니다",
                            );
                        }
                        let mut bases = Vec::with_capacity(finding_ids.len());
                        for (index, finding_id) in finding_ids.iter().enumerate() {
                            if finding_ids[..index].contains(finding_id) {
                                return malformed(
                                    StageReportEvidenceKind::Stage7WorkInput,
                                    "Stage 7 정정 원문에 지적 식별자가 중복됐습니다",
                                );
                            }
                            bases.push(
                                StageCodeCorrectionBasisV1::stage6_finding(
                                    attempt,
                                    return_record_id.clone(),
                                    finding_id.clone(),
                                )
                                .map_err(|error| {
                                    domain_error(StageReportEvidenceKind::Stage7WorkInput, error)
                                })?,
                            );
                        }
                        bases
                    }
                }
            }
            Stage7CorrectionSourceWire::Stage8Verification {
                attempt_sequence,
                return_record_id,
            } => vec![StageCodeCorrectionBasisV1::stage8_verification(
                nonzero(
                    StageReportEvidenceKind::Stage7WorkInput,
                    "attempt_sequence",
                    *attempt_sequence,
                )?,
                return_record_id.clone(),
            )
            .map_err(|error| {
                domain_error(StageReportEvidenceKind::Stage7WorkInput, error)
            })?],
        };
        Ok(bases)
    }
}

/// One decoded root-produced Stage 7 work-input envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage7WorkInputV1 {
    caller_stage_work_input: String,
    correction_source: ResolvedStage7CorrectionSourceV1,
}

impl Stage7WorkInputV1 {
    /// Returns the caller text byte-for-byte after JSON string decoding.
    #[must_use]
    pub fn caller_stage_work_input(&self) -> &str {
        &self.caller_stage_work_input
    }

    /// Returns the one immutable correction authority selected by the root.
    #[must_use]
    pub const fn correction_source(&self) -> &ResolvedStage7CorrectionSourceV1 {
        &self.correction_source
    }
}

/// Builds a strict Stage 7 envelope for a new reservation.
///
/// # Errors
///
/// Returns an error for blank/NUL caller text or an invalid resolved authority.
pub fn stage7_work_input_for_new_reservation(
    caller_stage_work_input: &str,
    correction_source: &ResolvedStage7CorrectionSourceV1,
) -> Result<String, StageReportEvidenceDecodeError> {
    if caller_stage_work_input.trim().is_empty() || caller_stage_work_input.contains('\0') {
        return malformed(
            StageReportEvidenceKind::Stage7WorkInput,
            "caller_stage_work_input은 NUL 없는 정확하고 비어 있지 않은 텍스트여야 합니다",
        );
    }
    correction_source.allowed_bases()?;
    let wire = Stage7WorkInputWire {
        schema: STAGE7_WORK_INPUT_SCHEMA_V1.to_owned(),
        caller_stage_work_input: caller_stage_work_input.to_owned(),
        correction_source: correction_source.wire.clone(),
    };
    let json = serde_json::to_string(&wire).map_err(|error| {
        domain_error(StageReportEvidenceKind::Stage7WorkInput, error)
    })?;
    Ok(format!("{STAGE7_WORK_INPUT_V1}\n{json}"))
}

/// Decodes one strict Stage 7 work-input envelope without accepting outer prose or trailing bytes.
///
/// # Errors
///
/// Returns a typed missing or malformed failure.
pub fn decode_stage7_work_input_v1(
    exact_work_input: &str,
) -> Result<Stage7WorkInputV1, StageReportEvidenceDecodeError> {
    let Some((header, json)) = split_once_lf(exact_work_input.as_bytes()) else {
        return Err(StageReportEvidenceDecodeError::Missing {
            kind: StageReportEvidenceKind::Stage7WorkInput,
            detail: "Stage 7 헤더 또는 LF".to_owned(),
        });
    };
    if header != STAGE7_WORK_INPUT_V1.as_bytes() {
        return malformed(
            StageReportEvidenceKind::Stage7WorkInput,
            "Stage 7 작업 입력 헤더 불일치",
        );
    }
    let wire = decode_one_json_object::<Stage7WorkInputWire>(
        json,
        StageReportEvidenceKind::Stage7WorkInput,
    )?;
    if wire.schema != STAGE7_WORK_INPUT_SCHEMA_V1 {
        return malformed(
            StageReportEvidenceKind::Stage7WorkInput,
            "Stage 7 작업 입력 스키마 식별자 불일치",
        );
    }
    if wire.caller_stage_work_input.trim().is_empty()
        || wire.caller_stage_work_input.contains('\0')
    {
        return malformed(
            StageReportEvidenceKind::Stage7WorkInput,
            "caller_stage_work_input은 NUL 없는 정확하고 비어 있지 않은 텍스트여야 합니다",
        );
    }
    Ok(Stage7WorkInputV1 {
        caller_stage_work_input: wire.caller_stage_work_input,
        correction_source: ResolvedStage7CorrectionSourceV1::from_wire(wire.correction_source)?,
    })
}

/// Requires a Stage 7 return to name exactly the root-selected correction bases.
///
/// # Errors
///
/// Returns a malformed failure when a producer omits, adds, reorders, or mixes authority bases.
fn validate_stage7_returned_correction_bases(
    returned: &StageCodeChangeSetV1,
    correction_source: &ResolvedStage7CorrectionSourceV1,
) -> Result<(), StageReportEvidenceDecodeError> {
    let allowed = correction_source.allowed_bases()?;
    if returned.correction_bases() != allowed {
        return malformed(
            StageReportEvidenceKind::CodeChange,
            "Stage 7이 반환한 정정 근거가 루트가 선택한 원문과 다릅니다",
        );
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RequiredNullable<T> {
    Missing,
    Present(Option<T>),
}

impl<T> Default for RequiredNullable<T> {
    fn default() -> Self {
        Self::Missing
    }
}

impl<'de, T> Deserialize<'de> for RequiredNullable<T>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<T>::deserialize(deserializer).map(Self::Present)
    }
}

fn require_nullable<T>(
    value: RequiredNullable<T>,
    kind: StageReportEvidenceKind,
    field: &'static str,
) -> Result<Option<T>, StageReportEvidenceDecodeError> {
    match value {
        RequiredNullable::Missing => {
            Err(StageReportEvidenceDecodeError::Missing { kind, detail: field.to_owned() })
        }
        RequiredNullable::Present(value) => Ok(value),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CodeChangeSetWire {
    schema: String,
    outcome: CodeChangeOutcomeWire,
    #[serde(default)]
    unavailable_reason: RequiredNullable<UnavailableReasonWire>,
    correction_bases: Vec<CorrectionBasisWire>,
    files: Vec<ChangedFileWire>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum CodeChangeOutcomeWire {
    Changed,
    NoChange,
    Unavailable,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnavailableReasonWire {
    code: UnavailableReasonCodeWire,
    detail: String,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum UnavailableReasonCodeWire {
    BinaryChange,
    UnrepresentableLines,
    ExceedsReturnBound,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum CorrectionBasisWire {
    #[serde(rename = "stage6-finding")]
    Stage6Finding {
        review_attempt_sequence: u64,
        review_return_record_id: String,
        finding_id: String,
    },
    #[serde(rename = "stage6-no-findings")]
    Stage6NoFindings {
        review_attempt_sequence: u64,
        review_return_record_id: String,
    },
    #[serde(rename = "stage8-verification")]
    Stage8Verification {
        verification_attempt_sequence: u64,
        verification_return_record_id: String,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangedFileWire {
    path: String,
    change_kind: ChangeKindWire,
    language: String,
    reason: String,
    #[serde(default)]
    before_sha256: RequiredNullable<String>,
    #[serde(default)]
    after_sha256: RequiredNullable<String>,
    hunks: Vec<DiffHunkWire>,
    #[serde(default)]
    diff_unavailable_reason: RequiredNullable<UnavailableReasonWire>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ChangeKindWire {
    Added,
    Modified,
    Deleted,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiffHunkWire {
    old_start: u64,
    old_count: u64,
    new_start: u64,
    new_count: u64,
    lines: Vec<DiffLineWire>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiffLineWire {
    kind: DiffLineKindWire,
    #[serde(default)]
    old_line: RequiredNullable<u64>,
    #[serde(default)]
    new_line: RequiredNullable<u64>,
    text: String,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum DiffLineKindWire {
    Context,
    Addition,
    Deletion,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewFindingSetWire {
    schema: String,
    outcome: ReviewOutcomeWire,
    findings: Vec<ReviewFindingWire>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum ReviewOutcomeWire {
    NoFindings,
    Findings,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewFindingWire {
    finding_id: String,
    severity: ReviewSeverityWire,
    locations: Vec<ReviewLocationWire>,
    problem: String,
    impact: String,
    minimum_fix: String,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ReviewSeverityWire {
    Blocker,
    High,
    Medium,
    Low,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewLocationWire {
    path: String,
    #[serde(default)]
    line_start: RequiredNullable<u64>,
    #[serde(default)]
    line_end: RequiredNullable<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Stage7WorkInputWire {
    schema: String,
    caller_stage_work_input: String,
    correction_source: Stage7CorrectionSourceWire,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum Stage7CorrectionSourceWire {
    #[serde(rename = "stage6-review")]
    Stage6Review {
        attempt_sequence: u64,
        return_record_id: String,
        outcome: ReviewOutcomeWire,
        finding_ids: Vec<String>,
    },
    #[serde(rename = "stage8-verification")]
    Stage8Verification { attempt_sequence: u64, return_record_id: String },
}

fn code_change_set_from_wire(
    wire: CodeChangeSetWire,
    source_reference: ReportEvidenceReference,
    version: StageCodeChangeVersion,
) -> Result<StageCodeChangeSetV1, StageReportEvidenceDecodeError> {
    if wire.schema != version.format_identifier() {
        return malformed(
            StageReportEvidenceKind::CodeChange,
            "코드 변경 스키마 식별자 불일치",
        );
    }
    let outcome = match wire.outcome {
        CodeChangeOutcomeWire::Changed => StageCodeChangeOutcomeV1::Changed,
        CodeChangeOutcomeWire::NoChange => StageCodeChangeOutcomeV1::NoChange,
        CodeChangeOutcomeWire::Unavailable => StageCodeChangeOutcomeV1::Unavailable,
    };
    let unavailable_reason = require_nullable(
        wire.unavailable_reason,
        StageReportEvidenceKind::CodeChange,
        "unavailable_reason",
    )?
        .map(unavailable_reason_from_wire)
        .transpose()?;
    let correction_bases = wire
        .correction_bases
        .into_iter()
        .map(correction_basis_from_wire)
        .collect::<Result<Vec<_>, _>>()?;
    let files = wire
        .files
        .into_iter()
        .map(|file| changed_file_from_wire(file, version))
        .collect::<Result<Vec<_>, _>>()?;
    StageCodeChangeSetV1::for_version(
        version,
        outcome,
        unavailable_reason,
        correction_bases,
        files,
        source_reference,
    )
    .map_err(|error| domain_error(StageReportEvidenceKind::CodeChange, error))
}

fn unavailable_reason_from_wire(
    reason: UnavailableReasonWire,
) -> Result<StageCodeChangeUnavailableReasonV1, StageReportEvidenceDecodeError> {
    let code = match reason.code {
        UnavailableReasonCodeWire::BinaryChange => StageCodeChangeUnavailableReasonCodeV1::BinaryChange,
        UnavailableReasonCodeWire::UnrepresentableLines => StageCodeChangeUnavailableReasonCodeV1::UnrepresentableLines,
        UnavailableReasonCodeWire::ExceedsReturnBound => StageCodeChangeUnavailableReasonCodeV1::ExceedsReturnBound,
    };
    StageCodeChangeUnavailableReasonV1::new(code, reason.detail)
        .map_err(|error| domain_error(StageReportEvidenceKind::CodeChange, error))
}

#[cfg(test)]
fn decode_stage_code_change_set_v1(
    payload: Option<&[u8]>, correlation: &str, source: ReportEvidenceReference,
) -> Result<StageCodeChangeSetV1, StageReportEvidenceDecodeError> {
    decode_stage_code_change_set(payload, correlation, source, StageCodeChangeVersion::V1)
}

fn correction_basis_from_wire(
    wire: CorrectionBasisWire,
) -> Result<StageCodeCorrectionBasisV1, StageReportEvidenceDecodeError> {
    let result = match wire {
        CorrectionBasisWire::Stage6Finding {
            review_attempt_sequence,
            review_return_record_id,
            finding_id,
        } => StageCodeCorrectionBasisV1::stage6_finding(
            nonzero(
                StageReportEvidenceKind::CodeChange,
                "review_attempt_sequence",
                review_attempt_sequence,
            )?,
            review_return_record_id,
            finding_id,
        ),
        CorrectionBasisWire::Stage6NoFindings {
            review_attempt_sequence,
            review_return_record_id,
        } => StageCodeCorrectionBasisV1::stage6_no_findings(
            nonzero(
                StageReportEvidenceKind::CodeChange,
                "review_attempt_sequence",
                review_attempt_sequence,
            )?,
            review_return_record_id,
        ),
        CorrectionBasisWire::Stage8Verification {
            verification_attempt_sequence,
            verification_return_record_id,
        } => StageCodeCorrectionBasisV1::stage8_verification(
            nonzero(
                StageReportEvidenceKind::CodeChange,
                "verification_attempt_sequence",
                verification_attempt_sequence,
            )?,
            verification_return_record_id,
        ),
    };
    result.map_err(|error| domain_error(StageReportEvidenceKind::CodeChange, error))
}

fn changed_file_from_wire(
    wire: ChangedFileWire,
    version: StageCodeChangeVersion,
) -> Result<StageCodeChangeFileV1, StageReportEvidenceDecodeError> {
    let unavailable = if version == StageCodeChangeVersion::V1 {
        if !matches!(wire.diff_unavailable_reason, RequiredNullable::Missing) {
            return malformed(StageReportEvidenceKind::CodeChange,
                "V1 changed files cannot contain diff_unavailable_reason");
        }
        None
    } else {
        require_nullable(wire.diff_unavailable_reason, StageReportEvidenceKind::CodeChange,
            "diff_unavailable_reason")?
    };
    let unavailable = unavailable.map(unavailable_reason_from_wire).transpose()?;
    let path = DevelopmentEvidencePathV1::new(wire.path)
        .map_err(|error| domain_error(StageReportEvidenceKind::CodeChange, error))?;
    let change_kind = match wire.change_kind {
        ChangeKindWire::Added => StageCodeFileChangeKindV1::Added,
        ChangeKindWire::Modified => StageCodeFileChangeKindV1::Modified,
        ChangeKindWire::Deleted => StageCodeFileChangeKindV1::Deleted,
    };
    let before_sha256 = require_nullable(
        wire.before_sha256,
        StageReportEvidenceKind::CodeChange,
        "before_sha256",
    )?
        .map(StageCodeChangeHashV1::new)
        .transpose()
        .map_err(|error| domain_error(StageReportEvidenceKind::CodeChange, error))?;
    let after_sha256 = require_nullable(
        wire.after_sha256,
        StageReportEvidenceKind::CodeChange,
        "after_sha256",
    )?
        .map(StageCodeChangeHashV1::new)
        .transpose()
        .map_err(|error| domain_error(StageReportEvidenceKind::CodeChange, error))?;
    let hunks = wire
        .hunks
        .into_iter()
        .map(diff_hunk_from_wire)
        .collect::<Result<Vec<_>, _>>()?;
    StageCodeChangeFileV1::with_diff_availability(
        path,
        change_kind,
        wire.language,
        wire.reason,
        before_sha256,
        after_sha256,
        hunks,
        unavailable,
    )
    .map_err(|error| domain_error(StageReportEvidenceKind::CodeChange, error))
}

fn diff_hunk_from_wire(
    wire: DiffHunkWire,
) -> Result<StageCodeChangeHunkV1, StageReportEvidenceDecodeError> {
    let lines = wire
        .lines
        .into_iter()
        .map(diff_line_from_wire)
        .collect::<Result<Vec<_>, _>>()?;
    StageCodeChangeHunkV1::new(
        wire.old_start,
        wire.old_count,
        wire.new_start,
        wire.new_count,
        lines,
    )
    .map_err(|error| domain_error(StageReportEvidenceKind::CodeChange, error))
}

fn diff_line_from_wire(
    wire: DiffLineWire,
) -> Result<StageCodeChangeLineV1, StageReportEvidenceDecodeError> {
    let kind = match wire.kind {
        DiffLineKindWire::Context => StageCodeChangeLineKindV1::Context,
        DiffLineKindWire::Addition => StageCodeChangeLineKindV1::Addition,
        DiffLineKindWire::Deletion => StageCodeChangeLineKindV1::Deletion,
    };
    let old_line = optional_nonzero(
        StageReportEvidenceKind::CodeChange,
        "old_line",
        require_nullable(
            wire.old_line,
            StageReportEvidenceKind::CodeChange,
            "old_line",
        )?,
    )?;
    let new_line = optional_nonzero(
        StageReportEvidenceKind::CodeChange,
        "new_line",
        require_nullable(
            wire.new_line,
            StageReportEvidenceKind::CodeChange,
            "new_line",
        )?,
    )?;
    StageCodeChangeLineV1::new(kind, old_line, new_line, wire.text)
        .map_err(|error| domain_error(StageReportEvidenceKind::CodeChange, error))
}

fn review_finding_set_from_wire(
    wire: ReviewFindingSetWire,
    source_reference: ReportEvidenceReference,
) -> Result<StageReviewFindingSetV1, StageReportEvidenceDecodeError> {
    if wire.schema != StageReviewFindingSetV1::FORMAT_IDENTIFIER {
        return malformed(
            StageReportEvidenceKind::ReviewFinding,
            "review-finding schema identifier mismatch",
        );
    }
    let outcome = match wire.outcome {
        ReviewOutcomeWire::NoFindings => StageReviewFindingOutcomeV1::NoFindings,
        ReviewOutcomeWire::Findings => StageReviewFindingOutcomeV1::Findings,
    };
    let findings = wire
        .findings
        .into_iter()
        .map(review_finding_from_wire)
        .collect::<Result<Vec<_>, _>>()?;
    StageReviewFindingSetV1::new(outcome, findings, source_reference)
        .map_err(|error| domain_error(StageReportEvidenceKind::ReviewFinding, error))
}

fn review_finding_from_wire(
    wire: ReviewFindingWire,
) -> Result<StageReviewFindingV1, StageReportEvidenceDecodeError> {
    let severity = match wire.severity {
        ReviewSeverityWire::Blocker => StageReviewFindingSeverityV1::Blocker,
        ReviewSeverityWire::High => StageReviewFindingSeverityV1::High,
        ReviewSeverityWire::Medium => StageReviewFindingSeverityV1::Medium,
        ReviewSeverityWire::Low => StageReviewFindingSeverityV1::Low,
    };
    let locations = wire
        .locations
        .into_iter()
        .map(review_location_from_wire)
        .collect::<Result<Vec<_>, _>>()?;
    StageReviewFindingV1::new(
        wire.finding_id,
        severity,
        locations,
        wire.problem,
        wire.impact,
        wire.minimum_fix,
    )
    .map_err(|error| domain_error(StageReportEvidenceKind::ReviewFinding, error))
}

fn review_location_from_wire(
    wire: ReviewLocationWire,
) -> Result<StageReviewFindingLocationV1, StageReportEvidenceDecodeError> {
    let path = DevelopmentEvidencePathV1::new(wire.path)
        .map_err(|error| domain_error(StageReportEvidenceKind::ReviewFinding, error))?;
    let line_start = optional_nonzero(
        StageReportEvidenceKind::ReviewFinding,
        "line_start",
        require_nullable(
            wire.line_start,
            StageReportEvidenceKind::ReviewFinding,
            "line_start",
        )?,
    )?;
    let line_end = optional_nonzero(
        StageReportEvidenceKind::ReviewFinding,
        "line_end",
        require_nullable(
            wire.line_end,
            StageReportEvidenceKind::ReviewFinding,
            "line_end",
        )?,
    )?;
    StageReviewFindingLocationV1::new(path, line_start, line_end)
        .map_err(|error| domain_error(StageReportEvidenceKind::ReviewFinding, error))
}

fn exact_structured_body<'a>(
    exact_payload: Option<&'a [u8]>,
    expected_correlation_line: &str,
    expected_header: &str,
    kind: StageReportEvidenceKind,
) -> Result<&'a [u8], StageReportEvidenceDecodeError> {
    let exact_payload = exact_payload.ok_or(StageReportEvidenceDecodeError::Absent(kind))?;
    let Some((correlation_line, after_correlation)) = split_once_lf(exact_payload) else {
        return Err(StageReportEvidenceDecodeError::Missing {
            kind,
            detail: "correlation line or LF".to_owned(),
        });
    };
    if correlation_line != expected_correlation_line.as_bytes() {
        return Err(StageReportEvidenceDecodeError::Malformed {
            kind,
            detail: "delegated-return correlation line mismatch".to_owned(),
        });
    }
    let Some((header, json)) = split_once_lf(after_correlation) else {
        return Err(StageReportEvidenceDecodeError::Missing {
            kind,
            detail: "stage header or LF".to_owned(),
        });
    };
    if header != expected_header.as_bytes() {
        return Err(StageReportEvidenceDecodeError::Malformed {
            kind,
            detail: "stage header mismatch".to_owned(),
        });
    }
    if json.is_empty() {
        return Err(StageReportEvidenceDecodeError::Missing {
            kind,
            detail: "JSON object".to_owned(),
        });
    }
    Ok(json)
}

fn decode_one_json_object<T: DeserializeOwned>(
    json: &[u8],
    kind: StageReportEvidenceKind,
) -> Result<T, StageReportEvidenceDecodeError> {
    let mut stream = serde_json::Deserializer::from_slice(json).into_iter::<T>();
    let decoded = stream.next().ok_or_else(|| StageReportEvidenceDecodeError::Missing {
        kind,
        detail: "JSON object".to_owned(),
    })?;
    let decoded = decoded.map_err(|error| classify_json_error(kind, error))?;
    if stream.byte_offset() != json.len() {
        return Err(StageReportEvidenceDecodeError::Malformed {
            kind,
            detail: "bytes follow the one JSON object".to_owned(),
        });
    }
    Ok(decoded)
}

fn classify_json_error(
    kind: StageReportEvidenceKind,
    error: serde_json::Error,
) -> StageReportEvidenceDecodeError {
    let detail = error.to_string();
    if detail.starts_with("missing field") {
        StageReportEvidenceDecodeError::Missing { kind, detail }
    } else {
        StageReportEvidenceDecodeError::Malformed { kind, detail }
    }
}

fn nonzero(
    kind: StageReportEvidenceKind,
    field: &'static str,
    value: u64,
) -> Result<NonZeroU64, StageReportEvidenceDecodeError> {
    NonZeroU64::new(value).ok_or_else(|| StageReportEvidenceDecodeError::Malformed {
        kind,
        detail: format!("{field} must be nonzero"),
    })
}

fn optional_nonzero(
    kind: StageReportEvidenceKind,
    field: &'static str,
    value: Option<u64>,
) -> Result<Option<NonZeroU64>, StageReportEvidenceDecodeError> {
    value.map(|value| nonzero(kind, field, value)).transpose()
}

fn domain_error(
    kind: StageReportEvidenceKind,
    error: impl fmt::Display,
) -> StageReportEvidenceDecodeError {
    StageReportEvidenceDecodeError::Malformed { kind, detail: error.to_string() }
}

fn malformed<T>(
    kind: StageReportEvidenceKind,
    detail: impl Into<String>,
) -> Result<T, StageReportEvidenceDecodeError> {
    Err(StageReportEvidenceDecodeError::Malformed { kind, detail: detail.into() })
}

fn split_once_lf(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let index = bytes.iter().position(|byte| *byte == b'\n')?;
    Some((&bytes[..index], &bytes[index + 1..]))
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use ody_domain::canonical_evidence::Sha256Digest;
    use ody_domain::project_report::{
        ReportEvidenceReference, StageCodeChangeOutcomeV1, StageCodeChangeSetV1,
        StageCodeCorrectionBasisV1, StageReviewFindingSetV1,
    };

    use super::{
        ResolvedStage7CorrectionSourceV1, StageReportEvidenceDecodeError,
        decode_stage5_code_change_set_v1, decode_stage7_code_change_set_v1,
        decode_stage7_work_input_v1, decode_stage_code_change_set_v1,
        decode_stage_review_finding_set_v1, stage7_work_input_for_new_reservation,
        validate_stage7_returned_correction_bases,
    };

    fn source(record_id: &str) -> ReportEvidenceReference {
        ReportEvidenceReference::new(
            NonZeroU64::new(7).unwrap(),
            record_id,
            format!("canonical:{record_id}"),
            Sha256Digest::of_payload(record_id.as_bytes()),
        )
        .unwrap()
    }

    fn mixed_file_return() -> serde_json::Value {
        serde_json::json!({"schema":"xavi.stage-code-change-set.v2","outcome":"changed",
            "unavailable_reason":null,"correction_bases":[],"files":[
            {"path":"src/lib.rs","change_kind":"added","language":"rust","reason":"implement behavior",
             "before_sha256":null,"after_sha256":"a".repeat(64),"diff_unavailable_reason":null,
             "hunks":[{"old_start":0,"old_count":0,"new_start":1,"new_count":1,
               "lines":[{"kind":"addition","old_line":null,"new_line":1,"text":"fn main() {}"}]}]},
            {"path":"assets/brand.png","change_kind":"added","language":"binary","reason":"use supplied brand",
             "before_sha256":null,"after_sha256":"b".repeat(64),"hunks":[],
             "diff_unavailable_reason":{"code":"binary-change","detail":"PNG has no text lines"}}
        ]})
    }

    fn decode_mixed(body: &serde_json::Value) -> Result<StageCodeChangeSetV1, StageReportEvidenceDecodeError> {
        let payload = format!("correlation\nXAVI_STAGE_CODE_CHANGE_SET_V2\n{body}");
        super::decode_stage5_code_change_set_for_contract(Some(payload.as_bytes()), "correlation",
            source("mixed-files"), super::StageCodeChangeVersion::V2)
    }

    #[test]
    fn binary_file_preserves_inventory_and_other_file_diff() {
        let body = mixed_file_return();
        let decoded = decode_mixed(&body).unwrap();
        assert_eq!(decoded.outcome(), StageCodeChangeOutcomeV1::Changed);
        assert_eq!(decoded.files().len(), 2);
        assert_eq!(decoded.files()[0].hunks()[0].lines()[0].text(), "fn main() {}");
        assert_eq!(decoded.files()[1].path().as_str(), "assets/brand.png");
        assert_eq!(decoded.files()[1].after_sha256().unwrap().as_str(), "b".repeat(64));
        assert_eq!(decoded.files()[1].diff_unavailable_reason().unwrap().code(),
            super::StageCodeChangeUnavailableReasonCodeV1::BinaryChange);
        assert_eq!(decoded.source_reference(), &source("mixed-files"));
        for reason in ["unrepresentable-lines", "exceeds-return-bound"] {
            let mut body = body.clone();
            body["files"][1]["diff_unavailable_reason"]["code"] = reason.into();
            assert_eq!(decode_mixed(&body).unwrap().files().len(), 2);
        }
    }

    #[test]
    fn file_diff_availability_is_required_and_exclusive() {
        let good = mixed_file_return();
        let mut missing = good.clone();
        missing["files"][0].as_object_mut().unwrap().remove("diff_unavailable_reason");
        assert!(decode_mixed(&missing).is_err());
        let mut neither = good.clone();
        neither["files"][0]["hunks"] = serde_json::json!([]);
        assert!(decode_mixed(&neither).is_err());
        let mut both = good.clone();
        both["files"][1]["hunks"] = good["files"][0]["hunks"].clone();
        assert!(decode_mixed(&both).is_err());
        let mut bad_hash = good.clone();
        bad_hash["files"][1]["after_sha256"] = serde_json::Value::Null;
        assert!(decode_mixed(&bad_hash).is_err());
        let mut duplicate = good.clone();
        duplicate["files"][1]["path"] = duplicate["files"][0]["path"].clone();
        assert!(decode_mixed(&duplicate).is_err());
    }

    #[test]
    fn new_contract_rejects_binary_as_reason_for_losing_every_file() {
        let body = serde_json::json!({"schema":"xavi.stage-code-change-set.v2","outcome":"unavailable",
            "unavailable_reason":{"code":"binary-change","detail":"PNG"},"correction_bases":[],"files":[]});
        assert!(decode_mixed(&body).is_err());
        let legacy = body.to_string().replace("xavi.stage-code-change-set.v2", "xavi.stage-code-change-set.v1");
        let payload = format!("correlation\nXAVI_STAGE_CODE_CHANGE_SET_V1\n{legacy}");
        let old = decode_stage5_code_change_set_v1(Some(payload.as_bytes()), "correlation", source("old")).unwrap();
        assert_eq!(old.outcome(), StageCodeChangeOutcomeV1::Unavailable);
        assert!(old.files().is_empty());
    }

    #[test]
    fn stored_instruction_version_controls_header_schema_and_file_keys() {
        let body = mixed_file_return();
        let payload = format!("correlation\nXAVI_STAGE_CODE_CHANGE_SET_V2\n{body}");
        assert!(decode_stage5_code_change_set_v1(Some(payload.as_bytes()), "correlation", source("old")).is_err());
        let mismatched = payload.replace("xavi.stage-code-change-set.v2", "xavi.stage-code-change-set.v1");
        assert!(super::decode_stage5_code_change_set_for_contract(Some(mismatched.as_bytes()), "correlation",
            source("new"), super::StageCodeChangeVersion::V2).is_err());
        let legacy_header = payload.replace("XAVI_STAGE_CODE_CHANGE_SET_V2", "XAVI_STAGE_CODE_CHANGE_SET_V1");
        assert!(super::decode_stage5_code_change_set_for_contract(Some(legacy_header.as_bytes()), "correlation",
            source("new"), super::StageCodeChangeVersion::V2).is_err());
        let legacy = legacy_header.replace("xavi.stage-code-change-set.v2", "xavi.stage-code-change-set.v1");
        assert!(decode_stage5_code_change_set_v1(Some(legacy.as_bytes()), "correlation", source("old")).is_err());
    }

    #[test]
    fn v2_correction_retains_exact_selected_stage8_authority() {
        let mut body = mixed_file_return();
        body["correction_bases"] = serde_json::json!([{"kind":"stage8-verification",
            "verification_attempt_sequence":8,"verification_return_record_id":"verification"}]);
        let authority = ResolvedStage7CorrectionSourceV1::from_stage8_verification(
            NonZeroU64::new(8).unwrap(), &source("verification"));
        let decode = |body: &serde_json::Value| {
            let payload = format!("correlation\nXAVI_STAGE_CODE_CHANGE_SET_V2\n{body}");
            super::decode_stage7_code_change_set_for_contract(Some(payload.as_bytes()), "correlation",
                source("correction"), &authority, super::StageCodeChangeVersion::V2)
        };
        assert_eq!(decode(&body).unwrap().files().len(), 2);
        body["correction_bases"][0]["verification_return_record_id"] = "different-return".into();
        assert!(decode(&body).is_err());
    }

    #[test]
    fn case14_large_structured_returns_preserve_complete_code_and_review() {
        use serde_json::json;
        let correlation = "XAVI_DELEGATED_RETURN_V1:large-evidence";
        let line = |number, text: String| json!({"kind":"addition","old_line":null,"new_line":number,"text":text});
        let hunk = |start, lines: Vec<serde_json::Value>| json!({"old_start":0,"old_count":0,"new_start":start,"new_count":lines.len(),"lines":lines});
        let mut files = (0..257).map(|number| json!({
            "path":format!("src/file_{number}.rs"),"change_kind":"added","language":"rust","reason":"complete source",
            "before_sha256":null,"after_sha256":"a".repeat(64),"hunks":[hunk(1, vec![line(1,"x".into())])]
        })).collect::<Vec<_>>();
        files[0]["hunks"] = json!([hunk(1, vec![line(1,"x".repeat(9 * 1024 * 1024))])]);
        files[1]["hunks"] = json!([hunk(1, (1..=50_001).map(|number| line(number,"x".into())).collect())]);
        files[2]["hunks"] = json!((1..=4097).map(|number| hunk(number, vec![line(number,"x".into())])).collect::<Vec<_>>());
        let body = json!({"schema":"xavi.stage-code-change-set.v1","outcome":"changed","unavailable_reason":null,"correction_bases":[],"files":files});
        let payload = format!("{correlation}\n{}\n{body}", StageCodeChangeSetV1::HEADER);
        let code = decode_stage5_code_change_set_v1(Some(payload.as_bytes()), correlation, source("large-code")).unwrap();
        assert_eq!(code.files().len(), 257);
        assert_eq!(code.files()[0].hunks()[0].lines()[0].text().len(), 9 * 1024 * 1024);
        assert_eq!(code.files()[1].hunks()[0].lines().len(), 50_001);
        assert_eq!(code.files()[2].hunks().len(), 4097);
        assert!(decode_stage5_code_change_set_v1(Some(payload.as_bytes()), "wrong correlation", source("wrong")).is_err());

        let mut findings = (0..257).map(|number| json!({"finding_id":format!("finding-{number}"),"severity":"high",
            "locations":[{"path":"src/lib.rs","line_start":1,"line_end":1}],"problem":"incorrect branch","impact":"wrong result","minimum_fix":"use approved branch"})).collect::<Vec<_>>();
        findings[0]["problem"] = json!("x".repeat(1024 * 1024));
        findings[0]["locations"] = json!((0..33).map(|number| json!({"path":format!("src/location_{number}.rs"),"line_start":1,"line_end":1})).collect::<Vec<_>>());
        let body = json!({"schema":"xavi.stage-review-finding-set.v1","outcome":"findings","findings":findings});
        let payload = format!("{correlation}\n{}\n{body}", StageReviewFindingSetV1::HEADER);
        let review = decode_stage_review_finding_set_v1(Some(payload.as_bytes()), correlation, source("large-review")).unwrap();
        assert_eq!(review.findings().len(), 257);
        assert_eq!(review.findings()[0].problem().len(), 1024 * 1024);
        assert_eq!(review.findings()[0].locations().len(), 33);
    }

    #[test]
    fn stage7_basis_resolves_first_retry_no_findings_and_stage8_original_authority() {
        let correlation = "XAVI_DELEGATED_RETURN_V1:review-correlation";
        let review_json = r#"{"schema":"xavi.stage-review-finding-set.v1","outcome":"findings","findings":[{"finding_id":"finding-1","severity":"high","locations":[{"path":"src/lib.rs","line_start":3,"line_end":4}],"problem":"wrong branch","impact":"incorrect result","minimum_fix":"select the accepted branch"}]}"#;
        let payload = format!(
            "{correlation}\n{}\n{review_json}",
            StageReviewFindingSetV1::HEADER,
        );
        let review = decode_stage_review_finding_set_v1(
            Some(payload.as_bytes()),
            correlation,
            source("review-return-1"),
        )
        .unwrap();
        let resolved = ResolvedStage7CorrectionSourceV1::from_stage6_review(
            NonZeroU64::new(2).unwrap(),
            &review,
        );
        let caller = "수정 대상은 그대로 유지\n끝의 공백도 보존  ";
        let envelope = stage7_work_input_for_new_reservation(caller, &resolved).unwrap();
        assert!(!envelope.contains("canonical:review-return-1"));
        assert!(!envelope.contains("payload_hash"));
        assert!(!envelope.contains("record_order"));

        let decoded = decode_stage7_work_input_v1(&envelope).unwrap();
        assert_eq!(decoded.caller_stage_work_input(), caller);
        assert_eq!(decoded.correction_source(), &resolved);

        let retry_envelope = stage7_work_input_for_new_reservation(
            "retry caller text",
            decoded.correction_source(),
        )
        .unwrap();
        let retry = decode_stage7_work_input_v1(&retry_envelope).unwrap();
        assert_eq!(retry.correction_source(), &resolved);

        let returned = StageCodeChangeSetV1::new(
            StageCodeChangeOutcomeV1::NoChange,
            None,
            vec![StageCodeCorrectionBasisV1::stage6_finding(
                NonZeroU64::new(2).unwrap(),
                "review-return-1",
                "finding-1",
            )
            .unwrap()],
            Vec::new(),
            source("correction-return-1"),
        )
        .unwrap();
        validate_stage7_returned_correction_bases(&returned, &resolved).unwrap();

        let no_findings_payload = format!(
            "{correlation}\n{}\n{{\"schema\":\"xavi.stage-review-finding-set.v1\",\"outcome\":\"no-findings\",\"findings\":[]}}",
            StageReviewFindingSetV1::HEADER,
        );
        let no_findings = decode_stage_review_finding_set_v1(
            Some(no_findings_payload.as_bytes()),
            correlation,
            source("review-no-findings"),
        )
        .unwrap();
        let no_findings_source = ResolvedStage7CorrectionSourceV1::from_stage6_review(
            NonZeroU64::new(4).unwrap(),
            &no_findings,
        );
        let no_findings_envelope =
            stage7_work_input_for_new_reservation("preserve no-findings authority", &no_findings_source)
                .unwrap();
        let no_findings_retry = stage7_work_input_for_new_reservation(
            "retry with the original no-findings authority",
            decode_stage7_work_input_v1(&no_findings_envelope)
                .unwrap()
                .correction_source(),
        )
        .unwrap();
        assert_eq!(
            decode_stage7_work_input_v1(&no_findings_retry)
                .unwrap()
                .correction_source(),
            &no_findings_source,
        );

        let stage8_reference = source("stage8-original-return");
        let stage8_source = ResolvedStage7CorrectionSourceV1::from_stage8_verification(
            NonZeroU64::new(6).unwrap(),
            &stage8_reference,
        );
        let stage8_envelope =
            stage7_work_input_for_new_reservation("fix the exact Stage 8 failure", &stage8_source)
                .unwrap();
        let stage8_retry = stage7_work_input_for_new_reservation(
            "retry without changing Stage 8 authority",
            decode_stage7_work_input_v1(&stage8_envelope)
                .unwrap()
                .correction_source(),
        )
        .unwrap();
        assert_eq!(
            decode_stage7_work_input_v1(&stage8_retry)
                .unwrap()
                .correction_source(),
            &stage8_source,
        );
    }

    #[test]
    fn exact_wire_rejects_missing_duplicate_unknown_mixed_source_and_trailing_data() {
        let correlation = "XAVI_DELEGATED_RETURN_V1:code-correlation";
        let prefix = format!("{correlation}\n{}\n", StageCodeChangeSetV1::HEADER);
        let missing = format!(
            "{prefix}{{\"schema\":\"xavi.stage-code-change-set.v1\",\"outcome\":\"no-change\",\"correction_bases\":[],\"files\":[]}}"
        );
        assert!(matches!(
            decode_stage_code_change_set_v1(
                Some(missing.as_bytes()),
                correlation,
                source("missing"),
            ),
            Err(StageReportEvidenceDecodeError::Missing { detail, .. })
                if detail == "unavailable_reason"
        ));

        let nested_missing = format!(
            "{prefix}{{\"schema\":\"xavi.stage-code-change-set.v1\",\"outcome\":\"changed\",\"unavailable_reason\":null,\"correction_bases\":[],\"files\":[{{\"path\":\"src/lib.rs\",\"change_kind\":\"modified\",\"language\":\"rust\",\"reason\":\"exact change\",\"after_sha256\":null,\"hunks\":[]}}]}}"
        );
        assert!(matches!(
            decode_stage_code_change_set_v1(
                Some(nested_missing.as_bytes()),
                correlation,
                source("nested-missing"),
            ),
            Err(StageReportEvidenceDecodeError::Missing { detail, .. })
                if detail == "before_sha256"
        ));

        let explicit_null = format!(
            "{prefix}{{\"schema\":\"xavi.stage-code-change-set.v1\",\"outcome\":\"no-change\",\"unavailable_reason\":null,\"correction_bases\":[],\"files\":[]}}"
        );
        assert!(
            decode_stage_code_change_set_v1(
                Some(explicit_null.as_bytes()),
                correlation,
                source("explicit-null"),
            )
            .is_ok()
        );

        for (record_id, json) in [
            (
                "duplicate",
                r#"{"schema":"xavi.stage-code-change-set.v1","schema":"xavi.stage-code-change-set.v1","outcome":"no-change","unavailable_reason":null,"correction_bases":[],"files":[]}"#,
            ),
            (
                "unknown",
                r#"{"schema":"xavi.stage-code-change-set.v1","outcome":"no-change","unavailable_reason":null,"correction_bases":[],"files":[],"worktree":"fallback"}"#,
            ),
        ] {
            let payload = format!("{prefix}{json}");
            assert!(matches!(
                decode_stage_code_change_set_v1(
                    Some(payload.as_bytes()),
                    correlation,
                    source(record_id),
                ),
                Err(StageReportEvidenceDecodeError::Malformed { .. })
            ));
        }

        let mixed_source = concat!(
            "XAVI_STAGE7_WORK_INPUT_V1\n",
            r#"{"schema":"xavi.stage7-work-input.v1","caller_stage_work_input":"fix","correction_source":{"kind":"stage6-review","attempt_sequence":1,"return_record_id":"review-return","outcome":"findings","finding_ids":["finding-1"],"verification_attempt_sequence":1,"verification_return_record_id":"verification-return"}}"#,
        );
        assert!(matches!(
            decode_stage7_work_input_v1(mixed_source),
            Err(StageReportEvidenceDecodeError::Malformed { .. })
        ));

        let trailing = format!(
            "{prefix}{{\"schema\":\"xavi.stage-code-change-set.v1\",\"outcome\":\"no-change\",\"unavailable_reason\":null,\"correction_bases\":[],\"files\":[]}}\n"
        );
        assert!(matches!(
            decode_stage_code_change_set_v1(
                Some(trailing.as_bytes()),
                correlation,
                source("trailing"),
            ),
            Err(StageReportEvidenceDecodeError::Malformed { .. })
        ));
    }

    #[test]
    fn stage_specific_code_change_decoders_require_exact_basis_authority() {
        let correlation = "XAVI_DELEGATED_RETURN_V1:code-authority";
        let prefix = format!("{correlation}\n{}\n", StageCodeChangeSetV1::HEADER);
        let json = r#"{"schema":"xavi.stage-code-change-set.v1","outcome":"no-change","unavailable_reason":null,"correction_bases":[{"kind":"stage8-verification","verification_attempt_sequence":3,"verification_return_record_id":"verification-return"}],"files":[]}"#;
        let payload = format!("{prefix}{json}");
        assert!(
            decode_stage5_code_change_set_v1(
                Some(payload.as_bytes()),
                correlation,
                source("stage5-return"),
            )
            .is_err()
        );

        let selected = source("verification-return");
        let resolved = ResolvedStage7CorrectionSourceV1::from_stage8_verification(
            NonZeroU64::new(3).unwrap(),
            &selected,
        );
        assert!(
            decode_stage7_code_change_set_v1(
                Some(payload.as_bytes()),
                correlation,
                source("stage7-return"),
                &resolved,
            )
            .is_ok()
        );
    }
}
