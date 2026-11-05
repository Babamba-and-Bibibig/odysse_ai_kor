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
            Self::Absent(kind) => write!(formatter, "{kind:?} evidence is absent"),
            Self::Missing { kind, detail } => {
                write!(formatter, "{kind:?} evidence is missing required data: {detail}")
            }
            Self::Malformed { kind, detail } => {
                write!(formatter, "{kind:?} evidence is malformed: {detail}")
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
    if matches!(version, StageCodeChangeVersion::V3 | StageCodeChangeVersion::V4) {
        return malformed(StageReportEvidenceKind::CodeChange,
            "reference code evidence requires canonical resolution, not inline JSON");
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
            "Stage 5 code-change evidence cannot claim correction bases",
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
    /// Selects real late findings without impersonating a Stage 6 or Stage 8 return.
    pub fn from_transition(
        reference: super::stage_transition::SourceRef,
        finding_ids: Vec<String>,
    ) -> Result<Self, StageReportEvidenceDecodeError> {
        Self::from_wire(Stage7CorrectionSourceWire::TransitionFindings { reference, finding_ids })
    }

    /// Whether the authority requires the new, explicitly versioned envelope.
    pub fn is_transition(&self) -> bool {
        matches!(self.wire, Stage7CorrectionSourceWire::TransitionFindings { .. })
    }
    /// Exact accepted return whose findings or failed checks motivate this correction.
    #[must_use]
    pub fn return_record_id(&self) -> &str {
        match &self.wire {
            Stage7CorrectionSourceWire::TransitionFindings { reference, .. } => &reference.record_id,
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
            TransitionFinding { transition_record_id, transition_order, transition_payload_sha256,
                transition_envelope_sha256, finding_id } => serde_json::json!({
                "kind":"transition-finding", "transition_record_id":transition_record_id,
                "transition_order":transition_order.get(), "transition_payload_sha256":transition_payload_sha256,
                "transition_envelope_sha256":transition_envelope_sha256, "finding_id":finding_id}),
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
            Stage7CorrectionSourceWire::TransitionFindings { reference, finding_ids } => {
                if finding_ids.is_empty() || finding_ids.iter().enumerate().any(|(i, id)|
                    id.trim().is_empty() || finding_ids[..i].contains(id))
                {
                    return malformed(StageReportEvidenceKind::Stage7WorkInput, "transition findings must be nonempty and distinct");
                }
                let order = nonzero(StageReportEvidenceKind::Stage7WorkInput, "transition_order", reference.order)?;
                finding_ids.iter().map(|id| StageCodeCorrectionBasisV1::TransitionFinding {
                    transition_record_id: reference.record_id.clone(), transition_order: order,
                    transition_payload_sha256: reference.payload_sha256.clone(),
                    transition_envelope_sha256: reference.envelope_sha256.clone(), finding_id: id.clone(),
                }).collect()
            }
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
                                "no-findings correction source must have no finding IDs",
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
                                "findings correction source requires finding IDs",
                            );
                        }
                        let mut bases = Vec::with_capacity(finding_ids.len());
                        for (index, finding_id) in finding_ids.iter().enumerate() {
                            if finding_ids[..index].contains(finding_id) {
                                return malformed(
                                    StageReportEvidenceKind::Stage7WorkInput,
                                    "Stage 7 correction source contains duplicate finding IDs",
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
            "caller_stage_work_input must be exact nonblank text without NUL",
        );
    }
    correction_source.allowed_bases()?;
    let wire = Stage7WorkInputWire {
        schema: if correction_source.is_transition() { "xavi.stage7-work-input.v2" } else { STAGE7_WORK_INPUT_SCHEMA_V1 }.to_owned(),
        caller_stage_work_input: caller_stage_work_input.to_owned(),
        correction_source: correction_source.wire.clone(),
    };
    let json = serde_json::to_string(&wire).map_err(|error| {
        domain_error(StageReportEvidenceKind::Stage7WorkInput, error)
    })?;
    let header = if correction_source.is_transition() { "XAVI_STAGE7_WORK_INPUT_V2" } else { STAGE7_WORK_INPUT_V1 };
    Ok(format!("{header}\n{json}"))
}

/// Decodes one strict Stage 7 work-input envelope without accepting outer prose or trailing bytes.
///
/// # Errors
///
/// Returns a typed missing or malformed failure.
pub fn decode_stage7_work_input_v1(
    exact_work_input: &str,
) -> Result<Stage7WorkInputV1, StageReportEvidenceDecodeError> {
    decode_stage7_work_input_version(exact_work_input, false)
}

/// Selects the new codec only by its explicit header; V1 remains strict.
pub fn decode_stage7_work_input(
    exact_work_input: &str,
) -> Result<Stage7WorkInputV1, StageReportEvidenceDecodeError> {
    decode_stage7_work_input_version(exact_work_input, exact_work_input.starts_with("XAVI_STAGE7_WORK_INPUT_V2\n"))
}

fn decode_stage7_work_input_version(
    exact_work_input: &str, transition: bool,
) -> Result<Stage7WorkInputV1, StageReportEvidenceDecodeError> {
    let Some((header, json)) = split_once_lf(exact_work_input.as_bytes()) else {
        return Err(StageReportEvidenceDecodeError::Missing {
            kind: StageReportEvidenceKind::Stage7WorkInput,
            detail: "Stage 7 header or LF".to_owned(),
        });
    };
    if header != if transition { b"XAVI_STAGE7_WORK_INPUT_V2" } else { STAGE7_WORK_INPUT_V1.as_bytes() } {
        return malformed(
            StageReportEvidenceKind::Stage7WorkInput,
            "Stage 7 work-input header mismatch",
        );
    }
    let wire = decode_one_json_object::<Stage7WorkInputWire>(
        json,
        StageReportEvidenceKind::Stage7WorkInput,
    )?;
    if wire.schema != if transition { "xavi.stage7-work-input.v2" } else { STAGE7_WORK_INPUT_SCHEMA_V1 }
        || transition != matches!(wire.correction_source, Stage7CorrectionSourceWire::TransitionFindings { .. }) {
        return malformed(
            StageReportEvidenceKind::Stage7WorkInput,
            "Stage 7 work-input schema identifier mismatch",
        );
    }
    if wire.caller_stage_work_input.trim().is_empty()
        || wire.caller_stage_work_input.contains('\0')
    {
        return malformed(
            StageReportEvidenceKind::Stage7WorkInput,
            "caller_stage_work_input must be exact nonblank text without NUL",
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
            "Stage 7 returned correction bases differ from the root-selected source",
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
    #[serde(rename = "transition-finding")]
    TransitionFinding {
        transition_record_id: String, transition_order: u64,
        transition_payload_sha256: String, transition_envelope_sha256: String, finding_id: String,
    },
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
    #[serde(rename = "transition-findings")]
    TransitionFindings { reference: super::stage_transition::SourceRef, finding_ids: Vec<String> },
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
            "code-change schema identifier mismatch",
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


fn correction_basis_from_wire(
    wire: CorrectionBasisWire,
) -> Result<StageCodeCorrectionBasisV1, StageReportEvidenceDecodeError> {
    let result = match wire {
        CorrectionBasisWire::TransitionFinding {
            transition_record_id, transition_order, transition_payload_sha256,
            transition_envelope_sha256, finding_id,
        } => Ok(StageCodeCorrectionBasisV1::TransitionFinding {
            transition_record_id,
            transition_order: nonzero(StageReportEvidenceKind::CodeChange, "transition_order", transition_order)?,
            transition_payload_sha256, transition_envelope_sha256, finding_id,
        }),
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
