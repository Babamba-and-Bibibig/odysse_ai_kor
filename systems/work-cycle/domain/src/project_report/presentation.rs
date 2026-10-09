use std::collections::BTreeSet;
use std::num::NonZeroU64;

use crate::project_history::ReportableStageV1;

use super::{
    AttemptFragmentRoleV1, AttemptTimeline, ProjectReportValidationError, ReportEvidence,
    validate_text, validate_typed_attempt_stage_membership,
};

/// Whether a faithful Korean developer presentation is available.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeveloperPresentationTransformationStatus {
    /// All six Korean sections are available alongside the untouched source evidence.
    Available,
    /// Transformation failed closed, so no Korean section is exposed.
    Unavailable,
}

/// A fixed Korean developer presentation kept separate from its raw source evidence.
///
/// This type preserves the supplied [`ReportEvidence`] values without translating, summarizing,
/// normalizing, or reformatting their detail or reference. In particular, code, commands, paths,
/// original error text, numbers, and `PASS`/`FAIL`/`UNRUN`/`UNKNOWN` values belong in
/// `source_evidence` unchanged.
///
/// This type validates structural separation and text safety, but it does not prove semantic
/// equivalence. A writer constructing an available presentation must preserve every externally
/// stated user, orchestra, and sub-agent purpose, intent, context, actor, order, uncertainty,
/// negation, and exclusion without inventing facts or causal relationships. Hidden internal
/// reasoning is not part of this input/output contract. When the writer cannot meet that
/// obligation, it must fail closed with [`DeveloperPresentationV1::unavailable`], which exposes no
/// Korean sections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeveloperPresentationV1 {
    transformation_status: DeveloperPresentationTransformationStatus,
    source_evidence: Vec<ReportEvidence>,
    one_line_summary_ko: Option<String>,
    work_performed_ko: Option<String>,
    rationale_ko: Option<String>,
    result_and_impact_ko: Option<String>,
    verification_ko: Option<String>,
    remaining_and_next_ko: Option<String>,
    unavailable_reason: Option<String>,
}

impl DeveloperPresentationV1 {
    /// The only locale emitted by this contract.
    pub const LOCALE: &str = "ko-KR";

    /// The stable versioned identifier for this presentation contract.
    pub const FORMAT_IDENTIFIER: &str = "xavi.developer-presentation.v1";

    /// Creates an available Korean projection backed by nonempty raw source evidence.
    ///
    /// The six Korean section values are stored exactly as supplied. Their semantic fidelity is the
    /// writer obligation documented on [`DeveloperPresentationV1`].
    ///
    /// # Errors
    ///
    /// Returns an error when source evidence is empty or any Korean section is blank or contains a
    /// NUL byte.
    #[allow(clippy::too_many_arguments)]
    pub fn available(
        source_evidence: Vec<ReportEvidence>,
        one_line_summary_ko: impl Into<String>,
        work_performed_ko: impl Into<String>,
        rationale_ko: impl Into<String>,
        result_and_impact_ko: impl Into<String>,
        verification_ko: impl Into<String>,
        remaining_and_next_ko: impl Into<String>,
    ) -> Result<Self, ProjectReportValidationError> {
        if source_evidence.is_empty() {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "제공되는 개발자 설명에는 비어 있지 않은 원문 근거가 필요합니다",
            ));
        }

        let one_line_summary_ko = one_line_summary_ko.into();
        let work_performed_ko = work_performed_ko.into();
        let rationale_ko = rationale_ko.into();
        let result_and_impact_ko = result_and_impact_ko.into();
        let verification_ko = verification_ko.into();
        let remaining_and_next_ko = remaining_and_next_ko.into();
        validate_text("one_line_summary_ko", &one_line_summary_ko)?;
        validate_text("work_performed_ko", &work_performed_ko)?;
        validate_text("rationale_ko", &rationale_ko)?;
        validate_text("result_and_impact_ko", &result_and_impact_ko)?;
        validate_text("verification_ko", &verification_ko)?;
        validate_text("remaining_and_next_ko", &remaining_and_next_ko)?;

        Ok(Self {
            transformation_status: DeveloperPresentationTransformationStatus::Available,
            source_evidence,
            one_line_summary_ko: Some(one_line_summary_ko),
            work_performed_ko: Some(work_performed_ko),
            rationale_ko: Some(rationale_ko),
            result_and_impact_ko: Some(result_and_impact_ko),
            verification_ko: Some(verification_ko),
            remaining_and_next_ko: Some(remaining_and_next_ko),
            unavailable_reason: None,
        })
    }

    /// Creates a fail-closed presentation with raw evidence and an explicit reason.
    ///
    /// All six Korean sections remain absent so a failed transformation cannot be presented as a
    /// faithful projection.
    ///
    /// # Errors
    ///
    /// Returns an error when source evidence is empty or the reason is blank or contains a NUL
    /// byte.
    pub fn unavailable(
        source_evidence: Vec<ReportEvidence>,
        unavailable_reason: impl Into<String>,
    ) -> Result<Self, ProjectReportValidationError> {
        if source_evidence.is_empty() {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "미제공 개발자 설명에는 비어 있지 않은 원문 근거가 필요합니다",
            ));
        }

        let unavailable_reason = unavailable_reason.into();
        validate_text("unavailable_reason", &unavailable_reason)?;

        Ok(Self {
            transformation_status: DeveloperPresentationTransformationStatus::Unavailable,
            source_evidence,
            one_line_summary_ko: None,
            work_performed_ko: None,
            rationale_ko: None,
            result_and_impact_ko: None,
            verification_ko: None,
            remaining_and_next_ko: None,
            unavailable_reason: Some(unavailable_reason),
        })
    }

    /// Returns the fixed Korean locale.
    #[must_use]
    pub const fn locale(&self) -> &'static str {
        Self::LOCALE
    }

    /// Returns the fixed versioned format identifier.
    #[must_use]
    pub const fn format_identifier(&self) -> &'static str {
        Self::FORMAT_IDENTIFIER
    }

    /// Returns whether the Korean transformation is available.
    #[must_use]
    pub const fn transformation_status(&self) -> DeveloperPresentationTransformationStatus {
        self.transformation_status
    }

    /// Returns the raw source evidence in its supplied order and without value changes.
    #[must_use]
    pub fn source_evidence(&self) -> &[ReportEvidence] {
        &self.source_evidence
    }

    /// Returns the one-line Korean summary only for an available transformation.
    #[must_use]
    pub fn one_line_summary_ko(&self) -> Option<&str> {
        self.one_line_summary_ko.as_deref()
    }

    /// Returns the Korean work-performed section only for an available transformation.
    #[must_use]
    pub fn work_performed_ko(&self) -> Option<&str> {
        self.work_performed_ko.as_deref()
    }

    /// Returns the Korean rationale section only for an available transformation.
    #[must_use]
    pub fn rationale_ko(&self) -> Option<&str> {
        self.rationale_ko.as_deref()
    }

    /// Returns the Korean result-and-impact section only for an available transformation.
    #[must_use]
    pub fn result_and_impact_ko(&self) -> Option<&str> {
        self.result_and_impact_ko.as_deref()
    }

    /// Returns the Korean verification section only for an available transformation.
    #[must_use]
    pub fn verification_ko(&self) -> Option<&str> {
        self.verification_ko.as_deref()
    }

    /// Returns the Korean remaining-and-next section only for an available transformation.
    #[must_use]
    pub fn remaining_and_next_ko(&self) -> Option<&str> {
        self.remaining_and_next_ko.as_deref()
    }

    /// Returns all Korean sections in their stable presentation order.
    ///
    /// The order is one-line summary, work performed, rationale, result and impact, verification,
    /// then remaining work and next action.
    #[must_use]
    pub fn korean_sections_in_fixed_order(&self) -> [Option<&str>; 6] {
        [
            self.one_line_summary_ko(),
            self.work_performed_ko(),
            self.rationale_ko(),
            self.result_and_impact_ko(),
            self.verification_ko(),
            self.remaining_and_next_ko(),
        ]
    }

    /// Returns the explicit reason only for an unavailable transformation.
    #[must_use]
    pub fn unavailable_reason(&self) -> Option<&str> {
        self.unavailable_reason.as_deref()
    }
}

const STAGE9_DEVELOPER_PRESENTATIONS_HEADER: &str = "XAVI_STAGE9_DEVELOPER_PRESENTATIONS_V1";
const STAGE9_DEVELOPER_PRESENTATIONS_END: &str = "XAVI_STAGE9_DEVELOPER_PRESENTATIONS_END_V1";

/// One strictly decoded Stage 1 through Stage 8 developer-presentation input.
///
/// The entry retains only the Stage 9-authored transformation fields and exact source record IDs.
/// A caller must separately supply the verified raw [`ReportEvidence`] before this value can become
/// a [`DeveloperPresentationV1`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage9DeveloperPresentationEntryInputV1 {
    logical_cycle_id: String,
    report_input_key: String,
    stage: ReportableStageV1,
    attempt_sequence: NonZeroU64,
    source_record_ids: Vec<String>,
    content: Stage9DeveloperPresentationContentV1,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Stage9DeveloperPresentationContentV1 {
    Available {
        one_line_summary_ko: String,
        work_performed_ko: String,
        rationale_ko: String,
        result_and_impact_ko: String,
        verification_ko: String,
        remaining_and_next_ko: String,
    },
    Unavailable {
        unavailable_reason: String,
    },
}

impl Stage9DeveloperPresentationEntryInputV1 {
    /// Returns the logical cycle that owns this attempt.
    #[must_use]
    pub fn logical_cycle_id(&self) -> &str {
        &self.logical_cycle_id
    }

    /// Returns the stable [`super::ReportInputIdentity::key`] value declared for this attempt.
    #[must_use]
    pub fn report_input_key(&self) -> &str {
        &self.report_input_key
    }

    /// Returns the declared Stage 1 through Stage 8 value.
    #[must_use]
    pub const fn stage(&self) -> ReportableStageV1 {
        self.stage
    }

    /// Returns the nonzero logical attempt sequence.
    #[must_use]
    pub const fn attempt_sequence(&self) -> NonZeroU64 {
        self.attempt_sequence
    }

    /// Returns the exact raw source record IDs in declared order.
    #[must_use]
    pub fn source_record_ids(&self) -> &[String] {
        &self.source_record_ids
    }

    /// Returns whether this input carries an available or unavailable transformation.
    #[must_use]
    pub fn transformation_status(&self) -> DeveloperPresentationTransformationStatus {
        match &self.content {
            Stage9DeveloperPresentationContentV1::Available { .. } => {
                DeveloperPresentationTransformationStatus::Available
            }
            Stage9DeveloperPresentationContentV1::Unavailable { .. } => {
                DeveloperPresentationTransformationStatus::Unavailable
            }
        }
    }

    /// Combines this transformation with independently verified raw evidence.
    ///
    /// The supplied evidence must retain references whose record IDs exactly equal the declared
    /// source IDs in the same order. No raw detail is translated or replaced.
    ///
    /// # Errors
    ///
    /// Returns an error when the evidence/reference sequence differs or when the final developer
    /// presentation fails its existing validation contract.
    pub fn into_developer_presentation(
        self,
        source_evidence: Vec<ReportEvidence>,
    ) -> Result<DeveloperPresentationV1, ProjectReportValidationError> {
        if source_evidence.len() != self.source_record_ids.len()
            || source_evidence.iter().zip(&self.source_record_ids).any(
                |(evidence, source_record_id)| {
                    evidence.reference().map(|reference| reference.record_id())
                        != Some(source_record_id.as_str())
                },
            )
        {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "Stage 9 개발자 설명 근거가 원문 기록 식별자와 다릅니다",
            ));
        }

        match self.content {
            Stage9DeveloperPresentationContentV1::Available {
                one_line_summary_ko,
                work_performed_ko,
                rationale_ko,
                result_and_impact_ko,
                verification_ko,
                remaining_and_next_ko,
            } => DeveloperPresentationV1::available(
                source_evidence,
                one_line_summary_ko,
                work_performed_ko,
                rationale_ko,
                result_and_impact_ko,
                verification_ko,
                remaining_and_next_ko,
            ),
            Stage9DeveloperPresentationContentV1::Unavailable { unavailable_reason } => {
                DeveloperPresentationV1::unavailable(source_evidence, unavailable_reason)
            }
        }
    }
}

/// Ordered strict Stage 9 data-only developer-presentation output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage9DeveloperPresentationSequenceV1 {
    entries: Vec<Stage9DeveloperPresentationEntryInputV1>,
}

impl Stage9DeveloperPresentationSequenceV1 {
    /// Strictly decodes the exact LF-delimited V1 body without normalization or trailing bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for any missing, reordered, duplicate, malformed, noncanonical, or trailing
    /// record and for a sequence containing no presentation block.
    pub fn decode(exact_body: &[u8]) -> Result<Self, ProjectReportValidationError> {
        let body = std::str::from_utf8(exact_body)
            .map_err(|_| invalid_stage9_developer_presentations())?;
        if body.ends_with('\n') {
            return Err(invalid_stage9_developer_presentations());
        }

        let mut lines = body.split('\n');
        if lines.next() != Some(STAGE9_DEVELOPER_PRESENTATIONS_HEADER)
            || next_stage9_value(&mut lines, "FORMAT_IDENTIFIER")?
                != DeveloperPresentationV1::FORMAT_IDENTIFIER
            || next_stage9_value(&mut lines, "LOCALE")? != DeveloperPresentationV1::LOCALE
        {
            return Err(invalid_stage9_developer_presentations());
        }

        let mut entries = Vec::new();
        let mut source_record_ids = BTreeSet::new();
        let mut composite_keys = BTreeSet::new();
        loop {
            let marker = lines.next().ok_or_else(invalid_stage9_developer_presentations)?;
            if marker == STAGE9_DEVELOPER_PRESENTATIONS_END {
                if entries.is_empty() || lines.next().is_some() {
                    return Err(invalid_stage9_developer_presentations());
                }
                return Ok(Self { entries });
            }
            if marker != "PRESENTATION" {
                return Err(invalid_stage9_developer_presentations());
            }

            let logical_cycle_id =
                required_stage9_value(next_stage9_value(&mut lines, "LOGICAL_CYCLE_ID")?)?
                    .to_owned();
            let report_input_key =
                required_stage9_value(next_stage9_value(&mut lines, "REPORT_INPUT_KEY")?)?
                    .to_owned();
            let (stage, stage_number) =
                decode_stage9_presentation_stage(next_stage9_value(&mut lines, "STAGE")?)?;
            let attempt_sequence_value =
                required_stage9_value(next_stage9_value(&mut lines, "ATTEMPT_SEQUENCE")?)?;
            let attempt_sequence_number = attempt_sequence_value
                .parse::<u64>()
                .map_err(|_| invalid_stage9_developer_presentations())?;
            if attempt_sequence_value != attempt_sequence_number.to_string() {
                return Err(invalid_stage9_developer_presentations());
            }
            let attempt_sequence = NonZeroU64::new(attempt_sequence_number)
                .ok_or_else(invalid_stage9_developer_presentations)?;

            let mut entry_source_record_ids = Vec::new();
            let mut line = lines.next().ok_or_else(invalid_stage9_developer_presentations)?;
            while line.starts_with("SOURCE_RECORD_ID\t") {
                let source_record_id =
                    required_stage9_value(stage9_value_from_line(line, "SOURCE_RECORD_ID")?)?
                        .to_owned();
                if !source_record_ids.insert(source_record_id.clone()) {
                    return Err(invalid_stage9_developer_presentations());
                }
                entry_source_record_ids.push(source_record_id);
                line = lines.next().ok_or_else(invalid_stage9_developer_presentations)?;
            }
            if entry_source_record_ids.is_empty() {
                return Err(invalid_stage9_developer_presentations());
            }

            let content = decode_stage9_content(&mut lines, line)?;

            if !composite_keys.insert((
                logical_cycle_id.clone(),
                report_input_key.clone(),
                stage_number,
                attempt_sequence.get(),
            )) {
                return Err(invalid_stage9_developer_presentations());
            }
            entries.push(Stage9DeveloperPresentationEntryInputV1 {
                logical_cycle_id,
                report_input_key,
                stage,
                attempt_sequence,
                source_record_ids: entry_source_record_ids,
                content,
            });
        }
    }

    /// Returns decoded entries in their exact input order.
    #[must_use]
    pub fn entries(&self) -> &[Stage9DeveloperPresentationEntryInputV1] {
        &self.entries
    }

    /// Consumes the sequence without changing entry order.
    #[must_use]
    pub fn into_entries(self) -> Vec<Stage9DeveloperPresentationEntryInputV1> {
        self.entries
    }
}

/// A reporter return before an outer reader binds its frozen input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stage9DeveloperPresentationReturn {
    /// Historical V1/V2 output with explicit source identities.
    Full(Stage9DeveloperPresentationSequenceV1),
    /// V3 output containing only ordered entry numbers and Korean explanations.
    Compact(Stage9CompactPresentationSequenceV3),
}

/// Source identity supplied by the verified frozen input, never by a V3 worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage9PresentationBindingV3 {
    /// Logical cycle owning the development attempt.
    pub logical_cycle_id: String,
    /// Exact authority-owner report input key.
    pub report_input_key: String,
    /// Development stage.
    pub stage: ReportableStageV1,
    /// Nonzero attempt sequence.
    pub attempt_sequence: NonZeroU64,
    /// Complete ordered source-record identities.
    pub source_record_ids: Vec<String>,
}

/// Strict compact output. Entry numbers are exactly 1 through N in input order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage9CompactPresentationSequenceV3 {
    entries: Vec<Stage9DeveloperPresentationContentV1>,
}

impl Stage9CompactPresentationSequenceV3 {
    /// Decodes the compact body without normalization or historical fallback.
    ///
    /// # Errors
    /// Rejects missing, reordered, duplicate, noncanonical or trailing fields.
    pub fn decode(exact_body: &[u8]) -> Result<Self, ProjectReportValidationError> {
        let body = std::str::from_utf8(exact_body)
            .map_err(|_| invalid_stage9_developer_presentations())?;
        let mut lines = body.split('\n');
        if lines.next() != Some("XAVI_STAGE9_DEVELOPER_PRESENTATIONS_V3")
            || next_stage9_value(&mut lines, "FORMAT_IDENTIFIER")?
                != "xavi.developer-presentation.v3"
            || next_stage9_value(&mut lines, "LOCALE")? != DeveloperPresentationV1::LOCALE
        {
            return Err(invalid_stage9_developer_presentations());
        }
        let mut entries = Vec::new();
        loop {
            let marker = lines.next().ok_or_else(invalid_stage9_developer_presentations)?;
            if marker == "XAVI_STAGE9_DEVELOPER_PRESENTATIONS_END_V3" {
                if entries.is_empty() || lines.next().is_some() {
                    return Err(invalid_stage9_developer_presentations());
                }
                return Ok(Self { entries });
            }
            if marker != "PRESENTATION"
                || next_stage9_value(&mut lines, "ENTRY")? != (entries.len() + 1).to_string()
            {
                return Err(invalid_stage9_developer_presentations());
            }
            let status = lines.next().ok_or_else(invalid_stage9_developer_presentations)?;
            entries.push(decode_stage9_content(&mut lines, status)?);
        }
    }

    /// Binds the exact ordered input identities to the untouched decoded explanations.
    ///
    /// # Errors
    /// Rejects incomplete, duplicate or malformed binding identities. Outer readers must also
    /// validate these identities against the frozen file and canonical evidence.
    pub fn bind(
        self,
        bindings: Vec<Stage9PresentationBindingV3>,
    ) -> Result<Stage9DeveloperPresentationSequenceV1, ProjectReportValidationError> {
        if self.entries.len() != bindings.len() {
            return Err(invalid_stage9_developer_presentations());
        }
        let mut keys = BTreeSet::new();
        let mut sources = BTreeSet::new();
        let mut entries = Vec::with_capacity(bindings.len());
        for (binding, content) in bindings.into_iter().zip(self.entries) {
            if !is_stage9_present_value(&binding.logical_cycle_id)
                || !is_stage9_present_value(&binding.report_input_key)
                || binding.stage == ReportableStageV1::Stage9
                || !keys.insert((binding.logical_cycle_id.clone(), binding.report_input_key.clone(),
                    binding.stage.code(), binding.attempt_sequence))
                || binding.source_record_ids.is_empty()
                || binding.source_record_ids.iter().any(|id| {
                    !is_stage9_present_value(id) || !sources.insert(id.clone())
                })
            {
                return Err(invalid_stage9_developer_presentations());
            }
            entries.push(Stage9DeveloperPresentationEntryInputV1 {
                logical_cycle_id: binding.logical_cycle_id,
                report_input_key: binding.report_input_key,
                stage: binding.stage,
                attempt_sequence: binding.attempt_sequence,
                source_record_ids: binding.source_record_ids,
                content,
            });
        }
        Ok(Stage9DeveloperPresentationSequenceV1 { entries })
    }
}

fn decode_stage9_content<'a>(
    lines: &mut impl Iterator<Item = &'a str>,
    status_line: &str,
) -> Result<Stage9DeveloperPresentationContentV1, ProjectReportValidationError> {
    let transformation_status = stage9_value_from_line(status_line, "TRANSFORMATION_STATUS")?;
    let one_line_summary_ko = next_stage9_value(lines, "ONE_LINE_SUMMARY_KO")?;
    let work_performed_ko = next_stage9_value(lines, "WORK_PERFORMED_KO")?;
    let rationale_ko = next_stage9_value(lines, "RATIONALE_KO")?;
    let result_and_impact_ko = next_stage9_value(lines, "RESULT_AND_IMPACT_KO")?;
    let verification_ko = next_stage9_value(lines, "VERIFICATION_KO")?;
    let remaining_and_next_ko = next_stage9_value(lines, "REMAINING_AND_NEXT_KO")?;
    let unavailable_reason = next_stage9_value(lines, "UNAVAILABLE_REASON")?;
    if lines.next() != Some("END_PRESENTATION") {
        return Err(invalid_stage9_developer_presentations());
    }

    let content = match transformation_status {
        "AVAILABLE"
            if [
                one_line_summary_ko,
                work_performed_ko,
                rationale_ko,
                result_and_impact_ko,
                verification_ko,
                remaining_and_next_ko,
            ]
            .into_iter()
            .all(is_stage9_present_value)
                && unavailable_reason == "-" =>
        {
            Stage9DeveloperPresentationContentV1::Available {
                one_line_summary_ko: one_line_summary_ko.to_owned(),
                work_performed_ko: work_performed_ko.to_owned(),
                rationale_ko: rationale_ko.to_owned(),
                result_and_impact_ko: result_and_impact_ko.to_owned(),
                verification_ko: verification_ko.to_owned(),
                remaining_and_next_ko: remaining_and_next_ko.to_owned(),
            }
        }
        "UNAVAILABLE"
            if [
                one_line_summary_ko,
                work_performed_ko,
                rationale_ko,
                result_and_impact_ko,
                verification_ko,
                remaining_and_next_ko,
            ]
            .into_iter()
            .all(|value| value == "-")
                && is_stage9_present_value(unavailable_reason) =>
        {
            Stage9DeveloperPresentationContentV1::Unavailable {
                unavailable_reason: unavailable_reason.to_owned(),
            }
        }
        _ => return Err(invalid_stage9_developer_presentations()),
    };
    Ok(content)
}

fn next_stage9_value<'a>(
    lines: &mut impl Iterator<Item = &'a str>,
    field: &str,
) -> Result<&'a str, ProjectReportValidationError> {
    let line = lines.next().ok_or_else(invalid_stage9_developer_presentations)?;
    stage9_value_from_line(line, field)
}

fn stage9_value_from_line<'a>(
    line: &'a str,
    field: &str,
) -> Result<&'a str, ProjectReportValidationError> {
    let (actual_field, value) =
        line.split_once('\t').ok_or_else(invalid_stage9_developer_presentations)?;
    if actual_field != field || value.is_empty() || value.chars().any(char::is_control) {
        return Err(invalid_stage9_developer_presentations());
    }
    Ok(value)
}

fn required_stage9_value(value: &str) -> Result<&str, ProjectReportValidationError> {
    if is_stage9_present_value(value) {
        Ok(value)
    } else {
        Err(invalid_stage9_developer_presentations())
    }
}

fn is_stage9_present_value(value: &str) -> bool {
    value != "-" && !value.trim().is_empty()
}

fn decode_stage9_presentation_stage(
    value: &str,
) -> Result<(ReportableStageV1, u8), ProjectReportValidationError> {
    match value {
        "1" => Ok((ReportableStageV1::Stage1, 1)),
        "2" => Ok((ReportableStageV1::Stage2, 2)),
        "3" => Ok((ReportableStageV1::Stage3, 3)),
        "4" => Ok((ReportableStageV1::Stage4, 4)),
        "5" => Ok((ReportableStageV1::Stage5, 5)),
        "6" => Ok((ReportableStageV1::Stage6, 6)),
        "7" => Ok((ReportableStageV1::Stage7, 7)),
        "8" => Ok((ReportableStageV1::Stage8, 8)),
        _ => Err(invalid_stage9_developer_presentations()),
    }
}

fn invalid_stage9_developer_presentations() -> ProjectReportValidationError {
    ProjectReportValidationError::InvalidHierarchy(
        "엄격한 Stage 9 개발자 설명 순서가 올바르지 않습니다",
    )
}

/// Human-first Stage 9-produced overview backed only by Stage 1 through Stage 8 evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeveloperOverview {
    user_request: ReportEvidence,
    change_result: ReportEvidence,
    verification: ReportEvidence,
    failure: ReportEvidence,
    unrun: ReportEvidence,
    residual_risk: ReportEvidence,
}

impl DeveloperOverview {
    /// Creates the six explicit developer overview fields.
    #[must_use]
    pub const fn new(
        user_request: ReportEvidence,
        change_result: ReportEvidence,
        verification: ReportEvidence,
        failure: ReportEvidence,
        unrun: ReportEvidence,
        residual_risk: ReportEvidence,
    ) -> Self {
        Self { user_request, change_result, verification, failure, unrun, residual_risk }
    }

    /// Returns the user request evidence.
    #[must_use]
    pub const fn user_request(&self) -> &ReportEvidence {
        &self.user_request
    }

    /// Returns the change-result evidence.
    #[must_use]
    pub const fn change_result(&self) -> &ReportEvidence {
        &self.change_result
    }

    /// Returns the verification evidence.
    #[must_use]
    pub const fn verification(&self) -> &ReportEvidence {
        &self.verification
    }

    /// Returns explicit failure evidence.
    #[must_use]
    pub const fn failure(&self) -> &ReportEvidence {
        &self.failure
    }

    /// Returns explicit unrun evidence.
    #[must_use]
    pub const fn unrun(&self) -> &ReportEvidence {
        &self.unrun
    }

    /// Returns explicit residual-risk evidence.
    #[must_use]
    pub const fn residual_risk(&self) -> &ReportEvidence {
        &self.residual_risk
    }
}

/// Attempts belonging to one reportable stage value; HTML callers project only Stage 1~8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageTimelineV2 {
    stage: ReportableStageV1,
    attempts: Vec<AttemptTimeline>,
}

impl StageTimelineV2 {
    /// Creates a deterministic nonempty stage timeline.
    ///
    /// # Errors
    ///
    /// Returns an error when the stage has no attempts, repeats an attempt sequence, or violates
    /// the Stage 1 through Stage 8 presentation / Stage 9 no-presentation boundary.
    pub fn new(
        stage: ReportableStageV1,
        mut attempts: Vec<AttemptTimeline>,
    ) -> Result<Self, ProjectReportValidationError> {
        if attempts.is_empty() {
            return Err(ProjectReportValidationError::EmptyStage(stage.code()));
        }
        validate_typed_attempt_stage_membership(stage.code(), &attempts)?;
        if attempts.iter().any(|attempt| {
            matches!(attempt.fragment_role(), Some(AttemptFragmentRoleV1::CoveredBy { .. }))
                && (attempt.developer_presentation().is_some()
                    || attempt.stage8_check_matrix().is_some()
                    || attempt.delegated_instruction().is_some()
                    || attempt.code_change_set().is_some()
                    || attempt.review_finding_set().is_some()
                    || attempt.orchestra_decision().is_some()
                    || !attempt.orchestra_decisions().is_empty())
        }) {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "포함된 시도 조각은 설명이나 정형 근거를 소유할 수 없습니다",
            ));
        }
        if stage == ReportableStageV1::Stage9 {
            if attempts.iter().any(|attempt| attempt.developer_presentation().is_some()) {
                return Err(ProjectReportValidationError::InvalidHierarchy(
                    "Stage 9 시도는 Stage 1부터 Stage 8까지의 개발자 설명을 소유할 수 없습니다",
                ));
            }
        } else if attempts.iter().any(|attempt| {
            !matches!(attempt.fragment_role(), Some(AttemptFragmentRoleV1::CoveredBy { .. }))
                && attempt.developer_presentation().is_none()
        }) {
            return Err(ProjectReportValidationError::InvalidHierarchy(
                "Stage 1부터 Stage 8까지의 시도에는 개발자 설명이 필요합니다",
            ));
        }
        attempts.sort_by_key(AttemptTimeline::sequence);
        if let Some(pair) =
            attempts.windows(2).find(|pair| pair[0].sequence() == pair[1].sequence())
        {
            return Err(ProjectReportValidationError::DuplicateAttemptSequence(
                pair[0].sequence().get(),
            ));
        }
        Ok(Self { stage, attempts })
    }

    /// Returns the reportable stage value.
    #[must_use]
    pub const fn stage(&self) -> ReportableStageV1 {
        self.stage
    }

    /// Returns attempts in logical sequence order.
    #[must_use]
    pub fn attempts(&self) -> &[AttemptTimeline] {
        &self.attempts
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use crate::canonical_evidence::Sha256Digest;
    use crate::project_report::ReportEvidenceReference;

    use super::*;

    #[test]
    fn developer_presentation_v1_keeps_raw_evidence_separate_from_fixed_korean_projection() {
        let raw_detail = "```rust\nlet preserved = true;\n```\ncommand: cargo test --package ody-work-cycle-domain\npath: systems/work-cycle/domain/src/project_report/presentation.rs\nerror: error[E0308]: mismatched types\ncounts: 7 and 11\nstatuses: PASS / FAIL / UNRUN / UNKNOWN";
        let raw_reference = ReportEvidenceReference::new(
            NonZeroU64::new(17).expect("fixture order should be nonzero"),
            "record-17",
            "canonical://cycle/cycle-3/stage/8/record/17",
            Sha256Digest::of_payload(raw_detail.as_bytes()),
        )
        .expect("raw reference should validate");
        let raw_evidence = ReportEvidence::observed(raw_detail, raw_reference.clone())
            .expect("raw evidence should validate");
        let korean_sections = [
            "한 줄 요약 원문",
            "수행한 작업 원문",
            "작업 근거 원문",
            "결과와 영향 원문",
            "검증 원문",
            "남은 작업과 다음 행동 원문",
        ];

        let available = DeveloperPresentationV1::available(
            vec![raw_evidence.clone()],
            korean_sections[0],
            korean_sections[1],
            korean_sections[2],
            korean_sections[3],
            korean_sections[4],
            korean_sections[5],
        )
        .expect("available presentation should validate");

        assert_eq!(available.locale(), "ko-KR");
        assert_eq!(available.format_identifier(), "xavi.developer-presentation.v1");
        assert_eq!(
            available.transformation_status(),
            DeveloperPresentationTransformationStatus::Available
        );
        assert_eq!(available.one_line_summary_ko(), Some(korean_sections[0]));
        assert_eq!(available.work_performed_ko(), Some(korean_sections[1]));
        assert_eq!(available.rationale_ko(), Some(korean_sections[2]));
        assert_eq!(available.result_and_impact_ko(), Some(korean_sections[3]));
        assert_eq!(available.verification_ko(), Some(korean_sections[4]));
        assert_eq!(available.remaining_and_next_ko(), Some(korean_sections[5]));
        assert_eq!(
            available.korean_sections_in_fixed_order(),
            [
                Some(korean_sections[0]),
                Some(korean_sections[1]),
                Some(korean_sections[2]),
                Some(korean_sections[3]),
                Some(korean_sections[4]),
                Some(korean_sections[5]),
            ]
        );
        assert_eq!(available.source_evidence()[0].detail(), raw_detail);
        assert_eq!(available.source_evidence()[0].reference(), Some(&raw_reference));
        assert!(
            available
                .korean_sections_in_fixed_order()
                .into_iter()
                .flatten()
                .all(|section| section != available.source_evidence()[0].detail())
        );
        assert_eq!(available.unavailable_reason(), None);

        assert_eq!(
            DeveloperPresentationV1::available(
                Vec::new(),
                korean_sections[0],
                korean_sections[1],
                korean_sections[2],
                korean_sections[3],
                korean_sections[4],
                korean_sections[5],
            ),
            Err(ProjectReportValidationError::InvalidHierarchy(
                "제공되는 개발자 설명에는 비어 있지 않은 원문 근거가 필요합니다"
            ))
        );
        assert_eq!(
            DeveloperPresentationV1::available(
                vec![raw_evidence.clone()],
                korean_sections[0],
                korean_sections[1],
                "근거\0변조",
                korean_sections[3],
                korean_sections[4],
                korean_sections[5],
            ),
            Err(ProjectReportValidationError::NulText("rationale_ko"))
        );

        let unavailable_reason = "의미 동등성을 보장할 수 없어 변환하지 않음";
        let unavailable =
            DeveloperPresentationV1::unavailable(vec![raw_evidence], unavailable_reason)
                .expect("unavailable presentation should validate");

        assert_eq!(unavailable.locale(), "ko-KR");
        assert_eq!(unavailable.format_identifier(), "xavi.developer-presentation.v1");
        assert_eq!(
            unavailable.transformation_status(),
            DeveloperPresentationTransformationStatus::Unavailable
        );
        assert_eq!(unavailable.source_evidence()[0].detail(), raw_detail);
        assert_eq!(unavailable.source_evidence()[0].reference(), Some(&raw_reference));
        assert_eq!(unavailable.unavailable_reason(), Some(unavailable_reason));
        assert_eq!(unavailable.one_line_summary_ko(), None);
        assert_eq!(unavailable.work_performed_ko(), None);
        assert_eq!(unavailable.rationale_ko(), None);
        assert_eq!(unavailable.result_and_impact_ko(), None);
        assert_eq!(unavailable.verification_ko(), None);
        assert_eq!(unavailable.remaining_and_next_ko(), None);
        assert_eq!(unavailable.korean_sections_in_fixed_order(), [None; 6]);
        assert_eq!(
            DeveloperPresentationV1::unavailable(Vec::new(), unavailable_reason),
            Err(ProjectReportValidationError::InvalidHierarchy(
                "미제공 개발자 설명에는 비어 있지 않은 원문 근거가 필요합니다"
            ))
        );
    }
}
