//! Explicit list presentation. This data explains evidence; it cannot create authority.
use super::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Structured explanations for one frozen development attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StructuredPresentationV4 {
    /// Short result summary; the intake entry retains the original request topic.
    pub summary: String,
    /// Independently completed tasks.
    pub work_items: Vec<PresentationWorkItem>,
    /// Observed problems, including unresolved ones.
    pub issues: Vec<PresentationIssue>,
    /// Verification outcomes with explicit units and provenance.
    pub verification_items: Vec<PresentationVerificationItem>,
    /// Work still required.
    pub remaining_items: Vec<PresentationRemainingItem>,
    /// Actual user checks or decisions; an empty list explicitly means none.
    pub user_review_items: Vec<PresentationUserReviewItem>,
}

/// One independent report item with exact references in its owning entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresentationWorkItem {
    /// Work category.
    pub category: String,
    /// Independent task title.
    pub title: String,
    /// Actual change.
    pub change: String,
    /// Reason for the work.
    pub reason: String,
    /// Previous behavior.
    pub before: String,
    /// Resulting behavior.
    pub after: String,
    /// Completed scope.
    pub completion: String,
    /// Completion status.
    pub status: String,
    /// Exact source record IDs selected from this entry, never newly invented evidence.
    pub source_record_ids: Vec<String>,
}

/// One independent report item with exact references in its owning entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresentationIssue {
    /// Problem title.
    pub title: String,
    /// Triggering condition.
    pub condition: String,
    /// Expected behavior.
    pub expected: String,
    /// Observed behavior.
    pub actual: String,
    /// Cause or explicit uncertainty.
    pub cause: String,
    /// Whether the cause is confirmed.
    pub certainty: String,
    /// Action actually taken.
    pub action: String,
    /// Resolution status.
    pub status: String,
    /// Exact source record IDs selected from this entry, never newly invented evidence.
    pub source_record_ids: Vec<String>,
}

/// One independent report item with exact references in its owning entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresentationVerificationItem {
    /// Verification purpose.
    pub title: String,
    /// Observed result.
    pub result: String,
    /// Counting unit, separate from product features.
    pub unit: String,
    /// Counts with their units or explicit unknown.
    pub counts: String,
    /// New execution, prior adoption or no execution.
    pub execution: String,
    /// Unreached conditions and other limitations.
    pub limitations: String,
    /// Exact source record IDs selected from this entry, never newly invented evidence.
    pub source_record_ids: Vec<String>,
}

/// One independent report item with exact references in its owning entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresentationRemainingItem {
    /// Remaining task.
    pub title: String,
    /// Concrete next action.
    pub next_action: String,
    /// Required prior condition.
    pub prerequisite: String,
    /// Relative priority.
    pub priority: String,
    /// Condition for completion.
    pub completion_condition: String,
    /// Exact source record IDs selected from this entry, never newly invented evidence.
    pub source_record_ids: Vec<String>,
}

/// One independent report item with exact references in its owning entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresentationUserReviewItem {
    /// Review target.
    pub title: String,
    /// Why it matters.
    pub reason: String,
    /// Current evidence and unknowns.
    pub evidence_and_limits: String,
    /// Requested check or decision.
    pub decision: String,
    /// Effect on the next action.
    pub impact: String,
    /// Exact source record IDs selected from this entry, never newly invented evidence.
    pub source_record_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "status", content = "content", deny_unknown_fields)]
enum WireContent {
    #[serde(rename = "AVAILABLE")]
    Available(StructuredPresentationV4),
    #[serde(rename = "UNAVAILABLE")]
    Unavailable(String),
}

fn required(value: &str) -> Result<(), ProjectReportValidationError> {
    if !is_stage9_present_value(value) || value.chars().any(char::is_control) {
        return Err(invalid_stage9_developer_presentations());
    }
    Ok(())
}
fn choice(value: &str, allowed: &[&str]) -> Result<(), ProjectReportValidationError> {
    if !allowed.contains(&value) {
        return Err(invalid_stage9_developer_presentations());
    }
    Ok(())
}
fn item<'a>(
    title: &'a str,
    fields: &[&str],
    ids: &[String],
    titles: &mut BTreeSet<&'a str>,
) -> Result<(), ProjectReportValidationError> {
    if !titles.insert(title) || ids.is_empty() {
        return Err(invalid_stage9_developer_presentations());
    }
    for field in fields {
        required(field)?;
    }
    let mut unique = BTreeSet::new();
    for id in ids {
        required(id)?;
        if !unique.insert(id) {
            return Err(invalid_stage9_developer_presentations());
        }
    }
    Ok(())
}
impl StructuredPresentationV4 {
    pub(super) fn validate(&self) -> Result<(), ProjectReportValidationError> {
        required(&self.summary)?;
        let mut titles = BTreeSet::new();
        for value in &self.work_items {
            item(
                &value.title,
                &[
                    &value.category,
                    &value.title,
                    &value.change,
                    &value.reason,
                    &value.before,
                    &value.after,
                    &value.completion,
                    &value.status,
                ],
                &value.source_record_ids,
                &mut titles,
            )?;
            choice(
                &value.category,
                &["feature", "fix", "test_infrastructure", "investigation_documentation"],
            )?;
            choice(&value.status, &["complete", "partial", "incomplete"])?;
        }
        let mut titles = BTreeSet::new();
        for value in &self.issues {
            item(
                &value.title,
                &[
                    &value.title,
                    &value.condition,
                    &value.expected,
                    &value.actual,
                    &value.cause,
                    &value.certainty,
                    &value.action,
                    &value.status,
                ],
                &value.source_record_ids,
                &mut titles,
            )?;
            choice(&value.certainty, &["confirmed", "hypothesis", "unknown"])?;
            choice(&value.status, &["resolved", "partial", "unresolved"])?;
        }
        let mut titles = BTreeSet::new();
        for value in &self.verification_items {
            item(
                &value.title,
                &[
                    &value.title,
                    &value.result,
                    &value.unit,
                    &value.counts,
                    &value.execution,
                    &value.limitations,
                ],
                &value.source_record_ids,
                &mut titles,
            )?;
            choice(&value.result, &["PASS", "FAIL", "UNRUN", "UNKNOWN"])?;
            choice(&value.execution, &["new", "adopted", "not_run", "unknown"])?;
        }
        let mut titles = BTreeSet::new();
        for value in &self.remaining_items {
            item(
                &value.title,
                &[
                    &value.title,
                    &value.next_action,
                    &value.prerequisite,
                    &value.priority,
                    &value.completion_condition,
                ],
                &value.source_record_ids,
                &mut titles,
            )?;
            choice(&value.priority, &["high", "normal", "low"])?;
        }
        let mut titles = BTreeSet::new();
        for value in &self.user_review_items {
            item(
                &value.title,
                &[
                    &value.title,
                    &value.reason,
                    &value.evidence_and_limits,
                    &value.decision,
                    &value.impact,
                ],
                &value.source_record_ids,
                &mut titles,
            )?;
        }
        Ok(())
    }
    pub(super) fn validate_sources(
        &self,
        source_ids: &[String],
    ) -> Result<(), ProjectReportValidationError> {
        let allowed = source_ids.iter().map(String::as_str).collect::<BTreeSet<_>>();
        let selected = self
            .work_items
            .iter()
            .map(|v| &v.source_record_ids)
            .chain(self.issues.iter().map(|v| &v.source_record_ids))
            .chain(self.verification_items.iter().map(|v| &v.source_record_ids))
            .chain(self.remaining_items.iter().map(|v| &v.source_record_ids))
            .chain(self.user_review_items.iter().map(|v| &v.source_record_ids));
        if selected.flatten().any(|id| !allowed.contains(id.as_str())) {
            return Err(invalid_stage9_developer_presentations());
        }
        Ok(())
    }
}

/// Strict V4 return before its entries are bound to the immutable evidence input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage9StructuredPresentationSequenceV4(Stage9CompactPresentationSequenceV3);
impl Stage9StructuredPresentationSequenceV4 {
    /// Decodes explicit JSON values with exact framing; no legacy fallback or field inference.
    ///
    /// # Errors
    /// Rejects missing/unknown/duplicate fields, invalid states, controls and unordered entries.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProjectReportValidationError> {
        let body =
            std::str::from_utf8(bytes).map_err(|_| invalid_stage9_developer_presentations())?;
        let mut lines = body.split('\n');
        if lines.next() != Some("XAVI_STAGE9_DEVELOPER_PRESENTATIONS_V4")
            || next_stage9_value(&mut lines, "FORMAT_IDENTIFIER")?
                != "xavi.developer-presentation.v4"
            || next_stage9_value(&mut lines, "LOCALE")? != DeveloperPresentationV1::LOCALE
        {
            return Err(invalid_stage9_developer_presentations());
        }
        let mut entries = Vec::new();
        loop {
            let marker = lines.next().ok_or_else(invalid_stage9_developer_presentations)?;
            if marker == "XAVI_STAGE9_DEVELOPER_PRESENTATIONS_END_V4" {
                if entries.is_empty() || lines.next().is_some() {
                    return Err(invalid_stage9_developer_presentations());
                }
                return Ok(Self(Stage9CompactPresentationSequenceV3 { entries }));
            }
            if marker != "PRESENTATION"
                || next_stage9_value(&mut lines, "ENTRY")? != (entries.len() + 1).to_string()
            {
                return Err(invalid_stage9_developer_presentations());
            }
            let data = next_stage9_value(&mut lines, "DATA")?;
            let value: WireContent =
                serde_json::from_str(data).map_err(|_| invalid_stage9_developer_presentations())?;
            let content = match value {
                WireContent::Available(value) => {
                    value.validate()?;
                    Stage9DeveloperPresentationContentV1::Structured(value)
                }
                WireContent::Unavailable(reason) => {
                    required(&reason)?;
                    Stage9DeveloperPresentationContentV1::StructuredUnavailable(reason)
                }
            };
            if lines.next() != Some("END_PRESENTATION") {
                return Err(invalid_stage9_developer_presentations());
            }
            entries.push(content);
        }
    }
    /// Binds entry order and every selected reference to the unchanged frozen source identities.
    ///
    /// # Errors
    /// Rejects wrong cardinality, duplicate owners and references outside the owning entry.
    pub fn bind(
        self,
        bindings: Vec<Stage9PresentationBindingV3>,
    ) -> Result<Stage9DeveloperPresentationSequenceV1, ProjectReportValidationError> {
        self.0.bind(bindings)
    }
}
