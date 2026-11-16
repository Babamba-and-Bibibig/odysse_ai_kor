//! Read-only assembly for pre-managed Stage 8 instructions. Observations are supplied by the
//! worker; correlation, adoption references, paths and serialization are owned by the program.

use super::*;
use crate::services::control_boundary_service::verification_evidence_files;

/// Typed observations accepted only by the pre-managed result producer.
pub const INPUT_SCHEMA: &str = "ody.stage8-result-input.v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observations {
    schema: String,
    scope: String,
    limitations: String,
    checks: Vec<ObservedCheck>,
    #[serde(default)]
    artifacts: Vec<String>,
    verification: Option<ObservedExecution>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservedCheck {
    id: String,
    state: State,
    name: String,
    method: String,
    actual_result: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum State {
    Pass,
    Fail,
    Unrun,
}
impl State {
    fn text(&self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Unrun => "UNRUN",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ObservedExecution {
    frozen_before: Vec<Input>,
    frozen_after: Vec<Input>,
    executed: Vec<String>,
}

/// Produces the existing wire contract without executing checks or changing canonical records.
/// The adapter must hash the actual regular file at the supplied exact bootstrap-relative path.
pub fn assemble(
    owner: &StoredCanonicalSource,
    records: &[StoredCanonicalSource],
    input: &str,
    mut digest: impl FnMut(&str) -> Result<String>,
) -> Result<String> {
    require(
        owner.source().kind() == CanonicalSourceKind::InjectionBundle
            && records.iter().any(|record| record == owner),
        "instruction is not in this snapshot",
    )?;
    let injection =
        CompleteDelegatedInjection::decode(owner.source().payload()).map_err(|e| e.to_string())?;
    require(
        injection.attempt().stage() == CanonicalStage::Verification
            && injection.declares_stage8_check_matrix_contract(),
        "result requires a Stage 8 matrix instruction",
    )?;
    require(
        !managed::is_managed(injection.stage_work_input()),
        "v2 result must use actual managed execution receipts, not supplied observations",
    )?;
    let observed: Observations =
        serde_json::from_str(input).map_err(|e| format!("invalid result input: {e}"))?;
    require(observed.schema == INPUT_SCHEMA, "invalid result input schema")?;
    require(
        nonblank(&observed.scope) && nonblank(&observed.limitations),
        "scope and limitations must be nonblank strings",
    )?;
    require(!observed.checks.is_empty(), "observed checks must not be empty")?;
    let mut ids = BTreeSet::new();
    for check in &observed.checks {
        require(
            nonblank(&check.id)
                && check.id.trim() == check.id
                && !check.id.chars().any(char::is_control)
                && ids.insert(&check.id),
            "duplicate or invalid observed check ID",
        )?;
        require(
            [&check.name, &check.method, &check.actual_result].into_iter().all(|s| nonblank(s)),
            "each observed check needs name, method and actual_result strings",
        )?;
    }
    let work = plan(&injection)?;
    require(
        work.is_some() == observed.verification.is_some(),
        "selective v1 requires observed frozen_before/frozen_after/executed; free-form does not accept verification",
    )?;
    let mut checks = Vec::new();
    for check in &observed.checks {
        let mut detail = json!({"id":check.id,"name":check.name,"method":check.method,"actual_result":check.actual_result});
        if let Some(work) = &work {
            let selected =
                work.checks.iter().find(|c| c.id == check.id).ok_or("unknown required check")?;
            detail["basis"] = match &selected.action {
                Action::Adopt { source } => json!({"kind":"adopted","source":source}),
                _ if matches!(check.state, State::Unrun) => json!({"kind":"unrun"}),
                _ => json!({"kind":"executed"}),
            };
        }
        checks.push(detail);
    }
    let declared = verification_evidence_files(
        injection.stage_work_input(),
        injection.cycle_id(),
        injection.attempt().sequence().get(),
    )?;
    let prefix = format!(
        ".xavi/validation/{}/stage8-attempt{}/",
        injection.cycle_id(),
        injection.attempt().sequence()
    );
    let mut paths = BTreeSet::new();
    let mut artifacts = Vec::new();
    for name in &observed.artifacts {
        // Resolve only exact declarations, never basename guesses or traversal normalization.
        let candidates = declared
            .iter()
            .filter(|path| *path == name || path.strip_prefix(&prefix) == Some(name.as_str()))
            .collect::<BTreeSet<_>>();
        require(candidates.len() == 1, "artifact must name one exact declared evidence file")?;
        let path = (*candidates.first().unwrap()).clone();
        require(paths.insert(path.clone()), "duplicate artifact after path resolution")?;
        let sha256 = digest(&path)?;
        require(valid_digest(&sha256), "adapter returned an invalid artifact digest")?;
        artifacts.push(json!({"path":path,"sha256":sha256}));
    }
    let mut details = json!({"schema":"xavi.stage8-report-evidence.v1", "scope":observed.scope,
        "limitations":observed.limitations, "checks":checks, "artifacts":artifacts});
    if let Some(execution) = observed.verification {
        let mut value = serde_json::to_value(execution).map_err(|e| e.to_string())?;
        value["schema"] = json!(RESULT_SCHEMA);
        details["verification"] = value;
    }
    let rows = observed
        .checks
        .iter()
        .map(|check| format!("CHECK\t{}\t{}\n", check.id, check.state.text()))
        .collect::<String>();
    let result = format!(
        "{}\nXAVI_STAGE8_CHECK_MATRIX_V1\n{rows}XAVI_STAGE8_CHECK_MATRIX_END_V1\n{details}",
        injection.delegated_return_correlation_line()
    );
    // Keep the existing consumer and followup rules authoritative; formatting is not a retry.
    validate_return_with_records(&injection, result.as_bytes(), records)?;
    for previous in records.iter().filter(|record| {
        followup::is_return(record)
            && record.source().related_source_record_ids().first().map(String::as_str)
                == Some(owner.source().record_id())
    }) {
        require(
            !followup::would_replace_actual_failure_with_records(
                &injection,
                previous.source().payload(),
                result.as_bytes(), records,
            ),
            "format correction cannot replace an actual FAIL or remaining UNRUN",
        )?;
        if let Ok(matrix) = validate_return_with_records(&injection,previous.source().payload(),records)
            && let Ok(value) = serde_json::from_slice::<Value>(matrix.detailed_raw_evidence())
            && value["schema"] == "xavi.stage8-report-evidence.v1"
            && let Some(prior_artifacts) = value["artifacts"].as_array()
        {
            for artifact in prior_artifacts {
                if let (Some(path), Some(expected)) =
                    (artifact["path"].as_str(), artifact["sha256"].as_str())
                    && declared.iter().any(|declared| declared == path)
                    && valid_digest(expected)
                {
                    require(
                        digest(path)? == expected,
                        "previously returned artifact bytes changed; preserve the original evidence",
                    )?;
                }
            }
        }
    }
    Ok(result)
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}
