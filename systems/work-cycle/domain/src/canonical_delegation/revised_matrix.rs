//! Version-selected coverage: excluded requirements remain visible UNRUN rows.
use super::*;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeSet;


/// New managed-v3 returns use a separate wire contract, never a relaxed historical matrix.
pub const OUTPUT_CONTRACT: &str = "ODY_STAGE8_SELECTIVE_CHECK_MATRIX_CONTRACT_V2
정확한 상관관계 줄 뒤에 XAVI_STAGE8_CHECK_MATRIX_V2와 xavi.stage8-check-matrix.v2 JSON 객체 하나를 출력하세요.
공식 검증 결과 생성기를 사용하세요. 필수 키: schema, definition_revision, rows, coverage, scope, limitations, checks, artifacts, verification.
모든 필수 검사에는 check_id, 상태 PASS|FAIL|UNRUN, 근거 executed|adopted|unrun을 가진 행이 있어야 합니다. coverage에는 required, active, 명시적인 사용자 제외를 보존하세요. 전체 제외된 검사는 UNRUN으로 유지하세요. 하위 검사 제외를 개별 PASS 근거로 만들면 안 됩니다. RequiredSetSatisfied는 활성 요구사항만 설명합니다. 모든 제외와 이전 FAIL/UNRUN을 보존하세요.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Matrix {
    schema: String,
    definition_revision: Reference,
    rows: Vec<Row>,
    coverage: Coverage,
    scope: String,
    limitations: String,
    checks: Vec<Value>,
    artifacts: Vec<Value>,
    verification: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    number: u64,
    source: Source,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    record_id: String,
    order: u64,
    payload_sha256: String,
    envelope_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    check_id: String,
    state: String,
    basis: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Coverage {
    required: Vec<String>,
    active: Vec<String>,
    excluded: Vec<Exclusion>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Exclusion {
    request: ExclusionRequest,
    user_input: Source,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExclusionRequest {
    check_id: String,
    selector: Option<String>,
    user_input_record_id: String,
    reason: String,
    limitation: String,
}

fn valid_id(value: &str) -> bool {
    !value.is_empty() && value.trim() == value && !value.chars().any(char::is_control)
}
fn digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}
fn valid_source(source: &Source) -> bool {
    valid_id(&source.record_id)
        && source.order > 0
        && digest(&source.payload_sha256)
        && digest(&source.envelope_sha256)
}

pub(super) fn decode(body: &str) -> Result<Stage8CheckMatrix, DelegationError> {
    let error = || DelegationError::InvalidStage8CheckMatrix;
    let raw = body.strip_prefix("XAVI_STAGE8_CHECK_MATRIX_V2\n").ok_or_else(error)?;
    let data: Matrix = serde_json::from_str(raw).map_err(|_| error())?;
    let required = data.coverage.required.iter().map(String::as_str).collect::<BTreeSet<_>>();
    let active = data.coverage.active.iter().map(String::as_str).collect::<BTreeSet<_>>();
    if data.schema != "xavi.stage8-check-matrix.v2"
        || data.definition_revision.number == 0
        || !valid_source(&data.definition_revision.source)
        || required.is_empty()
        || required.len() != data.coverage.required.len()
        || active.len() != data.coverage.active.len()
        || !active.is_subset(&required)
        || required.iter().any(|id| !valid_id(id))
        || data.scope.trim().is_empty()
        || data.limitations.trim().is_empty()
        || data.rows.len() != required.len()
        || data.checks.len() != required.len()
        || !data.verification.is_object()
        || data.artifacts.iter().any(|a| !a.is_object())
    {
        return Err(error());
    }
    let excluded = data
        .coverage
        .excluded
        .iter()
        .filter(|e| e.request.selector.is_none())
        .map(|e| e.request.check_id.as_str())
        .collect::<BTreeSet<_>>();
    let mut exclusions = BTreeSet::new();
    for e in &data.coverage.excluded {
        let r = &e.request;
        if !required.contains(r.check_id.as_str())
            || !valid_source(&e.user_input)
            || r.user_input_record_id != e.user_input.record_id
            || r.reason.trim().is_empty()
            || r.limitation.trim().is_empty()
            || !exclusions.insert((&r.check_id, &r.selector))
        {
            return Err(error());
        }
        if let Some(selector) = &r.selector {
            // A whole exclusion retains earlier partial history. Application validation
            // binds this coverage to the exact stored revision and its user references.
            if !valid_id(selector)
                || (!active.contains(r.check_id.as_str())
                    && !excluded.contains(r.check_id.as_str()))
            {
                return Err(error());
            }
        } else {
            if active.contains(r.check_id.as_str()) {
                return Err(error());
            }
        }
    }
    if required.difference(&active).copied().collect::<BTreeSet<_>>() != excluded {
        return Err(error());
    }
    let mut seen = BTreeSet::new();
    let mut rows = Vec::new();
    for row in data.rows {
        if !required.contains(row.check_id.as_str()) || !seen.insert(row.check_id.clone()) {
            return Err(error());
        }
        let state = match row.state.as_str() {
            "PASS" => Stage8CheckState::Pass,
            "FAIL" => Stage8CheckState::Fail,
            "UNRUN" => Stage8CheckState::Unrun,
            _ => return Err(error()),
        };
        let basis = row.basis["kind"].as_str();
        if !matches!(basis, Some("executed" | "adopted" | "unrun"))
            || (excluded.contains(row.check_id.as_str())
                && (state != Stage8CheckState::Unrun || basis != Some("unrun")))
        {
            return Err(error());
        }
        rows.push(Stage8CheckRow { check_id: row.check_id, state });
    }
    let outcome = if rows.iter().any(|r| r.state == Stage8CheckState::Fail) {
        Stage8CheckMatrixOutcome::Fail
    } else if active.is_empty()
        || rows
            .iter()
            .any(|r| active.contains(r.check_id.as_str()) && r.state == Stage8CheckState::Unrun)
    {
        Stage8CheckMatrixOutcome::Unrun
    } else if !data.coverage.excluded.is_empty() {
        Stage8CheckMatrixOutcome::RequiredSetSatisfied
    } else {
        Stage8CheckMatrixOutcome::Pass
    };
    Ok(Stage8CheckMatrix {
        rows,
        outcome,
        detailed_raw_evidence: raw.as_bytes().to_vec(),
        execution_summary: None,
    })
}
