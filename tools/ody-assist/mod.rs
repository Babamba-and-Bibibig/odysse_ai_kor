//! Pure preparation of already-observed data. No filesystem, database or process access.

use ody_domain::canonical_evidence::Sha256Digest;
use serde_json::{Value, json};
use std::error::Error;
type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

pub(crate) const OPERATIONS: &[&str] = &[
    "page",
    "select",
    "delegation",
    "commands",
    "verification",
    "definition",
    "diagnostic",
    "case-append",
];

pub(crate) fn valid_args(args: &[String]) -> bool {
    parse(args).is_ok()
}

fn parse(args: &[String]) -> Result<(&str, crate::CliOptions)> {
    let operation = args.first().ok_or("assist 동작이 없습니다")?;
    if !OPERATIONS.contains(&operation.as_str()) {
        return Err("알 수 없는 assist 동작입니다".into());
    }
    let options = crate::CliOptions::parse(&args[1..])?;
    options.ensure_only(&["input-json", "input-stdin", "max-bytes", "offset", "sha256"])?;
    match (options.value("input-json"), options.value("input-stdin")) {
        (Some(text), None) if !text.trim().is_empty() => (),
        (None, Some("true")) => (),
        _ => return Err("--input-json <JSON> 또는 --input-stdin true 중 정확히 하나를 제공하세요".into()),
    }
    options.required_non_blank("max-bytes")?.parse::<usize>()?;
    if let Some(offset) = options.value("offset") {
        offset.parse::<usize>()?;
    }
    Ok((operation, options))
}

pub(crate) fn run(args: &[String]) -> Result<()> {
    let (operation, options) = parse(args)?;
    let input: Value = match options.value("input-json") {
        Some(text) => serde_json::from_str(text)?,
        None => serde_json::from_reader(std::io::stdin().lock())?,
    };
    let prepared = prepare(operation, &input)?;
    let text = if operation == "page" {
        prepared.as_str().ok_or("page의 input.text는 문자열이어야 합니다")?.to_owned()
    } else {
        serde_json::to_string(&prepared)?
    };
    let offset = options.value("offset").unwrap_or("0").parse()?;
    let output = page(
        &text,
        offset,
        options.value("sha256"),
        options.required_non_blank("max-bytes")?.parse()?,
    )?;
    println!("{output}");
    Ok(())
}

/// The budget includes final JSON escaping, metadata and the CLI's final LF.
pub(crate) fn page(
    text: &str,
    offset: usize,
    expected: Option<&str>,
    budget: usize,
) -> Result<String> {
    let hash = Sha256Digest::of_payload(text.as_bytes()).to_string();
    if expected.is_some_and(|expected| expected != hash) || offset > 0 && expected.is_none() {
        return Err("이어 읽기에는 같은 원문의 sha256이 필요합니다".into());
    }
    if !text.is_char_boundary(offset) {
        return Err("offset이 본문 범위를 벗어나거나 UTF-8 문자 중간을 가리킵니다".into());
    }
    let render = |end| {
        serde_json::to_string(&json!({
            "schema":"ody.assist.page.v1", "sha256":hash,"byte_length":text.len(),
            "offset":offset,"next_offset":if end < text.len() {Some(end)} else {None},
            "text":&text[offset..end],
        }))
    };
    if render(offset)?.len() + 1 > budget {
        return Err("max-bytes가 페이지 메타데이터를 담기에 부족합니다".into());
    }
    let ceiling = offset.saturating_add(budget).min(text.len());
    let mut boundaries = vec![offset];
    for (relative, c) in text[offset..].char_indices() {
        let end = offset + relative + c.len_utf8();
        if end > ceiling {
            break;
        }
        boundaries.push(end);
    }
    let (mut low, mut high) = (0, boundaries.len());
    while low + 1 < high {
        let middle = low + (high - low) / 2;
        if render(boundaries[middle])?.len() + 1 <= budget {
            low = middle;
        } else {
            high = middle;
        }
    }
    if boundaries[low] == offset && offset != text.len() {
        return Err("max-bytes가 다음 문자를 담기에 부족합니다".into());
    }
    Ok(render(boundaries[low])?)
}

fn selected(source: &Value, names: &[&str]) -> Value {
    let mut out = serde_json::Map::new();
    for name in names {
        if let Some(value) = source.get(*name) {
            out.insert((*name).into(), value.clone());
        }
    }
    Value::Object(out)
}

pub(crate) fn prepare(operation: &str, input: &Value) -> Result<Value> {
    match operation {
        "page" => {
            Ok(input.get("text").filter(|v| v.is_string()).ok_or("page에는 text가 필요합니다")?.clone())
        }
        "select" => {
            let pointers =
                input["pointers"].as_array().ok_or("select에는 명시적 JSON 포인터가 필요합니다")?;
            let documents = input["documents"].as_array().ok_or("select에는 documents가 필요합니다")?;
            let mut out = Vec::new();
            for document in documents {
                let mut fields = Vec::new();
                for pointer in pointers {
                    let pointer = pointer.as_str().ok_or("pointer는 문자열이어야 합니다")?;
                    let value = document.get("value").and_then(|v| v.pointer(pointer));
                    fields.push(json!({"pointer":pointer,"present":value.is_some(),"value":value}));
                }
                out.push(json!({"id":document.get("id"),"fields":fields}));
            }
            Ok(json!({"documents":out}))
        }
        "commands" => Ok(selected(
            input,
            &[
                "snapshot",
                "cycle_id",
                "state",
                "stage",
                "attempt",
                "disposition",
                "operation",
                "execution_requirement",
                "execution_environment",
                "completion",
                "required_inputs",
                "alternatives",
                "boundary",
                "effect",
                "unavailable_reason",
                "return_validation_error",
                "executable",
                "argv",
                "argv_bindings",
                "stdin",
                "stdin_delivery_instructions",
                "inline_input",
                "project_shell_command_prefix",
                "project_shell_command_usage",
                "refresh_argv",
                "refresh_argv_bindings",
                "details_argv",
                "additional_operations",
                "delegated_review_argv",
                "launch",
                "delegation_recovery",
                "initial_review",
                "followup_review",
                "followup_launch",
                "prepared_instruction",
                "omission_report",
                "runtime_recovery",
                "runtime_recovery_context",
            ],
        )),
        "delegation" => delegation(input),
        "verification" => verification(input),
        "definition" => {
            let definition: ody_application::services::selective_verification::managed::Definition =
                serde_json::from_value(input["definition"].clone())?;
            ody_application::services::selective_verification::managed::validate_definition(
                &definition,
            )?;
            Ok(json!({"definition":definition,"execution_authorized":false,
                "review_required":"각 검사의 실제 생산자·호출자·외부 의존성·수용 조건을 검토하세요. 고정 제품 입력과 검증 의존성은 목적이 다릅니다; 플래그나 정의는 변경하지 않았습니다."}))
        }
        "diagnostic" => {
            let facts = input["facts"].as_array().ok_or("diagnostic에는 관측한 사실이 필요합니다")?;
            Ok(
                json!({"facts":facts.iter().map(|fact|selected(fact,&["source","actor","stage","attempt","command","proposal","outcome","error","return","execution_receipt","limitations"])).collect::<Vec<_>>(),
                "cause":"unassessed","instruction":"제공된 관측에서 원인을 판단하세요. 제안·거절·명령 완료·수락된 반환은 서로 다른 사실이며 누락된 사실은 미확인으로 남습니다."}),
            )
        }
        "case-append" => case_append(input),
        _ => Err("알 수 없는 assist 동작입니다".into()),
    }
}

fn delegation(input: &Value) -> Result<Value> {
    let fields =
        input["fields"].as_object().ok_or("실제 cycle prompt --format fields 출력을 사용하세요")?;
    let mut missing: Vec<String> = [
        "attempt.stage",
        "attempt.sequence",
        "role_starter_path",
        "purpose",
        "stage_work_input",
        "expected_output",
        "approved_scope",
        "architecture_constraints",
        "cautions",
        "success_criteria",
        "stop_criteria",
    ]
    .into_iter()
    .filter(|name| fields.get(*name).and_then(Value::as_str).is_none_or(|v| v.trim().is_empty()))
    .map(str::to_owned)
    .collect();
    let stage = fields.get("attempt.stage").and_then(Value::as_str);
    let cautions = fields.get("cautions").and_then(Value::as_str).unwrap_or("");
    let embedded = |key: &str| -> Option<Value> {
        let tail = cautions.split_once(key)?.1;
        serde_json::Deserializer::from_str(tail).into_iter::<Value>().next()?.ok()
    };
    let evidence = input
        .get("evidence")
        .cloned()
        .or_else(|| embedded("correction_evidence=").map(|v| json!([v])))
        .unwrap_or(Value::Null);
    let code_argv = input
        .get("code_evidence_read_argv")
        .cloned()
        .or_else(|| embedded("code_evidence_read_argv="))
        .unwrap_or(Value::Null);
    if matches!(stage, Some("6" | "7")) {
        if evidence.as_array().is_none_or(|v| {
            v.is_empty()
                || v.iter().any(|e| {
                    e.get("source").is_none_or(Value::is_null)
                        || e["text"].as_str().is_none_or(|s| s.trim().is_empty())
                })
        }) {
            missing.push("evidence: 출처를 포함한 실제 지적 사항/구현 반환".into());
        }
        if code_argv.as_array().is_none_or(|v| {
            v.is_empty() || v.iter().any(|item| item.as_str().is_none_or(|s| s.trim().is_empty()))
        }) {
            missing.push("code_evidence_read_argv: 제공된 현재 명령".into());
        }
    }
    if stage == Some("7") {
        let work = fields.get("stage_work_input").and_then(Value::as_str).unwrap_or("");
        ody_application::services::stage_report_evidence_decoder::decode_stage7_work_input_v1(
            work,
        )?;
    }
    Ok(
        json!({"source":selected(input,&["dispatch_id","injection_record_id","prompt_sha256","prompt_byte_length"]),
        "fields":fields,"evidence":evidence,"code_evidence_read_argv":code_argv,
        "missing":missing,"execution_authorized":false}),
    )
}

fn verification(input: &Value) -> Result<Value> {
    let view = input.get("verification_view").unwrap_or(input);
    let checks = view["checks"]
        .as_array()
        .ok_or("현재 verification_view 또는 verification prepare 검토를 사용하세요")?;
    let proposals = input["selections"].as_array();
    if let Some(proposals) = proposals {
        let mut ids = std::collections::BTreeSet::new();
        for proposal in proposals {
            let id = proposal["id"].as_str().ok_or("선택의 id가 없습니다")?;
            if !ids.insert(id) || !checks.iter().any(|c| c["id"] == id) {
                return Err(
                    "선택이 중복됐거나 알 수 없습니다; 현재 전체 검사 목록을 사용하세요".into()
                );
            }
        }
    }
    let mut rows = Vec::new();
    for check in checks {
        let id = check["id"].as_str().ok_or("검사의 id가 없습니다")?;
        let proposal = proposals.and_then(|p| p.iter().find(|s| s["id"] == id));
        let reviewed = proposal.and_then(|p| p["reviewed_changes"].as_array());
        let missing: Vec<_> = check["changes_to_review"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|change| !reviewed.is_some_and(|r| r.contains(change)))
            .cloned()
            .collect();
        rows.push(json!({"observed":check,"proposal":proposal,"missing_reviewed_changes":missing,
            "reason_supplied":proposal.and_then(|p|p["reason"].as_str()).is_some_and(|s|!s.trim().is_empty())}));
    }
    Ok(
        json!({"context":selected(input,&["snapshot","cycle_id","argv","argv_bindings","definition","definition_locked_by","dispatch_preflight"]),
        "input_review":view.get("input_review"),"checks":rows,"execution_authorized":false,
        "instruction":"엔진의 후보·차단 근거·환경 민감도를 보존하세요. 검토 누락은 Execute 지시가 아닙니다. 실제 영향 판단과 관측된 rerun_request만 제공하세요; dispatch는 여전히 정식 검증을 수행합니다."}),
    )
}

fn case_append(input: &Value) -> Result<Value> {
    let old = input["existing"].as_str().ok_or("case-append에는 정확한 기존 본문이 필요합니다")?;
    let addition = input["addition"].as_str().ok_or("case-append에는 addition이 필요합니다")?;
    if old.contains('\r') || addition.contains('\r') {
        return Err("Case patch에는 LF 본문이 필요합니다; 원래 CRLF는 별도로 검토한 patch로 보존하세요".into());
    }
    if old.lines().chain(addition.lines()).any(|line| line.starts_with("*** ")) {
        return Err("문서 본문에 patch 제어 줄이 포함될 수 없습니다".into());
    }
    let normalized = addition.lines().map(str::trim_end).collect::<Vec<_>>().join("\n");
    let normalized = normalized.trim_matches('\n');
    if normalized.trim().is_empty() {
        return Err("추가할 Case 본문이 비어 있습니다".into());
    }
    let suffix =
        format!("{}{normalized}\n", if old.ends_with('\n') || old.is_empty() { "" } else { "\n" });
    let mut patch =
        String::from("*** Begin Patch\n*** Update File: ody_doc/03_defects_and_cases.md\n@@\n");
    let lines: Vec<_> = old.lines().collect();
    for line in &lines[lines.len().saturating_sub(3)..] {
        patch.push(' ');
        patch.push_str(line);
        patch.push('\n');
    }
    for line in normalized.lines() {
        patch.push('+');
        patch.push_str(line);
        patch.push('\n');
    }
    patch.push_str("*** End of File\n*** End Patch\n");
    Ok(json!({"before_sha256":Sha256Digest::of_payload(old.as_bytes()).to_string(),
        "after_sha256":Sha256Digest::of_payload(format!("{old}{suffix}").as_bytes()).to_string(),
        "append_text":suffix,"patch":patch,"writes_performed":false,
        "instruction":"현재 파일과 before_sha256을 다시 대조하고 권한이 있는 루트의 Case 추가 경로로 이 patch를 한 번 적용한 뒤 기존 바이트 전체가 접두부로 보존되고 after_sha256이 일치하는지 확인하세요. 이 기능은 본문만 준비하며 쓰기 권한을 부여하지 않습니다."}))
}

#[cfg(test)]
mod tests;
