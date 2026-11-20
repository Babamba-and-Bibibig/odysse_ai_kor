//! Project-owned document closeout before terminal canonical effects. Never runs root ender.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use ody_application::services::raw_evidence_read_service::RawEvidenceReadService;
use ody_application::services::raw_evidence_write_service::RawEvidenceWriteService;
use ody_domain::raw_evidence::{RawEvidenceInput, RawEvidenceRecord};
use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;
use ody_evidence_db::development_trace::sqlite_raw_evidence_writer::SqliteRawEvidenceWriter;
use ody_project_system::codex_hook::product_effect::PROJECT_DOCUMENT_FILES;
use serde_json::{Value, json};

use super::*;

mod context_delivery;
mod requests;
mod review_basis;
mod notice;
pub(super) use notice::{CloseoutNotice, closeout_notice, closeout_observation};

const START_ID: &str = "project-documents-start-v1";
const MAX_DOCUMENT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ENTRY_BYTES: usize = 64 * 1024;

pub(super) fn acknowledge_output(args: &[String], response: &CodexHookResponse) -> EntryResult<()> {
    context_delivery::acknowledge_output(args, response)
}

pub(super) fn after_release(
    root: &RootContext<'_>,
    database: &Path,
    input: &CodexHookInput,
    response: CodexHookResponse,
) -> EntryResult<CodexHookResponse> {
    match requests::after_release(root, database, input, response.clone()) {
        Ok(delivered) => Ok(delivered),
        Err(error) => {
            let notice = crate::operational_failure_entrypoint::diagnostic(
                Path::new(root.bootstrap_root), database, root.cycle_id,
                ody_application::services::operational_failure_service::FailurePoint::PostReleaseDelivery,
                "closeout-followup-delivery", &Sha256Digest::of_payload(input.raw()).to_string(),
                &error.to_string(), ody_application::services::operational_failure_service::FailureEffect::Committed);
            Ok(preserve_notice(response, format!("종료·연결 해제 뒤 요청 전달은 미완료입니다. 기존 종료를 재실행하지 않습니다.\n{notice}")))
        }
    }
}

pub(super) fn preserve_notice(response: CodexHookResponse, notice: String) -> CodexHookResponse {
    let notice = match &response {
        CodexHookResponse::WithNotice { notice: Some(prior), .. } => format!("{prior}\n{notice}"),
        _ => notice,
    };
    let kind = response.notice_kind().unwrap_or(CodexHookNoticeKind::ActionRequired);
    response.with_notice_kind(kind, notice)
}

pub(super) fn recover_output(
    args: &[String],
    input: &CodexHookInput,
    response: CodexHookResponse,
) -> CodexHookResponse {
    // Optional output recovery must not replace unrelated existing control decisions.
    match requests::recover_output(args, input, response.clone()) {
        Ok(recovered) => recovered,
        Err(error) => {
            let extra = format!("Ody 미처리 요청 전달 확인 실패: {error}. 전달·실행 완료로 간주하지 마세요.");
            let notice = match &response {
                CodexHookResponse::WithNotice { notice: Some(prior), .. } => format!("{prior}\n{extra}"),
                _ => extra,
            };
            response.with_notice_kind(CodexHookNoticeKind::Error, notice)
        },
    }
}

pub(super) fn is_handoff_continuation(args: &[String], input: &CodexHookInput) -> EntryResult<bool> {
    requests::is_handoff_continuation(args, input)
}


fn digest(bytes: &[u8]) -> String {
    Sha256Digest::of_payload(bytes).to_string()
}

fn read_event(root: &RootContext<'_>, id: &str) -> EntryResult<Option<Value>> {
    let path = Path::new(root.bootstrap_root).join(".xavi/development_trace.sqlite3");
    if !path.exists() {
        return Ok(None);
    }
    let Some(row) = RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(path)?)
        .show_cycle_event(root.cycle_id, id)?
    else {
        return Ok(None);
    };
    decode_event(&row).map(Some)
}

fn decode_event(row: &RawEvidenceRecord) -> EntryResult<Value> {
    let metadata: Value = serde_json::from_str(&row.metadata_json_raw)?;
    if metadata["producer"] != "project_document_lifecycle_v1"
        || metadata["body_sha256"] != digest(row.body.as_bytes())
    {
        return Err("프로젝트 문서 영수증 무결성이 일치하지 않습니다".into());
    }
    Ok(serde_json::from_str(&row.body)?)
}

fn record_event(root: &RootContext<'_>, id: &str, value: Value) -> EntryResult<()> {
    if let Some(stored) = read_event(root, id)? {
        if stored == value {
            return Ok(());
        }
        return Err("프로젝트 문서 영수증의 재생이 저장된 근거와 다릅니다".into());
    }
    let body = value.to_string();
    RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(
        Path::new(root.bootstrap_root).join(".xavi/development_trace.sqlite3"),
    )?)
    .record(&RawEvidenceInput {
        event_id: id.to_owned(),
        cycle_id: root.cycle_id.to_owned(),
        user_turn_id: value["turn"].as_str().map(str::to_owned),
        kind: "ProjectDocuments".to_owned(),
        role_name: "Orchestra".to_owned(),
        summary: value["phase"].as_str().unwrap_or("project documents").to_owned(),
        metadata_json: json!({"producer":"project_document_lifecycle_v1",
            "body_sha256":digest(body.as_bytes())})
        .to_string(),
        body,
        received_at: captured_at(),
    })?;
    Ok(())
}

fn start_receipt(root: &RootContext<'_>) -> EntryResult<Option<Value>> {
    let id = format!("{}-{START_ID}", root.cycle_id);
    match read_event(root, &id)? {
        Some(value) => Ok(Some(value)),
        // The old ID is global, but read_event requires the same cycle. Preserve its
        // original receipt without importing another cycle's initialization.
        None => read_event(root, START_ID),
    }
}

fn configured(root: &RootContext<'_>) -> EntryResult<bool> {
    // Losing an initialized directory must not silently turn closeout off.
    match fs::symlink_metadata(Path::new(root.project_root).join("doc")) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(start_receipt(root)?.is_some())
        }
        Err(error) => Err(error.into()),
    }
}

fn document(root: &RootContext<'_>, name: &str) -> EntryResult<String> {
    if !PROJECT_DOCUMENT_FILES.contains(&name) {
        return Err("알 수 없는 프로젝트 문서입니다".into());
    }
    let project = Path::new(root.project_root);
    if fs::canonicalize(project)? != project {
        return Err("프로젝트 루트는 정확한 경로여야 합니다".into());
    }
    let directory = project.join("doc");
    if !fs::symlink_metadata(&directory)?.file_type().is_dir() {
        return Err("project/doc는 symlink가 아닌 일반 디렉터리여야 합니다".into());
    }
    let path = directory.join(name);
    let metadata = fs::symlink_metadata(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if metadata.nlink() != 1 {
            return Err("프로젝트 문서는 hard link로 다른 파일을 가리킬 수 없습니다".into());
        }
    }
    if !metadata.file_type().is_file() || metadata.len() > MAX_DOCUMENT_BYTES {
        return Err(
            format!("프로젝트 문서는 크기 제한 내의 일반 파일이어야 합니다: {}", path.display()).into()
        );
    }
    let text = fs::read_to_string(&path)?;
    if text.trim().is_empty() {
        return Err(format!("빈 프로젝트 문서입니다: {name}").into());
    }
    Ok(text)
}

pub(super) fn documents(root: &RootContext<'_>) -> EntryResult<Value> {
    let mut values = serde_json::Map::new();
    for name in PROJECT_DOCUMENT_FILES {
        let text = document(root, name)?;
        values.insert(
            name.to_owned(),
            json!({"sha256":digest(text.as_bytes()),
            "bytes":text.len(), "lines":text.lines().count()}),
        );
    }
    Ok(Value::Object(values))
}

fn inventory(root: &RootContext<'_>) -> Value {
    let mut values = serde_json::Map::new();
    for name in PROJECT_DOCUMENT_FILES {
        let value = match document(root, name) {
            Ok(text) => {
                json!({"sha256":digest(text.as_bytes()), "bytes":text.len(), "lines":text.lines().count()})
            }
            Err(error) => json!({"unavailable":error.to_string()}),
        };
        values.insert(name.to_owned(), value);
    }
    Value::Object(values)
}

fn entry(root: &RootContext<'_>, name: &str) -> EntryResult<String> {
    let text = document(root, name)?;
    if text.len() > MAX_ENTRY_BYTES {
        return Err(format!("project/doc/{name}이 훅 문맥의 64 KiB 제한을 초과합니다; 필수 참조를 빠뜨리지 않고 진입 문서를 줄이세요").into());
    }
    Ok(text)
}

pub(super) fn start_context(root: &RootContext<'_>, input: &CodexHookInput) -> EntryResult<String> {
    if !configured(root)? {
        return Ok("프로젝트 문서 시스템 미설정: project/doc/가 없습니다. 제품 계획에 문서 구성을 포함하세요. 자동 문서 시작·마감을 완료했다고 보고하지 마세요. 루트 starter/ender와 ody_doc/는 사용자 수동 관리 대상입니다.".to_owned());
    }
    let starter = entry(root, "starter.md")?;
    let inventory = inventory(root);
    if start_receipt(root)?.is_none() {
        record_event(
            root,
            &format!("{}-{START_ID}", root.cycle_id),
            json!({"phase":"start",
            "session":input.runtime_session_id(), "turn":input.runtime_turn_id(),
            "documents":inventory, "starter":starter}),
        )?;
    }
    Ok(format!(
        "프로젝트 문서 자동 시작 — {}/doc/starter.md\n아래는 실제 파일 본문입니다. 필수 읽기와 프로젝트 범위 규칙을 수행한 뒤 실질 작업을 시작하세요. 문서별 길이를 확인하고 필요한 본문을 나누어 읽으세요. Ody 루트 starter/ender는 이 자동 처리 대상이 아닙니다.\n문서 목록: {inventory}\n<project-starter>\n{starter}\n</project-starter>",
        root.project_root,
    ))
}

fn has_work(root: &RootContext<'_>, records: &[StoredCanonicalSource]) -> EntryResult<bool> {
    if records.iter().any(|record| {
        matches!(
            record.source().kind(),
            CanonicalSourceKind::OrchestraPlan | CanonicalSourceKind::AgentReturn
        )
    }) {
        return Ok(true);
    }
    let path = Path::new(root.bootstrap_root).join(".xavi/development_trace.sqlite3");
    if !path.exists() {
        return Ok(false);
    }
    // Before the first plan, retain actual successful project investigation as work too.
    for row in RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(path)?)
        .list_cycle_kind(root.cycle_id, "PostToolUse")?
    {
        let metadata: Value = serde_json::from_str(&row.metadata_json_raw)?;
        if metadata["authority_source_id"].as_str().is_none() {
            continue;
        }
        let Ok(input) = CodexHookInput::parse(row.body.as_bytes()) else { continue };
        if observed_project_tool_work(&input, root.project_root) { return Ok(true); }
    }
    Ok(false)
}

pub(super) fn observed_project_tool_work(input: &CodexHookInput, project_root: &str) -> bool {
    ody_project_system::codex_hook::workspace_scope::observed_project_access(input, Path::new(project_root))
}

fn pending_id(
    records: &[StoredCanonicalSource],
    session: &str,
    turn: &str,
    kind: &str,
) -> EntryResult<String> {
    let head = records.last().ok_or("프로젝트 문서 마감에 정식 원장의 head가 없습니다")?;
    Ok(format!(
        "project-documents-close-v1-{}",
        digest(
            json!([head.source().envelope_hash().to_string(), session, turn, kind])
                .to_string()
                .as_bytes()
        )
    ))
}

fn intent_id(kind: &str, session: &str, turn: &str) -> String {
    format!(
        "project-documents-intent-v1-{kind}-{}",
        digest(json!([session, turn]).to_string().as_bytes())
    )
}

fn read_pending(
    root: &RootContext<'_>,
    records: &[StoredCanonicalSource],
    session: &str,
    turn: &str,
) -> EntryResult<Option<Value>> {
    let active = latest_pending(root, records)?;
    if let Some(active) = &active
        && active["session"] == session
        && active["turn"] == turn
        && records.last().is_some_and(|last| active["head"] == last.source().envelope_hash().to_string())
        && read_event(root, &format!("{}-superseded", active["id"].as_str().ok_or("마감 id가 없습니다")?))?.is_none()
    {
        return Ok(Some(active.clone()));
    }
    if let Some(active) = &active
        && (active["session"] != session || active["turn"] != turn)
        && let Some(position) = records
            .iter()
            .position(|record| active["head"] == record.source().envelope_hash().to_string())
        && formal_owner(records) == formal_owner(&records[..=position])
    {
        return Ok(None); // A pending user-end turn cannot be stolen by the older formal owner.
    }
    for kind in ["user", "failed", "normal"] {
        let id = pending_id(records, session, turn, kind)?;
        if let Some(pending) = read_event(root, &id)? {
            if superseded_by_reentry(&pending, records) { continue; }
            if read_event(root, &format!("{id}-superseded"))?.is_some() {
                return Ok(None);
            }
            return Ok(Some(pending));
        }
    }
    // Late returns can append a new head while documents are being updated. Preserve the
    // already authorized closeout and its original baseline, but require a fresh review.
    for kind in ["user", "failed", "normal"] {
        let id = pending_id(records, session, turn, kind)?;
        let intent = read_event(root, &intent_id(kind, session, turn))?;
        let Some(previous_id) = active.as_ref().filter(|value| value["session"] == session
                && value["turn"] == turn && value["kind"] == kind)
            .and_then(|value| value["id"].as_str())
            .or_else(|| intent.as_ref().and_then(|value| value["pending_id"].as_str()))
        else { continue };
        if read_event(root, &format!("{previous_id}-superseded"))?.is_some() {
            return Ok(None);
        }
        let Some(mut previous) = read_event(root, previous_id)? else {
            return Err("원래 프로젝트 문서 마감 영수증이 사라졌습니다".into());
        };
        if superseded_by_reentry(&previous, records) { continue; }
        let Some(position) = records
            .iter()
            .position(|record| previous["head"] == record.source().envelope_hash().to_string())
        else {
            return Err("프로젝트 문서 마감이 현재 정식 원장 prefix에 속하지 않습니다".into());
        };
        if formal_owner(records) != formal_owner(&records[..=position]) {
            continue;
        }
        previous["id"] = json!(id);
        previous["head"] = json!(records.last().unwrap().source().envelope_hash().to_string());
        bind_failure_review(records, &mut previous);
        // A new head requires a new review, not an artificial second document edit.
        previous["supersedes"] = json!(previous_id);
        record_event(root, &id, previous.clone())?;
        return Ok(Some(previous));
    }
    // Only an already admitted canonical owner can inherit a pending closeout here.
    // Stop/Pre payloads alone never supply handoff authority.
    if formal_owner(records) == Some((session, turn))
        && let Some(previous) = active
        && (previous["kind"] != "user" || previous["session"] == session)
    {
        let owner = records
            .iter()
            .enumerate()
            .rev()
            .find(|(position, _)| stored_source_is_root_control_turn(records, *position))
            .ok_or("마감 계속에 정식 owner가 없습니다")?
            .1;
        if owner.source().role() != CanonicalRole::User
            || owner.source().kind() != CanonicalSourceKind::UserBoundary
        {
            // A late closeout can retain a head from before automatic root recovery.
            // That runtime bridge is not a user prompt and cannot transfer the closeout.
            return Ok(None);
        }
        let prompt = CodexHookInput::parse(owner.source().payload())?;
        if prompt.user_prompt().is_some() {
            return transfer_pending(root, records, previous, &prompt).map(Some);
        }
    }
    Ok(None)
}

fn latest_pending(
    root: &RootContext<'_>,
    records: &[StoredCanonicalSource],
) -> EntryResult<Option<Value>> {
    Ok(latest_pending_including_reentered(root, records)?
        .filter(|pending| !superseded_by_reentry(pending, records)))
}

fn superseded_by_reentry(pending: &Value, records: &[StoredCanonicalSource]) -> bool {
    if pending["kind"] != "normal" { return false; }
    records.iter().position(|row| pending["head"] == row.source().envelope_hash().to_string())
        .is_some_and(|position| records[position + 1..].iter().any(|row|
            ody_application::services::stage_transition::is_record(row)))
}

fn inherit_reentry_baseline(value: &mut Value, previous: &Value, records: &[StoredCanonicalSource]) {
    if superseded_by_reentry(previous, records) {
        value["documents"] = previous["documents"].clone();
        value["supersedes"] = previous["id"].clone();
        value["reentry_transition"] = json!(records.iter().rev()
            .find(|row| ody_application::services::stage_transition::is_record(row))
            .map(|row| row.source().record_id()));
    }
}

fn latest_pending_including_reentered(
    root: &RootContext<'_>,
    records: &[StoredCanonicalSource],
) -> EntryResult<Option<Value>> {
    // The stored intent survives lost files, including documents created after startup.
    let trace = Path::new(root.bootstrap_root).join(".xavi/development_trace.sqlite3");
    if !trace.exists() {
        return Ok(None);
    }
    let reader = RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(trace)?);
    let mut before = None;
    while let Some(row) = reader.latest_cycle_summary(
        root.cycle_id, "ProjectDocuments", "closeout_pending", before,
    )? {
        before = Some(row.row_id);
        let candidate = decode_event(&row)?;
        if candidate["phase"] == "closeout_pending"
            && records
                .iter()
                .any(|record| candidate["head"] == record.source().envelope_hash().to_string())
        {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

/// Checks the cycle's closeout intent independently of the requesting turn.
/// An automatic root recovery must not inherit or bypass document-closeout ownership.
pub(super) fn has_pending_closeout(
    root: &RootContext<'_>,
    records: &[StoredCanonicalSource],
) -> EntryResult<bool> {
    Ok(latest_pending(root, records)?.is_some())
}

fn transfer_pending(
    root: &RootContext<'_>,
    records: &[StoredCanonicalSource],
    mut previous: Value,
    input: &CodexHookInput,
) -> EntryResult<Value> {
    let prompt = input.user_prompt().ok_or("문서 마감 계속에는 실제 root prompt가 필요합니다")?;
    let kind = previous["kind"].as_str().ok_or("마감 종류가 없습니다")?.to_owned();
    let id = format!(
        "{}-input-{}",
        pending_id(records, prompt.session_id(), prompt.turn_id(), &kind)?,
        digest(input.raw())
    );
    previous["supersedes"] = previous["id"].clone();
    previous["id"] = json!(id);
    previous["session"] = json!(prompt.session_id());
    previous["turn"] = json!(prompt.turn_id());
    previous["head"] =
        json!(records.last().ok_or("마감에 head가 없습니다")?.source().envelope_hash().to_string());
    bind_failure_review(records, &mut previous);
    // Keep the original closeout baseline across real supplemental inputs.
    previous["continuation_prompt"] = json!(std::str::from_utf8(input.raw())?);
    record_event(root, &id, previous.clone())?;
    let superseded = previous["supersedes"].as_str().ok_or("이전 마감이 없습니다")?;
    record_event(
        root,
        &format!("{superseded}-superseded"),
        json!({
            "phase":"closeout_superseded", "replacement_id":id,
            "session":prompt.session_id(), "turn":prompt.turn_id(),
        }),
    )?;
    if matches!(kind.as_str(), "user" | "failed") {
        let intent = intent_id(&kind, prompt.session_id(), prompt.turn_id());
        if read_event(root, &intent)?.is_none() {
            record_event(
                root,
                &intent,
                json!({
                    "phase":"closeout_intent", "kind":kind, "session":prompt.session_id(),
                    "turn":prompt.turn_id(), "pending_id":id,
                }),
            )?;
        }
    }
    Ok(previous)
}


pub(super) fn continue_on_prompt_in_snapshot(
    root: &RootContext<'_>,
    context: &ResolvedProjectHookContext,
    input: &CodexHookInput,
    installation_id: &str,
    before: &ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot,
) -> EntryResult<Option<CodexHookResponse>> {
    let Some(prompt) = input.user_prompt() else { return Ok(None) };
    if input.observed_runtime_agent_id().is_some() || prompt.has_subagent_context() {
        return Ok(None);
    }
    if before.state().is_terminal() {
        return Ok(None);
    }
    let Some(previous) = latest_pending(root, before.records())? else { return Ok(None) };
    if previous["session"] != prompt.session_id() {
        // A document receipt does not replace the existing cross-session recovery
        // and user-termination provenance contracts.
        return if previous["kind"] == "user" {
            Ok(Some(CodexHookResponse::AddUserPromptContext {
                context: format!(
                    "프로젝트 문서 마감이 이전 세션의 사용자 종료 요청으로 진행 중입니다. 원래 요청과 미완료 문서는 보존되어 있습니다. 현재 입력만으로 이전 사용자의 종료 원문을 다른 세션의 종료 권한으로 바꾸지 않습니다. 현재 세션에서 {FORMAL_CYCLE_END_MARKER}를 접수하면 문서 마감과 종료를 이어갑니다. Ody 루트 ender를 실행하거나 제품 작업을 새로 시작하지 마세요."
                ),
            }))
        } else {
            Ok(None)
        }; // The existing formal recovery path owns cross-session admission.
    }
    if requests::contains_prompt(root, &previous, input.raw())? {
        return Ok(Some(CodexHookResponse::AddUserPromptContext {
            context: closeout_context(root, &previous)?,
        }));
    }
    if previous["kind"] != "user" {
        let authority = ControlBoundaryService::recovery_authority_from_snapshot(before.records())?;
        validate_root_authority(root, &authority)?;
        user_continuation::observe(input, context, root, &authority, installation_id)?;
    }
    let current = ody_evidence_db::CanonicalEvidenceStoreFactory
        .load_snapshot(context.database_path(), root.cycle_id)?;
    if current.state() != before.state()
        || (previous["kind"] != "user"
            && root_formal_turn_status_in_records(input, current.records())
                != RootFormalTurnStatus::Current)
    {
        return Err("프로젝트 문서 마감 계속에는 단계 변경 없이 연결이 확정된 실제 root prompt가 필요합니다".into());
    }
    let previous = transfer_pending(root, current.records(), previous, input)?;
    Ok(Some(CodexHookResponse::AddUserPromptContext {
        context: closeout_context(root, &previous)?,
    }))
}

fn formal_owner(records: &[StoredCanonicalSource]) -> Option<(&str, &str)> {
    records.iter().enumerate().rev().find_map(|(position, record)| {
        if !stored_source_is_root_control_turn(records, position) {
            return None;
        }
        Some((
            record.source().runtime().runtime_session_ref().value()?,
            record.source().runtime().runtime_turn_ref().value()?,
        ))
    })
}

pub(super) fn pending(
    root: &RootContext<'_>,
    records: &[StoredCanonicalSource],
    input: &CodexHookInput,
) -> EntryResult<Option<Value>> {
    if records.is_empty()
        || input.observed_runtime_agent_id().is_some()
        || records
            .last()
            .is_some_and(|record| record.source().kind() == CanonicalSourceKind::FinalClose)
    {
        return Ok(None);
    }
    let Some(turn) = input.runtime_turn_id() else { return Ok(None) };
    match read_pending(root, records, input.runtime_session_id(), turn) {
        // An optional trace failure in a project without documents cannot replace the
        // established tool/root decision. Terminal gates still fail closed on unreadable
        // initialized receipts, and no document write authority is granted here.
        Err(_)
            if fs::symlink_metadata(Path::new(root.project_root).join("doc"))
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        result => result,
    }
}

fn completion_id(id: &str, files: &Value) -> String {
    format!("{id}-complete-{}", digest(files.to_string().as_bytes()))
}

pub(super) fn completed(root: &RootContext<'_>, pending: &Value) -> EntryResult<bool> {
    let Ok(files) = documents(root) else { return Ok(false) };
    review_basis::complete(root, pending, &files, review_basis::for_documents(root, pending, &files)?.as_ref())
}

fn closeout_command(root: &RootContext<'_>, pending: &Value, operation: &str) -> EntryResult<String> {
    let executable = current_hook_executable()?;
    encode_single_shell_command(&[
        path_text(&executable, "설치된 실행 파일")?.to_owned(),
        "project-docs".to_owned(),
        operation.to_owned(),
        "--repo-root".to_owned(),
        root.bootstrap_root.to_owned(),
        "--cycle-id".to_owned(),
        root.cycle_id.to_owned(),
        "--session-id".to_owned(),
        pending["session"].as_str().ok_or("마감 session이 없습니다")?.to_owned(),
        "--turn-id".to_owned(),
        pending["turn"].as_str().ok_or("마감 turn이 없습니다")?.to_owned(),
    ])
}

fn closeout_context(root: &RootContext<'_>, pending: &Value) -> EntryResult<String> {
    closeout_context_with_body(root, pending, false)
}

/// Stop reasons and PreTool denials are visible in the host UI. The full model
/// instructions remain available through the authenticated status command.
fn closeout_visible_context(root: &RootContext<'_>, pending: &Value) -> EntryResult<String> {
    let files = inventory(root);
    let basis = review_basis::for_documents(root, pending, &files)?;
    if review_basis::complete(root, pending, &files, basis.as_ref())? {
        return Ok(if pending["kind"] == "normal" {
            "작업싸이클 미종료. 문서·입력 검토 완료. 현재 정식 FinalClose를 실행하세요. 문서 전체를 다시 읽거나 수정할 필요는 없습니다."
        } else { "작업싸이클 미종료. 문서·입력 검토 완료. 실제 Stop의 종료 확정을 기다립니다." }.into());
    }
    let state = if basis.as_ref().is_some_and(|b| b["documents"] == files) {
        "문서 검토 완료 · 새 사용자 입력의 판정 필요"
    } else if entry(root, "ender.md").is_err() {
        "project/doc/ender.md를 읽을 수 없어 복구 필요"
    } else {
        "프로젝트 종료 문서 검토 필요"
    };
    let kind = match pending["kind"].as_str() {
        Some("user") => "사용자 종료 요청",
        Some("failed") => "운영 오류 종료",
        _ => "정상 마감",
    };
    Ok(format!(
        "작업싸이클 미종료. {kind}: {state}.\n다음 명령에서 남은 검토와 현재 근거를 확인하세요. 새 제품 작업은 시작하지 않습니다.\n{}",
        closeout_command(root, pending, "status")?,
    ))
}

fn closeout_context_for_input(root: &RootContext<'_>, pending: &Value, input: &CodexHookInput) -> EntryResult<String> {
    if input.stop().is_some() || input.bash_pre_tool().is_some() {
        closeout_visible_context(root, pending)
    } else {
        closeout_context(root, pending)
    }
}

pub(super) fn closeout_context_with_body(
    root: &RootContext<'_>,
    pending: &Value,
    force_body: bool,
) -> EntryResult<String> {
    let command = closeout_command(root, pending, "finish")?;
    let status = closeout_command(root, pending, "status")?;
    let files = inventory(root);
    let basis = review_basis::for_documents(root, pending, &files)?;
    if pending["kind"] == "normal" && let Some(basis) = &basis
        && basis["documents"] == files {
        let ready = review_basis::complete(root, pending, &files, Some(basis))?;
        let next = if ready {
            "문서·입력 검토 완료. 현재 정식 FinalClose를 실행하세요.".to_owned()
        } else {
            format!("새 입력에 직접 답하고 남은 요청만 판정하세요. 문서 전체 검토·02 재작성은 필요하지 않습니다.\n{command} --input-json '{{\"requests\":[{{\"source_id\":\"제공된 새 입력 ID\",\"disposition\":\"closeout 또는 after_closeout\",\"reason\":\"답변·반영 위치 또는 남은 일\"}}]}}'")
        };
        let ender = entry(root, "ender.md")?;
        let delivery = context_delivery::ender_delivery(root, pending, &ender)?;
        let delivered = read_event(root, &format!("{}-delivered", delivery["id"].as_str().ok_or("전달 ID가 없습니다")?))?.is_some();
        let body = if force_body || !delivered {
            format!("\n문서 검토 근거는 유지합니다. 현재 수신 문맥에 필요한 지침 본문:\n<project-ender>\n{ender}\n</project-ender>{}", context_delivery::marker(&delivery))
        } else { String::new() };
        return Ok(format!("작업싸이클 미종료. 같은 문서의 검토 근거: {}.\n{next}\n{}{body}",
            basis["receipt"], requests::review_context(root, pending, true)?));
    }
    let review_state = if completed(root, pending)? {
        "종료 문서 마감 완료 · 종료 안내 전달 및 실제 종료 확정 대기"
    } else {
        "문서별 검토·실제 갱신 확인 필요"
    };
    let ender = match entry(root, "ender.md") {
        Ok(ender) => ender,
        Err(error) => {
            return Ok(format!(
                "작업싸이클 미종료. 프로젝트 문서 마감 미완료: project/doc/ender.md를 실제로 읽을 수 없습니다: {error}. 원래 종료 사유({})는 보존했고 FinalClose는 실행하지 않았습니다. 해당 프로젝트 문서를 복구하고 다음 단독 명령으로 현재 본문을 다시 읽으세요:\n{status}\n루트 ender.md로 대체하지 않습니다. 현재 문서 상태: {}. 완료 명령: {command} --input-json '<문서별 검토 JSON>'.",
                pending["reason"],
                inventory(root),
            ));
        }
    };
    let read_id = format!(
        "{}-ender-{}",
        pending["id"].as_str().ok_or("마감 ID가 없습니다")?,
        digest(ender.as_bytes())
    );
    record_event(
        root,
        &read_id,
        json!({"phase":"project_ender_context",
        "session":pending["session"], "turn":pending["turn"], "ender":ender}),
    )?;
    let delivery = context_delivery::ender_delivery(root, pending, &ender)?;
    if !force_body && read_event(root, &format!("{}-delivered", delivery["id"].as_str().ok_or("문맥 ID가 없습니다")?))?.is_some() {
        let request_context = requests::review_context(root, pending, false)?;
        return Ok(format!(
            "작업싸이클 미종료. 같은 수신자·현재 ender 본문은 이미 출력됐습니다. 기존 본문을 재사용하되 기억이 없거나 압축 뒤 필요하면 status로 다시 읽으세요. FinalClose는 아직 확정하지 않았습니다.\n본문 참조: {}\n종료 사유: {}\n현재 검토 상태: {review_state}\n{request_context}\n본문 재읽기:\n{status} --reread true\n문서 검토 완료 또는 기존 완료 재전달:\n{command} --input-json '<필요한 문서별 검토 JSON과 새 requests 판정>'",
            delivery["id"], pending["reason"],
        ));
    }
    let request_context = requests::review_context(root, pending, true)?;
    let document_scope = if let Some(basis) = &basis {
        let changed: Vec<_> = PROJECT_DOCUMENT_FILES.iter().filter(|name| basis["documents"][**name] != files[**name]).collect();
        format!("이전 검토 이후 변경된 문서만 검토하세요: {}. 기존 문서 검토와 요청 판정은 보존합니다. 02를 형식상 다시 수정하지 마세요. documents에는 변경된 경로의 판정을 넣고 requests에는 새 입력만 넣습니다.", json!(changed))
    } else {
        "최초 마감입니다. 아홉 문서를 각각 검토하고 02_recent_changes.md에 실제 최종 결과를 갱신하세요. documents 판정은 최초 마감 기준 해시와 비교합니다.".to_owned()
    };
    Ok(format!(
        "작업싸이클 미종료. FinalClose는 아직 확정하지 않았습니다.\n현재 검토 상태: {review_state}\n종료 사유: {}\n{}/doc/ender.md 실제 본문:\n<project-ender>\n{ender}\n</project-ender>\n현재 문서 목록: {}\n이 싸이클의 실제 제품 변경·검사 결과·FAIL/UNRUN·남은 일만 문서 역할에 맞게 정리하세요. {document_scope} 제품 소스 수정·추가 검사·위임·재시도는 이 마감 권한에 포함되지 않습니다. Ody 루트 ender.md를 실행하거나 ody_doc/를 자동 마감하지 마세요.\n문서는 위 아홉 경로에 대한 apply_patch로만 수정합니다. ender.md 자체를 수정·복구했다면 확인 전에 다음 단독 명령으로 현재 본문을 다시 읽으세요:\n{status}\n이후 다음 단독 명령에 --input-json '<JSON>'을 붙여 확인합니다:\n{command}\nJSON 형식: {{\"summary\":\"실제 제품 작업 요약\",\"documents\":[{{\"path\":\"파일명\",\"disposition\":\"updated 또는 unchanged\",\"reason\":\"변경 또는 NO CHANGE의 실제 이유\"}}]}}. 갱신 여부는 마감 시작 해시와 비교하며 이전 검토 이후 바뀐 경로를 빠뜨리지 않습니다. 확인 뒤 원래 정상 종료 명령을 새 입력으로 실행하거나 오류/사용자 종료의 실제 Stop을 계속하세요.",
        pending["reason"].as_str().unwrap_or("작업싸이클 완료"),
        root.project_root,
        inventory(root),
    ) + &format!("\n{request_context}") + &context_delivery::marker(&delivery))
}

fn bind_failure_review(records: &[StoredCanonicalSource], pending: &mut Value) {
    if pending["kind"] == "failed"
        && let Some(review) = ody_application::services::operational_failure_service::latest(records) {
        pending["failure_review"] = json!({"id":review.source().record_id(),
            "sha256":review.source().envelope_hash().to_string()});
    }
}

/// Operational failure closes distinguish a missing closeout capability from ordinary review work.
pub(super) fn prepare_operational_failure(root: &RootContext<'_>, records: &[StoredCanonicalSource],
    input: &CodexHookInput, reason: &str) -> EntryResult<(Option<String>, ody_domain::canonical_close::FailureDocumentOutcome)> {
    use ody_domain::canonical_close::FailureDocumentOutcome;
    let previous = latest_pending_including_reentered(root, records)?;
    if (previous.is_none() && !configured(root)?) || !has_work(root, records)? {
        return Ok((None, FailureDocumentOutcome::NotRequired));
    }
    // An actual read error is evidence of a broken closeout dependency, not a normal user wait.
    documents(root)?;
    Ok((prepare(root, records, input, "failed", reason)?, FailureDocumentOutcome::Completed))
}

/// Called only after the original termination boundary has proved its authority.
pub(super) fn prepare(
    root: &RootContext<'_>,
    records: &[StoredCanonicalSource],
    input: &CodexHookInput,
    kind: &str,
    reason: &str,
) -> EntryResult<Option<String>> {
    let previous = latest_pending_including_reentered(root, records)?;
    if (previous.is_none() && !configured(root)?) || !has_work(root, records)? {
        return Ok(None);
    }
    let turn = input.runtime_turn_id().ok_or("프로젝트 문서 마감에는 실제 root turn이 필요합니다")?;
    let id = pending_id(records, input.runtime_session_id(), turn, kind)?;
    if kind == "user"
        && let Some(previous) = &previous
    {
        let already_received = requests::contains_prompt(root, previous, input.raw())?;
        let same_owner = previous["session"] == input.runtime_session_id()
            && previous["turn"] == turn;
        if already_received && !same_owner {
            // Replaying an old End must not recover the old turn's document authority.
            return Ok(Some(closeout_context_for_input(root, previous, input)?));
        }
        if !already_received || previous["kind"] != "user" {
            let prompt = input.user_prompt().ok_or("마감 인계에는 실제 사용자 종료 입력이 필요합니다")?;
            if input.observed_runtime_agent_id().is_some()
                || prompt.has_subagent_context()
                || !is_user_termination_prompt(prompt.prompt())
            {
                return Err("마감 인계에는 실제 루트의 종료 표식이 필요합니다".into());
            }
            let mut continued = previous.clone();
            if previous["kind"] != "user" || previous["session"] != prompt.session_id() {
                // A different session supplies its own real authorization. The predecessor
                // remains in the chain so its inputs and original document baseline survive.
                continued["kind"] = json!("user");
                continued["reason"] = json!(reason);
                continued["trigger"] = json!(std::str::from_utf8(input.raw())?);
            }
            let continued = transfer_pending(root, records, continued, input)?;
            return Ok(Some(closeout_context_for_input(root, &continued, input)?));
        }
    }
    if let Some(previous) = &previous
        && (previous["session"] != input.runtime_session_id() || previous["turn"] != turn)
        && previous["kind"] == "user"
        && kind != "user"
    {
        return Ok(Some(closeout_context_for_input(root, previous, input)?));
    }
    let stored = read_pending(root, records, input.runtime_session_id(), turn)?;
    let stored = match stored {
        Some(stored) if stored["kind"] != kind => {
            if stored["kind"] == "user" || (stored["kind"] == "failed" && kind == "normal") {
                // A normal attempt cannot erase an already authorized termination.
                return Ok(Some(closeout_context_for_input(root, &stored, input)?));
            }
            None // A new error or actual user end supersedes normal preparation.
        }
        other => other,
    };
    let pending = if let Some(stored) = stored {
        stored
    } else {
        let mut value = json!({"id":id, "phase":"closeout_pending", "kind":kind,
            "reason":reason, "session":input.runtime_session_id(), "turn":turn,
            "head":records.last().unwrap().source().envelope_hash().to_string(),
            "documents":inventory(root),
            "trigger":std::str::from_utf8(input.raw())?});
        bind_failure_review(records, &mut value);
        if let Some(previous) = &previous {
            inherit_reentry_baseline(&mut value, previous, records);
        }
        record_event(root, &id, value.clone())?;
        if let Some(previous_id) = previous.as_ref().and_then(|value| value["id"].as_str())
            && previous_id != id
            && read_event(root, &format!("{previous_id}-superseded"))?.is_none()
        {
            record_event(
                root,
                &format!("{previous_id}-superseded"),
                json!({
                    "phase":"closeout_superseded", "replacement_id":id,
                    "session":input.runtime_session_id(), "turn":turn,
                }),
            )?;
        }
        if matches!(kind, "user" | "failed") {
            let intent_id = intent_id(kind, input.runtime_session_id(), turn);
            if read_event(root, &intent_id)?.is_none() {
                record_event(
                    root,
                    &intent_id,
                    json!({"phase":"closeout_intent", "kind":kind,
                    "session":input.runtime_session_id(), "turn":turn, "pending_id":id}),
                )?;
            }
        }
        value
    };
    // Reviewed user closeout still belongs to the real Stop. A replayed End must not
    // fall through to direct termination or replace the retained authorization.
    if completed(root, &pending)? && kind != "user" {
        return Ok(None);
    }
    Ok(Some(closeout_context_for_input(root, &pending, input)?))
}

pub(super) fn finish(root: &RootContext<'_>, pending: &Value, mut review: Value) -> EntryResult<Value> {
    let files = documents(root)?;
    let id = pending["id"].as_str().ok_or("마감 ID가 없습니다")?;
    let basis = review_basis::for_documents(root, pending, &files)?;
    let same_documents = basis.as_ref().is_some_and(|b| b["documents"] == files);
    let same_ender = basis.as_ref().is_some_and(|b| b["documents"]["ender.md"] == files["ender.md"]);
    let ender_read =
        format!("{id}-ender-{}", files["ender.md"]["sha256"].as_str().ok_or("ender 해시가 없습니다")?);
    if !same_ender && read_event(root, &ender_read)?.is_none() {
        return Err(format!(
            "마감을 확인하기 전에 project-docs status로 현재 프로젝트 ender를 읽으세요:\n{}",
            closeout_command(root, pending, "status")?,
        ).into());
    }
    let completion_id = completion_id(id, &files);
    if read_event(root, &completion_id)?.is_some() {
        return Ok(json!({"status":"already_complete", "receipt":completion_id}));
    }
    if same_documents && review.get("summary").is_none() {
        review["summary"] = basis.as_ref().unwrap()["review"]["summary"].clone();
    }
    if review["summary"].as_str().is_none_or(|value| value.trim().is_empty()) {
        return Err("프로젝트 문서 마감에는 실제 제품 작업 요약이 필요합니다".into());
    }
    review_basis::merge_requests(root, pending, &mut review, basis.as_ref())?;
    if same_documents && review.get("documents").is_none() {
        review["documents"] = json!([]);
    }
    let entries = review["documents"].as_array().ok_or("변경된 프로젝트 문서를 각각 검토하세요")?;
    let mut seen = BTreeSet::new();
    for entry in entries {
        let name = entry["path"].as_str().ok_or("검토한 문서 경로가 없습니다")?;
        if !PROJECT_DOCUMENT_FILES.contains(&name) || !seen.insert(name) {
            return Err("문서 검토에 알 수 없거나 중복된 경로가 있습니다".into());
        }
        let changed = files[name] != pending["documents"][name];
        let expected = if changed { "updated" } else { "unchanged" };
        if entry["disposition"] != expected
            || entry["reason"].as_str().is_none_or(|value| value.trim().is_empty())
        {
            return Err(format!(
                "문서 검토가 실제 바이트와 일치하지 않거나 이유가 없습니다: {name}"
            )
            .into());
        }
    }
    if PROJECT_DOCUMENT_FILES.iter().any(|name| !seen.contains(name)
        && basis.as_ref().is_none_or(|b| b["documents"][*name] != files[*name])) {
        return Err("검토하지 않았거나 변경된 프로젝트 문서를 모두 검토하세요".into());
    }
    if basis.is_none() && files["02_recent_changes.md"] == pending["documents"]["02_recent_changes.md"] {
        return Err(
            "project/doc/02_recent_changes.md에 마감 전에 실제 최종 작업을 기록해야 합니다"
                .into(),
        );
    }
    let delivery_id = if same_ender {
        basis.as_ref().unwrap()["ender_delivery_id"].clone()
    } else {
        context_delivery::ender_delivery(root, pending, &entry(root, "ender.md")?)?["id"].clone()
    };
    record_event(
        root,
        &completion_id,
        json!({"phase":"closeout_complete",
        "pending_id":id, "session":pending["session"], "turn":pending["turn"],
        "documents":files, "review":review, "ender_delivery_id":delivery_id,
        "previous_review":basis.as_ref().map(|b| &b["receipt"])}),
    )?;
    Ok(json!({"status":"complete", "receipt":completion_id}))
}

pub(super) fn delivery_result(
    root: &RootContext<'_>,
    database: &Path,
    pending: &Value,
    result: Value,
) -> EntryResult<Value> {
    let receipt = result["receipt"].as_str().ok_or("문서 전달에 완료 영수증이 없습니다")?.to_owned();
    prepare_delivery_result(root, database, pending, result).map_err(|error| {
        let cycle_status = match ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id) {
            Ok(snapshot) if !snapshot.state().is_terminal() => "작업싸이클 미종료.",
            Ok(_) => "최종 종료 상태가 관측됐습니다. 종료 이력·연결 해제는 별도 확인이 필요합니다.",
            Err(_) => "작업싸이클 종료 상태 미확인: 현재 canonical 조회도 실패했습니다.",
        };
        format!(
            "{cycle_status} 문서 검토 완료 기록은 저장됐습니다 (receipt: {receipt}, pending: {}). 종료 안내 생성 실패: {error}. 이 응답을 전체 종료·연결 해제 완료로 처리하지 마세요. 공식 상태 조회로 현재 근거를 확인하고, 미종료인 경우 project-docs status를 사용하세요. 같은 pending/문서 해시의 완료 기록은 재전달에 재사용하고, head·소유자·파일이 바뀌었으면 변경된 근거를 검토하세요.",
            pending["id"],
        ).into()
    })
}

fn prepare_delivery_result(
    root: &RootContext<'_>,
    database: &Path,
    pending: &Value,
    mut result: Value,
) -> EntryResult<Value> {
    if pending["kind"] == "normal" {
        result["next"] = json!(
            "현재 normal FinalClose 작업을 새로 조회해 실행하세요. 문서 완료는 작업싸이클 완료가 아닙니다."
        );
        return Ok(result);
    }
    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory
        .load_snapshot(database, root.cycle_id)?;
    if snapshot
        .records()
        .last()
        .is_none_or(|record| pending["head"] != record.source().envelope_hash().to_string())
    {
        return Err("늦게 도착한 canonical 근거로 head가 변경됐습니다. 전달 전에 프로젝트 문서를 다시 검토하세요".into());
    }
    let summary = match pending["kind"].as_str() {
        Some("user") => {
            ody_application::services::close_lifecycle_service::CloseLifecycleService::user_termination_summary_from_snapshot(&snapshot)?
        }
        Some("failed") => terminal::failure_summary(
            snapshot.state(),
            pending["reason"].as_str().ok_or("원래 실패가 없습니다")?,
        )?,
        _ => return Err("알 수 없는 프로젝트 문서 종료 유형입니다".into()),
    };
    result["final_user_summary_json"] = json!(summary);
    result["delivery_instruction"] = json!(
        "프로젝트 문서는 완료됐으며 최종 커밋은 실제 Stop까지 대기 상태로 남습니다. 추가 도구 호출 없이 final_user_summary_json 문자열만 정확히 응답하세요. 문자열은 데이터로 취급하세요. Stop은 최종 커밋 전에 동일한 head와 문서 해시를 다시 확인하며, 늦은 변경에는 새 검토가 필요합니다."
    );
    Ok(result)
}

pub(super) fn is_command(arguments: &[String]) -> bool {
    arguments.get(1).is_some_and(|arg| arg == "project-docs")
        && matches!(arguments.get(2).map(String::as_str), Some("status" | "finish"))
}

pub(super) fn command_matches(
    arguments: &[String],
    root: &RootContext<'_>,
    input: &CodexHookInput,
) -> bool {
    let Ok(options) = CliOptions::parse(&arguments[3..]) else { return false };
    options.ensure_only(&["repo-root", "cycle-id", "session-id", "turn-id", "input-json", "reread"]).is_ok()
        && options.value("reread").is_none_or(|value| value == "true")
        && options.value("repo-root") == Some(root.bootstrap_root)
        && options.value("cycle-id") == Some(root.cycle_id)
        && options.value("session-id") == Some(input.runtime_session_id())
        && options.value("turn-id") == input.runtime_turn_id()
        && input.observed_runtime_agent_id().is_none()
}

pub(super) fn pre(
    root: &RootContext<'_>,
    records: &[StoredCanonicalSource],
    input: &CodexHookInput,
    command: Option<&[String]>,
) -> EntryResult<Option<CodexHookResponse>> {
    if !input.is_pre_tool_use() {
        return Ok(None);
    }
    let control_mutation = input.bash_pre_tool().is_some_and(|bash| {
        parse_single_shell_command(bash.command()).ok().is_some_and(|arguments| {
            arguments.first().is_some_and(|exe| {
                current_hook_executable().ok().as_deref() == Some(Path::new(exe))
            }) && matches!(
                bash_command_target(&arguments, &arguments[0]),
                BashCommandTarget::PublicMutation
            )
        })
    });
    if command.is_none()
        && !control_mutation
        && !input.delegated_dispatch().is_some()
        && input.tool_activity().is_none_or(|tool| {
            tool.tool_name != "apply_patch"
                && tool.kind == ody_project_system::codex_hook::activity::ToolActivityKind::Ordinary
        })
    {
        return Ok(None);
    }
    let pending = pending(root, records, input)?;
    let authorized = pending.as_ref().is_some_and(|pending| {
        root_formal_turn_status_in_records(input, records) == RootFormalTurnStatus::Current
            || pending["kind"] == "user"
    }) && input.observed_runtime_agent_id().is_none();
    if let Some(command) = command {
        return Ok(Some(if authorized && command_matches(command, root, input) {
            CodexHookResponse::Continue
        } else {
            CodexHookResponse::DenyPreTool {
            reason:"project-docs에는 정확한 마감 root/head가 필요합니다; 하위 담당이나 유지보수 권한으로는 허용하지 않습니다".into(),
        }
        }));
    }
    if !authorized {
        if input.observed_runtime_agent_id().is_none()
            && root_formal_turn_status_in_records(input, records) == RootFormalTurnStatus::Current
            && has_pending_closeout(root, records)?
        {
            return Ok(Some(CodexHookResponse::DenyPreTool {
                reason: "프로젝트 종료 문서 마감이 다른 턴에 속해 있습니다. 현재 정식 실행권 연결만으로 마감을 인계하거나 일반 작업을 계속할 수 없습니다. 실제 사용자 보충 입력으로 문서 마감을 이어가세요.".into(),
            }));
        }
        return Ok(None);
    }
    let pending = pending.unwrap();
    if input.tool_activity().is_some_and(|tool| tool.tool_name == "apply_patch") {
        return Ok(Some(
            if ody_project_system::codex_hook::product_effect::is_project_document_patch(
                input,
                Path::new(root.project_root),
            ) {
                CodexHookResponse::Continue
            } else {
                CodexHookResponse::DenyPreTool {
            reason:"프로젝트 문서 마감은 project/doc의 아홉 문서에 대한 추가·갱신 patch만 허용합니다. 삭제·이동·다른 경로 혼합은 허용하지 않습니다.".into(),
        }
            },
        ));
    }
    if input.delegated_dispatch().is_some()
        || input.tool_activity().is_some_and(|tool| {
            tool.kind != ody_project_system::codex_hook::activity::ToolActivityKind::Ordinary
        })
    {
        return Ok(Some(CodexHookResponse::DenyPreTool {
            reason:
                "프로젝트 문서 마감 중에는 새 작업을 위임하거나 기존 담당을 재실행하지 않습니다."
                    .into(),
        }));
    }
    if pending["kind"] != "normal"
        && input.bash_pre_tool().is_some_and(|bash| {
            parse_single_shell_command(bash.command()).ok().is_some_and(|arguments| {
                arguments.first().is_some_and(|exe| {
                    current_hook_executable().ok().as_deref() == Some(Path::new(exe))
                }) && matches!(
                    bash_command_target(&arguments, &arguments[0]),
                    BashCommandTarget::PublicMutation
                )
            })
        })
    {
        return Ok(Some(CodexHookResponse::DenyPreTool {
            reason:"종료 요청을 보존했습니다. 프로젝트 문서 마감 뒤 실제 Stop에서 종료를 계속하며 다른 싸이클 실행을 시작하지 않습니다.".into(),
        }));
    }
    Ok(None)
}

pub(super) fn resume_stop(
    context: &ResolvedProjectHookContext,
    root: &RootContext<'_>,
    input: &CodexHookInput,
) -> EntryResult<Option<terminal::StopBoundaryOutcome>> {
    if input.stop().is_none() {
        return Ok(None);
    }

    let snapshot = ody_evidence_db::CanonicalEvidenceStoreFactory
        .load_snapshot(context.database_path(), root.cycle_id)?;
    // An explicit user closeout has its own exact End/owner/document proof below.
    // A prior failure review belongs to the older formal root and cannot replace it.
    // Read-only selection grants no authority; unreadable trace keeps the established
    // failure route (including its unavailable-document handling) before pending fails closed.
    let user_closeout = matches!(latest_pending(root, snapshot.records()),
        Ok(Some(value)) if value["kind"] == "user");
    if !user_closeout {
        if let Some(outcome) = super::operational_failure::route(input, context.database_path(), root, &snapshot)? {
            return Ok(Some(outcome));
        }
    }
    let Some(pending) = pending(root, snapshot.records(), input)? else { return Ok(None) };
    // A saved legacy failure closeout is evidence of unfinished aftercare,
    // not a requirement to finish documents before revoking execution.
    if pending["kind"] == "failed" {
        return terminal::close_failed_cycle(input, context.database_path(), root,
            pending["reason"].as_str().ok_or("원래 장애 사유가 없습니다")?).map(Some);
    }
    if !completed(root, &pending)? {
        return Ok(Some(terminal::StopBoundaryOutcome::new(
            CodexHookResponse::Block { reason: closeout_visible_context(root, &pending)? },
            None,
        )));
    }
    match pending["kind"].as_str() {
        Some("failed") => terminal::close_failed_cycle(
            input,
            context.database_path(),
            root,
            pending["reason"].as_str().ok_or("원래 실패가 없습니다")?,
        )
        .map(Some),
        Some("user") => {
            let original = CodexHookInput::parse(
                pending["trigger"].as_str().ok_or("정확한 사용자 종료 입력이 없습니다")?.as_bytes(),
            )?;
            if !original
                .user_prompt()
                .is_some_and(|prompt| is_user_termination_prompt(prompt.prompt()))
                || original.runtime_session_id() != input.runtime_session_id()
                || (original.runtime_turn_id() != input.runtime_turn_id()
                    && pending["continuation_prompt"].as_str().is_none_or(|raw| {
                        CodexHookInput::parse(raw.as_bytes()).ok().is_none_or(|continuation| {
                            continuation.user_prompt().is_none()
                                || continuation.observed_runtime_agent_id().is_some()
                                || continuation.runtime_session_id() != input.runtime_session_id()
                                || continuation.runtime_turn_id() != input.runtime_turn_id()
                        })
                    }))
            {
                return Err("보류된 종료가 정확한 사용자 승인과 다릅니다".into());
            }
            termination::commit_user_termination_after_documents(
                context,
                root,
                &original,
                &snapshot,
                &pending,
            )?;
            terminal::route_stop_boundary_with_outcome(
                input,
                context.database_path(),
                Some(root.cycle_id),
                Some(root),
            )
            .map(Some)
        }
        Some("normal") => Ok(None),
        _ => Err("알 수 없는 프로젝트 문서 마감 종류입니다".into()),
    }
}

pub(crate) fn run(args: &[String]) -> EntryResult<()> {
    let command = args.first().ok_or("project-docs status 또는 finish가 필요합니다")?;
    let options = CliOptions::parse(&args[1..])?;
    options.ensure_only(&["repo-root", "cycle-id", "session-id", "turn-id", "input-json", "reread"])?;
    let roots = resolve_project_roots(options.required_non_blank("repo-root")?)?;
    let bootstrap = roots.bootstrap_root().as_path();
    let manager = ProjectCodexHookManager::new(bootstrap)?;
    let context = manager.resolve_current_installed_context()?;
    let session = options.required_non_blank("session-id")?;
    let turn = options.required_non_blank("turn-id")?;
    if current_codex_thread_id()? != session
        || options.value("cycle-id") != Some(context.cycle_id())
    {
        return Err("프로젝트 문서에는 실제 연결된 root session/cycle이 필요합니다".into());
    }
    let root = RootContext { observations: Default::default(),
        bootstrap_root: path_text(bootstrap, "bootstrap")?,
        project_root: path_text(roots.project_root().as_path(), "project")?,
        cycle_id: context.cycle_id(),
        logical_id: context.root_logical_agent_id(),
    };
    let records = context.snapshot().records();
    if records
        .last()
        .is_some_and(|record| record.source().kind() == CanonicalSourceKind::FinalClose)
    {
        return Err("프로젝트 문서 마감은 FinalClose보다 먼저 수행해야 합니다".into());
    }
    let pending = read_pending(&root, records, session, turn)?
        .ok_or("이 정확한 head/root turn의 프로젝트 문서 마감이 없습니다")?;
    if context.runtime_session_id() != Some(session) && pending["kind"] != "user" {
        return Err("프로젝트 문서 마감은 연결된 root session에 속해야 합니다".into());
    }
    match command.as_str() {
        "status" => {
            let force_body = match options.value("reread") {
                None => false,
                Some("true") => true,
                _ => return Err("전체 ender 본문을 명시적으로 요청할 때는 reread 값이 true여야 합니다".into()),
            };
            let context = closeout_context_with_body(&root, &pending, force_body)?;
            let mut output = std::io::stdout().lock();
            writeln!(output, "{context}")?;
            output.flush()?;
            context_delivery::acknowledge_context(&root, &context)?;
        }
        "finish" => {
            let result = finish(
                &root,
                &pending,
                serde_json::from_str(options.required_non_blank("input-json")?)?,
            )?;
            println!("{}", delivery_result(&root, context.database_path(), &pending, result)?);
        }
        _ => return Err("project-docs status 또는 finish가 필요합니다".into()),
    }
    Ok(())
}

/// Defense in depth at the actual canonical write, after exact replay was handled.
pub(crate) fn require_normal_closeout(
    bootstrap: &Path,
    project: &Path,
    cycle: &str,
    records: &[StoredCanonicalSource],
    session: &str,
    turn: &str,
) -> EntryResult<()> {
    let root = RootContext { observations: Default::default(),
        bootstrap_root: path_text(bootstrap, "bootstrap")?,
        project_root: path_text(project, "project")?,
        cycle_id: cycle,
        logical_id: "orchestra",
    };
    if (latest_pending(&root, records)?.is_none() && !configured(&root)?)
        || !has_work(&root, records)? {
        return Ok(());
    }
    let pending = read_pending(&root, records, session, turn)?
        .ok_or("FinalClose admission 전에 프로젝트 문서 마감을 수행해야 합니다")?;
    if pending["kind"] != "normal" || !completed(&root, &pending)? {
        return Err("프로젝트 문서 마감이 미완료이거나 확인 후 변경됐습니다".into());
    }
    Ok(())
}
