//! Records formal activity and narrowly attributed protected-command denial diagnostics.

use super::*;
use serde_json::{Value, json};
use ody_application::services::raw_evidence_write_service::RawEvidenceWriteService;
use ody_domain::canonical_cycle::NextDecision;
use ody_domain::raw_evidence::{RawEvidenceAppend, RawEvidenceInput};
use ody_evidence_db::development_trace::sqlite_raw_evidence_writer::SqliteRawEvidenceWriter;

mod app_server;
pub(super) use app_server::collect_request;
mod progress_report;
pub(super) mod pending;
mod raw_body;
use app_server::root_collection_admission;

/// Retains an early Start receipt without claiming which dispatch created the child.
pub(super) fn observe_unconfirmed_start(
    bootstrap_root: &Path,
    cycle: &str,
    records: &[StoredCanonicalSource],
    input: &CodexHookInput,
) -> EntryResult<Option<RawEvidenceAppend>> {
    let Some(start) = input.subagent_start() else { return Ok(None) };
    if records.is_empty() {
        return Ok(None);
    }
    let identity = Sha256Digest::of_payload(
        json!([cycle, start.session_id(), start.turn_id()]).to_string().as_bytes(),
    );
    let event = RawEvidenceInput {
        event_id: format!("codex-unconfirmed-start-{identity}"),
        cycle_id: cycle.to_owned(),
        user_turn_id: Some(start.turn_id().to_owned()),
        kind: "SubagentStart".to_owned(),
        role_name: "Unconfirmed".to_owned(),
        summary: "SubagentStart 수신 · 생성 호출 귀속 미확정".to_owned(),
        body: String::from_utf8(input.raw().to_vec())?,
        metadata_json: json!({
            "producer":"codex_hook", "source_kind":"runtime_observation",
            "actor_status":"unconfirmed_start", "session_id":start.session_id(),
            "turn_id":start.turn_id(), "runtime_agent_id":start.agent_id(),
            "runtime_agent_type":start.agent_type(),
            "raw_hash":Sha256Digest::of_payload(input.raw()).to_string(),
        })
        .to_string(),
        received_at: captured_at(),
    };
    RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(
        bootstrap_root.join(".xavi/development_trace.sqlite3"),
    )?)
    .record(&event)
    .map(Some)
}

/// A verified command target is enough for a denial diagnostic, never for execution authority.
pub(super) fn observe_unconfirmed_decision_in_phase(
    args: &[String],
    input: &CodexHookInput,
    response: &CodexHookResponse,
    reads: &mut HookReadPhase,
) -> EntryResult<Option<RawEvidenceAppend>> {
    let CodexHookResponse::DenyPreTool { reason } = response.control_response() else {
        return Ok(None);
    };
    let Some(tool) = input.bash_pre_tool() else { return Ok(None) };
    if args.is_empty() {
        return Ok(None);
    }
    let Ok(command) = parse_single_shell_command(tool.command()) else { return Ok(None) };
    let executable = current_hook_executable()?;
    if bash_command_target(&command, path_text(&executable, "설치된 실행 파일")?)
        != BashCommandTarget::PublicMutation
    {
        return Ok(None);
    }
    let Ok(target) = CliOptions::parse(&command[3..]) else { return Ok(None) };
    let (Some(database), Some(cycle)) = (target.value("db"), target.value("cycle-id")) else {
        return Ok(None);
    };
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["repo-root", "installation-id"])?;
    let bootstrap_root = resolve_hook_management_root(options.required_non_blank("repo-root")?)?;
    let manager = ProjectCodexHookManager::new(bootstrap_root.as_path())?;
    let installation = options.required_non_blank("installation-id")?;
    if manager.cached_command_is_exactly_disabled(installation)? {
        return Ok(None);
    }
    let ProjectHookAssociation::Bound(active_cycle) =
        manager.resolve_installed_association(installation)?
    else {
        return Ok(None);
    };
    let roots = resolve_hook_project_roots(options.required_non_blank("repo-root")?)?;
    let context = reads.context_for_cycle(bootstrap_root.as_path(), installation, &active_cycle)?;
    validate_case4_installation(
        &manager,
        installation,
        &context,
        roots.bootstrap_root().as_path(),
        roots.project_root().as_path(),
    )?;
    if Path::new(database) != context.database_path() || cycle != context.cycle_id() {
        return Ok(None);
    }
    let metadata = json!({
        "producer":"codex_hook", "source_kind":"xavi_policy_observation",
        "actor_status":"unconfirmed_target_only", "session_id":tool.session_id(),
        "turn_id":tool.turn_id(), "tool_use_id":tool.tool_use_id(), "tool_name":"Bash",
        "phase":"PreToolUse", "target_cycle":cycle, "command_kind":command[2],
        "decision":"deny", "reason":reason,
    });
    let identity = Sha256Digest::of_payload(metadata.to_string().as_bytes());
    let event = RawEvidenceInput {
        event_id: format!("codex-unconfirmed-decision-{identity}"),
        cycle_id: cycle.to_owned(),
        user_turn_id: Some(tool.turn_id().to_owned()),
        kind: "XaviPreToolDecision".to_owned(),
        role_name: "Unconfirmed".to_owned(),
        summary: "Ody 실행 전 거부 · 정식 actor 미확정, 대상만 확인".to_owned(),
        body: json!({"decision":"deny", "reason":reason}).to_string(),
        metadata_json: metadata.to_string(),
        received_at: captured_at(),
    };
    record_activity(
        &roots.bootstrap_root().as_path().join(".xavi/development_trace.sqlite3"),
        event,
    )
    .map(Some)
}

pub(super) struct ActivityTrace {
    writer: std::cell::RefCell<Option<SqliteRawEvidenceWriter>>,
    path: PathBuf,
    database: PathBuf,
    cycle: String,
    actor: CanonicalSourceEnvelope,
    role: CanonicalRole,
    scope_only: bool,
    operationally_ended: bool,
    root_logical_id: String,
    admission_prompt: Option<String>,
    pub(super) report_started_at: Option<u128>,
}

/// Display the observed request and its result together. This is a projection of the
/// existing receipt, not a new source of actor, execution, or completion authority.
pub(super) fn tool_notice(
    input: &CodexHookInput,
    response: &CodexHookResponse,
    trace: Option<&ActivityTrace>,
) -> Option<String> {
    tool_notice_with_closeout(input, response, trace, None)
}

pub(super) fn tool_notice_kind(input: &CodexHookInput, response: &CodexHookResponse) -> CodexHookNoticeKind {
    if matches!(response.control_response(), CodexHookResponse::DenyPreTool { .. }
        | CodexHookResponse::DenyPermission { .. } | CodexHookResponse::Block { .. }) {
        return CodexHookNoticeKind::ActionRequired;
    }
    if input.tool_activity().is_some_and(|tool| tool.failure_notice().is_some()
        || tool.response.and_then(|value| value.get("exit_code")).and_then(Value::as_i64)
            .is_some_and(|code| code != 0)) {
        return CodexHookNoticeKind::Error;
    }
    response.notice_kind().unwrap_or(CodexHookNoticeKind::ActionRequired)
}

pub(super) fn tool_notice_with_closeout(
    input: &CodexHookInput,
    response: &CodexHookResponse,
    trace: Option<&ActivityTrace>,
    closeout: Option<&project_documents::CloseoutNotice>,
) -> Option<String> {
    let tool = input.tool_activity()?;
    let prior = match response {
        CodexHookResponse::WithNotice { notice: None, .. } => return None,
        CodexHookResponse::WithNotice { notice: Some(notice), .. } => Some(notice.as_str()),
        _ => None,
    };
    let denied = match response.control_response() {
        CodexHookResponse::DenyPreTool { reason } => Some(reason.as_str()),
        _ => None,
    };
    if let Some(summary) = response.denial_summary() {
        // The brief reason is already rendered by the host. Exact diagnostics stay
        // in the control response, raw decision receipt and model-only context.
        let mut notice = "명령을 실행하지 않았습니다.".to_owned();
        if let Some(prior) = prior.filter(|prior| *prior != summary && Some(*prior) != denied) {
            notice.push_str(&format!("\n추가 확인: {prior}"));
        }
        return Some(notice);
    }
    let exit_code = tool.response.and_then(|value| value.get("exit_code")).and_then(Value::as_i64);
    let kind = tool_notice_kind(input, response);
    if matches!(kind, CodexHookNoticeKind::Status | CodexHookNoticeKind::AgentCreated)
        && matches!(response.control_response(), CodexHookResponse::Continue
            | CodexHookResponse::AddPostToolContext { .. }
            | CodexHookResponse::AddUserPromptContext { .. })
    {
        // Only the producer declares a normal status. Exact instructions and identities
        // remain in the injection/trace; no prose parsing or control change is involved.
        return prior.map(str::to_owned);
    }
    if prior.is_none() && denied.is_none() && tool.delegated_wait_outcome()
        == Some(ody_project_system::codex_hook::activity::DelegatedWaitOutcome::TimedOut) {
        // Expiry contains no new result to inspect. Keep genuine warnings/denials;
        // the original host response and raw receipt remain available.
        return None;
    }
    let waiting = tool.tool_name.ends_with("wait_agent");
    if prior.is_none() && denied.is_none()
        && (trace.is_none() || tool.response.is_none() && !waiting)
    {
        return None;
    }
    let closing = closeout.filter(|notice| notice.owns(input));
    let actor = match trace.filter(|trace| !trace.scope_only) {
        Some(trace) => {
            let role = match trace.role {
                CanonicalRole::Orchestra => "오케스트라",
                CanonicalRole::Planning => "계획 담당",
                CanonicalRole::Codegen => "개발 담당",
                CanonicalRole::Review => "검토 담당",
                CanonicalRole::Test => "검사 담당",
                _ => "정식 담당",
            };
            let logical = if trace.role == CanonicalRole::Orchestra {
                trace.root_logical_id.as_str()
            } else {
                trace.actor.runtime().logical_agent_id().value().unwrap_or("식별자 미제공")
            };
            format!("{role} ({logical})")
        }
        None if closing.is_some() => format!("오케스트라 (프로젝트 문서 마감 담당 · 세션 {})", input.runtime_session_id()),
        None => format!("세션 {} · 담당 {} (정식 실행 역할 미확인)",
            input.runtime_session_id(), input.observed_runtime_agent_id().unwrap_or("식별자 미제공")),
    };
    let command = tool.input.get("command").or_else(|| tool.input.get("cmd")).and_then(Value::as_str);
    let argv = command.and_then(|text| parse_single_shell_command(text).ok());
    let ody = argv.as_ref().filter(|argv| argv.first().is_some_and(|program| {
        Path::new(program).file_name().and_then(|name| name.to_str()).is_some_and(|name|
            name == "ody" || name.starts_with("ody-bootstrap") || name.starts_with("xavi-bootstrap"))
    }));
    let patch = tool.tool_name == "apply_patch";
    let read = matches!(tool.tool_name, "Read" | "read_file" | "Grep" | "Glob")
        || argv.as_ref().and_then(|argv| argv.first()).is_some_and(|program|
            matches!(Path::new(program).file_name().and_then(|name| name.to_str()),
                Some("cat" | "head" | "tail" | "sed" | "wc" | "shasum" | "stat" | "rg" | "grep" | "ls")));
    let purpose = if patch && closing.is_some_and(|notice|
        ody_project_system::codex_hook::product_effect::is_case_document_addition(input, &notice.bootstrap)) {
        "요청된 Ody 장애 Case 기록"
    } else if patch && closing.is_some_and(|notice|
        ody_project_system::codex_hook::product_effect::is_project_document_patch(input, &notice.project)) {
        "프로젝트 종료 문서 갱신"
    } else if patch {
        "파일 변경 요청과 결과 확인"
    } else if closing.is_some() && read {
        "종료 문서 검토"
    } else if let Some(argv) = ody {
        match argv.get(1).map(String::as_str).zip(argv.get(2).map(String::as_str)) {
            Some(("project-docs", "status")) => "종료 문서의 현재 본문·마감 상태 확인",
            Some(("project-docs", "finish")) => "종료 문서 검토·갱신 완료 확인",
            Some(("code-evidence", "context")) => "코드 변경 근거를 저장할 준비 확인",
            Some(("code-evidence", "capture")) => "수정 전 코드 원본 저장",
            Some(("code-evidence", "seal")) => "수정 후 코드와 변경 내용 저장",
            Some(("code-evidence", "read")) => "수정 전후 코드 조회",
            Some(("memory", "save")) => "단기기억 저장",
            Some(("memory", "list" | "read")) => "저장된 작업 기억 조회",
            Some(("memory", "restore")) => "단기기억 복원·전달된 기억 정리",
            Some(("cycle", "status")) => "현재 단계와 허용 작업 조회",
            Some(("cycle", "context" | "prompt")) => "정식 지시·반환 근거 조회",
            Some(("cycle", "verify")) => "저장된 작업 기록의 무결성 확인",
            Some(("trace", "list" | "show")) => "관측된 행동·판정 기록 조회",
            Some(("hook", "status")) => "설치·모드·싸이클 연결 상태 조회",
            Some(("protected-cycle", "judge")) => "검토 판단 기록 요청",
            _ => "Ody 작업 요청과 결과 확인",
        }
    } else if waiting {
        "담당 결과 알림 대기"
    } else if closing.is_some() {
        "종료 문서 마감 중 도구 요청과 결과 확인"
    } else if matches!(tool.tool_name, "Read" | "read_file" | "view_image") {
        "파일 내용 확인"
    } else if matches!(tool.tool_name, "Grep" | "Glob") {
        "파일·내용 검색"
    } else if argv.as_ref().and_then(|argv| argv.first()).is_some_and(|program|
        matches!(Path::new(program).file_name().and_then(|name| name.to_str()),
            Some("cat" | "head" | "tail" | "sed" | "wc" | "shasum" | "stat")))
    {
        "파일 내용·크기·해시 확인"
    } else {
        "도구 요청과 결과 확인"
    };
    let result = if denied.is_some() {
        "실행 전에 차단됐습니다. 아래 이유를 확인해 요청을 바로잡아야 합니다."
    } else if kind == CodexHookNoticeKind::Error {
        "오류가 반환됐습니다. 오류 내용을 확인한 뒤 다음 작업을 판단해야 합니다."
    } else if prior.is_some() {
        "확인할 안내가 있습니다. 아래 결과 안내를 확인해야 합니다."
    } else if waiting {
        if tool.response.is_some() {
            "대기 응답이 도착했습니다. 새 담당 결과가 있는지 확인할 차례입니다."
        } else {
            "담당의 결과나 새 입력을 기다리고 있습니다."
        }
    } else if exit_code == Some(0) {
        "명령이 정상 종료됐습니다. 결과 내용을 확인할 차례입니다."
    } else if tool.tool_name == "Bash" && tool.response
        .and_then(|value| value.get("session_id")).and_then(Value::as_i64).is_some()
    {
        "실행 중인 명령에서 중간 응답이 왔습니다. 최종 결과를 기다립니다."
    } else {
        "응답이 도착했습니다. 성공 여부와 결과 내용을 확인할 차례입니다."
    };
    let mut notice = format!("{purpose}: {result}\n담당: {actor}\n도구: {} · 호출: {}", tool.tool_name, tool.call_id);
    if closing.is_some() && exit_code.is_some_and(|code| code != 0)
        && ody.is_some_and(|argv| argv.get(1).is_some_and(|word| word == "project-docs"))
        && let Some(error) = tool.response.and_then(|value|
            ["stderr", "output"].iter().filter_map(|key| value[*key].as_str())
                .find_map(|text| text.lines().find(|line| !line.trim().is_empty())))
    {
        if error.contains("--admission-token") {
            notice.push_str("\n마감 실패 이유: 보호 인수가 포함된 오류입니다. 정확한 원문은 이 호출의 trace에서 확인합니다.");
        } else {
            let short = error.chars().take(400).flat_map(char::escape_debug).collect::<String>();
            notice.push_str(&format!("\n마감 실패 이유: {short}"));
        }
    }
    // A denial receives its exact target at the final encoding boundary.
    if denied.is_none() {
        if patch {
            let targets = ody_project_system::codex_hook::product_effect::patch_target_paths(tool.input);
            if let Some(targets) = targets {
                notice.push_str("\npatch 대상: ");
                notice.push_str(&targets.iter().map(|path| {
                    // Filenames are data; keep terminal control characters out of notices.
                    path.chars().flat_map(char::escape_debug).collect::<String>()
                }).collect::<Vec<_>>().join(", "));
            } else {
                notice.push_str("\npatch 대상 확인 불가 (원문은 이 호출의 trace)");
            }
        } else if let Some(argv) = ody {
            // Protected commands may carry one-use admission tokens and full source text.
            // Show their actual operation; retain arguments only in the original trace.
            let operation = argv.iter().skip(1).take(2).filter(|word| !word.starts_with('-')).cloned().collect::<Vec<_>>().join(" ");
            notice.push_str(&format!("\n명령(요약): ody {operation} (인수 원문은 이 호출의 trace)"));
        } else if command.is_some_and(|command| command.contains("--admission-token")) {
            notice.push_str("\n명령(요약): 보호 실행 명령 (일회 실행 토큰 생략; 원문은 이 호출의 trace)");
        } else if let Some(command) = command {
            let summary = command.lines().next().unwrap_or_default();
            let short = summary.chars().take(160).collect::<String>();
            let omitted = short.len() != command.len();
            notice.push_str(&format!("\n명령(요약): {short}{}", if omitted { " … (원문은 이 호출의 trace)" } else { "" }));
        } else {
            for key in ["file_path", "path", "pattern", "target", "task_name"] {
                if let Some(value) = tool.input.get(key).and_then(Value::as_str) {
                    notice.push_str(&format!("\n대상({key}): {value}"));
                }
            }
        }
    }
    if tool.tool_name == "Bash" {
        notice.push_str(&format!("\n작업 폴더 관측: {}", input.shell_working_directory_notice()));
    } else if let Some(cwd) = input.working_directory() {
        notice.push_str(&format!("\n수신 작업 폴더: {}", cwd.display()));
    }
    if let Some(reason) = denied {
        notice.push_str(&format!("\n판정: 실행 전 거부 · {reason}"));
        if let Some(prior) = prior.filter(|prior| *prior != reason) {
            notice.push_str(&format!("\n추가 확인: {prior}"));
        }
    } else if let Some(prior) = prior {
        notice.push_str(&format!("\n결과: {prior}"));
    } else if waiting {
        notice.push_str(if tool.response.is_some() {
            "\n결과: 대기 호출의 응답을 받았습니다. 담당 반환과 전체 작업 완료는 별도 판정입니다."
        } else {
            "\n상태: 담당 결과 알림을 기다리는 호출입니다."
        });
    } else if let Some(code) = tool.response.and_then(|value| value.get("exit_code")).and_then(Value::as_i64) {
        notice.push_str(&format!("\n결과: 명령 종료 코드 {code}. 작업 전체의 검토·완료 판정과 구분합니다."));
    } else {
        notice.push_str("\n결과: 도구 응답을 받았습니다. 검토·완료를 판정한 것은 아닙니다.");
    }
    Some(notice)
}

/// Keep a formal conversation boundary when its new turn has no canonical actor yet.
/// Accepted user boundaries already have an exact canonical-source trace.
pub(super) fn observe_unlinked_conversation_receipt_in_phase(
    args: &[String],
    input: &CodexHookInput,
    reads: &mut HookReadPhase,
) -> EntryResult<Option<RawEvidenceAppend>> {
    let user_prompt = input.user_prompt().is_some();
    if args.is_empty()
        || (!user_prompt && input.stop().is_none() && input.session_start().is_none())
    {
        return Ok(None);
    }
    let options = CliOptions::parse(args)?;
    options.ensure_only(&["repo-root", "installation-id"])?;
    let verified_bootstrap = resolve_hook_management_root(options.required_non_blank("repo-root")?)?;
    let bootstrap_root = verified_bootstrap.as_path();
    let manager = ProjectCodexHookManager::new(bootstrap_root)?;
    let installation = options.required_non_blank("installation-id")?;
    if manager.cached_command_is_exactly_disabled(installation)? {
        return Ok(None);
    }
    let ProjectHookAssociation::Bound(active_cycle) =
        manager.resolve_installed_association(installation)?
    else {
        return Ok(None);
    };
    let roots = resolve_hook_project_roots(options.required_non_blank("repo-root")?)?;
    let context = reads.context_for_cycle(bootstrap_root, installation, &active_cycle)?;
    validate_resolved_context_roots(&context, bootstrap_root, roots.project_root().as_path())?;
    let snapshot = context.snapshot();
    if user_prompt
        && snapshot.records().iter().any(|record| {
            record.source().kind() == CanonicalSourceKind::UserBoundary
                && record.source().payload() == input.raw()
        })
    {
        return Ok(None);
    }
    record_unlinked_conversation(
        &bootstrap_root.join(".xavi/development_trace.sqlite3"),
        unlinked_conversation_event(context.cycle_id(), input)?,
    )
    .map(Some)
}

fn unlinked_conversation_event(cycle: &str, input: &CodexHookInput) -> EntryResult<RawEvidenceInput> {
    let hash = Sha256Digest::of_payload(input.raw());
    let event_id = if input.user_prompt().is_some() {
        format!(
            "codex-formal-prompt-{}",
            Sha256Digest::of_payload(
                json!([
                    cycle,
                    input.runtime_session_id(),
                    input.runtime_turn_id(),
                    hash.to_string()
                ])
                .to_string()
                .as_bytes()
            )
        )
    } else {
        ody_project_system::codex_hook::activity::new_hook_receipt_id()?
    };
    Ok(RawEvidenceInput {
        event_id,
        cycle_id: cycle.to_owned(),
        user_turn_id: input.runtime_turn_id().map(str::to_owned),
        kind: input.event_name().to_owned(),
        role_name: "Unconfirmed".to_owned(),
        summary: format!("{} 미연결 훅 입력 수신", input.event_name()),
        body: String::from_utf8(input.raw().to_vec())?,
        metadata_json: json!({
            "producer":"codex_hook", "source_kind":"runtime_observation",
            "identity_scope":"xavi_hook_receipt", "session_id":input.runtime_session_id(),
            "turn_id":input.runtime_turn_id(), "raw_hash":hash.to_string(),
            "canonical_source_id":null,
            "actor_status":"scope_only", "authority_source_id":null,
            "cwd":input.working_directory(),
            "runtime_agent_id":input.observed_runtime_agent_id(),
        })
        .to_string(),
        received_at: captured_at(),
    })
}

/// Copy the original End after independent file acceptance, without a canonical
/// read or a new authority claim. The original request retains its receive time.
pub(super) fn record_accepted_end_input(
    bootstrap:&Path,request:&ody_project_system::project_codex_hooks::UserCycleStopRequestV1,
)->EntryResult<()> {
    let cycle=request.active_cycle_id.as_ref().or(request.pending_cycle_id.as_ref())
        .ok_or("접수된 End에 원래 작업싸이클이 없습니다")?;
    let input=CodexHookInput::parse(request.input.clone())?;
    let mut event=unlinked_conversation_event(cycle,&input)?;
    event.received_at=request.received_at.clone();
    record_unlinked_conversation(&bootstrap.join(".xavi/development_trace.sqlite3"),event)?;
    Ok(())
}

fn record_unlinked_conversation(path: &Path, mut event: RawEvidenceInput) -> EntryResult<RawEvidenceAppend> {
    let writer = SqliteRawEvidenceWriter::open(path)?;
    // Preserve old receipts on exact replay. A corrected label must not rewrite history
    // or turn the same actual input into a second event.
    if event.kind == "UserPromptSubmit" {
        if let Some(old) = writer.observed_event(&event.cycle_id, &event.event_id)? {
            let mut legacy: Value = serde_json::from_str(&event.metadata_json)?;
            for key in ["actor_status", "authority_source_id", "cwd", "runtime_agent_id"] {
                legacy.as_object_mut().ok_or("수신 기록 메타데이터가 객체가 아닙니다")?.remove(key);
            }
            let old_metadata: Value = serde_json::from_str(&old.metadata_json_raw)?;
            let old_role = if event.kind == "UserPromptSubmit" { "User" } else { "Orchestra" };
            if old.body == event.body && old.kind_raw == event.kind
                && old.user_turn_id == event.user_turn_id
                && old.role_name.as_deref() == Some(old_role)
                // These are known stored formats, not this edition's display text.
                && matches!(old.summary.as_str(),
                    "UserPromptSubmit 정식 대화 수신" | "UserPromptSubmit formal message received")
                && old_metadata == legacy
            {
                event.role_name = old_role.to_owned();
                event.summary = old.summary;
                event.metadata_json = old.metadata_json_raw;
            }
        }
    }
    RawEvidenceWriteService::new(writer).record(&event)
}

fn record_activity(path: &Path, event: RawEvidenceInput) -> EntryResult<RawEvidenceAppend> {
    record_activity_reusing(path, &mut None, event)
}

fn record_activity_reusing(
    path: &Path,
    writer: &mut Option<SqliteRawEvidenceWriter>,
    mut event: RawEvidenceInput,
) -> EntryResult<RawEvidenceAppend> {
    let result = (|| {
        let writer = match writer {
            Some(existing) => existing,
            None => writer.insert(SqliteRawEvidenceWriter::open(path)?),
        };
        record_with_writer(writer, &mut event)
    })();
    pending::on_storage_error(path, result, || {
        filter_activity(&mut event)?;
        Ok(pending::Pending::Activity(event))
    })
}

fn filter_activity(stored: &mut RawEvidenceInput) -> EntryResult<()> {
    let mut metadata: Value = serde_json::from_str(&stored.metadata_json)?;
    let bytes = raw_body::decode(&stored.body, &metadata)?;
    let filtered = ody_project_system::codex_return_source::filtered_evidence_payload(&bytes)?;
    if filtered != bytes {
        stored.body = raw_body::encode_as(&filtered, metadata["body_encoding"].as_str())?;
        metadata["stored_payload_hash"] = json!(Sha256Digest::of_payload(&filtered).to_string());
        stored.metadata_json = metadata.to_string();
    }
    Ok(())
}

fn record_with_writer(
    writer: &SqliteRawEvidenceWriter,
    event: &mut RawEvidenceInput,
) -> EntryResult<RawEvidenceAppend> {
    let old = writer.observed_event(&event.cycle_id, &event.event_id)?;
    let writer = RawEvidenceWriteService::new(writer);
    if let Some(old) = &old {
        raw_body::preserve_replay_encoding(event, old)?;
    }
    // Legacy replay must retain the exact body and metadata. The writer still validates
    // every identity/content field; recognizing an old body does not bypass integrity.
    if old.as_ref().is_some_and(|old| {
        old.body == event.body && old.metadata_json_raw == event.metadata_json
    }) {
        return writer.record(&event);
    }
    let stored = event;
    filter_activity(stored)?;
    if let Some(old) = &old {
        raw_body::preserve_replay_encoding(stored, old)?;
    }
    // Tool/item identities include their consumed payload. Later canonical attachment
    // must not rewrite the observation's then-known actor or duplicate its stored version.
    if ((stored.event_id.starts_with("codex-tool-")
        && matches!(
            stored.kind.as_str(),
            "PreToolUse" | "PostToolUse" | "XaviPreToolDecision"
        ))
        || (stored.event_id.starts_with("codex-item-")
            && matches!(stored.kind.as_str(), "CodexAgentMessage" | "CodexWebSearch")))
        && let Some(old) = old
        && old.body == stored.body
        && old.kind_raw == stored.kind
        && old.user_turn_id == stored.user_turn_id
        && old.summary == stored.summary
    {
        stored.role_name = old.role_name.unwrap_or_default();
        stored.metadata_json = old.metadata_json_raw;
    }
    writer.record(&stored)
}

impl ActivityTrace {

    pub(super) fn resolve_in_phase(
        args: &[String],
        input: &CodexHookInput,
        reads: &mut HookReadPhase,
    ) -> EntryResult<Option<Self>> {
        if args.is_empty() || input.session_start().is_some() {
            return Ok(None);
        }
        if input.runtime_turn_id().is_none() {
            return Ok(None);
        }
        let options = CliOptions::parse(args)?;
        options.ensure_only(&["repo-root", "installation-id"])?;
        let bootstrap_root = resolve_hook_management_root(options.required_non_blank("repo-root")?)?;
        let manager = ProjectCodexHookManager::new(bootstrap_root.as_path())?;
        let installation = options.required_non_blank("installation-id")?;
        if manager.cached_command_is_exactly_disabled(installation)? {
            return Ok(None);
        }
        if let Some((cycle, request)) = delegation_control::end_interrupt_origin(&manager, installation, input)? {
            return Self::end_interrupt_trace(&manager, installation, bootstrap_root.as_path(),
                input, reads, &cycle, &request);
        }
        if input.is_post_tool_use() || input.subagent_stop().is_some() || input.stop().is_some() {
            let mut archived = None;
            for exit in manager.operational_exits(installation)? {
                let database = bootstrap_root.as_path().join(".xavi/cycles").join(exit.cycle_id()).join("canonical.sqlite3");
                let Ok(snapshot) = reads.snapshot(&database, exit.cycle_id()) else { continue; };
                let Some((actor, role)) = formal_activity_source(snapshot.records(), input)? else { continue; };
                if archived.is_some() { return Err("늦게 도착한 활동이 둘 이상의 연결 해제된 작업싸이클과 일치합니다".into()); }
                let authority = ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
                archived = Some(Self {
                    writer: Default::default(),
                    path: bootstrap_root.as_path().join(".xavi/development_trace.sqlite3"),
                    database, cycle: exit.cycle_id().to_owned(), actor: actor.clone(), role,
                    scope_only: true, operationally_ended: true,
                    root_logical_id: authority.root_logical_agent_id().to_owned(),
                    admission_prompt: None, report_started_at: None,
                });
            }
            if archived.is_some() { return Ok(archived); }
        }
        let ProjectHookAssociation::Bound(active_cycle) =
            manager.resolve_installed_association(installation)?
        else {
            return Ok(None);
        };
        let roots = resolve_hook_project_roots(options.required_non_blank("repo-root")?)?;
        let context = reads.context_for_cycle(bootstrap_root.as_path(), installation, &active_cycle)?;
        validate_resolved_context_roots(
            &context,
            roots.bootstrap_root().as_path(),
            roots.project_root().as_path(),
        )?;
        let snapshot = context.snapshot();
        let exact = formal_activity_source(snapshot.records(), input)?;
        // The Bound workspace remains observable before a session acquires root authority.
        // This anchor is for trace only, never tool authorization.
        let scoped = if exact.is_none() && input.user_prompt().is_none() {
            snapshot
                .records()
                .iter()
                .enumerate()
                .rev()
                .find_map(|(position, record)| {
                    let source = record.source();
                    let same_session = source.runtime().runtime_session_ref().value()
                        == Some(input.runtime_session_id());
                    let joined_root = same_session
                        && stored_source_is_root_control_turn(snapshot.records(), position);
                    let agent = source.runtime().runtime_agent_id().value();
                    let joined_child = agent.is_some_and(|agent| {
                        agent == input.runtime_session_id()
                            || same_session && input.observed_runtime_agent_id() == Some(agent)
                    });
                    (joined_root || joined_child).then_some((
                        source,
                        if joined_root { CanonicalRole::Orchestra } else { source.role() },
                    ))
                })
                .or_else(|| {
                    snapshot.records().iter().enumerate().rev().find_map(|(position, record)| {
                        stored_source_is_root_control_turn(snapshot.records(), position)
                            .then_some((record.source(), CanonicalRole::Orchestra))
                    })
                })
        } else {
            None
        };
        let Some((actor, role)) = exact.or(scoped) else {
            return Ok(None);
        };
        Ok(Some(Self {
            writer: Default::default(),
            path: roots.bootstrap_root().as_path().join(".xavi/development_trace.sqlite3"),
            database: context.database_path().to_owned(),
            cycle: context.cycle_id().to_owned(),
            actor: actor.clone(),
            role,
            scope_only: exact.is_none(),
            operationally_ended: false,
            root_logical_id: context.root_logical_agent_id().to_owned(),
            admission_prompt: root_collection_admission(snapshot.records(), input)?,
            report_started_at: snapshot.records().first().and_then(|row| {
                row.source().captured_at().strip_prefix("unix-nanos:")?.parse().ok()
            }),
        }))
    }

    fn record(&self, event: RawEvidenceInput) -> EntryResult<RawEvidenceAppend> {
        record_activity_reusing(&self.path, &mut self.writer.borrow_mut(), event)
    }

    fn end_interrupt_trace(
        manager: &ProjectCodexHookManager,
        installation: &str,
        bootstrap: &Path,
        input: &CodexHookInput,
        reads: &mut HookReadPhase,
        cycle: &str,
        request: &ody_project_system::project_codex_hooks::UserCycleStopRequestV1,
    ) -> EntryResult<Option<Self>> {
        let database = bootstrap.join(".xavi/cycles").join(cycle).join("canonical.sqlite3");
        let snapshot = reads.snapshot(&database, cycle)?;
        let path = bootstrap.join(".xavi/development_trace.sqlite3");
        if input.is_pre_tool_use() {
            if manager.resolve_installed_association(installation)? != ProjectHookAssociation::Unbound
                || !delegation_control::end_interrupt_authorized(&snapshot, input, request)?
            { return Ok(None); }
        } else if input.is_post_tool_use() {
            // A late response consumes the exact earlier authorization, not today's
            // worker state or the association of a newer cycle.
            use ody_application::services::raw_evidence_read_service::RawEvidenceReadService;
            use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;
            if !path.try_exists()? { return Ok(None); }
            let reader = RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(&path)?);
            let tool = input.tool_activity().ok_or("중단 요청의 Post에 도구가 없습니다")?;
            let mut matched = false;
            for row in reader.list_cycle_kind(cycle, "PreToolUse")? {
                let pre = CodexHookInput::read_stored(row.body.as_bytes())?;
                let Some(prior) = pre.tool_activity() else { continue };
                if pre.observed_runtime_agent_id().is_some()
                    || pre.runtime_session_id() != input.runtime_session_id()
                    || pre.runtime_turn_id() != input.runtime_turn_id()
                    || prior.call_id != tool.call_id || prior.tool_name != tool.tool_name
                    || prior.input != tool.input
                { continue; }
                let Some(decision) = reader.show_cycle_event(cycle, &format!("{}-decision", row.event_id))? else { continue };
                let body: Value = serde_json::from_str(&decision.body)?;
                let meta: Value = serde_json::from_str(&decision.metadata_json_raw)?;
                if body["decision"] == "allow_end_interrupt" && meta["operationally_ended"] == true {
                    if matched { return Err("중단 요청의 Post가 여러 원래 호출에 일치합니다".into()); }
                    matched = true;
                }
            }
            if !matched { return Ok(None); }
        } else { return Ok(None); }
        let authority = ControlBoundaryService::recovery_authority_from_snapshot(snapshot.records())?;
        let actor = snapshot.records().iter().enumerate().rev().find_map(|(index, row)|
            (row.source().runtime().runtime_session_ref().value() == Some(request.session_id.as_str())
                && stored_source_is_root_control_turn(snapshot.records(), index)).then_some(row.source()))
            .ok_or("원래 End의 루트 원본 근거를 사용할 수 없습니다")?.clone();
        Ok(Some(Self { writer:Default::default(), path, database, cycle: cycle.to_owned(), actor,
            role: CanonicalRole::Orchestra, scope_only: true, operationally_ended: true,
            root_logical_id: authority.root_logical_agent_id().to_owned(),
            admission_prompt: None, report_started_at: None }))
    }

    pub(super) fn accepted_user_prompt_replay(&self, input: &CodexHookInput) -> bool {
        input.user_prompt().is_some()
            && self.actor.kind() == CanonicalSourceKind::UserBoundary
            && self.actor.payload() == input.raw()
    }

    fn closeout_observation(&self, input: &CodexHookInput, reads: &mut HookReadPhase) -> EntryResult<Option<String>> {
        if self.operationally_ended || !self.scope_only || self.role != CanonicalRole::Orchestra
            || input.observed_runtime_agent_id().is_some() {
            return Ok(None);
        }
        let bootstrap = self.path.parent().and_then(Path::parent)
            .ok_or("활동 추적에 BootstrapRoot가 없습니다")?;
        let project = bootstrap.join("project");
        let snapshot = reads.snapshot(&self.database, &self.cycle)?;
        project_documents::closeout_observation(&RootContext { observations: Default::default(),
            bootstrap_root: path_text(bootstrap, "BootstrapRoot")?,
            project_root: path_text(&project, "ProjectRoot")?,
            cycle_id: &self.cycle, logical_id: &self.root_logical_id,
        }, snapshot.records(), snapshot.state(), input)
    }

    fn tool_event(&self, input: &CodexHookInput, reads: &mut HookReadPhase) -> EntryResult<Option<RawEvidenceInput>> {
        let Some(tool) = input.tool_activity() else { return Ok(None) };
        let closeout = self.closeout_observation(input, reads)?;
        let reportable = !self.scope_only || closeout.is_some();
        let key = json!([
            "codex-hook",
            self.cycle,
            input.runtime_session_id(),
            input.runtime_turn_id(),
            tool.call_id,
            tool.phase,
            Sha256Digest::of_payload(input.raw()).to_string()
        ]);
        let identity = Sha256Digest::of_payload(key.to_string().as_bytes());
        let authority = if self.role == CanonicalRole::Orchestra {
            self.actor.record_id()
        } else {
            self.actor
                .related_source_record_ids()
                .first()
                .map_or(self.actor.record_id(), String::as_str)
        };
        let mut metadata = json!({
            "producer": "codex_hook", "source_kind": "runtime_observation",
            "session_id": input.runtime_session_id(), "turn_id": input.runtime_turn_id(),
            "logical_agent_id": if self.role == CanonicalRole::Orchestra { Some(self.root_logical_id.as_str()) }
                else { self.actor.runtime().logical_agent_id().value() },
            "runtime_agent_id": self.actor.runtime().runtime_agent_id().value(),
            "authority_source_id": authority, "tool_use_id": tool.call_id,
            "phase": tool.phase, "tool_name": tool.tool_name, "delivery": tool.kind.as_str(),
            "target": tool.input.get("task_name").or_else(|| tool.input.get("target")),
            "input_hash": Sha256Digest::of_payload(tool.input.to_string().as_bytes()).to_string(),
            "response_hash": tool.response.map(|value| Sha256Digest::of_payload(value.to_string().as_bytes()).to_string()),
            "wait_call": super::delegation_control::wait_call(input),
            "project_closeout_id": closeout,
            "progress_evidence": if reportable { input.progress_evidence_identity().map(|hash| hash.to_string()) } else { None },
            "progress_scope": if reportable { input.progress_evidence_scope().map(|hash| hash.to_string()) } else { None },
            "progress_delivery": if reportable { input.progress_evidence_delivery().map(|hash| hash.to_string()) } else { None },
        });
        if self.operationally_ended { metadata["operationally_ended"] = json!(true); }
        if self.scope_only {
            metadata["actor_status"] = json!("scope_only");
            metadata["scope_source_id"] = json!(self.actor.record_id());
            metadata["authority_source_id"] = Value::Null;
            metadata["logical_agent_id"] = Value::Null;
            metadata["runtime_agent_id"] = json!(input.observed_runtime_agent_id());
        }
        Ok(Some(RawEvidenceInput {
            event_id: format!("codex-tool-{identity}"),
            cycle_id: self.cycle.clone(),
            user_turn_id: input.runtime_turn_id().map(str::to_owned),
            kind: tool.phase.to_owned(),
            role_name: self.observed_role_name(),
            summary: format!("{} {}", tool.phase, tool.tool_name),
            body: std::str::from_utf8(input.raw())?.to_owned(),
            metadata_json: metadata.to_string(),
            received_at: captured_at(),
        }))
    }


    pub(super) fn observe_tool_in_phase(
        &self,
        input: &CodexHookInput,
        reads: &mut HookReadPhase,
    ) -> EntryResult<Option<RawEvidenceAppend>> {
        self.tool_event(input, reads)?.map(|event| self.record(event)).transpose()
    }

    pub(super) fn notice_actor(&self) -> &'static str {
        if self.scope_only { "역할 미확인" }
        else if self.role == CanonicalRole::Orchestra { "오케스트라" } else { "담당" }
    }

    fn observed_role_name(&self) -> String {
        if self.scope_only { "Unconfirmed".to_owned() } else { format!("{:?}", self.role) }
    }


    pub(super) fn observe_runtime_receipt_in_phase(&self, input: &CodexHookInput, reads: &mut HookReadPhase) -> EntryResult<()> {
        if !(input.stop().is_some() && self.role == CanonicalRole::Orchestra)
            && !matches!(input.classify(), HookRoute::Compact(_))
            && !input.is_observation_only()
        {
            return Ok(());
        }
        if input.event_name() == "Interrupt" && self.role != CanonicalRole::Orchestra {
            return Ok(());
        }
        let closeout = self.closeout_observation(input, reads)?;
        let reportable = !self.scope_only || closeout.is_some();
        // These received boundaries have no provider delivery ID. Record the request itself,
        // independently of any canonical effect, approval decision, or completed interruption.
        let mut metadata = json!({
            "producer": "codex_hook", "source_kind": "runtime_observation",
            "identity_scope": "xavi_hook_receipt", "provider_event_id": null,
            "session_id": input.runtime_session_id(), "turn_id": input.runtime_turn_id(),
            "logical_agent_id": if self.role == CanonicalRole::Orchestra { Some(self.root_logical_id.as_str()) }
                else { self.actor.runtime().logical_agent_id().value() },
            "runtime_agent_id": self.actor.runtime().runtime_agent_id().value(),
            "authority_source_id": self.actor.record_id(), "event": input.event_name(),
            "raw_hash": Sha256Digest::of_payload(input.raw()).to_string(),
            "project_closeout_id": closeout,
            "progress_evidence": if reportable { input.progress_evidence_identity().map(|hash| hash.to_string()) } else { None },
        });
        if self.operationally_ended { metadata["operationally_ended"] = json!(true); }
        if self.scope_only {
            metadata["actor_status"] = json!("scope_only");
            metadata["scope_source_id"] = json!(self.actor.record_id());
            metadata["authority_source_id"] = Value::Null;
            metadata["logical_agent_id"] = Value::Null;
            metadata["runtime_agent_id"] = json!(input.observed_runtime_agent_id());
        }
        self.record(RawEvidenceInput {
            event_id: ody_project_system::codex_hook::activity::new_hook_receipt_id()?,
            cycle_id: self.cycle.clone(),
            user_turn_id: input.runtime_turn_id().map(str::to_owned),
            kind: input.event_name().to_owned(),
            role_name: self.observed_role_name(),
            summary: format!("{} 호출 수신", input.event_name()),
            body: std::str::from_utf8(input.raw())?.to_owned(),
            metadata_json: metadata.to_string(),
            received_at: captured_at(),
        })?;
        Ok(())
    }

    pub(super) fn observe_decision_in_phase(
        &self,
        input: &CodexHookInput,
        response: &CodexHookResponse,
        reads: &mut HookReadPhase,
    ) -> EntryResult<Option<RawEvidenceAppend>> {
        let (decision, reason, updated_input) = match response.control_response() {
            CodexHookResponse::DenyPreTool { reason } => ("deny", reason.as_str(), None),
            CodexHookResponse::Continue if self.operationally_ended && self.scope_only
                && input.is_pre_tool_use() && input.tool_activity().is_some_and(|tool|
                    tool.kind == ody_project_system::codex_hook::activity::ToolActivityKind::InterruptAgent) =>
                ("allow_end_interrupt", "정확히 일치하는 원래 End 수신 주체가 중단을 요청할 수 있습니다. 완료 여부는 아직 확인되지 않았습니다", None),
            CodexHookResponse::AllowPreToolWithUpdatedInput { updated_input }
                if input.tool_activity().is_some_and(|tool|
                    tool.delegated_wait_outcome() == Some(ody_project_system::codex_hook::activity::DelegatedWaitOutcome::Pending)) =>
                ("allow_updated_input", "현재 정식 root의 미수신 담당 결과 대기: 수신 구간 확대, 실행권·승인·완료 변경 없음", Some(updated_input)),
            _ => return Ok(None),
        };
        let Some(mut event) = self.tool_event(input, reads)? else { return Ok(None) };
        event.event_id.push_str("-decision");
        event.kind = "XaviPreToolDecision".to_owned();
        event.summary = if decision == "allow_end_interrupt" { "Ody 원래 담당 중단 요청 허용" }
            else if updated_input.is_some() { "Ody 위임 대기 입력 변경 제안" } else { "Ody 실행 전 거부" }.to_owned();
        event.body = if let Some(updated_input) = updated_input {
            json!({"decision":decision, "reason":reason, "updated_input":updated_input,
                "requested_input":input.tool_activity().map(|tool| tool.input), "execution_confirmed":false}).to_string()
        } else { json!({"decision":decision, "reason":reason}).to_string() };
        let mut metadata: Value = serde_json::from_str(&event.metadata_json)?;
        metadata["source_kind"] = json!("xavi_policy_observation");
        metadata["decision"] = json!(decision);
        metadata["reason"] = json!(reason);
        if let Some(window) = updated_input.and_then(|value| value["timeout_ms"].as_u64()) {
            metadata["wait_rewrite_scope"] = json!(super::delegation_control::wait_scope(input, window));
        }
        event.metadata_json = metadata.to_string();
        self.record(event).map(Some)
    }

    // Link this hook's canonical effects, including an early Stop completed by its exact Post.
    // Ordinary tools have no canonical effects; protected command submissions use their admission.
    // None means no observation was selected; otherwise every write must replay to return true.
    pub(super) fn observe_boundary_in_phase(&self, input: &CodexHookInput, reads: &mut HookReadPhase) -> EntryResult<Option<bool>> {
        if self.operationally_ended {
            if input.subagent_stop().is_none() { return Ok(None); }
            let hash = Sha256Digest::of_payload(input.raw());
            let receipt = self.record(RawEvidenceInput {
                event_id: format!("{}-late-subagent-stop-{hash}", self.cycle),
                cycle_id: self.cycle.clone(), user_turn_id: input.runtime_turn_id().map(str::to_owned),
                kind: input.event_name().into(), role_name: "Unconfirmed".into(),
                summary: "오류 종료 후 늦게 도착한 담당 반환".into(),
                body: std::str::from_utf8(input.raw())?.into(),
                metadata_json: json!({"producer":"codex_hook", "source_kind":"runtime_observation",
                    "operationally_ended":true, "actor_status":"scope_only", "authority_source_id":null,
                    "scope_source_id":self.actor.record_id(), "raw_hash":hash.to_string()}).to_string(),
                received_at: captured_at(),
            })?;
            return Ok(Some(matches!(receipt, RawEvidenceAppend::Replayed(_))));
        }
        if input.stop().is_some() || input.is_observation_only() {
            return Ok(None);
        }
        let tool = input.tool_activity();
        if tool.is_some_and(|tool| {
            use ody_project_system::codex_hook::activity::ToolActivityKind;
            matches!(tool.kind, ToolActivityKind::Ordinary | ToolActivityKind::InterruptAgent)
        }) {
            return Ok(None);
        }
        let snapshot = reads.snapshot(&self.database, &self.cycle)?;
        let records = snapshot.records();
        let hash = Sha256Digest::of_payload(input.raw());
        let stored_payload = input.storage_bytes()?;
        let mut related_refs = if input.subagent_start().is_some() {
            vec![format!("{}:codex-subagent-start:{hash}", self.cycle)]
        } else if input.subagent_stop().is_some() {
            let mut refs = ["early", "early-binding", "binding", "return"]
                .map(|phase| format!("{}:codex-subagent-stop-{phase}:{hash}", self.cycle))
                .to_vec();
            refs.push(format!("{}:codex-followup-return:{hash}", self.cycle));
            refs
        } else {
            Vec::new()
        };
        if input.delegated_dispatch_result().is_some() {
            let post_ref = format!("{}:codex-delegated-post:{hash}", self.cycle);
            if let Some(post) =
                records.iter().find(|record| record.source().source_ref() == post_ref)
                && let [pre_id] = post.source().related_source_record_ids()
                && let Some(stopped) = records.iter().find(|record| {
                    matches!(record.action(), Some(PersistedCycleAction::DelegatedEarlyStop(_)))
                        && record.source().related_source_record_ids().get(1) == Some(pre_id)
                })
            {
                let stop_hash = Sha256Digest::of_payload(stopped.source().payload());
                related_refs.extend(["early-binding", "return"].map(|phase| {
                    format!("{}:codex-subagent-stop-{phase}:{stop_hash}", self.cycle)
                }));
            }
        }
        let observed = records
            .iter()
            .filter(|record| {
                ((record.source().kind() == CanonicalSourceKind::UserBoundary
                    && input.user_prompt().is_some()
                    || record.source().kind() == CanonicalSourceKind::RuntimeBoundary)
                    && (record.source().payload() == input.raw()
                        || record.source().payload() == stored_payload))
                    || related_refs
                        .iter()
                        .any(|reference| reference == record.source().source_ref())
            })
            .collect::<Vec<_>>();
        // Later correlation may add binding/return effects to the same early Stop. Keep the
        // original boundary identity stable and record those effects separately below.
        let ids = observed
            .first()
            .map(|record| record.source().record_id())
            .into_iter()
            .collect::<Vec<_>>();
        let mut replayed = None;
        let child_boundary = (input.subagent_start().is_some() || input.subagent_stop().is_some())
            && !matches!(self.role, CanonicalRole::User | CanonicalRole::Orchestra);
        if tool.is_none()
            && !matches!(input.classify(), HookRoute::Compact(_))
            && (!ids.is_empty() || child_boundary)
        {
            let metadata = json!({"producer":"codex_hook", "source_kind":"runtime_observation",
                "canonical_source_ids":ids, "event":input.event_name(),
                "session_id":input.runtime_session_id(), "turn_id":input.runtime_turn_id(),
                "raw_hash":hash.to_string()});
            replayed = Some(matches!(
                self.record(RawEvidenceInput {
                    event_id: format!(
                        "codex-boundary-{}",
                        Sha256Digest::of_payload(
                            if ids.is_empty() {
                                json!([
                                    self.cycle,
                                    input.event_name(),
                                    input.runtime_session_id(),
                                    input.runtime_turn_id(),
                                    hash.to_string()
                                ])
                            } else {
                                json!([self.cycle, input.event_name(), ids, hash.to_string()])
                            }
                            .to_string()
                            .as_bytes()
                        )
                    ),
                    cycle_id: self.cycle.clone(),
                    user_turn_id: input.runtime_turn_id().map(str::to_owned),
                    kind: input.event_name().to_owned(),
                    role_name: format!(
                        "{:?}",
                        if input.user_prompt().is_some() { CanonicalRole::User } else { self.role }
                    ),
                    summary: format!("{} 관측됨", input.event_name()),
                    body: std::str::from_utf8(input.raw())?.to_owned(),
                    metadata_json: metadata.to_string(),
                    received_at: captured_at(),
                })?,
                RawEvidenceAppend::Replayed(_)
            ));
        }
        for record in observed {
            let receipt = self.record_source(record.source(), "codex_hook", input)?;
            replayed =
                Some(replayed.unwrap_or(true) && matches!(receipt, RawEvidenceAppend::Replayed(_)));
        }
        Ok(replayed)
    }

    fn record_source(
        &self,
        source: &CanonicalSourceEnvelope,
        producer: &str,
        input: &CodexHookInput,
    ) -> EntryResult<RawEvidenceAppend> {
        // Selection by a protected command and a received hook are distinct observations of
        // the same immutable source; each actual producer/call replays independently.
        let call = input.tool_activity().map(|tool| tool.call_id);
        let identity = json!(["canonical-source", self.cycle, source.record_id(), producer, call]);
        let mut metadata = json!({
            "producer": producer, "source_kind": format!("{:?}", source.kind()),
            "canonical_source_id": source.record_id(), "source_ref": source.source_ref(),
            "related_source_ids": source.related_source_record_ids(), "tool_use_id": call,
            "session_id": source.runtime().runtime_session_ref().value(),
            "turn_id": source.runtime().runtime_turn_ref().value(),
            "logical_agent_id": source.runtime().logical_agent_id().value(),
            "runtime_agent_id": source.runtime().runtime_agent_id().value(),
            "payload_hash": source.payload_hash().to_string(),
            "source_captured_at": source.captured_at(),
            "observed_session_id": input.runtime_session_id(),
            "observed_turn_id": input.runtime_turn_id(),
            "observed_event": input.event_name(),
        });
        let body = match std::str::from_utf8(source.payload()) {
            Ok(body) => {
                metadata["body_encoding"] = json!("utf8");
                body.to_owned()
            }
            Err(_) => {
                metadata["body_encoding"] = json!("base64");
                raw_body::encode_as(source.payload(), Some("base64"))?
            }
        };
        self.record(RawEvidenceInput {
            event_id: format!(
                "canonical-source-{}",
                Sha256Digest::of_payload(identity.to_string().as_bytes())
            ),
            cycle_id: self.cycle.clone(),
            user_turn_id: source.runtime().runtime_turn_ref().value().map(str::to_owned),
            kind: format!("{:?}", source.kind()),
            role_name: format!("{:?}", source.role()),
            summary: format!("{:?} 출처", source.kind()),
            body,
            metadata_json: metadata.to_string(),
            received_at: captured_at(),
        })
    }
}

// No selected command source is neutral when combined with the tool observation's receipt.
pub(super) fn record_command_sources(
    context: &ResolvedProjectHookContext,
    bootstrap_root: &Path,
    input: &CodexHookInput,
    admission: &BashAdmission,
) -> EntryResult<(bool, Option<String>)> {
    let records =
        ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(context.database_path(), context.cycle_id())?.into_records();
    let ids = admission
        .original_argv()
        .windows(2)
        .filter(|pair| pair[0] == "--record-id")
        .map(|pair| pair[1].as_str())
        .collect::<Vec<_>>();
    let [record_id] = ids.as_slice() else {
        return Ok((true, None));
    };
    let Some(root) = records
        .iter()
        .enumerate()
        .rev()
        .find(|(position, _)| stored_source_is_root_control_turn(&records, *position))
        .map(|(_, record)| record.source())
    else {
        return Ok((true, None));
    };
    let trace = ActivityTrace {
        writer: Default::default(),
        path: bootstrap_root.join(".xavi/development_trace.sqlite3"),
        database: context.database_path().to_owned(),
        cycle: context.cycle_id().to_owned(),
        actor: root.clone(),
        role: CanonicalRole::Orchestra,
        scope_only: false,
        operationally_ended: false,
        root_logical_id: context.root_logical_agent_id().to_owned(),
        admission_prompt: None,
        report_started_at: None,
    };
    let mut replayed = true;
    let mut notice = None;
    for record in records.iter().filter(|record| {
        record.source().record_id() == *record_id
            && record.order().get() > admission.snapshot_head_order()
            && record.source().runtime().runtime_session_ref().value()
                == Some(input.runtime_session_id())
            && record.source().runtime().runtime_turn_ref().value() == input.runtime_turn_id()
    }) {
        let receipt = trace.record_source(record.source(), "canonical_submission", input)?;
        replayed &= matches!(receipt, RawEvidenceAppend::Replayed(_));
        notice = command_source_notice(record);
    }
    Ok((replayed, notice))
}

fn command_source_notice(record: &StoredCanonicalSource) -> Option<String> {
    if record.source().kind() == CanonicalSourceKind::InjectionBundle {
        return Some(format!("{} 담당 위임 준비", stage_work_name(record.source().stage())));
    }
    let Some(PersistedCycleAction::Judgment(action)) = record.action() else { return None };
    let text = match (action.kind(), action.next()) {
        (
            JudgmentKind::PlanReadyForApproval,
            NextDecision::Wait { reason: WaitReason::UserApproval, .. },
        ) => "전체 계획 검토 완료 — 사용자 승인 대기",
        (JudgmentKind::AcceptedForCodegen, NextDecision::Enter(CanonicalStage::Implementation)) => {
            "구체 계획 채택 — 구현 준비"
        }
        (JudgmentKind::AcceptedForReview, NextDecision::Enter(CanonicalStage::Review)) => {
            "구현 결과 채택 — 검수 준비"
        }
        (JudgmentKind::AcceptedFixList, NextDecision::Enter(CanonicalStage::Correction)) => {
            "검수 결과 반영 — 수정 준비"
        }
        (JudgmentKind::AcceptedForTest, NextDecision::Enter(CanonicalStage::Verification)) => {
            "수정 결과 채택 — 검사 준비"
        }
        (JudgmentKind::AcceptedIncompleteForReport, NextDecision::Enter(CanonicalStage::ReportClose)) => {
            "검사 실패·미실행 결과 채택 — 보고 준비"
        }
        (JudgmentKind::PartialWorkForReport, NextDecision::Enter(CanonicalStage::ReportClose)) => {
            "부분 수행·미수행 근거 검토 — 보고 전용 작업 준비"
        }
        (JudgmentKind::AcceptedForReport, NextDecision::Enter(CanonicalStage::ReportClose)) => {
            "검사 결과 채택 — 보고 준비"
        }
        (
            JudgmentKind::VerificationCorrectionRequired,
            NextDecision::Enter(CanonicalStage::Correction),
        ) => "검사 결과 보완 필요 — 수정 준비",
        (_, NextDecision::RetryCurrent) => "재시도 판단 반영 — 같은 단계의 새 시도 준비",
        (_, NextDecision::RemainBlocked) => "진행 보류 판단 반영",
        _ => "오케스트라 판단 반영",
    };
    Some(text.to_owned())
}
