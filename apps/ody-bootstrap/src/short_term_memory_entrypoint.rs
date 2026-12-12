//! CLI and existing Codex hook composition for workspace-local working notes.

use std::error::Error;
use std::io::Write;
use std::path::Path;

use serde_json::{Value, json};
use ody_project_system::codex_hook::{CodexHookInput, CodexHookNoticeKind, CodexHookResponse, CompactPhase, HookRoute};
use ody_project_system::project_codex_hooks::{ProjectCodexHookManager, ProjectHookState};
use ody_project_system::short_term_memory::MemoryStore;

use crate::CliOptions;

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;


fn current_scope(root: &Path, session: &str) -> Result<String> {
    let manager = ProjectCodexHookManager::new(root)?;
    let status = manager.status()?;
    if status.pending_cycle_id().is_some() {
        return Err("기억에는 확정된 작업공간 연결이 필요합니다".into());
    }
    if status.state() == ProjectHookState::Disabled && status.installation_id().is_none() {
        return Ok("maintenance".to_owned());
    }
    if status.state() != ProjectHookState::Configured {
        return Err("기억에는 현재 검증된 작업공간 연결이 필요합니다".into());
    }
    if let Some(cycle) = status.active_cycle_id() {
        let context = manager
            .resolve_installed_context(status.installation_id().ok_or("설치 정보가 없습니다")?)?;
        if context.runtime_session_id() != Some(session) {
            return Err("기억은 현재 루트 세션이 소유합니다".into());
        }
        return Ok(cycle.to_owned());
    }
    Ok("maintenance".to_owned())
}

pub(crate) fn run(args: &[String]) -> Result<()> {
    run_with_output(args, &mut std::io::stdout().lock())
}

fn run_with_output(args: &[String], output: &mut impl Write) -> Result<()> {
    let command = args.first().ok_or("단기기억 명령이 없습니다: save, list, read 또는 restore")?;
    let options = CliOptions::parse(&args[1..])?;
    options.ensure_only(&[
        "repo-root",
        "session-id",
        "task",
        "input-json",
        "query",
        "id",
        "sections",
        "scope",
        "batch-id",
        "cursor",
    ])?;
    let root = std::fs::canonicalize(options.required_non_blank("repo-root")?)?;
    if !MemoryStore::enabled(&root)? {
        return Err("Ody 메모리가 꺼져 있습니다. ./ody memory on을 실행해 활성화하세요.".into());
    }
    let session = options.required_non_blank("session-id")?;
    let current_scope = current_scope(&root, session)?;
    let selected_scope = options.value("scope");
    if selected_scope.is_some() && !matches!(command.as_str(), "list" | "read")
        || command == "read" && selected_scope == Some("all")
    {
        return Err("단기기억 범위 선택은 읽기 전용이며, all 범위는 list 전용입니다".into());
    }
    let all_scopes = command == "list" && selected_scope == Some("all");
    let scope = if all_scopes { &current_scope } else { selected_scope.unwrap_or(&current_scope) };
    let store = MemoryStore::new(&root, scope)?;
    if command == "restore" {
        let batch = options.required_non_blank("batch-id")?;
        let page = store.prepare_restore(session, batch, options.required_non_blank("cursor")?)?;
        let mut value = page.output.clone();
        if let Some(cursor) = value["next_cursor"].as_str() {
            value["next_argv"] = restore_argv(&root, session, batch, cursor)?;
        }
        write_output(output, &value)?;
        return store.acknowledge_restore(&page).map_err(|error| {
            format!("단기기억 페이지 출력은 성공했지만 수령 확인/정리는 대기 중입니다: {error}. next_argv를 따르기 전에 이 restore 명령을 그대로 반복하세요. Ody가 정리를 복구하고 현재 커서를 반환합니다").into()
        });
    }
    let value = match command.as_str() {
        "save" => {
            let saved = store.save(
                session,
                options.required_non_blank("task")?,
                serde_json::from_str(options.required_non_blank("input-json")?)?,
            )?;
            // The caller authored the notes; acknowledge durability without echoing them.
            json!({"id": saved["id"], "scope": saved["scope"],
                "session": saved["session"], "task": saved["task"]})
        }
        "list" => {
            store.list(options.value("query").unwrap_or(""), options.value("task"), all_scopes)?
        }
        "read" => store.read(
            options.required_non_blank("id")?,
            &options
                .value("sections")
                .unwrap_or("remaining,next_action")
                .split(',')
                .collect::<Vec<_>>(),
        )?,
        _ => return Err("지원하지 않는 단기기억 명령입니다".into()),
    };
    write_output(output, &value)
}

fn write_output(output: &mut impl Write, value: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    output.write_all(&bytes)?;
    output.flush()?;
    Ok(())
}

fn restore_argv(root: &Path, session: &str, batch: &str, cursor: &str) -> Result<Value> {
    Ok(json!([std::env::current_exe()?.to_string_lossy(), "memory", "restore",
        "--repo-root", root.to_string_lossy(), "--session-id", session,
        "--batch-id", batch, "--cursor", cursor]))
}

/// Matches only the literal CLI selected by the enclosing exact-executable hook check.
pub(crate) fn is_command(arguments: &[String]) -> bool {
    arguments.get(1).is_some_and(|arg| arg == "memory")
        && matches!(arguments.get(2).map(String::as_str), Some("save" | "list" | "read" | "restore"))
}

pub(crate) fn actor_command_matches(arguments: &[String], root: &Path, session: &str) -> bool {
    let Ok(options) = CliOptions::parse(&arguments[3..]) else { return false };
    options.value("session-id") == Some(session)
        && options
            .value("repo-root")
            .and_then(|path| std::fs::canonicalize(path).ok())
            .is_some_and(|path| path == root)
}

pub(crate) fn after_hook(
    args: &[String],
    input: &CodexHookInput,
    response: CodexHookResponse,
) -> CodexHookResponse {
    if input.user_prompt().is_some() && input.observed_runtime_agent_id().is_none() {
        return save_guidance(args, input, response);
    }
    let phase = match input.classify() {
        HookRoute::Compact(phase) => Some(phase),
        _ => None,
    };
    let resume = input.session_start().is_some_and(|start| start.source() == Some("compact"));
    if (phase.is_none() && !resume)
        || input.observed_runtime_agent_id().is_some()
        || !matches!(response.control_response(), CodexHookResponse::Continue)
    {
        return response;
    }
    let result = (|| -> Result<Option<String>> {
        let options = CliOptions::parse(args)?;
        let root = std::fs::canonicalize(options.required_non_blank("repo-root")?)?;
        let session = input.runtime_session_id();
        if resume || input.event_name() == "PostCompact" {
            if let Err(error)=crate::read_reuse::compact(&root,session,input.raw()) {
                eprintln!("Ody 조회 재사용 초기화 생략: {error}");
            }
        }
        if !MemoryStore::enabled(&root)? {
            return Ok(None);
        }
        let store = MemoryStore::new(&root, &current_scope(&root, session)?)?;
        let raw: Value = serde_json::from_slice(input.raw())?;
        let boundary =
            json!({"session": session, "turn": raw["turn_id"], "trigger": raw["trigger"]});
        match phase {
            Some(CompactPhase::Pre) => {
                if !store.pre_compact(session, &boundary)? {
                    return Err("현재 session/scope에 저장된 단기기억이 없습니다. 압축 전 원문 저장은 완료되지 않았습니다".into());
                }
            }
            Some(CompactPhase::Post) => {
                store.post_compact(session, &boundary)?;
            }
            None if resume => {
                if let Some(memory) = store.compact_resume(session)? {
                    return Ok(Some(json!({
                        "name": "ody의 단기기억 저장소", "memory": memory,
                        "restore_argv": restore_argv(&root, session,
                            memory["batch_id"].as_str().ok_or("단기기억 배치가 없습니다")?,
                            memory["cursor"].as_str().ok_or("단기기억 커서가 없습니다")?)?,
                        "instruction": "작업을 계속하기 전에 restore_argv를 실행하고 완료될 때까지 next_argv를 따르세요. \
                            명령마다 출력 토큰을 최소 6000개 허용하고 각 항목의 청크를 JSON 텍스트로 이어 붙이세요. \
                            Ody는 전달된 각 항목의 마지막 페이지를 쓰고 플러시한 뒤 해당 항목을 삭제합니다. \
                            이 알림만으로는 아무것도 삭제되지 않습니다. 복원된 메모를 재사용하되 현재 파일과 \
                            정식 권한 근거를 실행 전에 다시 확인하고 필수 시작 지침을 보존하세요. \
                            이후 작업 중에는 결정, 정정 또는 검증 결과가 확정될 때 새롭게 중요해진 텍스트를 골라 원문 그대로 저장하세요. \
                            PreCompact까지 기다리거나 모든 도구 호출을 저장하지 마세요."
                    }).to_string()));
                }
            }
            None => {}
        }
        Ok(None)
    })();
    match result {
        Ok(Some(context)) => attach_context(response, context),
        Ok(None) => response,
        Err(error) => append_notice(
            response,
            &format!("Ody 단기기억 처리 실패: {error}. 저장/복원이 완료됐다고 가정하지 마세요."),
        ),
    }
}

// No store/index/body reads here. Existing root user boundaries supply the actual command
// identity; selecting important text remains the same root's responsibility in either mode.
fn save_guidance(args: &[String], input: &CodexHookInput, response: CodexHookResponse) -> CodexHookResponse {
    if !matches!(response.control_response(), CodexHookResponse::Continue | CodexHookResponse::AddUserPromptContext { .. }) {
        return response;
    }
    let context = (|| -> Result<Option<String>> {
        let options = CliOptions::parse(args)?;
        if !MemoryStore::enabled(Path::new(options.required_non_blank("repo-root")?))? {
            return Ok(None);
        }
        Ok(Some(json!({"name":"ody memory save guidance",
            "save_argv_prefix":[std::env::current_exe()?.to_string_lossy(), "memory", "save",
                "--repo-root", options.required_non_blank("repo-root")?, "--session-id", input.runtime_session_id()],
            "instruction":"유지보수 모드와 작업 주기 모드 모두에서 지시, 결정, 수정 사항 또는 검증 결과가 확정될 때 새롭게 중요해진 원문을 선택해 저장하세요. 압축 직전의 사용할 수 없는 모델 턴이 아니라 작업 중에 수행하세요. 모든 도구 호출을 저장하거나 전체 이력을 반복하지 마세요. --task와 --input-json을 덧붙이세요. 메모에는 title, summary와 sections의 문자열 항목 objective, scope, decisions, changes, verification, remaining, next_action, references가 필요합니다. 선택한 원문을 그대로 보존하고 자신이 작성한 메모와 구분하세요. 저장 확인증을 확인하세요. PreCompact는 대기 중인 선택 항목을 고정합니다. 압축 후에는 완료될 때까지 Ody의 restore_argv/next_argv를 따르세요. Ody는 이후에 저장된 항목의 보호를 포함해 전달과 삭제를 처리합니다."}).to_string()))
    })();
    fn attach(response: CodexHookResponse, addition: String) -> CodexHookResponse {
        match response {
            CodexHookResponse::WithNotice { response, notice, kind } => CodexHookResponse::WithNotice {
                response: Box::new(attach(*response, addition)), notice, kind },
            CodexHookResponse::Continue => CodexHookResponse::AddUserPromptContext { context: addition },
            CodexHookResponse::AddUserPromptContext { context } => CodexHookResponse::AddUserPromptContext {
                // Existing document delivery receipts occupy the final line.
                context: format!("{addition}\n{context}") },
            other => other,
        }
    }
    match context {
        Ok(Some(context)) => attach(response, context),
        Ok(None) => response,
        Err(error) => append_notice(response, &format!("Ody 단기기억 저장 안내 실패: {error}")),
    }
}

fn attach_context(response: CodexHookResponse, context: String) -> CodexHookResponse {
    match response {
        CodexHookResponse::WithNotice { response, notice, kind } => CodexHookResponse::WithNotice {
            response: Box::new(attach_context(*response, context)),
            notice,
            kind,
        },
        CodexHookResponse::Continue => CodexHookResponse::AddSessionStartContext { context },
        other => other,
    }
}

pub(crate) fn acknowledge_output(
    args: &[String],
    input: &CodexHookInput,
    response: &CodexHookResponse,
) -> Result<()> {
    let CodexHookResponse::AddSessionStartContext { context } = response.control_response() else {
        return Ok(());
    };
    let value: Value = serde_json::from_str(context)?;
    if value["name"] != "ody의 단기기억 저장소" {
        return Ok(());
    }
    let options = CliOptions::parse(args)?;
    let root = Path::new(options.required_non_blank("repo-root")?);
    MemoryStore::new(root, value["memory"]["scope"].as_str().ok_or("단기기억 범위가 없습니다")?)?
        .acknowledge_resume(
            input.runtime_session_id(),
            value["memory"]["batch_id"].as_str().ok_or("단기기억 배치가 없습니다")?,
        )
}

fn append_notice(response: CodexHookResponse, text: &str) -> CodexHookResponse {
    match response {
        CodexHookResponse::WithNotice { response, notice, .. } => CodexHookResponse::WithNotice {
            response,
            kind: CodexHookNoticeKind::Error,
            notice: Some(
                notice.map_or_else(|| text.to_owned(), |prior| format!("{prior}; {text}")),
            ),
        },
        other => other.with_notice_kind(CodexHookNoticeKind::Error, text),
    }
}
