//! CLI and existing Codex hook composition for workspace-local working notes.

use std::error::Error;
use std::path::Path;

use serde_json::{Value, json};
use ody_project_system::codex_hook::{CodexHookInput, CodexHookResponse, CompactPhase, HookRoute};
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
    let command = args.first().ok_or("기억 명령이 없습니다. save, list 또는 read가 필요합니다")?;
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
    ])?;
    let root = std::fs::canonicalize(options.required_non_blank("repo-root")?)?;
    let session = options.required_non_blank("session-id")?;
    let current_scope = current_scope(&root, session)?;
    let selected_scope = options.value("scope");
    if selected_scope.is_some() && !matches!(command.as_str(), "list" | "read")
        || command == "read" && selected_scope == Some("all")
    {
        return Err("기억 범위 선택은 읽기 전용이며 전체 범위는 목록 조회만 허용합니다".into());
    }
    let all_scopes = command == "list" && selected_scope == Some("all");
    let scope = if all_scopes { &current_scope } else { selected_scope.unwrap_or(&current_scope) };
    let store = MemoryStore::new(&root, scope)?;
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
        _ => return Err("지원하지 않는 기억 명령입니다".into()),
    };
    println!("{value}");
    Ok(())
}

/// Matches only the literal CLI selected by the enclosing exact-executable hook check.
pub(crate) fn is_command(arguments: &[String]) -> bool {
    arguments.get(1).is_some_and(|arg| arg == "memory")
        && matches!(arguments.get(2).map(String::as_str), Some("save" | "list" | "read"))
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
        let store = MemoryStore::new(&root, &current_scope(&root, session)?)?;
        let raw: Value = serde_json::from_slice(input.raw())?;
        let boundary =
            json!({"session": session, "turn": raw["turn_id"], "trigger": raw["trigger"]});
        match phase {
            Some(CompactPhase::Pre) => {
                store.pre_compact(session, &boundary)?;
            }
            Some(CompactPhase::Post) => {
                store.post_compact(session, &boundary)?;
            }
            None if resume => {
                if let Some(memory) = store.compact_resume(session)? {
                    let executable = std::env::current_exe()?;
                    return Ok(Some(json!({
                        "name": "ody의 단기기억 저장소", "memory": memory,
                        "read_argv": [executable.to_string_lossy(), "memory", "read",
                            "--repo-root", root.to_string_lossy(), "--session-id", session,
                            "--id", memory["id"].as_str().ok_or("기억 식별자가 없습니다")?,
                            "--sections", "decisions,verification,references"],
                        "instruction": "저장된 메모입니다. 현재 사용자 작업과 관련 있을 때만 사용하세요. remaining과 next_action은 이미 제공되므로 다시 읽지 말고 재사용하세요. decisions, verification 또는 references가 없을 때만 선택적으로 read_argv를 사용하고 필요한 부분만 선택하세요. 실행 전에 현재 파일과 정식 권한을 재확인하고 필수 시작 지침을 지키세요."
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

fn attach_context(response: CodexHookResponse, context: String) -> CodexHookResponse {
    match response {
        CodexHookResponse::WithNotice { response, notice } => CodexHookResponse::WithNotice {
            response: Box::new(attach_context(*response, context)),
            notice,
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
    MemoryStore::new(root, value["memory"]["scope"].as_str().ok_or("기억 범위가 없습니다")?)?
        .acknowledge_resume(
            input.runtime_session_id(),
            value["memory"]["id"].as_str().ok_or("기억 식별자가 없습니다")?,
        )
}

fn append_notice(response: CodexHookResponse, text: &str) -> CodexHookResponse {
    match response {
        CodexHookResponse::WithNotice { response, notice } => CodexHookResponse::WithNotice {
            response,
            notice: Some(
                notice.map_or_else(|| text.to_owned(), |prior| format!("{prior}; {text}")),
            ),
        },
        other => other.with_notice(text),
    }
}
