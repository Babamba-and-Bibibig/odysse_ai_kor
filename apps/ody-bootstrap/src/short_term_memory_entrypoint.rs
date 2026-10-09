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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case14_memory_resume_avoids_duplicate_read() {
        let root = std::env::temp_dir()
            .join(format!("ody-memory-consumption-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let root = std::fs::canonicalize(root).unwrap();
        let store = MemoryStore::new(&root, "maintenance").unwrap();
        let notes = json!({"title":"Current work", "summary":"Keep only useful context",
            "sections":{"objective":"Reduce duplicate reads", "scope":"Maintenance",
                "decisions":["Preserve current authority"], "changes":["Receipt projection"],
                "verification":"Direct checks only", "remaining":["Review changed consumer"],
                "next_action":"Finish the authorized correction", "references":["Case14 §28"]}});
        let saved = store.save("root-session", "case14", notes.clone()).unwrap();
        let boundary = json!({"session":"root-session", "turn":"turn-1", "trigger":"auto"});
        store.pre_compact("root-session", &boundary).unwrap();
        store.post_compact("root-session", &boundary).unwrap();
        let args = vec!["--repo-root".to_owned(), root.to_str().unwrap().to_owned()];
        let start = CodexHookInput::parse(json!({"hook_event_name":"SessionStart",
            "session_id":"root-session", "source":"compact"}).to_string()).unwrap();
        let prior = CodexHookResponse::Continue.with_notice("mode notice");
        let prior_encoded: Value = serde_json::from_slice(&prior.encode(&start).unwrap()).unwrap();
        let response = after_hook(&args, &start, prior);
        let encoded: Value = serde_json::from_slice(&response.encode(&start).unwrap()).unwrap();
        let context: Value = serde_json::from_str(
            encoded["hookSpecificOutput"]["additionalContext"].as_str().unwrap(),
        ).unwrap();
        // Judge the consumer-visible response, not just the file store's internal projection.
        assert_eq!(context["memory"]["task"], "case14");
        assert_eq!(context["memory"]["remaining"], notes["sections"]["remaining"]);
        assert_eq!(context["memory"]["next_action"], notes["sections"]["next_action"]);
        assert!(context["memory"].get("sections").is_none());
        let argv = context["read_argv"].as_array().unwrap();
        let sections = argv.last().unwrap().as_str().unwrap().split(',').collect::<Vec<_>>();
        assert_eq!(sections, ["decisions", "verification", "references"]);
        let selected = store.read(saved["id"].as_str().unwrap(), &sections).unwrap();
        assert_eq!(selected["sections"]["verification"], notes["sections"]["verification"]);
        assert_eq!(selected["sections"]["references"], notes["sections"]["references"]);
        assert!(selected["sections"].get("remaining").is_none());
        assert!(selected["sections"].get("next_action").is_none());
        assert_eq!(encoded["systemMessage"], prior_encoded["systemMessage"]);
        assert!(store.compact_resume("root-session").unwrap().is_some());
        acknowledge_output(&args, &start, &response).unwrap();
        assert!(store.compact_resume("root-session").unwrap().is_none());
        assert_eq!(store.read(saved["id"].as_str().unwrap(), &["all"]).unwrap()["sections"], notes["sections"]);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn case14_saved_notes_compact_context_and_scope() {
        let root =
            std::env::temp_dir().join(format!("ody-memory-new-check-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let root = std::fs::canonicalize(root).unwrap();
        let store = MemoryStore::new(&root, "maintenance").unwrap();
        let notes = json!({"title":"Case14", "summary":"Two direct fixes checked", "tags":["case14"],
            "sections":{"objective":"Reduce repeated input", "scope":"Ody maintenance",
                "decisions":["Keep source authority"], "changes":["Prepared fields in status"],
                "verification":"Direct checks passed; manual cycle pending", "remaining":["Manual acceptance"],
                "next_action":"Review the installed version", "references":["Case_14_plan.md"]}});
        let saved = store.save("root-session", "case14", notes.clone()).unwrap();
        assert_eq!(store.save("root-session", "case14", notes.clone()).unwrap(), saved);
        let id = saved["id"].as_str().unwrap();
        assert_eq!(store.list("case14", None, false).unwrap().as_array().unwrap().len(), 1);
        assert!(MemoryStore::new(&root, "other-cycle").unwrap().read(id, &["remaining"]).is_err());
        let args = vec!["--repo-root".to_owned(), root.to_str().unwrap().to_owned()];
        let event = |name: &str| {
            let raw = if name == "SessionStart" {
                json!({"hook_event_name":name, "session_id":"root-session", "source":"compact"})
            } else {
                json!({"hook_event_name":name, "session_id":"root-session", "turn_id":"turn-1", "trigger":"auto"})
            };
            CodexHookInput::parse(raw.to_string()).unwrap()
        };
        let pre = event("PreCompact");
        let post = event("PostCompact");
        let start = event("SessionStart");
        let prior = CodexHookResponse::Continue.with_notice("existing mode notice");
        assert!(after_hook(&args, &pre, prior.clone()).encode(&pre).is_ok());
        assert!(store.compact_resume("root-session").is_err());
        let different = json!({"session":"root-session", "turn":"other-turn", "trigger":"auto"});
        assert!(store.post_compact("root-session", &different).is_err());
        after_hook(&args, &post, prior.clone());
        let response = after_hook(&args, &start, prior.clone());
        let encoded: Value = serde_json::from_slice(&response.encode(&start).unwrap()).unwrap();
        assert_eq!(encoded["hookSpecificOutput"]["hookEventName"], "SessionStart");
        let context: Value = serde_json::from_str(
            encoded["hookSpecificOutput"]["additionalContext"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(context["memory"]["id"], id);
        assert_eq!(context["memory"]["next_action"], "Review the installed version");
        assert!(context["memory"].get("sections").is_none());
        assert!(encoded["systemMessage"].as_str().unwrap().contains("existing mode notice"));
        assert!(response.encode(&post).is_err(), "PostCompact cannot inject this context");
        assert!(
            matches!(
                after_hook(&args, &start, prior.clone()).control_response(),
                CodexHookResponse::AddSessionStartContext { .. }
            ),
            "unwritten output must remain retryable"
        );
        acknowledge_output(&args, &start, &response).unwrap();
        after_hook(&args, &post, prior.clone());
        assert!(matches!(
            after_hook(&args, &start, prior.clone()).control_response(),
            CodexHookResponse::Continue
        ));
        let mut next_notes = notes.clone();
        next_notes["sections"]["next_action"] = "Continue after a second compaction".into();
        let next = store.save("root-session", "case14", next_notes).unwrap();
        // A later compaction in the same turn has the same host fields, but is a new boundary.
        after_hook(&args, &pre, prior.clone());
        after_hook(&args, &pre, prior.clone());
        after_hook(&args, &post, prior.clone());
        let second = after_hook(&args, &start, prior);
        let second_output: Value = serde_json::from_slice(&second.encode(&start).unwrap()).unwrap();
        let second_context: Value = serde_json::from_str(
            second_output["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .expect("the second compaction must restore the latest saved notes"),
        )
        .unwrap();
        assert_eq!(second_context["memory"]["id"], next["id"]);
        assert_eq!(second_context["memory"]["next_action"], "Continue after a second compaction");
        // A failed new Pre must not replay an older completed, but unacknowledged, checkpoint.
        let mut latest_notes = notes.clone();
        latest_notes["sections"]["next_action"] = "Latest action".into();
        let latest = store.save("root-session", "case14", latest_notes).unwrap();
        let latest_path = root
            .join(".xavi/short-term-memory/entries")
            .join(format!("{}.json", latest["id"].as_str().unwrap()));
        let valid_bytes = std::fs::read(&latest_path).unwrap();
        std::fs::write(&latest_path, b"{}").unwrap();
        let new_boundary = json!({"session":"root-session", "turn":"turn-2", "trigger":"auto"});
        assert!(store.pre_compact("root-session", &new_boundary).is_err());
        assert!(store.post_compact("root-session", &new_boundary).is_err());
        assert!(
            !matches!(
                after_hook(&args, &start, CodexHookResponse::Continue).control_response(),
                CodexHookResponse::AddSessionStartContext { .. }
            ),
            "a failed new compaction must not restore the previous notes"
        );
        std::fs::write(&latest_path, valid_bytes).unwrap();
        store.pre_compact("root-session", &new_boundary).unwrap();
        store.post_compact("root-session", &new_boundary).unwrap();
        assert_eq!(store.compact_resume("root-session").unwrap().unwrap()["id"], latest["id"]);
        std::fs::write(&latest_path, b"{}").unwrap();
        let selected =
            MemoryStore::new(&root, "maintenance").unwrap().read(id, &["verification"]).unwrap();
        assert_eq!(selected["sections"].as_object().unwrap().len(), 1);
        let path = root.join(".xavi/short-term-memory/entries").join(format!("{id}.json"));
        std::fs::write(&path, b"{}").unwrap();
        assert!(store.read(id, &["remaining"]).is_err());
        std::fs::write(
            root.join(".xavi/short-term-memory/entries")
                .join(format!("{}.json", next["id"].as_str().unwrap())),
            b"{}",
        )
        .unwrap();
        let failed = after_hook(&args, &pre, CodexHookResponse::Continue.without_notice());
        assert!(matches!(failed.control_response(), CodexHookResponse::Continue));
        assert!(String::from_utf8(failed.encode(&pre).unwrap()).unwrap().contains("처리 실패"));
        let bad = root.join("cannot-write");
        std::fs::create_dir(&bad).unwrap();
        std::fs::write(bad.join(".xavi"), b"not a directory").unwrap();
        assert!(MemoryStore::new(&bad, "maintenance").unwrap().save("s", "t", notes).is_err());
        let mut command = vec![
            "binary".to_owned(),
            "memory".to_owned(),
            "save".to_owned(),
            "--repo-root".to_owned(),
            root.to_str().unwrap().to_owned(),
            "--session-id".to_owned(),
            "root-session".to_owned(),
        ];
        assert!(actor_command_matches(&command, &root, "root-session"));
        *command.last_mut().unwrap() = "another-session".to_owned();
        assert!(!actor_command_matches(&command, &root, "root-session"));
        assert!(!actor_command_matches(&command, &bad, "another-session"));
        std::fs::remove_dir_all(root).unwrap();
    }
}
