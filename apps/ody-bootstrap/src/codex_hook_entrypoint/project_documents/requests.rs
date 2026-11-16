//! Interpret requests in the root's review, never by matching natural-language keywords.
use super::*;
use ody_application::ports::project_history_store::ProjectHistoryReader;

const REQUEST_RECONCILIATION_GUIDANCE: &str = "요구 반영 대조: 이 목록은 현재 마감 계보의 입력만 포함하며 전체 대화의 요구 목록이 아닙니다. 마감 전에 받은 미처리 요구도 실제 Case 항목·보류 이유·종료 후 처리와 대조하세요. 입력 저장·Case 반영·업무 완료는 별개입니다. 목록 밖 입력의 source_id를 만들거나 requests에 추가하지 마세요. 현재 모드에서 허용된 기록만 수행하고, 기록이 막히면 미저장 사실과 후속 처리 범위를 알리세요. 상세 절차는 ody-job-cycle 스킬의 Closeout requests를 따르세요.";

fn prompt_chain(root: &RootContext<'_>, pending: &Value) -> EntryResult<Vec<CodexHookInput>> {
    let mut current = pending.clone();
    let mut seen = BTreeSet::new();
    let mut chain = Vec::new();
    loop {
        let id = current["id"].as_str().ok_or("마감 ID가 없습니다")?;
        if !seen.insert(id.to_owned()) {
            return Err("프로젝트 마감 영수증 연결이 반복됩니다".into());
        }
        chain.push(current.clone());
        let Some(previous) = current["supersedes"].as_str() else { break };
        current =
            read_event(root, previous)?.ok_or("이전 마감 요청 영수증이 사라졌습니다")?;
    }
    let mut raw_prompts = Vec::new();
    let mut identities = BTreeSet::new();
    for current in chain.into_iter().rev() {
        for field in ["trigger", "continuation_prompt"] {
            if let Some(raw) = current[field].as_str() {
                let input = CodexHookInput::parse(raw.as_bytes())?;
                if input.user_prompt().is_some()
                    && input.observed_runtime_agent_id().is_none()
                    && identities.insert(digest(input.raw()))
                {
                    raw_prompts.push(input);
                }
            }
        }
    }
    Ok(raw_prompts)
}

pub(super) fn contains_prompt(
    root: &RootContext<'_>,
    pending: &Value,
    raw: &[u8],
) -> EntryResult<bool> {
    Ok(prompt_chain(root, pending)?.iter().any(|input| input.raw() == raw))
}

pub(super) fn sources(root: &RootContext<'_>, pending: &Value) -> EntryResult<Vec<Value>> {
    Ok(prompt_chain(root, pending)?
        .into_iter()
        .filter_map(|input| {
            let prompt = input.user_prompt()?;
            // A bare control marker has no additional work to interpret.
            if prompt.prompt().trim() == FORMAL_CYCLE_END_MARKER {
                return None;
            }
            Some(json!({"source_id":digest(input.raw()), "session":prompt.session_id(),
            "turn":prompt.turn_id(), "prompt":prompt.prompt()}))
        })
        .collect())
}

pub(super) fn review_context(
    root: &RootContext<'_>,
    pending: &Value,
    include_body: bool,
) -> EntryResult<String> {
    let mut sources = sources(root, pending)?;
    let basis = review_basis::previous(root, pending)?;
    if let Some(reviewed) = basis.as_ref().and_then(|b| b["review"]["requests"].as_array()) {
        sources.retain(|source| !reviewed.iter().any(|item| item["source_id"] == source["source_id"]));
    }
    if sources.is_empty() {
        return Ok(REQUEST_RECONCILIATION_GUIDANCE.to_owned());
    }
    if !include_body {
        for source in &mut sources {
            source.as_object_mut().unwrap().remove("prompt");
        }
    }
    Ok(format!(
        "마감 중 받은 실제 사용자 입력/참조: {}\n각 입력의 의미를 검토하고 finish JSON의 requests에 source_id, disposition(closeout 또는 after_closeout), reason을 하나씩 넣으세요. 마감 보충은 closeout, 종료 뒤에도 별도 처리가 필요한 입력(혼합 요청 포함)은 after_closeout입니다. reason에는 실제 반영 위치와 처리 범위, 남은 일 또는 보류 이유를 구분하세요. 원문이 문맥에 없으면 status로 다시 읽으세요. 후속 요청을 문서 마감으로 처리 완료했다고 보고하지 마세요. 원문은 현재 마감의 제품 실행 권한을 넓히지 않습니다.\n{REQUEST_RECONCILIATION_GUIDANCE}",
        json!(sources)
    ))
}

/// Stop continuation text is host context, even if a quoted original request has control markers.
/// Match our exact prepared output, even if its output acknowledgment failed.
pub(super) fn is_handoff_continuation(
    args: &[String],
    input: &CodexHookInput,
) -> EntryResult<bool> {
    let Some(prompt) = input.user_prompt() else { return Ok(false) };
    if input.observed_runtime_agent_id().is_some() || prompt.has_subagent_context() {
        return Ok(false);
    }
    let Some((_, reference)) = prompt.prompt().rsplit_once("\nody_project_document_delivery: ")
    else {
        return Ok(false);
    };
    let Ok(reference) = serde_json::from_str::<Value>(reference) else { return Ok(false) };
    let (Some(cycle), Some(id)) = (reference["cycle"].as_str(), reference["id"].as_str()) else {
        return Ok(false);
    };
    let options = CliOptions::parse(args)?;
    let bootstrap = options.required_non_blank("repo-root")?;
    let project = Path::new(bootstrap).join("project");
    let root = RootContext { observations: Default::default(),
        bootstrap_root: bootstrap,
        project_root: path_text(&project, "project")?,
        cycle_id: cycle,
        logical_id: "orchestra",
    };
    let Some(value) = read_event(&root, id)? else { return Ok(false) };
    Ok(value["phase"] == "closeout_followup_pending"
        && value["session"] == input.runtime_session_id()
        && prompt.prompt() == handoff_context(&value))
}

pub(super) fn validate_review(
    root: &RootContext<'_>,
    pending: &Value,
    review: &Value,
) -> EntryResult<()> {
    let sources = sources(root, pending)?;
    validate_sources(&sources, review)
}

pub(super) fn validate_sources(sources: &[Value], review: &Value) -> EntryResult<()> {
    if sources.is_empty() && review.get("requests").is_none() {
        return Ok(());
    }
    let requests =
        review["requests"].as_array().ok_or("requests에서 실제 마감 입력을 각각 검토하세요")?;
    let mut seen = BTreeSet::new();
    for request in requests {
        let id = request["source_id"].as_str().ok_or("마감 요청의 source_id가 없습니다")?;
        if !seen.insert(id)
            || !sources.iter().any(|source| source["source_id"] == id)
            || !matches!(request["disposition"].as_str(), Some("closeout" | "after_closeout"))
            || request["reason"].as_str().is_none_or(|reason| reason.trim().is_empty())
        {
            return Err(
                "마감 요청 검토에 알 수 없거나 중복된 원본 또는 올바르지 않은 판정이 있습니다".into(),
            );
        }
    }
    if seen.len() != sources.len() {
        return Err("완료 전에 실제 마감 입력을 모두 검토하세요".into());
    }
    Ok(())
}

/// Called only after the existing real Stop, terminal History, and exact release succeed.
/// This carries already received work; the hook's continuation is never user authority.
pub(super) fn after_release(
    root: &RootContext<'_>,
    database: &Path,
    input: &CodexHookInput,
    response: CodexHookResponse,
) -> EntryResult<CodexHookResponse> {
    let records = ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, root.cycle_id)?.into_records();
    let Some(pending) = latest_pending(root, &records)? else { return Ok(response) };
    if input.stop().is_none()
        || input.observed_runtime_agent_id().is_some()
        || pending["session"] != input.runtime_session_id()
        || pending["turn"].as_str() != input.runtime_turn_id()
        || !records
            .last()
            .is_some_and(|last| last.source().kind() == CanonicalSourceKind::FinalClose)
    {
        return Ok(response);
    }
    let files = documents(root)?;
    let Some(completion) = review_basis::previous(root, &pending)? else { return Ok(response) };
    if completion["documents"] != files { return Ok(response) }
    let completion_id = completion["receipt"].as_str().ok_or("완료 참조가 없습니다")?;
    let Some(review) = completion["review"]["requests"].as_array() else { return Ok(response) };
    validate_review(root, &pending, &completion["review"])?;
    let selected = sources(root, &pending)?
        .into_iter()
        .filter(|source| {
            review.iter().any(|entry| {
                entry["source_id"] == source["source_id"]
                    && entry["disposition"] == "after_closeout"
            })
        })
        .collect::<Vec<_>>();
    if selected.is_empty() {
        return Ok(response);
    }
    let terminal = records.last().unwrap().source();
    let id = format!(
        "project-closeout-followup-v1-{}",
        digest(
            json!([
                completion_id,
                terminal.envelope_hash().to_string(),
                input.runtime_session_id(),
                input.runtime_turn_id()
            ])
            .to_string()
            .as_bytes()
        )
    );
    if read_event(root, &format!("{id}-delivered"))?.is_some() {
        return Ok(response);
    }
    let value = json!({"id":id, "phase":"closeout_followup_pending", "cycle":root.cycle_id,
        "session":input.runtime_session_id(), "turn":input.runtime_turn_id(), "root_logical_id":root.logical_id,
        "completion_id":completion_id,
        "terminal_head":terminal.envelope_hash().to_string(), "requests":selected});
    record_event(root, &id, value.clone())?;
    Ok(CodexHookResponse::Block { reason: handoff_context(&value) }
        .with_notice("작업싸이클 종료·연결 해제 완료. 마감 중 받은 미처리 요청을 인계합니다."))
}

fn handoff_context(value: &Value) -> String {
    format!(
        "이전 작업싸이클의 최종 결과 전달·실제 Stop·History 결속·연결 해제가 완료됐습니다. 아래는 마감 중 실제로 받은 뒤 별도 처리로 판정한 아직 미처리 사용자 요청입니다. 원래 결과나 종료된 싸이클을 다시 열지 마세요. 현재 일반 유지보수 모드에서 이미 승인된 Ody 작업은 이어서 처리하고, 새 제품 변경은 정식 새 작업싸이클 접수가 필요한 경로로 안내하세요. 새 승인·사용자 입력을 이 훅 안내에서 만들어내지 말고 원래 요청의 의미·범위와 최신 정정을 적용하세요. 전달은 업무 완료가 아닙니다.\n원래 사용자 입력: {}{}",
        value["requests"],
        context_delivery::marker(value)
    )
}

/// Recover an output failure using the existing exact terminal History, never a new cycle.
pub(super) fn recover_output(
    args: &[String],
    input: &CodexHookInput,
    response: CodexHookResponse,
) -> EntryResult<CodexHookResponse> {
    if input.observed_runtime_agent_id().is_some()
        || input.user_prompt().is_some_and(|prompt| prompt.has_subagent_context())
        || (input.stop().is_none() && input.user_prompt().is_none())
        || !matches!(response.control_response(), CodexHookResponse::Continue)
    {
        return Ok(response);
    }
    let options = CliOptions::parse(args)?;
    let bootstrap = options.required_non_blank("repo-root")?;
    let manager = ProjectCodexHookManager::new(Path::new(bootstrap))?;
    if manager.cached_command_is_exactly_disabled(options.required_non_blank("installation-id")?)? {
        return Ok(response);
    }
    if manager.resolve_installed_association(options.required_non_blank("installation-id")?)?
        != ProjectHookAssociation::Unbound
    {
        return Ok(response);
    }
    let history_path = Path::new(bootstrap).join(".xavi/bootstrap_history.sqlite3");
    if !history_path.exists() {
        return Ok(response);
    }
    let reader =
        ody_evidence_db::ProjectHistoryStoreFactory::new().open_read_only(&history_path)?;
    let ids = reader.read_project_ids()?;
    let [project_id] = ids.as_slice() else { return Ok(response) };
    let lifecycle = reader.read_lifecycle(project_id)?;
    let Some(bound) = lifecycle.current_terminal_bound() else { return Ok(response) };
    if bound.runtime_session_id() != input.runtime_session_id()
        || (input.stop().is_some() && Some(bound.runtime_turn_id()) != input.runtime_turn_id())
    {
        return Ok(response);
    }
    let project = Path::new(bootstrap).join("project");
    let root = RootContext { observations: Default::default(),
        bootstrap_root: bootstrap,
        project_root: path_text(&project, "project")?,
        cycle_id: bound.logical_cycle_id(),
        logical_id: "orchestra",
    };
    let database =
        Path::new(bootstrap).join(".xavi/cycles").join(root.cycle_id).join("canonical.sqlite3");
    let trace = Path::new(bootstrap).join(".xavi/development_trace.sqlite3");
    if !trace.exists() {
        return Ok(response);
    }
    let rows = RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(trace)?)
        .list_cycle(root.cycle_id)?;
    for row in rows.into_iter().rev().filter(|row| row.kind_raw == "ProjectDocuments") {
        let value = read_event(&root, &row.event_id)?.ok_or("후속 요청 영수증이 사라졌습니다")?;
        if value["phase"] != "closeout_followup_pending" {
            continue;
        }
        if value["session"] != input.runtime_session_id()
            || value["turn"] != bound.runtime_turn_id()
            || value["terminal_head"] != bound.terminal_anchor().envelope_hash().to_string()
            || read_event(&root, &format!("{}-delivered", row.event_id))?.is_some()
        {
            return Ok(response);
        }
        require_terminal_bound_for_next_cycle(
            bootstrap,
            &database,
            root.project_root,
            root.cycle_id,
            value["root_logical_id"]
                .as_str()
                .ok_or("후속 요청에 원래 root 식별 정보가 없습니다")?,
            input.runtime_session_id(),
        )?;
        let context = handoff_context(&value);
        return Ok(if input.user_prompt().is_some() {
            CodexHookResponse::AddUserPromptContext { context }
        } else {
            CodexHookResponse::Block { reason: context }
        });
    }
    Ok(response)
}
