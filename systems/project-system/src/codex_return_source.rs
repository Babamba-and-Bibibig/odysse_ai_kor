//! Read-only selection of original public Codex return evidence from ordinary session files.

use crate::codex_hook::CodexHookInput;
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use ody_domain::canonical_delegation::CompleteDelegatedInjection;
use ody_domain::canonical_evidence::{CanonicalSourceEnvelope, ProvenanceRef, Sha256Digest};
use ody_domain::canonical_recovery::runtime::{
    CompletedReturnSource, ReturnEvidenceKind, RuntimeExecutionEndProof, RuntimeNonExecutionProof,
    RuntimeReturnProof,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Original selected canonical authority; no path, UUID, or completed turn is inferred from names alone.
pub struct ReturnSourceRequest<'a> {
    /// Existing Codex sessions directory.
    pub sessions_root: &'a Path,
    /// Original immutable injection source.
    pub injection_source: &'a CanonicalSourceEnvelope,
    /// Original selected spawn Pre.
    pub pre: &'a CanonicalSourceEnvelope,
    /// Original correlated spawn Post.
    pub post: &'a CanonicalSourceEnvelope,
    /// Actual child UUID already observed in a retained Stop or binding, if available.
    pub observed_agent_id: Option<&'a str>,
    /// Actual child turn already observed in a retained Stop, if available.
    pub observed_turn_id: Option<&'a str>,
    /// Actual provider type from retained original evidence, if available.
    pub observed_agent_type: Option<&'a str>,
    /// Actual selected followup Pre when recovering a later turn of the same worker.
    pub followup_pre: Option<&'a CanonicalSourceEnvelope>,
    /// Corresponding durable followup Post when it has arrived.
    pub followup_post: Option<&'a CanonicalSourceEnvelope>,
}

/// A completed original turn with rechecked immutable file prefixes.
pub struct SelectedReturnSource {
    /// Typed original dispatch/runtime identity and final/completion times.
    pub proof: RuntimeReturnProof,
    /// Original selected public records and exact final output text.
    pub source: CompletedReturnSource,
}

/// Independently observed completion can support root review even when no final exists.
pub enum SelectedCompletion {
    /// Exact completed final and its immutable original evidence.
    Return(SelectedReturnSource),
    /// Actual end of the original execution; no AgentReturn may be created from this variant.
    WithoutReturn(RuntimeExecutionEndProof, Vec<u8>),
}

/// Selects the last original final before completion of the exact original child turn.
/// # Errors
/// Rejects ambiguous actors, missing canonical/native call correspondence, unsafe files,
/// malformed selected records, unknown final encodings and changed consumed prefixes.
pub fn select(request: &ReturnSourceRequest<'_>) -> Result<Option<SelectedCompletion>> {
    select_with_pending(request).map(|(completed, _)| completed)
}

/// Returns the exact pending native child turn separately from completed return evidence.
pub fn select_with_pending(
    request: &ReturnSourceRequest<'_>,
) -> Result<(Option<SelectedCompletion>, Option<(String, String)>)> {
    let mut pending = None;
    let completed = select_original(request, &mut pending)?;
    Ok((completed, pending))
}

fn select_original(
    request: &ReturnSourceRequest<'_>,
    pending: &mut Option<(String, String)>,
) -> Result<Option<SelectedCompletion>> {
    let (pre, post) = original_dispatch(request)?;
    let call = pre.delegated_dispatch().ok_or("원래 생성이 없습니다")?;
    let result = post.delegated_dispatch_result().ok_or("원래 생성 결과가 없습니다")?;
    let paths = session_paths(request.sessions_root)?;
    let parent_path = unique_session_path(&paths, call.session_id())?;
    let (mut parent_snapshot, parent) = read_parent(&parent_path, &pre, Some(&post))?;
    let mut followup = if let Some(source) = request.followup_pre {
        let pre = CodexHookInput::read_stored(source.payload())?;
        let post =
            request.followup_post.map(|p| CodexHookInput::read_stored(p.payload())).transpose()?;
        let path = unique_session_path(&paths, pre.runtime_session_id())?;
        let selected = read_parent(&path, &pre, post.as_ref())?;
        validate_followup_success(&selected.1)?;
        Some(selected)
    } else {
        None
    };
    let expected_uuid = request.observed_agent_id.or(result.runtime_agent_candidate());
    let mut children = Vec::new();
    for path in &paths {
        if expected_uuid.is_some_and(|id| !names_session(path, id)) {
            continue;
        }
        let mut file = Snapshot::open(path)?;
        let Some((raw, meta)) = file.next()? else { continue };
        if child_matches(request, &parent, &meta)? {
            children.push((file, raw, meta));
        }
    }
    if children.is_empty() {
        return Ok(None);
    }
    if children.len() != 1 {
        return Err("원래 선택된 생성 호출에 여러 하위 세션이 일치합니다".into());
    }
    let (mut child, meta_raw, meta) = children.pop().ok_or("하위 담당 선택이 없습니다")?;
    let child_id = required(&meta["payload"], "id")?.to_owned();
    let mut pending_turn = None;
    let Some(completed) = select_child_with_pending(
        request.observed_turn_id,
        || child.next(),
        followup.as_ref().map(|(_, p)| p.call_at.as_str()),
        &mut pending_turn,
    )?
    else {
        // Recheck consumed native prefixes before exposing this identity to a host observer.
        parent_snapshot.seal()?;
        child.seal()?;
        if let Some((snapshot, _)) = &mut followup {
            snapshot.seal()?;
        }
        *pending = pending_turn.map(|turn| (child_id, turn));
        return Ok(None);
    };
    let manifest = json!({"version":"XAVI_CODEX_RETURN_SOURCE_V2", "parent":parent_snapshot.seal()?,
        "child":child.seal()?, "followup":followup.as_mut().map(|(s, _)| s.seal()).transpose()?,
        "has_final":completed.final_output.is_some()});
    let mut evidence = format!("{manifest}\n").into_bytes();
    for line in
        [&parent.meta, &parent.started, &parent.call, &parent.result, &meta_raw, &completed.started]
    {
        evidence.extend_from_slice(&stored_native_record(line)?);
    }
    if let Some((line, _, _)) = &completed.final_output {
        evidence.extend_from_slice(line);
    }
    evidence.extend_from_slice(&completed.completed);
    if let Some((_, call)) = &followup {
        for line in [&call.meta, &call.started, &call.call, &call.result] {
            evidence.extend_from_slice(&stored_native_record(line)?);
        }
    }
    completion(request, child_id, completed, evidence).map(Some)
}

/// Revalidates a previously sealed, durably retained selection without reopening session files.
/// The caller must verify the raw receipt's content hash before passing its exact body.
/// # Errors
/// Rejects incomplete receipts and any mismatch with the original canonical call or child turn.
pub fn select_retained(
    request: &ReturnSourceRequest<'_>,
    evidence: &[u8],
) -> Result<SelectedCompletion> {
    let mut lines = evidence
        .split_inclusive(|b| *b == b'\n')
        .map(|raw| {
            if raw.last() != Some(&b'\n') {
                return Err("보관된 네이티브 기록이 잘렸습니다".into());
            }
            Ok((raw.to_vec(), serde_json::from_slice::<Value>(raw)?))
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter();
    let (first_raw, mut manifest) = lines.next().ok_or("보관된 네이티브 원문이 비어 있습니다")?;
    let retained_stop = if manifest["hook_event_name"] == "SubagentStop" {
        manifest = lines.next().ok_or("보관된 Stop에 완료된 네이티브 원문이 없습니다")?.1;
        Some(CodexHookInput::parse(&first_raw)?)
    } else {
        None
    };
    let stored_arguments = manifest["version"] == "XAVI_CODEX_RETURN_SOURCE_V2";
    if (!stored_arguments && manifest["version"] != "XAVI_CODEX_RETURN_SOURCE_V1")
        || manifest["followup"].is_null() != request.followup_pre.is_none()
    {
        return Err("보관된 네이티브 선택이 원래 전달 종류와 다릅니다".into());
    }
    let stop = retained_stop.as_ref().and_then(CodexHookInput::subagent_stop);
    let actor = stop.as_ref().map(|s| s.observation());
    let request = ReturnSourceRequest {
        observed_agent_id: actor.as_ref().map(|a| a.agent_id()).or(request.observed_agent_id),
        observed_turn_id: actor.as_ref().map(|a| a.turn_id()).or(request.observed_turn_id),
        observed_agent_type: actor.as_ref().map(|a| a.agent_type()).or(request.observed_agent_type),
        ..*request
    };
    let (pre, post) = original_dispatch(&request)?;
    if actor.as_ref().is_some_and(|a| a.session_id() != pre.runtime_session_id()) {
        return Err("보관된 Stop의 상위 세션이 다릅니다".into());
    }
    let mut selected = lines.collect::<Vec<_>>();
    let followup = if let Some(source) = request.followup_pre {
        let split = selected.len().checked_sub(4).ok_or("보관된 후속 기록이 없습니다")?;
        let mut tail = selected.split_off(split).into_iter();
        let pre = CodexHookInput::read_stored(source.payload())?;
        let post =
            request.followup_post.map(|p| CodexHookInput::read_stored(p.payload())).transpose()?;
        let parent = select_parent(|| Ok(tail.next()), &pre, post.as_ref(), stored_arguments)?;
        validate_followup_success(&parent)?;
        if tail.next().is_some() {
            return Err("보관된 후속 기록이 초과했습니다".into());
        }
        Some(parent)
    } else {
        None
    };
    let mut selected = selected.into_iter();
    let parent = select_parent(|| Ok(selected.next()), &pre, Some(&post), stored_arguments)?;
    let (_, meta) = selected.next().ok_or("보관된 하위 담당 메타데이터가 없습니다")?;
    if !child_matches(&request, &parent, &meta)? {
        return Err("보관된 하위 담당이 원래 생성과 다릅니다".into());
    }
    let child_id = required(&meta["payload"], "id")?.to_owned();
    let child = select_child(
        request.observed_turn_id,
        || Ok(selected.next()),
        followup.as_ref().map(|p| p.call_at.as_str()),
    )?
    .ok_or("보관된 원문에 완료된 하위 담당 턴이 없습니다")?;
    if selected.next().is_some() || manifest["has_final"] != child.final_output.is_some() {
        return Err("보관된 완료 원문의 선택 기록이 변경됐습니다".into());
    }
    let mut completion = completion(&request, child_id, child, evidence.to_vec())?;
    if retained_stop.is_some()
        && let SelectedCompletion::Return(selected) = &mut completion
    {
        selected.proof.kind = ReturnEvidenceKind::RetainedHook;
    }
    Ok(completion)
}

/// Selects an actual creation rejection tied to the original Pre, without inventing a Post or child.
/// A retained selection is revalidated without reopening its original session file.
/// # Errors
/// Rejects changed calls, ambiguous sessions, truncated evidence and invalid original authority.
pub fn select_creation_rejection(
    sessions: &Path,
    injection_source: &CanonicalSourceEnvelope,
    pre_source: &CanonicalSourceEnvelope,
    retained: Option<&[u8]>,
) -> Result<Option<(RuntimeNonExecutionProof, Vec<u8>)>> {
    let injection = CompleteDelegatedInjection::decode(injection_source.payload())?;
    let pre = CodexHookInput::read_stored(pre_source.payload())?;
    let call = pre.delegated_dispatch().ok_or("생성 거부에 원래 생성 Pre가 없습니다")?;
    if call.session_id() != injection.expected_runtime_session_id()
        || call.turn_id() != injection.expected_runtime_turn_id()
        || pre
            .tool_activity()
            .is_none_or(|t| t.kind != crate::codex_hook::activity::ToolActivityKind::Spawn)
    {
        return Err("생성 거부의 원래 전달 권한이 다릅니다".into());
    }
    let (parent, evidence) = if let Some(bytes) = retained {
        let mut lines = bytes.split_inclusive(|b| *b == b'\n');
        let manifest: Value =
            serde_json::from_slice(lines.next().ok_or("보관된 거부 명세가 없습니다")?)?;
        let stored_arguments = manifest["version"] == "XAVI_CODEX_CREATION_REJECTION_V2";
        if !stored_arguments && manifest["version"] != "XAVI_CODEX_CREATION_REJECTION_V1" {
            return Err("보관된 거부 버전이 올바르지 않습니다".into());
        }
        let parent = select_parent(
            || {
                lines
                    .next()
                    .map(|raw| {
                        if raw.last() != Some(&b'\n') {
                            return Err("보관된 거부가 잘렸습니다".into());
                        }
                        Ok((raw.to_vec(), serde_json::from_slice(raw)?))
                    })
                    .transpose()
            },
            &pre,
            None,
            stored_arguments,
        )?;
        if lines.next().is_some() {
            return Err("보관된 거부 기록이 초과했습니다".into());
        }
        (parent, bytes.to_vec())
    } else {
        let path = unique_session_path(&session_paths(sessions)?, call.session_id())?;
        let (mut snapshot, parent) = read_parent(&path, &pre, None)?;
        let manifest =
            json!({"version":"XAVI_CODEX_CREATION_REJECTION_V2", "parent":snapshot.seal()?});
        let mut evidence = format!("{manifest}\n").into_bytes();
        for line in [&parent.meta, &parent.started, &parent.call, &parent.result] {
            evidence.extend_from_slice(&stored_native_record(line)?);
        }
        (parent, evidence)
    };
    let result: Value = serde_json::from_slice(&parent.result)?;
    // This exact provider creation rejection is present in the original project sessions.
    // Unknown transport errors do not prove that execution never started.
    if required(&result["payload"], "output")? != "collab spawn failed: agent thread limit reached"
    {
        return Ok(None);
    }
    Ok(Some((
        RuntimeNonExecutionProof {
            injection_id: injection_source.record_id().to_owned(),
            injection_hash: injection_source.payload_hash(),
            pre_id: pre_source.record_id().to_owned(),
            parent_session_id: call.session_id().to_owned(),
            parent_turn_id: call.turn_id().to_owned(),
            call_id: call.tool_use_id().to_owned(),
            tool_name: call.tool_name().to_owned(),
            rejected_at: parent.result_at,
        },
        evidence,
    )))
}

fn original_dispatch(
    request: &ReturnSourceRequest<'_>,
) -> Result<(CodexHookInput, CodexHookInput)> {
    let injection = CompleteDelegatedInjection::decode(request.injection_source.payload())?;
    let pre = CodexHookInput::read_stored(request.pre.payload())?;
    let post = CodexHookInput::read_stored(request.post.payload())?;
    let call = pre.delegated_dispatch().ok_or("반환 복구에 실제 생성 Pre가 없습니다")?;
    let result =
        post.delegated_dispatch_result().ok_or("반환 복구에 실제 생성 Post가 없습니다")?;
    if call.session_id() != injection.expected_runtime_session_id()
        || call.turn_id() != injection.expected_runtime_turn_id()
        || call.session_id() != result.session_id()
        || call.turn_id() != result.turn_id()
        || call.tool_use_id() != result.tool_use_id()
        || call.opaque_tool_input_hash() != result.opaque_tool_input_hash()
    {
        return Err("네이티브 반환 선택의 원래 Pre/Post가 일치하지 않습니다".into());
    }
    Ok((pre, post))
}

/// Checks a Start against the selected spawn call using the two exact provider rollouts.
/// A missing or not-yet-persisted activity is an unconfirmed Start, not a binding.
pub fn started_child_matches_selected_spawn(
    sessions_root: &Path,
    pre_bytes: &[u8],
    post_bytes: Option<&[u8]>,
    start_bytes: &[u8],
    expected_agent_path: &str,
) -> Result<bool> {
    let pre = CodexHookInput::read_stored(pre_bytes)?;
    let start = CodexHookInput::parse(start_bytes)?;
    let call = pre.delegated_dispatch().ok_or("선택된 생성 Pre가 없습니다")?;
    let child = start.subagent_start().ok_or("선택된 하위 담당 Start가 없습니다")?;
    if let Some(bytes) = post_bytes {
        let post = CodexHookInput::read_stored(bytes)?;
        let result = post.delegated_dispatch_result().ok_or("선택된 생성 Post가 없습니다")?;
        if result.session_id() != call.session_id()
            || result.turn_id() != call.turn_id()
            || result.tool_use_id() != call.tool_use_id()
            || result.logical_task_handle() != Some(expected_agent_path)
        {
            return Err("선택된 생성 Post가 Pre 또는 작업 경로와 다릅니다".into());
        }
    }
    let (Some(parent_path), Some(child_path)) =
        (hook_transcript_path(pre.raw())?, hook_transcript_path(start.raw())?)
    else {
        return Ok(false);
    };
    let Some(parent_path) = exact_session_path(sessions_root, &parent_path)? else {
        return Ok(false);
    };
    let Some(child_path) = exact_session_path(sessions_root, &child_path)? else {
        return Ok(false);
    };
    let Ok(mut parent) = Snapshot::open(&parent_path) else { return Ok(false) };
    let Ok(mut child_file) = Snapshot::open(&child_path) else { return Ok(false) };
    let Ok(Some((_, parent_meta))) = parent.next() else { return Ok(false) };
    let Ok(Some((_, child_meta))) = child_file.next() else { return Ok(false) };
    if parent_meta["type"] != "session_meta"
        || parent_meta["payload"]["id"] != call.session_id()
        || child_meta["type"] != "session_meta"
        || child_meta["payload"]["id"] != child.agent_id()
        || child_meta["payload"]["agent_path"] != expected_agent_path
        || child_meta["payload"].pointer("/source/subagent/thread_spawn/parent_thread_id")
            .and_then(Value::as_str) != Some(call.session_id())
        || child_meta["payload"].pointer("/source/subagent/thread_spawn/agent_path")
            .and_then(Value::as_str) != Some(expected_agent_path)
    {
        return Ok(false);
    }
    let mut matched = false;
    while let Ok(Some((_, event))) = parent.next() {
        let payload = &event["payload"];
        let activity = if event["type"] == "event_msg" && payload["type"] == "sub_agent_activity" {
            Some(payload)
        } else if event["type"] == "event_msg"
            && payload["type"] == "item_completed"
            && payload["item"]["type"] == "SubAgentActivity"
            && payload["thread_id"] == call.session_id()
            && payload["turn_id"] == call.turn_id()
        {
            Some(&payload["item"])
        } else {
            None
        };
        let Some(activity) = activity else { continue };
        let id = activity.get("id").or_else(|| activity.get("event_id"));
        if id.and_then(Value::as_str) != Some(call.tool_use_id()) {
            continue;
        }
        if activity["agent_thread_id"] != child.agent_id()
            || activity["agent_path"] != expected_agent_path
            || !matches!(activity["kind"].as_str(), Some("Started" | "started"))
        {
            return Err("제공자 생성 활동이 선택된 하위 담당과 충돌합니다".into());
        }
        matched = true;
        break;
    }
    parent.seal()?;
    child_file.seal()?;
    Ok(matched)
}

fn hook_transcript_path(bytes: &[u8]) -> Result<Option<String>> {
    let value: Value = serde_json::from_slice(bytes)?;
    Ok(value.get("transcript_path").and_then(Value::as_str).map(str::to_owned))
}

fn exact_session_path(root: &Path, path: &str) -> Result<Option<PathBuf>> {
    let path = Path::new(path);
    let root = match fs::canonicalize(root) {
        Ok(root) => root,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let exact = match fs::canonicalize(path) {
        Ok(exact) => exact,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if exact != path || !exact.starts_with(root) || exact.extension().is_none_or(|ext| ext != "jsonl") {
        return Ok(None);
    }
    Ok(Some(exact))
}

fn child_matches(
    request: &ReturnSourceRequest<'_>,
    parent: &ParentSelection,
    meta: &Value,
) -> Result<bool> {
    let pre = CodexHookInput::read_stored(request.pre.payload())?;
    let post = CodexHookInput::read_stored(request.post.payload())?;
    let result = post.delegated_dispatch_result().ok_or("원래 생성 결과가 없습니다")?;
    let expected_path = result.logical_task_handle().filter(|task| task.starts_with('/'));
    let expected_uuid = request.observed_agent_id.or(result.runtime_agent_candidate());
    let payload = &meta["payload"];
    if meta["type"] != "session_meta"
        || payload.pointer("/source/subagent/thread_spawn/parent_thread_id").and_then(Value::as_str)
            != Some(pre.runtime_session_id())
        || expected_path
            .is_some_and(|task| payload.get("agent_path").and_then(Value::as_str) != Some(task))
    {
        return Ok(false);
    }
    let child_id = required(payload, "id")?;
    if expected_uuid.is_some_and(|id| child_id != id) {
        return Ok(false);
    }
    let created = time_key(timestamp(meta)?)?;
    Ok(created >= time_key(&parent.call_at)? && created <= time_key(&parent.result_at)?)
}

struct ChildCompletion {
    started: Vec<u8>,
    final_output: Option<(Vec<u8>, Vec<u8>, String)>,
    completed: Vec<u8>,
    turn_id: String,
    completed_at: String,
    failure: Option<String>,
}

fn select_child(
    observed_turn_id: Option<&str>,
    next: impl FnMut() -> Result<Option<(Vec<u8>, Value)>>,
    followup_at: Option<&str>,
) -> Result<Option<ChildCompletion>> {
    select_child_with_pending(observed_turn_id, next, followup_at, &mut None)
}

fn select_child_with_pending(
    observed_turn_id: Option<&str>,
    mut next: impl FnMut() -> Result<Option<(Vec<u8>, Value)>>,
    followup_at: Option<&str>,
    pending: &mut Option<String>,
) -> Result<Option<ChildCompletion>> {
    let mut active_turn: Option<String> = None;
    let mut selected_turn = false;
    let mut started_raw = None;
    let mut last_final: Option<(Vec<u8>, Vec<u8>, String)> = None;
    while let Some((raw, value)) = next()? {
        let kind = required(&value, "type")?;
        let payload = &value["payload"];
        if kind == "session_meta" {
            return Err("선택된 식별 정보 뒤에 하위 세션 메타데이터가 반복됐습니다".into());
        }
        if kind == "event_msg" && payload["type"] == "task_started" {
            if active_turn.is_some() && selected_turn {
                return Err("선택된 하위 담당 턴이 완료 전에 재시작됐습니다".into());
            }
            let turn = required(payload, "turn_id")?;
            let started_at = time_key(timestamp(&value)?)?;
            let follows_call = followup_at
                .map(time_key)
                .transpose()?
                .is_none_or(|called_at| started_at >= called_at);
            selected_turn =
                follows_call && observed_turn_id.is_none_or(|expected| expected == turn);
            if !selected_turn && followup_at.is_none() {
                return Err("원래 하위 담당 턴이 관측된 Stop과 다릅니다".into());
            }
            active_turn = Some(turn.to_owned());
            if selected_turn {
                if pending.is_some() {
                    return Err("선택된 호출 뒤에 여러 하위 담당 턴이 있습니다".into());
                }
                *pending = Some(turn.to_owned());
                started_raw = Some(raw);
                last_final = None;
            }
            continue;
        }
        if kind == "event_msg" && payload["type"] == "turn_aborted" {
            if payload.get("turn_id").and_then(Value::as_str) != active_turn.as_deref() {
                return Err("중단이 다른 하위 담당 턴에 속합니다".into());
            }
            active_turn = None;
            selected_turn = false;
            last_final = None;
            continue;
        }
        if kind == "event_msg" && payload["type"] == "task_complete" {
            let turn = active_turn.as_deref().ok_or("완료에 원래 task_started가 없습니다")?;
            if required(payload, "turn_id")? != turn {
                return Err("완료가 다른 하위 담당 턴에 속합니다".into());
            }
            if !selected_turn {
                active_turn = None;
                continue;
            }
            let completed_at = timestamp(&value)?.to_owned();
            if let Some((_, _, at)) = &last_final {
                if time_key(at)? > time_key(&completed_at)? {
                    return Err("완료된 최종 반환의 완료 시각이 일관되지 않습니다".into());
                }
            }
            return Ok(Some(ChildCompletion {
                started: started_raw.ok_or("하위 담당 시작 원문이 없습니다")?,
                final_output: last_final,
                completed: raw,
                turn_id: turn.to_owned(),
                completed_at,
                failure: payload.get("error").filter(|error| !error.is_null())
                    .map(|error| format!("원래 하위 담당 턴이 실패했습니다: {error}")),
            }));
        }
        if kind == "response_item" && payload["type"] == "message" && payload["role"] == "assistant"
        {
            if !selected_turn {
                continue;
            }
            match payload.get("phase").and_then(Value::as_str) {
                Some("final" | "final_answer") => {
                    let turn = active_turn
                        .as_deref()
                        .ok_or("task_started 전에 최종 답변이 나타났습니다")?;
                    if payload
                        .pointer("/internal_chat_message_metadata_passthrough/turn_id")
                        .and_then(Value::as_str)
                        .is_some_and(|actual| actual != turn)
                    {
                        return Err("최종 답변이 다른 하위 담당 턴에 속합니다".into());
                    }
                    let content = payload
                        .get("content")
                        .and_then(Value::as_array)
                        .ok_or("최종 반환에 출력 텍스트가 없습니다")?;
                    let mut exact = Vec::new();
                    for part in content {
                        if part["type"] != "output_text" {
                            return Err("선택된 최종 내용 유형을 지원하지 않습니다".into());
                        }
                        exact.extend_from_slice(required(part, "text")?.as_bytes());
                    }
                    last_final = Some((raw, exact, timestamp(&value)?.to_owned()));
                }
                Some("analysis" | "commentary") => {}
                _ => return Err("선택된 도우미 메시지 단계를 알 수 없습니다".into()),
            }
            continue;
        }
        // Only start, selected assistant output, and completion establish this return.
        // Unconsumed provider events may evolve without invalidating that evidence.
    }
    Ok(None)
}

fn completion(
    request: &ReturnSourceRequest<'_>,
    child_id: String,
    child: ChildCompletion,
    evidence: Vec<u8>,
) -> Result<SelectedCompletion> {
    let injection = CompleteDelegatedInjection::decode(request.injection_source.payload())?;
    let issue = child.failure.clone().or_else(|| match &child.final_output {
        None => Some("완료된 원래 하위 담당 턴에 최종 답변이 없습니다".to_owned()),
        Some((_, payload, _)) if !injection.exact_return_matches_delegated_correlation(payload) => {
            Some("완료된 원래 하위 담당 턴의 마지막 최종 반환에 주입 상관관계가 없습니다".to_owned())
        }
        _ => None,
    });
    if let Some(issue) = issue {
        return Ok(SelectedCompletion::WithoutReturn(
            RuntimeExecutionEndProof {
                injection_id: request.injection_source.record_id().to_owned(),
                injection_hash: request.injection_source.payload_hash(),
                pre_id: request.pre.record_id().to_owned(),
                post_id: request.post.record_id().to_owned(),
                followup_pre_id: request.followup_pre.map(|p| p.record_id().to_owned()),
                parent_session_id: injection.expected_runtime_session_id().to_owned(),
                parent_turn_id: injection.expected_runtime_turn_id().to_owned(),
                child_session_id: child_id,
                child_turn_id: child.turn_id,
                completed_at: child.completed_at,
                source_issue: issue.to_owned(),
            },
            evidence,
        ));
    }
    let (_, final_payload, final_at) = child.final_output.ok_or("선택된 최종 반환이 없습니다")?;
    let proof = RuntimeReturnProof {
        injection_id: request.injection_source.record_id().to_owned(),
        injection_hash: request.injection_source.payload_hash(),
        pre_id: request.pre.record_id().to_owned(),
        post_id: request.post.record_id().to_owned(),
        followup_pre_id: request.followup_pre.map(|p| p.record_id().to_owned()),
        parent_session_id: injection.expected_runtime_session_id().to_owned(),
        parent_turn_id: injection.expected_runtime_turn_id().to_owned(),
        child_session_id: child_id.clone(),
        child_turn_id: child.turn_id,
        child_agent_id: child_id,
        agent_type: request
            .observed_agent_type
            .map_or(Ok(ProvenanceRef::Unavailable), |value| {
                ProvenanceRef::known("agent_type", value)
            })?,
        final_hash: Sha256Digest::of_payload(&final_payload),
        final_at,
        completed_at: child.completed_at,
        kind: ReturnEvidenceKind::NativeTurn,
    };
    return Ok(SelectedCompletion::Return(SelectedReturnSource {
        proof,
        source: CompletedReturnSource { original_evidence: evidence, final_payload },
    }));
}

struct ParentSelection {
    meta: Vec<u8>,
    started: Vec<u8>,
    call: Vec<u8>,
    result: Vec<u8>,
    call_at: String,
    result_at: String,
}

fn validate_followup_success(parent: &ParentSelection) -> Result<()> {
    let value: Value = serde_json::from_slice(&parent.result)?;
    let output = required(&value["payload"], "output")?;
    if !output.is_empty() {
        let result: Value = serde_json::from_str(output)?;
        if result.get("error").is_some_and(|v| !v.is_null()) || result["isError"] == true {
            return Err("원래 후속 호출이 실패를 보고했습니다".into());
        }
    }
    Ok(())
}

fn read_parent(
    path: &Path,
    pre: &CodexHookInput,
    post: Option<&CodexHookInput>,
) -> Result<(Snapshot, ParentSelection)> {
    let mut snapshot = Snapshot::open(path)?;
    let parent = select_parent(|| snapshot.next(), pre, post, false)?;
    snapshot.seal()?;
    Ok((snapshot, parent))
}

fn select_parent(
    mut next: impl FnMut() -> Result<Option<(Vec<u8>, Value)>>,
    pre: &CodexHookInput,
    post: Option<&CodexHookInput>,
    stored_arguments: bool,
) -> Result<ParentSelection> {
    let expected = pre.tool_activity().ok_or("선택된 호출 Pre가 없습니다")?;
    let turn = pre.runtime_turn_id().ok_or("선택된 Pre에 상위 턴이 없습니다")?;
    let (meta_raw, meta) = next()?.ok_or("상위 세션 메타데이터가 없습니다")?;
    if meta["type"] != "session_meta" || meta["payload"]["id"] != pre.runtime_session_id() {
        return Err("상위 세션 메타데이터가 정식 생성과 다릅니다".into());
    }
    let mut selected_start = None;
    let mut selected_call = None;
    while let Some((raw, value)) = next()? {
        let payload = &value["payload"];
        if value["type"] == "event_msg"
            && payload["type"] == "task_started"
            && payload["turn_id"] == turn
        {
            selected_start = Some(raw.clone());
        }
        if value["type"] != "response_item"
            || payload.get("call_id").and_then(Value::as_str) != Some(expected.call_id)
        {
            continue;
        }
        if payload
            .pointer("/internal_chat_message_metadata_passthrough/turn_id")
            .and_then(Value::as_str)
            != Some(turn)
        {
            return Err("선택된 네이티브 생성 호출의 상위 턴이 다릅니다".into());
        }
        match payload["type"].as_str() {
            Some("function_call") => {
                let arguments: Value = serde_json::from_str(required(payload, "arguments")?)?;
                let arguments_hash = if stored_arguments {
                    let bytes: [u8; 32] =
                        serde_json::from_value(payload["xavi_original_tool_input_hash"].clone())?;
                    let mut expected_input = expected.input.clone();
                    expected_input
                        .as_object_mut()
                        .ok_or("저장된 호출 입력이 객체가 아닙니다")?
                        .remove("message");
                    if arguments != expected_input {
                        return Err("저장된 네이티브 인수가 선택된 Pre와 다릅니다".into());
                    }
                    Sha256Digest::try_from_slice(&bytes)?
                } else {
                    Sha256Digest::of_payload(arguments.to_string().as_bytes())
                };
                let name = format!(
                    "{}{}",
                    payload.get("namespace").and_then(Value::as_str).unwrap_or(""),
                    required(payload, "name")?
                );
                if normalize_tool(&name) != normalize_tool(expected.tool_name)
                    || Some(arguments_hash) != pre.original_tool_input_hash()
                    || selected_call.is_some()
                {
                    return Err("네이티브 생성이 정확히 선택된 Pre와 다릅니다".into());
                }
                selected_call = Some((raw, timestamp(&value)?.to_owned()));
            }
            Some("function_call_output") => {
                let (call, call_at) =
                    selected_call.ok_or("생성 결과가 원래 호출보다 먼저 나타났습니다")?;
                let output = required(payload, "output")?;
                if let Some(post) = post {
                    let canonical: Value = serde_json::from_slice(post.raw())?;
                    if canonical["tool_response"] != Value::String(output.to_owned())
                        && canonical["tool_response"] != serde_json::from_str::<Value>(output)?
                    {
                        return Err("네이티브 선택 결과가 원래 Post와 다릅니다".into());
                    }
                }
                return Ok(ParentSelection {
                    meta: meta_raw,
                    started: selected_start
                        .ok_or("네이티브 상위 호출에 선택된 task_started가 없습니다")?,
                    call,
                    result: raw,
                    call_at,
                    result_at: timestamp(&value)?.to_owned(),
                });
            }
            _ => return Err("선택된 네이티브 호출 기록을 알 수 없습니다".into()),
        }
    }
    Err("상위 원문에 원래 선택된 생성 호출·결과가 없습니다".into())
}

// Only selected collaboration calls enter this evidence. Public final output is unchanged.
fn stored_native_record(raw: &[u8]) -> Result<Vec<u8>> {
    let mut value: Value = serde_json::from_slice(raw)?;
    let payload = &mut value["payload"];
    if payload["type"] == "function_call" {
        let mut arguments: Value = serde_json::from_str(required(payload, "arguments")?)?;
        let digest = Sha256Digest::of_payload(arguments.to_string().as_bytes());
        arguments
            .as_object_mut()
            .ok_or("선택된 호출 인수가 객체가 아닙니다")?
            .remove("message");
        payload["arguments"] = Value::String(arguments.to_string());
        // This field belongs to the retained V2 storage format, not the display name.
        payload["xavi_original_tool_input_hash"] = json!(digest.as_bytes());
        return Ok(format!("{value}\n").into_bytes());
    }
    Ok(raw.to_vec())
}

/// Filters new copies of verified hook/native evidence, preserving separately supplied plaintext.
/// Existing envelopes, source hashes, frozen inputs and publications must never be rewritten.
/// # Errors
/// Rejects malformed recognized storage formats.
pub fn filtered_evidence_payload(bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.starts_with(b"XRS1") {
        let mut source = CompletedReturnSource::decode(bytes)?;
        source.original_evidence = filtered_evidence_payload(&source.original_evidence)?;
        return Ok(source.encode());
    }
    if serde_json::from_slice::<Value>(bytes).is_ok() {
        return Ok(crate::codex_hook::storage::filtered_hook_payload(bytes)?);
    }
    let mut lines = bytes.split_inclusive(|b| *b == b'\n');
    let Some(first) = lines.next() else { return Ok(bytes.to_vec()) };
    let Ok(mut header) = serde_json::from_slice::<Value>(first) else { return Ok(bytes.to_vec()) };
    let mut prefix = Vec::new();
    if header["hook_event_name"] == "SubagentStop" {
        prefix.extend_from_slice(first);
        let Some(line) = lines.next() else { return Ok(bytes.to_vec()) };
        header = serde_json::from_slice(line)?;
    }
    header["version"] = match header["version"].as_str() {
        Some("XAVI_CODEX_RETURN_SOURCE_V1") => json!("XAVI_CODEX_RETURN_SOURCE_V2"),
        Some("XAVI_CODEX_CREATION_REJECTION_V1") => json!("XAVI_CODEX_CREATION_REJECTION_V2"),
        _ => return Ok(bytes.to_vec()),
    };
    prefix.extend_from_slice(format!("{header}\n").as_bytes());
    for line in lines {
        prefix.extend_from_slice(&stored_native_record(line)?);
    }
    Ok(prefix)
}

fn normalize_tool(value: &str) -> String {
    let name: String =
        value.chars().filter(char::is_ascii_alphanumeric).flat_map(char::to_lowercase).collect();
    name.strip_prefix("collaboration").unwrap_or(&name).to_owned()
}
fn required<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("선택된 네이티브 기록에 {key}가 없습니다").into())
}
fn timestamp(value: &Value) -> Result<&str> {
    let value = required(value, "timestamp")?;
    time_key(value)?;
    Ok(value)
}
fn time_key(value: &str) -> Result<(&str, u32)> {
    let utc = value.strip_suffix('Z').ok_or("네이티브 시각이 명시적 UTC가 아닙니다")?;
    let (seconds, fraction) = utc.split_once('.').unwrap_or((utc, ""));
    if seconds.len() != 19
        || !seconds.is_ascii()
        || fraction.len() > 9
        || !fraction.bytes().all(|v| v.is_ascii_digit())
    {
        return Err("지원하지 않는 네이티브 시각입니다".into());
    }
    Ok((
        seconds,
        if fraction.is_empty() {
            0
        } else {
            fraction.parse::<u32>()? * 10_u32.pow(9 - fraction.len() as u32)
        },
    ))
}

fn names_session(path: &Path, id: &str) -> bool {
    path.file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|name| name.ends_with(&format!("-{id}.jsonl")))
}
fn unique_session_path(paths: &[PathBuf], id: &str) -> Result<PathBuf> {
    let selected = paths.iter().filter(|path| names_session(path, id)).collect::<Vec<_>>();
    match selected.as_slice() {
        [path] => Ok((*path).clone()),
        _ => Err("원래 상위 세션 파일이 없거나 모호합니다".into()),
    }
}
fn session_paths(root: &Path) -> Result<Vec<PathBuf>> {
    fn visit(path: &Path, depth: usize, paths: &mut Vec<PathBuf>) -> Result<()> {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() {
            return Err("세션 탐색 중 심볼릭 링크가 발견됐습니다".into());
        }
        if metadata.is_file() {
            if path.extension().is_some_and(|s| s == "jsonl") {
                paths.push(path.to_owned());
            }
        } else if metadata.is_dir() && depth < 4 {
            for item in fs::read_dir(path)? {
                visit(&item?.path(), depth + 1, paths)?;
            }
        }
        Ok(())
    }
    let mut paths = Vec::new();
    visit(root, 0, &mut paths)?;
    Ok(paths)
}

struct Snapshot {
    path: PathBuf,
    reader: BufReader<File>,
    dev: u64,
    ino: u64,
    prefix: Vec<u8>,
}
impl Snapshot {
    fn open(path: &Path) -> Result<Self> {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err("네이티브 원문이 일반 파일이 아닙니다".into());
        }
        let file = File::open(path)?;
        let opened = file.metadata()?;
        if opened.dev() != metadata.dev() || opened.ino() != metadata.ino() {
            return Err("여는 동안 네이티브 원문이 변경됐습니다".into());
        }
        Ok(Self {
            path: path.to_owned(),
            reader: BufReader::new(file),
            dev: metadata.dev(),
            ino: metadata.ino(),
            prefix: Vec::new(),
        })
    }
    fn next(&mut self) -> Result<Option<(Vec<u8>, Value)>> {
        let mut raw = Vec::new();
        if self.reader.read_until(b'\n', &mut raw)? == 0 {
            return Ok(None);
        }
        if raw.last() != Some(&b'\n') {
            return Err("선택된 네이티브 JSONL 기록이 잘렸습니다".into());
        }
        let value = serde_json::from_slice(&raw)?;
        self.prefix.extend_from_slice(&raw);
        Ok(Some((raw, value)))
    }
    fn seal(&mut self) -> Result<Value> {
        let current = fs::symlink_metadata(&self.path)?;
        if !current.is_file()
            || current.file_type().is_symlink()
            || current.dev() != self.dev
            || current.ino() != self.ino
            || current.len() < self.prefix.len() as u64
        {
            return Err("선택된 네이티브 파일 식별 정보가 변경됐습니다".into());
        }
        let file = self.reader.get_mut();
        file.seek(SeekFrom::Start(0))?;
        let mut readback = vec![0; self.prefix.len()];
        file.read_exact(&mut readback)?;
        if readback != self.prefix {
            return Err("검증 중 선택된 네이티브 이전 기록이 변경됐습니다".into());
        }
        Ok(json!({"path":self.path,"device":self.dev,"inode":self.ino,"bytes":self.prefix.len(),
            "sha256":Sha256Digest::of_payload(&self.prefix).to_string()}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case5_started_child_requires_exact_parent_call_and_uuid() {
        let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/tmp")
            .join(format!("case5-start-match-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let directory = fs::canonicalize(directory).unwrap();
        let parent = directory.join("parent.jsonl");
        let child = directory.join("child.jsonl");
        let activity = json!({"type":"event_msg","payload":{"type":"item_completed",
            "thread_id":"parent","turn_id":"parent-turn","item":{"type":"SubAgentActivity",
            "id":"spawn-call","kind":"Started","agent_thread_id":"child-uuid",
            "agent_path":"/root/worker"}}});
        fs::write(&parent, format!("{}\n{}\n",
            json!({"type":"session_meta","payload":{"id":"parent"}}), activity)).unwrap();
        fs::write(&child, format!("{}\n", json!({"type":"session_meta","payload":{
            "id":"child-uuid","agent_path":"/root/worker",
            "source":{"subagent":{"thread_spawn":{"parent_thread_id":"parent",
                "agent_path":"/root/worker"}}}}}))).unwrap();
        let pre = json!({"hook_event_name":"PreToolUse","session_id":"parent",
            "turn_id":"parent-turn","tool_name":"spawn_agent","tool_use_id":"spawn-call",
            "tool_input":{"task_name":"worker","message":"task"},"transcript_path":parent});
        let post = json!({"hook_event_name":"PostToolUse","session_id":"parent",
            "turn_id":"parent-turn","tool_name":"spawn_agent","tool_use_id":"spawn-call",
            "tool_input":{"task_name":"worker","message":"task"},
            "tool_response":{"task_name":"/root/worker"},"transcript_path":parent});
        let start = json!({"hook_event_name":"SubagentStart","session_id":"parent",
            "turn_id":"child-turn","agent_id":"child-uuid","agent_type":"default",
            "transcript_path":child});
        let bytes = |value: &Value| serde_json::to_vec(value).unwrap();
        assert!(started_child_matches_selected_spawn(&directory, &bytes(&pre),
            Some(&bytes(&post)), &bytes(&start), "/root/worker").unwrap());
        let mut other = start.clone();
        other["agent_id"] = json!("other-child");
        assert!(!started_child_matches_selected_spawn(&directory, &bytes(&pre),
            Some(&bytes(&post)), &bytes(&other), "/root/worker").unwrap());
        let mut wrong_call = pre.clone();
        wrong_call["tool_use_id"] = json!("different-call");
        assert!(!started_child_matches_selected_spawn(&directory, &bytes(&wrong_call),
            None, &bytes(&start), "/root/worker").unwrap());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn case1_native_return_ignores_unconsumed_events_but_validates_selected_evidence() {
        // Shape of the observed child records at lines 125, 428 and 431; no live content.
        let records = vec![
            json!({"type":"event_msg","timestamp":"2026-09-16T12:23:43.262Z","payload":{"type":"task_started","turn_id":"child"}}),
            json!({"type":"response_item","timestamp":"2026-09-16T12:47:04.903Z","payload":{"type":"message","role":"assistant","phase":"final_answer","content":[{"type":"output_text","text":"original answer"}],"internal_chat_message_metadata_passthrough":{"turn_id":"child"}}}),
            json!({"type":"event_msg","timestamp":"2026-09-16T12:47:27.149Z","payload":{"type":"task_complete","turn_id":"child"}}),
        ];
        let select = |rows: Vec<Value>| {
            let mut rows = rows.into_iter().map(|value| {
                let bytes = format!("{value}\n").into_bytes();
                (bytes, value)
            });
            select_child(Some("child"), || Ok(rows.next()), None)
        };
        for kind in ["future_observation", "event_msg", "response_item"] {
            for position in [0, 2] {
                let mut rows = records.clone();
                rows.insert(
                    position,
                    json!({"type":kind,"payload":{"type":"future_nonconsumed_event"}}),
                );
                let result = select(rows).unwrap().unwrap();
                assert_eq!(result.turn_id, "child");
                assert_eq!(result.final_output.unwrap().1, b"original answer");
                assert_eq!(result.completed_at, "2026-09-16T12:47:27.149Z");
            }
        }
        for (index, pointer, invalid) in [
            (1, "/payload/content/0/type", "unknown_final_encoding"),
            (1, "/payload/internal_chat_message_metadata_passthrough/turn_id", "another-turn"),
            (2, "/payload/turn_id", "another-turn"),
        ] {
            let mut rows = records.clone();
            *rows[index].pointer_mut(pointer).unwrap() = json!(invalid);
            assert!(select(rows).is_err());
        }
        assert!(select(vec![json!({"payload":{}})]).is_err());
        assert!(select(vec![json!({"type":"session_meta","payload":{"id":"other"}})]).is_err());
        assert!(select(records[..2].to_vec()).unwrap().is_none());
    }

    #[test]
    fn case1_native_call_old_new_storage_cross_checks_original_arguments() {
        let args = json!({"task_name":"worker", "message":"omit-this-transport"});
        let pre_raw = json!({"session_id":"root","turn_id":"turn","hook_event_name":"PreToolUse",
            "tool_name":"spawn_agent","tool_use_id":"call","tool_input":args});
        let mut post_raw = pre_raw.clone();
        post_raw["hook_event_name"] = json!("PostToolUse");
        post_raw["tool_response"] = json!({"agent_id":"child"});
        let pre = CodexHookInput::parse(pre_raw.to_string()).unwrap();
        let post = CodexHookInput::parse(post_raw.to_string()).unwrap();
        let rows = vec![
            json!({"type":"session_meta","payload":{"id":"root"}}),
            json!({"type":"event_msg","payload":{"type":"task_started","turn_id":"turn"}}),
            json!({"type":"response_item","timestamp":"2026-09-16T00:00:01Z","payload":{"type":"function_call","name":"spawn_agent","call_id":"call","arguments":args.to_string(),"internal_chat_message_metadata_passthrough":{"turn_id":"turn"}}}),
            json!({"type":"response_item","timestamp":"2026-09-16T00:00:02Z","payload":{"type":"function_call_output","call_id":"call","output":"{\"agent_id\":\"child\"}","internal_chat_message_metadata_passthrough":{"turn_id":"turn"}}}),
        ];
        let select = |pre: &CodexHookInput, post: &CodexHookInput, stored, mut rows: Vec<Value>| {
            let mut rows = rows.drain(..).map(|value| {
                let raw = format!("{value}\n").into_bytes();
                let raw = if stored { stored_native_record(&raw).unwrap() } else { raw };
                let value = serde_json::from_slice(&raw).unwrap();
                (raw, value)
            });
            select_parent(|| Ok(rows.next()), pre, Some(post), stored)
        };
        let stored_pre = CodexHookInput::read_stored(pre.storage_bytes().unwrap()).unwrap();
        let stored_post = CodexHookInput::read_stored(post.storage_bytes().unwrap()).unwrap();
        // Historical V2 bytes must be readable without regenerating them with today's writer.
        let mut legacy_rows = rows.clone();
        legacy_rows[2]["payload"]["arguments"] = json!(json!({"task_name":"worker"}).to_string());
        legacy_rows[2]["payload"]["xavi_original_tool_input_hash"] =
            json!(pre.original_tool_input_hash().unwrap().as_bytes());
        let select_legacy = |rows: Vec<Value>| {
            let mut rows = rows.into_iter().map(|value| (format!("{value}\n").into_bytes(), value));
            select_parent(|| Ok(rows.next()), &stored_pre, Some(&stored_post), true)
        };
        assert_eq!(
            select_legacy(legacy_rows.clone()).unwrap().call,
            format!("{}\n", legacy_rows[2]).into_bytes()
        );
        assert_eq!(
            stored_native_record(format!("{}\n", rows[2]).as_bytes()).unwrap(),
            format!("{}\n", legacy_rows[2]).into_bytes()
        );
        let mut changed_hash = legacy_rows.clone();
        changed_hash[2]["payload"]["xavi_original_tool_input_hash"][0] =
            json!(pre.original_tool_input_hash().unwrap().as_bytes()[0] ^ 1);
        assert!(select_legacy(changed_hash).is_err());
        legacy_rows[2]["payload"]["arguments"] = json!(json!({"task_name":"other"}).to_string());
        assert!(select_legacy(legacy_rows).is_err());
        for pre in [&pre, &stored_pre] {
            for post in [&post, &stored_post] {
                for stored in [false, true] {
                    let selected = select(pre, post, stored, rows.clone()).unwrap();
                    assert_eq!(
                        String::from_utf8_lossy(&selected.call).contains("omit-this-transport"),
                        !stored
                    );
                    let mut changed = rows.clone();
                    changed[2]["payload"]["arguments"] =
                        json!(json!({"task_name":"worker", "message":"changed"}).to_string());
                    assert!(select(pre, post, stored, changed).is_err());
                }
            }
        }
    }

    #[test]
    fn case1_old_native_report_copy_omits_transport_and_preserves_final_and_original_seal() {
        for version in ["XAVI_CODEX_RETURN_SOURCE_V1", "XAVI_CODEX_CREATION_REJECTION_V1"] {
            let header = json!({"version":version,"parent":{"sha256":"original-prefix-hash"}});
            let call = json!({"type":"response_item","payload":{"type":"function_call","arguments":json!({"target":"worker","message":"opaque-transport"}).to_string()}});
            let final_row = json!({"type":"response_item","payload":{"type":"message","content":[{"type":"output_text","text":"keep final answer"}]}});
            let original = format!("{header}\n{call}\n{final_row}\n").into_bytes();
            let filtered = filtered_evidence_payload(&original).unwrap();
            let text = String::from_utf8(filtered.clone()).unwrap();
            assert!(!text.contains("opaque-transport"));
            assert!(text.contains("original-prefix-hash"));
            assert!(text.contains("keep final answer"));
            assert_eq!(filtered_evidence_payload(&filtered).unwrap(), filtered);
            assert!(String::from_utf8_lossy(&original).contains("opaque-transport"));
        }
    }

    #[test]
    fn case15_selected_prefix_rejects_rewrite_replacement_and_symlink_but_allows_later_append() {
        use std::io::Write;
        let directory = std::env::temp_dir().join(format!(
            "ody-native-prefix-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("session.jsonl");
        fs::write(&path, b"{\"v\":1}\n").unwrap();
        let mut selected = Snapshot::open(&path).unwrap();
        selected.next().unwrap();
        fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"{unrelated later partial")
            .unwrap();
        selected.seal().unwrap();
        fs::write(&path, b"{\"v\":2}\n").unwrap();
        assert!(selected.seal().is_err());
        let mut replacement = Snapshot::open(&path).unwrap();
        replacement.next().unwrap();
        fs::rename(&path, directory.join("original.jsonl")).unwrap();
        fs::write(&path, b"{\"v\":2}\n").unwrap();
        assert!(replacement.seal().is_err());
        let link = directory.join("link.jsonl");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(Snapshot::open(&link).is_err());
        assert!(session_paths(&directory).is_err());
        fs::remove_dir_all(directory).unwrap();
    }
}
