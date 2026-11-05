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
    let call = pre.delegated_dispatch().ok_or("missing original spawn")?;
    let result = post.delegated_dispatch_result().ok_or("missing original spawn result")?;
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
        return Err("multiple child sessions match the original selected spawn".into());
    }
    let (mut child, meta_raw, meta) = children.pop().ok_or("missing child selection")?;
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
                return Err("retained native record is truncated".into());
            }
            Ok((raw.to_vec(), serde_json::from_slice::<Value>(raw)?))
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter();
    let (first_raw, mut manifest) = lines.next().ok_or("empty retained native source")?;
    let retained_stop = if manifest["hook_event_name"] == "SubagentStop" {
        manifest = lines.next().ok_or("retained Stop has no completed native source")?.1;
        Some(CodexHookInput::parse(&first_raw)?)
    } else {
        None
    };
    let stored_arguments = manifest["version"] == "XAVI_CODEX_RETURN_SOURCE_V2";
    if (!stored_arguments && manifest["version"] != "XAVI_CODEX_RETURN_SOURCE_V1")
        || manifest["followup"].is_null() != request.followup_pre.is_none()
    {
        return Err("retained native selection differs from its original dispatch kind".into());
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
        return Err("retained Stop has another parent session".into());
    }
    let mut selected = lines.collect::<Vec<_>>();
    let followup = if let Some(source) = request.followup_pre {
        let split = selected.len().checked_sub(4).ok_or("missing retained followup records")?;
        let mut tail = selected.split_off(split).into_iter();
        let pre = CodexHookInput::read_stored(source.payload())?;
        let post =
            request.followup_post.map(|p| CodexHookInput::read_stored(p.payload())).transpose()?;
        let parent = select_parent(|| Ok(tail.next()), &pre, post.as_ref(), stored_arguments)?;
        validate_followup_success(&parent)?;
        if tail.next().is_some() {
            return Err("extra retained followup records".into());
        }
        Some(parent)
    } else {
        None
    };
    let mut selected = selected.into_iter();
    let parent = select_parent(|| Ok(selected.next()), &pre, Some(&post), stored_arguments)?;
    let (_, meta) = selected.next().ok_or("missing retained child metadata")?;
    if !child_matches(&request, &parent, &meta)? {
        return Err("retained child differs from its original spawn".into());
    }
    let child_id = required(&meta["payload"], "id")?.to_owned();
    let child = select_child(
        request.observed_turn_id,
        || Ok(selected.next()),
        followup.as_ref().map(|p| p.call_at.as_str()),
    )?
    .ok_or("retained source has no completed child turn")?;
    if selected.next().is_some() || manifest["has_final"] != child.final_output.is_some() {
        return Err("retained completed source has changed selected records".into());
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
    let call = pre.delegated_dispatch().ok_or("creation rejection lacks original spawn Pre")?;
    if call.session_id() != injection.expected_runtime_session_id()
        || call.turn_id() != injection.expected_runtime_turn_id()
        || pre
            .tool_activity()
            .is_none_or(|t| t.kind != crate::codex_hook::activity::ToolActivityKind::Spawn)
    {
        return Err("creation rejection has another original dispatch authority".into());
    }
    let (parent, evidence) = if let Some(bytes) = retained {
        let mut lines = bytes.split_inclusive(|b| *b == b'\n');
        let manifest: Value =
            serde_json::from_slice(lines.next().ok_or("missing retained rejection manifest")?)?;
        let stored_arguments = manifest["version"] == "XAVI_CODEX_CREATION_REJECTION_V2";
        if !stored_arguments && manifest["version"] != "XAVI_CODEX_CREATION_REJECTION_V1" {
            return Err("invalid retained rejection version".into());
        }
        let parent = select_parent(
            || {
                lines
                    .next()
                    .map(|raw| {
                        if raw.last() != Some(&b'\n') {
                            return Err("truncated retained rejection".into());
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
            return Err("extra retained rejection records".into());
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
    let call = pre.delegated_dispatch().ok_or("return recovery lacks actual spawn Pre")?;
    let result =
        post.delegated_dispatch_result().ok_or("return recovery lacks actual spawn Post")?;
    if call.session_id() != injection.expected_runtime_session_id()
        || call.turn_id() != injection.expected_runtime_turn_id()
        || call.session_id() != result.session_id()
        || call.turn_id() != result.turn_id()
        || call.tool_use_id() != result.tool_use_id()
        || call.opaque_tool_input_hash() != result.opaque_tool_input_hash()
    {
        return Err("native return selection has mismatched original Pre/Post".into());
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
    let call = pre.delegated_dispatch().ok_or("selected spawn Pre is absent")?;
    let child = start.subagent_start().ok_or("selected child Start is absent")?;
    if let Some(bytes) = post_bytes {
        let post = CodexHookInput::read_stored(bytes)?;
        let result = post.delegated_dispatch_result().ok_or("selected spawn Post is absent")?;
        if result.session_id() != call.session_id()
            || result.turn_id() != call.turn_id()
            || result.tool_use_id() != call.tool_use_id()
            || result.logical_task_handle() != Some(expected_agent_path)
        {
            return Err("selected spawn Post differs from its Pre or task path".into());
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
            return Err("provider spawn activity conflicts with the selected child".into());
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
    let result = post.delegated_dispatch_result().ok_or("missing original spawn result")?;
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
            return Err("child session metadata repeated after its selected identity".into());
        }
        if kind == "event_msg" && payload["type"] == "task_started" {
            if active_turn.is_some() && selected_turn {
                return Err("selected child turn restarted before completion".into());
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
                return Err("original child turn differs from the observed Stop".into());
            }
            active_turn = Some(turn.to_owned());
            if selected_turn {
                if pending.is_some() {
                    return Err("multiple child turns follow the selected call".into());
                }
                *pending = Some(turn.to_owned());
                started_raw = Some(raw);
                last_final = None;
            }
            continue;
        }
        if kind == "event_msg" && payload["type"] == "turn_aborted" {
            if payload.get("turn_id").and_then(Value::as_str) != active_turn.as_deref() {
                return Err("interruption belongs to another child turn".into());
            }
            active_turn = None;
            selected_turn = false;
            last_final = None;
            continue;
        }
        if kind == "event_msg" && payload["type"] == "task_complete" {
            let turn = active_turn.as_deref().ok_or("completion has no original task_started")?;
            if required(payload, "turn_id")? != turn {
                return Err("completion belongs to another child turn".into());
            }
            if !selected_turn {
                active_turn = None;
                continue;
            }
            let completed_at = timestamp(&value)?.to_owned();
            if let Some((_, _, at)) = &last_final {
                if time_key(at)? > time_key(&completed_at)? {
                    return Err("completed final has an inconsistent completion time".into());
                }
            }
            return Ok(Some(ChildCompletion {
                started: started_raw.ok_or("missing child start source")?,
                final_output: last_final,
                completed: raw,
                turn_id: turn.to_owned(),
                completed_at,
                failure: payload.get("error").filter(|error| !error.is_null())
                    .map(|error| format!("original child turn failed: {error}")),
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
                        .ok_or("final answer appeared before task_started")?;
                    if payload
                        .pointer("/internal_chat_message_metadata_passthrough/turn_id")
                        .and_then(Value::as_str)
                        .is_some_and(|actual| actual != turn)
                    {
                        return Err("final answer belongs to another child turn".into());
                    }
                    let content = payload
                        .get("content")
                        .and_then(Value::as_array)
                        .ok_or("final lacks output text")?;
                    let mut exact = Vec::new();
                    for part in content {
                        if part["type"] != "output_text" {
                            return Err("unsupported selected final content type".into());
                        }
                        exact.extend_from_slice(required(part, "text")?.as_bytes());
                    }
                    last_final = Some((raw, exact, timestamp(&value)?.to_owned()));
                }
                Some("analysis" | "commentary") => {}
                _ => return Err("unknown selected assistant message phase".into()),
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
        None => Some("completed original child turn has no final answer".to_owned()),
        Some((_, payload, _)) if !injection.exact_return_matches_delegated_correlation(payload) => {
            Some("last final of the completed original child turn lacks injection correlation".to_owned())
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
    let (_, final_payload, final_at) = child.final_output.ok_or("missing selected final")?;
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
            return Err("original followup call reported failure".into());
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
    let expected = pre.tool_activity().ok_or("missing selected call Pre")?;
    let turn = pre.runtime_turn_id().ok_or("selected Pre has no parent turn")?;
    let (meta_raw, meta) = next()?.ok_or("missing parent session metadata")?;
    if meta["type"] != "session_meta" || meta["payload"]["id"] != pre.runtime_session_id() {
        return Err("parent session metadata does not match canonical spawn".into());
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
            return Err("selected native spawn call has another parent turn".into());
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
                        .ok_or("stored call input is not an object")?
                        .remove("message");
                    if arguments != expected_input {
                        return Err("stored native arguments differ from the selected Pre".into());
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
                    return Err("native spawn differs from the exact selected Pre".into());
                }
                selected_call = Some((raw, timestamp(&value)?.to_owned()));
            }
            Some("function_call_output") => {
                let (call, call_at) =
                    selected_call.ok_or("spawn result preceded its original call")?;
                let output = required(payload, "output")?;
                if let Some(post) = post {
                    let canonical: Value = serde_json::from_slice(post.raw())?;
                    if canonical["tool_response"] != Value::String(output.to_owned())
                        && canonical["tool_response"] != serde_json::from_str::<Value>(output)?
                    {
                        return Err("native selected result differs from original Post".into());
                    }
                }
                return Ok(ParentSelection {
                    meta: meta_raw,
                    started: selected_start
                        .ok_or("native parent call has no selected task_started")?,
                    call,
                    result: raw,
                    call_at,
                    result_at: timestamp(&value)?.to_owned(),
                });
            }
            _ => return Err("unknown selected native call record".into()),
        }
    }
    Err("original selected spawn call/result is absent from parent source".into())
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
            .ok_or("selected call arguments are not an object")?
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
        .ok_or_else(|| format!("selected native record lacks {key}").into())
}
fn timestamp(value: &Value) -> Result<&str> {
    let value = required(value, "timestamp")?;
    time_key(value)?;
    Ok(value)
}
fn time_key(value: &str) -> Result<(&str, u32)> {
    let utc = value.strip_suffix('Z').ok_or("native timestamp is not explicit UTC")?;
    let (seconds, fraction) = utc.split_once('.').unwrap_or((utc, ""));
    if seconds.len() != 19
        || !seconds.is_ascii()
        || fraction.len() > 9
        || !fraction.bytes().all(|v| v.is_ascii_digit())
    {
        return Err("unsupported native timestamp".into());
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
        _ => Err("original parent session file is missing or ambiguous".into()),
    }
}
fn session_paths(root: &Path) -> Result<Vec<PathBuf>> {
    fn visit(path: &Path, depth: usize, paths: &mut Vec<PathBuf>) -> Result<()> {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() {
            return Err("session discovery encountered a symlink".into());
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
            return Err("native source is not an ordinary file".into());
        }
        let file = File::open(path)?;
        let opened = file.metadata()?;
        if opened.dev() != metadata.dev() || opened.ino() != metadata.ino() {
            return Err("native source changed while opening".into());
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
            return Err("native selected JSONL record is truncated".into());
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
            return Err("native selected file identity changed".into());
        }
        let file = self.reader.get_mut();
        file.seek(SeekFrom::Start(0))?;
        let mut readback = vec![0; self.prefix.len()];
        file.read_exact(&mut readback)?;
        if readback != self.prefix {
            return Err("native selected prefix changed during verification".into());
        }
        Ok(json!({"path":self.path,"device":self.dev,"inode":self.ino,"bytes":self.prefix.len(),
            "sha256":Sha256Digest::of_payload(&self.prefix).to_string()}))
    }
}
