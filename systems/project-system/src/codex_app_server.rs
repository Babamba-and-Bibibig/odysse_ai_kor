//! Read-only access to Codex's public App Server turn items.
//! No thread is started, resumed, subscribed, or modified by this adapter.

use serde_json::{Value, json};
use std::error::Error;
use std::path::Path;

/// Transport or provider-contract failure; never a workflow decision.
pub type CodexActivityReadResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

/// Measured read traffic, without provider token or billing estimates.
#[derive(Clone,Debug,Default,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodexReadMetrics {
    /// Sent JSON-RPC requests, including initialize; notifications are excluded.
    pub rpc_count:u64,
    /// Received WebSocket message payload bytes, excluding frame/transport headers.
    pub received_payload_bytes:u64,
    /// Valid activity item pages received.
    pub item_pages:u64,
    /// True only after an explicit method-not-found response selected the fallback.
    pub full_thread_fallback:bool,
}

/// Typed transport failure; callers never classify workflow outcomes by text.
#[derive(Debug)]
pub struct CodexReadFailure {
    /// Actual transport boundary where failure was detected.
    pub phase: &'static str,
    /// Original diagnostic, not authority or a success value.
    pub cause: String,
    /// Exact JSON-RPC code when supplied.
    pub rpc_code: Option<i64>,
    /// Whether another read may help within the original budget.
    pub retryable: bool,
    /// Malformed protocol evidence must not authorize new effects.
    pub invalid_evidence: bool,
}
impl std::fmt::Display for CodexReadFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(&self.cause) }
}
impl Error for CodexReadFailure {}

#[cfg(unix)]
fn wire_failure(phase: &'static str, error: tungstenite::Error) -> Box<dyn Error + Send + Sync> {
    let retryable = matches!(&error, tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed)
        || matches!(&error, tungstenite::Error::Io(io) if io.kind() != std::io::ErrorKind::PermissionDenied);
    let invalid_evidence = matches!(&error, tungstenite::Error::Protocol(_) | tungstenite::Error::Utf8(_));
    Box::new(CodexReadFailure { phase, cause: error.to_string(), rpc_code: None, retryable, invalid_evidence })
}

/// Reads the requested turn through the existing local Codex daemon.
///
/// # Errors
/// Returns an error if the host, thread, turn, or public response is unavailable.
pub fn read_turn(thread_id: &str, turn_id: &str) -> CodexActivityReadResult<Vec<Value>> {
    let home = std::env::var_os("CODEX_HOME")
        .filter(|value| !value.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| Path::new(&home).join(".codex")))
        .ok_or("Codex home is unavailable for activity collection")?;
    read_turn_from_socket(
        &home.join("app-server-control/app-server-control.sock"),
        thread_id,
        turn_id,
    )
}

/// Reads the public root work chain without resuming a thread or starting a turn.
/// Keeps only fields used for identity/continuity; prompt and reasoning bodies are not copied.
#[cfg(unix)]
pub fn read_root_turn_history(thread_id: &str, previous_turn: &str) -> CodexActivityReadResult<Value> {
    let home = std::env::var_os("CODEX_HOME").filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|v| Path::new(&v).join(".codex")))
        .ok_or("Codex home is unavailable")?;
    let response = read_thread_from_socket(&home.join("app-server-control/app-server-control.sock"), thread_id)?;
    root_turn_history(&response, thread_id, previous_turn)
}

#[cfg(not(unix))]
pub fn read_root_turn_history(_thread_id: &str, _previous_turn: &str) -> CodexActivityReadResult<Value> {
    Err("Codex root continuity requires the local Unix App Server transport".into())
}

/// Selects original public fields, preserving order and explicit missing fields.
pub fn root_turn_history(response: &Value, thread_id: &str, previous_turn: &str) -> CodexActivityReadResult<Value> {
    let thread = &response["thread"];
    if thread["id"].as_str() != Some(thread_id) { return Err("root history belongs to another thread".into()); }
    let turns = thread["turns"].as_array().ok_or("root history lacks turns")?;
    let mut matches = turns.iter().enumerate().filter(|(_, t)| t["id"] == previous_turn);
    let (start, _) = matches.next().ok_or("root history lacks the current formal turn")?;
    if matches.next().is_some() { return Err("root history repeats the current formal turn".into()); }
    let mut selected = serde_json::Map::new();
    for key in ["id", "sessionId", "parentThreadId", "source", "status", "cwd"] {
        if let Some(value) = thread.get(key) { selected.insert(key.into(), value.clone()); }
    }
    let mut chain = Vec::new();
    for turn in &turns[start..] {
        if turn.get("itemsView").is_some_and(|view| view != "full") {
            return Err("root history requires full turn items, not a display summary".into());
        }
        let items = turn["items"].as_array().ok_or("root history lacks loaded turn items")?;
        let items = items.iter().map(|item| json!({"id":item["id"], "type":item["type"]})).collect::<Vec<_>>();
        let mut selected_turn = json!({"id":turn["id"], "rootTurnId":turn["rootTurnId"], "status":turn["status"], "items":items});
        if let Some(view) = turn.get("itemsView") {
            selected_turn["itemsView"] = view.clone();
        }
        chain.push(selected_turn);
    }
    selected.insert("turns".into(), Value::Array(chain));
    Ok(Value::Object(selected))
}

/// Uses the public Unix WebSocket transport and selects one exact thread and turn.
/// User messages are retained as admission boundaries alongside visible assistant/web items.
///
/// # Errors
/// Rejects connection, JSON-RPC, identity, and item-shape failures.
#[cfg(unix)]
pub fn read_turn_from_socket(
    path: &Path,
    thread_id: &str,
    turn_id: &str,
) -> CodexActivityReadResult<Vec<Value>> {
    select_turn_items(&read_thread_from_socket(path, thread_id)?, thread_id, turn_id)
}

/// Reads stored public thread state without loading or resuming it.
#[cfg(unix)]
pub fn read_thread_from_socket(path: &Path, thread_id: &str) -> CodexActivityReadResult<Value> {
    read_thread_measured(path,thread_id,&mut CodexReadMetrics::default())
}

/// Reads one complete authority snapshot; metrics survive even a failed request.
#[cfg(unix)]
pub fn read_thread_measured(path:&Path,thread_id:&str,metrics:&mut CodexReadMetrics)->CodexActivityReadResult<Value> {
    if thread_id.trim().is_empty(){return Err("thread read requires an exact identity".into());}
    let mut session=ReadSession::connect(path,metrics)?;
    let result=session.rpc("thread/read",json!({"threadId":thread_id,"includeTurns":true}))?;
    if result["thread"]["id"].as_str()!=Some(thread_id){return Err("Codex response belongs to another thread".into());}
    Ok(result)
}

#[cfg(unix)]
struct ReadSession<'a> {
    socket:tungstenite::WebSocket<std::os::unix::net::UnixStream>,
    metrics:&'a mut CodexReadMetrics,
    next_id:u64,
}
#[cfg(unix)]
impl<'a> ReadSession<'a> {
    fn connect(path:&Path,metrics:&'a mut CodexReadMetrics)->CodexActivityReadResult<Self> {
    use std::os::unix::net::UnixStream;
    use tungstenite::{Message, client::client_with_config, protocol::WebSocketConfig};

    let stream = UnixStream::connect(path).map_err(|error| CodexReadFailure {
        phase: "connect", cause: error.to_string(), rpc_code: None,
        retryable: error.kind() != std::io::ErrorKind::PermissionDenied, invalid_evidence: false,
    })?;
    let config = WebSocketConfig::default().max_message_size(None).max_frame_size(None);
    let (mut socket, _) = client_with_config("ws://localhost/", stream, Some(config)).map_err(|error| match error {
        tungstenite::HandshakeError::Failure(error) => wire_failure("handshake", error),
        error => Box::new(CodexReadFailure { phase:"handshake", cause:error.to_string(), rpc_code:None,
            retryable:true, invalid_evidence:false }) as Box<dyn Error + Send + Sync>,
    })?;
    let initialize = json!({"id":1,"method":"initialize","params":{
        "clientInfo":{"name":"ody_activity_trace","version":env!("CARGO_PKG_VERSION")},
        "capabilities":{"experimentalApi":true}
    }});
    socket.send(Message::Text(initialize.to_string().into())).map_err(|error| wire_failure("initialize", error))?;
    metrics.rpc_count+=1;
    read_response(&mut socket, 1,metrics)?;
    socket.send(Message::Text(json!({"method":"initialized"}).to_string().into())).map_err(|error| wire_failure("initialize", error))?;
    Ok(Self{socket,metrics,next_id:2})
    }
    fn rpc(&mut self,method:&str,params:Value)->CodexActivityReadResult<Value> {
        let id=self.next_id;self.next_id+=1;
        self.socket.send(tungstenite::Message::Text(json!({"id":id,"method":method,"params":params}).to_string().into()))
            .map_err(|error|wire_failure("request",error))?;
        self.metrics.rpc_count+=1;
        read_response(&mut self.socket,id,self.metrics)
    }
    // Drop closes only this read socket. Never wait for a close handshake or
    // unsubscribe/unload the user's thread.
}

/// Reads all pages of one exact turn. Only method-not-found permits a full-thread
/// fallback within this same helper/attempt deadline. Pages are observations, not
/// an atomic authority snapshot.
#[cfg(unix)]
pub fn read_activity_measured(path:&Path,thread_id:&str,turn_id:&str,metrics:&mut CodexReadMetrics)->CodexActivityReadResult<Vec<Value>> {
    if thread_id.trim().is_empty() || turn_id.trim().is_empty(){return Err("activity read requires an exact thread and turn".into());}
    let mut session=ReadSession::connect(path,metrics)?;
    let metadata=session.rpc("thread/read",json!({"threadId":thread_id,"includeTurns":false}))?;
    if metadata["thread"]["id"].as_str()!=Some(thread_id){return Err("activity metadata belongs to another thread".into());}
    let mut cursor:Option<String>=None;
    let mut cursors=std::collections::BTreeSet::new();
    let mut versions=std::collections::BTreeSet::new();
    let mut items=Vec::new();
    loop {
        let mut response=match session.rpc("thread/items/list",json!({"threadId":thread_id,"turnId":turn_id,"sortDirection":"asc","limit":100,"cursor":cursor})) {
            Ok(response)=>response,
            Err(error) if error.downcast_ref::<CodexReadFailure>().is_some_and(|e|e.rpc_code==Some(-32601))=>{
                session.metrics.full_thread_fallback=true;
                let result=session.rpc("thread/read",json!({"threadId":thread_id,"includeTurns":true}))?;
                return select_turn_items(&result,thread_id,turn_id);
            }
            Err(error)=>return Err(error),
        };
        let next=match response.get("nextCursor") {
            None|Some(Value::Null)=>None,
            Some(Value::String(value)) if !value.trim().is_empty()=>Some(value.clone()),
            _=>return Err("activity page has an invalid next cursor".into()),
        };
        let entries=response["data"].as_array_mut().ok_or("activity page lacks data")?;
        if entries.is_empty() && next.is_some(){return Err("activity page is empty but claims a later page".into());}
        for mut entry in entries.drain(..) {
            if entry["turnId"].as_str()!=Some(turn_id){return Err("activity page item belongs to another turn".into());}
            let item=entry["item"].take();
            let id=item["id"].as_str().filter(|id|!id.trim().is_empty()).ok_or("activity page item lacks identity")?;
            let version=ody_domain::canonical_evidence::Sha256Digest::of_payload(&serde_json::to_vec(&item)?).to_string();
            if !versions.insert((id.to_owned(),version)){return Err("activity pages repeat the same item version".into());}
            if visible_activity_item(&item)? {items.push(item);}
        }
        session.metrics.item_pages+=1;
        let Some(next)=next else{break};
        if !cursors.insert(next.clone()){return Err("activity page cursor repeated".into());}
        cursor=Some(next);
    }
    Ok(items)
}

/// The installed hook dispatcher currently requires Unix process replacement.
///
/// # Errors
/// Always reports that the local Unix transport is unavailable on this platform.
#[cfg(not(unix))]
pub fn read_turn_from_socket(
    _path: &Path,
    _thread_id: &str,
    _turn_id: &str,
) -> CodexActivityReadResult<Vec<Value>> {
    Err("Codex activity collection requires the local Unix App Server transport".into())
}

#[cfg(unix)]
fn read_response(
    socket: &mut tungstenite::WebSocket<std::os::unix::net::UnixStream>,
    id: u64,
    metrics:&mut CodexReadMetrics,
) -> CodexActivityReadResult<Value> {
    loop {
        let message=socket.read().map_err(|error| wire_failure(if id == 1 { "initialize" } else { "read" }, error))?;
        metrics.received_payload_bytes=metrics.received_payload_bytes.saturating_add(message.len() as u64);
        match message {
            tungstenite::Message::Text(text) => {
                let message: Value = serde_json::from_str(&text).map_err(|error| CodexReadFailure {
                    phase: "read", cause: error.to_string(), rpc_code: None, retryable: false, invalid_evidence: true,
                })?;
                if message.get("id").and_then(Value::as_u64) != Some(id) {
                    continue;
                }
                if let Some(error) = message.get("error") {
                    let code = error.get("code").and_then(Value::as_i64);
                    return Err(Box::new(CodexReadFailure {
                        phase: if id == 1 { "initialize" } else { "read" },
                        cause: format!("Codex activity read failed: {error}"), rpc_code: code,
                        retryable: code == Some(-32001), invalid_evidence: false,
                    }));
                }
                return message
                    .get("result")
                    .cloned()
                    .ok_or_else(|| "Codex activity response lacks result".into());
            }
            tungstenite::Message::Close(_) => return Err(Box::new(CodexReadFailure {
                phase:"read", cause:"Codex activity connection closed".into(), rpc_code:None,
                retryable:true, invalid_evidence:false,
            })),
            tungstenite::Message::Ping(_) => socket.flush().map_err(|error| wire_failure("read", error))?,
            _ => {}
        }
    }
}

/// Selects visible items with exact turn identity and admission boundaries.
pub fn select_turn_items(
    result: &Value,
    thread_id: &str,
    turn_id: &str,
) -> CodexActivityReadResult<Vec<Value>> {
    let thread = &result["thread"];
    if thread["id"].as_str() != Some(thread_id) {
        return Err("Codex activity response belongs to another thread".into());
    }
    let turns = thread["turns"].as_array().ok_or("Codex activity response lacks turns")?;
    let mut matching = turns.iter().filter(|turn| turn["id"].as_str() == Some(turn_id));
    let turn =
        matching.next().ok_or("Codex activity turn is not available in the host snapshot")?;
    if matching.next().is_some() {
        return Err("Codex activity response repeats the requested turn".into());
    }
    if turn.get("itemsView").is_some_and(|view|view!="full"){return Err("activity turn items are not fully loaded".into());}
    let items = turn["items"].as_array().ok_or("Codex activity turn lacks items")?;
    let mut selected = Vec::new();
    for item in items {
        if visible_activity_item(item)? {selected.push(item.clone());}
    }
    Ok(selected)
}

fn visible_activity_item(item:&Value)->CodexActivityReadResult<bool> {
    let kind=item["type"].as_str().ok_or("Codex activity item lacks its type")?;
    if !matches!(kind,"userMessage"|"agentMessage"|"webSearch"){return Ok(false);}
    if item["id"].as_str().is_none_or(|id|id.trim().is_empty())
        || kind=="agentMessage" && !item["text"].is_string()
        || kind=="webSearch" && !item["query"].is_string()
        || kind=="userMessage" && !item["content"].is_array()
    {return Err("Codex activity item lacks its provider identity or content".into());}
    Ok(true)
}

/// Removes opaque ciphertext from newly selected public activity copies. Plaintext
/// messages are retained; this never rewrites an existing evidence envelope.
pub fn redact_activity_ciphertext(value:&mut Value) {
    match value {
        Value::Object(object)=>{object.remove("encrypted_content");for child in object.values_mut(){redact_activity_ciphertext(child);}},
        Value::Array(values)=>for child in values{redact_activity_ciphertext(child);},
        _=>{},
    }
}


/// A read-only host observation, not permission, completion, or cancellation authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerTurnObservation {
    /// Exact original interruption/failure evidence; tool effects remain unresolved.
    Interrupted(Vec<u8>),
    /// The exact latest worker turn is active and waiting for a host approval.
    WaitingOnApproval,
    /// The exact latest turn is active/inProgress; this does not prove tool execution.
    Running,
}

/// Observes the exact worker at the existing recovery boundary without starting a turn.
pub fn read_worker_turn(
    thread_id: &str,
    parent_id: &str,
    turn_id: &str,
) -> CodexActivityReadResult<Option<WorkerTurnObservation>> {
    let home = std::env::var_os("CODEX_HOME")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|v| Path::new(&v).join(".codex")))
        .ok_or("Codex home is unavailable")?;
    let result = read_thread_from_socket(
        &home.join("app-server-control/app-server-control.sock"),
        thread_id,
    )?;
    select_worker_turn(&result, thread_id, parent_id, turn_id)
}

/// Observes one exact interrupted or failed worker turn, without proving tool completion.
pub fn read_interrupted_turn(
    thread_id: &str,
    parent_id: &str,
    turn_id: &str,
) -> CodexActivityReadResult<Option<Vec<u8>>> {
    Ok(match read_worker_turn(thread_id, parent_id, turn_id)? {
        Some(WorkerTurnObservation::Interrupted(evidence)) => Some(evidence),
        _ => None,
    })
}

/// Keeps an observed active turn distinct from approval waiting and unknown state.
pub fn select_worker_turn(
    result: &Value,
    thread_id: &str,
    parent_id: &str,
    turn_id: &str,
) -> CodexActivityReadResult<Option<WorkerTurnObservation>> {
    // Reuse the original parent/worker validation and interruption selector.
    if let Some(evidence) = select_interrupted_turn(result, thread_id, parent_id, turn_id)? {
        return Ok(Some(WorkerTurnObservation::Interrupted(evidence)));
    }
    let thread = &result["thread"];
    if thread["status"]["type"] != "active" {
        return Ok(None);
    }
    let turns = thread["turns"].as_array().ok_or("worker snapshot lacks turns")?;
    let matching = turns.iter().enumerate()
        .filter(|(_, turn)| turn["id"].as_str() == Some(turn_id)).collect::<Vec<_>>();
    let [(index, turn)] = matching.as_slice() else {
        return Err("active worker turn is absent or ambiguous".into());
    };
    if *index + 1 != turns.len() || turn["status"] != "inProgress" {
        return Ok(None);
    }
    let flags = thread["status"]["activeFlags"].as_array()
        .ok_or("active worker snapshot lacks its flags")?;
    Ok(Some(if flags.iter().any(|flag| flag == "waitingOnApproval") {
        WorkerTurnObservation::WaitingOnApproval
    } else {
        WorkerTurnObservation::Running
    }))
}

/// Selects public identity and terminal failure/interruption fields from a provider response.
pub fn select_interrupted_turn(
    result: &Value,
    thread_id: &str,
    parent_id: &str,
    turn_id: &str,
) -> CodexActivityReadResult<Option<Vec<u8>>> {
    let thread = &result["thread"];
    if thread["id"].as_str() != Some(thread_id)
        || thread["parentThreadId"].as_str() != Some(parent_id)
        || thread.pointer("/source/subAgent/thread_spawn/parent_thread_id").and_then(Value::as_str)
            != Some(parent_id)
    {
        return Err("interrupted worker differs from its original parent and identity".into());
    }
    if !matches!(thread["status"]["type"].as_str(), Some("notLoaded" | "idle" | "systemError")) {
        return Ok(None);
    }
    let turns = thread["turns"].as_array().ok_or("worker snapshot lacks turns")?;
    let matching = turns
        .iter()
        .enumerate()
        .filter(|(_, t)| t["id"].as_str() == Some(turn_id))
        .collect::<Vec<_>>();
    let [(index, turn)] = matching.as_slice() else {
        return Err("interrupted turn is absent or ambiguous".into());
    };
    let stopped = match turn["status"].as_str() {
        Some("interrupted") => thread["status"]["type"] != "systemError",
        Some("failed") => true,
        _ => false,
    };
    if *index + 1 != turns.len() || !stopped {
        return Ok(None);
    }
    let mut observed = (*turn).clone();
    observed.as_object_mut().ok_or("invalid turn shape")?.remove("items");
    Ok(Some(serde_json::to_vec(&json!({
        "version":"XAVI_CODEX_INTERRUPTION_V1", "method":"thread/read",
        "thread":{"id":thread["id"],"parentThreadId":thread["parentThreadId"],
            "source":thread["source"],"status":thread["status"]}, "turn":observed
    }))?))
}

#[cfg(not(unix))]
pub fn read_thread_from_socket(_path: &Path, _thread_id: &str) -> CodexActivityReadResult<Value> {
    Err("Codex thread reads require the local Unix App Server transport".into())
}

/// The public read helper is supported only on the installed Unix transport.
#[cfg(not(unix))]
pub fn read_thread_measured(_path:&Path,_thread_id:&str,_metrics:&mut CodexReadMetrics)->CodexActivityReadResult<Value> {
    Err("Codex thread reads require the local Unix App Server transport".into())
}

/// The public read helper is supported only on the installed Unix transport.
#[cfg(not(unix))]
pub fn read_activity_measured(_path:&Path,_thread_id:&str,_turn_id:&str,_metrics:&mut CodexReadMetrics)->CodexActivityReadResult<Vec<Value>> {
    Err("Codex activity reads require the local Unix App Server transport".into())
}
