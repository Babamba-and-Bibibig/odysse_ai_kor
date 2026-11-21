//! App Server observations use cycle membership, never execution authority.

use super::*;
use super::super::host_observation::{self,ObservationIdentity,ObservationRequest,ObservationPurpose};
use ody_project_system::host_observation_process::ObservationReadRequest;
use serde::{Serialize,Deserialize};

#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct CollectionScope {
    source_id:String, source_hash:String, role:String, scope_only:bool,
    unconfirmed_child:bool, admission_prompt:Option<String>,
}

#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::codex_hook_entrypoint) struct CollectionResult {
    pub status:String, pub new_items:usize, pub replayed_items:usize,
    pub item_refs:Vec<String>, pub missing_range:Option<String>, pub reason:Option<String>,
}

impl ActivityTrace {
    fn collection_target(&self,input:&CodexHookInput)->EntryResult<Option<(String,bool)>> {
        // Raw wait inputs remain recorded. Only known wait requests/expiries defer
        // supplementary collection to a substantive result or lifecycle boundary.
        // Other Pre/Permission events may have no later Post (denial, handler error,
        // cancellation), so preserve their existing visible-item collection.
        if input.user_prompt().is_some() || input.session_start().is_some() || input.subagent_start().is_some()
            || input.tool_activity().is_some_and(|tool| matches!(tool.delegated_wait_outcome(),
                Some(ody_project_system::codex_hook::activity::DelegatedWaitOutcome::Pending
                    | ody_project_system::codex_hook::activity::DelegatedWaitOutcome::TimedOut))) {
            return Ok(None);
        }
        if input.runtime_turn_id().is_none(){return Ok(None);}
        let unconfirmed_child =
            self.role == CanonicalRole::Orchestra && input.observed_runtime_agent_id().is_some();
        let thread = if unconfirmed_child {
            let agent = input.observed_runtime_agent_id().ok_or("관측된 하위 에이전트가 없습니다")?;
            let rows = ody_application::services::raw_evidence_read_service::RawEvidenceReadService::new(
                ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader::open_read_only(&self.path)?,
            ).list_cycle_kind(&self.cycle,"SubagentStart")?;
            let observed_start =
                rows.iter().filter(|row| row.kind_raw == "SubagentStart").any(|row| {
                    CodexHookInput::read_stored(row.body.as_bytes()).ok().is_some_and(|start| {
                        start.subagent_start().is_some_and(|start| {
                            start.session_id() == input.runtime_session_id()
                                && start.agent_id() == agent
                        })
                    })
                });
            if !observed_start {
                return Err(
                    "하위 에이전트 활동에 수신된 Start나 검증된 하위 스레드 결속이 없습니다".into(),
                );
            }
            agent
        } else if self.role == CanonicalRole::Orchestra {
            input.runtime_session_id()
        } else {
            self.actor
                .runtime()
                .runtime_agent_id()
                .value()
                .ok_or("정식 하위 에이전트 활동에 관측된 Codex 스레드가 없습니다")?
        };
        Ok(Some((thread.to_owned(),unconfirmed_child)))
    }

    fn collection_scope(&self,unconfirmed_child:bool)->CollectionScope {
        CollectionScope{source_id:self.actor.record_id().to_owned(),source_hash:self.actor.envelope_hash().to_string(),
            role:if unconfirmed_child{"Unconfirmed".into()}else{self.observed_role_name()},
            scope_only:self.scope_only,unconfirmed_child,
            admission_prompt:if self.role==CanonicalRole::Orchestra && !unconfirmed_child{self.admission_prompt.clone()}else{None}}
    }

    /// The control lane produces the only collection request. It performs no host IO.
    pub(in crate::codex_hook_entrypoint) fn request_collection(&self,args:&[String],input:&CodexHookInput)->EntryResult<()> {
        let Some((thread,unconfirmed))=self.collection_target(input)? else{return Ok(())};
        let turn=input.runtime_turn_id().ok_or("수집에 턴 정보가 없습니다")?;
        let options=CliOptions::parse(args)?;
        let root=Path::new(options.required_non_blank("repo-root")?);
        let installation=options.required_non_blank("installation-id")?;
        let target=ProjectCodexHookManager::new(root)?.resolve_dispatch_target()?;
        if target.installation_id()!=installation{return Err("수집 설치 식별 정보가 다릅니다".into());}
        let request=ObservationRequest::new(ObservationIdentity{
            origin_id:Sha256Digest::of_payload(input.raw()).to_string(),installation_id:installation.into(),cycle_id:self.cycle.clone(),
            execution_scope:format!("activity:{thread}:{turn}"),
            read:ObservationReadRequest{version:1,purpose:ObservationPurpose::Activity,thread_id:thread,turn_id:turn.into(),
                parent_id:Some(input.runtime_session_id().into())}},input.runtime_session_id().into(),
            json!({"scope_source_id":self.actor.record_id(),"scope_source_hash":self.actor.envelope_hash().to_string()}),
            Some(serde_json::to_value(self.collection_scope(unconfirmed))?))?;
        host_observation::register_collection(root,&request)
    }
}

/// Uses the frozen original membership even after unbinding. No execution authority
/// or current association is consulted or created by this raw-only consumer.
pub(in crate::codex_hook_entrypoint) fn collect_request(root:&Path,request:&ObservationRequest,items:&[Value])->EntryResult<CollectionResult> {
    if request.identity.read.purpose!=ObservationPurpose::Activity{return Err("수집에는 활동 수집 목적이 필요합니다".into());}
    let scope:CollectionScope=serde_json::from_value(request.collection.clone().ok_or("수집 범위가 없습니다")?)?;
    let snapshot=ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(root.join(".xavi/cycles").join(&request.identity.cycle_id).join("canonical.sqlite3"),&request.identity.cycle_id)?;
    let (position,record)=snapshot.records().iter().enumerate().find(|(_,row)|row.source().record_id()==scope.source_id).ok_or("원래 수집의 소속 근거가 없습니다")?;
    let actor=record.source();
    let role=if stored_source_is_root_control_turn(snapshot.records(),position){CanonicalRole::Orchestra}else{actor.role()};
    if actor.envelope_hash().to_string()!=scope.source_hash
        || request.first_snapshot["scope_source_id"]!=scope.source_id
        || request.first_snapshot["scope_source_hash"]!=scope.source_hash
        || scope.role!=if scope.scope_only||scope.unconfirmed_child{"Unconfirmed".to_owned()}else{format!("{role:?}")}
        || request.identity.read.parent_id.as_deref()!=Some(request.session_id.as_str())
    {return Err("원래 수집의 소속 근거가 다릅니다".into());}
    Ok(collect_selected_items(&root.join(".xavi/development_trace.sqlite3"),&request.identity.cycle_id,
        &request.session_id,&request.identity.read.thread_id,&request.identity.read.turn_id,&scope,items))
}

fn collect_selected_items(path:&Path,cycle:&str,session:&str,thread:&str,turn:&str,scope:&CollectionScope,items:&[Value])->CollectionResult {
    let mut result=CollectionResult{status:"complete".into(),new_items:0,replayed_items:0,item_refs:Vec::new(),missing_range:None,reason:None};
    let save=(||->EntryResult<()>{
        // Validate admission uniqueness across every page, even for an empty read.
        let selected=items_after_admission(items,scope.admission_prompt.as_deref())?;
        let mut writer = None;
        for item in selected {
            let kind = match item["type"].as_str() {
                Some("agentMessage") => "CodexAgentMessage",
                Some("webSearch") => "CodexWebSearch",
                _ => continue,
            };
            let item_id = item["id"]
                .as_str()
                .filter(|id| !id.trim().is_empty())
                .ok_or("Codex 활동 항목에 제공자 식별 정보가 없습니다")?;
            let mut filtered=item.clone();
            ody_project_system::codex_app_server::redact_activity_ciphertext(&mut filtered);
            let body=serde_json::to_string(&filtered)?;
            let content_hash = Sha256Digest::of_payload(body.as_bytes()).to_string();
            let identity = Sha256Digest::of_payload(
                json!([cycle, thread, turn, item_id, kind, content_hash])
                    .to_string()
                    .as_bytes(),
            );
            let event_id=format!("codex-item-{identity}");
            let event = RawEvidenceInput {
                event_id: event_id.clone(),
                cycle_id: cycle.to_owned(),
                user_turn_id: Some(turn.to_owned()),
                kind: kind.to_owned(),
                role_name: scope.role.clone(),
                summary: format!("Codex {} 관측", item["type"].as_str().unwrap_or_default()),
                body,
                metadata_json: json!({
                    "producer":"codex_app_server", "source_kind":"runtime_observation",
                    "observation":"thread/read", "session_id":session,
                    "thread_id":thread, "turn_id":turn, "item_id":item_id,
                    "phase":item.get("phase"), "content_hash":content_hash,
                    "scope_source_id":scope.source_id, "authority_source_id":null,
                    "actor_status":if scope.scope_only || scope.unconfirmed_child { "scope_only" } else { "observed_member" },
                    "runtime_agent_id":if scope.unconfirmed_child || thread!=session { Some(thread) } else { None },
                })
                .to_string(),
                received_at: captured_at(),
            };
            let receipt = record_activity_reusing(path,&mut writer,event)?;
            match receipt{RawEvidenceAppend::Appended(_)=>result.new_items+=1,RawEvidenceAppend::Replayed(_)=>result.replayed_items+=1}
            result.item_refs.push(event_id);
        }
        Ok(())
    })();
    if let Err(error)=save {
        result.status=if result.item_refs.is_empty(){"uncollected"}else{"partial"}.into();
        result.missing_range=Some(format!("turn {turn}의 미확인 나머지 구간"));result.reason=Some(error.to_string());
    }
    result
}

/// Locate the first durable membership boundary for this root session, not its latest authority.
/// A start/recovery steered into an existing turn must not import that turn's ordinary prefix.
pub(super) fn root_collection_admission(
    records: &[StoredCanonicalSource],
    input: &CodexHookInput,
) -> EntryResult<Option<String>> {
    let Some((_, first)) = records.iter().enumerate().find(|(position, record)| {
        stored_source_is_root_control_turn(records, *position)
            && record.source().runtime().runtime_session_ref().value()
                == Some(input.runtime_session_id())
    }) else {
        return Ok(None);
    };
    if first.source().runtime().runtime_turn_ref().value() != input.runtime_turn_id() {
        return Ok(None);
    }
    let stored = if first.source().kind() == CanonicalSourceKind::FinalClose {
        let end = UserTerminationEvidenceV1::decode(first.source().payload())?;
        CodexHookInput::parse(end.exact_user_request())?
    } else {
        CodexHookInput::read_stored(first.source().payload())?
    };
    Ok(Some(
        stored
            .user_prompt()
            .ok_or("root 수집 경계에 사용자 입력이 없습니다")?
            .prompt()
            .to_owned(),
    ))
}

fn items_after_admission<'a>(items: &'a [Value], prompt: Option<&str>) -> EntryResult<&'a [Value]> {
    let Some(prompt) = prompt else { return Ok(items) };
    let mut matching = items.iter().enumerate().filter(|(_, item)| {
        item["type"] == "userMessage"
            && item["content"].as_array().is_some_and(|content| {
                content
                    .iter()
                    .any(|part| part["type"] == "text" && part["text"].as_str() == Some(prompt))
            })
    });
    let (position, _) =
        matching.next().ok_or("Codex 스냅샷에 정확한 작업싸이클 접수 메시지가 없습니다")?;
    if matching.next().is_some() {
        return Err("Codex 스냅샷의 작업싸이클 접수 메시지가 모호합니다".into());
    }
    Ok(&items[position + 1..])
}
