//! App Server observations use cycle membership, never execution authority.

use super::*;

impl ActivityTrace {
    pub(in crate::codex_hook_entrypoint) fn observe_app_server(
        &self,
        input: &CodexHookInput,
        read: &mut impl FnMut(&str, &str) -> EntryResult<Vec<Value>>,
    ) -> EntryResult<Option<bool>> {
        // Raw wait inputs remain recorded. Only known wait requests/expiries defer
        // supplementary collection to a substantive result or lifecycle boundary.
        // Other Pre/Permission events may have no later Post (denial, handler error,
        // cancellation), so preserve their existing visible-item collection.
        if input.user_prompt().is_some() || input.subagent_start().is_some()
            || input.tool_activity().is_some_and(|tool| matches!(tool.delegated_wait_outcome(),
                Some(ody_project_system::codex_hook::activity::DelegatedWaitOutcome::Pending
                    | ody_project_system::codex_hook::activity::DelegatedWaitOutcome::TimedOut))) {
            return Ok(None);
        }
        let Some(turn) = input.runtime_turn_id() else { return Ok(None) };
        let unconfirmed_child =
            self.role == CanonicalRole::Orchestra && input.observed_runtime_agent_id().is_some();
        let thread = if unconfirmed_child {
            let agent = input.observed_runtime_agent_id().ok_or("missing observed child")?;
            let rows = ody_application::services::raw_evidence_read_service::RawEvidenceReadService::new(
                ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader::open_read_only(&self.path)?,
            ).list_cycle(&self.cycle)?;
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
                    "child activity has no received Start or verified child thread binding".into(),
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
                .ok_or("formal child activity lacks its observed Codex thread")?
        };
        let mut replayed = None;
        let items = read(thread, turn)?;
        if items.is_empty() {
            return Ok(None);
        }
        let selected = if self.role == CanonicalRole::Orchestra && !unconfirmed_child {
            items_after_admission(&items, self.admission_prompt.as_deref())?
        } else {
            &items
        };
        for item in selected {
            let kind = match item["type"].as_str() {
                Some("agentMessage") => "CodexAgentMessage",
                Some("webSearch") => "CodexWebSearch",
                _ => continue,
            };
            let item_id = item["id"]
                .as_str()
                .filter(|id| !id.trim().is_empty())
                .ok_or("Codex activity item has no provider identity")?;
            let filtered = ody_project_system::codex_return_source::filtered_evidence_payload(
                item.to_string().as_bytes(),
            )?;
            let body = String::from_utf8(filtered)?;
            let content_hash = Sha256Digest::of_payload(body.as_bytes()).to_string();
            let identity = Sha256Digest::of_payload(
                json!([self.cycle, thread, turn, item_id, kind, content_hash])
                    .to_string()
                    .as_bytes(),
            );
            let receipt = self.record(RawEvidenceInput {
                event_id: format!("codex-item-{identity}"),
                cycle_id: self.cycle.clone(),
                user_turn_id: Some(turn.to_owned()),
                kind: kind.to_owned(),
                role_name: if unconfirmed_child { "Unconfirmed".into() } else { self.observed_role_name() },
                summary: format!("Codex {} 관측", item["type"].as_str().unwrap_or_default()),
                body,
                metadata_json: json!({
                    "producer":"codex_app_server", "source_kind":"runtime_observation",
                    "observation":"thread/read", "session_id":input.runtime_session_id(),
                    "thread_id":thread, "turn_id":turn, "item_id":item_id,
                    "phase":item.get("phase"), "content_hash":content_hash,
                    "scope_source_id":self.actor.record_id(), "authority_source_id":null,
                    "actor_status":if self.scope_only || unconfirmed_child { "scope_only" } else { "observed_member" },
                    "runtime_agent_id":if unconfirmed_child || self.role != CanonicalRole::Orchestra { Some(thread) } else { None },
                })
                .to_string(),
                received_at: captured_at(),
            })?;
            replayed =
                Some(replayed.unwrap_or(true) && matches!(receipt, RawEvidenceAppend::Replayed(_)));
        }
        Ok(replayed)
    }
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
            .ok_or("root collection boundary lacks its user prompt")?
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
        matching.next().ok_or("Codex snapshot lacks the exact cycle admission message")?;
    if matching.next().is_some() {
        return Err("Codex snapshot has ambiguous cycle admission messages".into());
    }
    Ok(&items[position + 1..])
}
