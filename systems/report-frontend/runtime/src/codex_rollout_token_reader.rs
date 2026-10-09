//! Codex-provided turn totals. Task completion and execution replay are not usage inputs.
mod response_usage;
mod source;
pub use source::{CapturedTokenBoundary, CodexRolloutTokenReader};

use response_usage::ResponseUsage;
use serde_json::Value;
use std::collections::BTreeMap;
use ody_application::ports::token_ledger_reader::{
    SelectedTokenDiscoveryItem, TokenLedgerReadError as Error, TokenLedgerReadResult as ReadResult,
};
use ody_domain::operational_token_usage::{OperationalTokenUsage, OperationalTokenUsageTarget};

fn text<'a>(value: &'a Value, field: &str) -> Option<&'a str> {
    value.get(field).and_then(Value::as_str)
}
fn parse_usage(value: &Value) -> ReadResult<OperationalTokenUsage> {
    let number = |name| value.get(name).and_then(Value::as_u64).ok_or_else(Error::token);
    OperationalTokenUsage::new(
        number("input_tokens")?,
        number("cached_input_tokens")?,
        value
            .get("cache_write_input_tokens")
            .map_or(Ok(0), |v| v.as_u64().ok_or_else(Error::token))?,
        number("output_tokens")?,
        number("reasoning_output_tokens")?,
        number("total_tokens")?,
    )
    .map_err(|_| Error::token())
}

fn target_thread(item: &SelectedTokenDiscoveryItem) -> &str {
    match item.target() {
        OperationalTokenUsageTarget::Root { runtime_session_id, .. } => runtime_session_id,
        OperationalTokenUsageTarget::Child { runtime_agent_id, .. } => runtime_agent_id,
    }
}
fn target_turn(item: &SelectedTokenDiscoveryItem) -> &str {
    match item.target() {
        OperationalTokenUsageTarget::Root { runtime_turn_id, .. } => runtime_turn_id,
        OperationalTokenUsageTarget::Child { child_runtime_turn_id, .. } => child_runtime_turn_id,
    }
}
fn target_session(item: &SelectedTokenDiscoveryItem) -> &str {
    match item.target() {
        OperationalTokenUsageTarget::Root { runtime_session_id, .. } => runtime_session_id,
        OperationalTokenUsageTarget::Child { root_runtime_session_id, .. } => {
            root_runtime_session_id
        }
    }
}

/// Read only the metadata and requested usage fields in one pass over the observed file prefix.
fn read_turns(
    bytes: &[u8],
    items: &[&SelectedTokenDiscoveryItem],
) -> ReadResult<BTreeMap<String, ReadResult<OperationalTokenUsage>>> {
    let mut observations = items
        .iter()
        .map(|item| (target_turn(item).to_owned(), ResponseUsage::default()))
        .collect::<BTreeMap<_, _>>();
    let mut metadata = None;
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        // An actively written final line is not a complete provider record yet.
        if line.last() != Some(&b'\n') {
            break;
        }
        let record: Value = match serde_json::from_slice(line) {
            Ok(value) => value,
            Err(_) => {
                let raw = String::from_utf8_lossy(line);
                if raw.contains("token_usage_record") {
                    for (turn, observation) in &mut observations {
                        if raw.contains(turn.as_str()) {
                            observation.fail(Error::token());
                        }
                    }
                }
                continue;
            }
        };
        let kind = text(&record, "type");
        let Some(body) = record.get("payload") else { continue };
        if kind == Some("session_meta") {
            if metadata.as_ref().is_some_and(|prior: &Value| {
                [
                    "/id",
                    "/session_id",
                    "/source/subagent/thread_spawn/parent_thread_id",
                    "/source/subagent/thread_spawn/agent_path",
                ]
                .iter()
                .any(|key| prior.pointer(key) != body.pointer(key))
            }) {
                return Err(Error::source_ambiguous());
            }
            metadata = Some(body.clone());
        }
        let usage = match kind {
            Some("token_usage_record") => Some(body),
            Some("compacted") => body.get("latest_token_usage_record"),
            _ => None,
        };
        let Some(usage) = usage else { continue };
        let Some(turn) = text(usage, "turn_id") else {
            for observation in observations.values_mut() {
                observation.fail(Error::token());
            }
            continue;
        };
        let Some(observation) = observations.get_mut(turn) else { continue };
        let item = items.iter().find(|item| target_turn(item) == turn).expect("선택된 턴");
        let root_turn = item.expected_parent_root_turn_id().unwrap_or(turn);
        if text(usage, "thread_id") != Some(target_thread(item))
            || text(usage, "session_id") != Some(target_session(item))
            || text(usage, "root_turn_id") != Some(root_turn)
        {
            observation.fail(Error::child());
        } else {
            observation.observe(usage);
        }
    }
    let metadata = metadata.ok_or_else(Error::source_unavailable)?;
    for item in items {
        let observation = observations.get_mut(target_turn(item)).expect("선택된 턴");
        if text(&metadata, "id") != Some(target_thread(item))
            || text(&metadata, "session_id").is_some_and(|id| id != target_session(item))
        {
            observation.fail(Error::child());
        }
        let parent = metadata.pointer("/source/subagent/thread_spawn");
        match item.target() {
            OperationalTokenUsageTarget::Root { .. } if parent.is_some() => {
                observation.fail(Error::child())
            }
            OperationalTokenUsageTarget::Child {
                root_runtime_session_id,
                logical_task_name,
                ..
            } => {
                if !parent.is_some_and(|parent| {
                    text(parent, "parent_thread_id") == Some(root_runtime_session_id)
                        && text(parent, "agent_path") == Some(format!("/root/{logical_task_name}").as_str())
                }) {
                    observation.fail(Error::child());
                }
            }
            _ => {}
        }
    }
    Ok(observations.into_iter().map(|(turn, value)| (turn, value.finish())).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn item(turn: &str) -> SelectedTokenDiscoveryItem {
        SelectedTokenDiscoveryItem::new(
            OperationalTokenUsageTarget::root("root", turn).unwrap(),
            None,
        )
        .unwrap()
    }
    fn record(turn: &str, response: &str, total: u64) -> Value {
        json!({"type":"token_usage_record", "payload":{"thread_id":"root", "session_id":"root",
            "root_turn_id":turn, "turn_id":turn, "response_id":response,
            "turn_token_usage":{"input_tokens":total,"cached_input_tokens":0,"output_tokens":0,
                "reasoning_output_tokens":0,"total_tokens":total}}})
    }
    fn bytes(records: &[Value]) -> Vec<u8> {
        let mut bytes =
            b"{\"type\":\"session_meta\",\"payload\":{\"id\":\"root\",\"source\":\"cli\"}}\n"
                .to_vec();
        for record in records {
            bytes.extend(serde_json::to_vec(record).unwrap());
            bytes.push(b'\n');
        }
        bytes
    }
    #[test]
    fn latest_provided_total_survives_open_aborted_compacted_and_partial_tail() {
        let selected = item("turn");
        let mut source = bytes(&[
            record("turn", "a", 100),
            record("turn", "b", 150),
            json!({"type":"compacted","payload":{"latest_token_usage_record":record("turn","a",100)["payload"]}}),
            json!({"type":"event_msg","payload":{"type":"turn_aborted"}}),
        ]);
        source.extend(b"{\"type\":\"token_usage_record\"");
        let values = read_turns(&source, &[&selected]).unwrap();
        assert_eq!(values["turn"].unwrap().total(), 150);
    }
    #[test]
    fn missing_or_invalid_selected_turn_does_not_erase_other_turn() {
        let good = item("good");
        let bad = item("bad");
        let missing = item("missing");
        let mut wrong = record("bad", "x", 50);
        wrong["payload"]["session_id"] = json!("different");
        let values =
            read_turns(&bytes(&[record("good", "a", 100), wrong]), &[&good, &bad, &missing])
                .unwrap();
        assert_eq!(values["good"].unwrap().total(), 100);
        assert!(values["bad"].is_err());
        assert!(values["missing"].is_err());
    }
    #[test]
    fn same_response_conflict_and_decreased_cumulative_are_unavailable() {
        let selected = item("turn");
        for records in [
            [record("turn", "a", 100), record("turn", "a", 150)],
            [record("turn", "a", 100), record("turn", "b", 50)],
        ] {
            assert!(read_turns(&bytes(&records), &[&selected]).unwrap()["turn"].is_err());
        }
    }
}
