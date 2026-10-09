//! Reuse the existing boundary file only when one turn actually crosses a handoff.
use super::super::{parse_usage, text};
use super::*;
use serde_json::{Value, json};
use std::io::Write;
use ody_domain::operational_token_usage::OperationalTokenUsageTarget;
use ody_domain::project_history::CanonicalAnchorV1;
const LEGACY_FORMAT: &str = "xavi-operational-token-boundary-v1";
const FORMAT: &str = "xavi-operational-token-boundary-v2";
const BASIS: &str = "provided-turn-total";
const MAX_BOUNDARY_BYTES: u64 = 256 * 1024;
const CHILD: Error = Error::child();

/// The existing capture retains source bytes and identity until the handoff is stored.
pub struct CapturedTokenBoundary {
    entries: Vec<Value>,
    sources: Vec<(PathBuf, SourceIdentity, u64, Sha256Digest)>,
}
impl CodexRolloutTokenReader {
    /// Captures the current provided totals of the exact pending child targets.
    pub fn capture_token_boundary(
        &self,
        items: &[SelectedTokenDiscoveryItem],
    ) -> ReadResult<CapturedTokenBoundary> {
        if items.is_empty() {
            return Err(UNAVAILABLE);
        }
        let mut groups: BTreeMap<&str, Vec<&SelectedTokenDiscoveryItem>> = BTreeMap::new();
        for item in items {
            if !matches!(item.target(), OperationalTokenUsageTarget::Child { .. }) {
                return Err(CHILD);
            }
            groups.entry(target_thread(item)).or_default().push(item);
        }
        let mut entries = Vec::new();
        let mut sources = Vec::new();
        for (thread, items) in groups {
            let path = locate_exact(&self.sessions_root, thread)?;
            let (mut bytes, identity) = read_prefix(&path, None)?;
            let length =
                bytes.iter().rposition(|b| *b == b'\n').map(|i| i + 1).ok_or(UNAVAILABLE)?;
            bytes.truncate(length);
            let values = read_turns(&bytes, &items)?;
            let digest = Sha256Digest::of_payload(&bytes);
            for item in items {
                let usage = values[target_turn(item)]?;
                entries.push(json!({"target": target_json(item)?,
                    "checkpoint": {"aggregation_basis": BASIS, "cumulative_usage": usage_json(usage)},
                    "prefix": [length, digest.to_string()], "file": file_identity_json(&identity)}));
            }
            sources.push((path, identity, length as u64, digest));
        }
        Ok(CapturedTokenBoundary { entries, sources })
    }
}
impl CapturedTokenBoundary {
    /// Seals the already captured values after the existing canonical handoff readback.
    pub fn seal(
        self,
        cycle_directory: &Path,
        cycle_id: &str,
        exit: &CanonicalAnchorV1,
        entry: &CanonicalAnchorV1,
    ) -> ReadResult<()> {
        if exit.cycle_order().checked_add(1) != Some(entry.cycle_order()) {
            return Err(UNSAFE);
        }
        plain_directory(cycle_directory, UNSAFE)?;
        for (path, identity, length, digest) in &self.sources {
            let (bytes, current) = read_prefix(path, Some(*length))?;
            if !same_file(*identity, current) || Sha256Digest::of_payload(&bytes) != *digest {
                return Err(UNSAFE);
            }
        }
        let bytes = serde_json::to_vec(&json!({"schema": FORMAT, "aggregation_basis": BASIS,
            "cycle_id": cycle_id, "exit": anchor_json(exit), "entry": anchor_json(entry), "items": self.entries}))
            .map_err(|_| UNSAFE)?;
        if bytes.len() as u64 > MAX_BOUNDARY_BYTES {
            return Err(UNSAFE);
        }
        File::options()
            .write(true)
            .create_new(true)
            .open(boundary_path(cycle_directory, entry))
            .and_then(|mut file| file.write_all(&bytes).and_then(|()| file.sync_all()))
            .map_err(|_| UNAVAILABLE)
    }
}
fn boundary_path(directory: &Path, entry: &CanonicalAnchorV1) -> PathBuf {
    directory.join(format!("operational-token-boundary-{}.json", entry.envelope_hash()))
}
pub(super) fn read_boundary(
    directory: &Path,
    cycle_id: &str,
    exit: &CanonicalAnchorV1,
    entry: &CanonicalAnchorV1,
) -> ReadResult<Value> {
    plain_directory(directory, UNSAFE)?;
    let path = boundary_path(directory, entry);
    if unsafe_metadata(&path)?.len() > MAX_BOUNDARY_BYTES {
        return Err(UNSAFE);
    }
    let (bytes, _) = read_stable(&path)?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| UNSAFE)?;
    if !matches!(text(&value, "schema"), Some(FORMAT | LEGACY_FORMAT))
        || text(&value, "cycle_id") != Some(cycle_id)
        || value.get("exit") != Some(&anchor_json(exit))
        || value.get("entry") != Some(&anchor_json(entry))
        || exit.cycle_order().checked_add(1) != Some(entry.cycle_order())
    {
        return Err(UNSAFE);
    }
    Ok(value)
}

pub(super) fn value_at_boundary(
    boundary: &Value,
    item: &SelectedTokenDiscoveryItem,
    bytes: &[u8],
    identity: SourceIdentity,
) -> ReadResult<OperationalTokenUsage> {
    let target = target_json(item)?;
    let matches = boundary
        .get("items")
        .and_then(Value::as_array)
        .ok_or(UNSAFE)?
        .iter()
        .filter(|entry| entry.get("target") == Some(&target))
        .collect::<Vec<_>>();
    let [entry] = matches.as_slice() else {
        return Err(AMBIGUOUS);
    };
    if entry.get("file") != Some(&file_identity_json(&identity)) {
        return Err(UNSAFE);
    }
    let prefix =
        entry.get("prefix").and_then(Value::as_array).filter(|v| v.len() == 2).ok_or(UNSAFE)?;
    let length = usize::try_from(prefix[0].as_u64().ok_or(UNSAFE)?).map_err(|_| UNSAFE)?;
    let bytes = bytes.get(..length).ok_or(UNSAFE)?;
    if prefix[1].as_str() != Some(Sha256Digest::of_payload(bytes).to_string().as_str()) {
        return Err(UNSAFE);
    }
    let usage = read_turns(bytes, &[item])?[target_turn(item)]?;
    let checkpoint = entry.get("checkpoint").ok_or(UNSAFE)?;
    if text(boundary, "aggregation_basis") == Some(BASIS) {
        if checkpoint.get("cumulative_usage") != Some(&usage_json(usage)) {
            return Err(UNSAFE);
        }
    } else {
        // Historical checkpoints used thread totals. Validate that stored value at its original
        // prefix, then select the provided turn total from that same prefix for the difference.
        let (ordinal, stored) = if checkpoint.is_array() {
            (checkpoint.get(0).and_then(Value::as_u64), checkpoint.get(3))
        } else {
            (
                checkpoint.get("usage_record_ordinal").and_then(Value::as_u64),
                checkpoint.get("cumulative_usage"),
            )
        };
        let ordinal = ordinal.ok_or(UNSAFE)?;
        let mut matched = false;
        for line in bytes.split(|b| *b == b'\n').filter(|line| !line.is_empty()) {
            let record: Value = serde_json::from_slice(line).map_err(|_| UNSAFE)?;
            if record.get("ordinal").and_then(Value::as_u64) != Some(ordinal) {
                continue;
            }
            let body = record.get("payload").ok_or(UNSAFE)?;
            let value = match text(boundary, "aggregation_basis") {
                Some("response-usage-including-compaction") => body
                    .get("thread_token_usage")
                    .or_else(|| body.pointer("/latest_token_usage_record/thread_token_usage")),
                Some("legacy-token-count") | None => body.pointer("/info/total_token_usage"),
                _ => return Err(UNSAFE),
            }
            .ok_or(UNSAFE)?;
            matched = stored == Some(&usage_json(parse_usage(value)?));
        }
        if !matched {
            return Err(UNSAFE);
        }
    }
    Ok(usage)
}
fn usage_json(usage: OperationalTokenUsage) -> Value {
    json!([
        usage.input(),
        usage.cached_input(),
        usage.cache_write_input(),
        usage.output(),
        usage.reasoning_output(),
        usage.total()
    ])
}

pub(super) fn target_json(item: &SelectedTokenDiscoveryItem) -> ReadResult<Value> {
    if let OperationalTokenUsageTarget::Root { runtime_session_id, runtime_turn_id } = item.target()
    {
        return Ok(json!([runtime_session_id, runtime_turn_id]));
    }
    let OperationalTokenUsageTarget::Child {
        root_runtime_session_id,
        runtime_agent_id,
        child_runtime_turn_id,
        logical_task_name,
    } = item.target()
    else {
        return Err(CHILD);
    };
    Ok(json!([
        root_runtime_session_id,
        runtime_agent_id,
        child_runtime_turn_id,
        logical_task_name,
        item.expected_parent_root_turn_id().ok_or(CHILD)?
    ]))
}

fn anchor_json(anchor: &CanonicalAnchorV1) -> Value {
    json!([
        anchor.record_id(),
        anchor.cycle_order(),
        anchor.envelope_hash().to_string(),
        anchor.after_state_hash().to_string(),
        anchor.prefix_digest_version(),
        anchor.prefix_digest().to_string()
    ])
}

fn file_identity_json(identity: &SourceIdentity) -> Value {
    #[cfg(unix)]
    {
        json!([identity.device, identity.inode])
    }
    #[cfg(not(unix))]
    {
        let _ = identity;
        Value::Null
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ody_application::ports::token_ledger_reader::SegmentTokenRange;
    #[test]
    fn saved_child_total_splits_once_and_missing_boundary_is_local() {
        struct Temp(PathBuf);
        impl Drop for Temp {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let root = Temp(std::env::temp_dir().join(format!(
            "case17-boundary-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos()
        )));
        let date = root.0.join("sessions/2026/09/15");
        fs::create_dir_all(&date).unwrap();
        let thread = "10000000-0000-4000-8000-000000000001";
        let file = date.join(format!("rollout-{thread}.jsonl"));
        let record = |n| {
            json!({"type":"token_usage_record","payload":{"thread_id":thread,
            "session_id":"parent","root_turn_id":"root-turn","turn_id":"child-turn","response_id":format!("r{n}"),
            "turn_token_usage":{"input_tokens":n,"cached_input_tokens":0,"output_tokens":0,"reasoning_output_tokens":0,"total_tokens":n}}})
        };
        let meta = json!({"type":"session_meta","payload":{"id":thread,"session_id":"parent",
            "source":{"subagent":{"thread_spawn":{"parent_thread_id":"parent","agent_path":"/root/worker"}}}}});
        fs::write(&file, format!("{meta}\n{}\n", record(100))).unwrap();
        let item = SelectedTokenDiscoveryItem::new(
            OperationalTokenUsageTarget::child("parent", thread, "child-turn", "worker").unwrap(),
            Some("root-turn".into()),
        )
        .unwrap();
        let reader = CodexRolloutTokenReader::new(root.0.join("sessions")).unwrap();
        let anchor = |n| {
            let hash = Sha256Digest::of_payload(format!("a{n}").as_bytes());
            CanonicalAnchorV1::new(format!("a{n}"), n, hash, hash, 1, hash).unwrap()
        };
        let pair = (anchor(1), anchor(2));
        reader
            .capture_token_boundary(std::slice::from_ref(&item))
            .unwrap()
            .seal(&root.0, "cycle", &pair.0, &pair.1)
            .unwrap();
        File::options()
            .append(true)
            .open(&file)
            .unwrap()
            .write_all(format!("{}\n", record(175)).as_bytes())
            .unwrap();
        let read = |range| {
            reader
                .read_segment_token_attributions(&root.0, "cycle", &[(item.clone(), range)])
                .unwrap()
                .readings()[0]
                .1
        };
        let before =
            read(SegmentTokenRange::Child { start: None, end: Some(pair.clone()) }).unwrap();
        let after = read(SegmentTokenRange::Child { start: Some(pair), end: None }).unwrap();
        assert_eq!((before.total(), after.total()), (100, 75));
        assert!(
            read(SegmentTokenRange::Child { start: Some((anchor(3), anchor(4))), end: None })
                .is_err()
        );
        assert_eq!(read(SegmentTokenRange::Whole).unwrap().total(), 175);
    }
}
