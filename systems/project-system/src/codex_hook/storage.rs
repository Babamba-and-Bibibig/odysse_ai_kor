//! Stored transport evidence omits message bodies while preserving original call identities.
//! Live hook parsing never trusts the digests in this internal representation.

use super::activity::ToolActivityKind;
use super::{CodexHookInput, CodexHookParseError, Sha256Digest, Value};
use serde::{Deserialize, Serialize};

const FORMAT: &str = "XAVI_CODEX_HOOK_EVIDENCE_V1";

#[derive(Debug, Clone, PartialEq)]
pub(super) struct StoredIdentity {
    event_hash: Sha256Digest,
    input_hash: Sha256Digest,
    bytes: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct StoredEvidence {
    format: String,
    original_event_hash: [u8; 32],
    original_tool_input_hash: [u8; 32],
    hook: Value,
}

fn json_error(error: serde_json::Error) -> CodexHookParseError {
    CodexHookParseError::MalformedJson(error.to_string())
}

impl CodexHookInput {
    /// Reads old raw hooks or new evidence inside an already validated storage envelope.
    /// The caller must check canonical/raw integrity first; never use this for external stdin.
    /// # Errors
    /// Rejects malformed evidence, remaining transport bodies and invalid hook fields.
    pub fn read_stored(bytes: impl AsRef<[u8]>) -> Result<Self, CodexHookParseError> {
        let bytes = bytes.as_ref();
        let value: Value = serde_json::from_slice(bytes).map_err(json_error)?;
        if value.get("format").and_then(Value::as_str) != Some(FORMAT) {
            return Self::parse(bytes);
        }
        let evidence: StoredEvidence = serde_json::from_value(value).map_err(json_error)?;
        let mut input = Self::parse(serde_json::to_vec(&evidence.hook).map_err(json_error)?)?;
        let tool = input
            .tool_activity()
            .filter(|tool| is_transport(tool.kind))
            .ok_or(CodexHookParseError::InvalidField("stored_transport"))?;
        if tool.input.get("message").is_some() {
            return Err(CodexHookParseError::InvalidField("stored_transport_message"));
        }
        input.stored = Some(StoredIdentity {
            event_hash: Sha256Digest::try_from_slice(&evidence.original_event_hash)
                .map_err(|_| CodexHookParseError::InvalidField("original_event_hash"))?,
            input_hash: Sha256Digest::try_from_slice(&evidence.original_tool_input_hash)
                .map_err(|_| CodexHookParseError::InvalidField("original_tool_input_hash"))?,
            bytes: bytes.to_vec(),
        });
        Ok(input)
    }

    /// Original provider bytes identify delivery; stored bytes have their own envelope hash.
    #[must_use]
    pub fn original_event_hash(&self) -> Sha256Digest {
        self.stored.as_ref().map_or_else(|| Sha256Digest::of_payload(self.raw()), |s| s.event_hash)
    }

    /// Digest of the original parsed arguments, including the omitted transport body.
    #[must_use]
    pub fn original_tool_input_hash(&self) -> Option<Sha256Digest> {
        self.stored
            .as_ref()
            .map(|s| s.input_hash)
            .or_else(|| self.tool_activity().map(|tool| super::hash_json_value(tool.input)))
    }

    /// Preserves non-transport hooks, including public final responses, byte for byte.
    /// # Errors
    /// Returns an error if the validated hook cannot be serialized.
    pub fn storage_bytes(&self) -> Result<Vec<u8>, CodexHookParseError> {
        if let Some(stored) = &self.stored {
            return Ok(stored.bytes.clone());
        }
        let Some(tool) = self.tool_activity().filter(|tool| is_transport(tool.kind)) else {
            return Ok(self.raw().to_vec());
        };
        if tool.input.get("message").is_none() {
            return Ok(self.raw().to_vec());
        }
        let mut hook: Value = serde_json::from_slice(self.raw()).map_err(json_error)?;
        hook["tool_input"]
            .as_object_mut()
            .ok_or(CodexHookParseError::InvalidField("tool_input"))?
            .remove("message");
        serde_json::to_vec(&StoredEvidence {
            format: FORMAT.to_owned(),
            original_event_hash: *self.original_event_hash().as_bytes(),
            original_tool_input_hash: *super::hash_json_value(tool.input).as_bytes(),
            hook,
        })
        .map_err(json_error)
    }

    /// Compares one durable delivery with actual live input, preserving legacy exact replay.
    /// # Errors
    /// Rejects malformed stored evidence rather than falling back to a partial comparison.
    pub fn matches_stored(&self, bytes: &[u8]) -> Result<bool, CodexHookParseError> {
        if bytes == self.raw() {
            return Ok(true);
        }
        let stored = Self::read_stored(bytes)?;
        Ok(stored.original_event_hash() == self.original_event_hash()
            && stored.storage_bytes()? == self.storage_bytes()?)
    }
}

fn is_transport(kind: ToolActivityKind) -> bool {
    matches!(
        kind,
        ToolActivityKind::Spawn | ToolActivityKind::QueueOnly | ToolActivityKind::TriggerTurn
    )
}

/// Produces new display/copy bytes from a known hook source, without changing its source hash.
/// Non-hook plaintext (registered instructions, judgments and returns) is preserved exactly.
/// # Errors
/// Rejects malformed recognized hook evidence.
pub fn filtered_hook_payload(bytes: &[u8]) -> Result<Vec<u8>, CodexHookParseError> {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return Ok(bytes.to_vec());
    };
    if value.get("hook_event_name").is_none()
        && value.get("format").and_then(Value::as_str) != Some(FORMAT)
    {
        return Ok(bytes.to_vec());
    }
    CodexHookInput::read_stored(bytes)?.storage_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn case1_stored_hook_omits_transport_preserves_identity_and_rejects_live_envelope() {
        for name in
            ["collaborationspawn_agent", "collaborationsend_message", "collaborationfollowup_task"]
        {
            let mut value = json!({"hook_event_name":"PreToolUse","session_id":"s","turn_id":"t","tool_name":name,"tool_use_id":"call","tool_input":{"message":"transport-only-secret"}});
            let target_field =
                if name == "collaborationspawn_agent" { "task_name" } else { "target" };
            value["tool_input"][target_field] = json!("worker");
            let original = serde_json::to_vec(&value).unwrap();
            let live = CodexHookInput::parse(&original).unwrap();
            let bytes = live.storage_bytes().unwrap();
            assert!(!String::from_utf8_lossy(&bytes).contains("transport-only-secret"));
            let stored = CodexHookInput::read_stored(&bytes).unwrap();
            assert_eq!(stored.original_event_hash(), Sha256Digest::of_payload(&original));
            assert_eq!(
                stored.original_tool_input_hash(),
                Some(Sha256Digest::of_payload(value["tool_input"].to_string().as_bytes()))
            );
            assert_eq!(stored.tool_activity().unwrap().input[target_field], "worker");
            assert_eq!(stored.storage_bytes().unwrap(), bytes);
            assert!(live.matches_stored(&original).unwrap());
            assert!(live.matches_stored(&bytes).unwrap());
            assert!(CodexHookInput::parse(&bytes).is_err());
            value["tool_input"]["message"] = json!("different-call-body");
            assert!(
                !CodexHookInput::parse(serde_json::to_vec(&value).unwrap())
                    .unwrap()
                    .matches_stored(&bytes)
                    .unwrap()
            );
            value["hook_event_name"] = json!("PostToolUse");
            value["tool_response"] = json!({"ok":true});
            let post = CodexHookInput::parse(serde_json::to_vec(&value).unwrap()).unwrap();
            let post = CodexHookInput::read_stored(&post.storage_bytes().unwrap()).unwrap();
            assert_eq!(post.tool_activity().unwrap().response.unwrap()["ok"], true);
        }
        let registered =
            br#"{"summary":"review","rationale":"need answer","instruction":"keep plaintext"}"#;
        assert_eq!(filtered_hook_payload(registered).unwrap(), registered);
        let stop = serde_json::to_vec(&json!({"hook_event_name":"SubagentStop","session_id":"s","turn_id":"t","agent_id":"worker","agent_type":"test","stop_hook_active":false,"last_assistant_message":"keep final"})).unwrap();
        assert_eq!(CodexHookInput::parse(&stop).unwrap().storage_bytes().unwrap(), stop);
    }
}
