//! Lossless raw-body representation; event identity and writer integrity stay unchanged.

use super::EntryResult;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ody_domain::raw_evidence::{RawEvidenceInput, RawEvidenceRecord};
use serde_json::Value;

pub(super) fn decode(body: &str, metadata: &Value) -> EntryResult<Vec<u8>> {
    match metadata.get("body_encoding") {
        None | Some(Value::Null) => Ok(body.as_bytes().to_vec()),
        Some(Value::String(encoding)) => match encoding.as_str() {
            "utf8" => Ok(body.as_bytes().to_vec()),
            "json_bytes" => Ok(serde_json::from_str(body)?),
            "base64" => Ok(STANDARD.decode(body)?),
            _ => Err("unknown raw body encoding".into()),
        },
        _ => Err("invalid raw body encoding".into()),
    }
}

pub(super) fn encode_as(bytes: &[u8], encoding: Option<&str>) -> EntryResult<String> {
    match encoding {
        None | Some("utf8") => Ok(std::str::from_utf8(bytes)?.to_owned()),
        Some("json_bytes") => Ok(serde_json::to_string(bytes)?),
        Some("base64") => Ok(STANDARD.encode(bytes)),
        _ => Err("unknown raw body encoding".into()),
    }
}

pub(super) fn preserve_replay_encoding(
    event: &mut RawEvidenceInput,
    old: &RawEvidenceRecord,
) -> EntryResult<()> {
    if event.body == old.body && event.metadata_json == old.metadata_json_raw {
        return Ok(());
    }
    let mut current: Value = serde_json::from_str(&event.metadata_json)?;
    let previous: Value = serde_json::from_str(&old.metadata_json_raw)?;
    // Only the new binary representation crosses an encoding version. Do not
    // normalize arbitrary observations, missing metadata or actor attribution.
    if current["body_encoding"] != "base64" || previous["body_encoding"] != "json_bytes" {
        return Ok(());
    }
    current["body_encoding"] = previous["body_encoding"].clone();
    if current == previous && STANDARD.decode(&event.body)? == decode(&old.body, &previous)? {
        event.body.clone_from(&old.body);
        event.metadata_json.clone_from(&old.metadata_json_raw);
    }
    Ok(())
}
