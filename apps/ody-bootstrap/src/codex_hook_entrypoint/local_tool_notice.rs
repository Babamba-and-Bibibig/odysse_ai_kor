//! Optional local utility display; never changes hook decisions or model context.
use super::{CliOptions, CodexHookInput};
use serde_json::Value;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

fn read_json(path: &Path) -> Value {
    std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or(Value::Null)
}

fn due(config: &Value, state: &Value, hour: u64) -> bool {
    config["enabled"] == true && state["hour"].as_u64().is_none_or(|last| last < hour)
}

fn append_notice(encoded: Vec<u8>, notice: &str) -> Vec<u8> {
    let Ok(mut value) = serde_json::from_slice::<Value>(&encoded) else { return encoded };
    if !value.is_object() || notice.trim().is_empty() {
        return encoded;
    }
    let text = match value["systemMessage"].as_str() {
        Some(existing) => format!("{existing}\n{notice}"),
        None => notice.to_owned(),
    };
    value["systemMessage"] = Value::String(text);
    serde_json::to_vec(&value).unwrap_or(encoded)
}

pub(super) fn decorate(args: &[String], input: &CodexHookInput, encoded: Vec<u8>) -> Vec<u8> {
    if input.observed_runtime_agent_id().is_some()
        || !(input.user_prompt().is_some()
            || input.session_start().is_some()
            || input.stop().is_some()
            || input.tool_activity().is_some_and(|tool| tool.response.is_some()))
    {
        return encoded;
    }
    let notice = (|| -> Option<String> {
        let options = CliOptions::parse(args).ok()?;
        // Routing has already validated this hook's roots. Do not repeat Git/root discovery
        // on every activity merely to check whether an optional local utility is enabled.
        let root = Path::new(options.required_non_blank("repo-root").ok()?);
        let directory = root.join(".xavi/tools/codex-reset-report");
        let config = read_json(&directory.join("config.json"));
        if config["enabled"] != true {
            return None;
        }
        let hour = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() / 3600;
        if !due(&config, &read_json(&directory.join("state.json")), hour) {
            return None;
        }
        let output = std::process::Command::new("python3")
            .arg(root.join("systems/codex-reset-report/report.py"))
            .arg("hook")
            .stdin(std::process::Stdio::null())
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8(output.stdout).ok()?;
        let text = text.trim();
        (!text.is_empty()).then(|| text.to_owned())
    })();
    match notice {
        Some(notice) => append_notice(encoded, &notice),
        None => encoded,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn case29_reset_display_preserves_control_and_existing_context() {
        for original in [
            json!({}),
            json!({"decision":"block","reason":"keep Stop blocked"}),
            json!({"systemMessage":"existing notice", "hookSpecificOutput":{
                "hookEventName":"PreToolUse", "permissionDecision":"deny",
                "permissionDecisionReason":"keep authority", "additionalContext":"exact context"}}),
        ] {
            let encoded = serde_json::to_vec(&original).unwrap();
            let mut actual: Value =
                serde_json::from_slice(&append_notice(encoded, "reset forecast")).unwrap();
            let notice = actual.as_object_mut().unwrap().remove("systemMessage").unwrap();
            let mut expected = original.clone();
            expected.as_object_mut().unwrap().remove("systemMessage");
            assert_eq!(actual, expected);
            assert!(notice.as_str().unwrap().ends_with("reset forecast"));
            if original["systemMessage"].is_string() {
                assert!(notice.as_str().unwrap().starts_with("existing notice\n"));
            }
        }
    }

    #[test]
    fn case29_reset_activity_uses_clock_hours_and_explicit_enable() {
        assert!(!due(&Value::Null, &Value::Null, 20));
        assert!(!due(&json!({"enabled":false}), &Value::Null, 20));
        assert!(!due(&json!({"enabled":true}), &json!({"hour":20}), 20));
        assert!(!due(&json!({"enabled":true}), &json!({"hour":21}), 20));
        assert!(due(&json!({"enabled":true}), &json!({"hour":19}), 20));
        let original = br#"{"decision":"block"}"#.to_vec();
        assert_eq!(append_notice(original.clone(), ""), original);
    }
}
