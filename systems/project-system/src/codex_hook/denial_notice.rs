//! Decorate one validated denial at the final display boundary.
use super::{CodexHookInput, CodexHookResponse, ParsedHookEvent, activity, product_effect};
use serde_json::Value;

pub(super) fn decorate(value: &mut Value, response: &CodexHookResponse, input: &CodexHookInput) {
    let reason = match response.control_response() {
        CodexHookResponse::DenyPreTool { reason } | CodexHookResponse::Block { reason } => reason,
        CodexHookResponse::DenyPermission { message } => message,
        _ => return,
    };
    // An explicitly silenced replay stays silent. The control decision and
    // complete diagnostic remain in their original fields.
    let Some(notice) = value["systemMessage"].as_str() else { return };
    let tool = match &input.event {
        ParsedHookEvent::PreToolUse(tool) => {
            Some((&tool.tool_name, &tool.tool_input, Some(tool.tool_use_id.as_str())))
        }
        ParsedHookEvent::PermissionRequest(tool) => {
            Some((&tool.tool_name, &tool.tool_input, tool.tool_use_id.as_deref()))
        }
        _ => None,
    };
    let command = tool.and_then(|(name, args, _)| shell_command(name, args));
    let protected = command.and_then(protected_command);
    let target = match (tool, &input.event) {
        (Some((name, args, call)), _) => match (&protected, command) {
            (Some(protected), _) => {
                let safe = &protected.display;
                match call {
                    Some(id) => format!("{name} · {id}\n{safe}"),
                    None => format!("{name}\n{safe}"),
                }
            }
            (None, Some(original)) => match call {
                Some(id) => format!("{name} · {id}\n{original}"),
                None => format!("{name}\n{original}"),
            },
            (None, None) => tool_target(name, args, call),
        },
        (_, ParsedHookEvent::SubagentStop(agent)) => {
            format!("{} · {}", input.event_name(), agent.agent_id)
        }
        _ => format!(
            "{} · {}",
            input.event_name(),
            input.runtime_turn_id().unwrap_or(input.runtime_session_id())
        ),
    };
    let user_text = |text: &str| {
        let text = match command.filter(|cmd| !cmd.trim().is_empty()) {
            Some(cmd) => replace_command_quote(text, cmd),
            None => text.to_owned(),
        };
        match &protected {
            Some(safe) => safe.redact(text),
            None => text,
        }
    };
    let safe_reason = activity::short_text(&user_text(reason));
    let preview = activity::short_text(reason);
    let display_text = |text: &str| {
        // An older producer may already have clipped the raw reason inside a summary
        // or an enclosing notice. Restore its safe preview before using that text.
        if !preview.is_empty() && preview != *reason && text.contains(&preview) {
            let whole = text.replace(reason, &user_text(reason));
            user_text(&whole.replace(&preview, &safe_reason))
        } else {
            user_text(text)
        }
    };
    let summary = response.denial_summary().map(|text| activity::short_text(&display_text(text)));
    let brief = summary.as_deref().unwrap_or(&safe_reason);
    let mut message = if response.notice_kind().is_none() {
        format!("{notice}: {brief}")
    } else {
        let mut custom = display_text(notice);
        if !brief.is_empty() && !custom.contains(brief) {
            custom.push_str(&format!("\n차단 사유: {brief}"));
        }
        custom
    };
    message.push_str(&format!("\n차단 대상: {target}"));
    value["systemMessage"] = terminal_text(&message).into();
}

// Keep a longer file name or a different program intact when the reason cites it.
fn replace_command_quote(text: &str, command: &str) -> String {
    let word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '/' | '.');
    let mut result = String::new();
    let mut start = 0;
    for (at, _) in text.match_indices(command) {
        let end = at + command.len();
        let following = &text[end..];
        if text[..at].chars().next_back().is_some_and(word)
            || following.chars().next().is_some_and(word)
                && !following
                    .strip_prefix('.')
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            continue;
        }
        result.push_str(&text[start..at]);
        result.push_str("해당 명령");
        start = end;
    }
    result.push_str(&text[start..]);
    result
}

fn terminal_text(text: &str) -> String {
    let mut displayed = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control() && character != '\n' {
            displayed.extend(character.escape_default());
        } else {
            displayed.push(character);
        }
    }
    displayed
}

fn shell_command<'a>(name: &str, input: &'a Value) -> Option<&'a str> {
    matches!(name.rsplit('.').next(), Some("Bash" | "exec_command" | "shell_command"))
        .then(|| input.get("command").or_else(|| input.get("cmd"))?.as_str())
        .flatten()
}

fn tool_target(name: &str, input: &Value, call: Option<&str>) -> String {
    let short = name.rsplit('.').next().unwrap_or(name);
    if short == "apply_patch"
        && let Some(paths) = product_effect::patch_target_paths(input)
    {
        return format!("{name} · {}", paths.join(", "));
    }
    for key in ["file_path", "path", "target", "targets", "task_name", "session_id", "pattern"] {
        if let Some(v) = input.get(key).filter(|v| !v.is_null()) {
            return format!(
                "{name} · {key}={}",
                v.as_str().map(str::to_owned).unwrap_or_else(|| v.to_string())
            );
        }
    }
    call.map_or_else(|| name.into(), |id| format!("{name} · {id}"))
}

struct ProtectedCommand {
    display: String,
    operands: Vec<String>,
}

impl ProtectedCommand {
    fn redact(&self, mut result: String) -> String {
        for operand in &self.operands {
            result = result.replace(operand, "[보호된 입력 생략]");
            if let Some(line) =
                operand.lines().next().filter(|line| !line.is_empty() && *line != operand)
            {
                result = result.replace(line, "[보호된 입력 생략]");
            }
        }
        result
    }
}

fn protected_command(command: &str) -> Option<ProtectedCommand> {
    // Admission credentials and inline source/prompt bodies are intentionally
    // absent from user notices. Fail closed on shell quoting around those options.
    let flags = ["--admission-token", "--stdin-text", "--input-json"];
    let tokens = product_effect::tokenize(command);
    let protected = tokens
        .iter()
        .filter_map(|token| match token {
            product_effect::Token::Word(word) => Some(word.value.split('=').next().unwrap_or("")),
            _ => None,
        })
        .find(|word| flags.contains(word))
        .or_else(|| flags.into_iter().find(|flag| command.contains(flag)));
    if let Some(flag) = protected {
        let program = match tokens.first() {
            Some(product_effect::Token::Word(word))
                if word.literal && !word.value.contains('=') =>
            {
                &word.value
            }
            _ => "shell",
        };
        let mut operation = program.to_string();
        let ody = std::path::Path::new(program)
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name == "ody"
                    || name.starts_with("xavi-bootstrap")
                    || name.starts_with("ody-bootstrap")
            });
        if ody {
            for token in tokens.iter().skip(1).take(2) {
                let product_effect::Token::Word(word) = token else { break };
                if word.value.starts_with('-')
                    || !word.value.bytes().all(|c| c.is_ascii_lowercase() || c == b'-')
                {
                    break;
                }
                operation.push(' ');
                operation.push_str(&word.value);
            }
        }
        let mut operands = Vec::new();
        let mut public_ids = Vec::new();
        let simple_ody = ody && tokens.iter().all(|t| matches!(t, product_effect::Token::Word(_)));
        let mut words = tokens.iter();
        while let Some(token) = words.next() {
            let product_effect::Token::Word(word) = token else { continue };
            let (name, inline) = word
                .value
                .split_once('=')
                .map_or((word.value.as_str(), None), |(n, v)| (n, Some(v)));
            let public = simple_ody && matches!(name, "--cycle-id" | "--record-id");
            if !flags.contains(&name) && !public {
                continue;
            }
            let value = inline.or_else(|| match words.next() {
                Some(product_effect::Token::Word(value)) => Some(value.value.as_str()),
                _ => None,
            });
            if let Some(value) = value.filter(|v| !v.is_empty()) {
                if !public {
                    operands.push(value.to_owned());
                } else if !value.starts_with('-')
                    && value.len() <= 128
                    && value.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
                {
                    public_ids.push((name, value));
                }
            }
        }
        for (name, value) in public_ids {
            if !operands.iter().any(|private| value.contains(private)) {
                operation.push_str(&format!(" {name} {value}"));
            }
        }
        return Some(ProtectedCommand {
            display: format!("{operation} … {flag} [보호된 입력 생략]"),
            operands,
        });
    }
    None
}
