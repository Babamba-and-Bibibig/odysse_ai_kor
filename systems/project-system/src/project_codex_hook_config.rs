//! Bounded JSON and filesystem primitives for repository-local hook configuration.

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use ody_domain::canonical_evidence::Sha256Digest;

use crate::project_codex_hooks::{
    ProjectCodexHooksResult, invalid, invalid_state, permission_mode, set_file_mode, set_mode,
    unavailable,
};

// Version 3 adds the raw-only observation channel. Versions 1/2 remain readable
// for exact restoration and journaled migration, not new channel dispatch.
pub(crate) const RECEIPT_VERSION: u32 = 3;
pub(crate) const STATE_DIRECTORY_NAME: &str = "codex-hooks";
pub(crate) const RECEIPT_FILE_NAME: &str = "receipt.json";
pub(crate) const ORIGINAL_HOOKS_FILE_NAME: &str = "original-hooks.bytes";
pub(crate) const INSTALLED_HOOKS_FILE_NAME: &str = "installed-hooks.bytes";
pub(crate) const BIN_DIRECTORY_NAME: &str = "bin";
// Installation v1 is also read by the already-installed immutable gate. These names and
// managed_command_verifier bytes are an on-disk/cache contract, not the current CLI brand.
pub(crate) const PAYLOAD_FILE_PREFIX: &str = "xavi-bootstrap-";
pub(crate) const STABLE_GATE_FILE_PREFIX: &str = "xavi-hook-gate-";
pub(crate) const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
pub(crate) const MAX_EXECUTABLE_BYTES: u64 = 256 * 1024 * 1024;

const SELECTIVE_EVENTS: [(&str, Option<&str>); 11] = [
    ("SessionStart", None),
    ("UserPromptSubmit", None),
    ("PreToolUse", None),
    ("PermissionRequest", None),
    ("PostToolUse", None),
    ("SubagentStart", None),
    ("SubagentStop", None),
    ("PreCompact", None),
    ("PostCompact", None),
    ("Stop", None),
    ("Interrupt", None),
];
macro_rules! managed_command_verifier {
    ($hash_command:literal) => { concat!(
    "gate=$1; expected=$2; failure=$3; hooks=$4; original=$5; receipt=$6; ",
    "state=${receipt%/*}; if [ ! -e \"$receipt\" ] && [ ! -L \"$receipt\" ]; then [ ! -e \"$state\" ] && [ ! -L \"$state\" ] || { echo 'Xavi cached hook retirement state is not exact' >&2; exit \"$failure\"; }; if [ \"$original\" = absent ]; then [ ! -e \"$hooks\" ] && [ ! -L \"$hooks\" ] && exit 0; ",
    "elif [ -f \"$hooks\" ] && [ ! -L \"$hooks\" ]; then restored=$(", $hash_command, " -- \"$hooks\" 2>/dev/null) || restored=; restored=${restored%% *}; [ \"$restored\" = \"$original\" ] && exit 0; fi; ",
    "echo 'Xavi cached hook retirement state is not exact' >&2; exit \"$failure\"; fi; ",
    "actual=$(", $hash_command, " -- \"$gate\") || { echo 'Xavi stable hook gate unavailable' >&2; exit \"$failure\"; }; actual=${actual%% *}; ",
    "if [ \"$actual\" != \"$expected\" ]; then echo 'Xavi stable hook gate digest mismatch' >&2; exit \"$failure\"; fi; shift 6; \"$gate\" \"$@\"; status=$?; [ \"$status\" -eq 0 ] && exit 0; exit \"$failure\"",
    ) };
}

#[cfg(target_os = "linux")]
const MANAGED_COMMAND_VERIFIER: &str = managed_command_verifier!("/usr/bin/sha256sum");
#[cfg(not(target_os = "linux"))]
const MANAGED_COMMAND_VERIFIER: &str = managed_command_verifier!("/usr/bin/shasum -a 256");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InstallationReceipt {
    pub(crate) format_version: u32,
    pub(crate) installation_id: String,
    pub(crate) canonical_repository_root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) active_cycle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pending_cycle_id: Option<String>,
    pub(crate) original_hooks_present: bool,
    pub(crate) original_hooks_sha256: Option<String>,
    pub(crate) original_hooks_mode: Option<u32>,
    pub(crate) installed_hooks_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) stable_gate_relative_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) stable_gate_sha256: Option<String>,
    pub(crate) executable_relative_path: PathBuf,
    pub(crate) executable_sha256: String,
    pub(crate) codex_directory_created: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) disabled_by_codex_thread_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HookSnapshot {
    Absent,
    Present { bytes: Vec<u8>, mode: Option<u32> },
}

impl HookSnapshot {
    pub(crate) fn is_present(&self) -> bool {
        matches!(self, Self::Present { .. })
    }

    pub(crate) fn digest(&self) -> Option<String> {
        match self {
            Self::Absent => None,
            Self::Present { bytes, .. } => Some(digest(bytes)),
        }
    }

    pub(crate) fn mode(&self) -> Option<u32> {
        match self {
            Self::Absent => None,
            Self::Present { mode, .. } => *mode,
        }
    }
}

pub(crate) fn state_directory(root: &Path) -> PathBuf {
    root.join(".xavi").join(STATE_DIRECTORY_NAME)
}

pub(crate) fn hooks_path(root: &Path) -> PathBuf {
    root.join(".codex/hooks.json")
}

pub(crate) fn executable_relative_path(hash: &str) -> PathBuf {
    PathBuf::from(".xavi")
        .join(STATE_DIRECTORY_NAME)
        .join(BIN_DIRECTORY_NAME)
        .join(format!("{PAYLOAD_FILE_PREFIX}{hash}"))
}

pub(crate) fn stable_gate_relative_path(hash: &str) -> PathBuf {
    PathBuf::from(".xavi")
        .join(STATE_DIRECTORY_NAME)
        .join(BIN_DIRECTORY_NAME)
        .join(format!("{STABLE_GATE_FILE_PREFIX}{hash}"))
}

pub(crate) fn digest(bytes: &[u8]) -> String {
    Sha256Digest::of_payload(bytes).to_string()
}

pub(crate) fn random_token() -> ProjectCodexHooksResult<String> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| {
        unavailable(format!("operating-system randomness unavailable: {error}"))
    })?;
    let mut token = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(token, "{byte:02x}");
    }
    Ok(token)
}

pub(crate) fn read_plain_file(path: &Path, maximum: u64) -> ProjectCodexHooksResult<Vec<u8>> {
    let metadata = fs::symlink_metadata(path).map_err(unavailable)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(invalid(format!("path must be one plain file: {}", path.display())));
    }
    if metadata.len() > maximum {
        return Err(invalid(format!("file exceeds bounded size: {}", path.display())));
    }
    fs::read(path).map_err(unavailable)
}

pub(crate) fn hook_snapshot(root: &Path) -> ProjectCodexHooksResult<HookSnapshot> {
    let codex = root.join(".codex");
    match fs::symlink_metadata(&codex) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(HookSnapshot::Absent);
        }
        Err(error) => return Err(unavailable(error)),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(invalid("project .codex path must be one plain directory"));
        }
        Ok(_) => {}
    }
    snapshot_at(&hooks_path(root))
}

pub(crate) fn merge_hooks(
    original: &HookSnapshot,
    command: &str,
    stop_command: &str,
    observation_command:Option<&str>,
) -> ProjectCodexHooksResult<Vec<u8>> {
    let mut document = match original {
        HookSnapshot::Absent => json!({ "hooks": {} }),
        HookSnapshot::Present { bytes, .. } => parse_hook_document(bytes)?,
    };
    if contains_managed_command(&document) {
        return Err(invalid_state(
            "hooks.json already contains an unowned Ody project hook command",
        ));
    }
    let root = document
        .as_object_mut()
        .ok_or_else(|| invalid("hooks.json top level must be one JSON object"))?;
    let hooks = root.entry("hooks").or_insert_with(|| json!({}));
    let hooks = hooks
        .as_object_mut()
        .ok_or_else(|| invalid("hooks.json 'hooks' field must be one JSON object"))?;
    for (event, matcher) in SELECTIVE_EVENTS {
        let entries = hooks.entry(event).or_insert_with(|| json!([]));
        let entries = entries
            .as_array_mut()
            .ok_or_else(|| invalid(format!("hooks.json event {event:?} must be one array")))?;
        let command = if event == "Stop" { stop_command } else { command };
        let mut group = Map::new();
        if let Some(matcher) = matcher {
            group.insert("matcher".to_owned(), Value::String(matcher.to_owned()));
        }
        let mut hook = json!({"type": "command", "command": command});
        if event == "Interrupt" {
            hook["timeout"] = json!(3);
        }
        group.insert("hooks".to_owned(), json!([hook]));
        entries.push(Value::Object(group));
        if event!="Interrupt" {
            if let Some(observation)=observation_command {
                entries.push(json!({"hooks":[{"type":"command","command":observation,"async":true,"timeout":15}]}));
            }
        }
    }
    let mut bytes = serde_json::to_vec_pretty(&document)
        .map_err(|error| invalid(format!("cannot encode merged hooks.json: {error}")))?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub(crate) fn managed_command(
    stable_gate: &Path,
    hash: &str,
    verifier_failure_exit: u8,
    root: &Path,
    original_hooks_sha256: Option<&str>,
) -> ProjectCodexHooksResult<String> {
    let stable_gate = path_text(stable_gate, "stable hook gate")?;
    let root = path_text(root, "repository root")?;
    let current_hooks_path = hooks_path(Path::new(root));
    let receipt_path = state_directory(Path::new(root)).join(RECEIPT_FILE_NAME);
    Ok(format!(
        "/bin/sh -c {} xavi-hook {} {} {} {} {} {} hook dispatch-project --repo-root {}",
        shell_quote(MANAGED_COMMAND_VERIFIER),
        shell_quote(stable_gate),
        shell_quote(hash),
        verifier_failure_exit,
        shell_quote(path_text(&current_hooks_path, "current hooks")?),
        shell_quote(original_hooks_sha256.unwrap_or("absent")),
        shell_quote(path_text(&receipt_path, "hook receipt")?),
        shell_quote(root),
    ))
}

pub(crate) fn encode_receipt(receipt: &InstallationReceipt) -> ProjectCodexHooksResult<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(receipt)
        .map_err(|error| invalid_state(format!("cannot encode hook receipt: {error}")))?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub(crate) fn create_private_directory(path: &Path) -> ProjectCodexHooksResult<()> {
    fs::create_dir(path).map_err(unavailable)?;
    set_mode(path, 0o700)
}

pub(crate) fn write_new_private_file(
    path: &Path,
    bytes: &[u8],
    mode: u32,
) -> ProjectCodexHooksResult<()> {
    let mut file =
        OpenOptions::new().write(true).create_new(true).open(path).map_err(unavailable)?;
    let result = (|| {
        set_file_mode(&file, mode)?;
        file.write_all(bytes).map_err(unavailable)?;
        file.sync_all().map_err(unavailable)
    })();
    if let Err(error) = result {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(())
}

pub(crate) fn atomic_replace(
    root: &Path,
    path: &Path,
    bytes: &[u8],
    mode: u32,
    token: &str,
    expected: &HookSnapshot,
) -> ProjectCodexHooksResult<()> {
    if &hook_snapshot(root)? != expected {
        return Err(crate::project_codex_hooks::configuration_drift(
            "hooks.json changed immediately before atomic replacement",
        ));
    }
    let parent = path.parent().ok_or_else(|| invalid("hooks.json lacks a parent directory"))?;
    let staged = parent.join(format!(".hooks.json-ody-{token}"));
    write_new_private_file(&staged, bytes, mode)?;
    if let Err(error) = fs::rename(&staged, path) {
        let _ = fs::remove_file(&staged);
        return Err(unavailable(error));
    }
    sync_directory(parent)
}

pub(crate) fn sync_directory(path: &Path) -> ProjectCodexHooksResult<()> {
    File::open(path).and_then(|file| file.sync_all()).map_err(unavailable)
}

fn snapshot_at(path: &Path) -> ProjectCodexHooksResult<HookSnapshot> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(HookSnapshot::Absent),
        Err(error) => Err(unavailable(error)),
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(invalid("project hooks.json path must be one plain file"))
        }
        Ok(metadata) => Ok(HookSnapshot::Present {
            bytes: read_plain_file(path, MAX_CONFIG_BYTES)?,
            mode: permission_mode(&metadata),
        }),
    }
}

fn parse_hook_document(bytes: &[u8]) -> ProjectCodexHooksResult<Value> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|error| invalid(format!("invalid existing hooks.json: {error}")))?;
    value.is_object().then_some(value).ok_or_else(|| invalid("hooks.json must be one JSON object"))
}

fn contains_managed_command(value: &Value) -> bool {
    match value {
        Value::String(value) => {
            value.contains(" hook handle-project ") || value.contains(" hook dispatch-project ") || value.contains(" hook observe-project ")
        }
        Value::Array(values) => values.iter().any(contains_managed_command),
        Value::Object(values) => values.values().any(contains_managed_command),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

fn path_text<'a>(path: &'a Path, field: &str) -> ProjectCodexHooksResult<&'a str> {
    path.to_str().ok_or_else(|| invalid(format!("{field} path is not UTF-8")))
}
