//! Exact Ody-produced hook output references. Never trusts arbitrary host temporary paths.
use ody_domain::canonical_evidence::Sha256Digest;
use ody_project_system::codex_hook::CodexHookInput;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering};
use std::{
    error::Error,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};
type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
const DIRECTORY: &str = ".xavi/codex-hooks/output-references";
static NEXT_TEMPORARY: AtomicU64 = AtomicU64::new(0);

fn directory(root: &Path, create: bool) -> Result<PathBuf> {
    if root.canonicalize()? != root || !fs::symlink_metadata(root)?.is_dir() {
        return Err("출력 루트는 심볼릭 링크가 아닌 정확한 정규 디렉터리여야 합니다".into());
    }
    let mut current = root.to_path_buf();
    for part in DIRECTORY.split('/') {
        current.push(part);
        if create {
            match fs::create_dir(&current) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(e) => return Err(e.into()),
            }
        }
        if !fs::symlink_metadata(&current)?.is_dir() {
            return Err("출력 참조의 상위 경로가 일반 디렉터리가 아닙니다".into());
        }
    }
    Ok(current)
}

fn path(root: &Path, id: &str) -> Result<PathBuf> {
    if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err("출력 참조 해시가 올바르지 않습니다".into());
    }
    Ok(directory(root, false)?.join(format!("{id}.json")))
}

pub(crate) fn load(root: &Path, id: &str) -> Result<Value> {
    let path = path(root, id)?;
    if !fs::symlink_metadata(&path)?.file_type().is_file() {
        return Err("출력 참조가 일반 파일이 아닙니다".into());
    }
    let bytes = fs::read(path)?;
    if Sha256Digest::of_payload(&bytes).to_string() != id {
        return Err("보관된 출력이 해당 참조와 다릅니다".into());
    }
    let value: Value = serde_json::from_slice(&bytes)?;
    if value["schema"] != "ody.hook-output.v1" || value["bootstrap_root"] != json!(root) {
        return Err("보관된 출력이 다른 작업공간 또는 스키마에 속합니다".into());
    }
    let original = value["output"].as_str().ok_or("보관된 출력이 없습니다")?;
    if value["output_sha256"] != Sha256Digest::of_payload(original.as_bytes()).to_string() {
        return Err("보관된 출력 해시가 일치하지 않습니다".into());
    }
    Ok(value)
}

pub(crate) fn matches_actor(value: &Value, input: &CodexHookInput) -> bool {
    value["session_id"] == input.runtime_session_id()
        && value.get("runtime_agent_id") == Some(&json!(input.observed_runtime_agent_id()))
}

pub(crate) fn valid_args(args: &[String]) -> bool {
    options(args).is_ok()
}
fn options(args: &[String]) -> Result<crate::CliOptions> {
    if args.first().map(String::as_str) != Some("read") {
        return Err("output은 read만 지원합니다".into());
    }
    let options = crate::CliOptions::parse(&args[1..])?;
    options.ensure_only(&["repo-root", "id", "max-bytes", "offset", "sha256"])?;
    for name in ["repo-root", "id", "max-bytes"] {
        options.required_non_blank(name)?;
    }
    options.required("max-bytes")?.parse::<usize>()?;
    if let Some(offset) = options.value("offset") {
        offset.parse::<usize>()?;
    }
    Ok(options)
}

pub(crate) fn command_matches_actor(
    args: &[String],
    root: &Path,
    input: &CodexHookInput,
) -> Result<bool> {
    let options = options(args)?;
    if Path::new(options.required("repo-root")?) != root {
        return Ok(false);
    }
    Ok(matches_actor(&load(root, options.required("id")?)?, input))
}

pub(crate) fn run(args: &[String]) -> Result<()> {
    let options = options(args)?;
    let value = load(Path::new(options.required("repo-root")?), options.required("id")?)?;
    let original = value["output"].as_str().ok_or("보관된 출력이 없습니다")?;
    println!(
        "{}",
        crate::work_assist::page(
            original,
            options.value("offset").unwrap_or("0").parse()?,
            options.value("sha256"),
            options.required("max-bytes")?.parse()?
        )?
    );
    Ok(())
}

pub(crate) fn decorate(
    root: &Path,
    input: &CodexHookInput,
    encoded: &[u8],
    executable: &Path,
) -> Result<Vec<u8>> {
    if encoded.len() < 8192 {
        return Ok(encoded.to_vec());
    }
    let mut response: Value = serde_json::from_slice(encoded)?;
    let Some(context) =
        response.pointer("/hookSpecificOutput/additionalContext").and_then(Value::as_str)
    else {
        return Ok(encoded.to_vec());
    };
    let argv = reference(root, input, encoded, executable)?;
    response["hookSpecificOutput"]["additionalContext"] = json!(format!(
        "Ody 정확한 출력 참조: {argv}. 이 응답이 잘렸다면 이 단독 argv와 이후 반환되는 next_offset·sha256으로 누락된 모든 바이트를 읽으세요. 이 참조는 이번 호출에서 Ody가 만든 응답이며 임의 호스트 임시 경로의 접근 권한이 아닙니다.\n{context}"
    ));
    Ok(serde_json::to_vec(&response)?)
}

/// Retains an Ody-produced response before a caller replaces only redundant context.
/// Storage is not a delivery receipt; the caller must preserve its original control on failure.
pub(crate) fn reference(
    root: &Path,
    input: &CodexHookInput,
    encoded: &[u8],
    executable: &Path,
) -> Result<Value> {
    let record = json!({"schema":"ody.hook-output.v1","bootstrap_root":root,
        "session_id":input.runtime_session_id(),"turn_id":input.runtime_turn_id(),
        "runtime_agent_id":input.observed_runtime_agent_id(),"event":input.event_name(),
        "tool_use_id":input.tool_activity().map(|t|t.call_id),
        "output_sha256":Sha256Digest::of_payload(encoded).to_string(),"output":std::str::from_utf8(encoded)?});
    let bytes = serde_json::to_vec(&record)?;
    let id = Sha256Digest::of_payload(&bytes).to_string();
    let parent = directory(root, true)?;
    let destination = parent.join(format!("{id}.json"));
    publish(root, &parent, &destination, &id, &bytes)?;
    Ok(json!([
        executable,
        "output",
        "read",
        "--repo-root",
        root,
        "--id",
        id,
        "--max-bytes",
        "4096"
    ]))
}

/// Publish only complete bytes; concurrent identical calls never observe a partial file.
fn publish(root: &Path, parent: &Path, destination: &Path, id: &str, bytes: &[u8]) -> Result<()> {
    match fs::symlink_metadata(destination) {
        Ok(_) => {
            load(root, id)?;
            return Ok(());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let (temporary, mut file) = loop {
        let temporary = parent.join(format!(
            ".pending-{}-{}",
            std::process::id(),
            NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed)
        ));
        match opts.open(&temporary) {
            Ok(file) => break (temporary, file),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    };
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        match fs::hard_link(&temporary, destination) {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                load(root, id)?;
            }
            Err(error) => return Err(error.into()),
        }
        Ok(())
    })();
    let cleanup = fs::remove_file(&temporary);
    result?;
    cleanup?;
    Ok(())
}
