//! Rebuildable prompt files; the canonical reservation remains the authority.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ody_domain::canonical_evidence::Sha256Digest;

type FileResult<T> = Result<T, Box<dyn Error + Send + Sync>>;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);


pub(crate) fn path(bootstrap_root: &Path, hash: Sha256Digest) -> PathBuf {
    bootstrap_root.join(".xavi/codex-hooks/delegated-inputs").join(format!("{hash}.txt"))
}

pub(crate) fn reference(
    bootstrap_root: &Path,
    hash: Sha256Digest,
    byte_length: usize,
) -> serde_json::Value {
    serde_json::json!({
        "path": path(bootstrap_root, hash),
        "sha256": hash.to_string(),
        "byte_length": byte_length,
        "shell_command_prefix": project_shell_prefix(bootstrap_root),
        "read_instruction": "Forward this exact reference object from the tool result without manually copying its hash or paths. Read the entire UTF-8 prompt file in non-overlapping chunks and verify SHA-256 and byte length. Prepend shell_command_prefix to project program commands: the host Bash hook may omit the exec tool's workdir. Read this prompt and common Ody documents by their absolute paths; never apply the project prefix to a BootstrapRoot-relative document path. Official Ody control/capture/seal argv must be invoked as a standalone command without this prefix. Use wc -c <absolute path>, shasum -a 256 <absolute path>, and sed -n '<first>,<last>p' <absolute path>. Run these readers directly; a Python or other interpreter pipeline is not a managed read-only command, even when it reads stdin only. Compare the returned length and digest in the calling tool's variables. Return only the unread slice and verification result, with an output budget covering their combined size."
    })
}

pub(crate) fn project_shell_prefix(bootstrap_root: &Path) -> String {
    format!("cd -- '{}' && ", bootstrap_root.join("project").to_string_lossy().replace('\'', "'\\''"))
}

pub(crate) fn materialize(
    bootstrap_root: &Path,
    exact_prompt: &[u8],
    expected_hash: Sha256Digest,
) -> FileResult<()> {
    if Sha256Digest::of_payload(exact_prompt) != expected_hash {
        return Err("canonical exact prompt differs from its expected SHA-256".into());
    }
    let mut directory = bootstrap_root.to_path_buf();
    for component in [".xavi", "codex-hooks", "delegated-inputs"] {
        directory.push(component);
        match fs::create_dir(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        if !fs::symlink_metadata(&directory)?.file_type().is_dir() {
            return Err(format!(
                "prompt cache directory is not a plain directory: {}",
                directory.display()
            )
            .into());
        }
    }
    let destination = path(bootstrap_root, expected_hash);
    match fs::symlink_metadata(&destination) {
        Ok(metadata) => {
            if !metadata.file_type().is_file() {
                return Err(format!(
                    "prompt cache is not a regular non-symlink file: {}",
                    destination.display()
                )
                .into());
            }
            if fs::read(&destination)? == exact_prompt {
                return Ok(());
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temporary =
        directory.join(format!(".{expected_hash}-{}-{sequence}.tmp", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    let result = (|| -> io::Result<()> {
        file.write_all(exact_prompt)?;
        file.sync_all()?;
        fs::rename(&temporary, &destination)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result?;
    Ok(())
}
