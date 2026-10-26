//! Rebuildable prompt files; the canonical reservation remains the authority.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ody_domain::canonical_evidence::Sha256Digest;

type FileResult<T> = Result<T, Box<dyn Error + Send + Sync>>;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
mod case11_read_tests;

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
        "read_instruction": "도구 결과의 이 정확한 참조 객체를 해시나 경로를 수동으로 옮겨 적지 말고 그대로 전달하세요. UTF-8 지시 파일 전체를 겹치지 않는 구간으로 읽고 SHA-256과 바이트 길이를 확인하세요. 프로젝트 프로그램 명령 앞에 shell_command_prefix를 붙이세요: 호스트 Bash 훅은 생략할 수 있습니다: exec 도구의 workdir. 이 지시와 공통 Ody 문서는 절대 경로로 읽고 BootstrapRoot 상대 문서 경로에는 프로젝트 접두 명령을 적용하지 마세요. 공식 Ody 제어/capture/seal argv는 이 접두 명령 없이 단독 명령으로 호출해야 합니다. wc -c <absolute path>, shasum -a 256 <absolute path>, sed -n '<first>,<last>p' <absolute path>를 사용하세요. 이 읽기 명령들을 직접 실행하세요. Python이나 다른 인터프리터 파이프라인은 stdin만 읽더라도 관리형 읽기 전용 명령이 아닙니다. 반환된 길이와 해시는 호출 도구의 변수 안에서 비교하세요. 아직 읽지 않은 구간과 검증 결과만 반환하고, 두 결과의 합산 크기를 포함하는 출력 한도를 사용하세요."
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
        return Err("정식 지시 원문이 예상 SHA-256과 다릅니다".into());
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
                "지시 캐시 디렉터리가 일반 디렉터리가 아닙니다: {}",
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
                    "지시 캐시가 심볼릭 링크가 아닌 일반 파일이 아닙니다: {}",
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
