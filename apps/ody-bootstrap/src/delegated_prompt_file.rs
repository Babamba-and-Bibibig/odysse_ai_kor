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
        "read_instruction": "도구 결과의 정확한 reference 객체를 그대로 전달하고 hash·경로를 수동 전사하지 않는다. UTF-8 prompt 파일 전체를 겹치지 않는 구간으로 읽고 SHA-256·바이트 길이를 확인한다. 호스트 Bash 훅이 exec 도구의 workdir를 생략할 수 있으므로 프로젝트 프로그램 명령 앞에는 shell_command_prefix를 붙인다. 이 prompt와 공통 Ody 문서는 절대 경로로 읽고 BootstrapRoot 상대 문서 경로에 프로젝트 prefix를 붙이지 않는다. 공식 Ody 제어·capture/seal argv는 이 prefix 없이 단독 명령으로 실행한다. 명시적 파일 읽기는 wc -c·shasum -a 256·sed를 사용하거나 정확한 허용 파일의 cat 출력을 stdin만 읽는 처리기로 전달한다. Python 파일 인수는 읽기 전용으로 분류되지 않는다. 메타정보를 같은 도구 호출에서 계산하고 아직 읽지 않은 구간·검증 결과만 반환한다."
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
