//! Plain-file code capture. No Git checkout, symlink traversal or file writes.

use ody_application::services::code_change_evidence::SnapshotFile;
use ody_domain::project_report::DevelopmentEvidencePathV1;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::io::Read;
use std::path::{Component, Path};


/// Intent applies to a file's first capture, never to a replacement of retained evidence.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaptureIntent {
    /// An existing file will be edited.
    Modify,
    /// A new file will be created.
    Create,
    /// An existing file will be removed.
    Delete,
}

/// New capture input with an explicit existence expectation.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureTarget {
    /// Exact ProjectRoot-relative path; prefixes are never guessed or removed.
    pub path: String,
    /// Expected operation before the first edit.
    pub intent: CaptureIntent,
}

/// Legacy path arrays remain valid for existing files; absence requires explicit create intent.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum CaptureRequest {
    /// An existing file to modify.
    Existing(String),
    /// A file with explicit intent.
    Intended(CaptureTarget),
}

impl CaptureRequest {
    /// Returns the supplied path without rewriting it.
    pub fn path(&self) -> &str {
        match self {
            Self::Existing(path) => path,
            Self::Intended(target) => &target.path,
        }
    }
}

/// Checks first-capture intent while preserving exact first bytes on repeated/followup requests.
/// No canonical record is written unless the entire request succeeds.
pub fn capture_before(
    root: &Path,
    requests: &[CaptureRequest],
    retained: &[SnapshotFile],
) -> Result<Vec<SnapshotFile>, Box<dyn Error + Send + Sync>> {
    if requests.is_empty() {
        return Err("capture에는 파일이 하나 이상 필요합니다".into());
    }
    let mut seen = BTreeSet::new();
    requests.iter().map(|request| {
        let path = request.path();
        DevelopmentEvidencePathV1::new(path.to_owned())?;
        if !seen.insert(path) {
            return Err(format!("중복 캡처 경로: {path}").into());
        }
        if let Some(first) = retained.iter().find(|file| file.path == path) {
            return Ok(first.clone());
        }
        let file = capture(root, &[path.to_owned()])?.remove(0);
        let create = matches!(request, CaptureRequest::Intended(CaptureTarget { intent: CaptureIntent::Create, .. }));
        if create == file.is_present() {
            return Err(format!(
                "캡처 의도가 파일 상태와 다릅니다: ProjectRoot={}, path={path}, resolved={}, exists={}; {}",
                root.display(), root.join(path).display(), file.is_present(),
                if create { "create는 파일 부재를 요구합니다; 기존 파일에는 modify/delete를 사용하세요" }
                else { "modify/delete는 기존 파일을 요구합니다; ProjectRoot 상대 경로를 확인하거나 새 파일에 명시적으로 {path,intent:create}를 사용하세요" },
            ).into());
        }
        Ok(file)
    }).collect()
}

/// Reads exact bytes within ProjectRoot, including explicit absence for new/deleted files.
pub fn capture(
    root: &Path,
    paths: &[String],
) -> Result<Vec<SnapshotFile>, Box<dyn Error + Send + Sync>> {
    if !fs::symlink_metadata(root)?.is_dir() || root.canonicalize()? != root {
        return Err("코드 capture에는 심볼릭 링크가 아닌 정규 경로의 제품 디렉터리가 필요합니다".into());
    }
    paths.iter().map(|relative| {
        capture_file(root, relative).map_err(|error| {
            format!("코드 캡처 실패: ProjectRoot={}, path={relative}, resolved={}: {error}",
                root.display(), root.join(relative).display()).into()
        })
    }).collect()
}

fn capture_file(root: &Path, relative: &str) -> Result<SnapshotFile, Box<dyn Error + Send + Sync>> {
    DevelopmentEvidencePathV1::new(relative.to_owned())?;
    let target = root.join(relative);
    let mut path = root.to_path_buf();
    let mut absent = false;
    for component in Path::new(relative).components() {
        let Component::Normal(name) = component else {
            return Err("코드 캡처 경로가 상대 경로가 아닙니다".into());
        };
        if name == ".git" || name == ".xavi" {
            return Err("코드 캡처는 시스템 저장소를 읽을 수 없습니다".into());
        }
        path.push(name);
        if absent {
            continue;
        }
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(format!("코드 캡처는 심볼릭 링크를 따라갈 수 없습니다: component={}, observed=symlink", path.display()).into());
            }
            Ok(metadata) if path == target && metadata.is_file() => {}
            Ok(metadata) if path != target && metadata.is_dir() => {}
            Ok(metadata) => return Err(format!(
                "지원하지 않는 코드 캡처 대상: component={}, observed={}, expected={}; 상위/캐시 디렉터리나 번들 루트가 아닌 정확한 일반 파일을 캡처하세요",
                path.display(),
                if metadata.is_dir() { "directory" } else if metadata.is_file() { "regular-file" } else { "special-file" },
                if path == target { "regular-file" } else { "directory" },
            ).into()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => absent = true,
            Err(error) => return Err(error.into()),
        }
    }
    if absent {
        return SnapshotFile::new(relative.to_owned(), None);
    }
    let expected = path.canonicalize()?;
    if expected != path {
        return Err("코드 캡처 경로가 변경됐습니다".into());
    }
    let mut file = fs::File::open(&path)?;
    let before = file.metadata()?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let after = fs::symlink_metadata(&path)?;
    if !after.is_file()
        || after.file_type().is_symlink()
        || path.canonicalize()? != expected
        || before.len() != bytes.len() as u64
        || before.len() != after.len()
        || before.modified()? != after.modified()?
    {
        return Err("코드 캡처 중 파일이 변경됐습니다".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.ino() != after.ino() || before.dev() != after.dev() {
            return Err("코드 캡처 중 파일이 교체됐습니다".into());
        }
    }
    SnapshotFile::new(relative.to_owned(), Some(&bytes))
}
