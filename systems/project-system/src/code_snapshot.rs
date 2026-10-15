//! Plain-file code capture. No Git checkout, symlink traversal or file writes.

use ody_application::services::code_change_evidence::SnapshotFile;
use ody_domain::project_report::DevelopmentEvidencePathV1;
use std::error::Error;
use std::fs;
use std::io::Read;
use std::path::{Component, Path};

/// Reads exact bytes within ProjectRoot, including explicit absence for new/deleted files.
pub fn capture(
    root: &Path,
    paths: &[String],
) -> Result<Vec<SnapshotFile>, Box<dyn Error + Send + Sync>> {
    if !fs::symlink_metadata(root)?.is_dir() || root.canonicalize()? != root {
        return Err("코드 capture에는 심볼릭 링크가 아닌 정규 경로의 제품 디렉터리가 필요합니다".into());
    }
    paths
        .iter()
        .map(|relative| {
            DevelopmentEvidencePathV1::new(relative.clone())?;
            let mut path = root.to_path_buf();
            let mut absent = false;
            for component in Path::new(relative).components() {
                let Component::Normal(name) = component else {
                    return Err("코드 capture 경로가 상대 경로가 아닙니다".into());
                };
                if name == ".git" || name == ".xavi" {
                    return Err("코드 capture는 시스템 저장소를 읽을 수 없습니다".into());
                }
                path.push(name);
                if absent {
                    continue;
                }
                match fs::symlink_metadata(&path) {
                    Ok(metadata) if metadata.file_type().is_symlink() => {
                        return Err("코드 capture는 심볼릭 링크를 따라갈 수 없습니다".into());
                    }
                    Ok(metadata) if path == root.join(relative) && metadata.is_file() => {}
                    Ok(metadata) if path != root.join(relative) && metadata.is_dir() => {}
                    Ok(_) => return Err("코드 capture에는 일반 파일이 필요합니다".into()),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => absent = true,
                    Err(error) => return Err(error.into()),
                }
            }
            if absent {
                return SnapshotFile::new(relative.clone(), None);
            }
            let expected = path.canonicalize()?;
            if expected != path {
                return Err("코드 capture 경로가 바뀌었습니다".into());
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
                return Err("코드 capture 중 파일이 변경됐습니다".into());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if before.ino() != after.ino() || before.dev() != after.dev() {
                    return Err("코드 capture 중 파일이 교체됐습니다".into());
                }
            }
            SnapshotFile::new(relative.clone(), Some(&bytes))
        })
        .collect()
}
