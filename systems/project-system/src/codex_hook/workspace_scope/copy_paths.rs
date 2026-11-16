//! The regular-file cp contract. Other syntax keeps the existing conservative policy.
use super::*;

impl Scope<'_> {
    pub(super) fn copy_paths(&self, args: &[Word], cwd: &Path) -> Option<Result<(), String>> {
        if args.iter().any(|arg| !arg.literal) { return None; }
        let mut first = 0;
        while let Some(arg) = args.get(first) {
            if arg.value == "--" { first += 1; break; }
            if !arg.value.starts_with('-') || arg.value == "-" { break; }
            if arg.value.len() < 2 || !arg.value[1..].bytes().all(|b| b"finp".contains(&b)) {
                return None;
            }
            first += 1;
        }
        let operands = &args[first..];
        if operands.len() < 2 { return None; }
        let (destination, sources) = operands.split_last()?;
        // Do not extend the read exception to recursive or special-file copying.
        if sources.iter().any(|source| {
            resolve(cwd, &source.value).ok().and_then(|path| std::fs::metadata(path).ok())
                .is_none_or(|metadata| !metadata.is_file())
        }) { return None; }
        Some((|| {
            let destination_is_directory=resolve(cwd,&destination.value)?.is_dir();
            // Directory selection itself writes nothing; each concrete copied file
            // below must independently satisfy the destination write policy.
            let destination_path = self.check(cwd, &destination.value, destination_is_directory)?;
            self.observe_access(cwd, &destination.value);
            let directory = destination_path.is_dir();
            if sources.len() > 1 && !directory {
                return Err("cp의 다중 원본에는 기존 디렉터리 목적지가 필요합니다".into());
            }
            if ody_database_in_directory(self.bootstrap_root, &destination_path)? {
                return Err(format!("Ody DB가 포함된 디렉터리는 직접 변경할 수 없습니다: {}", destination_path.display()));
            }
            for source in sources {
                self.check(cwd, &source.value, true)?;
                self.observe_access(cwd, &source.value);
                let output = if directory {
                    destination_path.join(Path::new(&source.value).file_name().ok_or("cp 원본 파일명이 없습니다")?)
                } else { destination_path.clone() };
                let path = self.check(cwd, output.to_str().ok_or("cp 목적지가 UTF-8이 아닙니다")?, false)?;
                self.observe_access(cwd, output.to_str().ok_or("cp 목적지가 UTF-8이 아닙니다")?);
                match std::fs::metadata(&path) {
                    Ok(metadata) => {
                        if !metadata.is_file() { return Err(format!("cp 목적지는 일반 파일이어야 합니다: {}", path.display())); }
                        #[cfg(unix)] {
                            use std::os::unix::fs::MetadataExt;
                            if metadata.nlink() > 1 {
                                return Err(format!("cp 목적지 hardlink의 다른 경로를 변경할 수 없습니다: {}", path.display()));
                            }
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(format!("cp 목적지 확인 실패: {}: {error}", path.display())),
                }
            }
            Ok(())
        })())
    }
}
