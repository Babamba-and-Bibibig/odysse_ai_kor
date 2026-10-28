//! Actual input capture for Stage 8. This adapter never runs a check or build.

use ody_application::services::selective_verification::{
    Input,
    managed::{self, Definition, Dependency, InputSource, Snapshot},
};
use ody_domain::canonical_evidence::Sha256Digest;
use std::{
    collections::BTreeMap,
    error::Error,
    fs,
    path::{Component, Path, PathBuf},
};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

/// Resolves a plain path inside ProjectRoot, rejecting traversal and symlink aliases.
pub fn project_path(root: &Path, relative: &str) -> Result<PathBuf> {
    if root.canonicalize()? != root || !root.is_dir() {
        return Err("검증에는 정규화된 ProjectRoot가 필요합니다".into());
    }
    if relative == "." {
        return Ok(root.to_path_buf());
    }
    let mut path = root.to_path_buf();
    if relative.is_empty() {
        return Err("검증 경로가 비어 있습니다".into());
    }
    for part in Path::new(relative).components() {
        let Component::Normal(name) = part else {
            return Err("검증 경로는 ProjectRoot 상대 경로여야 합니다".into());
        };
        if name == ".git" || name == ".xavi" {
            return Err("검증 입력은 시스템 저장소를 읽을 수 없습니다".into());
        }
        path.push(name);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err("검증 입력은 프로젝트 심볼릭 링크를 따라갈 수 없습니다".into());
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(path)
}

fn digest(bytes: &[u8]) -> String {
    Sha256Digest::of_payload(bytes).to_string()
}

// A Cargo proxy's bytes identify Rustup, not the compiler selected by overrides or an
// updated toolchain. Query only the registered tool's fixed metadata interface. No build,
// test, caller argv, network fallback, installation or arbitrary probe command is allowed.
fn rust_toolchain(
    root: &Path,
    command: &managed::Command,
    program: &Path,
) -> Result<serde_json::Value> {
    fn same_executable(a: &Path, b: &Path) -> bool {
        if a.canonicalize().ok().zip(b.canonicalize().ok()).is_some_and(|(a, b)| a == b) {
            return true;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let (Ok(a), Ok(b)) = (fs::metadata(a), fs::metadata(b)) {
                return a.dev() == b.dev() && a.ino() == b.ino();
            }
        }
        false
    }
    let rustup = program.parent().ok_or("Cargo에 부모 경로가 없습니다")?.join("rustup");
    if !crate::codex_hook::workspace_scope::registered_cargo(program)
        || !same_executable(program, &rustup)
    {
        return Ok(serde_json::Value::Null);
    }
    let metadata = |path: &Path, args: &[&str]| -> Result<Vec<u8>> {
        let mut query = std::process::Command::new(path);
        query
            .args(args)
            .current_dir(project_path(root, &command.cwd)?)
            .env_clear()
            .envs(&command.environment)
            .env("RUSTUP_AUTO_INSTALL", "0")
            .env("RUSTUP_SKIP_UPDATE_CHECK", "1")
            .stdin(std::process::Stdio::null());
        if let Some(selected) = command.args.first().and_then(|arg| arg.strip_prefix('+')) {
            query.env("RUSTUP_TOOLCHAIN", selected);
        }
        let output = query.output()?;
        if !output.status.success() {
            return Err("등록된 Rust 도구체인 메타정보를 사용할 수 없습니다; 설치나 검증은 시작하지 않았습니다".into());
        }
        Ok(output.stdout)
    };
    let mut tools = vec!["cargo", "rustc"];
    let subcommand = command
        .args
        .get(usize::from(command.args.first().is_some_and(|arg| arg.starts_with('+'))))
        .map(String::as_str);
    if subcommand == Some("fmt") {
        tools.extend(["cargo-fmt", "rustfmt"]);
    }
    if subcommand == Some("clippy") {
        tools.extend(["cargo-clippy", "clippy-driver"]);
    }
    if matches!(subcommand, Some("doc" | "rustdoc" | "test")) {
        tools.push("rustdoc");
    }
    let mut identities = BTreeMap::new();
    for tool in tools {
        let selected = metadata(&rustup, &["which", tool])?;
        let selected = PathBuf::from(std::str::from_utf8(&selected)?.trim());
        if !selected.is_absolute() || !selected.is_file() {
            return Err("Rustup이 설치된 실행파일을 반환하지 않았습니다".into());
        }
        let bytes = fs::read(&selected)?;
        identities.insert(
            tool,
            serde_json::json!({"path":selected.canonicalize()?,"sha256":digest(&bytes)}),
        );
    }
    // rustc is usually linked to a compiler driver; its reported compiler/LLVM identity
    // complements the selected executable bytes without scanning arbitrary library sources.
    let proxy = program.parent().ok_or("Cargo 프록시에 부모 경로가 없습니다")?.join("rustc");
    if !same_executable(&proxy, &rustup) {
        return Err("등록된 Rust 컴파일러 프록시가 Cargo의 도구체인 해석기와 다릅니다".into());
    }
    identities.insert(
        "compiler-version",
        serde_json::json!({"sha256":digest(&metadata(&proxy,&["-vV"])?) }),
    );
    Ok(serde_json::to_value(identities)?)
}

fn file_bytes(root: &Path, path: &str, allow_missing: bool) -> Result<Option<Vec<u8>>> {
    let mut files = crate::code_snapshot::capture(root, &[path.to_owned()])?;
    let bytes = files.remove(0).bytes()?;
    if bytes.is_none() && !allow_missing {
        return Err(format!("필수 검증 입력이 없습니다: {path}").into());
    }
    Ok(bytes)
}

fn tree(root: &Path, relative: &str, exclude: &[String]) -> Result<BTreeMap<String, String>> {
    let base = project_path(root, relative)?;
    if !base.is_dir() {
        return Err("검증 트리가 디렉터리가 아닙니다".into());
    }
    let mut exclusions = Vec::new();
    for path in exclude {
        if path == "." {
            return Err("입력 트리 전체를 제외할 수 없습니다".into());
        }
        exclusions.push(project_path(&base, path)?);
    }
    fn visit(
        root: &Path,
        dir: &Path,
        exclusions: &[PathBuf],
        out: &mut BTreeMap<String, String>,
    ) -> Result<()> {
        let mut entries = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            if entry.file_name() == ".git"
                || entry.file_name() == ".xavi"
                || exclusions.iter().any(|excluded| path.starts_with(excluded))
            {
                continue;
            }
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                return Err("입력 트리에 심볼릭 링크가 있습니다; 검토된 명시적 범위를 사용하세요".into());
            }
            if meta.is_dir() {
                visit(root, &path, exclusions, out)?;
            } else if meta.is_file() {
                let relative = path.strip_prefix(root)?.to_str().ok_or("입력 경로가 UTF-8이 아닙니다")?;
                let bytes = file_bytes(root, relative, false)?.ok_or("트리 입력이 사라졌습니다")?;
                out.insert(relative.to_owned(), digest(&bytes));
            } else {
                return Err("입력 트리에 일반 파일이 아닌 항목이 있습니다".into());
            }
        }
        Ok(())
    }
    let mut result = BTreeMap::new();
    visit(root, &base, &exclusions, &mut result)?;
    Ok(result)
}

fn dependency(root: &Path, dependency: &Dependency) -> Result<String> {
    let observation = match &dependency.source {
        InputSource::File { path, allow_missing } => file_bytes(root, path, *allow_missing)?
            .map(|bytes| serde_json::json!({"present":true,"sha256":digest(&bytes)}))
            .unwrap_or_else(|| serde_json::json!({"present":false})),
        InputSource::Section { path, begin, end } => {
            let bytes = file_bytes(root, path, false)?.ok_or("구간 파일이 없습니다")?;
            let text = std::str::from_utf8(&bytes)?;
            let mut offset = 0;
            let mut starts = Vec::new();
            let mut ends = Vec::new();
            for line in text.split_inclusive('\n') {
                let value = line.trim_end_matches('\n').trim_end_matches('\r');
                if value == begin {
                    starts.push(offset);
                }
                if value == end {
                    ends.push(offset + line.len());
                }
                offset += line.len();
            }
            if starts.len() != 1 || ends.len() != 1 || starts[0] >= ends[0] {
                return Err("구간 구분선은 선언된 순서대로 각각 한 번 나타나야 합니다".into());
            }
            serde_json::json!({"sha256":digest(&bytes[starts[0]..ends[0]])})
        }
        InputSource::Tree { path, exclude } => serde_json::to_value(tree(root, path, exclude)?)?,
    };
    Ok(digest(&serde_json::to_vec(&(dependency, observation))?))
}

/// Resolves the exact executable; PATH lookup and implicit command wrapping are forbidden.
pub fn executable(root: &Path, program: &str) -> Result<PathBuf> {
    let supplied = Path::new(program);
    let path =
        if supplied.is_absolute() { supplied.to_path_buf() } else { project_path(root, program)? };
    let metadata = fs::metadata(&path).map_err(|error| format!(
        "검증 실행파일 {}를 검사할 수 없습니다: {error}", path.display(),
    ))?;
    if !metadata.is_file() {
        return Err(format!("검증 실행파일이 일반 파일이 아닙니다: {}", path.display()).into());
    }
    Ok(path)
}

fn once(root: &Path, definition: &Definition) -> Result<Snapshot> {
    managed::validate_definition(definition)?;
    let mut frozen = Vec::new();
    for (key, dependencies) in &definition.frozen {
        let inputs = dependencies
            .iter()
            .map(|d| Ok((d.id.clone(), dependency(root, d)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        frozen.push(Input { key: key.clone(), sha256: digest(&serde_json::to_vec(&inputs)?) });
    }
    let mut checks = BTreeMap::new();
    let mut toolchains = BTreeMap::<String, serde_json::Value>::new();
    for check in &definition.checks {
        if !project_path(root, &check.command.cwd)?.is_dir() {
            return Err("검증 작업 디렉터리가 디렉터리가 아닙니다".into());
        }
        let mut inputs = check
            .dependencies
            .iter()
            .map(|d| {
                Ok(Input { key: format!("dependency:{}", d.id), sha256: dependency(root, d)? })
            })
            .collect::<Result<Vec<_>>>()?;
        let program = executable(root, &check.command.program)?;
        // Record the resolved tool bytes as well as the invoked spelling (e.g. a Cargo proxy).
        let resolved = program.canonicalize()?;
        let before = fs::metadata(&resolved)?;
        let bytes = fs::read(&resolved)?;
        let after = fs::metadata(&resolved)?;
        if before.len() != after.len()
            || before.modified()? != after.modified()?
            || program.canonicalize()? != resolved
        {
            return Err("캡처 중 검증 실행파일이 바뀌었습니다".into());
        }
        let offset = usize::from(check.command.args.first().is_some_and(|a| a.starts_with('+')));
        let subcommand = check.command.args.get(offset).map(String::as_str);
        let category = match subcommand {
            Some("fmt") => "fmt",
            Some("clippy") => "clippy",
            Some("doc" | "rustdoc" | "test") => "rustdoc",
            _ => "compiler",
        };
        let toolchain_key = serde_json::to_string(&(
            &program,
            &check.command.cwd,
            &check.command.environment,
            check.command.args.first().filter(|_| offset == 1),
            category,
        ))?;
        let toolchain = if let Some(known) = toolchains.get(&toolchain_key) {
            known.clone()
        } else {
            let actual = rust_toolchain(root, &check.command, &program)?;
            toolchains.insert(toolchain_key, actual.clone());
            actual
        };
        inputs.push(Input {
            key: "executable".into(),
            sha256: digest(&serde_json::to_vec(&(
                resolved,
                digest(&bytes),
                after.permissions().readonly(),
                toolchain,
            ))?),
        });
        inputs.push(Input {
            key: "command".into(),
            sha256: digest(&serde_json::to_vec(&check.command)?),
        });
        inputs.sort_by(|a, b| a.key.cmp(&b.key));
        checks.insert(check.id.clone(), inputs);
    }
    let result = Snapshot { frozen, checks };
    managed::validate_snapshot(definition, &result)?;
    Ok(result)
}

/// Captures a consistent manifest without running checks or treating timestamps as identity.
/// Registered toolchains may execute the fixed metadata queries described above.
pub fn capture(root: &Path, definition: &Definition) -> Result<Snapshot> {
    for check in &definition.checks {
        // Only authorize reading the executable here; actual argv/environment are checked
        // against the current instruction's evidence/runtime paths at the execution boundary.
        let mut tool = check.command.clone();
        tool.args.clear();
        tool.environment.clear();
        tool.argument_bindings.clear();
        crate::codex_hook::workspace_scope::verification_command(
            root.parent().ok_or("ProjectRoot에 부모 경로가 없습니다")?,
            root,
            &tool,
            &[],
            &[],
        ).map_err(|error| format!("검증 검사 {:?}: {error}", check.id))?;
    }
    let first = once(root, definition)?;
    if once(root, definition)? != first {
        return Err("스냅샷 캡처 중 검증 입력이 바뀌었습니다".into());
    }
    Ok(first)
}

/// Production dispatch boundary: supplied hashes cannot enter through the v2 request decoder.
pub fn prepare_request(text: &str, root: &Path) -> Result<String> {
    let Some(definition) = managed::request_definition(text)? else { return Ok(text.to_owned()) };
    Ok(managed::capture_request(text, capture(root, &definition)?)?)
}
