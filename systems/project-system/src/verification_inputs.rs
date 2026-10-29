//! Actual input capture for Stage 8. This adapter never runs a check or build.

use ody_application::services::selective_verification::{
    Input,
    managed::{self, Definition, Dependency, InputSource, Snapshot},
};
use ody_domain::canonical_evidence::Sha256Digest;
use crate::execution_tools::{self, Executable};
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

type ToolBytes = BTreeMap<PathBuf, (String, bool)>;

fn tool_bytes(path: &Path, cache: &mut ToolBytes) -> Result<(PathBuf, String, bool)> {
    let resolved = path.canonicalize()?;
    let (hash, readonly) = if let Some(known) = cache.get(&resolved) {
        known.clone()
    } else {
        let before = fs::metadata(&resolved)?;
        if !before.is_file() { return Err("도구 모음 입력이 일반 파일이 아닙니다".into()); }
        let bytes = fs::read(&resolved)?;
        let after = fs::metadata(&resolved)?;
        if before.len() != after.len() || before.modified()? != after.modified()? {
            return Err("캡처 중 검증 실행파일이 바뀌었습니다".into());
        }
        let identity = (digest(&bytes), after.permissions().readonly());
        cache.insert(resolved.clone(), identity.clone());
        identity
    };
    if path.canonicalize()? != resolved { return Err("캡처 중 도구 모음 링크가 변경됐습니다".into()); }
    Ok((resolved, hash, readonly))
}

// Only the independently discovered host Rustup may answer fixed path queries. Caller
// programs, compiler binaries, loader environment and tracing hooks are never executed here.
fn rust_toolchain(
    root: &Path,
    command: &managed::Command,
    program: &Path,
    cache: &mut ToolBytes,
) -> Result<serde_json::Value> {
    if program.file_name().is_none_or(|name| name != "cargo") {
        return Ok(serde_json::Value::Null);
    }
    let rustup = program.parent().ok_or("Cargo에 부모 경로가 없습니다")?.join("rustup");
    if !execution_tools::same_file(program, &rustup) {
        return Ok(serde_json::Value::Null);
    }
    let Some(host_path) = std::env::var_os("PATH") else { return Ok(serde_json::Value::Null) };
    let Ok(host) = execution_tools::resolve(&std::env::current_dir()?, "rustup", Some(&host_path)) else {
        return Ok(serde_json::Value::Null);
    };
    let bootstrap = root.parent().ok_or("ProjectRoot에 부모 경로가 없습니다")?;
    // Project/managed storage and the command's PATH cannot establish metadata authority.
    if [&host.invocation, &host.target].iter().any(|path| path.starts_with(bootstrap))
        || !execution_tools::same_file(program, &host.target)
            && tool_bytes(program, cache)?.1 != tool_bytes(&host.target, cache)?.1
    {
        return Ok(serde_json::Value::Null);
    }
    let metadata = |args: &[&str]| -> Result<Vec<u8>> {
        host.check_target()?;
        let mut query = std::process::Command::new(&host.invocation);
        query
            .args(args)
            .current_dir(project_path(root, &command.cwd)?)
            .env_clear()
            .envs(command.environment.iter().filter(|(key,_)|
                matches!(key.as_str(), "HOME" | "CARGO_HOME" | "RUSTUP_HOME" | "RUSTUP_TOOLCHAIN")))
            .env("RUSTUP_AUTO_INSTALL", "0")
            .env("RUSTUP_SKIP_UPDATE_CHECK", "1")
            .stdin(std::process::Stdio::null());
        if let Some(selected) = command.args.first().and_then(|arg| arg.strip_prefix('+')) {
            query.env("RUSTUP_TOOLCHAIN", selected);
        }
        let output = query.output()?;
        if !output.status.success() {
            return Err("호스트 Rustup 메타데이터를 사용할 수 없습니다; 설치나 검증을 시작하지 않았습니다".into());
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
    let mut compiler_runtime = BTreeMap::new();
    for tool in tools {
        let selected = metadata(&["which", tool])?;
        let selected = PathBuf::from(std::str::from_utf8(&selected)?.trim());
        if !selected.is_absolute() || !selected.is_file() {
            return Err("Rustup이 설치된 실행파일을 반환하지 않았습니다".into());
        }
        let (resolved, hash, _) = tool_bytes(&selected, cache)?;
        if tool == "rustc" {
            // macOS compiler drivers can change while the small rustc launcher stays the
            // same. Hash their bytes without running a caller-selected compiler (-vV).
            if let Some(prefix) = resolved.parent().and_then(Path::parent) {
                let libraries = match fs::read_dir(prefix.join("lib")) {
                    Ok(entries) => Some(entries),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                    Err(error) => return Err(error.into()),
                };
                for entry in libraries.into_iter().flatten() {
                    let entry = entry?;
                    let name = entry.file_name();
                    let name = name.to_string_lossy();
                    if (name.starts_with("librustc_driver") || name.starts_with("libLLVM"))
                        && (name.ends_with(".dylib") || name.contains(".so"))
                    {
                        let (path, hash, _) = tool_bytes(&entry.path(), cache)?;
                        compiler_runtime.insert(path, hash);
                    }
                }
            }
        }
        identities.insert(
            tool,
            serde_json::json!({"path":resolved,"sha256":hash}),
        );
    }
    identities.insert("compiler-runtime", serde_json::to_value(compiler_runtime)?);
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

// Exclusions select names below an already validated tree base; they grant no read.
// Keep ordinary alias checks, but do not inspect storage that traversal always skips.
fn exclusion_path(base: &Path, relative: &str) -> Result<PathBuf> {
    if relative == "." {
        return Err("입력 트리 전체를 제외할 수 없습니다".into());
    }
    if relative.is_empty() || relative.contains('\0') {
        return Err("트리 제외 경로가 비어 있거나 잘못됐습니다".into());
    }
    let mut path = base.to_path_buf();
    let mut storage = false;
    for part in Path::new(relative).components() {
        let Component::Normal(name) = part else {
            return Err("트리 제외 경로는 상위 경로 탐색 없이 해당 트리 기준 상대 경로여야 합니다".into());
        };
        path.push(name);
        storage |= name == ".git" || name == ".xavi";
        if storage { continue; }
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!("트리 제외 경로는 {path:?}의 심볼릭 링크를 따라갈 수 없습니다").into());
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("제외 대상 {path:?}을 검사할 수 없습니다: {e}").into()),
        }
    }
    Ok(path)
}

fn tree(root: &Path, relative: &str, exclude: &[String]) -> Result<BTreeMap<String, String>> {
    let base = project_path(root, relative)?;
    if !base.is_dir() {
        return Err(format!("검증 트리가 디렉터리가 아닙니다: {base:?}").into());
    }
    let mut exclusions = Vec::new();
    for (index, path) in exclude.iter().enumerate() {
        exclusions.push(exclusion_path(&base, path).map_err(|error| {
            format!("tree.exclude[{index}] {path:?} (트리 기준 경로 {base:?}): {error}")
        })?);
    }
    fn visit(
        root: &Path,
        dir: &Path,
        exclusions: &[PathBuf],
        out: &mut BTreeMap<String, String>,
    ) -> Result<()> {
        let mut entries = fs::read_dir(dir)
            .and_then(|entries| entries.collect::<std::io::Result<Vec<_>>>())
            .map_err(|error| format!("트리 디렉터리 {dir:?}의 항목을 나열할 수 없습니다: {error}"))?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            if entry.file_name() == ".git"
                || entry.file_name() == ".xavi"
                || exclusions.iter().any(|excluded| path.starts_with(excluded))
            {
                continue;
            }
            let meta = fs::symlink_metadata(&path)
                .map_err(|error| format!("트리 항목 {path:?}을 검사할 수 없습니다: {error}"))?;
            if meta.file_type().is_symlink() {
                return Err(format!("입력 트리에 심볼릭 링크가 있습니다: {path:?}; 검토된 명시적 범위를 사용하세요").into());
            }
            if meta.is_dir() {
                visit(root, &path, exclusions, out)?;
            } else if meta.is_file() {
                let relative = path.strip_prefix(root)?.to_str()
                    .ok_or_else(|| format!("UTF-8이 아닌 입력 경로: {path:?}"))?;
                let bytes = file_bytes(root, relative, false)
                    .map_err(|error| format!("트리 파일 {path:?}: {error}"))?
                    .ok_or_else(|| format!("트리 입력이 사라졌습니다: {path:?}"))?;
                out.insert(relative.to_owned(), digest(&bytes));
            } else {
                return Err(format!("입력 트리에 일반 파일이 아닌 파일이 있습니다: {path:?}").into());
            }
        }
        Ok(())
    }
    let mut result = BTreeMap::new();
    visit(root, &base, &exclusions, &mut result)?;
    Ok(result)
}

fn dependency(root: &Path, dependency: &Dependency) -> Result<String> {
    dependency_digest(root, dependency).map_err(|error| {
        let (kind, path) = match &dependency.source {
            InputSource::File { path, .. } => ("file", path),
            InputSource::Section { path, .. } => ("section", path),
            InputSource::Tree { path, .. } => ("tree", path),
        };
        format!("의존성 {:?} {kind}.path {path:?} (ProjectRoot {root:?}): {error}", dependency.id).into()
    })
}

fn dependency_digest(root: &Path, dependency: &Dependency) -> Result<String> {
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

/// Resolves the legacy absolute or ProjectRoot-relative executable spelling.
pub fn executable(root: &Path, program: &str) -> Result<PathBuf> {
    let path = executable_path(root, program)?;
    Ok(execution_tools::resolve(root, path.to_str().ok_or("실행파일 경로가 잘못됐습니다")?, None)?.invocation)
}

fn executable_path(root: &Path, program: &str) -> Result<PathBuf> {
    if !Path::new(program).is_absolute() {
        for component in Path::new(program).components() {
            match component {
                Component::Normal(name) if name != ".git" && name != ".xavi" => {}
                Component::CurDir => {}
                _ => return Err("검증 실행파일은 절대 경로 또는 ProjectRoot 상대 경로여야 합니다".into()),
            }
        }
    }
    Ok(if Path::new(program).is_absolute() { PathBuf::from(program) } else { root.join(program) })
}

/// Uses only the command's declared environment, preserving legacy relative tool paths.
pub fn command_executable(root: &Path, command: &managed::Command) -> Result<Executable> {
    resolve_command_executable(root, command).map_err(|error| {
        format!("command.program {:?} command.cwd {:?}: {error}", command.program, command.cwd).into()
    })
}

fn resolve_command_executable(root: &Path, command: &managed::Command) -> Result<Executable> {
    // Validate new OS observations here, not in the historical definition decoder.
    // Old immutable instructions/receipts must remain replayable even if spawn failed.
    if command.program.contains('\0') || command.cwd.contains('\0')
        || command.environment.iter().any(|(name, value)| name.contains(['=', '\0']) || value.contains('\0'))
    { return Err("프로세스 실행용 실행파일/cwd/환경이 잘못됐습니다".into()); }
    let cwd = project_path(root, &command.cwd)?;
    if !cwd.is_dir() { return Err("검증 작업 디렉터리가 디렉터리가 아닙니다".into()); }
    if !command.program.contains('/') {
        if let Some(path) = command.environment.get("PATH") {
            return Ok(execution_tools::resolve(&cwd, &command.program, Some(path.as_ref()))?);
        }
    }
    let invocation = executable_path(root, &command.program)?;
    Ok(execution_tools::resolve(&cwd, invocation.to_str().ok_or("실행파일 경로가 잘못됐습니다")?, None)?)
}

/// Builds the runner's process from a captured invocation; does not spawn or search PATH.
pub fn process_command(root: &Path, command: &managed::Command, executable: &Executable) -> Result<std::process::Command> {
    executable.check_target()?;
    let mut process = std::process::Command::new(&executable.invocation);
    process.args(&command.args)
        .current_dir(project_path(root, &command.cwd)?)
        .env_clear().envs(&command.environment);
    Ok(process)
}

/// Actual executable selections captured with a manifest, never caller-supplied identities.
pub struct CapturedInputs {
    /// The existing serializable input contract; canonical replay stays filesystem-free.
    pub snapshot: Snapshot,
    /// Invocation paths tied to this observation, indexed by the original check IDs.
    pub executables: BTreeMap<String, Executable>,
}

fn once(root: &Path, definition: &Definition) -> Result<CapturedInputs> {
    managed::validate_definition(definition)?;
    let mut frozen = Vec::new();
    for (key, dependencies) in &definition.frozen {
        let inputs = dependencies
            .iter()
            .map(|d| Ok((d.id.clone(), dependency(root, d)
                .map_err(|error| format!("검증 frozen {key:?}: {error}"))?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        frozen.push(Input { key: key.clone(), sha256: digest(&serde_json::to_vec(&inputs)?) });
    }
    let mut checks = BTreeMap::new();
    let mut executables = BTreeMap::new();
    let mut byte_cache = ToolBytes::new();
    let mut toolchains = BTreeMap::<String, serde_json::Value>::new();
    for check in &definition.checks {
        let mut inputs = check
            .dependencies
            .iter()
            .map(|d| {
                Ok(Input { key: format!("dependency:{}", d.id), sha256: dependency(root, d)
                    .map_err(|error| format!("검증 검사 {:?}: {error}", check.id))? })
            })
            .collect::<Result<Vec<_>>>()?;
        let executable = command_executable(root, &check.command)
            .map_err(|error| format!("검증 검사 {:?}: {error}", check.id))?;
        crate::codex_hook::workspace_scope::verification_executable(
            root.parent().ok_or("ProjectRoot에 부모 경로가 없습니다")?, root, &executable,
        ).map_err(|error| format!("검증 검사 {:?} command.program {:?} command.cwd {:?}: {error}",
            check.id, check.command.program, check.command.cwd))?;
        let program = &executable.invocation;
        // Record the resolved tool bytes as well as the invoked spelling (e.g. a Cargo proxy).
        let resolved = &executable.target;
        let tool_error = |error: &dyn std::fmt::Display| format!("검증 검사 {:?} 실행파일 {program:?} (대상 {resolved:?}): {error}", check.id);
        let (_, bytes_hash, readonly) = tool_bytes(resolved, &mut byte_cache).map_err(|error| tool_error(&error))?;
        executable.check_target().map_err(|error| tool_error(&error))?;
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
            let actual = rust_toolchain(root, &check.command, program, &mut byte_cache).map_err(|error| tool_error(&error))?;
            toolchains.insert(toolchain_key, actual.clone());
            actual
        };
        // Preserve the legacy absolute/relative digest. PATH lookup additionally binds the
        // selected invocation (two shims can resolve to the same file but behave differently).
        let identity = (resolved, bytes_hash, readonly, toolchain);
        let identity_bytes = if !check.command.program.contains('/') && check.command.environment.contains_key("PATH") {
            serde_json::to_vec(&(program, &identity))?
        } else { serde_json::to_vec(&identity)? };
        inputs.push(Input { key: "executable".into(), sha256: digest(&identity_bytes) });
        inputs.push(Input {
            key: "command".into(),
            sha256: digest(&serde_json::to_vec(&check.command)?),
        });
        inputs.sort_by(|a, b| a.key.cmp(&b.key));
        checks.insert(check.id.clone(), inputs);
        executables.insert(check.id.clone(), executable);
    }
    let result = Snapshot { frozen, checks };
    managed::validate_snapshot(definition, &result)?;
    Ok(CapturedInputs { snapshot: result, executables })
}

/// Captures a consistent manifest without running checks or treating timestamps as identity.
/// Only independently discovered host Rustup may answer the fixed path queries above.
pub fn capture(root: &Path, definition: &Definition) -> Result<Snapshot> {
    Ok(capture_resolved(root, definition)?.snapshot)
}

/// Captures inputs and returns the same absolute invocation paths for the actual runner.
/// Caller argv/environment are authorized separately against the current attempt's scope.
pub fn capture_resolved(root: &Path, definition: &Definition) -> Result<CapturedInputs> {
    let first = once(root, definition)?;
    let second = once(root, definition)?;
    if second.snapshot != first.snapshot || second.executables != first.executables {
        return Err("스냅샷 캡처 중 검증 입력이 바뀌었습니다".into());
    }
    Ok(second)
}

/// Production dispatch boundary: supplied hashes cannot enter through the v2 request decoder.
pub fn prepare_request(text: &str, root: &Path) -> Result<String> {
    let Some(definition) = managed::request_definition(text)? else { return Ok(text.to_owned()) };
    Ok(managed::capture_request(text, capture(root, &definition)?)?)
}
