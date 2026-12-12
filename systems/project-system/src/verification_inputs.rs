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

// Scope/observation-integrity failures cannot become check-local preparation failures.
// Keep this distinction through diagnostic context, without classifying error text.
#[derive(Debug)]
struct CaptureProtectionError(String);
impl std::fmt::Display for CaptureProtectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(&self.0) }
}
impl Error for CaptureProtectionError {}

fn protection_error(message: impl Into<String>) -> Box<dyn Error + Send + Sync> {
    Box::new(CaptureProtectionError(message.into()))
}

fn input_context(context: impl std::fmt::Display, error: Box<dyn Error + Send + Sync>) -> Box<dyn Error + Send + Sync> {
    let message = format!("{context}: {error}");
    if error.is::<CaptureProtectionError>() { protection_error(message) } else { message.into() }
}

/// Resolves a plain path inside ProjectRoot, rejecting traversal and symlink aliases.
pub fn project_path(root: &Path, relative: &str) -> Result<PathBuf> {
    if root.canonicalize().map_err(|e| protection_error(e.to_string()))? != root || !root.is_dir() {
        return Err(protection_error("verification requires canonical ProjectRoot"));
    }
    if relative == "." {
        return Ok(root.to_path_buf());
    }
    let mut path = root.to_path_buf();
    if relative.is_empty() {
        return Err(protection_error("empty verification path"));
    }
    for part in Path::new(relative).components() {
        let Component::Normal(name) = part else {
            return Err(protection_error("verification path must be ProjectRoot-relative"));
        };
        if name == ".git" || name == ".xavi" {
            return Err(protection_error("verification input cannot read system storage"));
        }
        path.push(name);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(protection_error("verification input cannot follow project symlinks"));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(protection_error(e.to_string())),
        }
    }
    Ok(path)
}

fn digest(bytes: &[u8]) -> String {
    Sha256Digest::of_payload(bytes).to_string()
}

fn serialized_digest(value: &impl serde::Serialize) -> Result<String> {
    let bytes = serde_json::to_vec(value)?;
    Ok(digest(&bytes))
}

type ToolBytes = BTreeMap<PathBuf, (String, bool)>;

fn tool_bytes(path: &Path, cache: &mut ToolBytes) -> Result<(PathBuf, String, bool)> {
    let observation = (|| -> Result<_> {
    let resolved = path.canonicalize()?;
    let (hash, readonly) = if let Some(known) = cache.get(&resolved) {
        known.clone()
    } else {
        let before = fs::metadata(&resolved)?;
        if !before.is_file() { return Err("toolchain input is not a regular file".into()); }
        let bytes = fs::read(&resolved)?;
        let after = fs::metadata(&resolved)?;
        if before.len() != after.len() || before.modified()? != after.modified()? {
            return Err("verification executable changed during capture".into());
        }
        let identity = (digest(&bytes), after.permissions().readonly());
        cache.insert(resolved.clone(), identity.clone());
        identity
    };
    if path.canonicalize()? != resolved { return Err("toolchain link changed during capture".into()); }
    Ok((resolved, hash, readonly))
    })();
    observation.map_err(|error| protection_error(error.to_string()))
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
    let rustup = program.parent().ok_or("Cargo has no parent")?.join("rustup");
    if !execution_tools::same_file(program, &rustup) {
        return Ok(serde_json::Value::Null);
    }
    let Some(host_path) = std::env::var_os("PATH") else { return Ok(serde_json::Value::Null) };
    let Ok(host) = execution_tools::resolve(&std::env::current_dir()?, "rustup", Some(&host_path)) else {
        return Ok(serde_json::Value::Null);
    };
    let bootstrap = root.parent().ok_or("ProjectRoot has no parent")?;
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
            return Err("host Rustup metadata is unavailable; no installation or verification was started".into());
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
            return Err("Rustup returned no installed executable".into());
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
    let mut files = crate::code_snapshot::capture(root, &[path.to_owned()])
        .map_err(|error| protection_error(error.to_string()))?;
    let bytes = files.remove(0).bytes()?;
    if bytes.is_none() && !allow_missing {
        return Err(format!("required verification input is absent: {path}").into());
    }
    Ok(bytes)
}

// Exclusions select names below an already validated tree base; they grant no read.
// Keep ordinary alias checks, but do not inspect storage that traversal always skips.
fn exclusion_path(base: &Path, relative: &str) -> Result<PathBuf> {
    if relative == "." {
        return Err(protection_error("cannot exclude the whole input tree"));
    }
    if relative.is_empty() || relative.contains('\0') {
        return Err(protection_error("empty or invalid tree exclusion"));
    }
    let mut path = base.to_path_buf();
    let mut storage = false;
    for part in Path::new(relative).components() {
        let Component::Normal(name) = part else {
            return Err(protection_error("tree exclusion must be relative to its tree without traversal"));
        };
        path.push(name);
        storage |= name == ".git" || name == ".xavi";
        if storage { continue; }
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(protection_error(format!("tree exclusion cannot follow symlinks at {path:?}")));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(protection_error(format!("cannot inspect exclusion target {path:?}: {e}"))),
        }
    }
    Ok(path)
}

fn tree(root: &Path, relative: &str, exclude: &[String]) -> Result<BTreeMap<String, String>> {
    let base = project_path(root, relative)?;
    match fs::metadata(&base) {
        Ok(meta) if meta.is_dir() => {},
        Err(error) if error.kind() == std::io::ErrorKind::NotFound =>
            return Err(format!("verification tree is not a directory: {base:?}").into()),
        Ok(_) => return Err(protection_error(format!("verification tree is not a directory: {base:?}"))),
        Err(error) => return Err(protection_error(format!("cannot inspect input tree {base:?}: {error}"))),
    }
    let mut exclusions = Vec::new();
    for (index, path) in exclude.iter().enumerate() {
        exclusions.push(exclusion_path(&base, path).map_err(|error| {
            input_context(format!("tree.exclude[{index}] {path:?} (tree base {base:?})"), error)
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
            .map_err(|error| protection_error(format!("cannot enumerate tree directory {dir:?}: {error}")))?;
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
                .map_err(|error| protection_error(format!("cannot inspect tree entry {path:?}: {error}")))?;
            if meta.file_type().is_symlink() {
                return Err(protection_error(format!("input tree contains a symlink at {path:?}; use a reviewed explicit scope")));
            }
            if meta.is_dir() {
                visit(root, &path, exclusions, out)?;
            } else if meta.is_file() {
                let relative = path.strip_prefix(root)?.to_str()
                    .ok_or_else(|| protection_error(format!("non-UTF8 input path at {path:?}")))?;
                let bytes = file_bytes(root, relative, false)
                    .map_err(|error| input_context(format!("tree file {path:?}"), error))?
                    .ok_or_else(|| protection_error(format!("tree input disappeared at {path:?}")))?;
                out.insert(relative.to_owned(), digest(&bytes));
            } else {
                return Err(protection_error(format!("input tree contains a non-regular file at {path:?}")));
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
        input_context(format!("dependency {:?} {kind}.path {path:?} (ProjectRoot {root:?})", dependency.id), error)
    })
}

fn dependency_digest(root: &Path, dependency: &Dependency) -> Result<String> {
    let observation = match &dependency.source {
        InputSource::File { path, allow_missing } => file_bytes(root, path, *allow_missing)?
            .map(|bytes| serde_json::json!({"present":true,"sha256":digest(&bytes)}))
            .unwrap_or_else(|| serde_json::json!({"present":false})),
        InputSource::Section { path, begin, end } => {
            let bytes = file_bytes(root, path, false)?.ok_or("section file absent")?;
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
                return Err("section delimiters must occur once in the declared order".into());
            }
            serde_json::json!({"sha256":digest(&bytes[starts[0]..ends[0]])})
        }
        InputSource::Tree { path, exclude } => serde_json::to_value(tree(root, path, exclude)?)?,
    };
    serialized_digest(&(dependency, observation))
}

/// Resolves the legacy absolute or ProjectRoot-relative executable spelling.
pub fn executable(root: &Path, program: &str) -> Result<PathBuf> {
    let path = executable_path(root, program)?;
    Ok(execution_tools::resolve(root, path.to_str().ok_or("invalid executable path")?, None)?.invocation)
}

fn executable_path(root: &Path, program: &str) -> Result<PathBuf> {
    if !Path::new(program).is_absolute() {
        for component in Path::new(program).components() {
            match component {
                Component::Normal(name) if name != ".git" && name != ".xavi" => {}
                Component::CurDir => {}
                _ => return Err("verification executable must be absolute or ProjectRoot-relative".into()),
            }
        }
    }
    Ok(if Path::new(program).is_absolute() { PathBuf::from(program) } else { root.join(program) })
}

/// Uses only the command's declared environment, preserving legacy relative tool paths.
pub fn command_executable(root: &Path, command: &managed::Command) -> Result<Executable> {
    resolve_command_executable(root, command).map_err(|error| {
        input_context(format!("command.program {:?} command.cwd {:?}", command.program, command.cwd), error)
    })
}

fn resolve_command_executable(root: &Path, command: &managed::Command) -> Result<Executable> {
    // Validate new OS observations here, not in the historical definition decoder.
    // Old immutable instructions/receipts must remain replayable even if spawn failed.
    if command.program.contains('\0') || command.cwd.contains('\0')
        || command.environment.iter().any(|(name, value)| name.contains(['=', '\0']) || value.contains('\0'))
    { return Err("invalid executable/cwd/environment for process execution".into()); }
    let cwd = project_path(root, &command.cwd)?;
    if !cwd.is_dir() { return Err("verification cwd is not a directory".into()); }
    if !command.program.contains('/') {
        if let Some(path) = command.environment.get("PATH") {
            return Ok(execution_tools::resolve(&cwd, &command.program, Some(path.as_ref()))?);
        }
    }
    let invocation = executable_path(root, &command.program)?;
    Ok(execution_tools::resolve(&cwd, invocation.to_str().ok_or("invalid executable path")?, None)?)
}

/// Builds the runner's process from a captured invocation; does not spawn or search PATH.
pub fn process_command(root: &Path, command: &managed::Command, executable: &Executable) -> Result<std::process::Command> {
    command.require_supported_input()?;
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

fn once(root: &Path, definition: &Definition, baseline: Option<&Snapshot>) -> Result<CapturedInputs> {
    managed::validate_definition(definition)?;
    let mut frozen = Vec::new();
    for (key, dependencies) in &definition.frozen {
        let inputs = dependencies
            .iter()
            .map(|d| Ok((d.id.clone(), dependency(root, d)
                .map_err(|error| format!("verification frozen {key:?}: {error}"))?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        frozen.push(Input { key: key.clone(), sha256: serialized_digest(&inputs)? });
    }
    let mut checks = BTreeMap::new();
    let mut executables = BTreeMap::new();
    let mut unavailable = BTreeMap::new();
    let mut byte_cache = ToolBytes::new();
    let mut toolchains = BTreeMap::<String, serde_json::Value>::new();
    for check in &definition.checks {
        if let Some(original) = baseline.and_then(|s| s.unavailable_checks.as_ref()).and_then(|m| m.get(&check.id)) {
            unavailable.insert(check.id.clone(),original.clone());
            continue;
        }
        // Scope/alias violations are not local missing prerequisites and must not be hidden
        // by a v3 unavailable observation. Missing ordinary paths still pass this scope check.
        if definition.version == 3 {
            project_path(root,&check.command.cwd)?;
            executable_path(root,&check.command.program)?;
            for dependency in &check.dependencies {
                let (InputSource::File { path, .. } | InputSource::Section { path, .. } | InputSource::Tree { path, .. }) = &dependency.source;
                project_path(root,path)?;
            }
        }
        let mut field = "dependencies".to_owned();
        let mut target = check.id.clone();
        let mut authority_error = false;
        let observation = (|| -> Result<_> {
        let mut inputs = check
            .dependencies
            .iter()
            .map(|d| {
                field = format!("dependencies[{}]",d.id);
                target = serde_json::to_string(&d.source)?;
                Ok(Input { key: format!("dependency:{}", d.id), sha256: dependency(root, d)
                    .map_err(|error| input_context(format!("verification check {:?}", check.id), error))? })
            })
            .collect::<Result<Vec<_>>>()?;
        field = "command.program/cwd".into();
        target = format!("{} (cwd {})",check.command.program,check.command.cwd);
        let executable = command_executable(root, &check.command)
            .map_err(|error| input_context(format!("verification check {:?}", check.id), error))?;
        authority_error = true;
        crate::codex_hook::workspace_scope::verification_executable(
            root.parent().ok_or("ProjectRoot has no parent")?, root, &executable,
        ).map_err(|error| format!("verification check {:?} command.program {:?} command.cwd {:?}: {error}",
            check.id, check.command.program, check.command.cwd))?;
        authority_error = false;
        field = "command.input_mode".into();
        target = format!("{:?}", check.command.input_mode);
        check.command.require_supported_input()?;
        field = "command.executable/toolchain".into();
        let program = &executable.invocation;
        // Record the resolved tool bytes as well as the invoked spelling (e.g. a Cargo proxy).
        let resolved = &executable.target;
        let tool_context = format!("verification check {:?} executable {program:?} (target {resolved:?})", check.id);
        let (_, bytes_hash, readonly) = tool_bytes(resolved, &mut byte_cache).map_err(|error| input_context(&tool_context,error))?;
        executable.check_target().map_err(|error| protection_error(format!("{tool_context}: {error}")))?;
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
            let actual = rust_toolchain(root, &check.command, program, &mut byte_cache).map_err(|error| input_context(&tool_context,error))?;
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
            sha256: serialized_digest(&check.command)?,
        });
        inputs.sort_by(|a, b| a.key.cmp(&b.key));
        Ok((inputs,executable))
        })();
        match observation {
            Ok((inputs,executable)) => {
                checks.insert(check.id.clone(), inputs);
                executables.insert(check.id.clone(), executable);
            }
            Err(error) if definition.version == 3 && baseline.is_none() && !authority_error
                && !error.is::<CaptureProtectionError>() => {
                unavailable.insert(check.id.clone(),managed::UnavailableCheck { field, target, error:error.to_string() });
            }
            Err(error) => return Err(error),
        }
    }
    let result = Snapshot { frozen, checks, unavailable_checks: (definition.version == 3).then_some(unavailable) };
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
    capture_with_baseline(root,definition,None)
}

fn capture_with_baseline(root: &Path, definition: &Definition, baseline: Option<&Snapshot>) -> Result<CapturedInputs> {
    if let Some(baseline) = baseline { managed::validate_snapshot(definition,baseline)?; }
    let first = once(root, definition, baseline)?;
    let second = once(root, definition, Some(&first.snapshot))?;
    if second.snapshot != first.snapshot || second.executables != first.executables {
        return Err("verification inputs changed during snapshot capture".into());
    }
    Ok(second)
}


/// Re-observes frozen and initially ready inputs, retaining original local failures verbatim.
/// A newly lost ready input is an error, never a newly skippable check.
pub fn capture_for_injection(root: &Path, injection: &ody_domain::canonical_delegation::CompleteDelegatedInjection) -> Result<CapturedInputs> {
    let definition = managed::definition(injection)?.ok_or("managed definition missing")?;
    let baseline = managed::snapshot(injection)?;
    capture_with_baseline(root,&definition,Some(&baseline))
}

/// Capture only, without an attempt or any claim of command eligibility.
pub fn prepare_request(text: &str, root: &Path) -> Result<String> {
    let Some(definition) = managed::request_definition(text)? else { return Ok(text.to_owned()) };
    Ok(managed::capture_request(text, capture(root, &definition)?)?)
}

/// Fresh preparation and dispatch use the runner's policy on this attempt's
/// actual argv. Neither execution authority nor a reservation is created here.
pub fn prepare_request_for_attempt(
    text: &str, project: &Path, cycle: &str, attempt: u64,
) -> Result<String> {
    use ody_application::services::control_boundary_service::verification_command_paths;
    let Some(definition) = managed::request_definition(text)? else { return Ok(text.to_owned()) };
    let captured = capture_resolved(project, &definition)?;
    let (request, order) = managed::capture_request_with_ready_order(text, captured.snapshot)?;
    let root = project.parent().ok_or("ProjectRoot has no BootstrapRoot")?;
    let root_text = root.to_str().ok_or("invalid BootstrapRoot")?;
    let (evidence, runtime) = verification_command_paths(&request, root_text, cycle, attempt)?;
    let commands = definition.checks.iter().map(|c| (&c.id, &c.command)).collect::<BTreeMap<_, _>>();
    for id in order {
        let tool = captured.executables.get(&id).ok_or("captured executable is missing")?;
        let mut command = *commands.get(&id).ok_or("verification command is missing")?;
        let resolved;
        if !command.argument_bindings.is_empty() {
            resolved = managed::resolve_command(command, cycle, attempt, root_text)?;
            command = &resolved;
        }
        crate::codex_hook::workspace_scope::verification_command_resolved(
            root, project, command, tool, &evidence, &runtime,
        ).map_err(|error| format!("verification check {id:?} command: {error}"))?;
    }
    Ok(request)
}
