//! Bounded recognition of command execution, known direct writes, and direct patch effects.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use ody_application::services::control_boundary_service::ProductEffect;

use super::CodexHookInput;
use super::shell_directory::{ShellDirectory, validate_cd_flow};

mod code_writes;
pub use code_writes::explicit_code_write_paths;

/// A known effect set or an invocation that remains on its existing tool path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProductEffectObservation {
    /// Every identified effect must be allowed for the current actor.
    Known(BTreeSet<ProductEffect>),
    /// No rule identified a product effect.
    NoKnownProductEffect,
    /// Literal execution could not be resolved within the deliberately small grammar.
    Unclassified,
}

#[derive(Debug, Clone)]
pub(super) struct Word {
    pub(super) value: String,
    pub(super) literal: bool,
    pub(super) quoted: bool,
    /// An unquoted pattern can expand to more than one argv element, even in a partly quoted word.
    pub(super) shell_glob: bool,
    pub(super) redirection: bool,
}

#[derive(Debug, Clone)]
pub(super) enum Token {
    Word(Word),
    // '&' is &&, '!' is ||, '|' is a pipeline, '+' is background execution.
    Separator(char),
    Unknown,
}

/// Classifies only the supported local Pre surfaces. It never grants tool permission.
#[must_use]
pub fn classify(
    input: &CodexHookInput,
    _bootstrap_root: &Path,
    project_root: &Path,
) -> ProductEffectObservation {
    if !input.is_pre_tool_use() {
        return ProductEffectObservation::NoKnownProductEffect;
    }
    let Some(tool) = input.tool_activity() else {
        return ProductEffectObservation::NoKnownProductEffect;
    };
    if tool.tool_name == "apply_patch" {
        return known(ProductEffect::DirectWrite);
    }
    let Some(bash) = input.bash_pre_tool() else {
        return ProductEffectObservation::NoKnownProductEffect;
    };
    let Ok(workdir) = input.shell_working_directory() else {
        return ProductEffectObservation::Unclassified;
    };
    classify_shell(bash.command(), workdir.as_deref(), project_root, true)
}

/// Reuses the existing effect rules for a program invocation without fabricating a host event
/// or interpreting literal argv as a shell command. The caller must still enforce authority.
#[must_use]
pub fn classify_literal_command(
    program: &str,
    args: &[String],
    workdir: &Path,
    project_root: &Path,
) -> ProductEffectObservation {
    classify_literal_with_path(program, args, workdir, project_root, None)
}

/// Managed children receive env_clear(); their nested commands must not borrow the hook PATH.
pub fn classify_literal_command_with_environment(
    program: &str, args: &[String], workdir: &Path, project_root: &Path,
    environment: &BTreeMap<String, String>,
) -> ProductEffectObservation {
    let observation = classify_literal_with_path(program, args, workdir, project_root,
        Some(OsStr::new(environment.get("PATH").map(String::as_str).unwrap_or(""))));
    if workdir.starts_with(project_root) && environment.keys().any(|key| execution_environment(key)) {
        let mut effects = match observation { ProductEffectObservation::Known(effects) => effects, _ => BTreeSet::new() };
        effects.insert(ProductEffect::BuildOrRun);
        ProductEffectObservation::Known(effects)
    } else { observation }
}

fn classify_literal_with_path(
    program: &str, args: &[String], workdir: &Path, project_root: &Path,
    inherited_path: Option<&OsStr>,
) -> ProductEffectObservation {
    let words = std::iter::once(program.to_owned())
        .chain(args.iter().cloned())
        .map(|value| Word { value, literal: true, quoted: true, shell_glob: false, redirection: false })
        .collect::<Vec<_>>();
    let mut effects = BTreeSet::new();
    let mut unknown = false;
    classify_command(
        &words,
        &mut Some(ShellDirectory::new(workdir)),
        project_root,
        true,
        &mut effects,
        &mut unknown,
        inherited_path,
    );
    if unknown && workdir.starts_with(project_root) {
        effects.insert(ProductEffect::BuildOrRun);
    }
    if !effects.is_empty() {
        ProductEffectObservation::Known(effects)
    } else if unknown {
        ProductEffectObservation::Unclassified
    } else {
        ProductEffectObservation::NoKnownProductEffect
    }
}

/// Recognizes additions that preserve the active Ody case record's existing contents.
/// The caller must prove current root authority; other case/document writes stay denied.
#[must_use]
pub fn is_case_document_addition(input: &CodexHookInput, bootstrap_root: &Path) -> bool {
    let Some(tool) = input.tool_activity().filter(|tool| tool.tool_name == "apply_patch") else {
        return false;
    };
    let Some(targets) = patch_targets(tool.input) else { return false };
    let Some(body) = tool.input.get("command").or_else(|| tool.input.get("input"))
        .or_else(|| tool.input.get("patch")).and_then(serde_json::Value::as_str)
    else { return false };
    let mut has_addition = false;
    for line in body.lines() {
        if line.starts_with('-') || ["*** Add File: ", "*** Delete File: ", "*** Move to: "]
            .iter().any(|prefix| line.starts_with(prefix))
        {
            return false;
        }
        has_addition |= line.starts_with('+');
    }
    if !has_addition { return false; }
    let cwd = input.working_directory().unwrap_or(bootstrap_root);
    let case = bootstrap_root.join("ody_doc/03_defects_and_cases.md");
    targets.iter().all(|(_, target)| {
        let supplied = Path::new(target);
        let candidate = if supplied.is_absolute() { supplied.to_path_buf() } else { cwd.join(supplied) };
        if candidate != case || !exact_management_document_path(cwd, bootstrap_root, target) {
            return false;
        }
        #[cfg(unix)]
        if let Ok(metadata) = std::fs::symlink_metadata(&candidate) {
            use std::os::unix::fs::MetadataExt as _;
            if metadata.nlink() != 1 { return false; }
        }
        true
    })
}

/// The single project's document system, distinct from bootstrap management documents.
pub const PROJECT_DOCUMENT_FILES: [&str; 9] = [
    "starter.md", "ender.md", "00_base_code_structrue.md", "01_full_implementation_plan.md",
    "02_recent_changes.md", "03_defects_and_cases.md", "03_case_history.md",
    "04_next_session_work.md", "05_read_before_path_that.md",
];

/// Recognizes only direct additions/updates to plain, exact project document paths.
/// This grants no authority: the caller must prove the current closeout root separately.
#[must_use]
pub fn is_project_document_patch(input: &CodexHookInput, project_root: &Path) -> bool {
    let Some(tool) = input.tool_activity().filter(|tool| tool.tool_name == "apply_patch") else {
        return false;
    };
    let Some(targets) = patch_targets(tool.input) else { return false };
    let body = tool.input.get("command").or_else(|| tool.input.get("input"))
        .or_else(|| tool.input.get("patch")).and_then(serde_json::Value::as_str).unwrap_or("");
    if body.lines().any(|line| line.starts_with("*** Delete File: ") || line.starts_with("*** Move to: ")) {
        return false;
    }
    let declared = PROJECT_DOCUMENT_FILES.iter().map(|name| format!("doc/{name}")).collect::<Vec<_>>();
    let cwd = input.working_directory().unwrap_or(project_root);
    targets.iter().all(|(_, path)| {
        let Some(path) = declared_evidence_path(cwd, project_root, &declared, path) else { return false };
        #[cfg(unix)]
        if let Ok(metadata) = std::fs::symlink_metadata(&path) {
            use std::os::unix::fs::MetadataExt as _;
            if metadata.nlink() != 1 { return false; }
        }
        true
    })
}

/// Projects explicit patch paths for display, using the same parser as effect checks.
/// Paths are observations, not proof of permission or successful edits.
#[must_use]
pub fn patch_target_paths(input: &serde_json::Value) -> Option<Vec<&str>> {
    patch_targets(input).map(|targets| targets.into_iter().map(|(_, path)| path).collect())
}

pub(super) fn patch_targets(input: &serde_json::Value) -> Option<Vec<(bool, &str)>> {
    let object = input.as_object()?;
    if object.len() != 1 {
        return None;
    }
    let body = object
        .get("command")
        .or_else(|| object.get("input"))
        .or_else(|| object.get("patch"))
        .and_then(serde_json::Value::as_str);
    let body = body?;
    let lines = body.lines().collect::<Vec<_>>();
    if lines.first() != Some(&"*** Begin Patch") || lines.last() != Some(&"*** End Patch") {
        return None;
    }
    let mut targets = Vec::new();
    let mut last_was_file = false;
    for line in &lines[1..lines.len() - 1] {
        if let Some(path) = line
            .strip_prefix("*** Add File: ")
            .or_else(|| line.strip_prefix("*** Update File: "))
            .or_else(|| line.strip_prefix("*** Delete File: "))
        {
            targets.push((line.starts_with("*** Add File: "), path));
            last_was_file = true;
        } else if let Some(path) = line.strip_prefix("*** Move to: ") {
            if !last_was_file {
                return None;
            }
            targets.push((false, path));
            last_was_file = false;
        }
    }
    (!targets.is_empty()).then_some(targets)
}

/// Recognizes only new files already declared by the current verification instruction.
/// The caller must prove the current Stage 8 actor and validate the declaration's attempt scope.
#[must_use]
pub fn is_declared_verification_evidence_addition(
    input: &CodexHookInput,
    bootstrap_root: &Path,
    declared_files: &[String],
) -> bool {
    let Some(tool) = input.tool_activity().filter(|tool| tool.tool_name == "apply_patch") else {
        return false;
    };
    let Some(targets) = patch_targets(tool.input) else { return false };
    let Ok(root) = std::fs::canonicalize(bootstrap_root) else { return false };
    let Ok(cwd) = std::env::current_dir() else { return false };
    let cwd = input.working_directory().unwrap_or(&cwd);
    targets.iter().all(|(addition, target)| *addition &&
        is_new_declared_evidence_path(cwd, &root, declared_files, target))
}

pub(super) fn is_new_declared_evidence_path(
    cwd: &Path,
    root: &Path,
    declared_files: &[String],
    target: &str,
) -> bool {
    declared_evidence_path(cwd, root, declared_files, target)
        .is_some_and(|path| !path.exists())
}

pub(super) fn is_declared_evidence_read(
    cwd: &Path,
    root: &Path,
    declared_files: &[String],
    target: &str,
) -> bool {
    // The declaration grants the read, including checking whether an interrupted
    // run created its output. Let the reader report NotFound. The shared path
    // validation still rejects directories, links and undeclared targets.
    declared_evidence_path(cwd, root, declared_files, target).is_some()
}

/// Preparing a declared file's immediate parent is the same directory creation
/// already needed by Add File. The current delegate's authority is checked by the caller.
pub(super) fn is_declared_evidence_parent(
    cwd: &Path,
    root: &Path,
    declared_files: &[String],
    target: &str,
) -> Result<bool, String> {
    let Some(candidate) = declared_candidate(cwd, root, target) else { return Ok(false) };
    let Some(file) = declared_files.iter().find(|file| {
        root.join(file).parent() == Some(candidate.as_path())
    }) else { return Ok(false) };
    if declared_evidence_path(root, root, declared_files, file).is_none() {
        return Err(target.to_owned());
    }
    Ok(true)
}

fn declared_evidence_path(
    cwd: &Path,
    root: &Path,
    declared_files: &[String],
    target: &str,
) -> Option<std::path::PathBuf> {
    if target.trim() != target { return None; }
    let candidate = declared_candidate(cwd, root, target)?;
    let relative = candidate.strip_prefix(root).ok()?;
    if !declared_files.iter().any(|file| relative.to_str() == Some(file.as_str())) {
        return None;
    }
    plain_declared_path(root, &candidate, false)
}

/// Runtime paths are selected by the current verification instruction and actor upstream.
pub(super) fn is_declared_runtime_path(
    cwd: &Path,
    root: &Path,
    declared_directories: &[String],
    target: &str,
) -> Result<bool, String> {
    let Some(candidate) = declared_candidate(cwd, root, target) else { return Ok(false) };
    if !declared_directories.iter().any(|directory| candidate.starts_with(root.join(directory))) {
        return Ok(false);
    }
    if plain_declared_path(root, &candidate, true).is_none() {
        return Err(target.to_owned());
    }
    Ok(true)
}

/// Resolve only a relative path's leading cwd traversal. Do not canonicalize the
/// declared suffix: links, internal parent aliases and missing-parent detours must
/// still fail the exact declaration and plain-file checks below.
fn declared_candidate(cwd: &Path, root: &Path, target: &str) -> Option<PathBuf> {
    // Parent/runtime directory names may end in spaces; preserve their exact bytes.
    // The evidence-file contract applies its own trim check at the caller.
    if target.is_empty() || target.contains('\0') { return None; }
    let supplied = Path::new(target);
    if supplied.is_absolute() { return Some(supplied.to_path_buf()); }
    let mut suffix = supplied.components();
    let mut base = cwd.to_path_buf();
    loop {
        match suffix.clone().next() {
            Some(std::path::Component::CurDir) => { suffix.next(); }
            Some(std::path::Component::ParentDir) => {
                plain_declared_path(root, &base, true)?;
                if base == root || !base.is_dir() { return None; }
                base.pop();
                suffix.next();
            }
            _ => break,
        }
    }
    Some(base.join(suffix.as_path()))
}

fn plain_declared_path(root: &Path, candidate: &Path, allow_directory: bool) -> Option<PathBuf> {
    let relative = candidate.strip_prefix(root).ok()?;
    // Inspect each component without following links, including already-existing parents.
    let mut path = root.to_path_buf();
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else { return None };
        path.push(name);
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() && (path != candidate || allow_directory) => {}
            Ok(metadata) if metadata.is_file() && path == candidate => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return None,
        }
    }
    Some(candidate.to_path_buf())
}

pub(super) fn exact_project_document_read_path(cwd: &Path, project_root: &Path, text: &str) -> bool {
    if text.is_empty() || text.trim() != text || text.contains('\0') { return false; }
    let supplied = Path::new(text);
    let candidate = if supplied.is_absolute() { supplied.to_path_buf() } else { cwd.join(supplied) };
    PROJECT_DOCUMENT_FILES.iter().any(|name| candidate == project_root.join("doc").join(name))
        && candidate.parent().is_some_and(Path::is_dir)
        && plain_declared_path(project_root, &candidate, false).is_some()
}

pub(super) fn exact_management_document_path(cwd: &Path, bootstrap_root: &Path, text: &str) -> bool {
    if text.trim() != text || text.is_empty() || text.contains('\0') {
        return false;
    }
    let supplied = Path::new(text);
    let candidate =
        if supplied.is_absolute() { supplied.to_path_buf() } else { cwd.join(supplied) };
    let Ok(relative) = candidate.strip_prefix(bootstrap_root) else { return false };
    let mut current = bootstrap_root.to_path_buf();
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else { return false };
        current.push(name);
        if std::fs::symlink_metadata(&current).is_ok_and(|m| m.file_type().is_symlink()) {
            return false;
        }
    }
    let Some(parent) = candidate.parent().and_then(|parent| std::fs::canonicalize(parent).ok())
    else {
        return false;
    };
    let Some(name) = candidate.file_name() else { return false };
    let exact = parent.join(name);
    if std::fs::symlink_metadata(&candidate).is_ok_and(|metadata| metadata.file_type().is_symlink())
    {
        return false;
    }
    let Ok(root) = std::fs::canonicalize(bootstrap_root) else { return false };
    let Some(relative) = exact.strip_prefix(root).ok() else { return false };
    let text = relative.to_string_lossy();
    matches!(
        text.as_ref(),
        "starter.md"
            | "ender.md"
            | "AGENTS.md"
            | "JOB_CYCLE_FLOW.md"
            | "WORKFLOW.md"
            | "ody_doc/00_base_code_structrue.md"
            | "ody_doc/01_full_implementation_plan.md"
            | "ody_doc/02_recent_changes.md"
            | "ody_doc/03_defects_and_cases.md"
            | "ody_doc/03_case_history.md"
            | "ody_doc/04_next_session_work.md"
            | "ody_doc/05_read_before_path_that.md"
    ) || relative.parent() == Some(Path::new(""))
        && text.strip_prefix("Case_").and_then(|s| s.strip_suffix("_plan.md")).is_some_and(
            |number| !number.starts_with('0') && number.parse::<u64>().is_ok_and(|value| value > 0),
        )
}

fn known(effect: ProductEffect) -> ProductEffectObservation {
    ProductEffectObservation::Known(BTreeSet::from([effect]))
}

fn classify_shell(
    command: &str,
    workdir: Option<&Path>,
    project_root: &Path,
    allow_nested_shell: bool,
) -> ProductEffectObservation {
    let cwd = workdir.map(ShellDirectory::new);
    classify_shell_with_path(command, cwd.as_ref(), project_root, allow_nested_shell, None)
}

fn classify_shell_with_path(
    command: &str, workdir: Option<&ShellDirectory>, project_root: &Path,
    allow_nested_shell: bool, inherited_path: Option<&OsStr>,
) -> ProductEffectObservation {
    let tokens = tokenize(command);
    if validate_cd_flow(&tokens).is_err() { return ProductEffectObservation::Unclassified; }
    let mut effects = BTreeSet::new();
    let mut unknown = false;
    let mut words = Vec::new();
    let mut cwd = workdir.cloned();
    let mut search_path = inherited_path.map(OsString::from);
    for token in tokens {
        match token {
            Token::Word(word) => words.push(word),
            Token::Separator(_) => {
                classify_command(
                    &words,
                    &mut cwd,
                    project_root,
                    allow_nested_shell,
                    &mut effects,
                    &mut unknown,
                    search_path.as_deref(),
                );
                update_shell_path(&words, &mut search_path);
                words.clear();
            }
            Token::Unknown => {
                classify_command(
                    &words,
                    &mut cwd,
                    project_root,
                    allow_nested_shell,
                    &mut effects,
                    &mut unknown,
                    search_path.as_deref(),
                );
                unknown = true;
                words.clear();
                break;
            }
        }
    }
    classify_command(
        &words,
        &mut cwd,
        project_root,
        allow_nested_shell,
        &mut effects,
        &mut unknown,
        search_path.as_deref(),
    );
    if unknown && cwd.as_ref().is_some_and(|path| path.starts_with(project_root)) {
        effects.insert(ProductEffect::BuildOrRun);
    }
    if !effects.is_empty() {
        ProductEffectObservation::Known(effects)
    } else if unknown {
        ProductEffectObservation::Unclassified
    } else {
        ProductEffectObservation::NoKnownProductEffect
    }
}

fn classify_command(
    words: &[Word],
    cwd: &mut Option<ShellDirectory>,
    project_root: &Path,
    allow_nested_shell: bool,
    effects: &mut BTreeSet<ProductEffect>,
    unknown: &mut bool,
    inherited_path: Option<&OsStr>,
) {
    // Shell operators are not executable arguments (notably for nested sh -c and Cargo).
    let mut arguments = Vec::new();
    let mut tokens = words.iter();
    while let Some(word) = tokens.next() {
        if word.redirection {
            tokens.next();
        } else {
            arguments.push(word.clone());
        }
    }
    let words = arguments.as_slice();
    let position = command_start(words, cwd.as_deref(), project_root, inherited_path);
    if words.is_empty() { return; }
    if cwd.as_ref().is_some_and(|path| path.starts_with(project_root))
        && words[..position].iter().any(|word| word.value.split_once('=').is_some_and(|(key,_)| execution_environment(key)))
    { effects.insert(ProductEffect::BuildOrRun); }
    let Some(executable) = words.get(position) else {
        return;
    };
    if !executable.literal {
        *unknown = true;
        return;
    }
    let args = &words[position + 1..];
    if super::shell_directory::builtin_cd(words, position) {
        let unknown_directory = ShellDirectory::new(Path::new(""));
        match cwd.as_ref().unwrap_or(&unknown_directory).change(args) {
            Ok(next) => *cwd = Some(next),
            Err(_) => { *unknown = true; *cwd = None; }
        }
        return;
    }
    let basename = Path::new(&executable.value).file_name().and_then(|name| name.to_str());
    match basename {
        Some("cargo") => {
            let mut cargo_effects = BTreeSet::new();
            classify_cargo(args, &mut cargo_effects, unknown);
            if cargo_effects.is_empty()
                && cwd.as_ref().is_some_and(|path| path.starts_with(project_root))
                && !known_tool(executable, &words[..position], cwd.as_deref(), project_root, inherited_path)
            { cargo_effects.insert(ProductEffect::BuildOrRun); }
            effects.extend(cargo_effects);
        }
        Some("rustc") => {
            if !(args.len() == 1
                && args[0].literal
                && matches!(args[0].value.as_str(), "--version" | "-V" | "--help" | "-h")
                && known_tool(executable, &words[..position], cwd.as_deref(), project_root, inherited_path))
            {
                effects.insert(ProductEffect::BuildOrRun);
            }
        }
        Some("sh" | "bash" | "zsh")
            if args.first().is_some_and(|word| {
                word.literal && matches!(word.value.as_str(), "-c" | "-lc")
            }) && known_tool(executable, &words[..position], cwd.as_deref(), project_root, inherited_path) =>
        {
            if allow_nested_shell && args.len() == 2 && args[1].literal {
                let path = execution_path(&words[..position], inherited_path);
                match classify_shell_with_path(&args[1].value, cwd.as_ref(), project_root, false, path.as_deref()) {
                    ProductEffectObservation::Known(found) => effects.extend(found),
                    ProductEffectObservation::Unclassified => *unknown = true,
                    ProductEffectObservation::NoKnownProductEffect => {}
                }
            } else {
                *unknown = true
            }
        }
        Some("sh" | "bash" | "zsh") => {
            if let Some(script) = args.first().filter(|word| word.literal) {
                classify_script_path(
                    &script.value,
                    cwd.as_deref(),
                    project_root,
                    false,
                    effects,
                    unknown,
                );
            } else {
                *unknown = true
            }
            if cwd.as_ref().is_some_and(|path| path.starts_with(project_root)) {
                effects.insert(ProductEffect::BuildOrRun);
            }
        }
        Some("function" | "eval") => *unknown = true,
        _ => {
            if executable.value.contains('$') || executable.value.contains('`') {
                *unknown = true;
            } else {
                classify_script_path(
                    &executable.value,
                    cwd.as_deref(),
                    project_root,
                    true,
                    effects,
                    unknown,
                );
                // Unlisted languages and external tools still execute product work.
                if cwd.as_ref().is_some_and(|path| path.starts_with(project_root))
                    && !read_only_command(executable, args, &words[..position], cwd.as_deref(), project_root, inherited_path)
                {
                    effects.insert(ProductEffect::BuildOrRun);
                }
            }
        }
    }
    if *unknown && cwd.as_ref().is_some_and(|path| path.starts_with(project_root)) {
        effects.insert(ProductEffect::BuildOrRun);
    }
}

pub(super) fn execution_path(prefix: &[Word], inherited: Option<&OsStr>) -> Option<OsString> {
    prefix.iter().filter_map(|word|
        word.literal.then(|| word.value.strip_prefix("PATH=")).flatten()).last()
        .map(OsString::from).or_else(|| inherited.map(OsString::from))
        .or_else(|| std::env::var_os("PATH"))
}

// Literal standalone assignments persist into later commands in the same shell.
pub(super) fn update_shell_path(words: &[Word], path: &mut Option<OsString>) {
    if !words.is_empty() && words.iter().all(|word| word.literal && !word.redirection && assignment(&word.value)) {
        *path = execution_path(words, path.as_deref());
    }
}

fn execution_environment(name: &str) -> bool {
    matches!(name, "BASH_ENV" | "ENV" | "ZDOTDIR" | "LD_PRELOAD" | "LD_LIBRARY_PATH")
        || name.starts_with("DYLD_")
}

/// Only shell builtins or the actual host env executable may unwrap a command prefix.
pub(super) fn command_start(words: &[Word], cwd: Option<&Path>, project_root: &Path, inherited_path: Option<&OsStr>) -> usize {
    let mut position = 0;
    loop {
        while words.get(position).is_some_and(|word| word.literal && assignment(&word.value)) {
            position += 1;
        }
        if words.get(position).is_some_and(|word| word.literal && (word.value == "command"
            || Path::new(&word.value).file_name().is_some_and(|name| name == "env")
                && known_tool(word, &words[..position], cwd, project_root, inherited_path)))
        { position += 1; } else { return position; }
    }
}

pub(super) fn known_tool(program: &Word, prefix: &[Word], cwd: Option<&Path>, project_root: &Path, inherited_path: Option<&OsStr>) -> bool {
    if !program.literal { return false; }
    let Some(cwd) = cwd else { return false };
    let Some(name) = Path::new(&program.value).file_name().and_then(|name| name.to_str()) else { return false };
    let path = execution_path(prefix, inherited_path);
    let Ok(actual) = crate::execution_tools::resolve(cwd, &program.value, path.as_deref()) else { return false };
    !actual.invocation.starts_with(project_root) && !actual.target.starts_with(project_root)
        && crate::execution_tools::matches_path_tool(&actual, cwd, name, std::env::var_os("PATH").as_deref())
}

fn read_only_command(program: &Word, args: &[Word], prefix: &[Word], cwd: Option<&Path>, project_root: &Path, inherited_path: Option<&OsStr>) -> bool {
    let name = Path::new(&program.value).file_name().and_then(|part| part.to_str()).unwrap_or("");
    if matches!(name, "echo" | "printf" | "pwd" | "true" | "false" | "test" | "[" | "type" | "command")
        && !program.value.contains('/')
    { return true; }
    let supported = matches!(name, "cat" | "head" | "tail" | "wc" | "nl" | "rg" | "grep" | "sed" | "ls" | "stat" | "shasum" | "ps" | "pgrep" | "sleep" | "which" | "git" | "echo" | "printf" | "pwd" | "true" | "false" | "test")
        && super::workspace_scope::read_only_reader(name, args)
        || name == "sqlite3" && super::workspace_scope::readonly_sqlite_database(args).is_some();
    if !supported { return false; }
    known_tool(program, prefix, cwd, project_root, inherited_path)
}

pub(super) fn assignment(value: &str) -> bool {
    let Some((name, _)) = value.split_once('=') else { return false };
    !name.is_empty()
        && name.bytes().enumerate().all(|(index, byte)| {
            byte.is_ascii_alphabetic() || byte == b'_' || index > 0 && byte.is_ascii_digit()
        })
}

fn classify_cargo(args: &[Word], effects: &mut BTreeSet<ProductEffect>, unknown: &mut bool) {
    let mut index = 0;
    while let Some(word) = args.get(index) {
        if !word.literal {
            *unknown = true;
            return;
        }
        match word.value.as_str() {
            "--help" | "-h" => return,
            value if value.starts_with('+') && value.len() > 1 => index += 1,
            "-v" | "--verbose" | "-q" | "--quiet" => index += 1,
            "--color" => {
                if args.get(index + 1).is_some_and(|value| {
                    value.literal && matches!(value.value.as_str(), "auto" | "always" | "never")
                }) {
                    index += 2;
                } else {
                    *unknown = true;
                    return;
                }
            }
            value if value.starts_with("--color=") => index += 1,
            value if value.starts_with('-') => {
                *unknown = true;
                return;
            }
            _ => break,
        }
    }
    let Some(subcommand) = args.get(index) else { return };
    if !subcommand.literal {
        *unknown = true;
        return;
    }
    let options = &args[index + 1..];
    let before_separator = options.iter().take_while(|word| word.value != "--").collect::<Vec<_>>();
    if before_separator
        .iter()
        .any(|word| word.literal && matches!(word.value.as_str(), "--help" | "-h"))
    {
        return;
    }
    let effect = match subcommand.value.as_str() {
        "build" | "check" | "run" | "bench" | "doc" => Some(ProductEffect::BuildOrRun),
        "test" => Some(ProductEffect::Verification),
        "clippy" if before_separator.iter().any(|word| word.literal && word.value == "--fix") => {
            Some(ProductEffect::DirectWrite)
        }
        "clippy" => Some(ProductEffect::BuildOrRun),
        "fmt"
            if before_separator.iter().any(|word| word.literal && word.value == "--check")
                || options
                    .iter()
                    .skip_while(|word| word.value != "--")
                    .skip(1)
                    .any(|word| word.literal && word.value == "--check") =>
        {
            Some(ProductEffect::Verification)
        }
        "fmt" | "fix" | "clean" | "install" | "update" => Some(ProductEffect::DirectWrite),
        _ => Some(ProductEffect::BuildOrRun),
    };
    if let Some(effect) = effect {
        effects.insert(effect);
    }
}


fn classify_script_path(
    text: &str,
    cwd: Option<&Path>,
    project_root: &Path,
    require_executable: bool,
    effects: &mut BTreeSet<ProductEffect>,
    unknown: &mut bool,
) {
    let supplied = Path::new(text);
    if !supplied.is_absolute() && !text.contains('/') {
        return;
    }
    let path = if supplied.is_absolute() {
        supplied.to_path_buf()
    } else if let Some(cwd) = cwd {
        cwd.join(supplied)
    } else {
        *unknown = true;
        return;
    };
    let Ok(path) = std::fs::canonicalize(path) else {
        *unknown = true;
        return;
    };
    if !path.starts_with(project_root) || !path.is_file() {
        return;
    }
    #[cfg(unix)]
    if require_executable {
        use std::os::unix::fs::PermissionsExt as _;
        if path.metadata().is_ok_and(|meta| meta.permissions().mode() & 0o111 == 0) {
            return;
        }
    }
    if let Ok(relative) = path.strip_prefix(project_root) {
        let segments = relative.iter().filter_map(|part| part.to_str()).collect::<Vec<_>>();
        if segments.starts_with(&[".xavi", "codex-hooks", "bin"]) {
            return;
        }
        if segments.first() == Some(&"target")
            && (matches!(segments.get(1), Some(&"debug" | &"release"))
                || matches!(segments.get(2), Some(&"debug" | &"release")))
            && segments.len() >= 3
        {
            effects.insert(ProductEffect::BuildOrRun);
            return;
        }
    }
    effects.insert(ProductEffect::BuildOrRun);
}

pub(super) fn tokenize(command: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut chars = command.chars().peekable();
    let mut word = String::new();
    let mut literal = true;
    let mut was_quoted = false;
    let mut shell_glob = false;
    let mut quote = None::<char>;
    let flush = |tokens: &mut Vec<Token>, word: &mut String, literal: &mut bool, was_quoted: &mut bool, shell_glob: &mut bool| {
        if !word.is_empty() || *was_quoted {
            tokens.push(Token::Word(Word {
                value: std::mem::take(word), literal: *literal, quoted: *was_quoted,
                shell_glob: std::mem::take(shell_glob), redirection: false,
            }));
            *literal = true;
            *was_quoted = false;
        }
    };
    while let Some(character) = chars.next() {
        if let Some(q) = quote {
            if character == q {
                quote = None;
                continue;
            }
            // A quoted JSON path such as $.tool_name has no shell expansion.
            // Keep variables, arithmetic/command substitution and backticks dynamic.
            if q == '"' && (character == '`'
                || character == '$' && chars.peek() != Some(&'.')) {
                literal = false;
            }
            if character == '\\' && q == '"' {
                if let Some(next) = chars.next() {
                    // In double quotes, a backslash before ordinary characters is
                    // part of the actual argument, including path and SQL bytes.
                    if !matches!(next, '$' | '`' | '"' | '\\' | '\n') {
                        word.push('\\');
                    }
                    if next != '\n' {
                        word.push(next);
                    }
                } else {
                    tokens.push(Token::Unknown);
                    return tokens;
                }
            } else {
                word.push(character);
            }
            continue;
        }
        match character {
            '\'' | '"' => {
                quote = Some(character);
                was_quoted = true;
            }
            '\\' => {
                if let Some(next) = chars.next() {
                    if next != '\n' {
                        was_quoted = true;
                        word.push(next);
                    }
                } else {
                    tokens.push(Token::Unknown);
                    return tokens;
                }
            }
            ' ' | '\t' | '\r' => flush(&mut tokens, &mut word, &mut literal, &mut was_quoted, &mut shell_glob),
            '&' if chars.peek() == Some(&'>') => {
                flush(&mut tokens, &mut word, &mut literal, &mut was_quoted, &mut shell_glob);
                chars.next();
                let mut value = "&>".to_owned();
                if chars.peek() == Some(&'>') { value.push(chars.next().unwrap()); }
                tokens.push(Token::Word(Word { value, literal: true, quoted: false, shell_glob: false, redirection: true }));
            }
            '\n' | ';' | '|' | '&' => {
                flush(&mut tokens, &mut word, &mut literal, &mut was_quoted, &mut shell_glob);
                let separator = if matches!(character, '|' | '&') && chars.peek() == Some(&character) {
                    chars.next();
                    if character == '&' { '&' } else { '!' }
                } else if character == '&' { '+' } else { character };
                tokens.push(Token::Separator(separator));
            }
            '<' if chars.peek() == Some(&'<') => {
                flush(&mut tokens, &mut word, &mut literal, &mut was_quoted, &mut shell_glob);
                tokens.push(Token::Unknown);
                return tokens;
            }
            '<' | '>' => {
                let mut value = if !was_quoted && !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit()) {
                    std::mem::take(&mut word)
                } else {
                    flush(&mut tokens, &mut word, &mut literal, &mut was_quoted, &mut shell_glob);
                    String::new()
                };
                value.push(character);
                if chars.peek().is_some_and(|next| *next == '>' || *next == '&') {
                    value.push(chars.next().unwrap());
                }
                tokens.push(Token::Word(Word { value, literal: true, quoted: false, shell_glob: false, redirection: true }));
            }
            '$' | '`' => {
                literal = false;
                word.push(character);
            }
            '(' | ')' | '{' | '}' => {
                flush(&mut tokens, &mut word, &mut literal, &mut was_quoted, &mut shell_glob);
                tokens.push(Token::Unknown);
                return tokens;
            }
            '*' | '?' | '[' => {
                shell_glob = true;
                word.push(character);
            }
            _ => word.push(character),
        }
    }
    flush(&mut tokens, &mut word, &mut literal, &mut was_quoted, &mut shell_glob);
    if quote.is_some() {
        tokens.push(Token::Unknown);
    }
    tokens
}
