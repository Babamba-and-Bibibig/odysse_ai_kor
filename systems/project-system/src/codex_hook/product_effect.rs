//! Bounded recognition of explicit Cargo, project executable, and direct patch effects.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use ody_application::services::control_boundary_service::ProductEffect;

use super::CodexHookInput;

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
    pub(super) redirection: bool,
}

#[derive(Debug, Clone)]
pub(super) enum Token {
    Word(Word),
    Separator,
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
    let workdir = input.shell_working_directory().and_then(|path| {
        path.is_absolute().then(|| std::fs::canonicalize(path).ok()).flatten()
    });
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
    let words = std::iter::once(program.to_owned())
        .chain(args.iter().cloned())
        .map(|value| Word { value, literal: true, quoted: true, redirection: false })
        .collect::<Vec<_>>();
    let mut effects = BTreeSet::new();
    let mut unknown = false;
    classify_command(
        &words,
        &mut Some(workdir.to_path_buf()),
        project_root,
        true,
        &mut effects,
        &mut unknown,
    );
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
    let tokens = tokenize(command);
    let mut effects = BTreeSet::new();
    let mut unknown = false;
    let mut words = Vec::new();
    let mut cwd = workdir.map(Path::to_path_buf);
    for token in tokens {
        match token {
            Token::Word(word) => words.push(word),
            Token::Separator => {
                classify_command(
                    &words,
                    &mut cwd,
                    project_root,
                    allow_nested_shell,
                    &mut effects,
                    &mut unknown,
                );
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
    );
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
    cwd: &mut Option<PathBuf>,
    project_root: &Path,
    allow_nested_shell: bool,
    effects: &mut BTreeSet<ProductEffect>,
    unknown: &mut bool,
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
    let mut position = 0;
    while words.get(position).is_some_and(|word| word.literal && assignment(&word.value)) {
        position += 1;
    }
    let Some(first) = words.get(position) else { return };
    if !first.literal {
        *unknown = true;
        return;
    }
    if first.value == "env" {
        position += 1;
        while words.get(position).is_some_and(|word| word.literal && assignment(&word.value)) {
            position += 1;
        }
    } else if first.value == "command" {
        position += 1;
    }
    let Some(executable) = words.get(position) else {
        *unknown = true;
        return;
    };
    if !executable.literal {
        *unknown = true;
        return;
    }
    let args = &words[position + 1..];
    if executable.value == "cd" {
        if let Some(path) = args.iter()
            .find(|word| !matches!(word.value.as_str(), "-L" | "-P" | "--"))
            .filter(|word| word.literal) {
            let candidate = Path::new(&path.value);
            let path = if candidate.is_absolute() {
                candidate.to_path_buf()
            } else if let Some(base) = cwd.as_ref() {
                base.join(candidate)
            } else {
                *unknown = true;
                return;
            };
            *cwd = std::fs::canonicalize(path).ok();
        } else {
            *unknown = true
        }
        return;
    }
    let basename = Path::new(&executable.value).file_name().and_then(|name| name.to_str());
    match basename {
        Some("cargo") => classify_cargo(args, effects, unknown),
        Some("rustc") => {
            if !(args.len() == 1
                && args[0].literal
                && matches!(args[0].value.as_str(), "--version" | "-V" | "--help" | "-h"))
            {
                effects.insert(ProductEffect::BuildOrRun);
            }
        }
        Some("sh" | "bash" | "zsh")
            if args.first().is_some_and(|word| {
                word.literal && matches!(word.value.as_str(), "-c" | "-lc")
            }) =>
        {
            if allow_nested_shell && args.len() == 2 && args[1].literal {
                match classify_shell(&args[1].value, cwd.as_deref(), project_root, false) {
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
            }
        }
    }
}

fn assignment(value: &str) -> bool {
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
        _ => None,
    };
    if let Some(effect) = effect {
        effects.insert(effect);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn shell(command: &str) -> ProductEffectObservation {
        classify_shell(command, Some(Path::new("/")), Path::new("/"), true)
    }

    #[test]
    fn managed_literal_commands_keep_the_existing_effect_policy_and_argv_boundaries() {
        for (args, expected) in [
            (vec!["fmt"], ProductEffect::DirectWrite),
            (vec!["fmt", "--check"], ProductEffect::Verification),
            (vec!["clippy", "--fix"], ProductEffect::DirectWrite),
            (vec!["test"], ProductEffect::Verification),
        ] {
            let args = args.into_iter().map(str::to_owned).collect::<Vec<_>>();
            assert_eq!(
                classify_literal_command("/tools/cargo", &args, Path::new("/"), Path::new("/")),
                known(expected)
            );
        }
        assert_eq!(
            classify_literal_command("/bin/sh", &["-c".into(), "cargo fmt".into()], Path::new("/"), Path::new("/")),
            known(ProductEffect::DirectWrite)
        );
        assert_eq!(
            classify_literal_command("/tools/cargo", &["fmt --check".into()], Path::new("/"), Path::new("/")),
            ProductEffectObservation::NoKnownProductEffect
        );
    }

    #[test]
    fn case17_double_quoted_words_match_shell_argument_bytes() {
        for (command, expected, literal) in [
            (r#""starter\.md""#, r"starter\.md", true),
            (r#""dir\/file""#, r"dir\/file", true),
            (r#""$.tool_name""#, "$.tool_name", true),
            (r#""\$NAME""#, "$NAME", true),
            (r#""quote\"value""#, "quote\"value", true),
            (r#""slash\\value""#, r"slash\value", true),
            ("\"first\\\nsecond\"", "firstsecond", true),
            (r#""$NAME""#, "$NAME", false),
            (r#""$(command)""#, "$(command)", false),
        ] {
            let tokens = tokenize(command);
            let [Token::Word(word)] = tokens.as_slice() else { panic!("{command}: {tokens:?}") };
            assert_eq!(word.value, expected, "{command}");
            assert_eq!(word.literal, literal, "{command}");
        }
    }

    #[test]
    fn case15_effect_paths_use_observed_cwd_and_the_generated_cd_prefix() {
        let directory = std::env::temp_dir().join(format!("ody-case15-cwd-{}", std::process::id()));
        std::fs::create_dir_all(directory.join("project")).unwrap();
        let root = std::fs::canonicalize(&directory).unwrap();
        let project = root.join("project");
        std::fs::write(project.join("run.sh"), "exit 0\n").unwrap();
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(project.join("run.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        for (cwd, command) in [
            (project.as_path(), "./run.sh".to_owned()),
            (root.as_path(), format!("cd -- '{}' && ./run.sh", project.display())),
            (root.as_path(), format!("cd -P -- '{}' && ./run.sh", project.display())),
        ] {
            let input = CodexHookInput::parse(serde_json::to_vec(&json!({
                "session_id":"root", "turn_id":"turn", "cwd":cwd, "hook_event_name":"PreToolUse",
                "tool_name":"Bash", "tool_use_id":"cwd", "tool_input":{"command":command},
            })).unwrap()).unwrap();
            assert_eq!(classify(&input, &root, &project), known(ProductEffect::BuildOrRun), "{command}");
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn literal_execution_positions_and_effect_sets() {
        assert_eq!(
            shell("rg -n 'cargo test' README.md"),
            ProductEffectObservation::NoKnownProductEffect
        );
        assert_eq!(
            shell("env RUST_BACKTRACE=1 cargo test | tee /tmp/check.log"),
            known(ProductEffect::Verification)
        );
        assert_eq!(shell("bash -lc 'cargo build'"), known(ProductEffect::BuildOrRun));
        assert_eq!(shell("bash -lc 'cargo build'>build.log 2>&1"), known(ProductEffect::BuildOrRun));
        assert_eq!(shell("cargo test>--help"), known(ProductEffect::Verification));
        assert_eq!(shell("cargo fmt > --check"), known(ProductEffect::DirectWrite));
        assert_eq!(shell("python3 -c 'pass' '<a id=\"c16\"></a>'"), ProductEffectObservation::NoKnownProductEffect);
        assert_eq!(
            shell("cargo build && cargo test"),
            ProductEffectObservation::Known(BTreeSet::from([
                ProductEffect::BuildOrRun,
                ProductEffect::Verification
            ]))
        );
        assert_eq!(shell("$TOOL $ARGS"), ProductEffectObservation::Unclassified);
        assert_eq!(
            shell("python3 - <<'PY'\ncargo build\nPY"),
            ProductEffectObservation::Unclassified
        );
    }

    #[test]
    fn cargo_check_help_and_write_flags_are_exact_tokens() {
        assert_eq!(shell("cargo fmt --all -- --check"), known(ProductEffect::Verification));
        assert_eq!(shell("cargo fmt --check"), known(ProductEffect::Verification));
        assert_eq!(shell("cargo fmt"), known(ProductEffect::DirectWrite));
        assert_eq!(shell("cargo clippy --fix"), known(ProductEffect::DirectWrite));
        assert_eq!(shell("cargo test --help"), ProductEffectObservation::NoKnownProductEffect);
        assert_eq!(shell("cargo --help"), ProductEffectObservation::NoKnownProductEffect);
        assert_eq!(shell("cargo run -- --help"), known(ProductEffect::BuildOrRun));
        assert_eq!(shell("rustc --version"), ProductEffectObservation::NoKnownProductEffect);
    }

    #[test]
    fn management_document_patches_remain_direct_write_effects() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let document = root.join("Case_6_plan.md");
        let source = root.join("systems/project-system/src/codex_hook.rs");
        let event = |key: &str, body: String| {
            let mut tool_input = serde_json::Map::new();
            tool_input.insert(key.to_owned(), serde_json::Value::String(body));
            CodexHookInput::parse(
                serde_json::to_vec(&json!({
                    "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse",
                    "tool_name":"apply_patch", "tool_use_id":"patch-1", "tool_input":tool_input,
                }))
                .unwrap(),
            )
            .unwrap()
        };
        let document_patch = format!(
            "*** Begin Patch\n*** Update File: {}\n@@\n-a\n+b\n*** End Patch",
            document.display()
        );
        assert_eq!(
            classify(&event("command", document_patch.clone()), root, root),
            known(ProductEffect::DirectWrite)
        );
        assert_eq!(
            classify(&event("patch", document_patch), root, root),
            known(ProductEffect::DirectWrite)
        );
        for name in ["starter.md", "ender.md", "ody_doc/05_read_before_path_that.md", "ody_doc/03_defects_and_cases.md"] {
            let body = format!(
                "*** Begin Patch\n*** Update File: {}\n@@\n-a\n+b\n*** End Patch",
                root.join(name).display()
            );
            assert_eq!(
                classify(&event("command", body), root, root),
                known(ProductEffect::DirectWrite)
            );
        }
        let mixed_patch = format!(
            "*** Begin Patch\n*** Update File: {}\n@@\n-a\n+b\n*** Update File: {}\n@@\n-a\n+b\n*** End Patch",
            document.display(),
            source.display()
        );
        assert_eq!(
            classify(&event("command", mixed_patch), root, root),
            known(ProductEffect::DirectWrite)
        );
    }

    #[test]
    fn case16_declared_directory_spaces_keep_existing_authority() {
        use ody_application::services::control_boundary_service::{
            verification_evidence_files, verification_runtime_directories,
        };
        use crate::codex_hook::workspace_scope::{self, WorkspaceMode};
        let directory = std::env::temp_dir().join(format!("ody-case16-spaces-{}-{}",
            std::process::id(), std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(directory.join("project")).unwrap();
        let root = std::fs::canonicalize(&directory).unwrap();
        let project = root.join("project");
        let prefix = ".xavi/validation/cycle/stage8-attempt8";
        let work = json!({
            "verification_evidence_files":["execution /raw.stdout"],
            "runtime_paths":{"TMPDIR":format!("{}/{prefix}/tmp/ scratch ", root.display())},
        }).to_string();
        let files = verification_evidence_files(&work, "cycle", 8).unwrap();
        let runtime = verification_runtime_directories(&work, root.to_str().unwrap(), "cycle", 8);
        assert_eq!(files, [format!("{prefix}/execution /raw.stdout")]);
        assert_eq!(runtime, [format!("{prefix}/tmp/ scratch ")]);
        let mut failures = Vec::new();
        for suffix in ["execution ", "tmp/ scratch "] {
            for relative in [false, true] {
                let target = if relative { format!("../{prefix}/{suffix}") }
                    else { format!("{}/{prefix}/{suffix}", root.display()) };
                for delegate in [false, true] {
                    let input = CodexHookInput::parse(serde_json::to_vec(&json!({
                        "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse",
                        "tool_name":"Bash", "tool_use_id":"spaces", "cwd":project,
                        "tool_input":{"command":format!("mkdir -p '{target}'")},
                    })).unwrap()).unwrap();
                    let accepted = workspace_scope::pre(&input, &root, &project,
                        WorkspaceMode::WorkCycle, &files, &[], &runtime, delegate).is_none();
                    if accepted != delegate {
                        failures.push(format!("delegate={delegate}, target={target:?}"));
                    }
                }
            }
        }
        let file = format!("../{}", files[0]);
        assert!(is_new_declared_evidence_path(&project, &root, &files, &file));
        assert!(!is_new_declared_evidence_path(&project, &root, &files, &format!("{file} ")));
        assert!(!is_declared_evidence_parent(&project, &root, &files,
            &format!("../{prefix}/execution")).unwrap());
        assert!(!is_declared_runtime_path(&project, &root, &runtime,
            &format!("../{prefix}/tmp/ scratch")).unwrap());
        std::fs::remove_dir_all(directory).unwrap();
        assert!(failures.is_empty(), "{} mismatches: {failures:?}", failures.len());
    }

    #[test]
    fn case16_relative_evidence_paths_preserve_plain_path_and_history_boundaries() {
        let directory = std::env::temp_dir().join(format!("ody-case16-paths-{}-{}",
            std::process::id(), std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(directory.join("project/nested")).unwrap();
        let root = std::fs::canonicalize(&directory).unwrap();
        let project = root.join("project");
        let files = vec![".xavi/validation/cycle/stage8-attempt8/out/new.json".to_owned()];
        let history = vec![".xavi/validation/cycle/stage8-attempt7/out/old.json".to_owned()];
        let runtime = vec![".xavi/validation/cycle/stage8-attempt8/tmp".to_owned()];
        std::fs::create_dir_all(root.join(&history[0]).parent().unwrap()).unwrap();
        std::fs::write(root.join(&history[0]), "retained FAIL").unwrap();
        for (cwd, prefix) in [(&project, "../"), (&project.join("nested"), "../../")] {
            assert!(is_declared_evidence_read(cwd, &root, &history, &format!("{prefix}{}", history[0])));
            assert!(!is_declared_evidence_read(cwd, &root, &files, &format!("{prefix}{}", history[0])));
            assert!(is_new_declared_evidence_path(cwd, &root, &files, &format!("{prefix}{}", files[0])));
            assert!(is_declared_evidence_parent(cwd, &root, &files,
                &format!("{prefix}{}", Path::new(&files[0]).parent().unwrap().display())).unwrap());
            assert!(is_declared_runtime_path(cwd, &root, &runtime,
                &format!("{prefix}{}/scratch", runtime[0])).unwrap());
            assert!(!is_new_declared_evidence_path(cwd, &root, &history, &format!("{prefix}{}", history[0])));
        }
        for target in [format!("../{}", files[0].replace("attempt8", "attempt9")),
            format!("../{}", files[0].replace("out/new", "out/../out/new")),
            format!("missing/../../{}", files[0])] {
            assert!(!is_new_declared_evidence_path(&project, &root, &files, &target), "{target}");
        }
        assert!(!is_new_declared_evidence_path(&project.join("missing"), &root, &files,
            &format!("../../{}", files[0])));
        assert!(!is_new_declared_evidence_path(&root, &root, &files,
            &format!("../{}/{}", root.file_name().unwrap().to_str().unwrap(), files[0])));
        #[cfg(unix)] {
            std::fs::create_dir_all(root.join(&runtime[0]).parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&project, root.join(&runtime[0])).unwrap();
            assert!(is_declared_runtime_path(&project, &root, &runtime,
                &format!("../{}/new", runtime[0])).is_err());
            std::os::unix::fs::symlink(&project, project.join("linked")).unwrap();
            assert!(!is_new_declared_evidence_path(&project.join("linked"), &root, &files,
                &format!("../../{}", files[0])));
            std::os::unix::fs::symlink(&project, root.join(&files[0]).parent().unwrap()).unwrap();
            assert!(is_declared_evidence_parent(&project, &root, &files,
                "../.xavi/validation/cycle/stage8-attempt8/out").is_err());
        }
        assert_eq!(std::fs::read_to_string(root.join(&history[0])).unwrap(), "retained FAIL");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn verification_patch_requires_declared_new_files_without_aliases_or_mixed_writes() {
        let root = std::env::temp_dir().join(format!(
            "ody-evidence-patch-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let root = std::fs::canonicalize(root).unwrap();
        let declared =
            vec![".xavi/validation/cycle-one/stage8-attempt28/execution/terminal.txt".to_owned()];
        let target = root.join(&declared[0]);
        let check = |body: String, files: &[String]| {
            let input = CodexHookInput::parse(
                serde_json::to_vec(&json!({
                    "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse",
                    "tool_name":"apply_patch", "tool_use_id":"patch-evidence",
                    "tool_input":{"command":format!("*** Begin Patch\n{body}\n*** End Patch")}
                }))
                .unwrap(),
            )
            .unwrap();
            // Initial classification must remain a protected write until the actor is proven.
            assert_eq!(classify(&input, &root, &root), known(ProductEffect::DirectWrite));
            is_declared_verification_evidence_addition(&input, &root, files)
        };
        let add = || format!("*** Add File: {}\n+observed output", target.display());
        assert!(check(add(), &declared));
        assert!(!check(add(), &[]));
        let another_attempt = vec![declared[0].replace("attempt28", "attempt29")];
        assert!(!check(add(), &another_attempt));
        for body in [
            format!("*** Update File: {}\n@@\n-a\n+b", target.display()),
            format!("*** Delete File: {}", target.display()),
            format!(
                "*** Update File: {}\n*** Move to: {}\n@@\n-a\n+b",
                target.display(),
                root.join("source.rs").display()
            ),
            format!("{}\n*** Add File: {}\n+code", add(), root.join("source.rs").display()),
            format!(
                "*** Add File: {}/../terminal.txt\n+escape",
                target.parent().unwrap().display()
            ),
        ] {
            assert!(!check(body, &declared));
        }
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, b"original evidence").unwrap();
        assert!(!check(add(), &declared));
        assert_eq!(std::fs::read(&target).unwrap(), b"original evidence");
        #[cfg(unix)]
        {
            let alias = target.parent().unwrap().join("alias.txt");
            std::os::unix::fs::symlink(&target, &alias).unwrap();
            let alias_file = alias.strip_prefix(&root).unwrap().to_str().unwrap().to_owned();
            assert!(!check(
                format!("*** Add File: {}\n+overwrite", alias.display()),
                &[alias_file]
            ));
            let linked_dir = root.join("linked");
            std::os::unix::fs::symlink(target.parent().unwrap(), &linked_dir).unwrap();
            assert!(!check(
                format!("*** Add File: {}\n+aliased", linked_dir.join("new.txt").display()),
                &["linked/new.txt".into()]
            ));
            let doc_alias = root.join("starter.md");
            std::os::unix::fs::symlink(&target, &doc_alias).unwrap();
            let event = CodexHookInput::parse(serde_json::to_vec(&json!({
                "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse",
                "tool_name":"apply_patch", "tool_use_id":"patch-document-alias",
                "tool_input":{"command":format!("*** Begin Patch\n*** Update File: {}\n@@\n-a\n+b\n*** End Patch",doc_alias.display())}
            })).unwrap()).unwrap();
            assert_eq!(classify(&event, &root, &root), known(ProductEffect::DirectWrite));
        }
        std::fs::remove_dir_all(root).unwrap();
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
    let mut quote = None::<char>;
    let flush = |tokens: &mut Vec<Token>, word: &mut String, literal: &mut bool, was_quoted: &mut bool| {
        if !word.is_empty() || *was_quoted {
            tokens.push(Token::Word(Word {
                value: std::mem::take(word), literal: *literal, quoted: *was_quoted,
                redirection: false,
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
            ' ' | '\t' | '\r' => flush(&mut tokens, &mut word, &mut literal, &mut was_quoted),
            '&' if chars.peek() == Some(&'>') => {
                flush(&mut tokens, &mut word, &mut literal, &mut was_quoted);
                chars.next();
                let mut value = "&>".to_owned();
                if chars.peek() == Some(&'>') { value.push(chars.next().unwrap()); }
                tokens.push(Token::Word(Word { value, literal: true, quoted: false, redirection: true }));
            }
            '\n' | ';' | '|' | '&' => {
                flush(&mut tokens, &mut word, &mut literal, &mut was_quoted);
                tokens.push(Token::Separator);
                if matches!(character, '|' | '&') && chars.peek() == Some(&character) {
                    chars.next();
                }
            }
            '<' if chars.peek() == Some(&'<') => {
                flush(&mut tokens, &mut word, &mut literal, &mut was_quoted);
                tokens.push(Token::Unknown);
                return tokens;
            }
            '<' | '>' => {
                let mut value = if !was_quoted && !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit()) {
                    std::mem::take(&mut word)
                } else {
                    flush(&mut tokens, &mut word, &mut literal, &mut was_quoted);
                    String::new()
                };
                value.push(character);
                if chars.peek().is_some_and(|next| *next == '>' || *next == '&') {
                    value.push(chars.next().unwrap());
                }
                tokens.push(Token::Word(Word { value, literal: true, quoted: false, redirection: true }));
            }
            '$' | '`' => {
                literal = false;
                word.push(character);
            }
            '(' | ')' | '{' | '}' => {
                flush(&mut tokens, &mut word, &mut literal, &mut was_quoted);
                tokens.push(Token::Unknown);
                return tokens;
            }
            _ => word.push(character),
        }
    }
    flush(&mut tokens, &mut word, &mut literal, &mut was_quoted);
    if quote.is_some() {
        tokens.push(Token::Unknown);
    }
    tokens
}
