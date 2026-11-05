//! Explicit file targets only. Never interprets the internals of an executed program.

use super::{CodexHookInput, Token, Word, assignment, patch_targets, tokenize};
use crate::codex_hook::workspace_scope::resolve;
use crate::codex_hook::shell_directory::{ShellDirectory, validate_cd_flow};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Returns exact ProjectRoot-relative targets of supported direct writes.
/// Actor, stage and workspace permission remain the caller's responsibility.
pub fn explicit_code_write_paths(
    input: &CodexHookInput,
    bootstrap_root: &Path,
    project_root: &Path,
) -> Result<BTreeSet<String>, String> {
    let mut paths = BTreeSet::new();
    if !input.is_pre_tool_use() {
        return Ok(paths);
    }
    let Some(tool) = input.tool_activity() else { return Ok(paths) };
    let cwd = input.working_directory().unwrap_or(bootstrap_root);
    if tool.tool_name == "apply_patch" {
        for (_, path) in patch_targets(tool.input).ok_or("cannot identify all patch targets")? {
            add(&mut paths, project_root, cwd, path)?;
        }
    } else if let Some(bash) = input.bash_pre_tool() {
        let directory = input.shell_working_directory()?.as_deref().map(ShellDirectory::new);
        shell(
            bash.command(),
            directory.as_ref(),
            project_root,
            &mut paths,
        )?;
    } else if matches!(tool.tool_name, "Write" | "write_file" | "Edit" | "edit_file" | "MultiEdit")
    {
        let path = tool
            .input
            .get("file_path")
            .or_else(|| tool.input.get("path"))
            .and_then(serde_json::Value::as_str)
            .ok_or("file write requires an explicit path")?;
        add(&mut paths, project_root, cwd, path)?;
    }
    Ok(paths)
}

fn add(paths: &mut BTreeSet<String>, root: &Path, cwd: &Path, text: &str) -> Result<(), String> {
    let path = resolve(cwd, text)?;
    if let Ok(relative) = path.strip_prefix(root) {
        // A write may replace the link itself rather than its referent. Do not
        // authorize that operation using a different plain file's first bytes.
        if std::fs::symlink_metadata(cwd.join(text)).is_ok_and(|meta| meta.file_type().is_symlink())
        {
            return Err(format!("code evidence requires a plain file target, not symlink {text}"));
        }
        if path.is_dir() || relative.as_os_str().is_empty() {
            return Err(format!(
                "code evidence requires individual file targets, not directory {}",
                path.display()
            ));
        }
        paths.insert(relative.to_str().ok_or("code path is not UTF-8")?.to_owned());
    }
    Ok(())
}

fn literal(word: &Word) -> Result<&str, String> {
    if !word.literal || !word.quoted && word.value.contains(['*', '?', '[', '~']) {
        return Err(
            "cannot bind a dynamic write target to its first before; use explicit file paths"
                .into(),
        );
    }
    Ok(&word.value)
}

fn shell(
    command: &str,
    cwd: Option<&ShellDirectory>,
    root: &Path,
    paths: &mut BTreeSet<String>,
) -> Result<(), String> {
    let mut cwd = cwd.cloned();
    let mut words = Vec::new();
    let tokens = tokenize(command);
    validate_cd_flow(&tokens)?;
    for token in tokens {
        match token {
            Token::Word(word) => words.push(word),
            Token::Separator(_) => {
                command_targets(&words, &mut cwd, root, paths)?;
                words.clear();
            }
            // Here-documents and arbitrary program bodies are outside this grammar.
            Token::Unknown => break,
        }
    }
    command_targets(&words, &mut cwd, root, paths)
}

fn write_cwd<'a>(cwd: &'a Option<ShellDirectory>, target: &str) -> Result<&'a Path, String> {
    if Path::new(target).is_absolute() {
        return Ok(Path::new("/"));
    }
    cwd.as_deref().ok_or_else(|| "cannot resolve the cwd of this relative write target".into())
}

fn command_targets(
    words: &[Word],
    cwd: &mut Option<ShellDirectory>,
    root: &Path,
    paths: &mut BTreeSet<String>,
) -> Result<(), String> {
    let mut args = Vec::new();
    let mut tokens = words.iter();
    while let Some(word) = tokens.next() {
        if !word.redirection {
            args.push(word);
            continue;
        }
        let target = tokens.next().ok_or("redirect lacks a target")?;
        if !word.value.contains('>') {
            continue;
        }
        if word.value.ends_with('&')
            && (target.value == "-"
                || !target.value.is_empty()
                    && target.value.bytes().all(|byte| byte.is_ascii_digit()))
        {
            continue;
        }
        if target.value != "/dev/null" {
            let target = literal(target)?;
            add(paths, root, write_cwd(cwd, target)?, target)?;
        }
    }
    let Some(position) = args.iter().position(|word| {
        !assignment(&word.value) && !matches!(word.value.as_str(), "env" | "command")
    }) else {
        return Ok(());
    };
    let executable = args[position];
    if !executable.literal {
        return Ok(());
    }
    let builtin_cd = executable.value == "cd" && args[..position].iter()
        .all(|word| word.literal && (assignment(&word.value) || word.value == "command"));
    let args = &args[position + 1..];
    let name =
        Path::new(&executable.value).file_name().and_then(|name| name.to_str()).unwrap_or("");
    if builtin_cd {
        let words = args.iter().map(|word| (*word).clone()).collect::<Vec<_>>();
        let unknown_directory = ShellDirectory::new(Path::new(""));
        // This collector binds explicit writes; it does not authorize shell execution.
        // Unknown cd matters only if a later relative write needs that directory.
        *cwd = cwd.as_ref().unwrap_or(&unknown_directory).change(&words).ok();
        return Ok(());
    }
    if matches!(name, "sh" | "bash" | "zsh")
        && args.len() == 2
        && matches!(args[0].value.as_str(), "-c" | "-lc")
        && args[1].literal
    {
        return shell(&args[1].value, cwd.as_ref(), root, paths);
    }
    if !matches!(name, "tee" | "rm" | "cp" | "mv") {
        return Ok(());
    }
    let mut operands = Vec::new();
    let mut options = true;
    for word in args {
        let value = literal(word)?;
        if options && value == "--" {
            options = false;
            continue;
        }
        if options && value.starts_with('-') && value != "-" {
            // Only value-free flags are recognized; never mistake an option argument for a file.
            let allowed = match name {
                "tee" => "ai",
                "rm" => "firRvIdP",
                "cp" => "fipnv",
                "mv" => "finv",
                _ => "",
            };
            if !value[1..].chars().all(|flag| allowed.contains(flag)) {
                return Err("use explicit file operations for code evidence; unsupported file-command option".into());
            }
            continue;
        }
        operands.push(value);
    }
    if matches!(name, "tee" | "rm") {
        for path in operands {
            add(paths, root, write_cwd(cwd, path)?, path)?;
        }
    } else if operands.len() >= 2 {
        let target = operands.last().unwrap();
        let destination = resolve(write_cwd(cwd, target)?, target)?;
        for source in &operands[..operands.len() - 1] {
            let source_path = resolve(write_cwd(cwd, source)?, source)?;
            if source_path.is_dir() {
                return Err(
                    "capture and edit individual files before moving/copying directories".into()
                );
            }
            let target = if destination.is_dir() {
                Path::new(target)
                    .join(Path::new(source).file_name().ok_or("source lacks a file name")?)
            } else {
                PathBuf::from(target)
            };
            let target = target.to_str().ok_or("destination is not UTF-8")?;
            add(paths, root, write_cwd(cwd, target)?, target)?;
            if name == "mv" {
                add(paths, root, write_cwd(cwd, source)?, source)?;
            }
        }
    }
    Ok(())
}
