//! Explicit file targets only. Never interprets the internals of an executed program.

use super::{CodexHookInput, Token, Word, assignment, patch_targets, tokenize};
use crate::codex_hook::workspace_scope::resolve;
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
        for (_, path) in patch_targets(tool.input).ok_or("모든 패치 대상을 식별할 수 없습니다")? {
            add(&mut paths, project_root, cwd, path)?;
        }
    } else if let Some(bash) = input.bash_pre_tool() {
        shell(
            bash.command(),
            Some(input.shell_working_directory().unwrap_or(cwd)),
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
            .ok_or("파일 쓰기에는 명시적 경로가 필요합니다")?;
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
            return Err(format!("코드 근거에는 심볼릭 링크 {text}가 아닌 일반 파일 대상이 필요합니다"));
        }
        if path.is_dir() || relative.as_os_str().is_empty() {
            return Err(format!(
                "코드 근거에는 디렉터리 {}가 아닌 개별 파일 대상이 필요합니다",
                path.display()
            ));
        }
        paths.insert(relative.to_str().ok_or("코드 경로가 UTF-8이 아닙니다")?.to_owned());
    }
    Ok(())
}

fn literal(word: &Word) -> Result<&str, String> {
    if !word.literal || !word.quoted && word.value.contains(['*', '?', '[', '~']) {
        return Err(
            "동적 쓰기 대상을 최초 before에 연결할 수 없습니다; 명시적 파일 경로를 사용하세요"
                .into(),
        );
    }
    Ok(&word.value)
}

fn shell(
    command: &str,
    cwd: Option<&Path>,
    root: &Path,
    paths: &mut BTreeSet<String>,
) -> Result<(), String> {
    let mut cwd = cwd.map(Path::to_path_buf);
    let mut words = Vec::new();
    for token in tokenize(command) {
        match token {
            Token::Word(word) => words.push(word),
            Token::Separator => {
                command_targets(&words, &mut cwd, root, paths)?;
                words.clear();
            }
            // Here-documents and arbitrary program bodies are outside this grammar.
            Token::Unknown => break,
        }
    }
    command_targets(&words, &mut cwd, root, paths)
}

fn write_cwd<'a>(cwd: &'a Option<PathBuf>, target: &str) -> Result<&'a Path, String> {
    if Path::new(target).is_absolute() {
        return Ok(Path::new("/"));
    }
    cwd.as_deref().ok_or_else(|| "이 상대 쓰기 대상의 작업 디렉터리를 확인할 수 없습니다".into())
}

fn command_targets(
    words: &[Word],
    cwd: &mut Option<PathBuf>,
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
        let target = tokens.next().ok_or("리디렉션에 대상이 없습니다")?;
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
    let args = &args[position + 1..];
    let name =
        Path::new(&executable.value).file_name().and_then(|name| name.to_str()).unwrap_or("");
    if name == "cd" {
        // An unresolved directory alone is not a file write. Require a resolvable
        // cwd only if a later explicit relative write actually needs it.
        *cwd = args
            .iter()
            .find(|word| !matches!(word.value.as_str(), "--" | "-L" | "-P"))
            .and_then(|word| literal(word).ok())
            .filter(|path| *path != "-")
            .and_then(|path| resolve(write_cwd(cwd, path).ok()?, path).ok());
        return Ok(());
    }
    if matches!(name, "sh" | "bash" | "zsh")
        && args.len() == 2
        && matches!(args[0].value.as_str(), "-c" | "-lc")
        && args[1].literal
    {
        return shell(&args[1].value, cwd.as_deref(), root, paths);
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
                return Err("코드 근거에는 명시적 파일 동작을 사용하세요; 지원하지 않는 파일 명령 옵션입니다".into());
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
                    "디렉터리를 이동/복사하기 전에 개별 파일을 캡처하고 편집하세요".into()
                );
            }
            let target = if destination.is_dir() {
                Path::new(target)
                    .join(Path::new(source).file_name().ok_or("원본에 파일명이 없습니다")?)
            } else {
                PathBuf::from(target)
            };
            let target = target.to_str().ok_or("대상 경로가 UTF-8이 아닙니다")?;
            add(paths, root, write_cwd(cwd, target)?, target)?;
            if name == "mv" {
                add(paths, root, write_cwd(cwd, source)?, source)?;
            }
        }
    }
    Ok(())
}
