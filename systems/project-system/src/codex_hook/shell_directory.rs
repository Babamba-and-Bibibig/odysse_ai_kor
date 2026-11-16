//! Observed shell directories and literal cd semantics shared by the hook consumers.

use std::ops::Deref;
use std::path::{Component, Path, PathBuf};

use super::product_effect::{Token, Word};
use super::{CodexHookInput, ParsedHookEvent};

impl CodexHookInput {
    fn shell_workdir_value(&self) -> Option<&serde_json::Value> {
        let (name, input) = match &self.event {
            ParsedHookEvent::PreToolUse(boundary) => (&boundary.tool_name, &boundary.tool_input),
            ParsedHookEvent::PostToolUse(boundary) => (&boundary.tool_name, &boundary.tool_input),
            ParsedHookEvent::PermissionRequest(boundary) => {
                (&boundary.tool_name, &boundary.tool_input)
            }
            _ => return None,
        };
        matches!(name.rsplit('.').next().unwrap_or(name), "Bash" | "exec_command" | "shell_command")
            .then(|| input.get("workdir")).flatten()
    }

    /// Resolves received shell workdir against received host cwd, for Pre and Post alike.
    /// Missing values stay unknown; neither BootstrapRoot nor ProjectRoot is inferred.
    pub fn shell_working_directory(&self) -> Result<Option<PathBuf>, String> {
        self.received_shell_working_directory()?.map(|path| directory(&path)).transpose()
    }

    /// Anchors only received values without consulting today's filesystem. Historical
    /// observations can retain their supplied location even after that directory is removed.
    pub fn received_shell_working_directory(&self) -> Result<Option<PathBuf>, String> {
        let workdir = match self.shell_workdir_value() {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => Some(value.as_str().ok_or("tool_input.workdir must be a string")?),
        };
        let host = self.working_directory();
        let selected = match workdir {
            Some(value) => {
                valid_path(value, "tool_input.workdir")?;
                let path = Path::new(value);
                if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    let base =
                        host.ok_or("relative tool_input.workdir requires received host cwd")?;
                    absolute_host(base)?;
                    base.join(path)
                }
            }
            None => match host {
                Some(path) => {
                    absolute_host(path)?;
                    path.to_path_buf()
                }
                None => return Ok(None),
            },
        };
        Ok(Some(selected))
    }

    /// Distinguishes raw received values from the resolved starting directory, not child pwd.
    #[must_use]
    pub fn shell_working_directory_notice(&self) -> String {
        let host = self
            .working_directory()
            .map_or("<not received>".to_owned(), |path| format!("{path:?}"));
        let workdir =
            self.shell_workdir_value().map_or("<not received>".to_owned(), ToString::to_string);
        let resolved = match self.shell_working_directory() {
            Ok(Some(path)) => format!("{}", path.display()),
            Ok(None) => "<unknown>".to_owned(),
            Err(error) => format!("<unresolved: {error}>"),
        };
        format!("host cwd: {host}; tool_input.workdir: {workdir}; resolved shell cwd: {resolved}")
    }
}

fn valid_path(value: &str, field: &str) -> Result<(), String> {
    if value.is_empty() || value.contains('\0') {
        Err(format!("{field} must be a nonempty path without NUL"))
    } else {
        Ok(())
    }
}

fn absolute_host(path: &Path) -> Result<(), String> {
    valid_path(path.to_str().ok_or("host cwd is not UTF-8")?, "host cwd")?;
    if path.is_absolute() { Ok(()) } else { Err("received host cwd must be absolute".into()) }
}

fn directory(path: &Path) -> Result<PathBuf, String> {
    let resolved = path
        .canonicalize()
        .map_err(|error| format!("cannot resolve directory {}: {error}", path.display()))?;
    if resolved.is_dir() {
        Ok(resolved)
    } else {
        Err(format!("not a directory: {}", path.display()))
    }
}

/// Logical PWD is needed only for subsequent cd; file operands use the physical cwd.
#[derive(Clone, Debug)]
pub(super) struct ShellDirectory {
    logical: PathBuf,
    physical: PathBuf,
}

impl Deref for ShellDirectory {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.physical
    }
}

impl ShellDirectory {
    pub(super) fn new(physical: &Path) -> Self {
        Self { logical: physical.to_path_buf(), physical: physical.to_path_buf() }
    }

    pub(super) fn change(&self, args: &[Word]) -> Result<Self, String> {
        let mut physical = false;
        let mut options = true;
        let mut target = None;
        for word in args {
            if !word.literal || !word.quoted && word.value.contains(['~', '*', '?', '[']) {
                return Err("cd requires one literal directory; use cd -- '<absolute directory>' && <command>".into());
            }
            if options && word.value == "--" {
                options = false;
                continue;
            }
            if options && word.value.starts_with('-') && word.value != "-" {
                for flag in word.value[1..].chars() {
                    match flag {
                        'L' => physical = false,
                        'P' => physical = true,
                        _ => return Err(format!("unsupported cd option: {}", word.value)),
                    }
                }
                continue;
            }
            options = false;
            if target.replace(word.value.as_str()).is_some() {
                return Err("cd requires exactly one directory".into());
            }
        }
        let target = target
            .filter(|target| *target != "-")
            .ok_or("cd requires an explicit directory; HOME/OLDPWD were not received")?;
        valid_path(target, "cd target")?;
        let target = Path::new(target);
        let base = if physical { &self.physical } else { &self.logical };
        let candidate = if target.is_absolute() {
            target.to_path_buf()
        } else {
            if !base.is_absolute() {
                return Err("relative cd requires a known shell cwd".into());
            }
            base.join(target)
        };
        // -L removes .. before following symlinks. Ordinary file operands never do this.
        let logical = if physical {
            candidate
        } else {
            let mut normalized = PathBuf::new();
            for component in candidate.components() {
                match component {
                    Component::ParentDir => {
                        normalized.pop();
                    }
                    Component::CurDir => {}
                    part => normalized.push(part.as_os_str()),
                }
            }
            normalized
        };
        let resolved = directory(&logical)?;
        Ok(Self { logical: if physical { resolved.clone() } else { logical }, physical: resolved })
    }
}

/// The bounded grammar can carry cd only through a success chain. Pipeline/subshell and
/// failure/rejoin positions cannot borrow a cd that may run in another process or not run.
pub(super) fn validate_cd_flow(tokens: &[Token]) -> Result<(), String> {
    let mut words: Vec<&Word> = Vec::new();
    let mut cd_seen = false;
    let mut failure_branch = false;
    let mut in_pipeline = false;
    let last_content = tokens.iter().rposition(|token| !matches!(token, Token::Separator(_)));
    let end = Token::Separator('\n');
    for (index, token) in tokens.iter().chain(std::iter::once(&end)).enumerate() {
        match token {
            Token::Word(word) => words.push(word),
            Token::Separator(separator) => {
                // A newline after &&/||/| continues that command list in Bash and Zsh.
                if words.is_empty() && *separator == '\n' {
                    continue;
                }
                let mut argv = words.iter();
                let first = loop {
                    let Some(word) = argv.next() else { break None };
                    if word.redirection {
                        argv.next();
                        continue;
                    }
                    if super::product_effect::assignment(&word.value) || word.value == "command" {
                        continue;
                    }
                    break Some(*word);
                };
                let cd = first.is_some_and(|word| word.literal && word.value == "cd");
                // A final synthetic separator has no following command and cannot rejoin.
                let terminal = last_content.is_none_or(|last| index > last);
                let ambiguous = cd && (failure_branch || in_pipeline)
                    || cd && *separator == '|'
                    || (cd_seen || cd) && matches!(separator, '!' | '+')
                    || (cd_seen || cd) && matches!(separator, ';' | '\n') && !terminal;
                if ambiguous {
                    return Err("cannot establish cwd across cd with a pipeline, background, failure branch or rejoin; use cd -- '<directory>' && <command>".into());
                }
                cd_seen |= cd;
                in_pipeline = *separator == '|';
                failure_branch |= *separator == '!';
                if matches!(separator, ';' | '\n' | '+') {
                    failure_branch = false;
                    cd_seen = false;
                }
                words.clear();
            }
            Token::Unknown => {}
        }
    }
    Ok(())
}

/// env executes a child program; a program named cd cannot change the parent shell cwd.
pub(super) fn builtin_cd(words: &[Word], position: usize) -> bool {
    words.get(position).is_some_and(|word| word.literal && word.value == "cd")
        && words[..position].iter().all(|word| {
            word.literal
                && (super::product_effect::assignment(&word.value) || word.value == "command")
        })
}
