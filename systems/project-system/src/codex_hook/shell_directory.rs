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
        (name == "Bash").then(|| input.get("workdir")).flatten()
    }

    /// Resolves received Bash workdir against received host cwd, for Pre and Post alike.
    /// Missing values stay unknown; neither BootstrapRoot nor ProjectRoot is inferred.
    pub fn shell_working_directory(&self) -> Result<Option<PathBuf>, String> {
        self.received_shell_working_directory()?.map(|path| directory(&path)).transpose()
    }

    /// Anchors only received values without consulting today's filesystem. Historical
    /// observations can retain their supplied location even after that directory is removed.
    pub fn received_shell_working_directory(&self) -> Result<Option<PathBuf>, String> {
        let workdir = match self.shell_workdir_value() {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => Some(value.as_str().ok_or("tool_input.workdir은 문자열이어야 합니다")?),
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
                        host.ok_or("상대 tool_input.workdir에는 수신된 호스트 cwd가 필요합니다")?;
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
            .map_or("<수신되지 않음>".to_owned(), |path| format!("{path:?}"));
        let workdir =
            self.shell_workdir_value().map_or("<수신되지 않음>".to_owned(), ToString::to_string);
        let resolved = match self.shell_working_directory() {
            Ok(Some(path)) => format!("{}", path.display()),
            Ok(None) => "<알 수 없음>".to_owned(),
            Err(error) => format!("<해석되지 않음: {error}>"),
        };
        format!("호스트 cwd: {host}; tool_input.workdir: {workdir}; 해석된 셸 cwd: {resolved}")
    }
}

fn valid_path(value: &str, field: &str) -> Result<(), String> {
    if value.is_empty() || value.contains('\0') {
        Err(format!("{field}은 NUL이 없는 비어 있지 않은 경로여야 합니다"))
    } else {
        Ok(())
    }
}

fn absolute_host(path: &Path) -> Result<(), String> {
    valid_path(path.to_str().ok_or("호스트 cwd가 UTF-8이 아닙니다")?, "호스트 cwd")?;
    if path.is_absolute() { Ok(()) } else { Err("수신된 호스트 cwd는 절대 경로여야 합니다".into()) }
}

fn directory(path: &Path) -> Result<PathBuf, String> {
    let resolved = path
        .canonicalize()
        .map_err(|error| format!("디렉터리 {}을 확인할 수 없습니다: {error}", path.display()))?;
    if resolved.is_dir() {
        Ok(resolved)
    } else {
        Err(format!("디렉터리가 아닙니다: {}", path.display()))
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
                return Err("cd에는 리터럴 디렉터리 하나가 필요합니다; cd -- '<absolute directory>' && <command>를 사용하세요".into());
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
                        _ => return Err(format!("지원하지 않는 cd 옵션: {}", word.value)),
                    }
                }
                continue;
            }
            options = false;
            if target.replace(word.value.as_str()).is_some() {
                return Err("cd에는 정확히 하나의 디렉터리가 필요합니다".into());
            }
        }
        let target = target
            .filter(|target| *target != "-")
            .ok_or("cd에는 명시적 디렉터리가 필요합니다; HOME/OLDPWD가 수신되지 않았습니다")?;
        valid_path(target, "cd 대상")?;
        let target = Path::new(target);
        let base = if physical { &self.physical } else { &self.logical };
        let candidate = if target.is_absolute() {
            target.to_path_buf()
        } else {
            if !base.is_absolute() {
                return Err("상대 cd에는 알려진 셸 cwd가 필요합니다".into());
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
                    return Err("파이프라인·백그라운드·실패 분기·재합류가 있는 cd 흐름에서는 cwd를 확정할 수 없습니다; cd -- '<directory>' && <command>를 사용하세요".into());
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
