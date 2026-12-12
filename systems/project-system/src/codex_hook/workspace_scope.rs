//! Checks declared local tool paths. This is not a sandbox for executed program internals.

use std::path::{Component, Path, PathBuf};

use super::product_effect::{Token, Word, patch_targets, tokenize};
use super::{CodexHookInput, CodexHookResponse};
use super::shell_directory::{ShellDirectory, validate_cd_flow};

mod copy_paths;
mod find_read;


const PATH_KEYS: &[&str] = &[
    "file_path",
    "path",
    "directory",
    "cwd",
    "workdir",
    "old_path",
    "new_path",
    "source_path",
    "destination_path",
];

/// Reads declared file accesses from an actual successful Post. This grants no tool authority.
/// Reuses shell operand interpretation so patterns, printed text and program bodies are data.
#[must_use]
pub fn observed_project_access(input: &CodexHookInput, project_root: &Path) -> bool {
    let Some(tool) = input.tool_activity() else { return false };
    if !input.is_post_tool_use() || tool.failure_notice().is_some() {
        return false;
    }
    let bootstrap_root = project_root.parent().unwrap_or(project_root);
    let cwd = input.received_shell_working_directory().ok().flatten()
        .unwrap_or_else(|| input.working_directory().unwrap_or(bootstrap_root).to_path_buf());
    let observed = std::cell::Cell::new(false);
    let scope = Scope { observed_access: Some(&observed), bootstrap_root, project_root,
        mode: WorkspaceMode::WorkCycle, evidence_files: &[], evidence_read_files: &[],
        runtime_directories: &[], is_verification_delegate: false,
        skill_roots: vec![], plugin_cache: None };
    let command = input.bash_post_tool().map(|bash| bash.command()).or_else(|| {
        matches!(tool.tool_name.rsplit('.').next().unwrap_or(tool.tool_name), "exec_command" | "shell_command")
            .then(|| tool.input.get("cmd").or_else(|| tool.input.get("command")).and_then(serde_json::Value::as_str)).flatten()
    });
    if let Some(command) = command {
        // A historical path may have disappeared. Observation never executes the command.
        let _ = scope.shell(command, &cwd);
    } else if tool.tool_name == "apply_patch" {
        if let Some(targets) = patch_targets(tool.input) {
            for (_, target) in targets { scope.observe_access(&cwd, &target); }
        }
    } else if matches!(tool.tool_name.rsplit('.').next().unwrap_or(tool.tool_name),
        "Read" | "read_file" | "view_image" | "Grep" | "Glob" | "Write" | "Edit" | "write_file" | "edit_file") {
        for key in PATH_KEYS.iter().filter(|key| !matches!(**key, "cwd" | "workdir")) {
            if let Some(path) = tool.input.get(*key).and_then(serde_json::Value::as_str) {
                scope.observe_access(&cwd, path);
            }
        }
    }
    observed.get()
}

/// Applies the existing path policy to literal managed argv without fabricating a host event.
pub fn verification_command(
    bootstrap_root: &Path, project_root: &Path,
    command: &ody_application::services::selective_verification::managed::Command,
    evidence_files: &[String], runtime_directories: &[String],
) -> Result<(), String> {
    let executable = crate::verification_inputs::command_executable(project_root, command)
        .map_err(|error| format!("검증 명령이 경로 정책에 따라 거부됐습니다: {error}; 실행 파일: {}; cwd: {}", command.program, command.cwd))?;
    verification_command_resolved(bootstrap_root, project_root, command, &executable, evidence_files, runtime_directories)
}

/// Checks the exact invocation captured for the runner, without performing another PATH lookup.
pub fn verification_command_resolved(
    bootstrap_root: &Path, project_root: &Path,
    command: &ody_application::services::selective_verification::managed::Command,
    executable: &crate::execution_tools::Executable,
    evidence_files: &[String], runtime_directories: &[String],
) -> Result<(), String> {
    let (skill_roots, plugin_cache) = skill_locations(bootstrap_root);
    let scope = Scope { observed_access: None, bootstrap_root, project_root, mode: WorkspaceMode::WorkCycle,
        evidence_files, evidence_read_files: evidence_files, runtime_directories,
        is_verification_delegate: true, skill_roots, plugin_cache };
    let mut cwd = ShellDirectory::new(&crate::verification_inputs::project_path(project_root, &command.cwd).map_err(|e| e.to_string())?);
    let program = executable.invocation.to_str().ok_or("유효하지 않은 실행 파일 경로")?.to_owned();
    let words = command.environment.iter().map(|(k,v)| format!("{k}={v}"))
        .chain(std::iter::once(program)).chain(command.args.iter().cloned())
        .map(|value| Word { value, literal: true, quoted: true, shell_glob: false, redirection: false }).collect::<Vec<_>>();
    scope.command(&words, &mut cwd, true,
        Some(std::ffi::OsStr::new(command.environment.get("PATH").map(String::as_str).unwrap_or(""))))
        .map_err(|reason| format!(
        "검증 명령이 경로 정책에 따라 거부됐습니다: {reason}; 실행 파일: {}; cwd: {}",
        command.program, cwd.display(),
    ))
}

/// External execution tools are not product-file write targets. Ody-owned paths remain
/// protected, including a symlink into or out of BootstrapRoot's non-product area.
pub fn verification_executable(
    bootstrap_root: &Path, project_root: &Path, executable: &crate::execution_tools::Executable,
) -> Result<(), String> {
    for path in [&executable.invocation, &executable.target] {
        if path.starts_with(bootstrap_root) && !path.starts_with(project_root)
            || path.strip_prefix(project_root).is_ok_and(|relative|
                relative.components().any(|part| matches!(part, Component::Normal(name) if name == ".git" || name == ".xavi")))
        {
            return Err(format!("실행 도구는 Ody 또는 프로젝트 시스템 저장소를 사용할 수 없습니다: {}", path.display()));
        }
    }
    Ok(())
}

/// Narrow reads allowed outside the managed runner. Unknown shell bodies never authorize execution.
#[must_use]
pub fn managed_read_only(input: &CodexHookInput, bootstrap_root: &Path) -> bool {
    check_managed_read(input, bootstrap_root).is_ok()
}

/// Why a command could not use the managed runner's narrow read exception.
#[derive(Debug, PartialEq, Eq)]
pub enum ManagedReadDenial {
    /// First non-exact document, counted from one after the Git path separator.
    DocumentPath(usize),
    /// A specific shell diagnostic, including ambiguous cd control flow.
    Shell(String),
    /// No recognized read. The command need not be a verification run.
    Other,
}

/// Same read decision used by withdrawal, termination and managed verification.
///
/// # Errors
/// Returns the first failed check. Git operands are identified by position only.
pub fn check_managed_read(input: &CodexHookInput, bootstrap_root: &Path) -> Result<(), ManagedReadDenial> {
    use ManagedReadDenial::{Shell, Other};
    let Some(bash) = input.bash_pre_tool() else {
        return input.tool_activity().is_some_and(|tool| matches!(tool.tool_name,
            "Read" | "read_file" | "view_image" | "Grep" | "Glob" | "write_stdin")).then_some(()).ok_or(Other);
    };
    let mut words = Vec::new();
    let directory = input.shell_working_directory().map_err(Shell)?;
    let mut cwd = ShellDirectory::new(directory.as_deref().unwrap_or(Path::new("")));
    let project = bootstrap_root.join("project");
    let safe = |words: &[Word], cwd: &mut ShellDirectory| {
        let Some(first) = words.first() else { return Ok(()) };
        let name = Path::new(&first.value).file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !matches!(first.value.as_str(), "cd" | "pwd")
            && !super::product_effect::known_tool(first, &[], Some(cwd), &project, None)
        {
            return Err(Other);
        }
        // Reuse the same exact-purpose readers as Scope::command. The later scope and
        // actor gates still check every target; recognizing a reader grants no path access.
        if name == "git" {
            return management_git_read(words, cwd, bootstrap_root, &project).map(|_| ());
        }
        if name == "sqlite3" && readonly_sqlite_database(&words[1..]).is_some() {
            return Ok(());
        }
        if first.value == "cd" {
            *cwd = cwd.change(&words[1..]).map_err(Shell)?;
            return Ok(());
        }
        (matches!(name, "cat" | "head" | "tail" | "wc" | "nl" | "rg" | "grep" | "sed" | "ls" | "stat" | "shasum" | "pwd" | "ps" | "pgrep")
            && read_only_reader(name, &words[1..]) && !reader_follows_links(name, &words[1..]))
            .then_some(()).ok_or(Other)
    };
    let tokens = tokenize(bash.command());
    validate_cd_flow(&tokens).map_err(Shell)?;
    for token in tokens {
        match token {
            Token::Word(word) if word.literal && !word.redirection => words.push(word),
            Token::Word(word) if !word.literal && words.first().is_some_and(|first|
                Path::new(&first.value).file_name().is_some_and(|name| name == "sed")) =>
                return Err(Shell(SED_EXPANSION.into())),
            Token::Separator(_) => { safe(&words, &mut cwd)?; words.clear(); },
            _ => return Err(Other),
        }
    }
    safe(&words, &mut cwd)
}

const SED_EXPANSION: &str = "sed 인수에 셸 확장이 있어 단순 조회로 확인할 수 없습니다. 끝 행을 뜻하는 $를 그대로 쓰려면 sed 식을 작은따옴표로 감싸세요.";

/// Local work and delegation must fail closed if the installed mode cannot be resolved.
#[must_use]
pub fn requires_mode(input: &CodexHookInput) -> bool {
    input.is_pre_tool_use()
        && input.tool_activity().is_some_and(|tool| {
            input.bash_pre_tool().is_some()
                || matches!(tool.tool_name.rsplit('.').next().unwrap_or(tool.tool_name), "exec_command" | "shell_command")
                || tool.tool_name == "apply_patch"
                || input.observed_runtime_agent_id().is_some()
                || tool.kind != super::activity::ToolActivityKind::Ordinary
                || tool.tool_name.ends_with("wait_agent")
                || tool.tool_name.ends_with("list_agents")
                || PATH_KEYS.iter().any(|key| tool.input.get(key).is_some())
        })
}

/// Selected from the installed association, never from an agent's claimed role or cwd.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkspaceMode {
    /// Ody maintenance, with project reads and document-file writes. Host permissions still apply.
    Maintenance,
    /// Project work, with a read-only exception for common documents.
    WorkCycle,
}

impl WorkspaceMode {
    fn name(self) -> &'static str {
        match self {
            Self::Maintenance => "일반모드(Ody 유지보수)",
            Self::WorkCycle => "작업싸이클 모드",
        }
    }
}

/// Validates every declared target before the caller applies the existing role/stage gates.
/// Readable evidence comes from verified instructions in the same cycle. New files must
/// come from the current Stage 8 instruction after proving the current root or delegate.
/// Only that delegate may create evidence or use verification runtime. Executable
/// locations grant no actor/stage authority; ordinary callers pass no evidence files.
#[must_use]
pub fn pre(
    input: &CodexHookInput,
    bootstrap_root: &Path,
    project_root: &Path,
    mode: WorkspaceMode,
    evidence_files: &[String],
    evidence_read_files: &[String],
    runtime_directories: &[String],
    is_verification_delegate: bool,
) -> Option<CodexHookResponse> {
    if !input.is_pre_tool_use() {
        return None;
    }
    let tool = input.tool_activity()?;
    if mode == WorkspaceMode::Maintenance
        && (input.observed_runtime_agent_id().is_some()
            || tool.kind != super::activity::ToolActivityKind::Ordinary
            || tool.tool_name.ends_with("wait_agent")
            || tool.tool_name.ends_with("list_agents")
            || matches!(
                tool.tool_name.rsplit('.').next().unwrap_or(tool.tool_name),
                "spawn_agent"
                    | "followup_task"
                    | "send_message"
                    | "interrupt_agent"
                    | "wait_agent"
                    | "list_agents"
            ))
    {
        let notice = "[Ody · 일반모드(Ody 유지보수)] 하위 에이전트 사용은 금지됩니다. 유지보수는 루트가 수행하며, 하위 담당은 작업싸이클의 정식 위임에서만 사용할 수 있습니다.";
        let summary = "유지보수 모드에서는 하위 담당을 사용할 수 없습니다.";
        return Some(
            CodexHookResponse::DenyPreTool { reason: notice.to_owned() }
                .with_denial_summary(summary).with_notice(summary),
        );
    }
    let (skill_roots, plugin_cache) = skill_locations(bootstrap_root);
    let scope = Scope { observed_access: None, bootstrap_root, project_root, mode, evidence_files, evidence_read_files, runtime_directories, is_verification_delegate, skill_roots, plugin_cache };
    let cwd = input.working_directory().unwrap_or(bootstrap_root);
    let result = if tool.tool_name == "apply_patch" {
        patch_targets(tool.input)
            .ok_or_else(|| "patch의 전체 파일 대상을 확인할 수 없습니다".to_owned())
            .and_then(|targets| {
                targets.iter().try_for_each(|(_, path)| scope.check(cwd, path, false).map(|_| ()))
            })
    } else if let Some(command) = input.bash_pre_tool().map(|bash|bash.command()).or_else(|| {
        matches!(tool.tool_name.rsplit('.').next().unwrap_or(tool.tool_name), "exec_command" | "shell_command")
            .then(||tool.input.get("cmd").or_else(||tool.input.get("command")).and_then(serde_json::Value::as_str)).flatten()
    }) {
        input.shell_working_directory().and_then(|cwd|
            scope.shell(command, cwd.as_deref().unwrap_or(Path::new(""))))
    } else {
        let read = matches!(tool.tool_name, "Read" | "read_file" | "view_image" | "Grep" | "Glob");
        let mut result = Ok(());
        for key in PATH_KEYS {
            if let Some(path) = tool.input.get(key).and_then(serde_json::Value::as_str) {
                result = result.and_then(|()| scope.check(cwd, path, read).map(|_| ()));
            }
        }
        result
    };
    result.err().map(|reason| {
        let allowed = match mode {
            WorkspaceMode::Maintenance => {
                "Ody 유지보수 영역(외부 조사 포함), project/ 자료 읽기와 문서 파일 쓰기. 제품 코드 쓰기·실행은 작업싸이클 권한이 필요하며 외부 쓰기는 기존 실행 권한 적용"
            }
            WorkspaceMode::WorkCycle => "project/ 이하의 프로젝트 작업, Ody DB·공통 문서·정식 검사 근거 읽기. 현재 root가 ody_doc/03_defects_and_cases.md의 기존 내용을 보존하며 Ody 하네스·작업싸이클 설계 문제를 추가하는 patch만 허용. Case 수정·삭제·재작성·이동과 03_case_history.md를 포함한 다른 Ody 문서 쓰기는 금지. DB 쓰기는 Ody 정식 저장 경로만 허용",
        };
        let mut notice = format!(
            "[Ody · {}] 경로 접근 거부: {reason}. 허용 범위: {allowed}. 모드를 자동 전환하지 않습니다.",
            mode.name(),
        );
        if input.bash_pre_tool().is_some() {
            notice.push_str(&format!(
                " {}. 위 명령별 적용 cwd·대상과 현재 담당의 정식 읽기/쓰기 범위를 확인하세요. 제품 명령의 workdir이 수신되지 않았다면 제공된 project_shell_prefix를 사용하세요.",
                input.shell_working_directory_notice(),
            ));
        }
        let summary = format!("[Ody · {}] 현재 작업 범위의 경로 검사에서 차단했습니다.", mode.name());
        CodexHookResponse::DenyPreTool { reason: notice }
            .with_denial_summary(summary.clone()).with_notice(summary)
    })
}

struct Scope<'a> {
    // Present only in the read-only historical Post observer, never in a permission check.
    observed_access: Option<&'a std::cell::Cell<bool>>,
    bootstrap_root: &'a Path,
    project_root: &'a Path,
    mode: WorkspaceMode,
    evidence_files: &'a [String],
    evidence_read_files: &'a [String],
    runtime_directories: &'a [String],
    is_verification_delegate: bool,
    skill_roots: Vec<PathBuf>,
    plugin_cache: Option<PathBuf>,
}

impl Scope<'_> {
    fn observe_access(&self, cwd: &Path, text: &str) {
        if let Some(observed) = self.observed_access
            && resolve(cwd, text).is_ok_and(|path| path.starts_with(self.project_root)) {
            observed.set(true);
        }
    }

    fn execution_tool(&self, cwd: &Path, tool: &crate::execution_tools::Executable) -> Result<(), String> {
        if self.observed_access.is_some() {
            for path in [&tool.invocation, &tool.target] {
                if let Some(path) = path.to_str() { self.observe_access(cwd, path); }
            }
            return Ok(());
        }
        if self.mode == WorkspaceMode::Maintenance {
            if [&tool.invocation, &tool.target].iter().any(|path| path.starts_with(self.project_root)) {
                return Err(format!("유지보수 모드에서는 프로젝트 실행을 허용하지 않습니다: {}", tool.invocation.display()));
            }
            return Ok(());
        }
        if let Err(reason) = verification_executable(self.bootstrap_root, self.project_root, tool) {
            if !self.is_verification_delegate { return Err(reason); }
            for path in [&tool.invocation, &tool.target] {
                let text = path.to_str().ok_or("유효하지 않은 실행 파일 경로")?;
                if !super::product_effect::is_declared_runtime_path(cwd, self.bootstrap_root, self.runtime_directories, text)? {
                    return Err(reason);
                }
                self.check(cwd, text, false)?;
            }
        }
        Ok(())
    }

    fn environment_value(&self, cwd: &Path, name: &str, value: &str) -> Result<(), String> {
        // Environment strings configure tools and caches; they are not argv outputs.
        // External tool caches retain host permissions, while Ody paths need the same
        // exact runtime authority as other accesses. No language-specific names are added.
        if value.contains("://") { return Ok(()); }
        for entry in std::env::split_paths(value) {
            let Some(text) = entry.to_str() else { continue };
            // Ordinary data (e.g. base64 or dotted identifiers) is not a file declaration.
            // Search lists and anchored paths still receive the protected-root check.
            let path_shaped = name.ends_with("PATH") || entry.is_absolute()
                || text.starts_with("./") || text.split('/').any(|part| part == "..");
            if text.is_empty() || !path_shaped { continue; }
            let path = resolve(cwd, text)?;
            if path.starts_with(self.bootstrap_root) || ody_database(self.bootstrap_root, &path) {
                self.check(cwd, text, false)?;
            } else if self.mode == WorkspaceMode::Maintenance && path.starts_with(self.project_root) {
                return Err(path.display().to_string());
            }
        }
        Ok(())
    }

    fn check(&self, cwd: &Path, text: &str, read: bool) -> Result<PathBuf, String> {
        let path = resolve(cwd, text)?;
        if self.observed_access.is_some() { return Ok(path); }
        if !read && (ody_database(self.bootstrap_root, &path)
            || ody_database(self.bootstrap_root, &cwd.join(text)))
        {
            return Err(format!("Ody DB는 두 모드 모두 조회만 허용하며 쓰기는 Ody가 수행합니다: {}. SQL 조회 형식: sqlite3 -readonly -safe -init /dev/null <DB> '<SQL>'", path.display()));
        }
        if self.mode == WorkspaceMode::WorkCycle && (read || self.is_verification_delegate)
            && super::product_effect::is_declared_runtime_path(
                cwd, self.bootstrap_root, self.runtime_directories, text,
            )?
        {
            return resolve(cwd, text);
        }
        let allowed = match self.mode {
            WorkspaceMode::Maintenance => read || !path.starts_with(self.project_root)
                || document(&path),
            WorkspaceMode::WorkCycle => read || path.starts_with(self.project_root),
        };
        if allowed {
            if !read && self.mode==WorkspaceMode::Maintenance && path.starts_with(self.project_root) {
                match std::fs::metadata(&path) {
                    Ok(meta) => {
                        if !meta.is_file() {return Err("문서 쓰기 대상은 파일이어야 합니다".into());}
                        #[cfg(unix)] {use std::os::unix::fs::MetadataExt;
                            if meta.nlink()>1{return Err("다른 파일과 연결된 문서 hardlink는 직접 변경할 수 없습니다".into());}}
                    }
                    Err(error) if error.kind()==std::io::ErrorKind::NotFound=>{},
                    Err(error)=>return Err(format!("문서 쓰기 대상 확인 실패: {error}")),
                }
            }
            Ok(path)
        } else { Err(path.display().to_string()) }
    }

    fn skill_resource(&self, cwd: &Path, text: &str, resolved: &Path) -> bool {
        let supplied = Path::new(text);
        let supplied = if supplied.is_absolute() { supplied.to_path_buf() } else { cwd.join(supplied) };
        // Use the registered location to identify a skill, then keep its resolved resources
        // inside that one package. A linked skill folder is valid; a linked-out file is not.
        for candidate in [&supplied, resolved] {
            for package in candidate.ancestors() {
                let installed = self.skill_roots.iter().any(|root| skill_relative(package, root).is_some())
                    || self.plugin_cache.as_ref().is_some_and(|cache| {
                        skill_relative(package, cache).is_some_and(|parts| {
                            parts.len() >= 5 && parts[3] == "skills"
                        })
                    });
                if !installed { continue; }
                let Ok(manifest) = std::fs::canonicalize(package.join("SKILL.md")) else { continue; };
                let Ok(package) = std::fs::canonicalize(package) else { continue; };
                if manifest.starts_with(&package) && manifest.is_file() && resolved.starts_with(&package)
                    && (resolved.is_file() || resolved.is_dir())
                { return true; }
            }
        }
        false
    }

    fn shell(&self, command: &str, cwd: &Path) -> Result<(), String> {
        self.shell_with_path(command, &ShellDirectory::new(cwd), None)
    }

    fn shell_with_path(&self, command: &str, cwd: &ShellDirectory, inherited_path: Option<&std::ffi::OsStr>) -> Result<(), String> {
        let mut cwd = cwd.clone();
        let mut search_path = inherited_path.map(std::ffi::OsString::from);
        let mut words = Vec::new();
        let tokens = tokenize(command);
        validate_cd_flow(&tokens)?;
        let fully_parsed = !tokens.iter().any(|token| matches!(token, Token::Unknown));
        for token in tokens {
            match token {
                Token::Word(word) => words.push(word),
                Token::Separator(_) => {
                    self.command(&words, &mut cwd, fully_parsed, search_path.as_deref()).map_err(|reason| format!(
                        "{reason}; 거부된 명령: {}; 적용 cwd: {}",
                        words.first().map_or("", |word| word.value.as_str()), cwd.display(),
                    ))?;
                    super::product_effect::update_shell_path(&words, &mut search_path);
                    words.clear();
                }
                // Heredoc/program bodies are not interpreted as filesystem declarations.
                Token::Unknown => break,
            }
        }
        self.command(&words, &mut cwd, fully_parsed, search_path.as_deref()).map_err(|reason| format!(
            "{reason}; 거부된 명령: {}; 적용 cwd: {}",
            words.first().map_or("", |word| word.value.as_str()), cwd.display(),
        ))
    }

    fn command(&self, shell_words: &[Word], cwd: &mut ShellDirectory, fully_parsed: bool, inherited_path: Option<&std::ffi::OsStr>) -> Result<(), String> {
        // Redirections belong to the shell and use its cwd before cd/env/nested commands.
        // Consume them before command options, whose values cannot swallow a shell operator.
        let mut arguments = Vec::new();
        let mut tokens = shell_words.iter();
        let mut redirects = Vec::new();
        let mut redirected_targets = 0;
        while let Some(word) = tokens.next() {
            if !word.redirection {
                arguments.push(word.clone());
                continue;
            }
            let target = tokens.next().filter(|target| !target.redirection)
                .ok_or_else(|| "redirect의 파일 인수가 없습니다".to_owned())?;
            redirects.push((word, target));
        }
        let words = arguments.as_slice();
        // A narrow root Git read must not grant authority to an opaque shell tail.
        let management_read = if fully_parsed {
            management_git_read(words, cwd, self.bootstrap_root, self.project_root).ok().filter(|_|
                words.first().is_some_and(|program| super::product_effect::known_tool(
                    program, &[], Some(cwd), self.project_root, inherited_path)))
        } else { None };
        let index = super::product_effect::command_start(words, Some(cwd), self.project_root, inherited_path);
        let executable_position = (index < words.len()).then_some(index);
        let sqlite_database = executable_position.and_then(|position| {
            let name = Path::new(&words[position].value).file_name()?.to_str()?;
            (name == "sqlite3" && super::product_effect::known_tool(&words[position], &words[..position], Some(cwd), self.project_root, inherited_path))
                .then(|| readonly_sqlite_database(&words[position + 1..])).flatten()
        });
        let find = executable_position.filter(|&position| self.mode == WorkspaceMode::Maintenance
            && Path::new(&words[position].value).file_name().is_some_and(|name| name == "find"))
            .map(|position| find_read::split(&words[position + 1..]));
        let find_listing = find.is_some_and(|(_, expression)| fully_parsed
            && shell_words.iter().all(|word| word.literal && !word.shell_glob)
            && find_read::listing(expression)
            && super::product_effect::known_tool(&words[index], &words[..index], Some(cwd), self.project_root, inherited_path));
        let read = find_listing || management_read.is_some() || sqlite_database.is_some() || executable_position.is_some_and(|position| {
                let name = Path::new(&words[position].value).file_name().and_then(|name| name.to_str()).unwrap_or("");
                matches!(name, "cat" | "head" | "tail" | "wc" | "nl" | "rg" | "grep" | "sed" | "ls" | "stat" | "shasum")
                    && read_only_reader(name, &words[position + 1..])
                    && super::product_effect::known_tool(&words[position], &words[..position], Some(cwd), self.project_root, inherited_path)
                    && (self.mode == WorkspaceMode::Maintenance
                        || !reader_follows_links(name, &words[position + 1..]))
            });
        for (word, target) in redirects {
            if !target.literal { continue; }
            if word.value.ends_with('&')
                && (target.value == "-" || target.value.bytes().all(|b| b.is_ascii_digit()))
            { continue; }
            let write = word.value.contains('>');
            let declared = write && self.is_verification_delegate
                && super::product_effect::is_new_declared_evidence_path(
                    cwd, self.bootstrap_root, self.evidence_files, &target.value,
                );
            if target.value != "/dev/null" && !declared {
                self.observe_access(cwd, &target.value);
                self.check(cwd, &target.value, read && !write)?;
            }
            redirected_targets += 1;
        }
        if words.is_empty() {
            return Ok(());
        }
        for (position, word) in words[..index].iter().enumerate() {
            if let Some((name, value)) = word.value.split_once('=') {
                if word.literal { self.environment_value(cwd, name, value)?; }
            } else if word.value != "command" {
                let path = super::product_effect::execution_path(&words[..position], inherited_path);
                let tool = crate::execution_tools::resolve(cwd, &word.value, path.as_deref())?;
                self.execution_tool(cwd, &tool)?;
            }
        }
        let Some(executable) = words.get(index) else {
            return self.check(cwd, ".", false).map(|_| ());
        };
        let args = &words[index + 1..];
        let name =
            Path::new(&executable.value).file_name().and_then(|name| name.to_str()).unwrap_or("");
        // Skip only known operand-free Python flags before the selector.
        // A later -c can belong to a script or module and cannot hide a path.
        let selector = args.iter().enumerate().find(|(_, word)| !(word.literal
            && matches!(name, "python" | "python3")
            && word.value.strip_prefix('-').is_some_and(|flags|
                !flags.is_empty() && flags.bytes().all(|b| matches!(b, b'B' | b'I')))));
        let interpreter_code = selector.filter(|(_, word)| word.literal
            && matches!((name, word.value.as_str()),
                ("python" | "python3", "-c") | ("node" | "perl" | "ruby", "-e")))
            .map(|(position, _)| position + 1);
        let interpreter_data_start = interpreter_code.map(|position| position + 1).or_else(|| {
            selector.filter(|(_, word)| word.literal && word.value == "-"
                && matches!(name, "python" | "python3"))
                .map(|(position, _)| position + 1)
        });
        if super::shell_directory::builtin_cd(words, index) {
            let target = cwd.change(args)?;
            self.check(cwd, target.to_str().ok_or("cd 디렉터리가 UTF-8이 아닙니다")?, self.mode == WorkspaceMode::Maintenance)?;
            *cwd = target;
            return Ok(());
        }
        if self.mode==WorkspaceMode::Maintenance && fully_parsed && redirected_targets>0
            && matches!(name,"echo"|"printf") && words.iter().all(|word|word.literal)
            && super::product_effect::known_tool(executable,&words[..index],Some(cwd),self.project_root,inherited_path) {
            return Ok(());
        }
        let search_path = super::product_effect::execution_path(&words[..index], inherited_path);
        if executable.literal {
            match crate::execution_tools::resolve(cwd, &executable.value, search_path.as_deref()) {
                Ok(tool) => self.execution_tool(cwd, &tool)?,
                Err(error) if executable.value.contains('/') => return Err(error),
                Err(_) => {},
            }
        }
        if matches!(name, "sh" | "bash" | "zsh")
            && args.first().is_some_and(|word| matches!(word.value.as_str(), "-c" | "-lc"))
            && super::product_effect::known_tool(executable, &words[..index], Some(cwd), self.project_root, inherited_path)
        {
            if let Some(body) = args.get(1).filter(|word| word.literal) {
                return self.shell_with_path(&body.value, cwd, search_path.as_deref());
            }
        }
        if let Some((roots, expression)) = find {
            let acts_on_matches = !find_listing && find_read::acts_on_matches(expression);
            let starts = roots.iter().filter(|word| word.literal).map(|word| word.value.as_str());
            for root in starts.chain(roots.is_empty().then_some(".")) {
                let path = self.check(cwd, root, find_listing)?;
                if acts_on_matches && self.project_root.starts_with(&path) {
                    return Err(self.project_root.display().to_string());
                }
            }
            if find_listing {
                // The shell's redirects and executable were checked independently above.
                return self.check(cwd, ".", true).map(|_| ());
            }
            // Keep the ordinary operand checks for actions and unknown expressions.
        }
        if name == "cp" && fully_parsed
            && super::product_effect::known_tool(executable, &words[..index], Some(cwd), self.project_root, inherited_path)
        {
            if let Some(result) = self.copy_paths(args, cwd) {
                result?;
                // Copy remains a write/execution operation; only its operands differ.
                if self.mode==WorkspaceMode::Maintenance {return Ok(());}
                self.observe_access(cwd, ".");
                return self.check(cwd, ".", false).map(|_| ());
            }
        }
        // Git -C changes only Git's working directory, not the shell's or its redirects.
        // Resolve global options before checking relative Git operands (including --git-dir).
        let mut command_cwd = cwd.to_path_buf();
        let mut directory_args = Vec::new();
        if name == "git" {
            if self.mode == WorkspaceMode::Maintenance {
                self.check(cwd, ".", false)?;
            }
            let mut options = args.iter().enumerate();
            while let Some((position, option)) = options.next() {
                if !option.literal || option.value == "--" || !option.value.starts_with('-') {
                    break;
                }
                let target = if option.value == "-C" {
                    let Some((target_position, target)) = options.next() else {
                        break;
                    };
                    if !target.literal {
                        break;
                    }
                    directory_args.push(target_position);
                    target.value.as_str()
                } else if let Some(target) = option.value.strip_prefix("-C") {
                    target
                } else {
                    if matches!(
                        option.value.as_str(),
                        "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env"
                            | "--super-prefix"
                    ) {
                        options.next();
                    }
                    continue;
                };
                if !target.is_empty() {
                    command_cwd = if management_read.is_some() {
                        // The whole command already names only exact management documents.
                        // This exception belongs to this Git read, never to the shell cwd.
                        resolve(&command_cwd, target)?
                    } else {
                        self.check(&command_cwd, target, false)?
                    };
                }
                directory_args.push(position);
            }
        }
        let prepare_evidence_parent = name == "mkdir"
            && self.is_verification_delegate
            && args.iter().any(|word| word.literal && word.value == "-p")
            && args.iter().all(|word| {
                word.literal && (!word.value.starts_with('-') || matches!(word.value.as_str(), "-p" | "--"))
            });
        let mut targets = redirected_targets;
        let mut operand = 0;
        let mut skip_value = false;
        let mut require_path = false;
        let mut options = true;
        let mut implicit_rg_pattern = None;
        for (position, word) in args.iter().enumerate() {
            if let Some(database) = sqlite_database {
                // SQL is data, not a path operand. SQLite enforces readonly and safe mode;
                // shell redirects and the executable still follow their existing checks.
                if position == database {
                    self.observe_access(&command_cwd, &word.value);
                    self.check(&command_cwd, &word.value, true)?;
                    targets += 1;
                }
                continue;
            }
            if management_read.is_some_and(|separator| position < separator) { continue; }
            if directory_args.contains(&position) {
                continue;
            }
            if skip_value {
                skip_value = false;
                continue;
            }
            let value = word.value.as_str();
            if interpreter_code == Some(position) {
                continue;
            }
            let interpreter_data = interpreter_data_start.is_some_and(|start| position >= start);
            // Search -o emits matches, and -C takes a context count. Neither
            // is the generic output path / Git directory option below.
            if options && !require_path && matches!(name, "rg" | "grep") {
                if value == "-o" {
                    continue;
                }
                if matches!(value, "-A" | "-B" | "-C" | "--after-context" | "--before-context" | "--context") {
                    skip_value = true;
                    continue;
                }
                if ["--after-context=", "--before-context=", "--context="]
                    .iter().any(|prefix| value.starts_with(prefix))
                {
                    continue;
                }
            }
            if options && !require_path && name == "rg" {
                if value == "--" {
                    options = false;
                    continue;
                }
                if matches!(value, "-m" | "--max-count" | "-M" | "--max-columns") {
                    skip_value = true;
                    continue;
                }
                if value.starts_with("--max-count=") || value.starts_with("--max-columns=") {
                    continue;
                }
                if matches!(value, "-e" | "--regexp" | "--files")
                    || value.starts_with("--regexp=") || value.starts_with("-e") && value.len() > 2
                {
                    // With an explicit pattern (even after a positional), every positional is a path.
                    if let Some(path) = implicit_rg_pattern.take() {
                        self.observe_access(&command_cwd, path);
                        self.check(&command_cwd, path, read)?;
                        targets += 1;
                    }
                    operand = 1;
                    skip_value = matches!(value, "-e" | "--regexp");
                    continue;
                }
            }
            if options && !require_path && matches!(
                value,
                "--manifest-path"
                    | "--target-dir"
                    | "--output"
                    | "--output-dir"
                    | "--file"
                    | "--config"
                    | "--directory"
                    | "--cwd"
                    | "--work-tree"
                    | "--git-dir"
                    | "-C"
                    | "-o"
            ) {
                require_path = true;
                continue;
            }
            if options && !require_path && (matches!(value, "-g" | "--glob" | "-t" | "--type" | "--type-not" | "--encoding")
                || name == "git" && matches!(value, "-m" | "--message")
                || name == "shasum" && matches!(value, "-a" | "--algorithm"))
            {
                skip_value = true;
                continue;
            }
            if !word.literal {
                require_path = false;
                continue;
            }
            let option_value = options.then_some(value).and_then(|value| value.strip_prefix('-'))
                .and_then(|_| value.split_once('=').map(|(_, value)| value));
            let value = option_value.unwrap_or(value);
            // Quoted markup is an interpreter data argument, not a shell input/output operator.
            // Explicit file options and real redirection targets never use this data branch.
            if interpreter_data && !require_path && option_value.is_none() && word.quoted
                && (value.starts_with('<') || value.starts_with('>')
                    || value.trim_start_matches(|c: char| c.is_ascii_digit()).starts_with('>'))
            {
                // A real directory/alias prefix stays a path. Parent links inside a multiline
                // document are content; parent components in a single-line path remain checked.
                let prefix = value.split('/').next().unwrap_or(value);
                let path_prefix = std::fs::symlink_metadata(command_cwd.join(prefix))
                    .is_ok_and(|metadata| metadata.is_dir() || metadata.file_type().is_symlink());
                if !path_prefix && (value.contains('\n')
                    || !value.split('/').any(|component| component == ".."))
                {
                    continue;
                }
            }
            // JSON strings explicitly distinguish verbatim text from a path-shaped argv.
            // This is a data contract, not a claim about arbitrary interpreter file effects.
            if interpreter_data && !require_path && option_value.is_none()
                && matches!(value.trim_start().as_bytes().first(), Some(b'{' | b'[' | b'"'))
                && serde_json::from_str::<serde_json::Value>(value)
                    .is_ok_and(|value| value.is_object() || value.is_array() || value.is_string())
            {
                continue;
            }
            if !require_path && matches!(name, "echo" | "printf") {
                continue;
            }
            if options && !require_path && option_value.is_none() && value.starts_with('-') {
                continue;
            }
            // Search expressions and sed programs are content, not path operands.
            if !require_path
                && option_value.is_none()
                && operand == 0
                && matches!(name, "rg" | "grep" | "sed")
                && (name == "rg" || !args.iter().any(|arg| arg.value == "--files"))
            {
                if name == "rg" {
                    implicit_rg_pattern = Some(value);
                }
                operand += 1;
                continue;
            }
            operand += 1;
            let path_operands = read
                || matches!(
                    name,
                    "cp" | "mv"
                        | "rm"
                        | "mkdir"
                        | "rmdir"
                        | "touch"
                        | "install"
                        | "chmod"
                        | "chown"
                        | "ln"
                        | "tee"
                        | "truncate"
                );
            if require_path
                || explicit_path(value)
                || path_operands && !value.bytes().all(|b| b.is_ascii_digit())
            {
                if value != "-" && value != "/dev/null" {
                    let target_cwd = &command_cwd;
                    let declared_output = interpreter_data && !require_path
                        && self.is_verification_delegate
                        && super::product_effect::is_new_declared_evidence_path(
                            target_cwd,
                            self.bootstrap_root,
                            self.evidence_files,
                            value,
                        );
                    let declared_parent = prepare_evidence_parent
                        && super::product_effect::is_declared_evidence_parent(
                            target_cwd, self.bootstrap_root, self.evidence_files, value,
                        )?;
                    if !declared_output && !declared_parent {
                        self.observe_access(target_cwd, value);
                        let path = self.check(target_cwd, value, read)?;
                        // Bulk file operations can mutate a DB without naming the file.
                        // This is a target check, never a cwd or mkdir restriction.
                        if !read && matches!(name, "cp" | "mv" | "rm" | "rmdir" | "install"
                            | "rsync" | "chmod" | "chown" | "ln")
                            && ody_database_in_directory(self.bootstrap_root, &path)?
                        {
                            return Err(format!("Ody DB가 포함된 디렉터리는 직접 변경할 수 없습니다: {}", path.display()));
                        }
                    }
                    targets += 1;
                }
            }
            require_path = false;
        }
        // These filters read stdin when no file is supplied. Their cwd is not
        // an implicit work target (unlike ls, or rg with a terminal stdin).
        let stdin_reader = reads_stdin_data_only(name, args);
        if !stdin_reader && !matches!(name, "echo" | "printf" | "pwd" | "true" | "false")
            && (!read || targets == 0) {
            self.observe_access(&command_cwd, ".");
        }
        if self.mode==WorkspaceMode::Maintenance && fully_parsed && targets>0
            && matches!(name,"tee"|"touch"|"mv"|"rm") && words.iter().all(|word|word.literal)
            && super::product_effect::known_tool(executable,&words[..index],Some(cwd),self.project_root,inherited_path) {
            // All actual operands/redirections have passed the same document-path check.
            return Ok(());
        }
        if self.mode == WorkspaceMode::WorkCycle && read && (targets > 0 || stdin_reader) {
            let workdir = resolve(&command_cwd, ".")?;
            if !workdir.starts_with(self.bootstrap_root) {
                return Err(workdir.display().to_string());
            }
        } else {
            self.check(&command_cwd, ".", self.mode == WorkspaceMode::Maintenance && read)
                .map_err(|reason| {
                    if name == "sed" && args.iter().any(|word| !word.literal) {
                        format!("{reason}. {SED_EXPANSION}")
                    } else { reason }
                })?;
        }
        Ok(())
    }
}

/// Only exact document reads can select their Bootstrap or project Git root.
/// The returned separator is in `words` (including git), while command operands
/// are indexed after git. No configuration injection, revisions or output files.
fn management_git_read(words: &[Word], cwd: &Path, root: &Path, project_root: &Path) -> Result<usize, ManagedReadDenial> {
    let (git_cwd, separator) = document_git_arguments(words, cwd, root, project_root)
        .ok_or(ManagedReadDenial::Other)?;
    for (index, word) in words[separator + 1..].iter().enumerate() {
        if !(git_cwd == root && super::product_effect::exact_management_document_path(&git_cwd, root, &word.value)
            || super::product_effect::exact_project_document_read_path(&git_cwd, project_root, &word.value))
        {
            return Err(ManagedReadDenial::DocumentPath(index + 1));
        }
    }
    Ok(separator)
}

fn document_git_arguments(words: &[Word], cwd: &Path, root: &Path, project_root: &Path) -> Option<(PathBuf, usize)> {
    if !words.iter().all(|word| word.literal)
        || !matches!(words.first()?.value.as_str(), "git" | "/usr/bin/git")
    { return None; }
    let mut position = 1;
    let mut git_cwd = cwd.to_path_buf();
    let mut selected_directory = None;
    while let Some(option) = words.get(position) {
        if option.value == "--no-pager" { position += 1; continue; }
        let target = if option.value == "-C" {
            position += 1;
            words.get(position)?.value.as_str()
        } else if let Some(target) = option.value.strip_prefix("-C") {
            target
        } else { break; };
        if !target.is_empty() {
            let supplied = Path::new(target);
            let candidate = if supplied.is_absolute() { supplied.to_path_buf() } else { git_cwd.join(supplied) };
            let mut exact = PathBuf::new();
            for component in candidate.components() {
                match component {
                    Component::ParentDir => { exact.pop(); }
                    Component::CurDir => {}
                    _ => {
                        exact.push(component.as_os_str());
                        if std::fs::symlink_metadata(&exact).is_ok_and(|m| m.file_type().is_symlink()) {
                            return None;
                        }
                    }
                }
            }
            if (exact != root && exact != project_root) || !exact.is_dir()
                || selected_directory.as_ref().is_some_and(|selected| selected != &exact)
            { return None; }
            selected_directory = Some(exact.clone());
            git_cwd = exact;
        }
        position += 1;
    }
    if git_cwd != root && git_cwd != project_root { return None; }
    let command = words.get(position)?.value.as_str();
    let separator = words.iter().position(|word| word.value == "--")?;
    if separator <= position || separator + 1 == words.len() { return None; }
    let options = &words[position + 1..separator];
    let allowed = match command {
        "ls-files" => options.len() == 1 && options[0].value == "--error-unmatch",
        "status" => options.iter().all(|word| matches!(word.value.as_str(),
            "-s" | "--short" | "-b" | "--branch" | "--porcelain" | "--porcelain=v1" | "--porcelain=v2")),
        "diff" => options.iter().all(|word| matches!(word.value.as_str(),
            "--check" | "--no-ext-diff" | "--no-textconv" | "--stat" | "--name-only"
                | "--name-status" | "--cached" | "--staged" | "--exit-code" | "--no-color"))
            && (options.iter().any(|word| word.value == "--check")
                || ["--no-ext-diff", "--no-textconv"].iter().all(|flag|
                    options.iter().any(|word| word.value == *flag))),
        _ => false,
    };
    allowed.then_some((git_cwd, separator))
}

/// Ody-owned databases, including SQLite's sidecars, are never direct tool write targets.
/// Verification runtime databases belong to the product test, not to Ody's records.
fn ody_database(root: &Path, path: &Path) -> bool {
    let Ok(relative) = path.strip_prefix(root.join(".xavi")) else { return false; };
    if relative.starts_with("validation") { return false; }
    let Some(name) = relative.file_name().and_then(|name| name.to_str()) else { return false; };
    let name = ["-wal", "-shm", "-journal"].iter()
        .find_map(|suffix| name.strip_suffix(suffix)).unwrap_or(name);
    matches!(Path::new(name).extension().and_then(|extension| extension.to_str()),
        Some("sqlite3" | "sqlite" | "db"))
}

/// Only inspect the Ody storage intersecting a bulk file-operation target. Do not
/// follow directory links or traverse unrelated repository/product/runtime trees.
fn ody_database_in_directory(root: &Path, path: &Path) -> Result<bool, String> {
    let storage = root.join(".xavi");
    let start = if storage.starts_with(path) { storage.clone() }
        else if path.starts_with(&storage) { path.to_owned() }
        else { return Ok(false); };
    let mut pending = vec![start];
    while let Some(directory) = pending.pop() {
        if directory.starts_with(storage.join("validation")) { continue; }
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if matches!(error.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => continue,
            Err(error) => return Err(format!("Ody DB 보호 대상 확인 실패: {}: {error}", directory.display())),
        };
        for entry in entries {
            let entry = entry.map_err(|error| error.to_string())?;
            let child = entry.path();
            if ody_database(root, &child) { return Ok(true); }
            if entry.file_type().map_err(|error| error.to_string())?.is_dir() {
                pending.push(child);
            }
        }
    }
    Ok(false)
}

/// Recognize one noninteractive query with native SQLite read and I/O guards.
/// Disable startup scripts, which run before safe mode. SQL remains SQLite's data.
pub(super) fn readonly_sqlite_database(args: &[Word]) -> Option<usize> {
    if args.iter().any(|word| !word.literal) { return None; }
    let mut readonly = false;
    let mut safe = false;
    let mut empty_init = false;
    let mut database = 0;
    while let Some(option) = args.get(database).filter(|word| word.value.starts_with('-')) {
        let option = option.value.strip_prefix("--").or_else(|| option.value.strip_prefix('-'))?;
        match option {
            "readonly" => readonly = true,
            "safe" => safe = true,
            "init" if args.get(database + 1)?.value == "/dev/null" => {
                empty_init = true;
                database += 1;
            },
            "batch" | "bail" | "header" | "noheader" | "json" | "line" | "list"
                | "column" | "csv" | "tabs" | "table" | "box" | "quote" => {},
            _ => return None,
        }
        database += 1;
    }
    let query = args.get(database + 1)?;
    // SQLite also parses options after the database, so this must really be SQL/data.
    (readonly && safe && empty_init && args.len() == database + 2
        && !query.value.trim().is_empty() && !query.value.starts_with('-'))
        .then_some(database)
}

/// Explicit link following can leave a permitted skill directory while reading it.
/// A cwd exception requires actual stdin data, not unchecked file operands or
/// a stdin list of files (shasum --check / wc --files0-from).
fn reads_stdin_data_only(name: &str, args: &[Word]) -> bool {
    let (flags, value_flags, value_options): (&str, &str, &[&str]) = match name {
        "cat" => ("AbBenstTuvE", "", &[]),
        "head" => ("qv", "cn", &["--bytes", "--lines"]),
        "tail" => ("fFqvr", "bcn", &["--bytes", "--lines"]),
        "wc" => ("clmwL", "", &[]),
        "nl" => ("p", "bdfhilnsvw", &[]),
        "shasum" => ("0bptU", "a", &["--algorithm"]),
        _ => return false,
    };
    let mut args = args.iter();
    let mut options = true;
    while let Some(word) = args.next() {
        if !word.literal { return false; }
        let value = word.value.as_str();
        if value == "-" { continue; }
        if !options { return false; }
        if value == "--" { options = false; continue; }
        let (option, attached) = value.split_once('=').map_or((value, false), |(key, _)| (key, true));
        if value_options.contains(&option) {
            if !attached && !args.next().is_some_and(|value| value.literal) { return false; }
            continue;
        }
        if matches!(value, "--help" | "--version")
            || name == "wc" && matches!(value, "--bytes" | "--chars" | "--lines" | "--words" | "--max-line-length")
        { continue; }
        let Some(short) = value.strip_prefix('-').filter(|flags| !flags.is_empty()) else {
            return false;
        };
        if matches!(name, "head" | "tail") && short.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        for (index, flag) in short.char_indices() {
            if flags.contains(flag) { continue; }
            if !value_flags.contains(flag) { return false; }
            if index + flag.len_utf8() == short.len()
                && !args.next().is_some_and(|value| value.literal)
            { return false; }
            break;
        }
    }
    true
}

fn reader_follows_links(name: &str, args: &[Word]) -> bool {
    if !matches!(name, "rg" | "grep" | "ls") { return false; }
    let mut args = args.iter();
    while let Some(word) = args.next() {
        let value = word.value.as_str();
        if value == "--" { break; }
        if matches!((name, value), ("rg", "--follow") | ("grep", "--dereference-recursive")
            | ("ls", "--dereference")) {
            return true;
        }
        // Patterns and option values are data, including a pattern spelled --follow or -L.
        if matches!(value, "--regexp" | "--file" | "--glob" | "--iglob" | "--type"
            | "--type-not" | "--encoding" | "--max-count" | "--after-context"
            | "--before-context" | "--context" | "--max-columns" | "--threads"
            | "--directories" | "--devices" | "--label")
        {
            args.next();
        } else if value.starts_with('-') && !value.starts_with("--") {
            let mut flags = value[1..].chars();
            while let Some(flag) = flags.next() {
                if matches!(name, "rg" | "ls") && flag == 'L' || name == "grep" && matches!(flag, 'R' | 'S') {
                    return true;
                }
                if matches!(name, "rg" | "grep") && matches!(flag, 'e' | 'f' | 'm' | 'A' | 'B' | 'C')
                    || name == "rg" && matches!(flag, 'g' | 't' | 'T' | 'M' | 'j')
                    || name == "grep" && matches!(flag, 'D' | 'd')
                {
                    if flags.next().is_none() { args.next(); }
                    break;
                }
            }
        }
    }
    false
}

// Managed definitions keep their exact argv. Accept the resolved file of an already
// supported installed entry without treating its directory or arbitrary aliases as tools.
/// Reading exceptions must not authorize writes or execution through reader options.
/// Arbitrary interpreter bodies remain outside this parser.
pub(super) fn read_only_reader(name: &str, args: &[Word]) -> bool {
    if name == "rg" {
        return !args.iter().take_while(|word| word.value != "--").any(|word| {
            matches!(word.value.as_str(), "--pre" | "--hostname-bin")
                || word.value.starts_with("--pre=") || word.value.starts_with("--hostname-bin=")
        });
    }
    if name != "sed" {
        return true;
    }
    // Recognize line-printing scripts, including -e forms, without interpreting arbitrary
    // sed programs (which can contain w/e commands or execute a supplied script file).
    let print_script = |script: &str| {
        !script.trim().is_empty() && script.split([';', '\n']).all(|statement| {
            let statement = statement.trim();
            statement.is_empty() || statement.strip_suffix('p').is_some_and(|address| {
                address.bytes().all(|byte| byte.is_ascii_digit()
                    || byte.is_ascii_whitespace() || matches!(byte, b',' | b'$' | b'!'))
            })
        })
    };
    let mut options = true;
    let mut expect_script = false;
    let mut saw_script = false;
    for word in args {
        if !word.literal { return false; }
        let value = word.value.as_str();
        if expect_script {
            if !print_script(value) { return false; }
            expect_script = false;
            saw_script = true;
        } else if options && value == "--" {
            options = false;
        } else if options && matches!(value, "-e" | "--expression") {
            expect_script = true;
        } else if options && (value.starts_with("-e") || value.starts_with("--expression=")) {
            let script = value.strip_prefix("--expression=").unwrap_or(&value[2..]);
            if !print_script(script) { return false; }
            saw_script = true;
        } else if options && (matches!(value, "--quiet" | "--silent" | "--regexp-extended" | "--unbuffered")
            || value.starts_with('-') && value.len() > 1
                && value[1..].bytes().all(|byte| matches!(byte, b'n' | b'E' | b'r' | b'u')))
        {
            continue;
        } else if options && value.starts_with('-') && value != "-" {
            return false;
        } else if !saw_script {
            if !print_script(value) { return false; }
            saw_script = true;
        }
    }
    saw_script && !expect_script
}

fn skill_locations(bootstrap_root: &Path) -> (Vec<PathBuf>, Option<PathBuf>) {
    let home = std::env::var_os("HOME").map(PathBuf::from).filter(|path| path.is_absolute());
    let codex_home = std::env::var_os("CODEX_HOME").map(PathBuf::from)
        .or_else(|| home.as_ref().map(|path| path.join(".codex")))
        .filter(|path| path.is_absolute());
    let mut roots = vec![bootstrap_root.join(".agents/skills"),
        bootstrap_root.join(".codex/skills"), PathBuf::from("/etc/codex/skills")];
    if let Some(home) = home { roots.push(home.join(".agents/skills")); }
    if let Some(home) = &codex_home { roots.push(home.join("skills")); }
    (roots, codex_home.map(|home| home.join("plugins/cache")))
}

fn skill_relative<'a>(path: &'a Path, root: &Path) -> Option<Vec<&'a std::ffi::OsStr>> {
    let relative = path.strip_prefix(root).ok()?;
    let parts = relative.components().map(|component| match component {
        Component::Normal(part) => Some(part),
        _ => None,
    }).collect::<Option<Vec<_>>>()?;
    (!parts.is_empty()).then_some(parts)
}

fn explicit_path(value: &str) -> bool {
    !value.contains("://")
        && (matches!(value, "." | "..")
            || value.contains('/')
            || Path::new(value).extension().is_some())
}

fn document(path: &Path) -> bool {
    path.extension().and_then(|extension| extension.to_str()).is_some_and(|extension| {
        matches!(extension.to_ascii_lowercase().as_str(), "md" | "markdown" | "mdown" | "txt" | "rst" | "adoc" | "asciidoc" | "pdf" | "doc" | "docx" | "odt" | "rtf")
    })
}

pub(super) fn resolve(cwd: &Path, text: &str) -> Result<PathBuf, String> {
    if text.is_empty() || text.contains('\0') || text.starts_with('~') {
        return Err(format!("절대 위치를 확인할 수 없는 경로: {text:?}"));
    }
    let supplied = Path::new(text);
    let candidate =
        if supplied.is_absolute() { supplied.to_path_buf() } else { cwd.join(supplied) };
    if !candidate.is_absolute() {
        return Err(format!("작업 폴더의 절대 경로가 필요합니다: {}", cwd.display()));
    }
    let mut path = PathBuf::new();
    for component in candidate.components() {
        match component {
            Component::ParentDir => {
                path.pop();
            }
            Component::CurDir => {}
            component => {
                path.push(component.as_os_str());
                match std::fs::canonicalize(&path) {
                    Ok(resolved) => path = resolved,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        if std::fs::symlink_metadata(&path)
                            .is_ok_and(|metadata| metadata.file_type().is_symlink())
                        {
                            return Err(format!(
                                "대상을 확인할 수 없는 symlink: {}",
                                path.display()
                            ));
                        }
                    }
                    Err(error) => return Err(format!("{}: {error}", path.display())),
                }
            }
        }
    }
    Ok(path)
}
