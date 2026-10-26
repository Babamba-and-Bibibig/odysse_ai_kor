//! Checks declared local tool paths. This is not a sandbox for executed program internals.

use std::path::{Component, Path, PathBuf};

use super::product_effect::{Token, Word, patch_targets, tokenize};
use super::{CodexHookInput, CodexHookResponse};

#[cfg(test)]
mod case13_executable_tests;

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

/// Applies the existing path policy to literal managed argv without fabricating a host event.
pub fn verification_command(
    bootstrap_root: &Path, project_root: &Path,
    command: &ody_application::services::selective_verification::managed::Command,
    evidence_files: &[String], runtime_directories: &[String],
) -> Result<(), String> {
    let (skill_roots, plugin_cache) = skill_locations(bootstrap_root);
    let scope = Scope { bootstrap_root, project_root, mode: WorkspaceMode::WorkCycle,
        evidence_files, evidence_read_files: evidence_files, runtime_directories,
        is_verification_delegate: true, skill_roots, plugin_cache, cargo: installed_cargo_path() };
    let mut cwd = crate::verification_inputs::project_path(project_root, &command.cwd).map_err(|e| e.to_string())?;
    let program = if Path::new(&command.program).is_absolute() { command.program.clone() }
        else { crate::verification_inputs::project_path(project_root, &command.program).map_err(|e| e.to_string())?.to_string_lossy().into_owned() };
    let words = command.environment.iter().map(|(k,v)| format!("{k}={v}"))
        .chain(std::iter::once(program)).chain(command.args.iter().cloned())
        .map(|value| Word { value, literal: true, quoted: true, redirection: false }).collect::<Vec<_>>();
    scope.command(&words, &mut cwd, true).map_err(|reason| format!(
        "경로 정책으로 검증 명령이 거절됐습니다: {reason}; 실행파일: {}; cwd: {}",
        command.program, cwd.display(),
    ))
}

/// Only the existing registered Cargo entry can authorize Rustup's fixed metadata queries.
#[must_use]
pub fn registered_cargo(program: &Path) -> bool {
    installed_cargo_path().as_deref() == Some(program)
}

/// Narrow reads allowed outside the managed runner. Unknown shell bodies never authorize execution.
#[must_use]
pub fn managed_read_only(input: &CodexHookInput, bootstrap_root: &Path) -> bool {
    let Some(bash) = input.bash_pre_tool() else {
        return input.tool_activity().is_some_and(|tool| matches!(tool.tool_name,
            "Read" | "read_file" | "view_image" | "Grep" | "Glob" | "write_stdin"));
    };
    let mut words = Vec::new();
    let mut cwd = input.shell_working_directory().unwrap_or(bootstrap_root).to_path_buf();
    let safe = |words: &[Word], cwd: &mut PathBuf| {
        let Some(first) = words.first() else { return true };
        let name = Path::new(&first.value).file_name().and_then(|n| n.to_str()).unwrap_or("");
        if first.value.contains('/') && first.value != format!("/bin/{name}")
            && first.value != format!("/usr/bin/{name}") && first.value != format!("/opt/homebrew/bin/{name}") {
            return false;
        }
        // Reuse the same exact-purpose readers as Scope::command. The later scope and
        // actor gates still check every target; recognizing a reader grants no path access.
        if management_git_read(words, cwd, bootstrap_root).is_some()
            || name == "sqlite3" && readonly_sqlite_database(&words[1..]).is_some() {
            return true;
        }
        if name == "cd" {
            let targets = words[1..].iter().filter(|word| !matches!(word.value.as_str(), "-L" | "-P" | "--")).collect::<Vec<_>>();
            if targets.len() != 1 { return false; }
            let target = Path::new(&targets[0].value);
            let target = if target.is_absolute() { target.to_path_buf() } else { cwd.join(target) };
            let Ok(target) = target.canonicalize() else { return false; };
            if !target.is_dir() { return false; }
            *cwd = target;
            return true;
        }
        matches!(name, "cat" | "head" | "tail" | "wc" | "nl" | "rg" | "grep" | "sed" | "ls" | "stat" | "shasum" | "pwd" | "ps" | "pgrep")
            && read_only_reader(name, &words[1..]) && !reader_follows_links(name, &words[1..])
    };
    for token in tokenize(bash.command()) {
        match token {
            Token::Word(word) if word.literal && !word.redirection => words.push(word),
            Token::Separator => { if !safe(&words, &mut cwd) { return false; } words.clear(); },
            _ => return false,
        }
    }
    safe(&words, &mut cwd)
}

/// Local work and delegation must fail closed if the installed mode cannot be resolved.
#[must_use]
pub fn requires_mode(input: &CodexHookInput) -> bool {
    input.is_pre_tool_use()
        && input.tool_activity().is_some_and(|tool| {
            input.bash_pre_tool().is_some()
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
    /// Ody maintenance, with read-only project access. Host permissions still apply.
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
/// Only that delegate may create evidence, use verification runtime, or
/// invoke the supported external verification browsers; ordinary callers pass no files.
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
        return Some(
            CodexHookResponse::DenyPreTool { reason: notice.to_owned() }.with_notice(notice),
        );
    }
    let (skill_roots, plugin_cache) = skill_locations(bootstrap_root);
    let cargo = installed_cargo_path();
    let scope = Scope { bootstrap_root, project_root, mode, evidence_files, evidence_read_files, runtime_directories, is_verification_delegate, skill_roots, plugin_cache, cargo };
    let cwd = input.working_directory().unwrap_or(bootstrap_root);
    let result = if tool.tool_name == "apply_patch" {
        patch_targets(tool.input)
            .ok_or_else(|| "패치의 전체 파일 대상을 확인할 수 없습니다".to_owned())
            .and_then(|targets| {
                targets.iter().try_for_each(|(_, path)| scope.check(cwd, path, false).map(|_| ()))
            })
    } else if let Some(bash) = input.bash_pre_tool() {
        let cwd = input.shell_working_directory().unwrap_or(cwd);
        scope.shell(bash.command(), cwd)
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
                "Ody 유지보수 영역(외부 조사 포함)과 project/ 읽기. 프로젝트 쓰기·실행은 허용하지 않으며 외부 쓰기는 기존 실행 권한 적용"
            }
            WorkspaceMode::WorkCycle => "project/ 이하의 프로젝트 작업, Ody DB·공통 문서·정식 검사 근거 읽기. 현재 root가 ody_doc/03_defects_and_cases.md의 기존 내용을 보존하며 Ody 하네스·작업싸이클 설계 문제를 추가하는 patch만 허용. Case 수정·삭제·재작성·이동과 03_case_history.md를 포함한 다른 Ody 문서 쓰기는 금지. DB 쓰기는 Ody 정식 저장 경로만 허용",
        };
        let mut notice = format!(
            "[Ody · {}] 경로 접근 거부: {reason}. 허용 범위: {allowed}. 모드를 자동 전환하지 않습니다.",
            mode.name(),
        );
        if mode == WorkspaceMode::WorkCycle && input.bash_pre_tool().is_some() {
            notice.push_str(&format!(
                " 수신된 셸 작업 디렉터리: {}. 위 명령별 적용 작업 디렉터리·대상과 현재 담당의 정식 읽기/쓰기 범위를 확인하세요.",
                input.shell_working_directory().unwrap_or(bootstrap_root).display(),
            ));
        }
        CodexHookResponse::DenyPreTool { reason: notice.clone() }.with_notice(notice)
    })
}

struct Scope<'a> {
    bootstrap_root: &'a Path,
    project_root: &'a Path,
    mode: WorkspaceMode,
    evidence_files: &'a [String],
    evidence_read_files: &'a [String],
    runtime_directories: &'a [String],
    is_verification_delegate: bool,
    skill_roots: Vec<PathBuf>,
    plugin_cache: Option<PathBuf>,
    cargo: Option<PathBuf>,
}

impl Scope<'_> {
    fn check(&self, cwd: &Path, text: &str, read: bool) -> Result<PathBuf, String> {
        let path = resolve(cwd, text)?;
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
            WorkspaceMode::Maintenance => read || !path.starts_with(self.project_root),
            WorkspaceMode::WorkCycle => {
                path.starts_with(self.project_root)
                    || read && ody_database(self.bootstrap_root, &path)
                    || read && self.skill_resource(cwd, text, &path)
                    || read
                        && path.starts_with(self.bootstrap_root)
                        && (super::product_effect::is_declared_evidence_read(
                            cwd,
                            self.bootstrap_root,
                            self.evidence_files,
                            text,
                        ) || super::product_effect::is_declared_evidence_read(
                            cwd, self.bootstrap_root, self.evidence_read_files, text,
                        ) || document(&path)
                            && !path.starts_with(self.bootstrap_root.join(".xavi/validation"))
                            || path.is_dir()
                                && path.starts_with(self.bootstrap_root.join("ody_doc")))
            }
        };
        if allowed { Ok(path) } else { Err(path.display().to_string()) }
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
        let mut cwd = cwd.to_path_buf();
        let mut words = Vec::new();
        let tokens = tokenize(command);
        let fully_parsed = !tokens.iter().any(|token| matches!(token, Token::Unknown));
        for token in tokens {
            match token {
                Token::Word(word) => words.push(word),
                Token::Separator => {
                    self.command(&words, &mut cwd, fully_parsed).map_err(|reason| format!(
                        "{reason}; 거부된 명령: {}; 적용 작업 디렉터리: {}",
                        words.first().map_or("", |word| word.value.as_str()), cwd.display(),
                    ))?;
                    words.clear();
                }
                // Heredoc/program bodies are not interpreted as filesystem declarations.
                Token::Unknown => break,
            }
        }
        self.command(&words, &mut cwd, fully_parsed).map_err(|reason| format!(
            "{reason}; 거부된 명령: {}; 적용 작업 디렉터리: {}",
            words.first().map_or("", |word| word.value.as_str()), cwd.display(),
        ))
    }

    fn command(&self, words: &[Word], cwd: &mut PathBuf, fully_parsed: bool) -> Result<(), String> {
        // Redirections belong to the shell and use its cwd before cd/env/nested commands.
        // Consume them before command options, whose values cannot swallow a shell operator.
        let mut arguments = Vec::new();
        let mut tokens = words.iter();
        let mut redirects = Vec::new();
        let mut redirected_targets = 0;
        while let Some(word) = tokens.next() {
            if !word.redirection {
                arguments.push(word.clone());
                continue;
            }
            let target = tokens.next().filter(|target| !target.redirection)
                .ok_or_else(|| "출력 리디렉션의 파일 인수가 없습니다".to_owned())?;
            redirects.push((word, target));
        }
        let words = arguments.as_slice();
        // A narrow root Git read must not grant authority to an opaque shell tail.
        let management_read = if fully_parsed {
            management_git_read(words, cwd, self.bootstrap_root)
        } else { None };
        let executable_position = words.iter().position(|word| !environment_assignment(&word.value)
            && !matches!(word.value.as_str(), "env" | "command"));
        let sqlite_database = executable_position.and_then(|position| {
            let name = Path::new(&words[position].value).file_name()?.to_str()?;
            (name == "sqlite3").then(|| readonly_sqlite_database(&words[position + 1..])).flatten()
        });
        let read = management_read.is_some() || sqlite_database.is_some() || executable_position.is_some_and(|position| {
                let name = Path::new(&words[position].value).file_name().and_then(|name| name.to_str()).unwrap_or("");
                matches!(name, "cat" | "head" | "tail" | "wc" | "nl" | "rg" | "grep" | "sed" | "ls" | "stat" | "shasum")
                    && read_only_reader(name, &words[position + 1..])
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
                self.check(cwd, &target.value, read && !write)?;
            }
            redirected_targets += 1;
        }
        if words.is_empty() {
            return Ok(());
        }
        let mut index = 0;
        loop {
            while words.get(index).is_some_and(|word| environment_assignment(&word.value)) {
                if let Some((name, value)) = words[index].value.split_once('=') {
                    if words[index].literal
                        && (name.ends_with("DIR") || name.ends_with("PATH"))
                        && !value.contains(':')
                        && explicit_path(value)
                    {
                        self.check(cwd, value, false)?;
                    }
                }
                index += 1;
            }
            if words.get(index).is_some_and(|word| matches!(word.value.as_str(), "env" | "command")) {
                index += 1;
            } else {
                break;
            }
        }
        let Some(executable) = words.get(index) else {
            return self.check(cwd, ".", false).map(|_| ());
        };
        let args = &words[index + 1..];
        let name =
            Path::new(&executable.value).file_name().and_then(|name| name.to_str()).unwrap_or("");
        // Python's value-free -B may precede -c. Stop at every other argument so
        // -c after a module, script, or -- cannot enable the inline data exception.
        let inline_option = args.iter().skip_while(|word| word.literal
            && matches!(name, "python" | "python3") && word.value == "-B").next();
        let inline_interpreter = matches!(name, "python" | "python3" | "node" | "perl" | "ruby")
            && inline_option.is_some_and(|word| word.literal && matches!(word.value.as_str(), "-c" | "-e"));
        if name == "cd" {
            if let Some(target) = args
                .iter()
                .find(|word| !matches!(word.value.as_str(), "-L" | "-P" | "--"))
                .filter(|word| word.literal)
            {
                // Changing the shell directory does not run the product. Every following
                // command still checks its own read/write targets and effective cwd.
                *cwd = self.check(cwd, &target.value, self.mode == WorkspaceMode::Maintenance)?;
                return Ok(());
            }
        }
        if matches!(name, "sh" | "bash" | "zsh")
            && args.first().is_some_and(|word| matches!(word.value.as_str(), "-c" | "-lc"))
        {
            if let Some(body) = args.get(1).filter(|word| word.literal) {
                return self.shell(&body.value, cwd);
            }
        }
        // Git -C changes only Git's working directory, not the shell's or its redirects.
        // Resolve global options before checking relative Git operands (including --git-dir).
        let mut command_cwd = cwd.clone();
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
            if options && !require_path && matches!(value, "-c" | "-e")
                && matches!(name, "python" | "python3" | "node" | "perl" | "ruby")
            {
                skip_value = true;
                continue;
            }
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
            if inline_interpreter && !require_path && option_value.is_none() && word.quoted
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
            if inline_interpreter && !require_path && option_value.is_none()
                && matches!(value.trim_start().as_bytes().first(), Some(b'{' | b'['))
                && serde_json::from_str::<serde_json::Value>(value)
                    .is_ok_and(|value| value.is_object() || value.is_array())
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
                    let declared_output = inline_interpreter && !require_path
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
        // A supported installed browser is an execution tool, not a work-file exception.
        // The app supplies this authority only after proving the current Stage 8 delegate.
        if executable.literal && verification_browser(&executable.value) {
            if self.mode == WorkspaceMode::WorkCycle && !self.is_verification_delegate {
                return Err(format!("외부 브라우저 검증 도구 실행은 현재 Stage 8 검사 담당에게만 허용됩니다: {}", executable.value));
            }
            if executable.value.contains('/') {
                let path = resolve(cwd, &executable.value)?;
                if self.mode == WorkspaceMode::Maintenance || path.starts_with(self.bootstrap_root) {
                    self.check(cwd, &executable.value, false)?;
                }
            }
        } else if executable.literal && self.cargo.as_ref().is_some_and(|cargo|
            Path::new(&executable.value) == cargo && cargo.is_file())
        {
            // Cargo's registered entrypoint may resolve to rustup. Preserve the invoked
            // cargo name so classify_cargo and the existing actor/stage gate still apply.
            // This grants no read/write access to the proxy or to its parent directory.
            let path = resolve(cwd, &executable.value)?;
            if self.mode == WorkspaceMode::Maintenance || path.starts_with(self.bootstrap_root) {
                self.check(cwd, &executable.value, false)?;
            }
        // Other system executables retain their existing rules; repository executables are targets.
        } else if executable.literal
            && executable.value.contains('/')
            && !["/bin/", "/usr/bin/", "/usr/local/bin/", "/opt/homebrew/bin/"]
                .iter()
                .any(|prefix| executable.value.starts_with(prefix))
            && !(self.is_verification_delegate && canonical_installed_executable(
                Path::new(&executable.value),
                &[Path::new("/bin"), Path::new("/usr/bin"), Path::new("/usr/local/bin"), Path::new("/opt/homebrew/bin")],
            ))
        {
            self.check(cwd, &executable.value, false)?;
        }
        // These filters read stdin when no file is supplied. Their cwd is not
        // an implicit work target (unlike ls, or rg with a terminal stdin).
        let stdin_reader = reads_stdin_data_only(name, args);
        if self.mode == WorkspaceMode::WorkCycle && read && (targets > 0 || stdin_reader) {
            let workdir = resolve(&command_cwd, ".")?;
            if !workdir.starts_with(self.bootstrap_root) {
                return Err(workdir.display().to_string());
            }
        } else {
            self.check(&command_cwd, ".", self.mode == WorkspaceMode::Maintenance && read)?;
        }
        Ok(())
    }
}

/// Only explicit management-document reads can select the Bootstrap Git root.
/// The returned separator is in `words` (including git), while command operands
/// are indexed after git. No configuration injection, revisions or output files.
fn management_git_read(words: &[Word], cwd: &Path, root: &Path) -> Option<usize> {
    if !words.iter().all(|word| word.literal)
        || !matches!(words.first()?.value.as_str(), "git" | "/usr/bin/git")
    { return None; }
    let mut position = 1;
    let mut git_cwd = cwd.to_path_buf();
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
            if exact != root || !exact.is_dir() { return None; }
            git_cwd = exact;
        }
        position += 1;
    }
    if git_cwd != root { return None; }
    let command = words.get(position)?.value.as_str();
    let separator = words.iter().position(|word| word.value == "--")?;
    if separator <= position || separator + 1 == words.len() { return None; }
    let options = &words[position + 1..separator];
    let allowed = match command {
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
    (allowed && words[separator + 1..].iter().all(|word|
        super::product_effect::exact_management_document_path(&git_cwd, root, &word.value)))
        .then_some(separator)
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
fn readonly_sqlite_database(args: &[Word]) -> Option<usize> {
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
fn canonical_installed_executable(program: &Path, bins: &[&Path]) -> bool {
    let Some(name) = program.file_name() else { return false };
    program.is_absolute() && program.is_file()
        && program.canonicalize().is_ok_and(|resolved| resolved == program)
        && bins.iter().any(|bin| {
            bin.join(name).canonicalize().is_ok_and(|resolved| resolved == program)
        })
}

/// Reading exceptions must not authorize writes or execution through reader options.
/// Arbitrary interpreter bodies remain outside this parser.
fn read_only_reader(name: &str, args: &[Word]) -> bool {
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

fn verification_browser(text: &str) -> bool {
    // Match execution identities, never a directory prefix or an arbitrary local alias.
    // Canonical paths cover macOS's relocated Cryptex executable without hard-coding its target.
    [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/usr/bin/safaridriver",
        "/System/Cryptexes/App/usr/bin/safaridriver",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ].iter().any(|installed| {
        let path = Path::new(installed);
        if Path::new(text).file_name() != path.file_name() {
            return false;
        }
        Path::new(text) == path
            || !text.contains('/') && path.file_name().is_some_and(|name| name == text)
            || std::fs::canonicalize(path).is_ok_and(|resolved| resolved == Path::new(text))
    })
}

fn environment_assignment(value: &str) -> bool {
    value.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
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

fn installed_cargo_path() -> Option<PathBuf> {
    std::env::var_os("CARGO_HOME").map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cargo")))
        .filter(|path| path.is_absolute()).map(|path| path.join("bin/cargo"))
}

fn explicit_path(value: &str) -> bool {
    !value.contains("://")
        && (matches!(value, "." | "..")
            || value.contains('/')
            || Path::new(value).extension().is_some())
}

fn document(path: &Path) -> bool {
    path.extension().and_then(|extension| extension.to_str()).is_some_and(|extension| {
        matches!(extension.to_ascii_lowercase().as_str(), "md" | "txt" | "rst" | "adoc" | "pdf")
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
                                "대상을 확인할 수 없는 심볼릭 링크: {}",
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn case17_management_diff_and_json_sql_preserve_scope() {
        let temp = std::env::temp_dir().join(format!("ody-case17-scope-{}", std::process::id()));
        std::fs::create_dir_all(temp.join("project")).unwrap();
        std::fs::create_dir_all(temp.join("ody_doc")).unwrap();
        std::fs::create_dir_all(temp.join(".xavi")).unwrap();
        let root = std::fs::canonicalize(&temp).unwrap();
        let project = root.join("project");
        std::fs::write(root.join("starter.md"), "original").unwrap();
        std::fs::write(root.join("ody_doc/03_defects_and_cases.md"), "original").unwrap();
        let admitted = |command: &str, cwd: &Path, mode| {
            let input = CodexHookInput::parse(serde_json::to_vec(&json!({
                "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse",
                "tool_name":"Bash", "tool_use_id":"case17-read", "cwd":cwd,
                "tool_input":{"command":command},
            })).unwrap()).unwrap();
            pre(&input, &root, &project, mode, &[], &[], &[], false).is_none()
        };
        for command in [
            "git diff --check -- starter.md ody_doc/03_defects_and_cases.md",
            r#"git diff --check -- "starter.md""#,
            "git diff --check -- starter.md && cat starter.md",
            "git diff --no-ext-diff --no-textconv -- starter.md",
            "git status --short -- starter.md",
        ] {
            assert!(admitted(command, &root, WorkspaceMode::WorkCycle), "{command}");
            assert!(admitted(&format!("git -C .. {}", command.strip_prefix("git ").unwrap()),
                &project, WorkspaceMode::WorkCycle), "{command}");
        }
        for command in [
            "git diff --check", "git diff -- starter.md",
            r#"git diff --check -- "starter\.md""#,
            "git diff --ext-diff --check -- starter.md",
            "git diff --textconv --check -- starter.md",
            "git -c core.fsmonitor=helper diff --check -- starter.md",
            "git diff --check --output=out -- starter.md",
            "git diff --check -- starter.md systems/file.rs",
            "git diff --check -- ody_doc/../starter.md",
            "git diff --check -- starter.md > starter.md",
            "git diff --check -- starter.md && touch source.rs",
            "git diff --check -- starter.md && { touch source.rs; }",
            "sh -c 'git diff --check -- starter.md && { touch source.rs; }'",
            "git -C project -C .. diff --check -- starter.md",
        ] {
            assert!(!admitted(command, &root, WorkspaceMode::WorkCycle), "{command}");
        }
        assert!(!admitted("git -C .. diff --check -- starter.md", &project, WorkspaceMode::Maintenance));
        let sql = "sqlite3 -readonly -safe -init /dev/null -json .xavi/development_trace.sqlite3";
        for mode in [WorkspaceMode::WorkCycle, WorkspaceMode::Maintenance] {
            assert!(admitted(&format!("{sql} \"SELECT json_extract(body,'$.tool_name') FROM development_trace_entries;\""), &root, mode));
            for query in ["SELECT '$HOME'", "SELECT '${NAME}'", "SELECT '$(touch unexpected)'", "SELECT '`touch unexpected`'"] {
                assert!(!admitted(&format!("{sql} \"{query}\""), &root, mode), "{query}");
            }
            assert!(!admitted("sqlite3 -readonly .xavi/development_trace.sqlite3 'SELECT 1'", &root, mode));
            assert!(!admitted(&format!("{sql} 'SELECT 1' > .xavi/development_trace.sqlite3-wal"), &root, mode));
        }
        #[cfg(unix)] {
            std::os::unix::fs::symlink(&root, root.join("project/alias")).unwrap();
            assert!(!admitted("git -C project/alias diff --check -- starter.md", &root, WorkspaceMode::WorkCycle));
        }
        assert_eq!(std::fs::read_to_string(root.join("starter.md")).unwrap(), "original");
        std::fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn case9_installed_skills_are_readable_without_external_write_or_execution() {
        let temp = std::env::temp_dir().join(format!("ody-case9-skills-{}", std::process::id()));
        let bootstrap = temp.join("bootstrap");
        let skills = temp.join("codex/skills");
        let cache = temp.join("codex/plugins/cache");
        let system = skills.join(".system/openai-docs");
        let plugin = cache.join("curated/example/1.0/skills/example");
        std::fs::create_dir_all(bootstrap.join("project")).unwrap();
        for package in [&system, &plugin] {
            std::fs::create_dir_all(package.join("references")).unwrap();
            std::fs::write(package.join("SKILL.md"), "# Skill\n").unwrap();
            std::fs::write(package.join("references/read.md"), "reference\n").unwrap();
        }
        let bootstrap = std::fs::canonicalize(bootstrap).unwrap();
        let project = bootstrap.join("project");
        let scope = Scope { bootstrap_root: &bootstrap, project_root: &project,
            mode: WorkspaceMode::WorkCycle, evidence_files: &[], evidence_read_files: &[],
            runtime_directories: &[], is_verification_delegate: false,
            skill_roots: vec![skills.clone()], plugin_cache: Some(cache.clone()), cargo: None };
        for package in [&system, &plugin] {
            for tail in [format!("wc -c -l '{}/SKILL.md'", package.display()),
                format!("cat '{}/SKILL.md'", package.display()),
                format!("sed -n '1,20p' '{}/references/read.md'", package.display()),
                format!("rg -i needle '{}/SKILL.md'", package.display()),
                format!("ls '{}'", package.display())] {
                let command = format!("cd -- '{}' && {tail}", project.display());
                assert!(scope.shell(&command, &bootstrap).is_ok(), "{command}");
            }
            for tail in [format!("touch '{}/SKILL.md'", package.display()),
                format!("echo changed > '{}/SKILL.md'", package.display()),
                format!("cat '{}/SKILL.md' && touch '{}/SKILL.md'", package.display(), package.display()),
                format!("sed -n '1p;w {}/copy.md' '{}/SKILL.md'", package.display(), package.display()),
                format!("rg --pre helper needle '{}/SKILL.md'", package.display()),
                format!("python3 '{}/script.py'", package.display())] {
                assert!(scope.shell(&tail, &project).is_err(), "{tail}");
            }
        }
        let outside = temp.join("codex/config.toml");
        std::fs::write(&outside, "private").unwrap();
        for path in [&outside, &skills.join("loose.md"), &cache.join("curated/example/1.0/README.md")] {
            assert!(scope.shell(&format!("cat '{}'", path.display()), &project).is_err());
        }
        #[cfg(unix)] {
            std::os::unix::fs::symlink(&outside, system.join("references/outside.md")).unwrap();
            assert!(scope.shell(&format!("cat '{}/references/outside.md'", system.display()), &project).is_err());
        }
        std::fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn case9_skill_directory_reads_do_not_follow_external_resource_links() {
        let temp = std::env::temp_dir().join(format!("ody-case9-skill-links-{}", std::process::id()));
        std::fs::create_dir_all(temp.join("bootstrap/project")).unwrap();
        let temp = std::fs::canonicalize(temp).unwrap();
        let bootstrap = temp.join("bootstrap");
        let project = bootstrap.join("project");
        let skill = bootstrap.join(".agents/skills/example");
        std::fs::create_dir_all(&skill).unwrap();
        std::fs::write(skill.join("SKILL.md"), "# Skill\n").unwrap();
        let outside = temp.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("config.dat"), "scope-probe-marker\n").unwrap();
        #[cfg(unix)] std::os::unix::fs::symlink(&outside, skill.join("references")).unwrap();
        let admitted = |tail: &str, mode| {
            let input = CodexHookInput::parse(serde_json::to_vec(&json!({
                "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse",
                "tool_name":"Bash", "tool_use_id":"case9-links", "cwd":project,
                "tool_input":{"command":tail},
            })).unwrap()).unwrap();
            pre(&input, &bootstrap, &project, mode, &[], &[], &[], false).is_none()
        };
        for reader in ["rg -i marker", "rg --no-follow marker", "ls -R"] {
            assert!(admitted(&format!("{reader} '{}'", skill.display()), WorkspaceMode::WorkCycle));
        }
        for reader in ["rg -eL", "rg --regexp --follow", "grep -eR", "grep -e --dereference-recursive"] {
            assert!(admitted(&format!("{reader} '{}'", skill.display()), WorkspaceMode::WorkCycle));
        }
        for flags in ["rg --follow", "rg -iL", "grep -R", "grep -RS", "grep --dereference-recursive"] {
            let command = format!("{flags} marker '{}'", skill.display());
            assert!(!admitted(&command, WorkspaceMode::WorkCycle), "{command}");
            assert!(admitted(&command, WorkspaceMode::Maintenance), "maintenance: {command}");
            assert!(admitted(&format!("{flags} marker ."), WorkspaceMode::WorkCycle));
        }
        for flags in ["ls -RL", "ls -AL", "ls --dereference -R"] {
            assert!(!admitted(&format!("{flags} '{}'", skill.display()), WorkspaceMode::WorkCycle));
            assert!(admitted(&format!("{flags} '{}'", skill.display()), WorkspaceMode::Maintenance));
            assert!(admitted(&format!("{flags} ."), WorkspaceMode::WorkCycle));
        }
        #[cfg(unix)] {
            assert!(!admitted(&format!("cat '{}/references/config.dat'", skill.display()), WorkspaceMode::WorkCycle));
            let linked = bootstrap.join(".agents/skills/linked");
            let package = temp.join("registered-package");
            std::fs::create_dir_all(&package).unwrap();
            std::fs::write(package.join("SKILL.md"), "# Linked skill\n").unwrap();
            std::fs::write(package.join("reference.dat"), "reference\n").unwrap();
            std::os::unix::fs::symlink(&package, &linked).unwrap();
            assert!(admitted(&format!("cat '{}/reference.dat'", linked.display()), WorkspaceMode::WorkCycle));
        }
        std::fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn case10_cargo_proxy_is_an_execution_tool_not_an_external_work_file() {
        let temp = std::env::temp_dir().join(format!("ody-case10-cargo-{}", std::process::id()));
        std::fs::create_dir_all(temp.join("bootstrap/project")).unwrap();
        std::fs::create_dir_all(temp.join("cargo/bin")).unwrap();
        let temp = std::fs::canonicalize(temp).unwrap();
        let bootstrap = temp.join("bootstrap");
        let project = bootstrap.join("project");
        let cargo = temp.join("cargo/bin/cargo");
        let rustup = temp.join("cargo/bin/rustup");
        std::fs::write(&rustup, "fixture; never executed").unwrap();
        #[cfg(unix)] std::os::unix::fs::symlink(&rustup, &cargo).unwrap();
        #[cfg(not(unix))] std::fs::copy(&rustup, &cargo).unwrap();
        let mut scope = Scope { bootstrap_root: &bootstrap, project_root: &project,
            mode: WorkspaceMode::WorkCycle, evidence_files: &[], evidence_read_files: &[],
            runtime_directories: &[], is_verification_delegate: false,
            skill_roots: vec![], plugin_cache: None, cargo: Some(cargo.clone()) };
        use ody_application::services::control_boundary_service::ProductEffect;
        for (subcommand, effect) in [("test --locked --lib", ProductEffect::Verification),
            ("build --release", ProductEffect::BuildOrRun), ("fmt --check", ProductEffect::Verification)] {
            let command = format!("'{}' {subcommand}", cargo.display());
            assert!(scope.shell(&command, &project).is_ok());
            let input = CodexHookInput::parse(serde_json::to_vec(&json!({
                "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse",
                "tool_name":"Bash", "tool_use_id":"case10", "cwd":project,
                "tool_input":{"command":command},
            })).unwrap()).unwrap();
            assert!(matches!(super::super::product_effect::classify(&input, &bootstrap, &project),
                super::super::product_effect::ProductEffectObservation::Known(effects)
                    if effects.len() == 1 && effects.contains(&effect)));
        }
        for command in [format!("'{}' run stable cargo test", rustup.display()),
            format!("cat '{}'", cargo.display()), format!("touch '{}'", cargo.display()),
            format!("'{}' test --manifest-path ../Cargo.toml", cargo.display()),
            format!("'{}' test > ../result.txt", cargo.display()),
            format!("'{}' test && touch ../source.rs", cargo.display())] {
            assert!(scope.shell(&command, &project).is_err(), "{command}");
        }
        assert!(scope.shell(&format!("'{}' test", cargo.display()), &bootstrap).is_err());
        scope.mode = WorkspaceMode::Maintenance;
        assert!(scope.shell(&format!("'{}' test", cargo.display()), &project).is_err());
        assert!(scope.shell(&format!("'{}' test", cargo.display()), &bootstrap).is_ok());
        std::fs::remove_dir_all(temp).unwrap();
    }

    #[test]
    fn case4_history_is_readable_without_granting_old_or_undeclared_writes() {
        let root = std::env::temp_dir().join(format!("ody-case4-scope-{}", std::process::id()));
        std::fs::create_dir_all(root.join("project")).unwrap();
        std::fs::create_dir_all(root.join("ody_doc")).unwrap();
        let root = std::fs::canonicalize(root).unwrap();
        let project = root.join("project");
        let current = vec![".xavi/validation/cycle/stage8-attempt15/execution/result.json".to_owned()];
        let history = vec![".xavi/validation/cycle/stage8-attempt14/execution/summary.json".to_owned(),
            ".xavi/validation/cycle/stage8-attempt14/execution/build.txt".to_owned(),
            ".xavi/validation/cycle/stage8-attempt14/execution/unwritten.json".to_owned()];
        for path in &history[..2] {
            std::fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
            std::fs::write(root.join(path), "retained result").unwrap();
        }
        let invoke = |command: String, readable: &[String], delegate| {
            let input = CodexHookInput::parse(serde_json::to_vec(&json!({
                "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse",
                "tool_name":"Bash", "tool_use_id":"case4", "cwd":root,
                "tool_input":{"command":command},
            })).unwrap()).unwrap();
            pre(&input, &root, &project, WorkspaceMode::WorkCycle, &current, readable, &[], delegate)
        };
        let command = |tail: &str| format!("cd -- '{}' && {tail}", project.display());
        for delegate in [false, true] {
            for path in &history {
                let read = command(&format!("cat '{}' | python3 -c 'import sys; print(sys.stdin.read())'", root.join(path).display()));
                assert!(invoke(read.clone(), &history, delegate).is_none(), "{read}");
                assert!(invoke(read, &[], delegate).is_some(), "extension must not bypass evidence authority");
            }
            for path in [&history[0], &history[2]] {
                assert!(invoke(command(&format!("echo new > '{}'", root.join(path).display())), &history, delegate).is_some());
            }
            assert_eq!(invoke(command(&format!("echo new > '{}'", root.join(&current[0]).display())), &history, delegate).is_none(), delegate);
            for path in [".xavi/validation/other/stage8-attempt14/execution/summary.json",
                ".xavi/validation/cycle/stage8-attempt14/execution/undeclared.txt",
                ".xavi/validation/cycle/stage8-attempt14/execution/../execution/summary.json"] {
                assert!(invoke(command(&format!("cat '{}'", root.join(path).display())), &history, delegate).is_some());
            }
        }
        #[cfg(unix)] {
            let alias = root.join(".xavi/validation/cycle/stage8-attempt14/execution/link.json");
            std::os::unix::fs::symlink(root.join(&history[0]), &alias).unwrap();
            let mut with_alias = history.clone();
            with_alias.push(alias.strip_prefix(&root).unwrap().to_str().unwrap().to_owned());
            assert!(invoke(command(&format!("cat '{}'", alias.display())), &with_alias, true).is_some());
        }
        assert!(invoke("git status --short -- ody_doc/03_defects_and_cases.md".to_owned(), &[], false).is_none());
        for denied in ["git status --short", "git status --short -- systems/file.rs",
            "git status --short -- ody_doc/03_defects_and_cases.md > starter.md",
            "git -c core.fsmonitor=helper status --short -- ody_doc/03_defects_and_cases.md",
            "git status --short -- ody_doc/../starter.md"] {
            assert!(invoke(denied.to_owned(), &[], false).is_some(), "{denied}");
        }
        let denied = invoke("cat ody_doc/03_defects_and_cases.md | python3 -c 'import sys; print(sys.stdin.read())'".to_owned(), &[], false).unwrap();
        let CodexHookResponse::DenyPreTool { reason } = denied.control_response() else { panic!("expected denial") };
        assert!(reason.contains("거부된 명령: python3") && reason.contains("적용 작업 디렉터리:"));
        assert!(invoke(command(&format!("cat '{}/ody_doc/03_defects_and_cases.md' | python3 -c 'import sys; print(sys.stdin.read())'", root.display())), &[], false).is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn case15_missing_declared_evidence_is_readable_without_opening_undeclared_paths() {
        let temp = std::env::temp_dir().join(format!("ody-case15-missing-read-{}", std::process::id()));
        std::fs::create_dir_all(temp.join("project")).unwrap();
        let root = std::fs::canonicalize(&temp).unwrap();
        let project = root.join("project");
        let files = vec![".xavi/validation/cycle/stage8-attempt13/preparation.json".to_owned()];
        let scope = Scope { bootstrap_root: &root, project_root: &project,
            mode: WorkspaceMode::WorkCycle, evidence_files: &[], evidence_read_files: &files,
            runtime_directories: &[], is_verification_delegate: false,
            skill_roots: vec![], plugin_cache: None, cargo: None };
        let target = root.join(&files[0]);
        for create_parent in [false, true] {
            if create_parent { std::fs::create_dir_all(target.parent().unwrap()).unwrap(); }
            for path in [target.display().to_string(), format!("../{}", files[0])] {
                for reader in ["ls -l", "stat", "wc -c", "cat"] {
                    let command = format!("{reader} '{path}'");
                    assert!(scope.shell(&command, &project).is_ok(), "{command}");
                }
                assert!(scope.shell(&format!("echo changed > '{path}'"), &project).is_err());
            }
        }
        assert!(!target.exists());
        assert!(scope.shell(&format!("ls -l '{}'", target.parent().unwrap().display()), &project).is_err());
        for path in [files[0].replace("attempt13", "attempt14"), files[0].replace("preparation", "other")] {
            assert!(scope.shell(&format!("cat '../{path}'"), &project).is_err());
        }
        std::fs::create_dir(&target).unwrap();
        assert!(scope.shell(&format!("ls -l '{}'", target.display()), &project).is_err());
        std::fs::remove_dir(&target).unwrap();
        #[cfg(unix)] {
            std::os::unix::fs::symlink(root.join("missing-outside-file"), &target).unwrap();
            assert!(scope.shell(&format!("cat '{}'", target.display()), &project).is_err());
            std::fs::remove_file(&target).unwrap();
            let parent = target.parent().unwrap();
            std::fs::remove_dir(parent).unwrap();
            std::os::unix::fs::symlink(root.join("missing-outside-directory"), parent).unwrap();
            assert!(scope.shell(&format!("cat '{}'", target.display()), &project).is_err());
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn case3_installed_browsers_preserve_verification_and_file_boundaries() {
        let root = std::env::temp_dir().join(format!("ody-case3-scope-{}", std::process::id()));
        std::fs::create_dir_all(root.join("project")).unwrap();
        std::fs::create_dir_all(root.join("systems")).unwrap();
        let root = std::fs::canonicalize(root).unwrap();
        let project = root.join("project");
        let runtime = vec![
            ".xavi/validation/cycle/stage8-attempt8/tmp".to_owned(),
            ".xavi/validation/cycle/stage8-attempt8/runtime".to_owned(),
        ];
        let invoke = |command: String, current_delegate, mode| {
            let event = CodexHookInput::parse(serde_json::to_vec(&json!({
                "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse",
                "tool_name":"Bash", "tool_use_id":"browser", "cwd":root,
                "tool_input":{"command":command},
            })).unwrap()).unwrap();
            pre(&event, &root, &project, mode, &[], &[], &runtime, current_delegate)
        };
        let project_command = |command: &str| format!("cd -- '{}' && {command}", project.display());
        let chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
        let safari = "/System/Cryptexes/App/usr/bin/safaridriver";
        let tmp = root.join(&runtime[0]);
        let output = root.join(&runtime[1]);
        // The observed host supplied only command and BootstrapRoot cwd, including cd itself.
        for command in [
            format!("TMPDIR='{}' '{chrome}' --headless=new --remote-debugging-port=9223 --user-data-dir='{}/chrome-profile' --no-first-run --no-default-browser-check about:blank > '{}/chrome.log' 2>&1", tmp.display(), output.display(), output.display()),
            format!("TMPDIR='{}' {safari} --port 4445 > '{}/safaridriver.log' 2>&1", tmp.display(), output.display()),
        ] {
            assert!(invoke(project_command(&command), true, WorkspaceMode::WorkCycle).is_none(), "{command}");
            assert!(invoke(project_command(&command), false, WorkspaceMode::WorkCycle).is_some());
        }
        let mut browsers = vec![chrome.to_owned(), safari.to_owned(), "/usr/bin/safaridriver".to_owned(),
            "safaridriver".to_owned(), "Google Chrome".to_owned(),
            "/usr/bin/google-chrome".to_owned(), "/usr/bin/google-chrome-stable".to_owned(),
            "/usr/bin/chromium".to_owned(), "/usr/bin/chromium-browser".to_owned(),
            "google-chrome".to_owned(), "chromium".to_owned()];
        if let Ok(path) = std::fs::canonicalize(safari) {
            browsers.push(path.to_string_lossy().into_owned());
        }
        for browser in browsers {
            let command = project_command(&format!("env command '{browser}' --version"));
            assert!(invoke(command.clone(), true, WorkspaceMode::WorkCycle).is_none(), "{command}");
            assert!(invoke(command.clone(), false, WorkspaceMode::WorkCycle).is_some(), "{command}");
            assert!(invoke(command, true, WorkspaceMode::Maintenance).is_some());
        }
        for command in [
            format!("cat '{chrome}'"),
            format!("chmod +x '{chrome}'"),
            format!("cp README.md '{chrome}'"),
            format!("'{chrome}' --user-data-dir=/outside/profile"),
            format!("'{chrome}' /outside/page.html"),
            format!("'{chrome}' > /outside/browser.log"),
            format!("'{chrome}' < /outside/input"),
            format!("'{chrome}' > '{}/.xavi/validation/cycle/stage8-attempt9/runtime/log'", root.display()),
            "chromium --user-data-dir=/outside/profile".to_owned(),
            "cat /usr/bin/chromium".to_owned(),
            "cp README.md /usr/bin/chromium".to_owned(),
            "/Applications/Other.app/Contents/MacOS/Other --version".to_owned(),
            "/System/other-tool --version".to_owned(),
            "../systems/tool --version".to_owned(),
        ] {
            assert!(invoke(project_command(&command), true, WorkspaceMode::WorkCycle).is_some(), "{command}");
        }
        assert!(invoke(format!("'{chrome}' --version"), true, WorkspaceMode::WorkCycle).is_some(), "an external tool does not authorize BootstrapRoot cwd");
        assert!(invoke(format!("'{chrome}' --version"), false, WorkspaceMode::Maintenance).is_none());
        #[cfg(unix)] {
            std::os::unix::fs::symlink(chrome, project.join("browser-alias")).unwrap();
            assert!(invoke(project_command("./browser-alias --version"), true, WorkspaceMode::WorkCycle).is_some());
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn case15_runtime_and_json_arguments_use_the_current_verification_scope() {
        let root = std::env::temp_dir().join(format!("ody-case15-scope-{}", std::process::id()));
        std::fs::create_dir_all(root.join("project")).unwrap();
        let root = std::fs::canonicalize(root).unwrap();
        let project = root.join("project");
        let runtime = vec![".xavi/validation/cycle/stage8-attempt8/tmp".to_owned(),
            ".xavi/validation/cycle/stage8-attempt8/runtime".to_owned()];
        let declared = vec![".xavi/validation/cycle/stage8-attempt8/execution/results.json".to_owned()];
        let invoke = |command: String, may_create| {
            let event = CodexHookInput::parse(serde_json::to_vec(&json!({
                "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse",
                "tool_name":"Bash", "tool_use_id":"runtime", "cwd":root,
                "tool_input":{"command":format!("cd -- '{}' && {command}", project.display())},
            })).unwrap()).unwrap();
            pre(&event, &root, &project, WorkspaceMode::WorkCycle, &declared, &[], &runtime, may_create)
        };
        let tmp = root.join(&runtime[0]);
        let command = format!("mkdir -p '{}' && TMPDIR='{}' cargo test > '{}'", tmp.display(), tmp.display(), root.join(&declared[0]).display());
        assert!(invoke(command.clone(), true).is_none());
        assert!(invoke(command, false).is_some());
        let data = json!({"render/save": "x".repeat(2000), "path":"/unrelated/data/inside/json"}).to_string();
        assert!(invoke(format!("python3 -c 'import json,sys;json.loads(sys.argv[1])' '{data}'"), false).is_none());
        assert!(invoke(format!("python3 -c 'pass' --output '{data}'"), true).is_some());
        assert!(invoke(format!("python3 -c 'pass' > '{data}'"), true).is_some());
        let record = format!("python3 -c 'import pathlib,sys;pathlib.Path(sys.argv[1]).open(\"x\").write(sys.argv[2])' '{}' '{data}'", root.join(&declared[0]).display());
        assert!(invoke(record.clone(), true).is_none());
        assert!(invoke(record.clone(), false).is_some());
        for path in [".xavi/validation/cycle/stage8-attempt9/tmp", ".xavi/validation/cycle/stage8-attempt8/execution", "systems"] {
            assert!(invoke(format!("TMPDIR='{}' cargo test", root.join(path).display()), true).is_some());
        }
        std::fs::create_dir_all(root.join(&declared[0]).parent().unwrap()).unwrap();
        std::fs::write(root.join(&declared[0]), "retained").unwrap();
        assert!(invoke(record, true).is_some(), "existing evidence is not a new output argument");
        let file = root.join(&declared[0]);
        for may_create in [false, true] {
            assert!(invoke(format!("cat '{}' | python3 -c 'import sys; print(len(sys.stdin.buffer.read()))'", file.display()), may_create).is_none());
            assert!(invoke(format!("wc -c '{}' && shasum -a 256 '{}'", file.display(), file.display()), may_create).is_none());
            assert!(invoke(format!("python3 -c 'import pathlib,sys; print(pathlib.Path(sys.argv[1]).read_bytes())' '{}'", file.display()), may_create).is_some());
            assert!(invoke(format!("cat '{}' | python3 -c 'import sys; print(sys.stdin.read())' > '{}'", file.display(), file.display()), may_create).is_some());
            assert!(invoke("cat ../systems/unlisted.json | python3 -c 'import sys; print(sys.stdin.read())'".to_owned(), may_create).is_some());
        }
        #[cfg(unix)] {
            std::os::unix::fs::symlink(&project, &tmp).unwrap();
            assert!(invoke(format!("TMPDIR='{}' cargo test", tmp.display()), true).is_some());
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn case8_python_bytecode_option_preserves_data_and_path_boundaries() {
        let root = std::env::temp_dir().join(format!("ody-case8-scope-{}", std::process::id()));
        std::fs::create_dir_all(root.join("project")).unwrap();
        let root = std::fs::canonicalize(root).unwrap();
        let project = root.join("project");
        let invoke = |mode, cwd: &Path, command: String| {
            let event = CodexHookInput::parse(serde_json::to_vec(&json!({
                "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse",
                "tool_name":"Bash", "tool_use_id":"case8", "cwd":cwd,
                "tool_input":{"command":command},
            })).unwrap()).unwrap();
            pre(&event, &root, &project, mode, &[], &[], &[], false)
        };
        let replacements = json!({"ody_doc/03_defects_and_cases.md": ["x".repeat(2000), "new / text"]});
        let data = replacements.to_string();
        for (mode, cwd, forbidden) in [
            (WorkspaceMode::Maintenance, root.as_path(), "project/result.json"),
            (WorkspaceMode::WorkCycle, project.as_path(), "../systems/result.json"),
        ] {
            for payload in [&data, &json!([replacements]).to_string()] {
                for prefix in ["python3 -c", "python3 -B -c", "python -B -c", "env command python3 -B -c"] {
                    assert!(invoke(mode, cwd, format!(
                        "{prefix} 'import json,sys;json.loads(sys.argv[1])' '{payload}'",
                    )).is_none(), "JSON data rejected: {mode:?}, {prefix}");
                }
            }
            for arguments in [
                format!("'{forbidden}' '{data}'"),
                format!("--output '{forbidden}' '{data}'"),
                format!("--output '{data}'"),
                format!("--output='{data}'"),
                format!("'{data}' > '{forbidden}'"),
                format!("> '{data}'"),
                format!("'{data}' && touch '{forbidden}'"),
            ] {
                assert!(invoke(mode, cwd, format!("python3 -B -c 'pass' {arguments}")).is_some(),
                    "explicit path or write escaped scope: {mode:?}");
            }
            for prefix in ["python3 -B -m helper", "python3 -B helper.py", "python3 -B --"] {
                assert!(invoke(mode, cwd, format!("{prefix} -c 'pass' '{data}'")).is_some(),
                    "script argument misidentified as an inline option: {prefix}");
            }
        }
        assert!(invoke(WorkspaceMode::Maintenance, &project,
            format!("python3 -B -c 'pass' '{data}'")).is_some());
        assert!(invoke(WorkspaceMode::Maintenance, &root,
            "python3 -B project/tool.py".to_owned()).is_some());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn declared_evidence_parent_creation_preserves_scope() {
        let root = std::env::temp_dir().join(format!(
            "ody-evidence-parents-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(root.join("project")).unwrap();
        let root = std::fs::canonicalize(root).unwrap();
        let project = root.join("project");
        let declared = vec![
            ".xavi/validation/cycle/stage8-attempt8/raw/check.stdout.txt".to_owned(),
            ".xavi/validation/cycle/stage8-attempt8/checks/check.json".to_owned(),
        ];
        let raw = root.join(".xavi/validation/cycle/stage8-attempt8/raw");
        let checks = root.join(".xavi/validation/cycle/stage8-attempt8/checks");
        let command = format!("cd '{}' && mkdir -p '{}' '{}' && cargo test > '{}'",
            project.display(), raw.display(), checks.display(), root.join(&declared[0]).display());
        let invoke = |command: &str, may_create| {
            let event = CodexHookInput::parse(serde_json::to_vec(&json!({
                "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse",
                "tool_name":"Bash", "tool_use_id":"parents", "cwd":root,
                "tool_input":{"command":command},
            })).unwrap()).unwrap();
            pre(&event, &root, &project, WorkspaceMode::WorkCycle, &declared, &[], &[], may_create)
        };
        assert!(invoke(&command, true).is_none(), "declared stdout parents must be preparable");
        assert!(invoke(&command, false).is_some(), "read authority cannot create parents");
        std::fs::create_dir_all(&raw).unwrap();
        assert!(invoke(&command, true).is_none(), "mkdir -p may reuse an existing directory");
        for target in [
            root.join(".xavi/validation/cycle/stage8-attempt9/raw"),
            root.join(".xavi/validation/cycle/stage8-attempt8/undeclared"),
            root.join("systems"), root.join(".xavi"), root.join(&declared[0]),
        ] {
            assert!(invoke(&format!("cd '{}' && mkdir -p '{}'", project.display(), target.display()), true).is_some());
        }
        assert!(invoke(&format!("cd '{}' && mkdir -m 777 '{}'", project.display(), checks.display()), true).is_some());
        std::fs::write(root.join(&declared[0]), b"existing evidence").unwrap();
        assert!(invoke(&command, true).is_some(), "parent preparation cannot overwrite evidence");
        #[cfg(unix)] {
            std::os::unix::fs::symlink(&project, &checks).unwrap();
            assert!(invoke(&format!("cd '{}' && mkdir -p '{}'", project.display(), checks.display()), true).is_some());
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn case17_stdin_filters_do_not_hide_file_operands_or_file_lists() {
        let temp = std::env::temp_dir().join(format!("ody-case17-stdin-{}", std::process::id()));
        std::fs::create_dir_all(temp.join("project")).unwrap();
        let root = std::fs::canonicalize(&temp).unwrap();
        let project = root.join("project");
        std::fs::write(root.join("123"), "private file").unwrap();
        std::fs::write(root.join("-private"), "private file").unwrap();
        let mut mismatches = Vec::new();
        for (command, allowed) in [
            ("cat", true), ("cat -- -", true), ("head -n 3", true),
            ("tail -n 3", true), ("wc -lc", true), ("nl -ba", true),
            ("shasum -a 256", true), ("shasum --algorithm=256", true),
            ("cat 123", false), ("wc -- -private", false),
            ("head -n 3 123", false), ("tail -n 3 123", false),
            ("nl 123", false), ("shasum -a 256 123", false),
            ("shasum -c", false), ("shasum --check", false),
            ("wc --files0-from=-", false),
        ] {
            let event = CodexHookInput::parse(serde_json::to_vec(&json!({
                "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse",
                "tool_name":"Bash", "tool_use_id":"stdin", "cwd":root,
                "tool_input":{"command":command},
            })).unwrap()).unwrap();
            let admitted = pre(&event, &root, &project, WorkspaceMode::WorkCycle,
                &[], &[], &[], false).is_none();
            if admitted != allowed { mismatches.push((command, allowed, admitted)); }
        }
        std::fs::remove_dir_all(temp).unwrap();
        assert!(mismatches.is_empty(), "(command, expected, actual): {mismatches:?}");
    }

    #[test]
    fn modes_check_targets_documents_commands_and_resolved_aliases() {
        let root = std::env::temp_dir().join(format!(
            "ody-scope-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(root.join("project")).unwrap();
        std::fs::create_dir_all(root.join("systems")).unwrap();
        let root = std::fs::canonicalize(root).unwrap();
        let project = root.join("project");
        let external = root.parent().unwrap().join("ody-external/session.jsonl");
        let invoke = |mode, tool, input, cwd: &Path| {
            let event = CodexHookInput::parse(
                serde_json::to_vec(&json!({
                    "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse",
                    "tool_name":tool, "tool_use_id":"scope", "tool_input":input, "cwd":cwd,
                }))
                .unwrap(),
            )
            .unwrap();
            pre(&event, &root, &project, mode, &[], &[], &[], false).map(|response| {
                let encoded: serde_json::Value =
                    serde_json::from_slice(&response.encode(&event).unwrap()).unwrap();
                assert_eq!(encoded["hookSpecificOutput"]["permissionDecision"], "deny");
                assert!(encoded["systemMessage"].as_str().unwrap().contains(mode.name()));
                encoded
            })
        };
        let patch = |path: &str| json!({"patch":format!("*** Begin Patch\n*** Update File: {path}\n@@\n-a\n+b\n*** End Patch")});
        for (mode, path, allowed) in [
            (WorkspaceMode::Maintenance, "systems/new.rs", true),
            (WorkspaceMode::Maintenance, "project/new.rs", false),
            (WorkspaceMode::Maintenance, "project-extra/new.rs", true),
            (WorkspaceMode::WorkCycle, "project/new.rs", true),
            (WorkspaceMode::WorkCycle, "project-extra/new.rs", false),
            (WorkspaceMode::WorkCycle, "starter.md", false),
            (WorkspaceMode::WorkCycle, "project/../systems/new.rs", false),
        ] {
            assert_eq!(
                invoke(mode, "apply_patch", patch(path), &root).is_none(),
                allowed,
                "{mode:?}: {path}"
            );
        }
        let mut mismatches = Vec::new();
        for (mode, cwd, command, allowed) in [
            (
                WorkspaceMode::WorkCycle,
                &root,
                "wc -lc starter.md 'JOB_CYCLE_FLOW.md'",
                true,
            ),
            (WorkspaceMode::WorkCycle, &root, "cat ody_doc/sub_agent/test/starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "sed -n '1,20p' starter.md | wc -lc", true),
            (WorkspaceMode::WorkCycle, &root, "cat starter.md | head -n 3 | wc -c", true),
            (WorkspaceMode::WorkCycle, &root, "wc -lc -", true),
            (WorkspaceMode::WorkCycle, &root, "sed -n '1,20p' systems/new.rs | wc -lc", false),
            (WorkspaceMode::WorkCycle, &root, "cat starter.md | wc -lc > copy.md", false),
            (WorkspaceMode::WorkCycle, &root, "cat starter.md | wc -lc && touch copy.md", false),
            (WorkspaceMode::WorkCycle, &root, "ls", false),
            (WorkspaceMode::WorkCycle, &root, "rg needle", false),
            (WorkspaceMode::WorkCycle, &root, "rg -n -o 'attempt/8' starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "rg -C 3 'attempt/8' starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "rg --context=3 -o 'attempt/8' starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "rg -n --max-columns 400 --max-columns-preview -e '^##' starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "rg --max-columns=400 -e '^##' starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "rg -M 400 '^##' starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "rg -M400 -e '^##' starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "rg --max-columns 400 -e '^##' systems/new.rs", false),
            (WorkspaceMode::WorkCycle, &root, "rg --max-columns=400 -e '^##' starter.md > copy.md", false),
            (WorkspaceMode::WorkCycle, &root, "rg -e '^##' -- --max-columns 400 starter.md", false),
            (WorkspaceMode::WorkCycle, &root, "grep -C 3 -o 'attempt/8' starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "rg -n -o 'attempt/8' systems/new.rs", false),
            (WorkspaceMode::WorkCycle, &root, "rg -C 3 needle systems/new.rs", false),
            (WorkspaceMode::WorkCycle, &root, "rg -o -e needle starter.md > copy.md", false),
            (WorkspaceMode::WorkCycle, &project, "tool -o ../copy.md", false),
            (WorkspaceMode::WorkCycle, &root, "shasum -a 256 .xavi/codex-hooks/delegated-inputs/prompt.txt", true),
            (WorkspaceMode::WorkCycle, &root, "shasum --algorithm 256 starter.md", true),
            (WorkspaceMode::WorkCycle, &project, "shasum -a 256 ../starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "shasum -a 256 systems/new.rs", false),
            (WorkspaceMode::WorkCycle, &root, "shasum -a 256 starter.md > copy.md", false),
            (WorkspaceMode::WorkCycle, &root, "shasum -a 256 starter.md && touch copy.md", false),
            (WorkspaceMode::WorkCycle, &root, "shasum -a 256 /outside/readme.md", false),
            (WorkspaceMode::Maintenance, &root, "shasum -a 256 project/README.md", true),
            (WorkspaceMode::WorkCycle, &root, "sed -n '1,20p' systems/new.rs", false),
            (WorkspaceMode::WorkCycle, &root, "cat starter.md > copy.md", false),
            (WorkspaceMode::WorkCycle, &root, "rg --files project > -g ignored", false),
            (WorkspaceMode::WorkCycle, &root, "rg --files project > project/-g", true),
            (WorkspaceMode::WorkCycle, &project, "rg ../systems -e needle local.rs", false),
            (WorkspaceMode::WorkCycle, &project, "rg -e needle -- --max-count ../systems/new.rs", false),
            (WorkspaceMode::WorkCycle, &root, "rg -- -e starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "rg -e needle -- -m starter.md", false),
            (WorkspaceMode::WorkCycle, &root, "rg -e --regexp --max-count 4 starter.md", true),
            (WorkspaceMode::Maintenance, &root, "rg project -e needle systems/new.rs", true),
            (WorkspaceMode::WorkCycle, &root, "env cat < starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "command cat < starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "env command cat < starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "env cat < systems/new.rs", false),
            (WorkspaceMode::Maintenance, &root, "env cat < project/README.md", true),
            (WorkspaceMode::WorkCycle, &root, "rg -n -m 4 '2026-10-08.*attempt|attempt9|attempt8' ody_doc/03_defects_and_cases.md", true),
            (WorkspaceMode::WorkCycle, &root, "rg --max-count 4 'attempt/8' starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "rg --max-count=4 'attempt/8' starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "rg -m4 'attempt/8' starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "rg -m 4 -e 'attempt/8' -e 'attempt/9' starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "rg --regexp 'attempt/8' --regexp='attempt/9' starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "rg -e'attempt/8' starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "rg -m 4 -e attempt systems/new.rs", false),
            (WorkspaceMode::WorkCycle, &root, "rg --max-count=4 attempt systems/new.rs", false),
            (WorkspaceMode::WorkCycle, &root, "rg -m 4 --files systems", false),
            (WorkspaceMode::WorkCycle, &root, "rg -m 4 -e attempt starter.md > copy.md", false),
            (WorkspaceMode::WorkCycle, &root, "rg -m 4 -e attempt starter.md > -m", false),
            (WorkspaceMode::Maintenance, &root, "rg -m 4 -e attempt project/README.md", true),
            (WorkspaceMode::WorkCycle, &project, "cargo test", true),
            (
                WorkspaceMode::WorkCycle,
                &root,
                "cargo test --manifest-path project/Cargo.toml",
                false,
            ),
            (WorkspaceMode::WorkCycle, &project, "cargo test --manifest-path ../Cargo.toml", false),
            (WorkspaceMode::WorkCycle, &project, "echo result >../result.txt", false),
            (WorkspaceMode::WorkCycle, &project, "printf text > ../starter.md", false),
            (WorkspaceMode::WorkCycle, &project, "tee ../starter.md", false),
            (WorkspaceMode::WorkCycle, &project, "rm ../starter.md", false),
            (WorkspaceMode::WorkCycle, &project, "mv ../starter.md ./starter.md", false),
            (WorkspaceMode::WorkCycle, &project, "cat ../starter.md && touch ../starter.md", false),
            (WorkspaceMode::Maintenance, &root, "printf text > starter.md", true),
            (WorkspaceMode::WorkCycle, &project, "echo '/outside/is/text'", true),
            (WorkspaceMode::WorkCycle, &project, "$READER ../systems/new.rs", false),
            (WorkspaceMode::WorkCycle, &project, "python3 -c 'print(1)'", true),
            (WorkspaceMode::Maintenance, &root, "python3 -c 'pass' '<a id=\"case16\"></a>'", true),
            (WorkspaceMode::WorkCycle, &project, "python3 -c 'pass' '<a id=\"case16\"></a>'", true),
            (WorkspaceMode::WorkCycle, &project, "python3 -c 'pass' '>' '2>' '\\<literal'", true),
            (WorkspaceMode::Maintenance, &root, "echo '>' project/new.txt", true),
            (WorkspaceMode::Maintenance, &root, "echo ok>project/new.txt", false),
            (WorkspaceMode::Maintenance, &root, "echo ok 2>>'project/new.txt'", false),
            (WorkspaceMode::WorkCycle, &project, "echo ok>../new.txt", false),
            (WorkspaceMode::WorkCycle, &project, "echo ok &>../new.txt", false),
            (WorkspaceMode::WorkCycle, &project, "echo ok > 'local.txt' 2>&1", true),
            (WorkspaceMode::WorkCycle, &project, "cat <'../starter.md'", true),
            (WorkspaceMode::WorkCycle, &project, "rg -m > ../new.txt", false),
            (WorkspaceMode::WorkCycle, &root, "cd project > outside.txt", false),
            (WorkspaceMode::WorkCycle, &project, "sh -c 'echo ok' >../new.txt", false),
            (WorkspaceMode::WorkCycle, &project, "python3 -c 'pass' --output ../systems/new.rs", false),
            (WorkspaceMode::WorkCycle, &project, "python3 -c 'pass' '../systems/odd<name>.rs'", false),
            (WorkspaceMode::WorkCycle, &root, "python3 -c 'print(1)'", false),
            (WorkspaceMode::WorkCycle, &root, "cd project && cargo test", true),
            (WorkspaceMode::WorkCycle, &root, "cd -- project && cargo test", true),
            (WorkspaceMode::WorkCycle, &root, "git -C project status --short --branch", true),
            (WorkspaceMode::WorkCycle, &root, "git -Cproject status", true),
            (WorkspaceMode::WorkCycle, &root, "git --no-pager -C project -C '' status", true),
            (WorkspaceMode::WorkCycle, &root, "git -C '' -C project status", true),
            (WorkspaceMode::WorkCycle, &root, "git -C \"\" -C project status", true),
            (WorkspaceMode::WorkCycle, &root, "git -C project -C '' config --file ../systems/settings key value", false),
            (WorkspaceMode::WorkCycle, &root, "git -C project -C . diff -- ./new.rs", true),
            (WorkspaceMode::WorkCycle, &root, "git --git-dir .git -C project status", true),
            (WorkspaceMode::WorkCycle, &root, "git -C project --work-tree=.. status", false),
            (WorkspaceMode::WorkCycle, &root, "git -C project --git-dir=../.git status", false),
            (WorkspaceMode::WorkCycle, &root, "git -C project diff -- ../systems/new.rs", false),
            (WorkspaceMode::WorkCycle, &root, "git -C project -C .. status", false),
            (WorkspaceMode::WorkCycle, &root, "git -C project status > project/status.txt", true),
            (WorkspaceMode::WorkCycle, &root, "git -C project status > status.txt", false),
            (WorkspaceMode::WorkCycle, &root, "git -C project status > -m project/file", false),
            (WorkspaceMode::WorkCycle, &root, "git -C project status > --output=project", false),
            (WorkspaceMode::WorkCycle, &root, "git -C project status > project/-m", true),
            (WorkspaceMode::WorkCycle, &project, "git status > -m file", true),
            (WorkspaceMode::WorkCycle, &root, "git -C project status < input.txt", false),
            (WorkspaceMode::WorkCycle, &root, "git -C project status < project/input.txt", true),
            (WorkspaceMode::WorkCycle, &root, "git -C project config < \"$INPUT\" --file ./settings key value", true),
            (WorkspaceMode::WorkCycle, &root, "git -C project status && touch copy.md", false),
            (WorkspaceMode::WorkCycle, &root, "git -C project status && git status", false),
            (WorkspaceMode::WorkCycle, &root, "git show -C project", false),
            (WorkspaceMode::WorkCycle, &root, "git -c -C project status", false),
            (WorkspaceMode::Maintenance, &root, "git -C project status", false),
            (WorkspaceMode::Maintenance, &root, "git -C '' -C project status", false),
            (WorkspaceMode::Maintenance, &root, "git status > --output=project", true),
            (WorkspaceMode::Maintenance, &root, "git -C systems status", true),
            (WorkspaceMode::Maintenance, &project, "git -C .. status", false),
            (WorkspaceMode::Maintenance, &root, "cd -P project && cargo test", false),
            (WorkspaceMode::Maintenance, &root, "rg --files project", true),
            (WorkspaceMode::Maintenance, &root, "cat project/README.md", true),
            (WorkspaceMode::Maintenance, &project, "cat ../starter.md", true),
            (WorkspaceMode::Maintenance, &root, "sed -n '29,51p' project/odysse_ai/README.md", true),
            (WorkspaceMode::Maintenance, &root, "sed -n -e '1,20p' project/README.md", true),
            (WorkspaceMode::Maintenance, &project, "sed -n '1,20p' README.md", true),
            (WorkspaceMode::Maintenance, &root, "cd -- project && sed -n '1,20p' README.md", true),
            (WorkspaceMode::Maintenance, &root, "sh -c 'cd project && cat README.md'", true),
            (WorkspaceMode::Maintenance, &root, "wc -lc project/main.rs", true),
            (WorkspaceMode::Maintenance, &root, "stat -f %z project/main.rs", true),
            (WorkspaceMode::Maintenance, &root, "head -n 20 project/main.rs", true),
            (WorkspaceMode::Maintenance, &root, "rg -i -e needle project/main.rs", true),
            (WorkspaceMode::Maintenance, &root, "grep -i needle project/main.rs", true),
            (WorkspaceMode::Maintenance, &project, "ls", true),
            (WorkspaceMode::Maintenance, &project, "rg --files", true),
            (WorkspaceMode::Maintenance, &project, "cat main.rs > /dev/null", true),
            (WorkspaceMode::Maintenance, &root, "sed -i '' 's/a/b/' project/main.rs", false),
            (WorkspaceMode::Maintenance, &root, "sed -n '1p;w project/copy.rs' project/main.rs", false),
            (WorkspaceMode::Maintenance, &root, "sed -n -e '1p' -e 'w project/copy.rs' project/main.rs", false),
            (WorkspaceMode::Maintenance, &root, "sed -f project/script.sed project/main.rs", false),
            (WorkspaceMode::Maintenance, &root, "sed 'e project/tool.sh' project/main.rs", false),
            (WorkspaceMode::Maintenance, &root, "rg --pre project/tool.sh -e needle project/main.rs", false),
            (WorkspaceMode::Maintenance, &root, "rg --pre=project/tool.sh -e needle project/main.rs", false),
            (WorkspaceMode::Maintenance, &root, "rg --hostname-bin project/tool.sh needle project/main.rs", false),
            (WorkspaceMode::Maintenance, &root, "cat project/main.rs > project/copy.rs", false),
            (WorkspaceMode::Maintenance, &root, "cat project/main.rs && touch project/copy.rs", false),
            (WorkspaceMode::Maintenance, &root, "cd project > project/output.txt", false),
            (WorkspaceMode::Maintenance, &root, "cd project && rm README.md", false),
            (WorkspaceMode::Maintenance, &root, "cd project && python3 -m http.server 4173", false),
            (WorkspaceMode::Maintenance, &project, "ls > listing.txt", false),
            (WorkspaceMode::Maintenance, &root, "project/tool.sh", false),
            (WorkspaceMode::Maintenance, &project, "cargo test", false),
            (WorkspaceMode::Maintenance, &root, "cargo test -p ody-bootstrap", true),
            (WorkspaceMode::Maintenance, &root, "python3 project/tool.py", false),
            (WorkspaceMode::Maintenance, &root, "cp starter.md project", false),
            (WorkspaceMode::WorkCycle, &project, "cp README.md ..", false),
        ] {
            let actual = invoke(mode, "Bash", json!({"command":command}), cwd).is_none();
            if actual != allowed {
                mismatches.push(format!("{mode:?}: {command} (allowed: {actual}, expected: {allowed})"));
            }
        }
        let markup = format!("<a id=\"case16\"></a>\n{}\n[상위 문서](../../starter.md)",
            "문서 내용과 [근거](ody_doc/03_defects_and_cases.md)\n".repeat(200));
        for (mode, cwd) in [(WorkspaceMode::Maintenance, &root), (WorkspaceMode::WorkCycle, &project)] {
            if invoke(mode, "Bash",
                json!({"command":format!("python3 -c 'pass' '{markup}'")}), cwd).is_some() {
                mismatches.push(format!("{mode:?}: quoted document containing a parent link was denied"));
            }
            assert!(invoke(mode, "Bash",
                json!({"command":format!("python3 -c 'pass' > '{markup}'")}), cwd).is_some());
        }
        assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
        assert!(
            invoke(WorkspaceMode::WorkCycle, "Read", json!({"file_path":"starter.md"}), &root)
                .is_none()
        );
        assert!(invoke(
            WorkspaceMode::WorkCycle, "Bash",
            json!({"command":format!("git -C '{}' status --short --branch", project.display())}),
            &root,
        ).is_none(), "the actual host command-only input must honor Git -C");
        assert!(
            invoke(WorkspaceMode::WorkCycle, "Write", json!({"file_path":"starter.md"}), &root)
                .is_some()
        );
        assert!(
            invoke(WorkspaceMode::Maintenance, "Read", json!({"file_path":"project/a.md"}), &root)
                .is_none()
        );
        for tool in ["Read", "read_file", "Grep", "Glob", "view_image"] {
            assert!(invoke(WorkspaceMode::Maintenance, tool,
                json!({"file_path":"project/a.rs"}), &root).is_none(), "{tool}");
        }
        assert!(invoke(WorkspaceMode::Maintenance, "Write",
            json!({"file_path":"project/a.rs"}), &root).is_some());
        assert!(invoke(WorkspaceMode::Maintenance, "Bash",
            json!({"command":"cat README.md", "workdir":project}), &root).is_none());
        for (mode, allowed) in [
            (WorkspaceMode::Maintenance, true),
            (WorkspaceMode::WorkCycle, false),
        ] {
            for (tool, input, cwd) in [
                ("Read", json!({"file_path":external}), root.as_path()),
                ("Bash", json!({"command":format!("cat '{}'", external.display())}), &root),
                ("Bash", json!({"command":"ls"}), external.parent().unwrap()),
                // Passing the mode boundary does not bypass the host's write permissions.
                ("apply_patch", patch(external.to_str().unwrap()), &root),
            ] {
                assert_eq!(invoke(mode, tool, input, cwd).is_none(), allowed, "{mode:?}: {tool}");
            }
        }
        assert!(
            invoke(
                WorkspaceMode::WorkCycle,
                "Bash",
                json!({
                    "command":format!("cat '{}'", root.join("starter.md").display()),
                }),
                root.parent().unwrap()
            )
            .is_some()
        );
        assert!(invoke(WorkspaceMode::WorkCycle, "apply_patch", json!({"patch":
            "*** Begin Patch\n*** Update File: project/a.rs\n*** Move to: systems/a.rs\n@@\n-a\n+b\n*** End Patch"
        }), &root).is_some());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&project, root.join("alias")).unwrap();
            std::os::unix::fs::symlink(&project, root.join("<alias>")).unwrap();
            std::os::unix::fs::symlink(root.join("systems"), project.join("outside")).unwrap();
            std::os::unix::fs::symlink(root.join("systems"), project.join("<outside>")).unwrap();
            assert!(invoke(WorkspaceMode::Maintenance, "Bash",
                json!({"command":"python3 -c 'pass' '<alias>/new.rs'"}), &root).is_some());
            assert!(invoke(WorkspaceMode::WorkCycle, "Bash",
                json!({"command":"python3 -c 'pass' '<outside>/new.rs'"}), &project).is_some());
            assert!(invoke(WorkspaceMode::WorkCycle, "Bash",
                json!({"command":"python3 -c 'pass' '<text>/../../systems/new.rs'"}), &project).is_some());
            assert!(invoke(
                WorkspaceMode::WorkCycle, "Bash",
                json!({"command":"git -C project -C outside status"}), &root,
            ).is_some());
            std::os::unix::fs::symlink(root.join("new-ody.rs"), project.join("dangling.rs"))
                .unwrap();
            assert!(
                invoke(WorkspaceMode::Maintenance, "apply_patch", patch("alias/new.rs"), &root)
                    .is_some()
            );
            assert!(
                invoke(
                    WorkspaceMode::Maintenance,
                    "Read",
                    json!({"file_path":root.join("alias/new.rs")}),
                    external.parent().unwrap(),
                )
                .is_none()
            );
            assert!(
                invoke(
                    WorkspaceMode::WorkCycle,
                    "apply_patch",
                    patch("project/outside/new.rs"),
                    &root
                )
                .is_some()
            );
            assert!(
                invoke(
                    WorkspaceMode::WorkCycle,
                    "apply_patch",
                    patch("project/dangling.rs"),
                    &root
                )
                .is_some()
            );
            assert!(invoke(
                WorkspaceMode::Maintenance, "Bash",
                json!({"command":"shasum -a 256 alias/README.md"}), &root,
            ).is_none());
            assert!(invoke(WorkspaceMode::Maintenance, "Bash",
                json!({"command":"cat alias/main.rs > alias/copy.rs"}), &root).is_some());
            assert!(invoke(WorkspaceMode::Maintenance, "Bash",
                json!({"command":"cd alias && cargo test"}), &root).is_some());
            assert!(invoke(
                WorkspaceMode::WorkCycle, "Bash",
                json!({"command":"shasum -a 256 project/outside/new.rs"}), &root,
            ).is_some());
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
