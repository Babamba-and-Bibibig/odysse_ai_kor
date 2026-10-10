//! Checks declared local tool paths. This is not a sandbox for executed program internals.

use std::path::{Component, Path, PathBuf};

use super::product_effect::{Token, Word, patch_targets, tokenize};
use super::{CodexHookInput, CodexHookResponse};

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
    /// Ody maintenance, excluding the complete project subtree. Host permissions still apply.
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
    let scope = Scope { bootstrap_root, project_root, mode, evidence_files, evidence_read_files, runtime_directories, is_verification_delegate };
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
                "project/를 제외한 Ody 유지보수 영역(외부 조사 포함, 쓰기는 기존 실행 권한 적용)"
            }
            WorkspaceMode::WorkCycle => "project/ 이하의 프로젝트 작업, 공통 문서·정식 검사 근거 읽기, 현재 루트의 공식 문서 패치",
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
}

impl Scope<'_> {
    fn check(&self, cwd: &Path, text: &str, read: bool) -> Result<PathBuf, String> {
        if self.mode == WorkspaceMode::WorkCycle && (read || self.is_verification_delegate)
            && super::product_effect::is_declared_runtime_path(
                cwd, self.bootstrap_root, self.runtime_directories, text,
            )?
        {
            return resolve(cwd, text);
        }
        let path = resolve(cwd, text)?;
        let allowed = match self.mode {
            WorkspaceMode::Maintenance => !path.starts_with(self.project_root),
            WorkspaceMode::WorkCycle => {
                path.starts_with(self.project_root)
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

    fn shell(&self, command: &str, cwd: &Path) -> Result<(), String> {
        let mut cwd = cwd.to_path_buf();
        let mut words = Vec::new();
        for token in tokenize(command) {
            match token {
                Token::Word(word) => words.push(word),
                Token::Separator => {
                    self.command(&words, &mut cwd).map_err(|reason| format!(
                        "{reason}; 거부된 명령: {}; 적용 작업 디렉터리: {}",
                        words.first().map_or("", |word| word.value.as_str()), cwd.display(),
                    ))?;
                    words.clear();
                }
                // Heredoc/program bodies are not interpreted as filesystem declarations.
                Token::Unknown => break,
            }
        }
        self.command(&words, &mut cwd).map_err(|reason| format!(
            "{reason}; 거부된 명령: {}; 적용 작업 디렉터리: {}",
            words.first().map_or("", |word| word.value.as_str()), cwd.display(),
        ))
    }

    fn command(&self, words: &[Word], cwd: &mut PathBuf) -> Result<(), String> {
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
        let management_status = words.first().is_some_and(|word| word.literal
            && matches!(word.value.as_str(), "git" | "/usr/bin/git"))
            && words.get(1).is_some_and(|word| word.value == "status")
            && words.iter().all(|word| word.literal)
            && words.iter().position(|word| word.value == "--").is_some_and(|separator| {
                separator >= 2 && separator + 1 < words.len()
                    && words[2..separator].iter().all(|word| matches!(word.value.as_str(),
                        "-s" | "--short" | "-b" | "--branch" | "--porcelain" | "--porcelain=v1" | "--porcelain=v2"))
                    && words[separator + 1..].iter().all(|word|
                        super::product_effect::exact_management_document_path(cwd, self.bootstrap_root, &word.value))
            });
        let read = management_status || words.iter().position(|word| !environment_assignment(&word.value)
            && !matches!(word.value.as_str(), "env" | "command")).is_some_and(|position| {
                let name = Path::new(&words[position].value).file_name().and_then(|name| name.to_str()).unwrap_or("");
                matches!(name, "cat" | "head" | "tail" | "wc" | "nl" | "rg" | "grep" | "sed" | "ls" | "stat" | "shasum")
                    && !words[position + 1..].iter().any(|word| word.value == "-i"
                        || word.value.starts_with("--in-place") || name == "sed" && word.value.starts_with("-i"))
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
        let inline_interpreter = matches!(name, "python" | "python3" | "node" | "perl" | "ruby")
            && args.first().is_some_and(|word| word.literal && matches!(word.value.as_str(), "-c" | "-e"));
        if name == "cd" {
            if let Some(target) = args
                .iter()
                .find(|word| !matches!(word.value.as_str(), "-L" | "-P" | "--"))
                .filter(|word| word.literal)
            {
                *cwd = self.check(cwd, &target.value, false)?;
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
                    command_cwd = self.check(&command_cwd, target, false)?;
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
            if management_status && position == 0 { continue; }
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
            if options && !require_path && name == "rg" {
                if value == "--" {
                    options = false;
                    continue;
                }
                if matches!(value, "-m" | "--max-count") {
                    skip_value = true;
                    continue;
                }
                if value.starts_with("--max-count=") {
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
                        self.check(target_cwd, value, read)?;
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
        // Other system executables retain their existing rules; repository executables are targets.
        } else if executable.literal
            && executable.value.contains('/')
            && !["/bin/", "/usr/bin/", "/usr/local/bin/", "/opt/homebrew/bin/"]
                .iter()
                .any(|prefix| executable.value.starts_with(prefix))
        {
            self.check(cwd, &executable.value, false)?;
        }
        if self.mode == WorkspaceMode::WorkCycle && read && targets > 0 {
            let workdir = resolve(&command_cwd, ".")?;
            if !workdir.starts_with(self.bootstrap_root) {
                return Err(workdir.display().to_string());
            }
        } else {
            self.check(&command_cwd, ".", false)?;
        }
        Ok(())
    }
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

fn resolve(cwd: &Path, text: &str) -> Result<PathBuf, String> {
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
            for path in &history[..2] {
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
        assert!(reason.contains("거부된 명령: python3") && reason.contains("적용 cwd:"));
        assert!(invoke(command(&format!("cat '{}/ody_doc/03_defects_and_cases.md' | python3 -c 'import sys; print(sys.stdin.read())'", root.display())), &[], false).is_none());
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
                "wc -lc starter.md 'WORKFLOW.md'",
                true,
            ),
            (WorkspaceMode::WorkCycle, &root, "cat ody_doc/sub_agent/test/starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "shasum -a 256 .xavi/codex-hooks/delegated-inputs/prompt.txt", true),
            (WorkspaceMode::WorkCycle, &root, "shasum --algorithm 256 starter.md", true),
            (WorkspaceMode::WorkCycle, &project, "shasum -a 256 ../starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "shasum -a 256 systems/new.rs", false),
            (WorkspaceMode::WorkCycle, &root, "shasum -a 256 starter.md > copy.md", false),
            (WorkspaceMode::WorkCycle, &root, "shasum -a 256 starter.md && touch copy.md", false),
            (WorkspaceMode::WorkCycle, &root, "shasum -a 256 /outside/readme.md", false),
            (WorkspaceMode::Maintenance, &root, "shasum -a 256 project/README.md", false),
            (WorkspaceMode::WorkCycle, &root, "sed -n '1,20p' systems/new.rs", false),
            (WorkspaceMode::WorkCycle, &root, "cat starter.md > copy.md", false),
            (WorkspaceMode::WorkCycle, &root, "rg --files project > -g ignored", false),
            (WorkspaceMode::WorkCycle, &root, "rg --files project > project/-g", true),
            (WorkspaceMode::WorkCycle, &project, "rg ../systems -e needle local.rs", false),
            (WorkspaceMode::WorkCycle, &project, "rg -e needle -- --max-count ../systems/new.rs", false),
            (WorkspaceMode::WorkCycle, &root, "rg -- -e starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "rg -e needle -- -m starter.md", false),
            (WorkspaceMode::WorkCycle, &root, "rg -e --regexp --max-count 4 starter.md", true),
            (WorkspaceMode::Maintenance, &root, "rg project -e needle systems/new.rs", false),
            (WorkspaceMode::WorkCycle, &root, "env cat < starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "command cat < starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "env command cat < starter.md", true),
            (WorkspaceMode::WorkCycle, &root, "env cat < systems/new.rs", false),
            (WorkspaceMode::Maintenance, &root, "env cat < project/README.md", false),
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
            (WorkspaceMode::Maintenance, &root, "rg -m 4 -e attempt project/README.md", false),
            (WorkspaceMode::WorkCycle, &project, "cargo test", true),
            (
                WorkspaceMode::WorkCycle,
                &root,
                "cargo test --manifest-path project/Cargo.toml",
                false,
            ),
            (WorkspaceMode::WorkCycle, &project, "cargo test --manifest-path ../Cargo.toml", false),
            (WorkspaceMode::WorkCycle, &project, "echo result >../result.txt", false),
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
            (WorkspaceMode::Maintenance, &root, "rg --files project", false),
            (WorkspaceMode::Maintenance, &root, "cat project/README.md", false),
            (WorkspaceMode::Maintenance, &project, "cat ../starter.md", false),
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
                .is_some()
        );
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
                .is_some()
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
            ).is_some());
            assert!(invoke(
                WorkspaceMode::WorkCycle, "Bash",
                json!({"command":"shasum -a 256 project/outside/new.rs"}), &root,
            ).is_some());
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
