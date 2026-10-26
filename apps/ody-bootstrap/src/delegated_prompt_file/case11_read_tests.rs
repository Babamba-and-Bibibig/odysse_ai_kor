use super::*;
use ody_project_system::codex_hook::{CodexHookInput, workspace_scope};

struct PromptDirectory(PathBuf);
impl PromptDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ody-case11-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(path.join("project")).unwrap();
        Self(path.canonicalize().unwrap())
    }
    fn input(&self, command: String) -> CodexHookInput {
        CodexHookInput::parse(
            &serde_json::to_vec(&serde_json::json!({
                "hook_event_name":"PreToolUse", "session_id":"read-child", "turn_id":"read-turn",
                "tool_name":"Bash", "tool_use_id":"read-call", "cwd":self.0,
                "tool_input":{"command":command},
            }))
            .unwrap(),
        )
        .unwrap()
    }
}
impl Drop for PromptDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn case11_generated_prompt_readers_pass_managed_and_path_gates_and_verify_real_bytes() {
    let directory = PromptDirectory::new();
    let bytes = "첫 부분\nsecond section\n마지막 줄\n".as_bytes();
    let hash = Sha256Digest::of_payload(bytes);
    materialize(&directory.0, bytes, hash).unwrap();
    let reference = reference(&directory.0, hash, bytes.len());
    let path = reference["path"].as_str().unwrap();
    let readers = [
        ("wc", vec!["-c", path]),
        ("shasum", vec!["-a", "256", path]),
        ("sed", vec!["-n", "2,3p", path]),
    ];
    for (program, args) in readers {
        let command = std::iter::once(program)
            .chain(args.iter().copied())
            .map(|value| format!("'{}'", value.replace('\'', "'\\''")))
            .collect::<Vec<_>>()
            .join(" ");
        let input = directory.input(command);
        assert!(workspace_scope::managed_read_only(&input, &directory.0));
        assert!(
            workspace_scope::pre(
                &input,
                &directory.0,
                &directory.0.join("project"),
                workspace_scope::WorkspaceMode::WorkCycle,
                &[],
                &[],
                &[],
                true
            )
            .is_none()
        );
        let output = std::process::Command::new(program).args(args).output().unwrap();
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        match program {
            "wc" => assert_eq!(
                text.split_whitespace().next().unwrap().parse::<usize>().unwrap(),
                bytes.len()
            ),
            "shasum" => assert_eq!(
                text.split_whitespace().next().unwrap(),
                reference["sha256"].as_str().unwrap()
            ),
            _ => assert_eq!(text, "second section\n마지막 줄\n"),
        }
    }
}

#[test]
fn case11_prompt_read_permission_does_not_authorize_interpreters_writes_or_other_files() {
    let directory = PromptDirectory::new();
    let hash = Sha256Digest::of_payload(b"instruction");
    materialize(&directory.0, b"instruction", hash).unwrap();
    let prompt = path(&directory.0, hash);
    for command in [
        format!("cat '{}' | python3 -c 'import sys; print(sys.stdin.read())'", prompt.display()),
        format!("sed -n '1p' '{}' > '{}/new.txt'", prompt.display(), directory.0.display()),
    ] {
        assert!(!workspace_scope::managed_read_only(&directory.input(command), &directory.0));
    }
    let source = directory.0.join("systems/private.rs");
    fs::create_dir_all(source.parent().unwrap()).unwrap();
    fs::write(&source, "implementation").unwrap();
    let input = directory.input(format!("cat '{}'", source.display()));
    assert!(
        workspace_scope::pre(
            &input,
            &directory.0,
            &directory.0.join("project"),
            workspace_scope::WorkspaceMode::WorkCycle,
            &[],
            &[],
            &[],
            true
        )
        .is_some()
    );
}
