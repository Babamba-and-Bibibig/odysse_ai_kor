//! Fresh incident-based checks: no historical test fixtures or helpers are reused.
use ody_application::services::selective_verification::managed;
use ody_project_system::{
    codex_hook::{
        CodexHookInput,
        workspace_scope::{self, WorkspaceMode},
    },
    verification_inputs,
};
use serde_json::json;
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Workspace(PathBuf);
impl Workspace {
    fn create() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ody-case2-field-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        let path = path.canonicalize().unwrap();
        fs::create_dir(path.join("project")).unwrap();
        fs::create_dir(path.join("ody_doc")).unwrap();
        fs::write(path.join("ody_doc/03_defects_and_cases.md"), "preserved case\n").unwrap();
        Self(path)
    }
    fn hook(&self, command: &str) -> CodexHookInput {
        CodexHookInput::parse(serde_json::to_vec(&json!({
            "hook_event_name":"PreToolUse", "session_id":"case2-new-reader", "turn_id":"case2-turn",
            "cwd":self.0, "tool_name":"Bash", "tool_use_id":"case2-read-call",
            "tool_input":{"command":command,"workdir":self.0}
        })).unwrap()).unwrap()
    }
    fn scope_allows(&self, command: &str) -> bool {
        let hook = self.hook(command);
        workspace_scope::managed_read_only(&hook, &self.0)
            && workspace_scope::pre(
                &hook,
                &self.0,
                &self.0.join("project"),
                WorkspaceMode::WorkCycle,
                &[],
                &[],
                &[],
                false,
            )
            .is_none()
    }
}
impl Drop for Workspace {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn case2_field_managed_reads_keep_existing_exact_purpose_and_path_policy() {
    let workspace = Workspace::create();
    let root = workspace.0.display();
    for command in [
        format!("git -C '{root}' diff --check -- ody_doc/03_defects_and_cases.md"),
        format!(
            "git -C '{root}' diff --no-ext-diff --no-textconv -- ody_doc/03_defects_and_cases.md"
        ),
        format!(
            "cd -- '{root}/project' && git -C '{root}' diff --check -- ody_doc/03_defects_and_cases.md"
        ),
        format!("cat '{root}/ody_doc/03_defects_and_cases.md'"),
    ] {
        assert!(workspace.scope_allows(&command), "{command}");
    }
    for command in [
        format!("cd -- '{root}' && git diff --check -- ody_doc/03_defects_and_cases.md"),
        format!("git -C '{root}' add -- ody_doc/03_defects_and_cases.md"),
        format!("git -C '{root}' diff --check -- apps/ody-bootstrap/src/main.rs"),
        format!("git -C '{root}' diff -- ody_doc/03_defects_and_cases.md"),
        format!(
            "git -C '{root}' diff --check -- ody_doc/03_defects_and_cases.md > '{root}/result'"
        ),
        format!(
            "git -C '{root}' diff --check -- ody_doc/03_defects_and_cases.md && mkdir '{root}/project/tmp'"
        ),
        "python3 -c 'print(1)'".into(),
        "cargo test".into(),
        "sed -n '1p;1w result' input".into(),
    ] {
        assert!(!workspace.scope_allows(&command), "{command}");
    }
}

#[test]
fn case2_field_sqlite_guards_allow_diagnostics_without_writes() {
    let workspace = Workspace::create();
    fs::create_dir_all(workspace.0.join(".xavi/cycles/closed-case2")).unwrap();
    let db = workspace.0.join(".xavi/cycles/closed-case2/canonical.sqlite3");
    let connection = rusqlite::Connection::open(&db).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE evidence(value TEXT); INSERT INTO evidence VALUES ('original FAIL');",
        )
        .unwrap();
    drop(connection);
    let before = fs::read(&db).unwrap();
    let command = format!(
        "/usr/bin/sqlite3 -readonly -safe -init /dev/null '{}' 'SELECT value FROM evidence'",
        db.display()
    );
    assert!(workspace.scope_allows(&command));
    let read = Command::new("/usr/bin/sqlite3")
        .args(["-readonly", "-safe", "-init", "/dev/null"])
        .arg(&db)
        .arg("SELECT value FROM evidence")
        .output()
        .unwrap();
    assert!(read.status.success());
    assert_eq!(read.stdout, b"original FAIL\n");
    let write = Command::new("/usr/bin/sqlite3")
        .args(["-readonly", "-safe", "-init", "/dev/null"])
        .arg(&db)
        .arg("DELETE FROM evidence")
        .output()
        .unwrap();
    assert!(!write.status.success());
    assert_eq!(fs::read(&db).unwrap(), before);
    for command in [
        format!("sqlite3 -readonly '{}' 'SELECT value FROM evidence'", db.display()),
        format!("sqlite3 -readonly -safe -init /tmp/unsafe '{}' 'SELECT 1'", db.display()),
        format!(
            "sqlite3 -readonly -safe -init /dev/null -cmd '.shell touch x' '{}' 'SELECT 1'",
            db.display()
        ),
        format!(
            "sqlite3 -readonly -safe -init /dev/null '{}' 'SELECT 1' && touch '{}-wal'",
            db.display(),
            db.display()
        ),
    ] {
        assert!(!workspace.scope_allows(&command), "{command}");
    }
}

fn new_definition() -> managed::Definition {
    serde_json::from_value(json!({
        "version":2,
        "frozen":{
            "source":[{"id":"all-source","source":{"kind":"tree","path":".","exclude":[]}}],
            "envelope":[{"id":"adapter","source":{"kind":"file","path":"check.sh","allow_missing":false}}],
            "binary":[{"id":"subject","source":{"kind":"file","path":"subject.txt","allow_missing":false}}]
        },
        "checks":[{"id":"PREPARED-CHECK","acceptance":"The prepared subject retains its required content",
            "dependencies":[{"id":"subject","source":{"kind":"file","path":"subject.txt","allow_missing":false}}],
            "command":{"program":"/bin/sh","args":["check.sh","",""],"cwd":".","environment":{},
                "argument_bindings":{"1":{"kind":"attempt-id"},"2":{"kind":"runtime-directory","path":"adapter"}}},
            "environment_sensitive":false}]
    })).unwrap()
}

#[test]
fn case2_field_new_attempt_changes_only_typed_argv_and_preserves_original_failure() {
    let workspace = Workspace::create();
    let project = workspace.0.join("project");
    fs::write(project.join("subject.txt"), "required\n").unwrap();
    // This independently written adapter refuses any existing result. Preparation is separate.
    fs::write(project.join("check.sh"), "set -eu\n[ -f \"$2/ready\" ] || exit 2\n(set -C; printf '%s\\n' \"$1\" > \"$2/result\")\n[ \"$(cat subject.txt)\" = required ]\n").unwrap();
    let definition = new_definition();
    let before = verification_inputs::capture(&project, &definition).unwrap();
    let root = workspace.0.to_str().unwrap();
    let old =
        managed::resolve_command(&definition.checks[0].command, "case2-incident", 8, root).unwrap();
    let new = managed::resolve_command(&definition.checks[0].command, "case2-incident", 11, root)
        .unwrap();
    assert_ne!(old.args[1..], new.args[1..]);
    assert_eq!(old.args[0], new.args[0]);
    fs::create_dir_all(&old.args[2]).unwrap();
    fs::write(PathBuf::from(&old.args[2]).join("result"), "original FAIL\n").unwrap();
    let fresh = PathBuf::from(&new.args[2]);
    fs::create_dir_all(&fresh).unwrap();
    let runtime = managed::bound_runtime_directories(&definition, "case2-incident", 11);
    workspace_scope::verification_command(&workspace.0, &project, &new, &[], &runtime).unwrap();
    let launch = || {
        Command::new(&new.program)
            .args(&new.args)
            .current_dir(&project)
            .env_clear()
            .output()
            .unwrap()
    };
    let missing = launch();
    assert_eq!(missing.status.code(), Some(2));
    assert!(!fresh.join("result").exists());
    // The adapter is being tested directly; an Ody reservation is never restarted here.
    fs::write(fresh.join("ready"), "prepared by authorized role\n").unwrap();
    let prepared = launch();
    assert!(prepared.status.success(), "{:?}", prepared.stderr);
    assert_eq!(fs::read(fresh.join("result")).unwrap(), format!("{}\n", new.args[1]).as_bytes());
    assert_eq!(fs::read(PathBuf::from(&old.args[2]).join("result")).unwrap(), b"original FAIL\n");
    assert_eq!(verification_inputs::capture(&project, &definition).unwrap(), before);
    fs::write(project.join("subject.txt"), "changed requirement input\n").unwrap();
    assert_ne!(verification_inputs::capture(&project, &definition).unwrap(), before);
}

#[test]
fn case2_field_binding_cannot_hide_semantic_edits_or_escape_attempt() {
    let original = new_definition();
    managed::validate_definition(&original).unwrap();
    let mut old_version = original.clone();
    old_version.version = 1;
    assert!(managed::validate_definition(&old_version).is_err());
    for path in ["../previous", "/tmp/elsewhere", "a/../../execution", "a\\b", "a//b"] {
        let mut changed = original.clone();
        changed.checks[0]
            .command
            .argument_bindings
            .insert(2, managed::AttemptArgument::RuntimeDirectory { path: path.into() });
        assert!(managed::validate_definition(&changed).is_err(), "{path}");
    }
    let mut overwritten_literal = original.clone();
    overwritten_literal.checks[0].command.args[1] = "--ignore-failures".into();
    assert!(managed::validate_definition(&overwritten_literal).is_err());
    let mut invalid_slot = original.clone();
    invalid_slot.checks[0].command.argument_bindings.insert(9, managed::AttemptArgument::AttemptId);
    assert!(managed::validate_definition(&invalid_slot).is_err());
    assert!(
        managed::resolve_command(&original.checks[0].command, "../../old", 11, "/root").is_err()
    );
    let mut legacy = original;
    legacy.version = 1;
    legacy.checks[0].command.argument_bindings.clear();
    managed::validate_definition(&legacy).unwrap();
    assert!(!serde_json::to_string(&legacy).unwrap().contains("argument_bindings"));
}
