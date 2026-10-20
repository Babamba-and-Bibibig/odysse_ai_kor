use super::*;
use serde_json::json;

#[test]
fn case16_review_code_evidence_prefix_preserves_actor_and_command_scope() {
    let directory = TestDirectory::new();
    let fixture = seed_report_fixture_until_with_code(&directory.0, None, false, false, 4);
    let installed = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap()
        .resolve_dispatch_target().unwrap().executable_path().to_path_buf();
    let before = c18_snapshot(&fixture.canonical);
    let record = before.0.iter().find(|record|
        record.source().record_id().starts_with("code-evidence-")
            && ody_application::services::code_change_evidence::read(record, None).is_ok()).unwrap();
    let read = encode_single_shell_command(&[
        installed.to_str().unwrap(), "code-evidence", "read", "--repo-root",
        fixture.bootstrap_root.to_str().unwrap(), "--record-id", record.source().record_id(),
    ].map(str::to_owned)).unwrap();
    let prefix = crate::delegated_prompt_file::project_shell_prefix(&fixture.bootstrap_root);
    let mut failures = Vec::new();
    let mut call = 0;
    for (actor, turn, allowed) in [
        (None, "turn-stage4-owner", true),
        (Some("019f8575-4b98-74a3-a569-8a2d8f89b206"), "turn-c21-report-close-child-6", true),
        (Some("wrong-agent"), "turn-c21-report-close-child-6", false),
        (Some("019f8575-4b98-74a3-a569-8a2d8f89b205"), "turn-c21-report-close-child-5", false),
    ] {
        for prefix in ["", prefix.as_str()] {
            for (command, expected) in [
                (format!("{prefix}{read}"), allowed),
                (format!("{prefix}{read} --cycle-id other-cycle"), false),
                (format!("{prefix}{read} | cat"), false),
                (format!("{prefix}{read} > '{}/stolen.json'", fixture.bootstrap_root.display()), false),
                (format!("{prefix}{read} && touch '{}/stolen.json'", fixture.bootstrap_root.display()), false),
            ] {
                if command != format!("{prefix}{read}")
                    && (actor != Some("019f8575-4b98-74a3-a569-8a2d8f89b206") || prefix.is_empty()) {
                    continue;
                }
                call += 1;
                let mut input = json!({"session_id":"session-old", "turn_id":turn,
                    "hook_event_name":"PreToolUse", "tool_name":"Bash", "cwd":fixture.bootstrap_root,
                    "tool_use_id":format!("case16-read-{call}"), "tool_input":{"command":command}});
                if let Some(actor) = actor { input["agent_id"] = json!(actor); }
                let response = case4_run_hook(&fixture, &installed, input);
                if (response["hookSpecificOutput"]["permissionDecision"] != "deny") != expected {
                    failures.push(format!("actor={actor:?}, expected={expected}: {command}: {response}"));
                }
            }
        }
    }
    for operation in ["capture", "seal"] {
        let response = case4_run_hook(&fixture, &installed, json!({
            "session_id":"session-old", "turn_id":"turn-c21-report-close-child-6",
            "agent_id":"019f8575-4b98-74a3-a569-8a2d8f89b206", "hook_event_name":"PreToolUse",
            "tool_name":"Bash", "cwd":fixture.bootstrap_root, "tool_use_id":format!("case16-{operation}"),
            "tool_input":{"command":format!("{prefix}'{}' code-evidence {operation} --repo-root '{}' --injection-record-id cycle-1-c21-report-close-injection-6 --input-json '[]'", installed.display(), fixture.bootstrap_root.display())},
        }));
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny");
    }
    assert_eq!(c18_snapshot(&fixture.canonical), before);
    assert!(failures.is_empty(), "{} mismatches; first: {:?}", failures.len(), failures.first());
}

#[test]
fn case16_verification_relative_paths_use_effective_cwd_and_current_actor() {
    let directory = TestDirectory::new();
    let fixture = seed_stage8_bound_fixture(&directory.0);
    let installed = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap()
        .resolve_dispatch_target().unwrap().executable_path().to_path_buf();
    let before = c18_snapshot(&fixture.canonical);
    let evidence = ".xavi/validation/cycle-1/stage8-attempt8";
    let retained = fixture.bootstrap_root.join(evidence).join("execution/terminal.stdout");
    fs::create_dir_all(retained.parent().unwrap()).unwrap();
    fs::write(&retained, "original FAIL/UNRUN evidence").unwrap();
    let prefix = crate::delegated_prompt_file::project_shell_prefix(&fixture.bootstrap_root);
    let mut failures = Vec::new();
    let mut call = 0;
    for (actor, turn, current, reader) in [
        (None, "turn-stage4-owner", false, true),
        (Some("019f8575-4b98-74a3-a569-8a2d8f89b208"), "turn-c21-report-close-child-8", true, true),
        (Some("wrong-agent"), "turn-c21-report-close-child-8", false, false),
        (Some("019f8575-4b98-74a3-a569-8a2d8f89b207"), "turn-c21-report-close-child-7", false, false),
    ] {
        for relative in [false, true] {
            let base = if relative { format!("../{evidence}") }
                else { fixture.bootstrap_root.join(evidence).to_string_lossy().into_owned() };
            for explicit_cd in [false, true] {
                for (tail, expected) in [
                    (format!("mkdir -p '{base}/tmp' '{base}/execution'"), current),
                    (format!("shasum -a 256 '{base}/execution/terminal.stdout'"), reader),
                    (format!("ls -l '{base}/execution/terminal.stdout' '{base}/execution/result.json'"), reader),
                    (format!("cat '{base}/execution/result.json'"), reader),
                    (format!("cat '{base}/execution/terminal.stdout' | python3 -c 'import sys;print(sys.stdin.read())'"), reader),
                    (format!("printf new > '{base}/execution/result.json'"), current),
                    (format!("printf new > '{base}/execution/terminal.stdout'"), false),
                    (format!("mkdir -p '{base}/undeclared'"), false),
                    (format!("cat '{base}/execution/../execution/terminal.stdout'"), false),
                    (format!("python3 -c 'pass' '{base}'"), false),
                    (format!("python3 -c 'pass' '{base}/execution/terminal.stdout'"), false),
                    (format!("mkdir -p '{}'", base.replace("attempt8", "attempt7") + "/tmp"), false),
                ] {
                    // Compare cwd/path forms for valid work; exercise each rejection once.
                    if (!current || !expected) && (!relative || !explicit_cd) { continue; }
                    if !current && !tail.starts_with("shasum ") && !tail.starts_with("ls -l ")
                        && tail != format!("cat '{base}/execution/result.json'")
                        && tail != format!("mkdir -p '{base}/tmp' '{base}/execution'")
                        && tail != format!("printf new > '{base}/execution/result.json'") { continue; }
                    call += 1;
                    let command = if explicit_cd { format!("{prefix}{tail}") } else { tail };
                    let mut input = json!({"session_id":"session-old", "turn_id":turn,
                        "hook_event_name":"PreToolUse", "tool_name":"Bash", "cwd":fixture.bootstrap_root,
                        "tool_use_id":format!("case16-path-{call}"), "tool_input":{"command":command}});
                    if !explicit_cd { input["tool_input"]["workdir"] = json!(fixture.project_root); }
                    if let Some(actor) = actor { input["agent_id"] = json!(actor); }
                    let response = case4_run_hook(&fixture, &installed, input);
                    if (response["hookSpecificOutput"]["permissionDecision"] != "deny") != expected {
                        failures.push(format!("actor={actor:?}, expected={expected}: {command}: {response}"));
                    }
                }
            }
        }
    }
    assert_eq!(c18_snapshot(&fixture.canonical), before);
    assert_eq!(fs::read_to_string(retained).unwrap(), "original FAIL/UNRUN evidence");
    assert!(!fixture.bootstrap_root.join(evidence).join("execution/result.json").exists());
    assert!(failures.is_empty(), "{} mismatches; first: {:?}", failures.len(), failures.first());
}

#[test]
#[ignore = "explicit read-only regression against the closed Case15 original ledger"]
fn case15_original_stage8_initial_and_followup_keep_exact_declared_read_authority() {
    use crate::codex_hook_entrypoint::{product_effect, root_formal_turn_status_in_records, RootFormalTurnStatus};
    use ody_project_system::codex_hook::workspace_scope::{self, WorkspaceMode};
    let root = PathBuf::from(std::env::var_os("ODY_CASE15_DECLARED_ROOT").unwrap());
    let database = PathBuf::from(std::env::var_os("ODY_CASE15_DECLARED_DB").unwrap());
    let cycle = std::env::var("ODY_CASE15_DECLARED_CYCLE").unwrap();
    let before = fs::read(&database).unwrap();
    let snapshot = CanonicalEvidenceService::new(CanonicalEvidenceStoreFactory.open_read_only(&database).unwrap())
        .read_cycle_snapshot(&cycle).unwrap();
    assert!(snapshot.state().is_terminal());
    let parent = "01a13f76-9388-7442-b62a-b72871fad5b1";
    let agent = "01a140a4-23f0-75f1-8c53-2e9582fbe042";
    for (head, child_turn, root_turn) in [
        (97usize, "01a140a4-2433-7180-be1c-2163135f0e3c", "01a14040-3b8c-7670-bb27-fb49ba27cac4"),
        (103usize, "01a14282-9d15-7781-9ba2-a76453387c50", "01a141a3-5c43-7bf3-bd97-59e1ba34a190"),
    ] {
        let next = &snapshot.records()[head];
        let state = snapshot.replay_before_source(next.order(), next.source().record_id()).unwrap();
        let records = &snapshot.records()[..head];
        let readable = DelegatedLifecycleService::verification_evidence_read_files(records).unwrap();
        let missing = format!(".xavi/validation/{cycle}/stage8-attempt13/preparation.json");
        assert!(readable.contains(&missing));
        assert!(!root.join(&missing).exists());
        // A dispatched followup learns its new turn from the provider. Its old
        // predecessor is stale; an invented new turn is not a negative fixture.
        let stale_turn = if head == 103 { "01a140a4-2433-7180-be1c-2163135f0e3c" } else { root_turn };
        for (actor, turn, allowed) in [(Some(agent), child_turn, true), (None, root_turn, true),
            (Some("unrelated-agent"), child_turn, false), (Some(agent), stale_turn, false)] {
            let mut actor_input = json!({"session_id":parent,"turn_id":turn,"hook_event_name":"PreToolUse",
                "tool_name":"Bash","tool_use_id":"case15-original-read","cwd":root,
                "tool_input":{"command":"ls -l","workdir":root.join("project")}});
            if let Some(actor) = actor { actor_input["agent_id"] = json!(actor); }
            let input = CodexHookInput::parse(serde_json::to_vec(&actor_input).unwrap()).unwrap();
            let current = if actor.is_none() {
                root_formal_turn_status_in_records(&input, records) == RootFormalTurnStatus::Current
            } else {
                product_effect::current_child(&input, records, state).unwrap().is_some()
            };
            assert_eq!(current, allowed, "head {head}, actor {actor:?}, turn {turn}");
            for path in [root.join(&missing).to_string_lossy().into_owned(), format!("../{missing}")] {
                for tool in ["ls -l", "stat", "wc -c", "cat"] {
                    let mut value = actor_input.clone();
                    value["tool_input"]["command"] = json!(format!("{tool} '{path}'"));
                    let input = CodexHookInput::parse(serde_json::to_vec(&value).unwrap()).unwrap();
                    let paths = if current { readable.as_slice() } else { &[] };
                    assert_eq!(workspace_scope::pre(&input, &root, &root.join("project"),
                        WorkspaceMode::WorkCycle, &[], paths, &[], false).is_none(), allowed,
                        "head {head}, actor {actor:?}: {tool} {path}");
                }
            }
        }
        println!("original head {head}: exact root/child declarations readable; unrelated identities denied");
    }
    assert_eq!(fs::read(database).unwrap(), before, "closed original ledger is immutable");
}

#[test]
fn case16_review_sqlite_requires_native_read_guards() {
    use ody_project_system::codex_hook::workspace_scope::{self, WorkspaceMode};
    let directory = TestDirectory::new();
    let root = fs::canonicalize(&directory.0).unwrap();
    let project = root.join("project");
    let database = root.join(".xavi/cycles/history/canonical.sqlite3");
    fs::create_dir_all(&project).unwrap();
    fs::create_dir_all(database.parent().unwrap()).unwrap();
    rusqlite::Connection::open(&database).unwrap().execute("CREATE TABLE example(value TEXT)", []).unwrap();
    let before = fs::read(&database).unwrap();
    let mut failures = Vec::new();
    for mode in [WorkspaceMode::Maintenance, WorkspaceMode::WorkCycle] {
        for (flags, allowed) in [
            (vec!["-readonly"], false),
            (vec!["-readonly", "-safe"], false),
            (vec!["-safe", "-init", "/dev/null"], false),
            (vec!["-readonly", "-safe", "-init", "/dev/null"], true),
            (vec!["--readonly", "--safe", "--init", "/dev/null"], true),
            (vec!["-readonly", "-safe", "-init", "/dev/null", "-nonce", "escape"], false),
            (vec!["-readonly", "-safe", "-init", "/tmp/startup.sql"], false),
            (vec!["-readonly", "-safe", "-init", "/dev/null", "-cmd", ".open other.db"], false),
        ] {
            let command = encode_single_shell_command(&std::iter::once("sqlite3")
                .chain(flags).chain([database.to_str().unwrap(), "SELECT 1;"])
                .map(str::to_owned).collect::<Vec<_>>()).unwrap();
            let input = CodexHookInput::parse(serde_json::to_vec(&json!({
                "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse", "tool_name":"Bash",
                "tool_use_id":"case16-native", "cwd":root, "tool_input":{"command":command},
            })).unwrap()).unwrap();
            let accepted = workspace_scope::pre(&input, &root, &project, mode, &[], &[], &[], false).is_none();
            if accepted != allowed { failures.push(format!("{mode:?}: expected {allowed}: {command}")); }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    let query = "SELECT 'first\n.normal SQL string' AS value;";
    for (argument, allowed) in [(query, true), ("-unsafe-testing", false), ("-interactive", false)] {
        let command = encode_single_shell_command(&["sqlite3", "-readonly", "-safe", "-init", "/dev/null",
            database.to_str().unwrap(), argument].map(str::to_owned)).unwrap();
        let input = CodexHookInput::parse(serde_json::to_vec(&json!({
            "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse", "tool_name":"Bash",
            "tool_use_id":"case16-query-argument", "cwd":root, "tool_input":{"command":command},
        })).unwrap()).unwrap();
        assert_eq!(workspace_scope::pre(&input, &root, &project, WorkspaceMode::WorkCycle, &[], &[], &[], false).is_none(), allowed, "{argument}");
    }
    let output = Command::new("sqlite3").args(["-readonly", "-safe", "-init", "/dev/null"])
        .arg(&database).arg(query).output().unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "first\n.normal SQL string\n");
    for query in [
        format!("SELECT writefile('{}',X'6368616E676564');", database.display()),
        "DELETE FROM example;".to_owned(),
        format!(".open '{}'", database.display()),
        format!(".output '{}'", database.display()),
    ] {
        let output = Command::new("sqlite3").args(["-readonly", "-safe", "-init", "/dev/null"])
            .arg(&database).arg(query).output().unwrap();
        assert!(!output.status.success());
        assert_eq!(fs::read(&database).unwrap(), before);
    }
}

#[test]
fn case16_review_database_parent_mutations_are_not_cwd_checks() {
    use ody_project_system::codex_hook::workspace_scope::{self, WorkspaceMode};
    let directory = TestDirectory::new();
    let root = fs::canonicalize(&directory.0).unwrap();
    let project = root.join("project");
    let database = root.join(".xavi/cycles/history/canonical.sqlite3");
    fs::create_dir_all(&project).unwrap();
    fs::create_dir_all(database.parent().unwrap()).unwrap();
    fs::write(&database, "retained DB fixture").unwrap();
    fs::create_dir_all(root.join(".xavi/validation/runtime")).unwrap();
    fs::write(root.join(".xavi/validation/runtime/product.sqlite3"), "product runtime").unwrap();
    fs::create_dir_all(root.join(".xavi/notes")).unwrap();
    let mut failures = Vec::new();
    for mode in [WorkspaceMode::Maintenance, WorkspaceMode::WorkCycle] {
        let cwd = if mode == WorkspaceMode::Maintenance { &root } else { &project };
        for command in [
            format!("rm -rf '{}'", database.parent().unwrap().display()),
            format!("mv '{}' '{}'", database.parent().unwrap().display(), root.join("moved").display()),
            format!("cp /tmp/canonical.sqlite3 '{}/'", database.parent().unwrap().display()),
            format!("rm -rf '{}'", root.join(".xavi/cycles").display()),
            format!("rm -rf '{}'", root.join(".xavi").display()),
            format!("rm -rf '{}'", root.display()),
        ] {
            let input = CodexHookInput::parse(serde_json::to_vec(&json!({
                "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse", "tool_name":"Bash",
                "tool_use_id":"case16-directory", "cwd":cwd, "tool_input":{"command":command},
            })).unwrap()).unwrap();
            if workspace_scope::pre(&input, &root, &project, mode, &[], &[], &[], false).is_none() {
                failures.push(format!("{mode:?}: {command}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    for command in ["pwd", "cargo check", "mkdir -p .xavi/cycles", "ls .xavi/cycles",
        "rm -rf .xavi/validation/runtime", "cp /tmp/note .xavi/notes"] {
        let input = CodexHookInput::parse(serde_json::to_vec(&json!({
            "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse", "tool_name":"Bash",
            "tool_use_id":"case16-cwd", "cwd":root, "tool_input":{"command":command},
        })).unwrap()).unwrap();
        assert!(workspace_scope::pre(&input, &root, &project, WorkspaceMode::Maintenance, &[], &[], &[], false).is_none(), "{command}");
    }
}

#[test]
fn case16_database_reads_accept_the_provided_project_prefix() {
    use super::activity_trace::c13_hook;
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(&directory.0, "case16-database-reads", &"16".repeat(32),
        RecoveryFixtureState::OrchestraPlan);
    let before = c18_snapshot(&fixture.canonical);
    let prefix = crate::delegated_prompt_file::project_shell_prefix(&fixture.bootstrap_root);
    let history = fixture.bootstrap_root.join(".xavi/cycles/closed-cycle/canonical.sqlite3");
    let closed = seed_recovery_fixture(&directory.0, "case16-actually-closed", &"17".repeat(32),
        RecoveryFixtureState::OrchestraPlan);
    run_waiting_recovery_prompt(&closed, &serde_json::to_vec(&json!({
        "session_id":"session-old", "turn_id":"case16-end", "hook_event_name":"UserPromptSubmit",
        "prompt":FORMAL_CYCLE_END_MARKER,
    })).unwrap());
    let closed_before = c18_snapshot(&closed.canonical);
    assert!(closed_before.1.is_terminal());
    fs::create_dir_all(history.parent().unwrap()).unwrap();
    fs::copy(&closed.canonical, &history).unwrap();
    assert_eq!(c18_snapshot(&history), closed_before);
    let history_bytes = fs::read(&history).unwrap();
    let trace = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
    let mut commands = Vec::new();
    for database in [&fixture.canonical, &history] {
        let query = encode_single_shell_command(&[
            "sqlite3".into(), "-readonly".into(), "-safe".into(), "-init".into(), "/dev/null".into(),
            database.to_str().unwrap().into(),
            "SELECT CAST(payload AS TEXT) FROM canonical_sources WHERE cycle_order=1;".into(),
        ]).unwrap();
        commands.extend([query.clone(), format!("{prefix}{query}")]);
        for operation in ["status", "summary", "context", "verify"] {
            let command = encode_single_shell_command(&[
                fixture.executable.to_str().unwrap().into(), "cycle".into(), operation.into(),
                "--db".into(), database.to_str().unwrap().into(), "--cycle-id".into(), "cycle-1".into(),
            ]).unwrap();
            commands.extend([command.clone(), format!("{prefix}{command}")]);
        }
    }
    for operation in ["list", "show"] {
        let mut arguments = vec![
            fixture.executable.to_str().unwrap().into(), "trace".into(), operation.into(),
            "--db".into(), trace.to_str().unwrap().into(), "--cycle-id".into(), "cycle-1".into(),
        ];
        if operation == "show" { arguments.extend(["--event-id".into(), "event-1".into()]); }
        let command = encode_single_shell_command(&arguments).unwrap();
        commands.extend([command.clone(), format!("{prefix}{command}")]);
    }
    commands.push(format!("{prefix}sqlite3 -readonly -safe -init /dev/null -json '{}' 'PRAGMA table_info(canonical_sources);'", history.display()));
    let mut failures = Vec::new();
    for (index, command) in commands.iter().enumerate() {
        let response = c13_hook(&fixture, json!({
            "session_id":"session-old", "turn_id":"turn-old", "hook_event_name":"PreToolUse",
            "cwd":fixture.bootstrap_root, "tool_name":"Bash", "tool_use_id":format!("case16-read-{index}"),
            "tool_input":{"command":command},
        }));
        if response["hookSpecificOutput"]["permissionDecision"] == "deny" {
            failures.push(format!("{command}: {response}"));
        }
    }
    assert_eq!(c18_snapshot(&fixture.canonical), before);
    assert_eq!(fs::read(&history).unwrap(), history_bytes);
    assert!(failures.is_empty(), "{} denied reads; first: {:?}", failures.len(), failures.first());
    // The accepted SQLite form reads the stored bytes, not the shortened cycle summary.
    let output = Command::new("sqlite3").args(["-readonly", "-safe", "-init", "/dev/null"]).arg(&history)
        .arg("SELECT hex(payload) FROM canonical_sources WHERE cycle_order=1;").output().unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    let original = closed_before.0[0].source().payload().iter().map(|byte| format!("{byte:02X}")).collect::<String>();
    assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), original);
    let write = Command::new("sqlite3").args(["-readonly", "-safe", "-init", "/dev/null"]).arg(&history)
        .arg("DELETE FROM canonical_sources;").output().unwrap();
    assert!(!write.status.success());
    assert_eq!(fs::read(&history).unwrap(), history_bytes);
    assert_eq!(c18_snapshot(&history), closed_before);

    for (index, suffix) in [
        format!("cycle plan --db '{}' --cycle-id cycle-1", fixture.canonical.display()),
        format!("cycle status --db '{}' --cycle-id cycle-1 > '{}'", fixture.canonical.display(), history.display()),
        format!("trace list --cycle-id cycle-1 && touch '{}'", history.display()),
    ].iter().enumerate() {
        let response = c13_hook(&fixture, json!({
            "session_id":"session-old", "turn_id":"turn-old", "hook_event_name":"PreToolUse",
            "cwd":fixture.bootstrap_root, "tool_name":"Bash", "tool_use_id":format!("case16-mixed-{index}"),
            "tool_input":{"command":format!("{prefix}'{}' {suffix}", fixture.executable.display())},
        }));
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    }
    assert_eq!(c18_snapshot(&fixture.canonical), before);
}

#[test]
fn case16_database_writes_are_denied_in_both_modes() {
    use ody_project_system::codex_hook::workspace_scope::{self, WorkspaceMode};
    let directory = TestDirectory::new();
    let root = fs::canonicalize(&directory.0).unwrap();
    let project = root.join("project");
    fs::create_dir_all(&project).unwrap();
    let paths = [".xavi/cycles/current/canonical.sqlite3", ".xavi/cycles/closed/canonical.sqlite3",
        ".xavi/development_trace.sqlite3", ".xavi/bootstrap_history.sqlite3",
        ".xavi/cycles/current/canonical.sqlite3-wal", ".xavi/cycles/current/canonical.sqlite3-shm",
        ".xavi/cycles/current/canonical.sqlite3-journal"];
    let mut failures = Vec::new();
    for mode in [WorkspaceMode::Maintenance, WorkspaceMode::WorkCycle] {
        let cwd = if mode == WorkspaceMode::Maintenance { &root } else { &project };
        for relative in paths {
            let database = root.join(relative);
            fs::create_dir_all(database.parent().unwrap()).unwrap();
            fs::write(&database, "retained database").unwrap();
            for command in [format!("sqlite3 -readonly -safe -init /dev/null '{}' 'SELECT 1;'", database.display()),
                format!("stat '{}'", database.display())] {
                let input = CodexHookInput::parse(serde_json::to_vec(&json!({
                    "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse", "tool_name":"Bash",
                    "tool_use_id":"case16-read-mode", "cwd":cwd, "tool_input":{"command":command},
                })).unwrap()).unwrap();
                assert!(workspace_scope::pre(&input, &root, &project, mode, &[], &[], &[], false).is_none(), "{mode:?}: {command}");
            }
            for command in [
                format!("sqlite3 '{}' 'DELETE FROM canonical_sources;'", database.display()),
                format!("printf changed > '{}'", database.display()),
                format!("rm '{}'", database.display()),
                format!("cp /dev/null '{}'", database.display()),
                format!("sqlite3 -readonly '{}' '.open other.db'", database.display()),
                format!("sqlite3 -readonly -cmd '.open other.db' '{}' 'SELECT 1'", database.display()),
            ] {
                let input = CodexHookInput::parse(serde_json::to_vec(&json!({
                    "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse", "tool_name":"Bash",
                    "tool_use_id":"case16-write", "cwd":cwd, "tool_input":{"command":command},
                })).unwrap()).unwrap();
                if workspace_scope::pre(&input, &root, &project, mode, &[], &[], &[], false).is_none() {
                    failures.push(format!("{mode:?}: {command}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{} allowed writes; first: {:?}", failures.len(), failures.first());
}

#[test]
fn case16_observed_timing_replays_correction_and_reapproval() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(&directory.0, "case16-timing",
        "9192939495969798999a9b9c9d9e9fa09192939495969798999a9b9c9d9e9fa0",
        RecoveryFixtureState::UserApproval);
    let evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap());
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&fixture.canonical).unwrap()));
    let nanos = |value: &str| value.strip_prefix("unix-nanos:").unwrap().parse::<u128>().unwrap();
    let mut elapsed_total = 0_u128;
    for (index, operation, revision) in [(0, "correct", "revision-1"), (1, "approve", "revision-2")] {
        let before = evidence.read_cycle_snapshot("cycle-1").unwrap();
        let start = before.records().last().unwrap().source();
        let start_id = start.record_id().to_owned();
        let start_at = nanos(start.captured_at());
        let open = before.observed_timing();
        assert!(open["stage3_approval_waits"][index]["end"].is_null());
        assert!(open["stage3_approval_wait_nanoseconds"].is_null());

        let turn = format!("turn-case16-{operation}");
        let raw = serde_json::to_vec(&json!({
            "session_id":"session-old", "turn_id":turn, "hook_event_name":"UserPromptSubmit",
            "prompt":format!("{FORMAL_CYCLE_PLAN_DECISION_MARKER} {operation} the current plan"),
        })).unwrap();
        run_waiting_recovery_prompt(&fixture, &raw);
        let received = evidence.read_cycle_snapshot("cycle-1").unwrap();
        let captured = received.records().last().unwrap().source();
        assert_eq!(captured.kind(), CanonicalSourceKind::UserBoundary);
        let end_at = nanos(captured.captured_at());
        elapsed_total += end_at.checked_sub(start_at).unwrap();
        let decision_id = format!("case16-{operation}");
        let args = [operation, "--db", fixture.canonical.to_str().unwrap(), "--cycle-id", "cycle-1",
            "--record-id", &decision_id, "--revision", revision, "--approved-scope", "timing review"]
            .map(str::to_owned);
        crate::canonical_cycle_entrypoint::run_protected(&args, Vec::new()).unwrap();
        let resumed = evidence.read_cycle_snapshot("cycle-1").unwrap();
        let timing = resumed.observed_timing();
        assert_eq!(timing["stage3_approval_waits"].as_array().unwrap().len(), index + 1);
        assert_eq!(timing["stage3_approval_waits"][index]["start"]["record_id"], start_id);
        assert_eq!(timing["stage3_approval_waits"][index]["end"]["record_id"], decision_id);
        assert_eq!(timing["stage3_approval_waits"][index]["end"]["captured_at"], captured.captured_at());
        assert_eq!(timing["stage3_approval_wait_nanoseconds"], elapsed_total.to_string());
        let request_at = nanos(resumed.records().first().unwrap().source().captured_at());
        assert_eq!(timing["request_to_cutoff_nanoseconds"], (end_at - request_at).to_string());
        if index == 1 { break; }

        let root_source = |id: &str, offset, stage, kind, related: &str, payload: Vec<u8>| {
            CanonicalSourceEnvelope::new(CanonicalSourceInput {
                record_id: id.to_owned(), cycle_id: "cycle-1".to_owned(),
                source_ref: format!("test:{id}"), stage, role: CanonicalRole::Orchestra, kind,
                captured_at: format!("unix-nanos:{}", end_at + offset),
                runtime: c18_root_runtime_for_turn(&turn),
                related_source_record_ids: vec![related.to_owned()],
            }, payload).unwrap()
        };
        control.append_nondelegated_judgment("cycle-1",
            root_source("case16-revise", 1, CanonicalStage::UserApproval,
                CanonicalSourceKind::OrchestraJudgment, &decision_id, b"revise plan".to_vec()),
            JudgmentKind::CorrectionRequiresStage2, "revise plan",
            NextDecision::Enter(CanonicalStage::OrchestraPlan)).unwrap();
        control.append_plan("cycle-1",
            &root_source("case16-plan2", 2, CanonicalStage::OrchestraPlan,
                CanonicalSourceKind::OrchestraPlan, "case16-revise",
                DelegatedPlanAuthority::new("revised timing plan", "revision-2").unwrap().encode())).unwrap();
        control.append_nondelegated_judgment("cycle-1",
            root_source("case16-wait2", 3, CanonicalStage::OrchestraPlan,
                CanonicalSourceKind::OrchestraJudgment, "case16-plan2", b"ready again".to_vec()),
            JudgmentKind::PlanReadyForApproval, "ready again",
            NextDecision::Wait { reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval }).unwrap();
    }
}

#[test]
#[ignore = "read-only comparison against the retained Case16 canonical DB"]
fn case16_archived_timing_matches_the_recorded_observation_intervals() {
    let database = std::env::var("ODY_CASE16_CANONICAL_DB").unwrap();
    let cycle = std::env::var("ODY_CASE16_CYCLE_ID").unwrap();
    let store = ody_evidence_db::CanonicalEvidenceStoreFactory.open_read_only(&database).unwrap();
    let snapshot = ody_application::services::canonical_evidence_service::CanonicalEvidenceService::new(store)
        .read_cycle_snapshot(&cycle).unwrap();
    let timing = snapshot.observed_timing();
    assert_eq!(timing["cutoff"]["record_order"], 61);
    assert_eq!(timing["request_to_cutoff_nanoseconds"], "6773769005000");
    assert_eq!(timing["stage3_approval_wait_nanoseconds"], "29816760000");
    assert_eq!(timing["stage3_approval_waits"].as_array().unwrap().len(), 1);
    assert_eq!(timing["stage3_approval_waits"][0]["start"]["record_order"], 4);
    assert_eq!(timing["stage3_approval_waits"][0]["end"]["record_order"], 6);
    let contract = NextOperationService::project_snapshot(&cycle, &snapshot).unwrap();
    let rendered = crate::next_operation_renderer::render_actionable(&contract,
        crate::next_operation_renderer::RenderContext {
            executable: "ody-bootstrap", database: &database, repository_root: None,
        }).unwrap();
    let rendered: serde_json::Value = serde_json::from_str(&rendered).unwrap();
    assert_eq!(rendered["observed_timing"], timing);
    println!("Case16 canonical cutoff61: request-to-cutoff=6773.769005s; Stage3 observed wait=29.816760s");
}

#[test]
fn case16_runtime_guidance_matches_the_stored_input_and_scope_consumer() {
    use ody_application::services::control_boundary_service::verification_runtime_directories;
    use ody_project_system::codex_hook::workspace_scope::{self, WorkspaceMode};

    for key in ["runtime_root", "runtime"] {
        let directory = TestDirectory::new();
        let fixture = seed_report_fixture_until(&directory.0, None, false, true);
        let relative = ".xavi/validation/cycle-1/stage8-attempt8/runtime";
        let runtime = fixture.bootstrap_root.join(relative);
        let work = json!({"runtime_paths":{key:runtime}}).to_string();
        let args = ["dispatch", "--db", fixture.canonical.to_str().unwrap(), "--cycle-id", "cycle-1",
            "--record-id", "case16-runtime", "--dispatch-id", "case16-runtime-dispatch",
            "--logical-agent-id", "test", "--purpose", "Verify runtime declaration scope",
            "--repo-root", fixture.bootstrap_root.to_str().unwrap()].map(str::to_owned);
        crate::canonical_cycle_entrypoint::run_protected(&args, work.as_bytes().to_vec()).unwrap();
        let (records, _) = c18_snapshot(&fixture.canonical);
        let injection = CompleteDelegatedInjection::decode(records.last().unwrap().source().payload()).unwrap();
        assert_eq!(injection.stage_work_input(), work);
        let directories = verification_runtime_directories(injection.stage_work_input(),
            fixture.bootstrap_root.to_str().unwrap(), "cycle-1", 8);
        assert_eq!(directories.contains(&relative.to_owned()), key == "runtime_root");
        let fields = ody_domain::canonical_delegation::read_delegated_prompt_fields(injection.exact_prompt()).unwrap();
        let cautions = fields.iter().find(|(name, _)| *name == "cautions").unwrap().1;
        assert!(cautions.contains(&format!("BootstrapRoot 기준의 유효 Ody runtime 디렉터리: {}",
            serde_json::to_string(&directories).unwrap())));
        assert!(cautions.contains("runtime is not a supported key"));
        for may_create in [true, false] {
            let input = CodexHookInput::parse(serde_json::to_vec(&json!({
                "session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse",
                "tool_name":"Bash", "tool_use_id":"runtime", "cwd":fixture.project_root,
                "tool_input":{"command":format!("mkdir -p '{}'", runtime.display())},
            })).unwrap()).unwrap();
            assert_eq!(workspace_scope::pre(&input, &fixture.bootstrap_root, &fixture.project_root,
                WorkspaceMode::WorkCycle, &[], &[], &directories, may_create).is_none(),
                key == "runtime_root" && may_create);
        }
        crate::canonical_cycle_entrypoint::run_protected(&args, work.as_bytes().to_vec()).unwrap();
        assert_eq!(c18_snapshot(&fixture.canonical).0, records);
    }
}

#[test]
fn case16_evidence_guidance_reaches_root_and_worker_without_changing_replay() {
    use ody_application::services::control_boundary_service::VERIFICATION_EVIDENCE_PATH_CONTRACT;
    for (work, expected) in [
        (r#"{"verification_evidence_files":["preparation.json","raw.stdout","index.json"]}"#, r#"["preparation.json","raw.stdout","index.json"]"#),
        ("Run the approved check; preserve its stdout", "[]"),
    ] {
        let directory = TestDirectory::new();
        let fixture = seed_report_fixture_until(&directory.0, None, false, true);
        let contract = NextOperationService::new(CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap())
            .inspect("cycle-1").unwrap();
        let input = contract.inputs().iter().find(|input| input.name() == "stage_work_input").unwrap();
        assert!(input.constraints().iter().any(|value| value == VERIFICATION_EVIDENCE_PATH_CONTRACT));
        let args = ["dispatch", "--db", fixture.canonical.to_str().unwrap(), "--cycle-id", "cycle-1",
            "--record-id", "case16-evidence", "--dispatch-id", "case16-evidence-dispatch",
            "--logical-agent-id", "test", "--purpose", "Verify evidence declaration delivery",
            "--repo-root", fixture.bootstrap_root.to_str().unwrap()].map(str::to_owned);
        crate::canonical_cycle_entrypoint::run_protected(&args, work.as_bytes().to_vec()).unwrap();
        let (records, _) = c18_snapshot(&fixture.canonical);
        let injection = CompleteDelegatedInjection::decode(records.last().unwrap().source().payload()).unwrap();
        assert_eq!(injection.stage_work_input(), work);
        let fields = ody_domain::canonical_delegation::read_delegated_prompt_fields(injection.exact_prompt()).unwrap();
        let cautions = fields.iter().find(|(name, _)| *name == "cautions").unwrap().1;
        assert!(cautions.contains(VERIFICATION_EVIDENCE_PATH_CONTRACT));
        assert!(cautions.contains(&format!("현재 증거 디렉터리 기준의 유효 verification_evidence_files: {expected}")));
        assert!(cautions.contains("clone && cd"));
        // These instructions must reach the actual role prompt, not only key_information.
        for required in ["좌표를 다시 계산", "연속 viewport 이미지",
            "빈 section padding은", "필요한 모든 이미지를 직접 검수",
            "내부 prefix 저장 알림은 사용자 승인 UI"] {
            assert!(cautions.contains(required), "missing delivered instruction: {required}");
        }
        crate::canonical_cycle_entrypoint::run_protected(&args, work.as_bytes().to_vec()).unwrap();
        assert_eq!(c18_snapshot(&fixture.canonical).0, records);
    }
}
