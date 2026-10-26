use super::*;
use serde_json::json;

#[test]
fn case22_real_hook_admits_root_assistance_and_rejects_unassigned_actor_and_wrong_output_owner() {
    let root = std::env::temp_dir().join(format!("ody-case22-admission-{}", std::process::id()));
    for path in [".xavi", "project", "target", "apps/ody-bootstrap", "systems/project-system"] {
        std::fs::create_dir_all(root.join(path)).unwrap();
    }
    let root = root.canonicalize().unwrap();
    assert!(Command::new("git").args(["init", "-q"]).arg(&root).status().unwrap().success());
    for file in [
        "Cargo.toml",
        "Cargo.lock",
        "starter.md",
        "JOB_CYCLE_FLOW.md",
        "apps/ody-bootstrap/Cargo.toml",
        "systems/project-system/Cargo.toml",
    ] {
        std::fs::write(root.join(file), b"Case22 permission fixture\n").unwrap();
    }
    let executable = root.join("target/assistance-fixture");
    std::fs::write(&executable, b"fixture executable identity; never executed").unwrap();
    let installation = "22".repeat(32);
    let manager = ProjectCodexHookManager::new(&root).unwrap();
    let plan = manager.setup_plan(&executable, &installation).unwrap();
    manager
        .setup(&ProjectHookSetupInput {
            source_executable: executable.clone(),
            installation_id: installation.clone(),
            candidate_sha256: plan.candidate_sha256,
            legacy_repair_database_path: None,
            legacy_repair_cycle_id: None,
        })
        .unwrap();
    let args = vec![
        "--repo-root".into(),
        root.to_str().unwrap().into(),
        "--installation-id".into(),
        installation,
    ];
    let event = |command: &str, agent: Option<&str>, session: &str| {
        CodexHookInput::parse(json!({"hook_event_name":"PreToolUse","session_id":session,"turn_id":"turn",
            "agent_id":agent,"tool_name":"Bash","tool_use_id":"observed-call","tool_input":{"command":command}}).to_string().as_bytes()).unwrap()
    };
    with_test_hook_executable(&executable, || {
        let command =
            format!("{} assist commands --input-json '{{}}' --max-bytes 512", executable.display());
        let root_input = event(&command, None, "root-session");
        let response = handle_project_response(&args, &root_input, &mut None).unwrap();
        assert!(matches!(response.control_response(), CodexHookResponse::Continue), "{response:?}");
        let child = handle_project_response(
            &args,
            &event(&command, Some("unassigned"), "root-session"),
            &mut None,
        )
        .unwrap();
        assert!(
            matches!(child.control_response(), CodexHookResponse::DenyPreTool { .. }),
            "{child:?}"
        );
        let original = serde_json::to_vec(&json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"source".repeat(2000)}})).unwrap();
        crate::retained_output::decorate(&root, &root_input, &original, &executable).unwrap();
        let directory = root.join(".xavi/codex-hooks/output-references");
        let id = std::fs::read_dir(directory)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path()
            .file_stem()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let read = format!(
            "{} output read --repo-root {} --id {id} --max-bytes 512",
            executable.display(),
            root.display()
        );
        let own =
            handle_project_response(&args, &event(&read, None, "root-session"), &mut None).unwrap();
        assert!(matches!(own.control_response(), CodexHookResponse::Continue), "{own:?}");
        let other =
            handle_project_response(&args, &event(&read, None, "another-session"), &mut None)
                .unwrap();
        assert!(
            matches!(other.control_response(), CodexHookResponse::DenyPreTool { .. }),
            "{other:?}"
        );
    });
    std::fs::remove_dir_all(root).unwrap();
}
