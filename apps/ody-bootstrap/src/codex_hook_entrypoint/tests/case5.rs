use super::*;
use ody_application::services::selective_verification::{self, result};
use serde_json::{Value, json};

fn observations() -> Value {
    json!({"schema":result::INPUT_SCHEMA,"scope":"observed check","limitations":"no additional execution",
        "checks":[{"id":"C01","state":"FAIL","name":"required behavior","method":"original command",
            "actual_result":"original failure"}],"artifacts":["execution/terminal.stdout"]})
}

#[test]
fn case5_current_worker_assembles_read_only_and_actual_stop_consumes_exact_result() {
    let directory = TestDirectory::new();
    let f = seed_report_fixture_until(&directory.0, None, true, false);
    let installed = ProjectCodexHookManager::new(&f.bootstrap_root)
        .unwrap()
        .resolve_dispatch_target()
        .unwrap()
        .executable_path()
        .to_path_buf();
    let (records, state) = c18_snapshot(&f.canonical);
    let owner = records
        .iter()
        .rev()
        .find(|r| r.source().kind() == CanonicalSourceKind::InjectionBundle)
        .unwrap();
    let injection = CompleteDelegatedInjection::decode(owner.source().payload()).unwrap();
    let path = ody_application::services::control_boundary_service::verification_evidence_files(
        injection.stage_work_input(),
        injection.cycle_id(),
        injection.attempt().sequence().get(),
    )
    .unwrap()[0]
        .clone();
    fs::create_dir_all(f.bootstrap_root.join(&path).parent().unwrap()).unwrap();
    let bytes = b"original failed output\r\n\0no rerun\n";
    fs::write(f.bootstrap_root.join(&path), bytes).unwrap();
    fs::write(f.project_root.join("product-sentinel"), b"unchanged product").unwrap();
    let input = observations();
    let argv = vec![
        "result".into(),
        "--repo-root".into(),
        f.bootstrap_root.to_string_lossy().into_owned(),
        "--injection-record-id".into(),
        owner.source().record_id().into(),
        "--input-json".into(),
        input.to_string(),
    ];
    let mut full = vec![installed.to_string_lossy().into_owned(), "verification".into()];
    full.extend(argv.clone());
    let event = |command: String, agent: &str, turn: &str| {
        json!({"session_id":"session-old","turn_id":turn,
        "agent_id":agent,"agent_type":"default","cwd":f.bootstrap_root,"hook_event_name":"PreToolUse",
        "tool_name":"Bash","tool_use_id":"case5-result","tool_input":{"command":command}})
    };
    for (agent, turn, allowed) in [
        ("019f8575-4b98-74a3-a569-8a2d8f89b208", "turn-c21-report-close-child-8", true),
        ("other-agent", "turn-c21-report-close-child-8", false),
        ("019f8575-4b98-74a3-a569-8a2d8f89b208", "old-turn", false),
        ("orchestra", "turn-stage4-owner", false),
    ] {
        let response = case4_run_hook(
            &f,
            &installed,
            event(encode_single_shell_command(&full).unwrap(), agent, turn),
        );
        assert_eq!(
            response["hookSpecificOutput"]["permissionDecision"] != "deny",
            allowed,
            "{response}"
        );
    }
    for (index, value) in [(2, "run"), (6, "other-injection")] {
        let mut wrong = full.clone();
        wrong[index] = value.into();
        let response = case4_run_hook(
            &f,
            &installed,
            event(
                encode_single_shell_command(&wrong).unwrap(),
                "019f8575-4b98-74a3-a569-8a2d8f89b208",
                "turn-c21-report-close-child-8",
            ),
        );
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    }
    let unchanged = c18_snapshot(&f.canonical);
    for _ in 0..2 {
        with_test_hook_executable(&installed, || crate::verification_entrypoint::run(&argv))
            .unwrap();
    }
    for invalid in [json!(["scope cannot be an array"]), json!(null)] {
        let mut changed = input.clone();
        changed["scope"] = invalid;
        let mut bad = argv.clone();
        bad[6] = changed.to_string();
        assert!(
            with_test_hook_executable(&installed, || crate::verification_entrypoint::run(&bad))
                .is_err()
        );
    }
    assert_eq!(c18_snapshot(&f.canonical), unchanged);
    assert_eq!(fs::read(f.bootstrap_root.join(&path)).unwrap(), bytes);
    assert_eq!(fs::read(f.project_root.join("product-sentinel")).unwrap(), b"unchanged product");
    let result = result::assemble(owner, &records, &input.to_string(), |relative| {
        Ok(Sha256Digest::of_payload(&fs::read(f.bootstrap_root.join(relative)).unwrap())
            .to_string())
    })
    .unwrap();
    assert_eq!(
        selective_verification::validate_return(&injection, result.as_bytes()).unwrap().rows()[0]
            .state(),
        ody_domain::canonical_delegation::Stage8CheckState::Fail
    );
    let response = case4_run_hook(
        &f,
        &installed,
        json!({"session_id":"session-old","turn_id":"turn-c21-report-close-child-8",
        "agent_id":"019f8575-4b98-74a3-a569-8a2d8f89b208","agent_type":"default","hook_event_name":"SubagentStop",
        "stop_hook_active":false,"last_assistant_message":result}),
    );
    assert_eq!(response["continue"], false, "{response}");
    let (after, after_state) = c18_snapshot(&f.canonical);
    assert_eq!(after_state, state);
    assert!(after.iter().any(|r| r.source().kind() == CanonicalSourceKind::AgentReturn
        && r.source().payload() == result.as_bytes()));
    // Once its actual final return arrived, a direct CLI call cannot assemble as that worker.
    assert!(
        with_test_hook_executable(&installed, || crate::verification_entrypoint::run(&argv))
            .is_err()
    );
}

#[test]
#[cfg(unix)]
fn case5_result_rejects_missing_artifact_and_symlink_without_canonical_changes() {
    use std::os::unix::fs::symlink;
    let directory = TestDirectory::new();
    let f = seed_report_fixture_until(&directory.0, None, true, false);
    let installed = ProjectCodexHookManager::new(&f.bootstrap_root)
        .unwrap()
        .resolve_dispatch_target()
        .unwrap()
        .executable_path()
        .to_path_buf();
    let (records, _) = c18_snapshot(&f.canonical);
    let owner = records
        .iter()
        .rev()
        .find(|r| r.source().kind() == CanonicalSourceKind::InjectionBundle)
        .unwrap();
    let injection = CompleteDelegatedInjection::decode(owner.source().payload()).unwrap();
    let path = f.bootstrap_root.join(
        ody_application::services::control_boundary_service::verification_evidence_files(
            injection.stage_work_input(),
            injection.cycle_id(),
            injection.attempt().sequence().get(),
        )
        .unwrap()[0]
            .clone(),
    );
    let argv = vec![
        "result".into(),
        "--repo-root".into(),
        f.bootstrap_root.to_string_lossy().into_owned(),
        "--injection-record-id".into(),
        owner.source().record_id().into(),
        "--input-json".into(),
        observations().to_string(),
    ];
    assert!(
        with_test_hook_executable(&installed, || crate::verification_entrypoint::run(&argv))
            .is_err()
    );
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let outside = f.project_root.join("real-log");
    fs::write(&outside, b"preserved").unwrap();
    symlink(&outside, &path).unwrap();
    assert!(
        with_test_hook_executable(&installed, || crate::verification_entrypoint::run(&argv))
            .unwrap_err()
            .to_string()
            .contains("심볼릭 링크")
    );
    fs::remove_file(&path).unwrap();
    fs::remove_dir(path.parent().unwrap()).unwrap();
    symlink(&f.project_root, path.parent().unwrap()).unwrap();
    assert!(
        with_test_hook_executable(&installed, || crate::verification_entrypoint::run(&argv))
            .unwrap_err()
            .to_string()
            .contains("심볼릭 링크")
    );
    assert_eq!(c18_snapshot(&f.canonical).0, records);
    assert_eq!(fs::read(outside).unwrap(), b"preserved");
}

#[test]
fn case5_fresh_dispatch_instructs_nonmanaged_result_assembly() {
    let directory = TestDirectory::new();
    let f = seed_report_fixture_until(&directory.0, None, false, true);
    let installed = ProjectCodexHookManager::new(&f.bootstrap_root)
        .unwrap()
        .resolve_dispatch_target()
        .unwrap()
        .executable_path()
        .to_path_buf();
    let args = vec![
        "--db".into(),
        f.canonical.to_string_lossy().into_owned(),
        "--cycle-id".into(),
        "cycle-1".into(),
        "--record-id".into(),
        "case5-dispatch".into(),
        "--dispatch-id".into(),
        "case5-dispatch".into(),
        "--logical-agent-id".into(),
        "case5_test".into(),
        "--purpose".into(),
        "verify result assembly".into(),
        "--repo-root".into(),
        f.bootstrap_root.to_string_lossy().into_owned(),
    ];
    with_test_hook_executable(&installed, || {
        crate::canonical_cycle_entrypoint::reserve_dispatch_for_test(&args, b"legacy checks")
    })
    .unwrap();
    let (records, _) = c18_snapshot(&f.canonical);
    let injection = CompleteDelegatedInjection::decode(
        records
            .iter()
            .find(|r| r.source().record_id() == "case5-dispatch")
            .unwrap()
            .source()
            .payload(),
    )
    .unwrap();
    let prompt = std::str::from_utf8(injection.exact_prompt()).unwrap();
    assert!(prompt.contains("result_argv="));
    assert!(prompt.contains("ody.stage8-result-input.v1"));
    assert!(prompt.contains("--injection-record-id"));
    assert!(!prompt.contains("MANAGED V2"));
    let before = records;
    // Stored replay keeps the exact instruction, even if a new input was offered.
    with_test_hook_executable(&installed, || {
        crate::canonical_cycle_entrypoint::reserve_dispatch_for_test(&args, b"ignored replay input")
    })
    .unwrap();
    assert_eq!(c18_snapshot(&f.canonical).0, before);
}
