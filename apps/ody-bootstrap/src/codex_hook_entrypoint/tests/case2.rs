//! Focused execution-boundary fixtures; no live worker or product workload is launched.
use super::*;
use ody_application::services::selective_verification::{
    self,
    managed::{
        self,
        execution::{self, Event},
    },
};
use serde_json::{Value, json};

fn request(root: &Path, fail: bool) -> String {
    fs::write(
        root.join("verify.sh"),
        "printf '%s\\n' \"$1\" >> counter\nif [ \"$FAIL_FIRST:$1\" = '1:C01' ]; then exit 7; fi\n",
    )
    .unwrap();
    let file =
        json!({"id":"script","source":{"kind":"file","path":"verify.sh","allow_missing":false}});
    json!({"schema":managed::REQUEST_SCHEMA,"current_task":"two required checks","change_summary":"initial captured inputs",
        "definition":{"version":1,"frozen":{"source":[{"id":"whole","source":{"kind":"tree","path":".","exclude":["counter"]}}],
            "envelope":[file],"binary":[file]},
            "checks":(["C01","C02"].iter().map(|id| json!({"id":id,"acceptance":format!("requirement {id}"),
                "dependencies":[file],"command":{"program":"/bin/sh","args":["verify.sh",id],"cwd":".",
                    "environment":{"FAIL_FIRST":if fail {"1"}else{"0"}}},"environment_sensitive":false})).collect::<Vec<_>>())},
        "selections":(["C01","C02"].iter().map(|id| json!({"id":id,"action":{"kind":"execute"},"reason":"initial execution","reviewed_changes":[]})).collect::<Vec<_>>()),
        "execution_order":["C01","C02"]}).to_string()
}

fn fixture(parent: &Path, fail: bool) -> WaitingRecoveryFixture {
    seed_report_fixture_with_verification(
        parent,
        None,
        true,
        false,
        0,
        None,
        Some(&|root| request(root, fail)),
    )
}

fn argv(f: &WaitingRecoveryFixture, action: &str, check: &str) -> Vec<String> {
    let mut args = vec![
        action.into(),
        "--repo-root".into(),
        f.bootstrap_root.to_str().unwrap().into(),
        "--injection-record-id".into(),
        "cycle-1-c21-report-close-injection-8".into(),
    ];
    if action == "run" {
        args.extend(["--check-id".into(), check.into()]);
    } else {
        args.extend([
            "--scope".into(),
            "two required checks".into(),
            "--limitations".into(),
            "local fixture only".into(),
        ]);
    }
    args
}

fn call(
    f: &WaitingRecoveryFixture,
    args: &[String],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    with_test_hook_executable(&f.executable, || crate::verification_entrypoint::run(args))
}

fn instruction(records: &[StoredCanonicalSource]) -> CompleteDelegatedInjection {
    CompleteDelegatedInjection::decode(
        records
            .iter()
            .rev()
            .find(|r| r.source().kind() == CanonicalSourceKind::InjectionBundle)
            .unwrap()
            .source()
            .payload(),
    )
    .unwrap()
}

#[test]
fn case5_managed_result_input_errors_do_not_append_seal() {
    let directory = TestDirectory::new();
    let f = fixture(&directory.0, false);
    let original = c18_snapshot(&f.canonical);
    let mut blank = argv(&f, "result", "");
    blank[6] = " ".into();
    assert!(call(&f, &blank).is_err());
    let mut supplied = argv(&f, "result", "");
    supplied.extend(["--input-json".into(), "{}".into()]);
    assert!(call(&f, &supplied).is_err());
    assert_eq!(c18_snapshot(&f.canonical), original);
    assert!(!f.project_root.join("counter").exists());
}

#[test]
fn case2_actual_runner_race_retransmission_and_result_preserve_single_execution() {
    let directory = TestDirectory::new();
    let f = fixture(&directory.0, false);
    let args = argv(&f, "run", "C01");
    let outcomes = std::thread::scope(|scope| {
        let a = scope.spawn(|| call(&f, &args));
        let b = scope.spawn(|| call(&f, &args));
        [a.join().unwrap(), b.join().unwrap()]
    });
    // A racing request may see an in-progress claim, but cannot create a second child.
    assert!(outcomes.iter().any(Result::is_ok), "{outcomes:?}");
    call(&f, &args).unwrap();
    assert_eq!(fs::read_to_string(f.project_root.join("counter")).unwrap(), "C01\n");
    call(&f, &argv(&f, "run", "C02")).unwrap();
    call(&f, &argv(&f, "result", "")).unwrap();
    let (records, state) = c18_snapshot(&f.canonical);
    let injection = instruction(&records);
    let payload =
        managed::result(&injection, &records, "observed required checks", "no external coverage")
            .unwrap();
    let matrix = selective_verification::validate_return_with_records(
        &injection,
        payload.as_bytes(),
        &records,
    )
    .unwrap();
    assert_eq!(matrix.execution_summary().unwrap().executed, 2);
    assert_eq!(fs::read_to_string(f.project_root.join("counter")).unwrap(), "C01\nC02\n");
    assert!(selective_verification::validate_return(&injection, payload.as_bytes()).is_err());
    let forged = payload.replace("프로세스 종료: Some(0)", "description-only correction");
    assert!(
        selective_verification::validate_return_with_records(
            &injection,
            forged.as_bytes(),
            &records
        )
        .is_ok()
    );
    assert!(
        selective_verification::validate_return_with_records(
            &injection,
            payload.replace("CHECK\tC01\tPASS", "CHECK\tC01\tFAIL").as_bytes(),
            &records
        )
        .is_err()
    );
    assert!(DelegatedLifecycleService::project_snapshot(&records, state).is_ok());
    call(&f, &args).unwrap();
    assert_eq!(c18_snapshot(&f.canonical).0, records);
    let installed = ProjectCodexHookManager::new(&f.bootstrap_root)
        .unwrap()
        .resolve_dispatch_target()
        .unwrap()
        .executable_path()
        .to_path_buf();
    let status_argv = vec![
        installed.to_str().unwrap().into(),
        "cycle".into(),
        "status".into(),
        "--db".into(),
        f.canonical.to_str().unwrap().into(),
        "--cycle-id".into(),
        "cycle-1".into(),
    ];
    let response = case4_run_hook(
        &f,
        &installed,
        json!({"session_id":"session-old","turn_id":"turn-stage4-owner",
        "hook_event_name":"PreToolUse","tool_name":"Bash","tool_use_id":"case2-root-status","tool_input":{"command":encode_single_shell_command(&status_argv).unwrap()}}),
    );
    assert_ne!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    let response = case4_run_hook(
        &f,
        &installed,
        json!({"session_id":"session-old","turn_id":"turn-c21-report-close-child-8",
        "agent_id":"019f8575-4b98-74a3-a569-8a2d8f89b208","agent_type":"default","hook_event_name":"SubagentStop",
        "stop_hook_active":false,"last_assistant_message":payload}),
    );
    assert_eq!(response["continue"], false, "{response}");
    crate::canonical_cycle_entrypoint::run_protected(
        &[
            "judge".into(),
            "--db".into(),
            f.canonical.to_str().unwrap().into(),
            "--cycle-id".into(),
            "cycle-1".into(),
            "--record-id".into(),
            "case2-accepted".into(),
            "--kind".into(),
            "accepted-for-report".into(),
            "--rationale".into(),
            "reviewed actual execution receipts".into(),
        ],
        payload.into_bytes(),
    )
    .unwrap();
    let (accepted, _) = c18_snapshot(&f.canonical);
    let head = accepted.last().unwrap();
    let prefix =
        ody_application::services::canonical_evidence_service::CanonicalPrefixReadService::new(
            CanonicalEvidenceStoreFactory::new().open_read_only(&f.canonical).unwrap(),
        )
        .read_prefix("cycle-1", head.order(), head.source().record_id())
        .unwrap();
    let cutoff = ody_domain::project_history::CanonicalAnchorV1::new(
        head.source().record_id(),
        head.order().get(),
        head.source().envelope_hash(),
        head.after_state().digest(),
        1,
        prefix.digest(),
    )
    .unwrap();
    let reader =
        ody_report_runtime::project_cycle_catalog_reader::ProjectDevelopmentReportReader::open(
            &f.bootstrap_root,
            &f.project_root,
        )
        .unwrap();
    let frozen = reader
        .freeze_stage9_reporter_input(
            "cycle-1",
            &cutoff,
            ody_domain::canonical_delegation::Stage9ReporterContractVersion::V4,
        )
        .unwrap();
    assert!(frozen.serialized_handoff().contains("C01"));
}

#[test]
fn case2_first_fail_stops_following_start_and_format_correction_keeps_fail_unrun() {
    let directory = TestDirectory::new();
    let f = fixture(&directory.0, true);
    call(&f, &argv(&f, "run", "C01")).unwrap();
    assert!(
        call(&f, &argv(&f, "run", "C02"))
            .unwrap_err()
            .to_string()
            .contains("이전 검사 실패")
    );
    call(&f, &argv(&f, "result", "")).unwrap();
    let (records, _) = c18_snapshot(&f.canonical);
    let injection = instruction(&records);
    for scope in ["initial coverage", "corrected description"] {
        let payload = managed::result(&injection, &records, scope, "second check unrun").unwrap();
        assert!(payload.contains("CHECK\tC01\tFAIL\nCHECK\tC02\tUNRUN"));
    }
    assert_eq!(fs::read_to_string(f.project_root.join("counter")).unwrap(), "C01\n");
}

#[test]
fn case2_unknown_claim_is_query_only_and_does_not_spawn_or_expire() {
    let directory = TestDirectory::new();
    let f = fixture(&directory.0, false);
    let (records, state) = c18_snapshot(&f.canonical);
    let injection = instruction(&records);
    let owner = records.iter().find(|r| r.source().payload() == injection.encode()).unwrap();
    let binding =
        DelegatedLifecycleService::executing_code_binding(&records, owner.source().record_id())
            .unwrap();
    let service = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&f.canonical).unwrap(),
    );
    let before = ody_project_system::verification_inputs::capture(
        &f.project_root,
        &managed::definition(&injection).unwrap().unwrap(),
    )
    .unwrap();
    assert!(
        execution::append(
            &service,
            &records,
            state,
            owner,
            binding,
            "C01",
            Event::Reserved { before },
            "old-observed-time"
        )
        .unwrap()
    );
    for _ in 0..2 {
        call(&f, &argv(&f, "run", "C01")).unwrap();
    }
    assert!(!f.project_root.join("counter").exists());
    assert!(call(&f, &argv(&f, "run", "C02")).is_err());
    assert!(call(&f, &argv(&f, "result", "")).is_err());
    let (after, _) = c18_snapshot(&f.canonical);
    assert_eq!(after.len(), records.len() + 1);
    assert!(matches!(
        execution::status(&after, &execution::run_id(&injection, "C01")).unwrap().unwrap().event,
        Event::Reserved { .. }
    ));
}

#[test]
fn case2_hook_rejects_direct_or_wrapped_execution_and_keeps_scoped_reads() {
    let directory = TestDirectory::new();
    let f = fixture(&directory.0, false);
    let installed = ProjectCodexHookManager::new(&f.bootstrap_root)
        .unwrap()
        .resolve_dispatch_target()
        .unwrap()
        .executable_path()
        .to_path_buf();
    let mut run = vec![installed.to_str().unwrap().into(), "verification".into()];
    run.extend(argv(&f, "run", "C01"));
    for (command, allowed) in [
        ("/bin/sh verify.sh C01".into(), false),
        (
            "python3 -c 'import subprocess; subprocess.run([\"sh\",\"verify.sh\",\"C01\"])'".into(),
            false,
        ),
        ("rg --pre ./verify.sh x .".into(), false),
        ("cat verify.sh".into(), true),
        ("ps -p 1".into(), true),
        (encode_single_shell_command(&run).unwrap(), true),
        (format!("{} && /bin/sh verify.sh C01", encode_single_shell_command(&run).unwrap()), false),
    ] {
        let response = case4_run_hook(
            &f,
            &installed,
            json!({"session_id":"session-old","turn_id":"turn-c21-report-close-child-8",
            "agent_id":"019f8575-4b98-74a3-a569-8a2d8f89b208","agent_type":"default","hook_event_name":"PreToolUse",
            "tool_name":"Bash","cwd":f.project_root,"tool_use_id":"case2-boundary","tool_input":{"command":command}}),
        );
        assert_eq!(
            response["hookSpecificOutput"]["permissionDecision"] != "deny",
            allowed,
            "{command}: {response}"
        );
    }
    let position = run.iter().position(|s| s == "C01").unwrap();
    run[position] = "C02".into();
    for (agent, turn) in
        [(None, "turn-stage4-owner"), (Some("wrong-agent"), "turn-c21-report-close-child-8")]
    {
        let mut input = json!({"session_id":"session-old","turn_id":turn,"hook_event_name":"PreToolUse","tool_name":"Bash",
            "tool_use_id":"case2-wrong-actor","tool_input":{"command":encode_single_shell_command(&run).unwrap()}});
        if let Some(agent) = agent {
            input["agent_id"] = Value::from(agent);
        }
        let response = case4_run_hook(&f, &installed, input);
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    }
}

#[test]
#[cfg(unix)]
fn case2_runner_rejects_direct_write_before_claim_or_process_start() {
    use std::os::unix::fs::PermissionsExt;

    let directory = TestDirectory::new();
    let f = seed_report_fixture_with_verification(
        &directory.0,
        None,
        true,
        false,
        0,
        None,
        Some(&|root| {
            let mut raw: Value = serde_json::from_str(&request(root, false)).unwrap();
            // A local executable makes actual process starts observable without formatting
            // any real product or relying on the host's Cargo installation.
            let cargo = root.join("cargo");
            fs::write(&cargo, "#!/bin/sh\nprintf 'started\\n' >> counter\n").unwrap();
            fs::set_permissions(&cargo, fs::Permissions::from_mode(0o755)).unwrap();
            raw["definition"]["checks"][0]["command"]["program"] = json!("cargo");
            raw["definition"]["checks"][0]["command"]["args"] = json!(["fmt"]);
            raw.to_string()
        }),
    );
    let before = c18_snapshot(&f.canonical).0;
    let result = call(&f, &argv(&f, "run", "C01"));
    assert!(
        result.unwrap_err().to_string().contains("StageDisallowsProductEffect"),
        "a Stage 8 command with DirectWrite must be rejected by the existing authority gate"
    );
    assert!(!f.project_root.join("counter").exists(), "no process may start");
    assert!(before == c18_snapshot(&f.canonical).0, "denial must not consume a run claim");
}

#[test]
fn case2_changed_inputs_before_start_or_during_execution_never_become_pass() {
    let directory = TestDirectory::new();
    let f = fixture(&directory.0, false);
    fs::write(f.project_root.join("unexpected-source"), "new input").unwrap();
    assert!(call(&f, &argv(&f, "run", "C01")).is_err());
    assert!(!f.project_root.join("counter").exists());
    let directory = TestDirectory::new();
    let f = seed_report_fixture_with_verification(
        &directory.0,
        None,
        true,
        false,
        0,
        None,
        Some(&|root| {
            let raw = request(root, false);
            let mut script =
                fs::OpenOptions::new().append(true).open(root.join("verify.sh")).unwrap();
            writeln!(script, "printf 'changed source' > changed").unwrap();
            raw
        }),
    );
    call(&f, &argv(&f, "run", "C01")).unwrap();
    assert!(call(&f, &argv(&f, "run", "C02")).is_err());
    assert!(call(&f, &argv(&f, "result", "")).is_err());
    let (records, _) = c18_snapshot(&f.canonical);
    let injection = instruction(&records);
    let receipt =
        execution::status(&records, &execution::run_id(&injection, "C01")).unwrap().unwrap();
    assert!(matches!(receipt.event, Event::Finished { exit_code: Some(0), .. }));
    assert!(managed::result(&injection, &records, "checks", "source changed").is_err());
    assert_eq!(fs::read_to_string(f.project_root.join("counter")).unwrap(), "C01\n");
}

#[test]
fn case2_actual_spawn_failure_is_preserved_without_retrying_the_same_claim() {
    let directory = TestDirectory::new();
    let f = seed_report_fixture_with_verification(
        &directory.0,
        None,
        true,
        false,
        0,
        None,
        Some(&|root| {
            let mut raw: Value = serde_json::from_str(&request(root, false)).unwrap();
            raw["definition"]["checks"][0]["command"]["program"] = json!("verify.sh");
            raw.to_string()
        }),
    );
    assert!(call(&f, &argv(&f, "run", "C01")).is_err());
    call(&f, &argv(&f, "run", "C01")).unwrap();
    assert!(!f.project_root.join("counter").exists());
    call(&f, &argv(&f, "result", "")).unwrap();
    let (records, _) = c18_snapshot(&f.canonical);
    let injection = instruction(&records);
    assert!(matches!(
        execution::status(&records, &execution::run_id(&injection, "C01")).unwrap().unwrap().event,
        Event::NotStarted { .. }
    ));
    let payload =
        managed::result(&injection, &records, "no checks executed", "spawn failed").unwrap();
    assert!(payload.contains("CHECK\tC01\tUNRUN\nCHECK\tC02\tUNRUN"));
}

#[test]
fn case2_fresh_production_dispatch_blocks_reusable_execute_and_adopts_direct_pass() {
    let directory = TestDirectory::new();
    let f = seed_report_fixture_with_verification(
        &directory.0,
        None,
        true,
        false,
        0,
        None,
        Some(&|root| {
            let mut raw: Value = serde_json::from_str(&request(root, false)).unwrap();
            for (index, id, exit) in [(0, "C01", 0), (1, "C02", 7)] {
                fs::write(
                    root.join(format!("{id}.sh")),
                    format!("printf '{id}\\n' >> counter\nexit {exit}\n"),
                )
                .unwrap();
                raw["definition"]["checks"][index]["dependencies"][0]["source"]["path"] =
                    json!(format!("{id}.sh"));
                raw["definition"]["checks"][index]["command"]["args"] = json!([format!("{id}.sh")]);
            }
            raw["definition"]["frozen"]["envelope"] = json!([
            {"id":"C01","source":{"kind":"file","path":"C01.sh","allow_missing":false}},
            {"id":"C02","source":{"kind":"file","path":"C02.sh","allow_missing":false}}]);
            fs::write(root.join("request.json"), raw.to_string()).unwrap();
            raw.to_string()
        }),
    );
    call(&f, &argv(&f, "run", "C01")).unwrap();
    call(&f, &argv(&f, "run", "C02")).unwrap();
    call(&f, &argv(&f, "result", "")).unwrap();
    let (records, _) = c18_snapshot(&f.canonical);
    let original = instruction(&records);
    let payload = managed::result(&original, &records, "two checks", "second failed").unwrap();
    let installed = ProjectCodexHookManager::new(&f.bootstrap_root)
        .unwrap()
        .resolve_dispatch_target()
        .unwrap()
        .executable_path()
        .to_path_buf();
    let response = case4_run_hook(
        &f,
        &installed,
        json!({"session_id":"session-old","turn_id":"turn-c21-report-close-child-8",
        "agent_id":"019f8575-4b98-74a3-a569-8a2d8f89b208","agent_type":"default","hook_event_name":"SubagentStop",
        "stop_hook_active":false,"last_assistant_message":payload}),
    );
    assert_eq!(response["continue"], false, "{response}");
    let (returned, _) = c18_snapshot(&f.canonical);
    let origin = returned
        .iter()
        .rev()
        .find(|r| r.source().kind() == CanonicalSourceKind::AgentReturn)
        .unwrap();
    let reference = json!({"record_id":origin.source().record_id(),"order":origin.order().get(),
        "payload_sha256":origin.source().payload_hash().to_string(),"envelope_sha256":origin.source().envelope_hash().to_string()});
    crate::canonical_cycle_entrypoint::run_protected(
        &[
            "judge".into(),
            "--db".into(),
            f.canonical.to_str().unwrap().into(),
            "--cycle-id".into(),
            "cycle-1".into(),
            "--record-id".into(),
            "case2-retry".into(),
            "--kind".into(),
            "retry-test".into(),
            "--rationale".into(),
            "preserve PASS and retry corrected failing dependency".into(),
        ],
        payload.into_bytes(),
    )
    .unwrap();
    fs::write(f.project_root.join("C02.sh"), "printf 'C02\\n' >> counter\nexit 0\n").unwrap();
    let mut raw: Value =
        serde_json::from_str(&fs::read_to_string(f.project_root.join("request.json")).unwrap())
            .unwrap();
    let preflight = vec![
        "dispatch".into(),
        "--db".into(),
        f.canonical.to_str().unwrap().into(),
        "--cycle-id".into(),
        "cycle-1".into(),
        "--record-id".into(),
        "case2_next".into(),
        "--dispatch-id".into(),
        "dispatch-case2_next".into(),
        "--logical-agent-id".into(),
        "case2_next".into(),
    ];
    assert!(
        crate::canonical_cycle_entrypoint::validate_protected_input(
            &preflight,
            raw.to_string().as_bytes()
        )
        .unwrap_err()
        .to_string()
        .contains("재사용 가능한 PASS")
    );
    raw["selections"][0]["action"] = json!({"kind":"adopt","source":reference});
    raw["selections"][0]["reason"] =
        json!("C01 script and command unchanged; only C02 implementation changed");
    raw["execution_order"] = json!(["C02"]);
    let next = runtime_recovery::reserve_current(&f, "case2_next", &raw.to_string());
    runtime_recovery::finish_current_with_payload(
        &f,
        &next,
        "case2-next",
        || {
            let mut run = argv(&f, "run", "C02");
            run[4] = "case2_next".into();
            call(&f, &run).unwrap();
            let mut result = argv(&f, "result", "");
            result[4] = "case2_next".into();
            call(&f, &result).unwrap();
            let (records, _) = c18_snapshot(&f.canonical);
            let raw =
                managed::result(&next, &records, "adopt C01, execute C02", "local checks").unwrap();
            let summary = selective_verification::validate_return_with_records(
                &next,
                raw.as_bytes(),
                &records,
            )
            .unwrap()
            .execution_summary()
            .unwrap();
            assert_eq!((summary.executed, summary.adopted, summary.unrun), (1, 1, 0));
            raw
        },
        "accepted-for-report",
    );
    assert_eq!(fs::read_to_string(f.project_root.join("counter")).unwrap(), "C01\nC02\nC02\n");
}

#[test]
fn case2_late_non_start_fact_keeps_original_owner_after_reviewed_retry() {
    let directory = TestDirectory::new();
    let f = fixture(&directory.0, false);
    let (records, state) = c18_snapshot(&f.canonical);
    let injection = instruction(&records);
    let owner = records.iter().find(|r| r.source().payload() == injection.encode()).unwrap();
    let binding =
        DelegatedLifecycleService::executing_code_binding(&records, owner.source().record_id())
            .unwrap();
    let service = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&f.canonical).unwrap(),
    );
    let before = ody_project_system::verification_inputs::capture(
        &f.project_root,
        &managed::definition(&injection).unwrap().unwrap(),
    )
    .unwrap();
    execution::append(
        &service,
        &records,
        state,
        owner,
        binding,
        "C01",
        Event::Reserved { before },
        "claimed",
    )
    .unwrap();
    let raw = "interrupted before a structured result was received";
    let installed = ProjectCodexHookManager::new(&f.bootstrap_root)
        .unwrap()
        .resolve_dispatch_target()
        .unwrap()
        .executable_path()
        .to_path_buf();
    case4_run_hook(
        &f,
        &installed,
        json!({"session_id":"session-old","turn_id":"turn-c21-report-close-child-8",
        "agent_id":"019f8575-4b98-74a3-a569-8a2d8f89b208","agent_type":"default","hook_event_name":"SubagentStop",
        "stop_hook_active":false,"last_assistant_message":raw}),
    );
    crate::canonical_cycle_entrypoint::run_protected(
        &[
            "judge".into(),
            "--db".into(),
            f.canonical.to_str().unwrap().into(),
            "--cycle-id".into(),
            "cycle-1".into(),
            "--record-id".into(),
            "case2-uncertain-retry".into(),
            "--kind".into(),
            "retry-test".into(),
            "--rationale".into(),
            "review missing structured result; do not execute unresolved check".into(),
        ],
        raw.as_bytes().to_vec(),
    )
    .unwrap();
    let (retry, current) = c18_snapshot(&f.canonical);
    assert_ne!(state, current);
    assert!(execution::unresolved(&retry, "C01").unwrap().is_some());
    // This producer never called spawn. The late fact belongs to that original claim.
    execution::append(
        &service,
        &retry,
        current,
        owner,
        binding,
        "C01",
        Event::NotStarted { error: "producer never invoked spawn".into() },
        "late-observation",
    )
    .unwrap();
    let (after, replayed) = c18_snapshot(&f.canonical);
    assert_eq!(current, replayed);
    let actual = execution::decode(after.last().unwrap()).unwrap();
    assert_eq!(actual.injection_record_id, owner.source().record_id());
    assert_eq!(actual.binding_record_id, binding.source().record_id());
    assert_eq!(actual.run_id, execution::run_id(&injection, "C01"));
    assert!(execution::unresolved(&after, "C01").unwrap().is_none());
    assert!(!f.project_root.join("counter").exists());
}

#[test]
fn case2_missing_output_keeps_actual_failure_and_cannot_become_a_pass() {
    let directory = TestDirectory::new();
    let f = seed_report_fixture_with_verification(
        &directory.0,
        None,
        true,
        false,
        0,
        None,
        Some(&|root| {
            let mut raw: Value = serde_json::from_str(&request(root, false)).unwrap();
            let stdout = root
                .parent()
                .unwrap()
                .join(format!(
                    ".xavi/validation/cycle-1/stage8-attempt{}",
                    c18_snapshot(
                        &root.parent().unwrap().join(".xavi/cycles/cycle-1/canonical.sqlite3")
                    )
                    .1
                    .attempt()
                    .unwrap()
                    .sequence()
                ))
                .join(execution::output_names("C01")[0].clone());
            fs::write(root.join("verify.sh"), "/bin/rm -- \"$LOST_OUTPUT\"\nexit 7\n").unwrap();
            raw["definition"]["checks"][0]["command"]["environment"]["LOST_OUTPUT"] = json!(stdout);
            raw.to_string()
        }),
    );
    call(&f, &argv(&f, "run", "C01")).unwrap();
    let (records, _) = c18_snapshot(&f.canonical);
    let injection = instruction(&records);
    let actual =
        execution::status(&records, &execution::run_id(&injection, "C01")).unwrap().unwrap();
    assert!(matches!(actual.event, Event::Finished { exit_code: Some(7), error: Some(_), .. }));
    assert!(call(&f, &argv(&f, "run", "C02")).is_err());
    call(&f, &argv(&f, "result", "")).unwrap();
    let (sealed, _) = c18_snapshot(&f.canonical);
    let payload =
        managed::result(&injection, &sealed, "first check failed", "stdout unavailable").unwrap();
    assert!(payload.contains("CHECK\tC01\tFAIL\nCHECK\tC02\tUNRUN"));
    assert!(payload.contains("실제 출력을 사용할 수 없음"));
    call(&f, &argv(&f, "run", "C01")).unwrap();
    assert!(sealed == c18_snapshot(&f.canonical).0, "query must not append or start again");
}
