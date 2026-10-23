use super::*;
use ody_application::services::code_change_evidence::{self, FileMeaning, SnapshotFile};
use serde_json::{Value, json};

#[test]
fn case4_capture_intent_checks_existence_and_preserves_first_bytes() {
    use ody_project_system::code_snapshot::{capture_before, CaptureRequest};
    let directory = TestDirectory::new();
    let root = directory.0.canonicalize().unwrap();
    fs::write(root.join("old"), b"original\r\n").unwrap();
    fs::write(root.join("empty"), b"").unwrap();
    fs::create_dir(root.join("project")).unwrap();
    fs::write(root.join("project/real"), b"nested").unwrap();
    let parse = |value: Value| serde_json::from_value::<Vec<CaptureRequest>>(value).unwrap();
    for bad in [json!(["project/old"]), json!([{"path":"missing","intent":"modify"}]),
        json!([{"path":"missing","intent":"delete"}]), json!([{"path":"old","intent":"create"}]),
        json!(["old","old"]), json!([])] {
        assert!(capture_before(&root, &parse(bad.clone()), &[]).is_err(), "{bad}");
    }
    let requests = parse(json!([{"path":"old","intent":"modify"}, {"path":"empty","intent":"delete"},
        {"path":"new","intent":"create"}, "project/real"]));
    let first = capture_before(&root, &requests, &[]).unwrap();
    assert_eq!(first[0].bytes().unwrap(), Some(b"original\r\n".to_vec()));
    assert_eq!(first[1].bytes().unwrap(), Some(vec![]));
    assert_eq!(first[2].bytes().unwrap(), None);
    assert_eq!(first[3].path, "project/real");
    fs::write(root.join("old"), b"changed").unwrap();
    fs::remove_file(root.join("empty")).unwrap();
    fs::write(root.join("new"), b"created").unwrap();
    assert_eq!(capture_before(&root, &requests, &first).unwrap(), first);
    assert!(serde_json::from_value::<Vec<CaptureRequest>>(json!([{"path":"old","intent":"modify","extra":true}])).is_err());
}

#[test]
fn case4_explicit_write_paths_follow_actual_cwd_without_read_or_payload_false_positives() {
    use ody_project_system::codex_hook::product_effect::explicit_code_write_paths;
    let directory = TestDirectory::new();
    let root = directory.0.canonicalize().unwrap();
    let project = root.join("project");
    fs::create_dir_all(project.join("sub")).unwrap();
    let shell = |command: String| CodexHookInput::parse(&json!({
        "session_id":"s", "turn_id":"t", "cwd":root, "hook_event_name":"PreToolUse",
        "tool_name":"Bash", "tool_use_id":"paths", "tool_input":{"command":command,"workdir":project}
    }).to_string()).unwrap();
    for (command, expected) in [
        ("printf 'text > fake'", vec![]), ("cat < input", vec![]),
        ("printf x > 'sub/file name' 2>&1", vec!["sub/file name"]),
        ("cd -- sub && printf x > file", vec!["sub/file"]),
        ("cd -- sub > before-cd && printf x > after-cd", vec!["before-cd", "sub/after-cd"]),
        ("git -C sub diff > outer", vec!["outer"]),
        ("sh -c 'printf x > sub/file'", vec!["sub/file"]),
        ("tee -a sub/file", vec!["sub/file"]), ("rm -f sub/file", vec!["sub/file"]),
        ("cp source sub", vec!["sub/source"]), ("mv source sub", vec!["source", "sub/source"]),
        ("python3 -c 'print(\"data/path\")'", vec![]),
        ("cd $READ_DIR && cat input", vec![]),
    ] {
        let found = explicit_code_write_paths(&shell(command.into()), &root, &project).unwrap();
        assert_eq!(found, expected.into_iter().map(str::to_owned).collect(), "{command}");
    }
    assert!(explicit_code_write_paths(&shell("printf x > $TARGET".into()), &root, &project).is_err());
    assert!(explicit_code_write_paths(&shell("cd $WRITE_DIR && printf x > file".into()), &root, &project).is_err());
    let patch = CodexHookInput::parse(&json!({"session_id":"s","turn_id":"t","cwd":root,
        "hook_event_name":"PreToolUse","tool_name":"apply_patch","tool_use_id":"p",
        "tool_input":{"input":"*** Begin Patch\n*** Update File: project/source\n*** Move to: project/sub/dest\n@@\n-old\n+new\n*** End Patch"}
    }).to_string()).unwrap();
    assert_eq!(explicit_code_write_paths(&patch, &root, &project).unwrap(),
        ["source".into(), "sub/dest".into()].into_iter().collect());
    let write = CodexHookInput::parse(&json!({"session_id":"s","turn_id":"t","cwd":project,
        "hook_event_name":"PreToolUse","tool_name":"Write","tool_use_id":"w",
        "tool_input":{"file_path":"sub/explicit","content":"data/only"}}).to_string()).unwrap();
    assert_eq!(explicit_code_write_paths(&write, &root, &project).unwrap(), ["sub/explicit".into()].into_iter().collect());
    #[cfg(unix)] {
        fs::write(project.join("original"), b"original").unwrap();
        std::os::unix::fs::symlink(project.join("original"), project.join("alias")).unwrap();
        assert!(explicit_code_write_paths(&shell("printf x > alias".into()), &root, &project).is_err());
        assert!(explicit_code_write_paths(&shell("cp original alias".into()), &root, &project).is_err());
        assert_eq!(explicit_code_write_paths(&shell("cp alias sub".into()), &root, &project).unwrap(),
            ["sub/alias".into()].into_iter().collect());
    }
}

#[test]
fn case4_current_v3_edit_requires_exact_capture_and_keeps_create_delete_and_start_binding() {
    for stage in [CanonicalStage::Implementation, CanonicalStage::Correction] {
        let directory = TestDirectory::new();
        let fixture = seed_report_fixture_with_start_order(&directory.0, None, false, false,
            if stage == CanonicalStage::Implementation { 1 } else { 3 }, Some(stage));
        let installed = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap()
            .resolve_dispatch_target().unwrap().executable_path().to_path_buf();
        let (records, state) = c18_snapshot(&fixture.canonical);
        let view = DelegatedLifecycleService::project_snapshot(&records, state).unwrap();
        let injection = records.iter().rev().find(|r| r.source().kind() == CanonicalSourceKind::InjectionBundle).unwrap();
        let binding = DelegatedLifecycleService::executing_code_binding(&records, injection.source().record_id()).unwrap();
        let mut argv = vec!["capture".into(), "--repo-root".into(), fixture.bootstrap_root.to_string_lossy().into_owned(),
            "--injection-record-id".into(), injection.source().record_id().into(), "--input-json".into(), String::new()];
        fs::write(fixture.project_root.join("code.txt"), b"user original\n").unwrap();
        fs::write(fixture.project_root.join("delete.txt"), b"").unwrap();
        argv[6] = json!([{"path":"project/code.txt","intent":"modify"}]).to_string();
        let error = with_test_hook_executable(&installed, || crate::code_evidence_entrypoint::run(&argv)).unwrap_err().to_string();
        assert!(error.contains("exists=false") && error.contains("project/code.txt"), "{error}");
        assert_eq!(c18_snapshot(&fixture.canonical).0, records);
        // A legitimate absence at another path must never authorize editing this existing file.
        argv[6] = json!([{"path":"project/code.txt","intent":"create"}]).to_string();
        with_test_hook_executable(&installed, || crate::code_evidence_entrypoint::run(&argv)).unwrap();
        let event = |name: &str, tool: &str, input: Value| json!({
            "session_id":binding.source().runtime().runtime_session_ref().value().unwrap(),
            "turn_id":binding.source().runtime().runtime_turn_ref().value().unwrap(),
            "agent_id":view.runtime_agent_id().unwrap(), "agent_type":"default", "cwd":fixture.bootstrap_root,
            "hook_event_name":"PreToolUse", "tool_name":tool,"tool_use_id":name,"tool_input":input});
        let patch = "*** Begin Patch\n*** Update File: project/code.txt\n@@\n-user original\n+changed\n*** Add File: project/new.txt\n+new\n*** Delete File: project/delete.txt\n*** End Patch";
        let before_denial = c18_snapshot(&fixture.canonical).0;
        let response = case4_run_hook(&fixture, &installed, event("uncaptured", "apply_patch", json!({"input":patch})));
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
        assert!(response.to_string().contains("code.txt"));
        assert_eq!(fs::read(fixture.project_root.join("code.txt")).unwrap(), b"user original\n");
        assert_eq!(c18_snapshot(&fixture.canonical).0, before_denial);
        argv[6] = json!([{"path":"code.txt","intent":"modify"},{"path":"new.txt","intent":"create"},
            {"path":"delete.txt","intent":"delete"}]).to_string();
        with_test_hook_executable(&installed, || crate::code_evidence_entrypoint::run(&argv)).unwrap();
        let response = case4_run_hook(&fixture, &installed, event("captured", "apply_patch", json!({"input":patch})));
        assert_ne!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
        for (name, path, denied) in [("known-output", "code.txt", false), ("missing-output", "other.txt", true)] {
            let response = case4_run_hook(&fixture, &installed, event(name, "Bash",
                json!({"command":format!("printf changed > {path}"), "workdir":fixture.project_root})));
            assert_eq!(response["hookSpecificOutput"]["permissionDecision"] == "deny", denied, "{response}");
        }
        fs::write(fixture.project_root.join("code.txt"), b"changed\n").unwrap();
        fs::write(fixture.project_root.join("new.txt"), b"new\n").unwrap();
        fs::remove_file(fixture.project_root.join("delete.txt")).unwrap();
        let captured = c18_snapshot(&fixture.canonical).0;
        with_test_hook_executable(&installed, || crate::code_evidence_entrypoint::run(&argv)).unwrap();
        assert_eq!(c18_snapshot(&fixture.canonical).0, captured);
        let (first, _) = code_change_evidence::before_files(&captured, injection.source().record_id(), binding.source().record_id()).unwrap();
        assert_eq!(first.iter().find(|f| f.path == "code.txt").unwrap().bytes().unwrap(), Some(b"user original\n".to_vec()));
        argv[0] = "seal".into();
        argv[6] = json!([{"path":"code.txt","reason":"edit"}, {"path":"new.txt","reason":"create"},
            {"path":"delete.txt","reason":"delete"}]).to_string();
        with_test_hook_executable(&installed, || crate::code_evidence_entrypoint::run(&argv)).unwrap();
        let sealed = c18_snapshot(&fixture.canonical).0;
        for (path, kind) in [("code.txt","modified"),("new.txt","added"),("delete.txt","deleted")] {
            let value = code_change_evidence::read(sealed.last().unwrap(), Some(path)).unwrap();
            assert_eq!(value["change_kind"], kind);
        }
    }
}

pub(super) fn seed_return(fixture: &WaitingRecoveryFixture, stage: CanonicalStage) -> String {
    let (records, state) = c18_snapshot(&fixture.canonical);
    let injection = records
        .iter()
        .rev()
        .find(|r| r.source().kind() == CanonicalSourceKind::InjectionBundle)
        .unwrap();
    let binding = records
        .iter()
        .rev()
        .find(|r| r.source().kind() == CanonicalSourceKind::RuntimeIdentityBinding)
        .unwrap();
    let evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&fixture.canonical).unwrap(),
    );
    if stage == CanonicalStage::Implementation {
        fs::write(fixture.project_root.join("code.txt"), b"before implementation\n").unwrap();
    }
    let files =
        ody_project_system::code_snapshot::capture(&fixture.project_root, &["code.txt".into()])
            .unwrap();
    code_change_evidence::append(
        &evidence, &records, state, injection, binding, files, None, "capture",
    )
    .unwrap();
    if stage == CanonicalStage::Implementation {
        fs::write(
            fixture.project_root.join("code.txt"),
            (0..3000).map(|n| format!("actual code {n}: 한국어\n")).collect::<String>(),
        )
        .unwrap();
    }
    let (rows, _) = c18_snapshot(&fixture.canonical);
    let files =
        ody_project_system::code_snapshot::capture(&fixture.project_root, &["code.txt".into()])
            .unwrap();
    let meaning = if stage == CanonicalStage::Implementation {
        vec![FileMeaning {
            path: "code.txt".into(),
            reason: "implement approved change".into(),
            language: None,
        }]
    } else {
        vec![]
    };
    code_change_evidence::append(
        &evidence,
        &rows,
        state,
        injection,
        binding,
        files,
        Some(meaning),
        "seal",
    )
    .unwrap()
}

#[test]
fn case12_reference_resolves_in_stage9_input_without_snapshot_body_duplication() {
    use ody_domain::canonical_delegation::Stage9ReporterContractVersion;
    use ody_domain::project_history::CanonicalAnchorV1;
    use ody_report_runtime::project_cycle_catalog_reader::ProjectDevelopmentReportReader;
    let directory = TestDirectory::new();
    let fixture = seed_report_fixture_until_with_code(&directory.0, None, false, false, 2);
    let (records, _) = c18_snapshot(&fixture.canonical);
    let last = records.last().unwrap();
    let prefix =
        ody_application::services::canonical_evidence_service::CanonicalPrefixReadService::new(
            CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
        )
        .read_prefix("cycle-1", last.order(), last.source().record_id())
        .unwrap();
    let cutoff = CanonicalAnchorV1::new(
        last.source().record_id(),
        last.order().get(),
        last.source().envelope_hash(),
        last.after_state().digest(),
        1,
        prefix.digest(),
    )
    .unwrap();
    let reader =
        ProjectDevelopmentReportReader::open(&fixture.bootstrap_root, &fixture.project_root)
            .unwrap();
    let detailed = reader
        .freeze_stage9_reporter_input("cycle-1", &cutoff, Stage9ReporterContractVersion::V3)
        .unwrap();
    let compact = reader
        .freeze_stage9_reporter_input("cycle-1", &cutoff, Stage9ReporterContractVersion::V4)
        .unwrap();
    assert!(detailed.serialized_handoff().contains("actual code 2999"));
    assert!(compact.serialized_handoff().contains("implement approved change"));
    assert!(!compact.serialized_handoff().contains("actual code 2999"));
    assert!(!detailed.serialized_handoff().contains("bytes_hex"));
    assert!(!compact.serialized_handoff().contains("bytes_hex"));
    assert!(compact.serialized_handoff().len() < detailed.serialized_handoff().len() / 2);
}

#[test]
fn case12_official_capture_cli_checks_actual_actor_and_first_before() {
    let directory = TestDirectory::new();
    let fixture = seed_report_fixture_until_with_code(&directory.0, None, false, false, 1);
    let installed = ProjectCodexHookManager::new(&fixture.bootstrap_root)
        .unwrap()
        .resolve_dispatch_target()
        .unwrap()
        .executable_path()
        .to_path_buf();
    let (records, _) = c18_snapshot(&fixture.canonical);
    let injection = records
        .iter()
        .rev()
        .find(|r| r.source().kind() == CanonicalSourceKind::InjectionBundle)
        .unwrap();
    let mut argv = vec![
        installed.to_str().unwrap().into(),
        "code-evidence".into(),
        "capture".into(),
        "--repo-root".into(),
        fixture.bootstrap_root.to_str().unwrap().into(),
        "--injection-record-id".into(),
        injection.source().record_id().into(),
        "--input-json".into(),
        "[\"code.txt\"]".into(),
    ];
    fs::write(fixture.project_root.join("code.txt"), b"original user work\n").unwrap();
    for (agent, turn, allowed) in [
        (None, "turn-stage4-owner", false),
        (Some("wrong-agent"), "turn-c21-report-close-child-5", false),
        (Some("019f8575-4b98-74a3-a569-8a2d8f89b205"), "turn-c21-report-close-child-5", true),
    ] {
        let mut input = json!({"session_id":"session-old","turn_id":turn,"hook_event_name":"PreToolUse","tool_name":"Bash",
            "tool_use_id":format!("capture-{}",agent.unwrap_or("root")),"tool_input":{"command":encode_single_shell_command(&argv).unwrap()}});
        if let Some(agent) = agent {
            input["agent_id"] = json!(agent);
            input["agent_type"] = json!("default");
        }
        let response = case4_run_hook(&fixture, &installed, input);
        assert_eq!(
            response["hookSpecificOutput"]["permissionDecision"] == "deny",
            !allowed,
            "{response}"
        );
    }
    with_test_hook_executable(&installed, || crate::code_evidence_entrypoint::run(&argv[2..]))
        .unwrap();
    let (captured, _) = c18_snapshot(&fixture.canonical);
    assert_eq!(captured.len(), records.len() + 1);
    fs::write(fixture.project_root.join("code.txt"), b"later edit\n").unwrap();
    with_test_hook_executable(&installed, || crate::code_evidence_entrypoint::run(&argv[2..]))
        .unwrap();
    assert_eq!(c18_snapshot(&fixture.canonical).0.len(), captured.len());
    argv[2] = "seal".into();
    argv[8] = "[{\"path\":\"code.txt\",\"reason\":\"fix\",\"language\":null}]".into();
    with_test_hook_executable(&installed, || crate::code_evidence_entrypoint::run(&argv[2..]))
        .unwrap();
    let (sealed, _) = c18_snapshot(&fixture.canonical);
    let first = code_change_evidence::read(sealed.last().unwrap(), Some("code.txt")).unwrap();
    assert_eq!(
        first["before_sha256"],
        Sha256Digest::of_payload(b"original user work\n").to_string()
    );
    fs::write(fixture.project_root.join("code.txt"), b"cumulative edit\n").unwrap();
    with_test_hook_executable(&installed, || crate::code_evidence_entrypoint::run(&argv[2..]))
        .unwrap();
    let (again, _) = c18_snapshot(&fixture.canonical);
    let cumulative = code_change_evidence::read(again.last().unwrap(), Some("code.txt")).unwrap();
    assert_eq!(cumulative["before_sha256"], first["before_sha256"]);
    assert_eq!(
        cumulative["after_sha256"],
        Sha256Digest::of_payload(b"cumulative edit\n").to_string()
    );
}

#[test]
fn case12_canonical_capture_seal_reference_acceptance_and_selective_read() {
    let directory = TestDirectory::new();
    let fixture = seed_report_fixture_until_with_code(&directory.0, None, false, false, 1);
    let (records, state) = c18_snapshot(&fixture.canonical);
    let injection_record = records
        .iter()
        .rev()
        .find(|r| r.source().kind() == CanonicalSourceKind::InjectionBundle)
        .unwrap();
    let injection =
        CompleteDelegatedInjection::decode(injection_record.source().payload()).unwrap();
    let binding = records
        .iter()
        .rev()
        .find(|r| r.source().kind() == CanonicalSourceKind::RuntimeIdentityBinding)
        .unwrap();
    let evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&fixture.canonical).unwrap(),
    );
    let path = fixture.project_root.join("code.txt");
    let old = b"user's pre-existing work\nold\n";
    fs::write(&path, old).unwrap();
    let captured =
        ody_project_system::code_snapshot::capture(&fixture.project_root, &["code.txt".into()])
            .unwrap();
    code_change_evidence::append(
        &evidence,
        &records,
        state,
        injection_record,
        binding,
        captured,
        None,
        "capture",
    )
    .unwrap();
    let new = (0..12000).map(|n| format!("new {n}: implementation\n")).collect::<String>();
    fs::write(&path, &new).unwrap();
    let (records, readback) = c18_snapshot(&fixture.canonical);
    assert_eq!(state, readback);
    let meanings = vec![FileMeaning {
        path: "code.txt".into(),
        reason: "retain complete large diff".into(),
        language: Some("text".into()),
    }];
    let after =
        ody_project_system::code_snapshot::capture(&fixture.project_root, &["code.txt".into()])
            .unwrap();
    let returned = code_change_evidence::append(
        &evidence,
        &records,
        state,
        injection_record,
        binding,
        after.clone(),
        Some(meanings.clone()),
        "seal",
    )
    .unwrap();
    assert!(returned.len() < 1200);
    let (sealed, _) = c18_snapshot(&fixture.canonical);
    let artifact = sealed.last().unwrap();
    assert!(artifact.source().payload().len() > 205_000);
    assert_eq!(
        code_change_evidence::append(
            &evidence,
            &sealed,
            state,
            injection_record,
            binding,
            after,
            Some(meanings),
            "replay"
        )
        .unwrap(),
        returned
    );
    assert_eq!(c18_snapshot(&fixture.canonical).0.len(), sealed.len());
    let read = code_change_evidence::read(artifact, Some("code.txt")).unwrap();
    assert!(read["diff_unavailable_reason"].is_null());
    assert_eq!(read["before_sha256"], Sha256Digest::of_payload(old).to_string());
    assert!(
        code_change_evidence::read(artifact, None).unwrap()["changes"]["files"][0]
            .get("hunks")
            .is_none()
    );
    assert!(code_change_evidence::read(artifact, Some("../other")).is_err());
    let return_source = c21_report_close_source(
        "case12-return",
        CanonicalStage::Implementation,
        CanonicalRole::Codegen,
        CanonicalSourceKind::AgentReturn,
        binding.source().runtime().clone(),
        vec![injection_record.source().record_id().into(), binding.source().record_id().into()],
        returned.as_bytes().to_vec(),
    );
    let delegated = DelegatedLifecycleService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&fixture.canonical).unwrap(),
    );
    let received =
        delegated.receive_return(state, sealed.len() as u64, return_source.clone()).unwrap();
    let (records, _) = c18_snapshot(&fixture.canonical);
    let reference = ReportEvidenceReference::new(
        received.receipt().order(),
        return_source.record_id(),
        return_source.source_ref(),
        return_source.payload_hash(),
    )
    .unwrap();
    let typed = code_change_evidence::decode_return(
        &injection,
        &records.iter().collect::<Vec<_>>(),
        returned.as_bytes(),
        reference.clone(),
    )
    .unwrap();
    assert_eq!(typed.files().len(), 1);
    assert!(!typed.files()[0].hunks().is_empty());
    for bad in [
        returned.replace(&artifact.source().payload_hash().to_string(), &"0".repeat(64)),
        returned.replace(artifact.source().record_id(), "missing"),
    ] {
        assert!(
            code_change_evidence::decode_return(
                &injection,
                &records.iter().collect::<Vec<_>>(),
                bad.as_bytes(),
                reference.clone()
            )
            .is_err()
        );
    }
    // A reference needs both the exact original return and an artifact before its cutoff.
    for missing in [artifact.source().record_id(), return_source.record_id()] {
        let prefix =
            records.iter().filter(|r| r.source().record_id() != missing).collect::<Vec<_>>();
        assert!(
            code_change_evidence::decode_return(
                &injection,
                &prefix,
                returned.as_bytes(),
                reference.clone()
            )
            .is_err()
        );
    }
    use ody_domain::canonical_delegation::followup::{
        DelegatedFollowupEvent as Event, DelegatedFollowupEvidenceV1,
    };
    let append_followup = |source: CanonicalSourceEnvelope, event| {
        let (rows, current) = c18_snapshot(&fixture.canonical);
        let data = DelegatedFollowupEvidenceV1 {
            injection_id: injection_record.source().record_id().into(),
            predecessor_record_id: return_source.record_id().into(),
            attempt_sequence: injection.attempt().sequence(),
            source_payload_hash: source.payload_hash(),
            event,
        };
        delegated.append_followup(current, rows.len() as u64, source, data).unwrap();
    };
    let review = c21_report_close_source("case12-followup-review", CanonicalStage::Implementation,
        CanonicalRole::Orchestra, CanonicalSourceKind::OrchestraJudgment, c18_root_runtime(),
        vec![return_source.record_id().into()],
        br#"{"summary":"reviewed stored code","rationale":"correct one line","instruction":"make the same assignment correction"}"#.to_vec());
    append_followup(
        review,
        Event::Review {
            summary: "reviewed stored code".into(),
            rationale: "correct one line".into(),
            instruction: "make the same assignment correction".into(),
        },
    );
    append_followup(
        c21_report_close_source(
            "case12-followup-pre",
            CanonicalStage::Implementation,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::RuntimeBoundary,
            c18_root_runtime(),
            vec!["case12-followup-review".into()],
            b"observed followup call".to_vec(),
        ),
        Event::Pre {
            review_id: "case12-followup-review".into(),
            call_id: "case12-followup-call".into(),
            target: binding.source().runtime().runtime_agent_id().value().unwrap().into(),
        },
    );
    let installed = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap()
        .resolve_dispatch_target().unwrap().executable_path().to_path_buf();
    let followup_patch = json!({"session_id":"session-old", "turn_id":"case12-followup-turn",
        "agent_id":binding.source().runtime().runtime_agent_id().value().unwrap(), "agent_type":"default",
        "cwd":fixture.project_root, "hook_event_name":"PreToolUse", "tool_name":"apply_patch",
        "tool_use_id":"case4-followup-write", "tool_input":{"input":"*** Begin Patch\n*** Update File: code.txt\n@@\n-old\n+new\n*** End Patch"}});
    let response = case4_run_hook(&fixture, &installed, followup_patch);
    assert_ne!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    let (rows, _) = c18_snapshot(&fixture.canonical);
    let final_bytes = b"corrected in the same attempt\n";
    let revised = code_change_evidence::append(
        &evidence,
        &rows,
        state,
        injection_record,
        binding,
        vec![SnapshotFile::new("code.txt".into(), Some(final_bytes)).unwrap()],
        Some(vec![FileMeaning {
            path: "code.txt".into(),
            reason: "correct reviewed implementation".into(),
            language: None,
        }]),
        "followup-seal",
    )
    .unwrap();
    let (rows, _) = c18_snapshot(&fixture.canonical);
    let final_artifact = rows.last().unwrap();
    assert_eq!(
        code_change_evidence::read(final_artifact, Some("code.txt")).unwrap()["before_sha256"],
        Sha256Digest::of_payload(old).to_string()
    );
    append_followup(
        c21_report_close_source(
            "case12-followup-post",
            CanonicalStage::Implementation,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::RuntimeBoundary,
            c18_root_runtime(),
            vec!["case12-followup-pre".into()],
            b"successful receipt".to_vec(),
        ),
        Event::Post {
            pre_id: "case12-followup-pre".into(),
            call_id: "case12-followup-call".into(),
            failed: false,
        },
    );
    let followup_return = c21_report_close_source(
        "case12-followup-return",
        CanonicalStage::Implementation,
        CanonicalRole::Codegen,
        CanonicalSourceKind::RuntimeBoundary,
        c21_report_close_child_runtime(
            injection.logical_agent_id(),
            "case12-followup-turn",
            binding.source().runtime().runtime_agent_id().value().unwrap(),
        ),
        vec![injection_record.source().record_id().into(), "case12-followup-pre".into()],
        revised.as_bytes().to_vec(),
    );
    append_followup(
        followup_return.clone(),
        Event::Returned { pre_id: "case12-followup-pre".into() },
    );
    let (records, _) = c18_snapshot(&fixture.canonical);
    let latest = records.last().unwrap();
    let followup_reference = ReportEvidenceReference::new(
        latest.order(),
        followup_return.record_id(),
        followup_return.source_ref(),
        followup_return.payload_hash(),
    )
    .unwrap();
    let resolved = code_change_evidence::decode_return(
        &injection,
        &records.iter().collect::<Vec<_>>(),
        revised.as_bytes(),
        followup_reference,
    )
    .unwrap();
    assert_eq!(resolved.files().len(), 1);
    // A later seal must not invalidate the earlier return's own historical cutoff.
    assert!(
        code_change_evidence::decode_return(
            &injection,
            &records.iter().collect::<Vec<_>>(),
            returned.as_bytes(),
            reference
        )
        .is_ok()
    );
    let contract = NextOperationService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    assert_eq!(contract.operation(), Some(NextOperation::SubmitJudgment));
    let source = c21_report_close_source(
        "case12-accepted",
        CanonicalStage::Implementation,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraJudgment,
        c18_root_runtime(),
        vec!["case12-followup-return".into()],
        b"reviewed actual stored code".to_vec(),
    );
    let accepted = delegated
        .judge_result(
            state,
            records.len() as u64,
            source,
            JudgmentKind::AcceptedForReview,
            "reviewed actual stored code",
            NextDecision::Enter(CanonicalStage::Review),
        )
        .unwrap();
    assert_eq!(c18_snapshot(&fixture.canonical).1, accepted.transition().next_state());
}

#[test]
fn case15_start_first_code_capture_seal_and_return_keep_exact_binding() {
    for stage in [CanonicalStage::Implementation, CanonicalStage::Correction] {
        let directory = TestDirectory::new();
        let fixture = seed_report_fixture_with_start_order(&directory.0, None, false, false,
            if stage == CanonicalStage::Implementation { 1 } else { 3 }, Some(stage));
        let installed = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap()
            .resolve_dispatch_target().unwrap().executable_path().to_path_buf();
        let (records, state) = c18_snapshot(&fixture.canonical);
        let view = DelegatedLifecycleService::project_snapshot(&records, state).unwrap();
        let injection = view.injection().unwrap();
        let injection_record = records.iter().rev()
            .find(|r| r.source().kind() == CanonicalSourceKind::InjectionBundle).unwrap();
        let id = injection_record.source().record_id();
        let binding = DelegatedLifecycleService::executing_code_binding(&records, id).unwrap();
        assert_eq!(binding.source().kind(), CanonicalSourceKind::RuntimeBoundary);
        assert!(DelegatedLifecycleService::executing_code_binding(&records, "other-injection").is_err());
        let path = fixture.project_root.join("code.txt");
        let before = fs::read(&path).unwrap_or_else(|_| b"original user work\n".to_vec());
        fs::write(&path, &before).unwrap();
        let argv = vec!["capture".into(), "--repo-root".into(),
            fixture.bootstrap_root.to_string_lossy().into_owned(),
            "--injection-record-id".into(), id.into(), "--input-json".into(),
            "[\"code.txt\"]".into()];
        with_test_hook_executable(&installed, || crate::code_evidence_entrypoint::run(&argv)).unwrap();
        fs::write(&path, b"approved change\n").unwrap();
        let count = c18_snapshot(&fixture.canonical).0.len();
        with_test_hook_executable(&installed, || crate::code_evidence_entrypoint::run(&argv)).unwrap();
        let (captured, _) = c18_snapshot(&fixture.canonical);
        assert_eq!(captured.len(), count);
        let first = code_change_evidence::before_files(&captured, id, binding.source().record_id()).unwrap();
        assert_eq!(first.0[0].bytes().unwrap().unwrap(), before);
        let files = ody_project_system::code_snapshot::capture(&fixture.project_root, &["code.txt".into()]).unwrap();
        let meanings = vec![FileMeaning { path:"code.txt".into(), reason:"approved change".into(), language:None }];
        let evidence = CanonicalEvidenceService::new(CanonicalEvidenceStoreFactory.open_existing(&fixture.canonical).unwrap());
        let short = code_change_evidence::append(&evidence, &captured, state,
            injection_record, binding, files, Some(meanings), "seal-start-first").unwrap();
        let (sealed, _) = c18_snapshot(&fixture.canonical);
        let source = c21_report_close_source("start-first-code-return", stage, CanonicalRole::Codegen,
            CanonicalSourceKind::AgentReturn, binding.source().runtime().clone(),
            vec![id.into(), binding.source().record_id().into()], short.as_bytes().to_vec());
        let returned = DelegatedLifecycleService::new(CanonicalEvidenceStoreFactory.open_existing(&fixture.canonical).unwrap())
            .receive_return(state, sealed.len() as u64, source.clone()).unwrap();
        let (rows, _) = c18_snapshot(&fixture.canonical);
        let reference = ReportEvidenceReference::new(returned.receipt().order(), source.record_id(),
            source.source_ref(), source.payload_hash()).unwrap();
        code_change_evidence::decode_return(injection, &rows.iter().collect::<Vec<_>>(), short.as_bytes(), reference).unwrap();
        assert!(DelegatedLifecycleService::executing_code_binding(&rows, id).is_err());
        let (judgment, next) = if stage == CanonicalStage::Implementation {
            (JudgmentKind::AcceptedForReview, CanonicalStage::Review)
        } else { (JudgmentKind::AcceptedForTest, CanonicalStage::Verification) };
        let source = c21_report_close_source("start-first-code-judgment", stage, CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraJudgment, c18_root_runtime(),
            vec!["start-first-code-return".into()], b"reviewed exact stored change".to_vec());
        let accepted = DelegatedLifecycleService::new(CanonicalEvidenceStoreFactory.open_existing(&fixture.canonical).unwrap())
            .judge_result(state, rows.len() as u64, source, judgment, "reviewed exact stored change", NextDecision::Enter(next)).unwrap();
        assert_eq!(accepted.transition().next_state().attempt().unwrap().stage(), next);
    }
}

#[test]
fn case12_capture_rejects_symlink_escape_and_keeps_absence_distinct() {
    let directory = TestDirectory::new();
    let root = directory.0.canonicalize().unwrap();
    let absent = ody_project_system::code_snapshot::capture(&root, &["new/file".into()]).unwrap();
    assert_eq!(absent, vec![SnapshotFile::new("new/file".into(), None).unwrap()]);
    fs::write(root.join("empty"), b"").unwrap();
    assert_eq!(
        ody_project_system::code_snapshot::capture(&root, &["empty".into()]).unwrap()[0]
            .bytes()
            .unwrap(),
        Some(vec![])
    );
    for path in ["../escape", "/tmp/escape", ".git/config", "a/../empty"] {
        assert!(ody_project_system::code_snapshot::capture(&root, &[path.into()]).is_err());
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(std::env::temp_dir(), root.join("link")).unwrap();
        assert!(
            ody_project_system::code_snapshot::capture(&root, &["link/not-created".into()])
                .is_err()
        );
    }
}
