use super::*;
use serde_json::{Value, json};
use ody_application::ports::raw_evidence_reader::RawEvidenceReader;
use ody_domain::canonical_delegation::RuntimeBoundDispatch;
use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;

#[test]
fn case5_subagent_start_is_retained_before_formal_binding() {
    for post_first in [false, true] {
        let directory = TestDirectory::new();
        let phase = Stage4RecoveryPhase::DispatchPreObserved;
        let fixture = seed_stage4_recovery_fixture(&directory.0, phase, None);
        let mut post: Value =
            serde_json::from_slice(&c18_stage4_tool_raw(phase, "PostToolUse")).unwrap();
        post["tool_response"] = json!({"task_name":"/root/c18_planning_dispatch_pre_observed"});
        if post_first {
            c13_hook(&fixture, post.clone());
        }
        let before = c21_f_bytes(&fixture);
        let start: Value =
            serde_json::from_slice(&c18_subagent_raw(phase, "SubagentStart", None)).unwrap();
        let mut unrelated = start.clone();
        unrelated["agent_id"] = json!("019f8575-4b98-74a3-a569-8a2d8f89b28e");
        unrelated["turn_id"] = json!("turn-unrelated-child");
        let path = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
        for (index, event) in [unrelated, start.clone()].into_iter().enumerate() {
            c13_hook(&fixture, event.clone());
            let rows = SqliteRawEvidenceReader::open_read_only(&path)
                .unwrap()
                .list_cycle("cycle-1")
                .unwrap();
            let starts =
                rows.iter().filter(|row| row.kind_raw == "SubagentStart").collect::<Vec<_>>();
            assert_eq!(starts.len(), index + 1, "Start must be durable before its hook returns");
            let row = starts.last().unwrap();
            assert_eq!(row.role_name.as_deref(), Some("Unconfirmed"));
            let metadata: Value = serde_json::from_str(&row.metadata_json_raw).unwrap();
            assert_eq!(metadata["actor_status"], "unconfirmed_start");
            assert_eq!(metadata["runtime_agent_id"], event["agent_id"]);
            assert_eq!(metadata["turn_id"], event["turn_id"]);
            let raw = serde_json::to_vec(&event).unwrap();
            assert_eq!(row.body.as_bytes(), raw);
            assert_eq!(metadata["raw_hash"], Sha256Digest::of_payload(&raw).to_string());
            c13_hook(&fixture, event.clone());
            assert_eq!(
                SqliteRawEvidenceReader::open_read_only(&path)
                    .unwrap()
                    .list_cycle("cycle-1")
                    .unwrap(),
                rows
            );
            let (records, _) = c18_snapshot(&fixture.canonical);
            assert!(
                super::super::formal_activity_source(
                    &records,
                    &CodexHookInput::parse(raw).unwrap()
                )
                .unwrap()
                .is_none()
            );
            let message = c13_hook(
                &fixture,
                json!({
                    "session_id":"session-old", "turn_id":event["turn_id"],
                    "agent_id":event["agent_id"], "hook_event_name":"PreToolUse",
                    "tool_name":"send_message", "tool_use_id":format!("unconfirmed-{index}"),
                    "tool_input":{"target":"/root", "message":"must-not-be-stored"}
                }),
            );
            assert_eq!(message["hookSpecificOutput"]["permissionDecision"], "deny");
        }
        assert_eq!(c21_f_bytes(&fixture), before);
        if !post_first {
            c13_hook(&fixture, post);
            c13_hook(&fixture, start);
        }
        let rows =
            SqliteRawEvidenceReader::open_read_only(&path).unwrap().list_cycle("cycle-1").unwrap();
        assert_eq!(rows.iter().filter(|row| row.kind_raw == "SubagentStart").count(), 2);
        assert!(rows.iter().all(|row| !row.body.contains("must-not-be-stored")));
        let (records, state) = c18_snapshot(&fixture.canonical);
        assert!(matches!(
            DelegatedLifecycleService::project_snapshot(&records, state).unwrap(),
            DurableDelegatedLifecycleView::DispatchPostObserved(_)
        ));
    }
}

#[test]
fn case5_subagent_start_observation_keeps_unselected_sessions_without_formal_binding() {
    for phase in [Stage4RecoveryPhase::DispatchReserved, Stage4RecoveryPhase::DispatchPreObserved] {
        let directory = TestDirectory::new();
        let fixture = seed_stage4_recovery_fixture(&directory.0, phase, None);
        let mut start: Value =
            serde_json::from_slice(&c18_subagent_raw(phase, "SubagentStart", None)).unwrap();
        if phase == Stage4RecoveryPhase::DispatchPreObserved {
            start["session_id"] = json!("another-session");
        }
        let path = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
        let canonical = c21_f_bytes(&fixture);
        c13_hook(&fixture, start);
        let rows = SqliteRawEvidenceReader::open_read_only(&path)
            .unwrap().list_cycle("cycle-1").unwrap();
        assert_eq!(rows.iter().filter(|row| row.kind_raw == "SubagentStart").count(), 1);
        assert_eq!(c21_f_bytes(&fixture), canonical);
    }
}

#[test]
fn case5_subagent_start_observation_surfaces_conflicts_and_storage_failure() {
    let directory = TestDirectory::new();
    let phase = Stage4RecoveryPhase::DispatchPreObserved;
    let fixture = seed_stage4_recovery_fixture(&directory.0, phase, None);
    let start: Value =
        serde_json::from_slice(&c18_subagent_raw(phase, "SubagentStart", None)).unwrap();
    let before = c21_f_bytes(&fixture);
    c13_hook(&fixture, start.clone());
    let path = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
    let trace_before = fs::read(&path).unwrap();
    for field in ["agent_id", "agent_type"] {
        let mut conflicting = start.clone();
        conflicting[field] = json!(if field == "agent_id" {
            "019f8575-4b98-74a3-a569-8a2d8f89b28e"
        } else {
            "different-type"
        });
        let error =
            try_run_waiting_recovery_prompt(&fixture, &serde_json::to_vec(&conflicting).unwrap())
                .unwrap_err();
        assert!(error.to_string().contains("원본 이벤트 식별 정보가 저장된 사용 사실과 충돌합니다"), "{error}");
    }
    let journal = path.with_extension("sqlite3-journal");
    fs::create_dir(&journal).unwrap();
    assert!(
        try_run_waiting_recovery_prompt(&fixture, &serde_json::to_vec(&start).unwrap()).is_err()
    );
    fs::remove_dir(journal).unwrap();
    assert_eq!(fs::read(path).unwrap(), trace_before);
    assert_eq!(c21_f_bytes(&fixture), before);
}

#[test]
fn case5_v2_started_activity_binds_retained_start_in_both_orders() {
    for post_first in [false, true] {
        let directory = TestDirectory::new();
        let phase = Stage4RecoveryPhase::DispatchReserved;
        let fixture = seed_stage4_recovery_fixture(&directory.0, phase, None);
        case15_review_initial(
            &fixture,
            "cycle-1-c18-injection-dispatch-reserved",
            "case5-v2-review",
            "Approve",
        )
        .unwrap();
        let sessions = directory.0.join("sessions");
        fs::create_dir_all(&sessions).unwrap();
        let sessions = fs::canonicalize(sessions).unwrap();
        let parent = sessions.join("parent.jsonl");
        let child = sessions.join("child.jsonl");
        let path = "/root/c18_planning_dispatch_reserved";
        let activity = json!({"type":"event_msg","payload":{"type":"item_completed",
            "thread_id":"session-old","turn_id":"turn-stage4-owner",
            "item":{"type":"SubAgentActivity","id":"tool-dispatch-reserved",
                "kind":"Started","agent_thread_id":"019f8575-4b98-74a3-a569-8a2d8f89b28d",
                "agent_path":path}}});
        fs::write(
            &parent,
            format!(
                "{}\n{}\n",
                json!({"type":"session_meta","payload":{"id":"session-old"}}),
                activity
            ),
        )
        .unwrap();
        fs::write(
            &child,
            format!(
                "{}\n",
                json!({"type":"session_meta","payload":{
            "id":"019f8575-4b98-74a3-a569-8a2d8f89b28d","agent_path":path,
            "source":{"subagent":{"thread_spawn":{"parent_thread_id":"session-old",
                "agent_path":path}}}}})
            ),
        )
        .unwrap();
        let mut pre: Value =
            serde_json::from_slice(&c18_stage4_tool_raw(phase, "PreToolUse")).unwrap();
        pre["transcript_path"] = json!(parent);
        c13_hook(&fixture, pre);
        let mut post: Value =
            serde_json::from_slice(&c18_stage4_tool_raw(phase, "PostToolUse")).unwrap();
        post["tool_response"] = json!({"task_name":path});
        post["transcript_path"] = json!(parent);
        let mut start: Value =
            serde_json::from_slice(&c18_subagent_raw(phase, "SubagentStart", None)).unwrap();
        start["transcript_path"] = json!(child);
        if post_first {
            c13_hook(&fixture, post);
            c13_hook(&fixture, start.clone());
        } else {
            c13_hook(&fixture, start.clone());
            c13_hook(&fixture, post);
        }
        let (records, state) = c18_snapshot(&fixture.canonical);
        let start = CodexHookInput::parse(serde_json::to_vec(&start).unwrap()).unwrap();
        assert!(
            super::super::subagent_start_is_formal_in_snapshot_with_sessions(
                &start,
                &records,
                state,
                Some(&sessions)
            )
            .unwrap()
        );
        if post_first {
            super::super::route_subagent_start_in_snapshot(
                &start,
                &fixture.canonical,
                &c18_root(&fixture),
                &records,
                state,
            )
            .unwrap();
        } else {
            super::super::bind_retained_start_after_post_with_sessions(
                &fixture.canonical,
                &c18_root(&fixture),
                Some(&sessions),
            )
            .unwrap();
        }
        let (records, state) = c18_snapshot(&fixture.canonical);
        assert!(matches!(
            DelegatedLifecycleService::project_snapshot(&records, state).unwrap(),
            DurableDelegatedLifecycleView::RuntimeBound(_)
        ));
    }
}

#[test]
fn case13_trace_formal_root_child_calls_replay_and_casual_exclusion() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let before = c21_f_bytes(&fixture);
    crate::next_operation_renderer::tests::assert_auxiliary_commands(
        &NextOperationService::new(
            CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
        )
        .inspect("cycle-1")
        .unwrap(),
    );
    let path = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
    let prior = SqliteRawEvidenceReader::open_read_only(&path)
        .unwrap()
        .list_cycle("cycle-1")
        .unwrap()
        .len();
    for (call, turn, name, response) in [
        ("trace-send-1", "turn-stage4-owner", "collaborationsend_message", None),
        ("trace-send-2", "turn-stage4-owner", "collaborationsend_message", None),
        (
            "trace-send-1",
            "turn-stage4-owner",
            "collaborationsend_message",
            Some(json!({"accepted":true})),
        ),
        (
            "trace-send-error",
            "turn-stage4-owner",
            "collaborationsend_message",
            Some(json!({"isError":true,"error":"target not found"})),
        ),
        ("trace-followup", "turn-stage4-owner", "collaborationfollowup_task", None),
        ("trace-child-send", "turn-child-runtime-bound", "collaborationsend_message", None),
        ("trace-child", "turn-child-runtime-bound", "Bash", Some(json!({"exit_code": 1}))),
    ] {
        let mut raw = json!({"session_id":"session-old","turn_id":turn,
            "hook_event_name":if response.is_some() {"PostToolUse"} else {"PreToolUse"},
            "tool_use_id":call,"tool_name":name,"tool_input":{"command":"false",
                "target":"019f8575-4b98-74a3-a569-8a2d8f89b28d","message":"opaque-encrypted-input"}});
        if name == "Bash" {
            raw["tool_input"] = json!({"command":"false"});
        }
        if let Some(response) = response {
            raw["tool_response"] = response;
        }
        let original = serde_json::to_vec(&raw).unwrap();
        if call == "trace-send-1" {
            let input = CodexHookInput::parse(&original).unwrap();
            let trace = with_test_hook_executable(&fixture.executable, || {
                super::super::activity_trace::ActivityTrace::resolve(
                    &[
                        "--repo-root".into(),
                        fixture.bootstrap_root.to_str().unwrap().into(),
                        "--installation-id".into(),
                        fixture.installation_id.clone(),
                    ],
                    &input,
                )
            })
            .unwrap()
            .unwrap();
            trace.observe_tool(&input).unwrap();
        }
        if name != "Bash" {
            let response = with_test_hook_executable(&fixture.executable, || {
                super::super::handle_project_response(
                    &[
                        "--repo-root".into(),
                        fixture.bootstrap_root.to_str().unwrap().into(),
                        "--installation-id".into(),
                        fixture.installation_id.clone(),
                    ],
                    &CodexHookInput::parse(original.clone()).unwrap(),
                    &mut None,
                )
            })
            .unwrap();
            assert_eq!(
                matches!(response.control_response(), CodexHookResponse::DenyPreTool { .. }),
                (name == "collaborationfollowup_task" || name == "collaborationsend_message")
                    && raw["hook_event_name"] == "PreToolUse",
                "queue messages and unregistered followups must be denied",
            );
            assert!(!matches!(
                response.control_response(),
                CodexHookResponse::AllowPreToolWithUpdatedInput { .. }
            ));
        }
        let output: Value =
            serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, &original)).unwrap();
        assert!(!output.to_string().contains("활동 기록 실패"));
        if name == "Bash" {
            let notice = output["systemMessage"].as_str().unwrap();
            assert!(notice.contains("명령 실패: 반환된 종료 코드 1")
                && notice.contains("Bash") && notice.contains(call));
            assert_eq!(output.as_object().unwrap().len(), 1);
        } else if (name == "collaborationfollowup_task" || name == "collaborationsend_message")
            && raw["hook_event_name"] == "PreToolUse"
        {
            assert_eq!(output["hookSpecificOutput"]["permissionDecision"], "deny");
        } else if call == "trace-send-error" {
            let notice = output["systemMessage"].as_str().unwrap();
            assert!(notice.contains("collaborationsend_message 오류 결과 수신")
                && notice.contains(call) && notice.contains("오케스트라"));
            assert_eq!(output.as_object().unwrap().len(), 1);
        } else {
            assert_eq!(output, json!({}));
        }
        raw["unused_transport_extension"] = json!(true);
        let replay: Value = serde_json::from_slice(&run_waiting_recovery_prompt(
            &fixture,
            &serde_json::to_vec(&raw).unwrap(),
        ))
        .unwrap();
        if name == "Bash" {
            assert_eq!(replay, output, "changed raw input has a separate receipt");
        } else {
            assert!(
                !replay.to_string().contains("활동 기록 실패"),
                "changed actual input has its own immutable receipt"
            );
        }
    }
    let reader = SqliteRawEvidenceReader::open_read_only(&path).unwrap();
    let rows = reader.list_cycle("cycle-1").unwrap();
    // Every received Pre/Post is retained, with eight separate policy decisions.
    assert_eq!(rows.len(), prior + 22);
    let message_denials = rows
        .iter()
        .filter(|row| {
            row.kind_raw == "XaviPreToolDecision" && row.body.contains("Ody send_message 거부")
        })
        .collect::<Vec<_>>();
    assert_eq!(message_denials.len(), 6);
    assert_eq!(rows.iter().filter(|row| row.kind_raw == "XaviPreToolDecision").count(), 8);
    assert!(rows.iter().all(|row| !row.body.contains("opaque-encrypted-input")));
    assert!(rows.iter().any(|row| row.summary == "PostToolUse collaborationsend_message"
        && row.body.contains("target not found")));
    assert!(rows.iter().any(|row| row.kind_raw == "SubagentStart"));
    assert_eq!(rows.iter().filter(|row| row.summary == "PostToolUse Bash").count(), 2);
    let child = rows
        .iter()
        .find(|row| {
            row.kind_raw == "XaviPreToolDecision" && row.role_name.as_deref() == Some("Planning")
        })
        .unwrap();
    let metadata: Value = serde_json::from_str(&child.metadata_json_raw).unwrap();
    assert_eq!(metadata["runtime_agent_id"], "019f8575-4b98-74a3-a569-8a2d8f89b28d");
    assert_eq!(metadata["tool_name"], "collaborationsend_message");
    assert!(!child.body.contains("opaque-encrypted-input"));
    assert!(rows.iter().any(|row| row.body.contains("unused_transport_extension")));
    drop(reader);
    let denied_call = json!({"session_id":"session-old","turn_id":"turn-stage4-owner",
        "hook_event_name":"PreToolUse","tool_name":"Bash","tool_use_id":"trace-denied-bash",
        "tool_input":{"command":encode_single_shell_command(&[
            fixture.executable.to_str().unwrap().to_owned(), "protected-cycle".into(),
        ]).unwrap()}});
    let denied = c13_hook(&fixture, denied_call);
    assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny");
    let decisions = SqliteRawEvidenceReader::open_read_only(&path)
        .unwrap()
        .list_cycle("cycle-1")
        .unwrap()
        .into_iter()
        .filter(|row| {
            let metadata: Value = serde_json::from_str(&row.metadata_json_raw).unwrap();
            metadata["tool_use_id"] == "trace-denied-bash"
        })
        .collect::<Vec<_>>();
    assert_eq!(decisions.len(), 2, "retain both the received call and its policy decision");
    assert_eq!(decisions[0].kind_raw, "PreToolUse");
    assert_eq!(decisions[1].kind_raw, "XaviPreToolDecision");
    assert!(decisions[1].body.contains("cannot be invoked directly through Bash"));
    let stop = json!({"session_id":"session-old","turn_id":"turn-stage4-owner",
        "hook_event_name":"Stop","stop_hook_active":true});
    let stop_bytes = serde_json::to_vec(&stop).unwrap();
    for _ in 0..2 {
        let output: Value =
            serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, &stop_bytes)).unwrap();
        assert_eq!(output["decision"], "block");
    }
    let rows =
        SqliteRawEvidenceReader::open_read_only(&path).unwrap().list_cycle("cycle-1").unwrap();
    let stops = rows.iter().filter(|row| row.kind_raw == "Stop").collect::<Vec<_>>();
    assert_eq!(stops.len(), 2);
    assert_ne!(stops[0].event_id, stops[1].event_id);
    for row in stops {
        assert_eq!(row.body.as_bytes(), stop_bytes);
        let metadata: Value = serde_json::from_str(&row.metadata_json_raw).unwrap();
        assert_eq!(metadata["identity_scope"], "xavi_hook_receipt");
        assert!(metadata["provider_event_id"].is_null());
        assert_eq!(row.role_name.as_deref(), Some("Orchestra"));
    }
    for event in ["PreCompact", "PostCompact"] {
        let raw = serde_json::to_vec(&json!({"session_id":"session-old",
            "turn_id":"turn-child-runtime-bound","hook_event_name":event,"trigger":"auto"}))
        .unwrap();
        for _ in 0..2 {
            let output: Value =
                serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, &raw)).unwrap();
            assert!(output.get("decision").is_none() && output.get("continue").is_none());
            assert!(!output.to_string().contains("활동 기록 실패"));
        }
        let rows =
            SqliteRawEvidenceReader::open_read_only(&path).unwrap().list_cycle("cycle-1").unwrap();
        let observed = rows.iter().filter(|row| row.kind_raw == event).collect::<Vec<_>>();
        assert_eq!(
            observed.len(),
            2,
            "child compaction has no root canonical effect but remains observed"
        );
        assert_ne!(observed[0].event_id, observed[1].event_id);
        for row in observed {
            assert_eq!(row.body.as_bytes(), raw);
            assert_eq!(row.role_name.as_deref(), Some("Planning"));
            let metadata: Value = serde_json::from_str(&row.metadata_json_raw).unwrap();
            assert_eq!(metadata["identity_scope"], "xavi_hook_receipt");
            assert!(metadata["provider_event_id"].is_null());
            assert_eq!(metadata["runtime_agent_id"], "019f8575-4b98-74a3-a569-8a2d8f89b28d");
        }
    }
    for (event, turn, role) in [
        ("PermissionRequest", "turn-stage4-owner", "Orchestra"),
        ("PermissionRequest", "turn-child-runtime-bound", "Planning"),
        ("Interrupt", "turn-stage4-owner", "Orchestra"),
    ] {
        let raw = serde_json::to_vec(&json!({"session_id":"session-old", "turn_id":turn,
            "hook_event_name":event, "tool_name":"Bash", "tool_input":{"command":"pwd"}}))
        .unwrap();
        for _ in 0..2 {
            let output: Value =
                serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, &raw)).unwrap();
            assert_eq!(output.as_object().unwrap().len(), 1);
            assert_eq!(
                output["systemMessage"],
                if event == "PermissionRequest" {
                    "[Ody] 호스트 실행 권한 요청 수신(결정·사용자 응답 미확인)\n현재 단계: Stage 4/10 · 구체 계획 · 단계 실행 순번 4"
                } else {
                    "[Ody] 사용자 중단 요청 수신\n현재 단계: Stage 4/10 · 구체 계획 · 단계 실행 순번 4"
                }
            );
        }
        let rows =
            SqliteRawEvidenceReader::open_read_only(&path).unwrap().list_cycle("cycle-1").unwrap();
        let observed = rows
            .iter()
            .filter(|row| row.kind_raw == event && row.role_name.as_deref() == Some(role))
            .collect::<Vec<_>>();
        assert_eq!(observed.len(), 2);
        assert_ne!(observed[0].event_id, observed[1].event_id);
        for row in observed {
            assert_eq!(row.body.as_bytes(), raw);
            let metadata: Value = serde_json::from_str(&row.metadata_json_raw).unwrap();
            assert_eq!(metadata["identity_scope"], "xavi_hook_receipt");
            assert!(metadata["provider_event_id"].is_null());
            assert!(
                metadata["tool_use_id"].is_null(),
                "approval requests do not identify a tool call"
            );
        }
    }
    let trace_before = fs::read(&path).unwrap();
    for event in ["PreCompact", "PostCompact", "PermissionRequest", "Interrupt"] {
        run_waiting_recovery_prompt(
            &fixture,
            &serde_json::to_vec(&json!({"session_id":"session-old",
            "turn_id":"ordinary-turn","hook_event_name":event,"trigger":"auto",
            "tool_name":"Bash","tool_input":{"command":"pwd"}}))
            .unwrap(),
        );
    }
    run_waiting_recovery_prompt(
        &fixture,
        &serde_json::to_vec(&json!({"session_id":"session-old",
        "turn_id":"turn-child-runtime-bound","hook_event_name":"Interrupt"}))
        .unwrap(),
    );
    let mut casual_stop = stop;
    casual_stop["turn_id"] = json!("ordinary-turn");
    run_waiting_recovery_prompt(&fixture, &serde_json::to_vec(&casual_stop).unwrap());
    for name in ["Bash", "collaborationsend_message"] {
        let casual = json!({"session_id":"session-old","turn_id":"ordinary-turn",
            "hook_event_name":"PreToolUse","tool_use_id":"casual-call","tool_name":name,
            "tool_input":{"command":"pwd","target":"existing-agent","message":"ordinary"}});
        let output = run_waiting_recovery_prompt(&fixture, &serde_json::to_vec(&casual).unwrap());
        let output: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(output["hookSpecificOutput"]["permissionDecision"], "deny");
        if name == "Bash" {
            assert!(output["systemMessage"].as_str().unwrap().contains("작업싸이클 모드"));
        }
    }
    assert_ne!(fs::read(&path).unwrap(), trace_before);
    let rows =
        SqliteRawEvidenceReader::open_read_only(&path).unwrap().list_cycle("cycle-1").unwrap();
    assert_eq!(
        rows.iter()
            .filter(|row| {
                row.kind_raw == "Stop" && row.user_turn_id.as_deref() == Some("ordinary-turn")
            })
            .count(),
        1
    );
    assert_eq!(c21_f_bytes(&fixture), before);
    let unpaired_post = serde_json::to_vec(&json!({"session_id":"session-old",
        "turn_id":"turn-stage4-owner","hook_event_name":"PostCompact","trigger":"auto"}))
    .unwrap();
    assert!(try_run_waiting_recovery_prompt(&fixture, &unpaired_post).is_err());
    let rows =
        SqliteRawEvidenceReader::open_read_only(&path).unwrap().list_cycle("cycle-1").unwrap();
    let received = rows
        .iter()
        .filter(|row| {
            row.kind_raw == "PostCompact" && row.role_name.as_deref() == Some("Orchestra")
        })
        .collect::<Vec<_>>();
    assert_eq!(received.len(), 1, "a canonical rejection must not discard the received hook");
    assert_eq!(received[0].body.as_bytes(), unpaired_post);
    assert_eq!(c21_f_bytes(&fixture), before);
}

#[test]
fn case6_scoped_tool_receipts_survive_turn_attachment_without_granting_authority() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let before = c21_f_bytes(&fixture);
    let path = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
    let document = fixture.bootstrap_root.join("ody_doc/03_defects_and_cases.md");
    fs::create_dir_all(document.parent().unwrap()).unwrap();
    fs::write(&document, "old\n").unwrap();
    let mut received = Vec::new();
    for (name, arguments) in [
        ("Bash", json!({"command":"rg trace README.md"})),
        ("apply_patch", json!({"command":format!("*** Begin Patch\n*** Update File: {}\n@@\n old\n+new\n*** End Patch", document.display())})),
        ("mcp__lookup", json!({"query":"source evidence"})),
        ("custom_function", json!({"value":7})),
    ] {
        for event in ["PreToolUse", "PostToolUse"] {
            let mut raw = json!({"session_id":"session-old", "turn_id":"turn-delayed-trace",
                "hook_event_name":event, "tool_name":name, "tool_use_id":format!("scope-{name}"),
                "tool_input":arguments});
            if event == "PostToolUse" {
                raw["tool_response"] = json!({"exit_code":0,"result":"actual result"});
            }
            let first = c13_hook(&fixture, raw.clone());
            assert!(first["hookSpecificOutput"].get("permissionDecision").is_none(), "{first}");
            assert!(first.get("decision").is_none(), "{first}");
            assert_eq!(c13_hook(&fixture, raw.clone()), json!({}));
            received.push(raw);
        }
    }
    let read = || SqliteRawEvidenceReader::open_read_only(&path)
        .unwrap().list_cycle("cycle-1").unwrap();
    let rows = read();
    for raw in &received {
        let body = serde_json::to_string(raw).unwrap();
        let matching = rows.iter().filter(|row| row.body == body).collect::<Vec<_>>();
        assert_eq!(matching.len(), 1, "each actual Pre/Post replays exactly once");
        let metadata: Value = serde_json::from_str(&matching[0].metadata_json_raw).unwrap();
        assert_eq!(metadata["actor_status"], "scope_only");
        assert!(metadata["authority_source_id"].is_null());
        assert_eq!(metadata["session_id"], "session-old");
        assert_eq!(metadata["turn_id"], "turn-delayed-trace");
        assert_eq!(matching[0].role_name.as_deref(), Some("Unconfirmed"));
    }
    let denied = c13_hook(&fixture, json!({"session_id":"session-old",
        "turn_id":"turn-delayed-trace", "hook_event_name":"PreToolUse", "tool_name":"Bash",
        "tool_use_id":"scope-still-no-authority", "tool_input":{"command":"cargo test"}}));
    assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny");
    assert_eq!(c21_f_bytes(&fixture), before);
    c13_hook(&fixture, json!({"session_id":"session-old", "turn_id":"turn-delayed-trace",
        "hook_event_name":"UserPromptSubmit", "prompt":"현재 진행 상황을 알려줘"}));
    let attached = read();
    for raw in received {
        assert_eq!(c13_hook(&fixture, raw), json!({}));
    }
    assert_eq!(read(), attached, "later authority must not rewrite or duplicate old receipts");
}

#[test]
fn case6_outside_workspace_is_observed_without_formal_authority() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let before = c21_f_bytes(&fixture);
    let path = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
    let trace_before = SqliteRawEvidenceReader::open_read_only(&path).unwrap().list_cycle("cycle-1").unwrap();
    for name in ["Bash", "apply_patch", "mcp__lookup", "send_message", "followup_task"] {
        for event in ["PreToolUse", "PostToolUse"] {
            let mut raw = json!({"session_id":"outside-session", "turn_id":"turn-stage4-owner",
                "hook_event_name":event, "tool_name":name, "tool_use_id":format!("outside-{name}"),
                "tool_input":{"command":"cargo test", "message":"ordinary communication",
                    "target":"019f8575-4b98-74a3-a569-8a2d8f89b28d"}});
            if event == "PostToolUse" {
                raw["tool_response"] = json!({"exit_code":1,"isError":true,"error":"actual failure"});
            }
            let response = c13_hook(&fixture, raw);
            if event == "PreToolUse" && name != "mcp__lookup" {
                assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{name}: {response}");
            } else {
                assert!(response["hookSpecificOutput"].get("permissionDecision").is_none(), "{name} {event}: {response}");
            }
        }
    }
    for event in ["UserPromptSubmit", "SessionStart", "Stop", "PreCompact", "PostCompact",
        "PermissionRequest", "Interrupt"] {
        let raw = json!({"session_id":"outside-session", "turn_id":"turn-stage4-owner",
            "hook_event_name":event, "cwd":directory.repository(), "source":"startup", "prompt":"현재 상태를 알려줘",
            "stop_hook_active":false,"last_assistant_message":"ordinary response", "trigger":"auto",
            "tool_name":"Bash","tool_input":{"command":"cargo test"}});
        let response = c13_hook(&fixture, raw);
        assert!(response.get("decision").is_none(), "{event}: {response}");
        assert!(response["hookSpecificOutput"].get("permissionDecision").is_none(), "{event}: {response}");
    }
    assert_eq!(c21_f_bytes(&fixture), before);
    let trace_after = SqliteRawEvidenceReader::open_read_only(&path).unwrap().list_cycle("cycle-1").unwrap();
    assert_eq!(&trace_after[..trace_before.len()], trace_before.as_slice());
    assert!(trace_after.len() > trace_before.len());
}

#[test]
fn formal_new_turn_records_rejected_user_prompt_and_final_message() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let before = c18_snapshot(&fixture.canonical);
    let trace_path = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
    let prompt = json!({"session_id":"session-old", "turn_id":"turn-unaccepted",
        "hook_event_name":"UserPromptSubmit", "prompt":FORMAL_CYCLE_PLAN_DECISION_MARKER});
    let prompt_raw = serde_json::to_vec(&prompt).unwrap();
    let response = c13_hook(&fixture, prompt.clone());
    assert_eq!(response["decision"], "block", "{response}");
    assert_eq!(c18_snapshot(&fixture.canonical), before);
    let rows = SqliteRawEvidenceReader::open_read_only(&trace_path)
        .unwrap()
        .list_cycle("cycle-1")
        .unwrap();
    let prompts = rows
        .iter()
        .filter(|row| row.kind_raw == "UserPromptSubmit" && row.body.as_bytes() == prompt_raw)
        .count();
    assert_eq!(prompts, 1);
    c13_hook(&fixture, prompt);
    let rows = SqliteRawEvidenceReader::open_read_only(&trace_path)
        .unwrap()
        .list_cycle("cycle-1")
        .unwrap();
    assert_eq!(
        rows.iter()
            .filter(|row| row.kind_raw == "UserPromptSubmit" && row.body.as_bytes() == prompt_raw)
            .count(),
        1
    );

    let stop = json!({"session_id":"session-old", "turn_id":"turn-unaccepted",
        "hook_event_name":"Stop", "stop_hook_active":false,
        "last_assistant_message":"final answer after rejected prompt"});
    let stop_raw = serde_json::to_vec(&stop).unwrap();
    c13_hook(&fixture, stop);
    assert_eq!(c18_snapshot(&fixture.canonical), before);
    let rows = SqliteRawEvidenceReader::open_read_only(&trace_path)
        .unwrap()
        .list_cycle("cycle-1")
        .unwrap();
    assert_eq!(
        rows.iter().filter(|row| row.kind_raw == "Stop" && row.body.as_bytes() == stop_raw).count(),
        1
    );
}

#[test]
fn cross_session_end_keyword_and_its_stop_are_traced_and_release_cycle() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let trace_path = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
    let prompt = json!({"session_id":"session-explicit-end", "turn_id":"turn-end",
        "hook_event_name":"UserPromptSubmit", "prompt":FORMAL_CYCLE_END_MARKER});
    let prompt_raw = serde_json::to_vec(&prompt).unwrap();
    let response = c13_hook(&fixture, prompt);
    assert!(response.get("decision").is_none(), "{response}");
    assert_eq!(c18_snapshot(&fixture.canonical).1.view(), CycleStateView::FinalClose);
    let rows = SqliteRawEvidenceReader::open_read_only(&trace_path)
        .unwrap()
        .list_cycle("cycle-1")
        .unwrap();
    assert_eq!(
        rows.iter()
            .filter(|row| row.kind_raw == "UserPromptSubmit" && row.body.as_bytes() == prompt_raw)
            .count(),
        1
    );

    let stop = json!({"session_id":"session-explicit-end", "turn_id":"turn-end",
        "hook_event_name":"Stop", "stop_hook_active":false,
        "last_assistant_message":"user-requested cycle ended"});
    let stop_raw = serde_json::to_vec(&stop).unwrap();
    let response = c13_hook(&fixture, stop);
    assert!(response.get("decision").is_none(), "{response}");
    let rows = SqliteRawEvidenceReader::open_read_only(&trace_path)
        .unwrap()
        .list_cycle("cycle-1")
        .unwrap();
    assert_eq!(
        rows.iter().filter(|row| row.kind_raw == "Stop" && row.body.as_bytes() == stop_raw).count(),
        1
    );
    assert_eq!(
        ProjectCodexHookManager::new(&fixture.bootstrap_root)
            .unwrap()
            .resolve_installed_association(&fixture.installation_id)
            .unwrap(),
        ProjectHookAssociation::Unbound,
    );
}

#[test]
fn case1_legacy_raw_delivery_replays_without_rewrite_and_new_body_stays_distinct() {
    use ody_application::ports::raw_evidence_writer::RawEvidenceWriter;
    use ody_domain::raw_evidence::RawEvidenceInput;
    use ody_evidence_db::development_trace::sqlite_raw_evidence_writer::SqliteRawEvidenceWriter;
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let path = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
    let baseline = fs::read(&path).unwrap();
    let input = json!({"session_id":"session-old","turn_id":"turn-child-runtime-bound",
        "hook_event_name":"PreToolUse","tool_name":"collaborationsend_message","tool_use_id":"legacy-delivery",
        "tool_input":{"target":"/root","message":"legacy transport body"}});
    assert_eq!(
        c13_hook(&fixture, input.clone())["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    let rows =
        SqliteRawEvidenceReader::open_read_only(&path).unwrap().list_cycle("cycle-1").unwrap();
    let row = rows
        .iter()
        .find(|r| r.kind_raw == "PreToolUse" && r.body.contains("legacy-delivery"))
        .unwrap();
    assert!(!row.body.contains("legacy transport body"));
    let mut metadata: Value = serde_json::from_str(&row.metadata_json_raw).unwrap();
    metadata.as_object_mut().unwrap().remove("stored_payload_hash");
    let legacy = RawEvidenceInput {
        event_id: row.event_id.clone(),
        cycle_id: "cycle-1".to_owned(),
        user_turn_id: row.user_turn_id.clone(),
        kind: row.kind_raw.clone(),
        role_name: row.role_name.clone().unwrap(),
        summary: row.summary.clone(),
        body: input.to_string(),
        metadata_json: metadata.to_string(),
        received_at: row.created_at.clone(),
    };
    // Restore only this temporary fixture, then write a pre-upgrade row through the real writer.
    fs::write(&path, baseline).unwrap();
    SqliteRawEvidenceWriter::open(&path).unwrap().append(&legacy).unwrap();
    let old_rows =
        SqliteRawEvidenceReader::open_read_only(&path).unwrap().list_cycle("cycle-1").unwrap();
    assert_eq!(
        c13_hook(&fixture, input.clone())["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    let replayed =
        SqliteRawEvidenceReader::open_read_only(&path).unwrap().list_cycle("cycle-1").unwrap();
    assert_eq!(
        replayed.len(),
        old_rows.len() + 1,
        "new policy records a denial for the legacy observation"
    );
    assert!(old_rows.iter().all(|old| replayed.iter().any(|row| row == old)));
    assert_eq!(
        c13_hook(&fixture, input.clone())["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    assert_eq!(
        SqliteRawEvidenceReader::open_read_only(&path).unwrap().list_cycle("cycle-1").unwrap(),
        replayed
    );
    let mut changed = input;
    changed["tool_input"]["message"] = json!("different transport body");
    assert_eq!(c13_hook(&fixture, changed)["hookSpecificOutput"]["permissionDecision"], "deny");
    let current =
        SqliteRawEvidenceReader::open_read_only(&path).unwrap().list_cycle("cycle-1").unwrap();
    assert_eq!(
        current.len(),
        replayed.len() + 2,
        "changed input records its observation and denial"
    );
    assert_eq!(current.iter().find(|r| r.event_id == legacy.event_id).unwrap().body, legacy.body);
    assert!(!current.last().unwrap().body.contains("different transport body"));
    assert_ne!(current.last().unwrap().event_id, legacy.event_id);
}

#[test]
fn case13_followup_review_dispatch_return_and_latest_judgment() {
    use ody_application::services::delegated_lifecycle_service::followup as lifecycle;
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let (bound_records, bound_state) = c18_snapshot(&fixture.canonical);
    let bound_view =
        DelegatedLifecycleService::project_snapshot(&bound_records, bound_state).unwrap();
    let blocked_text = format!(
        "{}\n필수 입력이 없습니다: 대상 파일 경로가 필요합니다. 수행한 작업은 승인 범위 확인뿐입니다.",
        bound_view.injection().unwrap().delegated_return_correlation_line()
    );
    let stop = c18_subagent_raw(
        Stage4RecoveryPhase::RuntimeBound,
        "SubagentStop",
        Some(blocked_text.clone()),
    );
    run_waiting_recovery_prompt(&fixture, &stop);
    let (before, state) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(original) =
        DelegatedLifecycleService::project_snapshot(&before, state).unwrap()
    else {
        panic!("initial result")
    };
    assert_eq!(original.exact_payload(), blocked_text.as_bytes());
    let original_record = before
        .iter()
        .find(|r| r.source().record_id() == original.return_record_id())
        .unwrap()
        .clone();
    let unreviewed = c13_followup_pre(original.bound(), "unreviewed");
    assert_eq!(c13_hook(&fixture, unreviewed)["hookSpecificOutput"]["permissionDecision"], "deny");
    assert_eq!(c18_snapshot(&fixture.canonical).0, before);
    let projection = NextOperationService::new(
        CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    crate::next_operation_renderer::tests::assert_auxiliary_commands(&projection);
    let review_operation = projection.followup_review_operation().unwrap();
    assert_eq!(review_operation.operation(), Some(ody_application::services::next_operation_service::NextOperation::ReserveDelegatedFollowup));
    let review_input = serde_json::to_vec(&json!({
        "summary":"the final plan needs one clarification", "rationale":"clarify the same approved task", "instruction":"return the full clarified plan"
    })).unwrap();
    let review_args = vec![
        "followup-review".to_owned(),
        "--db".into(),
        fixture.canonical.to_str().unwrap().to_owned(),
        "--cycle-id".into(),
        "cycle-1".into(),
        "--record-id".into(),
        "followup-review-1".into(),
        "--result-record-id".into(),
        original.return_record_id().to_owned(),
    ];
    assert!(
        crate::canonical_cycle_entrypoint::run(&review_args)
            .unwrap_err()
            .to_string()
            .contains("보호")
    );
    crate::canonical_cycle_entrypoint::run_protected(&review_args, review_input.clone()).unwrap();
    assert_eq!(c18_snapshot(&fixture.canonical).1, state);
    let mut duplicate_review = review_args.clone();
    duplicate_review[6] = "followup-review-duplicate".into();
    assert!(
        crate::canonical_cycle_entrypoint::run_protected(&duplicate_review, review_input.clone())
            .is_err()
    );

    let pre = json!({"session_id":"session-old", "turn_id":"turn-stage4-owner", "hook_event_name":"PreToolUse",
        "tool_name":"collaborationfollowup_task", "tool_use_id":"followup-call-1",
        "tool_input":{"target":original.bound().runtime_agent_id(), "message":"opaque-ciphertext"}});
    let output: Value = serde_json::from_slice(&run_waiting_recovery_prompt(
        &fixture,
        &serde_json::to_vec(&pre).unwrap(),
    ))
    .unwrap();
    assert_ne!(output["hookSpecificOutput"]["permissionDecision"], "deny", "{output}");
    let notice = output["systemMessage"].as_str().unwrap();
    assert!(notice.contains("검토한 결과의 후속 지시 실행 허용"));
    assert!(notice.contains("followup-call-1") && notice.contains(original.bound().runtime_agent_id()));
    let claimed = c18_snapshot(&fixture.canonical);
    assert!(
        matches!(DelegatedLifecycleService::project_snapshot(&claimed.0, state).unwrap(), DurableDelegatedLifecycleView::FollowupPending(p) if p.pre().is_some())
    );
    let mut another = pre.clone();
    another["tool_use_id"] = json!("followup-call-2");
    let denied: Value = serde_json::from_slice(&run_waiting_recovery_prompt(
        &fixture,
        &serde_json::to_vec(&another).unwrap(),
    ))
    .unwrap();
    assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny");
    run_waiting_recovery_prompt(&fixture, &serde_json::to_vec(&pre).unwrap());
    assert_eq!(c18_snapshot(&fixture.canonical), claimed);

    let child_tool = json!({"session_id":"session-old", "turn_id":"turn-followup-1", "agent_id":original.bound().runtime_agent_id(),
        "hook_event_name":"PreToolUse", "tool_name":"Bash", "tool_use_id":"followup-child-read", "tool_input":{"command":"pwd"}});
    run_waiting_recovery_prompt(&fixture, &serde_json::to_vec(&child_tool).unwrap());
    let mut child_message = child_tool.clone();
    child_message["tool_name"] = json!("send_message");
    child_message["tool_use_id"] = json!("followup-child-message");
    child_message["tool_input"] = json!({"target":"/root", "message":"followup-question"});
    assert_eq!(
        c13_hook(&fixture, child_message.clone())["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    let final_text = format!(
        "{}\nclarified full plan",
        original.bound().reservation().injection().delegated_return_correlation_line()
    );
    let stop = json!({"session_id":"session-old", "turn_id":"turn-followup-1", "agent_id":original.bound().runtime_agent_id(),
        "agent_type":original.bound().runtime_agent_type(), "hook_event_name":"SubagentStop", "stop_hook_active":false,
        "last_assistant_message":final_text});
    let output: Value = serde_json::from_slice(&run_waiting_recovery_prompt(
        &fixture,
        &serde_json::to_vec(&stop).unwrap(),
    ))
    .unwrap();
    assert_eq!(output["continue"], false, "{output}");
    assert_eq!(
        output,
        json!({"continue":false,"systemMessage":"[Ody] 담당 결과 도착 — 오케스트라 검토 대기\n현재 단계: Stage 4/10 · 구체 계획 · 단계 실행 순번 4"})
    );
    let (returned, same_state) = c18_snapshot(&fixture.canonical);
    assert_eq!(same_state, state);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(latest) =
        DelegatedLifecycleService::project_snapshot(&returned, state).unwrap()
    else {
        panic!("followup result")
    };
    assert_eq!(latest.exact_payload(), final_text.as_bytes());
    child_message["tool_use_id"] = json!("followup-child-message-after-return");
    assert_eq!(
        c13_hook(&fixture, child_message)["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    assert_eq!(latest.child_runtime_turn_id(), "turn-followup-1");
    assert_eq!(latest.bound(), original.bound());
    assert_eq!(
        returned.iter().filter(|r| r.source().kind() == CanonicalSourceKind::AgentReturn).count(),
        1
    );
    assert_eq!(
        returned.iter().find(|r| r.source().record_id() == original.return_record_id()).unwrap(),
        &original_record
    );
    assert_eq!(
        lifecycle::select_result(&returned.iter().collect::<Vec<_>>())
            .unwrap()
            .unwrap()
            .source()
            .record_id(),
        latest.return_record_id()
    );
    assert!(
        crate::canonical_cycle_entrypoint::run_protected(&duplicate_review, review_input.clone())
            .is_err()
    );

    let mut post = pre.clone();
    post["hook_event_name"] = json!("PostToolUse");
    post["tool_response"] = json!({});
    let receipt = c13_hook(&fixture, post.clone());
    let notice = receipt["systemMessage"].as_str().unwrap();
    assert!(notice.contains("후속 지시 접수 확인"));
    assert!(notice.contains("followup-call-1") && notice.contains(original.bound().runtime_agent_id()));
    let after_post = c18_snapshot(&fixture.canonical);
    run_waiting_recovery_prompt(&fixture, &serde_json::to_vec(&post).unwrap());
    run_waiting_recovery_prompt(&fixture, &serde_json::to_vec(&stop).unwrap());
    assert_eq!(c18_snapshot(&fixture.canonical), after_post);
    let trace = SqliteRawEvidenceReader::open_read_only(
        fixture.bootstrap_root.join(".xavi/development_trace.sqlite3"),
    )
    .unwrap()
    .list_cycle("cycle-1")
    .unwrap();
    assert!(trace.iter().all(|row| !row.body.contains("opaque-ciphertext")));
    assert!(
        returned
            .iter()
            .all(|row| !String::from_utf8_lossy(row.source().payload())
                .contains("opaque-ciphertext"))
    );
    assert_eq!(
        returned
            .iter()
            .find(|row| row.source().record_id() == "followup-review-1")
            .unwrap()
            .source()
            .payload(),
        review_input
    );
    assert!(
        trace
            .iter()
            .any(|row| row.kind_raw == "SubagentStop" && row.body.contains("turn-followup-1"))
    );
    assert!(trace.iter().any(|row| row.kind_raw == "PreToolUse"
        && row.body.contains("followup-child-read")));

    let contract = NextOperationService::new(
        CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    let (installed, mut judge_input) = c13_admit_input(
        &fixture,
        &contract,
        b"",
        "latest-result-judgment",
        "judge-final-result",
    );
    let protected =
        parse_single_shell_command(judge_input["tool_input"]["command"].as_str().unwrap()).unwrap();
    with_test_hook_executable(&installed, || {
        // The current command selects the exact stored return; no retranscribed stdin.
        run_protected_cycle_with_io(&protected[2..], &mut Cursor::new(b""))
    })
    .unwrap();
    judge_input["hook_event_name"] = json!("PostToolUse");
    judge_input["tool_response"] = json!({"exit_code":0});
    let judged_notice = case4_run_hook(&fixture, &installed, judge_input.clone());
    assert!(judged_notice["systemMessage"].as_str().unwrap().contains("구체 계획 채택 — 구현 준비"));
    assert_eq!(case4_run_hook(&fixture, &installed, judge_input), json!({}));
    let (judged, next_state) = c18_snapshot(&fixture.canonical);
    assert_eq!(next_state.attempt().unwrap().stage(), CanonicalStage::Implementation);
    assert_eq!(
        judged.last().unwrap().source().related_source_record_ids()[0],
        latest.return_record_id()
    );
    let reader =
        ody_report_runtime::project_cycle_catalog_reader::ProjectCycleCatalogReader::open(
            &fixture.bootstrap_root,
        )
        .unwrap();
    let selection = reader
        .project_cycle_operational_token_selection(&fixture.project_root, "cycle-1", None)
        .unwrap()
        .0;
    let turns = selection
        .selected_scope()
        .bindings()
        .iter()
        .filter_map(|binding| match binding.target() {
            ody_domain::operational_token_usage::OperationalTokenUsageTarget::Child {
                child_runtime_turn_id,
                ..
            } => Some(child_runtime_turn_id.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(turns, [original.child_runtime_turn_id(), "turn-followup-1"]);
}

pub(super) fn c13_hook(fixture: &WaitingRecoveryFixture, input: Value) -> Value {
    serde_json::from_slice(&run_waiting_recovery_prompt(
        fixture,
        &serde_json::to_vec(&input).unwrap(),
    ))
    .unwrap()
}

pub(super) fn c13_followup_pre(bound: &RuntimeBoundDispatch, call: &str) -> Value {
    json!({"session_id":"session-old", "turn_id":"turn-stage4-owner", "hook_event_name":"PreToolUse",
        "tool_name":"collaborationfollowup_task", "tool_use_id":call,
        "tool_input":{"target":bound.runtime_agent_id(), "message":"opaque-ciphertext"}})
}

pub(super) fn c13_review(
    fixture: &WaitingRecoveryFixture,
    result: &ody_domain::canonical_delegation::ResultReceivedUnjudged,
    id: &str,
) {
    let payload = br#"{"summary":"reviewed the exact return","rationale":"clarify this same assignment","instruction":"return the complete updated result"}"#;
    let contract = NextOperationService::new(
        CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    let review = if contract.operation() == Some(NextOperation::ReserveDelegatedFollowup) {
        contract
    } else {
        contract.followup_review_operation().unwrap()
    };
    assert_eq!(review.followup_result_record_id(), Some(result.return_record_id()));
    let (installed, mut input) =
        c13_admit_input(fixture, &review, payload, id, &format!("review-{id}"));
    let protected =
        parse_single_shell_command(input["tool_input"]["command"].as_str().unwrap()).unwrap();
    with_test_hook_executable(&installed, || {
        run_protected_cycle_with_io(&protected[2..], &mut Cursor::new(payload))
    })
    .unwrap();
    input["hook_event_name"] = json!("PostToolUse");
    input["tool_response"] = json!({"exit_code":0});
    case4_run_hook(fixture, &installed, input);
}

pub(super) fn c13_admit_input(
    fixture: &WaitingRecoveryFixture,
    contract: &ody_application::services::next_operation_service::NextOperationContract,
    payload: &[u8],
    id: &str,
    call: &str,
) -> (PathBuf, Value) {
    let manager = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap();
    let installed = manager.resolve_dispatch_target().unwrap().executable_path().to_path_buf();
    let intent = operation_intent(
        contract,
        RenderContext {
            executable: installed.to_str().unwrap(),
            database: fixture.canonical.to_str().unwrap(),
            repository_root: Some(fixture.bootstrap_root.to_str().unwrap()),
        },
    )
    .unwrap();
    let mut argv = vec![installed.to_str().unwrap().to_owned()];
    argv.extend(intent.argv_slots().iter().enumerate().map(|(index, slot)| {
        slot.clone().unwrap_or_else(|| match intent.argv_slots()[index - 1].as_deref().unwrap() {
            "--record-id" => id.to_owned(),
            "--stdin-sha256" => Sha256Digest::of_payload(payload).to_string(),
            "--stdin-byte-length" => payload.len().to_string(),
            "--kind" => "accepted-for-codegen".to_owned(),
            "--rationale" => "reviewed the full clarified plan".to_owned(),
            other => panic!("unresolved review input {other}"),
        })
    }));
    let records = c18_snapshot(&fixture.canonical).0;
    let owner = records
        .iter()
        .enumerate()
        .rev()
        .find(|(i, _)| stored_source_is_formal_turn(&records, *i))
        .unwrap()
        .1
        .source()
        .runtime();
    let mut input = json!({"session_id":owner.runtime_session_ref().value().unwrap(), "turn_id":owner.runtime_turn_ref().value().unwrap(),
        "hook_event_name":"PreToolUse", "tool_name":"Bash", "tool_use_id":call.to_owned(),
        "tool_input":{"command":encode_single_shell_command(&argv).unwrap()}});
    let admitted = case4_run_hook(fixture, &installed, input.clone())["hookSpecificOutput"].clone();
    assert_eq!(admitted["permissionDecision"], "allow", "{admitted}");
    input["tool_input"] = admitted["updatedInput"].clone();
    (installed, input)
}

#[test]
fn case13_followup_failed_post_is_recorded_and_does_not_reopen_dispatch() {
    let directory = TestDirectory::new();
    let fixture = seed_stage4_recovery_fixture(
        &directory.0,
        Stage4RecoveryPhase::ResultReceivedUnjudged,
        None,
    );
    let (records, state) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else {
        panic!("initial result")
    };
    c13_review(&fixture, &result, "review-failed-post");
    let pre = c13_followup_pre(result.bound(), "failed-followup");
    assert_ne!(c13_hook(&fixture, pre.clone())["hookSpecificOutput"]["permissionDecision"], "deny");
    let mut post = pre.clone();
    post["hook_event_name"] = json!("PostToolUse");
    post["tool_response"] = json!({"isError":true,"error":"actual provider transmission error"});
    let response = c13_hook(&fixture, post.clone());
    assert!(response.to_string().contains("전송 실패를 기록"), "{response}");
    let after = c18_snapshot(&fixture.canonical);
    assert_eq!(after.1, state);
    let DurableDelegatedLifecycleView::FollowupPending(pending) =
        DelegatedLifecycleService::project_snapshot(&after.0, state).unwrap()
    else {
        panic!("failed followup")
    };
    assert!(pending.post_failed());
    let stored = CodexHookInput::read_stored(pending.post().unwrap().payload()).unwrap();
    assert_eq!(
        stored.original_event_hash(),
        Sha256Digest::of_payload(&serde_json::to_vec(&post).unwrap())
    );
    assert_eq!(stored.tool_activity().unwrap().response, Some(&post["tool_response"]));
    assert!(stored.tool_activity().unwrap().input.get("message").is_none());
    let operation = NextOperationService::new(
        CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    assert_eq!(
        operation.disposition(),
        ody_application::services::next_operation_service::NextOperationDisposition::Blocked
    );
    assert_eq!(
        c13_hook(&fixture, c13_followup_pre(result.bound(), "failed-retry"))["hookSpecificOutput"]
            ["permissionDecision"],
        "deny"
    );
    let mut repeated = pre;
    repeated["unused_transport_extension"] = json!(true);
    assert_ne!(c13_hook(&fixture, repeated)["hookSpecificOutput"]["permissionDecision"], "deny");
    post["unused_transport_extension"] = json!(true);
    c13_hook(&fixture, post);
    assert_eq!(c18_snapshot(&fixture.canonical), after);
}

#[test]
fn case13_followup_stage8_actual_fail_cannot_be_replaced_by_pass() {
    for status in ["PASS", "FAIL"] {
        // Independent executions: a rejected completed answer is never edited into another answer.
        let directory = TestDirectory::new();
        let fixture = seed_report_fixture_with_stage8_result(&directory.0, Some("FAIL"));
        let (records, state) = c18_snapshot(&fixture.canonical);
        let DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) =
            DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
        else {
            panic!("Stage 8 result")
        };
        assert_eq!(
            result.stage8_check_matrix().unwrap().outcome(),
            ody_domain::canonical_delegation::Stage8CheckMatrixOutcome::Fail
        );
        c13_review(&fixture, &result, "review-stage8-fail");
        assert_ne!(
            c13_hook(&fixture, c13_followup_pre(result.bound(), "stage8-followup"))["hookSpecificOutput"]
                ["permissionDecision"],
            "deny"
        );
        let before_return = c18_snapshot(&fixture.canonical);
        let correlation =
            result.bound().reservation().injection().delegated_return_correlation_line();
        let stop = json!({"session_id":"session-old", "turn_id":"stage8-followup-turn", "agent_id":result.bound().runtime_agent_id(),
            "agent_type":result.bound().runtime_agent_type(), "hook_event_name":"SubagentStop", "stop_hook_active":false,
            "last_assistant_message":format!("{correlation}\nXAVI_STAGE8_CHECK_MATRIX_V1\nCHECK\tfocused\t{status}\nXAVI_STAGE8_CHECK_MATRIX_END_V1")});
        let response = c13_hook(&fixture, stop);
        if status == "PASS" {
            assert!(response.to_string().contains("FAIL"), "{response}");
            assert_eq!(c18_snapshot(&fixture.canonical), before_return);
        } else {
            assert_eq!(response["continue"], false);
            let (returned, same_state) = c18_snapshot(&fixture.canonical);
            assert_eq!(same_state, state);
            let DurableDelegatedLifecycleView::ResultReceivedUnjudged(latest) =
                DelegatedLifecycleService::project_snapshot(&returned, same_state).unwrap()
            else {
                panic!("clarified FAIL")
            };
            assert_ne!(latest.return_record_id(), result.return_record_id());
            assert_eq!(
                latest.stage8_check_matrix().unwrap().outcome(),
                ody_domain::canonical_delegation::Stage8CheckMatrixOutcome::Fail
            );
        }
    }
}

#[test]
fn case6_stage8_bound_child_can_verify_but_cannot_write_and_root_cannot_substitute() {
    let directory = TestDirectory::new();
    let fixture = seed_stage8_bound_fixture(&directory.0);
    let (records, state) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::RuntimeBound(bound) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else {
        panic!("Stage 8 must be bound to a real child before the product effect check")
    };
    assert_eq!(state.attempt().unwrap().stage(), CanonicalStage::Verification);
    let before = c21_f_bytes(&fixture);
    let child = |command: &str, call: &str| {
        json!({"session_id":"session-old", "turn_id":bound.child_runtime_turn_id(),
            "agent_id":bound.runtime_agent_id(), "agent_type":"default",
            "hook_event_name":"PreToolUse", "tool_name":"Bash", "tool_use_id":call,
            "tool_input":{"command":command,"workdir":fixture.project_root}})
    };
    let check = c13_hook(&fixture, child("cargo fmt --check", "case6-stage8-fmt-check"));
    assert_ne!(check["hookSpecificOutput"]["permissionDecision"], "deny", "{check}");
    let test = c13_hook(&fixture, child("cargo test --offline", "case6-stage8-cargo-test"));
    assert_ne!(test["hookSpecificOutput"]["permissionDecision"], "deny", "{test}");
    let write = c13_hook(&fixture, child("cargo fmt", "case6-stage8-fmt-write"));
    assert_eq!(write["hookSpecificOutput"]["permissionDecision"], "deny", "{write}");
    assert!(write.to_string().contains("StageDisallowsProductEffect"));

    let mut root = child("cargo fmt --check", "case6-stage8-root-check");
    root["turn_id"] = json!("turn-stage4-owner");
    root.as_object_mut().unwrap().remove("agent_id");
    root.as_object_mut().unwrap().remove("agent_type");
    let root_response = c13_hook(&fixture, root);
    assert_eq!(root_response["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(root_response.to_string().contains("WrongActor"));
    assert!(root_response["systemMessage"].as_str().unwrap().contains("작업싸이클 모드"));
    assert!(!root_response.to_string().contains("판단 제출"));

    let mut old_child = child("cargo fmt --check", "case6-stage8-old-child-check");
    old_child["turn_id"] = json!("turn-c21-report-close-child-7");
    old_child["agent_id"] = json!("019f8575-4b98-74a3-a569-8a2d8f89b207");
    let old_response = c13_hook(&fixture, old_child);
    assert_eq!(old_response["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(old_response.to_string().contains("WrongActor"));

    let sequence = state.attempt().unwrap().sequence();
    let evidence = fixture
        .bootstrap_root
        .join(format!(".xavi/validation/cycle-1/stage8-attempt{sequence}/execution/terminal.stdout"));
    let structured = evidence.with_file_name("result.json");
    let as_root = |mut input: Value| {
        input["turn_id"] = json!("turn-stage4-owner");
        input.as_object_mut().unwrap().remove("agent_id");
        input.as_object_mut().unwrap().remove("agent_type");
        input
    };
    let temporary = fixture.bootstrap_root.join(format!(".xavi/validation/cycle-1/stage8-attempt{sequence}/tmp"));
    let command = format!("cd -- '{}' && mkdir -p '{}' && TMPDIR='{}' cargo test > '{}'",
        fixture.project_root.display(), temporary.display(), temporary.display(), evidence.display());
    let mut runtime_input = child(&command, "case15-runtime-paths");
    runtime_input["cwd"] = json!(fixture.bootstrap_root);
    runtime_input["tool_input"].as_object_mut().unwrap().remove("workdir");
    let response = c13_hook(&fixture, runtime_input.clone());
    assert_ne!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    let response = c13_hook(&fixture, as_root(runtime_input.clone()));
    assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    runtime_input["agent_id"] = json!("019f8575-4b98-74a3-a569-8a2d8f89b207");
    runtime_input["turn_id"] = json!("turn-c21-report-close-child-7");
    let response = c13_hook(&fixture, runtime_input);
    assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    let record = format!("python3 -c 'import pathlib,sys;pathlib.Path(sys.argv[1]).open(\"x\").write(sys.argv[2])' '{}' '{{\"observed\":true}}'", structured.display());
    let response = c13_hook(&fixture, child(&record, "case15-new-evidence-argument"));
    assert_ne!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    let root_capture = as_root(child(
        &format!("python3 -c 'print(1)' > '{}'", structured.display()), "root-evidence-capture",
    ));
    let response = c13_hook(&fixture, root_capture);
    assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    let prepare = format!("cd '{}' && mkdir -p '{}' && cargo test > '{}'",
        fixture.project_root.display(), evidence.parent().unwrap().display(), evidence.display());
    let mut prepare_input = child(&prepare, "current-evidence-parent");
    // The real host supplies command only; workdir is not present in Bash hook input.
    prepare_input["cwd"] = json!(fixture.bootstrap_root);
    prepare_input["tool_input"].as_object_mut().unwrap().remove("workdir");
    let response = c13_hook(&fixture, prepare_input.clone());
    assert_ne!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    let response = c13_hook(&fixture, as_root(prepare_input.clone()));
    assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    prepare_input["agent_id"] = json!("019f8575-4b98-74a3-a569-8a2d8f89b207");
    prepare_input["turn_id"] = json!("turn-c21-report-close-child-7");
    let response = c13_hook(&fixture, prepare_input);
    assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    for (program, tag) in [("cargo test", "cargo"), ("python3 -c 'print(1)'", "python")] {
        let capture = format!("{program} > '{}'", evidence.display());
        let response = c13_hook(&fixture, child(&capture, &format!("declared-capture-{tag}")));
        assert_ne!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
        let mixed = format!("{capture}; echo changed > '{}'", fixture.bootstrap_root.join("starter.md").display());
        let response = c13_hook(&fixture, child(&mixed, &format!("mixed-capture-{tag}")));
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    }
    let patch = |path: &Path, call: &str| {
        let mut input = child("", call);
        input["tool_name"] = json!("apply_patch");
        input["tool_input"] = json!({"command":format!(
            "*** Begin Patch\n*** Add File: {}\n+observed terminal output\n*** End Patch", path.display()
        )});
        input
    };
    let declared = patch(&evidence, "case12-declared-evidence");
    let response = c13_hook(&fixture, declared.clone());
    assert_ne!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    for path in [
        evidence.with_file_name("undeclared.txt"),
        fixture.bootstrap_root.join(".xavi/validation/cycle-1/stage8-attempt999/terminal.txt"),
        fixture.project_root.join("src/new-product.rs"),
    ] {
        let response =
            c13_hook(&fixture, patch(&path, &format!("case12-denied-{}", path.display())));
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    }
    let mut root_patch = declared.clone();
    root_patch["tool_use_id"] = json!("case12-root-evidence");
    root_patch["turn_id"] = json!("turn-stage4-owner");
    root_patch.as_object_mut().unwrap().remove("agent_id");
    root_patch.as_object_mut().unwrap().remove("agent_type");
    let response = c13_hook(&fixture, root_patch);
    assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    let mut previous = declared;
    previous["tool_use_id"] = json!("case12-old-child-evidence");
    previous["agent_id"] = json!("019f8575-4b98-74a3-a569-8a2d8f89b207");
    previous["turn_id"] = json!("turn-c21-report-close-child-7");
    let response = c13_hook(&fixture, previous);
    assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    fs::create_dir_all(evidence.parent().unwrap()).unwrap();
    fs::write(&evidence, b"original evidence").unwrap();
    fs::write(&structured, b"{\"observed\":true}").unwrap();
    let read = |path: &Path, call: &str| {
        let mut input = child("", call);
        input["tool_name"] = json!("Read");
        input["tool_input"] = json!({"file_path":path});
        input
    };
    for path in [&evidence, &structured] {
        let response = c13_hook(&fixture, read(path, "current-evidence-read"));
        assert_ne!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
        let response = c13_hook(&fixture, child(&format!("cat '{}'", path.display()), "current-evidence-cat"));
        assert_ne!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
        let response = c13_hook(&fixture, as_root(read(path, "root-evidence-read")));
        assert_ne!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    }
    let mut previous_read = read(&evidence, "previous-evidence-read");
    previous_read["agent_id"] = json!("019f8575-4b98-74a3-a569-8a2d8f89b207");
    previous_read["turn_id"] = json!("turn-c21-report-close-child-7");
    let response = c13_hook(&fixture, previous_read);
    assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    for path in [evidence.with_file_name("undeclared.stdout"),
        fixture.bootstrap_root.join(".xavi/validation/cycle-1/stage8-attempt999/terminal.stdout")] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"other evidence").unwrap();
        let response = c13_hook(&fixture, read(&path, "unowned-evidence-read"));
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    }
    #[cfg(unix)]
    {
        fs::rename(&structured, structured.with_file_name("unowned.json")).unwrap();
        std::os::unix::fs::symlink(structured.with_file_name("unowned.json"), &structured).unwrap();
        let response = c13_hook(&fixture, read(&structured, "aliased-evidence-read"));
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    }
    let response = c13_hook(&fixture, child(&format!("cargo test > '{}'", evidence.display()), "existing-capture"));
    assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    let response = c13_hook(&fixture, patch(&evidence, "case12-existing-evidence"));
    assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    assert_eq!(fs::read(&evidence).unwrap(), b"original evidence");
    assert_eq!(c21_f_bytes(&fixture), before);
}

#[test]
fn case13_followup_latest_stage8_report_and_delayed_receipts_preserve_all_turns() {
    use ody_domain::project_history::CanonicalAnchorV1;
    use ody_report_runtime::project_cycle_catalog_reader::ProjectDevelopmentReportReader;
    let directory = TestDirectory::new();
    let fixture = seed_report_fixture_with_stage8_result(&directory.0, Some("PASS"));
    let (records, state) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(mut result) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else {
        panic!("Stage 8 result")
    };
    let initial = result.clone();
    let mut calls = Vec::new();
    for sequence in 1..=2 {
        c13_review(&fixture, &result, &format!("stage8-review-{sequence}"));
        let pre = c13_followup_pre(result.bound(), &format!("stage8-call-{sequence}"));
        assert_ne!(
            c13_hook(&fixture, pre.clone())["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );
        calls.push(pre);
        let stop = json!({"session_id":"session-old", "turn_id":format!("stage8-followup-{sequence}"),
            "agent_id":result.bound().runtime_agent_id(), "agent_type":result.bound().runtime_agent_type(),
            "hook_event_name":"SubagentStop", "stop_hook_active":false,
            "last_assistant_message":String::from_utf8(result.exact_payload().to_vec()).unwrap()});
        assert_eq!(c13_hook(&fixture, stop.clone())["continue"], false);
        let after = c18_snapshot(&fixture.canonical);
        let mut replay = stop;
        replay["unused_transport_extension"] = json!(sequence);
        c13_hook(&fixture, replay);
        assert_eq!(c18_snapshot(&fixture.canonical), after);
        let DurableDelegatedLifecycleView::ResultReceivedUnjudged(latest) =
            DelegatedLifecycleService::project_snapshot(&after.0, state).unwrap()
        else {
            panic!("latest Stage 8 result")
        };
        result = latest;
    }
    let judge = vec![
        "judge".into(),
        "--db".into(),
        fixture.canonical.to_str().unwrap().to_owned(),
        "--cycle-id".into(),
        "cycle-1".into(),
        "--record-id".into(),
        "latest-stage8-accepted".into(),
        "--kind".into(),
        "accepted-for-report".into(),
        "--rationale".into(),
        "reviewed the latest complete matrix".into(),
    ];
    crate::canonical_cycle_entrypoint::run_protected(&judge, result.exact_payload().to_vec())
        .unwrap();
    let (accepted, next_state) = c18_snapshot(&fixture.canonical);
    assert_eq!(next_state.attempt().unwrap().stage(), CanonicalStage::ReportClose);
    let judgment = accepted.last().unwrap();
    assert_eq!(judgment.source().related_source_record_ids()[0], result.return_record_id());
    let prefix =
        ody_application::services::canonical_evidence_service::CanonicalPrefixReadService::new(
            CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
        )
        .read_prefix("cycle-1", judgment.order(), judgment.source().record_id())
        .unwrap();
    let cutoff = CanonicalAnchorV1::new(
        judgment.source().record_id(),
        judgment.order().get(),
        judgment.source().envelope_hash(),
        judgment.after_state().digest(),
        1,
        prefix.digest(),
    )
    .unwrap();
    for mut post in calls.into_iter().rev() {
        post["hook_event_name"] = json!("PostToolUse");
        post["tool_response"] = json!({});
        let response = c13_hook(&fixture, post);
        assert!(!response.to_string().contains("실패"), "{response}");
    }
    let after = c18_snapshot(&fixture.canonical);
    assert_eq!(after.1, next_state);
    assert_eq!(after.0.len(), accepted.len() + 2);
    let stage8 = after
        .0
        .iter()
        .filter(|r| r.source().stage() == CanonicalStage::Verification)
        .collect::<Vec<_>>();
    let latest =
        ody_application::services::delegated_lifecycle_service::followup::select_result(&stage8)
            .unwrap()
            .unwrap();
    assert_eq!(latest.source().record_id(), result.return_record_id());
    let reader =
        ProjectDevelopmentReportReader::open(&fixture.bootstrap_root, &fixture.project_root)
            .unwrap();
    let handoff = reader
        .freeze_stage9_reporter_input(
            "cycle-1",
            &cutoff,
            ody_domain::canonical_delegation::Stage9ReporterContractVersion::V3,
        )
        .unwrap();
    let packet: Value = serde_json::from_str(handoff.serialized_handoff()).unwrap();
    let text = packet.to_string();
    assert!(text.contains(result.return_record_id()));
    assert!(text.contains("reviewed the exact return"));
    assert!(text.contains("delegated_followup_history"));
    let catalog =
        ody_report_runtime::project_cycle_catalog_reader::ProjectCycleCatalogReader::open(
            &fixture.bootstrap_root,
        )
        .unwrap();
    let selection = catalog
        .project_cycle_operational_token_selection(&fixture.project_root, "cycle-1", None)
        .unwrap()
        .0;
    let count = selection.selected_scope().bindings().iter().filter(|binding| matches!(binding.target(),
        ody_domain::operational_token_usage::OperationalTokenUsageTarget::Child { runtime_agent_id, .. }
            if runtime_agent_id == initial.bound().runtime_agent_id())).count();
    assert_eq!(count, 3);
}

#[test]
fn case13_followup_owner_change_requires_a_new_explicit_review() {
    let directory = TestDirectory::new();
    let fixture = seed_stage4_recovery_fixture(
        &directory.0,
        Stage4RecoveryPhase::ResultReceivedUnjudged,
        None,
    );
    let (records, state) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else {
        panic!("initial result")
    };
    c13_review(&fixture, &result, "before-owner-change");
    let output =
        run_waiting_recovery_prompt(&fixture, &c21_same_session_recovery_raw("followup-new-owner"));
    assert_eq!(c21_next_operation(&output)["operation"], "ReserveDelegatedFollowup");
    let mut next_pre = c13_followup_pre(result.bound(), "new-owner-followup");
    next_pre["turn_id"] = json!("followup-new-owner");
    assert_eq!(
        c13_hook(&fixture, next_pre.clone())["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    c13_review(&fixture, &result, "new-owner-review");
    assert_ne!(c13_hook(&fixture, next_pre)["hookSpecificOutput"]["permissionDecision"], "deny");
    let (after, same_state) = c18_snapshot(&fixture.canonical);
    assert_eq!(same_state, state);
    let observations =
        ody_application::services::delegated_lifecycle_service::followup::observed(&after)
            .unwrap();
    assert_eq!(observations.len(), 2);
    assert!(observations[0].pre().is_none());
    assert!(observations[1].pre().is_some());
    let DurableDelegatedLifecycleView::FollowupPending(pending) =
        DelegatedLifecycleService::project_snapshot(&after, same_state).unwrap()
    else {
        panic!("new owner pending")
    };
    assert_eq!(pending.review().record_id(), "new-owner-review");
}

#[test]
fn case13_trace_storage_failure_preserves_original_post_response() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let before = c21_f_bytes(&fixture);
    let path = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
    let trace_before = fs::read(&path).unwrap();
    fs::create_dir(path.with_extension("sqlite3-journal")).unwrap();
    let raw = json!({"session_id":"session-old","turn_id":"turn-stage4-owner",
        "hook_event_name":"PostToolUse","tool_use_id":"trace-failed-write","tool_name":"Bash",
        "tool_input":{"command":"false"},"tool_response":{"exit_code":1,"stderr":"original failure"}});
    for turn in ["turn-stage4-owner", "turn-child-runtime-bound"] {
        for event in ["PreToolUse", "PostToolUse"] {
            for name in ["Bash", "Read"] {
                let mut ordinary = raw.clone();
                ordinary["turn_id"] = json!(turn);
                ordinary["hook_event_name"] = json!(event);
                ordinary["tool_name"] = json!(name);
                ordinary["cwd"] = json!(fixture.project_root);
                if name == "Read" {
                    ordinary["tool_input"] = json!({"file_path":"README.md"});
                }
                if event == "PreToolUse" {
                    ordinary.as_object_mut().unwrap().remove("tool_response");
                }
                let output = c13_hook(&fixture, ordinary);
                assert!(output["systemMessage"].as_str().unwrap().contains("활동 기록 실패"));
                assert!(output["hookSpecificOutput"].get("permissionDecision").is_none());
                if event == "PostToolUse" {
                    assert!(output["hookSpecificOutput"]["additionalContext"]
                        .as_str().unwrap().contains("원래 도구 결과"));
                }
            }
        }
    }
    assert_eq!(fs::read(&path).unwrap(), trace_before);
    let mut outside = raw.clone();
    outside["session_id"] = json!("ordinary-session");
    let outside_response = c13_hook(&fixture, outside);
    assert!(outside_response["systemMessage"].as_str().unwrap().contains("활동 기록 실패"));
    assert!(outside_response["hookSpecificOutput"]["additionalContext"].as_str().unwrap().contains("원래 도구 결과"));
    assert!(outside_response["hookSpecificOutput"].get("permissionDecision").is_none());
    let denied = c13_hook(&fixture, json!({"session_id":"session-old",
        "turn_id":"turn-stage4-owner", "hook_event_name":"PreToolUse",
        "tool_name":"Bash", "tool_use_id":"denied-with-trace-failure",
        "tool_input":{"command":"cargo test"}}));
    assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(denied["systemMessage"].as_str().unwrap().contains("활동 기록 실패"));
    let mut message = raw.clone();
    message["tool_name"] = json!("collaborationsend_message");
    message["tool_input"] = json!({"target":"missing-agent","message":"correction"});
    message["tool_response"] = json!({"isError":true,"error":"target not found"});
    let output = c13_hook(&fixture, message);
    assert!(output["systemMessage"].as_str().unwrap().contains("오류 결과 수신; 활동 기록 실패"));
    assert!(
        output["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("원래 도구 결과")
    );
    assert!(output["hookSpecificOutput"].get("permissionDecision").is_none());
    for event in ["PermissionRequest", "Interrupt"] {
        let output: Value = serde_json::from_slice(&run_waiting_recovery_prompt(
            &fixture,
            &serde_json::to_vec(&json!({"session_id":"session-old","turn_id":"turn-stage4-owner",
                "hook_event_name":event,"tool_name":"Bash","tool_input":{"command":"pwd"}}))
            .unwrap(),
        ))
        .unwrap();
        assert_eq!(
            output.as_object().unwrap().len(),
            1,
            "a trace failure must not decide approval or block interruption"
        );
        assert!(output["systemMessage"].as_str().unwrap().contains("활동 기록 실패"));
    }
    let installed = ProjectCodexHookManager::new(&fixture.bootstrap_root)
        .unwrap()
        .resolve_dispatch_target()
        .unwrap()
        .executable_path()
        .to_owned();
    let installed_bytes = fs::read(&installed).unwrap();
    fs::write(&installed, b"changed fixture payload").unwrap();
    for event in ["PreToolUse", "PostToolUse"] {
        let mut invalid_installation = raw.clone();
        invalid_installation["hook_event_name"] = json!(event);
        invalid_installation["tool_name"] = json!("Read");
        if event == "PreToolUse" {
            invalid_installation.as_object_mut().unwrap().remove("tool_response");
        }
        let output: Value = serde_json::from_slice(&run_waiting_recovery_prompt(
            &fixture,
            &serde_json::to_vec(&invalid_installation).unwrap(),
        ))
        .unwrap();
        let control = &output["hookSpecificOutput"];
        assert_eq!(control["hookEventName"], event);
        let reason = if event == "PreToolUse" {
            assert_eq!(control["permissionDecision"], "deny");
            &control["permissionDecisionReason"]
        } else {
            assert!(control.get("permissionDecision").is_none());
            &control["additionalContext"]
        };
        assert!(reason.as_str().unwrap().contains("정확히 설치된 실행 파일이 필요합니다"));
        assert!(output.get("decision").is_none() && output.get("continue").is_none());
    }
    for event in ["Stop", "PreCompact"] {
        let raw = serde_json::to_vec(&json!({"session_id":"session-old",
            "turn_id":"turn-stage4-owner","hook_event_name":event,
            "stop_hook_active":false,"trigger":"auto"}))
        .unwrap();
        let result = try_run_waiting_recovery_prompt(&fixture, &raw);
        if event == "Stop" {
            let output: Value = serde_json::from_slice(&result.unwrap()).unwrap();
            assert_eq!(output["decision"], "block");
            assert!(
                output["reason"]
                    .as_str()
                    .unwrap()
                    .contains("정확히 설치된 실행 파일이 필요합니다")
            );
        } else {
            assert!(
                result.unwrap_err().to_string().contains("정확히 설치된 실행 파일이 필요합니다")
            );
        }
    }
    fs::write(&installed, installed_bytes).unwrap();
    assert_eq!(c21_f_bytes(&fixture), before);
}
