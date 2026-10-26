use super::*;
use crate::codex_hook_entrypoint::{known, open_control, runtime_handoff_record_id};

#[test]
fn case1_stored_clarification_keeps_its_original_action_after_recovery_grammar_change() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "legacy-clarification",
        &"d3".repeat(32),
        RecoveryFixtureState::UserClarification,
    );
    let (prior, state) = c18_snapshot(&fixture.canonical);
    let raw = serde_json::to_vec(&answer(
        "session-old",
        "legacy-answer",
        "기존 답변에 작업_복구) 표식이 포함됨",
    ))
    .unwrap();
    let source = formal_handoff_source(
        "legacy-answer",
        state.attempt().unwrap().stage(),
        "session-old",
        "legacy-answer",
        prior.last().unwrap().source().record_id(),
        &raw,
    );
    // Legacy fixture at the adapter readback boundary: new intake deliberately rejects this
    // as clarification, while the stored typed WaitResume must retain its original meaning.
    let after = state.resume_wait(WaitReason::UserClarification).unwrap();
    let legacy = ody_application::ports::canonical_evidence_store::StoredCanonicalSource::new(
        NonZeroU64::new(prior.len() as u64 + 1).unwrap(),
        source,
        ody_domain::canonical_evidence::CycleStateFingerprint::of(state),
        ody_domain::canonical_evidence::CycleStateFingerprint::of(after),
        Some(PersistedCycleAction::clarification_wait_resume(state).unwrap()),
    );
    assert_eq!(legacy.validate_replay(state).unwrap(), after);
    let mut records = prior.clone();
    records.push(legacy);
    ody_application::ports::canonical_evidence_store::StoredCanonicalSource::validate_ordered_lineage(&records).unwrap();
    let position = records.len() - 1;
    assert!(matches!(records[position].action(), Some(PersistedCycleAction::WaitResume(_))));
    assert!(stored_source_is_formal_turn(&records, position));
    assert!(
        !ody_application::services::control_boundary_service::recovery_handoff_record_is_exact(
            &records, position
        )
    );
    assert_eq!(records[position].source().payload(), raw);
    assert_eq!(c18_snapshot(&fixture.canonical).0, prior);
}

fn answer(session: &str, turn: &str, prompt: &str) -> serde_json::Value {
    serde_json::json!({
        "session_id": session, "turn_id": turn,
        "hook_event_name": "UserPromptSubmit", "prompt": prompt,
    })
}

#[test]
fn case8_restart_retains_first_clarification_answer() {
    let directory = TestDirectory::new();
    for (name, fixture_state, installation) in [
        ("auto-answer", RecoveryFixtureState::UserClarification, "ac".repeat(32)),
    ] {
        let fixture = seed_recovery_fixture(&directory.0, name, &installation, fixture_state);
        let (before, state) = c18_snapshot(&fixture.canonical);
        let prompt = answer("new-root", "first-input", "요청 범위는 현재 계획의 파일들입니다.");
        let response = activity_trace::c13_hook(&fixture, prompt.clone());
        let (after, after_state) = c18_snapshot(&fixture.canonical);
        assert_eq!(after_state, state);
        assert_eq!(&after[..before.len()], before.as_slice());
        assert_eq!(after.len(), before.len() + 1, "{response}");
        assert_eq!(c21_recovery_authority(&fixture).runtime_session_id(), "new-root");
        assert_eq!(c21_history_shape(&fixture), (2, 1));
        if matches!(
            state.view(),
            CycleStateView::Waiting { reason: WaitReason::UserClarification, .. }
        ) {
            assert!(
                response["hookSpecificOutput"]["additionalContext"]
                    .as_str()
                    .unwrap()
                    .contains("xavi.clarification_candidate.v1"),
                "{response}"
            );
            let candidate: serde_json::Value = serde_json::from_slice(
                &fs::read(fixture.canonical.parent().unwrap().join("clarification-candidate.json"))
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(candidate["raw"], serde_json::to_string(&prompt).unwrap());
            assert_eq!(candidate["head_order"], after.len());
            assert!(
                response["hookSpecificOutput"]["additionalContext"]
                    .as_str()
                    .unwrap()
                    .contains("xavi.clarification_candidate.v1")
            );
        }
        activity_trace::c13_hook(&fixture, prompt);
        assert_eq!(c18_snapshot(&fixture.canonical), (after, state));
    }
}

#[test]
fn case8_blocked_restart_waits_for_manual_recovery() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "blocked-restart",
        &"ab".repeat(32),
        RecoveryFixtureState::BlockedUserRequest,
    );
    let before = c21_f_bytes(&fixture);
    let snapshot = c18_snapshot(&fixture.canonical);
    let start = serde_json::json!({
        "session_id":"new-root", "hook_event_name":"SessionStart", "source":"startup",
    });
    for _ in 0..2 {
        let response = activity_trace::c13_hook(&fixture, start.clone());
        let notice = response["systemMessage"].as_str().unwrap();
        assert!(notice.contains("진행이 중지된 상태"), "{response}");
        assert!(notice.contains("waiting recovery fixture"), "{response}");
        assert!(notice.contains(FORMAL_CYCLE_RECOVERY_MARKER));
        assert!(notice.contains(FORMAL_CYCLE_END_MARKER));
        assert_eq!(c21_f_bytes(&fixture), before);
    }
    for session in ["session-old", "new-root"] {
        let prompt = answer(session, "plain-input", "상태를 알려줘");
        for _ in 0..2 {
            let response = activity_trace::c13_hook(&fixture, prompt.clone());
            assert!(
                response["hookSpecificOutput"]["additionalContext"]
                    .as_str()
                    .unwrap()
                    .contains("자동으로 연결하거나 재개하지 않습니다")
            );
            assert_eq!(c21_f_bytes(&fixture), before);
            assert_eq!(
                c21_recovery_authority(&fixture).runtime_session_id(),
                "session-old"
            );
        }
    }
    let response = activity_trace::c13_hook(
        &fixture,
        answer("new-root", "manual-recovery", FORMAL_CYCLE_RECOVERY_MARKER),
    );
    assert_ne!(response["decision"], "block", "{response}");
    assert_eq!(
        c21_recovery_authority(&fixture).runtime_session_id(),
        "new-root"
    );
    let after = c18_snapshot(&fixture.canonical);
    assert_eq!(after.1, snapshot.1);
    assert_eq!(after.0.len(), snapshot.0.len() + 1);
    assert_eq!(c21_history_shape(&fixture), (2, 1));
}

#[test]
fn case8_blocked_automatic_intake_rejects_new_source_but_preserves_stored_lineage() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "blocked-intake",
        &"ad".repeat(32),
        RecoveryFixtureState::BlockedUserRequest,
    );
    let (records, state) = c18_snapshot(&fixture.canonical);
    let raw = serde_json::to_vec(&answer("new-root", "plain-input", "이전 작업 설명")).unwrap();
    let hash = Sha256Digest::of_payload(&raw);
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: runtime_handoff_record_id("cycle-1", hash),
            cycle_id: "cycle-1".to_owned(),
            source_ref: format!("cycle-1:codex-runtime-handoff:{hash}"),
            stage: state.attempt().unwrap().stage(),
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: "unix-nanos:3".to_owned(),
            runtime: RuntimeProvenance::new(
                known("runtime_session_ref", "new-root").unwrap(),
                known("runtime_turn_ref", "plain-input").unwrap(),
                known("logical_agent_id", "xavi-user").unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec![
                records.last().unwrap().source().record_id().to_owned(),
            ],
        },
        raw,
    )
    .unwrap();
    let authority = RecoveryAuthority::new(
        fixture.project_root.to_str().unwrap(),
        "new-root",
        "orchestra",
    )
    .unwrap();
    let control = open_control(&fixture.canonical).unwrap();
    assert!(
        control
            .append_runtime_handoff("cycle-1", &source, &authority)
            .is_err()
    );
    assert_eq!(c18_snapshot(&fixture.canonical), (records.clone(), state));

    // Preserve the prior persisted contract without admitting it as a new handoff.
    let fingerprint = ody_domain::canonical_evidence::CycleStateFingerprint::of(state);
    let mut stored = records.clone();
    stored.push(StoredCanonicalSource::new(
        NonZeroU64::new(records.len() as u64 + 1).unwrap(),
        source,
        fingerprint,
        fingerprint,
        Some(
            PersistedCycleAction::control(
                state,
                PersistedControlKind::CycleAuthority,
                authority.encode(),
            )
            .unwrap(),
        ),
    ));
    StoredCanonicalSource::validate_ordered_lineage(&stored).unwrap();
    assert!(
        ody_application::services::control_boundary_service::recovery_handoff_record_is_exact(
            &stored,
            stored.len() - 1,
        )
    );
    assert_eq!(
        ControlBoundaryService::recovery_authority_from_snapshot(&stored).unwrap(),
        authority
    );
    assert_eq!(c18_snapshot(&fixture.canonical), (records, state));
}

#[test]
fn case8_blocked_cycle_accepts_explicit_end_from_new_session() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "blocked-end",
        &"b2".repeat(32),
        RecoveryFixtureState::BlockedUserRequest,
    );
    let before = c18_snapshot(&fixture.canonical);
    let response = activity_trace::c13_hook(
        &fixture,
        answer("new-root", "manual-end", FORMAL_CYCLE_END_MARKER),
    );
    assert_ne!(response["decision"], "block", "{response}");
    let after = c18_snapshot(&fixture.canonical);
    assert_eq!(after.1.view(), CycleStateView::FinalClose);
    assert_eq!(&after.0[..before.0.len()], before.0.as_slice());
    assert!(matches!(after.0.last().unwrap().action(),
        Some(PersistedCycleAction::Judgment(action))
            if action.kind() == JudgmentKind::UserTerminated));
}

#[test]
fn case8_session_start_always_announces_mode_without_changing_authority() {
    let directory = TestDirectory::new();
    for (name, target, expected, installation) in [
        (
            "maintenance",
            RecoveryFixtureState::UnboundUserApproval,
            "일반모드(Ody 유지보수)",
            "ae".repeat(32),
        ),
        (
            "waiting",
            RecoveryFixtureState::UserApproval,
            "Ody 작업싸이클 모드",
            "af".repeat(32),
        ),
        (
            "pending",
            RecoveryFixtureState::Pending,
            "시작 준비가 완료되지 않았습니다",
            "b0".repeat(32),
        ),
        (
            "ambiguous",
            RecoveryFixtureState::Ambiguous,
            "Ody 시작 상태를 확인하지 못했습니다",
            "b1".repeat(32),
        ),
    ] {
        let fixture = seed_recovery_fixture(&directory.0, name, &installation, target);
        let before = fs::read(
            fixture
                .bootstrap_root
                .join(".xavi/codex-hooks/receipt.json"),
        )
        .unwrap();
        let canonical = fs::read(&fixture.canonical).ok();
        for _ in 0..2 {
            let response = activity_trace::c13_hook(
                &fixture,
                serde_json::json!({
                    "session_id":"new-root", "hook_event_name":"SessionStart", "source":"startup",
                }),
            );
            assert!(
                response["systemMessage"]
                    .as_str()
                    .unwrap()
                    .contains(expected),
                "{response}"
            );
            if target == RecoveryFixtureState::UserApproval {
                assert!(
                    response["systemMessage"]
                        .as_str()
                        .unwrap()
                        .contains("waiting recovery fixture")
                );
            }
            if target == RecoveryFixtureState::UnboundUserApproval {
                let notice = response["systemMessage"].as_str().unwrap();
                assert!(notice.contains("project/는 읽기만 허용"), "{response}");
                assert!(notice.contains("쓰기·실행·검사·빌드·설치는 허용하지 않습니다"), "{response}");
            }
            assert_eq!(fs::read(&fixture.canonical).ok(), canonical);
            assert_eq!(
                fs::read(
                    fixture
                        .bootstrap_root
                        .join(".xavi/codex-hooks/receipt.json")
                )
                .unwrap(),
                before
            );
        }
    }
}

#[test]
fn case8_same_turn_prompts_preserve_each_input_and_exact_replay() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::AwaitingInjection, None);
    let before = c18_snapshot(&fixture.canonical);
    let store = ody_project_system::codex_hook::BashAdmissionStore::new(
        &fixture.bootstrap_root,
        "cycle-1",
    )
    .unwrap();
    let prompts = [
        answer("session-old", "turn-stage4-owner", "모델 요청만 중단하고 남은 작업은 계속"),
        answer("session-old", "turn-case8", "기존 결과로 계속"),
        answer(
            "session-old",
            "turn-case8",
            "<send_user_message_question_reply>14생성 제외</send_user_message_question_reply>",
        ),
    ];
    // Actual UserPromptSubmit events may share a turn; keep raw receipt order across a lock.
    let lock = store.try_cycle_control_lock().unwrap();
    for prompt in &prompts {
        run_waiting_recovery_prompt(&fixture, &serde_json::to_vec(prompt).unwrap());
    }
    assert_eq!(c18_snapshot(&fixture.canonical), before);
    drop(lock);
    run_waiting_recovery_prompt(&fixture, &serde_json::to_vec(&prompts[2]).unwrap());
    let after = c18_snapshot(&fixture.canonical);
    assert_eq!(after.1, before.1);
    assert_eq!(&after.0[..before.0.len()], before.0.as_slice());
    assert_eq!(after.0.len(), before.0.len() + prompts.len());
    for (index, prompt) in prompts.iter().enumerate() {
        let position = before.0.len() + index;
        let record = &after.0[position];
        assert_eq!(record.source().payload(), serde_json::to_vec(prompt).unwrap());
        assert_eq!(
            record.source().related_source_record_ids(),
            [after.0[position - 1].source().record_id()]
        );
        assert!(stored_source_is_formal_turn(&after.0, position));
        // Older exact replays must not restore the earlier root or append a duplicate.
        run_waiting_recovery_prompt(&fixture, &serde_json::to_vec(prompt).unwrap());
        assert_eq!(c18_snapshot(&fixture.canonical), after);
    }
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory.open_existing(&fixture.canonical).unwrap(),
    ));
    let receipt = control
        .append_user_continuation(
            "cycle-1",
            after.0[before.0.len()].source(),
            &c21_recovery_authority(&fixture),
        )
        .unwrap();
    assert_eq!(receipt.disposition(), CommitDisposition::AlreadyPresent);
    assert_eq!(c18_snapshot(&fixture.canonical), after);
}

fn command(
    fixture: &WaitingRecoveryFixture,
    installed: &Path,
    values: &[(&str, &str)],
    payload: &[u8],
) -> String {
    let contract = NextOperationService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    let intent = operation_intent(
        &contract,
        RenderContext {
            executable: installed.to_str().unwrap(),
            database: fixture.canonical.to_str().unwrap(),
            repository_root: Some(fixture.bootstrap_root.to_str().unwrap()),
        },
    )
    .unwrap();
    let mut argv = vec![installed.to_str().unwrap().to_owned()];
    argv.extend(intent.argv_slots().iter().enumerate().map(|(index, slot)| {
        slot.clone().unwrap_or_else(|| {
            let flag = intent.argv_slots()[index - 1].as_deref().unwrap();
            match flag {
                "--stdin-sha256" => Sha256Digest::of_payload(payload).to_string(),
                "--stdin-byte-length" => payload.len().to_string(),
                _ => values
                    .iter()
                    .find(|(key, _)| *key == flag)
                    .unwrap_or_else(|| panic!("missing operation input {flag}"))
                    .1
                    .to_owned(),
            }
        })
    }));
    encode_single_shell_command(&argv).unwrap()
}

fn pre(
    fixture: &WaitingRecoveryFixture,
    installed: &Path,
    session: &str,
    turn: &str,
    command: &str,
    tool_id: &str,
) -> serde_json::Value {
    case4_run_hook(
        fixture,
        installed,
        serde_json::json!({
            "session_id": session, "turn_id": turn, "hook_event_name": "PreToolUse",
            "tool_name": "Bash", "tool_input": {"command": command}, "tool_use_id": tool_id,
        }),
    )["hookSpecificOutput"]
        .clone()
}

fn execute(
    installed: &Path,
    admitted: &serde_json::Value,
    payload: &[u8],
) -> super::super::EntryResult<()> {
    assert_eq!(admitted["permissionDecision"], "allow", "{admitted}");
    let argv = parse_single_shell_command(admitted["updatedInput"]["command"].as_str().unwrap())?;
    with_test_hook_executable(installed, || {
        run_protected_cycle_with_io(&argv[2..], &mut Cursor::new(payload))
    })
}

#[test]
fn case13_candidate_replacement_wrong_turn_and_new_session_require_exact_boundaries() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "case13-rejected",
        &"d3".repeat(32),
        RecoveryFixtureState::UserClarification,
    );
    let manager = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap();
    let installed = manager.resolve_dispatch_target().unwrap().executable_path().to_path_buf();
    let candidate_path = fixture.canonical.parent().unwrap().join("clarification-candidate.json");
    case4_run_hook(
        &fixture,
        &installed,
        serde_json::json!({
            "session_id": "session-new", "hook_event_name": "SessionStart", "source": "startup",
        }),
    );
    let mut external_answer = answer("session-new", "turn-new", "질문에 대한 답변입니다.");
    external_answer["cwd"] = serde_json::json!(directory.repository());
    let notice = case4_run_hook(&fixture, &installed, external_answer);
    assert_eq!(notice, serde_json::json!({"systemMessage":"[Ody] 일반 입력 확인\n현재 단계: Stage 1/10 · 요청 접수 · 단계 실행 순번 1 · 대기"}));
    assert!(!candidate_path.exists());

    let event = answer("session-old", "turn-answer", "첫 번째 답변");
    let digest = Sha256Digest::of_payload(&serde_json::to_vec(&event).unwrap()).to_string();
    case4_run_hook(&fixture, &installed, event);
    let clarify = command(
        &fixture,
        &installed,
        &[("--record-id", "selected-answer"), ("--candidate-sha256", &digest)],
        b"",
    );
    let mut stale_head = parse_single_shell_command(&clarify).unwrap();
    let hash_index = stale_head.iter().position(|arg| arg == "--snapshot-head-hash").unwrap() + 1;
    stale_head[hash_index] = "0".repeat(64);
    assert_eq!(
        pre(
            &fixture,
            &installed,
            "session-old",
            "turn-answer",
            &encode_single_shell_command(&stale_head).unwrap(),
            "stale-head"
        )["permissionDecision"],
        "deny",
    );
    for (session, turn) in [("session-other", "turn-answer"), ("session-old", "turn-other")] {
        assert_eq!(
            pre(&fixture, &installed, session, turn, &clarify, "wrong-turn")["permissionDecision"],
            "deny"
        );
    }
    let admitted =
        pre(&fixture, &installed, "session-old", "turn-answer", &clarify, "candidate-changed");
    let replacement_notice = case4_run_hook(
        &fixture,
        &installed,
        answer("session-old", "turn-later", "지금은 다른 작업을 해줘."),
    );
    let error = execute(&installed, &admitted, b"").unwrap_err().to_string();
    assert!(error.contains("PreEffectRejected"), "{error}; admission: {admitted}");
    assert_eq!(
        pre(&fixture, &installed, "session-old", "turn-answer", &clarify, "stale-candidate")["permissionDecision"],
        "deny"
    );
    fs::write(&candidate_path, b"invalid candidate").unwrap();
    assert_eq!(
        pre(&fixture, &installed, "session-old", "turn-answer", &clarify, "invalid-candidate")["permissionDecision"],
        "deny"
    );
    assert_eq!(case4_record_count(&fixture), 4, "replacement intake: {replacement_notice}");

    case4_run_hook(
        &fixture,
        &installed,
        answer("session-new", "turn-recovery", FORMAL_CYCLE_RECOVERY_MARKER),
    );
    let history_after_recovery = c21_history_shape(&fixture);
    let event = answer("session-new", "turn-recovered-answer", "복구한 뒤 실제 질문에 답합니다.");
    let digest = Sha256Digest::of_payload(&serde_json::to_vec(&event).unwrap()).to_string();
    case4_run_hook(&fixture, &installed, event);
    let clarify = command(
        &fixture,
        &installed,
        &[("--record-id", "recovered-answer"), ("--candidate-sha256", &digest)],
        b"",
    );
    execute(
        &installed,
        &pre(
            &fixture,
            &installed,
            "session-new",
            "turn-recovered-answer",
            &clarify,
            "recovered-answer-tool",
        ),
        b"",
    )
    .unwrap();
    let evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
    );
    assert!(
        matches!(evidence.replay_cycle("cycle-1").unwrap().view(), CycleStateView::Active(attempt) if attempt.stage() == CanonicalStage::UserRequest && attempt.sequence().get() == 2)
    );
    assert_eq!(c21_history_shape(&fixture), history_after_recovery);
}

#[test]
fn case13_other_states_keep_their_operation_after_plain_continuation() {
    let directory = TestDirectory::new();
    for target in [RecoveryFixtureState::UserApproval, RecoveryFixtureState::OrchestraPlan] {
        let fixture = seed_recovery_fixture(
            &directory.0,
            if target == RecoveryFixtureState::UserApproval {
                "case13-approval"
            } else {
                "case13-active"
            },
            &"e3".repeat(32),
            target,
        );
        let manager = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap();
        let installed = manager.resolve_dispatch_target().unwrap().executable_path().to_path_buf();
        let before = case4_record_count(&fixture);
        let event = answer("session-old", "turn-casual", "자연어 답변");
        let response = case4_run_hook(&fixture, &installed, event.clone());
        assert!(
            response["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .unwrap()
                .contains("보충 입력이 현재 정식 턴에 연결")
        );
        let notice = response["hookSpecificOutput"]["additionalContext"].as_str().unwrap();
        assert!(notice.contains("상태 스냅샷의 명령을 재사용하지 말고"));
        assert!(notice.contains("최신 head와 argv"));
        assert!(!notice.contains("\"next_operation\""), "do not repeat the full control context");
        assert!(!fixture.canonical.parent().unwrap().join("clarification-candidate.json").exists());
        assert_eq!(case4_record_count(&fixture), before + 1);
        let contract = NextOperationService::new(
            CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
        )
        .inspect("cycle-1")
        .unwrap();
        assert_eq!(
            contract.operation(),
            Some(if target == RecoveryFixtureState::UserApproval {
                NextOperation::SubmitPlanDecision
            } else {
                NextOperation::AppendOrchestraPlan
            })
        );
    }
}

#[test]
fn case6_late_prompt_cannot_supersede_a_later_explicit_approval_turn() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "case6-late-before-approval",
        &"e4".repeat(32),
        RecoveryFixtureState::UserApproval,
    );
    let manager = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap();
    let installed = manager.resolve_dispatch_target().unwrap().executable_path().to_path_buf();
    let before = c18_snapshot(&fixture.canonical);
    let a = answer("session-old", "turn-case6-a", "A 보충 질문");
    let a_raw = serde_json::to_vec(&a).unwrap();
    let admission_store = ody_project_system::codex_hook::BashAdmissionStore::new(
        &fixture.bootstrap_root,
        "cycle-1",
    )
    .unwrap();
    let lock = admission_store.try_cycle_control_lock().unwrap();
    let held = case4_run_hook(&fixture, &installed, a.clone());
    assert!(
        held["hookSpecificOutput"]["additionalContext"].as_str().unwrap().contains("원문은 보관됐으며 정식 권한 연결은 보류됐습니다"),
        "{held}"
    );
    assert_eq!(c18_snapshot(&fixture.canonical), before);
    drop(lock);

    let b = answer(
        "session-old",
        "turn-case6-b",
        &format!("{FORMAL_CYCLE_PLAN_DECISION_MARKER} 기존 계획을 승인합니다."),
    );
    case4_run_hook(&fixture, &installed, b);
    let after_b = c18_snapshot(&fixture.canonical);
    assert!(after_b.0.len() > before.0.len());
    let b_id = after_b.0.last().unwrap().source().record_id().to_owned();
    assert!(stored_source_is_formal_turn(&after_b.0, after_b.0.len() - 1));

    case4_run_hook(&fixture, &installed, a);
    assert_eq!(c18_snapshot(&fixture.canonical), after_b);
    let c = answer("session-old", "turn-case6-c", "B 이후 새 보충");
    let c_raw = serde_json::to_vec(&c).unwrap();
    case4_run_hook(&fixture, &installed, c);
    let after_c = c18_snapshot(&fixture.canonical);
    assert_eq!(after_c.1, after_b.1);
    assert_eq!(after_c.0.len(), after_b.0.len() + 1);
    let last = after_c.0.last().unwrap();
    assert_eq!(last.source().payload(), c_raw);
    assert_eq!(last.source().related_source_record_ids(), [b_id]);
    assert!(matches!(last.action(), Some(PersistedCycleAction::Control(action))
        if action.kind() == PersistedControlKind::UserContinuation));
    assert!(after_c.0.iter().all(|record| record.source().payload() != a_raw));
}

#[test]
fn case13_stage3_clarification_preserves_the_explicit_plan_approval() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "case13-stage3",
        &"f3".repeat(32),
        RecoveryFixtureState::UserApproval,
    );
    let manager = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap();
    let installed = manager.resolve_dispatch_target().unwrap().executable_path().to_path_buf();
    case4_run_hook(
        &fixture,
        &installed,
        answer(
            "session-old",
            "turn-approval",
            &format!("{FORMAL_CYCLE_PLAN_DECISION_MARKER} 계획은 승인하고 출력 형식을 확인해줘."),
        ),
    );
    let approval = command(
        &fixture,
        &installed,
        &[
            ("cycle", "approve"),
            ("--record-id", "explicit-approval"),
            ("--revision", "revision-1"),
            ("--approved-scope", "original plan scope"),
        ],
        b"",
    );
    execute(
        &installed,
        &pre(&fixture, &installed, "session-old", "turn-approval", &approval, "approve-plan"),
        b"",
    )
    .unwrap();
    let question = b"Which output format is required?";
    let wait = command(
        &fixture,
        &installed,
        &[
            ("--record-id", "stage3-question"),
            ("--kind", "clarification-required"),
            ("--rationale", "output format is missing"),
        ],
        question,
    );
    execute(
        &installed,
        &pre(&fixture, &installed, "session-old", "turn-approval", &wait, "stage3-wait"),
        question,
    )
    .unwrap();
    let event = answer("session-old", "turn-stage3-answer", "Markdown으로 작성해.");
    let raw = serde_json::to_vec(&event).unwrap();
    let digest = Sha256Digest::of_payload(&raw).to_string();
    case4_run_hook(&fixture, &installed, event);
    let clarify = command(
        &fixture,
        &installed,
        &[("--record-id", "stage3-answer"), ("--candidate-sha256", &digest)],
        b"",
    );
    execute(
        &installed,
        &pre(&fixture, &installed, "session-old", "turn-stage3-answer", &clarify, "stage3-resume"),
        b"",
    )
    .unwrap();
    let evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
    );
    assert!(
        matches!(evidence.replay_cycle("cycle-1").unwrap().view(), CycleStateView::Active(attempt) if attempt.stage() == CanonicalStage::UserApproval && attempt.sequence().get() == 4)
    );
    let records = evidence.read_cycle("cycle-1").unwrap();
    assert_eq!(
        records
            .iter()
            .filter(|record| record.source().kind() == CanonicalSourceKind::UserApproval)
            .count(),
        1
    );
    let accepted = command(
        &fixture,
        &installed,
        &[
            ("--record-id", "plan-accepted"),
            ("--kind", "approved"),
            ("--rationale", "the explicitly approved scope is now clear"),
        ],
        &raw,
    );
    execute(
        &installed,
        &pre(&fixture, &installed, "session-old", "turn-stage3-answer", &accepted, "judge-plan"),
        &raw,
    )
    .unwrap();
    assert!(
        matches!(evidence.replay_cycle("cycle-1").unwrap().view(), CycleStateView::Active(attempt) if attempt.stage() == CanonicalStage::ImplementationPlanning)
    );
}
