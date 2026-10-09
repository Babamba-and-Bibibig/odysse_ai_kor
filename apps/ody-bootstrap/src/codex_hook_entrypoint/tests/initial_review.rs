use super::*;
use serde_json::json;

#[test]
fn case8_continuation_owner_can_review_and_launch_dispatch() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::AwaitingInjection, None);
    let prompt = json!({"session_id":"session-old", "turn_id":"turn-case8-owner",
        "hook_event_name":"UserPromptSubmit", "prompt":"기존 근거로 남은 검증을 계속"});
    run_waiting_recovery_prompt(&fixture, &serde_json::to_vec(&prompt).unwrap());
    crate::canonical_cycle_entrypoint::run_protected(
        &[
            "dispatch".into(),
            "--db".into(),
            fixture.canonical.to_str().unwrap().into(),
            "--cycle-id".into(),
            "cycle-1".into(),
            "--record-id".into(),
            "case8-injection".into(),
            "--dispatch-id".into(),
            "case8-dispatch".into(),
            "--logical-agent-id".into(),
            "c18_planning_dispatch_reserved".into(),
            "--purpose".into(),
            "Review existing evidence under the updated scope".into(),
            "--repo-root".into(),
            fixture.bootstrap_root.to_str().unwrap().into(),
        ],
        b"Use the preserved evidence without new model requests".to_vec(),
    )
    .unwrap();
    let (before_review, state) = c18_snapshot(&fixture.canonical);
    case15_review_initial(&fixture, "case8-injection", "case8-approve", "Approve").unwrap();
    let (approved, _) = c18_snapshot(&fixture.canonical);
    let review = approved.last().unwrap();
    for (runtime, related) in [
        (c18_root_runtime(), vec!["case8-injection".to_owned()]),
        (review.source().runtime().clone(), vec!["other-instruction".to_owned()]),
    ] {
        let invalid = StoredCanonicalSource::new(
            review.order(),
            c21_report_close_source(
                review.source().record_id(),
                review.source().stage(),
                CanonicalRole::Orchestra,
                CanonicalSourceKind::OrchestraJudgment,
                runtime,
                related,
                review.source().payload().to_vec(),
            ),
            review.before_state(),
            review.after_state(),
            review.action().cloned(),
        );
        assert!(ody_application::services::delegated_lifecycle_service::initial_review::validate_record(
            &invalid, &before_review,
        ).is_err());
    }
    let contract = NextOperationService::new(
        CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    assert_eq!(contract.operation(), Some(NextOperation::LaunchReservedDelegation));
    let output = activity_trace::c13_hook(
        &fixture,
        serde_json::from_slice(&c18_stage4_tool_raw_for_turn(
            Stage4RecoveryPhase::DispatchReserved,
            "PreToolUse",
            "turn-case8-owner",
        ))
        .unwrap(),
    );
    assert_ne!(output["hookSpecificOutput"]["permissionDecision"], "deny", "{output}");
    assert!(matches!(
        DelegatedLifecycleService::project_snapshot(&c18_snapshot(&fixture.canonical).0, state,)
            .unwrap(),
        DurableDelegatedLifecycleView::DispatchPreObserved(_)
    ));
    let later = json!({"session_id":"session-old", "turn_id":"turn-case8-later",
        "hook_event_name":"UserPromptSubmit", "prompt":"이미 실행한 담당의 결과를 보존"});
    run_waiting_recovery_prompt(&fixture, &serde_json::to_vec(&later).unwrap());
    run_waiting_recovery_prompt(
        &fixture,
        &c18_stage4_tool_raw_for_turn(
            Stage4RecoveryPhase::DispatchReserved,
            "PostToolUse",
            "turn-case8-owner",
        ),
    );
    assert!(matches!(
        DelegatedLifecycleService::project_snapshot(&c18_snapshot(&fixture.canonical).0, state,)
            .unwrap(),
        DurableDelegatedLifecycleView::DispatchPostObserved(_)
    ));
}

#[test]
fn case8_new_continuation_requires_revision_of_unlaunched_old_instruction() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchReserved, None);
    let (before, _) = c18_snapshot(&fixture.canonical);
    let injection_id = before.last().unwrap().source().record_id();
    let prompt = json!({"session_id":"session-old", "turn_id":"turn-case8-owner",
        "hook_event_name":"UserPromptSubmit", "prompt":"생성 검사를 제외해 지시 범위를 갱신"});
    run_waiting_recovery_prompt(&fixture, &serde_json::to_vec(&prompt).unwrap());
    assert!(
        case15_review_initial(&fixture, injection_id, "case8-stale-approve", "Approve").is_err()
    );
    case15_review_initial(&fixture, injection_id, "case8-revise", "Revise").unwrap();
    let contract = NextOperationService::new(
        CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    assert_eq!(contract.operation(), Some(NextOperation::ReserveDelegatedDispatch));
    let output = activity_trace::c13_hook(
        &fixture,
        serde_json::from_slice(&c18_stage4_tool_raw(
            Stage4RecoveryPhase::DispatchReserved,
            "PreToolUse",
        ))
        .unwrap(),
    );
    assert_eq!(output["hookSpecificOutput"]["permissionDecision"], "deny", "{output}");
}

pub(super) fn case15_preserve_owner(
    fixture: &WaitingRecoveryFixture,
    phase: Stage4RecoveryPhase,
    cross_session: bool,
) {
    let (before, state) = c18_snapshot(&fixture.canonical);
    let view = DelegatedLifecycleService::project_snapshot(&before, state).unwrap();
    let recovery = serde_json::to_vec(&json!({"session_id":if cross_session {"session-new"} else {"session-old"},
        "turn_id":"turn-case15-owner", "hook_event_name":"UserPromptSubmit", "prompt":FORMAL_CYCLE_RECOVERY_MARKER})).unwrap();
    run_waiting_recovery_prompt(fixture, &recovery);
    let (adopted, after_state) = c18_snapshot(&fixture.canonical);
    assert_eq!(after_state, state);
    assert_eq!(adopted.len(), before.len() + 1);
    assert_eq!(DelegatedLifecycleService::project_snapshot(&adopted, state).unwrap(), view);
    run_waiting_recovery_prompt(fixture, &recovery);
    assert_eq!(c18_snapshot(&fixture.canonical).0, adopted);
    if let Some((record, action)) = before.iter().find_map(|record| match record.action() {
        Some(PersistedCycleAction::DelegatedDispatch(action))
            if action.boundary().phase()
                == ody_domain::canonical_delegation::DelegatedDispatchPhase::PreToolUse =>
        {
            Some((record, action))
        }
        _ => None,
    }) {
        let receipt = DelegatedLifecycleService::new(
            CanonicalEvidenceStoreFactory.open_existing(&fixture.canonical).unwrap(),
        )
        .observe_pre_tool_use(
            state,
            record.order().get() - 1,
            record.source().clone(),
            action.boundary().clone(),
        )
        .unwrap();
        assert_eq!(receipt.receipt().disposition(), CommitDisposition::AlreadyPresent);
        assert_eq!(c18_snapshot(&fixture.canonical).0, adopted);
    }
    if phase == Stage4RecoveryPhase::DispatchReserved {
        let id = view.injection().unwrap().dispatch_id();
        assert!(!id.is_empty());
        let injection_id = before.last().unwrap().source().record_id();
        assert!(
            case15_review_initial(fixture, injection_id, "new-owner-approve-old", "Approve")
                .is_err()
        );
        case15_review_initial(fixture, injection_id, "new-owner-revise", "Revise").unwrap();
        let args = vec![
            "dispatch".into(),
            "--db".into(),
            fixture.canonical.to_str().unwrap().into(),
            "--cycle-id".into(),
            "cycle-1".into(),
            "--record-id".into(),
            "new-owner-injection".into(),
            "--dispatch-id".into(),
            "new-owner-dispatch".into(),
            "--logical-agent-id".into(),
            view.injection().unwrap().logical_agent_id().into(),
            "--purpose".into(),
            "Continue the approved planning under the recovered owner".into(),
            "--repo-root".into(),
            fixture.bootstrap_root.to_str().unwrap().into(),
        ];
        crate::canonical_cycle_entrypoint::run_protected(
            &args,
            b"Prepare the same plan after checking the current context".to_vec(),
        )
        .unwrap();
        case15_review_initial(fixture, "new-owner-injection", "new-owner-approval", "Approve")
            .unwrap();
        let (revised, revised_state) = c18_snapshot(&fixture.canonical);
        assert_eq!(revised_state, state);
        let new_view = DelegatedLifecycleService::project_snapshot(&revised, state).unwrap();
        let injected = new_view.injection().unwrap();
        assert_eq!(injected.expected_runtime_turn_id(), "turn-case15-owner");
        for event in ["PreToolUse", "PostToolUse"] {
            let mut raw: serde_json::Value =
                serde_json::from_slice(&c18_stage4_tool_raw(phase, event)).unwrap();
            raw["session_id"] = json!(injected.expected_runtime_session_id());
            raw["turn_id"] = json!(injected.expected_runtime_turn_id());
            let output = activity_trace::c13_hook(fixture, raw);
            assert_ne!(output["hookSpecificOutput"]["permissionDecision"], "deny", "{output}");
        }
        for event in ["SubagentStart", "SubagentStop"] {
            let final_text = (event == "SubagentStop").then(|| {
                format!("{}\nActual recovered plan", injected.delegated_return_correlation_line())
            });
            let mut raw: serde_json::Value =
                serde_json::from_slice(&c18_subagent_raw(phase, event, final_text)).unwrap();
            raw["session_id"] = json!(injected.expected_runtime_session_id());
            activity_trace::c13_hook(fixture, raw);
        }
        assert!(matches!(
            DelegatedLifecycleService::project_snapshot(&c18_snapshot(&fixture.canonical).0, state)
                .unwrap(),
            DurableDelegatedLifecycleView::ResultReceivedUnjudged(_)
        ));
        return;
    }
    if matches!(
        phase,
        Stage4RecoveryPhase::AwaitingInjection | Stage4RecoveryPhase::ResultReceivedUnjudged
    ) {
        return;
    }
    let logical = view.injection().unwrap().logical_agent_id();
    for tool in ["interrupt_agent", "send_message"] {
        let result = activity_trace::c13_hook(
            fixture,
            json!({"session_id":"session-old", "turn_id":"turn-stage4-owner",
            "hook_event_name":"PreToolUse", "tool_use_id":format!("old-{tool}"), "tool_name":tool, "tool_input":{"target":logical,"message":"late"}}),
        );
        assert_eq!(result["hookSpecificOutput"]["permissionDecision"] == "deny", true, "{result}");
    }
    let final_message = format!(
        "{}\nThe actual final result",
        view.injection().unwrap().delegated_return_correlation_line()
    );
    if phase == Stage4RecoveryPhase::RuntimeStartedAwaitingPost {
        // Same Pre/UUID/child turn can Stop before the matching Post arrives.
        let before_stop = c18_snapshot(&fixture.canonical);
        let mut foreign: serde_json::Value = serde_json::from_slice(&c18_subagent_raw(
            phase,
            "SubagentStop",
            Some(final_message.clone()),
        ))
        .unwrap();
        foreign["agent_id"] = json!("019f8575-4b98-74a3-a569-8a2d8f89b299");
        activity_trace::c13_hook(fixture, foreign);
        assert_eq!(c18_snapshot(&fixture.canonical), before_stop);
        run_waiting_recovery_prompt(
            fixture,
            &c18_subagent_raw(phase, "SubagentStop", Some(final_message.clone())),
        );
        assert!(matches!(
            DelegatedLifecycleService::project_snapshot(&c18_snapshot(&fixture.canonical).0, state)
                .unwrap(),
            DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(_)
        ));
    }
    if matches!(
        phase,
        Stage4RecoveryPhase::DispatchPreObserved
            | Stage4RecoveryPhase::RuntimeStartedAwaitingPost
            | Stage4RecoveryPhase::EarlyStopReceivedAwaitingPost
    ) {
        run_waiting_recovery_prompt(fixture, &c18_stage4_tool_raw(phase, "PostToolUse"));
    }
    if matches!(
        phase,
        Stage4RecoveryPhase::DispatchPreObserved | Stage4RecoveryPhase::DispatchPostObserved
    ) {
        run_waiting_recovery_prompt(fixture, &c18_subagent_raw(phase, "SubagentStart", None));
    }
    if matches!(
        phase,
        Stage4RecoveryPhase::DispatchPreObserved
            | Stage4RecoveryPhase::DispatchPostObserved
            | Stage4RecoveryPhase::RuntimeBound
    ) {
        run_waiting_recovery_prompt(
            fixture,
            &c18_subagent_raw(phase, "SubagentStop", Some(final_message)),
        );
    }
    let (returned, returned_state) = c18_snapshot(&fixture.canonical);
    assert_eq!(returned_state, state);
    assert!(
        matches!(
            DelegatedLifecycleService::project_snapshot(&returned, state).unwrap(),
            DurableDelegatedLifecycleView::ResultReceivedUnjudged(_)
        ),
        "{phase:?}"
    );
    if cross_session {
        assert_eq!(c18_continuation(fixture).0, 1);
    }
}

pub(super) fn case15_review_initial(
    fixture: &WaitingRecoveryFixture,
    injection_id: &str,
    record_id: &str,
    decision: &str,
) -> super::super::EntryResult<()> {
    crate::canonical_cycle_entrypoint::run_protected(
        &[
            "dispatch-review".into(),
            "--db".into(),
            fixture.canonical.to_str().unwrap().into(),
            "--cycle-id".into(),
            "cycle-1".into(),
            "--record-id".into(),
            record_id.into(),
            "--injection-record-id".into(),
            injection_id.into(),
        ],
        serde_json::to_vec(
            &json!({"decision":decision, "summary":"Reviewed purpose, information, scope and completion criteria", "rationale":"Checked the approved scope and prerequisites"}),
        )?,
    )?;
    Ok(())
}

#[test]
fn case15_issued_instruction_launches_without_synthetic_review() {
    let directory = TestDirectory::new();
    let phase = Stage4RecoveryPhase::DispatchReserved;
    let fixture = seed_stage4_recovery_fixture(&directory.0, phase, None);
    let (before, state) = c18_snapshot(&fixture.canonical);
    let contract = NextOperationService::new(
        CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    let launch = contract.launch().unwrap();
    let instruction_id = launch.injection_record_id().to_owned();
    assert_eq!(contract.operation(), Some(NextOperation::LaunchReservedDelegation));
    let rendered: serde_json::Value =
        serde_json::from_str(&crate::next_operation_renderer::render(
            &contract,
            crate::next_operation_renderer::RenderContext {
                executable: fixture.executable.to_str().unwrap(),
                database: fixture.canonical.to_str().unwrap(),
                repository_root: Some(fixture.bootstrap_root.to_str().unwrap()),
            },
        ))
        .unwrap();
    assert_eq!(rendered["initial_review"]["operation"], "ReviewDelegatedDispatch");
    let manager = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap();
    let context = manager.resolve_installed_context(&fixture.installation_id).unwrap();
    let intent = super::super::case4_operation_intent(
        &context,
        &c18_root(&fixture),
        &fixture.executable,
        "ReviewDelegatedDispatch",
        None,
    )
    .unwrap()
    .unwrap();
    assert_eq!(intent.operation(), NextOperation::ReviewDelegatedDispatch);
    let pre = serde_json::from_slice(&c18_stage4_tool_raw(phase, "PreToolUse")).unwrap();
    let response = activity_trace::c13_hook(&fixture, pre);
    assert_ne!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    let (after, after_state) = c18_snapshot(&fixture.canonical);
    assert_eq!(after_state, state);
    assert_eq!(&after[..before.len()], before.as_slice());
    assert_eq!(after.len(), before.len() + 1);
    assert_eq!(after.last().unwrap().source().related_source_record_ids(), &[instruction_id]);
    assert!(after.iter().all(|r| !matches!(r.action(), Some(PersistedCycleAction::Control(a)) if a.kind() == PersistedControlKind::InitialDispatchReview)));
    assert!(matches!(
        DelegatedLifecycleService::project_snapshot(&after, state).unwrap(),
        DurableDelegatedLifecycleView::DispatchPreObserved(_)
    ));
}

#[test]
fn case15_initial_review_revision_and_launch() {
    use ody_application::ports::canonical_evidence_store::StoredCanonicalSource;

    let directory = TestDirectory::new();
    let phase = Stage4RecoveryPhase::DispatchReserved;
    let fixture = seed_stage4_recovery_fixture(&directory.0, phase, None);
    let (before, state) = c18_snapshot(&fixture.canonical);
    let initial = before.last().unwrap().clone();
    let inspect = || {
        NextOperationService::new(
            CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
        )
        .inspect("cycle-1")
        .unwrap()
    };
    let contract = inspect();
    assert_eq!(contract.operation(), Some(NextOperation::LaunchReservedDelegation));
    let material = contract.launch().unwrap();
    assert_eq!(material.injection_record_id(), initial.source().record_id());
    let review_contract = contract.initial_review_operation().unwrap();
    let rendered: serde_json::Value =
        serde_json::from_str(&crate::next_operation_renderer::render(
            &review_contract,
            crate::next_operation_renderer::RenderContext {
                executable: "ody-bootstrap",
                database: fixture.canonical.to_str().unwrap(),
                repository_root: Some(fixture.bootstrap_root.to_str().unwrap()),
            },
        ))
        .unwrap();
    let read_args = rendered["prepared_instruction"]["read_argv"]
        .as_array()
        .unwrap()
        .iter()
        .skip(1)
        .map(|s| s.as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    crate::canonical_cycle_entrypoint::run(&read_args).unwrap();
    assert_eq!(c18_snapshot(&fixture.canonical).0, before);
    case15_review_initial(&fixture, initial.source().record_id(), "revise-1", "Revise").unwrap();
    case15_review_initial(&fixture, initial.source().record_id(), "revise-1", "Revise").unwrap();
    let revised_before_launch = c18_snapshot(&fixture.canonical);
    let pre = serde_json::from_slice(&c18_stage4_tool_raw(phase, "PreToolUse")).unwrap();
    assert_eq!(activity_trace::c13_hook(&fixture, pre)["hookSpecificOutput"]["permissionDecision"], "deny");
    assert_eq!(c18_snapshot(&fixture.canonical), revised_before_launch);
    assert!(
        case15_review_initial(&fixture, initial.source().record_id(), "stale-approve", "Approve")
            .is_err()
    );
    assert_eq!(inspect().operation(), Some(NextOperation::ReserveDelegatedDispatch));
    let next_id = inspect().inputs().iter().find(|i| i.name() == "dispatch_id").unwrap().allowed_values()[0].clone();
    assert_ne!(next_id, material.dispatch_id());
    assert_eq!(inspect().inputs().iter().find(|i| i.name() == "dispatch_id").unwrap().allowed_values(), &[next_id.clone()]);
    let rendered: serde_json::Value = serde_json::from_str(&crate::next_operation_renderer::render(&inspect(), crate::next_operation_renderer::RenderContext {
        executable: fixture.executable.to_str().unwrap(), database: fixture.canonical.to_str().unwrap(), repository_root: Some(fixture.bootstrap_root.to_str().unwrap()),
    })).unwrap();
    let binding = rendered["argv_bindings"].as_array().unwrap().iter().find(|b| b["input"] == "dispatch_id").unwrap();
    assert_eq!(binding["resolved"], true);
    assert_eq!(rendered["argv"][binding["index"].as_u64().unwrap() as usize], next_id);
    let args = vec![
        "dispatch".into(),
        "--db".into(),
        fixture.canonical.to_str().unwrap().into(),
        "--cycle-id".into(),
        "cycle-1".into(),
        "--record-id".into(),
        "revised-injection".into(),
        "--dispatch-id".into(),
        next_id,
        "--logical-agent-id".into(),
        material.logical_agent_id().into(),
        "--purpose".into(),
        "Plan the same approved work with the missing constraint".into(),
        "--repo-root".into(),
        fixture.bootstrap_root.to_str().unwrap().into(),
    ];
    let work = b"Prepare the plan and account for the existing consumer boundary";
    let before_revision = c18_snapshot(&fixture.canonical);
    let mut duplicate = args.clone();
    let dispatch_slot = duplicate.iter().position(|arg| arg == "--dispatch-id").unwrap() + 1;
    duplicate[dispatch_slot] = material.dispatch_id().to_owned();
    let rejected = crate::canonical_cycle_entrypoint::validate_protected_input(&duplicate, work);
    assert!(rejected.is_err(), "duplicate dispatch must fail before consuming admission");
    let rejected = crate::canonical_cycle_entrypoint::run_protected(&duplicate, work.to_vec());
    assert!(rejected.is_err(), "duplicate dispatch must fail before canonical append");
    assert_eq!(c18_snapshot(&fixture.canonical), before_revision);
    assert_eq!(inspect().operation(), Some(NextOperation::ReserveDelegatedDispatch));
    crate::canonical_cycle_entrypoint::validate_protected_input(&args, work).unwrap();
    crate::canonical_cycle_entrypoint::run_protected(&args, work.to_vec()).unwrap();
    let (revised, revised_state) = c18_snapshot(&fixture.canonical);
    assert_eq!(
        crate::canonical_cycle_entrypoint::run_protected(&args, work.to_vec()).unwrap(),
        crate::canonical_cycle_entrypoint::ProtectedMutationOutcome::ExactStoredReplay
    );
    assert_eq!(c18_snapshot(&fixture.canonical), (revised.clone(), revised_state));
    assert_eq!(revised_state, state);
    assert_eq!(
        revised.iter().find(|r| r.source().record_id() == initial.source().record_id()),
        Some(&initial)
    );
    let selected =
        ody_application::services::delegated_lifecycle_service::initial_review::select_injection(
            &revised
                .iter()
                .filter(|r| r.before_state() == initial.before_state())
                .collect::<Vec<_>>(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(selected.source().record_id(), "revised-injection");
    assert!(inspect().launch().is_some());
    case15_review_initial(&fixture, "revised-injection", "approve-2", "Approve").unwrap();
    assert_eq!(inspect().operation(), Some(NextOperation::LaunchReservedDelegation));
    let output = activity_trace::c13_hook(
        &fixture,
        serde_json::from_slice(&c18_stage4_tool_raw(phase, "PreToolUse")).unwrap(),
    );
    assert_ne!(output["hookSpecificOutput"]["permissionDecision"], "deny", "{output}");
    let (launched, _) = c18_snapshot(&fixture.canonical);
    assert_eq!(
        launched.last().unwrap().source().related_source_record_ids(),
        &["revised-injection", "approve-2"]
    );
    assert!(
        case15_review_initial(&fixture, "revised-injection", "late-revision", "Revise").is_err()
    );
    run_waiting_recovery_prompt(&fixture, &c18_stage4_tool_raw(phase, "PostToolUse"));
    run_waiting_recovery_prompt(&fixture, &c18_subagent_raw(phase, "SubagentStart", None));
    let injection = CompleteDelegatedInjection::decode(selected.source().payload()).unwrap();
    run_waiting_recovery_prompt(
        &fixture,
        &c18_subagent_raw(
            phase,
            "SubagentStop",
            Some(format!(
                "{}\nComplete revised plan",
                injection.delegated_return_correlation_line()
            )),
        ),
    );
    let (returned, _) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) =
        DelegatedLifecycleService::project_snapshot(&returned, state).unwrap()
    else {
        panic!("the revised instruction must have its exact return");
    };
    assert_eq!(result.bound().reservation().injection_record_id(), "revised-injection");
    let judgment_source = c21_report_close_source(
        "revised-result-judgment",
        CanonicalStage::ImplementationPlanning,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraJudgment,
        selected.source().runtime().clone(),
        vec![result.return_record_id().to_owned()],
        result.exact_payload().to_vec(),
    );
    DelegatedLifecycleService::new(
        CanonicalEvidenceStoreFactory.open_existing(&fixture.canonical).unwrap(),
    )
    .judge_result(
        state,
        returned.len() as u64,
        judgment_source,
        JudgmentKind::AcceptedForCodegen,
        "Accept the exact return of the approved revised instruction",
        NextDecision::Enter(CanonicalStage::Implementation),
    )
    .unwrap();
    assert_eq!(inspect().operation(), Some(NextOperation::ReserveDelegatedDispatch));
    let (judged, next_state) = c18_snapshot(&fixture.canonical);
    assert_eq!(next_state.attempt().unwrap().stage(), CanonicalStage::Implementation);
    for related in [
        vec![initial.source().record_id().to_owned()],
        vec![result.return_record_id().to_owned(), initial.source().record_id().to_owned()],
    ] {
        let mut invalid = judged.clone();
        let last = invalid.last_mut().unwrap();
        *last = ody_application::ports::canonical_evidence_store::StoredCanonicalSource::new(
            last.order(),
            c21_report_close_source(
                last.source().record_id(),
                last.source().stage(),
                last.source().role(),
                last.source().kind(),
                last.source().runtime().clone(),
                related,
                last.source().payload().to_vec(),
            ),
            last.before_state(),
            last.after_state(),
            last.action().cloned(),
        );
        assert!(DelegatedLifecycleService::project_snapshot(&invalid, next_state).is_err());
    }

    let mut snapshot = judged.clone();
    let address = snapshot.as_ptr();
    let position = snapshot.iter().position(|r| r.source().record_id() == "approve-2").unwrap();
    let review = snapshot[position].clone();
    StoredCanonicalSource::validate_ordered_lineage(&snapshot).unwrap();
    snapshot[position] = StoredCanonicalSource::new(
        review.order(),
        c21_report_close_source(
            review.source().record_id(),
            review.source().stage(),
            review.source().role(),
            review.source().kind(),
            review.source().runtime().clone(),
            vec![initial.source().record_id().to_owned()],
            review.source().payload().to_vec(),
        ),
        review.before_state(),
        review.after_state(),
        review.action().cloned(),
    );
    assert!(StoredCanonicalSource::validate_ordered_lineage(&snapshot).is_err());
    snapshot[position] = review;
    assert_eq!(snapshot.as_ptr(), address);
    StoredCanonicalSource::validate_ordered_lineage(&snapshot).unwrap();
}

#[test]
fn case8_auto_continuation_preserves_worker_and_exposes_history_failure() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let (before, state) = c18_snapshot(&fixture.canonical);
    let worker = DelegatedLifecycleService::project_snapshot(&before, state).unwrap();
    let child_prompt = json!({"session_id":worker.runtime_agent_id().unwrap(), "agent_id":worker.runtime_agent_id().unwrap(), "turn_id":"child-input", "hook_event_name":"UserPromptSubmit", "prompt":"진행"});
    activity_trace::c13_hook(&fixture, child_prompt);
    assert_eq!(c18_snapshot(&fixture.canonical), (before.clone(), state));
    let prompt = json!({"session_id":"new-root", "turn_id":"first-casual", "hook_event_name":"UserPromptSubmit", "prompt":"상태가 어떻게 되나요"});
    let response = activity_trace::c13_hook(&fixture, prompt.clone());
    let next: serde_json::Value =
        serde_json::from_str(response["hookSpecificOutput"]["additionalContext"].as_str().unwrap())
            .expect("automatic handoff must return the current operation contract");
    assert_eq!(next["schema"], "xavi.next_operation.v1");
    let (after, after_state) = c18_snapshot(&fixture.canonical);
    assert_eq!(after_state, state);
    assert_eq!(&after[..before.len()], before.as_slice());
    assert_eq!(after.len(), before.len() + 1);
    assert_eq!(DelegatedLifecycleService::project_snapshot(&after, state).unwrap(), worker);
    assert_eq!(c21_history_shape(&fixture), (2, 1));
    activity_trace::c13_hook(&fixture, prompt);
    assert_eq!(c18_snapshot(&fixture.canonical), (after.clone(), state));
    fs::write(
        fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3"),
        b"unavailable history",
    )
    .unwrap();
    let failed = activity_trace::c13_hook(
        &fixture,
        json!({"session_id":"another-root", "turn_id":"first-casual", "hook_event_name":"UserPromptSubmit", "prompt":"이전 작업 진행"}),
    );
    assert!(
        failed["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("자동 연결을 완료하지 못했습니다")
    );
    assert_eq!(c18_snapshot(&fixture.canonical), (after, state));
    assert_eq!(c21_recovery_authority(&fixture).runtime_session_id(), "new-root");
    let denied = activity_trace::c13_hook(
        &fixture,
        json!({"session_id":"another-root", "turn_id":"first-casual", "hook_event_name":"PreToolUse", "tool_name":"Bash", "tool_use_id":"unattached-build", "tool_input":{"command":"cargo build"}}),
    );
    assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny");
}
