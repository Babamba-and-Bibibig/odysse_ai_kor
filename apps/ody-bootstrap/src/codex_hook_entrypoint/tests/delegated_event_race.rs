use crate::codex_hook_entrypoint as hook;
use super::*;
use serde_json::{Value, json};
use ody_application::services::canonical_evidence_service::CanonicalEvidenceServiceError;

fn post(fixture: &WaitingRecoveryFixture) -> CodexHookInput {
    let mut raw: Value = serde_json::from_slice(&c18_stage4_tool_raw(
        Stage4RecoveryPhase::DispatchPreObserved,
        "PostToolUse",
    ))
    .unwrap();
    raw["tool_response"] = json!({"task_name":"/root/c18_planning_dispatch_pre_observed"});
    let input = CodexHookInput::parse(serde_json::to_vec(&raw).unwrap()).unwrap();
    let trace = with_test_hook_executable(&fixture.executable, || {
        hook::activity_trace::ActivityTrace::resolve(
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
    input
}

fn start(fixture: &WaitingRecoveryFixture) {
    let input = start_input();
    hook::route_subagent_start(&input, &fixture.canonical, &c18_root(fixture)).unwrap();
}

fn start_input() -> CodexHookInput {
    CodexHookInput::parse(c18_subagent_raw(
        Stage4RecoveryPhase::DispatchPreObserved,
        "SubagentStart",
        None,
    ))
    .unwrap()
}

#[test]
fn post_uuid_excludes_a_different_retained_start_before_native_path_lookup() {
    let directory = TestDirectory::new();
    let phase = Stage4RecoveryPhase::DispatchPostObserved;
    let fixture = seed_stage4_recovery_fixture(&directory.0, phase, None);
    let before = c18_snapshot(&fixture.canonical);
    let mut raw: Value =
        serde_json::from_slice(&c18_subagent_raw(phase, "SubagentStart", None)).unwrap();
    raw["agent_id"] = json!("019f8575-4b98-74a3-a569-8a2d8f89b28e");
    let other = CodexHookInput::parse(serde_json::to_vec(&raw).unwrap()).unwrap();
    assert!(
        !hook::subagent_start_is_formal_in_snapshot_with_sessions(
            &other,
            &before.0,
            before.1,
            Some(&fixture.bootstrap_root),
        )
        .unwrap()
    );
    let actual = CodexHookInput::parse(c18_subagent_raw(phase, "SubagentStart", None)).unwrap();
    assert!(
        hook::subagent_start_is_formal_in_snapshot_with_sessions(
            &actual,
            &before.0,
            before.1,
            Some(&fixture.bootstrap_root),
        )
        .unwrap()
    );
    assert_eq!(c18_snapshot(&fixture.canonical), before);
}

fn stop_input(fixture: &WaitingRecoveryFixture) -> CodexHookInput {
    let (records, state) = c18_snapshot(&fixture.canonical);
    let view = DelegatedLifecycleService::project_snapshot(&records, state).unwrap();
    let payload = format!(
        "{}\n원래 담당의 완료 반환\n",
        view.injection().unwrap().delegated_return_correlation_line()
    );
    CodexHookInput::parse(c18_subagent_raw(
        Stage4RecoveryPhase::DispatchPreObserved,
        "SubagentStop",
        Some(payload.clone()),
    ))
    .unwrap()
}

fn stop(fixture: &WaitingRecoveryFixture) -> String {
    let input = stop_input(fixture);
    hook::route_subagent_stop(&input, &fixture.canonical, &c18_root(fixture)).unwrap();
    input.subagent_stop().unwrap().last_assistant_message().unwrap().to_owned()
}

#[test]
fn post_and_start_revalidate_both_competing_snapshot_orders() {
    for post_first in [false, true] {
        let directory = TestDirectory::new();
        let fixture = seed_stage4_recovery_fixture(
            &directory.0,
            Stage4RecoveryPhase::DispatchPreObserved,
            None,
        );
        let input = post(&fixture);
        let start_input = start_input();
        let root = c18_root(&fixture);
        let before = c18_snapshot(&fixture.canonical);
        let mut attempts = 0;
        hook::reconcile_delegated_event(&fixture.canonical, &root, |records, state| {
            attempts += 1;
            if attempts == 1 {
                if post_first {
                    hook::route_delegated_post(&input, &fixture.canonical, &root)?;
                } else {
                    start(&fixture);
                }
            }
            if post_first {
                hook::route_subagent_start_in_snapshot(
                    &start_input,
                    &fixture.canonical,
                    &root,
                    records,
                    state,
                )
            } else {
                hook::route_delegated_post_in_snapshot(
                    &input,
                    &fixture.canonical,
                    &root,
                    records,
                    state,
                )
            }
        })
        .unwrap();
        assert_eq!(attempts, 2, "only the received event is revalidated");
        // Re-delivery of Start finishes the same binding in the early-Start order.
        hook::route_subagent_start(&start_input, &fixture.canonical, &root).unwrap();
        let after = c18_snapshot(&fixture.canonical);
        assert!(matches!(
            DelegatedLifecycleService::project_snapshot(&after.0, after.1).unwrap(),
            DurableDelegatedLifecycleView::RuntimeBound(_)
        ));
        assert_eq!(after.1, before.1);
        assert_eq!(&after.0[..before.0.len()], before.0);
        hook::route_delegated_post(&input, &fixture.canonical, &root).unwrap();
        hook::route_subagent_start(&start_input, &fixture.canonical, &root).unwrap();
        assert_eq!(c18_snapshot(&fixture.canonical), after);
    }
}

#[test]
fn post_and_stop_revalidate_both_orders_without_replacing_the_return() {
    for post_first in [false, true] {
        let directory = TestDirectory::new();
        let fixture = seed_stage4_recovery_fixture(
            &directory.0,
            Stage4RecoveryPhase::DispatchPreObserved,
            None,
        );
        let post = post(&fixture);
        let stop = stop_input(&fixture);
        let observation = stop.subagent_stop().unwrap();
        let root = c18_root(&fixture);
        let receipt = hook::retained_returns::retain(&stop, &fixture.canonical, &root).unwrap();
        let before = c18_snapshot(&fixture.canonical);
        let mut attempts = 0;
        hook::reconcile_delegated_event(&fixture.canonical, &root, |records, state| {
            attempts += 1;
            if attempts == 1 {
                if post_first {
                    hook::route_delegated_post(&post, &fixture.canonical, &root)?;
                } else {
                    hook::persist_subagent_stop(
                        &stop,
                        &fixture.canonical,
                        &root,
                        observation,
                        &receipt.captured_at,
                    )?;
                }
            }
            if post_first {
                hook::persist_subagent_stop_in_snapshot(
                    &stop,
                    &fixture.canonical,
                    &root,
                    observation,
                    &receipt.captured_at,
                    records,
                    state,
                )
            } else {
                hook::route_delegated_post_in_snapshot(
                    &post,
                    &fixture.canonical,
                    &root,
                    records,
                    state,
                )
                .map(|_| ())
            }
        })
        .unwrap();
        assert_eq!(attempts, 2);
        let after = c18_snapshot(&fixture.canonical);
        let DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) =
            DelegatedLifecycleService::project_snapshot(&after.0, after.1).unwrap()
        else {
            panic!("the original return must be connected")
        };
        assert_eq!(
            result.exact_payload(),
            observation.last_assistant_message().unwrap().as_bytes()
        );
        assert_eq!(after.1, before.1);
        assert_eq!(&after.0[..before.0.len()], before.0);
        hook::route_delegated_post(&post, &fixture.canonical, &root).unwrap();
        hook::route_subagent_stop(&stop, &fixture.canonical, &root).unwrap();
        assert_eq!(c18_snapshot(&fixture.canonical), after);
    }
}

#[test]
fn reconciliation_requires_proven_staleness_and_actual_head_progress() {
    use ody_application::ports::canonical_evidence_store::{
        CanonicalCommitEffect, CanonicalStoreError, CanonicalStoreErrorKind,
    };
    use ody_application::services::delegated_lifecycle_service::DelegatedLifecycleError;
    for case in ["no-progress", "unknown", "storage", "invalid", "confirmed"] {
        let directory = TestDirectory::new();
        let fixture = seed_stage4_recovery_fixture(
            &directory.0,
            Stage4RecoveryPhase::DispatchPreObserved,
            None,
        );
        let mut attempts = 0;
        let result =
            hook::reconcile_delegated_event(&fixture.canonical, &c18_root(&fixture), |_, _| {
                attempts += 1;
                if attempts == 2 {
                    return Ok(());
                }
                if case != "no-progress" {
                    start(&fixture);
                }
                let error = match case {
                    "no-progress" => DelegatedLifecycleError::StaleSnapshot,
                    "invalid" => DelegatedLifecycleError::InvalidSource("wrong actor"),
                    _ => DelegatedLifecycleError::Evidence(CanonicalEvidenceServiceError::Store(
                        CanonicalStoreError::new(
                            if case == "storage" {
                                CanonicalStoreErrorKind::Storage
                            } else {
                                CanonicalStoreErrorKind::StaleHead
                            },
                            "injected store failure",
                        )
                        .with_commit_effect(if case == "unknown" {
                            CanonicalCommitEffect::Unknown
                        } else {
                            CanonicalCommitEffect::ConfirmedNoCommit
                        }),
                    )),
                };
                Err(error.into())
            });
        assert_eq!(result.is_ok(), case == "confirmed", "{case}");
        assert_eq!(attempts, if case == "confirmed" { 2 } else { 1 }, "{case}");
    }
}

#[test]
fn concurrent_identical_starts_keep_first_observation_and_reject_changed_content() {
    use ody_application::ports::canonical_evidence_store::CanonicalStoreErrorKind;
    use ody_application::services::delegated_lifecycle_service::DelegatedLifecycleError;
    let directory = TestDirectory::new();
    let phase = Stage4RecoveryPhase::DispatchPostObserved;
    let fixture = seed_stage4_recovery_fixture(&directory.0, phase, None);
    let before = c18_snapshot(&fixture.canonical);
    let input = CodexHookInput::parse(c18_subagent_raw(phase, "SubagentStart", None)).unwrap();
    let root = c18_root(&fixture);
    hook::route_subagent_start_in_snapshot(&input, &fixture.canonical, &root, &before.0, before.1).unwrap();
    let committed = c18_snapshot(&fixture.canonical);
    hook::route_subagent_start_in_snapshot(&input, &fixture.canonical, &root, &before.0, before.1).unwrap();
    assert_eq!(c18_snapshot(&fixture.canonical), committed);
    assert_eq!(committed.0.len(), before.0.len() + 1);
    let stored = committed.0.last().unwrap().source();
    let mut changed = stored.input().clone();
    changed.captured_at = "another-local-clock".into();
    let altered = CanonicalSourceEnvelope::new(changed, b"different identity payload".to_vec()).unwrap();
    let conflict = DelegatedLifecycleError::Evidence(CanonicalEvidenceServiceError::Store(
        ody_application::ports::canonical_evidence_store::CanonicalStoreError::new(
            CanonicalStoreErrorKind::ConflictingReplay, "changed original event",
        ),
    ));
    assert!(hook::confirm_concurrent_start(&fixture.canonical, &altered, conflict).is_err());
    assert_eq!(c18_snapshot(&fixture.canonical), committed);
}

#[test]
fn canonical_post_recovers_only_missing_early_stop_completion_without_raw_trace() {
    for binding_committed in [false, true] {
        let directory = TestDirectory::new();
        let fixture = seed_stage4_recovery_fixture(
            &directory.0,
            Stage4RecoveryPhase::DispatchPreObserved,
            None,
        );
        let input = post(&fixture);
        let final_payload = stop(&fixture);
        let (records, state) = c18_snapshot(&fixture.canonical);
        let DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(stopped) =
            DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
        else {
            panic!("expected early Stop")
        };
        let observed = stopped.observed_dispatch();
        let payload = input.storage_bytes().unwrap();
        let boundary = hook::post_dispatch_boundary(
            input.delegated_dispatch_result().unwrap(),
            observed.boundary().correlation().clone(),
            Sha256Digest::of_payload(&payload),
        )
        .unwrap();
        let post_source = c21_report_close_source(
            format!("cycle-1-codex-delegated-post-{}", input.original_event_hash()),
            observed.reservation().injection().attempt().stage(),
            CanonicalRole::Orchestra,
            CanonicalSourceKind::RuntimeBoundary,
            c18_root_runtime(),
            vec![observed.pre_record_id().into()],
            payload,
        );
        // Commit only a real Post through the application service to model interruption
        // between Post, binding and return commits, without editing canonical rows.
        let service = hook::open_delegated(&fixture.canonical).unwrap();
        service.observe_post_tool_use(state, records.len() as u64, post_source, boundary).unwrap();
        if binding_committed {
            let (records, state) = c18_snapshot(&fixture.canonical);
            let DurableDelegatedLifecycleView::DispatchPostObserved(pending) =
                DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
            else {
                panic!("expected Post")
            };
            let authority = hook::open_control(&fixture.canonical)
                .unwrap()
                .recovery_authority("cycle-1")
                .unwrap();
            let sources = hook::early_stop_completion_sources(
                &c18_root(&fixture),
                &records,
                &pending,
                &authority,
            )
            .unwrap();
            service.bind_runtime(state, records.len() as u64, sources.binding_source).unwrap();
        }
        // Move only this disposable raw fixture out of the recovery path.
        fs::rename(
            fixture.bootstrap_root.join(".xavi/development_trace.sqlite3"),
            fixture.bootstrap_root.join("original-trace.sqlite3"),
        )
        .unwrap();
        let before = c18_snapshot(&fixture.canonical);
        hook::recover_returns::run_with_sessions(
            &fixture.canonical,
            &c18_root(&fixture),
            false,
            &directory.0,
        )
        .unwrap();
        let after = c18_snapshot(&fixture.canonical);
        let DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) =
            DelegatedLifecycleService::project_snapshot(&after.0, after.1).unwrap()
        else {
            panic!("canonical early Stop must finish the original return")
        };
        assert_eq!(result.exact_payload(), final_payload.as_bytes());
        assert_eq!(after.0.len() - before.0.len(), if binding_committed { 1 } else { 2 });
        assert_eq!(after.1, before.1);
        assert_eq!(&after.0[..before.0.len()], before.0);
        hook::recover_returns::run_with_sessions(
            &fixture.canonical,
            &c18_root(&fixture),
            false,
            &directory.0,
        )
        .unwrap();
        assert_eq!(c18_snapshot(&fixture.canonical), after);
    }
}

fn retain_post_variant(fixture: &WaitingRecoveryFixture, input: &CodexHookInput, id: &str) {
    use ody_application::ports::raw_evidence_writer::RawEvidenceWriter;
    use ody_domain::raw_evidence::RawEvidenceInput;
    use ody_evidence_db::development_trace::sqlite_raw_evidence_writer::SqliteRawEvidenceWriter;
    SqliteRawEvidenceWriter::open(fixture.bootstrap_root.join(".xavi/development_trace.sqlite3"))
        .unwrap()
        .append(&RawEvidenceInput {
            event_id: id.into(),
            cycle_id: "cycle-1".into(),
            user_turn_id: Some("turn-stage4-owner".into()),
            kind: "PostToolUse".into(),
            role_name: "Orchestra".into(),
            summary: "test Post".into(),
            body: String::from_utf8(input.storage_bytes().unwrap()).unwrap(),
            metadata_json: "{}".into(),
            received_at: "test-time".into(),
        })
        .unwrap();
}

#[test]
fn retained_post_recovery_rejects_corruption_ambiguity_and_input_conflicts() {
    for case in ["hash", "ambiguous", "input"] {
        let directory = TestDirectory::new();
        let fixture = seed_stage4_recovery_fixture(
            &directory.0,
            Stage4RecoveryPhase::DispatchPreObserved,
            None,
        );
        let post = post(&fixture);
        if case == "hash" {
            // Only the disposable fixture is corrupted; production raw records are untouched.
            rusqlite::Connection::open(fixture.bootstrap_root.join(".xavi/development_trace.sqlite3"))
                .unwrap().execute("UPDATE development_trace_entries SET content_hash='corrupt' WHERE kind='PostToolUse'", []).unwrap();
        } else {
            let mut raw: Value = serde_json::from_slice(post.raw()).unwrap();
            if case == "ambiguous" {
                raw["tool_response"]["extra"] = json!("another response");
            } else {
                raw["tool_input"]["message"] = json!("different original arguments");
            }
            let other = CodexHookInput::parse(serde_json::to_vec(&raw).unwrap()).unwrap();
            retain_post_variant(&fixture, &other, case);
        }
        let before = c18_snapshot(&fixture.canonical);
        let result = hook::recover_returns::run_with_sessions(
            &fixture.canonical,
            &c18_root(&fixture),
            false,
            &directory.0,
        );
        let error = result.expect_err("unsafe retained Post must fail closed").to_string();
        assert!(
            error.contains(match case {
                "hash" => "body hash",
                "ambiguous" => "multiple retained Posts",
                _ => "Pre correlation",
            }),
            "{case}: {error}"
        );
        assert_eq!(c18_snapshot(&fixture.canonical), before);
    }
}

#[test]
fn retained_post_recovery_ignores_other_calls_and_terminal_cycles() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchPreObserved, None);
    let mut raw: Value = serde_json::from_slice(&c18_stage4_tool_raw(
        Stage4RecoveryPhase::DispatchPreObserved,
        "PostToolUse",
    ))
    .unwrap();
    raw["tool_use_id"] = json!("another-call");
    let input = CodexHookInput::parse(serde_json::to_vec(&raw).unwrap()).unwrap();
    retain_post_variant(&fixture, &input, "other-call");
    let before = c18_snapshot(&fixture.canonical);
    hook::recover_returns::run_with_sessions(
        &fixture.canonical,
        &c18_root(&fixture),
        false,
        &directory.0,
    )
    .unwrap();
    assert_eq!(c18_snapshot(&fixture.canonical), before);

    let closed = seed_c21_f_final_close_fixture(&directory.0, "closed", &"a".repeat(64));
    retain_post_variant(&closed.hook, &input, "late-post");
    let before = c18_snapshot(&closed.hook.canonical);
    assert_eq!(before.1.view(), CycleStateView::FinalClose);
    hook::recover_returns::run_with_sessions(
        &closed.hook.canonical,
        &c18_root(&closed.hook),
        false,
        &directory.0,
    )
    .unwrap();
    assert_eq!(c18_snapshot(&closed.hook.canonical), before);
}

#[test]
fn retained_post_recovers_original_early_stop_once() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::DispatchPreObserved, None);
    let input = post(&fixture);
    start(&fixture);
    let final_payload = stop(&fixture);
    let before = c18_snapshot(&fixture.canonical);
    assert!(matches!(
        DelegatedLifecycleService::project_snapshot(&before.0, before.1).unwrap(),
        DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(_)
    ));
    let sessions = fixture.bootstrap_root.join("empty-sessions");
    fs::create_dir(&sessions).unwrap();
    hook::recover_returns::run_with_sessions(
        &fixture.canonical,
        &c18_root(&fixture),
        false,
        &sessions,
    )
    .unwrap();
    let (records, state) = c18_snapshot(&fixture.canonical);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(returned) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else {
        panic!("retained original Post must connect the already stored final return")
    };
    assert_eq!(state, before.1);
    assert_eq!(returned.exact_payload(), final_payload.as_bytes());
    assert_eq!(&records[..before.0.len()], before.0);
    let post_source = records
        .iter()
        .find(|r| r.source().record_id() == returned.bound().pending_dispatch().post_record_id())
        .unwrap()
        .source();
    assert_eq!(post_source.payload(), input.storage_bytes().unwrap());
    assert!(post_source.record_id().ends_with(&input.original_event_hash().to_string()));
    hook::recover_returns::run_with_sessions(
        &fixture.canonical,
        &c18_root(&fixture),
        false,
        &sessions,
    )
    .unwrap();
    hook::route_delegated_post(&input, &fixture.canonical, &c18_root(&fixture)).unwrap();
    assert_eq!(c18_snapshot(&fixture.canonical), (records, state));
}
