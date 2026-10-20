use super::*;
use crate::codex_hook_entrypoint::{captured_at, known};
use ody_application::ports::cycle_catalog_reader::CycleCatalogReader;
use ody_domain::canonical_close::FailureTerminationEvidenceV1;

fn case18_failure_source(
    state: CycleState,
    raw: &serde_json::Value,
    reviewed: Vec<String>,
    logical_id: &str,
) -> CanonicalSourceEnvelope {
    let raw_bytes = serde_json::to_vec(raw).unwrap();
    let hash = Sha256Digest::of_payload(&raw_bytes);
    let evidence = FailureTerminationEvidenceV1::new(
        state,
        "cycle-1",
        reviewed.clone(),
        raw_bytes,
        "worker failed",
        "unfinished work and original failure retained",
    )
    .unwrap();
    CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: format!("cycle-1-codex-failure-termination-{hash}"),
            cycle_id: "cycle-1".into(),
            source_ref: format!("cycle-1:codex-failure-termination:{hash}"),
            stage: state.attempt().unwrap().stage(),
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::FinalClose,
            captured_at: captured_at(),
            runtime: RuntimeProvenance::new(
                known("runtime_session_ref", raw["session_id"].as_str().unwrap()).unwrap(),
                known("runtime_turn_ref", raw["turn_id"].as_str().unwrap()).unwrap(),
                known("logical_agent_id", logical_id).unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: reviewed,
        },
        evidence.encode(),
    )
    .unwrap()
}

#[test]
fn case18_failure_close_rejects_forged_stop_and_incomplete_lineage_without_writes() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "failure-close-gate",
        &"20".repeat(32),
        RecoveryFixtureState::BlockedUserRequest,
    );
    let (records, state) = c18_snapshot(&fixture.canonical);
    let reviewed =
        records.iter().map(|row| row.source().record_id().to_owned()).collect::<Vec<_>>();
    let valid = serde_json::json!({"hook_event_name":"Stop", "session_id":"session-old", "turn_id":"turn-old", "stop_hook_active":false});
    let source = |raw: &serde_json::Value, reviewed: Vec<String>| {
        case18_failure_source(state, raw, reviewed, c18_root(&fixture).logical_id)
    };
    let close = CloseLifecycleService::new(
        CanonicalEvidenceStoreFactory.open_existing(&fixture.canonical).unwrap(),
    );
    for (field, value) in [
        ("hook_event_name", "UserPromptSubmit"),
        ("session_id", "unrelated-session"),
        ("turn_id", "casual-turn"),
        ("agent_id", "child"),
    ] {
        let mut raw = valid.clone();
        raw[field] = value.into();
        assert!(
            close
                .final_close_failed(state, records.len() as u64, source(&raw, reviewed.clone()))
                .is_err(),
            "{field}"
        );
        assert_eq!(c18_snapshot(&fixture.canonical).0, records);
    }
    let mut incomplete = reviewed.clone();
    incomplete.pop();
    assert!(!incomplete.is_empty());
    assert!(
        close.final_close_failed(state, records.len() as u64, source(&valid, incomplete)).is_err()
    );
    assert_eq!(c18_snapshot(&fixture.canonical).0, records);
    close.final_close_failed(state, records.len() as u64, source(&valid, reviewed)).unwrap();
    assert_eq!(c18_snapshot(&fixture.canonical).1.view(), CycleStateView::FinalClose);
}

#[test]
fn case18_failed_stop_preserves_prefix_binds_history_and_releases_once() {
    for (name, state) in [
        ("blocked", RecoveryFixtureState::BlockedUserRequest),
        ("ambiguous", RecoveryFixtureState::Ambiguous),
    ] {
        let directory = TestDirectory::new();
        let fixture = seed_recovery_fixture(&directory.0, name, &"18".repeat(32), state);
        let root = c18_root(&fixture);
        let before = c18_snapshot(&fixture.canonical).0;
        for (session, turn, agent) in [
            ("unrelated", "turn-old", None),
            ("session-old", "turn-old", Some("child")),
            ("session-old", "casual", None),
        ] {
            let input = CodexHookInput::parse(serde_json::to_vec(&serde_json::json!({"hook_event_name":"Stop", "session_id":session, "turn_id":turn, "agent_id":agent, "stop_hook_active":true})).unwrap()).unwrap();
            let outcome = super::super::terminal::route_stop_boundary_with_outcome(
                &input,
                &fixture.canonical,
                Some("cycle-1"),
                Some(&root),
            )
            .unwrap();
            assert!(outcome.release_authority().is_none());
            assert_eq!(c18_snapshot(&fixture.canonical).0, before);
        }
        let raw = br#"{"hook_event_name":"Stop","session_id":"session-old","turn_id":"turn-old","stop_hook_active":false}"#;
        let response: serde_json::Value =
            serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, raw)).unwrap();
        assert_ne!(response["decision"], "block", "{response}");
        let (records, state) = c18_snapshot(&fixture.canonical);
        assert_eq!(state.view(), CycleStateView::FinalClose, "{response}");
        assert_eq!(&records[..before.len()], before.as_slice());
        assert_eq!(records.len(), before.len() + 1);
        assert!(
            matches!(records.last().unwrap().action(), Some(PersistedCycleAction::Judgment(action)) if action.kind() == JudgmentKind::FailureTerminated)
        );
        let failed = CloseLifecycleService::new(
            CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
        )
        .validate_exact_failure_termination_final_close("cycle-1")
        .unwrap();
        assert_eq!(failed.exact_stop(), raw);
        assert_eq!(FailureTerminationEvidenceV1::decode(&failed.encode()).unwrap(), failed);
        assert!(failed.user_summary_input().contains("미완료 종료"));
        let summary: serde_json::Value = serde_json::from_str(
            &crate::cycle_summary::read(&fixture.canonical, "cycle-1").unwrap().to_json(),
        )
        .unwrap();
        assert_eq!(summary["terminal_outcome"], "failed");
        assert_eq!(summary["final_user_summary"], failed.user_summary_input());
        let catalog =
            ody_report_runtime::project_cycle_catalog_reader::ProjectCycleCatalogReader::open(
                &fixture.bootstrap_root,
            )
            .unwrap();
        let reports = catalog.read_cycles().unwrap();
        assert_eq!(reports[0].status(), ody_domain::project_report::CycleReportStatus::Failed);
        assert_eq!(c21_f_terminal_event_counts(&fixture), (1, 1));
        assert_eq!(
            ProjectCodexHookManager::new(&fixture.bootstrap_root)
                .unwrap()
                .resolve_installed_association(&fixture.installation_id)
                .unwrap(),
            ProjectHookAssociation::Unbound
        );
        let bytes = c21_f_bytes(&fixture);
        run_waiting_recovery_prompt(&fixture, raw);
        assert_eq!(c21_f_bytes(&fixture), bytes);
    }
}

#[test]
fn case18_waits_and_normal_unfinished_work_remain_bound() {
    for (name, state) in [
        ("approval", RecoveryFixtureState::UserApproval),
        ("clarification", RecoveryFixtureState::UserClarification),
        ("work", RecoveryFixtureState::OrchestraPlan),
    ] {
        let directory = TestDirectory::new();
        let fixture = seed_recovery_fixture(&directory.0, name, &"19".repeat(32), state);
        let before = c21_f_bytes(&fixture);
        for repeat in [false, true] {
            let input = c21_f_stop_input("session-old", "turn-old", repeat, None);
            let outcome = super::super::terminal::route_stop_boundary_with_outcome(
                &input,
                &fixture.canonical,
                Some("cycle-1"),
                Some(&c18_root(&fixture)),
            )
            .unwrap();
            assert!(outcome.release_authority().is_none());
            assert_eq!(c21_f_bytes(&fixture), before);
        }
    }
}

#[test]
fn case18_failure_history_binding_requires_exact_terminal_basis() {
    for name in ["wrong-kind", "wrong-reason", "exact-basis"] {
        let directory = TestDirectory::new();
        let fixture = seed_recovery_fixture(
            &directory.0,
            name,
            &"21".repeat(32),
            RecoveryFixtureState::BlockedUserRequest,
        );
        let root = c18_root(&fixture);
        let (records, state) = c18_snapshot(&fixture.canonical);
        let raw = serde_json::json!({"hook_event_name":"Stop", "session_id":"session-old", "turn_id":"turn-old", "stop_hook_active":false});
        let final_close = case18_failure_source(
            state,
            &raw,
            records.iter().map(|row| row.source().record_id().to_owned()).collect(),
            root.logical_id,
        );
        let appended = CloseLifecycleService::new(
            CanonicalEvidenceStoreFactory.open_existing(&fixture.canonical).unwrap(),
        )
        .final_close_failed(state, records.len() as u64, final_close.clone())
        .unwrap();
        let anchor =
            canonical_anchor(&fixture.canonical, "cycle-1", &final_close, appended.receipt())
                .unwrap();
        let prepared_id = format!("terminal-prepared-v1-{}", final_close.envelope_hash());
        let failure = FailureTerminationEvidenceV1::decode(final_close.payload()).unwrap();
        let prepared = if name == "wrong-kind" {
            TerminalPreparedInputV1::new_user_terminated(
                final_close.captured_at(),
                "session-old",
                "turn-old",
                prepared_id,
                anchor,
                failure.user_summary_input(),
                FORMAL_CYCLE_END_MARKER,
            )
        } else {
            TerminalPreparedInputV1::new_failure_terminated(
                final_close.captured_at(),
                "session-old",
                "turn-old",
                prepared_id,
                anchor,
                failure.user_summary_input(),
                if name == "wrong-reason" { "different failure" } else { failure.reason() },
            )
        };
        ProjectHistoryTerminalService::new(
            ProjectHistoryStoreFactory
                .open_existing(&fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3"))
                .unwrap(),
        )
        .reconcile_terminal_prepared(&c21_f_project_id(&fixture), &prepared)
        .unwrap();
        assert_eq!(c21_f_terminal_event_counts(&fixture), (1, 0));
        let before = c21_f_bytes(&fixture);
        let stop = CodexHookInput::parse(serde_json::to_vec(&raw).unwrap()).unwrap();
        let result = super::super::terminal::bind_terminal_history(
            &stop,
            &fixture.canonical,
            "cycle-1",
            &root,
        );
        if name == "exact-basis" {
            assert!(result.is_ok(), "{result:?}");
            assert_eq!(c21_f_terminal_event_counts(&fixture), (1, 1));
        } else {
            assert!(result.is_err(), "{name} must not bind a different termination basis");
            assert_eq!(c21_f_bytes(&fixture), before);
        }
    }
}
