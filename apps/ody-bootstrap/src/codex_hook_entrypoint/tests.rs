use std::fs;
mod activity_trace;
mod app_server_trace;
mod case1;
mod case4_maintenance;
mod case12;
mod case13;
mod case14;
mod case15;
mod case16;

#[test]
fn case17_project_prefix_reports_the_formal_control_contract() {
    let executable = "/installed/ody";
    let prefix = "cd -- '/workspace/project' && ";
    for operation in ["followup-review", "judge", "dispatch", "recovery"] {
        let command = format!("{prefix}'{executable}' cycle {operation} --db '/workspace/.xavi/canonical.sqlite3'");
        let notice = super::project_prefixed_mutation_notice(&command, prefix, executable).unwrap();
        assert!(notice.contains("단독 명령") && notice.contains("실행·저장되지 않았"));
        assert!(!notice.contains("DB는 두 모드 모두 조회만"));
    }
    for command in [
        format!("'{executable}' cycle judge"),
        format!("{prefix}'{executable}' cycle status"),
        format!("{prefix}'{executable}' cycle judge && touch file"),
        format!("{prefix}'/other/ody' cycle judge"),
    ] {
        assert!(super::project_prefixed_mutation_notice(&command, prefix, executable).is_none());
    }
}
mod clarification;
mod delegated_event_race;
mod delegation_control;
mod delegation_recovery;
mod denial_trace;
mod initial_review;
mod omission_report;
mod runtime_recovery;
use initial_review::case15_review_initial;
use std::io::{Cursor, Write as _};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use ody_application::ports::canonical_evidence_store::{
    CanonicalCommitReceipt, CommitDisposition, StoredCanonicalSource,
};
use ody_application::ports::project_history_store::ProjectHistoryReader;
use ody_application::services::canonical_evidence_service::CanonicalEvidenceService;
use ody_application::services::close_lifecycle_service::CloseLifecycleService;
use ody_application::services::control_boundary_service::ControlBoundaryService;
use ody_application::services::delegated_lifecycle_service::{
    DelegatedLifecycleService, DurableDelegatedDispatchBoundary, DurableDelegatedLifecycleView,
};
use ody_application::services::next_operation_service::{
    NextOperation, NextOperationDisposition, NextOperationService,
};
use ody_application::services::project_history_terminal_service::{
    ProjectHistoryTerminalService, TerminalBoundInputV1, TerminalPreparedInputV1,
};
use ody_application::services::stage_report_evidence_decoder::{
    ResolvedStage7CorrectionSourceV1, decode_stage_review_finding_set_v1,
    stage7_work_input_for_new_reservation,
};
use ody_domain::canonical_close::{UserTerminationEvidenceV1, UserTerminationOutcomeV1};
use ody_domain::canonical_control::{PlanAuthorityLink, RecoveryAuthority, RecoveryIntegrity};
use ody_domain::canonical_cycle::{
    CanonicalStage, CycleState, CycleStateView, JudgmentKind, NextDecision, WaitReason,
};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjection, CompleteDelegatedInjectionInput, DelegatedDispatchBoundary,
    DelegatedDispatchCorrelation, DelegatedDispatchPhase, DelegatedPlanAuthority,
    ReportInjectionContract, RuntimeIdentityCandidate, LEGACY_STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT as STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT,
    STAGE_REVIEW_FINDING_SET_OUTPUT_CONTRACT, STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT,
};
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
    PersistedControlKind, PersistedCycleAction, ProvenanceRef, RuntimeProvenance, Sha256Digest,
};
use ody_domain::canonical_interruption::{
    InterruptedHandoffEvidence, InterruptedHandoffEvidenceInput,
};
use ody_domain::project_history::{
    CanonicalAnchorV1, FirstAdmissionEventKind, FirstAdmissionPayloadV1, LifecycleEventKindV1,
    LifecyclePhaseV1,
};
use ody_domain::project_report::ReportEvidenceReference;
use ody_evidence_db::{CanonicalEvidenceStoreFactory, ProjectHistoryStoreFactory};
use ody_project_system::codex_hook::{BashStdinExpectation, CodexHookInput, CodexHookResponse};
use ody_project_system::project_codex_hooks::{
    ProjectCodexHookManager, ProjectHookAssociation, ProjectHookSetupInput,
};
use ody_report_runtime::content_addressed_report::{
    ContentAddressedProjectReportStore, ProjectReportPublicationId,
};
use ody_report_runtime::project_profile::connect_project;
use ody_report_runtime::project_report_runtime::ProjectReportDataBundle;

use super::terminal::{
    StopReleaseAuthority, bind_terminal_history, prepare_terminal_history,
    terminal_preparation_provenance_matches,
};

// Existing hook fixtures have no running Codex host. Inject that external read boundary;
// the App Server tests exercise the real wire adapter and the same hook composition.
fn run_with_io(
    args: &[String],
    stdin: &mut impl std::io::Read,
    stdout: &mut impl std::io::Write,
) -> super::EntryResult<()> {
    super::run_with_activity_reader(args, stdin, stdout, &mut |_, _| Ok(Vec::new()))
}
use super::{
    BashCommandTarget, Case4BashPreGuard, FORMAL_CYCLE_END_MARKER,
    FORMAL_CYCLE_PLAN_DECISION_MARKER, FORMAL_CYCLE_RECOVERY_MARKER, FORMAL_CYCLE_START_MARKER,
    RootContext, RootFormalTurnStatus, UserPromptIntent, bash_command_target,
    case4_bash_pre_guard_for_arguments, case4_bash_pre_guard_for_command, case4_operation_name,
    case5_legacy_project_root_matches, case5_legacy_terminal_stop_recovery,
    encode_single_shell_command, exact_runtime_handoff_replay, formal_cycle_id,
    mismatched_control_prompt, parse_protected_invocation, parse_single_shell_command,
    parse_stdin_expectation, persist_runtime_handoff, read_case4_stdin,
    reconcile_exact_formal_prompt_replay, release_terminal_cycle_after_stop,
    require_prepared_formal_cycle_identity, root_formal_turn_status, route_stop_boundary,
    route_user_prompt, run_protected_cycle_with_io, same_root_turn_pre_tool_after_final_close,
    stored_source_is_formal_turn, strip_case4_metadata, terminal_stop_bypasses_root_turn_filter,
    user_prompt_intent, validate_dispatch_project_process, validate_handle_project_process,
    with_test_hook_executable,
};
use crate::cycle_create_entrypoint::prepare_empty_cycle;
use crate::next_operation_renderer::{RenderContext, operation_intent};
use crate::project_context::{
    resolve_bootstrap_root_with_executable, resolve_project_roots_with_executable,
};
use crate::project_history_entrypoint::{
    DetectedContinuationCompositionInput, FirstAdmissionCompositionDisposition,
    RecoveryHistoryAction, RecoveryPlanFacts, TerminalCompositionDisposition, apply_recovery_plan,
    canonical_anchor, classify_recovery_plan,
};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

#[test]
fn case4_strict_bash_command_round_trips_literal_argv() {
    let arguments = vec![
        "/bootstrap path/ody-bootstrap".to_owned(),
        "cycle".to_owned(),
        "plan".to_owned(),
        "apostrophe ' remains literal".to_owned(),
        "$HOME; untouched".to_owned(),
        String::new(),
    ];

    let encoded = encode_single_shell_command(&arguments).unwrap();

    assert_eq!(parse_single_shell_command(&encoded).unwrap(), arguments);
}

#[test]
fn case4_strict_bash_command_rejects_operators_expansion_and_multiple_lines() {
    for command in [
        "/ody cycle plan; touch escaped",
        "/ody cycle plan && touch escaped",
        "/ody cycle plan | tee escaped",
        "/ody cycle plan > escaped",
        "/ody cycle $(touch escaped)",
        "/ody cycle `touch escaped`",
        "/ody cycle *.sqlite3",
        "/ody cycle plan\ntouch escaped",
        "/ody cycle \"$HOME\"",
        "/ody cycle 'unterminated",
    ] {
        assert!(parse_single_shell_command(command).is_err(), "{command:?}");
    }
}

#[test]
fn case4_bash_target_accepts_only_the_direct_installed_executable() {
    let executable = "/repo/.xavi/codex-hooks/bin/ody-bootstrap-digest";
    let direct = |tail: &[&str]| {
        std::iter::once(executable.to_owned())
            .chain(tail.iter().map(|argument| (*argument).to_owned()))
            .collect::<Vec<_>>()
    };

    assert_eq!(
        bash_command_target(&direct(&["cycle", "status"]), executable),
        BashCommandTarget::PublicReadOnly,
    );
    assert_eq!(
        bash_command_target(&direct(&["cycle", "plan"]), executable),
        BashCommandTarget::PublicMutation,
    );
    assert_eq!(
        bash_command_target(&direct(&["protected-cycle"]), executable),
        BashCommandTarget::ProtectedMutation,
    );
    assert_eq!(
        bash_command_target(&direct(&["hook", "handle-project"]), executable),
        BashCommandTarget::InternalHook,
    );

    for arguments in [
        vec!["env".to_owned(), executable.to_owned(), "cycle".to_owned(), "plan".to_owned()],
        vec!["/repo/target/debug/ody".to_owned(), "cycle".to_owned(), "plan".to_owned()],
        vec!["/bin/sh".to_owned(), "-c".to_owned(), format!("'{executable}' cycle plan")],
    ] {
        assert_eq!(bash_command_target(&arguments, executable), BashCommandTarget::Unrelated);
        assert_eq!(
            case4_bash_pre_guard_for_arguments(&arguments, executable),
            Case4BashPreGuard::IrrelevantBash,
        );
    }
    assert_eq!(
        case4_bash_pre_guard_for_arguments(&direct(&["cycle", "plan"]), executable),
        Case4BashPreGuard::BoundMutation,
    );
    assert!(matches!(
        case4_bash_pre_guard_for_arguments(&direct(&["protected-cycle"]), executable),
        Case4BashPreGuard::Deny(_),
    ));
    assert_eq!(
        case4_bash_pre_guard_for_command(&format!("'{executable}' cycle plan | jq ."), executable),
        Case4BashPreGuard::IrrelevantBash,
    );
}

#[test]
fn case4_mutation_commands_map_to_their_exact_operation_owner() {
    for (command, operation) in [
        ("plan", "AppendOrchestraPlan"),
        ("judge", "SubmitJudgment"),
        ("approve", "SubmitPlanDecision"),
        ("correct", "SubmitPlanDecision"),
        ("dispatch", "ReserveDelegatedDispatch"),
        ("delegation-recovery", "DelegationRecovery"),
        ("report-close", "RecordReportClose"),
        ("stage9-close", "JudgeStage9Close"),
        ("report-presentation", "RecordReportPresentation"),
        ("final-close", "FinalClose"),
    ] {
        assert_eq!(case4_operation_name(command).unwrap(), operation);
    }
    assert!(case4_operation_name("create").is_err());
    assert!(case4_operation_name("status").is_err());
}

#[test]
fn case4_stdin_metadata_requires_exact_bound_and_plan_aliases() {
    let empty_hash = Sha256Digest::of_payload(b"").to_string();
    let base = vec![
        "/ody".to_owned(),
        "cycle".to_owned(),
        "plan".to_owned(),
        "--plan-sha256".to_owned(),
        empty_hash.clone(),
        "--plan-byte-length".to_owned(),
        "0".to_owned(),
        "--stdin-sha256".to_owned(),
        empty_hash,
        "--stdin-byte-length".to_owned(),
        "0".to_owned(),
        "--stdin-maximum-byte-length".to_owned(),
        "4194304".to_owned(),
        "--stdin-require-eof".to_owned(),
        "true".to_owned(),
    ];

    let parsed = parse_stdin_expectation(&base).unwrap();
    assert_eq!(parsed.byte_length, 0);
    assert_eq!(parsed.maximum_byte_length, 4 * 1024 * 1024);

    let mut mismatched = base.clone();
    mismatched[6] = "1".to_owned();
    assert!(parse_stdin_expectation(&mismatched).is_err());

    let mut over_maximum = base;
    over_maximum[12] = "4194305".to_owned();
    assert!(parse_stdin_expectation(&over_maximum).is_err());
}

#[test]
fn case4_protected_invocation_and_legacy_argv_are_exact() {
    let executable = "/repo/.xavi/codex-hooks/bin/ody-bootstrap-digest";
    let admission_id = "aa".repeat(32);
    let token = "bb".repeat(32);
    let protected = [
        executable,
        "__ody-cycle-mutation",
        "--repo-root",
        "/repo",
        "--installation-id",
        &"11".repeat(32),
        "--cycle-id",
        "cycle-1",
        "--runtime-session-id",
        "session-1",
        "--runtime-turn-id",
        "turn-1",
        "--tool-use-id",
        "tool-1",
        "--admission-id",
        &admission_id,
        "--admission-token",
        &token,
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    let parsed = parse_protected_invocation(&protected, executable).unwrap();
    assert_eq!(parsed.admission_id, admission_id);
    assert_eq!(parsed.raw_token, token);
    assert_eq!(parsed.template, protected[..protected.len() - 4]);

    let sha256 = Sha256Digest::of_payload(b"plan").to_string();
    let original = [
        executable,
        "cycle",
        "plan",
        "--db",
        "/repo/canonical.sqlite3",
        "--cycle-id",
        "cycle-1",
        "--snapshot-head-order",
        "7",
        "--snapshot-head-hash",
        &"cc".repeat(32),
        "--record-id",
        "plan-1",
        "--revision",
        "r1",
        "--plan-sha256",
        &sha256,
        "--plan-byte-length",
        "4",
        "--stdin-sha256",
        &sha256,
        "--stdin-byte-length",
        "4",
        "--stdin-maximum-byte-length",
        "4194304",
        "--stdin-require-eof",
        "true",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    let stripped = strip_case4_metadata(&original[1..]).unwrap();
    assert_eq!(stripped.first().map(String::as_str), Some("plan"));
    assert!(stripped.iter().any(|argument| argument == "--plan-sha256"));
    assert!(!stripped.iter().any(|argument| argument == "--stdin-sha256"));
    assert!(!stripped.iter().any(|argument| argument == "--snapshot-head-order"));
}

#[test]
fn case4_bounded_stdin_proves_exact_length_eof_and_digest() {
    let expected = BashStdinExpectation::new(
        Sha256Digest::of_payload(b"plan").to_string(),
        4,
        4 * 1024 * 1024,
    )
    .unwrap();
    assert_eq!(read_case4_stdin(&mut Cursor::new(b"plan"), &expected).unwrap(), b"plan");
    assert!(read_case4_stdin(&mut Cursor::new(b"pla"), &expected).is_err());
    assert!(read_case4_stdin(&mut Cursor::new(b"plan!"), &expected).is_err());
    let wrong_hash = BashStdinExpectation::new("dd".repeat(32), 4, 4 * 1024 * 1024).unwrap();
    assert!(read_case4_stdin(&mut Cursor::new(b"plan"), &wrong_hash).is_err());
}

#[test]
fn case2_report_environment_is_required_only_before_fresh_final_close() {
    use std::cell::Cell;
    use super::BashAdmissionExecutionKind;
    let calls = Cell::new(0);
    let denied = || -> super::EntryResult<()> {
        calls.set(calls.get() + 1);
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into())
    };
    let error = super::validate_case4_execution_environment(
        "FinalClose", BashAdmissionExecutionKind::FreshExecution, denied,
    ).unwrap_err();
    assert_eq!(error.downcast_ref::<std::io::Error>().unwrap().kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(calls.get(), 1);
    for (operation, kind) in [
        ("FinalClose", BashAdmissionExecutionKind::ExactStoredReplay),
        ("SubmitJudgment", BashAdmissionExecutionKind::FreshExecution),
        ("AppendReportClose", BashAdmissionExecutionKind::FreshExecution),
    ] {
        super::validate_case4_execution_environment(operation, kind, denied).unwrap();
    }
    assert_eq!(calls.get(), 1);
    super::validate_case4_execution_environment(
        "FinalClose", BashAdmissionExecutionKind::FreshExecution, || Ok(()),
    ).unwrap();
}

#[test]
fn case4_unrelated_bash_exits_before_hook_options_and_storage() {
    for hook_event_name in ["PreToolUse", "PostToolUse"] {
        let raw = serde_json::to_vec(&serde_json::json!({
            "session_id": "session-casual",
            "turn_id": "turn-casual",
            "hook_event_name": hook_event_name,
            "tool_name": "Bash",
            "tool_input": {"command": "pwd"},
            "tool_response": "ignored",
            "tool_use_id": "tool-casual",
        }))
        .unwrap();
        let mut input = raw.as_slice();
        let mut output = Vec::new();

        run_with_io(&["handle-project".to_owned()], &mut input, &mut output).unwrap();

        assert_continue_response(&output, &raw);
    }
}

#[test]
fn case4_direct_hidden_bash_is_denied_before_hook_options() {
    let executable = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let command = encode_single_shell_command(&[
        executable.to_str().unwrap().to_owned(),
        crate::PROTECTED_CYCLE_ROUTE.to_owned(),
    ])
    .unwrap();
    let raw = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-casual",
        "turn_id": "turn-casual",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "tool_use_id": "tool-direct-hidden",
    }))
    .unwrap();
    let mut input = raw.as_slice();
    let mut output = Vec::new();

    run_with_io(&["handle-project".to_owned()], &mut input, &mut output).unwrap();

    let response: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny");
}

#[test]
fn case4_wrapped_and_shell_control_commands_are_irrelevant_before_hook_options() {
    let executable = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    for command in [
        "sh -c '/tmp/copied-ody hook handle-project --repo-root /tmp/repo'".to_owned(),
        format!("'{}' cycle status --db /tmp/read-only | jq .", executable.display()),
    ] {
        let raw = serde_json::to_vec(&serde_json::json!({
            "session_id": "session-casual",
            "turn_id": "turn-casual",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": command},
            "tool_use_id": "tool-shell-classification",
        }))
        .unwrap();
        let mut input = raw.as_slice();
        let mut output = Vec::new();

        run_with_io(&["handle-project".to_owned()], &mut input, &mut output).unwrap();

        assert_continue_response(&output, &raw);
    }
}

#[test]
fn case4_internal_process_entrypoints_require_installed_file_provenance() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "case4-internal-provenance",
        &"a3".repeat(32),
        RecoveryFixtureState::OrchestraPlan,
    );
    let manager = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap();
    let target = manager.resolve_dispatch_target().unwrap();
    let stable_gate = manager.status().unwrap().stable_gate_path().unwrap().to_path_buf();
    let handle_args = [
        "--repo-root".to_owned(),
        fixture.bootstrap_root.to_str().unwrap().to_owned(),
        "--installation-id".to_owned(),
        fixture.installation_id.clone(),
    ];

    with_test_hook_executable(target.executable_path(), || {
        validate_handle_project_process(&handle_args, target.executable_path()).unwrap();
    });
    with_test_hook_executable(&fixture.executable, || {
        assert!(validate_handle_project_process(&handle_args, target.executable_path()).is_err());
    });
    with_test_hook_executable(&stable_gate, || {
        validate_dispatch_project_process(&manager, &stable_gate).unwrap();
    });
    with_test_hook_executable(target.executable_path(), || {
        assert!(validate_dispatch_project_process(&manager, &stable_gate).is_err());
    });
    #[cfg(unix)]
    {
        let handle_alias = directory.0.join("handle-alias");
        std::os::unix::fs::symlink(target.executable_path(), &handle_alias).unwrap();
        with_test_hook_executable(target.executable_path(), || {
            assert!(validate_handle_project_process(&handle_args, &handle_alias).is_err());
        });

        let dispatch_alias = directory.0.join("dispatch-alias");
        std::os::unix::fs::symlink(&stable_gate, &dispatch_alias).unwrap();
        with_test_hook_executable(&stable_gate, || {
            assert!(validate_dispatch_project_process(&manager, &dispatch_alias).is_err());
        });
    }
}

fn case4_plan_argv(
    fixture: &WaitingRecoveryFixture,
    installed_executable: &Path,
    payload: &[u8],
) -> Vec<String> {
    let contract = NextOperationService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    assert_eq!(contract.operation(), Some(NextOperation::AppendOrchestraPlan));
    let intent = operation_intent(
        &contract,
        RenderContext {
            executable: installed_executable.to_str().unwrap(),
            database: fixture.canonical.to_str().unwrap(),
            repository_root: Some(fixture.bootstrap_root.to_str().unwrap()),
        },
    )
    .unwrap();
    let digest = Sha256Digest::of_payload(payload).to_string();
    let intent_arguments = intent
        .argv_slots()
        .iter()
        .enumerate()
        .map(|(index, value)| {
            value.clone().unwrap_or_else(|| {
                match intent.argv_slots()[index - 1].as_deref().unwrap() {
                    "--record-id" => "cycle-1-case4-plan".to_owned(),
                    "--revision" => "case4-revision-1".to_owned(),
                    "--plan-sha256" | "--stdin-sha256" => digest.clone(),
                    "--plan-byte-length" | "--stdin-byte-length" => payload.len().to_string(),
                    flag => panic!("unexpected unresolved Case 4 plan flag {flag:?}"),
                }
            })
        })
        .collect::<Vec<_>>();
    assert!(intent.materialized_argv_mismatches(&intent_arguments).is_empty());
    let mut arguments = vec![installed_executable.to_str().unwrap().to_owned()];
    arguments.extend(intent_arguments);
    arguments
}

fn case4_run_hook(
    fixture: &WaitingRecoveryFixture,
    installed_executable: &Path,
    event: serde_json::Value,
) -> serde_json::Value {
    let raw = serde_json::to_vec(&event).unwrap();
    let mut input = raw.as_slice();
    let mut output = Vec::new();
    with_test_hook_executable(installed_executable, || {
        run_with_io(
            &[
                "handle-project".to_owned(),
                "--repo-root".to_owned(),
                fixture.bootstrap_root.to_str().unwrap().to_owned(),
                "--installation-id".to_owned(),
                fixture.installation_id.clone(),
            ],
            &mut input,
            &mut output,
        )
    })
    .unwrap();
    serde_json::from_slice(&output).unwrap()
}

fn case4_rewrite_plan(
    fixture: &WaitingRecoveryFixture,
    installed_executable: &Path,
    command: &str,
    tool_use_id: &str,
) -> serde_json::Value {
    let response = case4_run_hook(
        fixture,
        installed_executable,
        serde_json::json!({
            "session_id": "session-old",
            "turn_id": "turn-old",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {
                "command": command,
                "description": "Case 4 exact plan",
                "timeout_ms": 300_000,
            },
            "tool_use_id": tool_use_id,
        }),
    );
    assert_eq!(
        response["hookSpecificOutput"]["permissionDecision"], "allow",
        "unexpected Case 4 PreToolUse response: {response}"
    );
    response["hookSpecificOutput"]["updatedInput"].clone()
}

fn case4_reconcile_plan_post(
    fixture: &WaitingRecoveryFixture,
    installed_executable: &Path,
    updated_input: serde_json::Value,
    tool_use_id: &str,
    notice: Option<&str>,
) {
    let response = case4_run_hook(
        fixture,
        installed_executable,
        serde_json::json!({
            "session_id": "session-old",
            "turn_id": "turn-old",
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": updated_input,
            "tool_response": {"exit_code": 0},
            "tool_use_id": tool_use_id,
        }),
    );
    let expected = notice.map_or_else(
        || serde_json::json!({}),
        |notice| serde_json::json!({"systemMessage":format!("[Ody] {notice}")}),
    );
    assert_eq!(response, expected);
}

#[test]
fn post_failure_preserves_original_command_error_and_retry_ban() {
    use ody_project_system::codex_hook::{
        BashAdmission, BashAdmissionExecutionKind, BashAdmissionStore,
    };

    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "case10-post",
        &"a4".repeat(32),
        RecoveryFixtureState::Prepared,
    );
    let manager = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap();
    let context = manager.resolve_installed_context(&fixture.installation_id).unwrap();
    let installed = manager.resolve_dispatch_target().unwrap().executable_path().to_path_buf();
    let mut event = serde_json::json!({
        "session_id": "session-old", "turn_id": "turn-old", "tool_use_id": "case10-post",
        "hook_event_name": "PreToolUse", "tool_name": "Bash",
        "tool_input": {"command": "ody-bootstrap cycle plan"},
    });
    let pre = CodexHookInput::parse(serde_json::to_vec(&event).unwrap()).unwrap();
    assert!(pre.bash_pre_tool().unwrap().tool_response().is_none());
    let template = [
        installed.to_str().unwrap(),
        crate::PROTECTED_CYCLE_ROUTE,
        "--repo-root",
        fixture.bootstrap_root.to_str().unwrap(),
        "--installation-id",
        &fixture.installation_id,
        "--cycle-id",
        "cycle-1",
        "--runtime-session-id",
        "session-old",
        "--runtime-turn-id",
        "turn-old",
        "--tool-use-id",
        "case10-post",
    ]
    .map(str::to_owned)
    .to_vec();
    let admission = BashAdmission::new(
        fixture.installation_id.clone(),
        "12".repeat(32),
        "22".repeat(32),
        pre.bash_pre_tool().unwrap(),
        fixture.bootstrap_root.clone(),
        installed,
        fixture.project_root.clone(),
        fixture.canonical.clone(),
        "cycle-1",
        1,
        "23".repeat(32),
        BashAdmissionExecutionKind::FreshExecution,
        "plan",
        vec!["ody-bootstrap".to_owned(), "cycle".to_owned(), "plan".to_owned()],
        template,
        BashStdinExpectation::new(Sha256Digest::of_payload(b"").to_string(), 0, 4096).unwrap(),
    )
    .unwrap();
    let store = BashAdmissionStore::new(&fixture.bootstrap_root, "cycle-1").unwrap();
    let token = "66".repeat(32);
    let issued = store.issue(&admission, &token).unwrap();
    store.begin_execution(issued.admission_id(), &token).unwrap();
    store.mark_indeterminate(issued.admission_id()).unwrap();
    let state_path = store
        .admissions_directory()
        .join(format!("{}.partial-or-unknown.json", issued.admission_id()));
    let state_before = fs::read(&state_path).unwrap();
    event["hook_event_name"] = serde_json::json!("PostToolUse");
    event["tool_input"]["command"] = serde_json::json!(
        encode_single_shell_command(
            &admission.materialize_protected_argv(issued.admission_id(), &token).unwrap(),
        )
        .unwrap()
    );
    let cause = "Integrity: 보고 구간에 Stage 1부터 Stage 8까지의 행이 없습니다";
    for (output, expected) in [
        (serde_json::json!(format!("{cause}\nrunner echoed token {token}")), cause),
        (serde_json::json!({"output": cause, "exit_code": 1}), cause),
        (serde_json::Value::Null, "원래 오류 미확보"),
    ] {
        event["tool_response"] = output.clone();
        let input = CodexHookInput::parse(serde_json::to_vec(&event).unwrap()).unwrap();
        assert_eq!(input.bash_post_tool().unwrap().tool_response(), Some(&output));
        let response = super::reconcile_case4_bash_post(
            &manager,
            &fixture.installation_id,
            &context,
            &fixture.bootstrap_root,
            &input,
            &mut None,
        )
        .unwrap()
        .unwrap();
        let encoded: serde_json::Value =
            serde_json::from_slice(&response.encode(&input).unwrap()).unwrap();
        assert_eq!(encoded.as_object().unwrap().len(), 2);
        assert_eq!(encoded["systemMessage"], "[Ody] 실행 후 확인 결과 안내");
        assert_eq!(encoded["hookSpecificOutput"]["hookEventName"], "PostToolUse");
        let notice = encoded["hookSpecificOutput"]["additionalContext"].as_str().unwrap();
        assert!(notice.contains(expected) && notice.contains("재실행 금지"));
        assert!(notice.contains("PartialOrUnknownEffect") && !notice.contains(&token));
        assert!(response.encode(&pre).is_err());
        let hook_error = super::reconcile_case4_bash_post(
            &manager,
            "wrong-installation",
            &context,
            &fixture.bootstrap_root,
            &input,
            &mut None,
        )
        .unwrap_err()
        .to_string();
        assert!(hook_error.contains("확인 훅 자체가 실패") && hook_error.contains(expected));
        assert!(hook_error.contains("differs from the active installed context"));
        assert!(hook_error.contains("재실행하지") && !hook_error.contains(&token));
        assert_eq!(fs::read(&state_path).unwrap(), state_before);
    }
    assert!(store.begin_execution(issued.admission_id(), &token).is_err());
    assert_eq!(fs::read(&state_path).unwrap(), state_before);
}

fn case4_record_count(fixture: &WaitingRecoveryFixture) -> usize {
    CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
    )
    .read_cycle("cycle-1")
    .unwrap()
    .len()
}

fn case4_admission_state_count(fixture: &WaitingRecoveryFixture, suffix: &str) -> usize {
    fs::read_dir(fixture.bootstrap_root.join(".xavi/cycles/cycle-1/bash-admissions"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(suffix))
        .count()
}

#[test]
fn case4_live_plan_rewrite_executes_once_rejects_bad_stdin_and_replays_exactly() {
    let directory = TestDirectory::new();
    let current_test_executable = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let fixture = seed_recovery_fixture_with_source_executable(
        &directory.0,
        "case4-live-plan",
        &"a4".repeat(32),
        RecoveryFixtureState::OrchestraPlan,
        Some(&current_test_executable),
    );
    let manager = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap();
    let installed = manager.resolve_dispatch_target().unwrap().executable_path().to_path_buf();
    let payload = b"Case 4 exact plan\n";
    let arguments = case4_plan_argv(&fixture, &installed, payload);
    let command = encode_single_shell_command(&arguments).unwrap();
    let records_before = case4_record_count(&fixture);
    let mut stale = arguments.clone();
    for (flag, value) in
        [("--snapshot-head-order", "0".to_owned()), ("--snapshot-head-hash", "00".repeat(32))]
    {
        let slot = stale.iter().position(|arg| arg == flag).unwrap() + 1;
        stale[slot] = value;
    }
    let stale = case4_run_hook(
        &fixture,
        &installed,
        serde_json::json!({
            "session_id":"session-old", "turn_id":"turn-old", "hook_event_name":"PreToolUse",
            "tool_name":"Bash", "tool_use_id":"stale-head",
            "tool_input":{"command":encode_single_shell_command(&stale).unwrap()}
        }),
    );
    assert_eq!(stale["hookSpecificOutput"]["permissionDecision"], "deny");
    let reason = stale["hookSpecificOutput"]["permissionDecisionReason"].as_str().unwrap();
    assert!(reason.contains("head=0") && reason.contains(&format!("head={records_before}")));
    assert!(reason.contains("snapshot_order") && reason.contains("snapshot_hash"));
    assert!(!reason.contains(std::str::from_utf8(payload).unwrap()));
    assert_eq!(case4_record_count(&fixture), records_before);
    assert!(!fixture.bootstrap_root.join(".xavi/cycles/cycle-1/bash-admissions").exists());
    let stale_turn = case4_run_hook(
        &fixture,
        &installed,
        serde_json::json!({
            "session_id": "session-old",
            "turn_id": "turn-stale",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": command.clone()},
            "tool_use_id": "tool-case4-stale-turn",
        }),
    );
    assert_eq!(stale_turn["hookSpecificOutput"]["permissionDecision"], "deny");
    assert_eq!(case4_record_count(&fixture), records_before);
    assert!(!fixture.bootstrap_root.join(".xavi/cycles/cycle-1/bash-admissions").exists());
    for (case, unrelated_command) in [
        format!("cd -- '{}' && pwd", fixture.project_root.display()),
        format!(
            "'{}' cycle status --db '{}' --cycle-id cycle-1",
            installed.display(),
            fixture.canonical.display(),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let response = case4_run_hook(
            &fixture,
            &installed,
            serde_json::json!({
                "session_id": "session-old",
                "turn_id": "turn-old",
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": unrelated_command},
                "tool_use_id": format!("tool-case4-unrelated-{case}"),
            }),
        );
        assert_eq!(response, serde_json::json!({}));
        assert_eq!(case4_record_count(&fixture), records_before);
        assert!(!fixture.bootstrap_root.join(".xavi/cycles/cycle-1/bash-admissions").exists());
    }

    let rejected_input = case4_rewrite_plan(&fixture, &installed, &command, "tool-case4-short");
    let rejected_argv = parse_single_shell_command(
        rejected_input["command"].as_str().expect("rewritten command should be text"),
    )
    .unwrap();
    let rejected = with_test_hook_executable(&installed, || {
        run_protected_cycle_with_io(
            &rejected_argv[2..],
            &mut Cursor::new(&payload[..payload.len() - 1]),
        )
    })
    .unwrap_err();
    assert!(rejected.to_string().contains("PreEffectRejected"));
    assert_eq!(case4_record_count(&fixture), records_before);
    case4_reconcile_plan_post(
        &fixture,
        &installed,
        rejected_input,
        "tool-case4-short",
        Some("보호 명령 실행 전 거부 확인"),
    );
    assert_eq!(case4_admission_state_count(&fixture, ".pre-effect-rejected.json"), 1);

    let fresh_input = case4_rewrite_plan(&fixture, &installed, &command, "tool-case4-fresh");
    let fresh_argv = parse_single_shell_command(fresh_input["command"].as_str().unwrap()).unwrap();
    let mut child = Command::new(&installed)
        .args([
            "--exact",
            "codex_hook_entrypoint::tests::case4_protected_process_child",
            "--nocapture",
        ])
        .env(
            "ODY_TEST_CASE4_PROTECTED_ARGS_JSON",
            serde_json::to_string(&fresh_argv[2..]).unwrap(),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(payload).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "protected child failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let partial_post = CodexHookInput::parse(
        serde_json::to_vec(&serde_json::json!({
            "session_id": "session-old", "turn_id": "turn-old",
            "hook_event_name": "PostToolUse", "tool_name": "Bash",
            "tool_input": fresh_input, "tool_response": {"exit_code": 0},
            "tool_use_id": "tool-case4-fresh",
        }))
        .unwrap(),
    )
    .unwrap();
    with_test_hook_executable(&installed, || {
        let trace = super::activity_trace::ActivityTrace::resolve(
            &[
                "--repo-root".into(),
                fixture.bootstrap_root.to_str().unwrap().into(),
                "--installation-id".into(),
                fixture.installation_id.clone(),
            ],
            &partial_post,
        )
        .unwrap()
        .unwrap();
        trace.observe_tool(&partial_post).unwrap();
    });
    case4_reconcile_plan_post(
        &fixture,
        &installed,
        fresh_input.clone(),
        "tool-case4-fresh",
        Some("명령 실행 결과 확인"),
    );
    case4_reconcile_plan_post(&fixture, &installed, fresh_input, "tool-case4-fresh", None);
    assert_eq!(case4_record_count(&fixture), records_before + 1);
    assert_eq!(case4_admission_state_count(&fixture, ".fresh.json"), 1);

    let replay_input = case4_rewrite_plan(&fixture, &installed, &command, "tool-case4-replay");
    let replay_argv =
        parse_single_shell_command(replay_input["command"].as_str().unwrap()).unwrap();
    with_test_hook_executable(&installed, || {
        run_protected_cycle_with_io(&replay_argv[2..], &mut Cursor::new(payload))
    })
    .unwrap();
    case4_reconcile_plan_post(&fixture, &installed, replay_input, "tool-case4-replay", None);
    assert_eq!(case4_record_count(&fixture), records_before + 1);
    assert_eq!(case4_admission_state_count(&fixture, ".replay.json"), 1);
}

#[test]
fn case4_protected_process_child() {
    let Ok(encoded) = std::env::var("ODY_TEST_CASE4_PROTECTED_ARGS_JSON") else {
        return;
    };
    let arguments: Vec<String> = serde_json::from_str(&encoded).unwrap();
    super::run_protected_cycle(&arguments).unwrap();
}

fn case20_final_close_source(
    kind: CanonicalSourceKind,
    session_id: &str,
    turn_id: &str,
) -> CanonicalSourceEnvelope {
    CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "cycle-1-case20-final-close".to_owned(),
            cycle_id: "cycle-1".to_owned(),
            source_ref: "test:case20-final-close".to_owned(),
            stage: CanonicalStage::FinalReport,
            role: CanonicalRole::Orchestra,
            kind,
            captured_at: "unix-nanos:case20-final-close".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", session_id).unwrap(),
                ProvenanceRef::known("runtime_turn_ref", turn_id).unwrap(),
                ProvenanceRef::known("logical_agent_id", "orchestra").unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: Vec::new(),
        },
        b"case20 final close fixture".to_vec(),
    )
    .unwrap()
}

struct C21FFinalCloseFixture {
    hook: WaitingRecoveryFixture,
    final_close: CanonicalSourceEnvelope,
    receipt: CanonicalCommitReceipt,
    frozen_response: String,
}

fn seed_c21_f_final_close_fixture(
    parent: &Path,
    name: &str,
    installation_id: &str,
) -> C21FFinalCloseFixture {
    seed_c21_f_final_close_fixture_with_recovery_state(
        parent,
        name,
        installation_id,
        RecoveryFixtureState::UserApproval,
    )
}

fn seed_c21_f_unbound_final_close_fixture(
    parent: &Path,
    name: &str,
    installation_id: &str,
) -> C21FFinalCloseFixture {
    seed_c21_f_final_close_fixture_with_recovery_state(
        parent,
        name,
        installation_id,
        RecoveryFixtureState::UnboundUserApproval,
    )
}

fn seed_c21_f_final_close_fixture_with_recovery_state(
    parent: &Path,
    name: &str,
    installation_id: &str,
    recovery_state: RecoveryFixtureState,
) -> C21FFinalCloseFixture {
    let hook = seed_recovery_fixture(parent, name, installation_id, recovery_state);
    let canonical = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&hook.canonical).unwrap(),
    );
    let records = canonical.read_cycle("cycle-1").unwrap();
    let state = canonical.replay_cycle("cycle-1").unwrap();
    let frozen_response = CloseLifecycleService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&hook.canonical).unwrap(),
    )
    .derive_user_termination_summary("cycle-1")
    .unwrap();
    let exact_request = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-old",
        "turn_id": "turn-old",
        "hook_event_name": "UserPromptSubmit",
        "prompt": FORMAL_CYCLE_END_MARKER,
    }))
    .unwrap();
    let raw_hash = Sha256Digest::of_payload(&exact_request);
    let reviewed =
        records.iter().map(|record| record.source().record_id().to_owned()).collect::<Vec<_>>();
    let evidence = UserTerminationEvidenceV1::new(
        state,
        "cycle-1",
        reviewed.clone(),
        exact_request,
        UserTerminationOutcomeV1::UserTerminated,
        frozen_response.clone(),
        "independently seed the C21-F terminal authority",
    )
    .unwrap();
    let final_close = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: format!("cycle-1-codex-user-termination-{raw_hash}"),
            cycle_id: "cycle-1".to_owned(),
            source_ref: format!("cycle-1:codex-user-termination:{raw_hash}"),
            stage: state.attempt().unwrap().stage(),
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::FinalClose,
            captured_at: "unix-nanos:c21-f-final-close".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", "session-old").unwrap(),
                ProvenanceRef::known("runtime_turn_ref", "turn-old").unwrap(),
                ProvenanceRef::known("logical_agent_id", "xavi-user").unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: reviewed,
        },
        evidence.encode(),
    )
    .unwrap();
    let appended = CloseLifecycleService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&hook.canonical).unwrap(),
    )
    .final_close_user_requested(state, records.len() as u64, final_close.clone())
    .unwrap();
    assert_eq!(appended.receipt().disposition(), CommitDisposition::Appended);
    assert_eq!(
        CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory::new().open_read_only(&hook.canonical).unwrap(),
        )
        .replay_cycle("cycle-1")
        .unwrap()
        .view(),
        CycleStateView::FinalClose,
    );
    C21FFinalCloseFixture { hook, final_close, receipt: appended.receipt(), frozen_response }
}

fn c21_f_root(fixture: &C21FFinalCloseFixture) -> RootContext<'_> {
    RootContext {
        cycle_id: "cycle-1",
        bootstrap_root: fixture.hook.bootstrap_root.to_str().unwrap(),
        project_root: fixture.hook.project_root.to_str().unwrap(),
        logical_id: "orchestra",
    }
}

fn c21_f_terminal_anchor(fixture: &C21FFinalCloseFixture) -> CanonicalAnchorV1 {
    canonical_anchor(&fixture.hook.canonical, "cycle-1", &fixture.final_close, fixture.receipt)
        .unwrap()
}

fn c21_f_prepared_id(fixture: &C21FFinalCloseFixture) -> String {
    format!("terminal-prepared-v1-{}", fixture.final_close.envelope_hash())
}

fn c21_f_project_id(fixture: &WaitingRecoveryFixture) -> String {
    let history_path = fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    let history = ProjectHistoryStoreFactory::new().open_read_only(&history_path).unwrap();
    let project_ids = history.read_project_ids().unwrap();
    let [project_id] = project_ids.as_slice() else {
        panic!("C21-F fixture requires exactly one project-history identity");
    };
    project_id.to_owned()
}

fn c21_f_direct_prepared_input(
    fixture: &C21FFinalCloseFixture,
    final_text: &str,
) -> TerminalPreparedInputV1 {
    TerminalPreparedInputV1::new_user_terminated(
        fixture.final_close.captured_at(),
        fixture.final_close.runtime().runtime_session_ref().value().unwrap(),
        fixture.final_close.runtime().runtime_turn_ref().value().unwrap(),
        c21_f_prepared_id(fixture),
        c21_f_terminal_anchor(fixture),
        final_text,
        FORMAL_CYCLE_END_MARKER,
    )
}

fn seed_c21_f_direct_terminal_prepared(fixture: &C21FFinalCloseFixture) {
    let history_path = fixture.hook.bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    ProjectHistoryTerminalService::new(
        ProjectHistoryStoreFactory::new().open_existing(&history_path).unwrap(),
    )
    .reconcile_terminal_prepared(
        &c21_f_project_id(&fixture.hook),
        &c21_f_direct_prepared_input(fixture, &fixture.frozen_response),
    )
    .unwrap();
}

fn seed_c21_f_wrong_terminal_prepared(fixture: &C21FFinalCloseFixture) {
    let history_path = fixture.hook.bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    ProjectHistoryTerminalService::new(
        ProjectHistoryStoreFactory::new().open_existing(&history_path).unwrap(),
    )
    .reconcile_terminal_prepared(
        &c21_f_project_id(&fixture.hook),
        &c21_f_direct_prepared_input(fixture, "structurally wrong frozen final text"),
    )
    .unwrap();
}

fn seed_c21_f_direct_terminal_bound(fixture: &C21FFinalCloseFixture) {
    let history_path = fixture.hook.bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    let terminal = ProjectHistoryTerminalService::new(
        ProjectHistoryStoreFactory::new().open_existing(&history_path).unwrap(),
    );
    let project_id = c21_f_project_id(&fixture.hook);
    terminal
        .reconcile_terminal_prepared(
            &project_id,
            &c21_f_direct_prepared_input(fixture, &fixture.frozen_response),
        )
        .unwrap();
    terminal
        .reconcile_terminal_bound(
            &project_id,
            &TerminalBoundInputV1::new(
                "unix-nanos:c21-f-direct-terminal-bound",
                c21_f_prepared_id(fixture),
                "session-old",
                "turn-old",
                c21_f_terminal_anchor(fixture),
            ),
        )
        .unwrap();
}

fn c21_f_stop_raw(
    session_id: &str,
    turn_id: &str,
    stop_hook_active: bool,
    last_assistant_message: Option<&str>,
) -> Vec<u8> {
    let mut stop = serde_json::json!({
        "session_id": session_id,
        "turn_id": turn_id,
        "hook_event_name": "Stop",
        "stop_hook_active": stop_hook_active,
    });
    if let Some(message) = last_assistant_message {
        stop["last_assistant_message"] = serde_json::Value::String(message.to_owned());
    }
    serde_json::to_vec(&stop).unwrap()
}

fn c21_f_stop_input(
    session_id: &str,
    turn_id: &str,
    stop_hook_active: bool,
    last_assistant_message: Option<&str>,
) -> CodexHookInput {
    CodexHookInput::parse(c21_f_stop_raw(
        session_id,
        turn_id,
        stop_hook_active,
        last_assistant_message,
    ))
    .unwrap()
}

fn c21_f_bytes(fixture: &WaitingRecoveryFixture) -> [Vec<u8>; 3] {
    [
        fs::read(&fixture.canonical).unwrap(),
        fs::read(fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3")).unwrap(),
        fs::read(fixture.bootstrap_root.join(".xavi/codex-hooks/receipt.json")).unwrap(),
    ]
}

fn c21_f_lifecycle(
    fixture: &C21FFinalCloseFixture,
) -> ody_domain::project_history::ProjectHistoryLifecycleV1 {
    c21_f_hook_lifecycle(&fixture.hook)
}

fn c21_f_hook_lifecycle(
    fixture: &WaitingRecoveryFixture,
) -> ody_domain::project_history::ProjectHistoryLifecycleV1 {
    let history_path = fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    ProjectHistoryStoreFactory::new()
        .open_read_only(&history_path)
        .unwrap()
        .read_lifecycle(&c21_f_project_id(fixture))
        .unwrap()
}

fn c21_f_terminal_event_counts(fixture: &WaitingRecoveryFixture) -> (usize, usize) {
    let lifecycle = c21_f_hook_lifecycle(fixture);
    let count = |kind| lifecycle.events().iter().filter(|event| event.kind() == kind).count();
    (
        count(LifecycleEventKindV1::LogicalCycleTerminalPrepared),
        count(LifecycleEventKindV1::LogicalCycleTerminalBound),
    )
}

fn c21_f_assert_interrupted_without_final_close(fixture: &WaitingRecoveryFixture) {
    let (records, state) = c18_snapshot(&fixture.canonical);
    assert_eq!(state.view(), CycleStateView::InterruptedHandoffComplete);
    assert!(
        !records.iter().any(|record| { record.source().kind() == CanonicalSourceKind::FinalClose })
    );
    assert_eq!(c21_f_terminal_event_counts(fixture), (0, 0));
}

fn seed_c21_f_interrupted_fixture(
    parent: &Path,
    name: &str,
    installation_id: &str,
) -> WaitingRecoveryFixture {
    seed_c21_f_interrupted_fixture_with_recovery_state(
        parent,
        name,
        installation_id,
        RecoveryFixtureState::UserApproval,
    )
}

fn seed_c21_f_unbound_interrupted_fixture(
    parent: &Path,
    name: &str,
    installation_id: &str,
) -> WaitingRecoveryFixture {
    seed_c21_f_interrupted_fixture_with_recovery_state(
        parent,
        name,
        installation_id,
        RecoveryFixtureState::UnboundUserApproval,
    )
}

#[allow(clippy::too_many_lines)]
fn seed_c21_f_interrupted_fixture_with_recovery_state(
    parent: &Path,
    name: &str,
    installation_id: &str,
    recovery_state: RecoveryFixtureState,
) -> WaitingRecoveryFixture {
    let fixture = seed_recovery_fixture(parent, name, installation_id, recovery_state);
    let (records, state) = c18_snapshot(&fixture.canonical);
    let stage = state.attempt().unwrap().stage();
    let previous_id = records.last().unwrap().source().record_id().to_owned();
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&fixture.canonical).unwrap(),
    ));
    let interruption = interrupted_stop_source(
        "cycle-1-c21-f-interruption",
        stage,
        "session-old",
        CanonicalRole::User,
        CanonicalSourceKind::UserBoundary,
        "turn-c21-f-interruption",
        "xavi-user",
        &[previous_id.as_str()],
        b"independently seeded interruption".to_vec(),
    );
    control.append_interruption("cycle-1", &interruption).unwrap();
    let handoff = interrupted_stop_source(
        "cycle-1-c21-f-handoff",
        stage,
        "session-old",
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraJudgment,
        "turn-c21-f-handoff",
        "orchestra",
        &[interruption.record_id()],
        b"independently seeded interrupted handoff".to_vec(),
    );
    let handoff = control
        .begin_interrupted_handoff("cycle-1", handoff, "independently seed interruption")
        .unwrap();
    let pending_state = handoff.transition().next_state();
    drop(control);

    let evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&fixture.canonical).unwrap(),
    );
    let records = evidence.read_cycle("cycle-1").unwrap();
    let previous = &records[records.len() - 3];
    let interruption = &records[records.len() - 2];
    let handoff = &records[records.len() - 1];
    let checkpoint = InterruptedHandoffEvidence::new(InterruptedHandoffEvidenceInput {
        repository_root: fixture.project_root.to_str().unwrap().to_owned(),
        cycle_id: "cycle-1".to_owned(),
        restart_pointer: format!("{}#cycle-1", fixture.canonical.display()),
        interrupted_stage: stage,
        interrupted_attempt_sequence: pending_state.attempt().unwrap().sequence(),
        previous_order: previous.order(),
        previous_record_id: previous.source().record_id().to_owned(),
        previous_envelope_hash: previous.source().envelope_hash(),
        interruption_order: interruption.order(),
        interruption_record_id: interruption.source().record_id().to_owned(),
        interruption_envelope_hash: interruption.source().envelope_hash(),
        runtime_session_id: "session-old".to_owned(),
        user_turn_id: "turn-c21-f-interruption".to_owned(),
        root_turn_id: "turn-c21-f-handoff".to_owned(),
        root_logical_agent_id: "orchestra".to_owned(),
        handoff_order: handoff.order(),
        handoff_record_id: handoff.source().record_id().to_owned(),
        handoff_envelope_hash: handoff.source().envelope_hash(),
        completion_record_id: "cycle-1-c21-f-handoff-complete".to_owned(),
    })
    .unwrap();
    let completion = interrupted_stop_source(
        "cycle-1-c21-f-handoff-complete",
        stage,
        "session-old",
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraJudgment,
        "turn-c21-f-handoff",
        "orchestra",
        &[handoff.source().record_id()],
        checkpoint.encode(),
    );
    evidence
        .append_judgment(
            pending_state,
            handoff.order().get(),
            completion,
            JudgmentKind::InterruptedHandoffReady,
            "independently seeded interrupted handoff completed",
            NextDecision::InterruptedHandoffComplete,
        )
        .unwrap();
    c21_f_assert_interrupted_without_final_close(&fixture);
    fixture
}

#[test]
fn case20_post_final_close_pre_tool_guard_selects_only_the_same_root_turn() {
    let final_close =
        case20_final_close_source(CanonicalSourceKind::FinalClose, "session-final", "turn-final");
    let same_turn_pre = CodexHookInput::parse(
        br#"{"session_id":"session-final","turn_id":"turn-final","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"pwd"},"tool_use_id":"tool-1"}"#,
    )
    .unwrap();
    let other_turn_pre = CodexHookInput::parse(
        br#"{"session_id":"session-final","turn_id":"turn-other","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"pwd"},"tool_use_id":"tool-2"}"#,
    )
    .unwrap();
    let other_session_pre = CodexHookInput::parse(
        br#"{"session_id":"session-other","turn_id":"turn-final","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"pwd"},"tool_use_id":"tool-3"}"#,
    )
    .unwrap();
    let same_turn_post = CodexHookInput::parse(
        br#"{"session_id":"session-final","turn_id":"turn-final","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"pwd"},"tool_response":"ok","tool_use_id":"tool-1"}"#,
    )
    .unwrap();

    assert!(same_root_turn_pre_tool_after_final_close(
        &same_turn_pre,
        CycleStateView::FinalClose,
        Some(&final_close),
    ));
    for input in [&other_turn_pre, &other_session_pre, &same_turn_post] {
        assert!(!same_root_turn_pre_tool_after_final_close(
            input,
            CycleStateView::FinalClose,
            Some(&final_close),
        ));
    }
    assert!(!same_root_turn_pre_tool_after_final_close(
        &same_turn_pre,
        CycleState::start().view(),
        Some(&final_close),
    ));
    let non_final_head = case20_final_close_source(
        CanonicalSourceKind::OrchestraJudgment,
        "session-final",
        "turn-final",
    );
    assert!(!same_root_turn_pre_tool_after_final_close(
        &same_turn_pre,
        CycleStateView::FinalClose,
        Some(&non_final_head),
    ));
}

#[test]
fn terminal_stop_bypasses_root_turn_filter_for_both_terminal_states() {
    let stop = CodexHookInput::parse(
        br#"{"session_id":"session-1","turn_id":"turn-stop","hook_event_name":"Stop","stop_hook_active":false}"#,
    )
    .unwrap();
    let user_prompt = CodexHookInput::parse(
        br#"{"session_id":"session-1","turn_id":"turn-prompt","hook_event_name":"UserPromptSubmit","prompt":"continue"}"#,
    )
    .unwrap();

    assert!(terminal_stop_bypasses_root_turn_filter(&stop, CycleStateView::FinalClose,));
    assert!(!terminal_stop_bypasses_root_turn_filter(&user_prompt, CycleStateView::FinalClose,));
    assert!(!terminal_stop_bypasses_root_turn_filter(&stop, CycleState::start().view(),));
    assert!(terminal_stop_bypasses_root_turn_filter(
        &stop,
        CycleStateView::InterruptedHandoffComplete,
    ));
}

#[test]
fn published_final_report_recovery_preserves_history_and_returns_final_close() {
    let cases = [
        (
            "exact published FinalClose",
            LifecyclePhaseV1::Published,
            "cycle-published",
            Some("cycle-published"),
            Some("cycle-published"),
            Some("cycle-published"),
            Some(CanonicalStage::FinalReport),
            NextOperationDisposition::Ready,
            Some(NextOperation::FinalClose),
            RecoveryHistoryAction::PreservePublishedForFinalClose,
        ),
        (
            "active phase cannot preserve FinalClose",
            LifecyclePhaseV1::Active,
            "cycle-published",
            Some("cycle-published"),
            Some("cycle-published"),
            Some("cycle-published"),
            Some(CanonicalStage::FinalReport),
            NextOperationDisposition::Ready,
            Some(NextOperation::FinalClose),
            RecoveryHistoryAction::RejectBeforeWrite,
        ),
        (
            "canonical cycle mismatch",
            LifecyclePhaseV1::Published,
            "cycle-other",
            Some("cycle-published"),
            Some("cycle-published"),
            Some("cycle-published"),
            Some(CanonicalStage::FinalReport),
            NextOperationDisposition::Ready,
            Some(NextOperation::FinalClose),
            RecoveryHistoryAction::RejectBeforeWrite,
        ),
        (
            "latest logical cycle mismatch",
            LifecyclePhaseV1::Published,
            "cycle-published",
            Some("cycle-other"),
            Some("cycle-published"),
            Some("cycle-published"),
            Some(CanonicalStage::FinalReport),
            NextOperationDisposition::Ready,
            Some(NextOperation::FinalClose),
            RecoveryHistoryAction::RejectBeforeWrite,
        ),
        (
            "latest segment mismatch",
            LifecyclePhaseV1::Published,
            "cycle-published",
            Some("cycle-published"),
            Some("cycle-other"),
            Some("cycle-published"),
            Some(CanonicalStage::FinalReport),
            NextOperationDisposition::Ready,
            Some(NextOperation::FinalClose),
            RecoveryHistoryAction::RejectBeforeWrite,
        ),
        (
            "latest publication mismatch",
            LifecyclePhaseV1::Published,
            "cycle-published",
            Some("cycle-published"),
            Some("cycle-published"),
            Some("cycle-other"),
            Some(CanonicalStage::FinalReport),
            NextOperationDisposition::Ready,
            Some(NextOperation::FinalClose),
            RecoveryHistoryAction::RejectBeforeWrite,
        ),
        (
            "stage mismatch",
            LifecyclePhaseV1::Published,
            "cycle-published",
            Some("cycle-published"),
            Some("cycle-published"),
            Some("cycle-published"),
            Some(CanonicalStage::ReportClose),
            NextOperationDisposition::Ready,
            Some(NextOperation::FinalClose),
            RecoveryHistoryAction::RejectBeforeWrite,
        ),
        (
            "disposition mismatch",
            LifecyclePhaseV1::Published,
            "cycle-published",
            Some("cycle-published"),
            Some("cycle-published"),
            Some("cycle-published"),
            Some(CanonicalStage::FinalReport),
            NextOperationDisposition::Blocked,
            Some(NextOperation::FinalClose),
            RecoveryHistoryAction::RejectBeforeWrite,
        ),
        (
            "operation mismatch",
            LifecyclePhaseV1::Published,
            "cycle-published",
            Some("cycle-published"),
            Some("cycle-published"),
            Some("cycle-published"),
            Some(CanonicalStage::FinalReport),
            NextOperationDisposition::Ready,
            Some(NextOperation::RefreshStatus),
            RecoveryHistoryAction::RejectBeforeWrite,
        ),
        (
            "incomplete active cycle remains bindable",
            LifecyclePhaseV1::Active,
            "cycle-published",
            Some("cycle-published"),
            Some("cycle-published"),
            None,
            Some(CanonicalStage::Verification),
            NextOperationDisposition::Ready,
            Some(NextOperation::ReserveDelegatedDispatch),
            RecoveryHistoryAction::BindContinuation,
        ),
    ];

    for (
        label,
        lifecycle_phase,
        canonical_cycle_id,
        latest_logical_cycle_id,
        latest_segment_cycle_id,
        latest_publication_cycle_id,
        canonical_stage,
        canonical_disposition,
        canonical_operation,
        expected,
    ) in cases
    {
        let plan = classify_recovery_plan(&RecoveryPlanFacts {
            logical_cycle_id: "cycle-published",
            canonical_cycle_id,
            canonical_head_order: 106,
            canonical_head_hash: Sha256Digest::of_payload(b"published-head"),
            canonical_stage,
            canonical_disposition,
            canonical_operation,
            lifecycle_phase,
            latest_logical_cycle_id,
            latest_segment_cycle_id,
            latest_publication_cycle_id,
        });
        assert_eq!(plan.history_action(), expected, "{label}");
    }
}

#[test]
fn stranded_published_handoff_remains_immutable_across_next_session_recovery() {
    const INSTALLATION_ID: &str =
        "7575757575757575757575757575757575757575757575757575757575757575";

    // This real fixture History remains Active. Fabricated exact Published facts isolate only the
    // Preserve composition contract after a production-validated runtime handoff.
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "published-preserve-composition",
        INSTALLATION_ID,
        RecoveryFixtureState::UserApproval,
    );
    let history_path = fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    let history = ProjectHistoryStoreFactory::new().open_read_only(&history_path).unwrap();
    let project_id = history.read_project_ids().unwrap().pop().unwrap();
    assert_eq!(history.read_lifecycle(&project_id).unwrap().phase(), LifecyclePhaseV1::Active);
    drop(history);
    let history_before = fs::read(&history_path).unwrap();

    let evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
    );
    let records = evidence.read_cycle("cycle-1").unwrap();
    let state = evidence.replay_cycle("cycle-1").unwrap();
    let latest = records.last().unwrap();
    let handoff_stage = match state.view() {
        CycleStateView::Waiting { resume_at, .. } => resume_at,
        _ => state.attempt().unwrap().stage(),
    };
    let raw = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-new",
        "turn_id": "turn-new",
        "hook_event_name": "UserPromptSubmit",
        "prompt": FORMAL_CYCLE_RECOVERY_MARKER,
    }))
    .unwrap();
    let raw_hash = Sha256Digest::of_payload(&raw);
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: format!("cycle-1-codex-runtime-handoff-{raw_hash}"),
            cycle_id: "cycle-1".to_owned(),
            source_ref: format!("cycle-1:codex-runtime-handoff:{raw_hash}"),
            stage: handoff_stage,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: "unix-nanos:published-preserve".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", "session-new").unwrap(),
                ProvenanceRef::known("runtime_turn_ref", "turn-new").unwrap(),
                ProvenanceRef::known("logical_agent_id", "xavi-user").unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec![latest.source().record_id().to_owned()],
        },
        raw,
    )
    .unwrap();
    let authority =
        RecoveryAuthority::new(fixture.project_root.to_str().unwrap(), "session-new", "orchestra")
            .unwrap();
    let plan_before_handoff = classify_recovery_plan(&RecoveryPlanFacts {
        logical_cycle_id: "cycle-1",
        canonical_cycle_id: "cycle-1",
        canonical_head_order: latest.order().get(),
        canonical_head_hash: latest.source().envelope_hash(),
        canonical_stage: Some(CanonicalStage::FinalReport),
        canonical_disposition: NextOperationDisposition::Ready,
        canonical_operation: Some(NextOperation::FinalClose),
        lifecycle_phase: LifecyclePhaseV1::Published,
        latest_logical_cycle_id: Some("cycle-1"),
        latest_segment_cycle_id: Some("cycle-1"),
        latest_publication_cycle_id: Some("cycle-1"),
    });
    assert_eq!(
        plan_before_handoff.history_action(),
        RecoveryHistoryAction::PreservePublishedForFinalClose
    );
    let canonical_before_handoff = fs::read(&fixture.canonical).unwrap();
    let receipt = ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&fixture.canonical).unwrap(),
    ))
    .append_runtime_handoff("cycle-1", &source, &authority)
    .unwrap();
    assert_eq!(receipt.disposition(), CommitDisposition::Appended);
    assert_eq!(receipt.order().get(), latest.order().get() + 1);
    let input = DetectedContinuationCompositionInput {
        bootstrap_root: fixture.bootstrap_root.to_str().unwrap(),
        project_root: fixture.project_root.to_str().unwrap(),
        root_logical_agent_id: "orchestra",
        canonical_database: &fixture.canonical,
        logical_cycle_id: "cycle-1",
        source_owner_record_id: records.first().unwrap().source().record_id(),
        destination_source: &source,
        destination_receipt: receipt,
    };
    assert_eq!(
        apply_recovery_plan(plan_before_handoff, &input).unwrap(),
        FirstAdmissionCompositionDisposition::AlreadyPresent
    );
    let canonical_after_handoff = fs::read(&fixture.canonical).unwrap();
    assert_ne!(canonical_after_handoff, canonical_before_handoff);
    assert_eq!(fs::read(&history_path).unwrap(), history_before);

    let plan_after_handoff = classify_recovery_plan(&RecoveryPlanFacts {
        logical_cycle_id: "cycle-1",
        canonical_cycle_id: "cycle-1",
        canonical_head_order: receipt.order().get(),
        canonical_head_hash: receipt.envelope_hash(),
        canonical_stage: Some(CanonicalStage::FinalReport),
        canonical_disposition: NextOperationDisposition::Ready,
        canonical_operation: Some(NextOperation::FinalClose),
        lifecycle_phase: LifecyclePhaseV1::Published,
        latest_logical_cycle_id: Some("cycle-1"),
        latest_segment_cycle_id: Some("cycle-1"),
        latest_publication_cycle_id: Some("cycle-1"),
    });
    let replay_receipt = ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&fixture.canonical).unwrap(),
    ))
    .append_runtime_handoff("cycle-1", &source, &authority)
    .unwrap();
    assert_eq!(replay_receipt.disposition(), CommitDisposition::AlreadyPresent);
    assert_eq!(replay_receipt.order(), receipt.order());
    assert_eq!(replay_receipt.envelope_hash(), receipt.envelope_hash());
    let replay_input = DetectedContinuationCompositionInput {
        bootstrap_root: fixture.bootstrap_root.to_str().unwrap(),
        project_root: fixture.project_root.to_str().unwrap(),
        root_logical_agent_id: "orchestra",
        canonical_database: &fixture.canonical,
        logical_cycle_id: "cycle-1",
        source_owner_record_id: records.first().unwrap().source().record_id(),
        destination_source: &source,
        destination_receipt: replay_receipt,
    };
    assert_eq!(
        apply_recovery_plan(plan_after_handoff, &replay_input).unwrap(),
        FirstAdmissionCompositionDisposition::AlreadyPresent
    );
    assert_eq!(fs::read(&fixture.canonical).unwrap(), canonical_after_handoff);
    assert_eq!(fs::read(&history_path).unwrap(), history_before);
}

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/ody-bootstrap-tests")
            .join(format!("ody-canonical-only-replay-{}-{sequence}", std::process::id()));
        fs::create_dir_all(path.join("repository/.xavi/cycles/cycle-1"))
            .expect("temporary repository directories should be created");
        Self(path)
    }

    fn new_in_system_temp() -> Self {
        let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir()
            .join(format!("ody-canonical-only-replay-{}-{sequence}", std::process::id()));
        fs::create_dir_all(path.join("repository/.xavi/cycles/cycle-1"))
            .expect("temporary repository directories should be created");
        Self(path)
    }

    fn repository(&self) -> PathBuf {
        fs::canonicalize(self.0.join("repository")).unwrap()
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn recovery_plan_mismatch_fails_before_canonical_append() {
    const INSTALLATION_ID: &str =
        "7373737373737373737373737373737373737373737373737373737373737373";

    let active_final_close = classify_recovery_plan(&RecoveryPlanFacts {
        logical_cycle_id: "cycle-1",
        canonical_cycle_id: "cycle-1",
        canonical_head_order: 106,
        canonical_head_hash: Sha256Digest::of_payload(b"active-final-close-head"),
        canonical_stage: Some(CanonicalStage::FinalReport),
        canonical_disposition: NextOperationDisposition::Ready,
        canonical_operation: Some(NextOperation::FinalClose),
        lifecycle_phase: LifecyclePhaseV1::Active,
        latest_logical_cycle_id: Some("cycle-1"),
        latest_segment_cycle_id: Some("cycle-1"),
        latest_publication_cycle_id: None,
    });
    assert_eq!(active_final_close.history_action(), RecoveryHistoryAction::RejectBeforeWrite);
    assert!(
        active_final_close
            .require_canonical_append_allowed()
            .unwrap_err()
            .to_string()
            .contains("rejected before canonical append")
    );

    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "terminal-prepared-plan-mismatch",
        INSTALLATION_ID,
        RecoveryFixtureState::UserApproval,
    );
    let history_path = fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    let history = ProjectHistoryStoreFactory::new().open_existing(&history_path).unwrap();
    let project_id = history.read_project_ids().unwrap().pop().unwrap();
    let final_close_anchor = CanonicalAnchorV1::new(
        "mismatched-final-close",
        99,
        Sha256Digest::of_payload(b"mismatched-envelope"),
        Sha256Digest::of_payload(b"mismatched-state"),
        1,
        Sha256Digest::of_payload(b"mismatched-prefix"),
    )
    .unwrap();
    ProjectHistoryTerminalService::new(history)
        .reconcile_terminal_prepared(
            &project_id,
            &TerminalPreparedInputV1::new_user_terminated(
                "unix-nanos:99",
                "session-old",
                "turn-mismatched-terminal",
                "prepared-plan-mismatch",
                final_close_anchor,
                "mismatched final text",
                FORMAL_CYCLE_END_MARKER,
            ),
        )
        .unwrap();

    let canonical_before = fs::read(&fixture.canonical).unwrap();
    let history_before = fs::read(&history_path).unwrap();
    let recovery = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-new",
        "turn_id": "turn-recovery-plan-mismatch",
        "hook_event_name": "UserPromptSubmit",
        "prompt": FORMAL_CYCLE_RECOVERY_MARKER,
    }))
    .unwrap();
    let parsed_recovery = CodexHookInput::parse(&recovery).unwrap();
    let direct_error = persist_runtime_handoff(
        &parsed_recovery,
        &fixture.canonical,
        &RootContext {
            cycle_id: "cycle-1",
            bootstrap_root: fixture.bootstrap_root.to_str().unwrap(),
            project_root: fixture.project_root.to_str().unwrap(),
            logical_id: "orchestra",
        },
    )
    .unwrap_err();
    assert!(direct_error.to_string().contains("rejected before canonical append"));
    assert_eq!(fs::read(&fixture.canonical).unwrap(), canonical_before);
    assert_eq!(fs::read(&history_path).unwrap(), history_before);

    let mut input = recovery.as_slice();
    let mut output = Vec::new();
    let error = with_test_hook_executable(&fixture.executable, || {
        run_with_io(
            &[
                "handle-project".to_owned(),
                "--repo-root".to_owned(),
                fixture.bootstrap_root.to_str().unwrap().to_owned(),
                "--installation-id".to_owned(),
                fixture.installation_id.clone(),
            ],
            &mut input,
            &mut output,
        )
    })
    .unwrap_err();

    assert!(error.to_string().contains("rejected before canonical append"));
    assert!(output.is_empty());
    assert_eq!(fs::read(&fixture.canonical).unwrap(), canonical_before);
    assert_eq!(fs::read(&history_path).unwrap(), history_before);
}

#[test]
fn session_start_returns_before_options_or_database_paths_are_read() {
    let raw = br#"{"session_id":"session-1","hook_event_name":"SessionStart","source":"startup"}"#;
    let mut input = raw.as_slice();
    let mut output = Vec::new();

    run_with_io(&["handle-project".to_owned()], &mut input, &mut output).unwrap();

    assert_continue_response(&output, raw);
}

#[test]
fn recursive_root_requires_state_selection_while_casual_boundary_stays_early() {
    let recursive_root =
        br#"{"session_id":"session-1","turn_id":"turn-stop","hook_event_name":"Stop","stop_hook_active":true}"#;
    let mut input = recursive_root.as_slice();
    let mut output = Vec::new();
    assert!(run_with_io(&["handle-project".to_owned()], &mut input, &mut output).is_err());
    assert!(output.is_empty());

    let recursive_child = br#"{"session_id":"session-1","turn_id":"turn-child","hook_event_name":"SubagentStop","agent_id":"agent-1","agent_type":"review","stop_hook_active":true}"#;
    let mut input = recursive_child.as_slice();
    let mut output = Vec::new();
    assert!(run_with_io(&["handle-project".to_owned()], &mut input, &mut output).is_err());
    assert!(output.is_empty());

    let casual = br#"{"session_id":"session-1","turn_id":"turn-casual","hook_event_name":"UserPromptSubmit","prompt":"ordinary question"}"#;
    let mut input = casual.as_slice();
    let mut output = Vec::new();
    run_with_io(&["handle-project".to_owned()], &mut input, &mut output).unwrap();
    let notice: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert!(notice["hookSpecificOutput"]["additionalContext"].as_str().unwrap().contains("missing --repo-root"));
    assert!(notice.get("decision").is_none());

    for prompt in [
        format!("{FORMAL_CYCLE_START_MARKER} exact start"),
        FORMAL_CYCLE_PLAN_DECISION_MARKER.to_owned(),
        FORMAL_CYCLE_RECOVERY_MARKER.to_owned(),
        FORMAL_CYCLE_END_MARKER.to_owned(),
    ] {
        let raw = serde_json::to_vec(&serde_json::json!({
            "session_id": "session-1",
            "turn_id": "turn-formal",
            "hook_event_name": "UserPromptSubmit",
            "prompt": prompt,
        }))
        .unwrap();
        let mut input = raw.as_slice();
        let mut output = Vec::new();
        assert!(run_with_io(&["handle-project".to_owned()], &mut input, &mut output).is_err());
        assert!(output.is_empty());
    }
}

#[test]
fn c21_f1a_1_top_level_recursive_nonterminal_continues_without_mutation() {
    const INSTALLATION_ID: &str =
        "6161616161616161616161616161616161616161616161616161616161616161";
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "c21-f1a-1-recursive-nonterminal",
        INSTALLATION_ID,
        RecoveryFixtureState::UserApproval,
    );
    let history_path = fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    let receipt_path = fixture.bootstrap_root.join(".xavi/codex-hooks/receipt.json");
    let before = (
        fs::read(&fixture.canonical).unwrap(),
        fs::read(&history_path).unwrap(),
        fs::read(&receipt_path).unwrap(),
    );
    let stop = br#"{"session_id":"session-old","turn_id":"turn-old","hook_event_name":"Stop","stop_hook_active":true}"#;

    assert_continue_response(&run_waiting_recovery_prompt(&fixture, stop), stop);
    assert_eq!(
        (
            fs::read(&fixture.canonical).unwrap(),
            fs::read(&history_path).unwrap(),
            fs::read(&receipt_path).unwrap(),
        ),
        before,
    );
    assert_eq!(
        ProjectCodexHookManager::new(&fixture.bootstrap_root)
            .unwrap()
            .resolve_installed_association(INSTALLATION_ID)
            .unwrap(),
        ProjectHookAssociation::Bound("cycle-1".to_owned()),
    );
}

#[test]
fn c21_f1a_2_top_level_recursive_terminal_mismatch_ends_response_without_mutation() {
    const INSTALLATION_ID: &str =
        "6262626262626262626262626262626262626262626262626262626262626262";
    let directory = TestDirectory::new();
    let terminal = seed_c21_f_final_close_fixture(
        &directory.0,
        "c21-f1a-2-wrong-terminal-preparation",
        INSTALLATION_ID,
    );
    seed_c21_f_wrong_terminal_prepared(&terminal);
    let before = c21_f_bytes(&terminal.hook);
    let raw = c21_f_stop_raw("session-old", "turn-other", true, Some("unrelated"));

    let output: serde_json::Value =
        serde_json::from_slice(&run_waiting_recovery_prompt(&terminal.hook, &raw)).unwrap();
    assert!(output.get("decision").is_none());
    assert!(output["systemMessage"].as_str().unwrap().contains("종료 준비"));
    assert_eq!(c21_f_bytes(&terminal.hook), before);
    assert_eq!(c18_snapshot(&terminal.hook.canonical).1.view(), CycleStateView::FinalClose);
    assert_eq!(
        ProjectCodexHookManager::new(&terminal.hook.bootstrap_root)
            .unwrap()
            .resolve_installed_association(INSTALLATION_ID)
            .unwrap(),
        ProjectHookAssociation::Bound("cycle-1".to_owned()),
    );
}

#[test]
fn c21_f0c_independently_seeded_final_authority_prepares_once() {
    const INSTALLATION_ID: &str =
        "6464646464646464646464646464646464646464646464646464646464646464";
    let directory = TestDirectory::new();
    let terminal = seed_c21_f_final_close_fixture(
        &directory.0,
        "c21-f0c-terminal-preparation",
        INSTALLATION_ID,
    );
    assert_eq!(c21_f_lifecycle(&terminal).phase(), LifecyclePhaseV1::Active);
    let before = c21_f_bytes(&terminal.hook);
    let root = c21_f_root(&terminal);

    assert_eq!(
        prepare_terminal_history(&terminal.hook.canonical, Some("cycle-1"), Some(&root),).unwrap(),
        TerminalCompositionDisposition::Appended,
    );
    let lifecycle = c21_f_lifecycle(&terminal);
    assert_eq!(lifecycle.phase(), LifecyclePhaseV1::TerminalPrepared);
    assert_eq!(c21_f_terminal_event_counts(&terminal.hook), (1, 0));
    let prepared = c21_f_bytes(&terminal.hook);
    assert_eq!(prepared[0], before[0]);
    assert_ne!(prepared[1], before[1]);
    assert_eq!(prepared[2], before[2]);
}

#[test]
fn c21_f0c_independently_seeded_prepared_replay_is_mutation_free() {
    const INSTALLATION_ID: &str =
        "6363636363636363636363636363636363636363636363636363636363636363";
    let directory = TestDirectory::new();
    let terminal = seed_c21_f_final_close_fixture(
        &directory.0,
        "c21-f0c-terminal-prepared-replay",
        INSTALLATION_ID,
    );
    seed_c21_f_direct_terminal_prepared(&terminal);
    let prepared = c21_f_bytes(&terminal.hook);
    let root = c21_f_root(&terminal);

    assert_eq!(
        prepare_terminal_history(&terminal.hook.canonical, Some("cycle-1"), Some(&root),).unwrap(),
        TerminalCompositionDisposition::AlreadyPresent,
    );
    assert_eq!(c21_f_bytes(&terminal.hook), prepared);
    assert_eq!(c21_f_terminal_event_counts(&terminal.hook), (1, 0));
}

#[test]
fn c21_f0d_independently_seeded_prepared_binds_once() {
    let directory = TestDirectory::new();
    let exact = seed_c21_f_final_close_fixture(
        &directory.0,
        "c21-f0d-terminal-binding-exact",
        "6565656565656565656565656565656565656565656565656565656565656565",
    );
    seed_c21_f_direct_terminal_prepared(&exact);
    let before = c21_f_bytes(&exact.hook);
    let root = c21_f_root(&exact);
    let stop = c21_f_stop_input("session-invocation", "turn-invocation", true, None);

    assert_eq!(
        bind_terminal_history(&stop, &exact.hook.canonical, "cycle-1", &root).unwrap(),
        TerminalCompositionDisposition::Appended,
    );
    let lifecycle = c21_f_lifecycle(&exact);
    assert_eq!(lifecycle.phase(), LifecyclePhaseV1::TerminalBound);
    assert_eq!(c21_f_terminal_event_counts(&exact.hook), (1, 1));
    let bound = lifecycle.current_terminal_bound().unwrap();
    assert_eq!(bound.runtime_session_id(), "session-invocation");
    assert_eq!(bound.runtime_turn_id(), "turn-invocation");
    let after = c21_f_bytes(&exact.hook);
    assert_eq!(after[0], before[0]);
    assert_ne!(after[1], before[1]);
    assert_eq!(after[2], before[2]);
}

#[test]
fn c21_f0d_independently_seeded_structural_mismatch_is_mutation_free() {
    let directory = TestDirectory::new();
    let mismatch = seed_c21_f_final_close_fixture(
        &directory.0,
        "c21-f0d-terminal-binding-mismatch",
        "6666666666666666666666666666666666666666666666666666666666666666",
    );
    seed_c21_f_wrong_terminal_prepared(&mismatch);
    let mismatch_before = c21_f_bytes(&mismatch.hook);
    let mismatch_root = c21_f_root(&mismatch);
    let mismatch_stop = c21_f_stop_input("session-old", "turn-old", true, None);
    let error =
        bind_terminal_history(&mismatch_stop, &mismatch.hook.canonical, "cycle-1", &mismatch_root)
            .unwrap_err();
    assert!(error.to_string().contains("existing 종료 준비 differs"));
    assert_eq!(c21_f_lifecycle(&mismatch).phase(), LifecyclePhaseV1::TerminalPrepared);
    assert_eq!(c21_f_bytes(&mismatch.hook), mismatch_before);
}

#[test]
fn c21_f0d_independently_seeded_bound_bind_replay_is_mutation_free() {
    const INSTALLATION_ID: &str =
        "6868686868686868686868686868686868686868686868686868686868686868";
    let directory = TestDirectory::new();
    let terminal = seed_c21_f_final_close_fixture(
        &directory.0,
        "c21-f0d-terminal-binding-replay",
        INSTALLATION_ID,
    );
    seed_c21_f_direct_terminal_bound(&terminal);
    let before = c21_f_bytes(&terminal.hook);
    let root = c21_f_root(&terminal);
    let stop = c21_f_stop_input("session-replay", "turn-replay", true, Some("different"));

    assert_eq!(
        bind_terminal_history(&stop, &terminal.hook.canonical, "cycle-1", &root).unwrap(),
        TerminalCompositionDisposition::AlreadyPresent,
    );
    assert_eq!(c21_f_bytes(&terminal.hook), before);
    assert_eq!(c21_f_terminal_event_counts(&terminal.hook), (1, 1));
}

#[test]
fn c21_f0e_independently_seeded_bound_releases_once() {
    const INSTALLATION_ID: &str =
        "6767676767676767676767676767676767676767676767676767676767676767";
    let directory = TestDirectory::new();
    let terminal =
        seed_c21_f_final_close_fixture(&directory.0, "c21-f0e-terminal-release", INSTALLATION_ID);
    seed_c21_f_direct_terminal_bound(&terminal);
    assert_eq!(c21_f_lifecycle(&terminal).phase(), LifecyclePhaseV1::TerminalBound);
    let before = c21_f_bytes(&terminal.hook);
    let manager = ProjectCodexHookManager::new(&terminal.hook.bootstrap_root).unwrap();
    let context = manager.resolve_installed_context(INSTALLATION_ID).unwrap();
    let root = c21_f_root(&terminal);
    let stop = c21_f_stop_input("session-release", "turn-release", false, None);

    release_terminal_cycle_after_stop(
        &manager,
        INSTALLATION_ID,
        &context,
        &stop,
        &root,
        Some(StopReleaseAuthority::FinalClose),
    )
    .unwrap();
    assert_eq!(
        manager.resolve_installed_association(INSTALLATION_ID).unwrap(),
        ProjectHookAssociation::Unbound,
    );
    let released = c21_f_bytes(&terminal.hook);
    assert_eq!(released[0], before[0]);
    assert_eq!(released[1], before[1]);
    assert_ne!(released[2], before[2]);
    assert_eq!(c21_f_terminal_event_counts(&terminal.hook), (1, 1));
}

#[test]
fn c21_f0e_independently_seeded_unbound_release_replay_is_mutation_free() {
    const INSTALLATION_ID: &str =
        "6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a";
    let directory = TestDirectory::new();
    let terminal = seed_c21_f_unbound_final_close_fixture(
        &directory.0,
        "c21-f0e-unbound-terminal-release-replay",
        INSTALLATION_ID,
    );
    seed_c21_f_direct_terminal_bound(&terminal);
    let manager = ProjectCodexHookManager::new(&terminal.hook.bootstrap_root).unwrap();
    assert_eq!(
        manager.resolve_installed_association(INSTALLATION_ID).unwrap(),
        ProjectHookAssociation::Unbound,
    );
    let before = c21_f_bytes(&terminal.hook);

    manager.release_terminal_cycle(INSTALLATION_ID, "cycle-1").unwrap();
    assert_eq!(c21_f_bytes(&terminal.hook), before);
    assert_eq!(
        manager.resolve_installed_association(INSTALLATION_ID).unwrap(),
        ProjectHookAssociation::Unbound,
    );
    assert_eq!(c21_f_terminal_event_counts(&terminal.hook), (1, 1));
}

#[test]
fn c21_f0b_missing_terminal_bound_prevents_release_without_mutation() {
    const INSTALLATION_ID: &str =
        "6969696969696969696969696969696969696969696969696969696969696969";
    let directory = TestDirectory::new();
    let terminal = seed_c21_f_final_close_fixture(
        &directory.0,
        "c21-f0b-missing-terminal-bound",
        INSTALLATION_ID,
    );
    seed_c21_f_direct_terminal_prepared(&terminal);
    let manager = ProjectCodexHookManager::new(&terminal.hook.bootstrap_root).unwrap();
    let context = manager.resolve_installed_context(INSTALLATION_ID).unwrap();
    let root = c21_f_root(&terminal);
    let stop = c21_f_stop_input("session-release", "turn-release", false, None);
    let before = c21_f_bytes(&terminal.hook);

    let error = release_terminal_cycle_after_stop(
        &manager,
        INSTALLATION_ID,
        &context,
        &stop,
        &root,
        Some(StopReleaseAuthority::FinalClose),
    )
    .unwrap_err();
    assert!(error.to_string().contains("prior exact TerminalBound"));
    assert_eq!(c21_f_bytes(&terminal.hook), before);
    assert_eq!(c21_f_terminal_event_counts(&terminal.hook), (1, 0));
    assert_eq!(
        manager.resolve_installed_association(INSTALLATION_ID).unwrap(),
        ProjectHookAssociation::Bound("cycle-1".to_owned()),
    );
}

fn c21_f_assert_top_level_final_close_metadata(
    name: &str,
    installation_id: &str,
    session_id: &str,
    turn_id: &str,
    message_case: u8,
) {
    let directory = TestDirectory::new();
    let terminal = seed_c21_f_final_close_fixture(&directory.0, name, installation_id);
    let message = match message_case {
        0 => Some(terminal.frozen_response.as_str()),
        1 => None,
        _ => Some("different assistant message"),
    };
    let raw = c21_f_stop_raw(session_id, turn_id, false, message);
    let before = c21_f_bytes(&terminal.hook);

    assert_continue_response(&run_waiting_recovery_prompt(&terminal.hook, &raw), &raw);
    let after = c21_f_bytes(&terminal.hook);
    assert_eq!(after[0], before[0]);
    assert_ne!(after[1], before[1]);
    assert_ne!(after[2], before[2]);
    assert_eq!(c21_f_terminal_event_counts(&terminal.hook), (1, 1));
    let lifecycle = c21_f_lifecycle(&terminal);
    let bound = lifecycle.current_terminal_bound().unwrap();
    assert_eq!(bound.runtime_session_id(), session_id);
    assert_eq!(bound.runtime_turn_id(), turn_id);
    assert_eq!(
        bound.message_sha256(),
        Sha256Digest::of_payload(terminal.frozen_response.as_bytes())
    );
    assert_eq!(
        ProjectCodexHookManager::new(&terminal.hook.bootstrap_root)
            .unwrap()
            .resolve_installed_association(installation_id)
            .unwrap(),
        ProjectHookAssociation::Unbound,
    );
}

#[test]
fn c21_f0a_top_level_structural_final_close_releases_with_exact_stop_metadata() {
    c21_f_assert_top_level_final_close_metadata(
        "c21-f0a-exact-metadata",
        "7070707070707070707070707070707070707070707070707070707070707070",
        "session-old",
        "turn-old",
        0,
    );
}

#[test]
fn c21_f0a_top_level_structural_final_close_releases_with_missing_stop_message() {
    c21_f_assert_top_level_final_close_metadata(
        "c21-f0a-missing-message",
        "7171717171717171717171717171717171717171717171717171717171717171",
        "session-old",
        "turn-old",
        1,
    );
}

#[test]
fn c21_f0a_top_level_structural_final_close_releases_with_different_stop_message() {
    c21_f_assert_top_level_final_close_metadata(
        "c21-f0a-different-message",
        "7272727272727272727272727272727272727272727272727272727272727272",
        "session-old",
        "turn-old",
        2,
    );
}

#[test]
fn c21_f0a_top_level_structural_final_close_releases_with_different_stop_runtime() {
    const INSTALLATION_ID: &str =
        "7373737373737373737373737373737373737373737373737373737373737373";
    let directory = TestDirectory::new();
    let terminal =
        seed_c21_f_final_close_fixture(&directory.0, "c21-f0a-different-runtime", INSTALLATION_ID);
    let before = c21_f_bytes(&terminal.hook);
    let raw = c21_f_stop_raw("session-invocation", "turn-invocation", false, None);
    assert_continue_response(&run_waiting_recovery_prompt(&terminal.hook, &raw), &raw);
    assert_eq!(c21_f_bytes(&terminal.hook), before);
    assert_eq!(c21_f_terminal_event_counts(&terminal.hook), (0, 0));
    assert_eq!(
        ProjectCodexHookManager::new(&terminal.hook.bootstrap_root)
            .unwrap()
            .resolve_installed_association(INSTALLATION_ID)
            .unwrap(),
        ProjectHookAssociation::Bound("cycle-1".to_owned()),
    );
}

#[test]
fn c21_f0b_top_level_structural_mismatch_ends_response_without_mutation() {
    const INSTALLATION_ID: &str =
        "8585858585858585858585858585858585858585858585858585858585858585";
    let directory = TestDirectory::new();
    let terminal = seed_c21_f_final_close_fixture(
        &directory.0,
        "c21-f0b-wrong-prepared-digest",
        INSTALLATION_ID,
    );
    seed_c21_f_wrong_terminal_prepared(&terminal);
    let before = c21_f_bytes(&terminal.hook);
    let raw = c21_f_stop_raw("session-old", "turn-other", false, None);

    let output: serde_json::Value =
        serde_json::from_slice(&run_waiting_recovery_prompt(&terminal.hook, &raw)).unwrap();
    assert!(output.get("decision").is_none());
    assert!(output["systemMessage"].as_str().unwrap().contains("종료 준비"));
    assert_eq!(c21_f_bytes(&terminal.hook), before);
    assert_eq!(c21_f_terminal_event_counts(&terminal.hook), (1, 0));
    assert_eq!(
        ProjectCodexHookManager::new(&terminal.hook.bootstrap_root)
            .unwrap()
            .resolve_installed_association(INSTALLATION_ID)
            .unwrap(),
        ProjectHookAssociation::Bound("cycle-1".to_owned()),
    );
}

#[test]
fn c21_f1b_top_level_interrupted_first_stop_keeps_cycle_bound() {
    const INSTALLATION_ID: &str =
        "8181818181818181818181818181818181818181818181818181818181818181";
    let directory = TestDirectory::new();
    let fixture = seed_c21_f_interrupted_fixture(
        &directory.0,
        "c21-f1b-interrupted-first-stop",
        INSTALLATION_ID,
    );
    let before = c21_f_bytes(&fixture);
    let raw = c21_f_stop_raw("session-old", "turn-first-stop", false, None);

    assert_continue_response(&run_waiting_recovery_prompt(&fixture, &raw), &raw);
    assert_eq!(c21_f_bytes(&fixture), before);
    c21_f_assert_interrupted_without_final_close(&fixture);
    assert_eq!(
        ProjectCodexHookManager::new(&fixture.bootstrap_root)
            .unwrap()
            .resolve_installed_association(INSTALLATION_ID)
            .unwrap(),
        ProjectHookAssociation::Bound("cycle-1".to_owned()),
    );
}

#[test]
fn c21_f1b_top_level_interrupted_recursive_stop_keeps_cycle_bound() {
    const INSTALLATION_ID: &str =
        "8282828282828282828282828282828282828282828282828282828282828282";
    let directory = TestDirectory::new();
    let fixture = seed_c21_f_interrupted_fixture(
        &directory.0,
        "c21-f1b-interrupted-recursive-stop",
        INSTALLATION_ID,
    );
    let before = c21_f_bytes(&fixture);
    let raw = c21_f_stop_raw("session-old", "turn-recursive", true, Some("unrelated"));

    assert_continue_response(&run_waiting_recovery_prompt(&fixture, &raw), &raw);
    assert_eq!(c21_f_bytes(&fixture), before);
    c21_f_assert_interrupted_without_final_close(&fixture);
    assert_eq!(
        ProjectCodexHookManager::new(&fixture.bootstrap_root)
            .unwrap()
            .resolve_installed_association(INSTALLATION_ID)
            .unwrap(),
        ProjectHookAssociation::Bound("cycle-1".to_owned()),
    );
}

#[test]
fn c21_f1c_top_level_interrupted_release_replay_is_mutation_free() {
    const INSTALLATION_ID: &str =
        "8383838383838383838383838383838383838383838383838383838383838383";
    let directory = TestDirectory::new();
    let fixture = seed_c21_f_unbound_interrupted_fixture(
        &directory.0,
        "c21-f1c-interrupted-release-replay",
        INSTALLATION_ID,
    );
    let manager = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap();
    assert_eq!(
        manager.resolve_installed_association(INSTALLATION_ID).unwrap(),
        ProjectHookAssociation::Unbound,
    );
    let released = c21_f_bytes(&fixture);
    let raw = c21_f_stop_raw("session-replay", "turn-replay", false, None);

    assert_continue_response(&run_waiting_recovery_prompt(&fixture, &raw), &raw);
    assert_eq!(c21_f_bytes(&fixture), released);
    c21_f_assert_interrupted_without_final_close(&fixture);
    assert_eq!(
        ProjectCodexHookManager::new(&fixture.bootstrap_root)
            .unwrap()
            .resolve_installed_association(INSTALLATION_ID)
            .unwrap(),
        ProjectHookAssociation::Unbound,
    );
}

#[test]
fn c21_f1d_top_level_recursive_final_close_delegates_to_structural_authority_once() {
    const INSTALLATION_ID: &str =
        "8484848484848484848484848484848484848484848484848484848484848484";
    let directory = TestDirectory::new();
    let terminal = seed_c21_f_final_close_fixture(
        &directory.0,
        "c21-f1d-recursive-final-close",
        INSTALLATION_ID,
    );
    let before = c21_f_bytes(&terminal.hook);
    let records_before = c18_snapshot(&terminal.hook.canonical).0;
    let raw = c21_f_stop_raw(
        "session-old",
        "turn-recursive-final",
        true,
        Some("not the frozen response"),
    );

    assert_continue_response(&run_waiting_recovery_prompt(&terminal.hook, &raw), &raw);
    let released = c21_f_bytes(&terminal.hook);
    assert_eq!(released[0], before[0]);
    assert_ne!(released[1], before[1]);
    assert_ne!(released[2], before[2]);
    assert_eq!(c21_f_terminal_event_counts(&terminal.hook), (1, 1));
    let lifecycle = c21_f_lifecycle(&terminal);
    let bound = lifecycle.current_terminal_bound().unwrap();
    assert_eq!(bound.runtime_session_id(), "session-old");
    assert_eq!(bound.runtime_turn_id(), "turn-recursive-final");
    let records_after = c18_snapshot(&terminal.hook.canonical).0;
    assert_eq!(records_after, records_before);
    assert_eq!(
        records_after
            .iter()
            .filter(|record| record.source().kind() == CanonicalSourceKind::FinalClose)
            .count(),
        1,
    );
    assert_eq!(
        ProjectCodexHookManager::new(&terminal.hook.bootstrap_root)
            .unwrap()
            .resolve_installed_association(INSTALLATION_ID)
            .unwrap(),
        ProjectHookAssociation::Unbound,
    );
}

#[test]
fn case8_waiting_cycle_automatically_continues_across_sessions() {
    const INSTALLATION_ID: &str =
        "7474747474747474747474747474747474747474747474747474747474747474";
    const WRONG_INSTALLATION_ID: &str =
        "7575757575757575757575757575757575757575757575757575757575757575";

    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "casual-read-only-matrix",
        INSTALLATION_ID,
        RecoveryFixtureState::UserApproval,
    );
    let history = fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    let receipt = fixture.bootstrap_root.join(".xavi/codex-hooks/receipt.json");
    let (before_records, before_state) = c18_snapshot(&fixture.canonical);
    let canonical_before = fs::read(&fixture.canonical).unwrap();
    let history_before = fs::read(&history).unwrap();
    let receipt_before = fs::read(&receipt).unwrap();

    let same_session = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-old",
        "turn_id": "turn-same-session-casual",
        "hook_event_name": "UserPromptSubmit",
        "prompt": "ordinary same-session question",
    }))
    .unwrap();
    let connected = run_waiting_recovery_prompt(&fixture, &same_session);
    assert!(std::str::from_utf8(&connected).unwrap().contains("보충 입력이 현재 정식 turn에 연결"));
    let canonical_after_same_session = fs::read(&fixture.canonical).unwrap();
    assert_ne!(canonical_after_same_session, canonical_before);
    let (connected_records, connected_state) = c18_snapshot(&fixture.canonical);
    assert_eq!(connected_state, before_state);
    assert_eq!(&connected_records[..before_records.len()], before_records.as_slice());
    let continuation = connected_records.last().unwrap();
    assert_eq!(continuation.source().payload(), same_session);
    assert_eq!(continuation.before_state(), continuation.after_state());
    assert!(matches!(continuation.action(), Some(PersistedCycleAction::Control(action))
        if action.kind() == PersistedControlKind::UserContinuation));

    let different_session = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-new",
        "turn_id": "turn-different-session-casual",
        "hook_event_name": "UserPromptSubmit",
        "prompt": "ordinary different-session question",
    }))
    .unwrap();
    let connected = run_waiting_recovery_prompt(&fixture, &different_session);
    let response: serde_json::Value = serde_json::from_slice(&connected).unwrap();
    assert_eq!(c21_next_operation(&connected)["operation"], "SubmitPlanDecision");
    let after_auto = c18_snapshot(&fixture.canonical);
    assert_eq!(after_auto.1, before_state);
    assert_eq!(after_auto.0.len(), connected_records.len() + 1, "{response}");
    assert_eq!(c21_recovery_authority(&fixture).runtime_session_id(), "session-new");
    assert_eq!(c21_history_shape(&fixture), (2, 1));
    let canonical_after_auto = fs::read(&fixture.canonical).unwrap();
    let history_after_auto = fs::read(&history).unwrap();
    assert_ne!(history_after_auto, history_before);
    for source in ["startup", "resume", "compact", "clear", "unknown"] {
        let start = serde_json::to_vec(&serde_json::json!({"session_id":"session-new", "hook_event_name":"SessionStart", "source":source})).unwrap();
        let response = run_waiting_recovery_prompt(&fixture, &start);
        assert!(String::from_utf8(response).unwrap().contains("cycle-1"));
        run_waiting_recovery_prompt(&fixture, &different_session);
        assert_eq!(c18_snapshot(&fixture.canonical), after_auto);
    }

    for raw in [&same_session, &different_session] {
        let mut response: serde_json::Value = serde_json::from_slice(
            &run_waiting_recovery_prompt_with_installation(&fixture, raw, WRONG_INSTALLATION_ID),
        )
        .unwrap();
        let notice = response.as_object_mut().unwrap().remove("systemMessage").unwrap();
        assert!(notice.as_str().unwrap().contains("훅 설치 식별 정보가 다릅니다"));
        assert!(response["hookSpecificOutput"]["additionalContext"].is_string());
    }
    assert_eq!(fs::read(&fixture.canonical).unwrap(), canonical_after_auto);
    assert_eq!(fs::read(&history).unwrap(), history_after_auto);
    assert_eq!(fs::read(&receipt).unwrap(), receipt_before);

    fs::remove_file(&fixture.canonical).unwrap();
    for raw in [&same_session, &different_session] {
        let mut response: serde_json::Value =
            serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, raw)).unwrap();
        if let Some(notice) = response.as_object_mut().unwrap().remove("systemMessage") {
            assert!(notice.as_str().unwrap().contains("활동 기록 실패"));
        }
        assert!(response["hookSpecificOutput"]["additionalContext"].is_string());
    }
    assert_eq!(fs::read(&history).unwrap(), history_after_auto);
    assert_eq!(fs::read(&receipt).unwrap(), receipt_before);

    for (name, installation_id, state) in [(
        "casual-ambiguous",
        "7676767676767676767676767676767676767676767676767676767676767676",
        RecoveryFixtureState::Ambiguous,
    )] {
        let fixture = seed_recovery_fixture(&directory.0, name, installation_id, state);
        let history = fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
        let receipt = fixture.bootstrap_root.join(".xavi/codex-hooks/receipt.json");
        let before = (
            fs::read(&fixture.canonical).unwrap(),
            fs::read(&history).unwrap(),
            fs::read(&receipt).unwrap(),
        );
        for raw in [&same_session, &different_session] {
            let output = run_waiting_recovery_prompt(&fixture, raw);
            assert!(String::from_utf8(output).unwrap().contains("자동 연결을 완료하지 못했습니다"));
        }
        assert_eq!(
            (
                fs::read(&fixture.canonical).unwrap(),
                fs::read(&history).unwrap(),
                fs::read(&receipt).unwrap(),
            ),
            before,
        );
    }

    let pending = seed_recovery_fixture(
        &directory.0,
        "casual-pending",
        "7878787878787878787878787878787878787878787878787878787878787878",
        RecoveryFixtureState::Pending,
    );
    let pending_receipt = pending.bootstrap_root.join(".xavi/codex-hooks/receipt.json");
    let pending_before = fs::read(&pending_receipt).unwrap();
    for raw in [&same_session, &different_session] {
        assert_continue_response(&run_waiting_recovery_prompt(&pending, raw), raw);
    }
    assert!(!pending.canonical.exists());
    assert!(!pending.bootstrap_root.join(".xavi/bootstrap_history.sqlite3").exists());
    assert_eq!(fs::read(&pending_receipt).unwrap(), pending_before);
}

#[test]
fn user_terminated_kind7_provenance_requires_all_three_exact_fields() {
    assert!(terminal_preparation_provenance_matches(
        "captured-final",
        Some("session-final"),
        Some("turn-final"),
        "captured-final",
        "session-final",
        "turn-final",
    ));
    assert!(!terminal_preparation_provenance_matches(
        "captured-final",
        None,
        Some("turn-final"),
        "captured-final",
        "session-final",
        "turn-final",
    ));
    assert!(!terminal_preparation_provenance_matches(
        "captured-final",
        Some("session-final"),
        None,
        "captured-final",
        "session-final",
        "turn-final",
    ));
    for (captured_at, session, turn) in [
        ("captured-other", "session-final", "turn-final"),
        ("captured-final", "session-other", "turn-final"),
        ("captured-final", "session-final", "turn-other"),
    ] {
        assert!(!terminal_preparation_provenance_matches(
            "captured-final",
            Some("session-final"),
            Some("turn-final"),
            captured_at,
            session,
            turn,
        ));
    }
}

#[test]
fn case8_completed_cycle_release_requires_actual_end_bound_to_frozen_head() {
    use super::termination;
    // This is the post-FinalClose authorization boundary, not a simulated ten-stage run.
    let directory = TestDirectory::new();
    fs::create_dir_all(directory.0.join(".xavi")).unwrap();
    let bootstrap_root = fs::canonicalize(&directory.0).unwrap();
    let final_close = case20_final_close_source(
        CanonicalSourceKind::FinalClose,
        "completed-session",
        "completed-turn",
    );
    let root = RootContext {
        bootstrap_root: bootstrap_root.to_str().unwrap(),
        project_root: bootstrap_root.to_str().unwrap(),
        cycle_id: "cycle-1",
        logical_id: "orchestra",
    };
    assert!(!termination::completed_cycle_end_authorized(&root, &final_close).unwrap());
    for prompt in ["완료했습니다", "복구해서 이어서 진행", "종료 키워드를 쓰지 않았습니다"]
    {
        let input = CodexHookInput::parse(serde_json::to_vec(&serde_json::json!({
            "session_id":"new-session", "turn_id":"end-turn", "hook_event_name":"UserPromptSubmit", "prompt":prompt
        })).unwrap()).unwrap();
        assert!(termination::retain_completed_cycle_end(&root, &final_close, &input).is_err());
        assert!(!termination::completed_cycle_end_authorized(&root, &final_close).unwrap());
    }
    let input = CodexHookInput::parse(serde_json::to_vec(&serde_json::json!({
        "session_id":"new-session", "turn_id":"end-turn", "hook_event_name":"UserPromptSubmit", "prompt":FORMAL_CYCLE_END_MARKER
    })).unwrap()).unwrap();
    termination::retain_completed_cycle_end(&root, &final_close, &input).unwrap();
    assert!(termination::completed_cycle_end_authorized(&root, &final_close).unwrap());
    let path = directory.0.join(".xavi/development_trace.sqlite3");
    let before = fs::read(&path).unwrap();
    termination::retain_completed_cycle_end(&root, &final_close, &input).unwrap();
    assert_eq!(fs::read(&path).unwrap(), before);
    let other_head =
        case20_final_close_source(CanonicalSourceKind::FinalClose, "other-session", "other-turn");
    assert!(!termination::completed_cycle_end_authorized(&root, &other_head).unwrap());
    let rows = ody_application::services::raw_evidence_read_service::RawEvidenceReadService::new(
        ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader::open_read_only(&path).unwrap()
    ).list_cycle("cycle-1").unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].body.as_bytes(), input.raw());
    for (session, turn, expected) in [
        ("new-session", "end-turn", true),
        ("other-session", "end-turn", false),
        ("new-session", "other-turn", false),
    ] {
        let stop = c21_f_stop_input(session, turn, false, None);
        assert_eq!(
            termination::completed_cycle_end_matches_stop(
                &bootstrap_root,
                "cycle-1",
                &final_close,
                &stop,
            )
            .unwrap(),
            expected
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn cross_session_user_termination_from_stage2_waiting_preserves_current_attempt() {
    const INSTALLATION_ID: &str =
        "8080808080808080808080808080808080808080808080808080808080808080";
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "cross-session-stage2-user-termination",
        INSTALLATION_ID,
        RecoveryFixtureState::UserApproval,
    );
    let end = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-new",
        "turn_id": "turn-user-termination-new-session",
        "hook_event_name": "UserPromptSubmit",
        "prompt": FORMAL_CYCLE_END_MARKER,
    }))
    .unwrap();

    let end_output = run_waiting_recovery_prompt(&fixture, &end);
    assert!(std::str::from_utf8(&end_output).unwrap().contains("final_user_summary_json"));

    let evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
    );
    let records = evidence.read_cycle("cycle-1").unwrap();
    let final_close = records.last().unwrap();
    assert_eq!(final_close.source().stage(), CanonicalStage::OrchestraPlan);
    assert_eq!(final_close.source().kind(), CanonicalSourceKind::FinalClose);
    assert_eq!(final_close.source().runtime().runtime_session_ref().value(), Some("session-new"),);
    assert_eq!(
        final_close.source().runtime().runtime_turn_ref().value(),
        Some("turn-user-termination-new-session"),
    );
    assert!(matches!(
        final_close.action(),
        Some(PersistedCycleAction::Judgment(action))
            if action.kind() == JudgmentKind::UserTerminated
    ));
    assert_eq!(
        records
            .iter()
            .filter(|record| {
                matches!(
                    record.action(),
                    Some(PersistedCycleAction::Judgment(action))
                        if action.kind() == JudgmentKind::UserTerminated
                )
            })
            .count(),
        1,
    );

    let history_path = fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    let history = ProjectHistoryStoreFactory::new().open_read_only(&history_path).unwrap();
    let project_id = history.read_project_ids().unwrap().pop().unwrap();
    let lifecycle = history.read_lifecycle(&project_id).unwrap();
    let [continuation] = lifecycle.continuations() else {
        panic!("cross-session user termination requires one exact continuation");
    };
    assert_eq!(continuation.source_session_id(), "session-old");
    assert_eq!(continuation.destination_session_id(), "session-new");
    assert_eq!(
        lifecycle
            .events()
            .iter()
            .filter(|event| {
                event.kind() == LifecycleEventKindV1::LogicalCycleTerminalPrepared
                    && event.logical_cycle_id() == Some("cycle-1")
            })
            .count(),
        1,
    );
    assert_eq!(lifecycle.phase(), LifecyclePhaseV1::TerminalPrepared);
    drop(history);

    let manager = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap();
    assert_eq!(
        manager.resolve_installed_association(INSTALLATION_ID).unwrap(),
        ProjectHookAssociation::Bound("cycle-1".to_owned()),
    );
    let receipt_path = fixture.bootstrap_root.join(".xavi/codex-hooks/receipt.json");
    let before_replay = (
        fs::read(&fixture.canonical).unwrap(),
        fs::read(&history_path).unwrap(),
        fs::read(&receipt_path).unwrap(),
    );

    let replay_output = run_waiting_recovery_prompt(&fixture, &end);
    assert!(std::str::from_utf8(&replay_output).unwrap().contains("final_user_summary_json"));
    assert_eq!(
        (
            fs::read(&fixture.canonical).unwrap(),
            fs::read(&history_path).unwrap(),
            fs::read(&receipt_path).unwrap(),
        ),
        before_replay,
    );
    assert_eq!(
        manager.resolve_installed_association(INSTALLATION_ID).unwrap(),
        ProjectHookAssociation::Bound("cycle-1".to_owned()),
    );

    let history = ProjectHistoryStoreFactory::new().open_read_only(&history_path).unwrap();
    let lifecycle = history.read_lifecycle(&project_id).unwrap();
    assert_eq!(lifecycle.continuations().len(), 1);
    assert_eq!(
        lifecycle
            .events()
            .iter()
            .filter(|event| {
                event.kind() == LifecycleEventKindV1::LogicalCycleTerminalPrepared
                    && event.logical_cycle_id() == Some("cycle-1")
            })
            .count(),
        1,
    );
}

#[test]
fn case20_final_close_same_turn_pre_tool_is_denied_without_mutation() {
    const INSTALLATION_ID: &str =
        "8282828282828282828282828282828282828282828282828282828282828282";
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "case20-post-final-close-pre-tool",
        INSTALLATION_ID,
        RecoveryFixtureState::UserApproval,
    );
    let end = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-final",
        "turn_id": "turn-final",
        "hook_event_name": "UserPromptSubmit",
        "prompt": FORMAL_CYCLE_END_MARKER,
    }))
    .unwrap();
    run_waiting_recovery_prompt(&fixture, &end);

    let history_path = fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    let receipt_path = fixture.bootstrap_root.join(".xavi/codex-hooks/receipt.json");
    let before = (
        fs::read(&fixture.canonical).unwrap(),
        fs::read(&history_path).unwrap(),
        fs::read(&receipt_path).unwrap(),
    );
    let same_turn_pre = br#"{"session_id":"session-final","turn_id":"turn-final","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"pwd"},"tool_use_id":"tool-after-close"}"#;
    for event in ["PreToolUse", "PostToolUse"] {
        let mut message = serde_json::json!({
            "session_id":"session-final", "turn_id":"turn-final", "hook_event_name":event,
            "tool_name":"collaborationsend_message", "tool_use_id":"message-after-close",
            "tool_input":{"target":"existing-agent", "message":"followup information"}
        });
        if event == "PostToolUse" {
            message["tool_response"] = serde_json::json!({"accepted":true});
        }
        let output: serde_json::Value = serde_json::from_slice(&run_waiting_recovery_prompt(
            &fixture,
            &serde_json::to_vec(&message).unwrap(),
        ))
        .unwrap();
        if event == "PreToolUse" {
            assert_eq!(output["hookSpecificOutput"]["permissionDecision"], "deny");
            assert!(
                output["hookSpecificOutput"]["permissionDecisionReason"]
                    .as_str()
                    .unwrap()
                    .contains("send_message")
            );
        } else {
            assert_eq!(output, serde_json::json!({}));
        }
    }
    let denied: serde_json::Value =
        serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, same_turn_pre)).unwrap();
    assert_eq!(denied["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(
        denied["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("after durable FinalClose")
    );
    assert_eq!(
        (
            fs::read(&fixture.canonical).unwrap(),
            fs::read(&history_path).unwrap(),
            fs::read(&receipt_path).unwrap(),
        ),
        before,
    );

    let other_turn_pre = serde_json::to_vec(&serde_json::json!({
        "session_id":"session-final", "turn_id":"turn-other", "hook_event_name":"PreToolUse",
        "cwd":fixture.project_root, "tool_name":"Bash", "tool_input":{"command":"pwd"},
        "tool_use_id":"tool-other-turn",
    })).unwrap();
    let same_turn_post = br#"{"session_id":"session-final","turn_id":"turn-final","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"pwd"},"tool_response":"ok","tool_use_id":"tool-after-close"}"#;
    assert_continue_response(
        &run_waiting_recovery_prompt(&fixture, &other_turn_pre),
        &other_turn_pre,
    );
    assert_continue_response(
        &run_waiting_recovery_prompt(&fixture, same_turn_post),
        same_turn_post,
    );
    assert_eq!(
        (
            fs::read(&fixture.canonical).unwrap(),
            fs::read(&history_path).unwrap(),
            fs::read(&receipt_path).unwrap(),
        ),
        before,
    );
    let manager = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap();
    assert_eq!(
        manager.resolve_installed_association(INSTALLATION_ID).unwrap(),
        ProjectHookAssociation::Bound("cycle-1".to_owned()),
    );
}

#[test]
fn exact_kind8_bound_releases_after_readback_and_unbound_replay_is_mutation_free() {
    const INSTALLATION_ID: &str =
        "7979797979797979797979797979797979797979797979797979797979797979";
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "user-termination-release-checkpoints",
        INSTALLATION_ID,
        RecoveryFixtureState::UserApproval,
    );
    let end = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-old",
        "turn_id": "turn-user-termination",
        "hook_event_name": "UserPromptSubmit",
        "prompt": FORMAL_CYCLE_END_MARKER,
    }))
    .unwrap();
    let end_output = run_waiting_recovery_prompt(&fixture, &end);
    assert!(std::str::from_utf8(&end_output).unwrap().contains("final_user_summary_json"));

    let manager = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap();
    assert_eq!(
        manager.resolve_installed_association(INSTALLATION_ID).unwrap(),
        ProjectHookAssociation::Bound("cycle-1".to_owned()),
    );
    let stop =
        br#"{"session_id":"session-old","turn_id":"turn-stop","hook_event_name":"Stop","stop_hook_active":false}"#;
    assert_continue_response(&run_waiting_recovery_prompt(&fixture, stop), stop);

    let history_path = fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    let history = ProjectHistoryStoreFactory::new().open_read_only(&history_path).unwrap();
    let project_id = history.read_project_ids().unwrap().pop().unwrap();
    let lifecycle = history.read_lifecycle(&project_id).unwrap();
    let bound_events = lifecycle
        .events()
        .iter()
        .filter(|event| event.kind() == LifecycleEventKindV1::LogicalCycleTerminalBound)
        .collect::<Vec<_>>();
    let [bound_event] = bound_events.as_slice() else {
        panic!("kind8+Bound checkpoint requires exactly one terminal-bound event");
    };
    assert_eq!(bound_event.runtime_session_id(), "session-old");
    assert_eq!(bound_event.runtime_turn_id(), "turn-stop");
    drop(history);
    assert_eq!(
        manager.resolve_installed_association(INSTALLATION_ID).unwrap(),
        ProjectHookAssociation::Unbound,
    );
    let receipt_path = fixture.bootstrap_root.join(".xavi/codex-hooks/receipt.json");
    let before_replay = (
        fs::read(&fixture.canonical).unwrap(),
        fs::read(&history_path).unwrap(),
        fs::read(&receipt_path).unwrap(),
    );
    assert_continue_response(&run_waiting_recovery_prompt(&fixture, stop), stop);
    assert_eq!(
        manager.resolve_installed_association(INSTALLATION_ID).unwrap(),
        ProjectHookAssociation::Unbound,
    );
    assert_eq!(
        (
            fs::read(&fixture.canonical).unwrap(),
            fs::read(&history_path).unwrap(),
            fs::read(&receipt_path).unwrap(),
        ),
        before_replay,
    );
}

#[test]
fn case5_legacy_terminal_gate_accepts_only_actual_stop() {
    assert!(case5_legacy_project_root_matches(false, "/bootstrap", "/bootstrap"));
    assert!(!case5_legacy_project_root_matches(false, "/bootstrap/project", "/bootstrap"));
    assert!(!case5_legacy_project_root_matches(true, "/bootstrap", "/bootstrap"));

    let stop = CodexHookInput::parse(
        br#"{"session_id":"session-recovery","turn_id":"turn-stop","hook_event_name":"Stop","stop_hook_active":false}"#,
    )
    .unwrap();
    assert!(case5_legacy_terminal_stop_recovery(true, Some("/bootstrap"), &stop));
    assert!(!case5_legacy_terminal_stop_recovery(false, Some("/bootstrap"), &stop));
    assert!(!case5_legacy_terminal_stop_recovery(true, None, &stop));

    let user_prompt = CodexHookInput::parse(
        br#"{"session_id":"session-recovery","turn_id":"turn-prompt","hook_event_name":"UserPromptSubmit","prompt":"Bootstrap maintenance request"}"#,
    )
    .unwrap();
    assert!(
        !case5_legacy_terminal_stop_recovery(true, Some("/bootstrap"), &user_prompt,),
        "UserPromptSubmit must never authorize Bootstrap maintenance recovery"
    );
}

#[test]
fn case15_ambiguous_root_stop_waits_without_releasing_or_rewriting_cycle() {
    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "case15-stop-wait",
        &"45".repeat(32),
        RecoveryFixtureState::Ambiguous,
    );
    let root = c18_root(&fixture);
    let paths = [
        fixture.canonical.clone(),
        fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3"),
        fixture.bootstrap_root.join(".xavi/codex-hooks/receipt.json"),
    ];
    let before = paths.each_ref().map(|path| fs::read(path).unwrap());
    for active in [false, true, true] {
        for turn in ["turn-old", "turn-casual"] {
            let raw = serde_json::to_vec(&serde_json::json!({"session_id":"session-old", "turn_id":turn, "hook_event_name":"Stop", "stop_hook_active":active})).unwrap();
            let input = CodexHookInput::parse(&raw).unwrap();
            let outcome = super::terminal::route_stop_boundary_with_outcome(
                &input,
                &fixture.canonical,
                Some("cycle-1"),
                Some(&root),
            )
            .unwrap();
            assert_eq!(outcome.release_authority(), None);
            let response: serde_json::Value =
                serde_json::from_slice(&outcome.into_response().encode(&input).unwrap()).unwrap();
            assert_ne!(response["decision"], "block", "{response}");
            assert!(response["systemMessage"].as_str().unwrap().contains("AmbiguousRecovery"));
            let caller: serde_json::Value =
                serde_json::from_slice(&run_waiting_recovery_prompt(&fixture, &raw)).unwrap();
            assert_ne!(caller["decision"], "block", "{caller}");
            assert!(caller["systemMessage"].as_str().unwrap().contains("AmbiguousRecovery"));
            assert_eq!(paths.each_ref().map(|path| fs::read(path).unwrap()), before);
        }
    }
    for (session, agent) in [("different-session", None), ("session-old", Some("child-id"))] {
        let raw = serde_json::to_vec(&serde_json::json!({"session_id":session, "turn_id":"turn-old", "agent_id":agent, "hook_event_name":"Stop", "stop_hook_active":true})).unwrap();
        let input = CodexHookInput::parse(&raw).unwrap();
        let outcome = super::terminal::route_stop_boundary_with_outcome(
            &input,
            &fixture.canonical,
            Some("cycle-1"),
            Some(&root),
        )
        .unwrap();
        assert_eq!(outcome.release_authority(), None);
        assert!(matches!(outcome.into_response(), CodexHookResponse::Block { .. }));
    }
    assert_eq!(paths.each_ref().map(|path| fs::read(path).unwrap()), before);
    assert_eq!(
        ProjectCodexHookManager::new(&fixture.bootstrap_root)
            .unwrap()
            .resolve_installed_association(&fixture.installation_id)
            .unwrap(),
        ProjectHookAssociation::Bound("cycle-1".into())
    );
}

#[test]
fn formal_stop_blocks_unfinished_work_but_preserves_indeterminate_execution_wait() {
    use ody_project_system::codex_hook::{
        BashAdmission, BashAdmissionExecutionKind, BashAdmissionStore,
    };
    const INSTALLATION_ID: &str =
        "5151515151515151515151515151515151515151515151515151515151515151";

    let directory = TestDirectory::new();
    let repository = directory.repository();
    let repository_text = repository.to_str().unwrap();
    let fake_executable = repository.join("ody-bootstrap-stop-fixture");
    fs::write(&fake_executable, b"fixture executable\n").unwrap();
    let manager = ProjectCodexHookManager::new(&repository).unwrap();
    let plan = manager.setup_plan(&fake_executable, INSTALLATION_ID).unwrap();
    manager
        .setup(&ProjectHookSetupInput {
            source_executable: fake_executable,
            installation_id: plan.installation_id,
            candidate_sha256: plan.candidate_sha256,
            legacy_repair_database_path: None,
            legacy_repair_cycle_id: None,
        })
        .unwrap();
    manager
        .bind_initial_cycle(INSTALLATION_ID, "cycle-1", |cycle_id| {
            prepare_empty_cycle(&repository, cycle_id)
        })
        .unwrap();

    let formal = CodexHookInput::parse(
        r#"{"session_id":"session-1","turn_id":"turn-formal","hook_event_name":"UserPromptSubmit","prompt":"작업_시작) recursive Stop fixture"}"#.as_bytes(),
    )
    .unwrap();
    let root = RootContext {
        cycle_id: "cycle-1",
        bootstrap_root: repository_text,
        project_root: repository_text,
        logical_id: "root-agent",
    };
    let canonical = repository.join(".xavi/cycles/cycle-1/canonical.sqlite3");
    assert!(matches!(
        route_user_prompt(&formal, &canonical, &root,).unwrap().control_response(),
        CodexHookResponse::AddUserPromptContext { .. }
    ));
    let context = manager.resolve_installed_context(INSTALLATION_ID).unwrap();
    let canonical_before = fs::read(&canonical).unwrap();
    for stop_hook_active in [false, true, true] {
        let raw = serde_json::to_vec(&serde_json::json!({
            "session_id": "session-1", "turn_id": "turn-formal",
            "hook_event_name": "Stop", "stop_hook_active": stop_hook_active,
        }))
        .unwrap();
        let stop = CodexHookInput::parse(&raw).unwrap();
        assert_eq!(
            root_formal_turn_status(&stop, &context).unwrap(),
            RootFormalTurnStatus::Current,
        );
        let outcome = super::terminal::route_stop_boundary_with_outcome(
            &stop,
            context.database_path(),
            Some(context.cycle_id()),
            Some(&root),
        )
        .unwrap();
        assert_eq!(outcome.release_authority(), None);
        let response = outcome.into_response();
        assert!(matches!(&response, CodexHookResponse::Block { reason }
            if reason.contains("Stage9") && reason.contains("Stage10")));
        let encoded: serde_json::Value = serde_json::from_slice(&response.encode(&stop).unwrap()).unwrap();
        assert_eq!(encoded["decision"], "block");
        assert_eq!(fs::read(&canonical).unwrap(), canonical_before);
        assert_eq!(
            manager.resolve_installed_association(INSTALLATION_ID).unwrap(),
            ProjectHookAssociation::Bound("cycle-1".to_owned()),
        );
    }

    let contract = NextOperationService::new(
        CanonicalEvidenceStoreFactory.open_read_only(&canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    assert_eq!(contract.operation(), Some(NextOperation::SubmitJudgment));
    let installed = manager.resolve_dispatch_target().unwrap().executable_path().to_path_buf();
    let pre = CodexHookInput::parse(
        br#"{"session_id":"session-1","turn_id":"turn-formal","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"judgment fixture"},"tool_use_id":"case5-stop-partial"}"#,
    )
    .unwrap();
    let admission = BashAdmission::new(
        INSTALLATION_ID,
        "12".repeat(32),
        "22".repeat(32),
        pre.bash_pre_tool().unwrap(),
        repository.clone(),
        installed.clone(),
        repository.clone(),
        canonical.clone(),
        "cycle-1",
        contract.snapshot_head_order(),
        contract.snapshot_head_hash().to_string(),
        BashAdmissionExecutionKind::FreshExecution,
        "SubmitJudgment",
        vec![installed.to_string_lossy().into_owned(), "cycle".to_owned(), "judge".to_owned()],
        vec![installed.to_string_lossy().into_owned(), "protected-cycle".to_owned()],
        BashStdinExpectation::new(Sha256Digest::of_payload(b"").to_string(), 0, 4096).unwrap(),
    )
    .unwrap();
    let admissions = BashAdmissionStore::new(&repository, "cycle-1").unwrap();
    let token = "ab".repeat(32);
    let issued = admissions.issue(&admission, &token).unwrap();
    admissions.begin_execution(issued.admission_id(), &token).unwrap();
    admissions.mark_indeterminate(issued.admission_id()).unwrap();
    let stop = CodexHookInput::parse(
        br#"{"session_id":"session-1","turn_id":"turn-formal","hook_event_name":"Stop","stop_hook_active":true}"#,
    )
    .unwrap();
    let outcome = super::terminal::route_stop_boundary_with_outcome(
        &stop,
        context.database_path(),
        Some(context.cycle_id()),
        Some(&root),
    )
    .unwrap();
    assert_eq!(outcome.release_authority(), None);
    assert_eq!(
        outcome.into_response(),
        CodexHookResponse::Continue.with_notice(
            "판단 실행 효과가 미확정입니다. 현재 응답을 마치고 실행 증거를 확인하세요. 작업싸이클의 종료나 재실행 허가는 아닙니다"
        )
    );
    assert_eq!(fs::read(&canonical).unwrap(), canonical_before);

    let casual_stop = CodexHookInput::parse(
        br#"{"session_id":"session-1","turn_id":"turn-casual","hook_event_name":"Stop","stop_hook_active":true}"#,
    )
    .unwrap();
    assert_eq!(
        root_formal_turn_status(&casual_stop, &context).unwrap(),
        RootFormalTurnStatus::Casual,
    );
    super::validate_case4_root_turn(&context, &root, "session-1", "turn-formal").unwrap();
    assert!(
        super::validate_case4_root_turn(&context, &root, "session-1", "turn-casual")
            .unwrap_err()
            .to_string()
            .contains("not associated with the current formal root turn")
    );
}

#[test]
fn bootstrap_only_resolution_does_not_require_or_create_project_root() {
    let directory = TestDirectory::new();
    let repository = directory.repository();
    for relative in ["apps/ody-bootstrap", "systems/project-system", "target"] {
        fs::create_dir_all(repository.join(relative)).unwrap();
    }
    for relative in [
        "Cargo.toml",
        "Cargo.lock",
        "starter.md",
        "WORKFLOW.md",
        "apps/ody-bootstrap/Cargo.toml",
        "systems/project-system/Cargo.toml",
    ] {
        fs::write(repository.join(relative), b"fixture\n").unwrap();
    }
    let fake_executable = repository.join("target/ody-bootstrap-fixture");
    fs::write(&fake_executable, b"fixture executable\n").unwrap();
    let bootstrap_git = Command::new("git").arg("init").arg(&repository).output().unwrap();
    assert!(
        bootstrap_git.status.success(),
        "Bootstrap fixture git init failed: {}",
        String::from_utf8_lossy(&bootstrap_git.stderr)
    );
    let project_root = repository.join("project");
    assert!(!project_root.exists());

    let repository_text = repository.to_str().unwrap();
    let bootstrap_root =
        resolve_bootstrap_root_with_executable(repository_text, &fake_executable).unwrap();
    assert_eq!(bootstrap_root.as_path(), repository);
    assert!(resolve_project_roots_with_executable(repository_text, &fake_executable).is_err());
    assert!(!project_root.exists());
}

#[test]
fn cargo_projectroot_exclusion_uses_production_root_manifest() {
    let production_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let production_manifest = fs::read(production_root.join("Cargo.toml"))
        .expect("production root Cargo.toml bytes should be readable");
    let directory = TestDirectory::new_in_system_temp();
    let repository = directory.repository();
    fs::write(repository.join("Cargo.toml"), production_manifest)
        .expect("fixture root should use the exact production manifest bytes");

    for (member, package) in [
        ("apps/ody-bootstrap", "fixture-ody-bootstrap"),
        ("systems/evidence-db", "fixture-evidence-db"),
        ("systems/project-system", "fixture-project-system"),
        ("systems/report-frontend", "fixture-report-frontend"),
        ("systems/report-frontend/runtime", "fixture-report-runtime"),
        ("systems/work-cycle/application", "fixture-work-cycle-application"),
        ("systems/work-cycle/domain", "fixture-work-cycle-domain"),
    ] {
        let member_root = repository.join(member);
        fs::create_dir_all(member_root.join("src"))
            .expect("minimal workspace member directory should be created");
        fs::write(
            member_root.join("Cargo.toml"),
            format!("[package]\nname = \"{package}\"\nversion = \"0.0.0\"\nedition = \"2024\"\n"),
        )
        .expect("minimal workspace member manifest should be written");
        fs::write(member_root.join("src/lib.rs"), b"")
            .expect("minimal workspace member target should be written");
    }

    let child = repository.join("project");
    fs::create_dir_all(child.join("src")).expect("exact child project should be created");
    let child_manifest = child.join("Cargo.toml");
    fs::write(
        &child_manifest,
        b"[package]\nname = \"exact-child-project\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
    )
    .expect("exact child project manifest should be written");
    fs::write(child.join("src/lib.rs"), b"").expect("exact child target should be written");

    let located = Command::new("cargo")
        .args(["locate-project", "--workspace", "--message-format", "plain", "--manifest-path"])
        .arg(&child_manifest)
        .output()
        .expect("cargo locate-project should run for the exact child manifest");
    assert!(
        located.status.success(),
        "cargo locate-project failed: {}",
        String::from_utf8_lossy(&located.stderr),
    );
    let located_root = std::str::from_utf8(&located.stdout)
        .expect("cargo locate-project path should be UTF-8")
        .trim();
    assert_eq!(
        Path::new(located_root),
        fs::canonicalize(child_manifest).expect("exact child manifest should resolve"),
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn bootstrap_owned_state_never_mutates_connected_project_root() {
    const INSTALLATION_ID: &str =
        "4242424242424242424242424242424242424242424242424242424242424242";
    const CYCLE_ID: &str = "cycle-root-separation";

    let directory = TestDirectory::new();
    let repository = directory.repository();
    for relative in ["apps/ody-bootstrap", "systems/project-system", "target", "project"] {
        fs::create_dir_all(repository.join(relative)).unwrap();
    }
    for relative in [
        "Cargo.toml",
        "Cargo.lock",
        "starter.md",
        "WORKFLOW.md",
        "apps/ody-bootstrap/Cargo.toml",
        "systems/project-system/Cargo.toml",
    ] {
        fs::write(repository.join(relative), b"fixture\n").unwrap();
    }
    let fake_executable = repository.join("target/ody-bootstrap-fixture");
    fs::write(&fake_executable, b"fixture executable\n").unwrap();
    let project = repository.join("project");
    let bootstrap_git = Command::new("git").arg("init").arg(&repository).output().unwrap();
    assert!(
        bootstrap_git.status.success(),
        "Bootstrap fixture git init failed: {}",
        String::from_utf8_lossy(&bootstrap_git.stderr)
    );
    let project_git = Command::new("git").arg("init").arg(&project).output().unwrap();
    assert!(
        project_git.status.success(),
        "ProjectRoot fixture git init failed: {}",
        String::from_utf8_lossy(&project_git.stderr)
    );
    let mut initial_project_entries =
        fs::read_dir(&project).unwrap().map(|entry| entry.unwrap().file_name()).collect::<Vec<_>>();
    initial_project_entries.sort();
    assert_eq!(initial_project_entries.len(), 1);
    assert_eq!(initial_project_entries[0].to_string_lossy(), ".git");

    let repository_text = repository.to_str().unwrap();
    let roots = resolve_project_roots_with_executable(repository_text, &fake_executable).unwrap();
    let bootstrap_root = roots.bootstrap_root().as_path();
    let project_root = roots.project_root().as_path();
    assert_eq!(bootstrap_root, repository);
    assert_eq!(project_root, project);
    let bootstrap_text = bootstrap_root.to_str().unwrap();
    let project_text = project_root.to_str().unwrap();
    connect_project(bootstrap_root, "root-separation-project")
        .expect("Bootstrap-owned report profile should connect");

    let manager = ProjectCodexHookManager::new(bootstrap_root).unwrap();
    let plan = manager.setup_plan(&fake_executable, INSTALLATION_ID).unwrap();
    let receipt = manager
        .setup(&ProjectHookSetupInput {
            source_executable: fake_executable.clone(),
            installation_id: plan.installation_id,
            candidate_sha256: plan.candidate_sha256,
            legacy_repair_database_path: None,
            legacy_repair_cycle_id: None,
        })
        .unwrap();
    let stable_gate = receipt.stable_gate_path().unwrap().to_path_buf();
    let payload = receipt.executable_path().to_path_buf();

    let canonical = prepare_empty_cycle(bootstrap_root, CYCLE_ID).unwrap();
    let raw = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-root-separation",
        "turn_id": "turn-root-separation",
        "hook_event_name": "UserPromptSubmit",
        "prompt": format!("{FORMAL_CYCLE_START_MARKER} root separation"),
    }))
    .unwrap();
    let input = CodexHookInput::parse(raw).unwrap();
    let root = RootContext {
        cycle_id: CYCLE_ID,
        bootstrap_root: bootstrap_text,
        project_root: project_text,
        logical_id: "root-agent",
    };
    let response = route_user_prompt(&input, &canonical, &root).unwrap();
    let CodexHookResponse::AddUserPromptContext { context } = response.control_response() else {
        panic!("first formal admission should return next-operation context");
    };
    let rendered: serde_json::Value = serde_json::from_str(&context).unwrap();
    assert_eq!(rendered["refresh_argv"][6], "--repo-root");
    assert_eq!(rendered["refresh_argv"][7], bootstrap_text);
    assert_eq!(rendered["refresh_argv_bindings"][0]["input"], "repository_root");
    assert_eq!(rendered["refresh_argv_bindings"][0]["value"], bootstrap_text);

    let bundle = ProjectReportDataBundle::new(
        br#"{"schema":"xavi-project-report-data-test-v1"}"#,
        Sha256Digest::of_payload(b"fixed report shell"),
        Sha256Digest::of_payload(b"fixed report styles"),
        Sha256Digest::of_payload(b"fixed report script"),
        Sha256Digest::of_payload(b"root-separation-assets"),
    )
    .unwrap();
    let publication_id =
        ProjectReportPublicationId::from_digest(Sha256Digest::of_payload(b"root-separation"));
    let publication = ContentAddressedProjectReportStore::for_cycle(bootstrap_root, project_root, "session-1", CYCLE_ID)
        .unwrap()
        .prepare(&publication_id, &bundle)
        .unwrap();

    let history = bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    for path in [
        bootstrap_root.join(".codex/hooks.json"),
        bootstrap_root.join(".xavi/codex-hooks/receipt.json"),
        stable_gate.clone(),
        payload.clone(),
        canonical.clone(),
        history.clone(),
        publication.root().to_path_buf(),
    ] {
        assert!(path.exists(), "Bootstrap-owned path should exist: {}", path.display());
        assert!(path.starts_with(bootstrap_root));
        assert!(!path.starts_with(project_root));
    }

    let authority = ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&canonical).unwrap(),
    ))
    .recovery_authority(CYCLE_ID)
    .unwrap();
    assert_eq!(authority.repository_root(), project_text);

    let history_reader = ProjectHistoryStoreFactory::new().open_read_only(&history).unwrap();
    let project_id = history_reader.read_project_ids().unwrap().pop().unwrap();
    let first_admission = history_reader.read_first_admission(&project_id).unwrap();
    let registered = first_admission
        .complete_bundle()
        .unwrap()
        .events()
        .find(|event| event.event_kind == FirstAdmissionEventKind::ProjectRegistered)
        .unwrap();
    let registered_payload = FirstAdmissionPayloadV1::decode(registered.payload).unwrap();
    let (_, _, registered_root, _) = registered_payload.project_registered_fields().unwrap();
    assert_eq!(registered_root, project_text);

    let mut final_project_entries = fs::read_dir(project_root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    final_project_entries.sort();
    assert_eq!(final_project_entries, initial_project_entries);
    assert!(!project_root.join(".xavi").exists());
    assert!(!project_root.join(".codex").exists());
}

#[test]
fn formal_replay_returns_same_next_operation_context() {
    let directory = TestDirectory::new();
    let repository = directory.repository();
    let repository_text = repository.to_str().unwrap();
    let canonical = repository.join(".xavi/cycles/cycle-1/canonical.sqlite3");
    drop(CanonicalEvidenceStoreFactory::new().create_new(&canonical).unwrap());
    let raw = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-1",
        "turn_id": "turn-1",
        "hook_event_name": "UserPromptSubmit",
        "prompt": format!("{FORMAL_CYCLE_START_MARKER} exact replay"),
    }))
    .unwrap();
    let input = CodexHookInput::parse(raw).unwrap();
    let root = RootContext {
        cycle_id: "cycle-1",
        bootstrap_root: repository_text,
        project_root: repository_text,
        logical_id: "root-agent",
    };

    let first = route_user_prompt(&input, &canonical, &root).unwrap();
    let second = route_user_prompt(&input, &canonical, &root).unwrap();
    let (first_context, second_context) =
        match (first.control_response(), second.control_response()) {
            (
                CodexHookResponse::AddUserPromptContext { context: first },
                CodexHookResponse::AddUserPromptContext { context: second },
            ) => (first, second),
            responses => panic!("formal append and replay must both return context: {responses:?}"),
        };
    assert_eq!(first_context, second_context);
    assert_eq!(first.control_response(), second.control_response());
    let first_notice: serde_json::Value =
        serde_json::from_slice(&first.encode(&input).unwrap()).unwrap();
    let replay_notice: serde_json::Value =
        serde_json::from_slice(&second.encode(&input).unwrap()).unwrap();
    assert_eq!(first_notice["systemMessage"], "[Ody] 정식 요청 채택");
    assert!(replay_notice.get("systemMessage").is_none());

    let rendered: serde_json::Value = serde_json::from_str(first_context).unwrap();
    let executable = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    assert_eq!(rendered["schema"], "xavi.next_operation.v1");
    assert_eq!(rendered["snapshot"]["cycle_id"], "cycle-1");
    assert_eq!(rendered["snapshot"]["head_order"], 1);
    assert_eq!(rendered["executable"], executable.to_str().unwrap());
    assert_eq!(rendered["argv"][3], canonical.to_str().unwrap());
    assert_eq!(rendered["refresh_argv"][3], canonical.to_str().unwrap());
    assert_eq!(rendered["refresh_argv"][7], repository_text);
    assert_eq!(rendered["view"], "actionable");
    assert_eq!(rendered["details_argv"].as_array().unwrap().last().unwrap(), "full");
    assert!(rendered.get("runtime_recovery").is_none());

    let records = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&canonical).unwrap(),
    )
    .read_cycle("cycle-1")
    .unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(rendered["snapshot"]["head_hash"], records[0].source().envelope_hash().to_string());
}

#[test]
fn control_prompt_state_matrix_selects_the_required_marker() {
    let cases = [
        (UserPromptIntent::Start, true, Some(FORMAL_CYCLE_PLAN_DECISION_MARKER)),
        (UserPromptIntent::Start, false, None),
        (UserPromptIntent::PlanDecision, true, None),
        (UserPromptIntent::PlanDecision, false, Some(FORMAL_CYCLE_START_MARKER)),
        (UserPromptIntent::Recovery, true, None),
        (UserPromptIntent::Recovery, false, Some(FORMAL_CYCLE_START_MARKER)),
    ];

    for (intent, bound_nonterminal_cycle, required_marker) in cases {
        let response = mismatched_control_prompt(Some(intent), bound_nonterminal_cycle);
        match (response, required_marker) {
            (Some(CodexHookResponse::Block { reason }), Some(required_marker)) => {
                assert!(reason.contains(required_marker));
                assert!(reason.contains(FORMAL_CYCLE_END_MARKER));
            }
            (None, None) => {}
            (actual, expected) => {
                panic!("unexpected control matrix result: {actual:?}, expected {expected:?}")
            }
        }
    }
}

#[test]
fn plan_decision_marker_without_durable_admission_is_blocked_without_canonical_mutation() {
    let directory = TestDirectory::new();
    let repository = directory.repository();
    let repository_text = repository.to_str().unwrap();
    let canonical = repository.join(".xavi/cycles/cycle-1/canonical.sqlite3");
    drop(CanonicalEvidenceStoreFactory::new().create_new(&canonical).unwrap());
    let raw = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-1",
        "turn_id": "turn-1",
        "hook_event_name": "UserPromptSubmit",
        "prompt": format!("{FORMAL_CYCLE_PLAN_DECISION_MARKER} 승인"),
    }))
    .unwrap();
    let input = CodexHookInput::parse(raw).unwrap();

    let response = route_user_prompt(
        &input,
        &canonical,
        &RootContext {
            cycle_id: "cycle-1",
            bootstrap_root: repository_text,
            project_root: repository_text,
            logical_id: "root-agent",
        },
    )
    .unwrap();

    let CodexHookResponse::Block { reason } = response else {
        panic!("plan-decision marker should be blocked before durable first admission");
    };
    assert!(reason.contains(FORMAL_CYCLE_START_MARKER));
    assert!(
        CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory::new().open_read_only(&canonical).unwrap(),
        )
        .read_cycle("cycle-1")
        .unwrap()
        .is_empty()
    );
    assert!(!repository.join(".xavi/bootstrap_history.sqlite3").exists());
}

#[test]
fn control_prompt_intent_distinguishes_plan_decision_exact_recovery_and_exact_end() {
    assert_eq!(user_prompt_intent("작업_시작) 새 요청"), UserPromptIntent::Start);
    assert_eq!(user_prompt_intent("작업_계속) 승인"), UserPromptIntent::PlanDecision);
    assert_eq!(user_prompt_intent("  작업_복구)\n"), UserPromptIntent::Recovery);
    for prompt in [
        "작업_복구) 설명",
        "이전 일을 작업_복구) 이어가",
        "작업_복구) 작업_복구)",
    ] {
        assert_eq!(user_prompt_intent(prompt), UserPromptIntent::Recovery);
    }
    assert_eq!(user_prompt_intent("1작업사이클 복구) 설명"), UserPromptIntent::Casual);
    assert_eq!(user_prompt_intent(FORMAL_CYCLE_END_MARKER), UserPromptIntent::End);
    assert_eq!(user_prompt_intent("  작업_종료)\n"), UserPromptIntent::End);
    assert_eq!(user_prompt_intent("`작업_종료)` 표식을 설명해줘"), UserPromptIntent::Casual);
    assert_eq!(user_prompt_intent("작업_종료) 이유를 덧붙임"), UserPromptIntent::Casual);
}

#[test]
fn different_control_markers_are_ambiguous_in_every_pair() {
    assert_eq!(
        user_prompt_intent("작업_시작) 하지만 작업_종료)"),
        UserPromptIntent::Ambiguous
    );
    assert_eq!(
        user_prompt_intent("작업_시작) 그리고 작업_계속)"),
        UserPromptIntent::Ambiguous
    );
    assert_eq!(
        user_prompt_intent("작업_계속) 하지만 작업_종료)"),
        UserPromptIntent::Ambiguous
    );
    assert_eq!(
        user_prompt_intent("작업_계속) 그리고 작업_복구)"),
        UserPromptIntent::Ambiguous
    );
    assert_eq!(
        user_prompt_intent("작업_시작) 그리고 작업_복구)"),
        UserPromptIntent::Ambiguous
    );
    assert_eq!(
        user_prompt_intent("작업_복구) 그리고 작업_종료)"),
        UserPromptIntent::Ambiguous
    );
}

#[test]
fn mixed_control_markers_block_before_project_options_are_read() {
    let raw = r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"UserPromptSubmit","prompt":"작업_시작) 그러나 작업_계속)"}"#;
    let mut input = raw.as_bytes();
    let mut output = Vec::new();

    run_with_io(&["handle-project".to_owned()], &mut input, &mut output).unwrap();

    let output = std::str::from_utf8(&output).unwrap();
    assert!(output.contains("\"decision\":\"block\""));
    assert!(output.contains("cannot contain more than one"));
    assert!(output.contains(FORMAL_CYCLE_END_MARKER));
}

#[test]
fn start_marker_during_bound_nonterminal_cycle_is_blocked_without_canonical_mutation() {
    let directory = TestDirectory::new();
    let repository = directory.repository();
    let repository_text = repository.to_str().unwrap();
    let canonical = repository.join(".xavi/cycles/cycle-1/canonical.sqlite3");
    drop(CanonicalEvidenceStoreFactory::new().create_new(&canonical).unwrap());
    let original_raw = r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"UserPromptSubmit","prompt":"작업_시작) original"}"#
        .as_bytes();
    let original = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "cycle-1-user-request".to_owned(),
            cycle_id: "cycle-1".to_owned(),
            source_ref: "test:user-prompt".to_owned(),
            stage: CanonicalStage::UserRequest,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: "unix-nanos:1".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", "session-1").unwrap(),
                ProvenanceRef::known("runtime_turn_ref", "turn-1").unwrap(),
                ProvenanceRef::known("logical_agent_id", "xavi-user").unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: Vec::new(),
        },
        original_raw.to_vec(),
    )
    .unwrap();
    let authority = RecoveryAuthority::new(repository_text, "session-1", "root-agent").unwrap();
    ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&canonical).unwrap(),
    ))
    .append_request("cycle-1", &original, &authority)
    .unwrap();
    let before = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&canonical).unwrap(),
    )
    .read_cycle("cycle-1")
    .unwrap();

    let steered = CodexHookInput::parse(
        r#"{"session_id":"session-1","turn_id":"turn-2","hook_event_name":"UserPromptSubmit","prompt":"작업_시작) steer active work"}"#
            .as_bytes(),
    )
    .unwrap();
    let response = route_user_prompt(
        &steered,
        &canonical,
        &RootContext {
            cycle_id: "cycle-1",
            bootstrap_root: repository_text,
            project_root: repository_text,
            logical_id: "root-agent",
        },
    )
    .unwrap();

    let CodexHookResponse::Block { reason } = &response else {
        panic!("start marker should be blocked for a bound nonterminal cycle");
    };
    assert!(reason.contains(FORMAL_CYCLE_PLAN_DECISION_MARKER));
    assert!(
        std::str::from_utf8(&response.encode(&steered).unwrap())
            .unwrap()
            .contains("\"decision\":\"block\"")
    );
    let after = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&canonical).unwrap(),
    )
    .read_cycle("cycle-1")
    .unwrap();
    assert_eq!(after.len(), before.len());
    assert_eq!(after[0].source().envelope_hash(), before[0].source().envelope_hash());
    assert!(!repository.join(".xavi/bootstrap_history.sqlite3").exists());
}

#[test]
fn stored_formal_turn_requires_exact_payload_and_runtime_provenance() {
    let exact = TestDirectory::new();
    assert!(stored_request_is_formal(
        &exact,
        "session-1",
        "turn-1",
        "session-1",
        "turn-1",
        "작업_시작) exact",
    ));

    let continue_without_first_request = TestDirectory::new();
    assert!(!stored_request_is_formal(
        &continue_without_first_request,
        "session-1",
        "turn-1",
        "session-1",
        "turn-1",
        "작업_계속) cannot admit the first request",
    ));

    let mismatched_session = TestDirectory::new();
    assert!(!stored_request_is_formal(
        &mismatched_session,
        "payload-session",
        "turn-1",
        "stored-session",
        "turn-1",
        "작업_시작) mismatched session",
    ));

    let mismatched_turn = TestDirectory::new();
    assert!(!stored_request_is_formal(
        &mismatched_turn,
        "session-1",
        "payload-turn",
        "session-1",
        "stored-turn",
        "작업_시작) mismatched turn",
    ));

    let markerless = TestDirectory::new();
    assert!(!stored_request_is_formal(
        &markerless,
        "session-1",
        "turn-1",
        "session-1",
        "turn-1",
        "1작업싸이클 시작 marker missing close parenthesis",
    ));
}

#[test]
fn prepared_formal_cycle_can_only_be_claimed_by_its_exact_user_boundary() {
    let repository = Path::new("/test/repository");
    let original = CodexHookInput::parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"UserPromptSubmit","prompt":"작업_시작) original"}"#
            .as_bytes(),
    )
    .unwrap();
    let prepared_cycle_id = formal_cycle_id(repository, &original).unwrap();

    require_prepared_formal_cycle_identity(&prepared_cycle_id, repository, &original).unwrap();

    let different_turn = CodexHookInput::parse(
        r#"{"session_id":"session-1","turn_id":"turn-2","hook_event_name":"UserPromptSubmit","prompt":"작업_시작) different"}"#
            .as_bytes(),
    )
    .unwrap();
    let error =
        require_prepared_formal_cycle_identity(&prepared_cycle_id, repository, &different_turn)
            .unwrap_err();
    assert!(error.to_string().contains("different exact user boundary"));

    let different_raw = CodexHookInput::parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"UserPromptSubmit","prompt":"작업_시작) changed raw"}"#
            .as_bytes(),
    )
    .unwrap();
    assert!(
        require_prepared_formal_cycle_identity(&prepared_cycle_id, repository, &different_raw)
            .is_err()
    );

    let session_start = CodexHookInput::parse(
        br#"{"session_id":"session-1","hook_event_name":"SessionStart","source":"startup"}"#,
    )
    .unwrap();
    let error =
        require_prepared_formal_cycle_identity(&prepared_cycle_id, repository, &session_start)
            .unwrap_err();
    assert!(error.to_string().contains("requires UserPromptSubmit"));

    require_prepared_formal_cycle_identity("cycle-existing", repository, &session_start).unwrap();
}

#[test]
fn canonical_only_first_request_replay_reconciles_history_once() {
    let directory = TestDirectory::new();
    let repository = directory.repository();
    let canonical = repository.join(".xavi/cycles/cycle-1/canonical.sqlite3");
    drop(CanonicalEvidenceStoreFactory::new().create_new(&canonical).unwrap());
    let raw = r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"UserPromptSubmit","prompt":"작업_시작) replay recovery"}"#
        .as_bytes();
    let input = CodexHookInput::parse(raw).unwrap();
    let repository_text = repository.to_str().unwrap();
    let authority = RecoveryAuthority::new(repository_text, "session-1", "root-agent").unwrap();
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "cycle-1-user-request".to_owned(),
            cycle_id: "cycle-1".to_owned(),
            source_ref: "test:user-prompt".to_owned(),
            stage: CanonicalStage::UserRequest,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: "unix-nanos:1".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", "session-1").unwrap(),
                ProvenanceRef::known("runtime_turn_ref", "turn-1").unwrap(),
                ProvenanceRef::known("logical_agent_id", "xavi-user").unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: Vec::new(),
        },
        raw.to_vec(),
    )
    .unwrap();
    ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&canonical).unwrap(),
    ))
    .append_request("cycle-1", &source, &authority)
    .unwrap();
    assert_eq!(
        CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory::new().open_read_only(&canonical).unwrap(),
        )
        .read_cycle("cycle-1")
        .unwrap()
        .len(),
        1
    );

    let history = repository.join(".xavi/bootstrap_history.sqlite3");
    assert!(!history.exists());
    let root = RootContext {
        cycle_id: "cycle-1",
        bootstrap_root: repository_text,
        project_root: repository_text,
        logical_id: "root-agent",
    };
    assert!(reconcile_exact_formal_prompt_replay(&input, &canonical, &root).unwrap());
    let once = fs::read(&history).unwrap();
    assert!(!once.is_empty());

    assert!(reconcile_exact_formal_prompt_replay(&input, &canonical, &root).unwrap());
    assert_eq!(fs::read(&history).unwrap(), once);
    assert_eq!(
        CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory::new().open_read_only(&canonical).unwrap(),
        )
        .read_cycle("cycle-1")
        .unwrap()
        .len(),
        1
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn current_cycle_authority_reconciles_stranded_request_without_rewriting_origin() {
    let directory = TestDirectory::new();
    let seed_fixture = |name: &str, installation_id: &str, exact_authority_root: bool| {
        let bootstrap_root = directory.0.join(name);
        for relative in
            [".xavi", "apps/ody-bootstrap", "systems/project-system", "target", "project"]
        {
            fs::create_dir_all(bootstrap_root.join(relative)).unwrap();
        }
        for relative in [
            "Cargo.toml",
            "Cargo.lock",
            "starter.md",
            "WORKFLOW.md",
            "apps/ody-bootstrap/Cargo.toml",
            "systems/project-system/Cargo.toml",
        ] {
            fs::write(bootstrap_root.join(relative), b"fixture\n").unwrap();
        }
        let fake_executable = bootstrap_root.join("target/ody-bootstrap-fixture");
        fs::write(&fake_executable, b"fixture executable\n").unwrap();
        assert!(Command::new("git").arg("init").arg(&bootstrap_root).status().unwrap().success());
        let project_root = bootstrap_root.join("project");
        assert!(Command::new("git").arg("init").arg(&project_root).status().unwrap().success());
        let bootstrap_root = fs::canonicalize(bootstrap_root).unwrap();
        let project_root = fs::canonicalize(project_root).unwrap();
        let fake_executable = fs::canonicalize(fake_executable).unwrap();
        resolve_project_roots_with_executable(bootstrap_root.to_str().unwrap(), &fake_executable)
            .unwrap();

        let manager = ProjectCodexHookManager::new(&bootstrap_root).unwrap();
        let plan = manager.setup_plan(&fake_executable, installation_id).unwrap();
        manager
            .setup(&ProjectHookSetupInput {
                source_executable: fake_executable.clone(),
                installation_id: plan.installation_id,
                candidate_sha256: plan.candidate_sha256,
                legacy_repair_database_path: None,
                legacy_repair_cycle_id: None,
            })
            .unwrap();

        let legacy_canonical = prepare_empty_cycle(&bootstrap_root, "cycle-1").unwrap();
        let legacy_input = CodexHookInput::parse(
            r#"{"session_id":"legacy-session","turn_id":"legacy-turn","hook_event_name":"UserPromptSubmit","prompt":"작업_시작) legacy origin"}"#.as_bytes(),
        )
        .unwrap();
        route_user_prompt(
            &legacy_input,
            &legacy_canonical,
            &RootContext {
                cycle_id: "cycle-1",
                bootstrap_root: bootstrap_root.to_str().unwrap(),
                project_root: bootstrap_root.to_str().unwrap(),
                logical_id: "orchestra",
            },
        )
        .unwrap();
        let history_path = bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
        let history = ProjectHistoryStoreFactory::new().open_existing(&history_path).unwrap();
        let project_id = history.read_project_ids().unwrap().pop().unwrap();
        let first_admission = history.read_first_admission(&project_id).unwrap();
        let storage = first_admission.complete_bundle().unwrap().storage_bytes();
        let origin_events =
            storage.event_envelopes().into_iter().map(<[u8]>::to_vec).collect::<Vec<_>>();
        let origin_head = storage.project_head().to_vec();
        let final_close_anchor = CanonicalAnchorV1::new(
            "legacy-final-close",
            2,
            Sha256Digest::of_payload(b"legacy-envelope"),
            Sha256Digest::of_payload(b"legacy-state"),
            1,
            Sha256Digest::of_payload(b"legacy-prefix"),
        )
        .unwrap();
        let terminal = ProjectHistoryTerminalService::new(history);
        terminal
            .reconcile_terminal_prepared(
                &project_id,
                &TerminalPreparedInputV1::new_user_terminated(
                    "unix-nanos:2",
                    "legacy-session",
                    "legacy-terminal-turn",
                    "legacy-prepared",
                    final_close_anchor.clone(),
                    "legacy final",
                    "작업_종료)",
                ),
            )
            .unwrap();
        terminal
            .reconcile_terminal_bound(
                &project_id,
                &TerminalBoundInputV1::new(
                    "unix-nanos:3",
                    "legacy-prepared",
                    "legacy-session",
                    "legacy-stop-turn",
                    final_close_anchor,
                ),
            )
            .unwrap();

        manager
            .bind_initial_cycle(installation_id, "cycle-2", |cycle_id| {
                prepare_empty_cycle(&bootstrap_root, cycle_id)
            })
            .unwrap();
        let current_canonical = bootstrap_root.join(".xavi/cycles/cycle-2/canonical.sqlite3");
        let current_start_raw = r#"{"session_id":"current-session","turn_id":"current-turn","hook_event_name":"UserPromptSubmit","prompt":"작업_시작) current project root"}"#.as_bytes();
        let current_start = CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: "cycle-2-user-request".to_owned(),
                cycle_id: "cycle-2".to_owned(),
                source_ref: "test:cycle-2-user-request".to_owned(),
                stage: CanonicalStage::UserRequest,
                role: CanonicalRole::User,
                kind: CanonicalSourceKind::UserBoundary,
                captured_at: "unix-nanos:4".to_owned(),
                runtime: RuntimeProvenance::new(
                    ProvenanceRef::known("runtime_session_ref", "current-session").unwrap(),
                    ProvenanceRef::known("runtime_turn_ref", "current-turn").unwrap(),
                    ProvenanceRef::known("logical_agent_id", "xavi-user").unwrap(),
                    ProvenanceRef::NotApplicable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids: Vec::new(),
            },
            current_start_raw.to_vec(),
        )
        .unwrap();
        let authority_root = if exact_authority_root {
            project_root.to_str().unwrap()
        } else {
            bootstrap_root.to_str().unwrap()
        };
        let current_authority =
            RecoveryAuthority::new(authority_root, "current-session", "orchestra").unwrap();
        ControlBoundaryService::new(CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory::new().open_existing(&current_canonical).unwrap(),
        ))
        .append_request("cycle-2", &current_start, &current_authority)
        .unwrap();
        (
            bootstrap_root,
            project_root,
            fake_executable,
            current_canonical,
            history_path,
            project_id,
            origin_events,
            origin_head,
        )
    };

    const WRONG_INSTALLATION: &str =
        "6161616161616161616161616161616161616161616161616161616161616161";
    let (wrong_root, _, wrong_executable, wrong_canonical, wrong_history, _, _, _) =
        seed_fixture("wrong-authority", WRONG_INSTALLATION, false);
    let recovery_raw = r#"{"session_id":"recovery-session","turn_id":"recovery-turn","hook_event_name":"UserPromptSubmit","prompt":"이전 요청을 작업_복구) 이어갑니다"}"#.as_bytes();
    let wrong_canonical_before = fs::read(&wrong_canonical).unwrap();
    let wrong_history_before = fs::read(&wrong_history).unwrap();
    let mut wrong_input = recovery_raw;
    let mut wrong_output = Vec::new();
    let wrong_error = with_test_hook_executable(&wrong_executable, || {
        run_with_io(
            &[
                "handle-project".to_owned(),
                "--repo-root".to_owned(),
                wrong_root.to_str().unwrap().to_owned(),
                "--installation-id".to_owned(),
                WRONG_INSTALLATION.to_owned(),
            ],
            &mut wrong_input,
            &mut wrong_output,
        )
    })
    .unwrap_err();
    assert!(wrong_error.to_string().contains("derived ProjectRoot"));
    assert!(wrong_output.is_empty());
    assert_eq!(fs::read(&wrong_canonical).unwrap(), wrong_canonical_before);
    assert_eq!(fs::read(&wrong_history).unwrap(), wrong_history_before);

    const INSTALLATION_ID: &str =
        "6262626262626262626262626262626262626262626262626262626262626262";
    let (
        bootstrap_root,
        project_root,
        executable,
        canonical,
        history_path,
        project_id,
        origin_events,
        origin_head,
    ) = seed_fixture("exact-authority", INSTALLATION_ID, true);
    let mut input = recovery_raw;
    let mut output = Vec::new();
    with_test_hook_executable(&executable, || {
        run_with_io(
            &[
                "handle-project".to_owned(),
                "--repo-root".to_owned(),
                bootstrap_root.to_str().unwrap().to_owned(),
                "--installation-id".to_owned(),
                INSTALLATION_ID.to_owned(),
            ],
            &mut input,
            &mut output,
        )
    })
    .unwrap();
    let output = std::str::from_utf8(&output).unwrap();
    assert!(output.contains("xavi.next_operation.v1"));
    assert!(!output.contains("\"decision\":\"block\""));

    let canonical_reader = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&canonical).unwrap(),
    );
    let records = canonical_reader.read_cycle("cycle-2").unwrap();
    assert_eq!(records.len(), 2);
    assert!(records[1].source().record_id().contains("-codex-runtime-handoff-"));
    assert_eq!(records[1].source().payload(), recovery_raw);
    let authority =
        ControlBoundaryService::new(canonical_reader).recovery_authority("cycle-2").unwrap();
    assert_eq!(authority.repository_root(), project_root.to_str().unwrap());
    assert_eq!(authority.runtime_session_id(), "recovery-session");

    let history = ProjectHistoryStoreFactory::new().open_read_only(&history_path).unwrap();
    assert_eq!(history.read_project_ids().unwrap(), vec![project_id.clone()]);
    let stored = history.read_first_admission(&project_id).unwrap();
    let storage = stored.complete_bundle().unwrap().storage_bytes();
    assert_eq!(
        storage.event_envelopes().into_iter().map(<[u8]>::to_vec).collect::<Vec<_>>(),
        origin_events
    );
    assert_eq!(storage.project_head(), origin_head);
    let lifecycle = history.read_lifecycle(&project_id).unwrap();
    assert_eq!(
        lifecycle
            .state()
            .logical_cycles()
            .iter()
            .filter(|cycle| cycle.logical_cycle_id() == "cycle-2")
            .count(),
        1
    );
    let [continuation] = lifecycle.continuations() else {
        panic!("current cycle should contain one exact session continuation");
    };
    assert_eq!(continuation.logical_cycle_id(), "cycle-2");
    assert_eq!(continuation.source_session_id(), "current-session");
    assert_eq!(continuation.destination_session_id(), "recovery-session");
    assert!(!project_root.join(".xavi").exists());
    assert!(!project_root.join(".codex").exists());
    drop(history);

    let evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&canonical).unwrap(),
    );
    let user_request = evidence.replay_cycle("cycle-2").unwrap();
    let request_accepted = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "cycle-2-request-accepted".to_owned(),
            cycle_id: "cycle-2".to_owned(),
            source_ref: "test:cycle-2-request-accepted".to_owned(),
            stage: CanonicalStage::UserRequest,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::OrchestraJudgment,
            captured_at: "unix-nanos:5".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", "recovery-session").unwrap(),
                ProvenanceRef::known("runtime_turn_ref", "recovery-turn").unwrap(),
                ProvenanceRef::known("logical_agent_id", "orchestra").unwrap(),
                ProvenanceRef::Unavailable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec![ody_application::services::control_boundary_service::resolve_settled_control_suffix(&records).unwrap()
                .semantic_subject().source().record_id().to_owned()],
        },
        b"request accepted after recovery".to_vec(),
    )
    .unwrap();
    evidence
        .append_judgment(
            user_request,
            2,
            request_accepted,
            JudgmentKind::RequestAccepted,
            "request accepted after recovery",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .unwrap();

    let orchestra_plan = evidence.replay_cycle("cycle-2").unwrap();
    let plan = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "cycle-2-orchestra-plan".to_owned(),
            cycle_id: "cycle-2".to_owned(),
            source_ref: "test:cycle-2-orchestra-plan".to_owned(),
            stage: CanonicalStage::OrchestraPlan,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::OrchestraPlan,
            captured_at: "unix-nanos:6".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", "recovery-session").unwrap(),
                ProvenanceRef::known("runtime_turn_ref", "recovery-turn").unwrap(),
                ProvenanceRef::known("logical_agent_id", "orchestra").unwrap(),
                ProvenanceRef::Unavailable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec!["cycle-2-request-accepted".to_owned()],
        },
        DelegatedPlanAuthority::new("recovered cycle plan", "revision-1").unwrap().encode(),
    )
    .unwrap();
    evidence.append_source(orchestra_plan, 3, plan).unwrap();

    let plan_ready = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "cycle-2-plan-ready".to_owned(),
            cycle_id: "cycle-2".to_owned(),
            source_ref: "test:cycle-2-plan-ready".to_owned(),
            stage: CanonicalStage::OrchestraPlan,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::OrchestraJudgment,
            captured_at: "unix-nanos:7".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", "recovery-session").unwrap(),
                ProvenanceRef::known("runtime_turn_ref", "recovery-turn").unwrap(),
                ProvenanceRef::known("logical_agent_id", "orchestra").unwrap(),
                ProvenanceRef::Unavailable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec!["cycle-2-orchestra-plan".to_owned()],
        },
        b"plan ready for approval".to_vec(),
    )
    .unwrap();
    evidence
        .append_judgment(
            orchestra_plan,
            4,
            plan_ready,
            JudgmentKind::PlanReadyForApproval,
            "plan ready for approval",
            NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            },
        )
        .unwrap();
    assert!(matches!(
        evidence.replay_cycle("cycle-2").unwrap().view(),
        CycleStateView::Waiting {
            reason: WaitReason::UserApproval,
            resume_at: CanonicalStage::UserApproval,
            ..
        }
    ));
    drop(evidence);

    let canonical_before_stop = fs::read(&canonical).unwrap();
    let history_before_stop = fs::read(&history_path).unwrap();
    let stop = CodexHookInput::parse(
        br#"{"session_id":"recovery-session","turn_id":"recovery-turn","hook_event_name":"Stop","stop_hook_active":false}"#,
    )
    .unwrap();
    assert_eq!(
        route_stop_boundary(
            &stop,
            &canonical,
            Some("cycle-2"),
            Some(&RootContext {
                cycle_id: "cycle-2",
                bootstrap_root: bootstrap_root.to_str().unwrap(),
                project_root: project_root.to_str().unwrap(),
                logical_id: "orchestra",
            }),
        )
        .unwrap(),
        CodexHookResponse::Continue,
    );
    assert_eq!(fs::read(&canonical).unwrap(), canonical_before_stop);
    assert_eq!(fs::read(&history_path).unwrap(), history_before_stop);

    let canonical_before_replay = fs::read(&canonical).unwrap();
    let history_before_replay = fs::read(&history_path).unwrap();
    let mut replay_input = recovery_raw;
    let mut replay_output = Vec::new();
    with_test_hook_executable(&executable, || {
        run_with_io(
            &[
                "handle-project".to_owned(),
                "--repo-root".to_owned(),
                bootstrap_root.to_str().unwrap().to_owned(),
                "--installation-id".to_owned(),
                INSTALLATION_ID.to_owned(),
            ],
            &mut replay_input,
            &mut replay_output,
        )
    })
    .unwrap();
    assert!(std::str::from_utf8(&replay_output).unwrap().contains("xavi.next_operation.v1"));
    assert_eq!(fs::read(&canonical).unwrap(), canonical_before_replay);
    assert_eq!(fs::read(&history_path).unwrap(), history_before_replay);
}

#[test]
#[allow(clippy::too_many_lines)]
fn new_session_recovery_rebinds_waiting_cycle_before_stage3_plan_decision() {
    const INSTALLATION_ID: &str =
        "7171717171717171717171717171717171717171717171717171717171717171";
    const DIRECT_INSTALLATION_ID: &str =
        "7272727272727272727272727272727272727272727272727272727272727272";
    const PREPARED_INSTALLATION_ID: &str =
        "7373737373737373737373737373737373737373737373737373737373737373";
    const CLARIFICATION_INSTALLATION_ID: &str =
        "7474747474747474747474747474747474747474747474747474747474747474";

    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "notice-then-recovery",
        INSTALLATION_ID,
        RecoveryFixtureState::UserApproval,
    );
    let manager = ProjectCodexHookManager::new(&fixture.bootstrap_root).unwrap();
    let association_before = manager.resolve_installed_association(INSTALLATION_ID).unwrap();
    let history_path = fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    let evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
    );
    let records_before = evidence.read_cycle("cycle-1").unwrap();
    let state_before = evidence.replay_cycle("cycle-1").unwrap();
    let attempt_before = state_before.attempt();
    let authority_rows_before = records_before
        .iter()
        .filter(|record| {
            matches!(
                record.action(),
                Some(PersistedCycleAction::Control(action))
                    if action.kind() == PersistedControlKind::CycleAuthority
            )
        })
        .count();
    let history_before = fs::read(&history_path).unwrap();
    let history = ProjectHistoryStoreFactory::new().open_read_only(&history_path).unwrap();
    let project_id = history.read_project_ids().unwrap().pop().unwrap();
    assert!(history.read_lifecycle(&project_id).unwrap().continuations().is_empty());
    drop(history);

    let same_root_pair_recovery = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-old",
        "turn_id": "turn-old",
        "hook_event_name": "UserPromptSubmit",
        "prompt": FORMAL_CYCLE_RECOVERY_MARKER,
    }))
    .unwrap();
    let same_root_pair_output = run_waiting_recovery_prompt(&fixture, &same_root_pair_recovery);
    assert!(
        std::str::from_utf8(&same_root_pair_output).unwrap().contains("\"decision\":\"block\"")
    );
    assert_eq!(
        CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
        )
        .read_cycle("cycle-1")
        .unwrap(),
        records_before
    );
    assert_eq!(fs::read(&history_path).unwrap(), history_before);
    assert_eq!(manager.resolve_installed_association(INSTALLATION_ID).unwrap(), association_before);

    let early_continue = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-new",
        "turn_id": "turn-continue-before-recovery",
        "hook_event_name": "UserPromptSubmit",
        "prompt": format!("{FORMAL_CYCLE_PLAN_DECISION_MARKER} 승인"),
    }))
    .unwrap();
    let early_continue_output = run_waiting_recovery_prompt(&fixture, &early_continue);
    let early_continue_output = std::str::from_utf8(&early_continue_output).unwrap();
    assert!(early_continue_output.contains("\"decision\":\"block\""));
    assert!(!early_continue_output.contains("xavi.recovery_notice.v1"));
    assert_eq!(
        CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
        )
        .read_cycle("cycle-1")
        .unwrap(),
        records_before
    );
    assert_eq!(fs::read(&history_path).unwrap(), history_before);
    assert_eq!(manager.resolve_installed_association(INSTALLATION_ID).unwrap(), association_before);

    let recovery = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-new",
        "turn_id": "turn-recovery",
        "hook_event_name": "UserPromptSubmit",
        "prompt": format!("이전 작업을 {FORMAL_CYCLE_RECOVERY_MARKER} 이어갑니다"),
    }))
    .unwrap();
    let recovery_output = run_waiting_recovery_prompt(&fixture, &recovery);
    let recovery_output = std::str::from_utf8(&recovery_output).unwrap();
    assert!(recovery_output.contains("xavi.next_operation.v1"));
    assert!(recovery_output.contains("SubmitPlanDecision"));

    let recovered_evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
    );
    let recovered_records = recovered_evidence.read_cycle("cycle-1").unwrap();
    assert_eq!(recovered_records.len(), records_before.len() + 1);
    let recovery_record = recovered_records.last().unwrap();
    assert!(recovery_record.action().is_none());
    assert_eq!(recovery_record.source().stage(), CanonicalStage::UserApproval);
    assert_eq!(recovery_record.source().payload(), recovery.as_slice());
    assert_eq!(recovery_record.before_state(), recovery_record.after_state());
    assert_eq!(recovery_record.before_state(), records_before.last().unwrap().after_state());
    let recovered_state = recovered_evidence.replay_cycle("cycle-1").unwrap();
    assert_eq!(recovered_state, state_before);
    assert_eq!(recovered_state.attempt(), attempt_before);
    let recovered_authority =
        ControlBoundaryService::new(recovered_evidence).recovery_authority("cycle-1").unwrap();
    assert_eq!(recovered_authority.runtime_session_id(), "session-new");
    assert_eq!(recovered_authority.repository_root(), fixture.project_root.to_str().unwrap());
    assert_eq!(
        recovered_records
            .iter()
            .filter(|record| {
                matches!(
                    record.action(),
                    Some(PersistedCycleAction::Control(action))
                        if action.kind() == PersistedControlKind::CycleAuthority
                )
            })
            .count(),
        authority_rows_before
    );
    let next = NextOperationService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    assert_eq!(next.operation(), Some(NextOperation::SubmitPlanDecision));
    let history = ProjectHistoryStoreFactory::new().open_read_only(&history_path).unwrap();
    let lifecycle = history.read_lifecycle(&project_id).unwrap();
    let [continuation] = lifecycle.continuations() else {
        panic!("waiting recovery should create one exact history continuation");
    };
    assert_eq!(continuation.source_session_id(), "session-old");
    assert_eq!(continuation.destination_session_id(), "session-new");
    drop(history);
    assert_eq!(manager.resolve_installed_association(INSTALLATION_ID).unwrap(), association_before);

    let recovered_history = fs::read(&history_path).unwrap();
    let replay_output = run_waiting_recovery_prompt(&fixture, &recovery);
    assert!(std::str::from_utf8(&replay_output).unwrap().contains("SubmitPlanDecision"));
    assert_eq!(
        CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
        )
        .read_cycle("cycle-1")
        .unwrap(),
        recovered_records
    );
    assert_eq!(fs::read(&history_path).unwrap(), recovered_history);
    assert_eq!(manager.resolve_installed_association(INSTALLATION_ID).unwrap(), association_before);

    let plan_decision = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-new",
        "turn_id": "turn-plan-decision",
        "hook_event_name": "UserPromptSubmit",
        "prompt": format!("{FORMAL_CYCLE_PLAN_DECISION_MARKER} 승인"),
    }))
    .unwrap();
    let plan_decision_output = run_waiting_recovery_prompt(&fixture, &plan_decision);
    assert!(std::str::from_utf8(&plan_decision_output).unwrap().contains("SubmitPlanDecision"));
    let captured_evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
    );
    let captured_records = captured_evidence.read_cycle("cycle-1").unwrap();
    assert_eq!(captured_records.len(), recovered_records.len() + 1);
    let captured = captured_records.last().unwrap();
    assert!(captured.action().is_none());
    assert_eq!(captured.source().stage(), CanonicalStage::UserApproval);
    assert_eq!(captured.source().related_source_record_ids().len(), 2);
    assert_eq!(
        captured_records[records_before.len()].source().record_id(),
        recovery_record.source().record_id()
    );
    assert_eq!(
        captured_records[records_before.len()].source().related_source_record_ids().len(),
        1
    );
    assert_eq!(captured_evidence.replay_cycle("cycle-1").unwrap(), state_before);
    assert_eq!(fs::read(&history_path).unwrap(), recovered_history);
    assert_eq!(manager.resolve_installed_association(INSTALLATION_ID).unwrap(), association_before);

    let [wait_id, plan_id] = captured.source().related_source_record_ids() else {
        panic!("captured Stage 3 decision must reference its exact wait and plan");
    };
    let approval_source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "cycle-1-plan-approval".to_owned(),
            cycle_id: "cycle-1".to_owned(),
            source_ref: "test:cycle-1-plan-approval".to_owned(),
            stage: CanonicalStage::UserApproval,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserApproval,
            captured_at: captured.source().captured_at().to_owned(),
            runtime: captured.source().runtime().clone(),
            related_source_record_ids: vec![
                wait_id.to_owned(),
                plan_id.to_owned(),
                captured.source().record_id().to_owned(),
            ],
        },
        captured.source().payload().to_vec(),
    )
    .unwrap();
    let approval = ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&fixture.canonical).unwrap(),
    ))
    .resume_approval(
        "cycle-1",
        approval_source,
        &PlanAuthorityLink::new(plan_id.as_str(), "revision-1", "waiting recovery approved scope")
            .unwrap(),
    )
    .unwrap();
    let approval_state = approval.next_state();
    assert!(matches!(
        approval_state.view(),
        CycleStateView::Active(attempt)
            if attempt.stage() == CanonicalStage::UserApproval
    ));
    let approved_evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
    );
    let approved_records = approved_evidence.read_cycle("cycle-1").unwrap();
    assert_eq!(approved_records.len(), captured_records.len() + 1);
    let approval_record = approved_records.last().unwrap();
    assert_eq!(
        approval_record.source().related_source_record_ids(),
        [wait_id.to_owned(), plan_id.to_owned(), captured.source().record_id().to_owned(),]
    );
    assert!(matches!(
        approval_record.action(),
        Some(PersistedCycleAction::WaitResume(resume))
            if resume.reason() == WaitReason::UserApproval
    ));
    assert_eq!(approved_evidence.replay_cycle("cycle-1").unwrap(), approval_state);
    assert_eq!(fs::read(&history_path).unwrap(), recovered_history);
    assert_eq!(manager.resolve_installed_association(INSTALLATION_ID).unwrap(), association_before);

    let prepared = seed_recovery_fixture(
        &directory.0,
        "prepared-only-recovery",
        PREPARED_INSTALLATION_ID,
        RecoveryFixtureState::Prepared,
    );
    let prepared_manager = ProjectCodexHookManager::new(&prepared.bootstrap_root).unwrap();
    let prepared_association =
        prepared_manager.resolve_installed_association(PREPARED_INSTALLATION_ID).unwrap();
    let prepared_history_path = prepared.bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    assert!(!prepared_history_path.exists());
    let prepared_records = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&prepared.canonical).unwrap(),
    )
    .read_cycle("cycle-1")
    .unwrap();
    assert!(prepared_records.is_empty());
    let prepared_recovery = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-prepared",
        "turn_id": "turn-prepared-recovery",
        "hook_event_name": "UserPromptSubmit",
        "prompt": FORMAL_CYCLE_RECOVERY_MARKER,
    }))
    .unwrap();
    let prepared_output = run_waiting_recovery_prompt(&prepared, &prepared_recovery);
    assert!(std::str::from_utf8(&prepared_output).unwrap().contains("\"decision\":\"block\""));
    assert_eq!(
        CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory::new().open_read_only(&prepared.canonical).unwrap(),
        )
        .read_cycle("cycle-1")
        .unwrap(),
        prepared_records
    );
    assert!(!prepared_history_path.exists());
    assert_eq!(
        prepared_manager.resolve_installed_association(PREPARED_INSTALLATION_ID).unwrap(),
        prepared_association
    );

    let direct = seed_recovery_fixture(
        &directory.0,
        "direct-first-recovery",
        DIRECT_INSTALLATION_ID,
        RecoveryFixtureState::UserApproval,
    );
    let direct_evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&direct.canonical).unwrap(),
    );
    let direct_records_before = direct_evidence.read_cycle("cycle-1").unwrap();
    let direct_state_before = direct_evidence.replay_cycle("cycle-1").unwrap();
    let direct_recovery = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-direct",
        "turn_id": "turn-direct-recovery",
        "hook_event_name": "UserPromptSubmit",
        "prompt": FORMAL_CYCLE_RECOVERY_MARKER,
    }))
    .unwrap();
    let direct_output = run_waiting_recovery_prompt(&direct, &direct_recovery);
    assert!(std::str::from_utf8(&direct_output).unwrap().contains("SubmitPlanDecision"));
    let direct_evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&direct.canonical).unwrap(),
    );
    let direct_records = direct_evidence.read_cycle("cycle-1").unwrap();
    assert_eq!(direct_records.len(), direct_records_before.len() + 1);
    assert!(direct_records.last().unwrap().action().is_none());
    assert_eq!(direct_evidence.replay_cycle("cycle-1").unwrap(), direct_state_before);
    assert_eq!(
        ControlBoundaryService::new(direct_evidence)
            .recovery_authority("cycle-1")
            .unwrap()
            .runtime_session_id(),
        "session-direct"
    );
    let direct_history_path = direct.bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    let direct_history =
        ProjectHistoryStoreFactory::new().open_read_only(&direct_history_path).unwrap();
    let direct_project_id = direct_history.read_project_ids().unwrap().pop().unwrap();
    assert_eq!(direct_history.read_lifecycle(&direct_project_id).unwrap().continuations().len(), 1);

    let clarification = seed_recovery_fixture(
        &directory.0,
        "clarification-recovery",
        CLARIFICATION_INSTALLATION_ID,
        RecoveryFixtureState::UserClarification,
    );
    let clarification_evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&clarification.canonical).unwrap(),
    );
    let clarification_records_before = clarification_evidence.read_cycle("cycle-1").unwrap();
    let clarification_wait_id =
        clarification_records_before.last().unwrap().source().record_id().to_owned();
    let clarification_state_before = clarification_evidence.replay_cycle("cycle-1").unwrap();
    assert!(matches!(
        clarification_state_before.view(),
        CycleStateView::Waiting {
            reason: WaitReason::UserClarification,
            resume_at: CanonicalStage::UserRequest,
            ..
        }
    ));
    let clarification_recovery = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-clarification-new",
        "turn_id": "turn-clarification-recovery",
        "hook_event_name": "UserPromptSubmit",
        "prompt": FORMAL_CYCLE_RECOVERY_MARKER,
    }))
    .unwrap();
    let clarification_output = run_waiting_recovery_prompt(&clarification, &clarification_recovery);
    assert!(std::str::from_utf8(&clarification_output).unwrap().contains("xavi.next_operation.v1"));
    let clarification_evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&clarification.canonical).unwrap(),
    );
    let clarification_records = clarification_evidence.read_cycle("cycle-1").unwrap();
    assert_eq!(clarification_records.len(), clarification_records_before.len() + 1);
    let clarification_recovery_record = clarification_records.last().unwrap();
    assert!(clarification_recovery_record.action().is_none());
    assert_eq!(clarification_recovery_record.source().stage(), CanonicalStage::UserRequest);
    assert_eq!(clarification_recovery_record.source().payload(), clarification_recovery.as_slice());
    assert_eq!(
        clarification_recovery_record.before_state(),
        clarification_recovery_record.after_state()
    );
    assert_eq!(clarification_evidence.replay_cycle("cycle-1").unwrap(), clarification_state_before);
    assert!(!matches!(
        clarification_recovery_record.action(),
        Some(PersistedCycleAction::WaitResume(_))
    ));
    assert_eq!(
        ControlBoundaryService::new(clarification_evidence)
            .recovery_authority("cycle-1")
            .unwrap()
            .runtime_session_id(),
        "session-clarification-new"
    );

    let clarification_answer_raw = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-clarification-new",
        "turn_id": "turn-clarification-answer",
        "hook_event_name": "UserPromptSubmit",
        "prompt": "요청 범위는 현재 계획에 적힌 파일들로 한정합니다.",
    }))
    .unwrap();
    let clarification_answer = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "cycle-1-clarification-answer".to_owned(),
            cycle_id: "cycle-1".to_owned(),
            source_ref: "test:cycle-1-clarification-answer".to_owned(),
            stage: CanonicalStage::UserRequest,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: "unix-nanos:clarification-answer".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", "session-clarification-new").unwrap(),
                ProvenanceRef::known("runtime_turn_ref", "turn-clarification-answer").unwrap(),
                ProvenanceRef::known("logical_agent_id", "xavi-user").unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec![clarification_wait_id.clone()],
        },
        clarification_answer_raw.clone(),
    )
    .unwrap();
    let clarification_resume = ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&clarification.canonical).unwrap(),
    ))
    .resume_clarification("cycle-1", clarification_answer)
    .unwrap();
    let clarification_active = clarification_resume.next_state();
    assert!(matches!(
        clarification_active.view(),
        CycleStateView::Active(attempt)
            if attempt.stage() == CanonicalStage::UserRequest
    ));
    let clarification_resumed_evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&clarification.canonical).unwrap(),
    );
    let clarification_resumed_records =
        clarification_resumed_evidence.read_cycle("cycle-1").unwrap();
    assert_eq!(clarification_resumed_records.len(), clarification_records.len() + 1);
    let clarification_resume_record = clarification_resumed_records.last().unwrap();
    assert_eq!(
        clarification_resume_record.source().related_source_record_ids(),
        [clarification_wait_id]
    );
    assert_eq!(clarification_resume_record.source().payload(), clarification_answer_raw.as_slice());
    assert!(matches!(
        clarification_resume_record.action(),
        Some(PersistedCycleAction::WaitResume(resume))
            if resume.reason() == WaitReason::UserClarification
    ));
    assert_eq!(
        clarification_resumed_evidence.replay_cycle("cycle-1").unwrap(),
        clarification_active
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn exact_cross_session_prompt_replay_recovers_missing_history_continuation() {
    let directory = TestDirectory::new();
    let repository = directory.repository();
    let canonical = repository.join(".xavi/cycles/cycle-1/canonical.sqlite3");
    drop(CanonicalEvidenceStoreFactory::new().create_new(&canonical).unwrap());
    let repository_text = repository.to_str().unwrap();
    let origin_raw = r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"UserPromptSubmit","prompt":"작업_시작) origin"}"#
        .as_bytes();
    let origin_input = CodexHookInput::parse(origin_raw).unwrap();
    let authority = RecoveryAuthority::new(repository_text, "session-1", "root-agent").unwrap();
    let origin = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "cycle-1-user-request".to_owned(),
            cycle_id: "cycle-1".to_owned(),
            source_ref: "test:user-prompt".to_owned(),
            stage: CanonicalStage::UserRequest,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: "unix-nanos:1".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", "session-1").unwrap(),
                ProvenanceRef::known("runtime_turn_ref", "turn-1").unwrap(),
                ProvenanceRef::known("logical_agent_id", "xavi-user").unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: Vec::new(),
        },
        origin_raw.to_vec(),
    )
    .unwrap();
    ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&canonical).unwrap(),
    ))
    .append_request("cycle-1", &origin, &authority)
    .unwrap();
    let root = RootContext {
        cycle_id: "cycle-1",
        bootstrap_root: repository_text,
        project_root: repository_text,
        logical_id: "root-agent",
    };
    assert!(reconcile_exact_formal_prompt_replay(&origin_input, &canonical, &root).unwrap());

    let canonical_service = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&canonical).unwrap(),
    );
    let state = canonical_service.replay_cycle("cycle-1").unwrap();
    let attempt = state.attempt().unwrap();
    let destination_raw = r#"{"session_id":"session-2","turn_id":"turn-2","hook_event_name":"UserPromptSubmit","prompt":"작업_계속) continue"}"#
        .as_bytes();
    let destination_input = CodexHookInput::parse(destination_raw).unwrap();
    let destination_hash = Sha256Digest::of_payload(destination_raw);
    let destination = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: format!("cycle-1-codex-runtime-handoff-{destination_hash}"),
            cycle_id: "cycle-1".to_owned(),
            source_ref: "test:next-session".to_owned(),
            stage: attempt.stage(),
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: "unix-nanos:2".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", "session-2").unwrap(),
                ProvenanceRef::known("runtime_turn_ref", "turn-2").unwrap(),
                ProvenanceRef::known("logical_agent_id", "xavi-user").unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec![origin.record_id().to_owned()],
        },
        destination_raw.to_vec(),
    )
    .unwrap();
    canonical_service.append_source(state, 1, destination.clone()).unwrap();
    let recovery_judgment = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "cycle-1-post-handoff-recovery".to_owned(),
            cycle_id: "cycle-1".to_owned(),
            source_ref: "test:post-handoff-recovery".to_owned(),
            stage: attempt.stage(),
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::OrchestraJudgment,
            captured_at: "unix-nanos:3".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", "session-2").unwrap(),
                ProvenanceRef::known("runtime_turn_ref", "turn-3").unwrap(),
                ProvenanceRef::known("logical_agent_id", "root-agent").unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec![destination.record_id().to_owned()],
        },
        b"request accepted after handoff".to_vec(),
    )
    .unwrap();
    canonical_service
        .append_judgment(
            state,
            2,
            recovery_judgment,
            JudgmentKind::RequestAccepted,
            "request accepted",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .unwrap();
    drop(canonical_service);
    assert!(exact_runtime_handoff_replay(&destination_input, &canonical, "cycle-1").unwrap());

    let history = repository.join(".xavi/bootstrap_history.sqlite3");
    let before = fs::read(&history).unwrap();
    assert!(reconcile_exact_formal_prompt_replay(&destination_input, &canonical, &root).unwrap());
    assert_ne!(fs::read(&history).unwrap(), before);
    let reader = ProjectHistoryStoreFactory::new().open_read_only(&history).unwrap();
    let project_id = reader.read_project_ids().unwrap().pop().unwrap();
    let lifecycle = reader.read_lifecycle(&project_id).unwrap();
    assert_eq!(lifecycle.state().formal_sessions().len(), 2);
    assert_eq!(lifecycle.state().segments().len(), 2);
    drop(reader);
    let recovered = fs::read(&history).unwrap();
    assert!(reconcile_exact_formal_prompt_replay(&destination_input, &canonical, &root).unwrap());
    assert_eq!(fs::read(&history).unwrap(), recovered);
}

#[test]
#[allow(clippy::too_many_lines)]
fn stored_legacy_start_replays_while_new_handoffs_require_exact_recovery() {
    let directory = TestDirectory::new();
    let repository = directory.repository();
    let repository_text = repository.to_str().unwrap();
    let canonical = repository.join(".xavi/cycles/cycle-1/canonical.sqlite3");
    drop(CanonicalEvidenceStoreFactory::new().create_new(&canonical).unwrap());
    let origin_raw = r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"UserPromptSubmit","prompt":"작업_시작) origin"}"#
        .as_bytes();
    let origin_input = CodexHookInput::parse(origin_raw).unwrap();
    let origin = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "cycle-1-user-request".to_owned(),
            cycle_id: "cycle-1".to_owned(),
            source_ref: "test:user-prompt".to_owned(),
            stage: CanonicalStage::UserRequest,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: "unix-nanos:1".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", "session-1").unwrap(),
                ProvenanceRef::known("runtime_turn_ref", "turn-1").unwrap(),
                ProvenanceRef::known("logical_agent_id", "xavi-user").unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: Vec::new(),
        },
        origin_raw.to_vec(),
    )
    .unwrap();
    let original_authority =
        RecoveryAuthority::new(repository_text, "session-1", "root-agent").unwrap();
    ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&canonical).unwrap(),
    ))
    .append_request("cycle-1", &origin, &original_authority)
    .unwrap();
    let root = RootContext {
        cycle_id: "cycle-1",
        bootstrap_root: repository_text,
        project_root: repository_text,
        logical_id: "root-agent",
    };
    assert!(reconcile_exact_formal_prompt_replay(&origin_input, &canonical, &root).unwrap());

    let evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&canonical).unwrap(),
    );
    let state = evidence.replay_cycle("cycle-1").unwrap();
    let stage = state.attempt().unwrap().stage();
    let legacy_raw = r#"{"session_id":"session-2","turn_id":"turn-2","hook_event_name":"UserPromptSubmit","prompt":"작업_시작) legacy continuation"}"#
        .as_bytes();
    let legacy_input = CodexHookInput::parse(legacy_raw).unwrap();
    let legacy = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "cycle-1-legacy-start-continuation".to_owned(),
            cycle_id: "cycle-1".to_owned(),
            source_ref: "test:legacy-start-continuation".to_owned(),
            stage,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: "unix-nanos:2".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", "session-2").unwrap(),
                ProvenanceRef::known("runtime_turn_ref", "turn-2").unwrap(),
                ProvenanceRef::known("logical_agent_id", "xavi-user").unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec![origin.record_id().to_owned()],
        },
        legacy_raw.to_vec(),
    )
    .unwrap();
    evidence.append_source(state, 1, legacy.clone()).unwrap();
    drop(evidence);

    let records = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&canonical).unwrap(),
    )
    .read_cycle("cycle-1")
    .unwrap();
    assert!(stored_source_is_formal_turn(&records, 1));
    assert_eq!(records[1].source().payload(), legacy_raw);
    assert!(reconcile_exact_formal_prompt_replay(&legacy_input, &canonical, &root).unwrap());
    let legacy_authority =
        RecoveryAuthority::new(repository_text, "session-2", "root-agent").unwrap();
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&canonical).unwrap(),
    ));
    assert_eq!(control.recovery_authority("cycle-1").unwrap(), legacy_authority);

    let rejected_start_raw = r#"{"session_id":"session-3","turn_id":"turn-3","hook_event_name":"UserPromptSubmit","prompt":"작업_시작) new continuation denied"}"#
        .as_bytes();
    let rejected_start = formal_handoff_source(
        "cycle-1-new-start-denied",
        stage,
        "session-3",
        "turn-3",
        legacy.record_id(),
        rejected_start_raw,
    );
    let new_authority = RecoveryAuthority::new(repository_text, "session-3", "root-agent").unwrap();
    assert!(control.append_runtime_handoff("cycle-1", &rejected_start, &new_authority).is_err());
    assert_eq!(
        CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory::new().open_read_only(&canonical).unwrap(),
        )
        .read_cycle("cycle-1")
        .unwrap()
        .len(),
        2
    );

    let rejected_plan_decision_raw = r#"{"session_id":"session-3","turn_id":"turn-4","hook_event_name":"UserPromptSubmit","prompt":"작업_계속) new handoff denied"}"#
        .as_bytes();
    let rejected_plan_decision = formal_handoff_source(
        "cycle-1-new-plan-decision-denied",
        stage,
        "session-3",
        "turn-4",
        legacy.record_id(),
        rejected_plan_decision_raw,
    );
    assert!(
        control.append_runtime_handoff("cycle-1", &rejected_plan_decision, &new_authority).is_err()
    );

    let decorated_recovery_raw = r#"{"session_id":"session-3","turn_id":"turn-5","hook_event_name":"UserPromptSubmit","prompt":"작업_복구) 설명 작업_계속)"}"#
        .as_bytes();
    let decorated_recovery = formal_handoff_source(
        "cycle-1-decorated-recovery-denied",
        stage,
        "session-3",
        "turn-5",
        legacy.record_id(),
        decorated_recovery_raw,
    );
    assert!(
        control.append_runtime_handoff("cycle-1", &decorated_recovery, &new_authority).is_err()
    );

    let recovery_raw = r#"{"session_id":"session-3","turn_id":"turn-6","hook_event_name":"UserPromptSubmit","prompt":"이전 작업을 작업_복구) 이어갑니다"}"#
        .as_bytes();
    let recovery = formal_handoff_source(
        "cycle-1-new-recovery",
        stage,
        "session-3",
        "turn-6",
        legacy.record_id(),
        recovery_raw,
    );
    control.append_runtime_handoff("cycle-1", &recovery, &new_authority).unwrap();
    let records = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&canonical).unwrap(),
    )
    .read_cycle("cycle-1")
    .unwrap();
    assert_eq!(records.len(), 3);
    assert_eq!(records[1].source().payload(), legacy_raw);
    assert_eq!(records[2].source().payload(), recovery_raw);
    assert!(stored_source_is_formal_turn(&records, 2));
    assert_eq!(control.recovery_authority("cycle-1").unwrap(), new_authority);
}

#[test]
#[allow(clippy::too_many_lines)]
fn completed_interruption_stop_continues_without_terminal_history_mutation() {
    let directory = TestDirectory::new();
    let repository = directory.repository();
    let repository_text = repository.to_str().unwrap();
    let canonical = repository.join(".xavi/cycles/cycle-1/canonical.sqlite3");
    drop(CanonicalEvidenceStoreFactory::new().create_new(&canonical).unwrap());
    let authority = RecoveryAuthority::new(repository_text, "session-1", "root-agent").unwrap();
    let request = interrupted_stop_source(
        "request",
        CanonicalStage::UserRequest,
        "session-1",
        CanonicalRole::User,
        CanonicalSourceKind::UserBoundary,
        "turn-request",
        "xavi-user",
        &[],
        r#"{"session_id":"session-1","turn_id":"turn-request","hook_event_name":"UserPromptSubmit","prompt":"작업_시작) interruption fixture"}"#
            .as_bytes()
            .to_vec(),
    );
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&canonical).unwrap(),
    ));
    control.append_request("cycle-1", &request, &authority).unwrap();
    let interruption = interrupted_stop_source(
        "interruption",
        CanonicalStage::UserRequest,
        "session-1",
        CanonicalRole::User,
        CanonicalSourceKind::UserBoundary,
        "turn-interruption",
        "xavi-user",
        &["request"],
        b"exact interruption".to_vec(),
    );
    control.append_interruption("cycle-1", &interruption).unwrap();
    let handoff = interrupted_stop_source(
        "handoff",
        CanonicalStage::UserRequest,
        "session-1",
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraJudgment,
        "turn-root",
        "root-agent",
        &["interruption"],
        b"exact interrupted handoff".to_vec(),
    );
    let handoff =
        control.begin_interrupted_handoff("cycle-1", handoff, "interrupted handoff began").unwrap();
    let pending_state = handoff.transition().next_state();
    drop(control);

    let evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&canonical).unwrap(),
    );
    let records = evidence.read_cycle("cycle-1").unwrap();
    let previous = records.iter().find(|record| record.source().record_id() == "request").unwrap();
    let interruption =
        records.iter().find(|record| record.source().record_id() == "interruption").unwrap();
    let handoff = records.iter().find(|record| record.source().record_id() == "handoff").unwrap();
    let checkpoint = InterruptedHandoffEvidence::new(InterruptedHandoffEvidenceInput {
        repository_root: repository_text.to_owned(),
        cycle_id: "cycle-1".to_owned(),
        restart_pointer: format!("{}#cycle-1", canonical.display()),
        interrupted_stage: CanonicalStage::UserRequest,
        interrupted_attempt_sequence: pending_state.attempt().unwrap().sequence(),
        previous_order: previous.order(),
        previous_record_id: previous.source().record_id().to_owned(),
        previous_envelope_hash: previous.source().envelope_hash(),
        interruption_order: interruption.order(),
        interruption_record_id: interruption.source().record_id().to_owned(),
        interruption_envelope_hash: interruption.source().envelope_hash(),
        runtime_session_id: "session-1".to_owned(),
        user_turn_id: "turn-interruption".to_owned(),
        root_turn_id: "turn-root".to_owned(),
        root_logical_agent_id: "root-agent".to_owned(),
        handoff_order: handoff.order(),
        handoff_record_id: handoff.source().record_id().to_owned(),
        handoff_envelope_hash: handoff.source().envelope_hash(),
        completion_record_id: "handoff-complete".to_owned(),
    })
    .unwrap();
    let completion = interrupted_stop_source(
        "handoff-complete",
        CanonicalStage::UserRequest,
        "session-1",
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraJudgment,
        "turn-root",
        "root-agent",
        &["handoff"],
        checkpoint.encode(),
    );
    evidence
        .append_judgment(
            pending_state,
            handoff.order().get(),
            completion,
            JudgmentKind::InterruptedHandoffReady,
            "interrupted handoff completed",
            NextDecision::InterruptedHandoffComplete,
        )
        .unwrap();
    assert_eq!(
        evidence.replay_cycle("cycle-1").unwrap().view(),
        CycleStateView::InterruptedHandoffComplete
    );
    drop(evidence);

    let canonical_before = fs::read(&canonical).unwrap();
    let history = repository.join(".xavi/bootstrap_history.sqlite3");
    assert!(!history.exists());
    for stop_hook_active in [false, true] {
        let raw = serde_json::to_vec(&serde_json::json!({
            "session_id": "session-1", "turn_id": "turn-stop",
            "hook_event_name": "Stop", "stop_hook_active": stop_hook_active,
        }))
        .unwrap();
        let stop = CodexHookInput::parse(&raw).unwrap();
        let outcome = super::terminal::route_stop_boundary_with_outcome(
            &stop,
            &canonical,
            Some("cycle-1"),
            Some(&RootContext {
                cycle_id: "cycle-1",
                bootstrap_root: repository_text,
                project_root: repository_text,
                logical_id: "root-agent",
            }),
        )
        .unwrap();

        assert_eq!(outcome.release_authority(), None);
        assert_eq!(outcome.into_response(), CodexHookResponse::Continue);
        assert_eq!(fs::read(&canonical).unwrap(), canonical_before);
        assert!(!history.exists());
    }
}

#[allow(clippy::too_many_arguments)]
fn interrupted_stop_source(
    record_id: &str,
    stage: CanonicalStage,
    session_id: &str,
    role: CanonicalRole,
    kind: CanonicalSourceKind,
    turn_id: &str,
    logical_agent_id: &str,
    related: &[&str],
    payload: Vec<u8>,
) -> CanonicalSourceEnvelope {
    CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: record_id.to_owned(),
            cycle_id: "cycle-1".to_owned(),
            source_ref: format!("test:{record_id}"),
            stage,
            role,
            kind,
            captured_at: format!("unix-nanos:{record_id}"),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", session_id).unwrap(),
                ProvenanceRef::known("runtime_turn_ref", turn_id).unwrap(),
                ProvenanceRef::known("logical_agent_id", logical_agent_id).unwrap(),
                if role == CanonicalRole::User {
                    ProvenanceRef::NotApplicable
                } else {
                    ProvenanceRef::Unavailable
                },
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: related.iter().map(|value| (*value).to_owned()).collect(),
        },
        payload,
    )
    .unwrap()
}

struct WaitingRecoveryFixture {
    bootstrap_root: PathBuf,
    project_root: PathBuf,
    executable: PathBuf,
    canonical: PathBuf,
    installation_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage4RecoveryPhase {
    AwaitingInjection,
    DispatchReserved,
    DispatchPreObserved,
    RuntimeStartedAwaitingPost,
    EarlyStopReceivedAwaitingPost,
    DispatchPostObserved,
    RuntimeBound,
    ResultReceivedUnjudged,
}

impl Stage4RecoveryPhase {
    const ALL: [Self; 8] = [
        Self::DispatchReserved,
        Self::DispatchPreObserved,
        Self::RuntimeStartedAwaitingPost,
        Self::EarlyStopReceivedAwaitingPost,
        Self::DispatchPostObserved,
        Self::RuntimeBound,
        Self::AwaitingInjection,
        Self::ResultReceivedUnjudged,
    ];

    const fn slug(self) -> &'static str {
        match self {
            Self::AwaitingInjection => "awaiting-injection",
            Self::DispatchReserved => "dispatch-reserved",
            Self::DispatchPreObserved => "dispatch-pre-observed",
            Self::RuntimeStartedAwaitingPost => "runtime-started-awaiting-post",
            Self::EarlyStopReceivedAwaitingPost => "early-stop-received-awaiting-post",
            Self::DispatchPostObserved => "dispatch-post-observed",
            Self::RuntimeBound => "runtime-bound",
            Self::ResultReceivedUnjudged => "result-received-unjudged",
        }
    }

    const fn from_view(view: &DurableDelegatedLifecycleView) -> Self {
        match view {
            DurableDelegatedLifecycleView::AwaitingInjection(_) => Self::AwaitingInjection,
            DurableDelegatedLifecycleView::DispatchReserved(_) => Self::DispatchReserved,
            DurableDelegatedLifecycleView::DispatchPreObserved(_) => Self::DispatchPreObserved,
            DurableDelegatedLifecycleView::RuntimeStartedAwaitingPost(_) => {
                Self::RuntimeStartedAwaitingPost
            }
            DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(_) => {
                Self::EarlyStopReceivedAwaitingPost
            }
            DurableDelegatedLifecycleView::DispatchPostObserved(_) => Self::DispatchPostObserved,
            DurableDelegatedLifecycleView::RuntimeBound(_) => Self::RuntimeBound,
            DurableDelegatedLifecycleView::ResultReceivedUnjudged(_) => {
                Self::ResultReceivedUnjudged
            }
            DurableDelegatedLifecycleView::FollowupPending(_) => {
                panic!("initial-dispatch fixture does not seed a followup")
            }
        }
    }
}

fn c18_root_runtime() -> RuntimeProvenance {
    c18_root_runtime_for_turn("turn-stage4-owner")
}

fn c18_root_runtime_for_turn(turn_id: &str) -> RuntimeProvenance {
    RuntimeProvenance::new(
        ProvenanceRef::known("runtime_session_ref", "session-old").unwrap(),
        ProvenanceRef::known("runtime_turn_ref", turn_id).unwrap(),
        ProvenanceRef::known("logical_agent_id", "orchestra").unwrap(),
        ProvenanceRef::Unavailable,
        ProvenanceRef::NotApplicable,
    )
}

fn c18_stage4_tool_raw(phase: Stage4RecoveryPhase, hook_event_name: &str) -> Vec<u8> {
    c18_stage4_tool_raw_for_turn(phase, hook_event_name, "turn-stage4-owner")
}

fn c18_stage4_tool_raw_for_turn(
    phase: Stage4RecoveryPhase,
    hook_event_name: &str,
    turn_id: &str,
) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "session_id": "session-old",
        "turn_id": turn_id,
        "hook_event_name": hook_event_name,
        "tool_name": "spawn_agent",
        "tool_input": {
            "task_name": format!("c18_planning_{}", phase.slug().replace('-', "_")),
            "message": "C18-0 delegated recovery fixture",
        },
        "tool_response": {"agent_id": "019f8575-4b98-74a3-a569-8a2d8f89b28d"},
        "tool_use_id": format!("tool-{}", phase.slug()),
    }))
    .unwrap()
}

fn c18_subagent_raw(
    phase: Stage4RecoveryPhase,
    event: &str,
    last_assistant_message: Option<String>,
) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "session_id": "session-old",
        "turn_id": format!("turn-child-{}", phase.slug()),
        "hook_event_name": event,
        "agent_id": "019f8575-4b98-74a3-a569-8a2d8f89b28d",
        "agent_type": "default",
        "stop_hook_active": false,
        "last_assistant_message": last_assistant_message,
    }))
    .unwrap()
}

fn c18_snapshot(
    canonical: &Path,
) -> (Vec<ody_application::ports::canonical_evidence_store::StoredCanonicalSource>, CycleState) {
    let evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(canonical).unwrap(),
    );
    let records = evidence.read_cycle("cycle-1").unwrap();
    let state = evidence.replay_cycle("cycle-1").unwrap();
    (records, state)
}

fn c18_attempt(state: CycleState) -> u64 {
    let CycleStateView::Active(attempt) = state.view() else {
        panic!("C18-0 fixture must remain active");
    };
    assert!(
        attempt.stage() == CanonicalStage::ImplementationPlanning && attempt.sequence().get() > 0
    );
    attempt.sequence().get()
}

fn c18_continuation(fixture: &WaitingRecoveryFixture) -> (usize, String) {
    let history = ProjectHistoryStoreFactory::new()
        .open_read_only(&fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3"))
        .unwrap();
    let project_ids = history.read_project_ids().unwrap();
    let [project_id] = project_ids.as_slice() else { panic!("expected one project") };
    let lifecycle = history.read_lifecycle(project_id).unwrap();
    (lifecycle.continuations().len(), lifecycle.continuations()[0].reason().to_owned())
}

fn c21_history_shape(fixture: &WaitingRecoveryFixture) -> (usize, usize) {
    let history = ProjectHistoryStoreFactory::new()
        .open_read_only(&fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3"))
        .unwrap();
    let project_ids = history.read_project_ids().unwrap();
    let [project_id] = project_ids.as_slice() else { panic!("expected one project") };
    let lifecycle = history.read_lifecycle(project_id).unwrap();
    (lifecycle.state().segments().len(), lifecycle.continuations().len())
}

fn c21_recovery_authority(fixture: &WaitingRecoveryFixture) -> RecoveryAuthority {
    ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
    ))
    .recovery_authority("cycle-1")
    .unwrap()
}

struct C21A1InvariantSnapshot {
    records: Vec<StoredCanonicalSource>,
    state: CycleState,
    history: Vec<u8>,
    history_shape: (usize, usize),
    association: ProjectHookAssociation,
    authority: RecoveryAuthority,
}

impl C21A1InvariantSnapshot {
    fn capture(fixture: &WaitingRecoveryFixture) -> Self {
        let (records, state) = c18_snapshot(&fixture.canonical);
        Self {
            records,
            state,
            history: fs::read(fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3"))
                .unwrap(),
            history_shape: c21_history_shape(fixture),
            association: ProjectCodexHookManager::new(&fixture.bootstrap_root)
                .unwrap()
                .resolve_installed_association(&fixture.installation_id)
                .unwrap(),
            authority: c21_recovery_authority(fixture),
        }
    }

    fn assert_preserved(
        &self,
        fixture: &WaitingRecoveryFixture,
        expected_records: &[StoredCanonicalSource],
        expected_state: CycleState,
    ) {
        assert_eq!(c18_snapshot(&fixture.canonical), (expected_records.to_vec(), expected_state));
        assert_eq!(c21_recovery_authority(fixture), self.authority);
        assert_eq!(c21_history_shape(fixture), self.history_shape);
        assert_eq!(
            fs::read(fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3")).unwrap(),
            self.history
        );
        assert_eq!(
            ProjectCodexHookManager::new(&fixture.bootstrap_root)
                .unwrap()
                .resolve_installed_association(&fixture.installation_id)
                .unwrap(),
            self.association
        );
    }
}

fn c21_same_session_recovery_raw(turn_id: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "session_id": "session-old",
        "turn_id": turn_id,
        "hook_event_name": "UserPromptSubmit",
        "prompt": FORMAL_CYCLE_RECOVERY_MARKER,
    }))
    .unwrap()
}

fn c21_next_operation(output: &[u8]) -> serde_json::Value {
    let output: serde_json::Value = serde_json::from_slice(output).unwrap();
    let context = output
        .pointer("/hookSpecificOutput/additionalContext")
        .and_then(serde_json::Value::as_str)
        .unwrap();
    serde_json::from_str(context).unwrap()
}

fn c21_assert_ready_reserve(output: &[u8]) {
    let contract = c21_next_operation(output);
    assert_eq!(contract["schema"], "xavi.next_operation.v1");
    assert_eq!(contract["disposition"], "Ready");
    assert_eq!(contract["operation"], "ReserveDelegatedDispatch");
}

fn c21_report_close_source(
    record_id: impl Into<String>,
    stage: CanonicalStage,
    role: CanonicalRole,
    kind: CanonicalSourceKind,
    runtime: RuntimeProvenance,
    related_source_record_ids: Vec<String>,
    payload: Vec<u8>,
) -> CanonicalSourceEnvelope {
    let record_id = record_id.into();
    CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            source_ref: format!("test:{record_id}"),
            captured_at: format!("unix-nanos:{record_id}"),
            record_id,
            cycle_id: "cycle-1".to_owned(),
            stage,
            role,
            kind,
            runtime,
            related_source_record_ids,
        },
        payload,
    )
    .unwrap()
}

fn c21_report_close_child_runtime(
    logical_agent_id: &str,
    child_turn_id: &str,
    runtime_agent_id: &str,
) -> RuntimeProvenance {
    RuntimeProvenance::new(
        ProvenanceRef::known("runtime_session_ref", "session-old").unwrap(),
        ProvenanceRef::known("runtime_turn_ref", child_turn_id).unwrap(),
        ProvenanceRef::known("logical_agent_id", logical_agent_id).unwrap(),
        ProvenanceRef::known("runtime_agent_id", runtime_agent_id).unwrap(),
        ProvenanceRef::known("parent_logical_agent_id", "orchestra").unwrap(),
    )
}

#[allow(clippy::too_many_lines)]
fn seed_c21_report_close_fixture(parent: &Path) -> WaitingRecoveryFixture {
    seed_report_fixture_with_stage8_result(parent, None)
}

#[allow(clippy::too_many_lines)]
fn seed_report_fixture_with_stage8_result(
    parent: &Path,
    stage8_outcome: Option<&str>,
) -> WaitingRecoveryFixture {
    seed_report_fixture_until(parent, stage8_outcome, false, false)
}

fn seed_stage8_bound_fixture(parent: &Path) -> WaitingRecoveryFixture {
    seed_report_fixture_until(parent, None, true, false)
}

#[allow(clippy::too_many_lines)]
fn seed_report_fixture_until(
    parent: &Path,
    stage8_outcome: Option<&str>,
    stop_at_stage8_binding: bool,
    stop_before_stage8_dispatch: bool,
) -> WaitingRecoveryFixture {
    seed_report_fixture_until_with_code(parent, stage8_outcome, stop_at_stage8_binding, stop_before_stage8_dispatch, 0)
}

fn seed_report_fixture_until_with_code(parent: &Path, stage8_outcome: Option<&str>,
    stop_at_stage8_binding: bool, stop_before_stage8_dispatch: bool, code_mode: u8,
) -> WaitingRecoveryFixture {
    seed_report_fixture_with_start_order(parent, stage8_outcome, stop_at_stage8_binding,
        stop_before_stage8_dispatch, code_mode, None)
}

fn seed_report_fixture_with_start_order(parent: &Path, stage8_outcome: Option<&str>,
    stop_at_stage8_binding: bool, stop_before_stage8_dispatch: bool, code_mode: u8,
    early_start_stage: Option<CanonicalStage>,
) -> WaitingRecoveryFixture {
    let fixture =
        seed_stage4_recovery_fixture(parent, Stage4RecoveryPhase::AwaitingInjection, None);
    let (records, mut state) = c18_snapshot(&fixture.canonical);
    let mut order = records.len() as u64;
    let mut previous_judgment_record_id = records.last().unwrap().source().record_id().to_owned();
    let mut stage6_review = None::<(NonZeroU64, CanonicalSourceEnvelope, String)>;
    let delegated = DelegatedLifecycleService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&fixture.canonical).unwrap(),
    );

    for stage_number in 4_u8..=8 {
        let attempt = state.attempt().expect("C21 ReportClose seed must remain active");
        let stage = attempt.stage();
        assert_eq!(stage.number(), stage_number);
        if stage == CanonicalStage::Verification && stop_before_stage8_dispatch {
            return fixture;
        }
        let role = match stage {
            CanonicalStage::ImplementationPlanning => CanonicalRole::Planning,
            CanonicalStage::Implementation | CanonicalStage::Correction => CanonicalRole::Codegen,
            CanonicalStage::Review => CanonicalRole::Review,
            CanonicalStage::Verification => CanonicalRole::Test,
            _ => panic!("C21 ReportClose seed must cover only Stage 4 through Stage 8"),
        };
        let expected_output = match stage {
            CanonicalStage::ImplementationPlanning => "return the exact implementation plan",
            CanonicalStage::Implementation | CanonicalStage::Correction => {
                if code_mode>0 { ody_domain::canonical_delegation::STORED_STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT }
                else { STAGE_CODE_CHANGE_SET_OUTPUT_CONTRACT }
            }
            CanonicalStage::Review => STAGE_REVIEW_FINDING_SET_OUTPUT_CONTRACT,
            CanonicalStage::Verification => STAGE8_CHECK_MATRIX_OUTPUT_CONTRACT,
            _ => unreachable!(),
        };
        let stage_work_input = if stage == CanonicalStage::Correction {
            let (return_order, return_source, correlation_line) =
                stage6_review.as_ref().expect("Stage 7 seed requires the accepted Stage 6 review");
            let source_reference = ReportEvidenceReference::new(
                *return_order,
                return_source.record_id(),
                return_source.source_ref(),
                return_source.payload_hash(),
            )
            .unwrap();
            let review = decode_stage_review_finding_set_v1(
                Some(return_source.payload()),
                correlation_line,
                source_reference,
            )
            .unwrap();
            let correction_source =
                ResolvedStage7CorrectionSourceV1::from_stage6_review(NonZeroU64::MIN, &review);
            stage7_work_input_for_new_reservation(
                "preserve the accepted no-findings authority",
                &correction_source,
            )
            .unwrap()
        } else if stage == CanonicalStage::Verification {
            serde_json::json!({"verification_evidence_files":["execution/terminal.stdout", "execution/result.json"]})
                .to_string()
        } else {
            format!("C21 ReportClose seed Stage {stage_number} work")
        };
        let logical_agent_id = format!("c21_report_close_stage_{stage_number}");
        let child_turn_id = format!("turn-c21-report-close-child-{stage_number}");
        let runtime_agent_id = format!("019f8575-4b98-74a3-a569-8a2d8f89b2{stage_number:02}");
        let injection_id = format!("cycle-1-c21-report-close-injection-{stage_number}");
        let pre_id = format!("cycle-1-c21-report-close-pre-{stage_number}");
        let post_id = format!("cycle-1-c21-report-close-post-{stage_number}");
        let binding_id = format!("cycle-1-c21-report-close-binding-{stage_number}");
        let return_id = format!("cycle-1-c21-report-close-return-{stage_number}");
        let judgment_id = format!("cycle-1-c21-report-close-judgment-{stage_number}");
        let dispatch_id = format!("dispatch-c21-report-close-{stage_number}");
        let injection = CompleteDelegatedInjection::new_with_return_correlation(
            state,
            CompleteDelegatedInjectionInput {
                cycle_id: "cycle-1".to_owned(),
                dispatch_id: dispatch_id.clone(),
                target_role: role,
                logical_agent_id: logical_agent_id.clone(),
                expected_logical_parent_id: "orchestra".to_owned(),
                expected_runtime_session_id: "session-old".to_owned(),
                expected_runtime_turn_id: "turn-stage4-owner".to_owned(),
                purpose: format!("complete C21 ReportClose seed Stage {stage_number}"),
                relevant_context: "independent production-shaped C21-A1 prefix".to_owned(),
                work_information: "produce one exact accepted delegated result".to_owned(),
                expected_output: expected_output.to_owned(),
                approved_scope: "waiting recovery approved scope".to_owned(),
                approval_evidence_record_id: "cycle-1-c18-approval-awaiting-injection".to_owned(),
                orchestra_plan: "waiting recovery plan".to_owned(),
                orchestra_plan_revision: "revision-1".to_owned(),
                orchestra_plan_record_id: "cycle-1-orchestra-plan".to_owned(),
                stage_work_input,
                architecture_constraints: "preserve inward dependencies".to_owned(),
                existing_structure_constraints: "reuse canonical lifecycle services".to_owned(),
                cautions: "fail closed on exact-lineage mismatch".to_owned(),
                key_information: "seed only the direct ReportClose admission input".to_owned(),
                previous_judgment_record_id: previous_judgment_record_id.clone(),
                previous_next_decision: NextDecision::Enter(stage),
                report_contract: ReportInjectionContract::NotApplicable,
                success_criteria: "the exact typed result is accepted".to_owned(),
                stop_criteria: "stop on any invalid boundary".to_owned(),
            },
        )
        .unwrap();
        let injection_source = c21_report_close_source(
            injection_id.clone(),
            stage,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::InjectionBundle,
            c18_root_runtime(),
            injection.required_source_record_ids().into_iter().map(str::to_owned).collect(),
            injection.encode(),
        );
        order = delegated
            .reserve_dispatch(state, order, injection_source, injection.clone())
            .unwrap()
            .receipt()
            .order()
            .get();

        let review_id = format!("c21-report-close-initial-approval-{stage_number}");
        case15_review_initial(&fixture, &injection_id, &review_id, "Approve").unwrap();
        order += 1;

        let correlation = DelegatedDispatchCorrelation::new(
            dispatch_id,
            "session-old",
            "turn-stage4-owner",
            "spawn_agent",
            format!("tool-c21-report-close-{stage_number}"),
            &logical_agent_id,
            Sha256Digest::of_payload(format!("tool-input-{stage_number}").as_bytes()),
        )
        .unwrap();
        let pre_raw = format!("C21 ReportClose Stage {stage_number} selected Pre").into_bytes();
        let pre_boundary = DelegatedDispatchBoundary::pre_tool_use(
            correlation.clone(),
            Sha256Digest::of_payload(&pre_raw),
        );
        let pre_source = c21_report_close_source(
            pre_id.clone(),
            stage,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::RuntimeBoundary,
            c18_root_runtime(),
            vec![injection_id.clone(), review_id],
            pre_raw,
        );
        order = delegated
            .observe_pre_tool_use(state, order, pre_source, pre_boundary)
            .unwrap()
            .receipt()
            .order()
            .get();

        let child_runtime =
            c21_report_close_child_runtime(&logical_agent_id, &child_turn_id, &runtime_agent_id);
        if early_start_stage == Some(stage) {
            let raw = serde_json::to_vec(&serde_json::json!({
                "hook_event_name":"SubagentStart", "session_id":"session-old",
                "turn_id":child_turn_id, "agent_id":runtime_agent_id, "agent_type":"default",
            })).unwrap();
            let boundary = ody_domain::canonical_delegation::RuntimeStartBoundary::new(
                Sha256Digest::of_payload(&raw), "session-old", &child_turn_id,
                &runtime_agent_id, "default",
            ).unwrap();
            let source = c21_report_close_source(binding_id.clone(), stage, role,
                CanonicalSourceKind::RuntimeBoundary, child_runtime.clone(),
                vec![injection_id.clone(), pre_id.clone()], raw);
            order = delegated.observe_runtime_start(state, order, source, boundary)
                .unwrap().receipt().order().get();
            let (rows, _) = c18_snapshot(&fixture.canonical);
            assert!(DelegatedLifecycleService::executing_code_binding(&rows, &injection_id).is_err());
        }
        let post_raw = format!("C21 ReportClose Stage {stage_number} selected Post").into_bytes();
        let post_boundary = DelegatedDispatchBoundary::post_tool_use(
            correlation,
            Sha256Digest::of_payload(&post_raw),
            logical_agent_id.clone(),
            Sha256Digest::of_payload(format!("tool-response-{stage_number}").as_bytes()),
        )
        .unwrap();
        let post_source = c21_report_close_source(
            post_id.clone(),
            stage,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::RuntimeBoundary,
            c18_root_runtime(),
            vec![pre_id],
            post_raw,
        );
        let (post_receipt, post_phase) = delegated
            .observe_post_tool_use(state, order, post_source, post_boundary)
            .unwrap()
            .into_parts();
        order = post_receipt.order().get();
        let DurableDelegatedDispatchBoundary::PostObserved(pending) = post_phase else {
            panic!("C21 ReportClose seed Post must await runtime binding");
        };
        let candidate = RuntimeIdentityCandidate {
            runtime_session_id: ProvenanceRef::known("runtime_session_id", "session-old").unwrap(),
            child_runtime_turn_id: ProvenanceRef::known("child_runtime_turn_id", &child_turn_id)
                .unwrap(),
            runtime_agent_id: ProvenanceRef::known("runtime_agent_id", &runtime_agent_id).unwrap(),
            runtime_agent_type: ProvenanceRef::known("runtime_agent_type", "default").unwrap(),
        };
        let bound = pending.bind_runtime(&binding_id, &candidate).unwrap();
        let binding_source = c21_report_close_source(
            binding_id.clone(),
            stage,
            role,
            CanonicalSourceKind::RuntimeIdentityBinding,
            child_runtime.clone(),
            vec![injection_id.clone(), post_id],
            bound.encode(),
        );
        if early_start_stage != Some(stage) {
            order = delegated.bind_runtime(state, order, binding_source).unwrap().receipt().order().get();
        }
        if stage == CanonicalStage::Implementation && code_mode==1 { return fixture; }
        if stage == CanonicalStage::Review && code_mode==4 { return fixture; }
        if stage == CanonicalStage::Correction && code_mode==3 { return fixture; }
        if stage == CanonicalStage::Verification && stop_at_stage8_binding {
            return fixture;
        }

        let correlation_line = injection.delegated_return_correlation_line();
        let return_payload = if code_mode>=2 && matches!(stage,CanonicalStage::Implementation|CanonicalStage::Correction) {
            let returned=case12::seed_return(&fixture,stage);
            order=c18_snapshot(&fixture.canonical).0.len() as u64;
            returned
        } else { match stage {
            CanonicalStage::ImplementationPlanning => {
                format!("{correlation_line}\nimplementation plan ready")
            }
            CanonicalStage::Implementation => format!(
                "{correlation_line}\nXAVI_STAGE_CODE_CHANGE_SET_V1\n\
                 {{\"schema\":\"xavi.stage-code-change-set.v1\",\"outcome\":\"no-change\",\
                 \"unavailable_reason\":null,\"correction_bases\":[],\"files\":[]}}"
            ),
            CanonicalStage::Review if early_start_stage == Some(CanonicalStage::Correction) => format!(
                "{correlation_line}\nXAVI_STAGE_REVIEW_FINDING_SET_V1\n{}",
                serde_json::json!({"schema":"xavi.stage-review-finding-set.v1","outcome":"findings",
                    "findings":[{"finding_id":"start-first-correction","severity":"medium",
                        "locations":[{"path":"code.txt","line_start":1,"line_end":1}],
                        "problem":"missing approved detail","impact":"incomplete result",
                        "minimum_fix":"correct the approved line"}]})),
            CanonicalStage::Review => format!(
                "{correlation_line}\nXAVI_STAGE_REVIEW_FINDING_SET_V1\n\
                 {{\"schema\":\"xavi.stage-review-finding-set.v1\",\"outcome\":\"no-findings\",\
                 \"findings\":[]}}"
            ),
            CanonicalStage::Correction => format!(
                "{correlation_line}\nXAVI_STAGE_CODE_CHANGE_SET_V1\n\
                 {{\"schema\":\"xavi.stage-code-change-set.v1\",\"outcome\":\"no-change\",\
                 \"unavailable_reason\":null,\"correction_bases\":[{{\"kind\":\"stage6-no-findings\",\
                 \"review_attempt_sequence\":1,\"review_return_record_id\":\"cycle-1-c21-report-close-return-6\"}}],\
                 \"files\":[]}}"
            ),
            CanonicalStage::Verification => format!(
                "{correlation_line}\nXAVI_STAGE8_CHECK_MATRIX_V1\n\
                 CHECK\tfocused\t{}\nXAVI_STAGE8_CHECK_MATRIX_END_V1", stage8_outcome.unwrap_or("PASS")
            ),
            _ => unreachable!(),
        }}
        .into_bytes();
        let return_source = c21_report_close_source(
            return_id.clone(),
            stage,
            role,
            CanonicalSourceKind::AgentReturn,
            child_runtime,
            vec![injection_id, binding_id],
            return_payload,
        );
        let returned = delegated.receive_return(state, order, return_source.clone()).unwrap();
        order = returned.receipt().order().get();
        if stage == CanonicalStage::Verification && stage8_outcome.is_some() {
            return fixture;
        }
        if stage == CanonicalStage::Review {
            stage6_review =
                Some((returned.receipt().order(), return_source.clone(), correlation_line));
        }

        let (judgment, next) = match stage {
            CanonicalStage::ImplementationPlanning => (
                JudgmentKind::AcceptedForCodegen,
                NextDecision::Enter(CanonicalStage::Implementation),
            ),
            CanonicalStage::Implementation => {
                (JudgmentKind::AcceptedForReview, NextDecision::Enter(CanonicalStage::Review))
            }
            CanonicalStage::Review => {
                (JudgmentKind::AcceptedFixList, NextDecision::Enter(CanonicalStage::Correction))
            }
            CanonicalStage::Correction => {
                (JudgmentKind::AcceptedForTest, NextDecision::Enter(CanonicalStage::Verification))
            }
            CanonicalStage::Verification => {
                (JudgmentKind::AcceptedForReport, NextDecision::Enter(CanonicalStage::ReportClose))
            }
            _ => unreachable!(),
        };
        let rationale = format!("accepted C21 ReportClose seed Stage {stage_number}");
        let judgment_source = c21_report_close_source(
            judgment_id.clone(),
            stage,
            CanonicalRole::Orchestra,
            CanonicalSourceKind::OrchestraJudgment,
            c18_root_runtime(),
            vec![return_id],
            rationale.as_bytes().to_vec(),
        );
        let accepted = delegated
            .judge_result(state, order, judgment_source, judgment, rationale, next)
            .unwrap();
        order = accepted.receipt().order().get();
        state = accepted.transition().next_state();
        previous_judgment_record_id = judgment_id;
    }
    drop(delegated);

    assert!(matches!(
        state.view(),
        CycleStateView::Active(attempt) if attempt.stage() == CanonicalStage::ReportClose
    ));
    let (records, readback) = c18_snapshot(&fixture.canonical);
    assert_eq!(readback, state);
    assert!(matches!(
        DelegatedLifecycleService::project_snapshot(&records, readback).unwrap(),
        DurableDelegatedLifecycleView::AwaitingInjection(_)
    ));
    fixture
}

fn c18_root(fixture: &WaitingRecoveryFixture) -> RootContext<'_> {
    RootContext {
        cycle_id: "cycle-1",
        bootstrap_root: fixture.bootstrap_root.to_str().unwrap(),
        project_root: fixture.project_root.to_str().unwrap(),
        logical_id: "orchestra",
    }
}

fn c18_assert_phase(
    fixture: WaitingRecoveryFixture,
    phase: Stage4RecoveryPhase,
) -> WaitingRecoveryFixture {
    let (records, state) = c18_snapshot(&fixture.canonical);
    let view = DelegatedLifecycleService::project_snapshot(&records, state).unwrap();
    assert_eq!(Stage4RecoveryPhase::from_view(&view), phase);
    fixture
}

fn seed_c21_a2_recovered_owner_fixture(
    parent: &Path,
    phase: Stage4RecoveryPhase,
    recovered_owner_turn: &str,
) -> WaitingRecoveryFixture {
    assert!(matches!(
        phase,
        Stage4RecoveryPhase::AwaitingInjection | Stage4RecoveryPhase::DispatchReserved
    ));
    seed_stage4_recovery_fixture(parent, phase, Some(recovered_owner_turn))
}

#[allow(clippy::too_many_lines)]
fn seed_stage4_recovery_fixture(
    parent: &Path,
    phase: Stage4RecoveryPhase,
    recovered_owner_turn: Option<&str>,
) -> WaitingRecoveryFixture {
    const INSTALLATION_ID: &str =
        "9192939495969798999a9b9c9d9e9fa09192939495969798999a9b9c9d9e9fa0";
    let fixture = seed_recovery_fixture(
        parent,
        &format!("c18-{}", phase.slug()),
        INSTALLATION_ID,
        RecoveryFixtureState::UserApproval,
    );
    let plan_decision = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-old",
        "turn_id": "turn-stage4-owner",
        "hook_event_name": "UserPromptSubmit",
        "prompt": format!("{FORMAL_CYCLE_PLAN_DECISION_MARKER} 승인"),
    }))
    .unwrap();
    run_waiting_recovery_prompt(&fixture, &plan_decision);

    let evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
    );
    let records = evidence.read_cycle("cycle-1").unwrap();
    let captured = records.last().unwrap().source();
    let [wait_id, plan_id] = captured.related_source_record_ids() else {
        panic!("Stage 3 decision must retain exact wait and plan lineage");
    };
    let approval_source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: format!("cycle-1-c18-approval-{}", phase.slug()),
            cycle_id: "cycle-1".to_owned(),
            source_ref: format!("test:c18-approval-{}", phase.slug()),
            stage: CanonicalStage::UserApproval,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserApproval,
            captured_at: captured.captured_at().to_owned(),
            runtime: captured.runtime().clone(),
            related_source_record_ids: vec![
                wait_id.to_owned(),
                plan_id.to_owned(),
                captured.record_id().to_owned(),
            ],
        },
        captured.payload().to_vec(),
    )
    .unwrap();
    let approval_record_id = approval_source.record_id().to_owned();
    ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&fixture.canonical).unwrap(),
    ))
    .resume_approval(
        "cycle-1",
        approval_source,
        &PlanAuthorityLink::new(plan_id, "revision-1", "waiting recovery approved scope").unwrap(),
    )
    .unwrap();
    let stage4_judgment_id = format!("cycle-1-c18-stage4-approved-{}", phase.slug());
    let stage4_source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: stage4_judgment_id.clone(),
            cycle_id: "cycle-1".to_owned(),
            source_ref: format!("test:{stage4_judgment_id}"),
            stage: CanonicalStage::UserApproval,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::OrchestraJudgment,
            captured_at: format!("unix-nanos:{stage4_judgment_id}"),
            runtime: c18_root_runtime(),
            related_source_record_ids: vec![approval_record_id.clone()],
        },
        b"approved for implementation planning".to_vec(),
    )
    .unwrap();
    ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&fixture.canonical).unwrap(),
    ))
    .append_nondelegated_judgment(
        "cycle-1",
        stage4_source,
        JudgmentKind::Approved,
        "approved for implementation planning",
        NextDecision::Enter(CanonicalStage::ImplementationPlanning),
    )
    .unwrap();
    let owner_turn = recovered_owner_turn.unwrap_or("turn-stage4-owner");
    if let Some(turn_id) = recovered_owner_turn {
        let (records, state) = c18_snapshot(&fixture.canonical);
        let predecessor = records.last().unwrap().source().record_id();
        let raw = c21_same_session_recovery_raw(turn_id);
        let source = formal_handoff_source(
            &format!("cycle-1-c21-a2-recovered-{}", phase.slug()),
            state.attempt().unwrap().stage(),
            "session-old",
            turn_id,
            predecessor,
            &raw,
        );
        ControlBoundaryService::new(CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory::new().open_existing(&fixture.canonical).unwrap(),
        ))
        .append_runtime_handoff("cycle-1", &source, &c21_recovery_authority(&fixture))
        .unwrap();
    }
    if phase == Stage4RecoveryPhase::AwaitingInjection {
        return c18_assert_phase(fixture, phase);
    }

    let (records, state) = c18_snapshot(&fixture.canonical);
    let logical_agent_id = format!("c18_planning_{}", phase.slug().replace('-', "_"));
    let injection = CompleteDelegatedInjection::new_with_return_correlation(
        state,
        CompleteDelegatedInjectionInput {
            cycle_id: "cycle-1".to_owned(),
            dispatch_id: format!("dispatch-c18-{}", phase.slug()),
            target_role: CanonicalRole::Planning,
            logical_agent_id: logical_agent_id.clone(),
            expected_logical_parent_id: "orchestra".to_owned(),
            expected_runtime_session_id: "session-old".to_owned(),
            expected_runtime_turn_id: owner_turn.to_owned(),
            purpose: "plan the approved C18-0 change".to_owned(),
            relevant_context: "exact durable recovery phase".to_owned(),
            work_information: "produce the focused implementation plan".to_owned(),
            expected_output: "a concrete implementation plan".to_owned(),
            approved_scope: "waiting recovery approved scope".to_owned(),
            approval_evidence_record_id: approval_record_id,
            orchestra_plan: "waiting recovery plan".to_owned(),
            orchestra_plan_revision: "revision-1".to_owned(),
            orchestra_plan_record_id: plan_id.to_owned(),
            stage_work_input: "C18-0 recovery implementation planning".to_owned(),
            architecture_constraints: "preserve inward dependencies".to_owned(),
            existing_structure_constraints: "reuse canonical lifecycle services".to_owned(),
            cautions: "reject superseded child events".to_owned(),
            key_information: "same Stage retry only".to_owned(),
            previous_judgment_record_id: stage4_judgment_id,
            previous_next_decision: NextDecision::Enter(CanonicalStage::ImplementationPlanning),
            report_contract: ReportInjectionContract::NotApplicable,
            success_criteria: "typed phase is durable".to_owned(),
            stop_criteria: "stop on canonical mismatch".to_owned(),
        },
    )
    .unwrap();
    let return_line = injection.delegated_return_correlation_line();
    let injection_id = format!("cycle-1-c18-injection-{}", phase.slug());
    let injection_source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: injection_id.clone(),
            cycle_id: "cycle-1".to_owned(),
            source_ref: format!("test:{injection_id}"),
            stage: CanonicalStage::ImplementationPlanning,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::InjectionBundle,
            captured_at: format!("unix-nanos:{injection_id}"),
            runtime: c18_root_runtime_for_turn(owner_turn),
            related_source_record_ids: injection
                .required_source_record_ids()
                .into_iter()
                .map(str::to_owned)
                .collect(),
        },
        injection.encode(),
    )
    .unwrap();
    let delegated = DelegatedLifecycleService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&fixture.canonical).unwrap(),
    );
    delegated.reserve_dispatch(state, records.len() as u64, injection_source, injection).unwrap();
    if phase == Stage4RecoveryPhase::DispatchReserved {
        return c18_assert_phase(fixture, phase);
    }

    case15_review_initial(&fixture, &injection_id, "fixture-approve", "Approve").unwrap();

    run_waiting_recovery_prompt(&fixture, &c18_stage4_tool_raw(phase, "PreToolUse"));
    if phase == Stage4RecoveryPhase::DispatchPreObserved {
        return c18_assert_phase(fixture, phase);
    }

    if phase == Stage4RecoveryPhase::RuntimeStartedAwaitingPost {
        let raw = c18_subagent_raw(phase, "SubagentStart", None);
        let input = CodexHookInput::parse(raw).unwrap();
        super::route_subagent_start(&input, &fixture.canonical, &c18_root(&fixture)).unwrap();
        return c18_assert_phase(fixture, phase);
    }
    if phase == Stage4RecoveryPhase::EarlyStopReceivedAwaitingPost {
        run_waiting_recovery_prompt(
            &fixture,
            &c18_subagent_raw(phase, "SubagentStop", Some(format!("{return_line}\nearly stop"))),
        );
        return c18_assert_phase(fixture, phase);
    }

    run_waiting_recovery_prompt(&fixture, &c18_stage4_tool_raw(phase, "PostToolUse"));
    if phase == Stage4RecoveryPhase::DispatchPostObserved {
        return c18_assert_phase(fixture, phase);
    }

    run_waiting_recovery_prompt(&fixture, &c18_subagent_raw(phase, "SubagentStart", None));
    if phase == Stage4RecoveryPhase::RuntimeBound {
        return c18_assert_phase(fixture, phase);
    }

    run_waiting_recovery_prompt(
        &fixture,
        &c18_subagent_raw(
            phase,
            "SubagentStop",
            Some(format!("{return_line}\nC18-0 exact delegated result")),
        ),
    );
    c18_assert_phase(fixture, phase)
}

#[test]
fn c21_a2_recovered_owner_reserves_once_through_canonical_cycle_boundary() {
    let directory = TestDirectory::new();
    let owner_turn = "turn-c21-a2-reserve-owner";
    let fixture = seed_c21_a2_recovered_owner_fixture(
        &directory.0,
        Stage4RecoveryPhase::AwaitingInjection,
        owner_turn,
    );
    let before = C21A1InvariantSnapshot::capture(&fixture);
    assert_eq!(
        crate::canonical_cycle_entrypoint::durable_root_turn(&before.records, &before.authority)
            .unwrap(),
        owner_turn
    );
    assert!(matches!(
        DelegatedLifecycleService::project_snapshot(&before.records, before.state).unwrap(),
        DurableDelegatedLifecycleView::AwaitingInjection(_)
    ));
    let next = NextOperationService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    assert_eq!(next.disposition(), NextOperationDisposition::Ready);
    assert_eq!(next.operation(), Some(NextOperation::ReserveDelegatedDispatch));

    let reserve_args = |record_id: &str| {
        vec![
            "--db".to_owned(),
            fixture.canonical.to_str().unwrap().to_owned(),
            "--cycle-id".to_owned(),
            "cycle-1".to_owned(),
            "--record-id".to_owned(),
            record_id.to_owned(),
            "--dispatch-id".to_owned(),
            "dispatch-c21-a2-reserve".to_owned(),
            "--logical-agent-id".to_owned(),
            "c21_a2_planning".to_owned(),
            "--repo-root".to_owned(),
            fixture.bootstrap_root.to_str().unwrap().to_owned(),
            "--purpose".to_owned(),
            "복구된 계획 담당이 승인 범위의 구현 방법을 구체화한다".to_owned(),
        ]
    };
    let record_id = "cycle-1-c21-a2-reservation";
    crate::canonical_cycle_entrypoint::reserve_dispatch_for_test(
        &reserve_args(record_id),
        b"C21-A2 recovered-owner Stage 4 planning",
    )
    .unwrap();

    let (reserved_records, reserved_state) = c18_snapshot(&fixture.canonical);
    assert_eq!(reserved_records.len(), before.records.len() + 1);
    let appended = reserved_records.last().unwrap();
    assert_eq!(appended.order().get(), before.records.len() as u64 + 1);
    assert_eq!(appended.source().record_id(), record_id);
    assert_eq!(appended.source().kind(), CanonicalSourceKind::InjectionBundle);
    assert!(appended.action().is_none());
    let DurableDelegatedLifecycleView::DispatchReserved(reservation) =
        DelegatedLifecycleService::project_snapshot(&reserved_records, reserved_state).unwrap()
    else {
        panic!("canonical reserve must persist exactly one dispatch reservation");
    };
    assert_eq!(reservation.injection_record_id(), record_id);
    assert_eq!(reservation.injection().dispatch_id(), "dispatch-c21-a2-reserve");
    assert_eq!(reservation.injection().logical_agent_id(), "c21_a2_planning");
    assert_eq!(reservation.injection().expected_runtime_turn_id(), owner_turn);
    let prompt_file = crate::delegated_prompt_file::path(
        &fixture.bootstrap_root,
        reservation.injection().prompt_hash(),
    );
    assert_eq!(fs::read(&prompt_file).unwrap(), reservation.injection().exact_prompt());
    fs::remove_file(&prompt_file).unwrap();
    before.assert_preserved(&fixture, &reserved_records, reserved_state);

    crate::canonical_cycle_entrypoint::reserve_dispatch_for_test(
        &reserve_args(record_id),
        b"unused replay input",
    )
    .unwrap();
    before.assert_preserved(&fixture, &reserved_records, reserved_state);

    let mut legacy_replay_args = reserve_args(record_id);
    assert_eq!(fs::read(&prompt_file).unwrap(), reservation.injection().exact_prompt());
    legacy_replay_args.truncate(legacy_replay_args.len() - 2);
    crate::canonical_cycle_entrypoint::reserve_dispatch_for_test(&legacy_replay_args, b"unused")
        .unwrap();
    let mut changed_purpose = reserve_args(record_id);
    *changed_purpose.last_mut().unwrap() = "다른 작업 목적".to_owned();
    assert!(
        crate::canonical_cycle_entrypoint::reserve_dispatch_for_test(&changed_purpose, b"unused")
            .unwrap_err()
            .to_string()
            .contains("--purpose differs")
    );
    assert_eq!(
        reservation.injection().purpose(),
        "복구된 계획 담당이 승인 범위의 구현 방법을 구체화한다"
    );
    assert_eq!(c18_snapshot(&fixture.canonical).0, reserved_records);

    let stale_error = crate::canonical_cycle_entrypoint::reserve_dispatch_for_test(
        &reserve_args("cycle-1-c21-a2-stale-reservation"),
        b"stale reservation must not append",
    )
    .unwrap_err()
    .to_string();
    assert!(stale_error.contains("Revise review"), "{stale_error}");
    before.assert_preserved(&fixture, &reserved_records, reserved_state);
}

#[test]
fn c21_a2_recovered_owner_pre_is_observed_once_through_handle_project() {
    let directory = TestDirectory::new();
    let owner_turn = "turn-c21-a2-pre-owner";
    let fixture = seed_c21_a2_recovered_owner_fixture(
        &directory.0,
        Stage4RecoveryPhase::DispatchReserved,
        owner_turn,
    );
    let injection_id =
        c18_snapshot(&fixture.canonical).0.last().unwrap().source().record_id().to_owned();
    case15_review_initial(&fixture, &injection_id, "c21-a2-initial-approval", "Approve").unwrap();
    let before = C21A1InvariantSnapshot::capture(&fixture);
    assert_eq!(
        crate::canonical_cycle_entrypoint::durable_root_turn(&before.records, &before.authority)
            .unwrap(),
        owner_turn
    );
    let DurableDelegatedLifecycleView::DispatchReserved(reservation) =
        DelegatedLifecycleService::project_snapshot(&before.records, before.state).unwrap()
    else {
        panic!("Pre proof requires an independently seeded reservation");
    };
    assert_eq!(reservation.injection().expected_runtime_turn_id(), owner_turn);
    let injection_record_id = reservation.injection_record_id().to_owned();

    let wrong_owner = c18_stage4_tool_raw_for_turn(
        Stage4RecoveryPhase::DispatchReserved,
        "PreToolUse",
        "turn-stage4-owner",
    );
    let denied = run_waiting_recovery_prompt(&fixture, &wrong_owner);
    let denied: serde_json::Value = serde_json::from_slice(&denied).unwrap();
    assert_eq!(denied.pointer("/hookSpecificOutput/hookEventName").unwrap(), "PreToolUse");
    assert_eq!(denied.pointer("/hookSpecificOutput/permissionDecision").unwrap(), "deny");
    assert_eq!(
        denied.pointer("/hookSpecificOutput/permissionDecisionReason").unwrap(),
        "Ody project hook denied: selected delegated Pre requires the current formal root turn"
    );
    before.assert_preserved(&fixture, &before.records, before.state);

    let selected_pre = c18_stage4_tool_raw_for_turn(
        Stage4RecoveryPhase::DispatchReserved,
        "PreToolUse",
        owner_turn,
    );
    assert_continue_response(&run_waiting_recovery_prompt(&fixture, &selected_pre), &selected_pre);
    let (observed_records, observed_state) = c18_snapshot(&fixture.canonical);
    assert_eq!(observed_records.len(), before.records.len() + 1);
    let observed = observed_records.last().unwrap();
    assert_eq!(observed.source().kind(), CanonicalSourceKind::RuntimeBoundary);
    assert_eq!(observed.source().payload(), CodexHookInput::parse(&selected_pre).unwrap().storage_bytes().unwrap());
    assert_eq!(CodexHookInput::read_stored(observed.source().payload()).unwrap().original_event_hash(), Sha256Digest::of_payload(&selected_pre));
    assert_eq!(
        observed.source().related_source_record_ids(),
        [injection_record_id, "c21-a2-initial-approval".to_owned()]
    );
    let Some(PersistedCycleAction::DelegatedDispatch(action)) = observed.action() else {
        panic!("handle-project Pre must persist one typed delegated boundary");
    };
    assert_eq!(action.boundary().phase(), DelegatedDispatchPhase::PreToolUse);
    assert!(matches!(
        DelegatedLifecycleService::project_snapshot(&observed_records, observed_state).unwrap(),
        DurableDelegatedLifecycleView::DispatchPreObserved(_)
    ));
    before.assert_preserved(&fixture, &observed_records, observed_state);

    assert_continue_response(&run_waiting_recovery_prompt(&fixture, &selected_pre), &selected_pre);
    before.assert_preserved(&fixture, &observed_records, observed_state);
}

#[test]
#[allow(clippy::too_many_lines)]
fn case15_cross_session_recovery_preserves_each_phase() {
    let directory = TestDirectory::new();
    for phase in Stage4RecoveryPhase::ALL {
        let fixture = seed_stage4_recovery_fixture(&directory.0, phase, None);
        initial_review::case15_preserve_owner(&fixture, phase, true);
    }
}

#[test]
fn blocked_non_verification_cycle_accepts_same_and_cross_session_recovery_without_state_change() {
    const SAME_SESSION_INSTALLATION_ID: &str =
        "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1";
    const CROSS_SESSION_INSTALLATION_ID: &str =
        "e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2";

    let directory = TestDirectory::new();
    let same_session = seed_recovery_fixture(
        &directory.0,
        "blocked-stage1-same-session",
        SAME_SESSION_INSTALLATION_ID,
        RecoveryFixtureState::BlockedUserRequest,
    );
    let same_before = C21A1InvariantSnapshot::capture(&same_session);
    assert!(matches!(
        same_before.state.view(),
        CycleStateView::Blocked(attempt)
            if attempt.stage() == CanonicalStage::UserRequest
    ));
    let same_raw = c21_same_session_recovery_raw("turn-blocked-stage1-same-session");

    let same_output = run_waiting_recovery_prompt(&same_session, &same_raw);
    let same_next = c21_next_operation(&same_output);
    assert_eq!(same_next["disposition"], "Blocked");
    assert_eq!(same_next["operation"], "RefreshStatus");
    let (same_records, same_state) = c18_snapshot(&same_session.canonical);
    assert_eq!(same_records.len(), same_before.records.len() + 1);
    let same_handoff = same_records.last().unwrap();
    assert_eq!(same_handoff.action(), None);
    assert_eq!(same_handoff.source().stage(), CanonicalStage::UserRequest);
    assert_eq!(same_handoff.source().payload(), same_raw);
    assert_eq!(same_state, same_before.state);
    assert_eq!(same_state.attempt(), same_before.state.attempt());
    same_before.assert_preserved(&same_session, &same_records, same_state);

    let same_replay = run_waiting_recovery_prompt(&same_session, &same_raw);
    assert_eq!(c21_next_operation(&same_replay)["operation"], "RefreshStatus");
    same_before.assert_preserved(&same_session, &same_records, same_state);

    let cross_session = seed_recovery_fixture(
        &directory.0,
        "blocked-stage1-cross-session",
        CROSS_SESSION_INSTALLATION_ID,
        RecoveryFixtureState::BlockedUserRequest,
    );
    let cross_before = C21A1InvariantSnapshot::capture(&cross_session);
    let cross_raw = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-new",
        "turn_id": "turn-blocked-stage1-cross-session",
        "hook_event_name": "UserPromptSubmit",
        "prompt": FORMAL_CYCLE_RECOVERY_MARKER,
    }))
    .unwrap();

    let cross_output = run_waiting_recovery_prompt(&cross_session, &cross_raw);
    let cross_next = c21_next_operation(&cross_output);
    assert_eq!(cross_next["disposition"], "Blocked");
    assert_eq!(cross_next["operation"], "RefreshStatus");
    let (cross_records, cross_state) = c18_snapshot(&cross_session.canonical);
    assert_eq!(cross_records.len(), cross_before.records.len() + 1);
    let cross_handoff = cross_records.last().unwrap();
    assert!(matches!(
        cross_handoff.action(),
        Some(PersistedCycleAction::Control(action))
            if action.kind() == PersistedControlKind::CycleAuthority
    ));
    assert_eq!(cross_handoff.source().stage(), CanonicalStage::UserRequest);
    assert_eq!(cross_handoff.source().payload(), cross_raw);
    assert_eq!(cross_state, cross_before.state);
    assert_eq!(cross_state.attempt(), cross_before.state.attempt());
    let cross_authority = c21_recovery_authority(&cross_session);
    assert_eq!(cross_authority.runtime_session_id(), "session-new");
    assert_eq!(cross_authority.repository_root(), cross_session.project_root.to_str().unwrap());
    assert_eq!(c21_history_shape(&cross_session).1, cross_before.history_shape.1 + 1);
    assert_eq!(
        ProjectCodexHookManager::new(&cross_session.bootstrap_root)
            .unwrap()
            .resolve_installed_association(CROSS_SESSION_INSTALLATION_ID)
            .unwrap(),
        cross_before.association
    );

    let cross_history =
        fs::read(cross_session.bootstrap_root.join(".xavi/bootstrap_history.sqlite3")).unwrap();
    let cross_replay = run_waiting_recovery_prompt(&cross_session, &cross_raw);
    assert_eq!(c21_next_operation(&cross_replay)["operation"], "RefreshStatus");
    assert_eq!(c18_snapshot(&cross_session.canonical), (cross_records, cross_state));
    assert_eq!(c21_recovery_authority(&cross_session), cross_authority);
    assert_eq!(
        fs::read(cross_session.bootstrap_root.join(".xavi/bootstrap_history.sqlite3")).unwrap(),
        cross_history
    );
}

#[test]
fn same_session_new_root_recovery_preserves_waiting_cycle_without_history() {
    const INSTALLATION_ID: &str =
        "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1";

    let directory = TestDirectory::new();
    let fixture = seed_recovery_fixture(
        &directory.0,
        "c21-a1-same-session-waiting",
        INSTALLATION_ID,
        RecoveryFixtureState::UserApproval,
    );
    let before = C21A1InvariantSnapshot::capture(&fixture);
    assert!(matches!(
        before.state.view(),
        CycleStateView::Waiting {
            reason: WaitReason::UserApproval,
            resume_at: CanonicalStage::UserApproval,
            ..
        }
    ));
    let recovery_raw = c21_same_session_recovery_raw("turn-c21-a1-waiting");

    let output = run_waiting_recovery_prompt(&fixture, &recovery_raw);
    assert_eq!(c21_next_operation(&output)["operation"], "SubmitPlanDecision");
    let (records_after, state_after) = c18_snapshot(&fixture.canonical);
    assert_eq!(records_after.len(), before.records.len() + 1);
    let handoff = records_after.last().unwrap();
    assert_eq!(handoff.action(), None);
    assert_eq!(handoff.source().stage(), CanonicalStage::UserApproval);
    assert_eq!(handoff.source().payload(), recovery_raw);
    assert_eq!(
        handoff.source().related_source_record_ids(),
        [before.records.last().unwrap().source().record_id().to_owned()]
    );
    assert!(stored_source_is_formal_turn(&records_after, records_after.len() - 1));
    assert_eq!(state_after, before.state);
    assert_eq!(state_after.attempt(), before.state.attempt());
    before.assert_preserved(&fixture, &records_after, state_after);

    let replay_output = run_waiting_recovery_prompt(&fixture, &recovery_raw);
    assert_eq!(c21_next_operation(&replay_output)["operation"], "SubmitPlanDecision");
    before.assert_preserved(&fixture, &records_after, state_after);
}

#[test]
fn same_session_new_root_recovery_preserves_awaiting_injection_and_replays_without_mutation() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::AwaitingInjection, None);
    let before = C21A1InvariantSnapshot::capture(&fixture);
    let attempt_before = c18_attempt(before.state);
    let recovery_raw = c21_same_session_recovery_raw("turn-c21-a1-awaiting-injection");

    let output = run_waiting_recovery_prompt(&fixture, &recovery_raw);
    c21_assert_ready_reserve(&output);
    let (records_after, state_after) = c18_snapshot(&fixture.canonical);
    assert_eq!(records_after.len(), before.records.len() + 1);
    let handoff = records_after.last().unwrap();
    assert_eq!(handoff.action(), None);
    assert_eq!(handoff.source().payload(), recovery_raw);
    assert_eq!(
        handoff.source().related_source_record_ids(),
        [before.records.last().unwrap().source().record_id().to_owned()]
    );
    assert!(stored_source_is_formal_turn(&records_after, records_after.len() - 1));
    assert_eq!(state_after, before.state);
    assert_eq!(c18_attempt(state_after), attempt_before);
    assert!(matches!(
        DelegatedLifecycleService::project_snapshot(&records_after, state_after).unwrap(),
        DurableDelegatedLifecycleView::AwaitingInjection(_)
    ));
    before.assert_preserved(&fixture, &records_after, state_after);

    let replay_output = run_waiting_recovery_prompt(&fixture, &recovery_raw);
    c21_assert_ready_reserve(&replay_output);
    before.assert_preserved(&fixture, &records_after, state_after);
}

#[test]
#[allow(clippy::too_many_lines)]
fn case15_same_session_recovery_preserves_each_phase() {
    let directory = TestDirectory::new();
    for phase in Stage4RecoveryPhase::ALL {
        let fixture = seed_stage4_recovery_fixture(&directory.0, phase, None);
        initial_review::case15_preserve_owner(&fixture, phase, false);
    }
}

#[test]
fn same_session_new_root_recovery_preserves_unjudged_result() {
    let directory = TestDirectory::new();
    let fixture = seed_stage4_recovery_fixture(
        &directory.0,
        Stage4RecoveryPhase::ResultReceivedUnjudged,
        None,
    );
    let before = C21A1InvariantSnapshot::capture(&fixture);
    let attempt_before = c18_attempt(before.state);
    let recovery_raw = c21_same_session_recovery_raw("turn-c21-a1-result-unjudged");

    let output = run_waiting_recovery_prompt(&fixture, &recovery_raw);
    let contract = c21_next_operation(&output);
    assert_eq!(contract["operation"], "SubmitJudgment");
    let (records_after, state_after) = c18_snapshot(&fixture.canonical);
    assert_eq!(records_after.len(), before.records.len() + 1);
    let handoff = records_after.last().unwrap();
    assert_eq!(handoff.action(), None);
    assert_eq!(handoff.source().payload(), recovery_raw);
    assert_eq!(
        handoff.source().related_source_record_ids(),
        [before.records.last().unwrap().source().record_id().to_owned()]
    );
    let handoff_id = handoff.source().record_id().to_owned();
    assert_eq!(state_after, before.state);
    assert_eq!(c18_attempt(state_after), attempt_before);
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) =
        DelegatedLifecycleService::project_snapshot(&records_after, state_after).unwrap()
    else {
        panic!("same-session recovery must preserve the unjudged result");
    };
    let return_record_id = result.return_record_id().to_owned();
    before.assert_preserved(&fixture, &records_after, state_after);

    let replay_output = run_waiting_recovery_prompt(&fixture, &recovery_raw);
    assert_eq!(c21_next_operation(&replay_output)["operation"], "SubmitJudgment");
    before.assert_preserved(&fixture, &records_after, state_after);

    let rationale = "retry the preserved result under its new formal root";
    let judgment_source = c21_report_close_source(
        "cycle-1-c21-a1-adopted-result-judgment",
        CanonicalStage::ImplementationPlanning,
        CanonicalRole::Orchestra,
        CanonicalSourceKind::OrchestraJudgment,
        RuntimeProvenance::new(
            ProvenanceRef::known("runtime_session_ref", "session-old").unwrap(),
            ProvenanceRef::known("runtime_turn_ref", "turn-c21-a1-result-unjudged").unwrap(),
            ProvenanceRef::known("logical_agent_id", "orchestra").unwrap(),
            ProvenanceRef::Unavailable,
            ProvenanceRef::NotApplicable,
        ),
        vec![return_record_id.clone(), handoff_id.clone()],
        rationale.as_bytes().to_vec(),
    );
    let judged = DelegatedLifecycleService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&fixture.canonical).unwrap(),
    )
    .judge_result(
        state_after,
        records_after.len() as u64,
        judgment_source,
        JudgmentKind::RetryPlanning,
        rationale,
        NextDecision::RetryCurrent,
    )
    .unwrap();
    assert_eq!(judged.transition().judgment().attempt().sequence().get(), attempt_before);
    let (judged_records, judged_state) = c18_snapshot(&fixture.canonical);
    assert_eq!(c18_attempt(judged_state), attempt_before + 1);
    assert_eq!(
        judged_records.last().unwrap().source().related_source_record_ids(),
        [return_record_id, handoff_id]
    );
    before.assert_preserved(&fixture, &judged_records, judged_state);
}

#[test]
#[allow(clippy::too_many_lines)]
fn same_session_report_close_recovery_preserves_ready_reserve_and_history() {
    let directory = TestDirectory::new();
    let fixture = seed_c21_report_close_fixture(&directory.0);
    let before = C21A1InvariantSnapshot::capture(&fixture);
    let attempt_before = before.state.attempt().unwrap();
    assert_eq!(attempt_before.stage(), CanonicalStage::ReportClose);
    let next_before = NextOperationService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    assert_eq!(next_before.disposition(), NextOperationDisposition::Ready);
    assert_eq!(next_before.operation(), Some(NextOperation::ReserveDelegatedDispatch));
    let recovery_raw = c21_same_session_recovery_raw("turn-c21-a1-report-close");

    let output = run_waiting_recovery_prompt(&fixture, &recovery_raw);
    c21_assert_ready_reserve(&output);
    let output_contract = c21_next_operation(&output);
    let (records_after, state_after) = c18_snapshot(&fixture.canonical);
    assert_eq!(records_after.len(), before.records.len() + 1);
    let handoff = records_after.last().unwrap();
    assert_eq!(handoff.action(), None);
    assert_eq!(handoff.source().kind(), CanonicalSourceKind::UserBoundary);
    assert_eq!(handoff.source().stage(), CanonicalStage::ReportClose);
    assert_eq!(handoff.source().payload(), recovery_raw);
    assert_eq!(
        handoff.source().related_source_record_ids(),
        [before.records.last().unwrap().source().record_id().to_owned()]
    );
    assert_eq!(handoff.order().get(), before.records.last().unwrap().order().get() + 1);
    assert_eq!(state_after, before.state);
    assert_eq!(state_after.attempt(), Some(attempt_before));
    assert!(matches!(
        DelegatedLifecycleService::project_snapshot(&records_after, state_after).unwrap(),
        DurableDelegatedLifecycleView::AwaitingInjection(_)
    ));
    let next_after = NextOperationService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap();
    assert_eq!(next_after.disposition(), next_before.disposition());
    assert_eq!(next_after.operation(), next_before.operation());
    assert_eq!(next_after.current_stage(), next_before.current_stage());
    assert_eq!(next_after.current_attempt(), next_before.current_attempt());
    before.assert_preserved(&fixture, &records_after, state_after);

    let replay_output = run_waiting_recovery_prompt(&fixture, &recovery_raw);
    c21_assert_ready_reserve(&replay_output);
    let replay_contract = c21_next_operation(&replay_output);
    for contract in [&output_contract, &replay_contract] {
        assert_eq!(contract["snapshot"]["head_order"], handoff.order().get());
        assert_eq!(contract["snapshot"]["head_hash"], handoff.source().envelope_hash().to_string());
    }
    assert_eq!(c18_snapshot(&fixture.canonical).0.len(), records_after.len());
    before.assert_preserved(&fixture, &records_after, state_after);
}

#[test]
fn same_session_plain_prompts_append_exact_state_neutral_continuations() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::AwaitingInjection, None);
    let (before, state) = c18_snapshot(&fixture.canonical);
    let first = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-old", "turn_id": "turn-case6-first",
        "hook_event_name": "UserPromptSubmit", "prompt": "일반 질문",
    }))
    .unwrap();
    let second = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-old", "turn_id": "turn-case6-second",
        "hook_event_name": "UserPromptSubmit", "prompt": "추가 조건",
    }))
    .unwrap();
    let decorated = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-old", "turn_id": "turn-case6-decorated",
        "hook_event_name": "UserPromptSubmit",
        "prompt": "이 문장 안의 1작업사이클 복구) 표식은 오타다",
    }))
    .unwrap();
    let mut prompts = vec![first, second, decorated];
    for index in prompts.len()..100 {
        prompts.push(
            serde_json::to_vec(&serde_json::json!({
                "session_id": "session-old", "turn_id": format!("turn-case6-{index}"),
                "hook_event_name": "UserPromptSubmit", "prompt": format!("보충 조건 {index}"),
            }))
            .unwrap(),
        );
    }
    for raw in &prompts {
        run_waiting_recovery_prompt(&fixture, raw);
    }
    let (after, after_state) = c18_snapshot(&fixture.canonical);
    assert_eq!(after_state, state);
    assert_eq!(&after[..before.len()], before.as_slice());
    assert_eq!(after.len(), before.len() + prompts.len());
    for (index, (record, raw)) in after[before.len()..].iter().zip(&prompts).enumerate() {
        assert_eq!(record.source().payload(), raw);
        assert_eq!(record.before_state(), record.after_state());
        assert_eq!(
            record.source().related_source_record_ids(),
            [after[before.len() + index - 1].source().record_id()],
        );
        assert!(matches!(record.action(), Some(PersistedCycleAction::Control(action))
            if action.kind() == PersistedControlKind::UserContinuation));
    }
    use ody_application::ports::raw_evidence_reader::RawEvidenceReader;
    let raw_reader = ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader::open_read_only(
        fixture.bootstrap_root.join(".xavi/development_trace.sqlite3"),
    ).unwrap();
    for raw in &prompts {
        let id =
            format!("cycle-1-codex-user-continuation-receipt-{}", Sha256Digest::of_payload(raw));
        let receipt = raw_reader.show_cycle_event("cycle-1", &id).unwrap().unwrap();
        assert_eq!(receipt.kind_raw, "UserContinuationReceipt");
        assert_eq!(receipt.body.as_bytes(), raw);
    }
    assert!(stored_source_is_formal_turn(&after, after.len() - 1));
    run_waiting_recovery_prompt(&fixture, prompts.last().unwrap());
    assert_eq!(c18_snapshot(&fixture.canonical), (after, state));
}

#[test]
fn case3_browser_execution_requires_the_current_stage8_delegate() {
    for verification in [true, false] {
        let directory = TestDirectory::new();
        let fixture = if verification {
            seed_stage8_bound_fixture(&directory.0)
        } else {
            seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None)
        };
        let before = c18_snapshot(&fixture.canonical);
        let view = DelegatedLifecycleService::project_snapshot(&before.0, before.1).unwrap();
        let current_agent = view.runtime_agent_id().unwrap();
        let DurableDelegatedLifecycleView::RuntimeBound(binding) = &view else {
            panic!("browser admission fixture must have a bound delegate");
        };
        let current_turn = binding.child_runtime_turn_id();
        for (session, turn, agent, allowed) in [
            ("session-old", current_turn, Some(current_agent), verification),
            ("session-old", "turn-stage4-owner", None, false),
            ("session-old", "stale-turn", Some(current_agent), false),
            ("other-session", current_turn, Some(current_agent), false),
            ("session-old", current_turn, Some("different-agent"), false),
        ] {
            for executable in [
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                "/System/Cryptexes/App/usr/bin/safaridriver",
                "/usr/bin/safaridriver",
                "safaridriver",
            ] {
                let response = case4_run_hook(&fixture, &fixture.executable, serde_json::json!({
                    "session_id":session, "turn_id":turn, "agent_id":agent,
                    "hook_event_name":"PreToolUse", "tool_name":"Bash", "cwd":fixture.bootstrap_root,
                    "tool_use_id":format!("case3-{session}-{turn}-{agent:?}-{executable}"),
                    "tool_input":{"command":format!("cd -- '{}' && '{executable}' --version", fixture.project_root.display())},
                }));
                assert_eq!(response["hookSpecificOutput"]["permissionDecision"] != "deny", allowed,
                    "verification={verification}, session={session}, turn={turn}, agent={agent:?}, executable={executable}: {response}");
            }
        }
        assert_eq!(c18_snapshot(&fixture.canonical), before);
    }
}

#[test]
fn case10_absolute_cargo_effects_preserve_current_actor_and_stage_authority() {
    for verification in [true, false] {
        let directory = TestDirectory::new();
        let fixture = if verification { seed_stage8_bound_fixture(&directory.0) } else {
            seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None)
        };
        let snapshot = super::open_evidence_read_only(&fixture.canonical).unwrap()
            .read_cycle_snapshot("cycle-1").unwrap();
        let view = DelegatedLifecycleService::project_snapshot(snapshot.records(), snapshot.state()).unwrap();
        let DurableDelegatedLifecycleView::RuntimeBound(binding) = &view else { panic!("bound fixture"); };
        for (agent, turn, current) in [
            (view.runtime_agent_id(), binding.child_runtime_turn_id(), true),
            (None, "turn-stage4-owner", false), (Some("other-agent"), binding.child_runtime_turn_id(), false),
        ] {
            for (args, read_effect) in [("test --locked --lib", true), ("build --release", true), ("fmt", false)] {
                let input = CodexHookInput::parse(serde_json::to_vec(&serde_json::json!({
                    "session_id":"session-old", "turn_id":turn, "agent_id":agent,
                    "hook_event_name":"PreToolUse", "tool_name":"Bash", "tool_use_id":"case10",
                    "cwd":fixture.project_root,
                    "tool_input":{"command":format!("/installed/.cargo/bin/cargo {args}")},
                })).unwrap()).unwrap();
                let observation = ody_project_system::codex_hook::product_effect::classify(
                    &input, &fixture.bootstrap_root, &fixture.project_root);
                // The scope unit test proves the registered executable path separately.
                // Here an admitted path must still pass the real canonical actor/stage gate.
                let response = super::product_effect::pre(&input, &snapshot, &observation, "cycle-1",
                    &fixture.bootstrap_root, &fixture.project_root, None).unwrap();
                assert_eq!(response.is_none(), verification && current && read_effect,
                    "verification={verification}, current={current}, args={args}: {response:?}");
            }
        }
    }
}

#[test]
fn current_root_known_product_effects_are_denied_before_execution() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::AwaitingInjection, None);
    let before = c18_snapshot(&fixture.canonical);
    for (tool_name, tool_input) in [
        ("Bash", serde_json::json!({"command":"cargo build"})),
        ("Bash", serde_json::json!({"command":"cargo test"})),
        (
            "apply_patch",
            serde_json::json!({"command":
            "*** Begin Patch\n*** Update File: systems/project-system/src/codex_hook.rs\n@@\n-a\n+b\n*** End Patch"}),
        ),
    ] {
        let response = case4_run_hook(
            &fixture,
            &fixture.executable,
            serde_json::json!({
                "session_id":"session-old", "turn_id":"turn-stage4-owner",
                "hook_event_name":"PreToolUse", "tool_name":tool_name,
                "tool_input":tool_input, "tool_use_id":format!("case6-{tool_name}"),
            }),
        );
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny", "{response}");
    }
    let inquiry = case4_run_hook(
        &fixture,
        &fixture.executable,
        serde_json::json!({
            "session_id":"session-old", "turn_id":"turn-stage4-owner",
            "hook_event_name":"PreToolUse", "tool_name":"Bash",
            "tool_input":{"command":"rg -n 'cargo build' README.md"},
            "tool_use_id":"case6-inquiry",
        }),
    );
    assert!(inquiry["hookSpecificOutput"]["permissionDecision"].is_null(), "{inquiry}");
    let document_patch = format!(
        "*** Begin Patch\n*** Update File: {}\n@@\n-a\n+b\n*** End Patch",
        fixture.bootstrap_root.join("Case_6_plan.md").display(),
    );
    let document = case4_run_hook(
        &fixture,
        &fixture.executable,
        serde_json::json!({
            "session_id":"session-old", "turn_id":"turn-stage4-owner",
            "hook_event_name":"PreToolUse", "tool_name":"apply_patch",
            "tool_input":{"command":document_patch}, "tool_use_id":"case6-document",
        }),
    );
    // Official-document-only patches use the durable root's existing document authority;
    // the product-effect denials above must not revive the older blanket document denial.
    assert!(document["hookSpecificOutput"]["permissionDecision"].is_null(), "{document}");
    fs::create_dir_all(fixture.bootstrap_root.join("ody_doc")).unwrap();
    for name in ["starter.md", "ender.md", "ody_doc/05_read_before_path_that.md"] {
        let response = case4_run_hook(
            &fixture,
            &fixture.executable,
            serde_json::json!({
                "session_id":"session-old", "turn_id":"turn-stage4-owner",
                "hook_event_name":"PreToolUse", "tool_name":"apply_patch",
                "tool_input":{"command":format!("*** Begin Patch\n*** Update File: {}\n@@\n-a\n+b\n*** End Patch", fixture.bootstrap_root.join(name).display())},
                "tool_use_id":format!("case12-document-{name}"),
            }),
        );
        assert!(response["hookSpecificOutput"]["permissionDecision"].is_null(), "{response}");
    }
    assert_eq!(c18_snapshot(&fixture.canonical), before);
}

#[test]
fn case8_session_restart_automatically_continues_with_scope_and_trace() {
    use ody_application::ports::raw_evidence_reader::RawEvidenceReader;
    use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;

    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::AwaitingInjection, None);
    let (before, state) = c18_snapshot(&fixture.canonical);
    let start = serde_json::json!({
        "session_id":"restarted-session", "hook_event_name":"SessionStart", "source":"startup"
    });
    let response = case4_run_hook(&fixture, &fixture.executable, start.clone());
    assert!(response["systemMessage"].as_str().unwrap().contains("cycle-1"));
    assert_eq!(c18_snapshot(&fixture.canonical), (before.clone(), state));
    let read_trace = || {
        SqliteRawEvidenceReader::open_read_only(
            fixture.bootstrap_root.join(".xavi/development_trace.sqlite3"),
        )
        .unwrap()
        .list_cycle("cycle-1")
        .unwrap()
    };
    let started = read_trace();
    let receipt = started.iter().find(|row| row.kind_raw == "SessionStart").unwrap();
    assert_eq!(serde_json::from_str::<serde_json::Value>(&receipt.body).unwrap(), start);
    assert!(receipt.user_turn_id.is_none(), "a session start must not manufacture a turn");

    let cargo = serde_json::json!({
        "session_id":"restarted-session", "turn_id":"first-turn",
        "hook_event_name":"PreToolUse", "tool_name":"Bash",
        "tool_input":{"command":"cargo test"}, "tool_use_id":"restarted-cargo"
    });
    let patch = serde_json::json!({
        "session_id":"restarted-session", "turn_id":"first-turn",
        "hook_event_name":"PreToolUse", "tool_name":"apply_patch",
        "tool_input":{"command":"*** Begin Patch\n*** Update File: project/src/main.rs\n@@\n-a\n+b\n*** End Patch"},
        "tool_use_id":"restarted-patch"
    });
    let mut bootstrap_patch = patch.clone();
    bootstrap_patch["tool_input"]["command"] = serde_json::json!(
        "*** Begin Patch\n*** Update File: apps/ody-bootstrap/src/main.rs\n@@\n-a\n+b\n*** End Patch"
    );
    bootstrap_patch["tool_use_id"] = serde_json::json!("bootstrap-patch");
    for tool in [&cargo, &patch, &bootstrap_patch] {
        let response = case4_run_hook(&fixture, &fixture.executable, tool.clone());
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny");
    }
    assert_eq!(c18_snapshot(&fixture.canonical), (before.clone(), state));

    let history_before_auto =
        fs::read(fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3")).unwrap();
    let prompt = serde_json::json!({
        "session_id":"restarted-session", "turn_id":"first-turn",
        "hook_event_name":"UserPromptSubmit", "prompt":"이전 작업을 계속 진행해줘"
    });
    let response = case4_run_hook(&fixture, &fixture.executable, prompt.clone());
    let next: serde_json::Value = serde_json::from_str(
        response["hookSpecificOutput"]["additionalContext"].as_str().unwrap(),
    )
    .expect("automatic handoff must return an executable operation contract, not a failure notice");
    assert_eq!(next["schema"], "xavi.next_operation.v1");
    let (after, after_state) = c18_snapshot(&fixture.canonical);
    assert_eq!(after_state, state);
    assert_eq!(after.len(), before.len() + 1);
    assert_eq!(&after[..before.len()], before.as_slice());
    assert_eq!(after.last().unwrap().source().payload(), serde_json::to_vec(&prompt).unwrap());
    assert_eq!(c21_recovery_authority(&fixture).runtime_session_id(), "restarted-session");
    assert_eq!(c21_history_shape(&fixture), (2, 1));
    let history = ProjectHistoryStoreFactory::new()
        .open_read_only(&fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3"))
        .unwrap();
    let projects = history.read_project_ids().unwrap();
    let lifecycle = history.read_lifecycle(&projects[0]).unwrap();
    let segments = lifecycle.state().segments();
    assert_eq!(segments[0].logical_cycle_id(), segments[1].logical_cycle_id());
    assert_eq!(segments[0].runtime_session_id(), "session-old");
    assert_eq!(segments[1].runtime_session_id(), "restarted-session");
    assert_eq!(segments[1].continued_from_segment_id(), Some(segments[0].segment_id()));
    // Recreate the canonical-committed / History-not-committed crash boundary.
    fs::write(fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3"), history_before_auto)
        .unwrap();
    case4_run_hook(&fixture, &fixture.executable, prompt.clone());
    assert_eq!(c21_history_shape(&fixture), (2, 1));
    assert_eq!(c18_snapshot(&fixture.canonical), (after.clone(), state));
    let history_before_replay =
        fs::read(fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3")).unwrap();
    case4_run_hook(&fixture, &fixture.executable, prompt);
    assert_eq!(c18_snapshot(&fixture.canonical), (after.clone(), state));
    assert_eq!(
        fs::read(fixture.bootstrap_root.join(".xavi/bootstrap_history.sqlite3")).unwrap(),
        history_before_replay
    );
    for tool in [&cargo, &patch, &bootstrap_patch] {
        let response = case4_run_hook(&fixture, &fixture.executable, tool.clone());
        assert_eq!(response["hookSpecificOutput"]["permissionDecision"], "deny");
    }
    let stop = serde_json::json!({
        "session_id":"restarted-session", "turn_id":"first-turn",
        "hook_event_name":"Stop", "stop_hook_active":false, "last_assistant_message":"진행 상황"
    });
    case4_run_hook(&fixture, &fixture.executable, stop);
    assert_eq!(c18_snapshot(&fixture.canonical), (after, state));
    assert_eq!(
        ProjectCodexHookManager::new(&fixture.bootstrap_root)
            .unwrap()
            .resolve_installed_association(&fixture.installation_id)
            .unwrap(),
        ProjectHookAssociation::Bound("cycle-1".into())
    );
    let trace = read_trace();
    assert!(trace.iter().any(|row| row.kind_raw == "Stop" && row.body.contains("진행 상황")));
    assert!(
        trace.iter().any(|row| row.kind_raw == "XaviPreToolDecision" && row.body.contains("deny"))
    );
}
#[test]
#[allow(clippy::too_many_lines)]
fn same_session_recovery_negative_root_matrix_is_mutation_free() {
    const WRONG_INSTALLATION_ID: &str =
        "a1a2a3a4a5a6a7a8a9aaabacadaeafa0a1a2a3a4a5a6a7a8a9aaabacadaeafa0";
    const AMBIGUOUS_INSTALLATION_ID: &str =
        "b1b2b3b4b5b6b7b8b9babbbcbdbebfb0b1b2b3b4b5b6b7b8b9babbbcbdbebfb0";
    const TERMINAL_INSTALLATION_ID: &str =
        "c1c2c3c4c5c6c7c8c9cacbcccdcecfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfc0";

    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::AwaitingInjection, None);
    let before = C21A1InvariantSnapshot::capture(&fixture);

    let prompt_cases = [
        serde_json::json!({
            "session_id": "session-old",
            "turn_id": "turn-stage4-owner",
            "hook_event_name": "UserPromptSubmit",
            "prompt": FORMAL_CYCLE_RECOVERY_MARKER,
        }),
        serde_json::json!({
            "session_id": "session-old",
            "turn_id": "turn-c21-negative-continue",
            "hook_event_name": "UserPromptSubmit",
            "prompt": FORMAL_CYCLE_PLAN_DECISION_MARKER,
        }),
        serde_json::json!({
            "session_id": "session-old",
            "turn_id": "turn-c21-negative-start",
            "hook_event_name": "UserPromptSubmit",
            "prompt": FORMAL_CYCLE_START_MARKER,
        }),
    ];
    for raw in prompt_cases.map(|value| serde_json::to_vec(&value).unwrap()) {
        let _ = try_run_waiting_recovery_prompt(&fixture, &raw);
        before.assert_preserved(&fixture, &before.records, before.state);
    }

    let child = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-old",
        "turn_id": "turn-c21-negative-child",
        "hook_event_name": "SubagentStop",
        "agent_id": "019f8575-4b98-74a3-a569-8a2d8f89b2ff",
        "agent_type": "default",
        "stop_hook_active": false,
        "last_assistant_message": FORMAL_CYCLE_RECOVERY_MARKER,
    }))
    .unwrap();
    let _ = try_run_waiting_recovery_prompt(&fixture, &child);
    before.assert_preserved(&fixture, &before.records, before.state);

    let direct_raw = c21_same_session_recovery_raw("turn-c21-negative-direct");
    let latest_record_id = before.records.last().unwrap().source().record_id();
    let exact_source = formal_handoff_source(
        "cycle-1-c21-negative-direct",
        CanonicalStage::ImplementationPlanning,
        "session-old",
        "turn-c21-negative-direct",
        latest_record_id,
        &direct_raw,
    );
    let wrong_root = RecoveryAuthority::new(
        fixture.bootstrap_root.to_str().unwrap(),
        "session-old",
        "orchestra",
    )
    .unwrap();
    assert!(
        ControlBoundaryService::new(CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory::new().open_existing(&fixture.canonical).unwrap(),
        ))
        .append_runtime_handoff("cycle-1", &exact_source, &wrong_root)
        .is_err()
    );
    before.assert_preserved(&fixture, &before.records, before.state);

    assert!(
        ControlBoundaryService::new(CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory::new().open_existing(&fixture.canonical).unwrap(),
        ))
        .append_runtime_handoff("cycle-other", &exact_source, &before.authority)
        .is_err()
    );
    before.assert_preserved(&fixture, &before.records, before.state);

    let wrong_head_source = formal_handoff_source(
        "cycle-1-c21-negative-wrong-head",
        CanonicalStage::ImplementationPlanning,
        "session-old",
        "turn-c21-negative-wrong-head",
        "cycle-1-not-the-canonical-head",
        &c21_same_session_recovery_raw("turn-c21-negative-wrong-head"),
    );
    assert!(
        ControlBoundaryService::new(CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory::new().open_existing(&fixture.canonical).unwrap(),
        ))
        .append_runtime_handoff("cycle-1", &wrong_head_source, &before.authority)
        .is_err()
    );
    before.assert_preserved(&fixture, &before.records, before.state);

    let mut wrong_installation_input = direct_raw.as_slice();
    let mut wrong_installation_output = Vec::new();
    let _ = with_test_hook_executable(&fixture.executable, || {
        run_with_io(
            &[
                "handle-project".to_owned(),
                "--repo-root".to_owned(),
                fixture.bootstrap_root.to_str().unwrap().to_owned(),
                "--installation-id".to_owned(),
                WRONG_INSTALLATION_ID.to_owned(),
            ],
            &mut wrong_installation_input,
            &mut wrong_installation_output,
        )
    });
    before.assert_preserved(&fixture, &before.records, before.state);

    let mut wrong_repository_input = direct_raw.as_slice();
    let mut wrong_repository_output = Vec::new();
    let wrong_repository = fixture.bootstrap_root.join("missing-project-root");
    let _ = with_test_hook_executable(&fixture.executable, || {
        run_with_io(
            &[
                "handle-project".to_owned(),
                "--repo-root".to_owned(),
                wrong_repository.to_str().unwrap().to_owned(),
                "--installation-id".to_owned(),
                fixture.installation_id.clone(),
            ],
            &mut wrong_repository_input,
            &mut wrong_repository_output,
        )
    });
    before.assert_preserved(&fixture, &before.records, before.state);

    let ambiguous = seed_recovery_fixture(
        &directory.0,
        "c21-a1-negative-ambiguous",
        AMBIGUOUS_INSTALLATION_ID,
        RecoveryFixtureState::Ambiguous,
    );
    let ambiguous_before = C21A1InvariantSnapshot::capture(&ambiguous);
    let ambiguous_raw = c21_same_session_recovery_raw("turn-c21-negative-ambiguous");
    let _ = try_run_waiting_recovery_prompt(&ambiguous, &ambiguous_raw);
    ambiguous_before.assert_preserved(
        &ambiguous,
        &ambiguous_before.records,
        ambiguous_before.state,
    );

    let terminal = seed_c21_f_final_close_fixture(
        &directory.0,
        "c21-a1-negative-terminal",
        TERMINAL_INSTALLATION_ID,
    )
    .hook;
    let manager = ProjectCodexHookManager::new(&terminal.bootstrap_root).unwrap();
    assert!(
        manager
            .rebind_terminal_cycle(TERMINAL_INSTALLATION_ID, "cycle-2", |_| {
                Err::<PathBuf, _>("intentional terminal-pending fixture")
            })
            .is_err()
    );
    assert_eq!(
        manager.resolve_installed_association(TERMINAL_INSTALLATION_ID).unwrap(),
        ProjectHookAssociation::TerminalPending {
            active_cycle_id: "cycle-1".to_owned(),
            pending_cycle_id: "cycle-2".to_owned(),
        }
    );
    let history_path = terminal.bootstrap_root.join(".xavi/bootstrap_history.sqlite3");
    let receipt_path = terminal.bootstrap_root.join(".xavi/codex-hooks/receipt.json");
    let byte_paths = [&terminal.canonical, &history_path, &receipt_path];
    let bytes_before = byte_paths.map(|path| fs::read(path).unwrap());
    let terminal_raw = c21_same_session_recovery_raw("turn-c21-negative-terminal");
    let output: serde_json::Value =
        serde_json::from_slice(&run_waiting_recovery_prompt(&terminal, &terminal_raw)).unwrap();
    assert_eq!(output["decision"], "block");
    assert_eq!(byte_paths.map(|path| fs::read(path).unwrap()), bytes_before);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RecoveryFixtureState {
    Prepared,
    OrchestraPlan,
    UserApproval,
    UnboundUserApproval,
    UserClarification,
    BlockedUserRequest,
    Pending,
    Ambiguous,
}

#[allow(clippy::too_many_lines)]
fn seed_recovery_fixture(
    parent: &Path,
    name: &str,
    installation_id: &str,
    target: RecoveryFixtureState,
) -> WaitingRecoveryFixture {
    seed_recovery_fixture_with_source_executable(parent, name, installation_id, target, None)
}

#[allow(clippy::too_many_lines)]
fn seed_recovery_fixture_with_source_executable(
    parent: &Path,
    name: &str,
    installation_id: &str,
    target: RecoveryFixtureState,
    source_executable: Option<&Path>,
) -> WaitingRecoveryFixture {
    let bootstrap_root = parent.join(name);
    for relative in [".xavi", "apps/ody-bootstrap", "systems/project-system", "target", "project"]
    {
        fs::create_dir_all(bootstrap_root.join(relative)).unwrap();
    }
    for relative in [
        "Cargo.toml",
        "Cargo.lock",
        "starter.md",
        "WORKFLOW.md",
        "apps/ody-bootstrap/Cargo.toml",
        "systems/project-system/Cargo.toml",
    ] {
        fs::write(bootstrap_root.join(relative), b"fixture\n").unwrap();
    }
    let executable = bootstrap_root.join("target/ody-bootstrap-fixture");
    if let Some(source_executable) = source_executable {
        fs::copy(source_executable, &executable).unwrap();
    } else {
        fs::write(&executable, b"fixture executable\n").unwrap();
    }
    assert!(Command::new("git").arg("init").arg(&bootstrap_root).status().unwrap().success());
    let project_root = bootstrap_root.join("project");
    assert!(Command::new("git").arg("init").arg(&project_root).status().unwrap().success());
    let bootstrap_root = fs::canonicalize(bootstrap_root).unwrap();
    let project_root = fs::canonicalize(project_root).unwrap();
    let executable = fs::canonicalize(executable).unwrap();
    resolve_project_roots_with_executable(bootstrap_root.to_str().unwrap(), &executable).unwrap();

    let manager = ProjectCodexHookManager::new(&bootstrap_root).unwrap();
    let plan = manager.setup_plan(&executable, installation_id).unwrap();
    manager
        .setup(&ProjectHookSetupInput {
            source_executable: executable.clone(),
            installation_id: plan.installation_id,
            candidate_sha256: plan.candidate_sha256,
            legacy_repair_database_path: None,
            legacy_repair_cycle_id: None,
        })
        .unwrap();
    let canonical = bootstrap_root.join(".xavi/cycles/cycle-1/canonical.sqlite3");
    if target == RecoveryFixtureState::Pending {
        assert!(
            manager
                .bind_initial_cycle(installation_id, "cycle-1", |_cycle_id| {
                    Err::<PathBuf, _>("intentional pending fixture")
                })
                .is_err()
        );
        assert_eq!(
            manager.resolve_installed_association(installation_id).unwrap(),
            ProjectHookAssociation::Pending("cycle-1".to_owned()),
        );
        return WaitingRecoveryFixture {
            bootstrap_root,
            project_root,
            executable,
            canonical,
            installation_id: installation_id.to_owned(),
        };
    }
    if target == RecoveryFixtureState::UnboundUserApproval {
        prepare_empty_cycle(&bootstrap_root, "cycle-1").unwrap();
    } else {
        manager
            .bind_initial_cycle(installation_id, "cycle-1", |cycle_id| {
                prepare_empty_cycle(&bootstrap_root, cycle_id)
            })
            .unwrap();
    }
    if target == RecoveryFixtureState::Prepared {
        return WaitingRecoveryFixture {
            bootstrap_root,
            project_root,
            executable,
            canonical,
            installation_id: installation_id.to_owned(),
        };
    }
    let start_raw = serde_json::to_vec(&serde_json::json!({
        "session_id": "session-old",
        "turn_id": "turn-old",
        "hook_event_name": "UserPromptSubmit",
        "prompt": format!("{FORMAL_CYCLE_START_MARKER} waiting recovery fixture"),
    }))
    .unwrap();
    let start = CodexHookInput::parse(start_raw).unwrap();
    route_user_prompt(
        &start,
        &canonical,
        &RootContext {
            cycle_id: "cycle-1",
            bootstrap_root: bootstrap_root.to_str().unwrap(),
            project_root: project_root.to_str().unwrap(),
            logical_id: "orchestra",
        },
    )
    .unwrap();

    let evidence = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&canonical).unwrap(),
    );
    let stage_one = evidence.replay_cycle("cycle-1").unwrap();
    let request_record_id =
        evidence.read_cycle("cycle-1").unwrap().first().unwrap().source().record_id().to_owned();
    if target == RecoveryFixtureState::BlockedUserRequest {
        let blocked = CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: "cycle-1-user-request-blocked".to_owned(),
                cycle_id: "cycle-1".to_owned(),
                source_ref: "test:cycle-1-user-request-blocked".to_owned(),
                stage: CanonicalStage::UserRequest,
                role: CanonicalRole::Orchestra,
                kind: CanonicalSourceKind::OrchestraJudgment,
                captured_at: "unix-nanos:2".to_owned(),
                runtime: RuntimeProvenance::new(
                    ProvenanceRef::known("runtime_session_ref", "session-old").unwrap(),
                    ProvenanceRef::known("runtime_turn_ref", "turn-old").unwrap(),
                    ProvenanceRef::known("logical_agent_id", "orchestra").unwrap(),
                    ProvenanceRef::Unavailable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids: vec![request_record_id],
            },
            b"user request blocked".to_vec(),
        )
        .unwrap();
        evidence
            .append_judgment(
                stage_one,
                1,
                blocked,
                JudgmentKind::Blocked,
                "user request blocked",
                NextDecision::RemainBlocked,
            )
            .unwrap();
        assert!(matches!(
            evidence.replay_cycle("cycle-1").unwrap().view(),
            CycleStateView::Blocked(attempt)
                if attempt.stage() == CanonicalStage::UserRequest
        ));
        return WaitingRecoveryFixture {
            bootstrap_root,
            project_root,
            executable,
            canonical,
            installation_id: installation_id.to_owned(),
        };
    }
    if target == RecoveryFixtureState::Ambiguous {
        let malformed_recovery = CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: "cycle-1-malformed-recovery".to_owned(),
                cycle_id: "cycle-1".to_owned(),
                source_ref: "test:cycle-1-malformed-recovery".to_owned(),
                stage: CanonicalStage::UserRequest,
                role: CanonicalRole::User,
                kind: CanonicalSourceKind::UserBoundary,
                captured_at: "unix-nanos:2".to_owned(),
                runtime: RuntimeProvenance::new(
                    ProvenanceRef::known("runtime_session_ref", "session-new").unwrap(),
                    ProvenanceRef::known("runtime_turn_ref", "turn-malformed-recovery").unwrap(),
                    ProvenanceRef::known("logical_agent_id", "xavi-user").unwrap(),
                    ProvenanceRef::NotApplicable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids: vec![request_record_id.clone(), request_record_id],
            },
            serde_json::to_vec(&serde_json::json!({
                "session_id": "session-new",
                "turn_id": "turn-malformed-recovery",
                "hook_event_name": "UserPromptSubmit",
                "prompt": FORMAL_CYCLE_RECOVERY_MARKER,
            }))
            .unwrap(),
        )
        .unwrap();
        evidence.append_source(stage_one, 1, malformed_recovery).unwrap();
        let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory::new().open_read_only(&canonical).unwrap(),
        ));
        let authority = control.recovery_authority("cycle-1").unwrap();
        assert_eq!(
            control.recover("cycle-1", &authority).unwrap().recovery_integrity(),
            RecoveryIntegrity::Ambiguous,
        );
        return WaitingRecoveryFixture {
            bootstrap_root,
            project_root,
            executable,
            canonical,
            installation_id: installation_id.to_owned(),
        };
    }
    if target == RecoveryFixtureState::UserClarification {
        let clarification = CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: "cycle-1-clarification-required".to_owned(),
                cycle_id: "cycle-1".to_owned(),
                source_ref: "test:cycle-1-clarification-required".to_owned(),
                stage: CanonicalStage::UserRequest,
                role: CanonicalRole::Orchestra,
                kind: CanonicalSourceKind::OrchestraJudgment,
                captured_at: "unix-nanos:2".to_owned(),
                runtime: RuntimeProvenance::new(
                    ProvenanceRef::known("runtime_session_ref", "session-old").unwrap(),
                    ProvenanceRef::known("runtime_turn_ref", "turn-old").unwrap(),
                    ProvenanceRef::known("logical_agent_id", "orchestra").unwrap(),
                    ProvenanceRef::Unavailable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids: vec![request_record_id],
            },
            b"clarification required".to_vec(),
        )
        .unwrap();
        evidence
            .append_judgment(
                stage_one,
                1,
                clarification,
                JudgmentKind::ClarificationRequired,
                "clarification required",
                NextDecision::Wait {
                    reason: WaitReason::UserClarification,
                    resume_at: CanonicalStage::UserRequest,
                },
            )
            .unwrap();
        return WaitingRecoveryFixture {
            bootstrap_root,
            project_root,
            executable,
            canonical,
            installation_id: installation_id.to_owned(),
        };
    }
    let accepted = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "cycle-1-request-accepted".to_owned(),
            cycle_id: "cycle-1".to_owned(),
            source_ref: "test:cycle-1-request-accepted".to_owned(),
            stage: CanonicalStage::UserRequest,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::OrchestraJudgment,
            captured_at: "unix-nanos:2".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", "session-old").unwrap(),
                ProvenanceRef::known("runtime_turn_ref", "turn-old").unwrap(),
                ProvenanceRef::known("logical_agent_id", "orchestra").unwrap(),
                ProvenanceRef::Unavailable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec![request_record_id],
        },
        b"request accepted".to_vec(),
    )
    .unwrap();
    evidence
        .append_judgment(
            stage_one,
            1,
            accepted,
            JudgmentKind::RequestAccepted,
            "request accepted",
            NextDecision::Enter(CanonicalStage::OrchestraPlan),
        )
        .unwrap();

    if target == RecoveryFixtureState::OrchestraPlan {
        return WaitingRecoveryFixture {
            bootstrap_root,
            project_root,
            executable,
            canonical,
            installation_id: installation_id.to_owned(),
        };
    }

    let stage_two = evidence.replay_cycle("cycle-1").unwrap();
    let plan = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "cycle-1-orchestra-plan".to_owned(),
            cycle_id: "cycle-1".to_owned(),
            source_ref: "test:cycle-1-orchestra-plan".to_owned(),
            stage: CanonicalStage::OrchestraPlan,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::OrchestraPlan,
            captured_at: "unix-nanos:3".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", "session-old").unwrap(),
                ProvenanceRef::known("runtime_turn_ref", "turn-old").unwrap(),
                ProvenanceRef::known("logical_agent_id", "orchestra").unwrap(),
                ProvenanceRef::Unavailable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec!["cycle-1-request-accepted".to_owned()],
        },
        DelegatedPlanAuthority::new("waiting recovery plan", "revision-1").unwrap().encode(),
    )
    .unwrap();
    evidence.append_source(stage_two, 2, plan).unwrap();
    let plan_ready = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "cycle-1-plan-ready".to_owned(),
            cycle_id: "cycle-1".to_owned(),
            source_ref: "test:cycle-1-plan-ready".to_owned(),
            stage: CanonicalStage::OrchestraPlan,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::OrchestraJudgment,
            captured_at: "unix-nanos:4".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", "session-old").unwrap(),
                ProvenanceRef::known("runtime_turn_ref", "turn-old").unwrap(),
                ProvenanceRef::known("logical_agent_id", "orchestra").unwrap(),
                ProvenanceRef::Unavailable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec!["cycle-1-orchestra-plan".to_owned()],
        },
        b"plan ready".to_vec(),
    )
    .unwrap();
    evidence
        .append_judgment(
            stage_two,
            3,
            plan_ready,
            JudgmentKind::PlanReadyForApproval,
            "plan ready",
            NextDecision::Wait {
                reason: WaitReason::UserApproval,
                resume_at: CanonicalStage::UserApproval,
            },
        )
        .unwrap();
    assert!(matches!(
        evidence.replay_cycle("cycle-1").unwrap().view(),
        CycleStateView::Waiting {
            reason: WaitReason::UserApproval,
            resume_at: CanonicalStage::UserApproval,
            ..
        }
    ));
    if target == RecoveryFixtureState::UnboundUserApproval {
        assert_eq!(
            manager.resolve_installed_association(installation_id).unwrap(),
            ProjectHookAssociation::Unbound,
        );
    }

    WaitingRecoveryFixture {
        bootstrap_root,
        project_root,
        executable,
        canonical,
        installation_id: installation_id.to_owned(),
    }
}

fn assert_continue_response(output: &[u8], _raw: &[u8]) {
    let mut output: serde_json::Value = serde_json::from_slice(output).unwrap();
    if let Some(notice) = output.as_object_mut().unwrap().remove("systemMessage") {
        assert!(notice.as_str().unwrap().starts_with("[Ody] "));
        assert!(!notice.as_str().unwrap().contains("활동 기록 실패"), "{notice}");
    }
    assert_eq!(output, serde_json::json!({}));
}

fn run_waiting_recovery_prompt(fixture: &WaitingRecoveryFixture, raw: &[u8]) -> Vec<u8> {
    try_run_waiting_recovery_prompt(fixture, raw).unwrap()
}

fn try_run_waiting_recovery_prompt(
    fixture: &WaitingRecoveryFixture,
    raw: &[u8],
) -> super::EntryResult<Vec<u8>> {
    let mut input = raw;
    let mut output = Vec::new();
    with_test_hook_executable(&fixture.executable, || {
        run_with_io(
            &[
                "handle-project".to_owned(),
                "--repo-root".to_owned(),
                fixture.bootstrap_root.to_str().unwrap().to_owned(),
                "--installation-id".to_owned(),
                fixture.installation_id.clone(),
            ],
            &mut input,
            &mut output,
        )
    })?;
    Ok(output)
}

fn run_waiting_recovery_prompt_with_installation(
    fixture: &WaitingRecoveryFixture,
    raw: &[u8],
    installation_id: &str,
) -> Vec<u8> {
    let mut input = raw;
    let mut output = Vec::new();
    with_test_hook_executable(&fixture.executable, || {
        run_with_io(
            &[
                "handle-project".to_owned(),
                "--repo-root".to_owned(),
                fixture.bootstrap_root.to_str().unwrap().to_owned(),
                "--installation-id".to_owned(),
                installation_id.to_owned(),
            ],
            &mut input,
            &mut output,
        )
    })
    .unwrap();
    output
}

fn formal_handoff_source(
    record_id: &str,
    stage: CanonicalStage,
    session_id: &str,
    turn_id: &str,
    predecessor_id: &str,
    raw: &[u8],
) -> CanonicalSourceEnvelope {
    CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: record_id.to_owned(),
            cycle_id: "cycle-1".to_owned(),
            source_ref: format!("test:{record_id}"),
            stage,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: format!("unix-nanos:{turn_id}"),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", session_id).unwrap(),
                ProvenanceRef::known("runtime_turn_ref", turn_id).unwrap(),
                ProvenanceRef::known("logical_agent_id", "xavi-user").unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec![predecessor_id.to_owned()],
        },
        raw.to_vec(),
    )
    .unwrap()
}

fn stored_request_is_formal(
    directory: &TestDirectory,
    payload_session: &str,
    payload_turn: &str,
    stored_session: &str,
    stored_turn: &str,
    prompt: &str,
) -> bool {
    let repository = directory.repository();
    let canonical = repository.join(".xavi/cycles/cycle-1/canonical.sqlite3");
    drop(CanonicalEvidenceStoreFactory::new().create_new(&canonical).unwrap());
    let raw = serde_json::to_vec(&serde_json::json!({
        "session_id": payload_session,
        "turn_id": payload_turn,
        "hook_event_name": "UserPromptSubmit",
        "prompt": prompt,
    }))
    .unwrap();
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "cycle-1-user-request".to_owned(),
            cycle_id: "cycle-1".to_owned(),
            source_ref: "test:user-prompt".to_owned(),
            stage: CanonicalStage::UserRequest,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: "unix-nanos:1".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", stored_session).unwrap(),
                ProvenanceRef::known("runtime_turn_ref", stored_turn).unwrap(),
                ProvenanceRef::known("logical_agent_id", "xavi-user").unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: Vec::new(),
        },
        raw,
    )
    .unwrap();
    let authority =
        RecoveryAuthority::new(repository.to_str().unwrap(), stored_session, "root-agent").unwrap();
    ControlBoundaryService::new(CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_existing(&canonical).unwrap(),
    ))
    .append_request("cycle-1", &source, &authority)
    .unwrap();
    let records = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory::new().open_read_only(&canonical).unwrap(),
    )
    .read_cycle("cycle-1")
    .unwrap();
    stored_source_is_formal_turn(&records, 0)
}
