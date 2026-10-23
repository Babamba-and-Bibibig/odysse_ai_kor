//! Raw-fixture proof for the thin Codex hook edge.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use serde_json::{Value, json};
use ody_domain::canonical_evidence::Sha256Digest;
use ody_project_system::codex_hook::{
    BashAdmission, BashAdmissionBegin, BashAdmissionCompletion, BashAdmissionError,
    BashAdmissionExecutionKind, BashAdmissionIssue, BashAdmissionPostOutcome, BashAdmissionStore,
    BashStdinExpectation, CapabilityLimitation, CodexHookInput, CodexHookParseError,
    CodexHookResponse, CodexHookResponseError, CompactPhase, HookRoute, NoOpReason,
    generate_hook_admission_token,
};

fn parse(raw: &str) -> CodexHookInput {
    CodexHookInput::parse(raw.as_bytes()).expect("fixture should parse")
}

#[test]
fn case1_wait_outcomes_preserve_notifications_input_errors_and_unknown_results() {
    use ody_project_system::codex_hook::activity::DelegatedWaitOutcome as Outcome;
    for tool in ["wait_agent", "collaboration.wait_agent", "collaboration_wait_agent", "collaborationwait_agent"] {
        for (response, expected) in [
            (json!({"timed_out":true,"message":"Wait timed out."}), Outcome::TimedOut),
            (json!({"timed_out":false,"message":"Wait completed."}), Outcome::Notification),
            (json!({"timed_out":false,"message":"Wait completed.\n\nRequested timeout of 1ms was clamped to the minimum of 10000ms."}), Outcome::Notification),
            (json!({"timed_out":false,"message":"Wait interrupted by new input."}), Outcome::UserInput),
            (json!({"isError":true}), Outcome::ToolError),
            (json!({"timed_out":true,"message":"Wait completed."}), Outcome::Unknown),
            (json!({"timed_out":true}), Outcome::Unknown),
            (json!({"timed_out":false,"message":"Wait completed.\n\nother prose"}), Outcome::Unknown),
            (json!("Wait timed out."), Outcome::Unknown),
        ] {
            for response in [response.clone(), json!(response.to_string())] {
                let input = parse(&json!({"session_id":"s", "turn_id":"t", "hook_event_name":"PostToolUse",
                    "tool_name":tool, "tool_use_id":"call", "tool_input":{"timeout_ms":60000},
                    "tool_response":response}).to_string());
                assert_eq!(input.tool_activity().unwrap().delegated_wait_outcome(), Some(expected));
                assert_eq!(input.has_delegated_wait_notification(), expected == Outcome::Notification);
                assert_eq!(input.has_delegated_wait_event(),
                    matches!(expected, Outcome::Notification | Outcome::UserInput));
                assert_eq!(input.progress_evidence_identity().is_some(),
                    matches!(expected, Outcome::Notification | Outcome::UserInput | Outcome::ToolError));
            }
        }
        let pre = parse(&json!({"session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse",
            "tool_name":tool, "tool_use_id":"call", "tool_input":{}}).to_string());
        assert_eq!(pre.tool_activity().unwrap().delegated_wait_outcome(), Some(Outcome::Pending));
        assert!(pre.progress_evidence_identity().is_none());
    }
    let other = parse(&json!({"session_id":"s", "turn_id":"t", "hook_event_name":"PostToolUse",
        "tool_name":"another_wait_agent", "tool_use_id":"call", "tool_input":{},
        "tool_response":{"timed_out":true}}).to_string());
    assert_eq!(other.tool_activity().unwrap().delegated_wait_outcome(), None);
    assert!(other.progress_evidence_identity().is_some());
}

#[test]
fn case20_pre_tool_accessor_distinguishes_pre_from_post() {
    let pre = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"pwd"},"tool_use_id":"tool-1"}"#,
    );
    let post = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"pwd"},"tool_response":"ok","tool_use_id":"tool-1"}"#,
    );

    assert!(pre.is_pre_tool_use());
    assert!(!post.is_pre_tool_use());
}

#[test]
fn case4_exact_bash_observations_preserve_identity_command_and_original_input() {
    let pre = parse(
        r#"{"session_id":"session-1","turn_id":"turn-pre","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"printf ready","description":"probe","timeout_ms":1500},"tool_use_id":"tool-pre"}"#,
    );
    let post = parse(
        r#"{"session_id":"session-1","turn_id":"turn-post","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"printf ready","description":"probe","timeout_ms":1500},"tool_response":"ready","tool_use_id":"tool-post"}"#,
    );

    let pre_observation = pre.bash_pre_tool().expect("exact Bash Pre should be observable");
    assert_eq!(pre_observation.session_id(), "session-1");
    assert_eq!(pre_observation.turn_id(), "turn-pre");
    assert_eq!(pre_observation.tool_use_id(), "tool-pre");
    assert_eq!(pre_observation.command(), "printf ready");
    assert_eq!(
        pre_observation.tool_input(),
        &json!({"command": "printf ready", "description": "probe", "timeout_ms": 1500})
    );
    assert_eq!(
        pre_observation.updated_input_with_command("protected-command").unwrap(),
        json!({
            "command": "protected-command",
            "description": "probe",
            "timeout_ms": 1500,
        })
    );
    assert_eq!(
        pre_observation.updated_input_with_command("  "),
        Err(CodexHookResponseError::InvalidUpdatedInput)
    );

    let post_observation = post.bash_post_tool().expect("exact Bash Post should be observable");
    assert_eq!(post_observation.session_id(), "session-1");
    assert_eq!(post_observation.turn_id(), "turn-post");
    assert_eq!(post_observation.tool_use_id(), "tool-post");
    assert_eq!(post_observation.command(), "printf ready");
    assert_eq!(post_observation.tool_input(), pre_observation.tool_input());

    let delegated = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PreToolUse","tool_name":"spawn_agent","tool_input":{"task_name":"review","message":"inspect"},"tool_use_id":"tool-delegated"}"#,
    );
    assert_eq!(delegated.classify(), HookRoute::DelegatedDispatchCandidate);
    assert!(delegated.bash_pre_tool().is_none());
    assert!(
        parse(
            r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PreToolUse","tool_name":"bash","tool_input":{"command":"pwd"},"tool_use_id":"tool-lower"}"#,
        )
        .bash_pre_tool()
        .is_none()
    );
}

#[test]
fn case4_exact_bash_observations_reject_missing_or_blank_commands() {
    for raw in [
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{},"tool_use_id":"tool-1"}"#,
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"  "},"tool_use_id":"tool-1"}"#,
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":7},"tool_response":"ignored","tool_use_id":"tool-1"}"#,
    ] {
        assert_eq!(
            CodexHookInput::parse(raw.as_bytes()),
            Err(CodexHookParseError::InvalidField("command"))
        );
    }
}

#[test]
fn case4_hook_admission_tokens_are_32_byte_lowercase_hex_values() {
    let first = generate_hook_admission_token().expect("OS randomness should be available");
    let second = generate_hook_admission_token().expect("OS randomness should be available");

    assert_eq!(first.len(), 64);
    assert!(first.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    assert_ne!(first, second);
}

static NEXT_CASE4_DIRECTORY: AtomicU64 = AtomicU64::new(0);

#[test]
fn runner_excludes_only_its_authenticated_pending_submit_judgment() {
    let directory = Case4AdmissionDirectory::new("runner-pending-exclusion");
    let store = directory.store();
    let admission = directory.admission_with_operation(
        "tool-runner",
        BashAdmissionExecutionKind::FreshExecution,
        "SubmitJudgment",
    );
    let token = "aa".repeat(32);
    let issued = store.issue(&admission, &token).unwrap();
    let heads = [(7, Sha256Digest::try_from_slice(&[0x23; 32]).unwrap())];
    assert!(store.unresolved_submit_judgment_at_heads(&heads).unwrap());
    assert!(
        !store
            .unresolved_submit_judgment_at_heads_except(&heads, Some(issued.admission_id()),)
            .unwrap()
    );
    store.begin_execution(issued.admission_id(), &token).unwrap();
    assert!(
        store
            .unresolved_submit_judgment_at_heads_except(&heads, Some(issued.admission_id()),)
            .unwrap()
    );
}

#[test]
fn continuation_rejects_only_old_pending_judgment_and_keeps_unknown_effect_unresolved() {
    let directory = Case4AdmissionDirectory::new("continuation-pending-vs-unknown");
    let store = directory.store();
    let heads = [
        (7, Sha256Digest::try_from_slice(&[0x23; 32]).unwrap()),
        (8, Sha256Digest::try_from_slice(&[0x24; 32]).unwrap()),
    ];
    let old = directory.admission_with_operation(
        "old-turn-pending",
        BashAdmissionExecutionKind::FreshExecution,
        "SubmitJudgment",
    );
    let token = "ad".repeat(32);
    let issued = store.issue(&old, &token).unwrap();
    assert!(store.unresolved_submit_judgment_at_heads(&heads).unwrap());
    {
        let _lock = store.try_cycle_control_lock().unwrap();
        assert_eq!(
            store.reject_pending_superseded_by_continuation("session-1", &heads).unwrap(),
            1
        );
    }
    assert!(
        store
            .admissions_directory()
            .join(format!("{}.pre-effect-rejected.json", issued.admission_id(),))
            .exists()
    );
    assert!(!store.unresolved_submit_judgment_at_heads(&heads).unwrap());
    assert!(store.begin_execution(issued.admission_id(), &token).is_err());

    let uncertain = directory.admission_with_operation(
        "old-turn-uncertain",
        BashAdmissionExecutionKind::FreshExecution,
        "SubmitJudgment",
    );
    let uncertain_token = "ae".repeat(32);
    let uncertain_issue = store.issue(&uncertain, &uncertain_token).unwrap();
    store.begin_execution(uncertain_issue.admission_id(), &uncertain_token).unwrap();
    store.mark_indeterminate(uncertain_issue.admission_id()).unwrap();
    {
        let _lock = store.try_cycle_control_lock().unwrap();
        assert_eq!(
            store.reject_pending_superseded_by_continuation("session-1", &heads).unwrap(),
            0
        );
    }
    assert!(store.unresolved_submit_judgment_at_heads(&heads).unwrap());
}

#[test]
fn case5_confirmed_no_effect_allows_new_admission_but_unknown_keeps_conflict() {
    let directory = Case4AdmissionDirectory::new("confirmed-no-effect");
    let store = directory.store();
    let first = directory.admission_with_operation(
        "tool-first",
        BashAdmissionExecutionKind::FreshExecution,
        "SubmitJudgment",
    );
    let first_token = "aa".repeat(32);
    let first_issue = store.issue(&first, &first_token).unwrap();
    assert!(store.unresolved_submit_judgment(7, &"23".repeat(32)).unwrap());
    assert!(store.mark_confirmed_no_effect(first_issue.admission_id()).is_err());
    store.begin_execution(first_issue.admission_id(), &first_token).unwrap();
    assert!(matches!(
        store.mark_confirmed_no_effect(first_issue.admission_id()).unwrap(),
        BashAdmissionPostOutcome::ConfirmedNoEffect { .. }
    ));
    assert!(!store.unresolved_submit_judgment(7, &"23".repeat(32)).unwrap());

    let second = directory.admission_with_operation(
        "tool-second",
        BashAdmissionExecutionKind::FreshExecution,
        "SubmitJudgment",
    );
    let second_token = "bb".repeat(32);
    let second_issue = store.issue(&second, &second_token).unwrap();
    store.begin_execution(second_issue.admission_id(), &second_token).unwrap();
    store.mark_indeterminate(second_issue.admission_id()).unwrap();
    assert!(store.unresolved_submit_judgment(7, &"23".repeat(32)).unwrap());
    let third = directory.admission_with_operation(
        "tool-third",
        BashAdmissionExecutionKind::FreshExecution,
        "SubmitJudgment",
    );
    assert_eq!(
        store.issue(&third, &"cc".repeat(32)),
        Err(BashAdmissionError::EffectAuthorityConflict)
    );
}

struct Case4AdmissionDirectory {
    root: PathBuf,
    project_root: PathBuf,
    executable_path: PathBuf,
    database_path: PathBuf,
}

impl Case4AdmissionDirectory {
    fn new(label: &str) -> Self {
        let sequence = NEXT_CASE4_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir()
            .join(format!("ody-codex-hook-admission-{label}-{}-{sequence}", std::process::id()));
        fs::create_dir(&root).expect("test root should be unique");
        fs::create_dir_all(root.join(".xavi/cycles/cycle-1"))
            .expect("cycle directory should exist");
        let project_root = root.join("connected-project");
        fs::create_dir(&project_root).expect("project root should exist");
        let executable_path = root.join("ody-bootstrap");
        fs::write(&executable_path, b"test executable").expect("executable should exist");
        let database_path = root.join(".xavi/cycles/cycle-1/canonical.sqlite3");
        fs::write(&database_path, b"test database").expect("database should exist");
        Self {
            root: fs::canonicalize(root).unwrap(),
            project_root: fs::canonicalize(project_root).unwrap(),
            executable_path: fs::canonicalize(executable_path).unwrap(),
            database_path: fs::canonicalize(database_path).unwrap(),
        }
    }

    fn store(&self) -> BashAdmissionStore {
        BashAdmissionStore::new(&self.root, "cycle-1").expect("store boundary should validate")
    }

    fn admission(&self, tool_use_id: &str) -> BashAdmission {
        self.admission_with_kind(tool_use_id, BashAdmissionExecutionKind::FreshExecution)
    }

    fn admission_with_kind(
        &self,
        tool_use_id: &str,
        execution_kind: BashAdmissionExecutionKind,
    ) -> BashAdmission {
        self.admission_with_operation_and_protected_argv(
            tool_use_id,
            execution_kind,
            "git-status",
            vec![self.executable_path.to_string_lossy().into_owned(), "guarded-bash".to_owned()],
        )
    }

    fn admission_with_operation(
        &self,
        tool_use_id: &str,
        execution_kind: BashAdmissionExecutionKind,
        operation: &str,
    ) -> BashAdmission {
        self.admission_with_operation_and_protected_argv(
            tool_use_id,
            execution_kind,
            operation,
            vec![self.executable_path.to_string_lossy().into_owned(), "guarded-bash".to_owned()],
        )
    }

    fn admission_with_kind_and_protected_argv(
        &self,
        tool_use_id: &str,
        execution_kind: BashAdmissionExecutionKind,
        protected_argv: Vec<String>,
    ) -> BashAdmission {
        self.admission_with_operation_and_protected_argv(
            tool_use_id,
            execution_kind,
            "git-status",
            protected_argv,
        )
    }

    fn admission_with_operation_and_protected_argv(
        &self,
        tool_use_id: &str,
        execution_kind: BashAdmissionExecutionKind,
        operation: &str,
        protected_argv: Vec<String>,
    ) -> BashAdmission {
        let pre = bash_event("PreToolUse", tool_use_id);
        BashAdmission::new(
            "11".repeat(32),
            "12".repeat(32),
            "22".repeat(32),
            pre.bash_pre_tool().expect("Pre observation should exist"),
            self.root.clone(),
            self.executable_path.clone(),
            self.project_root.clone(),
            self.database_path.clone(),
            "cycle-1",
            7,
            "23".repeat(32),
            execution_kind,
            operation,
            vec!["git".to_owned(), "status".to_owned(), "--short".to_owned()],
            protected_argv,
            BashStdinExpectation::new("33".repeat(32), 0, 4096).unwrap(),
        )
        .expect("admission should validate")
    }
}

impl Drop for Case4AdmissionDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn bash_event(event: &str, tool_use_id: &str) -> CodexHookInput {
    bash_event_with_command(event, tool_use_id, "git status --short")
}

fn bash_event_with_command(event: &str, tool_use_id: &str, command: &str) -> CodexHookInput {
    let mut value = json!({
        "session_id": "session-1",
        "turn_id": "turn-1",
        "hook_event_name": event,
        "tool_name": "Bash",
        "tool_input": {
            "command": command,
            "description": "inspect status",
            "timeout_ms": 1000,
        },
        "tool_use_id": tool_use_id,
    });
    if event == "PostToolUse" {
        value.as_object_mut().unwrap().insert("tool_response".to_owned(), json!({"exit_code": 0}));
    }
    CodexHookInput::parse(serde_json::to_vec(&value).unwrap()).expect("event should parse")
}

fn protected_command(admission: &BashAdmission, admission_id: &str, token: &str) -> String {
    admission
        .materialize_protected_argv(admission_id, token)
        .unwrap()
        .iter()
        .map(|argument| format!("'{}'", argument.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn case4_admission_issue_begin_and_fresh_completion_are_durable_and_private() {
    let directory = Case4AdmissionDirectory::new("fresh");
    let store = directory.store();
    let admission = directory.admission("tool-fresh");
    let token = "44".repeat(32);

    assert_eq!(admission.association_sha256(), "12".repeat(32));
    assert_eq!(admission.snapshot_head_order(), 7);
    assert_eq!(admission.snapshot_head_hash(), "23".repeat(32));
    assert_eq!(admission.execution_kind(), BashAdmissionExecutionKind::FreshExecution);

    let issue = store.issue(&admission, &token).expect("issue should succeed");
    assert!(matches!(issue, BashAdmissionIssue::Issued { .. }));
    assert_eq!(issue.raw_token(), token);
    assert!(!format!("{issue:?}").contains(&token));
    let admission_id = issue.admission_id().to_owned();
    let materialized = admission.materialize_protected_argv(&admission_id, &token).unwrap();
    admission.verify_materialized_protected_argv(&admission_id, &token, &materialized).unwrap();
    assert_eq!(
        materialized[materialized.len() - 4..].to_vec(),
        vec![
            "--admission-id".to_owned(),
            admission_id.clone(),
            "--admission-token".to_owned(),
            token.clone(),
        ]
    );
    let pending = store.admissions_directory().join(format!("{admission_id}.pending.json"));
    let pending_bytes = fs::read(&pending).expect("pending record should exist");
    assert_eq!(Sha256Digest::of_payload(&pending_bytes).to_string(), admission_id);
    assert!(!String::from_utf8_lossy(&pending_bytes).contains(&token));
    #[cfg(unix)]
    assert_eq!(fs::metadata(&pending).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(store.load_pending(&admission_id).unwrap(), Some(admission.clone()));
    assert_eq!(store.authenticate_pending(&admission_id, &token).unwrap(), admission);
    assert_eq!(
        store.begin_execution(&admission_id, &"55".repeat(32)),
        Err(BashAdmissionError::TokenMismatch)
    );
    assert!(pending.is_file());

    let begun = store.begin_execution(&admission_id, &token).expect("claim should succeed");
    assert!(matches!(begun, BashAdmissionBegin::Begun { .. }));
    assert_eq!(begun.admission_id(), admission_id);
    assert_eq!(begun.admission(), &admission);
    assert!(!pending.exists());
    assert!(store.admissions_directory().join(format!("{admission_id}.executing.json")).is_file());

    let completed = store
        .complete_execution(&admission_id, BashAdmissionCompletion::FreshExecution)
        .expect("completion should succeed");
    assert!(matches!(completed, BashAdmissionPostOutcome::FreshExecution { .. }));
    assert!(store.admissions_directory().join(format!("{admission_id}.fresh.json")).is_file());
    let post = bash_event("PostToolUse", "tool-fresh");
    assert_eq!(
        store.reconcile_post(post.bash_post_tool().unwrap()),
        Err(BashAdmissionError::CorrelationMismatch)
    );

    let replay_candidate = directory
        .admission_with_kind("tool-fresh-replay", BashAdmissionExecutionKind::ExactStoredReplay);
    assert!(store.has_conclusive_exact_intent(&replay_candidate).unwrap());
    assert!(matches!(
        store.load_conclusive_exact_intent(&replay_candidate).unwrap(),
        Some(BashAdmissionPostOutcome::FreshExecution { .. })
    ));

    let altered_pre = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status --short","description":"different input","timeout_ms":1000},"tool_use_id":"tool-fresh-replay"}"#,
    );
    let altered_candidate = BashAdmission::new(
        "11".repeat(32),
        "12".repeat(32),
        "22".repeat(32),
        altered_pre.bash_pre_tool().unwrap(),
        directory.root.clone(),
        directory.executable_path.clone(),
        directory.project_root.clone(),
        directory.database_path.clone(),
        "cycle-1",
        7,
        "23".repeat(32),
        BashAdmissionExecutionKind::ExactStoredReplay,
        "git-status",
        vec!["git".to_owned(), "status".to_owned(), "--short".to_owned()],
        admission.protected_argv().to_vec(),
        BashStdinExpectation::new("33".repeat(32), 0, 4096).unwrap(),
    )
    .unwrap();
    assert!(!store.has_conclusive_exact_intent(&altered_candidate).unwrap());
}

#[test]
fn case4_authenticated_pre_effect_rejection_is_terminal_and_crash_reservation_is_scoped() {
    let directory = Case4AdmissionDirectory::new("pre-effect-rejection");
    let store = directory.store();
    let admission = directory.admission("tool-pre-effect");
    let token = "45".repeat(32);
    let issue = store.issue(&admission, &token).unwrap();

    assert_eq!(
        store.reject_pending(issue.admission_id(), &"46".repeat(32)),
        Err(BashAdmissionError::TokenMismatch)
    );
    let rejected = store.reject_pending(issue.admission_id(), &token).unwrap();
    assert!(matches!(rejected, BashAdmissionPostOutcome::PreEffectRejected { .. }));
    assert!(matches!(
        store.reject_pending(issue.admission_id(), &token).unwrap(),
        BashAdmissionPostOutcome::PreEffectRejected { .. }
    ));
    assert!(matches!(
        store
            .reconcile_post(bash_event("PostToolUse", "tool-pre-effect").bash_post_tool().unwrap())
            .unwrap(),
        Some(BashAdmissionPostOutcome::PreEffectRejected { .. })
    ));
    assert!(
        store
            .admissions_directory()
            .join(format!("{}.pre-effect-rejected.json", issue.admission_id()))
            .is_file()
    );

    let reserved_tool_use = "tool-crashed-issue";
    let reservation_digest = Sha256Digest::of_payload(
        &serde_json::to_vec(&(7_u64, "23".repeat(32), "git-status")).unwrap(),
    )
    .to_string();
    let reservation = directory.root.join(format!(
        ".xavi/cycles/cycle-1/bash-admission-{reservation_digest}.issue-reservation"
    ));
    fs::write(&reservation, b"xavi:bash-admission-issue-reservation:v1\n").unwrap();
    #[cfg(unix)]
    fs::set_permissions(&reservation, fs::Permissions::from_mode(0o600)).unwrap();

    let same_correlation = store.issue(&directory.admission(reserved_tool_use), &"47".repeat(32));
    assert!(matches!(same_correlation, Err(BashAdmissionError::Unavailable(_))));
    let different_head_pre = bash_event("PreToolUse", "tool-after-crashed-head");
    let different_head = BashAdmission::new(
        "11".repeat(32),
        "12".repeat(32),
        "22".repeat(32),
        different_head_pre.bash_pre_tool().unwrap(),
        directory.root.clone(),
        directory.executable_path.clone(),
        directory.project_root.clone(),
        directory.database_path.clone(),
        "cycle-1",
        8,
        "24".repeat(32),
        BashAdmissionExecutionKind::FreshExecution,
        "git-status",
        vec!["git".to_owned(), "status".to_owned(), "--short".to_owned()],
        vec![directory.executable_path.to_string_lossy().into_owned(), "guarded-bash".to_owned()],
        BashStdinExpectation::new("33".repeat(32), 0, 4096).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        store.issue(&different_head, &"48".repeat(32)),
        Ok(BashAdmissionIssue::Issued { .. })
    ));
    let different_authority = directory.admission_with_operation(
        "tool-after-crashed-issue",
        BashAdmissionExecutionKind::FreshExecution,
        "different-operation",
    );
    let different_authority_issue = store
        .issue(&different_authority, &"49".repeat(32))
        .expect("a stale reservation must not block a different effect authority");
    assert!(matches!(different_authority_issue, BashAdmissionIssue::Issued { .. }));
}

#[test]
fn case4_pending_admission_remains_valid_across_clock_changes() {
    let directory = Case4AdmissionDirectory::new("no-expiry");
    let issued_at = 1_000_000_u64;
    let store = directory.store().with_fixed_unix_millis(issued_at);
    let admission = directory.admission("tool-no-expiry");
    let token = "49".repeat(32);
    let issued = store.issue(&admission, &token).unwrap();
    let pending_path =
        store.admissions_directory().join(format!("{}.pending.json", issued.admission_id()));
    let bytes = fs::read(&pending_path).unwrap();
    let persisted: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(persisted["format_version"], 2);
    assert_eq!(persisted["issued_at_unix_millis"], issued_at);
    assert!(persisted.get("expires_at_unix_millis").is_none());
    assert!(!String::from_utf8_lossy(&bytes).contains(&token));
    for now in [0, issued_at, issued_at + 60_000, issued_at + 8 * 60 * 60 * 1000] {
        let later = directory.store().with_fixed_unix_millis(now);
        assert_eq!(
            later.authenticate_pending(issued.admission_id(), &"4c".repeat(32)),
            Err(BashAdmissionError::TokenMismatch)
        );
        assert_eq!(later.authenticate_pending(issued.admission_id(), &token).unwrap(), admission);
        assert!(matches!(
            later.issue(&admission, &token).unwrap(),
            BashAdmissionIssue::ExactPendingReplay { .. }
        ));
        assert_eq!(
            later.issue(&directory.admission("contender"), &"4d".repeat(32)),
            Err(BashAdmissionError::EffectAuthorityConflict)
        );
        assert_eq!(fs::read(&pending_path).unwrap(), bytes);
    }
    let later = directory.store().with_fixed_unix_millis(u64::MAX);
    assert_eq!(
        later.begin_execution(issued.admission_id(), &token).unwrap().admission(),
        &admission
    );
    assert!(later.begin_execution(issued.admission_id(), &token).is_err());
}

#[test]
fn case4_legacy_pending_expiry_preserves_bytes_and_authority() {
    let directory = Case4AdmissionDirectory::new("legacy-no-expiry");
    let store = directory.store().with_fixed_unix_millis(1_000_000);
    let admission = directory.admission("legacy-owner");
    let token = "70".repeat(32);
    let issued = store.issue(&admission, &token).unwrap();
    let pending_path =
        store.admissions_directory().join(format!("{}.pending.json", issued.admission_id()));
    // Reproduce the original format-2 envelope without reserializing field order.
    let original = fs::read_to_string(&pending_path).unwrap();
    let legacy =
        original.replacen("\"admission\":", "\"expires_at_unix_millis\":1060000,\"admission\":", 1);
    assert_ne!(legacy, original);
    let legacy_id = Sha256Digest::of_payload(legacy.as_bytes()).to_string();
    let legacy_path = store.admissions_directory().join(format!("{legacy_id}.pending.json"));
    fs::write(&pending_path, legacy.as_bytes()).unwrap();
    fs::rename(&pending_path, &legacy_path).unwrap();
    for now in [0, 1_060_000, u64::MAX] {
        let later = directory.store().with_fixed_unix_millis(now);
        let replay = later.issue(&admission, &token).unwrap();
        assert_eq!(replay.admission_id(), legacy_id);
        assert!(matches!(replay, BashAdmissionIssue::ExactPendingReplay { .. }));
        assert_eq!(later.authenticate_pending(&legacy_id, &token).unwrap(), admission);
        assert_eq!(
            later.issue(&directory.admission("contender"), &"71".repeat(32)),
            Err(BashAdmissionError::EffectAuthorityConflict)
        );
        assert_eq!(fs::read(&legacy_path).unwrap(), legacy.as_bytes());
    }
    store.begin_execution(&legacy_id, &token).unwrap();
    assert_eq!(
        fs::read(store.admissions_directory().join(format!("{legacy_id}.executing.json"))).unwrap(),
        legacy.as_bytes()
    );
}

#[test]
fn case4_concurrent_begin_retains_authority_after_long_wait() {
    let directory = Case4AdmissionDirectory::new("begin-no-expiry-race");
    let owner = directory.admission("owner");
    let token = "73".repeat(32);
    let issued = directory.store().with_fixed_unix_millis(5_000_000).issue(&owner, &token).unwrap();
    let begin_store = directory.store().with_fixed_unix_millis(0);
    let contender_store = directory.store().with_fixed_unix_millis(u64::MAX);
    let contender = directory.admission("contender");
    let barrier = Arc::new(Barrier::new(2));
    let begin_barrier = Arc::clone(&barrier);
    let begin_worker = thread::spawn(move || {
        begin_barrier.wait();
        begin_store.begin_execution(issued.admission_id(), &token)
    });
    barrier.wait();
    assert_eq!(
        contender_store.issue(&contender, &"74".repeat(32)),
        Err(BashAdmissionError::EffectAuthorityConflict)
    );
    assert_eq!(begin_worker.join().unwrap().unwrap().admission(), &owner);
}

#[test]
fn case4_same_token_concurrent_begin_has_exactly_one_winner() {
    let directory = Case4AdmissionDirectory::new("concurrent-begin");
    let store = Arc::new(directory.store().with_fixed_unix_millis(2_000_000));
    let admission = directory.admission("tool-concurrent-begin");
    let token = "4b".repeat(32);
    let issue = store.issue(&admission, &token).unwrap();
    let admission_id = issue.admission_id().to_owned();
    let barrier = Arc::new(Barrier::new(3));
    let mut workers = Vec::new();
    for _ in 0..2 {
        let worker_store = Arc::clone(&store);
        let worker_barrier = Arc::clone(&barrier);
        let worker_admission_id = admission_id.clone();
        let worker_token = token.clone();
        workers.push(thread::spawn(move || {
            worker_barrier.wait();
            worker_store.begin_execution(&worker_admission_id, &worker_token)
        }));
    }
    barrier.wait();
    let results: Vec<_> =
        workers.into_iter().map(|worker| worker.join().expect("worker should not panic")).collect();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(results.iter().filter(|result| result.is_err()).count(), 1);
    assert!(store.admissions_directory().join(format!("{admission_id}.executing.json")).is_file());
}

#[test]
fn case4_different_tool_use_concurrent_issue_has_exactly_one_effect_authority_winner() {
    let directory = Case4AdmissionDirectory::new("concurrent-effect-issue");
    let store = Arc::new(directory.store().with_fixed_unix_millis(2_500_000));
    let admissions = [directory.admission("tool-effect-a"), directory.admission("tool-effect-b")];
    let tokens = ["4e".repeat(32), "4f".repeat(32)];
    let barrier = Arc::new(Barrier::new(3));
    let mut workers = Vec::new();
    for (admission, token) in admissions.into_iter().zip(tokens) {
        let worker_store = Arc::clone(&store);
        let worker_barrier = Arc::clone(&barrier);
        workers.push(thread::spawn(move || {
            worker_barrier.wait();
            worker_store.issue(&admission, &token)
        }));
    }
    barrier.wait();
    let results: Vec<_> =
        workers.into_iter().map(|worker| worker.join().expect("worker should not panic")).collect();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(results.iter().filter(|result| result.is_err()).count(), 1);
    let pending_count = fs::read_dir(store.admissions_directory())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".pending.json"))
        .count();
    assert_eq!(pending_count, 1);
}

#[test]
fn case4_effect_authority_retry_matrix_is_fail_closed() {
    let pending_directory = Case4AdmissionDirectory::new("authority-pending");
    let pending_store = pending_directory.store().with_fixed_unix_millis(2_600_000);
    let pending = pending_directory.admission("tool-pending-owner");
    pending_store.issue(&pending, &"60".repeat(32)).unwrap();
    assert_eq!(
        pending_store
            .issue(&pending_directory.admission("tool-pending-contender"), &"61".repeat(32),),
        Err(BashAdmissionError::EffectAuthorityConflict)
    );

    let executing_directory = Case4AdmissionDirectory::new("authority-executing");
    let executing_store = executing_directory.store().with_fixed_unix_millis(2_600_000);
    let executing = executing_directory.admission("tool-executing-owner");
    let executing_token = "62".repeat(32);
    let executing_issue = executing_store.issue(&executing, &executing_token).unwrap();
    executing_store.begin_execution(executing_issue.admission_id(), &executing_token).unwrap();
    assert_eq!(
        executing_store
            .issue(&executing_directory.admission("tool-executing-contender"), &"63".repeat(32),),
        Err(BashAdmissionError::EffectAuthorityConflict)
    );

    let partial_directory = Case4AdmissionDirectory::new("authority-partial");
    let partial_store = partial_directory.store().with_fixed_unix_millis(2_600_000);
    let partial = partial_directory.admission("tool-partial-owner");
    let partial_token = "64".repeat(32);
    let partial_issue = partial_store.issue(&partial, &partial_token).unwrap();
    partial_store.begin_execution(partial_issue.admission_id(), &partial_token).unwrap();
    partial_store.mark_indeterminate(partial_issue.admission_id()).unwrap();
    assert_eq!(
        partial_store
            .issue(&partial_directory.admission("tool-partial-contender"), &"65".repeat(32),),
        Err(BashAdmissionError::EffectAuthorityConflict)
    );

    let rejected_directory = Case4AdmissionDirectory::new("authority-rejected-retry");
    let rejected_store = rejected_directory.store().with_fixed_unix_millis(2_600_000);
    let rejected = rejected_directory.admission("tool-rejected-owner");
    let rejected_token = "66".repeat(32);
    let rejected_issue = rejected_store.issue(&rejected, &rejected_token).unwrap();
    rejected_store.reject_pending(rejected_issue.admission_id(), &rejected_token).unwrap();
    assert!(matches!(
        rejected_store.issue(&rejected_directory.admission("tool-manual-retry"), &"67".repeat(32),),
        Ok(BashAdmissionIssue::Issued { .. })
    ));

    let fresh_directory = Case4AdmissionDirectory::new("authority-conclusive");
    let fresh_store = fresh_directory.store().with_fixed_unix_millis(2_600_000);
    let fresh = fresh_directory.admission("tool-fresh-owner");
    let fresh_token = "68".repeat(32);
    let fresh_issue = fresh_store.issue(&fresh, &fresh_token).unwrap();
    fresh_store.begin_execution(fresh_issue.admission_id(), &fresh_token).unwrap();
    fresh_store
        .complete_execution(fresh_issue.admission_id(), BashAdmissionCompletion::FreshExecution)
        .unwrap();
    assert_eq!(
        fresh_store.issue(&fresh_directory.admission("tool-fresh-again"), &"69".repeat(32),),
        Err(BashAdmissionError::EffectAuthorityConflict)
    );

    let altered_pre = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status --short","description":"different input","timeout_ms":1000},"tool_use_id":"tool-altered-replay"}"#,
    );
    let altered_replay = BashAdmission::new(
        "11".repeat(32),
        "12".repeat(32),
        "22".repeat(32),
        altered_pre.bash_pre_tool().unwrap(),
        fresh_directory.root.clone(),
        fresh_directory.executable_path.clone(),
        fresh_directory.project_root.clone(),
        fresh_directory.database_path.clone(),
        "cycle-1",
        7,
        "23".repeat(32),
        BashAdmissionExecutionKind::ExactStoredReplay,
        "git-status",
        vec!["git".to_owned(), "status".to_owned(), "--short".to_owned()],
        fresh.protected_argv().to_vec(),
        BashStdinExpectation::new("33".repeat(32), 0, 4096).unwrap(),
    )
    .unwrap();
    assert_eq!(
        fresh_store.issue(&altered_replay, &"6a".repeat(32)),
        Err(BashAdmissionError::EffectAuthorityConflict)
    );
    let exact_replay = fresh_directory
        .admission_with_kind("tool-exact-replay", BashAdmissionExecutionKind::ExactStoredReplay);
    assert!(matches!(
        fresh_store.issue(&exact_replay, &"6b".repeat(32)),
        Ok(BashAdmissionIssue::Issued { .. })
    ));
}

#[test]
fn case4_actual_mutation_operations_preserve_all_terminal_classes_without_automatic_retry() {
    let operations = [
        "AppendOrchestraPlan",
        "SubmitJudgment",
        "SubmitPlanDecision",
        "ReserveDelegatedDispatch",
        "RecordReportClose",
        "JudgeStage9Close",
        "FinalClose",
    ];

    for (index, operation) in operations.into_iter().enumerate() {
        let fresh_directory = Case4AdmissionDirectory::new(&format!("operation-{index}-fresh"));
        let fresh_store = fresh_directory.store().with_fixed_unix_millis(3_000_000);
        let fresh_admission = fresh_directory.admission_with_operation(
            &format!("tool-{index}-fresh"),
            BashAdmissionExecutionKind::FreshExecution,
            operation,
        );
        let fresh_token = "51".repeat(32);
        let fresh_issue = fresh_store.issue(&fresh_admission, &fresh_token).unwrap();
        fresh_store.begin_execution(fresh_issue.admission_id(), &fresh_token).unwrap();
        assert!(matches!(
            fresh_store
                .complete_execution(
                    fresh_issue.admission_id(),
                    BashAdmissionCompletion::FreshExecution,
                )
                .unwrap(),
            BashAdmissionPostOutcome::FreshExecution { .. }
        ));
        assert_eq!(
            fresh_store.issue(&fresh_admission, &fresh_token),
            Err(BashAdmissionError::DuplicateCorrelation)
        );

        let replay_directory = Case4AdmissionDirectory::new(&format!("operation-{index}-replay"));
        let replay_store = replay_directory.store().with_fixed_unix_millis(3_000_000);
        let replay_admission = replay_directory.admission_with_operation(
            &format!("tool-{index}-replay"),
            BashAdmissionExecutionKind::ExactStoredReplay,
            operation,
        );
        let replay_token = "52".repeat(32);
        let replay_issue = replay_store.issue(&replay_admission, &replay_token).unwrap();
        replay_store.begin_execution(replay_issue.admission_id(), &replay_token).unwrap();
        assert!(matches!(
            replay_store
                .complete_execution(
                    replay_issue.admission_id(),
                    BashAdmissionCompletion::ExactStoredReplay,
                )
                .unwrap(),
            BashAdmissionPostOutcome::ExactStoredReplay { .. }
        ));
        assert_eq!(
            replay_store.issue(&replay_admission, &replay_token),
            Err(BashAdmissionError::DuplicateCorrelation)
        );

        let rejected_directory =
            Case4AdmissionDirectory::new(&format!("operation-{index}-rejected"));
        let rejected_store = rejected_directory.store().with_fixed_unix_millis(3_000_000);
        let rejected_admission = rejected_directory.admission_with_operation(
            &format!("tool-{index}-rejected"),
            BashAdmissionExecutionKind::FreshExecution,
            operation,
        );
        let rejected_token = "53".repeat(32);
        let rejected_issue = rejected_store.issue(&rejected_admission, &rejected_token).unwrap();
        assert!(matches!(
            rejected_store.reject_pending(rejected_issue.admission_id(), &rejected_token).unwrap(),
            BashAdmissionPostOutcome::PreEffectRejected { .. }
        ));
        assert_eq!(
            rejected_store.issue(&rejected_admission, &rejected_token),
            Err(BashAdmissionError::DuplicateCorrelation)
        );

        let partial_directory = Case4AdmissionDirectory::new(&format!("operation-{index}-partial"));
        let partial_store = partial_directory.store().with_fixed_unix_millis(3_000_000);
        let partial_admission = partial_directory.admission_with_operation(
            &format!("tool-{index}-partial"),
            BashAdmissionExecutionKind::FreshExecution,
            operation,
        );
        let partial_token = "54".repeat(32);
        let partial_issue = partial_store.issue(&partial_admission, &partial_token).unwrap();
        partial_store.begin_execution(partial_issue.admission_id(), &partial_token).unwrap();
        assert!(matches!(
            partial_store.mark_indeterminate(partial_issue.admission_id()).unwrap(),
            BashAdmissionPostOutcome::PartialOrUnknownEffect { .. }
        ));
        assert_eq!(
            partial_store.issue(&partial_admission, &partial_token),
            Err(BashAdmissionError::DuplicateCorrelation)
        );
    }
}

#[test]
fn case4_admission_exact_reissue_and_post_fail_closed_transitions_are_explicit() {
    let directory = Case4AdmissionDirectory::new("post-transitions");
    let store = directory.store();
    let pending_admission = directory.admission("tool-pending");
    let pending_token = "66".repeat(32);
    let issued = store.issue(&pending_admission, &pending_token).unwrap();
    let exact_reissue = store.issue(&pending_admission, &pending_token).unwrap();
    assert!(matches!(exact_reissue, BashAdmissionIssue::ExactPendingReplay { .. }));
    assert_eq!(exact_reissue.admission_id(), issued.admission_id());
    assert_eq!(exact_reissue.raw_token(), pending_token);
    assert_eq!(
        store.issue(&pending_admission, &"67".repeat(32)),
        Err(BashAdmissionError::DuplicateCorrelation)
    );
    let pending_replay_candidate = directory
        .admission_with_kind("tool-pending-replay", BashAdmissionExecutionKind::ExactStoredReplay);
    assert!(!store.has_conclusive_exact_intent(&pending_replay_candidate).unwrap());
    let pending_path =
        store.admissions_directory().join(format!("{}.pending.json", issued.admission_id()));
    let pending_bytes_before_post = fs::read(&pending_path).unwrap();
    assert_eq!(
        store
            .reconcile_post(bash_event("PostToolUse", "tool-pending").bash_post_tool().unwrap())
            .unwrap(),
        None
    );
    assert_eq!(fs::read(&pending_path).unwrap(), pending_bytes_before_post);
    assert_eq!(
        store
            .reconcile_post(bash_event("PostToolUse", "tool-unmatched").bash_post_tool().unwrap())
            .unwrap(),
        None
    );
    assert_eq!(fs::read(&pending_path).unwrap(), pending_bytes_before_post);
    assert!(
        !store
            .admissions_directory()
            .join(format!("{}.pre-effect-rejected.json", issued.admission_id()))
            .exists()
    );

    let pending_post = bash_event_with_command(
        "PostToolUse",
        "tool-pending",
        &protected_command(&pending_admission, issued.admission_id(), &pending_token),
    );
    assert_eq!(
        store.reconcile_protected_post(
            pending_post.bash_post_tool().unwrap(),
            issued.admission_id(),
            &"68".repeat(32),
            pending_admission.protected_argv(),
        ),
        Err(BashAdmissionError::TokenMismatch)
    );
    assert_eq!(
        store.reconcile_protected_post(
            pending_post.bash_post_tool().unwrap(),
            issued.admission_id(),
            &pending_token,
            &["different-template".to_owned()],
        ),
        Err(BashAdmissionError::ProtectedArgvMismatch)
    );
    let changed_non_command_input = CodexHookInput::parse(
        serde_json::to_vec(&json!({
            "session_id": "session-1",
            "turn_id": "turn-1",
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": {
                "command": protected_command(
                    &pending_admission,
                    issued.admission_id(),
                    &pending_token,
                ),
                "description": "changed after Pre",
                "timeout_ms": 1000,
            },
            "tool_response": {"exit_code": 0},
            "tool_use_id": "tool-pending",
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        store.reconcile_protected_post(
            changed_non_command_input.bash_post_tool().unwrap(),
            issued.admission_id(),
            &pending_token,
            pending_admission.protected_argv(),
        ),
        Err(BashAdmissionError::CorrelationMismatch)
    );
    assert!(
        store
            .admissions_directory()
            .join(format!("{}.pending.json", issued.admission_id()))
            .is_file()
    );
    let cancelled = store
        .reconcile_protected_post(
            pending_post.bash_post_tool().unwrap(),
            issued.admission_id(),
            &pending_token,
            pending_admission.protected_argv(),
        )
        .unwrap();
    assert!(matches!(cancelled, BashAdmissionPostOutcome::PreEffectRejected { .. }));
    assert!(
        store
            .admissions_directory()
            .join(format!("{}.pre-effect-rejected.json", issued.admission_id()))
            .is_file()
    );
    let cancelled_bytes = fs::read(
        store
            .admissions_directory()
            .join(format!("{}.pre-effect-rejected.json", issued.admission_id())),
    )
    .unwrap();
    assert!(!String::from_utf8_lossy(&cancelled_bytes).contains(&pending_token));

    let executing_admission = directory.admission_with_operation(
        "tool-executing",
        BashAdmissionExecutionKind::FreshExecution,
        "executing-operation",
    );
    let executing_token = "77".repeat(32);
    let executing_issue = store.issue(&executing_admission, &executing_token).unwrap();
    store.begin_execution(executing_issue.admission_id(), &executing_token).unwrap();
    let executing_post = bash_event_with_command(
        "PostToolUse",
        "tool-executing",
        &protected_command(&executing_admission, executing_issue.admission_id(), &executing_token),
    );
    let indeterminate = store
        .reconcile_protected_post(
            executing_post.bash_post_tool().unwrap(),
            executing_issue.admission_id(),
            &executing_token,
            executing_admission.protected_argv(),
        )
        .unwrap();
    assert!(matches!(indeterminate, BashAdmissionPostOutcome::PartialOrUnknownEffect { .. }));
    assert!(
        store
            .admissions_directory()
            .join(format!("{}.partial-or-unknown.json", executing_issue.admission_id()))
            .is_file()
    );

    let replay_admission = directory.admission_with_operation(
        "tool-replay",
        BashAdmissionExecutionKind::ExactStoredReplay,
        "replay-operation",
    );
    let replay_token = "88".repeat(32);
    let replay_issue = store.issue(&replay_admission, &replay_token).unwrap();
    store.begin_execution(replay_issue.admission_id(), &replay_token).unwrap();
    let replay = store
        .complete_execution(replay_issue.admission_id(), BashAdmissionCompletion::ExactStoredReplay)
        .unwrap();
    assert!(matches!(replay, BashAdmissionPostOutcome::ExactStoredReplay { .. }));

    let mismatched_admission = directory.admission_with_operation(
        "tool-mismatched-completion",
        BashAdmissionExecutionKind::FreshExecution,
        "mismatched-completion-operation",
    );
    let mismatched_token = "89".repeat(32);
    let mismatched_issue = store.issue(&mismatched_admission, &mismatched_token).unwrap();
    store.begin_execution(mismatched_issue.admission_id(), &mismatched_token).unwrap();
    let mismatch = store
        .complete_execution(
            mismatched_issue.admission_id(),
            BashAdmissionCompletion::ExactStoredReplay,
        )
        .unwrap();
    assert!(matches!(mismatch, BashAdmissionPostOutcome::PartialOrUnknownEffect { .. }));
}

#[test]
fn case4_admission_store_rejects_traversal_and_noncanonical_root() {
    let directory = Case4AdmissionDirectory::new("validation");
    assert_eq!(
        BashAdmissionStore::new(&directory.root, "../cycle-1"),
        Err(BashAdmissionError::InvalidField("cycle_id"))
    );
    let noncanonical = directory.root.join("connected-project/..");
    assert_eq!(
        BashAdmissionStore::new(noncanonical, "cycle-1"),
        Err(BashAdmissionError::InvalidPath("canonical_bootstrap_root"))
    );
    assert_eq!(
        BashStdinExpectation::new("not-a-digest", 0, 0),
        Err(BashAdmissionError::InvalidField("stdin_sha256"))
    );
    assert_eq!(
        BashStdinExpectation::new("99".repeat(32), 2, 1),
        Err(BashAdmissionError::InvalidField("stdin_byte_length"))
    );
    let raw_token = "aa".repeat(32);
    let token_in_template = directory.admission_with_kind_and_protected_argv(
        "tool-token-template",
        BashAdmissionExecutionKind::FreshExecution,
        vec![directory.executable_path.to_string_lossy().into_owned(), raw_token.clone()],
    );
    assert_eq!(
        directory.store().issue(&token_in_template, &raw_token),
        Err(BashAdmissionError::PlaintextTokenWouldBePersisted)
    );
}

#[cfg(unix)]
#[test]
fn case4_admission_store_treats_broken_state_symlink_as_unsafe_not_absent() {
    let directory = Case4AdmissionDirectory::new("broken-state-symlink");
    let store = directory.store();
    fs::create_dir(store.admissions_directory()).unwrap();
    let broken = store.admissions_directory().join(format!("{}.fresh.json", "aa".repeat(32)));
    symlink(directory.root.join("missing-target"), broken).unwrap();

    assert_eq!(
        store.issue(&directory.admission("tool-symlink"), &"ab".repeat(32)),
        Err(BashAdmissionError::UnsafeStoreEntry)
    );
}

#[cfg(unix)]
#[test]
fn case4_admission_store_rejects_nonprivate_existing_directory() {
    let directory = Case4AdmissionDirectory::new("nonprivate-directory");
    let admissions = directory.root.join(".xavi/cycles/cycle-1/bash-admissions");
    fs::create_dir(&admissions).unwrap();
    fs::set_permissions(&admissions, fs::Permissions::from_mode(0o755)).unwrap();

    assert_eq!(
        BashAdmissionStore::new(&directory.root, "cycle-1"),
        Err(BashAdmissionError::UnsafeStoreEntry)
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn observed_event_surface_parses_only_ody_relevant_fields() {
    let fixtures = [
        (
            r#"{"session_id":"session-1","hook_event_name":"SessionStart","model":{"future":"shape"},"cwd":42,"permission_mode":null,"source":"startup"}"#,
            HookRoute::RootSessionBoundaryCandidate,
        ),
        (
            r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"UserPromptSubmit","prompt":"do the work","transcript_path":null}"#,
            HookRoute::RootUserBoundaryCandidate,
        ),
        (
            r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"pwd"},"tool_use_id":"tool-1"}"#,
            HookRoute::CanonicalNoOp(NoOpReason::GenericToolEvent),
        ),
        (
            r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PermissionRequest","tool_name":"Bash","tool_input":{"command":"touch marker","description":"allow?"}}"#,
            HookRoute::PermissionBoundaryCandidate,
        ),
        (
            r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"pwd"},"tool_response":"ok","tool_use_id":"tool-1"}"#,
            HookRoute::CanonicalNoOp(NoOpReason::GenericToolEvent),
        ),
        (
            r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"SubagentStart","agent_id":"agent-1","agent_type":"review"}"#,
            HookRoute::CapabilityLimited(
                CapabilityLimitation::DelegatedInjectionBindingUnavailable,
            ),
        ),
        (
            r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"SubagentStop","agent_id":"agent-1","agent_type":"review","stop_hook_active":false}"#,
            HookRoute::CapabilityLimited(CapabilityLimitation::DelegatedRuntimeBindingUnavailable),
        ),
        (
            r#"{"session_id":"session-1","turn_id":"turn-compact","hook_event_name":"PreCompact","trigger":"manual","model":"ignored"}"#,
            HookRoute::Compact(CompactPhase::Pre),
        ),
        (
            r#"{"session_id":"session-1","turn_id":"turn-compact","hook_event_name":"PostCompact","trigger":"manual","cwd":"ignored"}"#,
            HookRoute::Compact(CompactPhase::Post),
        ),
        (
            r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"Stop","stop_hook_active":false,"last_assistant_message":"prepared final summary"}"#,
            HookRoute::StopBoundaryCandidate,
        ),
        (
            r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"Interrupt","permission_mode":"default"}"#,
            HookRoute::CanonicalNoOp(NoOpReason::UserInterrupt),
        ),
    ];

    for (raw, expected) in fixtures {
        let input = parse(raw);
        assert_eq!(input.raw(), raw.as_bytes());
        assert_eq!(input.classify(), expected);
    }

    let spawn = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PreToolUse","tool_name":"spawn_agent","tool_input":{"task_name":"review","message":"inspect"},"tool_use_id":"tool-2"}"#,
    );
    assert_eq!(spawn.classify(), HookRoute::DelegatedDispatchCandidate);
    let dispatch = spawn.delegated_dispatch().expect("selected dispatch should be observable");
    assert_eq!(dispatch.session_id(), "session-1");
    assert_eq!(dispatch.turn_id(), "turn-1");
    assert_eq!(dispatch.tool_name(), "spawn_agent");
    assert_eq!(dispatch.logical_task_name(), Some("review"));
    assert_eq!(dispatch.exact_message(), Some("inspect"));
    assert_eq!(dispatch.tool_use_id(), "tool-2");
    let session = parse(r#"{"session_id":"session-1","hook_event_name":"SessionStart"}"#);
    assert_eq!(
        session.session_start().expect("session should be observable").session_id(),
        "session-1"
    );
    let user = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"UserPromptSubmit","prompt":"do the work"}"#,
    );
    let observation = user.user_prompt().expect("user prompt observation should exist");
    assert_eq!(observation.session_id(), "session-1");
    assert_eq!(observation.turn_id(), "turn-1");
    assert_eq!(observation.prompt(), "do the work");
    assert_eq!(session.runtime_turn_id(), None);
    assert_eq!(user.runtime_turn_id(), Some("turn-1"));
    let spawn_result = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PostToolUse","tool_name":"spawn_agent","tool_input":{"task_name":"review","message":"inspect"},"tool_response":"{\"task_name\":\"/root/review\"}","tool_use_id":"tool-2"}"#,
    );
    assert_eq!(spawn_result.classify(), HookRoute::DelegatedTechnicalResultCandidate);
    let result =
        spawn_result.delegated_dispatch_result().expect("selected Post should be observable");
    assert_eq!(result.session_id(), dispatch.session_id());
    assert_eq!(result.turn_id(), dispatch.turn_id());
    assert_eq!(result.tool_name(), dispatch.tool_name());
    assert_eq!(result.logical_task_name(), dispatch.logical_task_name());
    assert_eq!(result.exact_message(), dispatch.exact_message());
    assert_eq!(result.tool_use_id(), dispatch.tool_use_id());
    assert_eq!(result.opaque_tool_input_hash(), dispatch.opaque_tool_input_hash());
    assert_eq!(result.logical_task_handle(), Some("/root/review"));
    assert_eq!(result.runtime_agent_candidate(), None);
    let v1_spawn_result = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PostToolUse","tool_name":"spawn_agent","tool_input":{"task_name":"review","message":"inspect"},"tool_response":{"agent_id":"019f8575-4b98-74a3-a569-8a2d8f89b28d","nickname":"Harvey"},"tool_use_id":"tool-2"}"#,
    );
    let v1_result = v1_spawn_result
        .delegated_dispatch_result()
        .expect("Codex v1 selected Post should be observable");
    assert_eq!(v1_result.logical_task_handle(), None);
    assert_eq!(v1_result.runtime_agent_candidate(), Some("019f8575-4b98-74a3-a569-8a2d8f89b28d"));
    let task_name_free_spawn = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PreToolUse","tool_name":"spawn_agent","tool_input":{"agent_type":"default","fork_context":false,"message":"inspect"},"tool_use_id":"tool-v1"}"#,
    );
    let task_name_free_dispatch = task_name_free_spawn
        .delegated_dispatch()
        .expect("task-name-free v1 Pre should be observable");
    assert_eq!(task_name_free_dispatch.logical_task_name(), None);
    assert_eq!(task_name_free_dispatch.exact_message(), Some("inspect"));
    let task_name_free_post = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PostToolUse","tool_name":"spawn_agent","tool_input":{"agent_type":"default","fork_context":false,"message":"inspect"},"tool_response":{"agent_id":"019f8575-4b98-74a3-a569-8a2d8f89b28d","nickname":"Harvey"},"tool_use_id":"tool-v1"}"#,
    );
    let task_name_free_result = task_name_free_post
        .delegated_dispatch_result()
        .expect("task-name-free v1 Post should be observable");
    assert_eq!(task_name_free_result.logical_task_name(), None);
    assert_eq!(task_name_free_result.exact_message(), Some("inspect"));

    let start = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"SubagentStart","agent_id":"agent-1","agent_type":"review"}"#,
    );
    let started = start.subagent_start().expect("start identity should be observable");
    assert_eq!(started.session_id(), "session-1");
    assert_eq!(started.turn_id(), "turn-1");
    assert_eq!(started.agent_id(), "agent-1");
    assert_eq!(started.agent_type(), "review");
    let stop = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"SubagentStop","agent_id":"agent-1","agent_type":"review","stop_hook_active":false,"last_assistant_message":"exact result"}"#,
    );
    let stopped = stop.subagent_stop().expect("stop identity should be observable");
    assert_eq!(stopped.observation(), started);
    assert!(!stopped.stop_hook_active());
    assert_eq!(stopped.last_assistant_message(), Some("exact result"));
}

#[test]
fn prompt_and_runtime_turn_accessors_preserve_exact_provider_values() {
    let quoted = parse(
        r#"{"session_id":"session-1","turn_id":"turn-marked","hook_event_name":"UserPromptSubmit","prompt":"문서에서 \"작업_시작)\"을 설명해줘"}"#,
    );
    assert_eq!(
        quoted.user_prompt().expect("prompt should be observable").prompt(),
        "문서에서 \"작업_시작)\"을 설명해줘"
    );

    for (prompt, is_formal) in [
        ("작업_시작)으로 진행해줘", true),
        ("문자열 `작업_시작)`을 설명해줘", true),
        ("1작업싸이클로 진행해줘", false),
        ("문자열 `1작업싸이클`을 설명해줘", false),
        ("1작업싸이클 시작으로 진행해줘", false),
        ("1 작업싸이클로 진행해줘", false),
        ("1작업 싸이클로 진행해줘", false),
        ("1작업 사이클로 진행해줘", false),
        ("승인해줘", false),
    ] {
        let raw = serde_json::to_vec(&json!({
            "session_id": "session-1",
            "turn_id": "turn-marker",
            "hook_event_name": "UserPromptSubmit",
            "prompt": prompt,
        }))
        .expect("fixture should encode");
        let input = CodexHookInput::parse(&raw).expect("fixture should parse");
        let observed = input.user_prompt().expect("prompt should be observable");
        assert_eq!(observed.prompt(), prompt);
        assert_eq!(observed.prompt().contains("작업_시작)"), is_formal);
    }

    let turn_events = [
        r#"{"session_id":"session-1","turn_id":"turn-user","hook_event_name":"UserPromptSubmit","prompt":"work"}"#,
        r#"{"session_id":"session-1","turn_id":"turn-pre","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"pwd"},"tool_use_id":"tool-1"}"#,
        r#"{"session_id":"session-1","turn_id":"turn-permission","hook_event_name":"PermissionRequest","tool_name":"Bash","tool_input":{"command":"pwd"}}"#,
        r#"{"session_id":"session-1","turn_id":"turn-post","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"pwd"},"tool_response":"ok","tool_use_id":"tool-1"}"#,
        r#"{"session_id":"session-1","turn_id":"turn-child-start","hook_event_name":"SubagentStart","agent_id":"agent-1","agent_type":"review"}"#,
        r#"{"session_id":"session-1","turn_id":"turn-child-stop","hook_event_name":"SubagentStop","agent_id":"agent-1","agent_type":"review","stop_hook_active":false}"#,
        r#"{"session_id":"session-1","turn_id":"turn-pre-compact","hook_event_name":"PreCompact","trigger":"manual"}"#,
        r#"{"session_id":"session-1","turn_id":"turn-post-compact","hook_event_name":"PostCompact","trigger":"manual"}"#,
        r#"{"session_id":"session-1","turn_id":"turn-stop","hook_event_name":"Stop","stop_hook_active":false}"#,
    ];
    let expected_turns = [
        "turn-user",
        "turn-pre",
        "turn-permission",
        "turn-post",
        "turn-child-start",
        "turn-child-stop",
        "turn-pre-compact",
        "turn-post-compact",
        "turn-stop",
    ];
    for (raw, expected) in turn_events.into_iter().zip(expected_turns) {
        assert_eq!(parse(raw).runtime_turn_id(), Some(expected));
    }
    assert_eq!(
        parse(r#"{"session_id":"session-1","hook_event_name":"SessionStart"}"#).runtime_turn_id(),
        None
    );
}

#[test]
fn compact_raw_accepts_manual_and_auto_without_permission_mode() {
    let manual = parse(
        r#"{"session_id":"019f7062-fcce-7270-aa8b-97b61c8aba14","turn_id":"019f7067-6a8c-7460-af50-8af783ef94b0","transcript_path":"/ignored","cwd":"/ignored","hook_event_name":"PreCompact","model":"gpt-5.6-sol","trigger":"manual"}"#,
    );
    let automatic = parse(
        r#"{"session_id":"019f7072-3f59-7f00-a3d3-fe447ed5c254","turn_id":"019f7072-f4c0-7a13-9fe3-12ddc0a761a4","transcript_path":"/ignored","cwd":"/ignored","hook_event_name":"PostCompact","model":"gpt-5.6-sol","trigger":"auto"}"#,
    );
    assert_eq!(manual.classify(), HookRoute::Compact(CompactPhase::Pre));
    assert_eq!(automatic.classify(), HookRoute::Compact(CompactPhase::Post));
}

#[test]
fn malformed_missing_and_unknown_inputs_remain_visible() {
    assert!(matches!(CodexHookInput::parse(b"{"), Err(CodexHookParseError::MalformedJson(_))));
    assert_eq!(CodexHookInput::parse(b"[]"), Err(CodexHookParseError::TopLevelObjectRequired));
    assert_eq!(
        CodexHookInput::parse(br#"{"hook_event_name":"FutureHook"}"#),
        Err(CodexHookParseError::UnknownEvent("FutureHook".to_owned()))
    );
    assert!(matches!(
        CodexHookInput::parse(
            br#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PreCompact"}"#,
        ),
        Err(CodexHookParseError::MalformedEvent { .. })
    ));
    assert_eq!(
        CodexHookInput::parse(
            br#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PreCompact","trigger":"scheduled"}"#,
        ),
        Err(CodexHookParseError::InvalidField("trigger"))
    );
    assert_eq!(
        CodexHookInput::parse(
            br#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PermissionRequest","tool_name":"Bash","tool_input":"not-an-object"}"#,
        ),
        Err(CodexHookParseError::InvalidField("tool_input"))
    );
}

#[test]
fn responses_preserve_provider_controls_with_supported_notices() {
    assert_user_prompt_context_response();
    let pre_tool = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"pwd"},"tool_use_id":"tool-1"}"#,
    );
    let permission = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PermissionRequest","tool_name":"Bash","tool_input":{"command":"pwd"}}"#,
    );
    let stop = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"Stop","stop_hook_active":false}"#,
    );
    let subagent_stop = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"SubagentStop","agent_id":"agent-1","agent_type":"review","stop_hook_active":false}"#,
    );
    let compact = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PreCompact","trigger":"manual"}"#,
    );
    let recursive_stop = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"Stop","stop_hook_active":true}"#,
    );
    let recursive_subagent_stop = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"SubagentStop","agent_id":"agent-1","agent_type":"review","stop_hook_active":true}"#,
    );

    assert_json_eq(
        &CodexHookResponse::Continue.encode(&compact).unwrap(),
        &json!({ "systemMessage": "[Ody] 대화 요약 요청 수신" }),
    );
    assert_json_eq(
        &CodexHookResponse::DenyPreTool { reason: "deny".to_owned() }.encode(&pre_tool).unwrap(),
        &json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": "deny"
            },
            "systemMessage": "[Ody] 실행 전 거부: deny"
        }),
    );
    assert_json_eq(
        &CodexHookResponse::AllowPreToolWithUpdatedInput {
            updated_input: json!({
                "command": "ODY_HOOK_ADMISSION=token pwd",
                "description": "preserved",
            }),
        }
        .encode(&pre_tool)
        .unwrap(),
        &json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow",
                "updatedInput": {
                    "command": "ODY_HOOK_ADMISSION=token pwd",
                    "description": "preserved",
                }
            }
        }),
    );
    assert_json_eq(
        &CodexHookResponse::AllowPermission.encode(&permission).unwrap(),
        &json!({
            "hookSpecificOutput": {
                "hookEventName": "PermissionRequest",
                "decision": { "behavior": "allow" }
            },
            "systemMessage": "[Ody] 권한 요청 허용"
        }),
    );
    assert_json_eq(
        &CodexHookResponse::DenyPermission { message: "no".to_owned() }
            .encode(&permission)
            .unwrap(),
        &json!({
            "hookSpecificOutput": {
                "hookEventName": "PermissionRequest",
                "decision": { "behavior": "deny", "message": "no" }
            },
            "systemMessage": "[Ody] 권한 요청 거부: no"
        }),
    );
    assert_json_eq(
        &CodexHookResponse::Block { reason: "continue work".to_owned() }.encode(&stop).unwrap(),
        &json!({
            "decision": "block", "reason": "continue work",
            "systemMessage": "[Ody] 조건 미충족으로 계속 요청: continue work"
        }),
    );
    assert_json_eq(
        &CodexHookResponse::FinalizeSubagentStop.encode(&subagent_stop).unwrap(),
        &json!({ "continue": false, "systemMessage": "[Ody] 담당 결과 수신 처리" }),
    );
    assert_eq!(
        CodexHookResponse::FinalizeSubagentStop.encode(&stop),
        Err(CodexHookResponseError::UnsupportedForEvent)
    );
    assert_eq!(
        CodexHookResponse::Block { reason: "not proved".to_owned() }.encode(&compact),
        Err(CodexHookResponseError::UnsupportedForEvent)
    );
    assert_eq!(
        CodexHookResponse::AllowPermission.encode(&pre_tool),
        Err(CodexHookResponseError::UnsupportedForEvent)
    );
    for updated_input in [json!([]), json!({}), json!({"command": "  "})] {
        assert_eq!(
            CodexHookResponse::AllowPreToolWithUpdatedInput { updated_input }.encode(&pre_tool),
            Err(CodexHookResponseError::InvalidUpdatedInput)
        );
    }
    let delegated_pre = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PreToolUse","tool_name":"spawn_agent","tool_input":{"message":"inspect"},"tool_use_id":"tool-2"}"#,
    );
    assert_eq!(
        CodexHookResponse::AllowPreToolWithUpdatedInput {
            updated_input: json!({"command": "pwd"}),
        }
        .encode(&delegated_pre),
        Err(CodexHookResponseError::UnsupportedForEvent)
    );
    assert_eq!(
        CodexHookResponse::DenyPermission { message: " ".to_owned() }.encode(&permission),
        Err(CodexHookResponseError::InvalidText)
    );
    assert_json_eq(
        &CodexHookResponse::Block { reason: "continue formal stages".to_owned() }
            .encode(&recursive_stop)
            .unwrap(),
        &json!({
            "decision": "block", "reason": "continue formal stages",
            "systemMessage": "[Ody] 조건 미충족으로 계속 요청: continue formal stages"
        }),
    );
    assert_json_eq(&CodexHookResponse::Continue.encode(&recursive_stop).unwrap(), &json!({}));
    assert_eq!(
        CodexHookResponse::Block { reason: "do not loop".to_owned() }
            .encode(&recursive_subagent_stop),
        Err(CodexHookResponseError::StopHookAlreadyActive)
    );
    assert_json_eq(
        &CodexHookResponse::Continue.encode(&recursive_subagent_stop).unwrap(),
        &json!({}),
    );
    assert_json_eq(
        &CodexHookResponse::FinalizeSubagentStop.encode(&recursive_subagent_stop).unwrap(),
        &json!({"continue":false,"systemMessage":"[Ody] 담당 결과 수신 처리"}),
    );
}

fn assert_user_prompt_context_response() {
    let user_prompt = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"UserPromptSubmit","prompt":"close the cycle"}"#,
    );
    let pre_tool = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"pwd"},"tool_use_id":"tool-1"}"#,
    );
    let subagent_start = parse(
        r#"{"session_id":"session-1","turn_id":"turn-1","hook_event_name":"SubagentStart","agent_id":"agent-1","agent_type":"review"}"#,
    );
    for (input, notice) in
        [(&user_prompt, "[Ody] 일반 입력 확인"), (&subagent_start, "[Ody] 담당 시작 알림 수신")]
    {
        assert_json_eq(
            &CodexHookResponse::Continue.encode(input).unwrap(),
            &json!({ "systemMessage": notice }),
        );
    }
    assert_json_eq(
        &CodexHookResponse::Block { reason: "denied".to_owned() }.encode(&user_prompt).unwrap(),
        &json!({
            "decision": "block", "reason": "denied", "systemMessage": "[Ody] 조건 미충족으로 계속 요청: denied"
        }),
    );
    assert_json_eq(
        &CodexHookResponse::AddUserPromptContext {
            context: "Cycle cycle-1 is ready for its Stage 9 close.".to_owned(),
        }
        .encode(&user_prompt)
        .unwrap(),
        &json!({
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "additionalContext": "Cycle cycle-1 is ready for its Stage 9 close."
            },
            "systemMessage": "[Ody] 사용자 입력 처리 안내"
        }),
    );
    assert_eq!(
        CodexHookResponse::AddUserPromptContext { context: " ".to_owned() }.encode(&user_prompt),
        Err(CodexHookResponseError::InvalidText)
    );
    assert_eq!(
        CodexHookResponse::AddUserPromptContext { context: "cycle context".to_owned() }
            .encode(&pre_tool),
        Err(CodexHookResponseError::UnsupportedForEvent)
    );
}

#[test]
fn installed_event_response_policy_keeps_routine_tools_silent() {
    for (event, fields, notice) in [
        ("SessionStart", json!({}), "[Ody] 세션 시작"),
        ("UserPromptSubmit", json!({"prompt":"ordinary input"}), "[Ody] 일반 입력 확인"),
        (
            "PreToolUse",
            json!({"tool_name":"Bash","tool_input":{"command":"pwd"},"tool_use_id":"tool-1"}),
            "",
        ),
        (
            "PostToolUse",
            json!({"tool_name":"Bash","tool_input":{"command":"pwd"},"tool_response":"done","tool_use_id":"tool-1"}),
            "[Ody] 실행 후 확인 결과 안내",
        ),
        (
            "SubagentStart",
            json!({"agent_id":"agent-1","agent_type":"review"}),
            "[Ody] 담당 시작 알림 수신",
        ),
        (
            "SubagentStop",
            json!({"agent_id":"agent-1","agent_type":"review","stop_hook_active":false}),
            "[Ody] 담당 반환 알림 수신",
        ),
        ("PreCompact", json!({"trigger":"manual"}), "[Ody] 대화 요약 요청 수신"),
        ("PostCompact", json!({"trigger":"auto"}), "[Ody] 대화 요약 후 작업 확인"),
        ("Stop", json!({"stop_hook_active":false}), "[Ody] 응답 종료 허용"),
    ] {
        let mut raw = json!({"session_id":"session-1","turn_id":"turn-1","hook_event_name":event});
        raw.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
        let input = CodexHookInput::parse(serde_json::to_vec(&raw).unwrap()).unwrap();
        let expected = if matches!(event, "PreToolUse" | "PostToolUse") {
            json!({})
        } else {
            json!({"systemMessage":notice})
        };
        assert_json_eq(&CodexHookResponse::Continue.encode(&input).unwrap(), &expected);
        if event == "PostToolUse" {
            assert_json_eq(
                &CodexHookResponse::AddPostToolContext {
                    context: "existing diagnostic".to_owned(),
                }
                .encode(&input)
                .unwrap(),
                &json!({
                    "systemMessage": notice,
                    "hookSpecificOutput": {"hookEventName":"PostToolUse","additionalContext":"existing diagnostic"}
                }),
            );
        }
        if event == "SubagentStop" {
            assert_json_eq(
                &CodexHookResponse::Block { reason: "continue existing work".to_owned() }
                    .encode(&input)
                    .unwrap(),
                &json!({"systemMessage":"[Ody] 조건 미충족으로 계속 요청: continue existing work","decision":"block","reason":"continue existing work"}),
            );
        }
    }
}

fn assert_json_eq(actual: &[u8], expected: &Value) {
    let actual: Value = serde_json::from_slice(actual).expect("response should be JSON");
    assert_eq!(&actual, expected);
}
#[test]
fn case1_wait_rewrite_preserves_other_arguments_and_cannot_approve_permission() {
    let base = json!({"session_id":"s", "turn_id":"t", "hook_event_name":"PreToolUse",
        "tool_name":"collaboration.wait_agent", "tool_use_id":"c",
        "tool_input":{"timeout_ms":60_000, "future_field":"unchanged"}});
    let input = CodexHookInput::parse(serde_json::to_vec(&base).unwrap()).unwrap();
    let response = CodexHookResponse::AllowPreToolWithUpdatedInput {
        updated_input: json!({"timeout_ms":3_600_000, "future_field":"unchanged"}) };
    let encoded: serde_json::Value = serde_json::from_slice(&response.encode(&input).unwrap()).unwrap();
    assert_eq!(encoded["hookSpecificOutput"]["updatedInput"]["timeout_ms"], 3_600_000);
    for updated_input in [json!({"timeout_ms":3_600_000}), json!({"timeout_ms":0, "future_field":"unchanged"}),
        json!({"timeout_ms":3_600_000, "future_field":"modified"})] {
        assert!(CodexHookResponse::AllowPreToolWithUpdatedInput { updated_input }.encode(&input).is_err());
    }
    for event in ["PermissionRequest", "PostToolUse"] {
        let mut value = base.clone();
        value["hook_event_name"] = json!(event);
        value["tool_response"] = json!({"timed_out":true, "message":"Wait timed out."});
        let input = CodexHookInput::parse(serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(response.encode(&input).is_err());
    }
}

#[test]
fn case1_progress_identity_distinguishes_new_wake_signals_and_identified_permissions() {
    for (event, tool, response) in [
        ("PostToolUse", "collaboration.wait_agent", json!({"timed_out":false,"message":"Wait completed."})),
        ("PermissionRequest", "Bash", serde_json::Value::Null),
    ] {
        let mut raw = json!({"session_id":"s", "turn_id":"t", "hook_event_name":event,
            "tool_name":tool, "tool_input":{}, "tool_response":response, "tool_use_id":"first"});
        let first = CodexHookInput::parse(serde_json::to_vec(&raw).unwrap()).unwrap().progress_evidence_identity();
        assert!(first.is_some());
        raw["tool_use_id"] = json!("second");
        let second = CodexHookInput::parse(serde_json::to_vec(&raw).unwrap()).unwrap().progress_evidence_identity();
        assert_ne!(first, second, "identical wake summaries can carry different real input/mail");
    }
    let mut raw = json!({"session_id":"s", "turn_id":"t", "hook_event_name":"PostToolUse",
        "tool_name":"Bash", "tool_input":{"command":"pwd"}, "tool_use_id":"first",
        "tool_response":{"exit_code":0, "output":"same status"}});
    let first = CodexHookInput::parse(serde_json::to_vec(&raw).unwrap()).unwrap().progress_evidence_identity();
    raw["tool_use_id"] = json!("later-status-read");
    raw["tool_response"] = json!("{\"output\":\"same status\",\"exit_code\":0}");
    let repeated = CodexHookInput::parse(serde_json::to_vec(&raw).unwrap()).unwrap().progress_evidence_identity();
    assert_eq!(first, repeated, "JSON transport encoding and call IDs alone are not new facts");
}

#[test]
fn case1_progress_shell_metadata_keeps_actual_output_errors_sessions_and_other_tools() {
    let base = json!({"session_id":"s", "turn_id":"t", "hook_event_name":"PostToolUse",
        "tool_name":"Bash", "tool_input":{"command":"status"}, "tool_use_id":"call-1",
        "tool_response":{"exit_code":0, "output":"same", "session_id":null,
            "chunk_id":"c1", "wall_time_seconds":1.0,"original_token_count":10}});
    let parse = |value: &Value| CodexHookInput::parse(serde_json::to_vec(value).unwrap()).unwrap();
    let first = parse(&base);
    let mut transport = base.clone();
    transport["tool_use_id"] = json!("call-2");
    transport["tool_response"]["chunk_id"] = json!("c2");
    transport["tool_response"]["wall_time_seconds"] = json!(2.0);
    transport["tool_response"]["original_token_count"] = json!(20);
    assert_eq!(first.progress_evidence_identity(), parse(&transport).progress_evidence_identity());
    assert_eq!(first.progress_evidence_scope(), parse(&transport).progress_evidence_scope());
    assert_ne!(first.progress_evidence_delivery(), parse(&transport).progress_evidence_delivery());
    assert_eq!(first.raw(), serde_json::to_vec(&base).unwrap());
    for (field, value) in [("exit_code", json!(1)), ("output", json!("wall_time_seconds: 2")),
        ("session_id", json!(123)), ("isError", json!(true))] {
        let mut changed = base.clone();
        changed["tool_response"][field] = value;
        assert_ne!(first.progress_evidence_identity(), parse(&changed).progress_evidence_identity(), "{field}");
    }
    let mut other = base.clone();
    other["tool_name"] = json!("application_status");
    let before = parse(&other).progress_evidence_identity();
    other["tool_response"]["wall_time_seconds"] = json!(2.0);
    assert_ne!(before, parse(&other).progress_evidence_identity(), "unknown tool fields are not shell metadata");
    let mut child = base.clone();
    child["agent_id"] = json!("different-child");
    assert_ne!(first.progress_evidence_scope(), parse(&child).progress_evidence_scope());
}
