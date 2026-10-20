//! Focused filesystem coverage for the project-local Codex hook configuration adapter.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, mpsc};
use std::time::Duration;

use serde_json::Value;
use ody_application::services::canonical_evidence_service::CanonicalEvidenceService;
use ody_application::services::control_boundary_service::ControlBoundaryService;
use ody_domain::canonical_control::RecoveryAuthority;
use ody_domain::canonical_cycle::{CanonicalStage, JudgmentKind, NextDecision};
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
    ProvenanceRef, RuntimeProvenance, Sha256Digest,
};
use ody_domain::canonical_interruption::{
    InterruptedHandoffEvidence, InterruptedHandoffEvidenceInput,
};
use ody_evidence_db::canonical_evidence::sqlite_canonical_evidence_store::SqliteCanonicalEvidenceStore;
use ody_project_system::project_codex_hooks::{
    ProjectCodexHookManager, ProjectCodexHooksErrorKind, ProjectHookAssociation,
    ProjectHookBoundCycleState, ProjectHookRestoreDisposition, ProjectHookSetupDisposition,
    ProjectHookSetupInput, ProjectHookState,
};

const TEST_INSTALLATION_ID: &str =
    "4242424242424242424242424242424242424242424242424242424242424242";

const ORIGINAL_HOOKS: &[u8] = br#"{
  "custom": {"preserve": [1, 2, 3]},
  "hooks": {
    "Stop": [
      {"hooks": [{"type": "command", "command": "/existing/tool stop"}]}
    ]
  }
}
"#;

const MANAGED_EVENT_MATCHERS: [(&str, Option<&str>); 11] = [
    ("SessionStart", None),
    ("UserPromptSubmit", None),
    ("PreToolUse", None),
    ("PermissionRequest", None),
    ("PostToolUse", None),
    ("SubagentStart", None),
    ("SubagentStop", None),
    ("PreCompact", None),
    ("PostCompact", None),
    ("Stop", None),
    ("Interrupt", None),
];

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new(label: &str) -> Self {
        let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir()
            .join(format!("ody-project-codex-hooks-{label}-{}-{sequence}", std::process::id()));
        fs::create_dir(&path).expect("test root should be created");
        Self(fs::canonicalize(path).expect("test root should canonicalize"))
    }

    fn repository(&self) -> PathBuf {
        let path = self.0.join("target-repository");
        fs::create_dir(&path).expect("repository should be created");
        fs::create_dir(path.join(".xavi")).expect(".xavi should be created");
        fs::create_dir(path.join(".xavi/cycles")).expect("cycle root should be created");
        fs::canonicalize(path).expect("repository should canonicalize")
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExactFileSnapshot {
    bytes: Vec<u8>,
    device: u64,
    inode: u64,
    mode: u32,
    modified_seconds: i64,
    modified_nanoseconds: i64,
}

#[cfg(unix)]
fn exact_file_snapshot(path: &Path) -> ExactFileSnapshot {
    let metadata = fs::symlink_metadata(path).expect("stable hook artifact should exist");
    assert!(metadata.is_file());
    assert!(!metadata.file_type().is_symlink());
    ExactFileSnapshot {
        bytes: fs::read(path).unwrap(),
        device: metadata.dev(),
        inode: metadata.ino(),
        mode: metadata.mode(),
        modified_seconds: metadata.mtime(),
        modified_nanoseconds: metadata.mtime_nsec(),
    }
}

#[cfg(unix)]
fn exact_file_snapshots(paths: &[PathBuf]) -> Vec<ExactFileSnapshot> {
    paths.iter().map(|path| exact_file_snapshot(path)).collect()
}

#[test]
fn setup_plan_is_read_only_and_first_cycle_binding_is_resumable() {
    let directory = TestDirectory::new("unbound-first-bind");
    let repository = directory.repository();
    let source = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let manager = ProjectCodexHookManager::new(&repository).unwrap();
    let cycle_root = repository.join(".xavi/cycles");

    let plan = manager.setup_plan(&source, TEST_INSTALLATION_ID).unwrap();
    assert_eq!(fs::read_dir(&cycle_root).unwrap().count(), 0);
    assert!(!repository.join(".codex").exists());
    assert!(!repository.join(".xavi/codex-hooks").exists());

    let installed = manager
        .setup(&ProjectHookSetupInput {
            source_executable: source,
            installation_id: plan.installation_id,
            candidate_sha256: plan.candidate_sha256,
            legacy_repair_database_path: None,
            legacy_repair_cycle_id: None,
        })
        .unwrap();
    assert_eq!(installed.active_cycle_id(), None);
    assert_eq!(manager.status().unwrap().bound_cycle_state(), None);
    assert_eq!(
        manager.resolve_installed_association(installed.installation_id()).unwrap(),
        ProjectHookAssociation::Unbound
    );
    assert_eq!(fs::read_dir(&cycle_root).unwrap().count(), 0);

    let interrupted = manager
        .bind_initial_cycle(installed.installation_id(), "cycle-formal-one", |_| {
            Err::<PathBuf, _>("injected preparation interruption")
        })
        .unwrap_err();
    assert_eq!(interrupted.kind(), ProjectCodexHooksErrorKind::Unavailable);
    assert_eq!(
        manager.resolve_installed_association(installed.installation_id()).unwrap(),
        ProjectHookAssociation::Pending("cycle-formal-one".into())
    );
    assert_eq!(manager.status().unwrap().pending_cycle_id(), Some("cycle-formal-one"));
    let receipt_path = repository.join(".xavi/codex-hooks/receipt.json");
    let pending_receipt = fs::read(&receipt_path).unwrap();
    let mismatch = manager
        .bind_initial_cycle(
            installed.installation_id(),
            "cycle-formal-two",
            |_| -> Result<PathBuf, &'static str> {
                panic!("different marker must fail before preparation")
            },
        )
        .unwrap_err();
    assert_eq!(mismatch.kind(), ProjectCodexHooksErrorKind::ContextMismatch);
    assert_eq!(fs::read(&receipt_path).unwrap(), pending_receipt);

    let bound = manager
        .bind_initial_cycle(installed.installation_id(), "cycle-formal-one", |cycle_id| {
            Ok::<_, &str>(prepare_cycle(&repository, cycle_id))
        })
        .unwrap();
    assert_eq!(bound.active_cycle_id(), Some("cycle-formal-one"));
    assert_eq!(manager.status().unwrap().pending_cycle_id(), None);
    let bound_receipt = fs::read(&receipt_path).unwrap();
    manager
        .bind_initial_cycle(
            installed.installation_id(),
            "cycle-formal-one",
            |_| -> Result<PathBuf, &'static str> {
                panic!("same-marker replay must not prepare twice")
            },
        )
        .unwrap();
    assert_eq!(fs::read(&receipt_path).unwrap(), bound_receipt);
}

#[derive(Debug, Clone, Copy)]
enum PreparationTrustDrift {
    Configuration,
    Executable,
    Receipt,
}

impl PreparationTrustDrift {
    const fn label(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::Executable => "executable",
            Self::Receipt => "receipt",
        }
    }

    const fn expected_error(self) -> ProjectCodexHooksErrorKind {
        match self {
            Self::Configuration => ProjectCodexHooksErrorKind::ConfigurationDrift,
            Self::Executable => ProjectCodexHooksErrorKind::ArtifactDrift,
            Self::Receipt => ProjectCodexHooksErrorKind::ContextMismatch,
        }
    }
}

#[test]
fn initial_bind_revalidates_exact_trust_after_prepare_callback() {
    for drift in [
        PreparationTrustDrift::Configuration,
        PreparationTrustDrift::Executable,
        PreparationTrustDrift::Receipt,
    ] {
        let directory = TestDirectory::new(&format!("initial-bind-{}-drift", drift.label()));
        let repository = directory.repository();
        let destination = prepare_cycle(&repository, "cycle-formal-drift");
        let (manager, installation_id) = install_unbound(&repository);
        let executable_path = installed_executable_path(&repository, &manager);
        let receipt_path = repository.join(".xavi/codex-hooks/receipt.json");
        let manager = Arc::new(manager);
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let binding = {
            let manager = Arc::clone(&manager);
            let installation_id = installation_id.clone();
            let destination = destination.clone();
            let entered = Arc::clone(&entered);
            let release = Arc::clone(&release);
            std::thread::spawn(move || {
                manager.bind_initial_cycle(&installation_id, "cycle-formal-drift", |_| {
                    entered.wait();
                    release.wait();
                    Ok::<_, &str>(destination)
                })
            })
        };
        entered.wait();
        apply_preparation_trust_drift(
            drift,
            &repository,
            &executable_path,
            &receipt_path,
            "cycle-intruder",
        );
        let receipt_after_direct_drift = fs::read(&receipt_path).unwrap();
        release.wait();
        let error = binding.join().unwrap().unwrap_err();
        assert_eq!(error.kind(), drift.expected_error());
        assert_eq!(fs::read(&receipt_path).unwrap(), receipt_after_direct_drift);

        let receipt: Value = serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
        assert!(receipt["active_cycle_id"].is_null());
        assert_eq!(
            receipt["pending_cycle_id"],
            if matches!(drift, PreparationTrustDrift::Receipt) {
                "cycle-intruder"
            } else {
                "cycle-formal-drift"
            }
        );
    }
}

#[test]
fn concurrent_same_marker_waits_and_replays_without_second_prepare() {
    let directory = TestDirectory::new("same-marker-concurrency");
    let repository = directory.repository();
    let (manager, installation_id) = install_unbound(&repository);
    let manager = Arc::new(manager);
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let first = {
        let manager = Arc::clone(&manager);
        let repository = repository.clone();
        let installation_id = installation_id.clone();
        let entered = Arc::clone(&entered);
        let release = Arc::clone(&release);
        std::thread::spawn(move || {
            manager.bind_initial_cycle(&installation_id, "cycle-formal-race", |cycle_id| {
                entered.wait();
                release.wait();
                Ok::<_, &str>(prepare_cycle(&repository, cycle_id))
            })
        })
    };
    entered.wait();
    let second_prepare_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let second = {
        let manager = Arc::clone(&manager);
        let installation_id = installation_id.clone();
        let second_prepare_called = Arc::clone(&second_prepare_called);
        std::thread::spawn(move || {
            manager.bind_initial_cycle(&installation_id, "cycle-formal-race", |_| {
                second_prepare_called.store(true, Ordering::SeqCst);
                Err::<PathBuf, _>("same-marker replay prepared twice")
            })
        })
    };
    release.wait();
    first.join().unwrap().unwrap();
    second.join().unwrap().unwrap();
    assert!(!second_prepare_called.load(Ordering::SeqCst));
    assert_eq!(
        manager.resolve_installed_association(&installation_id).unwrap(),
        ProjectHookAssociation::Bound("cycle-formal-race".into())
    );
}

#[test]
fn disable_waits_for_locked_initial_bind() {
    let directory = TestDirectory::new("initial-bind-disable-waits");
    let repository = directory.repository();
    let (manager, installation_id) = install_unbound(&repository);
    let manager = Arc::new(manager);
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let binding = {
        let manager = Arc::clone(&manager);
        let repository = repository.clone();
        let installation_id = installation_id.clone();
        let entered = Arc::clone(&entered);
        let release = Arc::clone(&release);
        std::thread::spawn(move || {
            manager.bind_initial_cycle(&installation_id, "cycle-formal-disable", |cycle_id| {
                entered.wait();
                release.wait();
                Ok::<_, &str>(prepare_cycle(&repository, cycle_id))
            })
        })
    };
    entered.wait();
    let (started_tx, started_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let disabling = {
        let manager = Arc::clone(&manager);
        std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            done_tx.send(manager.disable(None)).unwrap();
        })
    };
    started_rx.recv().unwrap();
    assert!(done_rx.recv_timeout(Duration::from_millis(100)).is_err());
    release.wait();
    binding.join().unwrap().unwrap();
    assert_eq!(
        done_rx.recv().unwrap().unwrap(),
        ProjectHookRestoreDisposition::ConfigurationRestoredArtifactsRetained
    );
    disabling.join().unwrap();
    assert_eq!(
        manager.status().unwrap().state(),
        ProjectHookState::OriginalConfigurationWithReceipt
    );
}

#[test]
fn disable_waits_for_locked_terminal_rebind() {
    let directory = TestDirectory::new("terminal-rebind-disable-waits");
    let repository = directory.repository();
    let database = launch_cycle(&repository, "cycle-one", "session-one");
    let manager = ProjectCodexHookManager::new(&repository).unwrap();
    let installed = manager.setup(&setup_input(&database, "cycle-one")).unwrap();
    complete_interrupted_cycle(&repository, &database, "cycle-one", "session-one");
    let installation_id = installed.installation_id().to_owned();
    let manager = Arc::new(manager);
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let rebinding = {
        let manager = Arc::clone(&manager);
        let repository = repository.clone();
        let installation_id = installation_id.clone();
        let entered = Arc::clone(&entered);
        let release = Arc::clone(&release);
        std::thread::spawn(move || {
            manager.rebind_terminal_cycle(&installation_id, "cycle-two", |cycle_id| {
                entered.wait();
                release.wait();
                Ok::<_, &str>(prepare_cycle(&repository, cycle_id))
            })
        })
    };
    entered.wait();
    let (done_tx, done_rx) = mpsc::channel();
    let disabling = {
        let manager = Arc::clone(&manager);
        std::thread::spawn(move || done_tx.send(manager.disable(None)).unwrap())
    };
    assert!(done_rx.recv_timeout(Duration::from_millis(100)).is_err());
    release.wait();
    rebinding.join().unwrap().unwrap();
    assert_eq!(
        done_rx.recv().unwrap().unwrap(),
        ProjectHookRestoreDisposition::ConfigurationRestoredArtifactsRetained
    );
    disabling.join().unwrap();
    let status = manager.status().unwrap();
    assert_eq!(status.active_cycle_id(), Some("cycle-two"));
    assert_eq!(status.state(), ProjectHookState::OriginalConfigurationWithReceipt);
}

#[test]
fn terminal_rebind_reservation_survives_error_and_only_same_successor_resumes() {
    let directory = TestDirectory::new("terminal-rebind-resume-after-error");
    let repository = directory.repository();
    let database = launch_cycle(&repository, "cycle-one", "session-one");
    let manager = ProjectCodexHookManager::new(&repository).unwrap();
    let installed = manager.setup(&setup_input(&database, "cycle-one")).unwrap();
    complete_interrupted_cycle(&repository, &database, "cycle-one", "session-one");

    let error = manager
        .rebind_terminal_cycle(
            installed.installation_id(),
            "cycle-two",
            |_| -> Result<PathBuf, &'static str> { Err("injected prepare failure") },
        )
        .unwrap_err();
    assert_eq!(error.kind(), ProjectCodexHooksErrorKind::Unavailable);
    assert_eq!(
        manager.resolve_installed_association(installed.installation_id()).unwrap(),
        ProjectHookAssociation::TerminalPending {
            active_cycle_id: "cycle-one".into(),
            pending_cycle_id: "cycle-two".into(),
        }
    );
    let status = manager.status().unwrap();
    assert_eq!(status.state(), ProjectHookState::Configured);
    assert_eq!(status.active_cycle_id(), Some("cycle-one"));
    assert_eq!(status.pending_cycle_id(), Some("cycle-two"));
    assert_eq!(status.bound_cycle_state(), Some(ProjectHookBoundCycleState::Terminal));

    let mismatch = manager
        .rebind_terminal_cycle(
            installed.installation_id(),
            "cycle-three",
            |_| -> Result<PathBuf, &'static str> {
                panic!("different successor must fail before preparation")
            },
        )
        .unwrap_err();
    assert_eq!(mismatch.kind(), ProjectCodexHooksErrorKind::ContextMismatch);

    let rebound = manager
        .rebind_terminal_cycle(installed.installation_id(), "cycle-two", |cycle_id| {
            Ok::<_, &str>(prepare_cycle(&repository, cycle_id))
        })
        .unwrap();
    assert_eq!(rebound.disposition(), ProjectHookSetupDisposition::Rebound);
    assert_eq!(rebound.active_cycle_id(), Some("cycle-two"));
    let status = manager.status().unwrap();
    assert_eq!(status.active_cycle_id(), Some("cycle-two"));
    assert_eq!(status.pending_cycle_id(), None);
}

#[test]
fn terminal_rebind_reservation_survives_panic_and_same_successor_retries() {
    let directory = TestDirectory::new("terminal-rebind-resume-after-panic");
    let repository = directory.repository();
    let database = launch_cycle(&repository, "cycle-one", "session-one");
    let manager = ProjectCodexHookManager::new(&repository).unwrap();
    let installed = manager.setup(&setup_input(&database, "cycle-one")).unwrap();
    complete_interrupted_cycle(&repository, &database, "cycle-one", "session-one");

    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager.rebind_terminal_cycle(
            installed.installation_id(),
            "cycle-two",
            |cycle_id| -> Result<PathBuf, &'static str> {
                let _prepared = prepare_cycle(&repository, cycle_id);
                panic!("injected panic after successor preparation")
            },
        )
    }));
    assert!(panic.is_err());
    let status = manager.status().unwrap();
    assert_eq!(status.active_cycle_id(), Some("cycle-one"));
    assert_eq!(status.pending_cycle_id(), Some("cycle-two"));
    assert_eq!(status.bound_cycle_state(), Some(ProjectHookBoundCycleState::Terminal));

    let destination =
        fs::canonicalize(repository.join(".xavi/cycles/cycle-two/canonical.sqlite3")).unwrap();
    let rebound = manager
        .rebind_terminal_cycle(installed.installation_id(), "cycle-two", |_| {
            Ok::<_, &str>(destination)
        })
        .unwrap();
    assert_eq!(rebound.active_cycle_id(), Some("cycle-two"));
    assert_eq!(manager.status().unwrap().pending_cycle_id(), None);
}

#[test]
fn terminal_rebind_revalidates_exact_trust_after_prepare_callback() {
    for drift in [
        PreparationTrustDrift::Configuration,
        PreparationTrustDrift::Executable,
        PreparationTrustDrift::Receipt,
    ] {
        let directory = TestDirectory::new(&format!("terminal-rebind-{}-drift", drift.label()));
        let repository = directory.repository();
        let database = launch_cycle(&repository, "cycle-one", "session-one");
        let destination = prepare_cycle(&repository, "cycle-two");
        let manager = ProjectCodexHookManager::new(&repository).unwrap();
        let installed = manager.setup(&setup_input(&database, "cycle-one")).unwrap();
        complete_interrupted_cycle(&repository, &database, "cycle-one", "session-one");
        let installation_id = installed.installation_id().to_owned();
        let executable_path = installed.executable_path().to_path_buf();
        let receipt_path = repository.join(".xavi/codex-hooks/receipt.json");
        let manager = Arc::new(manager);
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let rebinding = {
            let manager = Arc::clone(&manager);
            let installation_id = installation_id.clone();
            let destination = destination.clone();
            let entered = Arc::clone(&entered);
            let release = Arc::clone(&release);
            std::thread::spawn(move || {
                manager.rebind_terminal_cycle(&installation_id, "cycle-two", |_| {
                    entered.wait();
                    release.wait();
                    Ok::<_, &str>(destination)
                })
            })
        };
        entered.wait();
        apply_preparation_trust_drift(
            drift,
            &repository,
            &executable_path,
            &receipt_path,
            "cycle-intruder",
        );
        let receipt_after_direct_drift = fs::read(&receipt_path).unwrap();
        release.wait();
        let error = rebinding.join().unwrap().unwrap_err();
        assert_eq!(error.kind(), drift.expected_error());
        assert_eq!(fs::read(&receipt_path).unwrap(), receipt_after_direct_drift);

        let receipt: Value = serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
        assert_eq!(receipt["active_cycle_id"], "cycle-one");
        assert_eq!(
            receipt["pending_cycle_id"],
            if matches!(drift, PreparationTrustDrift::Receipt) {
                "cycle-intruder"
            } else {
                "cycle-two"
            }
        );
    }
}

#[test]
fn setup_merges_selective_hooks_and_restore_preserves_exact_original_bytes() {
    let directory = TestDirectory::new("present");
    let repository = directory.repository();
    let database = launch_cycle(&repository, "cycle-one", "session-one");
    fs::create_dir(repository.join(".codex")).unwrap();
    fs::write(repository.join(".codex/hooks.json"), ORIGINAL_HOOKS).unwrap();
    let source_hooks = source_hooks_snapshot();
    let manager = ProjectCodexHookManager::new(&repository).unwrap();
    let input = setup_input(&database, "cycle-one");

    let installed = manager.setup(&input).expect("setup should succeed");
    assert_eq!(installed.disposition(), ProjectHookSetupDisposition::Installed);
    let status = manager.status().unwrap();
    assert_eq!(status.state(), ProjectHookState::Configured);
    assert_eq!(status.bound_cycle_state(), Some(ProjectHookBoundCycleState::Nonterminal));
    assert_eq!(
        Sha256Digest::of_payload(&fs::read(installed.executable_path()).unwrap()).to_string(),
        installed.executable_sha256()
    );
    assert_selective_document(
        &fs::read(repository.join(".codex/hooks.json")).unwrap(),
        installed.stable_gate_path().unwrap(),
    );
    let installed_bytes = fs::read(repository.join(".codex/hooks.json")).unwrap();
    let stop_command = managed_event_command(&installed_bytes, "Stop");
    let user_prompt_command = managed_event_command(&installed_bytes, "UserPromptSubmit");
    assert_eq!(
        manager.setup(&input).unwrap().disposition(),
        ProjectHookSetupDisposition::AlreadyConfigured
    );
    assert_eq!(fs::read(repository.join(".codex/hooks.json")).unwrap(), installed_bytes);

    let receipt = repository.join(".xavi/codex-hooks/receipt.json");
    let held_receipt = repository.join(".xavi/held-receipt.json");
    fs::rename(&receipt, &held_receipt).unwrap();
    let partial_retirement = run_managed_command(&user_prompt_command);
    assert_eq!(partial_retirement.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&partial_retirement.stderr)
            .contains("cached hook retirement state is not exact")
    );
    fs::rename(&held_receipt, &receipt).unwrap();

    let gate_path = installed.stable_gate_path().unwrap();
    let gate_bytes = fs::read(gate_path).unwrap();
    let gate_permissions = fs::metadata(gate_path).unwrap().permissions();
    fs::remove_file(gate_path).unwrap();
    let active_failure = run_managed_command(&user_prompt_command);
    assert_eq!(active_failure.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&active_failure.stderr).contains("고정 훅 관문 unavailable")
    );
    assert_eq!(
        manager.disable(None).unwrap_err().kind(),
        ProjectCodexHooksErrorKind::ArtifactDrift
    );
    assert_eq!(fs::read(repository.join(".codex/hooks.json")).unwrap(), installed_bytes);
    fs::write(gate_path, gate_bytes).unwrap();
    fs::set_permissions(gate_path, gate_permissions).unwrap();
    assert_eq!(
        manager.disable(None).unwrap(),
        ProjectHookRestoreDisposition::ConfigurationRestoredArtifactsRetained
    );
    assert_eq!(fs::read(repository.join(".codex/hooks.json")).unwrap(), ORIGINAL_HOOKS);
    assert_eq!(
        manager.status().unwrap().state(),
        ProjectHookState::OriginalConfigurationWithReceipt
    );
    assert_eq!(manager.rollback(None).unwrap(), ProjectHookRestoreDisposition::CleanupCompleted);
    assert_eq!(manager.status().unwrap().state(), ProjectHookState::Disabled);
    assert_managed_noop(&run_managed_command(&stop_command));
    assert_managed_noop(&run_managed_command(&user_prompt_command));

    fs::write(repository.join(".codex/hooks.json"), b"{\"hooks\":{}}\n").unwrap();
    let retired_drift = run_managed_command(&user_prompt_command);
    assert_eq!(retired_drift.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&retired_drift.stderr)
            .contains("cached hook retirement state is not exact")
    );
    assert_source_hooks_unchanged(&source_hooks);
}

#[test]
fn case13_trace_setup_covers_all_local_tools() {
    let directory = TestDirectory::new("case4-bash-matchers");
    let repository = directory.repository();
    let database = launch_cycle(&repository, "cycle-one", "session-one");
    fs::create_dir(repository.join(".codex")).unwrap();
    fs::write(repository.join(".codex/hooks.json"), ORIGINAL_HOOKS).unwrap();
    let _source_hooks = source_hooks_snapshot();
    let manager = ProjectCodexHookManager::new(&repository).unwrap();

    let installed = manager.setup(&setup_input(&database, "cycle-one")).unwrap();
    assert_selective_document(
        &fs::read(repository.join(".codex/hooks.json")).unwrap(),
        installed.stable_gate_path().unwrap(),
    );
}

#[cfg(unix)]
#[test]
fn managed_command_forwards_stable_gate_argv_and_stop_digest_failure_is_not_continuation() {
    let directory = TestDirectory::new("managed-command");
    let repository = directory.repository();
    let database = launch_cycle(&repository, "cycle-one", "session-one");
    let source = directory.0.join("hook-runner");
    fs::write(&source, b"#!/bin/sh\nprintf '%s\\n' \"$@\"\n").unwrap();
    let manager = ProjectCodexHookManager::new(&repository).unwrap();
    let input = setup_input_with_source(&database, "cycle-one", &source);
    let installed = manager.setup(&input).unwrap();
    let hooks = fs::read(repository.join(".codex/hooks.json")).unwrap();
    let stop_command = managed_event_command(&hooks, "Stop");
    let pre_tool_command = managed_event_command(&hooks, "PreToolUse");

    let forwarded = run_managed_command(&stop_command);
    assert!(forwarded.status.success());
    assert_eq!(
        String::from_utf8(forwarded.stdout).unwrap().lines().collect::<Vec<_>>(),
        ["hook", "dispatch-project", "--repo-root", repository.to_str().unwrap(),]
    );

    fs::write(installed.stable_gate_path().unwrap(), b"tampered").unwrap();
    let mismatch = run_managed_command(&stop_command);
    assert_eq!(mismatch.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&mismatch.stderr).trim_end(), "Xavi 고정 훅 관문 해시가 일치하지 않습니다");
    let non_stop_mismatch = run_managed_command(&pre_tool_command);
    assert_eq!(non_stop_mismatch.status.code(), Some(2));
    assert_eq!(String::from_utf8_lossy(&non_stop_mismatch.stderr).trim_end(), "Xavi 고정 훅 관문 해시가 일치하지 않습니다");
}

#[cfg(unix)]
#[test]
fn payload_update_keeps_all_managed_hook_commands_and_stable_gate_exact() {
    let directory = TestDirectory::new("stable-gate-payload-update");
    let repository = directory.repository();
    let database = prepare_cycle(&repository, "cycle-stable-gate");
    let source_v1 = directory.0.join("payload-v1");
    let source_v2 = directory.0.join("payload-v2");
    fs::write(&source_v1, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::write(&source_v2, b"#!/bin/sh\nprintf 'v2'\n").unwrap();
    let manager = ProjectCodexHookManager::new(&repository).unwrap();

    let first_plan = manager.setup_plan(&source_v1, TEST_INSTALLATION_ID).unwrap();
    let first = manager
        .setup(&ProjectHookSetupInput {
            source_executable: source_v1,
            installation_id: first_plan.installation_id,
            candidate_sha256: first_plan.candidate_sha256,
            legacy_repair_database_path: None,
            legacy_repair_cycle_id: None,
        })
        .unwrap();
    let hooks_before = fs::read(repository.join(".codex/hooks.json")).unwrap();
    let gate_path = first.stable_gate_path().unwrap().to_path_buf();
    let gate_before = exact_file_snapshot(&gate_path);
    let old_payload_path = first.executable_path().to_path_buf();
    assert_eq!(first.active_cycle_id(), None);

    let second_plan = manager.setup_plan(&source_v2, TEST_INSTALLATION_ID).unwrap();
    assert_eq!(second_plan.installed_hooks_sha256, first.installed_hooks_sha256());
    assert_eq!(second_plan.stable_gate_sha256, first.stable_gate_sha256().unwrap());
    let combined_change = manager
        .setup(&ProjectHookSetupInput {
            source_executable: source_v2.clone(),
            installation_id: second_plan.installation_id.clone(),
            candidate_sha256: second_plan.candidate_sha256.clone(),
            legacy_repair_database_path: Some(database.clone()),
            legacy_repair_cycle_id: Some("cycle-stable-gate".to_owned()),
        })
        .unwrap_err();
    assert_eq!(combined_change.kind(), ProjectCodexHooksErrorKind::ContextMismatch);
    assert_eq!(manager.status().unwrap().active_cycle_id(), None);
    assert_eq!(fs::read(repository.join(".codex/hooks.json")).unwrap(), hooks_before);

    manager
        .bind_initial_cycle(TEST_INSTALLATION_ID, "cycle-stable-gate", |_| {
            Ok::<_, &str>(database.clone())
        })
        .unwrap();
    let second = manager
        .setup(&ProjectHookSetupInput {
            source_executable: source_v2,
            installation_id: second_plan.installation_id,
            candidate_sha256: second_plan.candidate_sha256,
            legacy_repair_database_path: None,
            legacy_repair_cycle_id: None,
        })
        .unwrap();

    assert_eq!(second.disposition(), ProjectHookSetupDisposition::PayloadUpdated);
    assert_eq!(second.active_cycle_id(), Some("cycle-stable-gate"));
    assert_eq!(fs::read(repository.join(".codex/hooks.json")).unwrap(), hooks_before);
    assert_eq!(second.stable_gate_path(), Some(gate_path.as_path()));
    assert_eq!(exact_file_snapshot(&gate_path), gate_before);
    assert_ne!(second.executable_path(), old_payload_path);
    assert!(old_payload_path.is_file(), "in-flight payload must remain available");
    assert_eq!(fs::read(second.executable_path()).unwrap(), b"#!/bin/sh\nprintf 'v2'\n");

    for (event, _) in MANAGED_EVENT_MATCHERS {
        let command = managed_event_command(&hooks_before, event);
        assert!(command.contains(" hook dispatch-project "));
        assert!(command.contains(gate_path.to_str().unwrap()));
        assert!(!command.contains(second.executable_sha256()));
    }

    let payload_before = fs::read(second.executable_path()).unwrap();
    fs::write(second.executable_path(), b"tampered payload").unwrap();
    assert_eq!(
        manager.resolve_dispatch_target().unwrap_err().kind(),
        ProjectCodexHooksErrorKind::ArtifactDrift
    );
    fs::write(second.executable_path(), payload_before).unwrap();

    let stop_command = managed_event_command(&hooks_before, "Stop");
    let pre_tool_command = managed_event_command(&hooks_before, "PreToolUse");
    fs::write(&gate_path, b"tampered gate").unwrap();
    assert_eq!(run_managed_command(&stop_command).status.code(), Some(1));
    assert_eq!(run_managed_command(&pre_tool_command).status.code(), Some(2));
    fs::write(&gate_path, &gate_before.bytes).unwrap();

    // Model the previously installed, narrower hook document using this existing fixture.
    let gate_before = exact_file_snapshot(&gate_path);
    let mut legacy: Value = serde_json::from_slice(&hooks_before).unwrap();
    for event in ["PermissionRequest", "Interrupt"] {
        legacy["hooks"].as_object_mut().unwrap().remove(event);
    }
    for event in ["PreToolUse", "PostToolUse"] {
        legacy["hooks"][event][0]["matcher"] = Value::String("^Bash$".into());
    }
    let legacy_bytes = serde_json::to_vec(&legacy).unwrap();
    let receipt_path = repository.join(".xavi/codex-hooks/receipt.json");
    let saved_path = repository.join(".xavi/codex-hooks/installed-hooks.bytes");
    let mut receipt: Value = serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
    receipt["installed_hooks_sha256"] =
        Value::String(Sha256Digest::of_payload(&legacy_bytes).to_string());
    fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();
    fs::write(&saved_path, &legacy_bytes).unwrap();
    fs::write(repository.join(".codex/hooks.json"), &legacy_bytes).unwrap();
    let source_v3 = directory.0.join("payload-v3");
    fs::write(&source_v3, b"#!/bin/sh\nprintf 'v3'\n").unwrap();
    let plan = manager.setup_plan(&source_v3, TEST_INSTALLATION_ID).unwrap();
    let mut update = ProjectHookSetupInput {
        source_executable: source_v3,
        installation_id: plan.installation_id,
        candidate_sha256: plan.candidate_sha256,
        legacy_repair_database_path: None,
        legacy_repair_cycle_id: None,
    };
    assert_eq!(
        manager.setup(&update).unwrap_err().kind(),
        ProjectCodexHooksErrorKind::ConfigurationDrift
    );
    manager.disable(Some("same-codex-thread")).unwrap();
    assert_eq!(
        manager.rollback(Some("same-codex-thread")).unwrap_err().kind(),
        ProjectCodexHooksErrorKind::InvalidState
    );
    let plan = manager.setup_plan(&update.source_executable, TEST_INSTALLATION_ID).unwrap();
    let disabled_receipt = fs::read(&receipt_path).unwrap();
    let cycle_before = fs::read(&database).unwrap();
    update.candidate_sha256 = "0".repeat(64);
    assert_eq!(
        manager.setup(&update).unwrap_err().kind(),
        ProjectCodexHooksErrorKind::ConfigurationDrift
    );
    assert_eq!(fs::read(&receipt_path).unwrap(), disabled_receipt);
    update.candidate_sha256 = plan.candidate_sha256;
    #[cfg(unix)]
    {
        let codex_directory = repository.join(".codex");
        let permissions = fs::metadata(&codex_directory).unwrap().permissions();
        fs::set_permissions(&codex_directory, fs::Permissions::from_mode(0o500)).unwrap();
        let failed = manager.setup(&update);
        fs::set_permissions(&codex_directory, permissions).unwrap();
        failed.expect_err("configuration write failure must be reported");
        assert_eq!(fs::read(&receipt_path).unwrap(), disabled_receipt);
        assert_eq!(fs::read(&saved_path).unwrap(), legacy_bytes);
        assert!(!repository.join(".codex/hooks.json").exists());
    }
    let configured = manager.setup(&update).unwrap();
    assert_eq!(configured.disposition(), ProjectHookSetupDisposition::ConfigurationUpdated);
    assert_eq!(configured.active_cycle_id(), Some("cycle-stable-gate"));
    assert_eq!(exact_file_snapshot(&gate_path), gate_before);
    assert!(old_payload_path.is_file() && second.executable_path().is_file());
    assert_eq!(fs::read(&database).unwrap(), cycle_before);
    assert_eq!(fs::read(repository.join(".codex/hooks.json")).unwrap(), hooks_before);
    assert_eq!(fs::read(&saved_path).unwrap(), hooks_before);
    assert!(!manager.cached_command_is_exactly_disabled(TEST_INSTALLATION_ID).unwrap());
    assert_eq!(
        manager.resolve_dispatch_target().unwrap().executable_path(),
        configured.executable_path()
    );
    assert_eq!(fs::read(configured.executable_path()).unwrap(), b"#!/bin/sh\nprintf 'v3'\n");
    let configured_receipt = fs::read(&receipt_path).unwrap();
    assert_eq!(
        manager.setup(&update).unwrap().disposition(),
        ProjectHookSetupDisposition::AlreadyConfigured
    );
    assert_eq!(fs::read(&receipt_path).unwrap(), configured_receipt);

    assert_eq!(manager.rollback(None).unwrap(), ProjectHookRestoreDisposition::Restored);
    assert_managed_noop(&run_managed_command(&stop_command));
    assert_managed_noop(&run_managed_command(&pre_tool_command));
}

#[test]
fn absent_hooks_are_restored_to_absence_and_rollback_is_idempotent() {
    let directory = TestDirectory::new("absent");
    let repository = directory.repository();
    let database = launch_cycle(&repository, "cycle-one", "session-one");
    let manager = ProjectCodexHookManager::new(&repository).unwrap();

    manager.setup(&setup_input(&database, "cycle-one")).unwrap();
    assert!(repository.join(".codex/hooks.json").is_file());
    let installed = fs::read(repository.join(".codex/hooks.json")).unwrap();
    let user_prompt_command = managed_event_command(&installed, "UserPromptSubmit");
    assert_eq!(manager.rollback(None).unwrap(), ProjectHookRestoreDisposition::Restored);
    assert!(!repository.join(".codex/hooks.json").exists());
    assert_managed_noop(&run_managed_command(&user_prompt_command));
    assert_eq!(manager.rollback(None).unwrap(), ProjectHookRestoreDisposition::AlreadyDisabled);
}

#[test]
fn disable_preserves_runtime_directories_without_weakening_cleanup() {
    let directory = TestDirectory::new("disable-runtime-directories");
    let repository = directory.repository();
    let database = launch_cycle(&repository, "cycle-one", "session-one");
    let manager = ProjectCodexHookManager::new(&repository).unwrap();
    manager.setup(&setup_input(&database, "cycle-one")).unwrap();
    let state = repository.join(".xavi/codex-hooks");
    for name in ["delegated-inputs", "session-notices", "verification"] {
        let runtime = state.join(name);
        fs::create_dir(&runtime).unwrap();
        fs::write(runtime.join("preserved.txt"), name).unwrap();
    }

    assert_eq!(
        manager.disable(None).unwrap(),
        ProjectHookRestoreDisposition::ConfigurationRestoredArtifactsRetained
    );
    assert_eq!(
        manager.status().unwrap().state(),
        ProjectHookState::OriginalConfigurationWithReceipt
    );
    for name in ["delegated-inputs", "session-notices", "verification"] {
        assert_eq!(fs::read_to_string(state.join(name).join("preserved.txt")).unwrap(), name);
    }
    assert_eq!(
        manager.rollback(None).unwrap_err().kind(),
        ProjectCodexHooksErrorKind::ArtifactDrift
    );
}

#[test]
fn codex_runtime_requires_disable_and_a_fresh_thread_before_cleanup() {
    let directory = TestDirectory::new("runtime-separated-cleanup");
    let repository = directory.repository();
    let database = launch_cycle(&repository, "cycle-one", "session-one");
    let manager = ProjectCodexHookManager::new(&repository).unwrap();
    let installed = manager.setup(&setup_input(&database, "cycle-one")).unwrap();
    let installed_hooks = fs::read(repository.join(".codex/hooks.json")).unwrap();
    let original_receipt = fs::read(repository.join(".xavi/codex-hooks/receipt.json")).unwrap();
    let original_executable = fs::read(installed.executable_path()).unwrap();

    let direct_cleanup = manager
        .rollback(Some("codex-thread-a"))
        .expect_err("a runtime that may cache installed hooks must not delete them");
    assert_eq!(direct_cleanup.kind(), ProjectCodexHooksErrorKind::InvalidState);
    assert_eq!(fs::read(repository.join(".codex/hooks.json")).unwrap(), installed_hooks);
    assert_eq!(
        fs::read(repository.join(".xavi/codex-hooks/receipt.json")).unwrap(),
        original_receipt
    );
    assert_eq!(fs::read(installed.executable_path()).unwrap(), original_executable);

    assert_eq!(
        manager.disable(Some("codex-thread-a")).unwrap(),
        ProjectHookRestoreDisposition::ConfigurationRestoredArtifactsRetained
    );
    assert!(!repository.join(".codex/hooks.json").exists());
    assert!(manager.cached_command_is_exactly_disabled(installed.installation_id()).unwrap());
    let disabled_receipt = fs::read(repository.join(".xavi/codex-hooks/receipt.json")).unwrap();

    let same_thread_cleanup = manager
        .rollback(Some("codex-thread-a"))
        .expect_err("the disabling runtime must not delete its cached executable");
    assert_eq!(same_thread_cleanup.kind(), ProjectCodexHooksErrorKind::InvalidState);
    assert_eq!(
        fs::read(repository.join(".xavi/codex-hooks/receipt.json")).unwrap(),
        disabled_receipt
    );
    assert_eq!(fs::read(installed.executable_path()).unwrap(), original_executable);

    assert_eq!(
        manager.rollback(Some("codex-thread-b")).unwrap(),
        ProjectHookRestoreDisposition::CleanupCompleted
    );
    assert!(!repository.join(".xavi/codex-hooks").exists());
}

#[test]
fn prepared_cycle_uses_the_same_stable_configuration_immediately() {
    let directory = TestDirectory::new("prepared");
    let repository = directory.repository();
    let database = prepare_cycle(&repository, "cycle-prepared");
    let manager = ProjectCodexHookManager::new(&repository).unwrap();

    let installed = manager.setup(&setup_input(&database, "cycle-prepared")).unwrap();
    assert_eq!(installed.disposition(), ProjectHookSetupDisposition::Installed);
    let status = manager.status().unwrap();
    assert_eq!(status.state(), ProjectHookState::Configured);
    assert_eq!(status.bound_cycle_state(), Some(ProjectHookBoundCycleState::Prepared));
    assert_eq!(
        manager.setup(&setup_input(&database, "cycle-prepared")).unwrap().disposition(),
        ProjectHookSetupDisposition::AlreadyConfigured
    );
    assert!(repository.join(".codex/hooks.json").is_file());
    let context = manager
        .resolve_active_context(installed.installation_id(), "actual-session")
        .expect("prepared cycle should accept the first observed session");
    assert!(context.is_prepared());
    assert_eq!(context.cycle_id(), "cycle-prepared");
    assert_eq!(context.root_logical_agent_id(), "orchestra");
    assert_eq!(manager.rollback(None).unwrap(), ProjectHookRestoreDisposition::Restored);
}

#[test]
fn concurrent_hook_mutation_lock_fails_before_configuration_or_receipt_changes() {
    let directory = TestDirectory::new("mutation-lock");
    let repository = directory.repository();
    let database = prepare_cycle(&repository, "cycle-prepared");
    let manager = ProjectCodexHookManager::new(&repository).unwrap();
    let lock = repository.join(".xavi/.codex-hooks-mutation.lock");
    fs::write(&lock, b"held by another mutation").unwrap();

    let error = manager
        .setup(&setup_input(&database, "cycle-prepared"))
        .expect_err("a concurrent hook mutation must fail closed");
    assert_eq!(error.kind(), ProjectCodexHooksErrorKind::InvalidState);
    assert!(!repository.join(".codex").exists());
    assert!(!repository.join(".xavi/codex-hooks").exists());

    fs::remove_file(&lock).unwrap();
    manager.setup(&setup_input(&database, "cycle-prepared")).unwrap();
    assert!(!lock.exists());
    assert_eq!(manager.rollback(None).unwrap(), ProjectHookRestoreDisposition::Restored);
}

#[test]
fn configuration_drift_blocks_restore_without_mutating_user_bytes() {
    let directory = TestDirectory::new("drift");
    let repository = directory.repository();
    let database = launch_cycle(&repository, "cycle-one", "session-one");
    fs::create_dir(repository.join(".codex")).unwrap();
    fs::write(repository.join(".codex/hooks.json"), ORIGINAL_HOOKS).unwrap();
    let manager = ProjectCodexHookManager::new(&repository).unwrap();
    manager.setup(&setup_input(&database, "cycle-one")).unwrap();

    let user_edit = b"{\n  \"hooks\": {},\n  \"user_edit\": true\n}\n";
    fs::write(repository.join(".codex/hooks.json"), user_edit).unwrap();
    assert_eq!(manager.status().unwrap().state(), ProjectHookState::ConfigurationDrifted);
    let error = manager.disable(None).expect_err("drifted config must not be overwritten");
    assert_eq!(error.kind(), ProjectCodexHooksErrorKind::ConfigurationDrift);
    assert_eq!(fs::read(repository.join(".codex/hooks.json")).unwrap(), user_edit);
}

#[test]
fn nonterminal_cycle_cannot_be_rebound_and_context_stays_exact() {
    let directory = TestDirectory::new("rebind");
    let repository = directory.repository();
    let first_database = launch_cycle(&repository, "cycle-one", "session-one");
    let second_database = prepare_cycle(&repository, "cycle-two");
    let manager = ProjectCodexHookManager::new(&repository).unwrap();
    let first = manager.setup(&setup_input(&first_database, "cycle-one")).unwrap();
    let hooks = fs::read(repository.join(".codex/hooks.json")).unwrap();
    let receipt = fs::read(repository.join(".xavi/codex-hooks/receipt.json")).unwrap();

    let error = manager
        .setup(&setup_input(&second_database, "cycle-two"))
        .expect_err("generic setup must never change an existing cycle association");
    assert_eq!(error.kind(), ProjectCodexHooksErrorKind::ContextMismatch);
    let error = manager
        .rebind_terminal_cycle(
            first.installation_id(),
            "cycle-two",
            |_| -> Result<PathBuf, &'static str> {
                panic!("nonterminal source must fail before successor preparation")
            },
        )
        .expect_err("explicit terminal rebind must reject a nonterminal prior cycle");
    assert_eq!(error.kind(), ProjectCodexHooksErrorKind::ContextMismatch);
    assert_eq!(fs::read(repository.join(".codex/hooks.json")).unwrap(), hooks);
    assert_eq!(fs::read(repository.join(".xavi/codex-hooks/receipt.json")).unwrap(), receipt);
    let context = manager
        .resolve_active_context(first.installation_id(), "session-one")
        .expect("original context should still resolve");
    assert_eq!(context.cycle_id(), "cycle-one");
    assert_eq!(context.database_path(), first_database);
    assert_eq!(context.root_logical_agent_id(), "orchestra_cycle-one");
}

#[cfg(unix)]
#[test]
fn explicit_terminal_rebind_changes_only_the_receipt_cycle_association() {
    let directory = TestDirectory::new("terminal-rebind");
    let repository = directory.repository();
    fs::create_dir(repository.join(".codex")).unwrap();
    fs::write(repository.join(".codex/hooks.json"), ORIGINAL_HOOKS).unwrap();
    let first_database = launch_cycle(&repository, "cycle-one", "session-one");
    let second_database = prepare_cycle(&repository, "cycle-two");
    let manager = ProjectCodexHookManager::new(&repository).unwrap();
    let installed = manager.setup(&setup_input(&first_database, "cycle-one")).unwrap();
    complete_interrupted_cycle(&repository, &first_database, "cycle-one", "session-one");

    let state = repository.join(".xavi/codex-hooks");
    let receipt_path = state.join("receipt.json");
    let stable_paths = vec![
        repository.join(".codex/hooks.json"),
        state.join("original-hooks.bytes"),
        state.join("installed-hooks.bytes"),
        installed.executable_path().to_path_buf(),
    ];
    let stable_before = exact_file_snapshots(&stable_paths);
    let receipt_before = exact_file_snapshot(&receipt_path);

    let generic_error = manager
        .setup(&setup_input(&second_database, "cycle-two"))
        .expect_err("generic setup must not rebind even after terminal close");
    assert_eq!(generic_error.kind(), ProjectCodexHooksErrorKind::ContextMismatch);
    assert_eq!(exact_file_snapshots(&stable_paths), stable_before);
    assert_eq!(exact_file_snapshot(&receipt_path), receipt_before);

    let active_destination = launch_cycle(&repository, "cycle-active", "session-active");
    let active_error = manager
        .rebind_terminal_cycle(installed.installation_id(), "cycle-two", |_| {
            Ok::<_, &str>(active_destination)
        })
        .expect_err("terminal rebind destination must be an empty prepared cycle");
    assert_eq!(active_error.kind(), ProjectCodexHooksErrorKind::ContextMismatch);
    assert_eq!(exact_file_snapshots(&stable_paths), stable_before);
    let reserved_receipt: Value =
        serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
    assert_eq!(reserved_receipt["active_cycle_id"], "cycle-one");
    assert_eq!(reserved_receipt["pending_cycle_id"], "cycle-two");
    let status = manager.status().unwrap();
    assert_eq!(status.active_cycle_id(), Some("cycle-one"));
    assert_eq!(status.pending_cycle_id(), Some("cycle-two"));
    assert_eq!(status.bound_cycle_state(), Some(ProjectHookBoundCycleState::Terminal));

    let rebound = manager
        .rebind_terminal_cycle(installed.installation_id(), "cycle-two", |_| {
            Ok::<_, &str>(second_database.clone())
        })
        .unwrap();
    assert_eq!(rebound.disposition(), ProjectHookSetupDisposition::Rebound);
    assert_eq!(rebound.installation_id(), installed.installation_id());
    assert_eq!(rebound.active_cycle_id(), Some("cycle-two"));
    assert_eq!(rebound.installed_hooks_sha256(), installed.installed_hooks_sha256());
    assert_eq!(rebound.executable_sha256(), installed.executable_sha256());
    assert_eq!(rebound.executable_path(), installed.executable_path());
    assert_eq!(exact_file_snapshots(&stable_paths), stable_before);

    let receipt_document: Value =
        serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
    assert_eq!(receipt_document["installation_id"], installed.installation_id());
    assert_eq!(receipt_document["active_cycle_id"], "cycle-two");
    let receipt_after_rebind = exact_file_snapshot(&receipt_path);
    assert_ne!(receipt_after_rebind.bytes, receipt_before.bytes);

    let replayed = manager
        .rebind_terminal_cycle(
            installed.installation_id(),
            "cycle-two",
            |_| -> Result<PathBuf, &'static str> {
                panic!("terminal same-cycle replay must not prepare twice")
            },
        )
        .unwrap();
    assert_eq!(replayed.disposition(), ProjectHookSetupDisposition::AlreadyConfigured);
    assert_eq!(exact_file_snapshot(&receipt_path), receipt_after_rebind);
    assert_eq!(exact_file_snapshots(&stable_paths), stable_before);
    let context = manager
        .resolve_installed_context(installed.installation_id())
        .expect("prepared rebound context should resolve through the same installation");
    assert!(context.is_prepared());
    assert_eq!(context.cycle_id(), "cycle-two");
}

#[cfg(unix)]
#[test]
fn terminal_release_clears_only_the_cycle_association_and_replays_idempotently() {
    let directory = TestDirectory::new("terminal-release");
    let repository = directory.repository();
    fs::create_dir(repository.join(".codex")).unwrap();
    fs::write(repository.join(".codex/hooks.json"), ORIGINAL_HOOKS).unwrap();
    let database = launch_cycle(&repository, "cycle-one", "session-one");
    let manager = ProjectCodexHookManager::new(&repository).unwrap();
    let installed = manager.setup(&setup_input(&database, "cycle-one")).unwrap();

    let state = repository.join(".xavi/codex-hooks");
    let receipt_path = state.join("receipt.json");
    let stable_paths = vec![
        repository.join(".codex/hooks.json"),
        state.join("original-hooks.bytes"),
        state.join("installed-hooks.bytes"),
        installed.executable_path().to_path_buf(),
    ];
    let stable_before = exact_file_snapshots(&stable_paths);
    let active_receipt = exact_file_snapshot(&receipt_path);

    let nonterminal = manager
        .release_terminal_cycle(installed.installation_id(), "cycle-one")
        .expect_err("a nonterminal cycle association must remain bound");
    assert_eq!(nonterminal.kind(), ProjectCodexHooksErrorKind::ContextMismatch);
    assert_eq!(exact_file_snapshot(&receipt_path), active_receipt);
    assert_eq!(exact_file_snapshots(&stable_paths), stable_before);

    complete_interrupted_cycle(&repository, &database, "cycle-one", "session-one");
    manager
        .release_terminal_cycle(installed.installation_id(), "cycle-one")
        .expect("a terminal cycle should release its association");
    assert_eq!(
        manager.resolve_installed_association(installed.installation_id()).unwrap(),
        ProjectHookAssociation::Unbound
    );
    let status = manager.status().unwrap();
    assert_eq!(status.active_cycle_id(), None);
    assert_eq!(status.pending_cycle_id(), None);
    assert_eq!(status.installed_hooks_sha256(), Some(installed.installed_hooks_sha256()));
    assert_eq!(status.executable_sha256(), Some(installed.executable_sha256()));
    assert_eq!(exact_file_snapshots(&stable_paths), stable_before);

    let released_receipt = exact_file_snapshot(&receipt_path);
    assert_ne!(released_receipt.bytes, active_receipt.bytes);
    let document: Value = serde_json::from_slice(&released_receipt.bytes).unwrap();
    assert_eq!(document["installation_id"], installed.installation_id());
    assert!(document["active_cycle_id"].is_null());
    assert!(document["pending_cycle_id"].is_null());
    assert_eq!(document["installed_hooks_sha256"], installed.installed_hooks_sha256());
    assert_eq!(document["executable_sha256"], installed.executable_sha256());

    manager
        .release_terminal_cycle(installed.installation_id(), "cycle-one")
        .expect("the same terminal release should replay without rewriting the receipt");
    assert_eq!(exact_file_snapshot(&receipt_path), released_receipt);
    assert_eq!(exact_file_snapshots(&stable_paths), stable_before);
}

#[cfg(unix)]
#[test]
fn terminal_rebind_rejects_disabled_original_configuration_without_reinstalling() {
    let directory = TestDirectory::new("terminal-rebind-disabled");
    let repository = directory.repository();
    fs::create_dir(repository.join(".codex")).unwrap();
    fs::write(repository.join(".codex/hooks.json"), ORIGINAL_HOOKS).unwrap();
    let first_database = launch_cycle(&repository, "cycle-one", "session-one");
    let second_database = prepare_cycle(&repository, "cycle-two");
    let manager = ProjectCodexHookManager::new(&repository).unwrap();
    let installed = manager.setup(&setup_input(&first_database, "cycle-one")).unwrap();
    complete_interrupted_cycle(&repository, &first_database, "cycle-one", "session-one");
    assert_eq!(
        manager.disable(None).unwrap(),
        ProjectHookRestoreDisposition::ConfigurationRestoredArtifactsRetained
    );

    let state = repository.join(".xavi/codex-hooks");
    let guarded_paths = vec![
        repository.join(".codex/hooks.json"),
        state.join("receipt.json"),
        state.join("original-hooks.bytes"),
        state.join("installed-hooks.bytes"),
        installed.executable_path().to_path_buf(),
    ];
    let disabled_before = exact_file_snapshots(&guarded_paths);
    assert_eq!(disabled_before[0].bytes, ORIGINAL_HOOKS);

    let error = manager
        .rebind_terminal_cycle(installed.installation_id(), "cycle-two", |_| {
            Ok::<_, &str>(second_database)
        })
        .expect_err("disabled original configuration must not be reinstalled by rebind");
    assert_eq!(error.kind(), ProjectCodexHooksErrorKind::ConfigurationDrift);
    assert_eq!(exact_file_snapshots(&guarded_paths), disabled_before);
    assert_eq!(
        manager.status().unwrap().state(),
        ProjectHookState::OriginalConfigurationWithReceipt
    );
}

#[test]
fn executable_hash_drift_is_visible_and_context_fails_closed() {
    let directory = TestDirectory::new("executable-drift");
    let repository = directory.repository();
    let database = launch_cycle(&repository, "cycle-one", "session-one");
    let manager = ProjectCodexHookManager::new(&repository).unwrap();
    let installed = manager.setup(&setup_input(&database, "cycle-one")).unwrap();

    fs::write(installed.executable_path(), b"tampered executable bytes").unwrap();
    assert_eq!(manager.status().unwrap().state(), ProjectHookState::ExecutableDrifted);
    let error = manager
        .resolve_active_context(installed.installation_id(), "session-one")
        .expect_err("drifted executable must fail closed");
    assert_eq!(error.kind(), ProjectCodexHooksErrorKind::ArtifactDrift);
}

#[cfg(unix)]
#[test]
fn executable_mode_drift_is_unhealthy_even_when_bytes_match() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = TestDirectory::new("executable-mode-drift");
    let repository = directory.repository();
    let database = launch_cycle(&repository, "cycle-one", "session-one");
    let manager = ProjectCodexHookManager::new(&repository).unwrap();
    let installed = manager.setup(&setup_input(&database, "cycle-one")).unwrap();

    fs::set_permissions(installed.executable_path(), fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(manager.status().unwrap().state(), ProjectHookState::ExecutableDrifted);
}

#[test]
fn status_revalidates_the_canonical_snapshot_after_tampering() {
    let directory = TestDirectory::new("status-canonical-tamper");
    let repository = directory.repository();
    let database = launch_cycle(&repository, "cycle-one", "session-one");
    let manager = ProjectCodexHookManager::new(&repository).unwrap();
    let installed = manager.setup(&setup_input(&database, "cycle-one")).unwrap();
    assert_eq!(manager.status().unwrap().state(), ProjectHookState::Configured);
    assert_eq!(
        manager.status().unwrap().bound_cycle_state(),
        Some(ProjectHookBoundCycleState::Nonterminal)
    );
    assert!(manager.resolve_active_context(installed.installation_id(), "wrong-session").is_err());
    let prior_context = manager.resolve_active_context(installed.installation_id(), "session-one").unwrap();
    let prior_state = prior_context.cycle_state();
    let prior_source = prior_context.snapshot().records()[0].source().clone();
    // Deliberately corrupt only this test database, bypassing its append-only write guard.
    // Changing bytes without advancing the head must not reuse a previous successful read.
    rusqlite::Connection::open(&database)
        .unwrap()
        .execute_batch(
            "DROP TRIGGER canonical_sources_no_update;
             UPDATE canonical_sources SET payload = x'00' WHERE cycle_order = 1;",
        )
        .unwrap();
    let status = manager.status().unwrap();
    assert_eq!(status.state(), ProjectHookState::ContextInvalid);
    assert_eq!(status.bound_cycle_state(), None);
    assert!(manager.resolve_active_context(installed.installation_id(), "session-one").is_err());
    // Holding an observation snapshot neither changes its bytes nor makes a later
    // authority/context resolution accept a tampered independent read.
    assert_eq!(prior_context.cycle_state(), prior_state);
    assert_eq!(prior_context.snapshot().records()[0].source(), &prior_source);
}

#[cfg(unix)]
#[test]
fn symlinked_hooks_path_is_rejected_without_repository_escape() {
    use std::os::unix::fs::symlink;

    let directory = TestDirectory::new("symlink");
    let repository = directory.repository();
    let _database = launch_cycle(&repository, "cycle-one", "session-one");
    fs::create_dir(repository.join(".codex")).unwrap();
    let escaped = directory.0.join("escaped-hooks.json");
    let escaped_bytes = b"{\"hooks\":{\"sentinel\":true}}\n";
    fs::write(&escaped, escaped_bytes).unwrap();
    symlink(&escaped, repository.join(".codex/hooks.json")).unwrap();
    let manager = ProjectCodexHookManager::new(&repository).unwrap();

    let source = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let error = manager
        .setup_plan(&source, TEST_INSTALLATION_ID)
        .expect_err("symlinked hooks must fail closed during read-only planning");
    assert_eq!(error.kind(), ProjectCodexHooksErrorKind::InvalidInput);
    assert_eq!(fs::read(&escaped).unwrap(), escaped_bytes);
    assert!(!repository.join(".xavi/codex-hooks").exists());
}

fn launch_cycle(repository: &Path, cycle_id: &str, session_id: &str) -> PathBuf {
    let cycle_directory = repository.join(".xavi/cycles").join(cycle_id);
    fs::create_dir(&cycle_directory).unwrap();
    let database = cycle_directory.join("canonical.sqlite3");
    let initial = SqliteCanonicalEvidenceStore::create_new(&database).unwrap();
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(initial));
    let recovery = RecoveryAuthority::new(
        repository.to_str().unwrap(),
        session_id,
        format!("orchestra_{cycle_id}"),
    )
    .unwrap();
    let request = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: format!("launch-{cycle_id}-user-request"),
            cycle_id: cycle_id.to_owned(),
            source_ref: format!("test:{cycle_id}:user-request"),
            stage: CanonicalStage::UserRequest,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: "captured-at-test".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", session_id).unwrap(),
                ProvenanceRef::known("runtime_turn_ref", format!("turn-{cycle_id}")).unwrap(),
                ProvenanceRef::known("logical_agent_id", "xavi-user").unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: Vec::new(),
        },
        format!("exact request for {cycle_id}").into_bytes(),
    )
    .unwrap();
    control.append_request(cycle_id, &request, &recovery).unwrap();
    fs::canonicalize(database).unwrap()
}

#[allow(clippy::too_many_lines)]
fn complete_interrupted_cycle(
    repository: &Path,
    database: &Path,
    cycle_id: &str,
    session_id: &str,
) {
    let root_logical_agent_id = format!("orchestra_{cycle_id}");
    let interruption_id = format!("terminal-{cycle_id}-interruption");
    let handoff_id = format!("terminal-{cycle_id}-handoff");
    let completion_id = format!("terminal-{cycle_id}-complete");
    let root_turn_id = format!("turn-{cycle_id}-terminal-root");
    let control = ControlBoundaryService::new(CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database).unwrap(),
    ));
    let interruption = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: interruption_id.clone(),
            cycle_id: cycle_id.to_owned(),
            source_ref: format!("test:{cycle_id}:interruption"),
            stage: CanonicalStage::UserRequest,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: "captured-at-interruption".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", session_id).unwrap(),
                ProvenanceRef::known("runtime_turn_ref", format!("turn-{cycle_id}-interruption"))
                    .unwrap(),
                ProvenanceRef::known("logical_agent_id", "xavi-user").unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec![format!("launch-{cycle_id}-user-request")],
        },
        b"exact test interruption".to_vec(),
    )
    .unwrap();
    control.append_interruption(cycle_id, &interruption).unwrap();
    let handoff = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: handoff_id.clone(),
            cycle_id: cycle_id.to_owned(),
            source_ref: format!("test:{cycle_id}:handoff"),
            stage: CanonicalStage::UserRequest,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::OrchestraJudgment,
            captured_at: "captured-at-handoff".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", session_id).unwrap(),
                ProvenanceRef::known("runtime_turn_ref", &root_turn_id).unwrap(),
                ProvenanceRef::known("logical_agent_id", &root_logical_agent_id).unwrap(),
                ProvenanceRef::Unavailable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec![interruption_id.clone()],
        },
        b"exact interrupted handoff".to_vec(),
    )
    .unwrap();
    let handoff =
        control.begin_interrupted_handoff(cycle_id, handoff, "test interrupted handoff").unwrap();
    let pending_state = handoff.transition().next_state();
    drop(control);

    let evidence = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_existing(database).unwrap(),
    );
    let records = evidence.read_cycle(cycle_id).unwrap();
    let previous = records
        .iter()
        .find(|record| record.source().record_id() == format!("launch-{cycle_id}-user-request"))
        .unwrap();
    let interruption_record =
        records.iter().find(|record| record.source().record_id() == interruption_id).unwrap();
    let handoff_record =
        records.iter().find(|record| record.source().record_id() == handoff_id).unwrap();
    let checkpoint = InterruptedHandoffEvidence::new(InterruptedHandoffEvidenceInput {
        repository_root: repository.to_str().unwrap().to_owned(),
        cycle_id: cycle_id.to_owned(),
        restart_pointer: format!("{}#{cycle_id}", database.display()),
        interrupted_stage: CanonicalStage::UserRequest,
        interrupted_attempt_sequence: pending_state.attempt().unwrap().sequence(),
        previous_order: previous.order(),
        previous_record_id: previous.source().record_id().to_owned(),
        previous_envelope_hash: previous.source().envelope_hash(),
        interruption_order: interruption_record.order(),
        interruption_record_id: interruption_record.source().record_id().to_owned(),
        interruption_envelope_hash: interruption_record.source().envelope_hash(),
        runtime_session_id: session_id.to_owned(),
        user_turn_id: format!("turn-{cycle_id}-interruption"),
        root_turn_id: root_turn_id.clone(),
        root_logical_agent_id: root_logical_agent_id.clone(),
        handoff_order: handoff_record.order(),
        handoff_record_id: handoff_record.source().record_id().to_owned(),
        handoff_envelope_hash: handoff_record.source().envelope_hash(),
        completion_record_id: completion_id.clone(),
    })
    .unwrap();
    let completion = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: completion_id,
            cycle_id: cycle_id.to_owned(),
            source_ref: format!("test:{cycle_id}:handoff-complete"),
            stage: CanonicalStage::UserRequest,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::OrchestraJudgment,
            captured_at: "captured-at-handoff-complete".to_owned(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("runtime_session_ref", session_id).unwrap(),
                ProvenanceRef::known("runtime_turn_ref", root_turn_id).unwrap(),
                ProvenanceRef::known("logical_agent_id", root_logical_agent_id).unwrap(),
                ProvenanceRef::Unavailable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec![handoff_id],
        },
        checkpoint.encode(),
    )
    .unwrap();
    evidence
        .append_judgment(
            pending_state,
            handoff_record.order().get(),
            completion,
            JudgmentKind::InterruptedHandoffReady,
            "test interrupted handoff completed",
            NextDecision::InterruptedHandoffComplete,
        )
        .unwrap();
    assert!(evidence.replay_cycle(cycle_id).unwrap().is_terminal());
}

fn prepare_cycle(repository: &Path, cycle_id: &str) -> PathBuf {
    let cycle_directory = repository.join(".xavi/cycles").join(cycle_id);
    fs::create_dir(&cycle_directory).unwrap();
    let database = cycle_directory.join("canonical.sqlite3");
    drop(SqliteCanonicalEvidenceStore::create_new(&database).unwrap());
    fs::canonicalize(database).unwrap()
}

fn installed_executable_path(repository: &Path, manager: &ProjectCodexHookManager) -> PathBuf {
    let executable_sha256 = manager.status().unwrap().executable_sha256().unwrap().to_owned();
    repository.join(".xavi/codex-hooks/bin").join(format!("xavi-bootstrap-{executable_sha256}"))
}

fn apply_preparation_trust_drift(
    drift: PreparationTrustDrift,
    repository: &Path,
    executable_path: &Path,
    receipt_path: &Path,
    replacement_pending_cycle_id: &str,
) {
    match drift {
        PreparationTrustDrift::Configuration => {
            fs::write(repository.join(".codex/hooks.json"), b"{\"hooks\":{}}\n").unwrap();
        }
        PreparationTrustDrift::Executable => {
            fs::write(executable_path, b"direct executable drift").unwrap();
        }
        PreparationTrustDrift::Receipt => {
            let mut receipt: Value =
                serde_json::from_slice(&fs::read(receipt_path).unwrap()).unwrap();
            receipt.as_object_mut().unwrap().insert(
                "pending_cycle_id".into(),
                Value::String(replacement_pending_cycle_id.to_owned()),
            );
            let mut bytes = serde_json::to_vec_pretty(&receipt).unwrap();
            bytes.push(b'\n');
            fs::write(receipt_path, bytes).unwrap();
        }
    }
}

fn setup_input(database: &Path, cycle_id: &str) -> ProjectHookSetupInput {
    setup_input_with_source(
        database,
        cycle_id,
        &fs::canonicalize(std::env::current_exe().unwrap()).unwrap(),
    )
}

fn install_unbound(repository: &Path) -> (ProjectCodexHookManager, String) {
    let manager = ProjectCodexHookManager::new(repository).unwrap();
    let source = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let plan = manager.setup_plan(&source, TEST_INSTALLATION_ID).unwrap();
    let receipt = manager
        .setup(&ProjectHookSetupInput {
            source_executable: source,
            installation_id: plan.installation_id,
            candidate_sha256: plan.candidate_sha256,
            legacy_repair_database_path: None,
            legacy_repair_cycle_id: None,
        })
        .unwrap();
    let installation_id = receipt.installation_id().to_owned();
    (manager, installation_id)
}

fn setup_input_with_source(
    database: &Path,
    cycle_id: &str,
    source_executable: &Path,
) -> ProjectHookSetupInput {
    let repository = database.ancestors().nth(4).unwrap();
    let manager = ProjectCodexHookManager::new(repository).unwrap();
    let plan = manager.setup_plan(source_executable, TEST_INSTALLATION_ID).unwrap();
    ProjectHookSetupInput {
        source_executable: source_executable.to_path_buf(),
        installation_id: plan.installation_id,
        candidate_sha256: plan.candidate_sha256,
        legacy_repair_database_path: Some(database.to_path_buf()),
        legacy_repair_cycle_id: Some(cycle_id.to_owned()),
    }
}

fn assert_selective_document(bytes: &[u8], stable_gate: &Path) {
    let document: Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(document["custom"]["preserve"], serde_json::json!([1, 2, 3]));
    let hooks = document["hooks"].as_object().unwrap();
    let mut managed_group_count = 0;
    let mut managed_command_count = 0;
    for groups in hooks.values() {
        for group in groups.as_array().unwrap() {
            let commands = group["hooks"].as_array().unwrap();
            let group_managed_commands = commands
                .iter()
                .filter(|hook| {
                    hook["command"]
                        .as_str()
                        .is_some_and(|command| command.contains(" hook dispatch-project "))
                })
                .count();
            if group_managed_commands != 0 {
                managed_group_count += 1;
                managed_command_count += group_managed_commands;
            }
        }
    }
    assert_eq!(managed_group_count, MANAGED_EVENT_MATCHERS.len());
    assert_eq!(managed_command_count, MANAGED_EVENT_MATCHERS.len());

    for (event, expected_matcher) in MANAGED_EVENT_MATCHERS {
        let managed_groups = hooks[event]
            .as_array()
            .unwrap()
            .iter()
            .filter(|group| {
                group["hooks"].as_array().is_some_and(|commands| {
                    commands.iter().any(|hook| {
                        hook["command"]
                            .as_str()
                            .is_some_and(|command| command.contains(" hook dispatch-project "))
                    })
                })
            })
            .collect::<Vec<_>>();
        let matching_groups = managed_groups
            .iter()
            .filter(|group| group.get("matcher").and_then(Value::as_str) == expected_matcher)
            .collect::<Vec<_>>();
        assert_eq!(matching_groups.len(), 1, "unexpected managed matcher for {event}");
        let managed = matching_groups[0].as_object().unwrap();
        assert_eq!(managed.len(), usize::from(expected_matcher.is_some()) + 1);
        assert_eq!(managed.get("matcher").and_then(Value::as_str), expected_matcher);
        let commands = managed["hooks"].as_array().unwrap();
        assert_eq!(commands.len(), 1, "managed group must contain one command for {event}");
        let command_entry = commands[0].as_object().unwrap();
        assert_eq!(command_entry.len(), if event == "Interrupt" { 3 } else { 2 });
        if event == "Interrupt" {
            assert_eq!(command_entry["timeout"], 3);
        }
        assert_eq!(command_entry["type"], "command");
        let command = command_entry["command"].as_str().unwrap();
        assert!(command.contains(" hook dispatch-project "));
        assert!(command.contains(stable_gate.to_str().unwrap()));
    }
    assert_eq!(hooks["Stop"].as_array().unwrap().len(), 2);
}

fn managed_event_command(bytes: &[u8], event: &str) -> String {
    let document: Value = serde_json::from_slice(bytes).unwrap();
    document["hooks"][event].as_array().unwrap().last().unwrap()["hooks"][0]["command"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn run_managed_command(command: &str) -> Output {
    Command::new("/bin/sh").arg("-c").arg(command).output().unwrap()
}

fn assert_managed_noop(output: &Output) {
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
}

fn source_hooks_snapshot() -> (PathBuf, Option<Vec<u8>>) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.codex/hooks.json");
    let bytes = match fs::read(&path) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("source checkout hooks should be inspectable: {error}"),
    };
    (path, bytes)
}

fn assert_source_hooks_unchanged(snapshot: &(PathBuf, Option<Vec<u8>>)) {
    assert_eq!(&source_hooks_snapshot(), snapshot);
}
