//! Fresh migration checks: retained identity, real write prefixes, and drift denial.

use super::*;
use crate::project_codex_hooks::{ProjectCodexHookManager, ProjectHookSetupDisposition, ProjectHookSetupInput};

struct Fixture {
    root: PathBuf,
    legacy: InstallationReceipt,
    source: Vec<u8>,
    candidate: InstallationCandidate,
    original: Vec<u8>,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("ody-gate-v2-{}", random_token().unwrap()));
        fs::create_dir(&root).unwrap();
        let root = fs::canonicalize(root).unwrap();
        create_private_directory(&root.join(".xavi")).unwrap();
        create_private_directory(&root.join(".codex")).unwrap();
        let original = b"{\"hooks\":{\"SessionStart\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"true\"}]}]}}\n".to_vec();
        write_new_private_file(&hooks_path(&root), &original, 0o640).unwrap();
        let old_source = b"#!/bin/sh\nexit 0\n";
        let old = plan_current_installation(&root, &"15".repeat(32), old_source, &digest(old_source)).unwrap();
        let mut legacy = create_installation(&root, &old, old_source, None).unwrap();
        install_saved(&root, &legacy).unwrap();
        // This fixture models the persisted v1 receipt contract; real legacy
        // executable dispatch is exercised separately by the CLI acceptance test.
        legacy.format_version = 1;
        legacy.active_cycle_id = Some("existing-cycle".into());
        legacy.pending_cycle_id = Some("reserved-successor".into());
        write_receipt(&root, &legacy).unwrap();
        let source = b"#!/bin/sh\nprintf 'new payload'\n".to_vec();
        let (base, created) = post_cleanup_base(&root, &legacy).unwrap();
        let candidate = plan_payload_activation(&root, &legacy, &legacy.installation_id,
            &source, &digest(&source), base, created).unwrap();
        Self { root, legacy, source, candidate, original }
    }

    fn manager(&self) -> ProjectCodexHookManager {
        ProjectCodexHookManager::new(&self.root).unwrap()
    }

    fn input(&self) -> ProjectHookSetupInput {
        let executable = self.root.join("source");
        fs::write(&executable, &self.source).unwrap();
        ProjectHookSetupInput {
            source_executable: executable,
            installation_id: self.legacy.installation_id.clone(),
            candidate_sha256: self.candidate.candidate_sha256.clone(),
            legacy_repair_database_path: None, legacy_repair_cycle_id: None,
        }
    }

    fn metadata(&self) -> Vec<Vec<u8>> {
        [state_directory(&self.root).join(RECEIPT_FILE_NAME),
         state_directory(&self.root).join(INSTALLED_HOOKS_FILE_NAME), hooks_path(&self.root)]
            .iter().map(|path| fs::read(path).unwrap()).collect()
    }

    fn assert_preserved(&self, receipt: &InstallationReceipt) {
        assert_eq!(receipt.installation_id, self.legacy.installation_id);
        assert_eq!(receipt.active_cycle_id, self.legacy.active_cycle_id);
        assert_eq!(receipt.pending_cycle_id, self.legacy.pending_cycle_id);
        assert_eq!(receipt.original_hooks_sha256, self.legacy.original_hooks_sha256);
        assert_eq!(receipt.original_hooks_mode, self.legacy.original_hooks_mode);
        assert_eq!(fs::read(state_directory(&self.root).join(ORIGINAL_HOOKS_FILE_NAME)).unwrap(), self.original);
        assert_eq!(artifact_relation(&self.root, &self.legacy).unwrap(), ArtifactRelation::Exact);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.root); }
}

#[test]
fn case1_gate_v1_migrates_once_and_later_payload_updates_keep_the_gate_and_hooks() {
    let fixture = Fixture::new();
    let manager = fixture.manager();
    let mut input = fixture.input();
    let result = manager.setup(&input).unwrap();
    assert_eq!(result.disposition(), ProjectHookSetupDisposition::ConfigurationUpdated);
    let migrated = load_receipt(&fixture.root).unwrap().unwrap();
    assert_eq!(migrated.format_version, 2);
    fixture.assert_preserved(&migrated);
    assert_ne!(migrated.stable_gate_sha256, fixture.legacy.stable_gate_sha256);
    let hooks = fs::read(hooks_path(&fixture.root)).unwrap();
    fs::write(&input.source_executable, b"#!/bin/sh\nprintf 'later payload'\n").unwrap();
    input.candidate_sha256 = manager.setup_plan(&input.source_executable, &input.installation_id).unwrap().candidate_sha256;
    assert_eq!(manager.setup(&input).unwrap().disposition(), ProjectHookSetupDisposition::PayloadUpdated);
    let later = load_receipt(&fixture.root).unwrap().unwrap();
    fixture.assert_preserved(&later);
    assert_eq!(later.stable_gate_sha256, migrated.stable_gate_sha256);
    assert_eq!(fs::read(hooks_path(&fixture.root)).unwrap(), hooks);
    let retained = verified_owned_executable_paths(&fixture.root, &later).unwrap();
    assert!(retained.contains(&fixture.root.join(fixture.legacy.stable_gate_relative_path.as_ref().unwrap())));
    assert!(!gate_upgrade_pending(&fixture.root).unwrap());
}

#[test]
fn case1_every_persisted_gate_upgrade_prefix_resumes_without_losing_associations() {
    for phase in 0..=3 {
        let fixture = Fixture::new();
        stage_gate_upgrade(&fixture.root, &fixture.legacy, &fixture.candidate, &fixture.source).unwrap();
        if phase > 0 {
            let upgrade = load_upgrade(&fixture.root).unwrap().unwrap();
            assert!(finish_upgrade(&fixture.root, &upgrade, |step| {
                if step == phase { Err(invalid_state("injected migration interruption")) } else { Ok(()) }
            }).is_err());
        }
        let manager = fixture.manager();
        assert!(manager.status().is_err());
        assert!(manager.resolve_dispatch_target().is_err());
        let mut input = fixture.input();
        let before = fixture.metadata();
        let plan = manager.setup_plan(&input.source_executable, &input.installation_id).unwrap();
        assert_eq!(fixture.metadata(), before, "setup-plan은 읽기 전용을 유지해야 합니다");
        assert_eq!(plan.candidate_sha256, fixture.candidate.candidate_sha256);
        input.candidate_sha256 = "00".repeat(32);
        assert!(manager.setup(&input).is_err());
        assert_eq!(fixture.metadata(), before);
        input.candidate_sha256 = plan.candidate_sha256;
        assert_eq!(manager.setup(&input).unwrap().disposition(), ProjectHookSetupDisposition::ConfigurationUpdated);
        fixture.assert_preserved(&load_receipt(&fixture.root).unwrap().unwrap());
        assert!(!gate_upgrade_pending(&fixture.root).unwrap());
    }
}

#[test]
fn case1_pending_migration_rejects_changed_hooks_payload_and_lifecycle_evidence() {
    for kind in ["hooks", "gate", "association"] {
        let fixture = Fixture::new();
        stage_gate_upgrade(&fixture.root, &fixture.legacy, &fixture.candidate, &fixture.source).unwrap();
        match kind {
            "hooks" => fs::write(hooks_path(&fixture.root), b"user changed configuration").unwrap(),
            "gate" => fs::write(fixture.root.join(&fixture.candidate.stable_gate_relative_path), b"changed executable").unwrap(),
            _ => {
                let mut upgrade = load_upgrade(&fixture.root).unwrap().unwrap();
                upgrade.after.pending_cycle_id = Some("different-successor".into());
                fs::write(state_directory(&fixture.root).join(JOURNAL), serde_json::to_vec(&upgrade).unwrap()).unwrap();
            }
        }
        let before = fixture.metadata();
        let input = fixture.input();
        assert!(fixture.manager().setup_plan(&input.source_executable, &input.installation_id).is_err());
        assert!(fixture.manager().setup(&input).is_err());
        assert_eq!(fixture.metadata(), before);
    }
}

#[test]
fn case1_unknown_receipt_versions_are_not_treated_as_legacy_migrations() {
    let fixture = Fixture::new();
    let mut invalid_receipt = fixture.legacy.clone();
    invalid_receipt.format_version = 99;
    let before = fixture.metadata();
    assert!(write_receipt(&fixture.root, &invalid_receipt).is_err());
    assert_eq!(fixture.metadata(), before);
}

#[test]
fn case1_v2_requires_a_gate_but_dispatch_does_not_read_cycle_database_contents() {
    let fixture = Fixture::new();
    fixture.manager().setup(&fixture.input()).unwrap();
    fs::write(fixture.root.join(".xavi/bootstrap_history.sqlite3"), b"unreadable cycle data").unwrap();
    let target = fixture.manager().resolve_dispatch_target().unwrap();
    assert_eq!(target.stable_gate_path(), fixture.root.join(&fixture.candidate.stable_gate_relative_path));
    let mut missing_gate = load_receipt(&fixture.root).unwrap().unwrap();
    missing_gate.stable_gate_sha256 = None;
    missing_gate.stable_gate_relative_path = None;
    assert!(write_receipt(&fixture.root, &missing_gate).is_err());
}
