//! Exercise the actual persisted prefix between create_installation and install_saved.

use super::*;
use crate::project_codex_hooks::{
    ProjectCodexHookManager, ProjectHookSetupDisposition, ProjectHookSetupInput,
};

struct TemporaryRoot(PathBuf);

impl Drop for TemporaryRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn case1_first_setup_resumes_only_the_exact_unbound_persisted_candidate() {
    for original in [None, Some(b"{\"hooks\":{}}\n".as_slice())] {
        let path = std::env::temp_dir().join(format!("ody-setup-{}", random_token().unwrap()));
        fs::create_dir(&path).unwrap();
        let directory = TemporaryRoot(fs::canonicalize(path).unwrap());
        let root = &directory.0;
        create_private_directory(&root.join(".xavi")).unwrap();
        if let Some(bytes) = original {
            create_private_directory(&root.join(".codex")).unwrap();
            write_new_private_file(&hooks_path(root), bytes, 0o600).unwrap();
        }
        let executable = root.join("source");
        let source = b"#!/bin/sh\nexit 0\n";
        fs::write(&executable, source).unwrap();
        let installation = "42".repeat(32);
        let candidate =
            plan_current_installation(root, &installation, source, &digest(source)).unwrap();
        // These are precisely the production writes before hooks.json installation. No accepted
        // cycle, fabricated receipt, or completed setup is used to manufacture the interruption.
        let receipt = create_installation(root, &candidate, source, None).unwrap();
        let receipt_path = state_directory(root).join(RECEIPT_FILE_NAME);
        let receipt_bytes = fs::read(&receipt_path).unwrap();
        let original_snapshot = hook_snapshot(root).unwrap();
        let manager = ProjectCodexHookManager::new(root).unwrap();
        assert!(manager.resolve_installed_association(&installation).is_err());

        let plan = manager.setup_plan(&executable, &installation).unwrap();
        assert_eq!(plan.candidate_sha256, candidate.candidate_sha256);
        assert!(manager.setup_plan(&executable, &"43".repeat(32)).is_err());
        fs::write(&executable, b"different executable").unwrap();
        assert!(manager.setup_plan(&executable, &installation).is_err());
        fs::write(&executable, source).unwrap();

        let saved_path = state_directory(root).join(INSTALLED_HOOKS_FILE_NAME);
        fs::write(&saved_path, b"different saved hooks").unwrap();
        assert!(manager.setup_plan(&executable, &installation).is_err());
        fs::write(&saved_path, &candidate.installed).unwrap();
        let payload_path = root.join(&receipt.executable_relative_path);
        fs::write(&payload_path, b"different saved executable").unwrap();
        assert!(manager.setup_plan(&executable, &installation).is_err());
        fs::write(&payload_path, source).unwrap();

        let mut input = ProjectHookSetupInput {
            source_executable: executable,
            installation_id: installation,
            candidate_sha256: "00".repeat(32),
            legacy_repair_database_path: None,
            legacy_repair_cycle_id: None,
        };
        assert!(manager.setup(&input).is_err());
        assert_eq!(fs::read(&receipt_path).unwrap(), receipt_bytes);
        assert_eq!(hook_snapshot(root).unwrap(), original_snapshot);

        // A cycle association is never inferred from an unfinished installation.
        let mut associated = receipt.clone();
        associated.pending_cycle_id = Some("unrelated-cycle".into());
        write_receipt(root, &associated).unwrap();
        assert!(manager.setup_plan(&input.source_executable, &input.installation_id).is_err());
        write_receipt(root, &receipt).unwrap();

        input.candidate_sha256 = plan.candidate_sha256;
        let installed = manager.setup(&input).unwrap();
        assert_eq!(installed.disposition(), ProjectHookSetupDisposition::Installed);
        assert_eq!(fs::read(&receipt_path).unwrap(), receipt_bytes);
        assert_eq!(fs::read(hooks_path(root)).unwrap(), candidate.installed);
        assert_eq!(installed.active_cycle_id(), None);
        assert!(!root.join(".xavi/cycles").exists());
        assert_eq!(
            manager.setup(&input).unwrap().disposition(),
            ProjectHookSetupDisposition::AlreadyConfigured
        );
    }
}
