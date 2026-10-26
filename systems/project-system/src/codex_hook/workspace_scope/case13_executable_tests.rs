use super::*;
use ody_application::services::selective_verification::managed::{Command, Definition};
use std::{collections::BTreeMap, fs};

struct Installation(PathBuf);
impl Installation {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ody-case13-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        for sub in ["project", "installed/bin", "framework", "other"] {
            fs::create_dir_all(path.join(sub)).unwrap();
        }
        Self(path.canonicalize().unwrap())
    }
    fn command(&self, program: &Path) -> Command {
        Command {
            program: program.to_str().unwrap().into(),
            args: vec!["input.py".into()],
            cwd: ".".into(),
            environment: BTreeMap::new(),
            argument_bindings: BTreeMap::new(),
        }
    }
}
impl Drop for Installation {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
#[cfg(unix)]
fn case13_resolved_installation_identity_excludes_other_files_aliases_and_directories() {
    let installation = Installation::new();
    let bin = installation.0.join("installed/bin");
    let program = installation.0.join("framework/python3.14");
    fs::write(&program, b"tool bytes").unwrap();
    std::os::unix::fs::symlink(&program, bin.join("python3.14")).unwrap();
    assert!(canonical_installed_executable(&program, &[&bin]));
    let different = installation.0.join("other/python3.14");
    fs::write(&different, b"tool bytes").unwrap();
    assert!(!canonical_installed_executable(&different, &[&bin]));
    let alias = installation.0.join("other/alias");
    std::os::unix::fs::symlink(&program, &alias).unwrap();
    assert!(!canonical_installed_executable(&alias, &[&bin]));
    assert!(!canonical_installed_executable(program.parent().unwrap(), &[&bin]));
    assert!(!canonical_installed_executable(&program, &[&installation.0.join("missing-bin")]));
}

#[test]
fn case13_actual_installed_python_capture_preserves_invocation_and_resolved_tool_identity() {
    let installation = Installation::new();
    let project = installation.0.join("project");
    fs::write(project.join("input.py"), "raise RuntimeError('capture must not execute this')\n")
        .unwrap();
    let entry = ["/opt/homebrew/bin/python3.14", "/opt/homebrew/bin/python3", "/usr/bin/python3"]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
        .expect("an installed Python is required for this regression");
    let resolved = entry.canonicalize().unwrap();
    let dependency = serde_json::json!({"id":"fixture", "source":{"kind":"file","path":"input.py","allow_missing":false}});
    let mut definition: Definition = serde_json::from_value(serde_json::json!({
        "version":1,
        "frozen":{
            "source":[{"id":"project","source":{"kind":"tree","path":".","exclude":[]}}],
            "binary":[dependency.clone()], "envelope":[dependency.clone()]
        },
        "checks":[{"id":"interpreter-identity","acceptance":"actual installed tool identity is captured without execution",
            "dependencies":[dependency], "environment_sensitive":false, "command":installation.command(&entry)}]
    })).unwrap();
    let before = crate::verification_inputs::capture(&project, &definition).unwrap();
    definition.checks[0].command.program = resolved.to_str().unwrap().into();
    let after = crate::verification_inputs::capture(&project, &definition).unwrap();
    let input =
        |snapshot: &ody_application::services::selective_verification::managed::Snapshot,
         key: &str| {
            snapshot.checks["interpreter-identity"]
                .iter()
                .find(|i| i.key == key)
                .unwrap()
                .sha256
                .clone()
        };
    assert_eq!(input(&before, "executable"), input(&after, "executable"));
    assert_ne!(input(&before, "command"), input(&after, "command"));
    assert_eq!(definition.checks[0].command.program, resolved.to_str().unwrap());
    let mut forbidden = definition.checks[0].command.clone();
    forbidden.args.push(installation.0.join("framework").to_str().unwrap().into());
    assert!(verification_command(&installation.0, &project, &forbidden, &[], &[]).is_err());
}

#[test]
fn case13_path_denial_explains_the_executable_cwd_and_policy_without_authorizing_it() {
    let installation = Installation::new();
    let program = installation.0.join("other/tool");
    fs::write(&program, "unregistered").unwrap();
    let error = verification_command(
        &installation.0,
        &installation.0.join("project"),
        &installation.command(&program),
        &[],
        &[],
    )
    .unwrap_err();
    assert!(error.contains("경로 정책"));
    assert!(error.contains(program.to_str().unwrap()));
    assert!(error.contains("cwd:"));
}

#[test]
fn case13_missing_non_file_and_project_symlink_have_distinct_diagnostics() {
    let installation = Installation::new();
    let project = installation.0.join("project");
    let absent =
        crate::verification_inputs::executable(&project, "absent").unwrap_err().to_string();
    assert!(absent.contains("검사할 수 없습니다") && absent.contains("absent"));
    let directory = crate::verification_inputs::executable(&project, ".").unwrap_err().to_string();
    assert!(directory.contains("일반 파일이 아닙니다"));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/usr/bin/true", project.join("alias")).unwrap();
        let alias =
            crate::verification_inputs::executable(&project, "alias").unwrap_err().to_string();
        assert!(alias.contains("심볼릭 링크"));
    }
}
