//! Real report worker lifecycle in a disposable installation root. The publication is a
//! report-store fixture; it is not a claim of Stage 9 acceptance or a real user cycle.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;
use ody_domain::canonical_evidence::Sha256Digest;
use ody_report_frontend::ProjectDevelopmentReportRenderer;
use ody_report_runtime::content_addressed_report::{
    ContentAddressedProjectReportStore, ProjectReportPublicationId,
};
use ody_report_runtime::project_profile::ensure_automatic_cycle_html_report_root;
use ody_report_runtime::project_report_runtime::ProjectReportDataBundle;

struct Installation(PathBuf);

impl Installation {
    fn binary(&self) -> PathBuf {
        self.0.join("target/ody-bootstrap")
    }

    fn report(&self, operation: &str) -> Value {
        let output = Command::new(self.binary())
            .args(["report", operation, "--repo-root"])
            .arg(&self.0)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "report {operation}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

impl Drop for Installation {
    fn drop(&mut self) {
        if self.binary().is_file() {
            let _ = Command::new(self.binary())
                .args(["report", "stop", "--repo-root"])
                .arg(&self.0)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn case1_distribution_report_starts_reuses_serves_and_stops_the_actual_worker() {
    let unique = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let path =
        std::env::temp_dir().join(format!("ody 보고서 '격리' {}-{unique}", std::process::id()));
    fs::create_dir(&path).unwrap();
    let installation = Installation(fs::canonicalize(path).unwrap());
    let root = &installation.0;
    for directory in [".xavi", "target", "project"] {
        fs::create_dir(root.join(directory)).unwrap();
    }
    for directory in [root.clone(), root.join("project")] {
        assert!(
            Command::new("git")
                .args(["init", "--quiet"])
                .arg(directory)
                .status()
                .unwrap()
                .success()
        );
    }
    let source_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for marker in [
        "Cargo.toml",
        "Cargo.lock",
        "starter.md",
        "WORKFLOW.md",
        "apps/ody-bootstrap/Cargo.toml",
        "systems/project-system/Cargo.toml",
    ] {
        let destination = root.join(marker);
        fs::create_dir_all(destination.parent().unwrap()).unwrap();
        fs::copy(source_root.join(marker), destination).unwrap();
    }
    fs::copy(env!("CARGO_BIN_EXE_ody"), installation.binary()).unwrap();
    assert_eq!(installation.report("status")["status"], "stopped");
    ensure_automatic_cycle_html_report_root(
        root,
        root.join("project"),
        "fixture-session",
        "fixture-cycle",
    )
    .unwrap();
    let frontend = ProjectDevelopmentReportRenderer::fixed_frontend();
    let identity = frontend.identity();
    let data = serde_json::to_vec(&serde_json::json!({
        "schema": "xavi-project-report-data-v1",
        "frontend": {
            "asset_version": identity.asset_version().to_string(),
            "shell_sha256": identity.shell_sha256().to_string(),
            "styles_sha256": identity.styles_sha256().to_string(),
            "script_sha256": identity.script_sha256().to_string(),
        }
    }))
    .unwrap();
    let bundle = ProjectReportDataBundle::new(
        &data,
        identity.shell_sha256(),
        identity.styles_sha256(),
        identity.script_sha256(),
        identity.asset_version(),
    )
    .unwrap();
    let store = ContentAddressedProjectReportStore::open_cycle(
        root,
        root.join("project"),
        "fixture-session",
        "fixture-cycle",
    )
    .unwrap();
    let id = ProjectReportPublicationId::from_digest(Sha256Digest::of_payload(&data));
    let receipt = store.prepare(&id, &bundle).unwrap();
    store.promote_current(&receipt).unwrap();
    let (_, pointer_digest) = store.load_current_with_pointer_sha256().unwrap();
    store.promote_project_current(&receipt, pointer_digest).unwrap();

    let started = installation.report("start");
    assert_eq!(started["status"], "running");
    assert_eq!(started["reused"], false);
    let reused = installation.report("start");
    assert_eq!(reused["reused"], true);
    assert_eq!(reused["instance_id"], started["instance_id"]);
    assert_eq!(reused["pid"], started["pid"]);
    let url = started["project_report_url"].as_str().unwrap();
    let (address, path) = url.strip_prefix("http://").unwrap().split_once('/').unwrap();
    let mut connection = TcpStream::connect(address).unwrap();
    write!(connection, "GET /{path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    connection.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    assert!(response.as_bytes().ends_with(frontend.shell_html()));
    assert_eq!(installation.report("status")["pid"], started["pid"]);
    assert_eq!(installation.report("stop")["status"], "stopped");
    assert_eq!(installation.report("status")["status"], "stopped");
    assert_eq!(store.load_current_with_pointer_sha256().unwrap().1, pointer_digest);
    assert!(!root.join(".xavi/cycles").exists());

    let occupied_port = TcpListener::bind("127.0.0.1:0").unwrap();
    let rejected = Command::new(installation.binary())
        .args(["report", "start", "--repo-root"])
        .arg(root)
        .arg("--port")
        .arg(occupied_port.local_addr().unwrap().port().to_string())
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    let detail = String::from_utf8_lossy(&rejected.stderr);
    assert!(detail.contains("exited before readiness"), "{detail}");
    assert!(detail.contains("could not bind loopback listener"), "{detail}");
    assert!(detail.to_ascii_lowercase().contains("address already in use"), "{detail}");
    assert_eq!(installation.report("status")["status"], "stopped");
}
