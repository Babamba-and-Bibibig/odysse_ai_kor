use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ody_domain::canonical_evidence::Sha256Digest;

use super::*;
use crate::project_report_runtime::{
    ProjectReportDataBundle, ProjectReportPublicationLayout, ProjectReportRuntimeError,
};

static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(1);
const TEST_SESSION_ID: &str = "runtime-session-1";
const TEST_CYCLE_ID: &str = "cycle-1";
const LEGACY_SENTINEL_BYTES: &[u8] = b"legacy report bytes must remain";

struct TestRepository {
    path: PathBuf,
    report_root: PathBuf,
}

impl TestRepository {
    fn bare(label: &str) -> Self {
        let target = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target/content-addressed-report-tests");
        fs::create_dir_all(&target).expect("test target should create");
        let target = fs::canonicalize(target).expect("test target should canonicalize");
        let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = target.join(format!("{label}-{}-{sequence}", std::process::id()));
        fs::create_dir(&path).expect("test repository should be unique");
        let path = fs::canonicalize(path).expect("BootstrapRoot should canonicalize");
        fs::create_dir(path.join("project")).expect("direct ProjectRoot should create");
        let report_root = path
            .join(".xavi/projects/project/sessions")
            .join(TEST_SESSION_ID)
            .join("cycles")
            .join(TEST_CYCLE_ID)
            .join("html-report");
        Self { path, report_root }
    }

    fn new(label: &str) -> Self {
        let repository = Self::bare(label);
        ContentAddressedProjectReportStore::for_cycle(
            &repository.path,
            repository.path.join("project"),
            TEST_SESSION_ID,
            TEST_CYCLE_ID,
        )
        .expect("automatic cycle report root should create");
        repository
    }

    fn store(&self) -> ContentAddressedProjectReportStore {
        ContentAddressedProjectReportStore::open_cycle(
            &self.path,
            self.path.join("project"),
            TEST_SESSION_ID,
            TEST_CYCLE_ID,
        )
        .expect("cycle store should open")
    }
}

fn snapshot(root: &Path) -> Vec<(PathBuf, String, Vec<u8>)> {
    fn visit(root: &Path, directory: &Path, observed: &mut Vec<(PathBuf, String, Vec<u8>)>) {
        let mut entries = fs::read_dir(directory)
            .expect("snapshot directory should read")
            .collect::<Result<Vec<_>, _>>()
            .expect("snapshot entries should read");
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let relative =
                path.strip_prefix(root).expect("snapshot path should be owned").to_path_buf();
            let metadata = fs::symlink_metadata(&path).expect("snapshot metadata should read");
            if metadata.file_type().is_symlink() {
                let target = fs::read_link(&path).expect("snapshot symlink should read");
                observed.push((
                    relative,
                    "symlink".to_owned(),
                    target.to_string_lossy().as_bytes().to_vec(),
                ));
            } else if metadata.is_dir() {
                observed.push((relative, "directory".to_owned(), Vec::new()));
                visit(root, &path, observed);
            } else {
                observed.push((
                    relative,
                    "file".to_owned(),
                    fs::read(&path).expect("snapshot file should read"),
                ));
            }
        }
    }

    let mut observed = Vec::new();
    visit(root, root, &mut observed);
    observed
}

fn direct_names(directory: &Path) -> Vec<String> {
    let mut names = fs::read_dir(directory)
        .expect("directory names should read")
        .map(|entry| {
            entry
                .expect("directory entry should read")
                .file_name()
                .into_string()
                .expect("test entry name should be UTF-8")
        })
        .collect::<Vec<_>>();
    names.sort();
    names
}

impl Drop for TestRepository {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn bundle(report_json: &[u8]) -> ProjectReportDataBundle<'_> {
    ProjectReportDataBundle::new(
        report_json,
        Sha256Digest::of_payload(b"fixed report shell"),
        Sha256Digest::of_payload(b"fixed report styles"),
        Sha256Digest::of_payload(b"fixed report script"),
        Sha256Digest::of_payload(b"assets-v2"),
    )
    .expect("bundle should validate")
}

fn publication_id(label: &[u8]) -> ProjectReportPublicationId {
    ProjectReportPublicationId::from_digest(Sha256Digest::of_payload(label))
}

fn write_legacy_publication(
    report_root: &Path,
    publication_id: &ProjectReportPublicationId,
) -> ProjectReportFileExpectations {
    let publication_root = report_root.join("publications").join(publication_id.as_str());
    let asset_root = publication_root.join("assets");
    fs::create_dir_all(&asset_root).expect("legacy publication directories should create");
    let index_html = b"<!doctype html><title>historical</title>";
    let manifest_json = br#"{"schema":"historical"}"#;
    let styles_css = b"body{color:#456}";
    let app_js = b"globalThis.ODY_HISTORICAL=true;";
    fs::write(publication_root.join("index.html"), index_html)
        .expect("historical index should write");
    fs::write(publication_root.join("manifest.json"), manifest_json)
        .expect("historical manifest should write");
    fs::write(asset_root.join("styles.css"), styles_css).expect("historical styles should write");
    fs::write(asset_root.join("app.js"), app_js).expect("historical script should write");
    ProjectReportFileExpectations::legacy_bundled(
        Sha256Digest::of_payload(index_html),
        Sha256Digest::of_payload(manifest_json),
        Sha256Digest::of_payload(styles_css),
        Sha256Digest::of_payload(app_js),
        Sha256Digest::of_payload(b"historical-assets"),
    )
}

#[test]
fn prepare_never_overwrites_an_existing_publication_id() {
    let repository = TestRepository::new("no-overwrite");
    let store = repository.store();
    let publication_id = publication_id(b"fixed-publication");
    let large_report = serde_json::to_vec(&serde_json::json!({"report": "r".repeat(17 * 1024 * 1024)})).unwrap();
    let first = bundle(&large_report);
    let receipt = store.prepare(&publication_id, &first).expect("first prepare should pass");
    let before = fs::read(receipt.report_data_path()).expect("first report data should read");

    let error = store
        .prepare(&publication_id, &bundle(br#"{"report":"conflict"}"#))
        .expect_err("conflicting bytes must fail");

    assert!(matches!(error, ProjectReportRuntimeError::Integrity(_)));
    assert_eq!(fs::read(receipt.report_data_path()).expect("report data should remain"), before);
}

#[test]
fn existing_open_rejects_partial_extra_and_drifted_publications() {
    let repository = TestRepository::new("drift");
    let store = repository.store();
    let publication_id = publication_id(b"drift-publication");
    let rendered = bundle(br#"{"report":"stable"}"#);
    let expected = ProjectReportFileExpectations::from_data_bundle(&rendered);
    let receipt = store.prepare(&publication_id, &rendered).expect("prepare should pass");

    assert_eq!(receipt.layout(), ProjectReportPublicationLayout::DataOnly);
    assert_eq!(direct_names(receipt.root()), ["report.json"]);
    assert_eq!(
        fs::read(receipt.report_data_path()).expect("report data should read"),
        rendered.report_json
    );

    fs::write(receipt.root().join("unknown.txt"), b"extra").expect("extra fixture should write");
    assert!(store.open_existing(&publication_id, expected).is_err());
    fs::remove_file(receipt.root().join("unknown.txt")).expect("extra fixture should remove");

    fs::write(receipt.report_data_path(), br#"{"report":"drifted"}"#)
        .expect("drift fixture should write");
    assert!(matches!(
        store.open_existing(&publication_id, expected),
        Err(ProjectReportRuntimeError::Integrity(_))
    ));
    fs::remove_file(receipt.report_data_path()).expect("missing data fixture should remove");
    assert!(store.open_existing(&publication_id, expected).is_err());
}

#[test]
fn existing_open_retains_exact_legacy_four_file_read_compatibility() {
    let repository = TestRepository::new("legacy-read");
    let store = repository.store();
    let publication_id = publication_id(b"legacy-four-file-publication");
    let publication_root =
        repository.report_root.join("publications").join(publication_id.as_str());
    let asset_root = publication_root.join("assets");
    fs::create_dir_all(&asset_root).expect("legacy asset directory should create");
    let index_html = b"<!doctype html><title>legacy</title>";
    let manifest_json = br#"{"schema":"legacy"}"#;
    let styles_css = b"body{color:#123}";
    let app_js = b"globalThis.ODY_LEGACY=true;";
    fs::write(publication_root.join("index.html"), index_html).expect("legacy index should write");
    fs::write(publication_root.join("manifest.json"), manifest_json)
        .expect("legacy manifest should write");
    fs::write(asset_root.join("styles.css"), styles_css).expect("legacy styles should write");
    fs::write(asset_root.join("app.js"), app_js).expect("legacy script should write");
    let expected = ProjectReportFileExpectations::legacy_bundled(
        Sha256Digest::of_payload(index_html),
        Sha256Digest::of_payload(manifest_json),
        Sha256Digest::of_payload(styles_css),
        Sha256Digest::of_payload(app_js),
        Sha256Digest::of_payload(b"legacy-assets"),
    );

    let receipt = store
        .open_existing(&publication_id, expected)
        .expect("exact legacy publication should remain readable");
    assert_eq!(receipt.layout(), ProjectReportPublicationLayout::LegacyBundled);
    assert_eq!(fs::read(receipt.index_path()).expect("legacy index should read"), index_html);
    assert_eq!(
        fs::read(receipt.report_data_path()).expect("legacy manifest data should read"),
        manifest_json
    );

    let opposite_id = ProjectReportPublicationId::from_digest(Sha256Digest::of_payload(
        b"legacy-bytes-under-data-only-contract",
    ));
    let opposite_root = repository.report_root.join("publications").join(opposite_id.as_str());
    let opposite_assets = opposite_root.join("assets");
    fs::create_dir_all(&opposite_assets).expect("opposite-layout assets should create");
    let data = bundle(br#"{"report":"same hashes, wrong layout"}"#);
    fs::write(opposite_root.join("index.html"), b"fixed report shell")
        .expect("opposite-layout index should write");
    fs::write(opposite_root.join("manifest.json"), data.report_json)
        .expect("opposite-layout manifest should write");
    fs::write(opposite_assets.join("styles.css"), b"fixed report styles")
        .expect("opposite-layout styles should write");
    fs::write(opposite_assets.join("app.js"), b"fixed report script")
        .expect("opposite-layout script should write");
    assert!(matches!(
        store.open_existing(&opposite_id, ProjectReportFileExpectations::from_data_bundle(&data),),
        Err(ProjectReportRuntimeError::Integrity(_))
    ));
}

#[test]
fn historical_report_roots_open_only_through_validated_read_only_paths() {
    let repository = TestRepository::bare("historical-root-read");
    let state_root = repository.path.join(".xavi");
    fs::create_dir(&state_root).expect("Bootstrap state root should create");

    let legacy_root = state_root.join("project-report");
    fs::create_dir(&legacy_root).expect("legacy repository report root should create");
    let legacy_id = publication_id(b"legacy-repository-root-publication");
    let legacy_expected = write_legacy_publication(&legacy_root, &legacy_id);

    crate::project_profile::connect_project(&repository.path, "manual-project")
        .expect("historical manual profile should connect");
    let manual_root = state_root.join("projects/manual-project/html-report");
    let manual_id = publication_id(b"manual-profile-root-publication");
    let manual_expected = write_legacy_publication(&manual_root, &manual_id);
    fs::write(manual_root.join("current"), pointer::encode(&manual_id, manual_expected))
        .expect("historical current pointer should write");

    let lookalike_root = state_root.join("not-an-owned-report-root");
    fs::create_dir(&lookalike_root).expect("lookalike report root should create");
    let before = snapshot(&repository.path);

    let legacy = ContentAddressedProjectReportStore::open_existing_read_only(
        &repository.path,
        &legacy_root,
        &legacy_id,
        legacy_expected,
    )
    .expect("canonical legacy 저장소 루트 should open read-only");
    assert_eq!(legacy.root(), legacy_root.join("publications").join(legacy_id.as_str()));

    let (manual, pointer_sha256) =
        ContentAddressedProjectReportStore::load_current_with_pointer_sha256_if_present_read_only(
            &repository.path,
            &manual_root,
        )
        .expect("canonical manual profile root should load read-only")
        .expect("historical current pointer should exist");
    assert_eq!(manual.root(), manual_root.join("publications").join(manual_id.as_str()));
    assert_eq!(
        pointer_sha256,
        Sha256Digest::of_payload(
            &fs::read(manual_root.join("current")).expect("current pointer should read")
        )
    );
    assert!(matches!(
        ContentAddressedProjectReportStore::open_existing_read_only(
            &repository.path,
            &lookalike_root,
            &legacy_id,
            legacy_expected,
        ),
        Err(ProjectReportRuntimeError::UnsafePath(_))
    ));
    assert_eq!(snapshot(&repository.path), before);
}

#[test]
fn automatic_cycle_html_report_root_owns_publications_and_current() {
    let repository = TestRepository::new("automatic-cycle-root");
    let legacy_root = repository.path.join(".xavi/project-report");
    fs::create_dir(&legacy_root).expect("legacy report root should create");
    fs::write(legacy_root.join("sentinel.bin"), LEGACY_SENTINEL_BYTES)
        .expect("legacy sentinel should write");
    let legacy_before = snapshot(&legacy_root);
    let store = repository.store();
    assert!(
        store
            .load_current_with_pointer_sha256_if_present()
            .expect("absent current should be optional")
            .is_none()
    );
    let publication_id = publication_id(b"connected-root-publication");
    let rendered = bundle(br#"{"report":"connected root"}"#);
    let expected = ProjectReportFileExpectations::from_data_bundle(&rendered);
    let receipt = store.prepare(&publication_id, &rendered).expect("prepare should pass");

    assert_eq!(
        receipt.root(),
        repository.report_root.join("publications").join(publication_id.as_str())
    );
    assert_eq!(receipt.layout(), ProjectReportPublicationLayout::DataOnly);
    assert_eq!(direct_names(receipt.root()), ["report.json"]);
    assert_eq!(store.open_existing(&publication_id, expected).expect("open should pass"), receipt);
    store.promote_current(&receipt).expect("promotion should pass");
    let (current, current_pointer_sha256) =
        store.load_current_with_pointer_sha256().expect("current and pointer digest should load");
    assert_eq!(current, receipt);
    assert_eq!(
        current_pointer_sha256,
        Sha256Digest::of_payload(
            &fs::read(repository.report_root.join("current"))
                .expect("exact current pointer bytes should read"),
        )
    );
    assert_eq!(
        store
            .load_current_with_pointer_sha256_if_present()
            .expect("optional current should load")
            .as_ref()
            .map(|(published, pointer_sha256)| (published, *pointer_sha256)),
        Some((&receipt, current_pointer_sha256))
    );
    assert!(repository.report_root.join("current").is_file());
    assert_eq!(snapshot(&legacy_root), legacy_before);
    assert!(
        repository
            .path
            .join("project")
            .read_dir()
            .expect("ProjectRoot should read")
            .next()
            .is_none()
    );
}

#[cfg(unix)]
#[test]
fn existing_open_rejects_symlinked_files_and_pointer() {
    use std::os::unix::fs::symlink;

    let repository = TestRepository::new("symlink");
    let store = repository.store();
    let publication_id = publication_id(b"symlink-publication");
    let rendered = bundle(br#"{"report":"stable"}"#);
    let expected = ProjectReportFileExpectations::from_data_bundle(&rendered);
    let receipt = store.prepare(&publication_id, &rendered).expect("prepare should pass");
    let outside = repository.path.join("outside.json");
    fs::write(&outside, br#"{"outside":true}"#).expect("outside fixture should write");
    fs::remove_file(receipt.report_data_path()).expect("report data fixture should remove");
    symlink(&outside, receipt.report_data_path()).expect("report data symlink should create");
    assert!(matches!(
        store.open_existing(&publication_id, expected),
        Err(ProjectReportRuntimeError::UnsafePath(_))
    ));

    fs::remove_file(receipt.report_data_path()).expect("report data symlink should remove");
    fs::write(receipt.report_data_path(), rendered.report_json)
        .expect("report data should restore");
    store.promote_current(&receipt).expect("pointer should promote");
    let current = repository.report_root.join("current");
    fs::remove_file(&current).expect("pointer fixture should remove");
    symlink(&outside, &current).expect("pointer symlink should create");
    assert!(matches!(store.load_current(), Err(ProjectReportRuntimeError::UnsafePath(_))));
}

#[test]
fn promote_and_load_current_round_trip_and_exact_same_is_noop() {
    let repository = TestRepository::new("current");
    let store = repository.store();
    let publication_id = publication_id(b"current-publication");
    let rendered = bundle(b"<h1>current</h1>");
    let receipt = store.prepare(&publication_id, &rendered).expect("prepare should pass");

    store.promote_current(&receipt).expect("promotion should pass");
    let current = repository.report_root.join("current");
    let before = fs::read(&current).expect("pointer should read");
    let metadata = fs::symlink_metadata(&current).expect("pointer metadata should read");
    assert!(metadata.is_file());
    assert!(!metadata.file_type().is_symlink());
    store.promote_current(&receipt).expect("same promotion should be a no-op");

    assert_eq!(fs::read(&current).expect("pointer should reread"), before);
    assert_eq!(store.load_current().expect("current should load"), receipt);
}

#[test]
fn malformed_ids_and_pointer_aggregate_fail_closed() {
    assert!(ProjectReportPublicationId::parse("publication-v1-ABC").is_err());
    assert!(ProjectReportPublicationId::parse("../publication-v1-bad").is_err());

    let repository = TestRepository::new("pointer-drift");
    let store = repository.store();
    let publication_id = publication_id(b"pointer-drift-publication");
    let receipt =
        store.prepare(&publication_id, &bundle(b"<h1>current</h1>")).expect("prepare should pass");
    store.promote_current(&receipt).expect("promotion should pass");
    let current = repository.report_root.join("current");
    let pointer = String::from_utf8(fs::read(&current).expect("pointer should read"))
        .expect("pointer should be UTF-8");
    let drifted = pointer.replace(
        &format!("artifact_sha256={}", receipt.artifact_sha256()),
        &format!("artifact_sha256={}", Sha256Digest::of_payload(b"wrong aggregate")),
    );
    fs::write(&current, drifted).expect("pointer drift fixture should write");

    assert!(matches!(store.load_current(), Err(ProjectReportRuntimeError::Integrity(_))));
}

#[test]
fn c16_project_selection_preserves_named_history_and_exact_cycle_pointer() {
    let repository = TestRepository::new("project-selection");
    let first_store = repository.store();
    let first_id = publication_id(b"first");
    let first = first_store.prepare(&first_id, &bundle(b"first report")).unwrap();
    first_store.promote_current(&first).unwrap();
    let (_, digest) = first_store.load_current_with_pointer_sha256().unwrap();
    first_store.promote_project_current(&first, digest).unwrap();
    let project_pointer = repository.path.join(".xavi/projects/project/report-current");
    let first_pointer = fs::read(repository.report_root.join("current")).unwrap();
    assert_eq!(fs::read(&project_pointer).unwrap(), first_pointer);
    assert!(first_store.promote_project_current(&first, Sha256Digest::of_payload(b"wrong")).is_err());
    assert_eq!(fs::read(&project_pointer).unwrap(), first_pointer);

    let second_store = ContentAddressedProjectReportStore::for_cycle(
        &repository.path, repository.path.join("project"), TEST_SESSION_ID, "cycle-2",
    ).unwrap();
    let second_id = publication_id(b"second");
    let second = second_store.prepare(&second_id, &bundle(b"second report")).unwrap();
    second_store.promote_current(&second).unwrap();
    let (_, digest) = second_store.load_current_with_pointer_sha256().unwrap();
    second_store.promote_project_current(&second, digest).unwrap();
    let store = ContentAddressedProjectReportStore::new(&repository.path).unwrap();
    let before = snapshot(&repository.path);
    assert_eq!(store.load_project_current_for_serving().unwrap().published(), &second);
    assert_eq!(store.load_named_for_serving(&first_id).unwrap().unwrap().published(), &first);
    assert_eq!(store.project_current_binding(Some("cycle-2")).unwrap(), (second_id, digest));
    assert!(store.project_current_binding(Some(TEST_CYCLE_ID)).is_err());
    assert_eq!(snapshot(&repository.path), before);
    assert!(!repository.path.join(".xavi/bootstrap_history.sqlite3").exists());
    assert!(!repository.path.join(".xavi/cycles").exists());
}

#[test]
fn c16_serving_ignores_unrelated_incomplete_cycles_but_requires_published_files() {
    let repository = TestRepository::new("serving-selection");
    let store = repository.store();
    let id = publication_id(b"selected");
    let receipt = store.prepare(&id, &bundle(b"published bytes")).unwrap();
    assert!(store.load_named_for_serving(&id).unwrap().is_none());
    assert!(store.load_project_current_for_serving().is_err());
    store.promote_current(&receipt).unwrap();
    let (_, digest) = store.load_current_with_pointer_sha256().unwrap();
    store.promote_project_current(&receipt, digest).unwrap();
    let cycles = repository.report_root.parent().unwrap().parent().unwrap();
    fs::create_dir(cycles.join("incomplete")).unwrap();
    fs::create_dir(cycles.join("unrelated-file")).unwrap();
    fs::write(cycles.join("unrelated-file/html-report"), b"not a directory").unwrap();
    fs::create_dir_all(cycles.join("unrelated/html-report")).unwrap();
    fs::write(cycles.join("unrelated/html-report/current"), b"malformed").unwrap();
    assert_eq!(store.load_project_current_for_serving().unwrap().published(), &receipt);
    assert!(store.load_named_for_serving(&publication_id(b"unknown")).unwrap().is_none());
    fs::remove_file(receipt.report_data_path()).unwrap();
    assert!(store.load_named_for_serving(&id).is_err());
    assert!(store.load_project_current_for_serving().is_err());
}

#[cfg(unix)]
#[test]
fn c16_selected_symlinks_duplicates_and_pointer_drift_fail_closed() {
    use std::os::unix::fs::symlink;
    let repository = TestRepository::new("serving-paths");
    let store = repository.store();
    let id = publication_id(b"selected-path");
    let receipt = store.prepare(&id, &bundle(b"stable bytes")).unwrap();
    store.promote_current(&receipt).unwrap();
    let (_, digest) = store.load_current_with_pointer_sha256().unwrap();
    store.promote_project_current(&receipt, digest).unwrap();
    let pointer = fs::read(repository.report_root.join("current")).unwrap();
    let duplicate = repository.report_root.parent().unwrap().parent().unwrap().join("duplicate/html-report");
    fs::create_dir_all(&duplicate).unwrap();
    fs::write(duplicate.join("current"), &pointer).unwrap();
    assert!(store.load_named_for_serving(&id).is_err());
    fs::remove_file(duplicate.join("current")).unwrap();
    let outside = repository.path.join("outside.json");
    fs::rename(receipt.report_data_path(), &outside).unwrap();
    symlink(&outside, receipt.report_data_path()).unwrap();
    assert!(store.load_named_for_serving(&id).is_err());
    fs::remove_file(receipt.report_data_path()).unwrap();
    fs::rename(outside, receipt.report_data_path()).unwrap();
    fs::write(repository.report_root.join("current"), b"drifted").unwrap();
    assert!(store.load_named_for_serving(&id).is_err());
    assert!(store.project_current_binding(Some(TEST_CYCLE_ID)).is_err());
    assert_eq!(store.load_project_current_for_serving().unwrap().published(), &receipt);
}
