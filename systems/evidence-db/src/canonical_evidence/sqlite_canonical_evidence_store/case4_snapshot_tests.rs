//! Fresh Case4 inputs built through the public request/continuation producers.
use super::*;
use ody_application::services::canonical_evidence_service::CanonicalEvidenceService;
use ody_application::services::control_boundary_service::ControlBoundaryService;
use ody_domain::canonical_control::RecoveryAuthority;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Database {
    directory: std::path::PathBuf,
    path: std::path::PathBuf,
}

impl Database {
    fn new() -> Self {
        let directory = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "ody-case4-read-{}-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("canonical.sqlite3");
        drop(SqliteCanonicalEvidenceStore::create_new(&path).unwrap());
        Self { directory, path }
    }

    fn control(&self) -> ControlBoundaryService {
        ControlBoundaryService::new(CanonicalEvidenceService::new(
            SqliteCanonicalEvidenceStore::open_existing(&self.path).unwrap(),
        ))
    }

    fn authority(&self) -> RecoveryAuthority {
        RecoveryAuthority::new(self.directory.to_string_lossy(), "case4-session", "orchestra")
            .unwrap()
    }

    fn source(&self, cycle: &str, turn: &str, parent: Option<&str>) -> CanonicalSourceEnvelope {
        let raw = serde_json::to_vec(&serde_json::json!({
            "hook_event_name":"UserPromptSubmit", "session_id":"case4-session", "turn_id":turn,
            "prompt":if parent.is_some() { "현재 기록을 보존해 주세요 ".repeat(256) } else { "작업_시작) Case4 새 입력".into() },
        })).unwrap();
        let hash = Sha256Digest::of_payload(&raw);
        let id = if parent.is_some() {
            format!("{cycle}-codex-user-continuation-{hash}")
        } else {
            format!("{cycle}-request")
        };
        let known = |name, value| ProvenanceRef::known(name, value).unwrap();
        CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: id.clone(),
                cycle_id: cycle.into(),
                source_ref: format!("case4:{id}"),
                stage: CanonicalStage::UserRequest,
                role: CanonicalRole::User,
                kind: CanonicalSourceKind::UserBoundary,
                captured_at: "unix-nanos:1".into(),
                runtime: RuntimeProvenance::new(
                    known("runtime_session_ref", "case4-session"),
                    known("runtime_turn_ref", turn),
                    known("logical_agent_id", "xavi-user"),
                    ProvenanceRef::NotApplicable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids: parent.map(str::to_owned).into_iter().collect(),
            },
            raw,
        )
        .unwrap()
    }

    fn request(&self, cycle: &str) -> String {
        let source = self.source(cycle, "request", None);
        self.control().append_request(cycle, &source, &self.authority()).unwrap();
        source.record_id().to_owned()
    }

    fn tamper(&self, trigger: &str, mutation: &str) {
        let connection = Connection::open(&self.path).unwrap();
        let original: String = connection
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?1",
                [trigger],
                |row| row.get(0),
            )
            .unwrap();
        connection.execute_batch(&format!("DROP TRIGGER {trigger}")).unwrap();
        connection.execute_batch(mutation).unwrap();
        connection.execute_batch(&original).unwrap();
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

#[test]
fn case4_snapshot_one_capture_keeps_exact_state_and_original_bytes() {
    let db = Database::new();
    let mut parent = db.request("case4-cycle");
    for index in 0..8 {
        let source = db.source("case4-cycle", &format!("turn-{index}"), Some(&parent));
        db.control().append_user_continuation("case4-cycle", &source, &db.authority()).unwrap();
        parent = source.record_id().to_owned();
    }
    let bytes = std::fs::read(&db.path).unwrap();
    CASE4_READ_PASSES.with(|count| count.set((0, 0)));
    let started = Instant::now();
    let legacy = CanonicalEvidenceService::new(
        SqliteCanonicalEvidenceStore::open_read_only(&db.path).unwrap(),
    )
    .read_cycle_snapshot("case4-cycle")
    .unwrap();
    let old_elapsed = started.elapsed();
    let old_counts = CASE4_READ_PASSES.with(|count| count.get());
    CASE4_READ_PASSES.with(|count| count.set((0, 0)));
    let started = Instant::now();
    let current = SqliteCanonicalEvidenceStore::load_snapshot(&db.path, "case4-cycle").unwrap();
    let new_elapsed = started.elapsed();
    let new_counts = CASE4_READ_PASSES.with(|count| count.get());
    assert_eq!(current, legacy);
    assert_eq!(current.records().len(), 9);
    assert_eq!(current.state(), CycleState::start());
    assert_eq!(old_counts, (2, 2));
    assert_eq!(new_counts, (1, 1));
    assert_eq!(std::fs::read(&db.path).unwrap(), bytes);
    println!(
        "Case4 same 9-row input: captures/DB row validations {old_counts:?}->{new_counts:?}; single-read wall {old_elapsed:?}->{new_elapsed:?}; not host/token measurements"
    );
}

#[test]
fn case4_snapshot_new_append_exact_replay_and_stale_parent_remain_distinct() {
    let db = Database::new();
    let parent = db.request("case4-cycle");
    let before = SqliteCanonicalEvidenceStore::load_snapshot(&db.path, "case4-cycle").unwrap();
    let source = db.source("case4-cycle", "new", Some(&parent));
    let receipt =
        db.control().append_user_continuation("case4-cycle", &source, &db.authority()).unwrap();
    assert_eq!(receipt.disposition(), CommitDisposition::Appended);
    let replay =
        db.control().append_user_continuation("case4-cycle", &source, &db.authority()).unwrap();
    assert_eq!(replay.disposition(), CommitDisposition::AlreadyPresent);
    let stale = db.source("case4-cycle", "stale", Some(&parent));
    assert!(db.control().append_user_continuation("case4-cycle", &stale, &db.authority()).is_err());
    let after = SqliteCanonicalEvidenceStore::load_snapshot(&db.path, "case4-cycle").unwrap();
    assert_eq!(before.records().len(), 1);
    assert_eq!(after.records().len(), 2);
    assert_eq!(after.records()[1].source(), &source);
    assert_eq!(after.state(), before.state());
}

#[test]
fn case4_snapshot_rejects_payload_action_and_head_corruption_on_independent_reads() {
    for (trigger, mutation) in [
        ("canonical_sources_no_update", "UPDATE canonical_sources SET payload=x'00'"),
        ("canonical_sources_no_update", "UPDATE canonical_sources SET action=x'00'"),
        ("cycle_heads_step_only", "UPDATE cycle_heads SET last_order=2"),
    ] {
        let db = Database::new();
        db.request("case4-cycle");
        let prior = SqliteCanonicalEvidenceStore::load_snapshot(&db.path, "case4-cycle").unwrap();
        db.tamper(trigger, mutation);
        let current =
            SqliteCanonicalEvidenceStore::load_snapshot(&db.path, "case4-cycle").unwrap_err();
        assert_eq!(current.kind(), CanonicalStoreErrorKind::Integrity);
        assert!(
            !current.to_string().contains("schema"),
            "must reject data, not removed guards: {current}"
        );
        assert!(SqliteCanonicalEvidenceStore::open_read_only(&db.path).is_err());
        assert_eq!(prior.records().len(), 1);
    }
}

#[test]
fn case4_snapshot_validates_other_cycles_and_preserves_empty_and_path_guards() {
    let db = Database::new();
    db.request("case4-cycle");
    db.request("case4-sibling");
    assert!(
        SqliteCanonicalEvidenceStore::load_snapshot(&db.path, "absent-cycle")
            .unwrap()
            .records()
            .is_empty()
    );
    assert!(SqliteCanonicalEvidenceStore::load_snapshot(&db.path, "").is_err());
    assert!(
        SqliteCanonicalEvidenceStore::load_snapshot(
            db.directory.join("missing.sqlite3"),
            "case4-cycle"
        )
        .is_err()
    );
    assert!(!db.directory.join("missing.sqlite3").exists());
    #[cfg(unix)]
    {
        let alias = db.directory.join("alias.sqlite3");
        std::os::unix::fs::symlink(&db.path, &alias).unwrap();
        assert!(SqliteCanonicalEvidenceStore::load_snapshot(&alias, "case4-cycle").is_err());
    }
    db.tamper(
        "canonical_sources_no_update",
        "UPDATE canonical_sources SET payload=x'00' WHERE cycle_id='case4-sibling'",
    );
    assert_eq!(
        SqliteCanonicalEvidenceStore::load_snapshot(&db.path, "case4-cycle").unwrap_err().kind(),
        CanonicalStoreErrorKind::Integrity
    );
    assert!(SqliteCanonicalEvidenceStore::load_snapshot(&db.path, "absent-cycle").is_err());
}
