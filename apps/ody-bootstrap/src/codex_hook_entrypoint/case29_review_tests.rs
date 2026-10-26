//! Independent review inputs: public cycle producers, terminal rebind and real hook consumers.
use super::*;
use ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot;
use ody_application::services::close_lifecycle_service::CloseLifecycleService;
use ody_domain::canonical_close::{UserTerminationEvidenceV1, UserTerminationOutcomeV1};
use ody_evidence_db::CanonicalEvidenceStoreFactory;
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);
const SESSION: &str = "review-session-20261025";

struct ReviewRoot {
    path: PathBuf,
    executable: PathBuf,
    installation: String,
}

impl ReviewRoot {
    fn create() -> Self {
        let tag = format!(
            "ody-review-{}-{}-{}",
            std::process::id(),
            captured_at().replace(':', "-"),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().canonicalize().unwrap().join(tag);
        for relative in
            ["project", ".xavi/cycles", "target", "apps/ody-bootstrap", "systems/project-system"]
        {
            std::fs::create_dir_all(path.join(relative)).unwrap();
        }
        for repository in [path.as_path(), &path.join("project")] {
            let output = Command::new("git").args(["init", "-q"]).arg(repository).output().unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        }
        for marker in [
            "starter.md",
            "JOB_CYCLE_FLOW.md",
            "Cargo.toml",
            "Cargo.lock",
            "apps/ody-bootstrap/Cargo.toml",
            "systems/project-system/Cargo.toml",
        ] {
            std::fs::write(path.join(marker), b"Independent Case29 root input\n").unwrap();
        }
        let executable = path.join("target/review-fixture");
        std::fs::write(&executable, b"synthetic installer candidate, not executed").unwrap();
        let result = Self { path, executable, installation: "29".repeat(32) };
        result.empty("review-a");
        result.request("review-a");
        let manager = result.manager();
        let plan = manager.setup_plan(&result.executable, &result.installation).unwrap();
        manager
            .setup(&ProjectHookSetupInput {
                source_executable: result.executable.clone(),
                installation_id: result.installation.clone(),
                candidate_sha256: plan.candidate_sha256,
                legacy_repair_database_path: Some(result.db("review-a")),
                legacy_repair_cycle_id: Some("review-a".into()),
            })
            .unwrap();
        result
    }

    fn db(&self, cycle: &str) -> PathBuf {
        self.path.join(".xavi/cycles").join(cycle).join("canonical.sqlite3")
    }
    fn manager(&self) -> ProjectCodexHookManager {
        ProjectCodexHookManager::new(&self.path).unwrap()
    }
    fn args(&self) -> Vec<String> {
        vec![
            "--repo-root".into(),
            self.path.to_str().unwrap().into(),
            "--installation-id".into(),
            self.installation.clone(),
        ]
    }
    fn empty(&self, cycle: &str) {
        let db = self.db(cycle);
        std::fs::create_dir_all(db.parent().unwrap()).unwrap();
        drop(CanonicalEvidenceStoreFactory.create_new(db).unwrap());
    }
    fn control(&self, cycle: &str) -> ControlBoundaryService {
        ControlBoundaryService::new(CanonicalEvidenceService::new(
            CanonicalEvidenceStoreFactory.open_existing(self.db(cycle)).unwrap(),
        ))
    }
    fn authority(&self) -> RecoveryAuthority {
        RecoveryAuthority::new(self.path.join("project").to_str().unwrap(), SESSION, "orchestra")
            .unwrap()
    }
    fn snapshot(&self, cycle: &str) -> CanonicalCycleSnapshot {
        CanonicalEvidenceStoreFactory.load_snapshot(self.db(cycle), cycle).unwrap()
    }
    fn source(
        &self,
        cycle: &str,
        id: &str,
        kind: CanonicalSourceKind,
        role: CanonicalRole,
        turn: &str,
        related: Vec<String>,
        payload: Vec<u8>,
    ) -> CanonicalSourceEnvelope {
        let logical = if role == CanonicalRole::User { "xavi-user" } else { "orchestra" };
        CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: id.into(),
                cycle_id: cycle.into(),
                source_ref: format!("review:{cycle}:{id}"),
                stage: CanonicalStage::UserRequest,
                kind,
                role,
                captured_at: captured_at(),
                runtime: RuntimeProvenance::new(
                    ProvenanceRef::known("runtime_session_ref", SESSION).unwrap(),
                    ProvenanceRef::known("runtime_turn_ref", turn).unwrap(),
                    ProvenanceRef::known("logical_agent_id", logical).unwrap(),
                    ProvenanceRef::NotApplicable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids: related,
            },
            payload,
        )
        .unwrap()
    }
    fn request(&self, cycle: &str) {
        let payload = serde_json::to_vec(&json!({"hook_event_name":"UserPromptSubmit",
            "session_id":SESSION, "turn_id":"request", "prompt":format!("작업_시작) {cycle} 전환 검토")})).unwrap();
        let source = self.source(
            cycle,
            &format!("{cycle}-request"),
            CanonicalSourceKind::UserBoundary,
            CanonicalRole::User,
            "request",
            vec![],
            payload,
        );
        self.control(cycle).append_request(cycle, &source, &self.authority()).unwrap();
    }
    fn terminate(&self, cycle: &str) {
        let before = self.snapshot(cycle);
        let close = CloseLifecycleService::new(
            CanonicalEvidenceStoreFactory.open_existing(self.db(cycle)).unwrap(),
        );
        let raw =
            serde_json::to_vec(&json!({"hook_event_name":"UserPromptSubmit", "session_id":SESSION,
            "turn_id":"termination", "prompt":"작업_종료) 새 연결을 확인합니다"}))
            .unwrap();
        let hash = Sha256Digest::of_payload(&raw);
        let reviewed =
            before.records().iter().map(|r| r.source().record_id().to_owned()).collect::<Vec<_>>();
        let evidence = UserTerminationEvidenceV1::new(
            before.state(),
            cycle,
            reviewed.clone(),
            raw,
            UserTerminationOutcomeV1::UserTerminated,
            close.derive_user_termination_summary(cycle).unwrap(),
            "review input explicitly requested termination",
        )
        .unwrap();
        let id = format!("{cycle}-codex-user-termination-{hash}");
        let source = CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: id,
                cycle_id: cycle.into(),
                source_ref: format!("{cycle}:codex-user-termination:{hash}"),
                stage: CanonicalStage::UserRequest,
                role: CanonicalRole::User,
                kind: CanonicalSourceKind::FinalClose,
                captured_at: captured_at(),
                runtime: RuntimeProvenance::new(
                    ProvenanceRef::known("runtime_session_ref", SESSION).unwrap(),
                    ProvenanceRef::known("runtime_turn_ref", "termination").unwrap(),
                    ProvenanceRef::known("logical_agent_id", "xavi-user").unwrap(),
                    ProvenanceRef::NotApplicable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids: reviewed,
            },
            evidence.encode(),
        )
        .unwrap();
        close
            .final_close_user_requested(before.state(), before.records().len() as u64, source)
            .unwrap();
        assert!(self.snapshot(cycle).state().is_terminal());
    }
    fn next_cycle(&self) {
        self.empty("review-b");
        self.manager()
            .rebind_terminal_cycle(&self.installation, "review-b", |_| {
                Ok::<_, String>(self.db("review-b"))
            })
            .unwrap();
        self.request("review-b");
    }

    fn compact(&self, phase: &str, parent: &str) -> CanonicalSourceEnvelope {
        let cycle = "review-a";
        CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: format!("review-{phase}"),
                cycle_id: cycle.into(),
                source_ref: "review:one-compact-boundary".into(),
                stage: CanonicalStage::UserRequest,
                role: CanonicalRole::Orchestra,
                kind: CanonicalSourceKind::RuntimeBoundary,
                captured_at: captured_at(),
                related_source_record_ids: vec![parent.into()],
                runtime: RuntimeProvenance::new(
                    ProvenanceRef::known("runtime_session_ref", SESSION).unwrap(),
                    ProvenanceRef::known("runtime_turn_ref", "compact-turn").unwrap(),
                    ProvenanceRef::Unavailable,
                    ProvenanceRef::Unavailable,
                    ProvenanceRef::NotApplicable,
                ),
            },
            serde_json::to_vec(&json!({"hook_event_name":phase,"session_id":SESSION,
            "turn_id":"compact-turn","trigger":"manual"}))
            .unwrap(),
        )
        .unwrap()
    }
}

impl Drop for ReviewRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn case29_review_same_installation_rebind_refreshes_notice_context() {
    let root = ReviewRoot::create();
    with_test_hook_executable(&root.executable, || {
        let mut reads = HookReadPhase::for_hook(&root.args());
        read_phase::CASE4_LOADS.with(|count| count.set(0));
        stage_notice::current_in_phase(&root.args(), &mut reads).unwrap();
        assert_eq!(read_phase::CASE4_LOADS.with(|count| count.get()), 1);
        root.terminate("review-a");
        root.next_cycle();
        stage_notice::current_in_phase(&root.args(), &mut reads).unwrap();
        assert_eq!(
            read_phase::CASE4_LOADS.with(|count| count.get()),
            2,
            "a new association must not reuse the preceding cycle's observation"
        );
        assert_eq!(reads.context(&root.path, &root.installation).unwrap().cycle_id(), "review-b");
    });
}

#[test]
fn case29_review_terminal_snapshot_and_release_preserve_existing_guards() {
    let root = ReviewRoot::create();
    assert!(root.manager().release_terminal_cycle(&root.installation, "review-a").is_err());
    root.terminate("review-a");
    let snapshot = root.snapshot("review-a");
    let legacy = CanonicalEvidenceService::new(
        CanonicalEvidenceStoreFactory.open_read_only(root.db("review-a")).unwrap(),
    )
    .read_cycle_snapshot("review-a")
    .unwrap();
    assert_eq!(snapshot, legacy);
    let recovered = ControlBoundaryService::project_recovery(&snapshot, &root.authority()).unwrap();
    assert_eq!(recovered.recovery_integrity(), RecoveryIntegrity::Exact);
    assert_eq!(recovered.state(), snapshot.state());
    let changed_authority = RecoveryAuthority::new(
        root.path.join("project").to_str().unwrap(),
        "foreign-session",
        "orchestra",
    )
    .unwrap();
    assert_ne!(
        ControlBoundaryService::project_recovery(&snapshot, &changed_authority)
            .unwrap()
            .recovery_integrity(),
        RecoveryIntegrity::Exact
    );
    root.manager().release_terminal_cycle(&root.installation, "review-a").unwrap();
    assert_eq!(
        root.manager().resolve_installed_association(&root.installation).unwrap(),
        ProjectHookAssociation::Unbound
    );
    assert_eq!(root.snapshot("review-a"), snapshot);
}

#[test]
fn case29_review_stale_selection_fails_without_poisoning_later_observation() {
    let root = ReviewRoot::create();
    let mut reads = HookReadPhase::default();
    let first = reads.context_for_cycle(&root.path, &root.installation, "review-a").unwrap();
    let error =
        reads.context_for_cycle(&root.path, &root.installation, "unobserved-cycle").unwrap_err();
    assert!(error.to_string().contains("연결이 변경"));
    let next = reads.context_for_cycle(&root.path, &root.installation, "review-a").unwrap();
    assert_eq!(first.snapshot(), next.snapshot());
    assert!(!std::sync::Arc::ptr_eq(&first.shared_snapshot(), &next.shared_snapshot()));
}

#[test]
fn case29_review_compact_pending_and_completion_match_persisted_recovery() {
    let root = ReviewRoot::create();
    let initial = root.snapshot("review-a");
    let pre = root.compact("PreCompact", initial.records()[0].source().record_id());
    root.control("review-a").begin_compact("review-a", &pre).unwrap();
    let pending = root.snapshot("review-a");
    let projected = ControlBoundaryService::project_recovery(&pending, &root.authority()).unwrap();
    assert_eq!(projected.compact_continuity(), CompactContinuity::Pending);
    assert!(projected.decide_stop().is_err());
    assert_eq!(projected, root.control("review-a").recover("review-a", &root.authority()).unwrap());
    let post = root.compact("PostCompact", pre.record_id());
    root.control("review-a").complete_compact("review-a", &post).unwrap();
    let complete = root.snapshot("review-a");
    let recovered = ControlBoundaryService::project_recovery(&complete, &root.authority()).unwrap();
    assert_eq!(recovered.compact_continuity(), CompactContinuity::Matched);
    assert_eq!(recovered.recovery_integrity(), RecoveryIntegrity::Exact);
    assert_eq!(recovered, root.control("review-a").recover("review-a", &root.authority()).unwrap());
    assert_eq!(complete.state(), initial.state());
    assert_eq!(pending.records().len(), 2);
    assert_eq!(complete.records().len(), 3);
}

#[test]
fn case29_review_actual_start_after_rebind_reports_only_current_cycle() {
    let root = ReviewRoot::create();
    root.terminate("review-a");
    root.next_cycle();
    let before_a = std::fs::read(root.db("review-a")).unwrap();
    let before_b = std::fs::read(root.db("review-b")).unwrap();
    let input = serde_json::to_vec(&json!({"hook_event_name":"SessionStart","session_id":SESSION,
        "source":"startup","cwd":root.path.join("project")}))
    .unwrap();
    let mut output = Vec::new();
    with_test_hook_executable(&root.executable, || {
        handle_project(&root.args(), &mut input.as_slice(), &mut output, &mut |_, _| {
            panic!("startup must not read model history")
        })
    })
    .unwrap();
    let response: serde_json::Value = serde_json::from_slice(&output).unwrap();
    let notice = response["systemMessage"].as_str().unwrap();
    assert!(notice.contains("review-b") && notice.contains("Stage 1"), "{response}");
    assert!(!notice.contains("review-a") && !notice.contains("실패"), "{response}");
    assert!(response.get("hookSpecificOutput").is_none());
    assert_eq!(std::fs::read(root.db("review-a")).unwrap(), before_a);
    assert_eq!(std::fs::read(root.db("review-b")).unwrap(), before_b);
}
