use super::*;
use ody_application::services::raw_evidence_read_service::RawEvidenceReadService;
use ody_evidence_db::development_trace::sqlite_raw_evidence_reader::SqliteRawEvidenceReader;

struct TraceDirectory(std::path::PathBuf);
impl TraceDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ody-case10-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }
}
impl Drop for TraceDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn prompt(session: &str, cwd: &str, text: &str) -> CodexHookInput {
    CodexHookInput::parse(
        &serde_json::to_vec(&json!({
            "hook_event_name":"UserPromptSubmit", "session_id":session,
            "turn_id":"received-turn", "cwd":cwd, "prompt":text,
        }))
        .unwrap(),
    )
    .unwrap()
}

#[test]
fn case10_unlinked_host_and_human_inputs_preserve_observation_without_claiming_roles() {
    let directory = TraceDirectory::new();
    let path = directory.0.join("trace.sqlite3");
    for input in [
        prompt("memory-session", "/outside/memories", "host consolidation"),
        prompt("root-session", "/workspace/project", "현재 결과를 설명해 주세요"),
    ] {
        let event = unlinked_conversation_event("cycle-receipt", &input).unwrap();
        assert_eq!(event.role_name, "Unconfirmed");
        assert_eq!(event.body.as_bytes(), input.raw());
        assert!(!event.summary.contains("정식 대화"));
        let metadata: Value = serde_json::from_str(&event.metadata_json).unwrap();
        assert_eq!(metadata["actor_status"], "scope_only");
        assert!(metadata["canonical_source_id"].is_null());
        assert!(metadata["authority_source_id"].is_null());
        assert_eq!(metadata["session_id"], input.runtime_session_id());
        assert_eq!(metadata["cwd"], input.working_directory().unwrap().to_str().unwrap());
        assert!(matches!(
            record_unlinked_conversation(&path, event.clone()).unwrap(),
            RawEvidenceAppend::Appended(_)
        ));
        assert!(matches!(
            record_unlinked_conversation(&path, event).unwrap(),
            RawEvidenceAppend::Replayed(_)
        ));
    }
}

#[test]
fn case10_legacy_exact_receipt_replays_without_rewriting_original_label_or_body() {
    let directory = TraceDirectory::new();
    let path = directory.0.join("trace.sqlite3");
    let input = prompt("legacy-memory", "/outside/memories", "original unlinked input");
    let event = unlinked_conversation_event("cycle-legacy", &input).unwrap();
    let mut legacy = event.clone();
    legacy.role_name = "User".into();
    legacy.summary = "UserPromptSubmit 정식 대화 수신".into();
    legacy.metadata_json = json!({
        "producer":"codex_hook", "source_kind":"runtime_observation",
        "identity_scope":"xavi_hook_receipt", "session_id":"legacy-memory",
        "turn_id":"received-turn", "raw_hash":Sha256Digest::of_payload(input.raw()).to_string(),
        "canonical_source_id":null,
    })
    .to_string();
    RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(&path).unwrap())
        .record(&legacy)
        .unwrap();
    assert!(matches!(
        record_unlinked_conversation(&path, event.clone()).unwrap(),
        RawEvidenceAppend::Replayed(_)
    ));
    let reader =
        RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(&path).unwrap());
    let stored = reader.show_cycle_event(&event.cycle_id, &event.event_id).unwrap().unwrap();
    assert_eq!(stored.body, legacy.body);
    assert_eq!(stored.metadata_json_raw, legacy.metadata_json);
    assert_eq!(stored.role_name.as_deref(), Some("User"));
    let mut altered = event;
    altered.body.push('!');
    assert!(record_unlinked_conversation(&path, altered).is_err());
}

#[test]
fn case10_unlinked_stop_is_an_observation_and_not_an_orchestra_authority() {
    let input = CodexHookInput::parse(
        &serde_json::to_vec(&json!({
            "hook_event_name":"Stop", "session_id":"unjoined-session", "turn_id":"unjoined-turn",
            "stop_hook_active":false,
        }))
        .unwrap(),
    )
    .unwrap();
    let event = unlinked_conversation_event("cycle-stop", &input).unwrap();
    assert_eq!(event.role_name, "Unconfirmed");
    assert_eq!(event.kind, "Stop");
    assert_eq!(event.body.as_bytes(), input.raw());
}
