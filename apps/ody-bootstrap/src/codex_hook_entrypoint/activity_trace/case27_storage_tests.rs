use super::*;

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ody-case27-producer-{}-{}",
            std::process::id(),
            captured_at()
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }
    fn path(&self) -> PathBuf {
        self.0.join("raw.sqlite3")
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
fn observation(encoding: &str) -> RawEvidenceInput {
    let body = json!({"hook_event_name":"PreToolUse", "session_id":"actual-session",
        "turn_id":"actual-turn", "tool_use_id":"actual-call", "tool_name":"collaborationsend_message",
        "tool_input":{"target":"actual-worker", "message":"transport body that must be omitted"}}).to_string();
    RawEvidenceInput {
        event_id: "codex-tool-actual-observation".into(),
        cycle_id: "actual-cycle".into(),
        user_turn_id: Some("actual-turn".into()),
        kind: "PreToolUse".into(),
        role_name: "Unconfirmed".into(),
        summary: "actual delivery".into(),
        body: if encoding == "json_bytes" {
            serde_json::to_string(body.as_bytes()).unwrap()
        } else {
            body
        },
        metadata_json:
            json!({"body_encoding":encoding,"actor_status":"scope_only","authority_source_id":null})
                .to_string(),
        received_at: "2026-10-25T00:00:00Z".into(),
    }
}

#[test]
fn case27_filter_and_replay_preserve_original_identity_and_then_known_actor() {
    for encoding in ["utf8", "json_bytes"] {
        let directory = Directory::new();
        let input = observation(encoding);
        let RawEvidenceAppend::Appended(id) =
            record_activity(&directory.path(), input.clone()).unwrap()
        else {
            panic!("new")
        };
        let writer = SqliteRawEvidenceWriter::open(directory.path()).unwrap();
        let stored = writer.observed_event(&input.cycle_id, &input.event_id).unwrap().unwrap();
        let bytes = if encoding == "json_bytes" {
            serde_json::from_str::<Vec<u8>>(&stored.body).unwrap()
        } else {
            stored.body.as_bytes().to_vec()
        };
        assert!(!String::from_utf8_lossy(&bytes).contains("transport body that must be omitted"));
        let parsed = CodexHookInput::read_stored(&bytes).unwrap();
        assert_eq!(parsed.tool_activity().unwrap().call_id, "actual-call");
        let mut later = input.clone();
        later.role_name = "Orchestra".into();
        later.metadata_json =
            json!({"body_encoding":encoding,"authority_source_id":"later-source"}).to_string();
        assert_eq!(
            record_activity(&directory.path(), later).unwrap(),
            RawEvidenceAppend::Replayed(id)
        );
        assert_eq!(
            writer.observed_event(&input.cycle_id, &input.event_id).unwrap().unwrap(),
            stored
        );
        let mut conflict = input;
        conflict.summary = "different consumed delivery".into();
        conflict.body =
            if encoding == "json_bytes" { "[1,2,3]".into() } else { "different raw body".into() };
        assert!(record_activity(&directory.path(), conflict).is_err());
    }
}

#[test]
fn case27_legacy_unfiltered_replay_remains_exact_and_invalid_encoding_is_not_stored() {
    let directory = Directory::new();
    let input = observation("json_bytes");
    let writer = SqliteRawEvidenceWriter::open(directory.path()).unwrap();
    let service = RawEvidenceWriteService::new(writer);
    let RawEvidenceAppend::Appended(id) = service.record(&input).unwrap() else { panic!("new") };
    assert_eq!(
        record_activity(&directory.path(), input.clone()).unwrap(),
        RawEvidenceAppend::Replayed(id)
    );
    let writer = SqliteRawEvidenceWriter::open(directory.path()).unwrap();
    let row = writer.observed_event(&input.cycle_id, &input.event_id).unwrap().unwrap();
    assert_eq!(row.body, input.body);
    assert_eq!(row.metadata_json_raw, input.metadata_json);
    let mut invalid = input;
    invalid.event_id = "invalid-new-event".into();
    invalid.body = "not an encoded byte array".into();
    assert!(record_activity(&directory.path(), invalid.clone()).is_err());
    assert!(writer.observed_event(&invalid.cycle_id, &invalid.event_id).unwrap().is_none());
}
