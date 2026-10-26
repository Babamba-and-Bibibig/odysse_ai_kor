use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn observation(bytes: &[u8], encoding: &str) -> RawEvidenceInput {
    RawEvidenceInput {
        event_id: "canonical-source-codec-case24".into(), cycle_id: "case24".into(),
        user_turn_id: Some("actual-turn".into()), kind: "InjectionBundle".into(),
        role_name: "Orchestra".into(), summary: "actual instruction".into(),
        body: raw_body::encode_as(bytes, Some(encoding)).unwrap(),
        metadata_json: json!({"body_encoding":encoding,"payload_hash":Sha256Digest::of_payload(bytes).to_string(),"producer":"test-observation"}).to_string(),
        received_at: "2026-10-25T00:00:00Z".into(),
    }
}

fn temporary_database() -> (std::path::PathBuf, std::path::PathBuf) {
    let root = std::env::temp_dir().join(format!(
        "ody-case24-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap();
    (root.join("raw.sqlite3"), root)
}

#[test]
fn case24_new_binary_and_text_round_trip_without_loss() {
    for bytes in [b"".as_slice(), "한글\r\n\0".as_bytes(), &[0, 255, 128, 1, 13, 10]] {
        for encoding in ["base64", "json_bytes"] {
            let body = raw_body::encode_as(bytes, Some(encoding)).unwrap();
            assert_eq!(raw_body::decode(&body, &json!({"body_encoding":encoding})).unwrap(), bytes);
        }
    }
    assert!(raw_body::decode("/x==", &json!({"body_encoding":"base64"})).is_err());
    assert!(raw_body::decode("/w", &json!({"body_encoding":"base64"})).is_err());
    assert!(raw_body::decode("[256]", &json!({"body_encoding":"json_bytes"})).is_err());
    assert!(raw_body::decode("", &json!({"body_encoding":7})).is_err());
    assert!(raw_body::decode("", &json!({"body_encoding":"other"})).is_err());
}

#[test]
fn case24_old_raw_row_replays_without_rewrite_and_rejects_conflicts() {
    let (db, root) = temporary_database();
    let bytes = [255, 0, 128, 42];
    let old = observation(&bytes, "json_bytes");
    let original = RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(&db).unwrap())
        .record(&old)
        .unwrap();
    let row = match original {
        RawEvidenceAppend::Appended(row) => row,
        _ => panic!("new database"),
    };
    let new = observation(&bytes, "base64");
    assert_eq!(record_activity(&db, new.clone()).unwrap(), RawEvidenceAppend::Replayed(row));
    let retained = SqliteRawEvidenceWriter::open(&db)
        .unwrap()
        .observed_event("case24", &old.event_id)
        .unwrap()
        .unwrap();
    assert_eq!(retained.body, old.body);
    assert_eq!(retained.metadata_json_raw, old.metadata_json);
    for changed in 0..3 {
        let mut conflict = new.clone();
        match changed {
            0 => conflict.body = STANDARD.encode([254, 0, 128, 42]),
            1 => conflict.role_name = "DifferentActor".into(),
            _ => {
                conflict.metadata_json =
                    json!({"body_encoding":"base64","producer":"different-call"}).to_string()
            }
        }
        assert!(record_activity(&db, conflict).is_err());
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn case24_filter_receives_decoded_bytes_and_replay_keeps_original_identity() {
    let bytes = br#"{"hook_event_name":"PreToolUse","session_id":"codec-session","turn_id":"codec-turn","tool_name":"collaborationfollowup_task","tool_use_id":"codec-call","tool_input":{"target":"assigned-worker","message":"transport body must not be retained"}}"#;
    let expected =
        ody_project_system::codex_return_source::filtered_evidence_payload(bytes).unwrap();
    assert_ne!(expected, bytes);
    let (db, root) = temporary_database();
    let input = observation(bytes, "base64");
    let row = match record_activity(&db, input.clone()).unwrap() {
        RawEvidenceAppend::Appended(row) => row,
        _ => panic!(),
    };
    assert_eq!(record_activity(&db, input.clone()).unwrap(), RawEvidenceAppend::Replayed(row));
    let stored = SqliteRawEvidenceWriter::open(&db)
        .unwrap()
        .observed_event("case24", &input.event_id)
        .unwrap()
        .unwrap();
    let metadata: Value = serde_json::from_str(&stored.metadata_json_raw).unwrap();
    assert_eq!(raw_body::decode(&stored.body, &metadata).unwrap(), expected);
    assert_eq!(metadata["payload_hash"], Sha256Digest::of_payload(bytes).to_string());
    assert_eq!(metadata["stored_payload_hash"], Sha256Digest::of_payload(&expected).to_string());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
#[ignore = "requires the explicitly supplied original Case24 payload fixture"]
fn case24_original_eleven_payloads_measurement() {
    let path = std::env::var("ODY_CASE24_FIXTURE")
        .expect("ODY_CASE24_FIXTURE must identify the original fixture");
    let fixtures: Vec<Value> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(fixtures.len(), 11);
    let mut original = 0;
    let mut compact = 0;
    let mut legacy_ns = 0;
    let mut compact_ns = 0;
    for fixture in fixtures {
        let bytes = STANDARD.decode(fixture["base64"].as_str().unwrap()).unwrap();
        assert_eq!(Sha256Digest::of_payload(&bytes).to_string(), fixture["sha256"]);
        let old = serde_json::to_string(&bytes).unwrap();
        let new = STANDARD.encode(&bytes);
        original += old.len();
        compact += new.len();
        for _ in 0..8 {
            let start = std::time::Instant::now();
            let decoded: Vec<u8> = serde_json::from_str(&old).unwrap();
            legacy_ns += start.elapsed().as_nanos();
            assert_eq!(decoded, bytes);
            let start = std::time::Instant::now();
            let decoded = STANDARD.decode(&new).unwrap();
            compact_ns += start.elapsed().as_nanos();
            assert_eq!(decoded, bytes);
        }
    }
    println!(
        "case24 original_payloads=11 old_body_bytes={original} new_body_bytes={compact} decode_8_passes_legacy_ns={legacy_ns} decode_8_passes_base64_ns={compact_ns}"
    );
    assert!(compact < original);
}

#[test]
fn case24_filtered_legacy_receipt_replays_and_actual_source_producer_uses_compact_bytes() {
    let (db, root) = temporary_database();
    let hook = br#"{"hook_event_name":"PreToolUse","session_id":"session","turn_id":"turn","tool_name":"collaborationfollowup_task","tool_use_id":"call","tool_input":{"target":"worker","message":"large transport content"}}"#;
    let old = observation(hook, "json_bytes");
    let recorded = record_activity(&db, old).unwrap();
    let row = match recorded {
        RawEvidenceAppend::Appended(row) => row,
        _ => panic!(),
    };
    assert_eq!(
        record_activity(&db, observation(hook, "base64")).unwrap(),
        RawEvidenceAppend::Replayed(row)
    );
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "binary-source".into(),
            cycle_id: "case24".into(),
            source_ref: "observed:binary".into(),
            stage: CanonicalStage::Implementation,
            role: CanonicalRole::Codegen,
            kind: CanonicalSourceKind::InjectionBundle,
            captured_at: "2026-10-25T00:00:00Z".into(),
            runtime: RuntimeProvenance::new(
                ProvenanceRef::Unavailable,
                ProvenanceRef::Unavailable,
                ProvenanceRef::Unavailable,
                ProvenanceRef::Unavailable,
                ProvenanceRef::Unavailable,
            ),
            related_source_record_ids: vec![],
        },
        [0xff, 0, 0x80, 7],
    )
    .unwrap();
    let trace = ActivityTrace {
        path: db.clone(),
        database: root.join("unused-canonical.sqlite3"),
        cycle: "case24".into(),
        actor: source.clone(),
        role: CanonicalRole::Orchestra,
        scope_only: false,
        root_logical_id: "root".into(),
        admission_prompt: None,
        report_started_at: None,
    };
    let input = CodexHookInput::parse(hook).unwrap();
    trace.record_source(&source, "observed-producer", &input).unwrap();
    let identity =
        json!(["canonical-source", "case24", "binary-source", "observed-producer", "call"]);
    let event =
        format!("canonical-source-{}", Sha256Digest::of_payload(identity.to_string().as_bytes()));
    let stored = SqliteRawEvidenceWriter::open(&db)
        .unwrap()
        .observed_event("case24", &event)
        .unwrap()
        .unwrap();
    let metadata: Value = serde_json::from_str(&stored.metadata_json_raw).unwrap();
    assert_eq!(metadata["body_encoding"], "base64");
    assert_eq!(metadata["payload_hash"], source.payload_hash().to_string());
    assert_eq!(raw_body::decode(&stored.body, &metadata).unwrap(), source.payload());
    assert!(matches!(
        trace.record_source(&source, "observed-producer", &input).unwrap(),
        RawEvidenceAppend::Replayed(_)
    ));
    std::fs::remove_dir_all(root).unwrap();
}
