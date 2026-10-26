use super::*;

fn legacy(path: &str, bytes: Option<&[u8]>) -> SnapshotFile {
    serde_json::from_value(json!({"path":path,"bytes_hex":bytes.map(|bytes| bytes.iter().map(|b|format!("{b:02x}")).collect::<String>())})).unwrap()
}

#[test]
fn case25_presence_binary_empty_and_original_line_endings_are_preserved() {
    for original in
        [None, Some(b"".as_slice()), Some("한글\r\n\0".as_bytes()), Some([255, 128, 0].as_slice())]
    {
        let file = SnapshotFile::new("src/value.rs".into(), original).unwrap();
        let parsed: SnapshotFile =
            serde_json::from_slice(&serde_json::to_vec(&file).unwrap()).unwrap();
        assert_eq!(parsed.bytes().unwrap().as_deref(), original);
        assert_eq!(parsed.is_present(), original.is_some());
        assert_eq!(legacy("src/value.rs", original).bytes().unwrap(), parsed.bytes().unwrap());
    }
    for bad in [
        json!({"path":"../escape","bytes_utf8":"x"}),
        json!({"path":"x","bytes_utf8":"","bytes_base64":"AA=="}),
        json!({"path":"x","bytes_base64":"/x=="}),
        json!({"path":"x","bytes_hex":"FF"}),
    ] {
        assert!(serde_json::from_value::<SnapshotFile>(bad).unwrap().bytes().is_err());
    }
}

#[test]
fn case25_mixed_old_before_new_after_produce_the_identical_diff_and_hashes() {
    let before = [
        legacy("src/a.rs", Some(b"old\r\n")),
        legacy("src/b.rs", None),
        legacy("src/c.rs", Some(b"")),
    ];
    let new = [
        SnapshotFile::new("src/a.rs".into(), Some(b"new\r\n")).unwrap(),
        SnapshotFile::new("src/b.rs".into(), Some(b"")).unwrap(),
        SnapshotFile::new("src/c.rs".into(), None).unwrap(),
    ];
    let old_after = [
        legacy("src/a.rs", Some(b"new\r\n")),
        legacy("src/b.rs", Some(b"")),
        legacy("src/c.rs", None),
    ];
    let meanings: Vec<_> = before
        .iter()
        .map(|f| FileMeaning {
            path: f.path.clone(),
            reason: "requested change".into(),
            language: None,
        })
        .collect();
    let actual = generate_changes(&before, &new, &meanings, json!([])).unwrap();
    assert_eq!(actual, generate_changes(&before, &old_after, &meanings, json!([])).unwrap());
    assert_eq!(actual["files"][1]["change_kind"], "added");
    assert_eq!(actual["files"][2]["change_kind"], "deleted");
    let mut wrong = new.to_vec();
    wrong[1].path = "src/a.rs".into();
    assert!(generate_changes(&before, &wrong, &meanings, json!([])).is_err());
}

#[test]
#[ignore = "requires the explicitly supplied original Case25 snapshot fixture"]
fn case25_original_snapshot_measurement() {
    let path = std::env::var("ODY_CASE25_FIXTURE")
        .expect("ODY_CASE25_FIXTURE must identify the original fixture");
    let fixtures: Vec<Value> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let mut old_bytes = 0;
    let mut new_bytes = 0;
    let mut file_count = 0;
    let mut old_ns = 0;
    let mut new_ns = 0;
    for body in fixtures {
        let old: Vec<SnapshotFile> = serde_json::from_value(body["files"].clone()).unwrap();
        let new: Vec<_> = old
            .iter()
            .map(|f| SnapshotFile::new(f.path.clone(), f.bytes().unwrap().as_deref()).unwrap())
            .collect();
        old_bytes += serde_json::to_vec(&body["files"]).unwrap().len();
        new_bytes += serde_json::to_vec(&new).unwrap().len();
        file_count += old.len();
        for _ in 0..8 {
            let start = std::time::Instant::now();
            let a: Vec<_> = old.iter().map(|f| f.bytes().unwrap()).collect();
            old_ns += start.elapsed().as_nanos();
            let start = std::time::Instant::now();
            let b: Vec<_> = new.iter().map(|f| f.bytes().unwrap()).collect();
            new_ns += start.elapsed().as_nanos();
            assert_eq!(a, b);
        }
    }
    println!(
        "case25 files={file_count} legacy_files_json_bytes={old_bytes} new_files_json_bytes={new_bytes} decode_8_passes_legacy_ns={old_ns} decode_8_passes_new_ns={new_ns}"
    );
    assert!(file_count >= 126);
    assert!(new_bytes < old_bytes);
}

#[test]
fn case25_canonical_decoder_preserves_legacy_and_rejects_schema_conflicts() {
    use ody_domain::canonical_evidence::{ProvenanceRef, RuntimeProvenance};
    let decode = |schema: &str, files: Value| {
        let body = json!({"schema":schema,"event":"capture","injection_record_id":"injection",
            "binding_record_id":"binding","attempt_sequence":5,"files":files,"before_sources":[],"changes":null});
        let source = CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: "schema-observation".into(),
                cycle_id: "schema-cycle".into(),
                source_ref: "actual-schema".into(),
                stage: CanonicalStage::Implementation,
                role: CanonicalRole::Codegen,
                kind: CanonicalSourceKind::RuntimeBoundary,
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
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        let state = CycleStateFingerprint::of(CycleState::start());
        decode_data(&StoredCanonicalSource::new(
            std::num::NonZeroU64::MIN,
            source,
            state,
            state,
            None,
        ))
    };
    let old = json!([{"path":"file","bytes_hex":"00ff0d0a"}]);
    let new =
        serde_json::to_value([SnapshotFile::new("file".into(), Some(&[0, 255, 13, 10])).unwrap()])
            .unwrap();
    assert_eq!(
        decode(LEGACY_SCHEMA, old.clone()).unwrap().files[0].bytes().unwrap(),
        decode(SCHEMA, new.clone()).unwrap().files[0].bytes().unwrap()
    );
    assert!(decode(SCHEMA, old).is_err());
    assert!(decode(LEGACY_SCHEMA, new).is_err());
    assert!(decode("unknown", json!([])).is_err());
    assert!(decode(SCHEMA, json!([{"path":"file","bytes_base64":"/x=="}])).is_err());
    assert!(decode(SCHEMA, json!([{"path":"file"},{"path":"file","bytes_utf8":""}])).is_err());
}
