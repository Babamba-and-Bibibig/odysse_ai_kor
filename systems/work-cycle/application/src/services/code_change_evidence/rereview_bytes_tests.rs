use super::*;

#[test]
fn rereview_large_utf8_evidence_borrows_retained_bytes_for_validation_and_diff() {
    let text = "한글 source\r\n".repeat(100_000);
    let file = SnapshotFile::new("source.rs".into(), Some(text.as_bytes())).unwrap();
    let retained = file.bytes_utf8.as_ref().unwrap();
    let Some(Cow::Borrowed(bytes)) = file.decoded_bytes().unwrap() else {
        panic!("UTF-8 validation must not allocate another full source body");
    };
    assert_eq!(bytes.as_ptr(), retained.as_bytes().as_ptr());
    assert_eq!(file.bytes().unwrap().unwrap(), text.as_bytes());
    let files = std::slice::from_ref(&file);
    assert_eq!(generate_changes(files, files, &[], json!([])).unwrap()["outcome"], "no-change");
}

#[test]
fn rereview_borrowed_bytes_keep_binary_legacy_presence_and_conflict_checks() {
    let binary = SnapshotFile::new("binary.dat".into(), Some(b"\xff\0\x80")).unwrap();
    assert_eq!(binary.decoded_bytes().unwrap().unwrap().as_ref(), b"\xff\0\x80");
    let legacy = SnapshotFile { path: "legacy.dat".into(), bytes_hex: Some("ff0080".into()),
        bytes_utf8: None, bytes_base64: None };
    assert_eq!(legacy.bytes().unwrap(), binary.bytes().unwrap());
    let missing = SnapshotFile::new("empty.rs".into(), None).unwrap();
    let empty = SnapshotFile::new("empty.rs".into(), Some(b"")).unwrap();
    assert_ne!(missing.decoded_bytes().unwrap(), empty.decoded_bytes().unwrap());
    let meaning = FileMeaning { path: "empty.rs".into(), reason: "create an empty source".into(), language: None };
    let changes = generate_changes(&[missing], &[empty], &[meaning], json!([])).unwrap();
    assert_eq!(changes["files"][0]["change_kind"], "added");
    let mut conflict = binary.clone();
    conflict.bytes_utf8 = Some(String::new());
    assert!(conflict.decoded_bytes().is_err());
    let mut malformed = binary;
    malformed.bytes_base64 = Some("/wB=".into());
    assert!(malformed.decoded_bytes().is_err());
}
