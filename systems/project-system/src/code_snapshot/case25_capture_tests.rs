use super::*;

#[test]
fn case25_capture_uses_actual_presence_and_preserves_first_legacy_bytes() {
    let root = std::env::temp_dir().join(format!("ody-case25-capture-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let root = root.canonicalize().unwrap();
    fs::write(root.join("empty"), b"").unwrap();
    fs::write(root.join("binary"), [0xff, 0, 0x80]).unwrap();
    let request = |path: &str, intent: CaptureIntent| {
        CaptureRequest::Intended(CaptureTarget { path: path.into(), intent })
    };
    let first = capture_before(
        &root,
        &[
            request("empty", CaptureIntent::Modify),
            request("binary", CaptureIntent::Delete),
            request("new", CaptureIntent::Create),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(first[0].bytes().unwrap(), Some(vec![]));
    assert_eq!(first[1].bytes().unwrap(), Some(vec![255, 0, 128]));
    assert_eq!(first[2].bytes().unwrap(), None);
    assert!(capture_before(&root, &[request("empty", CaptureIntent::Create)], &[]).is_err());
    assert!(capture_before(&root, &[request("absent", CaptureIntent::Modify)], &[]).is_err());
    fs::write(root.join("empty"), b"later edit").unwrap();
    fs::write(root.join("new"), b"created").unwrap();
    fs::remove_file(root.join("binary")).unwrap();
    let legacy: SnapshotFile = serde_json::from_str(r#"{"path":"empty","bytes_hex":""}"#).unwrap();
    let retained = [legacy.clone(), first[1].clone(), first[2].clone()];
    let repeated = capture_before(
        &root,
        &[
            request("empty", CaptureIntent::Modify),
            request("binary", CaptureIntent::Delete),
            request("new", CaptureIntent::Create),
        ],
        &retained,
    )
    .unwrap();
    assert_eq!(repeated, retained);
    let after = capture(&root, &["empty".into(), "binary".into(), "new".into()]).unwrap();
    assert_eq!(after[0].bytes().unwrap(), Some(b"later edit".to_vec()));
    assert_eq!(after[1].bytes().unwrap(), None);
    assert_eq!(after[2].bytes().unwrap(), Some(b"created".to_vec()));
    fs::remove_dir_all(root).unwrap();
}
