use super::*;

struct Directory(std::path::PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "ody-case26-documents-{}-{}",
            std::process::id(),
            captured_at()
        ));
        fs::create_dir_all(path.join(".xavi")).unwrap();
        fs::create_dir(path.join("project")).unwrap();
        Self(path.canonicalize().unwrap())
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn context<'a>(bootstrap: &'a str, project: &'a str) -> RootContext<'a> {
    RootContext {
        cycle_id: "current",
        bootstrap_root: bootstrap,
        project_root: project,
        logical_id: "root",
    }
}

#[test]
fn case26_document_work_query_preserves_cycle_kind_and_authority_filters() {
    let directory = Directory::new();
    let project = directory.0.join("project");
    let root = context(directory.0.to_str().unwrap(), project.to_str().unwrap());
    let writer = RawEvidenceWriteService::new(
        SqliteRawEvidenceWriter::open(directory.0.join(".xavi/development_trace.sqlite3")).unwrap(),
    );
    let body = json!({"hook_event_name":"PostToolUse","session_id":"s","turn_id":"t",
        "tool_name":"exec_command","tool_use_id":"work","tool_input":{"cmd":"rg needle project/src"},
        "tool_response":{"exit_code":0,"output":"found"}}).to_string();
    let mut input = RawEvidenceInput {
        event_id: "unrelated".into(),
        cycle_id: "current".into(),
        user_turn_id: None,
        kind: "InjectionBundle".into(),
        role_name: "Unconfirmed".into(),
        summary: "observation".into(),
        body: "unrelated body".repeat(8192),
        metadata_json: "invalid JSON".into(),
        received_at: captured_at(),
    };
    writer.record(&input).unwrap();
    assert!(!has_work(&root, &[]).unwrap());
    input.event_id = "other-cycle".into();
    input.cycle_id = "other".into();
    input.kind = "PostToolUse".into();
    input.body = body.clone();
    input.metadata_json = json!({"authority_source_id":"recorded-source"}).to_string();
    writer.record(&input).unwrap();
    assert!(!has_work(&root, &[]).unwrap());
    input.event_id = "unconfirmed".into();
    input.cycle_id = "current".into();
    input.metadata_json = "{}".into();
    writer.record(&input).unwrap();
    assert!(!has_work(&root, &[]).unwrap());
    input.event_id = "observed-work".into();
    input.metadata_json = json!({"authority_source_id":"recorded-source"}).to_string();
    writer.record(&input).unwrap();
    assert!(has_work(&root, &[]).unwrap());
}

#[test]
fn case26_reusing_a_selected_receipt_applies_the_same_integrity_validation() {
    let directory = Directory::new();
    let project = directory.0.join("project");
    let root = context(directory.0.to_str().unwrap(), project.to_str().unwrap());
    record_event(
        &root,
        "pending",
        json!({"phase":"closeout_pending","turn":"original","head":"actual-head"}),
    )
    .unwrap();
    let reader = RawEvidenceReadService::new(
        SqliteRawEvidenceReader::open_read_only(
            directory.0.join(".xavi/development_trace.sqlite3"),
        )
        .unwrap(),
    );
    let row = reader
        .latest_cycle_summary("current", "ProjectDocuments", "closeout_pending", None)
        .unwrap()
        .unwrap();
    assert_eq!(Some(decode_event(&row).unwrap()), read_event(&root, "pending").unwrap());
    for bad in ["body", "producer", "hash"] {
        let mut corrupt = row.clone();
        match bad {
            "body" => corrupt.body.push('!'),
            "producer" => {
                corrupt.metadata_json_raw =
                    json!({"producer":"other","body_sha256":digest(row.body.as_bytes())})
                        .to_string()
            }
            "hash" => {
                corrupt.metadata_json_raw =
                    json!({"producer":"project_document_lifecycle_v1","body_sha256":"wrong"})
                        .to_string()
            }
            _ => unreachable!(),
        }
        assert!(decode_event(&corrupt).is_err(), "{bad}");
    }
    assert!(latest_pending(&root, &[]).unwrap().is_none(), "no matching canonical head");
}
