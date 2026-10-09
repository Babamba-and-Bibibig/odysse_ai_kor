use super::*;
use serde_json::{Value, json};
use ody_application::ports::raw_evidence_reader::RawEvidenceReader;
use ody_application::services::delegated_lifecycle_service::review_context::{
    self, OmissionActor,
};
use ody_application::services::raw_evidence_write_service::RawEvidenceWriteService;
use ody_domain::raw_evidence::RawEvidenceAppend;
use ody_evidence_db::development_trace::{
    sqlite_raw_evidence_reader::SqliteRawEvidenceReader,
    sqlite_raw_evidence_writer::SqliteRawEvidenceWriter,
};
use ody_project_system::codex_hook::BashAdmissionStore;

fn payload() -> Vec<u8> {
    serde_json::to_vec(&json!({"missing_information":"The existing consumer uses the original identifier", "discovery_basis":"Observed the production caller", "impact":"The instruction omitted a required regression boundary", "required_correction":"Review this boundary after the actual final result"})).unwrap()
}

fn admit(
    fixture: &WaitingRecoveryFixture,
    call: &str,
    payload: &[u8],
) -> (PathBuf, Value, Vec<String>) {
    let contract = NextOperationService::new(
        CanonicalEvidenceStoreFactory.open_read_only(&fixture.canonical).unwrap(),
    )
    .inspect("cycle-1")
    .unwrap()
    .omission_report_operation()
    .unwrap();
    let (installed, input) =
        activity_trace::c13_admit_input(fixture, &contract, payload, "unused", call);
    let protected =
        parse_single_shell_command(input["tool_input"]["command"].as_str().unwrap()).unwrap();
    (installed, input, protected)
}

fn post(fixture: &WaitingRecoveryFixture, installed: &Path, mut input: Value) {
    input["hook_event_name"] = json!("PostToolUse");
    input["tool_response"] = json!({"exit_code":0});
    case4_run_hook(fixture, installed, input);
}

#[test]
fn case1_legacy_omission_metadata_validates_and_replays_without_rewrite() {
    let directory = TestDirectory::new();
    let fixture = seed_stage4_recovery_fixture(
        &directory.0, Stage4RecoveryPhase::ResultReceivedUnjudged, None,
    );
    let (records, state) = c18_snapshot(&fixture.canonical);
    let actor = OmissionActor {
        session_id: "session-old".into(),
        turn_id: "turn-stage4-owner".into(),
        tool_use_id: "legacy-omission".into(),
    };
    let current = review_context::prepare_omission(
        &records, state, &actor, &payload(), "original arrival",
    ).unwrap();
    let mut historical = current.clone();
    let mut metadata: Value = serde_json::from_str(&historical.metadata_json).unwrap();
    metadata["producer"] = json!("xavi_omission_report");
    historical.metadata_json = metadata.to_string();
    let path = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
    let writer = RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(&path).unwrap());
    writer.record(&historical).unwrap();
    let reader = SqliteRawEvidenceReader::open_read_only(&path).unwrap();
    let rows = reader.list_cycle("cycle-1").unwrap();
    let stored = rows.iter().find(|row| row.event_id == historical.event_id).unwrap();
    review_context::validate_omission(&records, stored).unwrap();
    assert!(matches!(writer.record(&current).unwrap(), RawEvidenceAppend::Replayed(_)));
    assert_eq!(reader.list_cycle("cycle-1").unwrap(), rows);
    let mut tampered = stored.clone();
    tampered.body.push(' ');
    assert!(review_context::validate_omission(&records, &tampered).is_err());
}

#[test]
fn case15_omission_immediate_storage_multiple_calls_and_followup_context() {
    let directory = TestDirectory::new();
    let phase = Stage4RecoveryPhase::ResultReceivedUnjudged;
    let fixture = seed_stage4_recovery_fixture(&directory.0, phase, None);
    let before = c21_f_bytes(&fixture);
    let (records, state) = c18_snapshot(&fixture.canonical);
    let path = fixture.bootstrap_root.join(".xavi/development_trace.sqlite3");
    let body = payload();
    for (index, call) in ["omission-1", "omission-2"].into_iter().enumerate() {
        let (installed, input, protected) = admit(&fixture, call, &body);
        with_test_hook_executable(&installed, || {
            run_protected_cycle_with_io(&protected[2..], &mut Cursor::new(&body))
        })
        .unwrap();
        let rows =
            SqliteRawEvidenceReader::open_read_only(&path).unwrap().list_cycle("cycle-1").unwrap();
        let reports =
            rows.iter().filter(|r| r.kind_raw == review_context::OMISSION_KIND).collect::<Vec<_>>();
        assert_eq!(reports.len(), index + 1, "report must be committed before tool Post");
        assert_eq!(reports.last().unwrap().body.as_bytes(), body);
        post(&fixture, &installed, input);
    }
    assert_eq!(c21_f_bytes(&fixture), before);
    let actor = OmissionActor {
        session_id: "session-old".into(),
        turn_id: "turn-stage4-owner".into(),
        tool_use_id: "omission-1".into(),
    };
    let mut event =
        review_context::prepare_omission(&records, state, &actor, &body, "later arrival").unwrap();
    let service = RawEvidenceWriteService::new(SqliteRawEvidenceWriter::open(&path).unwrap());
    assert!(matches!(service.record(&event).unwrap(), RawEvidenceAppend::Replayed(_)));
    let mut changed: Value = serde_json::from_slice(&body).unwrap();
    changed["impact"] = json!("Changed report content");
    event = review_context::prepare_omission(
        &records,
        state,
        &actor,
        &serde_json::to_vec(&changed).unwrap(),
        "later",
    )
    .unwrap();
    assert!(service.record(&event).is_err());
    let DurableDelegatedLifecycleView::ResultReceivedUnjudged(original) =
        DelegatedLifecycleService::project_snapshot(&records, state).unwrap()
    else {
        panic!("initial result")
    };
    activity_trace::c13_review(&fixture, &original, "case15-followup-review");
    let pre = activity_trace::c13_followup_pre(original.bound(), "case15-followup-call");
    activity_trace::c13_hook(&fixture, pre.clone());
    let inspect = || {
        crate::canonical_cycle_entrypoint::omission_report::inspect(
            fixture.canonical.to_str().unwrap(),
            "cycle-1",
            &fixture.bootstrap_root,
        )
        .unwrap()
    };
    assert_eq!(inspect()["awaiting_new_final"], true);
    let mut receipt = pre;
    receipt["hook_event_name"] = json!("PostToolUse");
    receipt["tool_response"] = json!({"submitted":true});
    activity_trace::c13_hook(&fixture, receipt);
    let mut stop: Value = serde_json::from_slice(&c18_subagent_raw(
        phase,
        "SubagentStop",
        Some(format!(
            "{}\nThe complete followup result",
            original.bound().reservation().injection().delegated_return_correlation_line()
        )),
    ))
    .unwrap();
    stop["turn_id"] = json!("case15-followup-child-turn");
    activity_trace::c13_hook(&fixture, stop);
    let (installed, input, protected) = admit(&fixture, "omission-after-followup", &body);
    with_test_hook_executable(&installed, || {
        run_protected_cycle_with_io(&protected[2..], &mut Cursor::new(&body))
    })
    .unwrap();
    post(&fixture, &installed, input);
    let context = inspect();
    assert_eq!(context["awaiting_new_final"], false);
    assert_ne!(context["latest_final_return"]["record_id"], original.return_record_id());
    let mut referenced = context.clone();
    crate::canonical_cycle_entrypoint::omission_report::reference_instruction_prompts(
        &mut referenced,
        &fixture.bootstrap_root,
    )
    .unwrap();
    assert!(referenced.to_string().len() < context.to_string().len());
    for key in [
        "assignment",
        "initial_reviews",
        "latest_final_return",
        "omission_reports",
        "awaiting_new_final",
    ] {
        assert_eq!(referenced[key], context[key], "{key} must retain the actual review evidence");
    }
    for (full, compact) in context["instructions"]
        .as_array()
        .unwrap()
        .iter()
        .zip(referenced["instructions"].as_array().unwrap())
    {
        if full["kind"] == "InitialInstruction" {
            let prompt = full["exact_prompt"].as_str().unwrap();
            assert_eq!(compact["record_id"], full["record_id"]);
            assert_eq!(compact["related_source_record_ids"], full["related_source_record_ids"]);
            assert_eq!(
                compact["prompt_file"]["sha256"],
                Sha256Digest::of_payload(prompt.as_bytes()).to_string()
            );
            assert_eq!(compact["prompt_file"]["byte_length"], prompt.len());
            assert!(
                compact["prompt_file"]["read_instruction"]
                    .as_str()
                    .unwrap()
                    .contains("full_context_argv")
            );
            assert!(compact.get("exact_prompt").is_none());
        } else {
            assert_eq!(compact, full, "후속 지시s must remain visible");
        }
    }
    let reports = context["omission_reports"]["entries"].as_array().unwrap();
    assert_eq!(reports.len(), 3);
    assert_eq!(
        reports[2]["provenance"]["assignment"]["instruction"]["followup_review_id"],
        "case15-followup-review"
    );
    assert!(reports[2]["provenance"]["assignment"]["instruction"]["followup_pre_id"].is_string());
    let canonical_before = c18_snapshot(&fixture.canonical);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE development_trace_entries SET body='corrupt' WHERE event_id=?1",
            [reports[2]["event_id"].as_str().unwrap()],
        )
        .unwrap();
    assert_eq!(inspect()["omission_reports"]["status"], "Incomplete");
    fs::write(path.with_extension("sqlite3-journal"), b"unavailable raw store").unwrap();
    assert_eq!(inspect()["omission_reports"]["status"], "Unavailable");
    crate::canonical_cycle_entrypoint::run(&[
        "context".into(),
        "--db".into(),
        fixture.canonical.to_str().unwrap().into(),
        "--cycle-id".into(),
        "cycle-1".into(),
    ])
    .unwrap();
    assert_eq!(c18_snapshot(&fixture.canonical), canonical_before);
    with_test_hook_executable(&installed, || {
        crate::canonical_cycle_entrypoint::run(&[
            "context".into(),
            "--delegated-review".into(),
            "--db".into(),
            fixture.canonical.to_str().unwrap().into(),
            "--cycle-id".into(),
            "cycle-1".into(),
            "--repo-root".into(),
            fixture.bootstrap_root.to_str().unwrap().into(),
            "--instruction-content".into(),
            "references".into(),
        ])
    })
    .unwrap();
    assert_eq!(c18_snapshot(&fixture.canonical), canonical_before);
}

#[test]
fn case15_partial_raw_effect_is_not_promoted_by_a_stored_row() {
    let directory = TestDirectory::new();
    let fixture =
        seed_stage4_recovery_fixture(&directory.0, Stage4RecoveryPhase::RuntimeBound, None);
    let body = payload();
    let (installed, input, protected) = admit(&fixture, "omission-partial", &body);
    let options = super::super::CliOptions::parse(&protected[2..]).unwrap();
    let id = options.required_non_blank("admission-id").unwrap();
    let token = options.required_non_blank("admission-token").unwrap();
    let store = BashAdmissionStore::new(&fixture.bootstrap_root, "cycle-1").unwrap();
    let admission = store.authenticate_pending(id, token).unwrap();
    store.begin_execution(id, token).unwrap();
    crate::canonical_cycle_entrypoint::omission_report::record(&admission, body).unwrap();
    store.mark_indeterminate(id).unwrap();
    assert!(
        crate::canonical_cycle_entrypoint::omission_report::replay_has_anchor(&admission).unwrap()
    );
    assert!(!store.has_conclusive_exact_intent(&admission).unwrap());
    post(&fixture, &installed, input);
    assert_eq!(case4_admission_state_count(&fixture, ".partial-or-unknown.json"), 1);
    assert_eq!(case4_admission_state_count(&fixture, ".fresh.json"), 0);
}
