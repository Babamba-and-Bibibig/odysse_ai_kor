use super::*;

#[test]
fn case22_all_unicode_and_escaped_bytes_survive_bounded_pages() {
    for original in [String::new(), "한글🙂\n\"\\\t".repeat(900), "x".repeat(40000)] {
        for budget in [256, 511, 4096] {
            let mut offset = 0;
            let mut hash: Option<String> = None;
            let mut recovered = String::new();
            loop {
                let rendered = page(&original, offset, hash.as_deref(), budget).unwrap();
                assert!(rendered.len() + 1 <= budget);
                let value: Value = serde_json::from_str(&rendered).unwrap();
                recovered.push_str(value["text"].as_str().unwrap());
                hash = Some(value["sha256"].as_str().unwrap().to_owned());
                if let Some(next) = value["next_offset"].as_u64() {
                    assert!(next as usize > offset);
                    offset = next as usize;
                } else {
                    break;
                }
            }
            assert_eq!(recovered, original);
        }
    }
    assert!(page("🙂", 1, Some("different"), 512).is_err());
    assert!(page("text", 1, None, 512).is_err());
    assert!(page("text", 0, None, 1).is_err());
    assert!(
        page("changed", 0, Some(&Sha256Digest::of_payload(b"original").to_string()), 512).is_err()
    );
}

#[test]
fn case22_selects_only_requested_fields_across_multiple_nested_documents() {
    let input = json!({"documents":[{"id":"one","value":{"metadata":{"actor":"root","exact_payload":"x".repeat(90000)}}},{"id":"two","value":{"metadata":{"actor":"worker","tool_response":"y".repeat(90000)}}}],"pointers":["/metadata/actor","/absent"]});
    let result = prepare("select", &input).unwrap();
    assert_eq!(result["documents"][0]["fields"][0]["value"], "root");
    assert_eq!(result["documents"][1]["fields"][0]["value"], "worker");
    assert_eq!(result["documents"][0]["fields"][1]["present"], false);
    assert!(serde_json::to_vec(&result).unwrap().len() < 500);
}

#[test]
fn case15_17_18_review_preserves_engine_decisions_and_exposes_missing_actual_input() {
    let original = json!({"snapshot":{"head_order":117,"head_hash":"observed"},"verification_view":{"checks":[
        {"id":"FORMAT","environment_sensitive":false,"origin":{"record_id":"direct-pass"},"changes_to_review":["question-1","code-change-2"],"reuse_blocked_by":[]},
        {"id":"RELEASE","environment_sensitive":true,"candidate":null,"reuse_blocked_by":[{"kind":"later-fail","source":{"record_id":"fail-3"}}]}
    ]},"selections":[{"id":"FORMAT","action":{"kind":"execute"},"reason":"actual root assessment","reviewed_changes":["question-1"]}]});
    let result = prepare("verification", &original).unwrap();
    assert_eq!(result["context"]["snapshot"], original["snapshot"]);
    assert_eq!(result["checks"][0]["missing_reviewed_changes"], json!(["code-change-2"]));
    assert_eq!(result["checks"][0]["proposal"], original["selections"][0]);
    assert_eq!(result["checks"][1]["observed"], original["verification_view"]["checks"][1]);
    assert_eq!(result["execution_authorized"], false);
    let mut complete = original.clone();
    complete["selections"][0]["reviewed_changes"] = json!(["question-1", "code-change-2"]);
    complete["selections"][0]["rerun_request"] =
        json!({"record_id":"actual-later-request","order":118});
    let valid = prepare("verification", &complete).unwrap();
    assert_eq!(valid["checks"][0]["missing_reviewed_changes"], json!([]));
    assert_eq!(
        valid["checks"][0]["proposal"]["rerun_request"],
        complete["selections"][0]["rerun_request"]
    );
    complete["selections"][0]["id"] = json!("not-in-this-definition");
    assert!(prepare("verification", &complete).is_err());
}

#[test]
fn case16_commands_do_not_invent_flags_or_drop_execution_conditions() {
    let input = json!({"snapshot":{"head_order":8},"stage":"Verification","argv":["/installed/ody","verification","run","--check-id","FORMAT"],"execution_environment":{"permission":"host-required"},"stdin":{"process_stdin":"empty EOF"},"exact_payload":"irrelevant large body"});
    let result = prepare("commands", &input).unwrap();
    assert_eq!(result["argv"], input["argv"]);
    assert_eq!(result["execution_environment"], input["execution_environment"]);
    assert_eq!(result["stdin"], input["stdin"]);
    assert!(result.get("exact_payload").is_none());
    let launch = json!({"operation":"LaunchDelegate","disposition":"Available",
        "launch":{"dispatch_id":"observed-dispatch","prompt_file":{"sha256":"supplied","byte_length":9000}},
        "stdin_delivery_instructions":{"payload":{"require_eof":true}},
        "return_validation_error":"actual prior failure", "completion":{"requires_actual_post":true},
        "runtime_recovery_context":{"source_record_id":"actual-source"}});
    assert_eq!(prepare("commands", &launch).unwrap(), launch);
    let args: Vec<_> = ["commands", "--input-json", "{}", "--max-bytes", "512"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert!(valid_args(&args));
    for flag in ["--output", "--input-file", "--command"] {
        let mut bad = args.clone();
        bad.extend([flag.into(), "/outside".into()]);
        assert!(!valid_args(&bad));
    }
}

#[test]
fn case21_diagnostics_preserve_actor_and_effect_without_inventing_cause() {
    let kinds = ["PreEffectRejected", "StaleHead", "DatabaseBusy", "FAIL", "proposed"];
    for kind in kinds {
        let fact = json!({"actor":"root","source":{"call_id":"real-call"},"outcome":kind,"error":"observed text","exact_payload":"unselected"});
        let result = prepare("diagnostic", &json!({"facts":[fact]})).unwrap();
        assert_eq!(result["facts"][0]["outcome"], kind);
        assert_eq!(result["facts"][0]["actor"], "root");
        assert!(result["facts"][0].get("execution_receipt").is_none());
        assert!(result["facts"][0].get("exact_payload").is_none());
        assert_eq!(result["cause"], "unassessed");
    }
}

#[test]
fn case23_patch_preparation_preserves_existing_bytes_and_normalizes_only_addition() {
    for old in ["existing", "existing\n", "existing\n\n", "existing  \nsecond\n"] {
        let out =
            prepare("case-append", &json!({"existing":old,"addition":"\nnew case  \nproof\t\n\n"}))
                .unwrap();
        let suffix = out["append_text"].as_str().unwrap();
        let expected = format!("{old}{suffix}");
        assert!(expected.starts_with(old));
        assert!(expected.ends_with("new case\nproof\n"));
        assert_eq!(out["after_sha256"], Sha256Digest::of_payload(expected.as_bytes()).to_string());
        assert!(!out["patch"].as_str().unwrap().lines().any(|l| l.starts_with('-')));
        assert_eq!(out["writes_performed"], false);
    }
    assert!(prepare("case-append", &json!({"existing":"a\r\n","addition":"b"})).is_err());
    assert!(
        prepare("case-append", &json!({"existing":"a","addition":"*** Delete File: other"}))
            .is_err()
    );
}

#[test]
fn case14_ids_alone_do_not_satisfy_actual_findings_or_command_input() {
    let mut fields = serde_json::Map::new();
    for key in [
        "attempt.stage",
        "attempt.sequence",
        "role_starter_path",
        "purpose",
        "stage_work_input",
        "expected_output",
        "approved_scope",
        "architecture_constraints",
        "cautions",
        "success_criteria",
        "stop_criteria",
    ] {
        fields.insert(key.into(), json!("actual supplied field"));
    }
    fields.insert("attempt.stage".into(), json!("6"));
    let mut input = json!({"fields":fields,"evidence":[{"source":"finding-id-only"}]});
    let out = prepare("delegation", &input).unwrap();
    assert_eq!(out["missing"].as_array().unwrap().len(), 2);
    input["evidence"] = json!([{"source":{"record_id":"actual-return","sha256":"observed"},"text":"actual finding and its code basis"}]);
    input["code_evidence_read_argv"] =
        json!(["/installed/ody", "code-evidence", "read", "--record-id", "actual-code"]);
    let out = prepare("delegation", &input).unwrap();
    assert_eq!(out["missing"], json!([]));
    assert_eq!(out["fields"], input["fields"]);
    assert_eq!(out["evidence"], input["evidence"]);
}

#[test]
fn case22_standard_input_is_explicit_and_exclusive() {
    let args: Vec<_> = ["page", "--input-stdin", "true", "--max-bytes", "4096"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert!(valid_args(&args));
    let mut both = args.clone();
    both.extend(["--input-json".into(), "{}".into()]);
    assert!(!valid_args(&both));
    let mut invalid = args;
    invalid[2] = "false".into();
    assert!(!valid_args(&invalid));
}

#[test]
#[ignore = "requires the original injection and accepted-return fixtures"]
fn case14_original_prompt_fields_keep_exact_text_and_resolve_the_typed_correction_source() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use ody_domain::canonical_delegation::read_delegated_prompt_fields;
    let injections: Vec<Value> = serde_json::from_slice(
        &std::fs::read(std::env::var("ODY_CASE14_PROMPTS").unwrap()).unwrap(),
    )
    .unwrap();
    let returns: Vec<Value> = serde_json::from_slice(
        &std::fs::read(std::env::var("ODY_CASE14_RETURNS").unwrap()).unwrap(),
    )
    .unwrap();
    let mut corrections = 0;
    let mut definitions = 0;
    let mut inspected = 0;
    for fixture in injections {
        // Read-only observed prompt bytes, not reconstructed cycle authority.
        let bytes = STANDARD.decode(fixture["prompt_base64"].as_str().unwrap()).unwrap();
        assert_eq!(Sha256Digest::of_payload(&bytes).to_string(), fixture["prompt_sha256"]);
        let fields: serde_json::Map<String, Value> = read_delegated_prompt_fields(&bytes)
            .unwrap()
            .into_iter()
            .map(|(name, value)| (name.to_owned(), json!(value)))
            .collect();
        let original = json!(fields);
        let mut input = json!({"fields":original});
        if input["fields"]["attempt.stage"] == "7" {
            let work = ody_application::services::stage_report_evidence_decoder::decode_stage7_work_input_v1(
                input["fields"]["stage_work_input"].as_str().unwrap()).unwrap();
            let id = work.correction_source().return_record_id();
            let evidence = returns.iter().find(|value| value["source"]["record_id"] == id).unwrap();
            assert_eq!(
                evidence["source"]["sha256"],
                Sha256Digest::of_payload(evidence["text"].as_str().unwrap().as_bytes()).to_string()
            );
            let argv = json!([
                "/installed/ody",
                "code-evidence",
                "read",
                "--record-id",
                "<actual binding>"
            ]);
            input["fields"]["cautions"] = json!(format!(
                "{}; code_evidence_read_argv={argv}; correction_evidence={evidence}; read the exact source",
                input["fields"]["cautions"].as_str().unwrap()
            ));
            let prepared = prepare("delegation", &input).unwrap();
            assert_eq!(prepared["evidence"], json!([evidence]));
            assert_eq!(prepared["code_evidence_read_argv"], argv);
            assert_eq!(prepared["missing"], json!([]));
            assert_eq!(prepared["fields"]["stage_work_input"], original["stage_work_input"]);
            corrections += 1;
        } else {
            let prepared = prepare("delegation", &input).unwrap();
            assert_eq!(prepared["fields"], original);
            if original["attempt.stage"] != "6" {
                assert_eq!(prepared["missing"], json!([]));
            }
            if original["attempt.stage"] == "8" {
                let work = original["stage_work_input"].as_str().unwrap();
                let plan: Value = serde_json::from_str(work).unwrap();
                let definition = plan["managed"]["definition"].clone();
                let selected = prepare("definition", &json!({"definition":definition})).unwrap();
                assert_eq!(selected["definition"], definition);
                assert_eq!(selected["execution_authorized"], false);
                // Definition inspection grants no canonical authority. A bound review
                // still rejects a missing approved cycle for valid observed inputs.
                assert!(
                    ody_application::services::selective_verification::managed::review(work, &[])
                        .is_err()
                );
                let mut invalid = definition;
                invalid["frozen"] = json!({});
                assert!(prepare("definition", &json!({"definition":invalid})).is_err());
                definitions += 1;
            }
        }
        inspected += 1;
    }
    assert_eq!(inspected, 11);
    assert!(corrections > 0);
    assert!(definitions > 0);
    println!(
        "case14 original_prompts={inspected} typed_correction_sources={corrections} managed_definitions={definitions}"
    );
}
