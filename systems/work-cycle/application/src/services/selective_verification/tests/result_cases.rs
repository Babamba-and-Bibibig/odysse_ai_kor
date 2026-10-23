use super::*;

fn observations(work: Option<&Work>, states: &[&str], executed: &[&str]) -> Value {
    let mut value = json!({"schema":result::INPUT_SCHEMA,"scope":"actual checks","limitations":"no external checks",
        "checks":states.iter().enumerate().map(|(i,state)|json!({"id":format!("C{:02}",i+1),"state":state,
            "name":"requirement","method":"observed command","actual_result":format!("actual {state}")})).collect::<Vec<_>>(),
        "artifacts":[]});
    if let Some(work) = work {
        value["verification"] = json!({"frozen_before":work.frozen_inputs,"frozen_after":work.frozen_inputs,"executed":executed});
    }
    value
}

fn add_owner(
    records: &mut Vec<StoredCanonicalSource>,
    injection: &CompleteDelegatedInjection,
) -> StoredCanonicalSource {
    push(
        records,
        "assembly-injection",
        CanonicalSourceKind::InjectionBundle,
        injection.encode(),
        vec!["approval".into()],
    );
    records.last().unwrap().clone()
}

fn assemble(
    owner: &StoredCanonicalSource,
    records: &[StoredCanonicalSource],
    value: &Value,
) -> Result<String> {
    result::assemble(owner, records, &value.to_string(), |_| Err("unexpected artifact read".into()))
}

#[test]
fn case5_typed_assembly_rejects_malformed_missing_and_duplicate_observations() {
    let mut records = foundation();
    let (work, injection) = prepared(&request(2), &records);
    let owner = add_owner(&mut records, &injection);
    let input = observations(Some(&work), &["PASS", "UNRUN"], &["C01"]);
    let result = assemble(&owner, &records, &input).unwrap();
    let matrix = validate_return_with_records(&injection, result.as_bytes(), &records).unwrap();
    assert_eq!(matrix.rows()[1].state(), Stage8CheckState::Unrun);
    for (pointer, bad) in [
        ("/scope", json!(["wrong type"])),
        ("/limitations", json!(null)),
        ("/checks/0/name", json!([])),
        ("/checks/0/state", json!("SUCCESS")),
        ("/checks/0/id", json!("C01\nCHECK")),
        ("/checks/1/id", json!("C01")),
        ("/checks/1/id", json!("not-required")),
        ("/checks", json!([])),
        ("/verification", json!(null)),
        ("/verification/frozen_after/0/sha256", json!("0".repeat(64))),
        ("/verification/executed", json!(["C02"])),
    ] {
        let mut invalid = input.clone();
        *invalid.pointer_mut(pointer).unwrap() = bad;
        assert!(assemble(&owner, &records, &invalid).is_err(), "{invalid}");
    }
    let mut missing = input.clone();
    missing["checks"].as_array_mut().unwrap().pop();
    assert!(assemble(&owner, &records, &missing).is_err());
    let duplicate_field =
        input.to_string().replacen("\"scope\":", "\"scope\":\"duplicate\",\"scope\":", 1);
    assert!(result::assemble(&owner, &records, &duplicate_field, |_| unreachable!()).is_err());
    let mut supplied_basis = input.clone();
    supplied_basis["checks"][0]["basis"] = json!({"kind":"adopted"});
    assert!(assemble(&owner, &records, &supplied_basis).is_err());
}

#[test]
fn case5_preserves_direct_adoption_sources_and_observed_execution() {
    let (mut records, mut next, source) = baseline(2);
    next.checks[1].action = Action::Undetermined;
    let (work, injection) = prepared(&next, &records);
    let owner = add_owner(&mut records, &injection);
    let input = observations(Some(&work), &["PASS", "UNRUN"], &[]);
    let result = assemble(&owner, &records, &input).unwrap();
    let matrix = validate_return_with_records(&injection, result.as_bytes(), &records).unwrap();
    let detail: Value = serde_json::from_slice(matrix.detailed_raw_evidence()).unwrap();
    assert_eq!(detail["checks"][0]["basis"], json!({"kind":"adopted","source":source}));
    assert_eq!(detail["verification"]["executed"], json!([]));
    let mut invented = input;
    invented["checks"][1]["state"] = json!("PASS");
    assert!(assemble(&owner, &records, &invented).is_err());
}

#[test]
fn case5_format_correction_preserves_fail_unrun_and_all_original_records() {
    let mut records = foundation();
    let (work, injection) = prepared(&request(2), &records);
    let owner = add_owner(&mut records, &injection);
    let original = payload(&work, &injection, &["FAIL", "UNRUN"], &["C01"]);
    push(
        &mut records,
        "actual-failure",
        CanonicalSourceKind::AgentReturn,
        original.clone().into_bytes(),
        vec![owner.source().record_id().into(), "binding".into()],
    );
    push_followup_return(
        &mut records,
        "clarification",
        owner.source().record_id(),
        "actual-failure",
        original.replace("required checks", "clarified").into_bytes(),
    );
    let before = records.clone();
    let input = observations(Some(&work), &["FAIL", "UNRUN"], &["C01"]);
    assert!(assemble(&owner, &records, &input).is_ok());
    for (states, executed) in [
        (vec!["PASS", "FAIL"], vec!["C01", "C02"]),
        (vec!["UNRUN", "UNRUN"], vec![]),
        (vec!["PASS", "PASS"], vec!["C01", "C02"]),
        (vec!["FAIL", "PASS"], vec!["C01", "C02"]),
    ] {
        assert!(
            assemble(&owner, &records, &observations(Some(&work), &states, &executed)).is_err()
        );
    }
    assert_eq!(records, before);
}

#[test]
fn case5_legacy_artifacts_resolve_exact_paths_and_cannot_rewrite_retained_bytes() {
    let mut records = foundation();
    let injection =
        injection(&json!({"verification_evidence_files":["execution/log"]}).to_string(), false);
    let owner = add_owner(&mut records, &injection);
    let mut input = observations(None, &["FAIL"], &[]);
    input["artifacts"] = json!(["execution/log"]);
    let path = format!(
        ".xavi/validation/cycle/stage8-attempt{}/execution/log",
        injection.attempt().sequence()
    );
    let digest = Sha256Digest::of_payload(b"actual\r\nraw\0bytes").to_string();
    let text = result::assemble(&owner, &records, &input.to_string(), |p| {
        assert_eq!(p, path);
        Ok(digest.clone())
    })
    .unwrap();
    let matrix = validate_return(&injection, text.as_bytes()).unwrap();
    let details: Value = serde_json::from_slice(matrix.detailed_raw_evidence()).unwrap();
    assert_eq!(details["artifacts"], json!([{"path":path,"sha256":digest}]));
    push(
        &mut records,
        "original",
        CanonicalSourceKind::AgentReturn,
        text.clone().into_bytes(),
        vec![owner.source().record_id().into(), "binding".into()],
    );
    input["artifacts"] = json!([path]);
    assert_eq!(
        result::assemble(&owner, &records, &input.to_string(), |_| Ok(digest.clone())).unwrap(),
        text
    );
    assert!(
        result::assemble(&owner, &records, &input.to_string(), |_| Ok("1".repeat(64))).is_err()
    );
    for paths in [
        json!(["../execution/log"]),
        json!(["execution/log", path]),
        json!(["log"]),
        json!([".xavi/validation/other/stage8-attempt1/execution/log"]),
        json!([{"path":path,"sha256":digest}]),
    ] {
        input["artifacts"] = paths;
        assert!(
            result::assemble(&owner, &records, &input.to_string(), |_| Ok(digest.clone())).is_err()
        );
    }
    input["artifacts"] = json!([path]);
    input["checks"][0]["state"] = json!("PASS");
    assert!(
        result::assemble(&owner, &records, &input.to_string(), |_| Ok(digest.clone())).is_err()
    );
    // Existing legacy decoding remains unchanged, including historical untyped detail bytes.
    let legacy = format!(
        "{}\nXAVI_STAGE8_CHECK_MATRIX_V1\nCHECK\tC01\tFAIL\nXAVI_STAGE8_CHECK_MATRIX_END_V1\nhistorical prose",
        injection.delegated_return_correlation_line()
    );
    assert!(validate_return(&injection, legacy.as_bytes()).is_ok());
}
