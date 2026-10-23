//! Pure selection/replay cases. Actual capture and atomic process starts have adapter fixtures.
use super::*;
use managed::execution::{self, Event};
use ody_domain::canonical_evidence::PersistedControlKind;

fn managed_request(count: usize) -> Work {
    let file = json!({"id":"implementation","source":{"kind":"file","path":"checks","allow_missing":false}});
    let checks=(1..=count).map(|n|json!({"id":format!("C{n:02}"),"acceptance":format!("requirement {n}"),"dependencies":[file],
        "command":{"program":"/bin/sh","args":["checks",format!("C{n:02}")],"cwd":".","environment":{}},"environment_sensitive":false})).collect::<Vec<_>>();
    let raw = json!({"schema":managed::REQUEST_SCHEMA,"current_task":"required checks","change_summary":"current inputs reviewed",
        "definition":{"version":1,"frozen":{"source":[{"id":"whole","source":{"kind":"tree","path":".","exclude":[]}}],"envelope":[file],"binary":[file]},"checks":checks},
        "selections":(1..=count).map(|n|json!({"id":format!("C{n:02}"),"action":{"kind":"execute"},"reason":"initial inputs","reviewed_changes":[]})).collect::<Vec<_>>(),
        "execution_order":(1..=count).map(|n|format!("C{n:02}")).collect::<Vec<_>>()});
    let snapshot = managed::Snapshot {
        frozen: request(count).frozen_inputs,
        checks: (1..=count)
            .map(|n| {
                (
                    format!("C{n:02}"),
                    vec![
                        input("dependency:implementation", &format!("check{n}")),
                        input("command", "literal command"),
                        input("executable", "actual tool"),
                    ],
                )
            })
            .collect(),
    };
    decode(&managed::capture_request(&raw.to_string(), snapshot).unwrap()).unwrap().unwrap()
}

#[test]
fn case5_supplied_observations_cannot_replace_v2_receipts() {
    let mut records = foundation();
    let (_, injection) = prepared(&managed_request(1), &records);
    push(&mut records, "managed-injection", CanonicalSourceKind::InjectionBundle, injection.encode(), vec!["approval".into()]);
    let owner = records.last().unwrap();
    let error = result::assemble(owner, &records, "{}", |_| unreachable!()).unwrap_err();
    assert!(error.contains("실제 관리형 실행 영수증"), "{error}");
}

fn receipt(
    records: &mut Vec<StoredCanonicalSource>,
    injection: &CompleteDelegatedInjection,
    check: &str,
    event: Event,
) {
    receipt_for(records, injection, "injection-1", check, event);
}

fn receipt_for(
    records: &mut Vec<StoredCanonicalSource>,
    injection: &CompleteDelegatedInjection,
    owner: &str,
    check: &str,
    event: Event,
) {
    let run = execution::run_id(injection, check);
    let event_value = serde_json::to_value(&event).unwrap();
    let id = format!("{run}:{}", event_value["kind"].as_str().unwrap());
    let payload = serde_json::to_vec(&json!({"schema":"ody.verification-run.v1","run_id":run,
        "injection_record_id":owner,"binding_record_id":"binding","check_id":check,"event":event}))
    .unwrap();
    push(
        records,
        &id,
        CanonicalSourceKind::RuntimeBoundary,
        payload,
        vec![owner.into(), "binding".into()],
    );
    let old = records.pop().unwrap();
    let projection = crate::services::code_change_evidence::projection(old.source().payload());
    records.push(StoredCanonicalSource::new(
        old.order(),
        old.source().clone(),
        old.before_state(),
        old.after_state(),
        Some(
            PersistedCycleAction::control(
                state(),
                PersistedControlKind::VerificationExecution,
                projection,
            )
            .unwrap(),
        ),
    ));
}

fn baseline(count: usize) -> (Vec<StoredCanonicalSource>, Work, SourceRef) {
    let mut records = foundation();
    let (work, injection) = prepared(&managed_request(count), &records);
    push(
        &mut records,
        "injection-1",
        CanonicalSourceKind::InjectionBundle,
        injection.encode(),
        vec!["approval".into()],
    );
    for check in &work.checks {
        let paths = execution::output_names(&check.id);
        receipt(
            &mut records,
            &injection,
            &check.id,
            Event::Finished {
                pid: 7,
                exit_code: Some(0),
                after: Some(work.managed.as_ref().unwrap().snapshot.clone()),
                artifacts: paths
                    .into_iter()
                    .map(|name| execution::Artifact {
                        path: format!(
                            ".xavi/validation/cycle/stage8-attempt{}/{name}",
                            injection.attempt().sequence()
                        ),
                        sha256: "a".repeat(64),
                    })
                    .collect(),
                error: None,
            },
        );
    }
    receipt(
        &mut records,
        &injection,
        execution::RESULT_CHECK,
        Event::Sealed { after: work.managed.as_ref().unwrap().snapshot.clone() },
    );
    let payload =
        managed::result(&injection, &records, "required checks", "fixture scope").unwrap();
    push(
        &mut records,
        "return-1",
        CanonicalSourceKind::AgentReturn,
        payload.into_bytes(),
        vec!["injection-1".into(), "binding".into()],
    );
    let origin = SourceRef::of(records.last().unwrap());
    (records, managed_request(count), origin)
}

#[test]
fn managed_reusable_pass_blocks_execute_and_keeps_all_direct_origins_visible() {
    let (mut records, mut work, origin) = baseline(2);
    assert!(validate_selection(&work, &records).unwrap_err().contains("재사용 가능한 PASS"));
    let review = managed::review(&serde_json::to_string(&work).unwrap(), &records).unwrap();
    assert_eq!(review["checks"][0]["candidate"]["record_id"], "return-1");
    // A more recent unrelated observation is not the candidate universe.
    push(
        &mut records,
        "other-observation",
        CanonicalSourceKind::RuntimeBoundary,
        b"unrelated".to_vec(),
        vec![],
    );
    assert!(validate_selection(&work, &records).unwrap_err().contains("재사용 가능한 PASS"));
    work.execution_order.clear();
    for check in &mut work.checks {
        check.action = Action::Adopt { source: origin.clone() };
        check.reason = "reviewed unchanged dependencies".into();
    }
    assert!(validate_selection(&work, &records).is_ok());
    let old = injection(&serde_json::to_string(&work).unwrap(), true);
    assert!(managed::allow_start(&old, &records, "C01").is_err());
}

#[test]
fn managed_changed_dependency_runs_only_affected_check_and_old_hashes_cannot_certify_pass() {
    let (records, mut work, origin) = baseline(2);
    let changed = input("dependency:implementation", "changed implementation");
    work.checks[0].inputs[0] = changed.clone();
    work.managed.as_mut().unwrap().snapshot.checks.get_mut("C01").unwrap()[0] = changed;
    work.checks[1].action = Action::Adopt { source: origin };
    work.execution_order = vec!["C01".into()];
    assert!(validate_selection(&work, &records).is_ok());
    let (legacy, _, reference) = super::baseline(2);
    work.checks[0].action = Action::Adopt { source: reference.clone() };
    work.checks[1].action = Action::Adopt { source: reference };
    work.execution_order.clear();
    assert!(validate_selection(&work, &legacy).is_err());
}

#[test]
fn managed_definition_and_selected_policy_cannot_be_downgraded() {
    let (records, mut work, _) = baseline(2);
    work.managed.as_mut().unwrap().definition.checks[0].dependencies[0].source =
        managed::InputSource::Section {
            path: "checks".into(),
            begin: "begin".into(),
            end: "end".into(),
        };
    assert!(validate_selection(&work, &records).unwrap_err().contains("정의가 다음 근거로 고정되었습니다"));
    for raw in
        ["plain work", "{\"schema\":\"unrelated\"}", &serde_json::to_string(&request(2)).unwrap()]
    {
        assert!(preflight(raw, &records).is_err());
    }
    assert!(preflight("legacy work", &foundation()).is_ok());
}

#[test]
fn managed_environment_sensitive_requires_current_execution_and_later_failure_vetoes_pass() {
    let (mut records, mut work, origin) = baseline(1);
    // Verify external-state policy on a consistently declared original environment-sensitive plan.
    let mut fresh = managed_request(1);
    fresh.checks[0].environment_sensitive = true;
    fresh.managed.as_mut().unwrap().definition.checks[0].environment_sensitive = true;
    assert!(validate_selection(&fresh, &foundation()).is_ok());
    work.execution_order.clear();
    work.checks[0].action = Action::Adopt { source: origin };
    let original = return_injection(&records, records.last().unwrap()).unwrap();
    let original_work = plan(&original).unwrap().unwrap();
    push_followup_return(
        &mut records,
        "later-fail",
        "injection-1",
        "return-1",
        payload(&original_work, &original, &["FAIL"], &["C01"]).into_bytes(),
    );
    assert!(validate_selection(&work, &records).is_err());
    work.checks[0].action = Action::Execute;
    work.execution_order = vec!["C01".into()];
    assert!(validate_selection(&work, &records).is_ok());
}

#[test]
fn managed_matrix_cannot_forge_receipts_or_whole_input_observation() {
    let (records, _, _) = baseline(1);
    let original = return_injection(&records, records.last().unwrap()).unwrap();
    let raw = records.last().unwrap().source().payload();
    let no_execution =
        records.iter().filter(|r| !execution::is_record(r)).cloned().collect::<Vec<_>>();
    assert!(validate_return_with_records(&original, raw, &no_execution).is_err());
    let no_seal = records
        .iter()
        .filter(|r| {
            !execution::is_record(r)
                || !matches!(execution::decode(r).unwrap().event, Event::Sealed { .. })
        })
        .cloned()
        .collect::<Vec<_>>();
    assert!(validate_return_with_records(&original, raw, &no_seal).is_err());
    let forged = String::from_utf8(raw.to_vec()).unwrap().replace(&"a".repeat(64), &"b".repeat(64));
    assert!(validate_return_with_records(&original, forged.as_bytes(), &records).is_err());
}

fn user_request(records: &mut Vec<StoredCanonicalSource>) -> SourceRef {
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "user-rerun".into(),
            cycle_id: "cycle".into(),
            source_ref: "actual-user-request".into(),
            stage: CanonicalStage::Verification,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: "now".into(),
            runtime: records[0].source().runtime().clone(),
            related_source_record_ids: vec![],
        },
        b"Run C01 and C02 again once".to_vec(),
    )
    .unwrap();
    let state = CycleStateFingerprint::of(state());
    records.push(StoredCanonicalSource::new(
        NonZeroU64::new(records.len() as u64 + 1).unwrap(),
        source,
        state,
        state,
        None,
    ));
    SourceRef::of(records.last().unwrap())
}

fn force(work: &Work, reference: &SourceRef) -> Work {
    let mut value = serde_json::to_value(work).unwrap();
    value["managed"]["rerun_requests"] = json!({"C01":reference,"C02":reference});
    serde_json::from_value(value).unwrap()
}

#[test]
fn managed_explicit_user_rerun_is_scoped_consumed_once_and_does_not_block_next_check() {
    let (mut records, work, _) = baseline(2);
    let reference = user_request(&mut records);
    let forced = force(&work, &reference);
    assert!(validate_selection(&forced, &records).is_ok());
    let mut forged = serde_json::to_value(&forced).unwrap();
    forged["managed"]["rerun_requests"]["C01"]["payload_sha256"] = json!("f".repeat(64));
    assert!(validate_selection(&serde_json::from_value(forged).unwrap(), &records).is_err());

    let mut records = foundation();
    let reference = user_request(&mut records);
    let (work, injection) = prepared(&force(&managed_request(2), &reference), &records);
    push(
        &mut records,
        "injection-1",
        CanonicalSourceKind::InjectionBundle,
        injection.encode(),
        vec!["approval".into()],
    );
    let snapshot = work.managed.as_ref().unwrap().snapshot.clone();
    receipt(&mut records, &injection, "C01", Event::Reserved { before: snapshot.clone() });
    receipt(
        &mut records,
        &injection,
        "C01",
        Event::Finished {
            pid: 7,
            exit_code: Some(0),
            after: Some(snapshot),
            artifacts: vec![],
            error: None,
        },
    );
    assert!(validate_selection(&work, &records).unwrap_err().contains("이미 소비"));
    assert!(managed::allow_start(&injection, &records, "C02").is_ok());
}

#[test]
fn managed_confirmed_non_start_retains_the_original_user_authorization() {
    let mut records = foundation();
    let reference = user_request(&mut records);
    let (work, injection) = prepared(&force(&managed_request(2), &reference), &records);
    push(
        &mut records,
        "injection-1",
        CanonicalSourceKind::InjectionBundle,
        injection.encode(),
        vec!["approval".into()],
    );
    receipt(
        &mut records,
        &injection,
        "C01",
        Event::Reserved { before: work.managed.as_ref().unwrap().snapshot.clone() },
    );
    assert!(validate_selection(&work, &records).is_err());
    receipt(
        &mut records,
        &injection,
        "C01",
        Event::NotStarted { error: "actual spawn was never called".into() },
    );
    assert!(validate_selection(&work, &records).is_ok());
    // The same-attempt runner still returns NotStarted rather than creating a second claim.
    assert!(matches!(
        execution::status(&records, &execution::run_id(&injection, "C01")).unwrap().unwrap().event,
        Event::NotStarted { .. }
    ));
}

#[test]
fn managed_failed_process_without_worker_return_vetoes_old_pass_after_input_a_b_a() {
    let (mut records, mut current, origin) = baseline(1);
    let mut changed = managed_request(1);
    let bytes = input("dependency:implementation", "different input B");
    changed.checks[0].inputs[0] = bytes.clone();
    changed.managed.as_mut().unwrap().snapshot.checks.get_mut("C01").unwrap()[0] = bytes;
    let next = state()
        .apply_judgment(J::RetryTest, "new verification", N::RetryCurrent)
        .unwrap()
        .next_state();
    let text = prepare(
        &serde_json::to_string(&changed).unwrap(),
        &records,
        DelegatedAttempt::from_active(next).unwrap(),
        "session",
        "turn",
    )
    .unwrap();
    let later = injection_at(next, &text, true);
    let changed = decode(&text).unwrap().unwrap();
    push(
        &mut records,
        "injection-2",
        CanonicalSourceKind::InjectionBundle,
        later.encode(),
        vec!["approval".into()],
    );
    receipt_for(
        &mut records,
        &later,
        "injection-2",
        "C01",
        Event::Finished {
            pid: 8,
            exit_code: Some(7),
            after: Some(changed.managed.unwrap().snapshot),
            artifacts: vec![],
            error: None,
        },
    );
    // No second AgentReturn exists. Restoring A must not hide the observed failure under B.
    current.execution_order.clear();
    current.checks[0].action = Action::Adopt { source: origin };
    assert!(validate_selection(&current, &records).unwrap_err().contains("이후 실제 실행"));
    current.checks[0].action = Action::Execute;
    current.execution_order = vec!["C01".into()];
    assert!(validate_selection(&current, &records).is_ok());
}
