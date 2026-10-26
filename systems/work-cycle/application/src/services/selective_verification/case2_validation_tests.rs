//! New Case2 checks derived from the immutable-prefix and receipt contracts (2026-10-24).
//! These are direct application-boundary inputs, not an executable simulated job cycle.
use super::*;
use crate::services::delegated_lifecycle_service::DelegatedValidationMemoFrame;
use managed::execution::{self, Event};
use ody_domain::canonical_cycle::{CycleState, JudgmentKind, NextDecision, WaitReason};
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjectionInput, ReportInjectionContract,
    STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT,
};
use ody_domain::canonical_evidence::{
    CanonicalSourceEnvelope, CanonicalSourceInput, CycleStateFingerprint, PersistedControlKind,
    ProvenanceRef, RuntimeProvenance, Sha256Digest,
};
use std::{cell::Cell, num::NonZeroU64, time::Instant};

thread_local! { static COUNTS: Cell<[usize; 3]> = const { Cell::new([0; 3]) }; }
fn count(slot: usize) {
    COUNTS.with(|c| {
        let mut v = c.get();
        v[slot] += 1;
        c.set(v);
    });
}
pub(crate) fn count_plan() {
    count(0);
}
pub(crate) fn count_receipt() {
    count(1);
}
pub(crate) fn count_validation() {
    count(2);
}

pub(crate) fn verification_state() -> CycleState {
    use CanonicalStage::*;
    let mut state = CycleState::start();
    for (judgment, next) in [
        (JudgmentKind::RequestAccepted, NextDecision::Enter(OrchestraPlan)),
        (
            JudgmentKind::PlanReadyForApproval,
            NextDecision::Wait { reason: WaitReason::UserApproval, resume_at: UserApproval },
        ),
    ] {
        state = state.apply_judgment(judgment, "Case2 boundary input", next).unwrap().next_state();
    }
    state = state.resume_wait(WaitReason::UserApproval).unwrap();
    for (judgment, stage) in [
        (JudgmentKind::Approved, ImplementationPlanning),
        (JudgmentKind::AcceptedForCodegen, Implementation),
        (JudgmentKind::AcceptedForReview, Review),
        (JudgmentKind::AcceptedFixList, Correction),
        (JudgmentKind::AcceptedForTest, Verification),
    ] {
        state = state
            .apply_judgment(judgment, "Case2 boundary input", NextDecision::Enter(stage))
            .unwrap()
            .next_state();
    }
    state
}

pub(crate) fn row(
    order: usize,
    id: &str,
    kind: CanonicalSourceKind,
    payload: Vec<u8>,
    related: Vec<String>,
    receipt: bool,
) -> StoredCanonicalSource {
    let known = |v: &str| ProvenanceRef::known("case2-produced-input", v).unwrap();
    let worker = receipt
        || kind == CanonicalSourceKind::AgentReturn
        || kind == CanonicalSourceKind::RuntimeIdentityBinding;
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.into(),
            cycle_id: "case2-validation-20261024".into(),
            source_ref: if receipt {
                format!("program-verification:{id}")
            } else {
                format!("case2:{id}")
            },
            stage: CanonicalStage::Verification,
            role: if worker { CanonicalRole::Test } else { CanonicalRole::Orchestra },
            kind,
            captured_at: "unix-nanos:1".into(),
            runtime: RuntimeProvenance::new(
                known("case2-session"),
                known("case2-turn"),
                known(if worker { "case2-worker" } else { "case2-root" }),
                ProvenanceRef::Unavailable,
                if worker { known("case2-root") } else { ProvenanceRef::NotApplicable },
            ),
            related_source_record_ids: related,
        },
        payload,
    )
    .unwrap();
    let state = verification_state();
    let action = receipt.then(|| {
        PersistedCycleAction::control(
            state,
            PersistedControlKind::VerificationExecution,
            crate::services::code_change_evidence::projection(source.payload()),
        )
        .unwrap()
    });
    StoredCanonicalSource::new(
        NonZeroU64::new(order as u64).unwrap(),
        source,
        CycleStateFingerprint::of(state),
        CycleStateFingerprint::of(state),
        action,
    )
}

fn digest(key: &str) -> Input {
    Input { key: key.into(), sha256: Sha256Digest::of_payload(key.as_bytes()).to_string() }
}

pub(crate) struct Sample {
    pub(crate) rows: Vec<StoredCanonicalSource>,
    pub(crate) instruction: CompleteDelegatedInjection,
    pub(crate) snapshot: managed::Snapshot,
    pub(crate) result: Vec<u8>,
}

pub(crate) fn sample() -> Sample {
    let mut rows = vec![
        row(
            1,
            "plan",
            CanonicalSourceKind::OrchestraPlan,
            b"Case2 preservation contract".to_vec(),
            vec![],
            false,
        ),
        row(
            2,
            "approval",
            CanonicalSourceKind::UserApproval,
            b"check the approved Case2 scope".to_vec(),
            vec!["plan".into()],
            false,
        ),
    ];
    let dependencies = (0..24)
        .map(|i| managed::Dependency {
            id: format!("dependency-{i}"),
            source: managed::InputSource::File {
                path: format!("inputs/{i}.txt"),
                allow_missing: false,
            },
        })
        .collect::<Vec<_>>();
    let command = managed::Command {
        program: "/usr/bin/true".into(),
        args: vec![],
        cwd: ".".into(),
        environment: BTreeMap::new(),
        argument_bindings: BTreeMap::new(),
    };
    let ids = (0..19).map(|i| format!("CHECK-{i:02}")).collect::<Vec<_>>();
    let definition = managed::Definition {
        version: 2,
        frozen: ["source", "envelope", "binary"]
            .into_iter()
            .map(|key| {
                (
                    key.into(),
                    vec![managed::Dependency {
                        id: key.into(),
                        source: managed::InputSource::Tree {
                            path: ".".into(),
                            exclude: vec!["output".into()],
                        },
                    }],
                )
            })
            .collect(),
        checks: ids
            .iter()
            .map(|id| managed::CheckDefinition {
                id: id.clone(),
                acceptance: format!("{id}: preserve actual receipt, order and frozen input"),
                dependencies: dependencies.clone(),
                command: command.clone(),
                environment_sensitive: false,
            })
            .collect(),
    };
    let snapshot = managed::Snapshot {
        frozen: ["source", "envelope", "binary"].map(digest).to_vec(),
        checks: ids
            .iter()
            .map(|id| {
                (
                    id.clone(),
                    dependencies
                        .iter()
                        .map(|d| digest(&format!("dependency:{}", d.id)))
                        .chain([digest("command"), digest("executable")])
                        .collect(),
                )
            })
            .collect(),
    };
    let request = json!({"schema":managed::REQUEST_SCHEMA,"current_task":"Case2 CPU and integrity checks",
        "change_summary":"Fresh producer-derived input; no product command is executed", "definition":definition,
        "selections":ids.iter().map(|id|json!({"id":id,"action":{"kind":"execute"},
            "reason":"new required observation", "reviewed_changes":[]})).collect::<Vec<_>>(), "execution_order":ids});
    let captured = managed::capture_request(&request.to_string(), snapshot.clone()).unwrap();
    let state = verification_state();
    let prepared = prepare(
        &captured,
        &rows,
        DelegatedAttempt::from_active(state).unwrap(),
        "case2-session",
        "case2-turn",
    )
    .unwrap();
    let instruction = CompleteDelegatedInjection::new_with_return_correlation(
        state,
        CompleteDelegatedInjectionInput {
            cycle_id: "case2-validation-20261024".into(),
            dispatch_id: "case2-dispatch".into(),
            target_role: CanonicalRole::Test,
            logical_agent_id: "case2-worker".into(),
            expected_logical_parent_id: "case2-root".into(),
            expected_runtime_session_id: "case2-session".into(),
            expected_runtime_turn_id: "case2-turn".into(),
            purpose: "Check immutable input reuse".into(),
            relevant_context: "Case2 2026-10-24".into(),
            work_information: "Only direct application boundaries; no subprocess".repeat(300),
            expected_output: STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT.into(),
            approved_scope: "Case2".into(),
            approval_evidence_record_id: "approval".into(),
            orchestra_plan: "Case2 preservation contract".into(),
            orchestra_plan_revision: "case2-r1".into(),
            orchestra_plan_record_id: "plan".into(),
            stage_work_input: prepared,
            architecture_constraints: "Keep application authority and database ownership".into(),
            existing_structure_constraints: "Preserve exact stored facts".into(),
            cautions: "No product process".into(),
            key_information: "Receipt order is authoritative".into(),
            previous_judgment_record_id: "test-judgment".into(),
            previous_next_decision: NextDecision::Enter(CanonicalStage::Verification),
            report_contract: ReportInjectionContract::NotApplicable,
            success_criteria: "Twelve observed PASS and seven UNRUN".into(),
            stop_criteria: "Preserve invalid input rejection".into(),
        },
    )
    .unwrap();
    validate_injection(&instruction, &rows).unwrap();
    rows.push(row(
        3,
        "instruction",
        CanonicalSourceKind::InjectionBundle,
        instruction.encode(),
        vec!["approval".into()],
        false,
    ));
    rows.push(row(
        4,
        "worker",
        CanonicalSourceKind::RuntimeIdentityBinding,
        b"unit boundary actor".to_vec(),
        vec!["instruction".into()],
        false,
    ));
    for id in ids.iter().take(12) {
        for (suffix, event) in [
            ("reserved", json!({"kind":"reserved","before":snapshot})),
            ("started", json!({"kind":"started","pid":1234})),
            (
                "finished",
                json!({"kind":"finished","pid":1234,"exit_code":0,"after":snapshot,
                "artifacts":execution::output_names(id).map(|name|json!({
                    "path":format!(".xavi/validation/{}/stage8-attempt{}/{name}",instruction.cycle_id(),instruction.attempt().sequence()),
                    "sha256":Sha256Digest::of_payload(name.as_bytes()).to_string()})),"error":null}),
            ),
        ] {
            add_receipt(&mut rows, &instruction, id, suffix, event);
        }
    }
    add_receipt(
        &mut rows,
        &instruction,
        execution::RESULT_CHECK,
        "sealed",
        json!({"kind":"sealed","after":snapshot}),
    );
    let result = managed::result(
        &instruction,
        &rows,
        "Twelve actual unit observations",
        "No live execution is claimed",
    )
    .unwrap()
    .into_bytes();
    rows.push(row(
        rows.len() + 1,
        "return",
        CanonicalSourceKind::AgentReturn,
        result.clone(),
        vec!["instruction".into(), "worker".into()],
        false,
    ));
    Sample { rows, instruction, snapshot, result }
}

fn add_receipt(
    rows: &mut Vec<StoredCanonicalSource>,
    instruction: &CompleteDelegatedInjection,
    id: &str,
    suffix: &str,
    event: Value,
) {
    let run = execution::run_id(instruction, id);
    let command = if id == execution::RESULT_CHECK {
        None
    } else {
        Some(execution::command(instruction, rows, id).unwrap())
    };
    let payload=serde_json::to_vec(&json!({"schema":"ody.verification-run.v1","run_id":run,
        "injection_record_id":"instruction","binding_record_id":"worker","check_id":id,"command":command,"event":event})).unwrap();
    rows.push(row(
        rows.len() + 1,
        &format!("{run}:{suffix}"),
        CanonicalSourceKind::RuntimeBoundary,
        payload,
        vec!["instruction".into(), "worker".into()],
        true,
    ));
}

#[test]
fn case2_managed_snapshot_contract_and_cost() {
    let sample = sample();
    let _frame = DelegatedValidationMemoFrame::enter(&sample.rows);
    COUNTS.with(|c| c.set([0; 3]));
    let started = Instant::now();
    for _ in 0..12 {
        let matrix =
            validate_return_with_records(&sample.instruction, &sample.result, &sample.rows)
                .unwrap();
        assert_eq!(
            matrix.rows().iter().filter(|r| r.state() == Stage8CheckState::Pass).count(),
            12
        );
        assert_eq!(
            matrix.rows().iter().filter(|r| r.state() == Stage8CheckState::Unrun).count(),
            7
        );
        let view = current_view(&sample.rows).unwrap().unwrap();
        assert!(view["validation_error"].is_null());
        assert_eq!(view["checks"].as_array().unwrap().len(), 19);
    }
    let counts = COUNTS.with(Cell::get);
    assert_eq!(counts[0], 1, "one stored plan is decoded once in this snapshot");
    assert_eq!(
        counts[1],
        sample.rows.iter().filter(|r| execution::is_record(r)).count(),
        "every receipt is decoded once, regardless of repeated consumers"
    );
    eprintln!(
        "CASE2_MEASURE {}",
        json!({"wall_ms":started.elapsed().as_secs_f64()*1000.,
        "plan_decodes":COUNTS.with(|c|c.get()[0]),"receipt_decodes":COUNTS.with(|c|c.get()[1]),
        "receipt_validations":COUNTS.with(|c|c.get()[2]),"records":sample.rows.len(),
        "payload_bytes":sample.rows.iter().map(|r|r.source().payload().len()).sum::<usize>(),"iterations":12})
    );
}

#[test]
fn case2_receipt_lookup_keeps_original_cutoff() {
    let sample = sample();
    let _frame = DelegatedValidationMemoFrame::enter(&sample.rows);
    let run = execution::run_id(&sample.instruction, "CHECK-00");
    assert!(matches!(
        execution::status(&sample.rows, &run).unwrap().unwrap().event,
        Event::Finished { .. }
    ));
    assert!(execution::unresolved(&sample.rows, "CHECK-00").unwrap().is_none());
    let before = &sample.rows[..6];
    assert!(matches!(
        execution::status(before, &run).unwrap().unwrap().event,
        Event::Started { .. }
    ));
    assert_eq!(execution::unresolved(before, "CHECK-00").unwrap(), Some(run));
}

#[test]
fn case2_same_head_in_another_allocation_cannot_hide_failure() {
    let sample = sample();
    let _frame = DelegatedValidationMemoFrame::enter(&sample.rows);
    validate_return_with_records(&sample.instruction, &sample.result, &sample.rows).unwrap();
    let mut other = sample.rows.clone();
    let original = &other[6];
    let mut payload: Value = serde_json::from_slice(original.source().payload()).unwrap();
    payload["event"]["exit_code"] = json!(9);
    other[6] = row(
        7,
        original.source().record_id(),
        CanonicalSourceKind::RuntimeBoundary,
        serde_json::to_vec(&payload).unwrap(),
        vec!["instruction".into(), "worker".into()],
        true,
    );
    assert!(validate_return_with_records(&sample.instruction, &sample.result, &other).is_err());
    validate_return_with_records(&sample.instruction, &sample.result, &sample.rows).unwrap();
}

#[test]
fn case2_external_return_and_execution_identity_are_rechecked() {
    let sample = sample();
    let _frame = DelegatedValidationMemoFrame::enter(&sample.rows);
    validate_return_with_records(&sample.instruction, &sample.result, &sample.rows).unwrap();
    let forged = String::from_utf8(sample.result.clone()).unwrap().replacen(
        "CHECK-00\tPASS",
        "CHECK-00\tFAIL",
        1,
    );
    assert!(
        validate_return_with_records(&sample.instruction, forged.as_bytes(), &sample.rows).is_err()
    );
    let mut payload: Value = serde_json::from_slice(sample.rows[6].source().payload()).unwrap();
    payload["binding_record_id"] = json!("unknown-worker");
    let candidate = row(
        7,
        sample.rows[6].source().record_id(),
        CanonicalSourceKind::RuntimeBoundary,
        serde_json::to_vec(&payload).unwrap(),
        vec!["instruction".into(), "unknown-worker".into()],
        true,
    );
    assert!(execution::validate_record(&candidate, &sample.rows[..6]).is_err());
    execution::validate_record(&sample.rows[6], &sample.rows[..6]).unwrap();
    let mut changed = sample.snapshot.clone();
    changed.frozen[0] = digest("changed-source");
    assert!(managed::matches_snapshot(&sample.instruction, &changed).is_err());
}

#[test]
fn case2_receipt_success_has_exact_prefix_and_candidate_scope() {
    let sample = sample();
    let _frame = DelegatedValidationMemoFrame::enter(&sample.rows);
    COUNTS.with(|c| c.set([0; 3]));
    for _ in 0..3 {
        execution::validate_record(&sample.rows[6], &sample.rows[..6]).unwrap();
    }
    assert_eq!(COUNTS.with(|c| c.get()[2]), 1);
    let separate = sample.rows.clone();
    execution::validate_record(&separate[6], &separate[..6]).unwrap();
    assert_eq!(COUNTS.with(|c| c.get()[2]), 2);
    let candidate = sample.rows[6].clone();
    for _ in 0..2 {
        execution::validate_record(&candidate, &sample.rows[..6]).unwrap();
    }
    assert_eq!(COUNTS.with(|c| c.get()[2]), 4);
    assert!(execution::validate_record(&sample.rows[6], &sample.rows[..4]).is_err());
}

#[test]
fn case2_lazy_lookup_preserves_error_order_and_does_not_reuse_failures() {
    let sample = sample();
    let mut rows = sample.rows.clone();
    rows[4] = row(
        5,
        sample.rows[4].source().record_id(),
        CanonicalSourceKind::RuntimeBoundary,
        br#"{"schema":"unknown"}"#.to_vec(),
        vec!["instruction".into(), "worker".into()],
        true,
    );
    let _frame = DelegatedValidationMemoFrame::enter(&rows);
    let run = execution::run_id(&sample.instruction, "CHECK-00");
    // Reverse status stops at Finished, so an unrelated earlier malformed row stays unconsumed.
    assert!(matches!(
        execution::status(&rows, &run).unwrap().unwrap().event,
        Event::Finished { .. }
    ));
    assert!(execution::unresolved(&rows, "CHECK-00").is_err());
    let before = COUNTS.with(|c| c.get()[1]);
    assert!(execution::unresolved(&rows, "CHECK-00").is_err());
    assert_eq!(COUNTS.with(|c| c.get()[1]), before + 1);
    assert!(execution::status(&rows[..5], &run).is_err());
}

#[test]
fn case2_source_action_projection_and_frame_end_remain_boundaries() {
    let sample = sample();
    let run = execution::run_id(&sample.instruction, "CHECK-00");
    COUNTS.with(|c| c.set([0; 3]));
    {
        let _frame = DelegatedValidationMemoFrame::enter(&sample.rows);
        execution::status(&sample.rows, &run).unwrap();
        let count = COUNTS.with(|c| c.get()[1]);
        execution::status(&sample.rows, &run).unwrap();
        assert_eq!(COUNTS.with(|c| c.get()[1]), count);
    }
    let count = COUNTS.with(|c| c.get()[1]);
    execution::status(&sample.rows, &run).unwrap();
    assert!(COUNTS.with(|c| c.get()[1]) > count);
    let source = sample.rows[6].source().clone();
    let state = verification_state();
    let altered = StoredCanonicalSource::new(
        NonZeroU64::new(7).unwrap(),
        source,
        CycleStateFingerprint::of(state),
        CycleStateFingerprint::of(state),
        Some(
            PersistedCycleAction::control(
                state,
                PersistedControlKind::VerificationExecution,
                crate::services::code_change_evidence::projection(b"different-record-bytes"),
            )
            .unwrap(),
        ),
    );
    assert!(altered.validate_replay(state).is_err());
}

#[test]
fn case2_append_after_success_revalidates_the_matrix_cutoff() {
    let sample = sample();
    let mut extended = sample.rows.clone();
    let new_run = execution::run_id(&sample.instruction, "CHECK-12");
    let payload = json!({"schema":"ody.verification-run.v1", "run_id":new_run,
        "injection_record_id":"instruction", "binding_record_id":"worker", "check_id":"CHECK-12",
        "command":execution::command(&sample.instruction, &sample.rows, "CHECK-12").unwrap(),
        "event":{"kind":"reserved","before":sample.snapshot}});
    extended.push(row(
        extended.len() + 1,
        &format!("{new_run}:reserved"),
        CanonicalSourceKind::RuntimeBoundary,
        serde_json::to_vec(&payload).unwrap(),
        vec!["instruction".into(), "worker".into()],
        true,
    ));
    let _frame = DelegatedValidationMemoFrame::enter(&extended);
    validate_return_with_records(
        &sample.instruction,
        &sample.result,
        &extended[..sample.rows.len()],
    )
    .unwrap();
    // This is deliberately an invalid late start after seal; it must never inherit the earlier success.
    assert!(validate_return_with_records(&sample.instruction, &sample.result, &extended).is_err());
    assert!(
        execution::validate_record(extended.last().unwrap(), &extended[..sample.rows.len()])
            .is_err()
    );
    validate_return_with_records(
        &sample.instruction,
        &sample.result,
        &extended[..sample.rows.len()],
    )
    .unwrap();
}

#[test]
fn case2_decoded_plan_reuse_does_not_cache_changed_adoption_decisions() {
    let sample = sample();
    let mut next = plan(&sample.instruction).unwrap().unwrap();
    next.schema = managed::REQUEST_SCHEMA.into();
    next.binding = None;
    next.execution_order.clear();
    let origin = SourceRef::of(sample.rows.last().unwrap());
    for (index, check) in next.checks.iter_mut().enumerate() {
        check.action = if index < 12 {
            Action::Adopt { source: origin.clone() }
        } else {
            Action::Undetermined
        };
        check.reviewed_changes = changes(&sample.rows, origin.order);
    }
    let _frame = DelegatedValidationMemoFrame::enter(&sample.rows);
    preflight(&serde_json::to_string(&next).unwrap(), &sample.rows).unwrap();
    next.checks[0].action = Action::Execute;
    next.execution_order = vec![next.checks[0].id.clone()];
    let rejected = preflight(&serde_json::to_string(&next).unwrap(), &sample.rows).unwrap_err();
    assert!(rejected.contains("이미 재사용 가능한 PASS"), "{rejected}");
    next.checks[0].action = Action::Adopt { source: origin };
    next.execution_order.clear();
    preflight(&serde_json::to_string(&next).unwrap(), &sample.rows).unwrap();
}
