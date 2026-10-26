//! Fresh tests of the internal completed-prefix capability, not a synthetic multi-stage run.
use super::*;
use crate::services::selective_verification::{case2_validation_tests, managed::execution};
use ody_domain::canonical_delegation::{DelegatedDispatchCorrelation, RuntimeIdentityCandidate};

fn stream(instruction: &CompleteDelegatedInjection) -> ValidatedDelegatedStream {
    let reservation = DispatchReservation::new(instruction.clone(), "instruction").unwrap();
    let correlation = DelegatedDispatchCorrelation::new(
        instruction.dispatch_id(),
        instruction.expected_runtime_session_id(),
        instruction.expected_runtime_turn_id(),
        "spawn_agent",
        "case2-call",
        instruction.logical_agent_id(),
        Sha256Digest::of_payload(b"case2 observed tool input"),
    )
    .unwrap();
    let pre = reservation
        .observe_pre_tool_use(
            "pre",
            DelegatedDispatchBoundary::pre_tool_use(
                correlation.clone(),
                Sha256Digest::of_payload(b"case2 pre"),
            ),
        )
        .unwrap();
    let pending = pre
        .correlate_post_tool_use(
            "post",
            DelegatedDispatchBoundary::post_tool_use(
                correlation,
                Sha256Digest::of_payload(b"case2 post"),
                instruction.logical_agent_id(),
                Sha256Digest::of_payload(b"case2 post result"),
            )
            .unwrap(),
        )
        .unwrap();
    let known = |value| ProvenanceRef::known("case2 observed start", value).unwrap();
    let bound = pending
        .bind_runtime(
            "worker",
            &RuntimeIdentityCandidate {
                runtime_session_id: known(instruction.expected_runtime_session_id()),
                child_runtime_turn_id: known("case2-turn"),
                runtime_agent_id: known("f0bb9040-668c-4ce3-8214-022b834c99e7"),
                runtime_agent_type: known("test"),
            },
        )
        .unwrap();
    ValidatedDelegatedStream {
        final_state: case2_validation_tests::verification_state(),
        last_order: 4,
        reservations: Rc::new(vec![reservation]),
        replaced_injections: vec![],
        pre_observations: Rc::new(vec![pre]),
        runtime_starts: Rc::default(),
        early_stops: Rc::default(),
        pending_dispatches: Rc::new(vec![pending]),
        bindings: Rc::new(vec![bound]),
        results: Rc::default(),
        followups: Rc::default(),
    }
}

#[test]
fn case2_completed_prefix_consumes_current_binding_without_reentering_history() {
    let mut sample = case2_validation_tests::sample();
    // The omitted Stage1-7 ledger cannot pass the public history validator. This boundary test
    // supplies the private capability produced by the ordered loop, using actual domain bindings.
    assert!(
        DelegatedLifecycleService::executing_code_binding(&sample.rows[..4], "instruction")
            .is_err()
    );
    let invalid = ValidatedDelegatedPrefix {
        records: &sample.rows[..4],
        stream: stream(&sample.instruction),
    };
    assert!(
        invalid.executing_binding("instruction").is_err(),
        "instruction relations remain checked"
    );
    sample.rows[2] = case2_validation_tests::row(
        3,
        "instruction",
        CanonicalSourceKind::InjectionBundle,
        sample.instruction.encode(),
        sample.instruction.required_source_record_ids().map(str::to_owned).to_vec(),
        false,
    );
    let prefix = ValidatedDelegatedPrefix {
        records: &sample.rows[..4],
        stream: stream(&sample.instruction),
    };
    assert_eq!(prefix.executing_binding("instruction").unwrap().source().record_id(), "worker");
    assert!(prefix.executing_binding("another-instruction").is_err());
    execution::validate_record_from_prefix(&sample.rows[4], &prefix).unwrap();
    assert!(
        execution::validate_record_from_prefix(&sample.rows[7], &prefix).is_err(),
        "the next check cannot start before its predecessor has completed"
    );
}

#[test]
fn case2_prefix_rejects_absent_or_ambiguous_runtime_binding() {
    let mut sample = case2_validation_tests::sample();
    sample.rows[2] = case2_validation_tests::row(
        3,
        "instruction",
        CanonicalSourceKind::InjectionBundle,
        sample.instruction.encode(),
        sample.instruction.required_source_record_ids().map(str::to_owned).to_vec(),
        false,
    );
    let mut missing = stream(&sample.instruction);
    missing.bindings = Rc::default();
    let prefix = ValidatedDelegatedPrefix { records: &sample.rows[..4], stream: missing };
    assert!(execution::validate_record_from_prefix(&sample.rows[4], &prefix).is_err());
    let mut duplicate = stream(&sample.instruction);
    let binding = duplicate.bindings[0].clone();
    Rc::make_mut(&mut duplicate.bindings).push(binding);
    let prefix = ValidatedDelegatedPrefix { records: &sample.rows[..4], stream: duplicate };
    assert!(execution::validate_record_from_prefix(&sample.rows[4], &prefix).is_err());
}
