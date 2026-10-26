//! Production-consumer cost assertions over exact immutable inputs, not wall-time thresholds.
use super::*;
use crate::services::delegated_lifecycle_service::DelegatedValidationMemoFrame;
use super::super::case2_validation_tests::{sample, row};
use std::cell::Cell;

thread_local! { static MATRIX_DECODES: Cell<usize> = const { Cell::new(0) }; }
thread_local! { static REPORT_VALIDATIONS: Cell<usize> = const { Cell::new(0) }; }
pub(in crate::services::selective_verification) fn count_report_validation() {
    REPORT_VALIDATIONS.with(|count| count.set(count.get() + 1));
}
pub(in crate::services::selective_verification) fn count_matrix_decode() {
    MATRIX_DECODES.with(|count| count.set(count.get() + 1));
}

#[test]
fn rereview_input_impact_reuses_owner_but_observes_each_prefix() {
    let mut s = sample();
    let before_input = s.rows.len();
    s.rows.push(row(before_input + 1, "new-question", CanonicalSourceKind::UserBoundary,
        b"Does this change the required checks?".to_vec(), vec![], false));
    let _frame = DelegatedValidationMemoFrame::enter(&s.rows);
    input_review::take_owner_encodings();
    for _ in 0..24 {
        let before = input_review::view(&s.instruction, &s.rows[..before_input]).unwrap();
        assert!(before["pending"].as_array().unwrap().is_empty());
        let after = input_review::view(&s.instruction, &s.rows).unwrap();
        assert_eq!(after["pending"][0]["source"]["record_id"], "new-question");
        assert_eq!(after["state"], "awaiting-input-review");
        assert_eq!(after["assignment_returned"], true);
    }
    let encodings = input_review::take_owner_encodings();
    eprintln!("REREVIEW_COST input_review_calls=48 owner_encodings={encodings}");
    assert!(encodings <= 1, "one exact owner match per immutable allocation, got {encodings}");
}

fn adoption(s: &super::super::case2_validation_tests::Sample) -> Work {
    let mut work = super::super::plan(&s.instruction).unwrap().unwrap();
    let source = SourceRef::of(s.rows.iter().find(|r| followup::is_return(r)).unwrap());
    for (index, check) in work.checks.iter_mut().enumerate() {
        check.action = if index < 12 { Action::Adopt { source: source.clone() } }
            else { Action::Undetermined };
        check.reviewed_changes = changes(&s.rows, source.order);
    }
    work.execution_order.clear();
    work
}

#[test]
fn rereview_adoption_selection_decodes_one_return_once() {
    let s = sample();
    let work = adoption(&s);
    let _frame = DelegatedValidationMemoFrame::enter(&s.rows);
    MATRIX_DECODES.with(|count| count.set(0));
    for _ in 0..8 { validate_selection(&work, &s.rows).unwrap(); }
    let decodes = MATRIX_DECODES.with(Cell::get);
    eprintln!("REREVIEW_COST adoption_checks=96 matrix_decodes={decodes}");
    assert_eq!(decodes, 1, "the same stored return must not be decoded per adopted check");
}

#[test]
fn rereview_candidate_report_is_validated_once_and_external_payload_is_rechecked() {
    let mut s = sample();
    let work = adoption(&s);
    let origin = SourceRef::of(s.rows.iter().find(|r| followup::is_return(r)).unwrap());
    let prior = s.rows.len();
    s.rows.push(row(prior + 1, "later-input-for-report-cost", CanonicalSourceKind::UserBoundary,
        b"Review the effect of this later input separately".to_vec(), vec![], false));
    let _frame = DelegatedValidationMemoFrame::enter(&s.rows);
    REPORT_VALIDATIONS.with(|count| count.set(0));
    for _ in 0..4 {
        for records in [&s.rows[..prior], &s.rows[..]] {
            for check in &work.checks[..12] {
                assert!(candidate_source_is_reusable(check, &origin, records));
            }
        }
    }
    let validations = REPORT_VALIDATIONS.with(Cell::get);
    eprintln!("REREVIEW_COST candidate_checks=96 report_validations={validations}");
    assert_eq!(validations, 1);
    let changed = String::from_utf8(s.result.clone()).unwrap()
        .replace("\"scope\":", "\"scope\":\"\",\"unexpected\":");
    assert_ne!(changed.as_bytes(), s.result);
    assert!(super::super::validate_return_with_records(&s.instruction, changed.as_bytes(), &s.rows).is_err());
}

#[test]
fn rereview_adoption_rechecks_different_allocation_and_preserves_failure() {
    let s = sample();
    let work = adoption(&s);
    let _frame = DelegatedValidationMemoFrame::enter(&s.rows);
    validate_selection(&work, &s.rows).unwrap();
    let mut other = s.rows.clone();
    let position = other.iter().position(|r| execution::is_record(r)
        && matches!(execution::decode(r).unwrap().event, execution::Event::Finished { .. })).unwrap();
    let original = &other[position];
    let mut payload: Value = serde_json::from_slice(original.source().payload()).unwrap();
    payload["event"]["exit_code"] = json!(17);
    other[position] = row(position + 1, original.source().record_id(),
        CanonicalSourceKind::RuntimeBoundary, serde_json::to_vec(&payload).unwrap(),
        original.source().related_source_record_ids().to_vec(), true);
    assert!(validate_selection(&work, &other).is_err(), "an old success cannot hide changed receipts");
    validate_selection(&work, &s.rows).unwrap();
}

#[test]
fn rereview_decoded_non_instruction_cannot_become_input_review_owner() {
    let s = sample();
    let records = vec![row(1, "same-bytes-wrong-kind", CanonicalSourceKind::UserBoundary,
        s.instruction.encode(), vec![], false)];
    let context = ValidationContext::new(&records);
    let decoded = context.instruction(&records[0]).unwrap();
    assert!(input_review::view(&decoded, &records).is_err(),
        "decoding identical bytes is not proof of InjectionBundle ownership");
}
