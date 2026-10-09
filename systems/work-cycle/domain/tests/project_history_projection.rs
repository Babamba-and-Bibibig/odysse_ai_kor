//! First-admission immutable projection integration coverage.

use ody_domain::canonical_evidence::{ProvenanceRef, Sha256Digest};
use ody_domain::project_history::{
    FirstAdmissionBundleV1, FirstAdmissionDispositionError, FirstAdmissionDispositionV1,
    FirstAdmissionEventKind, FirstAdmissionHeadV1, FirstAdmissionIdsV1, FirstAdmissionPayloadV1,
    FirstAdmissionProjectionKindV1, FirstAdmissionProjectionSetV1, FirstAdmissionProjectionV1,
    FirstAdmissionReducerInputV1, FirstAdmissionStoredIntegrityError, FirstAdmissionStoredV1,
    ProjectHistoryError, ProjectHistoryStateV1, SegmentEntryInputV1, evaluate_first_admission_v1,
    first_admission_projection_crosswalk_v1, open_first_admission_stored_v1,
};
use ody_domain::project_history_hash::ProjectEventHashInputV1;

struct Fixture {
    ids: FirstAdmissionIdsV1,
    payloads: [Vec<u8>; 3],
    reducers: [FirstAdmissionReducerInputV1; 3],
    states: [ProjectHistoryStateV1; 4],
    session: ProvenanceRef,
    turn: ProvenanceRef,
    logical_cycle_id: String,
}

impl Fixture {
    fn new() -> Self {
        Self::for_cycle("cycle-1")
    }

    fn for_cycle(logical_cycle_id: &str) -> Self {
        Self::for_runtime("session-1", "turn-1", logical_cycle_id)
    }

    fn for_runtime(session_id: &str, turn_id: &str, logical_cycle_id: &str) -> Self {
        let ids = FirstAdmissionIdsV1::derive(session_id, turn_id, logical_cycle_id).unwrap();
        let anchor = SegmentEntryInputV1::new(
            "record-1",
            1,
            Sha256Digest::of_payload(b"envelope"),
            Sha256Digest::of_payload(b"canonical-after"),
            1,
            Sha256Digest::of_payload(b"prefix"),
        )
        .unwrap();
        let payloads = [
            FirstAdmissionPayloadV1::project_registered(
                "exact prompt",
                Sha256Digest::of_payload(b"raw-hook"),
                "/verified/root",
                "root-agent-1",
            )
            .unwrap()
            .encode(),
            FirstAdmissionPayloadV1::formal_session_observed(ids.boundary_id()).unwrap().encode(),
            FirstAdmissionPayloadV1::logical_cycle_opened(anchor.clone()).encode(),
        ];
        let reducers = [
            FirstAdmissionReducerInputV1::project_registered(ids.project_id()).unwrap(),
            FirstAdmissionReducerInputV1::formal_session_observed(ids.project_id(), session_id)
                .unwrap(),
            FirstAdmissionReducerInputV1::logical_cycle_opened(
                ids.project_id(),
                session_id,
                logical_cycle_id,
                ids.origin_segment_id(),
                anchor,
            )
            .unwrap(),
        ];
        let s0 = ProjectHistoryStateV1::genesis();
        let s1 = s0.apply(ids.project_id(), &reducers[0]).unwrap();
        let s2 = s1.apply(ids.project_id(), &reducers[1]).unwrap();
        let s3 = s2.apply(ids.project_id(), &reducers[2]).unwrap();
        Self {
            ids,
            payloads,
            reducers,
            states: [s0, s1, s2, s3],
            session: ProvenanceRef::Known(session_id.to_owned()),
            turn: ProvenanceRef::Known(turn_id.to_owned()),
            logical_cycle_id: logical_cycle_id.to_owned(),
        }
    }

    fn events(&self) -> [ProjectEventHashInputV1<'_>; 3] {
        let project_id = self.ids.project_id();
        let event =
            |event_id, project_order, event_kind, logical_cycle_id, segment_id, index: usize| {
                ProjectEventHashInputV1 {
                    event_id,
                    project_order,
                    event_kind,
                    captured_at: "2026-08-01T00:00:00+09:00",
                    runtime_session: &self.session,
                    runtime_turn: &self.turn,
                    logical_cycle_id,
                    segment_id,
                    before_state_hash: self.states[index].digest(project_id).unwrap(),
                    after_state_hash: self.states[index + 1].digest(project_id).unwrap(),
                    payload: self.payloads[index].as_slice(),
                }
            };
        [
            event(
                self.ids.project_registered_event_id(),
                1,
                FirstAdmissionEventKind::ProjectRegistered,
                None,
                None,
                0,
            ),
            event(
                self.ids.formal_session_observed_event_id(),
                2,
                FirstAdmissionEventKind::FormalSessionObserved,
                None,
                None,
                1,
            ),
            event(
                self.ids.logical_cycle_opened_event_id(),
                3,
                FirstAdmissionEventKind::LogicalCycleOpened,
                Some(&self.logical_cycle_id),
                Some(self.ids.origin_segment_id()),
                2,
            ),
        ]
    }

    fn crosswalk(
        &self,
        events: &[ProjectEventHashInputV1<'_>; 3],
    ) -> Result<FirstAdmissionProjectionSetV1, ProjectHistoryError> {
        first_admission_projection_crosswalk_v1(
            self.ids.project_id(),
            events,
            [&self.reducers[0], &self.reducers[1], &self.reducers[2]],
            [&self.states[0], &self.states[1], &self.states[2], &self.states[3]],
        )
    }

    fn bundle_from(&self, events: &[ProjectEventHashInputV1<'_>; 3]) -> FirstAdmissionBundleV1 {
        FirstAdmissionBundleV1::new(
            self.ids.project_id(),
            events,
            [&self.reducers[0], &self.reducers[1], &self.reducers[2]],
            [&self.states[0], &self.states[1], &self.states[2], &self.states[3]],
        )
        .unwrap()
    }

    fn bundle(&self) -> FirstAdmissionBundleV1 {
        self.bundle_from(&self.events())
    }

    fn stored(&self, current_head: FirstAdmissionHeadV1) -> FirstAdmissionStoredV1 {
        let events = self.events();
        let bundle = self.bundle_from(&events);
        FirstAdmissionStoredV1::validate(
            self.ids.project_id(),
            &events,
            &bundle.event_hashes(),
            &self.reducers,
            &self.states,
            bundle.projections().rows(),
            Some(current_head),
        )
        .unwrap()
    }

    fn vacant(
        &self,
        state: &ProjectHistoryStateV1,
        current_head: Option<FirstAdmissionHeadV1>,
    ) -> FirstAdmissionStoredV1 {
        FirstAdmissionStoredV1::validate(
            self.ids.project_id(),
            &[],
            &[],
            &[],
            std::slice::from_ref(state),
            &[],
            current_head,
        )
        .unwrap()
    }
}

fn overwrite_field(bytes: &mut [u8], target: u16, value: &[u8]) {
    let mut offset = 0;
    while offset < bytes.len() {
        let tag = u16::from_be_bytes(bytes[offset..offset + 2].try_into().unwrap());
        let length =
            usize::try_from(u64::from_be_bytes(bytes[offset + 2..offset + 10].try_into().unwrap()))
                .unwrap();
        let start = offset + 10;
        let end = start + length;
        if tag == target {
            assert_eq!(length, value.len());
            bytes[start..end].copy_from_slice(value);
            return;
        }
        offset = end;
    }
    panic!("missing 필드 태그 {target}");
}

#[test]
fn valid_crosswalk_emits_five_strict_projection_rows() {
    let fixture = Fixture::new();
    let projections = fixture.crosswalk(&fixture.events()).unwrap();
    assert_eq!(
        projections.rows().iter().map(FirstAdmissionProjectionV1::kind).collect::<Vec<_>>(),
        vec![
            FirstAdmissionProjectionKindV1::Project,
            FirstAdmissionProjectionKindV1::FormalSession,
            FirstAdmissionProjectionKindV1::LogicalWorkCycle,
            FirstAdmissionProjectionKindV1::CycleSessionSegment,
            FirstAdmissionProjectionKindV1::CanonicalAnchor,
        ]
    );
    let mut bundle = Vec::new();
    for row in projections.rows() {
        bundle.extend_from_slice(&u64::try_from(row.bytes().len()).unwrap().to_be_bytes());
        bundle.extend_from_slice(row.bytes());
        assert_eq!(FirstAdmissionProjectionV1::decode(row.bytes()), Ok(row.clone()));
    }
    assert_eq!(
        Sha256Digest::of_payload(&bundle).to_string(),
        "647ec7007f2d9ae6e325ea33ce2fa9322cc09087c7e86865af1047fc887c7b3c"
    );
    let mut trailing = projections.rows()[0].bytes().to_vec();
    trailing.push(0);
    assert_eq!(
        FirstAdmissionProjectionV1::decode(&trailing),
        Err(ProjectHistoryError::InvalidEncoding)
    );
}

#[test]
fn storage_codec_pins_aggregate_bytes_and_rejects_noncanonical_or_mismatched_rows() {
    let fixture = Fixture::new();
    let bundle = fixture.bundle();
    let storage = bundle.storage_bytes();
    let originals = storage.event_envelopes();
    let mut aggregate = Vec::new();
    for bytes in originals.into_iter().chain(std::iter::once(storage.project_head())) {
        aggregate.extend_from_slice(&u64::try_from(bytes.len()).unwrap().to_be_bytes());
        aggregate.extend_from_slice(bytes);
    }
    assert_eq!(
        Sha256Digest::of_payload(&aggregate).to_string(),
        "13eb398744a591f7f78330b416279422a477becf367f2349e137f8829c5f8964"
    );

    let open = |events: &[&[u8]], head: &[u8]| {
        open_first_admission_stored_v1(
            fixture.ids.project_id(),
            events,
            bundle.projections().rows(),
            Some(head),
        )
    };
    assert!(open(&originals, storage.project_head()).is_ok());
    assert!(matches!(
        open(&originals[..2], storage.project_head()),
        Err(FirstAdmissionStoredIntegrityError::PartialBundle)
    ));
    assert!(matches!(
        open(&[originals[0], originals[1], originals[2], originals[2]], storage.project_head(),),
        Err(FirstAdmissionStoredIntegrityError::PartialBundle)
    ));
    assert!(matches!(
        open(&[originals[0], originals[1], originals[1]], storage.project_head()),
        Err(FirstAdmissionStoredIntegrityError::InvalidBundle(ProjectHistoryError::InvalidState))
    ));

    let mut wrong_tag = originals[0].to_vec();
    wrong_tag[..2].copy_from_slice(&2_u16.to_be_bytes());
    assert!(matches!(
        open(&[&wrong_tag, originals[1], originals[2]], storage.project_head()),
        Err(FirstAdmissionStoredIntegrityError::InvalidBundle(
            ProjectHistoryError::InvalidEncoding
        ))
    ));
    let mut trailing = originals[0].to_vec();
    trailing.push(0);
    assert!(matches!(
        open(&[&trailing, originals[1], originals[2]], storage.project_head()),
        Err(FirstAdmissionStoredIntegrityError::InvalidBundle(
            ProjectHistoryError::InvalidEncoding
        ))
    ));
    assert!(matches!(
        open(&[originals[1], originals[0], originals[2]], storage.project_head()),
        Err(FirstAdmissionStoredIntegrityError::InvalidBundle(ProjectHistoryError::InvalidState))
    ));

    let mut invalid_provenance = originals[0].to_vec();
    overwrite_field(&mut invalid_provenance, 8, &2_u16.to_be_bytes());
    assert!(matches!(
        open(&[&invalid_provenance, originals[1], originals[2]], storage.project_head(),),
        Err(FirstAdmissionStoredIntegrityError::InvalidBundle(
            ProjectHistoryError::InvalidEncoding
        ))
    ));

    for tag in [14, 17, 18, 19] {
        let mut wrong_hash = originals[0].to_vec();
        overwrite_field(
            &mut wrong_hash,
            tag,
            Sha256Digest::of_payload(b"wrong stored hash").as_bytes(),
        );
        assert!(matches!(
            open(&[&wrong_hash, originals[1], originals[2]], storage.project_head()),
            Err(FirstAdmissionStoredIntegrityError::InvalidBundle(
                ProjectHistoryError::InvalidState
            ))
        ));
    }

    let mut wrong_head = storage.project_head().to_vec();
    overwrite_field(&mut wrong_head, 6, Sha256Digest::of_payload(b"wrong head state").as_bytes());
    assert!(matches!(
        open(&originals, &wrong_head),
        Err(FirstAdmissionStoredIntegrityError::HeadMismatch)
    ));

    let other_fixture = Fixture::for_runtime("session-2", "turn-2", "cycle-2");
    let other_storage = other_fixture.bundle().storage_bytes();
    assert_ne!(other_fixture.ids.project_id(), fixture.ids.project_id());
    assert!(matches!(
        open(&other_storage.event_envelopes(), storage.project_head()),
        Err(FirstAdmissionStoredIntegrityError::InvalidBundle(ProjectHistoryError::InvalidState))
    ));
    assert!(matches!(
        open(&originals, other_storage.project_head()),
        Err(FirstAdmissionStoredIntegrityError::HeadMismatch)
    ));
    let vacant = open_first_admission_stored_v1(fixture.ids.project_id(), &[], &[], None).unwrap();
    assert!(vacant.complete_bundle().is_none());
}

#[test]
fn crosswalk_rejects_event_reducer_and_state_authority_mismatch() {
    let fixture = Fixture::new();
    let mut wrong_event = fixture.events();
    wrong_event[0].event_id = "wrong-event";
    assert_eq!(fixture.crosswalk(&wrong_event), Err(ProjectHistoryError::IllegalTransition));

    let events = fixture.events();
    let wrong_reducer =
        FirstAdmissionReducerInputV1::formal_session_observed(fixture.ids.project_id(), "other")
            .unwrap();
    assert_eq!(
        first_admission_projection_crosswalk_v1(
            fixture.ids.project_id(),
            &events,
            [&fixture.reducers[0], &wrong_reducer, &fixture.reducers[2]],
            [&fixture.states[0], &fixture.states[1], &fixture.states[2], &fixture.states[3],],
        ),
        Err(ProjectHistoryError::IllegalTransition)
    );

    assert_eq!(
        first_admission_projection_crosswalk_v1(
            fixture.ids.project_id(),
            &events,
            [&fixture.reducers[0], &fixture.reducers[1], &fixture.reducers[2]],
            [&fixture.states[0], &fixture.states[1], &fixture.states[2], &fixture.states[0],],
        ),
        Err(ProjectHistoryError::IllegalTransition)
    );
}

#[test]
fn first_admission_appends_genesis_or_reuses_exact_stored_bytes_before_head_checks() {
    let fixture = Fixture::new();
    let candidate = fixture.bundle();
    let vacant = open_first_admission_stored_v1(fixture.ids.project_id(), &[], &[], None).unwrap();
    assert_eq!(
        evaluate_first_admission_v1(&vacant, candidate.clone()),
        Ok(FirstAdmissionDispositionV1::Append(candidate.clone()))
    );

    let storage = candidate.storage_bytes();
    let mut advanced_head = storage.project_head().to_vec();
    overwrite_field(&mut advanced_head, 4, &9_u64.to_be_bytes());
    overwrite_field(&mut advanced_head, 5, Sha256Digest::of_payload(b"advanced-event").as_bytes());
    overwrite_field(&mut advanced_head, 6, Sha256Digest::of_payload(b"advanced-state").as_bytes());
    let stored = open_first_admission_stored_v1(
        fixture.ids.project_id(),
        &storage.event_envelopes(),
        candidate.projections().rows(),
        Some(&advanced_head),
    )
    .unwrap();
    assert_eq!(stored.complete_bundle(), Some(&candidate));
    let original_payloads = fixture.payloads.clone();
    let original_event_hashes = candidate.event_hashes();
    let returned = match evaluate_first_admission_v1(&stored, candidate.clone()).unwrap() {
        FirstAdmissionDispositionV1::AlreadyPresent(bundle) => bundle,
        other @ FirstAdmissionDispositionV1::Append(_) => {
            panic!("expected exact stored replay, got {other:?}")
        }
    };

    assert_eq!(
        returned.events().map(|event| event.payload.to_vec()).collect::<Vec<_>>(),
        original_payloads
    );
    assert_eq!(returned.event_hashes(), original_event_hashes);
    assert_eq!(returned.head(), candidate.head());
    assert_eq!(returned.head().project_order(), 3);
}

#[test]
fn first_admission_disposition_orders_bundle_replay_and_absent_failures() {
    let fixture = Fixture::new();
    let origin = fixture.bundle();
    let stored = fixture.stored(origin.head());

    let other_cycle = Fixture::for_cycle("cycle-2");
    assert_eq!(other_cycle.ids.project_id(), fixture.ids.project_id());
    let other_bundle = other_cycle.bundle();
    let origin_events = origin.events().collect::<Vec<_>>();
    let other_events = other_bundle.events().collect::<Vec<_>>();
    assert_eq!(origin_events[0].event_id, other_events[0].event_id);
    assert_eq!(origin_events[1].event_id, other_events[1].event_id);
    assert_ne!(origin_events[2].logical_cycle_id, other_events[2].logical_cycle_id);
    assert_ne!(origin_events[2].segment_id, other_events[2].segment_id);
    assert_eq!(
        evaluate_first_admission_v1(&stored, other_bundle),
        Err(FirstAdmissionDispositionError::FirstAdmissionBundleConflict)
    );

    let mut changed_envelope = fixture.events();
    for event in &mut changed_envelope {
        event.captured_at = "2026-08-01T00:00:01+09:00";
    }
    let changed_bundle = fixture.bundle_from(&changed_envelope);
    assert_eq!(
        origin.events().map(|event| event.event_id).collect::<Vec<_>>(),
        changed_bundle.events().map(|event| event.event_id).collect::<Vec<_>>()
    );
    assert_eq!(
        evaluate_first_admission_v1(&stored, changed_bundle),
        Err(FirstAdmissionDispositionError::ConflictingReplay)
    );

    let non_genesis_head = FirstAdmissionHeadV1::new(
        fixture.ids.project_id(),
        1,
        Sha256Digest::of_payload(b"existing-event"),
        Sha256Digest::of_payload(b"existing-state"),
    )
    .unwrap();
    assert_eq!(
        evaluate_first_admission_v1(
            &fixture.vacant(&fixture.states[0], Some(non_genesis_head)),
            origin.clone(),
        ),
        Err(FirstAdmissionDispositionError::StaleHead)
    );
    assert_eq!(
        evaluate_first_admission_v1(&fixture.vacant(&fixture.states[1], None), origin),
        Err(FirstAdmissionDispositionError::IllegalTransition)
    );
}

#[test]
fn stored_first_admission_rejects_bad_member_counts_and_corrupt_event_hash() {
    let fixture = Fixture::new();
    let events = fixture.events();
    let bundle = fixture.bundle_from(&events);
    let event_hashes = bundle.event_hashes();
    let projections = bundle.projections().rows();

    assert!(matches!(
        FirstAdmissionStoredV1::validate(
            fixture.ids.project_id(),
            &events[..2],
            &event_hashes,
            &fixture.reducers,
            &fixture.states,
            projections,
            Some(bundle.head()),
        ),
        Err(FirstAdmissionStoredIntegrityError::PartialBundle)
    ));
    assert!(matches!(
        FirstAdmissionStoredV1::validate(
            fixture.ids.project_id(),
            &events,
            &event_hashes,
            &fixture.reducers,
            &fixture.states,
            &projections[..4],
            Some(bundle.head()),
        ),
        Err(FirstAdmissionStoredIntegrityError::PartialBundle)
    ));

    let mut extra_states = fixture.states.to_vec();
    extra_states.push(fixture.states[3].clone());
    assert!(matches!(
        FirstAdmissionStoredV1::validate(
            fixture.ids.project_id(),
            &events,
            &event_hashes,
            &fixture.reducers,
            &extra_states,
            projections,
            Some(bundle.head()),
        ),
        Err(FirstAdmissionStoredIntegrityError::PartialBundle)
    ));

    let mut corrupt_hashes = event_hashes;
    corrupt_hashes[1] = Sha256Digest::of_payload(b"corrupt-stored-event-hash");
    assert!(matches!(
        FirstAdmissionStoredV1::validate(
            fixture.ids.project_id(),
            &events,
            &corrupt_hashes,
            &fixture.reducers,
            &fixture.states,
            projections,
            Some(bundle.head()),
        ),
        Err(FirstAdmissionStoredIntegrityError::InvalidBundle(ProjectHistoryError::InvalidState))
    ));
}
