//! Focused pure-domain coverage for the post-admission project history.

use ody_domain::canonical_evidence::{ProvenanceRef, Sha256Digest};
use ody_domain::project_history::{
    CANONICAL_EVIDENCE_APPLICATION_ID_V1, CANONICAL_EVIDENCE_USER_VERSION_V1, CanonicalAnchorV1,
    CanonicalDatabaseIdentityV1, ContinuationDetectionModeV1, CycleSegmentStateV1,
    FirstAdmissionBundleV1, FirstAdmissionEventKind, FirstAdmissionHeadV1, FirstAdmissionIdsV1,
    FirstAdmissionPayloadV1, FirstAdmissionProjectionKindV1, FirstAdmissionProjectionV1,
    FirstAdmissionReducerInputV1, FormalSessionStateV1, LifecycleDispositionV1,
    LifecycleEventKindV1, LifecycleEventV1, LifecyclePhaseV1, LifecycleStageV1,
    LogicalCycleStateV1, OrdinaryLifecycleBoundaryV1, OrdinaryLifecycleObservationV1,
    OrdinaryStageRowObservationV1, ProjectHistoryError, ProjectHistoryLifecycleError,
    ProjectHistoryLifecycleV1, ProjectHistoryProjectionColumnsV1, ProjectHistoryProjectionRowV1,
    ProjectHistoryProjectionRowsV1, ProjectHistoryStateV1, ReportableStageV1, SegmentEntryInputV1,
    Stage9ArtifactSetV1, Stage9PublicationInputIdentityV1, Stage9PublicationInputV1,
    Stage9SnapshotV1, StageAttemptV1, TerminalPreparationBasisV1,
};
use ody_domain::project_history_hash::ProjectEventHashInputV1;

const CAPTURED_AT: &str = "2026-08-01T00:00:00+09:00";
const FINAL_TEXT: &str = "frozen exact final text";

struct FirstAdmissionFixture {
    ids: FirstAdmissionIdsV1,
    payloads: [Vec<u8>; 3],
    reducers: [FirstAdmissionReducerInputV1; 3],
    states: [ProjectHistoryStateV1; 4],
    session: ProvenanceRef,
    turn: ProvenanceRef,
}

impl FirstAdmissionFixture {
    fn new() -> Self {
        let ids = FirstAdmissionIdsV1::derive("session-1", "turn-1", "cycle-1").unwrap();
        let entry = SegmentEntryInputV1::new(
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
            FirstAdmissionPayloadV1::logical_cycle_opened(entry.clone()).encode(),
        ];
        let reducers = [
            FirstAdmissionReducerInputV1::project_registered(ids.project_id()).unwrap(),
            FirstAdmissionReducerInputV1::formal_session_observed(ids.project_id(), "session-1")
                .unwrap(),
            FirstAdmissionReducerInputV1::logical_cycle_opened(
                ids.project_id(),
                "session-1",
                "cycle-1",
                ids.origin_segment_id(),
                entry,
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
            session: ProvenanceRef::Known("session-1".to_owned()),
            turn: ProvenanceRef::Known("turn-1".to_owned()),
        }
    }

    fn events(&self) -> [ProjectEventHashInputV1<'_>; 3] {
        let project_id = self.ids.project_id();
        let make =
            |event_id, project_order, event_kind, logical_cycle_id, segment_id, index: usize| {
                ProjectEventHashInputV1 {
                    event_id,
                    project_order,
                    event_kind,
                    captured_at: CAPTURED_AT,
                    runtime_session: &self.session,
                    runtime_turn: &self.turn,
                    logical_cycle_id,
                    segment_id,
                    before_state_hash: self.states[index].digest(project_id).unwrap(),
                    after_state_hash: self.states[index + 1].digest(project_id).unwrap(),
                    payload: &self.payloads[index],
                }
            };
        [
            make(
                self.ids.project_registered_event_id(),
                1,
                FirstAdmissionEventKind::ProjectRegistered,
                None,
                None,
                0,
            ),
            make(
                self.ids.formal_session_observed_event_id(),
                2,
                FirstAdmissionEventKind::FormalSessionObserved,
                None,
                None,
                1,
            ),
            make(
                self.ids.logical_cycle_opened_event_id(),
                3,
                FirstAdmissionEventKind::LogicalCycleOpened,
                Some("cycle-1"),
                Some(self.ids.origin_segment_id()),
                2,
            ),
        ]
    }

    fn bundle(&self) -> FirstAdmissionBundleV1 {
        FirstAdmissionBundleV1::new(
            self.ids.project_id(),
            &self.events(),
            [&self.reducers[0], &self.reducers[1], &self.reducers[2]],
            [&self.states[0], &self.states[1], &self.states[2], &self.states[3]],
        )
        .unwrap()
    }
}

fn anchor(order: u64) -> CanonicalAnchorV1 {
    CanonicalAnchorV1::new(
        format!("record-{order}"),
        order,
        Sha256Digest::of_payload(format!("envelope-{order}").as_bytes()),
        Sha256Digest::of_payload(format!("state-{order}").as_bytes()),
        1,
        Sha256Digest::of_payload(format!("prefix-{order}").as_bytes()),
    )
    .unwrap()
}

fn progress() -> StageAttemptV1 {
    StageAttemptV1::new(LifecycleStageV1::Stage7, 2).unwrap()
}

fn origin() -> (FirstAdmissionBundleV1, ProjectHistoryLifecycleV1) {
    let bundle = FirstAdmissionFixture::new().bundle();
    let lifecycle = ProjectHistoryLifecycleV1::from_first_admission(&bundle).unwrap();
    (bundle, lifecycle)
}

fn applied(
    state: &ProjectHistoryLifecycleV1,
    event: &LifecycleEventV1,
) -> ProjectHistoryLifecycleV1 {
    let result = state.apply(event).unwrap();
    assert_eq!(result.disposition(), LifecycleDispositionV1::Applied);
    result.into_lifecycle()
}

fn cutoffs(state: &ProjectHistoryLifecycleV1) -> Vec<Stage9PublicationInputV1> {
    let triggering_cycle = state.state().segments().last().unwrap().logical_cycle_id();
    state
        .state()
        .segments()
        .iter()
        .zip(state.state().segment_entry_anchors())
        .filter(|(segment, _)| segment.logical_cycle_id() == triggering_cycle)
        .map(|(segment, entry)| {
            Stage9PublicationInputV1::new(
                Stage9PublicationInputIdentityV1::first_class(segment.segment_id()).unwrap(),
                CanonicalDatabaseIdentityV1::new(
                    CANONICAL_EVIDENCE_APPLICATION_ID_V1,
                    CANONICAL_EVIDENCE_USER_VERSION_V1,
                    segment.logical_cycle_id(),
                )
                .unwrap(),
                CanonicalAnchorV1::new(
                    entry.canonical_record_id(),
                    entry.canonical_cycle_order(),
                    entry.canonical_envelope_hash(),
                    entry.canonical_after_state_hash(),
                    entry.canonical_prefix_digest_version(),
                    entry.canonical_prefix_digest(),
                )
                .unwrap(),
                anchor(entry.canonical_cycle_order() + 1),
            )
            .unwrap()
        })
        .collect()
}

fn with_visible_cutoff(
    input: &Stage9PublicationInputV1,
    visible_cutoff: CanonicalAnchorV1,
) -> Stage9PublicationInputV1 {
    Stage9PublicationInputV1::new(
        input.identity().clone(),
        input.database().clone(),
        input.entry_anchor().clone(),
        visible_cutoff,
    )
    .unwrap()
}

fn legacy_input(cycle_id: &str, start_order: u64, end_order: u64) -> Stage9PublicationInputV1 {
    Stage9PublicationInputV1::new(
        Stage9PublicationInputIdentityV1::legacy_range(
            cycle_id,
            start_order,
            end_order,
            "preserved-v0-database",
            "explicit-pre-segment-history",
        )
        .unwrap(),
        CanonicalDatabaseIdentityV1::new(
            CANONICAL_EVIDENCE_APPLICATION_ID_V1,
            CANONICAL_EVIDENCE_USER_VERSION_V1,
            cycle_id,
        )
        .unwrap(),
        anchor(start_order),
        anchor(end_order),
    )
    .unwrap()
}

fn publish_stage9(
    state: &ProjectHistoryLifecycleV1,
    captured_at: &str,
    runtime_session_id: &str,
    runtime_turn_id: &str,
    _legacy_publication_label: &str,
    artifact_hash: Sha256Digest,
    inputs: Vec<Stage9PublicationInputV1>,
) -> Result<LifecycleEventV1, ProjectHistoryLifecycleError> {
    let triggering_cycle = state.state().segments().last().unwrap().logical_cycle_id();
    let report_close_order = inputs
        .iter()
        .filter(|input| input.database().cycle_id() == triggering_cycle)
        .map(|input| input.visible_cutoff_anchor().cycle_order())
        .max()
        .and_then(|order| order.checked_add(1))
        .ok_or(ProjectHistoryLifecycleError::IllegalTransition)?;
    state.publish_stage9(
        captured_at,
        runtime_session_id,
        runtime_turn_id,
        Stage9ArtifactSetV1::new(
            artifact_hash,
            artifact_hash,
            artifact_hash,
            artifact_hash,
            artifact_hash,
        ),
        anchor(report_close_order),
        inputs,
    )
}

fn terminal_bound(state: &ProjectHistoryLifecycleV1, suffix: u64) -> ProjectHistoryLifecycleV1 {
    let session = state.state().segments().last().unwrap().runtime_session_id();
    let cycle_entry_order =
        state.state().segment_entry_anchors().last().unwrap().canonical_cycle_order();
    let publish = publish_stage9(
        state,
        CAPTURED_AT,
        session,
        &format!("stage9-turn-{suffix}"),
        &format!("publication-{suffix}"),
        Sha256Digest::of_payload(format!("artifact-{suffix}").as_bytes()),
        cutoffs(state),
    )
    .unwrap();
    let published = applied(state, &publish);
    let prepare = published
        .prepare_terminal(
            CAPTURED_AT,
            session,
            &format!("prepare-turn-{suffix}"),
            &format!("prepared-{suffix}"),
            anchor(cycle_entry_order + 3),
            FINAL_TEXT,
        )
        .unwrap();
    let prepared = applied(&published, &prepare);
    let bind = prepared
        .bind_terminal(
            CAPTURED_AT,
            session,
            &format!("stop-turn-{suffix}"),
            anchor(cycle_entry_order + 3),
            FINAL_TEXT,
        )
        .unwrap();
    applied(&prepared, &bind)
}

fn one_session_three_cycles() -> (FirstAdmissionBundleV1, ProjectHistoryLifecycleV1) {
    let (bundle, cycle_1) = origin();
    let bound_1 = terminal_bound(&cycle_1, 1);
    let open_2 =
        bound_1.open_next_cycle(CAPTURED_AT, "session-1", "turn-2", "cycle-2", anchor(1)).unwrap();
    let cycle_2 = applied(&bound_1, &open_2);
    let bound_2 = terminal_bound(&cycle_2, 2);
    let open_3 =
        bound_2.open_next_cycle(CAPTURED_AT, "session-1", "turn-3", "cycle-3", anchor(1)).unwrap();
    (bundle, applied(&bound_2, &open_3))
}

fn lifecycle_head_golden_tuple(
    state: &ProjectHistoryLifecycleV1,
) -> (u64, u16, String, String, String, String, String) {
    let event = state.events().last().unwrap();
    assert_eq!(event.project_order(), state.head_order());
    assert_eq!(event.hash(), state.head_event_hash());
    assert_eq!(event.after_state_hash(), state.head_state_hash());
    (
        state.head_order(),
        event.kind().code(),
        event.event_id().to_owned(),
        Sha256Digest::of_payload(&event.encode()).to_string(),
        state.head_event_hash().to_string(),
        state.head_state_hash().to_string(),
        state.digest().to_string(),
    )
}

fn one_cycle_three_sessions() -> (FirstAdmissionBundleV1, ProjectHistoryLifecycleV1) {
    let (bundle, initial) = origin();
    let first_pause_event = initial
        .pause_segment(
            CAPTURED_AT,
            "source-turn-1",
            anchor(2),
            anchor(2),
            progress(),
            "handoff",
            "durable-stop",
        )
        .unwrap();
    let first_paused_state = applied(&initial, &first_pause_event);
    let session_two_event =
        first_paused_state.observe_formal_session(CAPTURED_AT, "session-2", "turn-2").unwrap();
    let state_with_session_two = applied(&first_paused_state, &session_two_event);
    let continuation_2 = state_with_session_two
        .continue_cycle(
            CAPTURED_AT,
            "source-turn-1",
            "session-2",
            "turn-2",
            anchor(2),
            anchor(2),
            anchor(3),
            progress(),
            "handoff",
            "durable-stop",
            ContinuationDetectionModeV1::ExplicitPause,
        )
        .unwrap();
    let session_2 = applied(&state_with_session_two, &continuation_2);
    let second_pause_event = session_2
        .pause_segment(
            CAPTURED_AT,
            "source-turn-2",
            anchor(4),
            anchor(4),
            progress(),
            "handoff",
            "durable-stop",
        )
        .unwrap();
    let second_paused_state = applied(&session_2, &second_pause_event);
    let session_three_event =
        second_paused_state.observe_formal_session(CAPTURED_AT, "session-3", "turn-3").unwrap();
    let state_with_session_three = applied(&second_paused_state, &session_three_event);
    let continuation_3 = state_with_session_three
        .continue_cycle(
            CAPTURED_AT,
            "source-turn-2",
            "session-3",
            "turn-3",
            anchor(4),
            anchor(4),
            anchor(5),
            progress(),
            "handoff",
            "durable-stop",
            ContinuationDetectionModeV1::ExplicitPause,
        )
        .unwrap();
    (bundle, applied(&state_with_session_three, &continuation_3))
}

#[test]
fn one_cycle_three_sessions_extends_e3_with_exact_heads_and_predecessors() {
    let (bundle, state) = one_cycle_three_sessions();
    let origin_head = bundle.head();
    let events = state.events();
    assert_eq!(events[0].project_order(), 4);
    assert_eq!(events[0].previous_event_hash(), origin_head.event_hash());
    assert_eq!(events[0].before_state_hash(), origin_head.state_hash());
    for pair in events.windows(2) {
        assert_eq!(pair[1].project_order(), pair[0].project_order() + 1);
        assert_eq!(pair[1].previous_event_hash(), pair[0].hash());
        assert_eq!(pair[1].before_state_hash(), pair[0].after_state_hash());
    }

    assert_eq!(
        state
            .state()
            .formal_sessions()
            .iter()
            .map(FormalSessionStateV1::project_session_sequence)
            .collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert_eq!(state.state().logical_cycles().len(), 1);
    assert_eq!(
        state
            .state()
            .segments()
            .iter()
            .map(CycleSegmentStateV1::session_work_sequence)
            .collect::<Vec<_>>(),
        vec![1, 1, 1]
    );
    assert_eq!(
        state
            .state()
            .segments()
            .iter()
            .map(CycleSegmentStateV1::cycle_segment_sequence)
            .collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    let segments = state.state().segments();
    assert_eq!(segments[0].continued_from_segment_id(), None);
    assert_eq!(segments[1].continued_from_segment_id(), Some(segments[0].segment_id()));
    assert_eq!(segments[2].continued_from_segment_id(), Some(segments[1].segment_id()));
    assert_ne!(segments[1].segment_id(), segments[0].segment_id());
    assert_ne!(segments[2].segment_id(), segments[1].segment_id());
    assert_eq!(state.continuations()[1].source_segment_id(), segments[1].segment_id());
    assert_eq!(state.continuations()[1].destination_session_id(), "session-3");
}

#[test]
fn base_state_decoder_rejects_none_skip_back_and_unknown_predecessors() {
    let (_, state) = one_cycle_three_sessions();
    let bytes = state.state().encode();
    let segments = state.state().segments();
    let unknown = format!("segment-v1-{}", "0".repeat(64));
    for invalid in [
        replace_segment_predecessor(&bytes, 1, None),
        replace_segment_predecessor(&bytes, 2, Some(segments[0].segment_id())),
        replace_segment_predecessor(&bytes, 2, Some(&unknown)),
    ] {
        assert_eq!(ProjectHistoryStateV1::decode(&invalid), Err(ProjectHistoryError::InvalidState));
    }

    let (_, cycles) = one_session_three_cycles();
    let cycle_segments = cycles.state().segments();
    let cross_cycle = replace_segment_predecessor(
        &cycles.state().encode(),
        2,
        Some(cycle_segments[1].segment_id()),
    );
    assert_eq!(ProjectHistoryStateV1::decode(&cross_cycle), Err(ProjectHistoryError::InvalidState));
}

#[test]
fn backward_source_anchors_fail_closed_for_explicit_and_detected_continuation() {
    let (_, active) = one_cycle_three_sessions();
    let active_before = (active.encode(), active.digest());

    assert_eq!(
        active.pause_segment(
            CAPTURED_AT,
            "source-turn-3",
            anchor(4),
            anchor(4),
            progress(),
            "handoff",
            "durable-stop",
        ),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );
    assert_eq!((active.encode(), active.digest()), active_before);

    let session_four_event =
        active.observe_formal_session(CAPTURED_AT, "session-4", "turn-4").unwrap();
    let state_with_session_four = applied(&active, &session_four_event);
    let observed_before = (state_with_session_four.encode(), state_with_session_four.digest());

    assert_eq!(
        state_with_session_four.continue_cycle(
            CAPTURED_AT,
            "source-turn-3",
            "session-4",
            "turn-4",
            anchor(4),
            anchor(4),
            anchor(6),
            progress(),
            "handoff",
            "detected-authority",
            ContinuationDetectionModeV1::DetectedOnNextSession,
        ),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );
    assert_eq!(
        (state_with_session_four.encode(), state_with_session_four.digest()),
        observed_before
    );
}

#[test]
fn stale_and_gapped_later_events_fail_closed_without_mutation() {
    let (bundle, sessions) = one_cycle_three_sessions();
    let initial = ProjectHistoryLifecycleV1::from_first_admission(&bundle).unwrap();
    let initial_before = (initial.encode(), initial.digest());
    assert_eq!(
        initial.apply(&sessions.events()[1]),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );
    assert_eq!((initial.encode(), initial.digest()), initial_before);

    let stale = publish_stage9(
        &initial,
        CAPTURED_AT,
        "session-1",
        "stale-stage9-turn",
        "stale-publication",
        Sha256Digest::of_payload(b"stale-artifact"),
        cutoffs(&initial),
    )
    .unwrap();
    let paused = applied(&initial, &sessions.events()[0]);
    let paused_before = (paused.encode(), paused.digest());
    assert_eq!(paused.apply(&stale), Err(ProjectHistoryLifecycleError::IllegalTransition));
    assert_eq!((paused.encode(), paused.digest()), paused_before);
}

#[test]
fn one_session_three_cycles_open_only_after_exact_terminal_bound() {
    let (_, cycle_1) = origin();
    assert_eq!(
        cycle_1.open_next_cycle(CAPTURED_AT, "session-1", "turn-2", "cycle-2", anchor(1)),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );
    let (_, cycle_3) = one_session_three_cycles();

    assert_eq!(cycle_3.phase(), LifecyclePhaseV1::Active);
    assert_eq!(cycle_3.state().formal_sessions().len(), 1);
    assert_eq!(
        cycle_3
            .state()
            .logical_cycles()
            .iter()
            .map(LogicalCycleStateV1::project_cycle_sequence)
            .collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert_eq!(
        cycle_3
            .state()
            .segments()
            .iter()
            .map(CycleSegmentStateV1::session_work_sequence)
            .collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert_eq!(
        cycle_3
            .state()
            .segments()
            .iter()
            .map(CycleSegmentStateV1::cycle_segment_sequence)
            .collect::<Vec<_>>(),
        vec![1, 1, 1]
    );
}

#[test]
fn new_session_next_cycle_requires_observation_then_open_with_exact_sequences() {
    let (_, cycle_1) = origin();
    let bound_1 = terminal_bound(&cycle_1, 31);
    let before = (bound_1.encode(), bound_1.digest());
    assert_eq!(
        bound_1.open_next_cycle(CAPTURED_AT, "session-2", "cycle-2-turn", "cycle-2", anchor(1),),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );
    assert_eq!((bound_1.encode(), bound_1.digest()), before);

    let observe = bound_1.observe_formal_session(CAPTURED_AT, "session-2", "cycle-2-turn").unwrap();
    assert_eq!(observe.kind(), LifecycleEventKindV1::FormalSessionObserved);
    assert_eq!(observe.kind().code(), 2);
    assert_eq!(observe.project_order(), bound_1.head_order() + 1);
    assert_eq!(observe.previous_event_hash(), bound_1.head_event_hash());
    assert_eq!(observe.before_state_hash(), bound_1.head_state_hash());
    assert_eq!(LifecycleEventV1::decode(&observe.encode()), Ok(observe.clone()));
    let observed = applied(&bound_1, &observe);
    assert_eq!(observed.phase(), LifecyclePhaseV1::TerminalBound);
    assert_eq!(
        observed
            .state()
            .formal_sessions()
            .iter()
            .map(FormalSessionStateV1::project_session_sequence)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(
        observed.apply(&observe).unwrap().disposition(),
        LifecycleDispositionV1::AlreadyPresent
    );
    assert_eq!(
        observed.observe_formal_session(CAPTURED_AT, "session-2", "reused-turn"),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );

    let open = observed
        .open_next_cycle(CAPTURED_AT, "session-2", "cycle-2-turn", "cycle-2", anchor(1))
        .unwrap();
    assert_eq!(open.kind(), LifecycleEventKindV1::LogicalCycleOpened);
    assert_eq!(open.project_order(), observe.project_order() + 1);
    assert_eq!(open.previous_event_hash(), observe.hash());
    assert_eq!(open.before_state_hash(), observe.after_state_hash());
    let cycle_2 = applied(&observed, &open);
    assert_eq!(cycle_2.phase(), LifecyclePhaseV1::Active);
    let opened_cycle = cycle_2.state().logical_cycles().last().unwrap();
    let origin_segment = cycle_2.state().segments().last().unwrap();
    assert_eq!(opened_cycle.logical_cycle_id(), "cycle-2");
    assert_eq!(opened_cycle.project_cycle_sequence(), 2);
    assert_eq!(origin_segment.runtime_session_id(), "session-2");
    assert_eq!(origin_segment.session_work_sequence(), 1);
    assert_eq!(origin_segment.cycle_segment_sequence(), 1);
    assert_eq!(origin_segment.continued_from_segment_id(), None);
    assert_eq!(
        lifecycle_head_golden_tuple(&cycle_2),
        (
            8,
            3,
            "event-v1-cb45e08b3607429d09918f79afe543cde4e0404c9458be33ce6f1c7933eae4ca".to_owned(),
            "1f06ac3cbf1d58319fbfe82147e2029ca1dfaaab010d916d16035080b4e8d1ed".to_owned(),
            "24f870f2fa25f6ebc6884010e38d3e3f5135663dddf2ad114891c79eb4cb7766".to_owned(),
            "60a9241d49bc1fd2aef2d7ae3fc876524d0b09cd2d7e66d8dfbe964fc2fc7a08".to_owned(),
            "a2fad8fb352a8ae6cf708403d25b92e3d47c7a649025b9372c2823ab1791491c".to_owned(),
        )
    );
}

#[test]
fn continuation_requires_preobserved_destination_and_preserves_paused_phase() {
    let (_, active) = origin();
    let pause = active
        .pause_segment(
            CAPTURED_AT,
            "source-turn",
            anchor(3),
            anchor(2),
            progress(),
            "handoff",
            "authority",
        )
        .unwrap();
    let paused = applied(&active, &pause);
    let before = (paused.encode(), paused.digest());
    assert_eq!(
        paused.continue_cycle(
            CAPTURED_AT,
            "source-turn",
            "session-2",
            "destination-turn",
            anchor(3),
            anchor(2),
            anchor(5),
            progress(),
            "handoff",
            "authority",
            ContinuationDetectionModeV1::ExplicitPause,
        ),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );
    assert_eq!((paused.encode(), paused.digest()), before);

    let observe =
        paused.observe_formal_session(CAPTURED_AT, "session-2", "destination-turn").unwrap();
    let observed = applied(&paused, &observe);
    assert_eq!(observed.phase(), LifecyclePhaseV1::Paused);
    let continuation = observed
        .continue_cycle(
            CAPTURED_AT,
            "source-turn",
            "session-2",
            "destination-turn",
            anchor(3),
            anchor(2),
            anchor(5),
            progress(),
            "handoff",
            "authority",
            ContinuationDetectionModeV1::ExplicitPause,
        )
        .unwrap();
    assert_eq!(continuation.kind(), LifecycleEventKindV1::CycleContinuationBound);
    let continued = applied(&observed, &continuation);
    let projection = continued.continuations().last().unwrap();
    assert_eq!(projection.source_last_anchor(), &anchor(2));
    assert_eq!(projection.source_exit_anchor(), &anchor(3));
    assert_eq!(projection.source_segment_cutoff_anchor(), &anchor(3));
    assert_eq!(projection.destination_entry_anchor(), &anchor(5));
    assert_eq!(continued.phase(), LifecyclePhaseV1::Active);
    assert_eq!(continued.state().formal_sessions().len(), 2);
    assert_eq!(continued.state().segments().last().unwrap().session_work_sequence(), 1);
}

#[derive(Clone, Copy)]
enum PendingBlockedMutation {
    ObserveAnother,
    Pause,
    Publish,
}

fn assert_pending_active_session_rules() {
    let (_, active) = origin();
    let observe_2 =
        active.observe_formal_session(CAPTURED_AT, "session-2", "destination-turn").unwrap();
    let pending_active = applied(&active, &observe_2);
    let pending_bytes = (pending_active.encode(), pending_active.digest());
    for mutation in [
        PendingBlockedMutation::ObserveAnother,
        PendingBlockedMutation::Pause,
        PendingBlockedMutation::Publish,
    ] {
        let result = match mutation {
            PendingBlockedMutation::ObserveAnother => {
                pending_active.observe_formal_session(CAPTURED_AT, "session-3", "other-turn")
            }
            PendingBlockedMutation::Pause => pending_active.pause_segment(
                CAPTURED_AT,
                "source-turn",
                anchor(2),
                anchor(2),
                progress(),
                "handoff",
                "authority",
            ),
            PendingBlockedMutation::Publish => publish_stage9(
                &pending_active,
                CAPTURED_AT,
                "session-1",
                "stage9-turn",
                "publication-while-pending",
                Sha256Digest::of_payload(b"artifact-while-pending"),
                cutoffs(&pending_active),
            ),
        };
        assert_eq!(result, Err(ProjectHistoryLifecycleError::IllegalTransition));
        assert_eq!((pending_active.encode(), pending_active.digest()), pending_bytes);
    }
    assert_eq!(
        pending_active.observe(&OrdinaryLifecycleObservationV1::Boundary(
            OrdinaryLifecycleBoundaryV1::OrdinaryStop,
        )),
        Ok(LifecycleDispositionV1::NoMutation)
    );
    assert_eq!((pending_active.encode(), pending_active.digest()), pending_bytes);
    assert_eq!(
        pending_active.continue_cycle(
            CAPTURED_AT,
            "source-turn",
            "session-2",
            "wrong-turn",
            anchor(2),
            anchor(2),
            anchor(3),
            progress(),
            "handoff",
            "authority",
            ContinuationDetectionModeV1::DetectedOnNextSession,
        ),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );
    let continuation = pending_active
        .continue_cycle(
            CAPTURED_AT,
            "source-turn",
            "session-2",
            "destination-turn",
            anchor(2),
            anchor(2),
            anchor(3),
            progress(),
            "handoff",
            "authority",
            ContinuationDetectionModeV1::DetectedOnNextSession,
        )
        .unwrap();
    assert_eq!(applied(&pending_active, &continuation).state().segments().len(), 2);
}

fn assert_pending_bound_session_rules() {
    let (_, cycle_1) = origin();
    let bound_1 = terminal_bound(&cycle_1, 61);
    let observe_next =
        bound_1.observe_formal_session(CAPTURED_AT, "session-2", "cycle-2-turn").unwrap();
    let pending_bound = applied(&bound_1, &observe_next);
    for (session_id, turn_id) in
        [("session-1", "cycle-2-turn"), ("session-2", "wrong-cycle-2-turn")]
    {
        assert_eq!(
            pending_bound.open_next_cycle(CAPTURED_AT, session_id, turn_id, "cycle-2", anchor(1),),
            Err(ProjectHistoryLifecycleError::IllegalTransition)
        );
    }
    let exact_open = pending_bound
        .open_next_cycle(CAPTURED_AT, "session-2", "cycle-2-turn", "cycle-2", anchor(1))
        .unwrap();
    assert_eq!(applied(&pending_bound, &exact_open).state().logical_cycles().len(), 2);
}

#[test]
fn returning_to_a_known_session_creates_a_new_segment() {
    let (_, already_segmented) = one_cycle_three_sessions();
    let before_reuse = (already_segmented.encode(), already_segmented.digest());
    let continuation = already_segmented.continue_cycle(
            CAPTURED_AT,
            "source-turn-3",
            "session-2",
            "return-turn",
            anchor(6),
            anchor(6),
            anchor(7),
            progress(),
            "handoff",
            "authority",
            ContinuationDetectionModeV1::DetectedOnNextSession,
        ).unwrap();
    let resumed = applied(&already_segmented, &continuation);
    assert_eq!(resumed.state().formal_sessions().len(), 3);
    assert_eq!(resumed.state().segments().len(), 4);
    assert_eq!(resumed.state().segments().last().unwrap().runtime_session_id(), "session-2");
    assert_eq!(resumed.continuations().last().unwrap().destination_session_work_sequence(), 2);
    let replayed = resumed.apply(&continuation).unwrap();
    assert_eq!(replayed.disposition(), LifecycleDispositionV1::AlreadyPresent);
    assert_eq!(replayed.into_lifecycle(), resumed);
    assert_eq!((already_segmented.encode(), already_segmented.digest()), before_reuse);
}

#[test]
fn pending_session_is_single_use_and_only_exact_next_consumers_are_legal() {
    assert_pending_active_session_rules();
    assert_pending_bound_session_rules();
}

#[test]
fn cross_session_continuation_expands_exact_projection_rows() {
    let (_, active) = origin();
    let observe =
        active.observe_formal_session(CAPTURED_AT, "session-2", "destination-turn").unwrap();
    let observed = applied(&active, &observe);
    let continuation = observed
        .continue_cycle(
            CAPTURED_AT,
            "source-turn",
            "session-2",
            "destination-turn",
            anchor(2),
            anchor(2),
            anchor(3),
            progress(),
            "handoff",
            "authority",
            ContinuationDetectionModeV1::DetectedOnNextSession,
        )
        .unwrap();
    let continued = applied(&observed, &continuation);
    let projection = ProjectHistoryProjectionRowsV1::from_lifecycle(&continued).unwrap();
    let rows = projection.rows();

    assert_eq!(
        rows.iter().map(ProjectHistoryProjectionRowV1::kind).collect::<Vec<_>>(),
        vec![
            FirstAdmissionProjectionKindV1::Project,
            FirstAdmissionProjectionKindV1::FormalSession,
            FirstAdmissionProjectionKindV1::FormalSession,
            FirstAdmissionProjectionKindV1::LogicalWorkCycle,
            FirstAdmissionProjectionKindV1::CycleSessionSegment,
            FirstAdmissionProjectionKindV1::CycleSessionSegment,
            FirstAdmissionProjectionKindV1::CanonicalAnchor,
            FirstAdmissionProjectionKindV1::CanonicalAnchor,
        ]
    );
    assert!(rows.iter().all(|row| {
        FirstAdmissionProjectionV1::decode(row.bytes())
            .is_ok_and(|value| value.kind() == row.kind())
    }));
    assert!(matches!(
        rows[2].columns(),
        ProjectHistoryProjectionColumnsV1::FormalSession {
            runtime_session_id,
            project_session_sequence: 2,
            first_observed_event_id,
            ..
        } if runtime_session_id == "session-2" && first_observed_event_id == observe.event_id()
    ));
    assert!(matches!(
        rows[5].columns(),
        ProjectHistoryProjectionColumnsV1::CycleSessionSegment {
            continued_from_segment_id: Some(_),
            opened_event_id,
            ..
        } if opened_event_id == continuation.event_id()
    ));
    assert!(matches!(
        rows[7].columns(),
        ProjectHistoryProjectionColumnsV1::CanonicalAnchor { project_event_id, .. }
            if project_event_id == continuation.event_id()
    ));
}

#[test]
fn detected_continuation_requires_the_exact_destination_predecessor_tail() {
    let (_, active) = origin();
    let observation =
        active.observe_formal_session(CAPTURED_AT, "session-2", "destination-turn").unwrap();
    let observed = applied(&active, &observation);

    for (source_exit, source_last, destination_entry) in
        [(anchor(2), anchor(1), anchor(3)), (anchor(2), anchor(2), anchor(4))]
    {
        assert_eq!(
            observed.continue_cycle(
                CAPTURED_AT,
                "source-turn",
                "session-2",
                "destination-turn",
                source_exit,
                source_last,
                destination_entry,
                progress(),
                "handoff",
                "authority",
                ContinuationDetectionModeV1::DetectedOnNextSession,
            ),
            Err(ProjectHistoryLifecycleError::IllegalTransition)
        );
    }

    let exact = observed
        .continue_cycle(
            CAPTURED_AT,
            "source-turn",
            "session-2",
            "destination-turn",
            anchor(2),
            anchor(2),
            anchor(3),
            progress(),
            "handoff",
            "authority",
            ContinuationDetectionModeV1::DetectedOnNextSession,
        )
        .unwrap();
    let continued = applied(&observed, &exact);
    let projection = continued.continuations().last().unwrap();
    assert_eq!(projection.source_exit_anchor(), projection.source_last_anchor());
    assert_eq!(projection.source_segment_cutoff_anchor(), projection.source_last_anchor());
    assert_eq!(
        projection.source_last_anchor().cycle_order().checked_add(1),
        Some(projection.destination_entry_anchor().cycle_order())
    );
    assert_eq!(
        observed.continue_cycle(
            CAPTURED_AT,
            "source-turn",
            "session-2",
            "destination-turn",
            anchor(2),
            anchor(2),
            anchor(3),
            progress(),
            "handoff",
            "authority",
            ContinuationDetectionModeV1::LegacyDetectedOnNextSession,
        ),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );
}

#[test]
fn same_session_next_cycle_expands_rows_and_exposes_storage_fields() {
    let (_, active) = origin();
    let bound = terminal_bound(&active, 77);
    let open =
        bound.open_next_cycle(CAPTURED_AT, "session-1", "next-turn", "cycle-2", anchor(1)).unwrap();
    assert_eq!(open.captured_at(), CAPTURED_AT);
    assert_eq!(open.runtime_session_id(), "session-1");
    assert_eq!(open.runtime_turn_id(), "next-turn");
    assert_eq!(open.logical_cycle_id(), Some("cycle-2"));
    assert!(open.segment_id().is_some());
    assert_eq!(
        LifecycleEventV1::decode(&open.encode()).unwrap().mutation_payload(),
        open.mutation_payload()
    );

    let cycle_2 = applied(&bound, &open);
    let rows = ProjectHistoryProjectionRowsV1::from_lifecycle(&cycle_2).unwrap();
    assert_eq!(rows.rows().len(), 10);
    assert!(matches!(
        rows.rows()[3].columns(),
        ProjectHistoryProjectionColumnsV1::LogicalWorkCycle {
            logical_cycle_id,
            project_cycle_sequence: 2,
            opened_event_id,
            ..
        } if logical_cycle_id == "cycle-2" && opened_event_id == open.event_id()
    ));
    assert!(matches!(
        rows.rows()[5].columns(),
        ProjectHistoryProjectionColumnsV1::CycleSessionSegment {
            runtime_session_id,
            session_work_sequence: 2,
            cycle_segment_sequence: 1,
            opened_event_id,
            ..
        } if runtime_session_id == "session-1" && opened_event_id == open.event_id()
    ));
    assert!(matches!(
        rows.rows()[7].columns(),
        ProjectHistoryProjectionColumnsV1::CanonicalAnchor { project_event_id, .. }
            if project_event_id == open.event_id()
    ));

    let head = FirstAdmissionHeadV1::new(
        cycle_2.state().registered_project_id().unwrap(),
        cycle_2.head_order(),
        cycle_2.head_event_hash(),
        cycle_2.head_state_hash(),
    )
    .unwrap();
    let head_bytes = head.encode();
    assert_eq!(FirstAdmissionHeadV1::decode(head.project_id(), &head_bytes).unwrap(), head);
    let mut malformed = head_bytes;
    malformed.push(0);
    assert_eq!(
        FirstAdmissionHeadV1::decode(head.project_id(), &malformed),
        Err(ProjectHistoryError::InvalidEncoding)
    );
}

#[test]
fn later_cycle_derives_new_publication_id_and_rejects_reused_preparation_id() {
    let (_, cycle_1) = origin();
    let bound_1 = terminal_bound(&cycle_1, 41);
    let open_2 = bound_1
        .open_next_cycle(CAPTURED_AT, "session-1", "cycle-2-turn", "cycle-2", anchor(1))
        .unwrap();
    let cycle_2 = applied(&bound_1, &open_2);
    let previous_publication_id = bound_1.stage9_snapshots().last().unwrap().publication_id();
    let publish_2 = publish_stage9(
        &cycle_2,
        CAPTURED_AT,
        "session-1",
        "stage9-turn-2",
        "publication-cycle-2",
        Sha256Digest::of_payload(b"artifact-cycle-2"),
        cutoffs(&cycle_2),
    )
    .unwrap();
    let published_2 = applied(&cycle_2, &publish_2);
    assert_ne!(
        published_2.stage9_snapshots().last().unwrap().publication_id(),
        previous_publication_id
    );
    let before_prepare = (published_2.encode(), published_2.digest());
    assert_eq!(
        published_2.prepare_terminal(
            CAPTURED_AT,
            "session-1",
            "prepare-turn-2",
            "prepared-41",
            anchor(4),
            FINAL_TEXT,
        ),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );
    assert_eq!((published_2.encode(), published_2.digest()), before_prepare);
}

#[test]
fn stage9_cutoff_rejects_exactly_at_or_after_next_same_cycle_entry() {
    let (_, active) = one_cycle_three_sessions();
    for invalid_order in [3, 4] {
        let mut invalid_cutoffs = cutoffs(&active);
        invalid_cutoffs[0] = with_visible_cutoff(&invalid_cutoffs[0], anchor(invalid_order));
        let before = (active.encode(), active.digest());
        assert_eq!(
            publish_stage9(
                &active,
                CAPTURED_AT,
                "session-3",
                "stage9-turn",
                &format!("publication-next-entry-{invalid_order}"),
                Sha256Digest::of_payload(b"artifact-next-entry"),
                invalid_cutoffs,
            ),
            Err(ProjectHistoryLifecycleError::IllegalTransition)
        );
        assert_eq!((active.encode(), active.digest()), before);
    }
}

#[test]
fn stage9_cutoff_cannot_pass_an_observed_source_exit_before_next_entry() {
    let (_, active) = origin();
    let pause = active
        .pause_segment(
            CAPTURED_AT,
            "source-turn",
            anchor(2),
            anchor(2),
            progress(),
            "handoff",
            "authority",
        )
        .unwrap();
    let paused = applied(&active, &pause);
    let observe =
        paused.observe_formal_session(CAPTURED_AT, "session-2", "destination-turn").unwrap();
    let observed = applied(&paused, &observe);
    let continuation = observed
        .continue_cycle(
            CAPTURED_AT,
            "source-turn",
            "session-2",
            "destination-turn",
            anchor(2),
            anchor(2),
            anchor(4),
            progress(),
            "handoff",
            "authority",
            ContinuationDetectionModeV1::ExplicitPause,
        )
        .unwrap();
    let continued = applied(&observed, &continuation);
    let mut invalid_cutoffs = cutoffs(&continued);
    invalid_cutoffs[0] = with_visible_cutoff(&invalid_cutoffs[0], anchor(3));
    let before = (continued.encode(), continued.digest());
    let rejection = publish_stage9(
        &continued,
        CAPTURED_AT,
        "session-2",
        "stage9-turn",
        "publication-past-source-exit",
        Sha256Digest::of_payload(b"artifact-past-source-exit"),
        invalid_cutoffs,
    )
    .unwrap_err();
    assert!(matches!(
        rejection,
        ProjectHistoryLifecycleError::PublicationCutoffMismatch {
            ref supplied,
            ref durable,
            ..
        } if supplied.as_ref() == &anchor(3) && durable.as_ref() == &anchor(2)
    ));
    assert_eq!((continued.encode(), continued.digest()), before);
    assert!(
        publish_stage9(
            &continued,
            CAPTURED_AT,
            "session-2",
            "stage9-turn",
            "publication-at-source-exit",
            Sha256Digest::of_payload(b"artifact-at-source-exit"),
            cutoffs(&continued),
        )
        .is_ok()
    );
}

#[test]
fn stage9_live_inputs_are_limited_to_the_triggering_logical_cycle() {
    let (_, cycle_1) = origin();
    let bound_1 = terminal_bound(&cycle_1, 51);
    let prior_cycle_inputs = cutoffs(&bound_1);
    let open_2 = bound_1
        .open_next_cycle(CAPTURED_AT, "session-1", "cycle-2-turn", "cycle-2", anchor(1))
        .unwrap();
    let cycle_2 = applied(&bound_1, &open_2);
    let current_cycle_inputs = cutoffs(&cycle_2);
    assert_eq!(current_cycle_inputs.len(), 1);
    assert!(current_cycle_inputs.iter().all(|input| input.database().cycle_id() == "cycle-2"));
    assert!(cycle_2.derive_stage9_input_snapshot_hash(&current_cycle_inputs).is_ok());

    let mut cross_cycle_inputs = prior_cycle_inputs;
    cross_cycle_inputs.extend(current_cycle_inputs.clone());
    let before = (cycle_2.encode(), cycle_2.digest());
    assert_eq!(
        publish_stage9(
            &cycle_2,
            CAPTURED_AT,
            "session-1",
            "stage9-turn-2",
            "publication-cross-cycle-input",
            Sha256Digest::of_payload(b"artifact-cross-cycle-input"),
            cross_cycle_inputs,
        ),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );
    assert_eq!((cycle_2.encode(), cycle_2.digest()), before);
    assert!(
        publish_stage9(
            &cycle_2,
            CAPTURED_AT,
            "session-1",
            "stage9-turn-2",
            "publication-cycle-local-input",
            Sha256Digest::of_payload(b"artifact-cycle-local-input"),
            current_cycle_inputs,
        )
        .is_ok()
    );
}

#[test]
fn nonterminal_phases_block_second_cycle_and_terminal_cycle_continuation() {
    let (_, active) = origin();
    let pause = active
        .pause_segment(
            CAPTURED_AT,
            "source-turn",
            anchor(2),
            anchor(2),
            progress(),
            "handoff",
            "authority",
        )
        .unwrap();
    let paused = applied(&active, &pause);
    let publish = publish_stage9(
        &active,
        CAPTURED_AT,
        "session-1",
        "stage9-turn",
        "publication-1",
        Sha256Digest::of_payload(b"artifact"),
        cutoffs(&active),
    )
    .unwrap();
    let published = applied(&active, &publish);
    let prepare = published
        .prepare_terminal(
            CAPTURED_AT,
            "session-1",
            "prepare-turn",
            "prepared-1",
            anchor(4),
            FINAL_TEXT,
        )
        .unwrap();
    let prepared = applied(&published, &prepare);
    let bind = prepared
        .bind_terminal(CAPTURED_AT, "session-1", "stop-turn", anchor(4), FINAL_TEXT)
        .unwrap();
    let bound = applied(&prepared, &bind);

    for state in [&active, &paused, &published, &prepared] {
        assert_eq!(
            state.open_next_cycle(CAPTURED_AT, "session-1", "next-turn", "cycle-2", anchor(1)),
            Err(ProjectHistoryLifecycleError::IllegalTransition)
        );
    }
    for state in [&published, &prepared, &bound] {
        assert_eq!(
            state.continue_cycle(
                CAPTURED_AT,
                "source-turn",
                "terminal-session",
                "terminal-turn",
                anchor(6),
                anchor(6),
                anchor(7),
                progress(),
                "handoff",
                "authority",
                ContinuationDetectionModeV1::DetectedOnNextSession,
            ),
            Err(ProjectHistoryLifecycleError::IllegalTransition)
        );
    }
    assert!(
        bound.open_next_cycle(CAPTURED_AT, "session-1", "next-turn", "cycle-2", anchor(1)).is_ok()
    );
}

#[test]
fn non_success_terminal_prepares_and_binds_without_a_false_stage9_publication() {
    let (bundle, active) = origin();
    assert!(active.stage9_snapshots().is_empty());
    assert_eq!(
        active.prepare_terminal(
            CAPTURED_AT,
            "session-1",
            "prepare-turn",
            "prepared-success",
            anchor(4),
            FINAL_TEXT,
        ),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );
    assert_eq!(
        active.prepare_non_success_terminal(
            CAPTURED_AT,
            "session-1",
            "prepare-turn",
            "prepared-non-success",
            anchor(4),
            FINAL_TEXT,
            anchor(4),
            "explicit user authority",
            "permanent Stage 9 cutoff conflict",
        ),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );

    let prepare = active
        .prepare_non_success_terminal(
            CAPTURED_AT,
            "session-1",
            "prepare-turn",
            "prepared-non-success",
            anchor(4),
            FINAL_TEXT,
            anchor(3),
            "explicit user authority",
            "permanent Stage 9 cutoff conflict",
        )
        .unwrap();
    assert!(prepare.mutation_payload().windows(4).any(|window| window == b"XTP2"));
    assert_eq!(LifecycleEventV1::decode(&prepare.encode()), Ok(prepare.clone()));
    let prepared = applied(&active, &prepare);
    assert_eq!(prepared.phase(), LifecyclePhaseV1::TerminalPrepared);
    assert!(prepared.stage9_snapshots().is_empty());
    let terminal = prepared.current_terminal_prepared().unwrap();
    assert_eq!(terminal.publication_id(), None);
    assert!(matches!(
        terminal.basis(),
        TerminalPreparationBasisV1::NonSuccess {
            blocking_judgment_anchor,
            authorization,
            reason,
        } if blocking_judgment_anchor == &anchor(3)
            && authorization == "explicit user authority"
            && reason == "permanent Stage 9 cutoff conflict"
    ));

    let bind = prepared
        .bind_terminal(CAPTURED_AT, "session-1", "stop-turn", anchor(4), FINAL_TEXT)
        .unwrap();
    let bound = applied(&prepared, &bind);
    assert_eq!(bound.phase(), LifecyclePhaseV1::TerminalBound);
    assert!(bound.stage9_snapshots().is_empty());
    assert_eq!(ProjectHistoryLifecycleV1::decode(&bundle, &bound.encode()), Ok(bound.clone()));
}

#[test]
fn user_terminated_terminal_targets_latest_active_cycle_and_preserves_authorization() {
    let (bundle, active) = one_session_three_cycles();
    let authorization = "작업_종료)";
    assert_eq!(active.phase(), LifecyclePhaseV1::Active);
    assert_eq!(active.state().logical_cycles().last().unwrap().logical_cycle_id(), "cycle-3");

    assert_eq!(
        active.prepare_user_terminated_terminal(
            CAPTURED_AT,
            "session-1",
            "terminate-turn",
            "prepared-user-terminated",
            anchor(2),
            FINAL_TEXT,
            "   ",
        ),
        Err(ProjectHistoryLifecycleError::Base(ProjectHistoryError::Blank(
            "user_terminated_authorization"
        )))
    );
    assert_eq!(
        active.prepare_user_terminated_terminal(
            CAPTURED_AT,
            "session-1",
            "terminate-turn",
            "prepared-user-terminated",
            anchor(1),
            FINAL_TEXT,
            authorization,
        ),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );

    let prepare = active
        .prepare_user_terminated_terminal(
            CAPTURED_AT,
            "session-1",
            "terminate-turn",
            "prepared-user-terminated",
            anchor(2),
            FINAL_TEXT,
            authorization,
        )
        .unwrap();
    assert!(prepare.mutation_payload().windows(4).any(|window| window == b"XTP3"));
    assert!(!prepare.mutation_payload().windows(4).any(|window| window == b"XTP2"));
    assert_eq!(LifecycleEventV1::decode(&prepare.encode()), Ok(prepare.clone()));

    let prepared = applied(&active, &prepare);
    assert_eq!(prepared.phase(), LifecyclePhaseV1::TerminalPrepared);
    let terminal = prepared.current_terminal_prepared().unwrap();
    assert_eq!(terminal.logical_cycle_id(), "cycle-3");
    assert_eq!(terminal.publication_id(), None);
    assert!(matches!(
        terminal.basis(),
        TerminalPreparationBasisV1::UserTerminated { authorization: stored }
            if stored == authorization
    ));

    let bind = prepared
        .bind_terminal(CAPTURED_AT, "session-1", "stop-turn", anchor(2), FINAL_TEXT)
        .unwrap();
    let bound = applied(&prepared, &bind);
    assert_eq!(bound.phase(), LifecyclePhaseV1::TerminalBound);
    assert_eq!(bound.current_terminal_bound().unwrap().logical_cycle_id(), "cycle-3");
    assert_eq!(ProjectHistoryLifecycleV1::decode(&bundle, &bound.encode()), Ok(bound.clone()));
}

#[test]
fn wrong_pause_preparation_and_terminal_anchor_fail_closed_while_delivery_message_is_ignored() {
    let (_, active) = origin();
    let pause_a = active
        .pause_segment(
            CAPTURED_AT,
            "source-turn",
            anchor(2),
            anchor(2),
            progress(),
            "handoff",
            "authority",
        )
        .unwrap();
    let pause_b = active
        .pause_segment(
            CAPTURED_AT,
            "source-turn",
            anchor(3),
            anchor(3),
            progress(),
            "handoff",
            "authority",
        )
        .unwrap();
    assert_eq!(pause_a.event_id(), pause_b.event_id());
    let paused = applied(&active, &pause_a);
    let before = (paused.encode(), paused.digest());
    assert_eq!(paused.apply(&pause_b), Err(ProjectHistoryLifecycleError::ConflictingReplay));
    assert_eq!((paused.encode(), paused.digest()), before);

    let publish = publish_stage9(
        &active,
        CAPTURED_AT,
        "session-1",
        "stage9-turn",
        "publication-1",
        Sha256Digest::of_payload(b"artifact"),
        cutoffs(&active),
    )
    .unwrap();
    let published = applied(&active, &publish);
    let terminal_event_a = published
        .prepare_terminal(
            CAPTURED_AT,
            "session-1",
            "prepare-turn",
            "prepared-a",
            anchor(4),
            FINAL_TEXT,
        )
        .unwrap();
    let terminal_event_b = published
        .prepare_terminal(
            CAPTURED_AT,
            "session-1",
            "prepare-turn",
            "prepared-b",
            anchor(4),
            FINAL_TEXT,
        )
        .unwrap();
    let terminal_state_a = applied(&published, &terminal_event_a);
    let terminal_state_b = applied(&published, &terminal_event_b);
    assert!(
        terminal_state_a.bind_terminal(
            CAPTURED_AT,
            "session-1",
            "stop-turn",
            anchor(4),
            "wrong message",
        )
        .is_ok()
    );
    let prepared_before_wrong_anchor = (terminal_state_a.encode(), terminal_state_a.digest());
    assert_eq!(
        terminal_state_a.bind_terminal(
            CAPTURED_AT,
            "session-1",
            "stop-turn",
            anchor(5),
            FINAL_TEXT,
        ),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );
    assert_eq!(
        (terminal_state_a.encode(), terminal_state_a.digest()),
        prepared_before_wrong_anchor
    );
    let bind_a = terminal_state_a
        .bind_terminal(CAPTURED_AT, "session-1", "stop-turn", anchor(4), FINAL_TEXT)
        .unwrap();
    let before_b = (terminal_state_b.encode(), terminal_state_b.digest());
    assert_eq!(
        terminal_state_b.apply(&bind_a),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );
    assert_eq!((terminal_state_b.encode(), terminal_state_b.digest()), before_b);
}

#[test]
fn terminal_preparation_session_boundary_is_basis_aware_and_bound_provenance_may_differ() {
    let (_, active) = one_cycle_three_sessions();
    let publish = publish_stage9(
        &active,
        CAPTURED_AT,
        "session-3",
        "stage9-turn",
        "publication-delivery-session",
        Sha256Digest::of_payload(b"artifact-delivery-session"),
        cutoffs(&active),
    )
    .unwrap();
    let published = applied(&active, &publish);
    let delivery_session = "delivery-session";
    let delivery_turn = "delivery-turn";
    let mut published_prepare = None;

    for (case, result, expected_allowed) in [
        (
            "published",
            published.prepare_terminal(
                CAPTURED_AT,
                delivery_session,
                delivery_turn,
                "prepared-published-delivery",
                anchor(8),
                FINAL_TEXT,
            ),
            true,
        ),
        (
            "non-success",
            active.prepare_non_success_terminal(
                CAPTURED_AT,
                delivery_session,
                delivery_turn,
                "prepared-non-success-delivery",
                anchor(8),
                FINAL_TEXT,
                anchor(7),
                "explicit user authority",
                "permanent Stage 9 cutoff conflict",
            ),
            false,
        ),
        (
            "user-terminated",
            active.prepare_user_terminated_terminal(
                CAPTURED_AT,
                delivery_session,
                delivery_turn,
                "prepared-user-terminated-delivery",
                anchor(8),
                FINAL_TEXT,
                "작업_종료)",
            ),
            false,
        ),
    ] {
        assert_eq!(result.is_ok(), expected_allowed, "{case}");
        if expected_allowed {
            published_prepare = result.ok();
        } else {
            assert_eq!(result, Err(ProjectHistoryLifecycleError::IllegalTransition));
        }
    }

    let prepared = applied(&published, &published_prepare.unwrap());
    let mut exact_bind = None;
    for (session, turn, expected_allowed) in [
        (delivery_session, delivery_turn, true),
        ("session-3", delivery_turn, true),
        (delivery_session, "different-delivery-turn", true),
    ] {
        let result = prepared.bind_terminal(CAPTURED_AT, session, turn, anchor(8), FINAL_TEXT);
        assert_eq!(result.is_ok(), expected_allowed, "{session}/{turn}");
        if expected_allowed {
            exact_bind = result.ok();
        } else {
            assert_eq!(result, Err(ProjectHistoryLifecycleError::IllegalTransition));
        }
    }
    assert_eq!(applied(&prepared, &exact_bind.unwrap()).phase(), LifecyclePhaseV1::TerminalBound);
}

#[test]
fn every_event_and_aggregate_codec_is_strict_replayable_and_deterministic() {
    let (bundle, sessions) = one_cycle_three_sessions();
    let final_state = terminal_bound(&sessions, 9);
    for event in final_state.events() {
        assert_eq!(LifecycleEventV1::decode(&event.encode()), Ok(event.clone()));
        let mut malformed = event.encode();
        malformed.push(0);
        assert_eq!(
            LifecycleEventV1::decode(&malformed),
            Err(ProjectHistoryLifecycleError::InvalidEncoding)
        );
    }
    let bytes = final_state.encode();
    assert_eq!(ProjectHistoryLifecycleV1::decode(&bundle, &bytes), Ok(final_state.clone()));
    assert_eq!(
        ProjectHistoryLifecycleV1::decode(&bundle, &bytes).unwrap().digest(),
        final_state.digest()
    );
    let replay = final_state.apply(final_state.events().last().unwrap()).unwrap();
    assert_eq!(replay.disposition(), LifecycleDispositionV1::AlreadyPresent);
    assert_eq!(replay.lifecycle().encode(), bytes);
    let mut malformed = bytes;
    malformed.push(0);
    assert_eq!(
        ProjectHistoryLifecycleV1::decode(&bundle, &malformed),
        Err(ProjectHistoryLifecycleError::InvalidEncoding)
    );

    let storage = bundle.storage_bytes();
    let mut origin_golden = Vec::new();
    for bytes in
        storage.event_envelopes().into_iter().chain(std::iter::once(storage.project_head()))
    {
        origin_golden.extend_from_slice(&u64::try_from(bytes.len()).unwrap().to_be_bytes());
        origin_golden.extend_from_slice(bytes);
    }
    assert_eq!(
        Sha256Digest::of_payload(&origin_golden).to_string(),
        "13eb398744a591f7f78330b416279422a477becf367f2349e137f8829c5f8964"
    );
    assert_eq!(bundle.final_state().encode(), final_state.first_admission().final_state().encode());
    let head = lifecycle_head_golden_tuple(&final_state);
    assert_eq!(
        (head.0, head.1, head.2.as_str()),
        (12, 8, "event-v1-5efc5ef32e0011d78f6d7cf5f196901419f184310311661191e715b1a7e758c5",)
    );
    let (_, repeated_sessions) = one_cycle_three_sessions();
    assert_eq!(head, lifecycle_head_golden_tuple(&terminal_bound(&repeated_sessions, 9)));
}

#[test]
fn stage9_identity_excludes_output_hashes_and_report_close_but_includes_asset_version() {
    let (_, active) = origin();
    let inputs = cutoffs(&active);
    let asset_version = Sha256Digest::of_payload(b"asset-version-v1");
    let first_artifacts = Stage9ArtifactSetV1::new(
        Sha256Digest::of_payload(b"index-a"),
        Sha256Digest::of_payload(b"manifest-a"),
        Sha256Digest::of_payload(b"styles-a"),
        Sha256Digest::of_payload(b"script-a"),
        asset_version,
    );
    let drifted_artifacts = Stage9ArtifactSetV1::new(
        Sha256Digest::of_payload(b"index-b"),
        Sha256Digest::of_payload(b"manifest-b"),
        Sha256Digest::of_payload(b"styles-b"),
        Sha256Digest::of_payload(b"script-b"),
        asset_version,
    );
    let first_close = anchor(3);
    let drifted_close = CanonicalAnchorV1::new(
        "different-report-close",
        3,
        Sha256Digest::of_payload(b"different-close-envelope"),
        Sha256Digest::of_payload(b"different-close-state"),
        1,
        Sha256Digest::of_payload(b"different-close-prefix"),
    )
    .unwrap();
    let derived = active.derive_stage9_publication_id(&inputs, asset_version).unwrap();
    let input_hash = active.derive_stage9_input_snapshot_hash(&inputs).unwrap();
    let first = active
        .publish_stage9(
            CAPTURED_AT,
            "session-1",
            "stage9-turn",
            first_artifacts,
            first_close,
            inputs.clone(),
        )
        .unwrap();
    let drifted = active
        .publish_stage9(
            CAPTURED_AT,
            "session-1",
            "stage9-turn",
            drifted_artifacts,
            drifted_close,
            inputs.clone(),
        )
        .unwrap();
    let first_published = applied(&active, &first);
    let drifted_published = applied(&active, &drifted);
    let first_snapshot = &first_published.stage9_snapshots()[0];
    let drifted_snapshot = &drifted_published.stage9_snapshots()[0];
    assert_eq!(first_snapshot.publication_id(), derived);
    assert_eq!(drifted_snapshot.publication_id(), derived);
    assert_eq!(first_snapshot.input_snapshot_hash(), input_hash);
    assert_ne!(
        first_snapshot.artifact_set().aggregate_digest(),
        drifted_snapshot.artifact_set().aggregate_digest()
    );
    assert_ne!(first_snapshot.report_close_anchor(), drifted_snapshot.report_close_anchor());
    assert_eq!(first.event_id(), drifted.event_id());
    assert_ne!(first.encode(), drifted.encode());
    assert_eq!(
        first_published.apply(&drifted),
        Err(ProjectHistoryLifecycleError::ConflictingReplay)
    );
    assert_ne!(
        active
            .derive_stage9_publication_id(&inputs, Sha256Digest::of_payload(b"asset-version-v2"),)
            .unwrap(),
        derived
    );
}

#[test]
fn stage9_live_rejects_legacy_range_before_hash_identity_and_publication() {
    let (_, active) = origin();
    let mut inputs = cutoffs(&active);
    inputs.push(legacy_input("legacy-cycle", 10, 12));
    let asset_version = Sha256Digest::of_payload(b"assets");
    let before = (active.encode(), active.digest());
    assert_eq!(
        active.derive_stage9_input_snapshot_hash(&inputs),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );
    assert_eq!(
        active.derive_stage9_publication_id(&inputs, asset_version),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );
    assert_eq!(
        active.publish_stage9(
            CAPTURED_AT,
            "session-1",
            "stage9-turn",
            Stage9ArtifactSetV1::new(
                Sha256Digest::of_payload(b"index"),
                Sha256Digest::of_payload(b"manifest"),
                Sha256Digest::of_payload(b"styles"),
                Sha256Digest::of_payload(b"script"),
                asset_version,
            ),
            anchor(3),
            inputs,
        ),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );
    assert_eq!((active.encode(), active.digest()), before);
    assert_eq!(
        CanonicalDatabaseIdentityV1::new(0, 1, "legacy-cycle"),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );
}

#[test]
fn stage9_snapshot_codec_version_separates_live_and_historical_validation() {
    let (_, active) = origin();
    let publish = publish_stage9(
        &active,
        CAPTURED_AT,
        "session-1",
        "stage9-turn",
        "publication-live",
        Sha256Digest::of_payload(b"artifact-live"),
        cutoffs(&active),
    )
    .unwrap();
    let published = applied(&active, &publish);
    let snapshot = &published.stage9_snapshots()[0];
    let legacy = legacy_input("legacy-cycle", 10, 12);
    let mut historical_inputs = snapshot.inputs().to_vec();
    historical_inputs.push(legacy.clone());

    let mut fields = decode_fields(&snapshot.encode());
    assert_eq!(fields[1], 2_u16.to_be_bytes().to_vec());
    fields[2] = snapshot_publication_id(snapshot, &historical_inputs).into_bytes();
    fields[12] = encode_list(
        &historical_inputs.iter().map(Stage9PublicationInputV1::encode).collect::<Vec<_>>(),
    );
    assert_eq!(
        Stage9SnapshotV1::decode(&encode_fields(&fields)),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );
    fields[1] = 1_u16.to_be_bytes().to_vec();
    let historical_bytes = encode_fields(&fields);
    let decoded = Stage9SnapshotV1::decode(&historical_bytes).unwrap();
    assert_eq!(decoded.encode(), historical_bytes);
    assert_eq!(decoded.inputs().last(), Some(&legacy));

    fields[1] = 3_u16.to_be_bytes().to_vec();
    assert_eq!(
        Stage9SnapshotV1::decode(&encode_fields(&fields)),
        Err(ProjectHistoryLifecycleError::InvalidEncoding)
    );
}

#[test]
fn stage9_public_apply_rejects_v1_while_stored_replay_preserves_exact_bytes() {
    let (bundle, active) = origin();
    let live = publish_stage9(
        &active,
        CAPTURED_AT,
        "session-1",
        "stage9-turn",
        "publication-live",
        Sha256Digest::of_payload(b"artifact-live"),
        cutoffs(&active),
    )
    .unwrap();
    let stored_v1 = rewrite_origin_publication_as_stored_v1(&active, &live);

    assert_eq!(active.apply(&stored_v1), Err(ProjectHistoryLifecycleError::IllegalTransition));
    let replay = active.replay_stored(&stored_v1).unwrap();
    assert_eq!(replay.disposition(), LifecycleDispositionV1::Applied);
    let historical = replay.into_lifecycle();
    assert_eq!(LifecycleEventV1::decode(&stored_v1.encode()), Ok(stored_v1));
    let aggregate_bytes = historical.encode();
    let decoded = ProjectHistoryLifecycleV1::decode(&bundle, &aggregate_bytes).unwrap();
    assert_eq!(decoded, historical);
    assert_eq!(decoded.encode(), aggregate_bytes);
}

#[test]
fn stage9_rejects_missing_coverage_and_report_close_at_the_visible_cutoff() {
    let (_, active) = origin();
    assert_eq!(
        active.derive_stage9_input_snapshot_hash(&[]),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );
    let inputs = cutoffs(&active);
    assert_eq!(
        active.publish_stage9(
            CAPTURED_AT,
            "session-1",
            "stage9-turn",
            Stage9ArtifactSetV1::new(
                Sha256Digest::of_payload(b"index"),
                Sha256Digest::of_payload(b"manifest"),
                Sha256Digest::of_payload(b"styles"),
                Sha256Digest::of_payload(b"script"),
                Sha256Digest::of_payload(b"assets"),
            ),
            anchor(2),
            inputs,
        ),
        Err(ProjectHistoryLifecycleError::IllegalTransition)
    );
}

#[test]
fn stage9_snapshot_precedes_publication_rejects_stage10_and_stays_frozen() {
    assert_eq!(ReportableStageV1::ALL.map(ReportableStageV1::code), [1, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert_eq!(
        ReportableStageV1::try_from_code(10),
        Err(ProjectHistoryLifecycleError::InvalidEncoding)
    );
    let (_, active) = origin();
    let publish = publish_stage9(
        &active,
        CAPTURED_AT,
        "session-1",
        "stage9-turn",
        "publication-1",
        Sha256Digest::of_payload(b"artifact"),
        cutoffs(&active),
    )
    .unwrap();
    let published = applied(&active, &publish);
    let snapshot = published.stage9_snapshots().last().unwrap();
    assert_eq!(snapshot.pre_publication_order(), publish.project_order() - 1);
    assert_eq!(snapshot.pre_publication_event_hash(), publish.previous_event_hash());
    assert_eq!(snapshot.pre_publication_state_hash(), publish.before_state_hash());
    let frozen = (snapshot.encode(), snapshot.digest());
    assert_eq!(Stage9SnapshotV1::decode(&frozen.0), Ok(snapshot.clone()));
    let mut fields = decode_fields(&frozen.0);
    fields[13][8] = 10;
    assert_eq!(
        Stage9SnapshotV1::decode(&encode_fields(&fields)),
        Err(ProjectHistoryLifecycleError::InvalidEncoding)
    );

    let prepare = published
        .prepare_terminal(
            CAPTURED_AT,
            "session-1",
            "prepare-turn",
            "prepared-1",
            anchor(4),
            FINAL_TEXT,
        )
        .unwrap();
    let prepared = applied(&published, &prepare);
    let bind = prepared
        .bind_terminal(CAPTURED_AT, "session-1", "stop-turn", anchor(4), FINAL_TEXT)
        .unwrap();
    let bound = applied(&prepared, &bind);
    assert_eq!(prepared.stage9_snapshots()[0].encode(), frozen.0);
    assert_eq!(bound.stage9_snapshots()[0].digest(), frozen.1);
    assert_eq!(prepared.current_terminal_prepared().unwrap().final_close_anchor(), &anchor(4));
    assert_eq!(bound.current_terminal_bound().unwrap().terminal_anchor(), &anchor(4));
    assert_eq!(
        bound.current_terminal_bound().unwrap().message_sha256(),
        Sha256Digest::of_payload(FINAL_TEXT.as_bytes())
    );
}

#[test]
fn ordinary_boundaries_and_stage_rows_are_no_mutation_while_active_or_paused() {
    let (_, active) = origin();
    let pause = active
        .pause_segment(
            CAPTURED_AT,
            "source-turn",
            anchor(2),
            anchor(2),
            progress(),
            "handoff",
            "authority",
        )
        .unwrap();
    let paused = applied(&active, &pause);
    let segment = active.state().segments()[0].segment_id();
    let observations = [
        OrdinaryLifecycleObservationV1::Boundary(OrdinaryLifecycleBoundaryV1::OrdinaryStop),
        OrdinaryLifecycleObservationV1::Boundary(OrdinaryLifecycleBoundaryV1::PreCompact),
        OrdinaryLifecycleObservationV1::Boundary(OrdinaryLifecycleBoundaryV1::PostCompact),
        OrdinaryLifecycleObservationV1::StageRow(
            OrdinaryStageRowObservationV1::new("cycle-1", segment, progress(), anchor(2)).unwrap(),
        ),
    ];
    for state in [&active, &paused] {
        for observation in &observations {
            let before = (state.encode(), state.digest());
            assert_eq!(state.observe(observation), Ok(LifecycleDispositionV1::NoMutation));
            assert_eq!((state.encode(), state.digest()), before);
        }
    }
}

#[test]
fn ordinary_stage_rows_reject_unknown_cycle_or_segment_without_mutation() {
    let (_, active) = origin();
    let segment = active.state().segments()[0].segment_id();
    let observations = [
        OrdinaryStageRowObservationV1::new("cycle-unknown", segment, progress(), anchor(2))
            .unwrap(),
        OrdinaryStageRowObservationV1::new("cycle-1", "segment-unknown", progress(), anchor(2))
            .unwrap(),
    ];
    let before = (active.encode(), active.digest());
    for observation in observations {
        assert_eq!(
            active.observe(&OrdinaryLifecycleObservationV1::StageRow(observation)),
            Err(ProjectHistoryLifecycleError::IllegalTransition)
        );
        assert_eq!((active.encode(), active.digest()), before);
    }
}

fn replace_segment_predecessor(
    state_bytes: &[u8],
    segment_index: usize,
    predecessor: Option<&str>,
) -> Vec<u8> {
    let mut state_fields = decode_fields(state_bytes);
    let mut segments = decode_list(&state_fields[5]);
    let mut segment_fields = decode_fields(&segments[segment_index]);
    segment_fields[5] = encode_optional_text(predecessor);
    segments[segment_index] = encode_fields(&segment_fields);
    state_fields[5] = encode_list(&segments);
    encode_fields(&state_fields)
}

fn decode_fields(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut offset = 0;
    let mut fields = Vec::new();
    while offset < bytes.len() {
        let expected_tag = u16::try_from(fields.len() + 1).unwrap();
        assert_eq!(u16::from_be_bytes(bytes[offset..offset + 2].try_into().unwrap()), expected_tag);
        let length =
            usize::try_from(u64::from_be_bytes(bytes[offset + 2..offset + 10].try_into().unwrap()))
                .unwrap();
        let start = offset + 10;
        let end = start + length;
        fields.push(bytes[start..end].to_vec());
        offset = end;
    }
    fields
}

fn encode_fields(fields: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (index, field) in fields.iter().enumerate() {
        bytes.extend_from_slice(&u16::try_from(index + 1).unwrap().to_be_bytes());
        bytes.extend_from_slice(&u64::try_from(field.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(field);
    }
    bytes
}

fn decode_list(bytes: &[u8]) -> Vec<Vec<u8>> {
    let count = usize::try_from(u64::from_be_bytes(bytes[..8].try_into().unwrap())).unwrap();
    let mut offset = 8;
    let mut values = Vec::new();
    for _ in 0..count {
        let length =
            usize::try_from(u64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap()))
                .unwrap();
        let start = offset + 8;
        let end = start + length;
        values.push(bytes[start..end].to_vec());
        offset = end;
    }
    assert_eq!(offset, bytes.len());
    values
}

fn encode_list(values: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&u64::try_from(values.len()).unwrap().to_be_bytes());
    for value in values {
        bytes.extend_from_slice(&u64::try_from(value.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(value);
    }
    bytes
}

fn snapshot_publication_id(
    snapshot: &Stage9SnapshotV1,
    inputs: &[Stage9PublicationInputV1],
) -> String {
    let input_bytes = inputs.iter().map(Stage9PublicationInputV1::encode).collect::<Vec<_>>();
    let digest = Sha256Digest::of_payload(&encode_fields(&[
        b"xavi.project-history-stage9-publication-id.v1".to_vec(),
        1_u16.to_be_bytes().to_vec(),
        snapshot.project_id().as_bytes().to_vec(),
        snapshot.triggering_cycle_id().as_bytes().to_vec(),
        snapshot.pre_publication_order().to_be_bytes().to_vec(),
        snapshot.pre_publication_event_hash().as_bytes().to_vec(),
        snapshot.pre_publication_state_hash().as_bytes().to_vec(),
        encode_list(&input_bytes),
        snapshot.renderer_format_version().to_be_bytes().to_vec(),
        snapshot.artifact_set().asset_version().as_bytes().to_vec(),
    ]));
    format!("publication-v1-{digest}")
}

fn rewrite_origin_publication_as_stored_v1(
    active: &ProjectHistoryLifecycleV1,
    live: &LifecycleEventV1,
) -> LifecycleEventV1 {
    let mut event_fields = decode_fields(&live.encode());
    let mut mutation_fields = decode_fields(&event_fields[14]);
    let mut snapshot_fields = decode_fields(&mutation_fields[1]);
    snapshot_fields[1] = 1_u16.to_be_bytes().to_vec();
    let snapshot_bytes = encode_fields(&snapshot_fields);
    mutation_fields[1] = snapshot_bytes.clone();
    event_fields[13] =
        origin_publication_after_state_hash(active, &snapshot_bytes).as_bytes().to_vec();
    event_fields[14] = encode_fields(&mutation_fields);
    let event_hash = later_event_hash_from_fields(&event_fields);
    event_fields[15] = event_hash.as_bytes().to_vec();
    LifecycleEventV1::decode(&encode_fields(&event_fields)).unwrap()
}

fn origin_publication_after_state_hash(
    active: &ProjectHistoryLifecycleV1,
    snapshot_bytes: &[u8],
) -> Sha256Digest {
    let empty = encode_list(&[]);
    Sha256Digest::of_payload(&encode_fields(&[
        b"xavi.project-history-later-state-digest.v1".to_vec(),
        1_u16.to_be_bytes().to_vec(),
        active.state().registered_project_id().unwrap().as_bytes().to_vec(),
        active.state().encode(),
        vec![3],
        encode_list(&[b"turn-1".to_vec()]),
        empty.clone(),
        empty.clone(),
        encode_list(&[snapshot_bytes.to_vec()]),
        empty.clone(),
        empty,
    ]))
}

fn later_event_hash_from_fields(event_fields: &[Vec<u8>]) -> Sha256Digest {
    let payload_hash = Sha256Digest::of_payload(&event_fields[14]);
    Sha256Digest::of_payload(&encode_fields(&[
        b"xavi.project-event.v1".to_vec(),
        1_u16.to_be_bytes().to_vec(),
        event_fields[2].clone(),
        event_fields[3].clone(),
        event_fields[4].clone(),
        event_fields[5].clone(),
        event_fields[6].clone(),
        1_u16.to_be_bytes().to_vec(),
        encode_present(&event_fields[7]),
        1_u16.to_be_bytes().to_vec(),
        encode_present(&event_fields[8]),
        encode_present(&event_fields[9]),
        encode_present(&event_fields[10]),
        event_fields[12].clone(),
        event_fields[13].clone(),
        event_fields[14].clone(),
        payload_hash.as_bytes().to_vec(),
        event_fields[11].clone(),
    ]))
}

fn encode_present(value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![1];
    bytes.extend_from_slice(&u64::try_from(value.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(value);
    bytes
}

fn encode_optional_text(value: Option<&str>) -> Vec<u8> {
    match value {
        None => vec![0],
        Some(value) => {
            let mut bytes = vec![1];
            bytes.extend_from_slice(&u64::try_from(value.len()).unwrap().to_be_bytes());
            bytes.extend_from_slice(value.as_bytes());
            bytes
        }
    }
}
