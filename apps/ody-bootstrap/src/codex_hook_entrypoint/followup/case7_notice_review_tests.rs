//! New hook-actor probes; they do not claim an actual host notification was delivered.
use super::*;
use std::num::NonZeroU64;

fn root_evidence() -> Vec<StoredCanonicalSource> {
    let raw = serde_json::json!({"hook_event_name":"UserPromptSubmit","session_id":"notice-session",
        "turn_id":"current-root","prompt":FORMAL_CYCLE_START_MARKER});
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: "notice-root".into(),
            cycle_id: "notice-probe".into(),
            source_ref: "observed:notice-root".into(),
            stage: CanonicalStage::UserRequest,
            role: CanonicalRole::User,
            kind: CanonicalSourceKind::UserBoundary,
            captured_at: "observed-start".into(),
            related_source_record_ids: vec![],
            runtime: RuntimeProvenance::new(
                ProvenanceRef::known("hook", "notice-session").unwrap(),
                ProvenanceRef::known("hook", "current-root").unwrap(),
                ProvenanceRef::known("hook", "orchestra").unwrap(),
                ProvenanceRef::NotApplicable,
                ProvenanceRef::NotApplicable,
            ),
        },
        serde_json::to_vec(&raw).unwrap(),
    )
    .unwrap();
    let state = ody_domain::canonical_evidence::CycleStateFingerprint::of(CycleState::start());
    vec![StoredCanonicalSource::new(NonZeroU64::MIN, source, state, state, None)]
}

fn event(phase: &str, turn: &str, agent: Option<&str>) -> CodexHookInput {
    let mut raw = serde_json::json!({"hook_event_name":phase,"session_id":"notice-session","turn_id":turn,
        "tool_name":"collaboration.followup_task","tool_use_id":"notice-call",
        "tool_input":{"target":"observed-worker","message":"stored fact"},"tool_response":{"accepted":true}});
    if let Some(agent) = agent {
        raw["agent_id"] = serde_json::json!(agent);
    }
    CodexHookInput::parse(serde_json::to_vec(&raw).unwrap()).unwrap()
}

#[test]
fn review_notice_uses_the_current_formal_sender_for_fact_delivery() {
    let records = root_evidence();
    assert!(notice_sender_is_authorized(&event("PreToolUse", "current-root", None), &records));
    assert!(notice_sender_is_authorized(&event("PostToolUse", "current-root", None), &records));
}

#[test]
fn review_notice_rejects_unknown_turn_and_child_claiming_root_identity() {
    let records = root_evidence();
    for phase in ["PreToolUse", "PostToolUse"] {
        assert!(!notice_sender_is_authorized(&event(phase, "unknown-turn", None), &records));
        assert!(!notice_sender_is_authorized(
            &event(phase, "current-root", Some("another-agent")),
            &records
        ));
    }
}
