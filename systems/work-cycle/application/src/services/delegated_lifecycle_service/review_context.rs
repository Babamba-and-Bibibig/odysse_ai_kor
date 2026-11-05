//! Explicit omission submissions and passive inspection of the actual instruction/result chain.

use super::*;
use serde_json::{Value, json};
use ody_domain::canonical_delegation::followup::DelegatedFollowupEvent;
use ody_domain::raw_evidence::{RawEvidenceInput, RawEvidenceRecord};

/// Raw observations never supply canonical state-transition authority.
pub const OMISSION_KIND: &str = "DelegationOmissionReport";

/// The root's explicit account of information omitted from an instruction.
#[derive(serde::Deserialize)]
pub struct OmissionReportInput {
    /// Information that was missing.
    pub missing_information: String,
    /// Evidence that revealed the omission.
    pub discovery_basis: String,
    /// Effect on the assigned work.
    pub impact: String,
    /// Correction to consider after the actual final return.
    pub required_correction: String,
}

fn invalid(reason: &'static str) -> DelegatedLifecycleError {
    DelegatedLifecycleError::InvalidSource(reason)
}

impl OmissionReportInput {
    /// Reads the submission without deciding its meaning or dispatching it to the worker.
    /// # Errors
    /// Rejects malformed JSON and missing, blank, or NUL-containing fields.
    pub fn decode(bytes: &[u8]) -> DelegatedLifecycleResult<Self> {
        let value: Self =
            serde_json::from_slice(bytes).map_err(|_| invalid("invalid omission report JSON"))?;
        if [
            &value.missing_information,
            &value.discovery_basis,
            &value.impact,
            &value.required_correction,
        ]
        .iter()
        .any(|v| v.trim().is_empty() || v.contains('\0'))
        {
            return Err(invalid("omission report fields must be nonblank"));
        }
        Ok(value)
    }
}

/// Identity of an authenticated provider call; never supplied in the report body.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct OmissionActor {
    /// Actual admitted root session.
    pub session_id: String,
    /// Actual admitted root turn.
    pub turn_id: String,
    /// Actual provider call identifier.
    pub tool_use_id: String,
}

/// Stable event identity, including the actual call even when canonical state is unchanged.
#[must_use]
pub fn event_id(cycle_id: &str, actor: &OmissionActor) -> String {
    let key = json!([
        "delegation-omission-v1",
        cycle_id,
        actor.session_id,
        actor.turn_id,
        actor.tool_use_id
    ]);
    format!("delegation-omission-{}", Sha256Digest::of_payload(key.to_string().as_bytes()))
}

fn assignment(
    records: &[StoredCanonicalSource],
    view: &DurableDelegatedLifecycleView,
) -> DelegatedLifecycleResult<Value> {
    let injection =
        view.injection().ok_or_else(|| invalid("no delegated instruction is prepared"))?;
    let payload = injection.encode();
    let source = records
        .iter()
        .find(|r| {
            r.source().kind() == CanonicalSourceKind::InjectionBundle
                && r.source().payload() == payload
        })
        .ok_or_else(|| invalid("selected instruction source is missing"))?
        .source();
    let mut instruction = json!({"injection_record_id":source.record_id(), "followup_review_id":null, "followup_pre_id":null});
    // Each Pre is validated against the preceding final return and its single explicit review.
    // Keeping the latest actual Pre also covers reports submitted after its Returned event.
    for record in records {
        if let Some(data) = followup::decode(record)?
            && data.injection_id == source.record_id()
            && let DelegatedFollowupEvent::Pre { review_id, .. } = data.event
        {
            instruction["followup_review_id"] = json!(review_id);
            instruction["followup_pre_id"] = json!(record.source().record_id());
        }
    }
    Ok(json!({"cycle_id":injection.cycle_id(), "stage":injection.attempt().stage().number(),
        "attempt":injection.attempt().sequence().get(), "dispatch_id":injection.dispatch_id(),
        "logical_agent_id":injection.logical_agent_id(), "runtime_agent_id":view.runtime_agent_id(),
        "instruction":instruction}))
}

/// Constructs an attributed raw submission from one validated canonical snapshot.
/// # Errors
/// Rejects malformed input, an absent assignment, or an actor other than the current formal root.
pub fn prepare_omission(
    records: &[StoredCanonicalSource],
    state: CycleState,
    actor: &OmissionActor,
    body: &[u8],
    received_at: &str,
) -> DelegatedLifecycleResult<RawEvidenceInput> {
    OmissionReportInput::decode(body)?;
    let view = DelegatedLifecycleService::project_snapshot(records, state)?;
    let owner = latest_delegated_formal_owner(records)
        .ok_or_else(|| invalid("omission report lacks formal root authority"))?;
    if owner.runtime().runtime_session_ref().value() != Some(actor.session_id.as_str())
        || owner.runtime().runtime_turn_ref().value() != Some(actor.turn_id.as_str())
        || actor.tool_use_id.trim().is_empty()
    {
        return Err(invalid("omission report actor is not the admitted current root"));
    }
    let assignment = assignment(records, &view)?;
    let cycle = view.injection().unwrap().cycle_id();
    let head = records.last().ok_or_else(|| invalid("omission report has no canonical head"))?;
    let metadata = json!({"producer":"xavi_omission_report", "actor":actor,
        "authority_source_id":owner.record_id(), "assignment":assignment,
        "head_order":head.order().get(), "head_hash":head.source().envelope_hash().to_string(),
        "body_sha256":Sha256Digest::of_payload(body).to_string()});
    Ok(RawEvidenceInput {
        event_id: event_id(cycle, actor),
        cycle_id: cycle.to_owned(),
        user_turn_id: Some(actor.turn_id.clone()),
        kind: OMISSION_KIND.to_owned(),
        role_name: "Orchestra".to_owned(),
        summary: "위임 지시의 누락 정보 보고".to_owned(),
        body: std::str::from_utf8(body)
            .map_err(|_| invalid("omission body is not UTF-8"))?
            .to_owned(),
        metadata_json: metadata.to_string(),
        received_at: received_at.to_owned(),
    })
}

/// Verifies selected stored bytes, their digest, actual call, and canonical lineage at submission.
/// # Errors
/// Rejects corruption or a report that cannot be reconstructed from its retained snapshot.
pub fn validate_omission(
    records: &[StoredCanonicalSource],
    row: &RawEvidenceRecord,
) -> DelegatedLifecycleResult<Value> {
    let metadata: Value = serde_json::from_str(&row.metadata_json_raw)
        .map_err(|_| invalid("omission metadata is malformed"))?;
    let order = metadata["head_order"]
        .as_u64()
        .and_then(|v| usize::try_from(v).ok())
        .ok_or_else(|| invalid("omission head order is missing"))?;
    let prior = records
        .get(..order)
        .ok_or_else(|| invalid("omission head is outside the canonical snapshot"))?;
    let state = validate_records(prior)?.final_state;
    let actor: OmissionActor = serde_json::from_value(metadata["actor"].clone())
        .map_err(|_| invalid("omission actor is malformed"))?;
    let expected = prepare_omission(prior, state, &actor, row.body.as_bytes(), &row.created_at)?;
    if row.kind_raw != expected.kind
        || row.event_id != expected.event_id
        || row.cycle_id != expected.cycle_id
        || row.user_turn_id != expected.user_turn_id
        || row.role_name.as_deref() != Some(expected.role_name.as_str())
        || row.metadata_json_raw != expected.metadata_json
        || row.content_hash.as_deref()
            != Some(Sha256Digest::of_payload(row.body.as_bytes()).to_string().as_str())
    {
        return Err(invalid(
            "omission body, digest, actor or canonical lineage differs from stored evidence",
        ));
    }
    Ok(json!({"event_id":row.event_id,"row_id":row.row_id,"body":row.body,"provenance":metadata}))
}

/// Returns the initial/revised instructions, explicit reviews and actual latest final result.
/// This function reads no raw store; callers opt into joining those observations separately.
/// # Errors
/// Rejects invalid canonical lifecycle or undecodable selected instruction/result bytes.
pub fn inspect(
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> DelegatedLifecycleResult<Value> {
    let view = DelegatedLifecycleService::project_snapshot(records, state)?;
    let current = assignment(records, &view)?;
    let injection = view.injection().unwrap();
    let continuations = followup::observed(records)?;
    let mut instructions = Vec::new();
    let mut reviews = Vec::new();
    for record in records {
        if record.source().kind() == CanonicalSourceKind::InjectionBundle {
            let value = CompleteDelegatedInjection::decode(record.source().payload())?;
            if value.attempt() == injection.attempt() {
                instructions.push(json!({"record_id":record.source().record_id(), "kind":"InitialInstruction",
                    "related_source_record_ids":record.source().related_source_record_ids(), "purpose":value.purpose(),
                    "exact_prompt":std::str::from_utf8(value.exact_prompt()).map_err(|_|invalid("instruction is not UTF-8"))?}));
            }
        }
        if let Some(data) = initial_review::decode(record)?
            && record.before_state() == injection.state_fingerprint()
        {
            reviews.push(json!({"record_id":record.source().record_id(), "injection_record_id":data.injection_id,
                "decision":format!("{:?}",data.decision), "summary":data.summary,"rationale":data.rationale}));
        }
        if let Some(data) = followup::decode(record)?
            && data.injection_id == current["instruction"]["injection_record_id"].as_str().unwrap()
            && let DelegatedFollowupEvent::Review { summary, rationale, instruction } = data.event
        {
            instructions.push(json!({"record_id":record.source().record_id(), "kind":"FollowupReview",
                "predecessor_return_id":data.predecessor_record_id,"summary":summary,"rationale":rationale,"instruction":instruction}));
        }
        if let Some(pending) = continuations.iter().find(|p| {
            p.interruption_id().is_some()
                && p.review().record_id() == record.source().record_id()
                && p.bound().reservation().injection_record_id()
                    == current["instruction"]["injection_record_id"].as_str().unwrap()
        }) {
            instructions.push(json!({"record_id":record.source().record_id(),"kind":"InterruptedContinuation",
                "interruption_record_id":pending.interruption_id(),"instruction":pending.instruction(),
                "exact_review":std::str::from_utf8(record.source().payload()).map_err(|_|invalid("continuation review is not UTF-8"))?}));
        }
    }
    let result = match &view {
        DurableDelegatedLifecycleView::ResultReceivedUnjudged(result) => Some(result),
        DurableDelegatedLifecycleView::FollowupPending(pending) => pending.previous(),
        _ => None,
    };
    let result = result.map(|result| {
        Ok::<_, DelegatedLifecycleError>(json!({"record_id":result.return_record_id(),
            "sha256":Sha256Digest::of_payload(result.exact_payload()).to_string(),
            "byte_length":result.exact_payload().len(),
            "exact_payload":std::str::from_utf8(result.exact_payload()).map_err(|_|invalid("final return is not UTF-8"))?}))
    }).transpose()?;
    let waiting = view.awaiting_final_return();
    Ok(json!({"schema":"xavi.delegated_review.v1","assignment":current,"instructions":instructions,
        "initial_reviews":reviews,"latest_final_return":result,"awaiting_new_final":waiting}))
}
