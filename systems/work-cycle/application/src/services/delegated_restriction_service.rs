//! A root's explicit interpretation of a real user withdrawal, without replacing the worker.
//! Meaning belongs to the root. This service binds that judgment to evidence and only reduces
//! the original authority. It never parses natural-language prompts or infers cancellation.

use super::{
    canonical_evidence_service::CanonicalEvidenceService,
    control_boundary_service::{exact_recovery_authority, root_turn_recovery::latest_root},
    delegated_lifecycle_service::{
        DelegatedLifecycleService, DurableDelegatedLifecycleView, ValidatedDelegatedPrefix,
    },
};
use crate::ports::canonical_evidence_store::StoredCanonicalSource;
use ody_domain::{
    canonical_cycle::CycleState,
    canonical_delegation::{CompleteDelegatedInjection, restriction::RestrictedEffect},
    canonical_evidence::{
        CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
        CycleStateFingerprint, PersistedControlKind, PersistedCycleAction, ProvenanceRef,
        RuntimeProvenance,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeSet, num::NonZeroU64};

type Result<T> = std::result::Result<T, String>;
const SCHEMA: &str = "ody.delegated-restriction.v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceRef {
    record_id: String,
    order: u64,
    envelope_sha256: String,
}

impl SourceRef {
    fn of(row: &StoredCanonicalSource) -> Self {
        Self {
            record_id: row.source().record_id().into(),
            order: row.order().get(),
            envelope_sha256: row.source().envelope_hash().to_string(),
        }
    }
    fn resolve<'a>(&self, rows: &'a [StoredCanonicalSource]) -> Result<&'a StoredCanonicalSource> {
        rows.iter()
            .find(|r| r.order().get() == self.order && r.source().record_id() == self.record_id)
            .filter(|r| r.source().envelope_hash().to_string() == self.envelope_sha256)
            .ok_or_else(|| "withdrawal source changed or is absent".into())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    user_input_record_id: String,
    effects: Vec<String>,
    #[serde(default)]
    interrupt: bool,
    reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Restriction {
    schema: String,
    injection: SourceRef,
    root: SourceRef,
    user_input: SourceRef,
    stage: u8,
    attempt: u64,
    effects: Vec<String>,
    interrupt: bool,
    reason: String,
}

fn require(ok: bool, reason: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(reason.into()) }
}

fn scopes(names: &[String]) -> Result<BTreeSet<RestrictedEffect>> {
    let values = names
        .iter()
        .map(|name| RestrictedEffect::parse(name).map_err(str::to_owned))
        .collect::<Result<BTreeSet<_>>>()?;
    require(
        !values.is_empty() && values.len() == names.len(),
        "withdrawal needs distinct explicit effects",
    )?;
    Ok(values)
}

/// Identifies only the typed withdrawal record, not arbitrary runtime observations.
pub fn is_record(row: &StoredCanonicalSource) -> bool {
    matches!(row.action(), Some(PersistedCycleAction::Control(a)) if a.kind() == PersistedControlKind::DelegatedRestriction)
}

fn decode(row: &StoredCanonicalSource) -> Result<Restriction> {
    require(is_record(row), "not a delegated restriction")?;
    let data: Restriction =
        serde_json::from_slice(row.source().payload()).map_err(|e| e.to_string())?;
    require(data.schema == SCHEMA, "unknown delegated restriction schema")?;
    scopes(&data.effects)?;
    Ok(data)
}

fn author(rows: &[StoredCanonicalSource]) -> Result<RuntimeProvenance> {
    let root = latest_root(rows).ok_or("withdrawal requires the current formal root")?;
    let authority = exact_recovery_authority(rows).map_err(|e| e.to_string())?;
    require(
        root.source().runtime().runtime_session_ref().value()
            == Some(authority.runtime_session_id())
            && root.source().runtime().runtime_turn_ref().value().is_some(),
        "withdrawal root identity is incomplete",
    )?;
    Ok(RuntimeProvenance::new(
        root.source().runtime().runtime_session_ref().clone(),
        root.source().runtime().runtime_turn_ref().clone(),
        ProvenanceRef::known("root_logical_agent_id", authority.root_logical_agent_id())
            .map_err(|e| e.to_string())?,
        ProvenanceRef::Unavailable,
        ProvenanceRef::NotApplicable,
    ))
}

fn owner<'a>(
    rows: &'a [StoredCanonicalSource],
    injection: &CompleteDelegatedInjection,
) -> Result<&'a StoredCanonicalSource> {
    let bytes = injection.encode();
    rows.iter()
        .rev()
        .find(|r| {
            r.source().kind() == CanonicalSourceKind::InjectionBundle
                && r.source().payload() == bytes
        })
        .ok_or_else(|| "withdrawal instruction absent".into())
}

fn related(data: &Restriction) -> Vec<String> {
    let mut refs = vec![data.injection.record_id.clone(), data.root.record_id.clone()];
    if !refs.contains(&data.user_input.record_id) {
        refs.push(data.user_input.record_id.clone());
    }
    refs
}

fn validate(
    row: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
    view: &DurableDelegatedLifecycleView,
) -> Result<()> {
    let data = decode(row)?;
    let injection = view.injection().ok_or("withdrawal lacks a current assignment")?;
    require(
        !matches!(
            view,
            DurableDelegatedLifecycleView::ResultReceivedUnjudged(_)
                | DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(_)
        ),
        "worker already returned; inspect its actual result",
    )?;
    let original = data.injection.resolve(prior)?;
    let root = latest_root(prior).ok_or("withdrawal root absent")?;
    let input = data.user_input.resolve(prior)?;
    let source = row.source();
    require(
        SourceRef::of(owner(prior, injection)?) == data.injection
            && data.root == SourceRef::of(root)
            && data.stage == injection.attempt().stage().number()
            && data.attempt == injection.attempt().sequence().get()
            && source.cycle_id() == injection.cycle_id()
            && source.stage() == injection.attempt().stage()
            && source.role() == CanonicalRole::Orchestra
            && source.kind() == CanonicalSourceKind::RuntimeBoundary
            && source.runtime() == &author(prior)?
            && row.before_state() == injection.state_fingerprint()
            && row.after_state() == row.before_state()
            && prior.last().is_some_and(|head| head.after_state() == row.before_state()),
        "withdrawal changed current root, assignment or state",
    )?;
    require(
        input.source().kind() == CanonicalSourceKind::UserBoundary
            && input.source().role() == CanonicalRole::User
            && input.order() > original.order()
            && input.order() <= root.order()
            && input.source().runtime().runtime_session_ref()
                == root.source().runtime().runtime_session_ref(),
        "withdrawal must reference an actual subsequent input from the current user session",
    )?;
    require(!data.reason.trim().is_empty(), "withdrawal reason is absent")?;
    let id = format!("delegated-restriction-{}", source.payload_hash());
    require(
        source.record_id() == id
            && source.source_ref() == format!("root-withdrawal:{id}")
            && source.related_source_record_ids() == related(&data),
        "withdrawal identity or related evidence changed",
    )
}

/// Uses the already validated lifecycle prefix instead of recursively replaying it.
pub(crate) fn validate_record_from_prefix(
    row: &StoredCanonicalSource,
    prefix: &ValidatedDelegatedPrefix<'_>,
) -> Result<()> {
    validate(row, prefix.records(), &prefix.view().map_err(|e| e.to_string())?)
}

/// Writes one state-neutral restriction through the existing append/CAS boundary.
pub fn append(
    service: &CanonicalEvidenceService,
    rows: &[StoredCanonicalSource],
    state: CycleState,
    injection_id: &str,
    expected_root_id: &str,
    request: &str,
    at: &str,
) -> Result<String> {
    let request: Request = serde_json::from_str(request).map_err(|e| e.to_string())?;
    scopes(&request.effects)?;
    let view =
        DelegatedLifecycleService::project_snapshot(rows, state).map_err(|e| e.to_string())?;
    let injection = view.injection().ok_or("no current worker instruction")?;
    let original = owner(rows, injection)?;
    require(
        original.source().record_id() == injection_id,
        "restriction selected a different assignment",
    )?;
    let root = latest_root(rows).ok_or("current root absent")?;
    require(
        root.source().record_id() == expected_root_id,
        "withdrawal caller's root was superseded",
    )?;
    let input = rows
        .iter()
        .find(|r| r.source().record_id() == request.user_input_record_id)
        .ok_or("withdrawal user input absent")?;
    let data = Restriction {
        schema: SCHEMA.into(),
        injection: SourceRef::of(original),
        root: SourceRef::of(root),
        user_input: SourceRef::of(input),
        stage: injection.attempt().stage().number(),
        attempt: injection.attempt().sequence().get(),
        effects: request.effects,
        interrupt: request.interrupt,
        reason: request.reason,
    };
    let payload = serde_json::to_vec(&data).map_err(|e| e.to_string())?;
    let id = format!(
        "delegated-restriction-{}",
        ody_domain::canonical_evidence::Sha256Digest::of_payload(&payload)
    );
    if let Some(old) = rows.iter().find(|r| r.source().record_id() == id) {
        require(old.source().payload() == payload, "restriction replay changed original bytes")?;
        return Ok(id);
    }
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.clone(),
            cycle_id: injection.cycle_id().into(),
            source_ref: format!("root-withdrawal:{id}"),
            stage: injection.attempt().stage(),
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::RuntimeBoundary,
            captured_at: at.into(),
            runtime: author(rows)?,
            related_source_record_ids: related(&data),
        },
        payload,
    )
    .map_err(|e| e.to_string())?;
    let projection = super::code_change_evidence::projection(source.payload());
    let order = rows.last().ok_or("restriction prefix absent")?.order().get();
    let candidate = StoredCanonicalSource::new(
        NonZeroU64::new(order.checked_add(1).ok_or("order overflow")?).unwrap(),
        source.clone(),
        CycleStateFingerprint::of(state),
        CycleStateFingerprint::of(state),
        Some(
            PersistedCycleAction::control(
                state,
                PersistedControlKind::DelegatedRestriction,
                projection.clone(),
            )
            .map_err(|e| e.to_string())?,
        ),
    );
    validate(&candidate, rows, &view)?;
    service
        .append_control_action(
            state,
            order,
            source,
            PersistedControlKind::DelegatedRestriction,
            projection,
        )
        .map_err(|e| e.to_string())?;
    Ok(id)
}

/// Reduction is cumulative for the same attempt, including revised instructions and followup.
#[derive(Default, Debug)]
pub struct ActiveRestrictions {
    /// Union of explicit reductions for this attempt.
    pub effects: BTreeSet<RestrictedEffect>,
    /// Original evidence, in persisted order.
    pub record_ids: Vec<String>,
    /// Permission to request interruption, never proof that it happened.
    pub interrupt_requested: bool,
}

/// Projects restrictions from the caller's validated immutable snapshot.
pub fn active(
    rows: &[StoredCanonicalSource],
    injection: &CompleteDelegatedInjection,
) -> Result<ActiveRestrictions> {
    let mut active = ActiveRestrictions::default();
    let instruction = owner(rows, injection)?;
    let inherits = rows.iter().any(|r| super::stage_transition::is_record(r)
        && r.order() < instruction.order());
    for row in rows.iter().filter(|r| {
        is_record(r)
            && r.source().cycle_id() == injection.cycle_id()
            && (r.before_state() == injection.state_fingerprint()
                || (inherits && r.order() < instruction.order()))
    }) {
        let data = decode(row)?;
        if row.source().cycle_id() == injection.cycle_id()
            && ((data.stage == injection.attempt().stage().number()
            && data.attempt == injection.attempt().sequence().get())
                || (inherits && row.order() < instruction.order()))
        {
            active.effects.extend(scopes(&data.effects)?);
            active.record_ids.push(row.source().record_id().into());
            active.interrupt_requested |= data.interrupt;
        }
    }
    Ok(active)
}

impl ActiveRestrictions {
    /// An opaque execution may perform any of these withdrawn host effects.
    pub fn execution_held(&self) -> bool {
        self.effects.iter().any(|effect| effect.requires_execution_hold())
    }
    /// A managed program is opaque and may also write product files internally.
    pub fn deny_program_start(&self) -> Result<()> {
        require(
            self.effects.is_empty(),
            "user withdrew effects this program may perform; preserve the existing reservation/results and inspect delegation restriction",
        )
    }
}

/// Notification carries a reference; its text cannot grant execution authority.
pub fn notice_message(record_id: &str) -> String {
    format!(
        "Ody user withdrawal recorded: {record_id}. Read delegation restriction for your original assignment. Do not start withdrawn effects. Preserve started calls and actual results; this notice is not a new task or proof of cancellation."
    )
}

/// Facts for the current actor; a returned worker is never offered a wake-up or interrupt.
pub fn describe(
    rows: &[StoredCanonicalSource],
    state: CycleState,
    injection_id: &str,
) -> Result<Value> {
    let view =
        DelegatedLifecycleService::project_snapshot(rows, state).map_err(|e| e.to_string())?;
    let injection = view.injection().ok_or("no current worker instruction")?;
    let original = owner(rows, injection)?;
    require(
        original.source().record_id() == injection_id,
        "restriction query selected another assignment",
    )?;
    let active = active(rows, injection)?;
    let inputs = rows
        .iter()
        .filter(|r| {
            r.order() > original.order() && r.source().kind() == CanonicalSourceKind::UserBoundary
        })
        .map(|r| json!({"record_id":r.source().record_id(),"source_ref":r.source().source_ref()}))
        .collect::<Vec<_>>();
    let target = (view.awaiting_final_return()
        && !matches!(view, DurableDelegatedLifecycleView::EarlyStopReceivedAwaitingPost(_)))
    .then(|| view.runtime_agent_id())
    .flatten();
    let notice = target.zip(active.record_ids.last()).map(
        |(target, id)| json!({"tool":"followup_task","target":target,"message":notice_message(id)}),
    );
    let interrupt = target
        .filter(|_| active.interrupt_requested)
        .map(|target| json!({"tool":"interrupt_agent","target":target}));
    Ok(json!({"schema":SCHEMA,"injection_record_id":injection_id,"user_inputs":inputs,
        "root_record_id":latest_root(rows).map(|r|r.source().record_id()),
        "restriction_record_ids":active.record_ids,"effects":active.effects.iter().map(|v|v.name()).collect::<Vec<_>>(),
        "notify_current_worker":notice,"interrupt_current_worker":interrupt,"execution_authorized":false,
        "instruction":"Root records only an explicit actual user withdrawal with input-json {user_input_record_id,effects:[execution|permission-request|gui-interaction|product-write],interrupt:false,reason}. Read the actual user input before interpreting it. Scopes only reduce current authorization; no automatic expiry or regrant. Unknown program side effects require holding new execution when GUI/permission is withdrawn. Read-only work, permitted edits and existing results retain their original authority. A notice/interrupt response is not delivery, process cancellation, execution end or final return proof."}))
}
