//! Opt-in, per-check verification evidence. The canonical injection and raw return remain
//! the only storage. Preparation is a pure projection, not an execution or permission cache.

use super::delegated_lifecycle_service::followup;
use crate::ports::canonical_evidence_store::StoredCanonicalSource;
use ody_domain::canonical_cycle::CanonicalStage;
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjection, DelegatedAttempt, DelegatedDispatchPhase, Stage8CheckMatrix,
    Stage8CheckState,
};
use ody_domain::canonical_evidence::{CanonicalRole, CanonicalSourceKind, PersistedCycleAction};
use ody_domain::canonical_recovery::runtime::{CompletedReturnSource, RuntimeRecoveryEvent};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Program-captured inputs and execution receipts for explicitly selected managed contracts.
pub mod managed;
pub mod result;
pub(crate) mod validation_context;
use validation_context::ValidationContext;
use std::collections::{BTreeMap, BTreeSet};

type Result<T> = std::result::Result<T, String>;

/// Explicit selection; ordinary UTF-8 and historical JSON do not opt in.
pub const REQUEST_SCHEMA: &str = "ody.stage8-work-request.v1";
const PLAN_SCHEMA: &str = "ody.stage8-work-plan.v1";
const RESULT_SCHEMA: &str = "ody.stage8-execution.v1";

/// Current root input guidance, shared by dispatch and next-operation.
pub const INPUT_GUIDANCE: &str = "Use the current task and complete required check list. Preserve any fixed definition exactly. For a new definition use definition.version 3 with explicit requires_success per check ([] for independent checks); do not submit caller hashes or a copied stored plan. In current_task identify prerequisite artifacts, responsible role/stage, completion evidence and check-specific host requirements, applicable permission evidence or unknowns, and explicit user exclusions with their sources. Distinguish OS consent, host sandbox permission and actual test dependencies. Earlier injection success is not current permission; reuse an authorization only if it covers the exact current invocation. Match explicit exclusions to actual command branches; a locked definition requires the stored revision, not prose-only omissions. Request permission only for included effects not already authorized. verification prepare captures inputs and reports dispatch_preflight/definition_locked_by; it grants no execution or host permission, and dispatch recaptures inputs. The adapter records local preparation unavailability per check; shared frozen/scope failures still reject preparation. Missing preparation is UNRUN, never manufactured FAIL. Distinguish byte dependencies, execution_order and successful predecessors; confirmed FAIL does not stop independent selected checks. Historical definitions 1/2 retain their original policy; installation does not upgrade a locked definition. A reusable candidate is current adopted PASS only after successful predecessors; pending prerequisites do not invalidate the candidate. Do not seal while independent selected checks remain runnable, except on actual recorded withdrawal or reviewed changed input. Once managed verification is selected, legacy/free-form cannot replace it; worker Pre can lock the definition before any check runs. Preserve that definition and the current role; a narrow command/preparation change or explicit user exclusion uses a reviewed cycle transition with verification_revision. Follow the resulting stage_work_input constraint for the new request. New goals, architecture or acceptance conditions remain unperformed requirements in the report; a new cycle requires a real user Start and approval. Inspect original unresolved runs instead of restarting reservations. Review new inputs with the original assignment's verification review-inputs before judging its actual return. See ody_doc/verification-reuse.md for the request schema; the worker's Test starter and injected argv own execution, input-review waiting and final sealing rules.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceRef {
    record_id: String,
    order: u64,
    payload_sha256: String,
    envelope_sha256: String,
}

impl SourceRef {
    fn of(record: &StoredCanonicalSource) -> Self {
        Self {
            record_id: record.source().record_id().into(),
            order: record.order().get(),
            payload_sha256: record.source().payload_hash().to_string(),
            envelope_sha256: record.source().envelope_hash().to_string(),
        }
    }
}

/// A captured input identity. Managed requests cannot submit these values directly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    /// Identifies the product/binary/check branch/helper/fixture/config and exact scope.
    pub key: String,
    /// Digest computed by the input producer; v2 dispatch always recaptures it.
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum Action {
    Execute,
    Adopt { source: SourceRef },
    Undetermined,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Check {
    id: String,
    acceptance: String,
    inputs: Vec<Input>,
    environment_sensitive: bool,
    action: Action,
    reason: String,
    // All relevant canonical changes between the original execution and this dispatch cutoff.
    reviewed_changes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    cycle_id: String,
    attempt: u64,
    session: String,
    turn: String,
    cutoff: SourceRef,
    approval: SourceRef,
    plan: SourceRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimePaths {
    #[serde(rename = "TMPDIR", default, skip_serializing_if = "Option::is_none")]
    temporary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    runtime_root: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    input_roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    output_roots: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Work {
    schema: String,
    current_task: String,
    change_summary: String,
    // Whole attempt inputs stay frozen even when only one check-specific input changed.
    frozen_inputs: Vec<Input>,
    checks: Vec<Check>,
    execution_order: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    verification_evidence_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    runtime_paths: Option<RuntimePaths>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    binding: Option<Binding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    managed: Option<managed::ManagedPlan>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Execution {
    schema: String,
    frozen_before: Vec<Input>,
    frozen_after: Vec<Input>,
    executed: Vec<String>,
}

fn decode(text: &str) -> Result<Option<Work>> {
    let Ok(value) = serde_json::from_str::<Value>(text) else { return Ok(None) };
    if !matches!(value.get("schema").and_then(Value::as_str), Some(REQUEST_SCHEMA | PLAN_SCHEMA | managed::REQUEST_SCHEMA | managed::PLAN_SCHEMA | managed::REVISION_REQUEST_SCHEMA | managed::REVISION_PLAN_SCHEMA)) {
        return Ok(None);
    }
    if !matches!(value["schema"].as_str(), Some(managed::REVISION_REQUEST_SCHEMA | managed::REVISION_PLAN_SCHEMA)) {
        require(value["managed"].get("definition_revision").is_none(),
            "historical plans cannot carry a definition revision field")?;
    }
    // Decode from the original bytes so duplicate keys are errors, not last-value-wins.
    serde_json::from_str(text)
        .map(Some)
        .map_err(|error| format!("selective verification input: {error}"))
}

/// Selects the explicit version without interpreting arbitrary caller JSON as a new contract.
pub fn is_declared(text: &str) -> bool {
    serde_json::from_str::<Value>(text).ok().is_some_and(|v| {
        matches!(v.get("schema").and_then(Value::as_str), Some(REQUEST_SCHEMA | PLAN_SCHEMA | managed::REQUEST_SCHEMA | managed::PLAN_SCHEMA | managed::REVISION_REQUEST_SCHEMA | managed::REVISION_PLAN_SCHEMA))
    })
}

/// Chooses the immutable output declaration from prepared work, never returned JSON.
pub fn output_contract(text: &str) -> Result<Option<&'static str>> {
    let Some(work) = decode(text)? else { return Ok(None) };
    shape(&work)?;
    use ody_domain::canonical_delegation::{self as contract,revised_matrix};
    let revised=work.managed.as_ref().is_some_and(|m| m.definition_revision.is_some());
    Ok(Some(match (managed::prerequisites::enabled(&work),revised) {
        (true,true) => revised_matrix::INDEPENDENT_OUTPUT_CONTRACT,
        (true,false) => contract::STAGE8_INDEPENDENT_CHECK_MATRIX_OUTPUT_CONTRACT,
        (false,true) => revised_matrix::OUTPUT_CONTRACT,
        (false,false) => contract::STAGE8_SELECTIVE_CHECK_MATRIX_OUTPUT_CONTRACT,
    }))
}

fn require(condition: bool, detail: &str) -> Result<()> {
    if condition { Ok(()) } else { Err(detail.into()) }
}

fn nonblank(text: &str) -> bool {
    !text.trim().is_empty() && !text.contains('\0')
}

fn inputs_valid(inputs: &[Input]) -> bool {
    !inputs.is_empty()
        && inputs.iter().all(|input| {
            nonblank(&input.key)
                && input.sha256.len() == 64
                && input.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        })
        && inputs.iter().map(|input| &input.key).collect::<BTreeSet<_>>().len() == inputs.len()
}

fn same_inputs(a: &[Input], b: &[Input]) -> bool {
    let map = |items: &[Input]| {
        items.iter().map(|item| (item.key.clone(), item.sha256.clone())).collect::<BTreeMap<_, _>>()
    };
    inputs_valid(a) && inputs_valid(b) && map(a) == map(b)
}

fn shape(work: &Work) -> Result<()> {
    managed::validate_plan(work)?;
    require(
        nonblank(&work.current_task) && nonblank(&work.change_summary),
        "current task and change review are required",
    )?;
    require(
        inputs_valid(&work.frozen_inputs),
        "whole-attempt source/envelope/binary inputs are required",
    )?;
    require(
        ["source", "envelope", "binary"]
            .iter()
            .all(|key| work.frozen_inputs.iter().any(|i| i.key == *key)),
        "frozen inputs must cover whole source, envelope and binary (or explicit absence)",
    )?;
    require(!work.checks.is_empty(), "the complete required check list must not be empty")?;
    let mut ids = BTreeSet::new();
    for check in &work.checks {
        require(
            !check.id.is_empty()
                && check.id.trim() == check.id
                && !check.id.chars().any(char::is_control)
                && ids.insert(&check.id),
            "required check IDs are blank, duplicate or invalid",
        )?;
        require(
            nonblank(&check.acceptance) && nonblank(&check.reason)
                && (inputs_valid(&check.inputs) || managed::unavailable(work, &check.id).is_some() && check.inputs.is_empty()),
            "each check needs acceptance, related inputs and an actual impact decision",
        )?;
        require(
            check.reviewed_changes.iter().collect::<BTreeSet<_>>().len()
                == check.reviewed_changes.len(),
            "duplicate change review reference",
        )?;
    }
    let runs = work
        .checks
        .iter()
        .filter(|c| c.action == Action::Execute)
        .map(|c| &c.id)
        .collect::<BTreeSet<_>>();
    managed::prerequisites::validate_order(work)?;
    require(
        work.execution_order.iter().collect::<BTreeSet<_>>() == runs
            && work.execution_order.len() == runs.len(),
        "execution order must contain exactly the checks selected for new execution",
    )
}

fn latest(
    records: &[StoredCanonicalSource],
    kind: CanonicalSourceKind,
) -> Result<&StoredCanonicalSource> {
    records
        .iter()
        .rev()
        .find(|record| record.source().kind() == kind)
        .ok_or_else(|| format!("missing canonical {kind:?}"))
}

fn source<'a>(
    records: &'a [StoredCanonicalSource],
    reference: &SourceRef,
) -> Result<&'a StoredCanonicalSource> {
    let record = records
        .iter()
        .find(|record| record.source().record_id() == reference.record_id)
        .ok_or("referenced verification source is absent")?;
    require(SourceRef::of(record) == *reference, "verification source hash/order was changed")?;
    Ok(record)
}

fn plan(injection: &CompleteDelegatedInjection) -> Result<Option<Work>> {
    if !injection.declares_selective_verification_contract() {
        return Ok(None);
    }
    let work = decode(injection.stage_work_input())?
        .ok_or("selective contract has no current work plan")?;
    require(
        matches!(work.schema.as_str(), PLAN_SCHEMA | managed::PLAN_SCHEMA | managed::REVISION_PLAN_SCHEMA) && work.binding.is_some(),
        "selective contract requires the bound work plan",
    )?;
    shape(&work)?;
    Ok(Some(work))
}

fn return_injection(
    records: &[StoredCanonicalSource],
    record: &StoredCanonicalSource,
) -> Result<std::rc::Rc<CompleteDelegatedInjection>> {
    let context = ValidationContext::new(records);
    require(
        followup::is_return(record)
            && record.source().stage() == CanonicalStage::Verification
            && record.source().role() == CanonicalRole::Test,
        "reuse source is not an actual Stage 8 return",
    )?;
    // Both initial and followup returns preserve the injection as the first direct relation.
    let id = record
        .source()
        .related_source_record_ids()
        .first()
        .ok_or("return has no injection owner")?;
    let owner = records
        .iter()
        .find(|candidate| candidate.source().record_id() == id)
        .ok_or("return injection is absent")?;
    require(
        owner.order() < record.order()
            && owner.source().kind() == CanonicalSourceKind::InjectionBundle,
        "return injection cutoff/owner is invalid",
    )?;
    let injection =
        context.instruction(owner).map_err(|e| e.to_string())?;
    require(
        injection.cycle_id() == record.source().cycle_id()
            && record.source().runtime().logical_agent_id().value()
                == Some(injection.logical_agent_id())
            && record.source().runtime().parent_logical_agent_id().value()
                == Some(injection.expected_logical_parent_id()),
        "return belongs to another cycle or owner",
    )?;
    Ok(injection)
}

fn changes(records: &[StoredCanonicalSource], after: u64) -> Vec<String> {
    let context = ValidationContext::new(records);
    records
        .iter()
        .filter(|r| {
            r.order().get() > after
                && (super::code_change_evidence::is_record(r)
                    || (super::stage_transition::is_record(r)
                        && context.transition(r).is_ok_and(|t| t.verification_revision.is_some()))
                    || matches!(
                        r.source().kind(),
                        CanonicalSourceKind::UserBoundary
                            | CanonicalSourceKind::OrchestraPlan
                            | CanonicalSourceKind::UserApproval
                    )
                    || ((followup::is_return(r)
                        || super::runtime_recovery_service::decode(r).ok().flatten().is_some_and(
                            |data| matches!(data.event, RuntimeRecoveryEvent::ReturnProof(_)),
                        ))
                        && matches!(
                            r.source().stage(),
                            CanonicalStage::Implementation | CanonicalStage::Correction
                        )))
        })
        .map(|r| r.source().record_id().to_owned())
        .collect()
}

// A retained completion may veto reuse, but is never an adopted PASS or an accepted matrix.
// Its execution/owner authority is still validated by canonical recovery at this same prefix.
fn observed_matrix(
    records: &[StoredCanonicalSource],
    row: &StoredCanonicalSource,
) -> Result<Option<std::rc::Rc<Stage8CheckMatrix>>> {
    let context = ValidationContext::new(records);
    if row.source().stage() != CanonicalStage::Verification {
        return Ok(None);
    }
    if followup::is_return(row) {
        return context.matrix(return_injection(records, row)?.as_ref(), row.source().payload()).map(Some);
    }
    let Some(data) = super::runtime_recovery_service::decode(row).map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    let RuntimeRecoveryEvent::ReturnProof(proof) = data.event else { return Ok(None) };
    let owner = records
        .iter()
        .find(|r| r.source().record_id() == proof.injection_id)
        .ok_or("retained return has no original injection")?;
    require(
        owner.order() < row.order()
            && owner.source().kind() == CanonicalSourceKind::InjectionBundle
            && owner.source().payload_hash() == proof.injection_hash
            && row.source().payload_hash() == data.source_hash,
        "retained return source identity differs",
    )?;
    let injection =
        context.instruction(owner).map_err(|e| e.to_string())?;
    require(
        injection.cycle_id() == row.source().cycle_id(),
        "retained return crosses cycle scope",
    )?;
    let body = CompletedReturnSource::decode(row.source().payload()).map_err(|e| e.to_string())?;
    require(
        ody_domain::canonical_evidence::Sha256Digest::of_payload(&body.final_payload)
            == proof.final_hash,
        "retained final differs from its recorded hash",
    )?;
    context.matrix(&injection, &body.final_payload).map(Some)
}

fn reuse_blockers(records: &[StoredCanonicalSource], after: u64, check_id: &str) -> Vec<Value> {
    records
        .iter()
        .filter(|r| r.order().get() > after)
        .filter_map(|row| {
            let reason = match observed_matrix(records, row) {
                Ok(Some(matrix))
                    if matrix.rows().iter().any(|r| {
                        r.check_id() == check_id && r.state() == Stage8CheckState::Fail
                    }) =>
                {
                    "newer-fail"
                }
                Err(_) => "unclassifiable-verification",
                _ => return None,
            };
            Some(json!({"source":SourceRef::of(row),"reason":reason}))
        })
        .collect()
}

fn validate_selection(work: &Work, records: &[StoredCanonicalSource]) -> Result<()> {
    let context = ValidationContext::new(records);
    shape(work)?;
    let approval = latest(records, CanonicalSourceKind::UserApproval)?;
    // Once execution may have started, keep the entire required set under this approval.
    // An unexecuted instruction still permits the existing, authorized Revise path.
    for record in
        records.iter().rev().filter(|r| r.source().kind() == CanonicalSourceKind::InjectionBundle
            && work.managed.as_ref().is_none_or(|m| m.definition_revision.is_none()))
    {
        let injection = context.instruction(record)
            .map_err(|e| e.to_string())?;
        if injection.approval_evidence_record_id() == Some(approval.source().record_id())
            && records.iter().any(|r| {
                r.source().related_source_record_ids().first().map(String::as_str)
                    == Some(record.source().record_id())
                    && (followup::is_return(r)
                        || matches!(r.action(),
                        Some(PersistedCycleAction::DelegatedDispatch(action))
                        if action.boundary().phase() == DelegatedDispatchPhase::PreToolUse))
            })
            && let Some(previous) = context.plan(&injection)?
        {
            require(
                work.checks.iter().map(|c| &c.id).collect::<BTreeSet<_>>()
                    == previous.checks.iter().map(|c| &c.id).collect(),
                "retry changed the complete required check list under the same approval",
            )?;
            break;
        }
    }
    validate_adoptions(work, records)?;
    managed::validate_selection(work, records)
}

fn validate_adoptions(work: &Work, records: &[StoredCanonicalSource]) -> Result<()> {
    let unavailable = work.checks.iter().filter(|c| managed::unavailable(work,&c.id).is_some())
        .map(|c| c.id.as_str()).collect();
    validate_adoption_checks_with_unavailable(&work.checks, records, &unavailable)
}

fn validate_adoption_checks(checks: &[Check], records: &[StoredCanonicalSource]) -> Result<()> {
    validate_adoption_checks_with_unavailable(checks,records,&BTreeSet::new())
}

fn validate_adoption_checks_with_unavailable(checks: &[Check], records: &[StoredCanonicalSource], unavailable: &BTreeSet<&str>) -> Result<()> {
    let context = ValidationContext::new(records);
    let approval = latest(records, CanonicalSourceKind::UserApproval)?;
    for check in checks {
        let Action::Adopt { source: reference } = &check.action else { continue };
        require(
            !check.environment_sensitive,
            "external/GUI/OS-sensitive checks require current execution, not local hash reuse",
        )?;
        let origin = source(records, reference)?;
        let injection = return_injection(records, origin)?;
        require(
            injection.approval_evidence_record_id() == Some(approval.source().record_id())
                && injection.cycle_id() == approval.source().cycle_id(),
            "PASS reuse crosses cycle or approval scope",
        )?;
        let original = context.plan(&injection)?.ok_or("historical PASS has no per-check input contract; preserve it but do not automatically adopt it")?;
        managed::revision::validate_continuity(check, &original, records, origin.order().get())?;
        let matrix = context
            .matrix(&injection, origin.source().payload())
            .map_err(|e| e.to_string())?;
        context.report_summary(&injection, &matrix)?;
        // A corrected explanation may be the direct source, but not a same-attempt rerun
        // that hid an earlier failed item while leaving another item FAIL.
        for earlier in records.iter().filter(|r| {
            r.order() < origin.order()
                && followup::is_return(r)
                && r.source().related_source_record_ids().first()
                    == origin.source().related_source_record_ids().first()
        }) {
            require(
                !followup::would_replace_actual_failure_with_records(
                    &injection,
                    earlier.source().payload(),
                    origin.source().payload(), records,
                ),
                "PASS source replaced an actual failure in the same attempt",
            )?;
        }
        let before = original
            .checks
            .iter()
            .find(|c| c.id == check.id)
            .ok_or("original check ID is absent")?;
        require(
            before.action == Action::Execute
                && !before.environment_sensitive
                && matrix
                    .rows()
                    .iter()
                    .any(|row| row.check_id() == check.id && row.state() == Stage8CheckState::Pass),
            "adoption must point directly to the original successful execution, never another adoption",
        )?;
        require(
            before.acceptance == check.acceptance && (unavailable.contains(check.id.as_str()) || same_inputs(&before.inputs, &check.inputs)),
            "acceptance or related product/binary/check/helper/fixture/config inputs changed",
        )?;
        require(
            check.reviewed_changes == changes(records, origin.order().get()),
            "impact review does not cover the changes since the original PASS",
        )?;
        for later in records.iter().filter(|r| r.order() > origin.order()) {
            require(
                !matches!(
                    later.source().kind(),
                    CanonicalSourceKind::UserApproval | CanonicalSourceKind::OrchestraPlan
                ),
                "intervening approval/plan change invalidates the old PASS even after A-B-A",
            )?;
        }
        let blockers = reuse_blockers(records, origin.order().get(), &check.id);
        require(
            blockers.is_empty(),
            &format!(
                "newer FAIL or unclassifiable verification blocks old PASS reuse: {}",
                blockers
                    .iter()
                    .filter_map(|b| b["source"]["record_id"].as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        )?;
    }
    Ok(())
}

/// Checks caller input before protected dispatch starts. Legacy bytes are not transformed.
pub fn preflight(text: &str, records: &[StoredCanonicalSource]) -> Result<()> {
    let _context = ValidationContext::new(records);
    require(!managed::selected(records) || managed::is_managed(text),
        "this cycle selected managed verification; submit v2 or the current stored revision's v3 contract")?;
    if let Some(work) = decode(text)? {
        require(
            matches!(work.schema.as_str(), REQUEST_SCHEMA | managed::REQUEST_SCHEMA | managed::REVISION_REQUEST_SCHEMA) && work.binding.is_none(),
            "compose a fresh request; do not submit a previous bound plan",
        )?;
        validate_selection(&work, records)?;
    }
    Ok(())
}

/// Produces a fresh, bounded instruction from current decisions and canonical references.
pub fn prepare(
    text: &str,
    records: &[StoredCanonicalSource],
    attempt: DelegatedAttempt,
    session: &str,
    turn: &str,
) -> Result<String> {
    preflight(text, records)?;
    let Some(mut work) = decode(text)? else { return Ok(text.into()) };
    require(
        attempt.stage() == CanonicalStage::Verification,
        "selective verification requires Stage 8",
    )?;
    let cutoff = records.last().ok_or("dispatch has no canonical cutoff")?;
    work.schema = if work.managed.as_ref().is_some_and(|m| m.definition_revision.is_some()) {
        managed::REVISION_PLAN_SCHEMA
    } else if work.managed.is_some() { managed::PLAN_SCHEMA } else { PLAN_SCHEMA }.into();
    work.binding = Some(Binding {
        cycle_id: cutoff.source().cycle_id().into(),
        attempt: attempt.sequence().get(),
        session: session.into(),
        turn: turn.into(),
        cutoff: SourceRef::of(cutoff),
        approval: SourceRef::of(latest(records, CanonicalSourceKind::UserApproval)?),
        plan: SourceRef::of(latest(records, CanonicalSourceKind::OrchestraPlan)?),
    });
    serde_json::to_string(&work).map_err(|e| e.to_string())
}

/// Validates the saved plan at reservation and exact replay using that injection's prior prefix.
pub fn validate_injection(
    injection: &CompleteDelegatedInjection,
    records: &[StoredCanonicalSource],
) -> Result<()> {
    let context = ValidationContext::new(records);
    if injection.attempt().stage() == CanonicalStage::Verification {
        require(!managed::selected(records) || managed::is_managed(injection.stage_work_input()),
            "a stored managed policy cannot be disabled by another input format")?;
    }
    require(
        !is_declared(injection.stage_work_input())
            || injection.declares_selective_verification_contract(),
        "explicit selective work input lacks its declared return contract",
    )?;
    let Some(work) = context.plan(injection)? else { return Ok(()) };
    require(injection.declares_revised_verification_contract()
        == work.managed.as_ref().is_some_and(|m| m.definition_revision.is_some()),
        "instruction output version differs from its definition revision")?;
    require(injection.declares_independent_verification_contract() == managed::prerequisites::enabled(&work),
        "instruction output policy differs from definition.version")?;
    let binding = work.binding.as_ref().ok_or("plan binding is absent")?;
    require(
        binding.cycle_id == injection.cycle_id()
            && binding.attempt == injection.attempt().sequence().get()
            && binding.session == injection.expected_runtime_session_id()
            && binding.turn == injection.expected_runtime_turn_id(),
        "verification plan owner/cycle/attempt differs from the injection",
    )?;
    require(
        records.last().is_some_and(|r| SourceRef::of(r) == binding.cutoff)
            && Some(source(records, &binding.approval)?.source().record_id())
                == injection.approval_evidence_record_id()
            && Some(source(records, &binding.plan)?.source().record_id())
                == injection.orchestra_plan_record_id(),
        "verification plan cutoff/approval/plan differs from current authority",
    )?;
    validate_selection(&work, records)
}

fn validate_matrix(
    work: &Work,
    matrix: &Stage8CheckMatrix,
) -> Result<ody_domain::canonical_delegation::Stage8ExecutionSummary> {
    let revised = work.managed.as_ref().is_some_and(|m| m.definition_revision.is_some());
    let details: Value =
        serde_json::from_slice(matrix.detailed_raw_evidence()).map_err(|e| e.to_string())?;
    let excluded = if revised { details["coverage"]["excluded"].as_array().ok_or("revision exclusions missing")?
        .iter().filter(|e| e["request"]["selector"].is_null()).count() } else { 0 };
    require(
        matrix.rows().len() == work.checks.len() + excluded
            && work
                .checks
                .iter()
                .all(|check| matrix.rows().iter().any(|row| row.check_id() == check.id)),
        "return omitted or added a required check",
    )?;
    require(
        details["schema"] == if revised { "xavi.stage8-check-matrix.v2" } else { "xavi.stage8-report-evidence.v1" }
            && details["scope"].as_str().is_some_and(nonblank)
            && details["limitations"].as_str().is_some_and(nonblank),
        "return needs observed coverage and limitations",
    )?;
    let execution: Execution =
        serde_json::from_value(details["verification"].clone()).map_err(|e| e.to_string())?;
    require(
        execution.schema == RESULT_SCHEMA
            && same_inputs(&work.frozen_inputs, &execution.frozen_before)
            && same_inputs(&work.frozen_inputs, &execution.frozen_after),
        "whole attempt source/envelope/binary changed during verification",
    )?;
    require(
        if managed::prerequisites::enabled(work) {
            let mut pending = work.execution_order.iter();
            execution.executed.iter().all(|id| pending.any(|next| next == id))
        } else { work.execution_order.starts_with(&execution.executed) },
        "new execution must follow the selected order without repeats",
    )?;
    let checks = details["checks"].as_array().ok_or("return details omit checks")?;
    let artifacts =
        details["artifacts"].as_array().ok_or("return details omit artifact bindings")?;
    let binding = work.binding.as_ref().ok_or("return work has no binding")?;
    let declared = work
        .verification_evidence_files
        .iter()
        .map(|name| {
            format!(
                ".xavi/validation/{}/stage8-attempt{}/{name}",
                binding.cycle_id, binding.attempt
            )
        })
        .collect::<BTreeSet<_>>();
    let mut artifact_paths = BTreeSet::new();
    for artifact in artifacts {
        let path = artifact["path"].as_str().ok_or("artifact has no path")?;
        let digest = artifact["sha256"].as_str().ok_or("artifact has no digest")?;
        require(
            declared.contains(path)
                && artifact_paths.insert(path)
                && digest.len() == 64
                && digest.bytes().all(|b| b.is_ascii_hexdigit()),
            "artifact is undeclared, duplicated or has an invalid digest",
        )?;
    }
    require(checks.len() == matrix.rows().len(), "return details have missing or duplicate checks")?;
    if revised {
        for row in matrix.rows() {
            let matching = checks.iter().filter(|c| c["id"].as_str() == Some(row.check_id())).collect::<Vec<_>>();
            require(matching.len() == 1, "revision details must cover every required row exactly once")?;
            let detail = matching[0];
            let wire = details["rows"].as_array().and_then(|rs| rs.iter().find(|r| r["check_id"].as_str() == Some(row.check_id())))
                .ok_or("revision row absent")?;
            require(wire["basis"] == detail["basis"], "row and detail provenance differ")?;
            if !work.checks.iter().any(|c| c.id == row.check_id()) {
                require(row.state() == Stage8CheckState::Unrun && detail["basis"] == json!({"kind":"unrun"})
                    && ["name", "method", "actual_result"].iter().all(|key| detail[*key].as_str().is_some_and(nonblank)),
                    "whole excluded checks must remain explicit unverified rows")?;
            }
        }
    }
    for check in &work.checks {
        let entries = checks
            .iter()
            .filter(|entry| entry["id"].as_str() == Some(&check.id))
            .collect::<Vec<_>>();
        require(entries.len() == 1, "return detail check ID is missing or duplicated")?;
        let entry = entries[0];
        require(
            ["name", "method", "actual_result"]
                .iter()
                .all(|key| entry[*key].as_str().is_some_and(nonblank)),
            "check details need the actual method and result",
        )?;
        let row = matrix
            .rows()
            .iter()
            .find(|row| row.check_id() == check.id)
            .ok_or("check row is absent")?;
        let expected = match &check.action {
            Action::Adopt { source } if !managed::prerequisites::enabled(work) || row.state() == Stage8CheckState::Pass => {
                require(
                    row.state() == Stage8CheckState::Pass,
                    "a validated adoption must remain distinct PASS evidence",
                )?;
                json!({"kind":"adopted", "source":source})
            }
            Action::Execute if execution.executed.contains(&check.id) => {
                require(row.state() != Stage8CheckState::Unrun, "executed check cannot be UNRUN")?;
                json!({"kind":"executed"})
            }
            _ => {
                require(
                    row.state() == Stage8CheckState::Unrun,
                    "unexecuted or undetermined check must remain UNRUN",
                )?;
                json!({"kind":"unrun"})
            }
        };
        require(
            entry["basis"] == expected,
            "return mixes adopted PASS and new execution or changes its origin",
        )?;
    }
    let first_fail = execution.executed.iter().position(|id| {
        matrix
            .rows()
            .iter()
            .any(|row| row.check_id() == id && row.state() == Stage8CheckState::Fail)
    });
    require(
        managed::prerequisites::enabled(work) || first_fail.is_none_or(|index| index + 1 == execution.executed.len()),
        "new execution continued after the first required FAIL",
    )?;
    Ok(ody_domain::canonical_delegation::Stage8ExecutionSummary {
        executed: execution.executed.len(),
        adopted: work.checks.iter().filter(|c| matches!(c.action, Action::Adopt { .. })
            && matrix.rows().iter().any(|r| r.check_id() == c.id && r.state() == Stage8CheckState::Pass)).count(),
        unrun: matrix.rows().iter().filter(|row| row.state() == Stage8CheckState::Unrun).count(),
    })
}

/// Evidence visible when this exact return was judged, or when it arrived if unjudged.
/// The caller supplies one validated cycle snapshot, bounded by any publication cutoff.
pub fn report_return_basis<'a>(
    records: &'a [StoredCanonicalSource],
    returned: &StoredCanonicalSource,
    attempt: std::num::NonZeroU64,
) -> Result<&'a [StoredCanonicalSource]> {
    let position = records
        .binary_search_by_key(&returned.order(), StoredCanonicalSource::order)
        .map_err(|_| "Stage 8 return is absent at its canonical order")?;
    let source = returned.source();
    let row = &records[position];
    require(
        row.source().envelope_hash() == source.envelope_hash()
            && source.stage() == CanonicalStage::Verification
            && followup::is_return(returned),
        "Stage 8 return differs from its canonical record",
    )?;
    let mut end = position + 1;
    let mut judged = false;
    for (offset, row) in records[end..].iter().enumerate() {
        let Some(PersistedCycleAction::Judgment(action)) = row.action() else { continue };
        if row.source().related_source_record_ids() != [source.record_id()] {
            continue;
        }
        require(
            !judged
                && row.source().cycle_id() == source.cycle_id()
                && row.source().stage() == CanonicalStage::Verification
                && row.source().role() == CanonicalRole::Orchestra
                && row.source().kind() == CanonicalSourceKind::OrchestraJudgment
                && action.expected_stage() == CanonicalStage::Verification
                && action.expected_attempt_sequence() == attempt,
            "ambiguous or mismatched Stage 8 return judgment",
        )?;
        end = position + 1 + offset;
        judged = true;
    }
    let basis = &records[..end];
    require(
        basis.iter().all(|row| row.source().cycle_id() == source.cycle_id()),
        "verification prefix contains another cycle",
    )?;
    Ok(basis)
}

/// Shared by acceptance, next-operation diagnostics and replay. Historical matrices are unchanged.
pub fn validate_return(
    injection: &CompleteDelegatedInjection,
    payload: &[u8],
) -> Result<Stage8CheckMatrix> {
    validate_return_with_records(injection, payload, &[])
}

/// Managed results additionally require immutable program receipts from the canonical prefix.
pub fn validate_return_with_records(
    injection: &CompleteDelegatedInjection,
    payload: &[u8],
    records: &[StoredCanonicalSource],
) -> Result<Stage8CheckMatrix> {
    let context = ValidationContext::new(records);
    let matrix = context.matrix(injection, payload).map_err(|e| e.to_string())?;
    if let Some(work) = context.plan(injection)? {
        let summary = context.report_summary(injection, &matrix)?;
        if work.managed.is_some() {
            require(!records.is_empty(), "managed results require canonical execution evidence")?;
            managed::execution::validate_matrix_receipts(injection, &matrix, records)?;
        }
        return (*matrix).clone().with_execution_summary(summary).map_err(|e| e.to_string());
    }
    Ok((*matrix).clone())
}

/// Read-only current check view; no historical instruction body or nested adoption is emitted.
pub fn current_view(records: &[StoredCanonicalSource]) -> Result<Option<Value>> {
    let context = ValidationContext::new(records);
    let Some(owner) = records.iter().rev().find(|r| {
        r.source().kind() == CanonicalSourceKind::InjectionBundle
            && r.source().stage() == CanonicalStage::Verification
    }) else {
        return Ok(None);
    };
    let injection =
        context.instruction(owner).map_err(|e| e.to_string())?;
    let Some(work) = context.plan(&injection)? else { return Ok(None) };
    // Include interruption/Pre links as well as both return formats. The existing selector
    // follows explicit successor links; neither row order nor a raw RuntimeBoundary is authority.
    let lineage = records
        .iter()
        .filter(|r| {
            r.source().related_source_record_ids().iter().any(|id| id == owner.source().record_id())
        })
        .collect::<Vec<_>>();
    let latest_return = followup::select_result(&lineage).map_err(|e| e.to_string())?;
    let matrix =
        latest_return.map(|r| validate_return_with_records(&injection, r.source().payload(), records)).transpose();
    let validation_error = matrix.as_ref().err().cloned();
    let matrix = matrix.ok().flatten();
    let checks = work.checks.iter().map(|check| {
        let state = matrix.as_ref().and_then(|m| m.rows().iter().find(|r| r.check_id() == check.id)).map(|r| format!("{:?}", r.state()));
        let origin = if state.as_deref() == Some("Pass") { match &check.action {
            Action::Execute => latest_return.map(SourceRef::of),
            Action::Adopt { source } => Some(source.clone()),
            Action::Undetermined => None,
        }} else { None };
        let changed = origin.as_ref().map(|r| changes(records, r.order));
        let blocked = origin.as_ref().map(|r| reuse_blockers(records, r.order, &check.id)).unwrap_or_default();
        json!({"id":check.id,"state":state,"action":match check.action { Action::Execute => "execute", Action::Adopt { .. } => "adopt", Action::Undetermined => "undetermined" },"origin":origin,
            "changes_to_review":changed,"reuse_blocked_by":blocked,"acceptance":check.acceptance,"inputs":check.inputs,
            "environment_sensitive":check.environment_sensitive})
    }).collect::<Vec<_>>();
    let current_assignment = records.last().is_some_and(|r| r.after_state() == injection.state_fingerprint())
        && records.iter().rev().find(|r| r.source().kind() == CanonicalSourceKind::InjectionBundle)
            .is_some_and(|r| r.source().record_id() == owner.source().record_id());
    let input_review = if work.managed.is_some() && current_assignment {
        let mut view = managed::input_review::view(&injection, records)?;
        if let Some(pending) = view["pending"].as_array_mut() {
            for input in pending { input.as_object_mut().unwrap().remove("original_input"); }
        }
        Some(view)
    } else { None };
    Ok(Some(
        json!({"schema":"ody.current-verification.v1","instruction_record_id":owner.source().record_id(),
        "assignment_current":current_assignment,
        "return_record_id":latest_return.map(|r| r.source().record_id()),"checks":checks,
        "stored_result":managed::stored_result::find(records,owner.source().record_id())?.map(|r|
            managed::stored_result::short_return(&injection,r)).transpose()?,
        "definition_revision":managed::revision::resolve(&work, records)?.map(|(reference, revision)|
            json!({"reference":reference,"coverage":managed::revision::coverage(&revision)})),
        "validation_error":validation_error,"input_guidance":if !current_assignment {
            "This view describes the previous assignment and its definition_revision. Preserve its actual results. Use the current stage_work_input constraints for a new dispatch."
        } else if latest_return.is_some() {
            "Review the exact returned result and current input-review state before judgment. Preserve FAIL/UNRUN and original receipt identities; a returned or sealed assignment is not restarted."
        } else if work.managed.is_some() {
            "Inspect existing runs with verification status and the original assignment with review-inputs. result finalizes/seals; it is not a progress query. Follow input_review for pending inputs and preserve unresolved reservations."
        } else {
            "Review the original legacy assignment and actual return; no execution is authorized by this view. A fresh request uses the current operation's stage_work_input constraints."
        },"input_review":input_review,"success_prerequisites":managed::prerequisites::view(&injection,records)?}),
    ))
}
