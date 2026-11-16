//! One immutable start claim per check/attempt. Receipt replay never starts a process.

use super::*;
use crate::ports::canonical_evidence_store::{CommitDisposition, CanonicalStoreErrorKind, CanonicalCommitEffect};
use crate::services::{
    canonical_evidence_service::CanonicalEvidenceService,
    delegated_lifecycle_service::DelegatedLifecycleService,
};
use ody_domain::canonical_cycle::CycleState;
use ody_domain::canonical_evidence::{
    CanonicalSourceEnvelope, CanonicalSourceInput, CycleStateFingerprint, PersistedControlKind,
    Sha256Digest,
};


const SCHEMA: &str = "ody.verification-run.v2";
const RESULT_SCHEMA: &str = "ody.verification-result.v1";
const REVISION_SCHEMA: &str = "ody.verification-run.v3";
const LEGACY_SCHEMA: &str = "ody.verification-run.v1";

/// Preserve the store's effect proof until the execution caller has made its decision.
#[derive(Debug)]
pub enum AppendError {
    /// Pure validation rejection; no storage retry is justified.
    Validation(String),
    /// Exact typed persistence failure, possibly with proven rollback evidence.
    Evidence(crate::services::canonical_evidence_service::CanonicalEvidenceServiceError),
}

impl AppendError {
    /// Compact waiting is allowed only with adapter-proven absence of this append.
    /// The caller must wait outside locks and validate the same event against a new snapshot.
    pub fn confirmed_compact_pending(&self) -> bool {
        matches!(self, Self::Evidence(crate::services::canonical_evidence_service::CanonicalEvidenceServiceError::Store(e))
            if e.is_compact_pending() && e.commit_effect() == CanonicalCommitEffect::ConfirmedNoCommit)
    }

    /// Only this combination can refresh a failed claim without guessing its effect.
    pub fn confirmed_head_conflict(&self) -> bool {
        matches!(self, Self::Evidence(crate::services::canonical_evidence_service::CanonicalEvidenceServiceError::Store(e))
            if e.kind() == CanonicalStoreErrorKind::StaleHead && e.commit_effect() == CanonicalCommitEffect::ConfirmedNoCommit)
    }
}
impl From<String> for AppendError { fn from(e: String) -> Self { Self::Validation(e) } }
impl From<&str> for AppendError { fn from(e: &str) -> Self { Self::Validation(e.into()) } }
impl From<crate::services::canonical_evidence_service::CanonicalEvidenceServiceError> for AppendError {
    fn from(e: crate::services::canonical_evidence_service::CanonicalEvidenceServiceError) -> Self { Self::Evidence(e) }
}
impl std::fmt::Display for AppendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self { Self::Validation(e) => e.fmt(f), Self::Evidence(e) => e.fmt(f) }
    }
}
impl std::error::Error for AppendError {}

/// Reserved identity for the final whole-input observation, including all-adopted attempts.
pub const RESULT_CHECK: &str = "__ody_result__";
/// Immutable presentation object, distinct from the execution seal.
pub const RESULT_OBJECT_CHECK: &str = "__ody_result_object__";
/// Original presentation text saved before execution sealing.
pub const RESULT_METADATA_CHECK: &str = "__ody_result_metadata__";

/// An immutable raw-output file, relative to BootstrapRoot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    /// Exact declared file path.
    pub path: String,
    /// Digest calculated after closing the actual output file.
    pub sha256: String,
}

/// Actual program observations, not AI-submitted result assertions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Event {
    /// Original explanation persisted before the seal; retries cannot replace it.
    ResultMetadata {
        /// Original scope supplied by the worker.
        scope: String,
        /// Original limitations supplied by the worker.
        limitations: String,
    },
    /// Complete program-generated matrix; publication performs no execution.
    ResultPublished {
        /// Exact UTF-8 matrix bytes including original scope and limitations.
        payload: String,
    },
    /// Durable claim written before any subprocess creation.
    Reserved {
        /// Actual inputs immediately before reserving execution.
        before: Snapshot,
    },
    /// Observed successful spawn. Absence of a completion does not prove ongoing execution.
    Started {
        /// PID observed from the successful spawn, never inferred from process search.
        pid: u32,
    },
    /// Observed termination. Input capture failure is retained rather than fabricating PASS.
    Finished {
        /// PID of the original child.
        pid: u32,
        /// Actual exit code; None denotes signal termination.
        exit_code: Option<i32>,
        /// Actual inputs after wait returned.
        after: Option<Snapshot>,
        /// Available closed raw output files; missing observations require an error.
        artifacts: Vec<Artifact>,
        /// Failure to observe final inputs or outputs, retained as uncertainty.
        error: Option<String>,
    },
    /// The producer knows spawn was never successful. Never inferred from missing PID/output.
    NotStarted {
        /// An actual setup/spawn failure observed by the claiming producer.
        error: String,
    },
    /// Final whole-input observation, required even when no subprocess was needed.
    Sealed {
        /// Program-captured final snapshot.
        after: Snapshot,
    },
}

impl Event {
    fn suffix(&self) -> &'static str {
        match self {
            Self::Reserved { .. } => "reserved",
            Self::Started { .. } => "started",
            Self::Finished { .. } => "finished",
            Self::NotStarted { .. } => "not-started",
            Self::Sealed { .. } => "sealed",
            Self::ResultPublished { .. } => "result-published",
            Self::ResultMetadata { .. } => "result-metadata",
        }
    }
    /// Whether no further subprocess may be launched for this claim.
    pub fn terminal(&self) -> bool {
        matches!(self, Self::Finished { .. } | Self::NotStarted { .. } | Self::Sealed { .. } | Self::ResultPublished { .. } | Self::ResultMetadata { .. })
    }
}

/// Stored execution identity and facts. The instruction and binding are immutable references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    schema: String,
    /// Stable identity across tool-call retransmissions and same-attempt instruction revisions.
    pub run_id: String,
    /// Original instruction source.
    pub injection_record_id: String,
    /// Original actual worker binding.
    pub binding_record_id: String,
    /// Required check ID.
    pub check_id: String,
    /// Definition v2's exact bound argv/environment. Legacy receipt bytes omit this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Command>,
    /// Exact revision reference, present only in v3 receipts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition_revision: Option<revision::Reference>,
    /// Actual observation.
    pub event: Event,
}

/// Compact query response. Full snapshots remain in the canonical record, not every tool reply.
pub fn view(receipt: &Receipt) -> Value {
    let observation = match &receipt.event {
        Event::Reserved { .. } => json!({"state":"start-unconfirmed","retry_allowed":false}),
        Event::Started { pid } => {
            json!({"state":"completion-unobserved","pid":pid,"retry_allowed":false})
        }
        Event::Finished { pid, exit_code, artifacts, error, .. } => {
            json!({"state":"finished","pid":pid,"exit_code":exit_code,
            "artifacts":artifacts,"observation_error":error,"retry_allowed":false})
        }
        Event::NotStarted { error } => {
            json!({"state":"not-started","error":error,"retry_allowed":false})
        }
        Event::Sealed { .. } => json!({"state":"result-sealed","retry_allowed":false}),
        Event::ResultMetadata { .. } => json!({"state":"result-metadata-saved","retry_allowed":false}),
        Event::ResultPublished { payload } => json!({"state":"result-published","retry_allowed":false,
            "byte_length":payload.len(),"sha256":Sha256Digest::of_payload(payload.as_bytes()).to_string()}),
    };
    json!({"run_id":receipt.run_id,"check_id":receipt.check_id,"injection_record_id":receipt.injection_record_id,
        "binding_record_id":receipt.binding_record_id,"record_id":format!("{}:{}",receipt.run_id,receipt.event.suffix()),
        "command_sha256":receipt.command.as_ref().map(|command|
            Sha256Digest::of_payload(serde_json::to_string(command).expect("literal command serialization").as_bytes()).to_string()),
        "observation":observation})
}

/// Derives the invocation from the original instruction and its durable workspace authority.
/// All receipt replay and actual spawning use this same calculation.
pub fn command(injection: &CompleteDelegatedInjection, records: &[StoredCanonicalSource], check_id: &str) -> Result<Command> {
    let context = ValidationContext::new(records);
    let work = context.plan(injection)?.ok_or("managed definition absent")?;
    let definition = &work.managed.as_ref().ok_or("managed definition absent")?.definition;
    let check = definition.checks.iter().find(|c| c.id == check_id).ok_or("unknown required check")?;
    if check.command.argument_bindings.is_empty() {
        return Ok(check.command.clone());
    }
    let authority = crate::services::control_boundary_service::ControlBoundaryService::recovery_authority_from_snapshot(records)
        .map_err(|e| e.to_string())?;
    let root = std::path::Path::new(authority.repository_root()).parent()
        .and_then(|path| path.to_str()).ok_or("ProjectRoot has no BootstrapRoot")?;
    resolve_command(&check.command, injection.cycle_id(), injection.attempt().sequence().get(), root)
}

fn recorded_command(injection: &CompleteDelegatedInjection, records: &[StoredCanonicalSource], check_id: &str) -> Result<Option<Command>> {
    let context = ValidationContext::new(records);
    if matches!(check_id, RESULT_CHECK | RESULT_OBJECT_CHECK | RESULT_METADATA_CHECK) || context.plan(injection)?.as_ref()
        .and_then(|w| w.managed.as_ref()).is_none_or(|m| m.definition.version == 1) {
        Ok(None)
    } else {
        command(injection, records, check_id).map(Some)
    }
}

/// Selects only the new typed control tag; old RuntimeBoundary records are not reinterpreted.
pub fn is_record(record: &StoredCanonicalSource) -> bool {
    matches!(record.action(), Some(PersistedCycleAction::Control(a))
        if a.kind() == PersistedControlKind::VerificationExecution)
}

/// Reads an already-selected typed receipt.
pub fn decode(record: &StoredCanonicalSource) -> Result<Receipt> {
    require(is_record(record), "not a verification execution record")?;
    let data: Receipt =
        serde_json::from_slice(record.source().payload()).map_err(|e| e.to_string())?;
    require(matches!(data.schema.as_str(), SCHEMA | LEGACY_SCHEMA | REVISION_SCHEMA | RESULT_SCHEMA), "unknown verification execution schema")?;
    let raw: Value = serde_json::from_slice(record.source().payload()).map_err(|e| e.to_string())?;
    require(if data.schema == RESULT_SCHEMA { matches!(data.event, Event::ResultPublished { .. } | Event::ResultMetadata { .. }) }
        else if data.schema == REVISION_SCHEMA { data.definition_revision.is_some() && !matches!(data.event, Event::ResultPublished { .. } | Event::ResultMetadata { .. }) }
        else { raw.get("definition_revision").is_none() && !matches!(data.event, Event::ResultPublished { .. } | Event::ResultMetadata { .. }) }, "execution version and revision differ")?;
    Ok(data)
}

/// New receipts opt in to live-input review; historical accepted judgments keep their replay.
pub fn uses_input_review(injection: &CompleteDelegatedInjection, records: &[StoredCanonicalSource]) -> Result<bool> {
    for row in records.iter().filter(|r| is_record(r)) {
        let receipt = decode(row)?;
        if receipt.schema != LEGACY_SCHEMA && receipt.run_id == run_id(injection, &receipt.check_id) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Deterministic execution key; an arbitrary tool ID cannot reset duplicate protection.
pub fn run_id(injection: &CompleteDelegatedInjection, check_id: &str) -> String {
    let key = json!([injection.cycle_id(), injection.attempt().sequence().get(), check_id]);
    format!("verification-run-{}", Sha256Digest::of_payload(key.to_string().as_bytes()))
}

/// Returns the latest actual observation, including unresolved reservations.
pub fn status(records: &[StoredCanonicalSource], id: &str) -> Result<Option<Receipt>> {
    Ok(ValidationContext::new(records).status(id)?.map(|receipt| (*receipt).clone()))
}

/// A new attempt cannot silently discard an unresolved execution of the same check.
pub fn unresolved(records: &[StoredCanonicalSource], check_id: &str) -> Result<Option<String>> {
    ValidationContext::new(records).unresolved(check_id)
}

/// Output names are derived by the program and declared in the instruction before execution.
pub fn output_names(check_id: &str) -> [String; 2] {
    let key = Sha256Digest::of_payload(check_id.as_bytes());
    [format!("execution/managed/{key}.stdout"), format!("execution/managed/{key}.stderr")]
}

/// Validates the stored receipt using its original prefix, without consulting current files.
pub fn validate_record(
    record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> Result<()> {
    let context = ValidationContext::new(prior);
    context.validate_receipt(record, || validate_record_with_binding(record, &context, |injection_id| {
        DelegatedLifecycleService::executing_code_binding(prior, injection_id)
            .map_err(|e| e.to_string())
    }))
}

pub(crate) fn validate_record_from_prefix(
    record: &StoredCanonicalSource,
    prefix: &crate::services::delegated_lifecycle_service::ValidatedDelegatedPrefix<'_>,
) -> Result<()> {
    let context = ValidationContext::new(prefix.records());
    context.validate_receipt(record, || validate_record_with_binding(record, &context,
        |injection_id| prefix.executing_binding(injection_id).map_err(|e| e.to_string())))
}

fn validate_record_with_binding<'a>(
    record: &StoredCanonicalSource,
    context: &ValidationContext<'a>,
    current_binding: impl Fn(&str) -> Result<&'a StoredCanonicalSource>,
) -> Result<()> {
    let prior = context.records();
    let data = context.receipt(record)?;
    let owner = prior
        .iter()
        .find(|r| r.source().record_id() == data.injection_record_id)
        .ok_or("verification instruction is absent")?;
    let injection =
        context.instruction(owner).map_err(|e| e.to_string())?;
    let work = context.plan(&injection)?.ok_or("verification plan is absent")?;
    require(work.managed.is_some(), "execution receipt requires a managed v2/v3 contract")?;
    require(data.definition_revision == revision::reference(&injection, prior)?,
        "execution receipt differs from its instruction's definition revision")?;
    require(data.command == recorded_command(&injection, prior, &data.check_id)?,
        "execution argv differs from the original definition and canonical attempt")?;
    let binding = prior
        .iter()
        .find(|r| r.source().record_id() == data.binding_record_id)
        .ok_or("verification worker binding is absent")?;
    let source = record.source();
    require(
        data.run_id == run_id(&injection, &data.check_id)
            && source.record_id() == format!("{}:{}", data.run_id, data.event.suffix())
            && source.source_ref() == format!("program-verification:{}", source.record_id())
            && source.cycle_id() == injection.cycle_id()
            && source.stage() == CanonicalStage::Verification
            && source.role() == CanonicalRole::Test
            && source.kind() == CanonicalSourceKind::RuntimeBoundary
            && source.runtime() == binding.source().runtime()
            && source.related_source_record_ids()
                == [data.injection_record_id.clone(), data.binding_record_id.clone()],
        "verification receipt identity, actor or lineage differs",
    )?;
    let previous = context.status(&data.run_id)?;
    match &data.event {
        Event::ResultMetadata { scope, limitations } => {
            require(data.check_id == RESULT_METADATA_CHECK && previous.is_none()
                && !scope.trim().is_empty() && !limitations.trim().is_empty(), "invalid result explanation")?;
            require(context.status(&run_id(&injection, RESULT_CHECK))?.is_none(), "cannot invent original explanation after sealing")?;
            require(current_binding(&data.injection_record_id)?.source().record_id() == data.binding_record_id,
                "result explanation actor is not current")?;
        }
        Event::ResultPublished { payload } => {
            require(data.check_id == RESULT_OBJECT_CHECK && previous.is_none(), "invalid result object identity")?;
            let sealed = context.status(&run_id(&injection, RESULT_CHECK))?.ok_or("result has no execution seal")?;
            require(sealed.binding_record_id == data.binding_record_id, "result owner differs from original seal")?;
            // Validate only the original canonical prefix, never current product files.
            let matrix=super::super::validate_return_with_records(&injection, payload.as_bytes(), prior)?;
            let detail:Value=serde_json::from_slice(matrix.detailed_raw_evidence()).map_err(|e|e.to_string())?;
            let (scope,limitations)=super::stored_result::explanations(&injection,prior)?;
            require(detail["scope"] == scope && detail["limitations"] == limitations,
                "published result replaced the original pre-seal explanation")?;
        }
        Event::Sealed { after } => {
            if data.schema != LEGACY_SCHEMA {
                super::input_review::require_reviewed(&injection, prior)?;
            }
            require(
                data.check_id == RESULT_CHECK
                    && previous.is_none()
                    && record.before_state() == injection.state_fingerprint(),
                "invalid final snapshot identity",
            )?;
            let current = current_binding(&data.injection_record_id)?;
            require(
                current.source().record_id() == data.binding_record_id,
                "final snapshot actor is not current",
            )?;
            matches_snapshot_in_context(&injection, after, context)?;
            require_completed_selection(&work, &injection, context)?;
        }
        Event::Reserved { before } => {
            require(
                data.check_id != RESULT_CHECK
                    && record.before_state() == injection.state_fingerprint(),
                "start claim is not current",
            )?;
            require(
                context.status(&run_id(&injection, RESULT_CHECK))?.is_none(),
                "result already sealed; execution is closed",
            )?;
            require(
                previous.is_none(),
                "check already has a start claim; inspect its existing state",
            )?;
            let current = current_binding(&data.injection_record_id)?;
            require(
                current.source().record_id() == data.binding_record_id,
                "verification actor is not current",
            )?;
            matches_snapshot_in_context(&injection, before, context)?;
            super::allow_start_with_review(&injection, prior, &data.check_id, data.schema != LEGACY_SCHEMA)?;
            crate::services::delegated_restriction_service::active(prior, &injection)?.deny_program_start()?;
        }
        Event::Started { pid } => {
            require(
                *pid != 0
                    && previous.as_ref().is_some_and(|p| matches!(p.event, Event::Reserved { .. })),
                "start observation lacks an unresolved claim",
            )?;
        }
        Event::NotStarted { error } => {
            require(
                nonblank(error)
                    && previous.as_ref().is_some_and(|p| matches!(p.event, Event::Reserved { .. })),
                "non-start proof cannot replace an actual or uncertain start",
            )?;
        }
        Event::Finished { pid, after, artifacts, error, .. } => {
            require(
                *pid != 0
                    && previous.as_ref().is_some_and(|p| match p.event {
                        Event::Reserved { .. } => true,
                        Event::Started { pid: original } => original == *pid,
                        _ => false,
                    }),
                "completion differs from its original start claim",
            )?;
            if let Some(after) = after {
                validate_snapshot(&work.managed.as_ref().unwrap().definition, after)?;
            }
            require(
                after.is_some() || error.as_deref().is_some_and(nonblank),
                "missing final inputs need an explicit capture error",
            )?;
            let prefix = format!(
                ".xavi/validation/{}/stage8-attempt{}/",
                injection.cycle_id(),
                injection.attempt().sequence()
            );
            let names = output_names(&data.check_id).map(|n| format!("{prefix}{n}"));
            require(
                (artifacts.len() == 2 || error.as_deref().is_some_and(nonblank))
                    && artifacts.iter().map(|a| &a.path).collect::<BTreeSet<_>>().len()
                        == artifacts.len()
                    && artifacts.iter().all(|a| names.contains(&a.path))
                    && artifacts.iter().all(|a| {
                        a.sha256.len() == 64 && a.sha256.bytes().all(|b| b.is_ascii_hexdigit())
                    }),
                "completion needs declared actual output hashes; missing output requires an observed error",
            )?;
        }
    }
    if let Some(previous) = previous {
        require(
            previous.injection_record_id == data.injection_record_id
                && previous.binding_record_id == data.binding_record_id,
            "execution identity changed after reservation",
        )?;
    }
    Ok(())
}

/// Pure sealing conditions shared with new result explanations. Historical
/// metadata replay deliberately retains its original validation contract.
fn require_completed_selection(
    work: &super::super::Work,
    injection: &CompleteDelegatedInjection,
    context: &ValidationContext<'_>,
) -> Result<()> {
    for check in &work.checks {
        require(context.unresolved(&check.id)?.is_none(), "cannot seal unresolved execution")?;
    }
    prerequisites::allow_seal(work, injection, context)
}

/// Appends one observation. Only a newly appended Reserved receipt can authorize spawn.
pub fn append(
    service: &CanonicalEvidenceService,
    records: &[StoredCanonicalSource],
    state: CycleState,
    owner: &StoredCanonicalSource,
    binding: &StoredCanonicalSource,
    check_id: &str,
    event: Event,
    captured_at: &str,
) -> Result<bool> {
    append_checked(service, records, state, owner, binding, check_id, event, captured_at)
        .map_err(|e| e.to_string())
}

/// Revalidate the same fact once after a proven no-commit head collision. Never retries spawn,
/// unknown effects, or arbitrary storage errors. A second collision remains explicit to callers.
pub fn append_checked(
    service: &CanonicalEvidenceService,
    records: &[StoredCanonicalSource],
    state: CycleState,
    owner: &StoredCanonicalSource,
    binding: &StoredCanonicalSource,
    check_id: &str,
    event: Event,
    captured_at: &str,
) -> std::result::Result<bool, AppendError> {
    refresh_confirmed_conflict(service, owner.source().cycle_id(),
        append_once(service, records, state, owner, binding, check_id, event.clone(), captured_at),
        |fresh| append_once(service, fresh.records(), fresh.state(), owner, binding, check_id, event, captured_at))
}

fn refresh_confirmed_conflict(
    service: &CanonicalEvidenceService,
    cycle_id: &str,
    first: std::result::Result<bool, AppendError>,
    retry: impl FnOnce(&crate::services::canonical_evidence_service::CanonicalCycleSnapshot) -> std::result::Result<bool, AppendError>,
) -> std::result::Result<bool, AppendError> {
    match first {
        Err(error) if error.confirmed_head_conflict() => {
            let fresh = service.read_cycle_snapshot(cycle_id)?;
            retry(&fresh)
        }
        result => result,
    }
}

fn append_once(
    service: &CanonicalEvidenceService,
    records: &[StoredCanonicalSource],
    state: CycleState,
    owner: &StoredCanonicalSource,
    binding: &StoredCanonicalSource,
    check_id: &str,
    event: Event,
    captured_at: &str,
) -> std::result::Result<bool, AppendError> {
    let context = ValidationContext::new(records);
    let injection =
        context.instruction(owner).map_err(|e| e.to_string())?;
    let definition_revision = revision::reference(&injection, records)?;
    let data = Receipt {
        schema: if matches!(event, Event::ResultPublished { .. } | Event::ResultMetadata { .. }) { RESULT_SCHEMA } else if definition_revision.is_some() { REVISION_SCHEMA } else { SCHEMA }.into(),
        run_id: run_id(&injection, check_id),
        injection_record_id: owner.source().record_id().into(),
        binding_record_id: binding.source().record_id().into(),
        check_id: check_id.into(),
        command: recorded_command(&injection, records, check_id)?,
        definition_revision,
        event,
    };
    let id = format!("{}:{}", data.run_id, data.event.suffix());
    let payload = serde_json::to_vec(&data).map_err(|e| e.to_string())?;
    if let Some(old) = records.iter().find(|r| r.source().record_id() == id) {
        let legacy_replay = if decode(old)?.schema == LEGACY_SCHEMA {
            let mut expected = data.clone();
            expected.schema = LEGACY_SCHEMA.into();
            decode(old)? == expected
        } else { false };
        require(
            old.source().payload() == payload || legacy_replay,
            "execution observation conflicts with an immutable receipt",
        )?;
        return Ok(false);
    }
    if matches!(data.event, Event::ResultMetadata { .. }) {
        require(CycleStateFingerprint::of(state) == injection.state_fingerprint(),
            "result explanation attempt is not current")?;
        super::input_review::require_reviewed(&injection, records)?;
        let work = context.plan(&injection)?.ok_or("verification plan is absent")?;
        require_completed_selection(&work, &injection, &context)?;
    }
    let source = CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: id.clone(),
            cycle_id: injection.cycle_id().into(),
            source_ref: format!("program-verification:{id}"),
            stage: CanonicalStage::Verification,
            role: CanonicalRole::Test,
            kind: CanonicalSourceKind::RuntimeBoundary,
            captured_at: captured_at.into(),
            runtime: binding.source().runtime().clone(),
            related_source_record_ids: vec![data.injection_record_id, data.binding_record_id],
        },
        payload,
    )
    .map_err(|e| e.to_string())?;
    let order = records.last().map_or(0, |r| r.order().get());
    let projection = crate::services::code_change_evidence::projection(source.payload());
    let candidate = StoredCanonicalSource::new(
        std::num::NonZeroU64::new(order + 1).ok_or("receipt order overflow")?,
        source.clone(),
        CycleStateFingerprint::of(state),
        CycleStateFingerprint::of(state),
        Some(
            PersistedCycleAction::control(
                state,
                PersistedControlKind::VerificationExecution,
                projection.clone(),
            )
            .map_err(|e| e.to_string())?,
        ),
    );
    validate_record(&candidate, records)?;
    // The store loads independently allocated snapshots during commit/readback. End this
    // borrowed snapshot's frame so those snapshots can own and reuse their validation memo.
    drop(context);
    let receipt = service
        .append_control_action(
            state,
            order,
            source,
            PersistedControlKind::VerificationExecution,
            projection,
        )?;
    Ok(receipt.disposition() == CommitDisposition::Appended)
}

/// Verifies actual executions against matrix rows and the same immutable plan.
pub(in crate::services::selective_verification) fn validate_matrix_receipts(
    injection: &CompleteDelegatedInjection,
    matrix: &Stage8CheckMatrix,
    records: &[StoredCanonicalSource],
) -> Result<()> {
    let context = ValidationContext::new(records);
    context.validate_matrix(injection, matrix, || validate_matrix_in_context(injection, matrix, &context))
}

fn validate_matrix_in_context(
    injection: &CompleteDelegatedInjection,
    matrix: &Stage8CheckMatrix,
    context: &ValidationContext<'_>,
) -> Result<()> {
    let records = context.records();
    let work = context.plan(injection)?.ok_or("verification plan absent")?;
    let sealed = context.status(&run_id(injection, RESULT_CHECK))?
        .ok_or("final whole-input observation is absent")?;
    let Event::Sealed { after } = &sealed.event else {
        return Err("invalid final observation".into());
    };
    matches_snapshot_in_context(injection, after, context)?;
    if prerequisites::enabled(&work) {
        let seal_id = format!("{}:sealed",run_id(injection,RESULT_CHECK));
        let position = records.iter().position(|r| r.source().record_id() == seal_id).ok_or("seal record absent")?;
        let prefix = ValidationContext::new(&records[..position]);
        prerequisites::allow_seal(&work,injection,&prefix)?;
        require(!records[position+1..].iter().filter(|r| is_record(r)).any(|r|
            context.receipt(r).is_ok_and(|receipt| receipt.check_id != RESULT_OBJECT_CHECK && receipt.run_id == run_id(injection,&receipt.check_id))),
            "verification receipts appeared after final sealing")?;
    }
    let detail: Value =
        serde_json::from_slice(matrix.detailed_raw_evidence()).map_err(|e| e.to_string())?;
    if let Some((reference, revision)) = revision::resolve(&work, records)? {
        require(detail["definition_revision"] == json!(reference)
            && detail["coverage"] == revision::coverage(&revision),
            "return coverage or revision differs from the exact canonical definition")?;
    }
    let declared: Execution =
        serde_json::from_value(detail["verification"].clone()).map_err(|e| e.to_string())?;
    let mut actual = Vec::new();
    for record in records.iter().filter(|r| is_record(r)) {
        let receipt = context.receipt(record)?;
        if receipt.run_id != run_id(injection, &receipt.check_id) {
            continue;
        }
        require(
            records.iter().any(|owner| {
                owner.source().record_id() == receipt.injection_record_id
                    && context.instruction_matches(owner, injection)
            }),
            "execution belongs to another instruction",
        )?;
        match &receipt.event {
            Event::Finished { exit_code, after, artifacts, error, .. } => {
                require(
                    error.is_none() || *exit_code != Some(0),
                    "successful exit lacks complete execution observations",
                )?;
                require(
                    detail["checks"].as_array().is_some_and(|checks| {
                        checks.iter().any(|check| {
                            check["id"].as_str() == Some(&receipt.check_id)
                                && check["observation_error"].as_str() == error.as_deref()
                        })
                    }),
                    "return omits the actual execution observation error",
                )?;
                matches_snapshot_in_context(
                    injection,
                    after.as_ref().ok_or("execution lacks final input capture")?,
                    context,
                )?;
                let row = matrix
                    .rows()
                    .iter()
                    .find(|r| r.check_id() == receipt.check_id)
                    .ok_or("execution check absent from matrix")?;
                require(
                    row.state()
                        == if *exit_code == Some(0) {
                            Stage8CheckState::Pass
                        } else {
                            Stage8CheckState::Fail
                        },
                    "matrix differs from the actual process result",
                )?;
                for artifact in artifacts {
                    require(
                        detail["artifacts"].as_array().is_some_and(|items| {
                            items.iter().any(|a| {
                                a["path"].as_str() == Some(&artifact.path)
                                    && a["sha256"].as_str() == Some(&artifact.sha256)
                            })
                        }),
                        "return omits or changes actual execution output",
                    )?;
                }
                actual.push(receipt.check_id.clone());
            }
            _ => {}
        }
    }
    for check in &work.checks {
        if let Some(receipt) = context.status(&run_id(injection, &check.id))? {
            require(
                receipt.event.terminal(),
                "execution is unresolved; inspect the existing run instead of returning or rerunning",
            )?;
        }
    }
    if prerequisites::enabled(&work) {
        let states = prerequisites::states(&work,Some(injection),context)?;
        for check in &work.checks {
            if matches!(check.action,Action::Adopt { .. }) {
                let row = matrix.rows().iter().find(|r| r.check_id() == check.id).ok_or("adoption row absent")?;
                require(row.state() == if states[&check.id] == prerequisites::State::Pass { Stage8CheckState::Pass } else { Stage8CheckState::Unrun },
                    "adoption state differs from current success prerequisites")?;
            }
        }
    }
    require(actual == declared.executed, "claimed execution list differs from program receipts")
}
