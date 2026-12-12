//! V2 uses program-captured inputs in the canonical injection and typed execution receipts.
//! Filesystem and process operations belong to the outer adapter; replay never reads today's disk.

use super::*;
use std::collections::{BTreeMap, BTreeSet};

/// State-neutral, immutable per-check execution facts in the existing canonical stream.
pub mod execution;
/// Immutable result references and pure paged reads.
pub mod stored_result;
/// Read-only provenance of completed verification outputs.
pub mod evidence;
/// Explicit root judgments about inputs received during the current assignment.
pub mod input_review;
/// Read-only preparation diagnostics over the caller's verified snapshot.
pub mod diagnostics;
/// Atomic, approval-preserving definition revisions and explicit exclusions.
pub mod revision;
/// Definition-v3 success prerequisites, shared by start, sealing, results and replay.
pub mod prerequisites;
/// Read-only current conditions, separate from granting execution authority.
pub mod conditions;



/// Fresh caller input, containing dependency definitions and decisions, never caller hashes.
pub const REQUEST_SCHEMA: &str = "ody.stage8-work-request.v2";
/// Stored program-produced instruction.
pub const PLAN_SCHEMA: &str = "ody.stage8-work-plan.v2";
/// Fresh request tied to an existing reviewed definition revision.
pub const REVISION_REQUEST_SCHEMA: &str = "ody.stage8-work-request.v3";
/// Captured instruction using that exact revision.
pub const REVISION_PLAN_SCHEMA: &str = "ody.stage8-work-plan.v3";

/// One deterministic input definition. Locations used only for display are deliberately absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    /// Stable identity within this check or frozen group.
    pub id: String,
    /// Actual bytes selected by the adapter.
    pub source: InputSource,
}

/// Supported, explicit input scopes; arbitrary scripts cannot supply their own digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum InputSource {
    /// Exact file, optionally retaining absence as a distinct value.
    File {
        /// ProjectRoot-relative file.
        path: String,
        /// Whether absence is an explicit input value.
        allow_missing: bool,
    },
    /// Unique exact delimiter lines; start/end line numbers are not input identities.
    Section {
        /// ProjectRoot-relative UTF-8 file.
        path: String,
        /// Unique exact opening line.
        begin: String,
        /// Unique exact closing line.
        end: String,
    },
    /// Sorted file manifest with explicit, versioned relative exclusions.
    Tree {
        /// ProjectRoot-relative directory.
        path: String,
        /// Explicit output exclusions relative to this directory.
        exclude: Vec<String>,
    },
}

/// Exact command and its complete explicit environment. The runner does not use a shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    /// Absolute or ProjectRoot-relative tool path. A bare name uses the explicit environment's
    /// PATH when supplied; without PATH it retains the legacy ProjectRoot-relative meaning.
    pub program: String,
    /// Literal argv, preserving empty arguments and boundaries.
    pub args: Vec<String>,
    /// ProjectRoot-relative working directory, with `.` for the root.
    pub cwd: String,
    /// Explicit environment; no ambient environment is inherited by the command.
    pub environment: BTreeMap<String, String>,
    /// Definition v2 and v3: whole argv slots resolved from the canonical attempt, never text substitution.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub argument_bindings: BTreeMap<usize, AttemptArgument>,
    /// Definition v3 input need. Absence preserves the original noninteractive bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_mode: Option<InputMode>,
}

/// Explicit program input contract; root input-review is a separate control operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InputMode {
    /// No input is required after the program starts.
    Noninteractive,
    /// The program requires input while running; unsupported by the managed runner.
    Interactive,
}

impl Command {
    /// Shared preparation/reservation/spawn capability check; never infers stdin usage.
    pub fn require_supported_input(&self) -> Result<()> {
        require(self.input_mode != Some(InputMode::Interactive),
            "Managed verification closes stdin and has no live input endpoint; required interactive input is unavailable")
    }
}

/// Reviewed operational values, separate from immutable check meaning and dependencies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum AttemptArgument {
    /// A cycle-local unique identifier suitable for an independent product adapter.
    AttemptId,
    /// A directory below this attempt's Ody runtime; no caller-supplied cycle/attempt.
    RuntimeDirectory {
        /// Plain relative suffix under runtime, such as `adapter/output`.
        path: String,
    },
}

fn plain_runtime_suffix(path: &str) -> bool {
    !path.is_empty() && !path.contains('\\') && !path.chars().any(char::is_control)
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

/// Pure binding from stored authority. It does not create directories or grant execution.
pub fn resolve_command(command: &Command, cycle: &str, attempt: u64, bootstrap_root: &str) -> Result<Command> {
    // Literal definitions predate attempt binding and retain their existing ID contract.
    if command.argument_bindings.is_empty() {
        return Ok(command.clone());
    }
    require(attempt > 0 && !cycle.is_empty()
        && cycle.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
        "invalid canonical attempt binding")?;
    let mut resolved = command.clone();
    for (&position, binding) in &command.argument_bindings {
        require(command.args.get(position).is_some_and(String::is_empty),
            "attempt bindings require an explicitly empty whole argv slot")?;
        resolved.args[position] = match binding {
            AttemptArgument::AttemptId => format!("{cycle}-stage8-attempt{attempt}"),
            AttemptArgument::RuntimeDirectory { path } => {
                require(plain_runtime_suffix(path), "invalid attempt runtime suffix")?;
                format!("{bootstrap_root}/.xavi/validation/{cycle}/stage8-attempt{attempt}/runtime/{path}")
            }
        };
    }
    resolved.argument_bindings.clear();
    Ok(resolved)
}

/// The same declared runtime paths are consumed by prompt guidance, scope and the runner.
pub fn bound_runtime_directories(definition: &Definition, cycle: &str, attempt: u64) -> Vec<String> {
    definition.checks.iter().flat_map(|check| check.command.argument_bindings.values())
        .filter_map(|binding| match binding {
            AttemptArgument::RuntimeDirectory { path } if plain_runtime_suffix(path) =>
                Some(format!(".xavi/validation/{cycle}/stage8-attempt{attempt}/runtime/{path}")),
            _ => None,
        }).collect::<BTreeSet<_>>().into_iter().collect()
}

/// Semantic definition reviewed by the root; file contents are captured separately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckDefinition {
    /// Stable required check ID.
    pub id: String,
    /// Approved acceptance condition.
    pub acceptance: String,
    /// Complete local inputs, including implementation, helpers, fixtures and configuration.
    pub dependencies: Vec<Dependency>,
    /// Actual command, included in input identity.
    pub command: Command,
    /// External-state-dependent checks must execute in the current attempt.
    pub environment_sensitive: bool,
    /// Definition v3: explicit successful predecessors, distinct from byte dependencies/order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires_success: Option<Vec<String>>,
}

/// Complete required definitions. Changing bytes does not require changing this declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    /// Version one uses literal argv; v2 adds typed attempt argv bindings; v3 adds success prerequisites.
    pub version: u32,
    /// Whole-attempt source, envelope and binary input definitions.
    pub frozen: BTreeMap<String, Vec<Dependency>>,
    /// All approved required checks, including adopted and unrun checks.
    pub checks: Vec<CheckDefinition>,
}

/// Program observations; the production dispatch adapter always constructs these afresh.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    /// Whole-attempt group digests.
    pub frozen: Vec<Input>,
    /// Per-check dependencies, command and executable digests.
    pub checks: BTreeMap<String, Vec<Input>>,
    /// Adapter-observed local preparation failures; absent in historical definitions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_checks: Option<BTreeMap<String, UnavailableCheck>>,
}

/// Actual adapter failure, never a caller exclusion or a fabricated execution FAIL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnavailableCheck {
    /// Exact definition field whose local observation failed.
    pub field: String,
    /// Original dependency or command target.
    pub target: String,
    /// Preserved adapter error.
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    id: String,
    action: Action,
    reason: String,
    reviewed_changes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rerun_request: Option<SourceRef>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    definition_revision: Option<String>,
    current_task: String,
    change_summary: String,
    definition: Definition,
    selections: Vec<Selection>,
    execution_order: Vec<String>,
    #[serde(default)]
    verification_evidence_files: Vec<String>,
    #[serde(default)]
    runtime_paths: Option<RuntimePaths>,
}

/// Immutable definition and actual captured values carried by the existing injection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedPlan {
    /// Exact canonical transition ID; omitted in unchanged historical v2 plans.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition_revision: Option<String>,
    /// Reviewed input and command definition.
    pub definition: Definition,
    /// Actual program observation at dispatch.
    pub snapshot: Snapshot,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    rerun_requests: BTreeMap<String, SourceRef>,
}

/// Identifies the selected version without interpreting legacy/free-form work.
pub fn is_managed(text: &str) -> bool {
    serde_json::from_str::<Value>(text)
        .ok()
        .is_some_and(|v| matches!(v["schema"].as_str(), Some(REQUEST_SCHEMA | PLAN_SCHEMA | REVISION_REQUEST_SCHEMA | REVISION_PLAN_SCHEMA)))
}

/// Extracts only a fresh definition, rejecting supplied snapshots/hashes and old bound plans.
pub fn request_definition(text: &str) -> Result<Option<Definition>> {
    if !is_managed(text) {
        return Ok(None);
    }
    let request: Request = serde_json::from_str(text).map_err(|e| e.to_string())?;
    validate_request_version(text, &request)?;
    validate_definition(&request.definition)?;
    Ok(Some(request.definition))
}

/// Compiles a fresh caller request with values supplied by the filesystem adapter.
pub fn capture_request(text: &str, snapshot: Snapshot) -> Result<String> {
    capture_request_with_ready_order(text, snapshot).map(|(captured, _)| captured)
}

/// Return selected checks with captured inputs in validated execution order.
/// The serialized work keeps every unavailable check and the full order.
pub fn capture_request_with_ready_order(text: &str, snapshot: Snapshot) -> Result<(String, Vec<String>)> {
    let request: Request = serde_json::from_str(text).map_err(|e| e.to_string())?;
    validate_request_version(text, &request)?;
    validate_snapshot(&request.definition, &snapshot)?;
    let ids = request.selections.iter().map(|s| &s.id).collect::<BTreeSet<_>>();
    require(
        ids.len() == request.selections.len()
            && ids == request.definition.checks.iter().map(|c| &c.id).collect(),
        "selections must contain every required check exactly once",
    )?;
    let checks = request
        .definition
        .checks
        .iter()
        .map(|definition| {
            let selection = request.selections.iter().find(|s| s.id == definition.id).unwrap();
            Check {
                id: definition.id.clone(),
                acceptance: definition.acceptance.clone(),
                inputs: snapshot.checks.get(&definition.id).cloned().unwrap_or_default(),
                environment_sensitive: definition.environment_sensitive,
                action: selection.action.clone(),
                reason: selection.reason.clone(),
                reviewed_changes: selection.reviewed_changes.clone(),
            }
        })
        .collect();
    let work = Work {
        schema: request.schema,
        current_task: request.current_task,
        change_summary: request.change_summary,
        frozen_inputs: snapshot.frozen.clone(),
        checks,
        execution_order: request.execution_order,
        verification_evidence_files: request.verification_evidence_files,
        runtime_paths: request.runtime_paths,
        binding: None,
        managed: Some(ManagedPlan {
            definition_revision: request.definition_revision,
            definition: request.definition,
            snapshot,
            rerun_requests: request
                .selections
                .into_iter()
                .filter_map(|s| s.rerun_request.map(|r| (s.id, r)))
                .collect(),
        }),
    };
    let mut work = work;
    for check in &work.checks {
        for path in execution::output_names(&check.id) {
            if !work.verification_evidence_files.contains(&path) {
                work.verification_evidence_files.push(path);
            }
        }
    }
    shape(&work)?;
    let captured = serde_json::to_string(&work).map_err(|e| e.to_string())?;
    if let Some(unavailable) = work.managed.as_ref().and_then(|m| m.snapshot.unavailable_checks.as_ref()) {
        work.execution_order.retain(|id| !unavailable.contains_key(id));
    }
    Ok((captured, work.execution_order))
}

fn validate_request_version(text: &str, request: &Request) -> Result<()> {
    let raw: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    require(match request.schema.as_str() {
        REQUEST_SCHEMA => raw.get("definition_revision").is_none(),
        REVISION_REQUEST_SCHEMA => request.definition_revision.as_deref().is_some_and(nonblank),
        _ => false,
    }, "submit a fresh v2 request, or v3 with a stored definition_revision ID")
}

/// Validates declarations without inferring semantic dependencies from code.
pub fn validate_definition(definition: &Definition) -> Result<()> {
    require(
        matches!(definition.version, 1 | 2 | 3) && !definition.checks.is_empty(),
        "invalid verification definition",
    )?;
    require(
        definition.frozen.keys().map(String::as_str).collect::<BTreeSet<_>>()
            == BTreeSet::from(["binary", "envelope", "source"]),
        "whole freeze requires source/envelope/binary",
    )?;
    let validate_dependencies = |dependencies: &[Dependency]| -> Result<()> {
        require(!dependencies.is_empty(), "input definition must not be empty")?;
        let mut ids = BTreeSet::new();
        for dependency in dependencies {
            let mut validate = || -> Result<()> {
                require(
                    nonblank(&dependency.id) && ids.insert(&dependency.id),
                    "duplicate or empty dependency ID",
                )?;
                let path = match &dependency.source {
                    InputSource::File { path, .. } | InputSource::Tree { path, .. } => path,
                    InputSource::Section { path, begin, end } => {
                        require(
                            nonblank(begin)
                                && nonblank(end)
                                && begin != end
                                && !begin.contains(['\r', '\n'])
                                && !end.contains(['\r', '\n']),
                            "section delimiters must be distinct exact lines",
                        )?;
                        path
                    }
                };
                require(nonblank(path), "dependency path is empty")?;
                Ok(())
            };
            validate().map_err(|error| {
                let (kind, path) = match &dependency.source {
                    InputSource::File { path, .. } => ("file", path),
                    InputSource::Section { path, .. } => ("section", path),
                    InputSource::Tree { path, .. } => ("tree", path),
                };
                format!("dependency {:?} {kind}.path {path:?}: {error}", dependency.id)
            })?;
        }
        Ok(())
    };
    for (group, dependencies) in &definition.frozen {
        validate_dependencies(dependencies)
            .map_err(|error| format!("verification frozen {group:?}: {error}"))?;
    }
    require(
        definition.frozen["source"]
            .iter()
            .any(|d| matches!(&d.source, InputSource::Tree { path, .. } if path == ".")),
        "source freeze must include the complete ProjectRoot tree with explicit output exclusions",
    )?;
    let mut ids = BTreeSet::new();
    for check in &definition.checks {
        let mut validate = || -> Result<()> {
            require(definition.version == 3 || check.command.input_mode.is_none(),
                "explicit command input_mode requires definition version 3")?;
            require(
                definition.version >= 2 || check.command.argument_bindings.is_empty(),
                "attempt argv bindings require definition version 2 or 3",
            )?;
            for (&position, binding) in &check.command.argument_bindings {
                require(
                    check.command.args.get(position).is_some_and(String::is_empty),
                    "attempt bindings require an explicitly empty whole argv slot",
                )
                .map_err(|error| format!("command.argument_bindings[{position}]: {error}"))?;
                if let AttemptArgument::RuntimeDirectory { path } = binding {
                    require(plain_runtime_suffix(path), "invalid attempt runtime suffix").map_err(
                        |error| {
                            format!("command.argument_bindings[{position}].path {path:?}: {error}")
                        },
                    )?;
                }
            }
            require(
                check.id != execution::RESULT_CHECK
                    && nonblank(&check.id)
                    && check.id.trim() == check.id
                    && !check.id.chars().any(char::is_control)
                    && ids.insert(&check.id)
                    && nonblank(&check.acceptance),
                "invalid required check ID or acceptance",
            )?;
            validate_dependencies(&check.dependencies)?;
            require((definition.version == 3) == check.requires_success.is_some(),
                "requires_success must be explicit in definition version 3 and absent in versions 1/2")?;
            if let Some(required) = &check.requires_success {
                require(required.iter().all(|id| nonblank(id) && id.trim() == id && id != &check.id)
                    && required.iter().collect::<BTreeSet<_>>().len() == required.len(),
                    "requires_success contains a blank, duplicate or self reference")?;
            }
            require(nonblank(&check.command.program), "invalid literal command/environment")
                .map_err(|error| format!("command.program {:?}: {error}", check.command.program))?;
            require(nonblank(&check.command.cwd), "invalid literal command/environment")
                .map_err(|error| format!("command.cwd {:?}: {error}", check.command.cwd))?;
            for (position, arg) in check.command.args.iter().enumerate() {
                require(!arg.contains('\0'), "invalid literal command/environment")
                    .map_err(|error| format!("command.args[{position}]: {error}"))?;
            }
            require(
                check
                    .command
                    .environment
                    .iter()
                    .all(|(k, v)| nonblank(k) && !k.contains('=') && !v.contains('\0')),
                "invalid literal command/environment",
            )
            .map_err(|error| format!("command.environment: {error}"))?;
            Ok(())
        };
        validate().map_err(|error| format!("verification check {:?}: {error}", check.id))?;
    }
    Ok(())
}

/// Checks the correspondence of machine observations and the fixed definition.
pub fn validate_snapshot(definition: &Definition, snapshot: &Snapshot) -> Result<()> {
    validate_definition(definition)?;
    require(
        inputs_valid(&snapshot.frozen)
            && snapshot.frozen.len() == 3
            && snapshot.frozen.iter().map(|i| i.key.as_str()).collect::<BTreeSet<_>>()
                == BTreeSet::from(["source", "envelope", "binary"]),
        "invalid whole input snapshot",
    )?;
    require((definition.version == 3) == snapshot.unavailable_checks.is_some(),
        "unavailable_checks observation version differs from definition")?;
    let unavailable = snapshot.unavailable_checks.as_ref();
    require(unavailable.is_none_or(|items| items.iter().all(|(id, item)|
        !snapshot.checks.contains_key(id) && nonblank(&item.field) && nonblank(&item.target) && nonblank(&item.error))),
        "preparation observations overlap or omit actual field/target/error")?;
    require(
        snapshot.checks.keys().chain(unavailable.into_iter().flat_map(|m| m.keys())).collect::<BTreeSet<_>>()
            == definition.checks.iter().map(|c| &c.id).collect(),
        "snapshot required check inventory differs",
    )?;
    for check in &definition.checks {
        let Some(inputs) = snapshot.checks.get(&check.id) else { continue };
        let expected = check
            .dependencies
            .iter()
            .map(|d| format!("dependency:{}", d.id))
            .chain(["command".into(), "executable".into()])
            .collect::<BTreeSet<_>>();
        require(
            inputs_valid(inputs)
                && inputs.iter().map(|i| i.key.clone()).collect::<BTreeSet<_>>() == expected,
            "snapshot dependency inventory differs",
        )?;
    }
    Ok(())
}

pub(super) fn validate_plan(work: &Work) -> Result<()> {
    let v2 = matches!(work.schema.as_str(), REQUEST_SCHEMA | PLAN_SCHEMA | REVISION_REQUEST_SCHEMA | REVISION_PLAN_SCHEMA);
    require(v2 == work.managed.is_some(), "v1/v2 input contract and captured data differ")?;
    let Some(managed) = &work.managed else { return Ok(()) };
    require(matches!(work.schema.as_str(), REVISION_REQUEST_SCHEMA | REVISION_PLAN_SCHEMA)
        == managed.definition_revision.is_some(), "revision reference requires the v3 plan contract")?;
    validate_snapshot(&managed.definition, &managed.snapshot)?;
    if managed.definition_revision.is_none() {
        prerequisites::validate_graph(&managed.definition, managed.definition.checks.iter().map(|c| c.id.as_str()))?;
    }
    require(
        same_inputs(&work.frozen_inputs, &managed.snapshot.frozen)
            && work.checks.len() == managed.definition.checks.len(),
        "managed plan differs from captured input",
    )?;
    for check in &work.checks {
        let d = managed
            .definition
            .checks
            .iter()
            .find(|d| d.id == check.id)
            .ok_or("unknown managed check")?;
        require(
            check.acceptance == d.acceptance
                && check.environment_sensitive == d.environment_sensitive
                && managed.snapshot.checks.get(&check.id).map_or_else(
                    || check.inputs.is_empty() && unavailable(work, &check.id).is_some(),
                    |inputs| same_inputs(&check.inputs, inputs)),
            "managed check differs from captured definition",
        )?;
    }
    require(
        managed
            .rerun_requests
            .keys()
            .all(|id| work.checks.iter().any(|c| &c.id == id && c.action == Action::Execute)),
        "rerun request targets no executed check",
    )
}

pub(super) fn unavailable<'a>(work: &'a Work, id: &str) -> Option<&'a UnavailableCheck> {
    work.managed.as_ref()?.snapshot.unavailable_checks.as_ref()?.get(id)
}

/// Original observations for subsequent recaptures; unavailable checks never silently promote.
pub fn snapshot(injection: &CompleteDelegatedInjection) -> Result<Snapshot> {
    plan(injection)?.and_then(|w| w.managed.map(|m| m.snapshot)).ok_or("managed plan missing".into())
}

/// Whether this cycle has selected the managed contract; a later input cannot downgrade it.
pub fn selected(records: &[StoredCanonicalSource]) -> bool {
    let context = ValidationContext::new(records);
    records.iter().any(|r| {
        r.source().kind() == CanonicalSourceKind::InjectionBundle
            && context.instruction(r)
                .ok()
                .is_some_and(|i| is_managed(i.stage_work_input()))
    })
}

/// Reads the fixed definition from the current stored instruction.
pub fn definition(injection: &CompleteDelegatedInjection) -> Result<Option<Definition>> {
    Ok(plan(injection)?.and_then(|w| w.managed.map(|m| m.definition)))
}

/// Rechecks a current program observation before or after a command.
pub fn matches_snapshot(injection: &CompleteDelegatedInjection, current: &Snapshot) -> Result<()> {
    let work = plan(injection)?.ok_or("managed plan missing")?;
    matches_snapshot_with_plan(&work, current)
}

fn matches_snapshot_with_plan(work: &Work, current: &Snapshot) -> Result<()> {
    let managed = work.managed.as_ref().ok_or("managed plan missing")?;
    validate_snapshot(&managed.definition, current)?;
    require(
        managed.snapshot == *current,
        "whole or check inputs changed; use a fresh verified attempt",
    )
}

fn candidate(
    work: &Work,
    check: &Check,
    records: &[StoredCanonicalSource],
) -> Result<Option<SourceRef>> {
    candidate_in_context(work, check, &ValidationContext::new(records))
}

fn matches_snapshot_in_context(
    injection: &CompleteDelegatedInjection,
    current: &Snapshot,
    context: &ValidationContext<'_>,
) -> Result<()> {
    let work = context.plan(injection)?.ok_or("managed plan missing")?;
    matches_snapshot_with_plan(&work, current)
}

fn candidate_in_context(
    _work: &Work,
    check: &Check,
    context: &ValidationContext<'_>,
) -> Result<Option<SourceRef>> {
    // validate_adoptions cannot accept an environment-sensitive PASS. Avoid historical
    // probing; callers still validate current selection and execution authority.
    if check.environment_sensitive || check.inputs.is_empty() {
        return Ok(None);
    }
    let records = context.records();
    for record in records
        .iter()
        .rev()
        .filter(|r| followup::is_return(r) && r.source().stage() == CanonicalStage::Verification)
    {
        let Ok(injection) = return_injection(records, record) else { continue };
        let Ok(Some(original)) = context.plan(&injection) else { continue };
        if original.managed.is_none() {
            continue;
        }
        let Ok(matrix) = context.matrix(&injection, record.source().payload())
        else {
            continue;
        };
        if execution::validate_matrix_receipts(&injection, &matrix, records).is_err()
            || no_later_execution_failure(records, record.order().get(), &check.id).is_err()
        {
            continue;
        }
        // The probe discovers evidence even when AI omitted its review list. It never approves
        // that missing semantic review: actual adoption still uses validate_adoptions unchanged.
        let reference = SourceRef::of(record);
        if candidate_source_is_reusable(check, &reference, records) {
            return Ok(Some(reference));
        }
    }
    Ok(None)
}

fn candidate_source_is_reusable(check: &Check, reference: &SourceRef, records: &[StoredCanonicalSource]) -> bool {
    let mut probe = check.clone();
    probe.action = Action::Adopt { source: reference.clone() };
    probe.reviewed_changes = changes(records, reference.order);
    validate_adoption_checks(std::slice::from_ref(&probe), records).is_ok()
}

// An actual failed/uncertain process is evidence even when the worker was interrupted
// before composing its return. Return formatting must never hide that later observation.
fn no_later_execution_failure(
    records: &[StoredCanonicalSource],
    after: u64,
    check: &str,
) -> Result<()> {
    let context = ValidationContext::new(records);
    for record in records.iter().filter(|r| r.order().get() > after && execution::is_record(r)) {
        let receipt = context.receipt(record)?;
        if receipt.check_id != check {
            continue;
        }
        if let execution::Event::Finished { exit_code, after, error, .. } = &receipt.event {
            let owner = records
                .iter()
                .find(|r| r.source().record_id() == receipt.injection_record_id)
                .ok_or("later execution owner absent")?;
            let instruction = context.instruction(owner)
                .map_err(|e| e.to_string())?;
            require(
                *exit_code == Some(0)
                    && error.is_none()
                    && after
                        .as_ref()
                        .is_some_and(|snapshot| matches_snapshot_in_context(&instruction, snapshot, &context).is_ok()),
                "later actual execution failed or lacks valid frozen inputs; an older PASS cannot hide it",
            )?;
        }
    }
    Ok(())
}

// Both diagnostic preparation and mutation validation use the original locking event.
// A worker Pre is enough: absence of a per-check process is not a definition-edit permit.
fn definition_lock(records: &[StoredCanonicalSource]) -> Result<Option<(Definition, Value)>> {
    let context = ValidationContext::new(records);
    let approval = latest(records, CanonicalSourceKind::UserApproval)?;
    for record in
        records.iter().rev().filter(|r| r.source().kind() == CanonicalSourceKind::InjectionBundle)
    {
        let injection = context.instruction(record)
            .map_err(|e| e.to_string())?;
        if injection.approval_evidence_record_id() != Some(approval.source().record_id()) {
            continue;
        }
        let Some(work) = context.plan(&injection)? else { continue };
        let Some(previous) = work.managed.as_ref() else { continue };
        let started = records.iter().find(|r| {
            r.source()
                .related_source_record_ids()
                .first()
                .is_some_and(|id| id == record.source().record_id())
                && (followup::is_return(r)
                    || execution::is_record(r)
                    || matches!(r.action(), Some(PersistedCycleAction::DelegatedDispatch(a))
                    if a.boundary().phase() == DelegatedDispatchPhase::PreToolUse))
        });
        if let Some(event) = started {
            let kind = if execution::is_record(event) { "execution-record" }
                else if followup::is_return(event) { "return" }
                else { "delegation-pre" };
            return Ok(Some((previous.definition.clone(), json!({
                "injection_record_id":record.source().record_id(),
                "event_record_id":event.source().record_id(),
                "kind":kind,
                "approval_record_id":approval.source().record_id(),
            }))));
        }
    }
    Ok(None)
}

pub(super) fn validate_selection(work: &Work, records: &[StoredCanonicalSource]) -> Result<()> {
    let context = ValidationContext::new(records);
    let Some(managed) = &work.managed else {
        return require(
            !selected(records),
            "this cycle selected managed verification; a legacy input cannot disable it",
        );
    };
    revision::validate_selection(work, records)?;
    if let Some((_, revision)) = revision::resolve(work, records)? {
        prerequisites::validate_graph(&managed.definition, revision.required.iter().map(|c| c.id.as_str()))?;
    }
    if managed.definition_revision.is_none() && let Some((previous, locked_by)) = definition_lock(records)? {
        require(previous == managed.definition, &format!(
            "dependency/command definition is fixed by {locked_by}; preserve it for preparation correction or a bound new attempt; a narrow change requires a reviewed verification_revision transition and fresh v3 attempt; new goals, architecture or acceptance require Stage 2 and fresh Stage 3 user approval"
        ))?;
    }
    for check in &work.checks {
        if let Some(run) = execution::unresolved(records, &check.id)? {
            return Err(format!(
                "check {} has unresolved execution {run}; inspect it instead of adopting or rerunning",
                check.id
            ));
        }
        if let Action::Adopt { source: reference } = &check.action {
            let origin = source(records, reference)?;
            let injection = return_injection(records, origin)?;
            require(
                context.plan(&injection)?.is_some_and(|work| work.managed.is_some()),
                "historical hashes without captured definitions cannot be certified as v2 PASS",
            )?;
            let matrix = context.matrix(&injection, origin.source().payload())?;
            execution::validate_matrix_receipts(&injection, &matrix, records)?;
            no_later_execution_failure(records, origin.order().get(), &check.id)?;
        }
        if check.action != Action::Execute {
            continue;
        }
        let forced = managed.rerun_requests.get(&check.id);
        if let Some(reference) = forced {
            let request = source(records, reference)?;
            require(
                request.source().kind() == CanonicalSourceKind::UserBoundary
                    && request.source().role() == CanonicalRole::User,
                "explicit rerun must reference an actual user request interpreted by the root",
            )?;
            for prior in records.iter().filter(|r| execution::is_record(r)) {
                let receipt = context.receipt(prior)?;
                if receipt.check_id != check.id
                    || !matches!(receipt.event, execution::Event::Reserved { .. })
                {
                    continue;
                }
                let owner = records
                    .iter()
                    .find(|r| r.source().record_id() == receipt.injection_record_id)
                    .ok_or("run owner missing")?;
                let prior_injection = context.instruction(owner)
                    .map_err(|e| e.to_string())?;
                if let Some(previous) = context.plan(&prior_injection)?
                    && let Some(old) = previous.managed.as_ref() {
                    require(
                        old.rerun_requests.get(&check.id) != Some(reference)
                            || context.status(&receipt.run_id)?.is_some_and(|run| {
                                matches!(run.event, execution::Event::NotStarted { .. })
                            }),
                        "this explicit rerun request was already consumed for the check",
                    )?;
                }
            }
        }
        if let Some(origin) = candidate(work, check, records)? {
            require(
                forced.is_some_and(|r| r.order > origin.order),
                &format!(
                    "check {} already has reusable PASS {}; review/adopt it or reference a new explicit user rerun request",
                    check.id, origin.record_id
                ),
            )?;
        }
    }
    Ok(())
}

/// Latest authority, input evidence, PASS validity and execution order before a new claim.
pub fn allow_start(
    injection: &CompleteDelegatedInjection,
    records: &[StoredCanonicalSource],
    check_id: &str,
) -> Result<()> {
    allow_start_with_review(injection, records, check_id, true)
}

pub(super) fn allow_start_with_review(
    injection: &CompleteDelegatedInjection,
    records: &[StoredCanonicalSource],
    check_id: &str,
    review_inputs: bool,
) -> Result<()> {
    let context = ValidationContext::new(records);
    let work = context.plan(injection)?.ok_or("managed instruction absent")?;
    require(work.managed.is_some(), "managed execution requires v2/v3")?;
    work.managed.as_ref().unwrap().definition.checks.iter()
        .find(|check| check.id == check_id).ok_or("check definition absent")?
        .command.require_supported_input()?;
    let position = work
        .execution_order
        .iter()
        .position(|id| id == check_id)
        .ok_or("check is not selected for execution")?;
    // Previously completed checks have already consumed their one-shot rerun references.
    // Revalidate only the proposed start, retaining the complete required inventory.
    let mut pending = (*work).clone();
    if review_inputs {
        input_review::apply(injection, records, &mut pending)?;
    }
    for check in &mut pending.checks {
        if check.id != check_id && check.action == Action::Execute {
            check.action = Action::Undetermined;
        }
    }
    pending.execution_order = vec![check_id.to_owned()];
    pending.managed.as_mut().unwrap().rerun_requests.retain(|id, _| id == check_id);
    super::validate_selection(&pending, records)?;
    if prerequisites::enabled(&work) {
        return prerequisites::allow_start(&work, injection, &context, check_id);
    }
    for id in &work.execution_order[..position] {
        let previous = context.status(&execution::run_id(injection, id))?
            .ok_or("previous required check has not executed")?;
        let execution::Event::Finished {
            exit_code: Some(0), after: Some(after), error: None, ..
        } = &previous.event
        else {
            return Err(
                "previous check failed, did not run, or is unresolved; do not start the next check"
                    .into(),
            );
        };
        matches_snapshot_in_context(injection, after, &context)?;
    }
    Ok(())
}

/// Compact review material; no historical instruction bodies are copied into a fresh request.
pub fn review(text: &str, records: &[StoredCanonicalSource]) -> Result<Value> {
    let _context = ValidationContext::new(records);
    let work = decode(text)?.ok_or("managed captured request missing")?;
    let preflight = super::preflight(text, records);
    let locked_by = definition_lock(records)?.map(|(_, evidence)| evidence);
    let prerequisite_states = if prerequisites::enabled(&work) { Some(prerequisites::states(&work,None,&_context)?) } else { None };
    let mut checks = Vec::new();
    for check in &work.checks {
        let origin = candidate(&work, check, records)?;
        checks.push(json!({"id":check.id,"acceptance":check.acceptance,"environment_sensitive":check.environment_sensitive,
            "candidate":origin,"changes_to_review":origin.as_ref()
            .map(|s| changes(records,s.order)),"unresolved_run":execution::unresolved(records,&check.id)?,
            "current_eligibility":prerequisite_states.as_ref().map(|s| s[&check.id].description()),
            "preparation_unavailable":unavailable(&work,&check.id)}));
    }
    Ok(json!({"schema":"ody.verification-review.v2","checks":checks,
        "runner_capabilities":{"stdin":"closed","live_input":false,
            "input_declaration":"definition3 command.input_mode: noninteractive or interactive; omitted legacy input is not inferred",
            "root_review_inputs":"reviews later user instructions, not program stdin"},
        "definition":work.managed.as_ref().map(|managed| &managed.definition),
        "definition_revision":revision::resolve(&work, records)?.map(|(reference, revision)|
            json!({"reference":reference,"coverage":revision::coverage(&revision)})),
        "dispatch_preflight":{"valid":preflight.is_ok(),"error":preflight.err()},
        "definition_locked_by":locked_by,"execution_authorized":false,"query_grants_execution":false,
        "execution_authorized_deprecated":"Alias of query_grants_execution, not the current assignment's start eligibility",
        "current_execution":{"state":"preparation-only","host_permission":"unknown","instruction":"No assignment is created by this query; dispatch and execution recheck the current guards."},
        "preparation":"Read-only input capture and dispatch preflight; no product preparation, reservation, host permission, or execution was performed. Recheck current state at dispatch."}))
}

/// Serializes measured execution facts; callers provide only coverage and limitations prose.
pub fn result(
    injection: &CompleteDelegatedInjection,
    records: &[StoredCanonicalSource],
    scope: &str,
    limitations: &str,
) -> Result<String> {
    let context = ValidationContext::new(records);
    require(nonblank(scope) && nonblank(limitations), "coverage and limitations are required")?;
    let work = context.plan(injection)?.ok_or("managed plan absent")?;
    require(work.managed.is_some(), "result builder requires managed verification")?;
    let prerequisite_states = if prerequisites::enabled(&work) { Some(prerequisites::states(&work,Some(injection),&context)?) } else { None };
    let stop = if prerequisite_states.is_some() { prerequisites::stop_reason(injection,records)? } else { None };
    let mut rows = String::new();
    let mut revised_rows = Vec::new();
    let mut checks = Vec::new();
    let mut artifacts = Vec::new();
    let mut executed = Vec::new();
    for check in &work.checks {
        let observation = context.status(&execution::run_id(injection, &check.id))?;
        let observation_error = observation.as_ref().and_then(|receipt| match &receipt.event {
            execution::Event::Finished { error, .. } => error.clone(),
            _ => None,
        });
        let (state, basis, actual) = match (&check.action, observation.as_deref()) {
            (Action::Adopt { source }, None) if prerequisite_states.as_ref().is_none_or(|s| s[&check.id] == prerequisites::State::Pass) => (
                "PASS",
                json!({"kind":"adopted","source":source}),
                format!("Adopted {}", source.record_id),
            ),
            (
                Action::Execute,
                Some(execution::Receipt {
                    event:
                        execution::Event::Finished {
                            exit_code, after, artifacts: outputs, error, ..
                        },
                    ..
                }),
            ) => {
                require(
                    error.is_none() || *exit_code != Some(0),
                    "successful exit lacks complete observations; inspect its preserved receipt",
                )?;
                matches_snapshot_in_context(injection, after.as_ref().ok_or("final inputs are absent")?, &context)?;
                artifacts.extend(outputs.iter().cloned());
                (
                    if *exit_code == Some(0) { "PASS" } else { "FAIL" },
                    json!({"kind":"executed"}),
                    format!("Process exit: {exit_code:?}"),
                )
            }
            (_, Some(execution::Receipt { event: execution::Event::NotStarted { error }, .. })) => {
                ("UNRUN", json!({"kind":"unrun"}), format!("Spawn did not occur: {error}"))
            }
            (_, None) => ("UNRUN", json!({"kind":"unrun"}), prerequisite_states.as_ref()
                .map(|s| format!("{}{}", s[&check.id].description(), stop.as_ref().map(|s| format!("; {s}")).unwrap_or_default()))
                .unwrap_or_else(|| "No execution was started".into())),
            _ => return Err(
                "execution is unresolved or differs from its instruction; inspect the original run"
                    .into(),
            ),
        };
        rows.push_str(&format!("CHECK\t{}\t{state}\n", check.id));
        revised_rows.push(json!({"check_id":check.id,"state":state,"basis":basis}));
        let command = &work
            .managed
            .as_ref()
            .unwrap()
            .definition
            .checks
            .iter()
            .find(|d| d.id == check.id)
            .unwrap()
            .command;
        checks.push(json!({"id":check.id,"name":check.acceptance,"method":serde_json::to_string(command).map_err(|e|e.to_string())?,
            "actual_result":actual,"basis":basis,"observation_error":observation_error}));
    }
    // Matrix row order is the required inventory; execution order is independently declared.
    for record in records.iter().filter(|r| execution::is_record(r)) {
        let receipt = context.receipt(record)?;
        if receipt.run_id == execution::run_id(injection,&receipt.check_id)
            && matches!(receipt.event,execution::Event::Finished { .. }) {
            executed.push(receipt.check_id.clone());
        }
    }
    let mut details = json!({"schema":"xavi.stage8-report-evidence.v1","scope":scope,"limitations":limitations,
        "checks":checks,"artifacts":artifacts,"verification":{"schema":RESULT_SCHEMA,
        "frozen_before":work.frozen_inputs,"frozen_after":work.frozen_inputs,"executed":executed}});
    let payload = if let Some((reference, revision)) = revision::resolve(&work, records)? {
        for excluded in revision.exclusions.iter().filter(|e| e.request.selector.is_none()) {
            let requirement = revision.required.iter().find(|c| c.id == excluded.request.check_id).ok_or("excluded requirement absent")?;
            details["checks"].as_array_mut().unwrap().push(json!({"id":requirement.id,"name":requirement.acceptance,
                "method":"Excluded by explicit user input; no execution", "actual_result":excluded.request.limitation,
                "basis":{"kind":"unrun"},"observation_error":null}));
            revised_rows.push(json!({"check_id":requirement.id,"state":"UNRUN","basis":{"kind":"unrun"}}));
        }
        details["schema"] = json!("xavi.stage8-check-matrix.v2");
        details["definition_revision"] = json!(reference);
        details["coverage"] = revision::coverage(&revision);
        details["rows"] = json!(revised_rows);
        format!("{}\nXAVI_STAGE8_CHECK_MATRIX_V2\n{details}", injection.delegated_return_correlation_line())
    } else {
        format!("{}\nXAVI_STAGE8_CHECK_MATRIX_V1\n{rows}XAVI_STAGE8_CHECK_MATRIX_END_V1\n{details}", injection.delegated_return_correlation_line())
    };
    super::validate_return_with_records(injection, payload.as_bytes(), records)?;
    Ok(payload)
}
