//! Reviewed definition changes live in the atomic stage transition, never in a mutable registry.
use super::*;
use crate::services::stage_transition::{self, SourceRef as ExactRef};


/// A root-reviewed change to one required check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeReview {
    /// Stable check identity, including retained and excluded checks.
    pub check_id: String,
    /// Meaning and impact, interpreted by the root rather than inferred from argv.
    pub reason: String,
}

/// A user's explicit exclusion of a whole check or an exact subcheck selector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExclusionRequest {
    /// Required check identity.
    pub check_id: String,
    /// None excludes the whole command; Some retains a revised command.
    pub selector: Option<String>,
    /// Actual user input interpreted by the root.
    pub user_input_record_id: String,
    /// Why this exclusion is within the existing approval.
    pub reason: String,
    /// What remains unverified.
    pub limitation: String,
}

/// Semantic decisions submitted with a reviewed Stage 8 reentry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// New complete active definition; fully excluded checks remain in coverage.
    pub definition: Definition,
    /// Review every retained, modified, added or excluded requirement.
    pub changes: Vec<ChangeReview>,
    /// Cumulative exclusions under the current approval.
    pub exclusions: Vec<ExclusionRequest>,
    /// Why goals, architecture and acceptance conditions remain approved.
    pub scope_reason: String,
}

/// An exact stored user exclusion, distinct from PASS and execution evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exclusion {
    /// Root's interpretation, including exact selector and unverified scope.
    pub request: ExclusionRequest,
    /// Program-derived reference to the real user input.
    pub user_input: ExactRef,
}

/// Append-only definition lineage, stored with the transition action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revision {
    /// Monotonically increasing within the selected approval.
    pub number: u64,
    /// Previous revision transition or original revision-zero injection.
    pub parent: ExactRef,
    /// Original event that fixed revision zero.
    pub locked_by: ExactRef,
    /// Complete required inventory, including whole exclusions.
    pub required: Vec<CheckDefinition>,
    /// New active definition.
    pub definition: Definition,
    /// Root's review, preserved verbatim.
    pub changes: Vec<ChangeReview>,
    /// Exact cumulative exclusions.
    pub exclusions: Vec<Exclusion>,
    /// Review of the unchanged approval boundary.
    pub scope_reason: String,
}

/// Exact identity shared by plans, execution receipts and returned coverage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    /// Definition revision, independent from argv definition.version.
    pub number: u64,
    /// Atomic transition record.
    pub source: ExactRef,
}

fn find<'a>(rows: &'a [StoredCanonicalSource], id: &str) -> Result<&'a StoredCanonicalSource> {
    rows.iter()
        .find(|r| r.source().record_id() == id)
        .ok_or_else(|| format!("revision source absent: {id}"))
}

/// Reads the latest revision under the selected approval without replaying prior prefixes.
pub fn latest_revision(rows: &[StoredCanonicalSource]) -> Result<Option<(Reference, Revision)>> {
    latest_projection(rows, Clone::clone)
}

/// The next request needs only a transition identity and the fixed definition version.
pub(crate) fn latest_request_binding(rows: &[StoredCanonicalSource]) -> Result<Option<(Reference, u32)>> {
    latest_projection(rows, |revision| revision.definition.version)
}

fn latest_projection<T>(
    rows: &[StoredCanonicalSource], select: impl FnOnce(&Revision) -> T,
) -> Result<Option<(Reference, T)>> {
    let context = ValidationContext::new(rows);
    let approval = latest(rows, CanonicalSourceKind::UserApproval)?;
    for row in rows.iter().rev().filter(|r| stage_transition::is_record(r)) {
        let transition = context.transition(row)?;
        if transition.approval.record_id != approval.source().record_id() {
            continue;
        }
        if let Some(revision) = &transition.verification_revision {
            return Ok(Some((
                Reference { number: revision.number, source: ExactRef::of(row) },
                select(revision),
            )));
        }
    }
    Ok(None)
}

/// Builds lineage from canonical facts. Called by transition preparation and replay alike.
pub(crate) fn build(rows: &[StoredCanonicalSource], request: &Request) -> Result<Revision> {
    let context = ValidationContext::new(rows);
    let approval = latest(rows, CanonicalSourceKind::UserApproval)?;
    let (number, parent, locked_by, required, prior_definition, prior_exclusions) =
        if let Some((reference, previous)) = latest_revision(rows)? {
            (
                previous.number.checked_add(1).ok_or("revision overflow")?,
                reference.source,
                previous.locked_by,
                previous.required,
                previous.definition,
                previous.exclusions,
            )
        } else {
            let (definition, lock) = definition_lock(rows)?
                .ok_or("revision requires an original fixed managed definition")?;
            let owner =
                find(rows, lock["injection_record_id"].as_str().ok_or("lock owner absent")?)?;
            let event = find(rows, lock["event_record_id"].as_str().ok_or("lock event absent")?)?;
            (
                1,
                ExactRef::of(owner),
                ExactRef::of(event),
                definition.checks.clone(),
                definition,
                Vec::new(),
            )
        };
    validate_change(&required, &prior_definition, &prior_exclusions, request)?;
    let mut exclusions = Vec::new();
    for exclusion in &request.exclusions {
        let user = find(rows, &exclusion.user_input_record_id)?;
        require(
            user.source().kind() == CanonicalSourceKind::UserBoundary
                && user.source().role() == CanonicalRole::User
                && user.order() > approval.order(),
            "exclusion needs an actual user input under this approval",
        )?;
        exclusions.push(Exclusion { request: exclusion.clone(), user_input: ExactRef::of(user) });
    }
    for id in required
        .iter()
        .chain(request.definition.checks.iter())
        .map(|c| &c.id)
        .collect::<BTreeSet<_>>()
    {
        require(
            context.unresolved(id)?.is_none(),
            "unresolved verification cannot be hidden by a definition revision",
        )?;
    }
    let mut required = required;
    for check in &request.definition.checks {
        if let Some(old) = required.iter_mut().find(|c| c.id == check.id) {
            *old = check.clone();
        } else {
            required.push(check.clone());
        }
    }
    Ok(Revision {
        number,
        parent,
        locked_by,
        required,
        definition: request.definition.clone(),
        changes: request.changes.clone(),
        exclusions,
        scope_reason: request.scope_reason.clone(),
    })
}

fn validate_change(
    required: &[CheckDefinition],
    previous: &Definition,
    prior_exclusions: &[Exclusion],
    request: &Request,
) -> Result<()> {
    validate_definition(&request.definition)?;
    require(request.definition.version >= previous.version,
        "a reviewed revision cannot downgrade the definition policy")?;
    require(
        nonblank(&request.scope_reason),
        "revision requires an explicit unchanged-scope review",
    )?;
    let active = request.definition.checks.iter().map(|c| c.id.as_str()).collect::<BTreeSet<_>>();
    let original = required.iter().map(|c| c.id.as_str()).collect::<BTreeSet<_>>();
    let inventory = original.union(&active).copied().collect::<BTreeSet<_>>();
    prerequisites::validate_graph(&request.definition,inventory.iter().copied())?;
    require(
        request.changes.len() == inventory.len()
            && request.changes.iter().map(|c| c.check_id.as_str()).collect::<BTreeSet<_>>()
                == inventory
            && request.changes.iter().all(|c| nonblank(&c.reason)),
        "review every retained, changed, added and excluded requirement exactly once",
    )?;
    let mut keys = BTreeSet::new();
    let whole = request
        .exclusions
        .iter()
        .filter(|e| e.selector.is_none())
        .map(|e| e.check_id.as_str())
        .collect::<BTreeSet<_>>();
    for exclusion in &request.exclusions {
        require(
            original.contains(exclusion.check_id.as_str())
                && keys.insert((&exclusion.check_id, &exclusion.selector))
                && nonblank(&exclusion.user_input_record_id)
                && nonblank(&exclusion.reason)
                && nonblank(&exclusion.limitation),
            "invalid or duplicate exclusion",
        )?;
        if let Some(selector) = &exclusion.selector {
            let inherited = prior_exclusions.iter().any(|e| e.request == *exclusion);
            require(
                nonblank(selector)
                    && selector.trim() == selector
                    && !selector.chars().any(char::is_control)
                    && (active.contains(exclusion.check_id.as_str())
                        || (inherited && whole.contains(exclusion.check_id.as_str()))),
                "subcheck exclusion requires an exact selector and active command, or its unchanged prior exclusion covered by a whole exclusion",
            )?;
            let old = previous.checks.iter().find(|c| c.id == exclusion.check_id);
            let new = request.definition.checks.iter().find(|c| c.id == exclusion.check_id);
            require(
                inherited || old.zip(new).is_some_and(|(a, b)| a.command != b.command),
                "a new subcheck exclusion must revise and execute its aggregate command",
            )?;
        } else {
            require(
                !active.contains(exclusion.check_id.as_str()),
                "whole exclusion must not execute or adopt its check",
            )?;
        }
    }
    require(
        original.difference(&active).all(|id| whole.contains(id)),
        "requirements cannot silently disappear",
    )?;
    require(
        prior_exclusions.iter().all(|e| request.exclusions.contains(&e.request)),
        "a narrow revision cannot withdraw existing user exclusions",
    )?;
    for check in &request.definition.checks {
        if let Some(old) = required.iter().find(|c| c.id == check.id) {
            require(
                old.acceptance == check.acceptance,
                "changed acceptance conditions remain unperformed work for reporting and a separately started, approved cycle",
            )?;
            require(
                !old.environment_sensitive || check.environment_sensitive,
                "a narrow revision cannot make an external-state check reusable",
            )?;
        }
    }
    require(
        *previous != request.definition
            || prior_exclusions.iter().map(|e| &e.request).collect::<Vec<_>>()
                != request.exclusions.iter().collect::<Vec<_>>(),
        "unchanged definitions use a fresh attempt without a revision",
    )
}

pub(super) fn validate_selection(work: &Work, rows: &[StoredCanonicalSource]) -> Result<()> {
    let Some(managed) = &work.managed else { return Ok(()) };
    let current = latest_revision(rows)?;
    match (&managed.definition_revision, current) {
        (None, None) => Ok(()),
        (Some(id), Some((reference, revision))) => {
            require(
                *id == reference.source.record_id && managed.definition == revision.definition,
                "request must use the latest stored revision and its exact definition",
            )?;
            if let Some(binding) = &work.binding {
                let transition =
                    stage_transition::decode(reference.source.resolve(rows)?.source())?;
                require(
                    binding.attempt >= transition.next_attempt,
                    "revision cannot change an existing attempt",
                )?;
            }
            Ok(())
        }
        _ => Err(
            "managed v3 requires the stored revision; a format change cannot unlock a definition"
                .into(),
        ),
    }
}

pub(in crate::services::selective_verification) fn resolve(
    work: &Work,
    rows: &[StoredCanonicalSource],
) -> Result<Option<(Reference, Revision)>> {
    let Some(id) = work.managed.as_ref().and_then(|m| m.definition_revision.as_ref()) else {
        return Ok(None);
    };
    let row = find(rows, id)?;
    require(stage_transition::is_record(row), "definition revision is not a transition")?;
    let context = ValidationContext::new(rows);
    let transition = context.transition(row)?;
    let revision =
        transition.verification_revision.as_ref().ok_or("transition has no definition revision")?;
    require(
        work.managed.as_ref().is_some_and(|m| m.definition == revision.definition),
        "revision definition differs",
    )?;
    Ok(Some((Reference { number: revision.number, source: ExactRef::of(row) }, revision.clone())))
}

/// Derives an immutable execution/result identity from its stored instruction.
pub fn reference(
    injection: &CompleteDelegatedInjection,
    rows: &[StoredCanonicalSource],
) -> Result<Option<Reference>> {
    let context = ValidationContext::new(rows);
    let Some(work) = context.plan(injection)? else { return Ok(None) };
    let Some(id) = work.managed.as_ref().and_then(|m| m.definition_revision.as_ref()) else {
        return Ok(None);
    };
    let row = find(rows, id)?;
    require(stage_transition::is_record(row), "definition revision is not a transition")?;
    let transition = context.transition(row)?;
    let revision =
        transition.verification_revision.as_ref().ok_or("transition has no definition revision")?;
    require(
        work.managed.as_ref().is_some_and(|m| m.definition == revision.definition),
        "revision definition differs",
    )?;
    Ok(Some(Reference { number: revision.number, source: ExactRef::of(row) }))
}

/// Full inventory and explicit exclusions for execution and report consumers.
pub fn coverage(revision: &Revision) -> Value {
    json!({"required":revision.required.iter().map(|c| &c.id).collect::<Vec<_>>(),
        "active":revision.definition.checks.iter().map(|c| &c.id).collect::<Vec<_>>(),
        "excluded":revision.exclusions})
}

pub(in crate::services::selective_verification) fn validate_continuity(
    check: &Check,
    original: &Work,
    rows: &[StoredCanonicalSource],
    after: u64,
) -> Result<()> {
    let context = ValidationContext::new(rows);
    let Some(managed) = &original.managed else { return Ok(()) };
    let before = managed
        .definition
        .checks
        .iter()
        .find(|c| c.id == check.id)
        .ok_or("original definition absent")?;
    for row in rows.iter().filter(|r| r.order().get() > after && stage_transition::is_record(r)) {
        if let Some(revision) = &context.transition(row)?.verification_revision {
            require(
                revision.definition.checks.iter().find(|c| c.id == check.id).is_some_and(|current|
                    equivalent_in_revision(before,current,managed.definition.version,revision.definition.version)),
                "intervening definition change or exclusion invalidates old PASS, including A-B-A",
            )?;
        }
    }
    Ok(())
}

fn equivalent_in_revision(before: &CheckDefinition, current: &CheckDefinition, old_version: u32, new_version: u32) -> bool {
    if before == current { return true }
    if old_version < 3 && new_version == 3 && before.requires_success.is_none()
        && current.requires_success.as_ref().is_some_and(Vec::is_empty) {
        let mut normalized = current.clone();
        normalized.requires_success = None;
        return &normalized == before;
    }
    false
}
