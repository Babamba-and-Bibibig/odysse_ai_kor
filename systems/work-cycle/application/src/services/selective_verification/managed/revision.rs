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
        .ok_or_else(|| format!("개정 원문이 없습니다: {id}"))
}

/// Reads the latest revision under the selected approval without replaying prior prefixes.
pub fn latest_revision(rows: &[StoredCanonicalSource]) -> Result<Option<(Reference, Revision)>> {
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
                revision.clone(),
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
                previous.number.checked_add(1).ok_or("개정 번호 오버플로")?,
                reference.source,
                previous.locked_by,
                previous.required,
                previous.definition,
                previous.exclusions,
            )
        } else {
            let (definition, lock) = definition_lock(rows)?
                .ok_or("개정에는 원래의 고정된 관리형 정의가 필요합니다")?;
            let owner =
                find(rows, lock["injection_record_id"].as_str().ok_or("잠금 소유자가 없습니다")?)?;
            let event = find(rows, lock["event_record_id"].as_str().ok_or("잠금 이벤트가 없습니다")?)?;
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
            "제외에는 이 승인하에서의 실제 사용자 입력이 필요합니다",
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
            "정의 개정으로 미확정 검증을 숨길 수 없습니다",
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
    require(
        nonblank(&request.scope_reason),
        "개정에는 범위가 변경되지 않았다는 명시적 검토가 필요합니다",
    )?;
    let active = request.definition.checks.iter().map(|c| c.id.as_str()).collect::<BTreeSet<_>>();
    let original = required.iter().map(|c| c.id.as_str()).collect::<BTreeSet<_>>();
    let inventory = original.union(&active).copied().collect::<BTreeSet<_>>();
    require(
        request.changes.len() == inventory.len()
            && request.changes.iter().map(|c| c.check_id.as_str()).collect::<BTreeSet<_>>()
                == inventory
            && request.changes.iter().all(|c| nonblank(&c.reason)),
        "보존·변경·추가·제외된 모든 요구사항을 각각 정확히 한 번 검토하세요",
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
            "올바르지 않거나 중복된 제외",
        )?;
        if let Some(selector) = &exclusion.selector {
            let inherited = prior_exclusions.iter().any(|e| e.request == *exclusion);
            require(
                nonblank(selector)
                    && selector.trim() == selector
                    && !selector.chars().any(char::is_control)
                    && (active.contains(exclusion.check_id.as_str())
                        || (inherited && whole.contains(exclusion.check_id.as_str()))),
                "하위 검사 제외에는 정확한 selector와 활성 명령이 필요합니다. 또는 전체 제외에 포함된 변경 없는 기존 제외여야 합니다",
            )?;
            let old = previous.checks.iter().find(|c| c.id == exclusion.check_id);
            let new = request.definition.checks.iter().find(|c| c.id == exclusion.check_id);
            require(
                inherited || old.zip(new).is_some_and(|(a, b)| a.command != b.command),
                "새 하위 검사 제외에는 해당 집계 명령의 개정과 실행이 필요합니다",
            )?;
        } else {
            require(
                !active.contains(exclusion.check_id.as_str()),
                "전체 제외된 검사는 실행하거나 채택하면 안 됩니다",
            )?;
        }
    }
    require(
        original.difference(&active).all(|id| whole.contains(id)),
        "요구사항을 알리지 않고 없앨 수 없습니다",
    )?;
    require(
        prior_exclusions.iter().all(|e| request.exclusions.contains(&e.request)),
        "좁은 범위의 개정으로 기존 사용자 제외를 철회할 수 없습니다",
    )?;
    for check in &request.definition.checks {
        if let Some(old) = required.iter().find(|c| c.id == check.id) {
            require(
                old.acceptance == check.acceptance,
                "수용 조건이 바뀌면 전체 계획 수립 및 사용자 승인이 필요합니다",
            )?;
            require(
                !old.environment_sensitive || check.environment_sensitive,
                "좁은 범위의 개정으로 외부 상태 검사를 재사용 가능하게 만들 수 없습니다",
            )?;
        }
    }
    require(
        *previous != request.definition
            || prior_exclusions.iter().map(|e| &e.request).collect::<Vec<_>>()
                != request.exclusions.iter().collect::<Vec<_>>(),
        "정의가 변경되지 않았다면 개정 없이 새 시도를 사용하세요",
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
                "요청은 최신 저장 개정과 그 정확한 정의를 사용해야 합니다",
            )?;
            if let Some(binding) = &work.binding {
                let transition =
                    stage_transition::decode(reference.source.resolve(rows)?.source())?;
                require(
                    binding.attempt >= transition.next_attempt,
                    "개정으로 기존 시도를 변경할 수 없습니다",
                )?;
            }
            Ok(())
        }
        _ => Err(
            "관리형 v3에는 저장된 개정이 필요합니다. 형식 변경으로 정의 잠금을 해제할 수 없습니다"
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
    require(stage_transition::is_record(row), "정의 개정이 전환이 아닙니다")?;
    let context = ValidationContext::new(rows);
    let transition = context.transition(row)?;
    let revision =
        transition.verification_revision.as_ref().ok_or("전환에 정의 개정이 없습니다")?;
    require(
        work.managed.as_ref().is_some_and(|m| m.definition == revision.definition),
        "개정 정의가 다릅니다",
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
    require(stage_transition::is_record(row), "정의 개정이 전환이 아닙니다")?;
    let transition = context.transition(row)?;
    let revision =
        transition.verification_revision.as_ref().ok_or("전환에 정의 개정이 없습니다")?;
    require(
        work.managed.as_ref().is_some_and(|m| m.definition == revision.definition),
        "개정 정의가 다릅니다",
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
        .ok_or("원래 정의가 없습니다")?;
    for row in rows.iter().filter(|r| r.order().get() > after && stage_transition::is_record(r)) {
        if let Some(revision) = &context.transition(row)?.verification_revision {
            require(
                revision.definition.checks.iter().find(|c| c.id == check.id) == Some(before),
                "중간에 발생한 정의 변경 또는 제외는 A-B-A를 포함하여 이전 PASS를 무효화합니다",
            )?;
        }
    }
    Ok(())
}
