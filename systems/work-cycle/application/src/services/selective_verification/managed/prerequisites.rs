//! Pure interpretation of explicit success edges; no filesystem, scheduler or inferred edges.
use super::*;
use std::collections::{HashMap, HashSet};


pub(in crate::services::selective_verification) fn enabled(work: &Work) -> bool {
    work.managed.as_ref().is_some_and(|m| m.definition.version == 3)
}

/// Validates active edges against the complete inventory, including explicit exclusions.
/// Kahn's traversal visits each node/edge once; inactive requirements are terminal blockers.
pub fn validate_graph<'a>(
    definition: &'a Definition,
    inventory: impl IntoIterator<Item = &'a str>,
) -> Result<()> {
    if definition.version != 3 {
        return Ok(());
    }
    order(definition, inventory).map(|_| ())
}

fn order<'a>(
    definition: &'a Definition,
    inventory: impl IntoIterator<Item = &'a str>,
) -> Result<Vec<&'a str>> {
    let inventory = inventory.into_iter().collect::<HashSet<_>>();
    let active = definition.checks.iter().map(|c| c.id.as_str()).collect::<HashSet<_>>();
    let mut degree = HashMap::new();
    let mut children: HashMap<&str, Vec<&str>> = HashMap::new();
    for check in &definition.checks {
        let mut count = 0;
        let mut unique = HashSet::new();
        for id in check
            .requires_success
            .as_ref()
            .ok_or("definition 3 requires explicit requires_success")?
        {
            require(
                inventory.contains(id.as_str()) && id != &check.id && unique.insert(id),
                &format!(
                    "verification check {:?} requires_success {:?}: unknown, self or duplicate predecessor",
                    check.id, id
                ),
            )?;
            if active.contains(id.as_str()) {
                count += 1;
                children.entry(id).or_default().push(&check.id);
            }
        }
        degree.insert(check.id.as_str(), count);
    }
    let mut ready = definition
        .checks
        .iter()
        .filter(|c| degree[c.id.as_str()] == 0)
        .map(|c| c.id.as_str())
        .collect::<std::collections::VecDeque<_>>();
    let mut ordered = Vec::new();
    while let Some(id) = ready.pop_front() {
        ordered.push(id);
        for child in children.get(id).into_iter().flatten() {
            let count = degree.get_mut(child).unwrap();
            *count -= 1;
            if *count == 0 {
                ready.push_back(child);
            }
        }
    }
    require(ordered.len() == active.len(), "requires_success has a cycle")?;
    Ok(ordered)
}

pub(in crate::services::selective_verification) fn validate_order(work: &Work) -> Result<()> {
    if !enabled(work) {
        return Ok(());
    }
    let positions = work
        .execution_order
        .iter()
        .enumerate()
        .map(|(i, id)| (id.as_str(), i))
        .collect::<HashMap<_, _>>();
    let definition = &work.managed.as_ref().unwrap().definition;
    // Reference inventory is checked at revision resolution; inactive IDs here are terminal.
    let inventory = definition.checks.iter().flat_map(|c| {
        std::iter::once(c.id.as_str())
            .chain(c.requires_success.iter().flatten().map(String::as_str))
    });
    let ordered = order(definition, inventory)?;
    let definitions =
        definition.checks.iter().map(|c| (c.id.as_str(), c)).collect::<HashMap<_, _>>();
    let mut last: HashMap<&str, usize> = HashMap::new();
    for id in ordered {
        let inherited = definitions[id]
            .requires_success
            .as_ref()
            .unwrap()
            .iter()
            .filter_map(|p| last.get(p.as_str()))
            .copied()
            .max();
        if let Some(position) = positions.get(id) {
            require(
                inherited.is_none_or(|before| before < *position),
                &format!("execution_order must place successful execution ancestors before {id}"),
            )?;
            last.insert(id, *position);
        } else if let Some(before) = inherited {
            last.insert(id, before);
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum State {
    Pass,
    Fail,
    Ready,
    Unrun(String),
    Pending(String),
    Unresolved(String),
}
impl State {
    fn label(&self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Ready => "not started",
            Self::Unrun(_) => "UNRUN (see its row)",
            Self::Pending(_) => "pending",
            Self::Unresolved(_) => "unresolved",
        }
    }
    pub(super) fn description(&self) -> String {
        match self {
            Self::Pass => "PASS".into(),
            Self::Fail => "FAIL".into(),
            Self::Ready => "selected execution has not started".into(),
            Self::Unrun(reason) | Self::Pending(reason) | Self::Unresolved(reason) => {
                reason.clone()
            }
        }
    }
}

/// Validated receipt states in topological order. Historical candidate validity is checked
/// separately; an adoption becomes current PASS only once its own predecessors are PASS.
pub(super) fn states(
    work: &Work,
    injection: Option<&CompleteDelegatedInjection>,
    context: &ValidationContext<'_>,
) -> Result<BTreeMap<String, State>> {
    let managed = work.managed.as_ref().ok_or("managed definition missing")?;
    let compute_order = || {
        let revision = revision::resolve(work, context.records())?;
        let inventory = revision.as_ref().map_or(&managed.definition.checks, |(_, r)| &r.required);
        order(&managed.definition, inventory.iter().map(|c| c.id.as_str()))
            .map(|ordered| ordered.into_iter().map(str::to_owned).collect())
    };
    let ordered = match injection {
        Some(injection) => context.prerequisite_order(injection, compute_order)?,
        None => std::rc::Rc::new(compute_order()?),
    };
    let checks = work.checks.iter().map(|c| (c.id.as_str(), c)).collect::<HashMap<_, _>>();
    let definitions =
        managed.definition.checks.iter().map(|c| (c.id.as_str(), c)).collect::<HashMap<_, _>>();
    let mut states: BTreeMap<String, State> = BTreeMap::new();
    for id in ordered.iter().map(String::as_str) {
        let check = checks[id];
        let observation =
            injection.map(|i| context.status(&execution::run_id(i, id))).transpose()?.flatten();
        let state = if let Some(receipt) = observation {
            match &receipt.event {
                execution::Event::Finished { exit_code, after, .. } => {
                    // A terminal process with uncertain/changed inputs cannot justify another start.
                    matches_snapshot_with_plan(
                        work,
                        after.as_ref().ok_or("execution final inputs are unknown")?,
                    )?;
                    if *exit_code == Some(0)
                        && matches!(&receipt.event, execution::Event::Finished { error: None, .. })
                    {
                        State::Pass
                    } else {
                        State::Fail
                    }
                }
                execution::Event::NotStarted { error } => {
                    State::Unrun(format!("Spawn did not occur: {error}"))
                }
                _ => {
                    State::Unresolved(format!("execution {} has no confirmed end", receipt.run_id))
                }
            }
        } else if let Some(unavailable) = super::unavailable(work, id) {
            State::Unrun(format!(
                "Preparation unavailable at {} ({}): {}",
                unavailable.field, unavailable.target, unavailable.error
            ))
        } else if check.action == Action::Undetermined {
            State::Unrun(format!("Selection remains undetermined: {}", check.reason))
        } else {
            let mut blocked = Vec::new();
            let mut pending = Vec::new();
            for predecessor in definitions[id].requires_success.as_ref().unwrap() {
                match states.get(predecessor) {
                    Some(State::Pass) => {}
                    Some(State::Ready | State::Pending(_) | State::Unresolved(_)) => {
                        pending.push(format!("{predecessor}: {}", states[predecessor].label()))
                    }
                    Some(state) => blocked.push(format!("{predecessor}: {}", state.label())),
                    None => blocked.push(format!("{predecessor}: explicitly excluded")),
                }
            }
            if !blocked.is_empty() {
                State::Unrun(format!("Successful prerequisite unavailable: {}", blocked.join("; ")))
            } else if !pending.is_empty() {
                State::Pending(format!("Awaiting successful prerequisite: {}", pending.join("; ")))
            } else if matches!(check.action, Action::Adopt { .. }) {
                State::Pass
            } else {
                State::Ready
            }
        };
        states.insert(id.into(), state);
    }
    Ok(states)
}

pub(super) fn allow_start(
    work: &Work,
    injection: &CompleteDelegatedInjection,
    context: &ValidationContext<'_>,
    id: &str,
) -> Result<()> {
    let states = states(work, Some(injection), context)?;
    allow_start_states(work, &states, id)
}

fn allow_start_states(work: &Work, states: &BTreeMap<String, State>, id: &str) -> Result<()> {
    require(
        !states.values().any(|s| matches!(s, State::Unresolved(_))),
        "another execution is unresolved; inspect its original run",
    )?;
    require(
        states.get(id) == Some(&State::Ready),
        &format!(
            "check {id}: {}",
            states.get(id).map(State::description).unwrap_or("not selected".into())
        ),
    )?;
    for prior in work.execution_order.iter().take_while(|prior| prior.as_str() != id) {
        require(
            matches!(states.get(prior), Some(State::Pass | State::Fail | State::Unrun(_))),
            &format!("prior selected check {prior} has not completed or has no justified UNRUN"),
        )?;
    }
    Ok(())
}

pub(super) fn stop_reason(
    injection: &CompleteDelegatedInjection,
    records: &[StoredCanonicalSource],
) -> Result<Option<String>> {
    if input_review::changed(injection, records)? {
        return Ok(Some("New input requires a reviewed change; preserve original results".into()));
    }
    let restriction = crate::services::delegated_restriction_service::active(records, injection)?;
    if !restriction.effects.is_empty() {
        return Ok(Some(format!("Execution restricted by {}", restriction.record_ids.join(", "))));
    }
    Ok(None)
}

pub(super) fn allow_seal(
    work: &Work,
    injection: &CompleteDelegatedInjection,
    context: &ValidationContext<'_>,
) -> Result<()> {
    if !enabled(work) {
        return Ok(());
    }
    let states = states(work, Some(injection), context)?;
    require(
        !states.values().any(|s| matches!(s, State::Unresolved(_))),
        "cannot seal unresolved execution",
    )?;
    if stop_reason(injection, context.records())?.is_some() {
        return Ok(());
    }
    require(
        !states.values().any(|s| *s == State::Ready),
        "independent selected checks remain runnable; result cannot seal progress",
    )
}

/// Current evidence only; this projection is neither reservation nor permission.
pub fn view(
    injection: &CompleteDelegatedInjection,
    records: &[StoredCanonicalSource],
) -> Result<Option<Value>> {
    let context = ValidationContext::new(records);
    let Some(work) = context.plan(injection)? else { return Ok(None) };
    if !enabled(&work) {
        return Ok(None);
    }
    let states = match states(&work, Some(injection), &context) {
        Ok(states) => states,
        Err(error) => {
            return Ok(Some(json!({"definition_version":3,"state":"input-observation-blocked",
            "error":error,"execution_authorized":false,"query_grants_execution":false,
            "execution_authorized_deprecated":"Query does not grant execution; runnable describes selection conditions only"})));
        }
    };
    let stop = stop_reason(injection, records)?;
    let sealed = context.status(&execution::run_id(injection, execution::RESULT_CHECK))?.is_some();
    let reviewed = input_review::require_unchanged(injection, records).is_ok();
    let mut open = !sealed
        && stop.is_none()
        && reviewed
        && !states.values().any(|s| matches!(s, State::Unresolved(_)));
    let mut runnable = HashSet::new();
    for id in &work.execution_order {
        if open && states[id] == State::Ready {
            runnable.insert(id);
        }
        open &= matches!(states[id], State::Pass | State::Fail | State::Unrun(_));
    }
    Ok(Some(
        json!({"definition_version":3,"sealed":sealed,"stop_reason":stop,"execution_authorized":false,"query_grants_execution":false,
        "execution_authorized_deprecated":"Query does not grant execution; runnable describes selection conditions only",
        "runnable_scope":"selection-only; current actor, command paths, live inputs and host permission are rechecked before execution",
        "checks":work.checks.iter().map(|c| json!({"id":c.id,"state":states[&c.id].description(),
            "runnable": runnable.contains(&c.id)})).collect::<Vec<_>>() }),
    ))
}
