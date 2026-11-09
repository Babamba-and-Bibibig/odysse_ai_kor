//! Canonical runtime and role selection for operational token usage.

mod segments;

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use ody_application::ports::canonical_evidence_store::StoredCanonicalSource;
use ody_application::ports::cycle_catalog_reader::{
    CycleCatalogReadError, CycleCatalogReadResult,
};
use ody_application::ports::token_ledger_reader::{
    SessionTokenSnapshotRequest,
};
use ody_application::services::operational_token_usage_service::{
    OperationalSelectedTokenBinding,
    OperationalSelectedTokenPartition, OperationalSelectedTokenScope,
};
use ody_application::services::delegated_lifecycle_service::followup;
use ody_domain::canonical_close::{ReportCloseEvidence, ReportCloseOutcome};
use ody_domain::canonical_cycle::CanonicalStage;
use ody_domain::canonical_delegation::{
    CompleteDelegatedInjection, DelegatedDispatchPhase, DispatchReservation,
    ObservedDelegatedDispatch, RuntimeBoundDispatch,
};
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceKind, PersistedCycleAction,
    ProvenanceRef, Sha256Digest,
};
use ody_domain::operational_token_usage::{OperationalTokenUsageError, OperationalTokenUsageTarget};
use ody_domain::project_history::{CanonicalAnchorV1, Stage9SnapshotV1};

use super::{CycleProjectionDraft, ProjectCycleCatalogReader, hierarchy, integrity, unavailable};

type ChildBindingAuthority = (String, Sha256Digest, String);

/// Exact named publication and provider-neutral targets selected from its canonical cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedOperationalTokenSelection {
    publication_id: String,
    logical_cycle_id: String,
    report_close_anchor: CanonicalAnchorV1,
    observation_cutoff: CanonicalAnchorV1,
    session_requests: Vec<SessionTokenSnapshotRequest>,
    selected_scope: OperationalSelectedTokenScope,
}

impl NamedOperationalTokenSelection {
    /// Returns the exact named publication used to select token targets.
    pub fn publication_id(&self) -> &str { &self.publication_id }
    /// Returns the logical cycle that triggered the named publication.
    pub fn logical_cycle_id(&self) -> &str { &self.logical_cycle_id }
    /// Returns the canonical report-close anchor bound to the publication.
    pub const fn report_close_anchor(&self) -> &CanonicalAnchorV1 {
        &self.report_close_anchor
    }
    /// Returns the canonical head used as this selection's observation cutoff.
    pub const fn observation_cutoff(&self) -> &CanonicalAnchorV1 {
        &self.observation_cutoff
    }
    /// Returns root-session identities for matching this selection to Project History.
    pub fn session_requests(&self) -> &[SessionTokenSnapshotRequest] {
        &self.session_requests
    }
    /// Returns the cycle's selected root and child token targets with their bindings.
    pub const fn selected_scope(&self) -> &OperationalSelectedTokenScope {
        &self.selected_scope
    }
}

/// Canonical targets for a History-selected cycle, independent of report publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CycleOperationalTokenSelection {
    session_requests: Vec<SessionTokenSnapshotRequest>,
    selected_scope: OperationalSelectedTokenScope,
}

impl CycleOperationalTokenSelection {
    /// Root sessions in canonical first-occurrence order.
    pub fn session_requests(&self) -> &[SessionTokenSnapshotRequest] { &self.session_requests }
    /// Exact cycle identity, cutoff and selected root/child bindings.
    pub const fn selected_scope(&self) -> &OperationalSelectedTokenScope { &self.selected_scope }
}

impl ProjectCycleCatalogReader {
    /// Detects an indivisible root turn also attributed to a related cycle.
    pub fn shares_selected_root_turns(
        &self, project_root: &std::path::Path, scope: &OperationalSelectedTokenScope,
        related_cycle_ids: &[&str],
    ) -> CycleCatalogReadResult<bool> {
        let roots = scope.bindings().iter().filter_map(|binding| match binding.target() {
            OperationalTokenUsageTarget::Root { runtime_session_id, runtime_turn_id } =>
                Some((runtime_session_id.as_str(), runtime_turn_id.as_str())),
            _ => None,
        }).collect::<BTreeSet<_>>();
        for &cycle_id in related_cycle_ids {
            let draft = self.read_exact_draft(cycle_id)?;
            self.require_draft_project_root_authority(&draft, project_root)?;
            if draft.snapshot.records().iter().any(|record| {
                let source = record.source();
                matches!(source.role(), CanonicalRole::User | CanonicalRole::Orchestra)
                    && source.runtime().runtime_session_ref().value()
                        .zip(source.runtime().runtime_turn_ref().value())
                        .is_some_and(|key| roots.contains(&key))
            }) { return Ok(true); }
        }
        Ok(false)
    }

    /// Reads canonical targets after validating the connected-project authority.
    pub fn project_cycle_operational_token_selection(
        &self, project_root: &std::path::Path, logical_cycle_id: &str,
        segment: Option<(&ody_domain::project_history::ProjectHistoryLifecycleV1, &ody_domain::project_history::CycleSegmentStateV1)>,
    ) -> CycleCatalogReadResult<(CycleOperationalTokenSelection, Option<segments::SegmentTokenSelection>)> {
        let draft = self.read_exact_draft(logical_cycle_id)?;
        self.require_draft_project_root_authority(&draft, project_root)?;
        let head = draft.snapshot.records().last().ok_or_else(|| integrity("empty token cycle"))?;
        let selection = project_cycle_selection(logical_cycle_id, hierarchy::exact_anchor(&draft, head.order())?, draft.snapshot.records())?;
        let range = segment.map(|(lifecycle, segment)| self.project_segment_operational_token_selection(
            &draft, lifecycle, segment, selection.selected_scope())).transpose()?;
        Ok((selection, range))
    }

    /// Projects one exact named Project History publication without reading provider token files.
    /// The current canonical head bounds selection; task completion does not gate usage.
    pub fn project_named_operational_token_selection(
        &self,
        publication: &Stage9SnapshotV1,
    ) -> CycleCatalogReadResult<NamedOperationalTokenSelection> {
        let logical_cycle_id = publication.triggering_cycle_id();
        let draft = self.read_exact_draft(logical_cycle_id)?;
        validate_named_publication(&draft, publication)?;
        let head = draft
            .snapshot
            .records()
            .last()
            .ok_or_else(|| integrity("named publication cycle has no canonical head"))?;
        let observation_cutoff = hierarchy::exact_anchor(&draft, head.order())?;
        project_named_selection(
            publication.publication_id(),
            logical_cycle_id,
            publication.report_close_anchor().clone(),
            observation_cutoff,
            draft.snapshot.records(),
        )
    }


}

fn validate_named_publication(
    draft: &CycleProjectionDraft,
    publication: &Stage9SnapshotV1,
) -> CycleCatalogReadResult<()> {
    let report_records = draft
        .snapshot
        .records()
        .iter()
        .filter(|record| record.source().kind() == CanonicalSourceKind::ReportClose
            && record.source().record_id() == publication.report_close_anchor().record_id())
        .collect::<Vec<_>>();
    let [report_record] = report_records.as_slice() else {
        return Err(integrity(
            "named publication cycle must contain exactly one canonical ReportClose",
        ));
    };
    let source = report_record.source();
    if source.cycle_id() != publication.triggering_cycle_id()
        || source.stage() != CanonicalStage::ReportClose
        || source.role() != CanonicalRole::Orchestra
        || report_record.order().get() != publication.report_close_anchor().cycle_order()
        || source.record_id() != publication.report_close_anchor().record_id()
        || hierarchy::exact_anchor(draft, report_record.order())?
            != *publication.report_close_anchor()
    {
        return Err(integrity(
            "named publication differs from its canonical ReportClose identity",
        ));
    }
    let report = ReportCloseEvidence::decode(source.payload())
        .map_err(|error| integrity(format!("named publication ReportClose cannot decode: {error}")))?;
    let binding = report
        .publication()
        .ok_or_else(|| integrity("named publication ReportClose lacks a publication binding"))?;
    if report.cycle_id() != publication.triggering_cycle_id()
        || report.outcome() != ReportCloseOutcome::Prepared
        || binding.publication_id() != publication.publication_id()
        || binding.input_snapshot_hash() != publication.input_snapshot_hash()
        || binding.artifact_set_hash() != publication.artifact_set().aggregate_digest()
        || binding.asset_version() != publication.artifact_set().asset_version()
    {
        return Err(integrity(
            "named publication differs from its canonical ReportClose binding",
        ));
    }
    Ok(())
}

fn project_named_selection(
    publication_id: &str,
    logical_cycle_id: &str,
    report_close_anchor: CanonicalAnchorV1,
    observation_cutoff: CanonicalAnchorV1,
    records: &[StoredCanonicalSource],
) -> CycleCatalogReadResult<NamedOperationalTokenSelection> {
    if publication_id.trim().is_empty()
        || publication_id.contains('\0')
        || logical_cycle_id.trim().is_empty()
        || logical_cycle_id.contains('\0')
        || report_close_anchor.cycle_order() > observation_cutoff.cycle_order()
    {
        return Err(integrity("named operational-token publication context is invalid"));
    }
    let cutoff_index = exact_context_record_index(records, &observation_cutoff, "observation")?;
    let report_index = exact_context_record_index(records, &report_close_anchor, "ReportClose")?;
    if report_index > cutoff_index {
        return Err(integrity(
            "named ReportClose appears after the operational-token observation cutoff",
        ));
    }
    let selection = project_cycle_selection(logical_cycle_id, observation_cutoff.clone(), records)?;
    Ok(NamedOperationalTokenSelection {
        publication_id: publication_id.to_owned(), logical_cycle_id: logical_cycle_id.to_owned(),
        report_close_anchor, observation_cutoff,
        session_requests: selection.session_requests, selected_scope: selection.selected_scope,
    })
}

fn project_cycle_selection(
    logical_cycle_id: &str, observation_cutoff: CanonicalAnchorV1,
    records: &[StoredCanonicalSource],
) -> CycleCatalogReadResult<CycleOperationalTokenSelection> {
    let cutoff_index = exact_context_record_index(records, &observation_cutoff, "observation")?;
    let prefix = &records[..=cutoff_index];
    if prefix
        .iter()
        .any(|record| record.source().cycle_id() != logical_cycle_id)
    {
        return Err(integrity(
            "named operational-token prefix contains another logical cycle",
        ));
    }

    let mut root_keys = BTreeSet::new();
    let mut root_sessions = BTreeSet::new();
    let mut session_requests = Vec::new();
    let mut orchestra_logical_agents = BTreeSet::new();
    let mut bindings = Vec::new();
    // Public binding equality cannot erase distinct durable dispatch authority.
    let mut child_authorities = Vec::new();
    for (position, record) in prefix.iter().enumerate() {
        if let Some((runtime_session_id, runtime_turn_id)) =
            exact_named_root(record, &mut orchestra_logical_agents)?
        {
            let key = (runtime_session_id.to_owned(), runtime_turn_id.to_owned());
            if root_keys.insert(key.clone()) {
                let target = OperationalTokenUsageTarget::root(&key.0, &key.1)
                    .map_err(scope_error)?;
                bindings.push(
                    OperationalSelectedTokenBinding::new(
                        target,
                        OperationalSelectedTokenPartition::Orchestra,
                        None,
                    )
                    .map_err(|reason| {
                        integrity(format!(
                            "canonical root token binding is invalid: {}",
                            reason.code()
                        ))
                    })?,
                );
            }
            if root_sessions.insert(runtime_session_id.to_owned()) {
                session_requests.push(
                    SessionTokenSnapshotRequest::new(runtime_session_id)
                        .map_err(scope_error)?,
                );
            }
        }

        let bound = if record.source().kind() == CanonicalSourceKind::RuntimeIdentityBinding {
            Some(reconstruct_stored_binding(prefix, position)?)
        } else if matches!(
            record.action(),
            Some(PersistedCycleAction::DelegatedRuntimeStart(_))
        ) {
            Some(reconstruct_early_start_binding(prefix, position)?)
        } else {
            None
        };
        let Some(bound) = bound else { continue };
        let injection = bound.reservation().injection();
        let target = OperationalTokenUsageTarget::child(
            bound.runtime_session_id(),
            bound.runtime_agent_id(),
            bound.child_runtime_turn_id(),
            injection.logical_agent_id(),
        )
        .map_err(scope_error)?;
        let binding = OperationalSelectedTokenBinding::new(
            target,
            OperationalSelectedTokenPartition::Role(injection.target_role()),
            Some(injection.expected_runtime_turn_id().to_owned()),
        )
        .map_err(|reason| {
            integrity(format!(
                "canonical child token binding is invalid: {}",
                reason.code()
            ))
        })?;
        let injection_record_id = bound.reservation().injection_record_id();
        let authority = (
            injection_record_id.to_owned(),
            bound.reservation().injection_hash(),
            bound.binding_record_id().to_owned(),
        );
        reconcile_child_binding(&mut child_authorities, &mut bindings, binding, authority)?;
    }
    for execution in followup::observed(prefix).map_err(|e| integrity(e.to_string()))? {
        let Some(result) = execution.returned() else { continue };
        let pre = execution.pre().ok_or_else(|| integrity("followup return lacks its actual call"))?;
        let bound = result.bound();
        let reservation = bound.reservation();
        let injection = reservation.injection();
        let target = OperationalTokenUsageTarget::child(
            bound.runtime_session_id(), bound.runtime_agent_id(),
            result.child_runtime_turn_id(), injection.logical_agent_id(),
        ).map_err(scope_error)?;
        let binding = OperationalSelectedTokenBinding::new(
            target, OperationalSelectedTokenPartition::Role(injection.target_role()),
            pre.runtime().runtime_turn_ref().value().map(str::to_owned),
        ).map_err(|reason| integrity(format!("followup token binding is invalid: {}", reason.code())))?;
        reconcile_child_binding(&mut child_authorities, &mut bindings, binding, (
            reservation.injection_record_id().to_owned(), reservation.injection_hash(),
            pre.record_id().to_owned(),
        ))?;
    }
    if orchestra_logical_agents.len() != 1 {
        return Err(integrity(
            "named operational-token prefix must identify exactly one Orchestra root",
        ));
    }
    let selected_scope = OperationalSelectedTokenScope::new(
        logical_cycle_id,
        observation_cutoff.clone(),
        bindings,
    )
    .map_err(|reason| {
        integrity(format!(
            "named operational-token scope is invalid: {}",
            reason.code()
        ))
    })?;
    Ok(CycleOperationalTokenSelection { session_requests,
        selected_scope:selected_scope.with_canonical_context(prefix) })
}

fn reconcile_child_binding(
    child_authorities: &mut Vec<(OperationalSelectedTokenBinding, ChildBindingAuthority)>,
    bindings: &mut Vec<OperationalSelectedTokenBinding>,
    binding: OperationalSelectedTokenBinding,
    authority: ChildBindingAuthority,
) -> CycleCatalogReadResult<()> {
    if let Some((existing, existing_authority)) = child_authorities
        .iter()
        .find(|(existing, _)| same_runtime_target(existing.target(), binding.target()))
    {
        if existing != &binding || existing_authority != &authority {
            return Err(integrity(
                "one canonical child runtime target has conflicting child authorities",
            ));
        }
        return Ok(());
    }
    child_authorities.push((binding.clone(), authority));
    bindings.push(binding);
    Ok(())
}

fn same_runtime_target(
    left: &OperationalTokenUsageTarget,
    right: &OperationalTokenUsageTarget,
) -> bool {
    match (left, right) {
        (
            OperationalTokenUsageTarget::Root {
                runtime_session_id: left_session,
                runtime_turn_id: left_turn,
            },
            OperationalTokenUsageTarget::Root {
                runtime_session_id: right_session,
                runtime_turn_id: right_turn,
            },
        ) => left_session == right_session && left_turn == right_turn,
        (
            OperationalTokenUsageTarget::Child {
                runtime_agent_id: left_agent,
                child_runtime_turn_id: left_turn,
                ..
            },
            OperationalTokenUsageTarget::Child {
                runtime_agent_id: right_agent,
                child_runtime_turn_id: right_turn,
                ..
            },
        ) => left_agent == right_agent && left_turn == right_turn,
        _ => false,
    }
}

fn exact_context_record_index(
    records: &[StoredCanonicalSource],
    anchor: &CanonicalAnchorV1,
    label: &'static str,
) -> CycleCatalogReadResult<usize> {
    let index = usize::try_from(anchor.cycle_order().saturating_sub(1))
        .map_err(|_| integrity(format!("named {label} order exceeds usize")))?;
    records
        .get(index)
        .filter(|record| {
            record.order().get() == anchor.cycle_order()
                && record.source().record_id() == anchor.record_id()
                && record.source().envelope_hash() == anchor.envelope_hash()
                && record.after_state().digest() == anchor.after_state_hash()
        })
        .ok_or_else(|| integrity(format!("named {label} anchor is absent")))?;
    Ok(index)
}

fn exact_named_root<'a>(
    record: &'a StoredCanonicalSource,
    orchestra_logical_agents: &mut BTreeSet<String>,
) -> CycleCatalogReadResult<Option<(&'a str, &'a str)>> {
    let source = record.source();
    if !matches!(source.role(), CanonicalRole::User | CanonicalRole::Orchestra) {
        return Ok(None);
    }
    let runtime = source.runtime();
    let (Some(runtime_session_id), Some(runtime_turn_id)) = (
        runtime.runtime_session_ref().value(),
        runtime.runtime_turn_ref().value(),
    ) else {
        return Err(integrity("canonical root token provenance is incomplete"));
    };
    let valid = match source.role() {
        CanonicalRole::User => {
            runtime.logical_agent_id().value() == Some("xavi-user")
                && matches!(runtime.runtime_agent_id(), ProvenanceRef::NotApplicable)
        }
        CanonicalRole::Orchestra => {
            if let Some(logical_agent) = runtime.logical_agent_id().value() {
                orchestra_logical_agents.insert(logical_agent.to_owned());
            }
            !matches!(runtime.logical_agent_id(), ProvenanceRef::NotApplicable)
                && matches!(runtime.runtime_agent_id(), ProvenanceRef::Unavailable)
        }
        _ => false,
    };
    if !valid || !matches!(runtime.parent_logical_agent_id(), ProvenanceRef::NotApplicable) {
        return Err(integrity("canonical root token provenance authority is invalid"));
    }
    Ok(Some((runtime_session_id, runtime_turn_id)))
}

fn reconstruct_stored_binding(
    records: &[StoredCanonicalSource],
    binding_position: usize,
) -> CycleCatalogReadResult<RuntimeBoundDispatch> {
    let binding = &records[binding_position];
    let [injection_id, post_id] = binding.source().related_source_record_ids() else {
        return Err(integrity(
            "runtime binding must directly reference injection and Post",
        ));
    };
    let (injection_position, injection_record) = exact_prior_record(records, binding_position, injection_id)?;
    let (post_position, post_record) = exact_prior_record(records, binding_position, post_id)?;
    let [pre_id] = post_record.source().related_source_record_ids() else {
        return Err(integrity("selected Post must directly reference one Pre"));
    };
    let (pre_position, pre_record) = exact_prior_record(records, post_position, pre_id)?;
    if !(injection_position < pre_position
        && pre_position < post_position
        && post_position < binding_position)
    {
        return Err(integrity("injection, Pre, Post, and binding order is invalid"));
    }
    if records[..binding_position].iter().any(|candidate| {
        matches!(
            candidate.action(),
            Some(PersistedCycleAction::DelegatedRuntimeStart(_))
        ) && candidate.source().related_source_record_ids()
            == [injection_id.to_owned(), pre_id.to_owned()]
    }) {
        return Err(integrity(
            "stored binding duplicates an earlier runtime Start binding",
        ));
    }
    let (injection, observed) = reconstruct_pre(injection_record, pre_record, &records[..pre_position])?;
    let post_boundary = dispatch_boundary(post_record, DelegatedDispatchPhase::PostToolUse)?;
    let pending = observed
        .correlate_post_tool_use(post_record.source().record_id(), post_boundary)
        .map_err(|error| integrity(format!("selected Post cannot correlate: {error}")))?;
    let bound = RuntimeBoundDispatch::decode(&pending, binding.source().payload())
        .map_err(|error| integrity(format!("runtime binding cannot decode: {error}")))?;
    validate_post_source(post_record, &bound)?;
    validate_binding_source(binding, &bound)?;
    ody_application::services::runtime_recovery_service::validate_binding(&bound, &records[..binding_position])
        .map_err(|error| integrity(format!("recovered token binding lacks exact original proof: {error}")))?;
    validate_common_lineage(&injection, injection_record, pre_record, post_record)?;
    Ok(bound)
}

fn reconstruct_early_start_binding(
    records: &[StoredCanonicalSource],
    start_position: usize,
) -> CycleCatalogReadResult<RuntimeBoundDispatch> {
    let start = &records[start_position];
    let Some(PersistedCycleAction::DelegatedRuntimeStart(action)) = start.action() else {
        return Err(integrity("runtime Start lacks its typed action"));
    };
    let [injection_id, pre_id] = start.source().related_source_record_ids() else {
        return Err(integrity("runtime Start must directly reference injection and Pre"));
    };
    let (injection_position, injection_record) = exact_prior_record(records, start_position, injection_id)?;
    let (pre_position, pre_record) = exact_prior_record(records, start_position, pre_id)?;
    let posts = records
        .iter()
        .enumerate()
        .skip(start_position + 1)
        .filter(|(_, candidate)| {
            matches!(
                candidate.action(),
                Some(PersistedCycleAction::DelegatedDispatch(dispatch))
                    if dispatch.boundary().phase() == DelegatedDispatchPhase::PostToolUse
            ) && candidate.source().related_source_record_ids() == [pre_id.to_owned()]
        })
        .collect::<Vec<_>>();
    let [(post_position, post_record)] = posts.as_slice() else {
        return Err(integrity(
            "runtime Start must have exactly one later correlated Post",
        ));
    };
    if !(injection_position < pre_position
        && pre_position < start_position
        && start_position < *post_position)
    {
        return Err(integrity("early runtime Start ordering is invalid"));
    }
    if records.iter().any(|candidate| {
        candidate.source().kind() == CanonicalSourceKind::RuntimeIdentityBinding
            && candidate.source().related_source_record_ids()
                == [injection_id.to_owned(), post_record.source().record_id().to_owned()]
    }) {
        return Err(integrity(
            "early runtime Start has a duplicate stored binding",
        ));
    }
    let (injection, observed) = reconstruct_pre(injection_record, pre_record, &records[..pre_position])?;
    let started = observed
        .observe_runtime_start(start.source().record_id(), action.boundary().clone())
        .map_err(|error| integrity(format!("runtime Start cannot correlate: {error}")))?;
    validate_runtime_start_source(start, &started)?;
    let post_boundary = dispatch_boundary(post_record, DelegatedDispatchPhase::PostToolUse)?;
    let bound = started
        .correlate_post_tool_use(post_record.source().record_id(), post_boundary)
        .map_err(|error| integrity(format!("early Start Post cannot correlate: {error}")))?;
    validate_post_source(post_record, &bound)?;
    validate_common_lineage(&injection, injection_record, pre_record, post_record)?;
    Ok(bound)
}

fn reconstruct_pre(
    injection_record: &StoredCanonicalSource,
    pre_record: &StoredCanonicalSource,
    prior: &[StoredCanonicalSource],
) -> CycleCatalogReadResult<(CompleteDelegatedInjection, ObservedDelegatedDispatch)> {
    ody_application::services::delegated_lifecycle_service::initial_review::validate_pre_authority(pre_record.source(), prior, true)
        .map_err(|error| integrity(error.to_string()))?;
    let injection = CompleteDelegatedInjection::decode(injection_record.source().payload())
        .map_err(|error| integrity(format!("delegated injection cannot decode: {error}")))?;
    validate_injection_source(injection_record, &injection)?;
    let reservation = DispatchReservation::new(
        injection.clone(),
        injection_record.source().record_id(),
    )
    .map_err(|error| integrity(format!("delegated reservation is invalid: {error}")))?;
    let pre_boundary = dispatch_boundary(pre_record, DelegatedDispatchPhase::PreToolUse)?;
    let observed = reservation
        .observe_pre_tool_use(pre_record.source().record_id(), pre_boundary)
        .map_err(|error| integrity(format!("selected Pre cannot correlate: {error}")))?;
    validate_pre_source(pre_record, &observed)?;
    Ok((injection, observed))
}

fn dispatch_boundary(
    record: &StoredCanonicalSource,
    expected: DelegatedDispatchPhase,
) -> CycleCatalogReadResult<ody_domain::canonical_delegation::DelegatedDispatchBoundary> {
    let Some(PersistedCycleAction::DelegatedDispatch(action)) = record.action() else {
        return Err(integrity("selected dispatch record lacks its typed action"));
    };
    if action.boundary().phase() != expected {
        return Err(integrity("selected dispatch phase differs from its lineage position"));
    }
    Ok(action.boundary().clone())
}

fn exact_prior_record<'a>(
    records: &'a [StoredCanonicalSource],
    before: usize,
    record_id: &str,
) -> CycleCatalogReadResult<(usize, &'a StoredCanonicalSource)> {
    let matches = records[..before]
        .iter()
        .enumerate()
        .filter(|(_, record)| record.source().record_id() == record_id)
        .collect::<Vec<_>>();
    let [(position, record)] = matches.as_slice() else {
        return Err(integrity(
            "canonical child lineage reference is missing or duplicated",
        ));
    };
    Ok((*position, *record))
}

fn validate_common_lineage(
    injection: &CompleteDelegatedInjection,
    injection_record: &StoredCanonicalSource,
    pre_record: &StoredCanonicalSource,
    post_record: &StoredCanonicalSource,
) -> CycleCatalogReadResult<()> {
    let same_stage = [injection_record, pre_record, post_record]
        .into_iter()
        .all(|record| {
            record.source().cycle_id() == injection.cycle_id()
                && record.source().stage() == injection.attempt().stage()
        });
    if !same_stage
        || pre_record.source().related_source_record_ids().first().map(String::as_str)
            != Some(injection_record.source().record_id())
        || post_record.source().related_source_record_ids()
            != [pre_record.source().record_id().to_owned()]
    {
        return Err(integrity(
            "delegated injection, Pre, and Post lineage differs from canonical identity",
        ));
    }
    Ok(())
}

fn validate_injection_source(
    record: &StoredCanonicalSource,
    injection: &CompleteDelegatedInjection,
) -> CycleCatalogReadResult<()> {
    let source = record.source();
    let runtime = source.runtime();
    if source.cycle_id() != injection.cycle_id()
        || source.stage() != injection.attempt().stage()
        || source.stage().number() < CanonicalStage::ImplementationPlanning.number()
        || source.stage().number() > CanonicalStage::ReportClose.number()
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::InjectionBundle
        || source.payload() != injection.encode()
        || ody_application::services::delegated_lifecycle_service::initial_review::revision_refs(source, injection).is_err()
        || runtime.runtime_session_ref().value() != Some(injection.expected_runtime_session_id())
        || runtime.runtime_turn_ref().value() != Some(injection.expected_runtime_turn_id())
        || runtime.logical_agent_id().value() != Some(injection.expected_logical_parent_id())
        || !matches!(runtime.runtime_agent_id(), ProvenanceRef::Unavailable)
        || !matches!(runtime.parent_logical_agent_id(), ProvenanceRef::NotApplicable)
    {
        return Err(integrity(
            "delegated injection source identity or authority is invalid",
        ));
    }
    Ok(())
}

fn validate_pre_source(
    record: &StoredCanonicalSource,
    observed: &ObservedDelegatedDispatch,
) -> CycleCatalogReadResult<()> {
    let injection = observed.reservation().injection();
    let boundary = observed.boundary();
    let source = record.source();
    let runtime = source.runtime();
    if source.record_id() != observed.pre_record_id()
        || source.cycle_id() != injection.cycle_id()
        || source.stage() != injection.attempt().stage()
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::RuntimeBoundary
        || source.payload_hash() != boundary.raw_payload_hash()
        || runtime.runtime_session_ref().value()
            != Some(boundary.correlation().runtime_session_id())
        || runtime.runtime_turn_ref().value()
            != Some(boundary.correlation().parent_runtime_turn_id())
        || runtime.logical_agent_id().value() != Some(injection.expected_logical_parent_id())
        || !matches!(runtime.runtime_agent_id(), ProvenanceRef::Unavailable)
        || !matches!(runtime.parent_logical_agent_id(), ProvenanceRef::NotApplicable)
        || !matches!(source.related_source_record_ids().len(), 1 | 2)
        || source.related_source_record_ids().first().map(String::as_str)
            != Some(observed.reservation().injection_record_id())
    {
        return Err(integrity("selected Pre source identity or lineage is invalid"));
    }
    Ok(())
}

fn validate_post_source(
    record: &StoredCanonicalSource,
    bound: &RuntimeBoundDispatch,
) -> CycleCatalogReadResult<()> {
    let pending = bound.pending_dispatch();
    let injection = bound.reservation().injection();
    let boundary = pending.post_boundary();
    let source = record.source();
    let runtime = source.runtime();
    if source.record_id() != pending.post_record_id()
        || source.cycle_id() != injection.cycle_id()
        || source.stage() != injection.attempt().stage()
        || source.role() != CanonicalRole::Orchestra
        || source.kind() != CanonicalSourceKind::RuntimeBoundary
        || source.payload_hash() != boundary.raw_payload_hash()
        || runtime.runtime_session_ref().value()
            != Some(boundary.correlation().runtime_session_id())
        || runtime.runtime_turn_ref().value()
            != Some(boundary.correlation().parent_runtime_turn_id())
        || runtime.logical_agent_id().value() != Some(injection.expected_logical_parent_id())
        || !matches!(runtime.runtime_agent_id(), ProvenanceRef::Unavailable)
        || !matches!(runtime.parent_logical_agent_id(), ProvenanceRef::NotApplicable)
        || source.related_source_record_ids() != [pending.pre_record_id().to_owned()]
    {
        return Err(integrity("selected Post source identity or lineage is invalid"));
    }
    Ok(())
}

fn validate_binding_source(
    record: &StoredCanonicalSource,
    bound: &RuntimeBoundDispatch,
) -> CycleCatalogReadResult<()> {
    let injection = bound.reservation().injection();
    let source = record.source();
    let runtime = source.runtime();
    if source.record_id() != bound.binding_record_id()
        || source.cycle_id() != injection.cycle_id()
        || source.stage() != injection.attempt().stage()
        || source.role() != injection.target_role()
        || source.kind() != CanonicalSourceKind::RuntimeIdentityBinding
        || source.payload() != bound.encode()
        || runtime.runtime_session_ref().value() != Some(bound.runtime_session_id())
        || runtime.runtime_turn_ref().value() != Some(bound.child_runtime_turn_id())
        || runtime.logical_agent_id().value() != Some(injection.logical_agent_id())
        || runtime.runtime_agent_id().value() != Some(bound.runtime_agent_id())
        || runtime.parent_logical_agent_id().value()
            != Some(injection.expected_logical_parent_id())
        || source.related_source_record_ids()
            != [
                bound.reservation().injection_record_id().to_owned(),
                bound.pending_dispatch().post_record_id().to_owned(),
            ]
    {
        return Err(integrity("runtime binding source identity or lineage is invalid"));
    }
    Ok(())
}

fn validate_runtime_start_source(
    record: &StoredCanonicalSource,
    started: &ody_domain::canonical_delegation::ObservedRuntimeStart,
) -> CycleCatalogReadResult<()> {
    let observed = started.observed_dispatch();
    let injection = observed.reservation().injection();
    let boundary = started.boundary();
    let source = record.source();
    let runtime = source.runtime();
    if source.record_id() != started.start_record_id()
        || source.cycle_id() != injection.cycle_id()
        || source.stage() != injection.attempt().stage()
        || source.role() != injection.target_role()
        || source.kind() != CanonicalSourceKind::RuntimeBoundary
        || source.payload_hash() != boundary.raw_payload_hash()
        || runtime.runtime_session_ref().value() != Some(boundary.runtime_session_id())
        || runtime.runtime_turn_ref().value() != Some(boundary.child_runtime_turn_id())
        || runtime.logical_agent_id().value() != Some(injection.logical_agent_id())
        || runtime.runtime_agent_id().value() != Some(boundary.runtime_agent_id())
        || runtime.parent_logical_agent_id().value()
            != Some(injection.expected_logical_parent_id())
        || source.related_source_record_ids()
            != [
                observed.reservation().injection_record_id().to_owned(),
                observed.pre_record_id().to_owned(),
            ]
    {
        return Err(integrity("runtime Start source identity or lineage is invalid"));
    }
    Ok(())
}

fn scope_error(error: OperationalTokenUsageError) -> CycleCatalogReadError {
    let code = match error {
        OperationalTokenUsageError::ArithmeticOverflow => "arithmetic-overflow",
        _ => "invalid-usage",
    };
    integrity(format!("canonical token attribution scope is invalid: {code}"))
}
