//! History-bounded operational selection; indivisible cross-boundary turns stay unavailable.

use super::*;
use ody_application::ports::token_ledger_reader::{SelectedTokenDiscoveryItem, SegmentTokenRange};
use ody_domain::project_history::{CycleSegmentStateV1, ProjectHistoryLifecycleV1};

/// Existing History interval and its independently readable token windows.
pub(super) type SegmentTokenSelection = (CanonicalAnchorV1, CanonicalAnchorV1,
    Option<OperationalSelectedTokenScope>, Option<Vec<(SelectedTokenDiscoveryItem, SegmentTokenRange)>>);

impl ProjectCycleCatalogReader {
    /// Selects pending children at the exact pre-handoff canonical head without reading rollout data.
    pub fn pending_segment_token_targets(
        &self, project_root: &std::path::Path, cycle_id: &str,
        head_order: u64, head_hash: Sha256Digest,
    ) -> CycleCatalogReadResult<(CanonicalAnchorV1, Vec<SelectedTokenDiscoveryItem>)> {
        let draft = self.read_exact_draft(cycle_id)?;
        self.require_draft_project_root_authority(&draft, project_root)?;
        let head = draft.snapshot.records().last().ok_or_else(|| integrity("empty token cycle"))?;
        if head.order().get() != head_order || head.source().envelope_hash() != head_hash {
            return Err(unavailable("token boundary canonical head changed"));
        }
        let anchor = hierarchy::exact_anchor(&draft, head.order())?;
        let selection = project_cycle_selection(cycle_id, anchor.clone(), draft.snapshot.records())?;
        let items = selection.selected_scope().bindings().iter().filter(|binding| {
            matches!(binding.target(), OperationalTokenUsageTarget::Child { .. })
                && child_pending_at(&target_observations(draft.snapshot.records(), binding), head_order)
        }).map(|binding| binding.discovery_item().clone()).collect();
        Ok((anchor, items))
    }
    /// Selects complete runtime targets inside exact History anchors at the caller's cycle cutoff.
    /// `None` means the stored turn boundaries cannot prove an exact segment partition.
    pub(super) fn project_segment_operational_token_selection(
        &self,
        draft: &CycleProjectionDraft,
        lifecycle: &ProjectHistoryLifecycleV1,
        segment: &CycleSegmentStateV1,
        cycle: &OperationalSelectedTokenScope,
    ) -> CycleCatalogReadResult<SegmentTokenSelection> {
        use super::super::hierarchy::assembly::{
            continuation_cutoff, incoming_continuation, stored_anchor,
        };
        let head =
            draft.snapshot.records().last().ok_or_else(|| integrity("empty segment cycle"))?;
        if cycle.logical_cycle_id() != segment.logical_cycle_id()
            || hierarchy::exact_anchor(&draft, head.order())? != *cycle.cutoff()
        {
            return Err(unavailable("segment source changed after cycle selection"));
        }
        let state = lifecycle.state();
        let entry = state
            .segment_entry_anchors()
            .iter()
            .find(|entry| entry.segment_id() == segment.segment_id())
            .ok_or_else(|| integrity("segment entry is absent"))?;
        let start = stored_anchor(entry)?;
        if entry.logical_cycle_id() != segment.logical_cycle_id()
            || hierarchy::exact_anchor(
                &draft,
                NonZeroU64::new(start.cycle_order())
                    .ok_or_else(|| integrity("zero segment entry"))?,
            )? != start
        {
            return Err(integrity("segment entry differs from canonical evidence"));
        }
        let incoming = incoming_continuation(
            state.segments(),
            state.segment_entry_anchors(),
            lifecycle.continuations(),
            segment,
            &draft,
        )?;
        let next = state.segments().iter().find(|next| {
            next.logical_cycle_id() == segment.logical_cycle_id()
                && segment.cycle_segment_sequence().checked_add(1)
                    == Some(next.cycle_segment_sequence())
        });
        let mut outgoing = None;
        let end = if let Some(next) = next {
            let (order, continuation) = continuation_cutoff(
                lifecycle.continuations(),
                segment,
                next,
                state.segment_entry_anchors(),
                &draft,
            )?;
            outgoing = Some((continuation.source_exit_anchor().clone(),
                continuation.destination_entry_anchor().clone()));
            hierarchy::exact_anchor(&draft, order)?
        } else {
            cycle.cutoff().clone()
        };
        if end.cycle_order() < start.cycle_order() {
            return Err(integrity("segment bounds are reversed"));
        }
        let scope = segment_token_scope(
            draft.snapshot.records(),
            segment.runtime_session_id(),
            &start,
            &end,
            cycle,
        );
        let incoming = incoming.map(|continuation| (
            continuation.source_exit_anchor().clone(), continuation.destination_entry_anchor().clone()));
        if let Some((exit, _)) = incoming.as_ref().filter(|_| scope.is_none()) {
            if hierarchy::exact_anchor(&draft, NonZeroU64::new(exit.cycle_order())
                .ok_or_else(|| integrity("zero incoming token boundary"))?)? != *exit {
                return Err(integrity("incoming token boundary differs from canonical evidence"));
            }
        }
        let windows = scope.is_none().then(|| segment_token_windows(draft.snapshot.records(),
            segment.runtime_session_id(), &start, &end, cycle, incoming, outgoing)).flatten();
        Ok((start, end, scope, windows))
    }
}

pub(super) fn segment_token_scope(
    records: &[StoredCanonicalSource],
    session_id: &str,
    start: &CanonicalAnchorV1,
    end: &CanonicalAnchorV1,
    cycle: &OperationalSelectedTokenScope,
) -> Option<OperationalSelectedTokenScope> {
    let mut bindings = Vec::new();
    for binding in cycle.bindings() {
        let session = match binding.target() {
            OperationalTokenUsageTarget::Root { runtime_session_id, .. } => runtime_session_id,
            OperationalTokenUsageTarget::Child { root_runtime_session_id, .. } => {
                root_runtime_session_id
            }
        };
        let observations = target_observations(records, binding);
        if matches!(binding.target(), OperationalTokenUsageTarget::Child { .. }) {
            // A later provider completion cannot locate usage at an earlier History boundary.
            if child_pending_at(&observations, start.cycle_order() - 1)
                || (end.cycle_order() < cycle.cutoff().cycle_order()
                    && child_pending_at(&observations, end.cycle_order()))
            {
                return None;
            }
        }
        let inside = observations.iter().any(|record| {
            (start.cycle_order()..=end.cycle_order()).contains(&record.order().get())
        });
        let owned = session == session_id;
        let contained = !observations.is_empty()
            && observations.iter().all(|record| {
                (start.cycle_order()..=end.cycle_order()).contains(&record.order().get())
            });
        if (inside && (!owned || !contained)) || (owned && observations.is_empty()) {
            return None;
        }
        if inside { bindings.push(binding.clone()); }
    }
    OperationalSelectedTokenScope::new(cycle.logical_cycle_id(), cycle.cutoff().clone(), bindings)
        .ok().map(|scope| scope.with_canonical_context(records))
}

fn child_pending_at(observations: &[&StoredCanonicalSource], order: u64) -> bool {
    observations.iter().any(|record| record.order().get() <= order)
        && !observations.iter().any(|record| {
            record.order().get() <= order
                && (followup::is_return(record)
                    || matches!(record.action(), Some(PersistedCycleAction::DelegatedEarlyStop(_))))
        })
}

fn target_observations<'a>(
    records: &'a [StoredCanonicalSource], binding: &OperationalSelectedTokenBinding,
) -> Vec<&'a StoredCanonicalSource> {
    records
            .iter()
            .filter(|record| {
                let runtime = record.source().runtime();
                match binding.target() {
                    OperationalTokenUsageTarget::Root { runtime_session_id, runtime_turn_id } => {
                        matches!(
                            record.source().role(),
                            CanonicalRole::User | CanonicalRole::Orchestra
                        ) && runtime.runtime_session_ref().value()
                            == Some(runtime_session_id.as_str())
                            && runtime.runtime_turn_ref().value() == Some(runtime_turn_id.as_str())
                    }
                    OperationalTokenUsageTarget::Child {
                        runtime_agent_id,
                        child_runtime_turn_id,
                        ..
                    } => {
                        runtime.runtime_agent_id().value() == Some(runtime_agent_id.as_str())
                            && runtime.runtime_turn_ref().value()
                                == Some(child_runtime_turn_id.as_str())
                    }
                }
            })
            .collect()
}

pub(super) fn segment_token_windows(
    records: &[StoredCanonicalSource], session: &str, start: &CanonicalAnchorV1,
    end: &CanonicalAnchorV1, cycle: &OperationalSelectedTokenScope,
    incoming: Option<(CanonicalAnchorV1, CanonicalAnchorV1)>,
    outgoing: Option<(CanonicalAnchorV1, CanonicalAnchorV1)>,
) -> Option<Vec<(SelectedTokenDiscoveryItem, SegmentTokenRange)>> {
    let mut windows = Vec::new();
    for binding in cycle.bindings() {
        let observations = target_observations(records, binding);
        let inside = observations.iter().any(|record| (start.cycle_order()..=end.cycle_order())
            .contains(&record.order().get()));
        if matches!(binding.target(), OperationalTokenUsageTarget::Child { .. }) {
            let begins_before = child_pending_at(&observations, start.cycle_order() - 1);
            let ends_after = outgoing.is_some() && child_pending_at(&observations, end.cycle_order());
            if begins_before || ends_after {
                windows.push((binding.discovery_item().clone(), SegmentTokenRange::Child {
                    start: if begins_before { Some(incoming.clone()?) } else { None },
                    end: if ends_after { Some(outgoing.clone()?) } else { None },
                }));
                continue;
            }
        }
        let owned = match binding.target() {
            OperationalTokenUsageTarget::Root { runtime_session_id, .. } => runtime_session_id == session,
            OperationalTokenUsageTarget::Child { root_runtime_session_id, .. } => root_runtime_session_id == session,
        };
        if (owned && observations.is_empty()) || (inside && (!owned || observations.iter().any(|record|
            !(start.cycle_order()..=end.cycle_order()).contains(&record.order().get())))) { return None; }
        if inside { windows.push((binding.discovery_item().clone(), SegmentTokenRange::Whole)); }
    }
    let parents = windows.iter().filter_map(|(item, _)| match item.target() {
        OperationalTokenUsageTarget::Child { root_runtime_session_id, .. } =>
            Some((root_runtime_session_id.clone(), item.expected_parent_root_turn_id()?.to_owned())),
        _ => None,
    }).collect::<BTreeSet<_>>();
    for (session, turn) in parents {
        let parent = cycle.bindings().iter().find(|binding| matches!(binding.target(),
            OperationalTokenUsageTarget::Root { runtime_session_id, runtime_turn_id }
                if runtime_session_id == &session && runtime_turn_id == &turn))?;
        if !windows.iter().any(|(item, _)| item == parent.discovery_item()) {
            windows.push((parent.discovery_item().clone(), SegmentTokenRange::IdentityOnly));
        }
    }
    (!windows.is_empty()).then_some(windows)
}
