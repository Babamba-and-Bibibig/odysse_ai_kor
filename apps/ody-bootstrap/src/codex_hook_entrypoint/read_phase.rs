//! One explicit read-only interval inside a hook. Never survives an effect boundary or hook call.

use super::*;
use ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot;
use std::sync::Arc;


#[derive(Default)]
pub(super) struct HookReadPhase {
    pub(super) observations: std::rc::Rc<super::host_observation::ObservationContext>,
    args: Option<Vec<String>>,
    context: Option<(PathBuf, String, ResolvedProjectHookContext)>,
    snapshot: Option<(PathBuf, String, Arc<CanonicalCycleSnapshot>)>,
}

impl HookReadPhase {
    pub(super) fn for_hook(args: &[String]) -> Self {
        Self { args: Some(args.to_owned()), ..Self::default() }
    }

    pub(super) fn clear(&mut self) {
        self.context = None;
        self.snapshot = None;
    }

    pub(super) fn context_for_cycle(
        &mut self,
        bootstrap: &Path,
        installation: &str,
        expected_cycle: &str,
    ) -> EntryResult<ResolvedProjectHookContext> {
        if let Some((root, id, context)) = &self.context
            && root == bootstrap
            && id == installation
            && context.cycle_id() == expected_cycle
        {
            return Ok(context.clone());
        }
        // A failed fresh selection must not leave an older authority available for reuse.
        self.clear();
        let context =
            ProjectCodexHookManager::new(bootstrap)?.resolve_installed_context(installation)?;
        if context.cycle_id() != expected_cycle {
            return Err("hook cycle association changed while resolving its observation".into());
        }
        self.snapshot = Some((
            context.database_path().to_owned(),
            context.cycle_id().to_owned(),
            context.shared_snapshot(),
        ));
        self.context = Some((bootstrap.to_owned(), installation.to_owned(), context.clone()));
        Ok(context)
    }


    pub(super) fn snapshot(
        &mut self,
        database: &Path,
        cycle: &str,
    ) -> EntryResult<Arc<CanonicalCycleSnapshot>> {
        if let Some((path, id, snapshot)) = &self.snapshot
            && path == database
            && id == cycle
        {
            return Ok(Arc::clone(snapshot));
        }
        self.clear();
        // A post-routing observer can be the first consumer. Resolve context lazily so
        // later labels/receipts share this read without forcing a query for silent events.
        if let Some(args) = self.args.clone().filter(|args| !args.is_empty()) {
            let options = CliOptions::parse(&args)?;
            let root = resolve_hook_management_root(options.required_non_blank("repo-root")?)?;
            let installation = options.required_non_blank("installation-id")?;
            let manager = ProjectCodexHookManager::new(root.as_path())?;
            let association = manager.resolve_installed_association(installation)?;
            let active = match &association {
                ProjectHookAssociation::Bound(id) => Some(id.as_str()),
                ProjectHookAssociation::TerminalPending { active_cycle_id, .. } => {
                    Some(active_cycle_id.as_str())
                }
                _ => None,
            };
            if active == Some(cycle)
                && root.as_path().join(".xavi/cycles").join(cycle).join("canonical.sqlite3")
                    == database
            {
                return Ok(self
                    .context_for_cycle(root.as_path(), installation, cycle)?
                    .shared_snapshot());
            }
        }
        let snapshot = Arc::new(
            ody_evidence_db::CanonicalEvidenceStoreFactory.load_snapshot(database, cycle)?,
        );
        // A changed selection must not leave context authority from another observation.
        self.context = None;
        self.snapshot = Some((database.to_owned(), cycle.to_owned(), Arc::clone(&snapshot)));
        Ok(snapshot)
    }
}
