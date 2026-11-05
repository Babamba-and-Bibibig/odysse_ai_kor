//! Optional operational observations; failures never change the formal handoff result.
use super::{RootContext, CanonicalSourceEnvelope, Path};
use ody_application::ports::canonical_evidence_store::{CanonicalCommitReceipt, StoredCanonicalSource};
use ody_application::services::canonical_evidence_service::CanonicalPrefixReadService;
use ody_domain::project_history::CanonicalAnchorV1;
use ody_evidence_db::CanonicalEvidenceStoreFactory;
use ody_report_runtime::codex_rollout_token_reader::CapturedTokenBoundary;
use ody_report_runtime::project_cycle_catalog_reader::ProjectCycleCatalogReader;

pub(super) struct PendingBoundary {
    capture: CapturedTokenBoundary,
    exit: CanonicalAnchorV1,
}

pub(super) fn capture(root: &RootContext<'_>, records: &[StoredCanonicalSource]) -> Option<PendingBoundary> {
    let head = records.last()?;
    let catalog = ProjectCycleCatalogReader::open(root.bootstrap_root).ok()?;
    let (exit, items) = catalog.pending_segment_token_targets(Path::new(root.project_root), root.cycle_id,
        head.order().get(), head.source().envelope_hash()).ok()?;
    if items.is_empty() { return None; }
    let reader = crate::project_report_entrypoint::operational_token_reader().ok()?;
    Some(PendingBoundary { capture: reader.capture_token_boundary(&items).ok()?, exit })
}

impl PendingBoundary {
    pub(super) fn seal(self, database: &Path, cycle_id: &str,
        source: &CanonicalSourceEnvelope, receipt: &CanonicalCommitReceipt) {
        let _ = self.try_seal(database, cycle_id, source, receipt);
    }

    fn try_seal(self, database: &Path, cycle_id: &str,
        source: &CanonicalSourceEnvelope, receipt: &CanonicalCommitReceipt,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if source.envelope_hash() != receipt.envelope_hash()
            || self.exit.cycle_order().checked_add(1) != Some(receipt.order().get()) {
            return Err("operational token handoff anchor changed".into());
        }
        let prefix = CanonicalPrefixReadService::new(
            CanonicalEvidenceStoreFactory::new().open_read_only(database)?)
            .read_prefix(cycle_id, receipt.order(), source.record_id())?;
        let entry = CanonicalAnchorV1::new(source.record_id(), receipt.order().get(),
            receipt.envelope_hash(), receipt.state().digest(), 1, prefix.digest())?;
        self.capture.seal(database.parent().ok_or("missing cycle directory")?, cycle_id, &self.exit, &entry)?;
        Ok(())
    }
}
