//! Read-only advice for a protected operation rejected before execution.
//! Canonical work, permissions and termination are determined elsewhere.
use super::*;
use ody_application::services::next_operation_service::NextOperationContract;
use serde_json::Value;

pub(crate) fn read_argv(executable: &Path, root: &Path) -> Value {
    json!([executable, "cycle", "failure-review", "--repo-root", root])
}

pub(crate) struct RejectedOperation {
    pub(crate) id: String,
    observation: OperationalFailureObservationV1,
}

impl RejectedOperation {
    /// Read at most one indexed raw row. This optional display never creates a
    /// database or replays a prefix. The actual review revalidates provenance.
    pub(crate) fn latest(root: &Path, cycle: &str) -> Option<Self> {
        let file = root.join(".xavi/development_trace.sqlite3");
        if !file.symlink_metadata().ok()?.file_type().is_file() {
            return None;
        }
        let reader =
            RawEvidenceReadService::new(SqliteRawEvidenceReader::open_read_only(file).ok()?);
        let raw = reader.latest_cycle_kind(cycle, failure::OBSERVATION_KIND, None).ok()??;
        let observation: OperationalFailureObservationV1 = serde_json::from_str(&raw.body).ok()?;
        let digest = Sha256Digest::of_payload(raw.body.as_bytes());
        if raw.kind_raw != failure::OBSERVATION_KIND
            || raw.cycle_id != cycle
            || observation.cycle_id != cycle
            || raw.event_id != format!("{cycle}-{}-{digest}", failure::OBSERVATION_KIND)
            || observation.point != FailurePoint::ProtectedOperation
            || observation.effect != FailureEffect::NotStarted
            || serde_json::to_string(&observation).ok()? != raw.body
        {
            return None;
        }
        Some(Self { id: raw.event_id, observation })
    }

    pub(crate) fn is_current(
        &self,
        snapshot: &CanonicalCycleSnapshot,
        operation: &NextOperationContract,
    ) -> bool {
        let o = &self.observation;
        !operation.awaits_external_result()
            && operation.execution_constraint().is_none()
            && operation.operation().is_some_and(|op| format!("{op:?}") == o.operation)
            && operation.cycle_id() == o.cycle_id
            && o.matches_snapshot(snapshot)
    }

    pub(crate) fn guidance(&self, executable: &Path, root: &Path) -> Value {
        json!({
            "observation_id": self.id,
            "operation": self.observation.operation,
            "effect": self.observation.effect,
            "query_argv": read_argv(executable, root),
            "query_grants_execution": false,
            "guidance": REJECTED_OPERATION_GUIDANCE
        })
    }
}
