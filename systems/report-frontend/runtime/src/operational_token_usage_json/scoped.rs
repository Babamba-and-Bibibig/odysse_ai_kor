//! Existing cycle and segment endpoints share the revised provided-value schema.
use super::*;
use std::num::NonZeroU64;
use ody_domain::project_history::CanonicalAnchorV1;

/// The exact existing work scope named by the route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationalTokenScope {
    /// One logical work cycle.
    Cycle(String),
    /// One existing History portion of a work cycle.
    Segment(String),
}
/// Encoded response paired with the requested scope for HTTP identity checking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalScopedTokenUsage {
    scope: OperationalTokenScope,
    body: Vec<u8>,
}
impl OperationalScopedTokenUsage {
    /// Encodes a History portion and its actual execution values.
    #[allow(clippy::too_many_arguments)]
    pub fn from_segment(
        project_id: &str,
        segment_id: &str,
        cycle_id: &str,
        sequence: NonZeroU64,
        entry: &CanonicalAnchorV1,
        end: &CanonicalAnchorV1,
        cutoff: &CanonicalAnchorV1,
        roles: impl IntoIterator<Item = CanonicalRole>,
        observation: &OperationalTokenObservation,
        observed_at_unix_ms: u64,
    ) -> Result<Self, OperationalTokenUsageJsonError> {
        let mut value = observation_json(cycle_id, roles, observation)?;
        value["logical_cycle_id"] = json!(cycle_id);
        value["project_session_sequence"] = json!(sequence.get());
        value["canonical_cutoff"] = json!({"record_order": cutoff.cycle_order()});
        value["segment_bounds"] =
            json!({"entry_order": entry.cycle_order(), "end_order": end.cycle_order()});
        value["segment"] = value["cycle"].clone();
        value["parts"] = json!(observation.selected().as_ref().ok().into_iter().flat_map(|selected| selected.parts()).enumerate()
            .map(|(index, part)| json!({"sequence": index + 1, "project_session_sequence": sequence.get(),
                "context":part.context(),"availability": availability_json(part.total())})).collect::<Vec<_>>());
        Self::encode(
            OperationalTokenScope::Segment(segment_id.to_owned()),
            project_id,
            observed_at_unix_ms,
            value,
        )
    }
    /// Encodes a cycle without using native session totals as HTML session totals.
    pub fn from_cycle(
        project_id: &str,
        cycle_id: &str,
        cutoff: &CanonicalAnchorV1,
        sessions: &[(String, NonZeroU64)],
        roles: impl IntoIterator<Item = CanonicalRole>,
        observation: &OperationalTokenObservation,
        observed_at_unix_ms: u64,
    ) -> Result<Self, OperationalTokenUsageJsonError> {
        let mut value = observation_json(cycle_id, roles, observation)?;
        value["project_session_sequences"] =
            json!(sessions.iter().map(|(_, sequence)| sequence.get()).collect::<Vec<_>>());
        value["canonical_cutoff"] = json!({"record_order": cutoff.cycle_order()});
        value["parts"] = json!(
            observation
                .selected()
                .as_ref()
                .ok()
                .into_iter()
                .flat_map(|selected| selected.parts())
                .enumerate()
                .map(|(index, part)| {
                    let (_, session) =
                        sessions.iter().find(|(id, _)| id == part.runtime_session_id()).ok_or(
                            OperationalTokenUsageJsonError::InvalidObservation("part session"),
                        )?;
                    Ok(json!({"sequence": index + 1, "project_session_sequence": session.get(),
                    "context":part.context(),"availability": availability_json(part.total())}))
                })
                .collect::<Result<Vec<_>, OperationalTokenUsageJsonError>>()?
        );
        Self::encode(
            OperationalTokenScope::Cycle(cycle_id.to_owned()),
            project_id,
            observed_at_unix_ms,
            value,
        )
    }
    fn encode(
        scope: OperationalTokenScope,
        project_id: &str,
        observed_at_unix_ms: u64,
        mut value: Value,
    ) -> Result<Self, OperationalTokenUsageJsonError> {
        value["schema"] = json!(OPERATIONAL_TOKEN_USAGE_JSON_SCHEMA);
        value["project_id"] = json!(checked_wire_text("project_id", project_id.to_owned())?);
        value["observed_at_unix_ms"] = json!(observed_at_unix_ms);
        value["scope"] = match &scope {
            OperationalTokenScope::Cycle(id) => json!({"kind": "cycle", "logical_cycle_id": id}),
            OperationalTokenScope::Segment(id) => json!({"kind": "segment", "segment_id": id}),
        };
        Ok(Self { scope, body: encode(&value)? })
    }
    pub(crate) const fn scope(&self) -> &OperationalTokenScope {
        &self.scope
    }
    pub(crate) fn body(&self) -> &[u8] {
        &self.body
    }
}
