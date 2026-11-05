//! Operational values and missing contributions, independent of workflow completion evidence.
mod scoped;
use serde_json::{Value, json};
use std::fmt;
pub use scoped::{OperationalScopedTokenUsage, OperationalTokenScope};
use ody_application::services::operational_token_usage_service::{
    OperationalTokenObservation, OperationalTokenTotal, token_read_reason,
};
use ody_domain::canonical_evidence::CanonicalRole;
use ody_domain::operational_token_usage::OperationalTokenUsage;
const OPERATIONAL_TOKEN_USAGE_JSON_SCHEMA: &str = "xavi-operational-token-usage-v4";
pub(crate) const MAX_OPERATIONAL_TOKEN_USAGE_JSON_BYTES: usize = 1024 * 1024;
const CANONICAL_DELEGATED_ROLE_ORDER: [CanonicalRole; 5] = [
    CanonicalRole::Planning,
    CanonicalRole::Codegen,
    CanonicalRole::Review,
    CanonicalRole::Test,
    CanonicalRole::CycleReport,
];

/// A named publication's separate operational response; immutable report data is unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalPublicationTokenUsage {
    publication_id: String,
    body: Vec<u8>,
}
impl OperationalPublicationTokenUsage {
    /// Encodes selected provider values without reading whole native sessions.
    pub fn from_observation(
        publication_id: impl Into<String>,
        project_id: impl Into<String>,
        cycle_id: impl Into<String>,
        roles: impl IntoIterator<Item = CanonicalRole>,
        observation: &OperationalTokenObservation,
        observed_at_unix_ms: u64,
    ) -> Result<Self, OperationalTokenUsageJsonError> {
        let publication_id = checked_wire_text("publication_id", publication_id.into())?;
        let cycle_id = checked_wire_text("cycle_id", cycle_id.into())?;
        let mut value = observation_json(&cycle_id, roles, observation)?;
        value["schema"] = json!(OPERATIONAL_TOKEN_USAGE_JSON_SCHEMA);
        value["publication_id"] = json!(publication_id);
        value["project_id"] = json!(checked_wire_text("project_id", project_id.into())?);
        value["triggering_logical_cycle_id"] = json!(cycle_id);
        value["observed_at_unix_ms"] = json!(observed_at_unix_ms);
        Ok(Self { publication_id, body: encode(&value)? })
    }
    pub(crate) fn publication_id(&self) -> &str {
        &self.publication_id
    }
}
pub(crate) fn encode_operational_token_usage_json(
    value: &OperationalPublicationTokenUsage,
) -> Result<Vec<u8>, OperationalTokenUsageJsonError> {
    Ok(value.body.clone())
}
fn observation_json(
    cycle_id: &str,
    roles: impl IntoIterator<Item = CanonicalRole>,
    observation: &OperationalTokenObservation,
) -> Result<Value, OperationalTokenUsageJsonError> {
    let roles = canonicalize_roles(roles)?;
    match observation.selected() {
        Ok(selected) => {
            if selected.logical_cycle_id() != cycle_id
                || canonicalize_roles(selected.roles().iter().map(|(role, _)| *role))? != roles
            {
                return Err(OperationalTokenUsageJsonError::InvalidObservation("selected scope"));
            }
            Ok(json!({"cycle": {"availability": availability_json(selected.cycle())},
                "orchestra": {"availability": availability_json(selected.orchestra())},
                "roles": selected.roles().iter().map(|(role, total)| Ok(json!({"role": role_wire_code(*role)?,
                    "availability": availability_json(total)}))).collect::<Result<Vec<_>, OperationalTokenUsageJsonError>>()?}))
        }
        Err(error) => {
            let missing =
                json!({"kind": "Unavailable", "reason_code": token_read_reason(*error).code()});
            Ok(json!({"cycle": {"availability": missing}, "orchestra": {"availability": missing},
                "roles": roles.iter().map(|role| Ok(json!({"role": role_wire_code(*role)?, "availability": missing})))
                    .collect::<Result<Vec<_>, OperationalTokenUsageJsonError>>()?}))
        }
    }
}
fn availability_json(total: &OperationalTokenTotal) -> Value {
    if let Some(reason) = total.unavailable_reason() {
        let mut value = json!({"kind": "Unavailable", "reason_code": reason.code(), "missing_count": total.missing_count()});
        if total.known_count() != 0 {
            value["known_usage"] = usage_json(total.known_usage());
        }
        value
    } else {
        json!({"kind": "Exact", "aggregation_basis": "provided-turn-total", "usage": usage_json(total.known_usage())})
    }
}
fn usage_json(usage: OperationalTokenUsage) -> Value {
    json!({"input_tokens": usage.input(), "cached_input_tokens": usage.cached_input(),
        "cache_write_input_tokens": usage.cache_write_input(), "output_tokens": usage.output(),
        "reasoning_output_tokens": usage.reasoning_output(), "total_tokens": usage.total()})
}
fn encode(value: &Value) -> Result<Vec<u8>, OperationalTokenUsageJsonError> {
    let bytes = serde_json::to_vec(value).map_err(|_| OperationalTokenUsageJsonError::Encoding)?;
    if bytes.len() > MAX_OPERATIONAL_TOKEN_USAGE_JSON_BYTES {
        return Err(OperationalTokenUsageJsonError::ResponseTooLarge {
            maximum_bytes: MAX_OPERATIONAL_TOKEN_USAGE_JSON_BYTES,
        });
    }
    Ok(bytes)
}
fn checked_wire_text(
    field: &'static str,
    value: String,
) -> Result<String, OperationalTokenUsageJsonError> {
    if value.trim().is_empty() || value.contains('\0') {
        Err(OperationalTokenUsageJsonError::InvalidInput(field))
    } else {
        Ok(value)
    }
}

fn canonicalize_roles(
    roles: impl IntoIterator<Item = CanonicalRole>,
) -> Result<Vec<CanonicalRole>, OperationalTokenUsageJsonError> {
    let roles = roles.into_iter().collect::<Vec<_>>();
    if roles.iter().any(|role| !CANONICAL_DELEGATED_ROLE_ORDER.contains(role)) {
        return Err(OperationalTokenUsageJsonError::InvalidInput("selected_roles"));
    }
    Ok(CANONICAL_DELEGATED_ROLE_ORDER.iter().copied().filter(|role| roles.contains(role)).collect())
}

const fn role_wire_code(
    role: CanonicalRole,
) -> Result<&'static str, OperationalTokenUsageJsonError> {
    Ok(match role {
        CanonicalRole::Planning => "planning",
        CanonicalRole::Codegen => "codegen",
        CanonicalRole::Review => "review",
        CanonicalRole::Test => "test",
        CanonicalRole::CycleReport => "cycle-report",
        CanonicalRole::User | CanonicalRole::Orchestra => {
            return Err(OperationalTokenUsageJsonError::InvalidObservation(
                "selected result contains a non-delegated role",
            ));
        }
    })
}

/// Failure to validate or encode a bounded operational token usage response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationalTokenUsageJsonError {
    /// A response input field does not satisfy the wire contract.
    InvalidInput(&'static str),
    /// The supplied observation contains inconsistent or unsupported token data.
    InvalidObservation(&'static str),
    /// A response value could not be encoded as JSON.
    Encoding,
    /// The encoded response would exceed its byte limit.
    ResponseTooLarge {
        /// Maximum permitted size of the encoded response in bytes.
        maximum_bytes: usize,
    },
}

impl fmt::Display for OperationalTokenUsageJsonError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(field) => {
                write!(formatter, "invalid operational token JSON {field}")
            }
            Self::InvalidObservation(detail) => {
                write!(formatter, "invalid operational token observation: {detail}")
            }
            Self::Encoding => formatter.write_str("operational token JSON encoding failed"),
            Self::ResponseTooLarge { maximum_bytes } => {
                write!(formatter, "operational token JSON exceeds the {maximum_bytes}-byte limit",)
            }
        }
    }
}

impl std::error::Error for OperationalTokenUsageJsonError {}
