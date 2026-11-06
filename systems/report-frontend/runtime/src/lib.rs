//! Filesystem identity, loopback HTTP, and catalog adapters for Bootstrap projects.
//!
//! Rendering remains in `ody-report-frontend`; this package owns outer report runtime effects,
//! read-only evidence projection, and the explicit Bootstrap-owned project profile.


pub mod content_addressed_report;
pub mod codex_rollout_token_reader;
mod operational_token_usage_json;
mod private_filesystem;
pub mod project_cycle_catalog_reader;
pub mod project_profile;
pub mod project_report_runtime;

pub use operational_token_usage_json::{
    OperationalPublicationTokenUsage, OperationalScopedTokenUsage, OperationalTokenScope,
    OperationalTokenUsageJsonError,
};
