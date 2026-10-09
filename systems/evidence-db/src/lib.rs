//! Canonical and preserved raw-evidence database adapters.
//!
//! This system owns `SQLite` schema verification, append/readback, replay, integrity checks, and
//! read-only access to the immutable legacy development trace. Work-cycle policy remains in the
//! inward application and domain systems.

pub mod canonical_evidence;
pub mod development_trace;
mod factory;
pub mod project_history;

pub use factory::{CanonicalEvidenceStoreFactory, ProjectHistoryStoreFactory};
