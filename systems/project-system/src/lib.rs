//! Project-local context, selected-hook, and hook-configuration adapters.


pub mod codex_app_server;
pub mod host_observation_process;
pub mod codex_hook;
pub mod codex_return_source;
mod project_codex_hook_config;
mod project_codex_hook_restore;
mod project_codex_hook_store;
pub mod project_codex_hooks;
pub mod short_term_memory;

pub mod code_snapshot;
pub mod execution_tools;
/// Deterministic inputs for the managed Stage 8 contract.
pub mod verification_inputs;
/// Stable, read-only file and archive member access for verified execution evidence.
pub mod verification_evidence;
