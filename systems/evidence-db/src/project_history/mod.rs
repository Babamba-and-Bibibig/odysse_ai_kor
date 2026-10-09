//! Exact `SQLite` persistence for one Bootstrap project-history database.

mod lifecycle_snapshot;
mod projection_insert;
mod projection_match;
mod projection_snapshot;
mod schema;
mod schema_definition;
mod snapshot;
mod sqlite_project_history_reader;
mod sqlite_project_history_store;
mod stage9_projection_insert;
mod stage9_projection_snapshot;
mod stage9_schema_definition;
mod store_support;

pub use sqlite_project_history_reader::SqliteProjectHistoryReader;
pub use sqlite_project_history_store::SqliteProjectHistoryStore;

use ody_application::ports::project_history_store::{
    ProjectHistoryStoreError, ProjectHistoryStoreErrorKind,
};

fn integrity_error(detail: impl Into<String>) -> ProjectHistoryStoreError {
    ProjectHistoryStoreError::new(ProjectHistoryStoreErrorKind::Integrity, detail)
}

fn storage_error(detail: impl Into<String>) -> ProjectHistoryStoreError {
    ProjectHistoryStoreError::new(ProjectHistoryStoreErrorKind::Storage, detail)
}
