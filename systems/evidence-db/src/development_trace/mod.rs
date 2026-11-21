//! Read-only development trace adapter implementations.

mod access;
pub use access::TraceAccessBudget;
pub mod sqlite_raw_evidence_reader;
pub mod sqlite_raw_evidence_writer;

/// Temporary storage failures may preserve an observation for later exact comparison.
/// A schema, path-validation or conflicting-replay failure is never an instruction to retry.
pub fn can_defer_observation(error: &(dyn std::error::Error + 'static)) -> bool {
    if let Some(rusqlite::Error::SqliteFailure(code, _)) = error.downcast_ref() {
        use rusqlite::ErrorCode::*;
        return matches!(
            code.code,
            DatabaseBusy | DatabaseLocked | DiskFull | SystemIoFailure | ReadOnly
        );
    }
    error.downcast_ref::<std::io::Error>().is_some_and(|e| {
        matches!(
            e.kind(),
            std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::StorageFull
                | std::io::ErrorKind::ReadOnlyFilesystem
                | std::io::ErrorKind::PermissionDenied
        )
    })
}
