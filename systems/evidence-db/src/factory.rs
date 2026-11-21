//! Single composition boundary for the canonical `SQLite` evidence adapter.

use std::path::Path;

use ody_application::ports::canonical_evidence_store::CanonicalStoreResult;
use ody_application::ports::project_history_store::ProjectHistoryStoreResult;
use ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot;

use crate::canonical_evidence::sqlite_canonical_evidence_store::SqliteCanonicalEvidenceStore;
use crate::project_history::{SqliteProjectHistoryReader, SqliteProjectHistoryStore};

/// Stateless factory for one fresh, fully validated canonical evidence connection.
///
/// The factory deliberately does not cache or share connections. Hook-written evidence must remain
/// visible to the next independent caller, and every open must repeat the exact schema and replay
/// integrity checks owned by [`SqliteCanonicalEvidenceStore`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CanonicalEvidenceStoreFactory;

impl CanonicalEvidenceStoreFactory {
    /// Creates the factory without opening a database.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Exclusively creates one new canonical v1 database at the exact caller path.
    ///
    /// # Errors
    ///
    /// Returns the adapter's typed storage or integrity error. No parent or fallback path is
    /// created.
    pub fn create_new(
        self,
        path: impl AsRef<Path>,
    ) -> CanonicalStoreResult<SqliteCanonicalEvidenceStore> {
        SqliteCanonicalEvidenceStore::create_new(path)
    }

    /// Opens one existing writable canonical v1 database after full validation.
    ///
    /// # Errors
    ///
    /// Returns the adapter's typed storage or integrity error. The database is never migrated.
    pub fn open_existing(
        self,
        path: impl AsRef<Path>,
    ) -> CanonicalStoreResult<SqliteCanonicalEvidenceStore> {
        SqliteCanonicalEvidenceStore::open_existing(path)
    }

    /// Opens one existing canonical v1 database through OS read-only and `SQLite` query-only
    /// guards.
    ///
    /// # Errors
    ///
    /// Returns the adapter's typed storage or integrity error without creating `SQLite` sidecars.
    pub fn open_read_only(
        self,
        path: impl AsRef<Path>,
    ) -> CanonicalStoreResult<SqliteCanonicalEvidenceStore> {
        SqliteCanonicalEvidenceStore::open_read_only(path)
    }

    /// Loads one report database, validating its sole cycle and computing each prefix from stored action bytes.
    pub fn load_report_cycle(
        self,
        path: impl AsRef<Path>,
        cycle: &str,
    ) -> CanonicalStoreResult<(
        Vec<ody_application::ports::canonical_evidence_store::StoredCanonicalSource>,
        Vec<ody_domain::canonical_evidence::Sha256Digest>,
    )> {
        SqliteCanonicalEvidenceStore::load_report_cycle(path.as_ref(), cycle)
    }

    /// Reads one immutable cycle while validating all cycles from the same read transaction.
    /// A later invocation always checks current bytes, including changes with an unchanged head.
    ///
    /// # Errors
    /// Preserves read-only path/schema, cycle/head and sibling-cycle integrity failures.
    pub fn load_snapshot(
        self,
        path: impl AsRef<Path>,
        cycle_id: &str,
    ) -> CanonicalStoreResult<CanonicalCycleSnapshot> {
        SqliteCanonicalEvidenceStore::load_snapshot(path, cycle_id)
    }
}

/// Stateless factory for explicit-path project-history connections.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProjectHistoryStoreFactory;

impl ProjectHistoryStoreFactory {
    /// Creates the factory without opening a database.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Exclusively creates one new project-history v1 database.
    ///
    /// # Errors
    /// Returns a storage or integrity error without choosing a fallback path.
    pub fn create_new(
        self,
        path: impl AsRef<Path>,
    ) -> ProjectHistoryStoreResult<SqliteProjectHistoryStore> {
        SqliteProjectHistoryStore::create_new(path.as_ref())
    }

    /// Opens one existing writable project-history v1 database without migration.
    ///
    /// # Errors
    /// Returns a storage or integrity error after full schema and snapshot validation.
    pub fn open_existing(
        self,
        path: impl AsRef<Path>,
    ) -> ProjectHistoryStoreResult<SqliteProjectHistoryStore> {
        SqliteProjectHistoryStore::open_existing(path.as_ref())
    }

    /// Opens one existing project-history database through read-only/query-only guards.
    ///
    /// # Errors
    /// Returns a storage or integrity error without creating or recovering sidecars.
    pub fn open_read_only(
        self,
        path: impl AsRef<Path>,
    ) -> ProjectHistoryStoreResult<SqliteProjectHistoryReader> {
        SqliteProjectHistoryReader::open(path.as_ref())
    }
}
