use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use ody_application::ports::project_history_store::{
    ProjectHistoryReader, ProjectHistoryStoreResult,
};
use ody_domain::project_history::{FirstAdmissionStoredV1, ProjectHistoryLifecycleV1};

use super::lifecycle_snapshot::read_lifecycle_from;
use super::schema::{
    configure, configure_query_only, ensure_regular_file, reject_read_only_sidecars,
    resolve_sqlite_nofollow_path, validate,
};
use super::snapshot::{read_first_admission_from, read_project_ids_from, validate_all_projects};
use super::storage_error;

/// Physically read-only and `SQLite` query-only project-history reader.
pub struct SqliteProjectHistoryReader {
    connection: Mutex<Connection>,
}

impl SqliteProjectHistoryReader {
    pub(crate) fn open(path: &Path) -> ProjectHistoryStoreResult<Self> {
        ensure_regular_file(path)?;
        reject_read_only_sidecars(path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let sqlite_path = resolve_sqlite_nofollow_path(path)?;
        let mut connection = Connection::open_with_flags(&sqlite_path, flags).map_err(|error| {
            storage_error(format!(
                "project-history file cannot open read-only at {}: {error}",
                path.display()
            ))
        })?;
        configure(&connection)?;
        configure_query_only(&connection)?;
        validate(&connection)?;
        validate_snapshot(&mut connection)?;
        Ok(Self { connection: Mutex::new(connection) })
    }

    fn connection(&self) -> ProjectHistoryStoreResult<MutexGuard<'_, Connection>> {
        self.connection.lock().map_err(|error| {
            storage_error(format!("project-history reader lock is poisoned: {error}"))
        })
    }
}

impl ProjectHistoryReader for SqliteProjectHistoryReader {
    fn read_project_ids(&self) -> ProjectHistoryStoreResult<Vec<String>> {
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|error| storage_error(format!("read transaction cannot begin: {error}")))?;
        let result = read_project_ids_from(&transaction)?;
        transaction
            .commit()
            .map_err(|error| storage_error(format!("read transaction cannot commit: {error}")))?;
        Ok(result)
    }

    fn read_first_admission(
        &self,
        project_id: &str,
    ) -> ProjectHistoryStoreResult<FirstAdmissionStoredV1> {
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|error| storage_error(format!("read transaction cannot begin: {error}")))?;
        let result = read_first_admission_from(&transaction, project_id)?;
        transaction
            .commit()
            .map_err(|error| storage_error(format!("read transaction cannot commit: {error}")))?;
        Ok(result)
    }

    fn read_lifecycle(
        &self,
        project_id: &str,
    ) -> ProjectHistoryStoreResult<ProjectHistoryLifecycleV1> {
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|error| storage_error(format!("read transaction cannot begin: {error}")))?;
        let result = read_lifecycle_from(&transaction, project_id)?;
        transaction
            .commit()
            .map_err(|error| storage_error(format!("read transaction cannot commit: {error}")))?;
        Ok(result)
    }
}

fn validate_snapshot(connection: &mut Connection) -> ProjectHistoryStoreResult<()> {
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(|error| storage_error(format!("validation transaction cannot begin: {error}")))?;
    validate_all_projects(&transaction)?;
    transaction
        .commit()
        .map_err(|error| storage_error(format!("validation transaction cannot commit: {error}")))
}
