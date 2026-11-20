//! Short rollback-journal transactions using the existing development-trace row contract.

use super::sqlite_raw_evidence_reader::{
    SHOW_CYCLE_EVENT_SQL, row_to_record, validate_no_sidecars, validate_schema,
    validate_storage_preflight,
};
use ody_application::ports::raw_evidence_writer::{RawEvidenceWriteResult, RawEvidenceWriter};
use ody_domain::{
    canonical_evidence::Sha256Digest,
    raw_evidence::{RawEvidenceAppend, RawEvidenceInput, RawEvidenceRecord},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::{
    fs::OpenOptions,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
    time::Duration,
};

const SCHEMA: &str = "CREATE TABLE development_trace_entries (
    id INTEGER PRIMARY KEY, event_id TEXT NOT NULL UNIQUE, cycle_id TEXT NOT NULL,
    user_turn_id TEXT, kind TEXT NOT NULL, role_name TEXT, summary TEXT NOT NULL,
    body TEXT NOT NULL, metadata_json TEXT NOT NULL, sequence_no INTEGER,
    content_hash TEXT, created_at TEXT NOT NULL
);";

const QUERY_INDEXES: &str = "
    CREATE INDEX IF NOT EXISTS development_trace_cycle_order
        ON development_trace_entries(cycle_id, id);
    CREATE INDEX IF NOT EXISTS development_trace_cycle_kind_order
        ON development_trace_entries(cycle_id, kind, id);
    CREATE INDEX IF NOT EXISTS development_trace_kind_order
        ON development_trace_entries(kind, id);
";

struct ValidatedConnection {
    connection: Connection,
    schema_version: i64,
    #[cfg(unix)]
    file_identity: (u64, u64),
}

/// Owns one validated connection. Every append remains a short atomic transaction.
pub struct SqliteRawEvidenceWriter {
    path: PathBuf,
    connection: Mutex<ValidatedConnection>,
}

impl SqliteRawEvidenceWriter {
    /// Uses an exact caller-owned path; preserves existing rows and installs query indexes.
    /// Read-only adapters never create a database or install indexes.
    ///
    /// # Errors
    /// Rejects non-plain paths, unsafe sidecars, unsupported schema, and unavailable storage.
    pub fn open(path: impl AsRef<Path>) -> RawEvidenceWriteResult<Self> {
        let path = path.as_ref();
        let parent = path.parent().ok_or("trace database has no parent")?;
        if std::fs::canonicalize(parent)? != parent || !parent.is_dir() {
            return Err("trace parent must be an existing canonical directory".into());
        }
        let mut created_connection = None;
        match std::fs::symlink_metadata(path) {
            Ok(_) => validate_storage_preflight(path)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                validate_no_sidecars(path)?;
                let mut options = OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                options.mode(0o600);
                match options.open(path) {
                    Ok(file) => {
                        drop(file);
                        let connection = Self::connect(path)?;
                        connection.connection.execute_batch(SCHEMA)?;
                        created_connection = Some(connection);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        validate_storage_preflight(path)?;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            Err(error) => return Err(error.into()),
        }
        let mut current = match created_connection {
            Some(connection) => connection,
            None => Self::connect(path)?,
        };
        validate_storage_preflight(path)?;
        validate_schema(&current.connection)?;
        current.connection.execute_batch(QUERY_INDEXES)?;
        current.schema_version =
            current.connection.pragma_query_value(None, "schema_version", |row| row.get(0))?;
        #[cfg(unix)]
        if file_identity(path)? != current.file_identity {
            return Err("raw evidence database was replaced during writer open".into());
        }
        Ok(Self { path: path.to_path_buf(), connection: Mutex::new(current) })
    }

    fn connect(path: &Path) -> RawEvidenceWriteResult<ValidatedConnection> {
        #[cfg(unix)]
        let identity = file_identity(path)?;
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        connection.busy_timeout(Duration::from_secs(1))?;
        #[cfg(unix)]
        if file_identity(path)? != identity {
            return Err("raw evidence database was replaced while connecting".into());
        }
        Ok(ValidatedConnection {
            connection,
            schema_version: -1,
            #[cfg(unix)]
            file_identity: identity,
        })
    }

    fn connection(&self) -> RawEvidenceWriteResult<MutexGuard<'_, ValidatedConnection>> {
        let mut current = self
            .connection
            .lock()
            .map_err(|error| format!("SQLite raw evidence writer lock poisoned: {error}"))?;
        validate_storage_preflight(&self.path)?;
        #[cfg(unix)]
        if file_identity(&self.path)? != current.file_identity {
            return Err("raw evidence database was replaced after writer open".into());
        }
        // Without a durable file-identity check, retain the previous per-operation open.
        #[cfg(not(unix))]
        {
            *current = Self::connect(&self.path)?;
        }
        let version =
            current.connection.pragma_query_value(None, "schema_version", |row| row.get(0))?;
        if version != current.schema_version {
            validate_schema(&current.connection)?;
            current.schema_version = version;
        }
        Ok(current)
    }

    /// Observes an exact-cycle event for producer-side legacy replay preparation.
    /// The result grants no authority; append rechecks identity atomically after preparation.
    ///
    /// # Errors
    /// Returns storage, schema, or file replacement errors without hiding the failed observation.
    pub fn observed_event(
        &self,
        cycle_id: &str,
        event_id: &str,
    ) -> RawEvidenceWriteResult<Option<RawEvidenceRecord>> {
        Ok(self
            .connection()?
            .connection
            .query_row(SHOW_CYCLE_EVENT_SQL, params![cycle_id, event_id], row_to_record)
            .optional()?)
    }
}

#[cfg(unix)]
fn file_identity(path: &Path) -> RawEvidenceWriteResult<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::symlink_metadata(path)?;
    Ok((metadata.dev(), metadata.ino()))
}

impl RawEvidenceWriter for SqliteRawEvidenceWriter {
    fn append_together(
        &self,
        first: &RawEvidenceInput,
        accompanying: &[RawEvidenceInput],
    ) -> RawEvidenceWriteResult<RawEvidenceAppend> {
        let mut current = self.connection()?;
        let transaction =
            current.connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let first_receipt = append_in_transaction(&transaction, first)?;
        for input in accompanying {
            append_in_transaction(&transaction, input)?;
        }
        transaction.commit()?;
        Ok(first_receipt)
    }
}

fn append_in_transaction(
    transaction: &rusqlite::Transaction<'_>,
    input: &RawEvidenceInput,
) -> RawEvidenceWriteResult<RawEvidenceAppend> {
    let existing = transaction
        .query_row(
            "SELECT id, cycle_id, user_turn_id, kind, role_name, metadata_json, body, content_hash
         FROM development_trace_entries WHERE event_id=?1",
            [&input.event_id],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, Option<String>>(7)?,
                ))
            },
        )
        .optional()?;
    if let Some((id, cycle, turn, kind, role, metadata, body, hash)) = existing {
        if cycle != input.cycle_id
            || turn != input.user_turn_id
            || kind != input.kind
            || role.as_deref() != Some(input.role_name.as_str())
            || metadata != input.metadata_json
            || body != input.body
            || hash.as_deref()
                != Some(Sha256Digest::of_payload(body.as_bytes()).to_string().as_str())
        {
            return Err("raw event identity conflicts with its stored consumed facts".into());
        }
        return Ok(RawEvidenceAppend::Replayed(id));
    }
    let hash = Sha256Digest::of_payload(input.body.as_bytes()).to_string();
    transaction.execute(
        "INSERT INTO development_trace_entries
         (event_id, cycle_id, user_turn_id, kind, role_name, summary, body, metadata_json, content_hash, created_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![input.event_id, input.cycle_id, input.user_turn_id, input.kind, input.role_name,
            input.summary, input.body, input.metadata_json, hash, input.received_at],
    )?;
    let id = transaction.last_insert_rowid();
    let exact: bool = transaction.query_row(
        "SELECT event_id=?1 AND cycle_id=?2 AND body=?3 AND metadata_json=?4 AND content_hash=?5
         FROM development_trace_entries WHERE id=?6",
        params![input.event_id, input.cycle_id, input.body, input.metadata_json, hash, id],
        |row| row.get(0),
    )?;
    if !exact {
        return Err("raw evidence append readback differs".into());
    }
    Ok(RawEvidenceAppend::Appended(id))
}
