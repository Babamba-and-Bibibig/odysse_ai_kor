//! `SQLite` persistence for a caller-supplied disposable canonical-evidence file.
//!
//! This adapter has no default path and performs no migration. A file is either created as the
//! exact v1 schema or opened only after its v1 application identity and schema are verified.

use super::lock_diagnostics::{self, LockDiagnostics};
use ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot;

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::num::NonZeroU64;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, TransactionBehavior, params};
use ody_application::ports::canonical_evidence_store::{
    CanonicalCommitEffect, CanonicalCommitReceipt, CanonicalCycleHead, CanonicalEvidenceStore,
    CanonicalPrefixRecord, CanonicalPrefixSnapshot, CanonicalPrefixSnapshotReader,
    CanonicalSourceCommit, CanonicalStoreError, CanonicalStoreErrorKind, CanonicalStoreResult,
    CommitDisposition, StoredCanonicalSource,
};
use ody_domain::canonical_cycle::{CanonicalStage, CycleState, JudgmentKind};
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
    CycleStateFingerprint, PersistedControlKind, PersistedCycleAction, ProvenanceRef,
    RuntimeProvenance, Sha256Digest,
};

const APPLICATION_ID: i64 = 0x5841_5631;
const USER_VERSION: i64 = 1;
const RELATED_REFS_MAGIC: &[u8; 4] = b"XRR1";




const CYCLE_HEADS_SCHEMA_V1: &str = "
    CREATE TABLE cycle_heads (
        cycle_id TEXT PRIMARY KEY NOT NULL,
        last_order INTEGER NOT NULL CHECK (last_order > 0),
        state_hash BLOB NOT NULL CHECK (length(state_hash) = 32)
    ) WITHOUT ROWID;
";

const CANONICAL_SOURCES_SCHEMA_V1: &str = "
    CREATE TABLE canonical_sources (
        cycle_id TEXT NOT NULL,
        record_id TEXT NOT NULL,
        cycle_order INTEGER NOT NULL CHECK (cycle_order > 0),
        source_ref TEXT NOT NULL,
        stage INTEGER NOT NULL CHECK (stage BETWEEN 1 AND 10),
        role INTEGER NOT NULL CHECK (role BETWEEN 1 AND 7),
        kind INTEGER NOT NULL CHECK (kind BETWEEN 1 AND 9),
        captured_at TEXT NOT NULL,
        runtime_session_status INTEGER NOT NULL CHECK (runtime_session_status BETWEEN 1 AND 3),
        runtime_session_value TEXT,
        runtime_turn_status INTEGER NOT NULL CHECK (runtime_turn_status BETWEEN 1 AND 3),
        runtime_turn_value TEXT,
        logical_agent_status INTEGER NOT NULL CHECK (logical_agent_status BETWEEN 1 AND 3),
        logical_agent_value TEXT,
        runtime_agent_status INTEGER NOT NULL CHECK (runtime_agent_status BETWEEN 1 AND 3),
        runtime_agent_value TEXT,
        parent_logical_status INTEGER NOT NULL CHECK (parent_logical_status BETWEEN 1 AND 3),
        parent_logical_value TEXT,
        related_source_record_ids BLOB NOT NULL,
        payload BLOB NOT NULL,
        payload_hash BLOB NOT NULL CHECK (length(payload_hash) = 32),
        envelope_hash BLOB NOT NULL CHECK (length(envelope_hash) = 32),
        before_state_hash BLOB NOT NULL CHECK (length(before_state_hash) = 32),
        after_state_hash BLOB NOT NULL CHECK (length(after_state_hash) = 32),
        action BLOB,
        PRIMARY KEY (cycle_id, record_id),
        UNIQUE (cycle_id, cycle_order),
        FOREIGN KEY (cycle_id) REFERENCES cycle_heads(cycle_id)
    ) WITHOUT ROWID;
";

const CANONICAL_SOURCES_NO_UPDATE_SCHEMA_V1: &str = "
    CREATE TRIGGER canonical_sources_no_update
    BEFORE UPDATE ON canonical_sources
    BEGIN
        SELECT RAISE(ABORT, 'canonical_sources is append-only');
    END;
";

const CANONICAL_SOURCES_NO_DELETE_SCHEMA_V1: &str = "
    CREATE TRIGGER canonical_sources_no_delete
    BEFORE DELETE ON canonical_sources
    BEGIN
        SELECT RAISE(ABORT, 'canonical_sources is append-only');
    END;
";

const CANONICAL_SOURCES_GUARD_HEAD_SCHEMA_V1: &str = "
    CREATE TRIGGER canonical_sources_guard_head
    BEFORE INSERT ON canonical_sources
    WHEN NOT EXISTS (
        SELECT 1
        FROM cycle_heads
        WHERE cycle_id = NEW.cycle_id
          AND last_order = NEW.cycle_order
          AND state_hash = NEW.after_state_hash
    )
    BEGIN
        SELECT RAISE(ABORT, 'canonical source does not match committed head');
    END;
";

const CYCLE_HEADS_NO_DELETE_SCHEMA_V1: &str = "
    CREATE TRIGGER cycle_heads_no_delete
    BEFORE DELETE ON cycle_heads
    BEGIN
        SELECT RAISE(ABORT, 'cycle_heads cannot be deleted');
    END;
";

const CYCLE_HEADS_STEP_ONLY_SCHEMA_V1: &str = "
    CREATE TRIGGER cycle_heads_step_only
    BEFORE UPDATE ON cycle_heads
    WHEN NEW.cycle_id != OLD.cycle_id OR NEW.last_order != OLD.last_order + 1
    BEGIN
        SELECT RAISE(ABORT, 'cycle head must advance by exactly one');
    END;
";

#[derive(Clone, Copy)]
struct SchemaObjectV1 {
    object_type: &'static str,
    name: &'static str,
    table_name: &'static str,
    sql: &'static str,
}

const SCHEMA_V1: [SchemaObjectV1; 7] = [
    SchemaObjectV1 {
        object_type: "table",
        name: "cycle_heads",
        table_name: "cycle_heads",
        sql: CYCLE_HEADS_SCHEMA_V1,
    },
    SchemaObjectV1 {
        object_type: "table",
        name: "canonical_sources",
        table_name: "canonical_sources",
        sql: CANONICAL_SOURCES_SCHEMA_V1,
    },
    SchemaObjectV1 {
        object_type: "trigger",
        name: "canonical_sources_no_update",
        table_name: "canonical_sources",
        sql: CANONICAL_SOURCES_NO_UPDATE_SCHEMA_V1,
    },
    SchemaObjectV1 {
        object_type: "trigger",
        name: "canonical_sources_no_delete",
        table_name: "canonical_sources",
        sql: CANONICAL_SOURCES_NO_DELETE_SCHEMA_V1,
    },
    SchemaObjectV1 {
        object_type: "trigger",
        name: "canonical_sources_guard_head",
        table_name: "canonical_sources",
        sql: CANONICAL_SOURCES_GUARD_HEAD_SCHEMA_V1,
    },
    SchemaObjectV1 {
        object_type: "trigger",
        name: "cycle_heads_no_delete",
        table_name: "cycle_heads",
        sql: CYCLE_HEADS_NO_DELETE_SCHEMA_V1,
    },
    SchemaObjectV1 {
        object_type: "trigger",
        name: "cycle_heads_step_only",
        table_name: "cycle_heads",
        sql: CYCLE_HEADS_STEP_ONLY_SCHEMA_V1,
    },
];

const READ_SOURCE_SQL: &str = "
    SELECT
        cycle_id, record_id, cycle_order, source_ref, stage, role, kind, captured_at,
        runtime_session_status, runtime_session_value,
        runtime_turn_status, runtime_turn_value,
        logical_agent_status, logical_agent_value,
        runtime_agent_status, runtime_agent_value,
        parent_logical_status, parent_logical_value,
        related_source_record_ids, payload, payload_hash, envelope_hash,
        before_state_hash, after_state_hash, action
    FROM canonical_sources
    WHERE cycle_id = ?1 AND record_id = ?2
    LIMIT 1
";

const READ_CYCLE_SQL: &str = "
    SELECT
        cycle_id, record_id, cycle_order, source_ref, stage, role, kind, captured_at,
        runtime_session_status, runtime_session_value,
        runtime_turn_status, runtime_turn_value,
        logical_agent_status, logical_agent_value,
        runtime_agent_status, runtime_agent_value,
        parent_logical_status, parent_logical_value,
        related_source_record_ids, payload, payload_hash, envelope_hash,
        before_state_hash, after_state_hash, action
    FROM canonical_sources
    WHERE cycle_id = ?1
    ORDER BY cycle_order ASC
";

/// V1 canonical-evidence store backed by one explicit disposable `SQLite` file.
pub struct SqliteCanonicalEvidenceStore {
    connection: Mutex<Connection>,
    diagnostics: LockDiagnostics,
}

impl SqliteCanonicalEvidenceStore {
    /// Reads one verified cycle and computes report anchors from its original SQLite action bytes.
    pub fn load_report_cycle(
        path: &Path,
        cycle: &str,
    ) -> CanonicalStoreResult<(Vec<StoredCanonicalSource>, Vec<Sha256Digest>)> {
        use ody_domain::project_history_hash::{CanonicalPrefixRecordV1, CanonicalPrefixV1};
        let (raw, app, version) = {
            let (mut connection, _, _diagnostic) = Self::read_only_connection(path, Some(cycle))?;
            let transaction =
                connection
                    .transaction_with_behavior(TransactionBehavior::Deferred)
                    .map_err(|e| sqlite_storage_error("report snapshot cannot begin", e))?;
            validate_schema(&transaction)?;
            let ids = read_cycle_ids_from(&transaction)?;
            match ids.as_slice() {
                [] => return Ok((Vec::new(), Vec::new())),
                [id] if id == cycle => (),
                [id] => {
                    return Err(integrity_error(format!(
                        "cycle directory identity {cycle:?} does not match stored identity {id:?}"
                    )));
                }
                _ => {
                    return Err(integrity_error(format!(
                        "canonical database must contain exactly one cycle identity; observed {}",
                        ids.len()
                    )));
                }
            }
            let (app, version) = read_store_identity(&transaction)?;
            let raw = capture_cycle_from(&transaction, cycle)?;
            transaction
                .commit()
                .map_err(|e| sqlite_storage_error("report snapshot cannot commit", e))?;
            (raw, app, version)
        };
        let mut prefix = CanonicalPrefixV1::genesis(app, version, cycle)
            .map_err(|e| integrity_error(e.to_string()))?;
        let mut digests = Vec::with_capacity(raw.rows.len());
        let mut records = Vec::with_capacity(raw.rows.len());
        for row in raw.rows {
            let CanonicalPrefixRecord { source, action_bytes } = decode_prefix_record(row)?;
            let entry = CanonicalPrefixRecordV1::new(
                source.order().get(),
                source.source().record_id(),
                source.source().envelope_hash(),
                source.before_state().digest(),
                source.after_state().digest(),
                action_bytes.as_deref(),
            )
            .map_err(|e| integrity_error(e.to_string()))?;
            prefix = prefix.advance(&entry).map_err(|e| integrity_error(e.to_string()))?;
            digests.push(prefix.digest());
            records.push(source);
        }
        validate_ordered_cycle(cycle, &records, raw.head)?;
        Ok((records, digests))
    }

    /// Creates a new disposable file and initializes exactly the v1 schema.
    ///
    /// The path must not already exist. Parent directories are not created and no fallback or
    /// default path is used.
    ///
    /// # Errors
    ///
    /// Returns a typed storage or integrity error if the path cannot be exclusively created or the
    /// exact v1 schema cannot be initialized and read back.
    pub fn create_new(path: impl AsRef<Path>) -> CanonicalStoreResult<Self> {
        let path = path.as_ref();
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let reservation =
            options.open(path).map_err(|error| {
                storage_error(format!(
                    "disposable canonical evidence file cannot be created at {}: {error}",
                    path.display()
                ))
            })?;
        drop(reservation);

        let result = (|| {
            let diagnostics = LockDiagnostics::new(path, "read_write");
            let _diagnostic = diagnostics.enter("create_new", None, None);
            let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
            let mut connection = Connection::open_with_flags(path, flags).map_err(|error| {
                lock_diagnostics::record_error("open_connection", &error);
                storage_error(format!(
                    "new disposable canonical evidence file cannot be opened at {}: {error}",
                    path.display()
                ))
            })?;
            configure_connection(&connection)?;
            initialize_schema(&mut connection)?;
            validate_schema(&connection)?;
            validate_all_cycles_snapshot(&mut connection)?;
            Ok(Self { connection: Mutex::new(connection), diagnostics })
        })();

        if result.is_err() {
            let _ = std::fs::remove_file(path);
        }
        result
    }

    /// Opens an existing writable disposable file only when it is exactly the v1 store.
    ///
    /// This method never creates or migrates a file.
    ///
    /// # Errors
    ///
    /// Returns a typed storage or integrity error when the path is absent, is not a regular file,
    /// cannot be opened for writing, or does not have the exact v1 identity and schema.
    pub fn open_existing(path: impl AsRef<Path>) -> CanonicalStoreResult<Self> {
        let path = path.as_ref();
        let metadata = std::fs::symlink_metadata(path).map_err(|error| {
            storage_error(format!(
                "disposable canonical evidence file is unavailable at {}: {error}",
                path.display()
            ))
        })?;
        if !metadata.file_type().is_file() {
            return Err(storage_error(format!(
                "disposable canonical evidence path is not a regular file: {}",
                path.display()
            )));
        }

        let diagnostics = LockDiagnostics::new(path, "read_write");
        let _diagnostic = diagnostics.enter("open_existing", None, None);
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut connection = Connection::open_with_flags(path, flags).map_err(|error| {
            lock_diagnostics::record_error("open_connection", &error);
            storage_error(format!(
                "existing disposable canonical evidence file cannot be opened at {}: {error}",
                path.display()
            ))
        })?;
        configure_connection(&connection)?;
        validate_schema(&connection)?;
        validate_all_cycles_snapshot(&mut connection)?;
        Ok(Self { connection: Mutex::new(connection), diagnostics })
    }

    /// Opens an existing canonical-evidence file through a physically read-only, query-only
    /// connection.
    ///
    /// This boundary never creates, migrates, journals, or otherwise writes the supplied file.
    /// The operating-system `READ_ONLY` flag and `SQLite`'s connection-local `query_only` guard are
    /// both enabled before schema and cycle validation. Best-effort diagnostic JSON files may be
    /// written to the separate `<database>.lock-diagnostics` directory, never to SQLite sidecars.
    ///
    /// # Errors
    ///
    /// Returns a typed storage or integrity error when the path is absent, is a symlink or another
    /// non-regular file, cannot be opened read-only, or does not have the exact v1 identity,
    /// schema, and replay-valid cycle contents.
    pub fn open_read_only(path: impl AsRef<Path>) -> CanonicalStoreResult<Self> {
        Self::open_read_only_snapshot(path.as_ref(), None).map(|(store, _)| store)
    }

    /// Opens and validates the whole database once, retaining the selected immutable snapshot.
    /// Every call opens a fresh read-only connection and preserves rejection of corrupt siblings.
    pub fn load_snapshot(
        path: impl AsRef<Path>,
        cycle_id: &str,
    ) -> CanonicalStoreResult<CanonicalCycleSnapshot> {
        if cycle_id.trim().is_empty() || cycle_id.contains('\0') {
            return Err(integrity_error("cycle_id must be nonblank and NUL-free"));
        }
        let (_, snapshot) = Self::open_read_only_snapshot(path.as_ref(), Some(cycle_id))?;
        snapshot.ok_or_else(|| integrity_error("selected canonical snapshot was not retained"))
    }

    fn open_read_only_snapshot(
        path: &Path,
        selected: Option<&str>,
    ) -> CanonicalStoreResult<(Self, Option<CanonicalCycleSnapshot>)> {
        let (mut connection, diagnostics, _diagnostic) = Self::read_only_connection(path, None)?;
        validate_schema(&connection)?;
        let snapshot = validate_all_cycles_retaining(&mut connection, selected)?;
        Ok((Self { connection: Mutex::new(connection), diagnostics }, snapshot))
    }

    fn read_only_connection(path: &Path, report_cycle: Option<&str>) -> CanonicalStoreResult<(Connection, LockDiagnostics, lock_diagnostics::OperationGuard)> {
        let metadata = std::fs::symlink_metadata(path).map_err(|error| {
            storage_error(format!(
                "read-only canonical evidence file is unavailable at {}: {error}",
                path.display()
            ))
        })?;
        if !metadata.file_type().is_file() {
            return Err(storage_error(format!(
                "read-only canonical evidence path is not a regular file: {}",
                path.display()
            )));
        }

        let diagnostics = LockDiagnostics::new(path, "read_only");
        let operation = if report_cycle.is_some() { "load_report_cycle" } else { "open_read_only" };
        let guard = diagnostics.enter(operation, report_cycle, None);
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let connection = Connection::open_with_flags(path, flags).map_err(|error| {
            lock_diagnostics::record_error("open_connection", &error);
            storage_error(format!(
                "canonical evidence file cannot be opened read-only at {}: {error}",
                path.display()
            ))
        })?;
        configure_connection(&connection)?;
        configure_query_only(&connection)?;
        Ok((connection, diagnostics, guard))
    }

    /// Reads every exact cycle identity stored in this database in lexical order.
    ///
    /// This API does not infer an identity from a filename or caller input. Both head and source
    /// tables participate so an internally inconsistent half-cycle remains visible to the
    /// integrity validator instead of being silently omitted.
    ///
    /// # Errors
    ///
    /// Returns a typed storage or integrity error when the catalog cannot be read or decoded.
    pub fn read_cycle_ids(&self) -> CanonicalStoreResult<Vec<String>> {
        let mut connection = self.connection()?;
        let _diagnostic = self.diagnostics.enter("read_cycle_ids", None, None);
        lock_diagnostics::phase("begin_deferred", &connection, None);
        let transaction =
            connection.transaction_with_behavior(TransactionBehavior::Deferred).map_err(
                |error| sqlite_storage_error("cycle catalog transaction cannot begin", error),
            )?;
        lock_diagnostics::phase("read_catalog", &transaction, None);
        let cycle_ids = read_cycle_ids_from(&transaction)?;
        lock_diagnostics::phase("commit", &transaction, None);
        transaction.commit().map_err(|error| {
            sqlite_storage_error("cycle catalog transaction cannot commit", error)
        })?;
        Ok(cycle_ids)
    }

    fn connection(&self) -> CanonicalStoreResult<MutexGuard<'_, Connection>> {
        self.connection.lock().map_err(|error| {
            storage_error(format!("canonical evidence store lock is poisoned: {error}"))
        })
    }
}

impl CanonicalEvidenceStore for SqliteCanonicalEvidenceStore {
    fn commit(
        &self,
        command: &CanonicalSourceCommit,
    ) -> CanonicalStoreResult<CanonicalCommitReceipt> {
        let cycle_id = command.source().cycle_id();
        let record_id = command.source().record_id();
        let _diagnostic = self.diagnostics.enter("commit", Some(cycle_id), Some(record_id));
        // Own one exact database image, then release BOTH SQLite and the connection mutex.
        // Source decoding and business validation must not serialize unrelated writers.
        let snapshot = {
            let mut connection = self.connection()?;
            lock_diagnostics::phase("begin_deferred", &connection, None);
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Deferred).map_err(
                    |error| sqlite_storage_error("commit preparation cannot begin", error),
                )?;
            let snapshot = capture_cycle_from(&transaction, cycle_id)?;
            transaction.commit().map_err(|error| {
                sqlite_storage_error("commit preparation read cannot finish", error)
            })?;
            lock_diagnostics::phase("decode_and_validate_cycle", &connection, Some(cycle_id));
            snapshot
        };
        let prepared = prepare_commit(command, &snapshot);

        let mut connection = self.connection()?;
        lock_diagnostics::phase("begin_immediate", &connection, None);
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| sqlite_storage_error("canonical transaction cannot begin", error))?;

        // The final proof uses every persisted column, not just order/state or stored hashes.
        // This also catches same-head edits made between capture and write-lock acquisition.
        let current = capture_cycle_from(&transaction, cycle_id)?;
        let current_head = current.head;
        if current != snapshot {
            let rolled_back = transaction.execute_batch("ROLLBACK").is_ok();
            let ended = transaction.is_autocommit();
            drop(transaction);
            if !rolled_back || !ended {
                return Err(storage_error(
                    "changed-prefix transaction could not be confirmed closed before validation",
                ));
            }
            let no_commit = rolled_back
                && ended
                && source_absent_and_head_unchanged(
                    &mut connection,
                    cycle_id,
                    record_id,
                    current_head,
                )
                .unwrap_or(false);
            lock_diagnostics::phase("decode_and_validate_cycle", &connection, Some(cycle_id));
            drop(connection);
            // A competing exact replay is still idempotent. Validate its captured image only
            // after releasing the write transaction; never retry the append automatically.
            let records = validate_cycle_snapshot(cycle_id, current)?;
            if let Some(stored) = records.iter().find(|r| r.source().record_id() == record_id) {
                return replay_receipt(stored, command);
            }
            let error = head_conflict(command, current_head, "canonical prefix changed during commit preparation");
            return Err(if no_commit {
                error.with_commit_effect(CanonicalCommitEffect::ConfirmedNoCommit)
            } else {
                error
            });
        }
        let receipt = match prepared {
            Ok(receipt) => receipt,
            Err(error) => {
                let rolled_back = transaction.execute_batch("ROLLBACK").is_ok();
                let ended = transaction.is_autocommit();
                drop(transaction);
                let no_commit = rolled_back
                    && ended
                    && source_absent_and_head_unchanged(
                        &mut connection,
                        cycle_id,
                        record_id,
                        current_head,
                    )
                    .unwrap_or(false);
                return Err(if no_commit && (error.kind() == CanonicalStoreErrorKind::StaleHead || error.is_compact_pending()) {
                    error.with_commit_effect(CanonicalCommitEffect::ConfirmedNoCommit)
                } else {
                    error
                });
            }
        };
        if receipt.disposition() == CommitDisposition::AlreadyPresent {
            return Ok(receipt);
        }
        // Removing full post-write replay relies on these exact append-only definitions.
        // Do not run whole-database quick_check or history validation in the write section.
        read_store_identity(&transaction)?;
        validate_schema_objects(&transaction)?;
        validate_related_sources(&transaction, command.source())?;
        let next_order = receipt.order();
        lock_diagnostics::phase("write_head_and_source", &transaction, None);
        write_head(&transaction, command, current_head, next_order)?;
        insert_source(&transaction, command, next_order)?;

        let stored = read_source_from(&transaction, cycle_id, record_id)?.ok_or_else(|| {
            integrity_error("new canonical source was not visible inside its transaction")
        })?;
        if stored.order() != next_order || !stored.matches_commit(command) {
            return Err(integrity_error(
                "new canonical source did not exactly match its transactional readback",
            ));
        }
        let head = read_head_from(&transaction, cycle_id)?.ok_or_else(|| {
            integrity_error("new canonical cycle head was not visible inside its transaction")
        })?;
        if head.last_order() != next_order || head.state() != command.after_state() {
            return Err(integrity_error(
                "canonical cycle head did not exactly match its transactional readback",
            ));
        }
        lock_diagnostics::phase("commit", &transaction, None);
        if let Err(error) = transaction.execute_batch("COMMIT") {
            let failure = sqlite_storage_error("canonical transaction cannot commit", error);
            let rolled_back = transaction.execute_batch("ROLLBACK").is_ok();
            let ended = transaction.is_autocommit();
            drop(transaction);
            let no_commit = rolled_back
                && ended
                && source_absent_and_head_unchanged(
                    &mut connection,
                    cycle_id,
                    record_id,
                    current_head,
                )
                .unwrap_or(false);
            return Err(if no_commit {
                failure.with_commit_effect(CanonicalCommitEffect::ConfirmedNoCommit)
            } else {
                failure
            });
        }
        drop(transaction);
        Ok(receipt)
    }

    fn read_source(
        &self,
        cycle_id: &str,
        record_id: &str,
    ) -> CanonicalStoreResult<Option<StoredCanonicalSource>> {
        let connection = self.connection()?;
        let _diagnostic = self.diagnostics.enter("read_source", Some(cycle_id), Some(record_id));
        lock_diagnostics::phase("read_source", &connection, None);
        read_source_from(&connection, cycle_id, record_id)
    }

    fn read_cycle(&self, cycle_id: &str) -> CanonicalStoreResult<Vec<StoredCanonicalSource>> {
        let mut connection = self.connection()?;
        let _diagnostic = self.diagnostics.enter("read_cycle", Some(cycle_id), None);
        lock_diagnostics::phase("begin_deferred", &connection, None);
        let transaction =
            connection.transaction_with_behavior(TransactionBehavior::Deferred).map_err(
                |error| sqlite_storage_error("canonical read transaction cannot begin", error),
            )?;
        let snapshot = capture_cycle_from(&transaction, cycle_id)?;
        lock_diagnostics::phase("commit", &transaction, None);
        transaction.commit().map_err(|error| {
            sqlite_storage_error("canonical read transaction cannot commit", error)
        })?;
        lock_diagnostics::phase("decode_and_validate_cycle", &connection, Some(cycle_id));
        drop(connection);
        validate_cycle_snapshot(cycle_id, snapshot)
    }

    fn read_head(&self, cycle_id: &str) -> CanonicalStoreResult<Option<CanonicalCycleHead>> {
        let mut connection = self.connection()?;
        let _diagnostic = self.diagnostics.enter("read_head", Some(cycle_id), None);
        lock_diagnostics::phase("begin_deferred", &connection, None);
        let transaction =
            connection.transaction_with_behavior(TransactionBehavior::Deferred).map_err(
                |error| sqlite_storage_error("canonical head transaction cannot begin", error),
            )?;
        lock_diagnostics::phase("read_head", &transaction, None);
        let head = read_head_from(&transaction, cycle_id)?;
        if let Some(head) = head {
            validate_head_source(&transaction, cycle_id, head)?;
        }
        lock_diagnostics::phase("commit", &transaction, None);
        transaction.commit().map_err(|error| {
            sqlite_storage_error("canonical head transaction cannot commit", error)
        })?;
        Ok(head)
    }
}

impl CanonicalPrefixSnapshotReader for SqliteCanonicalEvidenceStore {
    fn read_prefix_snapshot(
        &self,
        logical_cycle_id: &str,
        anchor_order: NonZeroU64,
        anchor_record_id: &str,
    ) -> CanonicalStoreResult<CanonicalPrefixSnapshot> {
        let mut connection = self.connection()?;
        let _diagnostic = self.diagnostics.enter(
            "read_prefix_snapshot",
            Some(logical_cycle_id),
            Some(anchor_record_id),
        );
        lock_diagnostics::phase("begin_deferred", &connection, None);
        let transaction =
            connection.transaction_with_behavior(TransactionBehavior::Deferred).map_err(
                |error| sqlite_storage_error("canonical prefix transaction cannot begin", error),
            )?;
        let (application_id, user_version) = read_store_identity(&transaction)?;
        let snapshot = capture_cycle_from(&transaction, logical_cycle_id)?;

        let mut statement = transaction
            .prepare(
                "SELECT record_id, cycle_order, action FROM canonical_sources
                 WHERE cycle_id = ?1 AND cycle_order <= ?2 ORDER BY cycle_order ASC",
            )
            .map_err(|error| {
                sqlite_storage_error("canonical prefix BLOB read cannot prepare", error)
            })?;
        let raw = statement
            .query_map(params![logical_cycle_id, sqlite_order(anchor_order)?], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                ))
            })
            .map_err(|error| {
                sqlite_storage_error("canonical prefix BLOB read cannot execute", error)
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| {
                sqlite_integrity_error("canonical prefix BLOB cannot decode", error)
            })?;
        drop(statement);
        lock_diagnostics::phase("commit", &transaction, None);
        transaction.commit().map_err(|error| {
            sqlite_storage_error("canonical prefix transaction cannot commit", error)
        })?;
        lock_diagnostics::phase("decode_and_validate_cycle", &connection, Some(logical_cycle_id));
        drop(connection);

        let records = validate_cycle_snapshot(logical_cycle_id, snapshot)?;
        let anchor_index = usize::try_from(anchor_order.get() - 1)
            .map_err(|_| integrity_error("canonical prefix anchor order does not fit memory"))?;
        records
            .get(anchor_index)
            .filter(|record| {
                record.order() == anchor_order && record.source().record_id() == anchor_record_id
            })
            .ok_or_else(|| {
                integrity_error("canonical prefix anchor does not match ordered readback")
            })?;
        if raw.len() != anchor_index + 1 {
            return Err(integrity_error("canonical prefix BLOB count differs from typed readback"));
        }
        let mut prefix = Vec::with_capacity(raw.len());
        for (source, (record_id, order, action_bytes)) in
            records.into_iter().take(raw.len()).zip(raw)
        {
            let decoded =
                action_bytes.as_deref().map(PersistedCycleAction::decode).transpose().map_err(
                    |error| integrity_error(format!("stored prefix action is invalid: {error}")),
                )?;
            if source.source().record_id() != record_id
                || source.order() != nonzero_order(order)?
                || source.action() != decoded.as_ref()
            {
                return Err(integrity_error("canonical prefix typed and raw records differ"));
            }
            prefix.push(CanonicalPrefixRecord { source, action_bytes });
        }
        Ok(CanonicalPrefixSnapshot { application_id, user_version, records: prefix })
    }
}

fn configure_connection(connection: &Connection) -> CanonicalStoreResult<()> {
    connection
        .busy_timeout(Duration::from_secs(1))
        .map_err(|error| sqlite_storage_error("busy timeout cannot be configured", error))?;
    connection
        .pragma_update(None, "foreign_keys", true)
        .map_err(|error| sqlite_storage_error("foreign keys cannot be enabled", error))?;
    Ok(())
}

fn configure_query_only(connection: &Connection) -> CanonicalStoreResult<()> {
    connection
        .pragma_update(None, "query_only", true)
        .map_err(|error| sqlite_storage_error("query-only mode cannot be enabled", error))?;
    let enabled: i64 = connection
        .pragma_query_value(None, "query_only", |row| row.get(0))
        .map_err(|error| sqlite_storage_error("query-only mode cannot be read back", error))?;
    if enabled != 1 {
        return Err(storage_error("query-only mode did not remain enabled"));
    }
    Ok(())
}

fn initialize_schema(connection: &mut Connection) -> CanonicalStoreResult<()> {
    lock_diagnostics::phase("begin_immediate", connection, None);
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| sqlite_storage_error("schema transaction cannot begin", error))?;
    transaction
        .pragma_update(None, "application_id", APPLICATION_ID)
        .map_err(|error| sqlite_storage_error("application_id cannot be set", error))?;
    transaction
        .pragma_update(None, "user_version", USER_VERSION)
        .map_err(|error| sqlite_storage_error("user_version cannot be set", error))?;
    for object in SCHEMA_V1 {
        transaction.execute_batch(object.sql).map_err(|error| {
            sqlite_storage_error(
                &format!("v1 schema object {:?} cannot be created", object.name),
                error,
            )
        })?;
    }
    lock_diagnostics::phase("commit", &transaction, None);
    transaction
        .commit()
        .map_err(|error| sqlite_storage_error("v1 schema cannot be committed", error))
}

fn validate_schema(connection: &Connection) -> CanonicalStoreResult<()> {
    lock_diagnostics::phase("validate_schema", connection, None);
    read_store_identity(connection)?;
    validate_schema_objects(connection)?;

    let quick_check: String =
        connection
            .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
            .map_err(|error| sqlite_integrity_error("quick_check cannot run", error))?;
    if quick_check != "ok" {
        return Err(integrity_error(format!("quick_check failed: {quick_check}")));
    }
    let foreign_key_failure: Option<String> = connection
        .query_row("PRAGMA foreign_key_check", [], |row| row.get(0))
        .optional()
        .map_err(|error| sqlite_integrity_error("foreign_key_check cannot run", error))?;
    if let Some(table) = foreign_key_failure {
        return Err(integrity_error(format!("foreign key integrity failed for table {table:?}")));
    }
    Ok(())
}

fn read_store_identity(connection: &Connection) -> CanonicalStoreResult<(u32, u32)> {
    let application_id: i64 =
        connection
            .query_row("PRAGMA application_id", [], |row| row.get(0))
            .map_err(|error| sqlite_integrity_error("application_id cannot be read", error))?;
    let user_version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|error| sqlite_integrity_error("user_version cannot be read", error))?;
    let application_id = u32::try_from(application_id)
        .map_err(|_| integrity_error("application_id is not a nonnegative u32"))?;
    let user_version = u32::try_from(user_version)
        .map_err(|_| integrity_error("user_version is not a nonnegative u32"))?;
    if i64::from(application_id) != APPLICATION_ID {
        return Err(integrity_error(format!(
            "unexpected application_id {application_id}; expected {APPLICATION_ID}"
        )));
    }
    if i64::from(user_version) != USER_VERSION {
        return Err(integrity_error(format!(
            "unsupported user_version {user_version}; expected {USER_VERSION}"
        )));
    }
    Ok((application_id, user_version))
}

#[derive(Debug)]
struct StoredSchemaObject {
    object_type: String,
    name: String,
    table_name: String,
    sql: String,
}

fn validate_schema_objects(connection: &Connection) -> CanonicalStoreResult<()> {
    let mut statement = connection
        .prepare(
            "SELECT type, name, tbl_name, sql
             FROM sqlite_schema
             WHERE name NOT GLOB 'sqlite_*' AND sql IS NOT NULL
             ORDER BY type, name",
        )
        .map_err(|error| sqlite_integrity_error("schema catalog cannot be prepared", error))?;
    let actual = statement
        .query_map([], |row| {
            Ok(StoredSchemaObject {
                object_type: row.get(0)?,
                name: row.get(1)?,
                table_name: row.get(2)?,
                sql: row.get(3)?,
            })
        })
        .map_err(|error| sqlite_integrity_error("schema catalog cannot be read", error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| sqlite_integrity_error("schema object cannot be read", error))?;
    if actual.len() != SCHEMA_V1.len() {
        return Err(integrity_error(format!(
            "unexpected v1 schema object count {}; expected {}",
            actual.len(),
            SCHEMA_V1.len()
        )));
    }

    for expected in SCHEMA_V1 {
        let Some(found) = actual.iter().find(|object| {
            object.object_type == expected.object_type && object.name == expected.name
        }) else {
            return Err(integrity_error(format!(
                "required v1 schema object {:?} {:?} is missing",
                expected.object_type, expected.name
            )));
        };
        if found.table_name != expected.table_name
            || normalize_schema_sql(&found.sql) != normalize_schema_sql(expected.sql)
        {
            return Err(integrity_error(format!(
                "v1 schema object {:?} {:?} does not match its exact definition",
                expected.object_type, expected.name
            )));
        }
    }
    Ok(())
}

fn normalize_schema_sql(sql: &str) -> String {
    sql.trim().trim_end_matches(';').split_whitespace().collect::<Vec<_>>().join(" ")
}

fn source_absent_and_head_unchanged(
    connection: &mut Connection,
    cycle_id: &str,
    record_id: &str,
    expected_head: Option<CanonicalCycleHead>,
) -> CanonicalStoreResult<bool> {
    let readback = connection
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(|error| sqlite_storage_error("commit failure readback cannot begin", error))?;
    let source = read_source_from(&readback, cycle_id, record_id)?;
    let head = read_head_from(&readback, cycle_id)?;
    readback
        .commit()
        .map_err(|error| sqlite_storage_error("commit failure readback cannot finish", error))?;
    Ok(source.is_none() && head == expected_head)
}

fn next_order_for(
    command: &CanonicalSourceCommit,
    head: Option<CanonicalCycleHead>,
) -> CanonicalStoreResult<NonZeroU64> {
    match head {
        None => {
            let start = CycleStateFingerprint::of(CycleState::start());
            if command.expected_previous_order() != 0 || command.before_state() != start {
                return Err(stale_head_error(
                    "first canonical append requires order zero and the sealed Stage 1 start state",
                ));
            }
            Ok(NonZeroU64::MIN)
        }
        Some(head)
            if command.expected_previous_order() == head.last_order().get()
                && command.before_state() == head.state() =>
        {
            head.last_order()
                .get()
                .checked_add(1)
                .and_then(NonZeroU64::new)
                .ok_or_else(|| integrity_error("per-cycle canonical order overflow"))
        }
        Some(head) => Err(head_conflict(command, Some(head),
            "expected per-cycle order or before-state fingerprint does not match the committed head")),
    }
}

fn head_conflict(command: &CanonicalSourceCommit, head: Option<CanonicalCycleHead>, detail: &str) -> CanonicalStoreError {
    stale_head_error(format!("{detail}; source={}; expected_order={}; expected_state={}; observed_order={}; observed_state={}",
        command.source().record_id(), command.expected_previous_order(), command.before_state().digest(),
        head.map_or(0, |h| h.last_order().get()),
        head.map_or_else(|| "absent".to_owned(), |h| h.state().digest().to_string())))
}

fn write_head(
    connection: &Connection,
    command: &CanonicalSourceCommit,
    current: Option<CanonicalCycleHead>,
    next_order: NonZeroU64,
) -> CanonicalStoreResult<()> {
    let cycle_id = command.source().cycle_id();
    let next_order = sqlite_order(next_order)?;
    let after_state = command.after_state().digest().as_bytes().to_vec();
    let changed = match current {
        None => connection.execute(
            "INSERT INTO cycle_heads (cycle_id, last_order, state_hash) VALUES (?1, ?2, ?3)",
            params![cycle_id, next_order, after_state],
        ),
        Some(head) => connection.execute(
            "UPDATE cycle_heads
             SET last_order = ?1, state_hash = ?2
             WHERE cycle_id = ?3 AND last_order = ?4 AND state_hash = ?5",
            params![
                next_order,
                after_state,
                cycle_id,
                sqlite_order(head.last_order())?,
                head.state().digest().as_bytes().to_vec(),
            ],
        ),
    }
    .map_err(|error| sqlite_storage_error("cycle head cannot advance", error))?;
    if changed != 1 {
        return Err(stale_head_error("cycle head compare-and-set did not update exactly one row"));
    }
    Ok(())
}

fn insert_source(
    connection: &Connection,
    command: &CanonicalSourceCommit,
    order: NonZeroU64,
) -> CanonicalStoreResult<()> {
    let source = command.source();
    let runtime = source.runtime();
    let (session_status, session_value) = provenance_parts(runtime.runtime_session_ref());
    let (turn_status, turn_value) = provenance_parts(runtime.runtime_turn_ref());
    let (logical_status, logical_value) = provenance_parts(runtime.logical_agent_id());
    let (agent_status, agent_value) = provenance_parts(runtime.runtime_agent_id());
    let (parent_logical_status, parent_logical_value) =
        provenance_parts(runtime.parent_logical_agent_id());
    let related = encode_related_refs(source.related_source_record_ids());
    let action = command.action().map(PersistedCycleAction::encode);

    let changed = connection
        .execute(
            "INSERT INTO canonical_sources (
                cycle_id, record_id, cycle_order, source_ref, stage, role, kind, captured_at,
                runtime_session_status, runtime_session_value,
                runtime_turn_status, runtime_turn_value,
                logical_agent_status, logical_agent_value,
                runtime_agent_status, runtime_agent_value,
                parent_logical_status, parent_logical_value,
                related_source_record_ids, payload, payload_hash, envelope_hash,
                before_state_hash, after_state_hash, action
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25
             )",
            params![
                source.cycle_id(),
                source.record_id(),
                sqlite_order(order)?,
                source.source_ref(),
                i64::from(source.stage().number()),
                role_code(source.role()),
                source_kind_code(source.kind()),
                source.captured_at(),
                session_status,
                session_value,
                turn_status,
                turn_value,
                logical_status,
                logical_value,
                agent_status,
                agent_value,
                parent_logical_status,
                parent_logical_value,
                related,
                source.payload(),
                source.payload_hash().as_bytes().as_slice(),
                source.envelope_hash().as_bytes().as_slice(),
                command.before_state().digest().as_bytes().as_slice(),
                command.after_state().digest().as_bytes().as_slice(),
                action,
            ],
        )
        .map_err(|error| sqlite_storage_error("canonical source cannot be inserted", error))?;
    if changed != 1 {
        return Err(integrity_error("canonical source insert did not affect exactly one row"));
    }
    Ok(())
}

fn validate_related_sources(
    connection: &Connection,
    source: &CanonicalSourceEnvelope,
) -> CanonicalStoreResult<()> {
    for related in source.related_source_record_ids() {
        let exists: bool = connection
            .query_row(
                "SELECT EXISTS (
                    SELECT 1 FROM canonical_sources WHERE cycle_id = ?1 AND record_id = ?2
                 )",
                params![source.cycle_id(), related],
                |row| row.get(0),
            )
            .map_err(|error| {
                sqlite_storage_error("related canonical source cannot be checked", error)
            })?;
        if !exists {
            return Err(CanonicalStoreError::new(
                CanonicalStoreErrorKind::MissingRelatedSource,
                format!(
                    "related source record {related:?} does not exist in cycle {:?}",
                    source.cycle_id()
                ),
            ));
        }
    }
    Ok(())
}

fn validate_pending_control_gate(
    records: &[StoredCanonicalSource],
    command: &CanonicalSourceCommit,
) -> CanonicalStoreResult<()> {
    let mut permission_pending = false;
    let mut compact_pending = false;
    let mut interruption_pending = None::<&str>;
    for record in records {
        match record.action() {
            Some(PersistedCycleAction::Control(action)) => match action.kind() {
                PersistedControlKind::PermissionRequest => permission_pending = true,
                PersistedControlKind::PermissionDecision => permission_pending = false,
                PersistedControlKind::PreCompact => compact_pending = true,
                PersistedControlKind::PostCompact => compact_pending = false,
                PersistedControlKind::Interruption => {
                    permission_pending = false;
                    compact_pending = false;
                    interruption_pending = Some(record.source().record_id());
                }
                PersistedControlKind::OperationalFailureReview | PersistedControlKind::DelegatedRestriction | PersistedControlKind::VerificationExecution | PersistedControlKind::VerificationInputReview | PersistedControlKind::CodeChangeEvidence
                | PersistedControlKind::CycleAuthority
                | PersistedControlKind::UserContinuation
                | PersistedControlKind::RootTurnRecovery
                | PersistedControlKind::PostJudgmentRecovery
                | PersistedControlKind::DelegatedFollowup
                | PersistedControlKind::InitialDispatchReview
                | PersistedControlKind::RuntimeRecovery
                | PersistedControlKind::DelegationRecovery => {}
            },
            Some(PersistedCycleAction::Judgment(action))
                if action.kind() == JudgmentKind::InterruptReceived =>
            {
                interruption_pending = None;
            }
            _ => {}
        }
    }
    let incoming = match command.action() {
        Some(PersistedCycleAction::Control(action)) => Some(action.kind()),
        _ => None,
    };
    let incoming_interruption = incoming == Some(PersistedControlKind::Interruption);
    let incoming_compact = matches!(
        incoming,
        Some(PersistedControlKind::PreCompact | PersistedControlKind::PostCompact)
    );
    let incoming_interrupt_judgment = matches!(
        command.action(),
        Some(PersistedCycleAction::Judgment(action))
            if action.kind() == JudgmentKind::InterruptReceived
    );
    let incoming_termination = matches!(
        command.action(),
        Some(PersistedCycleAction::Judgment(action))
            if action.kind().is_termination()
    );
    if incoming_termination {
        return Ok(());
    }
    let exact_interruption_judgment = match interruption_pending {
        Some(interruption_id) if incoming_interrupt_judgment => interruption_relation_matches(
            records,
            interruption_id,
            command.source().related_source_record_ids(),
        )?,
        _ => false,
    };
    if permission_pending
        && !incoming_interruption
        && !exact_interruption_judgment
        && !incoming_compact
        && incoming != Some(PersistedControlKind::PermissionDecision)
        && incoming != Some(PersistedControlKind::OperationalFailureReview)
    {
        return Err(CanonicalStoreError::new(
            CanonicalStoreErrorKind::ControlGateClosed,
            "pending permission requires its exact decision before another canonical write",
        ));
    }
    if compact_pending
        && !incoming_interruption
        && !exact_interruption_judgment
        && incoming != Some(PersistedControlKind::PostCompact)
    {
        return Err(CanonicalStoreError::pending_compact());
    }
    if interruption_pending.is_some() && !exact_interruption_judgment {
        return Err(CanonicalStoreError::new(
            CanonicalStoreErrorKind::ControlGateClosed,
            "pending interruption requires its exact handoff judgment",
        ));
    }
    Ok(())
}

fn interruption_relation_matches(
    records: &[StoredCanonicalSource],
    interruption_id: &str,
    related: &[String],
) -> CanonicalStoreResult<bool> {
    let mut expected = vec![interruption_id.to_owned()];
    if let Some(return_id) = exact_unjudged_return_id(records)? {
        expected.push(return_id.to_owned());
    }
    Ok(related == expected)
}

fn exact_unjudged_return_id(
    records: &[StoredCanonicalSource],
) -> CanonicalStoreResult<Option<&str>> {
    let mut returns = records.iter().filter(|candidate| {
        ody_application::services::delegated_lifecycle_service::followup::is_return(candidate)
            && !records
                .iter()
                .any(|record| judgment_disposes_return(record, candidate.source().record_id()))
    });
    let result = returns.next();
    if returns.next().is_some() {
        return Err(integrity_error("canonical cycle has ambiguous unjudged returns"));
    }
    Ok(result.map(|record| record.source().record_id()))
}

fn judgment_disposes_return(record: &StoredCanonicalSource, return_id: &str) -> bool {
    if ody_application::services::delegated_lifecycle_service::followup::reviews_result(
        record, return_id,
    ) {
        return true;
    }
    let Some(PersistedCycleAction::Judgment(action)) = record.action() else {
        return false;
    };
    match record.source().related_source_record_ids() {
        [related] => related == return_id,
        [_, related] if action.kind() == JudgmentKind::InterruptReceived => related == return_id,
        _ => false,
    }
}

fn validate_interruption_raw_link(
    records: &[StoredCanonicalSource],
    position: usize,
    record: &StoredCanonicalSource,
    control_kind: Option<PersistedControlKind>,
) -> CanonicalStoreResult<()> {
    if control_kind != Some(PersistedControlKind::Interruption) {
        return Ok(());
    }
    let previous = position
        .checked_sub(1)
        .and_then(|index| records.get(index))
        .ok_or_else(|| integrity_error("interruption raw has no immediately preceding source"))?;
    if record.source().payload().is_empty()
        || record.source().related_source_record_ids() != [previous.source().record_id().to_owned()]
    {
        return Err(integrity_error(
            "interruption raw does not reference the immediately preceding source",
        ));
    }
    Ok(())
}

fn validate_historical_control_gate(
    pending: (bool, bool, Option<&str>),
    incoming: (Option<PersistedControlKind>, bool, bool),
) -> CanonicalStoreResult<()> {
    let (permission_pending, compact_pending, interruption_pending) = pending;
    let (control_kind, interrupt_judgment, interrupt_relation_matches) = incoming;
    let interruption_escape = control_kind == Some(PersistedControlKind::Interruption)
        || (interrupt_judgment && interrupt_relation_matches);
    let compact_boundary = matches!(
        control_kind,
        Some(PersistedControlKind::PreCompact | PersistedControlKind::PostCompact)
    );
    if (permission_pending
        && !interruption_escape
        && !compact_boundary
        && control_kind != Some(PersistedControlKind::PermissionDecision)
        && control_kind != Some(PersistedControlKind::OperationalFailureReview))
        || (compact_pending
            && !interruption_escape
            && control_kind != Some(PersistedControlKind::PostCompact))
        || (interruption_pending.is_some() && (!interrupt_judgment || !interrupt_relation_matches))
        || (interruption_pending.is_none() && interrupt_judgment)
    {
        return Err(integrity_error(
            "canonical source bypasses a pending permission, compact, or interruption gate",
        ));
    }
    Ok(())
}

fn read_source_from(
    connection: &Connection,
    cycle_id: &str,
    record_id: &str,
) -> CanonicalStoreResult<Option<StoredCanonicalSource>> {
    let raw = connection
        .query_row(READ_SOURCE_SQL, params![cycle_id, record_id], raw_source_from_row)
        .optional()
        .map_err(|error| sqlite_storage_error("canonical source cannot be read", error))?;
    raw.map(stored_source_from_raw).transpose()
}

#[derive(PartialEq, Eq)]
struct RawCycleSnapshot {
    rows: Vec<RawStoredSource>,
    head: Option<CanonicalCycleHead>,
}

fn replay_receipt(
    stored: &StoredCanonicalSource,
    command: &CanonicalSourceCommit,
) -> CanonicalStoreResult<CanonicalCommitReceipt> {
    if !stored.matches_commit(command) {
        return Err(CanonicalStoreError::new(
            CanonicalStoreErrorKind::ConflictingReplay,
            format!(
                "record {:?} in cycle {:?} already has different immutable content",
                command.source().record_id(),
                command.source().cycle_id()
            ),
        ));
    }
    Ok(CanonicalCommitReceipt::new(
        CommitDisposition::AlreadyPresent,
        stored.order(),
        stored.source().envelope_hash(),
        stored.after_state(),
    ))
}

/// Pure preparation over owned raw bytes. The result is usable only with this exact snapshot.
fn prepare_commit(
    command: &CanonicalSourceCommit,
    snapshot: &RawCycleSnapshot,
) -> CanonicalStoreResult<CanonicalCommitReceipt> {
    let cycle_id = command.source().cycle_id();
    let mut records = snapshot
        .rows
        .iter()
        .cloned()
        .map(stored_source_from_raw)
        .collect::<CanonicalStoreResult<Vec<_>>>()?;
    let recorded_head = records.last().map(|r| CanonicalCycleHead::new(r.order(), r.after_state()));
    if snapshot.head != recorded_head {
        return Err(integrity_error("prepared cycle head differs from its final stored source"));
    }
    if let Some(stored) =
        records.iter().find(|r| r.source().record_id() == command.source().record_id())
    {
        validate_ordered_cycle(cycle_id, &records, snapshot.head)?;
        return replay_receipt(stored, command);
    }
    let append = (|| {
        command.validate_new_progress().map_err(|error| integrity_error(error.to_string()))?;
        validate_pending_control_gate(&records, command)?;
        if matches!(command.action(), Some(PersistedCycleAction::DelegatedDispatch(action))
            if action.boundary().phase() == ody_domain::canonical_delegation::DelegatedDispatchPhase::PreToolUse)
        {
            ody_application::services::delegated_lifecycle_service::initial_review::validate_pre_authority(command.source(), &records, false)
                .map_err(|error| integrity_error(format!("new delegated Pre lacks instruction authority: {error}")))?;
        }
        for related in command.source().related_source_record_ids() {
            if !records.iter().any(|r| r.source().record_id() == related) {
                return Err(CanonicalStoreError::new(
                    CanonicalStoreErrorKind::MissingRelatedSource,
                    format!(
                        "related source record {related:?} does not exist in cycle {cycle_id:?}"
                    ),
                ));
            }
        }
        next_order_for(command, snapshot.head)
    })();
    let mut head = snapshot.head;
    if let Ok(order) = append {
        records.push(StoredCanonicalSource::new(
            order,
            command.source().clone(),
            command.before_state(),
            command.after_state(),
            command.action().cloned(),
        ));
        head = Some(CanonicalCycleHead::new(order, command.after_state()));
    }
    // Validate the complete proposed history once, including the new transition and its exact
    // earlier prefix. Even a rejected proposal must not conceal corrupt existing history.
    validate_ordered_cycle(cycle_id, &records, head)?;
    let order = append?;
    Ok(CanonicalCommitReceipt::new(
        CommitDisposition::Appended,
        order,
        command.source().envelope_hash(),
        command.after_state(),
    ))
}

fn capture_cycle_from(
    connection: &Connection,
    cycle_id: &str,
) -> CanonicalStoreResult<RawCycleSnapshot> {
    lock_diagnostics::phase("read_rows", connection, Some(cycle_id));
    let mut statement = connection
        .prepare(READ_CYCLE_SQL)
        .map_err(|error| sqlite_storage_error("cycle read cannot be prepared", error))?;
    let rows = statement
        .query_map(params![cycle_id], raw_source_from_row)
        .map_err(|error| sqlite_storage_error("cycle read cannot execute", error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| sqlite_integrity_error("cycle row cannot be decoded", error))?;
    drop(statement);
    let head = read_head_from(connection, cycle_id)?;
    Ok(RawCycleSnapshot { rows, head })
}

fn validate_cycle_snapshot(
    cycle_id: &str,
    snapshot: RawCycleSnapshot,
) -> CanonicalStoreResult<Vec<StoredCanonicalSource>> {
    let RawCycleSnapshot { rows, head } = snapshot;
    let records =
        rows.into_iter().map(stored_source_from_raw).collect::<CanonicalStoreResult<Vec<_>>>()?;
    validate_ordered_cycle(cycle_id, &records, head)?;
    Ok(records)
}

fn read_cycle_ids_from(connection: &Connection) -> CanonicalStoreResult<Vec<String>> {
    let mut statement = connection
        .prepare(
            "SELECT cycle_id FROM cycle_heads
             UNION
             SELECT cycle_id FROM canonical_sources
             ORDER BY cycle_id",
        )
        .map_err(|error| sqlite_integrity_error("cycle catalog cannot be prepared", error))?;
    let cycle_ids = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|error| sqlite_integrity_error("cycle catalog cannot be read", error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| sqlite_integrity_error("cycle identity cannot be decoded", error))?;
    Ok(cycle_ids)
}

fn validate_all_cycles_snapshot(connection: &mut Connection) -> CanonicalStoreResult<()> {
    validate_all_cycles_retaining(connection, None).map(|_| ())
}

fn validate_all_cycles_retaining(
    connection: &mut Connection,
    selected: Option<&str>,
) -> CanonicalStoreResult<Option<CanonicalCycleSnapshot>> {
    lock_diagnostics::phase("begin_deferred", connection, None);
    let transaction =
        connection.transaction_with_behavior(TransactionBehavior::Deferred).map_err(|error| {
            sqlite_storage_error("canonical validation transaction cannot begin", error)
        })?;
    let snapshots = read_cycle_ids_from(&transaction)?
        .into_iter()
        .map(|cycle_id| {
            capture_cycle_from(&transaction, &cycle_id).map(|snapshot| (cycle_id, snapshot))
        })
        .collect::<CanonicalStoreResult<Vec<_>>>()?;
    lock_diagnostics::phase("commit", &transaction, None);
    transaction.commit().map_err(|error| {
        sqlite_storage_error("canonical validation transaction cannot commit", error)
    })?;
    lock_diagnostics::phase("decode_and_validate_cycle", connection, None);
    let mut retained = None;
    for (cycle_id, snapshot) in snapshots {
        if selected == Some(cycle_id.as_str()) {
            let RawCycleSnapshot { rows, head } = snapshot;
            let records = rows.into_iter().map(stored_source_from_raw)
                .collect::<CanonicalStoreResult<Vec<_>>>()?;
            // Keep storage-specific historical gates before application lineage validation.
            // The application produces the state; callers cannot supply a trusted-state flag.
            validate_ordered_rows(&cycle_id, &records, head)?;
            let snapshot = CanonicalCycleSnapshot::replay(records).map_err(|error| {
                integrity_error(format!("canonical stored source lineage is invalid: {error}"))
            })?;
            if !snapshot.records().is_empty() {
                validate_final_cycle_head(head, snapshot.records(), snapshot.state())?;
            }
            retained = Some(snapshot);
        } else {
            validate_cycle_snapshot(&cycle_id, snapshot)?;
        }
    }
    if selected.is_some() && retained.is_none() {
        retained = Some(CanonicalCycleSnapshot::replay(Vec::new()).map_err(|error| {
            integrity_error(format!("empty canonical snapshot cannot replay: {error}"))
        })?);
    }
    Ok(retained)
}

fn read_head_from(
    connection: &Connection,
    cycle_id: &str,
) -> CanonicalStoreResult<Option<CanonicalCycleHead>> {
    let raw = connection
        .query_row(
            "SELECT last_order, state_hash FROM cycle_heads WHERE cycle_id = ?1",
            params![cycle_id],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()
        .map_err(|error| sqlite_storage_error("canonical cycle head cannot be read", error))?;
    raw.map(|(order, state)| {
        Ok(CanonicalCycleHead::new(
            nonzero_order(order)?,
            CycleStateFingerprint::try_from_slice(&state)
                .map_err(|error| integrity_error(format!("invalid head state hash: {error}")))?,
        ))
    })
    .transpose()
}

fn validate_ordered_cycle(
    cycle_id: &str,
    records: &[StoredCanonicalSource],
    head: Option<CanonicalCycleHead>,
) -> CanonicalStoreResult<()> {
    let state = validate_ordered_rows(cycle_id, records, head)?;
    if records.is_empty() {
        return Ok(());
    }
    StoredCanonicalSource::validate_ordered_lineage(records).map_err(|error| {
        integrity_error(format!("canonical stored source lineage is invalid: {error}"))
    })?;
    validate_final_cycle_head(head, records, state)
}

fn validate_ordered_rows(
    cycle_id: &str,
    records: &[StoredCanonicalSource],
    head: Option<CanonicalCycleHead>,
) -> CanonicalStoreResult<CycleState> {
    if records.is_empty() {
        if head.is_some() {
            return Err(integrity_error("cycle head exists without canonical source rows"));
        }
        return Ok(CycleState::start());
    }

    let mut expected_order = 1_u64;
    let mut state = CycleState::start();
    let mut seen_record_ids = HashSet::new();
    let mut permission_pending = false;
    let mut compact_pending = false;
    let mut interruption_pending = None::<String>;
    for (position, record) in records.iter().enumerate() {
        if record.source().cycle_id() != cycle_id
            || record.order().get() != expected_order
            || record.before_state() != CycleStateFingerprint::of(state)
        {
            return Err(integrity_error(
                "canonical cycle rows have a gap or broken state-fingerprint chain",
            ));
        }
        if record
            .source()
            .related_source_record_ids()
            .iter()
            .any(|related| !seen_record_ids.contains(related.as_str()))
        {
            return Err(integrity_error(
                "canonical source references a missing or non-earlier source record",
            ));
        }
        let control_kind = match record.action() {
            Some(PersistedCycleAction::Control(action)) => Some(action.kind()),
            _ => None,
        };
        validate_interruption_raw_link(records, position, record, control_kind)?;
        let interrupt_judgment = matches!(
            record.action(),
            Some(PersistedCycleAction::Judgment(action))
                if action.kind() == JudgmentKind::InterruptReceived
        );
        let termination = matches!(
            record.action(),
            Some(PersistedCycleAction::Judgment(action))
                if action.kind().is_termination()
        );
        let interrupt_relation_matches = match interruption_pending.as_deref() {
            Some(id) if interrupt_judgment => interruption_relation_matches(
                &records[..position],
                id,
                record.source().related_source_record_ids(),
            )?,
            _ => false,
        };
        if !termination {
            validate_historical_control_gate(
                (permission_pending, compact_pending, interruption_pending.as_deref()),
                (control_kind, interrupt_judgment, interrupt_relation_matches),
            )?;
        }
        let next_state = record.validate_replay(state).map_err(|error| {
            integrity_error(format!(
                "canonical stored source/action semantics are invalid: {error}"
            ))
        })?;
        match control_kind {
            Some(PersistedControlKind::PermissionRequest) => permission_pending = true,
            Some(PersistedControlKind::PermissionDecision) => permission_pending = false,
            Some(PersistedControlKind::PreCompact) => compact_pending = true,
            Some(PersistedControlKind::PostCompact) => compact_pending = false,
            Some(PersistedControlKind::Interruption) => {
                permission_pending = false;
                compact_pending = false;
                interruption_pending = Some(record.source().record_id().to_owned());
            }
            _ => {}
        }
        if interrupt_judgment {
            interruption_pending = None;
        }
        if termination {
            permission_pending = false;
            compact_pending = false;
            interruption_pending = None;
        }
        seen_record_ids.insert(record.source().record_id().to_owned());
        expected_order = expected_order
            .checked_add(1)
            .ok_or_else(|| integrity_error("canonical cycle read order overflow"))?;
        state = next_state;
    }
    Ok(state)
}

fn validate_final_cycle_head(
    head: Option<CanonicalCycleHead>,
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> CanonicalStoreResult<()> {
    let last = records.last().expect("nonempty records have a last element");
    match head {
        Some(head)
            if head.last_order() == last.order()
                && head.state() == last.after_state()
                && head.state() == CycleStateFingerprint::of(state) =>
        {
            Ok(())
        }
        _ => Err(integrity_error("canonical cycle head does not match the final ordered source")),
    }
}

fn validate_head_source(
    connection: &Connection,
    cycle_id: &str,
    head: CanonicalCycleHead,
) -> CanonicalStoreResult<()> {
    let after_state: Option<Vec<u8>> = connection
        .query_row(
            "SELECT after_state_hash
             FROM canonical_sources
             WHERE cycle_id = ?1 AND cycle_order = ?2",
            params![cycle_id, sqlite_order(head.last_order())?],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| sqlite_storage_error("head source cannot be read", error))?;
    let Some(after_state) = after_state else {
        return Err(integrity_error("cycle head has no matching final source"));
    };
    let after_state = CycleStateFingerprint::try_from_slice(&after_state)
        .map_err(|error| integrity_error(format!("invalid final source state hash: {error}")))?;
    if after_state != head.state() {
        return Err(integrity_error("cycle head state differs from its matching final source"));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawStoredSource {
    cycle_id: String,
    record_id: String,
    order: i64,
    source_ref: String,
    stage: i64,
    role: i64,
    kind: i64,
    captured_at: String,
    provenance: [(i64, Option<String>); 5],
    related: Vec<u8>,
    payload: Vec<u8>,
    payload_hash: Vec<u8>,
    envelope_hash: Vec<u8>,
    before_state: Vec<u8>,
    after_state: Vec<u8>,
    action: Option<Vec<u8>>,
}

fn raw_source_from_row(row: &Row<'_>) -> rusqlite::Result<RawStoredSource> {
    Ok(RawStoredSource {
        cycle_id: row.get(0)?,
        record_id: row.get(1)?,
        order: row.get(2)?,
        source_ref: row.get(3)?,
        stage: row.get(4)?,
        role: row.get(5)?,
        kind: row.get(6)?,
        captured_at: row.get(7)?,
        provenance: [
            (row.get(8)?, row.get(9)?),
            (row.get(10)?, row.get(11)?),
            (row.get(12)?, row.get(13)?),
            (row.get(14)?, row.get(15)?),
            (row.get(16)?, row.get(17)?),
        ],
        related: row.get(18)?,
        payload: row.get(19)?,
        payload_hash: row.get(20)?,
        envelope_hash: row.get(21)?,
        before_state: row.get(22)?,
        after_state: row.get(23)?,
        action: row.get(24)?,
    })
}

fn stored_source_from_raw(raw: RawStoredSource) -> CanonicalStoreResult<StoredCanonicalSource> {
    Ok(decode_prefix_record(raw)?.source)
}

fn decode_prefix_record(raw: RawStoredSource) -> CanonicalStoreResult<CanonicalPrefixRecord> {
    let action_bytes = raw.action;
    let action = action_bytes
        .as_deref()
        .map(|bytes| {
            PersistedCycleAction::decode(bytes)
                .map_err(|error| integrity_error(format!("stored action is invalid: {error}")))
        })
        .transpose()?;
    let [session, turn, logical, agent, parent_logical] = raw.provenance;
    let runtime = RuntimeProvenance::new(
        provenance_from_parts("runtime_session_ref", session)?,
        provenance_from_parts("runtime_turn_ref", turn)?,
        provenance_from_parts("logical_agent_id", logical)?,
        provenance_from_parts("runtime_agent_id", agent)?,
        provenance_from_parts("parent_logical_agent_id", parent_logical)?,
    );
    let input = CanonicalSourceInput {
        record_id: raw.record_id,
        cycle_id: raw.cycle_id,
        source_ref: raw.source_ref,
        stage: stage_from_code(raw.stage)?,
        role: role_from_code(raw.role)?,
        kind: source_kind_from_stored(raw.kind, action.as_ref())?,
        captured_at: raw.captured_at,
        runtime,
        related_source_record_ids: decode_related_refs(&raw.related)?,
    };
    let source = CanonicalSourceEnvelope::from_stored(
        input,
        raw.payload,
        Sha256Digest::try_from_slice(&raw.payload_hash)
            .map_err(|error| integrity_error(format!("invalid payload hash: {error}")))?,
        Sha256Digest::try_from_slice(&raw.envelope_hash)
            .map_err(|error| integrity_error(format!("invalid envelope hash: {error}")))?,
    )
    .map_err(|error| integrity_error(format!("stored source envelope is invalid: {error}")))?;
    let before_state = CycleStateFingerprint::try_from_slice(&raw.before_state)
        .map_err(|error| integrity_error(format!("invalid before-state hash: {error}")))?;
    let after_state = CycleStateFingerprint::try_from_slice(&raw.after_state)
        .map_err(|error| integrity_error(format!("invalid after-state hash: {error}")))?;
    Ok(CanonicalPrefixRecord {source:StoredCanonicalSource::new(
        nonzero_order(raw.order)?,
        source,
        before_state,
        after_state,
        action,
    ),action_bytes})
}

fn provenance_parts(reference: &ProvenanceRef) -> (i64, Option<&str>) {
    match reference {
        ProvenanceRef::Known(value) => (1, Some(value)),
        ProvenanceRef::Unavailable => (2, None),
        ProvenanceRef::NotApplicable => (3, None),
    }
}

fn provenance_from_parts(
    field: &'static str,
    (status, value): (i64, Option<String>),
) -> CanonicalStoreResult<ProvenanceRef> {
    match (status, value) {
        (1, Some(value)) => ProvenanceRef::known(field, value)
            .map_err(|error| integrity_error(format!("invalid {field}: {error}"))),
        (2, None) => Ok(ProvenanceRef::Unavailable),
        (3, None) => Ok(ProvenanceRef::NotApplicable),
        _ => Err(integrity_error(format!("invalid provenance status/value pair for {field}"))),
    }
}

fn stage_from_code(code: i64) -> CanonicalStoreResult<CanonicalStage> {
    match code {
        1 => Ok(CanonicalStage::UserRequest),
        2 => Ok(CanonicalStage::OrchestraPlan),
        3 => Ok(CanonicalStage::UserApproval),
        4 => Ok(CanonicalStage::ImplementationPlanning),
        5 => Ok(CanonicalStage::Implementation),
        6 => Ok(CanonicalStage::Review),
        7 => Ok(CanonicalStage::Correction),
        8 => Ok(CanonicalStage::Verification),
        9 => Ok(CanonicalStage::ReportClose),
        10 => Ok(CanonicalStage::FinalReport),
        _ => Err(integrity_error(format!("invalid canonical stage code {code}"))),
    }
}

const fn role_code(role: CanonicalRole) -> i64 {
    match role {
        CanonicalRole::User => 1,
        CanonicalRole::Orchestra => 2,
        CanonicalRole::Planning => 3,
        CanonicalRole::Codegen => 4,
        CanonicalRole::Review => 5,
        CanonicalRole::Test => 6,
        CanonicalRole::CycleReport => 7,
    }
}

fn role_from_code(code: i64) -> CanonicalStoreResult<CanonicalRole> {
    match code {
        1 => Ok(CanonicalRole::User),
        2 => Ok(CanonicalRole::Orchestra),
        3 => Ok(CanonicalRole::Planning),
        4 => Ok(CanonicalRole::Codegen),
        5 => Ok(CanonicalRole::Review),
        6 => Ok(CanonicalRole::Test),
        7 => Ok(CanonicalRole::CycleReport),
        _ => Err(integrity_error(format!("invalid canonical role code {code}"))),
    }
}

const fn source_kind_code(kind: CanonicalSourceKind) -> i64 {
    match kind {
        CanonicalSourceKind::UserBoundary => 1,
        CanonicalSourceKind::OrchestraPlan => 2,
        CanonicalSourceKind::UserApproval => 3,
        CanonicalSourceKind::InjectionBundle => 4,
        CanonicalSourceKind::RuntimeIdentityBinding => 5,
        CanonicalSourceKind::AgentReturn => 6,
        // Schema v1 has one root-control discriminator. Pre/Post action bytes provide the
        // unambiguous runtime-boundary distinction when code 7 is read back.
        CanonicalSourceKind::OrchestraJudgment | CanonicalSourceKind::RuntimeBoundary => 7,
        CanonicalSourceKind::ReportClose => 8,
        // Schema v1 reserves physical code 9 for the Stage 10 close boundary. Evidence-only
        // presentation rows have no persisted action, while FinalClose always has its judgment
        // action, so readback can preserve both logical kinds without migrating protected DBs.
        CanonicalSourceKind::FinalClose | CanonicalSourceKind::ReportPresentation => 9,
    }
}

fn source_kind_from_code(code: i64) -> CanonicalStoreResult<CanonicalSourceKind> {
    match code {
        1 => Ok(CanonicalSourceKind::UserBoundary),
        2 => Ok(CanonicalSourceKind::OrchestraPlan),
        3 => Ok(CanonicalSourceKind::UserApproval),
        4 => Ok(CanonicalSourceKind::InjectionBundle),
        5 => Ok(CanonicalSourceKind::RuntimeIdentityBinding),
        6 => Ok(CanonicalSourceKind::AgentReturn),
        7 => Ok(CanonicalSourceKind::OrchestraJudgment),
        8 => Ok(CanonicalSourceKind::ReportClose),
        9 => Ok(CanonicalSourceKind::FinalClose),
        _ => Err(integrity_error(format!("invalid canonical source kind code {code}"))),
    }
}

fn source_kind_from_stored(
    code: i64,
    action: Option<&PersistedCycleAction>,
) -> CanonicalStoreResult<CanonicalSourceKind> {
    if code == 7 && matches!(action, Some(PersistedCycleAction::Control(control))
        if control.kind() == PersistedControlKind::RootTurnRecovery)
    {
        return Ok(CanonicalSourceKind::RuntimeBoundary);
    }
    if code == 7
        && let Some(PersistedCycleAction::Control(control)) = action
        && control.kind() == PersistedControlKind::RuntimeRecovery
    {
        use ody_domain::canonical_recovery::runtime::{
            RuntimeRecoveryEvent, RuntimeRecoveryEvidence,
        };
        let data =
            RuntimeRecoveryEvidence::decode(control.projection_payload()).map_err(|error| {
                integrity_error(format!("invalid stored runtime recovery source: {error}"))
            })?;
        return Ok(match data.event {
            RuntimeRecoveryEvent::RootReview(_) => CanonicalSourceKind::OrchestraJudgment,
            RuntimeRecoveryEvent::ReturnProof(_)
            | RuntimeRecoveryEvent::ExecutionEndProof(_)
            | RuntimeRecoveryEvent::NonExecutionProof(_)
            | RuntimeRecoveryEvent::InterruptedTurn(_) => CanonicalSourceKind::RuntimeBoundary,
        });
    }
    if code == 7
        && let Some(PersistedCycleAction::Control(control)) = action
        && control.kind() == PersistedControlKind::DelegatedFollowup
    {
        use ody_domain::canonical_delegation::followup::{
            DelegatedFollowupEvent, DelegatedFollowupEvidenceV1,
        };
        let data = DelegatedFollowupEvidenceV1::decode(control.projection_payload())
            .map_err(|error| integrity_error(format!("invalid stored followup source: {error}")))?;
        return Ok(if matches!(data.event, DelegatedFollowupEvent::Review { .. }) {
            CanonicalSourceKind::OrchestraJudgment
        } else {
            CanonicalSourceKind::RuntimeBoundary
        });
    }
    if code == 9 && action.is_none() {
        Ok(CanonicalSourceKind::ReportPresentation)
    } else if code == 7
        && (matches!(
            action,
            Some(PersistedCycleAction::Control(control))
                if matches!(
                    control.kind(),
                    PersistedControlKind::OperationalFailureReview | PersistedControlKind::DelegatedRestriction | PersistedControlKind::VerificationExecution | PersistedControlKind::VerificationInputReview | PersistedControlKind::CodeChangeEvidence
                        | PersistedControlKind::CycleAuthority
                        | PersistedControlKind::PreCompact
                        | PersistedControlKind::PostCompact
                        | PersistedControlKind::PostJudgmentRecovery
                        | PersistedControlKind::DelegationRecovery
                )
        ) || matches!(
            action,
            Some(
                PersistedCycleAction::DelegatedDispatch(_)
                    | PersistedCycleAction::DelegatedRuntimeStart(_)
                    | PersistedCycleAction::DelegatedEarlyStop(_)
            )
        ))
    {
        Ok(CanonicalSourceKind::RuntimeBoundary)
    } else {
        source_kind_from_code(code)
    }
}

fn encode_related_refs(values: &[String]) -> Vec<u8> {
    let mut output = Vec::new();
    output.extend_from_slice(RELATED_REFS_MAGIC);
    output.extend_from_slice(&(values.len() as u64).to_be_bytes());
    for value in values {
        output.extend_from_slice(&(value.len() as u64).to_be_bytes());
        output.extend_from_slice(value.as_bytes());
    }
    output
}

fn decode_related_refs(bytes: &[u8]) -> CanonicalStoreResult<Vec<String>> {
    let mut reader = BlobReader::new(bytes);
    if reader.take(RELATED_REFS_MAGIC.len())? != RELATED_REFS_MAGIC {
        return Err(integrity_error("invalid related-source v1 codec magic"));
    }
    let count = reader.read_u64()?;
    let count = usize::try_from(count)
        .map_err(|_| integrity_error("related-source count does not fit memory"))?;
    let mut values = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let length = usize::try_from(reader.read_u64()?)
            .map_err(|_| integrity_error("related-source length does not fit memory"))?;
        let value = std::str::from_utf8(reader.take(length)?)
            .map_err(|error| integrity_error(format!("related-source ID is not UTF-8: {error}")))?;
        values.push(value.to_owned());
    }
    if !reader.is_empty() {
        return Err(integrity_error("related-source codec has trailing bytes"));
    }
    Ok(values)
}

struct BlobReader<'a> {
    remaining: &'a [u8],
}

impl<'a> BlobReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    fn take(&mut self, length: usize) -> CanonicalStoreResult<&'a [u8]> {
        if self.remaining.len() < length {
            return Err(integrity_error("truncated related-source codec"));
        }
        let (value, remaining) = self.remaining.split_at(length);
        self.remaining = remaining;
        Ok(value)
    }

    fn read_u64(&mut self) -> CanonicalStoreResult<u64> {
        let bytes: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| integrity_error("invalid related-source integer"))?;
        Ok(u64::from_be_bytes(bytes))
    }

    const fn is_empty(&self) -> bool {
        self.remaining.is_empty()
    }
}

fn nonzero_order(value: i64) -> CanonicalStoreResult<NonZeroU64> {
    let value = u64::try_from(value)
        .map_err(|_| integrity_error(format!("invalid negative cycle order {value}")))?;
    NonZeroU64::new(value).ok_or_else(|| integrity_error("cycle order must be nonzero"))
}

fn sqlite_order(value: NonZeroU64) -> CanonicalStoreResult<i64> {
    i64::try_from(value.get())
        .map_err(|_| integrity_error("cycle order exceeds SQLite INTEGER range"))
}

fn sqlite_storage_error(context: &str, error: rusqlite::Error) -> CanonicalStoreError {
    lock_diagnostics::record_error(context, &error);
    storage_error(format!("{context}: {error}"))
}

fn sqlite_integrity_error(context: &str, error: rusqlite::Error) -> CanonicalStoreError {
    lock_diagnostics::record_error(context, &error);
    integrity_error(format!("{context}: {error}"))
}

fn storage_error(detail: impl Into<String>) -> CanonicalStoreError {
    CanonicalStoreError::new(CanonicalStoreErrorKind::Storage, detail)
}

fn integrity_error(detail: impl Into<String>) -> CanonicalStoreError {
    CanonicalStoreError::new(CanonicalStoreErrorKind::Integrity, detail)
}

fn stale_head_error(detail: impl Into<String>) -> CanonicalStoreError {
    CanonicalStoreError::new(CanonicalStoreErrorKind::StaleHead, detail)
}
