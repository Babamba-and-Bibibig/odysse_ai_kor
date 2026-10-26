//! `SQLite` persistence for a caller-supplied disposable canonical-evidence file.
//!
//! This adapter has no default path and performs no migration. A file is either created as the
//! exact v1 schema or opened only after its v1 application identity and schema are verified.

use super::lock_diagnostics::{self, LockDiagnostics};
use ody_application::services::canonical_evidence_service::CanonicalCycleSnapshot;

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::num::NonZeroU64;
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

#[cfg(test)]
thread_local! {
    static CASE4_READ_PASSES: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

#[cfg(test)]
mod case4_snapshot_tests;

#[cfg(test)]
pub(super) mod case6_commit_tests;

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
        let reservation =
            OpenOptions::new().write(true).create_new(true).open(path).map_err(|error| {
                storage_error(format!(
                    "{}에 일회용 정식 근거 파일을 생성할 수 없습니다: {error}",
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
                    "{}에서 새 일회용 정식 근거 파일을 열 수 없습니다: {error}",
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
                "{}의 일회용 정식 근거 파일을 사용할 수 없습니다: {error}",
                path.display()
            ))
        })?;
        if !metadata.file_type().is_file() {
            return Err(storage_error(format!(
                "일회용 정식 근거 경로가 일반 파일이 아닙니다: {}",
                path.display()
            )));
        }

        let diagnostics = LockDiagnostics::new(path, "read_write");
        let _diagnostic = diagnostics.enter("open_existing", None, None);
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut connection = Connection::open_with_flags(path, flags).map_err(|error| {
            lock_diagnostics::record_error("open_connection", &error);
            storage_error(format!(
                "{}에서 기존 일회용 정식 근거 파일을 열 수 없습니다: {error}",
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
            return Err(integrity_error("cycle_id는 비어 있지 않고 NUL을 포함하지 않아야 합니다"));
        }
        let (_, snapshot) = Self::open_read_only_snapshot(path.as_ref(), Some(cycle_id))?;
        snapshot.ok_or_else(|| integrity_error("선택한 정식 스냅샷이 보존되지 않았습니다"))
    }

    fn open_read_only_snapshot(
        path: &Path,
        selected: Option<&str>,
    ) -> CanonicalStoreResult<(Self, Option<CanonicalCycleSnapshot>)> {
        let metadata = std::fs::symlink_metadata(path).map_err(|error| {
            storage_error(format!(
                "{}의 읽기 전용 정식 근거 파일을 사용할 수 없습니다: {error}",
                path.display()
            ))
        })?;
        if !metadata.file_type().is_file() {
            return Err(storage_error(format!(
                "읽기 전용 정식 근거 경로가 일반 파일이 아닙니다: {}",
                path.display()
            )));
        }

        let diagnostics = LockDiagnostics::new(path, "read_only");
        let _diagnostic = diagnostics.enter("open_read_only", None, None);
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut connection = Connection::open_with_flags(path, flags).map_err(|error| {
            lock_diagnostics::record_error("open_connection", &error);
            storage_error(format!(
                "{}에서 정식 근거 파일을 읽기 전용으로 열 수 없습니다: {error}",
                path.display()
            ))
        })?;
        configure_connection(&connection)?;
        configure_query_only(&connection)?;
        validate_schema(&connection)?;
        let snapshot = validate_all_cycles_retaining(&mut connection, selected)?;
        Ok((Self { connection: Mutex::new(connection), diagnostics }, snapshot))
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
                |error| sqlite_storage_error("싸이클 목록 트랜잭션을 시작할 수 없습니다", error),
            )?;
        lock_diagnostics::phase("read_catalog", &transaction, None);
        let cycle_ids = read_cycle_ids_from(&transaction)?;
        lock_diagnostics::phase("commit", &transaction, None);
        transaction.commit().map_err(|error| {
            sqlite_storage_error("싸이클 목록 트랜잭션을 확정할 수 없습니다", error)
        })?;
        Ok(cycle_ids)
    }

    fn connection(&self) -> CanonicalStoreResult<MutexGuard<'_, Connection>> {
        self.connection.lock().map_err(|error| {
            storage_error(format!("정식 근거 저장소 잠금이 손상됐습니다: {error}"))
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
                    |error| sqlite_storage_error("커밋 준비를 시작할 수 없습니다", error),
                )?;
            let snapshot = capture_cycle_from(&transaction, cycle_id)?;
            transaction.commit().map_err(|error| {
                sqlite_storage_error("커밋 준비 읽기를 마칠 수 없습니다", error)
            })?;
            lock_diagnostics::phase("decode_and_validate_cycle", &connection, Some(cycle_id));
            snapshot
        };
        let prepared = prepare_commit(command, &snapshot);
        #[cfg(test)]
        case6_commit_tests::after_preparation();

        let mut connection = self.connection()?;
        lock_diagnostics::phase("begin_immediate", &connection, None);
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| sqlite_storage_error("정식 트랜잭션을 시작할 수 없습니다", error))?;
        #[cfg(test)]
        lock_diagnostics::phase("case6_write_acquired", &transaction, None);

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
                    "변경된 이전 기록을 검증하기 전에 트랜잭션 종료를 확인하지 못했습니다",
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
            let error = head_conflict(command, current_head, "커밋 준비 중 정식 이전 기록이 변경됐습니다");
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
                return Err(if no_commit && error.kind() == CanonicalStoreErrorKind::StaleHead {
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
            integrity_error("트랜잭션 안에서 새 정식 원문을 조회하지 못했습니다")
        })?;
        if stored.order() != next_order || !stored.matches_commit(command) {
            return Err(integrity_error(
                "새 정식 원문이 트랜잭션 재조회와 정확히 일치하지 않습니다",
            ));
        }
        let head = read_head_from(&transaction, cycle_id)?.ok_or_else(|| {
            integrity_error("트랜잭션 안에서 새 정식 싸이클 최신 상태를 조회하지 못했습니다")
        })?;
        if head.last_order() != next_order || head.state() != command.after_state() {
            return Err(integrity_error(
                "정식 싸이클 최신 상태가 트랜잭션 재조회와 정확히 일치하지 않습니다",
            ));
        }
        lock_diagnostics::phase("commit", &transaction, None);
        if let Err(error) = transaction.execute_batch("COMMIT") {
            let failure = sqlite_storage_error("정식 트랜잭션을 확정할 수 없습니다", error);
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
        #[cfg(test)]
        lock_diagnostics::phase("case6_write_released", &connection, None);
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
                |error| sqlite_storage_error("정식 읽기 트랜잭션을 시작할 수 없습니다", error),
            )?;
        let snapshot = capture_cycle_from(&transaction, cycle_id)?;
        lock_diagnostics::phase("commit", &transaction, None);
        transaction.commit().map_err(|error| {
            sqlite_storage_error("정식 읽기 트랜잭션을 확정할 수 없습니다", error)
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
                |error| sqlite_storage_error("정식 최신 상태 트랜잭션을 시작할 수 없습니다", error),
            )?;
        lock_diagnostics::phase("read_head", &transaction, None);
        let head = read_head_from(&transaction, cycle_id)?;
        if let Some(head) = head {
            validate_head_source(&transaction, cycle_id, head)?;
        }
        lock_diagnostics::phase("commit", &transaction, None);
        transaction.commit().map_err(|error| {
            sqlite_storage_error("정식 최신 상태 트랜잭션을 확정할 수 없습니다", error)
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
                |error| sqlite_storage_error("정식 이전 기록 트랜잭션을 시작할 수 없습니다", error),
            )?;
        let (application_id, user_version) = read_store_identity(&transaction)?;
        let snapshot = capture_cycle_from(&transaction, logical_cycle_id)?;

        let mut statement = transaction
            .prepare(
                "SELECT record_id, cycle_order, action FROM canonical_sources
                 WHERE cycle_id = ?1 AND cycle_order <= ?2 ORDER BY cycle_order ASC",
            )
            .map_err(|error| {
                sqlite_storage_error("정식 이전 기록 BLOB 읽기를 준비할 수 없습니다", error)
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
                sqlite_storage_error("정식 이전 기록 BLOB 읽기를 실행할 수 없습니다", error)
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| {
                sqlite_integrity_error("정식 이전 기록 BLOB을 해독할 수 없습니다", error)
            })?;
        drop(statement);
        lock_diagnostics::phase("commit", &transaction, None);
        transaction.commit().map_err(|error| {
            sqlite_storage_error("정식 이전 기록 트랜잭션을 확정할 수 없습니다", error)
        })?;
        lock_diagnostics::phase("decode_and_validate_cycle", &connection, Some(logical_cycle_id));
        drop(connection);

        let records = validate_cycle_snapshot(logical_cycle_id, snapshot)?;
        let anchor_index = usize::try_from(anchor_order.get() - 1)
            .map_err(|_| integrity_error("정식 이전 기록 기준점 순번이 메모리 범위를 벗어납니다"))?;
        records
            .get(anchor_index)
            .filter(|record| {
                record.order() == anchor_order && record.source().record_id() == anchor_record_id
            })
            .ok_or_else(|| {
                integrity_error("정식 이전 기록 기준점이 순서에 따른 재조회와 다릅니다")
            })?;
        if raw.len() != anchor_index + 1 {
            return Err(integrity_error("정식 이전 기록 BLOB 개수가 정형 재조회와 다릅니다"));
        }
        let mut prefix = Vec::with_capacity(raw.len());
        for (source, (record_id, order, action_bytes)) in
            records.into_iter().take(raw.len()).zip(raw)
        {
            let decoded =
                action_bytes.as_deref().map(PersistedCycleAction::decode).transpose().map_err(
                    |error| integrity_error(format!("저장된 이전 동작이 올바르지 않습니다: {error}")),
                )?;
            if source.source().record_id() != record_id
                || source.order() != nonzero_order(order)?
                || source.action() != decoded.as_ref()
            {
                return Err(integrity_error("정식 이전 기록의 정형 기록과 원본 기록이 다릅니다"));
            }
            prefix.push(CanonicalPrefixRecord { source, action_bytes });
        }
        Ok(CanonicalPrefixSnapshot { application_id, user_version, records: prefix })
    }
}

fn configure_connection(connection: &Connection) -> CanonicalStoreResult<()> {
    connection
        .busy_timeout(Duration::from_secs(1))
        .map_err(|error| sqlite_storage_error("사용 중 대기 제한 시간을 설정할 수 없습니다", error))?;
    connection
        .pragma_update(None, "foreign_keys", true)
        .map_err(|error| sqlite_storage_error("외래 키를 활성화할 수 없습니다", error))?;
    Ok(())
}

fn configure_query_only(connection: &Connection) -> CanonicalStoreResult<()> {
    connection
        .pragma_update(None, "query_only", true)
        .map_err(|error| sqlite_storage_error("조회 전용 모드를 활성화할 수 없습니다", error))?;
    let enabled: i64 = connection
        .pragma_query_value(None, "query_only", |row| row.get(0))
        .map_err(|error| sqlite_storage_error("조회 전용 모드를 다시 읽을 수 없습니다", error))?;
    if enabled != 1 {
        return Err(storage_error("조회 전용 모드가 유지되지 않았습니다"));
    }
    Ok(())
}

fn initialize_schema(connection: &mut Connection) -> CanonicalStoreResult<()> {
    lock_diagnostics::phase("begin_immediate", connection, None);
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| sqlite_storage_error("스키마 트랜잭션을 시작할 수 없습니다", error))?;
    transaction
        .pragma_update(None, "application_id", APPLICATION_ID)
        .map_err(|error| sqlite_storage_error("application_id를 설정할 수 없습니다", error))?;
    transaction
        .pragma_update(None, "user_version", USER_VERSION)
        .map_err(|error| sqlite_storage_error("user_version을 설정할 수 없습니다", error))?;
    for object in SCHEMA_V1 {
        transaction.execute_batch(object.sql).map_err(|error| {
            sqlite_storage_error(
                &format!("v1 스키마 객체 {:?}를 생성할 수 없습니다", object.name),
                error,
            )
        })?;
    }
    lock_diagnostics::phase("commit", &transaction, None);
    transaction
        .commit()
        .map_err(|error| sqlite_storage_error("v1 스키마를 확정할 수 없습니다", error))
}

fn validate_schema(connection: &Connection) -> CanonicalStoreResult<()> {
    lock_diagnostics::phase("validate_schema", connection, None);
    read_store_identity(connection)?;
    validate_schema_objects(connection)?;

    let quick_check: String =
        connection
            .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
            .map_err(|error| sqlite_integrity_error("quick_check를 실행할 수 없습니다", error))?;
    if quick_check != "ok" {
        return Err(integrity_error(format!("quick_check 실패: {quick_check}")));
    }
    let foreign_key_failure: Option<String> = connection
        .query_row("PRAGMA foreign_key_check", [], |row| row.get(0))
        .optional()
        .map_err(|error| sqlite_integrity_error("foreign_key_check를 실행할 수 없습니다", error))?;
    if let Some(table) = foreign_key_failure {
        return Err(integrity_error(format!("테이블 {table:?}의 외래 키 무결성 검증 실패")));
    }
    Ok(())
}

fn read_store_identity(connection: &Connection) -> CanonicalStoreResult<(u32, u32)> {
    let application_id: i64 =
        connection
            .query_row("PRAGMA application_id", [], |row| row.get(0))
            .map_err(|error| sqlite_integrity_error("application_id를 읽을 수 없습니다", error))?;
    let user_version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|error| sqlite_integrity_error("user_version을 읽을 수 없습니다", error))?;
    let application_id = u32::try_from(application_id)
        .map_err(|_| integrity_error("application_id가 음이 아닌 u32가 아닙니다"))?;
    let user_version = u32::try_from(user_version)
        .map_err(|_| integrity_error("user_version이 음이 아닌 u32가 아닙니다"))?;
    if i64::from(application_id) != APPLICATION_ID {
        return Err(integrity_error(format!(
            "예상하지 않은 application_id {application_id}; 필요 값: {APPLICATION_ID}"
        )));
    }
    if i64::from(user_version) != USER_VERSION {
        return Err(integrity_error(format!(
            "지원하지 않는 user_version {user_version}; 필요 값: {USER_VERSION}"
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
        .map_err(|error| sqlite_integrity_error("스키마 목록을 준비할 수 없습니다", error))?;
    let actual = statement
        .query_map([], |row| {
            Ok(StoredSchemaObject {
                object_type: row.get(0)?,
                name: row.get(1)?,
                table_name: row.get(2)?,
                sql: row.get(3)?,
            })
        })
        .map_err(|error| sqlite_integrity_error("스키마 목록을 읽을 수 없습니다", error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| sqlite_integrity_error("스키마 객체를 읽을 수 없습니다", error))?;
    if actual.len() != SCHEMA_V1.len() {
        return Err(integrity_error(format!(
            "예상하지 않은 v1 스키마 객체 개수 {}; 필요 개수: {}",
            actual.len(),
            SCHEMA_V1.len()
        )));
    }

    for expected in SCHEMA_V1 {
        let Some(found) = actual.iter().find(|object| {
            object.object_type == expected.object_type && object.name == expected.name
        }) else {
            return Err(integrity_error(format!(
                "필수 v1 스키마 객체 {:?} {:?}가 없습니다",
                expected.object_type, expected.name
            )));
        };
        if found.table_name != expected.table_name
            || normalize_schema_sql(&found.sql) != normalize_schema_sql(expected.sql)
        {
            return Err(integrity_error(format!(
                "v1 스키마 객체 {:?} {:?}가 정확한 정의와 다릅니다",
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
        .map_err(|error| sqlite_storage_error("확정 실패 재조회를 시작할 수 없습니다", error))?;
    let source = read_source_from(&readback, cycle_id, record_id)?;
    let head = read_head_from(&readback, cycle_id)?;
    readback
        .commit()
        .map_err(|error| sqlite_storage_error("확정 실패 재조회를 마칠 수 없습니다", error))?;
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
                    "첫 정식 추가에는 순번 0과 봉인된 Stage 1 시작 상태가 필요합니다",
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
                .ok_or_else(|| integrity_error("싸이클별 정식 순번 범위 초과"))
        }
        Some(head) => Err(head_conflict(command, Some(head),
            "예상 싸이클별 순번 또는 이전 상태 지문이 확정된 최신 상태와 다릅니다")),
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
    .map_err(|error| sqlite_storage_error("싸이클 최신 상태를 전진시킬 수 없습니다", error))?;
    if changed != 1 {
        return Err(stale_head_error("싸이클 최신 상태 비교·설정에서 정확히 한 행을 갱신하지 못했습니다"));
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
        .map_err(|error| sqlite_storage_error("정식 원문을 삽입할 수 없습니다", error))?;
    if changed != 1 {
        return Err(integrity_error("정식 원문 삽입이 정확히 한 행에 적용되지 않았습니다"));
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
                sqlite_storage_error("관련 정식 원문을 확인할 수 없습니다", error)
            })?;
        if !exists {
            return Err(CanonicalStoreError::new(
                CanonicalStoreErrorKind::MissingRelatedSource,
                format!(
                    "관련 원문 기록 {related:?}가 싸이클 {:?}에 없습니다",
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
                PersistedControlKind::VerificationExecution | PersistedControlKind::VerificationInputReview | PersistedControlKind::CodeChangeEvidence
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
    {
        return Err(CanonicalStoreError::new(
            CanonicalStoreErrorKind::ControlGateClosed,
            "다른 정식 기록을 쓰기 전에 대기 중인 권한 요청의 정확한 결정이 필요합니다",
        ));
    }
    if compact_pending
        && !incoming_interruption
        && !exact_interruption_judgment
        && incoming != Some(PersistedControlKind::PostCompact)
    {
        return Err(CanonicalStoreError::new(
            CanonicalStoreErrorKind::ControlGateClosed,
            "대기 중인 압축 전 확인점에는 정확한 압축 후 계속 진행이 필요합니다",
        ));
    }
    if interruption_pending.is_some() && !exact_interruption_judgment {
        return Err(CanonicalStoreError::new(
            CanonicalStoreErrorKind::ControlGateClosed,
            "대기 중인 중단에는 정확한 인계 판단이 필요합니다",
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
        return Err(integrity_error("정식 싸이클에 모호한 미판정 반환이 있습니다"));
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
        .ok_or_else(|| integrity_error("중단 원본에 바로 이전 원문이 없습니다"))?;
    if record.source().payload().is_empty()
        || record.source().related_source_record_ids() != [previous.source().record_id().to_owned()]
    {
        return Err(integrity_error(
            "중단 원본이 바로 이전 원문을 참조하지 않습니다",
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
        && control_kind != Some(PersistedControlKind::PermissionDecision))
        || (compact_pending
            && !interruption_escape
            && control_kind != Some(PersistedControlKind::PostCompact))
        || (interruption_pending.is_some() && (!interrupt_judgment || !interrupt_relation_matches))
        || (interruption_pending.is_none() && interrupt_judgment)
    {
        return Err(integrity_error(
            "정식 원문이 대기 중인 권한·압축·중단 조건을 우회합니다",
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
        .map_err(|error| sqlite_storage_error("정식 원문을 읽을 수 없습니다", error))?;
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
                "기록 {:?}(싸이클 {:?})에 이미 다른 불변 내용이 있습니다",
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
        return Err(integrity_error("준비한 싸이클의 최신 상태가 저장된 마지막 원문과 다릅니다"));
    }
    if let Some(stored) =
        records.iter().find(|r| r.source().record_id() == command.source().record_id())
    {
        validate_ordered_cycle(cycle_id, &records, snapshot.head)?;
        return replay_receipt(stored, command);
    }
    let append = (|| {
        validate_pending_control_gate(&records, command)?;
        if matches!(command.action(), Some(PersistedCycleAction::DelegatedDispatch(action))
            if action.boundary().phase() == ody_domain::canonical_delegation::DelegatedDispatchPhase::PreToolUse)
        {
            ody_application::services::delegated_lifecycle_service::initial_review::validate_pre_authority(command.source(), &records, false)
                .map_err(|error| integrity_error(format!("새 위임 Pre에 지시 권한이 없습니다: {error}")))?;
        }
        for related in command.source().related_source_record_ids() {
            if !records.iter().any(|r| r.source().record_id() == related) {
                return Err(CanonicalStoreError::new(
                    CanonicalStoreErrorKind::MissingRelatedSource,
                    format!(
                        "관련 원문 기록 {related:?}가 싸이클 {cycle_id:?}에 없습니다"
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
    #[cfg(test)]
    CASE4_READ_PASSES.with(|count| { let (reads, validations) = count.get(); count.set((reads + 1, validations)); });
    lock_diagnostics::phase("read_rows", connection, Some(cycle_id));
    let mut statement = connection
        .prepare(READ_CYCLE_SQL)
        .map_err(|error| sqlite_storage_error("싸이클 읽기를 준비할 수 없습니다", error))?;
    let rows = statement
        .query_map(params![cycle_id], raw_source_from_row)
        .map_err(|error| sqlite_storage_error("싸이클 읽기를 실행할 수 없습니다", error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| sqlite_integrity_error("싸이클 행을 해독할 수 없습니다", error))?;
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
        .map_err(|error| sqlite_integrity_error("싸이클 목록을 준비할 수 없습니다", error))?;
    let cycle_ids = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|error| sqlite_integrity_error("싸이클 목록을 읽을 수 없습니다", error))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| sqlite_integrity_error("싸이클 식별 정보를 해독할 수 없습니다", error))?;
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
            sqlite_storage_error("정식 검증 트랜잭션을 시작할 수 없습니다", error)
        })?;
    let snapshots = read_cycle_ids_from(&transaction)?
        .into_iter()
        .map(|cycle_id| {
            capture_cycle_from(&transaction, &cycle_id).map(|snapshot| (cycle_id, snapshot))
        })
        .collect::<CanonicalStoreResult<Vec<_>>>()?;
    lock_diagnostics::phase("commit", &transaction, None);
    transaction.commit().map_err(|error| {
        sqlite_storage_error("정식 검증 트랜잭션을 확정할 수 없습니다", error)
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
                integrity_error(format!("저장된 정식 원문 계보가 올바르지 않습니다: {error}"))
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
            integrity_error(format!("빈 정식 스냅샷을 재생할 수 없습니다: {error}"))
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
        .map_err(|error| sqlite_storage_error("정식 싸이클 최신 상태를 읽을 수 없습니다", error))?;
    raw.map(|(order, state)| {
        Ok(CanonicalCycleHead::new(
            nonzero_order(order)?,
            CycleStateFingerprint::try_from_slice(&state)
                .map_err(|error| integrity_error(format!("최신 상태 해시가 올바르지 않습니다: {error}")))?,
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
        integrity_error(format!("저장된 정식 원문 계보가 올바르지 않습니다: {error}"))
    })?;
    validate_final_cycle_head(head, records, state)
}

fn validate_ordered_rows(
    cycle_id: &str,
    records: &[StoredCanonicalSource],
    head: Option<CanonicalCycleHead>,
) -> CanonicalStoreResult<CycleState> {
    #[cfg(test)]
    CASE4_READ_PASSES.with(|count| { let (reads, validations) = count.get(); count.set((reads, validations + 1)); });
    if records.is_empty() {
        if head.is_some() {
            return Err(integrity_error("정식 원문 행 없이 싸이클 최신 상태가 존재합니다"));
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
                "정식 싸이클 행이 빠졌거나 상태 지문 연결이 끊어졌습니다",
            ));
        }
        if record
            .source()
            .related_source_record_ids()
            .iter()
            .any(|related| !seen_record_ids.contains(related.as_str()))
        {
            return Err(integrity_error(
                "정식 원문이 없거나 이전 순서가 아닌 원문 기록을 참조합니다",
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
                "저장된 정식 원문·동작의 의미가 올바르지 않습니다: {error}"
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
            .ok_or_else(|| integrity_error("정식 싸이클 읽기 순번 범위 초과"))?;
        state = next_state;
    }
    Ok(state)
}

fn validate_final_cycle_head(
    head: Option<CanonicalCycleHead>,
    records: &[StoredCanonicalSource],
    state: CycleState,
) -> CanonicalStoreResult<()> {
    let last = records.last().expect("비어 있지 않은 기록에는 마지막 요소가 있습니다");
    match head {
        Some(head)
            if head.last_order() == last.order()
                && head.state() == last.after_state()
                && head.state() == CycleStateFingerprint::of(state) =>
        {
            Ok(())
        }
        _ => Err(integrity_error("정식 싸이클 최신 상태가 순서상 마지막 원문과 일치하지 않습니다")),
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
        .map_err(|error| sqlite_storage_error("최신 원문을 읽을 수 없습니다", error))?;
    let Some(after_state) = after_state else {
        return Err(integrity_error("싸이클 최신 상태에 일치하는 최종 원문이 없습니다"));
    };
    let after_state = CycleStateFingerprint::try_from_slice(&after_state)
        .map_err(|error| integrity_error(format!("최종 원문 상태 해시가 올바르지 않습니다: {error}")))?;
    if after_state != head.state() {
        return Err(integrity_error("싸이클 최신 상태가 해당 최종 원문과 다릅니다"));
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
    let action = raw
        .action
        .as_deref()
        .map(|bytes| {
            PersistedCycleAction::decode(bytes)
                .map_err(|error| integrity_error(format!("저장된 동작이 올바르지 않습니다: {error}")))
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
            .map_err(|error| integrity_error(format!("본문 해시가 올바르지 않습니다: {error}")))?,
        Sha256Digest::try_from_slice(&raw.envelope_hash)
            .map_err(|error| integrity_error(format!("봉투 해시가 올바르지 않습니다: {error}")))?,
    )
    .map_err(|error| integrity_error(format!("저장된 원문 봉투가 올바르지 않습니다: {error}")))?;
    let before_state = CycleStateFingerprint::try_from_slice(&raw.before_state)
        .map_err(|error| integrity_error(format!("이전 상태 해시가 올바르지 않습니다: {error}")))?;
    let after_state = CycleStateFingerprint::try_from_slice(&raw.after_state)
        .map_err(|error| integrity_error(format!("이후 상태 해시가 올바르지 않습니다: {error}")))?;
    Ok(StoredCanonicalSource::new(
        nonzero_order(raw.order)?,
        source,
        before_state,
        after_state,
        action,
    ))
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
        _ => Err(integrity_error(format!("{field}의 근거 상태·값 쌍이 올바르지 않습니다"))),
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
        _ => Err(integrity_error(format!("정식 단계 코드 {code}가 올바르지 않습니다"))),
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
        _ => Err(integrity_error(format!("정식 역할 코드 {code}가 올바르지 않습니다"))),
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
        _ => Err(integrity_error(format!("정식 원문 종류 코드 {code}가 올바르지 않습니다"))),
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
                integrity_error(format!("저장된 실행 복구 원문이 올바르지 않습니다: {error}"))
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
            .map_err(|error| integrity_error(format!("저장된 후속 원문이 올바르지 않습니다: {error}")))?;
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
                    PersistedControlKind::VerificationExecution | PersistedControlKind::VerificationInputReview | PersistedControlKind::CodeChangeEvidence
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
        return Err(integrity_error("related-source v1 코덱 표식이 올바르지 않습니다"));
    }
    let count = reader.read_u64()?;
    let count = usize::try_from(count)
        .map_err(|_| integrity_error("관련 원문 개수가 메모리 범위를 벗어납니다"))?;
    let mut values = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let length = usize::try_from(reader.read_u64()?)
            .map_err(|_| integrity_error("관련 원문 길이가 메모리 범위를 벗어납니다"))?;
        let value = std::str::from_utf8(reader.take(length)?)
            .map_err(|error| integrity_error(format!("관련 원문 식별자가 UTF-8이 아닙니다: {error}")))?;
        values.push(value.to_owned());
    }
    if !reader.is_empty() {
        return Err(integrity_error("관련 원문 코덱에 남는 바이트가 있습니다"));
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
            return Err(integrity_error("관련 원문 코덱이 잘렸습니다"));
        }
        let (value, remaining) = self.remaining.split_at(length);
        self.remaining = remaining;
        Ok(value)
    }

    fn read_u64(&mut self) -> CanonicalStoreResult<u64> {
        let bytes: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| integrity_error("관련 원문 정수가 올바르지 않습니다"))?;
        Ok(u64::from_be_bytes(bytes))
    }

    const fn is_empty(&self) -> bool {
        self.remaining.is_empty()
    }
}

fn nonzero_order(value: i64) -> CanonicalStoreResult<NonZeroU64> {
    let value = u64::try_from(value)
        .map_err(|_| integrity_error(format!("싸이클 순번은 음수일 수 없습니다: {value}")))?;
    NonZeroU64::new(value).ok_or_else(|| integrity_error("싸이클 순번은 0이 아니어야 합니다"))
}

fn sqlite_order(value: NonZeroU64) -> CanonicalStoreResult<i64> {
    i64::try_from(value.get())
        .map_err(|_| integrity_error("싸이클 순번이 SQLite INTEGER 범위를 초과합니다"))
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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;

    use super::*;
    static TEST_DIRECTORY_SEQUENCE: AtomicU64 = AtomicU64::new(1);

    struct TestDatabase {
        directory: PathBuf,
        path: PathBuf,
    }

    impl TestDatabase {
        fn new(label: &str) -> Self {
            let sequence = TEST_DIRECTORY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let target_tmp = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp");
            fs::create_dir_all(&target_tmp).expect("repository target/tmp should be available");
            let directory = target_tmp
                .join(format!("canonical-read-only-{label}-{}-{sequence}", std::process::id()));
            fs::create_dir(&directory).expect("unique repository-local fixture should be created");
            let path = directory.join("canonical.sqlite3");
            Self { directory, path }
        }
    }

    impl Drop for TestDatabase {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    fn test_source(
        cycle_id: &str,
        record_id: &str,
        stage: CanonicalStage,
        role: CanonicalRole,
        kind: CanonicalSourceKind,
        payload: &[u8],
    ) -> CanonicalSourceEnvelope {
        CanonicalSourceEnvelope::new(
            CanonicalSourceInput {
                record_id: record_id.to_owned(),
                cycle_id: cycle_id.to_owned(),
                source_ref: format!("test:{cycle_id}:{record_id}"),
                stage,
                role,
                kind,
                captured_at: format!("2026-07-25T00:00:00Z:{record_id}"),
                runtime: RuntimeProvenance::new(
                    ProvenanceRef::Unavailable,
                    ProvenanceRef::Unavailable,
                    ProvenanceRef::known("logical_agent_id", "test-user")
                        .expect("test logical agent should validate"),
                    ProvenanceRef::NotApplicable,
                    ProvenanceRef::NotApplicable,
                ),
                related_source_record_ids: Vec::new(),
            },
            payload,
        )
        .expect("test source should validate")
    }

    fn append_first_test_source(
        store: &SqliteCanonicalEvidenceStore,
        cycle_id: &str,
        record_id: &str,
        payload: &[u8],
    ) {
        let source = test_source(
            cycle_id,
            record_id,
            CanonicalStage::UserRequest,
            CanonicalRole::User,
            CanonicalSourceKind::UserBoundary,
            payload,
        );
        let command = CanonicalSourceCommit::evidence_only(0, CycleState::start(), source)
            .expect("first source command should validate");
        store.commit(&command).expect("first source should persist");
    }

    #[test]
    fn captured_read_snapshot_releases_sqlite_lock_before_validation() {
        let database = TestDatabase::new("released-reader-lock");
        let writer = SqliteCanonicalEvidenceStore::create_new(&database.path)
            .expect("test database should be created");
        append_first_test_source(&writer, "cycle-1", "source-1", b"first");

        let (captured_sender, captured_receiver) = mpsc::channel();
        let (continue_sender, continue_receiver) = mpsc::channel();
        let path = database.path.clone();
        let reader = std::thread::spawn(move || {
            let store = SqliteCanonicalEvidenceStore::open_read_only(&path)
                .expect("read-only store should open");
            let mut connection = store.connection().expect("reader connection should lock");
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Deferred)
                .expect("reader transaction should begin");
            let snapshot = capture_cycle_from(&transaction, "cycle-1")
                .expect("rows and head should be captured together");
            transaction.commit().expect("reader transaction should finish");
            drop(connection);
            captured_sender.send(()).expect("writer should be notified");
            continue_receiver.recv().expect("writer should finish before validation");
            let records = validate_cycle_snapshot("cycle-1", snapshot)
                .expect("captured rows must validate against their captured head");
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].source().record_id(), "source-1");
            assert_eq!(store.read_cycle("cycle-1").expect("latest cycle should read").len(), 2);
        });

        captured_receiver.recv().expect("reader should capture its snapshot");
        let source = test_source(
            "cycle-1",
            "source-2",
            CanonicalStage::UserRequest,
            CanonicalRole::User,
            CanonicalSourceKind::UserBoundary,
            b"second",
        );
        let command = CanonicalSourceCommit::evidence_only(1, CycleState::start(), source)
            .expect("second source command should validate");
        let result = writer.commit(&command);
        continue_sender.send(()).expect("reader should be released");
        reader.join().expect("reader should finish");
        result.expect("writer must commit while the old snapshot is held in memory");
    }

    #[test]
    fn read_only_open_enables_query_only_and_preserves_exact_cycle_ids_and_bytes() {
        let database = TestDatabase::new("query-only");
        {
            let store = SqliteCanonicalEvidenceStore::create_new(&database.path)
                .expect("test database should be created");
            append_first_test_source(&store, "cycle-z", "source-z", b"z");
            append_first_test_source(&store, "cycle-a", "source-a", b"a");
            assert_eq!(
                store.read_cycle_ids().expect("writable cycle catalog should read"),
                vec!["cycle-a".to_owned(), "cycle-z".to_owned()]
            );
        }
        let before = fs::read(&database.path).expect("database bytes should be readable");

        {
            let store = SqliteCanonicalEvidenceStore::open_read_only(&database.path)
                .expect("exact database should open read-only");
            assert_eq!(
                store.read_cycle_ids().expect("read-only cycle catalog should read"),
                vec!["cycle-a".to_owned(), "cycle-z".to_owned()]
            );
            let connection = store.connection().expect("test should acquire the connection");
            let query_only: i64 = connection
                .pragma_query_value(None, "query_only", |row| row.get(0))
                .expect("query_only should be readable");
            assert_eq!(query_only, 1);
            assert!(
                connection.execute("CREATE TABLE forbidden_write(value INTEGER)", []).is_err(),
                "query-only connection must reject writes"
            );
        }

        let after = fs::read(&database.path).expect("database bytes should remain readable");
        assert_eq!(after, before, "read-only validation and queries must preserve exact bytes");
    }

    #[test]
    fn lock_diagnostics_preserve_busy_error_and_observe_competing_reader() {
        let database = TestDatabase::new("lock-diagnostics");
        let writer = SqliteCanonicalEvidenceStore::create_new(&database.path).unwrap();
        let reader = SqliteCanonicalEvidenceStore::open_read_only(&database.path).unwrap();
        writer.connection().unwrap().busy_timeout(Duration::from_millis(20)).unwrap();
        let mut connection = reader.connection().unwrap();
        let observation = reader.diagnostics.enter("held_reader", Some("cycle-lock"), None);
        let transaction =
            connection.transaction_with_behavior(TransactionBehavior::Deferred).unwrap();
        let count: i64 = transaction
            .query_row("SELECT count(*) FROM canonical_sources", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
        lock_diagnostics::phase("held_read_snapshot", &transaction, None);
        let source = test_source(
            "cycle-lock",
            "record-lock",
            CanonicalStage::UserRequest,
            CanonicalRole::User,
            CanonicalSourceKind::UserBoundary,
            b"private-payload-not-for-log",
        );
        let command = CanonicalSourceCommit::evidence_only(0, CycleState::start(), source).unwrap();
        let error = writer.commit(&command).unwrap_err();
        assert!(
            error.to_string().contains("정식 트랜잭션을 확정할 수 없습니다: database is locked")
        );
        assert_eq!(error.commit_effect(), CanonicalCommitEffect::ConfirmedNoCommit);
        let diagnostics = database.path.with_file_name("canonical.sqlite3.lock-diagnostics");
        let failures: Vec<_> = fs::read_dir(diagnostics.join("failures")).unwrap().collect();
        assert_eq!(failures.len(), 1);
        let bytes = fs::read(failures[0].as_ref().unwrap().path()).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("private-payload-not-for-log"));
        let event: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(event["sqlite_primary_code"], 5);
        assert_eq!(event["operation"]["phase"], "commit");
        assert_eq!(event["operation"]["record_id"], "record-lock");
        assert!(event["active_observations"].as_array().unwrap().iter().any(|peer| peer["phase"]
            == "held_read_snapshot"
            && peer["connection"]["access"] == "read_only"
            && peer["connection"]["connection_id"]
                != event["operation"]["connection"]["connection_id"]));
        // This checks the actual database; diagnostic output grants no retry authority.
        assert!(writer.connection().unwrap().is_autocommit());
        assert!(writer.read_source("cycle-lock", "record-lock").unwrap().is_none());
        transaction.commit().unwrap();
        drop(observation);
        drop(connection);
        assert!(writer.commit(&command).is_ok());
        assert_eq!(fs::read_dir(diagnostics.join("active")).unwrap().count(), 0);
    }

    #[test]
    fn lock_diagnostics_io_failure_never_changes_canonical_results() {
        let database = TestDatabase::new("diagnostic-io-failure");
        let diagnostics = database.path.with_file_name("canonical.sqlite3.lock-diagnostics");
        fs::write(&diagnostics, b"occupied by a file").unwrap();
        let writer = SqliteCanonicalEvidenceStore::create_new(&database.path).unwrap();
        append_first_test_source(&writer, "cycle-diagnostic-io", "first", b"original");
        let before = fs::read(&database.path).unwrap();
        let reader = SqliteCanonicalEvidenceStore::open_read_only(&database.path).unwrap();
        assert_eq!(reader.read_cycle("cycle-diagnostic-io").unwrap().len(), 1);
        assert_eq!(fs::read(&database.path).unwrap(), before);
        assert_eq!(fs::read(&diagnostics).unwrap(), b"occupied by a file");
    }

    #[test]
    fn lock_diagnostics_capture_open_validation_busy_without_an_instrumented_peer() {
        let database = TestDatabase::new("open-busy");
        let _store = SqliteCanonicalEvidenceStore::create_new(&database.path).unwrap();
        let blocker = Connection::open(&database.path).unwrap();
        blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();
        assert!(SqliteCanonicalEvidenceStore::open_read_only(&database.path).is_err());
        blocker.execute_batch("ROLLBACK").unwrap();
        let diagnostics = database.path.with_file_name("canonical.sqlite3.lock-diagnostics");
        let failures: Vec<_> = fs::read_dir(diagnostics.join("failures")).unwrap().collect();
        assert_eq!(failures.len(), 1);
        let event: serde_json::Value =
            serde_json::from_slice(&fs::read(failures[0].as_ref().unwrap().path()).unwrap())
                .unwrap();
        assert_eq!(event["sqlite_primary_code"], 5);
        assert_eq!(event["operation"]["operation"], "open_read_only");
        assert_eq!(event["operation"]["phase"], "validate_schema");
        assert_eq!(fs::read_dir(diagnostics.join("active")).unwrap().count(), 0);
    }
}

#[cfg(test)]
#[path = "sqlite_canonical_evidence_store/case8_head_tests.rs"]
mod case8_head_tests;
