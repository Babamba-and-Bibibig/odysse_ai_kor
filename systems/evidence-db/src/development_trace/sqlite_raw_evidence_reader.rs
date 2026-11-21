//! Read-only `SQLite` adapter for stored raw evidence.

use super::access;
use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, params};
use ody_application::ports::raw_evidence_reader::{
    RawEvidenceReadError, RawEvidenceReadResult, RawEvidenceReader,
};
use ody_domain::raw_evidence::RawEvidenceRecord;

const REQUIRED_TABLE_NAME: &str = "development_trace_entries";
const PENDING_HOST_OBSERVATIONS_SQL: &str = "
    SELECT request.id, request.event_id, request.cycle_id, request.user_turn_id,
        request.kind, request.role_name, request.summary, request.body,
        request.metadata_json, request.sequence_no, request.content_hash, request.created_at
    FROM development_trace_entries AS request
    WHERE request.kind = 'HostObservationRequestedV1' AND request.id > ?2
      AND CASE WHEN json_valid(request.metadata_json)
          THEN json_extract(request.metadata_json, '$.installation_id') END = ?1
      AND CASE WHEN json_valid(request.metadata_json)
          THEN json_extract(request.metadata_json, '$.producer') END = 'host_observation'
      AND NOT EXISTS (
          SELECT 1 FROM development_trace_entries AS finished
          WHERE finished.event_id = request.event_id || '-finished'
            AND finished.cycle_id = request.cycle_id
            AND finished.kind = 'HostObservationFinishedV1'
      )
    ORDER BY request.id ASC LIMIT ?3
";
const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const SQLITE_HEADER_BYTES: usize = 20;
const SQLITE_WRITE_VERSION_OFFSET: usize = 18;
const SQLITE_READ_VERSION_OFFSET: usize = 19;
const SQLITE_ROLLBACK_JOURNAL_VERSION: u8 = 1;
const SQLITE_WAL_VERSION: u8 = 2;
const SIDECAR_SUFFIXES: [&str; 3] = ["-journal", "-wal", "-shm"];
const REQUIRED_TABLE_EXISTS_SQL: &str = "
    SELECT EXISTS (
        SELECT 1
        FROM sqlite_schema
        WHERE type = 'table' AND name = ?1
    )
";
const REQUIRED_COLUMNS_PROBE_SQL: &str = "
    SELECT
        id, event_id, cycle_id, user_turn_id, kind, role_name,
        summary, body, metadata_json, sequence_no, content_hash, created_at
    FROM development_trace_entries
    WHERE 0
";
const LIST_CYCLE_SQL: &str = "
    SELECT
        id, event_id, cycle_id, user_turn_id, kind, role_name,
        summary, body, metadata_json, sequence_no, content_hash, created_at
    FROM development_trace_entries
    WHERE cycle_id = ?1
    ORDER BY id ASC
";
const LIST_CYCLE_KIND_SQL: &str = "
    SELECT
        id, event_id, cycle_id, user_turn_id, kind, role_name,
        summary, body, metadata_json, sequence_no, content_hash, created_at
    FROM development_trace_entries
    WHERE cycle_id = ?1 AND kind = ?2
    ORDER BY id ASC
";
pub(super) const SHOW_CYCLE_EVENT_SQL: &str = "
    SELECT
        id, event_id, cycle_id, user_turn_id, kind, role_name,
        summary, body, metadata_json, sequence_no, content_hash, created_at
    FROM development_trace_entries
    WHERE cycle_id = ?1 AND event_id = ?2
    LIMIT 1
";
const USER_CONTINUATION_RECEIPTS_SQL: &str = "
    SELECT
        id, event_id, cycle_id, user_turn_id, kind, role_name,
        summary, body, metadata_json, sequence_no, content_hash, created_at
    FROM development_trace_entries
    WHERE cycle_id = ?1 AND kind = 'UserContinuationReceipt' AND id > ?3
      AND CASE WHEN json_valid(metadata_json)
          THEN json_extract(metadata_json, '$.session_id') END = ?2
    ORDER BY id ASC
";
const LATEST_CYCLE_KIND_SQL: &str = "
    SELECT
        id, event_id, cycle_id, user_turn_id, kind, role_name,
        summary, body, metadata_json, sequence_no, content_hash, created_at
    FROM development_trace_entries
    WHERE cycle_id = ?1 AND kind = ?2
    ORDER BY id DESC LIMIT 1
";
const LATEST_MATCHING_CYCLE_KIND_SQL: &str = "
    SELECT
        id, event_id, cycle_id, user_turn_id, kind, role_name,
        summary, body, metadata_json, sequence_no, content_hash, created_at
    FROM development_trace_entries AS entry
    WHERE cycle_id = ?1 AND kind = ?2 AND EXISTS (
        SELECT 1 FROM json_each(CASE WHEN json_valid(entry.metadata_json)
            THEN entry.metadata_json ELSE '{}' END) AS metadata
        WHERE metadata.key = ?3 AND metadata.type = 'text' AND metadata.value = ?4
    )
    ORDER BY id DESC LIMIT 1
";
const LATEST_DISTINCT_CYCLE_KIND_SQL: &str = "
    WITH candidates AS (
        SELECT entry.id, identity.value AS identity,
            COALESCE(scope.value, identity.value) AS scope,
            COALESCE(delivery.value, CAST(entry.id AS TEXT)) AS delivery
        FROM development_trace_entries AS entry
        JOIN json_each(CASE WHEN json_valid(entry.metadata_json)
            THEN entry.metadata_json ELSE '{}' END) AS identity
            ON identity.key = ?3 AND identity.type = 'text' AND identity.value != ''
        LEFT JOIN json_each(CASE WHEN json_valid(entry.metadata_json)
            THEN entry.metadata_json ELSE '{}' END) AS scope
            ON scope.key = ?4 AND scope.type = 'text' AND scope.value != ''
        LEFT JOIN json_each(CASE WHEN json_valid(entry.metadata_json)
            THEN entry.metadata_json ELSE '{}' END) AS delivery
            ON delivery.key = ?5 AND delivery.type = 'text' AND delivery.value != ''
        WHERE entry.cycle_id = ?1 AND entry.kind = ?2
    ), first_deliveries AS (
        SELECT MIN(id) AS id FROM candidates GROUP BY scope, delivery
    ), transitions AS (
        SELECT id, identity, LAG(identity) OVER (PARTITION BY scope ORDER BY id) AS previous
        FROM candidates WHERE id IN (SELECT id FROM first_deliveries)
    )
    SELECT
        id, event_id, cycle_id, user_turn_id, kind, role_name,
        summary, body, metadata_json, sequence_no, content_hash, created_at
    FROM development_trace_entries
    WHERE id = (
        SELECT MAX(id) FROM transitions WHERE previous IS NULL OR identity != previous
    )
";
const FIRST_MATCHING_CYCLE_KIND_SQL: &str = "
    SELECT id, event_id, cycle_id, user_turn_id, kind, role_name,
        summary, body, metadata_json, sequence_no, content_hash, created_at
    FROM development_trace_entries AS entry
    WHERE cycle_id = ?1 AND kind = ?2 AND EXISTS (
        SELECT 1 FROM json_each(CASE WHEN json_valid(entry.metadata_json)
            THEN entry.metadata_json ELSE '{}' END) AS metadata
        WHERE metadata.key = ?3 AND metadata.type = 'text' AND metadata.value = ?4
    )
    ORDER BY id ASC LIMIT 1
";

/// `SQLite` reader that cannot create, migrate, or write its database.
pub struct SqliteRawEvidenceReader {
    path: PathBuf,
    #[cfg(unix)]
    identity: (u64, u64),
    connection: Mutex<Connection>,
}

struct ReadGuard<'a> {
    connection: MutexGuard<'a, Connection>,
    _access: access::Guard,
}

impl std::ops::Deref for ReadGuard<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        &self.connection
    }
}

#[cfg(unix)]
fn identity(path: &Path) -> std::io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(path)?;
    Ok((m.dev(), m.ino()))
}

impl SqliteRawEvidenceReader {
    /// Opens an existing database with explicit read-only flags and validates its required schema.
    ///
    /// # Errors
    ///
    /// Returns an error when the file is missing, is not a regular rollback-journal database, has
    /// an unsafe journal or WAL/shared-memory sidecar, cannot be opened read-only, or lacks
    /// required schema. SQLite decides whether an ordinary rollback journal needs recovery.
    pub fn open_read_only(path: impl AsRef<Path>) -> RawEvidenceReadResult<Self> {
        let path = path.as_ref();
        let _access = access::acquire(path, false)?;
        validate_storage_preflight(path)?;
        #[cfg(unix)]
        let opened_identity = identity(path)?;

        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let connection = Connection::open_with_flags(path, flags)?;
        validate_storage_preflight(path)?;
        connection.busy_timeout(if access::hook_budget_active() {
            Duration::ZERO
        } else {
            Duration::from_secs(1)
        })?;
        connection.pragma_update(None, "query_only", true)?;
        validate_schema(&connection)?;

        #[cfg(unix)]
        if opened_identity != identity(path)? {
            return Err("raw evidence database was replaced during reader open".into());
        }
        Ok(Self {
            path: path.to_path_buf(),
            #[cfg(unix)]
            identity: opened_identity,
            connection: Mutex::new(connection),
        })
    }

    fn connection(&self) -> RawEvidenceReadResult<ReadGuard<'_>> {
        let access = access::acquire(&self.path, false)?;
        #[cfg(unix)]
        if identity(&self.path)? != self.identity {
            return Err("raw evidence database was replaced after reader open".into());
        }
        let connection = self
            .connection
            .lock()
            .map_err(|error| format!("SQLite raw evidence reader lock poisoned: {error}"))?;
        Ok(ReadGuard { connection, _access: access })
    }
}

pub(super) fn validate_storage_preflight(path: &Path) -> RawEvidenceReadResult<()> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        format!("raw evidence database is unavailable at {}: {error}", path.display())
    })?;
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "raw evidence database path must not be a symbolic link: {}",
            path.display()
        )
        .into());
    }
    if !metadata.is_file() {
        return Err(
            format!("raw evidence database is not a regular file: {}", path.display()).into()
        );
    }

    validate_sidecars(path, true)?;

    let mut file = File::open(path)?;
    let mut header = [0_u8; SQLITE_HEADER_BYTES];
    file.read_exact(&mut header).map_err(|error| {
        format!("raw evidence database header cannot be read at {}: {error}", path.display())
    })?;
    if &header[..SQLITE_HEADER_MAGIC.len()] != SQLITE_HEADER_MAGIC {
        return Err("raw evidence database has invalid SQLite header magic".into());
    }

    let write_version = header[SQLITE_WRITE_VERSION_OFFSET];
    let read_version = header[SQLITE_READ_VERSION_OFFSET];
    match (write_version, read_version) {
        (SQLITE_ROLLBACK_JOURNAL_VERSION, SQLITE_ROLLBACK_JOURNAL_VERSION) => Ok(()),
        (SQLITE_WAL_VERSION, SQLITE_WAL_VERSION) => Err(
            "WAL-mode raw evidence databases are unsupported; rollback-journal mode is required"
                .into(),
        ),
        _ => Err(format!(
            "unsupported SQLite header write/read versions: {write_version}/{read_version}"
        )
        .into()),
    }
}

pub(super) fn validate_no_sidecars(path: &Path) -> RawEvidenceReadResult<()> {
    validate_sidecars(path, false)
}

fn validate_sidecars(path: &Path, allow_rollback_journal: bool) -> RawEvidenceReadResult<()> {
    for suffix in SIDECAR_SUFFIXES {
        let sidecar = sidecar_path(path, suffix);
        match std::fs::symlink_metadata(&sidecar) {
            Ok(metadata)
                if allow_rollback_journal
                    && suffix == "-journal"
                    && metadata.is_file()
                    && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(format!(
                    "raw evidence database sidecar must be absent: {}",
                    sidecar.display()
                )
                .into());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "raw evidence database sidecar cannot be inspected at {}: {error}",
                    sidecar.display()
                )
                .into());
            }
        }
    }
    Ok(())
}

fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

impl RawEvidenceReader for SqliteRawEvidenceReader {
    fn host_observation_notice_requests(
        &self, installation_id: &str, session_id: &str, after_row: i64, limit: u32,
    ) -> RawEvidenceReadResult<Vec<RawEvidenceRecord>> {
        let connection = self.connection()?;
        let mut statement = connection.prepare(
            "WITH requests AS (
                SELECT *, CASE WHEN json_valid(body) THEN body ELSE '{}' END AS parsed
                FROM development_trace_entries WHERE kind = 'HostObservationRequestedV1'
            ), ranked AS (
                SELECT request.*, ROW_NUMBER() OVER (
                    PARTITION BY request.cycle_id, json_extract(parsed, '$.identity.execution_scope'),
                        json_extract(parsed, '$.identity.read')
                    ORDER BY request.id DESC
                ) AS ordinal
                FROM requests AS request
                WHERE json_extract(parsed, '$.identity.installation_id') = ?1
                  AND json_extract(parsed, '$.session_id') = ?2
                  AND (json_extract(parsed, '$.identity.read.purpose') <> 'activity'
                    OR EXISTS (SELECT 1 FROM development_trace_entries AS finished
                      WHERE finished.event_id = request.event_id || '-finished'
                        AND finished.cycle_id = request.cycle_id
                        AND finished.kind = 'HostObservationFinishedV1'))
            ) SELECT id, event_id, cycle_id, user_turn_id, kind, role_name, summary,
                body, metadata_json, sequence_no, content_hash, created_at
              FROM ranked WHERE ordinal = 1 AND id > ?3 ORDER BY id LIMIT ?4"
        )?;
        Ok(statement.query_map(params![installation_id, session_id, after_row, limit], row_to_record)?
            .collect::<Result<Vec<_>, _>>()?)
    }

    fn pending_host_observation_requests(
        &self, installation_id: &str, after_row: i64, limit: u32,
    ) -> RawEvidenceReadResult<Vec<RawEvidenceRecord>> {
        let connection = self.connection()?;
        let mut statement = connection.prepare(PENDING_HOST_OBSERVATIONS_SQL)?;
        Ok(statement.query_map(params![installation_id, after_row, limit], row_to_record)?
            .collect::<Result<Vec<_>, _>>()?)
    }

    fn latest_cycle_summary(
        &self,
        cycle_id: &str,
        kind: &str,
        summary: &str,
        before_row: Option<i64>,
    ) -> RawEvidenceReadResult<Option<RawEvidenceRecord>> {
        self.connection()?.query_row(
            "SELECT id, event_id, cycle_id, user_turn_id, kind, role_name,
                summary, body, metadata_json, sequence_no, content_hash, created_at
             FROM development_trace_entries
             WHERE cycle_id = ?1 AND kind = ?2 AND summary = ?3
               AND (?4 IS NULL OR id < ?4)
             ORDER BY id DESC LIMIT 1",
            params![cycle_id, kind, summary, before_row], row_to_record,
        ).optional().map_err(Into::into)
    }

    fn latest_cycle_kind_matching(
        &self,
        cycle_id: &str,
        kind: &str,
        field: &str,
        value: &str,
    ) -> RawEvidenceReadResult<Option<RawEvidenceRecord>> {
        self.connection()?.query_row(LATEST_MATCHING_CYCLE_KIND_SQL,
            params![cycle_id, kind, field, value], row_to_record).optional().map_err(Into::into)
    }

    fn first_cycle_kind_matching(
        &self,
        cycle_id: &str,
        kind: &str,
        field: &str,
        value: &str,
    ) -> RawEvidenceReadResult<Option<RawEvidenceRecord>> {
        self.connection()?.query_row(FIRST_MATCHING_CYCLE_KIND_SQL,
            params![cycle_id, kind, field, value], row_to_record).optional().map_err(Into::into)
    }

    fn latest_cycle_kind(
        &self,
        cycle_id: &str,
        kind: &str,
        metadata_identity: Option<(&str, &str, &str)>,
    ) -> RawEvidenceReadResult<Option<RawEvidenceRecord>> {
        let connection = self.connection()?;
        Ok(if let Some((identity, scope, delivery)) = metadata_identity {
            connection.query_row(LATEST_DISTINCT_CYCLE_KIND_SQL,
                params![cycle_id, kind, identity, scope, delivery], row_to_record).optional()?
        } else {
            connection.query_row(LATEST_CYCLE_KIND_SQL,
                params![cycle_id, kind], row_to_record).optional()?
        })
    }

    fn list_cycle(&self, cycle_id: &str) -> RawEvidenceReadResult<Vec<RawEvidenceRecord>> {
        let connection = self.connection()?;
        let mut statement = connection.prepare(LIST_CYCLE_SQL)?;
        let records = statement
            .query_map(params![cycle_id], row_to_record)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(records)
    }

    fn list_cycle_kind(
        &self,
        cycle_id: &str,
        kind: &str,
    ) -> RawEvidenceReadResult<Vec<RawEvidenceRecord>> {
        let connection = self.connection()?;
        let mut statement = connection.prepare(LIST_CYCLE_KIND_SQL)?;
        Ok(statement.query_map(params![cycle_id, kind], row_to_record)?
            .collect::<Result<Vec<_>, _>>()?)
    }

    fn show_cycle_event(
        &self,
        cycle_id: &str,
        event_id: &str,
    ) -> RawEvidenceReadResult<Option<RawEvidenceRecord>> {
        let connection = self.connection()?;
        Ok(connection
            .query_row(SHOW_CYCLE_EVENT_SQL, params![cycle_id, event_id], row_to_record)
            .optional()?)
    }

    fn user_continuation_receipts(
        &self,
        cycle_id: &str,
        session_id: &str,
        after_row_id: i64,
    ) -> RawEvidenceReadResult<Vec<RawEvidenceRecord>> {
        let connection = self.connection()?;
        let mut statement = connection.prepare(USER_CONTINUATION_RECEIPTS_SQL)?;
        Ok(statement
            .query_map(params![cycle_id, session_id, after_row_id], row_to_record)?
            .collect::<Result<Vec<_>, _>>()?)
    }
}

pub(super) fn validate_schema(connection: &Connection) -> RawEvidenceReadResult<()> {
    let table_exists: bool =
        connection
            .query_row(REQUIRED_TABLE_EXISTS_SQL, params![REQUIRED_TABLE_NAME], |row| row.get(0))?;
    if !table_exists {
        return Err(format!("required table {REQUIRED_TABLE_NAME} is missing").into());
    }
    connection.prepare(REQUIRED_COLUMNS_PROBE_SQL).map_err(|error| -> RawEvidenceReadError {
        format!("required columns are missing from {REQUIRED_TABLE_NAME}: {error}").into()
    })?;
    Ok(())
}

pub(super) fn row_to_record(row: &Row<'_>) -> rusqlite::Result<RawEvidenceRecord> {
    Ok(RawEvidenceRecord {
        row_id: row.get(0)?,
        event_id: row.get(1)?,
        cycle_id: row.get(2)?,
        user_turn_id: row.get(3)?,
        kind_raw: row.get(4)?,
        role_name: row.get(5)?,
        summary: row.get(6)?,
        body: row.get(7)?,
        metadata_json_raw: row.get(8)?,
        sequence_no: row.get(9)?,
        content_hash: row.get(10)?,
        created_at: row.get(11)?,
    })
}
