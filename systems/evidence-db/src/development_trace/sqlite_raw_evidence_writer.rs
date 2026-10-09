//! Short rollback-journal transactions using the existing development-trace row contract.

use super::sqlite_raw_evidence_reader::{
    validate_no_sidecars, validate_schema, validate_storage_preflight,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::{
    fs::OpenOptions,
    path::{Path, PathBuf},
    time::Duration,
};
use ody_application::ports::raw_evidence_writer::{RawEvidenceWriteResult, RawEvidenceWriter};
use ody_domain::{
    canonical_evidence::Sha256Digest,
    raw_evidence::{RawEvidenceAppend, RawEvidenceInput},
};

const SCHEMA: &str = "CREATE TABLE development_trace_entries (
    id INTEGER PRIMARY KEY, event_id TEXT NOT NULL UNIQUE, cycle_id TEXT NOT NULL,
    user_turn_id TEXT, kind TEXT NOT NULL, role_name TEXT, summary TEXT NOT NULL,
    body TEXT NOT NULL, metadata_json TEXT NOT NULL, sequence_no INTEGER,
    content_hash TEXT, created_at TEXT NOT NULL
);";

/// Opens a new connection for each append and closes it before a reader consumes the result.
pub struct SqliteRawEvidenceWriter {
    path: PathBuf,
}

impl SqliteRawEvidenceWriter {
    /// Uses an exact caller-owned path; creates only an absent database, never migrates one.
    ///
    /// # Errors
    /// Rejects non-plain paths, unsafe sidecars, unsupported schema, and unavailable storage.
    pub fn open(path: impl AsRef<Path>) -> RawEvidenceWriteResult<Self> {
        let path = path.as_ref();
        let parent = path.parent().ok_or("추적 데이터베이스에 상위 경로가 없습니다")?;
        if std::fs::canonicalize(parent)? != parent || !parent.is_dir() {
            return Err("추적 상위 경로는 기존 정식 디렉터리여야 합니다".into());
        }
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
                        connection.execute_batch(SCHEMA)?;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        validate_storage_preflight(path)?;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            Err(error) => return Err(error.into()),
        }
        validate_storage_preflight(path)?;
        validate_schema(&Self::connect(path)?)?;
        Ok(Self { path: path.to_path_buf() })
    }

    fn connect(path: &Path) -> RawEvidenceWriteResult<Connection> {
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        connection.busy_timeout(Duration::from_secs(1))?;
        Ok(connection)
    }
}

impl RawEvidenceWriter for SqliteRawEvidenceWriter {
    fn append(&self, input: &RawEvidenceInput) -> RawEvidenceWriteResult<RawEvidenceAppend> {
        validate_storage_preflight(&self.path)?;
        let mut connection = Self::connect(&self.path)?;
        validate_schema(&connection)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
                || hash.as_deref() != Some(Sha256Digest::of_payload(body.as_bytes()).to_string().as_str())
            {
                return Err("원본 이벤트 식별 정보가 저장된 사용 사실과 충돌합니다".into());
            }
            transaction.commit()?;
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
            return Err("원본 근거 추가 후 재조회가 다릅니다".into());
        }
        transaction.commit()?;
        Ok(RawEvidenceAppend::Appended(id))
    }
}
