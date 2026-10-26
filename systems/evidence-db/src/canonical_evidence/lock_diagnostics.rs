//! Best-effort observations, never lock ownership or mutation/replay authority.
//! Active files span synchronous adapter calls; a crash can leave stale observations.

use std::cell::RefCell;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, Error, ErrorCode};
use serde_json::{Value, json};

static SEQUENCE: AtomicU64 = AtomicU64::new(1);
const PEER_LIMIT: usize = 128;
const PEER_BYTE_LIMIT: u64 = 32_768;
thread_local! {
    static OPERATIONS: RefCell<Vec<Observation>> = const { RefCell::new(Vec::new()) };
}

#[derive(Clone)]
pub(super) struct LockDiagnostics {
    directory: PathBuf,
    identity: Value,
}

impl LockDiagnostics {
    pub(super) fn new(path: &Path, access: &str) -> Self {
        let mut directory = path.as_os_str().to_owned();
        directory.push(".lock-diagnostics");
        Self {
            directory: PathBuf::from(directory),
            identity: json!({
                "database_path": path.to_string_lossy(),
                "connection_id": unique_id(),
                "pid": std::process::id(),
                "executable_path": std::env::current_exe().ok().map(|path| path.to_string_lossy().into_owned()),
                "access": access,
                "sqlite_version": rusqlite::version(),
            }),
        }
    }

    pub(super) fn enter(
        &self,
        operation: &str,
        cycle_id: Option<&str>,
        record_id: Option<&str>,
    ) -> OperationGuard {
        let id = unique_id();
        let path = self.directory.join("active").join(format!("{id}.json"));
        let observation = Observation {
            directory: self.directory.clone(),
            path: path.clone(),
            started: Instant::now(),
            data: json!({
                "format_version": 1,
                "operation_id": id,
                "connection": self.identity,
                "thread_id": format!("{:?}", std::thread::current().id()),
                "operation": operation,
                "cycle_id": cycle_id,
                "record_id": record_id,
                "started_unix_ms": unix_ms(),
                "phase": "enter",
                "phase_started_unix_ms": unix_ms(),
                "transaction_open_at_phase_entry": null,
            }),
        };
        write_json(&path, &observation.data);
        OPERATIONS.with(|operations| operations.borrow_mut().push(observation));
        OperationGuard { path, _thread_bound: PhantomData }
    }
}

struct Observation {
    directory: PathBuf,
    path: PathBuf,
    started: Instant,
    data: Value,
}

// The current observation is thread-local, so its guard must not move across threads.
pub(super) struct OperationGuard {
    path: PathBuf,
    _thread_bound: PhantomData<Rc<()>>,
}

impl Drop for OperationGuard {
    fn drop(&mut self) {
        OPERATIONS.with(|operations| {
            let mut operations = operations.borrow_mut();
            if let Some(index) = operations.iter().position(|item| item.path == self.path) {
                operations.remove(index);
            }
        });
        let _ = fs::remove_file(&self.path);
    }
}

pub(super) fn phase(name: &str, connection: &Connection, cycle_id: Option<&str>) {
    #[cfg(test)]
    super::sqlite_canonical_evidence_store::case6_commit_tests::observe_phase(name, connection);
    OPERATIONS.with(|operations| {
        let mut operations = operations.borrow_mut();
        let Some(current) = operations.last_mut() else { return };
        current.data["phase"] = json!(name);
        current.data["phase_started_unix_ms"] = json!(unix_ms());
        // This is a phase-entry observation, NOT rollback/commit evidence after an error.
        current.data["transaction_open_at_phase_entry"] = json!(!connection.is_autocommit());
        if let Some(cycle_id) = cycle_id {
            current.data["cycle_id"] = json!(cycle_id);
        }
        write_json(&current.path, &current.data);
    });
}

pub(super) fn record_error(context: &str, error: &Error) {
    let Error::SqliteFailure(sqlite, _) = error else { return };
    if !matches!(sqlite.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) {
        return;
    }
    OPERATIONS.with(|operations| {
        let operations = operations.borrow();
        let Some(current) = operations.last() else { return };
        let (peers, skipped, truncated) = active_snapshot(&current.directory);
        let event = json!({
            "format_version": 1,
            "observed_unix_ms": unix_ms(),
            "elapsed_ms": current.started.elapsed().as_millis(),
            "operation": current.data,
            "error_context": context,
            "sqlite_primary_code": sqlite.extended_code & 0xff,
            "sqlite_extended_code": sqlite.extended_code,
            "sqlite_code_name": format!("{:?}", sqlite.code),
            "error": error.to_string(),
            "active_observations": peers,
            "unreadable_observations": skipped,
            "observations_truncated": truncated,
            "interpretation": "관측 정보입니다. 자기 자신, 오래된 파일, 잠금 미소유자가 포함될 수 있습니다. 계측되지 않은 연결은 없습니다. 실행 효과나 재시도 권한을 뜻하지 않습니다.",
        });
        write_json(&current.directory.join("failures").join(format!("{}.json", unique_id())), &event);
    });
}

fn active_snapshot(directory: &Path) -> (Vec<Value>, usize, bool) {
    let Ok(entries) = fs::read_dir(directory.join("active")) else {
        return (Vec::new(), 1, false);
    };
    let mut peers = Vec::new();
    let mut skipped = 0;
    for (index, entry) in entries.enumerate() {
        if index == PEER_LIMIT {
            return (peers, skipped, true);
        }
        let value = (|| {
            let entry = entry.ok()?;
            if entry.path().extension()? != "json" {
                return None;
            }
            if !entry.file_type().ok()?.is_file() {
                return None;
            }
            let mut bytes = Vec::new();
            fs::File::open(entry.path())
                .ok()?
                .take(PEER_BYTE_LIMIT + 1)
                .read_to_end(&mut bytes)
                .ok()?;
            if bytes.len() as u64 > PEER_BYTE_LIMIT {
                return None;
            }
            serde_json::from_slice::<Value>(&bytes).ok()
        })();
        if let Some(value) = value {
            peers.push(value);
        } else {
            skipped += 1;
        }
    }
    (peers, skipped, false)
}

fn write_json(path: &Path, value: &Value) {
    // No fsync, SQL, retry, propagated I/O error, or writes to canonical evidence.
    let _ = (|| -> std::io::Result<()> {
        let Some(parent) = path.parent() else { return Ok(()) };
        fs::create_dir_all(parent)?;
        let temporary = path.with_extension("tmp");
        let result = (|| -> std::io::Result<()> {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&temporary)?;
            let bytes = serde_json::to_vec(value)?;
            file.write_all(&bytes)?;
            drop(file);
            fs::rename(&temporary, path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(temporary);
        }
        result
    })();
}

fn unix_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis()
}

fn unique_id() -> String {
    format!(
        "{}-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}
