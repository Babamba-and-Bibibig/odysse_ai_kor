//! File-backed working notes. These notes never confer canonical execution authority.

use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fs2::FileExt;
use serde_json::{Value, json};
use ody_domain::canonical_evidence::Sha256Digest;

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

mod compaction;
pub use compaction::RestorePage;

/// Workspace-local notes and a small index, separated by the actual maintenance/cycle scope.
pub struct MemoryStore {
    root: PathBuf,
    scope: String,
}

impl MemoryStore {
    /// Selects an existing workspace without creating storage on a read.
    pub fn new(root: &Path, scope: &str) -> Result<Self> {
        if scope.trim().is_empty() {
            return Err("memory scope is blank".into());
        }
        Ok(Self { root: fs::canonicalize(root)?, scope: scope.to_owned() })
    }

    /// The absence of the installation-local opt-out marker preserves the default.
    /// Only prompt, compaction and explicit memory operations need this check.
    pub fn enabled(root: &Path) -> Result<bool> {
        let marker = Self::storage_path(root, None, false)?.join("disabled");
        match fs::symlink_metadata(marker) {
            Ok(meta) if meta.is_file() => Ok(false),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
            _ => Err("invalid Ody memory setting".into()),
        }
    }

    fn directory(&self, child: Option<&str>, create: bool) -> Result<PathBuf> {
        Self::storage_path(&self.root, child, create)
    }

    fn storage_path(root: &Path, child: Option<&str>, create: bool) -> Result<PathBuf> {
        let mut path = root.to_path_buf();
        for part in [Some(".xavi"), Some("short-term-memory"), child].into_iter().flatten() {
            path.push(part);
            if create && let Err(error) = fs::create_dir(&path) {
                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(error.into());
                }
            }
            match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.file_type().is_dir() => {}
                Err(error) if !create && error.kind() == io::ErrorKind::NotFound => {}
                _ => return Err("memory directory is not a plain directory".into()),
            }
        }
        Ok(path)
    }

    fn lock(&self) -> Result<File> {
        let path = self.directory(None, true)?.join("write.lock");
        require_plain_file(&path)?;
        let file =
            OpenOptions::new().create(true).truncate(false).read(true).write(true).open(path)?;
        file.lock_exclusive()?;
        // Serialize opt-out with saves and compaction, including restore acknowledgments.
        if !Self::enabled(&self.root)? {
            return Err("Ody memory is off. Run ./ody memory on to enable it.".into());
        }
        Ok(file)
    }

    fn index(&self) -> Result<Value> {
        let path = self.directory(None, false)?.join("index.json");
        let value = read_json(&path)?.unwrap_or_else(|| {
            json!({
                "schema": 1, "workspace": self.root, "entries": {}, "sessions": {},
            })
        });
        if value["schema"] != 1
            || value["workspace"] != json!(self.root)
            || !value["entries"].is_object()
            || !value["sessions"].is_object()
        {
            return Err("memory index schema/workspace differs".into());
        }
        Ok(value)
    }

    /// Saves explicitly supplied notes. Entry durability precedes the atomic index replacement.
    pub fn save(&self, session: &str, task: &str, notes: Value) -> Result<Value> {
        if session.trim().is_empty()
            || task.trim().is_empty()
            || notes["title"].as_str().is_none_or(|text| text.trim().is_empty())
            || !notes["summary"].is_string()
            || !notes["sections"].is_object()
        {
            return Err("memory requires session/task, title, summary and sections".into());
        }
        for name in [
            "objective",
            "scope",
            "decisions",
            "changes",
            "verification",
            "remaining",
            "next_action",
            "references",
        ] {
            if !notes["sections"][name].is_string() {
                return Err(format!("memory section must be a string: {name}").into());
            }
        }
        if notes.get("tags").is_some_and(|tags| {
            tags.as_array().is_none_or(|items| items.iter().any(|item| !item.is_string()))
        }) {
            return Err("memory tags must be a string array".into());
        }
        let entry = json!({"schema": 1, "workspace": self.root, "scope": self.scope,
            "session": session, "task": task, "notes": notes});
        let bytes = serde_json::to_vec(&entry)?;
        let id = Sha256Digest::of_payload(&bytes).to_string();
        let _lock = self.lock()?;
        self.recover_cleanup(session)?;
        let mut index = self.index()?;
        let mut queue = self.queue(&index, session)?;
        let path = self.directory(Some("entries"), true)?.join(format!("{id}.json"));
        if let Some(existing) = read_json(&path)? {
            if existing != entry {
                return Err("memory content address conflicts".into());
            }
        } else {
            atomic_write(&path, &entry)?;
        }
        let metadata = json!({"id": id, "scope": self.scope, "session": session, "task": task,
            "title": notes["title"], "summary": notes["summary"], "tags": notes.get("tags").cloned().unwrap_or_else(|| json!([])),
            "references": notes["sections"]["references"]});
        index["entries"][&id] = metadata.clone();
        index["sessions"][session_key(session, &self.scope)] = id.clone().into();
        queue.push(id.clone())?;
        self.put_queue(&mut index, session, &queue)?;
        atomic_write(&self.directory(None, false)?.join("index.json"), &index).map_err(
            |error| format!("memory entry {id} is stored; index update failed: {error}"),
        )?;
        Ok(metadata)
    }

    /// Searches small index metadata; historical scopes require explicit selection.
    pub fn list(&self, query: &str, task: Option<&str>, all_scopes: bool) -> Result<Value> {
        let query = query.to_lowercase();
        let index = self.index()?;
        Ok(index["entries"]
            .as_object()
            .unwrap()
            .values()
            .filter(|item| {
                (all_scopes || item["scope"] == self.scope)
                    && task.is_none_or(|task| item["task"] == task)
                    && item.to_string().to_lowercase().contains(&query)
            })
            .cloned()
            .collect::<Vec<_>>()
            .into())
    }

    fn entry(&self, id: &str) -> Result<Value> {
        Ok(self.entry_bytes(id)?.0)
    }

    fn entry_bytes(&self, id: &str) -> Result<(Value, Vec<u8>)> {
        if id.len() != 64 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("memory id must be a content hash".into());
        }
        let path = self.directory(Some("entries"), false)?.join(format!("{id}.json"));
        require_plain_file(&path)?;
        let bytes = fs::read(path)?;
        let entry: Value = serde_json::from_slice(&bytes)?;
        if Sha256Digest::of_payload(&serde_json::to_vec(&entry)?).to_string() != id
            || entry["schema"] != 1
            || entry["workspace"] != json!(self.root)
            || entry["scope"] != self.scope
        {
            return Err("memory hash/workspace/scope differs".into());
        }
        Ok((entry, bytes))
    }

    /// Reads explicitly selected sections. Missing sections fail instead of returning all notes.
    pub fn read(&self, id: &str, sections: &[&str]) -> Result<Value> {
        let entry = self.entry(id)?;
        let notes = &entry["notes"];
        let mut selected = serde_json::Map::new();
        if sections == ["all"] {
            selected = notes["sections"].as_object().ok_or("memory sections are absent")?.clone();
        } else {
            for section in sections {
                let value = notes["sections"].get(section).ok_or("unknown memory section")?;
                selected.insert((*section).to_owned(), value.clone());
            }
        }
        Ok(json!({"id": id, "task": entry["task"], "title": notes["title"],
            "scope": self.scope, "sections": selected, "authority": "saved notes; recheck current canonical state before execution"}))
    }

    fn checkpoint_path(&self, session: &str, create: bool) -> Result<PathBuf> {
        Ok(self
            .directory(Some("checkpoints"), create)?
            .join(format!("{}.json", session_key(session, &self.scope))))
    }
}

fn session_key(session: &str, scope: &str) -> String {
    Sha256Digest::of_payload(json!([session, scope]).to_string().as_bytes()).to_string()
}

fn require_plain_file(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err("memory file is not a regular non-symlink file".into()),
    }
}

fn read_json(path: &Path) -> Result<Option<Value>> {
    require_plain_file(path)?;
    match fs::read(path) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn atomic_write(path: &Path, value: &Value) -> Result<()> {
    require_plain_file(path)?;
    let parent = path.parent().ok_or("memory path lacks parent")?;
    let temporary = parent.join(format!(
        ".memory-{}-{}.tmp",
        std::process::id(),
        TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary)?;
    let result = (|| -> Result<()> {
        file.write_all(&serde_json::to_vec(value)?)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}
