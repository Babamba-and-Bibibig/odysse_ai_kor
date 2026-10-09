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

/// Workspace-local notes and a small index, separated by the actual maintenance/cycle scope.
pub struct MemoryStore {
    root: PathBuf,
    scope: String,
}

impl MemoryStore {
    /// Selects an existing workspace without creating storage on a read.
    pub fn new(root: &Path, scope: &str) -> Result<Self> {
        if scope.trim().is_empty() {
            return Err("기억 범위가 비어 있습니다".into());
        }
        Ok(Self { root: fs::canonicalize(root)?, scope: scope.to_owned() })
    }

    fn directory(&self, child: Option<&str>, create: bool) -> Result<PathBuf> {
        let mut path = self.root.clone();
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
                _ => return Err("기억 디렉터리가 일반 디렉터리가 아닙니다".into()),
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
            return Err("기억 색인 스키마·작업공간이 다릅니다".into());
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
            return Err("기억에는 세션·작업, 제목, 요약, 구분 영역이 필요합니다".into());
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
            if notes["sections"].get(name).is_none_or(Value::is_null) {
                return Err(format!("기억 영역이 없습니다: {name}").into());
            }
        }
        if notes.get("tags").is_some_and(|tags| {
            tags.as_array().is_none_or(|items| items.iter().any(|item| !item.is_string()))
        }) {
            return Err("기억 태그는 문자열 배열이어야 합니다".into());
        }
        let entry = json!({"schema": 1, "workspace": self.root, "scope": self.scope,
            "session": session, "task": task, "notes": notes});
        let bytes = serde_json::to_vec(&entry)?;
        let id = Sha256Digest::of_payload(&bytes).to_string();
        let _lock = self.lock()?;
        let mut index = self.index()?;
        let path = self.directory(Some("entries"), true)?.join(format!("{id}.json"));
        if let Some(existing) = read_json(&path)? {
            if existing != entry {
                return Err("기억 내용 주소가 충돌합니다".into());
            }
        } else {
            atomic_write(&path, &entry)?;
        }
        let metadata = json!({"id": id, "scope": self.scope, "session": session, "task": task,
            "title": notes["title"], "summary": notes["summary"], "tags": notes.get("tags").cloned().unwrap_or_else(|| json!([])),
            "references": notes["sections"]["references"]});
        index["entries"][&id] = metadata.clone();
        index["sessions"][session_key(session, &self.scope)] = id.clone().into();
        atomic_write(&self.directory(None, false)?.join("index.json"), &index).map_err(
            |error| format!("기억 항목 {id}는 저장됐으나 색인 갱신 실패: {error}"),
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
        if id.len() != 64 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("기억 식별자는 내용 해시여야 합니다".into());
        }
        let path = self.directory(Some("entries"), false)?.join(format!("{id}.json"));
        let entry = read_json(&path)?.ok_or("기억 항목이 없습니다")?;
        if Sha256Digest::of_payload(&serde_json::to_vec(&entry)?).to_string() != id
            || entry["schema"] != 1
            || entry["workspace"] != json!(self.root)
            || entry["scope"] != self.scope
        {
            return Err("기억 해시·작업공간·범위가 다릅니다".into());
        }
        Ok(entry)
    }

    /// Reads explicitly selected sections. Missing sections fail instead of returning all notes.
    pub fn read(&self, id: &str, sections: &[&str]) -> Result<Value> {
        let entry = self.entry(id)?;
        let notes = &entry["notes"];
        let mut selected = serde_json::Map::new();
        if sections == ["all"] {
            selected = notes["sections"].as_object().ok_or("기억 항목의 구분 영역이 없습니다")?.clone();
        } else {
            for section in sections {
                let value = notes["sections"].get(section).ok_or("알 수 없는 기억 영역입니다")?;
                selected.insert((*section).to_owned(), value.clone());
            }
        }
        Ok(json!({"id": id, "task": entry["task"], "title": notes["title"],
            "scope": self.scope, "sections": selected, "authority": "저장된 메모입니다. 실행 전에 현재 정식 상태를 재확인하세요"}))
    }

    fn checkpoint_path(&self, session: &str, create: bool) -> Result<PathBuf> {
        Ok(self
            .directory(Some("checkpoints"), create)?
            .join(format!("{}.json", session_key(session, &self.scope))))
    }

    /// Freezes the current saved entry before compaction; no model summary is manufactured.
    pub fn pre_compact(&self, session: &str, boundary: &Value) -> Result<bool> {
        let path = self.checkpoint_path(session, false)?;
        if !path.try_exists()?
            && self.index()?["sessions"][session_key(session, &self.scope)].is_null()
        {
            return Ok(false);
        }
        let _lock = self.lock()?;
        let path = self.checkpoint_path(session, true)?;
        if let Some(prior) = read_json(&path)? {
            if prior["boundary"] == *boundary
                && prior["session"] == session
                && prior["scope"] == self.scope
                && prior["completed"] == false
                && let Some(id) = prior["entry_id"].as_str()
            {
                if self.entry(id)?["session"] != session {
                    return Err("기억 항목 세션이 다릅니다".into());
                }
                return Ok(true);
            }
            // A new Pre invalidates the old completion even if selecting new notes fails.
            atomic_write(
                &path,
                &json!({"session": session, "scope": self.scope,
                "boundary": boundary, "entry_id": null, "completed": false,
                "restore_emitted": false}),
            )?;
        }
        let index = self.index()?;
        let Some(id) = index["sessions"][session_key(session, &self.scope)].as_str() else {
            return Ok(false);
        };
        if self.entry(id)?["session"] != session {
            return Err("기억 항목 세션이 다릅니다".into());
        }
        atomic_write(
            &path,
            &json!({"session": session, "scope": self.scope,
            "boundary": boundary, "entry_id": id, "completed": false, "restore_emitted": false}),
        )?;
        Ok(true)
    }

    /// Records only the matching completed compaction boundary, preserving existing lifecycle rules.
    pub fn post_compact(&self, session: &str, boundary: &Value) -> Result<bool> {
        let path = self.checkpoint_path(session, false)?;
        if !path.try_exists()? {
            return Ok(false);
        }
        let _lock = self.lock()?;
        let Some(mut checkpoint) = read_json(&path)? else { return Ok(false) };
        if checkpoint["boundary"] != *boundary
            || checkpoint["session"] != session
            || checkpoint["scope"] != self.scope
        {
            return Err("기억 압축 경계가 다릅니다".into());
        }
        if self.entry(checkpoint["entry_id"].as_str().ok_or("기억 확인점에 항목이 없습니다")?)?["session"]
            != session
        {
            return Err("기억 항목 세션이 다릅니다".into());
        }
        if checkpoint["completed"] != true {
            checkpoint["completed"] = true.into();
            atomic_write(&path, &checkpoint)?;
        }
        Ok(true)
    }

    /// Prepares a small resume pointer; successful output must be acknowledged separately.
    pub fn compact_resume(&self, session: &str) -> Result<Option<Value>> {
        let path = self.checkpoint_path(session, false)?;
        if !path.try_exists()? {
            return Ok(None);
        }
        let _lock = self.lock()?;
        let Some(checkpoint) = read_json(&path)? else { return Ok(None) };
        if checkpoint["session"] != session
            || checkpoint["scope"] != self.scope
            || checkpoint["completed"] != true
        {
            return Err("기억에 일치하는 완료된 압축이 없습니다".into());
        }
        if checkpoint["restore_emitted"] == true {
            return Ok(None);
        }
        let id = checkpoint["entry_id"].as_str().ok_or("기억 확인점에 항목이 없습니다")?.to_owned();
        let entry = self.entry(&id)?;
        if entry["session"] != session {
            return Err("기억 항목 세션이 다릅니다".into());
        }
        let resume = json!({"id": id, "title": entry["notes"]["title"], "scope": self.scope,
            "task": entry["task"], "remaining": entry["notes"]["sections"]["remaining"],
            "next_action": entry["notes"]["sections"]["next_action"]});
        Ok(Some(resume))
    }

    /// Marks successful hook stdout delivery without claiming that the model consumed it.
    pub fn acknowledge_resume(&self, session: &str, entry_id: &str) -> Result<()> {
        let path = self.checkpoint_path(session, false)?;
        let _lock = self.lock()?;
        let mut checkpoint = read_json(&path)?.ok_or("기억 확인점이 없습니다")?;
        if checkpoint["session"] != session
            || checkpoint["scope"] != self.scope
            || checkpoint["completed"] != true
            || checkpoint["entry_id"] != entry_id
        {
            return Err("기억 복원 수신이 확인점과 다릅니다".into());
        }
        if checkpoint["restore_emitted"] != true {
            checkpoint["restore_emitted"] = true.into();
            atomic_write(&path, &checkpoint)?;
        }
        Ok(())
    }
}

fn session_key(session: &str, scope: &str) -> String {
    Sha256Digest::of_payload(json!([session, scope]).to_string().as_bytes()).to_string()
}

fn require_plain_file(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err("기억 파일이 심볼릭 링크가 아닌 일반 파일이 아닙니다".into()),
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
    let parent = path.parent().ok_or("기억 경로에 상위 경로가 없습니다")?;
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
