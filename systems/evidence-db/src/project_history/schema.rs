use std::fs::OpenOptions;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use ody_application::ports::project_history_store::ProjectHistoryStoreResult;

use super::schema_definition::{
    APPLICATION_ID, IMMUTABLE_TABLES, NO_REPLACE_GUARDS, TABLES, USER_VERSION, expected_schema,
    immutable_trigger_sql, no_replace_trigger_sql,
};
use super::{integrity_error, storage_error};

pub(super) fn reserve_new_file(path: &Path) -> ProjectHistoryStoreResult<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path).map(|_| ()).map_err(|error| {
        storage_error(format!(
            "{}에 프로젝트 이력 파일을 생성할 수 없습니다: {error}",
            path.display()
        ))
    })
}

pub(super) fn ensure_regular_file(path: &Path) -> ProjectHistoryStoreResult<()> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        storage_error(format!("{}의 프로젝트 이력 파일을 사용할 수 없습니다: {error}", path.display()))
    })?;
    if !metadata.file_type().is_file() {
        return Err(storage_error(format!(
            "프로젝트 이력 경로가 일반 파일 하나가 아닙니다: {}",
            path.display()
        )));
    }
    Ok(())
}

pub(super) fn resolve_sqlite_nofollow_path(path: &Path) -> ProjectHistoryStoreResult<PathBuf> {
    let parent = path.parent().ok_or_else(|| {
        storage_error(format!("프로젝트 이력 경로에 상위 경로가 없습니다: {}", path.display()))
    })?;
    let file_name = path.file_name().ok_or_else(|| {
        storage_error(format!("프로젝트 이력 경로에 파일 이름이 없습니다: {}", path.display()))
    })?;
    let canonical_parent = std::fs::canonicalize(parent).map_err(|error| {
        storage_error(format!(
            "{}에서 프로젝트 이력 상위 경로를 확인할 수 없습니다: {error}",
            parent.display()
        ))
    })?;
    Ok(canonical_parent.join(file_name))
}

pub(super) fn reject_read_only_sidecars(path: &Path) -> ProjectHistoryStoreResult<()> {
    reject_sidecars(path, "프로젝트 이력 읽기 전용 열기")
}

pub(super) fn reject_create_sidecars(path: &Path) -> ProjectHistoryStoreResult<()> {
    reject_sidecars(path, "새 프로젝트 이력 생성")
}

fn reject_sidecars(path: &Path, boundary: &str) -> ProjectHistoryStoreResult<()> {
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut sidecar_name = path.as_os_str().to_os_string();
        sidecar_name.push(suffix);
        let sidecar = PathBuf::from(sidecar_name);
        match std::fs::symlink_metadata(&sidecar) {
            Ok(_) => {
                return Err(integrity_error(format!(
                    "{boundary}에서 보조 파일 {}를 거부합니다",
                    sidecar.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(storage_error(format!(
                    "{}에서 프로젝트 이력 보조 파일을 검사할 수 없습니다: {error}",
                    sidecar.display()
                )));
            }
        }
    }
    Ok(())
}

pub(super) fn configure(connection: &Connection) -> ProjectHistoryStoreResult<()> {
    connection
        .busy_timeout(Duration::from_secs(1))
        .map_err(|error| storage_error(format!("사용 중 대기 제한 시간을 설정할 수 없습니다: {error}")))?;
    connection
        .pragma_update(None, "foreign_keys", true)
        .map_err(|error| storage_error(format!("외래 키를 활성화할 수 없습니다: {error}")))?;
    Ok(())
}

pub(super) fn configure_query_only(connection: &Connection) -> ProjectHistoryStoreResult<()> {
    connection
        .pragma_update(None, "query_only", true)
        .map_err(|error| storage_error(format!("조회 전용 모드를 활성화할 수 없습니다: {error}")))?;
    let enabled: i64 = connection
        .pragma_query_value(None, "query_only", |row| row.get(0))
        .map_err(|error| storage_error(format!("조회 전용 모드를 다시 읽을 수 없습니다: {error}")))?;
    if enabled != 1 {
        return Err(storage_error("조회 전용 모드가 유지되지 않았습니다"));
    }
    Ok(())
}

pub(super) fn initialize(connection: &mut Connection) -> ProjectHistoryStoreResult<()> {
    connection
        .pragma_update(None, "journal_mode", "DELETE")
        .map_err(|error| storage_error(format!("저널 모드를 고정할 수 없습니다: {error}")))?;
    connection
        .pragma_update(None, "synchronous", "FULL")
        .map_err(|error| storage_error(format!("동기화 모드를 고정할 수 없습니다: {error}")))?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| storage_error(format!("스키마 트랜잭션을 시작할 수 없습니다: {error}")))?;
    transaction
        .pragma_update(None, "application_id", APPLICATION_ID)
        .map_err(|error| storage_error(format!("application_id를 설정할 수 없습니다: {error}")))?;
    transaction
        .pragma_update(None, "user_version", USER_VERSION)
        .map_err(|error| storage_error(format!("user_version을 설정할 수 없습니다: {error}")))?;
    for (_, sql) in TABLES {
        transaction.execute_batch(sql).map_err(|error| {
            storage_error(format!("프로젝트 이력 테이블을 생성할 수 없습니다: {error}"))
        })?;
    }
    for (table, predicate) in NO_REPLACE_GUARDS {
        transaction
            .execute_batch(&no_replace_trigger_sql(table, predicate))
            .map_err(|error| storage_error(format!("교체 금지 삽입 트리거 실패: {error}")))?;
    }
    for table in IMMUTABLE_TABLES {
        transaction.execute_batch(&immutable_trigger_sql(table, "update")).map_err(|error| {
            storage_error(format!("추가 전용 갱신 트리거 실패: {error}"))
        })?;
        transaction.execute_batch(&immutable_trigger_sql(table, "delete")).map_err(|error| {
            storage_error(format!("추가 전용 삭제 트리거 실패: {error}"))
        })?;
    }
    transaction
        .execute_batch(
            "CREATE TRIGGER project_heads_no_delete
             BEFORE DELETE ON project_heads
             BEGIN SELECT RAISE(ABORT, 'project_heads cannot be deleted'); END;
             CREATE TRIGGER project_heads_step_only
             BEFORE UPDATE ON project_heads
             WHEN NEW.project_id != OLD.project_id OR NEW.last_order != OLD.last_order + 1
             BEGIN SELECT RAISE(ABORT, 'project head must advance by exactly one'); END;",
        )
        .map_err(|error| {
            storage_error(format!("프로젝트 최신 상태 트리거를 생성할 수 없습니다: {error}"))
        })?;
    transaction.commit().map_err(|error| {
        storage_error(format!("프로젝트 이력 스키마를 확정할 수 없습니다: {error}"))
    })
}

pub(super) fn validate(connection: &Connection) -> ProjectHistoryStoreResult<()> {
    validate_journal_mode(connection)?;
    validate_identity(connection)?;
    validate_schema_objects(connection)?;
    let quick_check: String =
        connection
            .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
            .map_err(|error| integrity_error(format!("quick_check를 실행할 수 없습니다: {error}")))?;
    if quick_check != "ok" {
        return Err(integrity_error(format!("quick_check 실패: {quick_check}")));
    }
    let foreign_key_failure: Option<String> = connection
        .query_row("PRAGMA foreign_key_check", [], |row| row.get(0))
        .optional()
        .map_err(|error| integrity_error(format!("foreign_key_check를 실행할 수 없습니다: {error}")))?;
    if let Some(table) = foreign_key_failure {
        return Err(integrity_error(format!("{table}의 외래 키 무결성 검증 실패")));
    }
    Ok(())
}

fn validate_journal_mode(connection: &Connection) -> ProjectHistoryStoreResult<()> {
    let journal_mode: String = connection
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .map_err(|error| integrity_error(format!("저널 모드를 읽을 수 없습니다: {error}")))?;
    if !journal_mode.eq_ignore_ascii_case("delete") {
        return Err(integrity_error(format!(
            "예상하지 않은 프로젝트 이력 저널 모드 {journal_mode}"
        )));
    }
    Ok(())
}

fn validate_identity(connection: &Connection) -> ProjectHistoryStoreResult<()> {
    let application_id: i64 =
        connection
            .query_row("PRAGMA application_id", [], |row| row.get(0))
            .map_err(|error| integrity_error(format!("application_id를 읽을 수 없습니다: {error}")))?;
    let user_version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|error| integrity_error(format!("user_version을 읽을 수 없습니다: {error}")))?;
    if application_id != APPLICATION_ID || !matches!(user_version, USER_VERSION | 2) {
        return Err(integrity_error(format!(
            "예상하지 않은 프로젝트 이력 식별 정보 {application_id}/{user_version}"
        )));
    }
    Ok(())
}

fn validate_schema_objects(connection: &Connection) -> ProjectHistoryStoreResult<()> {
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|error| integrity_error(format!("스키마 버전을 확인할 수 없습니다: {error}")))?;
    let expected = expected_schema().into_iter().map(|(kind, name, table, sql)| {
        (kind, name, table, if version == 2 { revision_schema_sql(&sql) } else { sql })
    }).collect::<Vec<_>>();
    let mut statement = connection
        .prepare(
            "SELECT type, name, tbl_name, sql FROM sqlite_schema
             WHERE name NOT GLOB 'sqlite_*' AND sql IS NOT NULL ORDER BY type, name",
        )
        .map_err(|error| integrity_error(format!("스키마 목록을 준비할 수 없습니다: {error}")))?;
    let actual = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })
        .map_err(|error| integrity_error(format!("스키마 목록을 읽을 수 없습니다: {error}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| integrity_error(format!("스키마 객체를 읽을 수 없습니다: {error}")))?;
    if actual.len() != expected.len() {
        return Err(integrity_error(format!(
            "예상하지 않은 프로젝트 이력 스키마 객체 개수 {}; 필요 개수: {}",
            actual.len(),
            expected.len()
        )));
    }
    for (object_type, name, table, sql) in expected {
        let Some((_, _, actual_table, actual_sql)) = actual
            .iter()
            .find(|(kind, actual_name, _, _)| kind == object_type && *actual_name == name)
        else {
            return Err(integrity_error(format!("필수 스키마 객체 {name}이 없습니다")));
        };
        if actual_table != table || normalize(actual_sql) != normalize(&sql) {
            return Err(integrity_error(format!("스키마 객체 {name}이 v1과 다릅니다")));
        }
    }
    Ok(())
}

fn normalize(sql: &str) -> String {
    sql.trim().trim_end_matches(';').split_whitespace().collect::<Vec<_>>().join(" ")
}

fn revision_schema_sql(sql: &str) -> String {
    sql.replace("        UNIQUE (project_id, triggering_cycle_id),\n", "")
        .replace("            OR existing.triggering_cycle_id = NEW.triggering_cycle_id\n", "")
}

/// Runs only inside the first explicit report-revision event's write transaction.
/// Existing event, publication and input bytes are copied unchanged; no generic open migrates.
pub(super) fn enable_report_revisions(connection: &Connection) -> ProjectHistoryStoreResult<()> {
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|error| storage_error(format!("스키마 버전을 확인할 수 없습니다: {error}")))?;
    if version == 2 { return Ok(()); }
    validate(connection)?;
    // These are temporary transactional copies of the two constrained projection tables.
    // Their event stream remains authoritative and is checked again before commit.
    connection.execute_batch(
        "CREATE TEMP TABLE ody_revision_publications AS SELECT * FROM stage9_publications;
         CREATE TEMP TABLE ody_revision_inputs AS SELECT * FROM stage9_publication_inputs;
         DROP TABLE stage9_publication_inputs;
         DROP TABLE stage9_publications;",
    ).map_err(|error| storage_error(format!("보고 개정 조회 상태 준비 실패: {error}")))?;
    for (table, sql) in TABLES.iter().filter(|(table, _)| matches!(*table, "stage9_publications" | "stage9_publication_inputs")) {
        connection.execute_batch(&revision_schema_sql(sql))
            .map_err(|error| storage_error(format!("보고 개정 테이블 생성 실패: {error}")))?;
        let temporary = if *table == "stage9_publications" { "ody_revision_publications" } else { "ody_revision_inputs" };
        connection.execute_batch(&format!("INSERT INTO {table} SELECT * FROM {temporary};"))
            .map_err(|error| storage_error(format!("보고 개정의 정확한 복사 실패: {error}")))?;
        let predicate = NO_REPLACE_GUARDS.iter().find(|(name, _)| name == table).unwrap().1;
        connection.execute_batch(&revision_schema_sql(&no_replace_trigger_sql(table, predicate)))
            .map_err(|error| storage_error(format!("보고 개정 보호 조건 생성 실패: {error}")))?;
        for operation in ["update", "delete"] {
            connection.execute_batch(&immutable_trigger_sql(table, operation))
                .map_err(|error| storage_error(format!("보고 개정 불변성 보호 조건 생성 실패: {error}")))?;
        }
    }
    connection.execute_batch(
        "DROP TABLE temp.ody_revision_inputs; DROP TABLE temp.ody_revision_publications; PRAGMA user_version = 2;",
    ).map_err(|error| storage_error(format!("보고 개정 스키마 마무리 실패: {error}")))?;
    validate(connection)
}
