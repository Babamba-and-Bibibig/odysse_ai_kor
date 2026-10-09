use std::path::Path;

use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use ody_application::ports::project_history_store::{
    ProjectHistoryStoreError, ProjectHistoryStoreErrorKind, ProjectHistoryStoreResult,
};
use ody_domain::project_history::{
    FirstAdmissionBundleV1, FirstAdmissionDispositionError, FirstAdmissionHeadV1,
    ProjectHistoryLifecycleV1,
};

use super::projection_insert::insert_projection_rows;
use super::schema::resolve_sqlite_nofollow_path;
use super::snapshot::{insert_event_rows, validate_all_projects};
use super::{integrity_error, storage_error};

pub(super) fn update_head(
    connection: &Connection,
    previous: &ProjectHistoryLifecycleV1,
    next: &ProjectHistoryLifecycleV1,
) -> ProjectHistoryStoreResult<()> {
    let head = FirstAdmissionHeadV1::new(
        next.first_admission().project_id(),
        next.head_order(),
        next.head_event_hash(),
        next.head_state_hash(),
    )
    .map_err(|error| integrity_error(format!("다음 수명주기 최신 상태가 올바르지 않습니다: {error}")))?;
    let changed = connection
        .execute(
            "UPDATE project_heads
             SET last_order = ?1, last_event_hash = ?2, state_hash = ?3, head = ?4
             WHERE project_id = ?5 AND last_order = ?6
               AND last_event_hash = ?7 AND state_hash = ?8",
            params![
                head.project_order(),
                head.event_hash().as_bytes().as_slice(),
                head.state_hash().as_bytes().as_slice(),
                head.encode(),
                head.project_id(),
                previous.head_order(),
                previous.head_event_hash().as_bytes().as_slice(),
                previous.head_state_hash().as_bytes().as_slice(),
            ],
        )
        .map_err(|error| storage_error(format!("프로젝트 최신 상태를 전진시킬 수 없습니다: {error}")))?;
    if changed != 1 {
        return Err(ProjectHistoryStoreError::new(
            ProjectHistoryStoreErrorKind::StaleHead,
            "프로젝트 최신 상태가 예상한 정확한 이전 상태에서 전진하지 않았습니다",
        ));
    }
    Ok(())
}

pub(super) fn open_writable(path: &Path) -> ProjectHistoryStoreResult<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let sqlite_path = resolve_sqlite_nofollow_path(path)?;
    Connection::open_with_flags(&sqlite_path, flags).map_err(|error| {
        storage_error(format!(
            "{}에서 프로젝트 이력 파일을 쓰기 가능으로 열 수 없습니다: {error}",
            path.display()
        ))
    })
}

pub(super) fn validate_snapshot(connection: &mut Connection) -> ProjectHistoryStoreResult<()> {
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(|error| storage_error(format!("검증 트랜잭션을 시작할 수 없습니다: {error}")))?;
    validate_all_projects(&transaction)?;
    transaction
        .commit()
        .map_err(|error| storage_error(format!("검증 트랜잭션을 확정할 수 없습니다: {error}")))
}

pub(super) fn insert_bundle(
    connection: &Connection,
    bundle: &FirstAdmissionBundleV1,
) -> ProjectHistoryStoreResult<()> {
    let head = bundle.head();
    let storage = bundle.storage_bytes();
    let changed = connection
        .execute(
            "INSERT INTO project_heads (
                project_id, last_order, last_event_hash, state_hash, head
             ) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                head.project_id(),
                head.project_order(),
                head.event_hash().as_bytes().as_slice(),
                head.state_hash().as_bytes().as_slice(),
                storage.project_head(),
            ],
        )
        .map_err(|error| storage_error(format!("프로젝트 최신 상태를 삽입할 수 없습니다: {error}")))?;
    if changed != 1 {
        return Err(integrity_error("프로젝트 최신 상태 삽입이 정확히 한 행에 적용되지 않았습니다"));
    }
    insert_event_rows(connection, bundle)?;
    insert_projection_rows(connection, bundle)
}

pub(super) fn disposition_error(error: FirstAdmissionDispositionError) -> ProjectHistoryStoreError {
    let kind = match error {
        FirstAdmissionDispositionError::FirstAdmissionBundleConflict => {
            ProjectHistoryStoreErrorKind::FirstAdmissionBundleConflict
        }
        FirstAdmissionDispositionError::ConflictingReplay => {
            ProjectHistoryStoreErrorKind::ConflictingReplay
        }
        FirstAdmissionDispositionError::StaleHead => ProjectHistoryStoreErrorKind::StaleHead,
        FirstAdmissionDispositionError::IllegalTransition => {
            ProjectHistoryStoreErrorKind::IllegalTransition
        }
    };
    ProjectHistoryStoreError::new(kind, format!("최초 실행 승인 처리 실패: {error:?}"))
}
