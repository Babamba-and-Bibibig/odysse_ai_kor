use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, TransactionBehavior};
use ody_application::ports::project_history_store::{
    FirstAdmissionCommitDisposition, FirstAdmissionCommitReceipt, LifecycleCommitDisposition,
    LifecycleCommitReceipt, ProjectHistoryReader, ProjectHistoryStore, ProjectHistoryStoreError,
    ProjectHistoryStoreErrorKind, ProjectHistoryStoreResult,
};
use ody_domain::project_history::{
    FirstAdmissionBundleV1, FirstAdmissionDispositionV1, FirstAdmissionStoredV1, LifecycleEventV1,
    ProjectHistoryLifecycleV1, ProjectHistoryProjectionRowsV1, evaluate_first_admission_v1,
};

use super::lifecycle_snapshot::read_lifecycle_from;
use super::projection_insert::insert_lifecycle_projection_row;
use super::schema::{
    configure, ensure_regular_file, initialize, reject_create_sidecars, reserve_new_file, validate,
};
use super::snapshot::{
    insert_lifecycle_event_row, read_first_admission_from, read_project_ids_from,
    validate_all_projects,
};
use super::store_support::{
    disposition_error, insert_bundle, open_writable, update_head, validate_snapshot,
};
use super::{integrity_error, storage_error};

/// Writable project-history store with one connection per composition instance.
pub struct SqliteProjectHistoryStore {
    connection: Mutex<Connection>,
}

impl SqliteProjectHistoryStore {
    pub(crate) fn create_new(path: &Path) -> ProjectHistoryStoreResult<Self> {
        reject_create_sidecars(path)?;
        reserve_new_file(path)?;
        match Self::open_reserved(path) {
            Ok(store) => Ok(store),
            Err(error) => {
                let cleanup = std::fs::remove_file(path);
                match cleanup {
                    Ok(()) => Err(error),
                    Err(cleanup_error) => Err(storage_error(format!(
                        "{error}; 새로 예약된 프로젝트 이력 파일을 제거하지 못했습니다: {cleanup_error}"
                    ))),
                }
            }
        }
    }

    fn open_reserved(path: &Path) -> ProjectHistoryStoreResult<Self> {
        let mut connection = open_writable(path)?;
        configure(&connection)?;
        initialize(&mut connection)?;
        validate(&connection)?;
        validate_snapshot(&mut connection)?;
        Ok(Self { connection: Mutex::new(connection) })
    }

    pub(crate) fn open_existing(path: &Path) -> ProjectHistoryStoreResult<Self> {
        ensure_regular_file(path)?;
        let mut connection = open_writable(path)?;
        configure(&connection)?;
        validate(&connection)?;
        validate_snapshot(&mut connection)?;
        Ok(Self { connection: Mutex::new(connection) })
    }

    fn connection(&self) -> ProjectHistoryStoreResult<MutexGuard<'_, Connection>> {
        self.connection.lock().map_err(|error| {
            storage_error(format!("프로젝트 이력 저장소 잠금이 손상됐습니다: {error}"))
        })
    }
}

impl ProjectHistoryReader for SqliteProjectHistoryStore {
    fn read_project_ids(&self) -> ProjectHistoryStoreResult<Vec<String>> {
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|error| storage_error(format!("읽기 트랜잭션을 시작할 수 없습니다: {error}")))?;
        let result = read_project_ids_from(&transaction)?;
        transaction
            .commit()
            .map_err(|error| storage_error(format!("읽기 트랜잭션을 확정할 수 없습니다: {error}")))?;
        Ok(result)
    }

    fn read_first_admission(
        &self,
        project_id: &str,
    ) -> ProjectHistoryStoreResult<FirstAdmissionStoredV1> {
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|error| storage_error(format!("읽기 트랜잭션을 시작할 수 없습니다: {error}")))?;
        let result = read_first_admission_from(&transaction, project_id)?;
        transaction
            .commit()
            .map_err(|error| storage_error(format!("읽기 트랜잭션을 확정할 수 없습니다: {error}")))?;
        Ok(result)
    }

    fn read_lifecycle(
        &self,
        project_id: &str,
    ) -> ProjectHistoryStoreResult<ProjectHistoryLifecycleV1> {
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|error| storage_error(format!("읽기 트랜잭션을 시작할 수 없습니다: {error}")))?;
        let result = read_lifecycle_from(&transaction, project_id)?;
        transaction
            .commit()
            .map_err(|error| storage_error(format!("읽기 트랜잭션을 확정할 수 없습니다: {error}")))?;
        Ok(result)
    }
}

impl ProjectHistoryStore for SqliteProjectHistoryStore {
    fn commit_first_admission(
        &self,
        bundle: &FirstAdmissionBundleV1,
    ) -> ProjectHistoryStoreResult<FirstAdmissionCommitReceipt> {
        let mut connection = self.connection()?;
        let transaction =
            connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(
                |error| storage_error(format!("최초 실행 승인 트랜잭션을 시작할 수 없습니다: {error}")),
            )?;
        validate_all_projects(&transaction)?;
        let project_ids = read_project_ids_from(&transaction)?;
        if project_ids.first().is_some_and(|stored| stored != bundle.project_id()) {
            return Err(ProjectHistoryStoreError::new(
                ProjectHistoryStoreErrorKind::StaleHead,
                "프로젝트 이력 데이터베이스가 이미 다른 프로젝트에 연결됐습니다",
            ));
        }
        let stored = read_first_admission_from(&transaction, bundle.project_id())?;
        let disposition =
            evaluate_first_admission_v1(&stored, bundle.clone()).map_err(disposition_error)?;
        let (receipt_disposition, expected) = match disposition {
            FirstAdmissionDispositionV1::AlreadyPresent(origin) => {
                (FirstAdmissionCommitDisposition::AlreadyPresent, origin)
            }
            FirstAdmissionDispositionV1::Append(candidate) => {
                insert_bundle(&transaction, &candidate)?;
                validate_all_projects(&transaction)?;
                (FirstAdmissionCommitDisposition::Appended, candidate)
            }
        };
        let readback = read_first_admission_from(&transaction, expected.project_id())?;
        if readback.complete_bundle() != Some(&expected) {
            return Err(integrity_error("최초 실행 승인 트랜잭션 재조회가 다릅니다"));
        }
        transaction.commit().map_err(|error| {
            storage_error(format!("최초 실행 승인 트랜잭션을 확정할 수 없습니다: {error}"))
        })?;
        Ok(FirstAdmissionCommitReceipt::new(receipt_disposition, expected))
    }

    fn commit_lifecycle_event(
        &self,
        event: &LifecycleEventV1,
    ) -> ProjectHistoryStoreResult<LifecycleCommitReceipt> {
        let mut connection = self.connection()?;
        let transaction =
            connection.transaction_with_behavior(TransactionBehavior::Immediate).map_err(
                |error| storage_error(format!("수명주기 트랜잭션을 시작할 수 없습니다: {error}")),
            )?;
        validate_all_projects(&transaction)?;
        let current = read_lifecycle_from(&transaction, event.project_id())?;
        if let Some(stored) =
            current.events().iter().find(|stored| stored.event_id() == event.event_id())
        {
            if stored.encode() != event.encode() {
                return Err(ProjectHistoryStoreError::new(
                    ProjectHistoryStoreErrorKind::ConflictingReplay,
                    "저장된 수명주기 이벤트 식별 정보에 다른 불변 바이트가 있습니다",
                ));
            }
            let stored = stored.clone();
            transaction.commit().map_err(|error| {
                storage_error(format!("수명주기 재생 트랜잭션을 확정할 수 없습니다: {error}"))
            })?;
            return Ok(LifecycleCommitReceipt::new(
                LifecycleCommitDisposition::AlreadyPresent,
                stored,
                current,
            ));
        }
        if current.head_order().checked_add(1) != Some(event.project_order())
            || event.previous_event_hash() != current.head_event_hash()
            || event.before_state_hash() != current.head_state_hash()
        {
            return Err(ProjectHistoryStoreError::new(
                ProjectHistoryStoreErrorKind::StaleHead,
                "수명주기 이벤트의 이전 기록이 현재 저장된 최신 상태와 다릅니다",
            ));
        }
        let next = current
            .apply(event)
            .map_err(|error| {
                ProjectHistoryStoreError::new(
                    ProjectHistoryStoreErrorKind::IllegalTransition,
                    format!("수명주기 이벤트를 적용할 수 없습니다: {error}"),
                )
            })?
            .into_lifecycle();
        let before_rows =
            ProjectHistoryProjectionRowsV1::from_lifecycle(&current).map_err(|error| {
                integrity_error(format!("현재 조회 상태가 올바르지 않습니다: {error}"))
            })?;
        if event.kind() == ody_domain::project_history::LifecycleEventKindV1::ReportRevisionOpened {
            super::schema::enable_report_revisions(&transaction)?;
        }
        let after_rows = ProjectHistoryProjectionRowsV1::from_lifecycle(&next)
            .map_err(|error| integrity_error(format!("다음 조회 상태가 올바르지 않습니다: {error}")))?;
        if !before_rows
            .rows()
            .iter()
            .all(|row| after_rows.rows().iter().any(|candidate| candidate == row))
        {
            return Err(integrity_error("수명주기 이벤트가 불변 조회 상태를 교체하게 됩니다"));
        }
        insert_lifecycle_event_row(&transaction, event)?;
        for row in after_rows
            .rows()
            .iter()
            .filter(|row| !before_rows.rows().iter().any(|stored| stored == *row))
        {
            insert_lifecycle_projection_row(&transaction, row)?;
        }
        update_head(&transaction, &current, &next)?;
        validate_all_projects(&transaction)?;
        let readback = read_lifecycle_from(&transaction, event.project_id())?;
        let stored = readback
            .events()
            .iter()
            .find(|stored| stored.event_id() == event.event_id())
            .filter(|stored| stored.encode() == event.encode())
            .cloned()
            .ok_or_else(|| integrity_error("수명주기 트랜잭션 재조회가 다릅니다"))?;
        if readback != next {
            return Err(integrity_error("수명주기 집계 재조회가 다릅니다"));
        }
        transaction.commit().map_err(|error| {
            storage_error(format!("수명주기 트랜잭션을 확정할 수 없습니다: {error}"))
        })?;
        Ok(LifecycleCommitReceipt::new(LifecycleCommitDisposition::Appended, stored, readback))
    }
}
