use crate::services::close_lifecycle_service::{CloseLifecycleService, DurableCloseLifecycleView};

use super::super::{
    ExpectedEffect, NextOperation, NextOperationContract, NextOperationDisposition,
    NextOperationServiceError,
};
use super::Projection;

pub(super) fn resolve(
    projection: &Projection<'_>,
) -> Result<NextOperationContract, NextOperationServiceError> {
    let view = CloseLifecycleService::project_snapshot(projection.records, projection.state)
        .map_err(|error| NextOperationServiceError::Unavailable(error.to_string()))?;
    let (disposition, operation, effect) = match view {
        DurableCloseLifecycleView::AwaitingReportClose => (
            NextOperationDisposition::Ready,
            NextOperation::RecordReportClose,
            ExpectedEffect::StateUnchanged,
        ),
        DurableCloseLifecycleView::AwaitingStage9Judgment => (
            NextOperationDisposition::Ready,
            NextOperation::JudgeStage9Close,
            ExpectedEffect::Stage9OutcomeDependent,
        ),
        DurableCloseLifecycleView::FinalCloseReady => {
            (NextOperationDisposition::Ready, NextOperation::FinalClose, ExpectedEffect::FinalClose)
        }
    };
    Ok(projection.contract(disposition, Some(operation), Vec::new(), None, effect, None, None))
}
