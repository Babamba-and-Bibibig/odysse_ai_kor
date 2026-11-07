//! A bounded read-only child of the verified Ody payload. No Codex turn or daemon
//! is interrupted. The supervisor owns only its direct child and its three pipes.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Narrow internal route; never a general command runner.
pub const READ_COMMAND: &str = "__ody-host-observation-read";

/// Purpose determines the evidence selected by the read-only helper.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationPurpose {
    /// Visible activity belonging to one exact turn.
    Activity,
    /// Current state of the exact original worker.
    WorkerStatus,
    /// Complete root chain from the previous formal turn.
    RootLineage,
    /// Current interruption proof immediately before a followup.
    ResumeCheck,
}

/// Request carries identities, never an executable, command or model prompt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationReadRequest {
    /// Version of this internal wire contract.
    pub version: u8,
    /// Evidence purpose.
    pub purpose: ObservationPurpose,
    /// Exact host thread.
    pub thread_id: String,
    /// Exact requested turn (previous formal turn for root lineage).
    pub turn_id: String,
    /// Original parent, mandatory for worker purposes.
    pub parent_id: Option<String>,
}

impl ObservationReadRequest {
    /// Rejects incomplete identities before opening the host connection.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.version != 1 || self.thread_id.trim().is_empty() || self.turn_id.trim().is_empty()
            || [Some(self.thread_id.as_str()), Some(self.turn_id.as_str()), self.parent_id.as_deref()]
                .into_iter().flatten().any(|value| value.contains('\0'))
        { return Err("호스트 관측 요청의 식별 정보가 유효하지 않습니다"); }
        if matches!(self.purpose, ObservationPurpose::WorkerStatus | ObservationPurpose::ResumeCheck)
            && self.parent_id.as_ref().is_none_or(|value| value.trim().is_empty())
        { return Err("담당 관측에는 원래 부모가 필요합니다"); }
        Ok(())
    }
}

/// Observation status is separate from task completion and DB recording success.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObservationOutcome {
    /// Verified purpose-specific response; authority validators still run later.
    Observed {
        /// Selected original fields or items; never synthesized execution state.
        value: Value,
    },
    /// A valid host response contained no matching current evidence.
    NoMatchingEvidence,
    /// The host could not be observed; does not end or retry the original task.
    Unavailable {
        /// Actual boundary, or unknown when the watchdog ended the process.
        phase: String,
        /// Read diagnostic, not an execution failure.
        cause: String,
        /// Exact provider code when one was returned.
        rpc_code: Option<i64>,
        /// A retry may help, subject to the one coordinator's remaining budget.
        retryable: bool,
    },
    /// Malformed or conflicting evidence must never authorize a new effect.
    InvalidEvidence {
        /// Contract or identity violation.
        reason: String,
        /// Digest of the rejected response, when available.
        source_sha256: Option<String>,
    },
    /// Only this read was cancelled, not the worker task or its tools.
    Cancelled {
        /// Why this read was cancelled.
        reason: String,
    },
    /// Owner/head/target changed after the request was prepared.
    StaleDiscarded,
}

impl ObservationOutcome {
    /// Constructs an explicit temporary read failure.
    pub fn unavailable(phase: &str, cause: impl Into<String>, retryable: bool) -> Self {
        Self::Unavailable { phase: phase.into(), cause: cause.into(), rpc_code: None, retryable }
    }
}

/// Measured supervisor facts. These are not provider/model token measurements.
#[derive(Clone, Debug)]
pub struct ObservationProcessResult {
    /// Actual helper traffic when its complete result was received; otherwise unknown.
    pub transport:Option<crate::codex_app_server::CodexReadMetrics>,
    /// Selected observation or explicit failure.
    pub outcome: ObservationOutcome,
    /// Time through child reaping and pipe cleanup.
    pub elapsed_ms: u64,
    /// Bytes returned by the helper, not an estimate of the host's wire traffic.
    pub result_bytes: usize,
    /// Whether a child actually started.
    pub spawned: bool,
    /// Whether that exact child was reaped (true when no child was started).
    pub reaped: bool,
}

/// Complete result of the narrow internal helper protocol.
#[derive(Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationWireResult {
    /// Internal response schema version.
    pub version:u8,
    /// Purpose-specific selected evidence or typed failure.
    pub outcome:ObservationOutcome,
    /// Measurements from this actual attempt, including unsuccessful reads.
    pub metrics:crate::codex_app_server::CodexReadMetrics,
}

/// Executes only READ_COMMAND on the caller-verified installed payload. The
/// cancellation callback is checked while waiting for this owned child; it does
/// not poll workers, invoke a model or grant any authority.
pub fn read_with_budget(
    executable: &Path, request: &ObservationReadRequest, budget: Duration,
    mut cancelled: impl FnMut() -> bool,
) -> ObservationProcessResult {
    let started = Instant::now();
    let finish = |outcome, result_bytes, spawned, reaped| ObservationProcessResult {
        transport:None,
        outcome, elapsed_ms: started.elapsed().as_millis().try_into().unwrap_or(u64::MAX),
        result_bytes, spawned, reaped,
    };
    if let Err(reason) = request.validate() {
        return finish(ObservationOutcome::InvalidEvidence { reason: reason.into(), source_sha256: None }, 0, false, true);
    }
    if cancelled() { return finish(ObservationOutcome::Cancelled { reason: "하위 프로세스 생성 전에 요청이 취소됐습니다".into() }, 0, false, true); }
    if budget.is_zero() { return finish(ObservationOutcome::unavailable("spawn", "관측 예산을 소진했습니다", true), 0, false, true); }
    let bytes = match serde_json::to_vec(request) {
        Ok(bytes) => bytes,
        Err(error) => return finish(ObservationOutcome::InvalidEvidence { reason: error.to_string(), source_sha256: None }, 0, false, true),
    };
    let mut child = match Command::new(executable).arg(READ_COMMAND).arg("--budget-ms")
        .arg(budget.as_millis().max(1).to_string())
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()
    {
        Ok(child) => child,
        Err(error) => return finish(ObservationOutcome::unavailable("spawn", error.to_string(), true), 0, false, true),
    };
    let mut stdin = child.stdin.take().expect("piped stdin");
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let writer = std::thread::spawn(move || stdin.write_all(&bytes));
    let (sender, receiver) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut output = Vec::new();
        let result = stdout.read_to_end(&mut output).map(|_| output);
        let _ = sender.send(result);
    });
    // Drain concurrently so a failed helper cannot deadlock on stderr. Do not
    // feed arbitrary diagnostics back into the model or copy them into evidence.
    let errors = std::thread::spawn(move || std::io::copy(&mut stderr, &mut std::io::sink()));
    let mut output = None;
    let mut forced = None;
    let status = loop {
        if cancelled() {
            forced = Some(ObservationOutcome::Cancelled { reason: "읽기 소유 주체가 읽기를 취소했습니다".into() });
            break None;
        }
        let remaining = budget.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            forced = Some(ObservationOutcome::unavailable("unknown", "관측 제한 시간을 초과했습니다", true));
            break None;
        }
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(error) => {
                forced = Some(ObservationOutcome::unavailable("reap", error.to_string(), false));
                break None;
            }
        }
        if output.is_none() {
            match receiver.recv_timeout(remaining.min(Duration::from_millis(20))) {
                Ok(result) => output = Some(result),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    forced = Some(ObservationOutcome::unavailable("read", "보조 프로세스 출력 채널이 닫혔습니다", false));
                    break None;
                }
            }
        } else {
            // stdout may close before the child. This is a bounded local process
            // wait, not a host-thread status probe or a fresh read attempt.
            std::thread::sleep(remaining.min(Duration::from_millis(2)));
        }
    };
    let reaped = if status.is_some() { true } else {
        let _ = child.kill();
        child.wait().is_ok()
    };
    let write_result = writer.join();
    let read_result = reader.join();
    let drain_result = errors.join();
    if output.is_none() { output = receiver.try_recv().ok(); }
    let output = match output {
        Some(Ok(bytes)) => bytes,
        Some(Err(error)) if forced.is_none() => return finish(ObservationOutcome::unavailable("read", error.to_string(), true), 0, true, reaped),
        _ => Vec::new(),
    };
    if let Some(outcome) = forced { return finish(outcome, output.len(), true, reaped); }
    if status.as_ref().is_some_and(|status| status.code() == Some(124)) {
        return finish(ObservationOutcome::unavailable("unknown", "보조 프로세스 자체 제한 시간을 초과했습니다", true), output.len(), true, reaped);
    }
    if !status.is_some_and(|status| status.success()) || !matches!(write_result, Ok(Ok(())))
        || read_result.is_err() || !matches!(drain_result, Ok(Ok(_)))
    {
        return finish(ObservationOutcome::unavailable("read", "보조 프로세스 또는 파이프에 실패가 발생했습니다", false), output.len(), true, reaped);
    }
    match serde_json::from_slice::<ObservationWireResult>(&output) {
        Ok(wire) if wire.version==1=>{
            let mut result=finish(wire.outcome,output.len(),true,reaped);
            result.transport=Some(wire.metrics);result
        }
        result=>finish(ObservationOutcome::InvalidEvidence{
            reason:match result{Err(error)=>format!("유효하지 않은 보조 프로세스 응답: {error}"),_=>"보조 프로세스 응답 버전이 다릅니다".into()},
            source_sha256:Some(ody_domain::canonical_evidence::Sha256Digest::of_payload(&output).to_string()),
        },output.len(),true,reaped),
    }
}
