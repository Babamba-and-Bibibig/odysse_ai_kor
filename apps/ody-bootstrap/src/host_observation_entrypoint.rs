//! Internal read-only helper. No route starts/resumes/interrupts a host turn or writes a DB.
use ody_project_system::codex_app_server::{self, CodexReadFailure, WorkerTurnObservation};
use ody_project_system::host_observation_process::{ObservationOutcome, ObservationPurpose, ObservationReadRequest,ObservationWireResult};
use serde_json::json;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::Duration;

pub(crate) fn run(args: &[String]) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let options = crate::CliOptions::parse(args)?;
    options.ensure_only(&["budget-ms"])?;
    let budget: u64 = options.required_non_blank("budget-ms")?.parse()?;
    if !(1..=3_000).contains(&budget) { return Err("읽기 보조 프로세스의 예산은 관측 시도 예산 이내여야 합니다".into()); }
    // Starts before stdin/JSON/connection work. A lost parent cannot leave an
    // unbounded orphan. Exit 124 means read unavailable, never worker failure.
    let (done, wait) = std::sync::mpsc::channel::<()>();
    let watchdog = std::thread::spawn(move || {
        if matches!(wait.recv_timeout(Duration::from_millis(budget)), Err(std::sync::mpsc::RecvTimeoutError::Timeout)) {
            std::process::exit(124);
        }
    });
    let result = (|| {
        let mut bytes = Vec::new();
        std::io::stdin().read_to_end(&mut bytes)?;
        let mut metrics=codex_app_server::CodexReadMetrics::default();
        let outcome = match serde_json::from_slice::<ObservationReadRequest>(&bytes) {
            Ok(request) => read(&request,&mut metrics),
            Err(error) => ObservationOutcome::InvalidEvidence { reason: error.to_string(), source_sha256: None },
        };
        std::io::stdout().write_all(&serde_json::to_vec(&ObservationWireResult{version:1,outcome,metrics})?)?;
        std::io::stdout().flush()?;
        Ok(())
    })();
    let _ = done.send(());
    let _ = watchdog.join();
    result
}

fn read(request: &ObservationReadRequest,metrics:&mut codex_app_server::CodexReadMetrics) -> ObservationOutcome {
    if let Err(reason) = request.validate() {
        return ObservationOutcome::InvalidEvidence { reason: reason.into(), source_sha256: None };
    }
    let Some(home) = std::env::var_os("CODEX_HOME").filter(|value| !value.is_empty()).map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".codex")))
    else { return ObservationOutcome::unavailable("connect", "Codex 홈을 사용할 수 없습니다", false); };
    let socket=home.join("app-server-control/app-server-control.sock");
    if request.purpose==ObservationPurpose::Activity {
        return match codex_app_server::read_activity_measured(&socket,&request.thread_id,&request.turn_id,metrics) {
            Ok(items)=>{
                let mut value=serde_json::Value::Array(items);
                codex_app_server::redact_activity_ciphertext(&mut value);
                ObservationOutcome::Observed{value}
            },
            Err(error)=>read_error(error.as_ref()),
        };
    }
    let response = match codex_app_server::read_thread_measured(&socket, &request.thread_id,metrics) {
        Ok(value) => value,
        Err(error) => {
            return read_error(error.as_ref());
        }
    };
    select(request, response)
}

fn read_error(error:&(dyn std::error::Error+Send+Sync+'static))->ObservationOutcome {
    if let Some(failure)=error.downcast_ref::<CodexReadFailure>() {
        if failure.invalid_evidence {ObservationOutcome::InvalidEvidence{reason:failure.cause.clone(),source_sha256:None}}
        else {ObservationOutcome::Unavailable{phase:failure.phase.into(),cause:failure.cause.clone(),rpc_code:failure.rpc_code,retryable:failure.retryable}}
    }else{ObservationOutcome::InvalidEvidence{reason:error.to_string(),source_sha256:None}}
}

fn select(request: &ObservationReadRequest, response: serde_json::Value) -> ObservationOutcome {
    let hash = || ody_domain::canonical_evidence::Sha256Digest::of_payload(response.to_string().as_bytes()).to_string();
    let invalid = |reason: &str| ObservationOutcome::InvalidEvidence { reason:reason.into(), source_sha256:Some(hash()) };
    if response["thread"]["id"] != request.thread_id { return invalid("호스트 응답이 다른 스레드에 속합니다"); }
    if matches!(request.purpose, ObservationPurpose::WorkerStatus | ObservationPurpose::ResumeCheck) {
        let parent=request.parent_id.as_deref();
        if response["thread"]["parentThreadId"].as_str()!=parent
            || response.pointer("/thread/source/subAgent/thread_spawn/parent_thread_id").and_then(serde_json::Value::as_str)!=parent
        { return invalid("담당 관측이 원래 부모와 다릅니다"); }
    }
    let Some(turns)=response["thread"]["turns"].as_array() else { return invalid("호스트 응답에 turn 목록이 없습니다") };
    let mut identities=std::collections::BTreeSet::new();
    for turn in turns {
        let Some(id)=turn["id"].as_str().filter(|id|!id.trim().is_empty()) else { return invalid("호스트 turn에 식별 정보가 없습니다") };
        if !identities.insert(id) { return invalid("호스트 응답에 turn 식별 정보가 중복됩니다"); }
    }
    if !identities.contains(request.turn_id.as_str()) { return ObservationOutcome::NoMatchingEvidence; }
    let result = (|| -> Result<Option<serde_json::Value>, Box<dyn std::error::Error + Send + Sync>> {
        match request.purpose {
            ObservationPurpose::RootLineage => codex_app_server::root_turn_history(&response, &request.thread_id, &request.turn_id).map(Some),
            ObservationPurpose::WorkerStatus | ObservationPurpose::ResumeCheck => {
                Ok(match codex_app_server::select_worker_turn(&response, &request.thread_id,
                    request.parent_id.as_deref().ok_or("원래 부모가 없습니다")?, &request.turn_id)? {
                    Some(WorkerTurnObservation::Interrupted(proof)) => Some(json!({"kind":"interrupted","proof":proof})),
                    Some(WorkerTurnObservation::Running) => Some(json!({"kind":"running"})),
                    Some(WorkerTurnObservation::WaitingOnApproval) => Some(json!({"kind":"waiting_on_approval"})),
                    None => None,
                })
            }
            ObservationPurpose::Activity => codex_app_server::select_turn_items(&response, &request.thread_id, &request.turn_id)
                .map(|items| Some(json!(items))),
        }
    })();
    match result {
        Ok(Some(value)) => ObservationOutcome::Observed { value },
        Ok(None) => ObservationOutcome::NoMatchingEvidence,
        Err(error) => ObservationOutcome::InvalidEvidence { reason: error.to_string(), source_sha256: Some(hash()) },
    }
}
