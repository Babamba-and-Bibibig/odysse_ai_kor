//! Thin Codex hook edge for exact raw parsing, selective Ody routing, and response encoding.
//!
//! Provider metadata that does not participate in Ody routing is intentionally ignored. The
//! adapter never treats a hook category as a canonical stage or manufactures missing identity.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use fs2::FileExt as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use ody_application::ports::canonical_evidence_store::CanonicalCommitReceipt;
use ody_application::services::control_boundary_service::{
    ControlBoundaryError, ControlBoundaryService, PermissionRequestOutcome,
};
use ody_domain::canonical_control::{RecoveryAuthority, ScopeImpact, StopDecision};
use ody_domain::canonical_cycle::CanonicalStage;
use ody_domain::canonical_evidence::{
    CanonicalRole, CanonicalSourceEnvelope, CanonicalSourceInput, CanonicalSourceKind,
    EvidenceValidationError, ProvenanceRef, RuntimeProvenance, Sha256Digest,
};

pub mod activity;
mod denial_notice;
pub mod product_effect;
mod shell_directory;
pub mod storage;
pub mod workspace_scope;
pub mod withdrawal;

/// One parsed Codex hook event together with its exact, unnormalized stdin bytes.
#[derive(Debug, Clone, PartialEq)]
pub struct CodexHookInput {
    raw: Vec<u8>,
    event: ParsedHookEvent,
    observed_agent_id: Option<String>,
    working_directory: Option<String>,
    stored: Option<storage::StoredIdentity>,
}

impl CodexHookInput {
    /// Parses one versionless Codex hook JSON object.
    ///
    /// Only fields used by Ody routing, correlation, or responses are required. Unknown fields
    /// remain allowed and the exact input bytes are retained separately.
    ///
    /// # Errors
    /// Returns a typed error for malformed JSON, a non-object value, an unknown event, or an
    /// invalid Ody-relevant field.
    pub fn parse(raw: impl AsRef<[u8]>) -> Result<Self, CodexHookParseError> {
        let raw = raw.as_ref();
        let value: Value = serde_json::from_slice(raw)
            .map_err(|error| CodexHookParseError::MalformedJson(error.to_string()))?;
        if !value.is_object() {
            return Err(CodexHookParseError::TopLevelObjectRequired);
        }
        let discriminator: Discriminator = parse_value(&value, "hook_event_name")?;
        required_text("hook_event_name", &discriminator.hook_event_name)?;
        let event = match discriminator.hook_event_name.as_str() {
            "SessionStart" => {
                let dto: SessionDto = parse_value(&value, "SessionStart")?;
                ParsedHookEvent::SessionStart(SessionBoundary::new(
                    &dto.session_id,
                    dto.source.as_ref().and_then(Value::as_str),
                )?)
            }
            "UserPromptSubmit" => {
                let dto: UserPromptDto = parse_value(&value, "UserPromptSubmit")?;
                ParsedHookEvent::UserPromptSubmit(UserPromptBoundary::new(
                    &dto.session_id,
                    &dto.turn_id,
                    &dto.prompt,
                    dto.cwd.as_deref(),
                    dto.subagent,
                )?)
            }
            "PreToolUse" => {
                let dto: PreToolDto = parse_value(&value, "PreToolUse")?;
                ParsedHookEvent::PreToolUse(ToolBoundary::new(
                    dto.session_id,
                    dto.turn_id,
                    dto.tool_name,
                    dto.tool_input,
                    dto.tool_use_id,
                )?)
            }
            "PermissionRequest" => {
                let dto: PermissionDto = parse_value(&value, "PermissionRequest")?;
                ParsedHookEvent::PermissionRequest(PermissionRequestBoundary::new(
                    dto.session_id,
                    dto.turn_id,
                    dto.tool_name,
                    dto.tool_input,
                    value.get("tool_use_id").and_then(Value::as_str)
                        .filter(|id| !id.is_empty()).map(str::to_owned),
                )?)
            }
            "PostToolUse" => {
                let dto: PostToolDto = parse_value(&value, "PostToolUse")?;
                ParsedHookEvent::PostToolUse(PostToolBoundary::new(
                    dto.session_id,
                    dto.turn_id,
                    dto.tool_name,
                    dto.tool_input,
                    &dto.tool_response,
                    dto.tool_use_id,
                )?)
            }
            "SubagentStart" => {
                let dto: SubagentDto = parse_value(&value, "SubagentStart")?;
                ParsedHookEvent::SubagentStart(SubagentBoundary::new(
                    &dto.session_id,
                    &dto.turn_id,
                    &dto.agent_id,
                    &dto.agent_type,
                    None,
                    None,
                )?)
            }
            "SubagentStop" => {
                let dto: SubagentStopDto = parse_value(&value, "SubagentStop")?;
                ParsedHookEvent::SubagentStop(SubagentBoundary::new(
                    &dto.session_id,
                    &dto.turn_id,
                    &dto.agent_id,
                    &dto.agent_type,
                    Some(dto.stop_hook_active),
                    dto.last_assistant_message.as_deref(),
                )?)
            }
            "PreCompact" => {
                let dto: CompactDto = parse_value(&value, "PreCompact")?;
                ParsedHookEvent::PreCompact(CompactBoundary::new(
                    dto.session_id,
                    dto.turn_id,
                    CompactTrigger::parse(&dto.trigger)?,
                )?)
            }
            "PostCompact" => {
                let dto: CompactDto = parse_value(&value, "PostCompact")?;
                ParsedHookEvent::PostCompact(CompactBoundary::new(
                    dto.session_id,
                    dto.turn_id,
                    CompactTrigger::parse(&dto.trigger)?,
                )?)
            }
            "Stop" => ParsedHookEvent::Stop(parse_stop_boundary(&value)?),
            "Interrupt" => {
                let dto: InterruptBoundary = parse_value(&value, "Interrupt")?;
                required_text("session_id", &dto.session_id)?;
                required_text("turn_id", &dto.turn_id)?;
                ParsedHookEvent::Interrupt(dto)
            }
            unknown => return Err(CodexHookParseError::UnknownEvent(unknown.to_owned())),
        };
        Ok(Self {
            raw: raw.to_vec(),
            event,
            observed_agent_id: value.get("agent_id").and_then(Value::as_str).map(str::to_owned),
            working_directory: value.get("cwd").and_then(Value::as_str).map(str::to_owned),
            stored: None,
        })
    }

    /// Returns the exact stdin bytes without JSON normalization.
    #[must_use]
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// Provider working directory used to resolve relative file-tool targets.
    #[must_use]
    pub fn working_directory(&self) -> Option<&Path> {
        self.working_directory.as_deref().map(Path::new)
    }

    /// Returns the provider-supplied runtime session shared by every supported hook event.
    ///
    /// Project-local composition uses this value only to select and verify an already durable
    /// cycle authority. It never asks the user to provide or name a runtime session.
    #[must_use]
    pub fn runtime_session_id(&self) -> &str {
        match &self.event {
            ParsedHookEvent::SessionStart(boundary) => &boundary.session_id,
            ParsedHookEvent::UserPromptSubmit(boundary) => &boundary.session_id,
            ParsedHookEvent::PreToolUse(boundary) => &boundary.session_id,
            ParsedHookEvent::PermissionRequest(boundary) => &boundary.session_id,
            ParsedHookEvent::PostToolUse(boundary) => &boundary.session_id,
            ParsedHookEvent::SubagentStart(boundary) | ParsedHookEvent::SubagentStop(boundary) => {
                &boundary.session_id
            }
            ParsedHookEvent::PreCompact(boundary) | ParsedHookEvent::PostCompact(boundary) => {
                &boundary.session_id
            }
            ParsedHookEvent::Stop(boundary) => &boundary.session_id,
            ParsedHookEvent::Interrupt(boundary) => &boundary.session_id,
        }
    }

    /// Returns the provider runtime turn for every supported turn-scoped event.
    ///
    /// `SessionStart` is session-scoped and therefore has no runtime turn identity.
    #[must_use]
    pub fn runtime_turn_id(&self) -> Option<&str> {
        match &self.event {
            ParsedHookEvent::SessionStart(_) => None,
            ParsedHookEvent::UserPromptSubmit(boundary) => Some(&boundary.turn_id),
            ParsedHookEvent::PreToolUse(boundary) => Some(&boundary.turn_id),
            ParsedHookEvent::PermissionRequest(boundary) => Some(&boundary.turn_id),
            ParsedHookEvent::PostToolUse(boundary) => Some(&boundary.turn_id),
            ParsedHookEvent::SubagentStart(boundary) | ParsedHookEvent::SubagentStop(boundary) => {
                Some(&boundary.turn_id)
            }
            ParsedHookEvent::PreCompact(boundary) | ParsedHookEvent::PostCompact(boundary) => {
                Some(&boundary.turn_id)
            }
            ParsedHookEvent::Stop(boundary) => Some(&boundary.turn_id),
            ParsedHookEvent::Interrupt(boundary) => Some(&boundary.turn_id),
        }
    }

    /// Returns whether this is exactly a provider `PreToolUse` boundary.
    #[must_use]
    pub fn is_pre_tool_use(&self) -> bool {
        matches!(&self.event, ParsedHookEvent::PreToolUse(_))
    }

    /// Returns whether this is exactly a provider `PostToolUse` boundary.
    #[must_use]
    pub fn is_post_tool_use(&self) -> bool {
        matches!(&self.event, ParsedHookEvent::PostToolUse(_))
    }

    /// Whether this event only observes a request, without deciding approval or interruption.
    #[must_use]
    pub fn is_observation_only(&self) -> bool {
        matches!(&self.event, ParsedHookEvent::PermissionRequest(_) | ParsedHookEvent::Interrupt(_))
    }

    /// Returns one exact `Bash` Pre observation without normalizing its tool input.
    #[must_use]
    pub fn bash_pre_tool(&self) -> Option<BashToolObservation<'_>> {
        let ParsedHookEvent::PreToolUse(boundary) = &self.event else {
            return None;
        };
        let command = exact_bash_command(&boundary.tool_name, &boundary.tool_input)?;
        Some(BashToolObservation {
            phase: BashToolPhase::Pre,
            session_id: &boundary.session_id,
            turn_id: &boundary.turn_id,
            tool_use_id: &boundary.tool_use_id,
            command,
            tool_input: &boundary.tool_input,
            tool_response: None,
        })
    }

    /// Returns the exact Bash input of a permission observation, without inventing a Pre event
    /// or granting permission. Callers must still check the installed command and current actor.
    #[must_use]
    pub fn permission_bash_input(&self) -> Option<&Value> {
        let ParsedHookEvent::PermissionRequest(boundary) = &self.event else { return None; };
        exact_bash_command(&boundary.tool_name, &boundary.tool_input)?;
        Some(&boundary.tool_input)
    }

    /// Returns one exact `Bash` Post observation without normalizing its tool input.
    #[must_use]
    pub fn bash_post_tool(&self) -> Option<BashToolObservation<'_>> {
        let ParsedHookEvent::PostToolUse(boundary) = &self.event else {
            return None;
        };
        let command = exact_bash_command(&boundary.tool_name, &boundary.tool_input)?;
        Some(BashToolObservation {
            phase: BashToolPhase::Post,
            session_id: &boundary.session_id,
            turn_id: &boundary.turn_id,
            tool_use_id: &boundary.tool_use_id,
            command,
            tool_input: &boundary.tool_input,
            tool_response: Some(&boundary.tool_response),
        })
    }

    /// Returns the runtime session supplied for a root recovery attempt.
    #[must_use]
    pub fn session_start(&self) -> Option<SessionStartObservation<'_>> {
        let ParsedHookEvent::SessionStart(boundary) = &self.event else {
            return None;
        };
        Some(SessionStartObservation {
            session_id: &boundary.session_id,
            source: boundary.source.as_deref(),
        })
    }

    /// Classifies the event without performing a canonical write.
    #[must_use]
    pub fn classify(&self) -> HookRoute {
        match &self.event {
            ParsedHookEvent::SessionStart(_) => HookRoute::RootSessionBoundaryCandidate,
            ParsedHookEvent::UserPromptSubmit(_) => HookRoute::RootUserBoundaryCandidate,
            ParsedHookEvent::PreToolUse(boundary)
                if is_delegated_dispatch_tool(&boundary.tool_name) =>
            {
                HookRoute::DelegatedDispatchCandidate
            }
            ParsedHookEvent::PostToolUse(boundary)
                if is_delegated_dispatch_tool(&boundary.tool_name) =>
            {
                HookRoute::DelegatedTechnicalResultCandidate
            }
            ParsedHookEvent::PreToolUse(_) | ParsedHookEvent::PostToolUse(_) => {
                HookRoute::CanonicalNoOp(NoOpReason::GenericToolEvent)
            }
            ParsedHookEvent::PermissionRequest(_) => HookRoute::PermissionBoundaryCandidate,
            ParsedHookEvent::SubagentStart(_) => HookRoute::CapabilityLimited(
                CapabilityLimitation::DelegatedInjectionBindingUnavailable,
            ),
            ParsedHookEvent::SubagentStop(_) => HookRoute::CapabilityLimited(
                CapabilityLimitation::DelegatedRuntimeBindingUnavailable,
            ),
            ParsedHookEvent::PreCompact(_) => HookRoute::Compact(CompactPhase::Pre),
            ParsedHookEvent::PostCompact(_) => HookRoute::Compact(CompactPhase::Post),
            ParsedHookEvent::Stop(_) => HookRoute::StopBoundaryCandidate,
            ParsedHookEvent::Interrupt(_) => HookRoute::CanonicalNoOp(NoOpReason::UserInterrupt),
        }
    }

    /// Returns the exact root user-prompt correlation carried by this event.
    ///
    /// The provider-specific view remains read-only; the exact unnormalized bytes are still
    /// available through [`Self::raw`] and remain the canonical source payload.
    #[must_use]
    pub fn user_prompt(&self) -> Option<UserPromptObservation<'_>> {
        let ParsedHookEvent::UserPromptSubmit(boundary) = &self.event else {
            return None;
        };
        Some(UserPromptObservation {
            session_id: &boundary.session_id,
            turn_id: &boundary.turn_id,
            prompt: &boundary.prompt,
            working_directory: boundary.working_directory.as_deref(),
            subagent: boundary.subagent.as_ref(),
        })
    }

    /// Returns one selected delegated Pre observation.
    ///
    /// Opaque provider input is retained only as a technical correlation hash. It is not treated
    /// as the durable plaintext injection or as proof that plaintext reached the child runtime.
    #[must_use]
    pub fn delegated_dispatch(&self) -> Option<DelegatedDispatchObservation<'_>> {
        let ParsedHookEvent::PreToolUse(boundary) = &self.event else {
            return None;
        };
        if !is_delegated_dispatch_tool(&boundary.tool_name) {
            return None;
        }
        Some(DelegatedDispatchObservation {
            session_id: &boundary.session_id,
            turn_id: &boundary.turn_id,
            tool_name: &boundary.tool_name,
            logical_task_name: boundary
                .tool_input
                .get("task_name")
                .or_else(|| boundary.tool_input.get("target"))
                .and_then(Value::as_str),
            exact_message: boundary.tool_input.get("message").and_then(Value::as_str),
            tool_use_id: &boundary.tool_use_id,
            opaque_tool_input_hash: self
                .original_tool_input_hash()
                .unwrap_or_else(|| hash_json_value(&boundary.tool_input)),
        })
    }

    /// Returns one selected delegated Post observation.
    #[must_use]
    pub fn delegated_dispatch_result(&self) -> Option<DelegatedDispatchResultObservation<'_>> {
        let ParsedHookEvent::PostToolUse(boundary) = &self.event else {
            return None;
        };
        if !is_delegated_dispatch_tool(&boundary.tool_name) {
            return None;
        }
        Some(DelegatedDispatchResultObservation {
            session_id: &boundary.session_id,
            turn_id: &boundary.turn_id,
            tool_name: &boundary.tool_name,
            logical_task_name: boundary
                .tool_input
                .get("task_name")
                .or_else(|| boundary.tool_input.get("target"))
                .and_then(Value::as_str),
            exact_message: boundary.tool_input.get("message").and_then(Value::as_str),
            tool_use_id: &boundary.tool_use_id,
            opaque_tool_input_hash: self
                .original_tool_input_hash()
                .unwrap_or_else(|| hash_json_value(&boundary.tool_input)),
            logical_task_handle: boundary.logical_task_handle.as_deref(),
            runtime_agent_candidate: boundary.runtime_agent_candidate.as_deref(),
            tool_response_hash: hash_json_value(&boundary.tool_response),
        })
    }

    /// Returns the actual delegated-agent start identity supplied by Codex.
    #[must_use]
    pub fn subagent_start(&self) -> Option<SubagentObservation<'_>> {
        let ParsedHookEvent::SubagentStart(boundary) = &self.event else {
            return None;
        };
        Some(SubagentObservation::from_boundary(boundary))
    }

    /// Returns the delegated-agent stop identity supplied by Codex.
    #[must_use]
    pub fn subagent_stop(&self) -> Option<SubagentStopObservation<'_>> {
        let ParsedHookEvent::SubagentStop(boundary) = &self.event else {
            return None;
        };
        Some(SubagentStopObservation {
            observation: SubagentObservation::from_boundary(boundary),
            stop_hook_active: boundary.stop_hook_active.unwrap_or(false),
            last_assistant_message: boundary.last_assistant_message.as_deref(),
        })
    }

    /// Returns the exact root Stop boundary supplied by Codex.
    #[must_use]
    pub fn stop(&self) -> Option<StopObservation<'_>> {
        let ParsedHookEvent::Stop(boundary) = &self.event else {
            return None;
        };
        Some(StopObservation {
            session_id: &boundary.session_id,
            turn_id: &boundary.turn_id,
            stop_hook_active: boundary.stop_hook_active,
            last_assistant_message: boundary.last_assistant_message.as_deref(),
        })
    }
}

fn parse_stop_boundary(value: &Value) -> Result<StopBoundary, CodexHookParseError> {
    let dto: StopDto = parse_value(value, "Stop")?;
    StopBoundary::new(dto.session_id, dto.turn_id, dto.stop_hook_active, dto.last_assistant_message)
}

#[derive(Debug, Clone, PartialEq)]
enum ParsedHookEvent {
    SessionStart(SessionBoundary),
    UserPromptSubmit(UserPromptBoundary),
    PreToolUse(ToolBoundary),
    PermissionRequest(PermissionRequestBoundary),
    PostToolUse(PostToolBoundary),
    SubagentStart(SubagentBoundary),
    SubagentStop(SubagentBoundary),
    PreCompact(CompactBoundary),
    PostCompact(CompactBoundary),
    Stop(StopBoundary),
    Interrupt(InterruptBoundary),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct InterruptBoundary {
    session_id: String,
    turn_id: String,
}

/// Session-only lifecycle correlation supplied by Codex.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionBoundary {
    session_id: String,
    source: Option<String>,
}

impl SessionBoundary {
    fn new(session_id: &str, source: Option<&str>) -> Result<Self, CodexHookParseError> {
        required_text("session_id", session_id)?;
        Ok(Self { session_id: session_id.to_owned(), source: source.map(str::to_owned) })
    }
}

/// Borrowed session identity used only with explicit outer cycle composition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionStartObservation<'a> {
    session_id: &'a str,
    source: Option<&'a str>,
}

/// Borrowed exact Stop correlation used by the outer lifecycle composition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopObservation<'a> {
    session_id: &'a str,
    turn_id: &'a str,
    stop_hook_active: bool,
    last_assistant_message: Option<&'a str>,
}

impl<'a> StopObservation<'a> {
    /// Returns the runtime session identity emitted by Codex.
    #[must_use]
    pub const fn session_id(self) -> &'a str {
        self.session_id
    }

    /// Returns the runtime turn identity emitted by Codex.
    #[must_use]
    pub const fn turn_id(self) -> &'a str {
        self.turn_id
    }

    /// Returns whether this is a recursive Stop callback.
    #[must_use]
    pub const fn stop_hook_active(self) -> bool {
        self.stop_hook_active
    }

    /// Returns the exact final assistant message when supplied.
    #[must_use]
    pub const fn last_assistant_message(self) -> Option<&'a str> {
        self.last_assistant_message
    }
}

impl<'a> SessionStartObservation<'a> {
    /// Returns the observed start source, without inferring a source for older hosts.
    #[must_use]
    pub const fn source(self) -> Option<&'a str> {
        self.source
    }

    /// Returns the runtime session identity emitted by Codex.
    #[must_use]
    pub const fn session_id(self) -> &'a str {
        self.session_id
    }
}

/// User prompt correlation and exact prompt text.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UserPromptBoundary {
    session_id: String,
    turn_id: String,
    prompt: String,
    working_directory: Option<String>,
    subagent: Option<Value>,
}

impl UserPromptBoundary {
    fn new(
        session_id: &str,
        turn_id: &str,
        prompt: &str,
        working_directory: Option<&str>,
        subagent: Option<Value>,
    ) -> Result<Self, CodexHookParseError> {
        validate_turn(session_id, turn_id)?;
        required_text("prompt", prompt)?;
        if let Some(working_directory) = working_directory {
            required_text("cwd", working_directory)?;
        }
        Ok(Self {
            session_id: session_id.to_owned(),
            turn_id: turn_id.to_owned(),
            prompt: prompt.to_owned(),
            working_directory: working_directory.map(str::to_owned),
            subagent,
        })
    }
}

/// Borrowed root user-prompt values required by the bootstrap composition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserPromptObservation<'a> {
    session_id: &'a str,
    turn_id: &'a str,
    prompt: &'a str,
    working_directory: Option<&'a str>,
    subagent: Option<&'a Value>,
}

impl<'a> UserPromptObservation<'a> {
    /// Returns the actual workspace supplied with the user input, when available.
    #[must_use]
    pub const fn working_directory(self) -> Option<&'a str> {
        self.working_directory
    }

    /// Whether the host attached subagent context to this prompt.
    #[must_use]
    pub const fn has_subagent_context(self) -> bool {
        self.subagent.is_some()
    }

    /// Returns the provider runtime session identity.
    #[must_use]
    pub const fn session_id(self) -> &'a str {
        self.session_id
    }

    /// Returns the provider runtime turn identity.
    #[must_use]
    pub const fn turn_id(self) -> &'a str {
        self.turn_id
    }

    /// Returns the decoded prompt exactly as supplied by the provider JSON value.
    #[must_use]
    pub const fn prompt(self) -> &'a str {
        self.prompt
    }
}

/// Pre-tool values used only for selective routing and correlation.
#[derive(Debug, Clone, PartialEq)]
struct ToolBoundary {
    session_id: String,
    turn_id: String,
    tool_name: String,
    tool_input: Value,
    tool_use_id: String,
}

impl ToolBoundary {
    fn new(
        session_id: String,
        turn_id: String,
        tool_name: String,
        tool_input: Value,
        tool_use_id: String,
    ) -> Result<Self, CodexHookParseError> {
        validate_turn(&session_id, &turn_id)?;
        required_text("tool_name", &tool_name)?;
        required_text("tool_use_id", &tool_use_id)?;
        validate_object("tool_input", &tool_input)?;
        validate_exact_bash_command(&tool_name, &tool_input)?;
        Ok(Self { session_id, turn_id, tool_name, tool_input, tool_use_id })
    }
}

/// Pre/post side of one exact Bash tool observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BashToolPhase {
    /// Exact `Bash` `PreToolUse` observation.
    Pre,
    /// Exact `Bash` `PostToolUse` observation.
    Post,
}

/// Borrowed values from one exact `Bash` Pre or Post event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BashToolObservation<'a> {
    phase: BashToolPhase,
    session_id: &'a str,
    turn_id: &'a str,
    tool_use_id: &'a str,
    command: &'a str,
    tool_input: &'a Value,
    tool_response: Option<&'a Value>,
}

impl<'a> BashToolObservation<'a> {
    /// Returns whether the values came from an exact Pre or Post event.
    #[must_use]
    pub const fn phase(self) -> BashToolPhase {
        self.phase
    }

    /// Returns the provider runtime session identity.
    #[must_use]
    pub const fn session_id(self) -> &'a str {
        self.session_id
    }

    /// Returns the provider runtime turn identity.
    #[must_use]
    pub const fn turn_id(self) -> &'a str {
        self.turn_id
    }

    /// Returns the provider tool-use correlation identity.
    #[must_use]
    pub const fn tool_use_id(self) -> &'a str {
        self.tool_use_id
    }

    /// Returns the exact nonblank Bash command.
    #[must_use]
    pub const fn command(self) -> &'a str {
        self.command
    }

    /// Returns the original parsed object for constructing `updatedInput` without dropping fields.
    #[must_use]
    pub const fn tool_input(self) -> &'a Value {
        self.tool_input
    }

    /// Returns the original Post output without assuming tool-specific error fields.
    #[must_use]
    pub const fn tool_response(self) -> Option<&'a Value> {
        self.tool_response
    }

    /// Clones the original parsed object for a complete `updatedInput` replacement.
    #[must_use]
    pub fn cloned_tool_input(self) -> Value {
        self.tool_input.clone()
    }

    /// Clones the original object and replaces only its `command` field.
    ///
    /// # Errors
    /// Returns a typed response error when the replacement command is blank or contains NUL.
    pub fn updated_input_with_command(
        &self,
        command: &str,
    ) -> Result<Value, CodexHookResponseError> {
        if command.trim().is_empty() || command.contains('\0') {
            return Err(CodexHookResponseError::InvalidUpdatedInput);
        }
        let mut updated = self.tool_input.clone();
        let object = updated.as_object_mut().ok_or(CodexHookResponseError::InvalidUpdatedInput)?;
        object.insert("command".to_owned(), Value::String(command.to_owned()));
        Ok(updated)
    }
}

/// Borrowed selected-dispatch values used by the bootstrap composition gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelegatedDispatchObservation<'a> {
    session_id: &'a str,
    turn_id: &'a str,
    tool_name: &'a str,
    logical_task_name: Option<&'a str>,
    exact_message: Option<&'a str>,
    tool_use_id: &'a str,
    opaque_tool_input_hash: Sha256Digest,
}

impl<'a> DelegatedDispatchObservation<'a> {
    /// Returns the provider runtime session identity.
    #[must_use]
    pub const fn session_id(self) -> &'a str {
        self.session_id
    }

    /// Returns the provider runtime turn identity.
    #[must_use]
    pub const fn turn_id(self) -> &'a str {
        self.turn_id
    }

    /// Returns the selected provider tool name.
    #[must_use]
    pub const fn tool_name(self) -> &'a str {
        self.tool_name
    }

    /// Returns the visible logical task name or canonical follow-up target.
    #[must_use]
    pub const fn logical_task_name(self) -> Option<&'a str> {
        self.logical_task_name
    }

    /// Returns the exact delegated message string supplied to the provider tool.
    #[must_use]
    pub const fn exact_message(self) -> Option<&'a str> {
        self.exact_message
    }

    /// Returns the provider tool-use correlation identity.
    #[must_use]
    pub const fn tool_use_id(self) -> &'a str {
        self.tool_use_id
    }

    /// Returns the hash of the exact parsed opaque provider tool input.
    #[must_use]
    pub const fn opaque_tool_input_hash(self) -> Sha256Digest {
        self.opaque_tool_input_hash
    }
}

/// Borrowed selected-Post values used for exact technical correlation and persistence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelegatedDispatchResultObservation<'a> {
    session_id: &'a str,
    turn_id: &'a str,
    tool_name: &'a str,
    logical_task_name: Option<&'a str>,
    exact_message: Option<&'a str>,
    tool_use_id: &'a str,
    opaque_tool_input_hash: Sha256Digest,
    logical_task_handle: Option<&'a str>,
    runtime_agent_candidate: Option<&'a str>,
    tool_response_hash: Sha256Digest,
}

impl<'a> DelegatedDispatchResultObservation<'a> {
    /// Returns the provider runtime session identity.
    #[must_use]
    pub const fn session_id(self) -> &'a str {
        self.session_id
    }

    /// Returns the runtime turn identity emitted for the parent tool call.
    #[must_use]
    pub const fn turn_id(self) -> &'a str {
        self.turn_id
    }

    /// Returns the selected provider tool name.
    #[must_use]
    pub const fn tool_name(self) -> &'a str {
        self.tool_name
    }

    /// Returns the visible logical task name or canonical follow-up target.
    #[must_use]
    pub const fn logical_task_name(self) -> Option<&'a str> {
        self.logical_task_name
    }

    /// Returns the exact delegated message string repeated in the Post tool input.
    #[must_use]
    pub const fn exact_message(self) -> Option<&'a str> {
        self.exact_message
    }

    /// Returns the provider tool-use correlation identity.
    #[must_use]
    pub const fn tool_use_id(self) -> &'a str {
        self.tool_use_id
    }

    /// Returns the hash of the exact parsed opaque provider tool input.
    #[must_use]
    pub const fn opaque_tool_input_hash(self) -> Sha256Digest {
        self.opaque_tool_input_hash
    }

    /// Returns the logical task handle emitted by the selected tool result.
    #[must_use]
    pub const fn logical_task_handle(self) -> Option<&'a str> {
        self.logical_task_handle
    }

    /// Returns the runtime-agent UUID candidate emitted by Codex v1 spawn results.
    #[must_use]
    pub const fn runtime_agent_candidate(self) -> Option<&'a str> {
        self.runtime_agent_candidate
    }

    /// Returns the hash of the exact parsed provider tool response.
    #[must_use]
    pub const fn tool_response_hash(self) -> Sha256Digest {
        self.tool_response_hash
    }
}

/// Permission request values used for exact same-turn command correlation.
#[derive(Debug, Clone, PartialEq)]
struct PermissionRequestBoundary {
    session_id: String,
    turn_id: String,
    tool_name: String,
    tool_input: Value,
    tool_use_id: Option<String>,
}

impl PermissionRequestBoundary {
    fn new(
        session_id: String,
        turn_id: String,
        tool_name: String,
        tool_input: Value,
        tool_use_id: Option<String>,
    ) -> Result<Self, CodexHookParseError> {
        validate_turn(&session_id, &turn_id)?;
        required_text("tool_name", &tool_name)?;
        validate_object("tool_input", &tool_input)?;
        Ok(Self { session_id, turn_id, tool_name, tool_input, tool_use_id })
    }
}

/// Post-tool values retained for technical correlation but not automatically canonicalized.
#[derive(Debug, Clone, PartialEq)]
struct PostToolBoundary {
    session_id: String,
    turn_id: String,
    tool_name: String,
    tool_input: Value,
    tool_response: Value,
    logical_task_handle: Option<String>,
    runtime_agent_candidate: Option<String>,
    tool_use_id: String,
}

impl PostToolBoundary {
    fn new(
        session_id: String,
        turn_id: String,
        tool_name: String,
        tool_input: Value,
        tool_response: &Value,
        tool_use_id: String,
    ) -> Result<Self, CodexHookParseError> {
        validate_turn(&session_id, &turn_id)?;
        required_text("tool_name", &tool_name)?;
        required_text("tool_use_id", &tool_use_id)?;
        validate_object("tool_input", &tool_input)?;
        validate_exact_bash_command(&tool_name, &tool_input)?;
        let logical_task_handle = parse_spawn_result_field(tool_response, "task_name");
        let runtime_agent_candidate = parse_spawn_result_field(tool_response, "agent_id");
        Ok(Self {
            session_id,
            turn_id,
            tool_name,
            tool_input,
            tool_response: tool_response.clone(),
            logical_task_handle,
            runtime_agent_candidate,
            tool_use_id,
        })
    }
}

fn parse_spawn_result_field(tool_response: &Value, field: &str) -> Option<String> {
    match tool_response {
        Value::Object(response) => response.get(field).and_then(Value::as_str).map(str::to_owned),
        Value::String(response) => serde_json::from_str::<Value>(response)
            .ok()
            .and_then(|decoded| decoded.get(field).and_then(Value::as_str).map(str::to_owned)),
        _ => None,
    }
}

/// Delegated lifecycle identity fields actually supplied by Codex.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SubagentBoundary {
    session_id: String,
    turn_id: String,
    agent_id: String,
    agent_type: String,
    stop_hook_active: Option<bool>,
    last_assistant_message: Option<String>,
}

impl SubagentBoundary {
    fn new(
        session_id: &str,
        turn_id: &str,
        agent_id: &str,
        agent_type: &str,
        stop_hook_active: Option<bool>,
        last_assistant_message: Option<&str>,
    ) -> Result<Self, CodexHookParseError> {
        validate_turn(session_id, turn_id)?;
        required_text("agent_id", agent_id)?;
        required_text("agent_type", agent_type)?;
        validate_optional_text("last_assistant_message", last_assistant_message)?;
        Ok(Self {
            session_id: session_id.to_owned(),
            turn_id: turn_id.to_owned(),
            agent_id: agent_id.to_owned(),
            agent_type: agent_type.to_owned(),
            stop_hook_active,
            last_assistant_message: last_assistant_message.map(str::to_owned),
        })
    }
}

/// Borrowed delegated-agent identity supplied by a start or stop boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubagentObservation<'a> {
    session_id: &'a str,
    turn_id: &'a str,
    agent_id: &'a str,
    agent_type: &'a str,
}

impl<'a> SubagentObservation<'a> {
    fn from_boundary(boundary: &'a SubagentBoundary) -> Self {
        Self {
            session_id: &boundary.session_id,
            turn_id: &boundary.turn_id,
            agent_id: &boundary.agent_id,
            agent_type: &boundary.agent_type,
        }
    }

    /// Returns the actual runtime session identity.
    #[must_use]
    pub const fn session_id(self) -> &'a str {
        self.session_id
    }

    /// Returns the actual runtime turn identity.
    #[must_use]
    pub const fn turn_id(self) -> &'a str {
        self.turn_id
    }

    /// Returns the actual runtime delegated-agent identity.
    #[must_use]
    pub const fn agent_id(self) -> &'a str {
        self.agent_id
    }

    /// Returns the provider delegated-agent type label.
    #[must_use]
    pub const fn agent_type(self) -> &'a str {
        self.agent_type
    }
}

/// Borrowed delegated stop values, including recursion state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubagentStopObservation<'a> {
    observation: SubagentObservation<'a>,
    stop_hook_active: bool,
    last_assistant_message: Option<&'a str>,
}

impl<'a> SubagentStopObservation<'a> {
    /// Returns the common actual delegated-agent identity.
    #[must_use]
    pub const fn observation(self) -> SubagentObservation<'a> {
        self.observation
    }

    /// Returns whether Codex is already handling a recursive stop callback.
    #[must_use]
    pub const fn stop_hook_active(self) -> bool {
        self.stop_hook_active
    }

    /// Returns the exact delegated final message emitted at this stop boundary.
    #[must_use]
    pub const fn last_assistant_message(self) -> Option<&'a str> {
        self.last_assistant_message
    }
}

/// Compact correlation fields; manual and automatic triggers have identical Ody semantics.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CompactBoundary {
    session_id: String,
    turn_id: String,
    trigger: CompactTrigger,
}

impl CompactBoundary {
    fn new(
        session_id: String,
        turn_id: String,
        trigger: CompactTrigger,
    ) -> Result<Self, CodexHookParseError> {
        validate_turn(&session_id, &turn_id)?;
        Ok(Self { session_id, turn_id, trigger })
    }
}

/// Observed Codex compact trigger. It never changes Ody checkpoint semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum CompactTrigger {
    /// User-issued compact command.
    Manual,
    /// Runtime-initiated automatic compact.
    Auto,
}

impl CompactTrigger {
    fn parse(value: &str) -> Result<Self, CodexHookParseError> {
        match value {
            "manual" => Ok(Self::Manual),
            "auto" => Ok(Self::Auto),
            _ => Err(CodexHookParseError::InvalidField("trigger")),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Auto => "auto",
        }
    }
}

/// Stop correlation fields used to avoid treating recursive stop callbacks as new authority.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StopBoundary {
    session_id: String,
    turn_id: String,
    stop_hook_active: bool,
    last_assistant_message: Option<String>,
}

impl StopBoundary {
    fn new(
        session_id: String,
        turn_id: String,
        stop_hook_active: bool,
        last_assistant_message: Option<String>,
    ) -> Result<Self, CodexHookParseError> {
        validate_turn(&session_id, &turn_id)?;
        if let Some(message) = last_assistant_message.as_deref() {
            required_text("last_assistant_message", message)?;
        }
        Ok(Self { session_id, turn_id, stop_hook_active, last_assistant_message })
    }
}

/// Selective routing result before any application use case is invoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookRoute {
    /// Event has no Ody canonical meaning and must not create a row.
    CanonicalNoOp(NoOpReason),
    /// Session start may validate an existing cycle when outer composition names it explicitly.
    RootSessionBoundaryCandidate,
    /// Exact user raw still needs stage-aware application classification.
    RootUserBoundaryCandidate,
    /// Selected spawn/follow-up tool call may consume an already complete Ody injection.
    DelegatedDispatchCandidate,
    /// Selected spawn/follow-up result is retained only for technical pre/post correlation.
    DelegatedTechnicalResultCandidate,
    /// Runtime approval request; any explicit canonical permission gate needs separate correlation.
    PermissionBoundaryCandidate,
    /// Compact can route only when outer composition supplies an active cycle context.
    Compact(CompactPhase),
    /// Stop must use the existing provider-neutral Stop decision.
    StopBoundaryCandidate,
    /// Provider payload lacks evidence required by an existing strong contract.
    CapabilityLimited(CapabilityLimitation),
}

/// Reasons an event is deliberately a canonical no-op.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoOpReason {
    /// Ordinary tool telemetry does not represent a Ody stage action.
    GenericToolEvent,
    /// Receiving a user interruption does not itself change canonical state.
    UserInterrupt,
}

/// Missing provider capability that must remain visible instead of being synthesized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityLimitation {
    /// Root hook handling lacks the explicit cycle composition required for canonical ingress.
    RootCompositionUnavailable,
    /// Delegated hook handling lacks an exact durable injection binding.
    DelegatedInjectionBindingUnavailable,
    /// `SubagentStop` lacks an exact durable runtime binding.
    DelegatedRuntimeBindingUnavailable,
}

/// Fail-closed result for a root or delegated boundary with no concrete outer composition.
///
/// This type deliberately carries no canonical source or commit receipt. Its private fields keep
/// callers from manufacturing a contradictory rejected/continue combination. A present response
/// is always one of the block or deny shapes proved by the disposable runtime probe; `None` keeps
/// the limitation visible without inventing an unsupported provider response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UncomposedBoundaryOutcome {
    limitation: CapabilityLimitation,
    provider_response: Option<CodexHookResponse>,
}

impl UncomposedBoundaryOutcome {
    fn rejected(limitation: CapabilityLimitation, response: CodexHookResponse) -> Self {
        debug_assert!(!matches!(
            &response,
            CodexHookResponse::Continue
                | CodexHookResponse::AddUserPromptContext { .. }
                | CodexHookResponse::AddPostToolContext { .. }
                | CodexHookResponse::AllowPreToolWithUpdatedInput { .. }
        ));
        Self { limitation, provider_response: Some(response) }
    }

    const fn no_canonical_row(limitation: CapabilityLimitation) -> Self {
        Self { limitation, provider_response: None }
    }

    /// Returns the exact missing capability that prevented application routing.
    #[must_use]
    pub const fn limitation(&self) -> CapabilityLimitation {
        self.limitation
    }

    /// Returns the live-proved rejection, or `None` when this event cannot be safely blocked.
    #[must_use]
    pub const fn provider_response(&self) -> Option<&CodexHookResponse> {
        self.provider_response.as_ref()
    }
}

/// Closes an uncomposed root or delegated boundary without manufacturing identity or a write.
///
/// This is the explicit fallback for the current checkout, which has no product hook caller able
/// to supply complete root authority or delegated injection/runtime binding. Existing permission,
/// compact, Stop, and generic-tool routes are intentionally excluded.
#[must_use]
pub fn route_uncomposed_boundary(input: &CodexHookInput) -> Option<UncomposedBoundaryOutcome> {
    match &input.event {
        ParsedHookEvent::SessionStart(_) => Some(UncomposedBoundaryOutcome::no_canonical_row(
            CapabilityLimitation::RootCompositionUnavailable,
        )),
        ParsedHookEvent::UserPromptSubmit(_) => Some(UncomposedBoundaryOutcome::rejected(
            CapabilityLimitation::RootCompositionUnavailable,
            CodexHookResponse::Block {
                reason: "Ody 루트 경계에 명시적인 작업싸이클 구성이 없습니다".to_owned(),
            },
        )),
        ParsedHookEvent::PreToolUse(boundary)
            if is_delegated_dispatch_tool(&boundary.tool_name) =>
        {
            Some(UncomposedBoundaryOutcome::rejected(
                CapabilityLimitation::DelegatedInjectionBindingUnavailable,
                CodexHookResponse::DenyPreTool {
                    reason: "Ody 위임 전송에 정확한 영구 저장 주입 결속이 없습니다"
                        .to_owned(),
                },
            ))
        }
        ParsedHookEvent::PostToolUse(boundary)
            if is_delegated_dispatch_tool(&boundary.tool_name) =>
        {
            Some(UncomposedBoundaryOutcome::no_canonical_row(
                CapabilityLimitation::DelegatedInjectionBindingUnavailable,
            ))
        }
        ParsedHookEvent::SubagentStart(_) => Some(UncomposedBoundaryOutcome::no_canonical_row(
            CapabilityLimitation::DelegatedInjectionBindingUnavailable,
        )),
        ParsedHookEvent::SubagentStop(boundary) if boundary.stop_hook_active == Some(false) => {
            Some(UncomposedBoundaryOutcome::rejected(
                CapabilityLimitation::DelegatedRuntimeBindingUnavailable,
                CodexHookResponse::Block {
                    reason: "Ody 위임 반환에 정확한 영구 저장 런타임 결속이 없습니다"
                        .to_owned(),
                },
            ))
        }
        ParsedHookEvent::SubagentStop(_) => Some(UncomposedBoundaryOutcome::no_canonical_row(
            CapabilityLimitation::DelegatedRuntimeBindingUnavailable,
        )),
        _ => None,
    }
}

/// Pre/post side of one compact correlation pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactPhase {
    /// Before compact.
    Pre,
    /// After compact.
    Post,
}

/// Locates the unique `PreToolUse` supported by an observed `PermissionRequest`.
///
/// The actual permission payload lacks `tool_use_id`, so correlation is limited to exact
/// session, turn, tool name, and command. More than one match is deliberately ambiguous.
///
/// # Errors
/// Returns a typed failure for the wrong event, unsupported tool input, no match, or duplicates.
pub fn correlate_permission_request<'a>(
    request: &CodexHookInput,
    pre_tools: &'a [CodexHookInput],
) -> Result<&'a CodexHookInput, HookCorrelationError> {
    let ParsedHookEvent::PermissionRequest(request) = &request.event else {
        return Err(HookCorrelationError::WrongEvent);
    };
    let request_key = permission_key(
        &request.session_id,
        &request.turn_id,
        &request.tool_name,
        &request.tool_input,
    )?;
    let mut matches = pre_tools.iter().filter(|candidate| {
        let ParsedHookEvent::PreToolUse(candidate) = &candidate.event else {
            return false;
        };
        permission_key(
            &candidate.session_id,
            &candidate.turn_id,
            &candidate.tool_name,
            &candidate.tool_input,
        )
        .is_ok_and(|key| key == request_key)
    });
    let first = matches.next().ok_or(HookCorrelationError::MissingMatch)?;
    if matches.next().is_some() {
        return Err(HookCorrelationError::AmbiguousMatch);
    }
    Ok(first)
}

/// Correlates a permission event, invokes the existing application gate, and maps its result.
///
/// Missing or ambiguous correlation, invalid authority, persistence failure, and a pending user
/// decision all deny the current invocation. Only an application-classified non-expansion is
/// allowed immediately.
///
/// # Errors
/// Returns [`CodexHookAdapterError::WrongEvent`] when `request` is not a permission event.
pub fn route_permission(
    request: &CodexHookInput,
    pre_tools: &[CodexHookInput],
    source: &CanonicalSourceEnvelope,
    requested_scope: &str,
    impact: ScopeImpact,
    control: &ControlBoundaryService,
) -> Result<CodexHookResponse, CodexHookAdapterError> {
    let ParsedHookEvent::PermissionRequest(boundary) = &request.event else {
        return Err(CodexHookAdapterError::WrongEvent);
    };
    if correlate_permission_request(request, pre_tools).is_err() {
        return Ok(CodexHookResponse::DenyPermission {
            message: "Ody 권한 요청의 상관관계를 확인할 수 없습니다".to_owned(),
        });
    }
    if source.runtime().runtime_session_ref().value() != Some(boundary.session_id.as_str())
        || source.runtime().runtime_turn_ref().value() != Some(boundary.turn_id.as_str())
    {
        return Ok(CodexHookResponse::DenyPermission {
            message: "Ody 권한 요청 원본의 상관관계를 확인할 수 없습니다".to_owned(),
        });
    }
    let Ok(outcome) = control.begin_permission(source.cycle_id(), source, requested_scope, impact)
    else {
        return Ok(CodexHookResponse::DenyPermission {
            message: "Ody 권한 요청의 권한 근거 또는 제어 관문을 사용할 수 없습니다".to_owned(),
        });
    };
    Ok(match outcome {
        PermissionRequestOutcome::NotRequired => CodexHookResponse::AllowPermission,
        PermissionRequestOutcome::Waiting(_) => CodexHookResponse::DenyPermission {
            message: "Ody 권한 요청 경계가 정확한 사용자 결정을 기다리고 있습니다".to_owned(),
        },
    })
}

/// Already-resolved active Ody cycle supplied by outer composition.
///
/// This value prevents the hook adapter from adding a global database scan or registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveCycleContext {
    cycle_id: String,
    stage: CanonicalStage,
    previous_record_id: String,
}

/// Already-resolved active cycle and observed recovery authority for one Stop decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveStopContext {
    cycle_id: String,
    observed: RecoveryAuthority,
}

impl ActiveStopContext {
    /// Creates a Stop context without searching globally or manufacturing runtime identity.
    ///
    /// # Errors
    /// Returns an error for a blank or NUL-containing cycle identity.
    pub fn new(
        cycle_id: impl Into<String>,
        observed: RecoveryAuthority,
    ) -> Result<Self, CodexHookAdapterError> {
        let cycle_id = cycle_id.into();
        adapter_text("cycle_id", &cycle_id)?;
        Ok(Self { cycle_id, observed })
    }
}

impl ActiveCycleContext {
    /// Creates the minimum context needed to link one compact boundary.
    ///
    /// # Errors
    /// Returns an error for blank or NUL-containing identifiers.
    pub fn new(
        cycle_id: impl Into<String>,
        stage: CanonicalStage,
        previous_record_id: impl Into<String>,
    ) -> Result<Self, CodexHookAdapterError> {
        let cycle_id = cycle_id.into();
        let previous_record_id = previous_record_id.into();
        adapter_text("cycle_id", &cycle_id)?;
        adapter_text("previous_record_id", &previous_record_id)?;
        Ok(Self { cycle_id, stage, previous_record_id })
    }
}

/// Result of routing a compact event through the existing application service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactRouteOutcome {
    /// No active Ody work cycle exists, so the event has no canonical effect.
    InactiveNoOp,
    /// Active Ody continuity was atomically appended or exactly replayed.
    Committed(CanonicalCommitReceipt),
}

/// Routes an active compact boundary without searching for a cycle or inspecting Codex internals.
///
/// # Errors
/// Returns a typed error for a non-compact event, invalid capture metadata, correlation mismatch,
/// or an application control failure. A missing active context is a successful no-op.
pub fn route_compact(
    input: &CodexHookInput,
    active: Option<&ActiveCycleContext>,
    captured_at: &str,
    control: &ControlBoundaryService,
) -> Result<CompactRouteOutcome, CodexHookAdapterError> {
    let phase = match &input.event {
        ParsedHookEvent::PreCompact(_) => CompactPhase::Pre,
        ParsedHookEvent::PostCompact(_) => CompactPhase::Post,
        _ => return Err(CodexHookAdapterError::WrongEvent),
    };
    let Some(active) = active else {
        return Ok(CompactRouteOutcome::InactiveNoOp);
    };
    let source = compact_source(input, active, captured_at)?;
    let receipt = match phase {
        CompactPhase::Pre => control.begin_compact(&active.cycle_id, &source)?,
        CompactPhase::Post => control.complete_compact(&active.cycle_id, &source)?,
    };
    Ok(CompactRouteOutcome::Committed(receipt))
}

/// Routes a root Stop event through durable Ody recovery and the existing Stop policy.
///
/// An inactive Ody cycle continues with `{}`. Initial and repeated Stop callbacks use the
/// structurally validated canonical snapshot: unfinished work blocks with Stage progress, while
/// waiting and terminal states permit the response to end.
///
/// # Errors
/// Returns an error for a non-Stop event or a durable recovery/store failure.
pub fn route_stop(
    input: &CodexHookInput,
    active: Option<&ActiveStopContext>,
    control: &ControlBoundaryService,
) -> Result<CodexHookResponse, CodexHookAdapterError> {
    Ok(route_stop_with_outcome(input, active, control)?.into_response())
}

/// Exact provider response plus the admitted durable Stop decision, when one exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopRouteOutcome {
    response: CodexHookResponse,
    decision: Option<StopDecision>,
}

impl StopRouteOutcome {
    /// Returns the admitted provider-neutral Stop decision.
    #[must_use]
    pub const fn decision(&self) -> Option<StopDecision> {
        self.decision
    }

    /// Consumes this result and returns the provider response.
    #[must_use]
    pub fn into_response(self) -> CodexHookResponse {
        self.response
    }
}

/// Routes Stop while retaining the admitted decision for outer lifecycle composition.
///
/// # Errors
/// Returns an error for a non-Stop event or a durable recovery/store failure.
pub fn route_stop_with_outcome(
    input: &CodexHookInput,
    active: Option<&ActiveStopContext>,
    control: &ControlBoundaryService,
) -> Result<StopRouteOutcome, CodexHookAdapterError> {
    let ParsedHookEvent::Stop(_) = &input.event else {
        return Err(CodexHookAdapterError::WrongEvent);
    };
    let Some(active) = active else {
        return Ok(StopRouteOutcome { response: CodexHookResponse::Continue, decision: None });
    };
    let inspection = match control.inspect_stop(&active.cycle_id, &active.observed) {
        Ok(inspection) => inspection,
        Err(error) => {
            return Ok(StopRouteOutcome {
                response: CodexHookResponse::Block {
                    reason: format!("Ody Stop 복구가 안전 차단 상태로 실패했습니다: {error:?}"),
                },
                decision: None,
            });
        }
    };
    Ok(match inspection.decision() {
        Ok(decision @ StopDecision::WorkRemaining { current_stage, remaining_stages }) => {
            let response = if inspection.pending_permission().is_some() {
                CodexHookResponse::Continue.with_notice("기존 호스트 승인 요청의 실제 결정을 기다립니다. 현재 응답 종료는 작업싸이클 종료가 아니며 연결·미완료 작업을 유지합니다. 같은 요청·조회·모델 차례를 반복하지 마세요.")
            } else if inspection.next_operation().is_ok_and(|operation| operation.awaits_external_result()) {
                CodexHookResponse::Continue.with_notice("기존 사용자 입력·담당 반환·실행 결과를 기다립니다. 현재 응답만 종료할 수 있으며 싸이클·승인·연결은 유지합니다. 실제 새 이벤트가 오면 원래 결과를 검토하세요.")
            } else if matches!(
                inspection.state().view(),
                ody_domain::canonical_cycle::CycleStateView::Blocked(_)
            ) {
                let next = match inspection.next_operation() {
                    Ok(operation) => format!("현재 허용 행동: {:?}. {}", operation.operation(),
                        operation.unavailable_reason().unwrap_or("제공된 보고·복구 입력을 실제 근거로 검토하세요.")),
                    Err(error) => format!("현재 행동 확인 불가: {}", error.unavailable_reason()),
                };
                CodexHookResponse::Continue.with_notice(format!(
                    "작업싸이클이 차단되어 있습니다. {next} 실패 근거와 마지막 결과를 지금 알리세요. 새 사실 없는 status/help 반복은 복구가 아닙니다. 정상 대기는 원래 결과를 수신하세요. Ody 장애로 진행할 수 없으면 현재 root가 cycle failure-review --repo-root <BootstrapRoot>로 조회하세요. 종료 판단을 제출하면 즉시 실행이 중단됩니다."))
            } else {
                let next = match inspection.next_operation() {
                    Ok(operation) => format!(
                        "현재 상태: {:?}; 다음 작업: {:?}; 실행 조건: {:?}. {}",
                        operation.disposition(), operation.operation(), operation.execution_requirement(),
                        operation.unavailable_reason().unwrap_or("현재 actionable status의 argv와 필수 입력을 사용하세요."),
                    ),
                    Err(error) => format!("다음 작업 진단 불가: {}. 원래 실패 근거를 보존하고 정식 복구 가능 여부를 확인하세요.", error.unavailable_reason()),
                };
                CodexHookResponse::Block {
                    reason: format!(
                        "[Ody · 작업싸이클] Stage {}의 승인된 작업이 남아 있습니다(남은 단계 {remaining_stages}개). {next} 준비 거부는 해당 요청의 입력을 교정할 근거이며 이전 실행 전체의 무효과나 종료 허가는 아닙니다. 실제 승인·입력 검토·담당 반환 대기를 유지하고 같은 효과 불명 명령을 재실행하지 마세요. Stage9 HTML 보고서와 Stage10 최종 전달까지 완료하세요.",
                        current_stage.number(),
                    ),
                }
            };
            StopRouteOutcome { response, decision: Some(decision) }
        }
        Ok(decision) => {
            StopRouteOutcome { response: CodexHookResponse::Continue, decision: Some(decision) }
        }
        Err(denied) => StopRouteOutcome {
            response: CodexHookResponse::Block {
                reason: format!("Ody Stop이 영구 저장된 작업싸이클 상태에 따라 거부됐습니다: {denied:?}"),
            },
            decision: None,
        },
    })
}

fn compact_source(
    input: &CodexHookInput,
    active: &ActiveCycleContext,
    captured_at: &str,
) -> Result<CanonicalSourceEnvelope, CodexHookAdapterError> {
    adapter_text("captured_at", captured_at)?;
    let (phase, boundary) = match &input.event {
        ParsedHookEvent::PreCompact(boundary) => (CompactPhase::Pre, boundary),
        ParsedHookEvent::PostCompact(boundary) => (CompactPhase::Post, boundary),
        _ => return Err(CodexHookAdapterError::WrongEvent),
    };
    let session = ProvenanceRef::known("runtime_session_ref", &boundary.session_id)?;
    let turn = ProvenanceRef::known("runtime_turn_ref", &boundary.turn_id)?;
    let correlation = compact_correlation_bytes(boundary);
    let correlation_hash = Sha256Digest::of_payload(&correlation);
    let raw_hash = Sha256Digest::of_payload(input.raw());
    let phase_name = match phase {
        CompactPhase::Pre => "pre",
        CompactPhase::Post => "post",
    };
    CanonicalSourceEnvelope::new(
        CanonicalSourceInput {
            record_id: format!("{}-codex-{phase_name}-compact-{raw_hash}", active.cycle_id),
            cycle_id: active.cycle_id.clone(),
            source_ref: format!("{}:codex-compact:{correlation_hash}", active.cycle_id),
            stage: active.stage,
            role: CanonicalRole::Orchestra,
            kind: CanonicalSourceKind::RuntimeBoundary,
            captured_at: captured_at.to_owned(),
            runtime: RuntimeProvenance::new(
                session,
                turn,
                ProvenanceRef::Unavailable,
                ProvenanceRef::Unavailable,
                ProvenanceRef::NotApplicable,
            ),
            related_source_record_ids: vec![active.previous_record_id.clone()],
        },
        input.raw().to_vec(),
    )
    .map_err(Into::into)
}

fn compact_correlation_bytes(boundary: &CompactBoundary) -> Vec<u8> {
    let mut bytes = b"xavi:codex-compact-correlation:v1".to_vec();
    for value in
        [boundary.session_id.as_str(), boundary.turn_id.as_str(), boundary.trigger.as_str()]
    {
        bytes.extend_from_slice(&(value.len() as u64).to_be_bytes());
        bytes.extend_from_slice(value.as_bytes());
    }
    bytes
}

/// Producer-declared display meaning. Never grants authority or changes hook control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodexHookNoticeKind {
    /// An observed normal lifecycle status; no action is requested by this notice.
    Status,
    /// An observed processing or recording error that remains visible.
    Error,
    /// A successful, authenticated new worker creation observed by the delegating root.
    AgentCreated,
    /// The active cycle ended and execution authority was released.
    StageEnded,
    /// Guidance or a request that needs attention; the conservative legacy default.
    ActionRequired,
}

/// Provider response shapes admitted by the current Codex contract or observed runtime probes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodexHookResponse {
    /// Displays a concise denial while retaining its exact reason for the model and trace.
    WithDenialSummary {
        /// Original denial, including its complete diagnostic reason.
        response: Box<Self>,
        /// Caller-supplied display text; never parsed to make a control decision.
        summary: String,
    },
    /// Adds a caller-observed display result without changing the underlying control response.
    WithNotice {
        /// Original validated hook response.
        response: Box<Self>,
        /// Actual processing result, not an inferred success.
        notice: Option<String>,
        /// Explicit display meaning, independent of localized text and control.
        kind: CodexHookNoticeKind,
    },
    /// Let Codex continue, with lifecycle notices and silent routine tool boundaries.
    Continue,
    /// Adds selected working-note context after a root session is compacted.
    AddSessionStartContext {
        /// Model-visible context for the actual SessionStart(compact) boundary.
        context: String,
    },
    /// Add non-blocking developer context to one `UserPromptSubmit`.
    AddUserPromptContext {
        /// Model-visible additional developer context.
        context: String,
    },
    /// Add diagnostic context while preserving the original completed tool result.
    AddPostToolContext {
        /// Model-visible context for one `PostToolUse` event.
        context: String,
    },
    /// Finalize one authenticated `SubagentStop` even when another matching hook asks the child
    /// to continue. Codex gives universal `continue: false` precedence over stop-hook block
    /// decisions, so a return persisted as final cannot become stale after this response.
    FinalizeSubagentStop,
    /// Finish the actual root Stop; unsupported tool events cannot receive continue:false.
    FinalizeRootStop {
        /// Actual termination and any unconfirmed external effects.
        reason: String,
    },
    /// Deny one `PreToolUse` with the observed hook-specific response shape.
    DenyPreTool {
        /// Provider-visible denial reason.
        reason: String,
    },
    /// Allow one exact `Bash` `PreToolUse` with a complete replacement tool-input object.
    AllowPreToolWithUpdatedInput {
        /// Original tool input plus the caller's bounded admission update.
        updated_input: Value,
    },
    /// Allow one `PermissionRequest`.
    AllowPermission,
    /// Deny one `PermissionRequest` with a user-visible message.
    DenyPermission {
        /// Provider-visible denial message.
        message: String,
    },
    /// Request continuation at an observed block-capable user/stop boundary.
    Block {
        /// Continuation reason returned to Codex.
        reason: String,
    },
}

impl CodexHookResponse {
    /// Changes denial presentation only. Encoding rejects use with a non-denial response.
    #[must_use]
    pub fn with_denial_summary(self, summary: impl Into<String>) -> Self {
        Self::WithDenialSummary { response: Box::new(self), summary: summary.into() }
    }

    /// Returns explicit display text without inferring a category from diagnostic prose.
    #[must_use]
    pub fn denial_summary(&self) -> Option<&str> {
        match self {
            Self::WithNotice { response, .. } => response.denial_summary(),
            Self::WithDenialSummary { summary, .. } => Some(summary),
            _ => None,
        }
    }

    /// Attaches a concise display result supplied by the caller that performed the operation.
    #[must_use]
    pub fn with_notice(self, notice: impl Into<String>) -> Self {
        self.with_notice_kind(CodexHookNoticeKind::ActionRequired, notice)
    }

    /// Attaches an observed display result with meaning supplied by its producer.
    #[must_use]
    pub fn with_notice_kind(mut self, kind: CodexHookNoticeKind, notice: impl Into<String>) -> Self {
        if let Self::WithNotice { notice: current, kind: current_kind, .. } = &mut self {
            *current = Some(notice.into());
            *current_kind = kind;
            self
        } else {
            Self::WithNotice { response: Box::new(self), notice: Some(notice.into()), kind }
        }
    }

    /// Returns the declared meaning of the visible notice without parsing its text.
    #[must_use]
    pub fn notice_kind(&self) -> Option<CodexHookNoticeKind> {
        match self {
            Self::WithNotice { notice, kind, .. } => notice.as_ref().map(|_| *kind),
            Self::WithDenialSummary { response, .. } => response.notice_kind(),
            _ => None,
        }
    }

    /// Omits repeat display only; the original permission/context/Stop response is preserved.
    #[must_use]
    pub fn without_notice(mut self) -> Self {
        if let Self::WithNotice { notice, .. } = &mut self {
            *notice = None;
            self
        } else {
            Self::WithNotice { response: Box::new(self), notice: None, kind: CodexHookNoticeKind::ActionRequired }
        }
    }

    /// Returns the control response independently of user-facing display text.
    #[must_use]
    pub fn control_response(&self) -> &Self {
        match self {
            Self::WithNotice { response, .. } | Self::WithDenialSummary { response, .. } => response.control_response(),
            _ => self,
        }
    }

    /// Encodes the exact supported JSON shape for the supplied event category.
    ///
    /// # Errors
    /// Returns an error if a response is used with an unproved event category or has blank text.
    pub fn encode(&self, input: &CodexHookInput) -> Result<Vec<u8>, CodexHookResponseError> {
        let mut value = self.encode_value(input)?;
        denial_notice::decorate(&mut value, self, input);
        serde_json::to_vec(&value).map_err(|error| CodexHookResponseError::Encoding(error.to_string()))
    }

    /// Encodes all host controls and model context without projecting a terminal message.
    ///
    /// # Errors
    /// Uses the same event and response validation as normal encoding.
    pub fn encode_silently(&self, input: &CodexHookInput) -> Result<Vec<u8>, CodexHookResponseError> {
        let mut value = self.encode_value(input)?;
        value.as_object_mut().unwrap().remove("systemMessage");
        serde_json::to_vec(&value).map_err(|error| CodexHookResponseError::Encoding(error.to_string()))
    }

    fn encode_value(&self, input: &CodexHookInput) -> Result<Value, CodexHookResponseError> {
        let mut value = match self {
            Self::WithDenialSummary { response, summary } => {
                response_text(summary)?;
                let Self::DenyPreTool { reason } = response.control_response() else {
                    return Err(CodexHookResponseError::UnsupportedForEvent);
                };
                let mut value = response.encode_value(input)?;
                value["hookSpecificOutput"]["permissionDecisionReason"] = json!(summary);
                value["hookSpecificOutput"]["additionalContext"] = json!(reason);
                return Ok(value);
            }
            Self::WithNotice { response, notice, .. } => {
                let mut value = response.encode_value(input)?;
                if let Some(notice) = notice {
                    response_text(notice)?;
                    value["systemMessage"] = json!(format!("[Ody] {notice}"));
                } else {
                    value.as_object_mut().unwrap().remove("systemMessage");
                }
                return Ok(value);
            }
            Self::Continue => json!({}),
            Self::AddSessionStartContext { context } => {
                response_text(context)?;
                if !input.session_start().is_some_and(|start| start.source() == Some("compact")) {
                    return Err(CodexHookResponseError::UnsupportedForEvent);
                }
                json!({"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": context}})
            }
            Self::AddUserPromptContext { context } => {
                response_text(context)?;
                if !matches!(&input.event, ParsedHookEvent::UserPromptSubmit(_)) {
                    return Err(CodexHookResponseError::UnsupportedForEvent);
                }
                json!({
                    "hookSpecificOutput": {
                        "hookEventName": "UserPromptSubmit",
                        "additionalContext": context,
                    }
                })
            }
            Self::AddPostToolContext { context } => {
                response_text(context)?;
                if !matches!(&input.event, ParsedHookEvent::PostToolUse(_)) {
                    return Err(CodexHookResponseError::UnsupportedForEvent);
                }
                json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PostToolUse",
                        "additionalContext": context,
                    }
                })
            }
            Self::FinalizeRootStop { reason } => {
                response_text(reason)?;
                if !matches!(&input.event, ParsedHookEvent::Stop(_))
                    || input.observed_runtime_agent_id().is_some() {
                    return Err(CodexHookResponseError::UnsupportedForEvent);
                }
                json!({"continue":false, "stopReason":reason, "systemMessage":reason})
            }
            Self::FinalizeSubagentStop => match &input.event {
                ParsedHookEvent::SubagentStop(_) => {
                    json!({ "continue": false })
                }
                _ => return Err(CodexHookResponseError::UnsupportedForEvent),
            },
            Self::DenyPreTool { reason } => {
                response_text(reason)?;
                if !matches!(&input.event, ParsedHookEvent::PreToolUse(_)) {
                    return Err(CodexHookResponseError::UnsupportedForEvent);
                }
                json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": reason,
                    }
                })
            }
            Self::AllowPreToolWithUpdatedInput { updated_input } => {
                let ParsedHookEvent::PreToolUse(boundary) = &input.event else {
                    return Err(CodexHookResponseError::UnsupportedForEvent);
                };
                if boundary.tool_name == "Bash" {
                    validate_updated_input(updated_input)?;
                } else if input.tool_activity().is_some_and(|tool|
                    tool.delegated_wait_outcome() == Some(activity::DelegatedWaitOutcome::Pending)) {
                    let Some(mut original) = boundary.tool_input.as_object().cloned() else {
                        return Err(CodexHookResponseError::UnsupportedForEvent);
                    };
                    let Some(mut updated) = updated_input.as_object().cloned() else {
                        return Err(CodexHookResponseError::UnsupportedForEvent);
                    };
                    if updated.remove("timeout_ms").and_then(|value| value.as_u64()).is_none_or(|ms| ms == 0) {
                        return Err(CodexHookResponseError::UnsupportedForEvent);
                    }
                    original.remove("timeout_ms");
                    if original != updated { return Err(CodexHookResponseError::UnsupportedForEvent); }
                } else {
                    return Err(CodexHookResponseError::UnsupportedForEvent);
                }
                json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "allow",
                        "updatedInput": updated_input,
                    }
                })
            }
            Self::AllowPermission => {
                if !matches!(&input.event, ParsedHookEvent::PermissionRequest(_)) {
                    return Err(CodexHookResponseError::UnsupportedForEvent);
                }
                json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PermissionRequest",
                        "decision": { "behavior": "allow" },
                    }
                })
            }
            Self::DenyPermission { message } => {
                response_text(message)?;
                if !matches!(&input.event, ParsedHookEvent::PermissionRequest(_)) {
                    return Err(CodexHookResponseError::UnsupportedForEvent);
                }
                json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PermissionRequest",
                        "decision": { "behavior": "deny", "message": message },
                    }
                })
            }
            Self::Block { reason } => {
                response_text(reason)?;
                match &input.event {
                    ParsedHookEvent::UserPromptSubmit(_) | ParsedHookEvent::Stop(_) => {}
                    ParsedHookEvent::SubagentStop(boundary)
                        if boundary.stop_hook_active == Some(false) => {}
                    ParsedHookEvent::SubagentStop(_) => {
                        return Err(CodexHookResponseError::StopHookAlreadyActive);
                    }
                    _ => return Err(CodexHookResponseError::UnsupportedForEvent),
                }
                json!({ "decision": "block", "reason": reason })
            }
        };
        let notice = activity::response_notice(self, input);
        if let Some(notice) = notice {
            value["systemMessage"] = json!(format!("[Ody] {notice}"));
        }
        Ok(value)
    }
}

/// Failure while parsing one Codex hook input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodexHookParseError {
    /// Input is not valid JSON.
    MalformedJson(String),
    /// Hook stdin must be one JSON object.
    TopLevelObjectRequired,
    /// Provider emitted an event outside the probed surface.
    UnknownEvent(String),
    /// Event shape is missing or mistypes a field Ody actually uses.
    MalformedEvent {
        /// Event category being decoded.
        event: &'static str,
        /// Serde shape error retained for diagnostics.
        detail: String,
    },
    /// One Ody-relevant text/object/enum field is invalid.
    InvalidField(&'static str),
}

impl fmt::Display for CodexHookParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for CodexHookParseError {}

/// Failure to correlate provider events without inventing a stronger identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookCorrelationError {
    /// Supplied event category is not valid for this correlation.
    WrongEvent,
    /// Tool input lacks the probed command correlation field.
    UnsupportedToolInput,
    /// No exact candidate matched.
    MissingMatch,
    /// More than one candidate matched a permission event that lacks `tool_use_id`.
    AmbiguousMatch,
}

impl fmt::Display for HookCorrelationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for HookCorrelationError {}

/// Failure at the compact outer-adapter/application seam.
#[derive(Debug)]
pub enum CodexHookAdapterError {
    /// Supplied event is not a compact event.
    WrongEvent,
    /// Outer context contains an invalid required value.
    InvalidContext(&'static str),
    /// Exact canonical source construction failed.
    Evidence(EvidenceValidationError),
    /// Existing provider-neutral control service rejected the boundary.
    Control(ControlBoundaryError),
}

impl From<EvidenceValidationError> for CodexHookAdapterError {
    fn from(value: EvidenceValidationError) -> Self {
        Self::Evidence(value)
    }
}

impl From<ControlBoundaryError> for CodexHookAdapterError {
    fn from(value: ControlBoundaryError) -> Self {
        Self::Control(value)
    }
}

impl fmt::Display for CodexHookAdapterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for CodexHookAdapterError {}

/// Failure to encode an observed provider response shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodexHookResponseError {
    /// Response shape was not live-proved for this event category.
    UnsupportedForEvent,
    /// Recursive subagent-stop callback is already active and must not be blocked again.
    StopHookAlreadyActive,
    /// Required reason/message text is blank or contains NUL.
    InvalidText,
    /// `updatedInput` must be one object carrying a nonblank string `command`.
    InvalidUpdatedInput,
    /// JSON serialization failed.
    Encoding(String),
}

impl fmt::Display for CodexHookResponseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for CodexHookResponseError {}

/// Failure to obtain operating-system randomness for a one-use Bash-hook admission token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookAdmissionTokenError {
    /// The operating system did not provide the requested random bytes.
    RandomnessUnavailable(String),
}

impl fmt::Display for HookAdmissionTokenError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RandomnessUnavailable(detail) => {
                write!(formatter, "operating-system randomness unavailable: {detail}")
            }
        }
    }
}

impl std::error::Error for HookAdmissionTokenError {}

/// Generates one opaque 32-byte token encoded as 64 lowercase hexadecimal characters.
///
/// The caller owns one-use consumption and must not persist or reuse the returned admission token.
///
/// # Errors
/// Returns a typed error when the operating system cannot supply random bytes.
pub fn generate_hook_admission_token() -> Result<String, HookAdmissionTokenError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut random = [0_u8; 32];
    getrandom::fill(&mut random)
        .map_err(|error| HookAdmissionTokenError::RandomnessUnavailable(error.to_string()))?;
    let mut encoded = String::with_capacity(random.len() * 2);
    for byte in random {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    Ok(encoded)
}

/// Exact stdin bounds authenticated by one Bash admission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BashStdinExpectation {
    sha256: String,
    byte_length: u64,
    maximum_byte_length: u64,
}

impl BashStdinExpectation {
    /// Creates one exact, bounded stdin expectation.
    ///
    /// # Errors
    /// Returns a typed error for a non-canonical digest or an impossible length bound.
    pub fn new(
        sha256: impl Into<String>,
        byte_length: u64,
        maximum_byte_length: u64,
    ) -> Result<Self, BashAdmissionError> {
        let expectation = Self { sha256: sha256.into(), byte_length, maximum_byte_length };
        expectation.validate()?;
        Ok(expectation)
    }

    /// Returns the exact expected stdin digest.
    #[must_use]
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// Returns the exact expected stdin byte length.
    #[must_use]
    pub const fn byte_length(&self) -> u64 {
        self.byte_length
    }

    /// Returns the admitted upper bound for stdin bytes.
    #[must_use]
    pub const fn maximum_byte_length(&self) -> u64 {
        self.maximum_byte_length
    }

    fn validate(&self) -> Result<(), BashAdmissionError> {
        validate_lower_hex_64("stdin_sha256", &self.sha256)?;
        if self.byte_length > self.maximum_byte_length {
            return Err(BashAdmissionError::InvalidField("stdin_byte_length"));
        }
        Ok(())
    }
}

/// Immutable identity, command, filesystem, and execution bounds for one admitted Bash call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BashAdmission {
    installation_id: String,
    association_sha256: String,
    executable_sha256: String,
    runtime_session_id: String,
    runtime_turn_id: String,
    tool_use_id: String,
    command: String,
    original_tool_input: Value,
    canonical_bootstrap_root: PathBuf,
    canonical_executable_path: PathBuf,
    canonical_project_root: PathBuf,
    canonical_database_path: PathBuf,
    cycle_id: String,
    snapshot_head_order: u64,
    snapshot_head_hash: String,
    execution_kind: BashAdmissionExecutionKind,
    operation: String,
    original_argv: Vec<String>,
    protected_argv: Vec<String>,
    stdin: BashStdinExpectation,
}

impl BashAdmission {
    /// Constructs one admission from an exact Bash Pre observation and its protected execution.
    ///
    /// # Errors
    /// Returns a typed error when required text, digests, paths, argv, or the Pre observation are
    /// not exact enough to persist as execution authority.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        installation_id: impl Into<String>,
        association_sha256: impl Into<String>,
        executable_sha256: impl Into<String>,
        observation: BashToolObservation<'_>,
        canonical_bootstrap_root: PathBuf,
        canonical_executable_path: PathBuf,
        canonical_project_root: PathBuf,
        canonical_database_path: PathBuf,
        cycle_id: impl Into<String>,
        snapshot_head_order: u64,
        snapshot_head_hash: impl Into<String>,
        execution_kind: BashAdmissionExecutionKind,
        operation: impl Into<String>,
        original_argv: Vec<String>,
        protected_argv: Vec<String>,
        stdin: BashStdinExpectation,
    ) -> Result<Self, BashAdmissionError> {
        if observation.phase() != BashToolPhase::Pre {
            return Err(BashAdmissionError::WrongHookPhase);
        }
        let admission = Self {
            installation_id: installation_id.into(),
            association_sha256: association_sha256.into(),
            executable_sha256: executable_sha256.into(),
            runtime_session_id: observation.session_id().to_owned(),
            runtime_turn_id: observation.turn_id().to_owned(),
            tool_use_id: observation.tool_use_id().to_owned(),
            command: observation.command().to_owned(),
            original_tool_input: observation.cloned_tool_input(),
            canonical_bootstrap_root,
            canonical_executable_path,
            canonical_project_root,
            canonical_database_path,
            cycle_id: cycle_id.into(),
            snapshot_head_order,
            snapshot_head_hash: snapshot_head_hash.into(),
            execution_kind,
            operation: operation.into(),
            original_argv,
            protected_argv,
            stdin,
        };
        admission.validate()?;
        Ok(admission)
    }

    /// Returns the stable hook installation identity.
    #[must_use]
    pub fn installation_id(&self) -> &str {
        &self.installation_id
    }

    /// Returns the exact active-association receipt digest.
    #[must_use]
    pub fn association_sha256(&self) -> &str {
        &self.association_sha256
    }

    /// Returns the authenticated executable digest.
    #[must_use]
    pub fn executable_sha256(&self) -> &str {
        &self.executable_sha256
    }

    /// Returns the provider runtime session identity.
    #[must_use]
    pub fn runtime_session_id(&self) -> &str {
        &self.runtime_session_id
    }

    /// Returns the provider runtime turn identity.
    #[must_use]
    pub fn runtime_turn_id(&self) -> &str {
        &self.runtime_turn_id
    }

    /// Returns the provider tool-use identity.
    #[must_use]
    pub fn tool_use_id(&self) -> &str {
        &self.tool_use_id
    }

    /// Returns the exact original Bash command.
    #[must_use]
    pub fn command(&self) -> &str {
        &self.command
    }

    /// Returns the exact original parsed Bash tool-input object.
    #[must_use]
    pub const fn original_tool_input(&self) -> &Value {
        &self.original_tool_input
    }

    /// Returns the canonical BootstrapRoot bound to this admission.
    #[must_use]
    pub fn canonical_bootstrap_root(&self) -> &Path {
        &self.canonical_bootstrap_root
    }

    /// Returns the canonical executable path bound to this admission.
    #[must_use]
    pub fn canonical_executable_path(&self) -> &Path {
        &self.canonical_executable_path
    }

    /// Returns the canonical connected project root.
    #[must_use]
    pub fn canonical_project_root(&self) -> &Path {
        &self.canonical_project_root
    }

    /// Returns the canonical cycle database path.
    #[must_use]
    pub fn canonical_database_path(&self) -> &Path {
        &self.canonical_database_path
    }

    /// Returns the cycle identity bound to the store directory.
    #[must_use]
    pub fn cycle_id(&self) -> &str {
        &self.cycle_id
    }

    /// Returns the exact snapshot head order captured before execution.
    #[must_use]
    pub const fn snapshot_head_order(&self) -> u64 {
        self.snapshot_head_order
    }

    /// Returns the canonical hash of the exact ordered snapshot head.
    #[must_use]
    pub fn snapshot_head_hash(&self) -> &str {
        &self.snapshot_head_hash
    }

    /// Returns the Pre-classified execution kind that the protected executor must recheck.
    #[must_use]
    pub const fn execution_kind(&self) -> BashAdmissionExecutionKind {
        self.execution_kind
    }

    /// Returns the admitted operation name.
    #[must_use]
    pub fn operation(&self) -> &str {
        &self.operation
    }

    /// Returns the exact original argv.
    #[must_use]
    pub fn original_argv(&self) -> &[String] {
        &self.original_argv
    }

    /// Returns the stable protected argv template before admission id/token options are appended.
    #[must_use]
    pub fn protected_argv(&self) -> &[String] {
        &self.protected_argv
    }

    /// Reconstructs the exact wrapper argv by appending transient admission credentials.
    ///
    /// # Errors
    /// Returns a typed error unless the admission id and raw token use canonical lowercase hex.
    pub fn materialize_protected_argv(
        &self,
        admission_id: &str,
        raw_token: &str,
    ) -> Result<Vec<String>, BashAdmissionError> {
        validate_lower_hex_64("admission_id", admission_id)?;
        validate_lower_hex_64("raw_token", raw_token)?;
        let mut argv = self.protected_argv.clone();
        argv.extend([
            "--admission-id".to_owned(),
            admission_id.to_owned(),
            "--admission-token".to_owned(),
            raw_token.to_owned(),
        ]);
        Ok(argv)
    }

    /// Verifies one actual wrapper argv against the stable template plus transient credentials.
    ///
    /// # Errors
    /// Returns a typed error for invalid credentials or any argv mismatch.
    pub fn verify_materialized_protected_argv(
        &self,
        admission_id: &str,
        raw_token: &str,
        actual_argv: &[String],
    ) -> Result<(), BashAdmissionError> {
        if self.materialize_protected_argv(admission_id, raw_token)? != actual_argv {
            return Err(BashAdmissionError::ProtectedArgvMismatch);
        }
        Ok(())
    }

    /// Returns the authenticated stdin expectation.
    #[must_use]
    pub const fn stdin(&self) -> &BashStdinExpectation {
        &self.stdin
    }

    fn validate(&self) -> Result<(), BashAdmissionError> {
        validate_lower_hex_64("installation_id", &self.installation_id)?;
        validate_lower_hex_64("association_sha256", &self.association_sha256)?;
        validate_lower_hex_64("executable_sha256", &self.executable_sha256)?;
        validate_lower_hex_64("snapshot_head_hash", &self.snapshot_head_hash)?;
        for (field, value) in [
            ("runtime_session_id", self.runtime_session_id.as_str()),
            ("runtime_turn_id", self.runtime_turn_id.as_str()),
            ("tool_use_id", self.tool_use_id.as_str()),
            ("command", self.command.as_str()),
            ("operation", self.operation.as_str()),
        ] {
            validate_admission_text(field, value)?;
        }
        validate_cycle_id(&self.cycle_id)?;
        validate_canonical_path("canonical_bootstrap_root", &self.canonical_bootstrap_root)?;
        validate_canonical_path("canonical_executable_path", &self.canonical_executable_path)?;
        validate_canonical_path("canonical_project_root", &self.canonical_project_root)?;
        validate_canonical_path("canonical_database_path", &self.canonical_database_path)?;
        validate_argv("original_argv", &self.original_argv)?;
        validate_argv("protected_argv", &self.protected_argv)?;
        if self.protected_argv.iter().any(|argument| {
            matches!(argument.as_str(), "--admission-id" | "--admission-token")
                || argument.starts_with("--admission-id=")
                || argument.starts_with("--admission-token=")
        }) {
            return Err(BashAdmissionError::InvalidField("protected_argv"));
        }
        self.stdin.validate()?;
        let original_command = self
            .original_tool_input
            .as_object()
            .and_then(|input| input.get("command"))
            .and_then(Value::as_str)
            .ok_or(BashAdmissionError::InvalidField("original_tool_input"))?;
        if original_command != self.command {
            return Err(BashAdmissionError::InvalidField("original_tool_input"));
        }
        Ok(())
    }
}

/// Result of atomically issuing one pending admission.
#[derive(Clone, PartialEq, Eq)]
pub enum BashAdmissionIssue {
    /// A new 0600 pending record was created and synced.
    Issued {
        /// SHA-256 identity of the exact persisted admission bytes.
        admission_id: String,
        /// Transient one-use token returned only to the issuing process.
        raw_token: String,
    },
    /// The exact canonical pending bytes already existed.
    ExactPendingReplay {
        /// SHA-256 identity of the exact persisted admission bytes.
        admission_id: String,
        /// Transient token that exactly authenticated the pending bytes.
        raw_token: String,
    },
}

impl BashAdmissionIssue {
    /// Returns the SHA-256 identity of the canonical persisted bytes.
    #[must_use]
    pub fn admission_id(&self) -> &str {
        match self {
            Self::Issued { admission_id, .. } | Self::ExactPendingReplay { admission_id, .. } => {
                admission_id
            }
        }
    }

    /// Returns the transient raw token. It is never serialized by the admission store.
    #[must_use]
    pub fn raw_token(&self) -> &str {
        match self {
            Self::Issued { raw_token, .. } | Self::ExactPendingReplay { raw_token, .. } => {
                raw_token
            }
        }
    }
}

impl fmt::Debug for BashAdmissionIssue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, admission_id) = match self {
            Self::Issued { admission_id, .. } => ("Issued", admission_id),
            Self::ExactPendingReplay { admission_id, .. } => ("ExactPendingReplay", admission_id),
        };
        formatter
            .debug_struct(kind)
            .field("admission_id", admission_id)
            .field("raw_token", &"<redacted>")
            .finish()
    }
}

/// Result of authenticating and atomically claiming one pending admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BashAdmissionBegin {
    /// The exact pending record became the unique executing record.
    Begun {
        /// SHA-256 identity of the claimed admission.
        admission_id: String,
        /// Immutable admission that became executing.
        admission: BashAdmission,
    },
}

impl BashAdmissionBegin {
    /// Returns the claimed admission identity.
    #[must_use]
    pub fn admission_id(&self) -> &str {
        match self {
            Self::Begun { admission_id, .. } => admission_id,
        }
    }

    /// Returns the authenticated immutable admission.
    #[must_use]
    pub const fn admission(&self) -> &BashAdmission {
        match self {
            Self::Begun { admission, .. } => admission,
        }
    }
}

/// Exact execution kind classified at Pre and rechecked by the protected executor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BashAdmissionExecutionKind {
    /// The operation ran once against the admitted preconditions.
    FreshExecution,
    /// An exact previously stored result was returned without repeating the effect.
    ExactStoredReplay,
}

/// Conclusive execution result supplied by the protected executor.
pub type BashAdmissionCompletion = BashAdmissionExecutionKind;

/// Post-reconciliation result for one exact admission correlation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BashAdmissionPostOutcome {
    /// The protected operation ran exactly once.
    FreshExecution {
        /// SHA-256 identity of the terminal admission.
        admission_id: String,
        /// Immutable admission bound to the fresh effect.
        admission: BashAdmission,
    },
    /// The protected executor returned an exact stored result.
    ExactStoredReplay {
        /// SHA-256 identity of the terminal admission.
        admission_id: String,
        /// Immutable admission bound to the replay.
        admission: BashAdmission,
    },
    /// The issued admission reached Post without beginning its protected effect.
    PreEffectRejected {
        /// SHA-256 identity of the terminal admission.
        admission_id: String,
        /// Immutable admission rejected before its effect.
        admission: BashAdmission,
    },
    /// Execution began, but its single canonical append was proven uncommitted.
    ConfirmedNoEffect {
        /// SHA-256 identity of the terminal admission.
        admission_id: String,
        /// Immutable admission whose effect was proven absent.
        admission: BashAdmission,
    },
    /// Execution began but its effect/result boundary is not conclusively known.
    PartialOrUnknownEffect {
        /// SHA-256 identity of the terminal admission.
        admission_id: String,
        /// Immutable admission whose effect cannot be retried automatically.
        admission: BashAdmission,
    },
}

impl BashAdmissionPostOutcome {
    /// Returns the reconciled admission identity.
    #[must_use]
    pub fn admission_id(&self) -> &str {
        match self {
            Self::FreshExecution { admission_id, .. }
            | Self::ExactStoredReplay { admission_id, .. }
            | Self::PreEffectRejected { admission_id, .. }
            | Self::ConfirmedNoEffect { admission_id, .. }
            | Self::PartialOrUnknownEffect { admission_id, .. } => admission_id,
        }
    }

    /// Returns the immutable admission bound to the outcome.
    #[must_use]
    pub const fn admission(&self) -> &BashAdmission {
        match self {
            Self::FreshExecution { admission, .. }
            | Self::ExactStoredReplay { admission, .. }
            | Self::PreEffectRejected { admission, .. }
            | Self::ConfirmedNoEffect { admission, .. }
            | Self::PartialOrUnknownEffect { admission, .. } => admission,
        }
    }
}

/// Unfinished protected execution, kept distinct from a confirmed execution result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnresolvedBashExecution {
    /// Authority was issued, but its protected effect has not started.
    Pending,
    /// The protected runner started and has not durably classified its result.
    Executing,
    /// An observed execution ended without a conclusive effect classification.
    PartialOrUnknown,
}

/// Cycle-owned durable store for one-use Bash admission state transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BashAdmissionStore {
    canonical_bootstrap_root: PathBuf,
    cycle_id: String,
    cycle_directory: PathBuf,
    admissions_directory: PathBuf,
    now_unix_millis_override: Option<u64>,
}

/// A short cycle-wide lock held only while a control boundary is checked and committed.
pub struct CycleControlLock {
    _file: File,
}

impl Drop for CycleControlLock {
    fn drop(&mut self) {
        // A concurrent spawn can briefly inherit this open-file description. Its descriptor
        // must not extend a completed control boundary until the child reaches exec/close.
        let _ = fs2::FileExt::unlock(&self._file);
    }
}

impl BashAdmissionStore {
    /// Opens the cycle-owned store boundary without creating or following repository-local state.
    ///
    /// # Errors
    /// Returns a typed error unless BootstrapRoot is canonical, the cycle id is traversal-free,
    /// and `.xavi/cycles/<cycle-id>` is an existing plain-directory chain.
    pub fn new(
        canonical_bootstrap_root: impl AsRef<Path>,
        cycle_id: impl Into<String>,
    ) -> Result<Self, BashAdmissionError> {
        let supplied_root = canonical_bootstrap_root.as_ref();
        validate_canonical_path("canonical_bootstrap_root", supplied_root)?;
        let actual_root = fs::canonicalize(supplied_root).map_err(admission_io)?;
        if actual_root != supplied_root {
            return Err(BashAdmissionError::InvalidPath("canonical_bootstrap_root"));
        }
        require_plain_directory(supplied_root)?;
        let cycle_id = cycle_id.into();
        validate_cycle_id(&cycle_id)?;
        let ody_directory = supplied_root.join(".xavi");
        let cycles_directory = ody_directory.join("cycles");
        let cycle_directory = cycles_directory.join(&cycle_id);
        for directory in [&ody_directory, &cycles_directory, &cycle_directory] {
            require_plain_directory(directory)?;
        }
        let admissions_directory = cycle_directory.join("bash-admissions");
        match fs::symlink_metadata(&admissions_directory) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return Err(BashAdmissionError::UnsafeStoreEntry);
            }
            Ok(metadata) => verify_private_directory(&metadata, &cycle_directory)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(admission_io(error)),
        }
        Ok(Self {
            canonical_bootstrap_root: supplied_root.to_path_buf(),
            cycle_id,
            cycle_directory,
            admissions_directory,
            now_unix_millis_override: None,
        })
    }

    /// Overrides the wall clock used by this store instance.
    ///
    /// This deterministic seam proves that pending authority is independent of clock changes;
    /// production callers should use [`Self::new`].
    #[doc(hidden)]
    #[must_use]
    pub fn with_fixed_unix_millis(mut self, now_unix_millis: u64) -> Self {
        self.now_unix_millis_override = Some(now_unix_millis);
        self
    }

    /// Returns the exact cycle-owned admissions directory.
    #[must_use]
    pub fn admissions_directory(&self) -> &Path {
        &self.admissions_directory
    }

    /// Locks admission issue, protected execution, or exact user-continuation append.
    ///
    /// # Errors
    /// Returns an error if the private lock file is unsafe or another control operation holds it.
    pub fn try_cycle_control_lock(&self) -> Result<CycleControlLock, BashAdmissionError> {
        let path = self.cycle_directory.join("control.lock");
        let mut create = OpenOptions::new();
        create.read(true).write(true).create_new(true);
        #[cfg(unix)]
        create.mode(0o600);
        let file = match create.open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let metadata = fs::symlink_metadata(&path).map_err(admission_io)?;
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(BashAdmissionError::UnsafeStoreEntry);
                }
                verify_private_file(&metadata, &self.cycle_directory)?;
                OpenOptions::new().read(true).write(true).open(&path).map_err(admission_io)?
            }
            Err(error) => return Err(admission_io(error)),
        };
        let metadata = file.metadata().map_err(admission_io)?;
        verify_private_file(&metadata, &self.cycle_directory)?;
        match file.try_lock_exclusive() {
            Ok(()) => Ok(CycleControlLock { _file: file }),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                Err(BashAdmissionError::ControlBusy)
            }
            Err(error) => Err(admission_io(error)),
        }
    }

    /// Creates or exactly reuses one pending record using caller-held transient token plaintext.
    ///
    /// # Errors
    /// Returns a typed error for invalid content/token, state conflict, drift, or filesystem failure.
    pub fn issue(
        &self,
        admission: &BashAdmission,
        raw_token: &str,
    ) -> Result<BashAdmissionIssue, BashAdmissionError> {
        self.validate_bound_admission(admission)?;
        validate_lower_hex_64("raw_token", raw_token)?;
        self.ensure_admissions_directory()?;
        let _reservation =
            BashAdmissionIssueReservation::acquire(&self.cycle_directory, admission)?;
        let token_sha256 = Sha256Digest::of_payload(raw_token.as_bytes()).to_string();
        for (existing_id, state, existing) in self.scan_records()? {
            if same_provider_correlation(&existing.admission, admission) {
                if state == BashAdmissionState::Pending
                    && existing.token_sha256 == token_sha256
                    && existing.admission == *admission
                {
                    return Ok(BashAdmissionIssue::ExactPendingReplay {
                        admission_id: existing_id,
                        raw_token: raw_token.to_owned(),
                    });
                }
                return Err(BashAdmissionError::DuplicateCorrelation);
            }
            if !same_effect_authority(&existing.admission, admission) {
                continue;
            }
            match state {
                BashAdmissionState::Pending
                | BashAdmissionState::Executing
                | BashAdmissionState::PartialOrUnknown => {
                    return Err(BashAdmissionError::EffectAuthorityConflict);
                }
                BashAdmissionState::PreEffectRejected | BashAdmissionState::ConfirmedNoEffect => {}
                BashAdmissionState::Fresh | BashAdmissionState::Replay
                    if admission.execution_kind
                        == BashAdmissionExecutionKind::ExactStoredReplay
                        && same_exact_intent(&existing.admission, admission) => {}
                BashAdmissionState::Fresh | BashAdmissionState::Replay => {
                    return Err(BashAdmissionError::EffectAuthorityConflict);
                }
            }
        }
        let stored = StoredBashAdmission {
            format_version: BASH_ADMISSION_FORMAT_VERSION,
            token_sha256,
            issued_at_unix_millis: self.now_unix_millis()?,
            expires_at_unix_millis: None,
            admission: admission.clone(),
        };
        let bytes = encode_stored_admission(&stored)?;
        if bytes.len() as u64 > MAX_BASH_ADMISSION_BYTES {
            return Err(BashAdmissionError::InvalidRecord("record exceeds bounded size"));
        }
        if bytes.windows(raw_token.len()).any(|window| window == raw_token.as_bytes()) {
            return Err(BashAdmissionError::PlaintextTokenWouldBePersisted);
        }
        let admission_id = Sha256Digest::of_payload(&bytes).to_string();
        if admission.protected_argv.iter().any(|argument| argument.contains(&admission_id)) {
            return Err(BashAdmissionError::InvalidField("protected_argv"));
        }
        for state in BashAdmissionState::ALL {
            if state == BashAdmissionState::Pending {
                continue;
            }
            if plain_state_file_exists(&self.state_path(&admission_id, state))? {
                return Err(BashAdmissionError::InvalidState("admission is no longer pending"));
            }
        }
        let pending = self.state_path(&admission_id, BashAdmissionState::Pending);
        match write_new_admission_file(&pending, &bytes) {
            Ok(()) => {
                sync_admission_directory(&self.admissions_directory)?;
                Ok(BashAdmissionIssue::Issued { admission_id, raw_token: raw_token.to_owned() })
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let existing = self
                    .load_state(&admission_id, BashAdmissionState::Pending)?
                    .ok_or(BashAdmissionError::InvalidState("pending admission disappeared"))?;
                let existing_bytes = encode_stored_admission(&existing)?;
                if existing_bytes != bytes {
                    return Err(BashAdmissionError::IntegrityMismatch);
                }
                Ok(BashAdmissionIssue::ExactPendingReplay {
                    admission_id,
                    raw_token: raw_token.to_owned(),
                })
            }
            Err(error) => Err(admission_io(error)),
        }
    }

    /// Loads one exact pending admission without exposing its token hash as execution authority.
    ///
    /// # Errors
    /// Returns a typed error for an invalid id, record drift, unsafe file mode, or I/O failure.
    pub fn load_pending(
        &self,
        admission_id: &str,
    ) -> Result<Option<BashAdmission>, BashAdmissionError> {
        validate_lower_hex_64("admission_id", admission_id)?;
        self.load_state(admission_id, BashAdmissionState::Pending)
            .map(|record| record.map(|record| record.admission))
    }

    /// Authenticates one pending admission without consuming it.
    ///
    /// This lets a protected executor validate and bound all input before the atomic
    /// `pending -> executing` transition immediately preceding the canonical effect.
    ///
    /// # Errors
    /// Returns a typed error for an invalid token, unavailable pending state, drift, or I/O
    /// failure.
    pub fn authenticate_pending(
        &self,
        admission_id: &str,
        raw_token: &str,
    ) -> Result<BashAdmission, BashAdmissionError> {
        Ok(self.authenticated_pending(admission_id, raw_token)?.admission)
    }

    /// Authenticates and terminally rejects one pending admission before any protected effect.
    ///
    /// # Errors
    /// Returns a typed error for an invalid token, unavailable pending state, drift, or I/O
    /// failure.
    pub fn reject_pending(
        &self,
        admission_id: &str,
        raw_token: &str,
    ) -> Result<BashAdmissionPostOutcome, BashAdmissionError> {
        validate_lower_hex_64("admission_id", admission_id)?;
        validate_lower_hex_64("raw_token", raw_token)?;
        let (record, already_rejected) =
            if let Some(record) = self.load_state(admission_id, BashAdmissionState::Pending)? {
                (record, false)
            } else if let Some(record) =
                self.load_state(admission_id, BashAdmissionState::PreEffectRejected)?
            {
                (record, true)
            } else {
                return Err(BashAdmissionError::InvalidState("pending admission is unavailable"));
            };
        if Sha256Digest::of_payload(raw_token.as_bytes()).to_string() != record.token_sha256 {
            return Err(BashAdmissionError::TokenMismatch);
        }
        if !already_rejected {
            self.transition(
                admission_id,
                BashAdmissionState::Pending,
                BashAdmissionState::PreEffectRejected,
            )?;
        }
        Ok(outcome_for_state(admission_id, record.admission, BashAdmissionState::PreEffectRejected))
    }

    /// Authenticates the raw token and atomically renames pending state to executing state.
    ///
    /// # Errors
    /// Returns a typed error for an invalid token, missing/duplicate state, drift, or I/O failure.
    pub fn begin_execution(
        &self,
        admission_id: &str,
        raw_token: &str,
    ) -> Result<BashAdmissionBegin, BashAdmissionError> {
        let record = self.authenticated_pending(admission_id, raw_token)?;
        self.transition(admission_id, BashAdmissionState::Pending, BashAdmissionState::Executing)?;
        Ok(BashAdmissionBegin::Begun {
            admission_id: admission_id.to_owned(),
            admission: record.admission,
        })
    }

    /// Atomically records a conclusive protected-executor result.
    ///
    /// # Errors
    /// Returns a typed error unless one exact executing record exists and remains intact.
    pub fn complete_execution(
        &self,
        admission_id: &str,
        completion: BashAdmissionCompletion,
    ) -> Result<BashAdmissionPostOutcome, BashAdmissionError> {
        validate_lower_hex_64("admission_id", admission_id)?;
        let record = self
            .load_state(admission_id, BashAdmissionState::Executing)?
            .ok_or(BashAdmissionError::InvalidState("executing admission is unavailable"))?;
        let state = if completion == record.admission.execution_kind {
            match completion {
                BashAdmissionCompletion::FreshExecution => BashAdmissionState::Fresh,
                BashAdmissionCompletion::ExactStoredReplay => BashAdmissionState::Replay,
            }
        } else {
            BashAdmissionState::PartialOrUnknown
        };
        self.transition(admission_id, BashAdmissionState::Executing, state)?;
        Ok(outcome_for_state(admission_id, record.admission, state))
    }

    /// Atomically preserves an executing admission as `PartialOrUnknownEffect`.
    ///
    /// # Errors
    /// Returns a typed error unless one exact executing record exists and remains intact.
    pub fn mark_indeterminate(
        &self,
        admission_id: &str,
    ) -> Result<BashAdmissionPostOutcome, BashAdmissionError> {
        validate_lower_hex_64("admission_id", admission_id)?;
        let record = self
            .load_state(admission_id, BashAdmissionState::Executing)?
            .ok_or(BashAdmissionError::InvalidState("executing admission is unavailable"))?;
        let state = BashAdmissionState::PartialOrUnknown;
        self.transition(admission_id, BashAdmissionState::Executing, state)?;
        Ok(outcome_for_state(admission_id, record.admission, state))
    }

    /// Terminates an executing admission only after its entire effect was proven absent.
    ///
    /// # Errors
    /// Returns an error unless the exact executing record exists and can be transitioned.
    pub fn mark_confirmed_no_effect(
        &self,
        admission_id: &str,
    ) -> Result<BashAdmissionPostOutcome, BashAdmissionError> {
        validate_lower_hex_64("admission_id", admission_id)?;
        let record = self
            .load_state(admission_id, BashAdmissionState::Executing)?
            .ok_or(BashAdmissionError::InvalidState("executing admission is unavailable"))?;
        let state = BashAdmissionState::ConfirmedNoEffect;
        self.transition(admission_id, BashAdmissionState::Executing, state)?;
        Ok(outcome_for_state(admission_id, record.admission, state))
    }

    /// Reports whether the exact current head has a judgment admission that forbids execution.
    ///
    /// # Errors
    /// Returns an error when the bound store cannot be validated or read.
    pub fn unresolved_submit_judgment(
        &self,
        head_order: u64,
        head_hash: &str,
    ) -> Result<bool, BashAdmissionError> {
        validate_lower_hex_64("head_hash", head_hash)?;
        let mut bytes = [0_u8; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&head_hash[index * 2..index * 2 + 2], 16)
                .map_err(|_| BashAdmissionError::InvalidField("head_hash"))?;
        }
        let digest = Sha256Digest::try_from_slice(&bytes)
            .map_err(|_| BashAdmissionError::InvalidField("head_hash"))?;
        self.unresolved_submit_judgment_at_heads(&[(head_order, digest)])
    }

    /// Checks all validated physical heads of one unchanged semantic judgment in one scan.
    ///
    /// # Errors
    /// Returns an error if the admission store is unsafe or unreadable.
    pub fn unresolved_submit_judgment_at_heads(
        &self,
        heads: &[(u64, Sha256Digest)],
    ) -> Result<bool, BashAdmissionError> {
        self.unresolved_submit_judgment_at_heads_except(heads, None)
    }

    /// Runner-only readback of the unresolved set, excluding its authenticated Pending ID.
    /// Executing and uncertain states are never excluded.
    ///
    /// # Errors
    /// Returns an error if the admission store is unsafe or unreadable.
    pub fn unresolved_submit_judgment_at_heads_except(
        &self,
        heads: &[(u64, Sha256Digest)],
        authenticated_pending_id: Option<&str>,
    ) -> Result<bool, BashAdmissionError> {
        Ok(self.unresolved_operations_at_heads_except(heads, authenticated_pending_id)?
            .iter().any(|(operation, _)| operation == "SubmitJudgment"))
    }

    /// Reads every protected operation at the validated heads of one semantic boundary.
    /// Only the runner's authenticated Pending admission is excluded; started effects remain.
    /// This read never changes an admission or turns an uncertain effect into retry authority.
    ///
    /// # Errors
    /// Rejects an invalid excluded ID, unsafe entry, corrupt record, or unreadable store.
    pub fn unresolved_operations_at_heads_except(
        &self, heads: &[(u64, Sha256Digest)], authenticated_pending_id: Option<&str>,
    ) -> Result<Vec<(String, UnresolvedBashExecution)>, BashAdmissionError> {
        use ody_domain::canonical_close::FailureExecutionState;
        let mut summary = Vec::new();
        for fact in self.unresolved_facts_at_heads_except(heads, authenticated_pending_id)? {
            let state = match fact.state { FailureExecutionState::Pending => UnresolvedBashExecution::Pending,
                FailureExecutionState::Executing => UnresolvedBashExecution::Executing,
                FailureExecutionState::Unknown => UnresolvedBashExecution::PartialOrUnknown };
            let item = (fact.operation, state);
            if !summary.contains(&item) { summary.push(item); }
        }
        Ok(summary)
    }

    /// Reads original admission identity and state once for current decisions and frozen failure evidence.
    /// # Errors
    /// Rejects unsafe/corrupt files or an invalid excluded pending identity.
    pub fn unresolved_facts_at_heads_except(
        &self,
        heads: &[(u64, Sha256Digest)],
        authenticated_pending_id: Option<&str>,
    ) -> Result<Vec<ody_domain::canonical_close::FailureAdmissionFact>, BashAdmissionError> {
        if let Some(id) = authenticated_pending_id {
            validate_lower_hex_64("admission_id", id)?;
        }
        match fs::symlink_metadata(&self.admissions_directory) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(admission_io(error)),
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return Err(BashAdmissionError::UnsafeStoreEntry);
            }
            Ok(metadata) => verify_private_directory(&metadata, &self.cycle_directory)?,
        }
        let heads = heads.iter().map(|(order, hash)| (*order, hash.to_string()))
            .collect::<std::collections::BTreeMap<_, _>>();
        let mut unresolved = Vec::new();
        for (id, state, record) in self.scan_records()? {
            if state == BashAdmissionState::Pending && authenticated_pending_id == Some(id.as_str())
            {
                continue;
            }
            let state = match state {
                BashAdmissionState::Pending => UnresolvedBashExecution::Pending,
                BashAdmissionState::Executing => UnresolvedBashExecution::Executing,
                BashAdmissionState::PartialOrUnknown => UnresolvedBashExecution::PartialOrUnknown,
                _ => continue,
            };
            if heads.get(&record.admission.snapshot_head_order())
                .is_some_and(|hash| hash == record.admission.snapshot_head_hash())
            {
                use ody_domain::canonical_close::{FailureAdmissionFact, FailureExecutionState};
                unresolved.push(FailureAdmissionFact {
                    admission_id: id, operation: record.admission.operation().to_owned(),
                    head_order: record.admission.snapshot_head_order(), head_hash: record.admission.snapshot_head_hash().to_owned(),
                    session_id: record.admission.runtime_session_id().to_owned(), turn_id: record.admission.runtime_turn_id().to_owned(),
                    tool_use_id: record.admission.tool_use_id().to_owned(),
                    state: match state { UnresolvedBashExecution::Pending => FailureExecutionState::Pending,
                        UnresolvedBashExecution::Executing => FailureExecutionState::Executing,
                        UnresolvedBashExecution::PartialOrUnknown => FailureExecutionState::Unknown },
                });
            }
        }
        Ok(unresolved)
    }

    /// Rejects only proven pending admissions from heads preceding a committed continuation.
    /// The caller must hold this store's cycle control lock and supply the validated transparent
    /// head set before that continuation, including prompts in the same turn. Admissions issued
    /// at or after the continuation and executing or uncertain effects are never changed here.
    ///
    /// # Errors
    /// Returns an error if the admission store is unsafe or a transition cannot be completed.
    pub fn reject_pending_superseded_by_continuation(
        &self,
        runtime_session_id: &str,
        heads: &[(u64, Sha256Digest)],
    ) -> Result<usize, BashAdmissionError> {
        validate_admission_text("runtime_session_id", runtime_session_id)?;
        match fs::symlink_metadata(&self.admissions_directory) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(admission_io(error)),
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return Err(BashAdmissionError::UnsafeStoreEntry);
            }
            Ok(metadata) => verify_private_directory(&metadata, &self.cycle_directory)?,
        }
        let mut rejected = 0;
        for (id, state, record) in self.scan_records()? {
            let admission = &record.admission;
            if state == BashAdmissionState::Pending
                && admission.runtime_session_id() == runtime_session_id
                && heads.iter().any(|(order, hash)| {
                    admission.snapshot_head_order() == *order
                        && admission.snapshot_head_hash() == hash.to_string()
                })
            {
                self.transition(
                    &id,
                    BashAdmissionState::Pending,
                    BashAdmissionState::PreEffectRejected,
                )?;
                rejected += 1;
            }
        }
        Ok(rejected)
    }

    /// Returns whether a prior conclusive terminal record authorizes this exact replay intent.
    ///
    /// Pending, executing, pre-effect-rejected, and partial/unknown records are never replay
    /// authority. The candidate's new tool-use id, protected argv template, and execution kind are
    /// deliberately excluded from the exact intent comparison.
    ///
    /// # Errors
    /// Returns a typed error for invalid candidate bindings or durable-store drift.
    pub fn has_conclusive_exact_intent(
        &self,
        candidate: &BashAdmission,
    ) -> Result<bool, BashAdmissionError> {
        Ok(self.load_conclusive_exact_intent(candidate)?.is_some())
    }

    /// Loads one canonical prior `fresh|replay` record matching the candidate's exact intent.
    ///
    /// # Errors
    /// Returns a typed error for invalid candidate bindings or durable-store drift.
    pub fn load_conclusive_exact_intent(
        &self,
        candidate: &BashAdmission,
    ) -> Result<Option<BashAdmissionPostOutcome>, BashAdmissionError> {
        self.validate_bound_admission(candidate)?;
        match fs::symlink_metadata(&self.admissions_directory) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return Err(BashAdmissionError::UnsafeStoreEntry);
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(admission_io(error)),
        }
        for (admission_id, state, record) in self.scan_records()? {
            if matches!(state, BashAdmissionState::Fresh | BashAdmissionState::Replay)
                && same_exact_intent(&record.admission, candidate)
                && (candidate.operation() != "RecordDelegationOmission"
                    || same_provider_correlation(&record.admission, candidate))
            {
                return Ok(Some(outcome_for_state(&admission_id, record.admission, state)));
            }
        }
        Ok(None)
    }

    /// Reconciles a rewritten protected-command Post using extracted transient credentials.
    ///
    /// The rewritten command may contain token plaintext and is therefore never persisted. The id
    /// selects one canonical record, the raw token authenticates its stored hash, and the
    /// caller-supplied stable argv template must match the immutable admission exactly. For Post
    /// correlation, the command is reconstructed transiently and substituted into the stored
    /// original tool input before the complete input object is compared.
    ///
    /// # Errors
    /// Returns a typed error for a non-Post observation, invalid/missing state, credential failure,
    /// identity or template mismatch, durable drift, or filesystem failure.
    pub fn reconcile_protected_post(
        &self,
        observation: BashToolObservation<'_>,
        admission_id: &str,
        raw_token: &str,
        protected_argv_template: &[String],
    ) -> Result<BashAdmissionPostOutcome, BashAdmissionError> {
        if observation.phase() != BashToolPhase::Post {
            return Err(BashAdmissionError::WrongHookPhase);
        }
        validate_lower_hex_64("admission_id", admission_id)?;
        validate_lower_hex_64("raw_token", raw_token)?;
        validate_argv("protected_argv", protected_argv_template)?;
        match fs::symlink_metadata(&self.admissions_directory) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return Err(BashAdmissionError::UnsafeStoreEntry);
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(BashAdmissionError::InvalidState("admission store is unavailable"));
            }
            Err(error) => return Err(admission_io(error)),
        }
        let (_, state, record) = self
            .scan_records()?
            .into_iter()
            .find(|(candidate_id, _, _)| candidate_id == admission_id)
            .ok_or(BashAdmissionError::InvalidState("admission id is unavailable"))?;
        let token_sha256 = Sha256Digest::of_payload(raw_token.as_bytes()).to_string();
        if token_sha256 != record.token_sha256 {
            return Err(BashAdmissionError::TokenMismatch);
        }
        if record.admission.runtime_session_id != observation.session_id()
            || record.admission.runtime_turn_id != observation.turn_id()
            || record.admission.tool_use_id != observation.tool_use_id()
        {
            return Err(BashAdmissionError::CorrelationMismatch);
        }
        if record.admission.protected_argv.as_slice() != protected_argv_template {
            return Err(BashAdmissionError::ProtectedArgvMismatch);
        }
        let expected_command = encode_admission_shell_command(
            &record.admission.materialize_protected_argv(admission_id, raw_token)?,
        );
        let mut expected_tool_input = record.admission.original_tool_input.clone();
        expected_tool_input
            .as_object_mut()
            .ok_or(BashAdmissionError::InvalidRecord("original tool input is not an object"))?
            .insert("command".to_owned(), Value::String(expected_command));
        if &expected_tool_input != observation.tool_input() {
            return Err(BashAdmissionError::CorrelationMismatch);
        }
        let terminal_state = match state {
            BashAdmissionState::Pending => BashAdmissionState::PreEffectRejected,
            BashAdmissionState::Executing => BashAdmissionState::PartialOrUnknown,
            terminal => terminal,
        };
        if terminal_state != state {
            self.transition(admission_id, state, terminal_state)?;
        }
        Ok(outcome_for_state(admission_id, record.admission, terminal_state))
    }

    /// Reconciles one exact Bash Post correlation against durable issue/execution state.
    ///
    /// A still-pending issue remains unchanged, and an already rejected issue is returned unchanged.
    /// Executing and completed states require the exact protected Post path.
    ///
    /// # Errors
    /// Returns a typed error for a non-Post observation, ambiguous identity, input drift, unsafe
    /// store entries, invalid state, or filesystem failure.
    pub fn reconcile_post(
        &self,
        observation: BashToolObservation<'_>,
    ) -> Result<Option<BashAdmissionPostOutcome>, BashAdmissionError> {
        if observation.phase() != BashToolPhase::Post {
            return Err(BashAdmissionError::WrongHookPhase);
        }
        match fs::symlink_metadata(&self.admissions_directory) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return Err(BashAdmissionError::UnsafeStoreEntry);
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(admission_io(error)),
        }
        let mut identity_match: Option<(String, BashAdmissionState, StoredBashAdmission)> = None;
        for (admission_id, state, record) in self.scan_records()? {
            let admission = &record.admission;
            if admission.runtime_session_id == observation.session_id()
                && admission.runtime_turn_id == observation.turn_id()
                && admission.tool_use_id == observation.tool_use_id()
            {
                if identity_match.is_some() {
                    return Err(BashAdmissionError::AmbiguousCorrelation);
                }
                identity_match = Some((admission_id, state, record));
            }
        }
        let Some((admission_id, state, record)) = identity_match else {
            return Ok(None);
        };
        if !matches!(state, BashAdmissionState::Pending | BashAdmissionState::PreEffectRejected) {
            return Err(BashAdmissionError::CorrelationMismatch);
        }
        if record.admission.command != observation.command()
            || &record.admission.original_tool_input != observation.tool_input()
        {
            return Err(BashAdmissionError::CorrelationMismatch);
        }
        if state == BashAdmissionState::Pending {
            return Ok(None);
        }
        Ok(Some(outcome_for_state(
            &admission_id,
            record.admission,
            BashAdmissionState::PreEffectRejected,
        )))
    }

    fn scan_records(
        &self,
    ) -> Result<Vec<(String, BashAdmissionState, StoredBashAdmission)>, BashAdmissionError> {
        let mut records = Vec::new();
        for entry in fs::read_dir(&self.admissions_directory).map_err(admission_io)? {
            if records.len() == MAX_BASH_ADMISSION_RECORDS {
                return Err(BashAdmissionError::InvalidRecord("store entry bound exceeded"));
            }
            let entry = entry.map_err(admission_io)?;
            let file_name = entry
                .file_name()
                .into_string()
                .map_err(|_| BashAdmissionError::UnexpectedStoreEntry)?;
            let (admission_id, state) = parse_admission_file_name(&file_name)
                .ok_or(BashAdmissionError::UnexpectedStoreEntry)?;
            if records.iter().any(|(existing_id, _, _)| existing_id == &admission_id) {
                return Err(BashAdmissionError::InvalidState(
                    "one admission has multiple durable states",
                ));
            }
            let record = self
                .load_state(&admission_id, state)?
                .ok_or(BashAdmissionError::InvalidState("listed admission disappeared"))?;
            records.push((admission_id, state, record));
        }
        records.sort_by(|left, right| left.0.cmp(&right.0));
        Ok(records)
    }

    fn authenticated_pending(
        &self,
        admission_id: &str,
        raw_token: &str,
    ) -> Result<StoredBashAdmission, BashAdmissionError> {
        validate_lower_hex_64("admission_id", admission_id)?;
        validate_lower_hex_64("raw_token", raw_token)?;
        let record = if let Some(record) =
            self.load_state(admission_id, BashAdmissionState::Pending)?
        {
            record
        } else if let Some(record) =
            self.load_state(admission_id, BashAdmissionState::PreEffectRejected)?
        {
            if Sha256Digest::of_payload(raw_token.as_bytes()).to_string() != record.token_sha256 {
                return Err(BashAdmissionError::TokenMismatch);
            }
            return Err(BashAdmissionError::InvalidState("PreEffectRejected"));
        } else {
            return Err(BashAdmissionError::InvalidState("pending admission is unavailable"));
        };
        if Sha256Digest::of_payload(raw_token.as_bytes()).to_string() != record.token_sha256 {
            return Err(BashAdmissionError::TokenMismatch);
        }
        Ok(record)
    }

    fn now_unix_millis(&self) -> Result<u64, BashAdmissionError> {
        if let Some(now) = self.now_unix_millis_override {
            return Ok(now);
        }
        let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).map_err(admission_io)?;
        u64::try_from(elapsed.as_millis())
            .map_err(|_| BashAdmissionError::Unavailable("system time exceeds u64".to_owned()))
    }

    fn validate_bound_admission(
        &self,
        admission: &BashAdmission,
    ) -> Result<(), BashAdmissionError> {
        admission.validate()?;
        if admission.canonical_bootstrap_root != self.canonical_bootstrap_root {
            return Err(BashAdmissionError::InvalidField("canonical_bootstrap_root"));
        }
        if admission.cycle_id != self.cycle_id {
            return Err(BashAdmissionError::InvalidField("cycle_id"));
        }
        if !admission.canonical_database_path.starts_with(&self.cycle_directory) {
            return Err(BashAdmissionError::InvalidField("canonical_database_path"));
        }
        Ok(())
    }

    fn ensure_admissions_directory(&self) -> Result<(), BashAdmissionError> {
        match fs::create_dir(&self.admissions_directory) {
            Ok(()) => {
                if let Err(error) = set_private_directory_mode(&self.admissions_directory)
                    .and_then(|()| sync_admission_directory(&self.cycle_directory))
                {
                    let _ = fs::remove_dir(&self.admissions_directory);
                    return Err(error);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(admission_io(error)),
        }
        let metadata = fs::symlink_metadata(&self.admissions_directory).map_err(admission_io)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(BashAdmissionError::UnsafeStoreEntry);
        }
        verify_private_directory(&metadata, &self.cycle_directory)
    }

    fn state_path(&self, admission_id: &str, state: BashAdmissionState) -> PathBuf {
        self.admissions_directory.join(format!("{admission_id}.{}", state.suffix()))
    }

    fn load_state(
        &self,
        admission_id: &str,
        state: BashAdmissionState,
    ) -> Result<Option<StoredBashAdmission>, BashAdmissionError> {
        let path = self.state_path(admission_id, state);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(admission_io(error)),
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(BashAdmissionError::UnsafeStoreEntry);
        }
        verify_private_file(&metadata, &self.admissions_directory)?;
        if metadata.len() > MAX_BASH_ADMISSION_BYTES {
            return Err(BashAdmissionError::InvalidRecord("record exceeds bounded size"));
        }
        let bytes = fs::read(&path).map_err(admission_io)?;
        let record: StoredBashAdmission = serde_json::from_slice(&bytes)
            .map_err(|_| BashAdmissionError::InvalidRecord("record is not exact JSON"))?;
        record.validate()?;
        self.validate_bound_admission(&record.admission)?;
        if encode_stored_admission(&record)? != bytes
            || Sha256Digest::of_payload(&bytes).to_string() != admission_id
        {
            return Err(BashAdmissionError::IntegrityMismatch);
        }
        Ok(Some(record))
    }

    fn transition(
        &self,
        admission_id: &str,
        from: BashAdmissionState,
        to: BashAdmissionState,
    ) -> Result<(), BashAdmissionError> {
        let source = self.state_path(admission_id, from);
        let destination = self.state_path(admission_id, to);
        match fs::symlink_metadata(&destination) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                return Err(BashAdmissionError::UnsafeStoreEntry);
            }
            Ok(_) => {
                return Err(BashAdmissionError::InvalidState("destination state already exists"));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(admission_io(error)),
        }
        match fs::symlink_metadata(&source) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                return Err(BashAdmissionError::UnsafeStoreEntry);
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(BashAdmissionError::InvalidState("source state is unavailable"));
            }
            Err(error) => return Err(admission_io(error)),
        }
        fs::rename(source, destination).map_err(admission_io)?;
        sync_admission_directory(&self.admissions_directory)
    }
}

const BASH_ADMISSION_FORMAT_VERSION: u32 = 2;
const MAX_BASH_ADMISSION_BYTES: u64 = 1024 * 1024;
const MAX_BASH_ADMISSION_RECORDS: usize = 4096;

struct BashAdmissionIssueReservation {
    path: PathBuf,
    cycle_directory: PathBuf,
}

impl BashAdmissionIssueReservation {
    fn acquire(
        cycle_directory: &Path,
        admission: &BashAdmission,
    ) -> Result<Self, BashAdmissionError> {
        let authority_sha256 = effect_authority_sha256(admission)?;
        let path =
            cycle_directory.join(format!("bash-admission-{authority_sha256}.issue-reservation"));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = match options.open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let metadata = fs::symlink_metadata(&path).map_err(admission_io)?;
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(BashAdmissionError::UnsafeStoreEntry);
                }
                verify_private_file(&metadata, cycle_directory)?;
                return Err(BashAdmissionError::Unavailable(
                    "the same Bash effect authority is already reserved".to_owned(),
                ));
            }
            Err(error) => return Err(admission_io(error)),
        };
        let result = (|| {
            #[cfg(unix)]
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            file.write_all(b"xavi:bash-admission-issue-reservation:v1\n")?;
            file.sync_all()
        })();
        if let Err(error) = result {
            drop(file);
            let _ = fs::remove_file(&path);
            return Err(admission_io(error));
        }
        sync_admission_directory(cycle_directory)?;
        Ok(Self { path, cycle_directory: cycle_directory.to_path_buf() })
    }
}

impl Drop for BashAdmissionIssueReservation {
    fn drop(&mut self) {
        if fs::remove_file(&self.path).is_ok() {
            let _ = File::open(&self.cycle_directory).and_then(|directory| directory.sync_all());
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredBashAdmission {
    format_version: u32,
    token_sha256: String,
    issued_at_unix_millis: u64,
    // Preserve the exact bytes of format-2 records issued before expiry was removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at_unix_millis: Option<u64>,
    admission: BashAdmission,
}

impl StoredBashAdmission {
    fn validate(&self) -> Result<(), BashAdmissionError> {
        if self.format_version != BASH_ADMISSION_FORMAT_VERSION {
            return Err(BashAdmissionError::InvalidRecord("unsupported format version"));
        }
        validate_lower_hex_64("token_sha256", &self.token_sha256)?;
        self.admission.validate()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BashAdmissionState {
    Pending,
    Executing,
    Fresh,
    Replay,
    PreEffectRejected,
    ConfirmedNoEffect,
    PartialOrUnknown,
}

impl BashAdmissionState {
    const ALL: [Self; 7] = [
        Self::Pending,
        Self::Executing,
        Self::Fresh,
        Self::Replay,
        Self::PreEffectRejected,
        Self::ConfirmedNoEffect,
        Self::PartialOrUnknown,
    ];

    const fn suffix(self) -> &'static str {
        match self {
            Self::Pending => "pending.json",
            Self::Executing => "executing.json",
            Self::Fresh => "fresh.json",
            Self::Replay => "replay.json",
            Self::PreEffectRejected => "pre-effect-rejected.json",
            Self::ConfirmedNoEffect => "confirmed-no-effect.json",
            Self::PartialOrUnknown => "partial-or-unknown.json",
        }
    }
}

/// Failure to validate, persist, authenticate, transition, or reconcile a Bash admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BashAdmissionError {
    /// A live control operation owns the OS lock; this is not a storage failure.
    ControlBusy,
    /// One required text, digest, argv, bound, or identifier field is invalid.
    InvalidField(&'static str),
    /// One path is not absolute, normalized, UTF-8, or canonical when it exists.
    InvalidPath(&'static str),
    /// The supplied observation is not the exact hook phase required by the operation.
    WrongHookPhase,
    /// The persisted record is malformed or outside the supported format.
    InvalidRecord(&'static str),
    /// Canonical bytes or their SHA-256 admission identity do not match.
    IntegrityMismatch,
    /// The supplied transient token does not authenticate the pending admission.
    TokenMismatch,
    /// The requested state transition is not available.
    InvalidState(&'static str),
    /// A symlink or non-file/non-directory entry crossed the store boundary.
    UnsafeStoreEntry,
    /// The store contains an entry outside the owned admission naming contract.
    UnexpectedStoreEntry,
    /// More than one durable record claims the same provider Post identity.
    AmbiguousCorrelation,
    /// One durable record already owns the same provider session/turn/tool-use identity.
    DuplicateCorrelation,
    /// A non-retryable state already owns the same cycle/head/operation effect authority.
    EffectAuthorityConflict,
    /// The Post command or original tool input differs from the issued Pre observation.
    CorrelationMismatch,
    /// Actual wrapper argv differs from the stable template plus transient credentials.
    ProtectedArgvMismatch,
    /// Serializing the record would persist the raw admission token.
    PlaintextTokenWouldBePersisted,
    /// A filesystem or JSON-encoding operation failed.
    Unavailable(String),
}

impl fmt::Display for BashAdmissionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ControlBusy => write!(formatter, "cycle control lock is busy"),
            Self::InvalidField(field) => write!(formatter, "유효하지 않은 Bash 실행 허가 필드: {field}"),
            Self::InvalidPath(field) => write!(formatter, "유효하지 않은 정규 경로: {field}"),
            Self::WrongHookPhase => write!(formatter, "잘못된 Bash 훅 단계"),
            Self::InvalidRecord(detail) => {
                write!(formatter, "유효하지 않은 Bash 실행 허가 기록: {detail}")
            }
            Self::IntegrityMismatch => write!(formatter, "Bash admission integrity mismatch"),
            Self::TokenMismatch => write!(formatter, "Bash admission token mismatch"),
            Self::InvalidState(detail) => {
                write!(formatter, "invalid Bash admission state: {detail}")
            }
            Self::UnsafeStoreEntry => write!(formatter, "unsafe Bash admission store entry"),
            Self::UnexpectedStoreEntry => {
                write!(formatter, "unexpected Bash admission store entry")
            }
            Self::AmbiguousCorrelation => write!(formatter, "ambiguous Bash Post correlation"),
            Self::DuplicateCorrelation => write!(formatter, "duplicate Bash admission correlation"),
            Self::EffectAuthorityConflict => {
                write!(formatter, "Bash effect authority is already owned")
            }
            Self::CorrelationMismatch => {
                write!(formatter, "Bash Post correlation content mismatch")
            }
            Self::ProtectedArgvMismatch => write!(formatter, "protected Bash argv mismatch"),
            Self::PlaintextTokenWouldBePersisted => {
                write!(formatter, "raw Bash admission token would be persisted")
            }
            Self::Unavailable(detail) => {
                write!(formatter, "Bash admission store unavailable: {detail}")
            }
        }
    }
}

impl std::error::Error for BashAdmissionError {}

fn encode_stored_admission(admission: &StoredBashAdmission) -> Result<Vec<u8>, BashAdmissionError> {
    serde_json::to_vec(admission)
        .map_err(|error| BashAdmissionError::Unavailable(error.to_string()))
}

fn outcome_for_state(
    admission_id: &str,
    admission: BashAdmission,
    state: BashAdmissionState,
) -> BashAdmissionPostOutcome {
    match state {
        BashAdmissionState::Fresh => BashAdmissionPostOutcome::FreshExecution {
            admission_id: admission_id.to_owned(),
            admission,
        },
        BashAdmissionState::Replay => BashAdmissionPostOutcome::ExactStoredReplay {
            admission_id: admission_id.to_owned(),
            admission,
        },
        BashAdmissionState::PreEffectRejected => BashAdmissionPostOutcome::PreEffectRejected {
            admission_id: admission_id.to_owned(),
            admission,
        },
        BashAdmissionState::ConfirmedNoEffect => BashAdmissionPostOutcome::ConfirmedNoEffect {
            admission_id: admission_id.to_owned(),
            admission,
        },
        BashAdmissionState::PartialOrUnknown => BashAdmissionPostOutcome::PartialOrUnknownEffect {
            admission_id: admission_id.to_owned(),
            admission,
        },
        BashAdmissionState::Pending | BashAdmissionState::Executing => {
            unreachable!("nonterminal admission state cannot be returned as a Post outcome")
        }
    }
}

fn same_provider_correlation(left: &BashAdmission, right: &BashAdmission) -> bool {
    left.runtime_session_id == right.runtime_session_id
        && left.runtime_turn_id == right.runtime_turn_id
        && left.tool_use_id == right.tool_use_id
}

fn effect_authority_sha256(admission: &BashAdmission) -> Result<String, BashAdmissionError> {
    let authority =
        (admission.snapshot_head_order(), admission.snapshot_head_hash(), admission.operation());
    let bytes = if admission.operation() == "RecordDelegationOmission" {
        serde_json::to_vec(&(
            authority,
            admission.runtime_session_id(),
            admission.runtime_turn_id(),
            admission.tool_use_id(),
        ))
    } else {
        serde_json::to_vec(&authority)
    }
    .map_err(|error| BashAdmissionError::Unavailable(error.to_string()))?;
    Ok(Sha256Digest::of_payload(&bytes).to_string())
}

fn same_effect_authority(left: &BashAdmission, right: &BashAdmission) -> bool {
    left.cycle_id == right.cycle_id
        && left.snapshot_head_order == right.snapshot_head_order
        && left.snapshot_head_hash == right.snapshot_head_hash
        && left.operation == right.operation
        && (left.operation != "RecordDelegationOmission" || same_provider_correlation(left, right))
}

fn encode_admission_shell_command(arguments: &[String]) -> String {
    arguments
        .iter()
        .map(|argument| format!("'{}'", argument.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ")
}

fn same_exact_intent(left: &BashAdmission, right: &BashAdmission) -> bool {
    left.installation_id == right.installation_id
        && left.association_sha256 == right.association_sha256
        && left.executable_sha256 == right.executable_sha256
        && left.canonical_bootstrap_root == right.canonical_bootstrap_root
        && left.canonical_executable_path == right.canonical_executable_path
        && left.canonical_project_root == right.canonical_project_root
        && left.canonical_database_path == right.canonical_database_path
        && left.cycle_id == right.cycle_id
        && left.runtime_session_id == right.runtime_session_id
        && left.runtime_turn_id == right.runtime_turn_id
        && left.snapshot_head_order == right.snapshot_head_order
        && left.snapshot_head_hash == right.snapshot_head_hash
        && left.operation == right.operation
        && left.command == right.command
        && left.original_tool_input == right.original_tool_input
        && left.original_argv == right.original_argv
        && left.stdin == right.stdin
}

fn parse_admission_file_name(value: &str) -> Option<(String, BashAdmissionState)> {
    for state in BashAdmissionState::ALL {
        let suffix = format!(".{}", state.suffix());
        if let Some(admission_id) = value.strip_suffix(&suffix)
            && is_lower_hex_64(admission_id)
        {
            return Some((admission_id.to_owned(), state));
        }
    }
    None
}

fn write_new_admission_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path)?;
    let result = (|| {
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        file.sync_all()
    })();
    if let Err(error) = result {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(())
}

fn sync_admission_directory(path: &Path) -> Result<(), BashAdmissionError> {
    File::open(path).and_then(|directory| directory.sync_all()).map_err(admission_io)
}

fn require_plain_directory(path: &Path) -> Result<(), BashAdmissionError> {
    let metadata = fs::symlink_metadata(path).map_err(admission_io)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(BashAdmissionError::UnsafeStoreEntry);
    }
    Ok(())
}

fn plain_state_file_exists(path: &Path) -> Result<bool, BashAdmissionError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(BashAdmissionError::UnsafeStoreEntry)
        }
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(admission_io(error)),
    }
}

fn set_private_directory_mode(path: &Path) -> Result<(), BashAdmissionError> {
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(admission_io)?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn verify_private_directory(
    metadata: &fs::Metadata,
    owner_reference: &Path,
) -> Result<(), BashAdmissionError> {
    #[cfg(unix)]
    {
        let owner = fs::symlink_metadata(owner_reference).map_err(admission_io)?;
        if metadata.permissions().mode() & 0o777 != 0o700 || metadata.uid() != owner.uid() {
            return Err(BashAdmissionError::UnsafeStoreEntry);
        }
    }
    #[cfg(not(unix))]
    let _ = (metadata, owner_reference);
    Ok(())
}

fn verify_private_file(
    metadata: &fs::Metadata,
    owner_reference: &Path,
) -> Result<(), BashAdmissionError> {
    #[cfg(unix)]
    {
        let owner = fs::symlink_metadata(owner_reference).map_err(admission_io)?;
        if metadata.permissions().mode() & 0o777 != 0o600 || metadata.uid() != owner.uid() {
            return Err(BashAdmissionError::UnsafeStoreEntry);
        }
    }
    #[cfg(not(unix))]
    let _ = (metadata, owner_reference);
    Ok(())
}

fn validate_admission_text(field: &'static str, value: &str) -> Result<(), BashAdmissionError> {
    if value.trim().is_empty() || value.contains('\0') {
        Err(BashAdmissionError::InvalidField(field))
    } else {
        Ok(())
    }
}

fn validate_lower_hex_64(field: &'static str, value: &str) -> Result<(), BashAdmissionError> {
    if is_lower_hex_64(value) { Ok(()) } else { Err(BashAdmissionError::InvalidField(field)) }
}

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn validate_cycle_id(value: &str) -> Result<(), BashAdmissionError> {
    validate_admission_text("cycle_id", value)?;
    if !value.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        || value == "."
        || value == ".."
    {
        return Err(BashAdmissionError::InvalidField("cycle_id"));
    }
    Ok(())
}

fn validate_canonical_path(field: &'static str, path: &Path) -> Result<(), BashAdmissionError> {
    if !path.is_absolute() || path.to_str().is_none() {
        return Err(BashAdmissionError::InvalidPath(field));
    }
    if path.components().any(|component| {
        matches!(component, Component::CurDir | Component::ParentDir | Component::Prefix(_))
    }) {
        return Err(BashAdmissionError::InvalidPath(field));
    }
    match fs::canonicalize(path) {
        Ok(canonical) if canonical != path => Err(BashAdmissionError::InvalidPath(field)),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(admission_io(error)),
    }
}

fn validate_argv(field: &'static str, argv: &[String]) -> Result<(), BashAdmissionError> {
    let Some(program) = argv.first() else {
        return Err(BashAdmissionError::InvalidField(field));
    };
    validate_admission_text(field, program)?;
    if argv.iter().any(|argument| argument.contains('\0')) {
        return Err(BashAdmissionError::InvalidField(field));
    }
    Ok(())
}

fn admission_io(error: impl fmt::Display) -> BashAdmissionError {
    BashAdmissionError::Unavailable(error.to_string())
}

#[derive(Debug, Deserialize)]
struct Discriminator {
    hook_event_name: String,
}

#[derive(Debug, Deserialize)]
struct SessionDto {
    session_id: String,
    source: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct UserPromptDto {
    session_id: String,
    turn_id: String,
    prompt: String,
    cwd: Option<String>,
    subagent: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct PreToolDto {
    session_id: String,
    turn_id: String,
    tool_name: String,
    tool_input: Value,
    tool_use_id: String,
}

#[derive(Debug, Deserialize)]
struct PermissionDto {
    session_id: String,
    turn_id: String,
    tool_name: String,
    tool_input: Value,
}

#[derive(Debug, Deserialize)]
struct PostToolDto {
    session_id: String,
    turn_id: String,
    tool_name: String,
    tool_input: Value,
    tool_response: Value,
    tool_use_id: String,
}

#[derive(Debug, Deserialize)]
struct SubagentDto {
    session_id: String,
    turn_id: String,
    agent_id: String,
    agent_type: String,
}

#[derive(Debug, Deserialize)]
struct SubagentStopDto {
    session_id: String,
    turn_id: String,
    agent_id: String,
    agent_type: String,
    stop_hook_active: bool,
    last_assistant_message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CompactDto {
    session_id: String,
    turn_id: String,
    trigger: String,
}

#[derive(Debug, Deserialize)]
struct StopDto {
    session_id: String,
    turn_id: String,
    stop_hook_active: bool,
    last_assistant_message: Option<String>,
}

fn parse_value<T: for<'de> Deserialize<'de>>(
    value: &Value,
    event: &'static str,
) -> Result<T, CodexHookParseError> {
    serde_json::from_value(value.clone())
        .map_err(|error| CodexHookParseError::MalformedEvent { event, detail: error.to_string() })
}

fn validate_turn(session_id: &str, turn_id: &str) -> Result<(), CodexHookParseError> {
    required_text("session_id", session_id)?;
    required_text("turn_id", turn_id)
}

fn required_text(field: &'static str, value: &str) -> Result<(), CodexHookParseError> {
    if value.trim().is_empty() || value.contains('\0') {
        Err(CodexHookParseError::InvalidField(field))
    } else {
        Ok(())
    }
}

fn validate_optional_text(
    field: &'static str,
    value: Option<&str>,
) -> Result<(), CodexHookParseError> {
    value.map_or(Ok(()), |value| required_text(field, value))
}

fn validate_object(field: &'static str, value: &Value) -> Result<(), CodexHookParseError> {
    if value.is_object() { Ok(()) } else { Err(CodexHookParseError::InvalidField(field)) }
}

fn validate_exact_bash_command(
    tool_name: &str,
    tool_input: &Value,
) -> Result<(), CodexHookParseError> {
    if tool_name != "Bash" {
        return Ok(());
    }
    exact_bash_command(tool_name, tool_input)
        .map(|_| ())
        .ok_or(CodexHookParseError::InvalidField("command"))
}

fn exact_bash_command<'a>(tool_name: &str, tool_input: &'a Value) -> Option<&'a str> {
    if tool_name != "Bash" {
        return None;
    }
    tool_input
        .get("command")
        .and_then(Value::as_str)
        .filter(|command| !command.trim().is_empty() && !command.contains('\0'))
}

fn permission_key<'a>(
    session_id: &'a str,
    turn_id: &'a str,
    tool_name: &'a str,
    tool_input: &'a Value,
) -> Result<(&'a str, &'a str, &'a str, &'a str), HookCorrelationError> {
    let command = tool_input
        .get("command")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or(HookCorrelationError::UnsupportedToolInput)?;
    Ok((session_id, turn_id, tool_name, command))
}

fn adapter_text(field: &'static str, value: &str) -> Result<(), CodexHookAdapterError> {
    if value.trim().is_empty() || value.contains('\0') {
        Err(CodexHookAdapterError::InvalidContext(field))
    } else {
        Ok(())
    }
}

fn response_text(value: &str) -> Result<(), CodexHookResponseError> {
    if value.trim().is_empty() || value.contains('\0') {
        Err(CodexHookResponseError::InvalidText)
    } else {
        Ok(())
    }
}

fn validate_updated_input(updated_input: &Value) -> Result<(), CodexHookResponseError> {
    let command = updated_input
        .as_object()
        .and_then(|object| object.get("command"))
        .and_then(Value::as_str)
        .ok_or(CodexHookResponseError::InvalidUpdatedInput)?;
    if command.trim().is_empty() || command.contains('\0') {
        return Err(CodexHookResponseError::InvalidUpdatedInput);
    }
    Ok(())
}

fn is_delegated_dispatch_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "Agent"
            | "spawn_agent"
            | "followup_task"
            | "collaboration.spawn_agent"
            | "collaboration.followup_task"
            | "collaboration_spawn_agent"
            | "collaboration_followup_task"
            | "collaborationspawn_agent"
            | "collaborationfollowup_task"
    )
}

fn hash_json_value(value: &Value) -> Sha256Digest {
    Sha256Digest::of_payload(value.to_string().as_bytes())
}
