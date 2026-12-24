//! Capture verified raw JSON-RPC responses alongside dedicated byte leases.
use crate::budget::{ByteBudget, ByteLease, Leased};
use anyhow::Result;
use rmcp::{
    model::{
        ClientJsonRpcMessage, ClientNotification, ErrorCode, ErrorData, RequestId,
        ServerJsonRpcMessage, ServerNotification, ServerResult, TaskPayload,
    },
    service::ServiceError,
};
use serde::Deserialize;
use serde_json::Value;
use sse_stream::Sse;
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
};

use super::types::{
    FailureKind, IngressError, McpFailure, PREFERRED_PROTOCOL_VERSIONS, TransportTermination,
    failure, failure_with_outcome, should_ignore_notification,
};

pub const RESOURCE_READ_MAX_FRAME_BYTES: usize = 32 << 20;
pub const MAX_CURSOR_BYTES: usize = 64 * 1024;
// Normal JSON-RPC envelopes hold 2-6 containers and are already covered by wire_len.
const BASELINE_CONTAINER_BYTES: usize = 4096;
const BTREE_NODE_OVERHEAD: usize = 512;
const BTREE_ENTRY_BYTES: usize = std::mem::size_of::<String>() + std::mem::size_of::<Value>();

fn value_container_bytes(value: &Value) -> usize {
    match value {
        Value::Array(items) => items.iter().fold(
            items
                .capacity()
                .saturating_mul(std::mem::size_of::<Value>()),
            |acc, item| acc.saturating_add(value_container_bytes(item)),
        ),
        Value::Object(map) if !map.is_empty() => map.values().fold(
            BTREE_NODE_OVERHEAD.saturating_add(map.len().saturating_mul(BTREE_ENTRY_BYTES)),
            |acc, item| acc.saturating_add(value_container_bytes(item)),
        ),
        _ => 0,
    }
}

fn value_container_overhead(value: &Value) -> usize {
    value_container_bytes(value).saturating_sub(BASELINE_CONTAINER_BYTES)
}

fn cursor_limit_error(method: &str, id: &RequestId) -> ServerJsonRpcMessage {
    ServerJsonRpcMessage::error(
        ErrorData::new(
            ErrorCode::INVALID_REQUEST,
            format!("{method} nextCursor exceeds the {MAX_CURSOR_BYTES} byte limit"),
            None,
        ),
        Some(id.clone()),
    )
}

pub(super) enum ObserveOutcome {
    NotMatched,
    InvalidMessage(serde_json::Error, bool),
    Captured(Leased<Box<ServerJsonRpcMessage>>),
}

/// End local accounting only at the return into the official SDK transport API.
/// The SDK does not expose ownership hooks for its later queues or clones.
pub(super) fn into_sdk(message: Leased<Box<ServerJsonRpcMessage>>) -> ServerJsonRpcMessage {
    let (message, lease) = message.into_parts();
    let message = *message;
    drop(lease);
    message
}

#[derive(Clone, Default)]
pub(super) struct Ingress(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    capture_active: bool,
    entries: HashMap<RequestId, Entry>,
    completed_captures: VecDeque<RequestId>,
}

enum Entry {
    Capture {
        method: &'static str,
        response: Option<(anyhow::Result<Value>, ByteLease)>,
    },
    Passthrough,
}

impl Ingress {
    pub(super) fn track(&self, message: &ClientJsonRpcMessage) {
        match message {
            ClientJsonRpcMessage::Request(request) => {
                let mut state = self.0.lock().expect("response observation mutex");
                match request.request.method() {
                    m @ ("initialize"
                    | "server/discover"
                    | "tools/list"
                    | "tools/call"
                    | "skills/list"
                    | "skills/get"
                    | "resources/list"
                    | "resources/templates/list"
                    | "resources/read"
                    | "resources/directory/read"
                    | "tasks/get"
                    | "tasks/update"
                    | "tasks/cancel") => {
                        let method = match m {
                            "initialize" => "initialize",
                            "server/discover" => "server/discover",
                            "tools/list" => "tools/list",
                            "tools/call" => "tools/call",
                            "skills/list" => "skills/list",
                            "skills/get" => "skills/get",
                            "resources/list" => "resources/list",
                            "resources/templates/list" => "resources/templates/list",
                            "resources/read" => "resources/read",
                            "resources/directory/read" => "resources/directory/read",
                            "tasks/get" => "tasks/get",
                            "tasks/update" => "tasks/update",
                            _ => "tasks/cancel",
                        };
                        if state.capture_active {
                            state
                                .entries
                                .retain(|_, entry| matches!(entry, Entry::Passthrough));
                            state.completed_captures.clear();
                            state.entries.insert(
                                request.id.clone(),
                                Entry::Capture {
                                    method,
                                    response: None,
                                },
                            );
                        }
                    }
                    "events/list" | "events/poll" | "events/stream" => {
                        state.entries.insert(request.id.clone(), Entry::Passthrough);
                    }
                    _ => {}
                }
            }
            ClientJsonRpcMessage::Notification(notification) => {
                if let ClientNotification::CancelledNotification(cancelled) =
                    &notification.notification
                    && let Some(id) = &cancelled.params.request_id
                {
                    let mut state = self.0.lock().expect("response observation mutex");
                    if matches!(state.entries.get(id), Some(Entry::Passthrough)) {
                        state.entries.remove(id);
                    }
                }
            }
            _ => {}
        }
    }

    pub(super) fn untrack(&self, id: &RequestId) {
        let mut state = self.0.lock().expect("response observation mutex");
        if matches!(state.entries.get(id), Some(Entry::Passthrough)) {
            state.entries.remove(id);
        }
    }

    pub(super) fn capture(&self) -> Option<impl Drop + use<>> {
        struct Clear(Ingress);
        impl Drop for Clear {
            fn drop(&mut self) {
                let mut state = self.0.0.lock().expect("response observation mutex");
                state.capture_active = false;
                state
                    .entries
                    .retain(|_, entry| matches!(entry, Entry::Passthrough));
                state.completed_captures.clear();
            }
        }
        let mut state = self.0.lock().expect("response observation mutex");
        if state.capture_active {
            return None;
        }
        state.capture_active = true;
        Some(Clear(self.clone()))
    }

    pub(super) fn active_response_limit(&self, default_limit: usize) -> usize {
        let state = self.0.lock().expect("response observation mutex");
        let capped = state.entries.values().any(|entry| {
            matches!(
                entry,
                Entry::Capture {
                    method: "resources/read"
                        | "resources/list"
                        | "resources/templates/list"
                        | "resources/directory/read"
                        | "skills/list"
                        | "tools/list",
                    response: None,
                }
            )
        });
        if capped {
            default_limit.min(RESOURCE_READ_MAX_FRAME_BYTES)
        } else {
            default_limit
        }
    }

    #[cfg(test)]
    pub(super) fn observe_bytes(
        &self,
        bytes: &[u8],
        limit: usize,
        budget: &Arc<ByteBudget>,
        error_only: bool,
    ) -> Result<ObserveOutcome, IngressError> {
        let lease = budget
            .try_acquire(bytes.len())
            .ok_or(IngressError::MemoryExhausted)?;
        self.observe_owned(
            Leased::new(bytes.to_vec(), lease),
            limit,
            budget,
            error_only,
        )
    }

    pub(super) fn observe_owned(
        &self,
        raw: Leased<Vec<u8>>,
        limit: usize,
        budget: &Arc<ByteBudget>,
        error_only: bool,
    ) -> Result<ObserveOutcome, IngressError> {
        let wire_len = raw.len();
        let effective_limit = self.active_response_limit(limit);
        if wire_len > effective_limit {
            return Err(IngressError::FrameTooLarge {
                limit: effective_limit,
            });
        }
        let mut value_lease = budget
            .try_acquire(wire_len)
            .ok_or(IngressError::MemoryExhausted)?;
        let scratch = budget
            .try_acquire(crate::json::scratch_bytes(&raw))
            .ok_or(IngressError::MemoryExhausted)?;
        let response = match crate::json::parse(&raw) {
            Ok(value) => value,
            Err(error) => {
                let fallback = match serde_json::from_slice::<Value>(&raw) {
                    Ok(value) => value,
                    Err(error) => return Ok(ObserveOutcome::InvalidMessage(error, false)),
                };
                let correlated = (fallback.get("error").is_some()
                    || (!error_only && fallback.get("result").is_some()))
                    && {
                        let mut state = self.0.lock().expect("response observation mutex");
                        let matched_id = state.entries.iter().find_map(|(id, entry)| {
                            let awaiting = match entry {
                                Entry::Capture { response, .. } => response.is_none(),
                                Entry::Passthrough => true,
                            };
                            if !awaiting {
                                return None;
                            }
                            let id_matches = match id {
                                RequestId::Number(n) => {
                                    fallback.get("id").and_then(Value::as_i64) == Some(*n)
                                }
                                RequestId::String(s) => {
                                    fallback.get("id").and_then(Value::as_str) == Some(s.as_ref())
                                }
                            };
                            id_matches.then(|| id.clone())
                        });
                        if let Some(id) = matched_id {
                            if matches!(state.entries.get(&id), Some(Entry::Passthrough)) {
                                state.entries.remove(&id);
                            }
                            true
                        } else {
                            false
                        }
                    };
                if correlated {
                    return Err(IngressError::InvalidMetadata);
                }
                let ignore = ignore_notification(&fallback);
                return Ok(ObserveOutcome::InvalidMessage(
                    <serde_json::Error as serde::de::Error>::custom(error),
                    ignore,
                ));
            }
        };
        drop(scratch);
        drop(raw);
        if !value_lease.try_grow(value_container_overhead(&response)) {
            return Err(IngressError::MemoryExhausted);
        }
        let wire_was_response = response.get("error").is_none();
        let response = Leased::new(response, value_lease);
        // &Value yields borrowed strings to Serde's untagged/flatten buffers.
        // The official SDK may create temporary owned strings while converting
        // protocol IDs or validating subscription metadata. Reserve two additional
        // payload-sized copies for that synchronous conversion only.
        let _sdk_scratch = budget
            .try_acquire(wire_len.saturating_mul(2))
            .ok_or(IngressError::MemoryExhausted)?;
        let sdk_lease = budget
            .try_acquire(wire_len)
            .ok_or(IngressError::MemoryExhausted)?;
        let mut message = match ServerJsonRpcMessage::deserialize(&*response) {
            Ok(message) => message,
            Err(error) => {
                return Ok(ObserveOutcome::InvalidMessage(
                    error,
                    ignore_notification(&response),
                ));
            }
        };
        let id = match &mut message {
            ServerJsonRpcMessage::Request(_) if !error_only => {
                return Ok(ObserveOutcome::Captured(Leased::new(
                    Box::new(message),
                    sdk_lease,
                )));
            }
            ServerJsonRpcMessage::Notification(notif) if !error_only => {
                if let ServerNotification::TaskStatusNotification(n) = &mut notif.notification {
                    n.params.meta = None;
                    n.params.task.task.status_message = None;
                    clear_task_payload(&mut n.params.task.payload);
                }
                return Ok(ObserveOutcome::Captured(Leased::new(
                    Box::new(message),
                    sdk_lease,
                )));
            }
            ServerJsonRpcMessage::Response(response) if !error_only => &response.id,
            ServerJsonRpcMessage::Error(error) => {
                let Some(id) = error.id.as_ref() else {
                    return Ok(ObserveOutcome::NotMatched);
                };
                id
            }
            _ => return Ok(ObserveOutcome::NotMatched),
        };
        let request_id = id.clone();
        let pending_method = {
            let mut state = self.0.lock().expect("response observation mutex");
            match state.entries.get(&request_id) {
                Some(Entry::Passthrough) => {
                    state.entries.remove(&request_id);
                    drop(state);
                    drop(response);
                    return Ok(ObserveOutcome::Captured(Leased::new(
                        Box::new(message),
                        sdk_lease,
                    )));
                }
                Some(Entry::Capture {
                    method,
                    response: None,
                }) => *method,
                _ => return Ok(ObserveOutcome::NotMatched),
            }
        };
        match &mut message {
            ServerJsonRpcMessage::Response(response) => {
                match (pending_method, &mut response.result) {
                    ("tools/call", ServerResult::CallToolResult(result)) => {
                        result.content = Vec::new();
                        result.structured_content = None;
                        result.meta = None;
                    }
                    ("tools/call", ServerResult::CreateTaskResult(res)) => {
                        res.meta = None;
                        res.task.status_message = None;
                    }
                    ("tools/call", ServerResult::InputRequiredResult(_)) => {
                        message = ServerJsonRpcMessage::error(
                            ErrorData::new(
                                ErrorCode::INVALID_REQUEST,
                                "The tool requires unsupported interactive input; side effects may have occurred",
                                None,
                            ),
                            Some(response.id.clone()),
                        );
                    }
                    ("tasks/get", ServerResult::GetTaskResult(res)) => {
                        res.meta = None;
                        res.task.task.status_message = None;
                        clear_task_payload(&mut res.task.payload);
                    }
                    ("tasks/update" | "tasks/cancel", ServerResult::TaskAckResult(ack)) => {
                        ack.meta = None;
                    }
                    ("tasks/update" | "tasks/cancel", ServerResult::EmptyResult(_)) => {}
                    ("tasks/update" | "tasks/cancel", ServerResult::CustomResult(custom))
                        if custom.0.as_object().is_some_and(|obj| {
                            obj.get("resultType").is_none_or(|kind| kind == "complete")
                        }) =>
                    {
                        response.result = ServerResult::task_ack(());
                    }
                    // The SDK accepts an empty stub as an acknowledgement.
                    ("tasks/update" | "tasks/cancel", _) => {
                        message = ServerJsonRpcMessage::error(
                            ErrorData::new(
                                ErrorCode::INVALID_REQUEST,
                                "Invalid task acknowledgement response",
                                None,
                            ),
                            Some(response.id.clone()),
                        );
                    }
                    ("resources/read", ServerResult::ReadResourceResult(res)) => {
                        res.contents = Vec::new();
                        res.meta = None;
                    }
                    ("resources/read", ServerResult::InputRequiredResult(_)) => {
                        message = ServerJsonRpcMessage::error(
                            ErrorData::new(
                                ErrorCode::INVALID_REQUEST,
                                "The resource requires unsupported interactive input",
                                None,
                            ),
                            Some(response.id.clone()),
                        );
                    }
                    ("skills/list", ServerResult::ListSkillsResult(res)) => {
                        if res
                            .next_cursor
                            .as_deref()
                            .is_some_and(|c| c.len() > MAX_CURSOR_BYTES)
                        {
                            message = cursor_limit_error(pending_method, &response.id);
                        } else if let Err(err) = rmcp::model::validate_skills(&res.skills) {
                            message = ServerJsonRpcMessage::error(
                                ErrorData::new(
                                    ErrorCode::INVALID_REQUEST,
                                    format!("Invalid skills/list response: {err}"),
                                    None,
                                ),
                                Some(response.id.clone()),
                            );
                        } else {
                            if let Some(c) = &mut res.next_cursor {
                                c.shrink_to_fit();
                            }
                            res.skills = Vec::new();
                            res.meta = None;
                        }
                    }
                    ("skills/get", ServerResult::GetSkillResult(res)) => {
                        if let Err(err) = res.skill.validate() {
                            message = ServerJsonRpcMessage::error(
                                ErrorData::new(
                                    ErrorCode::INVALID_REQUEST,
                                    format!("Invalid skills/get response: {err}"),
                                    None,
                                ),
                                Some(response.id.clone()),
                            );
                        } else {
                            res.meta = None;
                        }
                    }
                    (
                        "resources/directory/read" | "resources/list",
                        ServerResult::ListResourcesResult(res),
                    ) => {
                        if res
                            .next_cursor
                            .as_deref()
                            .is_some_and(|c| c.len() > MAX_CURSOR_BYTES)
                        {
                            message = cursor_limit_error(pending_method, &response.id);
                        } else {
                            if let Some(c) = &mut res.next_cursor {
                                c.shrink_to_fit();
                            }
                            res.resources = Vec::new();
                            res.meta = None;
                        }
                    }
                    (
                        "resources/templates/list",
                        ServerResult::ListResourceTemplatesResult(res),
                    ) => {
                        if res
                            .next_cursor
                            .as_deref()
                            .is_some_and(|c| c.len() > MAX_CURSOR_BYTES)
                        {
                            message = cursor_limit_error(pending_method, &response.id);
                        } else {
                            if let Some(c) = &mut res.next_cursor {
                                c.shrink_to_fit();
                            }
                            res.resource_templates = Vec::new();
                            res.meta = None;
                        }
                    }
                    ("tools/list", ServerResult::ListToolsResult(res)) => {
                        if res
                            .next_cursor
                            .as_deref()
                            .is_some_and(|c| c.len() > MAX_CURSOR_BYTES)
                        {
                            message = cursor_limit_error(pending_method, &response.id);
                        } else {
                            if let Some(c) = &mut res.next_cursor {
                                c.shrink_to_fit();
                            }
                            res.meta = None;
                        }
                    }
                    ("initialize", ServerResult::InitializeResult(_))
                    | ("server/discover", ServerResult::DiscoverResult(_)) => {}
                    _ => response.result = ServerResult::empty(()),
                }
            }
            ServerJsonRpcMessage::Error(error) => {
                error.error.data = if error.error.code == ErrorCode::UNSUPPORTED_PROTOCOL_VERSION {
                    negotiation_data(error.error.data.take())
                } else {
                    None
                };
                if error.error.message.len() > 1024 {
                    let mut end = 1024;
                    while !error.error.message.is_char_boundary(end) {
                        end -= 1;
                    }
                    error.error.message = format!("{}…", &error.error.message[..end]).into();
                }
            }
            _ => unreachable!("only correlated responses reach capture"),
        }
        let mut state = self.0.lock().expect("response observation mutex");
        if let Some(Entry::Capture {
            method,
            response: slot,
        }) = state.entries.get_mut(&request_id)
            && *method == pending_method
            && slot.is_none()
        {
            if wire_was_response && matches!(message, ServerJsonRpcMessage::Error(_)) {
                state.entries.remove(&request_id);
                drop(state);
                drop(response);
            } else {
                let (response, value_lease) = response.into_parts();
                *slot = Some((Ok(response), value_lease));
                state.completed_captures.push_back(request_id);
            }
            return Ok(ObserveOutcome::Captured(Leased::new(
                Box::new(message),
                sdk_lease,
            )));
        }
        Ok(ObserveOutcome::NotMatched)
    }

    pub(super) fn observe_sse(
        &self,
        sse: &mut Sse,
        event_lease: &mut ByteLease,
        limit: usize,
        budget: &Arc<ByteBudget>,
    ) -> Result<(), IngressError> {
        if !matches!(sse.event.as_deref(), None | Some("") | Some("message")) {
            return Ok(());
        }
        // JSON-RPC messages are objects. The SDK ignores other SSE data events.
        if !sse
            .data
            .as_ref()
            .is_some_and(|data| data.trim_start().starts_with('{'))
        {
            return Ok(());
        }
        let data = sse.data.take().expect("checked data");
        let lease = event_lease
            .split(data.capacity())
            .expect("SSE data capacity is charged");
        let observed =
            self.observe_owned(Leased::new(data.into_bytes(), lease), limit, budget, false)?;
        if let ObserveOutcome::Captured(message) = observed {
            // The official SDK accepts raw SSE events. Encode the already
            // validated message while this application still owns its payload.
            // Matched call/error responses are small stubs; lossless data stays
            // in the capture. The SDK's subsequent parse/queue is outside this
            // local owner's lifetime.
            let (bytes, lease) = crate::json::encode_json_leased(&**message, limit, budget)
                .map_err(|_| IngressError::MemoryExhausted)?;
            sse.data = Some(String::from_utf8(bytes).expect("JSON is UTF-8"));
            event_lease.merge(lease);
        }
        Ok(())
    }

    pub(super) fn take(&self) -> Option<(&'static str, anyhow::Result<Value>, ByteLease)> {
        let mut state = self.0.lock().expect("response observation mutex");
        while let Some(id) = state.completed_captures.pop_front() {
            if let Some(Entry::Capture {
                method,
                response: Some((response, lease)),
            }) = state.entries.remove(&id)
            {
                return Some((method, response, lease));
            }
        }
        None
    }
}

fn clear_task_payload(payload: &mut TaskPayload) {
    match payload {
        TaskPayload::Completed { result } => *result = Default::default(),
        TaskPayload::Failed { error } => *error = Default::default(),
        TaskPayload::InputRequired { input_requests } => *input_requests = Default::default(),
        TaskPayload::Working | TaskPayload::Cancelled => {}
        _ => {}
    }
}

fn ignore_notification(value: &Value) -> bool {
    value
        .get("method")
        .and_then(Value::as_str)
        .is_some_and(|method| should_ignore_notification(value, method))
}

fn negotiation_data(data: Option<Value>) -> Option<Value> {
    let supported = data.as_ref()?.get("supported")?.as_array()?;
    if supported.iter().any(|version| !version.is_string()) {
        return None;
    }
    let versions = PREFERRED_PROTOCOL_VERSIONS
        .iter()
        .filter(|version| {
            supported
                .iter()
                .any(|value| value.as_str() == Some(version.as_str()))
        })
        .map(|version| Value::String(version.as_str().to_owned()))
        .collect();
    let mut projected = serde_json::Map::new();
    projected.insert("supported".into(), Value::Array(versions));
    Some(Value::Object(projected))
}

pub(super) fn observed_result(
    response: Option<(&'static str, Result<Value>, ByteLease)>,
    expected: Option<&str>,
    calling: bool,
) -> Result<(&'static str, Value, ByteLease)> {
    if let Some((method, response, lease)) = response {
        let mut owned = Leased::new(response, lease);
        if expected.map_or(
            matches!(method, "initialize" | "server/discover"),
            |expected| expected == method,
        ) && let Ok(response) = owned.value_mut()
            && let Some(result) = response.get_mut("result")
        {
            let result = result.take();
            let (envelope, lease) = owned.into_parts();
            drop(envelope);
            return Ok((method, result, lease));
        }
    }
    Err(failure_with_outcome(
        FailureKind::Protocol,
        "MCP response metadata could not be captured",
        calling,
    ))
}

pub(super) fn busy_capture() -> anyhow::Error {
    failure(
        FailureKind::Protocol,
        "MCP connection already has an operation in progress; request was not dispatched",
    )
}

pub(super) fn rpc_failure(
    code: i32,
    diagnostic: String,
    calling: bool,
    ingress: &Ingress,
) -> anyhow::Error {
    let (message, rpc_error, lease) = match ingress.take() {
        Some((_, Ok(mut response), lease)) if response.get("error").is_some() => (
            diagnostic,
            response.get_mut("error").map(Value::take).map(Arc::new),
            Some(Arc::new(lease)),
        ),
        Some((_, Err(_), _lease)) => (
            format!(
                "MCP error {code}: response rejected because its JSON cannot be represented losslessly"
            ),
            None,
            None,
        ),
        _ => (diagnostic, None, None),
    };
    let suffix = if calling {
        "; outcome unknown, the call was not retried"
    } else {
        ""
    };
    McpFailure {
        kind: FailureKind::Protocol,
        message: format!("{message}{suffix}"),
        outcome_unknown: calling,
        rpc_error,
        auth: None,
        stderr_tail: None,
        lease,
    }
    .into()
}

pub(super) fn service_failure(
    error: ServiceError,
    calling: bool,
    ingress: &Ingress,
    termination: &TransportTermination,
) -> anyhow::Error {
    let suffix = if calling {
        "; outcome unknown, the call was not retried"
    } else {
        ""
    };
    let fail = |kind, message| failure_with_outcome(kind, message, calling);
    match error {
        ServiceError::McpError(e) => rpc_failure(
            e.code.0,
            format!("MCP error {}: {}", e.code.0, e.message),
            calling,
            ingress,
        ),
        ServiceError::Timeout { .. } => fail(
            FailureKind::Timeout,
            format!("MCP request timed out{suffix}"),
        ),
        ServiceError::UnexpectedResponse => fail(
            FailureKind::Protocol,
            format!("MCP server returned an unexpected response{suffix}"),
        ),
        _ => termination.take_error(calling).unwrap_or_else(|| {
            fail(
                FailureKind::Transport,
                format!("MCP connection failed{suffix}"),
            )
        }),
    }
}

pub(super) struct UntrackOnDrop {
    ingress: Ingress,
    id: Option<rmcp::model::RequestId>,
}

impl UntrackOnDrop {
    pub(super) fn new(ingress: Ingress, id: rmcp::model::RequestId) -> Self {
        Self {
            ingress,
            id: Some(id),
        }
    }

    pub(super) fn disarm(&mut self) {
        self.id = None;
    }
}

impl Drop for UntrackOnDrop {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            self.ingress.untrack(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::sse::sse_retained_capacity;
    use super::*;

    fn request(id: u64, method: &str) -> ClientJsonRpcMessage {
        serde_json::from_value(serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": {"name": "demo"}
        }))
        .unwrap()
    }

    #[test]
    fn escaped_text_reserves_scratch_before_parse_and_releases_raw_before_sdk() {
        for text in ["x".repeat(64 << 10), "x".repeat(64 << 10) + "\n"] {
            let raw = serde_json::to_vec(&serde_json::json!({"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":text}]}})).unwrap();
            let len = raw.len();
            let scratch = crate::json::scratch_bytes(&raw);
            let peak = (raw.capacity() + len + scratch).max(4 * len);
            for fits in [false, true] {
                let budget = ByteBudget::new(peak - usize::from(!fits));
                let ingress = Ingress::default();
                let _capture = ingress.capture().unwrap();
                ingress.track(&request(2, "tools/call"));
                let lease = budget.try_acquire(raw.capacity()).unwrap();
                let mut owned = Vec::with_capacity(raw.capacity());
                owned.extend_from_slice(&raw);
                let observed =
                    ingress.observe_owned(Leased::new(owned, lease), 1 << 20, &budget, false);
                if fits {
                    assert!(matches!(observed, Ok(ObserveOutcome::Captured(_))));
                    assert_eq!(budget.used(), 2 * len);
                    drop(observed);
                    let (_, result, lease) = ingress.take().unwrap();
                    let result = result.unwrap();
                    assert_eq!(result["result"]["content"][0]["text"], text);
                    assert_eq!(budget.used(), len);
                    drop(result);
                    drop(lease);
                } else {
                    assert!(matches!(observed, Err(IngressError::MemoryExhausted)));
                }
                assert_eq!(budget.used(), 0);
            }
        }
    }

    #[test]
    fn ordinary_decimal_tail_zeros_reserve_float_workspace() {
        let source = br#"{"jsonrpc":"2.0","id":2,"result":{"content":[],"value":0.1000000000000000000000000000000000000000}}"#;
        let peak = (2 * source.len() + crate::json::scratch_bytes(source)).max(4 * source.len());
        assert!(peak > 2 * source.len());
        for fits in [false, true] {
            let budget = ByteBudget::new(peak - usize::from(!fits));
            let ingress = Ingress::default();
            let _capture = ingress.capture().unwrap();
            ingress.track(&request(2, "tools/call"));
            let lease = budget.try_acquire(source.len()).unwrap();
            let result =
                ingress.observe_owned(Leased::new(source.to_vec(), lease), 4096, &budget, false);
            if fits {
                assert!(matches!(result, Ok(ObserveOutcome::Captured(_))));
                drop(result);
                let (_, value, lease) = ingress.take().unwrap();
                let value = value.unwrap();
                assert_eq!(value["result"]["value"], serde_json::json!(0.1));
                drop(value);
                drop(lease);
            } else {
                assert!(matches!(result, Err(IngressError::MemoryExhausted)));
            }
            assert_eq!(budget.used(), 0);
        }
    }

    #[test]
    fn sdk_string_id_conversion_reserves_its_temporary_workspace() {
        for token in [false, true] {
            let id = "ordinary-".to_owned() + &"x".repeat(4096);
            let raw = if token {
                serde_json::to_vec(&serde_json::json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":id,"progress":1}})).unwrap()
            } else {
                serde_json::to_vec(
                    &serde_json::json!({"jsonrpc":"2.0","id":id,"method":"local/unsupported"}),
                )
                .unwrap()
            };
            let budget = ByteBudget::new((raw.capacity() + raw.len()).max(4 * raw.len()));
            let len = raw.len();
            let lease = budget.try_acquire(raw.capacity()).unwrap();
            let outcome = Ingress::default()
                .observe_owned(Leased::new(raw, lease), 1 << 20, &budget, false)
                .unwrap();
            assert!(matches!(&outcome, ObserveOutcome::Captured(_)));
            assert_eq!(budget.used(), len);
            drop(outcome);
            assert_eq!(budget.used(), 0);
        }
        for (raw, valid) in [
            ("1", true),
            ("1.0", true),
            ("1e2", true),
            ("-0.0", true),
            ("1.5", false),
            ("18446744073709551615", false),
            ("9007199254740992.0", false),
        ] {
            assert_eq!(
                serde_json::from_str::<RequestId>(raw).is_ok(),
                valid,
                "{raw}"
            );
        }
    }

    #[test]
    fn metadata_messages_stay_charged_in_the_application_queue() {
        for (method, result) in [
            (
                "initialize",
                serde_json::json!({
                    "protocolVersion":"2025-11-25", "capabilities":{},
                    "serverInfo":{"name":"sample","version":"1"}, "instructions":"ordinary"
                }),
            ),
            (
                "tools/list",
                serde_json::json!({
                    "tools":[{"name":"sample", "inputSchema":{"type":"object"}}],
                    "nextCursor":"next-page"
                }),
            ),
        ] {
            let raw = serde_json::to_vec(&serde_json::json!({
                "jsonrpc":"2.0", "id":12, "result":result
            }))
            .unwrap();
            let budget = ByteBudget::new(8 * raw.len());
            let ingress = Ingress::default();
            let capture = ingress.capture().unwrap();
            ingress.track(&request(12, method));
            let ObserveOutcome::Captured(message) =
                ingress.observe_bytes(&raw, 4096, &budget, false).unwrap()
            else {
                panic!("expected response")
            };
            assert_eq!(budget.used(), 2 * raw.len());
            drop(capture);
            assert_eq!(budget.used(), raw.len());
            let mut queue = std::collections::VecDeque::from([message]);
            let message = queue.pop_front().unwrap();
            drop(queue);
            assert!(matches!(&**message, ServerJsonRpcMessage::Response(_)));
            assert_eq!(budget.used(), raw.len());
            drop(message);
            assert_eq!(budget.used(), 0);
        }
    }

    #[test]
    fn error_stub_preserves_sdk_version_negotiation() {
        let preferred = super::PREFERRED_PROTOCOL_VERSIONS[0].as_str();
        for supported in [
            serde_json::json!([preferred, "unknown", preferred]),
            serde_json::json!(["unknown"]),
            serde_json::json!([preferred, 1]),
        ] {
            let budget = ByteBudget::new(1 << 20);
            let ingress = Ingress::default();
            let _capture = ingress.capture().unwrap();
            ingress.track(&request(12, "server/discover"));
            let raw = serde_json::to_vec(&serde_json::json!({
                "jsonrpc":"2.0", "id":12, "error": {
                    "code":-32022, "message":"retry", "data": {
                        "supported": supported, "extra":"x".repeat(64 << 10)
                    }
                }
            }))
            .unwrap();
            let ObserveOutcome::Captured(message) = ingress
                .observe_bytes(&raw, 1 << 20, &budget, false)
                .unwrap()
            else {
                panic!("expected captured version error")
            };
            let ServerJsonRpcMessage::Error(sdk_error) = &**message else {
                panic!("expected error")
            };
            let projected = &sdk_error.error.data;
            let original: Option<Vec<rmcp::model::ProtocolVersion>> =
                serde_json::from_value(supported.clone()).ok();
            let expected: Vec<_> = super::PREFERRED_PROTOCOL_VERSIONS
                .iter()
                .filter(|version| original.as_ref().is_some_and(|all| all.contains(version)))
                .map(|version| version.as_str())
                .collect();
            let actual: Vec<&str> = projected
                .as_ref()
                .and_then(|data| data.get("supported"))
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|value| value.as_str().unwrap())
                .collect();
            assert_eq!(actual, expected);
            assert!(serde_json::to_vec(&projected).unwrap().len() < 128);
            let (_, value, lease) = ingress.take().unwrap();
            let value = value.unwrap();
            assert_eq!(value["error"]["data"]["supported"], supported);
            assert_eq!(
                value["error"]["data"]["extra"].as_str().unwrap().len(),
                64 << 10
            );
            drop(value);
            drop(lease);
            drop(message);
            assert_eq!(budget.used(), 0);
        }
    }

    #[test]
    fn error_sse_stubs_sdk_copies_but_retains_lossless_error_and_lease() {
        let budget = ByteBudget::new(1 << 20);
        let ingress = Ingress::default();
        let _capture = ingress.capture().unwrap();
        ingress.track(&request(12, "tools/call"));
        let raw = serde_json::to_string(&serde_json::json!({
            "jsonrpc":"2.0", "id":12, "error": {
                "code":-32603, "message":"é".repeat(32 << 10),
                "data":{"text":"x".repeat(128 << 10)}, "extra":null
            }
        }))
        .unwrap();
        let value_bytes = raw.len();
        let mut lease = budget.try_acquire(raw.capacity()).unwrap();
        let mut event = Sse {
            data: Some(raw),
            ..Sse::default()
        };
        ingress
            .observe_sse(&mut event, &mut lease, 1 << 20, &budget)
            .unwrap();
        let sdk: ServerJsonRpcMessage =
            serde_json::from_str(event.data.as_deref().unwrap()).unwrap();
        let ServerJsonRpcMessage::Error(sdk) = sdk else {
            panic!("expected error")
        };
        assert!(sdk.error.data.is_none());
        assert!(sdk.error.message.len() <= 1027);
        assert_eq!(lease.bytes(), sse_retained_capacity(&event));
        assert_eq!(budget.used(), value_bytes + lease.bytes());
        let (_, value, value_lease) = ingress.take().unwrap();
        let value = value.unwrap();
        assert_eq!(value["error"]["message"].as_str().unwrap().len(), 64 << 10);
        assert_eq!(
            value["error"]["data"]["text"].as_str().unwrap().len(),
            128 << 10
        );
        assert_eq!(value["error"].get("extra"), Some(&Value::Null));
        drop(value);
        drop(value_lease);
        drop(event);
        drop(lease);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn charges_overlap_window_stubs_tool_call_and_rejects_lossy_metadata() {
        let budget = ByteBudget::new(1024);
        let ingress = Ingress::default();
        {
            let _capture = ingress.capture().unwrap();
            ingress.track(&request(2, "tools/call"));
            let line = br#"{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"payload"}],"structuredContent":{"big":"data"},"_meta":{"m":1},"unknown":null}}"#;
            let raw_lease = budget.try_acquire(line.len()).unwrap();
            let outcome = ingress
                .observe_bytes(line, 1024, &budget, false)
                .expect("application decode workspace fits");
            // The external raw bytes, local typed message and lossless capture
            // remain independently charged.
            assert_eq!(budget.used(), line.len() * 3);
            drop(raw_lease);
            assert_eq!(budget.used(), line.len() * 2);

            let ObserveOutcome::Captured(boxed) = outcome else {
                panic!("expected captured response");
            };
            let ServerJsonRpcMessage::Response(stub) = &**boxed else {
                panic!("expected captured response");
            };
            let ServerResult::CallToolResult(call_stub) = &stub.result else {
                panic!("expected CallToolResult stub");
            };
            assert!(call_stub.content.is_empty());
            assert!(call_stub.structured_content.is_none());
            assert!(call_stub.meta.is_none());

            let (method, response, handed) = ingress.take().unwrap();
            assert_eq!(method, "tools/call");
            let response = response.unwrap();
            assert_eq!(response["result"].get("unknown"), Some(&Value::Null));
            assert_eq!(response["result"]["content"][0]["text"], "payload");
            drop(response);
            drop(handed);
            drop(boxed);
            assert_eq!(budget.used(), 0);
        }
        {
            // Overlap exhaustion fails cleanly without leaking when budget < 2 * line.len().
            let tight = ByteBudget::new(100);
            let _capture = ingress.capture().unwrap();
            ingress.track(&request(7, "tools/list"));
            let line = br#"{"jsonrpc":"2.0","id":7,"result":{"tools":[],"pad":"0123456789"}}"#;
            let raw_lease = tight.try_acquire(line.len()).unwrap();
            assert!(ingress.observe_bytes(line, 1024, &tight, false).is_err());
            assert_eq!(tight.used(), line.len());
            drop(raw_lease);
            assert_eq!(tight.used(), 0);
        }
        {
            let _capture = ingress.capture().unwrap();
            ingress.track(&request(2, "tools/list"));
            let lossy = br#"{"jsonrpc":"2.0","id":2,"result":{"tools":[],"x":1,"x":2}}"#;
            let raw_lease = budget.try_acquire(lossy.len()).unwrap();
            assert!(matches!(
                ingress.observe_bytes(lossy, 1024, &budget, false),
                Err(IngressError::InvalidMetadata)
            ));
            drop(raw_lease);
            assert!(ingress.take().is_none());
            assert_eq!(budget.used(), 0);
        }
        ingress.track(&request(3, "tools/list"));
        let line = br#"{"jsonrpc":"2.0","id":3,"result":{"tools":[]}}"#;
        let raw_lease = budget.try_acquire(line.len()).unwrap();
        assert!(matches!(
            ingress.observe_bytes(line, 1024, &budget, false),
            Ok(ObserveOutcome::NotMatched)
        ));
        assert!(ingress.take().is_none());
        drop(raw_lease);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn concurrent_events_passthrough_does_not_block_or_get_swallowed_by_tools_call() {
        let budget = ByteBudget::new(1 << 20);
        let ingress = Ingress::default();
        let capture = ingress.capture().unwrap();

        let tool_req = request(10, "tools/call");
        let events_list_req: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "events/list",
            "params": {}
        }))
        .unwrap();
        let events_poll_req: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!({
            "jsonrpc": "2.0",
            "id": "poll-1",
            "method": "events/poll",
            "params": {"name": "task.exited"}
        }))
        .unwrap();
        let events_stream_req: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "events/stream",
            "params": {"name": "task.exited"}
        }))
        .unwrap();

        ingress.track(&tool_req);
        ingress.track(&events_list_req);
        ingress.track(&events_poll_req);
        ingress.track(&events_stream_req);

        // events/list response passes straight through unstubbed while tools/call is still in flight.
        let list_raw = br#"{"jsonrpc":"2.0","id":11,"result":{"resultType":"complete","events":[{"name":"task.exited"}]}}"#;
        let ObserveOutcome::Captured(list_msg) = ingress
            .observe_bytes(list_raw, 4096, &budget, false)
            .unwrap()
        else {
            panic!("expected passthrough events/list response");
        };
        assert_eq!(budget.used(), list_raw.len());
        let ServerJsonRpcMessage::Response(list_resp) = &**list_msg else {
            panic!("expected response");
        };
        let ServerResult::CustomResult(list_custom) = &list_resp.result else {
            panic!("expected CustomResult");
        };
        assert_eq!(list_custom.0["events"][0]["name"], "task.exited");
        drop(list_msg);
        assert_eq!(budget.used(), 0);

        // tools/call response is still captured and stubbed normally.
        let tool_raw =
            br#"{"jsonrpc":"2.0","id":10,"result":{"content":[{"type":"text","text":"ok"}]}}"#;
        let ObserveOutcome::Captured(tool_msg) = ingress
            .observe_bytes(tool_raw, 4096, &budget, false)
            .unwrap()
        else {
            panic!("expected captured tools/call response");
        };
        let (method, captured, lease) = ingress.take().unwrap();
        assert_eq!(method, "tools/call");
        assert_eq!(captured.unwrap()["result"]["content"][0]["text"], "ok");
        drop(lease);
        drop(tool_msg);

        // Dropping capture guard must NOT drop still-pending passthrough events/* entries.
        drop(capture);
        let poll_raw = br#"{"jsonrpc":"2.0","id":"poll-1","result":{"resultType":"complete","events":[],"cursor":"1:0"}}"#;
        let ObserveOutcome::Captured(poll_msg) = ingress
            .observe_bytes(poll_raw, 4096, &budget, false)
            .unwrap()
        else {
            panic!("expected passthrough events/poll response after capture drop");
        };
        drop(poll_msg);

        // CancelledNotification untracks a passthrough events/stream entry.
        let cancel: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {"requestId": 12}
        }))
        .unwrap();
        ingress.track(&cancel);
        let stream_raw = br#"{"jsonrpc":"2.0","id":12,"result":{"resultType":"complete"}}"#;
        assert!(matches!(
            ingress
                .observe_bytes(stream_raw, 4096, &budget, false)
                .unwrap(),
            ObserveOutcome::NotMatched
        ));

        // notifications/events/* must never be silently ignored.
        let notif = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/events/event",
            "params": {"eventId": "e1"}
        });
        assert!(!ignore_notification(&notif));
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn subsequent_capture_replaces_prior_capture_while_preserving_passthrough() {
        let budget = ByteBudget::new(64 * 1024);
        let ingress = Ingress::default();
        let _capture = ingress.capture().expect("capture guard");

        // Register a concurrent passthrough request alongside handshake captures.
        let events_poll_req: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "events/poll",
            "params": {"name": "task.exited"}
        }))
        .unwrap();
        ingress.track(&events_poll_req);

        // First capture (server/discover) completes with an error response.
        let discover_req: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover",
            "params": {}
        }))
        .unwrap();
        ingress.track(&discover_req);
        let err_raw =
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"unsupported"}}"#;
        let ObserveOutcome::Captured(err_msg) =
            ingress.observe_bytes(err_raw, 4096, &budget, true).unwrap()
        else {
            panic!("expected captured discover error");
        };
        drop(err_msg);

        // Second capture (initialize) replaces the prior completed capture, keeping passthrough.
        let init_req: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "mcpcli", "version": "0.4.0"}
            }
        }))
        .unwrap();
        ingress.track(&init_req);
        let ok_raw = br#"{"jsonrpc":"2.0","id":2,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"srv","version":"1.0"}}}"#;
        let ObserveOutcome::Captured(ok_msg) =
            ingress.observe_bytes(ok_raw, 4096, &budget, false).unwrap()
        else {
            panic!("expected captured initialize result");
        };
        drop(ok_msg);

        // take() must return the latest initialize result, not the stale discover error.
        let (method, captured, lease) = ingress.take().expect("captured initialize");
        assert_eq!(method, "initialize");
        let val = captured.unwrap();
        assert_eq!(val["result"]["protocolVersion"], "2025-11-25");
        drop(lease);

        // Concurrent passthrough events/poll entry survived the capture replacement.
        let poll_raw = br#"{"jsonrpc":"2.0","id":99,"result":{"resultType":"complete","events":[],"cursor":"1:0"}}"#;
        let ObserveOutcome::Captured(poll_msg) = ingress
            .observe_bytes(poll_raw, 4096, &budget, false)
            .unwrap()
        else {
            panic!("expected passthrough events/poll response");
        };
        drop(poll_msg);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn resources_read_enforces_32mib_limit_before_allocating_leases() {
        let ingress = Ingress::default();
        let _capture = ingress.capture().unwrap();
        let read_req: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "resources/read",
            "params": {"uri": "skill://demo/SKILL.md"}
        }))
        .unwrap();
        ingress.track(&read_req);
        assert_eq!(
            ingress.active_response_limit(512 << 20),
            RESOURCE_READ_MAX_FRAME_BYTES
        );
        // Tight budget smaller than 4x wire_len must still fail with FrameTooLarge, not MemoryExhausted.
        let tiny_budget = ByteBudget::new(1024);
        let raw_lease = tiny_budget.try_acquire(128).unwrap();
        let err = ingress
            .observe_owned(
                Leased::new(vec![b'x'; 128], raw_lease),
                64,
                &tiny_budget,
                false,
            )
            .err()
            .expect("expected FrameTooLarge");
        assert!(matches!(err, IngressError::FrameTooLarge { limit: 64 }));
        assert_eq!(tiny_budget.used(), 0);

        // InputRequiredResult on resources/read is rewritten to INVALID_REQUEST error frame.
        let budget = ByteBudget::new(1 << 20);
        let input_req = br#"{"jsonrpc":"2.0","id":7,"result":{"resultType":"input_required","inputRequests":{"k":{"method":"roots/list"}},"requestState":"st"}}"#;
        let ObserveOutcome::Captured(msg) = ingress
            .observe_bytes(input_req, 1 << 20, &budget, false)
            .unwrap()
        else {
            panic!("expected captured error rewrite");
        };
        let ServerJsonRpcMessage::Error(rpc_err) = &**msg else {
            panic!("expected error frame");
        };
        assert_eq!(rpc_err.error.code, ErrorCode::INVALID_REQUEST);
        drop(msg);
        let _ = ingress.take();
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn skills_list_and_get_validate_before_clearing_sdk_copy() {
        let budget = ByteBudget::new(1 << 20);
        let ingress = Ingress::default();
        let _capture = ingress.capture().unwrap();

        // Invalid skills/list (skill name mismatch) must become INVALID_REQUEST before clear().
        let list_req: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "skills/list",
            "params": {}
        }))
        .unwrap();
        ingress.track(&list_req);
        let bad_list = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "skills": [{
                    "uri": "skill://demo/SKILL.md",
                    "frontmatter": {"name": "wrong", "description": "d"},
                    "resources": "dynamic"
                }]
            }
        }))
        .unwrap();
        let ObserveOutcome::Captured(msg) = ingress
            .observe_bytes(&bad_list, 1 << 20, &budget, false)
            .unwrap()
        else {
            panic!("expected error rewrite");
        };
        let ServerJsonRpcMessage::Error(err) = &**msg else {
            panic!("expected INVALID_REQUEST error");
        };
        assert_eq!(err.error.code, ErrorCode::INVALID_REQUEST);
        drop(msg);
        let _ = ingress.take();

        // Valid skills/list passes validation, clears SDK skills vec, and retains lossless capture.
        let list_req2: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "skills/list",
            "params": {}
        }))
        .unwrap();
        ingress.track(&list_req2);
        let good_list = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "skills": [{
                    "uri": "skill://demo/SKILL.md",
                    "frontmatter": {"name": "demo", "description": "d"},
                    "resources": "dynamic"
                }],
                "_meta": {"trace": "x"}
            }
        }))
        .unwrap();
        let ObserveOutcome::Captured(msg) = ingress
            .observe_bytes(&good_list, 1 << 20, &budget, false)
            .unwrap()
        else {
            panic!("expected captured list");
        };
        let ServerJsonRpcMessage::Response(resp) = &**msg else {
            panic!("expected response");
        };
        let ServerResult::ListSkillsResult(res) = &resp.result else {
            panic!("expected ListSkillsResult");
        };
        assert!(res.skills.is_empty());
        assert!(res.meta.is_none());
        let (method, val, lease) = ingress.take().unwrap();
        assert_eq!(method, "skills/list");
        assert_eq!(
            val.unwrap()["result"]["skills"][0]["uri"],
            "skill://demo/SKILL.md"
        );
        drop(lease);
        drop(msg);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn tasks_ack_custom_result_and_status_payload_stubbing() {
        let budget = ByteBudget::new(1 << 20);
        let ingress = Ingress::default();
        let _capture = ingress.capture().unwrap();

        // tasks/cancel with vendor extension field falls into CustomResult -> rewritten to task_ack.
        let cancel_req: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tasks/cancel",
            "params": {"taskId": "t-1"}
        }))
        .unwrap();
        ingress.track(&cancel_req);
        let vendor_ack =
            br#"{"jsonrpc":"2.0","id":3,"result":{"resultType":"complete","vendorNote":"ok"}}"#;
        let ObserveOutcome::Captured(msg) = ingress
            .observe_bytes(vendor_ack, 1 << 20, &budget, false)
            .unwrap()
        else {
            panic!("expected captured ack");
        };
        let ServerJsonRpcMessage::Response(resp) = &**msg else {
            panic!("expected response");
        };
        assert!(matches!(resp.result, ServerResult::TaskAckResult(_)));
        drop(msg);
        let _ = ingress.take();

        // Reject both unknown discriminators and a tool result marked "complete".
        let upd_req: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tasks/update",
            "params": {"taskId": "t-1", "inputResponses": {"k": true}}
        }))
        .unwrap();
        for bad_ack in [
            br#"{"jsonrpc":"2.0","id":4,"result":{"resultType":"other","vendorNote":"no"}}"#
                .as_slice(),
            br#"{"jsonrpc":"2.0","id":4,"result":{"resultType":"complete","content":[]}}"#,
        ] {
            ingress.track(&upd_req);
            let ObserveOutcome::Captured(msg) = ingress
                .observe_bytes(bad_ack, 1 << 20, &budget, false)
                .unwrap()
            else {
                panic!("expected captured error");
            };
            let ServerJsonRpcMessage::Error(err) = &**msg else {
                panic!("expected error frame");
            };
            assert_eq!(err.error.code, ErrorCode::INVALID_REQUEST);
            drop(msg);
            assert!(ingress.take().is_none());
            assert_eq!(budget.used(), 0);
        }

        // tasks/get stubs status_message and payload.result while preserving lossless capture.
        let get_req: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tasks/get",
            "params": {"taskId": "t-1"}
        }))
        .unwrap();
        ingress.track(&get_req);
        let get_raw = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 5,
            "result": {
                "resultType": "complete",
                "taskId": "t-1",
                "status": "completed",
                "statusMessage": "big status text",
                "createdAt": "2026-01-01T00:00:00Z",
                "lastUpdatedAt": "2026-01-01T00:00:01Z",
                "ttlMs": 60000,
                "result": {"content": [{"type": "text", "text": "hello"}]}
            }
        }))
        .unwrap();
        let ObserveOutcome::Captured(msg) = ingress
            .observe_bytes(&get_raw, 1 << 20, &budget, false)
            .unwrap()
        else {
            panic!("expected captured get_task");
        };
        let ServerJsonRpcMessage::Response(resp) = &**msg else {
            panic!("expected response");
        };
        let ServerResult::GetTaskResult(res) = &resp.result else {
            panic!("expected GetTaskResult");
        };
        assert!(res.task.task.status_message.is_none());
        let TaskPayload::Completed { result } = &res.task.payload else {
            panic!("expected completed payload");
        };
        assert!(result.is_empty());
        let (_, val, lease) = ingress.take().unwrap();
        assert_eq!(
            val.unwrap()["result"]["result"]["content"][0]["text"],
            "hello"
        );
        drop(lease);
        drop(msg);

        // notifications/tasks stubs status_message and payload.
        let notif_raw = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/tasks",
            "params": {
                "taskId": "t-1",
                "status": "completed",
                "statusMessage": "huge",
                "createdAt": "2026-01-01T00:00:00Z",
                "lastUpdatedAt": "2026-01-01T00:00:01Z",
                "ttlMs": 60000,
                "result": {"content": [{"type": "text", "text": "payload"}]}
            }
        }))
        .unwrap();
        let ObserveOutcome::Captured(msg) = ingress
            .observe_bytes(&notif_raw, 1 << 20, &budget, false)
            .unwrap()
        else {
            panic!("expected captured notification");
        };
        let ServerJsonRpcMessage::Notification(notif) = &**msg else {
            panic!("expected notification");
        };
        let ServerNotification::TaskStatusNotification(n) = &notif.notification else {
            panic!("expected TaskStatusNotification");
        };
        assert!(n.params.task.task.status_message.is_none());
        let TaskPayload::Completed { result } = &n.params.task.payload else {
            panic!("expected completed payload");
        };
        assert!(result.is_empty());
        drop(msg);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn resources_list_and_templates_clear_sdk_items_while_preserving_cursor() {
        let budget = ByteBudget::new(1 << 20);
        let ingress = Ingress::default();
        let _capture = ingress.capture().unwrap();

        let list_req: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "resources/list",
            "params": {}
        }))
        .unwrap();
        ingress.track(&list_req);
        let list_raw = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 21,
            "result": {
                "resources": [{"uri": "file:///a.txt", "name": "a"}],
                "nextCursor": "cur-2",
                "_meta": {"extra": "drop-me"}
            }
        }))
        .unwrap();
        let ObserveOutcome::Captured(msg) = ingress
            .observe_bytes(&list_raw, 1 << 20, &budget, false)
            .unwrap()
        else {
            panic!("expected captured resources/list");
        };
        let ServerJsonRpcMessage::Response(resp) = &**msg else {
            panic!("expected response");
        };
        let ServerResult::ListResourcesResult(res) = &resp.result else {
            panic!("expected ListResourcesResult");
        };
        assert!(res.resources.is_empty());
        assert!(res.meta.is_none());
        assert_eq!(res.next_cursor.as_deref(), Some("cur-2"));
        let (method, val, lease) = ingress.take().unwrap();
        assert_eq!(method, "resources/list");
        let val = val.unwrap();
        assert_eq!(val["result"]["resources"][0]["uri"], "file:///a.txt");
        assert_eq!(val["result"]["_meta"]["extra"], "drop-me");
        drop(val);
        drop(lease);
        drop(msg);

        let tmpl_req: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "resources/templates/list",
            "params": {}
        }))
        .unwrap();
        ingress.track(&tmpl_req);
        let tmpl_raw = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 22,
            "result": {
                "resourceTemplates": [{"uriTemplate": "file:///{path}", "name": "files"}],
                "nextCursor": "tcur-2",
                "_meta": {"extra": "drop-me"}
            }
        }))
        .unwrap();
        let ObserveOutcome::Captured(msg) = ingress
            .observe_bytes(&tmpl_raw, 1 << 20, &budget, false)
            .unwrap()
        else {
            panic!("expected captured resources/templates/list");
        };
        let ServerJsonRpcMessage::Response(resp) = &**msg else {
            panic!("expected response");
        };
        let ServerResult::ListResourceTemplatesResult(res) = &resp.result else {
            panic!("expected ListResourceTemplatesResult");
        };
        assert!(res.resource_templates.is_empty());
        assert!(res.meta.is_none());
        assert_eq!(res.next_cursor.as_deref(), Some("tcur-2"));
        let (method, val, lease) = ingress.take().unwrap();
        assert_eq!(method, "resources/templates/list");
        let val = val.unwrap();
        assert_eq!(
            val["result"]["resourceTemplates"][0]["uriTemplate"],
            "file:///{path}"
        );
        drop(val);
        drop(lease);
        drop(msg);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn list_methods_enforce_32mib_frame_cap_zero_sdk_vec_capacity_and_cursor_limit() {
        let over = vec![b' '; RESOURCE_READ_MAX_FRAME_BYTES + 1];
        for (id, method, params) in [
            (31, "resources/list", serde_json::json!({})),
            (32, "resources/templates/list", serde_json::json!({})),
            (
                33,
                "resources/directory/read",
                serde_json::json!({"uri": "skill://demo"}),
            ),
            (34, "skills/list", serde_json::json!({})),
            (35, "tools/list", serde_json::json!({})),
        ] {
            let ingress = Ingress::default();
            let _capture = ingress.capture().unwrap();
            let req: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": params
            }))
            .unwrap();
            ingress.track(&req);
            assert_eq!(
                ingress.active_response_limit(512 << 20),
                RESOURCE_READ_MAX_FRAME_BYTES,
                "{method}"
            );
            let frame_budget = ByteBudget::new(over.len());
            let over_lease = frame_budget.try_acquire(over.len()).unwrap();
            let err = ingress
                .observe_owned(
                    Leased::new(over.clone(), over_lease),
                    512 << 20,
                    &frame_budget,
                    false,
                )
                .err()
                .unwrap();
            assert!(
                matches!(
                    err,
                    IngressError::FrameTooLarge {
                        limit: RESOURCE_READ_MAX_FRAME_BYTES
                    }
                ),
                "{method}: {err:?}"
            );
            assert_eq!(frame_budget.used(), 0);
        }

        // Verify SDK Vec backing capacity is dropped to 0 (not retained via .clear())
        // and nextCursor is bounded by MAX_CURSOR_BYTES.
        let budget = ByteBudget::new(4 << 20);
        let ingress = Ingress::default();
        let _capture = ingress.capture().unwrap();

        let ok_cursor = "c".repeat(MAX_CURSOR_BYTES);
        let bad_cursor = "c".repeat(MAX_CURSOR_BYTES + 1);

        for (id, method, params, ok_result, bad_result) in [
            (
                41,
                "resources/read",
                serde_json::json!({"uri": "file:///a.txt"}),
                serde_json::json!({"contents": [{"uri": "file:///a.txt", "text": "hi"}]}),
                None,
            ),
            (
                42,
                "resources/list",
                serde_json::json!({}),
                serde_json::json!({
                    "resources": [{"uri": "file:///a.txt", "name": "a"}],
                    "nextCursor": ok_cursor
                }),
                Some(serde_json::json!({
                    "resources": [{"uri": "file:///a.txt", "name": "a"}],
                    "nextCursor": bad_cursor
                })),
            ),
            (
                43,
                "resources/directory/read",
                serde_json::json!({"uri": "skill://demo"}),
                serde_json::json!({
                    "resources": [{"uri": "skill://demo/a.md", "name": "a"}],
                    "nextCursor": ok_cursor
                }),
                Some(serde_json::json!({
                    "resources": [],
                    "nextCursor": bad_cursor
                })),
            ),
            (
                44,
                "resources/templates/list",
                serde_json::json!({}),
                serde_json::json!({
                    "resourceTemplates": [{"uriTemplate": "file:///{p}", "name": "p"}],
                    "nextCursor": ok_cursor
                }),
                Some(serde_json::json!({
                    "resourceTemplates": [],
                    "nextCursor": bad_cursor
                })),
            ),
            (
                45,
                "skills/list",
                serde_json::json!({}),
                serde_json::json!({
                    "skills": [{
                        "uri": "skill://demo/SKILL.md",
                        "frontmatter": {"name": "demo", "description": "d"},
                        "resources": "dynamic"
                    }],
                    "nextCursor": ok_cursor
                }),
                Some(serde_json::json!({
                    "skills": [],
                    "nextCursor": bad_cursor
                })),
            ),
            (
                46,
                "tools/list",
                serde_json::json!({}),
                serde_json::json!({
                    "tools": [{"name": "echo", "inputSchema": {"type": "object"}}],
                    "nextCursor": ok_cursor
                }),
                Some(serde_json::json!({
                    "tools": [],
                    "nextCursor": bad_cursor
                })),
            ),
        ] {
            let req: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!({
                "jsonrpc": "2.0", "id": id, "method": method, "params": params
            }))
            .unwrap();
            ingress.track(&req);
            let raw = serde_json::to_vec(&serde_json::json!({
                "jsonrpc": "2.0", "id": id, "result": ok_result
            }))
            .unwrap();
            let ObserveOutcome::Captured(msg) = ingress
                .observe_bytes(&raw, 4 << 20, &budget, false)
                .unwrap()
            else {
                panic!("expected captured {method}");
            };
            let ServerJsonRpcMessage::Response(resp) = &**msg else {
                panic!("expected Response for {method}");
            };
            match &resp.result {
                ServerResult::ReadResourceResult(r) => assert_eq!(r.contents.capacity(), 0),
                ServerResult::ListResourcesResult(r) => assert_eq!(r.resources.capacity(), 0),
                ServerResult::ListResourceTemplatesResult(r) => {
                    assert_eq!(r.resource_templates.capacity(), 0);
                }
                ServerResult::ListSkillsResult(r) => assert_eq!(r.skills.capacity(), 0),
                ServerResult::ListToolsResult(r) => assert_eq!(r.tools.len(), 1),
                other => panic!("unexpected result for {method}: {other:?}"),
            }
            drop(msg);
            let (_, val, lease) = ingress.take().unwrap();
            drop(val);
            drop(lease);
            assert_eq!(budget.used(), 0);

            if let Some(bad) = bad_result {
                let req_bad: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!({
                    "jsonrpc": "2.0", "id": id + 100, "method": method, "params": params
                }))
                .unwrap();
                ingress.track(&req_bad);
                let bad_raw = serde_json::to_vec(&serde_json::json!({
                    "jsonrpc": "2.0", "id": id + 100, "result": bad
                }))
                .unwrap();
                let ObserveOutcome::Captured(err_msg) = ingress
                    .observe_bytes(&bad_raw, 4 << 20, &budget, false)
                    .unwrap()
                else {
                    panic!("expected error rewrite for oversized cursor on {method}");
                };
                let ServerJsonRpcMessage::Error(rpc_err) = &**err_msg else {
                    panic!("expected Error for oversized cursor on {method}");
                };
                assert_eq!(rpc_err.error.code, ErrorCode::INVALID_REQUEST);
                assert!(rpc_err.error.message.contains("nextCursor"));
                assert!(ingress.take().is_none());
                drop(err_msg);
                assert_eq!(budget.used(), 0);
            }
        }
    }

    #[test]
    fn dense_json_containers_charge_structural_heap_and_reject_budget_amplification() {
        let items: Vec<Value> = (0..512)
            .map(|_| serde_json::json!({"uri": "a", "text": ""}))
            .collect();
        let raw = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 9,
            "result": {"contents": items}
        }))
        .unwrap();
        // Wire bytes are ~10.8 KiB (4x wire ~43 KiB), while 512 BTreeMap objects + Vec<Value>
        // occupy >300 KiB on the heap; a 128 KiB budget must reject with MemoryExhausted.
        assert!(4 * raw.len() < 64 * 1024);
        let tight = ByteBudget::new(128 * 1024);
        let ingress = Ingress::default();
        let _capture = ingress.capture().unwrap();
        ingress.track(&request(9, "resources/read"));
        assert!(matches!(
            ingress.observe_bytes(&raw, 1 << 20, &tight, false),
            Err(IngressError::MemoryExhausted)
        ));
        assert_eq!(tight.used(), 0);

        // With sufficient budget covering the structural container overhead, capture succeeds
        // and retains the amplified lease until dropped.
        let ample = ByteBudget::new(2 << 20);
        ingress.track(&request(9, "resources/read"));
        let ObserveOutcome::Captured(msg) =
            ingress.observe_bytes(&raw, 1 << 20, &ample, false).unwrap()
        else {
            panic!("expected captured dense response under ample budget");
        };
        drop(msg);
        let (_, val, lease) = ingress.take().unwrap();
        assert!(lease.bytes() > 128 * 1024);
        assert_eq!(ample.used(), lease.bytes());
        drop(val);
        drop(lease);
        assert_eq!(ample.used(), 0);
    }
}
