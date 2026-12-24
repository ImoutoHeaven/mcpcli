use super::common::{MIN_POLL_INTERVAL_MS, StreamConfig, StreamMode, error_preview};
use crate::{
    budget::{ByteBudget, ByteLease, Leased},
    config::LoadedConfig,
    daemon,
    discovery::diagnostic_preview,
    ipc::{Failure, Operation, StreamFrameKind},
    mcp::{
        EventNotification, EventStreamHandle, EventStreamReceiver, McpConnection, PollEventsParams,
        StreamEventsParams,
    },
    runtime::{self, DaemonEventStream, Paths},
};
use anyhow::Result;
use serde_json::Value;
use std::{future::Future, pin::Pin, time::Duration};

#[derive(Debug)]
pub enum RawStreamEvent {
    Notification {
        method: String,
        params: Option<Value>,
    },
    Error(Failure),
    End,
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait EventStreamChannel: Send {
    fn next_item(&mut self) -> BoxFuture<'_, Result<Option<Leased<RawStreamEvent>>>>;
    fn close(self: Box<Self>) -> BoxFuture<'static, ()>;
}

pub trait EventTransport: Send {
    fn list_events(&mut self, budget: Duration) -> BoxFuture<'_, Result<Leased<Vec<Value>>>>;
    fn poll_events(
        &mut self,
        params: Leased<PollEventsParams>,
        budget: Duration,
    ) -> BoxFuture<'_, Result<Leased<Value>>>;
    fn open_stream(
        &mut self,
        params: Leased<StreamEventsParams>,
        budget: Duration,
    ) -> BoxFuture<'_, Result<Box<dyn EventStreamChannel>>>;
}

// --- Direct (oneshot) transport ---

struct DirectChannel {
    handle: EventStreamHandle,
    rx: EventStreamReceiver,
}

impl EventStreamChannel for DirectChannel {
    fn next_item(&mut self) -> BoxFuture<'_, Result<Option<Leased<RawStreamEvent>>>> {
        Box::pin(async move {
            match self.rx.recv().await {
                Some(leased) => {
                    let (EventNotification { method, params, .. }, lease) = leased.into_parts();
                    Ok(Some(Leased::new(
                        RawStreamEvent::Notification { method, params },
                        lease,
                    )))
                }
                None => Ok(None),
            }
        })
    }

    fn close(self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            let _ = self.handle.cancel().await;
        })
    }
}

pub struct DirectTransport {
    connection: McpConnection,
    server: Option<String>,
}

impl DirectTransport {
    pub fn new(connection: McpConnection) -> Self {
        Self {
            connection,
            server: None,
        }
    }

    pub fn with_server(connection: McpConnection, server: String) -> Self {
        Self {
            connection,
            server: Some(server),
        }
    }

    pub fn into_connection(self) -> McpConnection {
        self.connection
    }

    #[cfg(test)]
    pub(super) fn is_closed(&self) -> bool {
        self.connection.is_closed()
    }

    async fn check_connection(&self) -> Result<()> {
        if self.connection.is_closed() {
            return Err(self.request_error(self.connection.closed_error().await));
        }
        Ok(())
    }

    pub(super) fn request_error(&self, error: anyhow::Error) -> anyhow::Error {
        let mut failure = daemon::mcp_error_for_server(error, false, self.server.as_deref());
        if self.connection.is_closed() {
            failure.code = 6;
            failure.kind = "session_lost".into();
        }
        failure.into()
    }
}

impl EventTransport for DirectTransport {
    fn list_events(&mut self, budget: Duration) -> BoxFuture<'_, Result<Leased<Vec<Value>>>> {
        Box::pin(async move {
            self.check_connection().await?;
            let events = self
                .connection
                .list_events(budget)
                .await
                .map_err(|e| self.request_error(e))?;
            Ok(events)
        })
    }

    fn poll_events(
        &mut self,
        params: Leased<PollEventsParams>,
        budget: Duration,
    ) -> BoxFuture<'_, Result<Leased<Value>>> {
        Box::pin(async move {
            self.check_connection().await?;
            let (params, _params_lease) = params.into_parts();
            let polled = self
                .connection
                .poll_events(params, budget)
                .await
                .map_err(|e| self.request_error(e))?;
            Ok(polled)
        })
    }

    fn open_stream(
        &mut self,
        params: Leased<StreamEventsParams>,
        budget: Duration,
    ) -> BoxFuture<'_, Result<Box<dyn EventStreamChannel>>> {
        Box::pin(async move {
            self.check_connection().await?;
            let (params, _params_lease) = params.into_parts();
            let (handle, rx) = self
                .connection
                .open_event_stream(params, budget)
                .await
                .map_err(|e| self.request_error(e))?;
            Ok(Box::new(DirectChannel { handle, rx }) as Box<dyn EventStreamChannel>)
        })
    }
}

// --- Daemon IPC transport ---

struct DaemonChannel {
    stream: DaemonEventStream,
}

impl EventStreamChannel for DaemonChannel {
    fn next_item(&mut self) -> BoxFuture<'_, Result<Option<Leased<RawStreamEvent>>>> {
        Box::pin(async move {
            match self.stream.next_frame().await? {
                Some((StreamFrameKind::Notification { method, params }, lease)) => Ok(Some(
                    Leased::new(RawStreamEvent::Notification { method, params }, lease),
                )),
                Some((StreamFrameKind::Error { error }, lease)) => {
                    Ok(Some(Leased::new(RawStreamEvent::Error(error), lease)))
                }
                Some((StreamFrameKind::End, lease)) => {
                    Ok(Some(Leased::new(RawStreamEvent::End, lease)))
                }
                None => Ok(None),
            }
        })
    }

    fn close(self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            drop(self);
        })
    }
}

pub struct DaemonTransport {
    paths: Paths,
    loaded: LoadedConfig,
    server: String,
}

impl DaemonTransport {
    pub fn new(paths: Paths, loaded: LoadedConfig, server: String) -> Self {
        Self {
            paths,
            loaded,
            server,
        }
    }
}

impl EventTransport for DaemonTransport {
    fn list_events(&mut self, budget: Duration) -> BoxFuture<'_, Result<Leased<Vec<Value>>>> {
        Box::pin(async move {
            let req = self.paths.request(
                &self.loaded.digest,
                Operation::EventsList {
                    server: self.server.clone(),
                },
                budget,
            )?;
            let (resp, lease) = runtime::exchange(&self.paths, &req).await?;
            let mut result = resp.result.unwrap_or(Value::Null);
            let events = result
                .get_mut("events")
                .and_then(Value::as_array_mut)
                .map(std::mem::take)
                .unwrap_or_default();
            Ok(Leased::new(events, lease))
        })
    }

    fn poll_events(
        &mut self,
        params: Leased<PollEventsParams>,
        budget: Duration,
    ) -> BoxFuture<'_, Result<Leased<Value>>> {
        Box::pin(async move {
            let (params, params_lease) = params.into_parts();
            let req = self.paths.request(
                &self.loaded.digest,
                Operation::EventsPoll {
                    server: self.server.clone(),
                    event: params.name,
                    arguments: params.arguments,
                    cursor: params.cursor,
                    max_age_ms: params.max_age_ms,
                    max_events: params.max_events,
                },
                budget,
            )?;
            let req = Leased::new(req, params_lease);
            let (resp, lease) = runtime::exchange(&self.paths, &req).await?;
            let result = resp.result.unwrap_or(Value::Null);
            Ok(Leased::new(result, lease))
        })
    }

    fn open_stream(
        &mut self,
        params: Leased<StreamEventsParams>,
        budget: Duration,
    ) -> BoxFuture<'_, Result<Box<dyn EventStreamChannel>>> {
        Box::pin(async move {
            let (params, params_lease) = params.into_parts();
            let req = self.paths.request(
                &self.loaded.digest,
                Operation::EventsStream {
                    server: self.server.clone(),
                    event: params.name,
                    arguments: params.arguments,
                    cursor: params.cursor,
                    max_age_ms: params.max_age_ms,
                    heartbeat_ms: params.heartbeat_ms,
                },
                budget,
            )?;
            let req = Leased::new(req, params_lease);
            let stream = runtime::open_event_stream(&self.paths, &req).await?;
            Ok(Box::new(DaemonChannel { stream }) as Box<dyn EventStreamChannel>)
        })
    }
}

pub(super) fn request_params_lease(
    config: &StreamConfig,
    cursor: &Option<String>,
) -> Result<ByteLease> {
    let bytes = crate::json::serialized_len(&config.arguments)?
        .saturating_add(config.event.len())
        .saturating_add(config.server.len())
        .saturating_add(cursor.as_ref().map_or(0, String::len));
    ByteBudget::global().try_acquire(bytes).ok_or_else(|| {
        Failure::new(
            1,
            "memory_limit_exceeded",
            "event arguments exceed the active memory limit",
        )
        .into()
    })
}

pub(super) fn is_fatal_error(error: &anyhow::Error) -> bool {
    let Some(failure) = error.downcast_ref::<Failure>() else {
        return false;
    };
    if failure.kind == "mcp_protocol" && failure.rpc_error.is_none() {
        return true;
    }
    if matches!(
        failure.kind.as_str(),
        "unknown_server"
            | "invalid_event"
            | "invalid_arguments"
            | "daemon_mismatch"
            | "session_lost"
            | "stopping"
            | "stream_terminated"
            | "auth_required"
            | "insufficient_scope"
    ) {
        return true;
    }
    if let Some(rpc) = &failure.rpc_error
        && let Some(code) = rpc.get("code").and_then(Value::as_i64)
    {
        // -32601 MethodNotFound, -32602 InvalidParams, -32023 NotFound, -32024 Forbidden, -32026 Unsupported
        return matches!(code, -32601 | -32602 | -32023 | -32024 | -32026);
    }
    false
}

pub(super) fn is_unsupported_error(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<Failure>()
        .filter(|failure| failure.kind == "mcp_protocol")
        .and_then(|failure| failure.rpc_error.as_ref())
        .and_then(|rpc| rpc.get("code"))
        .and_then(Value::as_i64)
        == Some(-32026)
}

pub(super) fn select_auto_mode(events: &[Value], event_name: &str) -> Result<StreamMode> {
    for event in events {
        if event.get("name").and_then(Value::as_str) == Some(event_name)
            && let Some(modes) = event.get("delivery").and_then(Value::as_array)
        {
            let has_push = modes.iter().any(|m| m.as_str() == Some("push"));
            let has_poll = modes.iter().any(|m| m.as_str() == Some("poll"));
            if has_push {
                return Ok(StreamMode::Push);
            }
            if has_poll {
                return Ok(StreamMode::Poll);
            }
            if !modes.is_empty() {
                let mut declared = modes.iter().filter_map(Value::as_str);
                let message = if let Some(first) = declared.next() {
                    let names = diagnostic_preview(|out| {
                        out.write_str(first)?;
                        for mode in declared {
                            out.write_str(", ")?;
                            out.write_str(mode)?;
                        }
                        Ok(())
                    });
                    format!(
                        "event {event_name:?} does not support push or poll delivery (declared: {names})"
                    )
                } else {
                    format!("event {event_name:?} does not support push or poll delivery")
                };
                return Err(Failure::new(4, "mcp_protocol", message).into());
            }
        }
    }
    Ok(StreamMode::Push)
}

// The response owns the lease. A control frame has no payloads but can still carry a cursor.
pub(super) struct SourceUnit<'a> {
    pub(super) payloads: &'a [Value],
    pub(super) cursor: Option<&'a str>,
}

pub(super) struct PollBatch<'a> {
    pub(super) unit: SourceUnit<'a>,
    pub(super) truncated: bool,
    pub(super) wait: Option<Duration>,
}

pub(super) fn poll_batch(response: &Value) -> Result<PollBatch<'_>> {
    let events = response
        .get("events")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            Failure::new(
                4,
                "mcp_protocol",
                "events/poll response must contain an events array",
            )
        })?;
    let has_more = response.get("hasMore").and_then(Value::as_bool) == Some(true);
    let interval = response
        .get("nextPollMs")
        .and_then(Value::as_u64)
        .unwrap_or(MIN_POLL_INTERVAL_MS);
    Ok(PollBatch {
        unit: SourceUnit {
            payloads: events,
            cursor: response.get("cursor").and_then(Value::as_str),
        },
        truncated: response.get("truncated").and_then(Value::as_bool) == Some(true),
        wait: (!has_more).then_some(Duration::from_millis(interval)),
    })
}

pub(super) enum PushFrame<'a> {
    Active {
        unit: SourceUnit<'a>,
        heartbeat_ms: Option<u64>,
        truncated: bool,
    },
    Data(SourceUnit<'a>),
    Warning(String),
    Ignored,
}

pub(super) fn push_frame<'a>(method: &str, params: &'a Value) -> Result<PushFrame<'a>> {
    let cursor = params.get("cursor").and_then(Value::as_str);
    let error = params.get("error");
    let message = error.and_then(|e| e.get("message")).and_then(Value::as_str);
    Ok(match method {
        "notifications/events/active" => PushFrame::Active {
            unit: SourceUnit {
                payloads: &[],
                cursor,
            },
            heartbeat_ms: params.get("heartbeatMs").and_then(Value::as_u64),
            truncated: params.get("truncated").and_then(Value::as_bool) == Some(true),
        },
        "notifications/events/heartbeat" => PushFrame::Data(SourceUnit {
            payloads: &[],
            cursor,
        }),
        "notifications/events/event" => PushFrame::Data(SourceUnit {
            payloads: std::slice::from_ref(params),
            cursor,
        }),
        "notifications/events/error" => PushFrame::Warning(error_preview(
            message.unwrap_or("recoverable upstream event stream error"),
        )),
        "notifications/events/terminated" => {
            let msg = error_preview(message.unwrap_or("event stream terminated by server"));
            let detail = match error.and_then(|e| e.get("code")).and_then(Value::as_i64) {
                Some(c) => format!("event stream terminated ({c}): {msg}"),
                None => format!("event stream terminated: {msg}"),
            };
            return Err(Failure::new(4, "stream_terminated", detail).into());
        }
        _ => PushFrame::Ignored,
    })
}
