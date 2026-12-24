//! Foreground `mcpcli events stream` engine: push/poll auto-selection, dead-stream
//! reconnect, cursor persistence, and at-least-once callback delivery.
use crate::{
    budget::{ByteBudget, ByteLease, Leased},
    config::LoadedConfig,
    daemon,
    discovery::safe_text,
    events_exec::{CallbackExecutor, CursorStore, ExecMode},
    ipc::{Failure, Operation, StreamFrameKind},
    mcp::{
        EventNotification, EventStreamHandle, EventStreamReceiver, McpConnection, PollEventsParams,
        StreamEventsParams,
    },
    runtime::{self, DaemonEventStream, Paths},
};
use anyhow::Result;
use serde_json::{Map, Value};
use std::{
    collections::hash_map::RandomState,
    future::Future,
    hash::{BuildHasher, Hasher},
    io::{self, Write},
    pin::Pin,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    time::{Instant, sleep, timeout},
};
use tokio_util::sync::CancellationToken;

pub const ACTIVE_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_HEARTBEAT_MS: u64 = 30_000;
pub const MIN_POLL_INTERVAL_MS: u64 = 1_000;
pub const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
pub const MAX_BACKOFF: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamMode {
    Auto,
    Push,
    Poll,
}

#[derive(Clone, Debug)]
pub struct StreamConfig {
    pub server: String,
    pub event: String,
    pub arguments: Option<Map<String, Value>>,
    pub mode: StreamMode,
    pub initial_cursor: Option<String>,
    pub cursor_file: Option<CursorStore>,
    pub max_age_ms: Option<u64>,
    pub heartbeat_ms: Option<u64>,
    pub once: bool,
    pub deadline: Option<Instant>,
    pub callback_argv: Option<Vec<String>>,
    pub exec_mode: ExecMode,
    pub exec_timeout: Duration,
}

#[derive(Clone, Copy, Debug)]
pub struct StreamTimings {
    pub handshake_timeout: Duration,
    pub min_poll_interval: Duration,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for StreamTimings {
    fn default() -> Self {
        Self {
            handshake_timeout: ACTIVE_HANDSHAKE_TIMEOUT,
            min_poll_interval: Duration::from_millis(MIN_POLL_INTERVAL_MS),
            initial_backoff: INITIAL_BACKOFF,
            max_backoff: MAX_BACKOFF,
        }
    }
}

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

    async fn check_connection(&self) -> Result<()> {
        if self.connection.is_closed() {
            return Err(self.request_error(self.connection.closed_error().await));
        }
        Ok(())
    }

    fn request_error(&self, error: anyhow::Error) -> anyhow::Error {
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

// --- Core stream runner ---

fn request_params_lease(config: &StreamConfig, cursor: &Option<String>) -> Result<ByteLease> {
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

fn jittered_duration(base: Duration) -> Duration {
    let base_ms = base.as_millis() as u64;
    if base_ms == 0 {
        return Duration::ZERO;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u128(nanos);
    hasher.write_u32(std::process::id());
    let jitter_span = (base_ms / 4).max(1);
    let jitter = hasher.finish() % jitter_span;
    Duration::from_millis(base_ms.saturating_add(jitter))
}

fn next_backoff(current: Duration, max: Duration) -> Duration {
    current.saturating_mul(2).min(max)
}

fn is_fatal_error(error: &anyhow::Error) -> bool {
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

fn is_unsupported_error(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<Failure>()
        .filter(|failure| failure.kind == "mcp_protocol")
        .and_then(|failure| failure.rpc_error.as_ref())
        .and_then(|rpc| rpc.get("code"))
        .and_then(Value::as_i64)
        == Some(-32026)
}

fn select_auto_mode(events: &[Value], event_name: &str) -> Result<StreamMode> {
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
                let declared: Vec<&str> = modes.iter().filter_map(Value::as_str).collect();
                let message = if declared.is_empty() {
                    format!("event {event_name:?} does not support push or poll delivery")
                } else {
                    format!(
                        "event {event_name:?} does not support push or poll delivery (declared: {})",
                        declared.join(", ")
                    )
                };
                return Err(Failure::new(4, "mcp_protocol", message).into());
            }
        }
    }
    Ok(StreamMode::Push)
}

fn check_running(deadline: Option<Instant>, cancel: &CancellationToken) -> Result<()> {
    if cancel.is_cancelled() {
        return Err(Failure::new(130, "cancelled", "interrupted").into());
    }
    if deadline.is_some_and(|dl| Instant::now() >= dl) {
        return Err(Failure::new(5, "timeout", "event stream timeout exceeded").into());
    }
    Ok(())
}

async fn wait_for_command<T>(
    deadline: Option<Instant>,
    cancel: &CancellationToken,
    future: impl Future<Output = T>,
) -> Result<T> {
    check_running(deadline, cancel)?;
    let result = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(Failure::new(130, "cancelled", "interrupted").into()),
        _ = async {
            match deadline {
                Some(dl) => tokio::time::sleep_until(dl).await,
                None => std::future::pending::<()>().await,
            }
        } => return Err(Failure::new(5, "timeout", "event stream timeout exceeded").into()),
        result = future => result,
    };
    check_running(deadline, cancel)?;
    Ok(result)
}

async fn sleep_interruptible(
    duration: Duration,
    deadline: Option<Instant>,
    cancel: &CancellationToken,
) -> Result<()> {
    wait_for_command(deadline, cancel, sleep(duration)).await
}

fn remaining_budget(default: Duration, deadline: Option<Instant>) -> Result<Duration> {
    match deadline {
        Some(dl) => {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                Err(Failure::new(5, "timeout", "event stream timeout exceeded").into())
            } else {
                Ok(default.min(rem))
            }
        }
        None => Ok(default),
    }
}

/// Keep each complete operation inside the foreground command's original deadline.
pub async fn wait_with_budget<T>(
    maximum: Duration,
    deadline: Option<Instant>,
    cancel: &CancellationToken,
    future: impl Future<Output = Result<T>>,
) -> Result<T> {
    wait_for_command(deadline, cancel, timeout(maximum, future))
        .await?
        .map_err(|_| Failure::new(5, "timeout", "event stream timeout exceeded"))?
}

fn write_stdout_line(line: &str) -> io::Result<()> {
    // A blocked write must not hold Rust's global stdout lock during process shutdown.
    #[cfg(unix)]
    let mut stdout = {
        use std::os::fd::AsFd;
        std::fs::File::from(std::io::stdout().as_fd().try_clone_to_owned()?)
    };
    #[cfg(windows)]
    let mut stdout = {
        use std::os::windows::io::AsHandle;
        std::fs::File::from(std::io::stdout().as_handle().try_clone_to_owned()?)
    };
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Console::{GetConsoleMode, WriteConsoleW};

        let mut mode = 0;
        // Named-pipe terminals need byte writes; only a console accepts WriteConsoleW.
        // SAFETY: stdout owns the handle and mode is valid writable storage.
        if unsafe { GetConsoleMode(stdout.as_raw_handle(), &mut mode) } != 0 {
            let mut chars = line.chars().peekable();
            let mut buffer = [0u16; 1024];
            while chars.peek().is_some() {
                let mut len = 0;
                while let Some(ch) = chars.peek() {
                    let needed = ch.len_utf16();
                    if len + needed > buffer.len() {
                        break;
                    }
                    chars.next().unwrap().encode_utf16(&mut buffer[len..]);
                    len += needed;
                }
                let mut written = 0;
                while written < len {
                    let mut count = 0;
                    // SAFETY: stdout owns the console handle and the UTF-16 slice is valid
                    // for the synchronous call. The fixed scratch buffer adds no heap copy.
                    let ok = unsafe {
                        WriteConsoleW(
                            stdout.as_raw_handle(),
                            buffer[written..len].as_ptr(),
                            (len - written) as u32,
                            &mut count,
                            std::ptr::null(),
                        )
                    };
                    if ok == 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if count == 0 {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                    written += count as usize;
                }
            }
            return Ok(());
        }
    }
    stdout.write_all(line.as_bytes())?;
    stdout.flush()
}

async fn write_blocking(
    line: Leased<String>,
    deadline: Option<Instant>,
    cancel: &CancellationToken,
    write: impl FnOnce(&str) -> io::Result<()> + Send + 'static,
) -> Result<()> {
    let worker_cancel = cancel.clone();
    wait_for_command(deadline, cancel, async move {
        // Cancellation stops waiting; the worker retains its buffer and lease until I/O ends.
        tokio::task::spawn_blocking(move || {
            check_running(deadline, &worker_cancel)?;
            write(&line)?;
            Ok::<(), anyhow::Error>(())
        })
        .await?
    })
    .await??;
    Ok(())
}

struct Sink<'a> {
    executor: Option<CallbackExecutor>,
    stdout: Option<&'a mut (dyn AsyncWrite + Unpin + Send)>,
}

impl<'a> Sink<'a> {
    async fn deliver_with_retry(
        &mut self,
        payload: &Value,
        timings: StreamTimings,
        deadline: Option<Instant>,
        cancel: &CancellationToken,
    ) -> Result<()> {
        check_running(deadline, cancel)?;
        let budget = ByteBudget::global();
        let (mut bytes, mut lease) =
            crate::json::encode_json_leased(payload, crate::ipc::RESPONSE_LIMIT, budget)?;
        let needed = bytes.len().saturating_add(1);
        if !lease.reserve_vec(&mut bytes, needed, crate::ipc::RESPONSE_LIMIT + 1) {
            return Err(Failure::new(
                1,
                "memory_limit_exceeded",
                "event callback exceeds the active memory limit",
            )
            .into());
        }
        bytes.push(b'\n');
        let line = Leased::new(String::from_utf8(bytes).expect("JSON is UTF-8"), lease);
        let Some(executor) = self.executor.as_mut() else {
            if let Some(writer) = self.stdout.as_mut() {
                wait_for_command(deadline, cancel, async {
                    writer.write_all(line.as_bytes()).await?;
                    writer.flush().await
                })
                .await??;
            } else {
                write_blocking(line, deadline, cancel, write_stdout_line).await?;
            }
            return check_running(deadline, cancel);
        };

        let mut backoff = timings.initial_backoff;
        loop {
            match wait_for_command(deadline, cancel, executor.deliver(&line)).await? {
                Ok(()) => return Ok(()),
                Err(err) => {
                    eprintln!(
                        "{}",
                        format_stream_warning(&format!(
                            "callback failed ({err}); retrying in {}ms",
                            backoff.as_millis()
                        ))
                    );
                    sleep_interruptible(jittered_duration(backoff), deadline, cancel).await?;
                    backoff = next_backoff(backoff, timings.max_backoff);
                }
            }
        }
    }

    async fn shutdown(&mut self) {
        if let Some(executor) = self.executor.as_mut() {
            executor.shutdown().await;
        }
    }
}

fn format_stream_warning(message: &str) -> String {
    format!("mcpcli: {}", safe_text(message))
}

fn persist_cursor(
    cursor_store: Option<&CursorStore>,
    current: &mut Option<String>,
    candidate: Option<&str>,
    deadline: Option<Instant>,
    cancel: &CancellationToken,
) -> Result<()> {
    check_running(deadline, cancel)?;
    if current.as_deref() == candidate {
        return Ok(());
    }
    if let Some(store) = cursor_store {
        match candidate {
            Some(cursor) => store.write(cursor)?,
            None => store.clear()?,
        }
    }
    *current = candidate.map(str::to_owned);
    Ok(())
}

/// Run the `events stream` loop until `--once` completes, `--timeout` expires,
/// `notifications/events/terminated` is received, or `cancel` is triggered.
pub async fn run_stream<T: EventTransport>(
    transport: &mut T,
    config: &StreamConfig,
    timings: StreamTimings,
    cancel: CancellationToken,
    stdout_override: Option<&mut (dyn AsyncWrite + Unpin + Send)>,
) -> Result<()> {
    let deadline = config.deadline;
    check_running(deadline, &cancel)?;
    let mut current_cursor = match (&config.initial_cursor, &config.cursor_file) {
        (Some(c), _) => Some(c.clone()),
        (None, Some(store)) => store.read()?,
        (None, None) => None,
    };

    let executor = match &config.callback_argv {
        Some(argv) => Some(
            CallbackExecutor::new(argv.clone(), config.exec_mode, config.exec_timeout)
                .map_err(|e| Failure::new(2, "invalid_callback", e.to_string()))?,
        ),
        None => None,
    };
    let mut sink = Sink {
        executor,
        stdout: stdout_override,
    };

    let outcome = run_stream_inner(
        transport,
        config,
        timings,
        deadline,
        &cancel,
        &mut current_cursor,
        &mut sink,
    )
    .await;

    sink.shutdown().await;
    outcome
}

async fn run_stream_inner<T: EventTransport>(
    transport: &mut T,
    config: &StreamConfig,
    timings: StreamTimings,
    deadline: Option<Instant>,
    cancel: &CancellationToken,
    current_cursor: &mut Option<String>,
    sink: &mut Sink<'_>,
) -> Result<()> {
    let mut effective_mode = match config.mode {
        StreamMode::Push => StreamMode::Push,
        StreamMode::Poll => StreamMode::Poll,
        StreamMode::Auto => {
            let list_budget = remaining_budget(timings.handshake_timeout, deadline)?;
            let listed = wait_with_budget(
                list_budget,
                deadline,
                cancel,
                transport.list_events(list_budget),
            )
            .await;
            check_running(deadline, cancel)?;
            match listed {
                Ok(events) => select_auto_mode(&events, &config.event)?,
                Err(err) if is_fatal_error(&err) => return Err(err),
                Err(_) => StreamMode::Push,
            }
        }
    };

    if effective_mode == StreamMode::Push {
        match run_push_loop(
            transport,
            config,
            timings,
            deadline,
            cancel,
            current_cursor,
            sink,
        )
        .await
        {
            Ok(()) => return Ok(()),
            Err(err) if config.mode == StreamMode::Auto && is_unsupported_error(&err) => {
                eprintln!(
                    "{}",
                    format_stream_warning(&format!(
                        "event {:?} does not support push; falling back to poll",
                        config.event
                    ))
                );
                effective_mode = StreamMode::Poll;
            }
            Err(err) => return Err(err),
        }
    }

    if effective_mode == StreamMode::Poll {
        run_poll_loop(
            transport,
            config,
            timings,
            deadline,
            cancel,
            current_cursor,
            sink,
        )
        .await?;
    }
    Ok(())
}

async fn run_poll_loop<T: EventTransport>(
    transport: &mut T,
    config: &StreamConfig,
    timings: StreamTimings,
    deadline: Option<Instant>,
    cancel: &CancellationToken,
    current_cursor: &mut Option<String>,
    sink: &mut Sink<'_>,
) -> Result<()> {
    let mut backoff = timings.initial_backoff;
    let mut initial_max_age = config.max_age_ms;

    loop {
        if cancel.is_cancelled() {
            return Err(Failure::new(130, "cancelled", "interrupted").into());
        }
        let poll_budget = remaining_budget(timings.handshake_timeout, deadline)?;
        let params_lease = request_params_lease(config, current_cursor)?;
        let params = PollEventsParams {
            name: config.event.clone(),
            arguments: config.arguments.clone(),
            cursor: current_cursor.clone(),
            max_age_ms: initial_max_age,
            max_events: config.once.then_some(1),
        };
        let params = Leased::new(params, params_lease);
        let polled = wait_with_budget(
            poll_budget,
            deadline,
            cancel,
            transport.poll_events(params, poll_budget),
        )
        .await;
        check_running(deadline, cancel)?;
        let response = match polled {
            Ok(val) => {
                backoff = timings.initial_backoff;
                initial_max_age = None;
                val
            }
            Err(err) if is_fatal_error(&err) => return Err(err),
            Err(err) => {
                eprintln!(
                    "{}",
                    format_stream_warning(&format!(
                        "poll failed ({err:#}); retrying in {}ms",
                        backoff.as_millis()
                    ))
                );
                sleep_interruptible(jittered_duration(backoff), deadline, cancel).await?;
                backoff = next_backoff(backoff, timings.max_backoff);
                continue;
            }
        };

        if response.get("truncated").and_then(Value::as_bool) == Some(true) {
            eprintln!(
                "{}",
                format_stream_warning(&format!(
                    "event stream {:?} truncated on server; some events may have been missed",
                    config.event
                ))
            );
        }

        let has_more = response
            .get("hasMore")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let next_poll_ms = response
            .get("nextPollMs")
            .and_then(Value::as_u64)
            .unwrap_or(MIN_POLL_INTERVAL_MS);

        let (mut response, lease) = response.into_parts();
        let events = response
            .get_mut("events")
            .and_then(Value::as_array_mut)
            .map(std::mem::take)
            .unwrap_or_default();
        let next_cursor = response
            .get_mut("cursor")
            .map(Value::take)
            .unwrap_or(Value::Null);
        let mut batch = Leased::new((events, next_cursor), lease);
        drop(response);
        let batch_len = batch.0.len();
        let mut delivered_any = false;
        for event in batch.value_mut().0.drain(..) {
            sink.deliver_with_retry(&event, timings, deadline, cancel)
                .await?;
            delivered_any = true;
            if config.once {
                break;
            }
        }

        if !config.once || batch_len <= 1 {
            persist_cursor(
                config.cursor_file.as_ref(),
                current_cursor,
                batch.1.as_str(),
                deadline,
                cancel,
            )?;
        }

        if config.once && delivered_any {
            return check_running(deadline, cancel);
        }
        drop(batch);

        if has_more {
            continue;
        }

        let wait = Duration::from_millis(next_poll_ms).max(timings.min_poll_interval);
        sleep_interruptible(wait, deadline, cancel).await?;
    }
}

async fn run_push_loop<T: EventTransport>(
    transport: &mut T,
    config: &StreamConfig,
    timings: StreamTimings,
    deadline: Option<Instant>,
    cancel: &CancellationToken,
    current_cursor: &mut Option<String>,
    sink: &mut Sink<'_>,
) -> Result<()> {
    let mut backoff = timings.initial_backoff;
    let mut initial_max_age = config.max_age_ms;

    loop {
        if cancel.is_cancelled() {
            return Err(Failure::new(130, "cancelled", "interrupted").into());
        }
        let open_budget = remaining_budget(timings.handshake_timeout, deadline)?;
        let params_lease = request_params_lease(config, current_cursor)?;
        let params = StreamEventsParams {
            name: config.event.clone(),
            arguments: config.arguments.clone(),
            cursor: current_cursor.clone(),
            max_age_ms: initial_max_age,
            heartbeat_ms: config.heartbeat_ms,
        };
        let params = Leased::new(params, params_lease);
        let open_res = wait_with_budget(
            open_budget,
            deadline,
            cancel,
            transport.open_stream(params, open_budget),
        )
        .await;
        check_running(deadline, cancel)?;
        let mut channel = match open_res {
            Ok(ch) => ch,
            Err(err) if is_fatal_error(&err) => return Err(err),
            Err(err) => {
                eprintln!(
                    "{}",
                    format_stream_warning(&format!(
                        "failed to open event stream ({err:#}); reconnecting in {}ms",
                        backoff.as_millis()
                    ))
                );
                sleep_interruptible(jittered_duration(backoff), deadline, cancel).await?;
                backoff = next_backoff(backoff, timings.max_backoff);
                continue;
            }
        };

        let mut active_received = false;
        let mut heartbeat_ms = config.heartbeat_ms.unwrap_or(DEFAULT_HEARTBEAT_MS);
        let handshake_deadline = Instant::now() + timings.handshake_timeout;
        let reconnect_reason: String;

        loop {
            let idle_wait = if active_received {
                Duration::from_millis(heartbeat_ms.saturating_mul(3).max(1))
            } else {
                handshake_deadline.saturating_duration_since(Instant::now())
            };
            let step_wait = match remaining_budget(idle_wait, deadline) {
                Ok(w) => w,
                Err(timeout_err) => {
                    channel.close().await;
                    return Err(timeout_err);
                }
            };

            let frame_res =
                match wait_for_command(deadline, cancel, timeout(step_wait, channel.next_item()))
                    .await
                {
                    Ok(result) => result,
                    Err(err) => {
                        channel.close().await;
                        return Err(err);
                    }
                };

            let item = match frame_res {
                Err(_) => {
                    if deadline.is_some_and(|dl| Instant::now() >= dl) {
                        channel.close().await;
                        return Err(
                            Failure::new(5, "timeout", "event stream timeout exceeded").into()
                        );
                    }
                    reconnect_reason = if active_received {
                        format!(
                            "no event frames received for {}ms (3x heartbeat)",
                            heartbeat_ms.saturating_mul(3)
                        )
                    } else {
                        format!(
                            "timed out waiting {}ms for notifications/events/active",
                            timings.handshake_timeout.as_millis()
                        )
                    };
                    break;
                }
                Ok(Err(err)) => {
                    if is_fatal_error(&err) {
                        channel.close().await;
                        return Err(err);
                    }
                    reconnect_reason = format!("stream read error: {err:#}");
                    break;
                }
                Ok(Ok(None)) => {
                    reconnect_reason = "event stream closed by server".to_owned();
                    break;
                }
                Ok(Ok(Some(item))) => item,
            };
            let (item, lease) = item.into_parts();
            let mut notification = match item {
                RawStreamEvent::End => {
                    reconnect_reason = "event stream closed by server".to_owned();
                    break;
                }
                RawStreamEvent::Error(mut failure) => {
                    failure.lease = Some(std::sync::Arc::new(lease));
                    let err: anyhow::Error = failure.into();
                    if is_fatal_error(&err) {
                        channel.close().await;
                        return Err(err);
                    }
                    reconnect_reason = format!("stream error: {err:#}");
                    break;
                }
                RawStreamEvent::Notification { method, params } => {
                    Leased::new((method, params), lease)
                }
            };

            let (method, params) = notification.value_mut();
            match method.as_str() {
                "notifications/events/active" => {
                    let was_active = active_received;
                    active_received = true;
                    backoff = timings.initial_backoff;
                    initial_max_age = None;
                    if let Some(hb) = params
                        .as_ref()
                        .and_then(|p| p.get("heartbeatMs"))
                        .and_then(Value::as_u64)
                    {
                        heartbeat_ms = hb;
                    }
                    if params
                        .as_ref()
                        .and_then(|p| p.get("truncated"))
                        .and_then(Value::as_bool)
                        == Some(true)
                    {
                        if was_active {
                            eprintln!(
                                "{}",
                                format_stream_warning(&format!(
                                    "event stream {:?} truncated mid-stream; some events may have been missed",
                                    config.event
                                ))
                            );
                        } else {
                            eprintln!(
                                "{}",
                                format_stream_warning(&format!(
                                    "event stream {:?} truncated on server; some events may have been missed",
                                    config.event
                                ))
                            );
                        }
                    }
                    let cursor = params
                        .as_ref()
                        .and_then(|p| p.get("cursor"))
                        .and_then(Value::as_str);
                    if let Err(err) = persist_cursor(
                        config.cursor_file.as_ref(),
                        current_cursor,
                        cursor,
                        deadline,
                        cancel,
                    ) {
                        channel.close().await;
                        return Err(err);
                    }
                }
                "notifications/events/heartbeat" => {
                    let cursor = params
                        .as_ref()
                        .and_then(|p| p.get("cursor"))
                        .and_then(Value::as_str);
                    if let Err(err) = persist_cursor(
                        config.cursor_file.as_ref(),
                        current_cursor,
                        cursor,
                        deadline,
                        cancel,
                    ) {
                        channel.close().await;
                        return Err(err);
                    }
                }
                "notifications/events/event" => {
                    let payload = params.take().unwrap_or_else(|| Value::Object(Map::new()));
                    if let Err(err) = sink
                        .deliver_with_retry(&payload, timings, deadline, cancel)
                        .await
                    {
                        channel.close().await;
                        return Err(err);
                    }
                    if let Err(err) = persist_cursor(
                        config.cursor_file.as_ref(),
                        current_cursor,
                        payload.get("cursor").and_then(Value::as_str),
                        deadline,
                        cancel,
                    ) {
                        channel.close().await;
                        return Err(err);
                    }
                    if config.once {
                        let outcome = check_running(deadline, cancel);
                        channel.close().await;
                        return outcome;
                    }
                }
                "notifications/events/error" => {
                    let msg = params
                        .as_ref()
                        .and_then(|p| p.get("error"))
                        .and_then(|e| e.get("message"))
                        .and_then(Value::as_str)
                        .unwrap_or("recoverable upstream event stream error");
                    eprintln!(
                        "{}",
                        format_stream_warning(&format!("event stream error: {msg}"))
                    );
                }
                "notifications/events/terminated" => {
                    let msg = params
                        .as_ref()
                        .and_then(|p| p.get("error"))
                        .and_then(|e| e.get("message"))
                        .and_then(Value::as_str)
                        .unwrap_or("event stream terminated by server");
                    let code = params
                        .as_ref()
                        .and_then(|p| p.get("error"))
                        .and_then(|e| e.get("code"))
                        .and_then(Value::as_i64);
                    let detail = match code {
                        Some(c) => format!("event stream terminated ({c}): {msg}"),
                        None => format!("event stream terminated: {msg}"),
                    };
                    channel.close().await;
                    return Err(Failure::new(4, "stream_terminated", detail).into());
                }
                _ => {}
            }
        }

        channel.close().await;
        eprintln!(
            "{}",
            format_stream_warning(&format!(
                "{reconnect_reason}; reconnecting in {}ms",
                backoff.as_millis()
            ))
        );
        sleep_interruptible(jittered_duration(backoff), deadline, cancel).await?;
        backoff = next_backoff(backoff, timings.max_backoff);
    }
}

#[cfg(test)]
mod tests;
