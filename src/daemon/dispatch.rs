//! Daemon RPC validation and operation dispatch handlers.
use super::error::{mcp_error_for_server, mcp_op_error};
use super::grep::{ToolsGrepParams, validate_grep_inputs};
use super::state::{
    App, CallCancelRegistration, ExecuteDeadlines, ForceResetCancellation, Registry, ServerState,
};
use crate::budget::ByteLease;
use crate::ipc::{self, Failure, Operation, Request};
use crate::mcp::{
    CallBudgets, CallOptions, CallOutcome, MAX_CONNECT, McpConnection, McpOpError,
    PollEventsParams,
    tasks::{TaskPollBudgets, TaskSeed, TaskSnapshot, TaskStatusKind, poll_task_to_completion},
};
use crate::media::InflightBatch;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit};
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::CancellationToken;

pub(super) type ExecutionOutcome =
    std::result::Result<(Value, ByteLease, Option<InflightBatch>), Failure>;

pub(super) struct ExecuteContext<'a> {
    pub(super) deadlines: ExecuteDeadlines,
    pub(super) dispatched: &'a AtomicBool,
    pub(super) client_cancel: Option<&'a CancellationToken>,
    pub(super) polling_started: &'a AtomicBool,
    pub(super) grace_notify: Option<&'a Notify>,
}

pub(super) struct DaemonTaskPoll<'a> {
    pub(super) server: &'a str,
    pub(super) initial_conn_id: u64,
    pub(super) seed: Option<TaskSeed>,
    pub(super) task_id: String,
    pub(super) owns_task: bool,
    pub(super) deadlines: ExecuteDeadlines,
    pub(super) cancel: CancellationToken,
    pub(super) polling_started: &'a AtomicBool,
    pub(super) grace_notify: Option<&'a Notify>,
}

impl App {
    pub(super) fn validate(
        &self,
        reg: &Registry,
        request: &Request,
    ) -> std::result::Result<(), Failure> {
        if request.protocol != ipc::PROTOCOL || request.namespace != self.paths.namespace {
            return Err(Failure::new(
                6,
                "daemon_mismatch",
                "daemon protocol or namespace does not match",
            ));
        }
        if request.operation.requires_matching_build() && request.build != self.paths.build {
            return Err(Failure::new(
                6,
                "daemon_mismatch",
                "daemon binary changed; run daemon restart",
            ));
        }
        if request.operation.requires_matching_digest() && request.digest != reg.config.digest {
            return Err(Failure::new(
                6,
                "daemon_mismatch",
                "daemon configuration changed; run daemon reload or daemon restart",
            ));
        }
        if !(1..=3_600_000).contains(&request.timeout_ms) {
            return Err(Failure::new(
                2,
                "invalid_timeout",
                "timeout must be between 1ms and one hour",
            ));
        }
        if let Some(max_timeout_ms) = request.max_timeout_ms {
            if !request.operation.uses_dual_clock() {
                return Err(Failure::new(
                    2,
                    "invalid_timeout",
                    "max_timeout_ms is only valid for non-detached tool calls and waiting task queries",
                ));
            }
            if max_timeout_ms < request.timeout_ms || max_timeout_ms > 86_400_000 {
                return Err(Failure::new(
                    2,
                    "invalid_timeout",
                    "max_timeout_ms must be between timeout_ms and 24 hours",
                ));
            }
        }
        if let Operation::Server { server }
        | Operation::Tools { server, .. }
        | Operation::Call { server, .. }
        | Operation::Reset { server, .. }
        | Operation::ResourcesList { server }
        | Operation::ResourcesTemplates { server }
        | Operation::ResourcesRead { server, .. }
        | Operation::EventsList { server }
        | Operation::EventsPoll { server, .. }
        | Operation::EventsStream { server, .. }
        | Operation::SkillsList { server }
        | Operation::SkillsGet { server, .. }
        | Operation::SkillsFiles { server, .. }
        | Operation::SkillsRead { server, .. }
        | Operation::TasksGet { server, .. }
        | Operation::TasksUpdate { server, .. }
        | Operation::TasksCancel { server, .. } = &request.operation
        {
            let Some(cfg) = reg.config.config.servers.get(server) else {
                return Err(Failure::new(
                    2,
                    "unknown_server",
                    format!("unknown server {server:?}"),
                ));
            };
            if !cfg.enabled() {
                return Err(Failure::new(
                    2,
                    "server_disabled",
                    format!("server {server:?} is disabled"),
                ));
            }
        }
        if let Operation::ToolsGrep {
            pattern,
            servers,
            limit,
            ..
        } = &request.operation
        {
            validate_grep_inputs(pattern, servers, *limit)?;
            for server in servers {
                let Some(cfg) = reg.config.config.servers.get(server) else {
                    return Err(Failure::new(
                        2,
                        "unknown_server",
                        format!("unknown server {server:?}"),
                    ));
                };
                if !cfg.enabled() {
                    return Err(Failure::new(
                        2,
                        "server_disabled",
                        format!("server {server:?} is disabled"),
                    ));
                }
            }
        }
        if let Operation::ResourcesRead { uri, .. } = &request.operation {
            crate::mcp::resources::validate_resource_uri(uri).map_err(|e| mcp_op_error(e, None))?;
        }
        if let Operation::Call {
            tool,
            arguments,
            expected_schema,
            ..
        } = &request.operation
        {
            if tool.is_empty() || tool.len() > 512 || tool.chars().any(char::is_control) {
                return Err(Failure::new(2, "invalid_tool", "invalid tool name"));
            }
            let size = crate::json::serialized_len(arguments)
                .map_err(|_| Failure::new(2, "invalid_arguments", "cannot encode arguments"))?;
            if size > ipc::ARGUMENT_LIMIT {
                return Err(Failure::new(
                    2,
                    "invalid_arguments",
                    "arguments exceed the 1 MiB limit",
                ));
            }
            if let Some(schema) = expected_schema {
                if !matches!(schema.input_schema, Value::Object(_) | Value::Bool(_)) {
                    return Err(Failure::new(
                        2,
                        "schema",
                        "expected schema input_schema must be a JSON object or boolean",
                    ));
                }
                if schema
                    .output_schema
                    .as_ref()
                    .is_some_and(|s| !matches!(s, Value::Object(_) | Value::Bool(_)))
                {
                    return Err(Failure::new(
                        2,
                        "schema",
                        "expected schema output_schema must be a JSON object or boolean",
                    ));
                }
                if !crate::schema::schema_depth_ok(
                    &schema.input_schema,
                    crate::schema::MAX_SCHEMA_DEPTH,
                ) || schema.output_schema.as_ref().is_some_and(|s| {
                    !crate::schema::schema_depth_ok(s, crate::schema::MAX_SCHEMA_DEPTH)
                }) {
                    return Err(Failure::new(
                        2,
                        "schema",
                        format!(
                            "expected schema exceeds maximum nesting depth of {}",
                            crate::schema::MAX_SCHEMA_DEPTH
                        ),
                    ));
                }
                let schema_size = crate::json::serialized_len(schema)
                    .map_err(|_| Failure::new(2, "schema", "cannot encode expected schema"))?;
                if schema_size > ipc::ARGUMENT_LIMIT {
                    return Err(Failure::new(
                        2,
                        "schema",
                        "expected schema exceeds the 1 MiB limit",
                    ));
                }
            }
        }
        if let Operation::SkillsGet {
            server, selector, ..
        }
        | Operation::SkillsFiles {
            server, selector, ..
        }
        | Operation::SkillsRead {
            server, selector, ..
        } = &request.operation
        {
            crate::mcp::skills::validate_selector(selector)
                .map_err(|e| mcp_op_error(e, Some(server)))?;
        }
        if let Operation::SkillsFiles { dir: Some(dir), .. } = &request.operation {
            if dir.len() > 2048 {
                return Err(Failure::new(
                    2,
                    "invalid_skill_path",
                    "invalid remote skill directory",
                ));
            }
            if !dir.is_empty() && dir != "." {
                crate::skills::validate_clean_skill_rel_path(dir).map_err(|err| {
                    Failure::new(
                        2,
                        "invalid_skill_path",
                        format!("Invalid remote skill directory {dir:?}: {err}"),
                    )
                })?;
            }
        }
        if let Operation::SkillsRead { path, .. } = &request.operation {
            if path.len() > 2048 {
                return Err(Failure::new(
                    2,
                    "invalid_skill_path",
                    "invalid remote skill path",
                ));
            }
            if path.contains('\\') {
                return Err(Failure::new(
                    2,
                    "invalid_skill_path",
                    "remote skill path must use '/' separators",
                ));
            }
            crate::skills::validate_clean_skill_rel_path(path).map_err(|err| {
                Failure::new(
                    2,
                    "invalid_skill_path",
                    format!("Invalid remote skill path {path:?}: {err}"),
                )
            })?;
        }
        if let Operation::TasksGet { task_id, .. }
        | Operation::TasksUpdate { task_id, .. }
        | Operation::TasksCancel { task_id, .. } = &request.operation
            && (task_id.is_empty()
                || task_id.len() > 512
                || task_id.bytes().any(|b| b < 0x20 || b == 0x7f))
        {
            return Err(Failure::new(2, "invalid_task_id", "invalid task_id"));
        }
        if let Operation::TasksUpdate {
            input_responses, ..
        } = &request.operation
        {
            if input_responses.is_empty() {
                return Err(Failure::new(
                    2,
                    "invalid_arguments",
                    "input_responses must be a non-empty JSON object",
                ));
            }
            let size = crate::json::serialized_len(input_responses).map_err(|_| {
                Failure::new(2, "invalid_arguments", "cannot encode input_responses")
            })?;
            if size > ipc::ARGUMENT_LIMIT {
                return Err(Failure::new(
                    2,
                    "invalid_arguments",
                    "input_responses exceed the 1 MiB limit",
                ));
            }
        }
        if let Operation::EventsPoll {
            event, arguments, ..
        }
        | Operation::EventsStream {
            event, arguments, ..
        } = &request.operation
        {
            if event.is_empty() || event.len() > 512 || event.chars().any(char::is_control) {
                return Err(Failure::new(2, "invalid_event", "invalid event name"));
            }
            if let Some(arguments) = arguments {
                let size = crate::json::serialized_len(arguments)
                    .map_err(|_| Failure::new(2, "invalid_arguments", "cannot encode arguments"))?;
                if size > ipc::ARGUMENT_LIMIT {
                    return Err(Failure::new(
                        2,
                        "invalid_arguments",
                        "arguments exceed the 1 MiB limit",
                    ));
                }
            }
        }
        Ok(())
    }

    pub(super) fn event_arguments_lease(
        &self,
        event: &str,
        arguments: &Option<serde_json::Map<String, Value>>,
        cursor: &Option<String>,
    ) -> std::result::Result<ByteLease, Failure> {
        let bytes = crate::json::serialized_len(arguments)
            .map_err(|_| Failure::new(2, "invalid_arguments", "cannot encode event arguments"))?
            .saturating_add(event.len())
            .saturating_add(cursor.as_ref().map_or(0, String::len));
        self.options.budget.try_acquire(bytes).ok_or_else(|| {
            Failure::new(
                1,
                "memory_limit_exceeded",
                "event arguments exceed the active memory limit",
            )
        })
    }

    pub(super) async fn poll_task_in_daemon(
        &self,
        server_state: Arc<Mutex<ServerState>>,
        params: DaemonTaskPoll<'_>,
        conn_permit: &mut Option<OwnedSemaphorePermit>,
    ) -> std::result::Result<TaskSnapshot, Failure> {
        let DaemonTaskPoll {
            server,
            initial_conn_id,
            seed,
            task_id,
            owns_task,
            deadlines,
            cancel,
            polling_started,
            grace_notify,
        } = params;
        let _waiter_permit = self.task_waiters.try_acquire().map_err(|_| {
            let mut fail =
                Failure::new(4, "overload", "too many concurrent waiting tasks on daemon")
                    .uncertain(owns_task);
            if owns_task {
                fail.data = Some(json!({"taskId": task_id}));
            }
            fail
        })?;
        // Release the MAX_CONNECTIONS inbound permit once the task_waiters slot is held.
        drop(conn_permit.take());
        polling_started.store(true, Ordering::Release);
        if let Some(notify) = grace_notify {
            notify.notify_one();
        }

        let poll_budgets = TaskPollBudgets {
            step_idle: deadlines.call_idle,
            hard_deadline: deadlines.call_hard,
        };
        let poll_cancel = cancel.clone();
        let poll_task_id = task_id.clone();
        let cancel_task_id = task_id.clone();

        poll_task_to_completion(
            seed,
            task_id,
            owns_task,
            poll_budgets,
            cancel,
            |step_budget| {
                let server_state = server_state.clone();
                let poll_cancel = poll_cancel.clone();
                let poll_task_id = poll_task_id.clone();
                let server = server.to_owned();
                async move {
                    let step_deadline = Instant::now() + step_budget;
                    let mut state = tokio::select! {
                        biased;
                        () = poll_cancel.cancelled() => {
                            return Err(McpOpError::new(4, "cancelled", "MCP task poll cancelled"));
                        }
                        res = timeout_at(step_deadline, server_state.lock()) => match res {
                            Ok(guard) => guard,
                            Err(_) => return Err(McpOpError::new(5, "timeout", "MCP tasks/get timed out waiting for server lock")),
                        },
                    };
                    let _work = tokio::select! {
                        biased;
                        () = poll_cancel.cancelled() => {
                            return Err(McpOpError::new(4, "cancelled", "MCP task poll cancelled"));
                        }
                        res = timeout_at(step_deadline, self.work.acquire()) => match res {
                            Ok(Ok(permit)) => permit,
                            Ok(Err(_)) => return Err(McpOpError::new(1, "stopping", "daemon is stopping")),
                            Err(_) => return Err(McpOpError::new(5, "timeout", "MCP tasks/get timed out while queued")),
                        },
                    };
                    if state.conn_id != initial_conn_id || state.connection.is_none() {
                        // Zero pollution: never mark_lost() or mutate state after a reset/reconnect.
                        return Err(McpOpError::new(
                            6,
                            "session_lost",
                            format!("server {server:?} was reset while polling task {poll_task_id:?}"),
                        ));
                    }
                    if state.lost
                        || state
                            .connection
                            .as_ref()
                            .is_some_and(McpConnection::is_closed)
                    {
                        state.mark_lost();
                        return Err(McpOpError::new(
                            6,
                            "session_lost",
                            format!("server {server:?} disconnected while polling task {poll_task_id:?}"),
                        ));
                    }
                    let remaining = step_deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(McpOpError::new(5, "timeout", "MCP tasks/get timed out"));
                    }
                    let conn = state.connection.as_ref().expect("checked Some");
                    let res = conn.get_task(&poll_task_id, remaining).await;
                    if conn.is_closed() {
                        state.mark_lost();
                    }
                    res
                }
            },
            |cancel_budget| {
                let server_state = server_state.clone();
                let cancel_task_id = cancel_task_id.clone();
                async move {
                    let cancel_deadline = Instant::now() + cancel_budget;
                    let Ok(mut state) = timeout_at(cancel_deadline, server_state.lock()).await
                    else {
                        return;
                    };
                    let Ok(Ok(_work)) = timeout_at(cancel_deadline, self.work.acquire()).await
                    else {
                        return;
                    };
                    if state.conn_id != initial_conn_id || state.lost {
                        return;
                    }
                    let remaining = cancel_deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return;
                    }
                    if let Some(conn) = state.connection.as_ref()
                        && !conn.is_closed()
                    {
                        let cancel_dispatched = AtomicBool::new(false);
                        let _ = conn
                            .cancel_task(&cancel_task_id, remaining, &cancel_dispatched)
                            .await;
                        if conn.is_closed() {
                            state.mark_lost();
                        }
                    }
                }
            },
        )
        .await
        .map_err(|e| mcp_op_error(e, Some(server)))
    }

    pub(super) async fn execute(
        &self,
        reg: &Registry,
        operation: &Operation,
        ctx: ExecuteContext<'_>,
        conn_permit: &mut Option<OwnedSemaphorePermit>,
    ) -> ExecutionOutcome {
        let ExecuteContext {
            deadlines,
            dispatched,
            client_cancel,
            polling_started,
            grace_notify,
        } = ctx;
        let deadline = deadlines.pre_dispatch;
        let empty = || self.options.budget.empty_lease();
        match operation {
            Operation::Status => return Ok((self.status(), empty(), None)),
            Operation::Stop => return Ok((json!({"stopping":true}), empty(), None)),
            Operation::Reload { .. } => {
                return Err(Failure::new(
                    1,
                    "internal",
                    "reload must be handled on the control transport path",
                ));
            }
            Operation::ToolsGrep {
                pattern,
                servers,
                connected_only,
                case_sensitive,
                limit,
                refresh,
            } => {
                return self
                    .execute_tools_grep(
                        reg,
                        ToolsGrepParams {
                            pattern,
                            servers,
                            connected_only: *connected_only,
                            case_sensitive: *case_sensitive,
                            limit: *limit,
                            refresh: *refresh,
                            deadlines,
                        },
                    )
                    .await;
            }
            Operation::EventsList { server } => {
                let (client, _, server_state) =
                    self.ensure_events_client(reg, server, deadline).await?;
                let work = self
                    .work
                    .acquire()
                    .await
                    .map_err(|_| Failure::new(1, "stopping", "daemon is stopping"))?;
                let budget = deadline.saturating_duration_since(Instant::now());
                if budget.is_zero() {
                    return Err(Failure::new(
                        5,
                        "timeout",
                        "request deadline exceeded before dispatch",
                    ));
                }
                let result = client.list_events(budget).await;
                drop(work);
                if client.is_closed() {
                    App::mark_server_lost_if_closed(&server_state).await;
                }
                let events = result.map_err(|e| mcp_error_for_server(e, false, Some(server)))?;
                let (events, lease) = events.into_parts();
                let mut value = serde_json::Map::new();
                value.insert("events".into(), Value::Array(events));
                return Ok((Value::Object(value), lease, None));
            }
            Operation::EventsPoll {
                server,
                event,
                arguments,
                cursor,
                max_age_ms,
                max_events,
            } => {
                let (client, _, server_state) =
                    self.ensure_events_client(reg, server, deadline).await?;
                let work = self
                    .work
                    .acquire()
                    .await
                    .map_err(|_| Failure::new(1, "stopping", "daemon is stopping"))?;
                let budget = deadline.saturating_duration_since(Instant::now());
                if budget.is_zero() {
                    return Err(Failure::new(
                        5,
                        "timeout",
                        "request deadline exceeded before dispatch",
                    ));
                }
                let _params_lease = self.event_arguments_lease(event, arguments, cursor)?;
                let params = PollEventsParams {
                    name: event.clone(),
                    arguments: arguments.clone(),
                    cursor: cursor.clone(),
                    max_age_ms: *max_age_ms,
                    max_events: *max_events,
                };
                let result = client.poll_events(params, budget).await;
                drop(work);
                if client.is_closed() {
                    App::mark_server_lost_if_closed(&server_state).await;
                }
                let polled = result.map_err(|e| mcp_error_for_server(e, false, Some(server)))?;
                let (value, lease) = polled.into_parts();
                return Ok((value, lease, None));
            }
            _ => {}
        }
        let server = match operation {
            Operation::Server { server }
            | Operation::Tools { server, .. }
            | Operation::Call { server, .. }
            | Operation::Reset { server, .. }
            | Operation::ResourcesList { server }
            | Operation::ResourcesTemplates { server }
            | Operation::ResourcesRead { server, .. }
            | Operation::SkillsList { server }
            | Operation::SkillsGet { server, .. }
            | Operation::SkillsFiles { server, .. }
            | Operation::SkillsRead { server, .. }
            | Operation::TasksGet { server, .. }
            | Operation::TasksUpdate { server, .. }
            | Operation::TasksCancel { server, .. } => server,
            _ => unreachable!(),
        };
        let entry = reg.servers.get(server).ok_or_else(|| {
            Failure::new(2, "unknown_server", format!("unknown server {server:?}"))
        })?;
        let _force_reset = if matches!(operation, Operation::Reset { force: true, .. }) {
            Some(ForceResetCancellation::begin(&entry.cancel))
        } else {
            None
        };
        let mut state = if let Some(cancel) = client_cancel {
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Err(Failure::new(
                        4,
                        "cancelled",
                        "MCP operation cancelled while queued",
                    ));
                }
                res = timeout_at(deadline, entry.state.lock()) => match res {
                    Ok(guard) => guard,
                    Err(_) => {
                        return Err(Failure::new(
                            5,
                            "timeout",
                            "request deadline exceeded while queued",
                        ));
                    }
                },
            }
        } else {
            match timeout_at(deadline, entry.state.lock()).await {
                Ok(guard) => guard,
                Err(_) => {
                    return Err(Failure::new(
                        5,
                        "timeout",
                        "request deadline exceeded while queued",
                    ));
                }
            }
        };
        if state.retired {
            return Err(state.session_lost(server).await);
        }
        state.evict_expired_tool_cache();
        let _call_cancel_reg;
        let call_cancel = if operation.is_call() || operation.uses_dual_clock() {
            let base_token = client_cancel
                .map(CancellationToken::child_token)
                .unwrap_or_default();
            let (reg_cancel, token) = CallCancelRegistration::register(&entry.cancel, base_token);
            _call_cancel_reg = Some(reg_cancel);
            Some(token)
        } else {
            _call_cancel_reg = None;
            None
        };
        let _work = match timeout_at(deadline, async {
            if let Some(cancel) = &call_cancel {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => Err(Failure::new(
                        4,
                        "cancelled",
                        "MCP call cancelled while queued",
                    )),
                    res = self.work.acquire() => res.map_err(|_| Failure::new(1, "stopping", "daemon is stopping")),
                }
            } else {
                self.work
                    .acquire()
                    .await
                    .map_err(|_| Failure::new(1, "stopping", "daemon is stopping"))
            }
        })
        .await
        {
            Ok(Ok(permit)) => permit,
            Ok(Err(failure)) => return Err(failure),
            Err(_) => {
                return Err(Failure::new(
                    5,
                    "timeout",
                    "request deadline exceeded while queued",
                ));
            }
        };
        if Instant::now() >= deadline {
            return Err(Failure::new(
                5,
                "timeout",
                "request deadline exceeded while queued",
            ));
        }
        if let Operation::Reset { force, .. } = operation {
            state.mark_lost();
            state.streams_cancel = CancellationToken::new();
            let mut warning = None;
            if let Some(connection) = state.connection.as_mut()
                && let Err(error) = connection.close().await
            {
                let local_closed = connection.is_local_closed();
                if *force && local_closed {
                    warning = Some(format!(
                        "server {server:?} reset forced after unconfirmed remote cleanup: {error}"
                    ));
                } else {
                    let hint = if local_closed {
                        format!(
                            "; use `mcpcli reset --force {server}` to discard unconfirmed remote session"
                        )
                    } else {
                        String::new()
                    };
                    return Err(Failure::new(
                        1,
                        "cleanup",
                        format!(
                            "server {server:?} cleanup failed: {error}; session remains unavailable{hint}"
                        ),
                    ));
                }
            }
            state.connection = None;
            state.lost = false;
            let mut value = json!({"server":server,"reset":true,"state":"lazy"});
            if let Some(warning) = warning {
                value["cleanup_warning"] = Value::String(warning);
            }
            return Ok((value, empty(), None));
        }
        if state.lost
            || state
                .connection
                .as_ref()
                .is_some_and(McpConnection::is_closed)
        {
            return Err(state.session_lost(server).await);
        }
        if state.connection.is_none() {
            let budget = deadline
                .saturating_duration_since(Instant::now())
                .min(MAX_CONNECT);
            if budget.is_zero() {
                return Err(Failure::new(
                    5,
                    "timeout",
                    "request deadline exceeded before connecting",
                ));
            }
            let config = &reg.config.config.servers[server];
            let connect =
                McpConnection::connect_with_limits(config, budget, self.options.mcp_limits.clone());
            let connection = if let Some(cancel) = &call_cancel {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {
                        return Err(Failure::new(
                            4,
                            "cancelled",
                            "MCP call cancelled before connection completed",
                        ));
                    }
                    res = connect => res.map_err(|e| mcp_error_for_server(e, false, Some(server)))?,
                }
            } else {
                connect
                    .await
                    .map_err(|e| mcp_error_for_server(e, false, Some(server)))?
            };
            state.connection = Some(connection);
            state.conn_id = state.conn_id.wrapping_add(1);
        }
        let budget = deadline.saturating_duration_since(Instant::now());
        if budget.is_zero() {
            return Err(Failure::new(
                5,
                "timeout",
                "request deadline exceeded before dispatch",
            ));
        }
        if operation.is_call() {
            state.calls += 1;
        }
        let initial_conn_id = state.conn_id;
        let connection = state
            .connection
            .as_ref()
            .expect("connection was established");
        match operation {
            Operation::Server { .. } => {
                let result = connection.server_info();
                let closed = connection.is_closed();
                if closed {
                    state.mark_lost();
                }
                result
                    .map(|value| {
                        let (value, lease) = value.into_parts();
                        (value, lease, None)
                    })
                    .map_err(|e| mcp_error_for_server(e, false, Some(server)))
            }
            Operation::Tools { refresh, .. } => {
                let result = connection
                    .list_tool_pages_with_refresh(*refresh, deadline)
                    .await
                    .map(|pages| {
                        let (pages, lease) = pages.into_parts();
                        let mut value = serde_json::Map::new();
                        value.insert("pages".into(), Value::Array(pages));
                        (Value::Object(value), lease)
                    });
                let closed = connection.is_closed();
                if closed {
                    state.mark_lost();
                }
                result
                    .map(|(value, lease)| (value, lease, None))
                    .map_err(|e| mcp_error_for_server(e, false, Some(server)))
            }
            Operation::ResourcesList { .. } => {
                connection
                    .check_resources_support()
                    .map_err(|e| mcp_op_error(e, Some(server)))?;
                let result = connection.list_resources(deadline).await.map(|pages| {
                    let (pages, lease) = pages.into_parts();
                    let mut value = serde_json::Map::new();
                    value.insert("pages".into(), Value::Array(pages));
                    (Value::Object(value), lease)
                });
                if connection.is_closed() {
                    state.mark_lost();
                }
                result
                    .map(|(value, lease)| (value, lease, None))
                    .map_err(|e| mcp_op_error(e, Some(server)))
            }
            Operation::ResourcesTemplates { .. } => {
                connection
                    .check_resources_support()
                    .map_err(|e| mcp_op_error(e, Some(server)))?;
                let result = connection
                    .list_resource_templates(deadline)
                    .await
                    .map(|pages| {
                        let (pages, lease) = pages.into_parts();
                        let mut value = serde_json::Map::new();
                        value.insert("pages".into(), Value::Array(pages));
                        (Value::Object(value), lease)
                    });
                if connection.is_closed() {
                    state.mark_lost();
                }
                result
                    .map(|(value, lease)| (value, lease, None))
                    .map_err(|e| mcp_op_error(e, Some(server)))
            }
            Operation::ResourcesRead {
                uri, inline_media, ..
            } => {
                crate::mcp::resources::validate_resource_uri(uri)
                    .map_err(|e| mcp_op_error(e, Some(server)))?;
                connection
                    .check_resources_support()
                    .map_err(|e| mcp_op_error(e, Some(server)))?;
                let result = connection.read_resource_raw(uri, deadline).await;
                if connection.is_closed() {
                    state.mark_lost();
                }
                let (mut value, mut lease) = result.map_err(|e| mcp_op_error(e, Some(server)))?;
                let inflight = if *inline_media {
                    None
                } else {
                    self.options
                        .media
                        .extract_resource_contents(&mut value, &mut lease, &self.options.budget)
                        .await?
                };
                Ok((value, lease, inflight))
            }
            Operation::Call {
                tool,
                arguments,
                inline_media,
                detach,
                expected_schema,
                refresh,
                ..
            } => {
                if *detach {
                    connection
                        .check_tasks_support()
                        .map_err(|e| mcp_op_error(e, Some(server)))?;
                }
                let remaining_hard = deadlines
                    .call_hard
                    .map(|hard| hard.saturating_duration_since(Instant::now()));
                if remaining_hard.is_some_and(|d| d.is_zero()) {
                    return Err(Failure::new(
                        5,
                        "timeout",
                        "request deadline exceeded before dispatch",
                    ));
                }
                let budgets = CallBudgets {
                    pre_dispatch_deadline: deadline,
                    idle: deadlines.call_idle,
                    hard: remaining_hard,
                };
                let cancel = call_cancel.expect("call cancellation token registered");
                let result = connection
                    .call_with_options_leased(
                        tool,
                        arguments,
                        CallOptions {
                            expected_schema: expected_schema.as_ref(),
                            refresh: *refresh,
                        },
                        budgets,
                        dispatched,
                        cancel.clone(),
                    )
                    .await;
                let closed = connection.is_closed();
                if closed {
                    state.mark_lost();
                }
                let outcome = result.map_err(|e| mcp_op_error(e, Some(server)))?;
                match outcome {
                    CallOutcome::Complete {
                        mut value,
                        mut lease,
                    } => {
                        let inflight = if *inline_media {
                            None
                        } else {
                            self.options
                                .media
                                .extract_and_save(&mut value, &mut lease, &self.options.budget)
                                .await?
                        };
                        Ok((value, lease, inflight))
                    }
                    CallOutcome::Task { seed, value, lease } => {
                        if *detach {
                            return Ok((value, lease, None));
                        }
                        let task_id = seed.task_id.clone();
                        drop(value);
                        drop(lease);
                        drop(_work);
                        drop(state);
                        let mut snapshot = self
                            .poll_task_in_daemon(
                                entry.state.clone(),
                                DaemonTaskPoll {
                                    server,
                                    initial_conn_id,
                                    seed: Some(seed),
                                    task_id: task_id.clone(),
                                    owns_task: true,
                                    deadlines,
                                    cancel,
                                    polling_started,
                                    grace_notify,
                                },
                                conn_permit,
                            )
                            .await?;
                        let Some(mut result_val) = snapshot
                            .value
                            .as_object_mut()
                            .and_then(|o| o.remove("result"))
                        else {
                            let mut fail = Failure::new(
                                4,
                                "mcp_protocol",
                                format!("completed task {task_id:?} response missing 'result'"),
                            )
                            .uncertain(true);
                            fail.data = Some(json!({"taskId": task_id}));
                            return Err(fail);
                        };
                        let mut lease = snapshot.lease;
                        let inflight = if *inline_media {
                            None
                        } else {
                            self.options
                                .media
                                .extract_and_save(&mut result_val, &mut lease, &self.options.budget)
                                .await?
                        };
                        Ok((result_val, lease, inflight))
                    }
                }
            }
            Operation::SkillsList { .. } => {
                let result = connection.skills_list(server, budget).await;
                if connection.is_closed() {
                    state.mark_lost();
                }
                let (value, lease) = result.map_err(|e| mcp_op_error(e, Some(server)))?;
                Ok((value, lease, None))
            }
            Operation::SkillsGet { selector, .. } => {
                let result = connection.skills_show(server, selector, budget).await;
                if connection.is_closed() {
                    state.mark_lost();
                }
                let (value, lease) = result.map_err(|e| mcp_op_error(e, Some(server)))?;
                Ok((value, lease, None))
            }
            Operation::SkillsFiles { selector, dir, .. } => {
                let result = connection
                    .skills_files(server, selector, dir.as_deref(), budget)
                    .await;
                if connection.is_closed() {
                    state.mark_lost();
                }
                let (value, lease) = result.map_err(|e| mcp_op_error(e, Some(server)))?;
                Ok((value, lease, None))
            }
            Operation::SkillsRead {
                selector,
                path,
                inline_media,
                ..
            } => {
                let result = connection
                    .skills_read(
                        server,
                        selector,
                        path,
                        *inline_media,
                        &self.options.media,
                        budget,
                    )
                    .await;
                if connection.is_closed() {
                    state.mark_lost();
                }
                result.map_err(|e| mcp_op_error(e, Some(server)))
            }
            Operation::TasksGet {
                task_id,
                wait,
                inline_media,
                ..
            } => {
                if !*wait {
                    let result = connection.get_task(task_id, budget).await;
                    if connection.is_closed() {
                        state.mark_lost();
                    }
                    let mut snapshot = result.map_err(|e| mcp_op_error(e, Some(server)))?;
                    let inflight = if snapshot.status == TaskStatusKind::Completed && !*inline_media
                    {
                        self.options
                            .media
                            .extract_task_result_media(
                                &mut snapshot.value,
                                &mut snapshot.lease,
                                &self.options.budget,
                            )
                            .await?
                    } else {
                        None
                    };
                    Ok((snapshot.value, snapshot.lease, inflight))
                } else {
                    connection
                        .check_tasks_support()
                        .map_err(|e| mcp_op_error(e, Some(server)))?;
                    drop(_work);
                    drop(state);
                    let cancel = call_cancel.expect("task wait cancellation token registered");
                    let mut snapshot = self
                        .poll_task_in_daemon(
                            entry.state.clone(),
                            DaemonTaskPoll {
                                server,
                                initial_conn_id,
                                seed: None,
                                task_id: task_id.clone(),
                                owns_task: false,
                                deadlines,
                                cancel,
                                polling_started,
                                grace_notify,
                            },
                            conn_permit,
                        )
                        .await?;
                    let inflight = if !*inline_media {
                        self.options
                            .media
                            .extract_task_result_media(
                                &mut snapshot.value,
                                &mut snapshot.lease,
                                &self.options.budget,
                            )
                            .await?
                    } else {
                        None
                    };
                    Ok((snapshot.value, snapshot.lease, inflight))
                }
            }
            Operation::TasksUpdate {
                task_id,
                input_responses,
                ..
            } => {
                let result = connection
                    .update_task(task_id, input_responses.clone(), budget, dispatched)
                    .await;
                if connection.is_closed() {
                    state.mark_lost();
                }
                let value = result.map_err(|e| mcp_op_error(e, Some(server)))?;
                Ok((value, empty(), None))
            }
            Operation::TasksCancel { task_id, .. } => {
                let result = connection.cancel_task(task_id, budget, dispatched).await;
                if connection.is_closed() {
                    state.mark_lost();
                }
                let value = result.map_err(|e| mcp_op_error(e, Some(server)))?;
                Ok((value, empty(), None))
            }
            _ => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::ByteBudget;
    use crate::config::LoadedConfig;
    use crate::daemon::state::{DaemonOptions, Registry};
    use crate::mcp::McpLimits;
    use crate::runtime::{Paths, State};
    use std::sync::{Arc, RwLock};
    use std::time::Duration;
    use tokio::sync::{Mutex, Semaphore};

    #[tokio::test]
    async fn execute_evicts_expired_tool_cache_on_server_state_access() {
        let python = std::env::var("MCPCLI_TEST_PYTHON")
            .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into());
        #[cfg(unix)]
        let temp = tempfile::tempdir_in(crate::platform::test_temp_dir()).unwrap();
        #[cfg(windows)]
        let temp = tempfile::tempdir().unwrap();
        let script = temp.path().join("evict_on_execute.py");
        std::fs::write(
            &script,
            r#"import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    m = msg.get("method")
    i = msg.get("id")
    if m == "server/discover":
        out = {"jsonrpc": "2.0", "id": i, "error": {"code": -32601, "message": "no"}}
    elif m == "initialize":
        out = {"jsonrpc": "2.0", "id": i, "result": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "s", "version": "1"}}}
    elif m == "tools/list":
        out = {"jsonrpc": "2.0", "id": i, "result": {"tools": [{"name": "ping", "description": "x" * 2048, "inputSchema": {"type": "object"}}]}}
    else:
        continue
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"#,
        )
        .unwrap();

        let cfg_path = temp.path().join("mcpcli.json");
        std::fs::write(
            &cfg_path,
            serde_json::to_vec(&json!({
                "servers": {
                    "srv": {
                        "transport": "stdio",
                        "command": python,
                        "args": [script.display().to_string()]
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let config = LoadedConfig::load(&cfg_path).unwrap();
        let paths =
            Paths::with_root(config.path.clone(), "evict-test", &temp.path().join("run")).unwrap();

        let budget = ByteBudget::new(256 * 1024);
        let limits = McpLimits {
            budget: budget.clone(),
            ..McpLimits::default()
        };
        let conn = McpConnection::connect_with_limits(
            &config.config.servers["srv"],
            Duration::from_secs(5),
            limits.clone(),
        )
        .await
        .unwrap();
        let baseline = budget.used();
        let tools = conn.list_tools(Duration::from_secs(5)).await.unwrap();
        drop(tools);
        let cached_used = budget.used();
        assert!(cached_used > baseline + 1024);

        let reg = Registry::from_config(config);
        {
            let mut st = reg.servers["srv"].state.lock().await;
            st.connection = Some(conn);
            st.conn_id = 1;
        }
        let app = App {
            paths,
            state: State::fresh(),
            options: DaemonOptions {
                budget: budget.clone(),
                mcp_limits: limits,
                ..DaemonOptions::default()
            },
            registry: RwLock::new(Arc::new(reg)),
            reload_lock: Arc::new(Mutex::new(())),
            work: Semaphore::new(4),
            event_streams: Semaphore::new(4),
            task_waiters: Arc::new(Semaphore::new(4)),
            shutdown: CancellationToken::new(),
        };

        // Advance paused Tokio clock past TTL (60s), then access ServerState via App::execute().
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(60)).await;
        let dispatched = AtomicBool::new(false);
        let polling = AtomicBool::new(false);
        let deadlines = ExecuteDeadlines {
            pre_dispatch: Instant::now() + Duration::from_secs(5),
            call_idle: Duration::from_secs(5),
            call_hard: None,
        };
        let mut conn_permit = None;
        let snap = app.registry_snapshot();
        let (_, lease, _) = app
            .execute(
                &snap,
                &Operation::Server {
                    server: "srv".into(),
                },
                ExecuteContext {
                    deadlines,
                    dispatched: &dispatched,
                    client_cancel: None,
                    polling_started: &polling,
                    grace_notify: None,
                },
                &mut conn_permit,
            )
            .await
            .unwrap();
        drop(lease);
        assert_eq!(
            budget.used(),
            baseline,
            "App::execute() must evict expired tool cache entries on ServerState access"
        );

        tokio::time::resume();
        let mut guard = snap.servers["srv"].state.lock().await;
        guard.connection.as_mut().unwrap().close().await.unwrap();
        drop(guard);
        drop(snap);
        drop(app);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn validate_rejects_grep_bounds_invalid_expected_schema_and_skills_traversal() {
        #[cfg(unix)]
        let temp = tempfile::tempdir_in(crate::platform::test_temp_dir()).unwrap();
        #[cfg(windows)]
        let temp = tempfile::tempdir().unwrap();
        let cfg_path = temp.path().join("mcpcli.json");
        std::fs::write(
            &cfg_path,
            serde_json::to_vec(&json!({
                "servers": {
                    "srv": {"transport": "http", "url": "https://example.invalid/mcp"}
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let config = LoadedConfig::load(&cfg_path).unwrap();
        let paths =
            Paths::with_root(config.path.clone(), "val-test", &temp.path().join("run")).unwrap();
        let app = App {
            paths,
            state: State::fresh(),
            options: DaemonOptions::default(),
            registry: RwLock::new(Arc::new(Registry::from_config(config))),
            reload_lock: Arc::new(Mutex::new(())),
            work: Semaphore::new(4),
            event_streams: Semaphore::new(4),
            task_waiters: Arc::new(Semaphore::new(4)),
            shutdown: CancellationToken::new(),
        };
        let snap = app.registry_snapshot();
        let req = |operation: Operation| Request {
            protocol: ipc::PROTOCOL,
            namespace: app.paths.namespace.clone(),
            build: app.paths.build.clone(),
            digest: snap.config.digest.clone(),
            timeout_ms: 5_000,
            max_timeout_ms: None,
            deadline_ms: 10_000,
            explicit_deadline_ms: None,
            operation,
        };

        // ToolsGrep pattern > 4096B, NUL byte, and servers > 64.
        for bad_pattern in ["x".repeat(4097), "ab\0cd".to_owned()] {
            let err = app
                .validate(
                    &snap,
                    &req(Operation::ToolsGrep {
                        pattern: bad_pattern,
                        servers: vec![],
                        connected_only: false,
                        case_sensitive: false,
                        limit: 10,
                        refresh: false,
                    }),
                )
                .unwrap_err();
            assert_eq!(err.code, 2);
            assert_eq!(err.kind, "invalid_pattern");
        }
        let err = app
            .validate(
                &snap,
                &req(Operation::ToolsGrep {
                    pattern: "ok".into(),
                    servers: vec!["srv".into(); 65],
                    connected_only: false,
                    case_sensitive: false,
                    limit: 10,
                    refresh: false,
                }),
            )
            .unwrap_err();
        assert_eq!(err.code, 2);
        assert_eq!(err.kind, "invalid_arguments");

        // ExpectedSchema: null/non-object input_schema, invalid output_schema, and > 1 MiB size.
        for bad_schema in [
            crate::schema::ExpectedSchema {
                input_schema: Value::Null,
                output_schema: None,
                has_tool_envelope: false,
                mode: crate::schema::SchemaMode::Exact,
            },
            crate::schema::ExpectedSchema {
                input_schema: json!(["not", "an", "object"]),
                output_schema: None,
                has_tool_envelope: false,
                mode: crate::schema::SchemaMode::Compatible,
            },
            crate::schema::ExpectedSchema {
                input_schema: json!({"type": "object"}),
                output_schema: Some(Value::Null),
                has_tool_envelope: true,
                mode: crate::schema::SchemaMode::Exact,
            },
            crate::schema::ExpectedSchema {
                input_schema: json!({"type": "object", "description": "x".repeat(ipc::ARGUMENT_LIMIT)}),
                output_schema: None,
                has_tool_envelope: false,
                mode: crate::schema::SchemaMode::Compatible,
            },
        ] {
            let err = app
                .validate(
                    &snap,
                    &req(Operation::Call {
                        server: "srv".into(),
                        tool: "echo".into(),
                        arguments: serde_json::Map::new(),
                        inline_media: false,
                        detach: false,
                        expected_schema: Some(bad_schema),
                        refresh: false,
                    }),
                )
                .unwrap_err();
            assert_eq!(err.code, 2);
            assert_eq!(err.kind, "schema");
        }

        // Skills* selector and relative path traversal checks match CLI error kinds.
        for bad_selector in ["../escape", "a//b", "a\\b", "skill://bad/OTHER.md"] {
            let err = app
                .validate(
                    &snap,
                    &req(Operation::SkillsGet {
                        server: "srv".into(),
                        selector: bad_selector.into(),
                    }),
                )
                .unwrap_err();
            assert_eq!(err.code, 2);
            assert_eq!(err.kind, "invalid_skill_uri");
        }
        for bad_dir in ["../escape", "sub/../escape", "sub\\dir", "sub%2fdir"] {
            let err = app
                .validate(
                    &snap,
                    &req(Operation::SkillsFiles {
                        server: "srv".into(),
                        selector: "demo".into(),
                        dir: Some(bad_dir.into()),
                    }),
                )
                .unwrap_err();
            assert_eq!(err.code, 2);
            assert_eq!(err.kind, "invalid_skill_path");
        }
        assert!(
            app.validate(
                &snap,
                &req(Operation::SkillsFiles {
                    server: "srv".into(),
                    selector: "demo".into(),
                    dir: Some(".".into()),
                }),
            )
            .is_ok()
        );
        for bad_path in [
            "../SKILL.md",
            "./SKILL.md",
            "refs\\a.md",
            "refs/%2e%2e/a.md",
        ] {
            let err = app
                .validate(
                    &snap,
                    &req(Operation::SkillsRead {
                        server: "srv".into(),
                        selector: "demo".into(),
                        path: bad_path.into(),
                        inline_media: false,
                    }),
                )
                .unwrap_err();
            assert_eq!(err.code, 2);
            assert_eq!(err.kind, "invalid_skill_path");
        }
    }
}
