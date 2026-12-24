use super::error::mcp_op_error;
use super::state::{App, ExecuteDeadlines, ServerState};
use crate::ipc::Failure;
use crate::mcp::{
    McpConnection, McpOpError,
    tasks::{TaskPollBudgets, TaskSeed, TaskSnapshot, poll_task_to_completion},
};
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit};
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::CancellationToken;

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
}
