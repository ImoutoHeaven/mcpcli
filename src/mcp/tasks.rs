//! MCP Tasks client (SEP-2663): capability gating, single-step task RPCs,
//! and the shared polling convergence state machine used by both daemon and oneshot modes.
use std::{
    borrow::Cow,
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use rmcp::model::{CancelTaskParams, GetTaskParams, InputResponses, Task, UpdateTaskParams};
use serde_json::{Map, Value};
use tokio::time::{Instant, timeout};
use tokio_util::sync::CancellationToken;

pub use super::types::{TaskSeed, TaskStatusKind};
use super::{
    connection::McpConnection,
    ingress::{busy_capture, observed_result, service_failure},
    types::{McpOpError as Failure, check_tasks_capability, routing_header_payload_bound},
};
use crate::budget::ByteLease;

pub const MIN_POLL_INTERVAL_MS: u64 = 50;
pub const DEFAULT_POLL_INTERVAL_MS: u64 = 1_000;
pub const CANCEL_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub struct TaskSnapshot {
    pub task_id: String,
    pub status: TaskStatusKind,
    pub poll_interval_ms: Option<u64>,
    pub value: Value,
    pub lease: ByteLease,
}

#[derive(Clone, Copy, Debug)]
pub struct TaskPollBudgets {
    pub step_idle: Duration,
    pub hard_deadline: Option<Instant>,
}

impl TaskSeed {
    /// A detached call forwards only the raw task response.
    pub fn discard(self, lease: &mut ByteLease) {
        release_task_id(self.task_id, lease);
    }

    /// After dropping the creation response, reuse its lease for the seed, the ID
    /// borrowed by both callbacks, and the owned ID passed to poll_task_to_completion.
    pub fn retain_for_poll(
        self,
        mut lease: ByteLease,
    ) -> Result<(Self, String, ByteLease), Failure> {
        let bytes = self.task_id.capacity() + 2 * self.task_id.len();
        if !lease.try_grow(bytes.saturating_sub(lease.bytes())) {
            return Err(self.memory_error(lease));
        }
        lease.shrink_to(bytes);
        let id = self.task_id.clone();
        Ok((self, id, lease))
    }
}

/// Release the typed ID when forwarding only the raw task response.
fn release_task_id(id: String, lease: &mut ByteLease) {
    let bytes = id.capacity();
    drop(id);
    lease.shrink_by(bytes);
}

impl TaskSnapshot {
    /// Forward the original tasks/get payload without the typed ID.
    pub fn into_response(mut self) -> (Value, ByteLease) {
        release_task_id(self.task_id, &mut self.lease);
        (self.value, self.lease)
    }

    /// An owned tool call returns only the completed task's result.
    pub fn into_call_result(mut self) -> Result<(Value, ByteLease), Failure> {
        if let Some(result) = self.value.as_object_mut().and_then(|o| o.remove("result")) {
            let (_, lease) = self.into_response();
            return Ok((result, lease));
        }
        drop(self.value);
        self.lease.shrink_to(self.task_id.capacity());
        let mut failure = Failure::new(
            4,
            "mcp_protocol",
            format!(
                "completed task {:?} response missing 'result'",
                task_preview(&self.task_id)
            ),
        )
        .uncertain(true);
        let mut data = Map::new();
        data.insert("taskId".into(), Value::String(self.task_id));
        failure.data = Some(Box::new(Value::Object(data)));
        failure.lease = Some(Arc::new(self.lease));
        Err(failure)
    }

    fn from_response(
        requested: &str,
        task: Task,
        value: Value,
        mut lease: ByteLease,
        mut params: ByteLease,
    ) -> Result<Self, Failure> {
        if task.task_id != requested {
            return Err(task_id_mismatch(requested, params));
        }
        // The RPC no longer needs its request ID or routing headers. Reuse that
        // charge for the matching typed ID, discarding any excess SDK capacity.
        let task_id = task.task_id.into_boxed_str().into_string();
        params.shrink_to(task_id.capacity());
        lease.merge(params);
        Ok(Self {
            task_id,
            status: TaskStatusKind::from_rmcp(task.status),
            poll_interval_ms: task.poll_interval_ms,
            value,
            lease,
        })
    }
}

pub async fn get_task(
    conn: &McpConnection,
    task_id: &str,
    budget: Duration,
) -> std::result::Result<TaskSnapshot, Failure> {
    check_tasks_capability(conn.peer.peer_info().as_deref())?;
    let copies = if conn.http { 2 } else { 1 };
    let header_bytes = if conn.http {
        routing_header_payload_bound(task_id)
    } else {
        0
    };
    let param_lease = conn
        .limits
        .budget
        .try_acquire(
            task_id
                .len()
                .saturating_mul(copies)
                .saturating_add(header_bytes.saturating_mul(5)),
        )
        .ok_or_else(|| {
            Failure::new(
                1,
                "memory_limit_exceeded",
                "Task identifier and routing headers exceed the active memory limit",
            )
        })?;
    if conn.termination.is_terminated() {
        conn.abort_service();
        let err = conn
            .attach_stderr_tail(conn.termination.failure(false))
            .await;
        return Err(Failure::from_error(err, false));
    }
    conn.termination.clear_transient();
    let _capture = conn
        .ingress
        .capture()
        .ok_or_else(|| Failure::from_error(busy_capture(), false))?;

    let req = async {
        let fut = conn.peer.get_task(GetTaskParams::new(task_id.to_owned()));
        let res = tokio::select! {
            biased;
            () = conn.termination.cancelled() => {
                conn.abort_service();
                return Err(Failure::from_error(conn.termination.failure(false), false));
            }
            res = fut => res.map_err(|e| {
                Failure::from_error(
                    service_failure(e, false, &conn.ingress, &conn.termination),
                    false,
                )
            })?,
        };
        let (_, value, lease) = observed_result(conn.ingress.take(), Some("tasks/get"), false)
            .map_err(|e| Failure::from_error(e, false))?;
        TaskSnapshot::from_response(task_id, res.task.task, value, lease, param_lease)
    };

    match timeout(budget, req).await {
        Ok(res) => res,
        Err(_) => Err(Failure::new(5, "timeout", "MCP tasks/get timed out")),
    }
}

fn task_id_mismatch(task_id: &str, mut params: ByteLease) -> Failure {
    let mut err = Failure::new(
        4,
        "mcp_protocol",
        "MCP tasks/get returned a different taskId",
    );
    // Reuse the request's ID charge and release any HTTP routing overhead.
    params.shrink_to(task_id.len());
    err.data = Some(Box::new(task_data(task_id, None)));
    err.lease = Some(Arc::new(params));
    err
}

pub async fn update_task(
    conn: &McpConnection,
    task_id: &str,
    input_responses: Map<String, Value>,
    budget: Duration,
    dispatched: &AtomicBool,
) -> std::result::Result<Value, Failure> {
    send_task_update(
        conn,
        task_id,
        Cow::Owned(input_responses),
        budget,
        dispatched,
    )
    .await
}

pub(crate) async fn send_task_update(
    conn: &McpConnection,
    task_id: &str,
    input_responses: Cow<'_, Map<String, Value>>,
    budget: Duration,
    dispatched: &AtomicBool,
) -> std::result::Result<Value, Failure> {
    check_tasks_capability(conn.peer.peer_info().as_deref())?;
    if input_responses.is_empty() {
        return Err(Failure::new(
            2,
            "arguments",
            "tasks update requires a non-empty JSON object for inputResponses",
        ));
    }
    let payload_bytes = crate::json::serialized_len(&input_responses)
        .map_err(|e| Failure::new(2, "arguments", format!("Invalid inputResponses: {e}")))?
        .saturating_add(task_id.len());
    let copies = if conn.http { 2 } else { 1 };
    let header_bytes = if conn.http {
        routing_header_payload_bound(task_id)
    } else {
        0
    };
    let _param_lease = conn
        .limits
        .budget
        .try_acquire(
            payload_bytes
                .saturating_mul(copies)
                .saturating_add(header_bytes.saturating_mul(5)),
        )
        .ok_or_else(|| {
            Failure::new(
                1,
                "memory_limit_exceeded",
                "Task update payload exceeds the active memory limit",
            )
        })?;
    if conn.termination.is_terminated() {
        conn.abort_service();
        let err = conn
            .attach_stderr_tail(conn.termination.failure(false))
            .await;
        return Err(Failure::from_error(err, false));
    }
    conn.termination.clear_transient();
    let _capture = conn
        .ingress
        .capture()
        .ok_or_else(|| Failure::from_error(busy_capture(), false))?;

    // Copy the daemon's borrowed input only after reserving its request bytes.
    let responses: InputResponses = input_responses.into_owned().into_iter().collect();
    dispatched.store(true, Ordering::Release);
    let req = async {
        let fut = conn
            .peer
            .update_task(UpdateTaskParams::new(task_id.to_owned(), responses));
        tokio::select! {
            biased;
            () = conn.termination.cancelled() => {
                conn.abort_service();
                return Err(Failure::from_error(conn.termination.failure(true), true));
            }
            res = fut => res.map_err(|e| {
                Failure::from_error(
                    service_failure(e, true, &conn.ingress, &conn.termination),
                    true,
                )
            })?,
        };
        let _ = conn.ingress.take();
        Ok(serde_json::json!({
            "taskId": task_id,
            "acknowledged": true,
        }))
    };

    match timeout(budget, req).await {
        Ok(res) => res,
        Err(_) => Err(Failure::new(
            5,
            "timeout",
            "MCP tasks/update timed out; outcome unknown, the request was not retried",
        )
        .uncertain(true)),
    }
}

pub async fn cancel_task(
    conn: &McpConnection,
    task_id: &str,
    budget: Duration,
    dispatched: &AtomicBool,
) -> std::result::Result<Value, Failure> {
    check_tasks_capability(conn.peer.peer_info().as_deref())?;
    let copies = if conn.http { 2 } else { 1 };
    let header_bytes = if conn.http {
        routing_header_payload_bound(task_id)
    } else {
        0
    };
    let _param_lease = conn
        .limits
        .budget
        .try_acquire(
            task_id
                .len()
                .saturating_mul(copies)
                .saturating_add(header_bytes.saturating_mul(5)),
        )
        .ok_or_else(|| {
            Failure::new(
                1,
                "memory_limit_exceeded",
                "Task cancel payload exceeds the active memory limit",
            )
        })?;
    if conn.termination.is_terminated() {
        conn.abort_service();
        let err = conn
            .attach_stderr_tail(conn.termination.failure(false))
            .await;
        return Err(Failure::from_error(err, false));
    }
    conn.termination.clear_transient();
    let _capture = conn
        .ingress
        .capture()
        .ok_or_else(|| Failure::from_error(busy_capture(), false))?;

    dispatched.store(true, Ordering::Release);
    let req = async {
        let fut = conn
            .peer
            .cancel_task(CancelTaskParams::new(task_id.to_owned()));
        tokio::select! {
            biased;
            () = conn.termination.cancelled() => {
                conn.abort_service();
                return Err(Failure::from_error(conn.termination.failure(true), true));
            }
            res = fut => res.map_err(|e| {
                Failure::from_error(
                    service_failure(e, true, &conn.ingress, &conn.termination),
                    true,
                )
            })?,
        };
        let _ = conn.ingress.take();
        Ok(serde_json::json!({
            "taskId": task_id,
            "acknowledged": true,
        }))
    };

    match timeout(budget, req).await {
        Ok(res) => res,
        Err(_) => Err(Failure::new(
            5,
            "timeout",
            "MCP tasks/cancel timed out; outcome unknown, the request was not retried",
        )
        .uncertain(true)),
    }
}

fn task_data(task_id: &str, status: Option<TaskStatusKind>) -> Value {
    let mut map = Map::new();
    map.insert("taskId".into(), Value::String(task_id.to_owned()));
    if let Some(status) = status {
        map.insert("status".into(), Value::String(status.as_str().to_owned()));
    }
    Value::Object(map)
}

fn decorate_task_failure(
    mut err: Failure,
    task_id: &str,
    owns_task: bool,
    last_status: TaskStatusKind,
) -> Failure {
    if owns_task {
        err.outcome_unknown = true;
    }
    let mut map = match err.data.take().map(|b| *b) {
        Some(Value::Object(map)) => map,
        _ => Map::new(),
    };
    map.entry("taskId".to_owned())
        .or_insert_with(|| Value::String(task_id.to_owned()));
    if !owns_task {
        map.entry("status".to_owned())
            .or_insert_with(|| Value::String(last_status.as_str().to_owned()));
    }
    err.data = Some(Box::new(Value::Object(map)));
    err
}

/// Limit text copied into a task diagnostic. Structured fields retain the complete values.
pub(crate) fn task_preview(text: &str) -> std::borrow::Cow<'_, str> {
    if text.len() <= 1024 {
        return text.into();
    }
    format!("{}…", &text[..text.floor_char_boundary(1024)]).into()
}

fn make_cancelled_failure(task_id: &str, owns_task: bool, last_status: TaskStatusKind) -> Failure {
    let suffix = if owns_task {
        "; outcome unknown, the call was not retried"
    } else {
        ""
    };
    let mut fail = Failure::new(
        4,
        "cancelled",
        format!("MCP task {:?} cancelled{suffix}", task_preview(task_id)),
    )
    .uncertain(owns_task);
    fail.data = Some(Box::new(task_data(
        task_id,
        (!owns_task).then_some(last_status),
    )));
    fail
}

fn make_timeout_failure(task_id: &str, owns_task: bool, last_status: TaskStatusKind) -> Failure {
    let suffix = if owns_task {
        "; outcome unknown, the call was not retried"
    } else {
        ""
    };
    let mut fail = Failure::new(
        5,
        "timeout",
        format!("MCP task {:?} timed out{suffix}", task_preview(task_id)),
    )
    .uncertain(owns_task);
    fail.data = Some(Box::new(task_data(
        task_id,
        (!owns_task).then_some(last_status),
    )));
    fail
}

async fn sleep_until_optional(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// Shared task convergence loop used by both daemon and `--oneshot` execution paths.
///
/// The caller releases any connection lock or work permit between `poll_once` calls so
/// the sleep window never blocks concurrent operations on the same server.
// shortcut: 采用受 pollIntervalMs 驱动的无锁轮询获取任务终态, 待上游 rmcp SubscriptionFilter 正式支持 taskIds 路由后再评估推送唤醒
pub async fn poll_task_to_completion<PollFn, PollFut, CancelFn, CancelFut>(
    seed: Option<TaskSeed>,
    task_id: String,
    owns_task: bool,
    budgets: TaskPollBudgets,
    cancel: CancellationToken,
    mut poll_once: PollFn,
    mut cancel_once: CancelFn,
) -> std::result::Result<TaskSnapshot, Failure>
where
    PollFn: FnMut(Duration) -> PollFut,
    PollFut: Future<Output = std::result::Result<TaskSnapshot, Failure>>,
    CancelFn: FnMut(Duration) -> CancelFut,
    CancelFut: Future<Output = ()>,
{
    let mut last_status = seed.as_ref().map_or(TaskStatusKind::Working, |s| s.status);
    let mut pending_sleep_ms = match &seed {
        Some(s) if s.status == TaskStatusKind::Working => Some(
            s.poll_interval_ms
                .unwrap_or(DEFAULT_POLL_INTERVAL_MS)
                .max(MIN_POLL_INTERVAL_MS),
        ),
        // When `owns_task` is true and the initial CreateTaskResult is already non-working,
        // immediately issue one `tasks/get` to retrieve the full payload.
        _ => None,
    };
    // Reuse the seed's share of the wait budget if a diagnostic needs the ID.
    drop(seed);

    loop {
        if cancel.is_cancelled() {
            if owns_task {
                let _ = timeout(CANCEL_TIMEOUT, cancel_once(CANCEL_TIMEOUT)).await;
            }
            return Err(make_cancelled_failure(&task_id, owns_task, last_status));
        }

        let remaining_hard = budgets
            .hard_deadline
            .map(|d| d.saturating_duration_since(Instant::now()));
        if remaining_hard.is_some_and(|d| d.is_zero()) {
            if owns_task {
                let _ = timeout(CANCEL_TIMEOUT, cancel_once(CANCEL_TIMEOUT)).await;
            }
            return Err(make_timeout_failure(&task_id, owns_task, last_status));
        }

        if let Some(delay_ms) = pending_sleep_ms.take() {
            let delay = Duration::from_millis(delay_ms.max(MIN_POLL_INTERVAL_MS));
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    if owns_task {
                        let _ = timeout(CANCEL_TIMEOUT, cancel_once(CANCEL_TIMEOUT)).await;
                    }
                    return Err(make_cancelled_failure(&task_id, owns_task, last_status));
                }
                () = sleep_until_optional(budgets.hard_deadline) => {
                    if owns_task {
                        let _ = timeout(CANCEL_TIMEOUT, cancel_once(CANCEL_TIMEOUT)).await;
                    }
                    return Err(make_timeout_failure(&task_id, owns_task, last_status));
                }
                () = tokio::time::sleep(delay) => {}
            }
        }

        let remaining_hard = budgets
            .hard_deadline
            .map(|d| d.saturating_duration_since(Instant::now()));
        if remaining_hard.is_some_and(|d| d.is_zero()) {
            if owns_task {
                let _ = timeout(CANCEL_TIMEOUT, cancel_once(CANCEL_TIMEOUT)).await;
            }
            return Err(make_timeout_failure(&task_id, owns_task, last_status));
        }
        let step_budget = remaining_hard.map_or(budgets.step_idle, |h| budgets.step_idle.min(h));

        let step_result = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                if owns_task {
                    let _ = timeout(CANCEL_TIMEOUT, cancel_once(CANCEL_TIMEOUT)).await;
                }
                return Err(make_cancelled_failure(&task_id, owns_task, last_status));
            }
            () = sleep_until_optional(budgets.hard_deadline) => {
                if owns_task {
                    let _ = timeout(CANCEL_TIMEOUT, cancel_once(CANCEL_TIMEOUT)).await;
                }
                return Err(make_timeout_failure(&task_id, owns_task, last_status));
            }
            res = poll_once(step_budget) => res,
        };

        let mut snapshot = match step_result {
            Ok(snapshot) => snapshot,
            Err(err) => {
                if owns_task && err.code == 5 {
                    let _ = timeout(CANCEL_TIMEOUT, cancel_once(CANCEL_TIMEOUT)).await;
                }
                return Err(decorate_task_failure(err, &task_id, owns_task, last_status));
            }
        };

        last_status = snapshot.status;
        match snapshot.status {
            TaskStatusKind::Completed => return Ok(snapshot),
            TaskStatusKind::Failed => {
                let rpc_error = snapshot.value.get_mut("error").map(|v| Arc::new(v.take()));
                let id = task_preview(&task_id);
                let message = rpc_error
                    .as_deref()
                    .and_then(|e| e.get("message"))
                    .and_then(Value::as_str)
                    .map(|msg| format!("MCP task {id:?} failed: {}", task_preview(msg)))
                    .unwrap_or_else(|| format!("MCP task {id:?} failed"));
                let mut fail = Failure::new(4, "task_failed", message).uncertain(owns_task);
                fail.rpc_error = rpc_error;
                fail.data = Some(Box::new(task_data(&task_id, None)));
                fail.lease = Some(Arc::new(snapshot.lease));
                return Err(fail);
            }
            TaskStatusKind::Cancelled => {
                let mut fail = Failure::new(
                    4,
                    "cancelled",
                    format!("MCP task {:?} was cancelled", task_preview(&task_id)),
                )
                .uncertain(owns_task);
                fail.data = Some(Box::new(task_data(&task_id, None)));
                return Err(fail);
            }
            TaskStatusKind::InputRequired => {
                // Never send tasks/cancel on input_required: the caller may resume via tasks update.
                let input_requests = snapshot
                    .value
                    .get_mut("inputRequests")
                    .map(Value::take)
                    .unwrap_or_else(|| Value::Object(Map::new()));
                let mut data = Map::new();
                data.insert("taskId".into(), Value::String(snapshot.task_id));
                data.insert("status".into(), Value::String("input_required".into()));
                data.insert("inputRequests".into(), input_requests);
                let mut fail = Failure::new(
                    4,
                    "input_required",
                    format!(
                        "MCP task {:?} requires client input",
                        task_preview(&task_id)
                    ),
                )
                .uncertain(owns_task);
                fail.data = Some(Box::new(Value::Object(data)));
                fail.lease = Some(Arc::new(snapshot.lease));
                return Err(fail);
            }
            TaskStatusKind::Working => {
                pending_sleep_ms = Some(
                    snapshot
                        .poll_interval_ms
                        .unwrap_or(DEFAULT_POLL_INTERVAL_MS)
                        .max(MIN_POLL_INTERVAL_MS),
                );
            }
        }
    }
}

impl McpConnection {
    pub fn check_tasks_support(&self) -> std::result::Result<(), Failure> {
        check_tasks_capability(self.peer.peer_info().as_deref())
    }

    pub async fn get_task(
        &self,
        task_id: &str,
        budget: Duration,
    ) -> std::result::Result<TaskSnapshot, Failure> {
        get_task(self, task_id, budget).await
    }

    pub async fn update_task(
        &self,
        task_id: &str,
        input_responses: Map<String, Value>,
        budget: Duration,
        dispatched: &AtomicBool,
    ) -> std::result::Result<Value, Failure> {
        update_task(self, task_id, input_responses, budget, dispatched).await
    }

    pub async fn cancel_task(
        &self,
        task_id: &str,
        budget: Duration,
        dispatched: &AtomicBool,
    ) -> std::result::Result<Value, Failure> {
        cancel_task(self, task_id, budget, dispatched).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::ByteBudget;
    use crate::mcp::CallOutcome;
    use rmcp::model::{
        CreateTaskResult, Implementation, InitializeResult, ServerCapabilities, TaskStatus,
    };
    use rmcp::model::{ProtocolVersion, ServerPeerInfo};
    use std::sync::atomic::AtomicUsize;

    fn snapshot(task_id: &str, status: TaskStatusKind, value: Value) -> TaskSnapshot {
        TaskSnapshot {
            task_id: task_id.to_owned(),
            status,
            poll_interval_ms: Some(50),
            value,
            lease: ByteBudget::new(4096).empty_lease(),
        }
    }

    #[test]
    fn task_creation_charges_both_ids_and_keeps_recovery_on_exhaustion() {
        let id = "é".repeat(2048);
        let raw_bytes = id.len() + 128;
        for shortage in [0, 1] {
            let mut task = Task::new(id.clone(), TaskStatus::Working, "", "");
            task.task_id.reserve(256);
            let address = task.task_id.as_ptr();
            let total = raw_bytes + task.task_id.capacity();
            let budget = ByteBudget::new(total - shortage);
            let result = CallOutcome::from_create_task_result(
                CreateTaskResult::new(task),
                serde_json::json!({"taskId":id}),
                budget.try_acquire(raw_bytes).unwrap(),
            );
            if shortage == 0 {
                let CallOutcome::Task {
                    seed,
                    value,
                    mut lease,
                } = result.unwrap()
                else {
                    panic!("expected task");
                };
                assert_eq!(seed.task_id.as_ptr(), address);
                assert_eq!(lease.bytes(), total);
                assert_eq!(budget.used(), total);
                seed.discard(&mut lease);
                assert_eq!(budget.used(), raw_bytes);
                assert_eq!(value["taskId"], id);
            } else {
                let err = result.err().unwrap();
                assert_eq!(err.kind, "memory_limit_exceeded");
                assert!(err.outcome_unknown);
                assert_eq!(err.data.as_ref().unwrap()["taskId"], id);
                assert_eq!(budget.used(), id.len());
            }
            assert_eq!(budget.used(), 0);
        }
    }

    #[test]
    fn task_snapshot_reuses_request_bytes_for_the_typed_id() {
        let id = "é".repeat(2048);
        let raw_bytes = id.len() + 128;
        for params in [
            id.len(),
            2 * id.len() + 5 * routing_header_payload_bound(&id),
        ] {
            let mut task = Task::new(id.clone(), TaskStatus::Working, "", "");
            task.task_id.reserve(256);
            let budget = ByteBudget::new(raw_bytes + params);
            let snapshot = TaskSnapshot::from_response(
                &id,
                task,
                serde_json::json!({"taskId":id}),
                budget.try_acquire(raw_bytes).unwrap(),
                budget.try_acquire(params).unwrap(),
            )
            .unwrap();
            assert_eq!(snapshot.task_id, id);
            assert_eq!(
                snapshot.lease.bytes(),
                raw_bytes + snapshot.task_id.capacity()
            );
            assert_eq!(budget.used(), raw_bytes + id.len());
            let (value, lease) = snapshot.into_response();
            assert_eq!(budget.used(), raw_bytes);
            assert_eq!(value["taskId"], id);
            drop((value, lease));
            assert_eq!(budget.used(), 0);
        }
    }

    #[test]
    fn completed_call_keeps_only_the_response_or_the_missing_result_id() {
        let id = "大".repeat(2048);
        let raw_bytes = id.len() + 128;
        let budget = ByteBudget::new(raw_bytes + id.len());
        let completed = |value| {
            TaskSnapshot::from_response(
                &id,
                Task::new(id.clone(), TaskStatus::Completed, "", ""),
                value,
                budget.try_acquire(raw_bytes).unwrap(),
                budget.try_acquire(id.len()).unwrap(),
            )
            .unwrap()
            .into_call_result()
        };
        let (value, lease) = completed(serde_json::json!({"taskId":id, "result":42})).unwrap();
        assert_eq!(value, 42);
        assert_eq!(budget.used(), raw_bytes);
        drop((value, lease));
        let error = completed(serde_json::json!({"taskId":id})).unwrap_err();
        assert_eq!(error.kind, "mcp_protocol");
        assert!(error.outcome_unknown);
        assert!(error.message.len() < 1200);
        assert_eq!(error.data.as_ref().unwrap()["taskId"], id);
        assert_eq!(budget.used(), id.len());
        drop(error);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn task_wait_reuses_only_the_id_bytes_and_preserves_recovery_on_exhaustion() {
        let seed = || TaskSeed {
            task_id: "t".repeat(4096),
            status: TaskStatusKind::Working,
            poll_interval_ms: None,
            ttl_ms: None,
        };
        let bytes = 3 * 4096;
        for response_bytes in [4096 + 256, bytes + 1024] {
            let budget = ByteBudget::new(bytes.max(response_bytes));
            let response = budget.try_acquire(response_bytes).unwrap();
            let (seed, id, lease) = seed().retain_for_poll(response).unwrap();
            assert_eq!(id, seed.task_id);
            assert_eq!(budget.used(), bytes);
            drop((seed, id, lease));
            assert_eq!(budget.used(), 0);
        }

        let budget = ByteBudget::new(bytes - 1);
        let response = budget.try_acquire(4096 + 256).unwrap();
        let failed = seed().retain_for_poll(response).unwrap_err();
        assert_eq!(failed.kind, "memory_limit_exceeded");
        assert!(failed.outcome_unknown);
        assert_eq!(failed.data.as_ref().unwrap()["taskId"], seed().task_id);
        assert_eq!(budget.used(), 4096);
        drop(failed);
        assert_eq!(budget.used(), 0);
    }

    fn caps_with_tasks() -> ServerCapabilities {
        let mut caps = ServerCapabilities::default();
        let mut exts = rmcp::model::ExtensionCapabilities::new();
        exts.insert(rmcp::model::TASKS_EXTENSION_ID.to_owned(), Map::new());
        caps.extensions = Some(exts);
        caps
    }

    #[test]
    fn capability_gate_requires_2026_07_28_and_tasks_extension() {
        assert!(check_tasks_capability(None).is_err());

        let mut legacy = InitializeResult::new(caps_with_tasks());
        legacy.protocol_version = ProtocolVersion::V_2025_11_25;
        legacy.server_info = Implementation::new("srv", "1.0");
        let legacy: ServerPeerInfo = legacy.into();
        let err = check_tasks_capability(Some(&legacy)).unwrap_err();
        assert_eq!(err.code, 4);
        assert_eq!(err.kind, "mcp_protocol");
        assert!(!err.outcome_unknown);

        let mut no_tasks = InitializeResult::new(ServerCapabilities::default());
        no_tasks.protocol_version = ProtocolVersion::V_2026_07_28;
        let no_tasks: ServerPeerInfo = no_tasks.into();
        assert_eq!(check_tasks_capability(Some(&no_tasks)).unwrap_err().code, 4);

        let mut ok = InitializeResult::new(caps_with_tasks());
        ok.protocol_version = ProtocolVersion::V_2026_07_28;
        let ok: ServerPeerInfo = ok.into();
        assert!(check_tasks_capability(Some(&ok)).is_ok());
    }

    #[test]
    fn mismatched_response_retains_only_the_requested_id_charge() {
        let id = "é".repeat(2048);
        let http_bytes = 2 * id.len() + 5 * routing_header_payload_bound(&id);
        for bytes in [id.len(), http_bytes] {
            let budget = ByteBudget::new(bytes);
            let err = task_id_mismatch(&id, budget.try_acquire(bytes).unwrap());
            assert_eq!(err.data.as_ref().unwrap()["taskId"], id);
            assert_eq!(budget.used(), id.len());
            drop(err);
            assert_eq!(budget.used(), 0);
        }
    }

    #[tokio::test]
    async fn owns_task_non_working_seed_still_fetches_payload_and_preserves_uncertain_on_error() {
        let polls = Arc::new(AtomicUsize::new(0));
        let seed = TaskSeed {
            task_id: "t-ttl0".into(),
            status: TaskStatusKind::Completed,
            poll_interval_ms: None,
            ttl_ms: Some(0),
        };
        let polls_c = polls.clone();
        let err = poll_task_to_completion(
            Some(seed),
            "t-ttl0".into(),
            true,
            TaskPollBudgets {
                step_idle: Duration::from_secs(5),
                hard_deadline: None,
            },
            CancellationToken::new(),
            move |_| {
                let polls = polls_c.clone();
                async move {
                    polls.fetch_add(1, Ordering::SeqCst);
                    Err(Failure::new(4, "mcp_protocol", "task expired"))
                }
            },
            |_| async {},
        )
        .await
        .unwrap_err();

        assert_eq!(polls.load(Ordering::SeqCst), 1);
        assert_eq!(err.code, 4);
        assert!(err.outcome_unknown);
        assert_eq!(err.data.unwrap()["taskId"], "t-ttl0");
    }

    #[tokio::test]
    async fn large_task_diagnostics_bound_previews_and_move_full_fields() {
        let id = "大".repeat(4096);
        let text = "x".repeat(8192);
        let status = TaskStatusKind::Working;
        for error in [
            make_timeout_failure(&id, true, status),
            make_cancelled_failure(&id, true, status),
        ] {
            assert!(error.message.len() < 1200);
            assert_eq!(error.data.unwrap()["taskId"], id);
        }
        for (status, key) in [
            (TaskStatusKind::Failed, "error"),
            (TaskStatusKind::InputRequired, "inputRequests"),
        ] {
            let mut payload = serde_json::json!({key: {"message":text}});
            let address = payload[key]["message"].as_str().unwrap().as_ptr();
            let error = poll_task_to_completion(
                None,
                id.clone(),
                true,
                TaskPollBudgets {
                    step_idle: Duration::from_secs(1),
                    hard_deadline: None,
                },
                CancellationToken::new(),
                |_| std::future::ready(Ok(snapshot(&id, status, payload.take()))),
                |_| async { panic!("unexpected cancellation") },
            )
            .await
            .unwrap_err();
            assert!(error.message.len() < 2200);
            let data = error.data.unwrap();
            assert_eq!(data["taskId"], id);
            let full = error.rpc_error.as_deref().unwrap_or(&data[key]);
            assert_eq!(full["message"], text);
            assert_eq!(full["message"].as_str().unwrap().as_ptr(), address);
        }
    }

    #[tokio::test]
    async fn terminal_states_enforce_outcome_unknown_and_no_cancel_on_input_required() {
        for owns_task in [true, false] {
            // Completed
            let ok = poll_task_to_completion(
                None,
                "t-ok".into(),
                owns_task,
                TaskPollBudgets {
                    step_idle: Duration::from_secs(5),
                    hard_deadline: None,
                },
                CancellationToken::new(),
                |_| async {
                    Ok(snapshot(
                        "t-ok",
                        TaskStatusKind::Completed,
                        serde_json::json!({"taskId": "t-ok", "status": "completed", "result": {"content": []}}),
                    ))
                },
                |_| async {},
            )
            .await
            .unwrap();
            assert_eq!(ok.status, TaskStatusKind::Completed);

            // Failed
            let failed = poll_task_to_completion(
                None,
                "t-fail".into(),
                owns_task,
                TaskPollBudgets {
                    step_idle: Duration::from_secs(5),
                    hard_deadline: None,
                },
                CancellationToken::new(),
                |_| async {
                    Ok(snapshot(
                        "t-fail",
                        TaskStatusKind::Failed,
                        serde_json::json!({"taskId": "t-fail", "status": "failed", "error": {"code": -32000, "message": "boom"}}),
                    ))
                },
                |_| async {},
            )
            .await
            .unwrap_err();
            assert_eq!(failed.code, 4);
            assert_eq!(failed.kind, "task_failed");
            assert_eq!(failed.outcome_unknown, owns_task);
            assert_eq!(failed.data.unwrap()["taskId"], "t-fail");
            assert_eq!(failed.rpc_error.unwrap()["message"], "boom");

            // Cancelled
            let cancelled = poll_task_to_completion(
                None,
                "t-can".into(),
                owns_task,
                TaskPollBudgets {
                    step_idle: Duration::from_secs(5),
                    hard_deadline: None,
                },
                CancellationToken::new(),
                |_| async {
                    Ok(snapshot(
                        "t-can",
                        TaskStatusKind::Cancelled,
                        serde_json::json!({"taskId": "t-can", "status": "cancelled"}),
                    ))
                },
                |_| async {},
            )
            .await
            .unwrap_err();
            assert_eq!(cancelled.code, 4);
            assert_eq!(cancelled.kind, "cancelled");
            assert_eq!(cancelled.outcome_unknown, owns_task);
            assert_eq!(cancelled.data.unwrap()["taskId"], "t-can");

            // InputRequired must NOT call cancel_once
            let cancel_calls = Arc::new(AtomicUsize::new(0));
            let cancel_calls_c = cancel_calls.clone();
            let input_req = poll_task_to_completion(
                None,
                "t-in".into(),
                owns_task,
                TaskPollBudgets {
                    step_idle: Duration::from_secs(5),
                    hard_deadline: None,
                },
                CancellationToken::new(),
                |_| async {
                    Ok(snapshot(
                        "t-in",
                        TaskStatusKind::InputRequired,
                        serde_json::json!({"taskId": "t-in", "status": "input_required", "inputRequests": {"q1": {"type": "confirm"}}}),
                    ))
                },
                move |_| {
                    let c = cancel_calls_c.clone();
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                    }
                },
            )
            .await
            .unwrap_err();
            assert_eq!(cancel_calls.load(Ordering::SeqCst), 0);
            assert_eq!(input_req.code, 4);
            assert_eq!(input_req.kind, "input_required");
            assert_eq!(input_req.outcome_unknown, owns_task);
            let data = input_req.data.unwrap();
            assert_eq!(data["taskId"], "t-in");
            assert_eq!(data["status"], "input_required");
            assert_eq!(data["inputRequests"]["q1"]["type"], "confirm");
        }
    }

    #[tokio::test]
    async fn timeout_and_cancel_invoke_cancel_once_only_when_owning_task() {
        for owns_task in [true, false] {
            let cancel_calls = Arc::new(AtomicUsize::new(0));
            let cancel_calls_c = cancel_calls.clone();
            let err = poll_task_to_completion(
                Some(TaskSeed {
                    task_id: "t-to".into(),
                    status: TaskStatusKind::Working,
                    poll_interval_ms: Some(500),
                    ttl_ms: None,
                }),
                "t-to".into(),
                owns_task,
                TaskPollBudgets {
                    step_idle: Duration::from_secs(5),
                    hard_deadline: Some(Instant::now() + Duration::from_millis(20)),
                },
                CancellationToken::new(),
                |_| async {
                    Ok(snapshot(
                        "t-to",
                        TaskStatusKind::Working,
                        serde_json::json!({"taskId": "t-to", "status": "working"}),
                    ))
                },
                move |_| {
                    let c = cancel_calls_c.clone();
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                    }
                },
            )
            .await
            .unwrap_err();
            assert_eq!(err.code, 5);
            assert_eq!(err.kind, "timeout");
            assert_eq!(err.outcome_unknown, owns_task);
            assert_eq!(cancel_calls.load(Ordering::SeqCst), usize::from(owns_task));
            let data = err.data.unwrap();
            assert_eq!(data["taskId"], "t-to");
            if !owns_task {
                assert_eq!(data["status"], "working");
            }

            let cancel_calls = Arc::new(AtomicUsize::new(0));
            let cancel_calls_c = cancel_calls.clone();
            let token = CancellationToken::new();
            let token_c = token.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                token_c.cancel();
            });
            let err = poll_task_to_completion(
                Some(TaskSeed {
                    task_id: "t-int".into(),
                    status: TaskStatusKind::Working,
                    poll_interval_ms: Some(500),
                    ttl_ms: None,
                }),
                "t-int".into(),
                owns_task,
                TaskPollBudgets {
                    step_idle: Duration::from_secs(5),
                    hard_deadline: None,
                },
                token,
                |_| async {
                    Ok(snapshot(
                        "t-int",
                        TaskStatusKind::Working,
                        serde_json::json!({"taskId": "t-int", "status": "working"}),
                    ))
                },
                move |_| {
                    let c = cancel_calls_c.clone();
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                    }
                },
            )
            .await
            .unwrap_err();
            assert_eq!(err.code, 4);
            assert_eq!(err.kind, "cancelled");
            assert_eq!(err.outcome_unknown, owns_task);
            assert_eq!(cancel_calls.load(Ordering::SeqCst), usize::from(owns_task));
            let data = err.data.unwrap();
            assert_eq!(data["taskId"], "t-int");
            if !owns_task {
                assert_eq!(data["status"], "working");
            }
        }
    }
}
