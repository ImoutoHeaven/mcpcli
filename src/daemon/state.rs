//! Daemon configuration options, server/cancellation state, and `App` lifecycle helpers.
use super::error::mcp_error_for_server;
use crate::budget::ByteBudget;
use crate::config::LoadedConfig;
use crate::ipc::{self, Failure, Response, StreamFrame, StreamFrameKind};
use crate::mcp::{MAX_CONNECT, McpConnection, McpEventsClient, McpLimits};
use crate::media::MediaStore;
use crate::runtime::{Paths, State};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::{Mutex, OwnedMutexGuard, Semaphore, oneshot};
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::CancellationToken;

pub(super) const MAX_CONNECTIONS: usize = 32;
pub(super) const MAX_CONTROL_CONNECTIONS: usize = 8;
pub(super) const MAX_IN_FLIGHT: usize = 8;
pub(super) const MAX_EVENT_STREAMS: usize = 32;
pub(super) const MAX_TASK_WAITERS: usize = 24;
pub(super) const DUAL_CLOCK_OUTER_GRACE: Duration = Duration::from_secs(3);
pub(super) const FRAME_WAIT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct DaemonOptions {
    pub frame_wait: Duration,
    pub idle_timeout: Duration,
    pub response_limit: usize,
    pub budget: Arc<ByteBudget>,
    pub media: MediaStore,
    pub mcp_limits: McpLimits,
}

impl Default for DaemonOptions {
    fn default() -> Self {
        Self {
            frame_wait: FRAME_WAIT,
            idle_timeout: ipc::TRANSFER_IDLE_TIMEOUT,
            response_limit: ipc::RESPONSE_LIMIT,
            budget: ByteBudget::global().clone(),
            media: MediaStore::default(),
            mcp_limits: McpLimits::default(),
        }
    }
}

pub(super) struct ServerState {
    pub(super) connection: Option<McpConnection>,
    pub(super) conn_id: u64,
    pub(super) lost: bool,
    // A committed reload permanently removes this state from the registry.
    pub(super) retired: bool,
    pub(super) calls: u64,
    pub(super) streams_cancel: CancellationToken,
}

impl ServerState {
    pub(super) fn mark_lost(&mut self) {
        self.lost = true;
        self.streams_cancel.cancel();
        if let Some(connection) = &self.connection {
            connection.clear_tool_cache();
        }
    }

    pub(super) fn evict_expired_tool_cache(&self) {
        if let Some(connection) = &self.connection {
            connection.evict_expired_tool_cache();
        }
    }

    pub(super) async fn session_lost(&mut self, server: &str) -> Failure {
        self.mark_lost();
        let mut failure = if let Some(connection) = &self.connection {
            mcp_error_for_server(connection.closed_error().await, false, Some(server))
        } else {
            Failure::new(
                6,
                "session_lost",
                format!(
                    "server {server:?} disconnected; state may be lost. Run reset {server} before opening a new connection"
                ),
            )
        };
        failure.code = 6;
        failure.kind = "session_lost".into();
        failure
    }
}

impl Default for ServerState {
    fn default() -> Self {
        Self {
            connection: None,
            conn_id: 0,
            lost: false,
            retired: false,
            calls: 0,
            streams_cancel: CancellationToken::new(),
        }
    }
}

#[derive(Default)]
pub(super) struct CallCancelState {
    next_id: u64,
    active: HashMap<u64, CancellationToken>,
    force_resets: usize,
}

pub(super) type CallCancelSlot = Arc<std::sync::Mutex<CallCancelState>>;

pub(super) struct CallCancelRegistration {
    slot: CallCancelSlot,
    id: u64,
}

impl CallCancelRegistration {
    pub(super) fn register(
        slot: &CallCancelSlot,
        token: CancellationToken,
    ) -> (Self, CancellationToken) {
        let mut state = slot.lock().unwrap_or_else(|p| p.into_inner());
        state.next_id = state.next_id.wrapping_add(1);
        let id = state.next_id;
        if state.force_resets > 0 {
            token.cancel();
        }
        state.active.insert(id, token.clone());
        (
            Self {
                slot: slot.clone(),
                id,
            },
            token,
        )
    }
}

impl Drop for CallCancelRegistration {
    fn drop(&mut self) {
        self.slot
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .active
            .remove(&self.id);
    }
}

pub(super) struct ForceResetCancellation {
    slot: CallCancelSlot,
}

impl ForceResetCancellation {
    pub(super) fn begin(slot: &CallCancelSlot) -> Self {
        let mut state = slot.lock().unwrap_or_else(|p| p.into_inner());
        state.force_resets += 1;
        for token in state.active.values() {
            token.cancel();
        }
        Self { slot: slot.clone() }
    }
}

impl Drop for ForceResetCancellation {
    fn drop(&mut self) {
        self.slot
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .force_resets -= 1;
    }
}

#[derive(Clone, Default)]
pub(super) struct ServerEntry {
    pub(super) state: Arc<Mutex<ServerState>>,
    pub(super) cancel: CallCancelSlot,
}

pub(super) struct Registry {
    pub(super) config: LoadedConfig,
    pub(super) servers: BTreeMap<String, ServerEntry>,
}

impl Registry {
    pub(super) fn from_config(config: LoadedConfig) -> Self {
        let servers = config
            .config
            .servers
            .keys()
            .map(|name| (name.clone(), ServerEntry::default()))
            .collect();
        Self { config, servers }
    }
}

pub(super) struct ReloadReady {
    reload_guard: OwnedMutexGuard<()>,
    force: bool,
    force_cancels: Vec<ForceResetCancellation>,
    displaced_guards: Vec<(String, OwnedMutexGuard<ServerState>)>,
    new_config: LoadedConfig,
    old_reg: Arc<Registry>,
    added: Vec<String>,
    removed: Vec<String>,
    modified: Vec<String>,
    disabled: Vec<String>,
    unchanged: Vec<String>,
}

pub(super) enum ReloadPrepared {
    NoOp(Value),
    Ready(Box<ReloadReady>),
}

#[derive(Clone, Copy)]
pub(super) struct ExecuteDeadlines {
    pub(super) pre_dispatch: Instant,
    pub(super) call_idle: Duration,
    pub(super) call_hard: Option<Instant>,
}

pub(super) struct EventSession {
    pub(super) client: McpEventsClient,
    pub(super) cancel: CancellationToken,
    server_state: Arc<Mutex<ServerState>>,
    conn_id: u64,
}

impl EventSession {
    pub(super) fn mark_lost_if_closed(&self) -> bool {
        if !self.client.is_closed() {
            return false;
        }
        // A long call can own this lock. Wake this connection's streams immediately.
        // The next request also checks is_closed if we cannot update the state now.
        self.cancel.cancel();
        if let Ok(mut state) = self.server_state.try_lock()
            && state.conn_id == self.conn_id
            && !state.lost
            && state
                .connection
                .as_ref()
                .is_some_and(McpConnection::is_closed)
        {
            state.mark_lost();
        }
        true
    }
}

pub(super) struct App {
    pub(super) paths: Paths,
    pub(super) state: State,
    pub(super) options: DaemonOptions,
    pub(super) registry: RwLock<Arc<Registry>>,
    pub(super) reload_lock: Arc<Mutex<()>>,
    pub(super) work: Semaphore,
    pub(super) event_streams: Semaphore,
    pub(super) task_waiters: Arc<Semaphore>,
    pub(super) shutdown: CancellationToken,
}

impl App {
    pub(super) fn registry_snapshot(&self) -> Arc<Registry> {
        Arc::clone(
            &self
                .registry
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

    pub(super) fn response(&self, result: std::result::Result<Value, Failure>) -> Response {
        let (result, error) = match result {
            Ok(v) => (Some(v), None),
            Err(e) => (None, Some(e)),
        };
        Response {
            protocol: ipc::PROTOCOL,
            namespace: self.paths.namespace.clone(),
            build: self.paths.build.clone(),
            epoch: self.state.epoch.clone(),
            result,
            error,
        }
    }
    pub(super) fn status(&self) -> Value {
        let reg = self.registry_snapshot();
        let servers: BTreeMap<_, _> = reg
            .servers
            .iter()
            .map(|(name, entry)| {
                let value = if reg
                    .config
                    .config
                    .servers
                    .get(name)
                    .is_some_and(|cfg| !cfg.enabled())
                {
                    json!({"state": "disabled", "calls": 0})
                } else {
                    match entry.state.try_lock() {
                        Ok(state) => {
                            state.evict_expired_tool_cache();
                            json!({
                                "state": if state.lost {
                                    "lost"
                                } else {
                                    match &state.connection {
                                        Some(c) if c.is_closed() => "lost",
                                        Some(_) => "connected",
                                        None => "lazy",
                                    }
                                },
                                "calls": state.calls
                            })
                        }
                        Err(_) => json!({"state": "busy"}),
                    }
                };
                (name.clone(), value)
            })
            .collect();
        json!({"running":true,"pid":self.state.pid,"epoch":self.state.epoch,
            "session":self.paths.session,"namespace":self.paths.namespace,"version":env!("CARGO_PKG_VERSION"),
            "config_digest":reg.config.digest,"build":self.paths.build,
            "started_unix_ms":self.state.started_unix_ms,"servers":servers,
            "endpoint":self.paths.socket,"control_endpoint":self.paths.control_socket})
    }

    pub(super) fn stream_frame(&self, kind: StreamFrameKind) -> StreamFrame {
        StreamFrame {
            protocol: ipc::PROTOCOL,
            namespace: self.paths.namespace.clone(),
            build: self.paths.build.clone(),
            epoch: self.state.epoch.clone(),
            kind,
        }
    }

    pub(super) async fn ensure_events_client(
        &self,
        reg: &Registry,
        server: &str,
        deadline: Instant,
    ) -> std::result::Result<EventSession, Failure> {
        let entry = reg.servers.get(server).ok_or_else(|| {
            Failure::new(2, "unknown_server", format!("unknown server {server:?}"))
        })?;
        let queued_timeout =
            || Failure::new(5, "timeout", "request deadline exceeded while queued");
        let mut state = timeout_at(deadline, entry.state.lock())
            .await
            .map_err(|_| queued_timeout())?;
        state.evict_expired_tool_cache();
        if Instant::now() >= deadline {
            return Err(queued_timeout());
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
            let _work = timeout_at(deadline, self.work.acquire())
                .await
                .map_err(|_| queued_timeout())?
                .map_err(|_| Failure::new(1, "stopping", "daemon is stopping"))?;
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
            state.connection = Some(
                McpConnection::connect_with_limits(config, budget, self.options.mcp_limits.clone())
                    .await
                    .map_err(|e| mcp_error_for_server(e, false, Some(server)))?,
            );
            state.conn_id = state.conn_id.wrapping_add(1);
        }
        let client = state
            .connection
            .as_ref()
            .expect("connection was established")
            .events_client();
        Ok(EventSession {
            client,
            cancel: state.streams_cancel.clone(),
            server_state: entry.state.clone(),
            conn_id: state.conn_id,
        })
    }

    pub(super) async fn reload_prepare(
        &self,
        force: bool,
        phase1_deadline: Instant,
    ) -> std::result::Result<ReloadPrepared, Failure> {
        let reload_guard = self.reload_lock.clone().try_lock_owned().map_err(|_| {
            Failure::new(
                4,
                "reload_in_progress",
                "a daemon reload is already in progress",
            )
        })?;

        let config_path = self.paths.config.clone();
        let load_fut = tokio::task::spawn_blocking(move || LoadedConfig::load(&config_path));
        let load_res = tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => {
                return Err(Failure::new(4, "stopping", "daemon is stopping"));
            }
            res = timeout_at(phase1_deadline, load_fut) => res,
        };
        let new_config = match load_res {
            Ok(Ok(Ok(config))) => config,
            Ok(Ok(Err(load_err))) => {
                return Err(Failure::new(2, "configuration", format!("{load_err:#}")));
            }
            Ok(Err(_)) => {
                return Err(Failure::new(
                    1,
                    "internal",
                    "configuration loader task failed",
                ));
            }
            Err(_) => {
                return Err(Failure::new(
                    5,
                    "timeout",
                    "timed out loading configuration",
                ));
            }
        };

        let old_reg = self.registry_snapshot();
        if new_config.digest == old_reg.config.digest {
            let unchanged: Vec<String> = old_reg.servers.keys().cloned().collect();
            return Ok(ReloadPrepared::NoOp(json!({
                "reloaded": false,
                "config_digest": old_reg.config.digest,
                "added": [],
                "removed": [],
                "modified": [],
                "disabled": [],
                "unchanged": unchanged,
                "cleanup_warnings": [],
            })));
        }

        let old_servers = &old_reg.config.config.servers;
        let new_servers = &new_config.config.servers;
        let all_names: BTreeSet<&String> = old_servers.keys().chain(new_servers.keys()).collect();

        let mut unchanged = Vec::new();
        let mut added = Vec::new();
        let mut removed = Vec::new();
        let mut disabled = Vec::new();
        let mut modified = Vec::new();
        let mut displaced: Vec<(String, Arc<Mutex<ServerState>>, CallCancelSlot)> = Vec::new();

        for name in all_names {
            match (old_servers.get(name), new_servers.get(name)) {
                (Some(old), None) => {
                    removed.push(name.clone());
                    if old.enabled()
                        && let Some(entry) = old_reg.servers.get(name)
                    {
                        displaced.push((name.clone(), entry.state.clone(), entry.cancel.clone()));
                    }
                }
                (None, Some(_)) => {
                    added.push(name.clone());
                }
                (Some(old), Some(new)) => match (old.enabled(), new.enabled()) {
                    (false, false) => unchanged.push(name.clone()),
                    (false, true) => added.push(name.clone()),
                    (true, false) => {
                        disabled.push(name.clone());
                        if let Some(entry) = old_reg.servers.get(name) {
                            displaced.push((
                                name.clone(),
                                entry.state.clone(),
                                entry.cancel.clone(),
                            ));
                        }
                    }
                    (true, true) => {
                        if old.connection_eq(new) {
                            unchanged.push(name.clone());
                        } else {
                            modified.push(name.clone());
                            if let Some(entry) = old_reg.servers.get(name) {
                                displaced.push((
                                    name.clone(),
                                    entry.state.clone(),
                                    entry.cancel.clone(),
                                ));
                            }
                        }
                    }
                },
                (None, None) => unreachable!(),
            }
        }

        let force_cancels: Vec<ForceResetCancellation> = if force {
            displaced
                .iter()
                .map(|(_, _, cancel)| ForceResetCancellation::begin(cancel))
                .collect()
        } else {
            Vec::new()
        };

        let mut displaced_guards = Vec::with_capacity(displaced.len());
        for (name, state, _) in displaced {
            let guard = tokio::select! {
                biased;
                _ = self.shutdown.cancelled() => {
                    return Err(Failure::new(4, "stopping", "daemon is stopping"));
                }
                res = timeout_at(phase1_deadline, state.lock_owned()) => match res {
                    Ok(guard) => guard,
                    Err(_) => {
                        return Err(Failure::new(
                            5,
                            "timeout",
                            "timed out waiting for active calls on modified/removed servers; use --force to cancel them",
                        ));
                    }
                },
            };
            displaced_guards.push((name, guard));
        }

        Ok(ReloadPrepared::Ready(Box::new(ReloadReady {
            reload_guard,
            force,
            force_cancels,
            displaced_guards,
            new_config,
            old_reg,
            added,
            removed,
            modified,
            disabled,
            unchanged,
        })))
    }

    pub(super) fn spawn_reload_commit(
        self: Arc<Self>,
        ready: Box<ReloadReady>,
        reload_deadline: Instant,
    ) -> oneshot::Receiver<std::result::Result<Value, Failure>> {
        let (tx, rx) = oneshot::channel();
        tokio::spawn(async move {
            let ReloadReady {
                reload_guard,
                force,
                force_cancels,
                displaced_guards,
                new_config,
                old_reg,
                added,
                removed,
                modified,
                disabled,
                unchanged,
            } = *ready;

            let (connected, mut lazy): (Vec<_>, Vec<_>) = displaced_guards
                .into_iter()
                .partition(|(_, guard)| guard.connection.is_some());

            enum CloseOutcome {
                Clean,
                Warning(String),
                Error(String),
            }

            let close_results = futures_util::future::join_all(connected.into_iter().map(
                |(name, mut guard)| async move {
                    guard.mark_lost();
                    let outcome = {
                        let conn = guard.connection.as_mut().expect("checked connected");
                        match timeout_at(reload_deadline, conn.close()).await {
                            Ok(Ok(())) => {
                                guard.connection = None;
                                CloseOutcome::Clean
                            }
                            Ok(Err(err)) => {
                                if force && conn.is_local_closed() {
                                    guard.connection = None;
                                    CloseOutcome::Warning(format!(
                                        "server {name:?} reload forced after unconfirmed remote cleanup: {err}"
                                    ))
                                } else {
                                    CloseOutcome::Error(format!("server {name:?}: {err}"))
                                }
                            }
                            Err(_) => {
                                if force && conn.is_local_closed() {
                                    guard.connection = None;
                                    CloseOutcome::Warning(format!(
                                        "server {name:?} reload forced after cleanup timeout"
                                    ))
                                } else {
                                    CloseOutcome::Error(format!(
                                        "server {name:?}: cleanup timed out"
                                    ))
                                }
                            }
                        }
                    };
                    (guard, outcome)
                },
            ))
            .await;

            let mut connected_guards = Vec::with_capacity(close_results.len());
            let mut cleanup_warnings = Vec::new();
            let mut cleanup_errors = Vec::new();
            for (guard, outcome) in close_results {
                connected_guards.push(guard);
                match outcome {
                    CloseOutcome::Clean => {}
                    CloseOutcome::Warning(w) => cleanup_warnings.push(w),
                    CloseOutcome::Error(e) => cleanup_errors.push(e),
                }
            }

            let result = if !cleanup_errors.is_empty() {
                Err(Failure::new(
                    1,
                    "cleanup",
                    format!(
                        "reload cleanup failed: {}; previous configuration remains active",
                        cleanup_errors.join("; ")
                    ),
                ))
            } else {
                for guard in connected_guards
                    .iter_mut()
                    .chain(lazy.iter_mut().map(|(_, guard)| guard))
                {
                    guard.retired = true;
                    guard.mark_lost();
                }
                let unchanged_set: BTreeSet<&str> = unchanged.iter().map(String::as_str).collect();
                let mut new_servers = BTreeMap::new();
                for name in new_config.config.servers.keys() {
                    let entry = if unchanged_set.contains(name.as_str()) {
                        old_reg.servers.get(name).cloned().unwrap_or_default()
                    } else {
                        ServerEntry::default()
                    };
                    new_servers.insert(name.clone(), entry);
                }
                let digest = new_config.digest.clone();
                let new_registry = Arc::new(Registry {
                    config: new_config,
                    servers: new_servers,
                });
                {
                    let mut reg = self
                        .registry
                        .write()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    *reg = new_registry;
                }
                Ok(json!({
                    "reloaded": true,
                    "config_digest": digest,
                    "added": added,
                    "removed": removed,
                    "modified": modified,
                    "disabled": disabled,
                    "unchanged": unchanged,
                    "cleanup_warnings": cleanup_warnings,
                }))
            };

            drop(connected_guards);
            drop(lazy);
            drop(force_cancels);
            drop(reload_guard);
            let _ = tx.send(result);
        });
        rx
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerConfig;

    #[tokio::test]
    async fn mark_lost_clears_tool_cache_and_releases_byte_lease() {
        let python = std::env::var("MCPCLI_TEST_PYTHON")
            .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into());
        let temp = tempfile::tempdir().unwrap();
        let script = temp.path().join("mark_lost_server.py");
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
        let budget = ByteBudget::new(256 * 1024);
        let cfg = ServerConfig::Stdio {
            command: python,
            args: vec![script.display().to_string()],
            env: BTreeMap::new(),
            cwd: None,
            description: None,
            enabled: true,
            timeout: None,
        };
        let limits = McpLimits {
            budget: budget.clone(),
            ..McpLimits::default()
        };
        let conn = McpConnection::connect_with_limits(&cfg, Duration::from_secs(5), limits)
            .await
            .unwrap();
        let baseline = budget.used();
        let tools = conn.list_tools(Duration::from_secs(5)).await.unwrap();
        drop(tools);
        let cached_used = budget.used();
        assert!(
            cached_used > baseline + 1024,
            "expected cached tool catalog to retain a ByteLease (baseline={baseline}, cached={cached_used})"
        );

        let mut state = ServerState {
            connection: Some(conn),
            ..ServerState::default()
        };
        state.mark_lost();
        assert!(state.lost);
        assert!(state.connection.is_some());
        assert_eq!(
            budget.used(),
            baseline,
            "mark_lost() must release the cached tool catalog ByteLease"
        );
        state.connection.as_mut().unwrap().close().await.unwrap();
        drop(state);
        assert_eq!(budget.used(), 0);
    }
}
