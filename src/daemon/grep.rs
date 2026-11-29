//! Cross-server tool grep matching, projection, exit-code rules, and daemon concurrency.
use super::error::mcp_error_for_server;
use super::state::{App, ExecuteDeadlines};
use crate::budget::{ByteBudget, ByteLease};
use crate::discovery::safe_text;
use crate::ipc::Failure;
use crate::mcp::{MAX_CONNECT, McpConnection};
use crate::media::InflightBatch;
use futures_util::stream::{self, StreamExt};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{Instant, timeout_at};

pub const MAX_GREP_CONCURRENCY: usize = 4;
pub const MAX_GREP_LIMIT: usize = 1000;
pub const DEFAULT_GREP_LIMIT: usize = 50;
pub const MAX_GREP_DESCRIPTION_CHARS: usize = 256;

const GREP_DEADLINE_MARGIN: Duration = Duration::from_millis(250);
const GREP_SMALL_BUDGET_THRESHOLD: Duration = Duration::from_millis(500);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrepMatch {
    pub server: String,
    pub name: String,
    pub name_matched: bool,
    pub description: String,
    pub annotations: Value,
}

#[derive(Clone, Debug)]
pub struct GrepServerOutcome {
    pub server: String,
    pub matches: Vec<GrepMatch>,
    pub skipped: bool,
    pub error: Option<Failure>,
}

impl GrepServerOutcome {
    pub fn matched(server: String, matches: Vec<GrepMatch>) -> Self {
        Self {
            server,
            matches,
            skipped: false,
            error: None,
        }
    }

    pub fn skipped(server: String) -> Self {
        Self {
            server,
            matches: Vec::new(),
            skipped: true,
            error: None,
        }
    }

    pub fn failed(server: String, error: Failure) -> Self {
        Self {
            server,
            matches: Vec::new(),
            skipped: false,
            error: Some(error),
        }
    }
}

fn truncate_description(raw: &str) -> String {
    safe_text(raw)
        .chars()
        .take(MAX_GREP_DESCRIPTION_CHARS)
        .collect()
}

pub fn collect_matches_from_pages(
    server: &str,
    pages: &[Value],
    pattern: &str,
    case_sensitive: bool,
) -> Vec<GrepMatch> {
    let needle = (!case_sensitive).then(|| pattern.to_lowercase());
    let mut matches = Vec::new();
    for page in pages {
        let Some(tools) = page.get("tools").and_then(Value::as_array) else {
            continue;
        };
        for tool in tools {
            let Some(name) = tool.get("name").and_then(Value::as_str) else {
                continue;
            };
            let raw_desc = tool
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("");
            let (name_matched, desc_matched) = if let Some(needle) = &needle {
                (
                    name.to_lowercase().contains(needle),
                    raw_desc.to_lowercase().contains(needle),
                )
            } else {
                (name.contains(pattern), raw_desc.contains(pattern))
            };
            if !name_matched && !desc_matched {
                continue;
            }
            let annotations = tool
                .get("annotations")
                .filter(|v| !v.is_null())
                .cloned()
                .unwrap_or_else(|| json!({}));
            matches.push(GrepMatch {
                server: server.to_owned(),
                name: name.to_owned(),
                name_matched,
                description: truncate_description(raw_desc),
                annotations,
            });
        }
    }
    matches
}

pub fn build_grep_response(
    pattern: &str,
    limit: usize,
    mut outcomes: Vec<GrepServerOutcome>,
    budget: &Arc<ByteBudget>,
) -> std::result::Result<(Value, ByteLease), Failure> {
    outcomes.sort_by(|a, b| a.server.cmp(&b.server));

    let mut all_matches = Vec::new();
    let mut searched_servers = Vec::new();
    let mut skipped_servers = Vec::new();
    let mut errors = Vec::new();

    for outcome in outcomes {
        if outcome.skipped {
            skipped_servers.push(outcome.server);
            continue;
        }
        searched_servers.push(outcome.server.clone());
        if let Some(err) = outcome.error {
            errors.push(json!({
                "server": outcome.server,
                "error": {
                    "code": err.code,
                    "kind": err.kind,
                    "message": err.message,
                }
            }));
        } else {
            all_matches.extend(outcome.matches);
        }
    }

    all_matches.sort_by(|a, b| {
        a.server
            .cmp(&b.server)
            .then_with(|| b.name_matched.cmp(&a.name_matched))
            .then_with(|| a.name.cmp(&b.name))
    });

    let total_matches = all_matches.len();
    let truncated = total_matches > limit;
    all_matches.truncate(limit);

    let matches_json: Vec<Value> = all_matches
        .into_iter()
        .map(|m| {
            json!({
                "server": m.server,
                "name": m.name,
                "description": m.description,
                "annotations": m.annotations,
            })
        })
        .collect();

    let value = json!({
        "pattern": pattern,
        "matches": matches_json,
        "totalMatches": total_matches,
        "truncated": truncated,
        "searchedServers": searched_servers,
        "skippedServers": skipped_servers,
        "errors": errors,
    });

    let bytes = crate::json::serialized_len(&value)
        .map_err(|e| Failure::new(1, "internal", format!("cannot size grep response: {e}")))?;
    let lease = budget.try_acquire(bytes).ok_or_else(|| {
        Failure::new(
            1,
            "memory_limit_exceeded",
            "grep response exceeds the active memory limit",
        )
    })?;
    Ok((value, lease))
}

/// Exit code priority per spec §3.4.3: `0` if at least one server succeeded (or all were skipped
/// with no errors), `5` if zero succeeded and every error is a timeout (`code == 5`), else `4`.
pub fn grep_exit_code(value: &Value) -> i32 {
    let searched = value
        .get("searchedServers")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let errors = value
        .get("errors")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if errors.is_empty() || searched > errors.len() {
        return 0;
    }
    let all_timeouts = errors.iter().all(|entry| {
        entry
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_i64)
            == Some(5)
    });
    if all_timeouts { 5 } else { 4 }
}

pub(super) fn grep_subtask_deadline(pre_dispatch: Instant) -> Instant {
    let now = Instant::now();
    let remaining = pre_dispatch.saturating_duration_since(now);
    let margin = if remaining <= GREP_SMALL_BUDGET_THRESHOLD {
        remaining / 2
    } else {
        GREP_DEADLINE_MARGIN
    };
    now + remaining.saturating_sub(margin)
}

pub(super) struct ToolsGrepParams<'a> {
    pub(super) pattern: &'a str,
    pub(super) servers: &'a [String],
    pub(super) connected_only: bool,
    pub(super) case_sensitive: bool,
    pub(super) limit: usize,
    pub(super) refresh: bool,
    pub(super) deadlines: ExecuteDeadlines,
}

impl App {
    pub(super) async fn execute_tools_grep(
        &self,
        params: ToolsGrepParams<'_>,
    ) -> std::result::Result<(Value, ByteLease, Option<InflightBatch>), Failure> {
        let targets: Vec<String> = if params.servers.is_empty() {
            self.config
                .config
                .servers
                .iter()
                .filter(|(_, cfg)| cfg.enabled())
                .map(|(name, _)| name.clone())
                .collect()
        } else {
            let unique: BTreeSet<String> = params.servers.iter().cloned().collect();
            unique.into_iter().collect()
        };

        let grep_deadline = grep_subtask_deadline(params.deadlines.pre_dispatch);
        let outcomes: Vec<GrepServerOutcome> = stream::iter(targets)
            .map(|server| self.grep_one_server(server, &params, grep_deadline))
            .buffer_unordered(MAX_GREP_CONCURRENCY)
            .collect()
            .await;

        let (value, lease) =
            build_grep_response(params.pattern, params.limit, outcomes, &self.options.budget)?;
        Ok((value, lease, None))
    }

    async fn grep_one_server(
        &self,
        server: String,
        params: &ToolsGrepParams<'_>,
        grep_deadline: Instant,
    ) -> GrepServerOutcome {
        let ToolsGrepParams {
            pattern,
            connected_only,
            case_sensitive,
            refresh,
            ..
        } = *params;
        let Some(server_state) = self.servers.get(&server) else {
            return GrepServerOutcome::failed(
                server.clone(),
                Failure::new(2, "unknown_server", format!("unknown server {server:?}")),
            );
        };

        if connected_only {
            let Ok(mut state) = server_state.try_lock() else {
                return GrepServerOutcome::skipped(server);
            };
            if state.lost || state.connection.is_none() {
                return GrepServerOutcome::skipped(server);
            }
            if state
                .connection
                .as_ref()
                .is_some_and(McpConnection::is_closed)
            {
                state.mark_lost();
                return GrepServerOutcome::skipped(server);
            }
            state.evict_expired_tool_cache();
            if !refresh && let Some(conn) = state.connection.as_ref() {
                if let Some(catalog) = conn.fresh_tool_catalog() {
                    drop(state);
                    let matches = collect_matches_from_pages(
                        &server,
                        catalog.pages(),
                        pattern,
                        case_sensitive,
                    );
                    return GrepServerOutcome::matched(server, matches);
                }
                if conn.is_closed() {
                    state.mark_lost();
                    return GrepServerOutcome::skipped(server);
                }
            }
            let _work = match timeout_at(grep_deadline, self.work.acquire()).await {
                Ok(Ok(permit)) => permit,
                Ok(Err(_)) => {
                    return GrepServerOutcome::failed(
                        server,
                        Failure::new(1, "stopping", "daemon is stopping"),
                    );
                }
                Err(_) => {
                    return GrepServerOutcome::failed(
                        server,
                        Failure::new(5, "timeout", "grep timed out while queued"),
                    );
                }
            };
            if Instant::now() >= grep_deadline {
                return GrepServerOutcome::failed(
                    server,
                    Failure::new(5, "timeout", "grep deadline exceeded"),
                );
            }
            let conn = state.connection.as_ref().expect("checked connected server");
            let res = conn.cached_tool_catalog(refresh, grep_deadline).await;
            if conn.is_closed() {
                state.mark_lost();
            }
            drop(_work);
            drop(state);
            return match res {
                Ok(catalog) => {
                    let matches = collect_matches_from_pages(
                        &server,
                        catalog.pages(),
                        pattern,
                        case_sensitive,
                    );
                    GrepServerOutcome::matched(server, matches)
                }
                Err(err) => {
                    let failure = mcp_error_for_server(err, false, Some(&server));
                    GrepServerOutcome::failed(server, failure)
                }
            };
        }

        let mut state = match timeout_at(grep_deadline, server_state.lock()).await {
            Ok(guard) => guard,
            Err(_) => {
                return GrepServerOutcome::failed(
                    server,
                    Failure::new(5, "timeout", "grep timed out waiting for server lock"),
                );
            }
        };
        state.evict_expired_tool_cache();
        if state.lost
            || state
                .connection
                .as_ref()
                .is_some_and(McpConnection::is_closed)
        {
            let err = state.session_lost(&server).await;
            return GrepServerOutcome::failed(server, err);
        }

        // Cache-hit fast path: borrow Arc<CachedToolCatalog> without taking self.work.
        if !refresh && let Some(conn) = state.connection.as_ref() {
            if let Some(catalog) = conn.fresh_tool_catalog() {
                drop(state);
                let matches =
                    collect_matches_from_pages(&server, catalog.pages(), pattern, case_sensitive);
                return GrepServerOutcome::matched(server, matches);
            }
            if conn.is_closed() {
                let err = state.session_lost(&server).await;
                return GrepServerOutcome::failed(server, err);
            }
        }

        let _work = match timeout_at(grep_deadline, self.work.acquire()).await {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) => {
                return GrepServerOutcome::failed(
                    server,
                    Failure::new(1, "stopping", "daemon is stopping"),
                );
            }
            Err(_) => {
                return GrepServerOutcome::failed(
                    server,
                    Failure::new(5, "timeout", "grep timed out while queued"),
                );
            }
        };
        if Instant::now() >= grep_deadline {
            return GrepServerOutcome::failed(
                server,
                Failure::new(5, "timeout", "grep deadline exceeded"),
            );
        }
        if state.connection.is_none() {
            let connect_budget = grep_deadline
                .saturating_duration_since(Instant::now())
                .min(MAX_CONNECT);
            if connect_budget.is_zero() {
                return GrepServerOutcome::failed(
                    server,
                    Failure::new(5, "timeout", "grep deadline exceeded before connecting"),
                );
            }
            let config = &self.config.config.servers[&server];
            match McpConnection::connect_with_limits(
                config,
                connect_budget,
                self.options.mcp_limits.clone(),
            )
            .await
            {
                Ok(connection) => {
                    state.connection = Some(connection);
                    state.conn_id = state.conn_id.wrapping_add(1);
                }
                Err(err) => {
                    let failure = mcp_error_for_server(err, false, Some(&server));
                    return GrepServerOutcome::failed(server, failure);
                }
            }
        }
        let conn = state
            .connection
            .as_ref()
            .expect("connection was established");
        let res = conn.cached_tool_catalog(refresh, grep_deadline).await;
        if conn.is_closed() {
            state.mark_lost();
        }
        drop(_work);
        drop(state);
        match res {
            Ok(catalog) => {
                let matches =
                    collect_matches_from_pages(&server, catalog.pages(), pattern, case_sensitive);
                GrepServerOutcome::matched(server, matches)
            }
            Err(err) => {
                let failure = mcp_error_for_server(err, false, Some(&server));
                GrepServerOutcome::failed(server, failure)
            }
        }
    }
}
