//! Cross-server tool grep matching, projection, exit-code rules, and daemon concurrency.
use super::error::mcp_error_for_server;
use super::state::{App, ExecuteDeadlines, Registry};
use crate::budget::{ByteBudget, ByteLease, Leased};
use crate::discovery::truncate_single_line;
use crate::ipc::Failure;
use crate::mcp::{MAX_CONNECT, McpConnection};
use crate::media::InflightBatch;
use futures_util::stream::{self, StreamExt};
use serde_json::{Map, Value, json};
use std::collections::{BTreeSet, BinaryHeap};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{Instant, timeout_at};

pub const MAX_GREP_CONCURRENCY: usize = 4;
pub const MAX_GREP_LIMIT: usize = 1000;
pub const DEFAULT_GREP_LIMIT: usize = 50;
pub const MAX_GREP_DESCRIPTION_CHARS: usize = 256;
pub const MAX_GREP_PATTERN_BYTES: usize = 4096;
pub const MAX_GREP_SERVER_ARGS: usize = 64;

const GREP_DEADLINE_MARGIN: Duration = Duration::from_millis(250);
const GREP_SMALL_BUDGET_THRESHOLD: Duration = Duration::from_millis(500);

pub fn validate_grep_inputs(
    pattern: &str,
    servers: &[String],
    limit: usize,
) -> std::result::Result<(), Failure> {
    if pattern.is_empty() {
        return Err(Failure::new(
            2,
            "invalid_pattern",
            "grep pattern must not be empty",
        ));
    }
    if pattern.len() > MAX_GREP_PATTERN_BYTES {
        return Err(Failure::new(
            2,
            "invalid_pattern",
            format!("grep pattern exceeds the {MAX_GREP_PATTERN_BYTES} byte limit"),
        ));
    }
    if pattern.contains('\0') {
        return Err(Failure::new(
            2,
            "invalid_pattern",
            "grep pattern must not contain NUL bytes",
        ));
    }
    if !(1..=MAX_GREP_LIMIT).contains(&limit) {
        return Err(Failure::new(
            2,
            "invalid_limit",
            format!("grep limit must be between 1 and {MAX_GREP_LIMIT}"),
        ));
    }
    if servers.len() > MAX_GREP_SERVER_ARGS {
        return Err(Failure::new(
            2,
            "invalid_arguments",
            format!("grep accepts at most {MAX_GREP_SERVER_ARGS} servers"),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrepMatch {
    pub server: String,
    pub name: String,
    pub name_matched: bool,
    pub description: String,
    pub annotations: Value,
}

#[derive(Debug)]
pub struct GrepServerOutcome {
    pub server: String,
    pub matches: Vec<GrepMatch>,
    pub matched_count: usize,
    pub lease: Option<ByteLease>,
    pub skipped: bool,
    pub error: Option<Failure>,
}

impl GrepServerOutcome {
    #[cfg(test)]
    pub fn matched(server: String, matches: Vec<GrepMatch>) -> Self {
        let matched_count = matches.len();
        Self {
            server,
            matches,
            matched_count,
            lease: None,
            skipped: false,
            error: None,
        }
    }

    pub fn matched_leased(
        server: String,
        matches: Vec<GrepMatch>,
        matched_count: usize,
        lease: ByteLease,
    ) -> Self {
        Self {
            server,
            matches,
            matched_count,
            lease: Some(lease),
            skipped: false,
            error: None,
        }
    }

    pub fn skipped(server: String) -> Self {
        Self {
            server,
            matches: Vec::new(),
            matched_count: 0,
            lease: None,
            skipped: true,
            error: None,
        }
    }

    pub fn failed(server: String, error: Failure) -> Self {
        Self {
            server,
            matches: Vec::new(),
            matched_count: 0,
            lease: None,
            skipped: false,
            error: Some(error),
        }
    }
}

const CANDIDATES_FULL: &str = "grep candidate list exceeds the active memory limit";
const MATCHES_FULL: &str = "grep matches exceed the active memory limit";
const RESPONSE_FULL: &str = "grep response exceeds the active memory limit";

fn reserve(lease: &mut ByteLease, bytes: usize, message: &'static str) -> Result<(), Failure> {
    if lease.try_grow(bytes) {
        Ok(())
    } else {
        Err(Failure::new(1, "memory_limit_exceeded", message))
    }
}

fn slots<T>(count: usize, lease: &mut ByteLease, message: &'static str) -> Result<Vec<T>, Failure> {
    let size = std::mem::size_of::<T>();
    reserve(lease, count.saturating_mul(size), message)?;
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| Failure::new(1, "memory_limit_exceeded", message))?;
    reserve(lease, (values.capacity() - count) * size, message)?;
    Ok(values)
}

// The largest key is the worst retained match. Append the original position to
// each key so equal names retain their order without a separate stable sort.
fn keep_best<T: Ord>(
    heap: &mut BinaryHeap<T>,
    lease: &mut ByteLease,
    limit: usize,
    key: T,
) -> Result<(), Failure> {
    if heap.len() == limit {
        if let Some(mut worst) = heap.peek_mut()
            && key < *worst
        {
            *worst = key;
        }
        return Ok(());
    }
    if heap.len() == heap.capacity() {
        // Keep the old allocation charged while growing. If doubling won't fit,
        // try just the one additional slot.
        let size = std::mem::size_of::<T>();
        let old = heap.capacity();
        let mut next = old.saturating_mul(2).max(1).min(limit);
        if !lease.try_grow(next.saturating_mul(size)) {
            next = old + 1;
            reserve(lease, next.saturating_mul(size), CANDIDATES_FULL)?;
        }
        heap.try_reserve_exact(next - old)
            .map_err(|_| Failure::new(1, "memory_limit_exceeded", CANDIDATES_FULL))?;
        lease.shrink_by(old * size);
        reserve(lease, (heap.capacity() - next) * size, CANDIDATES_FULL)?;
    }
    heap.push(key);
    Ok(())
}

fn truncate_description(raw: &str) -> String {
    // The response is charged by serialized length, so discard spare normalization capacity.
    truncate_single_line(raw, MAX_GREP_DESCRIPTION_CHARS)
        .into_boxed_str()
        .into_string()
}

pub fn collect_matches_bounded(
    server: &str,
    pages: &[Value],
    pattern: &str,
    lowered_needle: Option<&str>,
    limit: usize,
    budget: &Arc<ByteBudget>,
) -> std::result::Result<(Vec<GrepMatch>, usize, ByteLease), Failure> {
    let mut candidates_lease = budget.empty_lease();
    let mut candidates = BinaryHeap::new();
    let mut matched_count = 0;
    for (page_index, page) in pages.iter().enumerate() {
        let Some(tools) = page.get("tools").and_then(Value::as_array) else {
            continue;
        };
        for (tool_index, tool) in tools.iter().enumerate() {
            let Some(name) = tool.get("name").and_then(Value::as_str) else {
                continue;
            };
            let raw_desc = tool
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("");
            let matched = if let Some(needle) = lowered_needle {
                let _name_scratch = budget
                    .try_acquire(name.len().saturating_mul(4))
                    .ok_or_else(|| {
                        Failure::new(
                            1,
                            "memory_limit_exceeded",
                            "grep tool matching exceeds the active memory limit",
                        )
                    })?;
                let name_matched = name.to_lowercase().contains(needle);
                drop(_name_scratch);
                if name_matched {
                    Some(true)
                } else {
                    let _desc_scratch = budget
                        .try_acquire(raw_desc.len().saturating_mul(4))
                        .ok_or_else(|| {
                            Failure::new(
                                1,
                                "memory_limit_exceeded",
                                "grep tool matching exceeds the active memory limit",
                            )
                        })?;
                    let desc_matched = raw_desc.to_lowercase().contains(needle);
                    drop(_desc_scratch);
                    desc_matched.then_some(false)
                }
            } else if name.contains(pattern) {
                Some(true)
            } else if raw_desc.contains(pattern) {
                Some(false)
            } else {
                None
            };
            let Some(name_matched) = matched else {
                continue;
            };
            matched_count += 1;
            keep_best(
                &mut candidates,
                &mut candidates_lease,
                limit,
                (!name_matched, name, page_index, tool_index),
            )?;
        }
    }

    let mut matches_lease = budget.empty_lease();
    let mut matches = slots(candidates.len(), &mut matches_lease, MATCHES_FULL)?;
    for (description_match, name, page, index) in candidates.into_sorted_vec() {
        let tool = &pages[page]["tools"][index];
        let raw_desc = tool
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("");
        let raw_annotations = tool.get("annotations").filter(|v| !v.is_null());
        let ann_bytes = match raw_annotations {
            Some(v) => crate::json::serialized_len(v).map_err(|e| {
                Failure::new(1, "internal", format!("cannot size tool annotations: {e}"))
            })?,
            None => 2,
        };
        // A scalar can expand to one escape, with at most four UTF-8 bytes per
        // output scalar. Allow both the growing string and its compact replacement.
        let scratch = raw_desc
            .len()
            .saturating_mul(char::MAX.escape_default().len())
            .min(MAX_GREP_DESCRIPTION_CHARS * 4)
            * 3;
        let entry_bytes = server
            .len()
            .saturating_add(name.len())
            .saturating_add(ann_bytes);
        reserve(
            &mut matches_lease,
            entry_bytes.saturating_add(scratch),
            MATCHES_FULL,
        )?;
        let description = truncate_description(raw_desc);
        matches_lease.shrink_by(scratch - description.capacity());
        let annotations = raw_annotations.cloned().unwrap_or_else(|| json!({}));
        matches.push(GrepMatch {
            server: server.to_owned(),
            name: name.to_owned(),
            name_matched: !description_match,
            description,
            annotations,
        });
    }
    drop(candidates_lease);
    Ok((matches, matched_count, matches_lease))
}

#[cfg(test)]
pub fn collect_matches_from_pages(
    server: &str,
    pages: &[Value],
    pattern: &str,
    case_sensitive: bool,
) -> Vec<GrepMatch> {
    let needle = (!case_sensitive).then(|| pattern.to_lowercase());
    collect_matches_bounded(
        server,
        pages,
        pattern,
        needle.as_deref(),
        usize::MAX,
        ByteBudget::global(),
    )
    .map(|(matches, _, _)| matches)
    .unwrap_or_default()
}

pub fn build_grep_response(
    pattern: &str,
    limit: usize,
    mut outcomes: Vec<GrepServerOutcome>,
    budget: &Arc<ByteBudget>,
) -> std::result::Result<(Value, ByteLease), Failure> {
    // Sort indices to preserve server order without copying entire outcomes.
    let mut workspace = budget.empty_lease();
    let mut order = slots(outcomes.len(), &mut workspace, RESPONSE_FULL)?;
    order.extend(0..outcomes.len());
    order.sort_unstable_by(|&a, &b| outcomes[a].server.cmp(&outcomes[b].server).then(a.cmp(&b)));

    let mut total_matches = 0usize;
    let mut held_lease = budget.empty_lease();
    let skipped = outcomes.iter().filter(|o| o.skipped).count();
    let failed = outcomes
        .iter()
        .filter(|o| !o.skipped && o.error.is_some())
        .count();
    let mut searched_servers = slots(outcomes.len() - skipped, &mut held_lease, RESPONSE_FULL)?;
    let mut skipped_servers = slots(skipped, &mut held_lease, RESPONSE_FULL)?;
    let mut errors = slots(failed, &mut held_lease, RESPONSE_FULL)?;
    let mut best = BinaryHeap::new();

    for (position, &index) in order.iter().enumerate() {
        let outcome = &mut outcomes[index];
        let server = std::mem::take(&mut outcome.server);
        if outcome.skipped {
            skipped_servers.push(Value::String(server));
            continue;
        }
        if let Some(err) = outcome.error.take() {
            if err.kind == "memory_limit_exceeded" {
                return Err(err);
            }
            reserve(&mut held_lease, server.len(), RESPONSE_FULL)?;
            searched_servers.push(Value::String(server.clone()));
            let detail = Map::from_iter([
                ("code".into(), Value::from(err.code)),
                ("kind".into(), Value::String(err.kind)),
                ("message".into(), Value::String(err.message)),
            ]);
            errors.push(Value::Object(Map::from_iter([
                ("server".into(), Value::String(server)),
                ("error".into(), Value::Object(detail)),
            ])));
            continue;
        }
        searched_servers.push(Value::String(server));
        total_matches = total_matches.saturating_add(outcome.matched_count);
        for (row, item) in outcome.matches.iter_mut().enumerate() {
            let key = (
                std::mem::take(&mut item.server),
                !item.name_matched,
                std::mem::take(&mut item.name),
                position,
                row,
            );
            keep_best(&mut best, &mut workspace, limit, key)?;
        }
    }

    // Keep source leases until the selected payloads have moved to their
    // separately reserved result slots. No annotation or description is copied.
    let mut matches = slots(best.len(), &mut held_lease, RESPONSE_FULL)?;
    for (server, _, name, position, row) in best.into_sorted_vec() {
        let item = &mut outcomes[order[position]].matches[row];
        matches.push(Value::Object(Map::from_iter([
            ("server".into(), Value::String(server)),
            ("name".into(), Value::String(name)),
            (
                "description".into(),
                Value::String(std::mem::take(&mut item.description)),
            ),
            ("annotations".into(), item.annotations.take()),
        ])));
    }
    drop(order);
    drop(workspace);
    for outcome in outcomes {
        if let Some(lease) = outcome.lease {
            held_lease.merge(lease);
        }
    }
    let truncated = total_matches > limit;
    let mut value = Value::Object(Map::from_iter([
        ("pattern".into(), Value::String(String::new())),
        ("matches".into(), Value::Array(matches)),
        ("totalMatches".into(), Value::from(total_matches)),
        ("truncated".into(), Value::Bool(truncated)),
        ("searchedServers".into(), Value::Array(searched_servers)),
        ("skippedServers".into(), Value::Array(skipped_servers)),
        ("errors".into(), Value::Array(errors)),
    ]));

    // Reuse the charge for discarded matches before copying the pattern.
    // The empty string above already accounts for the two JSON quotes.
    let size_error = |e| Failure::new(1, "internal", format!("cannot size grep response: {e}"));
    let quoted = crate::json::serialized_len(&pattern).map_err(size_error)?;
    let bytes = crate::json::serialized_len(&value)
        .map_err(size_error)?
        .saturating_add(quoted - 2);
    let additional = bytes.saturating_sub(held_lease.bytes());
    reserve(&mut held_lease, additional, RESPONSE_FULL)?;
    value["pattern"] = Value::from(pattern);
    held_lease.shrink_to(bytes);
    Ok((value, held_lease))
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

pub fn grep_subtask_deadline(pre_dispatch: Instant) -> Instant {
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
        reg: &Registry,
        params: ToolsGrepParams<'_>,
    ) -> std::result::Result<(Value, ByteLease, Option<InflightBatch>), Failure> {
        let targets: Vec<String> = if params.servers.is_empty() {
            reg.config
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

        let mut needle_lease = self.options.budget.empty_lease();
        let lowered_needle = if params.case_sensitive {
            None
        } else {
            if !needle_lease.try_grow(params.pattern.len().saturating_mul(4)) {
                return Err(Failure::new(
                    1,
                    "memory_limit_exceeded",
                    "grep pattern exceeds the active memory limit",
                ));
            }
            Some(params.pattern.to_lowercase())
        };

        let grep_deadline = grep_subtask_deadline(params.deadlines.pre_dispatch);
        let needle = Leased::new(lowered_needle, needle_lease);
        let needle_ref = needle.as_deref();
        let outcomes: Vec<GrepServerOutcome> = stream::iter(targets)
            .map(|server| self.grep_one_server(reg, server, &params, needle_ref, grep_deadline))
            .buffer_unordered(MAX_GREP_CONCURRENCY)
            .collect()
            .await;
        drop(needle);

        let (value, lease) =
            build_grep_response(params.pattern, params.limit, outcomes, &self.options.budget)?;
        Ok((value, lease, None))
    }

    async fn grep_one_server(
        &self,
        reg: &Registry,
        server: String,
        params: &ToolsGrepParams<'_>,
        lowered_needle: Option<&str>,
        grep_deadline: Instant,
    ) -> GrepServerOutcome {
        match timeout_at(
            grep_deadline,
            self.grep_one_server_inner(reg, &server, params, lowered_needle, grep_deadline),
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(_) => GrepServerOutcome::failed(
                server,
                Failure::new(5, "timeout", "grep deadline exceeded"),
            ),
        }
    }

    async fn grep_one_server_inner(
        &self,
        reg: &Registry,
        server: &str,
        params: &ToolsGrepParams<'_>,
        lowered_needle: Option<&str>,
        grep_deadline: Instant,
    ) -> GrepServerOutcome {
        let ToolsGrepParams {
            pattern,
            connected_only,
            limit,
            refresh,
            ..
        } = *params;
        let server_owned = server.to_owned();
        let Some(entry) = reg.servers.get(server) else {
            return GrepServerOutcome::failed(
                server_owned,
                Failure::new(2, "unknown_server", format!("unknown server {server:?}")),
            );
        };
        let server_state = &entry.state;

        let finish_pages = |pages: &[Value]| -> GrepServerOutcome {
            match collect_matches_bounded(
                server,
                pages,
                pattern,
                lowered_needle,
                limit,
                &self.options.budget,
            ) {
                Ok((matches, count, lease)) => {
                    GrepServerOutcome::matched_leased(server.to_owned(), matches, count, lease)
                }
                Err(err) => GrepServerOutcome::failed(server.to_owned(), err),
            }
        };

        if connected_only {
            let Ok(mut state) = server_state.try_lock() else {
                return GrepServerOutcome::skipped(server_owned);
            };
            if state.lost || state.connection.is_none() {
                return GrepServerOutcome::skipped(server_owned);
            }
            if state
                .connection
                .as_ref()
                .is_some_and(McpConnection::is_closed)
            {
                state.mark_lost();
                return GrepServerOutcome::skipped(server_owned);
            }
            state.evict_expired_tool_cache();
            if !refresh && let Some(conn) = state.connection.as_ref() {
                if let Some(catalog) = conn.fresh_tool_catalog() {
                    drop(state);
                    return finish_pages(catalog.pages());
                }
                if conn.is_closed() {
                    state.mark_lost();
                    return GrepServerOutcome::skipped(server_owned);
                }
            }
            let _work = match self.work.acquire().await {
                Ok(permit) => permit,
                Err(_) => {
                    return GrepServerOutcome::failed(
                        server_owned,
                        Failure::new(1, "stopping", "daemon is stopping"),
                    );
                }
            };
            if Instant::now() >= grep_deadline {
                return GrepServerOutcome::failed(
                    server_owned,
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
                Ok(catalog) => finish_pages(catalog.pages()),
                Err(err) => {
                    let failure = mcp_error_for_server(err, false, Some(server));
                    GrepServerOutcome::failed(server_owned, failure)
                }
            };
        }

        let mut state = server_state.lock().await;
        state.evict_expired_tool_cache();
        if state.lost
            || state
                .connection
                .as_ref()
                .is_some_and(McpConnection::is_closed)
        {
            let err = state.session_lost(server).await;
            return GrepServerOutcome::failed(server_owned, err);
        }

        // Cache-hit fast path: borrow Arc<CachedToolCatalog> without taking self.work.
        if !refresh && let Some(conn) = state.connection.as_ref() {
            if let Some(catalog) = conn.fresh_tool_catalog() {
                drop(state);
                return finish_pages(catalog.pages());
            }
            if conn.is_closed() {
                let err = state.session_lost(server).await;
                return GrepServerOutcome::failed(server_owned, err);
            }
        }

        let _work = match self.work.acquire().await {
            Ok(permit) => permit,
            Err(_) => {
                return GrepServerOutcome::failed(
                    server_owned,
                    Failure::new(1, "stopping", "daemon is stopping"),
                );
            }
        };
        if Instant::now() >= grep_deadline {
            return GrepServerOutcome::failed(
                server_owned,
                Failure::new(5, "timeout", "grep deadline exceeded"),
            );
        }
        if state.connection.is_none() {
            let connect_budget = grep_deadline
                .saturating_duration_since(Instant::now())
                .min(MAX_CONNECT);
            if connect_budget.is_zero() {
                return GrepServerOutcome::failed(
                    server_owned,
                    Failure::new(5, "timeout", "grep deadline exceeded before connecting"),
                );
            }
            let config = &reg.config.config.servers[server];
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
                    let failure = mcp_error_for_server(err, false, Some(server));
                    return GrepServerOutcome::failed(server_owned, failure);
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
            Ok(catalog) => finish_pages(catalog.pages()),
            Err(err) => {
                let failure = mcp_error_for_server(err, false, Some(server));
                GrepServerOutcome::failed(server_owned, failure)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::LoadedConfig;
    use crate::daemon::state::{DaemonOptions, Registry};
    use crate::mcp::McpLimits;
    use crate::runtime::{Paths, State};
    use std::sync::RwLock;
    use tokio::sync::{Mutex, Semaphore};
    use tokio_util::sync::CancellationToken;

    #[test]
    fn grep_heap_charges_overlapping_slots_before_growth() {
        let size = std::mem::size_of::<usize>();
        let budget = ByteBudget::new(5 * size);
        let mut lease = budget.empty_lease();
        let mut heap = BinaryHeap::new();
        for key in [3usize, 2] {
            keep_best(&mut heap, &mut lease, 4, key).unwrap();
            assert_eq!(lease.bytes(), heap.capacity() * size);
        }
        // Four slots cannot hold the old two plus a replacement of three.
        let held = budget.try_acquire(size).unwrap();
        let err = keep_best(&mut heap, &mut lease, 4, 1).unwrap_err();
        assert_eq!(err.kind, "memory_limit_exceeded");
        assert_eq!(heap.len(), 2);
        assert_eq!(budget.used(), 3 * size);
        drop(held);
        // Five slots permit exact growth when doubling cannot fit.
        keep_best(&mut heap, &mut lease, 4, 1).unwrap();
        assert_eq!(lease.bytes(), 3 * size);
        assert_eq!(heap.into_sorted_vec(), [1, 2, 3]);
        drop(lease);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn grep_bounds_candidates_by_limit_and_counts_every_match() {
        let tools: Vec<_> = (0..129)
            .rev()
            .map(|i| json!({"name":format!("read_{i:03}")}))
            .collect();
        let pages = [json!({"tools":tools})];
        let budget = ByteBudget::new(4096);
        let (items, total, lease) =
            collect_matches_bounded("s", &pages, "read", None, 1, &budget).unwrap();
        assert_eq!(total, 129);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].name, "read_000");
        assert_eq!(budget.used(), lease.bytes());
        drop((items, lease));
        assert_eq!(budget.used(), 0);
        let zero = ByteBudget::new(0);
        let (items, total, lease) =
            collect_matches_bounded("s", &pages, "read", None, 0, &zero).unwrap();
        assert_eq!(total, 129);
        assert!(items.is_empty());
        assert_eq!(lease.bytes(), 0);
        let err =
            collect_matches_bounded("s", &pages, "read", None, usize::MAX, &budget).unwrap_err();
        assert_eq!(err.kind, "memory_limit_exceeded");
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn grep_preserves_equal_keys_across_pages_and_unsorted_outcomes() {
        let pages = [
            json!({"tools":[{"name":"z","description":"read"},{"name":"read_b","annotations":{"title":"first"}}]}),
            json!({"tools":[{"name":"read_b","annotations":{"title":"second"}},{"name":"read_a"},{"name":"a","description":"read"}]}),
        ];
        let budget = ByteBudget::new(32 << 10);
        for limit in [2, usize::MAX] {
            let (items, total, lease) =
                collect_matches_bounded("s", &pages, "read", None, limit, &budget).unwrap();
            assert_eq!(total, 5);
            assert_eq!(items.len(), limit.min(5));
            assert_eq!(items[0].name, "read_a");
            assert_eq!(items[1].annotations["title"], "first");
            if limit == usize::MAX {
                assert_eq!(items[2].annotations["title"], "second");
                assert_eq!(items[3].name, "a");
                assert_eq!(items[4].name, "z");
            }
            drop((items, lease));
            assert_eq!(budget.used(), 0);
        }

        let outcomes = || {
            let rows = |server, page: &Value| {
                let (mut items, total, lease) = collect_matches_bounded(
                    server,
                    std::slice::from_ref(page),
                    "read",
                    None,
                    usize::MAX,
                    &budget,
                )
                .unwrap();
                items.reverse();
                GrepServerOutcome::matched_leased(server.to_owned(), items, total, lease)
            };
            vec![
                rows("z", &pages[1]),
                rows("s", &pages[0]),
                rows("s", &pages[1]),
            ]
        };
        for limit in [0, 2, usize::MAX] {
            let (result, lease) = build_grep_response("read", limit, outcomes(), &budget).unwrap();
            let items = result["matches"].as_array().unwrap();
            assert_eq!(items.len(), limit.min(8));
            assert_eq!(result["totalMatches"], 8);
            assert_eq!(result["truncated"], limit < 8);
            assert_eq!(result["searchedServers"], json!(["s", "s", "z"]));
            if limit > 0 {
                assert_eq!(items[0]["name"], "read_a");
                assert_eq!(items[1]["annotations"]["title"], "first");
            }
            if limit == usize::MAX {
                assert_eq!(items[2]["annotations"]["title"], "second");
                assert_eq!(items[5]["server"], "z");
            }
            drop((result, lease));
            assert_eq!(budget.used(), 0);
        }
        let rows = outcomes();
        let full = budget.try_acquire(budget.limit() - budget.used()).unwrap();
        let err = build_grep_response("read", 1, rows, &budget).unwrap_err();
        assert_eq!(err.kind, "memory_limit_exceeded");
        assert_eq!(budget.used(), full.bytes());
        drop(full);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn grep_response_reuses_dropped_rows_for_the_escaped_pattern() {
        for pattern in ["r".repeat(128), format!("{}\\\"", "r".repeat(126))] {
            let pages = [json!({"tools":[{"name":pattern}]})];
            // Two source rows, server order, result array slots and one ranked key.
            let peak = 2 * (size_of::<GrepMatch>() + 1 + pattern.len() + 2)
                + 2 * size_of::<usize>()
                + 3 * size_of::<Value>()
                + size_of::<(String, bool, String, usize, usize)>();
            let budget = ByteBudget::new(peak);
            let mut outcomes = Vec::new();
            for server in ["b", "a"] {
                let (items, total, lease) =
                    collect_matches_bounded(server, &pages, &pattern, None, 1, &budget).unwrap();
                outcomes.push(GrepServerOutcome::matched_leased(
                    server.into(),
                    items,
                    total,
                    lease,
                ));
            }
            let (value, lease) = build_grep_response(&pattern, 1, outcomes, &budget).unwrap();
            assert_eq!(value["pattern"], pattern);
            assert_eq!(value["matches"][0]["server"], "a");
            assert_eq!(lease.bytes(), crate::json::serialized_len(&value).unwrap());
            assert_eq!(budget.used(), lease.bytes());
            drop((value, lease));
            assert_eq!(budget.used(), 0);
        }
    }

    #[test]
    fn grep_response_releases_unused_description_capacity() {
        let budget = ByteBudget::new(8192);
        let pages = [json!({"tools": [{"name":"read", "description":format!("Open{:252}", "")}]})];
        let (items, count, lease) =
            collect_matches_bounded("s", &pages, "read", None, 1, &budget).unwrap();
        let outcome = GrepServerOutcome::matched_leased("s".into(), items, count, lease);
        let (response, lease) = build_grep_response("read", 1, vec![outcome], &budget).unwrap();
        let Value::String(desc) = &response["matches"][0]["description"] else {
            panic!("expected a description")
        };
        assert_eq!(desc, "Open");
        assert_eq!(desc.capacity(), desc.len());
        assert_eq!(
            lease.bytes(),
            crate::json::serialized_len(&response).unwrap()
        );
        drop((response, lease));
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn grep_response_moves_selected_annotations_without_copying() {
        let budget = ByteBudget::new(300 << 10);
        let title = "x".repeat(256 << 10);
        let start = title.as_ptr();
        let lease = budget.try_acquire(title.len()).unwrap();
        let mut annotations = json!({});
        annotations["title"] = Value::String(title);
        let item = GrepMatch {
            server: "local".into(),
            name: "read".into(),
            name_matched: true,
            description: "read a file".into(),
            annotations,
        };
        let outcome = GrepServerOutcome::matched_leased("local".into(), vec![item], 1, lease);
        let (response, lease) = build_grep_response("read", 1, vec![outcome], &budget).unwrap();
        let retained = response["matches"][0]["annotations"]["title"]
            .as_str()
            .unwrap();
        assert_eq!(retained.len(), 256 << 10);
        assert_eq!(retained.as_ptr(), start);
        assert_eq!(
            budget.used(),
            crate::json::serialized_len(&response).unwrap()
        );
        drop((response, lease));
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn collect_matches_bounded_skips_unselected_annotations_and_enforces_budget() {
        let huge_ann = json!({"blob": "z".repeat(32 * 1024)});
        let mut tools = vec![json!({
            "name": "alpha_read",
            "description": "top match\r\nsecond line",
            "annotations": {"readOnlyHint": true}
        })];
        for idx in 0..19 {
            tools.push(json!({
                "name": format!("zeta_{idx:02}"),
                "description": "can read data",
                "annotations": huge_ann
            }));
        }
        let pages = vec![json!({"tools": tools})];

        // 20 tools match, 19 carry 32 KiB annotations (608 KiB total), limit=1 keeps only alpha_read.
        let budget = ByteBudget::new(16 * 1024);
        let (matches, count, lease) =
            collect_matches_bounded("srv", &pages, "read", Some("read"), 1, &budget).unwrap();
        assert_eq!(count, 20);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].name, "alpha_read");
        assert_eq!(matches[0].description, "top match second line");

        let (resp, resp_lease) = build_grep_response(
            "read",
            1,
            vec![GrepServerOutcome::matched_leased(
                "srv".into(),
                matches,
                count,
                lease,
            )],
            &budget,
        )
        .unwrap();
        assert_eq!(resp["totalMatches"], 20);
        assert_eq!(resp["truncated"], true);
        assert_eq!(resp["matches"].as_array().unwrap().len(), 1);
        drop(resp);
        drop(resp_lease);
        assert_eq!(budget.used(), 0);

        // Retaining one 32 KiB annotation with limit=2 exceeds the 16 KiB budget.
        let err =
            collect_matches_bounded("srv", &pages, "read", Some("read"), 2, &budget).unwrap_err();
        assert_eq!(err.code, 1);
        assert_eq!(err.kind, "memory_limit_exceeded");
        assert_eq!(budget.used(), 0);

        // Case-insensitive scratch reservation rejects oversized description under tight budget.
        let big_desc_pages = vec![json!({
            "tools": [{"name": "other", "description": "x".repeat(8 * 1024)}]
        })];
        let tiny = ByteBudget::new(16 * 1024);
        let err = collect_matches_bounded("srv", &big_desc_pages, "read", Some("read"), 10, &tiny)
            .unwrap_err();
        assert_eq!(err.code, 1);
        assert_eq!(err.kind, "memory_limit_exceeded");
        assert_eq!(tiny.used(), 0);
    }

    #[tokio::test]
    async fn grep_one_server_hard_deadline_caps_failing_stdio_stderr_wait() {
        let python = std::env::var("MCPCLI_TEST_PYTHON")
            .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into());
        let temp = crate::platform::test_tempdir().unwrap();
        let script = temp.path().join("slow_fail.py");
        std::fs::write(
            &script,
            "import subprocess, sys, time\nsubprocess.Popen([sys.executable, '-c', 'import time; time.sleep(0.5)'])\nsys.stderr.write('booting\\n')\nsys.stderr.flush()\ntime.sleep(0.25)\nsys.exit(1)\n",
        )
        .unwrap();

        let cfg_path = temp.path().join("mcpcli.json");
        std::fs::write(
            &cfg_path,
            serde_json::to_vec(&json!({
                "servers": {
                    "slow_fail": {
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
            Paths::with_root(config.path.clone(), "grep-hard", &temp.path().join("run")).unwrap();
        let budget = ByteBudget::new(2 * 1024 * 1024);
        let app = App {
            paths,
            state: State::fresh(),
            options: DaemonOptions {
                budget: budget.clone(),
                mcp_limits: McpLimits {
                    budget: budget.clone(),
                    ..McpLimits::default()
                },
                ..DaemonOptions::default()
            },
            registry: RwLock::new(Arc::new(Registry::from_config(config))),
            reload_lock: Arc::new(Mutex::new(())),
            work: Semaphore::new(4),
            event_streams: Semaphore::new(4),
            task_waiters: Arc::new(Semaphore::new(4)),
            shutdown: CancellationToken::new(),
        };

        let outer = Instant::now() + Duration::from_millis(550);
        let snap = app.registry_snapshot();
        let (val, lease, _) = app
            .execute_tools_grep(
                &snap,
                ToolsGrepParams {
                    pattern: "read",
                    servers: &["slow_fail".to_owned()],
                    connected_only: false,
                    case_sensitive: false,
                    limit: 10,
                    refresh: false,
                    deadlines: ExecuteDeadlines {
                        pre_dispatch: outer,
                        call_idle: Duration::from_millis(550),
                        call_hard: None,
                    },
                },
            )
            .await
            .unwrap();
        assert!(
            Instant::now() < outer,
            "hard subtask deadline must finish before outer pre_dispatch deadline"
        );
        assert_eq!(val["errors"][0]["error"]["code"], 5);
        drop(val);
        drop(lease);
    }
}
