use super::args::{Cli, ResourcesCommand, usage};
use super::output::{Output, RenderKind};
use anyhow::{Context, Result};
use futures_util::stream::{self, StreamExt};
use mcpcli::{
    budget::{ByteBudget, ByteLease, Leased},
    config::{LoadedConfig, ServerConfig},
    daemon::{
        self,
        grep::{
            GrepServerOutcome, MAX_GREP_CONCURRENCY, build_grep_response, collect_matches_bounded,
            grep_exit_code, grep_subtask_deadline, validate_grep_inputs,
        },
    },
    ipc::{Failure, Operation},
    mcp::{MAX_CONNECT, McpConnection, McpLimits, resources::validate_resource_uri},
    media::MediaStore,
    runtime::{self, Paths},
};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::time::{Instant, timeout, timeout_at};

fn enabled_server<'a>(loaded: &'a LoadedConfig, server: &str) -> Result<&'a ServerConfig> {
    let cfg = loaded
        .config
        .servers
        .get(server)
        .ok_or_else(|| usage("unknown_server", format!("unknown server {server:?}")))?;
    if !cfg.enabled() {
        return Err(usage(
            "server_disabled",
            format!("server {server:?} is disabled"),
        ));
    }
    Ok(cfg)
}

async fn send_daemon_op(
    cli: &Cli,
    loaded: &LoadedConfig,
    operation: Operation,
    budget: Duration,
    started: Instant,
    uncertain: &AtomicBool,
) -> Result<(Value, ByteLease)> {
    let paths = Paths::new(loaded.path.clone(), &cli.session)?;
    timeout(
        budget.saturating_sub(started.elapsed()),
        runtime::ensure(&paths, loaded, false),
    )
    .await
    .map_err(|_| Failure::new(5, "timeout", "deadline elapsed while starting the daemon"))??;
    let remaining = budget.saturating_sub(started.elapsed());
    if remaining < Duration::from_millis(1) {
        return Err(Failure::new(5, "timeout", "deadline elapsed before dispatch").into());
    }
    let request = paths.request_with_explicit(
        &loaded.digest,
        operation,
        remaining,
        cli.has_explicit_timeout(),
    )?;
    let request = Leased::new(request, ByteBudget::global().empty_lease());
    let (response, lease) =
        Box::pin(runtime::exchange_tracked(&paths, &request, uncertain)).await?;
    let value = response.result.context("daemon did not return a result")?;
    Ok((value, lease))
}

pub(super) async fn run_resources(
    cli: &Cli,
    loaded: &LoadedConfig,
    command: &ResourcesCommand,
    uncertain: &AtomicBool,
    _interrupt: Option<&tokio_util::sync::CancellationToken>,
) -> Result<Output> {
    let server = match command {
        ResourcesCommand::List { server }
        | ResourcesCommand::Templates { server }
        | ResourcesCommand::Read { server, .. } => server,
    };
    let config = enabled_server(loaded, server)?;
    cli.validate_request_timeout()?;
    if let ResourcesCommand::Read { uri, .. } = command {
        validate_resource_uri(uri).map_err(|e| daemon::mcp_op_error(e, Some(server)))?;
    }

    let timeout_secs = cli.timeout_secs_for(config);
    let budget = Duration::from_secs(timeout_secs);
    let started = Instant::now();
    let deadline = started + budget;

    let render = match command {
        ResourcesCommand::List { .. } => RenderKind::ResourcesList,
        ResourcesCommand::Templates { .. } => RenderKind::ResourceTemplates,
        ResourcesCommand::Read { inline_media, .. } => RenderKind::ResourceRead {
            inline_media: *inline_media,
        },
    };

    if !cli.oneshot {
        let op = match command {
            ResourcesCommand::List { server } => Operation::ResourcesList {
                server: server.clone(),
            },
            ResourcesCommand::Templates { server } => Operation::ResourcesTemplates {
                server: server.clone(),
            },
            ResourcesCommand::Read {
                server,
                uri,
                inline_media,
            } => Operation::ResourcesRead {
                server: server.clone(),
                uri: uri.clone(),
                inline_media: *inline_media,
            },
        };
        let (value, lease) = send_daemon_op(cli, loaded, op, budget, started, uncertain).await?;
        return Ok(Output::with_render(value, render).with_lease(Some(lease)));
    }

    let oneshot_fut = async {
        let mut connection = McpConnection::connect_with_limits(
            config,
            budget.min(MAX_CONNECT),
            McpLimits::default(),
        )
        .await
        .map_err(|e| daemon::mcp_error_for_server(e, false, Some(server)))?;

        let exec_res: Result<(Value, ByteLease, Option<mcpcli::media::InflightBatch>)> = async {
            connection
                .check_resources_support()
                .map_err(|e| daemon::mcp_op_error(e, Some(server)))?;
            match command {
                ResourcesCommand::List { .. } => {
                    let pages = connection
                        .list_resources(deadline)
                        .await
                        .map_err(|e| daemon::mcp_op_error(e, Some(server)))?;
                    let (pages, lease) = pages.into_parts();
                    let mut map = Map::new();
                    map.insert("pages".into(), Value::Array(pages));
                    Ok((Value::Object(map), lease, None))
                }
                ResourcesCommand::Templates { .. } => {
                    let pages = connection
                        .list_resource_templates(deadline)
                        .await
                        .map_err(|e| daemon::mcp_op_error(e, Some(server)))?;
                    let (pages, lease) = pages.into_parts();
                    let mut map = Map::new();
                    map.insert("pages".into(), Value::Array(pages));
                    Ok((Value::Object(map), lease, None))
                }
                ResourcesCommand::Read {
                    uri, inline_media, ..
                } => {
                    let (mut value, mut lease) = connection
                        .read_resource_raw(uri, deadline)
                        .await
                        .map_err(|e| daemon::mcp_op_error(e, Some(server)))?;
                    let inflight = if *inline_media {
                        None
                    } else {
                        MediaStore::default()
                            .extract_resource_contents(&mut value, &mut lease, ByteBudget::global())
                            .await
                            .map_err(anyhow::Error::from)?
                    };
                    Ok((value, lease, inflight))
                }
            }
        }
        .await;

        match exec_res {
            Ok((value, lease, inflight)) => {
                uncertain.store(false, Ordering::Release);
                Ok(Output::with_render(value, render)
                    .with_connection(Some(connection))
                    .with_inflight(inflight)
                    .with_lease(Some(lease)))
            }
            Err(mut error) => {
                match timeout(Duration::from_secs(5), connection.close()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(cleanup)) => {
                        if let Some(failure) = error.downcast_mut::<Failure>() {
                            failure.message = format!(
                                "{}; additionally: connection cleanup failed: {cleanup}",
                                failure.message
                            );
                        }
                    }
                    Err(_) => {
                        if let Some(failure) = error.downcast_mut::<Failure>() {
                            failure.message = format!(
                                "{}; additionally: connection cleanup timed out",
                                failure.message
                            );
                        }
                    }
                }
                Err(error)
            }
        }
    };

    timeout(budget + Duration::from_secs(10), Box::pin(oneshot_fut))
        .await
        .map_err(|_| Failure::new(5, "timeout", "request deadline exceeded"))?
}

pub(crate) fn validate_grep_args(
    cli: &Cli,
    loaded: &LoadedConfig,
    pattern: &str,
    servers: &[String],
    connected_only: bool,
    limit: usize,
) -> Result<()> {
    validate_grep_inputs(pattern, servers, limit)?;
    if connected_only && cli.oneshot {
        return Err(usage(
            "mode",
            "--connected-only cannot be used with --oneshot",
        ));
    }
    cli.validate_request_timeout()?;
    for server in servers {
        let _ = enabled_server(loaded, server)?;
    }
    Ok(())
}

struct CloseTask(tokio::task::JoinHandle<()>);

impl CloseTask {
    async fn wait(mut self) {
        let _ = (&mut self.0).await;
    }
}

impl Drop for CloseTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) struct GrepArgs<'a> {
    pub(super) pattern: &'a str,
    pub(super) servers: &'a [String],
    pub(super) connected_only: bool,
    pub(super) case_sensitive: bool,
    pub(super) limit: usize,
    pub(super) refresh: bool,
}

pub(super) async fn run_grep(
    cli: &Cli,
    loaded: &LoadedConfig,
    args: GrepArgs<'_>,
    uncertain: &AtomicBool,
    interrupt: Option<&tokio_util::sync::CancellationToken>,
) -> Result<Output> {
    validate_grep_args(
        cli,
        loaded,
        args.pattern,
        args.servers,
        args.connected_only,
        args.limit,
    )?;
    let timeout_secs = cli.timeout.unwrap_or(60);
    let budget = Duration::from_secs(timeout_secs);
    let started = Instant::now();
    let deadline = started + budget;

    if !cli.oneshot {
        let op = Operation::ToolsGrep {
            pattern: args.pattern.to_owned(),
            servers: args.servers.to_vec(),
            connected_only: args.connected_only,
            case_sensitive: args.case_sensitive,
            limit: args.limit,
            refresh: args.refresh,
        };
        let (value, lease) = send_daemon_op(cli, loaded, op, budget, started, uncertain).await?;
        let mut out = Output::with_render(value, RenderKind::Grep).with_lease(Some(lease));
        out.code = grep_exit_code(out.value.as_ref().expect("grep output value"));
        return Ok(out);
    }

    let targets: Vec<String> = if args.servers.is_empty() {
        loaded
            .config
            .servers
            .iter()
            .filter(|(_, cfg)| cfg.enabled())
            .map(|(name, _)| name.clone())
            .collect()
    } else {
        let unique: BTreeSet<String> = args.servers.iter().cloned().collect();
        unique.into_iter().collect()
    };

    let process_budget = ByteBudget::global();
    let mut needle_lease = process_budget.empty_lease();
    let lowered_needle = if args.case_sensitive {
        None
    } else {
        if !needle_lease.try_grow(args.pattern.len().saturating_mul(4)) {
            return Err(Failure::new(
                1,
                "memory_limit_exceeded",
                "grep pattern exceeds the active memory limit",
            )
            .into());
        }
        Some(args.pattern.to_lowercase())
    };
    let needle = Leased::new(lowered_needle, needle_lease);
    let pattern = args.pattern;
    let limit = args.limit;
    let refresh = args.refresh;
    let grep_deadline = grep_subtask_deadline(deadline);

    let oneshot_fut = async {
        let needle_ref = needle.as_deref();
        let outcomes_fut = stream::iter(targets)
            .map(|server| async move {
                let remaining = grep_deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return (
                        GrepServerOutcome::failed(
                            server,
                            Failure::new(5, "timeout", "grep deadline exceeded before connecting"),
                        ),
                        None,
                    );
                }
                let cfg = &loaded.config.servers[&server];
                let mut conn = match timeout_at(
                    grep_deadline,
                    McpConnection::connect_with_limits(
                        cfg,
                        remaining.min(MAX_CONNECT),
                        McpLimits::default(),
                    ),
                )
                .await
                {
                    Ok(Ok(conn)) => conn,
                    Ok(Err(err)) => {
                        return (
                            GrepServerOutcome::failed(
                                server.clone(),
                                daemon::mcp_error_for_server(err, false, Some(&server)),
                            ),
                            None,
                        );
                    }
                    Err(_) => {
                        return (
                            GrepServerOutcome::failed(
                                server,
                                Failure::new(5, "timeout", "grep deadline exceeded"),
                            ),
                            None,
                        );
                    }
                };
                let catalog_res = timeout_at(
                    grep_deadline,
                    conn.cached_tool_catalog(refresh, grep_deadline),
                )
                .await;
                let outcome = match catalog_res {
                    Ok(Ok(catalog)) => match collect_matches_bounded(
                        &server,
                        catalog.pages(),
                        pattern,
                        needle_ref,
                        limit,
                        process_budget,
                    ) {
                        Ok((matches, count, lease)) => {
                            GrepServerOutcome::matched_leased(server, matches, count, lease)
                        }
                        Err(err) => GrepServerOutcome::failed(server, err),
                    },
                    Ok(Err(err)) => GrepServerOutcome::failed(
                        server.clone(),
                        daemon::mcp_error_for_server(err, false, Some(&server)),
                    ),
                    Err(_) => GrepServerOutcome::failed(
                        server,
                        Failure::new(5, "timeout", "grep deadline exceeded"),
                    ),
                };
                conn.clear_tool_cache();
                let close_deadline = deadline.min(Instant::now() + Duration::from_secs(5));
                let close_handle = (Instant::now() < close_deadline).then(|| {
                    CloseTask(tokio::spawn(async move {
                        let _ = timeout_at(close_deadline, conn.close()).await;
                    }))
                });
                (outcome, close_handle)
            })
            .buffer_unordered(MAX_GREP_CONCURRENCY)
            .collect::<Vec<(GrepServerOutcome, Option<CloseTask>)>>();

        let pairs = if let Some(token) = interrupt {
            tokio::select! {
                biased;
                () = token.cancelled() => {
                    return Err(Failure::new(130, "cancelled", "interrupted during grep").into());
                }
                pairs = outcomes_fut => pairs,
            }
        } else {
            outcomes_fut.await
        };
        drop(needle);

        let (outcomes, close_handles): (Vec<_>, Vec<_>) = pairs.into_iter().unzip();
        let close_all = futures_util::future::join_all(
            close_handles.into_iter().flatten().map(CloseTask::wait),
        );
        if let Some(token) = interrupt {
            tokio::select! {
                biased;
                () = token.cancelled() => {
                    return Err(Failure::new(130, "cancelled", "interrupted during grep").into());
                }
                _ = timeout_at(deadline, close_all) => {}
            }
        } else {
            let _ = timeout_at(deadline, close_all).await;
        }

        let (value, lease) = build_grep_response(pattern, limit, outcomes, process_budget)?;
        let code = grep_exit_code(&value);
        let mut out = Output::with_render(value, RenderKind::Grep).with_lease(Some(lease));
        out.code = code;
        Ok(out)
    };

    Box::pin(oneshot_fut).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use mcpcli::daemon::grep::{MAX_GREP_PATTERN_BYTES, MAX_GREP_SERVER_ARGS};
    use serde_json::json;

    #[test]
    fn validate_grep_args_enforces_pattern_bytes_nul_and_server_count_caps() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("mcpcli.json");
        std::fs::write(
            &cfg_path,
            serde_json::to_vec(&json!({
                "version": 1,
                "servers": {
                    "srv": {"transport": "http", "url": "https://example.invalid/mcp"}
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let loaded = LoadedConfig::load(&cfg_path).unwrap();
        let cli = Cli::try_parse_from(["mcpcli", "grep", "ok"]).unwrap();

        let exact_max = "a".repeat(MAX_GREP_PATTERN_BYTES);
        validate_grep_args(&cli, &loaded, &exact_max, &[], false, 50).unwrap();

        let over_max = "a".repeat(MAX_GREP_PATTERN_BYTES + 1);
        let err = validate_grep_args(&cli, &loaded, &over_max, &[], false, 50)
            .unwrap_err()
            .downcast::<Failure>()
            .unwrap();
        assert_eq!(err.code, 2);
        assert_eq!(err.kind, "invalid_pattern");

        let with_nul = "read\0file";
        let err = validate_grep_args(&cli, &loaded, with_nul, &[], false, 50)
            .unwrap_err()
            .downcast::<Failure>()
            .unwrap();
        assert_eq!(err.code, 2);
        assert_eq!(err.kind, "invalid_pattern");

        let exact_servers = vec!["srv".to_owned(); MAX_GREP_SERVER_ARGS];
        validate_grep_args(&cli, &loaded, "ok", &exact_servers, false, 50).unwrap();

        let excess_servers = vec!["srv".to_owned(); MAX_GREP_SERVER_ARGS + 1];
        let err = validate_grep_args(&cli, &loaded, "ok", &excess_servers, false, 50)
            .unwrap_err()
            .downcast::<Failure>()
            .unwrap();
        assert_eq!(err.code, 2);
        assert_eq!(err.kind, "invalid_arguments");
    }

    #[tokio::test]
    async fn oneshot_grep_detaches_slow_close_without_starving_later_batches_or_exceeding_deadline()
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let hdr_end = loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
                    let req_line = head.lines().next().unwrap_or("");
                    let content_len = head
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < hdr_end + content_len {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let parts: Vec<&str> = req_line.split_whitespace().collect();
                    let method = parts.first().copied().unwrap_or("");
                    let path = parts.get(1).copied().unwrap_or("");
                    let idx: usize = path
                        .rsplit('/')
                        .next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);

                    if method == "DELETE" {
                        if (1..=4).contains(&idx) {
                            // First 4 servers hang on close longer than total 1s grep deadline.
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    if method != "POST" {
                        let _ = sock
                            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    let req_json: Value =
                        serde_json::from_slice(&buf[hdr_end..hdr_end + content_len]).unwrap();
                    let Some(id) = req_json.get("id").cloned() else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    };
                    let rpc_method = req_json.get("method").and_then(Value::as_str).unwrap_or("");
                    let (extra_hdr, body_val) = match rpc_method {
                        "initialize" => (
                            format!("Mcp-Session-Id: sess-{idx}\r\n"),
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "protocolVersion": "2025-11-25",
                                    "capabilities": {"tools": {}},
                                    "serverInfo": {"name": format!("srv{idx}"), "version": "1"}
                                }
                            }),
                        ),
                        "tools/list" => (
                            String::new(),
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "tools": [{
                                        "name": format!("match_tool_{idx}"),
                                        "description": format!("Server {idx} tool"),
                                        "inputSchema": {"type": "object"}
                                    }]
                                }
                            }),
                        ),
                        _ => (
                            String::new(),
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": {"code": -32601, "message": "not found"}
                            }),
                        ),
                    };
                    let body = body_val.to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("mcpcli.json");
        let mut servers = Map::new();
        let mut target_names = Vec::new();
        for idx in 1..=6 {
            let name = format!("srv{idx}");
            servers.insert(
                name.clone(),
                json!({
                    "transport": "http",
                    "url": format!("http://127.0.0.1:{port}/mcp/{idx}")
                }),
            );
            target_names.push(name);
        }
        std::fs::write(
            &cfg_path,
            serde_json::to_vec(&json!({
                "version": 1,
                "servers": servers
            }))
            .unwrap(),
        )
        .unwrap();
        let loaded = LoadedConfig::load(&cfg_path).unwrap();
        let cli = Cli::try_parse_from([
            "mcpcli",
            "--oneshot",
            "--timeout",
            "1",
            "grep",
            "match_tool",
        ])
        .unwrap();
        let uncertain = AtomicBool::new(false);

        let start = Instant::now();
        let out = run_grep(
            &cli,
            &loaded,
            GrepArgs {
                pattern: "match_tool",
                servers: &target_names,
                connected_only: false,
                case_sensitive: false,
                limit: 50,
                refresh: false,
            },
            &uncertain,
            None,
        )
        .await
        .unwrap();
        let elapsed = start.elapsed();

        assert_eq!(out.code, 0);
        let val = out.value.as_ref().unwrap();
        assert_eq!(val["errors"], json!([]));
        assert_eq!(val["totalMatches"], 6);
        assert_eq!(val["matches"].as_array().unwrap().len(), 6);
        assert!(
            elapsed < Duration::from_millis(1600),
            "oneshot grep must finish within the 1s deadline (got {elapsed:?})"
        );

        srv_task.abort();
    }
}
