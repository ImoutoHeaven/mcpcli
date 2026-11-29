use super::args::{Cli, ResourcesCommand, usage};
use super::output::Output;
use anyhow::{Context, Result};
use futures_util::stream::{self, StreamExt};
use mcpcli::{
    budget::{ByteBudget, ByteLease, Leased},
    config::{LoadedConfig, ServerConfig},
    daemon::{
        self,
        grep::{
            GrepServerOutcome, MAX_GREP_CONCURRENCY, MAX_GREP_LIMIT, build_grep_response,
            collect_matches_from_pages, grep_exit_code,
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
use tokio::time::{Instant, timeout};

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
    interrupt: Option<&tokio_util::sync::CancellationToken>,
) -> Result<(Value, ByteLease)> {
    let paths = Paths::new(loaded.path.clone(), &cli.session)?;
    let ensure_fut = timeout(
        budget.saturating_sub(started.elapsed()),
        runtime::ensure(&paths, loaded, false),
    );
    if let Some(token) = interrupt {
        tokio::select! {
            biased;
            () = token.cancelled() => {
                return Err(Failure::new(
                    130,
                    "cancelled",
                    "interrupted while starting the daemon",
                )
                .into());
            }
            res = ensure_fut => {
                res.map_err(|_| {
                    Failure::new(5, "timeout", "deadline elapsed while starting the daemon")
                })??;
            }
        }
    } else {
        ensure_fut.await.map_err(|_| {
            Failure::new(5, "timeout", "deadline elapsed while starting the daemon")
        })??;
    }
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
    let (response, lease) = if let Some(token) = interrupt {
        Box::pin(runtime::exchange_cancellable(
            &paths, &request, uncertain, token,
        ))
        .await?
    } else {
        Box::pin(runtime::exchange_tracked(&paths, &request, uncertain)).await?
    };
    let value = response.result.context("daemon did not return a result")?;
    Ok((value, lease))
}

pub(super) async fn run_resources(
    cli: &Cli,
    loaded: &LoadedConfig,
    command: &ResourcesCommand,
    uncertain: &AtomicBool,
    interrupt: Option<&tokio_util::sync::CancellationToken>,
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
        let (value, lease) =
            send_daemon_op(cli, loaded, op, budget, started, uncertain, interrupt).await?;
        return Ok(Output::json(value).with_lease(Some(lease)));
    }

    let cancel_token = interrupt.cloned().unwrap_or_default();
    let oneshot_fut = async {
        let connect_fut = McpConnection::connect_with_limits(
            config,
            budget.min(MAX_CONNECT),
            McpLimits::default(),
        );
        let mut connection = if interrupt.is_some() {
            tokio::select! {
                biased;
                () = cancel_token.cancelled() => {
                    return Err(Failure::new(
                        130,
                        "cancelled",
                        "interrupted before connecting to MCP server",
                    )
                    .into());
                }
                res = connect_fut => res.map_err(|e| daemon::mcp_error_for_server(e, false, Some(server)))?,
            }
        } else {
            connect_fut
                .await
                .map_err(|e| daemon::mcp_error_for_server(e, false, Some(server)))?
        };

        let exec_fut = async {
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
        };

        let exec_res: Result<(Value, ByteLease, Option<mcpcli::media::InflightBatch>)> =
            if interrupt.is_some() {
                tokio::select! {
                    biased;
                    () = cancel_token.cancelled() => {
                        Err(Failure::new(
                            130,
                            "cancelled",
                            "interrupted during resource operation",
                        )
                        .into())
                    }
                    res = exec_fut => res,
                }
            } else {
                exec_fut.await
            };

        match exec_res {
            Ok((value, lease, inflight)) => {
                uncertain.store(false, Ordering::Release);
                Ok(Output::json(value)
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
    if pattern.is_empty() {
        return Err(usage("invalid_pattern", "grep pattern must not be empty"));
    }
    if !(1..=MAX_GREP_LIMIT).contains(&limit) {
        return Err(usage(
            "invalid_limit",
            format!("grep limit must be between 1 and {MAX_GREP_LIMIT}"),
        ));
    }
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
        let (value, lease) =
            send_daemon_op(cli, loaded, op, budget, started, uncertain, interrupt).await?;
        let mut out = Output::json(value).with_lease(Some(lease));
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

    let pattern = args.pattern;
    let case_sensitive = args.case_sensitive;
    let refresh = args.refresh;
    let outcomes_fut = stream::iter(targets)
        .map(|server| async move {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return GrepServerOutcome::failed(
                    server,
                    Failure::new(5, "timeout", "grep deadline exceeded before connecting"),
                );
            }
            let cfg = &loaded.config.servers[&server];
            let mut conn = match McpConnection::connect_with_limits(
                cfg,
                remaining.min(MAX_CONNECT),
                McpLimits::default(),
            )
            .await
            {
                Ok(conn) => conn,
                Err(err) => {
                    return GrepServerOutcome::failed(
                        server.clone(),
                        daemon::mcp_error_for_server(err, false, Some(&server)),
                    );
                }
            };
            let catalog_res = conn.cached_tool_catalog(refresh, deadline).await;
            let _ = timeout(Duration::from_secs(5), conn.close()).await;
            match catalog_res {
                Ok(catalog) => {
                    let matches = collect_matches_from_pages(
                        &server,
                        catalog.pages(),
                        pattern,
                        case_sensitive,
                    );
                    GrepServerOutcome::matched(server, matches)
                }
                Err(err) => GrepServerOutcome::failed(
                    server.clone(),
                    daemon::mcp_error_for_server(err, false, Some(&server)),
                ),
            }
        })
        .buffer_unordered(MAX_GREP_CONCURRENCY)
        .collect::<Vec<GrepServerOutcome>>();

    let outcomes = if let Some(token) = interrupt {
        tokio::select! {
            biased;
            () = token.cancelled() => {
                return Err(Failure::new(130, "cancelled", "interrupted during grep").into());
            }
            outcomes = outcomes_fut => outcomes,
        }
    } else {
        outcomes_fut.await
    };

    let (value, lease) = build_grep_response(pattern, args.limit, outcomes, ByteBudget::global())?;
    let code = grep_exit_code(&value);
    let mut out = Output::json(value).with_lease(Some(lease));
    out.code = code;
    Ok(out)
}
