pub(crate) mod args;
mod events;
mod finish;
mod input;
mod offline;
mod output;
mod remote;
mod resources;
#[cfg(test)]
mod tests;

use anyhow::Result;
use args::{Cli, Command, ConfigCommand, DaemonCommand, EventsCommand, SkillCommand, load};
use events::run_events_stream;
use input::retain_cli_input;
use mcpcli::{budget::ByteBudget, ipc::Failure};
use output::{Output, write_diagnostic};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub(crate) async fn entry(cli: Cli) -> i32 {
    let json_output = cli.json;
    let diag_ctx = cli.command.diagnostic_context();
    let report = |error: &Failure| {
        let _ = write_diagnostic(&mut std::io::stderr().lock(), error, json_output, &diag_ctx);
    };
    let cli = match retain_cli_input(cli, ByteBudget::global()) {
        Ok(cli) => cli,
        Err(error) => {
            report(&error);
            return error.code;
        }
    };
    let foreground = matches!(
        cli.command,
        Command::Daemon {
            command: DaemonCommand::Run
        }
    );
    let is_event_stream = matches!(
        cli.command,
        Command::Events {
            command: EventsCommand::Stream { .. }
        }
    );
    let uses_dual_clock = cli.uses_dual_clock();
    let uncertain = AtomicBool::new(false);
    let signal = mcpcli::platform::interrupted();
    tokio::pin!(signal);
    let mut signal_consumed = false;
    let cancelled = |code| {
        Failure::new(
            code,
            "cancelled",
            "interrupted; cancellation is not rollback",
        )
        .uncertain(uncertain.load(Ordering::Acquire))
        .into()
    };
    let mut interrupted_code = None;
    let result = if foreground {
        Box::pin(run(&cli, &uncertain, None)).await
    } else if is_event_stream {
        let cancel = tokio_util::sync::CancellationToken::new();
        let mut stream_fut = Box::pin(run_events_stream(&cli, cancel.clone()));
        loop {
            tokio::select! {
                biased;
                res = &mut stream_fut => break res,
                sig = &mut signal, if !signal_consumed => {
                    signal_consumed = true;
                    match sig {
                        Ok(code) => {
                            interrupted_code = Some(code);
                            cancel.cancel();
                        }
                        Err(error) => {
                            cancel.cancel();
                            let _ = stream_fut.await;
                            break Err(error.into());
                        }
                    }
                }
            }
        }
    } else if uses_dual_clock {
        let interrupt_grace = if cli.oneshot {
            remote::ONESHOT_COMPLETION_GRACE
        } else {
            Duration::from_secs(3)
        };
        let cancel = tokio_util::sync::CancellationToken::new();
        let mut run_fut = Box::pin(run(&cli, &uncertain, Some(&cancel)));
        let mut fallback_sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
        loop {
            tokio::select! {
                biased;
                res = &mut run_fut => break res,
                () = async {
                    if let Some(sleep) = fallback_sleep.as_mut() {
                        sleep.await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    let code = interrupted_code.unwrap_or(130);
                    break Err(cancelled(code));
                }
                sig = &mut signal => {
                    signal_consumed = true;
                    match sig {
                        Ok(code) => {
                            if interrupted_code.is_none() {
                                interrupted_code = Some(code);
                                cancel.cancel();
                                fallback_sleep = Some(Box::pin(tokio::time::sleep(interrupt_grace)));
                                signal.set(mcpcli::platform::interrupted());
                            } else {
                                break Err(cancelled(code));
                            }
                        }
                        Err(error) => {
                            cancel.cancel();
                            break Err(error.into());
                        }
                    }
                }
            }
        }
    } else {
        tokio::select! {
            biased;
            result = Box::pin(run(&cli, &uncertain, None)) => result,
            signal = &mut signal => {
                signal_consumed = true;
                match signal {
                    Ok(code) => Err(cancelled(code)),
                    Err(error) => Err(error.into()),
                }
            },
        }
    };

    let output = settle(result, interrupted_code);
    finish::finish(output, signal, signal_consumed, json_output, report).await
}

fn settle(result: Result<Output>, interrupted: Option<i32>) -> Output {
    let mut output = result.unwrap_or_else(Output::failure);
    if let Some(code) = interrupted
        && let Some(error) = &mut output.diagnostic
        && error.kind == "cancelled"
    {
        output.code = code;
        error.code = code;
    }
    output
}

async fn run(
    cli: &Cli,
    uncertain: &AtomicBool,
    interrupt: Option<&tokio_util::sync::CancellationToken>,
) -> Result<Output> {
    if matches!(
        &cli.command,
        Command::Skills {
            command: SkillCommand::Builtin
        }
    ) {
        return Ok(offline::builtin_skill());
    }
    if let Command::Daemon { command } = &cli.command {
        return Box::pin(remote::run_daemon(cli, command)).await;
    }
    let loaded = load(cli)?;
    match &cli.command {
        Command::Catalog => offline::catalog(&loaded),
        Command::Agents => offline::run_agents(&loaded),
        Command::Search { query } => offline::run_search(&loaded, query),
        Command::Config {
            command: ConfigCommand::Validate,
        } => offline::run_config_validate(&loaded),
        Command::Grep {
            pattern,
            servers,
            connected_only,
            case_sensitive,
            limit,
            refresh,
        } => {
            Box::pin(resources::run_grep(
                cli,
                &loaded,
                resources::GrepArgs {
                    pattern,
                    servers,
                    connected_only: *connected_only,
                    case_sensitive: *case_sensitive,
                    limit: *limit,
                    refresh: *refresh,
                },
                uncertain,
                interrupt,
            ))
            .await
        }
        Command::Resources { command } => {
            Box::pin(resources::run_resources(
                cli, &loaded, command, uncertain, interrupt,
            ))
            .await
        }
        Command::Events { command } => {
            Box::pin(events::run_events(
                cli, &loaded, command, uncertain, interrupt,
            ))
            .await
        }
        Command::Server { .. }
        | Command::Tools { .. }
        | Command::Inspect { .. }
        | Command::Call { .. }
        | Command::Tasks { .. }
        | Command::Reset { .. }
        | Command::Skills { .. }
        | Command::Auth { .. } => {
            Box::pin(remote::run_online(cli, &loaded, uncertain, interrupt)).await
        }
        Command::Daemon { .. } => unreachable!(),
    }
}
