mod cli;
#[cfg(all(windows, target_env = "msvc", feature = "legacy-windows"))]
mod win7_ole32_thunk {
    include!("platform/win7_ole32_thunk.rs");
}

use crate::cli::args::{Cli, Command, DaemonCommand, EventsCommand, TopLevelHelpProbe};
use crate::cli::events::run_events_stream;
use crate::cli::input::retain_cli_input;
use crate::cli::output::{Output, write_diagnostic};
use crate::cli::run;
use clap::Parser;
use mcpcli::{
    agents, budget::ByteBudget, config::LoadedConfig, discovery::safe_text, ipc::Failure,
};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

async fn entry(cli: Cli) -> i32 {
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
    let result = if foreground {
        Box::pin(run(&cli, &uncertain, None)).await
    } else if is_event_stream {
        let cancel = tokio_util::sync::CancellationToken::new();
        let mut stream_fut = Box::pin(run_events_stream(&cli, cancel.clone()));
        let mut interrupted_code: Option<i32> = None;
        let res = loop {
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
        };
        match (res, interrupted_code) {
            (Ok(mut out), Some(code))
                if out
                    .diagnostic
                    .as_ref()
                    .is_some_and(|d| d.kind == "cancelled") =>
            {
                out.code = code;
                if let Some(diag) = out.diagnostic.as_mut() {
                    diag.code = code;
                }
                Ok(out)
            }
            (Err(mut err), Some(code)) => {
                if let Some(failure) = err.downcast_mut::<Failure>()
                    && failure.kind == "cancelled"
                {
                    failure.code = code;
                }
                Err(err)
            }
            (other, _) => other,
        }
    } else if uses_dual_clock {
        let interrupt_grace = if cli.oneshot {
            cli::ONESHOT_COMPLETION_GRACE
        } else {
            Duration::from_secs(3)
        };
        let cancel = tokio_util::sync::CancellationToken::new();
        let mut run_fut = Box::pin(run(&cli, &uncertain, Some(&cancel)));
        let mut interrupted_code: Option<i32> = None;
        let mut fallback_sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
        let res = loop {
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
                    break Err(Failure::new(
                        code,
                        "cancelled",
                        "interrupted; cancellation is not rollback",
                    )
                    .uncertain(uncertain.load(Ordering::Acquire))
                    .into());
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
                                break Err(Failure::new(
                                    code,
                                    "cancelled",
                                    "interrupted; cancellation is not rollback",
                                )
                                .uncertain(uncertain.load(Ordering::Acquire))
                                .into());
                            }
                        }
                        Err(error) => {
                            cancel.cancel();
                            break Err(error.into());
                        }
                    }
                }
            }
        };
        match (res, interrupted_code) {
            (Ok(mut out), Some(code))
                if out
                    .diagnostic
                    .as_ref()
                    .is_some_and(|d| d.kind == "cancelled") =>
            {
                out.code = code;
                if let Some(diag) = out.diagnostic.as_mut() {
                    diag.code = code;
                }
                Ok(out)
            }
            (Err(mut err), Some(code)) => {
                if let Some(failure) = err.downcast_mut::<Failure>()
                    && failure.kind == "cancelled"
                {
                    failure.code = code;
                }
                Err(err)
            }
            // Natural completion during sentinel race preserves its 0/3 exit code.
            (other, _) => other,
        }
    } else {
        tokio::select! {
            biased;
            result = Box::pin(run(&cli, &uncertain, None)) => result,
            signal = &mut signal => {
                signal_consumed = true;
                match signal {
                    Ok(code) => Err(Failure::new(code, "cancelled", "interrupted; cancellation is not rollback")
                        .uncertain(uncertain.load(Ordering::Acquire))
                        .into()),
                    Err(error) => Err(error.into()),
                }
            },
        }
    };

    let mut output = result.unwrap_or_else(Output::failure);
    if let Some(mut connection) = output.connection.take() {
        let cleanup = tokio::select! {
            biased;
            result = connection.close() => result.err().map(|error|
                Failure::new(1, "cleanup", format!("MCP operation finished; connection cleanup failed: {error}; do not replay the operation"))),
            interrupted = &mut signal, if !signal_consumed => Some(match interrupted {
                Ok(code) => Failure::new(code, "cancelled", "MCP result received; connection cleanup interrupted; do not replay the operation"),
                Err(error) => Failure::new(1, "cleanup", format!("MCP result received; signal handling failed during cleanup: {error}")),
            }),
        };
        output = output.cleanup(cleanup);
    }
    if let Some(error) = &output.diagnostic {
        report(error);
    }
    if output.value.is_none() {
        drop(output.lease.take());
        if let Some(inflight) = output.inflight.take()
            && let Err(error) = inflight.abort().await
        {
            report(&Failure::new(
                1,
                "media_cache",
                format!("media cache error: {error:#}"),
            ));
            return 1;
        }
        return output.code;
    }
    if let Some(inflight) = &output.inflight
        && let Err(error) = inflight.begin_writeback()
    {
        report(&Failure::new(
            1,
            "media_cache",
            format!("media cache error: {error:#}; the operation was not replayed"),
        ));
        if let Some(inflight) = output.inflight.take()
            && let Err(error) = inflight.abort().await
        {
            report(&Failure::new(
                1,
                "media_cache",
                format!("media cache error: {error:#}"),
            ));
        }
        return 1;
    }
    let written = {
        let mut stdout = std::io::stdout().lock();
        let mut stderr = std::io::stderr().lock();
        output
            .write_stdout(&mut stdout, &mut stderr, json_output)
            .and_then(|()| stdout.flush())
    };
    drop(output.value.take());
    drop(output.lease.take());
    let finalized = if let Some(inflight) = output.inflight.take() {
        if written.is_ok() {
            inflight.complete().await
        } else {
            inflight.abort().await
        }
    } else {
        Ok(())
    };
    if let Err(error) = finalized {
        report(&Failure::new(
            1,
            "media_cache",
            format!("media cache error: {error:#}; the operation was not replayed"),
        ));
        return 1;
    }
    if let Err(error) = written {
        if error.kind() != std::io::ErrorKind::BrokenPipe {
            report(&Failure::new(
                1,
                "output",
                format!("stdout failed: {error}"),
            ));
        }
        1
    } else {
        output.code
    }
}

fn main() -> std::process::ExitCode {
    if let Err(error) = mcpcli::platform::initialize_standard_handles() {
        eprintln!("mcpcli: cannot initialize standard handles: {error}");
        return std::process::ExitCode::FAILURE;
    }
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let is_help = error.kind() == clap::error::ErrorKind::DisplayHelp;
            if error.print().is_err() {
                return std::process::ExitCode::FAILURE;
            }
            if is_help
                && let Ok(probe) = TopLevelHelpProbe::try_parse()
                && probe.help > 0
                && let Ok(loaded) = LoadedConfig::load(&probe.config)
                && let Ok(Some(doc)) = agents::load(loaded.config.agents.as_deref())
            {
                let path = safe_text(&doc.path.display().to_string());
                let rendered = safe_text(&doc.content);
                let body = rendered.trim_end_matches('\n');
                let mut stdout = std::io::stdout().lock();
                let written = if body.is_empty() {
                    writeln!(stdout, "\nGlobal AGENTS.md ({path})")
                } else {
                    writeln!(stdout, "\nGlobal AGENTS.md ({path}):\n\n{body}")
                };
                if let Err(io_error) = written
                    && io_error.kind() != std::io::ErrorKind::BrokenPipe
                {
                    eprintln!(
                        "mcpcli: stdout failed: {}",
                        safe_text(&io_error.to_string())
                    );
                    return std::process::ExitCode::FAILURE;
                }
            }
            return std::process::ExitCode::from(error.exit_code() as u8);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("mcpcli: cannot start async runtime: {error}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let code = runtime.block_on(Box::pin(entry(cli)));
    // Drop async transports before exit, while bounding an interrupted stdin blocking reader.
    runtime.shutdown_timeout(Duration::from_secs(3));
    std::process::ExitCode::from(code as u8)
}
