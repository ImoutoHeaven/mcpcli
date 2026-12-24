//! Foreground `mcpcli events stream` engine: push/poll auto-selection, dead-stream
//! reconnect, cursor persistence, and at-least-once callback delivery.
mod checkpoint;
mod common;
mod delivery;
mod source;

pub use common::{
    ACTIVE_HANDSHAKE_TIMEOUT, DEFAULT_HEARTBEAT_MS, INITIAL_BACKOFF, MAX_BACKOFF,
    MIN_POLL_INTERVAL_MS, StreamConfig, StreamMode, StreamTimings, wait_with_budget,
};
pub use source::{
    BoxFuture, DaemonTransport, DirectTransport, EventStreamChannel, EventTransport, RawStreamEvent,
};

use crate::{
    budget::{ByteBudget, Leased},
    mcp::{PollEventsParams, StreamEventsParams},
};
use anyhow::Result;
use checkpoint::{Cursor, initial_cursor, persist_cursor};
use common::{
    check_running, error_preview, format_stream_warning, jittered_duration, next_backoff,
    remaining_budget, sleep_interruptible, wait_for_command,
};
use delivery::Sink;
use serde_json::{Map, Value};
use source::{
    PushFrame, SourceUnit, is_fatal_error, is_unsupported_error, poll_batch, push_frame,
    request_params_lease, select_auto_mode,
};
use std::time::Duration;
use tokio::{
    io::AsyncWrite,
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;

/// Run the `events stream` loop until `--once` completes, `--timeout` expires,
/// `notifications/events/terminated` is received, or `cancel` is triggered.
pub async fn run_stream<T: EventTransport>(
    transport: &mut T,
    config: &StreamConfig,
    timings: StreamTimings,
    cancel: CancellationToken,
    stdout_override: Option<&mut (dyn AsyncWrite + Unpin + Send)>,
) -> Result<()> {
    check_running(config.deadline, &cancel)?;
    let mut current_cursor = initial_cursor(config, ByteBudget::global())?;
    let mut sink = Sink::new(config, stdout_override)?;
    let outcome = run_stream_inner(
        transport,
        config,
        timings,
        &cancel,
        &mut current_cursor,
        &mut sink,
    )
    .await;
    sink.shutdown().await;
    outcome
}

async fn run_stream_inner<T: EventTransport>(
    transport: &mut T,
    config: &StreamConfig,
    timings: StreamTimings,
    cancel: &CancellationToken,
    current_cursor: &mut Cursor,
    sink: &mut Sink<'_>,
) -> Result<()> {
    let deadline = config.deadline;
    let effective_mode = match config.mode {
        StreamMode::Push => StreamMode::Push,
        StreamMode::Poll => StreamMode::Poll,
        StreamMode::Auto => {
            let list_budget = remaining_budget(timings.handshake_timeout, deadline)?;
            let listed = wait_with_budget(
                list_budget,
                deadline,
                cancel,
                transport.list_events(list_budget),
            )
            .await;
            check_running(deadline, cancel)?;
            match listed {
                Ok(events) => select_auto_mode(&events, &config.event)?,
                Err(err) if is_fatal_error(&err) => return Err(err),
                Err(_) => StreamMode::Push,
            }
        }
    };

    if effective_mode == StreamMode::Push {
        match run_push_loop(transport, config, timings, cancel, current_cursor, sink).await {
            Err(err) if config.mode == StreamMode::Auto && is_unsupported_error(&err) => {
                eprintln!(
                    "{}",
                    format_stream_warning(&format!(
                        "event {:?} does not support push; falling back to poll",
                        config.event
                    ))
                );
            }
            result => return result,
        }
    }
    run_poll_loop(transport, config, timings, cancel, current_cursor, sink).await
}

async fn deliver_unit(
    unit: SourceUnit<'_>,
    config: &StreamConfig,
    timings: StreamTimings,
    cancel: &CancellationToken,
    current_cursor: &mut Cursor,
    sink: &mut Sink<'_>,
) -> Result<bool> {
    let mut delivered = 0;
    for payload in unit.payloads {
        sink.deliver_with_retry(payload, timings, config.deadline, cancel)
            .await?;
        delivered += 1;
        if config.once {
            break;
        }
    }
    persist_cursor(
        config,
        current_cursor,
        &unit,
        delivered,
        cancel,
        ByteBudget::global(),
    )?;
    Ok(config.once && delivered > 0)
}

fn warn_truncation(event: &str, midstream: bool) {
    let when = if midstream { "mid-stream" } else { "on server" };
    eprintln!(
        "{}",
        format_stream_warning(&format!(
            "event stream {event:?} truncated {when}; some events may have been missed"
        ))
    );
}

async fn run_poll_loop<T: EventTransport>(
    transport: &mut T,
    config: &StreamConfig,
    timings: StreamTimings,
    cancel: &CancellationToken,
    current_cursor: &mut Cursor,
    sink: &mut Sink<'_>,
) -> Result<()> {
    let deadline = config.deadline;
    let mut backoff = timings.initial_backoff;
    let mut initial_max_age = config.max_age_ms;

    loop {
        check_running(deadline, cancel)?;
        let poll_budget = remaining_budget(timings.handshake_timeout, deadline)?;
        let params_lease = request_params_lease(config, current_cursor)?;
        let params = PollEventsParams {
            name: config.event.clone(),
            arguments: config.arguments.clone(),
            cursor: current_cursor.clone(),
            max_age_ms: initial_max_age,
            max_events: config.once.then_some(1),
        };
        let params = Leased::new(params, params_lease);
        let polled = wait_with_budget(
            poll_budget,
            deadline,
            cancel,
            transport.poll_events(params, poll_budget),
        )
        .await;
        check_running(deadline, cancel)?;
        let response = match polled {
            Ok(val) => {
                backoff = timings.initial_backoff;
                initial_max_age = None;
                val
            }
            Err(err) if is_fatal_error(&err) => return Err(err),
            Err(err) => {
                eprintln!(
                    "{}",
                    format_stream_warning(&format!(
                        "poll failed ({}); retrying in {}ms",
                        error_preview(err),
                        backoff.as_millis()
                    ))
                );
                sleep_interruptible(jittered_duration(backoff), deadline, cancel).await?;
                backoff = next_backoff(backoff, timings.max_backoff);
                continue;
            }
        };

        let batch = poll_batch(&response)?;
        if batch.truncated {
            warn_truncation(&config.event, false);
        }
        if deliver_unit(batch.unit, config, timings, cancel, current_cursor, sink).await? {
            return check_running(deadline, cancel);
        }
        let wait = batch.wait;
        drop(response);
        if let Some(wait) = wait {
            sleep_interruptible(wait.max(timings.min_poll_interval), deadline, cancel).await?;
        }
    }
}

async fn run_push_loop<T: EventTransport>(
    transport: &mut T,
    config: &StreamConfig,
    timings: StreamTimings,
    cancel: &CancellationToken,
    current_cursor: &mut Cursor,
    sink: &mut Sink<'_>,
) -> Result<()> {
    let deadline = config.deadline;
    let mut backoff = timings.initial_backoff;
    let mut initial_max_age = config.max_age_ms;

    loop {
        check_running(deadline, cancel)?;
        let open_budget = remaining_budget(timings.handshake_timeout, deadline)?;
        let params_lease = request_params_lease(config, current_cursor)?;
        let params = StreamEventsParams {
            name: config.event.clone(),
            arguments: config.arguments.clone(),
            cursor: current_cursor.clone(),
            max_age_ms: initial_max_age,
            heartbeat_ms: config.heartbeat_ms,
        };
        let params = Leased::new(params, params_lease);

        // Keep ownership if cancellation wins the post-open deadline check.
        let mut opened = None;
        let open_res = wait_with_budget(open_budget, deadline, cancel, async {
            opened = Some(transport.open_stream(params, open_budget).await?);
            Ok(())
        })
        .await;
        let Some(mut channel) = opened else {
            check_running(deadline, cancel)?;
            let err = open_res.expect_err("successful open provides a channel");
            if is_fatal_error(&err) {
                return Err(err);
            }
            eprintln!(
                "{}",
                format_stream_warning(&format!(
                    "failed to open event stream ({}); reconnecting in {}ms",
                    error_preview(err),
                    backoff.as_millis()
                ))
            );
            sleep_interruptible(jittered_duration(backoff), deadline, cancel).await?;
            backoff = next_backoff(backoff, timings.max_backoff);
            continue;
        };
        let outcome = async {
            open_res?;
            check_running(deadline, cancel)?;
            let mut active_received = false;
            let mut heartbeat_ms = config.heartbeat_ms.unwrap_or(DEFAULT_HEARTBEAT_MS);
            let handshake_deadline = Instant::now() + timings.handshake_timeout;
            let reconnect_reason: String;

            loop {
                let idle_wait = if active_received {
                    Duration::from_millis(heartbeat_ms.saturating_mul(3).max(1))
                } else {
                    handshake_deadline.saturating_duration_since(Instant::now())
                };

                let step_wait = remaining_budget(idle_wait, deadline)?;
                // Tokio polls an immediately ready item before its timeout. A backlog
                // of pre-active frames must not extend the absolute handshake deadline.
                let frame_res = if step_wait.is_zero() {
                    None
                } else {
                    wait_for_command(deadline, cancel, timeout(step_wait, channel.next_item()))
                        .await?
                        .ok()
                        .filter(|_| active_received || Instant::now() < handshake_deadline)
                };
                let item = match frame_res {
                    None => {
                        check_running(deadline, cancel)?;
                        reconnect_reason = if active_received {
                            format!(
                                "no event frames received for {}ms (3x heartbeat)",
                                heartbeat_ms.saturating_mul(3)
                            )
                        } else {
                            format!(
                                "timed out waiting {}ms for notifications/events/active",
                                timings.handshake_timeout.as_millis()
                            )
                        };
                        break;
                    }
                    Some(Err(err)) => {
                        if is_fatal_error(&err) {
                            return Err(err);
                        }
                        reconnect_reason = format!("stream read error: {}", error_preview(err));
                        break;
                    }
                    Some(Ok(None)) => {
                        reconnect_reason = "event stream closed by server".to_owned();
                        break;
                    }
                    Some(Ok(Some(item))) => item,
                };
                let (item, lease) = item.into_parts();
                let notification = match item {
                    RawStreamEvent::End => {
                        reconnect_reason = "event stream closed by server".to_owned();
                        break;
                    }
                    RawStreamEvent::Error(mut failure) => {
                        failure.lease = Some(std::sync::Arc::new(lease));
                        let err: anyhow::Error = failure.into();
                        if is_fatal_error(&err) {
                            return Err(err);
                        }
                        reconnect_reason = format!("stream error: {}", error_preview(err));
                        break;
                    }
                    RawStreamEvent::Notification { method, params } => Leased::new(
                        (method, params.unwrap_or_else(|| Value::Object(Map::new()))),
                        lease,
                    ),
                };
                let unit = match push_frame(&notification.0, &notification.1)? {
                    PushFrame::Active {
                        unit,
                        heartbeat_ms: next,
                        truncated,
                    } => {
                        if truncated {
                            warn_truncation(&config.event, active_received);
                        }
                        active_received = true;
                        backoff = timings.initial_backoff;
                        initial_max_age = None;
                        if let Some(hb) = next {
                            heartbeat_ms = hb;
                        }
                        unit
                    }
                    PushFrame::Data(unit) => unit,
                    PushFrame::Warning(message) => {
                        eprintln!(
                            "{}",
                            format_stream_warning(&format!("event stream error: {message}"))
                        );
                        continue;
                    }
                    PushFrame::Ignored => continue,
                };
                if deliver_unit(unit, config, timings, cancel, current_cursor, sink).await? {
                    check_running(deadline, cancel)?;
                    return Ok(None);
                }
            }
            Ok(Some(reconnect_reason))
        }
        .await;
        channel.close().await;
        let Some(reconnect_reason) = outcome? else {
            return Ok(());
        };
        eprintln!(
            "{}",
            format_stream_warning(&format!(
                "{reconnect_reason}; reconnecting in {}ms",
                backoff.as_millis()
            ))
        );
        sleep_interruptible(jittered_duration(backoff), deadline, cancel).await?;
        backoff = next_backoff(backoff, timings.max_backoff);
    }
}

#[cfg(test)]
mod tests;
