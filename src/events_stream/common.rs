use crate::{
    discovery::safe_text,
    events_exec::{CursorStore, ExecMode},
    ipc::Failure,
};
use anyhow::Result;
use serde_json::{Map, Value};
use std::{
    collections::hash_map::RandomState,
    fmt,
    future::Future,
    hash::{BuildHasher, Hasher},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;

pub const ACTIVE_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_HEARTBEAT_MS: u64 = 30_000;
pub const MIN_POLL_INTERVAL_MS: u64 = 1_000;
pub const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
pub const MAX_BACKOFF: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamMode {
    Auto,
    Push,
    Poll,
}

#[derive(Clone, Debug)]
pub struct StreamConfig {
    pub server: String,
    pub event: String,
    pub arguments: Option<Map<String, Value>>,
    pub mode: StreamMode,
    pub initial_cursor: Option<String>,
    pub cursor_file: Option<CursorStore>,
    pub max_age_ms: Option<u64>,
    pub heartbeat_ms: Option<u64>,
    pub once: bool,
    pub deadline: Option<Instant>,
    pub callback_argv: Option<Vec<String>>,
    pub exec_mode: ExecMode,
    pub exec_timeout: Duration,
}

#[derive(Clone, Copy, Debug)]
pub struct StreamTimings {
    pub handshake_timeout: Duration,
    pub min_poll_interval: Duration,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for StreamTimings {
    fn default() -> Self {
        Self {
            handshake_timeout: ACTIVE_HANDSHAKE_TIMEOUT,
            min_poll_interval: Duration::from_millis(MIN_POLL_INTERVAL_MS),
            initial_backoff: INITIAL_BACKOFF,
            max_backoff: MAX_BACKOFF,
        }
    }
}

pub(super) fn jittered_duration(base: Duration) -> Duration {
    let base_ms = base.as_millis() as u64;
    if base_ms == 0 {
        return Duration::ZERO;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u128(nanos);
    hasher.write_u32(std::process::id());
    let jitter_span = (base_ms / 4).max(1);
    let jitter = hasher.finish() % jitter_span;
    Duration::from_millis(base_ms.saturating_add(jitter))
}

pub(super) fn next_backoff(current: Duration, max: Duration) -> Duration {
    current.saturating_mul(2).min(max)
}

pub(super) fn check_running(deadline: Option<Instant>, cancel: &CancellationToken) -> Result<()> {
    if cancel.is_cancelled() {
        return Err(Failure::new(130, "cancelled", "interrupted").into());
    }
    if deadline.is_some_and(|dl| Instant::now() >= dl) {
        return Err(Failure::new(5, "timeout", "event stream timeout exceeded").into());
    }
    Ok(())
}

pub(super) async fn wait_for_command<T>(
    deadline: Option<Instant>,
    cancel: &CancellationToken,
    future: impl Future<Output = T>,
) -> Result<T> {
    check_running(deadline, cancel)?;
    let result = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(Failure::new(130, "cancelled", "interrupted").into()),
        _ = async {
            match deadline {
                Some(dl) => tokio::time::sleep_until(dl).await,
                None => std::future::pending::<()>().await,
            }
        } => return Err(Failure::new(5, "timeout", "event stream timeout exceeded").into()),
        result = future => result,
    };
    check_running(deadline, cancel)?;
    Ok(result)
}

pub(super) async fn sleep_interruptible(
    duration: Duration,
    deadline: Option<Instant>,
    cancel: &CancellationToken,
) -> Result<()> {
    wait_for_command(deadline, cancel, sleep(duration)).await
}

pub(super) fn remaining_budget(default: Duration, deadline: Option<Instant>) -> Result<Duration> {
    match deadline {
        Some(dl) => {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                Err(Failure::new(5, "timeout", "event stream timeout exceeded").into())
            } else {
                Ok(default.min(rem))
            }
        }
        None => Ok(default),
    }
}

/// Keep each complete operation inside the foreground command's original deadline.
pub async fn wait_with_budget<T>(
    maximum: Duration,
    deadline: Option<Instant>,
    cancel: &CancellationToken,
    future: impl Future<Output = Result<T>>,
) -> Result<T> {
    wait_for_command(deadline, cancel, timeout(maximum, future))
        .await?
        .map_err(|_| Failure::new(5, "timeout", "event stream timeout exceeded"))?
}

/// Stop formatting once the preview is full, including across a list or error chain.
pub(super) fn diagnostic_preview(
    render: impl FnOnce(&mut dyn fmt::Write) -> fmt::Result,
) -> String {
    struct Prefix(String);
    impl fmt::Write for Prefix {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            let remaining = 1024 - self.0.len();
            if text.len() > remaining {
                self.0
                    .push_str(&text[..text.floor_char_boundary(remaining)]);
                return Err(fmt::Error);
            }
            self.0.push_str(text);
            Ok(())
        }
    }

    let mut prefix = Prefix(String::new());
    if render(&mut prefix).is_err() {
        prefix.0.push('…');
    }
    prefix.0
}

pub(super) fn error_preview(error: impl fmt::Display) -> String {
    diagnostic_preview(|out| write!(out, "{error:#}"))
}

pub(super) fn format_stream_warning(message: &str) -> String {
    format!("mcpcli: {}", safe_text(message))
}
