use super::common::{
    StreamConfig, StreamTimings, check_running, error_preview, format_stream_warning,
    jittered_duration, next_backoff, sleep_interruptible, wait_for_command,
};
use crate::{
    budget::{ByteBudget, Leased},
    events_exec::CallbackExecutor,
    ipc::Failure,
};
use anyhow::Result;
use serde_json::Value;
use std::{
    io::{self, Write},
    sync::Arc,
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

fn write_stdout_line(line: &str) -> io::Result<()> {
    // A blocked write must not hold Rust's global stdout lock during process shutdown.
    #[cfg(unix)]
    let mut stdout = {
        use std::os::fd::AsFd;
        std::fs::File::from(std::io::stdout().as_fd().try_clone_to_owned()?)
    };
    #[cfg(windows)]
    let mut stdout = {
        use std::os::windows::io::AsHandle;
        std::fs::File::from(std::io::stdout().as_handle().try_clone_to_owned()?)
    };
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Console::{GetConsoleMode, WriteConsoleW};

        let mut mode = 0;
        // Named-pipe terminals need byte writes; only a console accepts WriteConsoleW.
        // SAFETY: stdout owns the handle and mode is valid writable storage.
        if unsafe { GetConsoleMode(stdout.as_raw_handle(), &mut mode) } != 0 {
            let mut chars = line.chars().peekable();
            let mut buffer = [0u16; 1024];
            while chars.peek().is_some() {
                let mut len = 0;
                while let Some(ch) = chars.peek() {
                    let needed = ch.len_utf16();
                    if len + needed > buffer.len() {
                        break;
                    }
                    chars.next().unwrap().encode_utf16(&mut buffer[len..]);
                    len += needed;
                }
                let mut written = 0;
                while written < len {
                    let mut count = 0;
                    // SAFETY: stdout owns the console handle and the UTF-16 slice is valid
                    // for the synchronous call. The fixed scratch buffer adds no heap copy.
                    let ok = unsafe {
                        WriteConsoleW(
                            stdout.as_raw_handle(),
                            buffer[written..len].as_ptr(),
                            (len - written) as u32,
                            &mut count,
                            std::ptr::null(),
                        )
                    };
                    if ok == 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if count == 0 {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                    written += count as usize;
                }
            }
            return Ok(());
        }
    }
    stdout.write_all(line.as_bytes())?;
    stdout.flush()
}

pub(super) async fn write_blocking(
    line: Leased<String>,
    deadline: Option<Instant>,
    cancel: &CancellationToken,
    write: impl FnOnce(&str) -> io::Result<()> + Send + 'static,
) -> Result<()> {
    let worker_cancel = cancel.clone();
    wait_for_command(deadline, cancel, async move {
        // Cancellation stops waiting; the worker retains its buffer and lease until I/O ends.
        tokio::task::spawn_blocking(move || {
            check_running(deadline, &worker_cancel)?;
            write(&line)?;
            Ok::<(), anyhow::Error>(())
        })
        .await?
    })
    .await??;
    Ok(())
}

pub(super) fn encode_line(payload: &Value, budget: &Arc<ByteBudget>) -> Result<Leased<String>> {
    let (mut bytes, mut lease) =
        crate::json::encode_json_leased(payload, crate::ipc::RESPONSE_LIMIT, budget)?;
    let needed = bytes.len().saturating_add(1);
    if !lease.reserve_vec(&mut bytes, needed, crate::ipc::RESPONSE_LIMIT + 1) {
        return Err(Failure::new(
            1,
            "memory_limit_exceeded",
            "event callback exceeds the active memory limit",
        )
        .into());
    }
    bytes.push(b'\n');

    Ok(Leased::new(
        String::from_utf8(bytes).expect("JSON is UTF-8"),
        lease,
    ))
}

pub(super) struct Sink<'a> {
    executor: Option<CallbackExecutor>,
    stdout: Option<&'a mut (dyn AsyncWrite + Unpin + Send)>,
}

impl<'a> Sink<'a> {
    pub(super) fn new(
        config: &StreamConfig,
        stdout: Option<&'a mut (dyn AsyncWrite + Unpin + Send)>,
    ) -> Result<Self> {
        let executor = match &config.callback_argv {
            Some(argv) => Some(
                CallbackExecutor::new(argv.clone(), config.exec_mode, config.exec_timeout)
                    .map_err(|e| Failure::new(2, "invalid_callback", e.to_string()))?,
            ),
            None => None,
        };

        Ok(Self { executor, stdout })
    }

    pub(super) async fn deliver_with_retry(
        &mut self,
        payload: &Value,
        timings: StreamTimings,
        deadline: Option<Instant>,
        cancel: &CancellationToken,
    ) -> Result<()> {
        check_running(deadline, cancel)?;

        let line = encode_line(payload, ByteBudget::global())?;
        let Some(executor) = self.executor.as_mut() else {
            if let Some(writer) = self.stdout.as_mut() {
                wait_for_command(deadline, cancel, async {
                    writer.write_all(line.as_bytes()).await?;
                    writer.flush().await
                })
                .await??;
            } else {
                write_blocking(line, deadline, cancel, write_stdout_line).await?;
            }
            return check_running(deadline, cancel);
        };

        let mut backoff = timings.initial_backoff;
        loop {
            match wait_for_command(deadline, cancel, executor.deliver(&line)).await? {
                Ok(()) => return Ok(()),
                Err(err) => {
                    eprintln!(
                        "{}",
                        format_stream_warning(&format!(
                            "callback failed ({}); retrying in {}ms",
                            error_preview(err),
                            backoff.as_millis()
                        ))
                    );
                    sleep_interruptible(jittered_duration(backoff), deadline, cancel).await?;
                    backoff = next_backoff(backoff, timings.max_backoff);
                }
            }
        }
    }

    pub(super) async fn shutdown(&mut self) {
        if let Some(executor) = self.executor.as_mut() {
            executor.shutdown().await;
        }
    }
}
