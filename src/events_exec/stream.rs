use super::process::{Attempt, BoundedStderr, ProcessTree, is_broken_pipe};
use super::types::{ExecError, ExecMode};
use serde::Deserialize;
use std::{io, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{ChildStdin, ChildStdout},
};

const MAX_ACK_LINE_BYTES: usize = 64 * 1024;

pub(super) struct StreamWorker {
    tree: ProcessTree,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    stderr: BoundedStderr,
    exchange_pending: bool,
}

impl StreamWorker {
    #[cfg(test)]
    pub(super) fn pid(&self) -> Option<u32> {
        self.tree.id()
    }

    #[cfg(all(test, unix))]
    pub(super) fn stderr_len(&self) -> usize {
        self.stderr.snapshot().len()
    }

    async fn spawn(argv: &[String]) -> Result<Self, ExecError> {
        let mut tree = ProcessTree::spawn(argv, ExecMode::Stream)
            .await
            .map_err(ExecError::Spawn)?;
        let stdin = tree.take_stdin().expect("piped stdin");
        let stdout = tree.take_stdout().expect("piped stdout");
        let stderr = tree.take_stderr().expect("piped stderr");
        Ok(Self {
            tree,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
            stderr: BoundedStderr::spawn(stderr),
            exchange_pending: false,
        })
    }

    pub(super) async fn shutdown(mut self, grace: Duration) -> String {
        let stdin = self.stdin.take();
        self.tree.shutdown_graceful(stdin, grace).await;
        self.stderr.drain().await;
        self.stderr.snapshot()
    }
}

#[derive(Deserialize)]
struct StreamAck {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
}

enum StreamReply {
    Ack(StreamAck),
    Invalid(String),
    Closed,
    Io(io::Error),
}

fn format_ndjson_line(event_json: &str) -> Result<std::borrow::Cow<'_, str>, ExecError> {
    if event_json.ends_with('\n') && !event_json[..event_json.len() - 1].contains(['\n', '\r']) {
        return Ok(std::borrow::Cow::Borrowed(event_json));
    }
    let trimmed = event_json.trim_end_matches(['\r', '\n']);
    if !trimmed.contains(['\n', '\r']) {
        let mut line = String::with_capacity(trimmed.len() + 1);
        line.push_str(trimmed);
        line.push('\n');
        return Ok(line.into());
    }
    let value: serde_json::Value = serde_json::from_str(trimmed).map_err(|err| {
        ExecError::InvalidConfig(format!("invalid event JSON for stream mode: {err}"))
    })?;
    let mut line = serde_json::to_string(&value).map_err(|err| {
        ExecError::InvalidConfig(format!("failed to serialize event JSON: {err}"))
    })?;
    line.push('\n');
    Ok(line.into())
}

async fn read_bounded_line(reader: &mut BufReader<ChildStdout>) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        let newline = available.iter().position(|&b| b == b'\n');
        let take = newline.map_or(available.len(), |idx| idx + 1);
        if buf.len().saturating_add(take) > MAX_ACK_LINE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "stream callback ack line exceeds 64 KiB limit",
            ));
        }
        buf.extend_from_slice(&available[..take]);
        reader.consume(take);
        if newline.is_some() {
            break;
        }
    }
    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

pub(super) async fn deliver(
    slot: &mut Option<StreamWorker>,
    argv: &[String],
    event_json: &str,
    exec_timeout: Duration,
    shutdown_grace: Duration,
) -> Result<(), ExecError> {
    let line = format_ndjson_line(event_json)?;
    // Dropping deliver leaves the worker available for shutdown, but its ACK belongs
    // to the abandoned event. Retire it before sending another event.
    if let Some(interrupted) = slot.take_if(|worker| worker.exchange_pending) {
        interrupted.shutdown(shutdown_grace).await;
    }
    if slot.is_none() {
        *slot = Some(StreamWorker::spawn(argv).await?);
    }

    let worker = slot.as_mut().expect("worker spawned");
    worker.exchange_pending = true;
    let (stdin, stdout) = (&mut worker.stdin, &mut worker.stdout);
    let exchange = async {
        let write_fut = async {
            let stdin = stdin
                .as_mut()
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "stdin closed"))?;
            stdin.write_all(line.as_bytes()).await?;
            stdin.flush().await
        };
        let read_fut = async {
            match read_bounded_line(stdout).await {
                Ok(Some(line)) => match serde_json::from_str::<StreamAck>(&line) {
                    Ok(ack) => StreamReply::Ack(ack),
                    Err(_) => StreamReply::Invalid(line),
                },
                Ok(None) => StreamReply::Closed,
                Err(source) => StreamReply::Io(source),
            }
        };
        tokio::pin!(write_fut, read_fut);
        // Poll stdin first so an already-ready write error keeps its precedence.
        tokio::select! {
            biased;
            write_res = &mut write_fut => (Some(write_res), read_fut.await),
            read_res = &mut read_fut => {
                let write_res = if matches!(&read_res, StreamReply::Ack(ack) if ack.ok) {
                    Some(write_fut.await)
                } else {
                    None
                };
                (write_res, read_res)
            }
        }
    };
    let exchange = Attempt::new(exec_timeout).wait(exchange).await;

    if matches!(&exchange, Some((Some(Ok(())), StreamReply::Ack(ack))) if ack.ok) {
        worker.exchange_pending = false;
        return Ok(());
    }

    // Only a positive ACK and a complete write leave this worker reusable.
    let stderr = slot
        .take()
        .expect("worker present")
        .shutdown(shutdown_grace)
        .await;
    let Some((write_res, read_res)) = exchange else {
        return Err(ExecError::Timeout {
            timeout: exec_timeout,
            stderr,
        });
    };
    if let Some(Err(source)) = write_res
        && !(is_broken_pipe(&source)
            && matches!(&read_res, StreamReply::Ack(_) | StreamReply::Invalid(_)))
    {
        return Err(ExecError::Io { source, stderr });
    }
    match read_res {
        StreamReply::Ack(ack) if ack.ok => Ok(()),
        StreamReply::Ack(ack) => Err(ExecError::Rejected {
            message: ack.error.unwrap_or_else(|| "ok=false".to_owned()),
            stderr,
        }),
        StreamReply::Invalid(line) => Err(ExecError::InvalidAck { line, stderr }),
        StreamReply::Closed => Err(ExecError::StreamClosed { stderr }),
        StreamReply::Io(source) => Err(ExecError::Io { source, stderr }),
    }
}
