use super::process::{Attempt, BoundedStderr, ProcessTree, is_broken_pipe};
use super::types::{ExecError, ExecMode};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

pub(super) async fn deliver(
    argv: &[String],
    event_json: &str,
    exec_timeout: Duration,
    shutdown_grace: Duration,
) -> Result<(), ExecError> {
    let mut tree = ProcessTree::spawn(argv, ExecMode::Oneshot)
        .await
        .map_err(ExecError::Spawn)?;
    let mut stdin = tree.take_stdin().expect("piped stdin");
    let stderr = tree.take_stderr().expect("piped stderr");
    let mut stderr = BoundedStderr::spawn(stderr);

    let payload = if event_json.ends_with('\n') {
        std::borrow::Cow::Borrowed(event_json.as_bytes())
    } else {
        let mut owned = Vec::with_capacity(event_json.len() + 1);
        owned.extend_from_slice(event_json.as_bytes());
        owned.push(b'\n');
        std::borrow::Cow::Owned(owned)
    };

    let attempt = Attempt::new(exec_timeout);
    let write = attempt
        .wait(async {
            stdin.write_all(&payload).await?;
            // On Windows the final write runs in the background until flushed.
            stdin.flush().await?;
            stdin.shutdown().await
        })
        .await;
    drop(stdin);

    let run = match write {
        None => Ok(None),
        Some(Err(error)) if !is_broken_pipe(&error) => Err(error),
        Some(result) => match tree.wait_exit(result.is_err(), &attempt).await {
            // A nonzero exit explains an early close, but exit 0 cannot confirm a failed write.
            Ok(Some(status)) if status.success() => result.map(|()| Some(status)),
            other => other,
        },
    };
    if !matches!(run, Ok(Some(_))) {
        tree.kill_tree(shutdown_grace).await;
    }
    stderr.drain().await;
    match run {
        Ok(Some(status)) if status.success() => Ok(()),
        Ok(Some(status)) => Err(ExecError::NonZeroExit {
            code: status.code(),
            stderr: stderr.snapshot(),
        }),
        Err(source) => Err(ExecError::Io {
            source,
            stderr: stderr.snapshot(),
        }),
        Ok(None) => Err(ExecError::Timeout {
            timeout: exec_timeout,
            stderr: stderr.snapshot(),
        }),
    }
}
