use super::process::{BoundedStderr, ProcessTree, is_broken_pipe};
use super::types::{ExecError, ExecMode};
use std::time::Duration;
use tokio::{io::AsyncWriteExt, time::timeout};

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

    let run = timeout(exec_timeout, async {
        let write_res = async {
            stdin.write_all(&payload).await?;
            // On Windows the final write runs in the background until flushed.
            stdin.flush().await?;
            stdin.shutdown().await
        }
        .await;
        drop(stdin);

        let write_res = match write_res {
            Err(error) if !is_broken_pipe(&error) => return Err(error),
            result => result,
        };
        let status = tree.wait_exit(write_res.is_err()).await?;
        // A nonzero exit explains an early close, but exit 0 cannot confirm a failed write.
        if status.success() {
            write_res?;
        }
        Ok(status)
    })
    .await;
    if !matches!(run, Ok(Ok(_))) {
        tree.kill_tree(shutdown_grace).await;
    }
    stderr.drain().await;
    match run {
        Ok(Ok(status)) if status.success() => Ok(()),
        Ok(Ok(status)) => Err(ExecError::NonZeroExit {
            code: status.code(),
            stderr: stderr.snapshot(),
        }),
        Ok(Err(source)) => Err(ExecError::Io {
            source,
            stderr: stderr.snapshot(),
        }),
        Err(_) => Err(ExecError::Timeout {
            timeout: exec_timeout,
            stderr: stderr.snapshot(),
        }),
    }
}
