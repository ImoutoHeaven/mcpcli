use super::output::Output;
use mcpcli::ipc::Failure;
use std::io::Write;

pub(super) async fn finish(
    mut output: Output,
    signal: impl Future<Output = std::io::Result<i32>>,
    signal_consumed: bool,
    json_output: bool,
    report: impl Fn(&Failure),
) -> i32 {
    if let Some(mut connection) = output.connection.take() {
        let cleanup = tokio::select! {
            biased;
            result = connection.close() => result.err().map(|error|
                Failure::new(1, "cleanup", format!("MCP operation finished; connection cleanup failed: {error}; do not replay the operation"))),
            interrupted = signal, if !signal_consumed => Some(match interrupted {
                Ok(code) => Failure::new(code, "cancelled", "MCP result received; connection cleanup interrupted; do not replay the operation"),
                Err(error) => Failure::new(1, "cleanup", format!("MCP result received; signal handling failed during cleanup: {error}")),
            }),
        };
        output = output.cleanup(cleanup);
    }
    publish(output, report, |output| {
        let mut stdout = std::io::stdout().lock();
        let mut stderr = std::io::stderr().lock();
        output
            .write_stdout(&mut stdout, &mut stderr, json_output)
            .and_then(|()| stdout.flush())
    })
    .await
}

async fn publish(
    mut output: Output,
    report: impl Fn(&Failure),
    write: impl FnOnce(&Output) -> std::io::Result<()>,
) -> i32 {
    let report_diagnostic = || {
        if let Some(error) = &output.diagnostic {
            report(error);
        }
    };
    if output.value.is_none() {
        report_diagnostic();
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
        report_diagnostic();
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
    let written = write(&output);
    report_diagnostic();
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
        if !stdout_closed(&error) {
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

fn stdout_closed(error: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED};
        if matches!(error.raw_os_error(), Some(code) if code == ERROR_NO_DATA as i32 || code == ERROR_PIPE_NOT_CONNECTED as i32)
        {
            return true;
        }
    }
    error.kind() == std::io::ErrorKind::BrokenPipe
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcpcli::{budget::ByteBudget, media::MediaStore};
    use serde_json::json;
    use std::cell::RefCell;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::Duration;

    async fn media_output(dir: &std::path::Path, clock: Arc<AtomicBool>) -> Output {
        let store = MediaStore::with_options(
            dir.join("media"),
            1024,
            60_000,
            Duration::from_secs(1),
            Arc::new(move || {
                if clock.load(Ordering::Acquire) {
                    Err(std::io::Error::other("clock failed"))
                } else {
                    Ok(1000)
                }
            }),
        );
        let budget = ByteBudget::new(64 * 1024);
        let mut lease = budget.empty_lease();
        let mut value = json!({"content":[{"type":"image","mimeType":"image/png","data":"AQID"}]});
        let batch = store
            .extract_and_save(&mut value, &mut lease, &budget)
            .await
            .unwrap();
        Output::json(value)
            .with_inflight(batch)
            .with_lease(Some(lease))
            .cleanup(Some(Failure::new(4, "cleanup", "close failed")))
    }

    #[tokio::test]
    async fn media_completion_failure_follows_output_and_never_replays_it() {
        let temp = tempfile::tempdir().unwrap();
        let fail_clock = Arc::new(AtomicBool::new(false));
        let output = media_output(temp.path(), fail_clock.clone()).await;
        let trace = RefCell::new(Vec::new());
        let code = publish(
            output,
            |error| trace.borrow_mut().push(error.kind.clone()),
            |out| {
                assert!(out.value.as_ref().unwrap()["savedMedia"][0]["savedPath"].is_string());
                trace.borrow_mut().push("write".to_owned());
                fail_clock.store(true, Ordering::Release);
                Ok(())
            },
        )
        .await;
        assert_eq!(code, 1);
        assert_eq!(trace.into_inner(), ["write", "cleanup", "media_cache"]);
    }

    // Limit file writes only inside a dedicated child, after creating both real batches.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn writeback_errors_stop_publication_and_report_failed_abort() {
        const CHILD: &str = "MCPCLI_TEST_WRITEBACK_FAILURE";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "cli::finish::tests::writeback_errors_stop_publication_and_report_failed_abort",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let first = media_output(root.path(), Arc::new(AtomicBool::new(false))).await;
        let second = media_output(other.path(), Arc::new(AtomicBool::new(false))).await;
        let messages = RefCell::new(Vec::new());
        let report = |failure: &Failure| messages.borrow_mut().push(failure.message.clone());
        let code = publish(first, report, |_| {
            // SAFETY: this single-test child owns its signal disposition and limits.
            // Writes to regular files now fail with EFBIG instead of killing the child.
            unsafe {
                assert_ne!(libc::signal(libc::SIGXFSZ, libc::SIG_IGN), libc::SIG_ERR);
                let limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
            }
            Err(std::io::ErrorKind::BrokenPipe.into())
        })
        .await;
        assert_eq!(code, 1);
        let errors = messages.take();
        assert_eq!(errors.len(), 2);
        assert_eq!(errors[0], "close failed");
        assert!(errors[1].contains("cannot record interrupted media writeback"));
        let code = publish(second, report, |_| panic!("writeback never began")).await;
        assert_eq!(code, 1);
        let errors = messages.into_inner();
        assert_eq!(errors.len(), 3);
        assert_eq!(errors[0], "close failed");
        assert!(errors[1].contains("cannot record media writeback start"));
        assert!(errors[2].contains("cannot record interrupted media writeback"));
    }
}
