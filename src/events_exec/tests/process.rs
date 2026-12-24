use super::*;
use crate::events_exec::process::{Attempt, ProcessTree};
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

#[tokio::test(start_paused = true)]
async fn callback_attempt_shares_one_deadline_and_rejects_ready_results_on_expiry() {
    use futures_util::FutureExt;

    for finish in [9, 10, 11] {
        let attempt = Attempt::new(Duration::from_millis(10));
        tokio::time::advance(Duration::from_millis(6)).await;
        let result = attempt
            .wait(async {
                // Complete in one poll, even when the timer is due.
                let _ = tokio::time::advance(Duration::from_millis(finish - 6)).now_or_never();
                true
            })
            .await;
        assert_eq!(result, (finish < 10).then_some(true));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn late_success_keeps_the_leader_pinned_until_helpers_stop() {
    use futures_util::FutureExt;

    let mut tree = ProcessTree::spawn(&sh("read -r line; sleep 10 & exit 0"), ExecMode::Oneshot)
        .await
        .unwrap();
    let mut group = tree.group();
    let stdin = tree.take_stdin().unwrap();
    let mut stderr = tree.take_stderr().unwrap();
    let attempt = Attempt::new(DEFAULT_EXEC_TIMEOUT);
    {
        let mut exit = std::pin::pin!(tree.wait_exit(false, &attempt));
        assert!(exit.as_mut().now_or_never().is_none());
        drop(stdin);
        assert!(
            timeout(
                Duration::from_secs(3),
                crate::platform::wait_child_success_unreaped(&mut group)
            )
            .await
            .unwrap()
            .unwrap()
        );
        tokio::time::pause();
        tokio::time::advance(DEFAULT_EXEC_TIMEOUT).await;
        assert!(exit.await.unwrap().is_none());
        tokio::time::resume();
    }
    assert_eq!(tree.group(), group);
    tree.kill_tree(Duration::ZERO).await;
    timeout(Duration::from_secs(2), stderr.read_to_end(&mut Vec::new()))
        .await
        .expect("helper still holds the callback stderr pipe")
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn failed_oneshot_stops_helpers_without_losing_exit_status() {
    use std::os::unix::process::ExitStatusExt;
    for (script, code, signal) in [
        ("sleep 10 & exit 7", Some(7), None),
        ("sleep 10 & kill -TERM $$", None, Some(libc::SIGTERM)),
    ] {
        let mut tree = ProcessTree::spawn(&sh(script), ExecMode::Oneshot)
            .await
            .unwrap();
        let mut stderr = tree.take_stderr().unwrap();
        let status = tree
            .wait_exit(false, &Attempt::new(Duration::from_secs(3)))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status.code(), code);
        assert_eq!(status.signal(), signal);
        timeout(Duration::from_secs(2), stderr.read_to_end(&mut Vec::new()))
            .await
            .expect("helper still holds the callback stderr pipe")
            .unwrap();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn successful_or_already_reaped_oneshot_leaves_helpers_running() {
    for already_reaped in [false, true] {
        let script = r#"exec 3<&0; (read -r line <&3 && printf '%s' "$line" >&2) & exit 0"#;
        let mut tree = ProcessTree::spawn(&sh(script), ExecMode::Oneshot)
            .await
            .unwrap();
        let mut stdin = tree.take_stdin().unwrap();
        let mut stderr = tree.take_stderr().unwrap();
        if already_reaped {
            tree.child().wait().await.unwrap();
            assert_eq!(
                tree.wait_exit(false, &Attempt::new(DEFAULT_EXEC_TIMEOUT))
                    .await
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ECHILD)
            );
            assert!(tree.group().is_none());
            tree.kill_tree(Duration::ZERO).await;
        } else {
            assert!(
                tree.wait_exit(false, &Attempt::new(DEFAULT_EXEC_TIMEOUT))
                    .await
                    .unwrap()
                    .unwrap()
                    .success()
            );
        }
        stdin.write_all(b"done\n").await.unwrap();
        drop(stdin);
        let mut reply = String::new();
        timeout(Duration::from_secs(3), stderr.read_to_string(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, "done");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn oneshot_timeout_reaps_entire_process_group() {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("grandchild.pid");
    // Ignore SIGTERM in parent and spawn a grandchild so SIGKILL must clean up the group.
    let script = format!(
        "trap '' TERM; sleep 60 & echo $! > '{}'; wait",
        pid_file.display()
    );
    let mut exec =
        CallbackExecutor::new(sh(&script), ExecMode::Oneshot, Duration::from_millis(250))
            .unwrap()
            .with_shutdown_grace(Duration::from_millis(150));

    let err = exec.deliver(r#"{"id":1}"#).await.unwrap_err();
    assert!(matches!(err, ExecError::Timeout { .. }), "got {err:?}");

    let grandchild_pid: i32 = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    // Give the kernel a brief moment to finish tearing down the killed process group.
    let mut alive = true;
    for _ in 0..20 {
        if unsafe { libc::kill(grandchild_pid, 0) } != 0 {
            alive = false;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !alive,
        "grandchild pid {grandchild_pid} survived timeout kill"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn stream_ack_timeout_reaps_process_tree() {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("stream_gc.pid");
    let script = format!(
        "trap '' TERM; sleep 60 & echo $! > '{}'; IFS= read -r _line; wait",
        pid_file.display()
    );
    let mut exec = CallbackExecutor::new(sh(&script), ExecMode::Stream, Duration::from_millis(250))
        .unwrap()
        .with_shutdown_grace(Duration::from_millis(150));

    let err = exec.deliver(r#"{"hang":true}"#).await.unwrap_err();
    assert!(matches!(err, ExecError::Timeout { .. }), "got {err:?}");
    assert_eq!(exec.worker_pid(), None);

    let grandchild_pid: i32 = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let mut alive = true;
    for _ in 0..20 {
        if unsafe { libc::kill(grandchild_pid, 0) } != 0 {
            alive = false;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !alive,
        "stream grandchild pid {grandchild_pid} survived timeout kill"
    );
}

#[cfg(windows)]
mod callback_tree_tests {
    use super::*;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::{io, process::Stdio};
    use tokio::io::{AsyncBufReadExt, BufReader};
    use windows_sys::Win32::{
        Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::Threading::{
            OpenProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess,
            WaitForSingleObject,
        },
    };

    const PARENT_HELPER: &str =
        "events_exec::tests::process::callback_tree_tests::windows_callback_parent_helper_entry";
    const WORKER_HELPER: &str =
        "events_exec::tests::process::callback_tree_tests::windows_callback_worker_helper_entry";
    const WORKER_PID_PREFIX: &str = "mcpcli-callback-worker:";

    #[test]
    fn windows_callback_parent_helper_entry() {
        if !selected_helper(PARENT_HELPER) {
            return;
        }
        // The worker starts before the parent reports readiness.
        let mut worker = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", WORKER_HELPER, "--nocapture", "--test-threads=1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("cannot start native callback worker");
        eprintln!("{WORKER_PID_PREFIX}{}", worker.id());
        assert!(
            worker
                .wait()
                .expect("cannot wait for callback worker")
                .success()
        );
    }

    #[test]
    fn windows_callback_worker_helper_entry() {
        if !selected_helper(WORKER_HELPER) {
            return;
        }
        std::thread::sleep(Duration::from_secs(60));
    }

    struct Worker(OwnedHandle);

    impl Worker {
        fn open(pid: u32) -> Self {
            // SAFETY: the PID belongs to the worker just reported by this test's callback.
            let raw = unsafe { OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_TERMINATE, 0, pid) };
            assert!(
                !raw.is_null(),
                "cannot open callback worker: {}",
                io::Error::last_os_error()
            );
            // SAFETY: OpenProcess returned a new handle owned by this test.
            let worker = Self(unsafe { OwnedHandle::from_raw_handle(raw) });
            assert_eq!(
                worker.state(),
                WAIT_TIMEOUT,
                "callback worker exited before cleanup"
            );
            worker
        }

        fn state(&self) -> u32 {
            // SAFETY: the process handle stays live through this nonblocking wait.
            unsafe { WaitForSingleObject(self.0.as_raw_handle(), 0) }
        }

        async fn assert_stopped(&self) {
            timeout(Duration::from_secs(5), async {
                loop {
                    match self.state() {
                        WAIT_OBJECT_0 => return,
                        WAIT_TIMEOUT => tokio::time::sleep(Duration::from_millis(10)).await,
                        other => panic!("cannot observe callback worker exit: {other}"),
                    }
                }
            })
            .await
            .expect("callback worker survived process-tree cleanup");
        }
    }

    impl Drop for Worker {
        fn drop(&mut self) {
            if self.state() == WAIT_TIMEOUT {
                // SAFETY: retain this exact worker handle for cleanup if an assertion fails.
                unsafe {
                    TerminateProcess(self.0.as_raw_handle(), 1);
                    WaitForSingleObject(self.0.as_raw_handle(), 3000);
                }
            }
        }
    }

    async fn start_callback(mode: ExecMode) -> (ProcessTree, Worker) {
        let argv = native_callback_argv(PARENT_HELPER);
        let mut tree = ProcessTree::spawn(&argv, mode).await.unwrap();
        let mut stderr = BufReader::new(tree.take_stderr().expect("piped callback stderr")).lines();
        let mut diagnostics = String::new();
        let worker = timeout(Duration::from_secs(15), async {
            while let Some(line) = stderr
                .next_line()
                .await
                .expect("cannot read callback stderr")
            {
                if let Some(pid) = line.strip_prefix(WORKER_PID_PREFIX) {
                    return Worker::open(pid.parse().expect("invalid callback worker PID"));
                }
                diagnostics.push_str(&line);
                diagnostics.push('\n');
            }
            panic!(
                "callback exited before reporting its worker: {:?}; stderr: {diagnostics}",
                tree.child().try_wait().unwrap()
            );
        })
        .await
        .unwrap_or_else(|_| panic!("callback did not start its worker; stderr: {diagnostics}"));
        (tree, worker)
    }

    #[tokio::test]
    async fn windows_callback_timeout_reaps_immediately_spawned_worker() {
        for mode in [ExecMode::Oneshot, ExecMode::Stream] {
            let (mut tree, worker) = start_callback(mode).await;
            assert!(
                tree.wait_exit(false, &Attempt::new(Duration::from_millis(50)))
                    .await
                    .unwrap()
                    .is_none()
            );
            tree.kill_tree(Duration::ZERO).await;
            worker.assert_stopped().await;
        }
    }

    #[tokio::test]
    async fn windows_callback_drop_reaps_immediately_spawned_worker() {
        for mode in [ExecMode::Oneshot, ExecMode::Stream] {
            let (tree, worker) = start_callback(mode).await;
            drop(tree);
            worker.assert_stopped().await;
        }
    }
}
