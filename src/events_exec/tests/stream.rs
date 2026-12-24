use super::*;

#[cfg(unix)]
#[tokio::test]
async fn stream_handles_lf_and_crlf_acks_and_reuses_worker() {
    let script = r#"
while IFS= read -r line; do
  case "$line" in
    *crlf*) printf '{"ok":true}\r\n' ;;
    *) printf '{"ok":true}\n' ;;
  esac
done
"#;
    let mut exec =
        CallbackExecutor::new(sh(script), ExecMode::Stream, Duration::from_secs(5)).unwrap();

    exec.deliver(r#"{"n":1}"#).await.unwrap();
    let first_pid = exec.worker_pid().expect("worker running");
    exec.deliver(r#"{"n":2,"mode":"crlf"}"#).await.unwrap();
    assert_eq!(exec.worker_pid(), Some(first_pid));

    exec.shutdown().await;
    assert_eq!(exec.worker_pid(), None);
}

#[cfg(unix)]
#[tokio::test]
async fn stream_handles_abnormal_exit_and_rejection_then_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let count_file = dir.path().join("starts");
    // First invocation rejects with ok:false, second crashes without ack, third succeeds.
    let script = format!(
        r#"
n=$(cat '{f}' 2>/dev/null || echo 0)
n=$((n + 1))
echo "$n" > '{f}'
IFS= read -r _line
if [ "$n" -eq 1 ]; then
  printf 'rejected reason\n' >&2
  printf '{{"ok":false,"error":"bad payload"}}\n'
  exit 0
elif [ "$n" -eq 2 ]; then
  printf 'crashed mid-stream\n' >&2
  exit 3
else
  printf '{{"ok":true}}\n'
  while IFS= read -r _line; do
    printf '{{"ok":true}}\n'
  done
fi
"#,
        f = count_file.display()
    );
    let mut exec = CallbackExecutor::new(sh(&script), ExecMode::Stream, Duration::from_secs(5))
        .unwrap()
        .with_shutdown_grace(Duration::from_millis(200));

    let err1 = exec.deliver(r#"{"a":1}"#).await.unwrap_err();
    match err1 {
        ExecError::Rejected { message, stderr } => {
            assert_eq!(message, "bad payload");
            assert!(stderr.contains("rejected reason"), "stderr={stderr:?}");
        }
        other => panic!("expected Rejected, got {other:?}"),
    }
    assert_eq!(exec.worker_pid(), None);

    let err2 = exec.deliver(r#"{"a":1}"#).await.unwrap_err();
    match err2 {
        ExecError::StreamClosed { stderr } => {
            assert!(stderr.contains("crashed mid-stream"), "stderr={stderr:?}");
        }
        other => panic!("expected StreamClosed, got {other:?}"),
    }
    assert_eq!(exec.worker_pid(), None);

    exec.deliver(r#"{"a":1}"#).await.unwrap();
    assert!(exec.worker_pid().is_some());
    exec.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn stream_drains_large_stderr_without_deadlock_and_bounds_buffer() {
    // Write >128 KiB to stderr before sending ack; would deadlock without concurrent drain.
    let script = r#"
while IFS= read -r _line; do
  i=0
  while [ "$i" -lt 200 ]; do
    printf '%0700d\n' "$i" >&2
    i=$((i + 1))
  done
  printf '{"ok":true}\n'
done
"#;
    let mut exec =
        CallbackExecutor::new(sh(script), ExecMode::Stream, Duration::from_secs(10)).unwrap();

    exec.deliver(r#"{"heavy":true}"#).await.unwrap();
    let captured_len = exec.worker.as_ref().unwrap().stderr_len();
    assert!(
        captured_len <= MAX_STDERR_BYTES,
        "stderr snapshot exceeded cap: {captured_len}"
    );
    assert!(captured_len > 0);
    exec.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn stream_rejection_does_not_wait_for_unread_stdin() {
    let script = r#"printf '{"ok":false,"error":"callback unavailable"}\n'; exec sleep 60"#;
    let mut exec = CallbackExecutor::new(sh(script), ExecMode::Stream, Duration::from_secs(5))
        .unwrap()
        .with_shutdown_grace(Duration::from_millis(200));

    let event = format!(r#"{{"data":"{}"}}"#, "x".repeat(256 * 1024));
    let err = exec.deliver(&event).await.unwrap_err();
    match err {
        ExecError::Rejected { message, .. } => assert_eq!(message, "callback unavailable"),
        other => panic!("expected Rejected, got {other:?}"),
    }
    assert_eq!(exec.worker_pid(), None);
}

#[cfg(unix)]
#[tokio::test]
async fn stream_invalid_reply_and_eof_do_not_wait_for_unread_stdin() {
    for (script, expected_line) in [
        (
            r#"printf 'callback starting\n'; exec sleep 60"#,
            Some("callback starting"),
        ),
        ("exec 1>&-; exec sleep 60", None),
    ] {
        let mut exec = CallbackExecutor::new(sh(script), ExecMode::Stream, Duration::from_secs(5))
            .unwrap()
            .with_shutdown_grace(Duration::from_millis(200));
        let event = format!(r#"{{"data":"{}"}}"#, "x".repeat(256 * 1024));
        let err = exec.deliver(&event).await.unwrap_err();
        match (err, expected_line) {
            (ExecError::InvalidAck { line, .. }, Some(expected)) => assert_eq!(line, expected),
            (ExecError::StreamClosed { .. }, None) => {}
            other => panic!("unexpected terminal reply: {other:?}"),
        }
        assert_eq!(exec.worker_pid(), None);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn stream_positive_ack_still_waits_for_pending_stdin() {
    let script = r#"printf '{"ok":true}\n'; exec sleep 60"#;
    let mut exec = CallbackExecutor::new(sh(script), ExecMode::Stream, Duration::from_secs(5))
        .unwrap()
        .with_shutdown_grace(Duration::from_millis(200));

    let event = format!(r#"{{"data":"{}"}}"#, "x".repeat(256 * 1024));
    let err = exec.deliver(&event).await.unwrap_err();
    assert!(matches!(err, ExecError::Timeout { .. }), "got {err:?}");
    assert_eq!(exec.worker_pid(), None);
}

#[cfg(unix)]
#[tokio::test]
async fn stream_retains_partial_ack_while_stdin_finishes() {
    let script = r#"
printf '{"ok":'
sleep 0.05
head -n 1 >/dev/null
printf 'true}\n'
while IFS= read -r _line; do
  printf '{"ok":true}\n'
done
"#;
    let mut exec =
        CallbackExecutor::new(sh(script), ExecMode::Stream, Duration::from_secs(5)).unwrap();
    let event = format!(r#"{{"data":"{}"}}"#, "x".repeat(256 * 1024));
    exec.deliver(&event).await.unwrap();
    let worker = exec.worker_pid().expect("worker running");
    exec.deliver(r#"{"data":"next"}"#).await.unwrap();
    assert_eq!(exec.worker_pid(), Some(worker));
    exec.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn stream_positive_ack_accepts_broken_pipe_and_reaps_worker() {
    let script = r#"printf '{"ok":true}\n'; exit 0"#;
    let mut exec = CallbackExecutor::new(sh(script), ExecMode::Stream, Duration::from_secs(5))
        .unwrap()
        .with_shutdown_grace(Duration::from_millis(200));

    let event = format!(r#"{{"data":"{}"}}"#, "x".repeat(256 * 1024));
    exec.deliver(&event).await.unwrap();
    assert_eq!(exec.worker_pid(), None);
}

#[cfg(unix)]
#[tokio::test]
async fn stream_prefers_ack_over_broken_pipe_during_concurrent_exchange() {
    // Reject and exit before reading a 256 KiB line so stdin hits EPIPE while stdout yields ack.
    let script = r#"printf '{"ok":false,"error":"too large"}\n'; exit 0"#;
    let mut exec = CallbackExecutor::new(sh(script), ExecMode::Stream, Duration::from_secs(5))
        .unwrap()
        .with_shutdown_grace(Duration::from_millis(200));

    let big = format!(r#"{{"pad":"{}"}}"#, "x".repeat(256 * 1024));
    let err = exec.deliver(&big).await.unwrap_err();
    match err {
        ExecError::Rejected { message, .. } => assert_eq!(message, "too large"),
        other => panic!("expected Rejected, got {other:?}"),
    }
    assert_eq!(exec.worker_pid(), None);
}

#[cfg(windows)]
#[tokio::test]
async fn windows_stream_handles_lf_and_crlf_acks_and_reuses_worker() {
    let python = std::env::var("MCPCLI_TEST_PYTHON").unwrap_or_else(|_| "python".to_owned());
    let script = "import sys\nfor l in sys.stdin:\n    sys.stdout.buffer.write(b'{\"ok\":true}\\r\\n' if 'crlf' in l else b'{\"ok\":true}\\n')\n    sys.stdout.buffer.flush()\n";
    let mut exec = CallbackExecutor::new(
        vec![python, "-u".to_owned(), "-c".to_owned(), script.to_owned()],
        ExecMode::Stream,
        Duration::from_secs(15),
    )
    .unwrap();

    exec.deliver(r#"{"n":1}"#).await.unwrap();
    let first_pid = exec.worker_pid().expect("worker running");
    exec.deliver(r#"{"n":2,"mode":"crlf"}"#).await.unwrap();
    assert_eq!(exec.worker_pid(), Some(first_pid));

    exec.shutdown().await;
    assert_eq!(exec.worker_pid(), None);
}

#[cfg(windows)]
#[tokio::test]
async fn windows_stream_ack_timeout_reaps_job() {
    let script = "[void][Console]::In.ReadLine(); Start-Sleep -Seconds 60";
    let mut exec = CallbackExecutor::new(ps(script), ExecMode::Stream, Duration::from_millis(500))
        .unwrap()
        .with_shutdown_grace(Duration::from_millis(200));

    let err = exec.deliver(r#"{"hang":true}"#).await.unwrap_err();
    assert!(matches!(err, ExecError::Timeout { .. }), "got {err:?}");
    assert_eq!(exec.worker_pid(), None);
}

#[cfg(unix)]
#[tokio::test]
async fn overlong_ack_stops_a_blocked_write_and_retires_the_worker() {
    let script = format!(
        r#"i=0; while [ "$i" -lt 17 ]; do printf '%s' '{}'; i=$((i + 1)); done; exec sleep 60"#,
        "x".repeat(4096)
    );
    let mut exec = CallbackExecutor::new(sh(&script), ExecMode::Stream, Duration::from_secs(5))
        .unwrap()
        .with_shutdown_grace(Duration::from_millis(100));
    let event = format!(r#"{{"data":"{}"}}"#, "x".repeat(256 * 1024));
    let error = exec.deliver(&event).await.unwrap_err();
    assert!(
        matches!(&error, ExecError::Io { source, .. }
        if source.kind() == std::io::ErrorKind::InvalidData),
        "{error:?}"
    );
    assert_eq!(exec.worker_pid(), None);
}

#[cfg(unix)]
#[tokio::test]
async fn dropped_delivery_cannot_ack_the_next_event() {
    let dir = tempfile::tempdir().unwrap();
    let trace = dir.path().join("events");
    let mut argv = sh(r#"
IFS= read -r event || exit 1
printf '%s\n' "$event" >> "$1"
if [ "$event" = 1 ]; then
  # Hold the first ACK until this worker sees EOF or an unexpected second event.
  IFS= read -r next || printf 'closed\n' >> "$1"
  printf '{"ok":true}\n'
else
  printf '{"ok":false,"error":"second"}\n'
fi
"#);
    argv.extend(["callback".to_owned(), trace.to_str().unwrap().to_owned()]);
    let mut exec = CallbackExecutor::new(argv, ExecMode::Stream, Duration::from_secs(5)).unwrap();
    tokio::select! {
        result = exec.deliver("1") => panic!("unexpected first reply: {result:?}"),
        _ = async {
            while !trace.exists() {
                tokio::task::yield_now().await;
            }
        } => {}
    }
    assert!(matches!(
        exec.deliver("2").await,
        Err(ExecError::Rejected { message, .. }) if message == "second"
    ));
    assert_eq!(std::fs::read_to_string(trace).unwrap(), "1\nclosed\n2\n");
    assert_eq!(exec.worker_pid(), None);
}

#[cfg(unix)]
#[tokio::test]
async fn late_positive_ack_retires_the_stream_worker() {
    let dir = tempfile::tempdir().unwrap();
    let mut argv = sh(r#"
IFS= read -r event || exit 1
: > "$1/received"
while [ ! -f "$1/reply" ]; do sleep 0.01; done
printf '{"ok":true}\n'
: > "$1/replied"
"#);
    argv.extend([
        "callback".to_owned(),
        dir.path().to_str().unwrap().to_owned(),
    ]);
    let mut exec = CallbackExecutor::new(argv, ExecMode::Stream, DEFAULT_EXEC_TIMEOUT).unwrap();
    let wait_for = |file| {
        let path = dir.path().join(file);
        async move {
            while !path.exists() {
                tokio::task::yield_now().await;
            }
        }
    };
    {
        let mut delivery = std::pin::pin!(exec.deliver("1"));
        tokio::select! {
            result = &mut delivery => panic!("unexpected early result: {result:?}"),
            _ = wait_for("received") => {}
        }
        // Park the exchange until both its ACK and timer are ready.
        std::fs::write(dir.path().join("reply"), "").unwrap();
        tokio::time::timeout(Duration::from_secs(5), wait_for("replied"))
            .await
            .unwrap();
        tokio::time::pause();
        tokio::time::advance(DEFAULT_EXEC_TIMEOUT).await;
        assert!(matches!(delivery.await, Err(ExecError::Timeout { .. })));
    }
    assert_eq!(exec.worker_pid(), None);
}
