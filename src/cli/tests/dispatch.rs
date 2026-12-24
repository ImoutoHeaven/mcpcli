use super::*;

#[test]
fn signal_only_changes_cancelled_outcomes() {
    use crate::cli::settle;

    for code in [0, 3] {
        let mut output = Output::json(json!({"isError": code == 3}));
        output.code = code;
        let output =
            settle(Ok(output), Some(130)).cleanup(Some(Failure::new(1, "cleanup", "close failed")));
        assert_eq!(output.code, if code == 0 { 1 } else { 3 });
        assert_eq!(output.value.unwrap()["isError"], code == 3);
        assert_eq!(output.diagnostic.unwrap().kind, "cleanup");
    }

    let cancelled = || Failure::new(4, "cancelled", "stopped").uncertain(true);
    for result in [
        Ok(Output::failure(cancelled().into())),
        Err(cancelled().into()),
    ] {
        let output = settle(result, Some(143));
        let failure = output.diagnostic.unwrap();
        assert_eq!((output.code, failure.code), (143, 143));
        assert!(failure.outcome_unknown);
    }
}

#[test]
fn cleanup_failure_does_not_replace_known_tool_error_exit() {
    let mut output = Output::json(json!({"isError":true}));
    output.code = 3;
    let output = output.cleanup(Some(Failure::new(1, "cleanup", "cleanup failed")));
    assert_eq!(output.code, 3);
    assert_eq!(output.value, Some(json!({"isError":true})));
    assert_eq!(output.diagnostic.unwrap().kind, "cleanup");
}

#[test]
fn sub_millisecond_dispatch_budget_returns_exit_5_timeout() {
    let err = check_dispatch_budgets(
        Duration::from_millis(1000),
        None,
        Duration::from_micros(999_500),
    )
    .unwrap_err();
    assert_eq!(err.code, 5);
    assert_eq!(err.kind, "timeout");

    let hard_err = check_dispatch_budgets(
        Duration::from_secs(5),
        Some(Duration::from_millis(1000)),
        Duration::from_micros(999_999),
    )
    .unwrap_err();
    assert_eq!(hard_err.code, 5);
    assert_eq!(hard_err.kind, "timeout");

    let zero_err =
        check_dispatch_budgets(Duration::from_secs(1), None, Duration::from_secs(2)).unwrap_err();
    assert_eq!(zero_err.code, 5);
    assert_eq!(zero_err.kind, "timeout");

    let (rem, rem_hard) = check_dispatch_budgets(
        Duration::from_millis(1000),
        Some(Duration::from_millis(2000)),
        Duration::from_millis(999),
    )
    .unwrap();
    assert_eq!(rem, Duration::from_millis(1));
    assert_eq!(rem_hard, Some(Duration::from_millis(1001)));
}

#[test]
fn top_level_futures_stay_within_windows_stack_budget() {
    let cli = Cli::try_parse_from(["mcpcli", "catalog"]).unwrap();
    let uncertain = AtomicBool::new(false);
    let run_size = std::mem::size_of_val(&run(&cli, &uncertain, None));
    let entry_size = std::mem::size_of_val(&entry(cli));
    assert!(
        entry_size < 32 * 1024,
        "entry future is {entry_size} bytes; keep under 32 KiB for Windows 1 MiB stacks"
    );
    assert!(
        run_size < 64 * 1024,
        "run future is {run_size} bytes; keep under 64 KiB for Windows 1 MiB stacks"
    );
}

#[tokio::test]
async fn oneshot_grep_and_client_secret_stdin_respect_interrupt() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_string(&json!({
            "version": 1,
            "servers": {
                "remote": {
                    "transport": "http",
                    "url": "https://example.invalid/mcp"
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let cfg_str = cfg_path.to_str().unwrap();
    let uncertain = AtomicBool::new(false);
    let cancel = tokio_util::sync::CancellationToken::new();
    cancel.cancel();

    let grep_cli =
        Cli::try_parse_from(["mcpcli", "--config", cfg_str, "--oneshot", "grep", "tool"]).unwrap();
    let grep_err = run(&grep_cli, &uncertain, Some(&cancel))
        .await
        .err()
        .expect("expected grep cancellation")
        .downcast::<Failure>()
        .unwrap();
    assert_eq!(grep_err.code, 130);
    assert_eq!(grep_err.kind, "cancelled");
    assert_eq!(grep_err.message, "interrupted during grep");

    let login_cli = Cli::try_parse_from([
        "mcpcli",
        "--config",
        cfg_str,
        "auth",
        "login",
        "remote",
        "--grant",
        "client-credentials",
        "--client-secret-stdin",
    ])
    .unwrap();
    let login_err = run(&login_cli, &uncertain, Some(&cancel))
        .await
        .err()
        .expect("expected client secret stdin cancellation")
        .downcast::<Failure>()
        .unwrap();
    assert_eq!(login_err.code, 130);
    assert_eq!(login_err.kind, "cancelled");
    assert_eq!(
        login_err.message,
        "interrupted while reading client secret from stdin"
    );
}

#[tokio::test]
async fn daemon_reload_cli_parsing_and_oneshot_rejection() {
    let basic = Cli::try_parse_from(["mcpcli", "daemon", "reload"]).unwrap();
    assert_eq!(basic.timeout, None);
    assert!(matches!(
        basic.command,
        Command::Daemon {
            command: DaemonCommand::Reload { force: false }
        }
    ));

    let forced = Cli::try_parse_from(["mcpcli", "daemon", "reload", "--force"]).unwrap();
    assert!(matches!(
        forced.command,
        Command::Daemon {
            command: DaemonCommand::Reload { force: true }
        }
    ));

    let timed = Cli::try_parse_from(["mcpcli", "--timeout", "25", "daemon", "reload"]).unwrap();
    assert_eq!(timed.timeout, Some(25));
    assert!(matches!(
        timed.command,
        Command::Daemon {
            command: DaemonCommand::Reload { force: false }
        }
    ));

    let oneshot = Cli::try_parse_from(["mcpcli", "--oneshot", "daemon", "reload"]).unwrap();
    let uncertain = AtomicBool::new(false);
    let err = run(&oneshot, &uncertain, None)
        .await
        .err()
        .expect("expected --oneshot daemon reload rejection")
        .downcast::<Failure>()
        .unwrap();
    assert_eq!(err.code, 2);
    assert_eq!(err.kind, "mode");
}

#[tokio::test]
async fn daemon_reload_status_probe_detects_build_and_protocol_mismatch() {
    use crate::cli::remote::reload_daemon;
    use mcpcli::{ipc, platform, runtime};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[cfg(all(unix, not(target_os = "android")))]
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    #[cfg(any(target_os = "android", windows))]
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("mcpcli.json");
    std::fs::write(&cfg_path, r#"{"version":1,"servers":{}}"#).unwrap();
    let root = dir.path().join("rt");
    let paths = runtime::Paths::with_root(cfg_path, "default", &root).unwrap();
    let _daemon_lock = runtime::Lock::try_acquire(&paths.daemon_lock())
        .unwrap()
        .expect("daemon lock must be free");
    let mut listener = platform::local::Listener::bind(paths.control_socket.as_os_str()).unwrap();
    platform::secure_endpoint(&paths.control_socket).unwrap();

    for (reply_protocol, reply_build, expected_code, expected_kind) in [
        (ipc::PROTOCOL, "old-pre-reload-build", 6, "daemon_mismatch"),
        (
            ipc::PROTOCOL - 1,
            paths.build.as_str(),
            6,
            "daemon_mismatch",
        ),
        (ipc::PROTOCOL, paths.build.as_str(), 4, "daemon_transport"),
    ] {
        let ns = paths.namespace.clone();
        let build = reply_build.to_owned();
        let server = tokio::spawn(async move {
            // 1. Accept Reload and immediately drop connection (simulates pre-reload daemon).
            let mut conn = listener.accept().await.unwrap();
            let mut hdr = [0u8; 4];
            conn.read_exact(&mut hdr).await.unwrap();
            let len = u32::from_le_bytes(hdr) as usize;
            let mut body = vec![0u8; len];
            conn.read_exact(&mut body).await.unwrap();
            drop(conn);

            // 2. Accept follow-up Status probe and send synthetic response.
            let mut conn = listener.accept().await.unwrap();
            conn.read_exact(&mut hdr).await.unwrap();
            let len = u32::from_le_bytes(hdr) as usize;
            let mut body = vec![0u8; len];
            conn.read_exact(&mut body).await.unwrap();
            let resp = ipc::Response {
                protocol: reply_protocol,
                namespace: ns,
                build,
                epoch: "mock-old".into(),
                result: Some(json!({"running": true})),
                error: None,
            };
            let payload = serde_json::to_vec(&resp).unwrap();
            conn.write_all(&(payload.len() as u32).to_le_bytes())
                .await
                .unwrap();
            conn.write_all(&payload).await.unwrap();
            conn.flush().await.unwrap();
            listener
        });

        let err = reload_daemon(&paths, false, Duration::from_secs(2))
            .await
            .err()
            .expect("expected reload failure")
            .downcast::<Failure>()
            .unwrap();
        assert_eq!(err.code, expected_code);
        assert_eq!(err.kind, expected_kind);
        listener = server.await.unwrap();
    }
}
