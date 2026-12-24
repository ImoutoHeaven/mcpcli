use super::*;

#[tokio::test]
async fn daemon_waits_for_running_probe_and_preserves_the_active_owner() {
    let base = crate::platform::test_tempdir().unwrap();
    let base_path = base.path().canonicalize().unwrap();
    let config_path = base_path.join("mcpcli.json");
    std::fs::write(&config_path, r#"{"servers":{}}"#).unwrap();
    let loaded = LoadedConfig::load(&config_path).unwrap();
    let paths =
        Paths::with_root(loaded.path.clone(), "startup-probe", &base_path.join("run")).unwrap();

    let probe = Lock::try_acquire(&paths.daemon_lock()).unwrap().unwrap();
    let mut daemon = Box::pin(run_with_options(
        paths.clone(),
        loaded.clone(),
        DaemonOptions::default(),
    ));
    let first_poll = futures_util::poll!(&mut daemon);
    assert!(
        first_poll.is_pending(),
        "daemon must wait for the running probe to release its lock: {first_poll:?}"
    );
    assert!(State::load(&paths).unwrap().is_none());
    #[cfg(unix)]
    assert!(!paths.socket.exists() && !paths.control_socket.exists());
    drop(probe);

    let daemon_task = tokio::spawn(daemon);
    timeout(runtime::START_WAIT, async {
        loop {
            if runtime::exchange(
                &paths,
                &paths
                    .request("", Operation::Status, Duration::from_millis(200))
                    .unwrap(),
            )
            .await
            .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    let state = State::load(&paths).unwrap().unwrap();

    let duplicate = timeout(
        runtime::START_WAIT + Duration::from_secs(2),
        run_with_options(paths.clone(), loaded, DaemonOptions::default()),
    )
    .await
    .unwrap()
    .unwrap_err();
    let diagnostic = format!("{duplicate:#}");
    assert!(diagnostic.contains("cannot acquire daemon lifetime lock"));
    assert!(diagnostic.contains("timed out waiting for runtime lock"));
    assert_eq!(State::load(&paths).unwrap().unwrap().epoch, state.epoch);
    assert!(!daemon_task.is_finished());
    let (status, _lease) = runtime::exchange(
        &paths,
        &paths
            .request("", Operation::Status, Duration::from_secs(2))
            .unwrap(),
    )
    .await
    .unwrap();
    assert!(status.result.is_some());

    runtime::stop(&paths).await.unwrap();
    daemon_task.await.unwrap().unwrap();
    assert!(State::load(&paths).unwrap().unwrap().clean_stop);
}

#[cfg(unix)]
#[tokio::test]
async fn daemon_starts_and_restarts_with_fallback_sockets() {
    let base = crate::platform::test_tempdir().unwrap();
    let base_path = base.path().canonicalize().unwrap();
    let config_path = base_path.join("mcpcli.json");
    std::fs::write(&config_path, r#"{"servers":{}}"#).unwrap();
    let loaded = LoadedConfig::load(&config_path).unwrap();
    let root = base_path.join("r".repeat(140));
    let paths = Paths::with_root(loaded.path.clone(), "fallback", &root).unwrap();
    let leaf = paths.socket.parent().unwrap();
    assert_ne!(leaf, paths.directory);
    #[cfg(target_os = "freebsd")]
    assert!(!leaf.exists());

    for _ in 0..2 {
        let mut daemon = Box::pin(run(paths.clone(), loaded.clone()));
        let startup = async {
            timeout(runtime::START_WAIT, async {
                loop {
                    let request = paths
                        .request("", Operation::Status, Duration::from_millis(250))
                        .unwrap();
                    if runtime::exchange(&paths, &request)
                        .await
                        .is_ok_and(|(status, _)| status.result.is_some())
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .unwrap();
        };
        tokio::select! {
            result = &mut daemon => panic!("daemon exited during startup: {result:?}"),
            () = startup => {},
        }
        let daemon = tokio::spawn(daemon);
        runtime::stop(&paths).await.unwrap();
        daemon.await.unwrap().unwrap();
        assert!(!paths.socket.exists() && !paths.control_socket.exists());
        #[cfg(target_os = "freebsd")]
        assert!(!leaf.exists());
    }
}

#[test]
fn accept_error_classification_matches_transient_and_fd_exhaustion_cases() {
    use std::io;

    for kind in [
        io::ErrorKind::ConnectionAborted,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::BrokenPipe,
        io::ErrorKind::Interrupted,
        io::ErrorKind::WouldBlock,
    ] {
        let err = io::Error::new(kind, "transient");
        assert!(is_transient_accept_error(&err), "{kind:?}");
        assert!(!is_fd_exhaustion_error(&err), "{kind:?}");
    }

    for kind in [
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::AddrInUse,
        io::ErrorKind::InvalidInput,
    ] {
        let err = io::Error::new(kind, "fatal");
        assert!(!is_transient_accept_error(&err), "{kind:?}");
        assert!(!is_fd_exhaustion_error(&err), "{kind:?}");
    }

    #[cfg(windows)]
    for code in [
        windows_sys::Win32::Foundation::ERROR_NO_DATA as i32,
        windows_sys::Win32::Foundation::ERROR_PIPE_NOT_CONNECTED as i32,
    ] {
        let err = io::Error::from_raw_os_error(code);
        assert!(is_transient_accept_error(&err), "code {code}");
        assert!(!is_fd_exhaustion_error(&err), "code {code}");
    }

    #[cfg(unix)]
    for code in [libc::EMFILE, libc::ENFILE] {
        let err = io::Error::from_raw_os_error(code);
        assert!(is_transient_accept_error(&err), "errno {code}");
        assert!(is_fd_exhaustion_error(&err), "errno {code}");
    }
}
