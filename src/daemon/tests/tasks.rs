use super::*;

async fn ready_client_cancellation_prevents_dispatch(sentinel: bool) {
    let temp = crate::platform::test_tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let config_path = root.join("mcpcli.json");
    let log = root.join("wire.jsonl");
    let python = std::env::var("MCPCLI_TEST_PYTHON")
        .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into());
    std::fs::write(
        &config_path,
        serde_json::to_vec(&json!({
            "servers": {"state": {
                "transport": "stdio",
                "command": python,
                "args": [
                    "-u", "-c", include_str!("../../../tests/fixtures/cli_server.py"),
                    "--log", log
                ]
            }}
        }))
        .unwrap(),
    )
    .unwrap();
    let app = reload_test_app(&config_path);
    let registry = app.registry_snapshot();
    execute_snapshot_operation(
        &app,
        &registry,
        Operation::Tools {
            server: "state".into(),
            refresh: false,
        },
    )
    .await
    .unwrap();
    let call = |tool: &str| Operation::Call {
        server: "state".into(),
        tool: tool.into(),
        arguments: serde_json::Map::new(),
        inline_media: false,
        detach: false,
        expected_schema: None,
        refresh: false,
    };
    let request = app
        .paths
        .request_call_with_budgets(
            &registry.config.digest,
            call("increment"),
            Duration::from_secs(60),
            Some(Duration::from_secs(60)),
            Duration::ZERO,
        )
        .unwrap();
    let mut listener =
        crate::platform::local::Listener::bind(app.paths.socket.as_os_str()).unwrap();
    let (mut frame, _lease) =
        ipc::encode_frame_leased(&request, ipc::REQUEST_LIMIT, &app.options.budget).unwrap();
    if sentinel {
        frame.push(0);
    }
    let (stream, mut client, blocking_client) = if cfg!(windows) && !sentinel {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(0);
        }
        let client = options.open(&app.paths.socket).unwrap();
        let stream = listener.accept().await.unwrap();
        (stream, None, Some(client))
    } else {
        let mut client = crate::platform::local::connect(app.paths.socket.as_os_str())
            .await
            .unwrap();
        let stream = listener.accept().await.unwrap();
        client.write_all(&frame).await.unwrap();
        client.flush().await.unwrap();
        (stream, sentinel.then_some(client), None)
    };
    let connections = Arc::new(Semaphore::new(1));
    let permit = connections.acquire_owned().await.unwrap();
    let handling = handle(stream, app.clone(), false, permit);
    tokio::pin!(handling);
    if let Some(mut client) = blocking_client {
        // Authenticate the live pipe peer before queuing the request and EOF together.
        assert!(futures_util::poll!(&mut handling).is_pending());
        assert!(frame.len() < 4096, "request must fit the pipe read buffer");
        std::io::Write::write_all(&mut client, &frame).unwrap();
        // Closing the synchronous client cannot be deferred by pending IOCP writes.
        drop(client);
    }
    timeout(Duration::from_secs(5), handling).await.unwrap();
    let failure = if let Some(client) = client.as_mut() {
        let (response, _) = ipc::read_frame_with_budget::<_, ipc::Response>(
            client,
            ipc::RESPONSE_LIMIT,
            &app.options.budget,
        )
        .await
        .unwrap()
        .unwrap();
        Some(response.error.unwrap())
    } else {
        None
    };
    let current = execute_snapshot_operation(&app, &registry, call("get"))
        .await
        .unwrap();
    execute_snapshot_operation(
        &app,
        &registry,
        Operation::Reset {
            server: "state".into(),
            force: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(current["result"]["structuredContent"]["state"], json!({}));
    let events = std::fs::read_to_string(log).unwrap();
    assert!(
        !events
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .any(|event| event["event"] == "call" && event["tool"] == "increment"),
        "{events}"
    );
    if let Some(failure) = failure {
        assert_eq!(failure.kind, "cancelled");
        assert!(!failure.outcome_unknown, "{failure:?}");
    }
}

#[tokio::test]
async fn dual_clock_ready_cancel_sentinel_prevents_dispatch() {
    ready_client_cancellation_prevents_dispatch(true).await;
}

#[tokio::test]
async fn dual_clock_ready_eof_prevents_dispatch() {
    ready_client_cancellation_prevents_dispatch(false).await;
}

#[tokio::test]
async fn dual_clock_ready_results_survive_cancel_sentinel() {
    use std::future::Future;
    use std::task::{Context, Wake, Waker};
    use tokio::sync::Notify;

    struct HandleWake(Notify);
    impl Wake for HandleWake {
        fn wake(self: Arc<Self>) {
            self.0.notify_one();
        }
    }

    let temp = crate::platform::test_tempdir().unwrap();
    let config_path = temp.path().canonicalize().unwrap().join("mcpcli.json");
    let python = std::env::var("MCPCLI_TEST_PYTHON")
        .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into());
    let script = r#"import json, sys
for line in sys.stdin:
    req = json.loads(line)
    if "id" not in req:
        continue
    method = req["method"]
    out = {"jsonrpc": "2.0", "id": req["id"]}
    if method == "server/discover":
        out["result"] = {
            "resultType": "complete", "supportedVersions": ["2026-07-28"],
            "capabilities": {"tools": {}, "extensions": {"io.modelcontextprotocol/tasks": {}}},
            "ttlMs": 60000, "cacheScope": "public",
            "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "ready", "version": "1"}}
        }
    elif method == "tools/list":
        out["result"] = {"tools": [
            {"name": name, "inputSchema": {"type": "object"}} for name in ("success", "failure")
        ]}
    elif method == "tools/call":
        if req["params"]["name"] == "failure":
            out["error"] = {"code": -32000, "message": "known failure"}
        else:
            out["result"] = {"content": [{"type": "text", "text": "known result"}]}
    elif method == "tasks/get":
        out["result"] = {
            "resultType": "complete", "taskId": req["params"]["taskId"], "status": "completed",
            "createdAt": "2026-01-01T00:00:00Z", "lastUpdatedAt": "2026-01-01T00:00:01Z",
            "result": {"content": [{"type": "text", "text": "known task result"}]}
        }
    else:
        out["error"] = {"code": -32601, "message": "unsupported"}
    print(json.dumps(out), flush=True)
"#;
    std::fs::write(
        &config_path,
        serde_json::to_vec(&json!({
            "servers": {"state": {"transport": "stdio", "command": python, "args": ["-u", "-c", script]}}
        }))
        .unwrap(),
    )
    .unwrap();
    let app = reload_test_app(&config_path);
    let registry = app.registry_snapshot();
    execute_snapshot_operation(
        &app,
        &registry,
        Operation::Tools {
            server: "state".into(),
            refresh: false,
        },
    )
    .await
    .unwrap();
    let mut listener =
        crate::platform::local::Listener::bind(app.paths.socket.as_os_str()).unwrap();
    let call = |tool: &str| Operation::Call {
        server: "state".into(),
        tool: tool.into(),
        arguments: serde_json::Map::new(),
        inline_media: true,
        detach: false,
        expected_schema: None,
        refresh: false,
    };
    for (name, operation) in [
        ("success", call("success")),
        ("failure", call("failure")),
        (
            "task",
            Operation::TasksGet {
                server: "state".into(),
                task_id: "ready".into(),
                wait: true,
                inline_media: true,
            },
        ),
    ] {
        let request = app
            .paths
            .request_call_with_budgets(
                &registry.config.digest,
                operation,
                Duration::from_secs(60),
                None,
                Duration::ZERO,
            )
            .unwrap();
        let mut client = crate::platform::local::connect(app.paths.socket.as_os_str())
            .await
            .unwrap();
        let stream = listener.accept().await.unwrap();
        let (frame, _lease) =
            ipc::encode_frame_leased(&request, ipc::REQUEST_LIMIT, &app.options.budget).unwrap();
        client.write_all(&frame).await.unwrap();
        let connections = Arc::new(Semaphore::new(1));
        let permit = connections.acquire_owned().await.unwrap();
        // Cooperative yields must not be mistaken for an MCP response waking this manual poll.
        let mut handling = Box::pin(tokio::task::unconstrained(handle(
            stream,
            app.clone(),
            false,
            permit,
        )));
        let wake = Arc::new(HandleWake(Notify::new()));
        let waker = Waker::from(wake.clone());
        timeout(Duration::from_secs(5), async {
            loop {
                assert!(
                    handling
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                if registry.servers["state"].state.try_lock().is_err() {
                    break;
                }
                wake.0.notified().await;
            }
        })
        .await
        .unwrap();

        // Let the MCP response wake the suspended handler before making cancellation ready too.
        timeout(Duration::from_secs(5), wake.0.notified())
            .await
            .unwrap();
        client.write_all(&[0]).await.unwrap();
        timeout(Duration::from_secs(5), wake.0.notified())
            .await
            .unwrap();
        timeout(Duration::from_secs(5), handling).await.unwrap();
        let (response, _) = ipc::read_frame_with_budget::<_, ipc::Response>(
            &mut client,
            ipc::RESPONSE_LIMIT,
            &app.options.budget,
        )
        .await
        .unwrap()
        .unwrap();
        match name {
            "failure" => {
                let failure = response.error.unwrap();
                assert_eq!(failure.kind, "mcp_protocol", "{failure:?}");
                assert!(failure.message.contains("known failure"), "{failure:?}");
            }
            "task" => {
                assert!(response.error.is_none(), "{response:?}");
                assert_eq!(response.result.unwrap()["status"], "completed");
            }
            _ => {
                assert!(response.error.is_none(), "{response:?}");
                assert_eq!(
                    response.result.unwrap()["content"][0]["text"],
                    "known result"
                );
            }
        }
    }
    execute_snapshot_operation(
        &app,
        &registry,
        Operation::Reset {
            server: "state".into(),
            force: false,
        },
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn dual_clock_call_progress_timeout_queue_timeout_and_force_reset() {
    let (url, server_task) = start_mock_progress_http_server().await;
    let base = crate::platform::test_tempdir().unwrap();
    let base_path = base.path().canonicalize().unwrap();
    let cfg_path = base_path.join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_string(&json!({
            "servers": {
                "mock": {
                    "transport": "http",
                    "url": url
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let loaded = LoadedConfig::load(&cfg_path).unwrap();
    let root = base_path.join("runtime");
    let paths = Paths::with_root(loaded.path.clone(), "dualclk", &root).unwrap();

    let daemon_paths = paths.clone();
    let daemon_loaded = loaded.clone();
    let daemon_task = tokio::spawn(async move {
        run_with_options(daemon_paths, daemon_loaded, DaemonOptions::default()).await
    });

    for _ in 0..80 {
        if paths.running().unwrap_or(false)
            && runtime::exchange(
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

    // 1. Unbounded Call (max_timeout_ms: None) runs past idle timeout (600ms) to ~1.3s when progress arrives.
    let req_ok = paths
        .request_call_with_budgets(
            &loaded.digest,
            Operation::Call {
                server: "mock".into(),
                tool: "progress_ok".into(),
                arguments: serde_json::Map::new(),
                inline_media: false,
                detach: false,
                expected_schema: None,
                refresh: false,
            },
            Duration::from_millis(600),
            None,
            Duration::ZERO,
        )
        .unwrap();
    let (resp_ok, _) = runtime::exchange(&paths, &req_ok).await.unwrap();
    let val = resp_ok.result.unwrap();
    assert_eq!(
        val["result"]["content"][0]["text"], "completed",
        "got: {val}"
    );

    // Startup consumes admission time without shortening later progress gaps.
    for hard in [None, Some(Duration::from_millis(2_500))] {
        let request = paths
            .request_call_with_budgets(
                &loaded.digest,
                Operation::Call {
                    server: "mock".into(),
                    tool: "progress_ok".into(),
                    arguments: json!({"interval_ms": 700, "steps": 2})
                        .as_object()
                        .unwrap()
                        .clone(),
                    inline_media: false,
                    detach: false,
                    expected_schema: None,
                    refresh: false,
                },
                Duration::from_secs(1),
                hard,
                Duration::from_millis(400),
            )
            .unwrap();
        let (response, _) = runtime::exchange(&paths, &request).await.unwrap();
        assert_eq!(
            response.result.unwrap()["result"]["content"][0]["text"],
            "completed"
        );
    }

    // 2. Silent tool times out at ~500ms with exit 5 and outcome_unknown = true.
    let started = Instant::now();
    let req_silent = paths
        .request_call_with_budgets(
            &loaded.digest,
            Operation::Call {
                server: "mock".into(),
                tool: "progress_silent".into(),
                arguments: serde_json::Map::new(),
                inline_media: false,
                detach: false,
                expected_schema: None,
                refresh: false,
            },
            Duration::from_millis(500),
            None,
            Duration::ZERO,
        )
        .unwrap();
    let err_silent = runtime::exchange(&paths, &req_silent).await.unwrap_err();
    let fail_silent = err_silent.downcast_ref::<Failure>().unwrap();
    assert_eq!(fail_silent.code, 5);
    assert_eq!(fail_silent.kind, "timeout");
    assert!(fail_silent.outcome_unknown);
    assert!(started.elapsed() < Duration::from_secs(2));

    // 3. Explicit max_timeout_ms caps a continuously progressing tool at ~900ms.
    let started = Instant::now();
    let req_capped = paths
        .request_call_with_budgets(
            &loaded.digest,
            Operation::Call {
                server: "mock".into(),
                tool: "progress_forever".into(),
                arguments: serde_json::Map::new(),
                inline_media: false,
                detach: false,
                expected_schema: None,
                refresh: false,
            },
            Duration::from_millis(500),
            Some(Duration::from_millis(900)),
            Duration::ZERO,
        )
        .unwrap();
    let err_capped = runtime::exchange(&paths, &req_capped).await.unwrap_err();
    let fail_capped = err_capped.downcast_ref::<Failure>().unwrap();
    assert_eq!(fail_capped.code, 5);
    assert_eq!(fail_capped.kind, "timeout");
    assert!(fail_capped.outcome_unknown);
    assert!(started.elapsed() < Duration::from_secs(2));

    // 4. Queued Call times out promptly instead of hanging behind a long unbounded Call,
    //    and reset --force interrupts the in-flight long Call immediately.
    let long_paths = paths.clone();
    let long_digest = loaded.digest.clone();
    let long_call = tokio::spawn(async move {
        let req = long_paths
            .request_call_with_budgets(
                &long_digest,
                Operation::Call {
                    server: "mock".into(),
                    tool: "progress_forever".into(),
                    arguments: serde_json::Map::new(),
                    inline_media: false,
                    detach: false,
                    expected_schema: None,
                    refresh: false,
                },
                Duration::from_millis(800),
                None,
                Duration::ZERO,
            )
            .unwrap();
        runtime::exchange(&long_paths, &req).await
    });
    tokio::time::sleep(Duration::from_millis(250)).await;

    let q_started = Instant::now();
    let req_queued = paths
        .request_call_with_budgets(
            &loaded.digest,
            Operation::Call {
                server: "mock".into(),
                tool: "progress_ok".into(),
                arguments: serde_json::Map::new(),
                inline_media: false,
                detach: false,
                expected_schema: None,
                refresh: false,
            },
            Duration::from_millis(350),
            None,
            Duration::ZERO,
        )
        .unwrap();
    let err_queued = runtime::exchange(&paths, &req_queued).await.unwrap_err();
    let fail_queued = err_queued.downcast_ref::<Failure>().unwrap();
    assert_eq!(fail_queued.code, 5);
    assert_eq!(fail_queued.kind, "timeout");
    assert!(!fail_queued.outcome_unknown);
    assert!(fail_queued.message.contains("queued"));
    assert!(q_started.elapsed() < Duration::from_secs(2));

    let r_started = Instant::now();
    let req_reset = paths
        .request(
            &loaded.digest,
            Operation::Reset {
                server: "mock".into(),
                force: true,
            },
            Duration::from_secs(5),
        )
        .unwrap();
    let (reset_resp, _) = runtime::exchange(&paths, &req_reset).await.unwrap();
    assert_eq!(reset_resp.result.unwrap()["reset"], true);
    assert!(r_started.elapsed() < Duration::from_secs(2));

    let long_err = long_call.await.unwrap().unwrap_err();
    let long_fail = long_err.downcast_ref::<Failure>().unwrap();
    assert_eq!(long_fail.code, 4);
    assert_eq!(long_fail.kind, "cancelled");
    assert!(long_fail.outcome_unknown);

    let _ = runtime::stop(&paths).await;
    let _ = daemon_task.await;
    server_task.abort();
}

#[test]
fn force_reset_cancellation_survives_another_reset_finishing() {
    let slot = CallCancelSlot::default();
    let (active, token) = CallCancelRegistration::register(&slot, CancellationToken::new());
    let first = ForceResetCancellation::begin(&slot);
    let second = ForceResetCancellation::begin(&slot);
    assert!(token.is_cancelled());
    drop(active);
    drop(first);
    let (queued, token) = CallCancelRegistration::register(&slot, CancellationToken::new());
    assert!(token.is_cancelled());
    drop(queued);
    drop(second);
    let (_fresh, token) = CallCancelRegistration::register(&slot, CancellationToken::new());
    assert!(!token.is_cancelled());
}

#[tokio::test]
async fn force_reset_cancels_call_already_queued_behind_active_call() {
    let (url, server_task) = start_mock_progress_http_server().await;
    let base = crate::platform::test_tempdir().unwrap();
    let base_path = base.path().canonicalize().unwrap();
    let cfg_path = base_path.join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "servers": {"mock": {"transport": "http", "url": url}}
        }))
        .unwrap(),
    )
    .unwrap();
    let config = LoadedConfig::load(&cfg_path).unwrap();
    let paths =
        Paths::with_root(config.path.clone(), "resetqueue", &base_path.join("run")).unwrap();
    let app = App {
        paths,
        state: State::fresh(),
        options: DaemonOptions::default(),
        registry: RwLock::new(Arc::new(Registry::from_config(config))),
        reload_lock: Arc::new(Mutex::new(())),
        work: Semaphore::new(MAX_IN_FLIGHT),
        event_streams: Semaphore::new(MAX_EVENT_STREAMS),
        task_waiters: Arc::new(Semaphore::new(MAX_TASK_WAITERS)),
        shutdown: CancellationToken::new(),
    };
    let snap = app.registry_snapshot();
    let deadlines = ExecuteDeadlines {
        pre_dispatch: Instant::now() + Duration::from_secs(10),
        call_idle: Duration::from_secs(10),
        call_hard: None,
    };
    let operation = Operation::Call {
        server: "mock".into(),
        tool: "progress_forever".into(),
        arguments: serde_json::Map::new(),
        inline_media: true,
        detach: false,
        expected_schema: None,
        refresh: false,
    };
    let active_dispatched = AtomicBool::new(false);
    let polling = AtomicBool::new(false);
    let mut active_permit = None;
    let active = app.execute(
        &snap,
        Dispatch::new(&operation),
        ExecuteContext {
            deadlines,
            dispatched: &active_dispatched,
            client_cancel: None,
            polling_started: &polling,
            grace_notify: None,
        },
        &mut active_permit,
    );
    tokio::pin!(active);
    timeout(
        Duration::from_secs(5),
        std::future::poll_fn(|cx| {
            assert!(active.as_mut().poll(cx).is_pending());
            if active_dispatched.load(Ordering::Acquire) {
                std::task::Poll::Ready(())
            } else {
                std::task::Poll::Pending
            }
        }),
    )
    .await
    .unwrap();

    let queued_dispatched = AtomicBool::new(false);
    let mut queued_permit = None;
    let queued = app.execute(
        &snap,
        Dispatch::new(&operation),
        ExecuteContext {
            deadlines,
            dispatched: &queued_dispatched,
            client_cancel: None,
            polling_started: &polling,
            grace_notify: None,
        },
        &mut queued_permit,
    );
    tokio::pin!(queued);
    assert!(futures_util::poll!(&mut queued).is_pending());
    let reset_operation = Operation::Reset {
        server: "mock".into(),
        force: true,
    };
    let reset_dispatched = AtomicBool::new(false);
    let mut reset_permit = None;
    let reset = app.execute(
        &snap,
        Dispatch::new(&reset_operation),
        ExecuteContext {
            deadlines,
            dispatched: &reset_dispatched,
            client_cancel: None,
            polling_started: &polling,
            grace_notify: None,
        },
        &mut reset_permit,
    );
    tokio::pin!(reset);
    assert!(futures_util::poll!(&mut reset).is_pending());

    let (active_result, queued_result, reset_result) = timeout(Duration::from_secs(3), async {
        tokio::join!(&mut active, &mut queued, &mut reset)
    })
    .await
    .expect("force reset must not wait for the queued call to run");
    let active_error = active_result.err().unwrap();
    assert_eq!(active_error.kind, "cancelled");
    assert!(active_error.outcome_unknown);
    let queued_error = queued_result.err().unwrap();
    assert_eq!(queued_error.kind, "cancelled");
    assert!(!queued_error.outcome_unknown);
    assert!(!queued_dispatched.load(Ordering::Acquire));
    assert_eq!(reset_result.unwrap().0["reset"], true);

    let fresh_operation = Operation::Call {
        server: "mock".into(),
        tool: "progress_ok".into(),
        arguments: json!({"interval_ms": 10, "steps": 1})
            .as_object()
            .unwrap()
            .clone(),
        inline_media: true,
        detach: false,
        expected_schema: None,
        refresh: false,
    };
    let fresh_dispatched = AtomicBool::new(false);
    let mut fresh_permit = None;
    let (value, _, _) = app
        .execute(
            &snap,
            Dispatch::new(&fresh_operation),
            ExecuteContext {
                deadlines,
                dispatched: &fresh_dispatched,
                client_cancel: None,
                polling_started: &polling,
                grace_notify: None,
            },
            &mut fresh_permit,
        )
        .await
        .unwrap();
    assert_eq!(value["content"][0]["text"], "completed");
    let mut state = snap.servers["mock"].state.lock().await;
    state.connection.as_mut().unwrap().close().await.unwrap();
    server_task.abort();
}

#[tokio::test]
async fn waiting_task_poll_and_cancel_leave_work_for_the_server_lock_holder() {
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    let base = crate::platform::test_tempdir().unwrap();
    let base_path = base.path().canonicalize().unwrap();
    let cfg_path = base_path.join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        r#"{"servers":{"on":{"transport":"http","url":"http://127.0.0.1:9001/mcp"}}}"#,
    )
    .unwrap();
    let config = LoadedConfig::load(&cfg_path).unwrap();
    let paths = Paths::with_root(config.path.clone(), "tasklock", &base_path.join("run")).unwrap();
    let reg = Registry::from_config(config);
    let server = reg.servers["on"].state.clone();
    let app = App {
        paths,
        state: State::fresh(),
        options: DaemonOptions::default(),
        registry: RwLock::new(Arc::new(reg)),
        reload_lock: Arc::new(Mutex::new(())),
        work: Semaphore::new(1),
        event_streams: Semaphore::new(MAX_EVENT_STREAMS),
        task_waiters: Arc::new(Semaphore::new(MAX_TASK_WAITERS)),
        shutdown: CancellationToken::new(),
    };
    let server_guard = server.lock().await;
    let connections = Arc::new(Semaphore::new(1));
    let mut conn_permit = Some(connections.clone().acquire_owned().await.unwrap());
    let polling_started = AtomicBool::new(false);
    let cancel = CancellationToken::new();
    let params = |owns_task| DaemonTaskPoll {
        server: "on",
        initial_conn_id: 0,
        seed: None,
        task_id: "task-1".into(),
        owns_task,
        deadlines: ExecuteDeadlines {
            pre_dispatch: Instant::now() + Duration::from_secs(5),
            call_idle: Duration::from_secs(5),
            call_hard: None,
        },
        cancel: cancel.clone(),
        polling_started: &polling_started,
        grace_notify: None,
    };
    let occupied = app
        .task_waiters
        .try_acquire_many(MAX_TASK_WAITERS as u32)
        .unwrap();
    for owns_task in [false, true] {
        let error = app
            .poll_task_in_daemon(server.clone(), params(owns_task), &mut conn_permit)
            .await
            .unwrap_err();
        assert_eq!(error.kind, "overload");
        assert_eq!(error.outcome_unknown, owns_task);
        assert_eq!(error.data, owns_task.then(|| json!({"taskId":"task-1"})));
        assert!(!polling_started.load(Ordering::Acquire));
        assert_eq!(connections.available_permits(), 0);
    }
    drop(occupied);

    let mut polling =
        Box::pin(app.poll_task_in_daemon(server.clone(), params(true), &mut conn_permit));
    assert!(poll_fn(|cx| Poll::Ready(polling.as_mut().poll(cx).is_pending())).await);
    assert!(polling_started.load(Ordering::Acquire));
    assert_eq!(connections.available_permits(), 1);
    let work = app
        .work
        .try_acquire()
        .expect("the server lock holder must still be able to dispatch work");
    drop(work);

    cancel.cancel();
    assert!(poll_fn(|cx| Poll::Ready(polling.as_mut().poll(cx).is_pending())).await);
    let work = app
        .work
        .try_acquire()
        .expect("automatic cancellation must also wait for the server before taking work");
    drop(work);
    drop(server_guard);
    let error = timeout(Duration::from_secs(1), polling)
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind, "cancelled");
    assert!(error.outcome_unknown);
    assert_eq!(error.data.as_ref().unwrap()["taskId"], "task-1");
    assert_eq!(app.task_waiters.available_permits(), MAX_TASK_WAITERS);
    assert_eq!(app.work.available_permits(), 1);
    assert!(!server.lock().await.lost);
}
