use super::*;

async fn start_mock_events_http_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}/mcp");
    let task = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (read_half, mut write_half) = socket.into_split();
                let mut reader = BufReader::new(read_half);
                let mut content_len = 0usize;
                let mut line = String::new();
                loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_len];
                if reader.read_exact(&mut body).await.is_err() {
                    return;
                }
                let Ok(req) = serde_json::from_slice::<Value>(&body) else {
                    return;
                };
                let id = req.get("id").cloned().unwrap_or(json!(1));
                let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                match method {
                    "server/discover" => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "resultType": "complete",
                                "supportedVersions": ["2026-07-28"],
                                "capabilities": {
                                    "extensions": {
                                        "io.modelcontextprotocol/events": { "listChanged": false }
                                    }
                                },
                                "ttlMs": 60000,
                                "cacheScope": "public",
                                "_meta": {
                                    "io.modelcontextprotocol/serverInfo": {
                                        "name": "mock-events",
                                        "version": "1.0"
                                    }
                                }
                            }
                        });
                        let payload = serde_json::to_vec(&resp).unwrap();
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = write_half.write_all(header.as_bytes()).await;
                        let _ = write_half.write_all(&payload).await;
                    }
                    "events/list" => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "resultType": "complete",
                                "events": [{
                                    "name": "task.exited",
                                    "delivery": ["push", "poll"]
                                }]
                            }
                        });
                        let payload = serde_json::to_vec(&resp).unwrap();
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = write_half.write_all(header.as_bytes()).await;
                        let _ = write_half.write_all(&payload).await;
                    }
                    "events/poll" => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "resultType": "complete",
                                "events": [{"eventId": "p1", "name": "task.exited", "data": {"ok": true}}],
                                "cursor": "1:1",
                                "truncated": false,
                                "hasMore": false,
                                "nextPollMs": 1000
                            }
                        });
                        let payload = serde_json::to_vec(&resp).unwrap();
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = write_half.write_all(header.as_bytes()).await;
                        let _ = write_half.write_all(&payload).await;
                    }
                    "events/stream" => {
                        let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
                        let _ = write_half.write_all(header.as_bytes()).await;
                        let active = json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/events/active",
                            "params": {
                                "cursor": "1:10",
                                "truncated": false,
                                "heartbeatMs": 5000,
                                "_meta": { "io.modelcontextprotocol/subscriptionId": id }
                            }
                        });
                        let ev = json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/events/event",
                            "params": {
                                "eventId": "ev-11",
                                "name": "task.exited",
                                "data": { "code": 0 },
                                "cursor": "1:11",
                                "_meta": { "io.modelcontextprotocol/subscriptionId": id }
                            }
                        });
                        let term = json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/events/terminated",
                            "params": {
                                "error": { "code": -32024, "message": "done" },
                                "_meta": { "io.modelcontextprotocol/subscriptionId": id }
                            }
                        });
                        for frame in [active, ev, term] {
                            let sse =
                                format!("data: {}\n\n", serde_json::to_string(&frame).unwrap());
                            let _ = write_half.write_all(sse.as_bytes()).await;
                            let _ = write_half.flush().await;
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    }
                    _ => {
                        let header = "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = write_half.write_all(header.as_bytes()).await;
                    }
                }
            });
        }
    });
    (url, task)
}

#[tokio::test]
async fn daemon_ipc_v4_forwards_events_list_poll_and_stream_without_blocking_server() {
    let (url, server_task) = start_mock_events_http_server().await;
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
    let paths = Paths::with_root(loaded.path.clone(), "evtest", &root).unwrap();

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

    // 1. EventsList
    let (list_resp, _) = runtime::exchange(
        &paths,
        &paths
            .request(
                &loaded.digest,
                Operation::EventsList {
                    server: "mock".into(),
                },
                Duration::from_secs(5),
            )
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(list_resp.protocol, ipc::PROTOCOL);
    assert_eq!(
        list_resp.result.unwrap()["events"][0]["name"],
        "task.exited"
    );

    // 2. EventsPoll
    let (poll_resp, _) = runtime::exchange(
        &paths,
        &paths
            .request(
                &loaded.digest,
                Operation::EventsPoll {
                    server: "mock".into(),
                    event: "task.exited".into(),
                    arguments: None,
                    cursor: None,
                    max_age_ms: None,
                    max_events: Some(5),
                },
                Duration::from_secs(5),
            )
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(poll_resp.result.unwrap()["events"][0]["eventId"], "p1");

    // 3. EventsStream + concurrent EventsList while stream is open
    let mut stream = runtime::open_event_stream(
        &paths,
        &paths
            .request(
                &loaded.digest,
                Operation::EventsStream {
                    server: "mock".into(),
                    event: "task.exited".into(),
                    arguments: None,
                    cursor: None,
                    max_age_ms: None,
                    heartbeat_ms: Some(5000),
                },
                Duration::from_secs(5),
            )
            .unwrap(),
    )
    .await
    .unwrap();

    let (first_frame, _) = stream.next_frame().await.unwrap().unwrap();
    assert!(matches!(
        first_frame,
        StreamFrameKind::Notification { ref method, .. } if method == "notifications/events/active"
    ));

    // Concurrent EventsList succeeds immediately while EventsStream is active.
    let (concurrent_list, _) = runtime::exchange(
        &paths,
        &paths
            .request(
                &loaded.digest,
                Operation::EventsList {
                    server: "mock".into(),
                },
                Duration::from_secs(5),
            )
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        concurrent_list.result.unwrap()["events"][0]["name"],
        "task.exited"
    );

    let (second_frame, _) = stream.next_frame().await.unwrap().unwrap();
    assert!(matches!(
        second_frame,
        StreamFrameKind::Notification { ref method, .. } if method == "notifications/events/event"
    ));

    let (third_frame, _) = stream.next_frame().await.unwrap().unwrap();
    assert!(matches!(
        third_frame,
        StreamFrameKind::Notification { ref method, .. } if method == "notifications/events/terminated"
    ));

    let (end_frame, _) = stream.next_frame().await.unwrap().unwrap();
    assert!(matches!(end_frame, StreamFrameKind::End));

    let _ = runtime::stop(&paths).await;
    let _ = daemon_task.await;
    server_task.abort();
}

fn events_exit_fixture(
    base: &std::path::Path,
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let stop = base.join("stop");
    let log = base.join("requests");
    let config_path = base.join("mcpcli.json");
    let python = std::env::var("MCPCLI_TEST_PYTHON")
        .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into());
    std::fs::write(
        &config_path,
        serde_json::to_vec(&json!({
            "servers": {
                "srv": {
                    "transport": "stdio",
                    "command": python,
                    "args": [
                        "-u", "-c",
                        include_str!("../../../tests/fixtures/events_exit_server.py"),
                        "after-active", stop, log
                    ]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    (config_path, stop, log)
}

#[tokio::test]
async fn daemon_stream_eof_and_preclosed_requests_preserve_stderr() {
    let base = crate::platform::test_tempdir().unwrap();
    let base_path = base.path().canonicalize().unwrap();
    let (config_path, stop, log) = events_exit_fixture(&base_path);
    let loaded = LoadedConfig::load(&config_path).unwrap();
    let paths =
        Paths::with_root(loaded.path.clone(), "stderr-eof", &base_path.join("run")).unwrap();
    let daemon_paths = paths.clone();
    let daemon_loaded = loaded.clone();
    let daemon_task = tokio::spawn(async move {
        run_with_options(daemon_paths, daemon_loaded, DaemonOptions::default()).await
    });
    timeout(Duration::from_secs(5), async {
        while !paths.running().unwrap_or(false) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let mut stream = runtime::open_event_stream(
        &paths,
        &paths
            .request(
                &loaded.digest,
                Operation::EventsStream {
                    server: "srv".into(),
                    event: "pr.merged".into(),
                    arguments: None,
                    cursor: None,
                    max_age_ms: None,
                    heartbeat_ms: None,
                },
                Duration::from_secs(5),
            )
            .unwrap(),
    )
    .await
    .unwrap();
    let (active, lease) = stream.next_frame().await.unwrap().unwrap();
    assert!(matches!(
        active,
        StreamFrameKind::Notification { ref method, .. }
            if method == "notifications/events/active"
    ));
    drop(lease);
    std::fs::write(stop, b"stop").unwrap();
    let (frame, lease) = timeout(Duration::from_secs(5), stream.next_frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let StreamFrameKind::Error { error } = frame else {
        panic!("closed stdio stream must report its failure");
    };
    let assert_tail = |error: &Failure| {
        assert_eq!(error.code, 6);
        assert_eq!(error.kind, "session_lost");
        assert!(
            error.data.as_ref().unwrap()["stderr_tail"]
                .as_str()
                .unwrap()
                .contains("events fixture stopped: after-active")
        );
    };
    assert_tail(&error);
    drop(error);
    drop(lease);
    drop(stream);

    for operation in [
        Operation::EventsList {
            server: "srv".into(),
        },
        Operation::EventsPoll {
            server: "srv".into(),
            event: "pr.merged".into(),
            arguments: None,
            cursor: None,
            max_age_ms: None,
            max_events: None,
        },
        Operation::Server {
            server: "srv".into(),
        },
    ] {
        let request = paths
            .request(&loaded.digest, operation, Duration::from_secs(5))
            .unwrap();
        let error = runtime::exchange(&paths, &request).await.unwrap_err();
        assert_tail(error.downcast_ref::<Failure>().unwrap());
    }
    assert_eq!(
        std::fs::read_to_string(log)
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        ["server/discover", "events/stream"]
    );
    runtime::stop(&paths).await.unwrap();
    daemon_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn closed_events_release_stream_capacity_while_the_server_is_busy() {
    let temp = crate::platform::test_tempdir().unwrap();
    let (config, stop, _) = events_exit_fixture(&temp.path().canonicalize().unwrap());
    let app = reload_test_app(&config);
    let registry = app.registry_snapshot();
    let socket = app.paths.socket.as_os_str();
    let mut listener = crate::platform::local::Listener::bind(socket).unwrap();
    let mut client = crate::platform::local::connect(socket).await.unwrap();
    let stream = listener.accept().await.unwrap();
    let permit = Arc::new(Semaphore::new(1)).acquire_owned().await.unwrap();
    let handler = tokio::spawn(handle(stream, app.clone(), false, permit));
    let request = app
        .paths
        .request(
            &registry.config.digest,
            Operation::EventsStream {
                server: "srv".into(),
                event: "pr.merged".into(),
                arguments: None,
                cursor: None,
                max_age_ms: None,
                heartbeat_ms: None,
            },
            Duration::from_secs(10),
        )
        .unwrap();
    write_test_frame(&mut client, &request).await;
    let active = read_test_stream_frame(&mut client).await.unwrap();
    assert!(matches!(active.kind, StreamFrameKind::Notification { .. }));
    assert_eq!(app.event_streams.available_permits(), MAX_EVENT_STREAMS - 1);
    let sibling = app
        .ensure_events_client(&registry, "srv", Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    let held = registry.servers["srv"].state.lock().await;
    std::fs::write(&stop, b"stop").unwrap();
    let frame = timeout(Duration::from_secs(5), read_test_stream_frame(&mut client))
        .await
        .expect("event closure waited for a busy server lock")
        .unwrap();
    assert!(matches!(frame.kind, StreamFrameKind::Error { error } if error.kind == "session_lost"));
    timeout(Duration::from_secs(5), handler)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(app.event_streams.available_permits(), MAX_EVENT_STREAMS);
    assert!(sibling.cancel.is_cancelled());
    drop(held);

    execute_snapshot_operation(
        &app,
        &registry,
        Operation::Reset {
            server: "srv".into(),
            force: true,
        },
    )
    .await
    .unwrap();
    std::fs::remove_file(stop).unwrap();
    let current = app
        .ensure_events_client(&registry, "srv", Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    assert!(sibling.mark_lost_if_closed());
    assert!(!current.cancel.is_cancelled());
    current
        .client
        .list_events(Duration::from_secs(5))
        .await
        .unwrap();

    // Even when the replacement also closes, only its own callback may mark it lost.
    let server = &registry.servers["srv"].state;
    server
        .lock()
        .await
        .connection
        .as_mut()
        .unwrap()
        .close()
        .await
        .unwrap();
    assert!(sibling.mark_lost_if_closed());
    assert!(!current.cancel.is_cancelled());
    assert!(!server.lock().await.lost);
    assert!(current.mark_lost_if_closed());
    assert!(current.cancel.is_cancelled());
    assert!(server.lock().await.lost);
}

#[tokio::test]
async fn cold_events_connections_wait_for_work_capacity() {
    let (url, server_task) = start_mock_events_http_server().await;
    let base = crate::platform::test_tempdir().unwrap();
    let base_path = base.path().canonicalize().unwrap();
    let cfg_path = base_path.join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({"servers": {"srv": {"transport": "http", "url": url}}}))
            .unwrap(),
    )
    .unwrap();
    let config = LoadedConfig::load(&cfg_path).unwrap();
    let paths = Paths::with_root(
        config.path.clone(),
        "event-admission",
        &base_path.join("run"),
    )
    .unwrap();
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
    let held = snap.servers["srv"].state.lock().await;
    let error = timeout(
        Duration::from_secs(2),
        app.ensure_events_client(&snap, "srv", Instant::now() + Duration::from_millis(50)),
    )
    .await
    .expect("an event handshake must time out while the server is busy")
    .err()
    .expect("the server lock is still held");
    assert_eq!(error.code, 5);
    assert_eq!(error.kind, "timeout");
    drop(held);

    let mut running = Vec::new();
    for _ in 0..MAX_IN_FLIGHT {
        running.push(app.work.acquire().await.unwrap());
    }

    let error = app
        .ensure_events_client(&snap, "srv", Instant::now() + Duration::from_millis(50))
        .await
        .err()
        .expect("cold connection must wait for an operation slot");
    assert_eq!(error.code, 5);
    assert_eq!(error.kind, "timeout");
    assert_eq!(error.message, "request deadline exceeded while queued");
    assert!(snap.servers["srv"].state.lock().await.connection.is_none());

    drop(running.pop());
    app.ensure_events_client(&snap, "srv", Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    assert!(snap.servers["srv"].state.lock().await.connection.is_some());
    assert_eq!(app.work.available_permits(), 1);

    running.push(app.work.acquire().await.unwrap());
    app.ensure_events_client(&snap, "srv", Instant::now() + Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(app.work.available_permits(), 0);

    let mut state = snap.servers["srv"].state.lock().await;
    state.connection.as_mut().unwrap().close().await.unwrap();
    state.connection = None;
    drop(state);
    app.work.close();
    let error = app
        .ensure_events_client(&snap, "srv", Instant::now() + Duration::from_secs(1))
        .await
        .err()
        .expect("cold connection must reject a closed operation semaphore");
    assert_eq!(error.code, 1);
    assert_eq!(error.kind, "stopping");
    server_task.abort();
}

#[tokio::test]
async fn queued_events_do_not_block_an_earlier_ordinary_request() {
    let (url, server_task) = start_mock_events_http_server().await;
    let base = crate::platform::test_tempdir().unwrap();
    let base_path = base.path().canonicalize().unwrap();
    let cfg_path = base_path.join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({"servers": {"srv": {"transport": "http", "url": url}}}))
            .unwrap(),
    )
    .unwrap();
    let config = LoadedConfig::load(&cfg_path).unwrap();
    let paths =
        Paths::with_root(config.path.clone(), "lock-order", &base_path.join("run")).unwrap();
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
    let deadline = Instant::now() + Duration::from_secs(10);
    let deadlines = ExecuteDeadlines {
        pre_dispatch: deadline,
        call_idle: Duration::from_secs(10),
        call_hard: None,
    };
    app.ensure_events_client(&snap, "srv", deadline)
        .await
        .unwrap();
    let state = snap.servers["srv"].state.lock().await;
    let running = app.work.acquire().await.unwrap();
    let operation = Operation::Server {
        server: "srv".into(),
    };
    let dispatched = AtomicBool::new(false);
    let polling = AtomicBool::new(false);
    let mut ordinary_permit = None;
    let mut ordinary = Box::pin(app.execute(
        &snap,
        Dispatch::new(&operation),
        ExecuteContext {
            deadlines,
            dispatched: &dispatched,
            client_cancel: None,
            polling_started: &polling,
            grace_notify: None,
        },
        &mut ordinary_permit,
    ));
    assert!(futures_util::poll!(ordinary.as_mut()).is_pending());
    let operations: Vec<_> = (0..MAX_IN_FLIGHT)
        .map(|_| Operation::EventsList {
            server: "srv".into(),
        })
        .collect();
    let mut event_permits: Vec<Option<OwnedSemaphorePermit>> =
        (0..MAX_IN_FLIGHT).map(|_| None).collect();
    let mut events: Vec<_> = operations
        .iter()
        .zip(event_permits.iter_mut())
        .map(|(op, permit)| {
            Box::pin(app.execute(
                &snap,
                Dispatch::new(op),
                ExecuteContext {
                    deadlines,
                    dispatched: &dispatched,
                    client_cancel: None,
                    polling_started: &polling,
                    grace_notify: None,
                },
                permit,
            ))
        })
        .collect();
    for event in &mut events {
        assert!(futures_util::poll!(event.as_mut()).is_pending());
    }
    drop(state);
    drop(running);
    timeout(Duration::from_secs(2), async {
        ordinary.await.unwrap();
        for event in events {
            event.await.unwrap();
        }
    })
    .await
    .expect("mixed ordinary/events requests must make progress before their deadlines");
    let mut state = snap.servers["srv"].state.lock().await;
    state.connection.as_mut().unwrap().close().await.unwrap();
    server_task.abort();
}

#[tokio::test]
async fn http_session_404_marks_server_lost_and_cancels_stream_tokens() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}/mcp");
    let srv = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (read_half, mut write_half) = socket.into_split();
                let mut reader = BufReader::new(read_half);
                loop {
                    let mut content_len = 0usize;
                    let mut has_session = false;
                    let mut is_get = false;
                    let mut is_delete = false;
                    let mut line = String::new();
                    let mut first = true;
                    loop {
                        line.clear();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        if first {
                            is_get = line.starts_with("GET ");
                            is_delete = line.starts_with("DELETE ");
                            first = false;
                        }
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                            if k.trim().eq_ignore_ascii_case("mcp-session-id") {
                                has_session = true;
                            }
                        }
                    }
                    if is_get {
                        let _ = write_half
                            .write_all(
                                b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n",
                            )
                            .await;
                        continue;
                    }
                    if is_delete {
                        let _ = write_half
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .await;
                        continue;
                    }
                    let mut body = vec![0u8; content_len];
                    if reader.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let Ok(req) = serde_json::from_slice::<Value>(&body) else {
                        return;
                    };
                    let id = req.get("id").cloned().unwrap_or(json!(1));
                    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                    match method {
                        "server/discover" => {
                            let err = json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"method not found"}});
                            let payload = serde_json::to_vec(&err).unwrap();
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                                payload.len()
                            );
                            let _ = write_half.write_all(hdr.as_bytes()).await;
                            let _ = write_half.write_all(&payload).await;
                        }
                        "initialize" => {
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "protocolVersion": "2025-11-25",
                                    "capabilities": { "tools": {} },
                                    "serverInfo": { "name": "stateful", "version": "1.0" }
                                }
                            });
                            let payload = serde_json::to_vec(&resp).unwrap();
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-1\r\nContent-Length: {}\r\n\r\n",
                                payload.len()
                            );
                            let _ = write_half.write_all(hdr.as_bytes()).await;
                            let _ = write_half.write_all(&payload).await;
                        }
                        "tools/list" if has_session => {
                            let _ = write_half
                                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        }
                        _ => {
                            let _ = write_half
                                .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        }
                    }
                }
            });
        }
    });

    let base = crate::platform::test_tempdir().unwrap();
    let base_path = base.path().canonicalize().unwrap();
    let cfg_path = base_path.join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({"servers": {"srv": {"transport": "http", "url": url}}}))
            .unwrap(),
    )
    .unwrap();
    let config = LoadedConfig::load(&cfg_path).unwrap();
    let paths = Paths::with_root(config.path.clone(), "exp404", &base_path.join("run")).unwrap();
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
    let deadline = Instant::now() + Duration::from_secs(10);
    let deadlines = ExecuteDeadlines {
        pre_dispatch: deadline,
        call_idle: Duration::from_secs(10),
        call_hard: None,
    };
    let session = app
        .ensure_events_client(&snap, "srv", deadline)
        .await
        .unwrap();
    assert!(!session.cancel.is_cancelled());

    let dispatched = AtomicBool::new(false);
    let polling = AtomicBool::new(false);
    let mut permit = None;
    let err = app
        .execute(
            &snap,
            Dispatch::new(&Operation::Tools {
                server: "srv".into(),
                refresh: false,
            }),
            ExecuteContext {
                deadlines,
                dispatched: &dispatched,
                client_cancel: None,
                polling_started: &polling,
                grace_notify: None,
            },
            &mut permit,
        )
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, 4);
    assert_eq!(err.kind, "mcp_transport");
    assert!(session.cancel.is_cancelled());
    assert_eq!(app.status()["servers"]["srv"]["state"], "lost");

    let next_err = app
        .execute(
            &snap,
            Dispatch::new(&Operation::Server {
                server: "srv".into(),
            }),
            ExecuteContext {
                deadlines,
                dispatched: &dispatched,
                client_cancel: None,
                polling_started: &polling,
                grace_notify: None,
            },
            &mut permit,
        )
        .await
        .err()
        .unwrap();
    assert_eq!(next_err.code, 6);
    assert_eq!(next_err.kind, "session_lost");
    srv.abort();
}
