use super::dispatch::{DaemonTaskPoll, ExecuteContext};
use super::error::*;
use super::state::*;
use super::transport::*;
use crate::config::LoadedConfig;
use crate::ipc::{self, Failure, Operation, Request, StreamFrameKind};
use crate::mcp::{FailureKind, McpFailure};
use crate::runtime::{self, Lock, Paths, State};
use serde_json::{Value, json};
use std::sync::{
    Arc, RwLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, timeout};
use tokio_util::sync::CancellationToken;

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
                        include_str!("../../tests/fixtures/events_exit_server.py"),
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
        &operation,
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
                op,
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
            &Operation::Tools {
                server: "srv".into(),
                refresh: false,
            },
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
            &Operation::Server {
                server: "srv".into(),
            },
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

#[test]
fn validate_enforces_max_timeout_ms_bounds_and_call_only() {
    let base = crate::platform::test_tempdir().unwrap();
    let base_path = base.path().canonicalize().unwrap();
    let cfg_path = base_path.join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        r#"{"servers":{"srv":{"transport":"http","url":"http://127.0.0.1:9001/mcp"}}}"#,
    )
    .unwrap();
    let config = LoadedConfig::load(&cfg_path).unwrap();
    let paths = Paths::with_root(config.path.clone(), "valtest", &base_path.join("run")).unwrap();
    let app = App {
        paths: paths.clone(),
        state: State::fresh(),
        options: DaemonOptions::default(),
        registry: RwLock::new(Arc::new(Registry::from_config(config.clone()))),
        reload_lock: Arc::new(Mutex::new(())),
        work: Semaphore::new(MAX_IN_FLIGHT),
        event_streams: Semaphore::new(MAX_EVENT_STREAMS),
        task_waiters: Arc::new(Semaphore::new(MAX_TASK_WAITERS)),
        shutdown: CancellationToken::new(),
    };
    let snap = app.registry_snapshot();

    // max_timeout_ms on non-Call operation is rejected.
    let mut req = paths
        .request(
            &config.digest,
            Operation::Tools {
                server: "srv".into(),
                refresh: false,
            },
            Duration::from_secs(5),
        )
        .unwrap();
    req.max_timeout_ms = Some(10_000);
    let err = app.validate(&snap, &req).unwrap_err();
    assert_eq!(err.code, 2);
    assert_eq!(err.kind, "invalid_timeout");

    // max_timeout_ms < timeout_ms is rejected.
    let mut call_req = paths
        .request_call_with_budgets(
            &config.digest,
            Operation::Call {
                server: "srv".into(),
                tool: "t".into(),
                arguments: serde_json::Map::new(),
                inline_media: false,
                detach: false,
                expected_schema: None,
                refresh: false,
            },
            Duration::from_secs(10),
            Some(Duration::from_secs(5)),
            Duration::ZERO,
        )
        .unwrap();
    let err = app.validate(&snap, &call_req).unwrap_err();
    assert_eq!(err.code, 2);
    assert_eq!(err.kind, "invalid_timeout");

    // max_timeout_ms > 86_400_000 is rejected.
    call_req.max_timeout_ms = Some(86_400_001);
    let err = app.validate(&snap, &call_req).unwrap_err();
    assert_eq!(err.code, 2);
    assert_eq!(err.kind, "invalid_timeout");

    // Valid bounds succeed.
    call_req.max_timeout_ms = Some(10_000);
    app.validate(&snap, &call_req).unwrap();
    call_req.max_timeout_ms = Some(86_400_000);
    app.validate(&snap, &call_req).unwrap();
}

#[test]
fn mcp_error_maps_cancelled_and_merges_auth_and_stderr_tail() {
    let cancelled = McpFailure {
        kind: FailureKind::Cancelled,
        message: "MCP call cancelled".into(),
        outcome_unknown: true,
        rpc_error: None,
        auth: None,
        stderr_tail: None,
        lease: None,
    };
    let failure = mcp_error_for_server(cancelled.into(), true, Some("srv"));
    assert_eq!(failure.code, 4);
    assert_eq!(failure.kind, "cancelled");
    assert!(failure.outcome_unknown);
    assert!(failure.data.is_none());

    let auth = crate::auth::AuthChallengeInfo::from_response(
        http::StatusCode::UNAUTHORIZED,
        &http::HeaderMap::new(),
    );
    let combined = McpFailure {
        kind: FailureKind::AuthRequired,
        message: "auth required".into(),
        outcome_unknown: false,
        rpc_error: None,
        auth: Some(auth),
        stderr_tail: Some("trace line\n".into()),
        lease: None,
    };
    let failure = mcp_error_for_server(combined.into(), false, Some("srv"));
    let data = failure.data.expect("merged data object");
    assert_eq!(data["status"], 401);
    assert_eq!(data["stderr_tail"], "trace line\n");
}

async fn start_mock_progress_http_server() -> (String, tokio::task::JoinHandle<()>) {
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
                let mut is_delete = false;
                let mut line = String::new();
                let mut first = true;
                loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    if first {
                        is_delete = line.starts_with("DELETE ");
                        first = false;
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
                if is_delete {
                    let _ = write_half
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    return;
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
                                "capabilities": { "tools": {} },
                                "ttlMs": 60000,
                                "cacheScope": "public",
                                "_meta": {
                                    "io.modelcontextprotocol/serverInfo": {
                                        "name": "mock-progress",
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
                    "tools/list" => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "tools": [
                                    { "name": "progress_ok", "inputSchema": { "type": "object" } },
                                    { "name": "progress_silent", "inputSchema": { "type": "object" } },
                                    { "name": "progress_forever", "inputSchema": { "type": "object" } }
                                ]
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
                    "tools/call" => {
                        let tool = req["params"]["name"].as_str().unwrap_or("");
                        let token = req["params"]["_meta"]["progressToken"].clone();
                        let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
                        let _ = write_half.write_all(header.as_bytes()).await;
                        match tool {
                            "progress_ok" => {
                                let interval = req["params"]["arguments"]["interval_ms"]
                                    .as_u64()
                                    .unwrap_or(220);
                                let steps =
                                    req["params"]["arguments"]["steps"].as_u64().unwrap_or(6);
                                for step in 1..=steps {
                                    tokio::time::sleep(Duration::from_millis(interval)).await;
                                    let notif = json!({
                                        "jsonrpc": "2.0",
                                        "method": "notifications/progress",
                                        "params": {
                                            "progressToken": token,
                                            "progress": step,
                                            "total": steps
                                        }
                                    });
                                    let sse = format!(
                                        "data: {}\n\n",
                                        serde_json::to_string(&notif).unwrap()
                                    );
                                    if write_half.write_all(sse.as_bytes()).await.is_err() {
                                        return;
                                    }
                                    let _ = write_half.flush().await;
                                }
                                let done = json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "content": [{ "type": "text", "text": "completed" }]
                                    }
                                });
                                let sse =
                                    format!("data: {}\n\n", serde_json::to_string(&done).unwrap());
                                let _ = write_half.write_all(sse.as_bytes()).await;
                                let _ = write_half.flush().await;
                            }
                            "progress_silent" => {
                                tokio::time::sleep(Duration::from_millis(150)).await;
                                let notif = json!({
                                    "jsonrpc": "2.0",
                                    "method": "notifications/progress",
                                    "params": {
                                        "progressToken": token,
                                        "progress": 1
                                    }
                                });
                                let sse =
                                    format!("data: {}\n\n", serde_json::to_string(&notif).unwrap());
                                let _ = write_half.write_all(sse.as_bytes()).await;
                                let _ = write_half.flush().await;
                                tokio::time::sleep(Duration::from_secs(5)).await;
                            }
                            "progress_forever" => {
                                for step in 1..=30 {
                                    tokio::time::sleep(Duration::from_millis(200)).await;
                                    let notif = json!({
                                        "jsonrpc": "2.0",
                                        "method": "notifications/progress",
                                        "params": {
                                            "progressToken": token,
                                            "progress": step
                                        }
                                    });
                                    let sse = format!(
                                        "data: {}\n\n",
                                        serde_json::to_string(&notif).unwrap()
                                    );
                                    if write_half.write_all(sse.as_bytes()).await.is_err() {
                                        return;
                                    }
                                    let _ = write_half.flush().await;
                                }
                            }
                            _ => {}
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
async fn daemon_uses_one_budget_for_mcp_results_and_media_wrappers() {
    let (url, server_task) = start_mock_progress_http_server().await;
    let base = crate::platform::test_tempdir().unwrap();
    let base_path = base.path().canonicalize().unwrap();
    let config_path = base_path.join("mcpcli.json");
    std::fs::write(
        &config_path,
        serde_json::to_vec(&json!({
            "servers": { "mock": { "transport": "http", "url": url } }
        }))
        .unwrap(),
    )
    .unwrap();
    let loaded = LoadedConfig::load(&config_path).unwrap();
    let paths =
        Paths::with_root(loaded.path.clone(), "shared-budget", &base_path.join("run")).unwrap();
    let budget = crate::budget::ByteBudget::new(1024 * 1024);
    let separate_mcp_budget = crate::budget::ByteBudget::new(1024 * 1024);
    let options = DaemonOptions {
        budget: budget.clone(),
        mcp_limits: crate::mcp::McpLimits {
            budget: separate_mcp_budget.clone(),
            ..Default::default()
        },
        ..Default::default()
    };
    let daemon_task = tokio::spawn(run_with_options(paths.clone(), loaded.clone(), options));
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

    let request = paths
        .request(
            &loaded.digest,
            Operation::Call {
                server: "mock".into(),
                tool: "progress_ok".into(),
                arguments: serde_json::from_value(json!({ "steps": 0 })).unwrap(),
                inline_media: false,
                detach: false,
                expected_schema: None,
                refresh: false,
            },
            Duration::from_secs(5),
        )
        .unwrap();
    let (response, _lease) = runtime::exchange(&paths, &request).await.unwrap();
    let value = response.result.unwrap();
    assert_eq!(value["result"]["content"][0]["text"], "completed");
    assert_eq!(value["savedMedia"], json!([]));
    assert!(
        budget.used() > 0,
        "the MCP connection retains its server info"
    );
    assert_eq!(separate_mcp_budget.used(), 0);

    runtime::stop(&paths).await.unwrap();
    daemon_task.await.unwrap().unwrap();
    assert_eq!(budget.used(), 0);
    assert_eq!(separate_mcp_budget.used(), 0);
    server_task.abort();
}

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
                    "-u", "-c", include_str!("../../tests/fixtures/cli_server.py"),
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
        &operation,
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
        &operation,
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
        &reset_operation,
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
            &fresh_operation,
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

#[test]
fn disabled_server_reports_disabled_status_and_fails_validate() {
    let base = crate::platform::test_tempdir().unwrap();
    let base_path = base.path().canonicalize().unwrap();
    let cfg_path = base_path.join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "servers": {
                "on": {"transport": "http", "url": "http://127.0.0.1:9001/mcp"},
                "off": {"transport": "http", "url": "http://127.0.0.1:9002/mcp", "enabled": false}
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let config = LoadedConfig::load(&cfg_path).unwrap();
    let paths = Paths::with_root(config.path.clone(), "disabled", &base_path.join("run")).unwrap();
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

    let status = app.status();
    assert_eq!(status["servers"]["on"]["state"], "lazy");
    assert_eq!(status["servers"]["off"]["state"], "disabled");

    let ops = [
        Operation::Server {
            server: "off".into(),
        },
        Operation::Tools {
            server: "off".into(),
            refresh: false,
        },
        Operation::Call {
            server: "off".into(),
            tool: "ping".into(),
            arguments: serde_json::Map::new(),
            inline_media: false,
            detach: false,
            expected_schema: None,
            refresh: false,
        },
        Operation::Reset {
            server: "off".into(),
            force: false,
        },
        Operation::EventsList {
            server: "off".into(),
        },
        Operation::EventsPoll {
            server: "off".into(),
            event: "tick".into(),
            arguments: None,
            cursor: None,
            max_age_ms: None,
            max_events: None,
        },
        Operation::EventsStream {
            server: "off".into(),
            event: "tick".into(),
            arguments: None,
            cursor: None,
            max_age_ms: None,
            heartbeat_ms: None,
        },
    ];
    for op in ops {
        let req = Request {
            protocol: ipc::PROTOCOL,
            namespace: app.paths.namespace.clone(),
            build: app.paths.build.clone(),
            digest: snap.config.digest.clone(),
            timeout_ms: 5_000,
            max_timeout_ms: None,
            deadline_ms: 5_000,
            explicit_deadline_ms: None,
            operation: op,
        };
        let err = app.validate(&snap, &req).unwrap_err();
        assert_eq!(err.code, 2);
        assert_eq!(err.kind, "server_disabled");
    }

    let enabled_req = Request {
        protocol: ipc::PROTOCOL,
        namespace: app.paths.namespace.clone(),
        build: app.paths.build.clone(),
        digest: snap.config.digest.clone(),
        timeout_ms: 5_000,
        max_timeout_ms: None,
        deadline_ms: 5_000,
        explicit_deadline_ms: None,
        operation: Operation::Tools {
            server: "on".into(),
            refresh: false,
        },
    };
    assert!(app.validate(&snap, &enabled_req).is_ok());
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
    let mut polling = Box::pin(app.poll_task_in_daemon(
        server.clone(),
        DaemonTaskPoll {
            server: "on",
            initial_conn_id: 0,
            seed: None,
            task_id: "task-1".into(),
            owns_task: true,
            deadlines: ExecuteDeadlines {
                pre_dispatch: Instant::now() + Duration::from_secs(5),
                call_idle: Duration::from_secs(5),
                call_hard: None,
            },
            cancel: cancel.clone(),
            polling_started: &polling_started,
            grace_notify: None,
        },
        &mut conn_permit,
    ));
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

#[test]
fn validate_new_skills_tasks_and_multi_slot_cancel() {
    let slot = CallCancelSlot::default();
    let (_r1, t1) = CallCancelRegistration::register(&slot, CancellationToken::new());
    let (_r2, t2) = CallCancelRegistration::register(&slot, CancellationToken::new());
    assert!(!t1.is_cancelled() && !t2.is_cancelled());
    let _fr = ForceResetCancellation::begin(&slot);
    assert!(t1.is_cancelled() && t2.is_cancelled());

    let base = crate::platform::test_tempdir().unwrap();
    let base_path = base.path().canonicalize().unwrap();
    let cfg_path = base_path.join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        r#"{"servers":{"on":{"transport":"http","url":"http://127.0.0.1:9001/mcp"}}}"#,
    )
    .unwrap();
    let config = LoadedConfig::load(&cfg_path).unwrap();
    let paths = Paths::with_root(config.path.clone(), "valnew", &base_path.join("run")).unwrap();
    let app = App {
        paths: paths.clone(),
        state: State::fresh(),
        options: DaemonOptions::default(),
        registry: RwLock::new(Arc::new(Registry::from_config(config.clone()))),
        reload_lock: Arc::new(Mutex::new(())),
        work: Semaphore::new(MAX_IN_FLIGHT),
        event_streams: Semaphore::new(MAX_EVENT_STREAMS),
        task_waiters: Arc::new(Semaphore::new(MAX_TASK_WAITERS)),
        shutdown: CancellationToken::new(),
    };
    let snap = app.registry_snapshot();
    let make_req = |op: Operation, max_timeout_ms: Option<u64>| Request {
        protocol: ipc::PROTOCOL,
        namespace: app.paths.namespace.clone(),
        build: app.paths.build.clone(),
        digest: snap.config.digest.clone(),
        timeout_ms: 5_000,
        max_timeout_ms,
        deadline_ms: 10_000,
        explicit_deadline_ms: None,
        operation: op,
    };

    // max_timeout_ms allowed on TasksGet { wait: true }, rejected on wait: false & Call { detach: true }
    assert!(
        app.validate(
            &snap,
            &make_req(
                Operation::TasksGet {
                    server: "on".into(),
                    task_id: "t-1".into(),
                    wait: true,
                    inline_media: false,
                },
                Some(10_000)
            )
        )
        .is_ok()
    );
    assert_eq!(
        app.validate(
            &snap,
            &make_req(
                Operation::TasksGet {
                    server: "on".into(),
                    task_id: "t-1".into(),
                    wait: false,
                    inline_media: false,
                },
                Some(10_000)
            )
        )
        .unwrap_err()
        .kind,
        "invalid_timeout"
    );
    assert_eq!(
        app.validate(
            &snap,
            &make_req(
                Operation::Call {
                    server: "on".into(),
                    tool: "t".into(),
                    arguments: serde_json::Map::new(),
                    inline_media: false,
                    detach: true,
                    expected_schema: None,
                    refresh: false,
                },
                Some(10_000)
            )
        )
        .unwrap_err()
        .kind,
        "invalid_timeout"
    );

    // Selector, path, dir, task_id, empty input_responses, and deep expected_schema
    assert_eq!(
        app.validate(
            &snap,
            &make_req(
                Operation::SkillsGet {
                    server: "on".into(),
                    selector: "a\nb".into(),
                },
                None
            )
        )
        .unwrap_err()
        .kind,
        "invalid_skill_uri"
    );
    assert_eq!(
        app.validate(
            &snap,
            &make_req(
                Operation::SkillsRead {
                    server: "on".into(),
                    selector: "demo".into(),
                    path: "".into(),
                    inline_media: false,
                },
                None
            )
        )
        .unwrap_err()
        .kind,
        "invalid_skill_path"
    );
    assert_eq!(
        app.validate(
            &snap,
            &make_req(
                Operation::TasksCancel {
                    server: "on".into(),
                    task_id: "x".repeat(513),
                },
                None
            )
        )
        .unwrap_err()
        .kind,
        "invalid_task_id"
    );
    assert_eq!(
        app.validate(
            &snap,
            &make_req(
                Operation::TasksUpdate {
                    server: "on".into(),
                    task_id: "t-1".into(),
                    input_responses: serde_json::Map::new(),
                },
                None
            )
        )
        .unwrap_err()
        .kind,
        "invalid_arguments"
    );
    let mut deep = json!({});
    for _ in 0..70 {
        deep = json!({"a": deep});
    }
    assert_eq!(
        app.validate(
            &snap,
            &make_req(
                Operation::Call {
                    server: "on".into(),
                    tool: "t".into(),
                    arguments: serde_json::Map::new(),
                    inline_media: false,
                    detach: false,
                    expected_schema: Some(crate::schema::ExpectedSchema {
                        input_schema: deep,
                        output_schema: None,
                        has_tool_envelope: false,
                        mode: crate::schema::SchemaMode::Compatible,
                    }),
                    refresh: false,
                },
                None
            )
        )
        .unwrap_err()
        .kind,
        "schema"
    );

    // IPC v7 validation: ToolsGrep & ResourcesRead
    assert_eq!(
        app.validate(
            &snap,
            &make_req(
                Operation::ToolsGrep {
                    pattern: String::new(),
                    servers: vec![],
                    connected_only: false,
                    case_sensitive: false,
                    limit: 50,
                    refresh: false,
                },
                None
            )
        )
        .unwrap_err()
        .kind,
        "invalid_pattern"
    );
    for bad_limit in [0usize, super::grep::MAX_GREP_LIMIT + 1] {
        assert_eq!(
            app.validate(
                &snap,
                &make_req(
                    Operation::ToolsGrep {
                        pattern: "read".into(),
                        servers: vec![],
                        connected_only: false,
                        case_sensitive: false,
                        limit: bad_limit,
                        refresh: false,
                    },
                    None
                )
            )
            .unwrap_err()
            .kind,
            "invalid_limit"
        );
    }
    assert_eq!(
        app.validate(
            &snap,
            &make_req(
                Operation::ToolsGrep {
                    pattern: "read".into(),
                    servers: vec!["missing".into()],
                    connected_only: false,
                    case_sensitive: false,
                    limit: 10,
                    refresh: false,
                },
                None
            )
        )
        .unwrap_err()
        .kind,
        "unknown_server"
    );
    assert!(
        app.validate(
            &snap,
            &make_req(
                Operation::ToolsGrep {
                    pattern: "read".into(),
                    servers: vec!["on".into()],
                    connected_only: true,
                    case_sensitive: false,
                    limit: 10,
                    refresh: false,
                },
                None
            )
        )
        .is_ok()
    );
    for bad_uri in ["", "file:///bad\nuri", &"a".repeat(8193)] {
        let err = app
            .validate(
                &snap,
                &make_req(
                    Operation::ResourcesRead {
                        server: "on".into(),
                        uri: bad_uri.into(),
                        inline_media: false,
                    },
                    None,
                ),
            )
            .unwrap_err();
        assert_eq!(err.code, 2, "{bad_uri:?}");
    }
    assert!(
        app.validate(
            &snap,
            &make_req(
                Operation::ResourcesList {
                    server: "on".into(),
                },
                None
            )
        )
        .is_ok()
    );
    assert!(
        app.validate(
            &snap,
            &make_req(
                Operation::ResourcesTemplates {
                    server: "on".into(),
                },
                None
            )
        )
        .is_ok()
    );
    assert!(
        app.validate(
            &snap,
            &make_req(
                Operation::ResourcesRead {
                    server: "on".into(),
                    uri: "file:///ok.txt".into(),
                    inline_media: false,
                },
                None
            )
        )
        .is_ok()
    );
}

#[test]
fn grep_helpers_sorting_truncation_sanitization_and_exit_codes() {
    use super::grep::{
        GrepServerOutcome, MAX_GREP_DESCRIPTION_CHARS, build_grep_response,
        collect_matches_from_pages, grep_exit_code,
    };

    let long_desc = format!("Read\r\x1b[31m {}", "中".repeat(300));
    let pages_b = vec![json!({
        "tools": [
            {
                "name": "zeta_tool",
                "description": long_desc,
                "inputSchema": {"type": "object", "properties": {"x": {"type": "string"}}},
                "annotations": {"readOnlyHint": true}
            },
            {
                "name": "read_beta",
                "description": "plain",
                "inputSchema": {"type": "object"}
            }
        ]
    })];
    let pages_a = vec![json!({
        "tools": [
            {
                "name": "alpha_desc_only",
                "description": "helps READ files",
                "inputSchema": {"type": "object"}
            },
            {
                "name": "read_alpha",
                "description": "also reads",
                "inputSchema": {"type": "object"}
            }
        ]
    })];

    let m_b = collect_matches_from_pages("beta", &pages_b, "read", false);
    let m_a = collect_matches_from_pages("alpha", &pages_a, "read", false);
    assert_eq!(m_b.len(), 2);
    assert_eq!(m_a.len(), 2);
    // Case-sensitive check: "READ" only matches alpha_desc_only.
    let cs = collect_matches_from_pages("alpha", &pages_a, "READ", true);
    assert_eq!(cs.len(), 1);
    assert_eq!(cs[0].name, "alpha_desc_only");

    let budget = crate::budget::ByteBudget::new(256 * 1024);
    let (val, lease) = build_grep_response(
        "read",
        3,
        vec![
            GrepServerOutcome::matched("beta".into(), m_b),
            GrepServerOutcome::matched("alpha".into(), m_a),
            GrepServerOutcome::skipped("gamma".into()),
            GrepServerOutcome::failed("delta".into(), Failure::new(5, "timeout", "timed out")),
        ],
        &budget,
    )
    .unwrap();
    assert_eq!(val["totalMatches"], 4);
    assert_eq!(val["truncated"], true);
    assert_eq!(val["searchedServers"], json!(["alpha", "beta", "delta"]));
    assert_eq!(val["skippedServers"], json!(["gamma"]));
    assert_eq!(val["errors"].as_array().unwrap().len(), 1);
    assert_eq!(val["errors"][0]["server"], "delta");
    assert_eq!(val["errors"][0]["error"]["code"], 5);

    let matches = val["matches"].as_array().unwrap();
    assert_eq!(matches.len(), 3);
    // Deterministic sort: server asc, name_matched before desc_only, tool_name asc.
    assert_eq!(matches[0]["server"], "alpha");
    assert_eq!(matches[0]["name"], "read_alpha");
    assert_eq!(matches[1]["server"], "alpha");
    assert_eq!(matches[1]["name"], "alpha_desc_only");
    assert_eq!(matches[2]["server"], "beta");
    assert_eq!(matches[2]["name"], "read_beta");
    assert!(matches[0].get("inputSchema").is_none());
    assert_eq!(matches[0]["annotations"], json!({}));

    // Verify description sanitization & 256-char truncation on full limit.
    let (full_val, full_lease) = build_grep_response(
        "read",
        10,
        vec![GrepServerOutcome::matched(
            "beta".into(),
            collect_matches_from_pages("beta", &pages_b, "read", false),
        )],
        &budget,
    )
    .unwrap();
    let zeta = &full_val["matches"][1];
    assert_eq!(zeta["name"], "zeta_tool");
    let desc = zeta["description"].as_str().unwrap();
    assert_eq!(desc.chars().count(), MAX_GREP_DESCRIPTION_CHARS);
    assert!(!desc.contains('\x1b'));
    assert!(!desc.contains('\r'));
    assert_eq!(zeta["annotations"], json!({"readOnlyHint": true}));
    drop(lease);
    drop(full_lease);
    assert_eq!(budget.used(), 0);

    // Exit code priority: 0 > 5 > 4.
    assert_eq!(grep_exit_code(&val), 0); // 2 succeeded + 1 error -> 0
    assert_eq!(
        grep_exit_code(&json!({
            "searchedServers": [],
            "skippedServers": ["a"],
            "errors": []
        })),
        0
    );
    assert_eq!(
        grep_exit_code(&json!({
            "searchedServers": ["a", "b"],
            "skippedServers": [],
            "errors": [
                {"server": "a", "error": {"code": 5, "kind": "timeout", "message": "t1"}},
                {"server": "b", "error": {"code": 5, "kind": "timeout", "message": "t2"}}
            ]
        })),
        5
    );
    assert_eq!(
        grep_exit_code(&json!({
            "searchedServers": ["a", "b"],
            "skippedServers": [],
            "errors": [
                {"server": "a", "error": {"code": 5, "kind": "timeout", "message": "t1"}},
                {"server": "b", "error": {"code": 4, "kind": "auth_required", "message": "a"}}
            ]
        })),
        4
    );
}

#[tokio::test]
async fn daemon_tools_and_call_refresh_and_resources_end_to_end() {
    let python = std::env::var("MCPCLI_TEST_PYTHON")
        .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into());
    let temp = crate::platform::test_tempdir().unwrap();
    let count_file = temp.path().join("tools_list_count.txt");
    let script = temp.path().join("v7_server.py");
    std::fs::write(
        &script,
        r#"import base64, json, os, sys
count_path = sys.argv[1]
has_resources = sys.argv[2] == "1"
list_calls = 0
PNG_1X1 = base64.b64encode(
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0\x00\x00\x03\x01\x01\x00\x18\xdd\x8d\xb0\x00\x00\x00\x00IEND\xaeB`\x82"
).decode("ascii")
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    m = msg.get("method")
    i = msg.get("id")
    if m == "server/discover":
        out = {"jsonrpc": "2.0", "id": i, "error": {"code": -32601, "message": "no"}}
    elif m == "initialize":
        caps = {"tools": {}}
        if has_resources:
            caps["resources"] = {}
        out = {"jsonrpc": "2.0", "id": i, "result": {"protocolVersion": "2025-11-25", "capabilities": caps, "serverInfo": {"name": "s", "version": "1"}}}
    elif m == "tools/list":
        list_calls += 1
        with open(count_path, "w") as f:
            f.write(str(list_calls))
        out = {"jsonrpc": "2.0", "id": i, "result": {"tools": [{"name": "ping", "description": "ping tool", "inputSchema": {"type": "object"}}]}}
    elif m == "tools/call":
        out = {"jsonrpc": "2.0", "id": i, "result": {"content": [{"type": "text", "text": "pong"}]}}
    elif m == "resources/list":
        out = {"jsonrpc": "2.0", "id": i, "result": {"resources": [{"uri": "file:///a.txt", "name": "a"}]}}
    elif m == "resources/templates/list":
        out = {"jsonrpc": "2.0", "id": i, "result": {"resourceTemplates": [{"uriTemplate": "file:///{name}", "name": "tpl"}]}}
    elif m == "resources/read":
        out = {"jsonrpc": "2.0", "id": i, "result": {"contents": [
            {"uri": "file:///a.txt", "text": "hello"},
            {"uri": "file:///p.png", "mimeType": "image/png", "blob": PNG_1X1}
        ]}}
    else:
        continue
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    let cfg_path = temp.path().join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "servers": {
                "with_res": {
                    "transport": "stdio",
                    "command": python,
                    "args": [script.display().to_string(), count_file.display().to_string(), "1"]
                },
                "no_res": {
                    "transport": "stdio",
                    "command": python,
                    "args": [script.display().to_string(), temp.path().join("c2.txt").display().to_string(), "0"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let config = LoadedConfig::load(&cfg_path).unwrap();
    let paths = Paths::with_root(config.path.clone(), "v7-res", &temp.path().join("run")).unwrap();
    let budget = crate::budget::ByteBudget::new(8 * 1024 * 1024);
    let media_dir = temp.path().join("media");
    let app = App {
        paths,
        state: State::fresh(),
        options: DaemonOptions {
            budget: budget.clone(),
            media: crate::media::MediaStore::with_options(
                media_dir,
                64 << 20,
                60_000,
                Duration::from_secs(5),
                Arc::new(crate::platform::monotonic_millis),
            ),
            mcp_limits: crate::mcp::McpLimits {
                budget: budget.clone(),
                ..crate::mcp::McpLimits::default()
            },
            ..DaemonOptions::default()
        },
        registry: RwLock::new(Arc::new(Registry::from_config(config))),
        reload_lock: Arc::new(Mutex::new(())),
        work: Semaphore::new(MAX_IN_FLIGHT),
        event_streams: Semaphore::new(MAX_EVENT_STREAMS),
        task_waiters: Arc::new(Semaphore::new(MAX_TASK_WAITERS)),
        shutdown: CancellationToken::new(),
    };
    let snap = app.registry_snapshot();

    let run_op = |op: Operation| {
        let app = &app;
        let snap = &snap;
        async move {
            let dispatched = AtomicBool::new(false);
            let polling = AtomicBool::new(false);
            let deadlines = ExecuteDeadlines {
                pre_dispatch: Instant::now() + Duration::from_secs(10),
                call_idle: Duration::from_secs(10),
                call_hard: None,
            };
            let mut permit = None;
            app.execute(
                snap,
                &op,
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
        }
    };

    // Tools cache hit then explicit refresh on Tools and Call.
    let _ = run_op(Operation::Tools {
        server: "with_res".into(),
        refresh: false,
    })
    .await
    .unwrap();
    let _ = run_op(Operation::Tools {
        server: "with_res".into(),
        refresh: false,
    })
    .await
    .unwrap();
    assert_eq!(std::fs::read_to_string(&count_file).unwrap().trim(), "1");

    let _ = run_op(Operation::Tools {
        server: "with_res".into(),
        refresh: true,
    })
    .await
    .unwrap();
    assert_eq!(std::fs::read_to_string(&count_file).unwrap().trim(), "2");

    let _ = run_op(Operation::Call {
        server: "with_res".into(),
        tool: "ping".into(),
        arguments: serde_json::Map::new(),
        inline_media: true,
        detach: false,
        expected_schema: None,
        refresh: true,
    })
    .await
    .unwrap();
    assert_eq!(std::fs::read_to_string(&count_file).unwrap().trim(), "3");

    // ResourcesList & ResourcesTemplates
    let (list_val, _l, inflight) = run_op(Operation::ResourcesList {
        server: "with_res".into(),
    })
    .await
    .unwrap();
    assert!(inflight.is_none());
    assert_eq!(list_val["pages"][0]["resources"][0]["uri"], "file:///a.txt");

    let (tpl_val, _l, inflight) = run_op(Operation::ResourcesTemplates {
        server: "with_res".into(),
    })
    .await
    .unwrap();
    assert!(inflight.is_none());
    assert_eq!(
        tpl_val["pages"][0]["resourceTemplates"][0]["uriTemplate"],
        "file:///{name}"
    );

    // ResourcesRead: default extracts binary blob with InflightBatch; inline_media skips extraction.
    let (read_val, _l, inflight) = run_op(Operation::ResourcesRead {
        server: "with_res".into(),
        uri: "file:///a.txt".into(),
        inline_media: false,
    })
    .await
    .unwrap();
    let batch = inflight.expect("binary blob must return InflightBatch");
    batch.begin_writeback().unwrap();
    batch.complete().await.unwrap();
    assert_eq!(read_val["savedMedia"].as_array().unwrap().len(), 1);
    let saved_path = read_val["savedMedia"][0]["savedPath"].as_str().unwrap();
    assert!(std::path::Path::new(saved_path).exists());

    let (inline_val, _l, inflight) = run_op(Operation::ResourcesRead {
        server: "with_res".into(),
        uri: "file:///a.txt".into(),
        inline_media: true,
    })
    .await
    .unwrap();
    assert!(inflight.is_none());
    assert_eq!(inline_val["contents"].as_array().unwrap().len(), 2);
    assert!(inline_val["contents"][1]["blob"].is_string());

    // Server without resources capability fails locally with exit 4 (mcp_protocol).
    for op in [
        Operation::ResourcesList {
            server: "no_res".into(),
        },
        Operation::ResourcesTemplates {
            server: "no_res".into(),
        },
        Operation::ResourcesRead {
            server: "no_res".into(),
            uri: "file:///a.txt".into(),
            inline_media: false,
        },
    ] {
        let Err(err) = run_op(op).await else {
            panic!("expected mcp_protocol error");
        };
        assert_eq!(err.code, 4);
        assert_eq!(err.kind, "mcp_protocol");
    }

    for entry in snap.servers.values() {
        let mut guard = entry.state.lock().await;
        if let Some(conn) = guard.connection.as_mut() {
            conn.close().await.unwrap();
        }
    }
}

#[tokio::test]
async fn daemon_tools_grep_concurrency_margin_cancellation_and_connected_only() {
    let python = std::env::var("MCPCLI_TEST_PYTHON")
        .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into());
    let temp = crate::platform::test_tempdir().unwrap();
    let script = temp.path().join("grep_server.py");
    std::fs::write(
        &script,
        r#"import json, sys, time
delay = float(sys.argv[1])
tool_name = sys.argv[2]
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    m = msg.get("method")
    i = msg.get("id")
    if m == "server/discover":
        out = {"jsonrpc": "2.0", "id": i, "error": {"code": -32601, "message": "no"}}
    elif m == "initialize":
        out = {"jsonrpc": "2.0", "id": i, "result": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "s", "version": "1"}}}
    elif m == "tools/list":
        if delay > 0:
            time.sleep(delay)
        out = {"jsonrpc": "2.0", "id": i, "result": {"tools": [{"name": tool_name, "description": "desc " + tool_name, "inputSchema": {"type": "object"}}]}}
    elif m == "tools/call":
        out = {"jsonrpc": "2.0", "id": i, "result": {"content": [{"type": "text", "text": "fast_ok"}]}}
    else:
        continue
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    let mut servers_cfg = serde_json::Map::new();
    let specs: &[(&str, &str, &str)] = &[
        ("fast", "0", "read_fast"),
        ("lazy_unconn", "0", "read_lazy"),
        ("busy_srv", "0", "read_busy"),
        ("closed_srv", "0", "read_closed"),
        ("slow1", "1.5", "read_slow1"),
        ("slow2", "1.5", "read_slow2"),
        ("slow3", "1.5", "read_slow3"),
        ("slow4", "1.5", "read_slow4"),
        ("slow5", "1.5", "read_slow5"),
    ];
    for &(name, delay, tool) in specs {
        servers_cfg.insert(
            name.into(),
            json!({
                "transport": "stdio",
                "command": python,
                "args": [script.display().to_string(), delay, tool]
            }),
        );
    }

    let cfg_path = temp.path().join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({"servers": servers_cfg})).unwrap(),
    )
    .unwrap();
    let config = LoadedConfig::load(&cfg_path).unwrap();
    let paths = Paths::with_root(config.path.clone(), "v7-grep", &temp.path().join("run")).unwrap();
    let budget = crate::budget::ByteBudget::new(8 * 1024 * 1024);
    let app = Arc::new(App {
        paths,
        state: State::fresh(),
        options: DaemonOptions {
            budget: budget.clone(),
            mcp_limits: crate::mcp::McpLimits {
                budget: budget.clone(),
                ..crate::mcp::McpLimits::default()
            },
            ..DaemonOptions::default()
        },
        registry: RwLock::new(Arc::new(Registry::from_config(config))),
        reload_lock: Arc::new(Mutex::new(())),
        work: Semaphore::new(MAX_IN_FLIGHT),
        event_streams: Semaphore::new(MAX_EVENT_STREAMS),
        task_waiters: Arc::new(Semaphore::new(MAX_TASK_WAITERS)),
        shutdown: CancellationToken::new(),
    });
    let snap = app.registry_snapshot();

    // 1. Pre-warm `fast` and `closed_srv` (then close `closed_srv` so it is disconnected).
    for name in ["fast", "closed_srv"] {
        let dispatched = AtomicBool::new(false);
        let polling = AtomicBool::new(false);
        let mut permit = None;
        app.execute(
            &snap,
            &Operation::Tools {
                server: name.into(),
                refresh: false,
            },
            ExecuteContext {
                deadlines: ExecuteDeadlines {
                    pre_dispatch: Instant::now() + Duration::from_secs(5),
                    call_idle: Duration::from_secs(5),
                    call_hard: None,
                },
                dispatched: &dispatched,
                client_cancel: None,
                polling_started: &polling,
                grace_notify: None,
            },
            &mut permit,
        )
        .await
        .unwrap();
    }
    {
        let mut guard = snap.servers["closed_srv"].state.lock().await;
        guard.connection.as_mut().unwrap().close().await.unwrap();
        assert!(
            !guard.lost,
            "not yet marked lost before connected_only grep"
        );
    }

    // 2. --connected-only skips unconnected, busy, and closed (marking closed as lost).
    let busy_guard = snap.servers["busy_srv"].state.lock().await;
    let dispatched = AtomicBool::new(false);
    let polling = AtomicBool::new(false);
    let mut permit = None;
    let (co_val, _lease, _) = app
        .execute(
            &snap,
            &Operation::ToolsGrep {
                pattern: "read".into(),
                servers: vec![
                    "fast".into(),
                    "lazy_unconn".into(),
                    "busy_srv".into(),
                    "closed_srv".into(),
                ],
                connected_only: true,
                case_sensitive: false,
                limit: 50,
                refresh: false,
            },
            ExecuteContext {
                deadlines: ExecuteDeadlines {
                    pre_dispatch: Instant::now() + Duration::from_secs(5),
                    call_idle: Duration::from_secs(5),
                    call_hard: None,
                },
                dispatched: &dispatched,
                client_cancel: None,
                polling_started: &polling,
                grace_notify: None,
            },
            &mut permit,
        )
        .await
        .unwrap();
    drop(busy_guard);
    assert_eq!(co_val["searchedServers"], json!(["fast"]));
    assert_eq!(
        co_val["skippedServers"],
        json!(["busy_srv", "closed_srv", "lazy_unconn"])
    );
    assert_eq!(co_val["matches"].as_array().unwrap().len(), 1);
    assert_eq!(co_val["matches"][0]["name"], "read_fast");
    assert!(
        snap.servers["lazy_unconn"]
            .state
            .lock()
            .await
            .connection
            .is_none()
    );
    assert!(
        snap.servers["closed_srv"].state.lock().await.lost,
        "--connected-only must call mark_lost() on closed connection"
    );

    // 3. Concurrency cap (MAX_GREP_CONCURRENCY=4 < MAX_IN_FLIGHT=8) must not block concurrent Call,
    //    and 250ms deadline margin returns partial success before outer pre_dispatch deadline.
    let outer_deadline = Instant::now() + Duration::from_millis(800);
    let grep_app = Arc::clone(&app);
    let grep_snap = Arc::clone(&snap);
    let grep_task = tokio::spawn(async move {
        let dispatched = AtomicBool::new(false);
        let polling = AtomicBool::new(false);
        let mut permit = None;
        grep_app
            .execute(
                &grep_snap,
                &Operation::ToolsGrep {
                    pattern: "read".into(),
                    servers: vec![
                        "fast".into(),
                        "slow1".into(),
                        "slow2".into(),
                        "slow3".into(),
                        "slow4".into(),
                        "slow5".into(),
                    ],
                    connected_only: false,
                    case_sensitive: false,
                    limit: 50,
                    refresh: false,
                },
                ExecuteContext {
                    deadlines: ExecuteDeadlines {
                        pre_dispatch: outer_deadline,
                        call_idle: Duration::from_millis(800),
                        call_hard: None,
                    },
                    dispatched: &dispatched,
                    client_cancel: None,
                    polling_started: &polling,
                    grace_notify: None,
                },
                &mut permit,
            )
            .await
    });

    // While slow grep subtasks are in flight, a concurrent Call on `fast` completes quickly.
    tokio::time::sleep(Duration::from_millis(80)).await;
    let call_started = Instant::now();
    let call_dispatched = AtomicBool::new(false);
    let call_polling = AtomicBool::new(false);
    let mut call_permit = None;
    let (call_val, _call_lease, _) = app
        .execute(
            &snap,
            &Operation::Call {
                server: "fast".into(),
                tool: "read_fast".into(),
                arguments: serde_json::Map::new(),
                inline_media: true,
                detach: false,
                expected_schema: None,
                refresh: false,
            },
            ExecuteContext {
                deadlines: ExecuteDeadlines {
                    pre_dispatch: Instant::now() + Duration::from_secs(2),
                    call_idle: Duration::from_secs(2),
                    call_hard: None,
                },
                dispatched: &call_dispatched,
                client_cancel: None,
                polling_started: &call_polling,
                grace_notify: None,
            },
            &mut call_permit,
        )
        .await
        .unwrap();
    assert_eq!(call_val["content"][0]["text"], "fast_ok");
    assert!(
        call_started.elapsed() < Duration::from_millis(500),
        "concurrent call should not be starved by ToolsGrep"
    );

    let (partial_val, _partial_lease, _) = grep_task.await.unwrap().unwrap();
    assert!(
        Instant::now() <= outer_deadline + Duration::from_millis(100),
        "ToolsGrep should return before outer deadline via 250ms margin"
    );
    assert_eq!(super::grep::grep_exit_code(&partial_val), 0);
    assert_eq!(partial_val["matches"][0]["server"], "fast");
    assert!(!partial_val["errors"].as_array().unwrap().is_empty());
    assert!(
        partial_val["errors"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["error"]["code"] == 5)
    );

    // 4. Dropping an in-flight ToolsGrep future immediately cancels subtasks & releases work permits.
    let drop_dispatched = AtomicBool::new(false);
    let drop_polling = AtomicBool::new(false);
    let mut drop_permit = None;
    {
        let drop_op = Operation::ToolsGrep {
            pattern: "read".into(),
            servers: vec!["slow1".into(), "slow2".into()],
            connected_only: false,
            case_sensitive: false,
            limit: 50,
            refresh: true,
        };
        let mut fut = Box::pin(app.execute(
            &snap,
            &drop_op,
            ExecuteContext {
                deadlines: ExecuteDeadlines {
                    pre_dispatch: Instant::now() + Duration::from_secs(5),
                    call_idle: Duration::from_secs(5),
                    call_hard: None,
                },
                dispatched: &drop_dispatched,
                client_cancel: None,
                polling_started: &drop_polling,
                grace_notify: None,
            },
            &mut drop_permit,
        ));
        let _ = timeout(Duration::from_millis(100), &mut fut).await;
    }
    assert_eq!(app.work.available_permits(), MAX_IN_FLIGHT);

    for entry in snap.servers.values() {
        let mut guard = entry.state.lock().await;
        if let Some(conn) = guard.connection.as_mut() {
            let _ = conn.close().await;
        }
    }
}

async fn exchange_rpc(paths: &Paths, req: &Request) -> std::result::Result<Value, Failure> {
    match runtime::exchange(paths, req).await {
        Ok((resp, _lease)) => {
            if let Some(err) = resp.error {
                Err(err)
            } else {
                Ok(resp.result.expect("response missing result"))
            }
        }
        Err(err) => Err(err
            .downcast::<Failure>()
            .expect("expected Failure from daemon")),
    }
}

async fn write_test_frame<W: tokio::io::AsyncWrite + Unpin>(writer: &mut W, req: &Request) {
    let (frame, _lease) =
        ipc::encode_frame_leased(req, ipc::REQUEST_LIMIT, crate::budget::ByteBudget::global())
            .unwrap();
    writer.write_all(&frame).await.unwrap();
    writer.flush().await.unwrap();
}

async fn read_test_stream_frame<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> Option<ipc::StreamFrame> {
    ipc::read_frame_with_budget::<_, ipc::StreamFrame>(
        reader,
        ipc::RESPONSE_LIMIT,
        crate::budget::ByteBudget::global(),
    )
    .await
    .unwrap()
    .map(|(frame, _lease)| frame)
}

async fn wait_for_daemon_status(paths: &Paths) -> Value {
    timeout(runtime::START_WAIT, async {
        loop {
            if let Ok((resp, _)) = runtime::exchange(
                paths,
                &paths
                    .request("", Operation::Status, Duration::from_millis(250))
                    .unwrap(),
            )
            .await
                && let Some(val) = resp.result
            {
                return val;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("daemon did not become ready")
}

async fn stop_test_daemon(paths: &Paths, daemon_task: tokio::task::JoinHandle<anyhow::Result<()>>) {
    let _ = runtime::exchange(
        paths,
        &paths
            .request("", Operation::Stop, Duration::from_secs(2))
            .unwrap(),
    )
    .await;
    let _ = timeout(Duration::from_secs(5), daemon_task).await;
}

async fn start_controllable_http_mcp_server(
    delete_status: u16,
    delete_started: Option<Arc<tokio::sync::Notify>>,
    allow_delete_finish: Option<Arc<tokio::sync::Notify>>,
    keep_events_open: bool,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}/mcp");
    let task = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let delete_started = delete_started.clone();
            let allow_delete_finish = allow_delete_finish.clone();
            tokio::spawn(async move {
                let (read_half, mut write_half) = socket.into_split();
                let mut reader = BufReader::new(read_half);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let method_http = req_line.split_whitespace().next().unwrap_or("");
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
                if method_http == "DELETE" {
                    if let Some(notify) = delete_started {
                        notify.notify_waiters();
                    }
                    if let Some(wait) = allow_delete_finish {
                        wait.notified().await;
                    }
                    let status_text = if delete_status == 200 {
                        "200 OK"
                    } else {
                        "500 Internal Server Error"
                    };
                    let header = format!(
                        "HTTP/1.1 {status_text}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = write_half.write_all(header.as_bytes()).await;
                    return;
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
                        let resp = if keep_events_open {
                            json!({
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
                                            "name": "mock-reload-http",
                                            "version": "1.0"
                                        }
                                    }
                                }
                            })
                        } else {
                            json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "no"}})
                        };
                        let payload = serde_json::to_vec(&resp).unwrap();
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = write_half.write_all(header.as_bytes()).await;
                        let _ = write_half.write_all(&payload).await;
                    }
                    "initialize" => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "protocolVersion": "2025-11-25",
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "mock-reload-http", "version": "1.0"}
                            }
                        });
                        let payload = serde_json::to_vec(&resp).unwrap();
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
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
                                "cursor": "1:1",
                                "truncated": false,
                                "heartbeatMs": 5000,
                                "_meta": { "io.modelcontextprotocol/subscriptionId": id }
                            }
                        });
                        let sse = format!("data: {}\n\n", serde_json::to_string(&active).unwrap());
                        let _ = write_half.write_all(sse.as_bytes()).await;
                        let _ = write_half.flush().await;
                        tokio::time::sleep(Duration::from_secs(30)).await;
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

fn reload_test_app(config_path: &std::path::Path) -> Arc<App> {
    let config = LoadedConfig::load(config_path).unwrap();
    let paths = Paths::with_root(
        config.path.clone(),
        "reload-snapshot",
        &config_path.parent().unwrap().join("run"),
    )
    .unwrap();
    Arc::new(App {
        paths,
        state: State::fresh(),
        options: DaemonOptions::default(),
        registry: RwLock::new(Arc::new(Registry::from_config(config))),
        reload_lock: Arc::new(Mutex::new(())),
        work: Semaphore::new(MAX_IN_FLIGHT),
        event_streams: Semaphore::new(MAX_EVENT_STREAMS),
        task_waiters: Arc::new(Semaphore::new(MAX_TASK_WAITERS)),
        shutdown: CancellationToken::new(),
    })
}

async fn execute_snapshot_operation(
    app: &App,
    reg: &Registry,
    operation: Operation,
) -> std::result::Result<Value, Failure> {
    let dispatched = AtomicBool::new(false);
    let polling_started = AtomicBool::new(false);
    app.execute(
        reg,
        &operation,
        ExecuteContext {
            deadlines: ExecuteDeadlines {
                pre_dispatch: Instant::now() + Duration::from_secs(5),
                call_idle: Duration::from_secs(5),
                call_hard: None,
            },
            dispatched: &dispatched,
            client_cancel: None,
            polling_started: &polling_started,
            grace_notify: None,
        },
        &mut None,
    )
    .await
    .map(|(value, _, _)| value)
}

#[tokio::test]
async fn reload_displaced_snapshots_cannot_reset_or_reconnect() {
    let (url, server_task) = start_mock_progress_http_server().await;
    let temp = crate::platform::test_tempdir().unwrap();
    let config_path = temp.path().canonicalize().unwrap().join("mcpcli.json");
    let cases = [
        ("lazy", false, false),
        ("lazy_force", false, true),
        ("connected", true, false),
        ("connected_force", true, true),
    ];
    let mut servers = serde_json::Map::new();
    for name in cases.iter().map(|(name, _, _)| *name).chain(["unchanged"]) {
        servers.insert(name.into(), json!({"transport": "http", "url": url}));
    }
    std::fs::write(
        &config_path,
        serde_json::to_vec(&json!({"servers": servers})).unwrap(),
    )
    .unwrap();
    let app = reload_test_app(&config_path);
    let old = app.registry_snapshot();
    for (name, connected, _) in cases {
        if connected {
            execute_snapshot_operation(
                &app,
                &old,
                Operation::Server {
                    server: name.into(),
                },
            )
            .await
            .unwrap();
        }
        servers[name]["headers"] = json!({"X-Reload-Version": "2"});
    }
    std::fs::write(
        &config_path,
        serde_json::to_vec(&json!({"servers": servers})).unwrap(),
    )
    .unwrap();
    let ReloadPrepared::Ready(ready) = app
        .reload_prepare(false, Instant::now() + Duration::from_secs(5))
        .await
        .unwrap()
    else {
        panic!("changed connection settings must prepare a reload");
    };

    // Phase 1 owns every displaced state lock before these requests join its queue.
    let mut resets = Vec::new();
    let mut requests = Vec::new();
    for (name, connected, force) in cases {
        let mut reset = Box::pin(execute_snapshot_operation(
            &app,
            &old,
            Operation::Reset {
                server: name.into(),
                force,
            },
        ));
        assert!(futures_util::poll!(&mut reset).is_pending());
        resets.push((name, reset));

        let operation = if connected {
            Operation::Call {
                server: name.into(),
                tool: "progress_ok".into(),
                arguments: json!({"steps": 0}).as_object().unwrap().clone(),
                inline_media: true,
                detach: false,
                expected_schema: None,
                refresh: false,
            }
        } else {
            Operation::Tools {
                server: name.into(),
                refresh: false,
            }
        };
        let mut request = Box::pin(execute_snapshot_operation(&app, &old, operation));
        assert!(futures_util::poll!(&mut request).is_pending());
        requests.push((name, request));
    }
    let result = app
        .clone()
        .spawn_reload_commit(ready, Instant::now() + Duration::from_secs(5))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result["reloaded"], true);

    for (name, reset) in resets {
        let error = reset
            .await
            .expect_err("a displaced snapshot must reject reset");
        assert_eq!(error.code, 6, "{name}");
        assert_eq!(error.kind, "session_lost", "{name}");
    }
    for (name, request) in requests {
        let error = request
            .await
            .expect_err("a displaced snapshot must not reconnect");
        assert_eq!(error.code, 6, "{name}");
        assert_eq!(error.kind, "session_lost", "{name}");
    }
    let fresh = app.registry_snapshot();
    for (name, connected, force) in cases {
        let state = old.servers[name].state.lock().await;
        assert!(state.lost);
        assert!(state.streams_cancel.is_cancelled());
        assert!(state.connection.is_none());
        assert_eq!(state.conn_id, u64::from(connected));
        assert!(!Arc::ptr_eq(
            &old.servers[name].state,
            &fresh.servers[name].state
        ));
        drop(state);
        let reset = execute_snapshot_operation(
            &app,
            &fresh,
            Operation::Reset {
                server: name.into(),
                force,
            },
        )
        .await
        .unwrap();
        assert_eq!(reset["reset"], true);
    }
    assert!(Arc::ptr_eq(
        &old.servers["unchanged"].state,
        &fresh.servers["unchanged"].state
    ));
    let reset = execute_snapshot_operation(
        &app,
        &old,
        Operation::Reset {
            server: "unchanged".into(),
            force: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(reset["reset"], true);
    for (reg, name) in [(&old, "unchanged"), (&fresh, "connected")] {
        execute_snapshot_operation(
            &app,
            reg,
            Operation::Tools {
                server: name.into(),
                refresh: false,
            },
        )
        .await
        .unwrap();
        reg.servers[name]
            .state
            .lock()
            .await
            .connection
            .as_mut()
            .unwrap()
            .close()
            .await
            .unwrap();
    }
    server_task.abort();
}

#[tokio::test]
async fn reload_cleanup_abort_keeps_displaced_snapshots_resettable() {
    let (url, server_task) = start_controllable_http_mcp_server(500, None, None, false).await;
    let temp = crate::platform::test_tempdir().unwrap();
    let config_path = temp.path().canonicalize().unwrap().join("mcpcli.json");
    std::fs::write(
        &config_path,
        serde_json::to_vec(&json!({
            "servers": {
                "connected": {"transport": "http", "url": url},
                "lazy": {"transport": "http", "url": url}
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let app = reload_test_app(&config_path);
    let old = app.registry_snapshot();
    execute_snapshot_operation(
        &app,
        &old,
        Operation::Server {
            server: "connected".into(),
        },
    )
    .await
    .unwrap();
    std::fs::write(&config_path, r#"{"servers":{}}"#).unwrap();
    let ReloadPrepared::Ready(ready) = app
        .reload_prepare(false, Instant::now() + Duration::from_secs(5))
        .await
        .unwrap()
    else {
        panic!("removed servers must prepare a reload");
    };
    let error = app
        .clone()
        .spawn_reload_commit(ready, Instant::now() + Duration::from_secs(5))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind, "cleanup");
    assert!(Arc::ptr_eq(&old, &app.registry_snapshot()));
    assert!(old.servers["connected"].state.lock().await.lost);
    assert!(!old.servers["lazy"].state.lock().await.lost);

    for (name, force) in [("connected", true), ("lazy", false)] {
        let reset = execute_snapshot_operation(
            &app,
            &old,
            Operation::Reset {
                server: name.into(),
                force,
            },
        )
        .await
        .unwrap();
        assert_eq!(reset["reset"], true);
        assert_eq!(reset.get("cleanup_warning").is_some(), force);
        execute_snapshot_operation(
            &app,
            &old,
            Operation::Server {
                server: name.into(),
            },
        )
        .await
        .unwrap();
        let mut state = old.servers[name].state.lock().await;
        assert!(!state.lost);
        assert!(!state.streams_cancel.is_cancelled());
        let connection = state.connection.as_mut().unwrap();
        assert!(connection.close().await.is_err());
        assert!(connection.is_local_closed());
    }
    server_task.abort();
}

#[tokio::test]
async fn reload_preserves_unchanged_and_metadata_only_replaces_modified_and_fails_closed() {
    let python = std::env::var("MCPCLI_TEST_PYTHON")
        .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into());
    let temp = crate::platform::test_tempdir().unwrap();
    let base_path = temp.path().canonicalize().unwrap();
    let script = base_path.join("whoami_server.py");
    std::fs::write(
        &script,
        r#"import json, os, sys
tag = sys.argv[1] if len(sys.argv) > 1 else "v1"
count = 0
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    m = msg.get("method")
    i = msg.get("id")
    if m == "server/discover":
        out = {"jsonrpc": "2.0", "id": i, "error": {"code": -32601, "message": "no"}}
    elif m == "initialize":
        out = {"jsonrpc": "2.0", "id": i, "result": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "whoami", "version": "1"}}}
    elif m == "tools/list":
        out = {"jsonrpc": "2.0", "id": i, "result": {"tools": [{"name": "whoami", "description": "pid and count", "inputSchema": {"type": "object"}}]}}
    elif m == "tools/call":
        count += 1
        out = {"jsonrpc": "2.0", "id": i, "result": {"content": [{"type": "text", "text": json.dumps({"pid": os.getpid(), "count": count, "tag": tag})}]}}
    else:
        continue
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    let cfg_path = base_path.join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "servers": {
                "a": {
                    "transport": "stdio",
                    "command": python,
                    "args": [script.display().to_string(), "v1"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let initial = LoadedConfig::load(&cfg_path).unwrap();
    let paths =
        Paths::with_root(initial.path.clone(), "reload-core", &base_path.join("run")).unwrap();
    let daemon_task = tokio::spawn(run_with_options(
        paths.clone(),
        initial.clone(),
        DaemonOptions::default(),
    ));
    let _ = wait_for_daemon_status(&paths).await;

    let call_whoami = |digest: String, srv: String| {
        let paths = paths.clone();
        async move {
            let val = exchange_rpc(
                &paths,
                &paths
                    .request(
                        &digest,
                        Operation::Call {
                            server: srv,
                            tool: "whoami".into(),
                            arguments: serde_json::Map::new(),
                            inline_media: true,
                            detach: false,
                            expected_schema: None,
                            refresh: false,
                        },
                        Duration::from_secs(5),
                    )
                    .unwrap(),
            )
            .await
            .unwrap();
            serde_json::from_str::<Value>(val["content"][0]["text"].as_str().unwrap()).unwrap()
        }
    };

    let a1 = call_whoami(initial.digest.clone(), "a".into()).await;
    let a_pid = a1["pid"].as_i64().unwrap();
    assert_eq!(a1["count"], 1);
    assert_eq!(a1["tag"], "v1");

    // 1. Add server `b` -> `a` is unchanged (same PID, call count increments), `b` works.
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "servers": {
                "a": {
                    "transport": "stdio",
                    "command": python,
                    "args": [script.display().to_string(), "v1"]
                },
                "b": {
                    "transport": "stdio",
                    "command": python,
                    "args": [script.display().to_string(), "b1"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let res = exchange_rpc(
        &paths,
        &paths
            .request(
                "",
                Operation::Reload { force: false },
                Duration::from_secs(5),
            )
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(res["reloaded"], true);
    assert_eq!(res["added"], json!(["b"]));
    assert_eq!(res["unchanged"], json!(["a"]));
    let digest_after_add = res["config_digest"].as_str().unwrap().to_owned();
    assert_ne!(digest_after_add, initial.digest);

    let a2 = call_whoami(digest_after_add.clone(), "a".into()).await;
    assert_eq!(a2["pid"], a_pid);
    assert_eq!(a2["count"], 2);
    let b1 = call_whoami(digest_after_add.clone(), "b".into()).await;
    assert_eq!(b1["tag"], "b1");

    // 2. Idempotent reload returns reloaded: false.
    let noop = exchange_rpc(
        &paths,
        &paths
            .request(
                "",
                Operation::Reload { force: false },
                Duration::from_secs(5),
            )
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(noop["reloaded"], false);
    assert_eq!(noop["config_digest"], digest_after_add);
    assert_eq!(noop["unchanged"], json!(["a", "b"]));

    // 3. Metadata-only edit updates digest without disconnecting `a`.
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "servers": {
                "a": {
                    "transport": "stdio",
                    "command": python,
                    "args": [script.display().to_string(), "v1"],
                    "description": "updated description",
                    "timeout": 42
                },
                "b": {
                    "transport": "stdio",
                    "command": python,
                    "args": [script.display().to_string(), "b1"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let meta_res = exchange_rpc(
        &paths,
        &paths
            .request(
                "",
                Operation::Reload { force: false },
                Duration::from_secs(5),
            )
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(meta_res["reloaded"], true);
    assert_eq!(meta_res["modified"], json!([]));
    assert_eq!(meta_res["unchanged"], json!(["a", "b"]));
    let digest_meta = meta_res["config_digest"].as_str().unwrap().to_owned();
    assert_ne!(digest_meta, digest_after_add);
    let a3 = call_whoami(digest_meta.clone(), "a".into()).await;
    assert_eq!(a3["pid"], a_pid);
    assert_eq!(a3["count"], 3);

    // 4. Fail-closed on invalid config preserves active digest and live connection.
    std::fs::write(&cfg_path, "{ not valid json").unwrap();
    let bad_err = exchange_rpc(
        &paths,
        &paths
            .request(
                "",
                Operation::Reload { force: false },
                Duration::from_secs(5),
            )
            .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(bad_err.code, 2);
    assert_eq!(bad_err.kind, "configuration");
    let status = exchange_rpc(
        &paths,
        &paths
            .request("", Operation::Status, Duration::from_secs(2))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(status["config_digest"], digest_meta);
    let a4 = call_whoami(digest_meta.clone(), "a".into()).await;
    assert_eq!(a4["pid"], a_pid);
    assert_eq!(a4["count"], 4);

    // 5. Modify `a`'s args -> old process replaced with new PID and tag "v2".
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "servers": {
                "a": {
                    "transport": "stdio",
                    "command": python,
                    "args": [script.display().to_string(), "v2"]
                },
                "b": {
                    "transport": "stdio",
                    "command": python,
                    "args": [script.display().to_string(), "b1"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let mod_res = exchange_rpc(
        &paths,
        &paths
            .request(
                "",
                Operation::Reload { force: false },
                Duration::from_secs(5),
            )
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(mod_res["reloaded"], true);
    assert_eq!(mod_res["modified"], json!(["a"]));
    assert_eq!(mod_res["unchanged"], json!(["b"]));
    let digest_mod = mod_res["config_digest"].as_str().unwrap().to_owned();
    let a5 = call_whoami(digest_mod, "a".into()).await;
    assert_ne!(a5["pid"].as_i64().unwrap(), a_pid);
    assert_eq!(a5["count"], 1);
    assert_eq!(a5["tag"], "v2");

    stop_test_daemon(&paths, daemon_task).await;
}

#[tokio::test]
async fn reload_removed_and_disabled_close_events_stream_with_session_lost() {
    let (url, http_task) = start_controllable_http_mcp_server(200, None, None, true).await;
    let temp = crate::platform::test_tempdir().unwrap();
    let base_path = temp.path().canonicalize().unwrap();
    let cfg_path = base_path.join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "servers": {
                "ev_rm": {"transport": "http", "url": url},
                "ev_dis": {"transport": "http", "url": url}
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let initial = LoadedConfig::load(&cfg_path).unwrap();
    let paths =
        Paths::with_root(initial.path.clone(), "reload-ev", &base_path.join("run")).unwrap();
    let daemon_task = tokio::spawn(run_with_options(
        paths.clone(),
        initial.clone(),
        DaemonOptions::default(),
    ));
    let _ = wait_for_daemon_status(&paths).await;

    let open_stream = |srv: &str| {
        let paths = paths.clone();
        let digest = initial.digest.clone();
        let srv = srv.to_owned();
        async move {
            let mut conn = crate::platform::local::connect(paths.socket.as_os_str())
                .await
                .unwrap();
            let req = paths
                .request(
                    &digest,
                    Operation::EventsStream {
                        server: srv,
                        event: "tick".into(),
                        arguments: None,
                        cursor: None,
                        max_age_ms: None,
                        heartbeat_ms: None,
                    },
                    Duration::from_secs(5),
                )
                .unwrap();
            write_test_frame(&mut conn, &req).await;
            let first = read_test_stream_frame(&mut conn).await.unwrap();
            assert!(matches!(first.kind, StreamFrameKind::Notification { .. }));
            conn
        }
    };

    let mut conn_rm = open_stream("ev_rm").await;
    let mut conn_dis = open_stream("ev_dis").await;

    // Remove `ev_rm` and disable `ev_dis`.
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "servers": {
                "ev_dis": {"transport": "http", "url": url, "enabled": false}
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let res = exchange_rpc(
        &paths,
        &paths
            .request(
                "",
                Operation::Reload { force: false },
                Duration::from_secs(5),
            )
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(res["reloaded"], true);
    assert_eq!(res["removed"], json!(["ev_rm"]));
    assert_eq!(res["disabled"], json!(["ev_dis"]));
    let new_digest = res["config_digest"].as_str().unwrap().to_owned();

    for conn in [&mut conn_rm, &mut conn_dis] {
        let frame = timeout(Duration::from_secs(3), read_test_stream_frame(conn))
            .await
            .unwrap()
            .unwrap();
        match frame.kind {
            StreamFrameKind::Error { error } => {
                assert_eq!(error.code, 6);
                assert_eq!(error.kind, "session_lost");
            }
            other => panic!("expected session_lost error frame, got {other:?}"),
        }
    }

    let rm_err = exchange_rpc(
        &paths,
        &paths
            .request(
                &new_digest,
                Operation::Server {
                    server: "ev_rm".into(),
                },
                Duration::from_secs(2),
            )
            .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(rm_err.code, 2);
    assert_eq!(rm_err.kind, "unknown_server");

    let dis_err = exchange_rpc(
        &paths,
        &paths
            .request(
                &new_digest,
                Operation::Server {
                    server: "ev_dis".into(),
                },
                Duration::from_secs(2),
            )
            .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(dis_err.code, 2);
    assert_eq!(dis_err.kind, "server_disabled");

    stop_test_daemon(&paths, daemon_task).await;
    http_task.abort();
}

#[tokio::test]
async fn reload_inflight_call_times_out_and_force_cancels() {
    let python = std::env::var("MCPCLI_TEST_PYTHON")
        .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into());
    let temp = crate::platform::test_tempdir().unwrap();
    let base_path = temp.path().canonicalize().unwrap();
    let marker = base_path.join("in_call.marker");
    let script = base_path.join("slow_call.py");
    std::fs::write(
        &script,
        r#"import json, sys, time
marker = sys.argv[1]
tag = sys.argv[2]
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    m = msg.get("method")
    i = msg.get("id")
    if m == "server/discover":
        out = {"jsonrpc": "2.0", "id": i, "error": {"code": -32601, "message": "no"}}
    elif m == "initialize":
        out = {"jsonrpc": "2.0", "id": i, "result": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "slow", "version": "1"}}}
    elif m == "tools/list":
        out = {"jsonrpc": "2.0", "id": i, "result": {"tools": [{"name": "block", "description": "blocks", "inputSchema": {"type": "object"}}]}}
    elif m == "tools/call":
        with open(marker, "w") as f:
            f.write(tag)
        time.sleep(30)
        out = {"jsonrpc": "2.0", "id": i, "result": {"content": [{"type": "text", "text": tag}]}}
    else:
        continue
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    let cfg_path = base_path.join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "servers": {
                "slow": {
                    "transport": "stdio",
                    "command": python,
                    "args": [script.display().to_string(), marker.display().to_string(), "v1"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let initial = LoadedConfig::load(&cfg_path).unwrap();
    let paths =
        Paths::with_root(initial.path.clone(), "reload-force", &base_path.join("run")).unwrap();
    let daemon_task = tokio::spawn(run_with_options(
        paths.clone(),
        initial.clone(),
        DaemonOptions::default(),
    ));
    let _ = wait_for_daemon_status(&paths).await;

    let call_paths = paths.clone();
    let call_digest = initial.digest.clone();
    let call_task = tokio::spawn(async move {
        exchange_rpc(
            &call_paths,
            &call_paths
                .request(
                    &call_digest,
                    Operation::Call {
                        server: "slow".into(),
                        tool: "block".into(),
                        arguments: serde_json::Map::new(),
                        inline_media: true,
                        detach: false,
                        expected_schema: None,
                        refresh: false,
                    },
                    Duration::from_secs(20),
                )
                .unwrap(),
        )
        .await
    });

    timeout(Duration::from_secs(5), async {
        while !marker.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("slow tool call did not start");

    // Modify `slow` in config.
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "servers": {
                "slow": {
                    "transport": "stdio",
                    "command": python,
                    "args": [script.display().to_string(), marker.display().to_string(), "v2"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // Non-force reload times out without mutating registry.
    let timeout_err = exchange_rpc(
        &paths,
        &paths
            .request(
                "",
                Operation::Reload { force: false },
                Duration::from_millis(600),
            )
            .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(timeout_err.code, 5);
    assert_eq!(timeout_err.kind, "timeout");
    assert!(
        timeout_err.message.contains("--force"),
        "expected --force hint, got: {}",
        timeout_err.message
    );
    let status = exchange_rpc(
        &paths,
        &paths
            .request("", Operation::Status, Duration::from_secs(2))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(status["config_digest"], initial.digest);

    // Force reload cancels the in-flight call and applies the new config.
    let force_res = exchange_rpc(
        &paths,
        &paths
            .request(
                "",
                Operation::Reload { force: true },
                Duration::from_secs(5),
            )
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(force_res["reloaded"], true);
    assert_eq!(force_res["modified"], json!(["slow"]));
    let call_err = timeout(Duration::from_secs(3), call_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(call_err.kind, "cancelled");

    stop_test_daemon(&paths, daemon_task).await;
}

#[tokio::test]
async fn reload_cleanup_failure_keeps_old_config_and_force_retry_succeeds_with_warnings() {
    let (url, http_task) = start_controllable_http_mcp_server(500, None, None, false).await;
    let temp = crate::platform::test_tempdir().unwrap();
    let base_path = temp.path().canonicalize().unwrap();
    let cfg_path = base_path.join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "servers": {
                "bad_close": {"transport": "http", "url": url}
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let initial = LoadedConfig::load(&cfg_path).unwrap();
    let paths = Paths::with_root(
        initial.path.clone(),
        "reload-cleanup",
        &base_path.join("run"),
    )
    .unwrap();
    let daemon_task = tokio::spawn(run_with_options(
        paths.clone(),
        initial.clone(),
        DaemonOptions::default(),
    ));
    let _ = wait_for_daemon_status(&paths).await;

    // Connect to `bad_close`.
    exchange_rpc(
        &paths,
        &paths
            .request(
                &initial.digest,
                Operation::Server {
                    server: "bad_close".into(),
                },
                Duration::from_secs(5),
            )
            .unwrap(),
    )
    .await
    .unwrap();

    // Remove `bad_close`.
    std::fs::write(&cfg_path, r#"{"servers":{}}"#).unwrap();

    // Non-force reload fails cleanup and keeps old config active (no split-brain).
    let err = exchange_rpc(
        &paths,
        &paths
            .request(
                "",
                Operation::Reload { force: false },
                Duration::from_secs(5),
            )
            .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, 1);
    assert_eq!(err.kind, "cleanup");
    assert!(
        err.message
            .contains("previous configuration remains active")
    );
    let status = exchange_rpc(
        &paths,
        &paths
            .request("", Operation::Status, Duration::from_secs(2))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(status["config_digest"], initial.digest);

    // Force retry consumes the cached cleanup error and commits with cleanup_warnings.
    let res = exchange_rpc(
        &paths,
        &paths
            .request(
                "",
                Operation::Reload { force: true },
                Duration::from_secs(5),
            )
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(res["reloaded"], true);
    assert_eq!(res["removed"], json!(["bad_close"]));
    assert!(
        !res["cleanup_warnings"].as_array().unwrap().is_empty(),
        "expected cleanup_warnings after forced reload: {res}"
    );
    let status2 = exchange_rpc(
        &paths,
        &paths
            .request("", Operation::Status, Duration::from_secs(2))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(status2["config_digest"], res["config_digest"]);

    stop_test_daemon(&paths, daemon_task).await;
    http_task.abort();
}

#[tokio::test]
async fn reload_concurrent_rejected_and_client_disconnect_mid_phase2_still_commits() {
    let delete_started = Arc::new(tokio::sync::Notify::new());
    let allow_delete_finish = Arc::new(tokio::sync::Notify::new());
    let (url, http_task) = start_controllable_http_mcp_server(
        200,
        Some(delete_started.clone()),
        Some(allow_delete_finish.clone()),
        false,
    )
    .await;
    let temp = crate::platform::test_tempdir().unwrap();
    let base_path = temp.path().canonicalize().unwrap();
    let cfg_path = base_path.join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "servers": {
                "slow_del": {"transport": "http", "url": url}
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let initial = LoadedConfig::load(&cfg_path).unwrap();
    let paths =
        Paths::with_root(initial.path.clone(), "reload-p2", &base_path.join("run")).unwrap();
    let daemon_task = tokio::spawn(run_with_options(
        paths.clone(),
        initial.clone(),
        DaemonOptions::default(),
    ));
    let _ = wait_for_daemon_status(&paths).await;

    exchange_rpc(
        &paths,
        &paths
            .request(
                &initial.digest,
                Operation::Server {
                    server: "slow_del".into(),
                },
                Duration::from_secs(5),
            )
            .unwrap(),
    )
    .await
    .unwrap();

    std::fs::write(&cfg_path, r#"{"servers":{}}"#).unwrap();
    let expected_new_digest = LoadedConfig::load(&cfg_path).unwrap().digest;

    // Start first reload over a raw control connection so we can drop it mid-Phase-2.
    let mut raw_conn = crate::platform::local::connect(paths.control_socket.as_os_str())
        .await
        .unwrap();
    let req = paths
        .request(
            "",
            Operation::Reload { force: false },
            Duration::from_secs(10),
        )
        .unwrap();
    write_test_frame(&mut raw_conn, &req).await;

    timeout(Duration::from_secs(3), delete_started.notified())
        .await
        .expect("Phase 2 DELETE did not start");

    // Concurrent reload is immediately rejected with reload_in_progress.
    let concurrent_err = exchange_rpc(
        &paths,
        &paths
            .request(
                "",
                Operation::Reload { force: false },
                Duration::from_secs(2),
            )
            .unwrap(),
    )
    .await
    .unwrap_err();
    assert_eq!(concurrent_err.code, 4);
    assert_eq!(concurrent_err.kind, "reload_in_progress");

    // Status remains unblocked while Phase 2 is in progress.
    let status_mid = exchange_rpc(
        &paths,
        &paths
            .request("", Operation::Status, Duration::from_secs(2))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(status_mid["config_digest"], initial.digest);

    // Disconnect client mid-Phase-2, then allow DELETE to finish.
    drop(raw_conn);
    tokio::time::sleep(Duration::from_millis(50)).await;
    allow_delete_finish.notify_waiters();

    // Shielded Phase 2 task still commits the new config and releases reload_lock.
    timeout(Duration::from_secs(3), async {
        loop {
            let status = exchange_rpc(
                &paths,
                &paths
                    .request("", Operation::Status, Duration::from_secs(2))
                    .unwrap(),
            )
            .await
            .unwrap();
            if status["config_digest"] == expected_new_digest {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("shielded Phase 2 reload did not commit after client disconnect");

    let after = exchange_rpc(
        &paths,
        &paths
            .request(
                "",
                Operation::Reload { force: false },
                Duration::from_secs(2),
            )
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(after["reloaded"], false);

    stop_test_daemon(&paths, daemon_task).await;
    http_task.abort();
}

#[test]
fn reload_rejects_mismatched_build() {
    let base = crate::platform::test_tempdir().unwrap();
    let base_path = base.path().canonicalize().unwrap();
    let cfg_path = base_path.join("mcpcli.json");
    std::fs::write(&cfg_path, r#"{"servers":{}}"#).unwrap();
    let config = LoadedConfig::load(&cfg_path).unwrap();
    let paths =
        Paths::with_root(config.path.clone(), "reload-build", &base_path.join("run")).unwrap();
    let app = App {
        paths: paths.clone(),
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
    let mut req = paths
        .request(
            "stale-digest-ignored-for-reload",
            Operation::Reload { force: false },
            Duration::from_secs(5),
        )
        .unwrap();
    assert!(app.validate(&snap, &req).is_ok());

    req.build = "different-binary-build".into();
    let err = app.validate(&snap, &req).unwrap_err();
    assert_eq!(err.code, 6);
    assert_eq!(err.kind, "daemon_mismatch");
    assert_eq!(err.message, "daemon binary changed; run daemon restart");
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
