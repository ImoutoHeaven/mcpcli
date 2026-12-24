use super::*;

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
