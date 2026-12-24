use super::*;

#[test]
fn grep_helpers_sorting_truncation_sanitization_and_exit_codes() {
    use crate::daemon::grep::{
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
                Dispatch::new(&op),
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
            Dispatch::new(&Operation::Tools {
                server: name.into(),
                refresh: false,
            }),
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
            Dispatch::new(&Operation::ToolsGrep {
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
            }),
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
                Dispatch::new(&Operation::ToolsGrep {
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
                }),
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
            Dispatch::new(&Operation::Call {
                server: "fast".into(),
                tool: "read_fast".into(),
                arguments: serde_json::Map::new(),
                inline_media: true,
                detach: false,
                expected_schema: None,
                refresh: false,
            }),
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
    assert_eq!(crate::daemon::grep::grep_exit_code(&partial_val), 0);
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
            Dispatch::new(&drop_op),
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
