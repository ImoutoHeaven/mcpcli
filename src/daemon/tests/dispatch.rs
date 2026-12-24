use super::*;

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

    // The decoded request fits, but its HTTP update copies exceed the shared budget.
    let update = paths
        .request(
            &loaded.digest,
            Operation::TasksUpdate {
                server: "mock".into(),
                task_id: "t-input".into(),
                input_responses: serde_json::Map::from_iter([(
                    "answer".into(),
                    Value::String("x".repeat(384 << 10)),
                )]),
            },
            Duration::from_secs(5),
        )
        .unwrap();
    let error = runtime::exchange(&paths, &update)
        .await
        .unwrap_err()
        .downcast::<Failure>()
        .unwrap();
    assert_eq!(error.kind, "memory_limit_exceeded");
    assert!(error.message.contains("Task update payload"));
    assert!(!error.outcome_unknown);

    runtime::stop(&paths).await.unwrap();
    daemon_task.await.unwrap().unwrap();
    assert_eq!(budget.used(), 0);
    assert_eq!(separate_mcp_budget.used(), 0);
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
    for bad_limit in [0usize, crate::daemon::grep::MAX_GREP_LIMIT + 1] {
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
