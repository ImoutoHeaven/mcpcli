use super::*;

fn exit_server_config(
    phase: &str,
    stop: &std::path::Path,
    log: &std::path::Path,
) -> crate::config::ServerConfig {
    let python = std::env::var("MCPCLI_TEST_PYTHON")
        .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into());
    crate::config::ServerConfig::Stdio {
        command: python,
        args: vec![
            "-u".into(),
            "-c".into(),
            include_str!("../../../tests/fixtures/events_exit_server.py").into(),
            phase.into(),
            stop.to_string_lossy().into_owned(),
            log.to_string_lossy().into_owned(),
        ],
        env: std::collections::BTreeMap::new(),
        cwd: None,
        description: None,
        enabled: true,
        timeout: None,
    }
}

fn assert_closed_diagnostic(error: &anyhow::Error, phase: &str) {
    let failure = error.downcast_ref::<Failure>().unwrap();
    assert_eq!(failure.code, 6);
    assert_eq!(failure.kind, "session_lost");
    assert!(is_fatal_error(error));
    assert!(
        failure.data.as_ref().unwrap()["stderr_tail"]
            .as_str()
            .unwrap()
            .contains(&format!("events fixture stopped: {phase}"))
    );
}

#[tokio::test]
async fn direct_stream_requests_preserve_stderr_on_server_exit() {
    for (phase, mode) in [
        ("events/list", StreamMode::Auto),
        ("events/poll", StreamMode::Poll),
        ("events/stream", StreamMode::Push),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("requests");
        let config = exit_server_config(phase, &dir.path().join("stop"), &log);
        let budget = ByteBudget::new(1024 * 1024);
        let limits = crate::mcp::McpLimits {
            budget: budget.clone(),
            ..crate::mcp::McpLimits::default()
        };
        let connection =
            McpConnection::connect_with_limits(&config, Duration::from_secs(5), limits)
                .await
                .unwrap();
        let mut transport = DirectTransport::with_server(connection, "srv".into());
        let mut config = base_config(None);
        config.mode = mode;
        let timings = StreamTimings {
            handshake_timeout: Duration::from_secs(5),
            ..fast_timings()
        };
        let error = run_stream(
            &mut transport,
            &config,
            timings,
            CancellationToken::new(),
            Some(&mut Vec::new()),
        )
        .await
        .unwrap_err();
        assert_closed_diagnostic(&error, phase);
        assert_eq!(
            std::fs::read_to_string(log)
                .unwrap()
                .lines()
                .collect::<Vec<_>>(),
            ["server/discover", phase]
        );
        drop(error);
        let mut connection = transport.into_connection();
        connection.close().await.unwrap();
        drop(connection);
        assert_eq!(budget.used(), 0);
    }
}

#[tokio::test]
async fn direct_preclosed_requests_keep_diagnostics_and_error_ownership() {
    let dir = tempfile::tempdir().unwrap();
    let stop = dir.path().join("stop");
    let log = dir.path().join("requests");
    let config = exit_server_config("after-active", &stop, &log);
    let budget = ByteBudget::new(1024 * 1024);
    let limits = crate::mcp::McpLimits {
        budget: budget.clone(),
        ..crate::mcp::McpLimits::default()
    };
    let connection = McpConnection::connect_with_limits(&config, Duration::from_secs(5), limits)
        .await
        .unwrap();
    let mut transport = DirectTransport::with_server(connection, "srv".into());
    let params = || StreamEventsParams {
        name: "pr.merged".into(),
        arguments: None,
        cursor: None,
        max_age_ms: None,
        heartbeat_ms: None,
    };
    let mut channel = transport
        .open_stream(
            Leased::new(params(), budget.empty_lease()),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    let active = channel.next_item().await.unwrap().unwrap();
    assert!(matches!(
        &*active,
        RawStreamEvent::Notification { method, .. }
            if method == "notifications/events/active"
    ));
    drop(active);
    std::fs::write(stop, b"stop").unwrap();
    assert!(
        timeout(Duration::from_secs(5), channel.next_item())
            .await
            .unwrap()
            .unwrap()
            .is_none()
    );
    channel.close().await;
    timeout(Duration::from_secs(5), async {
        while !transport.is_closed() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let error = transport
        .list_events(Duration::from_secs(5))
        .await
        .unwrap_err();
    assert_closed_diagnostic(&error, "after-active");
    drop(error);
    let poll = PollEventsParams {
        name: "pr.merged".into(),
        arguments: None,
        cursor: None,
        max_age_ms: None,
        max_events: None,
    };
    let error = transport
        .poll_events(
            Leased::new(poll, budget.empty_lease()),
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
    assert_closed_diagnostic(&error, "after-active");
    drop(error);
    let error = transport
        .open_stream(
            Leased::new(params(), budget.empty_lease()),
            Duration::from_secs(5),
        )
        .await
        .err()
        .unwrap();
    assert_closed_diagnostic(&error, "after-active");
    drop(error);
    assert_eq!(
        std::fs::read_to_string(log)
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        ["server/discover", "events/stream"]
    );

    let payload_budget = ByteBudget::new(64);
    let rpc_error = std::sync::Arc::new(json!({
        "code": -32026, "message": "push unavailable", "data": {"retry": "poll"}
    }));
    let error = crate::mcp::McpFailure {
        kind: crate::mcp::FailureKind::Protocol,
        message: "specific subscription diagnostic".into(),
        outcome_unknown: true,
        rpc_error: Some(rpc_error.clone()),
        auth: None,
        stderr_tail: Some("ordinary stderr diagnostic".into()),
        lease: Some(std::sync::Arc::new(payload_budget.try_acquire(64).unwrap())),
    };
    let mapped = transport.request_error(error.into());
    let failure = mapped.downcast_ref::<Failure>().unwrap();
    assert_eq!(failure.code, 6);
    assert_eq!(failure.kind, "session_lost");
    assert_eq!(failure.message, "specific subscription diagnostic");
    assert!(failure.outcome_unknown);
    assert!(std::sync::Arc::ptr_eq(
        failure.rpc_error.as_ref().unwrap(),
        &rpc_error
    ));
    assert_eq!(
        failure.data.as_ref().unwrap()["stderr_tail"],
        "ordinary stderr diagnostic"
    );
    assert!(!is_unsupported_error(&mapped));
    let retained = failure.clone();
    drop(mapped);
    assert_eq!(payload_budget.used(), 64);
    drop(retained);
    assert_eq!(payload_budget.used(), 0);
    let mut connection = transport.into_connection();
    connection.close().await.unwrap();
    drop(connection);
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn auto_mode_rpc_fallback_requires_a_live_session() {
    for closed in [false, true] {
        let mut failure = if closed {
            Failure::new(6, "session_lost", "connection ended")
        } else {
            Failure::new(4, "mcp_protocol", "push unavailable")
        };
        failure.rpc_error = Some(std::sync::Arc::new(json!({
            "code": -32026, "message": "push unavailable"
        })));
        let mut transport = MockTransport {
            listed: vec![json!({"name": "pr.merged", "delivery": ["push", "poll"]})],
            polls: VecDeque::from([json!({
                "events": [{"eventId": "one", "name": "pr.merged", "data": {}}],
                "hasMore": false
            })]),
            poll_cursors: Vec::new(),
            streams: VecDeque::from([VecDeque::from([MockStep::Yield(RawStreamEvent::Error(
                failure,
            ))])]),
            stream_cursors: Vec::new(),
            budget: ByteBudget::new(1 << 20),
        };
        let mut config = base_config(None);
        config.once = true;
        let result = run_stream(
            &mut transport,
            &config,
            fast_timings(),
            CancellationToken::new(),
            Some(&mut Vec::new()),
        )
        .await;
        if closed {
            assert_eq!(
                result.unwrap_err().downcast_ref::<Failure>().unwrap().kind,
                "session_lost"
            );
            assert!(transport.poll_cursors.is_empty());
        } else {
            result.unwrap();
            assert_eq!(transport.poll_cursors, [(None, None, Some(1))]);
        }
    }
}

#[tokio::test]
async fn push_exits_nonzero_on_terminated_notification() {
    let mut transport = MockTransport {
        listed: vec![json!({"name": "pr.merged", "delivery": ["push"]})],
        polls: VecDeque::new(),
        poll_cursors: Vec::new(),
        streams: VecDeque::from([VecDeque::from([
            MockStep::Yield(RawStreamEvent::Notification {
                method: "notifications/events/active".into(),
                params: Some(json!({"cursor": "b:1", "truncated": false, "heartbeatMs": 50})),
            }),
            MockStep::Yield(RawStreamEvent::Notification {
                method: "notifications/events/terminated".into(),
                params: Some(json!({"error": {"code": -32024, "message": "revoked"}})),
            }),
        ])]),
        stream_cursors: Vec::new(),
        budget: ByteBudget::new(1 << 20),
    };

    let cfg = base_config(None);
    let mut out = Vec::new();
    let err = run_stream(
        &mut transport,
        &cfg,
        fast_timings(),
        CancellationToken::new(),
        Some(&mut out),
    )
    .await
    .unwrap_err();
    let failure = err.downcast_ref::<Failure>().unwrap();
    assert_eq!(failure.kind, "stream_terminated");
    assert_ne!(failure.code, 0);
    assert!(failure.message.contains("revoked"));
}

#[test]
fn protocol_capability_errors_are_fatal_without_hiding_transient_rpc_errors() {
    let missing: anyhow::Error = Failure::new(4, "mcp_protocol", "events extension missing").into();
    assert!(is_fatal_error(&missing));
    let mut busy = Failure::new(4, "mcp_protocol", "subscription limit reached");
    busy.rpc_error = Some(std::sync::Arc::new(
        json!({"code": -32025, "message": "busy"}),
    ));
    assert!(!is_fatal_error(&busy.into()));
    let network: anyhow::Error = Failure::new(4, "mcp_transport", "HTTP stream ended").into();
    assert!(!is_fatal_error(&network));
}

struct DelayedTransport {
    inner: MockTransport,
    phase: StreamMode,
    delay: Duration,
}

impl EventTransport for DelayedTransport {
    fn list_events(&mut self, budget: Duration) -> BoxFuture<'_, Result<Leased<Vec<Value>>>> {
        let wait = (self.phase == StreamMode::Auto).then_some(self.delay);
        let future = self.inner.list_events(budget);
        Box::pin(async move {
            let result = future.await;
            if let Some(wait) = wait {
                sleep(wait).await;
            }
            result
        })
    }

    fn poll_events(
        &mut self,
        params: Leased<PollEventsParams>,
        budget: Duration,
    ) -> BoxFuture<'_, Result<Leased<Value>>> {
        let wait = (self.phase == StreamMode::Poll).then_some(self.delay);
        let future = self.inner.poll_events(params, budget);
        Box::pin(async move {
            let result = future.await;
            if let Some(wait) = wait {
                sleep(wait).await;
            }
            result
        })
    }

    fn open_stream(
        &mut self,
        params: Leased<StreamEventsParams>,
        budget: Duration,
    ) -> BoxFuture<'_, Result<Box<dyn EventStreamChannel>>> {
        let wait = (self.phase == StreamMode::Push).then_some(self.delay);
        let future = self.inner.open_stream(params, budget);
        Box::pin(async move {
            let result = future.await;
            if let Some(wait) = wait {
                sleep(wait).await;
            }
            result
        })
    }
}

#[tokio::test]
async fn complete_transport_waits_obey_deadline_and_cancel_before_delivery() {
    for mode in [StreamMode::Auto, StreamMode::Poll, StreamMode::Push] {
        for interrupted in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let store = CursorStore::new(dir.path().join("cursor"));
            store.write("before").unwrap();
            let budget = ByteBudget::new(1 << 20);
            let mut transport = DelayedTransport {
                inner: MockTransport {
                    listed: vec![json!({"name": "pr.merged", "delivery": ["poll"]})],
                    polls: VecDeque::from([json!({
                        "events": [{"eventId": "one", "name": "pr.merged", "data": {}}],
                        "cursor": "after", "hasMore": false
                    })]),
                    poll_cursors: vec![],
                    streams: VecDeque::new(),
                    stream_cursors: vec![],
                    budget: budget.clone(),
                },
                phase: mode,
                delay: Duration::from_secs(5),
            };
            let cancel = CancellationToken::new();
            let mut cfg = base_config(Some(store.clone()));
            cfg.mode = mode;
            cfg.once = true;
            cfg.deadline = if interrupted {
                None
            } else {
                Some(Instant::now() + Duration::from_millis(40))
            };
            let cancellation = async {
                if interrupted {
                    sleep(Duration::from_millis(40)).await;
                    cancel.cancel();
                }
            };
            let mut output = Vec::new();
            let started = Instant::now();
            let (result, ()) = tokio::join!(
                run_stream(
                    &mut transport,
                    &cfg,
                    StreamTimings::default(),
                    cancel.clone(),
                    Some(&mut output)
                ),
                cancellation
            );
            assert_eq!(
                result.unwrap_err().downcast_ref::<Failure>().unwrap().code,
                if interrupted { 130 } else { 5 },
                "{mode:?}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "{mode:?} did not stop its wait"
            );
            assert!(output.is_empty(), "{mode:?} delivered a late response");
            assert_eq!(store.read().unwrap().as_deref(), Some("before"));
            assert_eq!(budget.used(), 0, "{mode:?} retained a cancelled response");
        }
    }
}

#[tokio::test]
async fn auto_mode_fails_fast_for_webhook_only_event() {
    let mut transport = MockTransport {
        listed: vec![json!({"name": "pr.merged", "delivery": ["webhook"]})],
        polls: VecDeque::new(),
        poll_cursors: Vec::new(),
        streams: VecDeque::new(),
        stream_cursors: Vec::new(),
        budget: ByteBudget::new(1 << 20),
    };
    let cfg = base_config(None);
    let mut out = Vec::new();
    let err = run_stream(
        &mut transport,
        &cfg,
        fast_timings(),
        CancellationToken::new(),
        Some(&mut out),
    )
    .await
    .unwrap_err();
    let failure = err.downcast_ref::<Failure>().unwrap();
    assert_eq!(failure.code, 4);
    assert_eq!(failure.kind, "mcp_protocol");
    assert!(failure.message.contains("webhook"));
    assert!(transport.stream_cursors.is_empty());
    assert!(transport.poll_cursors.is_empty());
    assert!(out.is_empty());
}

#[tokio::test]
async fn auto_mode_selects_poll_or_push_when_combined_with_webhook() {
    let mut poll_transport = MockTransport {
        listed: vec![json!({"name": "pr.merged", "delivery": ["webhook", "poll"]})],
        polls: VecDeque::from([json!({
            "events": [{"eventId": "e1", "name": "pr.merged", "data": {}}],
            "cursor": "b:1",
            "hasMore": false,
            "nextPollMs": 100
        })]),
        poll_cursors: Vec::new(),
        streams: VecDeque::new(),
        stream_cursors: Vec::new(),
        budget: ByteBudget::new(1 << 20),
    };
    let mut cfg = base_config(None);
    cfg.once = true;
    let mut out = Vec::new();
    run_stream(
        &mut poll_transport,
        &cfg,
        fast_timings(),
        CancellationToken::new(),
        Some(&mut out),
    )
    .await
    .unwrap();
    assert_eq!(poll_transport.poll_cursors, [(None, None, Some(1))]);
    assert!(poll_transport.stream_cursors.is_empty());

    let mut push_transport = MockTransport {
        listed: vec![json!({"name": "pr.merged", "delivery": ["webhook", "push"]})],
        polls: VecDeque::new(),
        poll_cursors: Vec::new(),
        streams: VecDeque::from([VecDeque::from([
            MockStep::Yield(RawStreamEvent::Notification {
                method: "notifications/events/active".into(),
                params: Some(json!({"cursor": "b:1", "heartbeatMs": 50})),
            }),
            MockStep::Yield(RawStreamEvent::Notification {
                method: "notifications/events/event".into(),
                params: Some(
                    json!({"eventId": "e2", "name": "pr.merged", "data": {}, "cursor": "b:2"}),
                ),
            }),
        ])]),
        stream_cursors: Vec::new(),
        budget: ByteBudget::new(1 << 20),
    };
    let mut out = Vec::new();
    run_stream(
        &mut push_transport,
        &cfg,
        fast_timings(),
        CancellationToken::new(),
        Some(&mut out),
    )
    .await
    .unwrap();
    assert_eq!(push_transport.stream_cursors, [(None, None)]);
    assert!(push_transport.poll_cursors.is_empty());

    assert_eq!(
        select_auto_mode(&[json!({"name": "pr.merged", "delivery": []})], "pr.merged").unwrap(),
        StreamMode::Push
    );
    assert_eq!(
        select_auto_mode(
            &[json!({"name": "other", "delivery": ["webhook"]})],
            "pr.merged"
        )
        .unwrap(),
        StreamMode::Push
    );
}

#[test]
fn delivery_diagnostics_bound_the_whole_list_without_limiting_mode_selection() {
    let mut event = json!({"name":"test","delivery": ["webhook", "界".repeat(131072)]});
    let unsupported = |event: &Value| {
        let err = select_auto_mode(std::slice::from_ref(event), "test").unwrap_err();
        let failure = err.downcast_ref::<Failure>().unwrap();
        assert_eq!(failure.kind, "mcp_protocol");
        assert_eq!(failure.code, 4);
        assert!(failure.message.ends_with("…)"));
        assert!(failure.message.len() < 1152);
    };
    unsupported(&event);
    event["delivery"] = Value::Array(vec![json!("webhook"); 4096]);
    unsupported(&event);
    for (name, expected) in [("poll", StreamMode::Poll), ("push", StreamMode::Push)] {
        event["delivery"].as_array_mut().unwrap().push(json!(name));
        assert_eq!(
            select_auto_mode(std::slice::from_ref(&event), "test").unwrap(),
            expected
        );
    }
}

#[tokio::test(start_paused = true)]
async fn long_stream_diagnostics_keep_utf8_and_reconnect_from_the_committed_cursor() {
    let message = format!("ba\x1b{}", "界".repeat(131072));
    let params = json!({"cursor":"ignored", "error":{"code":-32024, "message":message}});
    let PushFrame::Warning(preview) = push_frame("notifications/events/error", &params).unwrap()
    else {
        panic!("expected a warning");
    };
    let prefix = &message[..message.floor_char_boundary(1024)];
    assert_eq!(preview, format!("{prefix}…"));
    let error = Failure::new(4, "mcp_transport", &message);
    assert_eq!(error_preview(&error), preview);

    let mut transport = MockTransport {
        streams: VecDeque::from([
            VecDeque::from([
                notification("active", json!({"cursor":"saved"})),
                notification("error", params.clone()),
                MockStep::Yield(RawStreamEvent::Error(error)),
            ]),
            VecDeque::from([notification("terminated", params)]),
        ]),
        ..Default::default()
    };
    let mut cfg = base_config(None);
    cfg.mode = StreamMode::Push;
    let mut out = Vec::new();
    let err = run_stream(
        &mut transport,
        &cfg,
        fast_timings(),
        CancellationToken::new(),
        Some(&mut out),
    )
    .await
    .unwrap_err();
    let failure = err.downcast_ref::<Failure>().unwrap();
    assert_eq!(
        failure.message,
        format!("event stream terminated (-32024): {preview}")
    );
    assert_eq!(failure.kind, "stream_terminated");
    assert_eq!(failure.code, 4);
    assert_eq!(
        transport.stream_cursors,
        [(None, None), (Some("saved".into()), None)]
    );
    assert!(out.is_empty());
    assert_eq!(transport.budget.used(), 0);
}

#[test]
fn stream_warning_escapes_terminal_hazards() {
    let payload = "bad\x1b]52;c=YWJj\x07\rbare\u{202e}spoof";
    for formatted in [
        format_stream_warning(&format!("callback failed ({payload}); retrying in 10ms")),
        format_stream_warning(&format!("poll failed ({payload}); retrying in 10ms")),
        format_stream_warning(&format!(
            "failed to open event stream ({payload}); reconnecting in 10ms"
        )),
        format_stream_warning(&format!("event stream error: {payload}")),
        format_stream_warning(&format!("stream error: {payload}; reconnecting in 10ms")),
    ] {
        assert!(formatted.starts_with("mcpcli: "), "{formatted}");
        assert!(!formatted.contains('\x1b'), "{formatted}");
        assert!(!formatted.contains('\x07'), "{formatted}");
        assert!(!formatted.contains('\r'), "{formatted}");
        assert!(!formatted.contains('\u{202e}'), "{formatted}");
        assert!(formatted.contains("\\u{1b}"), "{formatted}");
        assert!(formatted.contains("\\r"), "{formatted}");
        assert!(formatted.contains("\\u{202e}"), "{formatted}");
    }
}

#[tokio::test]
async fn cancelled_open_closes_the_ready_channel_without_pulling_a_frame() {
    let cancel = CancellationToken::new();
    let closed = CancellationToken::new();
    let mut transport = MockTransport::default();
    transport.streams.push_back(VecDeque::from([
        MockStep::CancelOnOpen(cancel.clone()),
        MockStep::ExpectClose(closed.clone()),
    ]));
    let mut cfg = base_config(None);
    cfg.mode = StreamMode::Push;
    let err = run_stream(
        &mut transport,
        &cfg,
        fast_timings(),
        cancel,
        Some(&mut Vec::new()),
    )
    .await
    .unwrap_err();
    assert_eq!(err.downcast_ref::<Failure>().unwrap().code, 130);
    assert!(closed.is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn operation_budget_rejects_results_at_or_after_expiry() {
    use futures_util::FutureExt;

    let cancel = CancellationToken::new();
    let budget = fast_timings().handshake_timeout;
    for elapsed in [budget, budget + Duration::from_millis(1)] {
        let error = wait_with_budget(budget, None, &cancel, async {
            let _ = tokio::time::advance(elapsed).now_or_never();
            Ok(())
        })
        .await
        .unwrap_err();
        assert_eq!(error.downcast_ref::<Failure>().unwrap().code, 5);
    }
}

#[tokio::test(start_paused = true)]
async fn expired_open_handshake_and_idle_waits_reconnect_from_the_last_valid_cursor() {
    let closed = CancellationToken::new();
    let timings = fast_timings();
    let cap = timings.handshake_timeout;
    let mut transport = MockTransport {
        streams: VecDeque::from([
            VecDeque::from([
                MockStep::AdvanceOnOpen(cap),
                MockStep::ExpectClose(closed.clone()),
            ]),
            VecDeque::from([
                MockStep::AdvanceOnOpen(cap / 2),
                notification("heartbeat", json!({"cursor":"before"})),
                MockStep::DelayThen(
                    cap / 2,
                    RawStreamEvent::Notification {
                        method: "notifications/events/active".into(),
                        params: Some(json!({"cursor":"late"})),
                    },
                ),
                notification("event", json!({"eventId":"late"})),
            ]),
            VecDeque::from([
                notification("active", json!({"cursor":"ready","heartbeatMs":10})),
                MockStep::DelayThen(
                    Duration::from_millis(30),
                    RawStreamEvent::Notification {
                        method: "notifications/events/event".into(),
                        params: Some(json!({"eventId":"idle"})),
                    },
                ),
            ]),
            VecDeque::from([
                notification("active", json!({"cursor":"ready"})),
                notification("event", json!({"eventId":"fresh"})),
            ]),
        ]),
        ..Default::default()
    };
    let mut config = base_config(None);
    config.mode = StreamMode::Push;
    config.once = true;
    config.deadline = None;
    let mut out = Vec::new();
    run_stream(
        &mut transport,
        &config,
        timings,
        CancellationToken::new(),
        Some(&mut out),
    )
    .await
    .unwrap();
    assert!(closed.is_cancelled());
    assert_eq!(out, b"{\"eventId\":\"fresh\"}\n");
    assert_eq!(
        transport.stream_cursors,
        [
            (None, None),
            (None, None),
            (Some("before".into()), None),
            (Some("ready".into()), None),
        ]
    );
    assert_eq!(transport.budget.used(), 0);
}

#[tokio::test(start_paused = true)]
async fn late_active_cannot_override_the_handshake_deadline() {
    let timings = fast_timings();
    let mut transport = MockTransport {
        streams: VecDeque::from([
            VecDeque::from([
                notification("heartbeat", json!({"cursor":"before"})),
                MockStep::DelayThen(
                    timings.handshake_timeout,
                    RawStreamEvent::Notification {
                        method: "notifications/events/active".into(),
                        params: Some(json!({"cursor": "late"})),
                    },
                ),
                notification("event", json!({"eventId": "late"})),
            ]),
            VecDeque::from([
                notification("active", json!({"cursor":"before"})),
                notification("event", json!({"eventId": "fresh"})),
            ]),
        ]),
        ..Default::default()
    };
    let mut config = base_config(None);
    config.mode = StreamMode::Push;
    config.once = true;
    config.deadline = None;
    let mut out = Vec::new();
    run_stream(
        &mut transport,
        &config,
        timings,
        CancellationToken::new(),
        Some(&mut out),
    )
    .await
    .unwrap();
    assert_eq!(out, b"{\"eventId\":\"fresh\"}\n");
    assert_eq!(
        transport.stream_cursors,
        [(None, None), (Some("before".into()), None)]
    );
    assert_eq!(transport.budget.used(), 0);
}
