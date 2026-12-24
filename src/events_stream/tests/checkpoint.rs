use super::*;

#[tokio::test]
async fn auto_mode_downgrades_to_poll_handles_has_more_and_advances_cursor() {
    let dir = tempfile::tempdir().unwrap();
    let store = CursorStore::new(dir.path().join("poll.cursor"));
    let mut transport = MockTransport {
        listed: vec![json!({"name": "pr.merged", "delivery": ["poll"]})],
        polls: VecDeque::from([
            json!({
                "events": [],
                "cursor": "b:1",
                "truncated": false,
                "hasMore": true,
                "nextPollMs": 5000
            }),
            json!({
                "events": [{"eventId": "e1", "name": "pr.merged", "data": {"n": 1}}],
                "cursor": "b:2",
                "truncated": true,
                "hasMore": false,
                "nextPollMs": 100
            }),
        ]),
        poll_cursors: Vec::new(),
        streams: VecDeque::new(),
        stream_cursors: Vec::new(),
        budget: ByteBudget::new(1 << 20),
    };
    let mut cfg = base_config(Some(store.clone()));
    cfg.once = true;
    cfg.max_age_ms = Some(60000);
    let mut out = Vec::new();
    run_stream(
        &mut transport,
        &cfg,
        fast_timings(),
        CancellationToken::new(),
        Some(&mut out),
    )
    .await
    .unwrap();

    assert_eq!(
        transport.poll_cursors,
        [
            (None, Some(60000), Some(1)),
            (Some("b:1".into()), None, Some(1))
        ]
    );
    assert_eq!(store.read().unwrap().as_deref(), Some("b:2"));
    let rendered = String::from_utf8(out).unwrap();
    let line: Value = serde_json::from_str(rendered.trim()).unwrap();
    assert_eq!(line["eventId"], "e1");
    assert!(!line.as_object().unwrap().contains_key("truncated"));
}

#[tokio::test]
async fn push_detects_dead_stream_advances_heartbeat_cursor_and_passes_midstream_truncation() {
    let dir = tempfile::tempdir().unwrap();
    let store = CursorStore::new(dir.path().join("push.cursor"));
    let mut transport = MockTransport {
        listed: vec![json!({"name": "pr.merged", "delivery": ["push", "poll"]})],
        polls: VecDeque::new(),
        poll_cursors: Vec::new(),
        streams: VecDeque::from([
            // Stream 1: active -> heartbeat advances cursor -> stalls > 3x heartbeatMs (dead stream)
            VecDeque::from([
                MockStep::Yield(RawStreamEvent::Notification {
                    method: "notifications/events/active".into(),
                    params: Some(json!({"cursor": "b:10", "truncated": false, "heartbeatMs": 20})),
                }),
                MockStep::Yield(RawStreamEvent::Notification {
                    method: "notifications/events/heartbeat".into(),
                    params: Some(json!({"cursor": "b:11"})),
                }),
                MockStep::DelayThen(Duration::from_millis(200), RawStreamEvent::End),
            ]),
            // Stream 2: reconnects with cursor b:11 -> active -> second active(truncated:true) -> event
            VecDeque::from([
                MockStep::Yield(RawStreamEvent::Notification {
                    method: "notifications/events/active".into(),
                    params: Some(json!({"cursor": "b:11", "truncated": false, "heartbeatMs": 50})),
                }),
                MockStep::Yield(RawStreamEvent::Notification {
                    method: "notifications/events/active".into(),
                    params: Some(json!({"cursor": "b:15", "truncated": true, "heartbeatMs": 50})),
                }),
                MockStep::Yield(RawStreamEvent::Notification {
                    method: "notifications/events/event".into(),
                    params: Some(
                        json!({"eventId": "e16", "name": "pr.merged", "data": {}, "cursor": "b:16"}),
                    ),
                }),
            ]),
        ]),
        stream_cursors: Vec::new(),
        budget: ByteBudget::new(1 << 20),
    };

    let mut cfg = base_config(Some(store.clone()));
    cfg.once = true;
    cfg.max_age_ms = Some(60000);
    let mut out = Vec::new();
    run_stream(
        &mut transport,
        &cfg,
        fast_timings(),
        CancellationToken::new(),
        Some(&mut out),
    )
    .await
    .unwrap();

    assert_eq!(
        transport.stream_cursors,
        [(None, Some(60000)), (Some("b:11".into()), None)]
    );
    assert_eq!(store.read().unwrap().as_deref(), Some("b:16"));
    let line: Value = serde_json::from_str(std::str::from_utf8(&out).unwrap().trim()).unwrap();
    assert_eq!(line["eventId"], "e16");
    assert!(!line.as_object().unwrap().contains_key("truncated"));
}

#[tokio::test]
async fn delivered_cursor_preserves_empty_tokens_and_clears_null_or_omitted_tokens() {
    for mode in [StreamMode::Poll, StreamMode::Push] {
        for cursor in [
            Some(json!("")),
            Some(json!(" \t ")),
            Some(Value::Null),
            Some(json!(42)),
            None,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let store = CursorStore::new(dir.path().join("cursor"));
            store.write("old").unwrap();
            let expected = cursor.as_ref().and_then(Value::as_str).map(str::to_owned);
            let mut event = json!({"eventId": "e1", "name": "pr.merged", "data": {}});
            let mut polled = json!({"events": [event.clone()], "hasMore": false});
            if let Some(cursor) = cursor {
                event["cursor"] = cursor.clone();
                polled["cursor"] = cursor;
            }
            let mut transport = MockTransport {
                listed: vec![],
                polls: VecDeque::from([polled]),
                poll_cursors: vec![],
                streams: VecDeque::from([VecDeque::from([
                    MockStep::Yield(RawStreamEvent::Notification {
                        method: "notifications/events/active".into(),
                        params: Some(json!({"cursor": "old", "heartbeatMs": 1000})),
                    }),
                    MockStep::Yield(RawStreamEvent::Notification {
                        method: "notifications/events/event".into(),
                        params: Some(event),
                    }),
                ])]),
                stream_cursors: vec![],
                budget: ByteBudget::new(1 << 20),
            };
            let mut cfg = base_config(Some(store.clone()));
            cfg.mode = mode;
            cfg.once = true;
            let mut out = Vec::new();
            run_stream(
                &mut transport,
                &cfg,
                fast_timings(),
                CancellationToken::new(),
                Some(&mut out),
            )
            .await
            .unwrap();
            assert_eq!(store.read().unwrap(), expected, "mode={mode:?}");
        }
    }
}

#[tokio::test]
async fn malformed_poll_preserves_the_last_eligible_cursor_and_releases_the_response() {
    for response in [
        json!(null),
        json!([]),
        json!({"cursor":"new"}),
        json!({"events":null,"cursor":"new"}),
        json!({"events":{},"cursor":"new"}),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = CursorStore::new(dir.path().join("cursor"));
        store.write("old").unwrap();
        let mut cfg = base_config(Some(store.clone()));
        cfg.once = true;
        let mut transport = MockTransport::default();
        transport
            .listed
            .push(json!({"name":"pr.merged","delivery":["poll"]}));
        transport.polls.extend([
            json!({"events":[],"cursor":" kept ","hasMore":true}),
            response,
            json!({"events":[{"eventId":"later"}],"cursor":"end"}),
        ]);
        let mut out = Vec::new();
        let error = run_stream(
            &mut transport,
            &cfg,
            fast_timings(),
            CancellationToken::new(),
            Some(&mut out),
        )
        .await
        .unwrap_err();
        let failure = error.downcast_ref::<Failure>().unwrap();
        assert_eq!((failure.code, failure.kind.as_str()), (4, "mcp_protocol"));
        assert!(failure.rpc_error.is_none());
        assert!(out.is_empty());
        assert_eq!(std::fs::read(store.path()).unwrap(), b" kept ");
        assert_eq!(transport.poll_cursors.len(), 2);
        assert_eq!(transport.budget.used(), 0);
        run_stream(
            &mut transport,
            &cfg,
            fast_timings(),
            CancellationToken::new(),
            Some(&mut out),
        )
        .await
        .unwrap();
        assert_eq!(transport.poll_cursors[2].0.as_deref(), Some(" kept "));
        assert_eq!(out, b"{\"eventId\":\"later\"}\n");
        assert_eq!(store.read().unwrap().as_deref(), Some("end"));
    }
}

#[tokio::test]
async fn once_discards_the_tail_without_publishing_its_cursor() {
    let dir = tempfile::tempdir().unwrap();
    let store = CursorStore::new(dir.path().join("cursor"));
    store.write("start").unwrap();
    let mut cfg = base_config(Some(store.clone()));
    cfg.mode = StreamMode::Poll;
    cfg.once = true;
    let mut transport = MockTransport::default();
    let first = json!({"eventId":"one","cursor":"occurrence"});
    transport.polls.extend([
        json!({"events":[first,{"eventId":"two"}],"cursor":"tail"}),
        json!({"events":[first],"cursor":"batch"}),
    ]);
    for expected in ["start", "batch"] {
        let mut out = Vec::new();
        run_stream(
            &mut transport,
            &cfg,
            fast_timings(),
            CancellationToken::new(),
            Some(&mut out),
        )
        .await
        .unwrap();
        assert_eq!(out, format!("{first}\n").into_bytes());
        assert_eq!(store.read().unwrap().as_deref(), Some(expected));
        assert_eq!(transport.budget.used(), 0);
    }
    assert_eq!(
        transport.poll_cursors,
        vec![(Some("start".into()), None, Some(1)); 2]
    );
}

#[tokio::test]
async fn push_control_frames_commit_in_order_and_skip_unknown_error_and_terminated_cursors() {
    let dir = tempfile::tempdir().unwrap();
    let store = CursorStore::new(dir.path().join("cursor"));
    store.write("start").unwrap();
    let mut cfg = base_config(Some(store.clone()));
    cfg.mode = StreamMode::Push;
    cfg.once = true;
    let mut transport = MockTransport::default();
    let closed = CancellationToken::new();
    transport.streams.push_back(VecDeque::from([
        notification("active", json!({"cursor":"first"})),
        notification("heartbeat", json!({"cursor":"next"})),
        notification("error", json!({"cursor":"wrong"})),
        notification("unknown", json!({"cursor":"wrong"})),
        notification("terminated", json!({"cursor":"wrong"})),
        MockStep::ExpectClose(closed.clone()),
    ]));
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
    assert_eq!(
        err.downcast_ref::<Failure>().unwrap().kind,
        "stream_terminated"
    );
    assert!(out.is_empty());
    assert_eq!(store.read().unwrap().as_deref(), Some("next"));
    assert!(closed.is_cancelled());
}

#[tokio::test]
async fn failed_checkpoint_closes_push_after_one_delivery_and_restart_reads_the_old_file() {
    let dir = tempfile::tempdir().unwrap();
    let store = CursorStore::new(dir.path().join("cursor"));
    store.write("old").unwrap();
    let mut cfg = base_config(Some(store.clone()));
    cfg.mode = StreamMode::Push;
    cfg.once = true;
    let mut transport = MockTransport::default();
    let closed = CancellationToken::new();
    let event = json!({"cursor":"x".repeat(65537)});
    transport.streams.extend([
        VecDeque::from([
            notification("event", event.clone()),
            MockStep::ExpectClose(closed.clone()),
        ]),
        VecDeque::from([notification("event", json!({"cursor":"after"}))]),
    ]);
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
    assert_eq!(
        err.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(out, format!("{event}\n").into_bytes());
    assert!(closed.is_cancelled());
    assert_eq!(store.read().unwrap().as_deref(), Some("old"));
    run_stream(
        &mut transport,
        &cfg,
        fast_timings(),
        CancellationToken::new(),
        Some(&mut Vec::new()),
    )
    .await
    .unwrap();
    assert_eq!(
        transport.stream_cursors,
        vec![(Some("old".into()), None); 2]
    );
    assert_eq!(store.read().unwrap().as_deref(), Some("after"));
}

#[tokio::test(start_paused = true)]
async fn checkpoint_rechecks_before_mutation_and_accepts_an_absent_candidate() {
    let mut cfg = base_config(None);
    cfg.initial_cursor = Some("explicit".into());
    let budget = ByteBudget::new(128);
    let mut current = initial_cursor(&cfg, &budget).unwrap();
    let empty = SourceUnit {
        payloads: &[],
        cursor: None,
    };
    let cancel = CancellationToken::new();
    cancel.cancel();
    let err = persist_cursor(&cfg, &mut current, &empty, 0, &cancel, &budget).unwrap_err();
    assert_eq!(err.downcast_ref::<Failure>().unwrap().code, 130);
    assert_eq!(current.as_deref(), Some("explicit"));
    let live = CancellationToken::new();
    cfg.deadline = Some(Instant::now());
    let err = persist_cursor(&cfg, &mut current, &empty, 0, &live, &budget).unwrap_err();
    assert_eq!(err.downcast_ref::<Failure>().unwrap().code, 5);
    assert_eq!(current.as_deref(), Some("explicit"));
    cfg.deadline = None;
    persist_cursor(&cfg, &mut current, &empty, 0, &live, &budget).unwrap();
    assert!(current.is_none());
    assert_eq!(budget.used(), 0);
}

#[test]
fn a_retained_cursor_is_charged_before_either_copy_changes() {
    let dir = tempfile::tempdir().unwrap();
    let store = CursorStore::new(dir.path().join("cursor"));
    store.write("old").unwrap();
    let mut cfg = base_config(Some(store.clone()));
    cfg.initial_cursor = Some("old".into());
    let budget = ByteBudget::new(7);
    let mut current = initial_cursor(&cfg, &budget).unwrap();
    let cancel = CancellationToken::new();
    // The file format error takes precedence over the smaller live-memory budget.
    let too_long = "x".repeat(65_537);
    let mut unit = SourceUnit {
        payloads: &[],
        cursor: Some(&too_long),
    };
    let error = persist_cursor(&cfg, &mut current, &unit, 0, &cancel, &budget).unwrap_err();
    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::InvalidInput
    );
    unit.cursor = Some("large");
    let error = persist_cursor(&cfg, &mut current, &unit, 0, &cancel, &budget).unwrap_err();
    assert_eq!(
        error.downcast_ref::<Failure>().unwrap().kind,
        "memory_limit_exceeded"
    );
    assert_eq!(current.as_deref(), Some("old"));
    assert_eq!(store.read().unwrap().as_deref(), Some("old"));
    assert_eq!(budget.used(), 3);
    unit.cursor = Some("next");
    persist_cursor(&cfg, &mut current, &unit, 0, &cancel, &budget).unwrap();
    assert_eq!(store.read().unwrap().as_deref(), Some("next"));
    assert_eq!(budget.used(), 4);
    // Equal values need no room for a second copy.
    persist_cursor(&cfg, &mut current, &unit, 0, &cancel, &budget).unwrap();
    cfg.cursor_file = None;
    let response = json!({"events":[], "cursor": "mem"});
    let batch = poll_batch(&response).unwrap();
    persist_cursor(&cfg, &mut current, &batch.unit, 0, &cancel, &budget).unwrap();
    drop(response);
    assert_eq!(current.as_deref(), Some("mem"));
    assert_eq!(budget.used(), 3);
    drop(current);
    assert_eq!(budget.used(), 0);
}
