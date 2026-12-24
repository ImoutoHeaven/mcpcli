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
        [(None, Some(60000)), (Some("b:1".into()), None)]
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
        for cursor in [Some(json!("")), Some(Value::Null), None] {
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
