use super::*;

#[cfg(unix)]
#[tokio::test]
async fn callback_retries_on_failure_and_only_advances_cursor_after_confirmation() {
    let dir = tempfile::tempdir().unwrap();
    let store = CursorStore::new(dir.path().join("cb.cursor"));
    let flag = dir.path().join("failed_once");
    // Fail on first attempt, succeed on second attempt.
    let script = format!(
        "cat >/dev/null; if [ ! -f '{f}' ]; then touch '{f}'; exit 1; fi; exit 0",
        f = flag.display()
    );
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
                method: "notifications/events/event".into(),
                params: Some(
                    json!({"eventId": "e2", "name": "pr.merged", "data": {}, "cursor": "b:2"}),
                ),
            }),
        ])]),
        stream_cursors: Vec::new(),
        budget: ByteBudget::new(1 << 20),
    };

    let mut cfg = base_config(Some(store.clone()));
    cfg.once = true;
    cfg.callback_argv = Some(vec![crate::platform::TEST_SH.into(), "-c".into(), script]);
    run_stream(
        &mut transport,
        &cfg,
        fast_timings(),
        CancellationToken::new(),
        None,
    )
    .await
    .unwrap();

    assert!(flag.exists());
    assert_eq!(store.read().unwrap().as_deref(), Some("b:2"));
}

#[tokio::test]
async fn total_deadline_cancels_both_callback_modes_without_committing_cursor() {
    let python = std::env::var("MCPCLI_TEST_PYTHON")
        .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into());
    for mode in [ExecMode::Oneshot, ExecMode::Stream] {
        let dir = tempfile::tempdir().unwrap();
        let store = CursorStore::new(dir.path().join("callback.cursor"));
        store.write("before").unwrap();
        let mut transport = MockTransport {
            listed: vec![],
            polls: VecDeque::from([
                json!({"events": [{"eventId": "e1", "name": "pr.merged", "data": {}}], "cursor": "after", "hasMore": false}),
            ]),
            poll_cursors: vec![],
            streams: VecDeque::new(),
            stream_cursors: vec![],
            budget: ByteBudget::new(1 << 20),
        };
        let mut cfg = base_config(Some(store.clone()));
        cfg.mode = StreamMode::Poll;
        cfg.once = true;
        cfg.deadline = Some(Instant::now() + Duration::from_millis(100));
        cfg.exec_mode = mode;
        cfg.exec_timeout = Duration::from_secs(5);
        cfg.callback_argv = Some(vec![python.clone(), "-c".into(), "import sys,time; sys.stdin.readline(); time.sleep(.3); print('{\"ok\":true}', flush=True)".into()]);
        let error = run_stream(
            &mut transport,
            &cfg,
            fast_timings(),
            CancellationToken::new(),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<Failure>().unwrap().kind,
            "timeout",
            "mode={mode:?}"
        );
        assert_eq!(store.read().unwrap().as_deref(), Some("before"));
    }
}
#[tokio::test]
async fn event_payload_lease_survives_callback_wait_for_push_and_poll() {
    let python = std::env::var("MCPCLI_TEST_PYTHON")
        .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into());
    for mode in [StreamMode::Push, StreamMode::Poll] {
        for exec_mode in [ExecMode::Oneshot, ExecMode::Stream] {
            let dir = tempfile::tempdir().unwrap();
            let ready = dir.path().join("ready");
            let release = dir.path().join("release");
            let budget = ByteBudget::new(64 * 1024);
            let data = "normal event payload".repeat(400);
            let event = json!({"eventId":"e1","name":"pr.merged","data":data,"cursor":"after"});
            let mut transport = MockTransport {
                listed: vec![],
                polls: VecDeque::from([
                    json!({"events":[event.clone()],"cursor":"after","hasMore":false}),
                ]),
                poll_cursors: vec![],
                streams: VecDeque::from([VecDeque::from([
                    MockStep::Yield(RawStreamEvent::Notification {
                        method: "notifications/events/active".into(),
                        params: Some(json!({"cursor":"before","heartbeatMs":1000})),
                    }),
                    MockStep::Yield(RawStreamEvent::Notification {
                        method: "notifications/events/event".into(),
                        params: Some(event),
                    }),
                ])]),
                stream_cursors: vec![],
                budget: budget.clone(),
            };
            let mut cfg = base_config(None);
            cfg.mode = mode;
            cfg.once = true;
            cfg.deadline = Some(Instant::now() + Duration::from_secs(10));
            cfg.exec_timeout = Duration::from_secs(10);
            cfg.exec_mode = exec_mode;
            cfg.callback_argv = Some(vec![python.clone(), "-c".into(),
                    "import pathlib,sys,time\nsys.stdin.readline()\npathlib.Path(sys.argv[1]).write_text('ready')\nwhile not pathlib.Path(sys.argv[2]).exists(): time.sleep(.01)\nprint('{\"ok\":true}',flush=True)".into(),
                    ready.to_string_lossy().into_owned(), release.to_string_lossy().into_owned()]);
            let run = run_stream(
                &mut transport,
                &cfg,
                fast_timings(),
                CancellationToken::new(),
                None,
            );
            tokio::pin!(run);
            tokio::select! {
                result = &mut run => panic!("callback returned before release: {result:?}"),
                observed = timeout(Duration::from_secs(5), async {
                    while !ready.exists() { sleep(Duration::from_millis(10)).await; }
                }) => observed.expect("callback must receive the event"),
            }
            assert!(
                budget.used() >= data.len(),
                "event lost its lease while callback waited: {mode:?}/{exec_mode:?}"
            );
            std::fs::write(&release, "continue").unwrap();
            run.await.unwrap();
            assert_eq!(budget.used(), 0, "payload lease remained after delivery");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn ready_results_are_rechecked_before_confirmation() {
    use futures_util::FutureExt;

    let cancel = CancellationToken::new();
    let error = wait_for_command(None, &cancel, async {
        cancel.cancel();
    })
    .await
    .unwrap_err();
    assert_eq!(error.downcast_ref::<Failure>().unwrap().code, 130);

    let cancel = CancellationToken::new();
    let delay = Duration::from_millis(20);
    let deadline = Instant::now() + delay;
    let mut completed_at = None;
    let error = wait_for_command(Some(deadline), &cancel, async {
        // Advance the clock in this poll. Yielding would let the timeout branch win.
        let _ = tokio::time::advance(delay).now_or_never();
        completed_at = Some(Instant::now());
    })
    .await
    .unwrap_err();
    assert_eq!(completed_at, Some(deadline));
    assert_eq!(error.downcast_ref::<Failure>().unwrap().code, 5);
}

#[tokio::test]
async fn blocking_output_retains_lease_until_writer_finishes_after_cancellation() {
    let budget = ByteBudget::new(1024);
    let line = "{\"data\":\"ordinary event\"}\n".to_owned();
    let bytes = line.capacity();
    let line = Leased::new(line, budget.try_acquire(bytes).unwrap());
    let cancel = CancellationToken::new();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let writing = write_blocking(line, None, &cancel, move |line| {
        assert!(line.ends_with('\n'));
        let _ = started_tx.send(());
        let _ = release_rx.recv();
        Ok(())
    });
    tokio::pin!(writing);
    tokio::select! {
        result = &mut writing => panic!("write finished before release: {result:?}"),
        result = started_rx => result.unwrap(),
    }
    cancel.cancel();
    let error = writing.await.unwrap_err();
    assert_eq!(error.downcast_ref::<Failure>().unwrap().code, 130);
    assert_eq!(
        budget.used(),
        bytes,
        "cancelled waiter dropped the writer's lease"
    );
    release_tx.send(()).unwrap();
    timeout(Duration::from_secs(2), async {
        while budget.used() != 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("finished writer must release its lease");
}

#[tokio::test]
async fn asynchronous_output_backpressure_does_not_commit_cursor() {
    let dir = tempfile::tempdir().unwrap();
    let store = CursorStore::new(dir.path().join("cursor"));
    store.write("before").unwrap();
    let mut transport = MockTransport {
        listed: vec![],
        polls: VecDeque::from([json!({
            "events": [{"eventId": "one", "name": "pr.merged", "data": "normal".repeat(100)}],
            "cursor": "after", "hasMore": false
        })]),
        poll_cursors: vec![],
        streams: VecDeque::new(),
        stream_cursors: vec![],
        budget: ByteBudget::new(1 << 20),
    };
    let mut cfg = base_config(Some(store.clone()));
    cfg.mode = StreamMode::Poll;
    cfg.once = true;
    cfg.deadline = Some(Instant::now() + Duration::from_millis(40));
    let (mut output, _reader) = tokio::io::duplex(8);
    let error = run_stream(
        &mut transport,
        &cfg,
        fast_timings(),
        CancellationToken::new(),
        Some(&mut output),
    )
    .await
    .unwrap_err();
    assert_eq!(error.downcast_ref::<Failure>().unwrap().code, 5);
    assert_eq!(store.read().unwrap().as_deref(), Some("before"));
}

#[tokio::test]
async fn confirmed_callback_success_survives_bounded_eof_cleanup() {
    let python = std::env::var("MCPCLI_TEST_PYTHON")
        .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into());
    for mode in [StreamMode::Poll, StreamMode::Push] {
        let dir = tempfile::tempdir().unwrap();
        let store = CursorStore::new(dir.path().join("cursor"));
        store.write("before").unwrap();
        let event = json!({"eventId": "one", "name": "pr.merged", "data": {}, "cursor": "after"});
        let mut transport = MockTransport {
            listed: vec![],
            polls: VecDeque::from([json!({
                "events": [event.clone()], "cursor": "after", "hasMore": false
            })]),
            poll_cursors: vec![],
            streams: VecDeque::from([VecDeque::from([
                MockStep::Yield(RawStreamEvent::Notification {
                    method: "notifications/events/active".into(),
                    params: Some(json!({"cursor": "before", "heartbeatMs": 1000})),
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
        cfg.exec_mode = ExecMode::Stream;
        cfg.callback_argv = Some(vec![
            python.clone(),
            "-c".into(),
            r#"import pathlib, sys, time
root = pathlib.Path(sys.argv[1])
sys.stdin.readline()
print('{"ok":true}', flush=True)
sys.stdin.read()
(root / "eof").touch()
while root.exists() and not (root / "release").exists():
    time.sleep(.01)"#
                .into(),
            dir.path().to_str().unwrap().into(),
        ]);

        // A blocking waiter prevents Tokio from auto-advancing during real child I/O.
        // Its wall-clock guard also bounds a missing ACK or EOF when time is paused.
        let eof = dir.path().join("eof");
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        tokio::time::pause();
        let wait_for_eof = tokio::task::spawn_blocking(move || {
            let start = std::time::Instant::now();
            while !eof.try_exists().unwrap() {
                assert!(
                    start.elapsed() < Duration::from_secs(15),
                    "callback did not see EOF"
                );
                if let Err(std::sync::mpsc::RecvTimeoutError::Disconnected) =
                    stopped.recv_timeout(Duration::from_millis(10))
                {
                    return;
                }
            }
        });
        cfg.deadline = Some(Instant::now() + Duration::from_secs(1));
        let run = run_stream(
            &mut transport,
            &cfg,
            fast_timings(),
            CancellationToken::new(),
            None,
        );
        tokio::pin!(run);
        tokio::select! {
            result = &mut run => panic!("stream returned before EOF cleanup: {result:?}"),
            ready = wait_for_eof => ready.unwrap(),
        }
        drop(stop);
        assert!(Instant::now() < cfg.deadline.unwrap());
        assert_eq!(store.read().unwrap().as_deref(), Some("after"));

        // Cross the command deadline inside the worker's two-second shutdown grace.
        tokio::time::advance(Duration::from_millis(1200)).await;
        tokio::time::resume();
        std::fs::write(dir.path().join("release"), "").unwrap();
        run.await.unwrap();
        assert!(
            Instant::now() >= cfg.deadline.unwrap(),
            "cleanup must cross the business deadline"
        );
        assert_eq!(store.read().unwrap().as_deref(), Some("after"));
    }
}

#[test]
fn exhausted_line_budget_releases_the_serialization_buffer() {
    let budget = ByteBudget::new(4);
    let err = crate::events_stream::delivery::encode_line(&Value::Null, &budget).unwrap_err();
    assert_eq!(
        err.downcast_ref::<Failure>().unwrap().kind,
        "memory_limit_exceeded"
    );
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn broken_stdout_in_the_second_line_keeps_the_previous_checkpoint() {
    use tokio::io::AsyncReadExt;
    let dir = tempfile::tempdir().unwrap();
    let store = CursorStore::new(dir.path().join("cursor"));
    store.write("old").unwrap();
    let mut cfg = base_config(Some(store.clone()));
    cfg.mode = StreamMode::Poll;
    let mut transport = MockTransport::default();
    transport
        .polls
        .push_back(json!({"events":[1,234],"cursor":"new"}));
    let (mut write, mut read) = tokio::io::duplex(1);
    let run = run_stream(
        &mut transport,
        &cfg,
        fast_timings(),
        CancellationToken::new(),
        Some(&mut write),
    );
    let read_first = async move {
        let mut prefix = [0; 3];
        read.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, b"1\n2");
    };
    let (result, ()) = tokio::join!(run, read_first);
    assert_eq!(
        result
            .unwrap_err()
            .downcast_ref::<std::io::Error>()
            .unwrap()
            .kind(),
        std::io::ErrorKind::BrokenPipe
    );
    assert_eq!(store.read().unwrap().as_deref(), Some("old"));
    assert_eq!(transport.poll_cursors.len(), 1);
    assert_eq!(transport.budget.used(), 0);
}

#[cfg(unix)]
#[tokio::test]
async fn positive_ack_with_unread_input_requires_a_finished_write_before_checkpoint() {
    for hold_open in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let store = CursorStore::new(dir.path().join("cursor"));
        store.write("start").unwrap();
        let attempts = dir.path().join("attempts");
        let mut cfg = base_config(Some(store.clone()));
        cfg.mode = StreamMode::Push;
        cfg.once = true;
        cfg.exec_mode = ExecMode::Stream;
        cfg.callback_argv = Some(vec![
            crate::platform::TEST_SH.into(),
            "-c".into(),
            r#"printf '{"ok":true,"cursor":"untrusted"}\n'
printf 'ack\n' >> "$1"
if [ "$2" = wait ]; then exec sleep 60; fi
"#
            .into(),
            "callback".into(),
            attempts.to_string_lossy().into_owned(),
            if hold_open { "wait" } else { "exit" }.into(),
        ]);
        if hold_open {
            // The command deadline expires before the attempt can time out and retry.
            cfg.deadline = Some(Instant::now() + Duration::from_millis(1500));
        }
        let mut transport = MockTransport::default();
        let closed = CancellationToken::new();
        transport.streams.push_back(VecDeque::from([
            notification(
                "event",
                json!({"cursor":"upstream","data":"x".repeat(256*1024)}),
            ),
            MockStep::ExpectClose(closed.clone()),
        ]));
        let run = run_stream(
            &mut transport,
            &cfg,
            fast_timings(),
            CancellationToken::new(),
            None,
        )
        .await;
        let expected = if hold_open {
            assert_eq!(run.unwrap_err().downcast_ref::<Failure>().unwrap().code, 5);
            "start"
        } else {
            run.unwrap();
            assert!(Instant::now() < cfg.deadline.unwrap());
            "upstream"
        };
        assert!(closed.is_cancelled());
        assert_eq!(std::fs::read(attempts).unwrap(), b"ack\n");
        assert_eq!(store.read().unwrap().as_deref(), Some(expected));
        assert_eq!(transport.budget.used(), 0);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn rejected_line_is_retried_before_the_next_payload_and_ack_cursor_is_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let store = CursorStore::new(dir.path().join("cursor"));
    store.write("start").unwrap();
    let attempts = dir.path().join("attempts");
    let mut cfg = base_config(Some(store.clone()));
    cfg.mode = StreamMode::Poll;
    cfg.exec_mode = ExecMode::Stream;
    cfg.callback_argv = Some(vec![
        crate::platform::TEST_SH.into(),
        "-c".into(),
        r#"while IFS= read -r line; do
    if [ ! -s "$1" ]; then
        printf '%s\n' "$line" >> "$1"
        printf '{"ok":false}\n'
        exit 0
    fi
    printf '%s\n' "$line" >> "$1"
    printf '{"ok":true,"cursor":"untrusted"}\n'
done"#
            .into(),
        "callback".into(),
        attempts.to_string_lossy().into_owned(),
    ]);
    let mut transport = MockTransport::default();
    let first = json!({"cursor":"a","n":1});
    let second = json!({"cursor":"b","n":2});
    transport.polls.extend([
        json!({"events":[first,second],"cursor":"batch","hasMore":true}),
        json!({"cursor":"bad"}),
    ]);
    let err = run_stream(
        &mut transport,
        &cfg,
        fast_timings(),
        CancellationToken::new(),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(err.downcast_ref::<Failure>().unwrap().kind, "mcp_protocol");
    assert_eq!(
        std::fs::read_to_string(attempts).unwrap(),
        format!("{first}\n{first}\n{second}\n")
    );
    assert_eq!(store.read().unwrap().as_deref(), Some("batch"));
    assert_eq!(
        transport.poll_cursors,
        [
            (Some("start".into()), None, None),
            (Some("batch".into()), None, None)
        ]
    );
    assert_eq!(transport.budget.used(), 0);
}
