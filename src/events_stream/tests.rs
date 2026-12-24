mod checkpoint;
mod delivery;
mod transport;

use super::*;
use serde_json::json;
use std::collections::VecDeque;

enum MockStep {
    Yield(RawStreamEvent),
    DelayThen(Duration, RawStreamEvent),
}

struct MockChannel {
    steps: VecDeque<MockStep>,
    budget: std::sync::Arc<ByteBudget>,
}

impl EventStreamChannel for MockChannel {
    fn next_item(&mut self) -> BoxFuture<'_, Result<Option<Leased<RawStreamEvent>>>> {
        Box::pin(async move {
            let event = match self.steps.pop_front() {
                Some(MockStep::Yield(ev)) => ev,
                Some(MockStep::DelayThen(d, ev)) => {
                    sleep(d).await;
                    ev
                }
                None => return Ok(None),
            };
            let bytes = match &event {
                RawStreamEvent::Notification { method, params } => {
                    method.len() + crate::json::serialized_len(params)?
                }
                RawStreamEvent::Error(error) => crate::json::serialized_len(error)?,
                RawStreamEvent::End => 0,
            };
            let lease = self
                .budget
                .try_acquire(bytes)
                .expect("test notification budget");
            Ok(Some(Leased::new(event, lease)))
        })
    }

    fn close(self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }
}

struct MockTransport {
    listed: Vec<Value>,
    polls: VecDeque<Value>,
    poll_cursors: Vec<(Option<String>, Option<u64>)>,
    streams: VecDeque<VecDeque<MockStep>>,
    stream_cursors: Vec<(Option<String>, Option<u64>)>,
    budget: std::sync::Arc<ByteBudget>,
}

impl EventTransport for MockTransport {
    fn list_events(&mut self, _budget: Duration) -> BoxFuture<'_, Result<Leased<Vec<Value>>>> {
        let lease = self
            .budget
            .try_acquire(crate::json::serialized_len(&self.listed).unwrap())
            .unwrap();
        let listed = self.listed.clone();
        Box::pin(async move { Ok(Leased::new(listed, lease)) })
    }

    fn poll_events(
        &mut self,
        params: Leased<PollEventsParams>,
        _budget: Duration,
    ) -> BoxFuture<'_, Result<Leased<Value>>> {
        let (params, _params_lease) = params.into_parts();
        self.poll_cursors.push((params.cursor, params.max_age_ms));
        let next = self
            .polls
            .pop_front()
            .unwrap_or_else(|| json!({"events": [], "hasMore": false, "nextPollMs": 1000}));
        let lease = self
            .budget
            .try_acquire(crate::json::serialized_len(&next).unwrap())
            .unwrap();
        Box::pin(async move { Ok(Leased::new(next, lease)) })
    }

    fn open_stream(
        &mut self,
        params: Leased<StreamEventsParams>,
        _budget: Duration,
    ) -> BoxFuture<'_, Result<Box<dyn EventStreamChannel>>> {
        let (params, _params_lease) = params.into_parts();
        self.stream_cursors.push((params.cursor, params.max_age_ms));
        let steps = self.streams.pop_front().unwrap_or_default();
        let budget = self.budget.clone();
        Box::pin(async move {
            Ok(Box::new(MockChannel { steps, budget }) as Box<dyn EventStreamChannel>)
        })
    }
}

fn base_config(cursor_file: Option<CursorStore>) -> StreamConfig {
    StreamConfig {
        server: "srv".into(),
        event: "pr.merged".into(),
        arguments: None,
        mode: StreamMode::Auto,
        initial_cursor: None,
        cursor_file,
        max_age_ms: None,
        heartbeat_ms: Some(50),
        once: false,
        deadline: Some(Instant::now() + Duration::from_secs(5)),
        callback_argv: None,
        exec_mode: ExecMode::Oneshot,
        exec_timeout: Duration::from_secs(5),
    }
}

fn fast_timings() -> StreamTimings {
    StreamTimings {
        handshake_timeout: Duration::from_millis(80),
        min_poll_interval: Duration::from_millis(20),
        initial_backoff: Duration::from_millis(10),
        max_backoff: Duration::from_millis(40),
    }
}
