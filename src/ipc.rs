use crate::budget::{ByteBudget, ByteLease};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::{Instant, timeout},
};

pub const PROTOCOL: u32 = 7;
pub const REQUEST_LIMIT: usize = 4 << 20;
pub const RESPONSE_LIMIT: usize = 512 << 20;
pub const ARGUMENT_LIMIT: usize = 1 << 20;
pub const TRANSFER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

const WRITE_CHUNK: usize = 64 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub protocol: u32,
    pub namespace: String,
    pub build: String,
    pub digest: String,
    pub timeout_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_timeout_ms: Option<u64>,
    pub deadline_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_deadline_ms: Option<u64>,
    pub operation: Operation,
}

impl Request {
    pub fn admission_deadline_ms(&self) -> u64 {
        let hard_extension = if self.operation.uses_dual_clock() {
            self.max_timeout_ms
                .map_or(0, |hard| hard.saturating_sub(self.timeout_ms))
        } else {
            0
        };
        self.deadline_ms.saturating_sub(hard_extension)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Status,
    Stop,
    Reload {
        #[serde(default)]
        force: bool,
    },
    Server {
        server: String,
    },
    Tools {
        server: String,
        #[serde(default)]
        refresh: bool,
    },
    Call {
        server: String,
        tool: String,
        arguments: Map<String, Value>,
        inline_media: bool,
        #[serde(default)]
        detach: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_schema: Option<crate::schema::ExpectedSchema>,
        #[serde(default)]
        refresh: bool,
    },
    ToolsGrep {
        pattern: String,
        #[serde(default)]
        servers: Vec<String>,
        #[serde(default)]
        connected_only: bool,
        #[serde(default)]
        case_sensitive: bool,
        limit: usize,
        #[serde(default)]
        refresh: bool,
    },
    ResourcesList {
        server: String,
    },
    ResourcesTemplates {
        server: String,
    },
    ResourcesRead {
        server: String,
        uri: String,
        #[serde(default)]
        inline_media: bool,
    },
    Reset {
        server: String,
        force: bool,
    },
    SkillsList {
        server: String,
    },
    SkillsGet {
        server: String,
        selector: String,
    },
    SkillsFiles {
        server: String,
        selector: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dir: Option<String>,
    },
    SkillsRead {
        server: String,
        selector: String,
        path: String,
        #[serde(default)]
        inline_media: bool,
    },
    TasksGet {
        server: String,
        task_id: String,
        #[serde(default)]
        wait: bool,
        #[serde(default)]
        inline_media: bool,
    },
    TasksUpdate {
        server: String,
        task_id: String,
        input_responses: Map<String, Value>,
    },
    TasksCancel {
        server: String,
        task_id: String,
    },
    EventsList {
        server: String,
    },
    EventsPoll {
        server: String,
        event: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        arguments: Option<Map<String, Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_age_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_events: Option<u64>,
    },
    EventsStream {
        server: String,
        event: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        arguments: Option<Map<String, Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_age_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        heartbeat_ms: Option<u64>,
    },
}
impl Operation {
    pub fn uses_control_socket(&self) -> bool {
        matches!(self, Self::Status | Self::Stop | Self::Reload { .. })
    }
    pub fn requires_matching_build(&self) -> bool {
        !matches!(self, Self::Status | Self::Stop)
    }
    pub fn requires_matching_digest(&self) -> bool {
        !matches!(self, Self::Status | Self::Stop | Self::Reload { .. })
    }
    pub fn is_call(&self) -> bool {
        matches!(self, Self::Call { .. })
    }
    pub fn is_streaming(&self) -> bool {
        matches!(self, Self::EventsStream { .. })
    }
    pub fn uses_dual_clock(&self) -> bool {
        matches!(
            self,
            Self::Call { detach: false, .. } | Self::TasksGet { wait: true, .. }
        )
    }
    pub fn has_side_effects(&self) -> bool {
        matches!(
            self,
            Self::Call { .. } | Self::TasksUpdate { .. } | Self::TasksCancel { .. }
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Failure {
    pub code: i32,
    pub kind: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub outcome_unknown: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc_error: Option<Arc<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(skip)]
    pub(crate) lease: Option<Arc<ByteLease>>,
    #[serde(skip)]
    task_id_lease: Option<Arc<ByteLease>>,
}
impl Failure {
    pub fn new(code: i32, kind: &str, message: impl Into<String>) -> Self {
        Self {
            code,
            kind: kind.into(),
            message: message.into(),
            outcome_unknown: false,
            rpc_error: None,
            data: None,
            lease: None,
            task_id_lease: None,
        }
    }

    /// Transfer the recovery ID's share of a completed task wait to its diagnostic.
    pub fn retain_task_id(mut self, mut wait: ByteLease) -> Self {
        // A task snapshot or a mismatched ID already carries its own charge.
        // A JSON-RPC error owns only the remote payload, before the poller adds the ID.
        let rpc_only = self.kind == "mcp_protocol" && self.rpc_error.is_some();
        if (self.lease.is_none() || rpc_only)
            && let Some(Value::String(id)) = self.data.as_ref().and_then(|data| data.get("taskId"))
        {
            wait.shrink_to(id.capacity());
            self.task_id_lease = Some(Arc::new(wait));
        }
        self
    }

    pub fn uncertain(mut self, uncertain: bool) -> Self {
        self.outcome_unknown = uncertain;
        self
    }
}
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for Failure {}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub protocol: u32,
    pub namespace: String,
    pub build: String,
    pub epoch: String,
    #[serde(
        default,
        deserialize_with = "present_result",
        skip_serializing_if = "Option::is_none"
    )]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Failure>,
}

// A JSON null is a received result. Only an absent field means the daemon omitted it.
fn present_result<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(input).map(Some)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamFrame {
    pub protocol: u32,
    pub namespace: String,
    pub build: String,
    pub epoch: String,
    pub kind: StreamFrameKind,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case", deny_unknown_fields)]
pub enum StreamFrameKind {
    Notification {
        method: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        params: Option<Value>,
    },
    Error {
        error: Failure,
    },
    End,
}

pub fn encode_frame_leased<T: Serialize>(
    value: &T,
    max: usize,
    budget: &Arc<ByteBudget>,
) -> io::Result<(Vec<u8>, ByteLease)> {
    crate::json::encode_leased(value, max, budget, 4)
}

fn step_budget(idle_timeout: Duration, hard_deadline: Option<Instant>) -> io::Result<Duration> {
    let budget = match hard_deadline {
        Some(deadline) => idle_timeout.min(deadline.saturating_duration_since(Instant::now())),
        None => idle_timeout,
    };
    if budget.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "IPC transfer deadline exceeded",
        ));
    }
    Ok(budget)
}

pub async fn write_raw_idle<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &[u8],
    idle_timeout: Duration,
    hard_deadline: Option<Instant>,
    started: &AtomicBool,
) -> io::Result<()> {
    let mut remaining = frame;
    while !remaining.is_empty() {
        let wait = step_budget(idle_timeout, hard_deadline)?;
        started.store(true, Ordering::Release);
        let chunk = &remaining[..remaining.len().min(WRITE_CHUNK)];
        let written = timeout(wait, writer.write(chunk))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC write stalled"))??;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "IPC stream closed during write",
            ));
        }
        remaining = &remaining[written..];
    }
    let wait = step_budget(idle_timeout, hard_deadline)?;
    timeout(wait, writer.flush())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC flush stalled"))?
}

pub async fn read_frame_header<R: AsyncRead + Unpin>(
    reader: &mut R,
    max: usize,
) -> io::Result<Option<usize>> {
    let mut header = [0u8; 4];
    if reader.read(&mut header[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut header[1..]).await?;
    let len = u32::from_le_bytes(header) as usize;
    if len == 0 || len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC frame exceeds limit or is empty",
        ));
    }
    Ok(Some(len))
}

pub async fn read_frame_body_idle<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
    len: usize,
    idle_timeout: Duration,
    hard_deadline: Option<Instant>,
    budget: &Arc<ByteBudget>,
) -> io::Result<(T, ByteLease)> {
    let _lease = budget.try_acquire(len).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::OutOfMemory,
            "IPC frame exceeded active memory limit",
        )
    })?;
    let mut body = vec![0u8; len];
    let mut filled = 0usize;
    while filled < len {
        let wait = step_budget(idle_timeout, hard_deadline)?;
        let n = timeout(wait, reader.read(&mut body[filled..]))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC read stalled"))??;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "IPC frame truncated",
            ));
        }
        filled += n;
    }
    parse_frame_body(crate::budget::Leased::new(body, _lease), budget)
}

pub async fn read_request_frame_with_budget<R: AsyncRead + Unpin>(
    reader: &mut R,
    max: usize,
    budget: &Arc<ByteBudget>,
) -> io::Result<Option<(Request, ByteLease)>> {
    let Some(len) = read_frame_header(reader, max).await? else {
        return Ok(None);
    };
    let lease = budget.try_acquire(len).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::OutOfMemory,
            "IPC frame exceeded active memory limit",
        )
    })?;
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    parse_request_frame_body(crate::budget::Leased::new(body, lease), budget).map(Some)
}

fn parse_request_frame_body(
    body: crate::budget::Leased<Vec<u8>>,
    budget: &Arc<ByteBudget>,
) -> io::Result<(Request, ByteLease)> {
    let len = body.len();
    let exhausted = || {
        io::Error::new(
            io::ErrorKind::OutOfMemory,
            "IPC decoded value exceeded active memory limit",
        )
    };
    let value_lease = budget.try_acquire(len).ok_or_else(exhausted)?;
    let scratch = budget
        .try_acquire(crate::json::scratch_bytes(&body))
        .ok_or_else(exhausted)?;
    // Request, Operation, and ExpectedSchema each add one fixed envelope container.
    let value = crate::json::parse_with_max_depth(&body, crate::json::MAX_DEPTH + 3)
        .map_err(|err| io::Error::other(format!("{err:#}")))?;
    drop(scratch);
    drop(body);
    let (value, value_lease) = crate::budget::Leased::new(value, value_lease).into_parts();
    let typed_lease = budget.try_acquire(len).ok_or_else(exhausted)?;
    let typed = serde_json::from_value::<Request>(value).map_err(io::Error::other)?;
    drop(value_lease);
    let arguments_depth_ok = |arguments: &Map<String, Value>| {
        arguments
            .values()
            .all(|value| crate::schema::schema_depth_ok(value, crate::json::MAX_DEPTH - 1))
    };
    let depth_ok = match &typed.operation {
        Operation::Call {
            arguments,
            expected_schema,
            ..
        } => {
            arguments_depth_ok(arguments)
                && expected_schema.as_ref().is_none_or(|schema| {
                    crate::schema::schema_depth_ok(&schema.input_schema, crate::json::MAX_DEPTH)
                        && schema.output_schema.as_ref().is_none_or(|output| {
                            crate::schema::schema_depth_ok(output, crate::json::MAX_DEPTH)
                        })
                })
        }
        Operation::EventsPoll { arguments, .. } | Operation::EventsStream { arguments, .. } => {
            arguments.as_ref().is_none_or(arguments_depth_ok)
        }
        Operation::TasksUpdate {
            input_responses, ..
        } => arguments_depth_ok(input_responses),
        _ => true,
    };
    if !depth_ok {
        return Err(io::Error::other(format!(
            "IPC payload nesting exceeds {} containers",
            crate::json::MAX_DEPTH
        )));
    }
    Ok((typed, typed_lease))
}

pub async fn read_frame_with_budget<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
    max: usize,
    budget: &Arc<ByteBudget>,
) -> io::Result<Option<(T, ByteLease)>> {
    let Some(len) = read_frame_header(reader, max).await? else {
        return Ok(None);
    };
    let _lease = budget.try_acquire(len).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::OutOfMemory,
            "IPC frame exceeded active memory limit",
        )
    })?;
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    parse_frame_body(crate::budget::Leased::new(body, _lease), budget).map(Some)
}

fn parse_frame_body<T: DeserializeOwned>(
    body: crate::budget::Leased<Vec<u8>>,
    budget: &Arc<ByteBudget>,
) -> io::Result<(T, ByteLease)> {
    let len = body.len();
    let exhausted = || {
        io::Error::new(
            io::ErrorKind::OutOfMemory,
            "IPC decoded value exceeded active memory limit",
        )
    };
    let value_lease = budget.try_acquire(len).ok_or_else(exhausted)?;
    let scratch = budget
        .try_acquire(crate::json::scratch_bytes(&body))
        .ok_or_else(exhausted)?;
    let value: serde_json::Value = serde_json::from_slice(&body).map_err(io::Error::other)?;
    drop(scratch);
    drop(body);
    let value = crate::budget::Leased::new(value, value_lease);
    let typed_lease = budget.try_acquire(len).ok_or_else(exhausted)?;
    let typed = T::deserialize(&*value).map_err(io::Error::other)?;
    Ok((typed, typed_lease))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn response_preserves_null_and_omitted_results_separately() {
        let mut frame = serde_json::json!({
            "protocol": PROTOCOL, "namespace": "ns", "build": "bin", "epoch": "epoch",
        });
        for value in [
            None,
            Some(Value::Null),
            Some(serde_json::json!({"events": []})),
        ] {
            if let Some(result) = &value {
                frame["result"] = result.clone();
            }
            let response: Response = serde_json::from_value(frame.clone()).unwrap();
            assert_eq!(response.result, value);
            assert_eq!(serde_json::to_value(response).unwrap(), frame);
        }
    }

    #[test]
    fn owned_wait_errors_keep_the_recovery_id_and_any_rpc_payload_charged_once() {
        use serde_json::json;
        let budget = ByteBudget::new(128);
        for (kind, rpc, existing, expected) in [
            ("overload", false, 0, 5),
            ("timeout", false, 0, 5),
            ("cancelled", false, 0, 5),
            ("mcp_protocol", false, 0, 5), // missing result
            ("mcp_protocol", false, 5, 5), // mismatch with the original ID lease
            ("mcp_protocol", true, 64, 69),
            ("task_failed", true, 64, 64),
            ("input_required", false, 64, 64),
        ] {
            let mut error = Failure::new(4, kind, "task wait failed").uncertain(true);
            error.data = Some(json!({"taskId":"owned"}));
            error.rpc_error = rpc.then(|| Arc::new(json!({"code": -32000, "message":"failed"})));
            error.lease = (existing > 0).then(|| Arc::new(budget.try_acquire(existing).unwrap()));
            let wire = serde_json::to_vec(&error).unwrap();
            let error = error.retain_task_id(budget.try_acquire(15).unwrap());
            assert_eq!(budget.used(), expected, "{kind} {rpc} {existing}");
            assert_eq!(serde_json::to_vec(&error).unwrap(), wire);
            drop(error);
            assert_eq!(budget.used(), 0);
        }
    }

    async fn read_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(
        reader: &mut R,
        max: usize,
    ) -> io::Result<Option<T>> {
        Ok(read_frame_with_budget(reader, max, ByteBudget::global())
            .await?
            .map(|(value, _lease)| value))
    }

    async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(
        writer: &mut W,
        value: &T,
        max: usize,
    ) -> io::Result<()> {
        let (frame, _lease) = encode_frame_leased(value, max, ByteBudget::global())?;
        writer.write_all(&frame).await?;
        writer.flush().await
    }

    #[tokio::test(start_paused = true)]
    async fn write_raw_idle_allows_progress_across_multiple_idle_periods() {
        let (mut writer, mut reader) = tokio::io::duplex(4);
        let started = AtomicBool::new(false);
        let frame = b"abcdefghijklmnop";
        let writing = write_raw_idle(
            &mut writer,
            frame,
            Duration::from_millis(220),
            None,
            &started,
        );
        tokio::pin!(writing);
        assert!(futures_util::poll!(&mut writing).is_pending());
        assert!(started.load(Ordering::Acquire));

        let began = Instant::now();
        let mut received = [0u8; 16];
        for chunk in received[..8].chunks_mut(4) {
            tokio::time::advance(Duration::from_millis(200)).await;
            reader.read_exact(chunk).await.unwrap();
            assert!(futures_util::poll!(&mut writing).is_pending());
        }
        tokio::time::advance(Duration::from_millis(200)).await;
        reader.read_exact(&mut received[8..12]).await.unwrap();
        writing.await.unwrap();
        reader.read_exact(&mut received[12..]).await.unwrap();

        assert_eq!(Instant::now() - began, Duration::from_millis(600));
        assert_eq!(&received, frame);
    }

    #[tokio::test(start_paused = true)]
    async fn write_raw_idle_times_out_when_progress_stops() {
        let (mut writer, mut reader) = tokio::io::duplex(4);
        let started = AtomicBool::new(false);
        let writing = write_raw_idle(
            &mut writer,
            b"abcdefgh",
            Duration::from_millis(220),
            None,
            &started,
        );
        tokio::pin!(writing);
        assert!(futures_util::poll!(&mut writing).is_pending());
        assert!(started.load(Ordering::Acquire));

        tokio::time::advance(Duration::from_millis(221)).await;
        assert_eq!(writing.await.unwrap_err().kind(), io::ErrorKind::TimedOut);
        let mut received = [0u8; 4];
        reader.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"abcd");
    }

    #[tokio::test]
    async fn rejects_lengths_before_reading_body() {
        let (mut tx, mut rx) = tokio::io::duplex(16);
        tx.write_all(&(1024u32).to_le_bytes()).await.unwrap();
        let err = read_frame::<_, Value>(&mut rx, 32).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn truncation_is_not_clean_eof() {
        let (mut tx, mut rx) = tokio::io::duplex(16);
        tx.write_all(&[1, 0]).await.unwrap();
        drop(tx);
        assert_eq!(
            read_frame::<_, Value>(&mut rx, 32)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[tokio::test]
    async fn round_trip_and_clean_eof() {
        let (mut tx, mut rx) = tokio::io::duplex(256);
        write_frame(&mut tx, &serde_json::json!({"key":"value"}), 100)
            .await
            .unwrap();
        drop(tx);
        assert_eq!(
            read_frame::<_, Value>(&mut rx, 100).await.unwrap().unwrap()["key"],
            "value"
        );
        assert!(
            read_frame::<_, Value>(&mut rx, 100)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn decoded_values_keep_leases_after_body_release_and_charge_parse_overlap() {
        let body = serde_json::to_vec(&serde_json::json!({"text": "x".repeat(128)})).unwrap();
        let tight = ByteBudget::new(body.len() * 2 - 1);
        let error = read_frame_body_idle::<_, Value>(
            &mut body.as_slice(),
            body.len(),
            Duration::from_secs(1),
            None,
            &tight,
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
        assert_eq!(tight.used(), 0);
        let budget = ByteBudget::new(body.len() * 2);
        let (value, lease) = read_frame_body_idle::<_, Value>(
            &mut body.as_slice(),
            body.len(),
            Duration::from_secs(1),
            None,
            &budget,
        )
        .await
        .unwrap();
        assert_eq!(value["text"].as_str().unwrap().len(), 128);
        assert_eq!(budget.used(), body.len());
        assert!(budget.try_acquire(body.len() + 1).is_none());
        drop(value);
        drop(lease);
        assert_eq!(budget.used(), 0);
        let (frame, lease) = encode_frame_leased(
            &serde_json::json!({"text": "x".repeat(129)}),
            1024,
            &ByteBudget::new(4096),
        )
        .unwrap();
        assert_eq!(frame.capacity(), lease.bytes());
        assert!(frame.capacity() >= frame.len());
    }

    #[tokio::test]
    async fn escaped_ipc_text_requires_workspace_before_deserialization() {
        let text = "x".repeat(4096) + "\n";
        let raw = serde_json::to_vec(&serde_json::json!({"text":text})).unwrap();
        let peak = 2 * raw.len() + crate::json::scratch_bytes(&raw);
        for fits in [false, true] {
            let budget = ByteBudget::new(peak - usize::from(!fits));
            let result = read_frame_body_idle::<_, Value>(
                &mut raw.as_slice(),
                raw.len(),
                Duration::from_secs(1),
                None,
                &budget,
            )
            .await;
            if fits {
                let (value, lease) = result.unwrap();
                assert_eq!(value["text"], text);
                assert_eq!(budget.used(), raw.len());
                drop(value);
                drop(lease);
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::OutOfMemory);
            }
            assert_eq!(budget.used(), 0);
        }
    }

    #[test]
    fn limited_vec_writer_serializes_in_one_pass_and_enforces_frame_and_budget_caps() {
        struct OncePayload<'a>(&'a AtomicUsize, &'a str);
        impl Serialize for OncePayload<'_> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                self.0.fetch_add(1, Ordering::Relaxed);
                serializer.serialize_str(self.1)
            }
        }

        let calls = AtomicUsize::new(0);
        let budget = ByteBudget::new(64);
        let (frame, lease) =
            encode_frame_leased(&OncePayload(&calls, "hello"), 7, &budget).unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(&frame[..4], &(7u32).to_le_bytes());
        assert_eq!(&frame[4..], br#""hello""#);
        assert_eq!(lease.bytes(), 11);
        assert_eq!(budget.used(), 11);
        drop(lease);
        assert_eq!(budget.used(), 0);

        let calls = AtomicUsize::new(0);
        let err = encode_frame_leased(&OncePayload(&calls, "hello"), 6, &budget).unwrap_err();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(budget.used(), 0);

        // 4-byte header + 7-byte JSON = 11 bytes; budget of 10 must reject without leaking.
        let tiny_budget = ByteBudget::new(10);
        let err = encode_frame_leased(&OncePayload(&calls, "hello"), 64, &tiny_budget).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::OutOfMemory);
        assert_eq!(tiny_budget.used(), 0);
    }

    #[tokio::test]
    async fn ipc_v7_stream_frames_round_trip_and_operation_classification() {
        assert_eq!(PROTOCOL, 7);
        assert!(
            Operation::EventsStream {
                server: "s".into(),
                event: "e".into(),
                arguments: None,
                cursor: None,
                max_age_ms: None,
                heartbeat_ms: Some(10_000),
            }
            .is_streaming()
        );
        assert!(!Operation::EventsList { server: "s".into() }.is_streaming());
        assert!(
            !Operation::EventsPoll {
                server: "s".into(),
                event: "e".into(),
                arguments: None,
                cursor: None,
                max_age_ms: None,
                max_events: Some(5),
            }
            .is_streaming()
        );

        let (mut tx, mut rx) = tokio::io::duplex(4096);
        let frames = [
            StreamFrame {
                protocol: PROTOCOL,
                namespace: "ns".into(),
                build: "b".into(),
                epoch: "e1".into(),
                kind: StreamFrameKind::Notification {
                    method: "notifications/events/active".into(),
                    params: Some(serde_json::json!({"cursor": "1:1", "heartbeatMs": 30000})),
                },
            },
            StreamFrame {
                protocol: PROTOCOL,
                namespace: "ns".into(),
                build: "b".into(),
                epoch: "e1".into(),
                kind: StreamFrameKind::Error {
                    error: Failure::new(4, "stream_terminated", "done"),
                },
            },
            StreamFrame {
                protocol: PROTOCOL,
                namespace: "ns".into(),
                build: "b".into(),
                epoch: "e1".into(),
                kind: StreamFrameKind::End,
            },
        ];
        for frame in &frames {
            write_frame(&mut tx, frame, 4096).await.unwrap();
        }
        drop(tx);

        let f0: StreamFrame = read_frame(&mut rx, 4096).await.unwrap().unwrap();
        assert!(matches!(
            f0.kind,
            StreamFrameKind::Notification { ref method, .. } if method == "notifications/events/active"
        ));
        let f1: StreamFrame = read_frame(&mut rx, 4096).await.unwrap().unwrap();
        assert!(matches!(
            f1.kind,
            StreamFrameKind::Error { ref error } if error.kind == "stream_terminated"
        ));
        let f2: StreamFrame = read_frame(&mut rx, 4096).await.unwrap().unwrap();
        assert!(matches!(f2.kind, StreamFrameKind::End));
        assert!(
            read_frame::<_, StreamFrame>(&mut rx, 4096)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn ipc_v7_operations_round_trip_and_dual_clock_rules() {
        let call_wait = Operation::Call {
            server: "srv".into(),
            tool: "run".into(),
            arguments: Map::new(),
            inline_media: false,
            detach: false,
            expected_schema: Some(crate::schema::ExpectedSchema {
                input_schema: serde_json::json!({"type": "object"}),
                output_schema: None,
                has_tool_envelope: false,
                mode: crate::schema::SchemaMode::Compatible,
            }),
            refresh: false,
        };
        let call_detach = Operation::Call {
            server: "srv".into(),
            tool: "run".into(),
            arguments: Map::new(),
            inline_media: false,
            detach: true,
            expected_schema: None,
            refresh: true,
        };
        let tasks_wait = Operation::TasksGet {
            server: "srv".into(),
            task_id: "t-1".into(),
            wait: true,
            inline_media: false,
        };
        let tasks_poll = Operation::TasksGet {
            server: "srv".into(),
            task_id: "t-1".into(),
            wait: false,
            inline_media: true,
        };
        let mut responses = Map::new();
        responses.insert("ok".into(), Value::Bool(true));

        assert!(call_wait.uses_dual_clock());
        assert!(!call_detach.uses_dual_clock());
        assert!(tasks_wait.uses_dual_clock());
        assert!(!tasks_poll.uses_dual_clock());
        assert!(call_wait.has_side_effects());
        assert!(call_detach.has_side_effects());
        assert!(!tasks_wait.has_side_effects());
        assert!(!tasks_poll.has_side_effects());
        assert!(
            Operation::TasksUpdate {
                server: "srv".into(),
                task_id: "t-1".into(),
                input_responses: responses.clone(),
            }
            .has_side_effects()
        );
        assert!(
            Operation::TasksCancel {
                server: "srv".into(),
                task_id: "t-1".into(),
            }
            .has_side_effects()
        );
        assert!(
            !Operation::SkillsList {
                server: "srv".into()
            }
            .has_side_effects()
        );

        let ops = [
            Operation::Tools {
                server: "srv".into(),
                refresh: true,
            },
            call_wait,
            call_detach,
            Operation::ToolsGrep {
                pattern: "read".into(),
                servers: vec!["srv".into()],
                connected_only: false,
                case_sensitive: true,
                limit: 25,
                refresh: true,
            },
            Operation::ResourcesList {
                server: "srv".into(),
            },
            Operation::ResourcesTemplates {
                server: "srv".into(),
            },
            Operation::ResourcesRead {
                server: "srv".into(),
                uri: "file:///doc.txt".into(),
                inline_media: true,
            },
            Operation::SkillsList {
                server: "srv".into(),
            },
            Operation::SkillsGet {
                server: "srv".into(),
                selector: "my-skill".into(),
            },
            Operation::SkillsFiles {
                server: "srv".into(),
                selector: "my-skill".into(),
                dir: Some("refs".into()),
            },
            Operation::SkillsRead {
                server: "srv".into(),
                selector: "my-skill".into(),
                path: "refs/guide.md".into(),
                inline_media: true,
            },
            tasks_wait.clone(),
            tasks_poll,
            Operation::TasksUpdate {
                server: "srv".into(),
                task_id: "t-1".into(),
                input_responses: responses,
            },
            Operation::TasksCancel {
                server: "srv".into(),
                task_id: "t-1".into(),
            },
        ];

        for op in &ops {
            let encoded = serde_json::to_vec(op).unwrap();
            let decoded: Operation = serde_json::from_slice(&encoded).unwrap();
            assert_eq!(decoded.uses_dual_clock(), op.uses_dual_clock());
        }

        let req_wait = Request {
            protocol: PROTOCOL,
            namespace: "ns".into(),
            build: "b".into(),
            digest: "d".into(),
            timeout_ms: 2_000,
            max_timeout_ms: Some(10_000),
            deadline_ms: 15_000,
            explicit_deadline_ms: Some(15_000),
            operation: tasks_wait,
        };
        assert_eq!(req_wait.admission_deadline_ms(), 7_000);
    }

    #[tokio::test]
    async fn request_payloads_keep_their_64_container_depth_allowance() {
        let mut schema = Value::Bool(true);
        for _ in 0..64 {
            schema = serde_json::json!({"type": "object", "additionalProperties": schema});
        }
        let arguments = schema.as_object().unwrap().clone();
        let expected_schema = crate::schema::ExpectedSchema {
            input_schema: schema.clone(),
            output_schema: Some(schema.clone()),
            has_tool_envelope: true,
            mode: crate::schema::SchemaMode::Compatible,
        };
        let operations = [
            Operation::Call {
                server: "s".into(),
                tool: "t".into(),
                arguments: arguments.clone(),
                inline_media: false,
                detach: false,
                expected_schema: Some(expected_schema),
                refresh: false,
            },
            Operation::EventsPoll {
                server: "s".into(),
                event: "e".into(),
                arguments: Some(arguments.clone()),
                cursor: None,
                max_age_ms: None,
                max_events: None,
            },
            Operation::EventsStream {
                server: "s".into(),
                event: "e".into(),
                arguments: Some(arguments.clone()),
                cursor: None,
                max_age_ms: None,
                heartbeat_ms: None,
            },
            Operation::TasksUpdate {
                server: "s".into(),
                task_id: "t".into(),
                input_responses: arguments,
            },
        ];
        assert!(crate::json::parse(&serde_json::to_vec(&schema).unwrap()).is_ok());
        let budget = ByteBudget::new(1 << 20);
        for operation in operations {
            let request = Request {
                protocol: PROTOCOL,
                namespace: "ns".into(),
                build: "b".into(),
                digest: "d".into(),
                timeout_ms: 1_000,
                max_timeout_ms: None,
                deadline_ms: 1_000,
                explicit_deadline_ms: None,
                operation,
            };
            let (framed, encoded_lease) =
                encode_frame_leased(&request, REQUEST_LIMIT, &budget).unwrap();
            let (decoded, decoded_lease) =
                read_request_frame_with_budget(&mut framed.as_slice(), REQUEST_LIMIT, &budget)
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(
                serde_json::to_value(&decoded).unwrap(),
                serde_json::to_value(&request).unwrap()
            );
            drop(decoded);
            drop(decoded_lease);
            drop(framed);
            drop(encoded_lease);
            assert_eq!(budget.used(), 0);
        }
    }

    #[tokio::test]
    async fn read_request_frame_enforces_strict_json_while_response_allows_64_deep_payload() {
        fn frame_bytes(raw: &[u8]) -> Vec<u8> {
            let mut out = (raw.len() as u32).to_le_bytes().to_vec();
            out.extend_from_slice(raw);
            out
        }

        let budget = ByteBudget::new(1 << 20);
        let deep_arrays = format!("{}0{}", "[".repeat(65), "]".repeat(65));
        let invalid_payloads = [
            // Duplicate top-level key
            br#"{"protocol":7,"protocol":7,"namespace":"ns","build":"b","digest":"d","timeout_ms":1000,"deadline_ms":1000,"operation":{"op":"status"}}"#.to_vec(),
            // Duplicate nested argument key
            br#"{"protocol":7,"namespace":"ns","build":"b","digest":"d","timeout_ms":1000,"deadline_ms":1000,"operation":{"op":"call","server":"s","tool":"t","arguments":{"k":1,"k":2},"inline_media":false}}"#.to_vec(),
            // Lossy float in arguments
            br#"{"protocol":7,"namespace":"ns","build":"b","digest":"d","timeout_ms":1000,"deadline_ms":1000,"operation":{"op":"call","server":"s","tool":"t","arguments":{"k":0.1234567890123456789012345},"inline_media":false}}"#.to_vec(),
            // Integer overflow outside u64
            br#"{"protocol":7,"namespace":"ns","build":"b","digest":"d","timeout_ms":18446744073709551616,"deadline_ms":1000,"operation":{"op":"status"}}"#.to_vec(),
            // Container depth > 64
            format!(
                r#"{{"protocol":7,"namespace":"ns","build":"b","digest":"d","timeout_ms":1000,"deadline_ms":1000,"operation":{{"op":"call","server":"s","tool":"t","arguments":{{"k":{deep_arrays}}},"inline_media":false}}}}"#
            )
            .into_bytes(),
            // Unknown field in ExpectedSchema
            br#"{"protocol":7,"namespace":"ns","build":"b","digest":"d","timeout_ms":1000,"deadline_ms":1000,"operation":{"op":"call","server":"s","tool":"t","arguments":{},"inline_media":false,"expected_schema":{"input_schema":{"type":"object"},"unknown_field":true}}}"#.to_vec(),
        ];

        for payload in &invalid_payloads {
            let framed = frame_bytes(payload);
            let res =
                read_request_frame_with_budget(&mut framed.as_slice(), REQUEST_LIMIT, &budget)
                    .await;
            assert!(
                res.is_err(),
                "expected rejection for {}",
                String::from_utf8_lossy(payload)
            );
            assert_eq!(budget.used(), 0);
        }

        // Valid Request decodes cleanly through read_request_frame_with_budget.
        let valid_req = br#"{"protocol":7,"namespace":"ns","build":"b","digest":"d","timeout_ms":1000,"deadline_ms":1000,"operation":{"op":"status"}}"#;
        let framed_req = frame_bytes(valid_req);
        let (decoded_req, req_lease) =
            read_request_frame_with_budget(&mut framed_req.as_slice(), REQUEST_LIMIT, &budget)
                .await
                .unwrap()
                .unwrap();
        assert!(matches!(decoded_req.operation, Operation::Status));
        drop(decoded_req);
        drop(req_lease);
        assert_eq!(budget.used(), 0);

        // Response carrying a 64-container-deep tool output (65 including Response envelope) still decodes.
        let mut nested = Value::Number(1.into());
        for _ in 0..64 {
            nested = Value::Array(vec![nested]);
        }
        let resp = Response {
            protocol: PROTOCOL,
            namespace: "ns".into(),
            build: "b".into(),
            epoch: "e".into(),
            result: Some(nested.clone()),
            error: None,
        };
        let (framed_resp, enc_lease) = encode_frame_leased(&resp, RESPONSE_LIMIT, &budget).unwrap();
        let (decoded_resp, dec_lease): (Response, ByteLease) =
            read_frame_with_budget(&mut framed_resp.as_slice(), RESPONSE_LIMIT, &budget)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(decoded_resp.result.as_ref(), Some(&nested));
        drop(decoded_resp);
        drop(dec_lease);
        drop(framed_resp);
        drop(enc_lease);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn reload_operation_round_trip_and_predicates() {
        for force in [false, true] {
            let op = Operation::Reload { force };
            let encoded = serde_json::to_vec(&op).unwrap();
            let decoded: Operation = serde_json::from_slice(&encoded).unwrap();
            assert!(matches!(decoded, Operation::Reload { force: f } if f == force));
        }

        let defaulted: Operation = serde_json::from_slice(br#"{"op":"reload"}"#).unwrap();
        assert!(matches!(defaulted, Operation::Reload { force: false }));

        for op in [Operation::Status, Operation::Stop] {
            assert!(op.uses_control_socket());
            assert!(!op.requires_matching_build());
            assert!(!op.requires_matching_digest());
        }

        for force in [false, true] {
            let op = Operation::Reload { force };
            assert!(op.uses_control_socket());
            assert!(op.requires_matching_build());
            assert!(!op.requires_matching_digest());
        }

        for op in [
            Operation::Server {
                server: "srv".into(),
            },
            Operation::Reset {
                server: "srv".into(),
                force: false,
            },
            Operation::Tools {
                server: "srv".into(),
                refresh: false,
            },
        ] {
            assert!(!op.uses_control_socket());
            assert!(op.requires_matching_build());
            assert!(op.requires_matching_digest());
        }
    }
}
