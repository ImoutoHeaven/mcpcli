mod dispatch;
mod events;
mod lifecycle;
mod reload;
mod tasks;
mod tools;

use super::dispatch::{Dispatch, ExecuteContext};
use super::error::*;
use super::state::*;
use super::task_wait::DaemonTaskPoll;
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
                                "capabilities": {
                                    "tools": {},
                                    "extensions": {"io.modelcontextprotocol/tasks": {}}
                                },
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
        Dispatch::new(&operation),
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
