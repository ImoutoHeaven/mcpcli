#[cfg(all(windows, target_env = "msvc", feature = "legacy-windows"))]
#[path = "../src/platform/win7_ole32_thunk.rs"]
mod win7_ole32_thunk;
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};

use mcpcli::{
    config::ServerConfig,
    mcp::{FailureKind, McpConnection, McpFailure, McpLimits},
};
use serde_json::{Map, json};
use tempfile::TempDir;

const BUDGET: Duration = Duration::from_secs(5);

fn python() -> String {
    std::env::var("MCPCLI_TEST_PYTHON")
        .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into())
}

struct Fixture {
    dir: TempDir,
    http: Option<Child>,
}

impl Fixture {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            http: None,
        }
    }
    fn log(&self) -> PathBuf {
        self.dir.path().join("wire.log")
    }
    fn workspace() -> String {
        std::env::var("MCPCLI_TEST_WORKSPACE").unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").into())
    }
    fn script() -> String {
        format!("{}/tests/fixtures/protocol_server.py", Self::workspace())
    }
    fn args(&self, modern: bool, mode: &str) -> Vec<String> {
        let mut args = vec![
            Self::script(),
            "--mode".into(),
            mode.into(),
            "--log".into(),
            self.log().to_string_lossy().into_owned(),
        ];
        if modern {
            args.push("--modern".into());
        }
        args
    }
    fn stdio(&self, modern: bool, mode: &str) -> ServerConfig {
        ServerConfig::Stdio {
            command: python(),
            args: self.args(modern, mode),
            env: BTreeMap::new(),
            cwd: None,
            description: None,
            enabled: true,
            timeout: None,
        }
    }
    fn http(&mut self, modern: bool, mode: &str) -> ServerConfig {
        let mut child = Command::new(python())
            .args(self.args(modern, mode))
            .arg("--http")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let port: u16 = line.trim().parse().unwrap();
        self.http = Some(child);
        ServerConfig::Http {
            url: format!("http://127.0.0.1:{port}/mcp"),
            headers: BTreeMap::new(),
            description: None,
            enabled: true,
            timeout: None,
            oauth: None,
        }
    }
    fn lines(&self) -> Vec<String> {
        std::fs::read_to_string(self.log())
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
    fn count(&self, value: &str) -> usize {
        self.lines()
            .iter()
            .filter(|line| line.as_str() == value)
            .count()
    }
    fn pid(&self) -> u32 {
        self.lines()
            .iter()
            .find_map(|line| line.strip_prefix("pid:"))
            .unwrap()
            .parse()
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(child) = self.http.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn kind(error: &anyhow::Error) -> FailureKind {
    error
        .downcast_ref::<McpFailure>()
        .expect("classified failure")
        .kind
}

async fn wait_until(mut predicate: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while !predicate() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("condition met");
}

fn running(pid: u32) -> bool {
    let status = Command::new(python())
        .arg(format!(
            "{}/tests/platform_support.py",
            Fixture::workspace()
        ))
        .args(["--running", &pid.to_string()])
        .status()
        .expect("run native process inspection");
    match status.code() {
        Some(0) => true,
        Some(1) => false,
        other => panic!("process inspection failed: {other:?}"),
    }
}

#[tokio::test]
async fn stdio_negotiates_both_eras_and_preserves_application_state() {
    for modern in [false, true] {
        let fixture = Fixture::new();
        let mut connection = McpConnection::connect(&fixture.stdio(modern, "normal"), BUDGET)
            .await
            .unwrap();
        let tools = connection.list_tools(BUDGET).await.unwrap();
        assert_eq!(tools.len(), 9);
        assert_eq!(tools[0]["name"], "get");
        assert_eq!(tools[1]["name"], "set");
        let arguments = json!({"stage": "canary"}).as_object().unwrap().clone();
        connection.call("set", arguments, BUDGET).await.unwrap();
        let result = connection.call("get", Map::new(), BUDGET).await.unwrap();
        assert!(
            result["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("canary")
        );
        assert_eq!(result["structuredContent"]["name"], "get");
        assert_eq!(fixture.count("initialize"), usize::from(!modern));
        assert_eq!(fixture.count("server/discover"), 1);
        let pid = fixture.pid();
        assert!(running(pid), "process observer did not see live fixture");
        connection.close().await.unwrap();
        wait_until(|| !running(pid)).await;
    }
}

#[tokio::test]
async fn discovery_rejects_repeated_cursors_and_duplicate_names() {
    for mode in ["repeat_cursor", "duplicate"] {
        let fixture = Fixture::new();
        let mut connection = McpConnection::connect(&fixture.stdio(true, mode), BUDGET)
            .await
            .unwrap();
        let error = connection.list_tools(BUDGET).await.unwrap_err();
        assert_eq!(kind(&error), FailureKind::Protocol);
        connection.close().await.unwrap();
    }
}

#[tokio::test]
async fn list_changed_marks_catalog_dirty_and_fresh_list_sees_new_tool() {
    let fixture = Fixture::new();
    let mut connection = McpConnection::connect(&fixture.stdio(false, "normal"), BUDGET)
        .await
        .unwrap();
    assert!(!connection.take_tools_changed());
    connection.call("unlock", Map::new(), BUDGET).await.unwrap();
    wait_until(|| connection.take_tools_changed()).await;
    assert!(!connection.take_tools_changed());
    assert!(
        connection
            .list_tools(BUDGET)
            .await
            .unwrap()
            .iter()
            .any(|t| t["name"] == "admin")
    );
    connection.close().await.unwrap();
}

#[tokio::test]
async fn timeout_requests_cancellation_without_replaying_or_losing_connection() {
    let fixture = Fixture::new();
    let mut connection = McpConnection::connect(&fixture.stdio(false, "normal"), BUDGET)
        .await
        .unwrap();
    let error = connection
        .call("slow", Map::new(), Duration::from_millis(80))
        .await
        .unwrap_err();
    assert_eq!(kind(&error), FailureKind::Timeout);
    assert!(error.to_string().contains("outcome unknown"));
    wait_until(|| fixture.count("notifications/cancelled") == 1).await;
    assert_eq!(fixture.count("tools/call"), 1);
    let result = connection.call("get", Map::new(), BUDGET).await.unwrap();
    assert_eq!(result["isError"], false);
    connection.close().await.unwrap();
}

#[tokio::test]
async fn protocol_errors_and_tool_errors_remain_distinct() {
    let fixture = Fixture::new();
    let mut connection = McpConnection::connect(&fixture.stdio(true, "normal"), BUDGET)
        .await
        .unwrap();
    let error = connection
        .call("invalid", Map::new(), BUDGET)
        .await
        .unwrap_err();
    assert_eq!(kind(&error), FailureKind::Protocol);
    assert!(error.to_string().contains("-32602"));
    let result = connection
        .call("tool_error", Map::new(), BUDGET)
        .await
        .unwrap();
    assert_eq!(result["isError"], true);
    connection.close().await.unwrap();
}

#[tokio::test]
async fn failed_handshake_kills_child_and_crashed_server_is_not_restarted() {
    let fixture = Fixture::new();
    let config = fixture.stdio(true, "hang_initialize");
    let connecting = McpConnection::connect(&config, BUDGET);
    tokio::pin!(connecting);
    tokio::select! {
        result = &mut connecting => {
            panic!("handshake ended before the blocked fixture was observed: {:?}", result.err());
        }
        () = wait_until(|| fixture.count("server/discover") == 1) => {}
    }
    let pid = fixture.pid();
    assert!(
        running(pid),
        "blocked handshake fixture exited before its deadline"
    );
    let error = tokio::time::timeout(BUDGET + Duration::from_secs(2), connecting)
        .await
        .expect("handshake timeout and cleanup remain bounded");
    assert_eq!(kind(&error.err().unwrap()), FailureKind::Timeout);
    wait_until(|| !running(pid)).await;

    let fixture = Fixture::new();
    let mut connection = McpConnection::connect(&fixture.stdio(true, "normal"), BUDGET)
        .await
        .unwrap();
    let error = connection
        .call("die", Map::new(), BUDGET)
        .await
        .unwrap_err();
    assert_eq!(kind(&error), FailureKind::Transport);
    assert!(error.to_string().contains("outcome unknown"));
    wait_until(|| connection.is_closed()).await;
    assert_eq!(fixture.count("server/discover"), 1);
    connection.close().await.unwrap();
}

#[tokio::test]
async fn http_supports_legacy_modern_json_and_sse() {
    for (modern, mode) in [
        (false, "normal"),
        (true, "normal"),
        (true, "sse"),
        (true, "mixed_case_ct"),
        (true, "mixed_case_sse"),
        (false, "get_auth_leak"),
    ] {
        let mut fixture = Fixture::new();
        let config = fixture.http(modern, mode);
        let mut connection = McpConnection::connect(&config, BUDGET).await.unwrap();
        assert_eq!(connection.list_tools(BUDGET).await.unwrap().len(), 9);
        let result = connection.call("get", Map::new(), BUDGET).await.unwrap();
        assert_eq!(result["structuredContent"]["name"], "get");
        connection.close().await.unwrap();
    }
    let mut fixture = Fixture::new();
    let config = fixture.http(true, "jsonp_ct");
    let error = McpConnection::connect(&config, BUDGET).await.err().unwrap();
    assert_eq!(kind(&error), FailureKind::Transport);
}

#[tokio::test]
async fn http_does_not_follow_redirects_or_expose_transport_secrets() {
    for mode in ["auth", "redirect"] {
        let mut fixture = Fixture::new();
        let mut config = fixture.http(true, mode);
        if let ServerConfig::Http { url, headers, .. } = &mut config {
            url.push_str("?token=secret-query-do-not-print");
            headers.insert(
                "Authorization".into(),
                "Bearer secret-header-do-not-print".into(),
            );
        }
        let error = McpConnection::connect(&config, BUDGET).await.err().unwrap();
        assert_eq!(
            kind(&error),
            if mode == "auth" {
                FailureKind::AuthRequired
            } else {
                FailureKind::Transport
            }
        );
        assert!(!format!("{error:?}").contains("secret"));
        assert_eq!(fixture.count("server/discover"), 1);
    }
}

#[tokio::test]
async fn http_session_expiry_does_not_reinitialize_or_replay_tool() {
    let mut fixture = Fixture::new();
    let config = fixture.http(false, "expired");
    let mut connection = McpConnection::connect(&config, BUDGET).await.unwrap();
    let error = connection
        .call("set", Map::new(), BUDGET)
        .await
        .unwrap_err();
    assert_eq!(kind(&error), FailureKind::Transport);
    assert!(error.to_string().contains("not retried"));
    assert!(connection.is_closed());
    assert_eq!(fixture.count("initialize"), 1);
    assert_eq!(fixture.count("tools/call"), 1);
    connection.close().await.unwrap();
}

#[tokio::test]
async fn http_rejects_oversize_json_and_reserved_header_overrides() {
    for mode in ["oversize", "oversize_chunked", "oversize_sse"] {
        let mut fixture = Fixture::new();
        let config = fixture.http(true, mode);
        let limits = McpLimits {
            max_response_bytes: 65_536,
            ..McpLimits::default()
        };
        let mut connection = McpConnection::connect_with_limits(&config, BUDGET, limits)
            .await
            .unwrap();
        let error = connection
            .call("get", Map::new(), BUDGET)
            .await
            .unwrap_err();
        assert_eq!(kind(&error), FailureKind::Transport, "{mode}: {error}");
        assert!(error.to_string().contains("exceeds the"), "{mode}: {error}");
        assert_eq!(fixture.count("tools/call"), 1);
        connection.close().await.unwrap();
    }
    for header in ["Mcp-Session-Id", "Last-Event-Id"] {
        let config = ServerConfig::Http {
            url: "http://127.0.0.1:1/mcp".into(),
            headers: BTreeMap::from([(header.into(), "user-supplied".into())]),
            description: None,
            enabled: true,
            timeout: None,
            oauth: None,
        };
        let error = McpConnection::connect(&config, BUDGET).await.err().unwrap();
        assert_eq!(kind(&error), FailureKind::Protocol);
    }
}

#[tokio::test]
async fn normal_close_cleans_up_server_process_group() {
    let fixture = Fixture::new();
    let mut connection = McpConnection::connect(&fixture.stdio(true, "normal"), BUDGET)
        .await
        .unwrap();
    connection
        .call("spawn_child", Map::new(), BUDGET)
        .await
        .unwrap();
    let descendant: u32 = fixture
        .lines()
        .iter()
        .find_map(|line| line.strip_prefix("desc:"))
        .unwrap()
        .parse()
        .unwrap();
    assert!(running(descendant));
    connection.close().await.unwrap();
    wait_until(|| !running(descendant) && !running(fixture.pid())).await;
}

#[tokio::test]
async fn direct_http_call_discovers_header_annotations_and_rejects_invalid_tools() {
    let mut fixture = Fixture::new();
    let config = fixture.http(true, "headers");
    let mut connection = McpConnection::connect(&config, BUDGET).await.unwrap();
    connection
        .call(
            "get",
            json!({"region": "ap-east"}).as_object().unwrap().clone(),
            BUDGET,
        )
        .await
        .unwrap();
    assert_eq!(fixture.count("param-region:ap-east"), 1);
    assert_eq!(fixture.count("method-header:tools/call"), 1);
    assert_eq!(fixture.count("tools/list"), 2);
    connection.close().await.unwrap();

    let mut fixture = Fixture::new();
    let config = fixture.http(true, "invalid_headers");
    let mut connection = McpConnection::connect(&config, BUDGET).await.unwrap();
    let error = connection
        .call("get", Map::new(), BUDGET)
        .await
        .unwrap_err();
    assert_eq!(kind(&error), FailureKind::Protocol);
    assert!(error.to_string().contains("not dispatched"));
    assert_eq!(fixture.count("tools/call"), 0);
    connection.close().await.unwrap();
}

#[tokio::test]
async fn discovery_and_dispatch_share_deadline_and_missing_tools_never_execute() {
    // Starting the Python fixture is outside the request deadline under test.
    const FIXTURE_CONNECT_BUDGET: Duration = Duration::from_secs(30);

    let fixture = Fixture::new();
    let mut connection =
        McpConnection::connect(&fixture.stdio(true, "slow_list"), FIXTURE_CONNECT_BUDGET)
            .await
            .unwrap();
    let started = std::time::Instant::now();
    let error = connection
        .call("get", Map::new(), Duration::from_millis(220))
        .await
        .unwrap_err();
    assert_eq!(kind(&error), FailureKind::Timeout);
    assert!(error.to_string().contains("not dispatched"));
    assert!(!error.to_string().contains("outcome unknown"));
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(fixture.count("tools/call"), 0);
    connection.close().await.unwrap();

    let fixture = Fixture::new();
    let mut connection =
        McpConnection::connect(&fixture.stdio(true, "normal"), FIXTURE_CONNECT_BUDGET)
            .await
            .unwrap();
    let error = connection
        .call("not-advertised", Map::new(), BUDGET)
        .await
        .unwrap_err();
    assert_eq!(kind(&error), FailureKind::Protocol);
    assert!(error.to_string().contains("not dispatched"));
    assert_eq!(fixture.count("tools/call"), 0);
    connection.close().await.unwrap();
}

#[tokio::test]
async fn input_required_is_one_failed_call_with_possible_side_effects() {
    let fixture = Fixture::new();
    let mut connection = McpConnection::connect(&fixture.stdio(true, "normal"), BUDGET)
        .await
        .unwrap();
    let error = connection
        .call("input_required", Map::new(), BUDGET)
        .await
        .unwrap_err();
    assert_eq!(kind(&error), FailureKind::Protocol);
    assert!(error.to_string().contains("interactive input"));
    assert!(error.to_string().contains("side effects may have occurred"));
    assert_eq!(fixture.count("tools/call"), 1);
    connection.close().await.unwrap();
}

#[tokio::test]
async fn close_joins_local_worker_and_reports_unconfirmed_remote_cleanup() {
    for mode in ["delete_hang", "delete_error", "delete_redirect"] {
        let mut fixture = Fixture::new();
        let config = fixture.http(false, mode);
        let mut connection = McpConnection::connect(&config, BUDGET).await.unwrap();
        let started = std::time::Instant::now();
        let error = connection.close().await.unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(4));
        assert_eq!(
            kind(&error),
            if mode == "delete_hang" {
                FailureKind::Timeout
            } else {
                FailureKind::Transport
            }
        );
        assert!(error.to_string().contains("Local MCP client stopped"));
        assert!(error.to_string().contains("remote session deletion"));
        assert!(connection.is_closed());
        assert!(connection.is_local_closed());
        assert_eq!(fixture.count("DELETE"), 1);
        let repeated = connection.close().await.unwrap_err();
        assert_eq!(repeated.to_string(), error.to_string());
        assert_eq!(fixture.count("DELETE"), 1);
        assert!(connection.list_tools(BUDGET).await.is_err());
        assert_eq!(fixture.count("tools/list"), 0);
    }
}

#[tokio::test]
async fn cancelled_close_resumes_the_same_owned_join() {
    let mut fixture = Fixture::new();
    let config = fixture.http(false, "delete_hang");
    let mut connection = McpConnection::connect(&config, BUDGET).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(80), connection.close())
            .await
            .is_err()
    );
    assert!(!connection.is_local_closed());
    let error = connection.close().await.unwrap_err();
    assert!(connection.is_local_closed());
    assert_eq!(kind(&error), FailureKind::Timeout);
    assert!(error.to_string().contains("Local MCP client stopped"));
    assert_eq!(fixture.count("DELETE"), 1);
}

#[tokio::test]
async fn dispatch_marker_and_structured_uncertainty_follow_the_wire_boundary() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let fixture = Fixture::new();
    let mut connection = McpConnection::connect(&fixture.stdio(true, "normal"), BUDGET)
        .await
        .unwrap();
    let dispatched = AtomicBool::new(false);
    let error = connection
        .call_with_dispatch("not-advertised", Map::new(), BUDGET, &dispatched)
        .await
        .unwrap_err();
    assert!(!dispatched.load(Ordering::Acquire));
    assert!(!error.downcast_ref::<McpFailure>().unwrap().outcome_unknown);
    let error = connection
        .call_with_dispatch("input_required", Map::new(), BUDGET, &dispatched)
        .await
        .unwrap_err();
    assert_eq!(kind(&error), FailureKind::Protocol);
    assert!(error.to_string().contains("unsupported interactive input"));
    assert!(dispatched.load(Ordering::Acquire));
    assert!(error.downcast_ref::<McpFailure>().unwrap().outcome_unknown);
    assert_eq!(fixture.count("tools/call"), 1);
    connection.close().await.unwrap();
}

#[tokio::test]
async fn expired_or_unsupported_remote_delete_allows_local_close() {
    for mode in ["delete_expired", "delete_unsupported"] {
        let mut fixture = Fixture::new();
        let config = fixture.http(false, mode);
        let mut connection = McpConnection::connect(&config, BUDGET).await.unwrap();
        connection.close().await.unwrap();
        assert!(connection.is_closed());
        connection.close().await.unwrap();
        assert_eq!(fixture.count("DELETE"), 1);
    }
}

#[tokio::test]
async fn get_sse_responses_validate_exact_media_types_and_bound_events() {
    for mode in ["get_sse", "get_sse_mixed"] {
        let mut fixture = Fixture::new();
        let config = fixture.http(false, mode);
        let mut connection = McpConnection::connect(&config, BUDGET).await.unwrap();
        let result = connection.call("get", Map::new(), BUDGET).await.unwrap();
        assert_eq!(result["structuredContent"]["name"], "get", "{mode}");
        assert!(fixture.count("GET") > 0, "fixture never exercised GET SSE");
        connection.close().await.unwrap();
    }
    for mode in [
        "get_sse_invalid",
        "get_sse_oversize",
        "get_auth_401",
        "get_auth_403",
    ] {
        let mut fixture = Fixture::new();
        let mut config = fixture.http(false, mode);
        if let ServerConfig::Http { url, .. } = &mut config {
            url.push_str("?token=secret-query-do-not-print");
        }
        let limits = McpLimits {
            max_response_bytes: 65_536,
            ..McpLimits::default()
        };
        let mut connection = McpConnection::connect_with_limits(&config, BUDGET, limits)
            .await
            .unwrap();
        let error = connection
            .call("get", Map::new(), Duration::from_millis(800))
            .await
            .expect_err("invalid or oversized GET stream must not deliver a result");
        if mode == "get_sse_oversize" {
            assert_eq!(kind(&error), FailureKind::Transport, "{mode}: {error}");
            assert!(error.to_string().contains("SSE event exceeds"), "{error}");
            assert_eq!(fixture.count("GET"), 1, "oversize GET stream reconnected");
        }
        assert!(
            !format!("{error:?}").contains("secret"),
            "{mode}: {error:?}"
        );
        assert!(fixture.count("GET") > 0, "fixture never exercised GET SSE");
        assert_eq!(
            fixture.count("tools/call"),
            1,
            "{mode}: tool call was replayed"
        );
        connection.close().await.unwrap();
    }
}

#[tokio::test]
async fn stdio_progress_timeout_and_stderr_tail_diagnostics() {
    use mcpcli::budget::ByteBudget;
    use mcpcli::mcp::CallBudgets;
    use std::sync::atomic::AtomicBool;
    use tokio_util::sync::CancellationToken;

    let temp = tempfile::tempdir().unwrap();
    let script = temp.path().join("stdio_progress_server.py");
    std::fs::write(
        &script,
        r#"import json, sys, threading, time

mode = sys.argv[1]
if mode == "fail_handshake":
    sys.stderr.buffer.write("startup-failure-你好\n".encode("utf-8"))
    sys.stderr.buffer.flush()
    sys.exit(1)

sys.stderr.write("startup-noise-ok\n")
sys.stderr.flush()
write_lock = threading.Lock()

def send(obj):
    with write_lock:
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()

def run_call(msg_id, name, token):
    if name == "progress_ok":
        for step in range(1, 6):
            time.sleep(0.22)
            send({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {"progressToken": token, "progress": step, "total": 5}
            })
        send({
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"content": [{"type": "text", "text": "stdio-ok"}]}
        })
    elif name == "progress_silent":
        time.sleep(2.0)
    elif name == "progress_forever":
        for step in range(1, 20):
            time.sleep(0.2)
            send({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {"progressToken": token, "progress": step}
            })

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    msg_id = msg.get("id")
    if method == "server/discover":
        send({
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": "Method not found"}
        })
    elif method == "initialize":
        send({
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "stdio-progress", "version": "1.0"}
            }
        })
    elif method == "tools/list":
        send({
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "tools": [
                    {"name": "progress_ok", "inputSchema": {"type": "object"}},
                    {"name": "progress_silent", "inputSchema": {"type": "object"}},
                    {"name": "progress_forever", "inputSchema": {"type": "object"}},
                ]
            }
        })
    elif method == "tools/call":
        name = msg["params"]["name"]
        token = msg["params"].get("_meta", {}).get("progressToken")
        threading.Thread(target=run_call, args=(msg_id, name, token), daemon=True).start()
"#,
    )
    .unwrap();

    // 1. Handshake failure surfaces sanitized stderr_tail and releases ByteBudget.
    let budget = ByteBudget::new(256 * 1024);
    let fail_cfg = ServerConfig::Stdio {
        command: python(),
        args: vec![script.display().to_string(), "fail_handshake".into()],
        env: BTreeMap::new(),
        cwd: None,
        description: None,
        enabled: true,
        timeout: None,
    };
    let limits = McpLimits {
        budget: budget.clone(),
        ..McpLimits::default()
    };
    let err = match McpConnection::connect_with_limits(&fail_cfg, BUDGET, limits.clone()).await {
        Ok(_) => panic!("expected handshake failure"),
        Err(err) => err,
    };
    let fail = err.downcast_ref::<McpFailure>().unwrap();
    assert_eq!(fail.kind, FailureKind::Transport);
    assert_eq!(fail.stderr_tail.as_deref(), Some("startup-failure-你好\n"));
    assert_eq!(budget.used(), 0);

    // 2. Stdio progress reset succeeds past idle timeout without hard cap,
    //    silent tool times out, explicit hard cap cuts off continuous progress,
    //    and close() releases all budget leases including StderrCapture.
    let ok_cfg = ServerConfig::Stdio {
        command: python(),
        args: vec![script.display().to_string(), "run".into()],
        env: BTreeMap::new(),
        cwd: None,
        description: None,
        enabled: true,
        timeout: None,
    };
    let mut conn = McpConnection::connect_with_limits(&ok_cfg, BUDGET, limits)
        .await
        .unwrap();
    let dispatched = AtomicBool::new(false);
    let (val, lease) = conn
        .call_with_dispatch_leased(
            "progress_ok",
            &Map::new(),
            CallBudgets {
                pre_dispatch_deadline: tokio::time::Instant::now() + Duration::from_secs(2),
                idle: Duration::from_millis(600),
                hard: None,
            },
            &dispatched,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(val["content"][0]["text"], "stdio-ok");
    drop(val);
    drop(lease);

    let err_silent = conn
        .call_with_dispatch_leased(
            "progress_silent",
            &Map::new(),
            CallBudgets {
                pre_dispatch_deadline: tokio::time::Instant::now() + Duration::from_secs(2),
                idle: Duration::from_millis(400),
                hard: None,
            },
            &AtomicBool::new(false),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    let fail_silent = err_silent.downcast_ref::<McpFailure>().unwrap();
    assert_eq!(fail_silent.kind, FailureKind::Timeout);
    assert!(fail_silent.outcome_unknown);

    let err_capped = conn
        .call_with_dispatch_leased(
            "progress_forever",
            &Map::new(),
            CallBudgets {
                pre_dispatch_deadline: tokio::time::Instant::now() + Duration::from_secs(2),
                idle: Duration::from_millis(500),
                hard: Some(Duration::from_millis(900)),
            },
            &AtomicBool::new(false),
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    let fail_capped = err_capped.downcast_ref::<McpFailure>().unwrap();
    assert_eq!(fail_capped.kind, FailureKind::Timeout);
    assert!(fail_capped.outcome_unknown);

    conn.close().await.unwrap();
    drop(conn);
    assert_eq!(budget.used(), 0);
}

fn write_cache_test_server(dir: &std::path::Path) -> (PathBuf, PathBuf) {
    let script = dir.join("cache_server.py");
    let log = dir.join("cache_wire.log");
    std::fs::write(
        &script,
        r#"import json, sys, time

log_path = sys.argv[1]
mode = sys.argv[2]

def log(entry):
    with open(log_path, "a") as f:
        f.write(entry + "\n")

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

list_calls = 0
schema_v2 = False
beta_added = False
mid_flight_added = False

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    msg_id = msg.get("id")
    if method:
        log(method)
    if method == "server/discover":
        send({"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": "legacy"}})
    elif method == "initialize":
        send({
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {"listChanged": True}},
                "serverInfo": {"name": "cache-fixture", "version": "1.0"}
            }
        })
    elif method == "tools/list":
        list_calls += 1
        if mode == "race_list_changed":
            cursor = msg.get("params", {}).get("cursor")
            if cursor is None:
                if list_calls == 1:
                    # Emit list_changed while walk_tools is mid-flight between pages.
                    mid_flight_added = True
                    send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
                    time.sleep(0.05)
                send({
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "tools": [{"name": "alpha", "inputSchema": {"type": "object"}}],
                        "nextCursor": "p2"
                    }
                })
            else:
                tools = [{"name": "steady", "inputSchema": {"type": "object"}}]
                if mid_flight_added and list_calls > 2:
                    tools.append({"name": "mid_flight_tool", "inputSchema": {"type": "object"}})
                send({"jsonrpc": "2.0", "id": msg_id, "result": {"tools": tools}})
            continue

        if mode == "self_heal":
            if list_calls >= 2:
                beta_added = True
                schema_v2 = True
            typed_prop = {"type": "integer"} if schema_v2 else {"type": "string"}
            tools = [
                {"name": "alpha", "inputSchema": {"type": "object"}},
                {
                    "name": "typed_tool",
                    "inputSchema": {"type": "object", "properties": {"v": typed_prop}}
                }
            ]
            if beta_added:
                tools.append({"name": "beta", "inputSchema": {"type": "object"}})
            send({"jsonrpc": "2.0", "id": msg_id, "result": {"tools": tools}})
            continue

        tools = [
            {"name": "echo", "description": "x" * 1024, "inputSchema": {"type": "object"}},
            {"name": "notify_change", "inputSchema": {"type": "object"}},
            {"name": "err_header", "inputSchema": {"type": "object"}},
            {"name": "err_method", "inputSchema": {"type": "object"}},
            {"name": "err_params", "inputSchema": {"type": "object"}},
        ]
        if beta_added:
            tools.append({"name": "added_after_notify", "inputSchema": {"type": "object"}})
        send({"jsonrpc": "2.0", "id": msg_id, "result": {"tools": tools}})
    elif method == "tools/call":
        name = msg["params"]["name"]
        log("call:" + name)
        if name == "notify_change":
            beta_added = True
            send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
            send({"jsonrpc": "2.0", "id": msg_id, "result": {"content": [{"type": "text", "text": "notified"}]}})
        elif name == "err_header":
            send({"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32020, "message": "header mismatch"}})
        elif name == "err_method":
            send({"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": "method not found"}})
        elif name == "err_params":
            send({"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": "invalid params"}})
        else:
            send({"jsonrpc": "2.0", "id": msg_id, "result": {"content": [{"type": "text", "text": name}]}})
"#,
    )
    .unwrap();
    (script, log)
}

fn wire_count(log: &std::path::Path, entry: &str) -> usize {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .filter(|line| *line == entry)
        .count()
}

fn cache_server_config(
    script: &std::path::Path,
    log: &std::path::Path,
    mode: &str,
) -> ServerConfig {
    ServerConfig::Stdio {
        command: python(),
        args: vec![
            script.display().to_string(),
            log.display().to_string(),
            mode.into(),
        ],
        env: BTreeMap::new(),
        cwd: None,
        description: None,
        enabled: true,
        timeout: None,
    }
}

#[tokio::test]
async fn tool_cache_reuses_catalog_across_calls_handles_refresh_and_list_changed() {
    use mcpcli::mcp::{CallBudgets, CallOptions};
    use std::sync::atomic::AtomicBool;
    use tokio::time::Instant;
    use tokio_util::sync::CancellationToken;

    let temp = tempfile::tempdir().unwrap();
    let (script, log) = write_cache_test_server(temp.path());
    let cfg = cache_server_config(&script, &log, "normal");
    let mut conn = McpConnection::connect(&cfg, BUDGET).await.unwrap();

    // 10 consecutive calls should only trigger a single tools/list round trip.
    for _ in 0..10 {
        let res = conn.call("echo", Map::new(), BUDGET).await.unwrap();
        assert_eq!(res["content"][0]["text"], "echo");
    }
    assert_eq!(wire_count(&log, "tools/list"), 1);
    assert_eq!(wire_count(&log, "tools/call"), 10);

    // Explicit refresh bypasses the fresh cache on both list and call paths.
    let _ = conn
        .list_tools_with_refresh(false, Instant::now() + BUDGET)
        .await
        .unwrap();
    assert_eq!(wire_count(&log, "tools/list"), 1);
    let _ = conn
        .list_tools_with_refresh(true, Instant::now() + BUDGET)
        .await
        .unwrap();
    assert_eq!(wire_count(&log, "tools/list"), 2);
    let dispatched = AtomicBool::new(false);
    let _ = conn
        .call_with_options_leased(
            "echo",
            &Map::new(),
            CallOptions {
                refresh: true,
                ..Default::default()
            },
            CallBudgets {
                pre_dispatch_deadline: Instant::now() + BUDGET,
                idle: BUDGET,
                hard: None,
            },
            &dispatched,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(wire_count(&log, "tools/list"), 3);

    // ToolListChangedNotification clears cache immediately and preserves take_tools_changed().
    conn.call("notify_change", Map::new(), BUDGET)
        .await
        .unwrap();
    wait_until(|| conn.take_tools_changed()).await;
    assert!(!conn.take_tools_changed());
    let tools = conn.list_tools(BUDGET).await.unwrap();
    assert!(tools.iter().any(|t| t["name"] == "added_after_notify"));
    assert_eq!(wire_count(&log, "tools/list"), 4);

    conn.close().await.unwrap();
}

#[tokio::test]
async fn tool_cache_avoids_storing_snapshot_when_list_changed_arrives_during_walk() {
    let temp = tempfile::tempdir().unwrap();
    let (script, log) = write_cache_test_server(temp.path());
    let cfg = cache_server_config(&script, &log, "race_list_changed");
    let mut conn = McpConnection::connect(&cfg, BUDGET).await.unwrap();

    // First walk receives list_changed between page 1 and page 2, so it must not cache.
    let first = conn.list_tools(BUDGET).await.unwrap();
    assert!(!first.iter().any(|t| t["name"] == "mid_flight_tool"));
    assert_eq!(wire_count(&log, "tools/list"), 2);

    // Next read without --refresh must re-fetch and observe the new tool.
    let second = conn.list_tools(BUDGET).await.unwrap();
    assert!(second.iter().any(|t| t["name"] == "mid_flight_tool"));
    assert_eq!(wire_count(&log, "tools/list"), 4);

    // Now stable: subsequent read hits cache.
    let third = conn.list_tools(BUDGET).await.unwrap();
    assert!(third.iter().any(|t| t["name"] == "mid_flight_tool"));
    assert_eq!(wire_count(&log, "tools/list"), 4);

    conn.close().await.unwrap();
}

#[tokio::test]
async fn call_self_heals_unknown_tool_and_schema_mismatch_at_most_once() {
    use mcpcli::mcp::{CallBudgets, CallOptions};
    use mcpcli::schema::{ExpectedSchema, SchemaMode};
    use std::sync::atomic::AtomicBool;
    use tokio::time::Instant;
    use tokio_util::sync::CancellationToken;

    let temp = tempfile::tempdir().unwrap();
    let (script, log) = write_cache_test_server(temp.path());
    let cfg = cache_server_config(&script, &log, "self_heal");
    let mut conn = McpConnection::connect(&cfg, BUDGET).await.unwrap();

    // Populate initial cache (only alpha + typed_tool with string schema).
    let initial = conn.list_tools(BUDGET).await.unwrap();
    assert!(!initial.iter().any(|t| t["name"] == "beta"));
    assert_eq!(wire_count(&log, "tools/list"), 1);

    // Calling "beta" hits stale cache, refreshes once, discovers "beta", and dispatches.
    let res = conn.call("beta", Map::new(), BUDGET).await.unwrap();
    assert_eq!(res["content"][0]["text"], "beta");
    assert_eq!(wire_count(&log, "tools/list"), 2);
    assert_eq!(wire_count(&log, "call:beta"), 1);

    // Calling a nonexistent tool refreshes at most once and returns outcome_unknown = false.
    let dispatched = AtomicBool::new(false);
    let missing_err = conn
        .call_with_dispatch("does_not_exist", Map::new(), BUDGET, &dispatched)
        .await
        .unwrap_err();
    let missing_fail = missing_err.downcast_ref::<McpFailure>().unwrap();
    assert!(!missing_fail.outcome_unknown);
    assert!(!dispatched.load(std::sync::atomic::Ordering::Acquire));
    assert_eq!(wire_count(&log, "tools/list"), 3);
    assert_eq!(wire_count(&log, "call:does_not_exist"), 0);

    conn.close().await.unwrap();

    // Fresh connection for --schema self-heal tests.
    let temp2 = tempfile::tempdir().unwrap();
    let (script2, log2) = write_cache_test_server(temp2.path());
    let cfg2 = cache_server_config(&script2, &log2, "self_heal");
    let mut conn2 = McpConnection::connect(&cfg2, BUDGET).await.unwrap();
    let _ = conn2.list_tools(BUDGET).await.unwrap();
    assert_eq!(wire_count(&log2, "tools/list"), 1);

    // Expected integer schema mismatches cached string schema -> refreshes once -> succeeds.
    let v2_schema = ExpectedSchema {
        input_schema: json!({"type": "object", "properties": {"v": {"type": "integer"}}}),
        output_schema: None,
        has_tool_envelope: false,
        mode: SchemaMode::Exact,
    };
    let dispatched = AtomicBool::new(false);
    let outcome = conn2
        .call_with_options_leased(
            "typed_tool",
            &Map::new(),
            CallOptions {
                expected_schema: Some(&v2_schema),
                ..Default::default()
            },
            CallBudgets {
                pre_dispatch_deadline: Instant::now() + BUDGET,
                idle: BUDGET,
                hard: None,
            },
            &dispatched,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(matches!(outcome, mcpcli::mcp::CallOutcome::Complete { .. }));
    assert_eq!(wire_count(&log2, "tools/list"), 2);
    assert_eq!(wire_count(&log2, "call:typed_tool"), 1);

    // Expected boolean schema still mismatches after single refresh -> exit 2 schema_mismatch.
    let bad_schema = ExpectedSchema {
        input_schema: json!({"type": "object", "properties": {"v": {"type": "boolean"}}}),
        output_schema: None,
        has_tool_envelope: false,
        mode: SchemaMode::Exact,
    };
    let dispatched2 = AtomicBool::new(false);
    let err = match conn2
        .call_with_options_leased(
            "typed_tool",
            &Map::new(),
            CallOptions {
                expected_schema: Some(&bad_schema),
                ..Default::default()
            },
            CallBudgets {
                pre_dispatch_deadline: Instant::now() + BUDGET,
                idle: BUDGET,
                hard: None,
            },
            &dispatched2,
            CancellationToken::new(),
        )
        .await
    {
        Ok(_) => panic!("expected schema_mismatch"),
        Err(err) => err,
    };
    assert_eq!(err.code, 2);
    assert_eq!(err.kind, "schema_mismatch");
    assert!(!err.outcome_unknown);
    assert!(!dispatched2.load(std::sync::atomic::Ordering::Acquire));
    assert_eq!(wire_count(&log2, "tools/list"), 3);
    assert_eq!(wire_count(&log2, "call:typed_tool"), 1);

    conn2.close().await.unwrap();
}

#[tokio::test]
async fn post_dispatch_rpc_errors_clear_cache_without_replaying_call() {
    for (tool_name, expected_code) in [
        ("err_header", -32020),
        ("err_method", -32601),
        ("err_params", -32602),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let (script, log) = write_cache_test_server(temp.path());
        let cfg = cache_server_config(&script, &log, "normal");
        let mut conn = McpConnection::connect(&cfg, BUDGET).await.unwrap();

        let _ = conn.list_tools(BUDGET).await.unwrap();
        assert_eq!(wire_count(&log, "tools/list"), 1);

        let err = conn.call(tool_name, Map::new(), BUDGET).await.unwrap_err();
        let fail = err.downcast_ref::<McpFailure>().unwrap();
        assert!(
            fail.outcome_unknown,
            "{tool_name} must remain outcome_unknown"
        );
        assert_eq!(
            fail.rpc_error.as_ref().and_then(|v| v["code"].as_i64()),
            Some(expected_code)
        );
        // Must not replay the dispatched call.
        assert_eq!(wire_count(&log, &format!("call:{tool_name}")), 1);

        // Cache was cleared, so next list_tools fetches fresh catalog.
        let _ = conn.list_tools(BUDGET).await.unwrap();
        assert_eq!(wire_count(&log, "tools/list"), 2);

        conn.close().await.unwrap();
    }
}

#[tokio::test]
async fn tool_cache_respects_half_budget_guardrail_and_charges_clones() {
    use mcpcli::budget::ByteBudget;
    use mcpcli::mcp::McpOpError;

    let temp = tempfile::tempdir().unwrap();
    let (script, log) = write_cache_test_server(temp.path());
    let cfg = cache_server_config(&script, &log, "normal");

    let budget = ByteBudget::new(128 * 1024);
    let limits = McpLimits {
        budget: budget.clone(),
        ..McpLimits::default()
    };
    let mut conn = McpConnection::connect_with_limits(&cfg, BUDGET, limits)
        .await
        .unwrap();

    // Hold > 50% of budget externally: catalog must not be stored in cache.
    let pressure = budget.try_acquire(70 * 1024).unwrap();
    let before = budget.used();
    let tools = conn.list_tools(BUDGET).await.unwrap();
    assert!(!tools.is_empty());
    drop(tools);
    assert_eq!(
        budget.used(),
        before,
        "catalog must not be cached when budget.used() > budget.limit() / 2"
    );
    assert_eq!(wire_count(&log, "tools/list"), 1);

    // Second call under pressure must miss cache and re-fetch.
    let _ = conn.list_tools(BUDGET).await.unwrap();
    assert_eq!(wire_count(&log, "tools/list"), 2);

    // Release pressure: next list stores in cache, and cloning charges ByteBudget.
    drop(pressure);
    let baseline = budget.used();
    let pages = conn.list_tool_pages(BUDGET).await.unwrap();
    let with_clone = budget.used();
    drop(pages);
    let cached_only = budget.used();
    assert!(cached_only > baseline, "catalog should now be cached");
    assert!(
        with_clone > cached_only,
        "cloned pages must acquire their own ByteLease"
    );
    assert_eq!(wire_count(&log, "tools/list"), 3);

    // Exhaust remaining budget so cloning cached pages fails with memory_limit_exceeded.
    let remaining = budget.limit() - budget.used();
    let filler = budget.try_acquire(remaining.saturating_sub(16)).unwrap();
    let err = conn.list_tool_pages(BUDGET).await.unwrap_err();
    let op_err = err
        .downcast_ref::<McpOpError>()
        .expect("expected McpOpError on clone budget exhaustion");
    assert_eq!(op_err.code, 1);
    assert_eq!(op_err.kind, "memory_limit_exceeded");
    let daemon_failure = mcpcli::daemon::mcp_error_for_server(err, false, Some("srv"));
    assert_eq!(daemon_failure.code, 1);
    assert_eq!(daemon_failure.kind, "memory_limit_exceeded");
    drop(filler);

    conn.close().await.unwrap();
    drop(conn);
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn resources_list_and_read_attach_stderr_tail_on_server_crash() {
    use tokio::time::Instant;

    let temp = tempfile::tempdir().unwrap();
    let script = temp.path().join("crash_resources.py");
    std::fs::write(
        &script,
        r#"import json, sys

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    msg_id = msg.get("id")
    if method == "server/discover":
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": "not supported"}
        }) + "\n")
        sys.stdout.flush()
    elif method == "initialize":
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": "2026-07-28",
                "capabilities": {"resources": {}},
                "serverInfo": {"name": "res-crash", "version": "1.0"}
            }
        }) + "\n")
        sys.stdout.flush()
    elif method in ("resources/list", "resources/read"):
        sys.stderr.write(f"fatal crash on {method}\n")
        sys.stderr.flush()
        sys.exit(1)
"#,
    )
    .unwrap();

    let cfg = ServerConfig::Stdio {
        command: python(),
        args: vec![script.display().to_string()],
        env: BTreeMap::new(),
        cwd: None,
        description: None,
        enabled: true,
        timeout: None,
    };

    let mut conn_list = McpConnection::connect(&cfg, BUDGET).await.unwrap();
    let err = conn_list
        .list_resources(Instant::now() + BUDGET)
        .await
        .unwrap_err();
    assert!(
        err.stderr_tail
            .as_deref()
            .is_some_and(|s| s.contains("fatal crash on resources/list")),
        "expected stderr_tail on list_resources crash, got: {err:?}"
    );
    let _ = conn_list.close().await;

    let mut conn_read = McpConnection::connect(&cfg, BUDGET).await.unwrap();
    let err = conn_read
        .read_resource_raw("file:///boom.txt", Instant::now() + BUDGET)
        .await
        .unwrap_err();
    assert!(
        err.stderr_tail
            .as_deref()
            .is_some_and(|s| s.contains("fatal crash on resources/read")),
        "expected stderr_tail on read_resource_raw crash, got: {err:?}"
    );
    let _ = conn_read.close().await;
}

#[tokio::test]
async fn direct_daemon_ipc_rejects_bad_json_null_schema_and_skills_traversal_without_spawning() {
    use mcpcli::{
        config::LoadedConfig,
        daemon::{DaemonOptions, run_with_options},
        ipc::Operation,
        platform::local,
        runtime::{self, Paths, State},
        schema::{ExpectedSchema, SchemaMode},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[cfg(all(unix, not(target_os = "android")))]
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    #[cfg(any(target_os = "android", windows))]
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("spawned.marker");
    let script = temp.path().join("sentinel_server.py");
    std::fs::write(
        &script,
        format!(
            "import pathlib, sys\npathlib.Path(r'{}').write_text('spawned')\nsys.exit(1)\n",
            marker.display()
        ),
    )
    .unwrap();

    let cfg_path = temp.path().join("mcpcli.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "servers": {
                "sentinel": {
                    "transport": "stdio",
                    "command": python(),
                    "args": [script.display().to_string()]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let loaded = LoadedConfig::load(&cfg_path).unwrap();
    let paths = Paths::with_root(loaded.path.clone(), "ipc-sec", &temp.path().join("run")).unwrap();
    let daemon_paths = paths.clone();
    let daemon_cfg = loaded.clone();
    let daemon_task = tokio::spawn(async move {
        run_with_options(daemon_paths, daemon_cfg, DaemonOptions::default()).await
    });

    wait_until(|| State::load(&paths).ok().flatten().is_some() && paths.socket.exists()).await;

    // 1. Direct raw IPC frames: duplicate keys, lossy float, >64 nesting, and unknown schema field.
    let deep = format!("{}0{}", "[".repeat(65), "]".repeat(65));
    let raw_frames = [
        format!(
            r#"{{"protocol":7,"protocol":7,"namespace":{:?},"build":{:?},"digest":{:?},"timeout_ms":2000,"deadline_ms":999999999999,"operation":{{"op":"status"}}}}"#,
            paths.namespace, paths.build, loaded.digest
        ),
        format!(
            r#"{{"protocol":7,"namespace":{:?},"build":{:?},"digest":{:?},"timeout_ms":2000,"deadline_ms":999999999999,"operation":{{"op":"call","server":"sentinel","tool":"t","arguments":{{"x":0.1234567890123456789012345}},"inline_media":false}}}}"#,
            paths.namespace, paths.build, loaded.digest
        ),
        format!(
            r#"{{"protocol":7,"namespace":{:?},"build":{:?},"digest":{:?},"timeout_ms":2000,"deadline_ms":999999999999,"operation":{{"op":"call","server":"sentinel","tool":"t","arguments":{{"x":{deep}}},"inline_media":false}}}}"#,
            paths.namespace, paths.build, loaded.digest
        ),
        format!(
            r#"{{"protocol":7,"namespace":{:?},"build":{:?},"digest":{:?},"timeout_ms":2000,"deadline_ms":999999999999,"operation":{{"op":"call","server":"sentinel","tool":"t","arguments":{{}},"inline_media":false,"expected_schema":{{"input_schema":{{"type":"object"}},"extra":1}}}}"#,
            paths.namespace, paths.build, loaded.digest
        ),
    ];
    for raw in &raw_frames {
        let mut conn = local::connect(paths.socket.as_os_str()).await.unwrap();
        conn.write_all(&(raw.len() as u32).to_le_bytes())
            .await
            .unwrap();
        conn.write_all(raw.as_bytes()).await.unwrap();
        conn.flush().await.unwrap();
        let mut buf = [0u8; 16];
        let n = conn.read(&mut buf).await.unwrap_or(0);
        assert_eq!(n, 0, "daemon must drop invalid raw request frame cleanly");
    }

    // 2. Direct IPC operations rejected by App::validate before spawning the stdio server.
    let bad_ops = [
        (
            Operation::Call {
                server: "sentinel".into(),
                tool: "echo".into(),
                arguments: Map::new(),
                inline_media: false,
                detach: false,
                expected_schema: Some(ExpectedSchema {
                    input_schema: serde_json::Value::Null,
                    output_schema: None,
                    has_tool_envelope: false,
                    mode: SchemaMode::Exact,
                }),
                refresh: false,
            },
            "schema",
        ),
        (
            Operation::SkillsGet {
                server: "sentinel".into(),
                selector: "../escape".into(),
            },
            "invalid_skill_uri",
        ),
        (
            Operation::SkillsFiles {
                server: "sentinel".into(),
                selector: "demo".into(),
                dir: Some("../escape".into()),
            },
            "invalid_skill_path",
        ),
        (
            Operation::SkillsRead {
                server: "sentinel".into(),
                selector: "demo".into(),
                path: "../secret.md".into(),
                inline_media: false,
            },
            "invalid_skill_path",
        ),
        (
            Operation::SkillsRead {
                server: "sentinel".into(),
                selector: "demo".into(),
                path: "refs\\secret.md".into(),
                inline_media: false,
            },
            "invalid_skill_path",
        ),
        (
            Operation::ToolsGrep {
                pattern: "a\0b".into(),
                servers: vec!["sentinel".into()],
                connected_only: false,
                case_sensitive: false,
                limit: 10,
                refresh: false,
            },
            "invalid_pattern",
        ),
    ];

    for (op, expected_kind) in bad_ops {
        let req = paths
            .request(&loaded.digest, op, Duration::from_secs(3))
            .unwrap();
        let err = runtime::exchange(&paths, &req)
            .await
            .unwrap_err()
            .downcast::<mcpcli::ipc::Failure>()
            .unwrap();
        assert_eq!(err.code, 2);
        assert_eq!(err.kind, expected_kind);
    }

    assert!(
        !marker.exists(),
        "rejected IPC requests must never cold-start the configured stdio server"
    );

    let stop_req = paths
        .request("", Operation::Stop, Duration::from_secs(3))
        .unwrap();
    let (stop_resp, _lease) = runtime::exchange(&paths, &stop_req).await.unwrap();
    assert_eq!(stop_resp.result.unwrap()["stopping"], true);
    daemon_task.await.unwrap().unwrap();
}
