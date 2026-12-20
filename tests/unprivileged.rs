//! Cross-platform standard-account (unprivileged) contract tests for mcpcli.
//!
//! Run exclusively through `scripts/ci/run-unix-unprivileged.sh` or
//! `scripts/ci/run-windows-unprivileged.ps1`, which supply the `MCPCLI_UNPRIV_*` fixtures.
//! Tests are intentionally NOT marked `#[ignore]` to satisfy `run-tests.py`'s ignored gate;
//! `run-tests.py` excludes the `unprivileged` target by default.

#[cfg(all(windows, target_env = "msvc", feature = "legacy-windows"))]
#[path = "../src/platform/win7_ole32_thunk.rs"]
mod win7_ole32_thunk;

use mcpcli::{budget::ByteBudget, media::MediaStore, platform};
use serde_json::json;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, BufReader};

const FOREIGN_SENTINEL: &str = "foreign-sentinel\n";
const RO_SENTINEL: &str = "readonly-sentinel\n";
const TINY_PNG_BASE64: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";

struct FixtureEnv {
    bin: PathBuf,
    expected_user: String,
    work_dir: PathBuf,
    foreign_dir: PathBuf,
    foreign_file: PathBuf,
    ro_dir: PathBuf,
    sticky_dir: PathBuf,
}

impl FixtureEnv {
    fn default_runtime(&self) -> PathBuf {
        let stage = self.work_dir.parent().unwrap();
        #[cfg(unix)]
        let expected = stage
            .join("tmp")
            .join(format!("mcpcli-{}", platform::uid()));
        #[cfg(windows)]
        let expected = stage.join("localappdata").join("mcpcli");
        assert_eq!(platform::default_runtime().unwrap(), expected);
        assert!(
            !expected.try_exists().unwrap(),
            "a previous test left its runtime behind"
        );
        expected
    }

    fn from_env() -> Self {
        let req = |name: &str| {
            std::env::var(name).unwrap_or_else(|_| {
                panic!(
                    "missing required env var {name}; run via scripts/ci/run-unix-unprivileged.sh or run-windows-unprivileged.ps1"
                )
            })
        };
        let raw_work = PathBuf::from(req("MCPCLI_UNPRIV_WORK_DIR"));
        let work_dir = fs::canonicalize(raw_work).unwrap();
        Self {
            bin: PathBuf::from(req("MCPCLI_UNPRIV_BIN")),
            expected_user: req("MCPCLI_UNPRIV_USER"),
            work_dir,
            foreign_dir: PathBuf::from(req("MCPCLI_UNPRIV_FOREIGN_DIR")),
            foreign_file: PathBuf::from(req("MCPCLI_UNPRIV_FOREIGN_FILE")),
            ro_dir: PathBuf::from(req("MCPCLI_UNPRIV_RO_DIR")),
            sticky_dir: PathBuf::from(req("MCPCLI_UNPRIV_STICKY_DIR")),
        }
    }
}

// Only the test account can remove its private directories after a failed assertion.
// Declare this guard before the daemon stop guard so shutdown runs first.
struct RemoveOnPanic<'a>(&'a Path);

impl Drop for RemoveOnPanic<'_> {
    fn drop(&mut self) {
        if std::thread::panicking()
            && let Err(error) = fs::remove_dir_all(self.0)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("cannot remove test directory {:?}: {error}", self.0);
        }
    }
}

fn run_cli(bin: &Path, args: &[&str], runtime_dir: &Path, config: Option<&Path>) -> Output {
    let mut cmd = Command::new(bin);
    cmd.env("MCPCLI_RUNTIME_DIR", runtime_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(cfg) = config {
        cmd.arg("--config").arg(cfg);
    }
    cmd.args(args);
    cmd.output().expect("spawn mcpcli")
}

fn clock_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn python_cmd() -> String {
    std::env::var("MCPCLI_TEST_PYTHON")
        .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into())
}

fn assert_no_temp_or_lock_residue(dir: &Path) {
    for entry in fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        assert!(
            !name.contains(".tmp") && !name.ends_with(".lock"),
            "unexpected leftover staging/lock file in {}: {name}",
            dir.display()
        );
    }
}

fn unique_sub(parent: &Path, label: &str) -> PathBuf {
    let dir = parent.join(format!("{label}-{}", std::process::id()));
    fs::create_dir(&dir).expect("create test subdir");
    dir
}

#[test]
fn identity_is_unprivileged() {
    let env = FixtureEnv::from_env();
    #[cfg(unix)]
    {
        // SAFETY: POSIX identity getters take no preconditions.
        let uid = unsafe { libc::getuid() };
        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };
        assert_ne!(uid, 0, "real uid must not be root");
        assert_eq!(uid, euid);
        assert_eq!(uid.to_string(), std::env::var("MCPCLI_UNPRIV_UID").unwrap());
        assert_ne!(egid, 0, "effective gid must not be root");
        let user_env = std::env::var("USER").unwrap_or_default();
        assert_eq!(
            user_env, env.expected_user,
            "USER env should match ephemeral standard user"
        );
        // SAFETY: the single-threaded launcher copies the name before any further passwd lookup.
        let pw = unsafe { libc::getpwuid(euid) };
        assert!(!pw.is_null(), "getpwuid(euid) must resolve");
        let pw_name = unsafe { std::ffi::CStr::from_ptr((*pw).pw_name) }
            .to_string_lossy()
            .into_owned();
        assert_eq!(pw_name, env.expected_user);
    }
    #[cfg(windows)]
    {
        assert!(!platform::local::is_elevated().unwrap());
        let sid = platform::local::user_sid().unwrap();
        assert_eq!(sid, std::env::var("MCPCLI_UNPRIV_SID").unwrap());
        assert_ne!(sid, "S-1-5-18");
        assert!(
            std::env::var("USERNAME")
                .unwrap()
                .eq_ignore_ascii_case(&env.expected_user)
        );
        assert_standard_groups();
    }
}

#[cfg(windows)]
fn assert_standard_groups() {
    use std::mem::offset_of;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Security::{
        GetTokenInformation, IsWellKnownSid, SID_AND_ATTRIBUTES, TOKEN_GROUPS, TOKEN_QUERY,
        TokenGroups, WinBuiltinAdministratorsSid, WinBuiltinUsersSid,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut raw = std::ptr::null_mut();
    // SAFETY: query only this process, with space to receive the token handle.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) };
    assert_ne!(opened, 0, "{}", std::io::Error::last_os_error());
    // SAFETY: a successful OpenProcessToken transfers ownership of the handle.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut needed = 0;
    // SAFETY: a null buffer with zero length requests the size of the token data.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenGroups,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    assert!(needed as usize >= size_of::<TOKEN_GROUPS>());
    let mut buffer = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    // SAFETY: the token stays open and the aligned buffer holds at least needed bytes.
    let filled = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenGroups,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    assert_ne!(filled, 0, "{}", std::io::Error::last_os_error());
    let offset = offset_of!(TOKEN_GROUPS, Groups);
    // SAFETY: the successful call wrote a TOKEN_GROUPS header and a variable-length array.
    let count = unsafe { (*buffer.as_ptr().cast::<TOKEN_GROUPS>()).GroupCount as usize };
    assert!(offset + count * size_of::<SID_AND_ATTRIBUTES>() <= needed as usize);
    // SAFETY: the array fits in buffer and the SID pointers stay valid for its lifetime.
    let entries = unsafe {
        std::slice::from_raw_parts(
            buffer
                .as_ptr()
                .byte_add(offset)
                .cast::<SID_AND_ATTRIBUTES>(),
            count,
        )
    };
    // Check every SID, including groups marked SE_GROUP_USE_FOR_DENY_ONLY.
    let has = |kind| {
        // SAFETY: each SID belongs to the live token information buffer.
        entries
            .iter()
            .any(|entry| unsafe { IsWellKnownSid(entry.Sid, kind) != 0 })
    };
    assert!(has(WinBuiltinUsersSid), "missing Users group");
    assert!(
        !has(WinBuiltinAdministratorsSid),
        "Administrators group present"
    );
}

#[cfg(windows)]
fn file_index(path: &Path) -> u64 {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let file = platform::open_private_file(path).unwrap();
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle remains live and the output buffer has the documented type.
    assert_ne!(
        unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) },
        0
    );
    (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow)
}

#[cfg(unix)]
fn file_index(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).unwrap().ino()
}

fn write_mock(case_dir: &Path) -> PathBuf {
    fs::write(
        case_dir.join("mock_mcp.py"),
        r#"import json, sys

def reply(msg):
    mid = msg.get("id")
    method = msg.get("method", "")
    if method == "server/discover":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "error": {"code": -32601, "message": "method not found"},
        }
    elif method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock", "version": "1.0.0"},
            },
        }
    elif method == "notifications/initialized":
        return None
    elif method == "tools/list":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "tools": [
                    {
                        "name": "echo",
                        "description": "Echo text",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"text": {"type": "string"}},
                        },
                    }
                ]
            },
        }
    elif method == "tools/call":
        text = (msg.get("params") or {}).get("arguments", {}).get("text", "")
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "content": [{"type": "text", "text": f"echo:{text}"}],
            },
        }
    else:
        resp = {"jsonrpc": "2.0", "id": mid, "result": {}}
    return resp

if len(sys.argv) == 1:
    for line in sys.stdin:
        response = reply(json.loads(line))
        if response is not None:
            print(json.dumps(response), flush=True)
else:
    from http.server import BaseHTTPRequestHandler, HTTPServer
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            response = reply(message)
            if response is None:
                self.send_response(202)
                self.end_headers()
                return
            body = json.dumps(response).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self.send_error(405)

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as http:
        print("http://127.0.0.1:%d/mcp" % http.server_port, flush=True)
        http.serve_forever()
"#,
    )
    .unwrap();

    case_dir.join("mock_mcp.py")
}

#[tokio::test]
async fn ordinary_operations() {
    let env = FixtureEnv::from_env();
    let case_dir = unique_sub(&env.work_dir, "ordinary");
    let _case_cleanup = RemoveOnPanic(&case_dir);
    let runtime_dir = env.default_runtime();
    let _runtime_cleanup = RemoveOnPanic(&runtime_dir);
    platform::private_dir(&runtime_dir).expect("create private runtime dir");

    let skills_dir = case_dir.join("skills");
    let sample_skill = skills_dir.join("demo-skill");
    fs::create_dir_all(&sample_skill).unwrap();
    fs::write(
        sample_skill.join("SKILL.md"),
        "---\nname: demo-skill\ndescription: Unprivileged test skill\n---\n\nDemo skill body.\n",
    )
    .unwrap();

    let server_script = write_mock(&case_dir);
    let mut http = tokio::process::Command::new(python_cmd())
        .kill_on_drop(true)
        .arg(&server_script)
        .arg("http")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(http.stdout.take().unwrap()).lines();
    let url = tokio::time::timeout(Duration::from_secs(30), lines.next_line())
        .await
        .expect("local HTTP server did not start")
        .unwrap()
        .unwrap();
    let cfg_path = case_dir.join("mcp.json");
    let cfg = json!({
        "skills": ["skills"],
        "servers": {
            "http": {"transport": "http", "url": url},
            "mock": {
                "transport": "stdio",
                "command": python_cmd(),
                "args": [server_script.to_string_lossy()]
            }
        }
    });
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();

    let out = run_cli(
        &env.bin,
        &["--oneshot", "call", "http", "echo", "text=local-http"],
        &runtime_dir,
        Some(&cfg_path),
    );
    http.kill().await.unwrap();
    assert!(out.status.success(), "local HTTP call: {out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("echo:local-http"));

    let out = run_cli(
        &env.bin,
        &["config", "validate"],
        &runtime_dir,
        Some(&cfg_path),
    );
    assert!(
        out.status.success(),
        "config validate failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = run_cli(&env.bin, &["catalog"], &runtime_dir, Some(&cfg_path));
    assert!(
        out.status.success(),
        "catalog failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let catalog_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        catalog_stdout.contains("mock"),
        "catalog output missing mock server: {catalog_stdout}"
    );

    let out = run_cli(&env.bin, &["skills", "list"], &runtime_dir, Some(&cfg_path));
    assert!(out.status.success(), "skills list: {out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("demo-skill"));
    let out = run_cli(
        &env.bin,
        &["skills", "show", "demo-skill"],
        &runtime_dir,
        Some(&cfg_path),
    );
    assert!(out.status.success(), "skills show: {out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("Demo skill body."));

    let out = run_cli(
        &env.bin,
        &["--oneshot", "call", "mock", "echo", "text=unpriv-ok"],
        &runtime_dir,
        Some(&cfg_path),
    );
    assert!(
        out.status.success(),
        "call failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let call_out = String::from_utf8_lossy(&out.stdout);
    assert!(
        call_out.contains("echo:unpriv-ok"),
        "unexpected call output: {call_out}"
    );

    let media_dir = case_dir.join("media");
    let store = MediaStore::with_options(
        media_dir.clone(),
        1024 * 1024,
        1000,
        Duration::from_secs(5),
        Arc::new(|| Ok(clock_ms())),
    );
    let budget = ByteBudget::new(1024 * 1024);
    let mut payload = json!({
        "content": [
            {
                "type": "image",
                "mimeType": "image/png",
                "data": TINY_PNG_BASE64,
            }
        ]
    });
    let mut lease = budget.empty_lease();
    let batch = store
        .extract_and_save(&mut payload, &mut lease, &budget)
        .await
        .expect("MediaStore extract_and_save");
    batch.expect("one saved image").complete().await.unwrap();
    let path = Path::new(payload["savedMedia"][0]["savedPath"].as_str().unwrap());
    assert!(
        path.canonicalize()
            .unwrap()
            .starts_with(media_dir.canonicalize().unwrap())
    );
    let bytes = fs::read(path).unwrap();
    assert_eq!(payload["savedMedia"][0]["bytes"], bytes.len());
    assert_eq!(
        platform::digest(&bytes),
        "431ced6916a2a21a156e38701afe55bbd7f88969fbbfc56d7fe099d47f265460"
    );

    // Logout updates the v1 store through the same atomic replacement used by login.
    let creds_path = runtime_dir.join("credentials.json");
    let seeded = json!({"version":1, "resources": { (url.clone()): {
        "resource":url, "issuer":url, "token_endpoint":url,
        "client_id":"fixture", "access_token":"local-fixture", "scopes":[]
    }}});
    let mut file = platform::new_private_file(&creds_path).unwrap();
    file.write_all(&serde_json::to_vec(&seeded).unwrap())
        .unwrap();
    file.sync_all().unwrap();
    drop(file);
    let previous = file_index(&creds_path);
    let out = run_cli(
        &env.bin,
        &["auth", "logout", "http"],
        &runtime_dir,
        Some(&cfg_path),
    );
    assert!(out.status.success(), "logout: {out:?}");
    assert_ne!(
        file_index(&creds_path),
        previous,
        "logout must replace the store atomically"
    );
    let saved = platform::open_private_file(&creds_path).unwrap();
    assert_eq!(
        serde_json::from_reader::<_, serde_json::Value>(saved).unwrap(),
        json!({"version":1,"resources":{}})
    );
    for name in [
        ".credentials.json.lock".to_string(),
        format!(".oauth-{}.lock", platform::digest(url.as_bytes())),
    ] {
        let path = runtime_dir.join(name);
        assert!(path.is_file());
        drop(
            mcpcli::runtime::Lock::try_acquire(&path)
                .unwrap()
                .expect("released credential lock"),
        );
        fs::remove_file(path).unwrap();
    }
    assert_no_temp_or_lock_residue(&runtime_dir);
    fs::remove_dir_all(&runtime_dir).unwrap();
    fs::remove_dir_all(&case_dir).unwrap();
}

#[tokio::test]
async fn daemon_lifecycle_and_peer_check() {
    let env = FixtureEnv::from_env();
    let case_dir = unique_sub(&env.work_dir, "daemon");
    let _case_cleanup = RemoveOnPanic(&case_dir);
    let runtime_dir = env.default_runtime();
    let _runtime_cleanup = RemoveOnPanic(&runtime_dir);
    let cfg_path = case_dir.join("mcp.json");
    let server = write_mock(&case_dir);
    fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({"servers":{"mock":{
            "transport":"stdio", "command":python_cmd(), "args":[server]
        }}}))
        .unwrap(),
    )
    .unwrap();

    #[cfg(unix)]
    {
        let path = std::env::var_os("MCPCLI_UNPRIV_PEER").unwrap();
        let peer = platform::local::connect(&path).await.unwrap();
        assert_eq!(peer.peer_cred().unwrap().uid(), 0);
        let error = platform::validate_server(&peer).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("different user"));
    }

    struct StopOnFailure(Command);
    impl Drop for StopOnFailure {
        fn drop(&mut self) {
            if std::thread::panicking() {
                let _ = self.0.output();
            }
        }
    }
    let mut stop = StopOnFailure(Command::new(&env.bin));
    stop.0
        .env_remove("MCPCLI_RUNTIME_DIR")
        .arg("--config")
        .arg(&cfg_path)
        .args(["daemon", "stop"]);
    let out = Command::new(&env.bin)
        .env_remove("MCPCLI_RUNTIME_DIR")
        .arg("--config")
        .arg(&cfg_path)
        .args(["call", "mock", "echo", "text=on-demand"])
        .output()
        .unwrap();
    assert!(out.status.success(), "on-demand call: {out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("echo:on-demand"));
    assert!(runtime_dir.is_dir());
    let out = run_cli(
        &env.bin,
        &["--json", "daemon", "status"],
        &runtime_dir,
        Some(&cfg_path),
    );
    assert!(out.status.success(), "status: {out:?}");
    let status: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(status["running"], true, "{status}");
    let namespace = runtime_dir.join(status["namespace"].as_str().unwrap());

    // Reload
    let out = run_cli(
        &env.bin,
        &["daemon", "reload"],
        &runtime_dir,
        Some(&cfg_path),
    );
    assert!(
        out.status.success(),
        "daemon reload failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Restart (also exercises Unix SO_PEERCRED / Windows verify_peer on IPC)
    let out = run_cli(
        &env.bin,
        &["daemon", "restart"],
        &runtime_dir,
        Some(&cfg_path),
    );
    assert!(
        out.status.success(),
        "daemon restart failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Stop
    let out = stop.0.output().unwrap();
    assert!(
        out.status.success(),
        "daemon stop failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    for name in ["daemon.lock", "startup.lock"] {
        let lock = namespace.join(name);
        assert!(lock.is_file());
        drop(
            mcpcli::runtime::Lock::try_acquire(&lock)
                .unwrap()
                .expect("daemon released its locks"),
        );
    }
    fs::remove_dir_all(&runtime_dir).unwrap();
    fs::remove_dir_all(&case_dir).unwrap();
}

#[test]
fn permission_denied_and_no_residue() {
    let env = FixtureEnv::from_env();
    let case_dir = unique_sub(&env.work_dir, "perm");
    let _case_cleanup = RemoveOnPanic(&case_dir);

    assert_eq!(
        fs::File::open(&env.foreign_file).unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert!(platform::secure_file(&env.foreign_file).is_err());
    assert_no_temp_or_lock_residue(&env.foreign_dir);

    let ro_sentinel = env.ro_dir.join("sentinel.txt");
    assert_eq!(fs::read(&ro_sentinel).unwrap(), RO_SENTINEL.as_bytes());
    assert!(platform::new_private_file(&env.ro_dir.join("forbidden.tmp")).is_err());
    assert_eq!(fs::read(&ro_sentinel).unwrap(), RO_SENTINEL.as_bytes());
    assert_no_temp_or_lock_residue(&env.ro_dir);

    assert!(
        platform::private_dir(&env.sticky_dir).is_err(),
        "sticky/denied dir must be rejected as private runtime dir"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let loose_dir = case_dir.join("loose-runtime");
        fs::create_dir_all(&loose_dir).unwrap();
        fs::set_permissions(&loose_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = case_dir.join("mcp.json");
        fs::write(&cfg, br#"{"servers":{}}"#).unwrap();
        let out = run_cli(&env.bin, &["daemon", "status"], &loose_dir, Some(&cfg));
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("mode 0700"),
            "{out:?}"
        );
        assert_eq!(fs::read_dir(&loose_dir).unwrap().count(), 0);
    }

    let target = case_dir.join("target.txt");
    platform::new_private_file(&target)
        .unwrap()
        .write_all(FOREIGN_SENTINEL.as_bytes())
        .unwrap();
    platform::open_private_file(&target).unwrap();
    let hardlink = case_dir.join("hardlink.txt");
    fs::hard_link(&target, &hardlink).unwrap();
    assert!(
        platform::open_private_file(&hardlink)
            .unwrap_err()
            .to_string()
            .contains("single-link")
    );
    fs::remove_file(&hardlink).unwrap();
    platform::open_private_file(&target).unwrap();
    assert_eq!(fs::read(&target).unwrap(), FOREIGN_SENTINEL.as_bytes());

    #[cfg(unix)]
    let (link, real, expected) = {
        let link = case_dir.join("symlink.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        (link, target, FOREIGN_SENTINEL)
    };
    #[cfg(windows)]
    let (link, real, expected) = {
        let dir = PathBuf::from(std::env::var_os("MCPCLI_UNPRIV_LINK_DIR").unwrap());
        platform::private_dir(&dir).unwrap();
        (
            dir.join("link.txt"),
            dir.join("target.txt"),
            "link-sentinel\n",
        )
    };
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    platform::open_private_file(&real).unwrap();
    assert_eq!(fs::read(&link).unwrap(), expected.as_bytes());
    let errors = [
        platform::open_nofollow_file(&link).unwrap_err(),
        platform::open_private_file(&link).unwrap_err(),
    ];
    for error in errors {
        #[cfg(unix)]
        assert!(
            matches!(error.raw_os_error(), Some(libc::ELOOP) | Some(libc::EMLINK)),
            "{error}"
        );
        #[cfg(windows)]
        assert!(error.to_string().contains("reparse point"), "{error}");
    }
    assert_eq!(fs::read(&real).unwrap(), expected.as_bytes());
    assert_no_temp_or_lock_residue(link.parent().unwrap());
    assert_no_temp_or_lock_residue(&case_dir);
    fs::remove_dir_all(&case_dir).unwrap();
}
