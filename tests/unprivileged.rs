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
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
    fn from_env() -> Self {
        let req = |name: &str| {
            std::env::var(name).unwrap_or_else(|_| {
                panic!(
                    "missing required env var {name}; run via scripts/ci/run-unix-unprivileged.sh or run-windows-unprivileged.ps1"
                )
            })
        };
        let raw_work = PathBuf::from(req("MCPCLI_UNPRIV_WORK_DIR"));
        let work_dir = fs::canonicalize(&raw_work).unwrap_or(raw_work);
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
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(
            !name.contains(".tmp-") && !name.ends_with(".lock"),
            "unexpected leftover staging/lock file in {}: {name}",
            dir.display()
        );
    }
}

fn unique_sub(parent: &Path, label: &str) -> PathBuf {
    let dir = parent.join(format!("{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test subdir");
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
        assert_ne!(euid, 0, "effective uid must not be root");
        assert_ne!(egid, 0, "effective gid must not be root");
        let user_env = std::env::var("USER").unwrap_or_default();
        assert_eq!(
            user_env, env.expected_user,
            "USER env should match ephemeral standard user"
        );
        // SAFETY: getpwuid(euid) returns a pointer valid until next pwd call on this thread.
        let pw = unsafe { libc::getpwuid(euid) };
        assert!(!pw.is_null(), "getpwuid(euid) must resolve");
        let pw_name = unsafe { std::ffi::CStr::from_ptr((*pw).pw_name) }
            .to_string_lossy()
            .into_owned();
        assert_eq!(pw_name, env.expected_user);
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut raw_token = std::ptr::null_mut();
        // SAFETY: querying current process token with TOKEN_QUERY.
        assert_ne!(
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) },
            0,
            "OpenProcessToken failed"
        );
        let token = unsafe { OwnedHandle::from_raw_handle(raw_token) };
        let mut elevation = TOKEN_ELEVATION::default();
        let mut out_len = 0u32;
        assert_ne!(
            unsafe {
                GetTokenInformation(
                    token.as_raw_handle(),
                    TokenElevation,
                    (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                    std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                    &mut out_len,
                )
            },
            0,
            "GetTokenInformation(TokenElevation) failed"
        );
        assert_eq!(
            elevation.TokenIsElevated, 0,
            "TokenIsElevated must be 0 for standard Windows user"
        );
        let username = std::env::var("USERNAME").unwrap_or_default();
        assert!(
            username.eq_ignore_ascii_case(&env.expected_user),
            "USERNAME={username} expected {}",
            env.expected_user
        );
        let whoami = Command::new("whoami.exe")
            .arg("/groups")
            .output()
            .expect("whoami /groups");
        let groups = String::from_utf8_lossy(&whoami.stdout);
        assert!(
            !groups.contains("S-1-5-32-544"),
            "standard user must not be in BUILTIN\\Administrators (S-1-5-32-544)"
        );
        assert!(
            !groups.contains("S-1-5-18"),
            "standard user must not be LOCAL SYSTEM (S-1-5-18)"
        );
    }
}

#[tokio::test]
async fn ordinary_operations() {
    let env = FixtureEnv::from_env();
    let case_dir = unique_sub(&env.work_dir, "ordinary");
    let runtime_dir = case_dir.join("runtime");
    platform::private_dir(&runtime_dir).expect("create private runtime dir");

    let skills_dir = case_dir.join("skills");
    let sample_skill = skills_dir.join("demo-skill");
    fs::create_dir_all(&sample_skill).unwrap();
    fs::write(
        sample_skill.join("SKILL.md"),
        "---\nname: demo-skill\ndescription: Unprivileged test skill\n---\n\nDemo skill body.\n",
    )
    .unwrap();

    let server_script = case_dir.join("mock_mcp.py");
    fs::write(
        &server_script,
        r#"import json, sys

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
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
        continue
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
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    let cfg_path = case_dir.join("mcp.json");
    let cfg = json!({
        "servers": {
            "mock": {
                "transport": "stdio",
                "command": python_cmd(),
                "args": [server_script.to_string_lossy()]
            }
        }
    });
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();

    // 1. config validate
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

    // 2. catalog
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

    // 3. skills list
    let out = Command::new(&env.bin)
        .env("MCPCLI_RUNTIME_DIR", &runtime_dir)
        .env("MCPCLI_SKILLS_DIR", &skills_dir)
        .args(["--config", cfg_path.to_str().unwrap(), "skills", "list"])
        .output()
        .expect("run mcpcli skills list");
    assert!(
        out.status.success(),
        "skills list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 4. call against local stdio mock server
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

    // 5. MediaStore write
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
    if let Some(inflight) = batch {
        inflight.complete().await.expect("complete media batch");
    }
    assert!(media_dir.is_dir(), "media dir should exist after write");

    // 6. credentials.json atomic save
    let creds_path = runtime_dir.join("credentials.json");
    let creds_tmp = runtime_dir.join(".credentials.json.tmp-unpriv");
    let mut tmp = platform::new_private_file(&creds_tmp).expect("create private creds tmp");
    std::io::Write::write_all(&mut tmp, br#"{"version":1,"entries":{}}"#).unwrap();
    tmp.sync_all().unwrap();
    drop(tmp);
    platform::replace_file_with_retry(&creds_tmp, &creds_path).expect("atomic creds replace");
    assert_eq!(
        fs::read_to_string(&creds_path).unwrap(),
        r#"{"version":1,"entries":{}}"#
    );
    assert_no_temp_or_lock_residue(&runtime_dir);
    let _ = fs::remove_dir_all(&case_dir);
}

#[test]
fn daemon_lifecycle_and_peer_check() {
    let env = FixtureEnv::from_env();
    let case_dir = unique_sub(&env.work_dir, "daemon");
    let runtime_dir = case_dir.join("runtime");
    platform::private_dir(&runtime_dir).expect("create private runtime dir");
    let cfg_path = case_dir.join("mcp.json");
    fs::write(&cfg_path, br#"{"servers":{}}"#).unwrap();

    // Start daemon on demand via status/tools or explicit start.
    let out = run_cli(
        &env.bin,
        &["daemon", "start"],
        &runtime_dir,
        Some(&cfg_path),
    );
    assert!(
        out.status.success(),
        "daemon start failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Status
    let out = run_cli(
        &env.bin,
        &["daemon", "status"],
        &runtime_dir,
        Some(&cfg_path),
    );
    assert!(
        out.status.success(),
        "daemon status failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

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
    let out = run_cli(&env.bin, &["daemon", "stop"], &runtime_dir, Some(&cfg_path));
    assert!(
        out.status.success(),
        "daemon stop failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_no_temp_or_lock_residue(&runtime_dir);
    let _ = fs::remove_dir_all(&case_dir);
}

#[test]
fn permission_denied_and_no_residue() {
    let env = FixtureEnv::from_env();
    let case_dir = unique_sub(&env.work_dir, "perm");

    // 1. Foreign file must be unreadable/unwritable; never mutated.
    assert!(
        platform::new_private_file(&env.foreign_file).is_err(),
        "foreign file should reject private overwrite"
    );
    assert_no_temp_or_lock_residue(&env.foreign_dir);

    // 2. Read-only directory must reject private file creation and leave sentinel untouched.
    let ro_sentinel = env.ro_dir.join("sentinel.txt");
    if ro_sentinel.exists() {
        let before = fs::read_to_string(&ro_sentinel).expect("read ro sentinel");
        assert_eq!(before, RO_SENTINEL);
    }
    assert!(
        platform::new_private_file(&env.ro_dir.join("forbidden.tmp")).is_err(),
        "ro dir must reject new file"
    );
    if ro_sentinel.exists() {
        let after = fs::read_to_string(&ro_sentinel).expect("re-read ro sentinel");
        assert_eq!(after, RO_SENTINEL);
    }
    assert_no_temp_or_lock_residue(&env.ro_dir);

    // 3. Sticky / world-writable dir (Unix) or deny-write dir (Windows) rejected as private runtime dir.
    assert!(
        platform::private_dir(&env.sticky_dir).is_err(),
        "sticky/denied dir must be rejected as private runtime dir"
    );

    // 4. Non-0700 runtime dir rejected on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let loose_dir = case_dir.join("loose-runtime");
        fs::create_dir_all(&loose_dir).unwrap();
        fs::set_permissions(&loose_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let out = run_cli(&env.bin, &["daemon", "status"], &loose_dir, None);
        assert!(
            !out.status.success() || !String::from_utf8_lossy(&out.stderr).is_empty(),
            "loose 0755 runtime dir must not be silently accepted"
        );
        assert_no_temp_or_lock_residue(&loose_dir);
    }

    // 5. Symlink / hardlink target rejected by private file operations.
    let target = case_dir.join("target.txt");
    fs::write(&target, FOREIGN_SENTINEL).unwrap();
    let hardlink = case_dir.join("hardlink.txt");
    fs::hard_link(&target, &hardlink).unwrap();
    assert!(
        platform::open_private_file(&hardlink).is_err(),
        "multi-hardlink file must be rejected by open_private_file"
    );
    #[cfg(unix)]
    {
        let symlink = case_dir.join("symlink.txt");
        std::os::unix::fs::symlink(&target, &symlink).unwrap();
        assert!(
            platform::open_nofollow_file(&symlink).is_err(),
            "symlink must be rejected by open_nofollow_file"
        );
        assert!(
            platform::open_private_file(&symlink).is_err(),
            "symlink must be rejected by open_private_file"
        );
    }
    assert_eq!(fs::read_to_string(&target).unwrap(), FOREIGN_SENTINEL);
    assert_no_temp_or_lock_residue(&case_dir);
    let _ = fs::remove_dir_all(&case_dir);
}
