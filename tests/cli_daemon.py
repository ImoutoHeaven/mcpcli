import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from cli_fixture import CaseSkipped, connected_data_sockets, error_value, wait_for
from platform_support import IdleConnection, LINUX, WINDOWS, running


def session_and_restart(f):
    a = f.call("set", {"value": "a"})["result"]["structuredContent"]
    b = f.call("set", {"value": "b"}, session="other")["result"]["structuredContent"]
    assert a["pid"] != b["pid"]
    assert f.call("get")["result"]["structuredContent"]["state"] == {"value": "a"}
    assert f.call("get", session="other")["result"]["structuredContent"]["state"] == {"value": "b"}
    assert f.value("daemon", "status")["namespace"] != f.value("daemon", "status", session="other")["namespace"]
    f.value("daemon", "restart")
    assert f.call("get")["result"]["structuredContent"]["state"] == {}
    assert f.call("get", session="other")["result"]["structuredContent"]["state"] == {"value": "b"}


def simultaneous_startup(f):
    barrier = threading.Barrier(16)

    def increment(_):
        barrier.wait()
        return f.call("increment", timeout=20)["result"]["structuredContent"]["state"]["counter"]

    with ThreadPoolExecutor(max_workers=16) as pool:
        counters = list(pool.map(increment, range(16)))
    assert sorted(counters) == list(range(1, 17))
    assert len(f.events("start")) == 1, "concurrent callers started multiple MCP processes"

    # Eight requests queued on one server must not exhaust all global work permits.
    settings = f.settings["servers"]["state"]
    f.settings["servers"] = {"slow": dict(settings), "fast": dict(settings)}
    f.save_config()
    f.value("daemon", "restart")
    f.value("call", "slow", "get")
    fast = f.value("call", "fast", "get")["result"]["structuredContent"]
    status = f.value("daemon", "status")
    socket_path = f.runtime / status["namespace"] / "sock"
    queued = [f.start("call", "slow", "wait", "--args", '{"seconds":30}', timeout=40)
              for _ in range(8)]
    wait_for(lambda: f.events("waiting"), "slow server did not start waiting", seconds=8)
    if LINUX:
        wait_for(lambda: connected_data_sockets(status["pid"], socket_path) >= 8,
                 "slow server queue did not fill", seconds=8)
    else:
        time.sleep(1)
        assert all(process.poll() is None for process in queued), "queued client exited early"
    started = time.monotonic()
    result = f.value("call", "fast", "get", timeout=2, wall_timeout=4)["result"]["structuredContent"]
    assert result["pid"] == fast["pid"]
    assert time.monotonic() - started < 2, "one busy server starved an independent server"
    for process in queued:
        process.kill()
        process.communicate(timeout=3)


def timeout_and_disconnect(f):
    f.call("get")
    failed = f.fail("call", "state", "wait", "--args", '{"seconds":30}', code=5, timeout=1)
    assert failed["outcome_unknown"] is True
    wait_for(lambda: f.events("cancel", matched=True), "timeout did not cancel the MCP request")
    assert len(f.events("call", tool="wait")) == 1, "timed-out call was replayed"
    before = len(f.events("waiting"))
    process = f.start("call", "state", "wait", "--args", '{"seconds":30}', timeout=30)
    wait_for(lambda: len(f.events("waiting")) > before, "wait tool did not start")
    request_id = f.events("waiting")[-1]["request_id"]
    process.kill()
    process.wait(timeout=3)
    wait_for(lambda: f.events("cancel", request_id=request_id, matched=True),
             "client disconnect did not cancel the MCP request")
    assert len(f.events("call", tool="wait")) == 2
    assert f.call("get")["result"]["structuredContent"]["state"] == {}
    assert len(f.events("start")) == 1


def saturated_control_channel(f):
    f.call("get")
    status = f.value("daemon", "status")
    socket_path = f.runtime / status["namespace"] / "sock"
    processes = [f.start("call", "state", "wait", "--args", '{"seconds":30}', timeout=40)
                 for _ in range(32)]
    wait_for(lambda: f.events("waiting"), "server never started the pending call", seconds=12)
    if LINUX:
        wait_for(lambda: connected_data_sockets(status["pid"], socket_path) >= 32,
                 "32 outstanding CLI calls never filled data admission", seconds=12)
    else:
        time.sleep(1)
        assert all(process.poll() is None for process in processes), "saturated client exited early"
    started = time.monotonic()
    assert f.value("daemon", "status", wall_timeout=4)["running"] is True
    assert time.monotonic() - started < 3, "status was blocked by data saturation"
    assert f.value("daemon", "stop", wall_timeout=12)["stopped"] is True
    for process in processes:
        stdout, stderr = process.communicate(timeout=5)
        assert process.returncode != 0, f"stopped long call unexpectedly succeeded: {stdout} {stderr}"
    assert f.value("daemon", "status")["running"] is False
    for entry in f.events("start"):
        wait_for(lambda pid=entry["pid"]: not running(pid), "stopped daemon leaked an MCP process")


def unclean_stop_requires_explicit_recovery(f):
    status = f.value("daemon", "start")
    assert not f.events("start"), "daemon start eagerly spawned the server"
    os.kill(status["pid"], signal.SIGTERM if WINDOWS else signal.SIGKILL)
    wait_for(lambda: not running(status["pid"]), "daemon did not exit after SIGKILL")
    assert f.fail("call", "state", "get", code=6)["kind"] == "state_lost"
    assert not f.events("start"), "implicit recovery spawned an MCP process"
    restarted = f.value("daemon", "start")
    assert restarted["pid"] != status["pid"]
    assert f.call("get")["result"]["structuredContent"]["state"] == {}


def lost_server_requires_reset(f):
    f.call("set", {"value": "before"})
    failed = f.fail("call", "state", "die", code=4)
    assert failed["outcome_unknown"] is True
    wait_for(lambda: f.value("daemon", "status")["servers"]["state"]["state"] == "lost",
             "server disconnection was not recorded")
    assert f.fail("call", "state", "get", code=6)["kind"] == "session_lost"
    assert len(f.events("start")) == 1
    f.value("reset", "state")
    assert f.call("get")["result"]["structuredContent"]["state"] == {}
    assert len(f.events("start")) == 2


def burst_admission(f):
    f.call("get")
    barrier = threading.Barrier(40)

    def increment(_):
        barrier.wait()
        return f.call("increment", timeout=20)["result"]["structuredContent"]["state"]["counter"]

    with ThreadPoolExecutor(max_workers=40) as pool:
        counters = list(pool.map(increment, range(40)))
    assert sorted(counters) == list(range(1, 41)), "connections past 32 were dropped instead of queued"


def admission_uses_original_deadline(f):
    f.call("get")
    status = f.value("daemon", "status")
    endpoint = status.get("endpoint", str(f.runtime / status["namespace"] / "sock"))
    held = []
    try:
        for _ in range(32):
            held.append(IdleConnection(endpoint))
        started = time.monotonic()
        failed = f.fail(
            "call", "state", "increment", "--max-timeout", "1", timeout=1, code=5, wall_timeout=3
        )
        assert failed["kind"] == "timeout", failed
        assert time.monotonic() - started < 2.5, "admission renewed the expired request budget"
        assert not f.events("call", tool="increment"), "queued request executed after its deadline"
        if WINDOWS:
            import ctypes
            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel.GetTickCount64.argtypes = []
            kernel.GetTickCount64.restype = ctypes.c_ulonglong
            # A local timeout can precede expiry on the shared Windows clock.
            # Hold admission past an upper bound on this one-second request's IPC deadline.
            shared_deadline = kernel.GetTickCount64() + 1000
            wait_for(lambda: kernel.GetTickCount64() >= shared_deadline,
                     "Windows shared admission deadline did not expire", seconds=3)
    finally:
        for connection in held:
            connection.close()
    # Let the daemon accept any queued connection; a stale frame must still never execute.
    assert f.call("get")["result"]["structuredContent"]["state"] == {}
    assert not f.events("call", tool="increment"), "expired request executed after admission reopened"


def insecure_unix_endpoint_rejected_before_write(f):
    if WINDOWS:
        raise CaseSkipped("Unix socket modes; Windows named-pipe DACL checks run in platform unit tests")
    f.call("set", {"counter": 40})
    status = f.value("daemon", "status")
    socket_path = f.runtime / status["namespace"] / "sock"
    socket_path.chmod(0o666)
    try:
        failed = f.fail("call", "state", "increment", code=4)
        assert failed["kind"] == "daemon_transport"
        assert not failed.get("outcome_unknown", False), "pre-write failure falsely set outcome_unknown"
    finally:
        socket_path.chmod(0o600)
    assert f.call("get")["result"]["structuredContent"]["state"]["counter"] == 40


def daemon_reload_lifecycle_and_fail_closed(f):
    # Stopped daemon -> exit 1 (daemon_not_running).
    assert f.fail("daemon", "reload", code=1)["kind"] == "daemon_not_running"

    # Start daemon and establish live state on server `state`.
    first = f.call("set", {"stage": "v1"})["result"]["structuredContent"]
    inc1 = f.call("increment")["result"]["structuredContent"]
    pid_a = first["pid"]
    assert inc1["pid"] == pid_a and inc1["state"]["counter"] == 1
    status0 = f.value("daemon", "status")
    daemon_pid = status0["pid"]
    digest0 = status0["config_digest"]

    # Add a new server `peer` -> reload preserves `state` (same PID & call count) and updates config_digest.
    peer_log = f.root / "peer.jsonl"
    f.settings["servers"]["peer"] = {
        "transport": "stdio",
        "command": sys.executable,
        "args": [str(f.script), "--log", str(peer_log)],
        "description": "Added peer server",
    }
    f.save_config()
    r1 = f.value("daemon", "reload")
    assert r1["reloaded"] is True
    assert r1["added"] == ["peer"]
    assert r1["unchanged"] == ["state"]
    assert r1["removed"] == [] and r1["modified"] == [] and r1["disabled"] == []
    assert r1["cleanup_warnings"] == []
    assert r1["config_digest"] != digest0
    status1 = f.value("daemon", "status")
    assert status1["pid"] == daemon_pid and status1["config_digest"] == r1["config_digest"]
    inc2 = f.call("increment")["result"]["structuredContent"]
    assert inc2["pid"] == pid_a and inc2["state"] == {"stage": "v1", "counter": 2}
    peer1 = f.value("call", "peer", "get")["result"]["structuredContent"]
    peer_pid1 = peer1["pid"]
    assert peer_pid1 != pid_a

    # Metadata-only edit (description + timeout) updates config_digest without disconnecting `state` or `peer`.
    f.settings["servers"]["state"]["description"] = "Updated description only"
    f.settings["servers"]["state"]["timeout"] = 15
    f.save_config()
    r2 = f.value("daemon", "reload")
    assert r2["reloaded"] is True
    assert r2["unchanged"] == ["peer", "state"]
    assert r2["config_digest"] != r1["config_digest"]
    after_meta = f.call("get")["result"]["structuredContent"]
    assert after_meta["pid"] == pid_a and after_meta["state"]["counter"] == 2

    # Idempotent repeat reload -> reloaded: false.
    r_noop = f.value("daemon", "reload")
    assert r_noop["reloaded"] is False
    assert r_noop["config_digest"] == r2["config_digest"]

    # Fail-closed on invalid JSON and missing ${ENV} (exit 2, configuration); keeps old digest and live connections.
    valid_text = f.config.read_text(encoding="utf-8")
    f.config.write_text("{not valid json", encoding="utf-8")
    assert f.fail("daemon", "reload", code=2)["kind"] == "configuration"

    f.settings["servers"]["peer"]["env"] = {"MISSING": "${MCPCLI_TEST_UNSET_RELOAD_ENV}"}
    f.save_config()
    assert f.fail("daemon", "reload", code=2)["kind"] == "configuration"

    f.config.write_text(valid_text, encoding="utf-8")
    f.settings = json.loads(valid_text)
    assert f.value("daemon", "status")["config_digest"] == r2["config_digest"]
    still_alive = f.call("get")["result"]["structuredContent"]
    assert still_alive["pid"] == pid_a and still_alive["state"]["counter"] == 2

    # Modified server (`env` on `state`, `args` on `peer`) terminates old child before new request spawns replacement.
    f.settings["servers"]["state"]["env"] = {"MCPCLI_RELOAD_ENV": "v2"}
    peer_log2 = f.root / "peer2.jsonl"
    f.settings["servers"]["peer"]["args"] = [str(f.script), "--log", str(peer_log2)]
    f.save_config()
    r3 = f.value("daemon", "reload")
    assert r3["reloaded"] is True
    assert r3["modified"] == ["peer", "state"]
    wait_for(lambda: not running(pid_a), "old `state` child survived modified reload")
    wait_for(lambda: not running(peer_pid1), "old `peer` child survived modified reload")
    state_new = f.call("get")["result"]["structuredContent"]
    peer_new = f.value("call", "peer", "get")["result"]["structuredContent"]
    pid_a2 = state_new["pid"]
    peer_pid2 = peer_new["pid"]
    assert pid_a2 != pid_a and state_new["state"] == {}
    assert peer_pid2 != peer_pid1 and peer_new["state"] == {}

    # Disabled (`enabled: false`) and removed servers terminate children and fail subsequent calls.
    f.settings["servers"]["state"]["enabled"] = False
    del f.settings["servers"]["peer"]
    f.save_config()
    r4 = f.value("daemon", "reload")
    assert r4["reloaded"] is True
    assert r4["disabled"] == ["state"]
    assert r4["removed"] == ["peer"]
    wait_for(lambda: not running(pid_a2), "disabled `state` child was not terminated")
    wait_for(lambda: not running(peer_pid2), "removed `peer` child was not terminated")
    assert f.fail("call", "state", "get", code=2)["kind"] == "server_disabled"
    assert f.fail("call", "peer", "get", code=2)["kind"] == "unknown_server"


def daemon_reload_mismatch_and_pre_reload_upgrade(f):
    # 1. Live binary build mismatch -> exit 6 (daemon_mismatch).
    if LINUX or WINDOWS:
        f.value("daemon", "start")
        alt_binary = f.root / ("mcpcli-alt.exe" if WINDOWS else "mcpcli-alt")
        shutil.copy2(f.binary, alt_binary)
        with alt_binary.open("ab") as out:
            out.write(b"\0")
        proc = subprocess.run(
            [str(alt_binary), "--config", str(f.config), "--session", "default", "--json", "daemon", "reload"],
            env=f.env, text=True, encoding="utf-8", capture_output=True, timeout=15,
        )
        assert proc.returncode == 6, f"expected exit 6, got {proc.returncode}: {proc.stderr}"
        err = error_value(proc)
        assert err["kind"] == "daemon_mismatch"
        assert "daemon binary changed" in err["message"]
        f.value("daemon", "stop")

    # 2. Mock pre-reload daemon closing socket on "op": "reload" while answering Status
    #    with a different build or older protocol -> exit 6 (daemon_mismatch).
    #    (Cross-platform Rust unit test in src/cli/tests/dispatch.rs also covers Windows named pipes.)
    if not WINDOWS:
        import fcntl
        import struct

        status = f.value("daemon", "status")
        namespace = status["namespace"]
        ns_dir = f.runtime / namespace
        lock_path = ns_dir / "daemon.lock"
        sock_path = ns_dir / "control.sock"

        def recv_exact(conn, n):
            buf = bytearray()
            while len(buf) < n:
                chunk = conn.recv(n - len(buf))
                if not chunk:
                    raise EOFError("short read")
                buf.extend(chunk)
            return bytes(buf)

        def read_frame(conn):
            (length,) = struct.unpack("<I", recv_exact(conn, 4))
            return json.loads(recv_exact(conn, length).decode("utf-8"))

        def write_frame(conn, obj):
            data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            conn.sendall(struct.pack("<I", len(data)) + data)

        lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        os.chmod(lock_path, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if sock_path.exists():
            sock_path.unlink()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(sock_path))
            os.chmod(sock_path, 0o600)
            srv.listen(4)
            srv.settimeout(5)

            for reply_protocol, reply_build in [(7, "pre-reload-old-build"), (6, "older-protocol-build")]:
                errors = []

                def serve_one(proto=reply_protocol, build=reply_build):
                    try:
                        # Accept Reload -> immediately close (simulates pre-reload daemon).
                        c1, _ = srv.accept()
                        with c1:
                            req1 = read_frame(c1)
                            assert req1["operation"]["op"] == "reload"
                        # Accept Status probe -> reply with mismatched build or protocol.
                        c2, _ = srv.accept()
                        with c2:
                            req2 = read_frame(c2)
                            assert req2["operation"]["op"] == "status"
                            write_frame(c2, {
                                "protocol": proto,
                                "namespace": namespace,
                                "build": build,
                                "epoch": "mock-pre-reload",
                                "result": {"running": True},
                                "error": None,
                            })
                    except BaseException as exc:
                        errors.append(exc)

                t = threading.Thread(target=serve_one, daemon=True)
                t.start()
                err = f.fail("daemon", "reload", code=6)
                t.join(timeout=5)
                assert not errors, f"mock pre-reload server failed: {errors}"
                assert err["kind"] == "daemon_mismatch"
        finally:
            srv.close()
            if sock_path.exists():
                sock_path.unlink()
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)
