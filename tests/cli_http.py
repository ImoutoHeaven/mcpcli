import json
import signal
import subprocess
import sys
import time

from cli_fixture import error_value, wait_for
from platform_support import WINDOWS, interrupt


def http_cleanup_failure(f, mode):
    log = f.use_http(mode)
    f.settings["servers"]["local_peer"] = {
        "transport": "stdio", "command": sys.executable,
        "args": [str(f.script), "--log", str(f.log)],
        "description": "Healthy sibling server",
    }
    f.save_config()
    result = f.invoke("--json", "--oneshot", "call", "state", "get", code=1)
    assert json.loads(result.stdout)["result"]["structuredContent"] == {"name": "get"}
    assert error_value(result)["kind"] == "cleanup"
    assert "do not replay" in error_value(result)["message"]
    assert log.read_text().splitlines().count("DELETE") == 1
    assert log.read_text().splitlines().count("tools/call") == 1
    peer = f.value("call", "local_peer", "set", "--args", '{"keep":"alive"}')["result"]["structuredContent"]
    f.call("get")
    assert f.fail("reset", "state", code=1)["kind"] == "cleanup"
    assert f.value("daemon", "status")["servers"]["state"]["state"] == "lost"
    assert f.fail("call", "state", "get", code=6)["kind"] == "session_lost"
    assert f.fail("reset", "state", code=1)["kind"] == "cleanup", "cleanup failure was forgotten"
    assert log.read_text().splitlines().count("tools/call") == 2, "cleanup error replayed a tool call"
    # reset --force clears the unconfirmed remote HTTP slot while preserving sibling stdio state.
    forced = f.invoke("--json", "reset", "--force", "state")
    forced_json = json.loads(forced.stdout)
    assert forced_json["reset"] is True and "cleanup_warning" in forced_json
    assert "unconfirmed remote cleanup" in forced.stderr
    assert f.value("call", "local_peer", "get")["result"]["structuredContent"]["pid"] == peer["pid"]
    assert f.value("call", "local_peer", "get")["result"]["structuredContent"]["state"] == {"keep": "alive"}
    assert f.call("get")["result"]["structuredContent"] == {"name": "get"}
    # Active HTTP cleanup failure during daemon restart still brings up the replacement daemon.
    old_pid = f.value("daemon", "status")["pid"]
    restarted = f.invoke("--json", "daemon", "restart")
    restarted_status = json.loads(restarted.stdout)
    assert restarted_status["running"] is True and restarted_status["pid"] != old_pid
    assert "cleanup" in restarted.stderr
    assert f.call("get")["result"]["structuredContent"] == {"name": "get"}
    assert f.fail("daemon", "stop", code=1)["kind"] == "runtime"
    assert f.value("daemon", "status")["running"] is False
    states = list(f.runtime.glob("*/state.json"))
    assert len(states) == 1
    state = json.loads(states[0].read_text())
    assert state["clean_stop"] is False and state["cleanup_errors"]
    assert f.fail("call", "state", "get", code=6)["kind"] == "state_lost"


def http_delete_error_is_reported(f):
    redirect_log = f.use_http("delete_redirect")
    # A single pipe observes the order in which the result and cleanup diagnostic are flushed.
    redirect_result = subprocess.run(f.command("--json", "--oneshot", "call", "state", "get"),
                                     env=f.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=40)
    assert redirect_result.returncode == 1, redirect_result.stdout
    result, diagnostic = map(json.loads, redirect_result.stdout.splitlines())
    assert result["result"]["structuredContent"] == {"name": "get"}
    assert diagnostic["error"]["kind"] == "cleanup"
    assert "do not replay" in diagnostic["error"]["message"]
    assert redirect_log.read_text().splitlines().count("DELETE") == 1
    assert redirect_log.read_text().splitlines().count("tools/call") == 1
    http_cleanup_failure(f, "delete_error")


def http_delete_timeout_is_reported(f):
    http_cleanup_failure(f, "delete_hang")


def http_without_ca_store_keeps_tls_validation(f):
    empty = f.root / "empty-ca-store"
    empty.mkdir()
    bundle = empty / "empty.pem"
    bundle.write_bytes(b"")
    f.env.update(SSL_CERT_FILE=str(bundle), SSL_CERT_DIR=str(empty))
    log = f.use_http("no_system_ca")
    assert f.invoke("--oneshot", "call", "state", "get").returncode == 0
    assert log.read_text().splitlines().count("DELETE") == 1
    tls_log = f.use_http("untrusted_tls", tls=True)
    result = f.invoke("--json", "--oneshot", "call", "state", "get", code=4)
    assert not result.stdout
    assert error_value(result)["kind"] == "mcp_transport"
    assert "tools/call" not in tls_log.read_text().splitlines(), "untrusted TLS was accepted"


def oneshot_unknown_inspect_closes_session(f):
    for mode in ("normal", "delete_hang"):
        log = f.use_http(mode)
        started = time.monotonic()
        result = f.invoke("--json", "--oneshot", "inspect", "state", "nonexistent", code=2, wall_timeout=6)
        elapsed = time.monotonic() - started
        failure = error_value(result)
        assert not result.stdout and failure["kind"] == "unknown_tool", (result.stdout, failure)
        assert not failure.get("outcome_unknown", False), failure
        assert log.read_text().splitlines().count("DELETE") == 1, "inspect exited before cleanup"
        assert log.read_text().splitlines().count("tools/call") == 0
        if mode == "delete_hang":
            assert 1 <= elapsed < 5, f"cleanup did not respect its bounded wait: {elapsed}"
            assert "cleanup" in failure["message"].lower(), failure


def oneshot_unknown_inspect_signal_preserves_error(f):
    log = f.use_http("delete_hang")
    process = f.start("--json", "--oneshot", "inspect", "state", "nonexistent", timeout=20,
                      signal_console=True)
    wait_for(lambda: log.exists() and "DELETE" in log.read_text().splitlines(),
             "unknown inspect did not enter cleanup", seconds=8)
    interrupt(process, signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGINT)
    stdout, stderr = process.communicate(timeout=6)
    assert process.returncode == 2, (process.returncode, stdout, stderr)
    failure = json.loads(stderr)["error"]
    assert not stdout and failure["kind"] == "unknown_tool", (stdout, failure)
    assert not failure.get("outcome_unknown", False), failure
    assert "cleanup" in failure["message"].lower(), failure
    assert log.read_text().splitlines().count("DELETE") == 1
    assert log.read_text().splitlines().count("tools/call") == 0


def interrupt_after_result_preserves_known_outcome(f):
    log = f.use_http("delete_hang")
    process = f.start("--json", "--oneshot", "call", "state", "get", timeout=20, signal_console=True)
    wait_for(lambda: log.exists() and "DELETE" in log.read_text().splitlines(),
             "tool result did not enter remote cleanup", seconds=8)
    interrupt(process, signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGINT)
    stdout, stderr = process.communicate(timeout=6)
    assert process.returncode == (143 if WINDOWS else 130), (process.returncode, stderr)
    assert json.loads(stdout)["result"]["structuredContent"] == {"name": "get"}, stdout
    failure = json.loads(stderr)["error"]
    assert failure["kind"] == "cancelled", failure
    assert not failure.get("outcome_unknown", False), "known result became an uncertain call"
    assert log.read_text().splitlines().count("tools/call") == 1


def http_optional_session_delete(f):
    for mode in ("delete_expired", "delete_unsupported"):
        log = f.use_http(mode)
        result = f.invoke("--json", "--oneshot", "call", "state", "get")
        assert json.loads(result.stdout)["result"]["structuredContent"] == {"name": "get"}
        assert not result.stderr
        assert log.read_text().splitlines().count("DELETE") == 1
    assert not f.runtime.exists()


def http_session_404_requires_reset(f):
    f.use_http("expired")
    f.value("tools", "state")
    err = f.fail("call", "state", "set", "--args", '{"x":1}', code=4)
    assert err["kind"] == "mcp_transport"
    assert err["outcome_unknown"] is True
    assert f.value("daemon", "status")["servers"]["state"]["state"] == "lost"
    lost = f.fail("tools", "state", code=6)
    assert lost["kind"] == "session_lost"
    f.value("reset", "state")
    assert f.value("tools", "state")["pages"]
