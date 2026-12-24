import json
import signal
import subprocess
import sys
import threading
import time

from cli_fixture import error_value, wait_for
from platform_support import WINDOWS, interrupt, running


def configure_events(f, discover_delay=0, list_delay=0, event_delay=0, payload_bytes=0):
    script = f.script.with_name("events_server.py")
    f.settings["servers"] = {"state": {
        "transport": "stdio", "command": sys.executable,
        "args": [str(script), "--log", str(f.log),
                 "--discover-delay", str(discover_delay), "--list-delay", str(list_delay),
                 "--event-delay", str(event_delay), "--payload-bytes", str(payload_bytes)],
    }}
    f.save_config()


def events_deadline_spans_bootstrap(f):
    configure_events(f, discover_delay=1.2, event_delay=1.2)
    result = f.invoke("--json", "--oneshot", "events", "stream", "state", "test.event",
                      "--mode", "push", "--once", timeout=2000, code=5)
    assert not result.stdout and error_value(result)["kind"] == "timeout"
    assert f.events("active"), "deadline expired before reaching the stream"
    assert not f.events("delivered"), "bootstrap received a second full timeout"


def events_deadline_spans_bootstrap_and_callback(f):
    configure_events(f, discover_delay=1.2)
    marker = f.root / "callback-started"
    cursor = f.root / "cursor"
    cursor.write_text("before", encoding="utf-8")
    callback = ("import pathlib,sys,time; sys.stdin.readline(); "
                "pathlib.Path(sys.argv[1]).write_text('started'); time.sleep(1.2)")
    result = f.invoke("--json", "--oneshot", "events", "stream", "state", "test.event",
                      "--mode", "push", "--once", "--cursor-file", str(cursor),
                      "--exec-timeout", "5000", "--", sys.executable, "-c", callback, str(marker),
                      timeout=2000, code=5)
    assert marker.exists(), "callback did not start"
    assert not result.stdout and error_value(result)["kind"] == "timeout"
    assert cursor.read_text(encoding="utf-8") == "before", "unconfirmed event advanced the cursor"


def events_stdout_backpressure_is_interruptible(f):
    configure_events(f, payload_bytes=512 * 1024)
    cursor = f.root / "cursor"
    signals = [(signal.CTRL_BREAK_EVENT, 143)] if WINDOWS else [(signal.SIGINT, 130)]
    for signum, expected in [(None, 5), *signals]:
        cursor.write_text("before", encoding="utf-8")
        previous = len(f.events("delivered"))
        process = f.start("--json", "--oneshot", "events", "stream", "state", "test.event",
                          "--mode", "push", "--once", "--cursor-file", str(cursor),
                          timeout=3000 if signum is None else 10000,
                          signal_console=signum is not None)
        wait_for(lambda: len(f.events("delivered")) > previous,
                 "stdout test never reached event delivery", seconds=5)
        prefix = []
        first_byte = threading.Thread(target=lambda: prefix.append(process.stdout.read(1)), daemon=True)
        first_byte.start()
        first_byte.join(timeout=2)
        assert prefix == ["{"], "event output never started"
        if signum is not None:
            interrupt(process, signum)
        assert process.wait(timeout=7) == expected, "blocked stdout prevented foreground exit"
        assert cursor.read_text(encoding="utf-8") == "before", "blocked output advanced the cursor"
        # Read only after process exit; resuming earlier could hide a stdout shutdown lock.
        stdout, stderr = process.communicate(timeout=3)
        assert "\n" not in "".join(prefix) + stdout, "test output did not encounter backpressure"
        assert error_value(subprocess.CompletedProcess([], expected, stdout, stderr))["kind"] == (
            "timeout" if signum is None else "cancelled"
        )


def events_stdout_preserves_unicode(f):
    configure_events(f)
    result = f.invoke("--oneshot", "events", "stream", "state", "test.event",
                      "--mode", "push", "--once", timeout=5000)
    assert json.loads(result.stdout)["data"]["message"] == "ordinary event 中文 😀"


def events_stdin_deadline(f):
    configure_events(f)
    process = f.start("--json", "--oneshot", "events", "stream", "state", "test.event",
                      "--stdin", "--mode", "push", timeout=500, open_stdin=True)
    process.stdin.write('{"unfinished":')
    process.stdin.flush()
    assert process.wait(timeout=5.5) == 5, "event timeout did not bound incomplete stdin"
    stdout, stderr = process.communicate()
    assert not stdout and json.loads(stderr)["error"]["kind"] == "timeout"
    assert not f.events("start"), "incomplete input started the MCP connection"


def events_interrupts_bootstrap_and_active(f):
    signals = [(signal.CTRL_BREAK_EVENT, 143)] if WINDOWS else [(signal.SIGINT, 130), (signal.SIGTERM, 143)]
    for stage in ("discover", "list", "active"):
        for signum, expected in signals:
            configure_events(f, discover_delay=3 if stage == "discover" else 0,
                             list_delay=3 if stage == "list" else 0, event_delay=30)
            previous = len(f.events(stage))
            process = f.start("--json", "--oneshot", "events", "stream", "state", "test.event",
                              "--mode", "auto" if stage == "list" else "push",
                              timeout=10000, signal_console=True)
            observed = wait_for(lambda: f.events(stage)[-1] if len(f.events(stage)) > previous else None,
                                f"event command never reached {stage}", seconds=8)
            interrupted_at = time.monotonic()
            interrupt(process, signum)
            stdout, stderr = process.communicate(timeout=5)
            assert process.returncode == expected, (stage, process.returncode, stderr)
            assert time.monotonic() - interrupted_at < 2, f"{stage} ignored interruption"
            assert not stdout and json.loads(stderr)["error"]["kind"] == "cancelled"
            wait_for(lambda: not running(observed["pid"]), "event cancellation leaked MCP server")
            if stage == "active":
                assert len(f.events("cancel", pid=observed["pid"], matched=True)) <= 1


def check_poll_restart(f):
    configure_events(f)
    replies = f.root / "poll-reply.json"
    f.settings["servers"]["state"]["args"].extend(["--poll-mode", "--poll-reply", str(replies)])
    f.save_config()
    cursor = f.root / "cursor"
    before = " before "
    for flags in (["--oneshot"], []):
        stream = [*flags, "events", "stream", "state", "test.event",
                  "--cursor-file", str(cursor), "--once"]
        for fields in (None, {}, {"events": None}, {"events": {}}, {"events": []}):
            batch = None if fields is None else {
                "resultType": "complete", "cursor": "next", "hasMore": False, **fields,
            }
            replies.write_text(json.dumps({before: batch}), encoding="utf-8")
            cursor.write_bytes(before.encode())
            start = len(f.events("poll"))
            if fields is not None and fields.get("events") == []:
                event = f.value(*stream, timeout=15000)
                assert event["eventId"] == "poll-one", event
                assert cursor.read_bytes() == b"poll-after"
                expected = [before, "next"]
            else:
                error = f.fail(*stream, timeout=15000, code=4)
                assert error["kind"] == "mcp_protocol", error
                assert cursor.read_bytes() == before.encode()
                expected = [before]
            restart = cursor.read_bytes().decode()
            replies.write_text("{}", encoding="utf-8")
            assert f.value(*stream, timeout=15000)["eventId"] == "poll-one"
            assert [p["cursor"] for p in f.events("poll")[start:]] == [*expected, restart]
            assert cursor.read_bytes() == b"poll-after"


def events_clean_sep3415_and_transport_header_rules(f):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import socketserver

    script = f.script.with_name("events_server.py")
    for poll_mode, extra_flags in [(False, ["--truncated"]), (False, ["--midstream-truncated"]), (True, ["--poll-mode", "--truncated"])]:
        f.settings["servers"] = {"state": {
            "transport": "stdio", "command": sys.executable,
            "args": [str(script), "--log", str(f.log), "--bad-header-event", *extra_flags],
        }}
        f.save_config()
        mode_arg = "poll" if poll_mode else "push"
        out_res = f.invoke("--oneshot", "events", "stream", "state", "test.event",
                           "--mode", mode_arg, "--once", timeout=5000)
        event_obj = json.loads(out_res.stdout.strip())
        assert "truncated" not in event_obj, f"truncated leaked into event stdout: {event_obj}"
        assert event_obj["name"] == "test.event"
        assert "truncated" in out_res.stderr
        assert "next event will carry" not in out_res.stderr

        captured = f.root / f"exec-{mode_arg}-{len(extra_flags)}.json"
        cb = "import pathlib,sys; pathlib.Path(sys.argv[1]).write_text(sys.stdin.readline(), encoding='utf-8')"
        cb_res = f.invoke("--oneshot", "events", "stream", "state", "test.event",
                          "--mode", mode_arg, "--once", "--", sys.executable, "-c", cb, str(captured),
                          timeout=5000)
        cb_event = json.loads(captured.read_text(encoding="utf-8").strip())
        assert "truncated" not in cb_event, f"truncated leaked into --exec payload: {cb_event}"
        assert "truncated" in cb_res.stderr

    stdio_listed = f.value("--oneshot", "events", "list", "state")
    assert {ev["name"] for ev in stdio_listed["events"]} == {"test.event", "bad.header.event"}

    class EventsHttpHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *_):
            pass
        def do_GET(self):
            self.send_response(405)
            self.send_header("Content-Length", "0")
            self.end_headers()
        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            req_id = req.get("id", 1)
            method = req.get("method")
            if method == "server/discover":
                payload = {"jsonrpc": "2.0", "id": req_id, "result": {
                    "resultType": "complete", "supportedVersions": ["2026-07-28"],
                    "capabilities": {"extensions": {"io.modelcontextprotocol/events": {}}},
                    "ttlMs": 60000, "cacheScope": "public",
                    "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "http-ev", "version": "1"}},
                }}
            elif method == "events/list":
                payload = {"jsonrpc": "2.0", "id": req_id, "result": {
                    "resultType": "complete",
                    "events": [
                        {"name": "bad.header.event", "delivery": ["poll"],
                         "inputSchema": {"type": "object", "properties": {
                             "ratio": {"type": "number", "x-mcp-header": "InvalidFloatHeader"},
                         }}},
                        {"name": "good.event", "delivery": ["poll"],
                         "inputSchema": {"type": "object", "properties": {
                             "repo": {"type": "string", "x-mcp-header": "Repo"},
                         }}},
                    ],
                }}
            else:
                payload = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "unused"}}
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    class QuickServer(ThreadingHTTPServer):
        def server_bind(self):
            socketserver.TCPServer.server_bind(self)
            self.server_name = "localhost"
            self.server_port = self.server_address[1]

    srv = QuickServer(("127.0.0.1", 0), EventsHttpHandler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        f.settings["servers"]["http_ev"] = {
            "transport": "http", "url": f"http://127.0.0.1:{srv.server_port}/mcp",
        }
        f.save_config()
        http_res = f.invoke("--json", "--oneshot", "events", "list", "http_ev")
        http_events = json.loads(http_res.stdout)["events"]
        assert [ev["name"] for ev in http_events] == ["good.event"]
        assert "bad.header.event" in http_res.stderr and "x-mcp-header" in http_res.stderr
    finally:
        srv.shutdown()
        srv.server_close()

    check_poll_restart(f)
