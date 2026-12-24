import json
import sys
import threading
import time
from pathlib import Path


def v07_tools_filter_and_summary(f):
    # Empty --filter fails locally with exit 2.
    err_empty = f.fail("tools", "state", "--filter", "", code=2)
    assert err_empty["kind"] == "query"
    assert not f.runtime.exists()

    # Default output preserves v0.6.0 {"pages": [...]} shape.
    raw = f.value("tools", "state")
    assert "pages" in raw and "tools" not in raw

    # --filter outputs flattened {"tools": [...]} with case-insensitive name/description match.
    filtered = f.value("tools", "state", "--filter", "PROGRESS")
    assert "pages" not in filtered
    assert [t["name"] for t in filtered["tools"]] == ["progress_wait"]
    assert "inputSchema" in filtered["tools"][0]

    # --summary outputs compact {name, description?, annotations?} without inputSchema.
    summarized = f.value("tools", "state", "--filter", "progress_wait", "--summary")
    assert "pages" not in summarized
    assert summarized["tools"] == [{
        "name": "progress_wait",
        "description": "Progress Wait Summary Line",
        "annotations": {"readOnlyHint": True},
    }]

    # Default text renders flattened --filter/--summary output cleanly.
    text = f.invoke("tools", "state", "--filter", "progress_wait", "--summary").stdout
    assert text == "progress_wait\nProgress Wait Summary Line\n"


def v09_deep_arguments_and_schema_match_oneshot(f):
    nested = "boundary"
    for _ in range(63):
        nested = [nested]
    arguments = {"value": nested}
    schema_file = f.root / "deep-schema.json"
    schema_file.write_text(json.dumps({
        "type": "object", "additionalProperties": True, "examples": nested,
    }), encoding="utf-8")
    for extra in ([], ["--oneshot"]):
        out = f.value(*extra, "call", "state", "get",
                      "--args", json.dumps(arguments), "--schema", str(schema_file))
        assert out["result"]["structuredContent"]["state"] == {}
        kv_out = f.value(*extra, "call", "state", "get", "value:=" + json.dumps(nested))
        assert kv_out["result"]["structuredContent"]["state"] == {}
        rejected = f.fail(*extra, "call", "state", "get", "value:=" + json.dumps([nested]))
        assert rejected["kind"] == "arguments", rejected
        assert "maximum nesting depth of 64" in rejected["message"], rejected
    calls = f.events("call", tool="get")
    assert len(calls) == 4
    assert all(call["arguments"] == arguments for call in calls)


def v09_input_payload_limits_match_oneshot(f):
    limit = 1 << 20
    schema_file = f.root / "bounded-schema.json"
    args_file = f.root / "bounded-args.json"
    for envelope in (False, True):
        schema = {"type": "object", "description": ""}
        document = {"inputSchema": schema} if envelope else schema
        size = len(json.dumps(document, separators=(",", ":")).encode("utf-8"))
        schema["description"] = "x" * (limit - size)
        source = json.dumps(document, separators=(",", ":"))
        assert len(source.encode("utf-8")) == limit
        schema_file.write_text(source, encoding="utf-8")
        for extra in ([], ["--oneshot"]):
            out = f.value(*extra, "call", "state", "get", "--schema", str(schema_file))
            assert out["result"]["structuredContent"]["state"] == {}

    samples = ",".join(["1e2"] * 175_000)
    args_source = '{"samples":[' + samples + ']}'
    schema_source = '{"type":"object","examples":[' + samples + ']}'
    for source in (args_source, schema_source):
        assert len(source.encode("utf-8")) < limit
        assert len(json.dumps(json.loads(source), separators=(",", ":")).encode("utf-8")) > limit
    args_file.write_text(args_source, encoding="utf-8")
    schema_file.write_text(schema_source, encoding="utf-8")
    for extra in ([], ["--oneshot"]):
        rejected = f.fail(*extra, "call", "state", "get", "--args-file", str(args_file))
        assert rejected["kind"] == "arguments", rejected
        assert "1 MiB limit" in rejected["message"], rejected
        rejected = f.fail(*extra, "call", "state", "get", "--schema", str(schema_file))
        assert rejected["kind"] == "schema", rejected
        assert "1 MiB limit" in rejected["message"], rejected
    assert len(f.events("call", tool="get")) == 4


def v09_tool_catalog_cache_and_refresh(f):
    def tools_list_count():
        if not f.log.exists():
            return 0
        count = 0
        for line in f.log.read_text(encoding="utf-8").splitlines():
            entry = json.loads(line)
            if entry.get("event") == "method" and entry.get("method") == "tools/list":
                count += 1
        return count

    # 10 consecutive tool calls within TTL must trigger only 1 tools/list RTT.
    for expected in range(1, 11):
        out = f.value("call", "state", "increment")
        assert out["result"]["structuredContent"]["state"]["counter"] == expected
    assert tools_list_count() == 1, f"expected 1 tools/list for 10 calls, got {tools_list_count()}"

    # Sending notifications/tools/list_changed invalidates cache; next call fetches +1.
    f.value("call", "state", "unlock")
    f.value("call", "state", "increment")
    assert tools_list_count() == 2, f"expected 2 tools/list after list_changed, got {tools_list_count()}"

    # --refresh bypasses cache on tools, inspect, and call (+1 each).
    f.value("tools", "state", "--refresh")
    assert tools_list_count() == 3
    f.value("inspect", "state", "get", "--refresh")
    assert tools_list_count() == 4
    f.value("call", "state", "get", "--refresh")
    assert tools_list_count() == 5

    # Subsequent call without --refresh hits the newly populated cache.
    f.value("call", "state", "get")
    assert tools_list_count() == 5


def v09_cross_server_grep(f):
    v09_script = f.script.with_name("v09_server.py")
    alpha_tools = json.dumps([
        {"name": "read_file", "description": "Read a UTF-8 file", "inputSchema": {"type": "object"}},
        {"name": "write_file", "description": "Write file; see read_file", "inputSchema": {"type": "object"}},
        {"name": "Zeta_Read", "description": "Uppercase name\r\nforged_srv / forged_tool\tcheck", "inputSchema": {"type": "object"}},
    ])
    beta_tools = json.dumps([
        {"name": "read_db", "description": "Query database", "inputSchema": {"type": "object"}},
        {"name": "list_tables", "description": "List tables for READ access", "inputSchema": {"type": "object"}},
    ])
    f.settings["servers"] = {
        "alpha": {
            "transport": "stdio",
            "command": sys.executable,
            "args": [str(v09_script), "--name", "alpha", "--tools-json", alpha_tools],
        },
        "beta": {
            "transport": "stdio",
            "command": sys.executable,
            "args": [str(v09_script), "--name", "beta", "--tools-json", beta_tools],
        },
        "slow": {
            "transport": "stdio",
            "command": sys.executable,
            "args": [str(v09_script), "--name", "slow", "--tools-json", alpha_tools, "--delay-list", "15"],
        },
        "broken": {
            "transport": "stdio",
            "command": sys.executable,
            "args": [str(v09_script), "--name", "broken", "--fail-init"],
        },
        "disabled_srv": {
            "transport": "stdio",
            "command": sys.executable,
            "args": [str(v09_script), "--name", "disabled_srv"],
            "enabled": False,
        },
    }
    f.save_config()

    # Exit 2 validation checks (pattern, limit, server count, unknown/disabled server, oneshot+connected-only).
    assert f.fail("grep", "", code=2)["kind"] == "invalid_pattern"
    assert f.fail("grep", "a" * 4097, code=2)["kind"] == "invalid_pattern"
    assert f.fail("grep", "read", "--limit", "0", code=2)["kind"] == "invalid_limit"
    assert f.fail("grep", "read", "--limit", "1001", code=2)["kind"] == "invalid_limit"
    assert f.fail("grep", "read", *[arg for _ in range(65) for arg in ("--server", "alpha")], code=2)["kind"] == "invalid_arguments"
    assert f.fail("grep", "read", "--server", "missing", code=2)["kind"] == "unknown_server"
    assert f.fail("grep", "read", "--server", "disabled_srv", code=2)["kind"] == "server_disabled"
    assert f.fail("--oneshot", "grep", "read", "--connected-only", code=2)["kind"] == "mode"

    # Multi-server search with deterministic ordering: (server, name_match desc, tool_name).
    res = f.value("grep", "read", "--server", "beta", "--server", "alpha")
    assert [(m["server"], m["name"]) for m in res["matches"]] == [
        ("alpha", "Zeta_Read"),
        ("alpha", "read_file"),
        ("alpha", "write_file"),
        ("beta", "read_db"),
        ("beta", "list_tables"),
    ]
    assert res["totalMatches"] == 5
    assert res["truncated"] is False
    assert res["searchedServers"] == ["alpha", "beta"]
    assert res["skippedServers"] == []
    assert res["errors"] == []

    # --limit truncation and --case-sensitive.
    limited = f.value("grep", "read", "--server", "alpha", "--server", "beta", "--limit", "2")
    assert len(limited["matches"]) == 2
    assert limited["totalMatches"] == 5
    assert limited["truncated"] is True

    cs = f.value("grep", "READ", "--server", "alpha", "--server", "beta", "--case-sensitive")
    assert [(m["server"], m["name"]) for m in cs["matches"]] == [("beta", "list_tables")]

    # Default text output: matches, multiline folding against row forgery, zero matches, and stderr error line.
    txt = f.invoke("grep", "read_file", "--server", "alpha")
    assert txt.stdout == "alpha / read_file\tRead a UTF-8 file\nalpha / write_file\tWrite file; see read_file\n"
    assert txt.stderr == ""

    fold_txt = f.invoke("grep", "Zeta_Read", "--server", "alpha")
    assert fold_txt.stdout == "alpha / Zeta_Read\tUppercase name forged_srv / forged_tool check\n"
    assert res["matches"][0]["description"] == "Uppercase name forged_srv / forged_tool check"

    empty_txt = f.invoke("grep", "no_such_tool_xyz", "--server", "alpha")
    assert empty_txt.stdout == ""
    assert empty_txt.stderr == ""

    partial_txt = f.invoke("grep", "read_file", "--server", "alpha", "--server", "broken")
    assert "alpha / read_file\tRead a UTF-8 file\n" in partial_txt.stdout
    assert "broken" in partial_txt.stderr

    # --connected-only skips unconnected servers without cold-starting them.
    cold = f.value("grep", "read", "--server", "alpha", "--server", "beta", "--connected-only", session="conn-only")
    assert cold["matches"] == []
    assert cold["searchedServers"] == []
    assert cold["skippedServers"] == ["alpha", "beta"]
    assert cold["errors"] == []

    f.value("server", "alpha", session="conn-only")
    warm = f.value("grep", "read", "--server", "alpha", "--server", "beta", "--connected-only", session="conn-only")
    assert warm["searchedServers"] == ["alpha"]
    assert warm["skippedServers"] == ["beta"]
    assert len(warm["matches"]) == 3
    status = f.value("daemon", "status", session="conn-only", timeout=None)
    assert status["servers"]["beta"]["state"] == "lazy"

    # 250ms deadline margin: 1 fast + 1 slow server under --timeout 2 -> exit 0 + slow timeout in errors[].
    f.value("daemon", "start", session="margin", timeout=None)
    margin = f.value("grep", "read", "--server", "alpha", "--server", "slow", timeout=2, session="margin")
    assert len(margin["matches"]) == 3
    assert len(margin["errors"]) == 1
    assert margin["errors"][0]["server"] == "slow"
    assert margin["errors"][0]["error"]["code"] == 5

    # --oneshot grep connects concurrently and closes cleanly.
    oneshot = f.value("--oneshot", "grep", "read", "--server", "alpha", "--server", "beta")
    assert [(m["server"], m["name"]) for m in oneshot["matches"]] == [
        ("alpha", "Zeta_Read"),
        ("alpha", "read_file"),
        ("alpha", "write_file"),
        ("beta", "read_db"),
        ("beta", "list_tables"),
    ]

    # Spec c.2: --oneshot grep across 6 servers where the first 4 stall for up to 5s on session close
    # releases concurrency slots immediately (no starvation on servers 5..6) and obeys deadline.
    import http.server
    import socketserver

    grep_finished = threading.Event()

    class SlowCloseGrepServer(http.server.ThreadingHTTPServer):
        request_queue_size = 128
        daemon_threads = True

        def server_bind(self):
            socketserver.TCPServer.server_bind(self)
            self.server_name = "127.0.0.1"
            self.server_port = self.server_address[1]

    class SlowCloseGrepHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(405)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_DELETE(self):
            idx = int(self.path.rsplit("/", 1)[-1])
            if 1 <= idx <= 4 and grep_finished.wait(5.0):
                self.close_connection = True
                return
            self.send_response(200)
            self.send_header("Connection", "close")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self):
            idx = int(self.path.rsplit("/", 1)[-1])
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            if "id" not in req:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            req_id = req["id"]
            method = req.get("method")
            extra = {}
            if method == "initialize":
                extra["Mcp-Session-Id"] = f"sess-{idx}"
                payload = {"jsonrpc": "2.0", "id": req_id, "result": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": f"sc{idx}", "version": "1"},
                }}
            elif method == "tools/list":
                payload = {"jsonrpc": "2.0", "id": req_id, "result": {
                    "tools": [{"name": f"sc_read_{idx}", "description": "ok", "inputSchema": {"type": "object"}}]
                }}
            else:
                payload = {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "no"}}
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            for k, v in extra.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    sc_srv = SlowCloseGrepServer(("127.0.0.1", 0), SlowCloseGrepHandler)
    threading.Thread(target=sc_srv.serve_forever, daemon=True).start()
    try:
        sc_names = [f"sc{i}" for i in range(1, 7)]
        for i, name in enumerate(sc_names, 1):
            f.settings["servers"][name] = {
                "transport": "http",
                "url": f"http://127.0.0.1:{sc_srv.server_port}/mcp/{i}",
            }
        f.save_config()
        t0 = time.monotonic()
        sc_args = [arg for name in sc_names for arg in ("--server", name)]
        sc_out = f.value("--oneshot", "grep", "sc_read_", *sc_args, timeout=2)
        sc_elapsed = time.monotonic() - t0
        assert len(sc_out["matches"]) == 6
        assert sc_out["errors"] == []
        assert sc_elapsed < 3.5, f"expected --oneshot --timeout 2 grep < 3.5s, got {sc_elapsed:.3f}s"
    finally:
        grep_finished.set()
        for name in [f"sc{i}" for i in range(1, 7)]:
            f.settings["servers"].pop(name, None)
        f.save_config()
        sc_srv.shutdown()
        sc_srv.server_close()

    # Exit code priority: 5 when 0 succeeded and all errors are timeout; 4 when 0 succeeded and non-timeout error.
    f.value("daemon", "start", session="timeout-only", timeout=None)
    only_timeout = f.invoke("--json", "grep", "read", "--server", "slow", timeout=1, session="timeout-only", code=5)
    timeout_json = json.loads(only_timeout.stdout)
    assert timeout_json["matches"] == []
    assert timeout_json["errors"][0]["server"] == "slow"
    assert timeout_json["errors"][0]["error"]["code"] == 5

    non_timeout = f.invoke("--json", "grep", "read", "--server", "broken", timeout=5, session="broken-only", code=4)
    broken_json = json.loads(non_timeout.stdout)
    assert broken_json["matches"] == []
    assert broken_json["errors"][0]["server"] == "broken"

    # Existing offline search remains 100% intact.
    offline = f.value("search", "ops", timeout=None)
    assert any(item["name"] == "ops" for item in offline["skills"])


def v09_generic_resources(f):
    v09_script = f.script.with_name("v09_server.py")
    f.settings["servers"] = {
        "res": {
            "transport": "stdio",
            "command": sys.executable,
            "args": [str(v09_script), "--name", "res", "--resources"],
        },
        "nores": {
            "transport": "stdio",
            "command": sys.executable,
            "args": [str(v09_script), "--name", "nores"],
        },
    }
    f.save_config()

    # Daemon path: list (2 pages), templates (via alias 'resource'), and default text output.
    listed = f.value("resources", "list", "res")
    assert len(listed["pages"]) == 2
    assert listed["pages"][0]["resources"][0]["uri"] == "file:///doc.txt"
    assert listed["pages"][1]["resources"][0]["uri"] == "file:///bundle.bin"

    list_txt = f.invoke("resources", "list", "res").stdout
    assert list_txt == "file:///doc.txt\tdoc [text/plain]\nfile:///bundle.bin\tbundle\n"

    tmpls = f.value("resource", "templates", "res")
    assert tmpls["pages"][0]["resourceTemplates"][0]["uriTemplate"] == "file:///items/{id}"
    tmpl_txt = f.invoke("resource", "templates", "res").stdout
    assert tmpl_txt == "file:///items/{id}\titem [application/json]\n"

    # Multi-item contents[] (text + 2 blobs): default atomic save -> {result, savedMedia}.
    read_saved = f.value("resources", "read", "res", "file:///bundle.bin")
    assert len(read_saved["savedMedia"]) == 2
    assert "blob" not in read_saved["result"]["contents"][1]
    assert "blob" not in read_saved["result"]["contents"][2]
    assert Path(read_saved["savedMedia"][0]["savedPath"]).read_bytes() == b"\x01\x02\x03"
    assert Path(read_saved["savedMedia"][1]["savedPath"]).read_bytes() == b"%PDF-1.4"

    read_txt = f.invoke("resources", "read", "res", "file:///bundle.bin").stdout
    assert "bundle header\n" in read_txt
    assert "Saved resource [image/png] (3 B): " in read_txt
    assert "Saved resource [application/pdf] (8 B): " in read_txt

    read_inline_txt = f.invoke("resources", "read", "res", "file:///bundle.bin", "--inline-media")
    assert read_inline_txt.stderr == "", read_inline_txt.stderr
    assert "bundle header\n" in read_inline_txt.stdout
    assert "[inline resource image/png (4 base64 chars); pass --json for raw payload]" in read_inline_txt.stdout
    assert "[inline resource application/pdf (12 base64 chars); pass --json for raw payload]" in read_inline_txt.stdout

    # --inline-media returns raw lossless contents[] without writing new media files.
    media_dir = f.runtime / "media"
    before_files = set(media_dir.rglob("*")) if media_dir.exists() else set()
    read_inline = f.value("resources", "read", "res", "file:///bundle.bin", "--inline-media")
    assert "savedMedia" not in read_inline
    assert len(read_inline["contents"]) == 3
    assert read_inline["contents"][1]["blob"] == "AQID"
    after_files = set(media_dir.rglob("*")) if media_dir.exists() else set()
    assert after_files == before_files

    # --oneshot path: list, templates, read (savedMedia + inline-media).
    os_list = f.value("--oneshot", "resources", "list", "res")
    assert len(os_list["pages"]) == 2
    os_tmpls = f.value("--oneshot", "resource", "templates", "res")
    assert len(os_tmpls["pages"]) == 1
    os_read = f.value("--oneshot", "resources", "read", "res", "file:///bundle.bin")
    assert len(os_read["savedMedia"]) == 2
    assert Path(os_read["savedMedia"][0]["savedPath"]).read_bytes() == b"\x01\x02\x03"
    os_inline = f.value("--oneshot", "resources", "read", "res", "file:///bundle.bin", "--inline-media")
    assert os_inline["contents"][0]["text"] == "bundle header"

    # Server without resources capability fails locally with exit 4 (mcp_protocol); invalid URIs fail with exit 2.
    assert f.fail("resources", "list", "nores", code=4)["kind"] == "mcp_protocol"
    assert f.fail("--oneshot", "resources", "read", "nores", "file:///doc.txt", code=4)["kind"] == "mcp_protocol"
    assert f.fail("resources", "read", "res", "file:///doc\ntxt", code=2)["kind"] == "arguments"
    assert f.fail("resources", "read", "res", "file:///" + "a" * 8200, code=2)["kind"] == "arguments"
