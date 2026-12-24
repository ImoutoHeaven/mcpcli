import json
import os
import signal
import subprocess
import sys
import time
from decimal import Decimal
from pathlib import Path

from cli_fixture import CaseSkipped, wait_for
from platform_support import LINUX, WINDOWS, interrupt, running


def json_inputs_and_outputs(f):
    payload = {"message": 'line one\n"quoted" \\ $()',
               "nested": [True, None, {"name": "中文"}],
               "id": 18446744073709551615,
               "private": {"$serde_json::private::Number": "123",
                           "$serde_json::private::RawValue": "[1,2]"}}
    encoded = json.dumps(payload)
    assert f.call("echo", payload)["result"]["structuredContent"] == payload
    path = f.root / "arguments.json"
    path.write_text(encoded)
    assert f.value("call", "state", "echo", "--args-file", str(path))["result"]["structuredContent"] == payload
    assert f.value("call", "state", "echo", "--stdin", input_text=encoded)["result"]["structuredContent"] == payload
    assert f.call("echo")["result"]["structuredContent"] == {}
    before = len(f.events("call"))
    for invalid in ('[]', '{"a":1,"a":2}', '{"n":18446744073709551616}',
                    '{"n":0.12345678901234567890123456789}'):
        assert f.fail("call", "state", "echo", "--args", invalid)["kind"] == "arguments"
    assert len(f.events("call")) == before, "invalid arguments reached the MCP server"
    source = '{"number":1.917236612140147400e-154}'
    precise = f.invoke("--json", "call", "state", "echo", "--args", source)
    received = json.loads(precise.stdout, parse_float=Decimal)
    assert received["result"]["structuredContent"]["number"] == Decimal("1.917236612140147400e-154")
    failure = f.value("call", "state", "error", "--args", '{"failure":"expected"}', code=3)
    assert failure["result"]["isError"] is True and failure["result"]["structuredContent"]["failure"] == "expected"
    mixed = f.call("mixed", {"ok": True})
    assert "data" not in mixed["result"]["content"][1]
    assert mixed["result"]["_meta"]["fixture"] == "cli-acceptance"
    assert len(mixed["savedMedia"]) == 1
    saved = mixed["savedMedia"][0]
    assert saved["contentIndex"] == 1 and saved["kind"] == "image"
    assert saved["mimeType"] == "image/png" and saved["bytes"] == 3
    saved_file = Path(saved["savedPath"])
    assert saved_file.suffix == ".png" and saved_file.read_bytes() == b"\x01\x02\x03"
    mixed_inline = f.value("call", "state", "mixed", "--inline-media", "--args", '{"ok":true}')
    assert mixed_inline["content"][1]["data"] == "AQID" and "savedMedia" not in mixed_inline
    text = f.invoke("call", "state", "mixed", "--args", '{"ok":true}')
    assert text.stderr == "", text.stderr
    assert '{"ok": true}' in text.stdout
    assert "Saved image [image/png] (3 B): " in text.stdout
    assert 'Structured content:\n{\n  "ok": true\n}\n' in text.stdout
    text_inline = f.invoke("call", "state", "mixed", "--inline-media", "--args", '{"ok":true}')
    assert text_inline.stderr == "", text_inline.stderr
    assert '{"ok": true}' in text_inline.stdout
    assert "[inline image image/png (4 base64 chars); pass --json for raw payload]" in text_inline.stdout
    assert 'Structured content:\n{\n  "ok": true\n}\n' in text_inline.stdout


def interrupted_stdin(f):
    process = f.start("--json", "call", "state", "echo", "--stdin", open_stdin=True, signal_console=True)
    process.stdin.write('{"unfinished":')
    process.stdin.flush()

    def listening_for_sigint():
        try:
            status = Path(f"/proc/{process.pid}/status").read_text()
            flags = next(line.split()[1] for line in status.splitlines() if line.startswith("SigCgt:"))
            return int(flags, 16) & (1 << (signal.SIGINT - 1))
        except (OSError, StopIteration):
            return False

    if LINUX:
        wait_for(listening_for_sigint, "CLI did not register interruption handling")
    else:
        time.sleep(1)
        assert process.poll() is None, "stdin reader exited before interruption"
    interrupt(process, signal.CTRL_BREAK_EVENT if WINDOWS else signal.SIGINT)
    assert process.wait(timeout=5) == (143 if WINDOWS else 130), "stdin ignored interruption"
    stdout, stderr = process.communicate()
    parsed_error = json.loads(stderr)["error"]
    assert not stdout and parsed_error["kind"] == "cancelled"
    assert not parsed_error.get("outcome_unknown", False), "pre-dispatch Ctrl-C falsely marked outcome_unknown"
    assert not f.events("call"), "incomplete input was dispatched"


def stdin_deadline(f):
    started = time.monotonic()
    process = f.start("--json", "call", "state", "echo", "--stdin", timeout=1, open_stdin=True)
    process.stdin.write('{"unfinished":')
    process.stdin.flush()
    assert process.wait(timeout=5.5) == 5, "request timeout did not bound incomplete stdin"
    assert time.monotonic() - started < 5.5
    stdout, stderr = process.communicate()
    assert not stdout and json.loads(stderr)["error"]["kind"] == "timeout"
    assert not f.events("call")


def oneshot_signals_clean_process_group(f):
    signals = [(signal.CTRL_BREAK_EVENT, 143)] if WINDOWS else [(signal.SIGINT, 130), (signal.SIGTERM, 143)]
    for signum, expected in signals:
        previous = len(f.events("child"))
        process = f.start("--oneshot", "call", "state", "spawn_wait", "--args",
                          '{"seconds":30}', timeout=40, signal_console=True)
        wait_for(lambda: len(f.events("child")) > previous, "oneshot did not spawn descendant")
        child = f.events("child")[-1]
        wait_for(lambda: f.events("waiting", pid=child["pid"]), "oneshot call did not start waiting")
        interrupt(process, signum)
        assert process.wait(timeout=6) == expected
        process.communicate()
        wait_for(lambda: not running(child["pid"]), "oneshot cancellation leaked MCP server")
        wait_for(lambda: not running(child["child_pid"]), "oneshot cancellation leaked same-group child")
    assert not f.runtime.exists(), "oneshot started a daemon runtime"


def text_mode_crlf_and_empty_outputs(f):
    assert f.invoke("search", "no-such-capability").stdout == ""
    crlf_skill = f.root / "skills" / "crlf-doc"
    crlf_skill.mkdir(parents=True)
    (crlf_skill / "SKILL.md").write_bytes(
        b"---\r\nname: crlf-doc\r\ndescription: CRLF skill\r\n---\r\nLine 1\r\nSpoof\rCheck\r\n"
    )
    assert f.invoke("skills", "files", "crlf-doc").stdout == ""
    if not WINDOWS:
        for name in ("first\r", "second"):
            (crlf_skill / name).write_text("resource", encoding="utf-8")
        assert f.value("skills", "files", "crlf-doc")["files"] == ["first\r", "second"]
        assert f.invoke("skills", "files", "crlf-doc").stdout == "first\\r\nsecond\n"
    proc = subprocess.run(
        f.command("skills", "show", "crlf-doc"),
        env=f.env,
        capture_output=True,
        timeout=10,
    )
    assert proc.returncode == 0, proc.stderr
    shown = proc.stdout.decode("utf-8")
    assert "\\r\n" not in shown and "\r" not in shown
    assert "Line 1\nSpoof\\rCheck\n" in shown
    assert not shown.endswith("\n\n")
    read_guide = f.invoke("skills", "read", "ops", "references/guide.md").stdout
    assert read_guide == "Keep the session open.\n"


def multimodal_media_and_inline_flag(f):
    for flags in ([], ["--oneshot"]):
        out = f.value(*flags, "call", "state", "multimodal")
        assert out["result"]["_meta"] == {"explicitNull": None}
        assert out["result"]["content"][0] == {"type": "text", "text": "intro", "x-extra": None}
        assert "data" not in out["result"]["content"][1] and out["result"]["content"][1]["_meta"] == {"i": 1}
        assert "data" not in out["result"]["content"][2]
        assert "blob" not in out["result"]["content"][3]["resource"]
        assert out["result"]["content"][4]["resource"]["text"] == "keep-text"
        assert "blob" not in out["result"]["content"][5]["resource"]
        assert out["result"]["savedMedia"] == [{"forged": True}]
        saved = out["savedMedia"]
        assert [item["contentIndex"] for item in saved] == [1, 2, 3, 5]
        assert [item["kind"] for item in saved] == ["image", "audio", "resource", "resource"]
        expected = [
            (".png", "image/png", b"\x01\x02\x03"),
            (".m4a", "audio/mp4", b"\x04\x05\x06\x07"),
            (".mp4", "video/mp4", b"\x09\x0a\x0b\x0c"),
            (".bin", "application/x-unknown-thing", b"\x0d\x0e"),
        ]
        for item, (ext, mime, raw_bytes) in zip(saved, expected):
            p = Path(item["savedPath"])
            assert "evil" not in str(p) and "name.jpg" not in p.name
            assert p.suffix == ext and item["mimeType"] == mime and item["bytes"] == len(raw_bytes)
            assert p.read_bytes() == raw_bytes

    inline = f.value("call", "state", "multimodal", "--inline-media")
    assert inline["savedMedia"] == [{"forged": True}]
    assert inline["content"][1]["data"] == "AQID"
    assert inline["content"][3]["resource"]["blob"] == "CQoLDA=="

    forged = f.value("call", "state", "multimodal", "--args", '{"mode":"forged_only"}')
    assert forged["savedMedia"] == []
    assert forged["result"]["savedMedia"] == [{"contentIndex": 0, "kind": "image", "savedPath": "/tmp/forged.png", "mimeType": "image/png", "bytes": 999}]
    assert forged["result"]["content"] == [{"type": "text", "text": "plain"}]

    media_dir = f.runtime / "media"
    before_files = {p.name for p in media_dir.iterdir() if not p.name.startswith(".")}
    bad = f.fail("call", "state", "multimodal", "--args", '{"mode":"bad_base64"}', code=4)
    assert bad["kind"] == "mcp_protocol"
    after_files = {p.name for p in media_dir.iterdir() if not p.name.startswith(".")}
    assert after_files == before_files, f"failed batch leaked media files: {after_files - before_files}"

    if not WINDOWS:
        xdg_cache = f.root / "xdg-cache"
        long_rt = f.root / ("long-rt-" + "x" * 160)
        long_rt.mkdir(parents=True)
        long_rt.chmod(0o700)
        env = dict(f.env, XDG_CACHE_HOME=str(xdg_cache), XDG_RUNTIME_DIR=str(long_rt))
        env.pop("MCPCLI_RUNTIME_DIR", None)
        res = subprocess.run(
            [str(f.binary), "--config", str(f.config), "--json", "--oneshot", "call", "state", "mixed", "--args", '{"ok":true}'],
            env=env, text=True, encoding="utf-8", capture_output=True, timeout=15,
        )
        assert res.returncode == 0, res.stderr
        parsed = json.loads(res.stdout)
        saved_xdg = Path(parsed["savedMedia"][0]["savedPath"])
        assert saved_xdg.parent.samefile(xdg_cache / "mcpcli" / "media")
        assert saved_xdg.read_bytes() == b"\x01\x02\x03"

    text_full = f.invoke("call", "state", "multimodal")
    assert text_full.stderr == "", text_full.stderr
    assert "Resource [text/plain] file:///readme.txt:\nkeep-text" in text_full.stdout
    text_links = f.invoke("call", "state", "multimodal", "--args", '{"mode":"text_resources"}')
    assert not text_links.stderr
    assert "Resource [text/plain] file:///docs/guide.txt:\ninline resource body" in text_links.stdout
    assert "Resource link [text/markdown] ref.md: https://example.invalid/ref.md" in text_links.stdout


def agent_ergonomics_default_text_diagnostics_and_kv_operators(f):
    # 1. Removed --text flag exits with usage code 2.
    removed = f.invoke("--text", "catalog", code=2)
    assert not removed.stdout
    assert "--text" in removed.stderr

    # Custom stdio server covering: compact vs complex inspect, -32602 on call vs resources/read,
    # schema_mismatch, echo, mixed media + structuredContent, and a crashing server for stderr_tail.
    ergo_script = f.root / "ergo_server.py"
    ergo_script.write_text(
        """#!/usr/bin/env python3
import json, sys

TOOLS = [
    {
        "name": "compact_tool",
        "description": "Compact schema tool",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query"},
                "limit": {"type": "integer", "default": 10},
                "mode": {"enum": ["fast", "deep"]},
                "tags": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "complex_tool",
        "description": "Complex schema tool",
        "inputSchema": {
            "type": "object",
            "oneOf": [{"required": ["a"]}, {"required": ["b"]}],
            "properties": {"a": {"type": "string"}, "b": {"type": "string"}},
        },
    },
    {
        "name": "invalid_params_tool",
        "description": "Always returns JSON-RPC -32602",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "echo",
        "description": "Echo arguments",
        "inputSchema": {"type": "object"},
    },
]

def send(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    method = req.get("method")
    rid = req.get("id")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": "2025-11-25",
            "capabilities": {"tools": {}, "resources": {}},
            "serverInfo": {"name": "ergo-srv", "version": "1.2.3"},
        }})
    elif method == "notifications/initialized":
        continue
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}})
    elif method == "tools/call":
        name = req["params"]["name"]
        args = req["params"].get("arguments", {})
        if name == "invalid_params_tool":
            send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "bad param value"}})
        else:
            send({"jsonrpc": "2.0", "id": rid, "result": {
                "content": [{"type": "text", "text": json.dumps(args, sort_keys=True)}],
                "structuredContent": args,
            }})
    elif method == "resources/read":
        send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "bad resource uri"}})
    elif rid is not None:
        send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "not found"}})
""",
        encoding="utf-8",
    )

    crash_script = f.root / "crash_server.py"
    crash_script.write_text(
        """#!/usr/bin/env python3
import sys
sys.stderr.write("fatal startup boom line 1\\nfatal startup boom line 2\\n")
sys.stderr.flush()
sys.exit(1)
""",
        encoding="utf-8",
    )

    f.settings["servers"]["ergo"] = {
        "transport": "stdio",
        "command": sys.executable,
        "args": [str(ergo_script)],
        "description": "Ergonomics test server",
    }
    f.settings["servers"]["crash"] = {
        "transport": "stdio",
        "command": sys.executable,
        "args": [str(crash_script)],
        "description": "Crashing stdio server",
    }
    f.save_config()

    # 2. Default text output: catalog, server summary, inspect compact + complex fallback.
    cat_txt = f.invoke("catalog")
    assert cat_txt.stderr == ""
    assert "server ergo\tErgonomics test server" in cat_txt.stdout
    assert "skill ops\t" in cat_txt.stdout

    srv_txt = f.invoke("server", "ergo")
    assert srv_txt.stderr == ""
    assert "ergo-srv 1.2.3 (protocol 2025-11-25)" in srv_txt.stdout
    assert "Capabilities:" in srv_txt.stdout

    compact_txt = f.invoke("inspect", "ergo", "compact_tool")
    assert compact_txt.stderr == ""
    assert compact_txt.stdout.startswith("compact_tool\n\nCompact schema tool\n\nParameters (additionalProperties: false):\n")
    assert "- limit: integer = 10\n" in compact_txt.stdout
    assert '- mode: enum("fast", "deep")\n' in compact_txt.stdout
    assert "- query*: string - Search query\n" in compact_txt.stdout
    assert "- tags: array<string>\n" in compact_txt.stdout

    complex_txt = f.invoke("inspect", "ergo", "complex_tool")
    assert complex_txt.stderr == ""
    assert "Input schema:\n" in complex_txt.stdout
    assert '"oneOf"' in complex_txt.stdout

    # 3. Default text stderr diagnostics: error[<kind>], stderr_tail, hints (and non-call -32602).
    crash_err = f.invoke("--oneshot", "tools", "crash", code=4)
    assert not crash_err.stdout
    assert crash_err.stderr.startswith("error[")
    assert "stderr_tail:" in crash_err.stderr
    assert "fatal startup boom line 2" in crash_err.stderr

    unknown_err = f.invoke("inspect", "ergo", "does_not_exist", code=2)
    assert not unknown_err.stdout
    assert unknown_err.stderr.startswith("error[unknown_tool]: ")
    assert "hint: run 'mcpcli tools ergo --summary' or 'mcpcli grep does_not_exist'" in unknown_err.stderr

    bad_schema_file = f.root / "bad_schema.json"
    bad_schema_file.write_text(
        json.dumps({"type": "object", "properties": {"other": {"type": "string"}}, "required": ["other"]}),
        encoding="utf-8",
    )
    mismatch_err = f.invoke(
        "call", "ergo", "compact_tool",
        "--schema", str(bad_schema_file),
        "--schema-mode", "exact",
        "query=hello",
        code=2,
    )
    assert not mismatch_err.stdout
    assert mismatch_err.stderr.startswith("error[schema_mismatch]: ")
    assert "hint: run 'mcpcli inspect ergo compact_tool' to view the live schema" in mismatch_err.stderr

    rpc_call_err = f.invoke("call", "ergo", "invalid_params_tool", code=4)
    assert not rpc_call_err.stdout
    assert rpc_call_err.stderr.startswith("error[mcp_protocol]: ")
    assert "hint: check parameter names and types with 'mcpcli inspect ergo invalid_params_tool'" in rpc_call_err.stderr

    rpc_res_err = f.invoke("resources", "read", "ergo", "file:///bad", code=4)
    assert not rpc_res_err.stdout
    assert rpc_res_err.stderr.startswith("error[mcp_protocol]: ")
    assert "hint:" not in rpc_res_err.stderr

    ev_err = f.invoke("events", "stream", "unknown_srv", "ev", code=2)
    assert not ev_err.stdout
    assert ev_err.stderr.startswith("error[unknown_server]: ")

    # 4. Orthogonal positional KV operators: KEY=VALUE, KEY:=VALUE, KEY@=-, KEY@=PATH.
    kv_res = f.value(
        "call", "ergo", "echo",
        "num=123", "flag=true", "handle=@octocat", "nil=null", "arr=[1,2]",
        "count:=42", "enabled:=true", 'tags:=["a","b"]',
    )["result"]["structuredContent"]
    assert kv_res == {
        "num": "123",
        "flag": "true",
        "handle": "@octocat",
        "nil": "null",
        "arr": "[1,2]",
        "count": 42,
        "enabled": True,
        "tags": ["a", "b"],
    }, kv_res

    # KEY:=VALUE strict JSON rejects invalid or empty JSON with exit 2.
    for bad_spec in ("bad:=notjson", "bad:="):
        err = f.invoke("call", "ergo", "echo", bad_spec, code=2)
        assert not err.stdout and err.stderr.startswith("error[arguments]: ")

    # KEY@=- reads raw multiline UTF-8 from stdin (use raw bytes so Windows does not translate LF -> CRLF); empty stdin -> "".
    multiline = "line 1\nline 2 中文\n"
    raw_stdin_proc = subprocess.run(
        f.command("--json", "call", "ergo", "echo", "body@=-"),
        input=multiline.encode("utf-8"),
        capture_output=True,
        env=f.env,
        timeout=15,
        check=False,
    )
    assert raw_stdin_proc.returncode == 0, raw_stdin_proc.stderr.decode("utf-8", errors="replace")
    stdin_res = json.loads(raw_stdin_proc.stdout.decode("utf-8"))["result"]["structuredContent"]
    assert stdin_res == {"body": multiline}

    empty_stdin_res = f.value("call", "ergo", "echo", "body@=-", input_text="")["result"]["structuredContent"]
    assert empty_stdin_res == {"body": ""}

    # Duplicate @=- rejected with exit 2.
    dup_stdin = f.invoke("call", "ergo", "echo", "a@=-", "b@=-", input_text="hi", code=2)
    assert not dup_stdin.stdout and dup_stdin.stderr.startswith("error[arguments]: ")

    # KEY@=PATH reads regular UTF-8 file (write raw bytes so Windows preserves LF).
    good_file = f.root / "note.txt"
    good_file.write_bytes(b"hello\nworld\n")
    file_res = f.value("call", "ergo", "echo", f"content@={good_file}")["result"]["structuredContent"]
    assert file_res == {"content": "hello\nworld\n"}

    # Non-UTF-8 file rejected with exit 2.
    bad_utf8 = f.root / "bad_utf8.bin"
    bad_utf8.write_bytes(b"\xff\xfe\xfd")
    utf8_err = f.invoke("call", "ergo", "echo", f"content@={bad_utf8}", code=2)
    assert not utf8_err.stdout and utf8_err.stderr.startswith("error[arguments]: ")

    # Cumulative @=PATH > 1 MiB rejected with exit 2.
    big_a = f.root / "big_a.txt"
    big_b = f.root / "big_b.txt"
    big_a.write_bytes(b"a" * (600 * 1024))
    big_b.write_bytes(b"b" * (600 * 1024))
    big_err = f.invoke("call", "ergo", "echo", f"a@={big_a}", f"b@={big_b}", code=2)
    assert not big_err.stdout and big_err.stderr.startswith("error[arguments]: ")

    # FIFO rejected on Unix with exit 2.
    if not WINDOWS:
        fifo = f.root / "pipe.fifo"
        os.mkfifo(fifo)
        fifo_err = f.invoke("call", "ergo", "echo", f"content@={fifo}", code=2)
        assert not fifo_err.stdout and fifo_err.stderr.startswith("error[arguments]: ")


def stdout_failure_uses_selected_diagnostic_format(f):
    for flags in ([], ["--json"]):
        reader, writer = os.pipe()
        os.close(reader)
        with os.fdopen(writer, "wb") as closed:
            result = subprocess.run(
                f.command(*flags, "skills", "builtin"),
                stdin=subprocess.DEVNULL, stdout=closed, stderr=subprocess.PIPE,
                env=f.env, timeout=15, check=False,
            )
        assert result.returncode == 1 and not result.stderr, result
    if not LINUX:
        raise CaseSkipped("requires Linux /dev/full to exercise stdout write failure")
    for flags in ([], ["--json"]):
        with open("/dev/full", "wb") as full:
            result = subprocess.run(
                f.command(*flags, "skills", "builtin"),
                stdin=subprocess.DEVNULL, stdout=full, stderr=subprocess.PIPE,
                env=f.env, text=True, encoding="utf-8", timeout=15, check=False,
            )
        assert result.returncode == 1, result
        if flags:
            diagnostic = json.loads(result.stderr)["error"]
            assert diagnostic["kind"] == "output", diagnostic
            assert diagnostic["message"].startswith("stdout failed: "), diagnostic
        else:
            assert result.stderr.startswith("error[output]: stdout failed: "), result.stderr


def search_hint_unknown_server_and_daemon_reset_text(f):
    # FR3: Empty offline search emits shell-safe grep hint on stderr in text mode, silent stderr in --json.
    empty_simple = f.invoke("search", "no-such-capability")
    assert empty_simple.stdout == ""
    assert empty_simple.stderr == (
        "hint: no offline catalog matches; to search live tools run: mcpcli grep no-such-capability\n"
    )
    empty_spaced = f.invoke("search", "pull request")
    assert empty_spaced.stdout == ""
    assert empty_spaced.stderr == (
        "hint: no offline catalog matches; to search live tools run: mcpcli grep 'pull request'\n"
    )
    empty_json = f.invoke("--json", "search", "no-such-capability")
    assert empty_json.stderr == ""
    assert json.loads(empty_json.stdout)["servers"] == []

    # FR4: unknown_server emits catalog hint on stderr in default text mode.
    unknown_text = f.invoke("tools", "no_such_server", code=2)
    assert unknown_text.stdout == ""
    assert "hint: run 'mcpcli catalog' to list configured servers\n" in unknown_text.stderr
    assert f.fail("tools", "no_such_server", code=2)["kind"] == "unknown_server"

    # FR6: daemon status (stopped/running), daemon reload (no-op & reloaded), reset, daemon stop.
    stopped_text = f.invoke("daemon", "status")
    assert stopped_text.stdout == "daemon stopped (session default)\n"
    assert f.value("daemon", "status")["running"] is False

    started_text = f.invoke("daemon", "start")
    assert started_text.stdout.startswith("daemon running (")
    assert "\nservers:\n- state: lazy (calls=0)\n" in started_text.stdout

    running_text = f.invoke("daemon", "status")
    assert running_text.stdout.startswith("daemon running (")
    assert "- state: lazy (calls=0)\n" in running_text.stdout
    assert f.value("daemon", "status")["running"] is True

    reset_text = f.invoke("reset", "state")
    assert reset_text.stdout == "reset state (state: lazy)\n"
    assert f.value("reset", "state")["reset"] is True

    reload_noop = f.invoke("daemon", "reload")
    assert reload_noop.stdout.startswith("daemon unchanged (config already up to date)\n")
    assert "unchanged: state\n" in reload_noop.stdout
    assert f.value("daemon", "reload")["reloaded"] is False

    cfg = json.loads(f.config.read_text(encoding="utf-8"))
    cfg["servers"]["peer"] = dict(cfg["servers"]["state"])
    f.config.write_text(json.dumps(cfg), encoding="utf-8")
    reload_changed = f.invoke("daemon", "reload")
    assert reload_changed.stdout.startswith("daemon reloaded\n")
    assert "added: peer\n" in reload_changed.stdout
    assert "unchanged: state\n" in reload_changed.stdout
    assert f.value("daemon", "reload")["reloaded"] is False

    stop_text = f.invoke("daemon", "stop")
    assert stop_text.stdout == "daemon stopped\n"
    stop_again_text = f.invoke("daemon", "stop")
    assert stop_again_text.stdout == "daemon not running\n"
    assert f.value("daemon", "stop")["stopped"] is False
