import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cli_fixture import CaseSkipped, error_value
from platform_support import LINUX, WINDOWS


def offline_skills(f):
    for option in ("--help", "--version"):
        process = subprocess.run([str(f.binary), "--config", str(f.root / "missing.json"), option],
                                 env=f.env, text=True, encoding="utf-8", capture_output=True, timeout=3)
        assert process.returncode == 0
    catalog = f.value("catalog")
    assert catalog["agents"] is None
    assert [s["name"] for s in catalog["servers"]] == ["state"]
    assert [s["name"] for s in catalog["skills"]] == ["ops"]
    assert "content" not in catalog["skills"][0]
    assert f.value("search", "ops")["servers"] == []
    assert len(f.value("search", "ops")["skills"]) == 1
    assert f.value("search", "absent")["skills"] == []
    assert f.value("skills", "list")["skills"][0]["description"].endswith("preserve sessions.")
    shown = f.value("skills", "show", "ops")
    assert Path(shown["root"]).samefile(f.skill) and "# Operations" in shown["content"]
    assert f.value("skills", "files", "ops")["files"] == ["references/guide.md"]
    assert f.value("skills", "read", "ops", "references/guide.md")["content"] == "Keep the session open.\n"
    assert f.fail("skills", "read", "ops", "../mcpcli.json")["kind"] == "skill_read"
    (f.skill / "escape").symlink_to(f.config)
    assert f.fail("skills", "read", "ops", "escape")["kind"] == "skill_read"
    assert f.fail("skills", "files", "ops")["kind"] == "skill_files"
    (f.skill / "escape").unlink()
    bad = f.root / "skills" / "bad"
    bad.mkdir()
    (bad / "SKILL.md").write_text("---\nname: wrong\ndescription: Invalid directory name\n---\n")
    assert len(f.value("skills", "list")["warnings"]) == 1
    assert not f.runtime.exists(), "offline discovery started a runtime"
    assert not f.log.exists(), "offline discovery spawned an MCP server"


def state_and_discovery(f):
    listing = f.value("tools", "state")
    tools = [tool for page in listing["pages"] for tool in page["tools"]]
    assert tools and all({"name", "description", "inputSchema"} <= set(tool) for tool in tools)
    assert "admin" not in [tool["name"] for tool in tools]
    assert f.value("inspect", "state", "set")["inputSchema"]["type"] == "object"
    first = f.call("set", {"stage": "canary"})["result"]["structuredContent"]
    second = f.call("get")["result"]["structuredContent"]
    assert first["pid"] == second["pid"] and second["state"]["stage"] == "canary"
    f.call("unlock")
    assert "admin" in [tool["name"] for page in f.value("tools", "state")["pages"] for tool in page["tools"]]
    assert f.call("admin")["result"]["structuredContent"]["state"]["stage"] == "canary"
    one = f.value("--oneshot", "call", "state", "get")["result"]["structuredContent"]
    assert one["state"] == {} and one["pid"] != second["pid"]
    assert f.call("get")["result"]["structuredContent"]["state"]["stage"] == "canary"
    f.value("reset", "state")
    reset = f.call("get")["result"]["structuredContent"]
    assert reset["state"] == {} and reset["pid"] != second["pid"]
    assert len(f.events("start")) == 3


def global_agents(f):
    assert f.value("agents") == {"agents": None}
    assert f.invoke("agents").stdout == ""
    assert f.value("catalog")["agents"] is None
    help_plain = subprocess.run([str(f.binary), "--config", str(f.config), "--help"],
                                env=f.env, text=True, encoding="utf-8", capture_output=True, timeout=3)
    assert help_plain.returncode == 0 and "Global AGENTS.md" not in help_plain.stdout

    project_dir = f.root / "project"
    project_dir.mkdir()
    (project_dir / "AGENTS.md").write_bytes(b"PROJECT_SCOPED_SENTINEL_DO_NOT_READ\n")

    agents_dir = f.root / "ancestor-path-only-token" / "global-docs"
    agents_dir.mkdir(parents=True)
    agents_file = agents_dir / "AGENTS.md"
    raw_content = "# Global MCP Guide\r\nAlways inspect tool schemas before calling.\r\nSpoof\rGuard\r\x1b[31m\u202e"
    expected_preview = "# Global MCP Guide Always inspect tool schemas before calling. Spoof Guard \x1b[31m\u202e"
    expected_safe_preview = "# Global MCP Guide Always inspect tool schemas before calling. Spoof Guard \\u{1b}[31m\\u{202e}"
    agents_file.write_bytes(raw_content.encode("utf-8"))
    f.settings["agents"] = "./ancestor-path-only-token/global-docs/AGENTS.md"
    f.save_config()

    scoped_env = dict(f.env, MCPCLI_CONFIG=str(f.config))
    empty_env = dict(f.env, MCPCLI_CONFIG="")
    for extra in ([], ["-c", str(f.config)]):
        empty = subprocess.run([str(f.binary), *extra, "catalog"], env=empty_env, cwd=f.root,
                               capture_output=True, timeout=5)
        assert empty.returncode == 2 and not empty.stdout

    def check_catalog(env, cwd, extra=()):
        proc = subprocess.run([str(f.binary), "--json", "catalog", *extra], env=env, cwd=cwd,
                              text=True, encoding="utf-8", capture_output=True, timeout=5)
        assert proc.returncode == 0, proc.stderr
        catalog = json.loads(proc.stdout)
        assert set(catalog["agents"].keys()) == {"path", "preview", "truncated"}
        assert Path(catalog["agents"]["path"]).samefile(agents_file)
        assert catalog["agents"]["preview"] == expected_preview
        assert catalog["agents"]["truncated"] is False
        assert "PROJECT_SCOPED_SENTINEL" not in proc.stdout

    check_catalog(f.env, f.root)
    check_catalog(scoped_env, project_dir)
    check_catalog(dict(f.env, MCPCLI_CONFIG="missing.json"), project_dir, ["--config", str(f.config)])
    if LINUX:
        # Keep the non-UTF-8 name out of the CI artifact ZIP even if an assertion fails.
        with tempfile.TemporaryDirectory(dir=f.root) as tmp:
            raw_cfg = Path(tmp) / os.fsdecode(b"config-\xff.json")
            raw_cfg.write_text(json.dumps({"version": 1, "agents": str(agents_file.resolve())}), encoding="utf-8")
            check_catalog(dict(f.env, MCPCLI_CONFIG=str(raw_cfg)), project_dir)

    text_catalog = f.invoke("catalog").stdout
    cat_lines = text_catalog.splitlines()
    assert len(cat_lines) == 3
    col0, col1, col2 = cat_lines[0].split("\t")
    assert col0.startswith("agents ") and Path(col0[len("agents "):]).samefile(agents_file)
    assert col1 == expected_safe_preview
    assert col2 == "run 'mcpcli agents' to read full global AGENTS.md if you have not read it yet"
    assert "\x1b" not in text_catalog and "\u202e" not in text_catalog
    assert cat_lines[1].startswith("server state\t") and cat_lines[2].startswith("skill ops\t")

    direct = f.value("agents")
    assert Path(direct["agents"]["path"]).samefile(agents_file)
    assert direct["agents"]["content"] == raw_content
    assert f.invoke("agents").stdout == (
        "# Global MCP Guide\nAlways inspect tool schemas before calling.\nSpoof\\rGuard\\r\\u{1b}[31m\\u{202e}\n"
    )

    for absent in ("inspect tool schemas", "agents.md", "absent-capability", "ancestor-path-only-token"):
        unmatched = f.value("search", absent)
        assert set(unmatched.keys()) == {"servers", "skills", "warnings"}
        assert unmatched["servers"] == [] and unmatched["skills"] == []
        assert f.invoke("search", absent).stdout == ""
    matched_server = f.value("search", "Stateful")
    assert set(matched_server.keys()) == {"servers", "skills", "warnings"}
    assert [s["name"] for s in matched_server["servers"]] == ["state"]
    matched_skill = f.value("search", "ops")
    assert set(matched_skill.keys()) == {"servers", "skills", "warnings"}
    assert [s["name"] for s in matched_skill["skills"]] == ["ops"]

    for help_args in (["-h"], ["--help"], ["--help", "--timeout", "not-a-number", "--json", "--json"],
                      ["--help", "catalog"], ["--help", "--version"], ["-hV"],
                      ["--help", "--unknown"], ["catalog", "--help"], ["skills", "show", "-h"]):
        help_with_agents = subprocess.run([str(f.binary), *help_args], env=scoped_env, cwd=project_dir,
                                          text=True, encoding="utf-8", capture_output=True, timeout=3)
        assert help_with_agents.returncode == 0
        assert "MCPCLI_CONFIG" in help_with_agents.stdout and "mcpcli.json" in help_with_agents.stdout
        assert str(f.config) not in help_with_agents.stdout
        assert "Global AGENTS.md" not in help_with_agents.stdout
        assert "# Global MCP Guide" not in help_with_agents.stdout
        assert "Always inspect tool schemas before calling." not in help_with_agents.stdout
        assert "Spoof" not in help_with_agents.stdout
        assert "PROJECT_SCOPED_SENTINEL" not in help_with_agents.stdout

    for other_args in (["call", "--help"], ["catalog", "--help"], ["--version", "--help"], ["-Vh"]):
        other_output = subprocess.run([str(f.binary), "--config", str(f.config), *other_args],
                                      env=f.env, text=True, encoding="utf-8", capture_output=True, timeout=3)
        assert other_output.returncode == 0
        assert "Global AGENTS.md" not in other_output.stdout
        assert "Always inspect tool schemas before calling." not in other_output.stdout

    nested_cfg_dir = f.root / "nested-config"
    nested_cfg_dir.mkdir()
    nested_cfg = nested_cfg_dir / "mcpcli.json"
    nested_cfg.write_text(json.dumps({
        "version": 1,
        "agents": "../ancestor-path-only-token/global-docs/AGENTS.md",
        "servers": {"state": {
            "transport": "stdio", "command": sys.executable,
            "args": [str(f.script), "--log", str(f.log)], "cwd": "..",
        }},
        "skills": ["../skills"],
    }), encoding="utf-8")
    nested_cat = subprocess.run([str(f.binary), "--config", str(nested_cfg), "--json", "catalog"],
                                env=f.env, text=True, encoding="utf-8", capture_output=True, timeout=5)
    assert nested_cat.returncode == 0, nested_cat.stderr
    nested_payload = json.loads(nested_cat.stdout)
    assert set(nested_payload["agents"].keys()) == {"path", "preview", "truncated"}
    assert Path(nested_payload["agents"]["path"]).samefile(agents_file)
    assert nested_payload["agents"]["preview"] == expected_preview
    assert nested_payload["agents"]["truncated"] is False
    assert [s["name"] for s in nested_payload["skills"]] == ["ops"]

    if not WINDOWS:
        for idx, (dir_name, expected_escaped) in enumerate([
            ("dir\rspoof", "dir\\rspoof"),
            ("dir\nspoof", "dir\\nspoof"),
            ("dir\tspoof", "dir\\tspoof"),
            ("dir\r\nspoof", "dir\\r\\nspoof"),
        ]):
            ctrl_dir = f.root / f"ctrl-{idx}" / dir_name
            ctrl_dir.mkdir(parents=True)
            ctrl_agents = ctrl_dir / "AGENTS.md"
            ctrl_agents.write_bytes(b"# Safe Path Help\n")
            ctrl_cfg = f.root / f"ctrl-{idx}-mcpcli.json"
            ctrl_cfg.write_text(json.dumps({"version": 1, "agents": str(ctrl_agents)}), encoding="utf-8")
            ctrl_cat = subprocess.run([str(f.binary), "--config", str(ctrl_cfg), "catalog"],
                                      env=f.env, capture_output=True, timeout=3)
            assert ctrl_cat.returncode == 0, ctrl_cat.stderr.decode("utf-8", "replace")
            ctrl_out = ctrl_cat.stdout.decode("utf-8")
            assert ctrl_out.endswith("\n")
            cat_lines = ctrl_out[:-1].split("\n")
            assert len(cat_lines) == 1
            col1, preview_col, hint_col = cat_lines[0].split("\t")
            assert "\r" not in col1 and "\n" not in col1 and "\t" not in col1
            assert expected_escaped in col1
            assert preview_col == "# Safe Path Help"
            assert hint_col == "run 'mcpcli agents' to read full global AGENTS.md if you have not read it yet"

            ctrl_help = subprocess.run([str(f.binary), "--config", str(ctrl_cfg), "--help"],
                                       env=f.env, capture_output=True, timeout=3)
            assert ctrl_help.returncode == 0
            ctrl_help_out = ctrl_help.stdout.decode("utf-8")
            assert "Safe Path Help" not in ctrl_help_out
            assert "Global AGENTS.md" not in ctrl_help_out
            assert expected_escaped not in ctrl_help_out
            assert dir_name not in ctrl_help_out
            assert "\r" not in ctrl_help_out

    agents_file.write_bytes(b"")
    empty_cat = f.value("catalog")
    assert set(empty_cat["agents"].keys()) == {"path", "preview", "truncated"}
    assert empty_cat["agents"]["preview"] == "" and empty_cat["agents"]["truncated"] is False
    empty_lines = f.invoke("catalog").stdout.splitlines()
    assert empty_lines[0].startswith("agents ") and "\t" not in empty_lines[0]
    assert Path(empty_lines[0][len("agents "):]).samefile(agents_file)
    assert f.invoke("agents").stdout == ""

    agents_file.write_bytes("\ufeff".encode("utf-8"))
    bom_only_cat = f.value("catalog")
    assert set(bom_only_cat["agents"].keys()) == {"path", "preview", "truncated"}
    assert bom_only_cat["agents"]["preview"] == "" and bom_only_cat["agents"]["truncated"] is False
    bom_only_lines = f.invoke("catalog").stdout.splitlines()
    assert bom_only_lines[0].startswith("agents ") and "\t" not in bom_only_lines[0]

    bom_content = "\ufeff  # BOM Guide\r\nUse\ttools carefully.  "
    agents_file.write_bytes(bom_content.encode("utf-8"))
    bom_cat = f.value("catalog")
    assert set(bom_cat["agents"].keys()) == {"path", "preview", "truncated"}
    assert bom_cat["agents"]["preview"] == "# BOM Guide Use tools carefully."
    assert bom_cat["agents"]["truncated"] is False
    assert f.value("agents")["agents"]["content"] == bom_content

    long_content = " ".join(f"rule{i:03d}" for i in range(60))
    agents_file.write_bytes(long_content.encode("utf-8"))
    long_cat = f.value("catalog")
    assert set(long_cat["agents"].keys()) == {"path", "preview", "truncated"}
    assert long_cat["agents"]["truncated"] is True
    assert long_cat["agents"]["preview"].endswith("…")
    assert len(long_cat["agents"]["preview"]) == 241
    long_lines = f.invoke("catalog").stdout.splitlines()
    assert long_lines[0].split("\t")[1] == long_cat["agents"]["preview"]
    assert long_lines[0].split("\t")[2] == (
        "run 'mcpcli agents' to read full global AGENTS.md if you have not read it yet"
    )

    agents_file.write_bytes(b"# Updated Global Guide\nSecond version.\n")
    assert f.value("agents")["agents"]["content"] == "# Updated Global Guide\nSecond version.\n"

    linked = f.root / "linked-agents.md"
    linked.symlink_to(agents_file)
    f.settings["agents"] = "linked-agents.md"
    f.save_config()
    assert f.fail("agents")["kind"] == "agents"
    assert f.fail("catalog")["kind"] == "agents"
    linked_search = f.value("search", "ops")
    assert set(linked_search.keys()) == {"servers", "skills", "warnings"}
    assert [s["name"] for s in linked_search["skills"]] == ["ops"]

    f.settings["agents"] = "missing-agents.md"
    f.save_config()
    assert f.fail("agents")["kind"] == "agents"
    assert f.fail("catalog")["kind"] == "agents"
    missing_search = f.value("search", "ops")
    assert set(missing_search.keys()) == {"servers", "skills", "warnings"}
    assert [s["name"] for s in missing_search["skills"]] == ["ops"]
    broken_help = subprocess.run([str(f.binary), "--config", str(f.config), "--help"],
                                 env=f.env, text=True, encoding="utf-8", capture_output=True, timeout=3)
    assert broken_help.returncode == 0
    assert "Global AGENTS.md" not in broken_help.stdout

    f.env["USERPROFILE" if WINDOWS else "HOME"] = str(f.root)
    for directory in (["~/", "~\\"] if WINDOWS else ["~/"]):
        f.settings["agents"] = directory
        f.save_config()
        assert f.fail("search", "ops")["kind"] == "configuration"
    assert not f.runtime.exists() and not f.log.exists()


def changed_and_deleted_config(f):
    f.call("set", {"value": "before"})
    previous = f.value("daemon", "status")
    f.settings["agents"] = "./AGENTS.md"
    (f.root / "AGENTS.md").write_bytes(b"# Global\n")
    f.save_config()
    assert f.fail("tools", "state", code=6)["kind"] == "daemon_mismatch"
    assert f.fail("daemon", "start", code=6)["kind"] == "daemon_mismatch"
    assert f.value("daemon", "status")["pid"] == previous["pid"]
    f.value("daemon", "restart")
    assert f.call("get")["result"]["structuredContent"]["state"] == {}
    f.config.unlink()
    assert f.value("daemon", "status")["running"] is True
    assert f.value("daemon", "stop")["stopped"] is True
    assert f.value("daemon", "status")["running"] is False


def configuration_errors_redact_values(f):
    sentinel = "SECRET_SENTINEL_DO_NOT_ECHO"
    f.settings["servers"] = {"bad": {
        "transport": "http", "url": "http://127.0.0.1:9/mcp",
        "headers": "Bearer " + sentinel,
    }}
    f.save_config()
    result = f.invoke("--json", "catalog", code=2)
    assert not result.stdout
    assert sentinel not in result.stderr, "configuration error disclosed a credential value"
    assert error_value(result)["kind"] == "configuration"
    text_result = f.invoke("catalog", code=2)
    assert not text_result.stdout
    assert sentinel not in text_result.stderr, "text configuration error disclosed a credential value"
    assert text_result.stderr.startswith("error[configuration]: ")
    assert not f.runtime.exists()


def unprivileged_execute_only_ancestors(f):
    if WINDOWS:
        raise CaseSkipped("execute-only Unix directory permissions; Windows reparse/DACL tests run separately")
    if os.geteuid() != 0:
        if os.environ.get("MCPCLI_REQUIRE_ROOT_TEST") == "1":
            raise AssertionError("root permission test was required but this process is not root")
        raise CaseSkipped("requires root; enforced by Linux container and FreeBSD CI lanes")
    outer = Path(tempfile.mkdtemp(prefix="mcpcli-0711-", dir="/var/tmp"))
    try:
        outer.chmod(0o711)
        restricted = outer / "home"
        restricted.mkdir()
        restricted.chmod(0o711)
        user_dir = restricted / "user"
        (user_dir / "skills" / "ops" / "references").mkdir(parents=True)
        user_bin = user_dir / "mcpcli"
        shutil.copy2(f.binary, user_bin)
        user_bin.chmod(0o755)
        (user_dir / "skills" / "ops" / "SKILL.md").write_text(
            "---\nname: ops\ndescription: Traverse test\n---\n# Body\n", encoding="utf-8"
        )
        (user_dir / "skills" / "ops" / "references" / "doc.md").write_text("ok\n", encoding="utf-8")
        (user_dir / "AGENTS.md").write_text("# Global Traverse\n", encoding="utf-8")
        cfg = user_dir / "mcpcli.json"
        cfg.write_text(json.dumps({"version": 1, "agents": "AGENTS.md", "servers": {}, "skills": ["skills"]}), encoding="utf-8")
        for cur, dirs, files_list in os.walk(user_dir):
            os.chown(cur, 65534, 65534)
            for name in dirs:
                os.chown(Path(cur) / name, 65534, 65534)
            for name in files_list:
                os.chown(Path(cur) / name, 65534, 65534)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "MCPCLI_RUNTIME_DIR": str(user_dir / "rt")}
        for cmd in (["catalog"], ["agents"], ["--help"], ["skills", "list"], ["skills", "show", "ops"],
                    ["skills", "files", "ops"], ["skills", "read", "ops", "references/doc.md"]):
            res = subprocess.run(
                [str(user_bin), "--config", str(cfg), *cmd],
                env=env, cwd=user_dir, text=True, encoding="utf-8", capture_output=True, timeout=10,
                user=65534, group=65534,
            )
            assert res.returncode == 0, f"{cmd} failed under 0711 ancestor: {res.stderr}"
            if cmd in (["catalog"], ["agents"]):
                assert "# Global Traverse" in res.stdout
            elif cmd == ["--help"]:
                assert "Global AGENTS.md" not in res.stdout
                assert "# Global Traverse" not in res.stdout
    finally:
        shutil.rmtree(outer, ignore_errors=True)


def v07_config_validate_enabled_and_server_timeout(f):
    agents_file = f.root / "AGENTS.md"
    agents_file.write_text("Follow the v0.7 specification.\n", encoding="utf-8")
    f.settings["agents"] = "AGENTS.md"
    f.settings["servers"]["state"]["timeout"] = 1
    f.settings["servers"]["disabled_stdio"] = {
        "transport": "stdio",
        "command": "~/does-not-exist/bin",
        "cwd": "/definitely/missing/v07/dir",
        "env": {"SECRET": "${UNSET_V07_DISABLED_SECRET}"},
        "enabled": False,
        "description": "Disabled local server",
    }
    f.settings["servers"]["disabled_http"] = {
        "transport": "http",
        "url": "http://127.0.0.1:9/mcp",
        "enabled": False,
        "oauth": {
            "client_id": "disabled-cid",
            "client_secret": "${UNSET_V07_DISABLED_OAUTH_SECRET}",
        },
        "description": "Disabled remote server",
    }
    f.save_config()

    # Offline config validate succeeds without starting a daemon.
    val = f.value("config", "validate", timeout=None)
    assert val == {"valid": True, "servers": 3, "enabledServers": 1, "skills": 1, "warnings": []}
    assert not f.runtime.exists(), "config validate must not create runtime dir or start daemon"
    val_text = f.invoke("config", "validate", timeout=None).stdout
    assert "valid: true" in val_text and "servers: 3 (1 enabled)" in val_text and "skills: 1" in val_text

    # Catalog and search expose enabled boolean and mark disabled servers in default text.
    cat = f.value("catalog", timeout=None)
    by_name = {srv["name"]: srv for srv in cat["servers"]}
    assert by_name["state"]["enabled"] is True
    assert by_name["disabled_stdio"]["enabled"] is False
    assert by_name["disabled_http"]["enabled"] is False
    cat_text = f.invoke("catalog", timeout=None).stdout
    assert "server disabled_stdio [disabled]\tDisabled local server" in cat_text
    assert "server state\tStateful acceptance fixture" in cat_text

    search = f.value("search", "disabled", timeout=None)
    assert all(srv["enabled"] is False for srv in search["servers"])
    assert len(search["servers"]) == 2

    # Command matrix for disabled servers: blocked locally with exit 2 / server_disabled.
    for cmd in (
        ("server", "disabled_stdio"),
        ("tools", "disabled_stdio"),
        ("inspect", "disabled_stdio", "echo"),
        ("call", "disabled_stdio", "echo", "--stdin"),
        ("events", "list", "disabled_stdio"),
        ("events", "poll", "disabled_stdio", "ev"),
        ("events", "stream", "disabled_stdio", "ev"),
        ("auth", "login", "disabled_http", "--no-browser"),
        ("reset", "disabled_stdio"),
    ):
        err = f.fail(*cmd, code=2, timeout=None)
        assert err["kind"] == "server_disabled", f"{cmd}: expected server_disabled, got {err}"
    assert not f.runtime.exists(), "disabled server rejections must stay local"

    # auth status and auth logout are allowed on disabled HTTP servers.
    cred_file = f.root / "state" / "disabled-creds.json"
    f.env["MCPCLI_CREDENTIALS"] = str(cred_file)
    assert f.value("auth", "status", "disabled_http", timeout=None)["authenticated"] is False
    logout_res = f.value("auth", "logout", "disabled_http", timeout=None)
    assert logout_res["loggedOut"] is True and logout_res["authenticated"] is False

    # Per-server timeout (1s) applies when --timeout is omitted (call + --stdin).
    started = time.monotonic()
    err_wait = f.fail("call", "state", "wait", "--args", json.dumps({"seconds": 5}), timeout=None, code=5)
    assert err_wait["kind"] == "timeout"
    assert time.monotonic() - started < 4.0

    # daemon status shows disabled servers as "disabled".
    status = f.value("daemon", "status", timeout=None)
    assert status["servers"]["disabled_stdio"]["state"] == "disabled"
    assert status["servers"]["disabled_http"]["state"] == "disabled"

    # Per-server timeout also governs --stdin argument reading when --timeout is omitted.
    stdin_proc = f.start("--json", "call", "state", "echo", "--stdin", timeout=None, open_stdin=True)
    started = time.monotonic()
    stdin_proc.stdin.write('{"unfinished":')
    stdin_proc.stdin.flush()
    assert stdin_proc.wait(timeout=5.5) == 5
    stdin_out, stdin_err = stdin_proc.communicate()
    assert not stdin_out
    assert error_value(subprocess.CompletedProcess([], 5, stdin_out, stdin_err))["kind"] == "timeout"
    assert time.monotonic() - started < 5.5

    # Server timeout also participates in --max-timeout >= timeout validation.
    f.settings["servers"]["state"]["timeout"] = 5
    f.save_config()
    err_max = f.fail("call", "state", "echo", "--max-timeout", "2", timeout=None, code=2)
    assert err_max["kind"] == "invalid_timeout"

    # Invalid config fails config validate with exit 2.
    f.settings["agents"] = "missing-agents.md"
    f.save_config()
    err_val = f.fail("config", "validate", timeout=None, code=2)
    assert err_val["kind"] == "agents"
