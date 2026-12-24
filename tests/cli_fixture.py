import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from platform_support import WINDOWS, kill_owned, readline_with_timeout


class CaseSkipped(Exception):
    """An OS-specific check is recorded separately from a passing test."""


def wait_for(predicate, message, seconds=5):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.02)
    raise AssertionError(message)


def error_value(result):
    for line in reversed(result.stderr.splitlines()):
        try:
            return json.loads(line)["error"]
        except (ValueError, KeyError, TypeError):
            continue
    raise AssertionError(f"no JSON error: {result.stderr!r}")


def connected_data_sockets(pid, socket_path):
    inodes = set()
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            target = os.readlink(fd)
        except OSError:
            continue
        if target.startswith("socket:["):
            inodes.add(target[8:-1])
    count = 0
    for line in Path("/proc/net/unix").read_text().splitlines()[1:]:
        fields = line.split()
        if (len(fields) >= 8 and fields[6] in inodes and fields[7] == str(socket_path)
                and fields[5] == "03"):
            count += 1
    return count


class Fixture:
    def __init__(self, binary, artifacts, name):
        self.binary = binary
        self.root = Path(tempfile.mkdtemp(prefix=f"{name[:12]}-", dir=artifacts))
        self.config = self.root / "mcpcli.json"
        self.runtime = self.root / "r"
        self.log = self.root / "wire.jsonl"
        self.sessions = set()
        self.processes = []
        self.http_servers = []
        self.env = dict(os.environ, MCPCLI_RUNTIME_DIR=str(self.runtime), TMPDIR=str(self.root),
                        PYTHONUTF8="1")
        self.env.pop("MCPCLI_CONFIG", None)
        self.env.pop("MCPCLI_SESSION", None)
        self.script = Path(__file__).resolve().parent / "fixtures" / "cli_server.py"
        self.skill = self.root / "skills" / "ops"
        (self.skill / "references").mkdir(parents=True)
        (self.skill / "SKILL.md").write_text(
            "---\nname: ops\ndescription: >-\n  Inspect stateful services\n  and preserve sessions.\n---\n"
            "# Operations\nRead references/guide.md before calling tools.\n", encoding="utf-8")
        (self.skill / "references" / "guide.md").write_bytes(b"Keep the session open.\n")
        self.settings = {
            "version": 1,
            "servers": {"state": {"transport": "stdio", "command": sys.executable,
                "args": [str(self.script), "--log", str(self.log)],
                "description": "Stateful acceptance fixture"}},
            "skills": ["skills"],
        }
        self.save_config()

    def save_config(self):
        self.config.write_text(json.dumps(self.settings), encoding="utf-8")

    def use_http(self, mode, tls=False, modern=False):
        script = self.script.with_name("protocol_server.py")
        log = self.root / f"http-{mode}.log"
        process = subprocess.Popen([sys.executable, str(script), "--http", "--mode", mode,
                                    "--log", str(log), *(["--tls"] if tls else []),
                                    *(["--modern"] if modern else [])], env=self.env,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.http_servers.append(process)
        port = int(readline_with_timeout(process.stdout, 5))
        self.settings["servers"] = {"state": {
            "transport": "http", "url": f"{'https' if tls else 'http'}://127.0.0.1:{port}/mcp",
        }}
        self.save_config()
        return log

    def command(self, *args, session="default", timeout=10):
        self.sessions.add(session)
        cmd = [str(self.binary), "--config", str(self.config), "--session", session]
        if timeout is not None:
            cmd.extend(["--timeout", str(timeout)])
        cmd.extend(args)
        return cmd

    def invoke(self, *args, code=0, session="default", timeout=10, input_text=None, wall_timeout=40):
        command = self.command(*args, session=session, timeout=timeout)
        process = subprocess.Popen(command, env=self.env, text=True, encoding="utf-8",
            stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            stdout, stderr = process.communicate(input=input_text, timeout=wall_timeout)
        except subprocess.TimeoutExpired:
            # A detached daemon retaining these pipes must fail without trapping the test runner.
            self.processes.append(process)
            if process.poll() is None:
                process.kill()
            try:
                process.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                pass  # cleanup stops the daemon before draining the retained pipes again.
            raise
        result = subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
        assert result.returncode == code, (
            f"{command!r}: expected exit {code}, got {result.returncode}\n"
            f"stdout={result.stdout}\nstderr={result.stderr}")
        return result

    def value(self, *args, **options):
        if "--json" not in args:
            args = ("--json", *args)
        result = self.invoke(*args, **options)
        try:
            return json.loads(result.stdout)
        except ValueError as error:
            raise AssertionError(f"stdout is not one JSON value: {result.stdout!r}") from error

    def fail(self, *args, code=2, **options):
        if "--json" not in args:
            args = ("--json", *args)
        result = self.invoke(*args, code=code, **options)
        assert not result.stdout, f"failure polluted stdout: {result.stdout!r}"
        return error_value(result)

    def call(self, tool, arguments=None, **options):
        args = ["call", "state", tool]
        if arguments is not None:
            args.extend(["--args", json.dumps(arguments)])
        return self.value(*args, **options)

    def start(self, *args, session="default", timeout=10, open_stdin=False, signal_console=False):
        startup = {}
        if WINDOWS and signal_console:
            info = subprocess.STARTUPINFO()
            info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            info.wShowWindow = subprocess.SW_HIDE
            startup = {"creationflags": subprocess.CREATE_NEW_CONSOLE, "startupinfo": info}
        process = subprocess.Popen(self.command(*args, session=session, timeout=timeout), env=self.env,
            stdin=subprocess.PIPE if open_stdin else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
            **startup)
        self.processes.append(process)
        return process

    def events(self, event=None, **fields):
        try:
            lines = self.log.read_text().splitlines()
        except FileNotFoundError:
            return []
        values = []
        for line in lines:
            try:
                value = json.loads(line)
            except ValueError:
                continue  # Another process may be appending the current final line.
            if (event is None or value["event"] == event) and all(value.get(k) == v for k, v in fields.items()):
                values.append(value)
        return values

    def cleanup(self):
        failures = []
        for process in self.processes:
            if process.poll() is None:
                process.kill()
        if self.runtime.exists():
            for session in sorted(self.sessions):
                try:
                    self.invoke("daemon", "stop", session=session, wall_timeout=25)
                except Exception as error:
                    failures.append(f"cleanup for session {session}: {error}")
        # Cleanup only processes carrying this test's unique config/log path.
        # Oneshot children can exist without any runtime directory.
        owned = []
        for path in self.runtime.glob("*/state.json"):
            try:
                owned.append((json.loads(path.read_text())["pid"], str(self.config)))
            except (OSError, ValueError, KeyError):
                pass
        owned.extend((entry["pid"], str(self.log)) for entry in self.events("start"))
        owned.extend((entry["child_pid"], str(self.log)) for entry in self.events("child"))
        for pid, marker in owned:
            try:
                kill_owned(pid, marker)
            except (OSError, subprocess.SubprocessError) as error:
                failures.append(f"emergency cleanup PID {pid}: {error}")
        for process in self.processes:
            try:
                process.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                failures.append(f"captured pipes still open after daemon cleanup for PID {process.pid}")
        for process in self.http_servers:
            if process.poll() is None:
                process.terminate()
            try:
                process.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate(timeout=3)
        return failures
