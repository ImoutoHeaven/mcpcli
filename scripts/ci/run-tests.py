#!/usr/bin/env python3
"""Run every Rust test executable and the portable CLI suite with bounded deadlines.

Run executables directly because Cargo places its Windows test children in a Job.
The Windows workflow starts this script through Task Scheduler outside that Job.
"""

import argparse
import ctypes
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
from platform_support import test_temp_base


TEST_TARGETS = {"dag_gate", "multimodal", "protocol", "skills_tasks", "unprivileged"}
REQUIRED_TARGETS = {("lib", "mcpcli"), ("bin", "mcpcli")}
REQUIRED_TARGETS.update(("test", name) for name in TEST_TARGETS)


def stem_of(path):
    """`unprivileged-1a2b3c4d` from `.../deps/unprivileged-1a2b3c4d.exe`."""
    name = os.path.basename(str(path).replace("\\", "/"))
    base, extension = os.path.splitext(name)
    return base if extension in (".exe", ".dylib", ".so") else name


def target_stem(path):
    return re.sub(r"-[0-9a-f]+$", "", stem_of(path))


def require_full_suite(executables):
    targets = [(kind, target_stem(path)) for path, kinds in executables.items() for kind in kinds]
    if (len(targets) != len(executables) or len(targets) != len(REQUIRED_TARGETS)
            or set(targets) != REQUIRED_TARGETS):
        raise SystemExit(f"FAIL: expected {sorted(REQUIRED_TARGETS)}, got {sorted(targets)}")


def valid_test_log(content, minimum=1):
    if "panicked at" in content or "test result: FAILED" in content or "... ignored" in content:
        return False
    summaries = [line for line in content.splitlines() if line.startswith("test result:")]
    if len(summaries) != 1:
        return False
    match = re.match(r"^test result: ok\. ([0-9]+) passed; 0 failed; 0 ignored;", summaries[0])
    return bool(match and int(match.group(1)) >= minimum)


def cargo_records(lines):
    complete = False
    for number, line in enumerate(lines, 1):
        try:
            message = json.loads(line)
        except json.JSONDecodeError as err:
            raise SystemExit(f"FAIL: invalid Cargo JSON at line {number}: {err}")
        if complete or not isinstance(message, dict) or not message.get("reason"):
            raise SystemExit(f"FAIL: unexpected Cargo record at line {number}")
        if message["reason"] == "build-finished":
            if message.get("success") is not True:
                raise SystemExit("FAIL: unsuccessful Cargo build")
            complete = True
        yield message
    if not complete:
        raise SystemExit("FAIL: missing successful Cargo build-finished message")


def artifact_executables(lines):
    executables = {}
    for message in cargo_records(lines):
        if (message["reason"] == "compiler-artifact"
                and (message.get("profile") or {}).get("test") is True
                and message.get("executable")):
            exe = message["executable"]
            if exe in executables:
                raise SystemExit(f"FAIL: duplicate Cargo executable: {exe}")
            executables[exe] = message["target"]["kind"]
    if not executables:
        raise SystemExit("FAIL: no test executable in Cargo compiler-artifact messages")
    return executables


def find_test_executable(jsonl_path, stem):
    with open(jsonl_path, encoding="utf-8") as manifest:
        every = artifact_executables(manifest)
    matches = [path for path in every if target_stem(path) == stem]
    if len(matches) != 1:
        raise SystemExit(
            f"FAIL: expected exactly 1 test executable for stem {stem!r} in {jsonl_path}, "
            f"found {len(matches)}: {matches}"
        )
    return matches[0]


def outside_job():
    if os.name != "nt":
        return
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    kernel.IsProcessInJob.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                     ctypes.POINTER(ctypes.c_int)]
    inside = ctypes.c_int()
    if not kernel.IsProcessInJob(kernel.GetCurrentProcess(), None, ctypes.byref(inside)):
        raise OSError(ctypes.get_last_error(), "IsProcessInJob")
    if inside.value:
        raise RuntimeError("Windows daemon tests must run outside the runner's Job")


def write_stdout(text):
    if not text:
        return
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(text.encode(sys.stdout.encoding or "utf-8", errors="replace"))
        buf.flush()
    else:
        sys.stdout.write(text)
        sys.stdout.flush()


def run(command, timeout, log, env, capture=False):
    print("$ " + subprocess.list2cmdline(command), flush=True)
    started = time.monotonic()
    with log.open("w", encoding="utf-8", errors="replace") as output, log.open("r", encoding="utf-8", errors="replace") as progress:
        child = subprocess.Popen(command, env=env, stdout=output,
                                 stderr=None if capture else subprocess.STDOUT,
                                 start_new_session=os.name != "nt")
        try:
            while True:
                remaining = max(0, started + timeout - time.monotonic())
                try:
                    code = child.wait(timeout=min(1, remaining))
                except subprocess.TimeoutExpired:
                    if not capture:
                        write_stdout(progress.read())
                    if time.monotonic() >= started + timeout:
                        raise
                else:
                    if not capture:
                        write_stdout(progress.read())
                    break
        except subprocess.TimeoutExpired:
            if os.name == "nt":
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(child.pid)],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            else:
                os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=30)
            raise AssertionError(f"command exceeded {timeout}s: {command}")
    text = log.read_text(encoding="utf-8", errors="strict" if capture else "replace")
    if capture and code:
        write_stdout(text)
    print(f"exit {code} after {time.monotonic() - started:.1f}s", flush=True)
    if code:
        raise AssertionError(f"exit {code}: {command}")
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=float, default=1200)
    parser.add_argument("--assert-outside-job", action="store_true")
    parser.add_argument("--save-artifacts", metavar="PATH",
                        help="save Cargo's raw JSONL stdout from cargo test --no-run")
    parser.add_argument("--prebuilt", metavar="CARGO_JSONL",
                        help="run only prebuilt Rust test executables from a Cargo JSONL log")
    parser.add_argument("--find-test", metavar="STEM",
                        help="with --prebuilt, print the single matching test executable and exit")
    parser.add_argument("--note", action="append", default=[],
                        help="record a platform note in test output")
    parser.add_argument("--exclude-test", action="append", default=None,
                        help="exclude an additional test target besides 'unprivileged'")
    options = parser.parse_args()

    if options.find_test:
        if options.save_artifacts:
            parser.error("--find-test only accepts --prebuilt")
        if not options.prebuilt:
            parser.error("--find-test requires --prebuilt")
        print(find_test_executable(options.prebuilt, options.find_test))
        return

    if options.save_artifacts and options.prebuilt:
        parser.error("--save-artifacts cannot be used with --prebuilt")

    excluded = {"unprivileged", *(options.exclude_test or [])}

    if options.assert_outside_job:
        outside_job()
    for note in options.note:
        print(f"not run here: {note}", flush=True)
    base = test_temp_base()
    env = dict(os.environ, MCPCLI_TEST_PYTHON=sys.executable, PYTHONUTF8="1")
    if os.name == "nt":
        env.update(TEMP=str(base), TMP=str(base))
    print(f"platform={sys.platform}, python={sys.executable}", flush=True)

    if options.prebuilt:
        with open(options.prebuilt, encoding="utf-8") as manifest:
            every = artifact_executables(manifest)
    else:
        build_log = Path("ci-build-tests.log")
        cmd = ["cargo", "test", "--locked", "--all-targets", "--no-run",
               "--message-format=json-render-diagnostics"]
        run(cmd, options.timeout, build_log, env, capture=True)
        raw = build_log.read_bytes()
        every = artifact_executables(raw.splitlines())
        if options.save_artifacts:
            Path(options.save_artifacts).write_bytes(raw)

    require_full_suite(every)
    chosen = [exe for exe in every if target_stem(exe) not in excluded]
    if not chosen:
        raise AssertionError("No test executables remain after exclusions")
    if options.prebuilt:
        kinds = {kind for exe in chosen for kind in every[exe]}
        if kinds.isdisjoint({"lib", "bin"}) or "test" not in kinds:
            raise AssertionError("prebuilt suite must run both unit and integration tests")

    failures = []
    for index, executable in enumerate(chosen):
        try:
            output = run([executable, "--nocapture"], options.timeout,
                         Path(f"ci-rust-{index}.log"), env)
            if not valid_test_log(output):
                raise AssertionError(f"{executable}: missing a single clean test summary or panicked")
        except Exception as error:
            failures.append(str(error))

    if options.prebuilt:
        if failures:
            raise AssertionError("\n".join(failures))
        print("PASS: prebuilt Rust unit/integration tests", flush=True)
        return

    try:
        run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-t", "tests", "-v"],
            options.timeout, Path("ci-python-tests.log"), env)
    except Exception as error:
        failures.append(str(error))
    release = run(["cargo", "build", "--release", "--locked", "--message-format=json-render-diagnostics"],
                  options.timeout, Path("ci-build-release.log"), env, True)
    binaries = []
    for item in cargo_records(release.splitlines()):
        if (item.get("reason") == "compiler-artifact" and item.get("executable")
                and item.get("target", {}).get("name") == "mcpcli"):
            binaries.append(Path(item["executable"]))
    assert len(binaries) == 1, f"Cargo did not identify the release binary: {binaries}"
    binary = binaries[0]
    with tempfile.TemporaryDirectory(prefix="mc-ci-", dir=base) as directory:
        try:
            run([sys.executable, "tests/cli_e2e.py", "--binary", str(binary.resolve()),
                 "--artifacts", directory, "--report", "ci-cli-report.json"],
                options.timeout, Path("ci-cli.log"), env)
        except Exception as error:
            failures.append(str(error))
            with zipfile.ZipFile("ci-cli-artifacts.zip", "w", zipfile.ZIP_DEFLATED) as archive:
                for path in Path(directory).rglob("*"):
                    if path.is_file() and path.name not in ("mcpcli", "mcpcli.exe"):
                        archive.write(path, path.relative_to(directory))
    if failures:
        raise AssertionError("\n".join(failures))
    print("PASS: Rust unit/protocol tests and portable CLI E2E", flush=True)


if __name__ == "__main__":
    main()
