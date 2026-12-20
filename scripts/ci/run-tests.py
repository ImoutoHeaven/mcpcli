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


def stem_of(path):
    """`unprivileged-1a2b3c4d` from `.../deps/unprivileged-1a2b3c4d.exe`."""
    name = os.path.basename(path)
    base, extension = os.path.splitext(name)
    return base if extension in (".exe", ".dylib", ".so") else name


def target_stem(path):
    return stem_of(path).partition("-")[0]


def artifact_executables(lines):
    executables = {}
    complete = False
    for line in lines:
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if message.get("reason") == "build-finished":
            complete = message.get("success") is True
        if (
            message.get("reason") == "compiler-artifact"
            and (message.get("profile") or {}).get("test") is True
            and message.get("executable")
        ):
            kinds = message.get("target", {}).get("kind", [])
            executables[message["executable"]] = kinds
    if not complete:
        raise SystemExit("FAIL: missing successful Cargo build-finished message")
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
        child = subprocess.Popen(command, env=env, stdout=output, stderr=subprocess.STDOUT,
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
                               capture_output=True, timeout=30)
            else:
                os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=30)
            raise AssertionError(f"command exceeded {timeout}s: {command}")
    text = log.read_text(encoding="utf-8", errors="replace")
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
                        help="exclude test target stem (defaults to 'unprivileged')")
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

    excluded = set(options.exclude_test) if options.exclude_test is not None else {"unprivileged"}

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
               "--message-format=json"]
        print("$ " + subprocess.list2cmdline(cmd), flush=True)
        started = time.monotonic()
        build_proc = subprocess.run(cmd, env=env, stdout=subprocess.PIPE)
        build_log.write_bytes(build_proc.stdout)
        print(f"exit {build_proc.returncode} after {time.monotonic() - started:.1f}s", flush=True)
        if build_proc.returncode != 0:
            raise AssertionError(f"exit {build_proc.returncode}: {cmd}")
        if options.save_artifacts:
            Path(options.save_artifacts).write_bytes(build_proc.stdout)
        every = artifact_executables(build_proc.stdout.splitlines())

    chosen = [exe for exe in every if target_stem(exe) not in excluded]
    if not chosen:
        raise AssertionError("No test executables remain after exclusions")

    failures = []
    passed_kinds = set()
    for index, executable in enumerate(chosen):
        try:
            output = run([executable, "--nocapture"], options.timeout,
                         Path(f"ci-rust-{index}.log"), env)
            if "... ignored" in output:
                raise AssertionError("ignored tests must have an explicit CI gate, not a silent pass")
            if re.search(r"^test result: ok\. [1-9][0-9]* passed;", output, re.MULTILINE):
                passed_kinds.update(every[executable])
        except Exception as error:
            failures.append(str(error))

    if options.prebuilt:
        if not ({"bin", "lib"} & passed_kinds) or "test" not in passed_kinds:
            failures.append("prebuilt suite must pass nonzero unit and integration tests")
        if failures:
            raise AssertionError("\n".join(failures))
        print("PASS: prebuilt Rust unit/integration tests", flush=True)
        return

    try:
        run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-t", "tests", "-v"],
            options.timeout, Path("ci-python-tests.log"), env)
    except Exception as error:
        failures.append(str(error))
    release = run(["cargo", "build", "--release", "--locked", "--message-format=json"],
                  options.timeout, Path("ci-build-release.log"), env, True)
    binaries = []
    for line in release.splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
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
