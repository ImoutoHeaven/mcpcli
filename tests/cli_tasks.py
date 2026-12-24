import json
import subprocess
import time

from cli_fixture import error_value, wait_for


def oneshot_task_rejection_closes_session(f):
    commands = [
        ("call", "state", "get", "--detach"),
        ("tasks", "get", "state", "task-1"),
        ("tasks", "get", "state", "task-1", "--wait"),
    ]
    for mode in ("normal", "delete_error", "delete_hang"):
        log = f.use_http(mode)
        for index, command in enumerate(commands, 1):
            started = time.monotonic()
            result = f.invoke("--json", "--oneshot", *command, code=4, wall_timeout=6)
            elapsed = time.monotonic() - started
            failure = error_value(result)
            assert not result.stdout and failure["kind"] == "mcp_protocol", (result.stdout, failure)
            assert not failure.get("outcome_unknown", False), failure
            assert log.read_text().splitlines().count("DELETE") == index, "task rejection skipped cleanup"
            assert log.read_text().splitlines().count("tools/call") == 0
            if mode != "normal":
                assert "cleanup" in failure["message"].lower(), failure
            if mode == "delete_hang":
                assert 1 <= elapsed < 5, f"cleanup did not respect its bounded wait: {elapsed}"
    assert not f.runtime.exists()


def v07_call_dual_clock_progress_and_force_reset(f):
    # Validation: max-timeout < timeout and max-timeout > 86400 fail locally with exit 2.
    err_order = f.fail("call", "state", "echo", "--max-timeout", "1", timeout=2, code=2)
    assert err_order["kind"] == "invalid_timeout"
    err_upper = f.fail("call", "state", "echo", "--max-timeout", "86401", timeout=1, code=2)
    assert err_upper["kind"] == "invalid_timeout"

    # Warm the daemon, connection, and catalog before testing call deadlines.
    f.value("tools", "state")
    assert not f.events("call")

    # Oneshot launches a new Python server, so its idle budget must also cover cold startup.
    modes = (("daemon", (), 1, 2, 7), ("oneshot", ("--oneshot",), 3, 5, 13))
    for mode, extra, idle, _, ticks in modes:
        res = f.value(
            *extra, "call", "state", "progress_wait",
            "--args", json.dumps({"ticks": ticks, "interval": 0.3}),
            timeout=idle,
        )
        assert res["result"]["structuredContent"] == {"ticks": ticks, "cancelled": False}, (mode, res)

    # The fixture sends progress past the hard cap, so the idle deadline should not fire first.
    arguments = {"ticks": 20, "interval": 0.3}
    for mode, extra, idle, hard, _ in modes:
        before = len(f.events("call", tool="progress_wait", arguments=arguments))
        started = time.monotonic()
        err = f.fail(
            *extra, "call", "state", "progress_wait",
            "--args", json.dumps(arguments),
            "--max-timeout", str(hard),
            timeout=idle,
            code=5,
        )
        elapsed = time.monotonic() - started
        after = len(f.events("call", tool="progress_wait", arguments=arguments))
        evidence = (mode, elapsed, err, before, after)
        assert after == before + 1, evidence
        assert err["kind"] == "timeout" and err.get("outcome_unknown") is True, evidence
        assert hard - 0.5 <= elapsed < hard + 3, evidence

    # reset --force interrupts an in-flight long call promptly.
    before_waiting = len(f.events("waiting"))
    inflight = f.start(
        "--json", "call", "state", "progress_wait",
        "--args", json.dumps({"ticks": 60, "interval": 0.3}),
        timeout=2,
    )
    wait_for(lambda: len(f.events("waiting")) > before_waiting, "progress_wait never started")
    reset_started = time.monotonic()
    f.value("reset", "--force", "state", timeout=5)
    assert time.monotonic() - reset_started < 4.0
    out, err_text = inflight.communicate(timeout=5)
    assert inflight.returncode == 4 and not out, f"unexpected result: rc={inflight.returncode} out={out!r} err={err_text!r}"
    err = error_value(subprocess.CompletedProcess([], 4, out, err_text))
    assert err["kind"] == "cancelled" and err["outcome_unknown"] is True
