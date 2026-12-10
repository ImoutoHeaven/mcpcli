#!/usr/bin/env python3
"""Task cancellation followed by an orderly, delayed stdio shutdown."""
import json
import os
from pathlib import Path
import signal
import sys
import time

log = Path(sys.argv[1])


def record(event):
    with log.open("a", encoding="utf-8") as output:
        output.write(event + "\n")


def reply(request, result):
    print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)


record(f"pid {os.getpid()}")
signal.signal(signal.SIGTERM, lambda *_: record("term"))
task = {
    "taskId": "slow-shutdown",
    "status": "working",
    "createdAt": "2026-01-01T00:00:00Z",
    "lastUpdatedAt": "2026-01-01T00:00:01Z",
    "ttlMs": 60000,
    "pollIntervalMs": 50,
}
for line in sys.stdin:
    request = json.loads(line)
    if "id" not in request:
        continue
    method = request["method"]
    if method == "initialize":
        reply(request, {
            "protocolVersion": "2026-07-28",
            "capabilities": {"tools": {}, "extensions": {"io.modelcontextprotocol/tasks": {}}},
            "serverInfo": {"name": "slow-task-shutdown", "version": "1"},
        })
    elif method == "tools/list":
        reply(request, {"tools": [{"name": "slow", "inputSchema": {"type": "object"}}]})
    elif method == "tools/call":
        reply(request, {"resultType": "task", **task})
    elif method == "tasks/get":
        reply(request, task)
        record("get")
    elif method == "tasks/cancel":
        record("cancel")
        time.sleep(1.8)
        reply(request, {"resultType": "complete"})
        record("cancelled")
    else:
        print(json.dumps({
            "jsonrpc": "2.0", "id": request["id"],
            "error": {"code": -32601, "message": "unknown method"},
        }), flush=True)

record("eof")
time.sleep(1.5)
record("clean")
