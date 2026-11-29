#!/usr/bin/env python3
"""Minimal cross-platform stdio MCP fixture for v0.9 grep and resources E2E tests."""
import argparse
import base64
import json
import sys
import time

parser = argparse.ArgumentParser()
parser.add_argument("--name", default="v09-fixture")
parser.add_argument("--tools-json", default="[]")
parser.add_argument("--delay-list", type=float, default=0.0)
parser.add_argument("--fail-init", action="store_true")
parser.add_argument("--resources", action="store_true")
args = parser.parse_args()

if args.fail_init:
    sys.stderr.write(f"{args.name}: simulated startup failure\n")
    sys.stderr.flush()
    raise SystemExit(1)

TOOLS = json.loads(args.tools_json)


def send(value):
    sys.stdout.write(json.dumps(value, separators=(",", ":")) + "\n")
    sys.stdout.flush()


for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    if "id" not in req:
        continue
    method = req.get("method")
    req_id = req["id"]
    params = req.get("params") or {}

    if method == "server/discover":
        send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "legacy"}})
    elif method == "initialize":
        caps = {"tools": {}}
        if args.resources:
            caps["resources"] = {}
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-11-25",
                "capabilities": caps,
                "serverInfo": {"name": args.name, "version": "1"},
            },
        })
    elif method == "tools/list":
        if args.delay_list > 0:
            time.sleep(args.delay_list)
        send({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
    elif method == "resources/list" and args.resources:
        cursor = params.get("cursor")
        if cursor is None:
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "resources": [
                        {"uri": "file:///doc.txt", "name": "doc", "mimeType": "text/plain"},
                    ],
                    "nextCursor": "p2",
                },
            })
        elif cursor == "p2":
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "resources": [
                        {"uri": "file:///bundle.bin", "name": "bundle"},
                    ],
                },
            })
        else:
            send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "bad cursor"}})
    elif method == "resources/templates/list" and args.resources:
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "resourceTemplates": [
                    {
                        "uriTemplate": "file:///items/{id}",
                        "name": "item",
                        "mimeType": "application/json",
                    }
                ]
            },
        })
    elif method == "resources/read" and args.resources:
        uri = params.get("uri", "")
        if uri == "file:///doc.txt":
            contents = [{"uri": uri, "mimeType": "text/plain", "text": "hello resource"}]
        elif uri == "file:///bundle.bin":
            contents = [
                {"uri": "file:///bundle.bin#meta", "mimeType": "text/plain", "text": "bundle header"},
                {
                    "uri": "file:///bundle.bin#img",
                    "mimeType": "image/png",
                    "blob": base64.b64encode(b"\x01\x02\x03").decode("ascii"),
                },
                {
                    "uri": "file:///bundle.bin#pdf",
                    "mimeType": "application/pdf",
                    "blob": base64.b64encode(b"%PDF-1.4").decode("ascii"),
                },
            ]
        else:
            send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32002, "message": "not found"}})
            continue
        send({"jsonrpc": "2.0", "id": req_id, "result": {"contents": contents}})
    else:
        send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "unknown method"}})
