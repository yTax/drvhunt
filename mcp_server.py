#!/usr/bin/env python3
"""Minimal MCP stdio server around drvhunt.

Tools:
    scan      - import scan + blocklist cross-check for a file or directory
    deep      - disassembly pass: dangerous API calls and IOCTL-shaped constants
    dispatch  - experimental: IRP_MJ_DEVICE_CONTROL handler and its constants

Protocol: one JSON-RPC object per line on stdin/stdout.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import drvhunt

TOOLS = [
    {
        "name": "scan",
        "description": "Static import scan for drivers with physical memory primitives. "
                       "Cross-checks the Microsoft blocklist and LOLDrivers when paths are given.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Directory or .sys file"},
                "blocklist": {"type": "string", "description": "DriverPolicy_Enforced.xml"},
                "loldrivers": {"type": "string", "description": "drivers.csv from loldrivers.io"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "deep",
        "description": "Disassemble a driver and list dangerous API calls plus CTL_CODE-shaped constants near them.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
    {
        "name": "dispatch",
        "description": "Experimental: resolve IRP_MJ_DEVICE_CONTROL and list IOCTL constants in it.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
]


def tool_scan(args):
    block_hashes, block_names = drvhunt.load_blocklist(args.get("blocklist", ""))
    lol_hashes = drvhunt.load_loldrivers(args.get("loldrivers", ""))
    target = args["path"]
    files = []
    if os.path.isdir(target):
        for root, _, names in os.walk(target):
            files += [os.path.join(root, n) for n in names if n.lower().endswith(".sys")]
    else:
        files.append(target)

    rows = []
    for path in files:
        try:
            info = drvhunt.read_pe(path)
        except OSError:
            continue
        flags = drvhunt.classify(info["imports"])
        if not flags:
            continue
        import hashlib
        digest = hashlib.sha256(info["raw"]).hexdigest().upper()
        name = os.path.basename(path)
        rows.append({
            "name": name,
            "path": path,
            "sha256": digest,
            "flags": flags,
            "blocked_ms": digest in block_hashes or name.lower() in block_names,
            "blocked_lol": digest in lol_hashes,
        })
    rows.sort(key=lambda r: (not r["blocked_ms"], not r["blocked_lol"]))
    return rows[:100]


def tool_deep(args):
    detail, err = drvhunt.deep_scan(args["path"], drvhunt.guess_dumpbin())
    if err:
        return {"error": err}
    return detail


def tool_dispatch(args):
    detail, err = drvhunt.dispatch_scan(args["path"], drvhunt.guess_dumpbin())
    if err:
        return {"error": err}
    return detail


HANDLERS = {"scan": tool_scan, "deep": tool_deep, "dispatch": tool_dispatch}


def handle(msg):
    method = msg.get("method")
    mid = msg.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "drvhunt", "version": "0.1"},
        }}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = msg.get("params", {})
        name = params.get("name")
        fn = HANDLERS.get(name)
        if not fn:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "unknown tool"}}
        try:
            result = fn(params.get("arguments", {}))
            return {"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text", "text": json.dumps(result, indent=1)}],
            }}
        except Exception as exc:  # keep the server alive
            return {"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text", "text": f"error: {exc}"}], "isError": True,
            }}
    if mid is None:
        return None
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "unknown method"}}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        response = handle(msg)
        if response:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
