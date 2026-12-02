#!/usr/bin/env python3
"""Legacy bearer JSON-RPC client for gateway /mcp (streamable HTTP, json response)."""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
import uuid


def _env() -> tuple[str, str]:
    base = os.environ.get("MCP_HTTP_BASE", "").rstrip("/")
    token = os.environ.get("MCP_BEARER", "")
    if not base or not token:
        print("mcp-legacy-jsonrpc: set MCP_HTTP_BASE and MCP_BEARER", file=sys.stderr)
        raise SystemExit(1)
    return f"{base}/mcp", token


def _post(
    method: str,
    params: dict | list | None,
    *,
    req_id: str | None = None,
    accept_status: tuple[int, ...] = (200,),
) -> dict:
    url, token = _env()
    payload: dict = {"jsonrpc": "2.0", "method": method}
    if req_id is not None:
        payload["id"] = req_id
    if params is not None:
        payload["params"] = params
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            status = resp.status
            body = resp.read().decode()
    except urllib.error.HTTPError as e:
        err = e.read().decode(errors="replace")
        print(f"mcp_post {method} HTTP {e.code}: {err}", file=sys.stderr)
        raise SystemExit(1) from e
    if status not in accept_status:
        print(f"mcp_post {method} HTTP {status}: {body}", file=sys.stderr)
        raise SystemExit(1)
    if not body.strip():
        return {}
    return json.loads(body)


def initialize_session() -> None:
    rid = str(uuid.uuid4())
    _post(
        "initialize",
        {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "fintether-e2e", "version": "0.0.0"},
        },
        req_id=rid,
    )
    _post("notifications/initialized", {}, req_id=None, accept_status=(200, 202))


def rpc(method: str, params: dict | list) -> dict:
    return _post(method, params, req_id=str(uuid.uuid4()))


def tool_text(method: str, params: dict) -> str:
    envelope = rpc(method, params)
    result = envelope.get("result") or {}
    if result.get("isError"):
        return json.dumps(envelope)
    content = result.get("content") or []
    if not content:
        return json.dumps(envelope)
    return content[0].get("text", "")


def call_device_tool(device_id: str, tool: str, intent: str, args: dict) -> str:
    arguments = {
        "device_id": device_id,
        "tool": tool,
        "intent": intent,
        "args": args,
    }
    return tool_text("tools/call", {"name": "call_device_tool", "arguments": arguments})


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("usage: init | post METHOD PARAMS_JSON | tool_text METHOD PARAMS_JSON | call_device_tool DEVICE TOOL INTENT ARGS_JSON")
    cmd = sys.argv[1]
    if cmd == "init":
        initialize_session()
        return
    if cmd == "post":
        print(json.dumps(rpc(sys.argv[2], json.loads(sys.argv[3]))))
        return
    if cmd == "tool_text":
        print(tool_text(sys.argv[2], json.loads(sys.argv[3])))
        return
    if cmd == "call_device_tool":
        print(
            call_device_tool(
                sys.argv[2],
                sys.argv[3],
                sys.argv[4],
                json.loads(sys.argv[5]),
            )
        )
        return
    raise SystemExit(f"unknown command: {cmd}")


if __name__ == "__main__":
    main()