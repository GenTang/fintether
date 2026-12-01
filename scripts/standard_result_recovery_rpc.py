"""Narrow retry policy for harness MCP `tools/call` (R-7 / issue #39)."""
import json
import time

WRITE_TOOLS = frozenset({"fs_write"})


def call_is_mutating(name, arguments):
    """True when a retry after any HTTP response could duplicate side effects."""
    if name == "cancel_task":
        return True
    if name == "call_device_tool":
        args = arguments or {}
        if args.get("tool") in WRITE_TOOLS or args.get("intent") == "write":
            return True
    return False


def read_may_retry(status, body, transport_err):
    if transport_err is not None:
        return True
    if status == 503:
        return True
    raw = body or b""
    return not raw.strip()


def rpc_once(raw, access, name, arguments):
    """One MCP POST. Returns (status, body, transport_err)."""
    try:
        status, body = raw(
            "/mcp",
            {
                "jsonrpc": "2.0",
                "id": "result-recovery-reference",
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            },
            {"Content-Type": "application/json", "Authorization": "Bearer " + access},
        )
        return status, body, None
    except (ConnectionResetError, BrokenPipeError, TimeoutError) as exc:
        return None, b"", exc
    except OSError as exc:
        if exc.errno in (104, 32, 54):
            return None, b"", exc
        raise


def rpc_call(raw, access, name, arguments, deadline_sec=5.0, log=print):
    """
    Invoke harness MCP. Reads may retry empty bodies, 503, and connection loss
    for up to `deadline_sec`. Mutating calls never retry after any HTTP response.
    """
    mutating = call_is_mutating(name, arguments)
    deadline = time.time() + deadline_sec
    last_status, last_body, last_err = None, b"", None
    while time.time() < deadline:
        status, body, transport_err = rpc_once(raw, access, name, arguments)
        last_status, last_body, last_err = status, body, transport_err
        if mutating:
            if transport_err is not None:
                log(
                    "HARNESS_RPC_RETRY method=%s reason=transport %s"
                    % (name, type(transport_err).__name__)
                )
                time.sleep(0.2)
                continue
            raw_body = body or b""
            if raw_body.strip():
                try:
                    return status, json.loads(raw_body)
                except json.JSONDecodeError:
                    return status, None
            return status, {"empty_body": True}
        if not read_may_retry(status, body, transport_err):
            raw_body = body or b""
            if not raw_body.strip():
                return status, {"empty_body": True}
            try:
                return status, json.loads(raw_body)
            except json.JSONDecodeError as exc:
                raise exc
        reason = (
            "transport " + type(transport_err).__name__
            if transport_err
            else ("status %s" % status if status == 503 else "empty body")
        )
        log(
            "HARNESS_RPC_RETRY method=%s reason=%s body_len=%d"
            % (name, reason, len(body or b""))
        )
        time.sleep(0.2)
    if last_err is not None:
        raise last_err
    if last_body and last_body.strip():
        try:
            return last_status, json.loads(last_body)
        except json.JSONDecodeError as exc:
            raise exc
    return last_status, {"empty_body": True}