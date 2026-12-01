"""Unit tests for harness MCP retry policy (issue #39)."""
import json
import unittest
from unittest import mock

from standard_result_recovery_rpc import call_is_mutating, rpc_call


class RpcRetryPolicy(unittest.TestCase):
    def test_mutating_classification(self):
        self.assertTrue(call_is_mutating("cancel_task", {}))
        self.assertTrue(
            call_is_mutating(
                "call_device_tool",
                {"tool": "fs_write", "intent": "write", "args": {}},
            )
        )
        self.assertFalse(
            call_is_mutating(
                "call_device_tool",
                {"tool": "fs_read", "intent": "read", "args": {}},
            )
        )
        self.assertFalse(call_is_mutating("get_task", {"request_id": "x"}))

    def test_get_task_retries_empty_then_succeeds(self):
        calls = []

        def raw(_path, _body, _headers):
            calls.append(1)
            if len(calls) < 3:
                return 200, b""
            return 200, json.dumps({"result": "ok"}).encode()

        logs = []
        status, body = rpc_call(
            raw,
            "token",
            "get_task",
            {"request_id": "r"},
            log=lambda msg: logs.append(msg),
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, {"result": "ok"})
        self.assertEqual(len(calls), 3)
        self.assertTrue(any("HARNESS_RPC_RETRY" in line for line in logs))

    def test_get_task_does_not_retry_non_json_500(self):
        def raw(_path, _body, _headers):
            return 500, b"upstream exploded"

        with self.assertRaises(json.JSONDecodeError):
            rpc_call(raw, "token", "get_task", {"request_id": "r"}, log=lambda *_: None)

    def test_write_does_not_retry_after_empty_response(self):
        calls = []

        def raw(_path, _body, _headers):
            calls.append(1)
            return 503, b""

        status, body = rpc_call(
            raw,
            "token",
            "call_device_tool",
            {"tool": "fs_write", "intent": "write", "args": {}},
            log=lambda *_: None,
        )
        self.assertEqual(status, 503)
        self.assertEqual(body, {"empty_body": True})
        self.assertEqual(len(calls), 1)

    def test_cancel_never_retries_after_http_response(self):
        calls = []

        def raw(_path, _body, _headers):
            calls.append(1)
            return 503, b""

        status, body = rpc_call(
            raw, "token", "cancel_task", {"request_id": "r"}, log=lambda *_: None
        )
        self.assertEqual(len(calls), 1)
        self.assertEqual(status, 503)
        self.assertEqual(body, {"empty_body": True})

    def test_write_retries_only_transport_before_any_response(self):
        calls = []

        def raw(_path, _body, _headers):
            calls.append(1)
            if len(calls) == 1:
                raise ConnectionResetError()
            return 200, json.dumps({"result": "written"}).encode()

        status, body = rpc_call(
            raw,
            "token",
            "call_device_tool",
            {"tool": "fs_write", "intent": "write", "args": {}},
            log=lambda *_: None,
        )
        self.assertEqual(len(calls), 2)
        self.assertEqual(status, 200)
        self.assertEqual(body, {"result": "written"})


if __name__ == "__main__":
    unittest.main()