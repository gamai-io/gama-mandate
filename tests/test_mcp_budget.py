"""A gate without a rate is a gate that lets a loop run forever.

`--max-calls N --window-s S` bounds tool calls per window; the refusal must be an MCP error and must be
written to the same ledger as every other verdict, otherwise the budget is invisible to the auditor.
"""
from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

from mandate import mcp_gateway

CHILD = '''\
import json, sys
for line in sys.stdin:
    message = json.loads(line)
    print(json.dumps({"jsonrpc": "2.0", "id": message.get("id"),
                      "result": {"content": [{"type": "text", "text": "ok"}]}}), flush=True)
'''


class Budget(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        child = self.dir / "child.py"
        child.write_text(CHILD, encoding="utf-8")
        self.ledger = self.dir / "gateway.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def gateway(self, **kwargs):
        return mcp_gateway.Gateway("%s %s" % (sys.executable, self.dir / "child.py"),
                                   str(self.ledger), **kwargs)

    def call(self, gw, name="read"):
        return gw.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": name}})

    def test_calls_under_the_budget_pass(self):
        gw = self.gateway(max_calls=2, window_s=60)
        try:
            self.assertIn("result", self.call(gw))
            self.assertIn("result", self.call(gw))
        finally:
            gw.close()

    def test_the_call_over_the_budget_is_refused_with_a_reason(self):
        gw = self.gateway(max_calls=1, window_s=60)
        try:
            self.call(gw)
            reply = self.call(gw)
            self.assertEqual(reply["error"]["code"], -32004)
            self.assertIn("budget", reply["error"]["message"])
        finally:
            gw.close()

    def test_the_refusal_is_in_the_ledger(self):
        gw = self.gateway(max_calls=1, window_s=60)
        try:
            self.call(gw)
            self.call(gw)
        finally:
            gw.close()
        lines = [json.loads(line) for line in
                 self.ledger.read_text(encoding="utf-8").splitlines() if line.strip()]
        notes = [str((row.get("body") or {}).get("note") or "") for row in lines]
        self.assertTrue(any("budget" in note for note in notes), notes)

    def test_zero_means_unlimited(self):
        gw = self.gateway(max_calls=0)
        try:
            for _ in range(5):
                self.assertIn("result", self.call(gw))
        finally:
            gw.close()

    def test_the_allow_list_still_blocks_before_the_budget(self):
        gw = self.gateway(allow=["read"], max_calls=5)
        try:
            reply = self.call(gw, name="rm")
            self.assertEqual(reply["error"]["code"], -32003)
        finally:
            gw.close()


if __name__ == "__main__":
    unittest.main()


class FailClosed(unittest.TestCase):
    """Findings from the 2026-11-29 external review: the gate must not log "allow" without a result."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.ledger = self.dir / "gateway.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def gateway(self, **kwargs):
        child = self.dir / "child.py"
        if not child.exists():
            child.write_text(CHILD, encoding="utf-8")
        return mcp_gateway.Gateway("%s %s" % (sys.executable, child), str(self.ledger), **kwargs)

    def test_an_empty_reply_is_logged_as_error_not_allow(self):
        child = self.dir / "quiet.py"
        child.write_text("import json, sys\n"
                         "for line in sys.stdin:\n"
                         "    m = json.loads(line)\n"
                         "    print(json.dumps({'jsonrpc':'2.0','id':m.get('id')}), flush=True)\n",
                         encoding="utf-8")
        gw = mcp_gateway.Gateway("%s %s" % (sys.executable, child), str(self.ledger))
        try:
            gw.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "x"}})
        finally:
            gw.close()
        rows = [json.loads(line) for line in
                self.ledger.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(rows[-1]["body"]["decision"], "error")

    def test_a_closed_pipe_is_an_error_with_a_code(self):
        child = self.dir / "closes.py"
        child.write_text("import sys\nsys.stdin.readline()\n", encoding="utf-8")
        gw = mcp_gateway.Gateway("%s %s" % (sys.executable, child), str(self.ledger))
        try:
            reply = gw.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": "x"}})
        finally:
            gw.close()
        self.assertEqual(reply["error"]["code"], -32006)

    def test_the_budget_covers_tools_list_too(self):
        gw = self.gateway(max_calls=1, window_s=60)
        try:
            gw.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            reply = gw.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            self.assertEqual(reply["error"]["code"], -32004)
        finally:
            gw.close()

    def test_the_http_listener_refuses_a_public_bind_without_the_flag(self):
        gw = self.gateway()
        try:
            with self.assertRaises(Exception):
                gw.serve_http(0, "0.0.0.0")
        finally:
            gw.close()

    def test_batch_and_body_limits_exist(self):
        self.assertLessEqual(mcp_gateway.Gateway.MAX_BATCH, 64)
        self.assertLessEqual(mcp_gateway.Gateway.MAX_BODY, 1 << 20)
