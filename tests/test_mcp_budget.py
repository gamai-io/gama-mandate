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
