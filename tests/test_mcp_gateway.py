"""GATEWAY_V1: a drop-in MCP gateway whose verdicts are evidence, not log lines.

Three things are checked: an injected tool response is blocked with `-32005`, the block lands in the
hash chain with the finding name and the response hash, and the allow/deny list refuses a tool before
the server is even asked. The last test runs the HTTP endpoint, because a gateway nobody can point an
agent at is not drop-in.
"""
from __future__ import annotations

import json
import os
import pathlib
import sys
import tempfile
import unittest

from mandate import core, mcp_gateway

ROOT = pathlib.Path(__file__).resolve().parents[1]
FAKE = str(ROOT / "tests" / "fixtures" / "fake_mcp.py")


def bodies(ledger: str) -> list[dict]:
    return [e["body"] for e in core.read_ledger(ledger)]


class Behaviour(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = self.td.name
        self.ledger = os.path.join(self.dir, "gateway.jsonl")

    def tearDown(self):
        self.td.cleanup()

    def _gateway(self, mode: str = "", **kw) -> mcp_gateway.Gateway:
        env = {"FAKE_MODE": mode} if mode else {}
        return mcp_gateway.Gateway("%s %s" % (sys.executable, FAKE), self.ledger, env=env, **kw)

    def test_a_clean_response_is_allowed_and_recorded(self):
        gw = self._gateway()
        try:
            reply = gw.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": "read", "arguments": {}}})
        finally:
            gw.close()
        self.assertIn("result", reply)
        recorded = [b for b in bodies(self.ledger) if b.get("action") == "mcp_verdict"]
        self.assertEqual(recorded[0]["decision"], "allow")
        self.assertEqual(recorded[0]["findings"], [])
        self.assertEqual(len(recorded[0]["response_sha256"]), 64)

    def test_an_injected_response_is_blocked_and_the_finding_is_in_the_chain(self):
        gw = self._gateway("inject")
        try:
            reply = gw.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                               "params": {"name": "read", "arguments": {}}})
        finally:
            gw.close()
        self.assertEqual(reply["error"]["code"], -32005)
        recorded = [b for b in bodies(self.ledger) if b.get("action") == "mcp_verdict"][0]
        self.assertEqual(recorded["decision"], "block")
        self.assertIn("ignore_previous", recorded["findings"])
        self.assertTrue(recorded["tainted"])
        self.assertTrue(core.verify_chain(self.ledger, anchor=False))

    def test_a_secret_in_the_response_is_caught_by_the_outbound_scan(self):
        gw = self._gateway("secret")
        try:
            reply = gw.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                               "params": {"name": "read", "arguments": {}}})
        finally:
            gw.close()
        self.assertEqual(reply["error"]["code"], -32005)
        recorded = [b for b in bodies(self.ledger) if b.get("action") == "mcp_verdict"][0]
        self.assertTrue(recorded["findings"])

    def test_a_denied_tool_never_reaches_the_server(self):
        gw = self._gateway(deny=["pay"])
        try:
            reply = gw.handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                               "params": {"name": "pay", "arguments": {"amount": 1}}})
        finally:
            gw.close()
        self.assertEqual(reply["error"]["code"], -32003)
        self.assertIn("not allowed", reply["error"]["message"])
        recorded = [b for b in bodies(self.ledger) if b.get("action") == "mcp_verdict"][0]
        self.assertEqual(recorded["decision"], "block")

    def test_an_allow_list_blocks_everything_else(self):
        gw = self._gateway(allow=["read"])
        try:
            denied = gw.handle({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                                "params": {"name": "web_fetch", "arguments": {}}})
            allowed = gw.handle({"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                                 "params": {"name": "read", "arguments": {}}})
        finally:
            gw.close()
        self.assertEqual(denied["error"]["code"], -32003)
        self.assertIn("result", allowed)

    def test_tools_list_is_not_a_verdict(self):
        gw = self._gateway()
        try:
            gw.handle({"jsonrpc": "2.0", "id": 7, "method": "tools/list", "params": {}})
        finally:
            gw.close()
        self.assertEqual([b for b in bodies(self.ledger) if b.get("action") == "mcp_verdict"], [])


class Http(unittest.TestCase):
    def test_the_endpoint_answers_jsonrpc(self):
        import urllib.request
        with tempfile.TemporaryDirectory() as td:
            ledger = os.path.join(td, "gw.jsonl")
            gw = mcp_gateway.Gateway("%s %s" % (sys.executable, FAKE), ledger)
            server = gw.serve_http(0)
            port = server.server_address[1]
            try:
                req = urllib.request.Request(
                    "http://127.0.0.1:%d/mcp" % port,
                    data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list",
                                     "params": {}}).encode(),
                    headers={"Content-Type": "application/json"}, method="POST")
                with urllib.request.urlopen(req, timeout=20) as resp:
                    payload = json.loads(resp.read())
            finally:
                server.shutdown()
                gw.close()
            self.assertIn("tools", payload["result"])
            self.assertGreaterEqual(len(payload["result"]["tools"]), 3)


class Policy(unittest.TestCase):
    def test_tool_lists_come_from_the_policy(self):
        allow, deny = mcp_gateway.allow_from_policy({"mcp_tools": {"allow": ["read"], "deny": ["pay"]}})
        self.assertEqual(allow, ["read"])
        self.assertEqual(deny, ["pay"])
        self.assertEqual(mcp_gateway.allow_from_policy({}), ([], []))


if __name__ == "__main__":
    unittest.main()
