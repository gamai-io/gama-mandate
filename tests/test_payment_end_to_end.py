"""The daily total must work on receipts this package wrote, and through the MCP door.

Two gaps an external review found on 1.0.45: `build_receipt` did not record which supplier or how much, so
E_DAILY_TOTAL could only ever fire on a hand-made fixture; and `mandate_propose` over MCP skipped the policy
check that the CLI runs. Both are tested here against the real code paths.
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

from mandate import core, policychec

ROOT = pathlib.Path(__file__).resolve().parents[1]


def intent(amount: float, target: str = "Supplier 221") -> dict:
    return {"v": 1, "actor": {"agent": "a", "session": "s"}, "requested_by": "approver",
            "nonce": "n%d" % int(amount), "provenance": [{"type": "data_ref", "source": "erp:vkalk:1"}],
            "effect": {"kind": "payment.send", "target": target,
                       "amount": {"value": amount, "currency": "BAM"}, "params": {"ref": "4471"}}}


class ReceiptsCarryWhatTheRuleSums(unittest.TestCase):
    def test_a_receipt_records_supplier_and_amount(self):
        item = core.normalize_intent(intent(6000))
        body = core.build_receipt(item, {"approver": "approver"}, "sha256:x", "deadbeef")
        self.assertEqual(body["payment_target"], "Supplier 221")
        self.assertEqual(body["payment_amount"], 6000.0)

    def test_the_daily_total_fires_on_two_real_receipts(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = os.path.join(tmp, "ledger.jsonl")
            first = core.normalize_intent(intent(6000))
            core.append_receipt(ledger, core.build_receipt(first, {"approver": "approver"},
                                                           "sha256:x", "h1"))
            rows = core.read_ledger(ledger)
            codes = {v["code"] for v in policychec.check(intent(6000), {"payment": {"daily_total": 10000}},
                                                         rows)}
            self.assertIn("E_DAILY_TOTAL", codes)

    def test_a_legacy_receipt_without_the_fields_is_read_from_render(self):
        item = core.normalize_intent(intent(6000))
        body = core.build_receipt(item, {"approver": "approver"}, "sha256:x", "h1")
        body.pop("payment_target"), body.pop("payment_amount")
        codes = {v["code"] for v in policychec.check(intent(6000), {"payment": {"daily_total": 10000}},
                                                     [{"body": body}])}
        self.assertIn("E_DAILY_TOTAL", codes)


class TheMcpDoorRunsTheSameGate(unittest.TestCase):
    def call(self, arguments: dict, env: dict) -> dict:
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "mandate_propose", "arguments": {"intent": arguments}}}
        done = subprocess.run([sys.executable, "-m", "mandate.mcp_server"], input=json.dumps(request) + "\n",
                              capture_output=True, text=True, timeout=300, cwd=ROOT,
                              env=dict(os.environ, **env))
        line = [row for row in done.stdout.splitlines() if row.strip()][-1]
        return json.loads(line)["result"]

    def test_a_payment_over_the_limit_is_refused_over_mcp(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy = pathlib.Path(tmp, "policy.json")
            policy.write_text(json.dumps({"effects": {"payment.send": {"risk": "high", "max_auto": 0,
                                                                       "require_data_ref": ["target",
                                                                                            "amount"]}},
                                          "payment": {"max_amount": 10000}}), encoding="utf-8")
            result = self.call(intent(999999), {"MANDATE_POLICY": str(policy),
                                                "MANDATE_LEDGER": os.path.join(tmp, "l.jsonl")})
            self.assertFalse(result["isError"])
            body = json.loads(result["content"][0]["text"])
            self.assertEqual(body.get("error"), "policy")
            self.assertIn("E_AMOUNT_OVER_LIMIT", {v["code"] for v in body["violations"]})


if __name__ == "__main__":
    unittest.main()
