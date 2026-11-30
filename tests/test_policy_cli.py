"""`mandate propose` must refuse a payment when the policy cannot actually be enforced.

A daily total is only a total if the history is read. A missing ledger is normal on a first run and a silent
bypass when the path is wrong, so the CLI is explicit: with `daily_total` set and an explicit `--ledger` that
does not exist, the proposal is refused with E_LEDGER_MISSING instead of being signed against an empty history.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

POLICY = {"effects": {"payment.send": {"risk": "high", "max_auto": 0,
                                       "require_data_ref": ["target", "amount"]}},
          "payment": {"max_amount": 10000, "daily_total": 10000}}

INTENT = {"v": 1, "actor": {"agent": "a", "session": "s"}, "requested_by": "approver", "nonce": "n1",
          "provenance": [{"type": "data_ref", "source": "erp:vkalk:1"}],
          "effect": {"kind": "payment.send", "target": "Supplier 221",
                     "amount": {"value": 1000, "currency": "EUR"}, "params": {"ref": "4471"}}}


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "mandate", "propose", *args], cwd=ROOT,
                          capture_output=True, text=True, timeout=300)


class Propose(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="mandate-cli-"))
        (self.dir / "policy.json").write_text(json.dumps(POLICY), encoding="utf-8")
        (self.dir / "intent.json").write_text(json.dumps(INTENT), encoding="utf-8")

    def test_a_missing_ledger_with_a_daily_total_is_refused(self):
        done = run("--intent", str(self.dir / "intent.json"), "--policy", str(self.dir / "policy.json"),
                   "--ledger", str(self.dir / "missing.jsonl"))
        self.assertEqual(done.returncode, 4, done.stdout + done.stderr)
        self.assertIn("E_LEDGER_MISSING", done.stdout)

    def test_without_a_daily_total_the_missing_ledger_does_not_matter(self):
        policy = dict(POLICY, payment={"max_amount": 10000})
        (self.dir / "policy.json").write_text(json.dumps(policy), encoding="utf-8")
        done = run("--intent", str(self.dir / "intent.json"), "--policy", str(self.dir / "policy.json"),
                   "--ledger", str(self.dir / "missing.jsonl"))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_a_violation_exits_four(self):
        policy = dict(POLICY, payment={"max_amount": 100})
        (self.dir / "policy.json").write_text(json.dumps(policy), encoding="utf-8")
        done = run("--intent", str(self.dir / "intent.json"), "--policy", str(self.dir / "policy.json"))
        self.assertEqual(done.returncode, 4, done.stdout + done.stderr)
        self.assertIn("E_AMOUNT_OVER_LIMIT", done.stdout)


if __name__ == "__main__":
    unittest.main()
