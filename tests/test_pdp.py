"""PDP_V1: the bank keeps OPA/Cedar; we bind their decision to the commitment a human signed.

The dangerous version of this feature would be "trust the PDP document". These tests assume the
opposite: the document is just bytes, so it is hashed, the hash is recorded, and both the decision and
the commitment are re-derived at verification time. A changed decision, a changed intent, or a record
that never entered the chain must all fail.
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

from mandate import core, pdp

ROOT = pathlib.Path(__file__).resolve().parents[1]


def intent(**over) -> dict:
    body = {"v": 1, "actor": {"agent": "agent@x", "session": "s"}, "nonce": "n-1",
            "effect": {"kind": "payment.send", "target": "Vendor",
                       "amount": {"value": 100.0, "currency": "EUR"}},
            "requested_by": "approver",
            "provenance": [{"type": "data_ref", "source": "erp:vendor:1"}]}
    body.update(over)
    return body


class Parsing(unittest.TestCase):
    def test_opa_bool_and_object_results(self):
        self.assertEqual(pdp.parse({"result": True}, "opa")["decision"], "allow")
        self.assertEqual(pdp.parse({"result": {"allow": False}}, "opa")["decision"], "deny")
        self.assertEqual(pdp.parse({"result": True, "decision_id": "d-1"}, "opa")["raw_decision_id"],
                         "d-1")

    def test_cedar_allow_and_deny(self):
        self.assertEqual(pdp.parse({"decision": "Allow"}, "cedar")["decision"], "allow")
        self.assertEqual(pdp.parse({"decision": "Deny"}, "cedar")["decision"], "deny")

    def test_generic_carries_policy_identity(self):
        out = pdp.parse({"decision": "allow", "policy_id": "p-7", "revision": "2026-11"}, "generic")
        self.assertEqual(out["policy_id"], "p-7")
        self.assertEqual(out["revision"], "2026-11")

    def test_unknown_shapes_are_refused_rather_than_guessed(self):
        with self.assertRaises(pdp.PdpError):
            pdp.parse({"note": "probably fine"}, "generic")
        with self.assertRaises(pdp.PdpError):
            pdp.parse({"value": 3}, "opa")
        with self.assertRaises(pdp.PdpError):
            pdp.parse({"decision": "maybe"}, "cedar")
        with self.assertRaises(pdp.PdpError):
            pdp.parse({}, "nonsense")

    def test_the_digest_is_stable_across_key_order(self):
        a = pdp.parse({"result": True, "decision_id": "x"}, "opa")["decision_sha256"]
        b = pdp.parse({"decision_id": "x", "result": True}, "opa")["decision_sha256"]
        self.assertEqual(a, b)


class Binding(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = self.td.name
        self.ledger = os.path.join(self.dir, "ledger.jsonl")
        core.append_receipt(self.ledger, {"v": 1, "type": "control", "action": "init"})
        self.doc = {"result": True, "decision_id": "d-1"}
        self.record = pdp.record(intent(), self.doc, "opa", self.ledger)

    def tearDown(self):
        self.td.cleanup()

    def test_the_record_binds_the_same_commitment_the_approver_signs(self):
        self.assertEqual(self.record["commitment"], core.intent_commitment(intent()))
        self.assertEqual(self.record["decision"], "allow")

    def test_verification_passes_on_the_original_document(self):
        out = pdp.verify(self.record, self.doc, intent(), self.ledger)
        self.assertTrue(out["ok"], out)
        self.assertTrue(out["in_chain"])

    def test_a_changed_decision_fails(self):
        out = pdp.verify(self.record, {"result": False, "decision_id": "d-1"}, intent(), self.ledger)
        self.assertFalse(out["ok"])
        self.assertIn("decision changed", " ".join(out["problems"]))

    def test_a_changed_intent_fails(self):
        other = intent(effect={"kind": "payment.send", "target": "Vendor",
                               "amount": {"value": 900.0, "currency": "EUR"}})
        out = pdp.verify(self.record, self.doc, other, self.ledger)
        self.assertFalse(out["ok"])
        self.assertIn("commitment", " ".join(out["problems"]))

    def test_a_record_not_in_the_chain_fails(self):
        out = pdp.verify(self.record, self.doc, intent(), self.ledger + ".missing")
        self.assertFalse(out["ok"])
        self.assertTrue(any("not in the ledger" in p or "ledger not found" in p for p in out["problems"]), out["problems"])

    def test_render_names_engine_and_policy(self):
        text = pdp.render(self.record)
        self.assertIn("opa allow", text)


class Cli(unittest.TestCase):
    def test_record_then_verify_round_trip(self):
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            (d / "intent.json").write_text(json.dumps(intent()), encoding="utf-8")
            (d / "opa.json").write_text(json.dumps({"result": True, "decision_id": "d"}), encoding="utf-8")
            ledger = d / "ledger.jsonl"
            core.append_receipt(str(ledger), {"v": 1, "type": "control", "action": "init"})
            rec = d / "rec.json"
            done = subprocess.run([sys.executable, "-m", "mandate", "pdp", "record", "--engine", "opa",
                                   "--decision", str(d / "opa.json"), "--intent", str(d / "intent.json"),
                                   "--ledger", str(ledger), "--out", str(rec)],
                                  cwd=str(ROOT), capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            ok = subprocess.run([sys.executable, "-m", "mandate", "pdp", "verify", "--engine", "opa",
                                 "--decision", str(d / "opa.json"), "--intent", str(d / "intent.json"),
                                 "--record", str(rec), "--ledger", str(ledger)],
                                cwd=str(ROOT), capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            self.assertTrue(json.loads(ok.stdout)["ok"])


if __name__ == "__main__":
    unittest.main()
