"""WARDEN_VERIFY_V1: "the agent stopped" checked from the record alone.

A halt record is easy to produce and easy to edit. The signature covers the claim `verified=true` and
the measured time, so changing either breaks it; the chain membership check catches a record that
never entered the ledger. An unsigned record is not rejected — the chain covers its bytes — but it is
reported as `signed: false`, because "signed stop evidence" must never be implied.
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest

from mandate import core, warden

ROOT = pathlib.Path(__file__).resolve().parents[1]


class Halting(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = self.td.name
        self.key = os.path.join(self.dir, "k")
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", self.key],
                       check=True, capture_output=True)
        self.signers = os.path.join(self.dir, "signers")
        pathlib.Path(self.signers).write_text(
            'ops namespaces="mandate" %s\n'
            % pathlib.Path(self.key + ".pub").read_text().strip(), encoding="utf-8")
        self.ledger = os.path.join(self.dir, "ledger.jsonl")
        core.append_receipt(self.ledger, {"v": 1, "type": "control", "action": "init"})

    def tearDown(self):
        self.td.cleanup()

    def _record(self, sign: bool = True, **kw) -> tuple[dict, subprocess.Popen]:
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        time.sleep(0.2)
        ev = warden.stop(proc.pid, "freeze", ledger_path=self.ledger,
                         sign_key=self.key if sign else None, signer="ops", **kw)
        warden.resume(proc.pid)
        proc.kill()
        proc.wait(timeout=10)
        return ev, proc

    def test_a_signed_halt_verifies_with_its_chain_entry(self):
        ev, _ = self._record()
        out = warden.verify_evidence(ev, self.signers, self.ledger)
        self.assertTrue(out["ok"], out)
        self.assertTrue(out["signed"])
        self.assertTrue(out["signature_valid"])
        self.assertTrue(out["in_chain"])

    def test_changing_the_measured_time_breaks_the_signature(self):
        ev, _ = self._record()
        # not 0.1: a fast halt can legitimately be 0.1 ms, and then the "tamper" changes nothing
        ev["time_to_halt_ms"] = float(ev["time_to_halt_ms"]) + 123.45
        out = warden.verify_evidence(ev, self.signers, self.ledger)
        self.assertFalse(out["ok"])
        self.assertIn("signature does not verify", " ".join(out["problems"]))

    def test_claiming_a_stop_that_was_not_observed_is_refused(self):
        ev, _ = self._record()
        ev["verified"] = False
        out = warden.verify_evidence(ev, self.signers, self.ledger)
        self.assertFalse(out["ok"])
        self.assertIn("not observed", " ".join(out["problems"]))

    def test_an_unsigned_record_is_reported_not_hidden(self):
        ev, _ = self._record(sign=False)
        out = warden.verify_evidence(ev, self.signers, self.ledger)
        self.assertFalse(out["signed"])
        self.assertIsNone(out["signature_valid"])
        self.assertTrue(out["ok"])                 # the chain still covers the bytes

    def test_a_record_outside_the_chain_fails(self):
        ev, _ = self._record()
        out = warden.verify_evidence(ev, self.signers, os.path.join(self.dir, "missing.jsonl"))
        self.assertFalse(out["ok"])
        self.assertIn("ledger not found", " ".join(out["problems"]))

    def test_cli_round_trip_and_tamper(self):
        ev, _ = self._record()
        record = os.path.join(self.dir, "record.json")
        pathlib.Path(record).write_text(json.dumps(ev, default=str), encoding="utf-8")
        ok = subprocess.run([sys.executable, "-m", "mandate", "--signers", self.signers,
                             "warden-verify", "--record", record, "--ledger", self.ledger],
                            cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertTrue(json.loads(ok.stdout)["ok"])
        ev["verified"] = False
        pathlib.Path(record).write_text(json.dumps(ev, default=str), encoding="utf-8")
        bad = subprocess.run([sys.executable, "-m", "mandate", "--signers", self.signers,
                              "warden-verify", "--record", record, "--ledger", self.ledger],
                             cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(bad.returncode, 4)


if __name__ == "__main__":
    unittest.main()
