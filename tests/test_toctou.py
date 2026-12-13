"""TOCTOU_V1: two redemptions must not both pass a limit that only one of them fits.

Reproduced before the fix: the policy and governance checks read the ledger *before* the lock, so two
threads with different grants both saw an empty ledger and both appended — 160 BAM against a 100 BAM
cap. The checks now run again inside the lock, against the records read there.
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import threading
import unittest

from mandate import core
from mandate.core import PolicyDenied


def _intent(nonce: str, value: float = 80.0) -> dict:
    return {
        "v": 1,
        "actor": {"agent": "agent@example"},
        "effect": {"kind": "payment.send", "target": "Supplier A",
                   "amount": {"value": value, "currency": "BAM"}, "params": {}},
        "requested_by": "approver",
        "nonce": nonce,
    }


class ToctouTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.key = str(self.dir / "approver")
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", self.key],
                       check=True, capture_output=True)
        self.signers = self.dir / "signers"
        self.signers.write_text(
            'approver namespaces="mandate" %s\n'
            % pathlib.Path(self.key + ".pub").read_text(encoding="utf-8").strip(),
            encoding="utf-8")
        self.ledger = str(self.dir / "ledger.jsonl")
        self.policy = {"effects": {"payment.send": {"risk": "high"}},
                       "limits": {"max_amount": 100, "currency": "BAM",
                                  "window_seconds": 3600}}

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _grant(self, intent: dict) -> dict:
        proposal = core.propose(intent)
        grant_core = core.build_grant_core(
            proposal["commitment"], "approver", ttl_s=900,
            render_hash=proposal["render_hash"], agent="agent@example")
        return {"grant": core.make_grant(grant_core, self.key), "intent": intent}

    def test_two_grants_cannot_exceed_one_limit(self) -> None:
        pair = [self._grant(_intent("n-1")), self._grant(_intent("n-2"))]
        outcomes: list[str] = []
        ready = threading.Barrier(len(pair))

        def run(item):
            ready.wait()
            try:
                core.redeem(item["intent"], item["grant"], str(self.signers), self.ledger,
                            policy=self.policy)
                outcomes.append("ok")
            except PolicyDenied:
                outcomes.append("denied")
            except Exception as exc:            # a different failure is still a failure to report
                outcomes.append(type(exc).__name__)

        threads = [threading.Thread(target=run, args=(item,)) for item in pair]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(sorted(outcomes), ["denied", "ok"], outcomes)
        receipts = [entry["body"] for entry in core.read_ledger(self.ledger)
                    if (entry.get("body") or {}).get("type") == "receipt"]
        self.assertEqual(len(receipts), 1)
        self.assertEqual(float(receipts[0]["render"]["fields"]["amount"]["value"]), 80.0)

    def test_a_single_redemption_under_the_limit_still_works(self) -> None:
        item = self._grant(_intent("n-3"))
        receipt = core.redeem(item["intent"], item["grant"], str(self.signers), self.ledger,
                              policy=self.policy)
        self.assertEqual(receipt["body"]["type"], "receipt")

    def test_nan_amount_is_refused_before_it_reaches_a_limit(self) -> None:
        bad = _intent("n-4")
        bad["effect"]["amount"]["value"] = float("nan")
        with self.assertRaises(core.MandateError):
            core.propose(bad)


if __name__ == "__main__":
    unittest.main()
