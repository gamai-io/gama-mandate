"""A mandate receipt converted to the proofgate envelope must verify with a proofgate verifier."""
from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile
import unittest

from mandate import interop


def _key(dirpath: pathlib.Path, name: str) -> pathlib.Path:
    key = dirpath / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(key)],
                   check=True)
    return key


@unittest.skipIf(sys.version_info < (3, 10),
                 "proofgate-runtime requires Python 3.10+; the bridge is tested there")
class Bridge(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.key = _key(self.dir, "approver")
        public = pathlib.Path(str(self.key) + ".pub").read_text().split()
        self.signers = self.dir / "allowed_signers"
        self.signers.write_text('approver namespaces="proofgate-receipt" %s %s\n'
                                % (public[0], public[1]), encoding="utf-8")
        self.intent = {
            "v": 1, "actor": {"agent": "agent@test", "session": "s1"},
            "effect": {"kind": "payment.send", "target": "Supplier", "amount": {"value": 100.0,
                                                                               "currency": "BAM"},
                       "params": {"ref": "4471"}},
            "requested_by": "approver", "nonce": "n1",
            "provenance": [{"type": "data_ref", "source": "erp:vkalk:46-26"}],
        }
        self.body = {"v": 1, "type": "receipt", "decision": "executed", "coverage": "enforced",
                     "commitment": "sha256:" + "a" * 64, "render_hash": "b" * 64,
                     "result_hash": "c" * 64, "ts": 1795910400, "prev": "GENESIS",
                     "approver": "approver", "agent": "agent@test", "grant_nonce": "n1",
                     "proposal_id": "m1"}

    def tearDown(self):
        self.tmp.cleanup()

    def test_the_converted_receipt_verifies_with_proofgate(self):
        from proofgate_runtime.receipts import verify_receipt
        converted = interop.to_proofgate(self.body, self.intent, str(self.key), "approver")
        out = verify_receipt(converted, require_signature=True, signers_path=str(self.signers))
        self.assertTrue(out["valid"], out)

    def test_the_original_receipt_travels_inside(self):
        converted = interop.to_proofgate(self.body, self.intent, str(self.key), "approver")
        self.assertEqual(converted["meta"]["mandate_receipt"]["commitment"], self.body["commitment"])
        self.assertEqual(converted["prev_hash"], "GENESIS")

    def test_a_tampered_conversion_fails(self):
        from proofgate_runtime.receipts import verify_receipt
        converted = interop.to_proofgate(self.body, self.intent, str(self.key), "approver")
        converted["result"]["decision"] = "observed"
        out = verify_receipt(converted, require_signature=True, signers_path=str(self.signers))
        self.assertFalse(out["valid"])
        self.assertIn("E_RESULT_DIGEST", out["errors"])


if __name__ == "__main__":
    unittest.main()
