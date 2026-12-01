"""Regression tests for the two red-team findings a subprocess could hide.

1. A fake `ssh-keygen` earlier in `PATH` returned 0 for everything, which made `sign.verify` accept any string
   as a signature and let `sign.sign` hand the private key to it. The cryptographic check now runs in process.
2. `require_confirmation` was satisfied by a checksum carried inside the grant — a public function of the
   commitment. A policy that requires confirmation now requires a signed attestation from the approver's key.
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

from mandate import confirm, core, sign


class FakeKeygen(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.tmp.name)
        self.key = root / "k"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-f", str(self.key), "-C", "x", "-N", ""],
                       capture_output=True, timeout=120)
        self.signers = root / "allowed_signers"
        self.signers.write_text('approver namespaces="mandate,mandate-confirm" '
                                + (root / "k.pub").read_text(encoding="utf-8").strip() + "\n",
                                encoding="utf-8")
        self.fake_bin = root / "bin"
        self.fake_bin.mkdir()
        fake = self.fake_bin / "ssh-keygen"
        fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake.chmod(0o755)

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_garbage_signature_does_not_verify_even_with_a_fake_keygen(self):
        garbage = "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----"
        old = os.environ.get("PATH", "")
        os.environ["PATH"] = str(self.fake_bin) + os.pathsep + old
        try:
            self.assertFalse(sign.verify("payload", "approver", garbage, str(self.signers)))
        finally:
            os.environ["PATH"] = old

    def test_a_real_signature_still_verifies(self):
        signature = sign.sign("payload", str(self.key))
        self.assertTrue(sign.verify("payload", "approver", signature, str(self.signers)))
        self.assertFalse(sign.verify("payload-x", "approver", signature, str(self.signers)))


class Attestation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.tmp.name)
        self.key = root / "k"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-f", str(self.key), "-C", "x", "-N", ""],
                       capture_output=True, timeout=120)
        self.signers = root / "allowed_signers"
        self.signers.write_text('approver namespaces="mandate,mandate-confirm" '
                                + (root / "k.pub").read_text(encoding="utf-8").strip() + "\n",
                                encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_an_attestation_verifies_for_its_commitment_only(self):
        commitment = "a" * 64
        attest = confirm.attest(commitment, "123456", "approver", str(self.key))
        ok, why = confirm.verify_attestation(attest, str(self.signers), commitment)
        self.assertTrue(ok, why)
        ok, why = confirm.verify_attestation(attest, str(self.signers), "b" * 64)
        self.assertFalse(ok)
        self.assertIn("different commitment", why)

    def test_a_tampered_attestation_does_not_verify(self):
        commitment = "a" * 64
        attest = confirm.attest(commitment, "123456", "approver", str(self.key))
        attest["code_digest"] = "0" * 64
        ok, why = confirm.verify_attestation(attest, str(self.signers), commitment)
        self.assertFalse(ok)
        self.assertIn("signature", why.lower())

    def test_an_expired_attestation_does_not_verify(self):
        commitment = "a" * 64
        attest = confirm.attest(commitment, "123456", "approver", str(self.key), ttl_s=1)
        ok, why = confirm.verify_attestation(attest, str(self.signers), commitment,
                                             now=attest["expires_at"] + 5)
        self.assertFalse(ok)
        self.assertIn("expired", why)

    def test_a_policy_that_requires_confirmation_refuses_a_grant_without_an_attestation(self):
        policy = {"effects": {"payment.send": {"require_confirmation": True}}}
        item = core.normalize_intent({
            "v": 1, "actor": {"agent": "a", "session": "s"}, "requested_by": "approver",
            "nonce": "n1", "provenance": [{"type": "data_ref", "source": "erp:vkalk:1"}],
            "effect": {"kind": "payment.send", "target": "Supplier 221",
                       "amount": {"value": 100.0, "currency": "BAM"}, "params": {}}})
        grant = {"grant": core.build_grant_core(core.intent_commitment(item), "approver",
                                                nonce="n1", render_hash=core.render_hash(item)),
                 "sig": "x"}
        with self.assertRaises(core.GrantInvalid) as caught:
            core.verify_authorization(item, grant, str(self.signers), policy=policy,
                                      allow_self=True, now=1)
        self.assertIn("attestation", str(caught.exception).lower())


if __name__ == "__main__":
    unittest.main()
