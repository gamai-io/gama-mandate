"""Pin the trust root: a host that can append its own key must not pass the pin (2026-12-03).

`allowed_signers` is a text file passed to the verifier. Nothing signed it and nothing pinned it, so an agent
able to write to it could add its own key, sign its own grant, and the receipt would verify as `valid: true`
with the invariant "approver != agent" intact only by name. `mandate audit trust` prints the digest and
`mandate audit verify --expect-signers-sha256` refuses a bundle when the digest moved.
"""
import os
import pathlib
import subprocess
import tempfile
import unittest

from test_audit import intent_factory

from mandate import audit, export
from mandate import log as mlog


class TrustRootPin(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        d = self.dir = self.td.name
        self.approver = os.path.join(d, "approver")
        self.logkey = os.path.join(d, "logkey")
        for path in (self.approver, self.logkey):
            subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", path],
                           check=True, capture_output=True)
        self.signers = os.path.join(d, "signers")
        pathlib.Path(self.signers).write_text(
            'approver namespaces="mandate,mandate-export" %s\n'
            'log1 namespaces="mandate-log" %s\n' % (
                pathlib.Path(self.approver + ".pub").read_text(encoding="utf-8").strip(),
                pathlib.Path(self.logkey + ".pub").read_text(encoding="utf-8").strip()),
            encoding="utf-8")
        from mandate import core
        self.ledger = os.path.join(d, "ledger.jsonl")
        intent = intent_factory()
        proposal = core.propose(intent)
        grant_core = core.build_grant_core(proposal["commitment"], "approver", ttl_s=900,
                                           render_hash=proposal["render_hash"],
                                           agent="agent@example")
        grant = core.make_grant(grant_core, self.approver)
        receipt = core.redeem(intent, grant, self.signers, self.ledger,
                              policy=core.load_policy())
        leaves = mlog.leaves_from_ledger(self.ledger)
        payload = mlog.sth_payload("log1", mlog.log_id_from_key(self.logkey),
                                   len(leaves), mlog.root_hex(leaves))
        sth = mlog.sign_sth(payload, self.logkey)
        self.bundle = export.build_bundle(
            receipt, intent, grant, mlog.inclusion_proof(leaves, 0),
            key_path=self.approver, signer="approver", sth=sth,
            witness_state={"root_hash": payload.get("root_hash"),
                           "tree_size": payload.get("tree_size")})

    def tearDown(self):
        self.td.cleanup()

    def test_digest_is_reported(self):
        digest = audit.signers_digest(self.signers)
        self.assertEqual(len(digest), 64)
        result = audit.verify_bundle(self.bundle, self.signers, self.signers)
        self.assertEqual(result["trust_root"]["allowed_signers"], digest)
        self.assertIsNone(result["signers_pin"]["ok"])

    def test_the_right_digest_keeps_the_bundle_valid(self):
        digest = audit.signers_digest(self.signers)
        result = audit.verify_bundle(self.bundle, self.signers, self.signers,
                                     expect_signers_sha256=digest)
        self.assertTrue(result["valid"])
        self.assertTrue(result["signers_pin"]["ok"])

    def test_an_appended_key_fails_the_pin_but_not_the_signatures(self):
        """This is the attack: the agent adds its own key to the trust root."""
        digest = audit.signers_digest(self.signers)
        evil = os.path.join(self.dir, "evil")
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", evil],
                       check=True, capture_output=True)
        with open(self.signers, "a", encoding="utf-8") as fh:
            fh.write('agent namespaces="mandate,mandate-export" %s\n'
                     % pathlib.Path(evil + ".pub").read_text(encoding="utf-8").strip())
        # without the pin the bundle still verifies: that is exactly why the pin exists
        loose = audit.verify_bundle(self.bundle, self.signers, self.signers)
        self.assertTrue(loose["valid"])
        pinned = audit.verify_bundle(self.bundle, self.signers, self.signers,
                                     expect_signers_sha256=digest)
        self.assertFalse(pinned["valid"])
        self.assertFalse(pinned["signers_pin"]["ok"])
        self.assertIn("pinned digest", pinned["reason"])


if __name__ == "__main__":
    unittest.main()
