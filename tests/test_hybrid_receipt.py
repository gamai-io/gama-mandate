"""Hybrid receipts: Ed25519 **and** ML-DSA-65, and stripping the PQ half must fail.

A receipt signed today has to be verifiable a decade from now; the classic half alone does not survive that.
The rule this file pins is "both or nothing":

  * issued with a PQ key  -> the artifact carries `sig_pq` / `signature_pq`
  * verified with keys    -> Ed25519 **and** ML-DSA must check out
  * verified without keys -> an artifact that has a PQ half fails (a stripped half must not pass)
  * keys given, no PQ half -> fails as well (a verifier told to require PQ is not downgraded)
"""
import json
import os
import pathlib
import subprocess
import tempfile
import unittest

from mandate import core, hybrid

HAVE_PQ = hybrid.PQ_AVAILABLE


def keypair(dirpath, name):
    path = os.path.join(dirpath, name)
    subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", path],
                   check=True, capture_output=True)
    return path


def intent_factory(nonce="hybrid-1"):
    return {
        "v": 1,
        "actor": {"agent": "agent@example"},
        "effect": {"kind": "payment.send", "target": "Example Supplier",
                   "amount": {"value": 10.0, "currency": "BAM"}, "params": {}},
        "requested_by": "approver",
        "nonce": nonce,
        "provenance": [{"type": "data_ref", "source": "erp:vendor:1",
                        "covers": ["target", "amount"]}],
    }


@unittest.skipUnless(HAVE_PQ, "ML-DSA needs cryptography>=45 in this interpreter")
class HybridGrant(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        d = self.dir = self.td.name
        self.approver = keypair(d, "approver")
        self.signers = os.path.join(d, "signers")
        pathlib.Path(self.signers).write_text(
            'approver namespaces="mandate,mandate-export" %s\n'
            % pathlib.Path(self.approver + ".pub").read_text(encoding="utf-8").strip(),
            encoding="utf-8")
        self.pq_key = os.path.join(d, "pq.key")
        self.pq_public = hybrid.pq_keygen(self.pq_key)
        self.intent = intent_factory()
        proposal = core.propose(self.intent)
        grant_core = core.build_grant_core(proposal["commitment"], "approver", ttl_s=900,
                                           render_hash=proposal["render_hash"],
                                           agent="agent@example")
        self.grant = core.make_grant(grant_core, self.approver, pq_key_path=self.pq_key)

    def tearDown(self):
        self.td.cleanup()

    def test_the_grant_carries_both_signatures(self):
        self.assertIn("sig", self.grant)
        self.assertIn("sig_pq", self.grant)
        self.assertEqual(self.grant["sig_pq"]["alg"], "ml-dsa-65")
        self.assertEqual(self.grant["sig_pq"]["public_key"], self.pq_public)

    def test_hybrid_verifies_with_the_key(self):
        self.assertTrue(core.verify_grant(self.grant, self.signers,
                                          pq_public_keys=[self.pq_public]))

    def test_removing_the_pq_half_fails_even_though_ed25519_still_verifies(self):
        stripped = dict(self.grant)
        stripped.pop("sig_pq")
        # the classic half alone is fine for a classic verifier ...
        self.assertTrue(core.verify_grant(stripped, self.signers))
        # ... but a verifier that expects PQ must not be downgraded
        self.assertFalse(core.verify_grant(stripped, self.signers,
                                           pq_public_keys=[self.pq_public]))

    def test_a_pq_half_without_a_verifier_key_is_refused(self):
        self.assertFalse(core.verify_grant(self.grant, self.signers))

    def test_a_tampered_pq_signature_fails(self):
        broken = json.loads(json.dumps(self.grant))
        sig = broken["sig_pq"]["signature"]
        broken["sig_pq"]["signature"] = ("A" if sig[0] != "A" else "B") + sig[1:]
        self.assertFalse(core.verify_grant(broken, self.signers,
                                           pq_public_keys=[self.pq_public]))

    def test_an_untrusted_pq_key_fails(self):
        other = os.path.join(self.dir, "other.key")
        other_public = hybrid.pq_keygen(other)
        self.assertNotEqual(other_public, self.pq_public)
        self.assertFalse(core.verify_grant(self.grant, self.signers,
                                           pq_public_keys=[other_public]))

    def test_a_classic_grant_is_unchanged(self):
        proposal = core.propose(self.intent)
        grant_core = core.build_grant_core(proposal["commitment"], "approver", ttl_s=900,
                                           render_hash=proposal["render_hash"],
                                           agent="agent@example")
        classic = core.make_grant(grant_core, self.approver)
        self.assertNotIn("sig_pq", classic)
        self.assertTrue(core.verify_grant(classic, self.signers))
        self.assertFalse(core.verify_grant(classic, self.signers,
                                           pq_public_keys=[self.pq_public]))


@unittest.skipUnless(HAVE_PQ, "ML-DSA needs cryptography>=45 in this interpreter")
class HybridReceipt(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        d = self.dir = self.td.name
        self.approver = keypair(d, "approver")
        self.signers = os.path.join(d, "signers")
        pathlib.Path(self.signers).write_text(
            'approver namespaces="mandate,mandate-export" %s\n'
            % pathlib.Path(self.approver + ".pub").read_text(encoding="utf-8").strip(),
            encoding="utf-8")
        self.pq_key = os.path.join(d, "pq.key")
        self.pq_public = hybrid.pq_keygen(self.pq_key)
        self.ledger = os.path.join(d, "ledger.jsonl")
        self.intent = intent_factory("hybrid-receipt-1")
        proposal = core.propose(self.intent)
        grant_core = core.build_grant_core(proposal["commitment"], "approver", ttl_s=900,
                                           render_hash=proposal["render_hash"],
                                           agent="agent@example")
        self.grant = core.make_grant(grant_core, self.approver)
        self.receipt = core.redeem(self.intent, self.grant, self.signers, self.ledger,
                                   policy=core.load_policy(), sign_key=self.approver,
                                   signer="approver", pq_key=self.pq_key)

    def tearDown(self):
        self.td.cleanup()

    def test_the_receipt_carries_both_signatures(self):
        body = self.receipt["body"]
        self.assertTrue(body.get("signature"))
        self.assertIn("signature_pq", body)
        self.assertEqual(body["signature_pq"]["alg"], "ml-dsa-65")

    def test_the_receipt_verifies_with_the_key(self):
        self.assertTrue(core.verify_receipt_signature(
            self.receipt["body"], self.signers, pq_public_keys=[self.pq_public]))

    def test_stripping_the_pq_half_is_refused_when_keys_are_required(self):
        body = dict(self.receipt["body"])
        body.pop("signature_pq")
        self.assertFalse(core.verify_receipt_signature(
            body, self.signers, pq_public_keys=[self.pq_public]))

    def test_a_tampered_pq_half_fails(self):
        body = json.loads(json.dumps(self.receipt["body"]))
        sig = body["signature_pq"]["signature"]
        body["signature_pq"]["signature"] = ("A" if sig[0] != "A" else "B") + sig[1:]
        self.assertFalse(core.verify_receipt_signature(
            body, self.signers, pq_public_keys=[self.pq_public]))


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(HAVE_PQ, "ML-DSA needs cryptography>=45 in this interpreter")
class HybridBundle(unittest.TestCase):
    """The envelope itself: the thing an auditor receives and checks offline."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        d = self.dir = self.td.name
        self.approver = keypair(d, "approver")
        self.logkey = keypair(d, "logkey")
        self.signers = os.path.join(d, "signers")
        pathlib.Path(self.signers).write_text(
            'approver namespaces="mandate,mandate-export" %s\n'
            'log1 namespaces="mandate-log" %s\n'
            % (pathlib.Path(self.approver + ".pub").read_text(encoding="utf-8").strip(),
               pathlib.Path(self.logkey + ".pub").read_text(encoding="utf-8").strip()),
            encoding="utf-8")
        self.pq_key = os.path.join(d, "pq.key")
        self.pq_public = hybrid.pq_keygen(self.pq_key)
        self.ledger = os.path.join(d, "ledger.jsonl")
        self.intent = intent_factory("hybrid-bundle-1")
        proposal = core.propose(self.intent)
        grant_core = core.build_grant_core(proposal["commitment"], "approver", ttl_s=900,
                                           render_hash=proposal["render_hash"],
                                           agent="agent@example")
        self.grant = core.make_grant(grant_core, self.approver)
        self.receipt = core.redeem(self.intent, self.grant, self.signers, self.ledger,
                                   policy=core.load_policy(), sign_key=self.approver,
                                   signer="approver")
        from mandate import export
        from mandate import log as mlog
        leaves = mlog.leaves_from_ledger(self.ledger)
        payload = mlog.sth_payload("log1", mlog.log_id_from_key(self.logkey),
                                   len(leaves), mlog.root_hex(leaves))
        sth = mlog.sign_sth(payload, self.logkey)
        self.bundle = export.build_bundle(
            self.receipt, self.intent, self.grant, mlog.inclusion_proof(leaves, 0),
            key_path=self.approver, signer="approver", sth=sth,
            witness_state={"root_hash": payload.get("root_hash"),
                           "tree_size": payload.get("tree_size")},
            pq_key_path=self.pq_key)
        self.export = export

    def tearDown(self):
        self.td.cleanup()

    def test_the_envelope_carries_both_signatures(self):
        self.assertEqual(self.bundle["signature"]["pq"]["alg"], "ml-dsa-65")
        self.assertEqual(self.bundle["signature"]["pq"]["public_key"], self.pq_public)

    def test_hybrid_bundle_verifies_with_the_key(self):
        result = self.export.verify_bundle(self.bundle, self.signers,
                                           pq_public_keys=[self.pq_public])
        self.assertTrue(result["signature"])
        self.assertTrue(result["valid"])

    def test_removing_the_pq_half_is_a_downgrade_and_fails(self):
        import copy
        stripped = copy.deepcopy(self.bundle)
        stripped["signature"].pop("pq")
        self.assertTrue(self.export.verify_bundle(stripped, self.signers)["signature"])
        self.assertFalse(self.export.verify_bundle(
            stripped, self.signers, pq_public_keys=[self.pq_public])["signature"])

    def test_a_tampered_pq_half_fails(self):
        import copy
        broken = copy.deepcopy(self.bundle)
        sig = broken["signature"]["pq"]["signature"]
        broken["signature"]["pq"]["signature"] = ("A" if sig[0] != "A" else "B") + sig[1:]
        self.assertFalse(self.export.verify_bundle(
            broken, self.signers, pq_public_keys=[self.pq_public])["signature"])

    def test_a_classic_bundle_is_unchanged(self):
        classic = self.export.build_bundle(
            self.receipt, self.intent, self.grant, self.bundle.get("inclusion_proof"),
            key_path=self.approver, signer="approver", sth=self.bundle.get("sth"),
            witness_state=self.bundle.get("witness_state"))
        self.assertNotIn("pq", classic["signature"])
        self.assertTrue(self.export.verify_bundle(classic, self.signers)["signature"])
        self.assertFalse(self.export.verify_bundle(
            classic, self.signers, pq_public_keys=[self.pq_public])["signature"])
