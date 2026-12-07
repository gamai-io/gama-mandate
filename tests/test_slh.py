# -*- coding: utf-8 -*-
"""The third family: SLH-DSA (FIPS 205) in a receipt, and what happens when it is missing.

A receipt that says `ed25519+ml-dsa-65+slh-dsa-128s` must not verify when the hash-based half is absent,
tampered, or signed by another key. That sentence is the point of adding a third family, so it is a test.
"""
import base64
import json
import os
import pathlib
import subprocess
import tempfile
import unittest

from mandate import hybrid, slh
from mandate import witness_note as wn

STH = {"sth": {"log_name": "log1", "log_id": "id-1", "tree_size": 3, "root_hash": "ab" * 32}}


@unittest.skipUnless(slh.available(), "liboqs without SLH-DSA on this host: %s" % slh.why_unavailable())
class ThirdFamily(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = self.td.name
        self.ed = os.path.join(self.dir, "witness")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.ed], check=True)
        self.pq = os.path.join(self.dir, "pq.key")
        self.pq_pub = hybrid.pq_keygen(self.pq)
        self.slh = os.path.join(self.dir, "slh.key")
        self.slh_pub = slh.keygen(self.slh)
        self.signers = os.path.join(self.dir, "signers")
        pathlib.Path(self.signers).write_text(
            'witness1 namespaces="mandate-witness" %s\n'
            % pathlib.Path(self.ed + ".pub").read_text().strip(), encoding="utf-8")

    def tearDown(self):
        self.td.cleanup()

    def full_note(self):
        return wn.make(STH, self.ed, "witness1", pinned_at=1,
                       pq_key_path=self.pq, slh_key_path=self.slh)

    def test_three_families_verify_when_all_three_are_allowed(self):
        note = self.full_note()
        self.assertEqual(note["hybrid"]["alg"], hybrid.ALG_FULL)
        result = hybrid.verify_note(note["text"], note["hybrid"], self.signers,
                                    [self.pq_pub], slh_keys=[self.slh_pub])
        self.assertTrue(result["valid"])
        self.assertTrue(result["slh_dsa"])

    def test_without_the_slh_public_key_the_note_is_not_valid(self):
        note = self.full_note()
        result = hybrid.verify_note(note["text"], note["hybrid"], self.signers,
                                    [self.pq_pub], slh_keys=[])
        self.assertFalse(result["valid"])
        self.assertFalse(result["slh_dsa"])

    def test_a_tampered_slh_signature_breaks_the_note(self):
        note = self.full_note()
        broken = note["hybrid"]["slh-dsa-128s"]["signature"]
        note["hybrid"]["slh-dsa-128s"]["signature"] = broken[:-8] + "AAAAAAAA"
        result = hybrid.verify_note(note["text"], note["hybrid"], self.signers,
                                    [self.pq_pub], slh_keys=[self.slh_pub])
        self.assertFalse(result["valid"])

    def test_two_family_notes_still_verify(self):
        note = wn.make(STH, self.ed, "witness1", pinned_at=1, pq_key_path=self.pq)
        self.assertEqual(note["hybrid"]["alg"], hybrid.ALG)
        self.assertTrue(hybrid.verify_note(note["text"], note["hybrid"], self.signers,
                                           [self.pq_pub])["valid"])

    def test_sizes_match_fips_205(self):
        signature = slh.sign(self.slh, "msg")
        self.assertEqual(len(base64.b64decode(signature["signature"])), 7856)   # SLH-DSA-128s
        self.assertEqual(len(base64.b64decode(self.slh_pub)), 32)
        self.assertTrue(slh.verify(self.slh_pub, signature["signature"], "msg"))
        self.assertFalse(slh.verify(self.slh_pub, signature["signature"], "other"))

    def test_the_key_file_is_0600_and_names_its_algorithm(self):
        self.assertEqual(pathlib.Path(self.slh).stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(pathlib.Path(self.slh).read_text())["alg"], "slh-dsa-128s")


if __name__ == "__main__":
    unittest.main()
