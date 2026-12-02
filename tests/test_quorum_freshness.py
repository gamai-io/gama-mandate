"""Quorum proves a head existed; it does not prove the head is the newest one (2026-12-03).

Two valid notes pinned in 1970 satisfied `evaluate` because `pinned_at` was parsed and never compared.
The fix is an optional `min_pinned_at`; this test pins both halves: the default is unchanged, and the gate
rejects an old note while keeping fresh witnesses counted.
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

from mandate import log as mlog
from mandate import quorum, witness_note


def keypair(dirpath, name):
    path = os.path.join(dirpath, name)
    subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", path],
                   check=True, capture_output=True)
    return path


class QuorumFreshness(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        d = self.td.name
        self.keys = {n: keypair(d, n) for n in ("w1", "w2")}
        self.signers = os.path.join(d, "signers")
        pathlib.Path(self.signers).write_text("".join(
            '%s namespaces="mandate-witness" %s\n'
            % (n, pathlib.Path(self.keys[n] + ".pub").read_text(encoding="utf-8").strip())
            for n in ("w1", "w2")), encoding="utf-8")
        self.sth = {"sth": mlog.sth_payload("log1", "abc", 4, "9f" * 32)}

    def tearDown(self):
        self.td.cleanup()

    def notes(self, when):
        return [witness_note.make(self.sth, self.keys[n], n, pinned_at=when)
                for n in ("w1", "w2")]

    def test_old_notes_pass_without_the_gate(self):
        res = quorum.evaluate(self.notes(1000), self.sth, self.signers, 2)
        self.assertTrue(res["ok"])

    def test_old_notes_are_rejected_with_the_gate(self):
        res = quorum.evaluate(self.notes(1000), self.sth, self.signers, 2,
                              min_pinned_at=1_795_000_000_000)
        self.assertFalse(res["ok"])
        self.assertEqual(res["code"], "E_QUORUM")
        self.assertTrue(any(r.get("reason") == "stale note" for r in res["rejected"]))

    def test_fresh_notes_pass_with_the_gate(self):
        res = quorum.evaluate(self.notes(1_795_000_000_001), self.sth, self.signers, 2,
                              min_pinned_at=1_795_000_000_000)
        self.assertTrue(res["ok"])
        self.assertEqual(res["count"], 2)


if __name__ == "__main__":
    unittest.main()
