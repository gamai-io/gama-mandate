"""BACKUP_V1: a backup is proven by restoring it, and the archive layout is not a surprise.

The measurement tool found a real defect: with `anchors_dir=None` every member was archived under
`anchors/`, because `path.startswith(anchors_dir or "")` is true for everything. A restore then looked
for `ledger.jsonl` at the root and did not find it. That case is now a test, because a backup whose
layout depends on an optional argument is a backup that fails at the worst moment.
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

from mandate import core, report

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import backup_measure  # noqa: E402


class Measure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = backup_measure.run(200)

    def test_restore_verifies_chain_and_bytes(self):
        self.assertTrue(self.res["restore_ok"], self.res)
        self.assertTrue(self.res["chain_verified_after_restore"])
        self.assertTrue(self.res["bytes_identical"])

    def test_the_numbers_are_present_and_positive(self):
        self.assertGreater(self.res["backup_seconds"], 0)
        self.assertGreater(self.res["restore_seconds"], 0)
        self.assertGreater(self.res["backup_entries_per_s"], 0)
        self.assertGreater(self.res["entries"], 200)

    def test_the_limits_are_stated(self):
        for needle in ("not encrypted", "not WORM", "never restored"):
            self.assertIn(needle, self.res["limits"])

    def test_render_has_the_table(self):
        text = backup_measure.render(self.res)
        self.assertIn("backup", text)
        self.assertIn("chain verified after restore", text)


class Layout(unittest.TestCase):
    def test_without_anchors_the_ledger_lands_at_the_root(self):
        with tempfile.TemporaryDirectory() as td:
            ledger = os.path.join(td, "ledger.jsonl")
            core.append_receipt(ledger, {"v": 1, "type": "control", "action": "init"})
            backup = report.backup(ledger, os.path.join(td, "b"), anchors_dir=None)
            restored = report.restore(backup["archive"], os.path.join(td, "r"))
            self.assertTrue(restored["ok"], restored)
            self.assertEqual(os.path.dirname(restored["ledger"]), os.path.join(td, "r"))

    def test_with_anchors_they_keep_their_folder(self):
        with tempfile.TemporaryDirectory() as td:
            ledger = os.path.join(td, "ledger.jsonl")
            core.append_receipt(ledger, {"v": 1, "type": "control", "action": "init"})
            anchors = os.path.join(td, "anchors")
            os.makedirs(anchors)
            pathlib.Path(anchors, "a.tsr").write_text("token", encoding="utf-8")
            backup = report.backup(ledger, os.path.join(td, "b"), anchors_dir=anchors)
            restored = report.restore(backup["archive"], os.path.join(td, "r"))
            self.assertTrue(restored["ok"], restored)
            self.assertTrue(os.path.exists(os.path.join(td, "r", "anchors", "a.tsr")))


class Cli(unittest.TestCase):
    def test_cli_writes_a_document(self):
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td) / "backup.md"
            done = subprocess.run([sys.executable, str(ROOT / "tools" / "backup_measure.py"),
                                   "--entries", "50", "--write", str(out), "--json"],
                                  cwd=str(ROOT), capture_output=True, text=True, timeout=300)
            self.assertEqual(done.returncode, 0, done.stderr)
            payload = json.loads(done.stdout)
            self.assertTrue(payload["restore_ok"])
            self.assertIn("Backup and restore", out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
