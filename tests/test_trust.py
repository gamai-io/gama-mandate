"""TRUST_V1: a VEX that cannot say "all clear" by accident, and a VDP with real deadlines.

The VEX part matters most: an empty `vulnerabilities` array is the truthful output for a package with
no advisories and no dependencies, but it must not read as a guarantee. The document carries that
distinction as a property, and a `not_affected` statement without a justification is refused — the
exact sentence a vendor writes when it wants to close a ticket without analysis.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

from mandate import vex

ROOT = pathlib.Path(__file__).resolve().parents[1]


class Vex(unittest.TestCase):
    def test_an_empty_vex_says_what_empty_means(self):
        doc = vex.build()
        self.assertEqual(doc["bomFormat"], "CycloneDX")
        self.assertEqual(doc["vulnerabilities"], [])
        names = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
        self.assertIn("not_a_claim", names["mandate:not_a_claim"] + " not_a_claim")
        self.assertIn("not that the software has no defects", names["mandate:not_a_claim"])

    def test_the_component_carries_a_version(self):
        doc = vex.build()
        self.assertTrue(doc["metadata"]["component"]["version"])
        self.assertEqual(doc["metadata"]["component"]["name"], "gama-mandate")

    def test_a_statement_without_an_id_is_refused(self):
        with self.assertRaises(ValueError):
            vex.build([{"status": "not_affected"}])

    def test_an_unknown_state_is_refused(self):
        with self.assertRaises(ValueError):
            vex.build([{"id": "CVE-2026-1", "status": "probably_fine"}])

    def test_not_affected_without_justification_fails_the_check(self):
        doc = vex.build([{"id": "CVE-2026-1", "status": "not_affected"}])
        res = vex.check(doc)
        self.assertFalse(res["ok"])
        self.assertIn("not_affected without justification", " ".join(res["problems"]))

    def test_a_justified_statement_passes(self):
        doc = vex.build([{"id": "CVE-2026-1", "status": "not_affected",
                          "justification": "code_not_reachable",
                          "detail": "the vulnerable function is not imported"}])
        self.assertTrue(vex.check(doc)["ok"])


class Vdp(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / "docs" / "VULNERABILITY_DISCLOSURE.md").read_text(encoding="utf-8")

    def test_deadlines_are_stated(self):
        for needle in ("72 hours", "7 days", "30 days", "GitHub Security Advisories"):
            self.assertIn(needle, self.text)

    def test_safe_harbour_and_scope_exist(self):
        self.assertIn("Safe harbour", self.text)
        self.assertIn("Out of scope", self.text)
        self.assertIn("not a bug bounty", self.text)

    def test_no_fake_pgp_claim(self):
        self.assertIn("no published PGP key yet", self.text)


class Cli(unittest.TestCase):
    def test_empty_vex_to_a_file(self):
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td) / "vex.json"
            done = subprocess.run([sys.executable, "-m", "mandate", "vex", "--out", str(out)],
                                  cwd=str(ROOT), capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["vulnerabilities"], [])

    def test_check_mode_reports_an_unjustified_statement(self):
        done = subprocess.run([sys.executable, "-m", "mandate", "vex",
                               "--statement", "CVE-2026-1:not_affected", "--check"],
                              cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(done.returncode, 4)
        self.assertFalse(json.loads(done.stdout)["ok"])

    def test_a_malformed_statement_is_a_usage_error(self):
        done = subprocess.run([sys.executable, "-m", "mandate", "vex", "--statement", "oops"],
                              cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(done.returncode, 2)


if __name__ == "__main__":
    unittest.main()
