"""ANSWERS_V1: the questionnaire answered from data, with the gaps on the same page.

A generated answer set is only useful if it cannot flatter: every control row must carry what is still
missing, the external gaps must be present, and the offline run must say "not checked" rather than
pretend the supply chain was verified.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

from mandate import answers

ROOT = pathlib.Path(__file__).resolve().parents[1]


class Build(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = answers.build(online=False)

    def test_twelve_controls_each_with_what_is_missing(self):
        detail = self.res["controls"]["detail"]
        self.assertEqual(len(detail), 12)
        for row in detail:
            self.assertTrue(row["artifact"], row)
            self.assertTrue(row["missing"], row)

    def test_the_counts_match_the_matrix(self):
        self.assertEqual(self.res["controls"]["have"] + self.res["controls"]["partial"]
                         + self.res["controls"]["gap"], 12)

    def test_offline_says_not_checked(self):
        self.assertFalse(self.res["supply_chain"]["checked"])
        self.assertIn("offline", self.res["supply_chain"]["note"].lower())
        self.assertIn("--online", self.res["supply_chain"]["note"])

    def test_external_gaps_are_present(self):
        items = " ".join(gap["item"] for gap in self.res["external_gaps"])
        for needle in ("SOC 2", "ISO/IEC 27001", "penetration", "HSM", "SLA"):
            self.assertIn(needle, items)

    def test_not_claimed_is_carried(self):
        joined = " ".join(self.res["not_claimed"])
        self.assertIn("tamper-proof", joined)

    def test_verification_commands_are_real(self):
        joined = " ".join(self.res["verification"])
        self.assertIn("mandate controls", joined)
        self.assertIn("worm-verify", joined)
        self.assertIn("attack", joined)

    def test_online_uses_the_matrix(self):
        original = answers.provenance if hasattr(answers, "provenance") else None
        import mandate.provenance as prov
        saved = prov.all_packages
        prov.all_packages = lambda timeout=15: {"rows": [{"project": "gama-mandate", "version": "1",
                                                          "code": "ok", "attested": 2, "files": 2}],
                                                "fully_attested": 1, "packages": 1,
                                                "note": "test"}
        try:
            res = answers.build(online=True)
        finally:
            prov.all_packages = saved
        self.assertTrue(res["supply_chain"]["checked"])
        self.assertEqual(res["supply_chain"]["fully_attested"], 1)
        self.assertIsNone(original)

    def test_markdown_has_the_sections(self):
        text = answers.render_markdown(self.res)
        for heading in ("## Product", "## Controls", "## Supply chain", "## Subprocessors",
                        "## Contract clauses", "## How to verify", "## Not claimed",
                        "## Open items"):
            self.assertIn(heading, text)


class Cli(unittest.TestCase):
    def test_json_and_markdown_to_files(self):
        with tempfile.TemporaryDirectory() as td:
            md = pathlib.Path(td) / "q.md"
            js = pathlib.Path(td) / "q.json"
            done = subprocess.run([sys.executable, "-m", "mandate", "answers", "--out", str(md)],
                                  cwd=str(ROOT), capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("Supplier questionnaire", md.read_text(encoding="utf-8"))
            done = subprocess.run([sys.executable, "-m", "mandate", "answers", "--format", "json",
                                   "--out", str(js)], cwd=str(ROOT), capture_output=True,
                                  text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            payload = json.loads(js.read_text(encoding="utf-8"))
            self.assertEqual(payload["format"], "mandate-answers/1")


if __name__ == "__main__":
    unittest.main()
