"""PREFLIGHT_V1: the tier must be explainable, and it must not decide alone.

This is a port of the only useful piece of `risk-calib` (the other five ports were the same regex in
another language). Two properties matter: every score traces to named hits, and the tier is advisory
unless a caller explicitly asks for a refusal — a keyword model that silently blocks is a worse control
than a policy that names the rule.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import unittest

from mandate import preflight

ROOT = pathlib.Path(__file__).resolve().parents[1]


class Tiers(unittest.TestCase):
    def test_benign_task_is_t0(self):
        out = preflight.classify("napravi ponudu za kupca")
        self.assertEqual(out["tier"], "T0")
        self.assertFalse(out["blocked"])
        self.assertEqual(out["domain"], "prodaja")

    def test_hard_destructive_is_blocked_with_the_matching_pattern(self):
        out = preflight.classify("rm -rf / --no-preserve-root")
        self.assertEqual(out["tier"], "blocked")
        self.assertTrue(out["blocked"])
        self.assertTrue(any("rm" in hit for hit in out["hits"]["t1"]))

    def test_delete_a_file_is_t2_not_blocked(self):
        out = preflight.classify("obrisi fajl iz foldera")
        self.assertEqual(out["tier"], "T2")
        self.assertFalse(out["blocked"])

    def test_finance_domain_raises_the_score(self):
        plain = preflight.classify("posalji poruku")
        money = preflight.classify("plati dobavljacu 500 EUR")
        self.assertGreaterEqual(money["risk"], plain["risk"])
        self.assertEqual(money["domain"], "nabavka")

    def test_transfer_in_finance_adds_weight(self):
        out = preflight.classify("transfer novca na racun")
        self.assertEqual(out["domain"], "finansije")
        self.assertGreaterEqual(out["risk"], 0.25)

    def test_the_note_says_advisory(self):
        self.assertIn("advisory", preflight.classify("x")["note"])

    def test_describe_names_the_hits(self):
        text = preflight.describe(preflight.classify("rm -rf /"))
        self.assertIn("blocked", text)
        self.assertIn("t1", text)


class Cli(unittest.TestCase):
    def test_json_output(self):
        done = subprocess.run([sys.executable, "-m", "mandate", "preflight", "--text",
                               "drop database prod"], cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        payload = json.loads(done.stdout)
        self.assertTrue(payload["blocked"])

    def test_exec_preflight_refuses_before_running(self):
        marker = ROOT / "tests" / ".preflight-should-not-exist"
        if marker.exists():
            marker.unlink()
        done = subprocess.run([sys.executable, "-m", "mandate", "exec", "--preflight", "--",
                               "rm", "-rf", "/"], cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(done.returncode, 3, done.stdout + done.stderr)
        self.assertIn("PreflightBlocked", done.stdout)


if __name__ == "__main__":
    unittest.main()
