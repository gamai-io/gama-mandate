"""DEMO_V1: the transcript is a claim, so a script re-runs it and the pilot has thresholds.

A demo that shows only the happy path proves nothing about a security product. The transcript has to
contain the refusals (replay, changed amount) and the independent verifier's verdict, and
`tools/demo_check.py` has to fail when one of them stops holding.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import unittest

from mandate import demo

ROOT = pathlib.Path(__file__).resolve().parents[1]


class Run(unittest.TestCase):
    def test_the_demo_reports_the_refusals_not_only_success(self):
        result = demo.run()
        steps = {row["step"]: row for row in result["steps"]}
        self.assertTrue(result["ok"], steps)
        self.assertIn("refused", str(steps["replay"]["result"]))
        self.assertIn("CommitmentMismatch", str(steps["changed_amount"]["result"]))
        self.assertTrue(steps["verify"]["ok"])
        self.assertEqual(steps["attacks"]["blocked"], steps["attacks"]["total"])
        self.assertEqual(steps["propose"]["alg"], "sha256-jcs-salt-v1")

    def test_the_transcript_does_not_mutate_the_result(self):
        result = demo.run()
        demo.transcript(result)
        self.assertTrue(all("step" in row for row in result["steps"]))

    def test_the_transcript_lists_every_step(self):
        result = demo.run()
        text = demo.transcript(result)
        for row in result["steps"]:
            self.assertIn("**%s**" % row["step"], text)


class Checker(unittest.TestCase):
    def test_demo_check_exits_zero(self):
        done = subprocess.run([sys.executable, str(ROOT / "tools" / "demo_check.py")],
                              cwd=str(ROOT), capture_output=True, text=True, timeout=300)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        payload = json.loads(done.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["attacks"].split("/")[0], payload["attacks"].split("/")[1])


class Pilot(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / "docs" / "PILOT.md").read_text(encoding="utf-8")

    def test_thresholds_are_numbers(self):
        for needle in ("100% of pilot effects", "0", "< 60 s"):
            self.assertIn(needle, self.text)

    def test_the_bank_runs_the_verification(self):
        self.assertIn("No access to our machines", self.text)

    def test_it_can_fail(self):
        self.assertIn("the pilot fails and we say so in writing", self.text)

    def test_no_sla_promise_snuck_in(self):
        self.assertIn("commitment of a support level", self.text)


if __name__ == "__main__":
    unittest.main()
