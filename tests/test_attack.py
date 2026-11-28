"""ATTACK_V1: the published table is the test, and its honesty is in `not_covered`.

A security table that only lists wins is marketing. These tests hold the parts a customer can
challenge: every attack that is claimed has to actually be refused *now*, every row has the release
that closed it, the "not covered" list is present and non-empty, and the helper that decides
"blocked" treats a function that returns normally as a miss — because that is exactly the bug an
attacker exploits in a test harness.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import unittest

from mandate import attack

ROOT = pathlib.Path(__file__).resolve().parents[1]


class Table(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = attack.run()

    def test_every_claimed_attack_is_blocked_now(self):
        self.assertTrue(self.result["ok"], self.result["missed"])
        self.assertEqual(self.result["blocked"], self.result["checks"])

    def test_ids_are_unique_and_dated(self):
        ids = [row["id"] for row in self.result["rows"]]
        self.assertEqual(len(ids), len(set(ids)))
        for row in self.result["rows"]:
            self.assertTrue(row["since"], row)

    def test_the_table_has_twelve_entries(self):
        self.assertEqual(self.result["checks"], 12)

    def test_refusals_are_specific_not_generic(self):
        by_id = {row["id"]: row for row in self.result["rows"]}
        self.assertIn("GrantReplayed", by_id["A1-replay"]["refusal"])
        self.assertIn("CommitmentMismatch", by_id["A2-amount-tamper"]["refusal"])
        self.assertIn("GrantExpired", by_id["A5-expired-grant"]["refusal"])
        self.assertIn("refusing", by_id["A12-argv-swap"]["refusal"])

    def test_not_covered_is_stated(self):
        self.assertGreaterEqual(len(self.result["not_covered"]), 3)
        joined = " ".join(self.result["not_covered"]).lower()
        self.assertIn("kernel", joined)
        self.assertIn("cgroup", joined)

    def test_render_shows_the_limits(self):
        text = attack.render(self.result)
        self.assertIn("Not covered", text)
        self.assertIn("A1-replay", text)


class Helper(unittest.TestCase):
    """A harness that counts a silently-allowed effect as blocked is worse than no harness."""

    def test_returning_normally_is_a_miss(self):
        blocked, detail = attack._refused(lambda: None)
        self.assertFalse(blocked)
        self.assertIn("effect happened", detail)

    def test_an_exception_is_a_block(self):
        def boom():
            raise ValueError("refused for the test")
        blocked, detail = attack._refused(boom)
        self.assertTrue(blocked)
        self.assertIn("ValueError", detail)


class Cli(unittest.TestCase):
    def test_text_mode_exits_zero_when_all_blocked(self):
        done = subprocess.run([sys.executable, "-m", "mandate", "attack", "--text"],
                              cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout[-400:])
        self.assertIn("12/12 blocked", done.stdout)

    def test_json_mode_is_machine_readable(self):
        done = subprocess.run([sys.executable, "-m", "mandate", "attack"], cwd=str(ROOT),
                              capture_output=True, text=True)
        payload = json.loads(done.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["format"], "mandate-attack/1")


if __name__ == "__main__":
    unittest.main()
