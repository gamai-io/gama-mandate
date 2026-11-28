"""COMPARE_V1: a diff is evidence; "we improved" is a claim.

Two things are checked. First, direction: `gap → partial` is an improvement, `have → partial` is a
regression and must make the command fail. Second, that a *policy* diff catches the dangerous edit —
a widened `max_auto` — because that is the change nobody would notice in review.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

from mandate import compare

ROOT = pathlib.Path(__file__).resolve().parents[1]


def controls(*rows) -> dict:
    return {"rows": [{"n": n, "control": c, "status": s, "artifact": a, "missing": m}
                     for n, c, s, a, m in rows]}


class Direction(unittest.TestCase):
    def test_improvement_and_regression_are_named(self):
        old = controls((1, "Inventory", "gap", "nothing", "build it"),
                       (2, "Approval", "have", "signed grant", ""))
        new = controls((1, "Inventory", "partial", "inventory command", "reconcile"),
                       (2, "Approval", "partial", "signed grant", "hardware key"))
        out = compare.diff_controls(old, new)
        by_n = {row["n"]: row for row in out["rows"]}
        self.assertEqual(by_n[1]["change"], "improved")
        self.assertEqual(by_n[2]["change"], "regressed")
        self.assertFalse(out["ok"])

    def test_artifact_edits_without_a_status_move_are_visible(self):
        old = controls((9, "Log", "partial", "chain", "HSM"))
        new = controls((9, "Log", "partial", "chain + worm-verify", "HSM"))
        out = compare.diff_controls(old, new)
        self.assertEqual(out["rows"][0]["change"], "edited")
        self.assertTrue(out["rows"][0]["artifact_changed"])

    def test_added_and_removed_rows(self):
        old = controls((1, "A", "have", "x", ""))
        new = controls((2, "B", "partial", "y", "z"))
        out = compare.diff_controls(old, new)
        changes = {row["n"]: row["change"] for row in out["rows"]}
        self.assertEqual(changes[1], "removed")
        self.assertEqual(changes[2], "added")

    def test_no_change_is_ok(self):
        same = controls((1, "A", "have", "x", ""))
        self.assertTrue(compare.diff_controls(same, same)["ok"])


class Policy(unittest.TestCase):
    def policy(self, max_auto: float, deny: bool = False) -> dict:
        return {"default": "deny", "effects": {"payment.send": {
            "risk": "high", "max_auto": max_auto, **({"deny": True} if deny else {})}}}

    def test_a_widened_limit_is_flagged(self):
        out = compare.diff_policy(self.policy(100), self.policy(5000))
        self.assertEqual(out["widened_limits"], ["payment.send"])
        self.assertFalse(out["ok"])
        self.assertIn("payment.send", compare.render(out))

    def test_a_tightened_limit_is_fine(self):
        self.assertTrue(compare.diff_policy(self.policy(5000), self.policy(100))["ok"])

    def test_a_new_deny_is_fine_and_visible(self):
        out = compare.diff_policy(self.policy(100), self.policy(100, deny=True))
        self.assertEqual(out["rows"][0]["change"], "edited")
        self.assertIn("deny", out["rows"][0]["fields"])

    def test_an_added_effect_is_visible(self):
        old = {"default": "deny", "effects": {}}
        new = {"default": "deny", "effects": {"read.lookup": {"risk": "low"}}}
        out = compare.diff_policy(old, new)
        self.assertEqual(out["rows"][0]["change"], "added")


class Git(unittest.TestCase):
    def test_a_tag_can_be_the_old_side(self):
        if not (ROOT / ".git").exists():
            self.skipTest("not a git checkout")
        done = subprocess.run(["git", "tag", "--list", "v1.0.1"], cwd=str(ROOT),
                              capture_output=True, text=True)
        if not done.stdout.strip():
            self.skipTest("v1.0.1 tag not present in this checkout")
        out = subprocess.run([sys.executable, "-m", "mandate", "compare", "--kind", "controls",
                              "--since", "v1.0.1"], cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout[-300:] + out.stderr[-300:])
        # since v1.0.1 the statuses have not moved (3 have / 9 partial); what changed is the
        # evidence behind them, which is exactly what "edited" reports
        self.assertIn("edited", out.stdout)
        self.assertIn("control", out.stdout)

    def test_a_missing_tag_is_an_error_not_an_empty_diff(self):
        done = subprocess.run([sys.executable, "-m", "mandate", "compare", "--since", "v0.0.0-nope"],
                              cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(done.returncode, 3)
        self.assertIn("CompareError", done.stdout)


class Files(unittest.TestCase):
    def test_two_files_can_be_compared(self):
        with tempfile.TemporaryDirectory() as td:
            old = pathlib.Path(td) / "old.json"
            new = pathlib.Path(td) / "new.json"
            old.write_text(json.dumps(controls((1, "A", "gap", "x", "y"))), encoding="utf-8")
            new.write_text(json.dumps(controls((1, "A", "have", "z", ""))), encoding="utf-8")
            done = subprocess.run([sys.executable, "-m", "mandate", "compare", "--old", str(old),
                                   "--new", str(new)], cwd=str(ROOT), capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("improved", done.stdout)


if __name__ == "__main__":
    unittest.main()
