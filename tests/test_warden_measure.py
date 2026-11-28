"""WARDEN_MEASURE_V1: "the agent stopped" becomes a number and a proof.

Two failure modes are being ruled out. First, a freeze that reports `frozen 1` while the process keeps
writing — so the measurement counts lines written *after* the kernel says frozen, not during the halt.
Second, a "quiet" claim measured on a sleeping process, which is trivially quiet — so the child burns
CPU and writes to a file in a loop.

On a host without cgroup v2 (most CI runners) the command must say `no_cgroup_v2`, not fail silently
and not pretend to have measured.
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

from mandate import core, warden_measure

ROOT = pathlib.Path(__file__).resolve().parents[1]
UNAVAILABLE = ("no_cgroup_v2", "cgroup_attach_failed")


class Measurement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = warden_measure.measure(2, settle_ms=150)

    def test_either_it_measures_or_it_says_why(self):
        if self.result.get("code"):
            self.assertIn(self.result["code"], UNAVAILABLE)
            self.assertIn("message", self.result)
            return
        self.assertTrue(self.result["ok"], self.result.get("rows"))

    def test_the_frozen_state_is_proven_by_absence_of_progress(self):
        if self.result.get("code"):
            self.skipTest("cgroup v2 not available on this host")
        self.assertTrue(self.result["held_while_frozen"])
        self.assertTrue(self.result["no_progress_while_frozen"])
        for row in self.result["rows"]:
            self.assertEqual(row["progress_delta_lines"], 0, row)

    def test_cpu_is_quiet_in_the_frozen_window(self):
        if self.result.get("code"):
            self.skipTest("cgroup v2 not available on this host")
        self.assertTrue(self.result["cpu_quiet_while_frozen"])
        for row in self.result["rows"]:
            self.assertLessEqual(row["cpu_delta_usec"], 2000, row)

    def test_the_halt_time_is_reported(self):
        if self.result.get("code"):
            self.skipTest("cgroup v2 not available on this host")
        timing = self.result["time_to_halt_ms"]
        self.assertGreaterEqual(timing["min"], 0)
        self.assertGreaterEqual(timing["max"], timing["p50"])

    def test_the_scope_is_stated(self):
        if self.result.get("code"):
            self.skipTest("cgroup v2 not available on this host")
        self.assertIn("cgroup v2", self.result["scope"])
        self.assertIn("Not a VM pause", self.result["scope"])


class Evidence(unittest.TestCase):
    def test_a_measurement_can_be_chained(self):
        with tempfile.TemporaryDirectory() as td:
            ledger = os.path.join(td, "ledger.jsonl")
            core.append_receipt(ledger, {"v": 1, "type": "control", "action": "init"})
            entry = warden_measure.record({"iterations": 3,
                                           "time_to_halt_ms": {"p50": 1.2, "max": 2.0},
                                           "held_while_frozen": True,
                                           "cpu_quiet_while_frozen": True,
                                           "no_progress_while_frozen": True,
                                           "ok": True, "scope": "cgroup v2"}, ledger)
            self.assertEqual(len(entry["entry"]), 64)
            bodies = [e["body"] for e in core.read_ledger(ledger)]
            self.assertEqual(bodies[-1]["action"], "warden_measure")
            self.assertTrue(core.verify_chain(ledger, anchor=False))


class Cli(unittest.TestCase):
    def test_text_mode_renders_or_explains(self):
        done = subprocess.run([sys.executable, "-m", "mandate", "warden-measure",
                               "--iterations", "1", "--text"], cwd=str(ROOT),
                              capture_output=True, text=True, timeout=120)
        self.assertIn(done.returncode, (0, 4), done.stderr)
        self.assertTrue(done.stdout.strip())


if __name__ == "__main__":
    unittest.main()
