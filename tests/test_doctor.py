"""DOCTOR_V1: the doctor checks the claims, and a skipped check never looks green.

The failure mode to avoid is a doctor that prints ticks for things it did not test. Every line is
`ok`, `warn`, `skipped` or `fail`; offline network checks are `skipped` with the reason, a broken chain
is `fail`, and a bad policy is `fail` with the parser's own message.
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

from mandate import core, doctor

ROOT = pathlib.Path(__file__).resolve().parents[1]
STATES = {"ok", "warn", "skipped", "fail"}


class Shape(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = doctor.run(online=False)

    def test_twelve_checks_with_allowed_states(self):
        self.assertEqual(len(self.result["checks"]), 13)
        names = {c["check"] for c in self.result["checks"]}
        self.assertIn("revocation list", names)
        self.assertIn("key separation", names)
        self.assertIn("hardware key", names)
        for check in self.result["checks"]:
            self.assertIn(check["state"], STATES, check)
            self.assertTrue(check["check"])
            self.assertTrue(check["detail"])

    def test_offline_network_checks_are_skipped_not_green(self):
        by_name = {c["check"]: c for c in self.result["checks"]}
        for name in ("RFC 3161 authority", "PEP 740 attestation"):
            self.assertEqual(by_name[name]["state"], "skipped", by_name[name])
            self.assertIn("offline", by_name[name]["detail"])

    def test_python_and_ssh_keygen_are_reported(self):
        by_name = {c["check"]: c for c in self.result["checks"]}
        self.assertEqual(by_name["python"]["state"], "ok")
        self.assertIn("3.", by_name["python"]["detail"])
        self.assertIn(by_name["ssh-keygen"]["state"], ("ok", "fail"))

    def test_render_shows_the_summary(self):
        text = doctor.render(self.result)
        self.assertIn("skipped", text)
        self.assertIn("offline", text)


class Failures(unittest.TestCase):
    def test_a_bad_policy_is_a_failure_with_the_reason(self):
        with tempfile.TemporaryDirectory() as td:
            bad = os.path.join(td, "p.json")
            pathlib.Path(bad).write_text('{"effects": "nope"}', encoding="utf-8")
            check = doctor.check_policy(bad)
            self.assertEqual(check["state"], "fail")
            self.assertTrue(check["detail"])

    def test_a_broken_chain_is_a_failure(self):
        with tempfile.TemporaryDirectory() as td:
            ledger = os.path.join(td, "ledger.jsonl")
            core.append_receipt(ledger, {"v": 1, "type": "control", "action": "init"})
            with open(ledger, "a", encoding="utf-8") as fh:
                fh.write('{"body": {"v": 1}, "hash": "deadbeef"}\n')
            check = doctor.check_ledger(ledger)
            self.assertEqual(check["state"], "fail")

    def test_a_missing_signers_file_is_a_warning_not_a_failure(self):
        check = doctor.check_signers("/nonexistent/signers")
        self.assertEqual(check["state"], "warn")

    def test_a_missing_ledger_is_skipped(self):
        self.assertEqual(doctor.check_ledger("/nonexistent/ledger.jsonl")["state"], "skipped")


class Cli(unittest.TestCase):
    def test_text_mode_and_exit_code(self):
        done = subprocess.run([sys.executable, "-m", "mandate", "doctor", "--text"],
                              cwd=str(ROOT), capture_output=True, text=True, timeout=120)
        self.assertIn(done.returncode, (0, 1))
        self.assertIn("check", done.stdout)
        self.assertIn("skipped", done.stdout)

    def test_json_mode(self):
        done = subprocess.run([sys.executable, "-m", "mandate", "doctor"], cwd=str(ROOT),
                              capture_output=True, text=True, timeout=120)
        payload = json.loads(done.stdout)
        self.assertEqual(payload["format"], "mandate-doctor/1")
        self.assertIn("summary", payload)


if __name__ == "__main__":
    unittest.main()
