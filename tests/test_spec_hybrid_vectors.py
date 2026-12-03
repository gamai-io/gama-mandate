"""The spec's hybrid vectors must produce exactly the verdicts the README promises.

Without this, the format document and the two independent verifiers can drift apart - which is the failure
mode the vectors exist to prevent. Every assertion here is a documented expectation, not a convenience.
"""
from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
VEC = ROOT / "spec" / "vectors" / "hybrid"


def run(script: str, *args: str) -> tuple[int, dict]:
    done = subprocess.run([sys.executable, str(ROOT / "spec" / script), *args],
                          capture_output=True, text=True, timeout=180)
    try:
        return done.returncode, json.loads(done.stdout)
    except ValueError:
        return done.returncode, {"raw": done.stdout[-400:], "stderr": done.stderr[-400:]}


@unittest.skipUnless((VEC / "pq.pub").exists(), "hybrid vectors not generated")
class HybridVectors(unittest.TestCase):
    def bundle_args(self):
        return ["--grant", str(VEC / "grant.json"),
                "--intent", str(VEC / "intent.json"),
                "--signers", str(VEC / "allowed_signers"),
                "--receipt", str(VEC / "receipt.json"),
                "--pq-keys", str(VEC / "pq.pub"),
                "--bundle", str(VEC / "bundle.json")]

    def test_the_well_formed_vectors_verify(self):
        code, out = run("verify_hybrid.py", *self.bundle_args())
        self.assertEqual(code, 0, out)
        self.assertTrue(out["ok"])
        self.assertEqual(out["errors"], [])

    def test_a_stripped_pq_half_is_refused(self):
        code, out = run("verify_hybrid.py",
                        "--grant", str(VEC / "grant-stripped.json"),
                        "--signers", str(VEC / "allowed_signers"),
                        "--pq-keys", str(VEC / "pq.pub"))
        self.assertEqual(code, 1, out)
        self.assertFalse(out["ok"])
        self.assertIn("classic-only", " ".join(out["errors"]))

    def test_a_tampered_pq_half_is_refused(self):
        code, out = run("verify_hybrid.py",
                        "--grant", str(VEC / "grant-pq-tampered.json"),
                        "--signers", str(VEC / "allowed_signers"),
                        "--pq-keys", str(VEC / "pq.pub"))
        self.assertEqual(code, 1, out)
        self.assertFalse(out["ok"])
        self.assertIn("invalid", " ".join(out["errors"]))  # the error names the failed signature

    def test_without_keys_the_answer_is_undecidable_not_ok(self):
        code, out = run("verify_hybrid.py",
                        "--grant", str(VEC / "grant.json"),
                        "--signers", str(VEC / "allowed_signers"))
        self.assertEqual(code, 2, out)
        self.assertFalse(out["ok"])
        self.assertTrue(out.get("undecidable"))

    def test_the_dependency_free_verifier_refuses_to_judge_a_hybrid_artifact(self):
        code, out = run("verify_offline.py",
                        "--grant", str(VEC / "grant.json"),
                        "--signers", str(VEC / "allowed_signers"))
        self.assertEqual(code, 2, out)
        self.assertFalse(out["ok"])
        self.assertTrue(out.get("undecidable"))

    def test_the_dependency_free_verifier_still_accepts_the_classic_vectors(self):
        code, out = run("verify_offline.py",
                        "--grant", str(ROOT / "spec" / "vectors" / "grant.json"),
                        "--intent", str(ROOT / "spec" / "vectors" / "intent.json"),
                        "--signers", str(ROOT / "spec" / "vectors" / "allowed_signers"),
                        "--receipt", str(ROOT / "spec" / "vectors" / "receipt.json"))
        self.assertEqual(code, 0, out)
        self.assertTrue(out["ok"])


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class HybridVectorsJs(unittest.TestCase):
    def test_the_js_verifier_also_refuses_to_judge_a_hybrid_artifact(self):
        done = subprocess.run(
            ["node", str(ROOT / "spec" / "verify_offline.js"),
             "--grant", str(VEC / "grant.json"),
             "--signers", str(VEC / "allowed_signers")],
            capture_output=True, text=True, timeout=180)
        self.assertEqual(done.returncode, 2, done.stdout[-300:] + done.stderr[-300:])
        self.assertIn('"undecidable": true', done.stdout.replace(" ", " "))

    def test_the_js_verifier_accepts_the_classic_vectors(self):
        done = subprocess.run(
            ["node", str(ROOT / "spec" / "verify_offline.js"),
             "--grant", str(ROOT / "spec" / "vectors" / "grant.json"),
             "--intent", str(ROOT / "spec" / "vectors" / "intent.json"),
             "--signers", str(ROOT / "spec" / "vectors" / "allowed_signers"),
             "--receipt", str(ROOT / "spec" / "vectors" / "receipt.json")],
            capture_output=True, text=True, timeout=180)
        self.assertEqual(done.returncode, 0, done.stdout[-300:] + done.stderr[-300:])


if __name__ == "__main__":
    unittest.main()
