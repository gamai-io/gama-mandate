"""Negative cases for `spec/verify_hybrid.py`: a hybrid artifact needs *both* halves on every path.

The artifacts in `tests/fixtures/hybrid_negative/` came out of a real attack run (they were produced while
probing the verifier); each one used to be accepted or to crash. The tests assert the exit code and the
reason, not just `ok == False`, so a regression cannot silently pass for an unrelated cause.
"""
from __future__ import annotations

import contextlib
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures" / "hybrid_negative"
VEC = ROOT / "spec" / "vectors" / "hybrid"

sys.path.insert(0, str(ROOT / "spec"))
import verify_hybrid  # noqa: E402
import verify_offline  # noqa: E402


def run(*args: str) -> tuple[int, dict, str]:
    done = subprocess.run([sys.executable, str(ROOT / "spec" / "verify_hybrid.py"), *args],
                          capture_output=True, text=True, timeout=180)
    try:
        out = json.loads(done.stdout)
    except ValueError:
        out = {"raw": done.stdout[-400:], "stderr": done.stderr[-400:]}
    return done.returncode, out, done.stderr


def errors_of(out: dict) -> str:
    return " ".join(str(e) for e in out.get("errors") or [])


class HybridNegative(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def good_args(self) -> list[str]:
        return ["--grant", str(VEC / "grant.json"),
                "--intent", str(VEC / "intent.json"),
                "--signers", str(VEC / "allowed_signers"),
                "--receipt", str(VEC / "receipt.json"),
                "--pq-keys", str(VEC / "pq.pub"),
                "--bundle", str(VEC / "bundle.json")]

    def write(self, name: str, obj) -> str:
        path = self.tmp / name
        path.write_text(json.dumps(obj, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        return str(path)

    # 1 ------------------------------------------------------------------ forged receipt, PQ half only
    def test_a_receipt_with_only_the_pq_half_is_refused(self):
        receipt = json.loads((VEC / "receipt.json").read_text(encoding="utf-8"))
        receipt["body"]["signature"] = ""                       # the classic half is gone
        receipt["hash"] = verify_offline.sha256_hex(verify_offline.jcs(receipt["body"]))
        path = self.write("receipt-pq-only.json", receipt)
        code, out, _ = run("--grant", str(VEC / "grant.json"),
                           "--intent", str(VEC / "intent.json"),
                           "--signers", str(VEC / "allowed_signers"),
                           "--receipt", path, "--pq-keys", str(VEC / "pq.pub"))
        self.assertEqual(code, 1, out)
        self.assertFalse(out["ok"])
        self.assertIn("no classic half", errors_of(out))
        self.assertIn("receipt_signature", {c["check"] for c in out["checks"] if c["ok"] is False})

    def test_the_captured_forged_receipt_is_refused(self):
        # The original repro: a receipt whose body was rewritten and which carries only a PQ signature.
        # grant-longexpired has the same commitment/nonce as that receipt, so binding is not the reason it fails.
        code, out, _ = run("--grant", str(FIX / "grant-longexpired.json"),
                           "--signers", str(FIX / "allowed_signers"),
                           "--pq-keys", str(FIX / "pq.pub"),
                           "--receipt", str(FIX / "receipt-forged-gen.json"))
        self.assertEqual(code, 1, out)
        self.assertFalse(out["ok"])
        self.assertIn("receipt_signature", {c["check"] for c in out["checks"]
                                            if c["ok"] is False})

    # 2 ------------------------------------------------------------ bundle without the classic half
    def test_a_bundle_without_the_classic_half_is_refused(self):
        code, out, _ = run("--grant", str(VEC / "grant.json"),
                           "--intent", str(VEC / "intent.json"),
                           "--signers", str(VEC / "allowed_signers"),
                           "--pq-keys", str(VEC / "pq.pub"),
                           "--bundle", str(FIX / "bundle-noclassic.json"))
        self.assertEqual(code, 1, out)
        self.assertFalse(out["ok"])
        self.assertIn("classic half", errors_of(out))

    def test_a_bundle_with_a_bad_classic_signature_is_refused(self):
        code, out, _ = run("--grant", str(VEC / "grant.json"),
                           "--signers", str(VEC / "allowed_signers"),
                           "--pq-keys", str(VEC / "pq.pub"),
                           "--bundle", str(FIX / "bundle-badsig.json"))
        self.assertEqual(code, 1, out)
        self.assertFalse(out["ok"])

    # 3 ----------------------------------------------------------------------------- expired grant
    def test_an_expired_grant_is_refused_even_with_every_signature_valid(self):
        code, out, _ = run("--grant", str(FIX / "grant-longexpired.json"),
                           "--signers", str(FIX / "allowed_signers"),
                           "--pq-keys", str(FIX / "pq.pub"))
        self.assertEqual(code, 1, out)
        self.assertFalse(out["ok"])
        self.assertIn("expired", errors_of(out))
        not_after = {c["check"]: c for c in out["checks"]}.get("grant_scope_not_after")
        self.assertIsNotNone(not_after)
        self.assertFalse(not_after["ok"])

    # 4 -------------------------------------------------------------------- alg says ed25519, not ML-DSA
    def test_a_pq_half_that_claims_the_wrong_algorithm_is_refused(self):
        grant = json.loads((VEC / "grant.json").read_text(encoding="utf-8"))
        grant["sig_pq"]["alg"] = "ed25519"                      # decorative field; must be load-bearing
        path = self.write("grant-alg-ed25519.json", grant)
        code, out, _ = run("--grant", path, "--signers", str(VEC / "allowed_signers"),
                           "--pq-keys", str(VEC / "pq.pub"))
        self.assertEqual(code, 1, out)
        self.assertFalse(out["ok"])
        self.assertIn("PQ algorithm is 'ed25519'", errors_of(out))

    # 5 ------------------------------------------------------------------- duplicate key in the JSON
    def test_a_duplicate_key_is_rejected_without_a_traceback(self):
        code, out, stderr = run("--grant", str(FIX / "bundle-dupsig.json"),
                                "--signers", str(FIX / "allowed_signers"),
                                "--pq-keys", str(FIX / "pq.pub"))
        self.assertIn(code, (1, 2), out)
        self.assertNotIn("Traceback", stderr)
        self.assertIn("duplicate_key", errors_of(out))
        self.assertFalse(out.get("ok", False))

    # 6 --------------------------------------------------------------------------- null grant document
    def test_a_null_grant_fails_cleanly(self):
        code, out, stderr = run("--grant", str(FIX / "grant-null.json"),
                                "--signers", str(FIX / "allowed_signers"),
                                "--pq-keys", str(FIX / "pq.pub"))
        self.assertEqual(code, 1, out)
        self.assertNotIn("Traceback", stderr)
        self.assertEqual(out["errors"], ["grant: top-level JSON is not an object"])

    # 7 ---------------------------------------------------------------- PQ half present, no PQ keys
    def test_without_pq_keys_a_hybrid_artifact_is_undecidable(self):
        code, out, _ = run("--grant", str(VEC / "grant.json"),
                           "--signers", str(VEC / "allowed_signers"))
        self.assertEqual(code, 2, out)
        self.assertTrue(out["undecidable"])
        self.assertFalse(out["ok"])

    def test_without_the_mldsa_module_a_hybrid_artifact_is_undecidable(self):
        buffer = io.StringIO()
        with mock.patch.object(verify_hybrid, "_mldsa", return_value=None), \
                contextlib.redirect_stdout(buffer):
            code = verify_hybrid.main(["--grant", str(VEC / "grant.json"),
                                       "--signers", str(VEC / "allowed_signers"),
                                       "--pq-keys", str(VEC / "pq.pub")])
        self.assertEqual(code, 2)
        out = json.loads(buffer.getvalue())
        self.assertTrue(out["undecidable"])
        self.assertFalse(out["ok"])

    # 8 --------------------------------------------------------------------------- stolen/removed half
    def test_a_grant_without_its_pq_half_is_refused_when_keys_are_given(self):
        code, out, _ = run("--grant", str(FIX / "grant-classic.json"),
                           "--signers", str(FIX / "allowed_signers"),
                           "--pq-keys", str(FIX / "pq.pub"))
        self.assertEqual(code, 1, out)
        self.assertIn("classic-only", errors_of(out))

    # ------------------------------------------------------------------------- revocation is fail-closed
    def test_an_unreadable_revocation_list_is_an_error_not_a_pass(self):
        code, out, _ = run("--grant", str(VEC / "grant.json"),
                           "--signers", str(VEC / "allowed_signers"),
                           "--pq-keys", str(VEC / "pq.pub"),
                           "--revoked", str(self.tmp / "does-not-exist"))
        self.assertEqual(code, 1, out)
        self.assertFalse(out["ok"])
        self.assertIn("--revoked", errors_of(out))

    # ---------------------------------------------------------------- the well-formed artifact passes
    def test_the_well_formed_hybrid_artifact_verifies(self):
        code, out, _ = run(*self.good_args())
        self.assertEqual(code, 0, out)
        self.assertTrue(out["ok"])
        self.assertEqual(out["errors"], [])
        passed = {c["check"]: c["ok"] for c in out["checks"]}
        for required in ("grant_signature", "grant_signature_pq",
                         "receipt_signature", "receipt_signature_pq",
                         "bundle_signature", "bundle_signature_pq",
                         "grant_scope_not_after"):
            self.assertTrue(passed.get(required), required)
        # max_uses is reported, not invented: no counter exists in the artifact.
        self.assertIsNone(passed.get("grant_scope_max_uses"))


if __name__ == "__main__":
    unittest.main()
