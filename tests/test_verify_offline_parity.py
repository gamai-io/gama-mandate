"""The two offline verifiers must give the same verdict on the same artifact.

`spec/verify_offline.py` and `spec/verify_offline.js` are the two independent implementations an auditor
can run. A divergence between them is a finding, so this file builds artifacts whose expected answer is
known and runs both programs against every one of them.

The cases pinned here are the ones the two implementations used to disagree on:

  * a grant signed over the exact canonical bytes (1.0.10+); the JS side used to check only
    `jcs + "\\n"` and returned 1 on a clean grant,
  * a hybrid receipt whose PQ half the dependency-free verifier cannot check (must be exit 2, not 0),
  * a hybrid artifact that lost its classic half (exit 1, never 0 or 2),
  * a grant outside its `scope.not_before` / `scope.not_after` window (exit 1).

Node is optional: without it the JS half is skipped with the reason stated, not silently passed.
"""
from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from mandate import core, sign

ROOT = pathlib.Path(__file__).resolve().parents[1]
PY = ROOT / "spec" / "verify_offline.py"
JS = ROOT / "spec" / "verify_offline.js"
NODE = shutil.which("node")

INTENT = {
    "v": 1,
    "actor": {"agent": "agent@example", "session": "s1"},
    "effect": {"kind": "payment.send", "target": "Supplier",
               "amount": {"value": 10.0, "currency": "BAM"},
               "params": {"ref": "inv-1"}},
    "requested_by": "approver",
    "nonce": "parity-1",
    "provenance": [{"type": "data_ref", "source": "erp:vendor:1"}],
}


def _keypair(directory: pathlib.Path, name: str) -> str:
    path = str(directory / name)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path],
                   check=True, capture_output=True)
    return path


class Fixtures:
    """Every artifact under test, written once per test class to a temporary directory."""

    def __init__(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.td.name)
        self.key = _keypair(self.dir, "approver")
        self.signers = self.dir / "allowed_signers"
        self.signers.write_text(
            'approver namespaces="mandate" %s\n'
            % pathlib.Path(self.key + ".pub").read_text(encoding="utf-8").strip(),
            encoding="utf-8")

        proposal = core.propose(INTENT)
        now = int(time.time())

        def grant(scope=None):
            grant_core = core.build_grant_core(
                proposal["commitment"], "approver", ttl_s=3600,
                render_hash=proposal["render_hash"], agent="agent@example")
            if scope is not None:
                grant_core["scope"] = scope
            return grant_core, core.make_grant(grant_core, self.key)

        def receipt(grant_core, pq=False, classic=True):
            body = core.build_receipt(INTENT, grant_core, proposal["commitment"],
                                      core.sha256(core.jcs(INTENT)))
            if classic:
                body["signature"] = "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"
            if pq:
                body["signature_pq"] = {"alg": "ml-dsa-65", "public_key": "AAAA",
                                        "signature": "AAAA"}
            return {"body": body, "hash": core.sha256(core.jcs(body))}

        self.cases = {}

        def emit(name, grant_obj, receipt_obj=None):
            case = self.dir / name
            case.mkdir()
            (case / "grant.json").write_text(json.dumps(grant_obj), encoding="utf-8")
            (case / "intent.json").write_text(json.dumps(INTENT), encoding="utf-8")
            (case / "allowed_signers").write_text(self.signers.read_text(encoding="utf-8"),
                                                  encoding="utf-8")
            if receipt_obj is not None:
                (case / "receipt.json").write_text(json.dumps(receipt_obj), encoding="utf-8")
            self.cases[name] = case

        core_classic, grant_classic = grant()
        self.good = grant_classic
        emit("classic", grant_classic, receipt(core_classic))

        forged = receipt(core_classic)
        forged["body"]["decision"] = "allowed"        # hash left stale on purpose
        emit("forged_receipt", grant_classic, forged)

        core_g, grant_g = grant()
        hybrid_grant = dict(grant_g)
        hybrid_grant["sig_pq"] = {"alg": "ml-dsa-65", "public_key": "AAAA",
                                  "signature": "AAAA"}
        # (iii) hybrid artifact, no ML-DSA in this verifier: "cannot decide", not "ok"
        emit("hybrid_grant", hybrid_grant, receipt(core_g))

        core_r, grant_r = grant()
        # (v) grant without a PQ half, receipt with one: must not read as a clean classic record
        emit("hybrid_receipt", grant_r, receipt(core_r, pq=True))

        core_m, grant_m = grant()
        # (vi) a hybrid receipt that lost its classic half: broken, and exit 1 says so
        emit("hybrid_missing_classic", grant_m, receipt(core_m, pq=True, classic=False))

        core_mg, grant_mg = grant()
        stripped_grant = dict(grant_mg)
        stripped_grant["sig_pq"] = {"alg": "ml-dsa-65", "public_key": "AAAA",
                                    "signature": "AAAA"}
        stripped_grant.pop("sig")
        emit("grant_missing_classic", stripped_grant, receipt(core_mg))

        core_e, grant_e = grant(scope={"max_uses": 1, "not_after": now - 7200})
        # (iv) the grant expired well before the receipt records execution
        emit("expired", grant_e, receipt(core_e))

        # the other end of the window: a grant exercised before it becomes valid
        core_n, grant_n = grant(scope={"max_uses": 1, "not_before": now + 7200,
                                       "not_after": now + 86400})
        emit("not_yet_valid", grant_n, receipt(core_n))

    def close(self):
        self.td.cleanup()


def _command(binary: pathlib.Path, case: pathlib.Path) -> list[str]:
    argv = [sys.executable, str(PY)] if binary.suffix == ".py" else [NODE, str(binary)]
    argv += ["--grant", str(case / "grant.json"),
             "--intent", str(case / "intent.json"),
             "--signers", str(case / "allowed_signers"),
             "--receipt", str(case / "receipt.json")]
    return argv


def _run(binary: pathlib.Path, case: pathlib.Path):
    done = subprocess.run(_command(binary, case), capture_output=True, text=True)
    try:
        payload = json.loads(done.stdout)
    except ValueError:
        payload = {"raw": done.stdout[-300:], "stderr": done.stderr[-300:]}
    return done.returncode, payload


class PythonVerdicts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fx = Fixtures()

    @classmethod
    def tearDownClass(cls):
        cls.fx.close()

    def verdict(self, name):
        return _run(PY, self.fx.cases[name])

    def test_1_a_classic_grant_and_receipt_verify(self):
        code, out = self.verdict("classic")
        self.assertEqual(code, 0, out)
        self.assertTrue(out["ok"])
        self.assertFalse(out["undecidable"])

    def test_2_a_forged_receipt_fails(self):
        code, out = self.verdict("forged_receipt")
        self.assertEqual(code, 1, out)
        self.assertFalse(out["ok"])

    def test_3_a_hybrid_grant_is_undecidable(self):
        code, out = self.verdict("hybrid_grant")
        self.assertEqual(code, 2, out)
        self.assertTrue(out["undecidable"])

    def test_4_a_hybrid_receipt_is_undecidable(self):
        code, out = self.verdict("hybrid_receipt")
        self.assertEqual(code, 2, out)
        self.assertTrue(out["undecidable"])

    def test_5_a_hybrid_artifact_without_its_classic_half_fails(self):
        for name in ("hybrid_missing_classic", "grant_missing_classic"):
            with self.subTest(name=name):
                code, out = self.verdict(name)
                self.assertEqual(code, 1, out)
                self.assertFalse(out["ok"])

    def test_6_an_expired_grant_fails(self):
        code, out = self.verdict("expired")
        self.assertEqual(code, 1, out)
        self.assertIn("expired", " ".join(out["errors"]), out)

    def test_6b_a_grant_exercised_before_its_window_fails(self):
        code, out = self.verdict("not_yet_valid")
        self.assertEqual(code, 1, out)
        self.assertIn("not valid before", " ".join(out["errors"]), out)

    def test_7_the_grant_is_signed_over_the_exact_bytes(self):
        # This is the convention the JS verifier used to miss: 1.0.10 signs jcs(core), not jcs(core)+"\n".
        payload = core.jcs(self.fx.good["grant"])
        self.assertTrue(sign.verify(payload, "approver", self.fx.good["sig"],
                                    str(self.fx.signers)))
        self.assertFalse(sign.verify(payload + "\n", "approver", self.fx.good["sig"],
                                     str(self.fx.signers)))


@unittest.skipUnless(NODE, "node is not installed: the JavaScript half of the parity check is skipped")
class VerdictParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fx = Fixtures()

    @classmethod
    def tearDownClass(cls):
        cls.fx.close()

    def both(self, name):
        return _run(PY, self.fx.cases[name]), _run(JS, self.fx.cases[name])

    def assertParity(self, name, expected):
        (py_code, py), (js_code, js) = self.both(name)
        self.assertEqual((py_code, js_code), (expected, expected),
                         "%s: python=%s node=%s\npy=%s\njs=%s"
                         % (name, py_code, js_code, py, js))
        self.assertEqual(bool(py.get("ok")), bool(js.get("ok")), "%s: ok differs" % name)
        self.assertEqual(bool(py.get("undecidable")), bool(js.get("undecidable")),
                         "%s: undecidable differs" % name)

    def test_1_classic_verifies_in_both(self):
        self.assertParity("classic", 0)

    def test_2_a_forged_receipt_fails_in_both(self):
        self.assertParity("forged_receipt", 1)

    def test_3_a_hybrid_grant_is_undecidable_in_both(self):
        self.assertParity("hybrid_grant", 2)

    def test_4_a_hybrid_receipt_is_undecidable_in_both(self):
        self.assertParity("hybrid_receipt", 2)

    def test_5_a_missing_classic_half_fails_in_both(self):
        self.assertParity("hybrid_missing_classic", 1)
        self.assertParity("grant_missing_classic", 1)

    def test_6_an_expired_grant_fails_in_both(self):
        self.assertParity("expired", 1)

    def test_6b_a_grant_exercised_before_its_window_fails_in_both(self):
        self.assertParity("not_yet_valid", 1)


if __name__ == "__main__":
    unittest.main()
