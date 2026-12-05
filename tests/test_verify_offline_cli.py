"""The offline verifier must accept what was signed and reject every mutation.

`mandate verify <file> --pubkey ...` is the command a customer runs on a machine that
has never talked to us. These tests build a real grant and a real receipt with the CLI,
then check that the five ways of lying about them all fail with a reason a human can
read, and that a correctly re-serialised document still passes (JCS is order-blind).
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")


def _pem(raw: bytes) -> str:
    body = base64.b64encode(ED25519_SPKI + raw).decode()
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return ("-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines)
            + "\n-----END PUBLIC KEY-----\n")


def _ssh_sign(path: pathlib.Path, key: pathlib.Path, payload: bytes) -> str:
    path.write_bytes(payload)
    subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", "mandate",
                    str(path)], check=True, capture_output=True)
    return pathlib.Path(str(path) + ".sig").read_text(encoding="utf-8")


class OfflineVerify(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        base = pathlib.Path(cls._tmp.name)
        cls.key = base / "key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-f", str(cls.key),
                        "-N", "", "-C", "offline"], check=True)
        cls.pub_line = pathlib.Path(str(cls.key) + ".pub").read_text(encoding="utf-8").strip()
        cls.raw = base64.b64decode(cls.pub_line.split()[1])[-32:]

        env = dict(os.environ, PYTHONPATH=str(ROOT))
        cls.env = env
        cls.base = base

        def cli(*args: str, **kw) -> subprocess.CompletedProcess:
            return subprocess.run([sys.executable, "-m", "mandate", *args],
                                  cwd=str(base), env=env, capture_output=True,
                                  text=True, **kw)

        cli("init", "--dir", ".")
        with open(base / "trust" / "allowed_signers", "a", encoding="utf-8") as fh:
            fh.write('approver namespaces="mandate" %s\n' % cls.pub_line)
        cli("propose", "--intent", str(ROOT / "examples" / "intent.json"),
            "--out", "proposal.json")
        cli("grant", "--proposal", "proposal.json", "--approver", "approver",
            "--key", "./key", "--audience", "local-broker", "--out", "grant.json")
        cls.grant = json.loads((base / "grant.json").read_text())
        proc = cli("redeem", "--intent", str(ROOT / "examples" / "intent.json"),
                   "--grant", "grant.json", "--ledger", "ledger.jsonl",
                   "--audience", "local-broker", "--key", "./key")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        cls.receipt = json.loads(proc.stdout)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    # ---------------------------------------------------------------- helpers
    def run_verify(self, document, *args: str, stdin: str | None = None):
        if stdin is None:
            path = self.base / "doc.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            target = str(path)
            payload = None
        else:
            target = "-"
            payload = stdin
        proc = subprocess.run(
            [sys.executable, "-m", "mandate", "verify", target,
             "--pubkey", self.pub_line, *args],
            cwd=str(self.base), env=self.env, capture_output=True, text=True,
            input=payload)
        try:
            out = json.loads(proc.stdout)
        except ValueError:
            out = {"valid": None, "errors": [proc.stdout + proc.stderr], "checked": 0}
        return proc.returncode, out

    def assert_invalid(self, document, needle: str, *args: str,
                       expect_code: int = 1) -> dict:
        code, out = self.run_verify(document, *args)
        self.assertEqual(code, expect_code, out)
        self.assertIs(out.get("valid"), False, out)
        self.assertTrue(out.get("errors"), out)
        joined = " ".join(out["errors"]).lower()
        self.assertIn(needle, joined, out["errors"])
        return out

    # ---------------------------------------------------------------- positive
    def test_the_real_receipt_and_grant_verify(self) -> None:
        code, out = self.run_verify(self.receipt)
        self.assertEqual((code, out["valid"], out["checked"]), (0, True, 1), out)
        self.assertEqual(out["kid"], "approver", out)
        code, out = self.run_verify(self.grant)
        self.assertEqual((code, out["valid"]), (0, True), out)

    def test_the_same_key_as_hex_base64_and_pem(self) -> None:
        for encoded in (self.raw.hex(), base64.b64encode(self.raw).decode(),
                        _pem(self.raw)):
            path = self.base / "doc.json"
            path.write_text(json.dumps(self.receipt), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-m", "mandate", "verify", str(path),
                 "--pubkey", encoded],
                cwd=str(self.base), env=self.env, capture_output=True, text=True)
            out = json.loads(proc.stdout)
            self.assertEqual(proc.returncode, 0, out)

    def test_a_keyring_with_several_keys_works_and_names_the_kid(self) -> None:
        other = b"\x01" * 32
        ring = self.base / "keyring"
        ring.write_text("other %s\nfinance %s\n" % (other.hex(), self.raw.hex()),
                        encoding="utf-8")
        path = self.base / "doc.json"
        path.write_text(json.dumps(self.receipt), encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, "-m", "mandate", "verify", str(path),
             "--keyring", str(ring)],
            cwd=str(self.base), env=self.env, capture_output=True, text=True)
        out = json.loads(proc.stdout)
        self.assertEqual(proc.returncode, 0, out)
        self.assertEqual(out["kid"], "finance", out)

    def test_stdin_is_accepted(self) -> None:
        code, out = self.run_verify(None, stdin=json.dumps(self.receipt))
        self.assertEqual((code, out["valid"]), (0, True), out)

    def test_object_key_order_does_not_change_the_canonical_form(self) -> None:
        reordered = {"body": dict(reversed(list(self.receipt["body"].items()))),
                     "hash": self.receipt["hash"]}
        code, out = self.run_verify(reordered)
        self.assertEqual((code, out["valid"]), (0, True), out)

    # ------------------------------------------------------- five mutations
    def test_a_one_byte_change_fails(self) -> None:
        changed = copy.deepcopy(self.receipt)
        changed["body"]["result_hash"] = "0" * len(changed["body"]["result_hash"])
        out = self.assert_invalid(changed, "canonical hash mismatch")
        self.assertTrue(any("signature" in e.lower() for e in out["errors"]), out)

    def test_a_wrong_public_key_fails(self) -> None:
        path = self.base / "doc.json"
        path.write_text(json.dumps(self.receipt), encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, "-m", "mandate", "verify", str(path),
             "--pubkey", (b"\x02" * 32).hex()],
            cwd=str(self.base), env=self.env, capture_output=True, text=True)
        out = json.loads(proc.stdout)
        self.assertEqual(proc.returncode, 1, out)
        self.assertIs(out["valid"], False, out)
        self.assertTrue(any("signature" in e.lower() for e in out["errors"]), out)

    def test_a_broken_parent_hash_chain_fails(self) -> None:
        payloads = [{"n": 1}, {"n": 2}]
        from mandate.jcs import canonicalize
        first_hash = hashlib.sha256(
            canonicalize(payloads[0]).encode()).hexdigest()
        docs = []
        for index, payload in enumerate(payloads):
            sig = _ssh_sign(self.base / ("p%d.bin" % index), self.key,
                            canonicalize(payload).encode())
            doc = {"payload": payload, "signature": sig}
            if index:
                doc["parent_hash"] = first_hash
            docs.append(doc)
        code, out = self.run_verify(docs)
        self.assertEqual((code, out["valid"], out["checked"]), (0, True, 2), out)

        docs[1]["parent_hash"] = "f" * 64
        self.assert_invalid(docs, "chain broken")

    def test_reordered_array_breaks_the_canonical_bytes(self) -> None:
        payload = {"items": [1, 2, 3], "label": "same signature"}
        from mandate.jcs import canonicalize
        sig = _ssh_sign(self.base / "order.bin", self.key,
                        canonicalize(payload).encode())
        code, out = self.run_verify({"payload": payload, "signature": sig})
        self.assertEqual((code, out["valid"]), (0, True), out)

        payload["items"] = [2, 1, 3]          # same signature, different JCS bytes
        self.assert_invalid({"payload": payload, "signature": sig},
                            "does not verify")

    def test_empty_or_broken_json_is_an_input_error(self) -> None:
        code, out = self.run_verify(None, stdin="")
        self.assertEqual((code, out["valid"]), (2, False), out)
        self.assertIn("empty", " ".join(out["errors"]).lower())

        code, out = self.run_verify(None, stdin='{"body": ')
        self.assertEqual((code, out["valid"]), (2, False), out)
        self.assertIn("invalid json", " ".join(out["errors"]).lower())


if __name__ == "__main__":
    unittest.main()
