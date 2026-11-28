"""IDP_V1: an approval bound to a corporate identity, verified before it is trusted.

Two distinct claims are tested. First, the token itself is genuine (RS256 and ES256 against a key we
generate in the test, plus a tampered payload that must fail). Second — the one the bank cares about —
the *strength* of the authentication travels inside the signed grant, so a policy can demand `silver`
or `phrh` and a weaker approval is refused with a named code, not a warning.
"""
from __future__ import annotations

import base64
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

from mandate import core, idp

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def token(claims: dict, key, alg: str = "RS256", corrupt: bool = False) -> str:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding
    header = {"alg": alg, "typ": "JWT", "kid": "idp-test"}
    first = _b64(json.dumps(header, separators=(",", ":")).encode())
    second = _b64(json.dumps(claims, separators=(",", ":")).encode())
    signing_input = (first + "." + second).encode()
    if alg == "RS256":
        sig = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    else:
        sig = key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    if corrupt:
        sig = sig[:-1] + bytes([sig[-1] ^ 0xFF])
    return first + "." + second + "." + _b64(sig)


CLAIMS = {"iss": "https://idp.bank.example", "sub": "renato",
          "acr": "urn:mace:incommon:iap:silver", "amr": ["pwd", "hwk"], "aud": "gamai-mandate"}


class Tokens(unittest.TestCase):
    def setUp(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        self.rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ec = ec.generate_private_key(ec.SECP256R1())
        self.rsa_pem = self.rsa.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        self.ec_pem = self.ec.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    def test_rs256_verifies_with_the_right_key(self):
        self.assertTrue(idp.verify(token(CLAIMS, self.rsa), self.rsa_pem))

    def test_es256_verifies_with_the_right_key(self):
        self.assertTrue(idp.verify(token(CLAIMS, self.ec, "ES256"), self.ec_pem))

    def test_a_changed_claim_breaks_the_signature(self):
        bad = json.loads(json.dumps(CLAIMS))
        bad["acr"] = "urn:mace:incommon:iap:gold"
        tampered = token(CLAIMS, self.rsa).split(".")
        tampered[1] = _b64(json.dumps(bad, separators=(",", ":")).encode())
        with self.assertRaises(Exception):
            idp.verify(".".join(tampered), self.rsa_pem)

    def test_an_unsigned_or_odd_alg_token_is_refused(self):
        head = _b64(json.dumps({"alg": "none"}).encode())
        body = _b64(json.dumps(CLAIMS).encode())
        with self.assertRaises(idp.MandateError):
            idp.verify(head + "." + body + ".", self.rsa_pem)

    def test_the_identity_block_carries_the_hash_and_the_strength(self):
        block = idp.identity(token(CLAIMS, self.rsa), self.rsa_pem)
        self.assertTrue(block["signature_verified"])
        self.assertEqual(block["acr"], CLAIMS["acr"])
        self.assertEqual(block["amr"], ["pwd", "hwk"])
        self.assertEqual(len(block["id_token_sha256"]), 64)
        self.assertEqual(idp.strength(block), 2)


class Requirements(unittest.TestCase):
    BLOCK = {"iss": "https://idp.bank.example", "sub": "renato", "acr": "phrh",
             "amr": ["hwk", "user"]}

    def test_no_requirement_passes_even_without_an_identity(self):
        self.assertTrue(idp.check({}, {})["ok"])

    def test_a_missing_identity_is_refused_when_required(self):
        out = idp.check({}, {"min_strength": 2})
        self.assertFalse(out["ok"])
        self.assertEqual(out["code"], "identity_missing")

    def test_the_issuer_must_match(self):
        out = idp.check(self.BLOCK, {"issuer": "https://evil.example"})
        self.assertEqual(out["code"], "identity_issuer")

    def test_an_explicit_acr_list_is_enforced(self):
        out = idp.check(self.BLOCK, {"acr": ["urn:mace:incommon:iap:silver"]})
        self.assertEqual(out["code"], "identity_acr")

    def test_strength_is_compared_not_guessed(self):
        weak = dict(self.BLOCK, acr="pwd")
        self.assertEqual(idp.check(weak, {"min_strength": 2})["code"], "identity_strength")
        self.assertTrue(idp.check(self.BLOCK, {"min_strength": 3})["ok"])

    def test_required_amr_must_all_be_present(self):
        out = idp.check(self.BLOCK, {"amr": ["hwk", "fido"]})
        self.assertEqual(out["code"], "identity_amr")
        self.assertIn("fido", out["detail"])


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = self.td.name
        self.key = os.path.join(self.dir, "k")
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", self.key],
                       check=True, capture_output=True)
        self.signers = os.path.join(self.dir, "signers")
        pathlib.Path(self.signers).write_text(
            'approver namespaces="mandate" %s\n'
            % pathlib.Path(self.key + ".pub").read_text().strip(), encoding="utf-8")
        self.ledger = os.path.join(self.dir, "ledger.jsonl")
        core.append_receipt(self.ledger, {"v": 1, "type": "control", "action": "init"})
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        self.idp_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.idp_pem = self.idp_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    def tearDown(self):
        self.td.cleanup()

    def _grant(self, with_identity: bool) -> dict:
        intent = {"v": 1, "actor": {"agent": "agent@x", "session": "s"},
                  "effect": {"kind": "payment.send", "target": "Vendor",
                             "amount": {"value": 100.0, "currency": "EUR"}},
                  "requested_by": "approver", "nonce": "n-1",
                  "provenance": [{"type": "data_ref", "source": "erp:vendor:1"}]}
        proposal = core.propose(intent, salted=True)
        identity = idp.identity(token(CLAIMS, self.idp_key), self.idp_pem) if with_identity else None
        grant_core = core.build_grant_core(
            proposal["commitment"], "approver", render_hash=proposal["render_hash"],
            agent="agent@x", commitment_alg=proposal["commitment_alg"],
            commitment_salt=proposal["commitment_salt"], approver_identity=identity)
        return intent, core.make_grant(grant_core, self.key)

    def test_a_silver_approval_passes_a_silver_requirement(self):
        intent, grant = self._grant(True)
        policy = core.load_policy()
        policy["require_idp"] = {"min_strength": 2, "issuer": "https://idp.bank.example"}
        receipt = core.redeem(intent, grant, self.signers, self.ledger, policy=policy)
        self.assertEqual(receipt["body"]["type"], "receipt")

    def test_a_gold_requirement_refuses_a_silver_approval(self):
        intent, grant = self._grant(True)
        policy = core.load_policy()
        policy["require_idp"] = {"min_strength": 3}
        with self.assertRaises(core.IdentityRequired) as ctx:
            core.redeem(intent, grant, self.signers, self.ledger, policy=policy)
        self.assertIn("identity_strength", str(ctx.exception))

    def test_a_policy_requirement_without_an_identity_refuses(self):
        intent, grant = self._grant(False)
        policy = core.load_policy()
        policy["require_idp"] = {"min_strength": 1}
        with self.assertRaises(core.IdentityRequired) as ctx:
            core.redeem(intent, grant, self.signers, self.ledger, policy=policy)
        self.assertIn("identity_missing", str(ctx.exception))

    def test_the_identity_is_inside_the_signed_core(self):
        intent, grant = self._grant(True)
        self.assertIn("approver_identity", grant["grant"])
        forged = json.loads(json.dumps(grant))
        forged["grant"]["approver_identity"]["acr"] = "phrh"     # upgrade after signing
        self.assertFalse(core.verify_grant(forged, self.signers))


class Cli(unittest.TestCase):
    def test_idp_inspect_and_requirement(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                            serialization.PublicFormat.SubjectPublicKeyInfo)
        with tempfile.TemporaryDirectory() as td:
            t = pathlib.Path(td) / "t.jwt"
            k = pathlib.Path(td) / "k.pem"
            t.write_text(token(CLAIMS, key), encoding="utf-8")
            k.write_bytes(pem)
            ok = subprocess.run([sys.executable, "-m", "mandate", "idp", "--token", str(t),
                                 "--key", str(k), "--require-acr",
                                 "urn:mace:incommon:iap:silver"],
                                cwd=str(ROOT), capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            payload = json.loads(ok.stdout)
            self.assertTrue(payload["identity"]["signature_verified"])
            bad = subprocess.run([sys.executable, "-m", "mandate", "idp", "--token", str(t),
                                  "--key", str(k), "--require-acr", "phrh"],
                                 cwd=str(ROOT), capture_output=True, text=True)
            self.assertEqual(bad.returncode, 4)


if __name__ == "__main__":
    unittest.main()
