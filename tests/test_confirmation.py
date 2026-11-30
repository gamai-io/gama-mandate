"""A11: the second channel. A compromised approval screen cannot move the code to another amount.

These tests pin the three properties that make the confirmation worth anything: the code is a function of the
commitment, a grant that required one cannot be redeemed without it, and a confirmation cannot be re-attached to a
different commitment.
"""
from __future__ import annotations

import unittest

from mandate import confirm, core


def intent(amount=6000.0) -> dict:
    return core.normalize_intent({
        "v": 1, "actor": {"agent": "a", "session": "s"}, "requested_by": "approver", "nonce": "n1",
        "provenance": [{"type": "data_ref", "source": "erp:vkalk:1"}],
        "effect": {"kind": "payment.send", "target": "Supplier 221",
                   "amount": {"value": amount, "currency": "BAM"}, "params": {}}})


class Code(unittest.TestCase):
    def test_the_code_is_deterministic_and_six_digits(self):
        item = intent()
        commitment = core.intent_commitment(item)
        first = confirm.code(commitment)
        self.assertEqual(first, confirm.code(commitment))
        self.assertEqual(len(first), 6)
        self.assertTrue(first.isdigit())

    def test_a_different_commitment_gives_a_different_code(self):
        a = confirm.code(core.intent_commitment(intent(6000)))
        b = confirm.code(core.intent_commitment(intent(12400)))
        self.assertNotEqual(a, b)

    def test_a_confirmation_does_not_fit_another_commitment(self):
        confirmation = confirm.build(core.intent_commitment(intent(6000)), "approver")
        other = core.intent_commitment(intent(12400))
        self.assertTrue(confirm.matches(confirmation, core.intent_commitment(intent(6000))))
        self.assertFalse(confirm.matches(confirmation, other))

    def test_a_tampered_code_is_refused(self):
        commitment = core.intent_commitment(intent())
        confirmation = confirm.build(commitment, "approver")
        confirmation["code"] = "000000" if confirmation["code"] != "000000" else "111111"
        self.assertFalse(confirm.matches(confirmation, commitment))


class GrantCarriesIt(unittest.TestCase):
    def test_the_grant_core_stores_the_confirmation_inside_the_signed_body(self):
        commitment = core.intent_commitment(intent())
        confirmation = confirm.build(commitment, "approver")
        grant = core.build_grant_core(commitment, "approver", render_hash="x",
                                      confirmation=confirmation)
        self.assertEqual(grant["confirmation"]["code"], confirm.code(commitment))

    def test_a_policy_that_requires_it_refuses_a_grant_without_one(self):
        policy = {"effects": {"payment.send": {"risk": "high", "max_auto": 0,
                                               "require_data_ref": ["target", "amount"],
                                               "require_confirmation": True}}}
        item = intent()
        grant = {"grant": core.build_grant_core(core.intent_commitment(item), "approver",
                                                nonce="n1", render_hash=core.render_hash(item)),
                 "sig": "x"}
        with self.assertRaises(core.GrantInvalid) as caught:
            core.verify_authorization(item, grant, "/nonexistent/signers", policy=policy,
                                      allow_self=True, now=1)
        self.assertIn("confirmation", str(caught.exception).lower())


if __name__ == "__main__":
    unittest.main()


class CliFlow(unittest.TestCase):
    """The command a broker actually runs: grant with a channel, then check the code a human typed back."""

    def run_cli(self, *args: str) -> tuple[int, str]:
        import json
        import pathlib
        import subprocess
        import sys
        import tempfile
        done = subprocess.run([sys.executable, "-m", "mandate", *args], capture_output=True, text=True,
                              cwd=str(pathlib.Path(__file__).resolve().parents[1]), timeout=300)
        return done.returncode, done.stdout

    def test_a_wrong_code_exits_four_and_the_right_one_does_not(self):
        import json
        import pathlib
        import subprocess
        import sys
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(__file__).resolve().parents[1]
            work = pathlib.Path(tmp)
            subprocess.run([sys.executable, "-m", "mandate", "init", "--dir", "."], cwd=work,
                           capture_output=True, timeout=300)
            key = work / "k"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-f", str(key), "-C", "mandate", "-N", ""],
                           capture_output=True, timeout=120)
            signers = work / "trust" / "allowed_signers"
            signers.write_text(signers.read_text(encoding="utf-8") + 'approver namespaces="mandate" '
                               + (work / "k.pub").read_text(encoding="utf-8").strip() + "\n", encoding="utf-8")
            subprocess.run([sys.executable, "-m", "mandate", "propose", "--intent", "examples/intent.json",
                            "--out", "p.json"], cwd=work, capture_output=True, timeout=300)
            grant = subprocess.run([sys.executable, "-m", "mandate", "grant", "--proposal", "p.json",
                                    "--approver", "approver", "--key", "k", "--out", "g.json",
                                    "--confirmation-channel", "sms"],
                                   cwd=work, capture_output=True, text=True, timeout=300)
            self.assertEqual(grant.returncode, 0, grant.stdout + grant.stderr)
            code = json.loads((work / "g.json").read_text(encoding="utf-8"))["grant"]["confirmation"]["code"]
            wrong = "000000" if code != "000000" else "111111"
            bad = subprocess.run([sys.executable, "-m", "mandate", "confirm", "--grant", "g.json",
                                  "--code", wrong], cwd=work, capture_output=True, text=True, timeout=120)
            good = subprocess.run([sys.executable, "-m", "mandate", "confirm", "--grant", "g.json",
                                   "--code", code], cwd=work, capture_output=True, text=True, timeout=120)
            self.assertEqual(bad.returncode, 4, bad.stdout)
            self.assertEqual(good.returncode, 0, good.stdout)
