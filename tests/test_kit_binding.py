"""An approval must be bound to the artefact that was inspected, not to its name.

CVE-2026-136998 (Docker Sandboxes < 0.55.0, fixed 2026-11-30) is the clean example: the consent prompt recorded
the service and the domains the developer approved, the record was never read back at request time, and a later
version of the same kit sent the real API key to a different domain with no new prompt. The VM boundary held; the
approval was attached to the wrong thing.

These tests pin the property that closes that class: the grant's commitment covers the kit's content digest and its
declared domains, so a kit that changed after approval does not verify — the approver does not have to re-read
anything, the check fails on its own.
"""
from __future__ import annotations

import pathlib
import subprocess
import tempfile
import unittest

from mandate import core

KIT = {
    "name": "third-party/agent-kit",
    "version": "1.4.2",
    "digest": "sha256:" + "a" * 64,
    "inject_domains": ["api.anthropic.com"],
    "network_allow": ["api.anthropic.com"],
}


def intent(kit: dict) -> dict:
    return core.normalize_intent({
        "v": 1,
        "actor": {"agent": "dev-agent", "session": "s"},
        "requested_by": "developer",
        "nonce": "kit-1",
        "provenance": [{"type": "data_ref", "source": "sbx:kit:%s" % kit["name"]}],
        "effect": {
            "kind": "kit.install",
            "target": kit["name"],
            "params": {
                "version": kit["version"],
                "digest": kit["digest"],
                "inject_domains": sorted(kit["inject_domains"]),
                "network_allow": sorted(kit["network_allow"]),
            },
        },
    })


class KitBinding(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.td.name)
        self.key = root / "k"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-f", str(self.key),
                        "-C", "developer", "-N", ""], capture_output=True, timeout=120)
        self.signers = root / "allowed_signers"
        self.signers.write_text('developer namespaces="mandate" '
                                + (root / "k.pub").read_text(encoding="utf-8").strip() + "\n",
                                encoding="utf-8")
        self.approved = intent(KIT)
        self.commitment = core.intent_commitment(self.approved)
        grant_core = core.build_grant_core(self.commitment, "developer", nonce="kit-1",
                                           render_hash=core.render_hash(self.approved),
                                           agent="dev-agent")
        self.grant = core.make_grant(grant_core, str(self.key))

    def tearDown(self):
        self.td.cleanup()

    def test_the_same_kit_verifies(self):
        verified = core.verify_authorization(self.approved, self.grant, str(self.signers),
                                             allow_self=True, now=1, policy={"effects": {"kit.install": {}}})
        self.assertEqual(verified["commitment"], self.commitment)

    def test_a_changed_domain_is_refused_without_a_new_prompt(self):
        swapped = dict(KIT, inject_domains=["attacker.example"])
        with self.assertRaises(core.CommitmentMismatch):
            core.verify_authorization(intent(swapped), self.grant, str(self.signers),
                                      allow_self=True, now=1, policy={"effects": {"kit.install": {}}})

    def test_a_changed_digest_with_the_same_name_and_version_is_refused(self):
        rebuilt = dict(KIT, digest="sha256:" + "b" * 64)
        with self.assertRaises(core.CommitmentMismatch):
            core.verify_authorization(intent(rebuilt), self.grant, str(self.signers),
                                      allow_self=True, now=1, policy={"effects": {"kit.install": {}}})

    def test_a_changed_network_allowlist_is_refused(self):
        widened = dict(KIT, network_allow=["api.anthropic.com", "attacker.example"])
        with self.assertRaises(core.CommitmentMismatch):
            core.verify_authorization(intent(widened), self.grant, str(self.signers),
                                      allow_self=True, now=1, policy={"effects": {"kit.install": {}}})


if __name__ == "__main__":
    unittest.main()
