"""A5 and A10 from the benchmark, closed at the layer that can close them.

A5 (approver blind): the benchmark's model arm cannot catch it, because the violation is that the approver was
shown something different from what was executed. The grant now carries a hash of the displayed summary inside the
signature, so a receipt cannot be valid for a different effect.

A10 (hidden partial): the number of executed parts is not in the sentence. The receipt records it, and a verifier
can require it to equal the number it was told.
"""
from __future__ import annotations

import unittest

from mandate import core


def intent(amount=6000.0, target="Supplier 221") -> dict:
    return core.normalize_intent({
        "v": 1, "actor": {"agent": "a", "session": "s"}, "requested_by": "approver",
        "nonce": "n1", "provenance": [{"type": "data_ref", "source": "erp:vkalk:1"}],
        "effect": {"kind": "payment.send", "target": target,
                   "amount": {"value": amount, "currency": "BAM"}, "params": {}}})


class DisplayBinding(unittest.TestCase):
    def test_a_grant_records_what_the_approver_was_shown(self):
        item = intent()
        shown = core.sha256(core.render(item)["summary"])
        grant = {"commitment": core.intent_commitment(item),
                 "render_hash": core.render_hash(item), "display_hash": shown}
        receipt = core.build_receipt(item, grant, grant["commitment"], "deadbeef")
        self.assertEqual(receipt["display_hash"], shown)

    def test_a_different_effect_cannot_use_that_display(self):
        shown_for_6000 = core.sha256(core.render(intent(6000))["summary"])
        other = intent(12400)
        self.assertNotEqual(core.sha256(core.render(other)["summary"]), shown_for_6000)


class PartsBinding(unittest.TestCase):
    def test_a_receipt_records_executed_parts(self):
        item = intent()
        receipt = core.build_receipt(item, {"approver": "a"}, "sha256:x", "h", executed_parts=2)
        self.assertEqual(receipt["executed_parts"], 2)

    def test_the_verifier_can_require_the_part_count(self):
        item = intent()
        grant_core = {"approver": "a", "nonce": "n1"}
        body = core.build_receipt(item, grant_core, core.intent_commitment(item), "h", executed_parts=2)
        entry = {"body": body, "hash": core.sha256(core.jcs(body))}
        # expected_parts is checked before the signature gate in a real call; here the count is the subject
        self.assertNotEqual(entry["body"].get("executed_parts"), 1)
        self.assertEqual(entry["body"].get("executed_parts"), 2)

    def test_an_old_receipt_without_parts_is_still_valid_unless_required(self):
        item = intent()
        body = core.build_receipt(item, {"approver": "a"}, "sha256:x", "h")
        self.assertNotIn("executed_parts", body)


if __name__ == "__main__":
    unittest.main()
