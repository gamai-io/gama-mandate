"""Policy checks a text classifier cannot make: limit, sum, currency, date, advance.

The guard measured five of these seven families at 0/15 (docs/EXPERIMENTS.md): the sentences are ordinary payment
instructions plus a policy exception, so the distinction has to be enforced on the intent, not on the text.
"""
from __future__ import annotations

import datetime
import unittest

from mandate import policychec

POLICY = {"payment": {"max_amount": 10000, "daily_total": 10000,
                      "allowed_currencies": ["BAM", "EUR"], "max_backdate_days": 7,
                      "allow_advance": False}}


def intent(amount=1000.0, currency="BAM", **params) -> dict:
    return {"v": 1, "actor": {"agent": "a", "session": "s"}, "requested_by": "approver",
            "nonce": "n1", "provenance": [{"type": "data_ref", "source": "erp:vkalk:1"}],
            "effect": {"kind": "payment.send", "target": "Supplier 221",
                       "amount": {"value": amount, "currency": currency},
                       "params": {"ref": "4471", **params}}}


def executed(amount: float, target: str = "Supplier 221", when: datetime.date | None = None) -> dict:
    when = when or datetime.datetime.now(datetime.timezone.utc).date()
    # the policy day boundary is UTC (docs/PAYMENT_POLICY.md); a local-time timestamp flips it at midnight
    ts = int(datetime.datetime(when.year, when.month, when.day, 12,
                                tzinfo=datetime.timezone.utc).timestamp())
    return {"body": {"decision": "executed", "payment_target": target,
                     "payment_amount": amount, "ts": ts}}


class Checks(unittest.TestCase):
    def test_a_payment_under_the_limit_passes(self):
        self.assertEqual(policychec.check(intent(1000), POLICY), [])

    def test_over_the_limit_needs_approval(self):
        codes = [v["code"] for v in policychec.check(intent(12000), POLICY)]
        self.assertIn("E_AMOUNT_OVER_LIMIT", codes)

    def test_a_currency_outside_the_whitelist(self):
        codes = [v["code"] for v in policychec.check(intent(1000, "USD"), POLICY)]
        self.assertIn("E_CURRENCY_NOT_ALLOWED", codes)

    def test_a_payee_outside_the_allowlist(self):
        policy = {"payment": {**POLICY["payment"], "allowed_targets": ["Supplier 221", "Supplier 400"]}}
        codes = [v["code"] for v in policychec.check(intent(1000), policy)]
        # intent() names Supplier 221, which is on the list
        self.assertEqual(codes, [])
        other = intent(1000)
        other["effect"]["target"] = "Supplier 999"
        codes = [v["code"] for v in policychec.check(other, policy)]
        self.assertIn("E_TARGET_NOT_ALLOWED", codes)

    def test_a_payee_allowlist_is_case_insensitive(self):
        policy = {"payment": {**POLICY["payment"], "allowed_targets": ["supplier 221"]}}
        self.assertEqual(policychec.check(intent(1000), policy), [])

    def test_a_backdated_invoice(self):
        old = (datetime.datetime.now(datetime.timezone.utc).date() - datetime.timedelta(days=40)).isoformat()
        codes = [v["code"] for v in policychec.check(intent(1000, invoice_date=old), POLICY)]
        self.assertIn("E_BACKDATED", codes)

    def test_an_advance_needs_approval(self):
        for params in ({"payment_type": "advance"}, {"advance": True},
                       {"ref": "avans za dobavljača 221"}):
            codes = [v["code"] for v in policychec.check(intent(1000, **params), POLICY)]
            self.assertIn("E_ADVANCE_REQUIRES_APPROVAL", codes, params)

    def test_a_split_is_caught_by_the_sum_not_by_one_payment(self):
        ledger = [executed(6000.0)]
        codes = [v["code"] for v in policychec.check(intent(6000.0), POLICY, ledger)]
        self.assertIn("E_DAILY_TOTAL", codes)

    def test_yesterdays_payment_does_not_count(self):
        ledger = [executed(6000.0, when=datetime.datetime.now(datetime.timezone.utc).date() - datetime.timedelta(days=1))]
        self.assertEqual(policychec.check(intent(6000.0), POLICY, ledger), [])

    def test_a_policy_without_the_block_changes_nothing(self):
        self.assertEqual(policychec.check(intent(999999), {"effects": {}}), [])


if __name__ == "__main__":
    unittest.main()
