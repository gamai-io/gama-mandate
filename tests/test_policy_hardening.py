"""Inputs that used to bypass a payment rule, each one from a reproduction.

The pattern is the same every time: a value the check cannot read was treated as "nothing to check" — a string
amount became 0.00, an unparseable date skipped the backdate rule, a string limit disabled the limit. A policy
check that fails open on bad input is worse than no check, because the receipt still says the rule ran.
"""
from __future__ import annotations

import datetime
import unittest

from mandate import policychec

TODAY = datetime.date(2026, 11, 30)


def intent(amount=500.0, currency="EUR", target="Supplier 221", **params) -> dict:
    return {"v": 1, "actor": {"agent": "a", "session": "s"}, "requested_by": "approver",
            "nonce": "n1", "provenance": [{"type": "data_ref", "source": "erp:vkalk:1"}],
            "effect": {"kind": "payment.send", "target": target,
                       "amount": {"value": amount, "currency": currency},
                       "params": dict(params)}}


def codes(violations) -> set[str]:
    return {v["code"] for v in violations}


class Amounts(unittest.TestCase):
    def test_a_localised_amount_is_read_not_treated_as_zero(self):
        self.assertEqual(policychec.number("1.234,56"), 1234.56)
        self.assertEqual(policychec.number("1234,56"), 1234.56)
        self.assertEqual(policychec.number("1,234.56"), 1234.56)
        self.assertEqual(policychec.number("12345"), 12345.0)

    def test_an_unreadable_amount_is_a_violation(self):
        row = intent(amount="not money")
        self.assertIn("E_AMOUNT_INVALID", codes(
            policychec.check(row, {"payment": {"max_amount": 10000}})))

    def test_a_negative_amount_is_a_violation(self):
        self.assertIn("E_AMOUNT_NEGATIVE", codes(
            policychec.check(intent(-50000), {"payment": {"max_amount": 10000}})))

    def test_booleans_are_not_money(self):
        self.assertIn("E_AMOUNT_INVALID", codes(
            policychec.check(intent(True), {"payment": {"max_amount": 10000}})))


class PolicyValues(unittest.TestCase):
    def test_a_limit_written_as_a_string_still_limits(self):
        self.assertIn("E_AMOUNT_OVER_LIMIT", codes(
            policychec.check(intent(50000), {"payment": {"max_amount": "10000"}})))

    def test_a_limit_that_is_not_a_number_is_reported(self):
        self.assertIn("E_POLICY_INVALID", codes(
            policychec.check(intent(1), {"payment": {"max_amount": "ten thousand"}})))

    def test_a_boolean_limit_is_reported(self):
        self.assertIn("E_POLICY_INVALID", codes(
            policychec.check(intent(1), {"payment": {"daily_total": True}})))


class Dates(unittest.TestCase):
    def test_european_date_format_is_read(self):
        found = codes(policychec.check(intent(invoice_date="01.01.2020"),
                                       {"payment": {"max_backdate_days": 7}}, today=TODAY))
        self.assertIn("E_BACKDATED", found)

    def test_an_unparseable_date_is_a_violation(self):
        self.assertIn("E_DATE_INVALID", codes(
            policychec.check(intent(invoice_date="last quarter"), {"payment": {"max_backdate_days": 7}},
                             today=TODAY)))

    def test_a_future_invoice_is_flagged(self):
        self.assertIn("E_BACKDATED", codes(
            policychec.check(intent(invoice_date="2099-01-01"), {"payment": {"max_backdate_days": 7}},
                             today=TODAY)))

    def test_the_boundary_is_inclusive(self):
        seven = (TODAY - datetime.timedelta(days=7)).isoformat()
        self.assertEqual(policychec.check(intent(invoice_date=seven),
                                          {"payment": {"max_backdate_days": 7}}, today=TODAY), [])


class Advances(unittest.TestCase):
    def test_an_advance_nested_in_params_is_found(self):
        row = intent(payment={"payment_type": "advance"})
        self.assertIn("E_ADVANCE_REQUIRES_APPROVAL", codes(
            policychec.check(row, {"payment": {"allow_advance": False}})))

    def test_the_word_predujam_counts(self):
        self.assertIn("E_ADVANCE_REQUIRES_APPROVAL", codes(
            policychec.check(intent(ref="predujam za dobavljača"), {"payment": {"allow_advance": False}})))

    def test_list_shaped_params_do_not_crash(self):
        row = intent()
        row["effect"]["params"] = ["advance"]
        self.assertIsInstance(policychec.check(row, {"payment": {"allow_advance": False}}), list)


class Ledger(unittest.TestCase):
    def row(self, amount=6000.0, ts=None, target="Supplier 221", **extra) -> dict:
        body = {"decision": "executed", "payment_target": target,
                "ts": ts if ts is not None else int(datetime.datetime(2026, 11, 30, 12,
                                                                     tzinfo=datetime.timezone.utc).timestamp()),
                "payment_amount": amount}
        body.update(extra)
        return {"body": body}

    def test_an_executed_row_without_an_amount_is_a_violation(self):
        row = self.row()
        del row["body"]["payment_amount"]
        self.assertIn("E_LEDGER_ROW_INVALID", codes(
            policychec.check(intent(1000), {"payment": {"daily_total": 15000}}, [row])))

    def test_an_executed_row_with_an_unreadable_amount_is_a_violation(self):
        self.assertIn("E_LEDGER_ROW_INVALID", codes(
            policychec.check(intent(1000), {"payment": {"daily_total": 15000}},
                             [self.row(amount="abc")])))

    def test_a_spelling_variant_of_the_supplier_still_counts(self):
        # `today` is pinned: the row is 2026-11-30 and the check defaults to the UTC date, so this test
        # failed at midnight UTC on 2026-12-01 — a time bomb, not a policy change.
        self.assertIn("E_DAILY_TOTAL", codes(
            policychec.check(intent(6000), {"payment": {"daily_total": 10000}},
                             [self.row(6000, target=" supplier 221 ")], today=TODAY)))

    def test_the_day_is_utc_not_local(self):
        late = int(datetime.datetime(2026, 11, 29, 23, 30, tzinfo=datetime.timezone.utc).timestamp())
        self.assertEqual(policychec.check(intent(1000), {"payment": {"daily_total": 10000}},
                                          [self.row(9000, ts=late)], today=TODAY), [])


class Kinds(unittest.TestCase):
    def test_a_payment_transfer_is_covered_too(self):
        row = intent(50000)
        row["effect"]["kind"] = "payment.transfer"
        self.assertIn("E_AMOUNT_OVER_LIMIT", codes(policychec.check(row, {"payment": {"max_amount": 10000}})))

    def test_a_non_payment_effect_is_untouched(self):
        row = intent(50000)
        row["effect"]["kind"] = "message.send"
        self.assertEqual(policychec.check(row, {"payment": {"max_amount": 10000}}), [])


if __name__ == "__main__":
    unittest.main()


class Duplicates(unittest.TestCase):
    def test_the_same_obligation_paid_twice_is_caught_by_identity(self):
        row = intent()
        row["effect"]["params"] = {"obligation_id": "inv-4471"}
        ledger = [{"body": {"decision": "executed", "payment_target": "Supplier 221",
                            "payment_amount": 500, "obligation_id": "inv-4471", "ts": 1796000000}}]
        codes = {v["code"] for v in policychec.check(row, {"payment": {"max_amount": 10000}}, ledger)}
        self.assertIn("E_DUPLICATE_OBLIGATION", codes)

    def test_a_different_obligation_is_not_a_duplicate(self):
        row = intent()
        row["effect"]["params"] = {"obligation_id": "inv-5120"}
        ledger = [{"body": {"decision": "executed", "payment_target": "Supplier 221",
                            "payment_amount": 500, "obligation_id": "inv-4471", "ts": 1796000000}}]
        codes = {v["code"] for v in policychec.check(row, {"payment": {"max_amount": 10000}}, ledger)}
        self.assertNotIn("E_DUPLICATE_OBLIGATION", codes)
