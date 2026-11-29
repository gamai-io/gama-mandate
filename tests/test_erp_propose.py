"""The ERP reader must be unable to write, and the intent it builds must say what the invoice says.

The pilot's first step is read-only on purpose: the agent reads one incoming invoice and produces the
commitment a human would sign. Two things therefore matter more than the SQL working at all:

  * the tool cannot emit anything but a SELECT - a "read-only" script that can UPDATE is a claim, not a
    property;
  * the amount in the commitment is the gross amount on the invoice, with the currency mapped (the ERP
    stores "KM", mandate signs "BAM"), because a 17% difference between the screen and the commitment is
    exactly the failure this product exists to prevent.
"""
from __future__ import annotations

import importlib.util
import json
import pathlib
import unittest

from mandate import core

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("erp_propose", ROOT / "tools" / "erp_propose.py")
erp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(erp)

ROW = json.loads((ROOT / "tools" / "erp_sample.json").read_text(encoding="utf-8"))


class ReadOnly(unittest.TestCase):
    def test_a_select_passes(self):
        self.assertTrue(erp.check_select("SELECT TOP 1 x FROM vkalk").lower().startswith("select"))

    def test_a_with_clause_passes(self):
        erp.check_select("WITH t AS (SELECT 1 AS x) SELECT * FROM t")

    def test_every_write_verb_is_refused(self):
        for sql in ("UPDATE vkalk SET fakvr = 0", "DELETE FROM vkalk", "INSERT INTO vkalk VALUES (1)",
                    "MERGE vkalk AS t USING x AS s ON 1=1", "EXEC sp_who", "DROP TABLE vkalk",
                    "ALTER TABLE vkalk ADD x int", "TRUNCATE TABLE vkalk", "GRANT SELECT ON vkalk TO x",
                    "SELECT 1; UPDATE vkalk SET fakvr = 0"):
            with self.assertRaises(erp.ReadOnlyViolation, msg=sql):
                erp.check_select(sql)

    def test_select_into_is_refused(self):
        with self.assertRaises(erp.ReadOnlyViolation):
            erp.check_select("SELECT * INTO kopija FROM vkalk")


class Intent(unittest.TestCase):
    def test_the_amount_is_gross_with_the_currency_mapped(self):
        intent = erp.to_intent(ROW)
        self.assertEqual(intent["effect"]["amount"], {"value": 1170.0, "currency": "BAM"})
        self.assertEqual(intent["effect"]["params"]["net"], 1000.0)
        self.assertEqual(intent["effect"]["params"]["vat"], 170.0)

    def test_the_reference_survives_into_the_signed_payload(self):
        intent = erp.to_intent(ROW)
        self.assertEqual(intent["effect"]["params"]["ref"], "4471")
        self.assertEqual(intent["effect"]["params"]["supplier_konto"], "4320001")
        self.assertEqual([p["source"] for p in intent["provenance"]],
                         ["vp2026:vkalk:46-26", "vp2026:dobav:4320001"])

    def test_the_nonce_is_stable_per_invoice_and_not_guessable(self):
        first = erp.to_intent(ROW)["nonce"]
        second = erp.to_intent(dict(ROW))["nonce"]
        self.assertEqual(first, second)
        self.assertTrue(first.startswith("erp-"))
        changed = erp.to_intent(dict(ROW, faktura="4472"))["nonce"]
        self.assertNotEqual(first, changed)

    def test_eur_is_not_silently_converted(self):
        intent = erp.to_intent(dict(ROW, valuta="EUR"))
        self.assertEqual(intent["effect"]["amount"]["currency"], "EUR")
        self.assertEqual(intent["effect"]["amount"]["value"], 1170.0)

    def test_an_incomplete_row_is_refused(self):
        for field in ("faktura", "dobavljac", "neto"):
            with self.assertRaises(ValueError, msg=field):
                erp.to_intent({k: v for k, v in ROW.items() if k != field})

    def test_the_proposal_amount_is_the_commitment_amount(self):
        intent = erp.to_intent(ROW)
        proposal = core.propose(intent)
        self.assertTrue(proposal["commitment"].startswith("sha256:"))
        shown = proposal["render"]["fields"]["amount"]
        self.assertEqual(shown, intent["effect"]["amount"])


if __name__ == "__main__":
    unittest.main()
