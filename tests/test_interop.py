"""The SIEM export must carry the decision and the digest, and nothing that leaks content.

A mapping that quietly drops the one field an analyst needs is worse than no mapping, so each field here is
asserted against the vector receipt rather than against a hand-written dict.
"""
import json
import pathlib
import unittest

from mandate import interop

ROOT = pathlib.Path(__file__).resolve().parents[1]
RECEIPT = ROOT / "spec" / "vectors" / "receipt.json"


def receipt():
    with open(RECEIPT, encoding="utf-8") as fh:
        return json.load(fh)


class Ocsf(unittest.TestCase):
    def setUp(self):
        self.event = interop.to_ocsf(receipt())
        self.body = receipt()["body"]

    def test_it_is_an_api_activity_event(self):
        self.assertEqual(self.event["class_uid"], 6003)
        self.assertEqual(self.event["category_uid"], 6)
        self.assertEqual(self.event["type_uid"], 600301)

    def test_the_digest_is_the_receipt_hash_not_a_recomputation(self):
        self.assertEqual(self.event["resources"][0]["uid"], receipt()["hash"])

    def test_the_decision_and_commitment_survive(self):
        self.assertEqual(self.event["unmapped"]["mandate.decision"], self.body["decision"])
        self.assertEqual(self.event["resources"][0]["data"]["commitment"], self.body["commitment"])

    def test_a_refusal_is_not_reported_as_success(self):
        entry = receipt()
        entry["body"]["decision"] = "refused"
        event = interop.to_ocsf(entry)
        self.assertEqual(event["status"], "Failure")
        self.assertEqual(event["status_id"], 2)
        self.assertEqual(event["severity_id"], 3)

    def test_no_content_leaks_into_the_event(self):
        """The event carries digests and the decision; the effect's contents stay in the receipt."""
        text = json.dumps(self.event)
        intent = json.loads((ROOT / "spec" / "vectors" / "intent.json").read_text(encoding="utf-8"))
        self.assertNotIn(str(intent["effect"]["target"]), text)
        self.assertNotIn(str(intent["effect"]["params"]["ref"]), text)


class Otel(unittest.TestCase):
    def test_the_span_names_the_genai_operation_and_the_receipt(self):
        span = interop.to_otel(receipt())
        attrs = span["attributes"]
        self.assertEqual(span["name"], "mandate.redeem")
        self.assertEqual(attrs["gen_ai.operation.name"], "invoke_agent")
        self.assertEqual(attrs["mandate.receipt.hash"], receipt()["hash"])
        self.assertEqual(attrs["gen_ai.agent.name"], receipt()["body"]["agent"])

    def test_every_attribute_value_is_an_otel_scalar(self):
        for key, value in interop.to_otel(receipt())["attributes"].items():
            self.assertIn(type(value), (str, int, float, bool), key)


if __name__ == "__main__":
    unittest.main()
