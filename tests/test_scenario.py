"""SCENARIO_V1: the layers in one run, and the documents that cannot drift from it.

Each layer has its own tests; this one checks that they compose — a green row means the artefact that
layer produced actually verified downstream (the receipt verifies, the bundle verifies in the JS
verifier, the PDP record still matches the intent after everything else ran).

It also pins the two published documents: `docs/SCENARIO.md` must mention every step the run takes,
and `docs/CONFORMANCE_RESULTS.md` must state the case count the kit actually produces.
"""
from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import scenario  # noqa: E402


class Compose(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scenario.run()

    def test_every_layer_is_green(self):
        self.assertTrue(self.result["ok"], [row for row in self.result["steps"] if not row["ok"]])

    def test_the_layers_are_all_present(self):
        names = [row["step"] for row in self.result["steps"]]
        for expected in ("policy", "pdp (OPA)", "commitment", "grant", "redeem", "verify_receipt",
                         "mandate exec", "mcp gateway", "siem", "audit pack", "bundle in JS",
                         "attacks", "pdp verify"):
            self.assertIn(expected, names)

    def test_the_injected_mcp_answer_is_blocked_not_waved_through(self):
        row = {item["step"]: item for item in self.result["steps"]}["mcp gateway"]
        self.assertTrue(row["ok"])
        self.assertIn("-32005", row["detail"])

    def test_the_document_lists_every_step(self):
        text = scenario.render(self.result)
        for item in self.result["steps"]:
            self.assertIn(item["step"], text)

    def test_the_published_scenario_matches_shape(self):
        path = ROOT / "docs" / "SCENARIO.md"
        self.assertTrue(path.exists(), "docs/SCENARIO.md missing")
        text = path.read_text(encoding="utf-8")
        self.assertIn("One effect through every layer", text)
        self.assertIn("mcp gateway", text)
        self.assertIn("What each step proves", text)

    def test_the_conformance_result_states_a_count(self):
        path = ROOT / "docs" / "CONFORMANCE_RESULTS.md"
        self.assertTrue(path.exists())
        text = path.read_text(encoding="utf-8")
        self.assertIn("11/11", text)
        self.assertIn("not a badge", text)


if __name__ == "__main__":
    unittest.main()
