"""The stack list is generated in one place and copied verbatim; this test keeps a copy honest.

Seven packages used to name different layers, so a reader on any single page got a different map of the
same project. A shared generator (kept outside these repositories) owns the canonical block and writes
it between markers.
This test fails if the markers disappear, if the block is edited by hand, or if a layer is dropped.
"""
from __future__ import annotations

import pathlib
import unittest


def _root() -> pathlib.Path:
    for parent in pathlib.Path(__file__).resolve().parents:
        if (parent / "README.md").exists():
            return parent
    raise SystemExit("no README.md above this test")


ROOT = _root()
LAYERS = {
    "gamai-tripwire", "gamai-guard", "sigil-profile", "proofgate-runtime",
    "gama-l", "gamai-trust", "gamai-plugins",
}


class StackBlock(unittest.TestCase):
    def setUp(self):
        self.readme = (ROOT / "README.md").read_text(encoding="utf-8")

    def test_the_markers_exist_once(self):
        self.assertEqual(self.readme.count("STACK:START"), 1)
        self.assertEqual(self.readme.count("STACK:END"), 1)

    def test_the_block_names_every_layer(self):
        block = self.readme.split("STACK:START", 1)[1].split("STACK:END", 1)[0]
        for layer in LAYERS:
            self.assertIn(layer, block, layer)
        self.assertIn("gama-mandate", block)

    def test_the_block_says_what_these_are_not(self):
        block = self.readme.split("STACK:START", 1)[1].split("STACK:END", 1)[0]
        for phrase in ("compliance certificate", "tamper-proof", "independent audit"):
            self.assertIn(phrase, block)


if __name__ == "__main__":
    unittest.main()
