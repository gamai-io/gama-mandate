"""The quickstart runs both roles on one machine; the README must say that is a demo.

An agent that can read the approver's private key can approve itself. Running everything in one directory is
how the 60-second demo stays 60 seconds, and it is not how the control works in production.
"""
from __future__ import annotations

import pathlib
import unittest

README = pathlib.Path(__file__).resolve().parents[1] / "README.md"


class Disclosure(unittest.TestCase):
    def test_the_quickstart_says_the_key_belongs_on_another_machine(self):
        text = README.read_text(encoding="utf-8")
        self.assertIn("the approver's private key belongs on the approver's machine", text)
        self.assertIn("an agent that\ncan read `approver_key` can approve itself", text)


if __name__ == "__main__":
    unittest.main()
