"""The companion-package rows in the supplier docs must match the published-version record.

`docs/QUESTIONNAIRE.md` and `docs/SUPPLY_CHAIN.md` list every package in the suite with its version and its
attestation status. They had drifted by several releases (proofgate 0.3.13 while 0.3.14 shipped, trust 0.4.4
while 0.4.5 shipped), which is the one thing a procurement reader checks first. This test ties those rows to
`tools/published_versions.json`, so a release that forgets the docs fails here instead of in a sales call.
"""
from __future__ import annotations

import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
DOCS = ("docs/QUESTIONNAIRE.md", "docs/SUPPLY_CHAIN.md")


def rows(path: pathlib.Path) -> dict[str, str]:
    out = {}
    pattern = re.compile(r"^\|\s*`([a-z0-9-]+)`\s*\|\s*(\d+\.\d+\.\d+)\s*\|", re.M)
    for pkg, version in pattern.findall(path.read_text(encoding="utf-8")):
        out[pkg] = version
    return out


class CompanionVersions(unittest.TestCase):
    def setUp(self):
        self.published = json.loads((ROOT / "tools" / "published_versions.json")
                                    .read_text(encoding="utf-8"))

    def test_every_row_matches_the_record(self):
        for name in DOCS:
            path = ROOT / name
            got = rows(path)
            self.assertTrue(got, "%s has no version rows" % name)
            for pkg, version in got.items():
                self.assertIn(pkg, self.published, "%s names an unknown package %r" % (name, pkg))
                self.assertEqual(version, self.published[pkg],
                                 "%s says %s %s, the record says %s (bump the doc with the release)"
                                 % (name, pkg, version, self.published[pkg]))

    def test_every_published_package_is_listed(self):
        """A package missing from the tables is a reader who cannot check it."""
        for name in DOCS:
            listed = set(rows(ROOT / name))
            missing = set(self.published) - listed
            self.assertFalse(missing, "%s does not list %s" % (name, sorted(missing)))


if __name__ == "__main__":
    unittest.main()
