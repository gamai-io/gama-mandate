"""PERF_V1 + SUPPLY_CHAIN_V1: numbers with a method, and an honest attestation matrix.

A benchmark that hides its dominant cost is a slide. `mandate perf` records the operation, the
machine, the iteration count and the note that Ed25519 goes through `ssh-keygen` — these tests check
that the note is present and that the numbers are produced, not typed.

The supply-chain matrix has the harder honesty requirement: six of eight packages have no attestation,
and the matrix must say so as a row, not as an excuse.
"""
from __future__ import annotations

import json
import unittest

from mandate import perf, provenance


class Perf(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = perf.run(3)

    def test_every_operation_is_measured(self):
        for name in ("jcs", "grant_verify", "chain_append", "chain_verify", "receipt_verify"):
            self.assertIn(name, self.result["results"])
            row = self.result["results"][name]
            self.assertGreater(row["per_sec"], 0, name)
            self.assertGreaterEqual(row["iterations"], 3)

    def test_the_machine_and_the_method_are_recorded(self):
        self.assertTrue(self.result["python"])
        self.assertTrue(self.result["platform"])
        self.assertIn("ssh-keygen", self.result["note"])
        self.assertIn("zero runtime dependencies", self.result["note"])

    def test_render_names_every_operation(self):
        text = perf.render(self.result)
        for name in self.result["results"]:
            self.assertIn(name, text)


class Matrix(unittest.TestCase):
    def test_latest_reads_the_version_pypi_serves(self):
        original = provenance._fetch

        def fake(url, timeout=15):
            return 200, json.dumps({"info": {"version": "9.9.9"}}).encode()
        provenance._fetch = fake
        try:
            self.assertEqual(provenance.latest("anything"), "9.9.9")
        finally:
            provenance._fetch = original

    def test_latest_returns_empty_when_unreachable(self):
        original = provenance._fetch
        provenance._fetch = lambda url, timeout=15: (0, b"")
        try:
            self.assertEqual(provenance.latest("anything"), "")
        finally:
            provenance._fetch = original

    def test_the_matrix_reports_unattested_packages_as_rows(self):
        original_latest, original_check = provenance.latest, provenance.check
        provenance.latest = lambda project, timeout=15: "1.0.0"
        provenance.check = lambda version, project=None, timeout=15: {
            "code": "ok" if project == "gama-mandate" else "none",
            "attested": 2 if project == "gama-mandate" else 0, "files_total": 2}
        try:
            matrix = provenance.all_packages()
        finally:
            provenance.latest, provenance.check = original_latest, original_check
        self.assertEqual(matrix["packages"], len(provenance.PACKAGES))
        self.assertEqual(matrix["fully_attested"], 1)
        unattested = [row for row in matrix["rows"] if row["code"] == "none"]
        self.assertTrue(unattested)
        self.assertIn("immutable", matrix["note"])


if __name__ == "__main__":
    unittest.main()
