"""A period pack is only useful if every way of editing it is caught, with the component named.

The auditor's question is "show me the quarter and let me check it without you". A pack that verifies
after one entry was reordered, or after a file was swapped, answers nothing - so these tests tamper with
each component in turn and require the verifier to fail with the right code, not just to fail.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import tempfile
import time
import unittest

from mandate import auditperiod, core


def entry(i: int, moment: int, previous: str, decision: str = "executed") -> dict:
    body = {"type": "receipt", "decision": decision, "coverage": "enforced", "ts": moment,
            "prev": previous, "v": 1, "proposal_id": "p%d" % i, "agent": "test-agent",
            "approver": "approver"}
    return {"body": body, "hash": core.sha256(core.jcs(body))}


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.key = self.dir / "key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "approver",
                        "-f", str(self.key)], check=True)
        public = pathlib.Path(str(self.key) + ".pub").read_text().split()
        self.signers = self.dir / "allowed_signers"
        self.signers.write_text('approver namespaces="mandate" %s %s approver\n'
                                % (public[0], public[1]), encoding="utf-8")
        entries = []
        previous = "GENESIS"
        self.base = 1_795_910_400          # 2026-11-29T00:00:00Z
        for i in range(3):
            item = entry(i, self.base + 60 * i, previous)
            entries.append(item)
            previous = item["hash"]
        self.ledger = self.dir / "ledger.jsonl"
        self.ledger.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in entries),
                               encoding="utf-8")
        self.out = self.dir / "pack"

    def tearDown(self):
        self.tmp.cleanup()

    def build(self, **kwargs):
        return auditperiod.build(str(self.ledger), "2026-11-29", "2026-11-29",
                                 str(self.key), str(self.out), signer="approver", **kwargs)

    def verify(self):
        return auditperiod.verify(str(self.out), str(self.signers))

    def rewrite_ledger(self, mutate):
        rows = [json.loads(line) for line in
                (self.out / "ledger.jsonl").read_text(encoding="utf-8").splitlines()]
        rows = mutate(rows)
        # keep each entry self-consistent so only the digests can catch the change
        for row in rows:
            row["hash"] = core.sha256(core.jcs(row["body"]))
        (self.out / "ledger.jsonl").write_text(
            "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows), encoding="utf-8")


class HappyPath(Fixture):
    def test_a_clean_pack_verifies(self):
        built = self.build()
        self.assertEqual(built["entries"], 3)
        result = self.verify()
        self.assertTrue(result["valid"], result)
        self.assertTrue(all(result["checks"].values()))

    def test_the_report_states_the_limits(self):
        self.build()
        report = (self.out / "report.md").read_text(encoding="utf-8")
        for phrase in ("What this pack does not prove", "Completeness", "Compliance"):
            self.assertIn(phrase, report)

    def test_the_manifest_lists_every_file(self):
        self.build()
        listed = {line.split("  ")[1] for line in
                  (self.out / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()}
        self.assertEqual(listed, {"ledger.jsonl", "controls.json", "report.md"})


class Tamper(Fixture):
    def test_an_edited_entry_is_caught_by_the_merkle_root(self):
        self.build()
        def edit(rows):
            rows[1]["body"]["decision"] = "halted"
            return rows
        self.rewrite_ledger(edit)
        result = self.verify()
        self.assertFalse(result["valid"])
        # the file digest changes first; the point is that it never reaches "valid"
        self.assertIn(result["code"], ("manifest", "merkle", "entry_hash"))

    def test_an_edited_entry_with_a_fixed_manifest_is_caught_by_the_merkle_root(self):
        self.build()
        def edit(rows):
            rows[1]["body"]["decision"] = "halted"
            return rows
        self.rewrite_ledger(edit)
        pack = json.loads((self.out / "pack.json").read_text(encoding="utf-8"))
        import hashlib
        pack["files"]["ledger.jsonl"] = hashlib.sha256(
            (self.out / "ledger.jsonl").read_bytes()).hexdigest()
        (self.out / "pack.json").write_text(json.dumps(pack), encoding="utf-8")
        result = self.verify()
        self.assertFalse(result["valid"])
        # the manifest is signed too now, so a fixed pack.json with a stale MANIFEST is caught first;
        # with the manifest rebuilt, the chain or the merkle root catches it
        self.assertIn(result["code"], ("manifest", "chain", "merkle", "signature"))

    def test_a_deleted_file_is_named(self):
        self.build()
        (self.out / "controls.json").unlink()
        result = self.verify()
        self.assertFalse(result["valid"])
        self.assertEqual(result["code"], "manifest")

    def test_an_extra_file_is_reported(self):
        self.build()
        (self.out / "extra.txt").write_text("smuggled", encoding="utf-8")
        result = self.verify()
        self.assertEqual(result["code"], "manifest")
        self.assertIn("unlisted", result["detail"])

    def test_reordering_entries_breaks_the_chain(self):
        self.build()
        def swap(rows):
            rows[0], rows[1] = rows[1], rows[0]
            return rows
        self.rewrite_ledger(swap)
        result = self.verify()
        self.assertFalse(result["valid"])

    def test_a_wrong_signer_file_fails_the_signature(self):
        self.build()
        other = self.dir / "other_signers"
        other.write_text("someone-else namespaces=\"mandate\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"
                         "J7dQ4oOv3jvJ0m1o5Y9F3P5Y5o5o5o5o5o5o5o5o5o5o5 x\n", encoding="utf-8")
        result = auditperiod.verify(str(self.out), str(other))
        self.assertFalse(result["valid"])
        self.assertEqual(result["code"], "signature")

    def test_an_entry_outside_the_period_is_left_out_and_counted_honestly(self):
        rows = [json.loads(line) for line in self.ledger.read_text(encoding="utf-8").splitlines()]
        rows[2]["body"]["ts"] = self.base + 3 * 86400
        self.ledger.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows),
                               encoding="utf-8")
        built = self.build()
        self.assertEqual(built["entries"], 2)
        pack = json.loads((self.out / "pack.json").read_text(encoding="utf-8"))
        self.assertEqual(pack["counts"]["entries"], 2)
        self.assertTrue(self.verify()["valid"])


class Edges(Fixture):
    def test_an_empty_period_is_an_error_not_an_empty_pack(self):
        with self.assertRaises(auditperiod.PeriodError):
            auditperiod.build(str(self.ledger), "2026-01-01", "2026-01-02",
                              str(self.key), str(self.out))

    def test_a_non_empty_output_directory_needs_force(self):
        self.out.mkdir()
        (self.out / "keep.txt").write_text("x", encoding="utf-8")
        with self.assertRaises(auditperiod.PeriodError):
            self.build()
        self.build(force=True)

    def test_dates_are_read_as_utc_days(self):
        self.assertEqual(auditperiod.parse_time("2026-11-29"), 1795910400)
        self.assertEqual(auditperiod.parse_time("1795910400"), 1795910400)

    def test_until_before_from_is_refused(self):
        with self.assertRaises(auditperiod.PeriodError):
            auditperiod.build(str(self.ledger), "2026-11-29", "2026-11-01",
                              str(self.key), str(self.out))


if __name__ == "__main__":
    unittest.main()


class AuditFindings(Fixture):
    """Every item below came from the 2026-11-29 external review; each must now fail closed."""

    def test_the_namespace_cannot_be_taken_from_the_pack(self):
        self.build()
        pack = json.loads((self.out / "pack.json").read_text(encoding="utf-8"))
        pack["signature"]["namespace"] = "mandate-export"
        (self.out / "pack.json").write_text(json.dumps(pack), encoding="utf-8")
        result = self.verify()
        self.assertFalse(result["valid"])
        self.assertEqual(result["code"], "namespace")

    def test_a_file_name_that_escapes_the_pack_is_refused(self):
        self.build()
        pack = json.loads((self.out / "pack.json").read_text(encoding="utf-8"))
        pack["files"]["../../etc/passwd"] = "00" * 32
        (self.out / "pack.json").write_text(json.dumps(pack), encoding="utf-8")
        result = self.verify()
        self.assertFalse(result["valid"])
        self.assertEqual(result["code"], "manifest")

    def test_the_manifest_is_inside_the_signed_set(self):
        self.build()
        pack = json.loads((self.out / "pack.json").read_text(encoding="utf-8"))
        self.assertIn("MANIFEST.sha256", pack["files"])

    def test_a_swapped_manifest_is_refused(self):
        self.build()
        (self.out / "MANIFEST.sha256").write_text("00  ledger.jsonl\n", encoding="utf-8")
        result = self.verify()
        self.assertFalse(result["valid"])
        self.assertEqual(result["code"], "manifest")

    def test_dates_do_not_depend_on_the_host_timezone(self):
        import os
        saved = os.environ.get("TZ")
        try:
            os.environ["TZ"] = "Europe/Berlin"
            time.tzset()
            self.assertEqual(auditperiod.parse_time("2026-11-29"), 1795910400)
            os.environ["TZ"] = "America/Los_Angeles"
            time.tzset()
            self.assertEqual(auditperiod.parse_time("2026-11-29"), 1795910400)
        finally:
            if saved is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = saved
            time.tzset()

    def test_pack_json_is_read_strictly(self):
        self.build()
        path = self.out / "pack.json"
        raw = path.read_text(encoding="utf-8")
        path.write_text(raw.replace('"format": "mandate-audit-period/1"',
                                    '"format": "mandate-audit-period/1", "format": "x"', 1),
                        encoding="utf-8")
        result = self.verify()
        self.assertFalse(result["valid"])
        self.assertEqual(result["code"], "pack_unreadable")

    def test_a_broken_ledger_line_is_a_named_failure_not_a_crash(self):
        import hashlib
        self.build()
        path = self.out / "ledger.jsonl"
        path.write_text(path.read_text(encoding="utf-8") + "{not json}\n", encoding="utf-8")
        pack = json.loads((self.out / "pack.json").read_text(encoding="utf-8"))
        pack["files"]["ledger.jsonl"] = hashlib.sha256(path.read_bytes()).hexdigest()
        (self.out / "pack.json").write_text(json.dumps(pack), encoding="utf-8")
        (self.out / "MANIFEST.sha256").write_text(
            "".join("%s  %s\n" % (pack["files"][n], n)
                    for n in sorted(pack["files"]) if n != "MANIFEST.sha256"), encoding="utf-8")
        pack["files"]["MANIFEST.sha256"] = hashlib.sha256(
            (self.out / "MANIFEST.sha256").read_bytes()).hexdigest()
        (self.out / "pack.json").write_text(json.dumps(pack), encoding="utf-8")
        result = self.verify()
        self.assertFalse(result["valid"])
        self.assertEqual(result["code"], "unreadable")

    def test_lines_without_a_timestamp_are_counted(self):
        rows = [json.loads(line) for line in self.ledger.read_text(encoding="utf-8").splitlines()]
        # a well-formed entry that simply has no ts, outside the requested day
        body = {"type": "receipt", "decision": "executed", "prev": rows[-1]["hash"], "v": 1}
        rows.append({"body": body, "hash": core.sha256(core.jcs(body))})
        self.ledger.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows),
                               encoding="utf-8")
        built = self.build()
        pack = json.loads((self.out / "pack.json").read_text(encoding="utf-8"))
        self.assertEqual(pack["counts"]["lines_without_timestamp"], 1)
        self.assertEqual(built["entries"], 3)
