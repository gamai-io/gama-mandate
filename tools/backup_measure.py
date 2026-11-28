#!/usr/bin/env python3
"""Measure backup and restore, then publish the numbers.

A backup you have never restored is a hope. This builds a ledger of a known size, backs it up, restores
it elsewhere, and checks three things a reviewer would ask:

  * **integrity** — every member hash matches the manifest and the chain still verifies;
  * **speed** — seconds and entries/second for backup and restore on this host;
  * **honesty** — the archive is *not* encrypted and `0444` is not WORM; the line says so.

    python3 tools/backup_measure.py --entries 5000 --write docs/BACKUP.md
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from mandate import core, report  # noqa: E402


def build_ledger(path: str, entries: int) -> int:
    core.append_receipt(path, {"v": 1, "type": "control", "action": "init"})
    for index in range(entries):
        core.append_receipt(path, {"v": 1, "type": "receipt", "n": index,
                                   "agent": "agent@bench", "approver": "approver",
                                   "commitment": "sha256:" + "%064x" % index,
                                   "ts": 1795900000 + index})
    return entries + 1


def run(entries: int = 2000) -> dict:
    td = tempfile.mkdtemp(prefix="mandate-backup-")
    ledger = os.path.join(td, "ledger.jsonl")
    produced = build_ledger(ledger, entries)
    size_bytes = os.path.getsize(ledger)

    t0 = time.perf_counter()
    backup = report.backup(ledger, os.path.join(td, "backups"), anchors_dir=None)
    backup_s = time.perf_counter() - t0

    t0 = time.perf_counter()
    restored = report.restore(backup["archive"], os.path.join(td, "restored"))
    restore_s = time.perf_counter() - t0

    restored_ledger = restored.get("ledger") or os.path.join(td, "restored",
                                                             os.path.basename(ledger))
    chain_ok = core.verify_chain(restored_ledger, anchor=False)
    same_hash = hashlib.sha256(open(ledger, "rb").read()).hexdigest() == \
        hashlib.sha256(open(restored_ledger, "rb").read()).hexdigest()

    return {
        "format": "mandate-backup-measure/1",
        "taken": int(time.time()),
        "entries": produced,
        "ledger_bytes": size_bytes,
        "backup_seconds": round(backup_s, 3),
        "restore_seconds": round(restore_s, 3),
        "backup_entries_per_s": round(produced / backup_s) if backup_s else None,
        "restore_entries_per_s": round(produced / restore_s) if restore_s else None,
        "archive_bytes": os.path.getsize(backup["archive"]),
        "manifest_members": len(backup.get("members") or {}),
        "chain_verified_after_restore": bool(chain_ok),
        "bytes_identical": bool(same_hash),
        "restore_ok": bool(restored.get("ok")),
        "limits": ("the archive is not encrypted; 0444 is not WORM. Encryption and object-lock "
                   "storage are the operator's part, and a backup that was never restored is not a "
                   "backup."),
    }


def render(res: dict) -> str:
    lines = ["# Backup and restore, measured",
             "",
             "Taken %s with `tools/backup_measure.py`. The ledger is built first, then backed up, then"
             % time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(res["taken"])),
             "restored into a fresh directory and verified hash by hash.", "",
             "| metric | value |", "|---|---|",
             "| entries | %d |" % res["entries"],
             "| ledger size | %.1f KiB |" % (res["ledger_bytes"] / 1024),
             "| backup | **%.3f s** (%s entries/s) |" % (res["backup_seconds"],
                                                         res["backup_entries_per_s"]),
             "| restore + verify | **%.3f s** (%s entries/s) |" % (res["restore_seconds"],
                                                                  res["restore_entries_per_s"]),
             "| archive | %.1f KiB, %d manifest members |" % (res["archive_bytes"] / 1024,
                                                             res["manifest_members"]),
             "| chain verified after restore | %s |" % res["chain_verified_after_restore"],
             "| bytes identical to the source | %s |" % res["bytes_identical"], "",
             "## Scope", "", res["limits"], "",
             "## Reproduce", "", "```bash",
             "python3 tools/backup_measure.py --entries %d --write docs/BACKUP.md" % res["entries"],
             "```", ""]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--entries", type=int, default=2000)
    ap.add_argument("--write", default="")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    res = run(args.entries)
    ok = (res["restore_ok"] and res["chain_verified_after_restore"] and res["bytes_identical"])
    if args.write:
        pathlib.Path(args.write).write_text(render(res), encoding="utf-8")
    if args.json:
        print(json.dumps(res, indent=1))
    else:
        print(render(res))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
