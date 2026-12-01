"""Numbers with a date, a method and a machine.

A benchmark that only says "fast" is noise. This module measures the operations a buyer actually
cares about, on the machine that runs it, and records what dominates the cost:

  * `jcs`            canonicalisation (pure Python, no I/O)
  * `chain_append`   one receipt appended to a hash chain (fsync-less, same as production path)
  * `chain_verify`   walking a chain of N entries
  * `grant_verify`   Ed25519 verification of a grant core (ssh-keygen subprocess, see the note)
  * `receipt_verify` full receipt verification (commitment + chain entry + signature)

The note matters: Ed25519 verification shells out to `ssh-keygen` because the library has no runtime
dependencies. That is a deliberate trade — auditable, boring, and slower than a native binding. A
number that hides this would be dishonest, so `dominant_cost` says it in the output.
"""
from __future__ import annotations

import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time

from . import core

NOTE = ("Ed25519 goes through the ssh-keygen subprocess (zero runtime dependencies); those rows are "
        "dominated by process startup, not by elliptic-curve arithmetic.")


def _timed(fn, iterations: int) -> dict:
    samples = []
    for _ in range(iterations):
        started = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - started) * 1000.0)
    total = sum(samples) / 1000.0
    return {"iterations": iterations, "total_s": round(total, 4),
            "per_sec": round(iterations / total, 2) if total else None,
            "p50_ms": round(statistics.median(samples), 3),
            "p95_ms": round(sorted(samples)[max(0, int(len(samples) * 0.95) - 1)], 3),
            "max_ms": round(max(samples), 3)}


def run(iterations: int = 20) -> dict:
    iterations = max(3, int(iterations))
    td = tempfile.TemporaryDirectory()
    dir_name = td.name
    key = os.path.join(dir_name, "k")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
    signers = os.path.join(dir_name, "signers")
    with open(signers, "w", encoding="utf-8") as fh:
        fh.write('approver namespaces="mandate,mandate-confirm" %s\n'
                 % open(key + ".pub", encoding="utf-8").read().strip())
    intent = {"v": 1, "actor": {"agent": "agent@perf", "session": "s"}, "nonce": "n-perf",
              "effect": {"kind": "payment.send", "target": "Vendor",
                         "amount": {"value": 100.0, "currency": "EUR"}},
              "requested_by": "approver",
              "provenance": [{"type": "data_ref", "source": "erp:vendor:1"}]}
    proposal = core.propose(intent, salted=True)
    grant_core = core.build_grant_core(
        proposal["commitment"], "approver", render_hash=proposal["render_hash"],
        agent="agent@perf", commitment_alg=proposal["commitment_alg"],
        commitment_salt=proposal["commitment_salt"])
    grant = core.make_grant(grant_core, key)
    ledger = os.path.join(dir_name, "ledger.jsonl")
    try:
        # one real receipt, produced once, then verified in the timed loop
        sample_receipt = core.redeem(intent, grant, signers,
                                     os.path.join(dir_name, "sample.jsonl"))
        results = {
            "jcs": _timed(lambda: core.jcs(intent), iterations * 20),
            "grant_verify": _timed(lambda: core.verify_grant(grant, signers), min(iterations, 20)),
            "chain_append": _timed(lambda: core.append_receipt(
                ledger, {"v": 1, "type": "control", "action": "perf"}), iterations * 5),
            "chain_verify": _timed(lambda: core.verify_chain(ledger, anchor=False),
                                   min(iterations, 10)),
            "receipt_verify": _timed(lambda: core.verify_receipt(
                sample_receipt, intent, grant, signers), min(iterations, 10)),
        }
    finally:
        td.cleanup()
    return {
        "format": "mandate-perf/1",
        "taken": int(time.time()),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "cpu_count": os.cpu_count(),
        "results": results,
        "note": NOTE,
    }


def render(res: dict) -> str:
    lines = ["%-16s %10s %10s %10s %10s" % ("operation", "ops/s", "p50 ms", "p95 ms", "iterations")]
    for name, row in res["results"].items():
        lines.append("%-16s %10s %10s %10s %10s" % (
            name, row["per_sec"], row["p50_ms"], row["p95_ms"], row["iterations"]))
    lines += ["", "python %s · %s · %s cores" % (res["python"], res["platform"], res["cpu_count"]),
              NOTE]
    return "\n".join(lines)
