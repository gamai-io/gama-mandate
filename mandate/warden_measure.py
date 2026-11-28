"""Measure the kill switch, then publish the number.

The warden can freeze a process tree with the kernel's cgroup v2 freezer and write signed evidence.
What it has never published is the only number a risk officer asks for: **how long until the agent is
actually not running**, and how do you know it is not? This measures both halves:

  * `time_to_halt_ms` — from writing `cgroup.freeze=1` to the kernel reporting `frozen 1`;
  * `cpu_delta_usec` — CPU time consumed in the cgroup *while frozen*. It must be zero (or one
    scheduling tick); if it keeps climbing the freeze did not hold, and the measurement says so.

The honest scope is printed with the result: this needs cgroup v2 and permission to create a cgroup
(usually root), it freezes a *cgroup* rather than a VM, and a process that escapes the cgroup by
design (a setuid helper moving itself) is out of scope.
"""
from __future__ import annotations

import os
import statistics
import subprocess
import sys
import tempfile
import time

from . import core, warden

# busy loop: a sleeping process makes "CPU quiet while frozen" trivially true
BURN = ("import sys, time\n"
        "path = sys.argv[1]\n"
        "n = 0\n"
        "while True:\n"
        "    n += 1\n"
        "    with open(path, 'a') as fh:\n"
        "        fh.write('%d\\n' % n)\n")


def _lines(path: str) -> int:
    try:
        return sum(1 for _ in open(path, encoding="utf-8", errors="replace"))
    except OSError:
        return 0


def _cpu_usec(path: str) -> int:
    try:
        for line in open(os.path.join(path, "cpu.stat"), encoding="utf-8"):
            key, _, value = line.strip().partition(" ")
            if key == "usage_usec":
                return int(value)
    except (OSError, ValueError):
        pass
    return 0


def measure(iterations: int = 5, settle_ms: int = 250) -> dict:
    iterations = max(1, int(iterations))
    if not warden.cgroup_available():
        return {"ok": False, "code": "no_cgroup_v2",
                "message": "cgroup v2 is not mounted; the warden falls back to SIGSTOP"}
    rows = []
    for index in range(iterations):
        name = "measure-%d-%d" % (os.getpid(), int(time.time() * 1000) % 100000)
        progress = os.path.join(tempfile.mkdtemp(prefix="warden-"), "progress.txt")
        proc = subprocess.Popen([sys.executable, "-c", BURN, progress])
        try:
            path = warden.attach(proc.pid, name)
        except (OSError, ValueError) as exc:
            proc.kill()
            return {"ok": False, "code": "cgroup_attach_failed", "message": str(exc)[:200],
                    "hint": "creating a cgroup needs root or a delegated subtree"}
        time.sleep(0.05)                       # let it start writing
        frozen = warden.freeze_cgroup(path)
        # measure the frozen state, not the halt window: CPU and file growth are sampled only
        # after the kernel reports frozen=1, otherwise the halt itself looks like activity
        before = _cpu_usec(path)
        lines_before = _lines(progress)
        time.sleep(settle_ms / 1000.0)
        after = _cpu_usec(path)
        lines_after = _lines(progress)
        state = warden.cgroup_state(path)
        warden.thaw_cgroup(path)
        proc.kill()
        proc.wait(timeout=10)
        rows.append({
            "iteration": index + 1,
            "time_to_halt_ms": frozen["time_to_halt_ms"],
            "frozen": frozen["frozen"],
            "still_frozen_after_settle": state["frozen"],
            "cpu_delta_usec": max(0, after - before),
            "progress_delta_lines": max(0, lines_after - lines_before),
            "settle_ms": settle_ms,
        })
    halts = [row["time_to_halt_ms"] for row in rows]
    held = all(row["still_frozen_after_settle"] for row in rows)
    quiet = all(row["cpu_delta_usec"] <= 2000 for row in rows)   # ≤ 2 ms of CPU while frozen
    still = all(row["progress_delta_lines"] == 0 for row in rows)  # no writes once frozen
    return {
        "format": "mandate-warden-measure/1",
        "taken": int(time.time()),
        "iterations": iterations,
        "rows": rows,
        "time_to_halt_ms": {"p50": round(statistics.median(halts), 1),
                            "max": round(max(halts), 1), "min": round(min(halts), 1),
                            "all": halts},
        "held_while_frozen": held,
        "cpu_quiet_while_frozen": quiet,
        "no_progress_while_frozen": still,
        "ok": held and quiet and still,
        "scope": ("cgroup v2 freeze of a process tree; needs root or a delegated subtree. Not a VM "
                  "pause (that needs a KVM host) and not a defence against a process that leaves "
                  "the cgroup."),
    }


def record(result: dict, ledger_path: str = "ledger.jsonl") -> dict:
    """A measurement is evidence too: hash-chain it, so a later claim can cite it."""
    body = {"v": 1, "type": "control", "action": "warden_measure",
            "iterations": result.get("iterations"),
            "p50_ms": (result.get("time_to_halt_ms") or {}).get("p50"),
            "max_ms": (result.get("time_to_halt_ms") or {}).get("max"),
            "held_while_frozen": result.get("held_while_frozen"),
            "no_progress_while_frozen": result.get("no_progress_while_frozen"),
            "cpu_quiet_while_frozen": result.get("cpu_quiet_while_frozen"),
            "ok": result.get("ok"), "scope": result.get("scope", ""),
            "ts": int(time.time())}
    entry = core.append_receipt(ledger_path, body)
    return {"entry": entry.get("hash", ""), **body}


def render(result: dict) -> str:
    if not result.get("ok") and result.get("code"):
        return "%s: %s" % (result["code"], result.get("message") or "")
    timing = result["time_to_halt_ms"]
    return ("time to halt: p50 %.1f ms, max %.1f ms over %d runs\n"
            "held while frozen: %s · CPU quiet: %s · no progress while frozen: %s\n%s"
            % (timing["p50"], timing["max"], result["iterations"],
               result["held_while_frozen"], result["cpu_quiet_while_frozen"],
               result["no_progress_while_frozen"], result["scope"]))
