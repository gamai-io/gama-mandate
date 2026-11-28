# Kill switch, measured

Taken 2026-11-28 16:55 UTC on this host. Method: `mandate warden-measure --iterations 10` — a busy child writes
to a file in a loop inside its own cgroup v2, the warden writes `cgroup.freeze=1`, and the
measurement starts only after the kernel reports `frozen 1`.

| metric | value |
|---|---|
| time to halt, p50 | **0.3 ms** |
| time to halt, min / max | 0.3 ms / 0.7 ms |
| held while frozen | True |
| CPU consumed while frozen | 0 µs (0 µs in 10/10 runs) |
| lines written to disk while frozen | 0 across all runs |

The last two rows are the point. `frozen 1` is the kernel's claim; **zero bytes written and
zero CPU consumed after it** is the observation. A freeze that reported success while the
process kept working would fail this file.

## Scope, stated with the number

cgroup v2 freeze of a process tree; needs root or a delegated subtree. Not a VM pause (that needs a KVM host) and not a defence against a process that leaves the cgroup.

## Reproduce

```bash
sudo mandate warden-measure --iterations 10 --text
sudo mandate warden-measure --iterations 10 --ledger warden.jsonl   # chained evidence
```
