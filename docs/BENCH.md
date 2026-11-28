# Measured performance

Taken 2026-11-28 16:44 UTC on this host. Method: `mandate perf` — the same code path production uses, no mocks.

| operation | ops/s | p50 ms | p95 ms | iterations |
|---|---|---|---|---|
| `jcs` | 15757.81 | 0.055 | 0.128 | 400 |
| `grant_verify` | 93.88 | 10.123 | 14.076 | 20 |
| `chain_append` | 147.89 | 5.858 | 14.644 | 100 |
| `chain_verify` | 233.19 | 3.154 | 6.18 | 10 |
| `receipt_verify` | 64.16 | 13.61 | 15.486 | 10 |

python 3.12.3 · Linux-6.8.0-147-generic-x86_64-with-glibc2.39 · 8 cores

## What dominates

Ed25519 goes through the ssh-keygen subprocess (zero runtime dependencies); those rows are dominated by process startup, not by elliptic-curve arithmetic.

## How to reproduce

```bash
pip install gama-mandate
mandate perf --text
```

A number without the machine and the method is marketing; this file carries both, and
`tools/claims.py` refuses a README count that disagrees with the suite.
