# Conformance kit results

Taken 2026-11-28 17:05 UTC against `gama-mandate 0.69.2` with the verifier shipped in this product:

```bash
python3 tools/kit.py --verifier "mandate --signers {signers} audit verify --bundle {bundle} \
  --log-signers {log_signers} --witness-signers {witness_signers}"
```

| | |
|---|---|
| cases correct | **11/11** |
| failures | 0 |
| format | `mandate-conformance/1` |

## Why this is not a badge

The kit is a set of cases a verifier can be scored against — including cases that must be
rejected (tampered proof, forged witness note, missing coverage, taint mismatch). A verifier
that accepts everything scores 0/11 here, and that is the point: the number cannot be
earned by being permissive.

Run it against your own verifier with your own command; the placeholder makes the cases
portable. If your verifier disagrees with ours on a case, that disagreement is the useful
output, and we would like the case.
