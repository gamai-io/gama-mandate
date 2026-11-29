# The period pack: what an auditor gets, and what it does not prove

`mandate audit bundle` answers "show me this one transaction". An auditor asks something else: **"show me
every approval between these dates, tell me what you refused and what you admit is missing, and let me
check it without your systems."** The period pack is that answer.

```bash
mandate audit period --ledger /var/lib/mandate/ledger.jsonl \
  --from 2026-10-01 --until 2026-12-31 --out q4.mandate-pack \
  --key approver --signer approver --framework dora

mandate audit verify-period --pack q4.mandate-pack --signers allowed_signers
```

Both dates are **inclusive**; `2026-10-01` means the whole day, not midnight. A timestamp
(`2026-10-01T07:30:00`) means exactly that second.

## What lands on disk

| file | what it is |
|---|---|
| `ledger.jsonl` | every ledger entry in the period, as appended, byte for byte |
| `controls.json` | the shipped control matrix, filtered to one framework |
| `report.md` | the human summary: counts, chain heads, and the gaps the matrix admits |
| `MANIFEST.sha256` | one line per file, for a reader with `sha256sum` and no tools |
| `pack.json` | index, counts, chain heads, Merkle root, file digests, signature |

The signature (Ed25519, ssh-keygen, namespace `mandate`) covers a canonical payload containing the
format string, the period, the counts, both chain heads, the **Merkle root over every entry hash** and the
**digest of every file**. That payload starts with `mandate-audit-period/1`, so a pack signature cannot be
replayed as a receipt, a grant or an export bundle — same key, different document.

## What verification actually checks

`verify-period` recomputes, from the files alone:

1. **files** — each digest against `pack.json`, and no unlisted file in the directory;
2. **ledger** — every entry hash from its body, and every `prev` link, ending at the recorded head;
3. **period** — every entry's timestamp inside the declared range;
4. **merkle** — the root over the entry hashes equals the recorded root;
5. **controls** — `controls.json` matches its digest;
6. **signature** — the canonical payload against the allowed signers, honouring revocations.

It exits 0 only when all six hold, and names the component that failed (`manifest`, `entry_hash`,
`chain`, `merkle`, `period`, `controls`, `signature`). A verifier that crashes on a malformed signature
would be useless at 03:00, so a failed check is a value, not an exception.

## Measured, on this host

10,000 synthetic receipts (one day, mixed decisions), one key:

| step | time | size |
|---|---|---|
| build the pack | **1.8 s** | 4.4 MB |
| verify it | **1.6 s** | — |

Reproduce: `tests/test_audit_period.py` builds the same shape. The numbers are a laptop measurement, not
a promise; a pack of a million entries is a different design question (and would need a streaming
verifier).

## What this pack does not prove

- **Completeness.** It holds every entry **in the ledger** for the period. Actions that never reached the
  ledger are outside it. That is what `coverage` classes are for, and the pack reports the classes it
  contains, not the ones it wishes it had.
- **Compliance.** `controls.json` is our own matrix, with `have`, `partial` and `gap` rows, shipped as an
  input for an auditor. It is not a certificate, not an audit opinion, and not evidence that a control
  worked on a day it was not exercised.
- **Authorisation at signing time.** A verifier learns that a key signed this pack; it does not learn
  that the key holder was allowed to. That is the policy and the revocations file, which the verifier is
  given.
- **Deletion of evidence by the operator.** A chain proves the entries it contains were not altered. It
  cannot prove that an entry was never deleted before the pack was built — unless the head is anchored
  elsewhere (transparency log, witness, or the customer's own copy of yesterday's head).

The last point is why the pack records **both chain heads**: the entry the period hangs on
(`head_before`) and the last one it contains (`head_after`). Two consecutive packs whose heads do not
meet are a conversation, and a cheap check.
