# Post-quantum readiness

Ed25519 is not post-quantum. In December 2026 the NSA told operators of national-security
systems to move to CNSA 2.0 immediately, and OpenAI and Anthropic said they are moving in the
first half of 2027. A receipt format that cannot carry a second signature cannot follow that
move.

## Hybrid by default, migration by policy

```bash
python3 -m mandate.pq keygen /etc/gama/mandate-key
python3 -m mandate.pq sign receipt.json --prefix /etc/gama/mandate-key --out receipt.sig
python3 -m mandate.pq verify receipt.json receipt.sig --prefix /etc/gama/mandate-key --require both
```

`--require` is the dial:

| value | meaning | when |
|---|---|---|
| `either` | one valid signature is enough | during the migration |
| `both` | Ed25519 **and** ML-DSA-65 must verify | once PQ keys are distributed |
| `pq` | Ed25519-only artefacts are refused | target state |
| `ed25519` | legacy verification | old artefacts |

## What is signed

`{"alg":"ed25519+ml-dsa-65","ed25519":"…","ml-dsa-65":"…","message_sha256":"…"}` — both
signatures cover the same bytes. A verifier that only knows Ed25519 can still check the
Ed25519 field; one that requires PQ can ignore it.

## Honest limits

- ML-DSA support comes from `cryptography` (module `mldsa`). If it is missing, the module
  reports `"ml-dsa-65": false` and `--require both` cannot pass — it does not pretend.
- This protects the signature, not the content: what the receipt says is still only as good
  as the effect it recorded.
- No algorithm migration rescues a key that leaked. Key custody stays the first problem.
