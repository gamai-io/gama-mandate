# Verifying a mandate receipt with a verifier that is not mandate

The portfolio audit found four receipt implementations sharing one primitive — JCS canonicalisation, a
SHA-256 digest, and an SSH signature over that digest — and no shared schema. `mandate/interop.py` is the
bridge: it converts a receipt body plus its intent into a **proofgate-runtime** receipt and signs *that* with
the approver's key, keeping the original receipt (and its signature) inside `meta`.

```python
from mandate import interop
converted = interop.to_proofgate(receipt_body, intent, "~/.ssh/approver", "approver")

from proofgate_runtime.receipts import verify_receipt
verify_receipt(converted, require_signature=True, signers_path="trust/allowed_signers")
# {"valid": true, "signed": true, ...}
```

## What this proves, and what it does not

- **Proves:** the claim can be expressed in the other envelope, and a proofgate verifier accepts the
  signature. That is interoperability at the primitive level.
- **Does not prove:** that the two implementations agree on what a receipt *means*. The conversion is a
  mapping chosen here (which fields become `result`, what stays in `meta`); a third party should read
  `proofgate-runtime`'s `docs/INTEROP.md` and the conformance vectors in its `spec/vectors/`.
- **It is a re-signature, not a re-verification.** The output is a new signature over a new payload; the
  mandate signature is preserved as data, not as the thing being checked.

## The honest sentence until the envelopes merge

*Same signature primitive, different payload schemas.* One verifier can check both **after conversion**;
without conversion it cannot. The order that removes that qualifier is in `proofgate-runtime`'s
`docs/INTEROP.md`.
