# Threat model

What this package protects, what it does not, and which control answers which failure.

## Assets

| asset | why it matters | where it lives |
|---|---|---|
| approver private key | whoever holds it can approve money movements | `~/.ssh/id_*` or hardware token — **never** on the agent host |
| grant | the one-time authorisation an agent redeems | signed file, short `not_after` |
| receipt | the record that says what was executed | JSON, signed, hash-chained |
| revocation list | the way a compromised key stops working | `trust/revoked_signers` |
| policy | what the organisation allows at all | `policy.json`, signed |

## Adversaries

| adversary | capability | control that answers it |
|---|---|---|
| compromised agent | can call tools, cannot read the approver key | grant scope + receipt effect check |
| compromised broker | can execute with a valid grant | effect probe (what changed) + `coverage` field |
| stolen approver key | can sign new grants | revocation list checked at verify; short validity windows |
| malicious approver | signs a grant that exceeds policy | policy check at redeem; `E_*` codes |
| replay of an old grant | reuses a grant | nonce + `not_after` + ledger |
| tampering with a receipt | edits the record | signature + JCS + hash chain |

## What is protected

- **Record integrity**: a receipt that verifies was not edited after signing.
- **Authorisation scope**: an effect outside the grant is rejected at redeem, and the receipt
  says `coverage: enforced` only when the effect was actually captured.
- **Key retirement**: a revoked fingerprint stops verifying, even with a valid signature.
- **Algorithm migration**: signatures can carry Ed25519 and ML-DSA-65 with a `require` policy.

## What is not protected

- A compromised **host** with the approver key on it. The doctor now fails when it finds one,
  but detection is not prevention: use a hardware key or a separate approval service.
- A **broker that lies about the effect** and is the only observer. That is why `coverage`
  is a field, not a footnote: `observed` and `self_reported` are weaker than `enforced`.
- **Key custody after theft.** Revocation bounds the damage; it does not undo a transfer that
  already happened.
- **Side channels** in the verifier (timing, memory). Out of scope until a high-value user
  needs it; do not claim otherwise.

## Deployment rule

The approver key must not exist on the same filesystem as the agent. Recommended shapes:

1. hardware token (YubiKey/PIV) with `ssh-keygen -Y sign`;
2. a separate approval host that signs and returns only the signature;
3. a passkey/WebAuthn approval page that produces the same signature.

`mandate doctor` fails the `key separation` check when a private key under `~/.ssh`
matches a fingerprint in `allowed_signers` — the agent host is not an approval host.
