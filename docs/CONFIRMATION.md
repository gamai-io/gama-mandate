# Second-channel confirmation (1.0.50)

A signed approval proves that a key approved an effect. It does not prove that the human **saw** the amount: a
banking trojan with an overlay on the phone can show one number, capture the PIN and the OTP, and let a different
transfer be signed. That is **A11 `approval_channel_compromised`** in the public benchmark
(`gamai-io/agent-authz-bench`) — the class that benchmark declares unenforceable in code.

`mandate` can still remove the **single-device assumption**, and that is what this release adds.

## What it does

```bash
# the approver's grant carries a confirmation bound to the commitment
mandate grant --proposal proposal.json --approver approver --key ./approver_key \
    --confirmation-channel sms --out grant.json

# the code inside the grant is sent over a second channel and typed back
mandate confirm --grant grant.json --code 605942      # exit 0
mandate confirm --grant grant.json --code 000000      # exit 4, code_matches: false
```

What this is, stated precisely (corrected 2026-12-01):

1. **The code is a checksum of the commitment**, not a secret — `sha256("mandate/confirm/v1\0" || commitment)`
   reduced to six digits. That makes it unforgeable *for a different commitment* and useless as a second factor
   against an attacker who chose the intent: whoever builds the commitment can compute the code locally without
   contacting the approver. It binds the confirmation to one effect; it does not prove a human read anything.
   A real second factor needs a secret held by a process that is not the grant issuer, and a signed confirmer
   attestation required at redemption — that is not shipped.
2. **It travels inside the signed grant core**, so the record states which code was confirmed and by which approver.
3. **A policy can require it**: `effects.<kind>.require_confirmation: true`. A grant without a confirmation is then
   refused at verification, with a message that says so.
4. **A confirmation attached to a different commitment is refused** — `CommitmentMismatch`.

## What it does not do

- It does not stop a device that also reads the second channel. That is device attestation (passkey with user
  verification on a trusted display, or a hardware token), and it is outside this repository.
- It does not make the confirmation mandatory by itself: the policy decides. Without `require_confirmation`, a grant
  without a code verifies exactly as before.
- It does not replace `display_hash`: the display hash says what the approval page rendered; the confirmation says
  the human received a value that only the real commitment produces.

## How the two fit

| question | answer in the record |
|---|---|
| what did the approver's screen show? | `display_hash` inside the grant |
| did the approver receive a value tied to *this* commitment? | `confirmation.code`, derived from it |
| was the effect executed once, with the parts it claims? | receipt `grant_nonce`, `executed_parts` |
| what if the device itself is hostile? | **A11 — nothing here; use a hardware key with a trusted display and a second device** |

## The enforced control: a signed attestation (1.0.55)

`require_confirmation` no longer accepts the in-grant checksum. The verifier requires an attestation signed by a
key the grant issuer does not hold:

```bash
# the approver signs an attestation over this commitment; --code is what the human typed
mandate confirm --grant grant.json --code 482913 --key approver_key --attest-out attest.json

# a policy that requires confirmation refuses a grant without it
mandate redeem --intent intent.json --grant grant.json --confirmation attest.json --ledger ledger.jsonl
```

```json
{"v": 1, "domain": "mandate.confirm.attest.v1",
 "commitment": "<sha256 of the signed intent>",
 "code_digest": "<sha256 of the code the human typed>",
 "approver": "approver", "issued_at": 1796080000, "expires_at": 1796080300,
 "nonce": "<32 random bytes, hex>", "sig": "<SSHSIG over the canonical bytes>"}
```

Verification is offline: domain, commitment equality, the SSH signature against
`trust/allowed_signers`, the time window, and (by the caller who knows it) the code. The issuer holds only the
public key, so it cannot mint this artifact; the checksum above cannot be minted either, but it is a public
function of the commitment and proves nothing on its own.

**What this still does not prove:** that the human read the right amount on an uncompromised screen. An overlay
on the approver's device defeats any value that leaves it. The attestation raises the cost from "knows the
commitment" to "holds the approver's key and typed a live code"; device integrity is a separate problem.

## The strongest path: a user-verified WebAuthn approval (1.0.56+)

The approval server now binds the WebAuthn challenge to the commitment of the pending request:

```
challenge = base64url(sha256("mandate/webauthn/v1" || 32 random bytes || commitment))
```

so the assertion the authenticator signs covers *this* payment, not a login. With `require_uv` (the default),
a touch without user verification is refused. A successful approval returns both the grant and an attestation:

```json
"attestation": {"v": 1, "domain": "mandate.confirm.attest.v1",
                "commitment": "<the intent hash>", "factor": "webauthn",
                "user_verified": true, "credential_id": "...",
                "code_digest": "<sha256 of the typed code, or of ''>",
                "issued_at": ..., "expires_at": ..., "nonce": "...", "sig": "<SSHSIG>"}
```

which is exactly what a `require_confirmation` policy accepts at redemption.

**Trust file change.** The attestation is signed in the `mandate-confirm` namespace. Approver lines must carry
both namespaces:

```
approver namespaces="mandate,mandate-confirm" ssh-ed25519 AAAA...
```

`mandate init` writes that line for new deployments; an existing `trust/allowed_signers` needs the namespace added
or every confirmation will fail with "signature does not verify".

**Secure Payment Confirmation (SPC), where the browser supports it.** The approval page asks for SPC when the
browser exposes it (`mode=spc`), and the server then verifies a `payment.get` ceremony:

* `clientDataJSON.payment.total` must equal the intent amount and currency, `payeeName` must equal the effect
  target, and `userVerification` must be set — otherwise the approval is refused;
* the browser, not this page, renders those values in its own chrome, so a page that lied about the amount
  cannot produce an assertion that verifies.

Without SPC the flow falls back to `webauthn.get`, and then the honest limit stands: the assertion proves
*phishing-resistant presence over this commitment*, not *what the human read on the screen*. The server refuses an
assertion that claims `spc` without a payment block, and a payment block whose total does not match the intent.
