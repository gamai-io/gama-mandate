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
