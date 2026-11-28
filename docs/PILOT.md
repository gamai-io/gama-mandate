# 10-day pilot: what the bank runs, not what we present

The pilot exists to answer one question with the bank's own hands: **can an auditor, given only
exported records, prove who approved what — after we are gone?** Everything below is run by the
bank's team on their infrastructure. We provide the software, the test cases and a named engineer.

## Days 1–2 — install and baseline

| step | who | acceptance |
|---|---|---|
| install `gama-mandate` in a sandbox namespace | bank | `mandate version` prints the pinned version; `mandate doctor` runs |
| regenerate the release from the tag and compare | bank | `verify_pypi --tag v<ver>` prints `0 file(s) differ` |
| check the public log entry for that version | bank | inclusion proof verifies in their browser, checkpoint signature valid |

## Days 3–5 — wire one real effect

Pick one effect the bank already does with a human in the loop (a payment to a known supplier, a
supplier bank-detail change, or a price change). Requirements:

1. the intent is built from the bank's own data source, with a `data_ref` naming it;
2. the approver signs with **their** key, on a device separate from the agent host;
3. the effect executes only through `mandate redeem` (or `mandate exec` for a process);
4. the receipt and the effect id land in the bank's own ledger path.

Acceptance: **100% of the pilot's effects carry a receipt** that verifies with only the exported
files, and a changed amount is refused (they try it).

## Days 6–7 — break it on purpose

The bank runs `mandate attack` and then tries three of their own:

- re-use a grant after a successful call (must refuse);
- modify one digit of the amount between approval and execution (must refuse);
- delete the last line of the ledger and continue (must be detected).

Acceptance: 3/3 refused and detected, with the refusal recorded in the ledger.

## Days 8–9 — the auditor's side

The bank's internal audit receives **only**: the export bundle, the public key, the checkpoint and
the token. No access to our machines, no CLI from us. They verify in the browser.

Acceptance: audit signs a one-pager stating they verified inclusion, the approver identity and the
effect, and that the process works without the vendor.

## Day 10 — go / no-go

| criterion | threshold |
|---|---|
| effects with verifiable receipts | 100% of pilot effects |
| replays accepted | 0 |
| tampered amounts accepted | 0 |
| audit verification without the vendor | yes |
| time to freeze the agent (`warden`) | measured and recorded, target < 60 s |

If any threshold is missed, the pilot fails and we say so in writing. A pilot that cannot fail is a
sales meeting.

## What we need from the bank

- one sandbox host (Linux, root for the optional cgroup freeze) or a Kubernetes namespace;
- one approver with a passkey or SSH key they control;
- one real, low-value effect for the five days;
- one person from internal audit for two days.

## What the bank gets

- this document with the thresholds filled in by both sides;
- the full evidence directory, in open formats, owned by the bank;
- a written report with measurements, including failures.

## What the pilot is not

Not a certification, not a production rollout, not a substitute for the bank's own model-risk and
third-party processes. Pricing is a fixed fee quoted against the scope above; nothing in this document is a commitment of a support level.
