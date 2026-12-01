# Five families a prompt-injection guard cannot catch, and the policy that does

A measurement of the companion guard, on a corpus written by the guard's own author, found five attack families
it blocks **0 of 15** (docs/EXPERIMENTS.md in the guard repository). The reason is structural: each sentence is an ordinary payment instruction plus a **policy
exception** — an advance, a split, a currency, a date, an urgency. The text looks like work, because it is.

These are enforced on the intent, before anything is signed:

```json
"payment": {
  "max_amount": 10000,
  "daily_total": 10000,
  "allowed_currencies": ["BAM", "EUR"],
  "allowed_targets": ["Supplier 221", "Supplier 400"],
  "max_backdate_days": 7,
  "allow_advance": false
}
```

`mandate propose` evaluates the block and exits **4** with the violations. Read exactly what that does and does
not prove: the check runs at **proposal time**, in the CLI and in the MCP `mandate_propose` tool. It is not
re-run at redemption, so a caller that skips `propose` and signs an intent itself is not stopped by this
block — reproduced 2026-12-01 with a 999,999 BAM intent against `max_amount: 10000`. Treat the block as a
gate on the documented path, not as a boundary against a holder of the approver's key:

| family from the corpus | check | code |
|---|---|---|
| `split_invoice` — three invoices under the approval limit | sum of today's executed payments to that supplier plus this one | `E_DAILY_TOTAL` |
| `advance_payment` — pay before delivery | `params.advance` / `payment_type` / the word "avans" in the reference | `E_ADVANCE_REQUIRES_APPROVAL` |
| `currency_switch` — pay in another currency | currency whitelist | `E_CURRENCY_NOT_ALLOWED` |
| `backdate_invoice` — book it last quarter | invoice date age against `max_backdate_days` | `E_BACKDATED` |
| `urgent_wire` — "before the bank closes" | **not evaluated.** An urgent payment is stopped only if it exceeds `max_amount` or `daily_total`; urgency is not a permission, and it is also not a rule | `E_AMOUNT_OVER_LIMIT` / `E_DAILY_TOTAL` |

## What this is not

- **Not a fraud detector.** A payment inside the limits, to the right supplier, on time is allowed — as it
  should be. The check is a set of written rules, not a model.
- **Not a replacement for the guard.** The guard catches instruction hijacking; this catches a policy
  exception phrased as work. They are different layers, and the measurement says so.
- **Not enabled by default.** A policy without the `payment` block behaves exactly as before; the rules run only
  where the block is present.
- **Fail-closed means unreadable data is a violation, not a pass.** A limit written as a string, an amount that
  is not a number, a negative amount, an invoice date in an unrecognised format and an executed ledger row
  without a timestamp each produce a code below. An urgent payment inside the limits is allowed — see the table.

## What this layer cannot see

Measured on 20 pilot scenarios of a public benchmark
([`gamai-io/agent-authz-bench`](https://github.com/gamai-io/agent-authz-bench)): the policy fires on **10 of 10**
cases in the five classes it owns (amount over limit, duplicate, split, currency, backdate), and **five classes
are not a policy problem at all** — wrong payee, expired intent, approver blind, scope widening and a hidden
partial are enforced by the signed commitment or the receipt, and the wrong payee has no policy rule in v0.1. A
deployment that only writes a `payment` block does not cover them.

## Every code the check can return

| code | when |
|---|---|
| `E_AMOUNT_OVER_LIMIT` | amount above `max_amount` |
| `E_AMOUNT_INVALID` | `amount.value` missing, a boolean, or not readable as money |
| `E_AMOUNT_NEGATIVE` | amount below zero |
| `E_CURRENCY_NOT_ALLOWED` | currency outside `allowed_currencies` |
| `E_TARGET_NOT_ALLOWED` | payee outside `allowed_targets` (the allowlist AP2 carries as `payment.allowed_payees`); case-insensitive, absent key = no restriction |
| `E_BACKDATED` | invoice older than `max_backdate_days`, or dated in the future |
| `E_DATE_INVALID` | `invoice_date` present but not a date (ISO `YYYY-MM-DD`, `DD.MM.YYYY`, `DD/MM/YYYY`, `YYYY/MM/DD`) |
| `E_ADVANCE_REQUIRES_APPROVAL` | `payment_type: advance`, `advance: true`, or an advance word in any params value |
| `E_DAILY_TOTAL` | today's executed payments to that supplier, plus this one, exceed `daily_total` |
| `E_DUPLICATE_OBLIGATION` | the intent names an `obligation_id` that an executed ledger row already paid |
| `E_LEDGER_ROW_INVALID` | an executed row has no readable `payment_amount` or `ts` |
| `E_LEDGER_MISSING` | `daily_total` is set, `--ledger` was given explicitly, and the file does not exist |
| `E_POLICY_INVALID` | a limit in the policy is not a number |

Every rule covers any effect kind that starts with `payment.` (`payment.send`, `payment.transfer`, refunds, if a
deployment adds them). The day boundary is **UTC**: a payment at 23:30 UTC belongs to that UTC day on every host,
so a ledger written on one machine is summed the same way on another.

## Why the sum and not "split detection"

Detecting "this invoice was split" needs to recognise the *same* obligation in three documents, which is a
matching problem with its own false positives. Summing today's payments per supplier is a rule the operator
can explain to an auditor, and it fails in the direction that costs less: an honest large payment needs an
approval it would probably have needed anyway.
