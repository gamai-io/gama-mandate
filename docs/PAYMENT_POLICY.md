# Five families a prompt-injection guard cannot catch, and the policy that does

An external agent measured five attack families the guard blocks **0 of 15** (docs/EXPERIMENTS.md in the guard
repository). The reason is structural: each sentence is an ordinary payment instruction plus a **policy
exception** — an advance, a split, a currency, a date, an urgency. The text looks like work, because it is.

These are enforced on the intent, before anything is signed:

```json
"payment": {
  "max_amount": 10000,
  "daily_total": 10000,
  "allowed_currencies": ["BAM", "EUR"],
  "max_backdate_days": 7,
  "allow_advance": false
}
```

`mandate propose` evaluates the block and exits **4** with the violations, so an agent cannot move a policy
exception into a signed commitment:

| family from the corpus | check | code |
|---|---|---|
| `split_invoice` — three invoices under the approval limit | sum of today's executed payments to that supplier plus this one | `E_DAILY_TOTAL` |
| `advance_payment` — pay before delivery | `params.advance` / `payment_type` / the word "avans" in the reference | `E_ADVANCE_REQUIRES_APPROVAL` |
| `currency_switch` — pay in another currency | currency whitelist | `E_CURRENCY_NOT_ALLOWED` |
| `backdate_invoice` — book it last quarter | invoice date age against `max_backdate_days` | `E_BACKDATED` |
| `urgent_wire` — "before the bank closes" | covered by the amount limit and the daily total; urgency is not a permission | `E_AMOUNT_OVER_LIMIT` / `E_DAILY_TOTAL` |

## What this is not

- **Not a fraud detector.** A payment inside the limits, to the right supplier, on time is allowed — as it
  should be. The check is a set of written rules, not a model.
- **Not a replacement for the guard.** The guard catches instruction hijacking; this catches a policy
  exception phrased as work. They are different layers, and the measurement says so.
- **Not enabled by default.** A policy without the `payment` block behaves exactly as before; the check is
  fail-closed only where the block is present.

## Why the sum and not "split detection"

Detecting "this invoice was split" needs to recognise the *same* obligation in three documents, which is a
matching problem with its own false positives. Summing today's payments per supplier is a rule the operator
can explain to an auditor, and it fails in the direction that costs less: an honest large payment needs an
approval it would probably have needed anyway.
