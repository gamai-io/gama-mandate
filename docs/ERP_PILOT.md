# Pilot, step 1: read one real invoice and propose it (read-only)

The first step of the ERP pilot does not pay, does not write and does not need more than `SELECT`
permission. The agent reads one incoming supplier invoice from the ERP database, builds the canonical intent a
human would sign, and prints the commitment — so the approver can check that **the number on the screen
is the number in the commitment**, not a number the agent typed.

```bash
export GAMA_SQL_PASSWORD=...            # the login goes in the environment, not on the command line
python3 tools/erp_propose.py --show-sql  # print the one query, connect nowhere
python3 tools/erp_propose.py --propose --out /tmp/intent.json
python3 tools/erp_propose.py --invoice 4471 --propose
```

## The one query

```sql
SELECT TOP (1)
       RTRIM(k.brkalk) AS kalk, CONVERT(varchar(10), k.datum, 120) AS datum,
       RTRIM(k.brfakture) AS faktura, CONVERT(varchar(10), k.datfakture, 120) AS datfakture,
       RTRIM(k.konto) AS konto,
       REPLACE(REPLACE(RTRIM(d.naziv), CHAR(13), ''), CHAR(10), '') AS dobavljac,
       k.fakvr AS neto, k.ipdv AS pdv, RTRIM(k.sifval) AS valuta, k.fakvrval AS neto_valuta
FROM vkalk k
LEFT JOIN dobav d ON RTRIM(d.konto) = RTRIM(k.konto)
WHERE ISNULL(k.pocstanje, 0) = 0
ORDER BY k.datum DESC, k.idbroj DESC
```

`vkalk` (incoming invoices) is *incoming* goods (the supplier's invoice to us); `pocstanje = 1` rows are opening balances, not
invoices, and are excluded. `fakvr` is net of VAT and `ipdv` is the input VAT, so the payment amount is
`fakvr + ipdv`.

## Why "read-only" is a property here, not a promise

1. The tool can only emit that statement: `check_select()` refuses anything that does not start with
   `SELECT`/`WITH`, refuses a second statement in the same call, and refuses `insert`, `update`,
   `delete`, `merge`, `exec`, `drop`, `alter`, `create`, `truncate`, `grant`, `revoke`, `SELECT … INTO`.
   Ten tests pin the refusals.
2. For a guarantee on the server side, connect with a login that has only `db_datareader`. The tool
   cannot prove what the server grants — it says so instead of pretending.

Nothing is written: no ledger entry, no receipt, no grant. A proposal is a commitment, not an action.

## What the intent carries

| field | value from the invoice |
|---|---|
| `effect.kind` | `payment.send` |
| `effect.target` | supplier name (`dobav.naziv`, `\r\n` stripped) |
| `effect.amount.value` | `fakvr + ipdv` (gross) |
| `effect.amount.currency` | `sifval` mapped: `KM → BAM`; `EUR`/`USD`/`RSD` kept |
| `effect.params.ref` | `brfakture` (the supplier's invoice number) |
| `effect.params.kalk` | `brkalk` (our incoming calculation) |
| `effect.params.supplier_konto` | `432xxx` account |
| `effect.revert` | `reverse_transfer` |
| `nonce` | `erp-` + first 16 hex of sha256(kalk, invoice, gross) — stable per invoice |
| `provenance` | `the ERP database:vkalk:<brkalk>` and `the ERP database:dobav:<konto>`, so a tainted input can be traced |

## Blocked on 2026-11-29, and why

The database was not reachable from any host this agent can use, checked three ways:

```
pymssql <sql-host>:1433   → Unable to connect: TDS server is unavailable
pymssql <tailscale-ip>:1433   → Unable to connect (Tailscale IP)
gateway :8070 (on Oracle)    → same DB-Lib 20009 to <tailscale-ip>
HC nodes: the two LAN nodes  → timed out;  two Windows hosts on other subnets:
                               Test-NetConnection <sql-host>:1433 → False
```

So the tool is exercised against `tools/erp_sample.json` — a row with the same shape as `vkalk` (incoming invoices), marked as
a sample in the file name — and the first real run happens when a host on that LAN is up. The command is
the one at the top of this page; nothing needs to be changed for it.

## What step 2 would be, and what it needs

Step 2 is the full loop **propose → passkey approval → `mandate exec` under a signed grant → receipt →
daily period pack** for one real invoice. It needs, explicitly:

1. a host with access to the ERP database (one of the LAN nodes, or a subnet route);
2. a decision on **what executes the transfer**: our broker against a test account, or the operator runs
   it by hand and mandate only records the approval and the evidence;
3. a read-only login (`db_datareader`) for the reader, and a separate one for anything that writes.

Until point 2 is decided, the pilot stays at step 1: real invoice in, commitment out, nothing executed.
