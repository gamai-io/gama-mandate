#!/usr/bin/env python3
"""Read ONE supplier invoice from the ERP and turn it into a mandate proposal. Read-only.

This is the first step of the pilot: the agent does not pay, does not write, and does not need a
credential to the ERP beyond SELECT permission. It reads the newest incoming invoice (`vkalk`), builds
the canonical intent a human would sign, and prints the commitment - so the approver can see that the
number on the screen is the number in the commitment.

    python3 tools/erp_propose.py --show-sql
    python3 tools/erp_propose.py --dsn-env            # reads GAMA_SQL_SERVER/USER/PASSWORD/DB
    python3 tools/erp_propose.py --sample tools/erp_sample.json --out /tmp/intent.json
    python3 tools/erp_propose.py --invoice 4471

Read-only is enforced twice, and honestly:
  1. the only SQL this tool can emit is the SELECT below - anything else raises before connecting;
  2. for a real guarantee, connect as a login that only has `db_datareader` on the database; the
     tool cannot prove the server is not granting more, and says so.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys

SELECT_INVOICE = """
SELECT TOP (1)
       RTRIM(k.brkalk)                          AS kalk,
       CONVERT(varchar(10), k.datum, 120)       AS datum,
       RTRIM(k.brfakture)                       AS faktura,
       CONVERT(varchar(10), k.datfakture, 120)  AS datfakture,
       RTRIM(k.konto)                           AS konto,
       REPLACE(REPLACE(RTRIM(d.naziv), CHAR(13), ''), CHAR(10), '') AS dobavljac,
       k.fakvr                                  AS neto,
       k.ipdv                                   AS pdv,
       RTRIM(k.sifval)                          AS valuta,
       k.fakvrval                               AS neto_valuta
FROM vkalk k
LEFT JOIN dobav d ON RTRIM(d.konto) = RTRIM(k.konto)
WHERE ISNULL(k.pocstanje, 0) = 0
  AND {invoice_filter}
ORDER BY k.datum DESC, k.idbroj DESC
"""

CURRENCY = {"KM": "BAM", "BAM": "BAM", "EUR": "EUR", "USD": "USD", "HRK": "EUR", "RSD": "RSD"}


class ReadOnlyViolation(Exception):
    pass


def check_select(sql: str) -> str:
    """The tool refuses to run anything that is not a single SELECT/WITH statement."""
    text = sql.strip()
    if not re.match(r"(?is)^(select|with)\b", text):
        raise ReadOnlyViolation("only SELECT/WITH is allowed, got: %s" % text[:40])
    if re.search(r"(?is);\s*\w", text):
        raise ReadOnlyViolation("more than one statement in one call")
    banned = ("insert", "update", "delete", "merge", "exec", "execute", "drop", "alter",
              "create", "truncate", "grant", "revoke", "into ")
    lowered = text.lower()
    for word in banned:
        if re.search(r"\b%s\b" % word, lowered):
            raise ReadOnlyViolation("statement contains %r" % word)
    return text


def money(value) -> float:
    return round(float(value or 0), 2)


def to_intent(row: dict) -> dict:
    """One invoice row -> the canonical intent. The gross amount is what a payment moves."""
    missing = [key for key in ("faktura", "dobavljac", "neto") if row.get(key) in (None, "")]
    if missing:
        raise ValueError("invoice row lacks %s" % ", ".join(missing))
    currency = CURRENCY.get(str(row.get("valuta") or "").strip().upper(),
                            str(row.get("valuta") or "").strip().upper() or "BAM")
    gross = money(row.get("neto")) + money(row.get("pdv"))
    kalk = str(row.get("kalk") or "").strip()
    faktura = str(row.get("faktura")).strip()
    digest = hashlib.sha256(("%s|%s|%.2f" % (kalk, faktura, gross)).encode()).hexdigest()[:16]
    return {
        "v": 1,
        "actor": {"agent": "erp-reader", "session": "erp:" + (kalk or faktura)},
        "effect": {
            "kind": "payment.send",
            "target": str(row.get("dobavljac")),
            "amount": {"value": gross, "currency": currency},
            "params": {
                "ref": faktura,
                "kalk": kalk,
                "invoice_date": row.get("datfakture") or "",
                "supplier_konto": str(row.get("konto") or ""),
                "net": money(row.get("neto")),
                "vat": money(row.get("pdv")),
            },
            "revert": "reverse_transfer",
        },
        "requested_by": "erp-reader",
        "nonce": "erp-" + digest,
        "provenance": [
            {"type": "data_ref", "source": "erp:vkalk:%s" % (kalk or faktura)},
            {"type": "data_ref", "source": "erp:dobav:%s" % str(row.get("konto") or "")},
        ],
    }


def read_row(args) -> dict:
    if args.sample:
        with open(args.sample, encoding="utf-8") as fh:
            return json.load(fh)
    import pymssql  # imported only when a connection is needed

    sql = check_select(SELECT_INVOICE.format(
        invoice_filter=("RTRIM(k.brfakture) = %s" if args.invoice
                        else "1 = 1")))
    if args.show_sql:
        print(sql)
    if not (args.server and args.db and args.user):
        raise SystemExit("set --server/--db/--user (or GAMA_SQL_SERVER/DB/USER); "
                         "the tool has no built-in installation")
    password = os.environ.get(args.password_env)
    if not password:
        raise SystemExit("no password in %s (put the login there, not on the command line)"
                         % args.password_env)
    conn = pymssql.connect(server=args.server, port=args.port, user=args.user,
                           password=password, database=args.db, tds_version="7.0",
                           timeout=30, login_timeout=15)
    try:
        cursor = conn.cursor(as_dict=True)
        cursor.execute(sql, (args.invoice,) if args.invoice else ())
        row = cursor.fetchone()
    finally:
        conn.close()
    if not row:
        raise SystemExit("no incoming invoice matched")
    return {key: (row.get(key) if not isinstance(row.get(key), str) else row.get(key).strip())
            for key in row}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", default=os.environ.get("GAMA_SQL_SERVER", ""),
                    help="SQL Server host; also GAMA_SQL_SERVER. No default: an address here would be "
                         "one installation's, not yours")
    ap.add_argument("--port", type=int, default=int(os.environ.get("GAMA_SQL_PORT", "1433")))
    ap.add_argument("--db", default=os.environ.get("GAMA_SQL_DB", ""),
                    help="database; also GAMA_SQL_DB")
    ap.add_argument("--user", default=os.environ.get("GAMA_SQL_USER", ""),
                    help="login with SELECT only; also GAMA_SQL_USER")
    ap.add_argument("--password-env", default="GAMA_SQL_PASSWORD",
                    help="name of the environment variable holding the password")
    ap.add_argument("--invoice", default=None, help="supplier invoice number to read")
    ap.add_argument("--sample", default=None, help="read this JSON row instead of the database")
    ap.add_argument("--show-sql", action="store_true")
    ap.add_argument("--out", default=None, help="write the intent here")
    ap.add_argument("--propose", action="store_true",
                    help="also print the mandate proposal (commitment + render)")
    args = ap.parse_args()

    row = read_row(args)
    intent = to_intent(row)
    print(json.dumps({"invoice": row, "intent": intent}, indent=1, ensure_ascii=False))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(intent, fh, indent=1, ensure_ascii=False)
            fh.write("\n")
    if args.propose:
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from mandate import core
        proposal = core.propose(intent)
        print(json.dumps({"proposal_id": proposal["proposal_id"],
                          "commitment": proposal["commitment"],
                          "render": proposal["render"]}, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
