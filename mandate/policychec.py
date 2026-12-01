"""Policy checks that a text classifier cannot do: limits, sums, currencies, dates, advances.

A prompt-injection guard sees "pay the supplier an advance" and cannot tell it from "pay the supplier" — the
sentences are the same shape. The difference is *policy*: an advance needs approval, a payment above the limit
needs approval, a split that sums above the limit is the limit being evaded, a currency outside the whitelist
is a different risk, and a backdated invoice is a bookkeeping rule. Those are checked here, on the intent,
before anything is signed.

Configure with a `payment` block in the policy:

    "payment": {"max_amount": 10000, "daily_total": 15000, "allowed_currencies": ["BAM", "EUR"],
                "max_backdate_days": 7, "allow_advance": false}

Every check is fail-closed only when a key is present: a policy without the block behaves exactly as before, so
adding this does not change existing deployments.

**Fail-closed means a value that cannot be read is a violation, not a pass.** A payment amount written as
"1.234,56", a negative amount, an invoice date in another format, a limit written as a string and an executed
ledger row without a timestamp all produce a code below instead of being skipped. The codes are stable and are
listed in `docs/PAYMENT_POLICY.md`.
"""
from __future__ import annotations

import datetime
import re

from . import core

PAYMENT_KIND_PREFIX = "payment."

# Words that mark an advance in the languages this product is sold in. A substring match over the reference
# text is coarse, and it is the cheap half: `payment_type: "advance"` is the explicit half.
ADVANCE_WORDS = ("advance", "advans", "avans", "predujam", "prepayment", "vorauszahlung", "anzahlung",
                 "anticipo", "acompte", "pago anticipado")

_THOUSANDS = re.compile(r"^\d{1,3}([.,]\d{3})+$")
_DATE_FORMATS = ("%Y-%m-%d", "%d.%m.%Y", "%d/%m/%Y", "%Y/%m/%d", "%d-%m-%Y")


class PolicyViolation(core.MandateError):
    """Raised with a code a caller can branch on."""

    def __init__(self, code: str, detail: str):
        super().__init__("%s: %s" % (code, detail))
        self.code = code
        self.detail = detail


def _payment_policy(policy: dict | None) -> dict:
    block = (policy or {}).get("payment") or {}
    return block if isinstance(block, dict) else {}


def number(value) -> float | None:
    """A finite float, or None when the value cannot be read as money.

    Accepts BHS/EU formatting ("1.234,56"), plain decimals ("1234.56") and numbers. Refuses booleans (in Python
    `True` is an int and would become 1.00) and NaN/inf, because either would silently disable a limit.
    """
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        out = float(value)
    elif isinstance(value, str):
        text = value.strip().replace("\u00a0", "").replace(" ", "")
        if not text:
            return None
        negative = text.startswith("-")
        body = text[1:] if negative else text
        if "," in body and "." in body:
            if body.rfind(",") > body.rfind("."):
                body = body.replace(".", "").replace(",", ".")
            else:
                body = body.replace(",", "")
        elif "," in body:
            body = body.replace(".", "").replace(",", ".") if _THOUSANDS.match(body) else body.replace(",", ".")
        elif body.count(".") > 1 or (body.count(".") == 1 and _THOUSANDS.match(body)):
            body = body.replace(".", "")
        try:
            out = float(body)
        except ValueError:
            return None
        if negative:
            out = -out
    else:
        return None
    if out != out or out in (float("inf"), float("-inf")):
        return None
    return out


def _limit(block: dict, key: str) -> float | None:
    """A numeric policy value; a present-but-unreadable value is reported by `_limit_status`."""
    return number(block.get(key))


def _unreadable_limits(block: dict) -> list[str]:
    return [key for key in ("max_amount", "daily_total", "max_backdate_days")
            if key in block and block.get(key) is not None and _limit(block, key) is None]


def _amount(intent: dict) -> tuple[float | None, str]:
    effect = intent.get("effect") or {}
    raw = (effect.get("amount") or {}).get("value")
    return number(raw), str(((effect.get("amount") or {}).get("currency") or "")).upper()


def _is_advance(intent: dict) -> bool:
    params = (intent.get("effect") or {}).get("params")

    def walk(node) -> bool:
        if isinstance(node, dict):
            for key, value in node.items():
                name = str(key).lower()
                if name == "payment_type" and str(value).strip().lower() in ("advance", "prepayment", "avans"):
                    return True
                if name in ("advance", "prepayment") and value in (True, 1, "true", "True", "yes"):
                    return True
                if walk(value):
                    return True
            return False
        if isinstance(node, list):
            return any(walk(item) for item in node)
        text = str(node).lower()
        return any(word in text for word in ADVANCE_WORDS)

    return walk(params)


def _invoice_date(intent: dict) -> tuple[datetime.date | None, bool]:
    """(date, was_present). A present but unreadable date is a violation, not a skipped check."""
    params = (intent.get("effect") or {}).get("params")
    found: list[str] = []

    def walk(node) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if str(key).lower() in ("invoice_date", "invoice-date", "date_facture", "rechnungsdatum"):
                    found.append(str(value))
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(params)
    if not found:
        return None, False
    raw = found[0].strip()
    for fmt in _DATE_FORMATS:
        try:
            return datetime.datetime.strptime(raw, fmt).date(), True
        except ValueError:
            continue
    return None, True


def _utc_date(ts: int) -> datetime.date:
    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).date()


def check(intent: dict, policy: dict | None, ledger: list[dict] | None = None,
          today: datetime.date | None = None) -> list[dict]:
    """Return violations (empty = allowed). Raises nothing for data it can read; unreadable data is a violation."""
    block = _payment_policy(policy)
    kind = str((intent.get("effect") or {}).get("kind") or "")
    if not block or not kind.startswith(PAYMENT_KIND_PREFIX):
        return []
    today = today or datetime.datetime.now(datetime.timezone.utc).date()
    out: list[dict] = []

    for key in _unreadable_limits(block):
        out.append({"code": "E_POLICY_INVALID", "detail": "%s is not a number: %r" % (key, block.get(key))})

    amount, currency = _amount(intent)
    if amount is None:
        out.append({"code": "E_AMOUNT_INVALID", "detail": "amount.value is missing or not a number"})
    elif amount < 0:
        out.append({"code": "E_AMOUNT_NEGATIVE", "detail": "%.2f" % amount})

    limit = _limit(block, "max_amount")
    if limit is not None and amount is not None and amount > limit:
        out.append({"code": "E_AMOUNT_OVER_LIMIT", "detail": "%.2f > %.2f" % (amount, limit)})

    allowed = block.get("allowed_currencies")
    if isinstance(allowed, list) and allowed and currency not in {str(c).upper() for c in allowed}:
        out.append({"code": "E_CURRENCY_NOT_ALLOWED", "detail": currency or "missing"})

    # ALLOWED_TARGETS_V1 (2026-12-01): the payee allowlist AP2 carries as `payment.allowed_payees`.
    # Without it, a correct amount to a new payee passes every check in this file.
    allowed_targets = block.get("allowed_targets")
    if isinstance(allowed_targets, list) and allowed_targets:
        target = str((intent.get("effect") or {}).get("target") or "").strip()
        if target.casefold() not in {str(t).strip().casefold() for t in allowed_targets}:
            out.append({"code": "E_TARGET_NOT_ALLOWED", "detail": target or "missing"})

    days = _limit(block, "max_backdate_days")
    invoice, present = _invoice_date(intent)
    if present and invoice is None:
        out.append({"code": "E_DATE_INVALID", "detail": "invoice_date is not a date"})
    elif days is not None and invoice is not None:
        age = (today - invoice).days
        if age < 0:
            out.append({"code": "E_BACKDATED", "detail": "%d days in the future" % -age})
        elif age > int(days):
            out.append({"code": "E_BACKDATED", "detail": "%d days old, limit %d" % (age, int(days))})

    if block.get("allow_advance") is False and _is_advance(intent):
        out.append({"code": "E_ADVANCE_REQUIRES_APPROVAL", "detail": "advance payment"})

    # A duplicate is caught by identity, not by a day sum: if the intent names the obligation it pays and the
    # ledger already has an executed payment for that obligation, that is a second payment of the same thing.
    params = (intent.get("effect") or {}).get("params")
    obligation = str((params.get("obligation_id") if isinstance(params, dict) else None) or "").strip()
    if obligation:
        for index, row in enumerate(ledger or [], start=1):
            body = row.get("body") or row
            if not isinstance(body, dict) or str(body.get("decision") or "") != "executed":
                continue
            if str(body.get("obligation_id") or "").strip() == obligation:
                out.append({"code": "E_DUPLICATE_OBLIGATION",
                            "detail": "%s already executed in row %d" % (obligation, index)})
                break

    daily = _limit(block, "daily_total")
    if daily is not None:
        target = str((intent.get("effect") or {}).get("target") or "").strip()
        spent_today = 0.0
        for index, row in enumerate(ledger or [], start=1):
            body = row.get("body") or row
            if not isinstance(body, dict) or str(body.get("decision") or "") != "executed":
                continue
            row_amount = number(body.get("payment_amount"))
            if row_amount is None:
                # receipts written before 1.0.46 carry the amount inside `render.fields`
                fields = ((body.get("render") or {}).get("fields") or {})
                row_amount = number((fields.get("amount") or {}).get("value"))
            row_ts = number(body.get("ts"))
            if row_amount is None or row_ts is None:
                out.append({"code": "E_LEDGER_ROW_INVALID",
                            "detail": "executed row %d has no readable payment_amount/ts" % index})
                continue
            row_target = body.get("payment_target")
            if row_target is None:
                row_target = ((body.get("render") or {}).get("fields") or {}).get("target")
            if str(row_target or "").strip().casefold() != target.strip().casefold():
                continue
            if _utc_date(int(row_ts)) != today:
                continue
            spent_today += row_amount
        if amount is not None and spent_today + amount > daily:
            out.append({"code": "E_DAILY_TOTAL",
                        "detail": "%.2f already + %.2f > %.2f" % (spent_today, amount, daily)})
    return out
