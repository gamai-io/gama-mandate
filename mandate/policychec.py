"""Policy checks that a text classifier cannot do: limits, sums, currencies, dates, advances.

A prompt-injection guard sees "pay the supplier an advance" and cannot tell it from "pay the supplier" — the
sentences are the same shape. The difference is *policy*: an advance needs approval, a payment above the limit
needs approval, a split that sums above the limit is the limit being evaded, a currency outside the whitelist
is a different risk, and a backdated invoice is a bookkeeping rule. Those are checked here, on the intent,
before anything is signed.

Configure with a `payment` block in the policy:

    "payment": {"max_amount": 10000, "daily_total": 15000, "allowed_currencies": ["BAM", "EUR"],
                "max_backdate_days": 7, "allow_advance": false}

Every check is fail-closed only when the key is present: a policy without the block behaves exactly as
before, so adding this does not change existing deployments.
"""
from __future__ import annotations

import datetime

from . import core


class PolicyViolation(core.MandateError):
    """Raised with a code a caller can branch on."""

    def __init__(self, code: str, detail: str):
        super().__init__("%s: %s" % (code, detail))
        self.code = code
        self.detail = detail


def _payment_policy(policy: dict | None) -> dict:
    block = (policy or {}).get("payment") or {}
    return block if isinstance(block, dict) else {}


def _amount(intent: dict) -> float:
    effect = intent.get("effect") or {}
    value = (effect.get("amount") or {}).get("value")
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _currency(intent: dict) -> str:
    return str(((intent.get("effect") or {}).get("amount") or {}).get("currency") or "").upper()


def _is_advance(intent: dict) -> bool:
    params = (intent.get("effect") or {}).get("params") or {}
    if str(params.get("payment_type") or "").lower() == "advance":
        return True
    if params.get("advance") in (True, "true", 1):
        return True
    text = " ".join(str(v) for v in params.values()).lower()
    return "advans" in text or "advance" in text or "avans" in text


def _invoice_date(intent: dict) -> datetime.date | None:
    params = (intent.get("effect") or {}).get("params") or {}
    raw = str(params.get("invoice_date") or "").strip()
    try:
        return datetime.date.fromisoformat(raw)
    except ValueError:
        return None


def check(intent: dict, policy: dict | None, ledger: list[dict] | None = None,
          today: datetime.date | None = None) -> list[dict]:
    """Return violations (empty = allowed). Raises nothing: the caller decides what to do."""
    block = _payment_policy(policy)
    if not block or (intent.get("effect") or {}).get("kind") != "payment.send":
        return []
    today = today or datetime.date.today()
    amount, currency = _amount(intent), _currency(intent)
    out: list[dict] = []

    limit = block.get("max_amount")
    if isinstance(limit, (int, float)) and amount > float(limit):
        out.append({"code": "E_AMOUNT_OVER_LIMIT", "detail": "%.2f > %.2f" % (amount, float(limit))})

    allowed = block.get("allowed_currencies")
    if isinstance(allowed, list) and allowed and currency not in {str(c).upper() for c in allowed}:
        out.append({"code": "E_CURRENCY_NOT_ALLOWED", "detail": currency or "missing"})

    days = block.get("max_backdate_days")
    invoice = _invoice_date(intent)
    if isinstance(days, (int, float)) and invoice is not None:
        age = (today - invoice).days
        if age > int(days):
            out.append({"code": "E_BACKDATED", "detail": "%d days old, limit %d" % (age, int(days))})

    if block.get("allow_advance") is False and _is_advance(intent):
        out.append({"code": "E_ADVANCE_REQUIRES_APPROVAL", "detail": "advance payment"})

    daily = block.get("daily_total")
    if isinstance(daily, (int, float)):
        supplier = str((intent.get("effect") or {}).get("target") or "")
        spent_today = 0.0
        for row in ledger or []:
            body = row.get("body") or row
            if str(body.get("decision") or "") != "executed":
                continue
            if str(body.get("payment_target") or "") != supplier:
                continue
            if int(body.get("ts") or 0) and datetime.date.fromtimestamp(int(body["ts"])) != today:
                continue
            spent_today += float(body.get("payment_amount") or 0)
        if spent_today + amount > float(daily):
            out.append({"code": "E_DAILY_TOTAL",
                        "detail": "%.2f already + %.2f > %.2f" % (spent_today, amount, float(daily))})
    return out
