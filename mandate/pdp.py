"""Keep the bank's policy engine, add the evidence it cannot produce.

A bank already runs OPA, Cedar, or an in-house PDP. Ripping it out to adopt ours is the objection that
kills small vendors, and it is also the wrong ask: their engine decides *whether* a call is allowed,
ours records *who* approved *what* — and those are different jobs.

So this module does not evaluate policy. It takes the engine's own decision document, hashes it, and
binds that hash to the same intent commitment the human signed. The result is a ledger entry that
says: "at this moment, this engine, this policy revision, returned this decision, about this exact
intent". An auditor can then check three things without either vendor: the decision document matches
its hash, the hash is in the chain, and the commitment is the one the approver signed.

Formats understood (no guessing — an unknown shape is refused):

    OPA      {"result": true|false|{...}, "decision_id": "...", "metrics": {...}}
    Cedar    {"decision": "Allow"|"Deny", "diagnostics": {"reason": [...]}}
    generic  {"decision": "allow"|"deny", "policy_id": "...", "revision": "..."}
"""
from __future__ import annotations

import hashlib
import json
import os
import time

from . import core

ENGINES = ("opa", "cedar", "generic")


class PdpError(Exception):
    pass


def _digest(payload) -> str:
    raw = payload if isinstance(payload, (bytes, bytearray)) else json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def parse(payload, engine: str = "generic") -> dict:
    """Extract the decision, the policy identity and a stable digest from an engine's document."""
    if engine not in ENGINES:
        raise PdpError("unknown engine %r (have: %s)" % (engine, ", ".join(ENGINES)))
    if isinstance(payload, (str, bytes, bytearray)):
        try:
            payload = json.loads(payload.decode("utf-8") if isinstance(payload, (bytes, bytearray))
                                 else payload)
        except ValueError as exc:
            raise PdpError("decision document is not JSON") from exc
    if not isinstance(payload, dict):
        raise PdpError("decision document must be an object")
    out = {"engine": engine, "decision_sha256": _digest(payload), "policy_id": "",
           "revision": "", "raw_decision_id": ""}
    if engine == "opa":
        if "result" not in payload:
            raise PdpError("OPA document has no 'result' (is this a decision, not a query?)")
        result = payload["result"]
        if isinstance(result, bool):
            out["decision"] = "allow" if result else "deny"
        elif isinstance(result, dict) and isinstance(result.get("allow"), bool):
            out["decision"] = "allow" if result["allow"] else "deny"
        else:
            raise PdpError("OPA result is neither a bool nor {'allow': bool}")
        out["raw_decision_id"] = str(payload.get("decision_id") or "")
    elif engine == "cedar":
        decision = str(payload.get("decision") or "").strip().lower()
        if decision not in ("allow", "deny"):
            raise PdpError("Cedar document needs decision Allow/Deny")
        out["decision"] = decision
        reason = ((payload.get("diagnostics") or {}).get("reason") or "")
        out["revision"] = str(payload.get("policy_revision") or "")
        out["raw_decision_id"] = str(reason)[:120]
    else:
        decision = str(payload.get("decision") or "").lower()
        if decision not in ("allow", "deny"):
            raise PdpError("decision must be 'allow' or 'deny'")
        out["decision"] = decision
        out["policy_id"] = str(payload.get("policy_id") or "")
        out["revision"] = str(payload.get("revision") or "")
    return out


def record(intent: dict, payload, engine: str = "generic", ledger_path: str = "ledger.jsonl",
           actor: str = "pdp") -> dict:
    """Append one chain entry binding the engine's decision to this intent's commitment."""
    parsed = parse(payload, engine)
    commitment = core.intent_commitment(intent)
    body = {
        "v": 1, "type": "control", "action": "pdp_decision",
        "engine": parsed["engine"], "decision": parsed["decision"],
        "decision_sha256": parsed["decision_sha256"],
        "policy_id": parsed["policy_id"], "revision": parsed["revision"],
        "raw_decision_id": parsed["raw_decision_id"],
        "commitment": commitment, "actor": str(actor), "ts": int(time.time()),
    }
    entry = core.append_receipt(ledger_path, body)
    return {"entry": entry.get("hash", ""), **body}


def verify(record_obj: dict, payload, intent: dict, ledger_path: str = "") -> dict:
    """Three independent checks: the document, the binding, and (optionally) the chain."""
    problems = []
    parsed = parse(payload, str(record_obj.get("engine") or "generic"))
    if parsed["decision_sha256"] != record_obj.get("decision_sha256"):
        problems.append("decision document does not match the recorded sha256")
    if parsed["decision"] != record_obj.get("decision"):
        problems.append("decision changed: recorded %r, document says %r"
                        % (record_obj.get("decision"), parsed["decision"]))
    if core.intent_commitment(intent) != record_obj.get("commitment"):
        problems.append("intent commitment does not match the record")
    in_chain = None
    if ledger_path and not os.path.exists(ledger_path):
        problems.append("ledger not found: %s" % ledger_path)
    if ledger_path and os.path.exists(ledger_path):
        wanted = record_obj.get("entry")
        in_chain = any(e.get("hash") == wanted for e in core.read_ledger(ledger_path))
        if not in_chain:
            problems.append("record is not in the ledger")
    return {"ok": not problems, "engine": parsed["engine"], "decision": parsed["decision"],
            "in_chain": in_chain, "problems": problems}


def render(record_obj: dict) -> str:
    return ("%s %s  policy=%s rev=%s  commitment=%s…  decision=%s…"
            % (record_obj.get("engine"), record_obj.get("decision"),
               record_obj.get("policy_id") or "-", record_obj.get("revision") or "-",
               str(record_obj.get("commitment"))[:20],
               str(record_obj.get("decision_sha256"))[:16]))
