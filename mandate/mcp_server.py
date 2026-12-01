#!/usr/bin/env python3
"""Minimal MCP (stdio) adapter exposing Mandate tools to any agent."""
from __future__ import annotations

import json
import os
import sys

from . import __version__ as _pkg_version
from . import core

SIGNERS = os.environ.get("MANDATE_SIGNERS", "trust/allowed_signers")
LEDGER = os.environ.get("MANDATE_LEDGER", "ledger.jsonl")
SERVER_INFO = {"name": "mandate", "version": _pkg_version}

TOOLS = [
    {
        "name": "mandate_check",
        "description": "Decide allow/ask/deny for an intent effect.",
        "inputSchema": {"type": "object", "properties": {"intent": {"type": "object"}},
                        "required": ["intent"]},
    },
    {
        "name": "mandate_propose",
        "description": "Create a canonical commitment proposal.",
        "inputSchema": {"type": "object", "properties": {"intent": {"type": "object"}},
                        "required": ["intent"]},
    },
    {
        "name": "mandate_redeem",
        "description": "Redeem a human-signed grant (one-shot).",
        "inputSchema": {"type": "object", "required": ["intent", "grant"],
                        "properties": {"intent": {"type": "object"},
                                       "grant": {"type": "object"}}},
    },
    {
        "name": "mandate_verify",
        "description": "Verify a receipt against intent and grant offline.",
        "inputSchema": {"type": "object", "required": ["receipt", "intent", "grant"],
                        "properties": {"receipt": {"type": "object"},
                                       "intent": {"type": "object"},
                                       "grant": {"type": "object"}}},
    },
]


def _send(msg: dict) -> None:
    sys.stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _call(name: str, args: dict) -> dict:
    if name == "mandate_check":
        return core.check(args["intent"])
    if name == "mandate_propose":
        # The CLI gate is not enough: an agent reaches this tool directly, and a policy exception must not
        # become a signed commitment through the MCP door (external review, 2026-11-30).
        from . import policychec
        policy = core.load_policy(os.environ.get("MANDATE_POLICY") or None)
        ledger_path = os.environ.get("MANDATE_LEDGER", LEDGER)
        payment = (policy or {}).get("payment") or {}
        if isinstance(payment, dict) and payment.get("daily_total") is not None \
                and not os.path.exists(ledger_path):
            return {"error": "policy", "violations": [{"code": "E_LEDGER_MISSING",
                                                       "detail": "%s does not exist" % ledger_path}]}
        violations = policychec.check(args["intent"], policy, core.read_ledger(ledger_path))
        if violations:
            return {"error": "policy", "violations": violations}
        return core.propose(args["intent"])
    if name == "mandate_redeem":
        # GOVERNANCE_IN_MCP_V1 (2026-12-01): the MCP door called `core.redeem` directly and ignored `halt`,
        # so an agent that could reach this tool could execute while the ledger was halted.
        from . import governance
        limits = dict(governance.DEFAULTS)
        policy = core.load_policy(os.environ.get("MANDATE_POLICY") or None) or {}
        block = policy.get("limits") if isinstance(policy, dict) else None
        if isinstance(block, dict):
            limits.update({k: block[k] for k in governance.DEFAULTS if k in block})
        gov = governance.check(LEDGER, limits)
        if not gov.get("allow"):
            return {"error": "governance", "code": gov.get("code"), "detail": gov.get("detail")}
        return core.redeem(args["intent"], args["grant"], SIGNERS, LEDGER)
    if name == "mandate_verify":
        return {"valid": core.verify_receipt(
            args["receipt"], args["intent"], args["grant"], SIGNERS)}
    raise ValueError("unknown tool")


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        method = msg.get("method")
        mid = msg.get("id")
        if method == "initialize":
            result = {"protocolVersion": "2024-11-05",
                      "capabilities": {"tools": {}}, "serverInfo": SERVER_INFO}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            params = msg.get("params") or {}
            try:
                out = _call(str(params.get("name")), params.get("arguments") or {})
                result = {"content": [{"type": "text",
                                       "text": json.dumps(out, ensure_ascii=False)}],
                          "isError": False}
            except Exception as exc:
                result = {"content": [{"type": "text", "text": str(exc)}],
                          "isError": True}
        elif mid is None:
            continue
        else:
            _send({"jsonrpc": "2.0", "id": mid,
                   "error": {"code": -32601, "message": "method not found"}})
            continue
        _send({"jsonrpc": "2.0", "id": mid, "result": result})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
