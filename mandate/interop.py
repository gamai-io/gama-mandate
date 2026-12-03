"""Convert a mandate receipt into the proofgate envelope, so one verifier can check both stacks.

The portfolio audit found four receipt implementations sharing one primitive (JCS, SHA-256, an SSH
signature over the digest) and no shared schema. This module is the bridge in one direction: it takes the
mandate receipt body and the intent it came from, builds a proofgate receipt, and signs *that* with the
approver's key. The original receipt and its signature travel inside `meta`, so nothing is lost and the
mandate chain link (`prev`) is preserved as `prev_hash`.

It is a conversion, not a verification: the output is a new signature over a new payload. What it buys is
that `proofgate_runtime.verify_receipt(converted, signers_path=...)` succeeds — a verifier that knows
nothing about mandate can check the claim.
"""
from __future__ import annotations

from . import core


class InteropError(core.MandateError):
    pass


def to_proofgate(receipt_body: dict, intent: dict, key_path: str, signer: str) -> dict:
    """Return a proofgate receipt that a proofgate verifier accepts."""
    try:
        from proofgate_runtime import receipts as pg
    except ImportError as exc:  # pragma: no cover - dependency is optional
        raise InteropError("install proofgate-runtime to produce this envelope") from exc
    body = dict(receipt_body or {})
    if not body:
        raise InteropError("empty receipt")
    result = {
        "decision": str(body.get("decision") or ""),
        "coverage": str(body.get("coverage") or ""),
        "result_hash": str(body.get("result_hash") or ""),
        "commitment": str(body.get("commitment") or ""),
        "render_hash": str(body.get("render_hash") or ""),
        "ts": int(body.get("ts") or 0),
    }
    meta = {
        "source": "gama-mandate",
        "mandate_version": body.get("v"),
        "proposal_id": body.get("proposal_id"),
        "approver": body.get("approver"),
        "agent": body.get("agent"),
        "session": body.get("session"),
        "grant_nonce": body.get("grant_nonce"),
        # the original receipt, including its own signature, so an auditor can compare the two
        "mandate_receipt": body,
    }
    converted = pg.make_receipt(intent, result, prev_hash=str(body.get("prev") or "GENESIS"),
                               meta=meta)
    return pg.sign_receipt_ed25519(converted, key_path, signer)


import time  # noqa: E402 - used by the SIEM export below

# --- SIEM export (2026-12-03) ---------------------------------------------------------------------------
# The bridge above makes a proofgate verifier accept a mandate claim. This part is the other direction a
# buyer asks for: the same decision as an event their own SIEM already ingests (OCSF) and as an OTel span
# with the `gen_ai.*` conventions. It is a mapping, not a compliance claim; the receipt stays authoritative.

SEVERITY = {"executed": 1, "observe": 1, "refused": 3, "halted": 3}   # OCSF: 1 Informational, 3 Medium


def _decision(receipt_entry: dict) -> str:
    body = (receipt_entry or {}).get("body") or {}
    return str(body.get("decision") or "unknown")


def _digest(receipt_entry: dict) -> str:
    from . import core
    body = (receipt_entry or {}).get("body") or {}
    return str((receipt_entry or {}).get("hash") or core.sha256(core.jcs(body)))


def to_ocsf(receipt_entry: dict, product: dict | None = None) -> dict:
    """One OCSF API Activity event (class_uid 6003) describing the decision.

    `product` overrides the product block for a reseller that must show its own name to the customer.
    """
    body = (receipt_entry or {}).get("body") or {}
    decision = _decision(receipt_entry)
    product = product or {"vendor_name": "gamAI", "name": "gama-mandate", "feature": {"name": "receipt"}}
    return {
        "class_uid": 6003,
        "class_name": "API Activity",
        "category_uid": 6,
        "category_name": "Application Activity",
        "activity_id": 1,
        "activity_name": "Create",
        "type_uid": 600301,
        "severity_id": SEVERITY.get(decision, 3),
        "time": int(float(body.get("ts") or time.time()) * 1000),
        "status_id": 1 if decision == "executed" else 2,
        "status": "Success" if decision == "executed" else "Failure",
        "actor": {
            "user": {"name": str(body.get("agent") or ""), "type": "Agent"},
            "process": {"name": "mandate"},
        },
        "api": {
            "operation": "mandate.redeem",
            "request": {"uid": str(body.get("proposal_id") or "")},
            "response": {"code": 0 if decision == "executed" else 1},
        },
        "resources": [{
            "type": "receipt",
            "uid": _digest(receipt_entry),
            "data": {
                "commitment": str(body.get("commitment") or ""),
                "policy_digest": str(body.get("policy_digest") or ""),
                "coverage": str(body.get("coverage") or ""),
                "approver": str(body.get("approver") or ""),
            },
        }],
        # everything OCSF has no field for goes here, named, rather than being forced into a wrong slot
        "unmapped": {
            "mandate.decision": decision,
            "mandate.receipt.hash": _digest(receipt_entry),
            "mandate.body.v": body.get("v"),
        },
        "metadata": {"version": "1.3.0", "product": product},
    }


def to_otel(receipt_entry: dict, service_name: str = "gama-mandate") -> dict:
    """An OTel span description with `gen_ai.*` conventions where they exist.

    Not a span exporter: a dict a caller can feed to any SDK. Attributes are strings/ints per the OTel spec.
    """
    body = (receipt_entry or {}).get("body") or {}
    decision = _decision(receipt_entry)
    return {
        "name": "mandate.redeem",
        "kind": "INTERNAL",
        "attributes": {
            "service.name": service_name,
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": str(body.get("agent") or ""),
            "gen_ai.tool.name": "mandate.redeem",
            "mandate.decision": decision,
            "mandate.receipt.hash": _digest(receipt_entry),
            "mandate.commitment": str(body.get("commitment") or ""),
            "mandate.policy_digest": str(body.get("policy_digest") or ""),
            "mandate.coverage": str(body.get("coverage") or ""),
            "mandate.approver": str(body.get("approver") or ""),
        },
    }


FORMATS = {"ocsf": to_ocsf, "otel": to_otel}
