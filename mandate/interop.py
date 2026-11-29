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
