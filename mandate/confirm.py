"""Second-channel confirmation: the answer to a compromised approval screen (A11).

`display_hash` proves what the approval page rendered and that the approver's key signed it. A banking trojan that
draws an overlay can render one amount and let a different one be signed (the November 2026 Android class), and no
number inside the record can detect that. The only honest answer is a value that leaves the compromised device:
a short code derived from the **commitment**, sent over a channel the device does not control, and typed back.

Properties that make it more than an OTP:

- the code is a function of the commitment, so it cannot be replayed for a different amount, payee or effect kind;
- it is signed by the approver's key inside the grant, so the record says which code was confirmed;
- `verify` refuses a grant that required a confirmation and does not carry one, and refuses a confirmation whose
  code does not match the commitment it is attached to.

What it does not fix: a compromised device that also reads the second channel. That is a device-attestation problem;
this module removes the single-device assumption, nothing more.
"""
from __future__ import annotations

import hashlib

import json

from . import sign

CODE_DIGITS = 6
CODE_DOMAIN = b"mandate/confirm/v1\x00"


def code(commitment: str, digits: int = CODE_DIGITS) -> str:
    """A short code derived from the commitment. Deterministic, so both sides can compare without a shared secret."""
    digest = hashlib.sha256(CODE_DOMAIN + str(commitment).encode("utf-8")).hexdigest()
    number = int(digest[:16], 16) % (10 ** digits)
    return str(number).zfill(digits)


def build(commitment: str, approver: str, channel: str = "sms", digits: int = CODE_DIGITS) -> dict:
    """The confirmation object that travels inside the signed grant."""
    return {"v": 1, "channel": str(channel), "approver": str(approver),
            "code": code(commitment, digits), "commitment": str(commitment)}


def sign_confirmation(confirmation: dict, key_path: str, namespace: str = "mandate") -> dict:
    """Sign the confirmation with the approver's key; it travels inside the grant core, so the signature is extra
    evidence rather than a second signature scheme."""
    body = {k: v for k, v in confirmation.items() if k != "sig"}
    signature = sign.sign(json.dumps(body, sort_keys=True, separators=(",", ":")), key_path, namespace)
    out = dict(body)
    out["sig"] = signature
    return out


def matches(confirmation: dict, commitment: str) -> bool:
    """True only when the stored code is the code of *this* commitment."""
    if not isinstance(confirmation, dict):
        return False
    stored = str(confirmation.get("code") or "")
    attached = str(confirmation.get("commitment") or "")
    if not stored or not attached:
        return False
    return attached == str(commitment) and stored == code(str(commitment), len(stored) or CODE_DIGITS)


def verify(confirmation: dict, commitment: str, signers_path: str | None = None,
           namespace: str = "mandate") -> bool:
    """`signers_path` is optional: the binding to the commitment is the security property, the signature is proof
    of who produced it. Without a signers file, verification still refuses a mismatched binding."""
    if not matches(confirmation, commitment):
        return False
    if not signers_path:
        return True
    try:
        body = {k: v for k, v in confirmation.items() if k != "sig"}
        return sign.verify(json.dumps(body, sort_keys=True, separators=(",", ":")),
                           str(body.get("approver") or ""), str(confirmation.get("sig") or ""),
                           signers_path, namespace)
    except Exception:
        return False
