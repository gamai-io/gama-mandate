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
import os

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


ATTEST_DOMAIN = "mandate.confirm.attest.v1"
ATTEST_NAMESPACE = "mandate-confirm"


def attestation_bytes(attest: dict) -> str:
    """The canonical bytes an attestation signs: every field except `sig`, sorted and compact."""
    body = {k: v for k, v in attest.items() if k != "sig"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def attest(commitment: str, code_typed: str, approver: str, key_path: str,
           ttl_s: int = 300, namespace: str = ATTEST_NAMESPACE,
           extra: dict | None = None) -> dict:
    """A confirmation the grant issuer cannot forge: signed by the approver's key, over this commitment.

    The in-grant `code` is a checksum of public data (see `docs/CONFIRMATION.md`); this attestation is the part
    that proves a key the issuer does not hold approved *this* commitment. `code_digest` binds the value the
    human typed without publishing it in clear.
    """
    import time as _time
    issued = int(_time.time())
    body = {
        "v": 1,
        "domain": ATTEST_DOMAIN,
        "commitment": str(commitment),
        "code_digest": hashlib.sha256(str(code_typed).encode("utf-8")).hexdigest(),
        "approver": str(approver),
        "issued_at": issued,
        "expires_at": issued + int(ttl_s),
        "nonce": hashlib.sha256(os.urandom(32)).hexdigest(),
    }
    for key, value in (extra or {}).items():
        if key not in body and key != "sig":
            body[str(key)] = value
    signature = sign.sign(attestation_bytes(body), key_path, namespace)
    out = dict(body)
    out["sig"] = signature
    return out


def verify_attestation(attest: dict, signers_path: str, commitment: str,
                       now: float | None = None,
                       namespace: str = ATTEST_NAMESPACE) -> tuple[bool, str]:
    """(ok, reason). Offline: signature, domain, commitment, window. The code itself is the verifier's to know."""
    import time as _time
    if not isinstance(attest, dict):
        return False, "no attestation"
    if str(attest.get("domain") or "") != ATTEST_DOMAIN:
        return False, "wrong domain"
    if str(attest.get("commitment") or "") != str(commitment):
        return False, "attestation is for a different commitment"
    moment = _time.time() if now is None else float(now)
    try:
        issued = int(attest.get("issued_at") or 0)
        expires = int(attest.get("expires_at") or 0)
    except (TypeError, ValueError):
        return False, "unreadable timestamps"
    if moment > expires:
        return False, "attestation expired"
    if issued - 60 > moment:
        return False, "attestation is from the future"
    approver = str(attest.get("approver") or "")
    signature = str(attest.get("sig") or "")
    if not approver or not signature:
        return False, "unsigned attestation"
    if not sign.verify(attestation_bytes(attest), approver, signature, signers_path, namespace):
        return False, "signature does not verify"
    return True, "ok"
