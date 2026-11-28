"""Bind an approval to a corporate identity, so it stops being "whoever held the token".

An OIDC bearer token proves that *someone* authenticated once, to a session. The bank's question is
narrower: which named human approved *this* effect, and how strongly were they authenticated at that
moment? So the grant core carries an `approver_identity` block that the approver signs:

    {"iss": "https://idp.bank", "sub": "renato", "acr": "urn:mace:incommon:iap:silver",
     "amr": ["pwd", "hwk"], "id_token_sha256": "…", "verified_at": 1795…}

Because it is inside the signed core, an agent cannot add it afterwards. Policy can then ask for a
minimum (`require_idp`), and a missing or weaker binding is a refusal, not a warning.

What this does not do: it does not make the IdP trustworthy, and it does not replace the signature.
It records what the IdP asserted at approval time, in a form a third party can check against the
token they already have.
"""
from __future__ import annotations

import base64
import hashlib
import json

from .core import MandateError

ACR_STRENGTH = {
    "urn:mace:incommon:iap:bronze": 1,
    "urn:mace:incommon:iap:silver": 2,
    "urn:mace:incommon:iap:gold": 3,
    "phrh": 3,          # phishing-resistant
    "phr": 3,
    "mfa": 2,
    "pwd": 1,
    "none": 0,
}


def _b64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def decode(token: str) -> dict:
    parts = str(token or "").strip().split(".")
    if len(parts) != 3:
        raise MandateError("not a JWT (expected 3 parts)")
    try:
        header = json.loads(_b64url(parts[0]).decode("utf-8"))
        claims = json.loads(_b64url(parts[1]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise MandateError("not a JWT: %s" % str(exc)[:120]) from exc
    return {"header": header, "claims": claims,
            "sha256": hashlib.sha256(str(token).strip().encode("utf-8")).hexdigest()}


def _key_from(text: str, alg: str):
    """PEM public key, or a JWK when the token says RS256/ES256."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    raw = str(text or "").strip()
    if raw.startswith("-----BEGIN"):
        return serialization.load_pem_public_key(raw.encode("utf-8"))
    try:
        jwk = json.loads(raw)
    except ValueError as exc:
        raise MandateError("key is neither PEM nor JWK") from exc
    if isinstance(jwk.get("keys"), list):          # a JWKS document
        for candidate in jwk["keys"]:
            if candidate.get("kty") in ("RSA", "EC"):
                return _key_from(json.dumps(candidate), alg)
        raise MandateError("JWKS contains no usable key")
    if jwk.get("kty") == "RSA":
        n = int.from_bytes(_b64url(str(jwk.get("n"))), "big")
        e = int.from_bytes(_b64url(str(jwk.get("e"))), "big")
        return rsa.RSAPublicNumbers(e, n).public_key()
    if jwk.get("kty") == "EC":
        x = int.from_bytes(_b64url(str(jwk.get("x"))), "big")
        y = int.from_bytes(_b64url(str(jwk.get("y"))), "big")
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    raise MandateError("unsupported JWK kty %r" % jwk.get("kty"))


def verify(token: str, key_text: str) -> bool:
    """Verify RS256 or ES256. Optional dependency: cryptography."""
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding
    except ImportError as exc:                     # pragma: no cover - env dependent
        raise MandateError("verifying an id token needs the optional 'cryptography' package") from exc
    parts = str(token or "").strip().split(".")
    if len(parts) != 3:
        raise MandateError("unsigned token: nothing to verify")
    header = json.loads(_b64url(parts[0]).decode("utf-8"))
    alg = str(header.get("alg") or "")
    if alg not in ("RS256", "ES256"):
        raise MandateError("only RS256 and ES256 are supported, got %r" % alg)
    key = _key_from(key_text, alg)
    signing_input = (parts[0] + "." + parts[1]).encode("ascii")
    signature = _b64url(parts[2])
    if alg == "RS256":
        key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    else:
        key.verify(signature, signing_input, ec.ECDSA(hashes.SHA256()))
    return True


def identity(token: str, key_text: str = "") -> dict:
    """The block to put inside the grant: claims a verifier can compare, plus the token hash."""
    parsed = decode(token)
    claims = parsed["claims"]
    amr = claims.get("amr") or []
    if isinstance(amr, str):
        amr = [amr]
    identity_block = {
        "iss": str(claims.get("iss") or ""),
        "sub": str(claims.get("sub") or ""),
        "acr": str(claims.get("acr") or ""),
        "amr": [str(item) for item in amr],
        "id_token_sha256": parsed["sha256"],
        "verified_at": 0,
        "signature_verified": False,
    }
    if key_text:
        identity_block["signature_verified"] = bool(verify(token, key_text))
        if not identity_block["signature_verified"]:
            raise MandateError("id token signature did not verify")
    import time
    identity_block["verified_at"] = int(time.time())
    return identity_block


def strength(identity_block: dict) -> int:
    acr = str((identity_block or {}).get("acr") or "").lower()
    return ACR_STRENGTH.get(acr, 0)


def check(identity_block: dict, requirement: dict) -> dict:
    """Compare a signed identity block against a policy requirement."""
    if not requirement:
        return {"ok": True, "detail": "no requirement"}
    block = identity_block or {}
    if not block:
        return {"ok": False, "code": "identity_missing",
                "detail": "policy requires an approver identity; the grant carries none"}
    want_issuer = str(requirement.get("issuer") or "")
    if want_issuer and str(block.get("iss") or "") != want_issuer:
        return {"ok": False, "code": "identity_issuer",
                "detail": "issuer %r, expected %r" % (block.get("iss"), want_issuer)}
    want_acr = [str(item) for item in (requirement.get("acr") or [])]
    if want_acr and str(block.get("acr") or "") not in want_acr:
        return {"ok": False, "code": "identity_acr",
                "detail": "acr %r not in %s" % (block.get("acr"), want_acr)}
    min_strength = int(requirement.get("min_strength") or 0)
    if min_strength and strength(block) < min_strength:
        return {"ok": False, "code": "identity_strength",
                "detail": "acr %r is weaker than required strength %d"
                          % (block.get("acr"), min_strength)}
    want_amr = [str(item) for item in (requirement.get("amr") or [])]
    if want_amr:
        have = {str(item) for item in (block.get("amr") or [])}
        missing = [item for item in want_amr if item not in have]
        if missing:
            return {"ok": False, "code": "identity_amr",
                    "detail": "missing amr: %s" % ", ".join(missing)}
    return {"ok": True, "code": "ok", "detail": "identity meets the requirement"}
