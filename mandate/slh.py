# -*- coding: utf-8 -*-
"""The third signature family: SLH-DSA (FIPS 205), hash-based.

Why a third one. A receipt signed with Ed25519 and ML-DSA-65 rests on two families, elliptic curves and
lattices. If one weakens, the other still holds; if *both* are the target of the same advance, nothing does.
SLH-DSA rests only on hash functions, which is the most conservative assumption available and shares no
mathematics with either. On 2026-12-05 OpenAI and Anthropic said their cryptanalysis findings "do not affect
NIST's post-quantum standards", which is reassuring but is not a proof, and a long-lived receipt should not
depend on a statement from the parties doing the research.

Cost, measured on this host: a signature is 7,856 bytes and signing is two orders of magnitude slower than
ML-DSA-65. That is why it is opt-in (`--slh-key`) and meant for long-lived evidence, not for every event.

The implementation is liboqs (`liboqs-python`), built with only `SLH_DSA_PURE_SHA2_128S` and `ML-DSA-65`.
Without it, every function here raises `SlhUnavailable` instead of falling back to something weaker.
"""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path

ALG = "slh-dsa-128s"
LIBOQS_ALG = "SLH_DSA_PURE_SHA2_128S"

try:  # optional dependency, never silent
    import oqs  # type: ignore
    _AVAILABLE = LIBOQS_ALG in oqs.get_enabled_sig_mechanisms()
    _WHY = "" if _AVAILABLE else "liboqs was built without %s" % LIBOQS_ALG
except Exception as exc:  # noqa: BLE001 - missing module, missing shared library, old build
    oqs = None
    _AVAILABLE = False
    _WHY = "liboqs-python is not installed (%s)" % type(exc).__name__


class SlhUnavailable(RuntimeError):
    """Raised when SLH-DSA was asked for and this host cannot provide it."""


def available() -> bool:
    return _AVAILABLE


def why_unavailable() -> str:
    return _WHY


def _require() -> None:
    if not _AVAILABLE:
        raise SlhUnavailable("SLH-DSA is unavailable here: %s. Install liboqs and liboqs-python, or drop "
                             "--slh-key." % _WHY)


def keygen(path: str) -> str:
    """Write {"secret","public"} as JSON (0600) and return the public key, base64.

    liboqs cannot export a public key from a secret key, so both halves are stored. The file is not a
    standard key format on purpose: nothing else should read it by accident.
    """
    _require()
    with oqs.Signature(LIBOQS_ALG) as signer:
        public = signer.generate_keypair()
        secret = signer.export_secret_key()
    blob = json.dumps({"alg": ALG, "secret": base64.b64encode(secret).decode(),
                       "public": base64.b64encode(public).decode()}, indent=1).encode("utf-8")
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(blob)
    return base64.b64encode(public).decode()


def sign(key_path: str, message: str) -> dict:
    _require()
    record = json.loads(Path(key_path).read_text(encoding="utf-8"))
    secret = base64.b64decode(record["secret"])
    with oqs.Signature(LIBOQS_ALG, secret_key=secret) as signer:
        signature = signer.sign(message.encode("utf-8"))
    return {"alg": ALG, "public_key": record["public"],
            "signature": base64.b64encode(signature).decode()}


def verify(public_key_b64: str, signature_b64: str, message: str) -> bool:
    _require()
    try:
        public = base64.b64decode(public_key_b64, validate=True)
        signature = base64.b64decode(signature_b64, validate=True)
    except (ValueError, TypeError):
        return False
    try:
        with oqs.Signature(LIBOQS_ALG) as verifier:
            return bool(verifier.verify(message.encode("utf-8"), signature, public))
    except Exception:  # noqa: BLE001 - a corrupt key or signature is a failed verification, not a crash
        return False
