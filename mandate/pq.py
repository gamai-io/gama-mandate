"""Hybrid signatures: Ed25519 today, ML-DSA-65 alongside it.

Ed25519 is not post-quantum. The NSA's December 2026 guidance tells operators of
national-security systems to move to CNSA 2.0 immediately, and both OpenAI and
Anthropic said they are moving in the first half of 2027. A receipt that cannot
carry a second signature cannot follow that move, so this module makes the
algorithm a field instead of an assumption.

    key = generate_hybrid_keys("/tmp/k")            # ed25519 + ml-dsa-65
    sig = sign_hybrid(b"payload", key)              # {"alg": "ed25519+ml-dsa-65", ...}
    verify_hybrid(b"payload", sig, key, require="both")

`require` is the migration dial: "either" while both keys exist, "both" once the
PQ key is mandatory, "pq" to refuse Ed25519-only artefacts entirely.

ML-DSA comes from `cryptography` (>= 45, module `mldsa`). If it is missing, the
module reports it honestly instead of pretending a signature exists.
"""
from __future__ import annotations

import base64
import json
import os
from typing import Any, Dict, Tuple

ED = "ed25519"
MLDSA = "ml-dsa-65"
HYBRID = "ed25519+ml-dsa-65"


def _crypto():
    try:
        from cryptography.hazmat.primitives import serialization  # noqa: F401
        from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa  # noqa: F401
        return serialization, ed25519, mldsa
    except Exception as exc:  # pragma: no cover - depends on the host
        raise RuntimeError("cryptography with ML-DSA support is required: %s" % exc)


def algorithms() -> Dict[str, bool]:
    ok = True
    try:
        _crypto()
    except Exception:
        ok = False
    return {ED: True, MLDSA: ok, HYBRID: ok}


def generate_hybrid_keys(prefix: str) -> Dict[str, str]:
    serialization, ed25519, mldsa = _crypto()
    ed_key = ed25519.Ed25519PrivateKey.generate()
    pq_key = mldsa.MLDSA65PrivateKey.generate()

    ed_priv_path = prefix + ".ed25519.key"
    pq_priv_path = prefix + ".mldsa65.key"
    ed_pub_path = prefix + ".ed25519.pub"
    pq_pub_path = prefix + ".mldsa65.pub"

    with open(ed_priv_path, "wb") as fh:
        fh.write(ed_key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                      serialization.NoEncryption()))
    with open(pq_priv_path, "wb") as fh:
        fh.write(pq_key.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    with open(ed_pub_path, "wb") as fh:
        fh.write(ed_key.public_key().public_bytes(serialization.Encoding.Raw,
                                                  serialization.PublicFormat.Raw))
    with open(pq_pub_path, "wb") as fh:
        fh.write(pq_key.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo))
    for path in (ed_priv_path, pq_priv_path):
        os.chmod(path, 0o600)
    return {"ed25519_private": ed_priv_path, "mldsa65_private": pq_priv_path,
            "ed25519_public": ed_pub_path, "mldsa65_public": pq_pub_path, "alg": HYBRID}


def sign_hybrid(message: bytes, key: Dict[str, Any]) -> Dict[str, Any]:
    serialization, ed25519, mldsa = _crypto()
    ed_key = ed25519.Ed25519PrivateKey.from_private_bytes(open(key["ed25519_private"], "rb").read())
    pq_key = serialization.load_pem_private_key(open(key["mldsa65_private"], "rb").read(), password=None)
    return {
        "alg": HYBRID,
        ED: base64.b64encode(ed_key.sign(message)).decode(),
        MLDSA: base64.b64encode(pq_key.sign(message)).decode(),
        "message_sha256": __import__("hashlib").sha256(message).hexdigest(),
    }


def verify_hybrid(message: bytes, sig: Dict[str, Any], key: Dict[str, Any],
                  require: str = "either") -> Tuple[bool, Dict[str, bool]]:
    """Return (ok, per-algorithm results). ``require`` is either|both|pq|ed25519."""
    serialization, ed25519, mldsa = _crypto()
    results = {ED: False, MLDSA: False}
    try:
        ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(open(key["ed25519_public"], "rb").read()) \
            if os.path.exists(key.get("ed25519_public", "")) else None
        if ed_pub and sig.get(ED):
            ed_pub.verify(base64.b64decode(sig[ED]), message)
            results[ED] = True
    except Exception:
        results[ED] = False
    try:
        pq_pub = serialization.load_pem_public_key(open(key["mldsa65_public"], "rb").read()) \
            if os.path.exists(key.get("mldsa65_public", "")) else None
        if pq_pub and sig.get(MLDSA):
            pq_pub.verify(base64.b64decode(sig[MLDSA]), message)
            results[MLDSA] = True
    except Exception:
        results[MLDSA] = False

    req = (require or "either").lower()
    if req == "both":
        ok = results[ED] and results[MLDSA]
    elif req == "pq":
        ok = results[MLDSA]
    elif req == "ed25519":
        ok = results[ED]
    else:
        ok = results[ED] or results[MLDSA]
    return ok, results


def describe() -> Dict[str, Any]:
    return {"algorithms": algorithms(), "default": ED, "migration": "either -> both -> pq",
            "reason": "Ed25519 is not post-quantum; NSA CNSA 2.0 guidance, Dec 2026"}


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="mandate pq")
    sub = ap.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="generate an ed25519 + ml-dsa-65 keypair")
    k.add_argument("prefix")

    sg = sub.add_parser("sign", help="sign a file with both keys")
    sg.add_argument("file")
    sg.add_argument("--prefix", required=True)
    sg.add_argument("--out")

    vf = sub.add_parser("verify", help="verify a hybrid signature over a file")
    vf.add_argument("file")
    vf.add_argument("sig")
    vf.add_argument("--prefix", required=True)
    vf.add_argument("--require", default="either", choices=["either", "both", "pq", "ed25519"])

    sub.add_parser("describe", help="what this install supports")
    a = ap.parse_args(argv)

    if a.cmd == "describe":
        print(json.dumps(describe(), ensure_ascii=False, indent=1))
        return 0
    if a.cmd == "keygen":
        print(json.dumps(generate_hybrid_keys(a.prefix), ensure_ascii=False, indent=1))
        return 0
    if a.cmd == "sign":
        key = {"ed25519_private": a.prefix + ".ed25519.key",
               "mldsa65_private": a.prefix + ".mldsa65.key"}
        sig = sign_hybrid(open(a.file, "rb").read(), key)
        text = json.dumps(sig, ensure_ascii=False, indent=1)
        if a.out:
            open(a.out, "w", encoding="utf-8").write(text)
        print(text)
        return 0
    if a.cmd == "verify":
        key = {"ed25519_public": a.prefix + ".ed25519.pub",
               "mldsa65_public": a.prefix + ".mldsa65.pub"}
        ok, per = verify_hybrid(open(a.file, "rb").read(), json.load(open(a.sig, encoding="utf-8")), key, a.require)
        print(json.dumps({"ok": ok, "per_algorithm": per, "require": a.require}, ensure_ascii=False))
        return 0 if ok else 1
    return 2


if __name__ == "__main__":
    import sys as _sys
    _sys.exit(main())
