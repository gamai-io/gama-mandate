#!/usr/bin/env python3
"""Verify a hybrid (Ed25519 + ML-DSA-65) grant, receipt and bundle.

`spec/verify_offline.py` answers "ok / forged" using nothing but the standard library. ML-DSA is not in the
standard library, so that script reports a hybrid artifact as **undecidable** (exit 2) and never as ok. This
one does the full check with the `cryptography` package and is the program an auditor runs when the deployment
uses post-quantum signatures.

    python3 spec/verify_hybrid.py --grant spec/vectors/hybrid/grant.json \
        --intent spec/vectors/hybrid/intent.json --signers spec/vectors/hybrid/allowed_signers \
        --receipt spec/vectors/hybrid/receipt.json --pq-keys spec/vectors/hybrid/pq.pub

Exit 0 = every signature verified and every binding holds; 1 = forged/tampered; 2 = cannot decide (for example
a PQ half present but no `--pq-keys` supplied, which is a downgrade attempt, not a pass).
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import verify_offline as base  # the dependency-free checks, reused rather than copied


def _load(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _keys(path: str | None) -> list[str]:
    if not path:
        return []
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            out.append(line.split()[-1])          # allow "name key" or a bare key
    return out


def _ml_dsa_ok(public_b64: str, signature_b64: str, message: str) -> tuple[bool, str]:
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:  # pragma: no cover - depends on the install
        return False, "cryptography with ML-DSA is not installed here"
    try:
        public = mldsa.MLDSA65PublicKey.from_public_bytes(base64.b64decode(public_b64))
        public.verify(base64.b64decode(signature_b64), message.encode("utf-8"))
        return True, "ml-dsa-65 signature ok"
    except Exception as exc:  # noqa: BLE001 - any failure is a failed signature
        return False, "ml-dsa-65 signature invalid: %s" % type(exc).__name__


def _check_pq(label: str, holder: dict, field: str, message: str,
              allowed: list[str], checks: list, errors: list) -> None:
    pq = (holder or {}).get(field)
    if not pq:
        checks.append({"check": "%s_pq" % label, "ok": False,
                       "detail": "no PQ half, but --pq-keys was supplied (classic-only artifact)"})
        errors.append("%s: a verifier given PQ keys does not accept a classic-only artifact" % label)
        return
    public = str(pq.get("public_key") or "")
    if public not in set(allowed):
        checks.append({"check": "%s_pq" % label, "ok": False,
                       "detail": "public key is not in the allowed list"})
        errors.append("%s: ML-DSA key not allowed" % label)
        return
    ok, why = _ml_dsa_ok(public, str(pq.get("signature") or ""), message)
    checks.append({"check": "%s_pq" % label, "ok": ok, "detail": why})
    if not ok:
        errors.append("%s: %s" % (label, why))


def verify(grant_path: str, intent_path: str | None, signers_path: str,
           receipt_path: str | None, pq_keys_path: str | None,
           bundle_path: str | None = None, revoked_path: str | None = None) -> dict:
    classic = base.verify(grant_path, intent_path, signers_path, receipt_path,
                          revoked_path=revoked_path)
    checks = [c for c in classic["checks"] if c["check"] != "grant_signature_pq"]
    errors = list(classic["errors"])

    allowed = _keys(pq_keys_path)
    if not allowed:
        return {"ok": False, "undecidable": True,
                "checks": checks + [{"check": "pq_keys", "ok": None,
                                     "detail": "no --pq-keys supplied; cannot decide a hybrid artifact"}],
                "errors": errors}

    grant_obj = _load(grant_path)
    core = grant_obj.get("grant") or {}
    _check_pq("grant_signature", grant_obj, "sig_pq", base.jcs(core), allowed, checks, errors)

    if receipt_path:
        entry = _load(receipt_path)
        body = (entry or {}).get("body") or {}
        signable = {k: v for k, v in body.items() if k not in
                    ("prev", "signature", "signature_pq", "signer", "signer_backend",
                     "signer_command", "ledger_head")}
        _check_pq("receipt_signature", body, "signature_pq", base.jcs(signable),
                  allowed, checks, errors)

    if bundle_path:
        bundle = _load(bundle_path)
        signature = (bundle or {}).get("signature") or {}
        envelope = {k: v for k, v in bundle.items() if k != "signature"}
        pq = signature.get("pq") or {}
        if not pq:
            checks.append({"check": "bundle_signature_pq", "ok": False,
                           "detail": "envelope has no PQ half but --pq-keys was supplied"})
            errors.append("bundle: classic-only envelope")
        else:
            public = str(pq.get("public_key") or "")
            if public not in set(allowed):
                checks.append({"check": "bundle_signature_pq", "ok": False,
                               "detail": "public key is not in the allowed list"})
                errors.append("bundle: ML-DSA key not allowed")
            else:
                ok, why = _ml_dsa_ok(public, str(pq.get("signature") or ""), base.jcs(envelope))
                checks.append({"check": "bundle_signature_pq", "ok": ok, "detail": why})
                if not ok:
                    errors.append("bundle: %s" % why)

    return {"ok": not errors, "checks": checks, "errors": errors}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Verify a hybrid Mandate artifact.")
    ap.add_argument("--grant", required=True)
    ap.add_argument("--signers", required=True)
    ap.add_argument("--pq-keys", dest="pq_keys", default=None)
    ap.add_argument("--intent", default=None)
    ap.add_argument("--receipt", default=None)
    ap.add_argument("--bundle", default=None)
    ap.add_argument("--revoked", default=None)
    args = ap.parse_args(argv)
    try:
        result = verify(args.grant, args.intent, args.signers, args.receipt,
                        args.pq_keys, bundle_path=args.bundle, revoked_path=args.revoked)
    except (OSError, ValueError, KeyError) as exc:
        print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=1))
        return 1
    print(json.dumps(result, indent=1, sort_keys=True))
    if result.get("undecidable"):
        return 2
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
