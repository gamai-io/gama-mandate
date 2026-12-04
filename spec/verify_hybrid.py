#!/usr/bin/env python3
"""Verify a hybrid (Ed25519 + ML-DSA-65) grant, receipt and bundle.

`spec/verify_offline.py` answers "ok / forged" using nothing but the standard library. ML-DSA is not in the
standard library, so that script reports a hybrid artifact as **undecidable** (exit 2) and never as ok. This
one does the full check with the `cryptography` package and is the program an auditor runs when the deployment
uses post-quantum signatures.

    python3 spec/verify_hybrid.py --grant spec/vectors/hybrid/grant.json \
        --intent spec/vectors/hybrid/intent.json --signers spec/vectors/hybrid/allowed_signers \
        --receipt spec/vectors/hybrid/receipt.json --pq-keys spec/vectors/hybrid/pq.pub

A hybrid artifact must carry **both** halves on every artifact that is supplied: the classic half is a SSHSIG
by a key in `allowed_signers`, the PQ half is an ML-DSA-65 signature by a key in `--pq-keys`. Losing either
half is a failure, not a downgrade. The grant's `scope.not_before` / `scope.not_after` are checked against
the clock with an hour of skew, and `scope.max_uses` is reported but cannot be decided without a counter.

Exit 0 = every signature verified and every binding holds; 1 = forged/tampered/malformed; 2 = cannot decide
(for example a PQ half present but no `--pq-keys` supplied, or ML-DSA not installed, which is a downgrade
attempt or a missing dependency, not a pass).
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import time
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import verify_offline as base  # the dependency-free checks, reused rather than copied

PQ_ALG = "ml-dsa-65"
BUNDLE_NAMESPACE = "mandate-export"
#: what `sign_receipt` leaves out of the bytes it signs (`mandate/core.RECEIPT_SIGN_EXCLUDE`)
RECEIPT_EXCLUDE = ("prev", "signature", "signature_pq", "signer", "signer_backend",
                   "signer_command", "ledger_head")
#: two clocks never agree exactly; a grant is not "expired" because a verifier is an hour fast
CLOCK_SKEW_S = 3600


def _load(path: str):
    """Strict JSON: duplicate keys, NaN and out-of-range integers are refused, not silently accepted.

    The parser is the one in `verify_offline` on purpose: two documents that a second parser could read
    differently (a duplicate key is the classic case) must not be signed or verified here.
    """
    return base._load(path)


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


def _revoked(path: str | None) -> set[str]:
    """Read the revocation list. A file that was asked for and cannot be read is an error, never an empty set."""
    out: set[str] = set()
    if not path:
        return out
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip().lower()
            if line and not line.startswith("#"):
                out.add(line.split()[0].replace("sha256:", ""))
    return out


def _mldsa():
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        return mldsa
    except Exception:  # noqa: BLE001 - a missing/older install is a missing capability, not a verdict
        return None


def _ml_dsa_ok(public_b64: str, signature_b64: str, message: str) -> tuple[bool, str]:
    mldsa = _mldsa()
    if mldsa is None:  # pragma: no cover - depends on the install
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
    if not isinstance(pq, dict) or not pq:
        checks.append({"check": "%s_pq" % label, "ok": False,
                       "detail": "no PQ half, but --pq-keys was supplied (classic-only artifact)"})
        errors.append("%s: a verifier given PQ keys does not accept a classic-only artifact" % label)
        return
    alg = str(pq.get("alg") or "")
    if alg != PQ_ALG:
        checks.append({"check": "%s_pq" % label, "ok": False,
                       "detail": "%s.alg is %r, expected %r" % (field, alg, PQ_ALG)})
        errors.append("%s: PQ algorithm is %r, not %r" % (label, alg, PQ_ALG))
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


def _check_classic(label: str, signature: str, message: str, signer: str,
                   signers_path: str, namespace: str, revoked: set[str],
                   when: float, checks: list, errors: list) -> None:
    """The classic half: the SSHSIG verifies AND its key is allowed for the principal."""
    if not signature:
        checks.append({"check": label, "ok": False,
                       "detail": "no classic half (SSHSIG is empty or absent)"})
        errors.append("%s: no classic half; a hybrid artifact requires both" % label)
        return
    try:
        ok, why = base.sshsig_verify(str(signature), message, namespace)
    except (ValueError, TypeError) as exc:
        ok, why = False, "malformed SSHSIG (%s)" % type(exc).__name__
    checks.append({"check": label, "ok": ok, "detail": why})
    if not ok:
        errors.append("%s: %s" % (label, why))
        return
    try:
        embedded = base.parse_sshsig(str(signature))["public_blob"]
    except (ValueError, TypeError):
        embedded = b""
    ok, why = base.authorised(base.allowed_keys(signers_path), signer, embedded,
                              namespace, revoked, when)
    checks.append({"check": label + "_authorised", "ok": ok, "detail": why})
    if not ok:
        errors.append("%s: %s" % (label, why))


def _moment(value) -> float | None:
    """ISO 8601 or an epoch number -> seconds since the epoch. `None` means "cannot read this"."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        text = value.strip()
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            try:
                return float(text)
            except ValueError:
                return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)   # a bare timestamp in a signed document is UTC
        return parsed.timestamp()
    return None


def _stamp(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _check_scope(core: dict, when: float, checks: list, errors: list) -> None:
    scope = core.get("scope")
    if not isinstance(scope, dict):
        checks.append({"check": "grant_scope", "ok": False, "detail": "grant has no scope object"})
        errors.append("grant: no scope object")
        return

    not_after = scope.get("not_after")
    if not_after is None:
        checks.append({"check": "grant_scope_not_after", "ok": False,
                       "detail": "grant has no scope.not_after, so it never expires"})
        errors.append("grant: no scope.not_after (a grant without an end is not accepted)")
    else:
        limit = _moment(not_after)
        if limit is None:
            checks.append({"check": "grant_scope_not_after", "ok": False,
                           "detail": "scope.not_after is neither ISO 8601 nor an epoch: %r" % (not_after,)})
            errors.append("grant: scope.not_after is not a readable time")
        elif when > limit + CLOCK_SKEW_S:
            checks.append({"check": "grant_scope_not_after", "ok": False,
                           "detail": "grant expired at %s (now %s)" % (_stamp(limit), _stamp(when))})
            errors.append("grant: expired at %s" % _stamp(limit))
        else:
            checks.append({"check": "grant_scope_not_after", "ok": True,
                           "detail": "valid until %s" % _stamp(limit)})

    not_before = scope.get("not_before")
    if not_before is not None:
        start = _moment(not_before)
        if start is None:
            checks.append({"check": "grant_scope_not_before", "ok": False,
                           "detail": "scope.not_before is neither ISO 8601 nor an epoch: %r" % (not_before,)})
            errors.append("grant: scope.not_before is not a readable time")
        elif when < start - CLOCK_SKEW_S:
            checks.append({"check": "grant_scope_not_before", "ok": False,
                           "detail": "grant is not valid before %s (now %s)" % (_stamp(start), _stamp(when))})
            errors.append("grant: not valid before %s" % _stamp(start))
        else:
            checks.append({"check": "grant_scope_not_before", "ok": True,
                           "detail": "valid from %s" % _stamp(start)})

    if "max_uses" in scope:
        declared = scope.get("max_uses")
        if isinstance(declared, bool) or not isinstance(declared, int) or declared < 1:
            checks.append({"check": "grant_scope_max_uses", "ok": False,
                           "detail": "scope.max_uses is %r, expected a positive integer" % (declared,)})
            errors.append("grant: scope.max_uses is not a positive integer")
        else:
            # Honest limitation, stated rather than guessed: a grant is not a ledger, so nothing here can
            # count how often it was redeemed. Report it; do not invent a pass or a failure.
            checks.append({"check": "grant_scope_max_uses", "ok": None, "informational": True,
                           "detail": "max_uses=%d is declared, but no usage counter is present in the "
                                     "artifact, so the redemption count cannot be checked here" % declared})


def _has_pq(obj: dict) -> bool:
    """Does this artifact claim a PQ half? Presence counts, even when the value turns out to be malformed."""
    if not isinstance(obj, dict):
        return False
    if obj.get("sig_pq") is not None or obj.get("signature_pq") is not None:
        return True
    body = obj.get("body")
    if isinstance(body, dict) and body.get("signature_pq") is not None:
        return True
    signature = obj.get("signature")
    if isinstance(signature, dict) and signature.get("pq") is not None:
        return True
    return False


def verify(grant_path: str, intent_path: str | None, signers_path: str,
           receipt_path: str | None, pq_keys_path: str | None,
           bundle_path: str | None = None, revoked_path: str | None = None,
           now: float | None = None) -> dict:
    when = time.time() if now is None else float(now)

    # A requested-but-unreadable revocation list must stop the run. Failing open would verify a key that
    # the operator may have revoked.
    try:
        revoked = _revoked(revoked_path)
    except OSError as exc:
        return {"ok": False, "undecidable": False, "checks": [],
                "errors": ["--revoked %s is not readable: %s" % (revoked_path, exc)]}

    grant_obj = _load(grant_path)
    receipt_entry = _load(receipt_path) if receipt_path else None
    bundle = _load(bundle_path) if bundle_path else None

    checks: list = []
    errors: list = []
    if not isinstance(grant_obj, dict):
        checks.append({"check": "grant_document", "ok": False,
                       "detail": "top-level JSON is %s, not an object" % type(grant_obj).__name__})
        errors.append("grant: top-level JSON is not an object")
    for label, obj in (("receipt", receipt_entry), ("bundle", bundle)):
        if obj is not None and not isinstance(obj, dict):
            checks.append({"check": "%s_document" % label, "ok": False,
                           "detail": "top-level JSON is %s, not an object" % type(obj).__name__})
            errors.append("%s: top-level JSON is not an object" % label)
    if errors:                      # a null/array document cannot be judged further
        return {"ok": False, "undecidable": False, "checks": checks, "errors": errors}

    core = grant_obj.get("grant")
    if not isinstance(core, dict) or not core:
        checks.append({"check": "grant_core", "ok": False, "detail": "grant has no 'grant' object"})
        errors.append("grant: 'grant' is missing or not an object")
        return {"ok": False, "undecidable": False, "checks": checks, "errors": errors}

    allowed = _keys(pq_keys_path)

    # Cannot decide is a real answer: a hybrid artifact with no keys, or with no ML-DSA available.
    if (receipt_entry is not None or bundle is not None or grant_obj):
        hybrid_claim = _has_pq(grant_obj) or (receipt_entry is not None and _has_pq(receipt_entry)) \
            or (bundle is not None and _has_pq(bundle))
        if hybrid_claim and not allowed:
            checks.append({"check": "pq_keys", "ok": None,
                           "detail": "no --pq-keys supplied; cannot decide a hybrid artifact"})
            return {"ok": False, "undecidable": True, "checks": checks, "errors": errors}
        if hybrid_claim and _mldsa() is None:
            checks.append({"check": "pq_keys", "ok": None,
                           "detail": "cryptography with ML-DSA is not installed; cannot decide a hybrid artifact"})
            return {"ok": False, "undecidable": True, "checks": checks, "errors": errors}

    # Classic half of the grant, its signer, the commitment and the receipt hash/binding. (The receipt and
    # bundle signatures are checked below; `verify_offline` only checks the grant's.)
    try:
        classic = base.verify(grant_path, intent_path, signers_path, receipt_path,
                              revoked_path=revoked_path)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        checks.append({"check": "grant_signature", "ok": False, "detail": str(exc)})
        errors.append("grant: %s" % exc)
        return {"ok": False, "undecidable": False, "checks": checks, "errors": errors}
    checks.extend(c for c in classic["checks"] if c["check"] != "grant_signature_pq")
    errors.extend(classic["errors"])

    if allowed:
        _check_pq("grant_signature", grant_obj, "sig_pq", base.jcs(core), allowed, checks, errors)

    if receipt_entry is not None:
        body = receipt_entry.get("body")
        if not isinstance(body, dict) or not body:
            checks.append({"check": "receipt_body", "ok": False, "detail": "receipt has no body object"})
            errors.append("receipt: no body object")
        else:
            signable = {k: v for k, v in body.items() if k not in RECEIPT_EXCLUDE}
            signer = str(body.get("signer") or body.get("approver") or core.get("approver") or "")
            _check_classic("receipt_signature", str(body.get("signature") or ""),
                           base.jcs(signable), signer, signers_path, "mandate",
                           revoked, when, checks, errors)
            if allowed:
                _check_pq("receipt_signature", body, "signature_pq", base.jcs(signable),
                          allowed, checks, errors)

    if bundle is not None:
        signature = bundle.get("signature")
        if not isinstance(signature, dict):
            checks.append({"check": "bundle_signature", "ok": False,
                           "detail": "bundle has no signature object"})
            errors.append("bundle: no signature object")
        else:
            envelope = {k: v for k, v in bundle.items() if k != "signature"}
            if signature.get("alg") != "ssh-ed25519":
                checks.append({"check": "bundle_signature", "ok": False,
                               "detail": "classic half alg is %r, expected 'ssh-ed25519'"
                                         % (signature.get("alg"),)})
                errors.append("bundle: classic half is not ssh-ed25519")
            else:
                signer = str(signature.get("signer") or core.get("approver") or "")
                _check_classic("bundle_signature", str(signature.get("value") or ""),
                               base.jcs(envelope), signer, signers_path, BUNDLE_NAMESPACE,
                               revoked, when, checks, errors)
            if allowed:
                _check_pq("bundle_signature", signature, "pq", base.jcs(envelope),
                          allowed, checks, errors)

    _check_scope(core, when, checks, errors)

    return {"ok": not errors, "undecidable": False, "checks": checks, "errors": errors}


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
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=1))
        return 1
    print(json.dumps(result, indent=1, sort_keys=True))
    if result.get("undecidable"):
        return 2
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
