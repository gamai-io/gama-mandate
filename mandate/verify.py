"""Verify a Mandate artifact offline, with a public key and nothing else.

The customer should not have to trust our server or our CLI process to know that a
receipt is genuine. Given the artifact, the approver's public key and this module,
everything below is checkable on a machine that has never talked to us:

  * **canonical bytes** — the document is re-serialised with RFC 8785 (JCS) and hashed;
    a ledger entry's `hash` must equal that hash, so any changed byte is visible even
    when the file still parses;
  * **signature** — the SSHSIG blob (what `sign.sign` produces) or a detached Ed25519
    signature is checked against a key the caller supplies, in process, with hashlib;
  * **chain** — when several entries are supplied, every `parent_hash` / `prev` must
    equal the previous entry's hash, so a removed or re-ordered entry is a failure.

Accepted inputs, detected by shape:

  * a ledger entry `{"body": {...}, "hash": "..."}` (what `redeem` writes);
  * a grant `{"grant": {...}, "sig": "-----BEGIN SSH SIGNATURE-----..."}`;
  * a generic envelope `{"payload": ..., "signature": <hex|base64|sshsig>}` with an
    optional `parent_hash`;
  * a JSON array of any of the above, verified as a chain in the given order.

Keys come from `--pubkey` (hex, base64, PEM or an `ssh-ed25519 AAAA...` line) or from
a `--keyring` file with one key per line, each optionally prefixed with a key id.

Exit codes: 0 every check passed, 1 at least one check failed, 2 the input or the key
material could not be read (a decision was never possible).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from typing import Any

from . import core, sshverify, strictjson
from .jcs import canonicalize as _canonicalize

SSHSIG_BEGIN = "-----BEGIN SSH SIGNATURE-----"
PEM_BEGIN = "-----BEGIN PUBLIC KEY-----"
PEM_END = "-----END PUBLIC KEY-----"
#: Ed25519 SubjectPublicKeyInfo: SEQUENCE { SEQUENCE { OID 1.3.101.112 }, BIT STRING key }
_ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")
_HEX = re.compile(r"^(0x)?[0-9a-fA-F]{64}$")


class InputError(ValueError):
    """The document or key material cannot be read, so no verdict is possible."""


def _b64d(text: str) -> bytes:
    compact = "".join(str(text).split())
    return base64.b64decode(compact + "=" * (-len(compact) % 4))


def _fingerprint(key: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(key).digest()).decode().rstrip("=")


# ------------------------------------------------------------------- key parsing
def parse_public_key(text: str) -> bytes:
    """A 32-byte Ed25519 key from hex, base64, PEM or an `ssh-ed25519` line."""
    raw = str(text or "").strip()
    if not raw:
        raise InputError("empty public key")
    lowered = raw.lower()
    if lowered.startswith("hex:"):
        raw = raw[4:].strip()
    elif lowered.startswith("base64:"):
        raw = raw[7:].strip()
    elif lowered.startswith("ed25519:"):
        raw = raw[8:].strip()

    if PEM_BEGIN in raw:
        body = raw.split(PEM_BEGIN, 1)[1].split(PEM_END, 1)[0]
        der = _b64d(body)
        if len(der) == 32:
            return der
        if der.startswith(_ED25519_SPKI) and len(der) == len(_ED25519_SPKI) + 32:
            return der[-32:]
        raise InputError("PEM block is not an Ed25519 public key")

    if "ssh-ed25519" in raw:
        parts = raw.split()
        key = sshverify.public_key_bytes(" ".join(parts[:2]))
        if key is None:
            raise InputError("malformed ssh-ed25519 public key")
        return key

    if _HEX.match(raw):
        return bytes.fromhex(raw[2:] if raw.lower().startswith("0x") else raw)

    try:
        blob = _b64d(raw)
    except (binascii.Error, ValueError):
        raise InputError("public key is not hex, base64, PEM or ssh-ed25519") from None
    if len(blob) == 32:
        return blob
    if blob.startswith(_ED25519_SPKI) and len(blob) == len(_ED25519_SPKI) + 32:
        return blob[-32:]
    raise InputError("base64 public key is not 32 bytes")


def load_keyring(path: str) -> list[dict]:
    """Read a keyring: one key per line, optionally prefixed by a key id.

    Accepted lines, all of which may be mixed in one file::

        kid: finance-approver
        finance-approver ssh-ed25519 AAAAC3Nza... comment
        finance-approver hex:9d61b19d...
        finance-approver base64:nWGxne/9...
        9d61b19d...                       # bare key, id is its fingerprint
        -----BEGIN PUBLIC KEY-----        # PEM blocks are collected separately
        ...
        -----END PUBLIC KEY-----
    """
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        raise InputError("keyring unreadable: %s" % str(exc)[:120]) from exc

    keys: list[dict] = []
    pending_kid = None
    for block in re.findall(re.escape(PEM_BEGIN) + r".*?" + re.escape(PEM_END),
                            text, re.S):
        try:
            key = parse_public_key(block)
        except InputError:
            continue
        keys.append({"kid": pending_kid, "key": key, "source": "pem"})
        pending_kid = None

    without_pem = re.sub(re.escape(PEM_BEGIN) + r".*?" + re.escape(PEM_END), "", text, flags=re.S)
    for raw_line in without_pem.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("kid:"):
            pending_kid = line.split(":", 1)[1].strip() or None
            continue
        tokens = line.split()
        kid = None
        candidate = line
        if tokens[0].startswith(("ssh-ed25519", "sk-ssh-ed25519")):
            candidate = " ".join(tokens[:2])
            kid = tokens[2] if len(tokens) > 2 else None
        elif len(tokens) >= 2 and tokens[1].startswith(("ssh-ed25519", "sk-ssh-ed25519")):
            kid = tokens[0]
            candidate = " ".join(tokens[1:3])
        elif len(tokens) >= 2 and not _looks_like_key(tokens[0]):
            kid = tokens[0]
            candidate = " ".join(tokens[1:])
        try:
            key = parse_public_key(candidate)
        except InputError:
            continue
        keys.append({"kid": kid or pending_kid, "key": key, "source": "line"})
        pending_kid = None

    if not keys:
        raise InputError("keyring holds no usable Ed25519 public key")
    return keys


def _looks_like_key(token: str) -> bool:
    return bool(_HEX.match(token)) or token.lower().startswith(
        ("hex:", "base64:", "ed25519:", "ssh-ed25519", "sk-ssh-ed25519"))


# ------------------------------------------------------------------ verification
def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _decode_raw_signature(value: str) -> bytes | None:
    if _HEX.match(value):
        return bytes.fromhex(value[2:] if value.lower().startswith("0x") else value)
    try:
        blob = _b64d(value)
    except (binascii.Error, ValueError):
        return None
    return blob if len(blob) == 64 else None


def _signature_parts(doc: dict) -> tuple[str, str | None, str | None]:
    """Return (signature text, declared kid, namespace) from the shapes we accept."""
    signature = doc.get("signature")
    kid = doc.get("kid")
    namespace = doc.get("namespace")
    if isinstance(signature, dict):
        kid = signature.get("kid", kid)
        namespace = signature.get("namespace", namespace)
        signature = signature.get("value") or signature.get("sig")
    if signature is None and isinstance(doc.get("sig"), str):
        signature = doc["sig"]
    return (str(signature or ""), (str(kid) if kid else None),
            (str(namespace) if namespace else None))


def _verify_signature(payload: str, signature: str, keys: list[dict],
                      namespace: str = "mandate") -> tuple[bool, str | None, str]:
    """True when `signature` covers `payload` under one of `keys`."""
    if not signature:
        return False, None, "missing signature"
    if not keys:
        return False, None, "no public key supplied"

    if SSHSIG_BEGIN in signature:
        for entry in keys:
            for text in (payload, payload + "\n"):
                try:
                    if sshverify.verify(text, signature, namespace, entry["key"]):
                        return True, entry.get("kid"), ""
                except (ValueError, IndexError):
                    continue
        return False, None, "signature does not verify: SSHSIG does not match the supplied key(s)"

    raw = _decode_raw_signature(signature)
    if raw is None:
        return False, None, "signature is neither SSHSIG nor 64-byte hex/base64"
    message = payload.encode("utf-8")
    for entry in keys:
        if sshverify.ed25519_verify(entry["key"], message, raw):
            return True, entry.get("kid"), ""
    return False, None, "signature does not verify: Ed25519 does not match the supplied key(s)"


def _check_canonical_hash(declared: Any, computed: str, errors: list[str],
                          required: bool = False) -> bool:
    if not declared:
        if required:
            errors.append("entry has no hash to check against its canonical form")
            return False
        return True
    if not isinstance(declared, str) or declared != computed:
        errors.append("canonical hash mismatch: declared %r, computed %s"
                      % (declared, computed))
        return False
    return True


def verify_document(doc: Any, keys: list[dict], namespace: str = "mandate",
                    parent_hash: str | None = None) -> dict:
    """Verify one document. Returns a verdict dict (see `verify`)."""
    errors: list[str] = []
    kid: str | None = None
    doc_hash: str | None = None
    doc_parent: str | None = None

    if not isinstance(doc, dict):
        return {"valid": False, "errors": ["document is not a JSON object"],
                "kid": None, "checked": 1, "hash": None, "parent_hash": None}

    if isinstance(doc.get("body"), dict) and "hash" in doc:
        # a ledger entry, as written by `redeem`
        body = doc["body"]
        canonical = _canonicalize(body)
        computed = _sha256_hex(canonical)
        doc_hash = doc.get("hash")
        _check_canonical_hash(doc_hash, computed, errors, required=True)
        signature, declared_kid, sig_namespace = _signature_parts(body)
        signable = {k: v for k, v in body.items()
                    if k not in core.RECEIPT_SIGN_EXCLUDE}
        payload = _canonicalize(signable)
        ok, matched, why = _verify_signature(
            payload, signature, keys, sig_namespace or namespace)
        if not ok:
            errors.append(why)
        kid = matched or declared_kid or body.get("signer")
        doc_parent = body.get("prev") or body.get("parent_hash")

    elif isinstance(doc.get("grant"), dict):
        # a grant, as written by `make_grant`
        grant = doc["grant"]
        payload = _canonicalize(grant)
        computed = _sha256_hex(payload)
        doc_hash = doc.get("hash") or computed
        if doc.get("hash"):
            _check_canonical_hash(doc.get("hash"), computed, errors)
        signature, declared_kid, sig_namespace = _signature_parts(doc)
        ok, matched, why = _verify_signature(
            payload, signature, keys, sig_namespace or namespace)
        if not ok:
            errors.append(why)
        kid = matched or declared_kid or grant.get("approver")
        doc_parent = doc.get("parent_hash") or grant.get("parent_hash")

    elif "payload" in doc or "signature" in doc or "sig" in doc:
        # a generic signed envelope
        payload_obj = doc.get("payload")
        if payload_obj is None:
            payload_obj = {k: v for k, v in doc.items()
                           if k not in ("signature", "sig", "kid", "namespace",
                                        "parent_hash", "hash")}
        payload = _canonicalize(payload_obj)
        computed = _sha256_hex(payload)
        doc_hash = doc.get("hash") or computed
        _check_canonical_hash(doc.get("hash"), computed, errors)
        signature, declared_kid, sig_namespace = _signature_parts(doc)
        ok, matched, why = _verify_signature(
            payload, signature, keys, sig_namespace or namespace)
        if not ok:
            errors.append(why)
        kid = matched or declared_kid
        doc_parent = doc.get("parent_hash")

    else:
        raise InputError("unrecognised document: expected a ledger entry "
                         "({'body','hash'}), a grant ({'grant','sig'}) or an "
                         "envelope ({'payload','signature'})")

    if parent_hash:
        if not doc_parent:
            errors.append("no parent_hash/prev to check against the supplied parent")
        elif str(doc_parent) != str(parent_hash):
            errors.append("parent hash mismatch: entry says %s, expected %s"
                          % (str(doc_parent)[:16], str(parent_hash)[:16]))

    return {"valid": not errors, "errors": errors, "kid": kid, "checked": 1,
            "hash": doc_hash, "parent_hash": doc_parent}


def verify(doc: Any, keys: list[dict], namespace: str = "mandate",
           parent: str | None = None) -> dict:
    """Verify one document or a chain, returning `{valid, errors, kid, checked}`."""
    if isinstance(doc, list):
        if not doc:
            raise InputError("document array is empty")
        results = []
        for index, item in enumerate(doc):
            verdict = verify_document(item, keys, namespace)
            verdict["errors"] = ["entry %d: %s" % (index + 1, e)
                                 for e in verdict["errors"]]
            results.append(verdict)

        errors: list[str] = []
        for verdict in results:
            errors.extend(verdict["errors"])
        for index in range(1, len(results)):
            previous = results[index - 1].get("hash")
            declared = results[index].get("parent_hash")
            if not declared:
                errors.append("entry %d: no parent_hash/prev, chain cannot be linked"
                              % (index + 1))
            elif previous and declared != previous:
                errors.append("chain broken before entry %d: parent %s, previous hash %s"
                              % (index + 1, str(declared)[:16], str(previous)[:16]))
        if parent is not None:
            first = results[0].get("parent_hash")
            if first != parent:
                errors.append("chain does not start at the supplied parent: %s != %s"
                              % (str(first)[:16], str(parent)[:16]))
        kids = [v.get("kid") for v in results if v.get("kid")]
        return {"valid": not errors, "errors": errors,
                "kid": kids[0] if len(set(kids)) == 1 else (kids[0] if kids else None),
                "checked": len(results)}

    verdict = verify_document(doc, keys, namespace, parent_hash=parent)
    return {"valid": verdict["valid"], "errors": verdict["errors"],
            "kid": verdict["kid"], "checked": 1}


# -------------------------------------------------------------------------- I/O
def load_document(path: str | None, use_stdin: bool = False) -> Any:
    """Read strict JSON from a path, `-`, or stdin."""
    if use_stdin or path in (None, "-"):
        import sys
        raw = sys.stdin.buffer.read()
    else:
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
        except OSError as exc:
            raise InputError("cannot read %s: %s" % (path, str(exc)[:120])) from exc
    if not raw.strip():
        raise InputError("input is empty")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("input is not UTF-8") from None
    try:
        return strictjson.loads_strict(text)
    except strictjson.StrictJSONError as exc:
        raise InputError("invalid JSON (%s)" % exc) from None
    except json.JSONDecodeError as exc:
        raise InputError("invalid JSON: %s" % str(exc)[:120]) from None


def verify_path(path: str | None, pubkey: str | None = None,
                keyring: str | None = None, namespace: str = "mandate",
                parent: str | None = None, use_stdin: bool = False) -> dict:
    """Convenience for callers that have a path (or stdin) instead of a document."""
    keys: list[dict] = []
    if pubkey:
        try:
            key = parse_public_key(pubkey)
        except InputError as exc:
            raise InputError("--pubkey: %s" % exc) from exc
        keys.append({"kid": None, "key": key, "source": "pubkey"})
    if keyring:
        keys.extend(load_keyring(keyring))
    if not keys:
        raise InputError("supply --pubkey or --keyring: a signature cannot be checked "
                         "against an untrusted key embedded in the document")
    doc = load_document(path, use_stdin)
    return verify(doc, keys, namespace=namespace, parent=parent)


def key_id_of(path_or_key: str) -> str:
    """The OpenSSH fingerprint of a key, useful for a stable `kid` in reports."""
    return _fingerprint(parse_public_key(path_or_key))


__all__ = ["InputError", "load_document", "load_keyring", "parse_public_key",
           "verify", "verify_document", "verify_path"]
