"""Key lifecycle: fingerprints, revocation, and a list a verifier can read.

A signature is only as good as the answer to "is this key still allowed?". This module
writes the revocation file that `sign.load_revoked` already reads, so revocation does not
depend on a new format:

    <sha256 fingerprint>   # reason, ISO date

    python3 -m mandate.keys revoke ~/.ssh/id_ed25519.pub --revoked trust/revoked_signers \
        --reason "laptop stolen"
    python3 -m mandate.keys list --revoked trust/revoked_signers
    python3 -m mandate.keys check ~/.ssh/id_ed25519.pub --revoked trust/revoked_signers
"""
from __future__ import annotations

import datetime
import hashlib
import os
import subprocess
from typing import Any, Dict, List, Optional


def _b64_pub(text: str) -> str:
    parts = text.strip().split()
    if len(parts) < 2:
        raise ValueError("not an OpenSSH public key")
    return parts[1]


def fingerprint(key_or_path: str) -> str:
    """OpenSSH SHA256 fingerprint of a public key (path or one-line key text)."""
    text = key_or_path
    if os.path.exists(key_or_path):
        text = open(key_or_path, encoding="utf-8").read().strip()
    try:
        raw = __import__("base64").b64decode(_b64_pub(text))
        return "SHA256:" + __import__("base64").b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
    except Exception:
        proc = subprocess.run(["ssh-keygen", "-lf", "-"], input=text.encode(),
                              capture_output=True, timeout=20)
        if proc.returncode != 0:
            raise ValueError("cannot fingerprint key: %s" % proc.stderr.decode()[:120])
        return proc.stdout.decode().split()[1]


def normalize(kid: str) -> str:
    return kid.strip().lower().replace("sha256:", "")


def revoke(revoked_path: str, key_or_path: str, reason: str = "",
           when: Optional[str] = None) -> Dict[str, Any]:
    kid = fingerprint(key_or_path)
    os.makedirs(os.path.dirname(os.path.abspath(revoked_path)) or ".", exist_ok=True)
    stamp = when or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    line = "%s\t# revoked %s: %s\n" % (kid, stamp, (reason or "no reason given")[:200])
    with open(revoked_path, "a", encoding="utf-8") as fh:
        fh.write(line)
    return {"kid": kid, "revoked": revoked_path, "reason": reason, "at": stamp}


def revoked_list(revoked_path: str) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    if not os.path.exists(revoked_path):
        return out
    with open(revoked_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            kid, _, comment = line.partition("#")
            out.append({"kid": kid.strip(), "note": comment.strip()})
    return out


def is_revoked(revoked_path: str, key_or_path: str) -> bool:
    want = normalize(fingerprint(key_or_path))
    return any(normalize(r["kid"]) == want for r in revoked_list(revoked_path))


def main(argv=None) -> int:
    import argparse
    import json
    ap = argparse.ArgumentParser(prog="mandate keys")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("revoke", help="add a key fingerprint to the revocation list")
    r.add_argument("key")
    r.add_argument("--revoked", required=True)
    r.add_argument("--reason", default="")

    ls = sub.add_parser("list", help="list revoked fingerprints")
    ls.add_argument("--revoked", required=True)

    c = sub.add_parser("check", help="is this key revoked?")
    c.add_argument("key")
    c.add_argument("--revoked", required=True)

    a = ap.parse_args(argv)
    if a.cmd == "revoke":
        print(json.dumps(revoke(a.revoked, a.key, a.reason), ensure_ascii=False))
        return 0
    if a.cmd == "list":
        print(json.dumps({"revoked": revoked_list(a.revoked)}, ensure_ascii=False, indent=1))
        return 0
    if a.cmd == "check":
        hit = is_revoked(a.revoked, a.key)
        print(json.dumps({"revoked": hit, "kid": fingerprint(a.key)}, ensure_ascii=False))
        return 0 if not hit else 1
    return 2


if __name__ == "__main__":
    import sys as _sys
    _sys.exit(main())
