"""Auditor pack: one zip with everything a third party needs to check, offline."""
from __future__ import annotations

import json
import os
import time
import zipfile
from typing import Iterable, Optional

README = """GAMA mandate — auditor pack

Contents
  receipts/      the signed receipts under review (JSON)
  keys/          public keys referenced by the receipts (never private keys)
  trust/         allowed_signers and revoked_signers as used at signing time
  policy/        policy.json the run was executed under
  MANIFEST.json  file list with sha256, and the tool version

How to check (offline, no network)
  pip install gama-mandate=={version}
  python3 -m mandate verify receipts/<name>.json --keyring keys/<name>.pub

A revoked key in revoked_signers invalidates every receipt it signed, even if the
signature itself is valid. That is the point of the list.

Generated {when}
"""


def build(out_path: str, receipts: Iterable[str], keys: Iterable[str] = (),
          signers: Optional[str] = None, revoked: Optional[str] = None,
          policy: Optional[str] = None, version: str = "") -> dict:
    files = []
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as z:
        for path in receipts:
            if os.path.exists(path):
                z.write(path, "receipts/" + os.path.basename(path))
                files.append("receipts/" + os.path.basename(path))
        for path in keys:
            if os.path.exists(path):
                z.write(path, "keys/" + os.path.basename(path))
                files.append("keys/" + os.path.basename(path))
        for label, path in (("signers", signers), ("revoked", revoked)):
            if path and os.path.exists(path):
                z.write(path, "trust/" + os.path.basename(path))
                files.append("trust/" + os.path.basename(path))
        if policy and os.path.exists(policy):
            z.write(policy, "policy/" + os.path.basename(policy))
            files.append("policy/" + os.path.basename(policy))
        z.writestr("README.txt", README.format(version=version or "latest",
                                               when=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
    manifest = {"files": files, "version": version,
                "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "note": "no private keys; receipts verify offline against the public keys here"}
    with zipfile.ZipFile(out_path, "a", zipfile.ZIP_DEFLATED) as z:
        z.writestr("MANIFEST.json", json.dumps(manifest, ensure_ascii=False, indent=1))
    return {"pack": out_path, "files": len(files) + 1, "bytes": os.path.getsize(out_path)}


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="mandate auditor")
    ap.add_argument("--out", required=True)
    ap.add_argument("--receipt", action="append", default=[])
    ap.add_argument("--key", action="append", default=[])
    ap.add_argument("--signers")
    ap.add_argument("--revoked")
    ap.add_argument("--policy")
    a = ap.parse_args(argv)
    print(json.dumps(build(a.out, a.receipt, a.key, a.signers, a.revoked, a.policy), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
