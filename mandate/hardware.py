"""Hardware keys: enroll, sign, and refuse software keys where a token is required.

A software key on the agent host defeats the separation the design depends on. This module
makes the hardware path explicit and checkable:

    python3 -m mandate.hardware detect            # what this host can do
    python3 -m mandate.hardware enroll            # the command to create a resident key
    python3 -m mandate.hardware sign file.json --key ~/.ssh/id_ed25519_sk

Enrollment uses OpenSSH's FIDO support (`ssh-keygen -t ed25519-sk`), which works with a
YubiKey or any FIDO2 authenticator. Signing uses `ssh-keygen -Y sign`, so the private key
never leaves the token. A policy effect can require this with `"require_hardware_key": true`
— `core.redeem` then rejects a grant signed by a software key (`sk-` prefix missing).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from typing import Any, Dict, Optional


def detect() -> Dict[str, Any]:
    ssh_keygen = shutil.which("ssh-keygen")
    y = subprocess.run([ssh_keygen, "-Y", "sign"], capture_output=True) if ssh_keygen else None
    text = ((y.stderr + y.stdout).lower() if y is not None else b"")
    y_ok = bool(y is not None and (b"namespace" in text or b"usage" in text))
    sk_keys = 0
    signers = os.environ.get("MANDATE_SIGNERS", "trust/allowed_signers")
    if os.path.exists(signers):
        for line in open(signers, encoding="utf-8"):
            if "sk-ssh-" in line:
                sk_keys += 1
    return {
        "ssh-keygen": bool(ssh_keygen),
        "ssh-keygen -Y sign": y_ok,
        "pcscd": bool(shutil.which("pcscd")),
        "ykman": bool(shutil.which("ykman")),
        "hardware_keys_in_signers": sk_keys,
        "verdict": ("a hardware key is registered" if sk_keys else
                    "no sk- key in allowed_signers: grants can be signed by software keys"),
    }


ENROLL = "ssh-keygen -t ed25519-sk -O resident -O verify-required -C \"{principal}\" -f {path}"


def enroll_command(principal: str = "approver", path: str = "~/.ssh/id_ed25519_sk") -> Dict[str, str]:
    return {"command": ENROLL.format(principal=principal, path=path),
            "note": "touch the token when asked; -O verify-required enforces a PIN or presence check",
            "then": "add the .pub line to trust/allowed_signers with namespaces=\"mandate\""}


def sign_command(path: str, namespace: str = "mandate") -> Dict[str, str]:
    return {"command": "ssh-keygen -Y sign -f %s -n %s <file>" % (path, namespace),
            "note": "the signature goes to <file>.sig; the private key never leaves the token"}


def external_signer(path: str, namespace: str = "mandate") -> str:
    """A `--signer-command` compatible adapter for `core.sign_receipt_external`."""
    return ("sh -c 'cat > /tmp/mandate-signing.$$ && ssh-keygen -Y sign -f %s -n %s "
            "/tmp/mandate-signing.$$ >/dev/null 2>&1 && cat /tmp/mandate-signing.$$.sig; "
            "rm -f /tmp/mandate-signing.$$ /tmp/mandate-signing.$$.sig'" % (path, namespace))


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="mandate hardware")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("detect")
    e = sub.add_parser("enroll")
    e.add_argument("--principal", default="approver")
    e.add_argument("--path", default="~/.ssh/id_ed25519_sk")
    s = sub.add_parser("sign-command")
    s.add_argument("--key", default="~/.ssh/id_ed25519_sk")
    a = ap.parse_args(argv)
    if a.cmd == "detect":
        print(json.dumps(detect(), ensure_ascii=False, indent=1))
        return 0
    if a.cmd == "enroll":
        print(json.dumps(enroll_command(a.principal, a.path), ensure_ascii=False, indent=1))
        return 0
    print(json.dumps(sign_command(a.key), ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
