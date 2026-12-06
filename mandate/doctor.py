"""`mandate doctor`: check the things we claim, on the host that will run them.

A vendor says "we support cgroup freeze". The doctor says whether *this* host has cgroup v2 and can
create a cgroup; whether an RFC 3161 authority answers; whether a browser verifier and Node are
present; whether the installed distribution carries a PEP 740 attestation; whether the ledger chain
holds. Each line is `ok`, `fail` or `skipped` — a network check that was not run is `skipped`, never a
green tick.

Offline by default. `--online` adds the TSA and PyPI checks, because both need the network and a
customer in an air-gapped environment should still be able to run the doctor.
"""
from __future__ import annotations

import os
import shutil
import sys

from . import core


def _line(name: str, state: str, detail: str = "") -> dict:
    return {"check": name, "state": state, "detail": detail}


def check_python() -> dict:
    version = sys.version.split()[0]
    major, minor = (int(part) for part in version.split(".")[:2])
    ok = (major, minor) >= (3, 9)
    return _line("python", "ok" if ok else "fail", "%s (>=3.9 required)" % version)


def check_ssh_keygen() -> dict:
    found = shutil.which("ssh-keygen")
    return _line("ssh-keygen", "ok" if found else "fail",
                 found or "not found: signing and verification are unavailable")


def check_policy(path: str) -> dict:
    try:
        policy = core.load_policy(path)
    except (core.MandateError, OSError, ValueError) as exc:
        return _line("policy", "fail", str(exc)[:160])
    return _line("policy", "ok", "%d effects, default=%s"
                 % (len(policy.get("effects") or {}), policy.get("default")))


def check_signers(path: str) -> dict:
    if os.path.exists(path):
        count = sum(1 for line in open(path, encoding="utf-8") if line.strip()
                    and not line.startswith("#"))
        return _line("signers", "ok", "%d entries in %s" % (count, path))
    return _line("signers", "warn", "no signers file at %s (verification will refuse)" % path)


def check_cgroup() -> dict:
    from . import warden
    if not warden.cgroup_available():
        return _line("cgroup v2 freeze", "skipped",
                     "cgroup v2 not mounted: the warden falls back to SIGSTOP and says so")
    root = os.path.join(warden.CGROUP_ROOT, "mandate")
    try:
        os.makedirs(os.path.join(root, "doctor-probe"), exist_ok=True)
        os.rmdir(os.path.join(root, "doctor-probe"))
    except OSError as exc:
        return _line("cgroup v2 freeze", "warn",
                     "cgroup v2 present but not writable (%s): needs root or a delegated subtree"
                     % str(exc)[:80])
    return _line("cgroup v2 freeze", "ok", "can create a cgroup under %s" % root)


def check_verifier() -> dict:
    here = os.path.dirname(os.path.abspath(__file__))
    verifier = os.path.join(here, "data", "mandate-verify.js")
    if not os.path.exists(verifier):
        return _line("browser verifier", "fail", "mandate-verify.js is missing from the package")
    node = shutil.which("node")
    return _line("browser verifier", "ok",
                 "%s present; node %s" % (os.path.basename(verifier), "available" if node
                                          else "not available (the page still works in a browser)"))


def check_ledger(path: str) -> dict:
    if not os.path.exists(path):
        return _line("ledger", "skipped", "no %s yet" % path)
    try:
        ok = bool(core.verify_chain(path, anchor=False))
    except Exception as exc:  # noqa: BLE001
        return _line("ledger", "fail", "chain does not verify: %s" % str(exc)[:120])
    entries = len(core.read_ledger(path))
    return _line("ledger", "ok" if ok else "fail", "%d entries, chain %s"
                 % (entries, "valid" if ok else "BROKEN"))


def check_anchor(ledger_path: str, anchors_dir: str = "anchors") -> dict:
    from . import anchor
    if not os.path.exists(ledger_path):
        return _line("anchor freshness", "skipped", "no ledger to anchor")
    try:
        status = anchor.status(ledger_path, anchors_dir)
    except Exception as exc:  # noqa: BLE001
        return _line("anchor freshness", "warn", str(exc)[:120])
    return _line("anchor freshness", "ok" if status.get("ok") else "warn",
                 "%s: %s" % (status.get("code"), status.get("message")
                             or "age %.1f h" % (status.get("age_hours") or 0)))


def check_tsa(online: bool) -> dict:
    if not online:
        return _line("RFC 3161 authority", "skipped", "offline: run `mandate doctor --online`")
    import hashlib

    from . import anchor
    try:
        token = anchor.request_token(hashlib.sha256(b"doctor").hexdigest())
    except Exception as exc:  # noqa: BLE001
        return _line("RFC 3161 authority", "fail", str(exc)[:160])
    info = anchor.parse_response(token)
    return _line("RFC 3161 authority", "ok" if info.get("status") == 0 else "warn",
                 "%s gen_time=%s" % (anchor.DEFAULT_TSA, info.get("gen_time")))


def check_provenance(online: bool) -> dict:
    if not online:
        return _line("PEP 740 attestation", "skipped", "offline: run `mandate doctor --online`")
    from . import provenance
    version = ""
    try:
        import mandate
        version = str(mandate.__version__)
    except Exception:  # noqa: BLE001
        pass
    result = provenance.check(version or "0")
    return _line("PEP 740 attestation", "ok" if result.get("ok") else "warn",
                 "%s: %s (%s/%s files)" % (version or "?", result.get("code"),
                                           result.get("attested"), result.get("files_total")))


def check_revocation(revoked: str) -> dict:
    if not revoked:
        return _line("revocation list", "warn", "no path configured: a compromised key cannot be retired")
    if not os.path.exists(revoked):
        return _line("revocation list", "warn", "%s does not exist yet (empty is fine, missing is not)" % revoked)
    try:
        from .keys import revoked_list
        rows = revoked_list(revoked)
    except Exception as exc:
        return _line("revocation list", "fail", str(exc)[:120])
    return _line("revocation list", "ok", "%d fingerprints revoked" % len(rows))


def check_key_separation(signers: str) -> dict:
    """An approver private key on the agent host defeats the whole design."""
    from .sign import _parse_line  # same parser the verifier uses
    fingerprints = set()
    try:
        for line in open(signers, encoding="utf-8"):
            entry = _parse_line(line)
            if entry:
                fingerprints.add(entry["fingerprint"].lower().replace("sha256:", ""))
    except OSError:
        return _line("key separation", "skipped", "no signers file to compare against")
    found = []
    ssh_dir = os.path.expanduser("~/.ssh")
    if os.path.isdir(ssh_dir):
        import subprocess
        for name in os.listdir(ssh_dir):
            path = os.path.join(ssh_dir, name)
            if not os.path.isfile(path) or name.endswith(".pub"):
                continue
            try:
                proc = subprocess.run(["ssh-keygen", "-y", "-f", path], capture_output=True, timeout=10)
                if proc.returncode != 0:
                    continue
                pub = proc.stdout.decode().strip().split()
                if len(pub) < 2:
                    continue
                from .keys import fingerprint
                if fingerprint(" ".join(pub[:2])).lower().replace("sha256:", "") in fingerprints:
                    found.append(name)
            except Exception:
                continue
    if found:
        return _line("key separation", "fail",
                     "approver private key on this host: %s" % ", ".join(found))
    return _line("key separation", "ok", "no approver private key found under ~/.ssh")


def check_hardware() -> dict:
    from . import hardware
    info = hardware.detect()
    if info["hardware_keys_in_signers"]:
        return _line("hardware key", "ok",
                     "%d sk- key(s) in allowed_signers; ssh-keygen -Y %s"
                     % (info["hardware_keys_in_signers"], "available" if info["ssh-keygen -Y sign"] else "missing"))
    if not info["ssh-keygen -Y sign"]:
        return _line("hardware key", "fail", "ssh-keygen -Y sign is unavailable: a token cannot sign here")
    return _line("hardware key", "warn",
                  "no sk- key in allowed_signers: grants can be signed by software keys "
                  "(set require_hardware_key on the effect to refuse them)")


def run(policy: str = "", signers: str = "signers", ledger: str = "ledger.jsonl",
        anchors_dir: str = "anchors", online: bool = False, revoked: str = "") -> dict:
    checks = [
        check_python(), check_ssh_keygen(), check_policy(policy), check_signers(signers),
        check_revocation(revoked), check_key_separation(signers), check_hardware(),
        check_cgroup(), check_verifier(), check_ledger(ledger),
        check_anchor(ledger, anchors_dir), check_tsa(online), check_provenance(online),
    ]
    failed = [c for c in checks if c["state"] == "fail"]
    return {"format": "mandate-doctor/1", "online": bool(online), "checks": checks,
            "ok": not failed,
            "summary": {"ok": sum(1 for c in checks if c["state"] == "ok"),
                        "warn": sum(1 for c in checks if c["state"] == "warn"),
                        "skipped": sum(1 for c in checks if c["state"] == "skipped"),
                        "fail": len(failed)}}


def render(result: dict) -> str:
    width = max(len(c["check"]) for c in result["checks"]) + 2
    lines = ["%-*s %-8s %s" % (width, "check", "state", "detail")]
    for check in result["checks"]:
        lines.append("%-*s %-8s %s" % (width, check["check"], check["state"], check["detail"]))
    s = result["summary"]
    lines.append("")
    lines.append("%d ok, %d warn, %d skipped, %d fail%s"
                 % (s["ok"], s["warn"], s["skipped"], s["fail"],
                    "" if result["online"] else "  (offline: network checks skipped)"))
    return "\n".join(lines)
