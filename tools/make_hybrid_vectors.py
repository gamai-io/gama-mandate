#!/usr/bin/env python3
"""Generate the hybrid test vectors in `spec/vectors/hybrid/`.

The keys here are worthless on purpose: the ML-DSA-65 key is derived from a fixed 32-byte seed and the
Ed25519 key is generated fresh, so anyone can reproduce the verdict without trusting us. The point of the
vectors is that two implementations must agree on four files: valid, stripped (PQ half removed), tampered
(PQ half changed), and a classic-only grant checked by a verifier that was given PQ keys.

    python3 tools/make_hybrid_vectors.py
"""
from __future__ import annotations

import base64
import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from mandate import core, export, hybrid  # noqa: E402
from mandate import log as mlog  # noqa: E402

OUT = ROOT / "spec" / "vectors" / "hybrid"
SEED = b"\x07" * 32          # a fixed seed: the same key every time, obviously not a secret


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    for name in ("intent.json", "grant.json", "grant-stripped.json", "grant-pq-tampered.json",
                 "receipt.json", "bundle.json", "allowed_signers", "pq.pub", "ledger.jsonl"):
        target = OUT / name
        if target.exists():
            target.unlink()

    approver = str(OUT / "approver")
    for suffix in ("", ".pub"):
        if os.path.exists(approver + suffix):
            os.unlink(approver + suffix)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", approver], check=True)
    pub = pathlib.Path(approver + ".pub").read_text(encoding="utf-8").strip()
    (OUT / "allowed_signers").write_text(
        'approver namespaces="mandate,mandate-export" %s\n' % pub, encoding="utf-8")

    # ML-DSA-65 from a fixed seed
    pq_key = str(OUT / "pq.key")
    key = hybrid.mldsa.MLDSA65PrivateKey.from_seed_bytes(SEED)
    os.chmod(OUT, 0o755)
    fd = os.open(pq_key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key.private_bytes_raw())
    pq_public = base64.b64encode(key.public_key().public_bytes_raw()).decode()
    (OUT / "pq.pub").write_text(pq_public + "\n", encoding="utf-8")

    intent = {
        "v": 1,
        "actor": {"agent": "agent@example"},
        "effect": {"kind": "payment.send", "target": "Example Supplier",
                   "amount": {"value": 1170.0, "currency": "BAM"},
                   "params": {"ref": "faktura-77"}},
        "requested_by": "approver",
        "nonce": "hybrid-vector-1",
        "provenance": [{"type": "data_ref", "source": "erp:vendor:1",
                        "covers": ["target", "amount"]}],
    }
    (OUT / "intent.json").write_text(json.dumps(intent, indent=1, sort_keys=True) + "\n",
                                     encoding="utf-8")

    proposal = core.propose(intent)
    # The vectors must stay usable: a one-hour grant made the "valid grant" fixture expired the next day,
    # and a verifier that checks `scope.not_after` (spec/verify_hybrid.py does) then rightly refuses it.
    grant_core = core.build_grant_core(proposal["commitment"], "approver", ttl_s=10 * 365 * 24 * 3600,
                                       render_hash=proposal["render_hash"],
                                       agent="agent@example")
    grant = core.make_grant(grant_core, approver, pq_key_path=pq_key)
    (OUT / "grant.json").write_text(json.dumps(grant, indent=1, sort_keys=True) + "\n",
                                    encoding="utf-8")

    stripped = {"grant": grant["grant"], "sig": grant["sig"]}
    (OUT / "grant-stripped.json").write_text(json.dumps(stripped, indent=1, sort_keys=True) + "\n",
                                             encoding="utf-8")

    tampered = json.loads(json.dumps(grant))
    sig = tampered["sig_pq"]["signature"]
    tampered["sig_pq"]["signature"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    (OUT / "grant-pq-tampered.json").write_text(
        json.dumps(tampered, indent=1, sort_keys=True) + "\n", encoding="utf-8")

    ledger = OUT / "ledger.jsonl"
    receipt = core.redeem(intent, grant, str(OUT / "allowed_signers"), str(ledger),
                          policy=core.load_policy(), sign_key=approver, signer="approver",
                          pq_key=pq_key)
    (OUT / "receipt.json").write_text(json.dumps(receipt, indent=1, sort_keys=True) + "\n",
                                      encoding="utf-8")

    # A log key and a tree head, so the bundle can be verified end to end.
    logkey = str(OUT / "logkey")
    for suffix in ("", ".pub"):
        if os.path.exists(logkey + suffix):
            os.unlink(logkey + suffix)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", logkey], check=True)
    with open(OUT / "allowed_signers", "a", encoding="utf-8") as fh:
        fh.write('log1 namespaces="mandate-log" %s\n'
                 % pathlib.Path(logkey + ".pub").read_text(encoding="utf-8").strip())
    leaves = mlog.leaves_from_ledger(str(ledger))
    payload = mlog.sth_payload("log1", mlog.log_id_from_key(logkey), len(leaves),
                               mlog.root_hex(leaves))
    sth = mlog.sign_sth(payload, logkey)
    bundle = export.build_bundle(receipt, intent, grant, mlog.inclusion_proof(leaves, 0),
                                 key_path=approver, signer="approver", sth=sth,
                                 pq_key_path=pq_key)
    (OUT / "bundle.json").write_text(json.dumps(bundle, indent=1, sort_keys=True) + "\n",
                                     encoding="utf-8")
    for name in ("approver", "approver.pub", "logkey", "logkey.pub", "pq.key"):
        target = OUT / name
        if target.exists():
            target.unlink()
    print("vectors written to %s" % OUT)
    print("pq public key: %s" % pq_public)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
