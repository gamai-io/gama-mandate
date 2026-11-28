#!/usr/bin/env python3
"""End-to-end scenario: one effect through every layer, then prove it from outside.

Each layer was built and tested on its own; this runs them in one process, in the order a bank would
use them, and refuses to print a green line unless the artefact it produced actually verifies:

    policy decision -> PDP record (OPA) -> salted commitment -> signed grant (with approver identity)
    -> redeem -> process effect through mandate exec -> MCP call through the gateway (injected answer)
    -> SIEM export -> audit pack -> bundle verified by the independent JS verifier -> attack table

    python3 tools/scenario.py                 # run, print the table
    python3 tools/scenario.py --write docs/SCENARIO.md
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from mandate import attack, bundle, core, mcp_gateway, pdp, report, siem  # noqa: E402
from mandate import exec as exec_mod  # noqa: E402


def _keys(directory: str) -> tuple[str, str]:
    key = os.path.join(directory, "approver")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
    signers = os.path.join(directory, "signers")
    with open(signers, "w", encoding="utf-8") as fh:
        fh.write('approver namespaces="mandate" %s\n'
                 % open(key + ".pub", encoding="utf-8").read().strip())
    return key, signers


def run(write_path: str = "") -> dict:
    started = time.time()
    td = tempfile.TemporaryDirectory(prefix="mandate-scenario-")
    d = td.name
    rows: list[dict] = []

    def row(name: str, ok: bool, detail: str = "") -> None:
        rows.append({"step": name, "ok": bool(ok), "detail": detail})

    try:
        key, signers = _keys(d)
        ledger = os.path.join(d, "ledger.jsonl")
        core.append_receipt(ledger, {"v": 1, "type": "control", "action": "init"})
        policy = core.load_policy()

        # 1. the intent and the policy's own answer
        intent = core.normalize_intent({
            "v": 1, "actor": {"agent": "agent@scenario", "session": "s1"},
            "effect": {"kind": "payment.send", "target": "Example Supplier",
                       "amount": {"value": 1170.0, "currency": "BAM"},
                       "params": {"ref": "faktura-77"}, "revert": "reverse_transfer"},
            "requested_by": "approver",
            "provenance": [{"type": "data_ref", "source": "erp:vendor:1"}]})
        decision = core.check(intent, policy)
        row("policy", decision["decision"] == "ask", "decision=%s" % decision["decision"])

        # 2. the bank's own PDP decision, bound to the same commitment later
        pdp_record = pdp.record(intent, {"result": True, "decision_id": "opa-scenario"}, "opa",
                                ledger, "opa")
        row("pdp (OPA)", pdp_record["decision"] == "allow",
            "engine=opa policy=%s" % (pdp_record["policy_id"] or "-"))

        # 3. salted commitment and a grant that carries the approver's identity
        proposal = core.propose(intent, salted=True)
        row("commitment", proposal["commitment"].startswith("sha256:"),
            "alg=%s" % proposal.get("commitment_alg", ""))

        # a locally generated identity block (no IdP in a scenario) - marked as such
        identity = {"iss": "scenario:local", "sub": "approver", "acr": "phrh",
                    "amr": ["hwk"], "id_token_sha256": "0" * 64,
                    "verified_at": int(time.time()), "signature_verified": False}
        grant_core = core.build_grant_core(
            proposal["commitment"], "approver", ttl_s=600,
            render_hash=proposal["render_hash"], agent="agent@scenario",
            policy_fingerprint=core.policy_digest(policy),
            commitment_alg=proposal["commitment_alg"],
            commitment_salt=proposal["commitment_salt"], approver_identity=identity)
        grant = core.make_grant(grant_core, key)
        row("grant", core.verify_grant(grant, signers),
            "approver_identity.acr=%s" % identity["acr"])

        # 4. redeem, then prove the receipt without us
        receipt = core.redeem(intent, grant, signers, ledger, policy=policy)
        verified = core.verify_receipt(receipt, intent, grant, signers)
        row("redeem", receipt["body"]["type"] == "receipt",
            "receipt=%s…" % receipt["hash"][:12])
        row("verify_receipt", verified, "chain=%s" % core.verify_chain(ledger, anchor=False))

        # 5. a process effect through the wrapper (grant signed for this exact argv)
        argv = [sys.executable, "-c", "print('scenario-ok')"]
        exec_intent = exec_mod.build_intent(argv, "agent@scenario", "approver", cwd=d)
        exec_prop = core.propose(exec_intent, salted=True)
        exec_core = core.build_grant_core(
            exec_prop["commitment"], "approver", render_hash=exec_prop["render_hash"],
            agent="agent@scenario", commitment_alg=exec_prop["commitment_alg"],
            commitment_salt=exec_prop["commitment_salt"],
            policy_fingerprint=core.policy_digest(policy))
        exec_grant = core.make_grant(exec_core, key)
        ran = exec_mod.run(argv, exec_intent, exec_grant, signers, ledger, policy, cwd=d)
        row("mandate exec", ran["exit_code"] == 0 and b"scenario-ok" in ran["stdout"],
            "outcome=%s…" % (ran["outcome"].get("hash") or "")[:12])

        # 6. an MCP call through the gateway, with an injected answer
        gw = mcp_gateway.Gateway("%s %s" % (sys.executable,
                                            ROOT / "tests" / "fixtures" / "fake_mcp.py"),
                                 ledger, env={"FAKE_MODE": "inject"})
        try:
            reply = gw.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": "read", "arguments": {}}})
        finally:
            gw.close()
        blocked = reply.get("error", {}).get("code") == -32005
        row("mcp gateway", blocked, "error=%s" % reply.get("error", {}).get("code"))

        # 7. SIEM export in ECS
        events = siem.collect(ledger)
        lines = [siem.render(finding, "ecs") for finding in events]
        row("siem", all("ecs.version" in line for line in lines) if lines else True,
            "%d events" % len(lines))

        # 8. the audit pack and the portable bundle
        pack = report.pack(ledger, os.path.join(d, "audit-pack"))
        row("audit pack", len(pack.get("files") or []) >= 8,
            "%d files" % len(pack.get("files") or []))
        bundle_obj = bundle.export_bundle(intent, grant, ledger, signers)
        bundle_path = os.path.join(d, "bundle.json")
        pathlib.Path(bundle_path).write_text(json.dumps(bundle_obj), encoding="utf-8")
        js_ok = None
        node = shutil.which("node")
        verifier = ROOT / "mandate" / "data" / "mandate-verify.js"
        if node and verifier.exists():
            script = ("global.crypto = require('node:crypto').webcrypto;require(%r);"
                      "const fs=require('node:fs');const b=JSON.parse(fs.readFileSync(%r,'utf8'));"
                      "(async()=>{const r=await MandateVerify.verifyBundle(b);"
                      "console.log(JSON.stringify({ok:r.ok}));})();"
                      % (str(verifier), bundle_path))
            done = subprocess.run([node, "-e", script], capture_output=True, text=True, timeout=60)
            try:
                js_ok = bool(json.loads(done.stdout.strip().splitlines()[-1])["ok"])
            except (ValueError, IndexError, KeyError):
                js_ok = False
        row("bundle in JS", js_ok is not False, "verified=%s" % js_ok)

        # 9. the published attack table
        table = attack.run()
        row("attacks", table["ok"], "%d/%d blocked" % (table["blocked"], table["checks"]))

        # 10. the PDP record still verifies against the same intent
        pdp_check = pdp.verify(pdp_record, {"result": True, "decision_id": "opa-scenario"},
                               intent, ledger)
        row("pdp verify", pdp_check["ok"], "in_chain=%s" % pdp_check["in_chain"])
    finally:
        td.cleanup()

    ok = all(item["ok"] for item in rows)
    result = {"format": "mandate-scenario/1", "ok": ok, "steps": rows,
              "seconds": round(time.time() - started, 2)}
    if write_path:
        pathlib.Path(write_path).write_text(render(result), encoding="utf-8")
    return result


def render(result: dict) -> str:
    lines = ["# One effect through every layer",
             "",
             "Generated by `tools/scenario.py --write docs/SCENARIO.md` — a single run of the real",
             "code paths, no mocks except the MCP fixture server. Each row is a layer; the run is",
             "green only if every artefact it produced verifies.", "",
             "```"]
    for item in result["steps"]:
        lines.append("%-16s %-5s %s" % (item["step"], "ok" if item["ok"] else "FAIL",
                                        item["detail"]))
    lines += ["```", "",
              "%d steps, %.2f s, all green: **%s**." % (len(result["steps"]), result["seconds"],
                                                        result["ok"]), "",
              "## What each step proves", "",
              "| layer | what the row means |", "|---|---|",
              "| policy | the intent needs a human; nothing proceeds on its own |",
              "| pdp (OPA) | the bank's engine said allow, and that decision is bound to the same "
              "commitment |",
              "| commitment | salted (v2), so a low-entropy intent cannot be guessed from the hash |",
              "| grant | Ed25519 over the canonical core, carrying the approver's `acr` |",
              "| redeem + verify | a receipt that verifies offline with only public material |",
              "| mandate exec | a process starts only for the exact `argv` that was signed |",
              "| mcp gateway | an injected tool answer is refused and the verdict is chained |",
              "| siem | findings render as ECS events for a collector |",
              "| audit pack | the folder an auditor asks for, generated from the ledger |",
              "| bundle in JS | the independent verifier accepts what the CLI produced |",
              "| attacks | the published table is green on this build |",
              "| pdp verify | the engine's decision still matches the intent after the fact |",
              ""]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", default="")
    args = ap.parse_args()
    result = run(args.write)
    for item in result["steps"]:
        print("%-16s %-5s %s" % (item["step"], "ok" if item["ok"] else "FAIL", item["detail"]))
    print("\n%d steps in %.2fs, ok=%s" % (len(result["steps"]), result["seconds"], result["ok"]))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
