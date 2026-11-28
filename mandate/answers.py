"""Answer a supplier questionnaire from data, not from a document that drifts.

Banks send the same questionnaire to every vendor: controls, evidence, subprocessors, exits, limits.
The answers already exist in this package — the control matrix, the subprocessor list, the contract
clauses, the provenance of the artefacts. This assembles them into one answer set, with a section that
lists what is **not** answered (SOC 2, pentest, HSM, insurance), because a questionnaire with no gaps
is the one a reviewer stops believing.

Offline by default: the supply-chain section says "not checked" rather than pretending. `--online`
adds the live attestation matrix from PyPI.
"""
from __future__ import annotations

import os
import time

from . import controls

FORMAT = "mandate-answers/1"

EXTERNAL_GAPS = [
    ("SOC 2 Type I/II", "not held; single maintainer, compensating controls shipped instead"),
    ("ISO/IEC 27001", "not held; certifies an organisation, not a product"),
    ("Independent penetration test", "not performed; the internal attack table is published instead"),
    ("HSM / customer-held key", "not shipped; signatures work with an operator-held key, hardware "
                               "approvers can be required by policy"),
    ("SLA / 24x7 support", "not offered; the software is a licence, not a service"),
    ("Cyber / E&O insurance", "not verified"),
    ("Reference customers", "none public"),
]


def _version() -> str:
    pyproject = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                             "pyproject.toml")
    if os.path.exists(pyproject):
        import re
        match = re.search(r'^version = "([^"]+)"', open(pyproject, encoding="utf-8").read(), re.M)
        if match:
            return match.group(1)
    try:
        import mandate
        return str(mandate.__version__)
    except Exception:  # noqa: BLE001
        return ""


def build(online: bool = False) -> dict:
    matrix = controls.summary()
    data = controls.load()
    supply = {"checked": False,
              "note": "offline: run `mandate answers --online` to include the PyPI attestation matrix"}
    if online:
        from . import provenance
        supply = {"checked": True, **provenance.all_packages()}
    return {
        "format": FORMAT,
        "generated": int(time.time()),
        "product": {"name": "gama-mandate", "version": _version(),
                    "licence": "MIT", "runtime_dependencies": "none (standard library)"},
        "controls": {"rows": matrix["rows"], "have": matrix["have"],
                     "partial": matrix["partial"], "gap": matrix["gap"],
                     "detail": [{"n": row["n"], "control": row["control"],
                                 "status": row["status"], "artifact": row["artifact"],
                                 "missing": row["missing"]} for row in data["rows"]]},
        "subprocessors": controls.subprocessors(),
        "contract_clauses": [{"id": clause["id"], "title": clause["title"],
                              "evidence": clause["evidence"]}
                             for clause in controls.contract_clauses()["clauses"]],
        "supply_chain": supply,
        "verification": [
            "mandate controls --summary --framework dora",
            "mandate provenance --version <v>",
            "mandate verify-receipt --bundle <bundle> --signers <signers>",
            "mandate worm-verify --dir <export>",
            "mandate attack --text",
            "mandate audit verify --bundle <bundle> --log-signers <f> --witness-signers <f>",
        ],
        "not_claimed": data.get("not_claimed", []),
        "external_gaps": [{"item": item, "status": status} for item, status in EXTERNAL_GAPS],
    }


def render_markdown(res: dict) -> str:
    lines = ["# Supplier questionnaire answers — %s %s" % (res["product"]["name"],
                                                           res["product"]["version"]),
             "",
             "Generated %s from the shipped data (`mandate answers`). Every row names the artefact "
             "behind it; the gaps are listed, not implied."
             % time.strftime("%Y-%m-%d", time.gmtime(res["generated"])),
             "",
             "## Product", "",
             "| question | answer |", "|---|---|",
             "| licence | %s |" % res["product"]["licence"],
             "| runtime dependencies | %s |" % res["product"]["runtime_dependencies"],
             "| hosted service | no — the software runs on the customer's hosts |",
             "| data processed by the supplier | none |",
             "",
             "## Controls (%d have / %d partial / %d gap)" % (res["controls"]["have"],
                                                             res["controls"]["partial"],
                                                             res["controls"]["gap"]), "",
             "| # | control | status | artefact | still missing |", "|---|---|---|---|---|"]
    for row in res["controls"]["detail"]:
        lines.append("| %d | %s | **%s** | %s | %s |" % (
            row["n"], row["control"], row["status"], row["artifact"], row["missing"]))
    lines += ["", "## Supply chain", ""]
    if res["supply_chain"].get("checked"):
        lines.append("| package | latest | attestation | files |")
        lines.append("|---|---|---|---|")
        for row in res["supply_chain"]["rows"]:
            lines.append("| `%s` | %s | **%s** | %s/%s |" % (
                row["project"], row.get("version") or "—", row.get("code"),
                row.get("attested", "—"), row.get("files", "—")))
        lines.append("")
        lines.append(res["supply_chain"]["note"])
    else:
        lines.append("Not checked in this run: " + res["supply_chain"]["note"])
    lines += ["", "## Subprocessors", "", res["subprocessors"]["statement"], "",
              "## Contract clauses", "",
              "| id | title | evidence |", "|---|---|---|"]
    for clause in res["contract_clauses"]:
        lines.append("| %s | %s | %s |" % (clause["id"], clause["title"], clause["evidence"]))
    lines += ["", "## How to verify any answer above", "", "```bash"]
    lines += res["verification"]
    lines += ["```", "", "## Not claimed", ""]
    for item in res["not_claimed"]:
        lines.append("- " + item)
    lines += ["", "## Open items (external, not code)", "", "| item | status |", "|---|---|"]
    for gap in res["external_gaps"]:
        lines.append("| %s | %s |" % (gap["item"], gap["status"]))
    lines.append("")
    return "\n".join(lines)
