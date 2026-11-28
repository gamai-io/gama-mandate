"""CycloneDX VEX, and the honest difference between "no known issues" and "no issues".

A VEX document answers one question per vulnerability: does this product ship that vulnerable
component, and if so, is it exploitable here? For a package with **zero runtime dependencies** and no
advisories against it, the truthful VEX has an empty `vulnerabilities` array — not a claim of
perfection, but a statement that there is nothing to analyse.

That distinction is written into the document as a property so a reader cannot mistake it for an
all-clear, and `mandate vex --check` refuses to emit a "not_affected" statement without an id.
"""
from __future__ import annotations

import os

FORMAT = "CycloneDX"
SPEC = "1.5"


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


def build(statements: list[dict] | None = None, component: str = "gama-mandate",
          version: str = "") -> dict:
    """statements: [{"id": "CVE-…", "status": "not_affected", "justification": ..., "detail": …}]"""
    vulns = []
    for item in statements or []:
        vuln_id = str(item.get("id") or "").strip()
        if not vuln_id:
            raise ValueError("a VEX statement needs a vulnerability id; 'not_affected' without an "
                             "id is an all-clear nobody asked for")
        status = str(item.get("status") or "")
        if status not in ("not_affected", "affected", "fixed", "under_investigation"):
            raise ValueError("unknown VEX status %r" % status)
        row = {"id": vuln_id, "analysis": {"state": status}}
        if item.get("justification"):
            row["analysis"]["justification"] = str(item["justification"])
        if item.get("detail"):
            row["analysis"]["detail"] = str(item["detail"])
        vulns.append(row)
    return {
        "bomFormat": FORMAT,
        "specVersion": SPEC,
        "version": 1,
        "metadata": {
            "timestamp": __import__("time").strftime("%Y-%m-%dT%H:%M:%SZ",
                                                     __import__("time").gmtime()),
            "component": {"type": "library", "name": component, "version": version or _version(),
                          "supplier": {"name": "gamai / GAMA TRADE d.o.o."}},
            "properties": [
                {"name": "mandate:vex_scope",
                 "value": "zero runtime dependencies; statements are added when an advisory exists"},
                {"name": "mandate:not_a_claim",
                 "value": "an empty vulnerabilities array means no advisory is known, not that the "
                          "software has no defects"},
                {"name": "mandate:process",
                 "value": "SECURITY.md and docs/VULNERABILITY_DISCLOSURE.md (intake, triage, fix, "
                          "advisory, public log entry)"},
            ],
        },
        "vulnerabilities": vulns,
    }


def check(doc: dict) -> dict:
    problems = []
    if doc.get("bomFormat") != FORMAT:
        problems.append("bomFormat must be CycloneDX")
    for row in doc.get("vulnerabilities") or []:
        if not row.get("id"):
            problems.append("statement without id")
        state = (row.get("analysis") or {}).get("state")
        if state not in ("not_affected", "affected", "fixed", "under_investigation"):
            problems.append("bad state for %s" % row.get("id"))
        if state == "not_affected" and not (row.get("analysis") or {}).get("justification"):
            problems.append("not_affected without justification: %s" % row.get("id"))
    return {"ok": not problems, "statements": len(doc.get("vulnerabilities") or []),
            "problems": problems}
