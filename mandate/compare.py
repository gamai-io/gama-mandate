"""Compare our own versions: what moved between two control matrices or two policies.

"We improved" is a claim; a diff is evidence. This reads a control matrix or a policy from an older git
tag (or two files) and reports, per row, whether it improved, regressed or changed shape. A regression
(`have` → `partial`) is the row that matters, so the command exits 4 when one appears.

    mandate compare --kind controls --since v1.0.17
    mandate compare --kind policy --old old.json --new new.json
"""
from __future__ import annotations

import json
import subprocess

STATUS_ORDER = {"gap": 0, "partial": 1, "have": 2}


class CompareError(Exception):
    pass


def load_json_arg(path: str = "", since: str = "", default: str = "", rel: str = "") -> dict:
    """A file, or the same path inside a git tag, or the shipped default."""
    if path:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    if since:
        rel = rel or default
        try:
            proc = subprocess.run(["git", "show", "%s:%s" % (since, rel)],
                                  capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as exc:
            raise CompareError("git is not usable here: %s" % str(exc)[:120]) from exc
        if proc.returncode != 0:
            raise CompareError("%s does not contain %s: %s"
                               % (since, rel, (proc.stderr or "")[:160]))
        return json.loads(proc.stdout)
    with open(default, encoding="utf-8") as fh:
        return json.load(fh)


def diff_controls(old: dict, new: dict) -> dict:
    old_rows = {int(row["n"]): row for row in old.get("rows") or []}
    new_rows = {int(row["n"]): row for row in new.get("rows") or []}
    rows = []
    for number in sorted(set(old_rows) | set(new_rows)):
        before, after = old_rows.get(number), new_rows.get(number)
        if before is None:
            rows.append({"n": number, "change": "added", "old": None, "new": after.get("status")})
            continue
        if after is None:
            rows.append({"n": number, "change": "removed", "old": before.get("status"),
                         "new": None})
            continue
        old_status, new_status = str(before.get("status")), str(after.get("status"))
        moved = STATUS_ORDER.get(new_status, 0) - STATUS_ORDER.get(old_status, 0)
        artifact_changed = (before.get("artifact") != after.get("artifact")
                           or before.get("missing") != after.get("missing"))
        change = ("improved" if moved > 0 else "regressed" if moved < 0
                  else "edited" if artifact_changed else "same")
        rows.append({"n": number, "change": change, "old": old_status, "new": new_status,
                     "control": after.get("control") or before.get("control"),
                     "artifact_changed": artifact_changed})
    summary = {kind: sum(1 for row in rows if row["change"] == kind)
               for kind in ("improved", "regressed", "edited", "added", "removed", "same")}
    return {"format": "mandate-compare-controls/1", "rows": rows, "summary": summary,
            "ok": summary["regressed"] == 0}


def diff_policy(old: dict, new: dict) -> dict:
    old_effects = old.get("effects") or {}
    new_effects = new.get("effects") or {}
    rows = []
    for kind in sorted(set(old_effects) | set(new_effects)):
        before, after = old_effects.get(kind), new_effects.get(kind)
        if before is None:
            rows.append({"effect": kind, "change": "added", "new": _short(after)})
            continue
        if after is None:
            rows.append({"effect": kind, "change": "removed", "old": _short(before)})
            continue
        changed = {key: {"old": before.get(key), "new": after.get(key)}
                   for key in set(before) | set(after) if before.get(key) != after.get(key)}
        rows.append({"effect": kind, "change": "edited" if changed else "same",
                     "fields": changed})
    summary = {kind: sum(1 for row in rows if row["change"] == kind)
               for kind in ("added", "removed", "edited", "same")}
    widened = [row for row in rows if row["change"] == "edited"
               and "max_auto" in row.get("fields", {})
               and (row["fields"]["max_auto"]["new"] or 0) > (row["fields"]["max_auto"]["old"] or 0)]
    return {"format": "mandate-compare-policy/1", "rows": rows, "summary": summary,
            "widened_limits": [row["effect"] for row in widened],
            "ok": not widened}


def _short(rule: dict | None) -> dict:
    rule = rule or {}
    return {k: rule.get(k) for k in ("risk", "max_auto", "deny", "max_auto_currency")
            if rule.get(k) not in (None, "")}


def render(result: dict) -> str:
    lines = []
    if result["format"].endswith("controls/1"):
        lines.append("%-3s %-10s %-8s %-8s %s" % ("#", "change", "old", "new", "control"))
        for row in result["rows"]:
            lines.append("%-3s %-10s %-8s %-8s %s" % (
                row["n"], row["change"], row.get("old") or "-", row.get("new") or "-",
                (row.get("control") or "")[:52]))
    else:
        lines.append("%-18s %-10s %s" % ("effect", "change", "detail"))
        for row in result["rows"]:
            detail = ""
            if row.get("fields"):
                detail = ", ".join("%s %s→%s" % (k, v["old"], v["new"])
                                   for k, v in row["fields"].items())
            elif row.get("new") or row.get("old"):
                detail = json.dumps(row.get("new") or row.get("old"), sort_keys=True)
            lines.append("%-18s %-10s %s" % (row["effect"], row["change"], detail[:60]))
    if result.get("widened_limits"):
        lines.append("")
        lines.append("WIDENED LIMITS: " + ", ".join(result["widened_limits"]))
    return "\n".join(lines)
