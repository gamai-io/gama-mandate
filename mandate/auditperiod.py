"""A signed, self-contained evidence pack for a period - and an offline verifier for it.

`mandate audit bundle` proves one transaction. An auditor asks a different question: "show me every
approval between these dates, what was refused, what your own control matrix admits is missing, and let
me verify it without your systems." This module builds that pack and verifies it.

What the pack contains
    ledger.jsonl     every ledger entry in the period, byte-for-byte as appended
    controls.json    the shipped control matrix, filtered to one framework
    report.md        the human summary, including the gaps
    MANIFEST.sha256  one line per file
    pack.json        index, counts, chain heads, Merkle root, file digests, signature

The signature covers the Merkle root over the entry hashes and the digests of the files, so a pack that
loses, reorders or edits one entry fails verification with the component named. It proves integrity and
authorship of what is in the pack. It does not prove that the ledger contains everything that happened:
that is the coverage question, and the pack states the coverage class it can and cannot see.
"""
from __future__ import annotations

import calendar
import hashlib
import json
import pathlib
import time

from . import __version__, controls, core, sign, tlog
from .strictjson import load_strict

FORMAT = "mandate-audit-period/1"
# The namespace is the one every mandate signers file already carries ("mandate"). Separation between
# document types comes from the payload, whose first field is this format string, and from the fact that
# the verifier recomputes that payload itself. The verifier must therefore never take the namespace from
# the artifact: a pack that names "mandate-export" would otherwise be checked against a different key set
# and a different document type. An audit found exactly that, hence this constant.
NAMESPACE = sign.DEFAULT_NAMESPACE


class PeriodError(core.MandateError):
    pass


def _sha_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_time(value: str) -> int:
    """Epoch seconds from `YYYY-MM-DD`, `YYYY-MM-DDTHH:MM[:SS]`, or a raw epoch."""
    text = str(value or "").strip()
    if not text:
        raise PeriodError("empty date")
    if text.isdigit():
        return int(text)
    try:
        for suffix in ("Z", "+00:00"):
            if text.endswith(suffix):
                text = text[: -len(suffix)]
        # UTC, and independent of the host's TZ: time.mktime - time.timezone is wrong across DST and
        # changes the answer on a machine set to Europe/Berlin (an audit caught this).
        if len(text) == 10:
            return int(calendar.timegm(time.strptime(text, "%Y-%m-%d")))
        if len(text) == 16:
            return int(calendar.timegm(time.strptime(text, "%Y-%m-%dT%H:%M")))
        if len(text) >= 19:
            return int(calendar.timegm(time.strptime(text[:19], "%Y-%m-%dT%H:%M:%S")))
    except ValueError as exc:
        raise PeriodError("unreadable date: %s" % text[:40]) from exc
    raise PeriodError("unreadable date: %s" % text[:40])


def _bounds(start: str, until: str) -> tuple[int, int, str, str]:
    """`YYYY-MM-DD` means the whole day; a timestamp means exactly that second."""
    first = parse_time(start)
    last = parse_time(until)
    if not str(until).strip().isdigit() and len(str(until).strip()) == 10:
        last = last + 86399                 # the whole last day, inclusive
    if last < first:
        raise PeriodError("until is before from")
    return first, last, str(start), str(until)


def _safe_path(root: pathlib.Path, name: str) -> pathlib.Path:
    """A file name from the pack is untrusted: it must stay inside the pack directory."""
    if not name or name.startswith(("/", "\\")) or ".." in pathlib.PurePosixPath(name).parts:
        raise PeriodError("unsafe file name in pack: %r" % name)
    root = root.resolve()
    path = (root / name).resolve()
    if path != root and root not in path.parents:
        raise PeriodError("file escapes the pack directory: %r" % name)
    return path


def _entry_hash(entry: dict) -> str:
    return core.sha256(core.jcs(entry.get("body") or {}))


def build(ledger_path: str, start: str, until: str, key_path: str, out_dir: str,
          signer: str | None = None, framework: str = "", force: bool = False) -> dict:
    first, last, from_text, until_text = _bounds(start, until)
    out = pathlib.Path(out_dir)
    if out.exists() and any(out.iterdir()) and not force:
        raise PeriodError("output directory is not empty: %s (use --force)" % out)

    entries: list[dict] = []
    lines: list[str] = []
    for entry in core.read_ledger(ledger_path):
        body = entry.get("body") or {}
        moment = body.get("ts")
        if not isinstance(moment, (int, float)):
            continue
        if first <= float(moment) <= last:
            entries.append(entry)
            lines.append(json.dumps(entry, sort_keys=True, separators=(",", ":"),
                                    ensure_ascii=False))
    skipped_no_ts = 0
    for entry in core.read_ledger(ledger_path):
        body = entry.get("body") or {}
        if not isinstance(body.get("ts"), (int, float)):
            skipped_no_ts += 1
    if not entries:
        raise PeriodError("no ledger entries between %s and %s" % (from_text, until_text))

    # the chain must hold inside the slice, starting from the entry the slice hangs on
    previous = str((entries[0].get("body") or {}).get("prev") or "GENESIS")
    for index, entry in enumerate(entries, start=1):
        body = entry.get("body") or {}
        if body.get("prev") != previous:
            raise PeriodError("chain broken at entry %d of the slice" % index)
        if entry.get("hash") != _entry_hash(entry):
            raise PeriodError("entry %d does not match its own hash" % index)
        previous = str(entry.get("hash"))

    try:
        leaves = [tlog.leaf_hash(bytes.fromhex(_entry_hash(entry))) for entry in entries]
    except ValueError as exc:
        raise PeriodError("an entry hash is not hexadecimal") from exc
    root = tlog.merkle_root(leaves).hex()

    matrix = controls.load()
    if framework:
        matrix = {"framework": framework,
                  "controls": [row for row in matrix.get("controls", [])
                               if framework in (row.get("frameworks") or [framework])],
                  "not_claimed": matrix.get("not_claimed", [])}
    controls_bytes = json.dumps(matrix, indent=1, sort_keys=True, ensure_ascii=False).encode("utf-8")

    counts = {"entries": len(entries), "lines_without_timestamp": skipped_no_ts}
    for field in ("type", "decision", "coverage"):
        tally: dict[str, int] = {}
        for entry in entries:
            key = str((entry.get("body") or {}).get(field) or "unset")
            tally[key] = tally.get(key, 0) + 1
        counts["by_" + field] = dict(sorted(tally.items()))

    pack = {
        "format": FORMAT,
        "tool": "gama-mandate %s" % __version__,
        "created_at": int(time.time()),
        "period": {"from": from_text, "until": until_text,
                   "from_ts": first, "until_ts": last,
                   "inclusive": "both ends"},
        "counts": counts,
        "chain": {"head_before": str((entries[0].get("body") or {}).get("prev") or "GENESIS"),
                  "head_after": str(entries[-1].get("hash"))},
        "entries": [{"index": i, "hash": str(e.get("hash")),
                     "ts": int((e.get("body") or {}).get("ts") or 0)}
                    for i, e in enumerate(entries, start=1)],
        "entries_root": root,
        "controls": {"framework": framework or "all",
                     "sha256": hashlib.sha256(controls_bytes).hexdigest(),
                     "summary": controls.summary(framework) if framework else controls.summary()},
        "not_claimed": matrix.get("not_claimed", []),
    }

    out.mkdir(parents=True, exist_ok=True)
    (out / "ledger.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (out / "controls.json").write_bytes(controls_bytes)
    (out / "report.md").write_text(_report(pack, out), encoding="utf-8")

    files = {name: _sha_file(out / name)
             for name in ("ledger.jsonl", "controls.json", "report.md")}
    manifest = "".join("%s  %s\n" % (files[name], name) for name in sorted(files))
    (out / "MANIFEST.sha256").write_text(manifest, encoding="utf-8")
    # the manifest is what an auditor with sha256sum reads first; signing it as well is the difference
    # between a convenience file and a document that cannot be swapped
    files["MANIFEST.sha256"] = _sha_file(out / "MANIFEST.sha256")
    payload = core.jcs({
        "format": pack["format"], "period": pack["period"], "counts": pack["counts"],
        "chain": pack["chain"], "entries_root": pack["entries_root"],
        "controls": pack["controls"], "files": files,
    })
    pack["files"] = files
    pack["signature"] = {
        "alg": "ssh-ed25519", "signer": signer or key_path, "namespace": NAMESPACE,
        "sig": sign.sign(payload, key_path, NAMESPACE),
    }
    (out / "pack.json").write_text(json.dumps(pack, indent=1, sort_keys=True,
                                              ensure_ascii=False) + "\n", encoding="utf-8")
    return {"ok": True, "out": str(out), "entries": len(entries), "entries_root": root,
            "head_before": pack["chain"]["head_before"], "head_after": pack["chain"]["head_after"],
            "files": len(files) + 2}


def _report(pack: dict, out: pathlib.Path) -> str:
    counts = pack["counts"]
    lines = [
        "# Evidence pack, %s to %s" % (pack["period"]["from"], pack["period"]["until"]),
        "",
        "Built by %s on %s. Signed with an Ed25519 key in namespace `%s` (the payload starts with `%s`, so"
        % (pack["tool"], time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime(pack["created_at"])),
           NAMESPACE, FORMAT),
        "it cannot be confused with a receipt or an export bundle); the signature covers the Merkle",
        "root over every entry and the digest of every file.",
        "",
        "| what | value |",
        "|---|---|",
        "| entries in the period | %d |" % counts["entries"],
        "| by decision | %s |" % ", ".join("%s=%d" % kv for kv in counts.get("by_decision", {}).items()),
        "| by coverage | %s |" % ", ".join("%s=%d" % kv for kv in counts.get("by_coverage", {}).items()),
        "| chain enters at | `%s` |" % pack["chain"]["head_before"][:32],
        "| chain ends at | `%s` |" % pack["chain"]["head_after"][:32],
        "| Merkle root | `%s` |" % pack["entries_root"],
        "| controls snapshot | `%s` (%s) |" % (pack["controls"]["sha256"][:32], pack["controls"]["framework"]),
        "",
        "## Verify it without our systems",
        "",
        "```bash",
        "mandate audit verify-period --pack %s --signers allowed_signers" % out.name,
        "```",
        "",
        "The verifier recomputes every entry hash, the chain links, the Merkle root, the file digests and",
        "the signature. It exits non-zero and names the component that failed: signature, manifest,",
        "chain, merkle or period.",
        "",
        "## What this pack does not prove",
        "",
        "- **Completeness.** It holds every entry in the ledger for this period, not every action that",
        "  happened. Actions that never reached the ledger are outside it - that is what `coverage`",
        "  classes are for, and the counts above say which ones appear.",
        "- **Compliance.** The control snapshot is our own matrix, with `have`, `partial` and `gap` rows.",
        "  It is an input for an auditor, not a certificate.",
        "- **Availability of the key.** A verifier needs the public key and a policy of whose keys it",
        "  trusts; the pack cannot prove that the signer was authorised at signing time.",
        "",
        "## What the control matrix admits is missing",
        "",
    ]
    gaps = [row for row in (pack.get("not_claimed") or [])]
    if gaps:
        lines += ["- %s" % str(item) for item in gaps]
    else:
        lines.append("- nothing listed in `not_claimed` for this snapshot")
    return "\n".join(lines) + "\n"


def verify(pack_dir: str, signers_path: str, revoked_path: str | None = None) -> dict:
    root = pathlib.Path(pack_dir)
    result: dict = {"valid": False, "pack": str(root), "checks": {}, "code": None}

    def fail(code: str, detail: str) -> dict:
        result["code"] = code
        result["detail"] = detail
        return result

    try:
        pack = load_strict(root / "pack.json")
        if not isinstance(pack, dict):
            return fail("pack_unreadable", "pack.json is not an object")
    except OSError as exc:
        return fail("pack_missing", "pack.json unreadable: %s" % str(exc)[:120])
    except Exception as exc:  # StrictJSONError or ValueError: duplicate keys, NaN, oversize integers
        return fail("pack_unreadable", "pack.json is not strict JSON: %s" % str(exc)[:120])

    if pack.get("format") != FORMAT:
        return fail("format", "expected %s, got %r" % (FORMAT, pack.get("format")))

    # 1. files
    files = pack.get("files") or {}
    problems = []
    for name, expected in sorted(files.items()):
        try:
            path = _safe_path(root, str(name))
        except PeriodError as exc:
            return fail("manifest", str(exc))
        if not path.exists():
            problems.append("%s missing" % name)
        elif _sha_file(path) != expected:
            problems.append("%s changed" % name)
    for entry in sorted(root.rglob("*")):
        if entry.is_dir():
            return fail("manifest", "unexpected directory in pack: %s" % entry.name)
        if entry.name in files or entry.name == "pack.json":
            continue
        problems.append("unlisted file: %s" % entry.name)
    # the manifest an auditor reads with sha256sum must describe exactly the signed set
    manifest_path = root / "MANIFEST.sha256"
    if manifest_path.exists():
        try:
            listed = {}
            for line in manifest_path.read_text(encoding="utf-8").splitlines():
                digest, _, name = line.partition("  ")
                listed[name.strip()] = digest.strip()
        except OSError:
            return fail("manifest", "MANIFEST.sha256 unreadable")
        expected_set = {k: v for k, v in files.items() if k != "MANIFEST.sha256"}
        if listed != expected_set:
            return fail("manifest", "MANIFEST.sha256 does not match the signed file set")
    result["checks"]["files"] = not problems
    if problems:
        return fail("manifest", "; ".join(problems))

    # 2. ledger slice: hashes, chain, period
    first, last = int(pack["period"]["from_ts"]), int(pack["period"]["until_ts"])
    entries = []
    for line in (root / "ledger.jsonl").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            entries.append(json.loads(line))
        except ValueError as exc:
            return fail("unreadable", "ledger line is not JSON: %s" % str(exc)[:120])
    if len(entries) != int((pack.get("counts") or {}).get("entries") or -1):
        return fail("count", "counts.entries does not match the file")
    previous = str(pack["chain"]["head_before"])
    for index, entry in enumerate(entries, start=1):
        body = entry.get("body") or {}
        if entry.get("hash") != _entry_hash(entry):
            return fail("entry_hash", "entry %d does not match its hash" % index)
        if body.get("prev") != previous:
            return fail("chain", "entry %d does not link to the previous hash" % index)
        if not first <= float(body.get("ts") or 0) <= last:
            return fail("period", "entry %d is outside the period" % index)
        previous = str(entry.get("hash"))
    if previous != str(pack["chain"]["head_after"]):
        return fail("chain_head", "the last entry is not the recorded head")
    result["checks"]["ledger"] = True

    # 3. merkle root
    leaves = [tlog.leaf_hash(bytes.fromhex(_entry_hash(entry))) for entry in entries]
    computed = tlog.merkle_root(leaves).hex()
    result["checks"]["merkle"] = computed == str(pack["entries_root"])
    if not result["checks"]["merkle"]:
        return fail("merkle", "root is %s, expected %s" % (computed[:32], str(pack["entries_root"])[:32]))

    # 4. controls snapshot
    blob = (root / "controls.json").read_bytes()
    result["checks"]["controls"] = (
        hashlib.sha256(blob).hexdigest() == str((pack.get("controls") or {}).get("sha256")))
    if not result["checks"]["controls"]:
        return fail("controls", "controls.json does not match its recorded digest")

    # 5. signature
    sig = pack.get("signature") or {}
    if str(sig.get("namespace") or NAMESPACE) != NAMESPACE:
        return fail("namespace", "the pack names a namespace it is not allowed to use: %r"
                    % str(sig.get("namespace"))[:40])
    payload = core.jcs({
        "format": pack["format"], "period": pack["period"], "counts": pack["counts"],
        "chain": pack["chain"], "entries_root": pack["entries_root"],
        "controls": pack["controls"], "files": pack["files"],
    })
    try:
        result["checks"]["signature"] = bool(sign.verify(
            payload, str(sig.get("signer") or ""), str(sig.get("sig") or ""), signers_path,
            NAMESPACE, revoked_path=revoked_path))
    except Exception:  # noqa: BLE001 - a verifier must not crash on a malformed signature
        result["checks"]["signature"] = False
    if not result["checks"]["signature"]:
        return fail("signature", "the pack signature does not verify against %s" % signers_path)

    result["valid"] = True
    result["period"] = pack["period"]
    result["entries"] = len(entries)
    result["entries_root"] = pack["entries_root"]
    return result
