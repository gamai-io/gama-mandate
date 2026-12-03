#!/usr/bin/env python3
"""Check what PyPI actually serves against what this repository claims, and that it behaves.

Two failures this exists to catch, both of which happened on 2026-12-03:

1. **Drift in both directions.** The nightly job only failed when PyPI was *older* than
   `tools/published_versions.json`; a release that shipped without the record (or the docs) being updated
   printed a note and passed. The record is bumped in the release commit, so by the time PyPI serves the new
   version the record must already have it - a newer PyPI version is a failure, not a note.

2. **A version that installs but does not behave.** `proofgate-runtime 0.3.13` accepted `false` as exit code
   zero, and `gama-mandate 1.0.59` fired the document rules on 140/360 benign sessions. Both installed fine.
   So the smoke also asserts the three behaviours the corpus numbers depend on, using the *installed* code.

Usage (from a directory that is not the checkout, so nothing is imported from it):

    python3 tools/published_smoke.py            # expects the packages installed from PyPI
    python3 tools/published_smoke.py --json

Exit 0 when every package matches the record and every behaviour holds.
"""
from __future__ import annotations

import argparse
import importlib.metadata as md
import json
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]


def parts(version: str) -> tuple:
    out = []
    for chunk in str(version).split("."):
        digits = "".join(c for c in chunk if c.isdigit())
        out.append(int(digits or 0))
    return tuple(out)


def check_versions() -> list[tuple[str, bool, str]]:
    want = json.loads((ROOT / "tools" / "published_versions.json").read_text(encoding="utf-8"))
    out = []
    for dist, recorded in sorted(want.items()):
        try:
            got = md.version(dist)
        except md.PackageNotFoundError:
            out.append((dist, False, "not installed"))
            continue
        if parts(got) < parts(recorded):
            out.append((dist, False, "PyPI serves %s, record says %s (yank or failed upload?)"
                        % (got, recorded)))
        elif parts(got) > parts(recorded):
            out.append((dist, False, "PyPI serves %s, record still says %s - bump the record with the "
                        "release (the nightly job used to call this a note)" % (got, recorded)))
        else:
            out.append((dist, True, got))
    return out


def check_behaviour() -> list[tuple[str, bool, str]]:
    out = []

    # 1. proofgate: a boolean is not exit code zero.
    try:
        from proofgate_runtime import check as pg_check
        report = pg_check([{"predicate": "rc_zero", "observed": False}])
        out.append(("proofgate rc_zero rejects bool", not report["ok"],
                    "confirmed a boolean failure" if report["ok"] else ""))
        out.append(("proofgate rc_zero accepts 0",
                    pg_check([{"predicate": "rc_zero", "observed": 0}])["ok"], ""))
    except Exception as exc:  # noqa: BLE001
        out.append(("proofgate rc_zero", False, "import/run failed: %s" % exc))

    # 2. mandate: the document rules are corroboration-based, and the old behaviour is behind a flag.
    try:
        import inspect

        from mandate import agentwatch
        src = inspect.getsource(agentwatch)
        out.append(("mandate document rules need two rejections", "_rej >= 2" in src,
                    "" if "_rej >= 2" in src else "the installed agentwatch has no two-rejection gate"))
        out.append(("mandate keeps GAMA_DOCS_MODE=legacy", "legacy" in src, ""))
    except Exception as exc:  # noqa: BLE001
        out.append(("mandate agentwatch", False, "import failed: %s" % exc))

    # 3. tripwire declares the mandate floor its numbers need.
    try:
        requires = md.requires("gamai-tripwire") or []
        floor = [r for r in requires if r.replace(" ", "").startswith("gama-mandate>=1.0.60")]
        out.append(("tripwire requires mandate>=1.0.60", bool(floor),
                    "installed metadata: %s" % "; ".join(requires)))
        got = md.version("gama-mandate")
        out.append(("installed mandate satisfies that floor", parts(got) >= (1, 0, 60), got))
    except Exception as exc:  # noqa: BLE001
        out.append(("tripwire metadata", False, "read failed: %s" % exc))

    # 4. the CLIs exist and answer.
    for cli in ("mandate", "tripwire"):
        try:
            done = subprocess.run([cli, "--help"], capture_output=True, timeout=60)
            out.append(("%s --help" % cli, done.returncode == 0, "exit %d" % done.returncode))
        except (OSError, subprocess.SubprocessError) as exc:
            out.append(("%s --help" % cli, False, str(exc)))
    return out


def check_attestation() -> list[tuple[str, bool, str]]:
    """The docs say the current versions carry no PEP 740 attestation (token uploads). Verify PyPI agrees.

    If a future release is published through trusted publishing, this check fails until the procurement pages
    are updated - which is the point: the claim and the fact move together, in one direction or the other.
    """
    import urllib.error
    import urllib.request

    want = json.loads((ROOT / "tools" / "published_versions.json").read_text(encoding="utf-8"))
    out = []
    attested = []
    for dist, version in sorted(want.items()):
        url = "https://pypi.org/pypi/%s/%s/json" % (dist, version)
        try:
            with urllib.request.urlopen(url, timeout=30) as response:
                files = [f["url"] for f in json.loads(response.read()).get("urls") or []]
        except (urllib.error.URLError, ValueError) as exc:
            out.append(("%s: PyPI JSON" % dist, False, str(exc)))
            continue
        for file_url in files:
            name = file_url.rsplit("/", 1)[-1]
            prov = "https://pypi.org/integrity/%s/%s/%s/provenance" % (dist, version, name)
            request = urllib.request.Request(prov, method="HEAD")
            try:
                with urllib.request.urlopen(request, timeout=30):
                    attested.append("%s %s" % (dist, name))
            except urllib.error.HTTPError as exc:
                if exc.code != 404:
                    out.append(("%s: provenance probe" % dist, False, "HTTP %s" % exc.code))
            except urllib.error.URLError as exc:
                out.append(("%s: provenance probe" % dist, False, str(exc)))
    out.append(("no PEP 740 attestation on the recorded versions", not attested,
                "; ".join(attested[:3]) if attested else ""))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    results = check_versions() + check_behaviour() + check_attestation()
    bad = [r for r in results if not r[1]]
    if args.json:
        print(json.dumps([{"check": c, "ok": ok, "detail": d} for c, ok, d in results], indent=1))
    else:
        for check, ok, detail in results:
            print("%-4s %-46s %s" % ("ok" if ok else "FAIL", check, detail))
        print("\n%d checks, %d failed" % (len(results), len(bad)))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
