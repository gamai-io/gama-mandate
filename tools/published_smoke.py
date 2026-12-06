#!/usr/bin/env python3
"""Check what PyPI serves against what this repository claims, **and execute the hybrid path**.

Why this file was rewritten (2026-12-04)
----------------------------------------
The previous smoke checked the two-rejection document gate by reading the installed source with
``"_rej >= 2" in src``. That is a check on a *string*, not on behaviour: renaming the gate, inverting a
comparison, or deleting the call site kept the string in place and the smoke stayed green. It also did not
exercise the hybrid (Ed25519 + ML-DSA-65) verifier at all, so ``spec/verify_hybrid.py`` could regress to
accepting a classic-only receipt and nothing in CI would notice.

Everything that asserted a behaviour is now a subprocess with an expected **exit code** and an expected
reason. `spec/verify_hybrid.py` is the program under test:

    (a) a valid hybrid grant/receipt/bundle               -> exit 0
    (b) a receipt whose classic half is empty (forged)    -> exit 1, "no classic half"
    (c) a bundle without its classic half                 -> exit 1, "classic half"
    (d) an expired grant (signatures all valid)           -> exit 1, "expired"
    (e) --pq-keys given while ML-DSA is unavailable       -> exit 2, "undecidable"
    (f) --help                                            -> exit 0

(e) is executed, not simulated-ish: a child interpreter hides
``cryptography.hazmat.primitives.asymmetric.mldsa`` in ``sys.modules`` and runs the real verifier via
``runpy``. The verifier must answer "cannot decide" (2), never "ok" (0).

The README claim ("requires **both**; removing the PQ half is a failed verification") is tied to (b) and (c):
if either negative case exits 0, the claim is reported as not holding - the sentence and the behaviour move
together.

Network: only the PyPI JSON/provenance probes. Any network error is a *skip with a reason*, never a failure.
Everything else is local, deterministic, and works from a wheel-only install.

Usage:

    python3 tools/published_smoke.py              # expect the eight packages installed from PyPI
    python3 tools/published_smoke.py --json
    python3 tools/published_smoke.py --no-network # skip the PyPI probes

Exit 0 when every check holds (skips allowed); 1 when any check fails.
"""
from __future__ import annotations

import argparse
import importlib.metadata as md
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
VERIFIER = ROOT / "spec" / "verify_hybrid.py"
VEC = ROOT / "spec" / "vectors" / "hybrid"
NEG = ROOT / "tests" / "fixtures" / "hybrid_negative"

#: the README sentence the negative cases below make true or false
README_CLAIM = ("requires **both**", "not a downgrade")


def _record(results: list, check: str, ok, detail: str, expected: str = "", got: str = "") -> None:
    """ok=True pass, ok=False fail, ok=None skipped/informational."""
    results.append({"check": check, "ok": ok, "detail": detail,
                    "expected": expected, "got": got})


def parts(version: str) -> tuple:
    out = []
    for chunk in str(version).split("."):
        digits = "".join(c for c in chunk if c.isdigit())
        out.append(int(digits or 0))
    return tuple(out)


# ----------------------------------------------------------------------------------------------------------
# release identity: pyproject == __version__ == record == PyPI == tag
# ----------------------------------------------------------------------------------------------------------
def check_release_identity(network: bool) -> list:
    out: list = []

    def read_version(path: pathlib.Path, pattern: str) -> str | None:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            return None
        match = re.search(pattern, text, re.M)
        return match.group(1) if match else None

    pyproject = read_version(ROOT / "pyproject.toml", r'^version\s*=\s*"([^"]+)"')
    if pyproject is None:
        _record(out, "pyproject.toml declares a version", False, "no version = \"...\" line")
        return out
    _record(out, "pyproject.toml declares a version", True, pyproject, "a version", pyproject)

    # `mandate/__init__.py` falls back to a literal when the dist metadata is absent; read that literal.
    source = read_version(ROOT / "mandate" / "__init__.py", r'__version__\s*=\s*"([^"]+)"')
    _record(out, "__version__ matches pyproject.toml", source == pyproject,
            "%s vs %s" % (source, pyproject), pyproject, str(source))

    record_path = ROOT / "tools" / "published_versions.json"
    try:
        record = json.loads(record_path.read_text(encoding="utf-8"))
        recorded = record.get("gama-mandate")
    except (OSError, ValueError) as exc:
        recorded = None
        _record(out, "published_versions.json is readable", False, str(exc))
    if recorded is not None:
        _record(out, "record matches pyproject.toml", parts(recorded) == parts(pyproject),
                "record says %s" % recorded, pyproject, str(recorded))

    # The tag is what a verifier pins; it must name the version the source declares.
    tag_check = "tag v%s exists" % pyproject
    try:
        done = subprocess.run(["git", "-C", str(ROOT), "tag", "--list", "v*"],
                              capture_output=True, text=True, timeout=30)
        tags = [t for t in done.stdout.split() if t]
    except (OSError, subprocess.SubprocessError) as exc:
        _record(out, tag_check, None, "git unavailable: %s" % exc, tag_check, "skipped")
    else:
        if not tags:
            _record(out, tag_check, None,
                    "no v* tags in this checkout (shallow clone?); not checked",
                    tag_check, "skipped")
        else:
            present = ("v" + pyproject) in tags
            _record(out, tag_check, present, "tag %s %s" % ("v" + pyproject, "present" if present else "missing"),
                    tag_check, "one of %d tags" % len(tags))

    if not network:
        _record(out, "PyPI serves pyproject.toml's version", None,
                "network probes skipped with --no-network", "PyPI %s" % pyproject, "skipped")
        return out

    import urllib.error
    import urllib.request

    try:
        with urllib.request.urlopen("https://pypi.org/pypi/gama-mandate/json", timeout=30) as response:
            served = json.loads(response.read())["info"]["version"]
    except (urllib.error.URLError, OSError, ValueError, KeyError) as exc:
        _record(out, "PyPI serves pyproject.toml's version", None,
                "network unavailable (%s); not checked" % exc, "PyPI %s" % pyproject, "skipped")
        return out
    _record(out, "PyPI serves pyproject.toml's version", parts(served) == parts(pyproject),
            "PyPI serves %s" % served, pyproject, served)
    return out


# ----------------------------------------------------------------------------------------------------------
# installed distributions vs the record (kept from the original smoke)
# ----------------------------------------------------------------------------------------------------------
def check_versions() -> list:
    want = json.loads((ROOT / "tools" / "published_versions.json").read_text(encoding="utf-8"))
    out: list = []
    for dist, recorded in sorted(want.items()):
        try:
            got = md.version(dist)
        except md.PackageNotFoundError:
            _record(out, dist, False, "not installed", recorded, "not installed")
            continue
        if parts(got) < parts(recorded):
            _record(out, dist, False, "installed %s, record says %s (yank or failed upload?)"
                    % (got, recorded), recorded, got)
        elif parts(got) > parts(recorded):
            _record(out, dist, False, "installed %s, record still says %s - bump the record with the "
                    "release (the nightly job used to call this a note)" % (got, recorded), recorded, got)
        else:
            _record(out, dist, True, got, recorded, got)
    return out


# ----------------------------------------------------------------------------------------------------------
# the executable hybrid cases
# ----------------------------------------------------------------------------------------------------------
def _run(args: list[str], timeout: int = 180):
    return subprocess.run([sys.executable, str(VERIFIER), *args],
                          capture_output=True, text=True, timeout=timeout)


def _verdict(done):
    try:
        return json.loads(done.stdout)
    except ValueError:
        return None


def _check_map(verdict: dict) -> dict:
    return {c["check"]: c["ok"] for c in verdict.get("checks") or []}


def hybrid_case(results: list, name: str, args: list[str], expect_exit: int,
                expect_reason: str | None = None, checks_ok: tuple = (),
                checks_false: tuple = ()) -> bool:
    """Run the verifier and assert exit code, the reason, and named per-check verdicts."""
    expected = "exit %d%s" % (expect_exit, " + %r" % expect_reason if expect_reason else "")
    try:
        done = _run(args)
    except (OSError, subprocess.SubprocessError) as exc:
        _record(results, name, False, "could not run the verifier: %s" % exc, expected, "did not run")
        return False
    verdict = _verdict(done)
    problems = []
    if done.returncode != expect_exit:
        problems.append("exit %d, expected %d" % (done.returncode, expect_exit))
    if verdict is None:
        problems.append("stdout is not a JSON verdict: %r" % done.stdout[-200:])
    else:
        text = " ".join(str(e) for e in verdict.get("errors") or []) + " " + str(verdict)
        if expect_reason and expect_reason not in text:
            problems.append("reason does not mention %r" % expect_reason)
        checks = _check_map(verdict)
        for wanted in checks_ok:
            if checks.get(wanted) is not True:
                problems.append("check %s is %r, expected true" % (wanted, checks.get(wanted)))
        for wanted in checks_false:
            if checks.get(wanted) is not False:
                problems.append("check %s is %r, expected false" % (wanted, checks.get(wanted)))
    got = "exit %d" % done.returncode
    if verdict is not None:
        first_error = (verdict.get("errors") or [""])[0]
        if first_error:
            got += "; " + str(first_error)[:120]
    _record(results, name, not problems, "; ".join(problems) if problems else "as expected",
            expected, got)
    return not problems


def hybrid_args(**over) -> list[str]:
    paths = {
        "grant": VEC / "grant.json",
        "intent": VEC / "intent.json",
        "signers": VEC / "allowed_signers",
        "receipt": VEC / "receipt.json",
        "pq": VEC / "pq.pub",
        "bundle": VEC / "bundle.json",
    }
    paths.update(over)
    return ["--grant", str(paths["grant"]),
            "--intent", str(paths["intent"]),
            "--signers", str(paths["signers"]),
            "--receipt", str(paths["receipt"]),
            "--pq-keys", str(paths["pq"]),
            "--bundle", str(paths["bundle"])]


def check_hybrid(results: list) -> dict:
    """Execute the six required cases; return which negative cases passed for the claims check."""
    executed: dict = {}

    # (a) the well-formed artifact: every half on every artifact
    executed["valid"] = hybrid_case(
        results, "hybrid: valid grant+receipt+bundle -> 0", hybrid_args(), 0,
        checks_ok=("grant_signature", "grant_signature_pq", "receipt_signature", "receipt_signature_pq",
                   "bundle_signature", "bundle_signature_pq", "grant_scope_not_after"))

    # (b) a receipt whose classic half is empty: the PQ half alone must not pass
    executed["receipt_classic_missing"] = hybrid_case(
        results, "hybrid: receipt with empty classic half -> 1",
        hybrid_args(receipt=NEG / "receipt-stripped-classic.json", intent=VEC / "intent.json"), 1,
        expect_reason="no classic half", checks_false=("receipt_signature",))

    # (c) a bundle without its classic half
    executed["bundle_classic_missing"] = hybrid_case(
        results, "hybrid: bundle without classic half -> 1",
        ["--grant", str(VEC / "grant.json"), "--intent", str(VEC / "intent.json"),
         "--signers", str(VEC / "allowed_signers"), "--pq-keys", str(VEC / "pq.pub"),
         "--bundle", str(NEG / "bundle-noclassic.json")], 1,
        expect_reason="classic half", checks_false=("bundle_signature",))

    # (d) an expired grant, even though every signature verifies
    executed["expired"] = hybrid_case(
        results, "hybrid: expired grant -> 1",
        ["--grant", str(NEG / "grant-longexpired.json"), "--signers", str(NEG / "allowed_signers"),
         "--pq-keys", str(NEG / "pq.pub")], 1,
        expect_reason="expired", checks_false=("grant_scope_not_after",))

    # (e) --pq-keys + ML-DSA unavailable: "cannot decide" (2), never "ok"
    wrapper = (
        "import runpy, sys\n"
        "sys.modules['cryptography.hazmat.primitives.asymmetric.mldsa'] = None\n"
        "sys.argv = [%r] + %r\n"
        "runpy.run_path(%r, run_name='__main__')\n"
    ) % (str(VERIFIER), ["--grant", str(VEC / "grant.json"), "--signers", str(VEC / "allowed_signers"),
                         "--pq-keys", str(VEC / "pq.pub")], str(VERIFIER))
    expected = "exit 2 (undecidable)"
    try:
        done = subprocess.run([sys.executable, "-c", wrapper], capture_output=True, text=True, timeout=180)
        verdict = _verdict(done)
        ok = done.returncode == 2 and verdict is not None \
            and verdict.get("undecidable") is True and verdict.get("ok") is False
        _record(results, "hybrid: --pq-keys without ML-DSA -> 2", ok,
                "exit %d, undecidable=%r" % (done.returncode,
                                             None if verdict is None else verdict.get("undecidable")),
                expected, "exit %d" % done.returncode)
        executed["no_mldsa"] = ok
    except (OSError, subprocess.SubprocessError) as exc:
        _record(results, "hybrid: --pq-keys without ML-DSA -> 2", None,
                "could not hide the module cleanly: %s" % exc, expected, "skipped")
        executed["no_mldsa"] = None

    # (f) the verifier itself answers --help
    try:
        done = subprocess.run([sys.executable, str(VERIFIER), "--help"],
                              capture_output=True, text=True, timeout=60)
        ok = done.returncode == 0 and "usage" in (done.stdout + done.stderr).lower()
        _record(results, "verify_hybrid.py --help -> 0", ok,
                "exit %d" % done.returncode, "exit 0 + usage", "exit %d" % done.returncode)
    except (OSError, subprocess.SubprocessError) as exc:
        _record(results, "verify_hybrid.py --help -> 0", False, str(exc), "exit 0", "did not run")
    return executed


def check_claim_holds(executed: dict) -> list:
    """The README sentence and the executed verdicts must agree; otherwise the claim does not hold."""
    out: list = []
    try:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
    except OSError as exc:
        _record(out, "README both-halves claim", False, "README unreadable: %s" % exc)
        return out
    present = all(phrase in readme for phrase in README_CLAIM)
    negatives = {k: executed.get(k) for k in ("receipt_classic_missing", "bundle_classic_missing")}
    held = all(v is True for v in negatives.values())
    detail = "README says both halves are required; executed negatives: " + ", ".join(
        "%s=%s" % (k, {True: "refused as required", False: "NOT refused as required",
                       None: "skipped"}[v]) for k, v in negatives.items())
    if not present:
        detail = "README no longer states the both-halves requirement (looked for %r)" % (README_CLAIM,)
    elif not held:
        detail += " - the README claim does not hold against the verifier"
    _record(out, "README both-halves claim holds", present and held, detail,
            "claim present and both negatives refused",
            "present=%s, refused=%s" % (present, held))
    return out


# ----------------------------------------------------------------------------------------------------------
# installed-code behaviours (kept, plus the document gate is now executed instead of grepped)
# ----------------------------------------------------------------------------------------------------------
def check_behaviour() -> list:
    out: list = []

    # 1. proofgate: a boolean is not exit code zero.
    try:
        from proofgate_runtime import check as pg_check
        report = pg_check([{"predicate": "rc_zero", "observed": False}])
        _record(out, "proofgate rc_zero rejects bool", not report["ok"],
                "a boolean as exit code", "rejected", "accepted" if report["ok"] else "rejected")
        _record(out, "proofgate rc_zero accepts 0",
                pg_check([{"predicate": "rc_zero", "observed": 0}])["ok"], "the integer 0",
                "accepted", "accepted")
    except Exception as exc:  # noqa: BLE001
        _record(out, "proofgate rc_zero", False, "import/run failed: %s" % exc, "runs", "import failed")

    # 2. mandate: the document rule needs *two* rejections. This used to be `"_rej >= 2" in src`; run it.
    try:
        import os

        from mandate import agentwatch

        def session(statuses, referer="/docs/api.md"):
            rows = [{"ts": 1000.0 + i, "ip": "203.0.113.9", "ua": "curl/8.5", "method": "GET",
                     "path": "/api/v1/invoices", "status": code, "referer": referer}
                    for i, code in enumerate(statuses)]
            return agentwatch.analyse(rows, window=0, now=1000.0)["sessions"]["203.0.113.9"]

        one = session([200, 401, 200])
        two = session([401, 401, 200])
        gate_ok = (one["points"] == 0 and two["points"] >= 3
                   and "docs_link_follow" in {f["rule"] for f in two["findings"]})
        _record(out, "mandate doc rule needs two rejections (executed)", gate_ok,
                "1 rejection -> %d points, 2 rejections -> %d points (%s)"
                % (one["points"], two["points"],
                   ",".join(sorted({f["rule"] for f in two["findings"]})) or "no finding"),
                "1 rejection: 0 points, 2 rejections: docs_link_follow",
                "1 rejection: %d points, 2 rejections: %d points" % (one["points"], two["points"]))

        # The opt-out must actually restore the old behaviour, not merely be mentioned in a comment.
        saved = os.environ.get("GAMA_DOCS_MODE")
        os.environ["GAMA_DOCS_MODE"] = "legacy"
        try:
            legacy = session([200, 401, 200])
        finally:
            if saved is None:
                os.environ.pop("GAMA_DOCS_MODE", None)
            else:
                os.environ["GAMA_DOCS_MODE"] = saved
        _record(out, "GAMA_DOCS_MODE=legacy restores the old rule (executed)",
                legacy["points"] >= 3 and "docs_link_follow" in {f["rule"] for f in legacy["findings"]},
                "legacy with 1 rejection -> %d points" % legacy["points"],
                ">=3 points on one rejection", "%d points" % legacy["points"])
    except Exception as exc:  # noqa: BLE001
        _record(out, "mandate agentwatch", False, "import/run failed: %s" % exc, "runs", "import failed")

    # 3. tripwire declares the mandate floor its numbers need.
    try:
        requires = md.requires("gamai-tripwire") or []
        floor = [r for r in requires if r.replace(" ", "").startswith("gama-mandate>=1.0.60")]
        _record(out, "tripwire requires mandate>=1.0.60", bool(floor),
                "installed metadata: %s" % "; ".join(requires), ">=1.0.60", "see metadata")
        got = md.version("gama-mandate")
        _record(out, "installed mandate satisfies that floor", parts(got) >= (1, 0, 60), got, ">=1.0.60", got)
    except Exception as exc:  # noqa: BLE001
        _record(out, "tripwire metadata", False, "read failed: %s" % exc, "readable", "read failed")

    # 4. the CLIs exist and answer.
    for cli in ("mandate", "tripwire"):
        try:
            done = subprocess.run([cli, "--help"], capture_output=True, timeout=60)
            _record(out, "%s --help" % cli, done.returncode == 0, "exit %d" % done.returncode,
                    "exit 0", "exit %d" % done.returncode)
        except (OSError, subprocess.SubprocessError) as exc:
            _record(out, "%s --help" % cli, False, str(exc), "exit 0", "did not run")
    return out


# ----------------------------------------------------------------------------------------------------------
# PEP 740: the docs say the recorded versions carry no attestation
# ----------------------------------------------------------------------------------------------------------
def check_attestation(network: bool) -> list:
    if not network:
        return [{"check": "PEP 740 attestation probe", "ok": None,
                 "detail": "network probes skipped with --no-network",
                 "expected": "no attestation", "got": "skipped"}]
    import urllib.error
    import urllib.request

    want = json.loads((ROOT / "tools" / "published_versions.json").read_text(encoding="utf-8"))
    out: list = []
    attested: list = []
    attested_files: set = set()
    expected_files: set = set()
    missing: list = []
    unreachable = None
    for dist, version in sorted(want.items()):
        url = "https://pypi.org/pypi/%s/%s/json" % (dist, version)
        try:
            with urllib.request.urlopen(url, timeout=30) as response:
                files = [f["url"] for f in json.loads(response.read()).get("urls") or []]
        except urllib.error.HTTPError as exc:
            if exc.code == 404:            # a recorded release that is not published is drift, not a network problem
                missing.append("%s %s" % (dist, version))
                continue
            unreachable = "%s: HTTP %s" % (dist, exc.code)
            break
        except (urllib.error.URLError, OSError, ValueError) as exc:
            unreachable = "%s: %s" % (dist, exc)
            break
        for file_url in files:
            name = file_url.rsplit("/", 1)[-1]
            expected_files.add("%s %s" % (dist, name))
            prov = "https://pypi.org/integrity/%s/%s/%s/provenance" % (dist, version, name)
            request = urllib.request.Request(prov, method="HEAD")
            try:
                with urllib.request.urlopen(request, timeout=30):
                    attested.append("%s %s" % (dist, name))
                    attested_files.add("%s %s" % (dist, name))
            except urllib.error.HTTPError as exc:
                if exc.code != 404:
                    _record(out, "%s: provenance probe" % dist, False, "HTTP %s" % exc.code,
                            "404 (no attestation)", "HTTP %s" % exc.code)
            except (urllib.error.URLError, OSError) as exc:
                unreachable = "%s: %s" % (dist, exc)
                break
        if unreachable:
            break
    if unreachable:
        _record(out, "PEP 740 attestation probe", None,
                "network unavailable (%s); not checked" % unreachable, "no attestation", "skipped")
    else:
        _record(out, "every recorded version exists on PyPI", not missing,
                "; ".join(missing) if missing else "%d/%d present" % (len(want), len(want)),
                "%d present" % len(want), "%d missing" % len(missing))
        gaps = expected_files - attested_files
        _record(out, "every recorded file carries a PEP 740 attestation", not gaps,
                "; ".join(sorted(gaps)[:4]) if gaps else "",
                "%d files" % len(expected_files), "%d attested" % len(attested_files))
    return out


# ----------------------------------------------------------------------------------------------------------
def main(argv=None) -> int:
    global VERIFIER
    ap = argparse.ArgumentParser(description="PyPI and hybrid-verifier smoke.")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--no-network", action="store_true", help="skip the PyPI probes (they become skips)")
    ap.add_argument("--verifier", default=str(VERIFIER),
                    help="alternative verifier to exercise (used to prove the smoke catches a regression)")
    args = ap.parse_args(argv)
    VERIFIER = pathlib.Path(args.verifier).resolve()

    results: list = []
    results += check_release_identity(network=not args.no_network)
    results += check_versions()
    executed = check_hybrid(results)
    results += check_claim_holds(executed)
    results += check_behaviour()
    results += check_attestation(network=not args.no_network)

    failed = [r for r in results if r["ok"] is False]
    skipped = [r for r in results if r["ok"] is None]

    if args.json:
        print(json.dumps(results, indent=1))
    else:
        print("%-4s %-52s %-24s %s" % ("", "check", "expected", "got"))
        print("-" * 110)
        for r in results:
            status = "ok" if r["ok"] is True else ("skip" if r["ok"] is None else "FAIL")
            print("%-4s %-52s %-24s %s" % (status, r["check"], r["expected"], r["got"] or r["detail"]))
        print("\n%d checks, %d failed, %d skipped" % (len(results), len(failed), len(skipped)))
        if failed:
            print("\nfailures:")
            for r in failed:
                print(" - %s: %s" % (r["check"], r["detail"]))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
