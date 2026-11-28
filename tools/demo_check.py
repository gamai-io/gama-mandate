#!/usr/bin/env python3
"""Re-run the demo and fail if any step in docs/DEMO.md stops holding.

The transcript is a claim. This script is the check: same code path, same assertions, no
transcript-specific shortcuts. Run it in CI on every release.

    python3 tools/demo_check.py            # 0 if the chain still holds
"""
from __future__ import annotations

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from mandate import demo  # noqa: E402


def main() -> int:
    result = demo.run()
    problems = []
    steps = {row["step"]: row for row in result["steps"]}
    if not result["ok"]:
        problems.append("demo reported ok=false")
    if "refused" not in str(steps.get("replay", {}).get("result", "")):
        problems.append("replay was not refused")
    if "CommitmentMismatch" not in str(steps.get("changed_amount", {}).get("result", "")):
        problems.append("changed amount did not fail on the commitment")
    if not steps.get("verify", {}).get("ok"):
        problems.append("receipt did not verify")
    js = steps.get("bundle", {}).get("verified_in_js")
    if js is False:
        problems.append("bundle failed in the independent verifier")
    attacks = steps.get("attacks", {})
    if attacks and attacks.get("blocked") != attacks.get("total"):
        problems.append("attack table has a miss: %s/%s"
                        % (attacks.get("blocked"), attacks.get("total")))
    print(json.dumps({"ok": not problems, "steps": len(result["steps"]),
                      "problems": problems,
                      "attacks": "%s/%s" % (attacks.get("blocked"), attacks.get("total"))},
                     indent=1))
    if problems:
        for item in problems:
            print("  - " + item, file=sys.stderr)
    return 0 if not problems else 1


if __name__ == "__main__":
    raise SystemExit(main())
