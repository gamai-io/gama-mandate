"""ua_flip compares the closest pair, not the two first rows (2026-12-03).

The rule measured `abs(min(desktop) - min(mobile))`. A client that browsed on desktop for ten minutes and
then switched to a phone UA had its first desktop row compared with the first mobile row - 600 s apart - and
never fired, even though the switch itself was seconds wide. These tests pin the closest-pair behaviour and
the 5-minute boundary.
"""
from __future__ import annotations

import unittest

from mandate import agentwatch

NOW = 1795558000.0
IP = "45.77.12.9"
DESKTOP = "Mozilla/5.0 (Macintosh) Chrome/157.0"
PHONE = "Mozilla/5.0 (Linux; Android 15; Pixel 10) Chrome/157.0 Mobile"


def row(ts, ua):
    return {"ts": ts, "ip": IP, "ua": ua, "method": "GET", "path": "/", "status": 200,
            "auth": "k", "referer": "", "bytes": 100,
            "ua_platform": "mobile" if "Mobile" in ua else "desktop"}


def best(rows):
    res = agentwatch.analyse(rows, now=NOW, window=86400)
    return max(res["sessions"].values(), key=lambda s: s["points"])


class UaFlipClosestPair(unittest.TestCase):
    def test_a_switch_late_in_the_session_still_fires(self):
        rows = [row(NOW - 900, DESKTOP), row(NOW - 600, DESKTOP),
                row(NOW - 400, DESKTOP), row(NOW - 390, PHONE)]
        session = best(rows)
        self.assertEqual([f["rule"] for f in session["findings"]], ["ua_flip"])
        self.assertGreaterEqual(session["points"], 2)

    def test_three_hundred_seconds_is_inside_the_boundary(self):
        self.assertIn("ua_flip", [f["rule"] for f in best(
            [row(NOW - 900, DESKTOP), row(NOW - 600, PHONE)])["findings"]])

    def test_beyond_the_boundary_does_not_fire(self):
        self.assertEqual([f["rule"] for f in best(
            [row(NOW - 900, DESKTOP), row(NOW - 589, PHONE)])["findings"]], [])

    def test_one_platform_is_not_a_flip(self):
        self.assertEqual([f["rule"] for f in best(
            [row(NOW - 900, DESKTOP), row(NOW - 890, DESKTOP)])["findings"]], [])


if __name__ == "__main__":
    unittest.main()
