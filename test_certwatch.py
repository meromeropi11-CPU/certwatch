import unittest
from datetime import datetime, timedelta, timezone

import certwatch as cw


class CertWatchTest(unittest.TestCase):
    def test_parse_not_after(self):
        parsed = cw.parse_not_after("Jun  1 12:00:00 2027 GMT")
        self.assertEqual(parsed.year, 2027)
        self.assertEqual(parsed.month, 6)

    def test_days_left(self):
        now = datetime(2026, 12, 19, tzinfo=timezone.utc)
        self.assertEqual(cw.days_left(now + timedelta(days=30), now), 30)
        self.assertEqual(cw.days_left(now - timedelta(days=2), now), -2)

    def test_evaluate_expired_and_warning(self):
        results = [
            {"domain": "a.example", "ok": True, "days_left": -1},
            {"domain": "b.example", "ok": True, "days_left": 5},
            {"domain": "c.example", "ok": True, "days_left": 90},
            {"domain": "d.example", "ok": False, "error": "timeout"},
        ]
        problems = cw.evaluate(results, warn_days=14)
        levels = {p["domain"]: p["level"] for p in problems}
        self.assertEqual(levels, {"a.example": "error", "b.example": "warning",
                                  "d.example": "error"})

    def test_strict_requires_pro(self):
        self.assertEqual(cw.main(["example.com", "--strict"]), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
