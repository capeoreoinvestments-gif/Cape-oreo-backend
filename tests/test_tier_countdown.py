import os
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


class Cursor:
    def __init__(self, row=None):
        self.row = row

    def fetchone(self):
        return self.row


class CountdownDB:
    def __init__(self, plan_duration="90 days", ledger=None, btc=None, crypto=None):
        self.plan_duration = plan_duration
        self.ledger = ledger
        self.btc = btc
        self.crypto = crypto
        self.calls = []
        self.closed = False

    def execute(self, sql, params=()):
        normalized = " ".join(sql.split()).lower()
        self.calls.append((normalized, params))
        if "from plans" in normalized:
            return Cursor({"duration": self.plan_duration} if self.plan_duration else None)
        if "from ledger_entries" in normalized:
            return Cursor({"first_at": self.ledger} if self.ledger else None)
        if "from bitcoin_ledger_entries" in normalized:
            return Cursor({"first_at": self.btc} if self.btc else None)
        if "from crypto_ledger_entries" in normalized:
            return Cursor({"first_at": self.crypto} if self.crypto else None)
        if "from collections" in normalized:
            return Cursor(None)
        raise AssertionError("Unexpected query: " + normalized)

    def close(self):
        self.closed = True


class TierCountdownTests(unittest.TestCase):
    def test_starter_countdown_uses_first_legacy_deposit_credit(self):
        db = CountdownDB(plan_duration="30 days", ledger="2026-12-01T10:00:00Z")
        result = backend._tier_countdown_fields(db, "customer@example.com", "user-1", "Starter")
        self.assertEqual(result["tier_duration_days"], 30)
        self.assertEqual(result["tier_started_at"], "2026-12-01T10:00:00Z")
        self.assertEqual(result["tier_expires_at"], "2026-12-31T10:00:00Z")

    def test_manual_admin_topup_is_a_qualifying_credit_and_later_credits_do_not_restart(self):
        db = CountdownDB(plan_duration="90 days", ledger="2026-11-01T12:00:00Z")
        result = backend._tier_countdown_fields(db, "customer@example.com", "user-1", "Growth")
        self.assertEqual(result["tier_started_at"], "2026-11-01T12:00:00Z")
        legacy_query = next(sql for sql, _ in db.calls if "from ledger_entries" in sql)
        self.assertIn("'deposit','admin_credit'", legacy_query)
        self.assertIn("amount > 0", legacy_query)
        self.assertNotIn("withdrawal", legacy_query)

    def test_first_confirmed_crypto_credit_wins_across_all_ledgers(self):
        db = CountdownDB(
            plan_duration="160 days",
            ledger="2026-12-20T10:00:00Z",
            btc="2026-12-10T10:00:00Z",
            crypto="2026-12-15T10:00:00Z",
        )
        result = backend._tier_countdown_fields(db, "customer@example.com", "user-1", "Premium")
        self.assertEqual(result["tier_duration_days"], 160)
        self.assertEqual(result["tier_started_at"], "2026-12-10T10:00:00Z")
        self.assertEqual(result["tier_expires_at"], "2027-05-19T10:00:00Z")
        self.assertTrue(any("entry_type='credit'" in sql and "amount_sats > 0" in sql for sql, _ in db.calls))
        self.assertTrue(any("entry_type='credit'" in sql and "amount_base_units > 0" in sql for sql, _ in db.calls))

    def test_pending_requests_and_zero_value_account_creation_do_not_start_countdown(self):
        db = CountdownDB(plan_duration="240 days", ledger=None, btc=None, crypto=None)
        result = backend._tier_countdown_fields(db, "customer@example.com", "user-1", "Elite")
        self.assertEqual(result["tier_duration_days"], 240)
        self.assertIsNone(result["tier_started_at"])
        self.assertIsNone(result["tier_expires_at"])
        self.assertFalse(any("from deposits" in sql for sql, _ in db.calls))

    def test_customer_without_credit_keeps_their_tier_duration_but_no_start_date(self):
        db = CountdownDB(plan_duration="90 days")
        result = backend._tier_countdown_fields(db, "customer@example.com", "user-1", "Growth")
        self.assertEqual(result["tier_duration_days"], 90)
        self.assertIsNone(result["tier_started_at"])

    def test_unknown_or_unpublished_tier_duration_is_not_guessed(self):
        db = CountdownDB(plan_duration="")
        result = backend._tier_countdown_fields(db, "customer@example.com", "user-1", "Unpublished")
        self.assertIsNone(result["tier_duration_days"])
        self.assertIsNone(result["tier_started_at"])
        self.assertIsNone(result["tier_expires_at"])

    def test_timezone_offsets_are_normalized_before_choosing_earliest_credit(self):
        db = CountdownDB(
            plan_duration="30 days",
            ledger="2026-12-01T12:00:00+02:00",
            btc="2026-12-01T09:00:00Z",
            crypto="2026-12-01T12:00:00Z",
        )
        result = backend._tier_countdown_fields(db, "customer@example.com", "user-1", "Starter")
        self.assertEqual(result["tier_started_at"], "2026-12-01T09:00:00Z")


if __name__ == "__main__":
    unittest.main()
