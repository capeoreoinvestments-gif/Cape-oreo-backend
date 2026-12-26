import json
import os
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


class Cursor:
    def __init__(self, rows=None):
        self.rows = rows or []

    def fetchall(self):
        return self.rows


class FakeDB:
    def __init__(self, rows=None):
        self.rows = rows or []
        self.closed = False

    def execute(self, sql, params=()):
        return Cursor(self.rows)

    def close(self):
        self.closed = True


class Request:
    def __init__(self):
        self.path = "/api/payouts"
        self.headers = {}
        self.responses = []

    def _json(self, status, payload):
        self.responses.append((status, payload))
        return status, payload


class HistoricalPayoutReceiptTests(unittest.TestCase):
    def test_additional_receipts_are_returned_separately_from_verified_payouts(self):
        db = FakeDB()
        request = Request()
        with patch.object(backend, "get_db", return_value=db):
            status, payload = backend.H._route(request, "GET")

        self.assertEqual(status, 200)
        self.assertEqual(payload["count"], 0)
        self.assertEqual(payload["historical_receipt_count"], 67)
        self.assertEqual(payload["historical_receipt_total"], 11866697)
        self.assertEqual(len({item["tx_hash"] for item in payload["historical_receipts"]}), 67)
        self.assertTrue(all(item["verified_by_owner"] is False for item in payload["historical_receipts"]))
        self.assertTrue(all(item["status"] == "Historical receipt — not owner verified" for item in payload["historical_receipts"]))
        self.assertTrue(db.closed)

    def test_existing_verified_payout_is_not_duplicated_or_downgraded(self):
        first_hash = "63dc9e79c3543f2517a2c3bd313506377029c523414e8a7664b02ecfd9b5d9bc"
        verified = {
            "amount": 200000,
            "currency": "USDT",
            "tx_hash": first_hash,
            "verified_by_owner": True,
            "record_type": "verified_payout",
        }
        row = {"data": json.dumps({"value": verified})}
        db = FakeDB(rows=[row])
        request = Request()
        with patch.object(backend, "get_db", return_value=db):
            status, payload = backend.H._route(request, "GET")

        self.assertEqual(status, 200)
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["total"], 200000)
        self.assertEqual(payload["historical_receipt_count"], 66)
        self.assertNotIn(first_hash, {item["tx_hash"] for item in payload["historical_receipts"]})
        self.assertEqual(sum(item["amount"] for item in payload["historical_receipts"]), 11666697)


if __name__ == "__main__":
    unittest.main()
