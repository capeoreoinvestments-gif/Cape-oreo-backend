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
    def __init__(self):
        self.closed = False
        self.calls = []

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        if "FROM ledger_entries" in sql:
            return Cursor([{
                "id": "led-1", "type": "deposit", "amount": 125.0,
                "note": "Owner verified deposit", "tx_hash": "0xabc",
                "created_at": "2026-12-18T10:00:00Z",
            }])
        if "FROM deposits" in sql:
            return Cursor([
                {"id": "dep-credited", "amount": 125.0, "currency": "USDT",
                 "network": "ERC20", "tx_hash": "0xabc", "status": "Credited",
                 "created_at": "2026-12-18T09:00:00Z"},
                {"id": "dep-pending", "amount": 50.0, "currency": "USDT",
                 "network": "TRC20", "tx_hash": "0xdef", "status": "Pending",
                 "created_at": "2026-12-18T11:00:00Z"},
            ])
        if "FROM withdrawals" in sql:
            return Cursor([{
                "id": "wd-1", "amount": 20.0, "currency": "USDT",
                "network": "TRC20", "status": "Pending", "payout_hash": "",
                "created_at": "2026-12-18T12:00:00Z",
            }])
        if "FROM users" in sql:
            return Cursor([{"id": "internal-user-1"}])
        if "FROM bitcoin_ledger_entries" in sql:
            return Cursor([{
                "id": "btc-1", "network_code": "BTC_MAINNET", "amount_sats": 1_250_000,
                "entry_type": "credit", "tx_hash": "bc1providerdeposit",
                "provider_transaction_id": "provider-btc-1",
                "created_at": "2026-12-18T13:00:00Z",
            }])
        if "FROM crypto_ledger_entries" in sql:
            return Cursor([{
                "id": "usdc-1", "network_code": "ETHEREUM_MAINNET", "asset_symbol": "USDC",
                "asset_decimals": 6, "amount_base_units": 1_234_567,
                "entry_type": "credit", "tx_hash": "0xproviderusdc",
                "provider_transaction_id": "provider-usdc-1",
                "created_at": "2026-12-18T14:00:00Z",
            }])
        raise AssertionError(f"Unexpected SQL: {sql}")

    def close(self):
        self.closed = True


class TransactionHistoryTests(unittest.TestCase):
    def test_history_combines_posted_ledger_and_pending_requests_without_duplicate_credit(self):
        db = FakeDB()
        with patch.object(backend, "get_db", return_value=db):
            rows = backend.list_account_transactions("MEMBER@example.com", 100)

        self.assertEqual(
            {row["id"] for row in rows},
            {"led-1", "dep-pending", "wd-1", "btc-1", "usdc-1"},
        )
        self.assertEqual(next(row for row in rows if row["id"] == "led-1")["status"], "Completed")
        self.assertEqual(next(row for row in rows if row["id"] == "dep-pending")["status"], "Pending")
        self.assertEqual(next(row for row in rows if row["id"] == "wd-1")["type"], "Withdrawal")
        btc = next(row for row in rows if row["id"] == "btc-1")
        self.assertEqual(btc["amount"], "+0.01250000 BTC")
        self.assertEqual(btc["source"], "bitcoin_ledger")
        self.assertEqual(btc["status"], "Completed")
        usdc = next(row for row in rows if row["id"] == "usdc-1")
        self.assertEqual(usdc["amount"], "+1.234567 USDC")
        self.assertEqual(usdc["network"], "ETHEREUM_MAINNET")
        self.assertEqual(usdc["source"], "crypto_asset_ledger")
        self.assertEqual(usdc["baseUnits"], "1234567")
        self.assertTrue(all(params[0] == "member@example.com" for _, params in db.calls[:4]))
        self.assertEqual(db.calls[4][1], ("internal-user-1", 100))
        self.assertEqual(db.calls[5][1], ("internal-user-1", 100))
        self.assertTrue(db.closed)

    def test_history_limit_is_clamped_and_output_does_not_include_account_email(self):
        db = FakeDB()
        with patch.object(backend, "get_db", return_value=db):
            rows = backend.list_account_transactions("member@example.com", 9999)

        self.assertLessEqual(len(rows), 200)
        self.assertTrue(all("email" not in row for row in rows))
        limited_queries = [(sql, params) for sql, params in db.calls if "LIMIT ?" in sql]
        self.assertTrue(limited_queries)
        self.assertTrue(all(params[-1] == 200 for _, params in limited_queries))

    def test_transaction_endpoint_requires_a_signed_in_user(self):
        class Request:
            path = "/api/transactions"
            headers = {}

            def _auth_email(self):
                return None

            def _json(self, status, payload):
                return status, payload

        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend, "get_db", side_effect=AssertionError("no database read expected")):
                result = backend.H._route(Request(), "GET")

        self.assertEqual(result[0], 401)
        self.assertEqual(result[1]["error"], "Login required")


if __name__ == "__main__":
    unittest.main()
