import os
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend

BTC_ADDRESS = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"
WALLET_ID = "12345678-1234-1234-1234-123456789012"
ASSET_ID = "32345678-1234-1234-1234-123456789012"
NETWORK_ID = "22345678-1234-1234-1234-123456789012"


class Cursor:
    def __init__(self, row=None, rows=None):
        self.row = row
        self.rows = rows or []
    def fetchone(self):
        return self.row
    def fetchall(self):
        return self.rows


class WithdrawalDB:
    def __init__(self, balance=50_000_000, reserved=0, user=True, binding=True):
        self.balance = balance
        self.reserved = reserved
        self.user = user
        self.binding = binding
        self.calls = []
        self.commits = 0
        self.rollbacks = 0
        self.closed = False
        self.insert_params = None

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        compact = " ".join(sql.split())
        if "SELECT id FROM users WHERE LOWER(email)" in compact:
            return Cursor({"id": "customer-1"} if self.user else None)
        if "SELECT b.id AS binding_id" in compact:
            return Cursor({
                "binding_id": "binding-1",
                "provider_wallet_id": WALLET_ID,
                "provider_asset_id": ASSET_ID,
                "provider_network_id": NETWORK_ID,
            } if self.binding else None)
        if "AS balance_sats" in compact:
            return Cursor({"balance_sats": self.balance})
        if "AS reserved_sats" in compact:
            return Cursor({"reserved_sats": self.reserved})
        if compact.startswith("INSERT INTO bitcoin_withdrawal_requests"):
            self.insert_params = params
            return Cursor()
        return Cursor()

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        self.closed = True


class Request:
    def __init__(self, path, body=None):
        self.path = path
        self.body = body or {}
        self.headers = {}
        self._request_id = ""
        self._json = lambda code, payload: (code, payload)
        self._body = lambda: self.body
        self._auth_email = lambda: "customer@example.com"
        self._audit_in_transaction = lambda *args, **kwargs: backend.H._audit_in_transaction(self, *args, **kwargs)
        self._ip = lambda: "127.0.0.1"


class BitcoinWithdrawalRequestTests(unittest.TestCase):
    def call_route(self, db, body=None, path="/api/bitcoin/withdrawals", enabled=True):
        request = Request(path, body)
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend.H, "_auth_email", return_value="customer@example.com"):
                with patch.object(backend, "_email_is_verified", return_value=True):
                    with patch.object(backend, "ENABLE_FYSTACK_BTC_WITHDRAWALS", enabled):
                        with patch.object(backend, "get_db", return_value=db):
                            with patch.object(backend.H, "_audit_in_transaction", return_value=None):
                                return backend.H._route(request, "POST" if body is not None else "GET")

    def test_customer_withdrawal_reserves_satoshis_and_creates_pending_owner_review(self):
        db = WithdrawalDB()
        response = self.call_route(db, {
            "amount_btc": "0.25",
            "destination_address": BTC_ADDRESS,
        })
        self.assertEqual(response[0], 202)
        self.assertEqual(response[1]["status"], "pending_approval")
        self.assertEqual(response[1]["amount_sats"], 25_000_000)
        self.assertEqual(db.commits, 1)
        self.assertTrue(db.closed)
        insert = next(params for sql, params in db.calls if "INSERT INTO bitcoin_withdrawal_requests" in sql)
        self.assertEqual(insert[6], 25_000_000)
        self.assertEqual(insert[7], BTC_ADDRESS)
        self.assertEqual(len(insert[8]), 64)
        self.assertEqual(len(insert[9]), 36)

    def test_customer_withdrawal_rejects_invalid_mainnet_destination(self):
        db = WithdrawalDB()
        response = self.call_route(db, {
            "amount_btc": "0.25",
            "destination_address": "tb1qnotmainnet",
        })
        self.assertEqual(response[0], 400)
        self.assertFalse(any("INSERT INTO bitcoin_withdrawal_requests" in sql for sql, _ in db.calls))

    def test_customer_withdrawal_rejects_amount_with_more_than_eight_decimals(self):
        db = WithdrawalDB()
        response = self.call_route(db, {
            "amount_btc": "0.000000001",
            "destination_address": BTC_ADDRESS,
        })
        self.assertEqual(response[0], 400)
        self.assertFalse(any("INSERT INTO bitcoin_withdrawal_requests" in sql for sql, _ in db.calls))

    def test_customer_withdrawal_cannot_overdraw_available_balance_after_reservations(self):
        db = WithdrawalDB(balance=30_000_000, reserved=10_000_000)
        response = self.call_route(db, {
            "amount_btc": "0.25",
            "destination_address": BTC_ADDRESS,
        })
        self.assertEqual(response[0], 409)
        self.assertEqual(response[1]["available_sats"], 20_000_000)
        self.assertFalse(any("INSERT INTO bitcoin_withdrawal_requests" in sql for sql, _ in db.calls))
        self.assertEqual(db.rollbacks, 1)

    def test_customer_withdrawal_requires_assigned_verified_wallet(self):
        db = WithdrawalDB(binding=False)
        response = self.call_route(db, {
            "amount_btc": "0.25",
            "destination_address": BTC_ADDRESS,
        })
        self.assertEqual(response[0], 409)
        self.assertFalse(any("INSERT INTO bitcoin_withdrawal_requests" in sql for sql, _ in db.calls))

    def test_customer_withdrawal_feature_is_disabled_by_default(self):
        db = WithdrawalDB()
        response = self.call_route(db, {
            "amount_btc": "0.25",
            "destination_address": BTC_ADDRESS,
        }, enabled=False)
        self.assertEqual(response[0], 503)
        self.assertEqual(db.calls, [])


if __name__ == "__main__":
    unittest.main()
