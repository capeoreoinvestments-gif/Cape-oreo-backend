import os
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend

WALLET_ID = "12345678-1234-1234-1234-123456789012"
TREASURY_WALLET_ID = "62345678-1234-1234-1234-123456789012"
ASSET_ID = "32345678-1234-1234-1234-123456789012"
NETWORK_ID = "22345678-1234-1234-1234-123456789012"
PROVIDER_WITHDRAWAL_ID = "42345678-1234-1234-1234-123456789012"
DESTINATION = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"
TX_HASH = "a" * 64


def make_row(status="pending_approval"):
    row = {
        "id": "btc-wd-local-1",
        "user_id": "customer-1",
        "wallet_binding_id": "binding-1",
        "provider_wallet_id": WALLET_ID,
        "provider_asset_id": ASSET_ID,
        "provider_network_id": NETWORK_ID,
        "network_code": "BTC_MAINNET",
        "amount_sats": 12_500_000,
        "destination_address": DESTINATION,
        "status": status,
        "provider_idempotency_key": "52345678-1234-1234-1234-123456789012",
        "provider_withdrawal_id": None,
        "provider_status": None,
        "owner_approved_at": None,
        "tx_hash": None,
        "created_at": "2026-12-24T10:00:00+00:00",
        "updated_at": "2026-12-24T10:00:00+00:00",
        "completed_at": None,
    }
    row["request_fingerprint"] = backend.btc_withdrawal_fingerprint(row)
    return row


class Cursor:
    def __init__(self, row=None, rows=None, rowcount=1):
        self.row = row
        self.rows = rows or []
        self.rowcount = rowcount

    def fetchone(self):
        return self.row

    def fetchall(self):
        return self.rows


class ApprovalDB:
    def __init__(self, row):
        self.row = dict(row)
        self.calls = []
        self.commits = 0
        self.rollbacks = 0
        self.closed = False

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        compact = " ".join(sql.split())
        if "SELECT * FROM bitcoin_withdrawal_requests WHERE id=?" in compact:
            return Cursor(dict(self.row))
        if "SELECT id FROM users WHERE id=? FOR UPDATE" in compact:
            return Cursor({"id": self.row["user_id"]})
        if compact.startswith("UPDATE bitcoin_withdrawal_requests"):
            _provider_offset = 0
            if "provider_execution_wallet_id=?" in compact:
                self.row["provider_execution_wallet_id"] = params[0]
                _provider_offset = 1
            if "provider_withdrawal_id=?" in compact:
                self.row["provider_withdrawal_id"] = params[_provider_offset]
                self.row["provider_status"] = params[_provider_offset + 1]
                self.row["status"] = params[_provider_offset + 2]
            if "status='owner_approved'" in compact:
                self.row["status"] = "owner_approved"
                self.row["owner_approved_at"] = params[0]
            if "status='rejected'" in compact:
                self.row["status"] = "rejected"
            return Cursor()
        return Cursor()

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        self.closed = True


class SyncDB:
    def __init__(self, row, confirmed=True, insert_rowcount=1, existing_debit=None):
        self.row = dict(row)
        self.confirmed = confirmed
        self.insert_rowcount = insert_rowcount
        self.existing_debit = existing_debit
        self.calls = []
        self.commits = 0
        self.rollbacks = 0
        self.closed = False
        self.ledger_insert = None

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        compact = " ".join(sql.split())
        if "SELECT * FROM bitcoin_withdrawal_requests WHERE id=?" in compact:
            return Cursor(dict(self.row))
        if "SELECT id FROM users WHERE id=? FOR UPDATE" in compact:
            return Cursor({"id": self.row["user_id"]})
        if compact.startswith("INSERT INTO bitcoin_ledger_entries"):
            self.ledger_insert = params
            return Cursor(rowcount=self.insert_rowcount)
        if compact.startswith("SELECT user_id,wallet_binding_id,provider_transaction_id"):
            return Cursor(row=self.existing_debit)
        if compact.startswith("UPDATE bitcoin_withdrawal_requests"):
            self.row["status"] = "completed"
            self.row["tx_hash"] = params[0]
            return Cursor()
        return Cursor()

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        self.closed = True


class Provider:
    def __init__(self, status="SUCCESS", recipient=DESTINATION, amount="0.125"):
        self.status = status
        self.recipient = recipient
        self.amount = amount
        self.calls = []

    def request_btc_withdrawal(self, wallet_id, asset_id, amount_sats, recipient_address, idempotency_key):
        self.calls.append(("submit", wallet_id, asset_id, amount_sats, recipient_address, idempotency_key))
        return {
            "id": PROVIDER_WITHDRAWAL_ID,
            "wallet_id": wallet_id,
            "asset_id": asset_id,
            "amount": format(amount_sats / 100_000_000, ".8f"),
            "recipient_address": recipient_address,
            "status": "PENDING_APPROVAL",
        }

    def list_workspace_wallets(self, limit=100, offset=0):
        self.calls.append(("wallet_inventory", limit, offset))
        if offset == 0:
            return [{
                "id": TREASURY_WALLET_ID,
                "wallet_type": "mpc",
                "wallet_purpose": "general",
                "enabled": True,
            }]
        return []

    def add_asset_to_wallet(self, wallet_id, asset_id):
        self.calls.append(("attach_asset", wallet_id, asset_id))
        return {"wallet_id": wallet_id, "asset_id": asset_id}

    def get_withdrawal_status(self, wallet_id, withdrawal_id):
        self.calls.append(("status", wallet_id, withdrawal_id))
        return {
            "id": withdrawal_id,
            "wallet_id": wallet_id,
            "asset_id": ASSET_ID,
            "recipient_address": self.recipient,
            "amount": self.amount,
            "status": self.status,
            "transaction": {
                "id": "provider-tx-1",
                "tx_hash": TX_HASH,
                "status": "confirmed",
            },
        }

    def list_workspace_transactions(self, **kwargs):
        self.calls.append(("transactions", kwargs))
        if self.status != "SUCCESS":
            return []
        return [{
            "id": "provider-tx-1",
            "wallet_id": WALLET_ID,
            "asset_id": ASSET_ID,
            "network_id": NETWORK_ID,
            "amount": "0.125",
            "tx_hash": TX_HASH,
            "to_address": self.recipient,
            "direction": "out",
            "status": "confirmed",
            "block_number": 900123,
        }]


class Request:
    def __init__(self, path, body=None):
        self.path = path
        self.body = body or {}
        self.headers = {}
        self._request_id = ""
        self._json = lambda code, payload: (code, payload)
        self._body = lambda: self.body
        self._require_owner = lambda body: (True, None)
        self._audit_in_transaction = lambda *args, **kwargs: None
        self._ip = lambda: "127.0.0.1"


class BitcoinWithdrawalOwnerRouteTests(unittest.TestCase):
    def body_for(self, row):
        return {
            "ownerToken": "signed-owner-session",
            "request_id": row["id"],
            "request_fingerprint": row["request_fingerprint"],
        }

    def test_owner_approval_submits_from_mpc_treasury_and_persists_execution_wallet(self):
        row = make_row()
        db = ApprovalDB(row)
        treasury_db = ApprovalDB(row)
        provider_db = ApprovalDB(row)
        provider = Provider("PENDING_APPROVAL")
        request = Request("/api/owner/fystack/bitcoin-withdrawals/approve", self.body_for(row))
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend, "ENABLE_FYSTACK_BTC_WITHDRAWALS", True):
                with patch.object(backend, "get_db", side_effect=[db, treasury_db, provider_db]):
                    with patch.object(backend, "FystackClient", return_value=provider):
                        result = backend.H._route(request, "POST")
        self.assertEqual(result[0], 202)
        self.assertEqual(result[1]["status"], "provider_pending_approval")
        self.assertEqual(result[1]["provider_withdrawal_id"], PROVIDER_WITHDRAWAL_ID)
        self.assertEqual(result[1]["provider_execution_wallet_id"], TREASURY_WALLET_ID)
        self.assertEqual(provider.calls[0], ("wallet_inventory", 100, 0))
        self.assertEqual(provider.calls[1], ("attach_asset", TREASURY_WALLET_ID, ASSET_ID))
        self.assertEqual(provider.calls[2], (
            "submit", TREASURY_WALLET_ID, ASSET_ID, 12_500_000, DESTINATION,
            row["provider_idempotency_key"],
        ))
        self.assertEqual(treasury_db.row["provider_execution_wallet_id"], TREASURY_WALLET_ID)
        self.assertEqual(provider_db.row["provider_withdrawal_id"], PROVIDER_WITHDRAWAL_ID)

    def test_owner_approval_rejects_changed_fingerprint(self):
        row = make_row()
        db = ApprovalDB(row)
        body = self.body_for(row)
        body["request_fingerprint"] = "0" * 64
        request = Request("/api/owner/fystack/bitcoin-withdrawals/approve", body)
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend, "ENABLE_FYSTACK_BTC_WITHDRAWALS", True):
                with patch.object(backend, "get_db", return_value=db):
                    result = backend.H._route(request, "POST")
        self.assertEqual(result[0], 409)
        self.assertEqual(db.commits, 0)

    def test_provider_record_route_verifies_wallet_asset_amount_and_destination(self):
        row = make_row("owner_approved")
        db = ApprovalDB(row)
        provider = Provider("PENDING_APPROVAL")
        body = {
            **self.body_for(row),
            "provider_withdrawal_id": PROVIDER_WITHDRAWAL_ID,
        }
        request = Request("/api/owner/fystack/bitcoin-withdrawals/record-provider", body)
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend, "get_db", side_effect=[ApprovalDB(row), db]):
                with patch.object(backend, "FystackClient", return_value=provider):
                    result = backend.H._route(request, "POST")
        self.assertEqual(result[0], 200)
        self.assertEqual(result[1]["provider_status"], "PENDING_APPROVAL")
        self.assertEqual(provider.calls[0][0], "status")
        self.assertEqual(db.row["provider_withdrawal_id"], PROVIDER_WITHDRAWAL_ID)

    def test_provider_record_route_rejects_destination_or_amount_mismatch(self):
        row = make_row("owner_approved")
        provider = Provider("PENDING_APPROVAL", recipient="bc1q00000000000000000000000000000000000000")
        request = Request("/api/owner/fystack/bitcoin-withdrawals/record-provider", {
            **self.body_for(row),
            "provider_withdrawal_id": PROVIDER_WITHDRAWAL_ID,
        })
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend, "get_db", return_value=ApprovalDB(row)):
                with patch.object(backend, "FystackClient", return_value=provider):
                    result = backend.H._route(request, "POST")
        self.assertEqual(result[0], 409)

    def test_sync_posts_debit_only_for_provider_success_and_confirmed_matching_tx(self):
        row = make_row("provider_pending_approval")
        row["provider_withdrawal_id"] = PROVIDER_WITHDRAWAL_ID
        provider = Provider("SUCCESS")
        read_db = ApprovalDB(row)
        write_db = SyncDB(row)
        request = Request("/api/owner/fystack/bitcoin-withdrawals/sync", {"request_id": row["id"]})
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend, "get_db", side_effect=[read_db, write_db]):
                with patch.object(backend, "FystackClient", return_value=provider):
                    result = backend.H._route(request, "POST")
        self.assertEqual(result[0], 200)
        self.assertTrue(result[1]["ledger_debit_posted"])
        self.assertEqual(write_db.ledger_insert[9], 12_500_000)
        self.assertEqual(write_db.row["status"], "completed")
        self.assertEqual(write_db.commits, 1)

    def test_sync_does_not_debit_before_provider_success(self):
        row = make_row("provider_pending_approval")
        row["provider_withdrawal_id"] = PROVIDER_WITHDRAWAL_ID
        provider = Provider("PENDING_APPROVAL")
        read_db = ApprovalDB(row)
        status_db = ApprovalDB(row)
        request = Request("/api/owner/fystack/bitcoin-withdrawals/sync", {"request_id": row["id"]})
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend, "get_db", side_effect=[read_db, status_db]):
                with patch.object(backend, "FystackClient", return_value=provider):
                    result = backend.H._route(request, "POST")
        self.assertEqual(result[0], 200)
        self.assertFalse(result[1]["ledger_debit_posted"])
        self.assertEqual(status_db.row["status"], "provider_pending_approval")


    def test_sync_reconciles_an_identical_duplicate_debit_without_double_posting(self):
        row = make_row("executed")
        row["provider_withdrawal_id"] = PROVIDER_WITHDRAWAL_ID
        provider = Provider("SUCCESS")
        read_db = ApprovalDB(row)
        existing = {
            "user_id": "customer-1",
            "wallet_binding_id": "binding-1",
            "provider_transaction_id": "provider-tx-1",
            "provider_event_key": "withdrawal:" + row["id"],
            "amount_sats": 12_500_000,
            "tx_hash": TX_HASH,
        }
        write_db = SyncDB(row, insert_rowcount=0, existing_debit=existing)
        request = Request("/api/owner/fystack/bitcoin-withdrawals/sync", {"request_id": row["id"]})
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend, "get_db", side_effect=[read_db, write_db]):
                with patch.object(backend, "FystackClient", return_value=provider):
                    result = backend.H._route(request, "POST")
        self.assertEqual(result[0], 200)
        self.assertTrue(result[1]["ledger_debit_posted"])
        self.assertEqual(write_db.commits, 1)

    def test_sync_refuses_a_conflicting_existing_btc_debit(self):
        row = make_row("executed")
        row["provider_withdrawal_id"] = PROVIDER_WITHDRAWAL_ID
        provider = Provider("SUCCESS")
        read_db = ApprovalDB(row)
        conflicting = {
            "user_id": "different-customer",
            "wallet_binding_id": "different-binding",
            "provider_transaction_id": "different-tx",
            "provider_event_key": "different-event",
            "amount_sats": 12_500_000,
            "tx_hash": TX_HASH,
        }
        write_db = SyncDB(row, insert_rowcount=0, existing_debit=conflicting)
        request = Request("/api/owner/fystack/bitcoin-withdrawals/sync", {"request_id": row["id"]})
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend, "get_db", side_effect=[read_db, write_db]):
                with patch.object(backend, "FystackClient", return_value=provider):
                    result = backend.H._route(request, "POST")
        self.assertEqual(result[0], 409)
        self.assertEqual(write_db.rollbacks, 1)
        self.assertNotEqual(write_db.row["status"], "completed")

    def test_sync_refuses_success_without_workspace_transaction_evidence(self):
        row = make_row("executed")
        row["provider_withdrawal_id"] = PROVIDER_WITHDRAWAL_ID
        class NoTransactionProvider(Provider):
            def list_workspace_transactions(self, **kwargs):
                return []
        provider = NoTransactionProvider("SUCCESS")
        read_db = ApprovalDB(row)
        request = Request("/api/owner/fystack/bitcoin-withdrawals/sync", {"request_id": row["id"]})
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend, "get_db", return_value=read_db):
                with patch.object(backend, "FystackClient", return_value=provider):
                    result = backend.H._route(request, "POST")
        self.assertEqual(result[0], 409)
        self.assertEqual(read_db.commits, 0)


if __name__ == "__main__":
    unittest.main()
