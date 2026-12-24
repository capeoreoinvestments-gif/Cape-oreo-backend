import io
import json
import os
import sys
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from nacl.signing import SigningKey
import app as backend
from fystack_webhooks import canonicalize_webhook_payload


class Cursor:
    def __init__(self, rowcount=0, row=None):
        self.rowcount = rowcount
        self.row = row

    def fetchone(self):
        return self.row


class InboxDB:
    def __init__(self):
        self.rows = {}
        self.closed = False
        self.commits = 0
        self.rollbacks = 0

    def execute(self, sql, params=()):
        if sql.lstrip().startswith("INSERT INTO fystack_webhook_inbox"):
            _, workspace, event, idem, resource, digest, payload, received = params
            key = (workspace, idem)
            if key in self.rows:
                return Cursor(0)
            self.rows[key] = {"payload_sha256": digest}
            return Cursor(1)
        if sql.lstrip().startswith("SELECT payload_sha256"):
            return Cursor(0, self.rows.get((params[0], params[1])))
        raise AssertionError("Unexpected SQL statement")

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        self.closed = True



class SettlementCursor:
    def __init__(self, rowcount=0, rows=None, row=None):
        self.rowcount = rowcount
        self.rows = rows or []
        self.row = row
    def fetchall(self): return self.rows
    def fetchone(self): return self.row


class SettlementDB:
    def __init__(self, match=True, insert_rowcount=1):
        self.match = match
        self.insert_rowcount = insert_rowcount
        self.calls = []
        self.commits = 0
        self.rollbacks = 0
        self.closed = False
        self.insert_params = None

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        compact = " ".join(sql.split())
        if "FROM fystack_wallet_bindings b JOIN bitcoin_deposit_addresses" in compact:
            rows = []
            if self.match:
                rows = [{
                    "binding_id": "binding-1",
                    "user_id": "internal-customer-1",
                    "provider_user_id": None,
                    "address": "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
                    "provider_asset_id": "32345678-1234-1234-1234-123456789012",
                    "provider_network_id": "22345678-1234-1234-1234-123456789012",
                    "network_code": "BTC_MAINNET",
                }]
            return SettlementCursor(rows=rows)
        if compact.startswith("UPDATE fystack_wallet_bindings"):
            return SettlementCursor(rowcount=1)
        if compact.startswith("INSERT INTO bitcoin_ledger_entries"):
            self.insert_params = params
            return SettlementCursor(rowcount=self.insert_rowcount)
        if compact.startswith("SELECT user_id, wallet_binding_id, amount_sats, tx_hash"):
            return SettlementCursor(row={
                "user_id": "internal-customer-1",
                "wallet_binding_id": "binding-1",
                "amount_sats": 12_500_000,
                "tx_hash": "a" * 64,
            })
        if compact.startswith("UPDATE fystack_webhook_inbox"):
            return SettlementCursor(rowcount=1)
        raise AssertionError("Unexpected settlement SQL: " + compact)

    def commit(self): self.commits += 1
    def rollback(self): self.rollbacks += 1
    def close(self): self.closed = True


class Request:
    def __init__(self, payload, signature, event_header):
        raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode()
        self.path = "/api/webhooks/fystack"
        self.headers = {
            "Content-Length": str(len(raw)),
            "Content-Type": "application/json",
            "x-webhook-signature": signature,
            "x-webhook-event": event_header,
        }
        self.rfile = io.BytesIO(raw)
        self._request_id = ""
        self.response = None
        self._json = lambda code, value: (code, value)
        self._body = lambda: backend.H._body(self)
        self._fystack_webhook = lambda body: backend.H._fystack_webhook(self, body)


class FystackWebhookRouteTests(unittest.TestCase):
    def setUp(self):
        self.signing_key = SigningKey.generate()
        self.public_key = self.signing_key.verify_key.encode().hex()
        self.payload = {
            "webhook_id": "hook-1",
            "resource_id": "deposit-1",
            "url": "https://example.invalid/webhook",
            "event": "deposit.confirmed",
            "payload": {"idempotency_key": "dep-event-1", "asset": "BTC", "amount": 0.1},
        }
        self.signature = self.signing_key.sign(
            canonicalize_webhook_payload(self.payload)
        ).signature.hex()

    def send(self, db, signature=None, event_header=None, public_key=None, payload=None):
        body = payload if payload is not None else self.payload
        if signature is None:
            signature = self.signing_key.sign(canonicalize_webhook_payload(body)).signature.hex()
        request = Request(
            body,
            signature,
            event_header if event_header is not None else body["event"],
        )
        env = {
            "FYSTACK_WORKSPACE_ID": "workspace-1",
            "FYSTACK_WEBHOOK_PUBLIC_KEY": public_key if public_key is not None else self.public_key,
        }
        with patch.dict(os.environ, env, clear=False):
            if isinstance(db, list):
                with patch.object(backend, "get_db", side_effect=db):
                    return backend.H._route(request, "POST")
            with patch.object(backend, "get_db", return_value=db):
                return backend.H._route(request, "POST")


    def _btc_confirmed_payload(self):
        return {
            "webhook_id": "hook-btc-1",
            "resource_id": "provider-btc-tx-1",
            "workspace_id": "workspace-1",
            "event": "deposit.confirmed",
            "payload": {
                "id": "provider-btc-tx-1",
                "idempotency_key": "btc-event-1",
                "wallet_id": "12345678-1234-1234-1234-123456789012",
                "user_id": "provider-user-1",
                "workspace_id": "workspace-1",
                "asset_id": "32345678-1234-1234-1234-123456789012",
                "network_id": "22345678-1234-1234-1234-123456789012",
                "amount": "0.125",
                "direction": "in",
                "status": "confirmed",
                "tx_hash": "a" * 64,
                "to_address": "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
                "block_number": 900001,
                "asset": {"symbol": "BTC", "decimals": 8},
                "network": {"internal_code": "BTC_MAINNET"},
            },
        }

    def test_confirmed_btc_webhook_credits_only_when_all_three_settlement_flags_are_enabled(self):
        inbox = InboxDB()
        ledger = SettlementDB()
        payload = self._btc_confirmed_payload()
        env = {
            "FYSTACK_WORKSPACE_ID": "workspace-1",
            "FYSTACK_WEBHOOK_PUBLIC_KEY": self.public_key,
        }
        with patch.dict(os.environ, env, clear=False):
            with patch.object(backend, "ENABLE_FYSTACK_BTC_DEPOSITS", True):
                with patch.object(backend, "ENABLE_FYSTACK_BTC_SETTLEMENT", True):
                    with patch.object(backend, "get_db", side_effect=[inbox, ledger]):
                        response = self.send([inbox, ledger], payload=payload)
        self.assertEqual(response[0], 200)
        self.assertTrue(response[1]["btc_settlement"]["settled"])
        self.assertEqual(response[1]["btc_settlement"]["amount_sats"], 12_500_000)
        self.assertEqual(ledger.insert_params[5], "deposit:btc-event-1")
        self.assertEqual(ledger.insert_params[9], 12_500_000)
        self.assertEqual(ledger.commits, 1)
        self.assertTrue(inbox.closed)
        self.assertTrue(ledger.closed)

    def test_confirmed_btc_webhook_is_only_inboxed_when_settlement_flags_are_off(self):
        inbox = InboxDB()
        payload = self._btc_confirmed_payload()
        with patch.dict(os.environ, {
            "FYSTACK_WORKSPACE_ID": "workspace-1",
            "FYSTACK_WEBHOOK_PUBLIC_KEY": self.public_key,
        }, clear=False):
            with patch.object(backend, "ENABLE_FYSTACK_BTC_DEPOSITS", True):
                with patch.object(backend, "ENABLE_FYSTACK_BTC_SETTLEMENT", False):
                    with patch.object(backend, "get_db", return_value=inbox):
                        response = self.send(inbox, payload=payload)
        self.assertEqual(response[0], 200)
        self.assertIsNone(response[1]["btc_settlement"])
        self.assertEqual(len(inbox.rows), 1)

    def test_confirmed_btc_webhook_with_unmatched_address_does_not_post_ledger(self):
        inbox = InboxDB()
        ledger = SettlementDB(match=False)
        payload = self._btc_confirmed_payload()
        with patch.dict(os.environ, {
            "FYSTACK_WORKSPACE_ID": "workspace-1",
            "FYSTACK_WEBHOOK_PUBLIC_KEY": self.public_key,
        }, clear=False):
            with patch.object(backend, "ENABLE_FYSTACK_BTC_DEPOSITS", True):
                with patch.object(backend, "ENABLE_FYSTACK_BTC_SETTLEMENT", True):
                    with patch.object(backend, "get_db", side_effect=[inbox, ledger]):
                        response = self.send([inbox, ledger], payload=payload)
        self.assertEqual(response[0], 200)
        self.assertFalse(response[1]["btc_settlement"]["settled"])
        self.assertIsNone(ledger.insert_params)
        self.assertTrue(any("processing_status='ignored'" in sql for sql, _ in ledger.calls))

    def test_valid_signed_webhook_is_recorded_in_inbox_only(self):
        db = InboxDB()
        response = self.send(db)
        self.assertEqual(response[0], 200)
        self.assertTrue(response[1]["received"])
        self.assertFalse(response[1]["duplicate"])
        self.assertEqual(len(db.rows), 1)
        self.assertTrue(db.closed)
        self.assertEqual(db.commits, 1)

    def test_repeated_valid_webhook_returns_duplicate_success(self):
        db = InboxDB()
        first = self.send(db)
        second = self.send(db)
        self.assertEqual(first[0], 200)
        self.assertEqual(second[0], 200)
        self.assertTrue(second[1]["duplicate"])
        self.assertEqual(len(db.rows), 1)

    def test_pending_and_confirmed_lifecycle_events_share_one_ledger_key_but_two_inbox_entries(self):
        inbox = InboxDB()
        pending = self._btc_confirmed_payload()
        pending["event"] = "deposit.pending"
        pending["payload"]["status"] = "pending"
        pending["payload"].pop("tx_hash", None)
        pending["payload"].pop("block_number", None)
        confirmed = self._btc_confirmed_payload()

        first_pending = self.send(inbox, payload=pending)
        first_confirmed = self.send(inbox, payload=confirmed)
        repeated_pending = self.send(inbox, payload=pending)
        repeated_confirmed = self.send(inbox, payload=confirmed)

        self.assertEqual(first_pending[0], 200)
        self.assertEqual(first_confirmed[0], 200)
        self.assertFalse(first_pending[1]["duplicate"])
        self.assertFalse(first_confirmed[1]["duplicate"])
        self.assertTrue(repeated_pending[1]["duplicate"])
        self.assertTrue(repeated_confirmed[1]["duplicate"])
        self.assertEqual(len(inbox.rows), 2)
        keys = {key[1] for key in inbox.rows}
        self.assertEqual(keys, {
            "deposit:btc-event-1:deposit.pending",
            "deposit:btc-event-1:deposit.confirmed",
        })

    def test_invalid_signature_does_not_open_database(self):
        with patch.dict(os.environ, {
            "FYSTACK_WORKSPACE_ID": "workspace-1",
            "FYSTACK_WEBHOOK_PUBLIC_KEY": self.public_key,
        }, clear=False):
            with patch.object(backend, "get_db", side_effect=AssertionError("database must not be touched")):
                response = backend.H._route(
                    Request(self.payload, "00" * 64, self.payload["event"]), "POST"
                )
        self.assertEqual(response[0], 401)

    def test_missing_verification_configuration_fails_closed(self):
        with patch.dict(os.environ, {}, clear=True):
            with patch.object(backend, "get_db", side_effect=AssertionError("database must not be touched")):
                response = backend.H._route(
                    Request(self.payload, self.signature, self.payload["event"]), "POST"
                )
        self.assertEqual(response[0], 503)

    def test_header_event_mismatch_is_rejected_without_inbox_write(self):
        db = InboxDB()
        response = self.send(db, event_header="deposit.pending")
        self.assertEqual(response[0], 400)
        self.assertEqual(len(db.rows), 0)
        self.assertTrue(db.closed)


if __name__ == "__main__":
    unittest.main()
