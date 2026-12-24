import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from nacl.signing import SigningKey

from fystack_webhooks import (
    FystackWebhookIdempotencyConflict,
    FystackWebhookPayloadError,
    FystackWebhookVerificationError,
    canonicalize_webhook_payload,
    store_verified_webhook,
    verify_fystack_webhook,
)


class FakeCursor:
    def __init__(self, rowcount=0, row=None):
        self.rowcount = rowcount
        self._row = row

    def fetchone(self):
        return self._row


class FakeInboxDB:
    def __init__(self):
        self.rows = {}
        self.commits = 0
        self.rollbacks = 0

    def execute(self, sql, params=()):
        if sql.lstrip().startswith("INSERT"):
            _, workspace, event, idem, resource, digest, payload_json, received = params
            key = (workspace, idem)
            if key in self.rows:
                return FakeCursor(0)
            self.rows[key] = {
                "payload_sha256": digest,
                "event_name": event,
                "provider_resource_id": resource,
                "payload_json": payload_json,
                "signature_verified": True,
            }
            return FakeCursor(1)
        if sql.lstrip().startswith("SELECT"):
            return FakeCursor(0, self.rows.get((params[0], params[1])))
        raise AssertionError("Unexpected SQL in webhook inbox test")

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1


class FystackWebhookTests(unittest.TestCase):
    def setUp(self):
        self.signing_key = SigningKey.generate()
        self.public_key_hex = self.signing_key.verify_key.encode().hex()
        self.payload = {
            "webhook_id": "webhook-1",
            "resource_id": "resource-1",
            "url": "https://example.invalid/fystack",
            "event": "deposit.confirmed",
            "payload": {
                "idempotency_key": "deposit-event-1",
                "amount": 0.125,
                "asset": "BTC",
            },
        }
        self.signature_hex = self.signing_key.sign(
            canonicalize_webhook_payload(self.payload)
        ).signature.hex()

    def test_canonicalization_sorts_keys_recursively_and_preserves_array_order(self):
        data = {"z": [{"b": True, "a": "München"}], "a": {"nested": 1, "first": None}}
        self.assertEqual(
            canonicalize_webhook_payload(data),
            '{"a":{"first":null,"nested":1},"z":[{"a":"München","b":true}]}'.encode(),
        )

    def test_integer_valued_float_uses_javascript_json_number_format(self):
        self.assertEqual(canonicalize_webhook_payload({"n": 1.0}), b'{"n":1}')

    def test_javascript_exponent_thresholds(self):
        self.assertEqual(canonicalize_webhook_payload({"small": 1e-7}), b'{"small":1e-7}')
        self.assertEqual(canonicalize_webhook_payload({"edge": 1e-6}), b'{"edge":0.000001}')
        self.assertEqual(canonicalize_webhook_payload({"large": 1e21}), b'{"large":1e+21}')


    def test_official_fystack_sdk_webhook_signature_fixture(self):
        # Published by Fystack in its platform-sdk test/webhook.spec.ts.
        event = {
            "webhook_id": "73893532-8e3d-4bc7-b3f9-148c9b82b811",
            "resource_id": "c6702df0-b8ef-4a38-882d-dabf0d56127d",
            "url": "https://webhook.site/56e92433-823d-4b28-9cc9-9298076af671",
            "payload": {
                "amount": "1000",
                "asset": None,
                "asset_hold": None,
                "asset_hold_id": None,
                "asset_id": "f1be472d-1338-43ff-b547-06faba7ecce7",
                "block_number": 8960538,
                "created_at": "2025-08-11T17:36:12+07:00",
                "description": "",
                "direction": "in",
                "from_address": "0xe6EBF81E9C225BbCEa9b5399E0D0d0f29f30f119",
                "id": "c6702df0-b8ef-4a38-882d-dabf0d56127d",
                "method": "transfer",
                "network": None,
                "network_id": "23d13c03-1f3c-4e2a-9aef-1771a244b7f6",
                "omitempty": None,
                "price_native_token": "4260.480000022453",
                "price_token": "0.9997516371944777",
                "status": "confirmed",
                "to_address": "0xA118fa3d039BA6ad3BB0bA8ac8F243F727B2F99F",
                "tx_fee": "0.0000515434459912",
                "tx_hash": "0x75789cbbe4d55328e6be7b7155b4028ea8afa384ffe13a1146d8bdb3eed6ba22",
                "type": "token_transfer",
                "updated_at": "2025-08-11T17:36:28.532806+07:00",
                "user": None,
                "user_id": "075243c1-962e-4803-83da-d73c78b8b060",
                "wallet": None,
                "wallet_id": "e0851607-417a-475a-b399-5f3aa262b81d",
                "workspace": None,
                "workspace_id": "6bcfe6c7-281b-4773-a188-e78f5cad3336",
            },
            "event": "deposit.confirmed",
        }
        public_key = "503d18d8375e60667a4cdb879e72c249b3dc054e7d6443c5ccd93aef7f6547fb"
        signature = (
            "84bfb2defeb09c443204f2ab4002d983fc1873907613c4d63bad5a95eadf91e7"
            "ac7a29d0746f8a12295b0c3e54ea919c17c959a094e3da11529a29687a258204"
        )
        self.assertTrue(verify_fystack_webhook(event, signature, public_key))

    def test_valid_signature_is_accepted(self):
        self.assertTrue(verify_fystack_webhook(self.payload, self.signature_hex, self.public_key_hex))

    def test_payload_key_reordering_does_not_change_signature(self):
        reordered = {
            "url": self.payload["url"],
            "event": self.payload["event"],
            "payload": dict(reversed(list(self.payload["payload"].items()))),
            "resource_id": self.payload["resource_id"],
            "webhook_id": self.payload["webhook_id"],
        }
        self.assertTrue(verify_fystack_webhook(reordered, self.signature_hex, self.public_key_hex))

    def test_modified_payload_is_rejected(self):
        changed = {**self.payload, "payload": {**self.payload["payload"], "amount": 0.126}}
        self.assertFalse(verify_fystack_webhook(changed, self.signature_hex, self.public_key_hex))

    def test_malformed_key_and_signature_are_rejected(self):
        self.assertFalse(verify_fystack_webhook(self.payload, "not-hex", self.public_key_hex))
        self.assertFalse(verify_fystack_webhook(self.payload, self.signature_hex, "bad-key"))

    def test_non_object_payload_is_rejected(self):
        with self.assertRaises(FystackWebhookVerificationError):
            canonicalize_webhook_payload(["not", "an", "object"])

    def test_non_finite_numbers_are_rejected(self):
        with self.assertRaises(FystackWebhookVerificationError):
            canonicalize_webhook_payload({"amount": float("nan")})

    def test_deposit_event_requires_provider_idempotency_key_and_matching_header(self):
        malformed = {**self.payload, "payload": {"amount": 0.125}}
        with self.assertRaises(FystackWebhookPayloadError):
            store_verified_webhook(FakeInboxDB(), "workspace", malformed, "deposit.confirmed")
        with self.assertRaises(FystackWebhookPayloadError):
            store_verified_webhook(FakeInboxDB(), "workspace", self.payload, "deposit.pending")


    def test_webhook_payload_workspace_must_match_configured_workspace(self):
        payload = {
            **self.payload,
            "payload": {
                **self.payload["payload"],
                "workspace_id": "different-workspace",
            },
        }
        with self.assertRaises(FystackWebhookPayloadError):
            store_verified_webhook(
                FakeInboxDB(), "workspace-expected", payload, "deposit.confirmed"
            )

    def test_verified_event_is_persisted_once_and_duplicate_is_idempotent(self):
        db = FakeInboxDB()
        first = store_verified_webhook(db, "workspace", self.payload, "deposit.confirmed")
        second = store_verified_webhook(db, "workspace", self.payload, "deposit.confirmed")
        self.assertFalse(first["duplicate"])
        self.assertTrue(second["duplicate"])
        self.assertEqual(len(db.rows), 1)
        self.assertEqual(db.commits, 2)


    def test_inbox_persists_reconciliation_fields_without_chain_addresses(self):
        payload = {
            "webhook_id": "hook-1",
            "resource_id": "resource-1",
            "workspace_id": "workspace-1",
            "event": "deposit.confirmed",
            "payload": {
                "id": "tx-1",
                "idempotency_key": "deposit-idem-1",
                "workspace_id": "workspace-1",
                "wallet_id": "wallet-1",
                "user_id": "provider-user-1",
                "amount": "0.25",
                "direction": "in",
                "status": "confirmed",
                "tx_hash": "btc-hash",
                "from_address": "sender-address-secret",
                "to_address": "customer-deposit-address-secret",
                "wallet": {
                    "id": "wallet-1",
                    "user_id": "provider-user-1",
                    "workspace_id": "workspace-1",
                    "wallet_purpose": "user",
                    "wallet_type": "standard",
                    "name": "Private wallet label",
                },
                "asset": {"id": "asset-1", "symbol": "BTC", "decimals": 8},
            },
        }
        db = FakeInboxDB()
        store_verified_webhook(db, "workspace-1", payload, "deposit.confirmed")
        stored = next(iter(db.rows.values()))["payload_json"]
        self.assertNotIn("sender-address-secret", stored)
        self.assertNotIn("customer-deposit-address-secret", stored)
        self.assertNotIn("Private wallet label", stored)
        decoded = __import__("json").loads(stored)
        self.assertEqual(decoded["payload"]["user_id"], "provider-user-1")
        self.assertEqual(decoded["payload"]["wallet"]["wallet_purpose"], "user")

    def test_same_idempotency_key_with_different_payload_is_conflict(self):
        db = FakeInboxDB()
        store_verified_webhook(db, "workspace", self.payload, "deposit.confirmed")
        changed = {**self.payload, "payload": {**self.payload["payload"], "amount": 0.25}}
        with self.assertRaises(FystackWebhookIdempotencyConflict):
            store_verified_webhook(db, "workspace", changed, "deposit.confirmed")
        self.assertEqual(db.rollbacks, 1)

    def test_withdrawal_events_are_deduplicated_per_event_and_resource(self):
        db = FakeInboxDB()
        event_payload = {
            "resource_id": "withdrawal-1",
            "event": "withdrawal.executed",
            "payload": {"amount": 0.1},
        }
        result = store_verified_webhook(db, "workspace", event_payload, "withdrawal.executed")
        self.assertFalse(result["duplicate"])
        self.assertEqual(result["idempotency_key"], "withdrawal.executed:withdrawal-1")


if __name__ == "__main__":
    unittest.main()
