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

    def test_verified_event_is_persisted_once_and_duplicate_is_idempotent(self):
        db = FakeInboxDB()
        first = store_verified_webhook(db, "workspace", self.payload, "deposit.confirmed")
        second = store_verified_webhook(db, "workspace", self.payload, "deposit.confirmed")
        self.assertFalse(first["duplicate"])
        self.assertTrue(second["duplicate"])
        self.assertEqual(len(db.rows), 1)
        self.assertEqual(db.commits, 2)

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
