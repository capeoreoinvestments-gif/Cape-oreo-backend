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

    def send(self, db, signature=None, event_header=None, public_key=None):
        request = Request(
            self.payload,
            signature if signature is not None else self.signature,
            event_header if event_header is not None else self.payload["event"],
        )
        env = {
            "FYSTACK_WORKSPACE_ID": "workspace-1",
            "FYSTACK_WEBHOOK_PUBLIC_KEY": public_key if public_key is not None else self.public_key,
        }
        with patch.dict(os.environ, env, clear=False):
            with patch.object(backend, "get_db", return_value=db):
                return backend.H._route(request, "POST")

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
