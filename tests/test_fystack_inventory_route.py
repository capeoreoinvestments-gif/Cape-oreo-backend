import os
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


class Request:
    def __init__(self, path="/api/owner/fystack/wallets", headers=None):
        self.path = path
        self.headers = headers or {"X-Owner-Token": "signed-owner-session"}
        self._request_id = ""
        self._json = lambda code, payload: (code, payload)
        self._require_owner = lambda body: backend.H._require_owner(self, body)


class FakeFystack:
    def __init__(self, inventory):
        self.inventory = inventory
        self.calls = []

    def list_workspace_wallets(self, limit=100, offset=0):
        self.calls.append((limit, offset))
        return self.inventory


class FystackInventoryRouteTests(unittest.TestCase):
    def call_route(self, request, owner_ok=(True, None), client=None):
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend.H, "_require_owner", return_value=owner_ok):
                if client is None:
                    return backend.H._route(request, "GET")
                with patch.object(backend, "FystackClient", return_value=client):
                    with patch.dict(os.environ, {"FYSTACK_WORKSPACE_ID": "workspace-prod"}, clear=False):
                        return backend.H._route(request, "GET")

    def test_inventory_requires_valid_owner_session_before_provider_access(self):
        request = Request()
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend.H, "_require_owner", return_value=(False, {"error": "Owner session required"})):
                with patch.object(backend, "FystackClient", side_effect=AssertionError("provider must not be called")):
                    result = backend.H._route(request, "GET")
        self.assertEqual(result[0], 401)

    def test_inventory_returns_only_safe_wallet_ownership_fields(self):
        provider = FakeFystack([{
            "id": "wallet-1",
            "name": "private customer label",
            "role": "wallet_admin",
            "wallet_type": "standard",
            "wallet_purpose": "user",
            "user_id": "provider-user-77",
            "principal_id": "principal-3",
            "value_usd": "1200.00",
            "top_assets": [{"symbol": "BTC", "balance": "0.5"}],
            "address": "bc1qprivate",
        }])
        result = self.call_route(Request("/api/owner/fystack/wallets?limit=25&offset=50"), client=provider)
        self.assertEqual(result[0], 200)
        payload = result[1]
        self.assertEqual(payload["workspace_id"], "workspace-prod")
        self.assertEqual(payload["count"], 1)
        self.assertEqual(provider.calls, [(25, 50)])
        wallet = payload["wallets"][0]
        self.assertEqual(wallet["wallet_id"], "wallet-1")
        self.assertEqual(wallet["wallet_type"], "standard")
        self.assertEqual(wallet["wallet_purpose"], "user")
        self.assertEqual(wallet["user_id"], "provider-user-77")
        self.assertEqual(wallet["principal_id"], "principal-3")
        self.assertFalse(wallet["ownership_verified"])
        self.assertNotIn("value_usd", wallet)
        self.assertNotIn("top_assets", wallet)
        self.assertNotIn("address", wallet)
        self.assertNotIn("name", wallet)

    def test_documented_inventory_without_owner_identifier_remains_unverified(self):
        provider = FakeFystack([{
            "id": "wallet-2",
            "name": "Hyper wallet",
            "wallet_type": "standard",
            "wallet_purpose": "general",
            "value_usd": "0",
            "top_assets": [],
        }])
        result = self.call_route(Request(), client=provider)
        wallet = result[1]["wallets"][0]
        self.assertFalse(wallet["ownership_verified"])
        self.assertNotIn("user_id", wallet)
        self.assertNotIn("principal_id", wallet)



    def test_webhook_key_status_compares_provider_key_without_exposing_it(self):
        class KeyClient:
            def get_webhook_verification_key(self):
                return {"public_key": "a" * 64}
        request = Request("/api/owner/fystack/webhook-key-status")
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend.H, "_require_owner", return_value=(True, None)):
                with patch.object(backend, "FystackClient", return_value=KeyClient()):
                    with patch.dict(os.environ, {"FYSTACK_WEBHOOK_PUBLIC_KEY": "A" * 64}, clear=False):
                        result = backend.H._route(request, "GET")
        self.assertEqual(result[0], 200)
        self.assertTrue(result[1]["matches_provider"])
        self.assertNotIn("public_key", result[1])
        self.assertNotIn("a" * 64, str(result[1]))

    def test_webhook_key_status_rejects_mismatch_without_exposing_either_key(self):
        class KeyClient:
            def get_webhook_verification_key(self):
                return {"public_key": "b" * 64}
        request = Request("/api/owner/fystack/webhook-key-status")
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend.H, "_require_owner", return_value=(True, None)):
                with patch.object(backend, "FystackClient", return_value=KeyClient()):
                    with patch.dict(os.environ, {"FYSTACK_WEBHOOK_PUBLIC_KEY": "a" * 64}, clear=False):
                        result = backend.H._route(request, "GET")
        self.assertEqual(result[0], 409)
        self.assertFalse(result[1]["matches_provider"])
        self.assertNotIn("public_key", result[1])
        self.assertNotIn("a" * 64, str(result[1]))
        self.assertNotIn("b" * 64, str(result[1]))

    def test_webhook_key_status_fails_closed_for_malformed_configured_key(self):
        request = Request("/api/owner/fystack/webhook-key-status")
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend.H, "_require_owner", return_value=(True, None)):
                with patch.object(backend, "FystackClient", side_effect=AssertionError("Fystack must not be called")):
                    with patch.dict(os.environ, {"FYSTACK_WEBHOOK_PUBLIC_KEY": "not-a-key"}, clear=False):
                        result = backend.H._route(request, "GET")
        self.assertEqual(result[0], 503)
        self.assertFalse(result[1]["configured"])

    def test_webhook_inbox_exposes_provider_ids_but_not_addresses(self):
        request = Request("/api/owner/fystack/webhooks?limit=25&offset=0")
        class InboxDB:
            closed = False
            def execute(self, sql, params):
                self.params = params
                return self
            def fetchall(self):
                return [{
                    "id": "inbox-1",
                    "workspace_id": "workspace-prod",
                    "event_name": "deposit.confirmed",
                    "idempotency_key": "deposit:idem-1",
                    "provider_resource_id": "resource-1",
                    "payload_sha256": "a" * 64,
                    "processing_status": "received",
                    "received_at": "2026-12-24T10:00:00+00:00",
                    "payload_json": (
                        '{"payload":{"user_id":"provider-user-1","wallet_id":"wallet-1",'
                        '"amount":"0.25","tx_hash":"hash-1","from_address":"secret-from",'
                        '"to_address":"secret-to","wallet":{"id":"wallet-1","user_id":"provider-user-1",'
                        '"wallet_purpose":"user","wallet_type":"standard"}}}'
                    ),
                }]
            def close(self):
                self.closed = True
        db = InboxDB()
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend.H, "_require_owner", return_value=(True, None)):
                with patch.object(backend, "get_db", return_value=db):
                    with patch.dict(os.environ, {"FYSTACK_WORKSPACE_ID": "workspace-prod"}, clear=False):
                        result = backend.H._route(request, "GET")
        self.assertEqual(result[0], 200)
        self.assertEqual(result[1]["events"][0]["provider_user_id"], "provider-user-1")
        self.assertEqual(result[1]["events"][0]["provider_wallet_id"], "wallet-1")
        self.assertFalse("secret-from" in str(result[1]))
        self.assertFalse("secret-to" in str(result[1]))
        self.assertTrue(db.closed)

    def test_missing_provider_credentials_fail_closed(self):
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend.H, "_require_owner", return_value=(True, None)):
                with patch.object(backend, "FystackClient", side_effect=backend.FystackConfigurationError("missing")):
                    result = backend.H._route(Request(), "GET")
        self.assertEqual(result[0], 503)
        self.assertNotIn("secret", str(result[1]).lower())

    def test_invalid_pagination_is_rejected_before_provider_access(self):
        request = Request("/api/owner/fystack/wallets?limit=101&offset=0")
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend.H, "_require_owner", return_value=(True, None)):
                with patch.object(backend, "FystackClient", side_effect=AssertionError("provider must not be called")):
                    result = backend.H._route(request, "GET")
        self.assertEqual(result[0], 400)


if __name__ == "__main__":
    unittest.main()
