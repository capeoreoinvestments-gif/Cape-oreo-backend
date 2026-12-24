import os
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


class Request:
    def __init__(self, path="/api/owner/fystack/transactions", headers=None):
        self.path = path
        self.headers = headers or {"X-Owner-Token": "signed-owner-session"}
        self._request_id = ""
        self._json = lambda code, payload: (code, payload)
        self._require_owner = lambda body: backend.H._require_owner(self, body)


class FakeFystack:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def list_workspace_transactions(self, **kwargs):
        self.calls.append(kwargs)
        return self.result


class FystackTransactionRouteTests(unittest.TestCase):
    def call_route(self, request, provider=None, owner_ok=(True, None)):
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend.H, "_require_owner", return_value=owner_ok):
                if provider is None:
                    return backend.H._route(request, "GET")
                with patch.object(backend, "FystackClient", return_value=provider):
                    with patch.dict(os.environ, {"FYSTACK_WORKSPACE_ID": "workspace-prod"}, clear=False):
                        return backend.H._route(request, "GET")

    def test_transaction_view_requires_owner_session_before_provider_access(self):
        request = Request()
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend.H, "_require_owner", return_value=(False, {"error": "Owner session required"})):
                with patch.object(backend, "FystackClient", side_effect=AssertionError("provider must not be called")):
                    result = backend.H._route(request, "GET")
        self.assertEqual(result[0], 401)

    def test_transaction_view_returns_sanitized_provider_evidence(self):
        provider = FakeFystack({
            "success": True,
            "data": [{
                "id": "provider-transaction-1",
                "wallet_id": "wallet-1",
                "asset_id": "btc-asset-id",
                "network_id": "btc-network-id",
                "amount": "0.125",
                "tx_hash": "abc123",
                "block_number": 900001,
                "direction": "in",
                "status": "confirmed",
                "kyt_status": "cleared",
                "created_at": "2026-12-24T09:00:00Z",
                "updated_at": "2026-12-24T09:02:00Z",
                "from_address": "sender-private",
                "to_address": "deposit-private",
                "asset": {"id": "btc-asset-id", "symbol": "BTC", "decimals": 8, "secret": "x"},
                "wallet": {"id": "wallet-1", "name": "private wallet label"},
                "network": {"id": "btc-network-id", "name": "Bitcoin", "chain_id": 0},
                "secret_value": "never-return",
            }],
        })
        result = self.call_route(
            Request("/api/owner/fystack/transactions?direction=in&status=confirmed&limit=50&offset=10&date_from=2026-12-01"),
            provider,
        )
        self.assertEqual(result[0], 200)
        payload = result[1]
        self.assertEqual(payload["count"], 1)
        self.assertEqual(provider.calls[0]["direction"], "in")
        self.assertEqual(provider.calls[0]["statuses"], ["confirmed"])
        self.assertEqual(provider.calls[0]["limit"], 50)
        tx = payload["transactions"][0]
        self.assertEqual(tx["id"], "provider-transaction-1")
        self.assertEqual(tx["wallet_id"], "wallet-1")
        self.assertEqual(tx["asset_symbol"], "BTC")
        self.assertEqual(tx["network_name"], "Bitcoin")
        self.assertEqual(tx["status"], "confirmed")
        for key in ("from_address", "to_address", "wallet", "secret_value"):
            self.assertNotIn(key, tx)
        self.assertNotIn("name", tx)

    def test_transaction_view_validates_pagination_and_dates_before_provider(self):
        cases = [
            "/api/owner/fystack/transactions?limit=101",
            "/api/owner/fystack/transactions?date_from=not-a-date",
        ]
        for path in cases:
            with self.subTest(path=path):
                with patch.object(backend.H, "_request_guard", return_value=None):
                    with patch.object(backend.H, "_require_owner", return_value=(True, None)):
                        with patch.object(backend, "FystackClient", side_effect=AssertionError("provider must not be called")):
                            result = backend.H._route(Request(path), "GET")
                self.assertEqual(result[0], 400)

    def test_transaction_view_rejects_unsupported_status_before_provider(self):
        request = Request("/api/owner/fystack/transactions?status=made-up")
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend.H, "_require_owner", return_value=(True, None)):
                with patch.object(backend, "FystackClient", side_effect=AssertionError("provider must not be called")):
                    result = backend.H._route(request, "GET")
        self.assertEqual(result[0], 400)

    def test_transaction_view_fails_closed_when_provider_credentials_missing(self):
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend.H, "_require_owner", return_value=(True, None)):
                with patch.object(backend, "FystackClient", side_effect=backend.FystackConfigurationError("missing")):
                    result = backend.H._route(Request(), "GET")
        self.assertEqual(result[0], 503)


if __name__ == "__main__":
    unittest.main()
