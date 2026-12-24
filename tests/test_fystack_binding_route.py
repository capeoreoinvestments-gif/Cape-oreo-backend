import os
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


WALLET_ID = "12345678-1234-1234-1234-123456789012"
NETWORK_ID = "22345678-1234-1234-1234-123456789012"
ASSET_ID = "32345678-1234-1234-1234-123456789012"
BTC_ADDRESS = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"


class Cursor:
    def __init__(self, row=None):
        self.row = row

    def fetchone(self):
        return self.row


class FakeDB:
    def __init__(self):
        self.calls = []
        self.closed = False
        self.commits = 0
        self.rollbacks = 0

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        if "SELECT id, email FROM users" in sql:
            return Cursor({"id": "internal-user-1", "email": "customer@example.com"})
        if "SELECT id FROM users WHERE id=?" in sql:
            return Cursor({"id": "internal-user-1"})
        if "SELECT id FROM fystack_wallet_bindings" in sql:
            return Cursor(None)
        return Cursor(None)

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        self.closed = True


class FakeFystack:
    def __init__(self, wallet=None, address=BTC_ADDRESS):
        self.wallet = wallet or {
            "id": WALLET_ID,
            "wallet_type": "standard",
            "wallet_purpose": "user",
            "value_usd": "0",
            "top_assets": [],
        }
        self.address = address
        self.network_calls = 0
        self.asset_calls = 0
        self.address_calls = 0

    def list_workspace_wallets(self, limit=100, offset=0):
        return [self.wallet] if offset == 0 else []

    def list_networks(self, search):
        self.network_calls += 1
        return [{
            "id": NETWORK_ID,
            "name": "Bitcoin Mainnet",
            "internal_code": "BTC_MAINNET",
            "is_testnet": False,
            "disabled": False,
            "is_rpc_active": True,
            "rpc_health_status": "healthy",
            "confirmation_blocks": 6,
        }]

    def list_assets(self, search, network_id):
        self.asset_calls += 1
        return [{
            "id": ASSET_ID,
            "symbol": "BTC",
            "network_id": NETWORK_ID,
            "is_native": True,
            "is_whitelisted": True,
            "address_type": "btc",
            "decimals": 8,
        }]

    def get_btc_deposit_address(self, wallet_id, asset_id):
        self.address_calls += 1
        self.address_request = (wallet_id, asset_id)
        return {"address": self.address, "asset_id": asset_id}


class Request:
    def __init__(self, path, body=None, headers=None):
        self.path = path
        self.body = body or {}
        self.headers = headers or {}
        self._request_id = ""
        self._json = lambda code, payload: (code, payload)
        self._body = lambda: self.body
        self._require_owner = lambda body: backend.H._require_owner(self, body)
        self._audit_in_transaction = lambda *args, **kwargs: backend.H._audit_in_transaction(self, *args, **kwargs)
        self._ip = lambda: backend.H._ip(self)


class FystackWalletBindingRouteTests(unittest.TestCase):
    def payload(self, **overrides):
        body = {
            "ownerToken": "signed-owner-session",
            "customer_email": "customer@example.com",
            "provider_wallet_id": WALLET_ID,
            "ownership_verification_reference": "Fystack portal review record 2026-12-24",
            "wallet_unused_confirmed": True,
        }
        body.update(overrides)
        return body

    def invoke(self, body, provider=None, databases=None):
        provider = provider or FakeFystack()
        databases = databases or [FakeDB(), FakeDB()]
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend.H, "_require_owner", return_value=(True, None)):
                with patch.object(backend.H, "_audit_in_transaction", return_value=None):
                    with patch.object(backend.H, "_ip", return_value="127.0.0.1"):
                        with patch.object(backend, "FystackClient", return_value=provider):
                            with patch.object(backend, "get_db", side_effect=databases):
                                request = Request("/api/owner/fystack/bitcoin-addresses/assign", body)
                                return backend.H._route(request, "POST"), databases, provider



    def test_bitcoin_address_validation_checks_base58_and_bech32_checksums(self):
        self.assertTrue(backend.is_bitcoin_mainnet_address("1BoatSLRHtKNngkdXEeobR76b53LETtpyT"))
        self.assertTrue(backend.is_bitcoin_mainnet_address("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"))
        self.assertTrue(backend.is_bitcoin_mainnet_address(BTC_ADDRESS))
        self.assertFalse(backend.is_bitcoin_mainnet_address("tb1qtestnetaddress"))
        self.assertFalse(backend.is_bitcoin_mainnet_address("bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlq"))
        self.assertFalse(backend.is_bitcoin_mainnet_address("1BoatSLRHtKNngkdXEeobR76b53LETtpy1"))


    def test_btc_balance_endpoint_returns_integer_satoshis_and_exact_btc_decimal(self):
        class BalanceDB:
            closed = False
            def __init__(self):
                self.calls = 0
            def execute(self, sql, params=()):
                self.calls += 1
                return self
            def fetchone(self):
                if self.calls == 1:
                    return {"id": "internal-user-1"}
                if self.calls == 2:
                    return {"balance_sats": 12_500_000}
                return {"reserved_sats": 0}
            def close(self):
                self.closed = True
        db = BalanceDB()
        request = Request("/api/bitcoin/balance")
        request._auth_email = lambda: "customer@example.com"
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend, "ENABLE_FYSTACK_BTC_DEPOSITS", True):
                with patch.object(backend, "ENABLE_FYSTACK_BTC_SETTLEMENT", True):
                    with patch.object(backend, "_email_is_verified", return_value=True):
                        with patch.object(backend, "get_db", return_value=db):
                            result = backend.H._route(request, "GET")
        self.assertEqual(result[0], 200)
        self.assertEqual(result[1]["balance_sats"], 12_500_000)
        self.assertEqual(result[1]["reserved_sats"], 0)
        self.assertEqual(result[1]["available_sats"], 12_500_000)
        self.assertEqual(result[1]["balance_btc"], "0.12500000")
        self.assertEqual(result[1]["available_btc"], "0.12500000")
        self.assertEqual(result[1]["asset"], "BTC")
        self.assertTrue(db.closed)

    def test_btc_balance_is_not_available_when_settlement_is_disabled(self):
        request = Request("/api/bitcoin/balance")
        request._auth_email = lambda: "customer@example.com"
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend, "ENABLE_FYSTACK_BTC_DEPOSITS", True):
                with patch.object(backend, "ENABLE_FYSTACK_BTC_SETTLEMENT", False):
                    with patch.object(backend, "get_db", side_effect=AssertionError("DB must not be queried")):
                        result = backend.H._route(request, "GET")
        self.assertEqual(result[0], 503)

    def test_btc_ledger_history_is_scoped_to_customer_and_omits_addresses(self):
        class LedgerDB:
            closed = False
            def __init__(self):
                self.calls = 0
                self.params = []
            def execute(self, sql, params=()):
                self.calls += 1
                self.params.append(params)
                return self
            def fetchone(self):
                return {"id": "internal-user-1"}
            def fetchall(self):
                return [{
                    "id": "btc-ledger-1",
                    "provider_transaction_id": "provider-tx-1",
                    "tx_hash": "a" * 64,
                    "amount_sats": 12_500_000,
                    "entry_type": "credit",
                    "block_height": 900001,
                    "created_at": "2026-12-24T10:00:00+00:00",
                }]
            def close(self):
                self.closed = True
        db = LedgerDB()
        request = Request("/api/bitcoin/ledger?limit=25&offset=0")
        request._auth_email = lambda: "customer@example.com"
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend, "ENABLE_FYSTACK_BTC_DEPOSITS", True):
                with patch.object(backend, "ENABLE_FYSTACK_BTC_SETTLEMENT", True):
                    with patch.object(backend, "_email_is_verified", return_value=True):
                        with patch.object(backend, "get_db", return_value=db):
                            result = backend.H._route(request, "GET")
        self.assertEqual(result[0], 200)
        entry = result[1]["entries"][0]
        self.assertEqual(entry["amount_sats"], 12_500_000)
        self.assertEqual(entry["amount_btc"], "0.12500000")
        self.assertEqual(entry["tx_hash"], "a" * 64)
        self.assertNotIn("address", entry)
        self.assertEqual(db.params[-1], ("internal-user-1", 25, 0))
        self.assertTrue(db.closed)

    def test_customer_address_is_never_exposed_when_bitcoin_activation_is_off(self):
        request = Request("/api/bitcoin/deposit-address")
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend, "ENABLE_FYSTACK_BTC_DEPOSITS", False):
                with patch.object(backend, "ENABLE_FYSTACK_BTC_SETTLEMENT", False):
                    with patch.object(backend, "get_db", side_effect=AssertionError("database must not be queried")):
                        result = backend.H._route(request, "GET")
        self.assertEqual(result[0], 503)

    def test_customer_address_is_refetched_from_fystack_and_persisted_when_both_flags_are_on(self):
        class AddressLookupDB:
            closed = False
            def execute(self, sql, params=()):
                return self
            def fetchone(self):
                return {
                    "address_id": "btc-address-1",
                    "wallet_binding_id": "binding-1",
                    "user_id": "internal-user-1",
                    "address": "bc1qoldcachedaddress0000000000000000000000000",
                    "network_code": "BTC_MAINNET",
                    "provider_asset_id": ASSET_ID,
                    "provider_network_id": NETWORK_ID,
                    "provider_wallet_id": WALLET_ID,
                    "workspace_id": "workspace-1",
                }
            def close(self):
                self.closed = True

        class AddressUpdateDB:
            closed = False
            commits = 0
            rollbacks = 0
            rowcount = 1
            def __init__(self):
                self.calls = []
            def execute(self, sql, params=()):
                self.calls.append((sql, params))
                return self
            def commit(self):
                self.commits += 1
            def rollback(self):
                self.rollbacks += 1
            def close(self):
                self.closed = True

        lookup_db = AddressLookupDB()
        update_db = AddressUpdateDB()
        provider = FakeFystack()
        request = Request("/api/bitcoin/deposit-address")
        request._auth_email = lambda: "customer@example.com"
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend, "ENABLE_FYSTACK_BTC_DEPOSITS", True):
                with patch.object(backend, "ENABLE_FYSTACK_BTC_SETTLEMENT", True):
                    with patch.object(backend, "_email_is_verified", return_value=True):
                        with patch.object(backend, "FystackClient", return_value=provider):
                            with patch.object(backend, "get_db", side_effect=[lookup_db, update_db]):
                                result = backend.H._route(request, "GET")
        self.assertEqual(result[0], 200)
        self.assertEqual(result[1]["address"], BTC_ADDRESS)
        self.assertEqual(result[1]["network"], "BTC_MAINNET")
        self.assertEqual(result[1]["source"], "fystack_production")
        self.assertEqual(provider.address_calls, 1)
        self.assertEqual(provider.address_request, (WALLET_ID, ASSET_ID))
        self.assertTrue(lookup_db.closed)
        self.assertTrue(update_db.closed)
        self.assertEqual(update_db.commits, 1)
        self.assertEqual(update_db.calls[-1][1], (BTC_ADDRESS, "btc-address-1", "binding-1", "internal-user-1"))

    def test_owner_route_creates_audited_customer_binding_for_clean_provider_wallet(self):
        response, dbs, provider = self.invoke(self.payload())
        self.assertEqual(response[0], 201)
        self.assertEqual(response[1]["ownership_status"], "verified")
        self.assertEqual(response[1]["network"], "BTC_MAINNET")
        self.assertEqual(response[1]["asset"], "BTC")
        self.assertEqual(response[1]["address"], BTC_ADDRESS)
        self.assertEqual(provider.network_calls, 1)
        self.assertEqual(provider.asset_calls, 1)
        self.assertTrue(dbs[0].closed)
        self.assertTrue(dbs[1].closed)
        self.assertEqual(dbs[1].commits, 1)
        writes = [sql for sql, _ in dbs[1].calls if sql.lstrip().startswith("INSERT")]
        self.assertTrue(any("fystack_wallet_bindings" in sql for sql in writes))
        self.assertTrue(any("bitcoin_deposit_addresses" in sql for sql in writes))

    def test_owner_route_rejects_missing_wallet_unused_attestation(self):
        response, dbs, provider = self.invoke(self.payload(wallet_unused_confirmed=False), databases=[FakeDB()])
        self.assertEqual(response[0], 400)
        self.assertEqual(provider.network_calls, 0)
        self.assertEqual(provider.asset_calls, 0)
        self.assertEqual(len(dbs), 1)

    def test_owner_route_rejects_wallet_with_nonzero_balance_or_assets(self):
        provider = FakeFystack(wallet={
            "id": WALLET_ID,
            "wallet_type": "standard",
            "wallet_purpose": "user",
            "value_usd": "15.00",
            "top_assets": [{"symbol": "BTC"}],
        })
        response, dbs, _ = self.invoke(self.payload(), provider=provider, databases=[FakeDB()])
        self.assertEqual(response[0], 409)
        self.assertEqual(len(dbs), 1)

    def test_owner_route_rejects_invalid_provider_address_without_database_writes(self):
        provider = FakeFystack(address="tb1qtestnetaddress")
        response, dbs, _ = self.invoke(self.payload(), provider=provider, databases=[FakeDB()])
        self.assertEqual(response[0], 502)
        self.assertEqual(len(dbs), 1)

    def test_owner_route_requires_ownership_evidence_reference(self):
        response, _, _ = self.invoke(
            self.payload(ownership_verification_reference="1234"),
            databases=[FakeDB()],
        )
        self.assertEqual(response[0], 400)

    def test_owner_route_requires_verified_internal_customer(self):
        db = FakeDB()
        db.execute = lambda sql, params=(): Cursor(None)
        response, _, provider = self.invoke(self.payload(), databases=[db])
        self.assertEqual(response[0], 404)
        self.assertEqual(provider.network_calls, 0)


if __name__ == "__main__":
    unittest.main()
