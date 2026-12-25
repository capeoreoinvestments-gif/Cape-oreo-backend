import os
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


WALLET_ID = "12345678-1234-1234-1234-123456789012"
BTC_NETWORK_ID = "22345678-1234-1234-1234-123456789012"
BTC_ASSET_ID = "32345678-1234-1234-1234-123456789012"
ETH_NETWORK_ID = "42345678-1234-1234-1234-123456789012"
ETH_ASSET_ID = "52345678-1234-1234-1234-123456789012"
USDC_ASSET_ID = "53345678-1234-1234-1234-123456789012"
SOL_NETWORK_ID = "62345678-1234-1234-1234-123456789012"
SOL_ASSET_ID = "72345678-1234-1234-1234-123456789012"
TRON_NETWORK_ID = "82345678-1234-1234-1234-123456789012"
TRON_ASSET_ID = "92345678-1234-1234-1234-123456789012"
BTC_ADDRESS = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"


class Cursor:
    def __init__(self, row=None, rows=None, rowcount=1):
        self.row = row
        self.rows = rows or []
        self.rowcount = rowcount

    def fetchone(self):
        return self.row

    def fetchall(self):
        return self.rows


class MultiChainDB:
    def __init__(self, binding=None, cached_addresses=None):
        self.binding = binding or {
            "binding_id": "binding-1",
            "user_id": "user-1",
            "provider_wallet_id": WALLET_ID,
            "provider_user_id": "fystack-user-1",
            "workspace_id": "workspace-1",
        }
        self.calls = []
        self.closed = False
        self.commits = 0
        self.rollbacks = 0
        self.saved = []
        self.cached_addresses = cached_addresses or []

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        if "SELECT b.id AS binding_id" in sql:
            return Cursor(self.binding)
        if "INSERT INTO fystack_deposit_addresses" in sql:
            self.saved.append(params)
            return Cursor(rowcount=1)
        if "FROM fystack_deposit_addresses" in sql:
            return Cursor(rows=self.cached_addresses)
        if "FROM crypto_ledger_entries" in sql or "FROM bitcoin_ledger_entries" in sql:
            return Cursor(rows=[])
        return Cursor()

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        self.closed = True


class MultiChainFystack:
    def __init__(self, *args, **kwargs):
        self.timeout = kwargs.get("timeout")
        self.asset_attach_calls = []
        self.address_calls = []
        self.networks = [
            {"id": BTC_NETWORK_ID, "name": "Bitcoin Mainnet", "internal_code": "BTC_MAINNET",
             "is_testnet": False, "disabled": False, "is_rpc_active": True, "rpc_health_status": "healthy"},
            {"id": ETH_NETWORK_ID, "name": "Ethereum Mainnet", "internal_code": "ETHEREUM_MAINNET",
             "is_testnet": False, "disabled": False, "is_rpc_active": True, "rpc_health_status": "healthy"},
            {"id": SOL_NETWORK_ID, "name": "Solana Mainnet", "internal_code": "SOL_MAINNET",
             "is_testnet": False, "disabled": False, "is_rpc_active": True, "rpc_health_status": "healthy"},
            {"id": TRON_NETWORK_ID, "name": "Tron Mainnet", "internal_code": "TRON_MAINNET",
             "is_testnet": False, "disabled": False, "is_rpc_active": True, "rpc_health_status": "healthy"},
        ]
        self.assets = {
            BTC_NETWORK_ID: [{"id": BTC_ASSET_ID, "symbol": "BTC", "name": "Bitcoin",
                              "network_id": BTC_NETWORK_ID, "is_native": True,
                              "is_whitelisted": True, "address_type": "btc", "decimals": 8}],
            ETH_NETWORK_ID: [
                {"id": ETH_ASSET_ID, "symbol": "ETH", "name": "Ethereum",
                 "network_id": ETH_NETWORK_ID, "is_native": True,
                 "is_whitelisted": True, "address_type": "evm", "decimals": 18},
                {"id": USDC_ASSET_ID, "symbol": "USDC", "name": "USD Coin",
                 "network_id": ETH_NETWORK_ID, "is_native": False,
                 "is_whitelisted": True, "address_type": "evm", "decimals": 6,
                 "address": "0x" + "b" * 40},
                {"id": "a2345678-1234-1234-1234-123456789012", "symbol": "SCAM",
                 "name": "Non-whitelisted token", "network_id": ETH_NETWORK_ID,
                 "is_native": False, "is_whitelisted": False, "address_type": "evm",
                 "decimals": 18, "address": "0x" + "c" * 40},
                {"id": "b2345678-1234-1234-1234-123456789012", "symbol": "XYZ",
                 "name": "Other whitelisted token", "network_id": ETH_NETWORK_ID,
                 "is_native": False, "is_whitelisted": True, "address_type": "evm",
                 "decimals": 18, "address": "0x" + "d" * 40},
            ],
            SOL_NETWORK_ID: [{"id": SOL_ASSET_ID, "symbol": "SOL", "name": "Solana",
                              "network_id": SOL_NETWORK_ID, "is_native": True,
                              "is_whitelisted": True, "address_type": "sol", "decimals": 9}],
            TRON_NETWORK_ID: [{"id": TRON_ASSET_ID, "symbol": "TRX", "name": "TRON",
                               "network_id": TRON_NETWORK_ID, "is_native": True,
                               "is_whitelisted": True, "address_type": "tron", "decimals": 6}],
        }
        self.addresses = {
            BTC_ASSET_ID: BTC_ADDRESS,
            ETH_ASSET_ID: "0x" + "a" * 40,
            USDC_ASSET_ID: "0x" + "a" * 40,
            SOL_ASSET_ID: "11111111111111111111111111111111",
            TRON_ASSET_ID: "T" + "1" * 33,
        }

    def list_networks(self, search=""):
        return self.networks

    def list_assets(self, search=None, network_id=None, is_whitelisted=None, limit=1000, offset=0):
        assets = list(self.assets.get(network_id, []))
        if is_whitelisted is not None:
            assets = [asset for asset in assets if asset.get("is_whitelisted") is is_whitelisted]
        if search:
            needle = str(search).lower()
            assets = [asset for asset in assets if needle in str(asset.get("symbol", "")).lower()
                      or needle in str(asset.get("name", "")).lower()]
        return assets[offset:offset + limit]

    def add_asset_to_wallet(self, wallet_id, asset_id):
        self.asset_attach_calls.append((wallet_id, asset_id))
        return {"id": asset_id}

    def get_deposit_address(self, wallet_id, asset_id, address_type):
        self.address_calls.append((wallet_id, asset_id, address_type))
        return {"address": self.addresses[asset_id]}


class Request:
    def __init__(self):
        self.path = "/api/crypto/deposit-addresses"
        self.headers = {}
        self._request_id = ""
        self._json = lambda code, payload: (code, payload)
        self._auth_email = lambda: "customer@example.com"


class MultiChainCustomerAddressTests(unittest.TestCase):
    def test_verified_hyper_wallet_gets_only_healthy_whitelisted_mainnet_addresses(self):
        lookup_db = MultiChainDB()
        persist_db = MultiChainDB()
        provider = MultiChainFystack()
        request = Request()

        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend, "ENABLE_FYSTACK_BTC_DEPOSITS", True):
                with patch.object(backend, "ENABLE_FYSTACK_BTC_SETTLEMENT", True):
                    with patch.object(backend, "_email_is_verified", return_value=True):
                        with patch.object(backend, "FystackClient", return_value=provider) as client_factory:
                            with patch.object(backend, "get_db", side_effect=[lookup_db, persist_db]):
                                result = backend.H._route(request, "GET")

        self.assertEqual(result[0], 200)
        client_factory.assert_called_once_with(timeout=8.0)
        self.assertTrue(result[1]["deposits_enabled"])
        addresses = result[1]["addresses"]
        self.assertEqual({item["symbol"] for item in addresses}, {"BTC", "ETH", "USDC", "SOL", "TRX"})
        self.assertEqual(len(addresses), 5)
        self.assertEqual(len(provider.asset_attach_calls), 5)
        self.assertEqual(len(provider.address_calls), 5)
        self.assertNotIn((WALLET_ID, "b2345678-1234-1234-1234-123456789012"), provider.asset_attach_calls)
        self.assertEqual({call[0] for call in provider.address_calls}, {WALLET_ID})
        self.assertTrue(all(item["receiving_enabled"] for item in addresses))
        self.assertTrue(all(item["address_source"] == "fystack_production" for item in addresses))
        self.assertEqual(len(persist_db.saved), 5)
        self.assertEqual(persist_db.commits, 1)
        self.assertTrue(lookup_db.closed)
        self.assertTrue(persist_db.closed)

    def test_verified_wallet_addresses_are_visible_while_settlement_is_off(self):
        lookup_db = MultiChainDB()
        persist_db = MultiChainDB()
        provider = MultiChainFystack()
        request = Request()
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend, "ENABLE_FYSTACK_BTC_DEPOSITS", True):
                with patch.object(backend, "ENABLE_FYSTACK_BTC_SETTLEMENT", False):
                    with patch.object(backend, "_email_is_verified", return_value=True):
                        with patch.object(backend, "FystackClient", return_value=provider):
                            with patch.object(backend, "get_db", side_effect=[lookup_db, persist_db]):
                                result = backend.H._route(request, "GET")
        self.assertEqual(result[0], 200)
        self.assertTrue(result[1]["ok"])
        self.assertFalse(result[1]["deposits_enabled"])
        self.assertFalse(result[1]["settlement_enabled"])
        self.assertEqual(len(result[1]["addresses"]), 5)
        self.assertTrue(all(item["address_available"] for item in result[1]["addresses"]))
        self.assertTrue(all(not item["receiving_enabled"] for item in result[1]["addresses"]))

    def test_unhealthy_rpc_does_not_hide_existing_fystack_deposit_addresses(self):
        lookup_db = MultiChainDB()
        persist_db = MultiChainDB()
        provider = MultiChainFystack()
        provider.networks[1]["is_rpc_active"] = False
        provider.networks[1]["rpc_health_status"] = "unhealthy"
        request = Request()

        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend, "ENABLE_FYSTACK_BTC_DEPOSITS", True):
                with patch.object(backend, "ENABLE_FYSTACK_BTC_SETTLEMENT", True):
                    with patch.object(backend, "_email_is_verified", return_value=True):
                        with patch.object(backend, "FystackClient", return_value=provider):
                            with patch.object(backend, "get_db", side_effect=[lookup_db, persist_db]):
                                result = backend.H._route(request, "GET")

        self.assertEqual(result[0], 200)
        rows = result[1]["addresses"]
        by_symbol = {row["symbol"]: row for row in rows}
        self.assertIn("ETH", by_symbol)
        self.assertIn("USDC", by_symbol)
        self.assertFalse(by_symbol["ETH"]["receiving_enabled"])
        self.assertFalse(by_symbol["USDC"]["receiving_enabled"])
        self.assertEqual(by_symbol["ETH"]["address_source"], "fystack_production")
        self.assertTrue(any("monitoring is temporarily unavailable" in warning for warning in result[1]["warnings"]))

    def test_saved_customer_addresses_remain_visible_when_provider_catalog_is_unavailable(self):
        saved_address = {
            "network_code": "BASE_MAINNET",
            "provider_network_id": "42345678-1234-1234-1234-123456789012",
            "provider_asset_id": "53345678-1234-1234-1234-123456789012",
            "asset_symbol": "USDC",
            "asset_name": "USD Coin",
            "asset_decimals": 6,
            "address_type": "evm",
            "address": "0x" + "a" * 40,
        }
        lookup_db = MultiChainDB()
        persist_db = MultiChainDB(cached_addresses=[saved_address])
        provider = MultiChainFystack()
        provider.networks = []
        request = Request()

        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend, "ENABLE_FYSTACK_BTC_DEPOSITS", True):
                with patch.object(backend, "ENABLE_FYSTACK_BTC_SETTLEMENT", True):
                    with patch.object(backend, "_email_is_verified", return_value=True):
                        with patch.object(backend, "FystackClient", return_value=provider):
                            with patch.object(backend, "get_db", side_effect=[lookup_db, persist_db]):
                                result = backend.H._route(request, "GET")

        self.assertEqual(result[0], 200)
        self.assertEqual(len(result[1]["addresses"]), 1)
        row = result[1]["addresses"][0]
        self.assertEqual(row["symbol"], "USDC")
        self.assertEqual(row["address_source"], "fystack_saved")
        self.assertTrue(row["address_available"])
        self.assertFalse(row["receiving_enabled"])

    def test_customer_without_verified_hyper_wallet_gets_no_addresses(self):
        lookup_db = MultiChainDB(binding=None)
        lookup_db.binding = None
        request = Request()
        with patch.object(backend.H, "_request_guard", return_value=None):
            with patch.object(backend, "ENABLE_FYSTACK_BTC_DEPOSITS", True):
                with patch.object(backend, "ENABLE_FYSTACK_BTC_SETTLEMENT", True):
                    with patch.object(backend, "_email_is_verified", return_value=True):
                        with patch.object(backend, "get_db", return_value=lookup_db):
                            result = backend.H._route(request, "GET")
        self.assertEqual(result[0], 404)
        self.assertEqual(result[1]["addresses"], [])
        self.assertTrue(lookup_db.closed)


if __name__ == "__main__":
    unittest.main()
