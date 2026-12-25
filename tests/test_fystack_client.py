import base64
import hashlib
import hmac
import os
import sys
import unittest
import urllib.parse
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from fystack_client import FystackClient, FystackConfigurationError, compute_signature


class FystackClientTests(unittest.TestCase):
    def test_signature_matches_documented_hex_then_base64_format(self):
        secret = "test-secret"
        canonical = "method=GET&path=/api/v1/wallets&timestamp=1700000000&body="
        expected_hex = hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
        expected = base64.b64encode(expected_hex.encode("ascii")).decode("ascii")
        self.assertEqual(compute_signature(secret, "get", "/api/v1/wallets", "1700000000"), expected)

    def test_signature_includes_exact_serialized_body(self):
        first = compute_signature("secret", "POST", "/api/v1/wallets", "1", '{"name":"Cape Oreo"}')
        second = compute_signature("secret", "POST", "/api/v1/wallets", "1", '{"name": "Cape Oreo"}')
        self.assertNotEqual(first, second)

    def test_client_refuses_missing_production_credentials(self):
        keys = ("FYSTACK_API_KEY", "FYSTACK_API_SECRET", "FYSTACK_WORKSPACE_ID")
        previous = {key: os.environ.pop(key, None) for key in keys}
        try:
            with self.assertRaises(FystackConfigurationError):
                FystackClient()
        finally:
            for key, value in previous.items():
                if value is not None:
                    os.environ[key] = value

    def test_user_hyper_wallet_uses_documented_standard_api_enum(self):
        client = FystackClient("key", "secret", "workspace")
        with patch.object(client, "request", return_value={"success": True}) as request:
            client.create_user_wallet("Cape Oreo customer")
        request.assert_called_once_with("POST", "/wallets", {
            "name": "Cape Oreo customer",
            "wallet_type": "standard",
            "wallet_purpose": "user",
        })

    def test_btc_deposit_address_uses_btc_address_type(self):
        client = FystackClient("key", "secret", "workspace")
        with patch.object(client, "request", return_value={"success": True}) as request:
            client.get_btc_deposit_address("12345678-1234-1234-1234-123456789012", "22345678-1234-1234-1234-123456789012")
        request.assert_called_once_with(
            "GET", "/wallets/12345678-1234-1234-1234-123456789012/deposit-address?address_type=btc&asset_id=22345678-1234-1234-1234-123456789012"
        )



    def test_workspace_inventory_accepts_documented_top_level_array(self):
        client = FystackClient("key", "secret", "workspace-id")

        class Response:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, limit):
                return b'{"success":true,"message":"success","code":0,"data":[{"id":"wallet-1","wallet_type":"standard","wallet_purpose":"user"}]}'

        with patch("fystack_client.urllib.request.urlopen", return_value=Response()):
            result = client.list_workspace_wallets(limit=25, offset=0)

        self.assertEqual(result, [{
            "id": "wallet-1",
            "wallet_type": "standard",
            "wallet_purpose": "user",
        }])

    def test_workspace_inventory_rejects_malformed_array_items(self):
        client = FystackClient("key", "secret", "workspace-id")

        class Response:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, limit): return b'{"success":true,"data":[{"id":"wallet-1"},"invalid"]}'

        with patch("fystack_client.urllib.request.urlopen", return_value=Response()):
            with self.assertRaises(Exception):
                client.list_workspace_wallets()



    def test_request_signs_full_api_path_without_query_parameters(self):
        client = FystackClient("key", "secret", "workspace-id")

        class Response:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, limit): return b'[]'

        captured = {}
        def fake_urlopen(request, timeout):
            captured["url"] = request.full_url
            captured["method"] = request.get_method()
            return Response()

        with patch("fystack_client.compute_signature", return_value="test-signature") as sign:
            with patch("fystack_client.urllib.request.urlopen", side_effect=fake_urlopen):
                result = client.list_workspace_wallets(limit=25, offset=50)

        self.assertEqual(result, [])
        sign.assert_called_once_with(
            "secret",
            "GET",
            "/api/v1/workspaces/workspace-id/wallets",
            sign.call_args.args[3],
            "",
        )
        self.assertEqual(
            captured["url"],
            "https://api.fystack.io/api/v1/workspaces/workspace-id/wallets?limit=25&offset=50",
        )
        self.assertEqual(captured["method"], "GET")



    def test_workspace_transactions_use_bounded_query_and_repeated_status_filters(self):
        client = FystackClient("key", "secret", "workspace-id")
        with patch.object(client, "request", return_value=[]) as request:
            result = client.list_workspace_transactions(
                direction="in",
                statuses=["pending", "confirmed"],
                limit=75,
                offset=25,
                date_from="2026-12-01",
                date_to="2026-12-24",
            )
        self.assertEqual(result, [])
        args = request.call_args.args
        self.assertEqual(args[0], "GET")
        path = args[1]
        self.assertTrue(path.startswith("/workspaces/workspace-id/transactions?"))
        parsed = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
        self.assertEqual(parsed["direction"], ["in"])
        self.assertEqual(parsed["status"], ["pending", "confirmed"])
        self.assertEqual(parsed["limit"], ["75"])
        self.assertEqual(parsed["offset"], ["25"])
        self.assertEqual(parsed["date_from"], ["2026-12-01"])
        self.assertEqual(parsed["date_to"], ["2026-12-24"])

    def test_workspace_transactions_reject_invalid_direction_status_and_dates(self):
        client = FystackClient("key", "secret", "workspace-id")
        with self.assertRaises(ValueError):
            client.list_workspace_transactions(direction="sideways")
        with self.assertRaises(ValueError):
            client.list_workspace_transactions(statuses=["unknown"])
        with self.assertRaises(ValueError):
            client.list_workspace_transactions(date_from="December 24")


    def test_request_unwraps_fystack_success_data_envelope(self):
        client = FystackClient("key", "secret", "workspace-id")

        class Response:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, limit):
                return b'{"success":true,"message":"success","code":0,"data":{"public_key":"' + b'a' * 64 + b'"}}'

        with patch("fystack_client.urllib.request.urlopen", return_value=Response()):
            result = client.get_webhook_verification_key()
        self.assertEqual(result, {"public_key": "a" * 64})


    def test_bitcoin_network_and_asset_catalog_methods_use_provider_filters(self):
        client = FystackClient("key", "secret", "workspace-id")
        with patch.object(client, "request", side_effect=[
            [{"id":"net-uuid","internal_code":"BTC_MAINNET","is_testnet":False}],
            [{"id":"asset-uuid","symbol":"BTC","network_id":"net-uuid","is_native":True}],
        ]) as request:
            networks = client.list_networks("Bitcoin")
            assets = client.list_assets("BTC", "12345678-1234-1234-1234-123456789012")
        self.assertEqual(networks[0]["internal_code"], "BTC_MAINNET")
        self.assertEqual(assets[0]["symbol"], "BTC")
        self.assertEqual(request.call_count, 2)
        self.assertEqual(request.call_args_list[0].args[0], "GET")
        self.assertIn("/networks?search=Bitcoin", request.call_args_list[0].args[1])
        self.assertIn("network_id=12345678-1234-1234-1234-123456789012", request.call_args_list[1].args[1])


    def test_whitelisted_assets_can_be_fetched_without_a_symbol_search(self):
        client = FystackClient("key", "secret", "workspace-id")
        network_id = "12345678-1234-1234-1234-123456789012"
        with patch.object(client, "request", return_value=[
            {"id": "asset-1", "symbol": "ETH", "is_whitelisted": True},
            {"id": "asset-2", "symbol": "USDC", "is_whitelisted": True},
        ]) as request:
            assets = client.list_assets(
                search=None,
                network_id=network_id,
                is_whitelisted=True,
                limit=1000,
                offset=0,
            )
        self.assertEqual(len(assets), 2)
        request.assert_called_once_with(
            "GET",
            "/assets?network_id=" + network_id + "&is_whitelisted=true&limit=1000&offset=0",
        )

    def test_asset_catalog_rejects_invalid_pagination_and_filters(self):
        client = FystackClient("key", "secret", "workspace-id")
        with self.assertRaises(ValueError):
            client.list_assets(is_whitelisted="true")
        with self.assertRaises(ValueError):
            client.list_assets(limit=1001)
        with self.assertRaises(ValueError):
            client.list_assets(offset=-1)

    def test_btc_withdrawal_sends_whole_btc_amount_and_stable_idempotency_key(self):
        client = FystackClient("key", "secret", "workspace-id")
        wallet_id = "12345678-1234-1234-1234-123456789012"
        asset_id = "32345678-1234-1234-1234-123456789012"
        request_id = "42345678-1234-1234-1234-123456789012"
        with patch.object(client, "request", return_value={"id": "provider-withdrawal"}) as request:
            client.request_btc_withdrawal(
                wallet_id, asset_id, 12_500_000,
                "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh", request_id,
            )
        request.assert_called_once_with(
            "POST",
            "/wallets/" + wallet_id + "/request-withdrawal",
            {
                "asset_id": asset_id,
                "amount": "0.12500000",
                "recipient_address": "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
            },
            idempotency_key=request_id,
        )

    def test_btc_withdrawal_client_rejects_non_uuid_idempotency_key(self):
        client = FystackClient("key", "secret", "workspace-id")
        with self.assertRaises(ValueError):
            client.request_btc_withdrawal(
                "12345678-1234-1234-1234-123456789012",
                "32345678-1234-1234-1234-123456789012",
                1,
                "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
                "not-a-uuid",
            )

    def test_generic_crypto_withdrawal_uses_provider_request_and_idempotency_key(self):
        client = FystackClient("key", "secret", "workspace-id")
        wallet_id = "12345678-1234-1234-1234-123456789012"
        asset_id = "32345678-1234-1234-1234-123456789012"
        request_id = "42345678-1234-1234-1234-123456789012"
        recipient = "0x" + "a" * 40
        with patch.object(client, "request", return_value={"id": "provider-withdrawal"}) as request:
            client.request_crypto_withdrawal(wallet_id, asset_id, "1.2500", recipient, request_id)
        request.assert_called_once_with(
            "POST",
            "/wallets/" + wallet_id + "/request-withdrawal",
            {"asset_id": asset_id, "amount": "1.2500", "recipient_address": recipient},
            idempotency_key=request_id,
        )

    def test_generic_crypto_withdrawal_rejects_invalid_wallet_amount_and_idempotency(self):
        client = FystackClient("key", "secret", "workspace-id")
        wallet_id = "12345678-1234-1234-1234-123456789012"
        asset_id = "32345678-1234-1234-1234-123456789012"
        request_id = "42345678-1234-1234-1234-123456789012"
        with self.assertRaises(ValueError):
            client.request_crypto_withdrawal("bad-id", asset_id, "1", "0x" + "a" * 40, request_id)
        with self.assertRaises(ValueError):
            client.request_crypto_withdrawal(wallet_id, asset_id, "NaN", "0x" + "a" * 40, request_id)
        with self.assertRaises(ValueError):
            client.request_crypto_withdrawal(wallet_id, asset_id, "1", "0x" + "a" * 40, "not-a-uuid")

    def test_get_btc_withdrawal_status_is_read_only(self):
        client = FystackClient("key", "secret", "workspace-id")
        wallet_id = "12345678-1234-1234-1234-123456789012"
        withdrawal_id = "42345678-1234-1234-1234-123456789012"
        with patch.object(client, "request", return_value={"id": withdrawal_id}) as request:
            result = client.get_withdrawal_status(wallet_id, withdrawal_id)
        self.assertEqual(result["id"], withdrawal_id)
        request.assert_called_once_with(
            "GET",
            "/wallets/" + wallet_id + "/withdrawals/" + withdrawal_id,
        )

    def test_workspace_wallet_inventory_is_read_only(self):
        client = FystackClient("key", "secret", "workspace-id")
        with patch.object(client, "request", return_value=[]) as request:
            client.list_workspace_wallets(limit=50, offset=100)
        request.assert_called_once_with(
            "GET", "/workspaces/workspace-id/wallets?limit=50&offset=100"
        )


if __name__ == "__main__":
    unittest.main()
