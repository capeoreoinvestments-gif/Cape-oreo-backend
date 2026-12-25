"""Server-side Fystack Production API client for Cape Oreo Investments.

Credentials are read only from the backend environment. Never log API credentials,
signatures, request bodies, wallet addresses, or provider response bodies.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
import uuid
from decimal import Decimal
import urllib.error
import urllib.parse
import urllib.request

BASE_URL = "https://api.fystack.io/api/v1"


class FystackConfigurationError(RuntimeError):
    pass


class FystackAPIError(RuntimeError):
    def __init__(self, status: int, message: str = "Fystack request failed", provider_code: int | None = None):
        super().__init__(message)
        self.status = int(status)
        self.provider_code = int(provider_code) if isinstance(provider_code, int) and not isinstance(provider_code, bool) else None


def compute_signature(api_secret: str, method: str, path: str,
                      timestamp: str, body: str = "") -> str:
    canonical = (
        f"method={method.upper()}&path={path}"
        f"&timestamp={timestamp}&body={body}"
    )
    digest_hex = hmac.new(
        api_secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return base64.b64encode(digest_hex.encode("ascii")).decode("ascii")


class FystackClient:
    """Production-only HMAC client. No sandbox fallback or browser credentials."""

    def __init__(self, api_key: str | None = None,
                 api_secret: str | None = None,
                 workspace_id: str | None = None,
                 timeout: float = 12.0):
        self.api_key = (api_key or os.environ.get("FYSTACK_API_KEY", "")).strip()
        self.api_secret = (api_secret or os.environ.get("FYSTACK_API_SECRET", "")).strip()
        self.workspace_id = (workspace_id or os.environ.get("FYSTACK_WORKSPACE_ID", "")).strip()
        self.timeout = max(1.0, min(float(timeout), 30.0))
        if not self.api_key or not self.api_secret or not self.workspace_id:
            raise FystackConfigurationError(
                "Fystack Production credentials are not fully configured."
            )

    def request(self, method: str, path: str, payload: dict | None = None, idempotency_key: str | None = None):
        if (not isinstance(path, str) or not path.startswith("/")
                or path.startswith("//") or "://" in path
                or "\r" in path or "\n" in path):
            raise ValueError("Invalid Fystack API path.")
        method = method.upper()
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False) if payload is not None else ""
        timestamp = str(int(time.time()))
        # Fystack's canonical request path includes the /api/v1 prefix and
        # excludes the query string. The transmitted URL still retains queries.
        endpoint_path = urllib.parse.urlsplit(path)
        base_path = urllib.parse.urlsplit(BASE_URL).path.rstrip("/")
        canonical_path = base_path + urllib.parse.unquote(endpoint_path.path)
        signature = compute_signature(self.api_secret, method, canonical_path, timestamp, body)
        headers = {
            "Accept": "application/json",
            "ACCESS-API-KEY": self.api_key,
            "ACCESS-TIMESTAMP": timestamp,
            "ACCESS-SIGN": signature,
        }
        if idempotency_key is not None:
            try:
                idempotency_key = str(uuid.UUID(str(idempotency_key)))
            except (ValueError, TypeError, AttributeError):
                raise ValueError("Fystack idempotency key must be a UUID.") from None
            headers["X-Idempotency-Key"] = idempotency_key
        data = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = body.encode("utf-8")
        req = urllib.request.Request(BASE_URL + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as response:
                raw = response.read(1_000_001)
                if len(raw) > 1_000_000:
                    raise FystackAPIError(response.status, "Fystack response exceeded size limit.")
                parsed = json.loads(raw.decode("utf-8")) if raw else {}
                # Standard Fystack API responses use {success, message, code, data}.
                # SDK methods return response.data. Normalize the envelope here;
                # individual endpoints validate the shape of their data below.
                if isinstance(parsed, dict) and "success" in parsed:
                    if parsed.get("success") is not True or "data" not in parsed:
                        _provider_code = parsed.get("code")
                        if not isinstance(_provider_code, int) or isinstance(_provider_code, bool):
                            _provider_code = None
                        raise FystackAPIError(response.status, "Fystack rejected the request.", provider_code=_provider_code)
                    return parsed["data"]
                if isinstance(parsed, (dict, list)):
                    return parsed
                raise FystackAPIError(response.status, "Fystack returned an unexpected response format.")
        except urllib.error.HTTPError as exc:
            raise FystackAPIError(exc.code) from None
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
            raise FystackAPIError(503, "Fystack Production is temporarily unavailable.") from None

    def create_user_wallet(self, name: str, sweep_task_id: str | None = None):
        name = str(name or "").strip()
        if not name or len(name) > 100:
            raise ValueError("Wallet name must contain 1–100 characters.")
        payload = {
            "name": name,
            "wallet_type": "standard",  # Fystack's Hyper wallet.
            "wallet_purpose": "user",
        }
        if sweep_task_id:
            sweep_task_id = str(sweep_task_id).strip()
            if not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", sweep_task_id):
                raise ValueError("Fystack sweep task ID must be a UUID.")
            payload["sweep_task_id"] = sweep_task_id
        return self.request("POST", "/wallets", payload)

    def get_wallet_creation_status(self, wallet_id: str):
        wallet_id = str(wallet_id or "").strip()
        if not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", wallet_id):
            raise ValueError("Invalid Fystack wallet UUID.")
        return self.request("GET", f"/wallets/creation-status/{urllib.parse.quote(wallet_id, safe='')}")

    def list_workspace_wallets(self, limit: int = 100, offset: int = 0):
        limit = max(1, min(int(limit), 100))
        offset = max(0, int(offset))
        query = urllib.parse.urlencode({"limit": limit, "offset": offset})
        path = (
            f"/workspaces/{urllib.parse.quote(self.workspace_id, safe='')}/wallets"
            f"?{query}"
        )
        result = self.request("GET", path)
        if not isinstance(result, list) or not all(isinstance(item, dict) for item in result):
            raise FystackAPIError(502, "Fystack returned an unexpected wallet inventory format.")
        return result


    def list_workspace_transactions(
        self,
        direction: str = "in",
        statuses=("pending", "confirmed", "failed"),
        limit: int = 100,
        offset: int = 0,
        date_from: str | None = None,
        date_to: str | None = None,
        asset_id: str | None = None,
        network_id: str | None = None,
    ):
        """Read workspace transactions for reconciliation; always bounded by limit."""
        if direction not in ("in", "out"):
            raise ValueError("Transaction direction must be 'in' or 'out'.")
        allowed_statuses = {
            "pending", "broadcasting", "completed", "confirmed",
            "failed", "pending_approval", "rejected",
        }
        if isinstance(statuses, str):
            statuses = [statuses]
        statuses = list(statuses or [])
        if not statuses or len(statuses) > 7 or any(value not in allowed_statuses for value in statuses):
            raise ValueError("Invalid Fystack transaction status filter.")
        limit = max(1, min(int(limit), 100))
        offset = max(0, min(int(offset), 100000))
        params = [("direction", direction)]
        params.extend(("status", value) for value in statuses)
        params.extend((("limit", limit), ("offset", offset)))
        for label, value in (("date_from", date_from), ("date_to", date_to)):
            if value:
                if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(value)):
                    raise ValueError("Transaction date filters must use YYYY-MM-DD.")
                params.append((label, str(value)))
        for label, value in (("asset_id", asset_id), ("network_id", network_id)):
            if value:
                if not re.fullmatch(r"[A-Fa-f0-9-]{36}", str(value)):
                    raise ValueError("Invalid Fystack transaction filter identifier.")
                params.append((label, str(value)))
        query = urllib.parse.urlencode(params)
        workspace = urllib.parse.quote(self.workspace_id, safe="")
        result = self.request(
            "GET", f"/workspaces/{workspace}/transactions?{query}"
        )
        if not isinstance(result, list) or not all(isinstance(item, dict) for item in result):
            raise FystackAPIError(502, "Fystack returned an unexpected transaction list format.")
        return result

    def list_networks(self, search: str = "Bitcoin"):
        """Read Fystack network catalog so mainnet is selected by provider ID."""
        query = urllib.parse.urlencode({"search": str(search or "Bitcoin")[:80]})
        result = self.request("GET", f"/networks?{query}")
        if not isinstance(result, list) or not all(isinstance(item, dict) for item in result):
            raise FystackAPIError(502, "Fystack returned an unexpected network catalog format.")
        return result

    def list_assets(
        self,
        search: str | None = "BTC",
        network_id: str | None = None,
        *,
        is_whitelisted: bool | None = None,
        limit: int = 1000,
        offset: int = 0,
    ):
        """Read Fystack's asset catalog, optionally returning every whitelisted asset on a network."""
        params = []
        if search is not None and str(search).strip():
            params.append(("search", str(search).strip()[:80]))
        if network_id:
            if not re.fullmatch(r"[A-Fa-f0-9-]{36}", str(network_id)):
                raise ValueError("Invalid Fystack network identifier.")
            params.append(("network_id", str(network_id)))
        if is_whitelisted is not None:
            if not isinstance(is_whitelisted, bool):
                raise ValueError("is_whitelisted must be a boolean.")
            params.append(("is_whitelisted", "true" if is_whitelisted else "false"))
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 1000:
            raise ValueError("Asset catalog limit must be between 1 and 1000.")
        if not isinstance(offset, int) or isinstance(offset, bool) or not 0 <= offset <= 100000:
            raise ValueError("Asset catalog offset must be between 0 and 100000.")
        params.extend((("limit", str(limit)), ("offset", str(offset))))
        query = urllib.parse.urlencode(params)
        result = self.request("GET", f"/assets?{query}")
        if not isinstance(result, list) or not all(isinstance(item, dict) for item in result):
            raise FystackAPIError(502, "Fystack returned an unexpected asset catalog format.")
        return result

    def add_asset_to_wallet(self, wallet_id: str, asset_id: str):
        """Attach/restore an asset on a wallet before it receives deposits.

        Fystack's PUT endpoint is idempotent: if the asset is already attached,
        the existing wallet-asset record is returned.
        """
        uuid_pattern = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
        wallet_id = str(wallet_id or "").strip()
        asset_id = str(asset_id or "").strip()
        if not re.fullmatch(uuid_pattern, wallet_id) or not re.fullmatch(uuid_pattern, asset_id):
            raise ValueError("Fystack wallet and asset IDs must be UUIDs.")
        return self.request(
            "PUT",
            f"/wallets/{urllib.parse.quote(wallet_id, safe='')}/asset/{urllib.parse.quote(asset_id, safe='')}",
        )

    def get_deposit_address(
        self,
        wallet_id: str,
        asset_id: str | None = None,
        address_type: str | None = None,
    ):
        """Retrieve a Production deposit address for a specific Fystack wallet asset.

        Fystack supports btc, evm, tron and sol address families. The asset UUID
        is always supplied for customer receiving so an address is tied to an
        exact whitelisted asset/network rather than a guessed symbol.
        """
        uuid_pattern = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
        wallet_id = str(wallet_id or "").strip()
        if not re.fullmatch(uuid_pattern, wallet_id):
            raise ValueError("Invalid Fystack wallet UUID.")
        query = {}
        if address_type:
            address_type = str(address_type).strip().lower()
            if address_type not in ("btc", "evm", "tron", "sol"):
                raise ValueError("Unsupported Fystack deposit address type.")
            query["address_type"] = address_type
        if asset_id:
            asset_id = str(asset_id).strip()
            if not re.fullmatch(uuid_pattern, asset_id):
                raise ValueError("Invalid Fystack asset UUID.")
            query["asset_id"] = asset_id
        suffix = urllib.parse.urlencode(query)
        path = f"/wallets/{urllib.parse.quote(wallet_id, safe='')}/deposit-address"
        return self.request("GET", path + ("?" + suffix if suffix else ""))

    def get_btc_deposit_address(self, wallet_id: str, asset_id: str | None = None):
        """Compatibility wrapper retained for the existing BTC integration."""
        return self.get_deposit_address(wallet_id, asset_id, "btc")


    def request_btc_withdrawal(
        self,
        wallet_id: str,
        asset_id: str,
        amount_sats: int,
        recipient_address: str,
        idempotency_key: str,
    ):
        """Create Fystack's own approval-gated BTC withdrawal request."""
        uuid_pattern = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
        wallet_id = str(wallet_id or "").strip()
        asset_id = str(asset_id or "").strip()
        if not re.fullmatch(uuid_pattern, wallet_id) or not re.fullmatch(uuid_pattern, asset_id):
            raise ValueError("Fystack wallet and asset IDs must be UUIDs.")
        if not isinstance(amount_sats, int) or isinstance(amount_sats, bool) or amount_sats <= 0:
            raise ValueError("BTC withdrawal amount must be a positive integer number of satoshis.")
        recipient_address = str(recipient_address or "").strip()
        if not recipient_address or len(recipient_address) > 90:
            raise ValueError("BTC withdrawal destination address is invalid.")
        amount = format(Decimal(amount_sats) / Decimal(100_000_000), ".8f")
        return self.request(
            "POST",
            f"/wallets/{urllib.parse.quote(wallet_id, safe='')}/request-withdrawal",
            {
                "asset_id": asset_id,
                "amount": amount,
                "recipient_address": recipient_address,
            },
            idempotency_key=idempotency_key,
        )

    def request_crypto_withdrawal(
        self,
        wallet_id: str,
        asset_id: str,
        amount: str,
        recipient_address: str,
        idempotency_key: str,
    ):
        """Request a Fystack mainnet asset payout; provider approval remains mandatory."""
        uuid_pattern = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
        wallet_id = str(wallet_id or "").strip()
        asset_id = str(asset_id or "").strip()
        if not re.fullmatch(uuid_pattern, wallet_id) or not re.fullmatch(uuid_pattern, asset_id):
            raise ValueError("Fystack wallet and asset IDs must be UUIDs.")
        try:
            numeric_amount = Decimal(str(amount).strip())
        except (InvalidOperation, TypeError, ValueError):
            raise ValueError("Withdrawal amount must be a positive decimal string.") from None
        if not numeric_amount.is_finite() or numeric_amount <= 0 or len(str(amount)) > 80:
            raise ValueError("Withdrawal amount must be a positive decimal string.")
        recipient_address = str(recipient_address or "").strip()
        if not recipient_address or len(recipient_address) > 256:
            raise ValueError("Withdrawal destination address is invalid.")
        try:
            idempotency_key = str(uuid.UUID(str(idempotency_key)))
        except (ValueError, TypeError, AttributeError):
            raise ValueError("Fystack idempotency key must be a UUID.") from None
        return self.request(
            "POST",
            f"/wallets/{urllib.parse.quote(wallet_id, safe='')}/request-withdrawal",
            {
                "asset_id": asset_id,
                "amount": format(numeric_amount, "f"),
                "recipient_address": recipient_address,
            },
            idempotency_key=idempotency_key,
        )

    def get_withdrawal_status(self, wallet_id: str, withdrawal_id: str):
        uuid_pattern = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
        wallet_id = str(wallet_id or "").strip()
        withdrawal_id = str(withdrawal_id or "").strip()
        if not re.fullmatch(uuid_pattern, wallet_id) or not re.fullmatch(uuid_pattern, withdrawal_id):
            raise ValueError("Fystack wallet and withdrawal IDs must be UUIDs.")
        return self.request(
            "GET",
            f"/wallets/{urllib.parse.quote(wallet_id, safe='')}/withdrawals/{urllib.parse.quote(withdrawal_id, safe='')}",
        )

    def get_webhook_verification_key(self):
        return self.request(
            "GET",
            f"/workspaces/{urllib.parse.quote(self.workspace_id, safe='')}/webhook-verification-key",
        )
