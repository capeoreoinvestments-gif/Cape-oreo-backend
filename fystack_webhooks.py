"""Fystack webhook verification and durable inbox helpers.

No webhook received here moves funds or credits the customer ledger. The API
only authenticates and records provider events for a later, separately gated
reconciliation process.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
from decimal import Decimal
from datetime import datetime, timezone
from typing import Any

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

_HEX_32_BYTE_KEY = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX_64_BYTE_SIGNATURE = re.compile(r"^[0-9a-fA-F]{128}$")
SUPPORTED_EVENTS = {
    "deposit.pending",
    "deposit.confirmed",
    "withdrawal.pending",
    "withdrawal.executed",
    "withdrawal.confirmed",
    "withdrawal.failed",
    "withdrawal.cancelled",
    "withdrawal.funding_gas",
}


class FystackWebhookVerificationError(ValueError):
    """Raised when a payload cannot be represented as canonical JSON."""


class FystackWebhookPayloadError(ValueError):
    """Raised when a signed event does not match the expected event envelope."""


class FystackWebhookIdempotencyConflict(RuntimeError):
    """Raised when the same provider idempotency key arrives with different data."""


def _js_number(value: int | float) -> str:
    # JSON.parse in JavaScript represents JSON numbers as IEEE-754 doubles.
    number = float(value)
    if not math.isfinite(number):
        raise FystackWebhookVerificationError("Webhook payload contains a non-finite number.")
    if number == 0:
        return "0"  # JSON.stringify(-0) is "0".
    raw = repr(number)
    magnitude = abs(number)
    # ECMAScript uses decimal notation for [1e-6, 1e21), exponent notation outside.
    if 1e-6 <= magnitude < 1e21:
        fixed = format(Decimal(raw), "f")
        if "." in fixed:
            fixed = fixed.rstrip("0").rstrip(".")
        return fixed
    if "e" not in raw.lower():
        raw = format(number, ".15e")
    mantissa, exponent = re.split("[eE]", raw)
    if mantissa.endswith(".0"):
        mantissa = mantissa[:-2]
    exp = int(exponent)
    return mantissa + "e" + ("+" if exp >= 0 else "") + str(exp)


def _quote_js_string(value: str) -> str:
    # Combine valid escaped surrogate pairs, but escape any lone surrogate.
    normalized = value.encode("utf-16-be", "surrogatepass").decode("utf-16-be", "surrogatepass")
    quoted = json.dumps(normalized, ensure_ascii=False, separators=(",", ":"))
    return "".join(
        "\\u%04x" % ord(char) if 0xD800 <= ord(char) <= 0xDFFF else char
        for char in quoted
    )


def _canonical_json(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _quote_js_string(value)
    if isinstance(value, (int, float)):
        return _js_number(value)
    if isinstance(value, list):
        return "[" + ",".join(_canonical_json(item) for item in value) + "]"
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise FystackWebhookVerificationError("Webhook JSON object keys must be strings.")
        # JS String.prototype.sort compares UTF-16 code units.
        keys = sorted(value, key=lambda item: item.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(
            _quote_js_string(key) + ":" + _canonical_json(value[key]) for key in keys
        ) + "}"
    raise FystackWebhookVerificationError("Webhook payload contains an unsupported JSON value.")


def canonicalize_webhook_payload(payload: dict[str, Any]) -> bytes:
    """Return Fystack's recursively sorted, compact JSON representation."""
    if not isinstance(payload, dict):
        raise FystackWebhookVerificationError("Webhook payload must be a JSON object.")
    try:
        return _canonical_json(payload).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError, OverflowError) as exc:
        if isinstance(exc, FystackWebhookVerificationError):
            raise
        raise FystackWebhookVerificationError("Webhook payload cannot be canonicalized.") from exc


def verify_fystack_webhook(
    payload: dict[str, Any],
    signature_hex: str,
    public_key_hex: str,
) -> bool:
    """Verify a Fystack webhook; malformed or invalid signatures return False."""
    if not isinstance(signature_hex, str) or not _HEX_64_BYTE_SIGNATURE.fullmatch(signature_hex):
        return False
    if not isinstance(public_key_hex, str) or not _HEX_32_BYTE_KEY.fullmatch(public_key_hex):
        return False
    try:
        message = canonicalize_webhook_payload(payload)
        VerifyKey(bytes.fromhex(public_key_hex)).verify(
            message, bytes.fromhex(signature_hex)
        )
        return True
    except (BadSignatureError, FystackWebhookVerificationError, ValueError, TypeError):
        return False


def _event_identity(payload: dict[str, Any], event_header: str, workspace_id: str):
    if not isinstance(payload, dict):
        raise FystackWebhookPayloadError("Webhook body must be a JSON object.")
    event = payload.get("event")
    if not isinstance(event, str) or event not in SUPPORTED_EVENTS:
        raise FystackWebhookPayloadError("Unsupported Fystack webhook event.")
    if not isinstance(event_header, str) or event_header.strip() != event:
        raise FystackWebhookPayloadError("Webhook event header does not match the signed body.")
    resource_id = payload.get("resource_id")
    if not isinstance(resource_id, str) or not resource_id.strip() or len(resource_id) > 256:
        raise FystackWebhookPayloadError("Webhook resource_id is missing or invalid.")
    event_data = payload.get("payload")
    if not isinstance(event_data, dict):
        raise FystackWebhookPayloadError("Webhook event payload is missing or invalid.")
    expected_workspace = str(workspace_id or "").strip()
    for candidate in (
        payload.get("workspace_id"),
        event_data.get("workspace_id"),
        (event_data.get("wallet") or {}).get("workspace_id")
            if isinstance(event_data.get("wallet"), dict) else None,
    ):
        if candidate is not None and str(candidate).strip() != expected_workspace:
            raise FystackWebhookPayloadError("Webhook workspace does not match configured workspace.")

    if event.startswith("deposit."):
        provider_key = event_data.get("idempotency_key")
        if not isinstance(provider_key, str) or not provider_key.strip() or len(provider_key) > 256:
            raise FystackWebhookPayloadError("Deposit webhook idempotency_key is missing or invalid.")
        # Fystack sends lifecycle updates (pending, confirmed) with the same
        # provider deposit idempotency key. Inbox idempotency must therefore
        # include the event stage, while the financial ledger below keeps the
        # stable provider deposit key across those stages.
        idempotency_key = "deposit:" + provider_key.strip() + ":" + event
    else:
        idempotency_key = event + ":" + resource_id.strip()

    return event, resource_id.strip(), idempotency_key


def _deposit_ledger_event_key(payload: dict[str, Any]) -> str:
    """Stable provider deposit key shared by pending and confirmed lifecycle events."""
    data = payload.get("payload") if isinstance(payload, dict) else None
    provider_key = data.get("idempotency_key") if isinstance(data, dict) else None
    if not isinstance(provider_key, str) or not provider_key.strip() or len(provider_key) > 256:
        raise FystackWebhookPayloadError("Deposit webhook idempotency_key is missing or invalid.")
    return "deposit:" + provider_key.strip()


def sanitize_webhook_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Keep only reconciliation fields; never persist sender/recipient addresses."""
    source = payload.get("payload") if isinstance(payload, dict) else None
    if not isinstance(source, dict):
        raise FystackWebhookPayloadError("Webhook event payload is missing or invalid.")

    safe_fields = (
        "id", "idempotency_key", "wallet_id", "user_id", "workspace_id",
        "asset_id", "network_id", "amount", "direction", "status", "tx_hash",
        "block_number", "created_at", "updated_at", "type", "method",
        "tx_fee", "price_native_token", "price_token",
    )
    safe_data = {}
    for key in safe_fields:
        value = source.get(key)
        if isinstance(value, (str, int, float)) and not isinstance(value, bool):
            safe_data[key] = value

    for key in ("wallet", "asset", "network"):
        nested = source.get(key)
        if not isinstance(nested, dict):
            continue
        nested_allow = {
            "wallet": ("id", "user_id", "workspace_id", "wallet_type", "wallet_purpose"),
            "asset": ("id", "symbol", "decimals", "network_id", "is_native"),
            "network": ("id", "name", "internal_code", "chain_id", "native_currency"),
        }[key]
        clean = {}
        for nested_key in nested_allow:
            value = nested.get(nested_key)
            if isinstance(value, (str, int, float, bool)) or value is None:
                clean[nested_key] = value
        safe_data[key] = clean

    output = {}
    for key in ("webhook_id", "resource_id", "event"):
        value = payload.get(key)
        if isinstance(value, str):
            output[key] = value
    output["payload"] = safe_data
    return output


def store_verified_webhook(db, workspace_id: str, payload: dict[str, Any], event_header: str):
    """Persist an already signature-verified event; never applies financial effects."""
    workspace = str(workspace_id or "").strip()
    if not workspace or len(workspace) > 256:
        raise FystackWebhookPayloadError("Fystack workspace is not configured.")
    event, resource_id, idempotency_key = _event_identity(payload, event_header, workspace)
    canonical = canonicalize_webhook_payload(payload)
    payload_hash = hashlib.sha256(canonical).hexdigest()
    # Hash the full signed event for duplicate/conflict detection, but persist
    # only minimal reconciliation fields; sender and recipient addresses are
    # intentionally excluded from long-term webhook storage.
    sanitized = sanitize_webhook_payload(payload)
    payload_json = canonicalize_webhook_payload(sanitized).decode("utf-8")
    now = datetime.now(timezone.utc).isoformat()

    try:
        cursor = db.execute(
            """INSERT INTO fystack_webhook_inbox
               (id, workspace_id, event_name, idempotency_key, provider_resource_id,
                payload_sha256, payload_json, signature_verified, processing_status, received_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, 1, 'received', ?)
               ON CONFLICT (workspace_id, idempotency_key) DO NOTHING""",
            (
                "fwh-" + secrets.token_hex(12), workspace, event, idempotency_key,
                resource_id, payload_hash, payload_json, now,
            ),
        )
        if cursor.rowcount == 1:
            db.commit()
            return {"duplicate": False, "event": event, "idempotency_key": idempotency_key}

        existing = db.execute(
            """SELECT payload_sha256 FROM fystack_webhook_inbox
               WHERE workspace_id=? AND idempotency_key=?""",
            (workspace, idempotency_key),
        ).fetchone()
        if not existing:
            raise RuntimeError("Fystack webhook idempotency record could not be reconciled.")
        if not secrets.compare_digest(str(existing["payload_sha256"]), payload_hash):
            raise FystackWebhookIdempotencyConflict(
                "Fystack reused an idempotency key with different event content."
            )
        db.commit()
        return {"duplicate": True, "event": event, "idempotency_key": idempotency_key}
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        raise


def btc_amount_to_satoshis(amount: Any) -> int:
    """Convert a Fystack BTC whole-unit decimal string to exact integer sats."""
    try:
        value = Decimal(str(amount))
    except Exception as exc:
        raise FystackWebhookPayloadError("BTC deposit amount is not a valid decimal.") from exc
    if not value.is_finite() or value <= 0 or value > Decimal("21000000"):
        raise FystackWebhookPayloadError("BTC deposit amount is outside the allowed range.")
    satoshis = value * Decimal(100_000_000)
    if satoshis != satoshis.to_integral_value():
        raise FystackWebhookPayloadError("BTC deposit amount has more than eight decimal places.")
    return int(satoshis)


def _mark_inbox_ignored(db, workspace: str, idempotency_key: str, reason: str):
    db.execute(
        """UPDATE fystack_webhook_inbox
           SET processing_status='ignored', processed_at=?, settlement_note=?
           WHERE workspace_id=? AND idempotency_key=?""",
        (
            datetime.now(timezone.utc).isoformat(),
            str(reason or "Deposit did not meet settlement requirements.")[:240],
            workspace,
            idempotency_key,
        ),
    )
    db.commit()
    return {"settled": False, "duplicate": False, "reason": str(reason)[:240]}


def settle_confirmed_btc_deposit(db, workspace_id: str, payload: dict[str, Any]):
    """Post one signed, confirmed and exactly matched BTC deposit in satoshis.

    Requires a verified owner-attested wallet binding and an active address
    that matches the signed Fystack webhook wallet, destination, BTC asset and
    BTC mainnet network. All uniqueness and ledger effects commit atomically.
    """
    workspace = str(workspace_id or "").strip()
    event = payload.get("event") if isinstance(payload, dict) else None
    if event != "deposit.confirmed":
        return {"settled": False, "duplicate": False, "reason": "Only deposit.confirmed events can settle."}
    event_name, resource_id, idempotency_key = _event_identity(payload, "deposit.confirmed", workspace)
    ledger_event_key = _deposit_ledger_event_key(payload)
    data = payload.get("payload") or {}

    if str(data.get("status", "")).lower() != "confirmed":
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Provider transaction status is not confirmed.")
    if str(data.get("direction", "")).lower() != "in":
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Provider transaction is not an incoming deposit.")

    wallet = data.get("wallet") if isinstance(data.get("wallet"), dict) else {}
    wallet_id = str(data.get("wallet_id") or wallet.get("id") or "").strip()
    provider_user_id = str(data.get("user_id") or wallet.get("user_id") or "").strip()
    asset_id = str(data.get("asset_id") or "").strip()
    network_id = str(data.get("network_id") or "").strip()
    to_address = str(data.get("to_address") or "").strip()
    tx_hash = str(data.get("tx_hash") or "").strip().lower()
    provider_tx_id = str(data.get("id") or resource_id).strip()
    block_height = data.get("block_number")

    uuid_pattern = re.compile(
        r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    )
    if not wallet_id or not uuid_pattern.fullmatch(wallet_id):
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Webhook wallet ID is missing or invalid.")
    if not uuid_pattern.fullmatch(asset_id) or not uuid_pattern.fullmatch(network_id):
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Webhook BTC asset or network ID is missing or invalid.")
    if not re.fullmatch(r"[0-9a-f]{64}", tx_hash):
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Webhook Bitcoin transaction hash is invalid.")
    if not provider_tx_id or provider_tx_id != resource_id:
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Provider transaction ID does not match webhook resource ID.")
    if not isinstance(block_height, int) or isinstance(block_height, bool) or block_height <= 0:
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Confirmed transaction block height is missing or invalid.")
    try:
        amount_sats = btc_amount_to_satoshis(data.get("amount"))
    except FystackWebhookPayloadError as exc:
        return _mark_inbox_ignored(db, workspace, idempotency_key, str(exc))

    asset = data.get("asset") if isinstance(data.get("asset"), dict) else {}
    if asset.get("symbol") is not None and str(asset.get("symbol")).upper() != "BTC":
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Provider asset symbol is not BTC.")
    if asset.get("decimals") is not None and asset.get("decimals") != 8:
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Provider BTC asset decimals are not eight.")
    network = data.get("network") if isinstance(data.get("network"), dict) else {}
    if network.get("internal_code") is not None and str(network.get("internal_code")).upper() != "BTC_MAINNET":
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Provider network is not Bitcoin Mainnet.")

    rows = db.execute(
        """SELECT b.id AS binding_id, b.user_id, b.provider_user_id,
                  a.address, a.provider_asset_id, a.provider_network_id, a.network_code
           FROM fystack_wallet_bindings b
           JOIN bitcoin_deposit_addresses a ON a.wallet_binding_id=b.id AND a.user_id=b.user_id
           WHERE b.workspace_id=? AND b.provider_wallet_id=?
             AND b.ownership_status='verified' AND a.status='active'""",
        (workspace, wallet_id),
    ).fetchall()

    matched = []
    for row in rows:
        saved_address = str(row["address"] or "").strip()
        if saved_address.lower().startswith("bc1") and to_address.lower().startswith("bc1"):
            address_matches = saved_address.lower() == to_address.lower()
        else:
            address_matches = saved_address == to_address
        if (
            address_matches
            and str(row["provider_asset_id"]) == asset_id
            and str(row["provider_network_id"]) == network_id
            and str(row["network_code"]).upper() == "BTC_MAINNET"
        ):
            matched.append(row)
    if len(matched) != 1:
        return _mark_inbox_ignored(db, workspace, idempotency_key, "No unique verified customer BTC Mainnet address matches this provider deposit.")

    binding = matched[0]
    bound_provider_user = str(binding["provider_user_id"] or "").strip()
    if bound_provider_user and (not provider_user_id or bound_provider_user != provider_user_id):
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Fystack provider user ID does not match the verified wallet binding.")

    # Once the signed provider webhook confirms the owner-bound wallet/address,
    # retain its provider-side principal ID for future consistency checks.
    if provider_user_id and not bound_provider_user:
        db.execute(
            """UPDATE fystack_wallet_bindings SET provider_user_id=?, updated_at=?
               WHERE id=? AND (provider_user_id IS NULL OR provider_user_id='')""",
            (provider_user_id, datetime.now(timezone.utc).isoformat(), binding["binding_id"]),
        )

    now = datetime.now(timezone.utc).isoformat()
    ledger_id = "btc-led-" + secrets.token_hex(12)
    cursor = db.execute(
        """INSERT INTO bitcoin_ledger_entries
           (id, user_id, wallet_binding_id, provider_workspace_id,
            provider_transaction_id, provider_event_key, provider_asset_id,
            provider_network_id, network_code, tx_hash, amount_sats,
            entry_type, block_height, created_at, created_by)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'BTC_MAINNET', ?, ?, 'credit', ?, ?, 'fystack_webhook')
           ON CONFLICT DO NOTHING""",
        (
            ledger_id, binding["user_id"], binding["binding_id"], workspace,
            provider_tx_id, ledger_event_key, asset_id, network_id, tx_hash,
            amount_sats, block_height, now,
        ),
    )
    if cursor.rowcount == 0:
        existing = db.execute(
            """SELECT user_id, wallet_binding_id, provider_transaction_id,
                      provider_event_key, amount_sats, tx_hash
               FROM bitcoin_ledger_entries
               WHERE provider_workspace_id=? AND
                 (provider_transaction_id=? OR provider_event_key=? OR
                  (network_code='BTC_MAINNET' AND wallet_binding_id=? AND tx_hash=? AND entry_type='credit'))
               LIMIT 1""",
            (workspace, provider_tx_id, idempotency_key, binding["binding_id"], tx_hash),
        ).fetchone()
        if not existing:
            raise FystackWebhookIdempotencyConflict("BTC ledger uniqueness conflict could not be reconciled.")
        same = (
            str(existing["user_id"]) == str(binding["user_id"])
            and str(existing["wallet_binding_id"]) == str(binding["binding_id"])
            and str(existing["provider_transaction_id"]) == provider_tx_id
            and str(existing["provider_event_key"]) == ledger_event_key
            and int(existing["amount_sats"]) == amount_sats
            and str(existing["tx_hash"]).lower() == tx_hash
        )
        if not same:
            raise FystackWebhookIdempotencyConflict("Provider reused a transaction or event key with different BTC ledger details.")

    db.execute(
        """UPDATE fystack_webhook_inbox
           SET processing_status='processed', processed_at=?, settlement_note='BTC deposit credited to satoshi ledger'
           WHERE workspace_id=? AND idempotency_key=?""",
        (now, workspace, idempotency_key),
    )
    db.commit()
    return {
        "settled": True,
        "duplicate": cursor.rowcount == 0,
        "provider_transaction_id": provider_tx_id,
        "amount_sats": amount_sats,
        "ledger_entry_id": ledger_id if cursor.rowcount == 1 else None,
    }


def settle_confirmed_multichain_deposit(db, workspace_id: str, payload: dict[str, Any]):
    """Settle one provider-confirmed non-BTC deposit against its exact Hyper address.

    BTC deliberately remains on the existing satoshi ledger. This path handles
    EVM, Tron and Solana assets using integer base units and provider/asset/
    network/address matching inside one PostgreSQL transaction.
    """
    workspace = str(workspace_id or "").strip()
    if not isinstance(payload, dict) or payload.get("event") != "deposit.confirmed":
        return {"settled": False, "duplicate": False, "reason": "Only deposit.confirmed events can settle."}
    _, resource_id, idempotency_key = _event_identity(payload, "deposit.confirmed", workspace)
    ledger_event_key = _deposit_ledger_event_key(payload)
    data = payload.get("payload") or {}
    if str(data.get("status", "")).lower() != "confirmed":
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Provider transaction status is not confirmed.")
    if str(data.get("direction", "")).lower() != "in":
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Provider transaction is not an incoming deposit.")

    wallet = data.get("wallet") if isinstance(data.get("wallet"), dict) else {}
    asset = data.get("asset") if isinstance(data.get("asset"), dict) else {}
    network = data.get("network") if isinstance(data.get("network"), dict) else {}
    wallet_id = str(data.get("wallet_id") or wallet.get("id") or "").strip()
    provider_user_id = str(data.get("user_id") or wallet.get("user_id") or "").strip()
    asset_id = str(data.get("asset_id") or asset.get("id") or "").strip()
    network_id = str(data.get("network_id") or asset.get("network_id") or network.get("id") or "").strip()
    to_address = str(data.get("to_address") or data.get("recipient_address") or "").strip()
    tx_hash_raw = str(data.get("tx_hash") or "").strip()
    provider_tx_id = str(data.get("id") or resource_id).strip()
    block_height = data.get("block_number")

    uuid_pattern = re.compile(
        r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    )
    if not wallet_id or not uuid_pattern.fullmatch(wallet_id):
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Webhook wallet ID is missing or invalid.")
    if not uuid_pattern.fullmatch(asset_id) or not uuid_pattern.fullmatch(network_id):
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Webhook asset or network ID is missing or invalid.")
    if not to_address or len(to_address) > 256:
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Webhook destination address is missing or invalid.")
    if not tx_hash_raw or len(tx_hash_raw) > 256:
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Webhook transaction hash is missing or invalid.")
    if not provider_tx_id or provider_tx_id != resource_id:
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Provider transaction ID does not match webhook resource ID.")
    if block_height is not None and (
        not isinstance(block_height, int) or isinstance(block_height, bool) or block_height <= 0
    ):
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Provider confirmation height is invalid.")

    asset_symbol = str(asset.get("symbol") or "").strip().upper()
    if not asset_symbol:
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Provider asset symbol is missing.")
    try:
        provider_decimals = int(asset.get("decimals")) if asset.get("decimals") is not None else None
    except (TypeError, ValueError):
        provider_decimals = None
    if provider_decimals is not None and not (0 <= provider_decimals <= 36):
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Provider asset precision is invalid.")

    rows = db.execute(
        """SELECT a.id AS address_id, a.wallet_binding_id, a.user_id,
                  a.network_code, a.provider_network_id, a.provider_asset_id,
                  a.asset_symbol, a.asset_decimals, a.address_type, a.address,
                  b.provider_user_id
           FROM fystack_deposit_addresses a
           JOIN fystack_wallet_bindings b
             ON b.id=a.wallet_binding_id AND b.user_id=a.user_id
           WHERE a.workspace_id=? AND b.workspace_id=? AND b.provider_wallet_id=?
             AND b.ownership_status='verified' AND a.status='active'
             AND a.provider_asset_id=? AND a.provider_network_id=?""",
        (workspace, workspace, wallet_id, asset_id, network_id),
    ).fetchall()

    matched = []
    for row in rows:
        saved_address = str(row["address"] or "").strip()
        address_type = str(row["address_type"] or "").lower()
        address_matches = (
            saved_address.lower() == to_address.lower()
            if address_type == "evm"
            else saved_address == to_address
        )
        if (
            address_matches
            and str(row["asset_symbol"]).upper() == asset_symbol
            and (provider_decimals is None or int(row["asset_decimals"]) == provider_decimals)
        ):
            matched.append(row)
    if len(matched) != 1:
        return _mark_inbox_ignored(
            db, workspace, idempotency_key,
            "No unique verified customer address matches this confirmed asset and network deposit.",
        )

    binding = matched[0]
    bound_provider_user = str(binding["provider_user_id"] or "").strip()
    if bound_provider_user and (not provider_user_id or bound_provider_user != provider_user_id):
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Fystack provider user ID does not match the verified wallet binding.")

    decimals = int(binding["asset_decimals"])
    try:
        amount = Decimal(str(data.get("amount")))
        if not amount.is_finite() or amount <= 0:
            raise ValueError("amount")
        base_units = amount * (Decimal(10) ** decimals)
        if base_units != base_units.to_integral_value():
            raise ValueError("precision")
        amount_base_units = int(base_units)
        if amount_base_units <= 0 or len(str(amount_base_units)) > 78:
            raise ValueError("range")
    except Exception:
        return _mark_inbox_ignored(db, workspace, idempotency_key, "Deposit amount is invalid or exceeds the asset's decimal precision.")

    if provider_user_id and not bound_provider_user:
        db.execute(
            """UPDATE fystack_wallet_bindings SET provider_user_id=?, updated_at=?
               WHERE id=? AND (provider_user_id IS NULL OR provider_user_id='')""",
            (provider_user_id, datetime.now(timezone.utc).isoformat(), binding["wallet_binding_id"]),
        )

    tx_hash = tx_hash_raw.lower() if str(binding["address_type"]).lower() == "evm" else tx_hash_raw
    now = datetime.now(timezone.utc).isoformat()
    ledger_id = "crypto-led-" + secrets.token_hex(12)
    cursor = db.execute(
        """INSERT INTO crypto_ledger_entries
           (id,user_id,wallet_binding_id,provider_workspace_id,provider_transaction_id,
            provider_event_key,provider_asset_id,provider_network_id,network_code,
            asset_symbol,asset_decimals,tx_hash,amount_base_units,entry_type,
            block_height,created_at,created_by)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,'credit',?,?, 'fystack_webhook')
           ON CONFLICT DO NOTHING""",
        (
            ledger_id, binding["user_id"], binding["wallet_binding_id"], workspace,
            provider_tx_id, ledger_event_key, asset_id, network_id, binding["network_code"],
            asset_symbol, decimals, tx_hash, amount_base_units, block_height, now,
        ),
    )
    if cursor.rowcount == 0:
        existing = db.execute(
            """SELECT user_id,wallet_binding_id,provider_transaction_id,provider_event_key,
                      provider_asset_id,provider_network_id,amount_base_units,tx_hash
               FROM crypto_ledger_entries
               WHERE provider_workspace_id=? AND
                 (provider_transaction_id=? OR provider_event_key=? OR
                  (network_code=? AND wallet_binding_id=? AND provider_asset_id=? AND tx_hash=? AND entry_type='credit'))
               LIMIT 1""",
            (
                workspace, provider_tx_id, idempotency_key, binding["network_code"],
                binding["wallet_binding_id"], asset_id, tx_hash,
            ),
        ).fetchone()
        if not existing:
            raise FystackWebhookIdempotencyConflict("Multi-chain ledger uniqueness conflict could not be reconciled.")
        same = (
            str(existing["user_id"]) == str(binding["user_id"])
            and str(existing["wallet_binding_id"]) == str(binding["wallet_binding_id"])
            and str(existing["provider_transaction_id"]) == provider_tx_id
            and str(existing["provider_event_key"]) == ledger_event_key
            and str(existing["provider_asset_id"]) == asset_id
            and str(existing["provider_network_id"]) == network_id
            and int(existing["amount_base_units"]) == amount_base_units
            and str(existing["tx_hash"]) == tx_hash
        )
        if not same:
            raise FystackWebhookIdempotencyConflict("Fystack reused a transaction key with different multi-chain ledger details.")

    db.execute(
        """UPDATE fystack_webhook_inbox
           SET processing_status='processed', processed_at=?,
               matched_wallet_binding_id=?, matched_user_id=?,
               settlement_note=? WHERE workspace_id=? AND idempotency_key=?""",
        (
            now, binding["wallet_binding_id"], binding["user_id"],
            asset_symbol + " deposit credited to exact-precision asset ledger",
            workspace, idempotency_key,
        ),
    )
    db.commit()
    return {
        "settled": True,
        "duplicate": cursor.rowcount == 0,
        "provider_transaction_id": provider_tx_id,
        "asset": asset_symbol,
        "network": str(binding["network_code"]),
        "amount_base_units": str(amount_base_units),
        "asset_decimals": decimals,
        "ledger_entry_id": ledger_id if cursor.rowcount == 1 else None,
    }
