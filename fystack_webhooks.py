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
        idempotency_key = "deposit:" + provider_key.strip()
    else:
        idempotency_key = event + ":" + resource_id.strip()

    return event, resource_id.strip(), idempotency_key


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
