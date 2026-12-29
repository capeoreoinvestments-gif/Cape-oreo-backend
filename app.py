"""
Cape Oreo Investing - Canonical backend v12.1 (Render)
PostgreSQL backend via psycopg 3. Run: python app.py (PORT env, default 10000)
Deploy on Render as a Python Web Service, Start Command: python backend/app.py

FIXES vs old file:
- ONE canonical backend. Frontend "actions" calls translate to /api/collection/* here.
- No hardcoded owner passcode. Owner auth requires OWNER_HASH or OWNER_PASSCODE env. No default.
- Passwords: PBKDF2-HMAC-SHA256 with per-user salt, never unsalted SHA-256, never in localStorage.
- Ledger is truth: balances are COMPUTED from ledger_entries. Direct balance writes are rejected.
- No settings-without-ownerHash bypass. /api/settings and /api/wallets require owner.
- Rate limiting on login/register. CORS allowlist. No secrets in frontend.
- Deposits: require a transaction hash; pending only until an owner manually checks exact asset, amount, network and receiving wallet in an explorer.
- Withdrawals: pending requests reserve available funds; an owner manually verifies amount, destination, network and explorer record before marking Paid and writing the ledger.
- Email: SMTP if configured, otherwise reported as not sent; verification and password-reset tokens are never written to disk.
- Market: server proxy with 60s cache. No public CORS proxy. No client-side API keys.
- Payouts: total/count computed from payout records with hashes, never typed separately.

Env vars (set on Render, never in frontend):
  OWNER_HASH            sha256 hex of owner passcode (preferred) OR
  OWNER_PASSCODE        plain passcode, hashed in memory on boot (set one, not both in code)
  OWNER_MFA_ENCRYPTION_KEY  URL-safe base64 32-byte key for encrypted authenticator secret storage; do not rotate without MFA migration
  JWT_SECRET            long random string for auth tokens (required in production)
  CORS_ORIGINS          comma list, default https://1investor.capeoreoinvestments.workers.dev
  DATABASE_URL          Supabase PostgreSQL connection string (session pooler, port 5432)
  SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, SMTP_FROM, SUPPORT_EMAIL
  TRONSCAN_API_KEY      optional
  REQUIRE_OWNER_APPROVAL / AUTO_APPROVE are legacy flags; new accounts are active but must verify email
  Owner controls access by temporarily deactivating or permanently deleting accounts
  ENABLE_DEPOSITS       "true" only after the receiving/settlement workflow is approved
  ENABLE_WITHDRAWALS    "true" only after a compliant payout workflow is configured
  FRONTEND_URL          default https://1investor.capeoreoinvestments.workers.dev
"""
import os, json, hashlib, hmac, secrets, time, re, smtplib, base64, ipaddress, urllib.request, urllib.parse, urllib.error, math, uuid, struct
import psycopg
from argon2 import PasswordHasher
from fystack_client import FystackAPIError, FystackClient, FystackConfigurationError
from fystack_webhooks import (
    FystackWebhookIdempotencyConflict, FystackWebhookPayloadError,
    btc_amount_to_satoshis, settle_confirmed_btc_deposit,
    settle_confirmed_multichain_deposit, store_verified_webhook, verify_fystack_webhook,
)
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from email.message import EmailMessage
from nacl.secret import SecretBox
from nacl.exceptions import CryptoError
import html
from datetime import datetime, timezone, timedelta
from decimal import Decimal, InvalidOperation

PORT = int(os.environ.get("PORT", "10000"))
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL is required; configure the Supabase PostgreSQL session-pooler URL in Render.")

JWT_SECRET = os.environ.get("JWT_SECRET", "")
CORS_ORIGINS = [o.strip() for o in os.environ.get("CORS_ORIGINS", "https://1investor.capeoreoinvestments.workers.dev").split(",") if o.strip()]
FRONTEND_URL = os.environ.get("FRONTEND_URL", "https://1investor.capeoreoinvestments.workers.dev")
SUPPORT_EMAIL = os.environ.get("SUPPORT_EMAIL", "capeoreoinvestments@gmail.com")
REQUIRE_OWNER_APPROVAL = os.environ.get("REQUIRE_OWNER_APPROVAL", "false").lower() == "true"
AUTO_APPROVE = os.environ.get("AUTO_APPROVE", "false").lower() == "true"
# Money movement is disabled by default until a compliant, supported payment/custody flow is configured.
ENABLE_DEPOSITS = os.environ.get("ENABLE_DEPOSITS", "false").lower() == "true"
ENABLE_WITHDRAWALS = os.environ.get("ENABLE_WITHDRAWALS", "false").lower() == "true"
ENABLE_FYSTACK_BTC_DEPOSITS = os.environ.get("ENABLE_FYSTACK_BTC_DEPOSITS", "false").lower() == "true"
ENABLE_FYSTACK_BTC_SETTLEMENT = os.environ.get("ENABLE_FYSTACK_BTC_SETTLEMENT", "false").lower() == "true"
ENABLE_FYSTACK_BTC_WITHDRAWALS = os.environ.get("ENABLE_FYSTACK_BTC_WITHDRAWALS", "false").lower() == "true"
ENABLE_FYSTACK_CRYPTO_WITHDRAWALS = os.environ.get("ENABLE_FYSTACK_CRYPTO_WITHDRAWALS", "false").lower() == "true"

# --- Owner hash: NO DEFAULT. DB owner_settings wins over env, so Change Passcode works. ---
def owner_hash():
    try:
        db = get_db()
        row = db.execute("SELECT value FROM owner_settings WHERE key=?", ("owner_hash",)).fetchone()
        db.close()
        if row and row["value"]:
            return str(row["value"]).lower()
    except Exception:
        pass
    h = os.environ.get("OWNER_HASH", "").strip()
    if h:
        return h.lower()
    p = os.environ.get("OWNER_PASSCODE", "")
    if p:
        return hashlib.sha256(p.encode()).hexdigest()
    return ""

def _get_signing_keys():
    keys = []
    try:
        db = get_db()
        # After rotation, only the active database key verifies tokens.
        # Older keys are intentionally excluded so rotation revokes old sessions.
        rows = db.execute("SELECT secret FROM signing_keys WHERE active=1 ORDER BY created_at DESC").fetchall()
        db.close()
        for r in rows:
            if r["secret"] and r["secret"] not in keys:
                keys.append(r["secret"])
    except Exception:
        pass
    # Use the environment key only before the first database-backed rotation.
    if not keys and JWT_SECRET:
        keys.append(JWT_SECRET)
    return keys

def _active_signing_key():
    try:
        db = get_db()
        row = db.execute("SELECT secret FROM signing_keys WHERE active=1 ORDER BY created_at DESC LIMIT 1").fetchone()
        db.close()
        if row and row["secret"]:
            return row["secret"]
    except Exception:
        pass
    return JWT_SECRET

def _upsert_collection_by_ref(coll, ref_keys, value):
    # Update the collection row whose value matches any of ref_keys (reference / tx_hash / txHash / id), else create.
    # Prevents duplicate activity/deposit rows when both canonical endpoint and collection mirror run.
    try:
        db = get_db()
        rows = db.execute("SELECT id, data FROM collections WHERE collection=?", (coll,)).fetchall()
        for r in rows:
            try:
                v = json.loads(r["data"])
            except Exception:
                continue
            val = v.get("value", v) if isinstance(v, dict) else {}
            if not isinstance(val, dict):
                continue
            for k in ref_keys:
                if k and (str(val.get("reference", "")) == str(k) or str(val.get("tx_hash", "")) == str(k) or str(val.get("txHash", "")) == str(k) or str(val.get("id", "")) == str(k)):
                    db.execute("UPDATE collections SET data=?, updated_at=? WHERE id=?", (json.dumps({"value": value, "savedAt": now_iso()}), now_iso(), r["id"]))
                    db.commit(); db.close()
                    return r["id"]
        db.close()
    except Exception:
        pass
    # create via direct insert (avoid recursion through _put_collection helper on self)
    nid = "col-" + secrets.token_hex(8)
    try:
        db = get_db()
        db.execute("INSERT INTO collections (id,collection,data,created_at) VALUES (?,?,?,?)", (nid, coll, json.dumps({"value": value, "savedAt": now_iso()}), now_iso()))
        db.commit(); db.close()
    except Exception:
        pass
    return nid

def _set_collection_status(coll, ref_keys, status_updates):
    # Patch status fields on every collection row matching ref_keys.
    try:
        db = get_db()
        rows = db.execute("SELECT id, data FROM collections WHERE collection=?", (coll,)).fetchall()
        for r in rows:
            try:
                v = json.loads(r["data"])
            except Exception:
                continue
            val = v.get("value", v) if isinstance(v, dict) else {}
            if not isinstance(val, dict):
                continue
            matched = False
            for k in ref_keys:
                if k and (str(val.get("reference", "")) == str(k) or str(val.get("tx_hash", "")) == str(k) or str(val.get("txHash", "")) == str(k) or str(val.get("id", "")) == str(k) or str(val.get("reference", "")) == str(k)):
                    matched = True
            if matched:
                new_val = dict(val)
                new_val.update(status_updates)
                db.execute("UPDATE collections SET data=?, updated_at=? WHERE id=?", (json.dumps({"value": new_val, "savedAt": now_iso()}), now_iso(), r["id"]))
        db.commit(); db.close()
    except Exception:
        pass

MARKET_CACHE = {}  # key -> (expires_at, json)
RATE_CLEANUP_LAST = 0  # bounded periodic cleanup of persistent PostgreSQL buckets

def is_bitcoin_mainnet_address(address):
    """Validate Base58Check or Bech32/Bech32m Bitcoin Mainnet addresses."""
    value = str(address or "").strip()
    if not value or len(value) > 90:
        return False

    # Base58Check: mainnet P2PKH (0x00) or P2SH (0x05), 20-byte hash.
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    if value[0:1] in ("1", "3") and 26 <= len(value) <= 35:
        number = 0
        try:
            for char in value:
                number = number * 58 + alphabet.index(char)
        except ValueError:
            number = -1
        if number >= 0:
            decoded = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
            leading_zeroes = len(value) - len(value.lstrip("1"))
            decoded = (b"\x00" * leading_zeroes) + decoded
            if len(decoded) == 25 and decoded[0] in (0x00, 0x05):
                checksum = hashlib.sha256(hashlib.sha256(decoded[:-4]).digest()).digest()[:4]
                if hmac.compare_digest(checksum, decoded[-4:]):
                    return True

    # Bech32/Bech32m witness address, HRP must be exactly "bc".
    if value.lower().startswith("bc1"):
        if value != value.lower() and value != value.upper():
            return False
        text = value.lower()
        separator = text.rfind("1")
        if separator < 1 or separator + 7 > len(text) or len(text) > 90:
            return False
        hrp = text[:separator]
        alphabet_bech = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
        try:
            data = [alphabet_bech.index(char) for char in text[separator + 1:]]
        except ValueError:
            return False
        if hrp != "bc" or len(data) < 7:
            return False

        def polymod(values):
            generators = (
                0x3b6a57b2,
                0x26508e6d,
                0x1ea119fa,
                0x3d4233dd,
                0x2a1462b3,
            )
            chk = 1
            for item in values:
                top = chk >> 25
                chk = ((chk & 0x1ffffff) << 5) ^ item
                for index, generator in enumerate(generators):
                    if (top >> index) & 1:
                        chk ^= generator
            return chk

        expanded = [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp]
        check = polymod(expanded + data)
        payload = data[:-6]
        if not payload or payload[0] > 16:
            return False
        witness_version = payload[0]
        if witness_version == 0 and check != 1:
            return False
        if witness_version > 0 and check != 0x2bc830a3:
            return False

        bits = 0
        accumulator = 0
        decoded_program = []
        for item in payload[1:]:
            accumulator = (accumulator << 5) | item
            bits += 5
            while bits >= 8:
                bits -= 8
                decoded_program.append((accumulator >> bits) & 0xff)
        if bits >= 5 or ((accumulator << (8 - bits)) & 0xff):
            return False
        if not (2 <= len(decoded_program) <= 40):
            return False
        if witness_version == 0 and len(decoded_program) not in (20, 32):
            return False
        if witness_version == 1 and len(decoded_program) != 32:
            return False
        return True

    return False




def is_crypto_mainnet_address(address, address_type):
    """Validate a mainnet destination against the Fystack address family."""
    value = str(address or "").strip()
    kind = str(address_type or "").strip().lower()
    if not value or len(value) > 256:
        return False
    if kind == "btc":
        return is_bitcoin_mainnet_address(value)
    if kind == "evm":
        return bool(re.fullmatch(r"0x[a-fA-F0-9]{40}", value))
    if kind == "tron":
        return bool(re.fullmatch(r"T[1-9A-HJ-NP-Za-km-z]{33}", value))
    if kind == "sol":
        return bool(re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,44}", value))
    return False


def crypto_amount_to_base_units(value, decimals):
    """Convert a decimal amount to exact integer base units without float rounding."""
    try:
        places = int(decimals)
        amount = Decimal(str(value).strip())
    except (InvalidOperation, TypeError, ValueError, AttributeError):
        raise ValueError("Enter a valid amount.") from None
    if places < 0 or places > 36 or not amount.is_finite() or amount <= 0:
        raise ValueError("Enter an amount greater than zero.")
    if len(str(value)) > 80 or max(0, -amount.normalize().as_tuple().exponent) > places:
        raise ValueError(f"This asset supports up to {places} decimal places.")
    scaled = amount * (Decimal(10) ** places)
    if scaled != scaled.to_integral_value():
        raise ValueError(f"This asset supports up to {places} decimal places.")
    return format(amount, "f"), int(scaled)


def btc_withdrawal_fingerprint(row):
    details = {
        "user_id": str(row["user_id"]),
        "wallet_binding_id": str(row["wallet_binding_id"]),
        "provider_wallet_id": str(row["provider_wallet_id"]),
        "provider_asset_id": str(row["provider_asset_id"]),
        "provider_network_id": str(row["provider_network_id"]),
        "amount_sats": int(row["amount_sats"]),
        "destination_address": str(row["destination_address"]),
        "network_code": str(row["network_code"]),
    }
    raw = json.dumps(details, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def fystack_withdrawal_local_status(status):
    return {
        "PENDING": "provider_pending_approval",
        "PENDING_APPROVAL": "provider_pending_approval",
        "QUEUED": "queued",
        "FUNDING_GAS": "funding_gas",
        "PROCESSING": "processing",
        "EXECUTED": "executed",
        "SUCCESS": "completed",
        "FAILED": "failed",
        "CANCELLED": "cancelled",
        "REJECTED": "rejected",
        "DENIED_BY_POLICY": "rejected",
    }.get(str(status or "").upper())

def now_iso():
    return datetime.now(timezone.utc).isoformat()


def contains_forbidden_editor_wallet_settings(value):
    """Block wallet-address material from entering editable website settings."""
    forbidden_keys = {
        "wallet", "wallets", "depositwallet", "depositwallets", "depositaddresses",
        "depositaddress", "cryptodepositaddresses", "cryptodepositaddress", "toaddress",
        "walletaddress", "walletaddresses", "receivingaddress", "receivingaddresses",
        "receivingwallet", "receivingwallets", "fystackwallet", "fystackwallets",
        "fystackaddresses", "fystackdepositaddresses", "qrcode", "addresspreview"
    }
    if isinstance(value, list):
        return any(contains_forbidden_editor_wallet_settings(item) for item in value)
    if not isinstance(value, dict):
        return False
    for key, child in value.items():
        normalized = re.sub(r"[^a-z0-9]", "", str(key).lower())
        if normalized in forbidden_keys:
            if normalized in {"wallets", "depositwallets"} and child == []:
                continue  # tolerate the empty legacy placeholders only
            return True
        if contains_forbidden_editor_wallet_settings(child):
            return True
    return False


def validate_editor_plans(plans):
    """Validate the complete plan-card copy before replacing stored rows."""
    if not isinstance(plans, list) or not plans:
        raise ValueError("At least one valid plan is required; existing plans were not changed.")
    normalized = []
    seen_names = set()
    default_features = {
        "starter": ["Market information", "Account tools", "Risk disclosures"],
        "growth": ["Market information", "Account-ledger view", "Risk disclosures"],
        "premium": ["Market information", "Account-ledger view", "Risk disclosures"],
        "elite": ["Market information", "Account-ledger view", "Risk disclosures"],
    }
    for index, plan in enumerate(plans, start=1):
        if not isinstance(plan, dict):
            raise ValueError(f"Plan {index} must be an object.")
        name = str(plan.get("name", "") or "").strip()
        if not name or len(name) > 80:
            raise ValueError(f"Plan {index} needs a name of 1–80 characters.")
        name_key = name.casefold()
        if name_key in seen_names:
            raise ValueError("Plan names must be unique.")
        seen_names.add(name_key)
        try:
            minimum = float(plan.get("min", plan.get("min_deposit", 0)) or 0)
        except (TypeError, ValueError):
            raise ValueError(f"Plan {index} has an invalid lower reference value.")
        if not math.isfinite(minimum) or minimum <= 0:
            raise ValueError(f"Plan {index} lower reference value must be a positive number.")
        maximum_raw = plan.get("max")
        maximum = None
        if maximum_raw not in (None, ""):
            try:
                maximum = float(maximum_raw)
            except (TypeError, ValueError):
                raise ValueError(f"Plan {index} has an invalid upper reference value.")
            if not math.isfinite(maximum) or maximum <= minimum:
                raise ValueError(f"Plan {index} upper reference value must be greater than its lower value.")

        description = str(plan.get("description", "") or "No fixed return promised.")
        if len(description) > 500:
            raise ValueError(f"Plan {index} description must be 500 characters or fewer.")
        features_raw = plan.get("features")
        if features_raw is None:
            features_raw = default_features.get(name_key, ["Market information", "Account-ledger view", "Risk disclosures"])
        if not isinstance(features_raw, list):
            raise ValueError(f"Plan {index} features must be a list of text lines.")
        features = [str(item).strip() for item in features_raw if str(item).strip()]
        if not 1 <= len(features) <= 5:
            raise ValueError(f"Plan {index} must have between 1 and 5 feature lines.")
        if any(len(feature) > 80 for feature in features):
            raise ValueError(f"Plan {index} feature lines must be 80 characters or fewer.")
        if "popular" in plan and not isinstance(plan.get("popular"), bool):
            raise ValueError(f"Plan {index} popular badge setting must be true or false.")
        popular = plan.get("popular", name_key == "premium")
        badge_text = str(plan.get("badgeText", "MOST POPULAR") or "MOST POPULAR").strip()
        button_text = str(plan.get("buttonText", "Choose {plan} tier →") or "Choose {plan} tier →").strip()
        if len(badge_text) > 32:
            raise ValueError(f"Plan {index} badge text must be 32 characters or fewer.")
        if not button_text or len(button_text) > 60:
            raise ValueError(f"Plan {index} button text must be 1–60 characters.")
        roi = str(plan.get("roi", plan.get("target_return", "")) or "No fixed return promised.").strip()
        if len(roi) > 120:
            raise ValueError(f"Plan {index} return/risk wording must be 120 characters or fewer.")
        duration = str(plan.get("duration", "") or "").strip()
        if len(duration) > 80:
            raise ValueError(f"Plan {index} duration must be 80 characters or fewer.")

        normalized.append({
            "name": name,
            "min": minimum,
            "max": maximum,
            "min_deposit": minimum,
            "target_return": roi,
            "roi": roi,
            "duration": duration,
            "description": description,
            "features": features,
            "popular": popular,
            "badgeText": badge_text,
            "buttonText": button_text,
        })
    return normalized

class HybridRow(dict):
    """Mapping row with both column-name and integer indexing."""
    def __init__(self, names, values):
        super().__init__(zip(names, values))
        self._values = tuple(values)
    def __getitem__(self, key):
        if isinstance(key, int): return self._values[key]
        return super().__getitem__(key)

def hybrid_row(cursor):
    # Multi-statement schema scripts can complete without a result set.
    # psycopg then exposes cursor.description as None; preserve normal row
    # mapping for SELECTs while allowing DDL statements to return no rows.
    description = cursor.description
    if description is None:
        return lambda values: values
    names = [column.name for column in description]
    return lambda values: HybridRow(names, values)

def _postgres_conninfo():
    # Accept libpq keyword strings copied from database dashboards that use
    # "database="; libpq/psycopg names this option "dbname=".
    if "://" not in DATABASE_URL:
        return re.sub(r"(?i)(?<!\\S)database=", "dbname=", DATABASE_URL)
    return DATABASE_URL

class PostgresConnection:
    """Small compatibility layer for existing handlers, backed only by PostgreSQL."""
    def __init__(self, connect_timeout=10, statement_timeout_ms=30000, lock_timeout_ms=5000):
        options = f"-c statement_timeout={int(statement_timeout_ms)} -c lock_timeout={int(lock_timeout_ms)}"
        self.conn = psycopg.connect(_postgres_conninfo(), row_factory=hybrid_row, connect_timeout=connect_timeout, sslmode=os.environ.get("DB_SSLMODE", "require"), options=options, application_name="cape-oreo-investing")
        self._last_changes = 0
    def execute(self, sql, params=()):
        statement = sql.strip()
        if statement.upper() == "BEGIN IMMEDIATE":
            # psycopg opens a transaction automatically on the next statement.
            # The following SELECT ... FOR UPDATE provides the required row lock.
            return self.conn.cursor()
        statement = statement.replace("?", "%s")
        cursor = self.conn.cursor()
        cursor.execute(statement, params or ())
        self._last_changes = max(cursor.rowcount, 0)
        return cursor
    def executescript(self, sql):
        # Execute schema statements individually. Supabase transaction poolers and
        # PostgreSQL simple-query multi-statement batches can behave unpredictably
        # during startup; one statement per round trip also makes failures precise.
        cursor = self.conn.cursor()
        for statement in sql.split(";"):
            statement = statement.strip()
            if statement:
                cursor.execute(statement, prepare=False)
        return cursor
    @property
    def total_changes(self): return self._last_changes
    def commit(self): self.conn.commit()
    def rollback(self): self.conn.rollback()
    def close(self): self.conn.close()

def get_db(connect_timeout=10, statement_timeout_ms=30000, lock_timeout_ms=5000):
    return PostgresConnection(
        connect_timeout=connect_timeout,
        statement_timeout_ms=statement_timeout_ms,
        lock_timeout_ms=lock_timeout_ms,
    )

def init_db():
    db = get_db()
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT, password_hash TEXT NOT NULL,
      plan TEXT DEFAULT 'Growth', referral_code TEXT, referred_by TEXT,
      status TEXT DEFAULT 'Success', email_verified INTEGER DEFAULT 0, session_version INTEGER NOT NULL DEFAULT 0,
      first_login_at TEXT,
      terms_accepted INTEGER DEFAULT 0, age_confirmed INTEGER DEFAULT 0, jurisdiction TEXT,
      created_at TEXT, updated_at TEXT
    );
    CREATE TABLE IF NOT EXISTS ledger_entries (
      id TEXT PRIMARY KEY, email TEXT NOT NULL, type TEXT NOT NULL, amount REAL NOT NULL,
      note TEXT, tx_hash TEXT, created_at TEXT, created_by TEXT
    );
    CREATE TABLE IF NOT EXISTS collections (
      id TEXT PRIMARY KEY, collection TEXT NOT NULL, data TEXT NOT NULL, created_at TEXT, updated_at TEXT
    );
    CREATE TABLE IF NOT EXISTS market_cache (
      key TEXT PRIMARY KEY, data TEXT NOT NULL, expires_at REAL, updated_at TEXT
    );
    CREATE TABLE IF NOT EXISTS withdrawals (
      id TEXT PRIMARY KEY, email TEXT NOT NULL, amount REAL NOT NULL, currency TEXT,
      wallet_address TEXT, network TEXT, status TEXT DEFAULT 'Pending', payout_hash TEXT,
      created_at TEXT, decided_at TEXT, decided_by TEXT, reason TEXT, verification_note TEXT, verified_by_owner INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS deposits (
      id TEXT PRIMARY KEY, email TEXT NOT NULL, amount REAL NOT NULL, currency TEXT,
      network TEXT, tx_hash TEXT, expected_wallet TEXT, status TEXT DEFAULT 'Pending',
      created_at TEXT, credited_at TEXT, verification_note TEXT, verified_by_owner INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS contact_tickets (
      id TEXT PRIMARY KEY, name TEXT, email TEXT, message TEXT, created_at TEXT, status TEXT DEFAULT 'Open'
    );
    CREATE TABLE IF NOT EXISTS password_resets (email TEXT, token TEXT PRIMARY KEY, expires_at REAL, created_at TEXT);
    CREATE TABLE IF NOT EXISTS owner_settings (key TEXT PRIMARY KEY, value TEXT, updated_at TEXT);
    CREATE TABLE IF NOT EXISTS email_verifications (email TEXT, token TEXT PRIMARY KEY, expires_at REAL, created_at TEXT);
    CREATE INDEX IF NOT EXISTS idx_ledger_email ON ledger_entries(email);
    CREATE INDEX IF NOT EXISTS idx_coll ON collections(collection);
    CREATE INDEX IF NOT EXISTS idx_withdraw_email ON withdrawals(email);
    CREATE TABLE IF NOT EXISTS kyc_submissions (
      id TEXT PRIMARY KEY, email TEXT NOT NULL, full_name TEXT, id_type TEXT,
      id_number TEXT, dob TEXT, country TEXT, status TEXT DEFAULT 'Pending',
      created_at TEXT, decided_at TEXT, decided_by TEXT, reason TEXT
    );
    CREATE TABLE IF NOT EXISTS referral_earnings (
      id TEXT PRIMARY KEY, referrer_email TEXT NOT NULL, referred_email TEXT,
      amount REAL NOT NULL, source TEXT, created_at TEXT
    );
    CREATE TABLE IF NOT EXISTS plans (
      id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, min_deposit REAL,
      target_return TEXT, duration TEXT, active INTEGER DEFAULT 1, updated_at TEXT
    );
    CREATE TABLE IF NOT EXISTS editor_versions (
      id TEXT PRIMARY KEY, version INTEGER, snapshot TEXT, note TEXT,
      created_at TEXT, created_by TEXT
    );
    CREATE TABLE IF NOT EXISTS legal_versions (
      type TEXT PRIMARY KEY, version TEXT, title TEXT, content TEXT,
      effective_date TEXT, created_at TEXT
    );
    CREATE TABLE IF NOT EXISTS audit_log (
      id TEXT PRIMARY KEY, actor TEXT, action TEXT, target TEXT,
      detail TEXT, ip TEXT, created_at TEXT
    );
    CREATE TABLE IF NOT EXISTS analytics_events (
      id TEXT PRIMARY KEY, event TEXT, page TEXT, anon_id TEXT, created_at TEXT
    );
    CREATE TABLE IF NOT EXISTS uptime_checks (
      id TEXT PRIMARY KEY, status TEXT, latency_ms REAL, created_at TEXT
    );
    CREATE TABLE IF NOT EXISTS captcha_challenges (
      id TEXT PRIMARY KEY, answer TEXT, expires_at REAL, created_at TEXT
    );
    CREATE TABLE IF NOT EXISTS support_replies (
      id TEXT PRIMARY KEY, ticket_id TEXT, author TEXT, message TEXT, created_at TEXT
    );
    CREATE TABLE IF NOT EXISTS failed_logins (
      id TEXT PRIMARY KEY, email TEXT, ip TEXT, created_at TEXT
    );
    CREATE TABLE IF NOT EXISTS signing_keys (
      id TEXT PRIMARY KEY, secret TEXT, active INTEGER DEFAULT 1, created_at TEXT
    );
    CREATE TABLE IF NOT EXISTS rate_limit_buckets (
      key_hash TEXT PRIMARY KEY, scope TEXT NOT NULL, window_start DOUBLE PRECISION NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_rate_limit_window ON rate_limit_buckets(window_start);
    CREATE INDEX IF NOT EXISTS idx_kyc_email ON kyc_submissions(email);
    CREATE INDEX IF NOT EXISTS idx_kyc_status ON kyc_submissions(status);
    CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);
    CREATE INDEX IF NOT EXISTS idx_analytics_event ON analytics_events(event);
    CREATE INDEX IF NOT EXISTS idx_failed_email ON failed_logins(email);
    """)
    # Safe additive migrations for existing persistent Render databases.
    for _table, _column, _definition in (
        ("deposits", "expected_wallet", "TEXT"),
        ("deposits", "verification_note", "TEXT"),
        ("deposits", "verified_by_owner", "INTEGER DEFAULT 0"),
        ("withdrawals", "network", "TEXT"),
        ("withdrawals", "verification_note", "TEXT"),
        ("withdrawals", "verified_by_owner", "INTEGER DEFAULT 0"),
        ("users", "session_version", "INTEGER NOT NULL DEFAULT 0"),
        ("users", "first_login_at", "TEXT"),
    ):
        _existing_cols = {r["column_name"] for r in db.execute("SELECT column_name FROM information_schema.columns WHERE table_schema='public' AND table_name=?", (_table,)).fetchall()}
        if _column not in _existing_cols:
            db.execute(f"ALTER TABLE {_table} ADD COLUMN {_column} {_definition}")
            if _table == "users" and _column == "first_login_at":
                # Existing accounts were already handled by the registration-era
                # welcome flow. Mark them as legacy so they do not receive a
                # duplicate welcome email on their next login after this release.
                db.execute("UPDATE users SET first_login_at=COALESCE(created_at,?) WHERE first_login_at IS NULL", (now_iso(),))
    db.commit()
    # Apply the additive Fystack Bitcoin foundation migration at startup.
    # All objects are IF NOT EXISTS / ADD COLUMN IF NOT EXISTS and the
    # transaction is explicit; feature switches remain independently OFF.
    _fystack_migration_dir = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "supabase", "migrations"
    )
    for _migration_name in (
        "202612240001_fystack_bitcoin_wallets.sql",
        "202612240002_fystack_customer_wallet_provisioning.sql",
        "202612240003_active_customer_referral_codes.sql",
        "202612240004_fystack_address_persistence_compat.sql",
        "202612240005_btc_withdrawal_treasury_wallet.sql",
        "202612240006_fystack_multichain_deposits.sql",
    ):
        _fystack_migration = os.path.join(_fystack_migration_dir, _migration_name)
        if os.path.isfile(_fystack_migration):
            with open(_fystack_migration, "r", encoding="utf-8") as _migration_file:
                db.executescript(_migration_file.read())
    # Seed plans + legal once (idempotent)
    try:
        _pc = db.execute("SELECT COUNT(*) c FROM plans").fetchone()["c"]
        if _pc == 0:
            _seed_plans = [
                # Initial plans carry no fixed-return promise; owner may publish complete written terms.
                ("plan-starter", "Starter", 500, "No fixed return promised", "30 days"),
                ("plan-growth", "Growth", 5000, "No fixed return promised", "90 days"),
                ("plan-premium", "Premium", 20000, "No fixed return promised", "180 days"),
                ("plan-elite", "Elite", 100000, "No fixed return promised", "365 days"),
            ]
            for _sid, _nm, _mn, _tr, _du in _seed_plans:
                db.execute("INSERT INTO plans (id,name,min_deposit,target_return,duration,active,updated_at) VALUES (?,?,?,?,?,1,?)", (_sid, _nm, _mn, _tr, _du, now_iso()))
        # v12: NEVER overwrite existing plans on boot. Owner edits via /api/plans POST are the source of truth.
        # Seed only when the table is empty (above). Boot must not undo an owner edit.
        _lc = db.execute("SELECT COUNT(*) c FROM legal_versions").fetchone()["c"]
        if _lc == 0:
            _today = "2026-01-01"  # v12: fixed effective date. Legal pages must not re-date themselves to today on every boot.
            _legal = [
                ("terms", "1.0", "Terms and Conditions", "Review the complete service terms, fees, eligibility rules, custody arrangements (if any), and withdrawal conditions before using any account feature. No return is promised. Do not transfer funds unless the recipient, asset, network, and written terms have been independently confirmed.", _today),
                ("privacy", "1.0", "Privacy Policy", "This system processes account details and transaction information needed to provide account functions. The operator must complete and publish a jurisdiction-specific privacy notice identifying its legal entity, contact details, retention periods, processors, and applicable user rights before accepting customers.", _today),
                ("risk", "1.0", "Risk Disclosure", "Gold, cryptocurrency, and other financial assets may lose value. Digital-asset transfers can be irreversible. A displayed allocation or calculator is illustrative only and does not constitute a guarantee, offer, or individual financial advice. Only proceed after independently reviewing the operator, legal terms, asset custody, and applicable regulatory status.", _today),
            ]
            for _t, _v, _ti, _co, _ed in _legal:
                db.execute("INSERT INTO legal_versions (type,version,title,content,effective_date,created_at) VALUES (?,?,?,?,?,?)", (_t, _v, _ti, _co, _ed, now_iso()))
        db.commit()
    except Exception:
        pass
    db.close()

# --- Passwords: Argon2id with one-way upgrade from legacy PBKDF2 ---
PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 256
PASSWORD_HASHER = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1, hash_len=32, salt_len=16)

def valid_account_email(value):
    """Return whether an account email has a basic valid shape."""
    email = str(value or "").strip()
    return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email))


def password_meets_minimum(password):
    return isinstance(password, str) and PASSWORD_MIN_LENGTH <= len(password) <= PASSWORD_MAX_LENGTH


def hash_password(pw):
    if not isinstance(pw, str) or len(pw) > PASSWORD_MAX_LENGTH:
        raise ValueError("Password length is invalid")
    return PASSWORD_HASHER.hash(pw)


def verify_password(pw, stored):
    if not isinstance(pw, str) or len(pw) > PASSWORD_MAX_LENGTH or not isinstance(stored, str):
        return False
    try:
        if stored.startswith("$argon2id$"):
            return bool(PASSWORD_HASHER.verify(stored, pw))
        prefix, iters, salt, hexdk = stored.split("$")
        iterations = int(iters)
        if prefix != "pbkdf2" or iterations < 100_000 or iterations > 2_000_000:
            return False
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), iterations)
        return hmac.compare_digest(dk.hex(), hexdk)
    except Exception:
        return False


def password_hash_needs_upgrade(stored):
    if not isinstance(stored, str) or not stored.startswith("$argon2id$"):
        return True
    try:
        return PASSWORD_HASHER.check_needs_rehash(stored)
    except Exception:
        return True


def token_digest(token):
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()


# --- User sessions: HMAC signed, 14 day expiry, per-account revocation version ---
USER_SESSION_TTL_SECONDS = 14 * 24 * 60 * 60

def make_token(email, session_version=0):
    key = _active_signing_key()
    if not key:
        raise RuntimeError("JWT_SECRET env is required")
    try:
        version = max(0, int(session_version or 0))
    except (TypeError, ValueError):
        version = 0
    exp = int(time.time()) + USER_SESSION_TTL_SECONDS
    payload = f"v2.{email}.{exp}.{version}"
    sig = hmac.new(key.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def _verify_user_token(token):
    """Return (email, session_version) for a valid token.

    Legacy signed tokens are treated as version 0 so existing sessions remain
    valid until a password reset or password change increments the account version.
    The explicit v2 prefix keeps parsing unambiguous for email addresses with periods.
    """
    try:
        token_text = str(token or "")
        if token_text.startswith("v2."):
            email, exp, version_text, sig = token_text[3:].rsplit(".", 3)
            version = int(version_text)
            payload = f"v2.{email}.{exp}.{version_text}"
        else:
            email, exp, sig = token_text.rsplit(".", 2)
            version = 0
            payload = f"{email}.{exp}"
        exp_i = int(exp)
        if not email or exp_i <= time.time() or version < 0:
            return None
        for key in _get_signing_keys():
            expected = hmac.new(key.encode(), payload.encode(), hashlib.sha256).hexdigest()
            if hmac.compare_digest(expected, sig):
                return email.lower(), version
        return None
    except (TypeError, ValueError):
        return None


def verify_token(token):
    # Compatibility wrapper for code that only needs the verified account email.
    verified = _verify_user_token(token)
    return verified[0] if verified else None

# Owner access uses a short-lived server-signed session, never the reusable passcode hash.
OWNER_SESSION_TTL = 15 * 60

OWNER_COOKIE_NAME = "__Host-cape-oreo-owner"
EDITOR_COOKIE_NAME = "__Host-cape-oreo-editor"

def make_owner_token(scope="owner"):
    if scope not in ("owner", "editor"):
        raise ValueError("Invalid owner session scope")
    key = _active_signing_key()
    if not key:
        raise RuntimeError("JWT_SECRET env is required")
    exp = int(time.time()) + OWNER_SESSION_TTL
    nonce = secrets.token_urlsafe(18)
    binding_prefix = "owner-binding-v2:" if scope == "owner" else "editor-binding-v2:"
    binding = hmac.new(key.encode(), (binding_prefix + owner_hash()).encode(), hashlib.sha256).hexdigest()[:24]
    payload = f"{scope}.{exp}.{nonce}.{binding}"
    sig = hmac.new(key.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"

def verify_owner_token(token, scope="owner"):
    try:
        prefix, exp, nonce, binding, sig = str(token or "").rsplit(".", 4)
        exp_i = int(exp)
        if prefix != scope or scope not in ("owner", "editor") or exp_i <= time.time() or exp_i > time.time() + OWNER_SESSION_TTL + 30 or len(nonce) < 20:
            return False
        binding_prefix = "owner-binding-v2:" if scope == "owner" else "editor-binding-v2:"
        for key in _get_signing_keys():
            expected_binding = hmac.new(key.encode(), (binding_prefix + owner_hash()).encode(), hashlib.sha256).hexdigest()[:24]
            if not hmac.compare_digest(expected_binding, binding):
                continue
            payload = f"{prefix}.{exp}.{nonce}.{binding}"
            expected = hmac.new(key.encode(), payload.encode(), hashlib.sha256).hexdigest()
            if hmac.compare_digest(expected, sig):
                return True
        return False
    except Exception:
        return False

def _owner_mfa_box():
    raw = os.environ.get("OWNER_MFA_ENCRYPTION_KEY", "").strip()
    if not raw:
        return None
    try:
        key = base64.urlsafe_b64decode(raw + ("=" * (-len(raw) % 4)))
    except Exception:
        return None
    if len(key) != SecretBox.KEY_SIZE:
        return None
    return SecretBox(key)

def _owner_setting_get(key):
    db = get_db()
    try:
        row = db.execute("SELECT value FROM owner_settings WHERE key=?", (key,)).fetchone()
        return str(row["value"]) if row and row["value"] is not None else ""
    finally:
        db.close()

def _owner_setting_set(key, value):
    db = get_db()
    try:
        db.execute(
            "INSERT INTO owner_settings (key, value, updated_at) VALUES (?,?,?) "
            "ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=EXCLUDED.updated_at",
            (key, str(value), now_iso()),
        )
        db.commit()
    finally:
        db.close()

def _owner_setting_delete(key):
    db = get_db()
    try:
        db.execute("DELETE FROM owner_settings WHERE key=?", (key,))
        db.commit()
    finally:
        db.close()

def _owner_mfa_encrypt(secret):
    box = _owner_mfa_box()
    if box is None:
        raise RuntimeError("Owner MFA encryption key is not configured")
    encrypted = box.encrypt(str(secret).encode("ascii"))
    return base64.urlsafe_b64encode(bytes(encrypted)).decode("ascii")

def _owner_mfa_decrypt(ciphertext):
    box = _owner_mfa_box()
    if box is None:
        raise RuntimeError("Owner MFA encryption key is not configured")
    try:
        raw = base64.urlsafe_b64decode(str(ciphertext).encode("ascii"))
        return box.decrypt(raw).decode("ascii")
    except (CryptoError, ValueError, UnicodeDecodeError):
        raise RuntimeError("Owner MFA secret could not be decrypted")

def _owner_mfa_enabled():
    return _owner_setting_get("owner_mfa_enabled") == "1"

def _new_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")

def _totp_counter(secret, code, now=None):
    code = str(code or "").strip()
    if not re.fullmatch(r"\d{6}", code):
        return None
    try:
        padded = secret + ("=" * (-len(secret) % 8))
        key = base64.b32decode(padded, casefold=True)
    except Exception:
        return None
    current = int((time.time() if now is None else now) // 30)
    for counter in (current, current - 1, current + 1):
        if counter < 0:
            continue
        digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
        offset = digest[-1] & 0x0F
        number = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000
        if hmac.compare_digest(f"{number:06d}", code):
            return counter
    return None

def _owner_mfa_consume_counter(counter):
    # Atomic compare-and-set prevents reuse of the same authenticator code.
    db = get_db()
    try:
        result = db.execute(
            "INSERT INTO owner_settings (key, value, updated_at) VALUES (?,?,?) "
            "ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=EXCLUDED.updated_at "
            "WHERE CAST(owner_settings.value AS BIGINT) < CAST(EXCLUDED.value AS BIGINT)",
            ("owner_mfa_last_counter", str(int(counter)), now_iso()),
        )
        db.commit()
        return getattr(result, "rowcount", 0) == 1
    finally:
        db.close()

def _owner_cookie_header(scope, token="", clear=False):
    name = OWNER_COOKIE_NAME if scope == "owner" else EDITOR_COOKIE_NAME
    if clear:
        return f"{name}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax"
    return f"{name}={token}; Path=/; Max-Age={OWNER_SESSION_TTL}; Secure; HttpOnly; SameSite=Lax"


def rate_limited(ip, kind, limit, window_s):
    """Persistent, fail-closed per-operation limits; only an HMAC fingerprint is stored."""
    global RATE_CLEANUP_LAST
    if not JWT_SECRET:
        return True
    now = time.time()
    key_hash = hmac.new(JWT_SECRET.encode(), f"{kind}|{ip}".encode(), hashlib.sha256).hexdigest()
    db = None
    try:
        db = get_db()
        row = db.execute(
            """INSERT INTO rate_limit_buckets (key_hash, scope, window_start, attempts)
               VALUES (?, ?, ?, 1)
               ON CONFLICT (key_hash) DO UPDATE SET
                 scope=EXCLUDED.scope,
                 window_start=CASE WHEN rate_limit_buckets.window_start + ? <= EXCLUDED.window_start
                                   THEN EXCLUDED.window_start ELSE rate_limit_buckets.window_start END,
                 attempts=CASE WHEN rate_limit_buckets.window_start + ? <= EXCLUDED.window_start
                               THEN 1 ELSE rate_limit_buckets.attempts + 1 END
               RETURNING attempts""",
            (key_hash, str(kind), now, window_s, window_s)
        ).fetchone()
        if now - RATE_CLEANUP_LAST > 3600:
            db.execute("DELETE FROM rate_limit_buckets WHERE window_start < ?", (now - 86400,))
            RATE_CLEANUP_LAST = now
        db.commit()
        return int(row["attempts"] if row else limit + 1) > limit
    except Exception:
        try:
            if db:
                db.rollback()
        except Exception:
            pass
        return True
    finally:
        try:
            if db:
                db.close()
        except Exception:
            pass

# --- Ledger is truth ---
def compute_balances(email, db=None):
    email = email.lower()
    own_db = db is None
    db = db or get_db()
    rows = db.execute("SELECT type, COALESCE(SUM(amount),0) s FROM ledger_entries WHERE email=? GROUP BY type", (email,)).fetchall()
    m = {r["type"]: float(r["s"] or 0) for r in rows}
    # v12: withdrawal ledger entries are negative amounts with type "withdrawal". They reduce deposits/total.
    deposits = m.get("deposit", 0) + m.get("admin_credit", 0) + m.get("withdrawal", 0)
    pnl = m.get("profit", 0) - m.get("loss", 0) + m.get("referral_earn", 0) - m.get("fee", 0) + m.get("admin_pnl", 0)
    invested = m.get("invest", 0) - m.get("divest", 0)
    total = deposits + pnl
    # v12: pending withdrawals RESERVE funds. They are not yet in the ledger, so without this
    # a user could request two withdrawals that together exceed the balance.
    try:
        prow = db.execute("SELECT COALESCE(SUM(amount),0) s FROM withdrawals WHERE email=? AND status='Pending'", (email,)).fetchone()
        pending_wd = float(prow["s"] or 0) if prow else 0
    except Exception:
        pending_wd = 0
    available = total - invested - pending_wd
    # Include the provider-confirmed digital assets separately from the legacy USD
    # account balance. These quantities are exact token/base-unit balances, not USD.
    crypto_assets = []
    try:
        _user = db.execute(
            "SELECT id FROM users WHERE LOWER(email)=? LIMIT 1",
            (email,),
        ).fetchone()
        _user_id = str(_user["id"]) if _user else ""
        if _user_id:
            _crypto_rows = db.execute(
                """SELECT e.network_code,e.asset_symbol,e.asset_decimals,
                          COALESCE(MAX(a.asset_name),e.asset_symbol) AS asset_name,
                          COALESCE(SUM(CASE WHEN e.entry_type='credit'
                                            THEN e.amount_base_units
                                            ELSE -e.amount_base_units END),0) AS balance_base_units
                   FROM crypto_ledger_entries e
                   LEFT JOIN fystack_deposit_addresses a
                     ON a.wallet_binding_id=e.wallet_binding_id
                    AND a.provider_asset_id=e.provider_asset_id
                    AND a.network_code=e.network_code
                   WHERE e.user_id=?
                   GROUP BY e.network_code,e.asset_symbol,e.asset_decimals
                   ORDER BY e.network_code,e.asset_symbol""",
                (_user_id,),
            ).fetchall()
            for _asset in _crypto_rows:
                _base_units = int(_asset["balance_base_units"] or 0)
                _decimals = int(_asset["asset_decimals"])
                _amount = Decimal(_base_units) / (Decimal(10) ** _decimals)
                crypto_assets.append({
                    "asset_name": str(_asset["asset_name"] or _asset["asset_symbol"]),
                    "symbol": str(_asset["asset_symbol"]).upper(),
                    "network_code": str(_asset["network_code"]),
                    "decimals": _decimals,
                    "balance_base_units": str(_base_units),
                    "balance": format(_amount, "." + str(_decimals) + "f"),
                })
            _btc_row = db.execute(
                """SELECT COALESCE(SUM(CASE WHEN entry_type='credit'
                                             THEN amount_sats ELSE -amount_sats END),0) AS balance_sats
                   FROM bitcoin_ledger_entries WHERE user_id=?""",
                (_user_id,),
            ).fetchone()
            _btc_sats = int(_btc_row["balance_sats"] or 0) if _btc_row else 0
            crypto_assets.insert(0, {
                "asset_name": "Bitcoin",
                "symbol": "BTC",
                "network_code": "BTC_MAINNET",
                "decimals": 8,
                "balance_base_units": str(_btc_sats),
                "balance": format(Decimal(_btc_sats) / Decimal(100_000_000), ".8f"),
            })
    except Exception:
        # Preserve legacy account sign-in/balance access if an optional digital
        # asset projection is temporarily unavailable; provider ledger records
        # remain untouched and are still visible via transaction history.
        crypto_assets = []
    if own_db:
        try: db.close()
        except Exception: pass
    return {"deposits_total": deposits, "pnl_total": pnl, "invested_total": invested, "total_balance": total, "available": available, "total": total, "deposits": deposits, "pnl": pnl, "invested": invested, "pending_withdrawals": pending_wd, "reserved": pending_wd, "crypto_assets": crypto_assets}

def list_account_transactions(email, limit=100):
    """Return legacy, BTC and Fystack multi-asset movements for one customer."""
    email = str(email or "").lower().strip()
    try:
        limit = max(1, min(int(limit or 100), 200))
    except (TypeError, ValueError):
        limit = 100

    db = get_db()
    try:
        ledger_rows = db.execute(
            "SELECT id,type,amount,note,tx_hash,created_at FROM ledger_entries WHERE email=? ORDER BY created_at DESC LIMIT ?",
            (email, limit),
        ).fetchall()
        deposit_rows = db.execute(
            "SELECT id,amount,currency,network,tx_hash,status,created_at FROM deposits WHERE email=? ORDER BY created_at DESC LIMIT ?",
            (email, limit),
        ).fetchall()
        withdrawal_rows = db.execute(
            "SELECT id,amount,currency,network,status,payout_hash,created_at FROM withdrawals WHERE email=? ORDER BY created_at DESC LIMIT ?",
            (email, limit),
        ).fetchall()
        user_row = db.execute(
            "SELECT id FROM users WHERE LOWER(email)=? LIMIT 1",
            (email,),
        ).fetchone()
        user_id = str(user_row["id"]) if user_row else ""
        bitcoin_rows = []
        bitcoin_withdrawal_rows = []
        crypto_rows = []
        if user_id:
            bitcoin_rows = db.execute(
                """SELECT id,network_code,amount_sats,entry_type,tx_hash,
                          provider_transaction_id,created_at
                   FROM bitcoin_ledger_entries
                   WHERE user_id=? ORDER BY created_at DESC LIMIT ?""",
                (user_id, limit),
            ).fetchall()
            bitcoin_withdrawal_rows = db.execute(
                """SELECT id,amount_sats,destination_address,status,tx_hash,created_at
                   FROM bitcoin_withdrawal_requests
                   WHERE user_id=? ORDER BY created_at DESC LIMIT ?""",
                (user_id, limit),
            ).fetchall()
            crypto_rows = db.execute(
                """SELECT id,network_code,asset_symbol,asset_decimals,amount_base_units,
                          entry_type,tx_hash,provider_transaction_id,created_at
                   FROM crypto_ledger_entries
                   WHERE user_id=? ORDER BY created_at DESC LIMIT ?""",
                (user_id, limit),
            ).fetchall()
    finally:
        db.close()

    labels = {
        "deposit": "Deposit", "admin_credit": "Deposit", "withdrawal": "Withdrawal",
        "profit": "Profit", "loss": "Loss", "referral_earn": "Referral",
        "fee": "Fee", "admin_pnl": "Adjustment", "invest": "Investment",
        "divest": "Redemption",
    }
    transactions = []
    ledger_hashes = set()
    for row in ledger_rows:
        item = dict(row)
        tx_hash = str(item.get("tx_hash") or "").strip()
        if tx_hash:
            ledger_hashes.add(tx_hash.lower())
        amount = float(item.get("amount") or 0)
        raw_type = str(item.get("type") or "activity").lower()
        label = labels.get(raw_type, raw_type.replace("_", " ").title())
        sign = "+" if amount > 0 else ("-" if amount < 0 else "")
        transactions.append({
            "id": str(item.get("id") or ""),
            "type": label,
            "detail": str(item.get("note") or tx_hash or (label + " posted to account ledger")),
            "date": str(item.get("created_at") or ""),
            "amount": sign + "$" + format(abs(amount), ",.2f"),
            "amountNum": amount,
            "currency": "USD",
            "status": "Completed",
            "reference": str(item.get("id") or ""),
            "txHash": tx_hash,
            "source": "ledger",
        })

    for row in deposit_rows:
        item = dict(row)
        tx_hash = str(item.get("tx_hash") or "").strip()
        status = str(item.get("status") or "Pending")
        if tx_hash and tx_hash.lower() in ledger_hashes:
            continue
        amount = float(item.get("amount") or 0)
        currency = str(item.get("currency") or "USD").upper()
        sign = "+" if amount >= 0 else "-"
        network = str(item.get("network") or "")
        detail = "Deposit • " + currency + ((" (" + network + ")") if network else "") + ((" • TX " + tx_hash) if tx_hash else "")
        transactions.append({
            "id": str(item.get("id") or ""),
            "type": "Deposit",
            "detail": detail,
            "date": str(item.get("created_at") or ""),
            "amount": sign + format(abs(amount), ",.8f") + " " + currency,
            "amountNum": amount,
            "currency": currency,
            "status": status,
            "reference": str(item.get("id") or ""),
            "txHash": tx_hash,
            "source": "deposit_request",
        })

    for row in withdrawal_rows:
        item = dict(row)
        payout_hash = str(item.get("payout_hash") or "").strip()
        status = str(item.get("status") or "Pending")
        if payout_hash and payout_hash.lower() in ledger_hashes:
            continue
        amount = abs(float(item.get("amount") or 0))
        currency = str(item.get("currency") or "USD").upper()
        network = str(item.get("network") or "")
        detail = "Withdrawal • " + currency + ((" (" + network + ")") if network else "") + ((" • TX " + payout_hash) if payout_hash else "")
        transactions.append({
            "id": str(item.get("id") or ""),
            "type": "Withdrawal",
            "detail": detail,
            "date": str(item.get("created_at") or ""),
            "amount": "-" + format(amount, ",.8f") + " " + currency,
            "amountNum": -amount,
            "currency": currency,
            "status": status,
            "reference": str(item.get("id") or ""),
            "txHash": payout_hash,
            "source": "withdrawal_request",
        })

    btc_ledger_hashes = set()
    for row in bitcoin_rows:
        item = dict(row)
        sats = int(item.get("amount_sats") or 0)
        if sats <= 0:
            continue
        entry_type = str(item.get("entry_type") or "").lower()
        if entry_type not in ("credit", "debit"):
            continue
        sign = 1 if entry_type == "credit" else -1
        amount_decimal = Decimal(sats) / Decimal(100_000_000)
        tx_hash = str(item.get("tx_hash") or "").strip()
        if tx_hash:
            btc_ledger_hashes.add(tx_hash.lower())
        provider_id = str(item.get("provider_transaction_id") or "").strip()
        network = str(item.get("network_code") or "BTC_MAINNET")
        detail = "BTC • " + network + " • Fystack confirmed ledger entry" + ((" • TX " + tx_hash) if tx_hash else "")
        transactions.append({
            "id": str(item.get("id") or ""),
            "type": "Deposit" if sign > 0 else "Withdrawal",
            "detail": detail,
            "date": str(item.get("created_at") or ""),
            "amount": ("+" if sign > 0 else "-") + format(amount_decimal, ".8f") + " BTC",
            "amountNum": float(amount_decimal) * sign,
            "currency": "BTC",
            "network": network,
            "status": "Completed",
            "reference": provider_id or str(item.get("id") or ""),
            "txHash": tx_hash,
            "baseUnits": str(sats),
            "assetDecimals": 8,
            "source": "bitcoin_ledger",
        })

    btc_status_labels = {
        "pending_approval": "Pending owner review",
        "owner_approved": "Owner approved",
        "submitting": "Submitting to Fystack",
        "provider_pending_approval": "Awaiting Fystack signer approval",
        "queued": "Queued",
        "funding_gas": "Funding network fee",
        "processing": "Processing",
        "executed": "Awaiting final confirmation",
        "completed": "Completed",
        "failed": "Failed",
        "cancelled": "Cancelled",
        "rejected": "Rejected",
    }
    for row in bitcoin_withdrawal_rows:
        item = dict(row)
        sats = int(item.get("amount_sats") or 0)
        if sats <= 0:
            continue
        tx_hash = str(item.get("tx_hash") or "").strip()
        if tx_hash and tx_hash.lower() in btc_ledger_hashes:
            continue
        status_key = str(item.get("status") or "pending_approval").lower()
        amount_decimal = Decimal(sats) / Decimal(100_000_000)
        destination = str(item.get("destination_address") or "")
        transactions.append({
            "id": str(item.get("id") or ""),
            "type": "Withdrawal",
            "detail": "BTC • BTC_MAINNET • " + btc_status_labels.get(status_key, status_key.replace("_", " ")) + ((" • To " + destination) if destination else ""),
            "date": str(item.get("created_at") or ""),
            "amount": "-" + format(amount_decimal, ".8f") + " BTC",
            "amountNum": -float(amount_decimal),
            "currency": "BTC",
            "network": "BTC_MAINNET",
            "status": btc_status_labels.get(status_key, status_key.replace("_", " ").title()),
            "reference": str(item.get("id") or ""),
            "txHash": tx_hash,
            "baseUnits": str(sats),
            "assetDecimals": 8,
            "source": "bitcoin_withdrawal_request",
        })

    for row in crypto_rows:
        item = dict(row)
        base_units = int(item.get("amount_base_units") or 0)
        decimals = int(item.get("asset_decimals") or 0)
        entry_type = str(item.get("entry_type") or "").lower()
        if base_units <= 0 or decimals < 0 or decimals > 36 or entry_type not in ("credit", "debit"):
            continue
        sign = 1 if entry_type == "credit" else -1
        amount_decimal = Decimal(base_units) / (Decimal(10) ** decimals)
        amount_text = format(amount_decimal, "." + str(decimals) + "f")
        symbol = str(item.get("asset_symbol") or "").strip().upper()
        network = str(item.get("network_code") or "").strip().upper()
        tx_hash = str(item.get("tx_hash") or "").strip()
        provider_id = str(item.get("provider_transaction_id") or "").strip()
        detail = symbol + " • " + network + " • Fystack confirmed ledger entry" + ((" • TX " + tx_hash) if tx_hash else "")
        transactions.append({
            "id": str(item.get("id") or ""),
            "type": "Deposit" if sign > 0 else "Withdrawal",
            "detail": detail,
            "date": str(item.get("created_at") or ""),
            "amount": ("+" if sign > 0 else "-") + amount_text + " " + symbol,
            "amountNum": float(amount_decimal) * sign,
            "currency": symbol,
            "network": network,
            "status": "Completed",
            "reference": provider_id or str(item.get("id") or ""),
            "txHash": tx_hash,
            "baseUnits": str(base_units),
            "assetDecimals": decimals,
            "source": "crypto_asset_ledger",
        })

    transactions.sort(key=lambda item: str(item.get("date") or ""), reverse=True)
    return transactions[:limit]

def _tier_duration_days(db, plan_name):
    """Read the duration of the customer's saved tier from the active published plans."""
    plan_name = str(plan_name or "").strip()
    if not plan_name:
        return None
    duration = ""
    try:
        row = db.execute(
            "SELECT duration FROM plans WHERE LOWER(name)=LOWER(?) AND active=1 LIMIT 1",
            (plan_name,),
        ).fetchone()
        duration = str(row["duration"] or "") if row else ""
    except Exception:
        duration = ""
    if not duration:
        # Compatibility fallback for installations where the settings snapshot
        # exists before the canonical plans table has been republished.
        try:
            row = db.execute(
                "SELECT data FROM collections WHERE collection='cape-oreo-editor-settings' ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
            snapshot = json.loads(row["data"] or "{}").get("value", {}) if row else {}
            for plan in snapshot.get("editorPlans", []) if isinstance(snapshot, dict) else []:
                if isinstance(plan, dict) and str(plan.get("name", "")).strip().casefold() == plan_name.casefold():
                    duration = str(plan.get("duration") or "")
                    break
        except Exception:
            duration = ""
    match = re.search(r"\b(\d+)\s*days?\b", duration, re.IGNORECASE)
    if not match:
        return None
    days = int(match.group(1))
    return days if 1 <= days <= 3650 else None


def _first_credited_balance_at(db, email, user_id):
    """Find the earliest real positive deposit/top-up credit across all account ledgers."""
    queries = [
        (
            "SELECT MIN(created_at) AS first_at FROM ledger_entries "
            "WHERE LOWER(email)=LOWER(?) AND type IN ('deposit','admin_credit') "
            "AND amount > 0 AND created_at IS NOT NULL",
            (str(email or "").strip().lower(),),
        ),
    ]
    if user_id:
        queries.extend([
            (
                "SELECT MIN(created_at) AS first_at FROM bitcoin_ledger_entries "
                "WHERE user_id=? AND entry_type='credit' AND amount_sats > 0 AND created_at IS NOT NULL",
                (str(user_id),),
            ),
            (
                "SELECT MIN(created_at) AS first_at FROM crypto_ledger_entries "
                "WHERE user_id=? AND entry_type='credit' AND amount_base_units > 0 AND created_at IS NOT NULL",
                (str(user_id),),
            ),
        ])
    candidates = []
    for sql, params in queries:
        try:
            row = db.execute(sql, params).fetchone()
            raw = row["first_at"] if row else None
            if not raw:
                continue
            value = datetime.fromisoformat(str(raw).strip().replace("Z", "+00:00"))
            if value.tzinfo is None:
                value = value.replace(tzinfo=timezone.utc)
            candidates.append(value.astimezone(timezone.utc))
        except Exception:
            # Optional crypto ledgers may be absent on older installations. The
            # legacy account ledger remains usable and does not block sign-in.
            continue
    if not candidates:
        return None
    first = min(candidates)
    return first.isoformat(timespec="seconds").replace("+00:00", "Z")


def _tier_countdown_fields(db, email, user_id, plan_name):
    """Build the read-only tier countdown from the first posted credit and saved plan."""
    days = _tier_duration_days(db, plan_name)
    started_at = _first_credited_balance_at(db, email, user_id)
    expires_at = None
    if started_at and days:
        try:
            started = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
            expires_at = (started + timedelta(days=days)).isoformat(timespec="seconds").replace("+00:00", "Z")
        except Exception:
            started_at = None
    return {
        "tier_started_at": started_at,
        "tier_duration_days": days,
        "tier_expires_at": expires_at,
    }


def add_ledger(email, typ, amount, note="", tx_hash="", created_by="system", db=None):
    own_db = db is None
    db = db or get_db()
    lid = "led-" + secrets.token_hex(8)
    db.execute("INSERT INTO ledger_entries (id,email,type,amount,note,tx_hash,created_at,created_by) VALUES (?,?,?,?,?,?,?,?)",
               (lid, email.lower(), typ, float(amount), note, tx_hash, now_iso(), created_by))
    if own_db:
        db.commit(); db.close()
    return lid

# --- Branded account-verification email ---
def _verification_email_content(name, link):
    greeting_name = str(name or "there").strip() or "there"
    safe_name = html.escape(greeting_name, quote=True)
    safe_link = html.escape(str(link), quote=True)
    # Keep the established subject so existing mail filters and delivery checks continue to work.
    subject = "Verify your Cape Oreo account"
    text_body = (
        f"Hello {greeting_name},\n\n"
        "Thank you for creating an account with Cape Oreo Investing.\n\n"
        "To complete your registration and activate your account, "
        "please verify your email address using the button below.\n\n"
        f"Verify my email address: {link}\n\n"
        "Your verification link expires in 24 hours and can only be used once.\n\n"
        "If you did not create this account, you can safely ignore this email.\n\n"
        "Cape Oreo Investing\n"
        "Clear information. Informed decisions."
    )
    html_body = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<title>Verify your Cape Oreo Investing email address</title>
</head>
<body style="margin:0;padding:28px 12px;background:#f5f6fa;color:#171717;font-family:Arial,Helvetica,sans-serif;">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="border-collapse:collapse;">
<tr><td align="center">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;max-width:640px;background:#ffffff;border:1px solid #e5e7eb;border-radius:18px;border-collapse:separate;">
<tr><td align="center" style="padding:30px 28px 22px;">
<div style="font-size:30px;line-height:1.15;font-weight:700;letter-spacing:1px;color:#171717;">CAPE OREO</div>
<div style="padding-top:8px;font-size:18px;line-height:1.3;font-weight:500;letter-spacing:1.5px;color:#666666;">INVESTING</div>
</td></tr>
<tr><td style="padding:0 28px;"><div style="height:1px;background:#e9e9e9;line-height:1px;font-size:1px;">&nbsp;</div></td></tr>
<tr><td style="padding:28px 28px 10px;">
<h1 style="margin:0 0 20px;font-size:28px;line-height:1.25;font-weight:700;color:#111111;">Verify your email address</h1>
<p style="margin:0 0 18px;font-size:18px;line-height:1.55;color:#202020;">Hello {safe_name},</p>
<p style="margin:0 0 24px;font-size:17px;line-height:1.6;color:#202020;">Thank you for creating an account with Cape Oreo Investing. To complete your registration and activate your account, please verify your email address using the button below.</p>
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="border-collapse:collapse;">
<tr><td align="center" bgcolor="#e9eefc" style="border-radius:14px;padding:18px 16px;">
<a href="{safe_link}" style="display:block;color:#111111;text-decoration:none;font-size:19px;line-height:1.35;font-weight:700;">Verify my email address</a>
</td></tr>
</table>
<p style="margin:22px 0 22px;text-align:center;font-size:15px;line-height:1.5;color:#666666;">Your verification link expires in 24 hours and can only be used once.</p>
<p style="margin:0 0 28px;font-size:17px;line-height:1.6;color:#202020;">If you did not create this account, you can safely ignore this email.</p>
</td></tr>
<tr><td style="padding:0 28px;"><div style="height:1px;background:#e9e9e9;line-height:1px;font-size:1px;">&nbsp;</div></td></tr>
<tr><td align="center" style="padding:22px 28px 28px;">
<p style="margin:0 0 12px;font-size:16px;line-height:1.5;color:#666666;">Cape Oreo Investing</p>
<p style="margin:0;font-size:16px;line-height:1.5;color:#666666;">Clear information. Informed decisions.</p>
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>"""
    return subject, text_body, html_body


def _send_verification_email(to, name, link):
    subject, text_body, html_body = _verification_email_content(name, link)
    return send_email(to, subject, text_body, html_body=html_body)


WELCOME_EMAIL_TEMPLATES = {
    "signature-gold": {
        "name": "Signature Gold",
        "description": "A premium, dark navy layout with warm gold detailing and a confident editorial feel.",
        "background": "#07111F",
        "surface": "#102033",
        "accent": "#D8B66A",
        "ink": "#F7F4EC",
        "muted": "#C8D0D9",
        "button": "#D8B66A",
        "button_ink": "#101A29",
        "border": "#8D7546",
    },
    "institutional-blue": {
        "name": "Institutional Blue",
        "description": "A crisp white-and-navy design with cool blue accents and a formal institutional tone.",
        "background": "#EEF3F8",
        "surface": "#FFFFFF",
        "accent": "#087EAA",
        "ink": "#172B43",
        "muted": "#526579",
        "button": "#173B61",
        "button_ink": "#FFFFFF",
        "border": "#D5E0EA",
    },
    "warm-neutral": {
        "name": "Warm Neutral",
        "description": "A softer ivory and forest-green treatment with restrained champagne accents.",
        "background": "#F4F0E8",
        "surface": "#FFFCF6",
        "accent": "#A88346",
        "ink": "#29382F",
        "muted": "#69756C",
        "button": "#40584A",
        "button_ink": "#FFFFFF",
        "border": "#E5DCCB",
    },
    "future-capital": {
        "name": "Future Capital",
        "description": "A futuristic midnight-navy experience with electric-cyan accents, orbital detailing and a global-markets motif.",
        "background": "#050B15",
        "surface": "#081827",
        "accent": "#20DDF4",
        "ink": "#F4FBFF",
        "muted": "#B6C8D5",
        "button": "#20DDF4",
        "button_ink": "#03111B",
        "border": "#16465C",
    },
}


def _welcome_email_content(name, template_id="future-capital"):
    """Return the welcome email sent after the first successful verified sign-in."""
    if template_id not in WELCOME_EMAIL_TEMPLATES:
        raise ValueError("Unsupported welcome email style")
    style = WELCOME_EMAIL_TEMPLATES[template_id]
    greeting_name = str(name or "there").strip() or "there"
    safe_name = html.escape(greeting_name, quote=True)
    safe_home = html.escape(str(FRONTEND_URL or "https://capeoreoinvestments.workers.dev").rstrip("/"), quote=True)
    subject = "Welcome to Cape Oreo Investing"
    text_body = (
        f"Hello {greeting_name},\n\n"
        "Your email address has been verified and your first sign-in is complete. "
        "Welcome to Cape Oreo Investing. We're glad to have you with us.\n\n"
        f"Explore Cape Oreo Investing: {safe_home}\n\n"
        "Once your deposit wallet has been assigned to your account, you can find its deposit address in the Deposit section of your dashboard. "
        "After a crypto deposit is received and the required blockchain network confirmations are completed, it is normally credited to your account within 30 minutes. "
        "Timing can vary with network congestion or additional security checks.\n\n"
        "You can also submit a withdrawal request from your dashboard. Withdrawal requests can be reviewed and approved within one hour, subject to account verification, available balance, security checks and network conditions.\n\n"
        "Explore market information and account tools at your own pace. Market information is provided for general information and is not personal investment advice.\n\n"
        "Cape Oreo Investing\n"
        "Clear information. Informed decisions."
    )
    bg = style["background"]
    surface = style["surface"]
    accent = style["accent"]
    ink = style["ink"]
    muted = style["muted"]
    button = style["button"]
    button_ink = style["button_ink"]
    border = style["border"]
    if template_id == "future-capital":
        asset_base = str(FRONTEND_URL or "https://1investor.capeoreoinvestments.workers.dev").rstrip("/") + "/assets/"
        logo_src = html.escape(asset_base + "cape-oreo-site-mark.png", quote=True)
        globe_src = html.escape(asset_base + "welcome-global-globe-email.png", quote=True)
        wave_src = html.escape(asset_base + "welcome-cyan-wave.png", quote=True)
        investments_src = html.escape(asset_base + "welcome-icon-investments.png", quote=True)
        performance_src = html.escape(asset_base + "welcome-icon-performance.png", quote=True)
        security_src = html.escape(asset_base + "welcome-icon-security.png", quote=True)
        text_body = (
            "Your Cape Oreo account is ready.\n\n"
            "Welcome to Cape Oreo Investing. Sign in to access your dashboard, manage your portfolio, "
            "and stay informed on market opportunities.\n\n"
            "DEPOSIT WALLET\n"
            "Your assigned deposit wallet and address are shown in Dashboard > Deposit once wallet provisioning is complete. "
            "Before sending cryptocurrency, confirm that the dashboard marks the exact asset and network as Receiving Enabled. "
            "For supported deposits with receiving and settlement enabled, funds are normally credited within 30 minutes after the required network confirmations are complete.\n\n"
            "WITHDRAWALS\n"
            "Qualified participants may request withdrawals from the dashboard when the withdrawal option is enabled for their account. "
            "Eligible requests can be reviewed and approved within one hour, subject to account verification, available balance, security checks and payout availability.\n\n"
            f"Open your dashboard: {safe_home}\n\n"
            "Cape Oreo Investing\n"
            "Global markets. Disciplined investing."
        )
        html_body = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark"><meta name="supported-color-schemes" content="dark">
<title>Welcome to Cape Oreo Investing</title>
</head>
<body style="margin:0;padding:0;background:#020617;font-family:Arial,Helvetica,sans-serif;color:#F4FBFF;">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" bgcolor="#020617" style="width:100%;background:#020617;border-collapse:collapse;"><tr><td align="center" style="padding:0 8px;">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" bgcolor="#020A13" style="width:100%;max-width:620px;background:#020A13;border-collapse:collapse;">
<tr><td style="padding:9px 0 0;background:#020A13;">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;border-collapse:collapse;"><tr>
<td width="47%" valign="top" style="width:47%;padding:12px 0 8px 18px;background:#020A13;">
<table role="presentation" cellspacing="0" cellpadding="0" border="0" style="border-collapse:collapse;"><tr>
<td width="42" valign="middle" style="width:42px;padding:0 8px 0 0;"><img src="{logo_src}" width="42" height="42" alt="Cape Oreo" style="display:block;width:42px;height:42px;border:0;outline:none;text-decoration:none;"></td>
<td valign="middle" style="padding:0;"><div style="font-family:Arial,Helvetica,sans-serif;font-size:17px;line-height:1.1;font-weight:800;letter-spacing:.25px;color:#F7FBFF;white-space:nowrap;">CAPE OREO</div><div style="padding-top:5px;font-family:Arial,Helvetica,sans-serif;font-size:9px;line-height:1.2;font-weight:800;letter-spacing:3px;color:#00E5FF;">INVESTING</div></td>
</tr></table>
</td>
<td width="53%" align="right" valign="top" style="width:53%;padding:0;background:#020A13;"><img src="{globe_src}" width="250" alt="Glowing cyan global markets globe" style="display:block;width:100%;max-width:250px;height:auto;border:0;outline:none;text-decoration:none;"></td>
</tr></table>
</td></tr>
<tr><td style="padding:0 24px 0;background:#020A13;"><div style="width:38px;height:3px;background:#20DDF4;font-size:1px;line-height:1px;">&nbsp;</div></td></tr>
<tr><td style="padding:24px 24px 7px;background:#020A13;">
<h1 style="margin:0 0 13px;font-family:Arial,Helvetica,sans-serif;font-size:38px;line-height:1.04;font-weight:800;letter-spacing:-1.1px;color:#F5FAFF;">A clearer view<br><span style="color:#20DDF4;">starts here.</span></h1>
<p style="margin:0 0 22px;font-family:Arial,Helvetica,sans-serif;font-size:17px;line-height:1.45;font-weight:600;color:#F4FBFF;">Your Cape Oreo account is ready.</p>
<p style="margin:0 0 18px;font-family:Arial,Helvetica,sans-serif;font-size:14px;line-height:1.65;color:#D4E2EB;">Welcome to Cape Oreo Investing. Sign in to access your dashboard, manage your portfolio, and stay informed on market opportunities.</p>
<p style="margin:0 0 7px;font-family:Arial,Helvetica,sans-serif;font-size:11px;line-height:1.4;font-weight:800;letter-spacing:1.8px;color:#20DDF4;">DEPOSIT WALLET</p>
<p style="margin:0 0 17px;font-family:Arial,Helvetica,sans-serif;font-size:13px;line-height:1.65;color:#B6C8D5;">Your assigned deposit wallet and address are shown in <strong style="color:#F4FBFF;">Dashboard &gt; Deposit</strong> once wallet provisioning is complete. Before sending cryptocurrency, confirm that the dashboard marks the exact asset and network as <strong style="color:#20DDF4;">Receiving Enabled</strong>. For supported deposits with receiving and settlement enabled, funds are normally credited within <strong style="color:#F4FBFF;">30 minutes</strong> after the required network confirmations are complete.</p>
<p style="margin:0 0 7px;font-family:Arial,Helvetica,sans-serif;font-size:11px;line-height:1.4;font-weight:800;letter-spacing:1.8px;color:#20DDF4;">WITHDRAWALS</p>
<p style="margin:0 0 20px;font-family:Arial,Helvetica,sans-serif;font-size:13px;line-height:1.65;color:#B6C8D5;">Qualified participants may request withdrawals from the dashboard when the withdrawal option is enabled for their account. Eligible requests can be reviewed and approved within <strong style="color:#F4FBFF;">one hour</strong>, subject to account verification, available balance, security checks and payout availability.</p>
</td></tr>
<tr><td style="padding:0 16px 23px;background:#020A13;">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;border-collapse:separate;border-spacing:0;"><tr>
<td width="33.33%" align="center" valign="top" style="width:33.33%;padding:11px 4px 12px;border:1px solid #164A62;border-radius:12px;background:#041522;">
<img src="{investments_src}" width="34" height="34" alt="" style="display:block;width:34px;height:34px;margin:0 auto 8px;border:0;"><div style="font-family:Arial,Helvetica,sans-serif;font-size:12px;line-height:1.35;font-weight:600;color:#F4FBFF;">Your<br>Investments</div>
</td>
<td width="8" style="width:8px;font-size:1px;line-height:1px;">&nbsp;</td>
<td width="33.33%" align="center" valign="top" style="width:33.33%;padding:11px 4px 12px;border:1px solid #164A62;border-radius:12px;background:#041522;">
<img src="{performance_src}" width="34" height="34" alt="" style="display:block;width:34px;height:34px;margin:0 auto 8px;border:0;"><div style="font-family:Arial,Helvetica,sans-serif;font-size:12px;line-height:1.35;font-weight:600;color:#F4FBFF;">Performance<br>Insights</div>
</td>
<td width="8" style="width:8px;font-size:1px;line-height:1px;">&nbsp;</td>
<td width="33.33%" align="center" valign="top" style="width:33.33%;padding:11px 4px 12px;border:1px solid #164A62;border-radius:12px;background:#041522;">
<img src="{security_src}" width="34" height="34" alt="" style="display:block;width:34px;height:34px;margin:0 auto 8px;border:0;"><div style="font-family:Arial,Helvetica,sans-serif;font-size:12px;line-height:1.35;font-weight:600;color:#F4FBFF;">Account<br>Security</div>
</td>
</tr></table>
</td></tr>
<tr><td align="center" style="padding:0 24px 23px;background:#020A13;">
<table role="presentation" cellspacing="0" cellpadding="0" border="0" style="margin:0 auto;border-collapse:separate;"><tr><td align="center" bgcolor="#20DDF4" style="background:#20DDF4;border-radius:9px;padding:15px 24px;">
<a href="{safe_home}" style="display:inline-block;font-family:Arial,Helvetica,sans-serif;font-size:14px;line-height:1.25;font-weight:800;letter-spacing:.15px;color:#03111B;text-decoration:none;white-space:nowrap;">ENTER YOUR DASHBOARD&nbsp;&nbsp; &#8594;</a>
</td></tr></table>
</td></tr>
<tr><td align="center" style="padding:0 24px 0;background:#020A13;">
<div style="height:1px;background:#16445B;font-size:1px;line-height:1px;">&nbsp;</div>
</td></tr>
<tr><td align="center" style="padding:15px 20px 0;background:#020A13;">
<p style="margin:0 0 6px;font-family:Arial,Helvetica,sans-serif;font-size:10px;line-height:1.5;font-weight:800;letter-spacing:3px;color:#EAF7FC;">CAPE OREO INVESTING</p>
<p style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:11px;line-height:1.55;font-style:italic;color:#B8D1DE;">Global markets. Disciplined investing.</p>
</td></tr>
<tr><td align="center" style="padding:0;background:#020A13;"><img src="{wave_src}" width="620" alt="" style="display:block;width:100%;max-width:620px;height:auto;border:0;outline:none;text-decoration:none;"></td></tr>
</table></td></tr></table>
</body></html>"""
    else:
        html_body = f"""<!doctype html>
    <html lang="en">
    <head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><title>Welcome to Cape Oreo Investing</title></head>
    <body style="margin:0;padding:28px 12px;background:{bg};font-family:Arial,Helvetica,sans-serif;color:{ink};">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="border-collapse:collapse;"><tr><td align="center">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;max-width:640px;background:{surface};border:1px solid {border};border-radius:18px;border-collapse:separate;overflow:hidden;">
    <tr><td align="center" style="padding:32px 26px 24px;background:{surface};">
    <div style="font-size:29px;line-height:1.15;font-weight:800;letter-spacing:1.4px;color:{ink};">CAPE OREO</div>
    <div style="padding-top:7px;font-size:14px;line-height:1.3;font-weight:700;letter-spacing:3px;color:{accent};">INVESTING</div>
    <div style="margin:19px auto 0;width:64px;height:2px;background:{accent};font-size:1px;line-height:1px;">&nbsp;</div>
    </td></tr>
    <tr><td style="padding:26px 30px 10px;">
    <p style="margin:0 0 12px;font-size:13px;line-height:1.4;font-weight:700;letter-spacing:1.8px;text-transform:uppercase;color:{accent};">A warm welcome</p>
    <h1 style="margin:0 0 20px;font-size:30px;line-height:1.22;font-weight:700;color:{ink};">Welcome to Cape Oreo Investing.</h1>
    <p style="margin:0 0 16px;font-size:17px;line-height:1.6;color:{ink};">Hello {safe_name},</p>
    <p style="margin:0 0 18px;font-size:16px;line-height:1.7;color:{muted};">Your email address has been verified and your first sign-in is complete. We're pleased to welcome you to Cape Oreo Investing.</p>
    <h2 style="margin:22px 0 9px;font-size:19px;line-height:1.35;color:{ink};">Your deposit wallet</h2>
    <p style="margin:0 0 16px;font-size:15px;line-height:1.7;color:{muted};">Once your deposit wallet has been assigned to your account, you can find its deposit address in the <strong style="color:{ink};">Deposit</strong> section of your dashboard. After a crypto deposit is received and the required blockchain network confirmations are completed, it is normally credited to your account within <strong style="color:{ink};">30 minutes</strong>. Timing can vary with network congestion or additional security checks.</p>
    <h2 style="margin:22px 0 9px;font-size:19px;line-height:1.35;color:{ink};">Withdrawals</h2>
    <p style="margin:0 0 22px;font-size:15px;line-height:1.7;color:{muted};">You can also submit a withdrawal request from your dashboard. Withdrawal requests can be reviewed and approved within <strong style="color:{ink};">one hour</strong>, subject to account verification, available balance, security checks and network conditions.</p>
    <table role="presentation" cellspacing="0" cellpadding="0" border="0" style="margin:0 auto 24px;border-collapse:separate;"><tr><td align="center" bgcolor="{button}" style="border-radius:999px;padding:15px 24px;"><a href="{safe_home}" style="display:inline-block;color:{button_ink};text-decoration:none;font-size:15px;line-height:1.3;font-weight:700;">Open Your Dashboard</a></td></tr></table>
    <p style="margin:0 0 24px;font-size:14px;line-height:1.65;color:{muted};">Explore market information and account tools at your own pace. Market information is general information, not personal investment advice.</p>
    </td></tr>
    <tr><td style="padding:0 30px;"><div style="height:1px;background:{border};font-size:1px;line-height:1px;">&nbsp;</div></td></tr>
    <tr><td align="center" style="padding:22px 26px 28px;">
    <p style="margin:0 0 7px;font-size:14px;line-height:1.5;font-weight:700;color:{ink};">Cape Oreo Investing</p>
    <p style="margin:0;font-size:13px;line-height:1.5;color:{muted};">Clear information. Informed decisions.</p>
    </td></tr>
    </table></td></tr></table>
    </body></html>"""
    return subject, text_body, html_body


def _claim_first_login(email):
    """Atomically record the first successful, verified sign-in for one account."""
    db = get_db()
    try:
        row = db.execute(
            "UPDATE users SET first_login_at=? WHERE email=? AND first_login_at IS NULL AND email_verified=1 AND status='Success' RETURNING name",
            (now_iso(), str(email or "").strip().lower()),
        ).fetchone()
        db.commit()
        return row
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def _send_welcome_email(to, name):
    """Send only after the first verified sign-in, when an owner activates a template."""
    try:
        if _owner_setting_get("welcome_email_active") != "1":
            return {"email_sent": False, "attempted": False, "provider": "not_sent", "reason": "Welcome email is not activated."}
        template_id = _owner_setting_get("welcome_email_template") or "future-capital"
        subject, text_body, html_body = _welcome_email_content(name, template_id)
        result = send_email(to, subject, text_body, html_body=html_body)
        result["attempted"] = True
        result["template_id"] = template_id
        return result
    except Exception as exc:
        return {"email_sent": False, "attempted": True, "provider": "welcome_email", "reason": f"{type(exc).__name__}: {str(exc)[:200]}"}


# --- Email: Gmail API over HTTPS by default; SMTP is an explicit fallback only. ---
def _google_oauth_access_token():
    client_id = os.environ.get("GMAIL_CLIENT_ID", "").strip()
    client_secret = os.environ.get("GMAIL_CLIENT_SECRET", "").strip()
    refresh_token = os.environ.get("GMAIL_REFRESH_TOKEN", "").strip()
    if not (client_id and client_secret and refresh_token):
        return None, {
            "email_sent": False,
            "provider": "gmail_api",
            "reason": "Gmail API is not fully configured. Set GMAIL_CLIENT_ID, GMAIL_CLIENT_SECRET and GMAIL_REFRESH_TOKEN in Render."
        }

    form = urllib.parse.urlencode({
        "client_id": client_id,
        "client_secret": client_secret,
        "refresh_token": refresh_token,
        "grant_type": "refresh_token",
    }).encode("utf-8")
    request = urllib.request.Request(
        "https://oauth2.googleapis.com/token",
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            payload = json.loads(response.read().decode("utf-8"))
        access_token = payload.get("access_token")
        if not access_token:
            return None, {"email_sent": False, "provider": "gmail_api", "reason": "Google token response did not contain an access token."}
        return access_token, None
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read().decode("utf-8", "replace"))
            err = detail.get("error_description") or detail.get("error") or "Google rejected the refresh-token request."
        except Exception:
            err = "Google rejected the refresh-token request."
        return None, {"email_sent": False, "provider": "gmail_api", "reason": f"Google OAuth token exchange failed (HTTP {e.code}): {str(err)[:300]}"}
    except Exception as e:
        return None, {"email_sent": False, "provider": "gmail_api", "reason": f"Could not reach Google OAuth over HTTPS: {type(e).__name__}: {str(e)[:250]}"}


def _send_via_gmail_api(to, subject, body, html_body=None):
    sender = (os.environ.get("GMAIL_SENDER", "") or os.environ.get("SMTP_USER", "")).strip()
    if not sender:
        return {"email_sent": False, "provider": "gmail_api", "reason": "Set GMAIL_SENDER to the Gmail address that authorized the OAuth client."}
    access_token, token_error = _google_oauth_access_token()
    if token_error:
        return token_error
    try:
        from email.utils import formataddr
        msg = EmailMessage()
        display_name = os.environ.get("FROM_NAME", "Cape Oreo Investing").strip()
        msg["From"] = formataddr((display_name, sender)) if display_name else sender
        msg["To"] = to
        msg["Subject"] = subject
        msg.set_content(body)
        if html_body:
            msg.add_alternative(html_body, subtype="html")
        raw_message = base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii").rstrip("=")
        payload = json.dumps({"raw": raw_message}).encode("utf-8")
        request = urllib.request.Request(
            "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
            data=payload,
            headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=20) as response:
            result = json.loads(response.read().decode("utf-8"))
        return {
            "email_sent": True,
            "provider": "gmail_api",
            "provider_message_id": result.get("id", ""),
            "provider_thread_id": result.get("threadId", ""),
            "detail": "Gmail API accepted the message for sending. Inbox delivery is not independently confirmed."
        }
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read().decode("utf-8", "replace"))
            error = detail.get("error", {})
            reason = error.get("message") if isinstance(error, dict) else str(error)
            status = error.get("status") if isinstance(error, dict) else ""
            reason = reason or "Gmail API rejected the message."
        except Exception:
            reason, status = "Gmail API rejected the message.", ""
        return {"email_sent": False, "provider": "gmail_api", "reason": f"Gmail API send failed (HTTP {e.code}{', ' + status if status else ''}): {str(reason)[:300]}"}
    except Exception as e:
        return {"email_sent": False, "provider": "gmail_api", "reason": f"Gmail API request failed: {type(e).__name__}: {str(e)[:250]}"}


def send_email(to, subject, body, html_body=None):
    provider = os.environ.get("EMAIL_PROVIDER", "gmail_api").strip().lower()
    if provider == "gmail_api":
        return _send_via_gmail_api(to, subject, body, html_body=html_body)
    if provider != "smtp":
        return {"email_sent": False, "provider": provider, "reason": "Unsupported EMAIL_PROVIDER. Use gmail_api or smtp."}

    host = os.environ.get("SMTP_HOST", "")
    if not host:
        return {"email_sent": False, "provider": "smtp", "reason": "SMTP is not configured."}
    try:
        smtp_user = os.environ.get("SMTP_USER", "")
        from_addr = os.environ.get("SMTP_FROM", "") or smtp_user or SUPPORT_EMAIL
        msg = EmailMessage(); msg["From"] = from_addr; msg["To"] = to; msg["Subject"] = subject
        msg.set_content(body)
        if html_body:
            msg.add_alternative(html_body, subtype="html")
        port = int(os.environ.get("SMTP_PORT", "587") or "587")
        use_ssl = os.environ.get("SMTP_USE_SSL", "").lower() in ("1", "true", "yes") or port == 465
        use_tls = os.environ.get("SMTP_USE_TLS", "").lower() not in ("0", "false", "no")
        if use_ssl:
            with smtplib.SMTP_SSL(host, port, timeout=15) as s:
                s.ehlo()
                if smtp_user:
                    s.login(smtp_user, os.environ.get("SMTP_PASS", ""))
                s.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=15) as s:
                s.ehlo()
                if use_tls:
                    s.starttls()
                    s.ehlo()
                if smtp_user:
                    s.login(smtp_user, os.environ.get("SMTP_PASS", ""))
                s.send_message(msg)
        return {"email_sent": True, "provider": "smtp"}
    except Exception as e:
        return {"email_sent": False, "provider": "smtp", "reason": f"{type(e).__name__}: {str(e)[:250]}"}

def _log_email_delivery(event, result):
    """Log provider outcomes without recipient addresses, bodies, links or secrets."""
    result = result if isinstance(result, dict) else {}
    provider = re.sub(r"[^a-z0-9_-]", "", str(result.get("provider", "unknown")).lower())[:32] or "unknown"
    message_id_present = bool(result.get("provider_message_id"))
    if result.get("email_sent"):
        print("[email] %s_accepted provider=%s message_id_present=%s" % (
            event, provider, message_id_present
        ), flush=True)
        return
    reason = str(result.get("reason", "unspecified provider failure"))
    reason = re.sub(r"(?i)\b(access_token|refresh_token|client_secret|password|authorization|token)\b\s*[:=]\s*[^,\s]+", r"\1=[redacted]", reason)
    print("[email] %s_failed provider=%s reason=%s" % (
        event, provider, reason[:280]
    ), flush=True)


def email_provider_configured():
    """Check required mail settings without exposing secret values or sending mail."""
    provider = os.environ.get("EMAIL_PROVIDER", "gmail_api").strip().lower()
    if provider == "gmail_api":
        credentials_ready = all(os.environ.get(key, "").strip() for key in (
            "GMAIL_CLIENT_ID", "GMAIL_CLIENT_SECRET", "GMAIL_REFRESH_TOKEN"
        ))
        sender_ready = bool((os.environ.get("GMAIL_SENDER", "") or os.environ.get("SMTP_USER", "")).strip())
        return credentials_ready and sender_ready
    if provider == "smtp":
        return all(os.environ.get(key, "").strip() for key in ("SMTP_HOST", "SMTP_USER", "SMTP_PASS"))
    return False


def fetch_json(url, timeout=12, headers=None):
    req = urllib.request.Request(url, headers=headers or {"User-Agent": "CapeOreo/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "ignore"))

def market_cached(key, ttl, fn):
    now = time.time()
    if key in MARKET_CACHE and MARKET_CACHE[key][0] > now:
        return MARKET_CACHE[key][1]
    data = fn()
    MARKET_CACHE[key] = (now + ttl, data)
    return data

def tronscan_tx(tx_hash):
    url = f"https://apilist.tronscanapi.com/api/transaction-info?hash={urllib.parse.quote(tx_hash)}"
    try:
        d = fetch_json(url, timeout=15)
        if isinstance(d, dict):
            d["_unavailable"] = False
            return d
        return {"_unavailable": False, "raw": d}
    except Exception as e:
        # v12: network failure is NOT "not found". Caller must treat it as unavailable -> Pending, not as a rejection.
        return {"error": str(e), "_unavailable": True}


def _email_is_verified(email):
    try:
        db = get_db()
        row = db.execute("SELECT email_verified FROM users WHERE email=?", (str(email or "").lower().strip(),)).fetchone()
        db.close()
        return bool(row and row["email_verified"])
    except Exception:
        return False

def _configured_deposit_wallet(currency, network):
    """Return the configured receiving address for an exact asset/network pair."""
    try:
        db = get_db()
        row = db.execute("SELECT data FROM collections WHERE collection='cape-oreo-wallets' ORDER BY created_at DESC LIMIT 1").fetchone()
        db.close()
        if not row:
            return ""
        payload = json.loads(row["data"] or "{}")
        wallets = payload.get("value", []) if isinstance(payload, dict) else []
        for wallet in wallets if isinstance(wallets, list) else []:
            if not isinstance(wallet, dict):
                continue
            if not wallet.get("enabled", True):
                continue
            if str(wallet.get("symbol", "")).upper() == str(currency or "").upper() and str(wallet.get("network", "")).upper() == str(network or "").upper():
                return str(wallet.get("address", "") or "").strip()
    except Exception:
        return ""
    return ""

def _mirror_collection_to_canonical(coll, val, idem_key=""):
    """Mirror frontend collection writes to canonical tables.

    Financial safety rule: a transaction hash or explorer success flag is not
    proof that the correct asset, amount and recipient were received. Deposits
    therefore remain Pending until an owner explicitly attests to the exact
    transaction details in the Owner Portal. Withdrawals also remain Pending
    until an owner records the payout hash and attests to recipient/amount.
    """
    try:
        if not isinstance(val, dict):
            return (True, "")
        if coll == "cape-oreo-deposits":
            if not ENABLE_DEPOSITS:
                return (False, "Deposits are disabled until a compliant receiving and settlement integration is enabled.")
            email = str(val.get("email", "") or "").lower().strip()
            try:
                amt = float(val.get("amount", 0) or 0)
            except Exception:
                amt = 0
            tx = str(val.get("txHash", "") or val.get("tx_hash", "") or val.get("hash", "") or "").strip()
            cur = str(val.get("currency", "USDT") or "USDT")
            net = str(val.get("network", "TRC20") or "TRC20")
            if not email or amt <= 0 or not tx:
                return (False, "Deposit needs email, amount and transaction hash")
            if not _email_is_verified(email):
                return (False, "Verify your email before submitting a deposit")
            db = get_db()
            ex = db.execute("SELECT id FROM deposits WHERE tx_hash=?", (tx,)).fetchone()
            if ex:
                db.close()
                return (True, "")
            expected = _configured_deposit_wallet(cur, net)
            did = "dep-" + secrets.token_hex(8)
            db.execute(
                "INSERT INTO deposits (id,email,amount,currency,network,tx_hash,expected_wallet,status,created_at,credited_at,verified_by_owner) VALUES (?,?,?,?,?,?,?,?,?,?,0)",
                (did, email, amt, cur, net, tx, expected, "Pending", now_iso(), None),
            )
            db.commit()
            db.close()
            _set_collection_status("cape-oreo-deposits", [tx, str(val.get("reference", ""))], {"status": "Pending", "expected_wallet": expected})
            _set_collection_status("cape-oreo-transactions", [tx, str(val.get("reference", ""))], {"status": "Pending"})
            return (True, "")
        elif coll == "cape-oreo-withdrawals":
            if not ENABLE_WITHDRAWALS:
                return (False, "Withdrawals are disabled until a compliant payout and settlement integration is enabled.")
            email = str(val.get("email", "") or "").lower().strip()
            try:
                amt = float(val.get("amount", 0) or 0)
            except Exception:
                amt = 0
            wallet = str(val.get("toAddress", "") or val.get("address", "") or val.get("wallet_address", "") or val.get("walletAddress", "") or "").strip()
            cur = str(val.get("currency", "USDT") or "USDT")
            net = str(val.get("network", "") or "")
            if not email or amt <= 0 or not wallet:
                return (False, "Withdrawal needs email, amount and wallet address")
            if not _email_is_verified(email):
                return (False, "Verify your email before requesting a withdrawal")
            ref = str(val.get("reference", "") or val.get("idempotency_key", "") or idem_key or "")
            wid = "wd-" + hashlib.sha256(ref.encode()).hexdigest()[:16] if ref else "wd-" + secrets.token_hex(8)
            db = get_db()
            ex = db.execute("SELECT id FROM withdrawals WHERE id=?", (wid,)).fetchone()
            if ex:
                db.close()
                return (True, "")
            db.close()
            bal = compute_balances(email)
            if amt > float(bal.get("available", 0) or 0):
                return (False, f"Insufficient balance - available is ${float(bal.get('available', 0)):,.2f} after pending withdrawals.")
            db = get_db()
            db.execute(
                "INSERT INTO withdrawals (id,email,amount,currency,wallet_address,network,status,created_at,verified_by_owner) VALUES (?,?,?,?,?,?,?,?,0)",
                (wid, email, amt, cur, wallet, net, "Pending", now_iso()),
            )
            db.commit()
            db.close()
            return (True, "")
        elif coll == "cape-oreo-kyc":
            return (False, "Identity verification is disabled until a secure verification provider and privacy controls are configured.")
        elif coll == "cape-oreo-contact-messages":
            name = str(val.get("name", "") or "").strip()
            email = str(val.get("email", "") or "").lower().strip()
            msg = str(val.get("message", "") or val.get("msg", "") or "").strip()
            if not name or not re.match(r"\S+@\S+\.\S+", email) or not msg:
                return (False, "Contact needs name, valid email and message")
            db = get_db()
            ex = db.execute("SELECT id FROM contact_tickets WHERE email=? AND message=? AND created_at >= ?", (email, msg, (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat())).fetchone()
            if ex:
                db.close()
                return (True, "")
            tid = "tick-" + secrets.token_hex(8)
            db.execute("INSERT INTO contact_tickets (id,name,email,message,created_at) VALUES (?,?,?,?,?)", (tid, name, email, msg, now_iso()))
            db.commit()
            db.close()
            return (True, "")
    except Exception as e:
        return (False, str(e))
    return (True, "")

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _origin_is_trusted(self, origin):
        if not origin:
            return True
        if origin == "null":
            return False
        try:
            parsed = urllib.parse.urlsplit(origin)
            if parsed.scheme not in ("https", "http") or not parsed.netloc:
                return False
            if parsed.path not in ("", "/") or parsed.query or parsed.fragment or parsed.username or parsed.password:
                return False
            canonical = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
            return canonical in {str(item).rstrip("/") for item in CORS_ORIGINS}
        except (TypeError, ValueError):
            return False

    def _request_guard(self, method):
        """Central fail-closed checks applied before any API route reads a body."""
        allowed_methods = {"GET", "POST", "PUT", "DELETE", "OPTIONS"}
        if method not in allowed_methods:
            return (405, "Method not allowed")
        origin = self.headers.get("Origin", "")
        if not H._origin_is_trusted(self, origin):
            return (403, "Request origin is not trusted")
        if method in {"POST", "PUT", "DELETE"}:
            fetch_site = (self.headers.get("Sec-Fetch-Site", "") or "").strip().lower()
            # The customer frontend is hosted on workers.dev while this API is
            # hosted on onrender.com. Browser requests between those distinct
            # sites are legitimately tagged cross-site. The exact Origin
            # allowlist above is the authorization boundary: untrusted origins
            # are rejected before this check. Still fail closed for a
            # cross-site state-changing request that omits Origin entirely.
            if fetch_site == "cross-site" and not origin:
                return (403, "Cross-site state-changing requests are not allowed")
        if method in {"POST", "PUT"}:
            transfer_encoding = (self.headers.get("Transfer-Encoding", "") or "").strip().lower()
            if transfer_encoding and transfer_encoding != "identity":
                return (400, "Transfer-encoded request bodies are not supported")
            raw_length = self.headers.get("Content-Length", "0") or "0"
            try:
                length = int(raw_length)
            except (TypeError, ValueError):
                return (400, "Invalid Content-Length")
            if length < 0:
                return (400, "Invalid Content-Length")
            if length > 1024 * 1024:
                return (413, "Request body too large")
            if length and (self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json"):
                return (415, "Content-Type must be application/json")
        return None

    def _cors(self):
        origin = self.headers.get("Origin", "")
        if origin and H._origin_is_trusted(self, origin):
            self.send_header("Access-Control-Allow-Origin", origin.rstrip("/"))
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.send_header("Access-Control-Max-Age", "600")
        self.send_header("Vary", "Origin")
    def _security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        # Do not use includeSubDomains on the shared onrender.com or workers.dev domains.
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Request-ID", getattr(self, "_request_id", ""))
    def _json(self, code, obj, extra_headers=None):
        body = json.dumps(obj).encode()
        self.send_response(code); self._cors()
        self.send_header("Content-Type", "application/json; charset=utf-8"); self.send_header("Content-Length", str(len(body)))
        self._security_headers()
        for header_name, header_value in (extra_headers or []):
            self.send_header(str(header_name), str(header_value))
        self.end_headers(); self.wfile.write(body)
    def do_OPTIONS(self):
        self._request_id = secrets.token_hex(12)
        rejection = H._request_guard(self, "OPTIONS")
        if rejection:
            return self._json(rejection[0], {"error": rejection[1], "request_id": self._request_id})
        self.send_response(204); self._cors(); self._security_headers(); self.send_header("Content-Length", "0"); self.end_headers()
    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n < 0 or n > 1024 * 1024:
            raise ValueError("Request body too large")
        raw = self.rfile.read(n) if n else b""
        if not raw:
            return {}
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("Request body must be valid JSON")
        if not isinstance(value, dict):
            raise ValueError("Request body must be a JSON object")
        return value

    def _fystack_webhook(self, body):
        # Fystack server-to-server ingress. Signed events are minimized and
        # deduplicated. BTC settlement runs only behind three independent flags.
        workspace_id = os.environ.get("FYSTACK_WORKSPACE_ID", "").strip()
        public_key = os.environ.get("FYSTACK_WEBHOOK_PUBLIC_KEY", "").strip()
        if not workspace_id or not public_key:
            return self._json(503, {"error": "Fystack webhook verification is not configured"})
        signature = self.headers.get("x-webhook-signature", "")
        event_header = self.headers.get("x-webhook-event", "")
        if not signature or not event_header:
            return self._json(400, {"error": "Fystack webhook signature and event headers are required"})
        if not verify_fystack_webhook(body, signature, public_key):
            return self._json(401, {"error": "Invalid Fystack webhook signature"})

        db = None
        try:
            db = get_db()
            result = store_verified_webhook(db, workspace_id, body, event_header)
            db.close()
            db = None
            settlement = None
            settlement_active = bool(ENABLE_FYSTACK_BTC_DEPOSITS and ENABLE_FYSTACK_BTC_SETTLEMENT)
            if settlement_active and body.get("event") == "deposit.confirmed":
                settlement_db = None
                try:
                    settlement_db = get_db()
                    _event_data = body.get("payload") if isinstance(body.get("payload"), dict) else {}
                    _event_asset = _event_data.get("asset") if isinstance(_event_data.get("asset"), dict) else {}
                    _event_network = _event_data.get("network") if isinstance(_event_data.get("network"), dict) else {}
                    _event_symbol = str(_event_asset.get("symbol") or "").upper()
                    _event_network_code = str(_event_network.get("internal_code") or "").upper()
                    # Some provider webhook versions emit only provider IDs, without
                    # nested asset/network labels. Resolve the exact verified address
                    # binding before choosing which precision-specific ledger to use.
                    if not _event_symbol or not _event_network_code:
                        _event_data = body.get("payload") if isinstance(body.get("payload"), dict) else {}
                        _event_wallet = _event_data.get("wallet") if isinstance(_event_data.get("wallet"), dict) else {}
                        _wallet_id = str(_event_data.get("wallet_id") or _event_wallet.get("id") or "")
                        _asset_id = str(_event_data.get("asset_id") or _event_asset.get("id") or "")
                        _network_id = str(_event_data.get("network_id") or _event_asset.get("network_id") or _event_network.get("id") or "")
                        _catalog_db = get_db()
                        try:
                            _catalog_row = _catalog_db.execute(
                                """SELECT network_code,asset_symbol FROM fystack_deposit_addresses
                                   WHERE workspace_id=? AND provider_asset_id=?
                                     AND provider_network_id=? AND status='active'
                                     AND wallet_binding_id IN (
                                       SELECT id FROM fystack_wallet_bindings
                                       WHERE workspace_id=? AND provider_wallet_id=?
                                         AND ownership_status='verified'
                                     )
                                   LIMIT 1""",
                                (workspace_id,_asset_id,_network_id,workspace_id,_wallet_id),
                            ).fetchone()
                        finally:
                            _catalog_db.close()
                        if _catalog_row:
                            _event_network_code = str(_catalog_row["network_code"] or "").upper()
                            _event_symbol = str(_catalog_row["asset_symbol"] or "").upper()
                    if _event_symbol == "BTC" or _event_network_code == "BTC_MAINNET":
                        settlement = settle_confirmed_btc_deposit(settlement_db, workspace_id, body)
                    else:
                        settlement = settle_confirmed_multichain_deposit(settlement_db, workspace_id, body)
                    settlement_db.close()
                    settlement_db = None
                except FystackWebhookIdempotencyConflict:
                    if settlement_db:
                        try: settlement_db.rollback(); settlement_db.close()
                        except Exception: pass
                    return self._json(409, {"error": "Fystack asset ledger idempotency conflict"})
                except Exception:
                    if settlement_db:
                        try: settlement_db.rollback(); settlement_db.close()
                        except Exception: pass
                    return self._json(503, {"error": "Confirmed Fystack deposit could not be safely reconciled; provider retry is required"})
        except FystackWebhookPayloadError as exc:
            if db:
                try: db.close()
                except Exception: pass
            return self._json(400, {"error": str(exc)})
        except FystackWebhookIdempotencyConflict:
            if db:
                try: db.close()
                except Exception: pass
            return self._json(409, {"error": "Fystack webhook idempotency conflict"})
        except Exception:
            if db:
                try: db.rollback(); db.close()
                except Exception: pass
            return self._json(503, {"error": "Fystack webhook inbox is temporarily unavailable"})

        return self._json(200, {
            "ok": True,
            "received": True,
            "duplicate": result["duplicate"],
            "processing_status": (
                "processed" if settlement and settlement.get("settled")
                else "ignored" if settlement and not settlement.get("settled")
                else "received"
            ),
            "btc_settlement": settlement,
        })

    def _auth_email(self):
        h = self.headers.get("Authorization", "")
        if not h.startswith("Bearer "):
            return None
        verified = _verify_user_token(h[7:].strip())
        if not verified:
            return None
        email, token_version = verified
        try:
            db = get_db()
            row = db.execute("SELECT email_verified,status,session_version FROM users WHERE email=?", (email,)).fetchone()
            db.close()
            if not row or not bool(row["email_verified"]) or row["status"] in ("Deactivated", "Pending", "Rejected"):
                return None
            if token_version != int(row["session_version"] or 0):
                return None
            return email
        except Exception:
            try: db.close()
            except Exception: pass
            return None
    def _cookie_value(self, name):
        for part in (self.headers.get("Cookie", "") or "").split(";"):
            key, sep, value = part.strip().partition("=")
            if sep and key == name:
                return value.strip()
        return ""

    def _require_owner(self, body):
        if not owner_hash():
            return (False, {"error": "Owner not configured. Set OWNER_HASH or OWNER_PASSCODE on Render."})
        # Only the new Secure, HttpOnly owner cookie is accepted. The v2
        # binding also rejects tokens issued before the cookie-only rollout.
        given = str(self._cookie_value(OWNER_COOKIE_NAME) or "").strip()
        if not given:
            return (False, {"error": "Owner session required. Unlock the owner portal again."})
        if not verify_owner_token(given, "owner"):
            return (False, {"error": "Owner session expired or invalid. Unlock the owner portal again."})
        return (True, None)

    def _require_editor_session(self, body):
        # The Visual Editor has a separate privilege boundary. An Owner Portal
        # cookie must never silently unlock the editor; the editor cookie is
        # issued only after an explicit passcode + TOTP verification with
        # scope="editor".
        editor_token = str(self._cookie_value(EDITOR_COOKIE_NAME) or "").strip()
        if editor_token and verify_owner_token(editor_token, "editor"):
            return (True, None)
        return (False, {"error": "Editor session required. Unlock the Visual Editor with owner passcode and authenticator."})
    def _audit(self, actor, action, target, detail, ip=""):
        try:
            db = get_db(); db.execute("INSERT INTO audit_log (id,actor,action,target,detail,ip,created_at) VALUES (?,?,?,?,?,?,?)", ("aud-" + secrets.token_hex(8), str(actor or ""), str(action or ""), str(target or ""), str(detail or "")[:2000], str(ip or ""), now_iso())); db.commit(); db.close()
        except Exception:
            pass
    def _audit_in_transaction(self, db, actor, action, target, detail, ip=""):
        """Write a mandatory audit event inside the caller's database transaction.

        Critical owner account actions use this instead of the best-effort _audit()
        helper so an audit failure rolls back the corresponding account change.
        This method deliberately does not commit or close the supplied connection.
        """
        db.execute(
            "INSERT INTO audit_log (id,actor,action,target,detail,ip,created_at) VALUES (?,?,?,?,?,?,?)",
            (
                "aud-" + secrets.token_hex(8),
                str(actor or ""),
                str(action or ""),
                str(target or ""),
                str(detail or "")[:2000],
                str(ip or ""),
                now_iso(),
            ),
        )
    def _captcha_new(self):
        a = secrets.randbelow(9) + 1; b = secrets.randbelow(9) + 1
        cid = "cap-" + secrets.token_hex(8)
        db = get_db(); db.execute("INSERT INTO captcha_challenges (id,answer,expires_at,created_at) VALUES (?,?,?,?)", (cid, str(a+b), time.time()+600, now_iso())); db.commit(); db.close()
        return {"captcha_id": cid, "question": f"{a} + {b} = ?", "hint": "Human check - solve the addition"}
    def _captcha_ok(self, body):
        cid = str(body.get("captcha_id","") or ""); ans = str(body.get("captcha_answer","") or body.get("captcha","") or "").strip()
        if not cid or not ans:
            # v12: captcha is required. Skipping it when the client omits it defeats the check.
            # Frontend fetches /api/captcha before register and sends captcha_id + captcha_answer.
            return False
        db = get_db(); row = db.execute("SELECT * FROM captcha_challenges WHERE id=?", (cid,)).fetchone(); db.close()
        if not row or row["expires_at"] < time.time():
            # Expired or unknown challenge: clean it up so it cannot be reused.
            try:
                db = get_db(); db.execute("DELETE FROM captcha_challenges WHERE id=?", (cid,)); db.commit(); db.close()
            except Exception: pass
            return False
        ok = hmac.compare_digest(str(ans), str(row["answer"]))
        if ok:
            # Correct answer: consume the challenge so it cannot be replayed.
            db = get_db(); db.execute("DELETE FROM captcha_challenges WHERE id=?", (cid,)); db.commit(); db.close()
        # Wrong answer: KEEP the challenge. The user can retry with the same question
        # instead of being forced to re-solve. Rate limiting on /api/register is the
        # brute-force protection; deleting on a wrong answer made every failed
        # registration (e.g. duplicate email) burn the captcha and block the retry.
        return ok
    def _is_locked(self, email):
        # v12: real lockout. 5 failed logins in the last 15 minutes locks the account for 15 minutes.
        # failed_logins.created_at is ISO UTC; compare lexicographically (same format, same tz).
        try:
            from datetime import timedelta
            cutoff = (datetime.now(timezone.utc) - timedelta(minutes=15)).isoformat()
            db = get_db()
            c = db.execute("SELECT COUNT(*) cc FROM failed_logins WHERE email=? AND created_at > ?", (email.lower(), cutoff)).fetchone()
            db.close()
            return bool(c and int(c["cc"] or 0) >= 5)
        except Exception:
            return False
    def _clear_failed_logins(self, email):
        try:
            db = get_db(); db.execute("DELETE FROM failed_logins WHERE email=?", (email.lower(),)); db.commit(); db.close()
        except Exception:
            pass
    def _ip(self):
        # Render appends the connecting client address to X-Forwarded-For. Use the
        # rightmost valid address, not the leftmost client-supplied value, which is spoofable.
        forwarded = []
        for value in (self.headers.get_all("X-Forwarded-For", []) or []):
            forwarded.extend(part.strip() for part in value.split(",") if part.strip())
        for candidate in reversed(forwarded):
            try:
                return str(ipaddress.ip_address(candidate))
            except ValueError:
                continue
        try:
            return str(ipaddress.ip_address(self.client_address[0]))
        except Exception:
            return "unknown"

    def do_GET(self): self._route("GET")
    def do_POST(self): self._route("POST")
    def do_PUT(self): self._route("PUT")
    def do_DELETE(self): self._route("DELETE")

    def _route(self, method):
        self._request_id = secrets.token_hex(12)
        rejection = H._request_guard(self, method)
        if rejection:
            return self._json(rejection[0], {"error": rejection[1], "request_id": self._request_id})
        if len(self.path) > 4096 or any(ord(char) < 32 for char in self.path):
            return self._json(400, {"error": "Invalid request target", "request_id": self._request_id})
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = urllib.parse.parse_qs(parsed.query)
        try:
            body = self._body() if method in ("POST", "PUT") else {}
            if path == "/api/webhooks/fystack" and method == "POST":
                return self._fystack_webhook(body)
            if path == "/api/crypto/withdrawal-addresses" and method == "GET":
                _email = self._auth_email()
                if not _email:
                    return self._json(401, {"ok": False, "error": "Login required"})
                _db = None
                try:
                    _db = get_db()
                    _user = _db.execute(
                        "SELECT id FROM users WHERE LOWER(email)=? AND email_verified=1 AND status='Success'",
                        (_email.lower(),),
                    ).fetchone()
                    if not _user:
                        _db.close()
                        return self._json(404, {"ok": False, "error": "Customer account not found"})
                    _rows = _db.execute(
                        """SELECT id,provider_asset_id,symbol,provider_network_id,network_code,
                                  network_name,address_type,label,address,created_at
                           FROM crypto_withdrawal_addresses
                           WHERE user_id=? ORDER BY symbol,network_name,label""",
                        (str(_user["id"]),),
                    ).fetchall()
                    _db.close()
                    return self._json(200, {"ok": True, "addresses": [dict(row) for row in _rows]})
                except Exception:
                    if _db:
                        try: _db.close()
                        except Exception: pass
                    return self._json(503, {"ok": False, "error": "Saved withdrawal addresses are temporarily unavailable."})

            if path == "/api/crypto/withdrawal-addresses" and method == "POST":
                _email = self._auth_email()
                if not _email:
                    return self._json(401, {"ok": False, "error": "Login required"})
                if not _email_is_verified(_email):
                    return self._json(403, {"ok": False, "error": "Verify your email before saving a withdrawal address."})
                _asset_id = str(body.get("asset_id", "") or "").strip()
                _network_id = str(body.get("network_id", "") or "").strip()
                _symbol = str(body.get("symbol", "") or "").strip().upper()
                _address = str(body.get("address", "") or "").strip()
                _label = str(body.get("label", "") or "").strip()[:60] or "My wallet"
                _uuid_pattern = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
                if not re.fullmatch(_uuid_pattern, _asset_id) or not re.fullmatch(_uuid_pattern, _network_id):
                    return self._json(400, {"ok": False, "error": "Select a supported asset and network."})
                _db = None
                try:
                    _db = get_db()
                    _user = _db.execute(
                        "SELECT id FROM users WHERE LOWER(email)=? AND email_verified=1 AND status='Success'",
                        (_email.lower(),),
                    ).fetchone()
                    if not _user:
                        _db.close()
                        return self._json(404, {"ok": False, "error": "Customer account not found."})
                    _asset = _db.execute(
                        """SELECT a.wallet_binding_id,a.provider_asset_id,a.provider_network_id,
                                  a.network_code,a.asset_symbol,a.address_type,b.ownership_status
                           FROM fystack_deposit_addresses a
                           JOIN fystack_wallet_bindings b
                             ON b.id=a.wallet_binding_id AND b.user_id=a.user_id
                           WHERE a.user_id=? AND a.provider_asset_id=? AND a.provider_network_id=?
                             AND UPPER(a.asset_symbol)=? AND a.status='active'
                             AND b.ownership_status='verified' AND b.wallet_purpose='user'
                           LIMIT 1""",
                        (str(_user["id"]),_asset_id,_network_id,_symbol),
                    ).fetchone()
                    if not _asset:
                        _db.close()
                        return self._json(400, {"ok": False, "error": "That asset and network are not active on your assigned wallet."})
                    if not is_crypto_mainnet_address(_address, _asset["address_type"]):
                        _db.close()
                        return self._json(400, {"ok": False, "error": "Enter a valid destination address for the selected network."})
                    _now = now_iso()
                    _saved = _db.execute(
                        """INSERT INTO crypto_withdrawal_addresses
                           (id,user_id,wallet_binding_id,provider_asset_id,symbol,provider_network_id,
                            network_code,network_name,address_type,label,address,created_at,updated_at)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                           ON CONFLICT (user_id,provider_asset_id,provider_network_id,address)
                           DO UPDATE SET label=EXCLUDED.label,updated_at=EXCLUDED.updated_at
                           RETURNING id,provider_asset_id,symbol,provider_network_id,network_code,
                                     network_name,address_type,label,address,created_at""",
                        (
                            str(uuid.uuid4()),str(_user["id"]),str(_asset["wallet_binding_id"]),
                            _asset_id,_symbol,_network_id,str(_asset["network_code"]),
                            str(_asset["network_code"]).replace("_"," ").title(),
                            str(_asset["address_type"]),_label,_address,_now,_now,
                        ),
                    ).fetchone()
                    _db.commit()
                    _db.close()
                    return self._json(201, {"ok": True, "address": dict(_saved)})
                except Exception:
                    if _db:
                        try: _db.rollback(); _db.close()
                        except Exception: pass
                    return self._json(503, {"ok": False, "error": "The withdrawal address could not be saved."})

            if path == "/api/crypto/withdrawal-addresses/remove" and method == "POST":
                _email = self._auth_email()
                if not _email:
                    return self._json(401, {"ok": False, "error": "Login required"})
                _address_id = str(body.get("address_id", "") or "").strip()
                if not re.fullmatch(r"[0-9a-fA-F-]{36}", _address_id):
                    return self._json(400, {"ok": False, "error": "Select a saved address to remove."})
                _db = None
                try:
                    _db = get_db()
                    _user = _db.execute("SELECT id FROM users WHERE LOWER(email)=?", (_email.lower(),)).fetchone()
                    if not _user:
                        _db.close()
                        return self._json(404, {"ok": False, "error": "Customer account not found."})
                    _removed = _db.execute(
                        "DELETE FROM crypto_withdrawal_addresses WHERE id=? AND user_id=? RETURNING id",
                        (_address_id,str(_user["id"])),
                    ).fetchone()
                    _db.commit()
                    _db.close()
                    if not _removed:
                        return self._json(404, {"ok": False, "error": "Saved withdrawal address was not found."})
                    return self._json(200, {"ok": True, "removed": True})
                except Exception:
                    if _db:
                        try: _db.rollback(); _db.close()
                        except Exception: pass
                    return self._json(503, {"ok": False, "error": "The saved address could not be removed."})

            if path == "/api/crypto/withdrawals" and method == "GET":
                _email = self._auth_email()
                if not _email:
                    return self._json(401, {"ok": False, "error": "Login required"})
                _db = None
                try:
                    _db = get_db()
                    _user = _db.execute("SELECT id FROM users WHERE LOWER(email)=?", (_email.lower(),)).fetchone()
                    if not _user:
                        _db.close()
                        return self._json(404, {"ok": False, "error": "Customer account not found."})
                    _rows = _db.execute(
                        """SELECT id,symbol,network_code,network_name,amount,destination_address,
                                  provider_withdrawal_id,provider_status,status,last_error_code,
                                  created_at,updated_at,completed_at
                           FROM fystack_crypto_withdrawal_requests
                           WHERE user_id=? ORDER BY created_at DESC LIMIT 100""",
                        (str(_user["id"]),),
                    ).fetchall()
                    _db.close()
                    return self._json(200, {"ok": True, "withdrawals": [dict(row) for row in _rows]})
                except Exception:
                    if _db:
                        try: _db.close()
                        except Exception: pass
                    return self._json(503, {"ok": False, "error": "Crypto withdrawal history is temporarily unavailable."})

            if path == "/api/crypto/withdrawals" and method == "POST":
                if not ENABLE_FYSTACK_CRYPTO_WITHDRAWALS:
                    return self._json(503, {"ok": False, "error": "Crypto withdrawals are not active yet."})
                _email = self._auth_email()
                if not _email:
                    return self._json(401, {"ok": False, "error": "Login required"})
                if not _email_is_verified(_email):
                    return self._json(403, {"ok": False, "error": "Verify your email before requesting a crypto withdrawal."})
                _client_request_id = str(body.get("client_request_id", "") or "").strip()
                _asset_id = str(body.get("asset_id", "") or "").strip()
                _network_id = str(body.get("network_id", "") or "").strip()
                _symbol = str(body.get("symbol", "") or "").strip().upper()
                _destination = str(body.get("destination_address", "") or "").strip()
                _uuid_pattern = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
                if (not re.fullmatch(_uuid_pattern,_client_request_id)
                        or not re.fullmatch(_uuid_pattern,_asset_id)
                        or not re.fullmatch(_uuid_pattern,_network_id)):
                    return self._json(400, {"ok": False, "error": "Withdrawal request ID or selected network is invalid."})
                if _symbol == "BTC":
                    return self._json(400, {"ok": False, "error": "Bitcoin withdrawals use the Bitcoin withdrawal request route."})
                _db = None
                try:
                    _db = get_db()
                    _db.execute("BEGIN")
                    _user = _db.execute(
                        """SELECT id FROM users WHERE LOWER(email)=? AND email_verified=1
                           AND status='Success' FOR UPDATE""",
                        (_email.lower(),),
                    ).fetchone()
                    if not _user:
                        _db.rollback(); _db.close()
                        return self._json(403, {"ok": False, "error": "An active verified customer account is required."})
                    _user_id = str(_user["id"])
                    _binding = _db.execute(
                        """SELECT id,provider_wallet_id,workspace_id
                           FROM fystack_wallet_bindings
                           WHERE user_id=? AND workspace_id=? AND wallet_purpose='user'
                             AND ownership_status='verified'
                           LIMIT 1""",
                        (_user_id,os.environ.get("FYSTACK_WORKSPACE_ID","").strip()),
                    ).fetchone()
                    if not _binding:
                        _db.rollback(); _db.close()
                        return self._json(409, {"ok": False, "error": "A verified customer wallet is not assigned to this account."})
                    _asset = _db.execute(
                        """SELECT provider_asset_id,provider_network_id,network_code,asset_symbol,
                                  asset_decimals,address_type
                           FROM fystack_deposit_addresses
                           WHERE wallet_binding_id=? AND user_id=? AND provider_asset_id=?
                             AND provider_network_id=? AND UPPER(asset_symbol)=? AND status='active'
                           LIMIT 1""",
                        (str(_binding["id"]),_user_id,_asset_id,_network_id,_symbol),
                    ).fetchone()
                    if not _asset:
                        _db.rollback(); _db.close()
                        return self._json(400, {"ok": False, "error": "The selected asset and network are not active on your wallet."})
                    if not is_crypto_mainnet_address(_destination,_asset["address_type"]):
                        _db.rollback(); _db.close()
                        return self._json(400, {"ok": False, "error": "Enter a valid destination address for the selected network."})
                    try:
                        _amount, _requested_units = crypto_amount_to_base_units(body.get("amount"),int(_asset["asset_decimals"]))
                    except ValueError as _amount_error:
                        _db.rollback(); _db.close()
                        return self._json(400, {"ok": False, "error": str(_amount_error)})
                    _fingerprint = hashlib.sha256(json.dumps({
                        "asset_id":_asset_id,"network_id":_network_id,"amount":_amount,
                        "destination":_destination,
                    },sort_keys=True,separators=(",",":")).encode("utf-8")).hexdigest()
                    _client_request_id = str(uuid.UUID(_client_request_id))
                    _existing = _db.execute(
                        """SELECT id,provider_idempotency_key,provider_withdrawal_id,
                                  provider_status,status,request_fingerprint,amount,symbol,
                                  network_code,network_name,destination_address
                           FROM fystack_crypto_withdrawal_requests
                           WHERE user_id=? AND client_request_id=? LIMIT 1 FOR UPDATE""",
                        (_user_id,_client_request_id),
                    ).fetchone()
                    if _existing:
                        if not hmac.compare_digest(str(_existing["request_fingerprint"]),_fingerprint):
                            _db.rollback(); _db.close()
                            return self._json(409, {"ok": False, "error": "This request ID was already used for different withdrawal details."})
                        if _existing["provider_withdrawal_id"] or str(_existing["status"]) not in ("submitting","submission_unknown"):
                            _result = {
                                "request_id":str(_existing["id"]),
                                "provider_withdrawal_id":_existing["provider_withdrawal_id"],
                                "provider_status":_existing["provider_status"],
                                "status":str(_existing["status"]),
                                "amount":str(_existing["amount"]),
                                "symbol":str(_existing["symbol"]),
                                "network":str(_existing["network_code"]),
                                "destination_address":str(_existing["destination_address"]),
                            }
                            _db.commit(); _db.close()
                            return self._json(200, {"ok": True, "duplicate": True, "withdrawal": _result})
                        _record_id = str(_existing["id"])
                        _provider_key = str(_existing["provider_idempotency_key"])
                    else:
                        _ledger = _db.execute(
                            """SELECT COALESCE(SUM(CASE WHEN entry_type='credit'
                                       THEN amount_base_units ELSE -amount_base_units END),0) AS balance_base_units
                               FROM crypto_ledger_entries
                               WHERE user_id=? AND wallet_binding_id=? AND provider_asset_id=?
                                 AND provider_network_id=?""",
                            (_user_id,str(_binding["id"]),_asset_id,_network_id),
                        ).fetchone()
                        _balance_units = int(_ledger["balance_base_units"] or 0)
                        _holds = _db.execute(
                            """SELECT COALESCE(SUM(amount_base_units),0) AS reserved_base_units
                               FROM fystack_crypto_withdrawal_requests
                               WHERE user_id=? AND provider_asset_id=? AND provider_network_id=?
                                 AND status IN ('submitting','submission_unknown','pending_approval',
                                   'queued','funding_gas','processing','executed')""",
                            (_user_id,_asset_id,_network_id),
                        ).fetchone()
                        _reserved_units = int(_holds["reserved_base_units"] or 0)
                        _available_units = max(0,_balance_units-_reserved_units)
                        if _requested_units > _available_units:
                            _db.rollback(); _db.close()
                            _available = Decimal(_available_units)/(Decimal(10)**int(_asset["asset_decimals"]))
                            return self._json(409, {
                                "ok":False,
                                "error":"The requested amount exceeds the available confirmed wallet balance.",
                                "available_balance":format(_available,"f"),
                            })
                        _record_id = str(uuid.uuid4())
                        _provider_key = str(uuid.uuid4())
                        _now = now_iso()
                        _db.execute(
                            """INSERT INTO fystack_crypto_withdrawal_requests
                               (id,user_id,wallet_binding_id,workspace_id,provider_wallet_id,
                                provider_asset_id,symbol,provider_network_id,network_code,network_name,
                                amount,amount_base_units,destination_address,client_request_id,
                                provider_idempotency_key,status,request_fingerprint,created_at,updated_at)
                               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'submitting',?,?,?)""",
                            (
                                _record_id,_user_id,str(_binding["id"]),str(_binding["workspace_id"]),
                                str(_binding["provider_wallet_id"]),_asset_id,_symbol,_network_id,
                                str(_asset["network_code"]),str(_asset["network_code"]).replace("_"," ").title(),
                                _amount,_requested_units,_destination,_client_request_id,_provider_key,
                                _fingerprint,_now,_now,
                            ),
                        )
                        _db.commit()
                    _db.close(); _db = None
                    try:
                        _provider_result = FystackClient().request_crypto_withdrawal(
                            str(_binding["provider_wallet_id"]),_asset_id,_amount,_destination,_provider_key
                        )
                    except FystackAPIError as _provider_error:
                        _unknown = int(getattr(_provider_error,"status",503)) >= 500
                        _status = "submission_unknown" if _unknown else "rejected"
                        _db = get_db()
                        _db.execute(
                            """UPDATE fystack_crypto_withdrawal_requests
                               SET status=?,last_error_code=?,updated_at=? WHERE id=?""",
                            (_status,"provider_response_unknown" if _unknown else "provider_rejected",now_iso(),_record_id),
                        )
                        _db.commit(); _db.close(); _db = None
                        return self._json(202 if _unknown else 502,{
                            "ok":bool(_unknown),"request_id":_record_id,"status":_status,
                            "message":"The provider response is being reconciled. Refresh withdrawal history before retrying." if _unknown else "Fystack declined this request. No withdrawal was created.",
                        })
                    _provider_id = str((_provider_result or {}).get("id") or (_provider_result or {}).get("withdrawal_id") or "")
                    _provider_status = str((_provider_result or {}).get("status") or "PENDING_APPROVAL").upper()
                    _status_map = {
                        "PENDING":"pending_approval","PENDING_APPROVAL":"pending_approval",
                        "QUEUED":"queued","FUNDING_GAS":"funding_gas","PROCESSING":"processing",
                        "EXECUTED":"executed","SUCCESS":"completed","FAILED":"failed",
                        "CANCELLED":"cancelled","REJECTED":"rejected","DENIED_BY_POLICY":"rejected",
                    }
                    _status = _status_map.get(_provider_status,"pending_approval")
                    _db = get_db()
                    _db.execute(
                        """UPDATE fystack_crypto_withdrawal_requests
                           SET provider_withdrawal_id=?,provider_status=?,status=?,last_error_code=NULL,
                               updated_at=?,completed_at=?
                           WHERE id=?""",
                        (_provider_id or None,_provider_status,_status,now_iso(),
                         now_iso() if _status in ("completed","failed","cancelled","rejected") else None,_record_id),
                    )
                    _db.commit(); _db.close(); _db = None
                    return self._json(202,{
                        "ok":True,"request_id":_record_id,"provider_withdrawal_id":_provider_id or None,
                        "status":_status,"provider_status":_provider_status,"symbol":_symbol,
                        "network":str(_asset["network_code"]),"amount":_amount,
                        "message":"Your withdrawal request has been sent to Fystack for its required approval. It has not been broadcast by Cape Oreo.",
                    })
                except (ValueError, InvalidOperation) as _validation_error:
                    if _db:
                        try: _db.rollback(); _db.close()
                        except Exception: pass
                    return self._json(400, {"ok":False,"error":str(_validation_error)})
                except FystackConfigurationError:
                    if _db:
                        try: _db.rollback(); _db.close()
                        except Exception: pass
                    return self._json(503, {"ok":False,"error":"The withdrawal service is temporarily unavailable."})
                except FystackAPIError:
                    if _db:
                        try: _db.rollback(); _db.close()
                        except Exception: pass
                    return self._json(503, {"ok":False,"error":"The asset or wallet balance could not be refreshed. Please retry."})
                except Exception:
                    if _db:
                        try: _db.rollback(); _db.close()
                        except Exception: pass
                    return self._json(503, {"ok":False,"error":"The crypto withdrawal request could not be processed. Check withdrawal history before retrying."})

            if path == "/api/bitcoin/withdrawals" and method == "POST":
                if not (ENABLE_FYSTACK_BTC_WITHDRAWALS):
                    return self._json(503, {"error": "Bitcoin withdrawals are not active."})
                _email = self._auth_email()
                if not _email:
                    return self._json(401, {"error": "Login required"})
                if not _email_is_verified(_email):
                    return self._json(403, {"error": "Verify your email before requesting a Bitcoin withdrawal."})
                _destination = str(body.get("destination_address", "") or "").strip()
                if not is_bitcoin_mainnet_address(_destination):
                    return self._json(400, {"error": "Enter a valid Bitcoin Mainnet destination address."})
                try:
                    _amount_sats = btc_amount_to_satoshis(body.get("amount_btc", body.get("amount")))
                except FystackWebhookPayloadError as exc:
                    return self._json(400, {"error": str(exc)})
                _db = None
                try:
                    _db = get_db()
                    _db.execute("BEGIN")
                    _user = _db.execute(
                        "SELECT id FROM users WHERE LOWER(email)=? AND email_verified=1 AND status='Success' FOR UPDATE",
                        (_email.lower(),),
                    ).fetchone()
                    if not _user:
                        _db.rollback(); _db.close()
                        return self._json(404, {"error": "Active verified customer account was not found."})
                    _user_id = str(_user["id"])
                    _binding = _db.execute(
                        """SELECT b.id AS binding_id, b.provider_wallet_id,
                                  a.provider_asset_id, a.provider_network_id
                           FROM fystack_wallet_bindings b
                           JOIN bitcoin_deposit_addresses a
                             ON a.wallet_binding_id=b.id AND a.user_id=b.user_id
                           WHERE b.user_id=? AND b.workspace_id=?
                             AND b.ownership_status='verified'
                             AND a.status='active' AND a.network_code='BTC_MAINNET'
                           ORDER BY a.created_at DESC LIMIT 1 FOR UPDATE""",
                        (_user_id, os.environ.get("FYSTACK_WORKSPACE_ID", "").strip()),
                    ).fetchone()
                    if not _binding:
                        _db.rollback(); _db.close()
                        return self._json(409, {"error": "A verified Fystack Bitcoin wallet is not assigned to this account."})
                    _balance_row = _db.execute(
                        """SELECT COALESCE(SUM(CASE WHEN entry_type='credit'
                                  THEN amount_sats ELSE -amount_sats END),0) AS balance_sats
                           FROM bitcoin_ledger_entries WHERE user_id=?""",
                        (_user_id,),
                    ).fetchone()
                    _balance_sats = int(_balance_row["balance_sats"] or 0)
                    _reserved_row = _db.execute(
                        """SELECT COALESCE(SUM(amount_sats),0) AS reserved_sats
                           FROM bitcoin_withdrawal_requests
                           WHERE user_id=? AND status IN (
                             'pending_approval','owner_approved','submitting','provider_pending_approval',
                             'queued','funding_gas','processing','executed'
                           )""",
                        (_user_id,),
                    ).fetchone()
                    _reserved_sats = int(_reserved_row["reserved_sats"] or 0)
                    _available_sats = _balance_sats - _reserved_sats
                    if _amount_sats > _available_sats:
                        _db.rollback(); _db.close()
                        return self._json(409, {
                            "error": "Insufficient available Bitcoin balance.",
                            "balance_sats": _balance_sats,
                            "reserved_sats": _reserved_sats,
                            "available_sats": max(0, _available_sats),
                        })
                    _request_id = "btc-wd-" + secrets.token_hex(12)
                    _provider_idempotency_key = str(uuid.uuid4())
                    _created = now_iso()
                    _fingerprint = btc_withdrawal_fingerprint({
                        "user_id": _user_id,
                        "wallet_binding_id": _binding["binding_id"],
                        "provider_wallet_id": _binding["provider_wallet_id"],
                        "provider_asset_id": _binding["provider_asset_id"],
                        "provider_network_id": _binding["provider_network_id"],
                        "amount_sats": _amount_sats,
                        "destination_address": _destination,
                        "network_code": "BTC_MAINNET",
                    })
                    _db.execute(
                        """INSERT INTO bitcoin_withdrawal_requests
                           (id,user_id,wallet_binding_id,provider_wallet_id,provider_asset_id,
                            provider_network_id,network_code,amount_sats,destination_address,
                            status,request_fingerprint,provider_idempotency_key,created_at,updated_at)
                           VALUES (?,?,?,?,?,?,'BTC_MAINNET',?,?,'pending_approval',?,?,?,?)""",
                        (
                            _request_id, _user_id, _binding["binding_id"],
                            _binding["provider_wallet_id"], _binding["provider_asset_id"],
                            _binding["provider_network_id"], _amount_sats, _destination,
                            _fingerprint, _provider_idempotency_key, _created, _created,
                        ),
                    )
                    self._audit_in_transaction(
                        _db, _email, "bitcoin_withdrawal_requested", _request_id,
                        json.dumps({
                            "amount_sats": _amount_sats,
                            "destination_fingerprint": hashlib.sha256(_destination.encode()).hexdigest(),
                            "wallet_binding_id": _binding["binding_id"],
                            "request_fingerprint": _fingerprint,
                        }, separators=(",", ":")),
                        self._ip(),
                    )
                    _db.commit(); _db.close(); _db = None
                    return self._json(202, {
                        "ok": True,
                        "request_id": _request_id,
                        "status": "pending_approval",
                        "amount_sats": _amount_sats,
                        "amount_btc": format(Decimal(_amount_sats) / Decimal(100_000_000), ".8f"),
                        "network": "BTC_MAINNET",
                        "message": "Your Bitcoin withdrawal request is reserved and awaiting owner approval. No transaction has been broadcast.",
                    })
                except Exception:
                    if _db:
                        try: _db.rollback(); _db.close()
                        except Exception: pass
                    return self._json(503, {"error": "Bitcoin withdrawal request could not be reserved. No funds were moved."})

            if path == "/api/bitcoin/withdrawals" and method == "GET":
                if not ENABLE_FYSTACK_BTC_WITHDRAWALS:
                    return self._json(503, {"error": "Bitcoin withdrawals are not active."})
                _email = self._auth_email()
                if not _email:
                    return self._json(401, {"error": "Login required"})
                _db = None
                try:
                    _db = get_db()
                    _user = _db.execute("SELECT id FROM users WHERE LOWER(email)=?", (_email.lower(),)).fetchone()
                    if not _user:
                        _db.close()
                        return self._json(404, {"error": "Customer account not found"})
                    _rows = _db.execute(
                        """SELECT id,status,amount_sats,destination_address,provider_status,
                                  tx_hash,created_at,updated_at,completed_at
                           FROM bitcoin_withdrawal_requests WHERE user_id=?
                           ORDER BY created_at DESC LIMIT 100""",
                        (str(_user["id"]),),
                    ).fetchall()
                    _db.close()
                    return self._json(200, {
                        "ok": True,
                        "count": len(_rows),
                        "withdrawals": [{
                            "request_id": row["id"],
                            "status": row["status"],
                            "provider_status": row["provider_status"],
                            "amount_sats": int(row["amount_sats"]),
                            "amount_btc": format(Decimal(int(row["amount_sats"])) / Decimal(100_000_000), ".8f"),
                            "destination_address": row["destination_address"],
                            "tx_hash": row["tx_hash"],
                            "created_at": row["created_at"],
                            "updated_at": row["updated_at"],
                            "completed_at": row["completed_at"],
                        } for row in _rows],
                    })
                except Exception:
                    if _db:
                        try: _db.close()
                        except Exception: pass
                    return self._json(503, {"error": "Bitcoin withdrawal history is unavailable"})

            if path in ("/api/bitcoin/balance", "/api/bitcoin/ledger") and method == "GET":
                if not (ENABLE_FYSTACK_BTC_DEPOSITS and ENABLE_FYSTACK_BTC_SETTLEMENT):
                    return self._json(503, {"error": "Bitcoin settlement and balance reporting are not active."})
                _email = self._auth_email()
                if not _email:
                    return self._json(401, {"error": "Login required"})
                if not _email_is_verified(_email):
                    return self._json(403, {"error": "Verify your email before viewing Bitcoin account records."})
                _db = None
                try:
                    _db = get_db()
                    _user = _db.execute(
                        "SELECT id FROM users WHERE LOWER(email)=?",
                        (_email.lower(),),
                    ).fetchone()
                    if not _user:
                        _db.close()
                        return self._json(404, {"error": "Customer account not found"})
                    _user_id = str(_user["id"])
                    if path == "/api/bitcoin/balance":
                        _row = _db.execute(
                            """SELECT COALESCE(SUM(CASE WHEN entry_type='credit'
                                                       THEN amount_sats ELSE -amount_sats END),0) AS balance_sats
                               FROM bitcoin_ledger_entries WHERE user_id=?""",
                            (_user_id,),
                        ).fetchone()
                        _balance = int(_row["balance_sats"] or 0)
                        _reserved_row = _db.execute(
                            """SELECT COALESCE(SUM(amount_sats),0) AS reserved_sats
                               FROM bitcoin_withdrawal_requests
                               WHERE user_id=? AND status IN (
                                 'pending_approval','owner_approved','submitting','provider_pending_approval',
                                 'queued','funding_gas','processing','executed'
                               )""",
                            (_user_id,),
                        ).fetchone()
                        _reserved = int(_reserved_row["reserved_sats"] or 0)
                        _available = max(0, _balance - _reserved)
                        _db.close()
                        _btc = format(Decimal(_balance) / Decimal(100_000_000), ".8f")
                        _available_btc = format(Decimal(_available) / Decimal(100_000_000), ".8f")
                        return self._json(200, {
                            "ok": True,
                            "asset": "BTC",
                            "network": "BTC_MAINNET",
                            "balance_sats": _balance,
                            "reserved_sats": _reserved,
                            "available_sats": _available,
                            "balance_btc": _btc,
                            "available_btc": _available_btc,
                            "unit": "satoshi",
                        })
                    try:
                        _limit = int(query.get("limit", ["50"])[0])
                        _offset = int(query.get("offset", ["0"])[0])
                    except (TypeError, ValueError):
                        _db.close()
                        return self._json(400, {"error": "limit and offset must be whole numbers"})
                    if _limit < 1 or _limit > 100 or _offset < 0 or _offset > 100000:
                        _db.close()
                        return self._json(400, {"error": "limit must be 1–100 and offset must be 0–100000"})
                    _rows = _db.execute(
                        """SELECT id, provider_transaction_id, tx_hash, amount_sats,
                                  entry_type, block_height, created_at
                           FROM bitcoin_ledger_entries WHERE user_id=?
                           ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?""",
                        (_user_id, _limit, _offset),
                    ).fetchall()
                    _db.close()
                    _entries = []
                    for _entry in _rows:
                        _sats = int(_entry["amount_sats"])
                        _entries.append({
                            "id": _entry["id"],
                            "provider_transaction_id": _entry["provider_transaction_id"],
                            "tx_hash": _entry["tx_hash"],
                            "amount_sats": _sats,
                            "amount_btc": format(Decimal(_sats) / Decimal(100_000_000), ".8f"),
                            "entry_type": _entry["entry_type"],
                            "block_height": _entry["block_height"],
                            "created_at": _entry["created_at"],
                            "asset": "BTC",
                            "network": "BTC_MAINNET",
                        })
                    return self._json(200, {
                        "ok": True,
                        "asset": "BTC",
                        "network": "BTC_MAINNET",
                        "count": len(_entries),
                        "limit": _limit,
                        "offset": _offset,
                        "entries": _entries,
                    })
                except Exception:
                    if _db:
                        try: _db.close()
                        except Exception: pass
                    return self._json(503, {"error": "Bitcoin ledger is not available; verify migration 202612240001"})
            if path == "/api/crypto/deposit-addresses" and method == "GET":
                # Address discovery is read-only from the customer's perspective:
                # allow verified, owner-bound Hyper wallets to refresh their current
                # Fystack addresses even while settlement is independently disabled.
                # Never imply funds can be credited unless both controls are active.
                _crypto_deposits_enabled = bool(ENABLE_FYSTACK_BTC_DEPOSITS and ENABLE_FYSTACK_BTC_SETTLEMENT)
                _email = self._auth_email()
                if not _email:
                    return self._json(401, {"error": "Login required"})
                if not _email_is_verified(_email):
                    return self._json(403, {"error": "Verify your email before viewing deposit addresses."})
                _workspace = os.environ.get("FYSTACK_WORKSPACE_ID", "").strip()
                _db = None
                try:
                    _db = get_db()
                    _binding = _db.execute(
                        """SELECT b.id AS binding_id,b.user_id,b.provider_wallet_id,
                                  b.provider_user_id,b.workspace_id
                           FROM fystack_wallet_bindings b
                           JOIN users u ON u.id=b.user_id
                           WHERE LOWER(u.email)=? AND b.workspace_id=?
                             AND b.wallet_purpose='user' AND b.ownership_status='verified'
                           LIMIT 1""",
                        (_email.lower(), _workspace),
                    ).fetchone()
                    if not _binding:
                        _db.close(); _db = None
                        return self._json(404, {
                            "ok": False, "wallet_status": "not_provisioned",
                            "addresses": [],
                            "message": "A verified customer Hyper wallet has not been assigned to this account yet.",
                        })
                    _db.close(); _db = None
                except Exception:
                    if _db:
                        try: _db.close()
                        except Exception: pass
                    return self._json(503, {"error": "Customer Hyper wallet could not be loaded."})

                # Supported production mainnets. Fystack remains the source of
                # truth for provider network IDs and each supported token's contract.
                _network_searches = {
                    "Bitcoin": "BTC_MAINNET",
                    "Ethereum": "ETHEREUM_MAINNET",
                    "Base": "BASE_MAINNET",
                    "Polygon": "POLYGON_MAINNET",
                    "BNB": "BSC_MAINNET",
                    "Solana": "SOL_MAINNET",
                    "Tron": "TRON_MAINNET",
                }
                from concurrent.futures import ThreadPoolExecutor

                try:
                    # Each provider call is bounded. Network and asset discovery is
                    # parallelized below so one slow chain cannot serialize the page.
                    _client = FystackClient(timeout=8.0)
                except Exception:
                    return self._json(503, {"error": "The wallet service is temporarily unavailable. Please refresh again shortly."})

                _fresh_rows = []
                _warnings = []
                _network_by_id = {}

                def _fetch_network_catalog(_entry):
                    _search_term, _expected_code = _entry
                    try:
                        _rows = _client.list_networks(_search_term)
                        return _expected_code, _rows, ""
                    except Exception:
                        return _expected_code, [], _expected_code + ": network catalog temporarily unavailable"

                # Seven serial network requests used to hold the customer page open
                # even when each individual Fystack request was healthy but slow.
                with ThreadPoolExecutor(max_workers=len(_network_searches)) as _pool:
                    _network_results = list(_pool.map(_fetch_network_catalog, _network_searches.items()))

                for _expected_code, _rows, _warning in _network_results:
                    if _warning:
                        _warnings.append(_warning)
                    for _catalog_network in _rows:
                        if not isinstance(_catalog_network, dict):
                            continue
                        _catalog_code = str(_catalog_network.get("internal_code") or "").upper()
                        _catalog_id = str(_catalog_network.get("id") or "")
                        if _catalog_code == _expected_code and _catalog_id:
                            _network_by_id[_catalog_id] = _catalog_network

                _networks = list(_network_by_id.values())
                if not _networks:
                    # Continue to the saved-address lookup below. A temporary
                    # provider catalog outage must not erase customer addresses.
                    _warnings.append("The live network catalog is temporarily unavailable; saved addresses are being shown.")

                def _fetch_network_assets(_network):
                    _network_code = str(_network.get("internal_code") or "").upper()
                    if _network.get("is_testnet") is True or _network.get("disabled") is True:
                        return _network, [], _network_code + ": network is disabled or not a mainnet"
                    # Address retrieval and deposit monitoring are separate. A
                    # temporarily unhealthy RPC must not hide a previously assigned
                    # customer address; it is shown with receiving_enabled=false.
                    _network_monitoring_healthy = (
                        _network.get("is_rpc_active") is True
                        and str(_network.get("rpc_health_status") or "").lower() == "healthy"
                    )
                    _network_id = str(_network.get("id") or "")
                    if not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", _network_id):
                        return _network, [], ""
                    try:
                        _assets = _client.list_assets(
                            search=None,
                            network_id=_network_id,
                            is_whitelisted=True,
                            limit=1000,
                            offset=0,
                        )
                        _network_warning = "" if _network_monitoring_healthy else (
                            _network_code + ": address lookup is available, but deposit monitoring is temporarily unavailable"
                        )
                        return _network, _assets, _network_warning
                    except Exception:
                        return _network, [], _network_code + ": supported asset list temporarily unavailable"

                # Asset catalogs are fetched concurrently. Do not enumerate every
                # arbitrary whitelisted token on every refresh: customer receiving
                # supports each chain's native asset plus USDT and USDC where offered.
                with ThreadPoolExecutor(max_workers=min(7, max(1, len(_networks)))) as _pool:
                    _catalog_results = list(_pool.map(_fetch_network_assets, _networks))

                _native_symbols = {
                    "BTC_MAINNET": "BTC",
                    "ETHEREUM_MAINNET": "ETH",
                    "BASE_MAINNET": "ETH",
                    "POLYGON_MAINNET": "POL",
                    "BSC_MAINNET": "BNB",
                    "SOL_MAINNET": "SOL",
                    "TRON_MAINNET": "TRX",
                }
                _address_types = {
                    "BTC_MAINNET": "btc",
                    "ETHEREUM_MAINNET": "evm",
                    "BASE_MAINNET": "evm",
                    "POLYGON_MAINNET": "evm",
                    "BSC_MAINNET": "evm",
                    "SOL_MAINNET": "sol",
                    "TRON_MAINNET": "tron",
                }
                _supported_tokens = {"USDT", "USDC"}
                _candidate_assets = []

                for _network, _network_assets, _catalog_warning in _catalog_results:
                    if _catalog_warning:
                        _warnings.append(_catalog_warning)
                    _network_code = str(_network.get("internal_code") or "").upper()
                    _network_monitoring_healthy = (
                        _network.get("is_rpc_active") is True
                        and str(_network.get("rpc_health_status") or "").lower() == "healthy"
                        and _network.get("is_testnet") is not True
                        and _network.get("disabled") is not True
                    )
                    _native_symbol = _native_symbols.get(_network_code)
                    _expected_address_type = _address_types.get(_network_code)
                    if not _native_symbol or not _expected_address_type:
                        continue
                    _network_id = str(_network.get("id") or "")
                    _network_name = str(_network.get("name") or _network_code)
                    _asset_by_id = {
                        str(_asset.get("id")): _asset
                        for _asset in _network_assets
                        if isinstance(_asset, dict) and _asset.get("id")
                    }
                    for _asset in _asset_by_id.values():
                        _symbol = str(_asset.get("symbol") or "").strip().upper()
                        if not re.fullmatch(r"[A-Z0-9][A-Z0-9._-]{0,15}", _symbol):
                            continue
                        if _asset.get("network_id") and str(_asset.get("network_id")) != _network_id:
                            continue
                        if _asset.get("is_whitelisted") is not True or _asset.get("disabled") is True:
                            continue
                        _is_native = _asset.get("is_native") is True or _symbol == _native_symbol
                        if _is_native and _symbol != _native_symbol:
                            continue
                        if not _is_native and (_network_code == "BTC_MAINNET" or _symbol not in _supported_tokens):
                            continue
                        _asset_address_type = str(_asset.get("address_type") or _expected_address_type).strip().lower()
                        if _asset_address_type != _expected_address_type:
                            continue
                        if not _is_native and not str(_asset.get("address") or "").strip():
                            continue
                        _asset_id = str(_asset.get("id") or "")
                        if not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", _asset_id):
                            continue
                        try:
                            _decimals = int(_asset.get("decimals", 8 if _symbol == "BTC" else 18))
                        except (TypeError, ValueError):
                            continue
                        if _decimals < 0 or _decimals > 36:
                            continue
                        _candidate_assets.append({
                            "network_code": _network_code,
                            "network_name": _network_name,
                            "network_id": _network_id,
                            "asset_id": _asset_id,
                            "symbol": _symbol,
                            "asset_name": str(_asset.get("name") or _symbol),
                            "decimals": _decimals,
                            "address_type": _expected_address_type,
                            "network_monitoring_healthy": _network_monitoring_healthy,
                        })

                def _resolve_wallet_asset(_item):
                    try:
                        _client.add_asset_to_wallet(str(_binding["provider_wallet_id"]), _item["asset_id"])
                        _provider_address = _client.get_deposit_address(
                            str(_binding["provider_wallet_id"]), _item["asset_id"], _item["address_type"]
                        )
                    except Exception:
                        return None, _item["symbol"] + " " + _item["network_code"] + ": address temporarily unavailable"
                    if isinstance(_provider_address, dict) and isinstance(_provider_address.get("data"), dict):
                        _provider_address = _provider_address["data"]
                    if not isinstance(_provider_address, dict):
                        return None, _item["symbol"] + " " + _item["network_code"] + ": address response was invalid"
                    _address = str(
                        _provider_address.get("address")
                        or _provider_address.get("deposit_address")
                        or ""
                    ).strip()
                    if _item["address_type"] == "btc":
                        _valid_address = is_bitcoin_mainnet_address(_address)
                    elif _item["address_type"] == "evm":
                        _valid_address = bool(re.fullmatch(r"0x[a-fA-F0-9]{40}", _address))
                    elif _item["address_type"] == "tron":
                        _valid_address = bool(re.fullmatch(r"T[1-9A-HJ-NP-Za-km-z]{33}", _address))
                    else:
                        _valid_address = bool(re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,44}", _address))
                    if not _valid_address:
                        return None, _item["symbol"] + " " + _item["network_code"] + ": provider address format was invalid"
                    return {
                        **_item,
                        "address": _address,
                        "qr_code": str(_provider_address.get("qr_code") or ""),
                    }, ""

                # Resolve address pairs in parallel with a small concurrency limit.
                # This avoids a serial two-request loop over every catalogue token.
                with ThreadPoolExecutor(max_workers=6) as _pool:
                    for _resolved, _warning in _pool.map(_resolve_wallet_asset, _candidate_assets):
                        if _warning:
                            _warnings.append(_warning)
                        if _resolved:
                            _fresh_rows.append(_resolved)

                _warnings = _warnings[:10]

                # Continue with the saved Fystack address records even when a live
                # catalog or individual address lookup is temporarily unavailable.
                _db = None
                try:
                    _db = get_db()
                    _now = now_iso()
                    for _item in _fresh_rows:
                        if _item["network_code"] == "BTC_MAINNET" and _item["symbol"] == "BTC":
                            # Keep the legacy BTC settlement address table synchronized
                            # with the latest Fystack address returned by this page.
                            _db.execute(
                                """UPDATE bitcoin_deposit_addresses SET address=?
                                   WHERE wallet_binding_id=? AND user_id=?
                                     AND network_code='BTC_MAINNET' AND status='active'""",
                                (_item["address"],_binding["binding_id"],_binding["user_id"]),
                            )
                        _db.execute(
                            """INSERT INTO fystack_deposit_addresses
                               (id,wallet_binding_id,user_id,workspace_id,network_code,
                                provider_network_id,provider_asset_id,asset_symbol,asset_name,
                                asset_decimals,address_type,address,status,created_at,updated_at)
                               VALUES (?,?,?,?,?,?,?,?,?,?,?,?, 'active',?,?)
                               ON CONFLICT (wallet_binding_id,network_code,provider_asset_id)
                               DO UPDATE SET address=EXCLUDED.address,asset_symbol=EXCLUDED.asset_symbol,
                                 asset_name=EXCLUDED.asset_name,asset_decimals=EXCLUDED.asset_decimals,
                                 address_type=EXCLUDED.address_type,status='active',updated_at=EXCLUDED.updated_at""",
                            (
                                "fda-" + secrets.token_hex(12), _binding["binding_id"], _binding["user_id"],
                                _workspace, _item["network_code"], _item["network_id"], _item["asset_id"],
                                _item["symbol"], _item["asset_name"], _item["decimals"],
                                _item["address_type"], _item["address"], _now, _now,
                            ),
                        )
                    _db.commit()
                    _balance_by_asset = {}
                    _asset_rows = _db.execute(
                        """SELECT network_code,provider_asset_id,asset_symbol,asset_decimals,
                                  COALESCE(SUM(CASE WHEN entry_type='credit' THEN amount_base_units
                                                    ELSE -amount_base_units END),0) AS balance_base_units
                           FROM crypto_ledger_entries WHERE user_id=? GROUP BY
                             network_code,provider_asset_id,asset_symbol,asset_decimals""",
                        (str(_binding["user_id"]),),
                    ).fetchall()
                    for _balance_row in _asset_rows:
                        _balance_by_asset[(str(_balance_row["network_code"]),str(_balance_row["provider_asset_id"]))] = int(_balance_row["balance_base_units"] or 0)
                    _btc_rows = _db.execute(
                        """SELECT provider_network_id,provider_asset_id,
                                  COALESCE(SUM(CASE WHEN entry_type='credit' THEN amount_sats ELSE -amount_sats END),0) AS balance_sats
                           FROM bitcoin_ledger_entries WHERE user_id=? GROUP BY provider_network_id,provider_asset_id""",
                        (str(_binding["user_id"]),),
                    ).fetchall()
                    for _btc_row in _btc_rows:
                        _balance_by_asset[("BTC_MAINNET",str(_btc_row["provider_asset_id"]))] = int(_btc_row["balance_sats"] or 0)
                    _reserved_rows = _db.execute(
                        """SELECT provider_network_id,provider_asset_id,
                                  COALESCE(SUM(amount_base_units),0) AS reserved_base_units
                           FROM fystack_crypto_withdrawal_requests
                           WHERE user_id=? AND status IN (
                             'submitting','submission_unknown','pending_approval','queued',
                             'funding_gas','processing','executed'
                           )
                           GROUP BY provider_network_id,provider_asset_id""",
                        (str(_binding["user_id"]),),
                    ).fetchall()
                    _reserved_by_asset = {
                        (str(row["provider_network_id"]),str(row["provider_asset_id"])): int(row["reserved_base_units"] or 0)
                        for row in _reserved_rows
                    }
                    _cached_address_rows = _db.execute(
                        """SELECT network_code,provider_network_id,provider_asset_id,
                                  asset_symbol,asset_name,asset_decimals,address_type,address
                           FROM fystack_deposit_addresses
                           WHERE wallet_binding_id=? AND user_id=? AND workspace_id=?
                             AND status='active'
                           ORDER BY asset_symbol,network_code""",
                        (str(_binding["binding_id"]),str(_binding["user_id"]),_workspace),
                    ).fetchall()
                    _db.close(); _db = None
                except Exception:
                    if _db:
                        try: _db.rollback(); _db.close()
                        except Exception: pass
                    return self._json(503, {"error": "Fystack deposit addresses could not be saved to the customer account."})

                for _item in _fresh_rows:
                    _key = (_item["network_code"],_item["asset_id"])
                    _base_units = _balance_by_asset.get(_key,0)
                    _reserved_units = _reserved_by_asset.get((str(_item["network_id"]),str(_item["asset_id"])),0)
                    _available_units = max(0,_base_units-_reserved_units)
                    _item["balance_base_units"] = str(_base_units)
                    _item["reserved_base_units"] = str(_reserved_units)
                    _item["available_base_units"] = str(_available_units)
                    _item["balance"] = format(Decimal(_base_units) / (Decimal(10) ** _item["decimals"]), "f")
                    _item["available_balance"] = format(Decimal(_available_units) / (Decimal(10) ** _item["decimals"]), "f")
                    _item["receiving_enabled"] = bool(
                        _crypto_deposits_enabled and _item.get("network_monitoring_healthy") is True
                    )
                    _item["address_available"] = True
                    _item["address_source"] = "fystack_production"

                _fresh_keys = {
                    (str(item["network_code"]),str(item["asset_id"]))
                    for item in _fresh_rows
                }
                for _cached in _cached_address_rows:
                    _cached_key = (str(_cached["network_code"]),str(_cached["provider_asset_id"]))
                    if _cached_key in _fresh_keys:
                        continue
                    _cached_network = _network_by_id.get(str(_cached["provider_network_id"]))
                    if _cached_network and (
                        _cached_network.get("is_testnet") is True
                        or _cached_network.get("disabled") is True
                    ):
                        continue
                    _decimals = int(_cached["asset_decimals"] or 0)
                    _base_units = _balance_by_asset.get(_cached_key,0)
                    _reserved_units = _reserved_by_asset.get(
                        (str(_cached["provider_network_id"]),str(_cached["provider_asset_id"])),0
                    )
                    _available_units = max(0,_base_units-_reserved_units)
                    _symbol = str(_cached["asset_symbol"] or "").upper()
                    _fresh_rows.append({
                        "network_code": str(_cached["network_code"]),
                        "network_name": str((_cached_network or {}).get("name") or str(_cached["network_code"]).replace("_"," ").title()),
                        "network_id": str(_cached["provider_network_id"]),
                        "asset_id": str(_cached["provider_asset_id"]),
                        "symbol": _symbol,
                        "asset_name": str(_cached["asset_name"] or _symbol),
                        "decimals": _decimals,
                        "address_type": str(_cached["address_type"]),
                        "address": str(_cached["address"]),
                        "qr_code": "",
                        "balance_base_units": str(_base_units),
                        "reserved_base_units": str(_reserved_units),
                        "available_base_units": str(_available_units),
                        "balance": format(Decimal(_base_units) / (Decimal(10) ** _decimals), "f"),
                        "available_balance": format(Decimal(_available_units) / (Decimal(10) ** _decimals), "f"),
                        "receiving_enabled": False,
                        "address_available": True,
                        "address_source": "fystack_saved",
                        "network_monitoring_healthy": False,
                    })

                if not _fresh_rows:
                    return self._json(503, {
                        "ok": False,
                        "wallet_status": "provisioned_assets_unavailable",
                        "addresses": [],
                        "warnings": _warnings[:10],
                        "message": "No currently available or previously assigned Fystack mainnet addresses were found for this wallet.",
                    })

                return self._json(200, {
                    "ok": True,
                    "wallet_status": "receiving_enabled" if _crypto_deposits_enabled else "address_available",
                    "wallet_type": "standard",
                    "wallet_purpose": "user",
                    "provider_wallet_id": str(_binding["provider_wallet_id"]),
                    "deposits_enabled": _crypto_deposits_enabled,
                    "settlement_enabled": _crypto_deposits_enabled,
                    "addresses": _fresh_rows,
                    "warnings": _warnings[:10],
                    "btc_withdrawals_enabled": bool(ENABLE_FYSTACK_BTC_WITHDRAWALS),
                    "crypto_withdrawals_enabled": bool(ENABLE_FYSTACK_CRYPTO_WITHDRAWALS),
                    "refreshed_at": now_iso(),
                })

            if path == "/api/bitcoin/wallet-status" and method == "GET":
                _email = self._auth_email()
                if not _email:
                    return self._json(401, {"error": "Login required"})
                if not _email_is_verified(_email):
                    return self._json(403, {"error": "Verify your email before viewing your Bitcoin wallet."})
                _db = None
                try:
                    _db = get_db()
                    _row = _db.execute(
                        """SELECT a.address, a.network_code, a.provider_asset_id,
                                  a.provider_network_id, a.user_id, b.id AS binding_id,
                                  b.wallet_type, b.wallet_purpose
                           FROM bitcoin_deposit_addresses a
                           JOIN fystack_wallet_bindings b
                             ON b.id=a.wallet_binding_id AND b.user_id=a.user_id
                           JOIN users u ON u.id=a.user_id
                           WHERE LOWER(u.email)=? AND a.status='active'
                             AND a.network_code='BTC_MAINNET'
                             AND b.ownership_status='verified'
                           ORDER BY a.created_at DESC LIMIT 1""",
                        (_email.lower(),),
                    ).fetchone()
                    if not _row:
                        _db.close()
                        return self._json(200, {
                            "ok": True,
                            "wallet_status": "not_provisioned",
                            "network": "BTC_MAINNET",
                            "asset": "BTC",
                            "receiving_enabled": False,
                            "address": None,
                            "address_preview": None,
                            "balance_sats": 0,
                            "balance_btc": "0.00000000",
                            "transactions": [],
                            "message": "A Bitcoin wallet has not yet been assigned to this account. Do not send funds.",
                        })
                    _entries = _db.execute(
                        """SELECT provider_transaction_id, tx_hash, amount_sats,
                                  block_height, created_at
                           FROM bitcoin_ledger_entries
                           WHERE user_id=? AND wallet_binding_id=?
                           ORDER BY created_at DESC LIMIT 20""",
                        (_row["user_id"], _row["binding_id"]),
                    ).fetchall()
                    _balance_row = _db.execute(
                        """SELECT COALESCE(SUM(CASE WHEN entry_type='credit'
                                  THEN amount_sats ELSE -amount_sats END),0) AS balance_sats
                           FROM bitcoin_ledger_entries
                           WHERE user_id=? AND wallet_binding_id=?""",
                        (_row["user_id"], _row["binding_id"]),
                    ).fetchone()
                    _balance_sats = int(_balance_row["balance_sats"] or 0)
                    _receiving_enabled = bool(
                        ENABLE_FYSTACK_BTC_DEPOSITS
                        and ENABLE_FYSTACK_BTC_SETTLEMENT
                    )
                    _address = str(_row["address"] or "").strip()
                    _address_preview = (_address[:8] + "…" + _address[-6:]) if len(_address) > 20 else "Assigned"
                    _transaction_rows = [{
                        "provider_transaction_id": str(item["provider_transaction_id"]),
                        "tx_hash": item["tx_hash"],
                        "amount_sats": int(item["amount_sats"]),
                        "amount_btc": format(Decimal(int(item["amount_sats"])) / Decimal(100_000_000), ".8f"),
                        "block_height": item["block_height"],
                        "created_at": item["created_at"],
                    } for item in _entries]
                    _db.close()
                    return self._json(200, {
                        "ok": True,
                        "wallet_status": "receiving_enabled" if _receiving_enabled else "assigned_not_receiving",
                        "wallet_type": str(_row["wallet_type"] or "standard"),
                        "wallet_purpose": str(_row["wallet_purpose"] or "user"),
                        "network": "BTC_MAINNET",
                        "asset": "BTC",
                        "receiving_enabled": _receiving_enabled,
                        "address": _address if _receiving_enabled else None,
                        "address_preview": _address_preview,
                        "balance_sats": _balance_sats,
                        "balance_btc": format(Decimal(_balance_sats) / Decimal(100_000_000), ".8f"),
                        "transactions": _transaction_rows,
                        "message": "Bitcoin receiving is active. Send only BTC on Bitcoin Mainnet." if _receiving_enabled else "Your Bitcoin Hyper wallet is assigned, but deposit receiving and settlement are not enabled yet. Do not send BTC to this address.",
                    })
                except Exception:
                    if _db:
                        try: _db.close()
                        except Exception: pass
                    return self._json(503, {"error": "Bitcoin wallet status is temporarily unavailable."})

            if path == "/api/bitcoin/deposit-address" and method == "GET":
                if not (ENABLE_FYSTACK_BTC_DEPOSITS and ENABLE_FYSTACK_BTC_SETTLEMENT):
                    return self._json(503, {"error": "Bitcoin deposits are not active. Do not send funds to a previously saved address."})
                _email = self._auth_email()
                if not _email:
                    return self._json(401, {"error": "Login required"})
                if not _email_is_verified(_email):
                    return self._json(403, {"error": "Verify your email before viewing a Bitcoin deposit address."})
                _db = None
                try:
                    _db = get_db()
                    _row = _db.execute(
                        """SELECT a.id AS address_id, a.wallet_binding_id, a.user_id, a.address,
                                  a.network_code, a.provider_asset_id, a.provider_network_id,
                                  b.provider_wallet_id, b.workspace_id
                           FROM bitcoin_deposit_addresses a
                           JOIN fystack_wallet_bindings b
                             ON b.id=a.wallet_binding_id AND b.user_id=a.user_id
                           JOIN users u ON u.id=a.user_id
                           WHERE LOWER(u.email)=? AND a.status='active'
                             AND a.network_code='BTC_MAINNET'
                             AND b.ownership_status='verified'
                           ORDER BY a.created_at DESC LIMIT 1""",
                        (_email.lower(),),
                    ).fetchone()
                    _db.close(); _db = None
                except Exception:
                    if _db:
                        try: _db.close()
                        except Exception: pass
                    return self._json(503, {"error": "Bitcoin deposit address is not available"})

                if not _row:
                    return self._json(404, {"error": "A verified Bitcoin deposit address has not been assigned to this account."})

                # Do not return the cached address as the source of truth. Every
                # dashboard address-tab request is served from the authenticated
                # Fystack Production wallet endpoint with no browser-side provider key.
                try:
                    _fresh = FystackClient().get_btc_deposit_address(
                        str(_row["provider_wallet_id"]),
                        str(_row["provider_asset_id"]),
                    )
                    _fresh_address = str(
                        (_fresh or {}).get("address")
                        or (_fresh or {}).get("deposit_address")
                        or ""
                    ).strip()
                    if not is_bitcoin_mainnet_address(_fresh_address):
                        return self._json(502, {"error": "Fystack did not return a valid Bitcoin Mainnet address. The saved address was not displayed as current."})

                    _db = get_db()
                    _db.execute("BEGIN")
                    _updated = _db.execute(
                        """UPDATE bitcoin_deposit_addresses
                           SET address=?
                           WHERE id=? AND wallet_binding_id=? AND user_id=?
                             AND status='active' AND network_code='BTC_MAINNET'""",
                        (
                            _fresh_address,
                            _row["address_id"],
                            _row["wallet_binding_id"],
                            _row["user_id"],
                        ),
                    )
                    if _updated.rowcount != 1:
                        _db.rollback(); _db.close(); _db = None
                        return self._json(409, {"error": "The Bitcoin wallet assignment changed while refreshing. Reopen the address tab."})
                    _db.commit(); _db.close(); _db = None
                    _refreshed_at = now_iso()
                    return self._json(200, {
                        "ok": True,
                        "asset": "BTC",
                        "network": "BTC_MAINNET",
                        "address": _fresh_address,
                        "provider_asset_id": _row["provider_asset_id"],
                        "provider_network_id": _row["provider_network_id"],
                        "source": "fystack_production",
                        "refreshed_at": _refreshed_at,
                        "message": "Bitcoin Mainnet address refreshed directly from Fystack.",
                    })
                except FystackConfigurationError:
                    if _db:
                        try: _db.close()
                        except Exception: pass
                    return self._json(503, {"error": "Fystack Production credentials are not configured."})
                except FystackAPIError as _provider_error:
                    if _db:
                        try: _db.close()
                        except Exception: pass
                    return self._json(
                        int(getattr(_provider_error, "status", 503)),
                        {"error": "Fystack could not refresh the Bitcoin address. Reopen the tab to retry; the previous address has not been presented as current."},
                    )
                except Exception:
                    if _db:
                        try:
                            _db.rollback(); _db.close()
                        except Exception: pass
                    return self._json(503, {"error": "Live Bitcoin address refresh failed. Please retry."})
            # Root - friendly status for visiting backend URL directly (API-only, no homepage)
            if path == "/" and method == "GET":
                return self._json(200, {"ok": True, "service": "Cape Oreo backend", "status": "ok", "api": "/api/health", "frontend": "https://1investor.capeoreoinvestments.workers.dev", "note": "This is an API server. The website lives on Cloudflare. Use /api/health to check health."})
            # Owner-only Fystack workspace inventory. Read-only and deliberately
            # excludes balances, assets, addresses, wallet labels, and credentials.
            if path == "/api/owner/fystack/wallets" and method == "GET":
                _owner_ok, _owner_error = self._require_owner({})
                if not _owner_ok:
                    return self._json(401, _owner_error)
                try:
                    _limit = int(query.get("limit", ["100"])[0])
                    _offset = int(query.get("offset", ["0"])[0])
                except (TypeError, ValueError):
                    return self._json(400, {"error": "limit and offset must be whole numbers"})
                if _limit < 1 or _limit > 100 or _offset < 0 or _offset > 100000:
                    return self._json(400, {"error": "limit must be 1–100 and offset must be 0–100000"})
                try:
                    _fystack = FystackClient()
                    _inventory = _fystack.list_workspace_wallets(limit=_limit, offset=_offset)
                except FystackConfigurationError:
                    return self._json(503, {"error": "Fystack Production credentials are not configured"})
                except FystackAPIError:
                    return self._json(503, {"error": "Fystack Production inventory is unavailable"})
                except Exception:
                    return self._json(503, {"error": "Fystack Production inventory is unavailable"})
                if not isinstance(_inventory, list):
                    return self._json(502, {"error": "Fystack returned an unexpected wallet inventory format"})
                _binding_map = {}
                _binding_records_available = False
                _binding_db = None
                try:
                    _binding_db = get_db()
                    _binding_rows = _binding_db.execute(
                        "SELECT provider_wallet_id, user_id, provider_user_id, ownership_status FROM fystack_wallet_bindings WHERE workspace_id=?",
                        (os.environ.get("FYSTACK_WORKSPACE_ID", "").strip(),),
                    ).fetchall()
                    _binding_map = {
                        str(row["provider_wallet_id"]): row for row in _binding_rows
                    }
                    _binding_records_available = True
                    _binding_db.close()
                    _binding_db = None
                except Exception:
                    try:
                        _binding_db.close()
                    except Exception:
                        pass
                _safe_wallets = []
                for _wallet in _inventory:
                    if not isinstance(_wallet, dict):
                        continue
                    _wallet_id = _wallet.get("id")
                    if not isinstance(_wallet_id, str) or not _wallet_id.strip() or len(_wallet_id) > 128:
                        continue
                    _wallet_type = _wallet.get("wallet_type") if _wallet.get("wallet_type") in ("standard", "mpc", "hd_mpc") else None
                    _wallet_purpose = _wallet.get("wallet_purpose") if isinstance(_wallet.get("wallet_purpose"), str) else None
                    _binding = _binding_map.get(_wallet_id)
                    if _binding:
                        _ownership_status = str(_binding.get("ownership_status", "unbound"))
                    elif _wallet_type == "mpc" and _wallet_purpose == "general":
                        _ownership_status = "treasury"
                    else:
                        _ownership_status = "unbound"
                    _wallet_role = (
                        "treasury" if _wallet_type == "mpc" and _wallet_purpose == "general"
                        else "customer_hyper_deposit" if _wallet_type == "standard" and _wallet_purpose == "user"
                        else "other"
                    )
                    _safe = {
                        "wallet_id": _wallet_id.strip(),
                        "wallet_type": _wallet_type,
                        "wallet_purpose": _wallet_purpose,
                        "wallet_role": _wallet_role,
                        "ownership_verified": _ownership_status == "verified",
                        "ownership_status": _ownership_status,
                        "internal_customer_id": _binding.get("user_id") if _binding else None,
                    }
                    # Provider-specific ownership identifiers are surfaced only
                    # when the API actually supplies them; the documented list
                    # schema does not currently guarantee either field.
                    for _key in ("user_id", "principal_id"):
                        _value = _wallet.get(_key)
                        if isinstance(_value, str) and _value.strip() and len(_value) <= 128:
                            _safe[_key] = _value.strip()
                    _safe_wallets.append(_safe)
                return self._json(200, {
                    "ok": True,
                    "workspace_id": os.environ.get("FYSTACK_WORKSPACE_ID", "").strip(),
                    "limit": _limit,
                    "offset": _offset,
                    "count": len(_safe_wallets),
                    "wallets": _safe_wallets,
                    "binding_records_available": _binding_records_available,
                    "note": "Provider IDs are not Cape Oreo customer IDs. Ownership is verified only for an explicit, audited customer binding; unbound wallets remain unverified.",
                })
            if path == "/api/owner/fystack/bitcoin-withdrawals" and method == "GET":
                _owner_ok, _owner_error = self._require_owner({})
                if not _owner_ok:
                    return self._json(401, _owner_error)
                try:
                    _limit = int(query.get("limit", ["100"])[0])
                    _offset = int(query.get("offset", ["0"])[0])
                    if _limit < 1 or _limit > 100 or _offset < 0 or _offset > 100000:
                        return self._json(400, {"error": "limit must be 1–100 and offset must be 0–100000"})
                    _db = get_db()
                    _rows = _db.execute(
                        """SELECT id,user_id,wallet_binding_id,provider_wallet_id,provider_asset_id,
                                  provider_network_id,amount_sats,destination_address,status,
                                  request_fingerprint,provider_withdrawal_id,provider_status,
                                  owner_approved_at,tx_hash,created_at,updated_at,
                                  provider_execution_wallet_id
                           FROM bitcoin_withdrawal_requests
                           ORDER BY created_at DESC LIMIT ? OFFSET ?""",
                        (_limit, _offset),
                    ).fetchall()
                    _db.close()
                    return self._json(200, {
                        "ok": True,
                        "count": len(_rows),
                        "withdrawals": [{
                            "request_id": row["id"],
                            "customer_id": row["user_id"],
                            "wallet_binding_id": row["wallet_binding_id"],
                            "provider_wallet_id": row["provider_wallet_id"],
                            "provider_execution_wallet_id": row["provider_execution_wallet_id"],
                            "provider_asset_id": row["provider_asset_id"],
                            "provider_network_id": row["provider_network_id"],
                            "amount_sats": int(row["amount_sats"]),
                            "amount_btc": format(Decimal(int(row["amount_sats"])) / Decimal(100_000_000), ".8f"),
                            "destination_address": row["destination_address"],
                            "status": row["status"],
                            "provider_status": row["provider_status"],
                            "request_fingerprint": row["request_fingerprint"],
                            "provider_withdrawal_id": row["provider_withdrawal_id"],
                            "owner_approved_at": row["owner_approved_at"],
                            "tx_hash": row["tx_hash"],
                            "created_at": row["created_at"],
                            "updated_at": row["updated_at"],
                        } for row in _rows],
                    })
                except Exception:
                    try: _db.close()
                    except Exception: pass
                    return self._json(503, {"error": "Bitcoin withdrawal approval queue is unavailable"})

            if path == "/api/owner/fystack/bitcoin-withdrawals/approve" and method == "POST":
                if not ENABLE_FYSTACK_BTC_WITHDRAWALS:
                    return self._json(503, {"error": "Bitcoin withdrawals are not active"})
                _owner_ok, _owner_error = self._require_owner(body)
                if not _owner_ok:
                    return self._json(401, _owner_error)
                _request_id = str(body.get("request_id", "") or "").strip()
                _supplied = str(body.get("request_fingerprint", "") or "").strip()
                if not _request_id or not _supplied:
                    return self._json(400, {"error": "request_id and request_fingerprint are required"})
                _db = None
                try:
                    _db = get_db()
                    _db.execute("BEGIN")
                    _row = _db.execute(
                        "SELECT * FROM bitcoin_withdrawal_requests WHERE id=? FOR UPDATE",
                        (_request_id,),
                    ).fetchone()
                    if not _row:
                        _db.rollback(); _db.close()
                        return self._json(404, {"error": "Bitcoin withdrawal request not found"})
                    _current = btc_withdrawal_fingerprint(_row)
                    if not secrets.compare_digest(_current, str(_row["request_fingerprint"])) or not secrets.compare_digest(_current, _supplied):
                        _db.rollback(); _db.close()
                        return self._json(409, {"error": "Withdrawal details changed; approval fingerprint mismatch"})
                    if _row["provider_withdrawal_id"]:
                        _db.rollback(); _db.close()
                        return self._json(200, {
                            "ok": True,
                            "request_id": _request_id,
                            "status": _row["status"],
                            "provider_status": _row["provider_status"],
                            "provider_withdrawal_id": _row["provider_withdrawal_id"],
                            "duplicate": True,
                            "message": "This request already exists at Fystack. No duplicate withdrawal was submitted.",
                        })
                    if _row["status"] not in ("pending_approval", "owner_approved", "submitting"):
                        _db.rollback(); _db.close()
                        return self._json(409, {"error": "Only pending or previously approved requests awaiting provider submission may be submitted"})
                    _now = now_iso()
                    if _row["status"] == "pending_approval":
                        _db.execute(
                            """UPDATE bitcoin_withdrawal_requests
                               SET status='submitting',owner_approved_by='owner',
                                   owner_approved_at=?,updated_at=? WHERE id=?""",
                            (_now, _now, _request_id),
                        )
                        self._audit_in_transaction(
                            _db, "owner", "bitcoin_withdrawal_owner_approved", _request_id,
                            json.dumps({
                                "request_fingerprint": _current,
                                "provider_submission": "Fystack approval-gated request",
                            }, separators=(",", ":")),
                            self._ip(),
                        )
                    else:
                        _db.execute(
                            "UPDATE bitcoin_withdrawal_requests SET status='submitting',updated_at=? WHERE id=?",
                            (_now, _request_id),
                        )
                    _db.commit()
                    _row_data = dict(_row)
                    _db.close(); _db = None
                except Exception:
                    if _db:
                        try: _db.rollback(); _db.close()
                        except Exception: pass
                    return self._json(503, {"error": "Bitcoin withdrawal approval could not be recorded"})

                # Fystack creates its own signer-gated request. It does not broadcast
                # until the workspace's configured signer threshold approves it.
                # Reusing the persisted idempotency key makes retries safe after timeouts.
                try:
                    _client = FystackClient()
                    _execution_wallet_id = str(_row_data.get("provider_execution_wallet_id") or "").strip()
                    if not _execution_wallet_id:
                        # Customer Hyper wallets are swept into the MPC treasury.
                        # Resolve the existing MPC/general wallet from the live
                        # Fystack inventory; never create or replace a treasury wallet.
                        _configured_treasury_id = os.environ.get("FYSTACK_BTC_TREASURY_WALLET_ID", "").strip()
                        _treasury_matches = []
                        for _offset in range(0, 5000, 100):
                            _wallet_page = _client.list_workspace_wallets(limit=100, offset=_offset)
                            _treasury_matches.extend([
                                _wallet for _wallet in _wallet_page
                                if isinstance(_wallet, dict)
                                and str(_wallet.get("wallet_type", "")).lower() == "mpc"
                                and str(_wallet.get("wallet_purpose", "")).lower() == "general"
                                and _wallet.get("enabled", True) is not False
                            ])
                            if len(_wallet_page) < 100:
                                break
                        if _configured_treasury_id:
                            _treasury_matches = [
                                _wallet for _wallet in _treasury_matches
                                if str(_wallet.get("id") or "") == _configured_treasury_id
                            ]
                        if len(_treasury_matches) != 1:
                            raise FystackAPIError(
                                409,
                                "Fystack inventory must identify exactly one active MPC/general treasury wallet for BTC withdrawal execution.",
                            )
                        _execution_wallet_id = str(_treasury_matches[0].get("id") or "").strip()
                        if not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", _execution_wallet_id):
                            raise FystackAPIError(502, "Fystack treasury inventory returned an invalid MPC wallet ID.")
                        _db = get_db()
                        _db.execute(
                            """UPDATE bitcoin_withdrawal_requests
                               SET provider_execution_wallet_id=?,updated_at=?
                               WHERE id=? AND (provider_execution_wallet_id IS NULL OR provider_execution_wallet_id=?)""",
                            (_execution_wallet_id, now_iso(), _request_id, _execution_wallet_id),
                        )
                        _db.commit(); _db.close(); _db = None
                        _row_data["provider_execution_wallet_id"] = _execution_wallet_id

                    # Attach/restore the exact whitelisted BTC asset on the MPC
                    # treasury before submitting the payout. This operation is idempotent.
                    _client.add_asset_to_wallet(_execution_wallet_id, _row_data["provider_asset_id"])
                    _provider = _client.request_btc_withdrawal(
                        _execution_wallet_id,
                        _row_data["provider_asset_id"],
                        int(_row_data["amount_sats"]),
                        _row_data["destination_address"],
                        _row_data["provider_idempotency_key"],
                    )
                    _provider_id = str((_provider or {}).get("id") or "").strip()
                    if not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", _provider_id):
                        raise FystackAPIError(502, "Fystack withdrawal response did not include a valid request ID.")
                    if str((_provider or {}).get("wallet_id") or _execution_wallet_id) != _execution_wallet_id:
                        raise FystackAPIError(502, "Fystack withdrawal wallet did not match the MPC treasury wallet.")
                    if str((_provider or {}).get("asset_id") or _row_data["provider_asset_id"]) != str(_row_data["provider_asset_id"]):
                        raise FystackAPIError(502, "Fystack withdrawal asset did not match the approved BTC asset.")
                    if str((_provider or {}).get("recipient_address") or _row_data["destination_address"]) != str(_row_data["destination_address"]):
                        raise FystackAPIError(502, "Fystack withdrawal recipient did not match the approved destination.")
                    _provider_status = str((_provider or {}).get("status", "") or "").upper()
                    _local_status = fystack_withdrawal_local_status(_provider_status)
                    if not _local_status:
                        raise FystackAPIError(502, "Fystack returned an unsupported withdrawal status.")
                    _db = get_db()
                    _db.execute(
                        """UPDATE bitcoin_withdrawal_requests
                           SET provider_execution_wallet_id=?,provider_withdrawal_id=?,
                               provider_status=?,status=?,last_error_code=NULL,updated_at=? WHERE id=?""",
                        (_execution_wallet_id, _provider_id, _provider_status, _local_status, now_iso(), _request_id),
                    )
                    _db.commit(); _db.close(); _db = None
                    return self._json(202, {
                        "ok": True,
                        "request_id": _request_id,
                        "provider_withdrawal_id": _provider_id,
                        "provider_execution_wallet_id": _execution_wallet_id,
                        "execution_wallet_role": "mpc_treasury",
                        "status": _local_status,
                        "provider_status": _provider_status,
                        "broadcasted": _provider_status in ("EXECUTED", "SUCCESS"),
                        "message": "Fystack created the withdrawal request. Its workspace signer approvals must complete before it is broadcast on Bitcoin Mainnet.",
                    })
                except FystackAPIError as _provider_error:
                    _status = int(getattr(_provider_error, "status", 502))
                    _code = getattr(_provider_error, "provider_code", None)
                    try:
                        _db = get_db()
                        _db.execute(
                            """UPDATE bitcoin_withdrawal_requests
                               SET status='owner_approved',last_error_code=?,updated_at=? WHERE id=?""",
                            ("provider_submit_http_" + str(_status) + ("_code_" + str(_code) if _code is not None else ""),now_iso(),_request_id),
                        )
                        _db.commit(); _db.close(); _db = None
                    except Exception:
                        if _db:
                            try: _db.close()
                            except Exception: pass
                    return self._json(502, {
                        "error": "Fystack did not accept the withdrawal request (HTTP " + str(_status) + (", provider code " + str(_code) if _code is not None else "") + "). The same idempotency key is retained for a safe retry.",
                        "provider_http_status": _status,
                        "provider_code": _code,
                    })
                except Exception as _submit_error:
                    try:
                        _db = get_db()
                        _db.execute(
                            """UPDATE bitcoin_withdrawal_requests
                               SET status='owner_approved',last_error_code=?,updated_at=? WHERE id=?""",
                            ("provider_submit_" + type(_submit_error).__name__,now_iso(),_request_id),
                        )
                        _db.commit(); _db.close(); _db = None
                    except Exception:
                        if _db:
                            try: _db.close()
                            except Exception: pass
                    return self._json(503, {
                        "error": "The Fystack withdrawal request could not be reconciled. The same provider idempotency key is retained; retry this same approved request, not a new one.",
                    })

            if path == "/api/owner/fystack/bitcoin-withdrawals/record-provider" and method == "POST":
                _owner_ok, _owner_error = self._require_owner(body)
                if not _owner_ok:
                    return self._json(401, _owner_error)
                _request_id = str(body.get("request_id", "") or "").strip()
                _provider_id = str(body.get("provider_withdrawal_id", "") or "").strip()
                _fingerprint = str(body.get("request_fingerprint", "") or "").strip()
                if not _request_id or not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", _provider_id):
                    return self._json(400, {"error": "request_id and valid Fystack withdrawal UUID are required"})
                _db = None
                try:
                    _db = get_db()
                    _row = _db.execute(
                        "SELECT * FROM bitcoin_withdrawal_requests WHERE id=?",
                        (_request_id,),
                    ).fetchone()
                    _db.close(); _db = None
                    if not _row:
                        return self._json(404, {"error": "Local Bitcoin withdrawal request not found"})
                    _current = btc_withdrawal_fingerprint(_row)
                    if not secrets.compare_digest(_current, str(_row["request_fingerprint"])) or not secrets.compare_digest(_current, _fingerprint):
                        return self._json(409, {"error": "Approved withdrawal fingerprint does not match the current request"})
                    if _row["status"] not in ("owner_approved", "provider_pending_approval", "queued", "funding_gas", "processing", "executed"):
                        return self._json(409, {"error": "The local withdrawal must be owner-approved before linking a provider request"})
                    if _row["provider_withdrawal_id"] and _row["provider_withdrawal_id"] != _provider_id:
                        return self._json(409, {"error": "A different Fystack withdrawal is already linked to this request"})
                    _execution_wallet_id = str(_row.get("provider_execution_wallet_id") or _row["provider_wallet_id"])
                    _provider = FystackClient().get_withdrawal_status(
                        _execution_wallet_id, _provider_id
                    )
                    if str((_provider or {}).get("id", "")) != _provider_id:
                        return self._json(409, {"error": "Fystack withdrawal ID does not match provider status response"})
                    if str((_provider or {}).get("wallet_id", "")) != _execution_wallet_id:
                        return self._json(409, {"error": "Fystack withdrawal belongs to a different execution wallet"})
                    if str((_provider or {}).get("asset_id", "")) != str(_row["provider_asset_id"]):
                        return self._json(409, {"error": "Fystack withdrawal asset does not match the approved BTC asset"})
                    if str((_provider or {}).get("recipient_address", "")) != str(_row["destination_address"]):
                        return self._json(409, {"error": "Fystack withdrawal destination does not match owner-approved destination"})
                    if btc_amount_to_satoshis((_provider or {}).get("amount")) != int(_row["amount_sats"]):
                        return self._json(409, {"error": "Fystack withdrawal amount does not match the owner-approved satoshi amount"})
                    _provider_status = str((_provider or {}).get("status", "") or "").upper()
                    _local_status = fystack_withdrawal_local_status(_provider_status)
                    if not _local_status:
                        return self._json(409, {"error": "Fystack returned an unsupported withdrawal status"})
                    _db = get_db()
                    _now = now_iso()
                    _db.execute(
                        """UPDATE bitcoin_withdrawal_requests
                           SET provider_execution_wallet_id=?,provider_withdrawal_id=?,provider_status=?,status=?,updated_at=?
                           WHERE id=?""",
                        (_execution_wallet_id, _provider_id, _provider_status, _local_status, _now, _request_id),
                    )
                    _db.commit(); _db.close(); _db = None
                    return self._json(200, {
                        "ok": True,
                        "request_id": _request_id,
                        "provider_withdrawal_id": _provider_id,
                        "status": _local_status,
                        "provider_status": _provider_status,
                        "message": "Provider request linked after read-only reconciliation. Fystack signer approval remains independent.",
                    })
                except FystackConfigurationError:
                    return self._json(503, {"error": "Fystack Production credentials are not configured"})
                except FystackAPIError:
                    return self._json(503, {"error": "Fystack withdrawal status is unavailable"})
                except FystackWebhookPayloadError as exc:
                    return self._json(409, {"error": str(exc)})
                except Exception:
                    if _db:
                        try: _db.close()
                        except Exception: pass
                    return self._json(503, {"error": "Provider withdrawal reconciliation failed"})

            if path == "/api/owner/fystack/bitcoin-withdrawals/sync" and method == "POST":
                _owner_ok, _owner_error = self._require_owner(body)
                if not _owner_ok:
                    return self._json(401, _owner_error)
                _request_id = str(body.get("request_id", "") or "").strip()
                if not _request_id:
                    return self._json(400, {"error": "request_id is required"})
                _db = None
                try:
                    _db = get_db()
                    _row = _db.execute(
                        "SELECT * FROM bitcoin_withdrawal_requests WHERE id=?",
                        (_request_id,),
                    ).fetchone()
                    _db.close(); _db = None
                    if not _row:
                        return self._json(404, {"error": "Bitcoin withdrawal request not found"})
                    if _row["status"] == "completed":
                        return self._json(200, {
                            "ok": True,
                            "request_id": _request_id,
                            "status": "completed",
                            "tx_hash": _row["tx_hash"],
                            "duplicate": True,
                        })
                    if not _row["provider_withdrawal_id"]:
                        return self._json(409, {"error": "A Fystack withdrawal must be linked before status reconciliation"})
                    _client = FystackClient()
                    _execution_wallet_id = str(_row.get("provider_execution_wallet_id") or _row["provider_wallet_id"])
                    _provider = _client.get_withdrawal_status(
                        _execution_wallet_id, _row["provider_withdrawal_id"]
                    )
                    if str((_provider or {}).get("id", "")) != str(_row["provider_withdrawal_id"]):
                        return self._json(409, {"error": "Fystack withdrawal ID does not match local request"})
                    if str((_provider or {}).get("wallet_id", "")) != _execution_wallet_id:
                        return self._json(409, {"error": "Fystack withdrawal execution wallet does not match local request"})
                    if str((_provider or {}).get("asset_id", "")) != str(_row["provider_asset_id"]):
                        return self._json(409, {"error": "Fystack withdrawal asset does not match local request"})
                    if str((_provider or {}).get("recipient_address", "")) != str(_row["destination_address"]):
                        return self._json(409, {"error": "Fystack withdrawal destination does not match local request"})
                    try:
                        _provider_amount_sats = btc_amount_to_satoshis((_provider or {}).get("amount"))
                    except FystackWebhookPayloadError:
                        return self._json(409, {"error": "Fystack withdrawal amount is invalid"})
                    if _provider_amount_sats != int(_row["amount_sats"]):
                        return self._json(409, {"error": "Fystack withdrawal amount does not match local request"})
                    _provider_status = str((_provider or {}).get("status", "") or "").upper()
                    _local_status = fystack_withdrawal_local_status(_provider_status)
                    if not _local_status:
                        return self._json(502, {"error": "Fystack returned an unsupported withdrawal status"})

                    if _provider_status in ("FAILED", "CANCELLED", "REJECTED", "DENIED_BY_POLICY"):
                        _db = get_db()
                        _now = now_iso()
                        _db.execute(
                            """UPDATE bitcoin_withdrawal_requests
                               SET status=?,provider_status=?,updated_at=? WHERE id=?""",
                            (_local_status, _provider_status, _now, _request_id),
                        )
                        _db.commit(); _db.close(); _db = None
                        return self._json(200, {
                            "ok": True,
                            "request_id": _request_id,
                            "status": _local_status,
                            "provider_status": _provider_status,
                            "reservation_released": True,
                            "ledger_debit_posted": False,
                        })

                    if _provider_status != "SUCCESS":
                        _db = get_db()
                        _now = now_iso()
                        _db.execute(
                            """UPDATE bitcoin_withdrawal_requests
                               SET status=?,provider_status=?,updated_at=? WHERE id=?""",
                            (_local_status, _provider_status, _now, _request_id),
                        )
                        _db.commit(); _db.close(); _db = None
                        return self._json(200, {
                            "ok": True,
                            "request_id": _request_id,
                            "status": _local_status,
                            "provider_status": _provider_status,
                            "reservation_retained": True,
                            "ledger_debit_posted": False,
                            "message": "Fystack has not reached final SUCCESS. The satoshi reservation remains active.",
                        })

                    _provider_tx = (_provider or {}).get("transaction")
                    if not isinstance(_provider_tx, dict):
                        return self._json(409, {"error": "Fystack SUCCESS response has no transaction evidence"})
                    _provider_tx_hash = str(_provider_tx.get("tx_hash") or _provider_tx.get("hash") or "").lower()
                    if not re.fullmatch(r"[0-9a-f]{64}", _provider_tx_hash):
                        return self._json(409, {"error": "Fystack final transaction hash is missing or invalid"})
                    if str(_provider_tx.get("status", "") or "").lower() != "confirmed":
                        return self._json(409, {"error": "Fystack transaction is not confirmed; no debit was posted"})

                    _created_day = str(_row["created_at"] or "")[:10]
                    _today = datetime.now(timezone.utc).date().isoformat()
                    _provider_rows = _client.list_workspace_transactions(
                        direction="out",
                        statuses=["confirmed"],
                        limit=100,
                        offset=0,
                        date_from=_created_day,
                        date_to=_today,
                        asset_id=_row["provider_asset_id"],
                        network_id=_row["provider_network_id"],
                    )
                    _matches = []
                    for _candidate in _provider_rows:
                        if not isinstance(_candidate, dict):
                            continue
                        _candidate_hash = str(_candidate.get("tx_hash") or "").lower()
                        try:
                            _candidate_sats = btc_amount_to_satoshis(_candidate.get("amount"))
                        except FystackWebhookPayloadError:
                            continue
                        if (
                            _candidate_hash == _provider_tx_hash
                            and str(_candidate.get("wallet_id", "")) == _execution_wallet_id
                            and str(_candidate.get("asset_id", "")) == str(_row["provider_asset_id"])
                            and str(_candidate.get("network_id", "")) == str(_row["provider_network_id"])
                            and str(_candidate.get("to_address", "")) == str(_row["destination_address"])
                            and str(_candidate.get("direction", "")).lower() == "out"
                            and str(_candidate.get("status", "")).lower() == "confirmed"
                            and _candidate_sats == int(_row["amount_sats"])
                            and isinstance(_candidate.get("id"), str)
                            and _candidate.get("id")
                        ):
                            _matches.append(_candidate)
                    if len(_matches) != 1:
                        return self._json(409, {"error": "No unique confirmed Fystack workspace transaction matches the approved withdrawal; no debit was posted"})
                    _confirmed = _matches[0]
                    _block_height = _confirmed.get("block_number")
                    if not isinstance(_block_height, int) or isinstance(_block_height, bool) or _block_height <= 0:
                        return self._json(409, {"error": "Confirmed Fystack transaction has no valid block height; no debit was posted"})

                    _db = get_db()
                    _db.execute("BEGIN")
                    _locked = _db.execute(
                        "SELECT * FROM bitcoin_withdrawal_requests WHERE id=? FOR UPDATE",
                        (_request_id,),
                    ).fetchone()
                    if not _locked:
                        _db.rollback(); _db.close()
                        return self._json(404, {"error": "Bitcoin withdrawal request disappeared"})
                    # Serialize settlement against new customer withdrawals so
                    # balance and active reservations cannot be read mid-transition.
                    _locked_user = _db.execute(
                        "SELECT id FROM users WHERE id=? FOR UPDATE",
                        (_locked["user_id"],),
                    ).fetchone()
                    if not _locked_user:
                        _db.rollback(); _db.close()
                        return self._json(404, {"error": "Bitcoin withdrawal customer account no longer exists"})
                    _current = btc_withdrawal_fingerprint(_locked)
                    if not secrets.compare_digest(_current, str(_locked["request_fingerprint"])):
                        _db.rollback(); _db.close()
                        return self._json(409, {"error": "Withdrawal request changed during reconciliation"})
                    if _locked["status"] == "completed":
                        _db.rollback(); _db.close()
                        return self._json(200, {
                            "ok": True, "request_id": _request_id,
                            "status": "completed", "tx_hash": _locked["tx_hash"],
                            "duplicate": True,
                        })
                    if str(_locked["provider_withdrawal_id"]) != str(_row["provider_withdrawal_id"]):
                        _db.rollback(); _db.close()
                        return self._json(409, {"error": "Provider withdrawal reference changed during reconciliation"})
                    _now = now_iso()
                    _debit_id = "btc-led-" + secrets.token_hex(12)
                    _debit_cursor = _db.execute(
                        """INSERT INTO bitcoin_ledger_entries
                           (id,user_id,wallet_binding_id,provider_workspace_id,
                            provider_transaction_id,provider_event_key,provider_asset_id,
                            provider_network_id,network_code,tx_hash,amount_sats,
                            entry_type,block_height,created_at,created_by)
                           VALUES (?,?,?,?,?,?,?,?,'BTC_MAINNET',?,?,'debit',?,?,?)
                           ON CONFLICT DO NOTHING""",
                        (
                            _debit_id, _locked["user_id"], _locked["wallet_binding_id"],
                            os.environ.get("FYSTACK_WORKSPACE_ID", "").strip(),
                            str(_confirmed["id"]), "withdrawal:" + _request_id,
                            _locked["provider_asset_id"], _locked["provider_network_id"],
                            _provider_tx_hash, int(_locked["amount_sats"]), _block_height,
                            _now, "fystack_withdrawal_success",
                        ),
                    )
                    if _debit_cursor.rowcount == 0:
                        _existing_debit = _db.execute(
                            """SELECT user_id,wallet_binding_id,provider_transaction_id,
                                      provider_event_key,amount_sats,tx_hash
                               FROM bitcoin_ledger_entries
                               WHERE provider_workspace_id=? AND
                                 (provider_transaction_id=? OR provider_event_key=? OR
                                  (network_code='BTC_MAINNET' AND wallet_binding_id=? AND tx_hash=? AND entry_type='debit'))
                               LIMIT 1""",
                            (
                                os.environ.get("FYSTACK_WORKSPACE_ID", "").strip(),
                                str(_confirmed["id"]),
                                "withdrawal:" + _request_id,
                                _locked["wallet_binding_id"],
                                _provider_tx_hash,
                            ),
                        ).fetchone()
                        if not _existing_debit or (
                            str(_existing_debit["user_id"]) != str(_locked["user_id"])
                            or str(_existing_debit["wallet_binding_id"]) != str(_locked["wallet_binding_id"])
                            or str(_existing_debit["provider_transaction_id"]) != str(_confirmed["id"])
                            or str(_existing_debit["provider_event_key"]) != "withdrawal:" + _request_id
                            or int(_existing_debit["amount_sats"]) != int(_locked["amount_sats"])
                            or str(_existing_debit["tx_hash"]).lower() != _provider_tx_hash
                        ):
                            _db.rollback(); _db.close(); _db = None
                            return self._json(409, {"error": "A conflicting BTC debit already exists; withdrawal was not marked completed"})
                    _db.execute(
                        """UPDATE bitcoin_withdrawal_requests
                           SET status='completed',provider_status='SUCCESS',
                               tx_hash=?,updated_at=?,completed_at=?
                           WHERE id=?""",
                        (_provider_tx_hash, _now, _now, _request_id),
                    )
                    self._audit_in_transaction(
                        _db, "owner", "bitcoin_withdrawal_settled", _request_id,
                        json.dumps({
                            "provider_transaction_id": _confirmed["id"],
                            "tx_hash": _provider_tx_hash,
                            "amount_sats": int(_locked["amount_sats"]),
                            "block_height": _block_height,
                        }, separators=(",", ":")),
                        self._ip(),
                    )
                    _db.commit(); _db.close(); _db = None
                    return self._json(200, {
                        "ok": True,
                        "request_id": _request_id,
                        "status": "completed",
                        "provider_status": "SUCCESS",
                        "tx_hash": _provider_tx_hash,
                        "amount_sats": int(_locked["amount_sats"]),
                        "ledger_debit_posted": True,
                    })
                except FystackConfigurationError:
                    if _db:
                        try: _db.close()
                        except Exception: pass
                    return self._json(503, {"error": "Fystack Production credentials are not configured"})
                except FystackAPIError:
                    if _db:
                        try: _db.close()
                        except Exception: pass
                    return self._json(503, {"error": "Fystack withdrawal status or workspace transaction history is unavailable"})
                except Exception:
                    if _db:
                        try: _db.rollback(); _db.close()
                        except Exception: pass
                    return self._json(503, {"error": "Bitcoin withdrawal reconciliation failed; no unverified ledger debit is allowed"})

            if path == "/api/owner/fystack/bitcoin-withdrawals/reject" and method == "POST":
                _owner_ok, _owner_error = self._require_owner(body)
                if not _owner_ok:
                    return self._json(401, _owner_error)
                _request_id = str(body.get("request_id", "") or "").strip()
                _fingerprint = str(body.get("request_fingerprint", "") or "").strip()
                _reason = str(body.get("reason", "") or "").strip()
                if not _request_id or len(_request_id) > 100 or len(_reason) < 5 or len(_reason) > 500:
                    return self._json(400, {"error": "request_id and a 5–500 character rejection reason are required"})
                _db = None
                try:
                    _db = get_db()
                    _db.execute("BEGIN")
                    _row = _db.execute(
                        "SELECT * FROM bitcoin_withdrawal_requests WHERE id=? FOR UPDATE",
                        (_request_id,),
                    ).fetchone()
                    if not _row:
                        _db.rollback(); _db.close()
                        return self._json(404, {"error": "Bitcoin withdrawal request not found"})
                    _current = btc_withdrawal_fingerprint(_row)
                    if not secrets.compare_digest(_current, str(_row["request_fingerprint"])) or not secrets.compare_digest(_current, _fingerprint):
                        _db.rollback(); _db.close()
                        return self._json(409, {"error": "Withdrawal details changed; approval fingerprint mismatch"})
                    if _row["status"] != "pending_approval":
                        _db.rollback(); _db.close()
                        return self._json(409, {"error": "Only pending owner-review requests may be rejected"})
                    _now = now_iso()
                    _db.execute(
                        """UPDATE bitcoin_withdrawal_requests
                           SET status='rejected',owner_approved_by='owner',owner_approved_at=?,
                               last_error_code=?,updated_at=? WHERE id=?""",
                        (_now, _reason[:240], _now, _request_id),
                    )
                    self._audit_in_transaction(
                        _db, "owner", "bitcoin_withdrawal_rejected", _request_id,
                        json.dumps({"request_fingerprint": _current, "reason": _reason[:500]}, separators=(",", ":")),
                        self._ip(),
                    )
                    _db.commit(); _db.close(); _db = None
                    return self._json(200, {"ok": True, "request_id": _request_id, "status": "rejected"})
                except Exception:
                    if _db:
                        try: _db.rollback(); _db.close()
                        except Exception: pass
                    return self._json(503, {"error": "Bitcoin withdrawal rejection could not be recorded"})

            if path == "/api/owner/fystack/customer-referral-code" and method == "GET":
                _owner_ok, _owner_error = self._require_owner({})
                if not _owner_ok:
                    return self._json(401, _owner_error)
                _email = str(query.get("email", [""])[0] or "").strip().lower()
                if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", _email):
                    return self._json(400, {"error": "Enter the customer's account email."})
                _db = get_db()
                try:
                    _db.execute("BEGIN")
                    _user = _db.execute(
                        "SELECT id,email,referral_code,status,email_verified FROM users WHERE LOWER(email)=? FOR UPDATE",
                        (_email,),
                    ).fetchone()
                    if not _user:
                        return self._json(404, {"error": "No Cape Oreo account matches that email."})
                    if _user["status"] != "Success" or not bool(_user["email_verified"]):
                        return self._json(409, {"error": "The customer account must be active and email-verified before wallet ownership can be matched."})
                    _code = str(_user["referral_code"] or "").strip().upper()
                    if not _code:
                        for _attempt in range(5):
                            _candidate = "CAPE-" + secrets.token_hex(8).upper()
                            _collision = _db.execute(
                                "SELECT id FROM users WHERE UPPER(referral_code)=?",
                                (_candidate,),
                            ).fetchone()
                            if not _collision:
                                _code = _candidate
                                _db.execute(
                                    "UPDATE users SET referral_code=?,updated_at=? WHERE id=? AND (referral_code IS NULL OR BTRIM(referral_code)='')",
                                    (_code,now_iso(),_user["id"]),
                                )
                                _db.commit()
                                _user = _db.execute(
                                    "SELECT id,email,referral_code,status,email_verified FROM users WHERE id=?",
                                    (_user["id"],),
                                ).fetchone()
                                _code = str(_user["referral_code"] or "").strip().upper()
                                break
                        if not _code:
                            return self._json(503, {"error": "A unique customer referral code could not be issued. Retry the account lookup."})
                    _matches = _db.execute(
                        "SELECT COUNT(*) c FROM users WHERE UPPER(referral_code)=?",
                        (_code,),
                    ).fetchone()["c"]
                    if int(_matches or 0) != 1:
                        return self._json(409, {"error": "This referral code is not unique. Refresh the customer's code before provisioning."})
                    return self._json(200, {
                        "ok": True,
                        "customer_email": _user["email"],
                        "customer_referral_code": _code,
                        "code_status": "active",
                        "account_status": _user["status"],
                        "email_verified": True,
                        "ownership_match_ready": True,
                        "referral_rewards_active": False,
                    })
                finally:
                    _db.close()

            if path == "/api/owner/fystack/bitcoin-wallets/provision" and method == "POST":
                _owner_ok, _owner_error = self._require_owner(body)
                if not _owner_ok:
                    return self._json(401, _owner_error)
                _email = str(body.get("customer_email", "") or "").strip().lower()
                _customer_code = str(body.get("customer_referral_code", "") or "").strip().upper()
                if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", _email):
                    return self._json(400, {"error": "A valid, verified customer email is required."})
                if not re.fullmatch(r"[A-Z0-9][A-Z0-9_-]{3,63}", _customer_code):
                    return self._json(400, {"error": "Load the customer's own active referral code before provisioning."})
                if body.get("customer_relationship_confirmed") is not True:
                    return self._json(400, {"error": "Confirm that the customer identity and account relationship have been verified."})

                _db = None
                _provision_id = None
                _workspace = os.environ.get("FYSTACK_WORKSPACE_ID", "").strip()
                _sweep_task_id = os.environ.get("FYSTACK_BTC_SWEEP_TASK_ID", "").strip() or None
                _stage = "initialization"
                _creation_status_from_create = ""
                try:
                    if not _workspace:
                        return self._json(503, {"error": "Fystack Production workspace is not configured."})
                    _db = get_db()
                    _user = _db.execute(
                        """SELECT id,email,referral_code FROM users
                           WHERE LOWER(email)=? AND email_verified=1 AND status='Success'""",
                        (_email,),
                    ).fetchone()
                    if not _user:
                        _db.close(); _db = None
                        return self._json(404, {"error": "No active, email-verified Cape Oreo customer matches that email."})
                    if str(_user["referral_code"] or "").strip().upper() != _customer_code:
                        _db.close(); _db = None
                        return self._json(409, {"error": "The referral code must belong to this exact customer account. Load the customer's code again."})
                    _code_count = _db.execute(
                        "SELECT COUNT(*) c FROM users WHERE UPPER(referral_code)=?",
                        (_customer_code,),
                    ).fetchone()["c"]
                    if int(_code_count or 0) != 1:
                        _db.close(); _db = None
                        return self._json(409, {"error": "The customer referral code is not unique. Refresh the code before provisioning."})
                    _user_id = str(_user["id"])
                    _proof_digest = hashlib.sha256(
                        ("cape-oreo-customer-referral:" + _workspace + ":" + _user_id + ":" + _customer_code).encode("utf-8")
                    ).hexdigest()[:24].upper()
                    _proof = "CO-REF-MATCH-" + _proof_digest
                    _lock_key = "cape-fystack-customer-wallet:" + _workspace + ":" + _user_id
                    _db.execute("SELECT pg_advisory_lock(hashtext(?))", (_lock_key,))
                    _db.commit()

                    _existing = _db.execute(
                        """SELECT id,provider_wallet_id,ownership_status
                           FROM fystack_wallet_bindings
                           WHERE user_id=? AND workspace_id=? AND wallet_purpose='user'
                           LIMIT 1""",
                        (_user_id, _workspace),
                    ).fetchone()
                    if _existing:
                        _address_row = _db.execute(
                            """SELECT address,status FROM bitcoin_deposit_addresses
                               WHERE wallet_binding_id=? AND user_id=? AND network_code='BTC_MAINNET'
                               ORDER BY created_at DESC LIMIT 1""",
                            (_existing["id"], _user_id),
                        ).fetchone()
                        _provisioning_state = _db.execute(
                            """SELECT sweep_task_id FROM fystack_wallet_provisioning
                               WHERE user_id=? AND workspace_id=? LIMIT 1""",
                            (_user_id, _workspace),
                        ).fetchone()
                        _sweep_attached = bool(
                            _provisioning_state and _provisioning_state["sweep_task_id"]
                        )
                        _result = {
                            "ok": True, "already_provisioned": True,
                            "ownership_status": _existing["ownership_status"],
                            "wallet_binding_id": _existing["id"],
                            "provider_wallet_id": _existing["provider_wallet_id"],
                            "address": _address_row["address"] if _address_row else None,
                            "address_status": _address_row["status"] if _address_row else None,
                            "customer_deposits_enabled": bool(ENABLE_FYSTACK_BTC_DEPOSITS and ENABLE_FYSTACK_BTC_SETTLEMENT),
                            "sweep_task_attached": _sweep_attached,
                            "automatic_treasury_sweep": "configured" if _sweep_attached else "not_configured",
                        }
                        _db.close(); _db = None
                        return self._json(200, _result)

                    _client = FystackClient()
                    _stage = "network_catalog"
                    _networks = _client.list_networks("Bitcoin")
                    _btc_networks = [
                        n for n in _networks if isinstance(n, dict)
                        and str(n.get("internal_code", "")).upper() == "BTC_MAINNET"
                        and (n.get("is_testnet") is False or "is_testnet" not in n)
                        and n.get("disabled") is False
                        and n.get("is_rpc_active") is True
                        and n.get("rpc_health_status") == "healthy"
                    ]
                    if len(_btc_networks) != 1:
                        return self._json(409, {"error": "Fystack must report exactly one healthy Bitcoin Mainnet network."})
                    _network = _btc_networks[0]
                    _stage = "btc_asset_catalog"
                    _assets = _client.list_assets("BTC", _network.get("id"))
                    _btc_assets = [
                        a for a in _assets if isinstance(a, dict)
                        and str(a.get("symbol", "")).upper() == "BTC"
                        and a.get("network_id") == _network.get("id")
                        and a.get("is_native") is True
                        and a.get("is_whitelisted") is True
                        and str(a.get("address_type", "")).lower() == "btc"
                    ]
                    if len(_btc_assets) != 1:
                        return self._json(409, {"error": "Fystack must report exactly one whitelisted native BTC asset on Bitcoin Mainnet."})
                    _asset = _btc_assets[0]

                    _identity_digest = hashlib.sha256(
                        (_workspace + ":" + _user_id).encode("utf-8")
                    ).hexdigest()[:24]
                    _wallet_name = "cape_customer_" + _identity_digest
                    _provision = _db.execute(
                        """SELECT id,deterministic_wallet_name,provider_wallet_id,sweep_task_id,status,last_error_code
                           FROM fystack_wallet_provisioning
                           WHERE user_id=? AND workspace_id=? FOR UPDATE""",
                        (_user_id, _workspace),
                    ).fetchone()
                    _new_provision = _provision is None
                    if _new_provision:
                        _provision_id = "fyp-" + secrets.token_hex(12)
                        _now = now_iso()
                        _db.execute(
                            """INSERT INTO fystack_wallet_provisioning
                               (id,user_id,workspace_id,deterministic_wallet_name,
                                ownership_verification_reference,sweep_task_id,status,created_at,updated_at)
                               VALUES (?,?,?,?,?,?, 'creating',?,?)""",
                            (_provision_id,_user_id,_workspace,_wallet_name,_proof,_sweep_task_id,_now,_now),
                        )
                        _db.commit()
                        _provider_wallet_id = None
                    else:
                        _provision_id = str(_provision["id"])
                        _wallet_name = str(_provision["deterministic_wallet_name"])
                        _provider_wallet_id = _provision["provider_wallet_id"]
                        if _provision["status"] == "failed":
                            _db.close(); _db = None
                            return self._json(409, {"error": "This customer wallet provisioning attempt is marked failed. Reconcile the existing provider wallet before retrying."})
                        if _provision["sweep_task_id"] and _sweep_task_id and str(_provision["sweep_task_id"]) != _sweep_task_id:
                            _sweep_task_id = str(_provision["sweep_task_id"])
                        _db.commit()

                    _provider_wallet = None
                    if not _provider_wallet_id:
                        _stage = "wallet_inventory"
                        for _offset in range(0, 5000, 100):
                            _page = _client.list_workspace_wallets(limit=100, offset=_offset)
                            _matches = [
                                w for w in _page if isinstance(w, dict)
                                and str(w.get("name", "")) == _wallet_name
                            ]
                            if _matches:
                                if len(_matches) != 1:
                                    return self._json(409, {"error": "Multiple provider wallets match this customer provisioning name. Manual reconciliation is required."})
                                _provider_wallet = _matches[0]
                                break
                            if len(_page) < 100:
                                break
                        if _provider_wallet:
                            _provider_wallet_id = str(_provider_wallet.get("id", "") or "")
                            if (
                                _provider_wallet.get("wallet_type") != "standard"
                                or _provider_wallet.get("wallet_purpose") != "user"
                            ):
                                return self._json(409, {"error": "The existing matching provider wallet is not a Hyper user wallet."})
                            try:
                                _existing_value = float(_provider_wallet["value_usd"])
                            except (KeyError, TypeError, ValueError):
                                _existing_value = float("inf")
                            if _existing_value != 0 or bool(_provider_wallet.get("top_assets")):
                                return self._json(409, {"error": "The matching Hyper wallet already has assets or value and cannot be assigned as a new customer deposit wallet."})
                            _db.execute(
                                """UPDATE fystack_wallet_provisioning
                                   SET provider_wallet_id=?,status='created',updated_at=? WHERE id=?""",
                                (_provider_wallet_id,now_iso(),_provision_id),
                            )
                            _db.commit()
                        elif not _new_provision and str(_provision["last_error_code"] or "") in ("provider_create_pending", "provider_wallet_id_missing"):
                            # A prior create response may have been lost after Fystack accepted it.
                            # Wait for the deterministic wallet to appear instead of creating a duplicate.
                            return self._json(202, {"ok": True, "status": "creating", "message": "Customer Hyper wallet creation is still reconciling in Fystack. Refresh shortly; no duplicate wallet will be requested."})
                        else:
                            try:
                                _stage = "wallet_creation"
                                _created = _client.create_user_wallet(_wallet_name, _sweep_task_id)
                            except FystackAPIError as _create_error:
                                if 400 <= int(getattr(_create_error, "status", 503)) < 500:
                                    _db.execute(
                                        "UPDATE fystack_wallet_provisioning SET status='failed',last_error_code='provider_create_rejected',updated_at=? WHERE id=?",
                                        (now_iso(),_provision_id),
                                    )
                                    _db.commit()
                                    return self._json(503, {"error": "Fystack rejected the Hyper wallet creation request. No customer wallet was bound."})
                                # The provider may have accepted the create before the connection failed.
                                # Keep the deterministic provisioning record so the next request checks inventory.
                                _db.execute(
                                    "UPDATE fystack_wallet_provisioning SET last_error_code='provider_create_pending',updated_at=? WHERE id=?",
                                    (now_iso(),_provision_id),
                                )
                                _db.commit()
                                return self._json(202, {"ok": True, "status": "creating", "message": "Fystack wallet creation is being reconciled. Refresh shortly; the system will reuse a matching wallet and will not issue a duplicate."})
                            _provider_wallet_id = str((_created or {}).get("wallet_id") or (_created or {}).get("id") or "")
                            _creation_status_from_create = str((_created or {}).get("status", "") or "").strip().lower()
                            if not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", _provider_wallet_id):
                                _db.execute(
                                    "UPDATE fystack_wallet_provisioning SET last_error_code='provider_wallet_id_missing',updated_at=? WHERE id=?",
                                    (now_iso(),_provision_id),
                                )
                                _db.commit()
                                return self._json(202, {"ok": True, "status": "creating", "message": "Fystack accepted the wallet request. The provider inventory is being reconciled before binding."})
                            _db.execute(
                                """UPDATE fystack_wallet_provisioning
                                   SET provider_wallet_id=?,status='created',last_error_code=NULL,updated_at=?
                                   WHERE id=?""",
                                (_provider_wallet_id,now_iso(),_provision_id),
                            )
                            _db.commit()

                    if not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", str(_provider_wallet_id or "")):
                        return self._json(202, {"ok": True, "status": "creating", "message": "Fystack customer wallet is not ready yet. Refresh shortly; the provisioning record prevents duplicates."})

                    # Fystack documents standard/Hyper wallets as immediately ready.
                    # The creation-status route is for asynchronous wallet types; Fystack
                    # can return 404 for Hyper wallet IDs, including on a retry after the
                    # wallet ID has already been persisted. Never gate Hyper address
                    # issuance on that unnecessary endpoint.
                    _creation = {"wallet_id": _provider_wallet_id, "status": "success"}
                    _creation_status = "success"
                    if _creation_status == "error":
                        _db.execute(
                            "UPDATE fystack_wallet_provisioning SET status='failed',last_error_code='provider_creation_failed',updated_at=? WHERE id=?",
                            (now_iso(),_provision_id),
                        )
                        _db.commit()
                        return self._json(409, {"error": "Fystack reported that this customer Hyper wallet could not be created."})
                    if _creation_status != "success":
                        return self._json(202, {"ok": True, "status": "creating", "message": "Fystack is finishing the customer Hyper wallet. Refresh shortly."})

                    # Fystack requires the asset to be attached to the wallet
                    # before that wallet can hold or receive it. PUT is idempotent:
                    # an already-attached BTC asset returns its existing record.
                    _stage = "btc_asset_attach"
                    _wallet_asset = _client.add_asset_to_wallet(_provider_wallet_id, _asset.get("id"))
                    _address = str(
                        (_wallet_asset or {}).get("deposit_address")
                        or (_wallet_asset or {}).get("address")
                        or ""
                    ).strip()
                    if not _address:
                        _stage = "btc_deposit_address"
                        _address_result = _client.get_btc_deposit_address(_provider_wallet_id, _asset.get("id"))
                        _address = str((_address_result or {}).get("address", "") or "").strip()
                    _stage = "btc_address_validation"
                    if not is_bitcoin_mainnet_address(_address):
                        return self._json(502, {"error": "Fystack did not return a valid Bitcoin Mainnet deposit address after attaching the BTC asset. The customer wallet remains unbound."})

                    _stage = "persist_begin"
                    _db.execute("BEGIN")
                    _stage = "persist_customer_check"
                    _current_user = _db.execute(
                        "SELECT id FROM users WHERE id=? AND email_verified=1 AND status='Success'",
                        (_user_id,),
                    ).fetchone()
                    if not _current_user:
                        _db.rollback()
                        return self._json(409, {"error": "Customer account is no longer active and email-verified."})
                    _stage = "persist_binding_lookup"
                    _existing = _db.execute(
                        """SELECT id FROM fystack_wallet_bindings
                           WHERE (user_id=? AND workspace_id=? AND wallet_purpose='user')
                              OR provider_wallet_id=? LIMIT 1""",
                        (_user_id,_workspace,_provider_wallet_id),
                    ).fetchone()
                    if _existing:
                        _db.rollback()
                        return self._json(409, {"error": "This customer or provider wallet already has a binding. Refresh inventory before proceeding."})
                    _binding_id = "fwb-" + secrets.token_hex(12)
                    _address_id = "btc-" + secrets.token_hex(12)
                    _now = now_iso()
                    _stage = "persist_wallet_binding_insert"
                    _db.execute(
                        """INSERT INTO fystack_wallet_bindings
                           (id,user_id,workspace_id,provider_wallet_id,provider_user_id,
                            wallet_type,wallet_purpose,ownership_status,ownership_verified_at,
                            ownership_verified_by,ownership_verification_reference,created_at,updated_at)
                           VALUES (?,?,?,?,NULL,'standard','user','verified',?,'owner',?,?,?)""",
                        (_binding_id,_user_id,_workspace,_provider_wallet_id,_now,_proof,_now,_now),
                    )
                    _stage = "persist_deposit_address_insert"
                    _db.execute(
                        """INSERT INTO bitcoin_deposit_addresses
                           (id,wallet_binding_id,user_id,network_code,provider_network_id,
                            provider_asset_id,address_type,address,status,created_at)
                           VALUES (?,?,?,'BTC_MAINNET',?,?,'btc',?,'active',?)""",
                        (_address_id,_binding_id,_user_id,_network["id"],_asset["id"],_address,_now),
                    )
                    _stage = "persist_provisioning_update"
                    _db.execute(
                        """UPDATE fystack_wallet_provisioning
                           SET provider_wallet_id=?,status='bound',last_error_code=NULL,updated_at=? WHERE id=?""",
                        (_provider_wallet_id,_now,_provision_id),
                    )
                    _stage = "persist_audit"
                    self._audit_in_transaction(
                        _db,"owner","fystack_customer_hyper_wallet_provisioned",_provider_wallet_id,
                        json.dumps({
                            "customer_user_id":_user_id,
                            "wallet_binding_id":_binding_id,
                            "provider_wallet_id":_provider_wallet_id,
                            "wallet_type":"standard",
                            "wallet_purpose":"user",
                            "network_code":"BTC_MAINNET",
                            "provider_network_id":_network["id"],
                            "provider_asset_id":_asset["id"],
                            "ownership_verification_reference":_proof,
                            "ownership_reference_type":"customer_own_referral_code_match",
                            "customer_referral_code_fingerprint":hashlib.sha256(_customer_code.encode("utf-8")).hexdigest()[:16],
                            "sweep_task_attached":bool(_sweep_task_id),
                        },separators=(",",":")),
                        self._ip(),
                    )
                    _stage = "persist_commit"
                    _db.commit()
                    return self._json(201,{
                        "ok":True,
                        "created":True,
                        "wallet_type":"standard",
                        "wallet_role":"customer_hyper_deposit",
                        "ownership_status":"verified",
                        "wallet_binding_id":_binding_id,
                        "provider_wallet_id":_provider_wallet_id,
                        "customer_email":_email,
                        "network":"BTC_MAINNET",
                        "asset":"BTC",
                        "address":_address,
                        "sweep_task_attached":bool(_sweep_task_id),
                        "automatic_treasury_sweep":"configured" if _sweep_task_id else "not_configured",
                        "customer_deposits_enabled":bool(ENABLE_FYSTACK_BTC_DEPOSITS and ENABLE_FYSTACK_BTC_SETTLEMENT),
                    })
                except FystackConfigurationError:
                    return self._json(503, {"error":"Fystack Production credentials are not configured."})
                except FystackAPIError as _provider_error:
                    _provider_http_status = int(getattr(_provider_error, "status", 503))
                    _provider_code = getattr(_provider_error, "provider_code", None)
                    _diagnostic_code = "provider_" + re.sub(r"[^a-z0-9_]+", "_", _stage.lower()) + "_http_" + str(_provider_http_status)
                    if _provider_code is not None:
                        _diagnostic_code += "_code_" + str(int(_provider_code))
                    print("[fystack-provision] stage=" + _stage + " http_status=" + str(_provider_http_status) + " provider_code=" + str(_provider_code or "none"))
                    if _provision_id and _db:
                        try:
                            if 400 <= _provider_http_status < 500 and not _provider_wallet_id:
                                _db.execute(
                                    "UPDATE fystack_wallet_provisioning SET status='failed',last_error_code=?,updated_at=? WHERE id=?",
                                    (_diagnostic_code,now_iso(),_provision_id),
                                )
                            else:
                                _db.execute(
                                    "UPDATE fystack_wallet_provisioning SET last_error_code=?,updated_at=? WHERE id=?",
                                    (_diagnostic_code,now_iso(),_provision_id),
                                )
                            _db.commit()
                        except Exception:
                            pass
                    _provider_detail = "Fystack failed during " + _stage.replace("_", " ") + " (HTTP " + str(_provider_http_status)
                    if _provider_code is not None:
                        _provider_detail += ", provider code " + str(int(_provider_code))
                    _provider_detail += "). Existing wallet records were retained; no duplicate wallet was requested."
                    return self._json(502, {"error":_provider_detail,"stage":_stage,"provider_http_status":_provider_http_status,"provider_code":_provider_code})
                except Exception as _provision_error:
                    if _db:
                        try: _db.rollback()
                        except Exception: pass
                    _error_type = type(_provision_error).__name__
                    _sqlstate = getattr(_provision_error, "sqlstate", None)
                    _diag = getattr(_provision_error, "diag", None)
                    _db_field = getattr(_diag, "column_name", None) if _diag else None
                    _db_table = getattr(_diag, "table_name", None) if _diag else None
                    _db_constraint = getattr(_diag, "constraint_name", None) if _diag else None
                    _safe_detail = {
                        "sqlstate": _sqlstate,
                        "table": _db_table,
                        "column": _db_field,
                        "constraint": _db_constraint,
                    }
                    print("[fystack-provision] stage=" + _stage + " internal_error=" + _error_type + " db=" + json.dumps(_safe_detail,separators=(",",":")))
                    return self._json(503, {
                        "error":"Customer Hyper wallet provisioning failed during " + _stage.replace("_", " ") + " (" + _error_type + "). The saved provisioning record was retained; no duplicate wallet was requested.",
                        "stage":_stage,
                        "error_type":_error_type,
                        "database_diagnostic":_safe_detail,
                    })
                finally:
                    if _db:
                        try: _db.close()
                        except Exception: pass

            if path == "/api/owner/fystack/bitcoin-addresses/assign" and method == "POST":
                _owner_ok, _owner_error = self._require_owner(body)
                if not _owner_ok:
                    return self._json(401, _owner_error)
                _email = str(body.get("customer_email", "") or "").strip().lower()
                _wallet_id = str(body.get("provider_wallet_id", "") or "").strip()
                _proof = str(body.get("ownership_verification_reference", "") or "").strip()
                _provider_user_id = str(body.get("provider_user_id", "") or "").strip()
                if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", _email):
                    return self._json(400, {"error": "A valid verified customer email is required."})
                if not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", _wallet_id):
                    return self._json(400, {"error": "A valid Fystack wallet UUID is required."})
                if len(_proof) < 5 or len(_proof) > 500:
                    return self._json(400, {"error": "Provide a 5–500 character ownership evidence reference."})
                if _provider_user_id and len(_provider_user_id) > 128:
                    return self._json(400, {"error": "Provider user ID is invalid."})

                _db = None
                try:
                    _db = get_db()
                    _user = _db.execute(
                        "SELECT id, email FROM users WHERE LOWER(email)=? AND email_verified=1 AND status='Success'",
                        (_email,),
                    ).fetchone()
                    if not _user:
                        _db.close()
                        return self._json(404, {"error": "No active, email-verified customer account matches that email."})
                    _user_id = str(_user["id"])
                    _db.close()
                    _db = None
                    _workspace = os.environ.get("FYSTACK_WORKSPACE_ID", "").strip()
                    _client = FystackClient()

                    _provider_wallet = None
                    for _offset in range(0, 5000, 100):
                        _page = _client.list_workspace_wallets(limit=100, offset=_offset)
                        _provider_wallet = next(
                            (w for w in _page if isinstance(w, dict) and str(w.get("id", "")).lower() == _wallet_id.lower()),
                            None,
                        )
                        if _provider_wallet or len(_page) < 100:
                            break
                    if not _provider_wallet:
                        return self._json(404, {"error": "Fystack wallet was not found in the configured workspace inventory."})
                    if _provider_wallet.get("wallet_type") != "standard" or _provider_wallet.get("wallet_purpose") != "user":
                        return self._json(409, {"error": "Only a standard Hyper wallet with user purpose can be bound as a customer BTC deposit wallet."})
                    _inventory_user_id = str(_provider_wallet.get("user_id", "") or "").strip()
                    if _inventory_user_id and _provider_user_id and _inventory_user_id != _provider_user_id:
                        return self._json(409, {"error": "The supplied provider user ID does not match Fystack inventory."})
                    _provider_user_id = _inventory_user_id or _provider_user_id
                    try:
                        _wallet_value = float(_provider_wallet.get("value_usd") or 0)
                    except (TypeError, ValueError):
                        _wallet_value = float("inf")
                    if _wallet_value != 0 or bool(_provider_wallet.get("top_assets")):
                        return self._json(409, {"error": "Fystack wallet currently reports assets or a non-zero value; it cannot be assigned as a new customer deposit wallet."})
                    if body.get("wallet_unused_confirmed") is not True:
                        return self._json(400, {"error": "Confirm that this provider wallet has no prior customer use and include the evidence reference."})

                    _networks = _client.list_networks("Bitcoin")
                    _btc_networks = [
                        n for n in _networks if isinstance(n, dict)
                        and str(n.get("internal_code", "")).upper() == "BTC_MAINNET"
                        and (n.get("is_testnet") is False or "is_testnet" not in n)
                        and n.get("disabled") is False
                        and n.get("is_rpc_active") is True
                        and n.get("rpc_health_status") == "healthy"
                    ]
                    if len(_btc_networks) != 1:
                        return self._json(409, {"error": "Fystack must report exactly one healthy, active BTC_MAINNET network."})
                    _network = _btc_networks[0]
                    _assets = _client.list_assets("BTC", _network.get("id"))
                    _btc_assets = [
                        a for a in _assets if isinstance(a, dict)
                        and str(a.get("symbol", "")).upper() == "BTC"
                        and a.get("network_id") == _network.get("id")
                        and a.get("is_native") is True
                        and a.get("is_whitelisted") is True
                        and str(a.get("address_type", "")).lower() == "btc"
                    ]
                    if len(_btc_assets) != 1:
                        return self._json(409, {"error": "Fystack must report exactly one whitelisted native BTC asset on BTC_MAINNET."})
                    _asset = _btc_assets[0]
                    _address_result = _client.get_btc_deposit_address(_wallet_id, _asset.get("id"))
                    _address = str((_address_result or {}).get("address", "") or "").strip()
                    if not is_bitcoin_mainnet_address(_address):
                        return self._json(502, {"error": "Fystack returned an address that does not match supported Bitcoin Mainnet formats."})

                    # Re-open a short transaction only after provider reads have
                    # completed; re-check customer status and unique binding state.
                    _db = get_db()
                    _db.execute("BEGIN")
                    _current_user = _db.execute(
                        "SELECT id FROM users WHERE id=? AND email_verified=1 AND status='Success'",
                        (_user_id,),
                    ).fetchone()
                    if not _current_user:
                        _db.rollback()
                        _db.close()
                        _db = None
                        return self._json(409, {"error": "Customer account is no longer active and verified."})
                    _existing = _db.execute(
                        """SELECT id FROM fystack_wallet_bindings
                           WHERE user_id=? AND workspace_id=? AND wallet_purpose='user'
                           UNION ALL
                           SELECT id FROM fystack_wallet_bindings WHERE provider_wallet_id=?
                           LIMIT 1""",
                        (_user_id, _workspace, _wallet_id),
                    ).fetchone()
                    if _existing:
                        _db.rollback()
                        _db.close()
                        _db = None
                        return self._json(409, {"error": "This customer or Fystack wallet already has a binding."})

                    _binding_id = "fwb-" + secrets.token_hex(12)
                    _address_id = "btc-" + secrets.token_hex(12)
                    _now = now_iso()
                    _db.execute(
                        """INSERT INTO fystack_wallet_bindings
                           (id, user_id, workspace_id, provider_wallet_id, provider_user_id,
                            wallet_type, wallet_purpose, ownership_status, ownership_verified_at,
                            ownership_verified_by, ownership_verification_reference, created_at, updated_at)
                           VALUES (?, ?, ?, ?, ?, 'standard', 'user', 'verified', ?, 'owner', ?, ?, ?)""",
                        (_binding_id, _user_id, _workspace, _wallet_id, _provider_user_id or None,
                         _now, _proof, _now, _now),
                    )
                    _db.execute(
                        """INSERT INTO bitcoin_deposit_addresses
                           (id, wallet_binding_id, user_id, network_code, provider_network_id,
                            provider_asset_id, address_type, address, status, created_at)
                           VALUES (?, ?, ?, 'BTC_MAINNET', ?, ?, 'btc', ?, 'active', ?)""",
                        (_address_id, _binding_id, _user_id, _network["id"], _asset["id"], _address, _now),
                    )
                    self._audit_in_transaction(
                        _db, "owner", "fystack_bitcoin_wallet_bound", _wallet_id,
                        json.dumps({
                            "customer_user_id": _user_id,
                            "wallet_binding_id": _binding_id,
                            "provider_user_id": _provider_user_id or None,
                            "network_code": "BTC_MAINNET",
                            "provider_network_id": _network["id"],
                            "provider_asset_id": _asset["id"],
                            "ownership_verification_reference": _proof,
                        }, separators=(",", ":")),
                        self._ip(),
                    )
                    _db.commit()
                    _db.close()
                    _db = None
                    return self._json(201, {
                        "ok": True,
                        "wallet_binding_id": _binding_id,
                        "customer_email": _email,
                        "provider_wallet_id": _wallet_id,
                        "provider_user_id": _provider_user_id or None,
                        "network": "BTC_MAINNET",
                        "asset": "BTC",
                        "address": _address,
                        "ownership_status": "verified",
                        "note": "The owner attested to the provider wallet/customer relationship using the supplied evidence reference. Customer-facing address access remains disabled until Bitcoin deposit activation is approved.",
                    })
                except FystackConfigurationError:
                    if _db:
                        try: _db.close()
                        except Exception: pass
                    return self._json(503, {"error": "Fystack Production credentials are not configured"})
                except FystackAPIError:
                    if _db:
                        try: _db.close()
                        except Exception: pass
                    return self._json(503, {"error": "Fystack Production wallet/address service is unavailable"})
                except Exception:
                    if _db:
                        try: _db.rollback(); _db.close()
                        except Exception: pass
                    return self._json(409, {"error": "Bitcoin wallet assignment could not be committed. No customer address was activated."})

            # Owner-only read-only Bitcoin Mainnet network/asset discovery.
            # Do not assume network or asset UUIDs; resolve them from Fystack.
            if path == "/api/owner/fystack/bitcoin-config" and method == "GET":
                _owner_ok, _owner_error = self._require_owner({})
                if not _owner_ok:
                    return self._json(401, _owner_error)
                try:
                    _fystack = FystackClient()
                    _networks = _fystack.list_networks("Bitcoin")
                    _btc_networks = [
                        n for n in _networks
                        if isinstance(n, dict)
                        and str(n.get("internal_code", "")).upper() == "BTC_MAINNET"
                        and (n.get("is_testnet") is False or "is_testnet" not in n)
                    ]
                    _safe_networks = [{
                        "id": n.get("id"),
                        "name": n.get("name"),
                        "internal_code": n.get("internal_code"),
                        "disabled": n.get("disabled"),
                        "is_rpc_active": n.get("is_rpc_active"),
                        "rpc_health_status": n.get("rpc_health_status"),
                        "confirmation_blocks": n.get("confirmation_blocks"),
                    } for n in _btc_networks]
                    _btc_assets = []
                    if len(_btc_networks) == 1:
                        _asset_rows = _fystack.list_assets("BTC", _btc_networks[0].get("id"))
                        _btc_assets = [{
                            "id": a.get("id"),
                            "name": a.get("name"),
                            "symbol": a.get("symbol"),
                            "decimals": a.get("decimals"),
                            "is_native": a.get("is_native"),
                            "is_whitelisted": a.get("is_whitelisted"),
                            "address_type": a.get("address_type"),
                            "network_id": a.get("network_id"),
                        } for a in _asset_rows if isinstance(a, dict)
                            and str(a.get("symbol", "")).upper() == "BTC"
                            and a.get("network_id") == _btc_networks[0].get("id")
                            and a.get("is_native") is True
                            and a.get("is_whitelisted") is True
                            and str(a.get("address_type", "")).lower() == "btc"]
                    _network_ready = (
                        len(_btc_networks) == 1
                        and _btc_networks[0].get("disabled") is False
                        and _btc_networks[0].get("is_rpc_active") is True
                        and _btc_networks[0].get("rpc_health_status") == "healthy"
                    )
                    return self._json(200, {
                        "ok": True,
                        "network_matches": _safe_networks,
                        "asset_matches": _btc_assets,
                        "network_selected": _network_ready,
                        "asset_selected": len(_btc_assets) == 1,
                        "ready_for_address_issuance": _network_ready and len(_btc_assets) == 1,
                        "note": "Read-only provider catalog. Proceed only with one active, healthy BTC_MAINNET network and one whitelisted native BTC asset. No wallet or address was created.",
                    })
                except FystackConfigurationError:
                    return self._json(503, {"error": "Fystack Production credentials are not configured"})
                except FystackAPIError:
                    return self._json(503, {"error": "Fystack Bitcoin network/asset catalog is unavailable"})
                except Exception:
                    return self._json(503, {"error": "Fystack Bitcoin network/asset catalog is unavailable"})
            # Owner-only, read-only Fystack transaction reconciliation view.
            # Address fields and provider wallet labels are deliberately excluded.
            if path == "/api/owner/fystack/transactions" and method == "GET":
                _owner_ok, _owner_error = self._require_owner({})
                if not _owner_ok:
                    return self._json(401, _owner_error)
                _direction = query.get("direction", ["in"])[0]
                _statuses = query.get("status", ["pending", "confirmed", "failed"])
                _limit_raw = query.get("limit", ["100"])[0]
                _offset_raw = query.get("offset", ["0"])[0]
                _date_from = query.get("date_from", [
                    (datetime.now(timezone.utc).date() - timedelta(days=7)).isoformat()
                ])[0]
                _date_to = query.get("date_to", [None])[0]
                _asset_id = query.get("asset_id", [None])[0]
                _network_id = query.get("network_id", [None])[0]
                try:
                    _limit, _offset = int(_limit_raw), int(_offset_raw)
                    if _limit < 1 or _limit > 100 or _offset < 0 or _offset > 100000:
                        raise ValueError("limit must be 1–100 and offset must be 0–100000")
                    if _direction not in ("in", "out"):
                        raise ValueError("direction must be 'in' or 'out'")
                    _allowed_statuses = {
                        "pending", "broadcasting", "completed", "confirmed",
                        "failed", "pending_approval", "rejected",
                    }
                    if not _statuses or len(_statuses) > 7 or any(_status not in _allowed_statuses for _status in _statuses):
                        raise ValueError("Unsupported Fystack transaction status filter")
                    for _date_value in (_date_from, _date_to):
                        if _date_value:
                            datetime.strptime(str(_date_value), "%Y-%m-%d")
                    for _identifier in (_asset_id, _network_id):
                        if _identifier and not re.fullmatch(r"[A-Fa-f0-9-]{36}", str(_identifier)):
                            raise ValueError("Invalid Fystack transaction filter identifier")
                    _fystack = FystackClient()
                    _result = _fystack.list_workspace_transactions(
                        direction=_direction,
                        statuses=_statuses,
                        limit=_limit,
                        offset=_offset,
                        date_from=_date_from,
                        date_to=_date_to,
                        asset_id=_asset_id,
                        network_id=_network_id,
                    )
                except (ValueError, TypeError) as exc:
                    return self._json(400, {"error": str(exc)[:200]})
                except FystackConfigurationError:
                    return self._json(503, {"error": "Fystack Production credentials are not configured"})
                except FystackAPIError:
                    return self._json(503, {"error": "Fystack Production transaction records are unavailable"})
                except Exception:
                    return self._json(503, {"error": "Fystack Production transaction records are unavailable"})
                _provider_rows = _result if isinstance(_result, list) else None
                if not isinstance(_provider_rows, list):
                    return self._json(502, {"error": "Fystack returned an unexpected transaction response format"})
                _safe_transactions = []
                for _tx in _provider_rows:
                    if not isinstance(_tx, dict):
                        continue
                    _safe = {}
                    for _key in (
                        "id", "wallet_id", "asset_id", "network_id", "amount",
                        "tx_hash", "direction", "status", "kyt_status",
                        "created_at", "updated_at",
                    ):
                        _value = _tx.get(_key)
                        if isinstance(_value, (str, int, float)) and not isinstance(_value, bool):
                            _safe[_key] = str(_value)[:256] if isinstance(_value, str) else _value
                    _block = _tx.get("block_number")
                    if isinstance(_block, int) and not isinstance(_block, bool) and _block >= 0:
                        _safe["block_number"] = _block
                    _asset = _tx.get("asset")
                    if isinstance(_asset, dict):
                        if isinstance(_asset.get("symbol"), str):
                            _safe["asset_symbol"] = _asset["symbol"][:32]
                        if isinstance(_asset.get("decimals"), int) and 0 <= _asset["decimals"] <= 36:
                            _safe["asset_decimals"] = _asset["decimals"]
                    _network = _tx.get("network")
                    if isinstance(_network, dict):
                        if isinstance(_network.get("name"), str):
                            _safe["network_name"] = _network["name"][:80]
                        if isinstance(_network.get("chain_id"), (int, str)):
                            _safe["chain_id"] = str(_network["chain_id"])[:64]
                    if _safe.get("id") and _safe.get("wallet_id"):
                        _safe_transactions.append(_safe)
                return self._json(200, {
                    "ok": True,
                    "workspace_id": os.environ.get("FYSTACK_WORKSPACE_ID", "").strip(),
                    "direction": _direction,
                    "statuses": _statuses,
                    "date_from": _date_from,
                    "date_to": _date_to,
                    "limit": _limit,
                    "offset": _offset,
                    "count": len(_safe_transactions),
                    "transactions": _safe_transactions,
                    "note": "Read-only provider evidence for reconciliation. This endpoint does not assign customers or credit the ledger. Confirm wallet ownership independently before linking any transaction to an internal account.",
                })
            # Owner-only provider webhook-key check; never returns either key value.
            if path == "/api/owner/fystack/webhook-key-status" and method == "GET":
                _owner_ok, _owner_error = self._require_owner({})
                if not _owner_ok:
                    return self._json(401, _owner_error)
                _configured = os.environ.get("FYSTACK_WEBHOOK_PUBLIC_KEY", "").strip().lower()
                if not re.fullmatch(r"[0-9a-f]{64}", _configured):
                    return self._json(503, {
                        "ok": False,
                        "configured": False,
                        "matches_provider": False,
                        "error": "FYSTACK_WEBHOOK_PUBLIC_KEY must be a 32-byte hexadecimal Ed25519 public key.",
                    })
                try:
                    _provider_key_result = FystackClient().get_webhook_verification_key()
                    _provider_key = str((_provider_key_result or {}).get("public_key", "") or "").strip().lower()
                    if not re.fullmatch(r"[0-9a-f]{64}", _provider_key):
                        return self._json(502, {
                            "ok": False,
                            "configured": True,
                            "matches_provider": False,
                            "error": "Fystack returned an invalid webhook verification key format.",
                        })
                    _matches = hmac.compare_digest(_configured, _provider_key)
                    return self._json(200 if _matches else 409, {
                        "ok": _matches,
                        "configured": True,
                        "matches_provider": _matches,
                        "verification": "ed25519-hex",
                        "note": "Key values are intentionally never returned.",
                    })
                except FystackConfigurationError:
                    return self._json(503, {"ok": False, "configured": True, "matches_provider": False, "error": "Fystack Production credentials are not configured"})
                except FystackAPIError:
                    return self._json(503, {"ok": False, "configured": True, "matches_provider": False, "error": "Fystack webhook verification key could not be retrieved"})
                except Exception:
                    return self._json(503, {"ok": False, "configured": True, "matches_provider": False, "error": "Fystack webhook verification key could not be verified"})
            # Owner-only Fystack webhook inbox for customer-wallet reconciliation.
            # Persisted payloads are already sanitized and omit blockchain addresses.
            if path == "/api/owner/fystack/webhooks" and method == "GET":
                _owner_ok, _owner_error = self._require_owner({})
                if not _owner_ok:
                    return self._json(401, _owner_error)
                try:
                    _limit = int(query.get("limit", ["100"])[0])
                    _offset = int(query.get("offset", ["0"])[0])
                    if _limit < 1 or _limit > 100 or _offset < 0 or _offset > 100000:
                        raise ValueError("limit must be 1–100 and offset must be 0–100000")
                    _workspace = os.environ.get("FYSTACK_WORKSPACE_ID", "").strip()
                    if not _workspace:
                        return self._json(503, {"error": "Fystack workspace is not configured"})
                    _db = get_db()
                    _rows = _db.execute(
                        """SELECT id, workspace_id, event_name, idempotency_key,
                                  provider_resource_id, payload_sha256, processing_status,
                                  received_at, payload_json
                           FROM fystack_webhook_inbox
                           WHERE workspace_id=?
                           ORDER BY received_at DESC, id DESC
                           LIMIT ? OFFSET ?""",
                        (_workspace, _limit, _offset),
                    ).fetchall()
                    _db.close()
                    _items = []
                    for _row in _rows:
                        try:
                            _event = json.loads(_row["payload_json"] or "{}")
                        except Exception:
                            continue
                        _event_data = _event.get("payload") if isinstance(_event, dict) else {}
                        _event_data = _event_data if isinstance(_event_data, dict) else {}
                        _wallet = _event_data.get("wallet") if isinstance(_event_data.get("wallet"), dict) else {}
                        _asset = _event_data.get("asset") if isinstance(_event_data.get("asset"), dict) else {}
                        _network = _event_data.get("network") if isinstance(_event_data.get("network"), dict) else {}
                        _items.append({
                            "inbox_id": _row["id"],
                            "event": _row["event_name"],
                            "idempotency_key": _row["idempotency_key"],
                            "provider_resource_id": _row["provider_resource_id"],
                            "payload_sha256": _row["payload_sha256"],
                            "processing_status": _row["processing_status"],
                            "received_at": _row["received_at"],
                            "provider_user_id": _event_data.get("user_id"),
                            "provider_wallet_user_id": _wallet.get("user_id"),
                            "provider_wallet_id": _event_data.get("wallet_id") or _wallet.get("id"),
                            "wallet_purpose": _wallet.get("wallet_purpose"),
                            "wallet_type": _wallet.get("wallet_type"),
                            "asset_id": _event_data.get("asset_id") or _asset.get("id"),
                            "asset_symbol": _asset.get("symbol"),
                            "network_id": _event_data.get("network_id") or _network.get("id"),
                            "network_name": _network.get("name"),
                            "amount": _event_data.get("amount"),
                            "direction": _event_data.get("direction"),
                            "status": _event_data.get("status"),
                            "tx_hash": _event_data.get("tx_hash"),
                            "block_number": _event_data.get("block_number"),
                        })
                    return self._json(200, {
                        "ok": True,
                        "workspace_id": _workspace,
                        "limit": _limit,
                        "offset": _offset,
                        "count": len(_items),
                        "events": _items,
                        "note": "Provider identifiers are not internal customer IDs. Wallet-to-customer ownership remains unverified until reconciled and explicitly recorded.",
                    })
                except (ValueError, TypeError) as exc:
                    return self._json(400, {"error": str(exc)[:200]})
                except Exception:
                    try:
                        _db.close()
                    except Exception:
                        pass
                    return self._json(503, {"error": "Fystack webhook inbox is not available; verify migration 202612240001"})
            # Health
            if path == "/api/capabilities" and method == "GET":
                _fystack_receiving_enabled = bool(ENABLE_FYSTACK_BTC_DEPOSITS and ENABLE_FYSTACK_BTC_SETTLEMENT)
                return self._json(200, {"ok": True, "deposits_enabled": ENABLE_DEPOSITS,
                    "fystack_crypto_deposits_enabled": _fystack_receiving_enabled,
                    "bitcoin_deposits_enabled": _fystack_receiving_enabled,
                    "bitcoin_settlement_enabled": _fystack_receiving_enabled,
                    "bitcoin_withdrawals_enabled": ENABLE_FYSTACK_BTC_WITHDRAWALS,
                    "withdrawals_enabled": ENABLE_WITHDRAWALS,
                    "trading_enabled": False, "identity_verification_enabled": False, "referral_rewards_enabled": False,
                    "payout_records": "manual_owner_attestation_only"})
            if path == "/api/health" and method == "GET":
                # Keep Render's five-second health check independent of owner settings.
                # One bounded database probe is sufficient to verify service readiness.
                _health_db = None
                try:
                    _health_db = get_db(
                        connect_timeout=3,
                        statement_timeout_ms=2000,
                        lock_timeout_ms=1000,
                    )
                    _health_db.execute("SELECT 1").fetchone()
                    _health_db.close()
                except Exception:
                    try:
                        if _health_db: _health_db.close()
                    except Exception:
                        pass
                    return self._json(503, {"ok": False, "status": "database_unavailable"})
                return self._json(200, {
                    "ok": True,
                    "status": "ok",
                    "database": "postgresql",
                    "time": now_iso(),
                })
            # Market proxy - 60s cache, no public CORS proxy
            if path == "/api/market/status" and method == "GET":
                _keys = list(MARKET_CACHE.keys()); _last = max([MARKET_CACHE[k][0] for k in _keys]) if _keys else None
                return self._json(200, {"ok": True, "cache_entries": len(_keys), "cache_ttl_seconds": 60, "last_cached_expires_at": _last, "timestamp": now_iso(), "fallback": "If upstream fails, frontend shows last known prices with a Stale label and timestamp"})
            if path.startswith("/api/market/") and method == "GET":
                return self._market(path, query)
            # Owner-only payout inventory, including verification notes and non-public drafts.
            if path == "/api/payouts/all" and method == "GET":
                _ok, _err = self._require_owner({})
                if not _ok: return self._json(401, _err)
                db = get_db(); rows = db.execute("SELECT id,data,created_at,updated_at FROM collections WHERE collection='cape-oreo-payouts' ORDER BY created_at DESC").fetchall(); db.close()
                items = []
                for r in rows:
                    try:
                        _d = json.loads(r["data"]); _v = _d.get("value", _d); _v = dict(_v); _v.setdefault("id", r["id"]); items.append(_v)
                    except Exception: pass
                _verified = [x for x in items if x.get("verified_by_owner") is True and (x.get("tx_hash") or x.get("hash"))]
                _receipts = [x for x in items if x.get("record_type") == "historical_receipt" and x.get("published") is True and (x.get("tx_hash") or x.get("hash"))]
                _total = sum(float(x.get("amount", 0) or 0) for x in _verified)
                _receipt_total = sum(float(x.get("amount", 0) or 0) for x in _receipts)
                return self._json(200, {"ok": True, "total": _total, "count": len(_verified), "verified_total": _total, "verified_count": len(_verified), "historical_receipt_total": _receipt_total, "historical_receipt_count": len(_receipts), "payouts": items})
            # Payouts - computed from owner-verified records with hashes
            if path == "/api/payouts" and method == "GET":
                db = get_db(); rows = db.execute("SELECT data FROM collections WHERE collection='cape-oreo-payouts'").fetchall(); db.close()
                items = []
                for r in rows:
                    try:
                        d = json.loads(r["data"]); v = d.get("value", d); items.append(v)
                    except Exception: pass
                verified = [x for x in items if x.get("verified_by_owner") is True and (x.get("tx_hash") or x.get("hash"))]
                historical = sorted([x for x in items if x.get("record_type") == "historical_receipt" and x.get("verified_by_owner") is not True and x.get("published") is True and (x.get("tx_hash") or x.get("hash"))], key=lambda x: int(x.get("receipt_number") or 0))
                public_items = []
                for item in verified:
                    clean = dict(item)
                    clean.pop("email", None)
                    clean.pop("verification_note", None)
                    clean.pop("note", None)
                    public_items.append(clean)
                public_receipts = []
                for item in historical:
                    clean = dict(item)
                    clean.pop("email", None)
                    clean.pop("verification_note", None)
                    clean.pop("note", None)
                    clean.pop("ownerHash", None)
                    public_receipts.append(clean)

                # Include the additional receipt cards supplied for this release.
                # They remain historical references and are never counted as owner-verified payouts.
                _known_receipt_hashes = {
                    str(x.get("tx_hash") or x.get("hash") or "").strip().lower()
                    for x in public_items + public_receipts
                    if x.get("tx_hash") or x.get("hash")
                }
                _receipt_file = os.path.join(os.path.dirname(__file__), "payout-receipts.json")
                try:
                    with open(_receipt_file, "r", encoding="utf-8") as _receipt_handle:
                        _receipt_source = json.load(_receipt_handle)
                    _receipt_currency = str(_receipt_source.get("currency") or "USDT").upper()[:12]
                    _receipt_records = _receipt_source.get("records", [])
                    _next_receipt_number = max(
                        [int(x.get("receipt_number") or 0) for x in public_receipts] or [0]
                    )
                    for _receipt_offset, _receipt_row in enumerate(_receipt_records, 1):
                        if not isinstance(_receipt_row, list) or len(_receipt_row) != 2:
                            continue
                        try:
                            _receipt_amount = float(_receipt_row[0])
                        except (TypeError, ValueError):
                            continue
                        _receipt_hash = str(_receipt_row[1] or "").strip().lower()
                        if (
                            _receipt_amount <= 0
                            or not re.fullmatch(r"[0-9a-f]{64}", _receipt_hash)
                            or _receipt_hash in _known_receipt_hashes
                        ):
                            continue
                        _next_receipt_number += 1
                        public_receipts.append({
                            "amount": _receipt_amount,
                            "currency": _receipt_currency,
                            "tx_hash": _receipt_hash,
                            "hash": _receipt_hash,
                            "url": f"https://tronscan.org/transaction/{_receipt_hash}/overview",
                            "status": "Historical receipt — not owner verified",
                            "record_type": "historical_receipt",
                            "receipt_number": _next_receipt_number,
                            "verified_by_owner": False,
                            "published": True
                        })
                        _known_receipt_hashes.add(_receipt_hash)
                except (OSError, ValueError, TypeError):
                    pass

                total = sum(float(x.get("amount", 0) or 0) for x in public_items)
                receipt_total = sum(float(x.get("amount", 0) or 0) for x in public_receipts)
                return self._json(200, {"ok": True, "total": total, "total_paid": total, "count": len(public_items), "payout_count": len(public_items), "payouts": public_items, "historical_receipts": public_receipts, "historical_receipt_total": receipt_total, "historical_receipt_count": len(public_receipts), "methodology": "Verified payouts and historical receipt references are reported separately. Historical receipts are not owner-verified; explorer links do not independently establish beneficiary or payment purpose."})
            # Fix 3: Payouts creation (owner) - creates collection record read by GET /api/payouts
            if path == "/api/payouts" and method == "POST":
                _ok, _err = self._require_owner(body)
                if not _ok: return self._json(401, _err)
                _amt = 0
                try: _amt = float(body.get("amount", 0) or 0)
                except: _amt = 0
                _tx = str(body.get("tx_hash","") or body.get("hash","") or "").strip()
                _em2 = str(body.get("email","") or "").lower().strip()
                _record_type = str(body.get("record_type", "verified_payout") or "verified_payout").strip().lower()
                _verification_note = str(body.get("verification_note", "") or "").strip()
                _url = str(body.get("url", "") or body.get("receipt_url", "") or "").strip()
                _receipt_number = None
                try:
                    if body.get("receipt_number") not in (None, ""):
                        _receipt_number = int(body.get("receipt_number"))
                        if _receipt_number < 1 or _receipt_number > 10000: return self._json(400, {"error": "receipt_number must be between 1 and 10000"})
                except (TypeError, ValueError):
                    return self._json(400, {"error": "receipt_number must be a positive whole number"})
                if _record_type not in ("verified_payout", "historical_receipt"):
                    return self._json(400, {"error": "Unsupported payout record type"})
                if _amt <= 0 or not _tx: return self._json(400, {"error": "amount and tx_hash required"})
                if len(_tx) < 20: return self._json(400, {"error": "A full transaction hash is required"})
                if _record_type == "historical_receipt" and (not _url.startswith("https://")):
                    return self._json(400, {"error": "A full HTTPS receipt or explorer URL is required for a historical receipt"})
                _existing_rows = get_db()
                _existing = _existing_rows.execute("SELECT id,data FROM collections WHERE collection='cape-oreo-payouts'").fetchall()
                _existing_rows.close()
                for _er in _existing:
                    try:
                        _ev = json.loads(_er["data"]); _ev = _ev.get("value", _ev)
                        if str(_ev.get("tx_hash") or _ev.get("hash") or "").lower() == _tx.lower():
                            # An editor re-import of an old investor receipt should publish the existing
                            # unverified record instead of silently skipping it as a duplicate.
                            # Never downgrade or relabel a genuinely owner-verified payout.
                            if _record_type == "historical_receipt" and _ev.get("verified_by_owner") is not True:
                                _pay = dict(_ev)
                                _pay.update({
                                    "amount": _amt,
                                    "currency": str(body.get("currency", _pay.get("currency", "USDT")) or "USDT")[:12].upper(),
                                    "tx_hash": _tx,
                                    "hash": _tx,
                                    "url": _url,
                                    "status": "Historical receipt — not owner verified",
                                    "record_type": "historical_receipt",
                                    "published": body.get("published") is True,
                                    "verified_by_owner": False
                                })
                                if _receipt_number is not None: _pay["receipt_number"] = _receipt_number
                                self._put_collection("cape-oreo-payouts", {"value": _pay, "savedAt": now_iso()}, _er["id"])
                                self._audit("owner", "historical_receipt_publish_existing", _tx, f"Published existing historical receipt {_amt} {_pay['currency']}", self._ip())
                                return self._json(200, {"ok": True, "already_recorded": True, "receipt": _pay})
                            return self._json(409, {"error": "This payout transaction hash is already recorded"})
                    except Exception: pass
                if _record_type == "historical_receipt":
                    _pay = {"amount": _amt, "currency": str(body.get("currency", "USDT") or "USDT")[:12].upper(), "tx_hash": _tx, "hash": _tx, "url": _url, "status": "Historical receipt — not owner verified", "record_type": "historical_receipt", "published": body.get("published") is True, "verified_by_owner": False, "created_at": now_iso()}
                    if _receipt_number is not None: _pay["receipt_number"] = _receipt_number
                    self._put_collection("cape-oreo-payouts", {"value": _pay, "savedAt": now_iso()}, None)
                    self._audit("owner", "historical_receipt_create", _tx, f"Historical receipt {_amt} {_pay['currency']}", self._ip())
                    return self._json(201, {"ok": True, "receipt": _pay})
                if body.get("verified_by_owner") is not True or len(_verification_note) < 12:
                    return self._json(400, {"error": "Owner verification is required. Confirm the chain, asset, amount and destination, then include a verification note."})
                _pay = {"amount": _amt, "tx_hash": _tx, "hash": _tx, "email": _em2, "note": str(body.get("note", "") or ""), "verification_note": _verification_note, "verified_by_owner": True, "record_type": "verified_payout", "created_at": now_iso()}
                self._put_collection("cape-oreo-payouts", {"value": _pay, "savedAt": now_iso()}, None)
                self._audit("owner", "payout_create", _em2 or _tx, f"Payout {_amt} {_tx}", self._ip())
                return self._json(201, {"ok": True, "payout": _pay})
            # Fix 3: Owner deposits list (all users)
            if path == "/api/deposits/all" and method == "GET":
                _ok, _err = self._require_owner({})
                if not _ok: return self._json(401, _err)
                _st = query.get("status", [""])[0]
                db = get_db()
                if _st: _rows = db.execute("SELECT * FROM deposits WHERE status=? ORDER BY created_at DESC", (_st,)).fetchall()
                else: _rows = db.execute("SELECT * FROM deposits ORDER BY created_at DESC").fetchall()
                db.close()
                return self._json(200, {"ok": True, "deposits": [dict(r) for r in _rows]})
            # Public, sanitized settings only. Owner secrets and private records never leave this endpoint.
            if path == "/api/site/settings" and method == "GET":
                db = get_db()
                _cfg = db.execute("SELECT data FROM collections WHERE collection='cape-oreo-editor-settings' ORDER BY created_at DESC LIMIT 1").fetchone()
                _payout_rows = db.execute("SELECT data FROM collections WHERE collection='cape-oreo-payouts' ORDER BY created_at DESC").fetchall()
                db.close()
                _snap = {}
                if _cfg:
                    try: _snap = json.loads(_cfg["data"]).get("value", {}) or {}
                    except Exception: _snap = {}
                _site = self._strip_secrets(_snap.get("site", {}) if isinstance(_snap.get("site", {}), dict) else {})
                _texts = self._strip_secrets(_snap.get("texts", {}) if isinstance(_snap.get("texts", {}), dict) else {})
                # Keep safe defaults for older snapshots, but preserve owner-edited wording.
                _texts.setdefault("homeTrust1Label", "Payout Receipts")
                _texts.setdefault("homeTrust1Value", "Historical only")
                _texts.setdefault("homePayoutsTitle", "Historical Payout Receipts")
                _texts.setdefault(
                    "homePayoutsSubtitle",
                    "Historical receipts are published as reference records only, not as owner-verified payouts. Explorer links do not independently establish the beneficiary or payment purpose."
                )
                _wallets = _snap.get("depositWallets", _snap.get("wallets", []))
                _wallets = [w for w in (_wallets if isinstance(_wallets, list) else []) if isinstance(w, dict) and w.get("enabled", True)] if ENABLE_DEPOSITS else []
                _verified_payouts = [p for p in (_snap.get("editorPayouts", []) if isinstance(_snap.get("editorPayouts", []), list) else []) if isinstance(p, dict) and p.get("verified_by_owner") is True]
                _public_verified_payouts = [{k:v for k,v in p.items() if k not in ("email", "ownerHash", "verification_note", "note")} for p in _verified_payouts]
                _historical_receipts = []
                for _row in _payout_rows:
                    try:
                        _entry = json.loads(_row["data"]); _entry = _entry.get("value", _entry)
                        if not isinstance(_entry, dict) or _entry.get("record_type") != "historical_receipt" or _entry.get("verified_by_owner") is True or _entry.get("published") is not True:
                            continue
                        _receipt_url = str(_entry.get("url", "") or _entry.get("receipt_url", "") or "")
                        if not _receipt_url.startswith("https://"):
                            continue
                        _receipt = {"amount": _entry.get("amount", 0), "status": "Historical receipt — not owner verified", "url": _receipt_url}
                        try:
                            _receipt_number = int(_entry.get("receipt_number"))
                            if _receipt_number > 0: _receipt["receipt_number"] = _receipt_number
                        except Exception:
                            pass
                        _historical_receipts.append(_receipt)
                    except Exception:
                        pass
                _historical_receipts.sort(key=lambda item: (item.get("receipt_number") is None, item.get("receipt_number") or 0))
                _editor_plans = []
                for _plan in (_snap.get("editorPlans", []) if isinstance(_snap.get("editorPlans", []), list) else []):
                    if not isinstance(_plan, dict): continue
                    _clean_plan = {"name": str(_plan.get("name", ""))[:80]}
                    try:
                        if _plan.get("min") not in (None, ""): _clean_plan["min"] = max(0, float(_plan.get("min")))
                    except Exception: pass
                    try:
                        if _plan.get("max") not in (None, ""): _clean_plan["max"] = max(0, float(_plan.get("max")))
                    except Exception: pass
                    for _key, _limit in (("duration", 80), ("roi", 120), ("description", 500), ("badgeText", 32), ("buttonText", 60)):
                        _value = _plan.get(_key)
                        if _value is not None: _clean_plan[_key] = str(_value)[:_limit]
                    _features = _plan.get("features")
                    if isinstance(_features, list):
                        _clean_plan["features"] = [str(_item).strip()[:80] for _item in _features if str(_item).strip()][:5]
                    _clean_plan["roi"] = str(
                        _clean_plan.get("roi", _plan.get("target_return", "No fixed return promised."))
                        or "No fixed return promised."
                    )[:120]
                    _clean_plan["popular"] = (
                        _plan.get("popular") is True
                        if "popular" in _plan
                        else _clean_plan["name"].casefold() == "premium"
                    )
                    _editor_plans.append(_clean_plan)
                _public = {"site": _site, "texts": _texts,
                           "editorPlans": _editor_plans,
                           "editorPayouts": _historical_receipts,
                           "verifiedPayouts": _public_verified_payouts,
                           "depositWallets": _wallets, "wallets": _wallets, "savedAt": _snap.get("savedAt")}
                if isinstance(_snap.get("faqItems"), list):
                    _public["faqItems"] = _snap["faqItems"]
                return self._json(200, {"ok": True, "snapshot": _public})
            # Fix 4: Editor current snapshot - private owner read
            if path == "/api/editor/current" and method == "GET":
                _ok, _err = self._require_editor_session(body)
                if not _ok: return self._json(401, _err)
                # Private editor snapshot: owner-only. The public app gets a sanitized settings view.
                db = get_db()
                _row = db.execute("SELECT version, snapshot, note, created_at FROM editor_versions ORDER BY version DESC LIMIT 1").fetchone()
                _cfg = db.execute("SELECT data FROM collections WHERE collection='cape-oreo-editor-settings' ORDER BY created_at DESC LIMIT 1").fetchone()
                db.close()
                _snap = {}
                if _cfg:
                    try: _snap = json.loads(_cfg["data"]).get("value", {}) or {}
                    except: _snap = {}
                if not _snap and _row:
                    try: _snap = json.loads(_row["snapshot"])
                    except: _snap = {}
                if not _row and not _cfg: return self._json(200, {"ok": True, "version": 0, "snapshot": {}, "note": "", "created_at": None})
                return self._json(200, {"ok": True, "version": _row["version"] if _row else 0, "snapshot": _snap, "note": _row["note"] if _row else "", "created_at": _row["created_at"] if _row else None})
            # Owner-controlled welcome email: private settings and preview never expose recipient data.
            if path == "/api/owner/welcome-email/preview" and method == "GET":
                _ok, _err = self._require_owner({})
                if not _ok: return self._json(401, _err)
                _template_id = str((query.get("template_id") or ["future-capital"])[0] or "future-capital")
                try:
                    _subject, _text_body, _html_body = _welcome_email_content("Sample Name", _template_id)
                except ValueError as exc:
                    return self._json(400, {"ok": False, "error": str(exc)})
                return self._json(200, {"ok": True, "template_id": _template_id, "subject": _subject, "html": _html_body})
            if path == "/api/owner/welcome-email" and method == "GET":
                _ok, _err = self._require_owner({})
                if not _ok: return self._json(401, _err)
                _template_id = _owner_setting_get("welcome_email_template") or "future-capital"
                if _template_id not in WELCOME_EMAIL_TEMPLATES: _template_id = "future-capital"
                return self._json(200, {"ok": True, "active": _owner_setting_get("welcome_email_active") == "1", "template_id": _template_id, "templates": [{"id": _key, "name": _value["name"], "description": _value["description"]} for _key, _value in WELCOME_EMAIL_TEMPLATES.items()]})
            if path == "/api/owner/welcome-email" and method == "POST":
                _ok, _err = self._require_owner(body)
                if not _ok: return self._json(401, _err)
                _template_id = str(body.get("template_id", "") or "").strip()
                _active = body.get("active")
                if _template_id not in WELCOME_EMAIL_TEMPLATES:
                    return self._json(400, {"ok": False, "error": "Choose one of the four available welcome email styles."})
                if not isinstance(_active, bool):
                    return self._json(400, {"ok": False, "error": "active must be true or false."})
                _db = None
                try:
                    _db = get_db()
                    _now = now_iso()
                    _db.execute("INSERT INTO owner_settings (key,value,updated_at) VALUES (?,?,?) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=EXCLUDED.updated_at", ("welcome_email_template", _template_id, _now))
                    _db.execute("INSERT INTO owner_settings (key,value,updated_at) VALUES (?,?,?) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=EXCLUDED.updated_at", ("welcome_email_active", "1" if _active else "0", _now))
                    _db.commit()
                except Exception:
                    try:
                        if _db: _db.rollback()
                    except Exception: pass
                    return self._json(503, {"ok": False, "error": "Welcome email settings could not be saved. Please try again."})
                finally:
                    try:
                        if _db: _db.close()
                    except Exception: pass
                self._audit("owner", "welcome_email_activated" if _active else "welcome_email_deactivated", _template_id, "Welcome email style %s; active=%s" % (_template_id, _active), self._ip())
                return self._json(200, {"ok": True, "active": _active, "template_id": _template_id, "template_name": WELCOME_EMAIL_TEMPLATES[_template_id]["name"], "message": "Welcome email activated for first verified sign-ins." if _active else "Welcome emails deactivated."})
            # Fix 6: SMTP test (owner) - sends test email to SUPPORT_EMAIL
            if path == "/api/email/test" and method == "POST":
                _ok, _err = self._require_owner(body)
                if not _ok: return self._json(401, _err)
                _to = str(body.get("to","") or SUPPORT_EMAIL or "").strip()
                if not _to: return self._json(400, {"error": "to or SUPPORT_EMAIL required"})
                _provider = os.environ.get("EMAIL_PROVIDER", "gmail_api").strip().lower()
                _res = send_email(_to, "Cape Oreo email delivery test", f"Email provider test successful via {_provider} if this message reaches you.")
                return self._json(200 if _res.get("email_sent") else 502, {"ok": bool(_res.get("email_sent")), "email_sent": bool(_res.get("email_sent")), "provider": _res.get("provider", _provider), "detail": _res})
            # Fix 2: Owner wallets list (same as public, owner-gated)
            if path == "/api/wallets" and method == "GET":
                _ok, _err = self._require_owner({})
                if not _ok: return self._json(401, _err)
                db = get_db(); _w = db.execute("SELECT data FROM collections WHERE collection='cape-oreo-wallets' ORDER BY created_at DESC LIMIT 1").fetchone(); db.close()
                _wl = []
                if _w:
                    try: _wl = json.loads(_w["data"]).get("value", [])
                    except: _wl = []
                return self._json(200, {"ok": True, "wallets": _wl})
            # Register
            if path == "/api/register" and method == "POST":
                return self._register(body)
            if path == "/api/login" and method == "POST":
                return self._login(body)
            if path == "/api/verify-email" and method == "POST":
                return self._verify_email(body)
            if path == "/api/resend-verification" and method == "POST":
                return self._resend_verification(body)
            if path == "/api/verify-email" and method == "GET":
                # Link click: ?token=... -> verify and return JSON. Frontend /verify-email route calls this.
                _tok = query.get("token", [""])[0] if "token" in query else ""
                return self._verify_email({"token": _tok})
            if path == "/api/forgot-password" and method == "POST":
                return self._forgot(body)
            if path in ("/api/reset-password", "/api/reset_password") and method == "POST":
                return self._reset(body)
            if path == "/api/reset-password" and method == "POST":
                return self._reset(body)
            if path == "/api/transactions" and method == "GET":
                email = self._auth_email()
                if not email: return self._json(401, {"error": "Login required"})
                raw_limit = query.get("limit", ["100"])[0]
                try: limit = max(1, min(int(raw_limit), 200))
                except (TypeError, ValueError): limit = 100
                try:
                    transactions = list_account_transactions(email, limit)
                except Exception:
                    return self._json(500, {"ok": False, "error": "Transaction history is temporarily unavailable"})
                return self._json(200, {"ok": True, "transactions": transactions, "count": len(transactions)})
            if path == "/api/me" and method == "GET":
                email = self._auth_email()
                if not email: return self._json(401, {"error": "Login required"})
                db = get_db()
                row = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
                if not row:
                    db.close()
                    return self._json(404, {"error": "User not found"})
                if not bool(row["email_verified"]):
                    db.close()
                    return self._json(403, {"error": "Email verification required. Verify your email before accessing your account.", "code": "EMAIL_NOT_VERIFIED"})
                tier_countdown = _tier_countdown_fields(db, email, row["id"], row["plan"])
                db.close()
                return self._json(200, {"ok": True, "user": {"email": row["email"], "name": row["name"], "plan": row["plan"], "status": row["status"], "email_verified": bool(row["email_verified"]), "referral_code": row["referral_code"], **tier_countdown}, "balances": compute_balances(email)})
            # Settings / wallets - owner only, no bypass
            if path == "/api/owner/mfa/setup" and method == "POST":
                if rate_limited(self._ip(), "owner_mfa_setup", 5, 900):
                    return self._json(429, {"ok": False, "error": "Too many MFA setup attempts. Try again later."})
                _oh = str(body.get("ownerHash", "") or "").lower().strip()
                _configured_owner = owner_hash()
                if not _configured_owner or not hmac.compare_digest(_oh, _configured_owner):
                    self._audit("owner", "owner_mfa_setup_denied", "owner", "Owner passcode verification failed", self._ip())
                    return self._json(401, {"ok": False, "error": "Owner passcode verification failed."})
                if _owner_mfa_enabled():
                    return self._json(409, {"ok": False, "error": "Owner MFA is already enabled. Contact the administrator to reset it."})
                try:
                    _secret = _new_totp_secret()
                    _encrypted = _owner_mfa_encrypt(_secret)
                    _owner_setting_set("owner_mfa_pending_secret", _encrypted)
                except RuntimeError as _mfa_error:
                    return self._json(503, {"ok": False, "error": str(_mfa_error)})
                _label = urllib.parse.quote("Cape Oreo Investing:Owner")
                _issuer = urllib.parse.quote("Cape Oreo Investing")
                _uri = f"otpauth://totp/{_label}?secret={_secret}&issuer={_issuer}&algorithm=SHA1&digits=6&period=30"
                self._audit("owner", "owner_mfa_setup_started", "owner", "Authenticator enrollment started", self._ip())
                return self._json(200, {"ok": True, "secret": _secret, "otpauth_uri": _uri, "issuer": "Cape Oreo Investing", "digits": 6, "period": 30})

            if path == "/api/owner/mfa/enable" and method == "POST":
                if rate_limited(self._ip(), "owner_mfa_enable", 5, 900):
                    return self._json(429, {"ok": False, "error": "Too many MFA verification attempts. Try again later."})
                _oh = str(body.get("ownerHash", "") or "").lower().strip()
                _configured_owner = owner_hash()
                if not _configured_owner or not hmac.compare_digest(_oh, _configured_owner):
                    self._audit("owner", "owner_mfa_enable_denied", "owner", "Owner passcode verification failed", self._ip())
                    return self._json(401, {"ok": False, "error": "Owner passcode verification failed."})
                if _owner_mfa_enabled():
                    return self._json(409, {"ok": False, "error": "Owner MFA is already enabled."})
                try:
                    _pending = _owner_setting_get("owner_mfa_pending_secret")
                    if not _pending:
                        return self._json(409, {"ok": False, "error": "Start MFA setup again before verifying your authenticator."})
                    _secret = _owner_mfa_decrypt(_pending)
                except RuntimeError as _mfa_error:
                    return self._json(503, {"ok": False, "error": str(_mfa_error)})
                _counter = _totp_counter(_secret, body.get("otp"))
                if _counter is None:
                    self._audit("owner", "owner_mfa_enable_denied", "owner", "Authenticator verification failed", self._ip())
                    return self._json(401, {"ok": False, "error": "Authenticator code is incorrect or expired.", "code": "OTP_INVALID"})
                if not _owner_mfa_consume_counter(_counter):
                    self._audit("owner", "owner_mfa_enable_replay_blocked", "owner", "Previously used authenticator code rejected", self._ip())
                    return self._json(401, {"ok": False, "error": "That authenticator code has already been used. Wait for the next code.", "code": "OTP_REPLAY"})
                _owner_setting_set("owner_mfa_secret_enc", _pending)
                _owner_setting_set("owner_mfa_enabled", "1")
                _owner_setting_delete("owner_mfa_pending_secret")
                _scope = str(body.get("scope", "owner") or "owner").lower()
                if _scope not in ("owner", "editor"):
                    _scope = "owner"
                try:
                    _token = make_owner_token(_scope)
                except RuntimeError:
                    return self._json(503, {"ok": False, "error": "Owner sessions are unavailable. Contact the site administrator."})
                self._audit("owner", "owner_mfa_enabled", "owner", "Authenticator MFA enabled", self._ip())
                return self._json(200, {"ok": True, "mfa_enabled": True, "expiresIn": OWNER_SESSION_TTL}, [
                    ("Set-Cookie", _owner_cookie_header(_scope, _token))
                ])

            if path == "/api/owner/verify" and method == "POST":
                if rate_limited(self._ip(), "owner_verify", 5, 900) or rate_limited("global-owner", "owner_verify_global", 20, 900):
                    return self._json(429, {"ok": False, "error": "Too many owner verification attempts. Try again in 15 minutes."})
                _oh = str(body.get("ownerHash", "") or "").lower().strip()
                if not _oh: return self._json(400, {"ok": False, "error": "ownerHash required"})
                _configured_owner = owner_hash()
                if not _configured_owner: return self._json(503, {"ok": False, "error": "Owner not configured. Set OWNER_HASH or OWNER_PASSCODE on Render."})
                if not hmac.compare_digest(_oh, _configured_owner):
                    self._audit("owner", "owner_login_denied", "owner", "Owner passcode verification failed", self._ip())
                    return self._json(401, {"ok": False, "error": "Incorrect passcode"})
                if not _owner_mfa_enabled():
                    return self._json(403, {"ok": False, "error": "Set up an authenticator before unlocking the portal.", "code": "MFA_SETUP_REQUIRED"})
                try:
                    _secret = _owner_mfa_decrypt(_owner_setting_get("owner_mfa_secret_enc"))
                except RuntimeError as _mfa_error:
                    return self._json(503, {"ok": False, "error": str(_mfa_error)})
                _otp = str(body.get("otp", "") or "").strip()
                _counter = _totp_counter(_secret, _otp)
                if _counter is None:
                    if _otp:
                        self._audit("owner", "owner_login_denied", "owner", "Authenticator verification failed", self._ip())
                    return self._json(401, {"ok": False, "error": "Enter the current 6-digit authenticator code.", "code": "MFA_REQUIRED" if not _otp else "OTP_INVALID"})
                if not _owner_mfa_consume_counter(_counter):
                    self._audit("owner", "owner_login_replay_blocked", "owner", "Previously used authenticator code rejected", self._ip())
                    return self._json(401, {"ok": False, "error": "That authenticator code has already been used. Wait for the next code.", "code": "OTP_REPLAY"})
                _scope = str(body.get("scope", "owner") or "owner").lower()
                if _scope not in ("owner", "editor"):
                    return self._json(400, {"ok": False, "error": "Invalid session scope."})
                try:
                    _token = make_owner_token(_scope)
                except RuntimeError:
                    return self._json(503, {"ok": False, "error": "Owner sessions are unavailable. Contact the site administrator."})
                self._audit("owner", "owner_login", _scope, "MFA-verified session issued", self._ip())
                return self._json(200, {"ok": True, "expiresIn": OWNER_SESSION_TTL, "scope": _scope}, [
                    ("Set-Cookie", _owner_cookie_header(_scope, _token))
                ])

            if path == "/api/editor/session" and method == "GET":
                _ok, _err = self._require_editor_session({})
                if not _ok:
                    return self._json(401, _err)
                _scope = "editor"
                return self._json(200, {"ok": True, "expiresIn": OWNER_SESSION_TTL, "scope": _scope})

            if path == "/api/owner/session" and method == "GET":
                _ok, _err = self._require_owner({})
                if not _ok:
                    return self._json(401, _err)
                return self._json(200, {"ok": True, "expiresIn": OWNER_SESSION_TTL})

            if path == "/api/owner/logout" and method == "POST":
                _scope = str(body.get("scope", "owner") or "owner").lower()
                if _scope not in ("owner", "editor"):
                    _scope = "owner"
                return self._json(200, {"ok": True, "logged_out": True, "scope": _scope}, [
                    ("Set-Cookie", _owner_cookie_header(_scope, clear=True)),
                ])
            if path == "/api/settings" and method == "POST":
                ok, err = self._require_owner(body)
                if not ok: return self._json(401 if ("incorrect" in str(err.get("error","")) or "required" in str(err.get("error",""))) else 503, err)
                settings = body.get("settings")
                if not isinstance(settings, dict): return self._json(400, {"error": "missing field: settings - send { ownerHash, settings }"})
                # v12: /api/settings must write the record the site reads (editor-settings) AND create a version, not only backend-config.
                self._put_collection("cape-oreo-editor-settings", {"value": settings, "savedAt": now_iso()}, body.get("id"))
                self._put_collection("cape-oreo-backend-config", {"value": settings, "savedAt": now_iso()}, body.get("id"))
                try:
                    db = get_db(); _mv = db.execute("SELECT COALESCE(MAX(version),0) mv FROM editor_versions").fetchone()["mv"]; db.execute("INSERT INTO editor_versions (version, snapshot, note, created_at) VALUES (?,?,?,?)", (int(_mv)+1, json.dumps(settings), "Settings publish", now_iso())); db.commit(); db.close()
                except Exception: pass
                return self._json(200, {"ok": True, "saved": True})
            if path == "/api/wallets" and method == "POST":
                ok, err = self._require_owner(body)
                if not ok: return self._json(401 if ("incorrect" in str(err.get("error","")) or "required" in str(err.get("error",""))) else 503, err)
                wallets = body.get("wallets")
                if wallets is None: return self._json(400, {"error": "missing field: wallets - send { ownerHash, wallets }"})
                self._put_collection("cape-oreo-wallets", {"value": wallets, "savedAt": now_iso()}, body.get("id"))
                # Fix 2: Bridge wallets to frontend editor-settings so deposit UI sees them via existing loader
                try:
                    _db2 = get_db(); _ex = _db2.execute("SELECT id,data FROM collections WHERE collection='cape-oreo-editor-settings' ORDER BY created_at DESC LIMIT 1").fetchone(); _db2.close()
                    _existing = {}; _ex_id = None
                    if _ex:
                        try: _existing = json.loads(_ex["data"]).get("value", {}) or {}
                        except: _existing = {}
                        _ex_id = _ex["id"]
                    _merged = dict(_existing); _merged["depositWallets"] = wallets; _merged["wallets"] = wallets; _merged["savedAt"] = now_iso()
                    self._put_collection("cape-oreo-editor-settings", {"value": _merged, "savedAt": now_iso()}, _ex_id)
                except Exception: pass
                return self._json(200, {"ok": True, "saved": True})
            # Account status controls - owner only. Success is the active state.
            if path == "/api/registration/status" and method == "POST":
                ok, err = self._require_owner(body)
                if not ok: return self._json(401, err)
                email = str(body.get("email","")).lower().strip(); status = str(body.get("status",""))
                if not re.match(r"\S+@\S+\.\S+", email) or status not in ("Pending","Success","Rejected","Deactivated"):
                    return self._json(400, {"error": "Valid email and status Pending/Success/Rejected/Deactivated required"})
                db = get_db()
                try:
                    cur = db.execute(
                        "UPDATE users SET status=?, session_version=COALESCE(session_version,0)+1, updated_at=? WHERE email=?",
                        (status, now_iso(), email),
                    )
                    if cur.rowcount == 0:
                        db.close()
                        return self._json(404, {"error": "User not found"})
                    self._audit_in_transaction(
                        db, "owner", "account_status_changed", email,
                        "Account status set to " + status, self._ip(),
                    )
                    db.commit()
                except Exception:
                    try:
                        db.rollback()
                    finally:
                        db.close()
                    raise
                db.close()
                return self._json(200, {"ok": True, "email": email, "status": status})
            # Permanent account deletion - owner only; exact-email confirmation is required.
            if path == "/api/admin/account/delete" and method == "POST":
                ok, err = self._require_owner(body)
                if not ok: return self._json(401, err)
                email = str(body.get("email","")).lower().strip()
                confirmation = str(body.get("confirmEmail","")).lower().strip()
                if not valid_account_email(email): return self._json(400, {"error": "Valid email required"})
                if confirmation != email: return self._json(400, {"error": "Type the exact account email to confirm permanent deletion"})
                db = get_db()
                try:
                    user = db.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
                    if not user:
                        db.close()
                        return self._json(404, {"error": "User not found"})
                    ticket_ids = [r["id"] for r in db.execute("SELECT id FROM contact_tickets WHERE email=?", (email,)).fetchall()]
                    for ticket_id in ticket_ids:
                        db.execute("DELETE FROM support_replies WHERE ticket_id=?", (ticket_id,))
                    db.execute("DELETE FROM users WHERE email=?", (email,))
                    db.execute("DELETE FROM ledger_entries WHERE email=?", (email,))
                    db.execute("DELETE FROM deposits WHERE email=?", (email,))
                    db.execute("DELETE FROM withdrawals WHERE email=?", (email,))
                    db.execute("DELETE FROM contact_tickets WHERE email=?", (email,))
                    db.execute("DELETE FROM kyc_submissions WHERE email=?", (email,))
                    db.execute("DELETE FROM referral_earnings WHERE referrer_email=? OR referred_email=?", (email, email))
                    db.execute("DELETE FROM password_resets WHERE email=?", (email,))
                    db.execute("DELETE FROM email_verifications WHERE email=?", (email,))
                    db.execute("DELETE FROM failed_logins WHERE email=?", (email,))
                    collection_rows = db.execute("SELECT id,data FROM collections").fetchall()
                    for collection_row in collection_rows:
                        try:
                            record = json.loads(collection_row["data"])
                            value = record.get("value", record) if isinstance(record, dict) else {}
                        except (TypeError, ValueError, json.JSONDecodeError):
                            continue
                        if isinstance(value, dict) and str(value.get("email","") or "").lower() == email:
                            db.execute("DELETE FROM collections WHERE id=?", (collection_row["id"],))
                    self._audit_in_transaction(
                        db, "owner", "account_permanently_deleted", email,
                        "Owner permanently deleted account and associated records", self._ip(),
                    )
                    db.commit()
                except Exception:
                    try:
                        db.rollback()
                    finally:
                        db.close()
                    raise
                db.close()
                return self._json(200, {"ok": True, "email": email, "deleted": True})
            # Deposit / Withdraw
            if path == "/api/deposit/request" and method == "POST":
                return self._deposit(body)
            if path == "/api/withdraw/request" and method == "POST":
                return self._withdraw_request(body)
            if path == "/api/withdraw/approve" and method == "POST":
                return self._withdraw_approve(body)
            if path == "/api/contact" and method == "POST":
                name = str(body.get("name","")).strip(); email = str(body.get("email","")).lower().strip(); msg = str(body.get("message","")).strip()
                if not name or not re.match(r"\S+@\S+\.\S+", email) or not msg: return self._json(400, {"error": "Name, valid email, and message required"})
                db = get_db(); tid = "tick-" + secrets.token_hex(8); db.execute("INSERT INTO contact_tickets (id,name,email,message,created_at) VALUES (?,?,?,?,?)", (tid, name, email, msg, now_iso())); db.commit(); db.close()
                mail_result = send_email(SUPPORT_EMAIL, f"Contact ticket {tid} from {name}", f"From: {name} <{email}>\n\n{msg}")
                return self._json(200, {"ok": True, "ticket_id": tid, "email_sent": bool(mail_result.get("email_sent"))})
            # ---- v12: Bank deposit config (owner sets it, public reads it) ----
            if path == "/api/bank" and method == "GET":
                if not ENABLE_DEPOSITS:
                    return self._json(200, {"ok": True, "bank": {"enabled": False, "note": "Deposits are currently disabled. Do not send funds."}})
                db = get_db(); _row = db.execute("SELECT data FROM collections WHERE collection='cape-oreo-bank-config' ORDER BY created_at DESC LIMIT 1").fetchone(); db.close()
                _cfg = {}
                if _row:
                    try: _cfg = json.loads(_row["data"]).get("value", {}) or {}
                    except: _cfg = {}
                # Public: bank details are meant to be shown to depositors. Never include secrets here.
                _cfg = {k: _cfg.get(k) for k in ("enabled", "bankName", "accountName", "accountNumber", "swift", "routing", "note", "currency")}
                if not _cfg.get("enabled"):
                    return self._json(200, {"ok": True, "bank": {"enabled": False, "note": "Bank deposit is not enabled. Use crypto deposit."}})
                return self._json(200, {"ok": True, "bank": _cfg})
            if path == "/api/bank" and method == "POST":
                _ok, _err = self._require_owner(body)
                if not _ok: return self._json(401, _err)
                _cfg = body.get("bank") or body.get("config") or body
                if not isinstance(_cfg, dict): return self._json(400, {"error": "bank config required"})
                # v12.1: accept both camelCase (owner.js) and snake_case (API / tests) keys.
                _alias = {"bankName": ["bankName", "bank_name", "bank"], "accountName": ["accountName", "account_name", "account_holder"], "accountNumber": ["accountNumber", "account_number", "account_no"], "swift": ["swift", "swift_code", "bic"], "routing": ["routing", "routing_number"], "note": ["note", "notes"], "currency": ["currency", "curr"]}
                _clean = {}
                for _k, _aliases in _alias.items():
                    _v = ""
                    for _a in _aliases:
                        if _cfg.get(_a) not in (None, ""): _v = _cfg.get(_a); break
                    _clean[_k] = str(_v or "")
                _clean["enabled"] = bool(_cfg.get("enabled", False))
                self._put_collection("cape-oreo-bank-config", {"value": _clean, "savedAt": now_iso()})
                return self._json(200, {"ok": True, "bank": _clean})
            # ---- v12: Owner change passcode (actually changes it, stored as hash in owner_settings) ----
            if path == "/api/owner/change-passcode" and method == "POST":
                _ok, _err = self._require_owner(body)
                if not _ok: return self._json(401, _err)
                _new = str(body.get("newPasscode", "") or body.get("new_passcode", "") or "").strip()
                if len(_new) < 6: return self._json(400, {"error": "New passcode must be at least 6 characters"})
                _h = hashlib.sha256(_new.encode()).hexdigest()
                db = get_db(); db.execute("INSERT INTO owner_settings (key, value, updated_at) VALUES (?,?,?) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=EXCLUDED.updated_at", ("owner_hash", _h, now_iso())); db.commit(); db.close()
                self._audit("owner", "passcode_change", "", "Owner passcode changed", self._ip())
                return self._json(200, {"ok": True, "message": "Passcode changed. Use the new passcode from now on."})
            # ---- v12: Deposit recheck (re-run Tronscan for a Pending deposit) ----
            if path == "/api/deposit/recheck" and method == "POST":
                _em = self._auth_email()
                _owner_ok, _owner_err = self._require_owner(body)
                _is_owner = bool(_owner_ok)
                if not _em and not _is_owner: return self._json(401, _owner_err or {"error": "Login required"})
                _did = str(body.get("deposit_id", "") or body.get("id", "") or "")
                _tx = str(body.get("tx_hash", "") or body.get("txHash", "") or "")
                db = get_db()
                if _did: _row = db.execute("SELECT * FROM deposits WHERE id=? FOR UPDATE", (_did,)).fetchone()
                elif _tx: _row = db.execute("SELECT * FROM deposits WHERE tx_hash=?", (_tx,)).fetchone()
                else: _row = None
                db.close()
                if not _row: return self._json(404, {"error": "Deposit not found"})
                if not _is_owner and _row["email"] != _em: return self._json(403, {"error": "Not your deposit"})
                if _row["status"] == "Credited": return self._json(200, {"ok": True, "status": "Credited"})
                _info = tronscan_tx(_row["tx_hash"])
                _conf = (not bool(_info.get("_unavailable"))) and (bool(_info.get("confirmed", False)) or bool(_info.get("contractRet") == "SUCCESS"))
                return self._json(200, {"ok": True, "status": "Pending", "chain_confirmed": bool(_conf), "message": "The transaction may be confirmed on-chain, but the balance remains Pending until an owner verifies the exact token, amount and receiving address." if _conf else "The transaction is not yet confirmed or the explorer is unavailable. The balance remains Pending."})
            # ---- v12: Homepage stats - computed, not typed copy ----
            if path == "/api/home/stats" and method == "GET":
                db = get_db()
                _rows = db.execute("SELECT data FROM collections WHERE collection='cape-oreo-payouts'").fetchall()
                _users = db.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
                db.close()
                _items = []
                for _r in _rows:
                    try:
                        _d = json.loads(_r["data"]); _v = _d.get("value", _d); _items.append(_v)
                    except Exception: pass
                _with_hash = [x for x in _items if x.get("verified_by_owner") is True and (x.get("tx_hash") or x.get("hash"))]
                _total = sum(float(x.get("amount", 0) or 0) for x in _with_hash)
                # Rating / reviews: no verified review store exists, so do NOT fabricate 4.9 / 12,000.
                # Frontend hides those numbers when they are null.
                return self._json(200, {"ok": True, "total_paid": _total, "payout_count": len(_with_hash), "investors": int(_users), "rating": None, "reviews": None})
            # Canonical owner-editor publish. Keep the public site settings and editor snapshot in sync.
            if path == "/api/editor/publish" and method == "POST":
                _ok, _err = self._require_editor_session(body)
                if not _ok: return self._json(401, _err)
                _snap = body.get("snapshot") or body.get("settings") or {}
                if not isinstance(_snap, dict): return self._json(400, {"ok": False, "error": "snapshot required"})
                if contains_forbidden_editor_wallet_settings(_snap):
                    return self._json(400, {"ok": False, "error": "Fystack deposit addresses must remain outside website editor settings."})
                _validated_editor_plans = None
                if "editorPlans" in _snap:
                    try:
                        _validated_editor_plans = validate_editor_plans(_snap.get("editorPlans"))
                    except ValueError as _plan_error:
                        return self._json(400, {"ok": False, "error": str(_plan_error)})
                    # Persist the same normalized plan fields that the public settings
                    # endpoint returns, so editor read-back compares like-for-like.
                    _snap = dict(_snap)
                    _snap["editorPlans"] = [
                        {
                            "name": plan["name"],
                            "min": plan["min"],
                            **({"max": plan["max"]} if plan["max"] is not None else {}),
                            "duration": plan["duration"],
                            "roi": plan["roi"],
                            "description": plan["description"],
                            "features": plan["features"],
                            "popular": plan["popular"],
                            "badgeText": plan["badgeText"],
                            "buttonText": plan["buttonText"],
                        }
                        for plan in _validated_editor_plans
                    ]
                try:
                    _db2 = get_db()
                    _ex = _db2.execute("SELECT id,data FROM collections WHERE collection='cape-oreo-editor-settings' ORDER BY created_at DESC LIMIT 1").fetchone()
                    _db2.close()
                    _existing = {}
                    _ex_id = None
                    if _ex:
                        try: _existing = json.loads(_ex["data"]).get("value", {}) or {}
                        except Exception: _existing = {}
                        _ex_id = _ex["id"]
                    _site = dict(_existing.get("site", {}) or {})
                    _texts = dict(_existing.get("texts", {}) or {})
                    if isinstance(_snap.get("site"), dict): _site.update(_snap["site"])
                    if isinstance(_snap.get("texts"), dict): _texts.update(_snap["texts"])
                    # Translate legacy Visual Editor names into the exact text keys consumed by the live homepage.
                    _legacy_text_map = {
                        "heroTitle": "homeHeroTitle",
                        "heroSubtitle": "homeHeroSubtitle",
                        "announcement": "homeHeroBadge",
                        "heroBadge": "homeHeroBadge",
                        "heroButton1": "homeHeroButton1",
                        "heroButton2": "homeHeroButton2",
                        "plansTitle": "homePlansTitle",
                        "plansSubtitle": "homePlansSubtitle"
                    }
                    for _old_key, _new_key in _legacy_text_map.items():
                        _value = _snap.get(_old_key)
                        if _value in (None, "") and isinstance(_snap.get("texts"), dict):
                            _value = _snap["texts"].get(_old_key)
                        if _value not in (None, ""):
                            _texts[_new_key] = str(_value)
                    if _snap.get("supportEmail"):
                        _site["supportEmail"] = str(_snap["supportEmail"])
                        _site["contactEmail"] = str(_snap["supportEmail"])
                    if _snap.get("contactEmail"):
                        _site["contactEmail"] = str(_snap["contactEmail"])
                    _merged = dict(_existing)
                    _merged["site"] = _site
                    _merged["texts"] = _texts
                    for _key in ("faqItems", "editorPlans", "editorPayouts", "depositWallets", "wallets", "bankDeposit"):
                        if _key in _snap: _merged[_key] = _snap[_key]
                    if "depositWallets" in _snap and "wallets" not in _snap:
                        _merged["wallets"] = _snap["depositWallets"]
                    # Persist editor plans to the canonical plans table as well as the public snapshot.
                    _plan_count = None
                    if _validated_editor_plans is not None:
                        _dbp = get_db()
                        try:
                            _dbp.execute("DELETE FROM plans")
                            for _p in _validated_editor_plans:
                                _dbp.execute(
                                    "INSERT INTO plans (id,name,min_deposit,target_return,duration,active,updated_at) VALUES (?,?,?,?,?,1,?)",
                                    ("plan-" + secrets.token_hex(4), _p["name"], _p["min_deposit"], _p["target_return"], _p["duration"], now_iso())
                                )
                            _plan_count = int(_dbp.execute("SELECT COUNT(*) c FROM plans WHERE active=1").fetchone()["c"])
                            _dbp.commit()
                        except Exception:
                            _dbp.rollback()
                            raise
                        finally:
                            _dbp.close()

                    # Import editor payout rows only as historical receipts. Never mark them verified.
                    _receipt_created = 0
                    _receipt_updated = 0
                    _receipt_skipped = 0
                    _receipt_skip_reasons = {}
                    if isinstance(_snap.get("editorPayouts"), list):
                        _dbp = get_db()
                        _existing_rows = _dbp.execute("SELECT id,data FROM collections WHERE collection='cape-oreo-payouts'").fetchall()
                        _dbp.close()
                        _existing_by_hash = {}
                        for _er in _existing_rows:
                            try:
                                _ev = json.loads(_er["data"]); _ev = _ev.get("value", _ev)
                                _eh = str(_ev.get("tx_hash") or _ev.get("hash") or "").strip().lower()
                                if _eh: _existing_by_hash[_eh] = (_er["id"], _ev)
                            except Exception: pass
                        for _receipt in _snap.get("editorPayouts", []):
                            if not isinstance(_receipt, dict):
                                _receipt_skipped += 1
                                _receipt_skip_reasons["invalid_record"] = _receipt_skip_reasons.get("invalid_record", 0) + 1
                                continue
                            _tx = str(_receipt.get("tx_hash") or _receipt.get("hash") or _receipt.get("transaction_hash") or "").strip()
                            _url = str(_receipt.get("url") or _receipt.get("receipt_url") or "").strip()
                            try: _amount = float(_receipt.get("amount", 0) or 0)
                            except Exception: _amount = 0
                            _reason = ""
                            if _amount <= 0: _reason = "invalid_amount"
                            elif not _tx or len(_tx) < 20: _reason = "missing_or_invalid_transaction_hash"
                            elif not _url.startswith("https://"): _reason = "missing_https_receipt_url"
                            if _reason:
                                _receipt_skipped += 1
                                _receipt_skip_reasons[_reason] = _receipt_skip_reasons.get(_reason, 0) + 1
                                continue
                            _key = _tx.lower()
                            _prior = _existing_by_hash.get(_key)
                            if _prior and _prior[1].get("verified_by_owner") is True:
                                _receipt_skipped += 1
                                _receipt_skip_reasons["already_verified_record_preserved"] = _receipt_skip_reasons.get("already_verified_record_preserved", 0) + 1
                                continue
                            _record = dict(_prior[1]) if _prior else {}
                            _record.update({
                                "amount": _amount,
                                "currency": str(_receipt.get("currency", _record.get("currency", "USDT")) or "USDT")[:12].upper(),
                                "tx_hash": _tx,
                                "hash": _tx,
                                "url": _url,
                                "status": "Historical receipt — not owner verified",
                                "record_type": "historical_receipt",
                                "published": True,
                                "verified_by_owner": False
                            })
                            _rn = _receipt.get("receipt_number", _record.get("receipt_number"))
                            try:
                                if _rn not in (None, ""): _record["receipt_number"] = int(_rn)
                            except Exception: pass
                            if _prior:
                                self._put_collection("cape-oreo-payouts", {"value": _record, "savedAt": now_iso()}, _prior[0])
                                _receipt_updated += 1
                            else:
                                self._put_collection("cape-oreo-payouts", {"value": _record, "savedAt": now_iso()})
                                _receipt_created += 1
                            _existing_by_hash[_key] = (_prior[0] if _prior else "", _record)
                    _merged["snapshot"] = _snap
                    _merged["savedAt"] = now_iso()
                    _dbv = get_db()
                    _version = int(_dbv.execute("SELECT COALESCE(MAX(version),0) AS mv FROM editor_versions").fetchone()["mv"] or 0) + 1
                    _dbv.execute(
                        "INSERT INTO editor_versions (id,version,snapshot,note,created_at,created_by) VALUES (?,?,?,?,?,?)",
                        ("ver-" + secrets.token_hex(8), _version, json.dumps(_snap), str(body.get("note", "") or "Visual Editor publish"), now_iso(), "owner")
                    )
                    _dbv.commit()
                    _dbv.close()
                    _merged["editorVersion"] = _version
                    self._put_collection("cape-oreo-editor-settings", {"value": _merged, "savedAt": now_iso()}, _ex_id)
                    self._put_collection("cape-oreo-backend-config", {"value": _snap, "savedAt": now_iso()})
                    self._audit("owner", "editor_publish", f"v{_version}", "Visual Editor publish", self._ip())
                    return self._json(200, {"ok": True, "published": True, "version": _version, "savedAt": _merged["savedAt"],
                                             "plans_saved": _plan_count,
                                             "historical_receipts_created": _receipt_created,
                                             "historical_receipts_updated": _receipt_updated,
                                             "historical_receipts_skipped": _receipt_skipped,
                                             "historical_receipt_skip_reasons": _receipt_skip_reasons,
                                             "verified_payouts_modified": 0})
                except Exception as _publish_error:
                    try:
                        print("editor_publish_failed:", str(_publish_error)[:240], flush=True)
                    except Exception: pass
                    return self._json(500, {"ok": False, "error": "editor_publish_failed"})
            # ---- UPGRADE 1: Canonical config / source of truth ----

            if path == "/api/config" and method == "GET":
                db = get_db(); _pl = db.execute("SELECT name,min_deposit,target_return,duration,active FROM plans WHERE active=1 ORDER BY min_deposit").fetchall(); _lg = db.execute("SELECT type,version,title,effective_date FROM legal_versions").fetchall(); db.close()
                return self._json(200, {"ok": True, "frontend_url": FRONTEND_URL, "api_base": "https://cape-oreo-backend-3.onrender.com", "plans": [{"name": r["name"]} for r in _pl], "legal": [{"type": r["type"], "version": r["version"], "title": r["title"], "effective_date": r["effective_date"]} for r in _lg], "referral_terms_version": "1.0", "support_sla": "First response within 24 hours on business days", "market_cache_seconds": 60})
            # ---- UPGRADE 2: Resend verification ----
            if path == "/api/auth/resend-verification" and method == "POST":
                return self._resend_verification(body)
            # ---- UPGRADE 13: CAPTCHA ----
            if path == "/api/captcha" and method == "GET":
                return self._json(200, {"ok": True, **self._captcha_new()})
            # ---- UPGRADE 3: Deposits list + public wallets + manual confirm ----
            if path == "/api/deposits" and method == "GET":
                _em = self._auth_email()
                if not _em: return self._json(401, {"error": "Login required"})
                db = get_db(); _rows = db.execute("SELECT id,email,amount,currency,network,tx_hash,status,created_at,credited_at FROM deposits WHERE email=? ORDER BY created_at DESC", (_em,)).fetchall(); db.close()
                return self._json(200, {"ok": True, "deposits": [dict(r) for r in _rows]})
            if path == "/api/wallets/public" and method == "GET":
                if not ENABLE_DEPOSITS: return self._json(200, {"ok": True, "wallets": [], "enabled": False, "note": "Deposits are currently disabled. Do not send funds."})
                db = get_db(); _w = db.execute("SELECT data FROM collections WHERE collection='cape-oreo-wallets' ORDER BY created_at DESC LIMIT 1").fetchone(); db.close()
                _wl = []
                if _w:
                    try: _wl = json.loads(_w["data"]).get("value", [])
                    except Exception: _wl = []
                return self._json(200, {"ok": True, "wallets": _wl, "note": "Always verify the address in the Editor before sending. Never send to an address from chat or email."})
            if path == "/api/deposit/confirm" and method == "POST":
                if not ENABLE_DEPOSITS: return self._json(503, {"error": "Deposit confirmation is disabled until the receiving and settlement workflow is enabled."})
                _ok, _err = self._require_owner(body)
                if not _ok: return self._json(401, _err)
                _did = str(body.get("deposit_id", "") or body.get("id", ""))
                _tx = str(body.get("tx_hash", "") or "").strip()
                _note = str(body.get("verification_note", "") or "").strip()
                if not _did: return self._json(400, {"error": "deposit_id required"})
                db = get_db()
                try:
                    db.execute("BEGIN IMMEDIATE")
                    _row = db.execute("SELECT * FROM deposits WHERE id=? FOR UPDATE", (_did,)).fetchone()
                    if not _row:
                        db.rollback(); db.close(); return self._json(404, {"error": "Deposit not found"})
                    if _row["status"] == "Credited":
                        db.rollback(); db.close(); return self._json(200, {"ok": True, "status": "Credited"})
                    if _tx and _tx.lower() != str(_row["tx_hash"] or "").lower():
                        db.rollback(); db.close(); return self._json(400, {"error": "The submitted hash does not match the deposit record."})
                    if body.get("verified_by_owner") is not True or len(_note) < 12:
                        db.rollback(); db.close(); return self._json(400, {"error": "Manual owner attestation required. Check the transaction in the relevant explorer first; this server does not independently verify blockchain settlement."})
                    try: _verified_amount = float(body.get("verified_amount", 0) or 0)
                    except Exception: _verified_amount = 0
                    _verified_wallet = str(body.get("verified_wallet", "") or "").strip()
                    _verified_currency = str(body.get("verified_currency", "") or "").upper().strip()
                    _verified_network = str(body.get("verified_network", "") or "").upper().strip()
                    _expected_wallet = str(_row["expected_wallet"] or _configured_deposit_wallet(_row["currency"], _row["network"]) or "").strip()
                    if abs(_verified_amount - float(_row["amount"])) > 0.000001:
                        db.rollback(); db.close(); return self._json(400, {"error": "Verified on-chain amount must exactly match the deposit request."})
                    if not _expected_wallet or _verified_wallet != _expected_wallet:
                        db.rollback(); db.close(); return self._json(400, {"error": "Verified receiving address must match the configured deposit wallet."})
                    if _verified_currency != str(_row["currency"] or "").upper() or _verified_network != str(_row["network"] or "").upper():
                        db.rollback(); db.close(); return self._json(400, {"error": "Verified asset and network must match the deposit request."})
                    db.execute("UPDATE deposits SET status='Credited', credited_at=?, verification_note=?, verified_by_owner=1 WHERE id=? AND status='Pending'", (now_iso(), _note, _did))
                    if db.total_changes < 1:
                        db.rollback(); db.close(); return self._json(409, {"error": "Deposit status changed. Reload and review again."})
                    add_ledger(_row["email"], "deposit", float(_row["amount"]), f"Deposit {_row['currency']} {_row['network']} - owner verified", tx_hash=_row["tx_hash"], created_by="owner_verified_deposit", db=db)
                    db.commit()
                except Exception:
                    db.rollback(); db.close()
                    return self._json(500, {"error": "Deposit could not be credited. No ledger update was committed."})
                db.close()
                _set_collection_status("cape-oreo-deposits", [_row["tx_hash"], _did], {"status": "Credited", "verified_by_owner": True})
                _set_collection_status("cape-oreo-transactions", [_row["tx_hash"], _did], {"status": "Completed"})
                self._audit("owner", "deposit_confirm", _row["email"], f"Owner manually verified deposit {_did}: amount, asset, network, recipient and hash reviewed. Note: {_note[:500]}", self._ip())
                send_email(_row["email"], "Deposit credited", f"Your deposit of {_row['amount']} {_row['currency']} has been reviewed and credited. Tx: {_row['tx_hash']}")
                return self._json(200, {"ok": True, "status": "Credited", "balances": compute_balances(_row["email"])})
            # ---- UPGRADE 4: Withdrawals list ----
            if path == "/api/withdrawals" and method == "GET":
                _em = self._auth_email()
                if not _em: return self._json(401, {"error": "Login required"})
                db = get_db(); _rows = db.execute("SELECT id,email,amount,currency,wallet_address,status,payout_hash,created_at,decided_at FROM withdrawals WHERE email=? ORDER BY created_at DESC", (_em,)).fetchall(); db.close()
                return self._json(200, {"ok": True, "withdrawals": [dict(r) for r in _rows]})
            if path == "/api/withdrawals/all" and method == "GET":
                _body2 = {}
                _ok, _err = self._require_owner(_body2)
                if not _ok: return self._json(401, _err)
                _st = query.get("status", [""])[0]
                # v12: the API status is Paid, not Approved. Map the old filter so the Owner filter is not empty.
                if _st == "Approved": _st = "Paid"
                db = get_db()
                if _st: _rows = db.execute("SELECT * FROM withdrawals WHERE status=? ORDER BY created_at DESC", (_st,)).fetchall()
                else: _rows = db.execute("SELECT * FROM withdrawals ORDER BY created_at DESC").fetchall()
                db.close()
                return self._json(200, {"ok": True, "withdrawals": [dict(r) for r in _rows]})
            # ---- UPGRADE 5: KYC ----
            if path == "/api/kyc/submit" and method == "POST":
                return self._json(503, {"error": "Identity verification is disabled. Do not submit identity details or documents until a supported provider and secure privacy controls are enabled."})
            if path == "/api/kyc/status" and method == "GET":
                _em = self._auth_email()
                if not _em: return self._json(401, {"error": "Login required"})
                db = get_db(); _row = db.execute("SELECT id,status,created_at,decided_at,reason FROM kyc_submissions WHERE email=? ORDER BY created_at DESC LIMIT 1", (_em,)).fetchone(); db.close()
                return self._json(200, {"ok": True, "kyc": dict(_row) if _row else None})
            if path == "/api/kyc/list" and method == "GET":
                _ok, _err = self._require_owner({})
                if not _ok: return self._json(401, _err)
                _st = query.get("status", [""])[0]
                db = get_db()
                if _st: _rows = db.execute("SELECT id,email,full_name,id_type,dob,country,status,created_at FROM kyc_submissions WHERE status=? ORDER BY created_at DESC", (_st,)).fetchall()
                else: _rows = db.execute("SELECT id,email,full_name,id_type,dob,country,status,created_at FROM kyc_submissions ORDER BY created_at DESC").fetchall()
                db.close()
                return self._json(200, {"ok": True, "kyc": [dict(r) for r in _rows]})
            if path == "/api/kyc/review" and method == "POST":
                _ok, _err = self._require_owner(body)
                if not _ok: return self._json(401, _err)
                return self._json(503, {"ok": False, "error": "KYC review is read-only until a provider-backed verification decision and secure evidence flow are integrated. No identity record was changed."})
            # ---- UPGRADE 6+17: Referral ----
            if path == "/api/referral/my" and method == "GET":
                _em = self._auth_email()
                if not _em:
                    return self._json(401, {"error": "Login required"})
                _db = get_db()
                try:
                    _user = _db.execute(
                        "SELECT referral_code FROM users WHERE LOWER(email)=?",
                        (_em.lower(),),
                    ).fetchone()
                    if not _user or not _user["referral_code"]:
                        return self._json(404, {"error": "Referral code not found for this account."})
                    _code = str(_user["referral_code"]).strip().upper()
                    _rows = _db.execute(
                        "SELECT name,created_at,status,email_verified FROM users "
                        "WHERE UPPER(BTRIM(referred_by))=? "
                        "ORDER BY created_at DESC LIMIT 500",
                        (_code,),
                    ).fetchall()
                    _referrals = []
                    for _row in _rows:
                        _verified = bool(_row["email_verified"])
                        _active = _verified and str(_row["status"] or "").lower() in ("success", "active", "approved")
                        _referrals.append({
                            "name": str(_row["name"] or "New user"),
                            "date": str(_row["created_at"] or "")[:10],
                            "status": "Active" if _active else "Pending",
                        })
                finally:
                    _db.close()
                _active_count = sum(1 for _item in _referrals if _item["status"] == "Active")
                return self._json(200, {
                    "ok": True,
                    "referral_code": _code,
                    "referral_link": f"{FRONTEND_URL.rstrip('/')}/?ref={urllib.parse.quote(_code)}",
                    "referred_count": len(_referrals),
                    "active_count": _active_count,
                    "pending_count": len(_referrals) - _active_count,
                    "referrals": _referrals,
                    "total_earnings": 0.0,
                    "pending_earnings": 0.0,
                })
            if path == "/api/referral/terms" and method == "GET":
                return self._json(200, {"ok": True, "version": "1.0", "effective_date": now_iso()[:10], "active": False, "terms": ["The referral programme is currently inactive. Sharing a code does not create a reward or account credit.", "No referral percentage or payment is currently offered.", "Any future programme will have separately published eligibility, rate, timing and dispute terms before it becomes active.", "Self-referral is prohibited. Referral codes are validated to prevent self-referrals."]})
            if path == "/api/referral/validate" and method == "POST":
                _code = str(body.get("referral_code", "") or body.get("code", "")).strip().upper()
                _em = str(body.get("email", "") or "").strip().lower()
                if not _code or _code == "NONE":
                    return self._json(200, {"ok": True, "valid": True, "message": "No code - proceeding without referral"})
                _db = get_db()
                try:
                    _owner = _db.execute(
                        "SELECT email FROM users WHERE UPPER(BTRIM(referral_code))=? LIMIT 1",
                        (_code,),
                    ).fetchone()
                finally:
                    _db.close()
                if not _owner:
                    return self._json(200, {"ok": False, "valid": False, "message": "Referral code not found"})
                if _owner["email"].strip().lower() == _em:
                    return self._json(200, {"ok": False, "valid": False, "message": "Self-referral is not allowed"})
                # Never return the referrer's email or other account details.
                return self._json(200, {"ok": True, "valid": True, "message": "Referral code is valid"})
            # ---- UPGRADE 7: Plans ----
            if path == "/api/plans" and method == "GET":
                db = get_db()
                _rows = db.execute("SELECT id,name,min_deposit,target_return,duration,active FROM plans WHERE active=1 ORDER BY min_deposit").fetchall()
                db.close()
                return self._json(200, {"ok": True, "plans": [dict(r) for r in _rows]})
            if path == "/api/plans" and method == "POST":
                _ok, _err = self._require_owner(body)
                if not _ok: return self._json(401, _err)
                try:
                    _plans = validate_editor_plans(body.get("plans"))
                except ValueError as _plan_error:
                    return self._json(400, {"error": str(_plan_error)})
                db = get_db()
                try:
                    db.execute("DELETE FROM plans")
                    for _p in _plans:
                        db.execute("INSERT INTO plans (id,name,min_deposit,target_return,duration,active,updated_at) VALUES (?,?,?,?,?,1,?)", ("plan-" + secrets.token_hex(4), _p["name"], _p["min_deposit"], _p["target_return"], _p["duration"], now_iso()))
                    db.commit()
                except Exception:
                    db.rollback()
                    raise
                finally:
                    db.close()
                self._audit("owner", "plans_update", "", f"Updated {len(_plans)} plans", self._ip())
                return self._json(200, {"ok": True, "count": len(_plans)})
            # ---- UPGRADE 8: Market status handled above (before generic market handler) ----
            # ---- UPGRADE 9: Admin ----
            if path == "/api/admin/overview" and method == "GET":
                _ok, _err = self._require_owner({})
                if not _ok: return self._json(401, _err)
                db = get_db(); _u = db.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]; _p = db.execute("SELECT COUNT(*) c FROM users WHERE status='Pending'").fetchone()["c"]; _dep = db.execute("SELECT COALESCE(SUM(amount),0) s FROM deposits WHERE status='Credited'").fetchone()["s"]; _wd = db.execute("SELECT COUNT(*) c FROM withdrawals WHERE status='Pending'").fetchone()["c"]; _k = db.execute("SELECT COUNT(*) c FROM kyc_submissions WHERE status='Pending'").fetchone()["c"]; _t = db.execute("SELECT COUNT(*) c FROM contact_tickets WHERE status='Open'").fetchone()["c"]; db.close()
                return self._json(200, {"ok": True, "overview": {"users": _u, "pending_users": _p, "total_deposits_credited": float(_dep or 0), "pending_withdrawals": _wd, "pending_kyc": _k, "open_tickets": _t}})
            if path == "/api/admin/users" and method == "GET":
                _ok, _err = self._require_owner({})
                if not _ok: return self._json(401, _err)
                _q = (query.get("q", [""])[0] or "").lower(); _st = query.get("status", [""])[0]; _pl = query.get("plan", [""])[0]
                db = get_db()
                _sql = "SELECT email,name,plan,status,email_verified,referral_code,created_at FROM users WHERE 1=1"; _args = []
                if _q: _sql += " AND (LOWER(email) LIKE ? OR LOWER(name) LIKE ?)"; _args += [f"%{_q}%", f"%{_q}%"]
                if _st: _sql += " AND status=?"; _args.append(_st)
                if _pl: _sql += " AND plan=?"; _args.append(_pl)
                _sql += " ORDER BY created_at DESC LIMIT 200"
                _rows = db.execute(_sql, _args).fetchall()
                _user_items = []
                for _r in _rows:
                    _user = dict(_r)
                    # Include the same ledger-derived balance shown to the account owner.
                    # Reuse this connection and include pending-withdrawal reserves.
                    _user["balances"] = compute_balances(_user["email"], db=db)
                    _user_items.append(_user)
                db.close()
                return self._json(200, {"ok": True, "users": _user_items, "count": len(_user_items)})
            if path == "/api/admin/audit" and method == "GET":
                _ok, _err = self._require_owner({})
                if not _ok: return self._json(401, _err)
                db = get_db()
                _rows = db.execute("SELECT actor,action,target,detail,ip,created_at FROM audit_log ORDER BY created_at DESC LIMIT 200").fetchall()
                _failed = db.execute("SELECT email,ip,created_at FROM failed_logins ORDER BY created_at DESC LIMIT 50").fetchall()
                db.close()
                return self._json(200, {"ok": True, "audit": [dict(r) for r in _rows], "failed_logins": [dict(r) for r in _failed]})
            if path == "/api/admin/export" and method == "GET":
                _ok, _err = self._require_owner({})
                if not _ok: return self._json(401, _err)
                _kind = query.get("kind", ["users"])[0]
                db = get_db()
                if _kind == "deposits": _rows = db.execute("SELECT email,amount,currency,network,tx_hash,status,created_at FROM deposits ORDER BY created_at DESC").fetchall(); _hdr = "email,amount,currency,network,tx_hash,status,created_at"
                elif _kind == "withdrawals": _rows = db.execute("SELECT email,amount,currency,wallet_address,status,payout_hash,created_at FROM withdrawals ORDER BY created_at DESC").fetchall(); _hdr = "email,amount,currency,wallet_address,status,payout_hash,created_at"
                else: _rows = db.execute("SELECT email,name,plan,status,email_verified,referral_code,created_at FROM users ORDER BY created_at DESC").fetchall(); _hdr = "email,name,plan,status,email_verified,referral_code,created_at"
                db.close()
                _lines = [_hdr]
                for _r in _rows: _lines.append(",".join([str(_r[k] if _r[k] is not None else "") for k in _hdr.split(",")]))
                self._audit("owner", "export", _kind, f"Exported {len(_rows)} rows", self._ip())
                return self._json(200, {"ok": True, "kind": _kind, "csv": "\n".join(_lines), "count": len(_rows)})
            # ---- UPGRADE 10+18: Tickets ----
            if path == "/api/tickets" and method == "GET":
                _ok, _err = self._require_owner({})
                if not _ok: return self._json(401, _err)
                _st = query.get("status", [""])[0]
                db = get_db()
                if _st: _rows = db.execute("SELECT * FROM contact_tickets WHERE status=? ORDER BY created_at DESC", (_st,)).fetchall()
                else: _rows = db.execute("SELECT * FROM contact_tickets ORDER BY created_at DESC").fetchall()
                db.close()
                return self._json(200, {"ok": True, "tickets": [dict(r) for r in _rows]})
            if path == "/api/tickets/my" and method == "GET":
                _em = self._auth_email()
                if not _em: return self._json(401, {"error": "Login required"})
                db = get_db(); _rows = db.execute("SELECT id,name,email,message,status,created_at FROM contact_tickets WHERE email=? ORDER BY created_at DESC", (_em,)).fetchall(); db.close()
                return self._json(200, {"ok": True, "tickets": [dict(r) for r in _rows]})
            if path.startswith("/api/tickets/") and path.endswith("/reply") and method == "POST":
                _ok, _err = self._require_owner(body)
                if not _ok: return self._json(401, _err)
                _tid = path.split("/")[3]; _msg = str(body.get("message","")).strip()
                if not _msg: return self._json(400, {"error": "message required"})
                db = get_db(); _t = db.execute("SELECT * FROM contact_tickets WHERE id=?", (_tid,)).fetchone(); db.close()
                if not _t: return self._json(404, {"error": "Ticket not found"})
                db = get_db(); db.execute("INSERT INTO support_replies (id,ticket_id,author,message,created_at) VALUES (?,?,?,?,?)", ("rep-" + secrets.token_hex(8), _tid, "owner", _msg, now_iso())); db.execute("UPDATE contact_tickets SET status='Answered' WHERE id=?", (_tid,)); db.commit(); db.close()
                send_email(_t["email"], f"Reply to your Cape Oreo ticket {_tid}", _msg)
                self._audit("owner", "ticket_reply", _tid, "Replied to ticket", self._ip())
                return self._json(200, {"ok": True})
            if path.startswith("/api/tickets/") and path.endswith("/status") and method == "POST":
                _ok, _err = self._require_owner(body)
                if not _ok: return self._json(401, _err)
                _tid = path.split("/")[3]; _st = str(body.get("status",""))
                if _st not in ("Open","Answered","Closed"): return self._json(400, {"error": "status Open/Answered/Closed required"})
                db = get_db(); db.execute("UPDATE contact_tickets SET status=? WHERE id=?", (_st, _tid)); db.commit(); db.close()
                self._audit("owner", "ticket_status", _tid, f"Status {_st}", self._ip())
                return self._json(200, {"ok": True, "status": _st})
            # Editor publish is handled by the canonical owner-editor handler above.
            if path == "/api/editor/versions" and method == "GET":
                _ok, _err = self._require_editor_session(body)
                if not _ok: return self._json(401, _err)
                db = get_db(); _rows = db.execute("SELECT version,note,created_at,created_by FROM editor_versions ORDER BY version DESC").fetchall(); db.close()
                return self._json(200, {"ok": True, "versions": [dict(r) for r in _rows]})
            if path == "/api/editor/rollback" and method == "POST":
                _ok, _err = self._require_editor_session(body)
                if not _ok: return self._json(401, _err)
                _ver = body.get("version")
                try: _ver = int(_ver)
                except Exception: return self._json(400, {"error": "version number required"})
                db = get_db(); _row = db.execute("SELECT snapshot FROM editor_versions WHERE version=?", (_ver,)).fetchone(); db.close()
                if not _row: return self._json(404, {"error": "Version not found"})
                _snap = json.loads(_row["snapshot"])
                # v12: rollback must write the SAME record the site reads. The site reads cape-oreo-editor-settings.
                # Writing only backend-config left the homepage unchanged.
                self._put_collection("cape-oreo-editor-settings", {"value": _snap, "savedAt": now_iso(), "rolled_back_from": _ver})
                self._put_collection("cape-oreo-backend-config", {"value": _snap, "savedAt": now_iso(), "rolled_back_from": _ver})
                db = get_db(); _maxv = db.execute("SELECT COALESCE(MAX(version),0) mv FROM editor_versions").fetchone()["mv"]; db.commit(); db.close()
                db = get_db(); db.execute("INSERT INTO editor_versions (version, snapshot, note, created_at) VALUES (?,?,?,?)", (int(_maxv)+1, json.dumps(_snap), f"Rollback to v{_ver}", now_iso())); db.commit(); db.close()
                self._audit("owner", "editor_rollback", f"v{_ver}", "Rolled back editor", self._ip())
                return self._json(200, {"ok": True, "version": _ver, "snapshot": _snap})
            if path == "/api/editor/preview" and method == "GET":
                _ok, _err = self._require_editor_session(body)
                if not _ok: return self._json(401, _err)
                # v12: preview must read the same record the site reads (editor-settings), not the old backend-config copy.
                db = get_db(); _cfg = db.execute("SELECT data FROM collections WHERE collection='cape-oreo-editor-settings' ORDER BY created_at DESC LIMIT 1").fetchone(); _ver = db.execute("SELECT version,created_at FROM editor_versions ORDER BY version DESC LIMIT 1").fetchone(); db.close()
                _pub = {}
                if _cfg:
                    try: _pub = json.loads(_cfg["data"]).get("value", {})
                    except Exception: _pub = {}
                return self._json(200, {"ok": True, "published": _pub, "latest_version": dict(_ver) if _ver else None, "preview_note": "Preview shows the last published snapshot. Drafts are not live until you Publish."})
            # ---- UPGRADE 12: Legal ----
            if path == "/api/legal" and method == "GET":
                db = get_db(); _rows = db.execute("SELECT type,version,title,content,effective_date FROM legal_versions ORDER BY type").fetchall(); db.close()
                return self._json(200, {"ok": True, "legal": [dict(r) for r in _rows]})
            if path.startswith("/api/legal/") and method == "GET":
                _t = path.split("/")[-1]
                db = get_db(); _row = db.execute("SELECT type,version,title,content,effective_date FROM legal_versions WHERE type=?", (_t,)).fetchone(); db.close()
                if not _row: return self._json(404, {"error": "Legal page not found"})
                return self._json(200, {"ok": True, "legal": dict(_row)})
            if path == "/api/legal" and method == "POST":
                _ok, _err = self._require_owner(body)
                if not _ok: return self._json(401, _err)
                _t = str(body.get("type","")); _ver = str(body.get("version","")); _ti = str(body.get("title","")); _co = str(body.get("content","")); _ed = str(body.get("effective_date","") or now_iso()[:10])
                if _t not in ("terms","privacy","risk") or not _ver or not _co: return self._json(400, {"error": "type terms/privacy/risk, version and content required"})
                db = get_db(); db.execute("INSERT INTO legal_versions (type,version,title,content,effective_date,created_at) VALUES (?,?,?,?,?,?) ON CONFLICT (type) DO UPDATE SET version=EXCLUDED.version, title=EXCLUDED.title, content=EXCLUDED.content, effective_date=EXCLUDED.effective_date, created_at=EXCLUDED.created_at", (_t, _ver, _ti, _co, _ed, now_iso())); db.commit(); db.close()
                self._audit("owner", "legal_update", _t, f"Legal {_t} v{_ver}", self._ip())
                return self._json(200, {"ok": True, "type": _t, "version": _ver})
            # ---- UPGRADE 13+19: Secret rotation + security ----
            if path == "/api/security/rotate" and method == "POST":
                _ok, _err = self._require_owner(body)
                if not _ok: return self._json(401, _err)
                _new = secrets.token_hex(32)
                db = get_db(); db.execute("UPDATE signing_keys SET active=0"); db.execute("INSERT INTO signing_keys (id,secret,active,created_at) VALUES (?,?,1,?)", ("key-" + secrets.token_hex(8), _new, now_iso())); db.commit(); db.close()
                self._audit("owner", "secret_rotate", "", "Signing key rotated - old tokens remain valid until expiry", self._ip())
                return self._json(200, {"ok": True, "message": "Signing key rotated. Tokens signed with previous keys are no longer accepted; existing user sessions are invalidated and users must sign in again."})
            # ---- UPGRADE 18: Status + FAQ ----
            if path == "/api/status" and method == "GET":
                # v12: health is public, so it must not leak user counts or any aggregate that reveals business size.
                return self._json(200, {"ok": True, "status": "ok", "timestamp": now_iso(), "sla": "Support first response within 24 hours on business days. Deposits, withdrawals and identity verification are currently disabled. Do not send funds or upload identity documents."})
            if path == "/api/faq" and method == "GET":
                _faqs = [
                    {"q": "How do I register?", "a": "Click Register, enter your name, email and password of at least 12 characters, accept the Terms and Risk Disclosure, and confirm that you are 18 or older. A verification email will be sent. You can sign in after verifying your email address; owner approval is not required."},
                    {"q": "Are deposits enabled?", "a": "No. Deposits are currently disabled. Do not send cryptocurrency or other funds to any wallet address claiming to belong to this service. Deposit requests cannot be accepted or credited."},
                    {"q": "Are withdrawals enabled?", "a": "No. Withdrawals are currently disabled and no payout integration is connected. Do not rely on the dashboard to initiate or expect a payout. Contact Support about an existing account record."},
                    {"q": "Is identity verification available?", "a": "No. Identity verification is currently disabled. Do not submit a passport, national ID, driver's licence, date of birth or identity documents through this website."},
                    {"q": "How does referral work?", "a": "Referral codes can be checked, but the referral rewards programme is inactive. No reward percentage, commission or account credit is currently offered."},
                    {"q": "Are returns guaranteed?", "a": "No. No return is promised. The website does not execute trades or manage an investment portfolio. Review the written Terms and Risk Disclosure before using the market information or account tools."},
                    {"q": "How do I contact support?", "a": "Use the Contact form or Support tab to open a ticket. You will receive a ticket reference and can review replies through the Help & Account Hub. Email notifications depend on the support mail service."},
                    {"q": "What if I already sent funds?", "a": "Deposits are disabled. Do not send additional funds. Contact Support about an existing transfer and share only a public transaction reference if requested. Never share private keys, recovery phrases or passwords."},
                ]
                _qq = (query.get("q", [""])[0] or "").lower()
                if _qq: _faqs = [f for f in _faqs if _qq in (f["q"] + f["a"]).lower()]
                return self._json(200, {"ok": True, "faqs": _faqs})
            # ---- UPGRADE 20: Analytics + Uptime ----
            if path == "/api/analytics/event" and method == "POST":
                _ev = str(body.get("event","") or "page_view")[:80]; _pg = str(body.get("page","") or "/")[:120]
                _anon = hashlib.sha256((self._ip() + "|" + now_iso()[:10]).encode()).hexdigest()[:16]
                db = get_db(); db.execute("INSERT INTO analytics_events (id,event,page,anon_id,created_at) VALUES (?,?,?,?,?)", ("an-" + secrets.token_hex(8), _ev, _pg, _anon, now_iso())); db.commit(); db.close()
                return self._json(200, {"ok": True})
            if path == "/api/analytics/summary" and method == "GET":
                _ok, _err = self._require_owner({})
                if not _ok: return self._json(401, _err)
                db = get_db(); _by_ev = db.execute("SELECT event, COUNT(*) c FROM analytics_events GROUP BY event ORDER BY c DESC").fetchall(); _by_pg = db.execute("SELECT page, COUNT(*) c FROM analytics_events GROUP BY page ORDER BY c DESC LIMIT 20").fetchall(); _total = db.execute("SELECT COUNT(*) c FROM analytics_events").fetchone()["c"]; db.close()
                return self._json(200, {"ok": True, "total_events": _total, "by_event": [dict(r) for r in _by_ev], "by_page": [dict(r) for r in _by_pg], "privacy": "Anonymous, cookie-free, no PII, no IP stored. Anon ID is a daily hash, not a user ID."})
            if path == "/api/uptime" and method == "GET":
                _t0 = time.time()
                db = get_db(); _rows = db.execute("SELECT status,latency_ms,created_at FROM uptime_checks ORDER BY created_at DESC LIMIT 20").fetchall(); db.close()
                _lat = round((time.time() - _t0) * 1000, 2)
                db = get_db(); db.execute("INSERT INTO uptime_checks (id,status,latency_ms,created_at) VALUES (?,?,?,?)", ("up-" + secrets.token_hex(8), "ok", _lat, now_iso())); db.commit(); db.close()
                return self._json(200, {"ok": True, "status": "ok", "latency_ms": _lat, "checks": [dict(r) for r in _rows], "timestamp": now_iso()})
            # ---- Admin adjust (owner balance adjustment) ----
            # Owner Portal -> Adjust Balance. Adds a ledger entry; balances are
            # always computed from the ledger (compute_balances).
            # type admin_credit adds to deposits, admin_pnl adds to profit.
            # Negative amount = correction. Returns fresh balances.
            if path == "/api/admin/adjust" and method == "POST":
                _ok, _err = self._require_owner(body)
                if not _ok: return self._json(401, _err)
                _em = str(body.get("email", "") or "").lower().strip()
                _tp = str(body.get("type", "") or "").strip()
                try: _amt = float(body.get("amount", 0) or 0)
                except Exception: return self._json(400, {"error": "Valid amount required"})
                if not re.match(r"\S+@\S+\.\S+", _em): return self._json(400, {"error": "Valid email required"})
                if _tp not in ("admin_credit", "admin_pnl"): return self._json(400, {"error": "type must be admin_credit or admin_pnl"})
                if _amt == 0: return self._json(400, {"error": "Amount must be non-zero"})
                db = get_db(); _u = db.execute("SELECT id FROM users WHERE email=?", (_em,)).fetchone(); db.close()
                if not _u: return self._json(404, {"error": "User not found"})
                _nt = str(body.get("note", "") or "Owner balance adjustment")
                add_ledger(_em, _tp, _amt, _nt, "", "owner")
                try: self._audit("owner", "admin_adjust", _em, f"{_tp} {_amt} note={_nt}", self._ip())
                except Exception: pass
                _bal = compute_balances(_em)
                return self._json(200, {"ok": True, "balances": _bal})
            # ---- Account delete (user deletes own account) ----
            # Account deletion requires a current login session, exact email
            # confirmation, a fresh password check and per-IP abuse protection.
            # Deletes the user and all of their rows (ledger, deposits,
            # withdrawals, tickets + replies, KYC, referrals, resets,
            # verifications, failed logins, and their collection rows).
            if path == "/api/account/delete" and method == "POST":
                _em = str(body.get("email", "") or "").lower().strip()
                if not valid_account_email(_em): return self._json(400, {"error": "Valid email required"})
                _tok_email = self._auth_email()
                if _tok_email is None:
                    return self._json(401, {"error": "A valid login token is required to delete an account"})
                if _tok_email != _em:
                    return self._json(403, {"error": "Token does not match this account"})
                _confirmation = str(body.get("confirmEmail", "") or "").lower().strip()
                if _confirmation != _em:
                    return self._json(400, {"error": "Type the exact account email to confirm deletion"})
                _current_password = str(body.get("current_password", "") or "")
                if not _current_password:
                    return self._json(400, {"error": "Current password is required to delete an account"})
                if rate_limited(self._ip(), "account_delete", 5, 3600):
                    return self._json(429, {"error": "Too many account deletion attempts. Try again later."})
                db = get_db()
                _u = db.execute("SELECT id, password_hash FROM users WHERE email=?", (_em,)).fetchone()
                if not _u: db.close(); return self._json(404, {"error": "User not found"})
                if not verify_password(_current_password, _u["password_hash"]):
                    db.close()
                    return self._json(401, {"error": "Current password is incorrect"})
                _tids = [r["id"] for r in db.execute("SELECT id FROM contact_tickets WHERE email=?", (_em,)).fetchall()]
                for _tid in _tids:
                    db.execute("DELETE FROM support_replies WHERE ticket_id=?", (_tid,))
                db.execute("DELETE FROM users WHERE email=?", (_em,))
                db.execute("DELETE FROM ledger_entries WHERE email=?", (_em,))
                db.execute("DELETE FROM deposits WHERE email=?", (_em,))
                db.execute("DELETE FROM withdrawals WHERE email=?", (_em,))
                db.execute("DELETE FROM contact_tickets WHERE email=?", (_em,))
                db.execute("DELETE FROM kyc_submissions WHERE email=?", (_em,))
                db.execute("DELETE FROM referral_earnings WHERE referrer_email=? OR referred_email=?", (_em, _em))
                db.execute("DELETE FROM password_resets WHERE email=?", (_em,))
                db.execute("DELETE FROM email_verifications WHERE email=?", (_em,))
                db.execute("DELETE FROM failed_logins WHERE email=?", (_em,))
                try:
                    _rows = db.execute("SELECT id, data FROM collections").fetchall()
                    for _r in _rows:
                        try:
                            _v = json.loads(_r["data"])
                            _val = _v.get("value", _v) if isinstance(_v, dict) else {}
                            if isinstance(_val, dict) and str(_val.get("email", "") or "").lower() == _em:
                                db.execute("DELETE FROM collections WHERE id=?", (_r["id"],))
                        except Exception: pass
                except Exception: pass
                db.commit(); db.close()
                try: self._audit(_em, "account_delete", _em, "User deleted own account", self._ip())
                except Exception: pass
                return self._json(200, {"ok": True})
            # ---- Logout ----
            # Frontend calls this on logout via plain fetch (no token, no body)
            # and ignores the result. Auth is Bearer-token based, so there is
            # no server session to destroy; the frontend clears its own token.
            if path == "/api/logout" and method == "POST":
                return self._json(200, {"ok": True})
            # ---- Profile update (settings page) ----
            # Frontend sends {name, current_password, new_password} via An()
            # which attaches the Bearer token when logged in. Identify the user
            # from the token (normal path). Fallback: email in the body + a
            # correct current_password (safe: requires knowing the password).
            # Name-only update skips the password check. Password change
            # requires the current password to match.
            if path == "/api/profile/update" and method == "POST":
                _em = self._auth_email()
                if _em is None:
                    return self._json(401, {"error": "Login required"})
                _nm = str(body.get("name", "") or "").strip()
                _cur = str(body.get("current_password", "") or "")
                _new = str(body.get("new_password", "") or "")
                if _nm and len(_nm) < 2: return self._json(400, {"error": "Name must be at least 2 characters"})
                if _new and not password_meets_minimum(_new): return self._json(400, {"error": f"New password must be at least {PASSWORD_MIN_LENGTH} characters (maximum {PASSWORD_MAX_LENGTH})"})
                db = get_db(); _u = db.execute("SELECT * FROM users WHERE email=?", (_em,)).fetchone()
                if not _u: db.close(); return self._json(404, {"error": "User not found"})
                if _new:
                    if not _cur or not verify_password(_cur, _u["password_hash"]):
                        db.close(); return self._json(401, {"error": "Current password is incorrect"})
                    db.execute("UPDATE users SET password_hash=?, session_version=COALESCE(session_version,0)+1, updated_at=? WHERE email=?", (hash_password(_new), now_iso(), _em))
                if _nm:
                    db.execute("UPDATE users SET name=?, updated_at=? WHERE email=?", (_nm, now_iso(), _em))
                db.commit()
                _u2 = db.execute("SELECT email, name, plan, status, email_verified, referral_code, session_version FROM users WHERE email=?", (_em,)).fetchone()
                db.close()
                try: self._audit(_em, "profile_update", _em, "Profile updated", self._ip())
                except Exception: pass
                response = {"ok": True, "user": {"email": _u2["email"], "name": _u2["name"], "plan": _u2["plan"], "status": _u2["status"], "email_verified": bool(_u2["email_verified"]), "referral_code": _u2["referral_code"]}}
                if _new:
                    response["token"] = make_token(_em, int(_u2["session_version"] or 0))
                return self._json(200, response)
            # Generic collections
            if path.startswith("/api/collection/"):
                return self._collection(method, path, body, query)
            return self._json(404, {"error": "Not found", "path": path})
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            # A client or platform health probe may close the socket before the
            # response is written. Do not try to send a second 500 response.
            return None
        except ValueError as e:
            message = str(e)
            return self._json(413 if "too large" in message.lower() else 400, {"error": message})
        except Exception as e:
            return self._json(500, {"error": "Internal server error"})

    def _put_collection(self, coll, value, cid=None):
        db = get_db()
        rid = cid or ("col-" + secrets.token_hex(8))
        existing = db.execute("SELECT id FROM collections WHERE id=?", (rid,)).fetchone()
        data = json.dumps(value)
        if existing:
            db.execute("UPDATE collections SET data=?, updated_at=? WHERE id=?", (data, now_iso(), rid))
        else:
            db.execute("INSERT INTO collections (id,collection,data,created_at) VALUES (?,?,?,?)", (rid, coll, data, now_iso()))
        db.commit(); db.close(); return rid

    def _strip_secrets(self, val):
        # Recursively remove credentials and private tokens before any data reaches a public client.
        blocked = {"passwordhash", "password_hash", "password", "salt", "passwordsalt", "hashed_password",
                   "secret", "token", "ownerhash", "owner_hash", "ownerpasscode", "owner_passcode",
                   "apikey", "api_key", "smtp_pass", "smtppass", "authorization", "jwt_secret", "jwtsecret",
                   "private_key", "privatekey", "verification_token", "reset_token"}
        if isinstance(val, list):
            return [self._strip_secrets(item) for item in val]
        if not isinstance(val, dict):
            return val
        out = {}
        for key, value in val.items():
            normalized = str(key).replace("-", "_").replace(" ", "").lower()
            if normalized in blocked:
                continue
            out[key] = self._strip_secrets(value)
        return out

    def _strip_pii(self, val, is_owner=False, requester_email=None):
        # v12: names, emails, wallet addresses, KYC ID numbers are PII.
        # Owner sees all (except password hashes, stripped above). A user sees only their own rows.
        # Anyone else gets masked / removed fields, never the raw values.
        if not isinstance(val, dict):
            return val
        out = self._strip_secrets(val)
        if is_owner:
            return out
        row_email = str(out.get("email", "") or "").lower()
        if requester_email and row_email and row_email == requester_email.lower():
            return out
        # Not owner and not the row owner: mask PII.
        for k in ("name", "fullName", "full_name", "email", "wallet_address", "walletAddress", "toAddress", "address", "id_number", "idNumber", "idNumber", "dob", "phone", "wallet", "wallets"):
            if k in out:
                if k in ("name", "fullName", "full_name"):
                    out[k] = "***"
                elif k == "email":
                    out[k] = "***@***"
                elif k in ("wallet_address", "walletAddress", "toAddress", "address"):
                    v = str(out[k] or "")
                    out[k] = (v[:6] + "..." + v[-4:]) if len(v) > 12 else "***"
                elif k in ("id_number", "idNumber"):
                    v = str(out[k] or "")
                    out[k] = ("***" + v[-2:]) if len(v) > 2 else "***"
                elif k == "dob":
                    out[k] = "***"
                else:
                    out.pop(k, None)
        return out

    def _collection(self, method, path, body, query):
        parts = [p for p in path.split("/") if p]
        if len(parts) < 3: return self._json(400, {"error": "collection name required"})
        coll = urllib.parse.unquote(parts[2]); rid = urllib.parse.unquote(parts[3]) if len(parts) > 3 else None
        # v12: /api/collection is NOT open. Auth + PII rules:
        # - PUBLIC read (no login): editor-settings, wallets (deposit addresses), payouts, plans, faq, legal, editor_versions
        #   (wallets/payouts are owner-published, not user PII; payouts strip email below)
        # - PRIVATE read/write: terminal-accounts, deposits, withdrawals, transactions, kyc, contact-messages, referrals, sessions, pending-sync
        #   require Bearer (own rows only) or a short-lived owner session (all rows).
        # - OWNER-only write: editor-settings, backend-config, wallets, payouts, editor_versions
        # Explicit allowlist: the collection API must never become a generic
        # read/write surface for arbitrary names stored in the shared table.
        ALLOWED_COLLECTIONS = {
            "cape-oreo-backend-config", "cape-oreo-bank-config", "cape-oreo-contact-messages",
            "cape-oreo-deposits", "cape-oreo-editor-session", "cape-oreo-editor-settings",
            "cape-oreo-editor-settings-chunks", "cape-oreo-editor-versions", "cape-oreo-faq",
            "cape-oreo-kyc", "cape-oreo-legal", "cape-oreo-logins", "cape-oreo-owner-access",
            "cape-oreo-payouts", "cape-oreo-pending-registrations", "cape-oreo-pending-sync",
            "cape-oreo-plans", "cape-oreo-referrals", "cape-oreo-registrations", "cape-oreo-session",
            "cape-oreo-terminal-accounts", "cape-oreo-transactions", "cape-oreo-visitor-view",
            "cape-oreo-wallets", "cape-oreo-withdrawals", "memory"
        }
        if coll not in ALLOWED_COLLECTIONS:
            return self._json(404, {"error": "Unknown collection"})
        PUBLIC_READ = {
            "cape-oreo-editor-settings", "cape-oreo-wallets", "cape-oreo-payouts",
            "cape-oreo-plans", "cape-oreo-faq", "cape-oreo-legal", "cape-oreo-editor-versions"
        }
        OWNER_ONLY_READ = {
            "cape-oreo-backend-config", "cape-oreo-bank-config", "cape-oreo-editor-session",
            "cape-oreo-editor-settings-chunks", "cape-oreo-owner-access", "cape-oreo-session"
        }
        OWNER_ONLY_WRITE = OWNER_ONLY_READ | {
            "cape-oreo-editor-settings", "cape-oreo-wallets", "cape-oreo-payouts",
            "cape-oreo-editor-versions"
        }
        requester = self._auth_email()
        _owner_body = body if isinstance(body, dict) else {}
        _owner_ok, _owner_err = self._require_owner(_owner_body)
        owner_ok = bool(_owner_ok)
        if coll in OWNER_ONLY_READ and not owner_ok:
            return self._json(401, {"error": "Owner required for this collection"})
        if method == "GET" and coll == "cape-oreo-wallets" and not ENABLE_DEPOSITS and not owner_ok:
            return self._json(200, {"ok": True, "records": [], "collection": coll, "count": 0})
        db = get_db()
        if method == "GET" and not rid:
            if coll not in PUBLIC_READ and not requester and not owner_ok:
                db.close(); return self._json(401, {"error": "Login required to read this collection"})
            rows = db.execute("SELECT id, data FROM collections WHERE collection=? ORDER BY created_at", (coll,)).fetchall(); db.close()
            out = []
            for r in rows:
                try: v = json.loads(r["data"])
                except Exception: v = {}
                raw_val = v.get("value", v) if isinstance(v, dict) else v
                if coll in {"cape-oreo-editor-settings", "cape-oreo-editor-settings-chunks", "cape-oreo-backend-config"} and not owner_ok:
                    # Do not expose private snapshot chunks or backend configuration to public callers.
                    if coll == "cape-oreo-editor-settings" and isinstance(raw_val, dict):
                        _site = self._strip_secrets(raw_val.get("site", {}) if isinstance(raw_val.get("site", {}), dict) else {})
                        _texts = self._strip_secrets(raw_val.get("texts", {}) if isinstance(raw_val.get("texts", {}), dict) else {})
                        _wallets = raw_val.get("depositWallets", raw_val.get("wallets", []))
                        _wallets = [w for w in (_wallets if isinstance(_wallets, list) else []) if isinstance(w, dict) and w.get("enabled", True)] if ENABLE_DEPOSITS else []
                        _pays = [p for p in (raw_val.get("editorPayouts", []) if isinstance(raw_val.get("editorPayouts", []), list) else []) if isinstance(p, dict) and p.get("verified_by_owner") is True]
                        raw_val = {"site":_site,"texts":_texts,"faqItems":raw_val.get("faqItems",[]),"editorPlans":raw_val.get("editorPlans",[]),"editorPayouts":[{k:x for k,x in p.items() if k not in ("email","ownerHash","verification_note","note")} for p in _pays],"depositWallets":_wallets,"wallets":_wallets,"savedAt":raw_val.get("savedAt")}
                    else:
                        db.close(); return self._json(401, {"error":"Owner login required to access editor data"})
                # Private records must carry an email and match the signed-in
                # account exactly. Missing email is not an ownership grant.
                if coll not in PUBLIC_READ and not owner_ok:
                    row_email = str(raw_val.get("email", "") or "").lower() if isinstance(raw_val, dict) else ""
                    if not requester or not row_email or row_email != requester.lower():
                        continue
                if not isinstance(raw_val, dict):
                    if coll in PUBLIC_READ or owner_ok:
                        out.append({"id": r["id"], "value": raw_val})
                    continue
                if coll == "cape-oreo-terminal-accounts":
                    email = str(raw_val.get("email", "") or "").lower()
                    bal = compute_balances(email) if email else {}
                    clean = self._strip_pii(raw_val, is_owner=owner_ok, requester_email=requester)
                    # Terminal accounts: a non-owner must not see another user's balances at all (already filtered above).
                    out.append({"id": r["id"], "value": {**clean, **bal, "computed_from_ledger": True}})
                elif coll == "cape-oreo-payouts":
                    # Only owner-verified records are public. Never expose recipient email or internal review notes.
                    if raw_val.get("verified_by_owner") is not True:
                        continue
                    clean = dict(self._strip_secrets(raw_val))
                    clean.pop("email", None)
                    clean.pop("verification_note", None)
                    clean.pop("note", None)
                    out.append({"id": r["id"], "value": clean})
                else:
                    out.append({"id": r["id"], "value": self._strip_pii(raw_val, is_owner=owner_ok, requester_email=requester)})
            return self._json(200, {"ok": True, "records": out, "collection": coll, "count": len(out)})
        if method == "GET" and rid:
            row = db.execute("SELECT id, data FROM collections WHERE id=? AND collection=?", (rid, coll)).fetchone(); db.close()
            if not row: return self._json(404, {"error": "Not found"})
            try: v = json.loads(row["data"])
            except Exception: v = {}
            _val = v.get("value", v) if isinstance(v, dict) else v
            if isinstance(_val, dict):
                if coll not in PUBLIC_READ and not owner_ok:
                    if not requester: return self._json(401, {"error": "Login required"})
                    row_email = str(_val.get("email", "") or "").lower() if isinstance(_val, dict) else ""
                    if not row_email or row_email != requester.lower():
                        return self._json(403, {"error": "Not your record"})
                _val = self._strip_pii(_val, is_owner=owner_ok, requester_email=requester)
            return self._json(200, {"ok": True, "data": {"id": row["id"], "value": _val}})
        if method in ("POST", "PUT"):
            if coll in {"cape-oreo-deposits", "cape-oreo-withdrawals"}:
                return self._json(409, {"error": "Use the dedicated authenticated transaction request endpoint. Generic collection writes are disabled for financial records."})
            if coll == "cape-oreo-kyc":
                return self._json(503, {"error": "Identity verification is disabled until a secure verification provider, encrypted storage, and privacy and retention controls are configured."})
            # Writes require auth, except owner-only collections require ownerHash.
            if coll in OWNER_ONLY_WRITE:
                if not owner_ok: return self._json(401, {"error": "Owner required for this collection"})
            else:
                if not requester and not owner_ok: return self._json(401, {"error": "Login required to write this collection"})
            val = body.get("value", body) if isinstance(body, dict) else {}
            if not isinstance(val, dict): val = {}
            if coll in {"cape-oreo-deposits", "cape-oreo-withdrawals", "cape-oreo-kyc"} and requester and not _email_is_verified(requester):
                return self._json(403, {"error": "Verify your email before using deposits, withdrawals or identity verification."})
            # A user may only write rows for their own email.
            if not owner_ok and requester:
                v_email = str(val.get("email", "") or "").lower()
                if v_email and v_email != requester.lower():
                    return self._json(403, {"error": "You can only write your own records"})
                if not v_email:
                    val = dict(val); val["email"] = requester.lower()
            if coll == "cape-oreo-terminal-accounts" and isinstance(val, dict):
                for k in ("deposits_total","pnl_total","total_balance","available","total"):
                    val.pop(k, None)
            payload = {"value": val, "savedAt": now_iso()}
            if body.get("idempotency_key"): payload["idempotency_key"] = body["idempotency_key"]
            # v12: validate BEFORE returning success. Mirror returns (ok, error); on failure delete row + return 400.
            if method == "PUT" and rid:
                nid = self._put_collection(coll, payload, rid)
                ok_m, err_m = _mirror_collection_to_canonical(coll, val, body.get("idempotency_key","") or "")
                if not ok_m:
                    try:
                        _dbd = get_db(); _dbd.execute("DELETE FROM collections WHERE id=? AND collection=?", (nid, coll)); _dbd.commit(); _dbd.close()
                    except Exception: pass
                    return self._json(400, {"error": err_m or "Save failed"})
                return self._json(200, {"ok": True, "data": {"id": nid, "value": self._strip_pii(val, is_owner=owner_ok, requester_email=requester) if isinstance(val, dict) else val}})
            nid = self._put_collection(coll, payload, body.get("id"))
            ok_m, err_m = _mirror_collection_to_canonical(coll, val, body.get("idempotency_key","") or body.get("idempotencyKey","") or "")
            if not ok_m:
                try:
                    _dbd = get_db(); _dbd.execute("DELETE FROM collections WHERE id=? AND collection=?", (nid, coll)); _dbd.commit(); _dbd.close()
                except Exception: pass
                return self._json(400, {"error": err_m or "Save failed"})
            return self._json(201, {"ok": True, "data": {"id": nid, "value": self._strip_pii(val, is_owner=owner_ok, requester_email=requester) if isinstance(val, dict) else val}})
        if method == "DELETE" and rid:
            # Public and owner-managed collections are never deletable by users.
            if not owner_ok:
                if coll in PUBLIC_READ or coll in OWNER_ONLY_WRITE:
                    db.close()
                    return self._json(403, {"error": "Owner required to delete this record"})
                if not requester:
                    db.close()
                    return self._json(401, {"error": "Login required"})
                _row = db.execute("SELECT data FROM collections WHERE id=? AND collection=?", (rid, coll)).fetchone()
                if not _row:
                    db.close()
                    return self._json(404, {"error": "Not found"})
                try:
                    _v = json.loads(_row["data"])
                    _vv = _v.get("value", _v) if isinstance(_v, dict) else {}
                except Exception:
                    _vv = {}
                _row_email = str(_vv.get("email", "") or "").lower() if isinstance(_vv, dict) else ""
                if not _row_email or _row_email != requester.lower():
                    db.close()
                    return self._json(403, {"error": "Not your record"})
            db.execute("DELETE FROM collections WHERE id=? AND collection=?", (rid, coll))
            db.commit()
            db.close()
            return self._json(200, {"ok": True})
        db.close(); return self._json(405, {"error": "Method not allowed"})


    def _register(self, body):
        ip = self._ip()
        if rate_limited(ip, "register", 10, 3600): return self._json(429, {"error": "Too many registrations from this address. Try again later."})
        name = str(body.get("name","")).strip(); email = str(body.get("email","")).lower().strip()
        pw = str(body.get("password","") or body.get("passwordHash","") or "")
        # Frontend may send plain password (correct) or a hash - if it looks like a hash, reject and ask for plain
        if len(pw) >= 64 and re.match(r"^[0-9a-f]{64}$", pw): return self._json(400, {"error": "Send plain password over HTTPS. Do not send a hash from the browser."})
        if len(name) < 2: return self._json(400, {"error": "Name required"})
        if not re.match(r"\S+@\S+\.\S+", email): return self._json(400, {"error": "Valid email required"})
        if not password_meets_minimum(pw): return self._json(400, {"error": f"Password must be at least {PASSWORD_MIN_LENGTH} characters (maximum {PASSWORD_MAX_LENGTH})"})
        if not self._captcha_ok(body): return self._json(400, {"error": "Human check failed. Solve the addition and try again."})
        # Resolve referral attribution before creating the account. Unknown codes and
        # self-referrals are rejected; an empty code simply means no referrer.
        _ref_code = str(body.get("referralCode", "") or body.get("referredByCode", "") or "").strip().upper()
        if _ref_code == "NONE":
            _ref_code = ""
        _canonical_ref_code = ""
        if _ref_code:
            _dbx = get_db()
            try:
                _ro = _dbx.execute(
                    "SELECT email,referral_code FROM users WHERE UPPER(BTRIM(referral_code))=? LIMIT 1",
                    (_ref_code,),
                ).fetchone()
            finally:
                _dbx.close()
            if not _ro:
                return self._json(400, {"error": "Referral code not found. Check the code and try again."})
            if str(_ro["email"] or "").strip().lower() == email:
                return self._json(400, {"error": "Self-referral is not allowed"})
            _canonical_ref_code = str(_ro["referral_code"] or "").strip().upper()
            if not _canonical_ref_code:
                return self._json(400, {"error": "Referral code is not available. Try again."})
        if not body.get("terms_accepted"): return self._json(422, {"error": "Terms and Risk Disclosure acceptance required"})
        if not body.get("age_confirmed"): return self._json(422, {"error": "You must confirm you are 18+"})
        plan = str(body.get("plan", "Growth")); ref_by = _canonical_ref_code or "NONE"
        status = "Success"
        db = get_db(); existing = db.execute("SELECT email FROM users WHERE email=?", (email,)).fetchone()
        if existing: db.close(); return self._json(409, {"error": "Account already exists. Try login."})
        uid = "u-" + secrets.token_hex(8)
        code = ""
        for _attempt in range(5):
            _candidate_code = "CAPE-" + secrets.token_hex(8).upper()
            _code_exists = db.execute(
                "SELECT id FROM users WHERE UPPER(referral_code)=?",
                (_candidate_code,),
            ).fetchone()
            if not _code_exists:
                code = _candidate_code
                break
        if not code:
            db.close()
            return self._json(503, {"error": "A unique referral code could not be issued. Please retry registration."})
        db.execute("INSERT INTO users (id,email,name,password_hash,plan,referral_code,referred_by,status,terms_accepted,age_confirmed,jurisdiction,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                   (uid, email, name, hash_password(pw), plan, code, ref_by, status, 1, 1, str(body.get("jurisdiction","")), now_iso()))
        db.commit(); db.close()
        # Verification email
        token = secrets.token_urlsafe(32); exp = time.time()+24*3600
        db = get_db(); db.execute("INSERT INTO email_verifications (email,token,expires_at,created_at) VALUES (?,?,?,?)", (email, token_digest(token), exp, now_iso())); db.commit(); db.close()
        link = f"{FRONTEND_URL.rstrip('/')}/verify-email.html#token={urllib.parse.quote(token)}"
        em = _send_verification_email(email, name, link)
        _log_email_delivery("verification_registration", em)
        if status == "Success":
            # Zero ledger entry so balances compute to 0.00 everywhere
            add_ledger(email, "deposit", 0, "Account created", created_by="system")
        try: self._audit(email, "register", email, f"Registered plan {plan} ref {ref_by}", ip)
        except Exception: pass
        return self._json(201, {"ok": True, "email": email, "status": status, "referral_code": code, "email_sent": em.get("email_sent"), "email_note": em.get("reason",""), "welcome_email_sent": False, "message": "Account created. Verification email sent." if em.get("email_sent") else "Account created, but verification email delivery could not be confirmed. Check the inbox and spam folder; resend verification if it is missing."})

    def _login(self, body):
        ip = self._ip()
        # v12: login rate limit is 10 per 5 min per IP, ABOVE the 5-fail lockout, so lockout (423) is the one the user sees after 5 wrong passwords.
        if rate_limited(ip, "login", 10, 300): return self._json(429, {"error": "Too many login attempts. Try again in 5 minutes."})
        _em0 = str(body.get("email","")).lower().strip()
        if _em0 and self._is_locked(_em0):
            return self._json(423, {"error": "Account locked after too many failed logins. Try again in 15 minutes."})
        email = str(body.get("email","")).lower().strip(); pw = str(body.get("password","") or "")
        if not email or not pw: return self._json(400, {"error": "Email and password required"})
        if not JWT_SECRET: return self._json(503, {"error": "JWT_SECRET env is required on Render"})
        db = get_db(); row = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone(); db.close()
        if not row or not verify_password(pw, row["password_hash"]):
            try:
                db2 = get_db(); db2.execute("INSERT INTO failed_logins (id,email,ip,created_at) VALUES (?,?,?,?)", ("fl-" + secrets.token_hex(8), email, ip, now_iso())); db2.commit(); db2.close()
                self._audit(email, "login_failed", email, "Failed login", ip)
            except Exception: pass
            return self._json(401, {"error": "Incorrect email or password"})
        # Upgrade legacy PBKDF2 verifiers to Argon2id after a successful login.
        # A conditional update prevents overwriting a concurrent password change.
        try:
            if password_hash_needs_upgrade(row["password_hash"]):
                db_upgrade = get_db()
                db_upgrade.execute(
                    "UPDATE users SET password_hash=?, updated_at=? WHERE email=? AND password_hash=?",
                    (hash_password(pw), now_iso(), email, row["password_hash"])
                )
                db_upgrade.commit()
                db_upgrade.close()
        except Exception:
            try:
                db_upgrade.close()
            except Exception:
                pass
        self._clear_failed_logins(email)
        if not bool(row["email_verified"]):
            return self._json(403, {"error": "Email verification required. Open the verification link sent to your email before signing in.", "code": "EMAIL_NOT_VERIFIED"})
        if row["status"] == "Deactivated": return self._json(403, {"error": "This account is temporarily deactivated. Contact support."})
        if row["status"] in ("Pending", "Rejected"): return self._json(403, {"error": "This account is inactive. Contact support."})
        token = make_token(email, int(row["session_version"] or 0))
        # Claim the first successful, verified sign-in atomically. Concurrent login
        # requests can only claim the welcome trigger once; email failure never
        # blocks authentication or changes the account's stored investment plan.
        try:
            _first_login = _claim_first_login(email)
            if _first_login:
                _welcome = _send_welcome_email(email, _first_login["name"] or row["name"])
                if _welcome.get("attempted"):
                    _log_email_delivery("welcome_first_sign_in", _welcome)
        except Exception:
            _log_email_delivery("welcome_first_sign_in", {"email_sent": False, "provider": "internal", "reason": "First-sign-in welcome processing failed."})
        _tier_countdown = {}
        try:
            _tier_db = get_db()
            _tier_countdown = _tier_countdown_fields(_tier_db, email, row["id"], row["plan"])
            _tier_db.close()
        except Exception:
            try:
                _tier_db.close()
            except Exception:
                pass
        return self._json(200, {"ok": True, "token": token, "user": {"email": email, "name": row["name"], "plan": row["plan"], "status": row["status"], "email_verified": bool(row["email_verified"]), "referral_code": row["referral_code"], **_tier_countdown}, "balances": compute_balances(email)})

    def _resend_verification(self, body):
        # Generic response prevents account enumeration. Only unverified accounts
        # receive a fresh link. Keep old tokens valid until the replacement email
        # has actually been accepted by the configured mail provider.
        ip = self._ip()
        if rate_limited(ip, "resend_verification", 5, 3600):
            return self._json(429, {"ok": True, "message": "If the account needs verification, a fresh link will be sent."})
        email = str(body.get("email", "")).lower().strip()
        if not re.match(r"\S+@\S+\.\S+", email):
            return self._json(200, {"ok": True, "message": "If the account needs verification, a fresh link will be sent."})
        db = get_db()
        row = db.execute("SELECT name, email_verified FROM users WHERE email=?", (email,)).fetchone()
        if not row or bool(row["email_verified"]):
            db.close()
            return self._json(200, {"ok": True, "message": "If the account needs verification, a fresh link will be sent."})

        token = secrets.token_urlsafe(32)
        token_hash = token_digest(token)
        exp = time.time() + 24 * 3600
        db.execute(
            "INSERT INTO email_verifications (email,token,expires_at,created_at) VALUES (?,?,?,?)",
            (email, token_hash, exp, now_iso()),
        )
        db.commit()
        db.close()

        link = f"{FRONTEND_URL.rstrip('/')}/verify-email.html#token={urllib.parse.quote(token)}"
        try:
            sent = _send_verification_email(email, row["name"], link)
        except Exception:
            sent = {"email_sent": False, "provider": os.environ.get("EMAIL_PROVIDER", "gmail_api"), "reason": "Mail provider request failed."}

        _log_email_delivery("verification_resend", sent)
        if not sent.get("email_sent"):
            # Remove only the token whose email failed. Any earlier link remains usable.
            try:
                cleanup = get_db()
                cleanup.execute(
                    "DELETE FROM email_verifications WHERE email=? AND token=?",
                    (email, token_hash),
                )
                cleanup.commit()
                cleanup.close()
            except Exception:
                try:
                    cleanup.close()
                except Exception:
                    pass
            return self._json(503, {
                "ok": False,
                "code": "EMAIL_DELIVERY_UNAVAILABLE",
                "message": "Verification email could not be sent. Any previously issued verification link remains valid.",
                "email_note": sent.get("reason", "Mail delivery failed."),
            })

        # Provider accepted the new message. Now invalidate older outstanding links.
        try:
            cleanup = get_db()
            cleanup.execute(
                "DELETE FROM email_verifications WHERE email=? AND token<>?",
                (email, token_hash),
            )
            cleanup.commit()
            cleanup.close()
        except Exception:
            try:
                cleanup.close()
            except Exception:
                pass
        return self._json(200, {"ok": True, "message": "If the account needs verification, a fresh link has been sent."})

    def _verify_email(self, body):
        token = str(body.get("token","") or body.get("token", ""))
        # Also accept ?token= in query via body token only - frontend sends token
        if not token: return self._json(400, {"error": "Token required"})
        db = get_db()
        row = db.execute("DELETE FROM email_verifications WHERE token IN (?,?) AND expires_at>=? RETURNING email", (token_digest(token), token, time.time())).fetchone()
        if not row:
            db.close()
            return self._json(400, {"error": "Invalid or expired token"})
        db.execute("UPDATE users SET email_verified=1 WHERE email=?", (row["email"],))
        db.commit()
        db.close()
        return self._json(200, {"ok": True, "email": row["email"], "verified": True})

    def _forgot(self, body):
        # Limit reset-email generation to reduce inbox abuse; keep the response
        # identical for existing and unknown accounts to prevent enumeration.
        if rate_limited(self._ip(), "forgot_password", 5, 3600):
            return self._json(200, {"ok": True, "message": "If an account exists, a reset link was sent."})
        email = str(body.get("email","")).lower().strip()
        if not re.match(r"\S+@\S+\.\S+", email): return self._json(400, {"error": "Valid email required"})
        db = get_db(); exists = db.execute("SELECT email FROM users WHERE email=?", (email,)).fetchone(); db.close()
        # Always return ok to avoid leaking which emails exist
        if exists:
            token = secrets.token_urlsafe(32); exp = time.time()+3600
            db = get_db(); db.execute("DELETE FROM password_resets WHERE email=?", (email,)); db.execute("INSERT INTO password_resets (email,token,expires_at,created_at) VALUES (?,?,?,?)", (email, token_digest(token), exp, now_iso())); db.commit(); db.close()
            link = f"{FRONTEND_URL.rstrip('/')}/reset-password.html#token={urllib.parse.quote(token)}"
            mail_result = send_email(
                email,
                "Reset your Cape Oreo password",
                f"Hello,\n\nWe received a request to reset the password for your Cape Oreo account.\n\nUse this secure link to choose a new password (expires in 1 hour):\n{link}\n\nIf you did not request this, you can safely ignore this message."
            )
            # Never log reset links, tokens, recipient addresses, or OAuth credentials.
            if not mail_result.get("email_sent"):
                print("[email] password_reset_send_failed provider=%s reason=%s" % (
                    mail_result.get("provider", "unknown"),
                    str(mail_result.get("reason", "unspecified"))[:400]
                ), flush=True)
                db = get_db()
                db.execute("DELETE FROM password_resets WHERE token IN (?,?)", (token_digest(token), token))
                db.commit()
                db.close()
            else:
                print("[email] password_reset_accepted provider=%s message_id_present=%s" % (
                    mail_result.get("provider", "unknown"),
                    bool(mail_result.get("provider_message_id"))
                ), flush=True)
        return self._json(200, {"ok": True, "message": "If an account exists, a reset link was sent."})

    def _reset(self, body):
        if rate_limited(self._ip(), "reset_password", 10, 3600):
            return self._json(429, {"error": "Too many password reset attempts. Request a fresh link later."})
        token = str(body.get("token","")); pw = str(body.get("password",""))
        if not token: return self._json(400, {"error": "Password reset token required"})
        if not password_meets_minimum(pw): return self._json(400, {"error": f"Password must be at least {PASSWORD_MIN_LENGTH} characters (maximum {PASSWORD_MAX_LENGTH})"})
        # Consume the reset token atomically to prevent concurrent replay.
        db = get_db()
        row = db.execute("DELETE FROM password_resets WHERE token IN (?,?) AND expires_at>=? RETURNING email", (token_digest(token), token, time.time())).fetchone()
        if not row:
            db.close()
            return self._json(400, {"error": "Invalid or expired token"})
        db.execute("UPDATE users SET password_hash=?, session_version=COALESCE(session_version,0)+1, updated_at=? WHERE email=?", (hash_password(pw), now_iso(), row["email"]))
        db.execute("DELETE FROM password_resets WHERE email=?", (row["email"],))
        db.commit()
        db.close()
        self._clear_failed_logins(row["email"])
        return self._json(200, {"ok": True})

    def _deposit(self, body):
        if not ENABLE_DEPOSITS:
            return self._json(503, {"error": "Deposits are disabled. The service has not enabled a compliant receiving and settlement integration."})
        email = self._auth_email()
        if not email: return self._json(401, {"error": "Login required"})
        if not _email_is_verified(email): return self._json(403, {"error": "Verify your email before submitting a deposit."})
        try: amount = float(body.get("amount", 0) or 0)
        except Exception: amount = 0
        currency = str(body.get("currency", "USDT") or "USDT").upper().strip()
        network = str(body.get("network", "TRC20") or "TRC20").upper().strip()
        tx = str(body.get("tx_hash", "") or body.get("txHash", "") or "").strip()
        if amount <= 0: return self._json(400, {"error": "Amount must be greater than 0"})
        if not tx: return self._json(400, {"error": "Transaction hash required. Submit the transfer first, then paste the hash."})
        if len(tx) < 20: return self._json(400, {"error": "Transaction hash looks too short. Paste the complete hash from the wallet or explorer."})
        expected = _configured_deposit_wallet(currency, network)
        if not expected:
            return self._json(409, {"error": "No enabled receiving wallet is configured for this asset and network. Contact support before sending funds."})
        db = get_db()
        try:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT id FROM deposits WHERE LOWER(tx_hash)=LOWER(?)", (tx,)).fetchone()
            if existing:
                db.rollback(); db.close()
                return self._json(409, {"error": "This transaction hash was already submitted"})
            did = "dep-" + secrets.token_hex(8)
            db.execute("INSERT INTO deposits (id,email,amount,currency,network,tx_hash,expected_wallet,status,created_at,credited_at,verified_by_owner) VALUES (?,?,?,?,?,?,?,?,?,?,0)", (did, email, amount, currency, network, tx, expected, "Pending", now_iso(), None))
            db.commit()
        except Exception:
            db.rollback(); db.close()
            return self._json(409, {"error": "Deposit could not be reserved. Check the transaction hash and try again."})
        db.close()
        ref = str(body.get("reference", "") or did)
        detail = f"Deposit - {currency} ({network}) - TX: {tx}"
        _dep_val = {"email": email, "amount": amount, "amountNum": amount, "currency": currency, "network": network, "txHash": tx, "tx_hash": tx, "expected_wallet": expected, "status": "Pending", "type": "Deposit", "reference": ref, "date": now_iso()[:10], "detail": detail}
        _upsert_collection_by_ref("cape-oreo-deposits", [tx, ref, did], _dep_val)
        _upsert_collection_by_ref("cape-oreo-transactions", [tx, ref], {"email": email, "date": now_iso()[:10], "type": "Deposit", "detail": detail, "amount": f"+${amount:,.2f}", "amountNum": amount, "method": "Crypto Wallet", "currency": currency, "status": "Pending", "reference": ref, "txHash": tx})
        send_email(email, "Deposit received - awaiting owner review", f"We received your deposit submission of {amount} {currency} on {network}. It will remain pending until the receiving address, asset, amount and transaction are reviewed.")
        return self._json(202, {"ok": True, "status": "Pending", "message": "Deposit submitted. It will not be credited until an owner verifies the transaction details.", "expected_wallet": expected, "deposit_id": did})

    def _withdraw_request(self, body):
        if not ENABLE_WITHDRAWALS:
            return self._json(503, {"error": "Withdrawals are disabled. A supported payout and settlement integration is not configured."})
        email = self._auth_email()
        if not email: return self._json(401, {"error": "Login required"})
        if not _email_is_verified(email): return self._json(403, {"error": "Verify your email before requesting a withdrawal."})
        try: amount = float(body.get("amount", 0) or 0)
        except Exception: amount = 0
        wallet = str(body.get("wallet_address","") or body.get("walletAddress","") or "").strip(); currency = str(body.get("currency","USDT") or "USDT").upper().strip(); network = str(body.get("network", "") or "").upper().strip()
        if amount <= 0 or not wallet: return self._json(400, {"error": "Amount and wallet address required"})
        db = get_db(); wid = "wd-" + secrets.token_hex(8)
        try:
            # Serialize balance checks with a PostgreSQL row lock on the account.
            db.execute("BEGIN IMMEDIATE")
            db.execute("SELECT id FROM users WHERE email=? FOR UPDATE", (email,)).fetchone()
            bal = compute_balances(email, db=db)
            if amount > bal["available"]:
                db.rollback(); db.close()
                return self._json(400, {"error": f"Insufficient available balance. Available: {bal['available']:.2f}"})
            db.execute("INSERT INTO withdrawals (id,email,amount,currency,wallet_address,network,status,created_at,verified_by_owner) VALUES (?,?,?,?,?,?,?,?,0)", (wid, email, amount, currency, wallet, network, "Pending", now_iso()))
            db.commit()
        except Exception:
            db.rollback(); db.close()
            return self._json(409, {"error": "Withdrawal could not be reserved. Refresh your balance and try again."})
        db.close()
        _wd_ref = str(body.get("reference","") or wid)
        _upsert_collection_by_ref("cape-oreo-withdrawals", [_wd_ref, wid], {"email": email, "amount": amount, "amountNum": amount, "currency": currency, "network": str(body.get("network","")), "status": "Pending", "type": "Withdrawal", "reference": _wd_ref, "toAddress": wallet, "address": wallet, "date": now_iso()[:10], "detail": f"Withdrawal - {currency} - To: {wallet}"})
        _upsert_collection_by_ref("cape-oreo-transactions", [_wd_ref, wid], {"email": email, "date": now_iso()[:10], "type": "Withdrawal", "detail": f"Withdrawal - {currency} - To: {wallet}", "amount": f"-${amount:,.2f}", "amountNum": amount, "method": "Crypto Wallet", "currency": currency, "status": "Pending", "reference": _wd_ref})
        send_email(email, "Withdrawal requested", f"Your withdrawal of {amount} {currency} to {wallet} is pending owner approval.")
        return self._json(201, {"ok": True, "withdrawal_id": wid, "status": "Pending"})

    def _withdraw_approve(self, body):
        ok, err = self._require_owner(body)
        if not ok: return self._json(401, err)
        wid = str(body.get("withdrawal_id", "") or body.get("id", ""))
        action = str(body.get("action", "approve"))
        payout_hash = str(body.get("payout_hash", "") or body.get("tx_hash", "") or "").strip()
        db = get_db(); row = db.execute("SELECT * FROM withdrawals WHERE id=?", (wid,)).fetchone()
        if not row: db.close(); return self._json(404, {"error": "Withdrawal not found"})
        if row["status"] != "Pending": db.close(); return self._json(400, {"error": f"Withdrawal already {row['status']}"})
        if action == "reject":
            db.execute("UPDATE withdrawals SET status='Rejected', reason=?, decided_at=? WHERE id=?", (str(body.get("reason", "")), now_iso(), wid)); db.commit(); db.close()
            _set_collection_status("cape-oreo-withdrawals", [wid, str(row["id"])], {"status": "Rejected"})
            _set_collection_status("cape-oreo-transactions", [wid, str(row["id"])], {"status": "Rejected"})
            self._audit("owner", "withdrawal_reject", row["email"], f"Withdrawal {wid} rejected/cancelled by owner", self._ip())
            return self._json(200, {"ok": True, "status": "Rejected"})
        if not ENABLE_WITHDRAWALS:
            db.close()
            return self._json(503, {"error": "Withdrawal payout approval is disabled until a supported payout and settlement workflow is enabled. Pending requests may be rejected/cancelled."})
        if not payout_hash or len(payout_hash) < 20:
            db.close(); return self._json(400, {"error": "Paste the transaction hash after payout, then manually check the explorer. This server does not independently verify blockchain settlement."})
        if body.get("verified_by_owner") is not True:
            db.close(); return self._json(400, {"error": "Owner verification is required before marking a withdrawal Paid."})
        try: verified_amount = float(body.get("verified_amount", 0) or 0)
        except Exception: verified_amount = 0
        verified_wallet = str(body.get("verified_wallet", "") or "").strip()
        verified_currency = str(body.get("verified_currency", "") or "").upper().strip()
        verified_network = str(body.get("verified_network", "") or "").upper().strip()
        verification_note = str(body.get("verification_note", "") or "").strip()
        if abs(verified_amount - float(row["amount"])) > 0.000001:
            db.close(); return self._json(400, {"error": "Verified payout amount must exactly match the withdrawal request."})
        if verified_wallet != str(row["wallet_address"] or ""):
            db.close(); return self._json(400, {"error": "Verified payout destination must match the withdrawal address."})
        if verified_currency != str(row["currency"] or "").upper() or verified_network != str(row["network"] or "").upper():
            db.close(); return self._json(400, {"error": "Verified payout asset and network must match the withdrawal request."})
        if len(verification_note) < 12:
            db.close(); return self._json(400, {"error": "Add a verification note describing the explorer checks you completed."})
        try:
            # Atomic state change and ledger debit: never mark Paid without recording the debit.
            db.execute("BEGIN IMMEDIATE")
            _current = db.execute("SELECT * FROM withdrawals WHERE id=? FOR UPDATE", (wid,)).fetchone()
            if not _current or _current["status"] != "Pending":
                db.rollback(); db.close(); return self._json(409, {"error": "Withdrawal is no longer pending. Reload and review again."})
            db.execute("UPDATE withdrawals SET status='Paid', payout_hash=?, decided_at=?, verification_note=?, verified_by_owner=1 WHERE id=? AND status='Pending'", (payout_hash, now_iso(), verification_note, wid))
            add_ledger(row["email"], "withdrawal", -abs(float(row["amount"])), f"Withdrawal {row['currency']} to {row['wallet_address']} - owner manually verified", tx_hash=payout_hash, created_by="owner_verified_withdrawal", db=db)
            db.commit()
        except Exception:
            db.rollback(); db.close(); return self._json(500, {"error": "Payout state and ledger could not be committed together."})
        db.close()
        _set_collection_status("cape-oreo-withdrawals", [wid, str(row["id"]), payout_hash], {"status": "Paid", "payout_hash": payout_hash, "verified_by_owner": True})
        _set_collection_status("cape-oreo-transactions", [wid, str(row["id"])], {"status": "Completed"})
        self._put_collection("cape-oreo-payouts", {"amount": float(row["amount"]), "currency": row["currency"], "network": row["network"], "tx_hash": payout_hash, "email": row["email"], "created_at": now_iso(), "verified_by_owner": True, "verification_note": verification_note})
        send_email(row["email"], "Withdrawal paid", f"Your withdrawal of {row['amount']} {row['currency']} was marked Paid after owner review. Tx: {payout_hash}")
        self._audit("owner", "withdraw_approve", row["email"], f"Owner verified withdrawal {wid}: amount, asset, network, destination and hash reviewed. Note: {verification_note[:500]}", self._ip())
        return self._json(200, {"ok": True, "status": "Paid", "payout_hash": payout_hash})

    def _market(self, path, query):
        # /api/market/coingecko/coins/markets?vs_currency=usd&ids=...  etc.
        # Map to upstream, cache 60s
        rest = path[len("/api/market/"):]
        qs = urllib.parse.urlencode({k: v[0] for k, v in query.items()})
        upstream = ""
        if rest.startswith("coingecko/"):
            upstream = "https://api.coingecko.com/api/v3/" + rest[len("coingecko/"):] + (("?" + qs) if qs else "")
        elif rest.startswith("fng"):
            upstream = "https://api.alternative.me/fng/" + (("?" + qs) if qs else "")
        elif rest.startswith("frankfurter"):
            upstream = "https://api.frankfurter.app/" + rest[len("frankfurter/"):] + (("?" + qs) if qs else "")
        elif rest.startswith("yahoo"):
            # Frontend sends /api/market/yahoo + "/v8/finance/chart/BTC?interval=..."
            # path after yahoo is the Yahoo path
            ypath = rest[len("yahoo"):]
            if not ypath.startswith("/"): ypath = "/" + ypath
            upstream = "https://query1.finance.yahoo.com" + ypath + (("?" + qs) if qs else "")
        elif rest.startswith("binance/"):
            # Binance's dedicated public market-data host is designed for read-only ticker requests.
            # It avoids routing public quote reads through the general trading API host.
            bpath = rest[len("binance"):]
            if not bpath.startswith("/"): bpath = "/" + bpath
            upstream = "https://data-api.binance.vision/api/v3" + bpath + (("?" + qs) if qs else "")
        elif rest.startswith("proxy"):
            # ?url=<encoded upstream> - allowlisted hosts only
            raw = query.get("url", [""])[0]
            host = urllib.parse.urlparse(raw).hostname or ""
            if host not in ("api.coingecko.com", "api.alternative.me", "api.frankfurter.app", "query1.finance.yahoo.com", "api.binance.com", "data-api.binance.vision"):
                return self._json(400, {"error": "Proxy host not allowed"})
            upstream = raw
        elif rest.upper() in ("BTC", "BITCOIN", "ETH", "ETHEREUM", "USDT", "BNB", "SOL", "XRP", "DOGE", "ADA"):
            _sym_map = {"BTC":"bitcoin","BITCOIN":"bitcoin","ETH":"ethereum","ETHEREUM":"ethereum","USDT":"tether","BNB":"binancecoin","SOL":"solana","XRP":"ripple","DOGE":"dogecoin","ADA":"cardano"}
            _cid = _sym_map[rest.upper()]
            upstream = "https://api.coingecko.com/api/v3/simple/price?ids=" + _cid + "&vs_currencies=usd&include_24hr_change=true"
        else:
            return self._json(404, {"error": "Unknown market endpoint"})
        # CoinGecko's Demo API key is optional, but when supplied it avoids anonymous-tier
        # throttling and is sent only to CoinGecko. Do not place this key in the browser.
        _market_headers = {"User-Agent": "1InvestorMarketData/1.0", "Accept": "application/json"}
        if rest.startswith("yahoo"):
            # Yahoo's chart endpoint rejects generic service-identifying user agents on
            # some edge locations. Use a standard browser request profile; no cookies,
            # credentials, or user data are sent.
            _market_headers = {
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                "Accept": "application/json, text/plain, */*",
                "Referer": "https://finance.yahoo.com/",
            }
        if rest.startswith("coingecko/"):
            _cg_key = (os.environ.get("COINGECKO_DEMO_API_KEY") or os.environ.get("COINGECKO_API_KEY") or "").strip()
            if _cg_key:
                _market_headers["x-cg-demo-api-key"] = _cg_key
        try:
            data = market_cached(upstream, 60, lambda: fetch_json(upstream, timeout=15, headers=_market_headers))
            # Persist last good data for restart + stale fallback
            try:
                db2 = get_db(); db2.execute("INSERT INTO market_cache (key,data,expires_at,updated_at) VALUES (?,?,?,?) ON CONFLICT (key) DO UPDATE SET data=EXCLUDED.data, expires_at=EXCLUDED.expires_at, updated_at=EXCLUDED.updated_at", (upstream, json.dumps(data), time.time()+60, now_iso())); db2.commit(); db2.close()
            except: pass
            return self._json(200, data if isinstance(data, (dict, list)) else {"data": data})
        except Exception as e:
            # Fix: stale fallback - return last cached (memory or DB) instead of only 502
            if upstream in MARKET_CACHE:
                return self._json(200, {"stale": True, "data": MARKET_CACHE[upstream][1], "note": "Stale cache - upstream failed"})
            try:
                db2 = get_db(); _r = db2.execute("SELECT data FROM market_cache WHERE key=?", (upstream,)).fetchone(); db2.close()
                if _r:
                    return self._json(200, {"stale": True, "data": json.loads(_r["data"]), "note": "Stale cache from DB - upstream failed"})
            except: pass
            _upstream_status = getattr(e, "code", None)
            _upstream_detail = ""
            if isinstance(e, urllib.error.HTTPError):
                try:
                    _raw_error = e.read(800).decode("utf-8", "replace")
                    try:
                        _error_json = json.loads(_raw_error)
                        _upstream_detail = str(_error_json.get("status", {}).get("error_message") or _error_json.get("error") or _error_json.get("message") or "")
                    except Exception:
                        _upstream_detail = _raw_error[:300]
                except Exception:
                    pass
            return self._json(502, {"error": f"Market upstream failed: {type(e).__name__}: {e}", "upstream_status": _upstream_status, "upstream_detail": _upstream_detail[:300], "fallback": "Showing last known prices in frontend"})

if __name__ == "__main__":
    print(f"Cape Oreo backend startup: validating PostgreSQL schema on port {PORT}", flush=True)
    init_db()
    print("Cape Oreo backend startup: PostgreSQL schema ready", flush=True)
    # v12.1: NO runtime override of compute_balances. The function above already includes
    # withdrawal ledger entries (negative amounts) in deposits/total. The old override here
    # subtracted them a second time, so 1000 deposit - 600 withdrawal showed as -200 total.
    # Single source of truth: compute_balances() only.
    print(f"Cape Oreo backend listening on {PORT} - PostgreSQL - owner_configured={bool(owner_hash())}")
    # Production load: many users/devices connect at once (dashboard sync
    # every 60s, owner portal, registrations). The stdlib default listen
    # backlog is 5, which drops simultaneous connections with "connection
    # reset". 128 is the standard production backlog. Daemon threads let
    # the process shut down cleanly on Render redeploys.
    ThreadingHTTPServer.request_queue_size = 128
    ThreadingHTTPServer.daemon_threads = True
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
