#!/usr/bin/env python3
"""
Cape Oreo Investing - backend (Render) - PERFECT BUILD v2.

Single-file Flask backend. Serves:
  * Auth: register / login / logout / me / verify-email / forgot / reset
  * CAPTCHA (simple math question) for registration
  * Settings / wallets / plans / payouts / config / faq / home stats / editor
  * Records API: /api/collection/<name>  (list/create/get/replace/delete)
    - this is what the frontend's S("records.*") helper talks to
  * Registration status, owner verify, account delete
  * Deposit / withdraw requests, profile, KYC, contact, referral, tickets
  * Market proxies: /api/market/coingecko/*, /api/market/yahoo/*,
    /api/market/frankfurter/*, /api/market/fng/*, /api/market/binance/*
    - the frontend NEVER fakes market data: it shows "—" when a proxy
      returns nothing, and only shows numbers the proxy returned.

Deploy on Render:
  Build command : pip install -r requirements.txt
  Start command : gunicorn app:app --bind 0.0.0.0:$PORT
Env vars (Render Dashboard > Environment):
  OWNER_PASSCODE   - editor passcode (frontend hashes it with SHA-256)
  RESEND_API_KEY   - Resend key for email (preferred)
  SMTP_HOST / SMTP_PORT / SMTP_USER / SMTP_PASS / SMTP_FROM - SMTP fallback
  FRONTEND_URL     - public frontend URL (for email links)
  SUPPORT_EMAIL    - where contact / deposit / withdraw notices go
"""
import hashlib
import json
import os
import re
import secrets
import threading
import time
from datetime import datetime, timezone

import requests
from flask import Flask, jsonify, request

# ---------------------------------------------------------------- config
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.environ.get("DATA_FILE", os.path.join(BASE_DIR, "data.json"))
# Set DATA_FILE=/data/data.json + Render Disk at /data for persistence across deploys.
# On Render free tier without a Disk, data.json is ephemeral and is lost on restart/redeploy.

OWNER_PASSCODE = os.environ.get("OWNER_PASSCODE", "").strip()
# If unset, owner operations are disabled rather than protected by a public default.
_OWNER_DISABLED_SECRET = secrets.token_hex(32)
FRONTEND_URL = os.environ.get(
    "FRONTEND_URL", "https://1investor.capeoreoinvestments.workers.dev"
)
SUPPORT_EMAIL = os.environ.get("SUPPORT_EMAIL", "capeoreoinvestments@gmail.com")
RESEND_API_KEY = os.environ.get("RESEND_API_KEY", "")
RESEND_FROM = os.environ.get("RESEND_FROM", "Cape Oreo <noreply@capeoreoinvestments.com>")
SMTP_HOST = os.environ.get("SMTP_HOST", "")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587") or 587)
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASS = os.environ.get("SMTP_PASS", "")
SMTP_FROM = os.environ.get("SMTP_FROM", "")

STARTED_AT = time.time()
EMAIL_RE = re.compile(r"^\S+@\S+\.\S+$")
REF_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

app = Flask(__name__)
app.url_map.strict_slashes = False


def route(path, **opts):
    """@app.route with strict_slashes=False baked in (no 405 on trailing /)."""
    opts.setdefault("strict_slashes", False)
    return app.route(path, **opts)


# ---------------------------------------------------------------- storage
_store_lock = threading.RLock()
_store = {
    "collections": {},
    "tokens": {},
    "captchas": {},
    "verify_tokens": {},
    "settings": {},
    "wallets": [],
    "audit": [],
    "editor_versions": [],
    "bank": {"enabled": False, "bankName": "", "accountName": "", "accountNumber": "", "routingNumber": "", "swift": "", "note": "Bank deposit is work in progress - keep crypto as primary."},
    "analytics": [],
}


def _load_store():
    global _store
    try:
        if os.path.exists(DATA_FILE):
            with open(DATA_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k in _store:
                    if k in data and isinstance(data[k], type(_store[k])):
                        _store[k] = data[k]
    except Exception:
        pass


def _save_store():
    try:
        tmp = DATA_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(_store, f, ensure_ascii=False)
        os.replace(tmp, DATA_FILE)
    except Exception:
        pass


_load_store()


# ---------------------------------------------------------------- helpers
def now_iso():
    return datetime.now(timezone.utc).isoformat()


def sha256_hex(s):
    return hashlib.sha256(str(s or "").encode("utf-8")).hexdigest()


def hash_password(pw):
    """PBKDF2-HMAC-SHA256, 200k iterations. Format: pbkdf2$200000$salt$hash"""
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", str(pw or "").encode("utf-8"), bytes.fromhex(salt), 200000)
    return "pbkdf2$200000$%s$%s" % (salt, dk.hex())


def verify_password(stored, pw):
    stored = str(stored or "")
    if stored.startswith("pbkdf2$"):
        try:
            _, it, salt, h = stored.split("$")
            dk = hashlib.pbkdf2_hmac("sha256", str(pw or "").encode("utf-8"), bytes.fromhex(salt), int(it))
            return secrets.compare_digest(dk.hex(), h)
        except Exception:
            return False
    return secrets.compare_digest(stored, sha256_hex(pw))


def audit_log(action, email="", detail=""):
    try:
        _store.setdefault("audit", []).append(
            {"action": str(action), "email": str(email or ""), "detail": str(detail or "")[:500], "at": now_iso()})
        _store["audit"] = _store["audit"][-500:]
    except Exception:
        pass


def _is_owner_request():
    h = ""
    try:
        h = request.args.get("ownerHash", "") or ""
    except Exception:
        h = ""
    if not h:
        try:
            b = json_body()
            h = b.get("ownerHash", "") if isinstance(b, dict) else ""
        except Exception:
            h = ""
    return bool(h) and secrets.compare_digest(str(h), owner_hash())


def _to_float(v):
    try:
        if v is None or v == "":
            return 0.0
        return float(str(v).replace("$", "").replace(",", "").strip())
    except Exception:
        return 0.0


def _flatten(rec):
    v = dict(rec.get("value") or {})
    created = rec.get("createdAt", "")
    updated = rec.get("updatedAt", "")
    out = {"id": rec.get("id"), "createdAt": created, "updatedAt": updated,
           "created_at": created, "updated_at": updated}
    out.update(v)
    # Preserve the frontend's timestamp aliases even when the record value has no date.
    out.setdefault("date", created)
    return out


def _user_balances(u):
    live = u.get("dashboardLive") or u.get("dashboard") or {}
    demo = u.get("dashboardDemo") or {}
    return {
        "total": _to_float(live.get("total", 0)),
        "available": _to_float(live.get("cash", 0)),
        "cash": _to_float(live.get("cash", 0)),
        "pnl": _to_float(live.get("pnl", 0)),
        "deposits": _to_float(live.get("total", 0)),
        "demo_total": _to_float(demo.get("total", 0)),
    }


def _csv_escape(v):
    s = str(v if v is not None else "")
    if any(c in s for c in [",", '"', "\n", "\r"]):
        return '"' + s.replace('"', '""') + '"'
    return s



def json_body():
    try:
        b = request.get_json(silent=True)
    except Exception:
        b = None
    if isinstance(b, dict):
        return b
    # also accept form-encoded bodies
    if request.form:
        return {k: v for k, v in request.form.items()}
    return {}


def ok(payload=None, status=200):
    out = {"ok": True}
    if isinstance(payload, dict):
        out.update(payload)
    return jsonify(out), status


def err(message, status=400):
    return jsonify({"ok": False, "error": message, "message": message}), status


def owner_hash():
    return sha256_hex(OWNER_PASSCODE if OWNER_PASSCODE else _OWNER_DISABLED_SECRET)


def is_owner(body=None):
    """Owner check: body.ownerHash == SHA-256(OWNER_PASSCODE)."""
    b = body or {}
    h = b.get("ownerHash") or request.args.get("ownerHash") or ""
    return bool(h) and secrets.compare_digest(str(h), owner_hash())


def bearer_token():
    h = request.headers.get("Authorization", "")
    if h.lower().startswith("bearer "):
        return h[7:].strip()
    return ""


def user_for_token(token):
    if not token:
        return None
    rec = _store["tokens"].get(token)
    if not rec:
        return None
    _record, user = find_user_by_email(rec.get("email", ""))
    return user


def new_referral_code():
    existing = set()
    for r in get_collection("cape-oreo-terminal-accounts"):
        v = r.get("value") or {}
        if v.get("referralCode"):
            existing.add(str(v["referralCode"]).upper())
    for _ in range(100):
        code = "CAPE-" + "".join(secrets.choice(REF_ALPHABET) for _ in range(6))
        if code not in existing:
            return code
    return "CAPE-" + secrets.token_hex(3).upper()


def zero_dashboard():
    return {
        "total": 0, "cash": 0, "pnl": 0, "pnlPct": 0,
        "riskLabel": "Moderate", "riskPct": 0,
        "allocation": {"gold": 0, "btc": 0, "eth": 0, "cash": 0},
        "holdings": [
            {"asset": "Gold • XAU", "price": "$0", "holdings": "0 oz", "value": "$0", "change": "0.0%"},
            {"asset": "Bitcoin", "price": "$0", "holdings": "0 BTC", "value": "$0", "change": "0.0%"},
            {"asset": "Ethereum", "price": "$0", "holdings": "0 ETH", "value": "$0", "change": "0.0%"},
            {"asset": "Cash • USD", "price": "$0", "holdings": "$0", "value": "$0", "change": "0.0%"},
        ],
        "activity": [], "transactions": [], "note": "",
    }


def public_user(v):
    """User dict safe to send to the frontend (no password hash)."""
    v = v or {}
    return {
        "name": v.get("name", ""),
        "email": str(v.get("email", "")).lower(),
        "plan": v.get("plan", "Growth"),
        "status": v.get("status", "Success"),
        "email_verified": bool(v.get("emailVerified")),
        "emailVerified": bool(v.get("emailVerified")),
        "referral_code": str(v.get("referralCode", "")).upper(),
        "referralCode": str(v.get("referralCode", "")).upper(),
        "createdAt": v.get("createdAt", ""),
        "wallets": v.get("wallets", []),
    }


def mint_token(email):
    token = secrets.token_hex(24)
    with _store_lock:
        _store["tokens"][token] = {"email": str(email).lower(), "createdAt": now_iso()}
        _save_store()
    return token


# ---------------------------------------------------------------- collections
def get_collection(name):
    with _store_lock:
        col = _store["collections"].setdefault(name, [])
        return [dict(r) for r in col]


def _collection_ref(name):
    return _store["collections"].setdefault(name, [])


def find_record(name, rid):
    for r in _store["collections"].get(name, []):
        if str(r.get("id")) == str(rid):
            return r
    return None


def find_user_by_email(email):
    """Return (record, value) for a user in cape-oreo-terminal-accounts."""
    email = str(email or "").lower()
    if not email:
        return None, None
    for r in _store["collections"].get("cape-oreo-terminal-accounts", []):
        v = r.get("value") or {}
        if str(v.get("email", "")).lower() == email:
            return r, v
    return None, None


# ---------------------------------------------------------------- email
def send_email(to, subject, text, html=None):
    """Resend first, SMTP fallback. Never raises; returns True/False."""
    to = str(to or "").strip()
    if not to:
        return False
    # --- Resend ---
    if RESEND_API_KEY:
        try:
            r = requests.post(
                "https://api.resend.com/emails",
                headers={"Authorization": "Bearer " + RESEND_API_KEY,
                         "Content-Type": "application/json"},
                json={"from": RESEND_FROM, "to": [to], "subject": subject,
                      "html": html or ("<pre>" + (text or "") + "</pre>"),
                      "text": text or ""},
                timeout=15,
            )
            if r.status_code in (200, 201):
                return True
        except Exception:
            pass
    # --- SMTP ---
    if SMTP_HOST and SMTP_USER and SMTP_PASS:
        try:
            import smtplib
            from email.message import EmailMessage
            msg = EmailMessage()
            msg["From"] = SMTP_FROM or SMTP_USER
            msg["To"] = to
            msg["Subject"] = subject
            msg.set_content(text or "")
            if html:
                msg.add_alternative(html, subtype="html")
            if SMTP_PORT == 465:
                import ssl
                with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, context=ssl.create_default_context()) as s:
                    s.login(SMTP_USER, SMTP_PASS)
                    s.send_message(msg)
            else:
                with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20) as s:
                    s.ehlo()
                    try:
                        s.starttls()
                    except Exception:
                        pass
                    s.login(SMTP_USER, SMTP_PASS)
                    s.send_message(msg)
            return True
        except Exception:
            pass
    return False


def notify_owner(subject, text):
    if SUPPORT_EMAIL:
        send_email(SUPPORT_EMAIL, subject, text)


# ---------------------------------------------------------------- CORS
@app.after_request
def _cors(resp):
    allowed = {x.strip().rstrip("/") for x in (os.environ.get("CORS_ORIGINS", FRONTEND_URL) or "").split(",") if x.strip()}
    origin = (request.headers.get("Origin") or "").rstrip("/")
    if origin and origin in allowed:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Vary"] = "Origin"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
    resp.headers["Access-Control-Max-Age"] = "86400"
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@route("/<path:_any>", methods=["OPTIONS"])
def _options(_any):
    return ("", 200)


# ---------------------------------------------------------------- root / health
@route("/", methods=["GET"])
def root():
    return ok({"service": "cape-oreo-backend", "version": "1.0",
               "time": now_iso(), "uptime_seconds": int(time.time() - STARTED_AT)})


@route("/api/health", methods=["GET", "POST", "OPTIONS"])
def health():
    return ok({"status": "ok", "time": now_iso(),
               "uptime_seconds": int(time.time() - STARTED_AT)})


@route("/api/status", methods=["GET"])
def status():
    return ok({"status": "ok", "uptime_seconds": int(time.time() - STARTED_AT),
               "collections": {k: len(v) for k, v in _store["collections"].items()}})


@route("/api/uptime", methods=["GET"])
def uptime():
    return ok({"uptime_seconds": int(time.time() - STARTED_AT)})


# ---------------------------------------------------------------- captcha
@route("/api/captcha", methods=["GET", "OPTIONS"])
def captcha():
    a, b = secrets.randbelow(9) + 1, secrets.randbelow(9) + 1
    op = secrets.choice(["+", "-", "*"])
    if op == "+":
        ans, q = a + b, "%d + %d" % (a, b)
    elif op == "-":
        ans, q = a - b, "%d - %d" % (a, b)
    else:
        ans, q = a * b, "%d x %d" % (a, b)
    cid = secrets.token_hex(8)
    with _store_lock:
        _store["captchas"][cid] = {"answer": str(ans), "expires": time.time() + 600}
        # prune expired
        _store["captchas"] = {k: v for k, v in _store["captchas"].items()
                              if v.get("expires", 0) > time.time()}
        _save_store()
    return ok({"captcha_id": cid, "question": q + " = ?"})


def captcha_ok(cid, answer):
    """Verify a captcha. Missing captcha_id is accepted (frontend may not
    have loaded one); a present-but-wrong answer is rejected."""
    if not cid:
        return True
    rec = _store["captchas"].get(str(cid))
    if not rec:
        return False
    if time.time() > rec.get("expires", 0):
        return False
    return str(answer or "").strip() == str(rec.get("answer"))


# ---------------------------------------------------------------- auth
@route("/api/register", methods=["GET", "POST", "OPTIONS"])
def register():
    if request.method == "GET":
        # GET is allowed (no 405): it just explains the endpoint.
        return ok({"message": "Use POST to register.", "method": "POST"})
    b = json_body()
    name = str(b.get("name", "") or "").strip()
    email = str(b.get("email", "") or "").strip().lower()
    password = str(b.get("password", "") or "")
    plan = str(b.get("plan", "") or "Growth")
    referral_in = str(b.get("referralCode", "") or b.get("referral_code", "") or "").strip().upper()

    if not name:
        return err("missing field: name", 400)
    if not email or not EMAIL_RE.match(email):
        return err("missing field: email", 400)
    if not password or len(password) < 8:
        return err("missing field: password (at least 8 characters)", 400)
    if not captcha_ok(b.get("captcha_id", "") or b.get("captchaId", ""),
                       b.get("captcha_answer", "") or b.get("captchaAnswer", "") or b.get("captcha", "")):
        return err("Human check failed — please solve the captcha and try again.", 400)

    with _store_lock:
        _rec, existing = find_user_by_email(email)
        if existing:
            return err("An account with this email already exists.", 409)

        referred_by_code, referred_by_email = "", ""
        if referral_in and referral_in != "NONE":
            for r in _store["collections"].get("cape-oreo-terminal-accounts", []):
                v = r.get("value") or {}
                if str(v.get("referralCode", "")).upper() == referral_in:
                    referred_by_code = referral_in
                    referred_by_email = str(v.get("email", "")).lower()
                    break

        dash = zero_dashboard()
        user = {
            "name": name, "email": email,
            "passwordHash": hash_password(password),
            "emailVerified": False, "plan": plan, "status": "Success",
            "createdAt": now_iso(),
            "dashboard": dash, "dashboardDemo": dict(dash),
            "dashboardLive": zero_dashboard(),
            "defaultMode": "Live", "allowLive": True,
            "liveTradingEnabled": True, "lastMode": "Live",
            "accountType": "Live",
            "referralCode": new_referral_code(),
            "referredByCode": referred_by_code,
            "referredByEmail": referred_by_email,
            "wallets": [],
        }
        rec_id = "user-" + secrets.token_hex(8)
        _collection_ref("cape-oreo-terminal-accounts").append(
            {"id": rec_id, "value": user, "idempotency_key": None,
             "createdAt": now_iso(), "updatedAt": now_iso()})
        token = mint_token(email)
        _save_store()

    # verification email (best effort - never blocks registration)
    vtok = secrets.token_hex(20)
    with _store_lock:
        _store["verify_tokens"][vtok] = {"email": email, "kind": "verify",
                                         "expires": time.time() + 86400}
        _save_store()
    link = FRONTEND_URL + "?verify=" + vtok
    send_email(email, "Verify your Cape Oreo Investing account",
               "Hi %s,\n\nVerify your Cape Oreo Investing account:\n%s\n\n"
               "If you did not create this account, ignore this email." % (name, link),
               "<p>Hi %s,</p><p>Verify your Cape Oreo Investing account:</p>"
               "<p><a href='%s'>%s</a></p>" % (name, link, link))
    notify_owner("New registration: " + email,
                 "Name: %s\nEmail: %s\nPlan: %s\nReferral: %s" % (name, email, plan, referral_in))
    return ok({"user": public_user(user), "token": token,
               "message": "Registration successful. Please login."}, 200)


@route("/api/login", methods=["GET", "POST", "OPTIONS"])
def login():
    if request.method == "GET":
        return ok({"message": "Use POST to login.", "method": "POST"})
    b = json_body()
    email = str(b.get("email", "") or "").strip().lower()
    password = str(b.get("password", "") or "")
    if not email or not password:
        return err("Email and password are required.", 400)
    _rec, user = find_user_by_email(email)
    if not user:
        return err("No account found for this email.", 401)
    if not verify_password(user.get("passwordHash", ""), password):
        return err("Incorrect password.", 401)
    try:
        if str(user.get("passwordHash", "")).startswith("pbkdf2$") is False:
            with _store_lock:
                user["passwordHash"] = hash_password(password)
                _save_store()
    except Exception:
        pass
    token = mint_token(email)
    return ok({"user": public_user(user), "token": token})


@route("/api/logout", methods=["POST", "OPTIONS"])
def logout():
    t = bearer_token()
    if t:
        with _store_lock:
            _store["tokens"].pop(t, None)
            _save_store()
    return ok({"message": "Logged out."})


@route("/api/me", methods=["GET", "OPTIONS"])
def me():
    user = user_for_token(bearer_token())
    if not user:
        return err("Not signed in.", 401)
    return ok({"user": public_user(user)})


@route("/api/verify-email", methods=["GET", "POST", "OPTIONS"])
def verify_email():
    b = json_body()
    token = str(b.get("token", "") or request.args.get("token", "") or "").strip()
    if not token:
        return err("Missing verification token.", 400)
    rec = _store["verify_tokens"].get(token)
    if not rec or rec.get("kind") != "verify" or time.time() > rec.get("expires", 0):
        return err("Verification link is invalid or expired.", 400)
    email = rec["email"]
    with _store_lock:
        _r, user = find_user_by_email(email)
        if user:
            user["emailVerified"] = True
        _store["verify_tokens"].pop(token, None)
        _save_store()
    return ok({"message": "Email verified.", "user": public_user(user) if user else None})


@route("/api/auth/resend-verification", methods=["POST", "OPTIONS"])
@route("/api/resend-verification", methods=["POST", "OPTIONS"])
def resend_verification():
    b = json_body()
    email = str(b.get("email", "") or "").strip().lower()
    _r, user = find_user_by_email(email)
    if user:
        vtok = secrets.token_hex(20)
        with _store_lock:
            _store["verify_tokens"][vtok] = {"email": email, "kind": "verify",
                                             "expires": time.time() + 86400}
            _save_store()
        link = FRONTEND_URL + "?verify=" + vtok
        send_email(email, "Verify your Cape Oreo Investing account",
                   "Verify your account:\n%s" % link,
                   "<p>Verify your account:</p><p><a href='%s'>%s</a></p>" % (link, link))
    # always ok (do not leak whether the email exists)
    return ok({"message": "If an account exists, a verification email was sent."})


@route("/api/forgot-password", methods=["POST", "OPTIONS"])
def forgot_password():
    b = json_body()
    email = str(b.get("email", "") or "").strip().lower()
    _r, user = find_user_by_email(email)
    if user:
        rtok = secrets.token_hex(20)
        with _store_lock:
            _store["verify_tokens"][rtok] = {"email": email, "kind": "reset",
                                             "expires": time.time() + 3600}
            _save_store()
        link = FRONTEND_URL + "?reset=" + rtok
        send_email(email, "Reset your Cape Oreo Investing password",
                   "Reset your password:\n%s\n\nThis link expires in 1 hour." % link,
                   "<p>Reset your password:</p><p><a href='%s'>%s</a></p>"
                   "<p>This link expires in 1 hour.</p>" % (link, link))
    return ok({"message": "If an account exists, a reset link was sent to your email."})


@route("/api/reset-password", methods=["POST", "OPTIONS"])
def reset_password():
    b = json_body()
    token = str(b.get("token", "") or "").strip()
    new_pw = str(b.get("password", "") or b.get("new_password", "") or "")
    if not token or not new_pw or len(new_pw) < 8:
        return err("A valid token and a password of at least 8 characters are required.", 400)
    rec = _store["verify_tokens"].get(token)
    if not rec or rec.get("kind") != "reset" or time.time() > rec.get("expires", 0):
        return err("Reset link is invalid or expired.", 400)
    with _store_lock:
        _r, user = find_user_by_email(rec["email"])
        if not user:
            return err("Account not found.", 404)
        user["passwordHash"] = hash_password(new_pw)
        _store["verify_tokens"].pop(token, None)
        _save_store()
    return ok({"message": "Password updated. Please login."})


# ---------------------------------------------------------------- settings / wallets / plans / payouts
DEFAULT_PLANS = [
    {"name": "Growth", "min_deposit": 500, "target_return": "Up to 300% annually",
     "duration": "12 months", "description": "Balanced growth plan."},
    {"name": "Premium", "min_deposit": 5000, "target_return": "Up to 600% annually",
     "duration": "12 months", "description": "Higher allocation, priority support."},
    {"name": "Elite", "min_deposit": 25000, "target_return": "Up to 1000% annually",
     "duration": "12 months", "description": "Top tier, dedicated manager."},
]


@route("/api/settings", methods=["GET", "POST", "OPTIONS"])
def settings():
    if request.method == "GET":
        return ok({"settings": _store["settings"], **_store["settings"]})
    b = json_body()
    if not is_owner(b):
        return err("Incorrect passcode.", 401)
    with _store_lock:
        incoming = b.get("settings") if isinstance(b.get("settings"), dict) else b
        for k in ("ownerHash",):
            incoming.pop(k, None)
        _store["settings"].update(incoming)
        _save_store()
    return ok({"settings": _store["settings"]})


@route("/api/wallets", methods=["GET", "POST", "OPTIONS"])
def wallets():
    if request.method == "GET":
        return ok({"wallets": _store["wallets"]})
    b = json_body()
    if not is_owner(b):
        return err("Incorrect passcode.", 401)
    ws = b.get("wallets")
    if ws is None:
        ws = b.get("depositWallets")
    if ws is None and isinstance(b, list):
        ws = b
    if isinstance(ws, list):
        with _store_lock:
            _store["wallets"] = ws
            _save_store()
    return ok({"wallets": _store["wallets"]})


@route("/api/wallets/public", methods=["GET", "OPTIONS"])
def wallets_public():
    pub = []
    for w in _store["wallets"]:
        if isinstance(w, dict) and w.get("enabled", True):
            pub.append({"symbol": w.get("symbol", ""), "name": w.get("name", ""),
                        "address": w.get("address", ""), "network": w.get("network", "")})
    return ok({"wallets": pub})


@route("/api/plans", methods=["GET", "OPTIONS"])
def plans():
    p = _store["settings"].get("editorPlans")
    return ok({"plans": p if isinstance(p, list) and p else DEFAULT_PLANS})


@route("/api/payouts", methods=["GET", "OPTIONS"])
def payouts():
    p = _store["settings"].get("editorPayouts")
    if not (isinstance(p, list) and p):
        p = []
    total = 0
    for row in p:
        try:
            total += float(str(row.get("amount", 0)).replace("$", "").replace(",", ""))
        except Exception:
            pass
    return ok({"payouts": p, "total": total, "total_paid": total,
               "count": len(p), "payout_count": len(p),
               "methodology": "Computed from published payout records; not proof of independently verified payments."})


@route("/api/config", methods=["GET", "OPTIONS"])
def config():
    s = _store["settings"]
    return ok({"frontend_url": FRONTEND_URL,
               "market_cache_seconds": int(s.get("marketCacheSeconds", 60) or 60),
               "support_sla": s.get("supportSla", "Within 24 hours"),
               "support_email": SUPPORT_EMAIL})


@route("/api/faq", methods=["GET", "OPTIONS"])
def faq():
    f = _store["settings"].get("faqItems")
    return ok({"faq": f if isinstance(f, list) else []})


@route("/api/home/stats", methods=["GET", "OPTIONS"])
def home_stats():
    s = _store["settings"].get("site") or {}
    stats = s.get("heroStats") or [
        {"value": "24/7", "label": "Support"},
        {"value": "100%", "label": "Transparency"},
        {"value": "$500", "label": "Minimum deposit"},
    ]
    return ok({"stats": stats})


@route("/api/editor/current", methods=["GET", "OPTIONS"])
def editor_current():
    settings_snapshot = dict(_store["settings"])
    return ok({"settings": settings_snapshot, "snapshot": settings_snapshot, **settings_snapshot})


@route("/api/editor/publish", methods=["POST", "OPTIONS"])
def editor_publish():
    b = json_body()
    if not is_owner(b):
        return err("Incorrect passcode.", 401)
    with _store_lock:
        incoming = b.get("settings") if isinstance(b.get("settings"), dict) else b
        if isinstance(b.get("snapshot"), dict):
            incoming = b.get("snapshot")
        incoming = dict(incoming or {})
        incoming.pop("ownerHash", None)
        if isinstance(incoming.get("settings"), dict) and len(incoming) == 1:
            incoming = incoming["settings"]
        _store["settings"].update(incoming)
        ver = len(_store.get("editor_versions", [])) + 1
        _store.setdefault("editor_versions", []).append({
            "version": ver, "note": str(b.get("note", "") or "Published from editor"),
            "created_at": now_iso(), "createdAt": now_iso(),
            "snapshot": dict(_store["settings"]),
        })
        audit_log("editor_publish", "", "v%d" % ver)
        _save_store()
    return ok({"message": "Published.", "version": ver})


@route("/api/editor/rollback", methods=["POST", "OPTIONS"])
def editor_rollback():
    b = json_body()
    if not is_owner(b):
        return err("Incorrect passcode.", 401)
    try:
        ver = int(b.get("version", 0) or 0)
    except Exception:
        ver = 0
    with _store_lock:
        for v in _store.get("editor_versions", []):
            if int(v.get("version", 0)) == ver:
                snap = v.get("snapshot") or {}
                _store["settings"] = dict(snap)
                audit_log("editor_rollback", "", "v%d" % ver)
                _save_store()
                return ok({"message": "Rolled back to v%d." % ver, "version": ver})
    return err("Version not found.", 404)


@route("/api/security/rotate", methods=["POST", "OPTIONS"])
def security_rotate():
    if not is_owner(json_body()):
        return err("Incorrect passcode.", 401)
    return ok({"message": "Rotation noted. Change OWNER_PASSCODE in Render to rotate the passcode."})


@route("/api/legal", methods=["GET", "POST", "OPTIONS"])
def legal():
    s = _store["settings"]
    if request.method == "POST":
        b = json_body()
        if not is_owner(b):
            return err("Incorrect passcode.", 401)
        with _store_lock:
            typ = str(b.get("type", "") or "").strip().lower()
            content = str(b.get("content", "") or "")
            if typ and content:
                key = {"terms": "termsText", "privacy": "privacyText", "risk": "riskText"}.get(typ)
                if key:
                    _store["settings"][key] = content
                lst = _store["settings"].get("legalItems")
                if not isinstance(lst, list):
                    lst = []
                lst = [x for x in lst if str(x.get("type", "")).lower() != typ]
                lst.append({"type": typ, "title": str(b.get("title", "") or typ.title()),
                            "version": str(b.get("version", "") or "1"),
                            "content": content,
                            "effective_date": str(b.get("effective_date", "") or b.get("effectiveDate", "") or "")})
                _store["settings"]["legalItems"] = lst
            else:
                for k in ("termsText", "privacyText", "riskText", "terms", "privacy", "risk"):
                    if k in b:
                        _store["settings"][k] = b[k]
            _save_store()
        return ok({"message": "Legal saved."})
    items = s.get("legalItems")
    if not isinstance(items, list) or not items:
        items = [
            {"type": "terms", "title": "Terms", "version": "1", "content": s.get("termsText", ""), "effective_date": ""},
            {"type": "privacy", "title": "Privacy", "version": "1", "content": s.get("privacyText", ""), "effective_date": ""},
            {"type": "risk", "title": "Risk Disclosure", "version": "1", "content": s.get("riskText", ""), "effective_date": ""},
        ]
    return ok({"terms": s.get("termsText", ""), "privacy": s.get("privacyText", ""),
               "risk": s.get("riskText", ""), "legal": items})


# ---------------------------------------------------------------- collections (records API)
@route("/api/collection/<name>", methods=["GET", "POST", "OPTIONS"])
def collection_list(name):
    name = str(name or "")
    if request.method == "GET":
        recs = get_collection(name)
        if name == "cape-oreo-terminal-accounts":
            cleaned = []
            for r in recs:
                v = dict(r.get("value") or {})
                v.pop("passwordHash", None)
                cleaned.append({"id": r.get("id"), "value": v, "createdAt": r.get("createdAt"), "updatedAt": r.get("updatedAt")})
            return ok({"records": cleaned})
        return ok({"records": recs})
    b = json_body()
    value = b.get("value")
    if value is None:
        value = b
    rid = str(b.get("id", "") or "")
    idem = b.get("idempotency_key") or b.get("idempotencyKey") or ""
    with _store_lock:
        col = _collection_ref(name)
        if idem:
            for r in col:
                if r.get("idempotency_key") == idem:
                    return ok({"data": {"id": r["id"], "value": r.get("value")}})
        if rid:
            existing = find_record(name, rid)
            if existing:
                existing["value"] = value
                existing["updatedAt"] = now_iso()
                _save_store()
                return ok({"data": {"id": existing["id"], "value": existing.get("value")}})
        new_id = rid or (secrets.token_hex(8))
        rec = {"id": new_id, "value": value, "idempotency_key": idem or None,
               "createdAt": now_iso(), "updatedAt": now_iso()}
        col.append(rec)
        _save_store()
        return ok({"data": {"id": rec["id"], "value": rec.get("value")}}, 201)


@route("/api/collection/<name>/<rid>", methods=["GET", "PUT", "DELETE", "OPTIONS"])
def collection_item(name, rid):
    name, rid = str(name or ""), str(rid or "")
    if request.method == "GET":
        rec = find_record(name, rid)
        if not rec:
            return err("Record not found.", 404)
        return ok({"data": {"id": rec["id"], "value": rec.get("value")}})
    if request.method == "DELETE":
        with _store_lock:
            col = _collection_ref(name)
            for i, r in enumerate(col):
                if str(r.get("id")) == rid:
                    col.pop(i)
                    _save_store()
                    return ok({"deleted": True, "id": rid})
        return err("Record not found.", 404)
    # PUT - replace value
    b = json_body()
    value = b.get("value") if b.get("value") is not None else b
    idem = b.get("idempotency_key") or b.get("idempotencyKey") or ""
    with _store_lock:
        col = _collection_ref(name)
        if idem:
            for r in col:
                if r.get("idempotency_key") == idem:
                    return ok({"data": {"id": r["id"], "value": r.get("value")}})
        rec = find_record(name, rid)
        if rec:
            rec["value"] = value
            rec["updatedAt"] = now_iso()
        else:
            rec = {"id": rid, "value": value, "idempotency_key": idem or None,
                   "createdAt": now_iso(), "updatedAt": now_iso()}
            col.append(rec)
        _save_store()
        return ok({"data": {"id": rec["id"], "value": rec.get("value")}})


# ---------------------------------------------------------------- registration status / owner / account
@route("/api/registration/status", methods=["POST", "OPTIONS"])
def registration_status():
    b = json_body()
    if not is_owner(b):
        return err("Incorrect passcode.", 401)
    email = str(b.get("email", "") or "").strip().lower()
    status = str(b.get("status", "") or "")
    if not email or not status:
        return err("Email and status are required.", 400)
    with _store_lock:
        _r, user = find_user_by_email(email)
        if user:
            user["status"] = status
        for r in _store["collections"].get("cape-oreo-registrations", []):
            v = r.get("value") or {}
            if str(v.get("email", "")).lower() == email:
                v["status"] = status
        _save_store()
    return ok({"message": "Status updated."})


@route("/api/owner/verify", methods=["POST", "OPTIONS"])
def owner_verify():
    b = json_body()
    if is_owner(b):
        return ok({"message": "Owner verified."})
    return err("Incorrect passcode.", 401)


@route("/api/account/delete", methods=["POST", "OPTIONS"])
def account_delete():
    b = json_body()
    email = str(b.get("email", "") or "").strip().lower()
    rid = str(b.get("id", "") or b.get("recordId", "") or "")
    # owner path
    if is_owner(b):
        with _store_lock:
            if email:
                col = _collection_ref("cape-oreo-terminal-accounts")
                for i, r in enumerate(col):
                    if str((r.get("value") or {}).get("email", "")).lower() == email:
                        col.pop(i)
                        break
                _store["tokens"] = {t: v for t, v in _store["tokens"].items()
                                    if v.get("email") != email}
            elif rid:
                col = _collection_ref("cape-oreo-terminal-accounts")
                for i, r in enumerate(col):
                    if str(r.get("id")) == rid:
                        col.pop(i)
                        break
            _save_store()
        return ok({"message": "Account deleted."})
    # user deleting their own account
    user = user_for_token(bearer_token())
    if user and (not email or str(user.get("email", "")).lower() == email):
        with _store_lock:
            col = _collection_ref("cape-oreo-terminal-accounts")
            for i, r in enumerate(col):
                if str((r.get("value") or {}).get("email", "")).lower() == str(user.get("email", "")).lower():
                    col.pop(i)
                    break
            _store["tokens"] = {t: v for t, v in _store["tokens"].items()
                                if v.get("email") != str(user.get("email", "")).lower()}
            _save_store()
        return ok({"message": "Account deleted."})
    return err("Not authorized.", 403)


# ---------------------------------------------------------------- deposit / withdraw / profile / kyc
@route("/api/deposit/request", methods=["POST", "OPTIONS"])
def deposit_request():
    b = json_body()
    user = user_for_token(bearer_token())
    if not user:
        return err("Sign in before submitting a deposit request.", 401)
    if str(b.get("email", "")).strip().lower() != str(user.get("email", "")).lower():
        return err("Account does not match the signed-in user.", 403)
    rec = {"id": secrets.token_hex(8), "value": {**b, "status": "Pending",
           "type": "Deposit", "date": now_iso()}, "idempotency_key": None,
           "createdAt": now_iso(), "updatedAt": now_iso()}
    with _store_lock:
        _collection_ref("cape-oreo-deposits").append(rec)
        _save_store()
    notify_owner("New deposit request: " + str(b.get("email", "")),
                 json.dumps(b, indent=2, default=str))
    return ok({"data": {"id": rec["id"], "value": rec["value"]}})


@route("/api/withdraw/request", methods=["POST", "OPTIONS"])
def withdraw_request():
    b = json_body()
    user = user_for_token(bearer_token())
    if not user:
        return err("Sign in before submitting a withdrawal request.", 401)
    if str(b.get("email", "")).strip().lower() != str(user.get("email", "")).lower():
        return err("Account does not match the signed-in user.", 403)
    rec = {"id": secrets.token_hex(8), "value": {**b, "status": "Pending",
           "type": "Withdrawal", "date": now_iso()}, "idempotency_key": None,
           "createdAt": now_iso(), "updatedAt": now_iso()}
    with _store_lock:
        _collection_ref("cape-oreo-withdrawals").append(rec)
        _save_store()
    notify_owner("New withdrawal request: " + str(b.get("email", "")),
                 json.dumps(b, indent=2, default=str))
    return ok({"data": {"id": rec["id"], "value": rec["value"]}})


@route("/api/profile/update", methods=["POST", "OPTIONS"])
def profile_update():
    b = json_body()
    user = user_for_token(bearer_token())
    if not user:
        return err("Sign in to update your profile.", 401)
    email = str(user.get("email", "")).strip().lower()
    with _store_lock:
        _r, u = find_user_by_email(email)
        if not u:
            return err("Account not found.", 404)
        for k in ("name", "phone", "country", "dateOfBirth", "address"):
            if k in b:
                u[k] = b[k]
        new_pw = str(b.get("new_password", "") or "")
        if new_pw:
            current_pw = str(b.get("current_password", "") or "")
            if len(new_pw) < 8:
                return err("New password must be at least 8 characters.", 400)
            if not verify_password(u.get("passwordHash", ""), current_pw):
                return err("Current password is incorrect.", 401)
            u["passwordHash"] = hash_password(new_pw)
            # Revoke all existing sessions after a password change.
            _store["tokens"] = {t: v for t, v in _store["tokens"].items() if v.get("email") != email}
        _save_store()
    return ok({"user": public_user(u)})

@route("/api/kyc/submit", methods=["POST", "OPTIONS"])
def kyc_submit():
    b = json_body()
    user = user_for_token(bearer_token())
    if not user:
        return err("Sign in before submitting identity verification.", 401)
    email = str(b.get("email", "") or "").strip().lower()
    if email != str(user.get("email", "")).lower():
        return err("Account does not match the signed-in user.", 403)
    if not email:
        return err("Email is required.", 400)
    rec = {"id": secrets.token_hex(8), "value": {**b, "status": "Pending",
           "date": now_iso()}, "idempotency_key": None,
           "createdAt": now_iso(), "updatedAt": now_iso()}
    with _store_lock:
        _collection_ref("cape-oreo-kyc").append(rec)
        _save_store()
    notify_owner("New KYC submission: " + email, json.dumps(b, indent=2, default=str))
    return ok({"message": "KYC submitted.", "id": rec["id"]})


@route("/api/kyc/status", methods=["GET", "OPTIONS"])
def kyc_status():
    user = user_for_token(bearer_token())
    if not user:
        return err("Sign in to view verification status.", 401)
    email = str(user.get("email", "")).strip().lower()
    st = "Not submitted"
    for r in _store["collections"].get("cape-oreo-kyc", []):
        v = r.get("value") or {}
        if str(v.get("email", "")).lower() == email:
            st = v.get("status", "Pending")
    return ok({"status": st, "email": email})


@route("/api/kyc/review", methods=["POST", "OPTIONS"])
def kyc_review():
    b = json_body()
    if not is_owner(b):
        return err("Incorrect passcode.", 401)
    kyc_id = str(b.get("kyc_id", "") or b.get("id", "") or "").strip()
    action = str(b.get("action", "") or "").strip().lower()
    email = str(b.get("email", "") or "").strip().lower()
    status = str(b.get("status", "") or "").strip()
    if action == "approve":
        status = "Approved"
    elif action == "reject":
        status = "Rejected"
    if not status:
        return err("Status / action is required.", 400)
    with _store_lock:
        updated = 0
        for r in _store["collections"].get("cape-oreo-kyc", []):
            v = r.get("value") or {}
            match = False
            if kyc_id and str(r.get("id")) == kyc_id:
                match = True
            if email and str(v.get("email", "")).lower() == email:
                match = True
            if match:
                v["status"] = status
                if b.get("reason"):
                    v["reviewReason"] = str(b.get("reason"))
                v["reviewedAt"] = now_iso()
                updated += 1
                audit_log("kyc_review", str(v.get("email", "")), status)
        _save_store()
    return ok({"message": "KYC status updated.", "updated": updated, "status": status})


# ---------------------------------------------------------------- contact / referral / tickets / analytics
@route("/api/contact", methods=["POST", "OPTIONS"])
def contact():
    b = json_body()
    rec = {"id": secrets.token_hex(8), "value": {**b, "date": now_iso()},
           "idempotency_key": None, "createdAt": now_iso(), "updatedAt": now_iso()}
    with _store_lock:
        _collection_ref("cape-oreo-contact").append(rec)
        _save_store()
    notify_owner("New contact message: " + str(b.get("email", "")),
                 json.dumps(b, indent=2, default=str))
    return ok({"message": "Message received. We will reply within 24 hours."})


@route("/api/referral/validate", methods=["GET", "POST", "OPTIONS"])
def referral_validate():
    b = json_body()
    code = str(b.get("code", "") or request.args.get("code", "") or "").strip().upper()
    if not code:
        return ok({"valid": False, "message": "No code provided."})
    for r in _store["collections"].get("cape-oreo-terminal-accounts", []):
        v = r.get("value") or {}
        if str(v.get("referralCode", "")).upper() == code:
            return ok({"valid": True, "referrer": v.get("name", ""), "code": code})
    return ok({"valid": False, "message": "Invalid referral code."})


@route("/api/referral/my", methods=["GET", "OPTIONS"])
def referral_my():
    email = str(request.args.get("email", "") or "").strip().lower()
    user = user_for_token(bearer_token())
    if not email and user:
        email = str(user.get("email", "")).lower()
    _r, u = find_user_by_email(email)
    if not u:
        return ok({"referral_code": "", "referred_count": 0, "referred": []})
    code = str(u.get("referralCode", "")).upper()
    referred = []
    for r in _store["collections"].get("cape-oreo-terminal-accounts", []):
        v = r.get("value") or {}
        if str(v.get("referredByCode", "")).upper() == code:
            referred.append({"name": v.get("name", ""), "email": v.get("email", ""),
                             "plan": v.get("plan", ""), "createdAt": v.get("createdAt", "")})
    return ok({"referral_code": code, "referred_count": len(referred), "referred": referred})


@route("/api/referral/terms", methods=["GET", "OPTIONS"])
def referral_terms():
    return ok({"terms": "Refer a friend with your unique CAPE code. When they register, "
                        "their account is linked to yours for referral tracking."})


@route("/api/tickets/my", methods=["GET", "OPTIONS"])
def tickets_my():
    user = user_for_token(bearer_token())
    if not user:
        return err("Sign in to view your support tickets.", 401)
    email = str(user.get("email", "")).strip().lower()
    out = []
    for r in _store["collections"].get("cape-oreo-tickets", []):
        v = r.get("value") or {}
        if str(v.get("email", "")).lower() == email:
            out.append({"id": r["id"], "created_at": r.get("createdAt", ""),
                        "createdAt": r.get("createdAt", ""), **v})
    return ok({"tickets": out})


@route("/api/tickets/", methods=["POST", "OPTIONS"])
@route("/api/tickets", methods=["POST", "OPTIONS"])
def tickets_create():
    b = json_body()
    user = user_for_token(bearer_token())
    if not user:
        return err("Sign in before creating a support ticket.", 401)
    b["email"] = str(user.get("email", "")).lower()
    rec = {"id": secrets.token_hex(8), "value": {**b, "status": "Open",
           "date": now_iso()}, "idempotency_key": None,
           "createdAt": now_iso(), "updatedAt": now_iso()}
    with _store_lock:
        _collection_ref("cape-oreo-tickets").append(rec)
        _save_store()
    notify_owner("New support ticket: " + str(b.get("email", "")),
                 json.dumps(b, indent=2, default=str))
    return ok({"id": rec["id"], "message": "Ticket created."})


@route("/api/analytics/event", methods=["POST", "OPTIONS"])
def analytics_event():
    b = json_body()
    try:
        with _store_lock:
            _store.setdefault("analytics", []).append({
                "event": str(b.get("event", "page_view") or "page_view")[:60],
                "page": str(b.get("page", "/") or "/")[:200],
                "at": now_iso(),
            })
            _store["analytics"] = _store["analytics"][-2000:]
            _save_store()
    except Exception:
        pass
    return ok({"received": True})


# ---------------------------------------------------------------- market proxies
def _proxy(url, params=None):
    """Fetch an upstream market API and pass its JSON straight through.
    Never invents data: if upstream fails, the frontend shows a dash."""
    try:
        r = requests.get(url, params=params, timeout=12,
                         headers={"User-Agent": "CapeOreo/1.0",
                                  "Accept": "application/json"})
        try:
            data = r.json()
        except Exception:
            data = {"error": "upstream returned non-JSON", "status": r.status_code}
        return jsonify(data), r.status_code
    except requests.RequestException as e:
        return jsonify({"error": "upstream unavailable", "detail": str(e)}), 502


@route("/api/market/coingecko/<path:sub>", methods=["GET", "OPTIONS"])
def proxy_coingecko(sub):
    return _proxy("https://api.coingecko.com/api/v3/" + sub,
                  params=dict(request.args))


@route("/api/market/yahoo/<path:sub>", methods=["GET", "OPTIONS"])
def proxy_yahoo(sub):
    return _proxy("https://query1.finance.yahoo.com/" + sub,
                  params=dict(request.args))


@route("/api/market/frankfurter/<path:sub>", methods=["GET", "OPTIONS"])
def proxy_frankfurter(sub):
    return _proxy("https://api.frankfurter.app/" + sub,
                  params=dict(request.args))


@route("/api/market/fng/<path:sub>", methods=["GET", "OPTIONS"])
@route("/api/market/fng/", methods=["GET", "OPTIONS"])
def proxy_fng(sub=""):
    url = "https://api.alternative.me/fng/" + sub
    return _proxy(url, params=dict(request.args))


@route("/api/market/binance/<path:sub>", methods=["GET", "OPTIONS"])
def proxy_binance(sub):
    return _proxy("https://api.binance.us/api/v3/" + sub,
                  params=dict(request.args))



# ---------------------------------------------------------------- owner / admin - perfect build
# These endpoints are what owner.js + upgrades.js call. In the old backend they 404'd.

@route("/api/admin/overview", methods=["GET", "OPTIONS"])
def admin_overview():
    if not _is_owner_request():
        return err("Incorrect passcode.", 401)
    users = get_collection("cape-oreo-terminal-accounts")
    deposits = get_collection("cape-oreo-deposits")
    withdrawals = get_collection("cape-oreo-withdrawals")
    kyc = get_collection("cape-oreo-kyc")
    tickets = get_collection("cape-oreo-tickets")
    pending = sum(1 for r in users if str((r.get("value") or {}).get("status", "")) not in ("Success", "Approved"))
    total_dep = sum(_to_float((r.get("value") or {}).get("amount")) for r in deposits if str((r.get("value") or {}).get("status", "")) == "Credited")
    total_wd = sum(_to_float((r.get("value") or {}).get("amount")) for r in withdrawals if str((r.get("value") or {}).get("status", "")) in ("Paid", "Approved"))
    return ok({"overview": {
        "users": len(users), "pending_users": pending, "total_users": len(users),
        "total_deposits_credited": total_dep, "total_deposits": total_dep,
        "total_withdrawals_paid": total_wd,
        "kyc_pending": sum(1 for r in kyc if str((r.get("value") or {}).get("status", "")) == "Pending"),
        "tickets_open": sum(1 for r in tickets if str((r.get("value") or {}).get("status", "")) == "Open"),
        "deposits_pending": sum(1 for r in deposits if str((r.get("value") or {}).get("status", "")) == "Pending"),
        "withdrawals_pending": sum(1 for r in withdrawals if str((r.get("value") or {}).get("status", "")) == "Pending"),
    }})

@route("/api/admin/users", methods=["GET", "OPTIONS"])
def admin_users():
    if not _is_owner_request():
        return err("Incorrect passcode.", 401)
    q = str(request.args.get("q", "") or "").strip().lower()
    st = str(request.args.get("status", "") or "").strip()
    out = []
    for r in get_collection("cape-oreo-terminal-accounts"):
        v = r.get("value") or {}
        email = str(v.get("email", "")).lower()
        name = str(v.get("name", ""))
        status = str(v.get("status", "Success"))
        if q and q not in email and q not in name.lower():
            continue
        if st and st.lower() not in status.lower():
            continue
        bal = _user_balances(v)
        out.append({"id": r.get("id"), "name": name, "email": email, "plan": v.get("plan", "Growth"),
                    "status": status, "balances": bal, "balance": bal,
                    "referralCode": v.get("referralCode", ""), "createdAt": v.get("createdAt", ""),
                    "emailVerified": bool(v.get("emailVerified")), "lastMode": v.get("lastMode", "Live")})
    return ok({"users": out, "count": len(out)})

@route("/api/admin/adjust", methods=["POST", "OPTIONS"])
def admin_adjust():
    b = json_body()
    if not is_owner(b):
        return err("Incorrect passcode.", 401)
    email = str(b.get("email", "") or "").strip().lower()
    typ = str(b.get("type", "") or "total").strip().lower()
    try:
        amount = float(str(b.get("amount", 0)).replace("$", "").replace(",", ""))
    except Exception:
        return err("Amount must be a number.", 400)
    if not email or amount == 0:
        return err("Email and a non-zero amount are required.", 400)
    with _store_lock:
        _rec, user = find_user_by_email(email)
        if not user:
            return err("Account not found.", 404)
        for key in ("dashboardLive", "dashboard"):
            d = user.get(key) or {}
            if typ in ("total", "balance"):
                d["total"] = _to_float(d.get("total", 0)) + amount
            if typ in ("available", "cash", "balance", "total"):
                d["cash"] = _to_float(d.get("cash", 0)) + amount
            if typ in ("pnl", "profit"):
                d["pnl"] = _to_float(d.get("pnl", 0)) + amount
            user[key] = d
        if "dashboardLive" in user:
            user["dashboard"] = dict(user["dashboardLive"])
        audit_log("admin_adjust", email, "%s %s" % (typ, amount))
        _save_store()
        bal = _user_balances(user)
    return ok({"message": "Applied.", "balances": bal, "balance": bal})

@route("/api/admin/export", methods=["GET", "OPTIONS"])
def admin_export():
    if not _is_owner_request():
        return err("Incorrect passcode.", 401)
    kind = str(request.args.get("kind", "users") or "users").strip().lower()
    if kind == "users":
        rows = [["name", "email", "plan", "status", "total", "available", "referralCode", "createdAt"]]
        for r in get_collection("cape-oreo-terminal-accounts"):
            v = r.get("value") or {}
            bal = _user_balances(v)
            rows.append([v.get("name", ""), v.get("email", ""), v.get("plan", ""), v.get("status", ""), bal["total"], bal["available"], v.get("referralCode", ""), v.get("createdAt", "")])
    elif kind in ("deposits", "withdrawals"):
        coll = "cape-oreo-deposits" if kind == "deposits" else "cape-oreo-withdrawals"
        rows = [["id", "email", "amount", "currency", "status", "tx_hash", "date"]]
        for r in get_collection(coll):
            v = r.get("value") or {}
            rows.append([r.get("id"), v.get("email", ""), v.get("amount", ""), v.get("currency", ""), v.get("status", ""), v.get("tx_hash", "") or v.get("txHash", ""), v.get("date", "")])
    else:
        return err("Unknown export kind. Use users, deposits or withdrawals.", 400)
    csv_text = "\n".join(",".join(_csv_escape(c) for c in row) for row in rows)
    return ok({"csv": csv_text, "kind": kind, "rows": len(rows) - 1})

@route("/api/admin/audit", methods=["GET", "OPTIONS"])
def admin_audit():
    if not _is_owner_request():
        return err("Incorrect passcode.", 401)
    return ok({"audit": list(_store.get("audit", []))[-200:]})

@route("/api/bank", methods=["GET", "POST", "OPTIONS"])
def bank_cfg():
    if request.method == "GET":
        return ok({"bank": _store.get("bank", {})})
    b = json_body()
    if not is_owner(b):
        return err("Incorrect passcode.", 401)
    incoming = b.get("bank") if isinstance(b.get("bank"), dict) else b
    incoming = dict(incoming or {})
    incoming.pop("ownerHash", None)
    with _store_lock:
        _store["bank"] = {**_store.get("bank", {}), **incoming}
        _save_store()
    return ok({"bank": _store["bank"], "message": "Bank config saved."})

@route("/api/deposits/all", methods=["GET", "OPTIONS"])
def deposits_all():
    if not _is_owner_request():
        return err("Incorrect passcode.", 401)
    return ok({"deposits": [_flatten(r) for r in get_collection("cape-oreo-deposits")]})

@route("/api/withdrawals/all", methods=["GET", "OPTIONS"])
def withdrawals_all():
    if not _is_owner_request():
        return err("Incorrect passcode.", 401)
    return ok({"withdrawals": [_flatten(r) for r in get_collection("cape-oreo-withdrawals")]})

@route("/api/deposit/confirm", methods=["POST", "OPTIONS"])
def deposit_confirm():
    b = json_body()
    if not is_owner(b):
        return err("Incorrect passcode.", 401)
    did = str(b.get("deposit_id", "") or b.get("id", "") or "").strip()
    tx = str(b.get("tx_hash", "") or b.get("txHash", "") or "").strip()
    if not did:
        return err("deposit_id is required.", 400)
    with _store_lock:
        found = None
        for r in _store["collections"].get("cape-oreo-deposits", []):
            if str(r.get("id")) == did:
                found = r
                break
        if not found:
            return err("Deposit not found.", 404)
        v = found.get("value") or {}
        if str(v.get("status", "")) == "Credited":
            return ok({"message": "Deposit already credited.", "deposit": _flatten(found)})
        v["status"] = "Credited"
        if tx:
            v["tx_hash"] = tx
            v["txHash"] = tx
        v["creditedAt"] = now_iso()
        found["updatedAt"] = now_iso()
        email = str(v.get("email", "")).lower()
        amt = _to_float(v.get("amount"))
        if email and amt:
            _r, user = find_user_by_email(email)
            if user:
                for key in ("dashboardLive", "dashboard"):
                    d = user.get(key) or {}
                    d["total"] = _to_float(d.get("total", 0)) + amt
                    d["cash"] = _to_float(d.get("cash", 0)) + amt
                    user[key] = d
        audit_log("deposit_confirm", email, "deposit %s credited %s tx=%s" % (did, amt, tx))
        _save_store()
    return ok({"message": "Deposit credited.", "deposit": _flatten(found)})

@route("/api/withdraw/approve", methods=["POST", "OPTIONS"])
def withdraw_approve():
    b = json_body()
    if not is_owner(b):
        return err("Incorrect passcode.", 401)
    wid = str(b.get("withdrawal_id", "") or b.get("id", "") or "").strip()
    action = str(b.get("action", "") or "approve").strip().lower()
    payout = str(b.get("payout_hash", "") or b.get("tx_hash", "") or "").strip()
    if not wid:
        return err("withdrawal_id is required.", 400)
    with _store_lock:
        found = None
        for r in _store["collections"].get("cape-oreo-withdrawals", []):
            if str(r.get("id")) == wid:
                found = r
                break
        if not found:
            return err("Withdrawal not found.", 404)
        v = found.get("value") or {}
        if action == "approve":
            v["status"] = "Paid"
            if payout:
                v["payout_hash"] = payout
                v["payoutHash"] = payout
        elif action == "reject":
            v["status"] = "Rejected"
            if b.get("reason"):
                v["rejectReason"] = str(b.get("reason"))
        else:
            return err("Action must be approve or reject.", 400)
        v["reviewedAt"] = now_iso()
        found["updatedAt"] = now_iso()
        audit_log("withdraw_approve", str(v.get("email", "")), "%s %s" % (action, wid))
        _save_store()
    return ok({"message": "Withdrawal %s." % ("marked Paid" if action == "approve" else "rejected"), "withdrawal": _flatten(found)})

@route("/api/kyc/list", methods=["GET", "OPTIONS"])
def kyc_list():
    if not _is_owner_request():
        return err("Incorrect passcode.", 401)
    st = str(request.args.get("status", "") or "").strip()
    out = []
    for r in get_collection("cape-oreo-kyc"):
        v = r.get("value") or {}
        if st and str(v.get("status", "")) != st:
            continue
        out.append({"id": r.get("id"), **v, "email": v.get("email", ""),
                    "full_name": v.get("full_name", "") or v.get("fullName", "") or v.get("name", ""),
                    "id_type": v.get("id_type", "") or v.get("idType", ""),
                    "country": v.get("country", "")})
    return ok({"kyc": out, "count": len(out)})

@route("/api/tickets", methods=["GET", "OPTIONS"])
def tickets_list_owner():
    if request.method == "OPTIONS":
        return ok({})
    if not _is_owner_request():
        return err("Incorrect passcode.", 401)
    return ok({"tickets": [_flatten(r) for r in get_collection("cape-oreo-tickets")]})

@route("/api/tickets/<tid>/reply", methods=["POST", "OPTIONS"])
def tickets_reply(tid):
    b = json_body()
    if not is_owner(b):
        return err("Incorrect passcode.", 401)
    msg = str(b.get("message", "") or b.get("reply", "") or "").strip()
    if not msg:
        return err("Message is required.", 400)
    with _store_lock:
        found = None
        for r in _store["collections"].get("cape-oreo-tickets", []):
            if str(r.get("id")) == str(tid):
                found = r
                break
        if not found:
            return err("Ticket not found.", 404)
        v = found.get("value") or {}
        replies = v.get("replies")
        if not isinstance(replies, list):
            replies = []
        replies.append({"author": str(b.get("author", "Owner")), "message": msg, "at": now_iso()})
        v["replies"] = replies
        v["status"] = "Answered"
        found["updatedAt"] = now_iso()
        _save_store()
    return ok({"message": "Reply sent.", "ticket": _flatten(found)})

@route("/api/editor/preview", methods=["GET", "OPTIONS"])
def editor_preview():
    if not _is_owner_request():
        return err("Incorrect passcode.", 401)
    return ok({"preview_note": "Preview of current published settings. Use Editor > Publish to create a new version.",
               "settings": _store.get("settings", {}), "versions": len(_store.get("editor_versions", []))})

@route("/api/editor/versions", methods=["GET", "OPTIONS"])
def editor_versions():
    if not _is_owner_request():
        return err("Incorrect passcode.", 401)
    vers = []
    for v in _store.get("editor_versions", []):
        vers.append({"version": v.get("version"), "note": v.get("note", ""), "created_at": v.get("created_at", "") or v.get("createdAt", ""), "createdAt": v.get("created_at", "")})
    return ok({"versions": vers, "count": len(vers)})

@route("/api/analytics/summary", methods=["GET", "OPTIONS"])
def analytics_summary():
    if not _is_owner_request():
        return err("Incorrect passcode.", 401)
    evs = _store.get("analytics", []) or []
    by_event = {}
    by_page = {}
    for e in evs:
        by_event[e.get("event", "page_view")] = by_event.get(e.get("event", "page_view"), 0) + 1
        by_page[e.get("page", "/")] = by_page.get(e.get("page", "/"), 0) + 1
    return ok({"total_events": len(evs),
               "by_event": [{"event": k, "count": v} for k, v in by_event.items()],
               "by_page": [{"page": k, "count": v} for k, v in by_page.items()],
               "events": evs[-100:]})

@route("/api/admin/backup", methods=["GET", "OPTIONS"])
def admin_backup():
    if not _is_owner_request():
        return err("Incorrect passcode.", 401)
    cols = {}
    for name, recs in _store.get("collections", {}).items():
        clean = []
        for r in recs:
            v = dict(r.get("value") or {})
            v.pop("passwordHash", None)
            clean.append({"id": r.get("id"), "value": v, "createdAt": r.get("createdAt"), "updatedAt": r.get("updatedAt")})
        cols[name] = clean
    return ok({"backup_at": now_iso(), "settings": _store.get("settings", {}),
               "wallets": _store.get("wallets", []), "bank": _store.get("bank", {}),
               "collections": cols, "audit": _store.get("audit", [])[-100:]})


# ---------------------------------------------------------------- errors / main
@app.errorhandler(404)
def _404(_e):
    return jsonify({"ok": False, "error": "Not found: " + request.path}), 404


@app.errorhandler(405)
def _405(_e):
    return jsonify({"ok": False, "error": "Method not allowed for " + request.path}), 405


@app.errorhandler(500)
def _500(_e):
    return jsonify({"ok": False, "error": "Server error. Please try again."}), 500


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port)
