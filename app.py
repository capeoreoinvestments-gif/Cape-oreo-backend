"""
Cape Oreo Investing - Backend
Flask + SQLite + JWT + Gmail SMTP
Render-ready. strict_slashes=False fixes 405 on /api/register.
"""

import os
import sqlite3
import hashlib
import hmac
import secrets
import json
import smtplib
import base64
import time
from datetime import datetime, timedelta
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

from flask import Flask, request, jsonify, g, make_response

# ---------- Config ----------
FRONTEND_URL = os.getenv("FRONTEND_URL", "https://1investor.capeoreoinvestments.workers.dev").rstrip("/")
JWT_SECRET = os.getenv("JWT_SECRET", "change-this-secret-in-render")
SUPPORT_EMAIL = os.getenv("SUPPORT_EMAIL", "capeoreoinvesting@gmail.com")
FROM_NAME = os.getenv("FROM_NAME", "Cape Oreo Investing")

SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587") or "587")
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASS = os.getenv("SMTP_PASS", "")
SMTP_FROM = os.getenv("SMTP_FROM", SMTP_USER or SUPPORT_EMAIL)
# Backwards compat: if old code used FROM_EMAIL, accept it
if not SMTP_FROM:
    SMTP_FROM = os.getenv("FROM_EMAIL", SUPPORT_EMAIL)

ADMIN_PASSCODE = os.getenv("ADMIN_PASSCODE", "") or os.getenv("EDITOR_PASSCODE", "") or os.getenv("EDITOR_PASS", "")
ALLOW_REGISTRATION = os.getenv("ALLOW_REGISTRATION", os.getenv("ALLOW_SIGNUP", "1"))
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "1") == "1"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.getenv("DATA_DIR", os.path.join(BASE_DIR, "data"))
DB_PATH = os.path.join(DATA_DIR, "cape_oreo.db")
os.makedirs(DATA_DIR, exist_ok=True)

app = Flask(__name__)
app.config["SECRET_KEY"] = JWT_SECRET
app.url_map.strict_slashes = False


# ---------- CORS ----------
@app.after_request
def add_cors(response):
    origin = request.headers.get("Origin", "")
    # Allow frontend + any origin that matches FRONTEND_URL
    allowed = FRONTEND_URL
    if origin and (origin == FRONTEND_URL or origin.endswith("capeoreoinvestments.workers.dev")):
        allowed = origin
    response.headers["Access-Control-Allow-Origin"] = allowed
    response.headers["Access-Control-Allow-Credentials"] = "true"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-Admin-Passcode, X-Editor-Passcode"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
    return response


@app.before_request
def handle_options():
    if request.method == "OPTIONS":
        return make_response("", 200)


# ---------- DB ----------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            email TEXT UNIQUE NOT NULL,
            name TEXT,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            status TEXT DEFAULT 'pending',
            account_type TEXT DEFAULT 'live',
            balance REAL DEFAULT 0.0,
            profit REAL DEFAULT 0.0,
            deposit_total REAL DEFAULT 0.0,
            withdrawal_total REAL DEFAULT 0.0,
            referral_code TEXT UNIQUE,
            referred_by TEXT,
            email_verified INTEGER DEFAULT 0,
            verification_token TEXT,
            reset_token TEXT,
            reset_expires INTEGER,
            created_at TEXT
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS wallets (
            key TEXT PRIMARY KEY,
            label TEXT,
            address TEXT,
            updated_at TEXT
        )
    """)
    db.execute("""
        CREATE TABLE IF NOT EXISTS site_content (
            key TEXT PRIMARY KEY,
            value TEXT,
            updated_at TEXT
        )
    """)
    # Seed default wallets if empty
    for key, label in [("btc", "Bitcoin"), ("usdt_trc20", "USDT TRC20"), ("usdt_erc20", "USDT ERC20"), ("eth", "Ethereum"), ("tron", "Tron")]:
        db.execute("INSERT OR IGNORE INTO wallets (key, label, address, updated_at) VALUES (?, ?, ?, ?)",
                   (key, label, "", datetime.utcnow().isoformat()))
    db.commit()
    db.close()


init_db()


def row_to_user(row):
    if not row:
        return None
    d = dict(row)
    d.pop("password_hash", None)
    d.pop("salt", None)
    d.pop("verification_token", None)
    d.pop("reset_token", None)
    # Frontend expects these names
    d["balances"] = {
        "balance": d.get("balance", 0.0),
        "profit": d.get("profit", 0.0),
        "deposit_total": d.get("deposit_total", 0.0),
        "withdrawal_total": d.get("withdrawal_total", 0.0),
    }
    return d


# ---------- Passwords ----------
def hash_password(password, salt_hex=None):
    if salt_hex is None:
        salt = secrets.token_bytes(16)
        salt_hex = salt.hex()
    else:
        salt = bytes.fromhex(salt_hex)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310000)
    return dk.hex(), salt_hex


def verify_password(password, stored_hash, salt_hex):
    calc, _ = hash_password(password, salt_hex)
    return hmac.compare_digest(calc, stored_hash)


# ---------- JWT (no extra dependency) ----------
def b64url_encode(data: bytes):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def b64url_decode(s: str):
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def create_jwt(user_id, email):
    header = b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    exp = int(time.time()) + 7 * 24 * 3600
    payload = b64url_encode(json.dumps({"sub": user_id, "email": email, "exp": exp}).encode())
    sig_input = f"{header}.{payload}".encode()
    sig = hmac.new(JWT_SECRET.encode(), sig_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{b64url_encode(sig)}"


def decode_jwt(token):
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header, payload, sig = parts
        expected = hmac.new(JWT_SECRET.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(b64url_encode(expected), sig):
            return None
        data = json.loads(b64url_decode(payload).decode())
        if data.get("exp", 0) < int(time.time()):
            return None
        return data
    except Exception:
        return None


def get_current_user():
    token = request.cookies.get("token") or request.cookies.get("jwt")
    if not token:
        auth = request.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            token = auth[7:]
    if not token:
        return None
    payload = decode_jwt(token)
    if not payload:
        return None
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id = ?", (payload.get("sub"),)).fetchone()
    return row


def set_auth_cookie(resp, token):
    resp.set_cookie(
        "token",
        token,
        httponly=True,
        samesite="Lax",
        secure=COOKIE_SECURE,
        max_age=7 * 24 * 3600,
        path="/"
    )
    return resp


# ---------- Email - Gmail SMTP ----------
def send_email(to_email, subject, html_body):
    """Real email via Gmail SMTP. Falls back to console log if SMTP not configured."""
    if not SMTP_HOST or not SMTP_USER or not SMTP_PASS:
        print(f"[DEV EMAIL] To: {to_email} Subject: {subject}")
        print(html_body[:500])
        return {"ok": False, "dev": True, "message": "SMTP not configured, logged to console"}

    try:
        msg = MIMEMultipart("alternative")
        # Format: Name <email>
        if FROM_NAME and "@" not in FROM_NAME:
            msg["From"] = f"{FROM_NAME} <{SMTP_FROM}>"
        else:
            msg["From"] = SMTP_FROM
        msg["To"] = to_email
        msg["Subject"] = subject
        msg.attach(MIMEText(html_body, "html"))

        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
            server.starttls()
            server.login(SMTP_USER, SMTP_PASS)
            server.sendmail(SMTP_FROM, to_email, msg.as_string())
        print(f"[EMAIL SENT] To: {to_email} Subject: {subject}")
        return {"ok": True, "sent": True}
    except Exception as e:
        print(f"[EMAIL ERROR] {e}")
        return {"ok": False, "error": str(e)}


def verification_email_html(name, link):
    return f"""
    <div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;padding:20px;">
      <h2>Welcome to Cape Oreo Investing, {name or 'Investor'}</h2>
      <p>Thanks for registering. Please verify your email to activate your account.</p>
      <p><a href="{link}" style="background:#000;color:#fff;padding:12px 24px;text-decoration:none;border-radius:6px;display:inline-block;">Verify Email</a></p>
      <p>Or copy this link: {link}</p>
      <p>If you did not create this account, ignore this email.</p>
      <p>Support: {SUPPORT_EMAIL}</p>
    </div>
    """


def reset_email_html(name, link):
    return f"""
    <div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;padding:20px;">
      <h2>Reset your password</h2>
      <p>Hi {name or 'Investor'}, click below to reset your password. This link expires in 1 hour.</p>
      <p><a href="{link}" style="background:#000;color:#fff;padding:12px 24px;text-decoration:none;border-radius:6px;display:inline-block;">Reset Password</a></p>
      <p>Or copy: {link}</p>
      <p>Support: {SUPPORT_EMAIL}</p>
    </div>
    """


# ---------- Helpers ----------
def get_json():
    if request.is_json:
        return request.get_json(silent=True) or {}
    # Support form-data from frontend
    data = {}
    if request.form:
        data.update(request.form.to_dict())
    # Also try raw json
    try:
        raw = request.get_data(as_text=True)
        if raw:
            data.update(json.loads(raw))
    except Exception:
        pass
    return data


def is_admin():
    # Passcode via header or body
    supplied = request.headers.get("X-Admin-Passcode") or request.headers.get("X-Editor-Passcode")
    if not supplied:
        body = get_json()
        supplied = body.get("passcode") or body.get("admin_passcode") or body.get("editor_passcode") or ""
    if not ADMIN_PASSCODE:
        return False
    return hmac.compare_digest(str(supplied), str(ADMIN_PASSCODE))


# ---------- Health / Info ----------
@app.route("/", methods=["GET", "POST", "OPTIONS"])
def index():
    return jsonify({"ok": True, "service": "cape-oreo-backend", "frontend": FRONTEND_URL})


@app.route("/api/health", methods=["GET", "POST", "OPTIONS"])
def health():
    db = get_db()
    try:
        count = db.execute("SELECT COUNT(*) as c FROM users").fetchone()["c"]
    except Exception:
        count = 0
    return jsonify({
        "ok": True,
        "status": "live",
        "users": count,
        "smtp_configured": bool(SMTP_HOST and SMTP_USER and SMTP_PASS),
        "smtp_host": SMTP_HOST,
        "frontend": FRONTEND_URL,
        "time": datetime.utcnow().isoformat()
    })


@app.route("/api/email-status", methods=["GET", "POST", "OPTIONS"])
def email_status():
    return jsonify({
        "ok": True,
        "smtp_configured": bool(SMTP_HOST and SMTP_USER and SMTP_PASS),
        "smtp_host": SMTP_HOST,
        "smtp_port": SMTP_PORT,
        "smtp_user": SMTP_USER,
        "smtp_from": SMTP_FROM,
        "support_email": SUPPORT_EMAIL,
        "provider": "gmail-smtp" if SMTP_HOST else "not-configured"
    })


@app.route("/api/wallets", methods=["GET", "POST", "OPTIONS"])
def wallets():
    db = get_db()
    if request.method == "GET":
        rows = db.execute("SELECT * FROM wallets").fetchall()
        return jsonify({"ok": True, "wallets": [dict(r) for r in rows]})
    # POST = admin update
    if not is_admin():
        return jsonify({"ok": False, "error": "admin passcode required"}), 401
    data = get_json()
    key = data.get("key")
    address = data.get("address", "")
    if not key:
        return jsonify({"ok": False, "error": "key required"}), 400
    db.execute("UPDATE wallets SET address = ?, updated_at = ? WHERE key = ?", (address, datetime.utcnow().isoformat(), key))
    db.commit()
    return jsonify({"ok": True})


# ---------- Auth ----------
@app.route("/api/register", methods=["GET", "POST", "OPTIONS"])
def register():
    if request.method == "GET":
        return jsonify({"ok": True, "message": "register endpoint alive, use POST to register"})
    if str(ALLOW_REGISTRATION) == "0":
        return jsonify({"ok": False, "error": "Registrations are currently closed"}), 403

    data = get_json()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    name = data.get("name") or data.get("full_name") or ""
    referred_by = data.get("referral_code") or data.get("referred_by") or ""

    if not email or not password:
        return jsonify({"ok": False, "error": "Email and password are required"}), 400
    if len(password) < 6:
        return jsonify({"ok": False, "error": "Password must be at least 6 characters"}), 400

    db = get_db()
    existing = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    if existing:
        return jsonify({"ok": False, "error": "Account already exists. Try logging in."}), 409

    user_id = secrets.token_hex(12)
    pw_hash, salt = hash_password(password)
    referral_code = secrets.token_hex(4).upper()
    verification_token = secrets.token_urlsafe(32)
    now = datetime.utcnow().isoformat()

    # Ensure unique referral code
    while db.execute("SELECT id FROM users WHERE referral_code = ?", (referral_code,)).fetchone():
        referral_code = secrets.token_hex(4).upper()

    db.execute("""
        INSERT INTO users (id, email, name, password_hash, salt, status, account_type, balance, profit, deposit_total, withdrawal_total, referral_code, referred_by, email_verified, verification_token, reset_token, reset_expires, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (user_id, email, name, pw_hash, salt, "pending", "live", 0.0, 0.0, 0.0, 0.0, referral_code, referred_by, 0, verification_token, None, None, now))
    db.commit()

    # Send verification email via Gmail SMTP
    verify_link = f"{FRONTEND_URL}/verify?token={verification_token}&email={email}"
    # Frontend may use #/verify - also include plain path fallback
    send_email(email, "Verify your Cape Oreo Investing account", verification_email_html(name, verify_link))

    # Auto-login after register so dashboard does not force restart
    token = create_jwt(user_id, email)
    user_row = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    resp = make_response(jsonify({"ok": True, "message": "Registered. Check your email to verify.", "user": row_to_user(user_row), "token": token}))
    set_auth_cookie(resp, token)
    return resp, 201


@app.route("/api/login", methods=["GET", "POST", "OPTIONS"])
def login():
    if request.method == "GET":
        return jsonify({"ok": True, "message": "login endpoint alive, use POST to login"})
    data = get_json()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    if not email or not password:
        return jsonify({"ok": False, "error": "Email and password are required"}), 400

    db = get_db()
    row = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if not row or not verify_password(password, row["password_hash"], row["salt"]):
        return jsonify({"ok": False, "error": "Invalid email or password"}), 401

    token = create_jwt(row["id"], row["email"])
    resp = make_response(jsonify({"ok": True, "user": row_to_user(row), "token": token}))
    set_auth_cookie(resp, token)
    return resp


@app.route("/api/me", methods=["GET", "POST", "OPTIONS"])
def me():
    user = get_current_user()
    if not user:
        return jsonify({"ok": False, "error": "Not logged in"}), 401
    return jsonify({"ok": True, "user": row_to_user(user)})


@app.route("/api/logout", methods=["GET", "POST", "OPTIONS"])
def logout():
    resp = make_response(jsonify({"ok": True, "message": "Logged out"}))
    resp.set_cookie("token", "", expires=0, path="/")
    return resp


@app.route("/api/verify-email", methods=["GET", "POST", "OPTIONS"])
def verify_email():
    data = get_json()
    token = data.get("token") or request.args.get("token") or ""
    email = (data.get("email") or request.args.get("email") or "").strip().lower()
    if not token:
        return jsonify({"ok": False, "error": "Token required"}), 400
    db = get_db()
    if email:
        row = db.execute("SELECT * FROM users WHERE email = ? AND verification_token = ?", (email, token)).fetchone()
    else:
        row = db.execute("SELECT * FROM users WHERE verification_token = ?", (token,)).fetchone()
    if not row:
        return jsonify({"ok": False, "error": "Invalid or expired verification link"}), 400
    db.execute("UPDATE users SET email_verified = 1, verification_token = NULL, status = CASE WHEN status = 'pending' THEN 'active' ELSE status END WHERE id = ?", (row["id"],))
    db.commit()
    return jsonify({"ok": True, "message": "Email verified. You can now log in."})


@app.route("/api/resend-verification", methods=["GET", "POST", "OPTIONS"])
def resend_verification():
    if request.method == "GET":
        return jsonify({"ok": True, "message": "resend-verification endpoint alive"})
    data = get_json()
    email = (data.get("email") or "").strip().lower()
    if not email:
        return jsonify({"ok": False, "error": "Email required"}), 400
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if not row:
        # Do not reveal existence
        return jsonify({"ok": True, "message": "If an account exists, a verification email was sent."})
    if row["email_verified"]:
        return jsonify({"ok": True, "message": "Email already verified."})
    token = secrets.token_urlsafe(32)
    db.execute("UPDATE users SET verification_token = ? WHERE id = ?", (token, row["id"]))
    db.commit()
    link = f"{FRONTEND_URL}/verify?token={token}&email={email}"
    send_email(email, "Verify your Cape Oreo Investing account", verification_email_html(row["name"], link))
    return jsonify({"ok": True, "message": "Verification email sent."})


@app.route("/api/forgot-password", methods=["GET", "POST", "OPTIONS"])
def forgot_password():
    if request.method == "GET":
        return jsonify({"ok": True, "message": "forgot-password endpoint alive"})
    data = get_json()
    email = (data.get("email") or "").strip().lower()
    if not email:
        return jsonify({"ok": False, "error": "Email required"}), 400
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if not row:
        return jsonify({"ok": True, "message": "If an account exists, a reset link was sent."})
    token = secrets.token_urlsafe(32)
    expires = int(time.time()) + 3600
    db.execute("UPDATE users SET reset_token = ?, reset_expires = ? WHERE id = ?", (token, expires, row["id"]))
    db.commit()
    link = f"{FRONTEND_URL}/reset-password?token={token}&email={email}"
    send_email(email, "Reset your Cape Oreo Investing password", reset_email_html(row["name"], link))
    return jsonify({"ok": True, "message": "Password reset link sent to your email."})


@app.route("/api/reset-password", methods=["GET", "POST", "OPTIONS"])
def reset_password():
    if request.method == "GET":
        return jsonify({"ok": True, "message": "reset-password endpoint alive"})
    data = get_json()
    token = data.get("token") or ""
    email = (data.get("email") or "").strip().lower()
    new_password = data.get("password") or data.get("new_password") or ""
    if not token or not new_password:
        return jsonify({"ok": False, "error": "Token and new password required"}), 400
    if len(new_password) < 6:
        return jsonify({"ok": False, "error": "Password must be at least 6 characters"}), 400
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE reset_token = ?", (token,)).fetchone()
    if not row or (email and row["email"] != email) or (row["reset_expires"] or 0) < int(time.time()):
        return jsonify({"ok": False, "error": "Invalid or expired reset link"}), 400
    pw_hash, salt = hash_password(new_password)
    db.execute("UPDATE users SET password_hash = ?, salt = ?, reset_token = NULL, reset_expires = NULL WHERE id = ?", (pw_hash, salt, row["id"]))
    db.commit()
    return jsonify({"ok": True, "message": "Password reset successful. You can now log in."})


# ---------- Admin / Editor / Clients ----------
@app.route("/api/admin/clients", methods=["GET", "POST", "OPTIONS"])
def admin_clients():
    if not is_admin():
        return jsonify({"ok": False, "error": "admin passcode required"}), 401
    db = get_db()
    rows = db.execute("SELECT * FROM users ORDER BY created_at DESC").fetchall()
    return jsonify({"ok": True, "clients": [row_to_user(r) for r in rows], "count": len(rows)})


@app.route("/api/clients", methods=["GET", "POST", "OPTIONS"])
def clients_alias():
    # Alias for frontend that calls /api/clients
    return admin_clients()


@app.route("/api/admin/update-status", methods=["POST", "OPTIONS"])
def admin_update_status():
    if not is_admin():
        return jsonify({"ok": False, "error": "admin passcode required"}), 401
    data = get_json()
    email = (data.get("email") or "").strip().lower()
    status = data.get("status") or data.get("new_status") or ""
    if not email or not status:
        return jsonify({"ok": False, "error": "email and status required"}), 400
    db = get_db()
    db.execute("UPDATE users SET status = ? WHERE email = ?", (status, email))
    db.commit()
    row = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    return jsonify({"ok": True, "user": row_to_user(row)})


@app.route("/api/admin/update-balances", methods=["POST", "OPTIONS"])
def admin_update_balances():
    if not is_admin():
        return jsonify({"ok": False, "error": "admin passcode required"}), 401
    data = get_json()
    email = (data.get("email") or "").strip().lower()
    if not email:
        return jsonify({"ok": False, "error": "email required"}), 400
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if not row:
        return jsonify({"ok": False, "error": "User not found"}), 404
    # Only update fields that were sent
    updates = {}
    for field in ["balance", "profit", "deposit_total", "withdrawal_total", "status", "account_type", "name"]:
        if field in data and data[field] is not None:
            updates[field] = data[field]
    if updates:
        sets = ", ".join([f"{k} = ?" for k in updates.keys()])
        db.execute(f"UPDATE users SET {sets} WHERE email = ?", (*updates.values(), email))
        db.commit()
    row = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    return jsonify({"ok": True, "user": row_to_user(row)})


@app.route("/api/admin/delete-user", methods=["POST", "OPTIONS"])
def admin_delete_user():
    if not is_admin():
        return jsonify({"ok": False, "error": "admin passcode required"}), 401
    data = get_json()
    email = (data.get("email") or "").strip().lower()
    db = get_db()
    db.execute("DELETE FROM users WHERE email = ?", (email,))
    db.commit()
    return jsonify({"ok": True, "message": "User deleted"})


# ---------- Collection / Site Content (for editor) ----------
@app.route("/api/collection/<name>", methods=["GET", "POST", "OPTIONS"])
def collection(name):
    db = get_db()
    if request.method == "GET":
        row = db.execute("SELECT value FROM site_content WHERE key = ?", (name,)).fetchone()
        if not row:
            return jsonify({"ok": True, "key": name, "value": None})
        try:
            val = json.loads(row["value"])
        except Exception:
            val = row["value"]
        return jsonify({"ok": True, "key": name, "value": val})
    # POST = save, admin only
    if not is_admin():
        return jsonify({"ok": False, "error": "admin passcode required"}), 401
    data = get_json()
    value = data.get("value", data)
    val_str = json.dumps(value) if not isinstance(value, str) else value
    db.execute("INSERT OR REPLACE INTO site_content (key, value, updated_at) VALUES (?, ?, ?)",
               (name, val_str, datetime.utcnow().isoformat()))
    db.commit()
    return jsonify({"ok": True, "key": name, "value": value})


# ---------- Test email ----------
@app.route("/api/test-email", methods=["GET", "POST", "OPTIONS"])
def test_email():
    if not is_admin():
        return jsonify({"ok": False, "error": "admin passcode required"}), 401
    data = get_json()
    to_email = data.get("to") or data.get("email") or SUPPORT_EMAIL
    result = send_email(to_email, "Cape Oreo Test Email - Gmail SMTP is working",
                        "<h2>SMTP Test Successful</h2><p>If you see this, Gmail SMTP is working from Render.</p>")
    return jsonify({"ok": result.get("ok", False), "result": result, "smtp_host": SMTP_HOST, "smtp_user": SMTP_USER})


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=False)
