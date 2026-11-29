"""
Cape Oreo Investing - Backend v2 (PRODUCTION READY, FREE HOSTING)
API-only backend for Cloudflare Workers frontend.
Python + PyJWT + SQLite - no Flask/Django.
Endpoints: GET /api/health, GET /api/auth/me, POST /api/auth/register/login/logout/resend/forgot/reset, GET /verify-email.html
Free hosting: Render Free Web Service (see README.txt)
"""
import os, json, sqlite3, hashlib, hmac, secrets, time, random, string
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlparse, parse_qs
from datetime import datetime, timedelta, timezone
try:
    import jwt
except ImportError:
    raise SystemExit("Missing PyJWT. Run: pip install -r requirements.txt")

PORT = int(os.environ.get("PORT", "3000"))
JWT_SECRET = os.environ.get("JWT_SECRET", "DEV-ONLY-CHANGE-ME-IN-PRODUCTION")
FRONTEND_URL = os.environ.get("FRONTEND_URL", "https://capeoreoinveting.redlightadammcinnis.workers.dev").rstrip("/")
ALLOWED_ORIGINS = [o.strip().rstrip("/") for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()]
ALLOWED_ORIGINS.append(FRONTEND_URL)
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "1") == "1"
ALLOW_DEMO = os.environ.get("ALLOW_DEMO", "0") == "1"
DB_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "cape_oreo.db")
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def gen_referral():
    return "CAPE-" + "".join(random.choices(string.ascii_uppercase + string.digits, k=6))

def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310000).hex()

def verify_password(password, salt_hex, expected_hex):
    return hmac.compare_digest(hash_password(password, bytes.fromhex(salt_hex)), expected_hex)

def init_db():
    conn = get_db()
    conn.execute("""CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, salt TEXT NOT NULL, email_verified INTEGER DEFAULT 0, verification_token TEXT, reset_token TEXT, reset_expires INTEGER, referral_code TEXT, created_at INTEGER NOT NULL)""")
    cols = [r[1] for r in conn.execute("PRAGMA table_info(users)")]
    if "referral_code" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN referral_code TEXT")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)")
    conn.commit()
    for r in conn.execute("SELECT id FROM users WHERE referral_code IS NULL OR referral_code=''").fetchall():
        conn.execute("UPDATE users SET referral_code=? WHERE id=?", (gen_referral(), r["id"]))
    conn.commit()
    if ALLOW_DEMO:
        row = conn.execute("SELECT id FROM users WHERE email=?", ("demo@capeoreo.com",)).fetchone()
        if not row:
            salt = secrets.token_bytes(16)
            conn.execute("INSERT INTO users (name,email,password_hash,salt,email_verified,referral_code,created_at) VALUES (?,?,?,?,1,?,?)", ("Demo User", "demo@capeoreo.com", hash_password("demo1234", salt), salt.hex(), gen_referral(), int(time.time())))
            conn.commit()
    else:
        conn.execute("DELETE FROM users WHERE email=?", ("demo@capeoreo.com",))
        conn.commit()
    conn.close()

def make_jwt(user_id, email):
    exp = datetime.now(timezone.utc) + timedelta(days=7)
    return jwt.encode({"sub": str(user_id), "email": email, "exp": exp}, JWT_SECRET, algorithm="HS256")

def decode_jwt(token):
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except Exception:
        return None

def send_email(to, subject, link):
    print(f"\n[EMAIL] To: {to}\n[EMAIL] Subject: {subject}\n[EMAIL] Link: {link}\n")
    return link

def public_user(row):
    return {"id": row["id"], "name": row["name"], "email": row["email"], "emailVerified": bool(row["email_verified"]), "referralCode": row["referral_code"], "createdAt": row["created_at"]}

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): print(f"[{self.command}] {self.path}")
    def _cors_origin(self):
        origin = (self.headers.get("Origin") or "").rstrip("/")
        if origin in ALLOWED_ORIGINS:
            return origin
        if origin.endswith(".workers.dev") or "capeoreo" in origin:
            return origin
        return ALLOWED_ORIGINS[0] if ALLOWED_ORIGINS else "*"
    def _send(self, status, body, ctype="application/json", cookie=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", self._cors_origin())
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Vary", "Origin")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)
    def _json(self):
        try:
            ln = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(ln) if ln else b"{}"
            return json.loads(raw.decode() or "{}")
        except Exception:
            return {}
    def _user_from_cookie(self):
        cookie = SimpleCookie(self.headers.get("Cookie") or "")
        morsel = cookie.get("cape_oreo_token")
        if not morsel: return None
        payload = decode_jwt(morsel.value)
        if not payload: return None
        conn = get_db()
        row = conn.execute("SELECT * FROM users WHERE id=?", (int(payload["sub"]),)).fetchone()
        conn.close()
        return row
    def _set_cookie(self, token):
        secure = "; Secure" if COOKIE_SECURE else ""
        return f"cape_oreo_token={token}; HttpOnly; Path=/; Max-Age={7*24*3600}; SameSite=None{secure}"
    def _clear_cookie(self):
        secure = "; Secure" if COOKIE_SECURE else ""
        return f"cape_oreo_token=; HttpOnly; Path=/; Max-Age=0; SameSite=None{secure}"
    def do_OPTIONS(self):
        self._send(204, "")
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        if path in ("/", "/api/health"):
            return self._send(200, json.dumps({"success": True, "status": "ok", "frontend": FRONTEND_URL}))
        if path == "/verify-email.html":
            token = qs.get("token", [""])[0]
            conn = get_db()
            row = conn.execute("SELECT * FROM users WHERE verification_token=?", (token,)).fetchone()
            if row:
                conn.execute("UPDATE users SET email_verified=1, verification_token=NULL WHERE id=?", (row["id"],))
                conn.commit()
                msg = f"Email verified for {row['email']}. You can now sign in."
            else:
                msg = "Invalid or expired verification link."
            conn.close()
            html = f"<!DOCTYPE html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Verify Email - Cape Oreo</title><style>body{{font-family:system-ui;background:#020617;color:#fff;display:flex;justify-content:center;padding:40px}} .card{{background:#fff;color:#0f172a;padding:28px;border-radius:20px;max-width:480px}}</style></head><body><div class='card'><h1>Email verification</h1><p>{msg}</p><p><a href='{FRONTEND_URL}'>Go to Cape Oreo</a></p></div></body></html>"
            return self._send(200, html, "text/html")
        if path == "/api/auth/me":
            row = self._user_from_cookie()
            if not row:
                return self._send(401, json.dumps({"success": False, "message": "Not authenticated"}))
            return self._send(200, json.dumps({"success": True, "user": public_user(row)}))
        return self._send(404, json.dumps({"success": False, "message": "Not found"}))
    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        data = self._json()
        conn = get_db()
        try:
            if path == "/api/auth/register":
                name = (data.get("name") or "").strip()
                email = (data.get("email") or "").strip().lower()
                pw = data.get("password") or ""
                if len(name) < 2: return self._send(400, json.dumps({"success": False, "message": "Please enter your full name"}))
                if "@" not in email or "." not in email: return self._send(400, json.dumps({"success": False, "message": "Please enter a valid email"}))
                if len(pw) < 8: return self._send(400, json.dumps({"success": False, "message": "Password must be at least 8 characters"}))
                if conn.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone():
                    return self._send(400, json.dumps({"success": False, "message": "An account with this email already exists"}))
                salt = secrets.token_bytes(16)
                token = secrets.token_urlsafe(32)
                ref = gen_referral()
                conn.execute("INSERT INTO users (name,email,password_hash,salt,email_verified,verification_token,referral_code,created_at) VALUES (?,?,?,?,0,?,?,?)", (name, email, hash_password(pw, salt), salt.hex(), token, ref, int(time.time())))
                conn.commit()
                row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
                backend_base = os.environ.get("RENDER_EXTERNAL_URL", FRONTEND_URL)
                link = f"{backend_base}/verify-email.html?token={token}"
                send_email(email, "Verify your Cape Oreo email", link)
                jwt_token = make_jwt(row["id"], email)
                return self._send(200, json.dumps({"success": True, "user": public_user(row), "devLink": link}), "application/json", self._set_cookie(jwt_token))
            if path == "/api/auth/login":
                email = (data.get("email") or "").strip().lower()
                pw = data.get("password") or ""
                row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
                if not row or not verify_password(pw, row["salt"], row["password_hash"]):
                    return self._send(401, json.dumps({"success": False, "message": "Invalid email or password"}))
                jwt_token = make_jwt(row["id"], email)
                return self._send(200, json.dumps({"success": True, "user": public_user(row)}), "application/json", self._set_cookie(jwt_token))
            if path == "/api/auth/logout":
                return self._send(200, json.dumps({"success": True}), "application/json", self._clear_cookie())
            if path == "/api/auth/resend-verification":
                row = self._user_from_cookie()
                email = (data.get("email") or "").strip().lower() if not row else row["email"]
                target = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone() if email else None
                if target and not target["email_verified"]:
                    token = secrets.token_urlsafe(32)
                    conn.execute("UPDATE users SET verification_token=? WHERE id=?", (token, target["id"]))
                    conn.commit()
                    link = f"{os.environ.get('RENDER_EXTERNAL_URL', FRONTEND_URL)}/verify-email.html?token={token}"
                    send_email(email, "Verify your Cape Oreo email", link)
                    return self._send(200, json.dumps({"success": True, "message": "Verification link sent.", "devLink": link}))
                return self._send(200, json.dumps({"success": True, "message": "If an account exists, a verification link was sent."}))
            if path == "/api/auth/forgot-password":
                email = (data.get("email") or "").strip().lower()
                row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
                dev_link = None
                if row:
                    token = secrets.token_urlsafe(32)
                    exp = int(time.time()) + 3600
                    conn.execute("UPDATE users SET reset_token=?, reset_expires=? WHERE id=?", (token, exp, row["id"]))
                    conn.commit()
                    link = f"{FRONTEND_URL}/reset-password.html?token={token}"
                    send_email(email, "Reset your Cape Oreo password", link)
                    dev_link = link
                resp = {"success": True, "message": "If an account exists with that email, a reset link was sent."}
                if dev_link: resp["devLink"] = dev_link
                return self._send(200, json.dumps(resp))
            if path == "/api/auth/reset-password":
                token = data.get("token") or ""
                new_pw = data.get("newPassword") or data.get("password") or ""
                if len(new_pw) < 8:
                    return self._send(400, json.dumps({"success": False, "message": "Password must be at least 8 characters"}))
                row = conn.execute("SELECT * FROM users WHERE reset_token=?", (token,)).fetchone()
                if not row or not row["reset_expires"] or row["reset_expires"] < int(time.time()):
                    return self._send(400, json.dumps({"success": False, "message": "Invalid or expired reset link"}))
                salt = secrets.token_bytes(16)
                conn.execute("UPDATE users SET password_hash=?, salt=?, reset_token=NULL, reset_expires=NULL WHERE id=?", (hash_password(new_pw, salt), salt.hex(), row["id"]))
                conn.commit()
                return self._send(200, json.dumps({"success": True, "message": "Password updated. Please sign in."}))
            return self._send(404, json.dumps({"success": False, "message": "Not found"}))
        finally:
            conn.close()

if __name__ == "__main__":
    init_db()
    print(f"Cape Oreo backend v2 running on PORT {PORT} - frontend: {FRONTEND_URL}")
    print(f"JWT_SECRET set: {JWT_SECRET != 'DEV-ONLY-CHANGE-ME-IN-PRODUCTION'} | ALLOW_DEMO={ALLOW_DEMO} | COOKIE_SECURE={COOKIE_SECURE}")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
