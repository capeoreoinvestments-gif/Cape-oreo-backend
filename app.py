"""
Cape Oreo Investing - Backend v6 (REAL EMAIL + DEPOSITS/WITHDRAWALS + WALLETS)
API-only backend for Cloudflare Workers frontend. Python + PyJWT + SQLite.
Endpoints: /api/health, /api/email-status, /api/wallets, /api/auth/*,
 /api/deposit/request, /api/withdraw/request, /api/deposits, /api/withdrawals,
 /api/settings, /api/collection/<name>, /verify-email.html, /reset-password.html
v5 only printed emails to logs. v6 sends via Resend.
Deposits/withdrawals: step-by-step crypto flow. Bank = work in progress.
Wallets editable from Editor via /api/settings (wallets + bankDeposit) or /api/wallets.
"""
import os, json, sqlite3, hashlib, hmac, secrets, time, random, string
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlparse, parse_qs
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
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
RESEND_API_KEY = os.environ.get("RESEND_API_KEY", "").strip()
FROM_EMAIL = os.environ.get("FROM_EMAIL", "onboarding@resend.dev").strip()
FROM_NAME = os.environ.get("FROM_NAME", "Cape Oreo Investing").strip()
SUPPORT_EMAIL = os.environ.get("SUPPORT_EMAIL", "capeoreoinvestments@gmail.com").strip()
_here = os.path.dirname(os.path.abspath(__file__))
_base = os.path.dirname(_here) if os.path.basename(_here) == "server" else _here
DB_PATH = os.path.join(_base, "data", "cape_oreo.db")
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

DEFAULT_WALLETS = [
    {"id":"usdt-trc20","name":"Tether","symbol":"USDT","network":"TRON (TRC20)","address":"","enabled":True,"minDeposit":500,"note":"Send only USDT on TRON (TRC20)."},
    {"id":"usdt-erc20","name":"Tether","symbol":"USDT","network":"Ethereum (ERC20)","address":"","enabled":True,"minDeposit":500,"note":"Send only USDT on Ethereum (ERC20)."},
    {"id":"btc","name":"Bitcoin","symbol":"BTC","network":"Bitcoin","address":"","enabled":True,"minDeposit":500,"note":"Send only BTC on Bitcoin network."},
    {"id":"eth","name":"Ethereum","symbol":"ETH","network":"Ethereum (ERC20)","address":"","enabled":True,"minDeposit":500,"note":"Send only ETH on Ethereum."},
    {"id":"bnb","name":"BNB","symbol":"BNB","network":"BNB Smart Chain (BEP20)","address":"","enabled":True,"minDeposit":500,"note":"Send only BNB on BSC (BEP20)."},
    {"id":"ltc","name":"Litecoin","symbol":"LTC","network":"Litecoin","address":"","enabled":False,"minDeposit":500,"note":"Send only LTC on Litecoin."},
    {"id":"sol","name":"Solana","symbol":"SOL","network":"Solana","address":"","enabled":False,"minDeposit":500,"note":"Send only SOL on Solana."},
    {"id":"xrp","name":"XRP","symbol":"XRP","network":"XRP Ledger","address":"","enabled":False,"minDeposit":500,"note":"Send only XRP. Check memo/tag if shown."},
]
DEFAULT_BANK = {"enabled":False,"status":"work in progress","bankName":"","accountName":"","accountNumber":"","routing":"","note":"Bank deposit is still a work in progress. Please use crypto deposit for now. Bank deposit will be enabled soon."}

def init_db():
    conn = get_db()
    conn.execute("""CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, salt TEXT NOT NULL, email_verified INTEGER DEFAULT 0, verification_token TEXT, reset_token TEXT, reset_expires INTEGER, referral_code TEXT, created_at INTEGER NOT NULL)""")
    cols = [r[1] for r in conn.execute("PRAGMA table_info(users)")]
    if "referral_code" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN referral_code TEXT")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)")
    conn.execute("""CREATE TABLE IF NOT EXISTS site_settings (id INTEGER PRIMARY KEY CHECK (id=1), data TEXT NOT NULL, owner_hash TEXT, updated_at INTEGER NOT NULL)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS collections (collection TEXT NOT NULL, id TEXT NOT NULL, value TEXT NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY (collection, id))""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_collections_collection ON collections(collection)")
    conn.execute("""CREATE TABLE IF NOT EXISTS email_log (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL, kind TEXT NOT NULL, ref TEXT, sent_at INTEGER NOT NULL, resend_id TEXT, status TEXT)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_email_log ON email_log(email, kind, ref)")
    conn.execute("""CREATE TABLE IF NOT EXISTS deposits (id INTEGER PRIMARY KEY AUTOINCREMENT, ref TEXT UNIQUE NOT NULL, email TEXT NOT NULL, name TEXT, wallet_id TEXT, currency TEXT, network TEXT, amount REAL, tx_hash TEXT, note TEXT, deposit_address TEXT, status TEXT DEFAULT 'Pending', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS withdrawals (id INTEGER PRIMARY KEY AUTOINCREMENT, ref TEXT UNIQUE NOT NULL, email TEXT NOT NULL, name TEXT, wallet_id TEXT, currency TEXT, network TEXT, amount REAL, to_address TEXT, note TEXT, status TEXT DEFAULT 'Pending', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)""")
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

def get_settings_row(conn):
    try:
        return conn.execute("SELECT data, owner_hash, updated_at FROM site_settings WHERE id=1").fetchone()
    except Exception:
        return None

def get_wallets_and_bank(conn):
    row = get_settings_row(conn)
    wallets = [dict(w) for w in DEFAULT_WALLETS]
    bank = dict(DEFAULT_BANK)
    if row:
        try:
            s = json.loads(row["data"] or "{}")
            if isinstance(s.get("wallets"), list) and s.get("wallets"):
                wallets = s["wallets"]
            elif isinstance(s.get("depositWallets"), list) and s.get("depositWallets"):
                wallets = s["depositWallets"]
            if isinstance(s.get("bankDeposit"), dict):
                bank = {**DEFAULT_BANK, **s["bankDeposit"]}
            elif isinstance(s.get("site"), dict) and isinstance(s["site"].get("bankDeposit"), dict):
                bank = {**DEFAULT_BANK, **s["site"]["bankDeposit"]}
        except Exception:
            pass
    return wallets, bank

def public_user(row):
    return {"id": row["id"], "name": row["name"], "email": row["email"], "emailVerified": bool(row["email_verified"]), "referralCode": row["referral_code"], "createdAt": row["created_at"]}

# ===== EMAIL via Resend =====
def _email_html(title, name, body_html, button_text, button_link, footer_note=""):
    safe = (name or "there").replace("<","").replace(">","")
    return f"""<!DOCTYPE html><html><body style="margin:0;padding:0;background:#020617;font-family:system-ui,sans-serif;"><div style="max-width:560px;margin:0 auto;padding:24px;"><div style="background:#0f172a;border:1px solid #1e293b;border-radius:20px;padding:28px;text-align:center;"><div style="font-size:28px;font-weight:900;color:#fff;">CAPE <span style="color:#f59e0b;">OREO</span></div><div style="color:#94a3b8;font-size:12px;letter-spacing:2px;">INVESTING</div><h1 style="color:#fff;font-size:22px;margin:24px 0 8px;">{title}</h1><p style="color:#cbd5e1;font-size:15px;">Hi {safe},</p><div style="color:#cbd5e1;font-size:15px;line-height:1.6;text-align:left;">{body_html}</div><a href="{button_link}" style="display:inline-block;margin:24px 0 8px;background:#f59e0b;color:#020617;font-weight:800;text-decoration:none;padding:14px 28px;border-radius:999px;">{button_text}</a><p style="color:#64748b;font-size:12px;word-break:break-all;">If the button doesn't work, copy this link:<br><a href="{button_link}" style="color:#f59e0b;">{button_link}</a></p><p style="color:#64748b;font-size:12px;">{footer_note or "If you didn't request this, ignore this email."}<br>Questions? {SUPPORT_EMAIL}</p></div><p style="text-align:center;color:#475569;font-size:11px;">© Cape Oreo Investing</p></div></body></html>"""

def _email_text(title, name, body_text, link):
    return f"{title}\n\nHi {name or 'there'},\n\n{body_text}\n\nLink:\n{link}\n\nIf you didn't request this, ignore it.\nQuestions? {SUPPORT_EMAIL}\n\n© Cape Oreo Investing"

def send_via_resend(to, subject, html, text):
    if not RESEND_API_KEY:
        print(f"\n[EMAIL-SKIP] No RESEND_API_KEY. Would send to {to}: {subject}\n")
        return (False, "RESEND_API_KEY not set")
    payload = {"from": f"{FROM_NAME} <{FROM_EMAIL}>", "to": [to], "subject": subject, "html": html, "text": text}
    req = Request("https://api.resend.com/emails", data=json.dumps(payload).encode(), headers={"Authorization": f"Bearer {RESEND_API_KEY}", "Content-Type": "application/json"}, method="POST")
    try:
        with urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode() or "{}")
            rid = data.get("id","")
            print(f"[EMAIL-SENT] to={to} subject={subject} id={rid}")
            return (True, rid)
    except HTTPError as e:
        try: err = e.read().decode()
        except Exception: err = str(e)
        print(f"[EMAIL-FAILED] to={to} HTTP {e.code}: {err[:300]}")
        return (False, f"Resend HTTP {e.code}: {err[:300]}")
    except Exception as e:
        print(f"[EMAIL-FAILED] to={to} {e}")
        return (False, str(e)[:300])

def _log_email(conn, email, kind, ref, ok, rid):
    try:
        conn.execute("INSERT INTO email_log (email, kind, ref, sent_at, resend_id, status) VALUES (?,?,?,?,?,?)", (email.lower(), kind, ref or "", int(time.time()), rid or "", "sent" if ok else "failed"))
        conn.commit()
    except Exception as e:
        print(f"[EMAIL-LOG-FAILED] {e}")

def _already_sent(conn, email, kind, ref):
    try:
        return conn.execute("SELECT id FROM email_log WHERE email=? AND kind=? AND ref=? AND status='sent'", (email.lower(), kind, ref or "")).fetchone() is not None
    except Exception:
        return False

def send_verification_email(conn, to, name, link):
    html = _email_html("Verify your Cape Oreo email", name, "<p>Thanks for creating your Cape Oreo account. Please verify your email to activate your account and access your dashboard.</p>", "Verify My Email", link, "This link was sent when you registered.")
    text = _email_text("Verify your Cape Oreo email", name, "Thanks for creating your account. Please verify your email.", link)
    ok, rid = send_via_resend(to, "Verify your Cape Oreo email", html, text)
    _log_email(conn, to, "verification", link, ok, rid)
    return ok, rid

def send_welcome_email(conn, to, name, ref=""):
    if _already_sent(conn, to, "welcome", ref or to):
        return (True, "already-sent")
    html = _email_html("Welcome to Cape Oreo", name, "<p>Your email is now verified and your account is active.</p><p>You can now sign in, choose your level, track your portfolio, and invite friends with your referral code.</p>", "Go to My Dashboard", FRONTEND_URL, "Welcome aboard.")
    text = _email_text("Welcome to Cape Oreo", name, "Your email is verified and your account is active.", FRONTEND_URL)
    ok, rid = send_via_resend(to, "Welcome to Cape Oreo - Your account is active", html, text)
    _log_email(conn, to, "welcome", ref or to, ok, rid)
    return ok, rid

def send_reset_email(conn, to, name, link):
    html = _email_html("Reset your Cape Oreo password", name, "<p>We received a request to reset your password. Click below to set a new password. This link expires in 1 hour.</p>", "Reset My Password", link, "If you didn't request this, ignore it.")
    text = _email_text("Reset your Cape Oreo password", name, "Reset request received. Link expires in 1 hour.", link)
    ok, rid = send_via_resend(to, "Reset your Cape Oreo password", html, text)
    _log_email(conn, to, "password_reset", link, ok, rid)
    return ok, rid

def send_registration_received_email(conn, to, name, plan="", ref=""):
    if _already_sent(conn, to, "registration_received", ref or to):
        return (True, "already-sent")
    plan_line = f"<p><strong>Plan / Interest:</strong> {plan}</p>" if plan else ""
    html = _email_html("Registration received - Cape Oreo", name, f"<p>Thanks for registering. We've received your registration and our team will review it.</p>{plan_line}", "Visit Cape Oreo", FRONTEND_URL, "This confirms we received your registration form.")
    text = _email_text("Registration received - Cape Oreo", name, "Thanks for registering. We received it and will review it.", FRONTEND_URL)
    ok, rid = send_via_resend(to, "Registration received - Cape Oreo Investing", html, text)
    _log_email(conn, to, "registration_received", ref or to, ok, rid)
    return ok, rid

def send_deposit_email(conn, to, name, ref, amount, currency, network, status="received"):
    if status == "received":
        subj = f"Deposit received ({ref}) - Cape Oreo"
        body = f"<p>We received your deposit request <strong>{ref}</strong> for <strong>${amount:,.2f} in {currency} ({network})</strong>.</p><p>Status: <strong>Pending review</strong>. Our team will verify your transaction and credit your account. You will get another email once it is confirmed.</p>"
        txt = f"We received your deposit {ref} for ${amount} in {currency} ({network}). Status: Pending review."
    else:
        subj = f"Deposit {status} ({ref}) - Cape Oreo"
        body = f"<p>Your deposit <strong>{ref}</strong> is now <strong>{status}</strong>.</p>"
        txt = f"Your deposit {ref} is now {status}."
    html = _email_html("Deposit update - Cape Oreo", name, body, "Go to My Dashboard", FRONTEND_URL)
    text = _email_text("Deposit update - Cape Oreo", name, txt, FRONTEND_URL)
    ok, rid = send_via_resend(to, subj, html, text)
    _log_email(conn, to, f"deposit_{status}", ref, ok, rid)
    # Also alert support so owner sees it without opening dashboard
    try:
        if SUPPORT_EMAIL and SUPPORT_EMAIL.lower() != to.lower():
            send_via_resend(SUPPORT_EMAIL, f"New deposit {ref} - {to} - ${amount} {currency}", _email_html("New deposit request", "Cape Oreo Team", f"<p>New deposit: {ref}<br>User: {to} ({name})<br>Amount: ${amount} {currency} ({network})<br>Status: Pending</p>", "Open Dashboard", FRONTEND_URL), f"New deposit {ref} from {to} ${amount} {currency}")
    except Exception as e:
        print(f"[DEPOSIT-ALERT-FAILED] {e}")
    return ok, rid

def send_withdraw_email(conn, to, name, ref, amount, currency, to_addr, status="requested"):
    if status == "requested":
        subj = f"Withdrawal requested ({ref}) - Cape Oreo"
        body = f"<p>We received your withdrawal request <strong>{ref}</strong> for <strong>${amount:,.2f} in {currency}</strong> to <strong>{to_addr}</strong>.</p><p>Status: <strong>Pending review</strong>. You will get another email once it is processed.</p><p>If you did not request this, contact us immediately at {SUPPORT_EMAIL}.</p>"
        txt = f"We received your withdrawal {ref} for ${amount} {currency} to {to_addr}. Pending."
    else:
        subj = f"Withdrawal {status} ({ref}) - Cape Oreo"
        body = f"<p>Your withdrawal <strong>{ref}</strong> is now <strong>{status}</strong>.</p>"
        txt = f"Your withdrawal {ref} is now {status}."
    html = _email_html("Withdrawal update - Cape Oreo", name, body, "Go to My Dashboard", FRONTEND_URL)
    text = _email_text("Withdrawal update - Cape Oreo", name, txt, FRONTEND_URL)
    ok, rid = send_via_resend(to, subj, html, text)
    _log_email(conn, to, f"withdraw_{status}", ref, ok, rid)
    try:
        if SUPPORT_EMAIL and SUPPORT_EMAIL.lower() != to.lower():
            send_via_resend(SUPPORT_EMAIL, f"New withdrawal {ref} - {to} - ${amount} {currency}", _email_html("New withdrawal request", "Cape Oreo Team", f"<p>New withdrawal: {ref}<br>User: {to} ({name})<br>Amount: ${amount} {currency}<br>To: {to_addr}<br>Status: Pending</p>", "Open Dashboard", FRONTEND_URL), f"New withdrawal {ref} from {to} ${amount} {currency} to {to_addr}")
    except Exception as e:
        print(f"[WITHDRAW-ALERT-FAILED] {e}")
    return ok, rid

def send_email(to, subject, link):
    html = _email_html(subject, "", "<p>Please open the link below to continue.</p>", "Continue", link)
    text = _email_text(subject, "", "Please open the link below.", link)
    ok, rid = send_via_resend(to, subject, html, text)
    print(f"[EMAIL] To: {to} Subject: {subject} Link: {link} sent={ok}")
    return link

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): print(f"[{self.command}] {self.path}")
    def _cors_origin(self):
        origin = (self.headers.get("Origin") or "").rstrip("/")
        if origin in ALLOWED_ORIGINS: return origin
        if origin.endswith(".workers.dev") or "capeoreo" in origin: return origin
        return ALLOWED_ORIGINS[0] if ALLOWED_ORIGINS else "*"
    def _send(self, status, body, ctype="application/json", cookie=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", self._cors_origin())
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Owner-Hash")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.send_header("Vary", "Origin")
        if cookie: self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)
    def _json(self):
        try:
            ln = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(ln) if ln else b"{}"
            return json.loads(raw.decode() or "{}")
        except Exception: return {}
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
    def do_OPTIONS(self): self._send(204, "")
    def do_GET(self):
        parsed = urlparse(self.path); path = parsed.path; qs = parse_qs(parsed.query)
        if path in ("/", "/api/health"):
            return self._send(200, json.dumps({"success": True, "status": "ok", "frontend": FRONTEND_URL, "emailConfigured": bool(RESEND_API_KEY), "fromEmail": FROM_EMAIL}))
        if path == "/api/email-status":
            return self._send(200, json.dumps({"success": True, "emailConfigured": bool(RESEND_API_KEY), "fromEmail": FROM_EMAIL, "fromName": FROM_NAME, "provider": "Resend", "note": "If false, set RESEND_API_KEY in Render. If fromEmail is onboarding@resend.dev, Resend only delivers to your own Resend account email - verify your domain for real investors."}))
        if path == "/api/wallets":
            conn = get_db()
            try:
                wallets, bank = get_wallets_and_bank(conn)
                public = []
                for w in wallets:
                    public.append({"id": w.get("id"), "name": w.get("name"), "symbol": w.get("symbol"), "network": w.get("network"), "address": w.get("address",""), "enabled": bool(w.get("enabled", True)), "minDeposit": w.get("minDeposit", 500), "note": w.get("note","")})
                return self._send(200, json.dumps({"success": True, "wallets": public, "bankDeposit": bank}))
            finally: conn.close()
        if path == "/verify-email.html":
            token = qs.get("token", [""])[0]
            conn = get_db()
            try:
                row = conn.execute("SELECT * FROM users WHERE verification_token=?", (token,)).fetchone()
                if row:
                    conn.execute("UPDATE users SET email_verified=1, verification_token=NULL WHERE id=?", (row["id"],)); conn.commit()
                    msg = f"Email verified for {row['email']}. You can now sign in."
                    try: send_welcome_email(conn, row["email"], row["name"], ref=row["email"])
                    except Exception as e: print(f"[WELCOME-FAILED] {e}")
                else: msg = "Invalid or expired verification link."
            finally: conn.close()
            html = f"<!DOCTYPE html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Verify Email - Cape Oreo</title><style>body{{font-family:system-ui;background:#020617;color:#fff;display:flex;justify-content:center;padding:40px}} .card{{background:#fff;color:#0f172a;padding:28px;border-radius:20px;max-width:480px}}</style></head><body><div class='card'><h1>Email verification</h1><p>{msg}</p><p><a href='{FRONTEND_URL}'>Go to Cape Oreo</a></p></div></body></html>"
            return self._send(200, html, "text/html")
        if path == "/reset-password.html":
            token = qs.get("token", [""])[0]
            html = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Reset Password - Cape Oreo</title><style>body{{font-family:system-ui;background:#020617;color:#fff;display:flex;justify-content:center;padding:40px}} .card{{background:#fff;color:#0f172a;padding:28px;border-radius:20px;max-width:480px;width:100%}} input{{width:100%;padding:12px;margin:8px 0;border:1px solid #cbd5e1;border-radius:10px;box-sizing:border-box}} button{{width:100%;padding:12px;background:#f59e0b;border:0;border-radius:10px;font-weight:800;cursor:pointer}} #msg{{margin-top:12px;font-size:14px}}</style></head><body><div class='card'><h1>Reset your password</h1><p>Enter a new password (at least 8 characters).</p><input id='pw' type='password' placeholder='New password'><input id='pw2' type='password' placeholder='Confirm'><button onclick='go()'>Update password</button><div id='msg'></div><p><a href='{FRONTEND_URL}'>Back to Cape Oreo</a></p></div><script>async function go(){{const a=document.getElementById('pw').value;const b=document.getElementById('pw2').value;const m=document.getElementById('msg');if(a!==b){{m.textContent='Passwords do not match.';return}}if(a.length<8){{m.textContent='Password must be at least 8 characters.';return}}m.textContent='Updating...';try{{const r=await fetch('/api/auth/reset-password',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{token:'{token}',newPassword:a}})}});const j=await r.json();m.textContent=j.message||(j.success?'Password updated. Please sign in.':'Failed.');}}catch(e){{m.textContent='Network error.';}}}}</script></body></html>"""
            return self._send(200, html, "text/html")
        if path == "/api/settings":
            conn = get_db()
            try:
                row = conn.execute("SELECT data, owner_hash, updated_at FROM site_settings WHERE id=1").fetchone()
                if not row: return self._send(200, json.dumps({"success": True, "settings": None, "updatedAt": None}))
                try:
                    settings = json.loads(row["data"])
                    if isinstance(settings, dict):
                        if isinstance(settings.get("site"), dict): settings["site"]["allowNewRegistrations"] = True
                        if "allowNewRegistrations" in settings: settings["allowNewRegistrations"] = True
                        if "wallets" not in settings and "depositWallets" not in settings:
                            w,b = get_wallets_and_bank(conn); settings["wallets"] = w; settings["bankDeposit"] = b
                except Exception: settings = None
                return self._send(200, json.dumps({"success": True, "settings": settings, "updatedAt": row["updated_at"]}))
            finally: conn.close()
        if path == "/api/auth/me":
            row = self._user_from_cookie()
            if not row: return self._send(401, json.dumps({"success": False, "message": "Not authenticated"}))
            return self._send(200, json.dumps({"success": True, "user": public_user(row)}))
        if path in ("/api/deposits", "/api/withdrawals"):
            conn = get_db()
            try:
                email_q = (qs.get("email", [""])[0] or "").strip().lower()
                user_row = self._user_from_cookie()
                if user_row: email_q = user_row["email"]
                table = "deposits" if path == "/api/deposits" else "withdrawals"
                if email_q:
                    rows = conn.execute(f"SELECT * FROM {table} WHERE email=? ORDER BY created_at DESC", (email_q,)).fetchall()
                else:
                    rows = conn.execute(f"SELECT * FROM {table} ORDER BY created_at DESC LIMIT 200").fetchall()
                out = []
                for r in rows:
                    d = dict(r)
                    out.append(d)
                return self._send(200, json.dumps({"success": True, "records": out}))
            finally: conn.close()
        if path.startswith("/api/collection/"):
            parts = path.split("/")
            if len(parts) == 4 and parts[3]:
                cname = parts[3]
                allowed = {"cape-oreo-terminal-accounts","cape-oreo-registrations","cape-oreo-referrals","cape-oreo-contact-messages","cape-oreo-kyc","cape-oreo-transactions","cape-oreo-session","cape-oreo-visitor-view","cape-oreo-deposits","cape-oreo-withdrawals"}
                if cname not in allowed: return self._send(400, json.dumps({"success": False, "message": "collection not allowed"}))
                conn = get_db()
                try:
                    rows = conn.execute("SELECT id, value FROM collections WHERE collection=? ORDER BY updated_at ASC", (cname,)).fetchall()
                    recs = []
                    for r in rows:
                        try: v = json.loads(r["value"])
                        except Exception: v = {}
                        recs.append({"id": r["id"], "value": v})
                    return self._send(200, json.dumps({"success": True, "records": recs}))
                finally: conn.close()
        return self._send(404, json.dumps({"success": False, "message": "Not found"}))
    def do_DELETE(self):
        parsed = urlparse(self.path); path = parsed.path; conn = get_db()
        try:
            if path.startswith("/api/collection/"):
                parts = path.split("/")
                if len(parts) == 5 and parts[3] and parts[4]:
                    cname = parts[3]; rid = parts[4]
                    allowed = {"cape-oreo-terminal-accounts","cape-oreo-registrations","cape-oreo-referrals","cape-oreo-contact-messages","cape-oreo-kyc","cape-oreo-transactions","cape-oreo-session","cape-oreo-visitor-view","cape-oreo-deposits","cape-oreo-withdrawals"}
                    if cname not in allowed: return self._send(400, json.dumps({"success": False, "message": "collection not allowed"}))
                    conn.execute("DELETE FROM collections WHERE collection=? AND id=?", (cname, rid)); conn.commit()
                    return self._send(200, json.dumps({"success": True, "deleted": True}))
            return self._send(404, json.dumps({"success": False, "message": "Not found"}))
        finally: conn.close()
    def do_POST(self):
        parsed = urlparse(self.path); path = parsed.path; data = self._json(); conn = get_db()
        try:
            if path == "/api/auth/register":
                name = (data.get("name") or "").strip(); email = (data.get("email") or "").strip().lower(); pw = data.get("password") or ""
                if len(name) < 2: return self._send(400, json.dumps({"success": False, "message": "Please enter your full name"}))
                if "@" not in email or "." not in email: return self._send(400, json.dumps({"success": False, "message": "Please enter a valid email"}))
                if len(pw) < 8: return self._send(400, json.dumps({"success": False, "message": "Password must be at least 8 characters"}))
                if conn.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone():
                    return self._send(400, json.dumps({"success": False, "message": "An account with this email already exists"}))
                salt = secrets.token_bytes(16); token = secrets.token_urlsafe(32); ref = gen_referral()
                conn.execute("INSERT INTO users (name,email,password_hash,salt,email_verified,verification_token,referral_code,created_at) VALUES (?,?,?,?,0,?,?,?)", (name, email, hash_password(pw, salt), salt.hex(), token, ref, int(time.time()))); conn.commit()
                row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
                link = f"{os.environ.get('RENDER_EXTERNAL_URL', FRONTEND_URL)}/verify-email.html?token={token}"
                try: email_ok, email_err = send_verification_email(conn, email, name, link)
                except Exception as e: email_ok, email_err = False, str(e)
                jwt_token = make_jwt(row["id"], email)
                resp = {"success": True, "user": public_user(row), "devLink": link, "emailSent": bool(email_ok)}
                if not email_ok: resp["emailError"] = email_err; resp["emailNote"] = "Account created, but verification email could not be sent. Use devLink or check RESEND_API_KEY."
                return self._send(200, json.dumps(resp), "application/json", self._set_cookie(jwt_token))
            if path == "/api/auth/login":
                email = (data.get("email") or "").strip().lower(); pw = data.get("password") or ""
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
                    conn.execute("UPDATE users SET verification_token=? WHERE id=?", (token, target["id"])); conn.commit()
                    link = f"{os.environ.get('RENDER_EXTERNAL_URL', FRONTEND_URL)}/verify-email.html?token={token}"
                    try: email_ok, _ = send_verification_email(conn, email, target["name"], link)
                    except Exception: email_ok = False
                    return self._send(200, json.dumps({"success": True, "message": "Verification link sent.", "devLink": link, "emailSent": bool(email_ok)}))
                return self._send(200, json.dumps({"success": True, "message": "If an account exists, a verification link was sent."}))
            if path == "/api/auth/forgot-password":
                email = (data.get("email") or "").strip().lower()
                row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
                dev_link = None; email_ok = False
                if row:
                    token = secrets.token_urlsafe(32); exp = int(time.time()) + 3600
                    conn.execute("UPDATE users SET reset_token=?, reset_expires=? WHERE id=?", (token, exp, row["id"])); conn.commit()
                    link = f"{os.environ.get('RENDER_EXTERNAL_URL', FRONTEND_URL)}/reset-password.html?token={token}"
                    try: email_ok, _ = send_reset_email(conn, email, row["name"], link)
                    except Exception: email_ok = False
                    dev_link = link
                resp = {"success": True, "message": "If an account exists with that email, a reset link was sent.", "emailSent": bool(email_ok)}
                if dev_link: resp["devLink"] = dev_link
                return self._send(200, json.dumps(resp))
            if path == "/api/auth/reset-password":
                token = data.get("token") or ""; new_pw = data.get("newPassword") or data.get("password") or ""
                if len(new_pw) < 8: return self._send(400, json.dumps({"success": False, "message": "Password must be at least 8 characters"}))
                row = conn.execute("SELECT * FROM users WHERE reset_token=?", (token,)).fetchone()
                if not row or not row["reset_expires"] or row["reset_expires"] < int(time.time()):
                    return self._send(400, json.dumps({"success": False, "message": "Invalid or expired reset link"}))
                salt = secrets.token_bytes(16)
                conn.execute("UPDATE users SET password_hash=?, salt=?, reset_token=NULL, reset_expires=NULL WHERE id=?", (hash_password(new_pw, salt), salt.hex(), row["id"])); conn.commit()
                return self._send(200, json.dumps({"success": True, "message": "Password updated. Please sign in."}))
            # ---- WALLETS (Editor) ----
            if path == "/api/wallets":
                owner_hash = (data.get("ownerHash") or data.get("owner_hash") or "").strip() or (self.headers.get("X-Owner-Hash") or "").strip()
                wallets = data.get("wallets") or data.get("depositWallets")
                bank = data.get("bankDeposit")
                if not isinstance(wallets, list): return self._send(400, json.dumps({"success": False, "message": "wallets must be a list"}))
                if not owner_hash: return self._send(400, json.dumps({"success": False, "message": "ownerHash required"}))
                row = conn.execute("SELECT data, owner_hash FROM site_settings WHERE id=1").fetchone()
                if row and row["owner_hash"] and row["owner_hash"] != owner_hash:
                    return self._send(403, json.dumps({"success": False, "message": "Owner passcode does not match"}))
                try: settings = json.loads(row["data"]) if row else {}
                except Exception: settings = {}
                if not isinstance(settings, dict): settings = {}
                settings["wallets"] = wallets; settings["depositWallets"] = wallets
                if isinstance(bank, dict): settings["bankDeposit"] = {**DEFAULT_BANK, **bank}
                now = int(time.time())
                if row: conn.execute("UPDATE site_settings SET data=?, owner_hash=?, updated_at=? WHERE id=1", (json.dumps(settings), owner_hash, now))
                else: conn.execute("INSERT INTO site_settings (id, data, owner_hash, updated_at) VALUES (1, ?, ?, ?)", (json.dumps(settings), owner_hash, now))
                conn.commit()
                return self._send(200, json.dumps({"success": True, "message": "Wallets saved", "wallets": wallets, "bankDeposit": settings.get("bankDeposit", DEFAULT_BANK)}))
            # ---- DEPOSIT ----
            if path in ("/api/deposit/request", "/api/deposits"):
                user_row = self._user_from_cookie()
                email = (data.get("email") or "").strip().lower() or (user_row["email"] if user_row else "")
                name = (data.get("name") or "").strip() or (user_row["name"] if user_row else "Investor")
                wallet_id = (data.get("walletId") or data.get("wallet_id") or "").strip()
                currency = (data.get("currency") or data.get("symbol") or "").strip().upper()
                try: amount = float(data.get("amount") or 0)
                except Exception: amount = 0
                tx_hash = (data.get("txHash") or data.get("tx_hash") or data.get("transactionHash") or "").strip()
                note = (data.get("note") or "").strip()
                if not email or "@" not in email: return self._send(400, json.dumps({"success": False, "message": "Email required. Please sign in first."}))
                if amount < 10: return self._send(400, json.dumps({"success": False, "message": "Minimum deposit is $10."}))
                wallets, bank = get_wallets_and_bank(conn)
                wallet = next((w for w in wallets if w.get("id")==wallet_id), None)
                if not wallet and currency:
                    wallet = next((w for w in wallets if (w.get("symbol","").upper()==currency)), None)
                if not wallet: return self._send(400, json.dumps({"success": False, "message": "Please choose a crypto currency."}))
                if not wallet.get("enabled", True): return self._send(400, json.dumps({"success": False, "message": "This currency is currently disabled."}))
                if not wallet.get("address"): return self._send(400, json.dumps({"success": False, "message": "Deposit address for this currency is not set yet. Please contact support or try another currency."}))
                if not tx_hash: return self._send(400, json.dumps({"success": False, "message": "Please enter your transaction hash / TX ID after you send. This proves you sent it."}))
                ref = "CO-DEP-" + "".join(random.choices(string.digits, k=8))
                now = int(time.time())
                conn.execute("INSERT INTO deposits (ref, email, name, wallet_id, currency, network, amount, tx_hash, note, deposit_address, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?, 'Pending', ?, ?)", (ref, email, name, wallet.get("id"), wallet.get("symbol"), wallet.get("network"), amount, tx_hash, note, wallet.get("address"), now, now))
                # Mirror to collections so existing dashboard transaction list shows it
                val = {"amount": f"+${amount:,.0f}", "amountNum": amount, "currency": wallet.get("symbol"), "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"), "detail": f"Deposit via {wallet.get('symbol')} ({wallet.get('network')}) • TX {tx_hash[:12]}... • {note or 'No note'}", "email": email, "method": "Crypto Wallet", "reference": ref, "status": "Pending", "type": "Deposit", "txHash": tx_hash, "depositAddress": wallet.get("address")}
                conn.execute("INSERT INTO collections (collection, id, value, updated_at) VALUES ('cape-oreo-transactions', ?, ?, ?) ON CONFLICT(collection, id) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at", (ref, json.dumps(val), now))
                conn.execute("INSERT INTO collections (collection, id, value, updated_at) VALUES ('cape-oreo-deposits', ?, ?, ?) ON CONFLICT(collection, id) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at", (ref, json.dumps(val), now))
                conn.commit()
                try: send_deposit_email(conn, email, name, ref, amount, wallet.get("symbol"), wallet.get("network"), status="received")
                except Exception as e: print(f"[DEPOSIT-EMAIL-FAILED] {e}")
                return self._send(200, json.dumps({"success": True, "message": "Deposit submitted. Pending review.", "reference": ref, "deposit": {"ref": ref, "amount": amount, "currency": wallet.get("symbol"), "network": wallet.get("network"), "txHash": tx_hash, "status": "Pending", "depositAddress": wallet.get("address")}}))
            # ---- WITHDRAW ----
            if path in ("/api/withdraw/request", "/api/withdrawals"):
                user_row = self._user_from_cookie()
                email = (data.get("email") or "").strip().lower() or (user_row["email"] if user_row else "")
                name = (data.get("name") or "").strip() or (user_row["name"] if user_row else "Investor")
                wallet_id = (data.get("walletId") or data.get("wallet_id") or "").strip()
                currency = (data.get("currency") or data.get("symbol") or "").strip().upper()
                try: amount = float(data.get("amount") or 0)
                except Exception: amount = 0
                to_addr = (data.get("toAddress") or data.get("address") or data.get("walletAddress") or "").strip()
                note = (data.get("note") or "").strip()
                if not email or "@" not in email: return self._send(400, json.dumps({"success": False, "message": "Email required. Please sign in first."}))
                if amount < 10: return self._send(400, json.dumps({"success": False, "message": "Minimum withdrawal is $10."}))
                if not to_addr or len(to_addr) < 6: return self._send(400, json.dumps({"success": False, "message": "Please enter your wallet address to receive the withdrawal."}))
                wallets, bank = get_wallets_and_bank(conn)
                wallet = next((w for w in wallets if w.get("id")==wallet_id), None)
                if not wallet and currency:
                    wallet = next((w for w in wallets if (w.get("symbol","").upper()==currency)), None)
                if not wallet: return self._send(400, json.dumps({"success": False, "message": "Please choose a crypto currency to withdraw."}))
                ref = "CO-WD-" + "".join(random.choices(string.digits, k=8))
                now = int(time.time())
                conn.execute("INSERT INTO withdrawals (ref, email, name, wallet_id, currency, network, amount, to_address, note, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?, 'Pending', ?, ?)", (ref, email, name, wallet.get("id"), wallet.get("symbol"), wallet.get("network"), amount, to_addr, note, now, now))
                val = {"amount": f"-${amount:,.0f}", "amountNum": amount, "currency": wallet.get("symbol"), "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"), "detail": f"Withdrawal via {wallet.get('symbol')} to {to_addr[:12]}... • {note or 'No note'}", "email": email, "method": "Crypto Wallet", "reference": ref, "status": "Pending", "type": "Withdrawal", "toAddress": to_addr}
                conn.execute("INSERT INTO collections (collection, id, value, updated_at) VALUES ('cape-oreo-transactions', ?, ?, ?) ON CONFLICT(collection, id) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at", (ref, json.dumps(val), now))
                conn.execute("INSERT INTO collections (collection, id, value, updated_at) VALUES ('cape-oreo-withdrawals', ?, ?, ?) ON CONFLICT(collection, id) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at", (ref, json.dumps(val), now))
                conn.commit()
                try: send_withdraw_email(conn, email, name, ref, amount, wallet.get("symbol"), to_addr, status="requested")
                except Exception as e: print(f"[WITHDRAW-EMAIL-FAILED] {e}")
                return self._send(200, json.dumps({"success": True, "message": "Withdrawal requested. Pending review.", "reference": ref, "withdrawal": {"ref": ref, "amount": amount, "currency": wallet.get("symbol"), "network": wallet.get("network"), "toAddress": to_addr, "status": "Pending"}}))
            # ---- OWNER: update deposit/withdraw status ----
            if path in ("/api/deposit/status", "/api/withdraw/status"):
                owner_hash = (data.get("ownerHash") or "").strip() or (self.headers.get("X-Owner-Hash") or "").strip()
                ref = (data.get("reference") or data.get("ref") or "").strip()
                status = (data.get("status") or "").strip()
                if status not in ("Pending","Confirmed","Approved","Rejected","Paid","Completed"): return self._send(400, json.dumps({"success": False, "message": "Invalid status"}))
                if not owner_hash: return self._send(400, json.dumps({"success": False, "message": "ownerHash required"}))
                srow = conn.execute("SELECT owner_hash FROM site_settings WHERE id=1").fetchone()
                if srow and srow["owner_hash"] and srow["owner_hash"] != owner_hash: return self._send(403, json.dumps({"success": False, "message": "Owner passcode does not match"}))
                is_dep = path.startswith("/api/deposit")
                table = "deposits" if is_dep else "withdrawals"
                row = conn.execute(f"SELECT * FROM {table} WHERE ref=?", (ref,)).fetchone()
                if not row: return self._send(404, json.dumps({"success": False, "message": "Reference not found"}))
                conn.execute(f"UPDATE {table} SET status=?, updated_at=? WHERE ref=?", (status, int(time.time()), ref))
                # Mirror status to collections
                try:
                    crow = conn.execute("SELECT value FROM collections WHERE collection='cape-oreo-transactions' AND id=?", (ref,)).fetchone()
                    if crow:
                        v = json.loads(crow["value"]); v["status"] = status
                        conn.execute("UPDATE collections SET value=?, updated_at=? WHERE collection='cape-oreo-transactions' AND id=?", (json.dumps(v), int(time.time()), ref))
                except Exception: pass
                conn.commit()
                # Email user about status change
                try:
                    if is_dep: send_deposit_email(conn, row["email"], row["name"], ref, row["amount"], row["currency"], row["network"], status=status)
                    else: send_withdraw_email(conn, row["email"], row["name"], ref, row["amount"], row["currency"], row["to_address"], status=status)
                except Exception as e: print(f"[STATUS-EMAIL-FAILED] {e}")
                return self._send(200, json.dumps({"success": True, "message": f"{ref} -> {status}"}))
            if path == "/api/settings":
                settings = data.get("settings")
                owner_hash = (data.get("ownerHash") or data.get("owner_hash") or "").strip()
                hdr = (self.headers.get("X-Owner-Hash") or "").strip()
                if hdr and not owner_hash: owner_hash = hdr
                if not isinstance(settings, dict): return self._send(400, json.dumps({"success": False, "message": "settings must be an object"}))
                if not owner_hash: return self._send(400, json.dumps({"success": False, "message": "ownerHash required"}))
                row = conn.execute("SELECT owner_hash FROM site_settings WHERE id=1").fetchone()
                if row and row["owner_hash"] and row["owner_hash"] != owner_hash:
                    return self._send(403, json.dumps({"success": False, "message": "Owner passcode does not match saved owner. Change passcode in Editor first, or clear site_settings on Render."}))
                now = int(time.time())
                if isinstance(settings, dict):
                    if isinstance(settings.get("site"), dict): settings["site"]["allowNewRegistrations"] = True
                    if "allowNewRegistrations" in settings: settings["allowNewRegistrations"] = True
                blob = json.dumps(settings)
                if row: conn.execute("UPDATE site_settings SET data=?, owner_hash=?, updated_at=? WHERE id=1", (blob, owner_hash, now))
                else: conn.execute("INSERT INTO site_settings (id, data, owner_hash, updated_at) VALUES (1, ?, ?, ?)", (blob, owner_hash, now))
                conn.commit()
                return self._send(200, json.dumps({"success": True, "message": "Settings saved", "updatedAt": now}))
            if path == "/api/settings/owner-hash":
                old_hash = (data.get("oldHash") or data.get("old_hash") or "").strip()
                new_hash = (data.get("newHash") or data.get("new_hash") or "").strip()
                if not new_hash: return self._send(400, json.dumps({"success": False, "message": "newHash required"}))
                row = conn.execute("SELECT owner_hash FROM site_settings WHERE id=1").fetchone()
                if row and row["owner_hash"]:
                    if not old_hash or old_hash != row["owner_hash"]: return self._send(403, json.dumps({"success": False, "message": "Old owner hash does not match"}))
                    conn.execute("UPDATE site_settings SET owner_hash=? WHERE id=1", (new_hash,)); conn.commit()
                else:
                    if not row: conn.execute("INSERT INTO site_settings (id, data, owner_hash, updated_at) VALUES (1, ?, ?, ?)", (json.dumps({}), new_hash, int(time.time()))); conn.commit()
                    else: conn.execute("UPDATE site_settings SET owner_hash=? WHERE id=1", (new_hash,)); conn.commit()
                return self._send(200, json.dumps({"success": True, "message": "Owner hash updated"}))
            if path.startswith("/api/collection/"):
                parts = path.split("/")
                if len(parts) == 4 and parts[3]:
                    cname = parts[3]
                    allowed = {"cape-oreo-terminal-accounts","cape-oreo-registrations","cape-oreo-referrals","cape-oreo-contact-messages","cape-oreo-kyc","cape-oreo-transactions","cape-oreo-session","cape-oreo-visitor-view","cape-oreo-deposits","cape-oreo-withdrawals"}
                    if cname not in allowed: return self._send(400, json.dumps({"success": False, "message": "collection not allowed"}))
                    now = int(time.time())
                    recs = data.get("records")
                    if isinstance(recs, list):
                        sent = 0
                        for rec in recs:
                            rid = str(rec.get("id") or "")
                            if not rid: continue
                            val = rec.get("value") or {}
                            conn.execute("INSERT INTO collections (collection, id, value, updated_at) VALUES (?,?,?,?) ON CONFLICT(collection, id) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at", (cname, rid, json.dumps(val), now))
                            if cname == "cape-oreo-registrations":
                                em = (val.get("email") or val.get("Email") or "").strip().lower()
                                if em and "@" in em:
                                    nm = val.get("name") or val.get("fullName") or val.get("Full Name") or "there"
                                    plan = val.get("plan") or val.get("investmentPlan") or val.get("level") or ""
                                    try:
                                        ok, _ = send_registration_received_email(conn, em, str(nm), str(plan), ref=rid)
                                        if ok: sent += 1
                                    except Exception as e: print(f"[REG-EMAIL-EXC] {e}")
                        conn.commit()
                        return self._send(200, json.dumps({"success": True, "upserted": len(recs), "confirmationEmailsSent": sent}))
                    rid = str(data.get("id") or ""); val = data.get("value")
                    if not rid or not isinstance(val, dict): return self._send(400, json.dumps({"success": False, "message": "id and value required"}))
                    conn.execute("INSERT INTO collections (collection, id, value, updated_at) VALUES (?,?,?,?) ON CONFLICT(collection, id) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at", (cname, rid, json.dumps(val), now))
                    email_sent = False
                    if cname == "cape-oreo-registrations":
                        em = (val.get("email") or val.get("Email") or "").strip().lower()
                        if em and "@" in em:
                            nm = val.get("name") or val.get("fullName") or val.get("Full Name") or "there"
                            plan = val.get("plan") or val.get("investmentPlan") or val.get("level") or ""
                            try:
                                ok, _ = send_registration_received_email(conn, em, str(nm), str(plan), ref=rid); email_sent = bool(ok)
                            except Exception as e: print(f"[REG-EMAIL-EXC] {e}")
                    conn.commit()
                    return self._send(200, json.dumps({"success": True, "id": rid, "confirmationEmailSent": email_sent}))
            return self._send(404, json.dumps({"success": False, "message": "Not found"}))
        finally: conn.close()

if __name__ == "__main__":
    init_db()
    print(f"Cape Oreo backend v6 (Resend + Deposits/Withdrawals + Wallets) on PORT {PORT} - frontend: {FRONTEND_URL}")
    print(f"JWT set: {JWT_SECRET != 'DEV-ONLY-CHANGE-ME-IN-PRODUCTION'} | ALLOW_DEMO={ALLOW_DEMO} | COOKIE_SECURE={COOKIE_SECURE}")
    print(f"EMAIL: Resend configured={bool(RESEND_API_KEY)} | from={FROM_NAME} <{FROM_EMAIL}> | support={SUPPORT_EMAIL}")
    if not RESEND_API_KEY: print("EMAIL WARNING: RESEND_API_KEY not set - emails logged only. Set it in Render -> Environment.")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
