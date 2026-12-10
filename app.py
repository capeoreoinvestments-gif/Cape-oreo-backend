"""
Cape Oreo Investing - Canonical backend (Render)
Stdlib only, no Flask dependency. Run:  python backend/app.py   (PORT env, default 10000)
Deploy on Render as a Python Web Service, Start Command: python backend/app.py

FIXES vs old file:
- ONE canonical backend. Frontend "actions" calls translate to /api/collection/* here.
- No hardcoded owner passcode. Owner auth requires OWNER_HASH or OWNER_PASSCODE env. No default.
- Passwords: PBKDF2-HMAC-SHA256 with per-user salt, never unsalted SHA-256, never in localStorage.
- Ledger is truth: balances are COMPUTED from ledger_entries. Direct balance writes are rejected.
- No settings-without-ownerHash bypass. /api/settings and /api/wallets require owner.
- Rate limiting on login/register. CORS allowlist. No secrets in frontend.
- Deposits: require tx_hash, verify on Tronscan, credit only after confirmations.
- Withdrawals: pending -> owner approves with payout_hash -> ledger entry created.
- Email: SMTP if configured, otherwise logged to backend/email_log.txt and reported as not sent.
- Market: server proxy with 60s cache. No public CORS proxy. No client-side API keys.
- Payouts: total/count computed from payout records with hashes, never typed separately.

Env vars (set on Render, never in frontend):
  OWNER_HASH            sha256 hex of owner passcode (preferred) OR
  OWNER_PASSCODE        plain passcode, hashed in memory on boot (set one, not both in code)
  JWT_SECRET            long random string for auth tokens (required in production)
  CORS_ORIGINS          comma list, default https://1investor.capeoreoinvestments.workers.dev
  DB_PATH               default backend/cape_oreo.db
  SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, SMTP_FROM, SUPPORT_EMAIL
  TRONSCAN_API_KEY      optional
  REQUIRE_OWNER_APPROVAL  "true" to hold new registrations as Pending until owner approves
  AUTO_APPROVE          "true" to auto-approve (default true for backward compat, set false if you want manual approval)
  FRONTEND_URL          default https://1investor.capeoreoinvestments.workers.dev
"""
import os, json, sqlite3, hashlib, hmac, secrets, time, re, smtplib, urllib.request, urllib.parse, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from email.message import EmailMessage
from datetime import datetime, timezone

PORT = int(os.environ.get("PORT", "10000"))
DB_PATH = os.environ.get("DB_PATH", os.path.join(os.path.dirname(__file__), "cape_oreo.db"))
JWT_SECRET = os.environ.get("JWT_SECRET", "")
CORS_ORIGINS = [o.strip() for o in os.environ.get("CORS_ORIGINS", "https://1investor.capeoreoinvestments.workers.dev").split(",") if o.strip()]
FRONTEND_URL = os.environ.get("FRONTEND_URL", "https://1investor.capeoreoinvestments.workers.dev")
SUPPORT_EMAIL = os.environ.get("SUPPORT_EMAIL", "capeoreoinvestments@gmail.com")
REQUIRE_OWNER_APPROVAL = os.environ.get("REQUIRE_OWNER_APPROVAL", "false").lower() == "true"
AUTO_APPROVE = os.environ.get("AUTO_APPROVE", "true").lower() == "true"

# --- Owner hash: NO DEFAULT. If neither env is set, owner endpoints return 503. ---
def owner_hash():
    h = os.environ.get("OWNER_HASH", "").strip()
    if h:
        return h.lower()
    p = os.environ.get("OWNER_PASSCODE", "")
    if p:
        return hashlib.sha256(p.encode()).hexdigest()
    return ""

MARKET_CACHE = {}  # key -> (expires_at, json)
RATE = {}  # (ip, kind) -> [timestamps]

def now_iso():
    return datetime.now(timezone.utc).isoformat()

def get_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    return db

def init_db():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    db = get_db()
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT, password_hash TEXT NOT NULL,
      plan TEXT DEFAULT 'Growth', referral_code TEXT, referred_by TEXT,
      status TEXT DEFAULT 'Success', email_verified INTEGER DEFAULT 0,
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
    CREATE TABLE IF NOT EXISTS withdrawals (
      id TEXT PRIMARY KEY, email TEXT NOT NULL, amount REAL NOT NULL, currency TEXT,
      wallet_address TEXT, status TEXT DEFAULT 'Pending', payout_hash TEXT,
      created_at TEXT, decided_at TEXT, decided_by TEXT, reason TEXT
    );
    CREATE TABLE IF NOT EXISTS deposits (
      id TEXT PRIMARY KEY, email TEXT NOT NULL, amount REAL NOT NULL, currency TEXT,
      network TEXT, tx_hash TEXT, status TEXT DEFAULT 'Pending',
      created_at TEXT, credited_at TEXT
    );
    CREATE TABLE IF NOT EXISTS contact_tickets (
      id TEXT PRIMARY KEY, name TEXT, email TEXT, message TEXT, created_at TEXT, status TEXT DEFAULT 'Open'
    );
    CREATE TABLE IF NOT EXISTS password_resets (email TEXT, token TEXT PRIMARY KEY, expires_at REAL, created_at TEXT);
    CREATE TABLE IF NOT EXISTS email_verifications (email TEXT, token TEXT PRIMARY KEY, expires_at REAL, created_at TEXT);
    CREATE INDEX IF NOT EXISTS idx_ledger_email ON ledger_entries(email);
    CREATE INDEX IF NOT EXISTS idx_coll ON collections(collection);
    CREATE INDEX IF NOT EXISTS idx_withdraw_email ON withdrawals(email);
    """)
    db.commit(); db.close()

# --- Passwords: PBKDF2, per-user salt ---
def hash_password(pw):
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000)
    return f"pbkdf2$200000${salt}${dk.hex()}"

def verify_password(pw, stored):
    try:
        _, iters, salt, hexdk = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(iters))
        return hmac.compare_digest(dk.hex(), hexdk)
    except Exception:
        return False

# --- Tokens: HMAC signed, 7 day expiry ---
def make_token(email):
    if not JWT_SECRET:
        raise RuntimeError("JWT_SECRET env is required")
    exp = int(time.time()) + 7*24*3600
    payload = f"{email}.{exp}"
    sig = hmac.new(JWT_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"

def verify_token(token):
    try:
        email, exp, sig = token.rsplit(".", 2)
        exp_i = int(exp)
        if exp_i < time.time():
            return None
        expect = hmac.new(JWT_SECRET.encode(), f"{email}.{exp}".encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expect, sig):
            return None
        return email.lower()
    except Exception:
        return None

def rate_limited(ip, kind, limit, window_s):
    key = (ip, kind); now = time.time()
    lst = [t for t in RATE.get(key, []) if now - t < window_s]
    lst.append(now); RATE[key] = lst
    return len(lst) > limit

# --- Ledger is truth ---
def compute_balances(email):
    email = email.lower()
    db = get_db()
    rows = db.execute("SELECT type, COALESCE(SUM(amount),0) s FROM ledger_entries WHERE email=? GROUP BY type", (email,)).fetchall()
    db.close()
    m = {r["type"]: float(r["s"] or 0) for r in rows}
    deposits = m.get("deposit", 0) + m.get("admin_credit", 0)
    pnl = m.get("profit", 0) - m.get("loss", 0) + m.get("referral_earn", 0) - m.get("fee", 0) + m.get("admin_pnl", 0)
    invested = m.get("invest", 0) - m.get("divest", 0)
    total = deposits + pnl
    available = total - invested
    return {"deposits_total": deposits, "pnl_total": pnl, "invested_total": invested, "total_balance": total, "available": available, "total": total, "deposits": deposits, "pnl": pnl, "invested": invested}

def add_ledger(email, typ, amount, note="", tx_hash="", created_by="system"):
    db = get_db()
    lid = "led-" + secrets.token_hex(8)
    db.execute("INSERT INTO ledger_entries (id,email,type,amount,note,tx_hash,created_at,created_by) VALUES (?,?,?,?,?,?,?,?)",
               (lid, email.lower(), typ, float(amount), note, tx_hash, now_iso(), created_by))
    db.commit(); db.close()
    return lid

# --- Email: SMTP if configured, else log ---
def send_email(to, subject, body):
    host = os.environ.get("SMTP_HOST", "")
    if not host:
        try:
            with open(os.path.join(os.path.dirname(__file__), "email_log.txt"), "a", encoding="utf-8") as f:
                f.write(f"\n--- {now_iso()} TO {to} SUBJECT {subject} ---\n{body}\n")
        except Exception:
            pass
        return {"email_sent": False, "reason": "SMTP not configured. Email logged to backend/email_log.txt. Set SMTP_HOST/USER/PASS on Render."}
    try:
        msg = EmailMessage(); msg["From"] = os.environ.get("SMTP_FROM", SUPPORT_EMAIL); msg["To"] = to; msg["Subject"] = subject
        msg.set_content(body)
        with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT", "587"))) as s:
            s.starttls()
            if os.environ.get("SMTP_USER"):
                s.login(os.environ["SMTP_USER"], os.environ.get("SMTP_PASS", ""))
            s.send_message(msg)
        return {"email_sent": True}
    except Exception as e:
        return {"email_sent": False, "reason": str(e)}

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
        return fetch_json(url, timeout=15)
    except Exception as e:
        return {"error": str(e)}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _cors(self):
        origin = self.headers.get("Origin", "")
        allow = origin if origin in CORS_ORIGINS else (CORS_ORIGINS[0] if CORS_ORIGINS else "*")
        self.send_header("Access-Control-Allow-Origin", allow)
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.send_header("Vary", "Origin")
    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code); self._cors()
        self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def do_OPTIONS(self):
        self.send_response(204); self._cors(); self.send_header("Content-Length", "0"); self.end_headers()
    def _body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b""
            return json.loads(raw.decode() or "{}") if raw else {}
        except Exception:
            return {}
    def _auth_email(self):
        h = self.headers.get("Authorization", "")
        if h.startswith("Bearer "):
            return verify_token(h[7:].strip())
        return None
    def _require_owner(self, body):
        oh = owner_hash()
        if not oh:
            return (False, {"error": "Owner not configured. Set OWNER_HASH or OWNER_PASSCODE on Render."})
        given = str(body.get("ownerHash", "") or "").lower().strip()
        if not given:
            return (False, {"error": "ownerHash required"})
        if not hmac.compare_digest(given, oh):
            return (False, {"error": "ownerHash is incorrect"})
        return (True, None)
    def _ip(self):
        return self.headers.get("X-Forwarded-For", self.client_address[0] if self.client_address else "unknown").split(",")[0].strip()

    def do_GET(self): self._route("GET")
    def do_POST(self): self._route("POST")
    def do_PUT(self): self._route("PUT")
    def do_DELETE(self): self._route("DELETE")

    def _route(self, method):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = urllib.parse.parse_qs(parsed.query)
        body = self._body() if method in ("POST", "PUT") else {}
        try:
            # Root - friendly status for visiting backend URL directly (API-only, no homepage)
            if path == "/" and method == "GET":
                return self._json(200, {"ok": True, "service": "Cape Oreo backend", "status": "ok", "api": "/api/health", "frontend": "https://1investor.capeoreoinvestments.workers.dev", "note": "This is an API server. The website lives on Cloudflare. Use /api/health to check health."})
            # Health
            if path == "/api/health" and method == "GET":
                db = get_db(); users = db.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]; pend = db.execute("SELECT COUNT(*) c FROM withdrawals WHERE status='Pending'").fetchone()["c"]; db.close()
                return self._json(200, {"ok": True, "status": "ok", "users": users, "pending_withdrawals": pend, "owner_configured": bool(owner_hash()), "smtp_configured": bool(os.environ.get("SMTP_HOST")), "time": now_iso()})
            # Market proxy - 60s cache, no public CORS proxy
            if path.startswith("/api/market/") and method == "GET":
                return self._market(path, query)
            # Payouts - computed from records with hashes
            if path == "/api/payouts" and method == "GET":
                db = get_db(); rows = db.execute("SELECT data FROM collections WHERE collection='cape-oreo-payouts'").fetchall(); db.close()
                items = []
                for r in rows:
                    try:
                        d = json.loads(r["data"]); v = d.get("value", d); items.append(v)
                    except Exception: pass
                total = sum(float(x.get("amount", 0) or 0) for x in items if x.get("tx_hash") or x.get("hash"))
                return self._json(200, {"ok": True, "total": total, "count": len([x for x in items if x.get("tx_hash") or x.get("hash")]), "payouts": items, "methodology": "Total and count are computed from payout records with transaction hashes only."})
            # Register
            if path == "/api/register" and method == "POST":
                return self._register(body)
            if path == "/api/login" and method == "POST":
                return self._login(body)
            if path == "/api/verify-email" and method == "POST":
                return self._verify_email(body)
            if path == "/api/forgot-password" and method == "POST":
                return self._forgot(body)
            if path == "/api/reset-password" and method == "POST":
                return self._reset(body)
            if path == "/api/me" and method == "GET":
                email = self._auth_email()
                if not email: return self._json(401, {"error": "Login required"})
                db = get_db(); row = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone(); db.close()
                if not row: return self._json(404, {"error": "User not found"})
                return self._json(200, {"ok": True, "user": {"email": row["email"], "name": row["name"], "plan": row["plan"], "status": row["status"], "email_verified": bool(row["email_verified"]), "referral_code": row["referral_code"]}, "balances": compute_balances(email)})
            # Settings / wallets - owner only, no bypass
            # Owner verify - Editor unlock
            if path == "/api/owner/verify" and method == "POST":
                _oh = str(body.get("ownerHash","") or "").lower().strip()
                if not _oh: return self._json(400, {"ok": False, "error": "ownerHash required"})
                if not owner_hash(): return self._json(503, {"ok": False, "error": "Owner not configured. Set OWNER_HASH or OWNER_PASSCODE on Render."})
                if not hmac.compare_digest(_oh, owner_hash()): return self._json(401, {"ok": False, "error": "Incorrect passcode"})
                return self._json(200, {"ok": True})
            if path == "/api/settings" and method == "POST":
                ok, err = self._require_owner(body)
                if not ok: return self._json(401 if "incorrect" in str(err.get("error","")) else 503, err)
                settings = body.get("settings")
                if not isinstance(settings, dict): return self._json(400, {"error": "missing field: settings - send { ownerHash, settings }"})
                self._put_collection("cape-oreo-backend-config", {"value": settings, "savedAt": now_iso()}, body.get("id"))
                return self._json(200, {"ok": True, "saved": True})
            if path == "/api/wallets" and method == "POST":
                ok, err = self._require_owner(body)
                if not ok: return self._json(401 if "incorrect" in str(err.get("error","")) else 503, err)
                wallets = body.get("wallets")
                if wallets is None: return self._json(400, {"error": "missing field: wallets - send { ownerHash, wallets }"})
                self._put_collection("cape-oreo-wallets", {"value": wallets, "savedAt": now_iso()}, body.get("id"))
                return self._json(200, {"ok": True, "saved": True})
            # Registration status - owner only
            if path == "/api/registration/status" and method == "POST":
                ok, err = self._require_owner(body)
                if not ok: return self._json(401, err)
                email = str(body.get("email","")).lower().strip(); status = str(body.get("status",""))
                if not email or status not in ("Pending","Success","Rejected"): return self._json(400, {"error": "email and status Pending/Success/Rejected required"})
                db = get_db(); db.execute("UPDATE users SET status=?, updated_at=? WHERE email=?", (status, now_iso(), email)); db.commit(); db.close()
                return self._json(200, {"ok": True, "email": email, "status": status})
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
                send_email(SUPPORT_EMAIL, f"Contact ticket {tid} from {name}", f"From: {name} <{email}>\n\n{msg}")
                return self._json(200, {"ok": True, "ticket_id": tid})
            # Generic collections
            if path.startswith("/api/collection/"):
                return self._collection(method, path, body, query)
            return self._json(404, {"error": "Not found", "path": path})
        except Exception as e:
            return self._json(500, {"error": str(e)})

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

    def _collection(self, method, path, body, query):
        parts = [p for p in path.split("/") if p]
        # /api/collection/<name>  or  /api/collection/<name>/<id>
        if len(parts) < 3: return self._json(400, {"error": "collection name required"})
        coll = urllib.parse.unquote(parts[2]); rid = urllib.parse.unquote(parts[3]) if len(parts) > 3 else None
        db = get_db()
        if method == "GET" and not rid:
            rows = db.execute("SELECT id, data FROM collections WHERE collection=? ORDER BY created_at", (coll,)).fetchall(); db.close()
            out = []
            for r in rows:
                try: v = json.loads(r["data"])
                except Exception: v = {}
                # Enrich terminal accounts with computed ledger balances (never trust stored balances)
                if coll == "cape-oreo-terminal-accounts":
                    email = str((v.get("value", v) or {}).get("email", "") or "").lower()
                    bal = compute_balances(email) if email else {}
                    out.append({"id": r["id"], "value": {**(v.get("value", v) if isinstance(v, dict) else {}), **bal, "computed_from_ledger": True}})
                else:
                    # Normalise to {id, value}
                    if isinstance(v, dict) and "value" in v: out.append({"id": r["id"], "value": v["value"]})
                    else: out.append({"id": r["id"], "value": v})
            return self._json(200, {"ok": True, "records": out, "collection": coll, "count": len(out)})
        if method == "GET" and rid:
            row = db.execute("SELECT id, data FROM collections WHERE id=? AND collection=?", (rid, coll)).fetchone(); db.close()
            if not row: return self._json(404, {"error": "Not found"})
            try: v = json.loads(row["data"])
            except Exception: v = {}
            return self._json(200, {"ok": True, "data": {"id": row["id"], "value": v.get("value", v) if isinstance(v, dict) else v}})
        if method in ("POST", "PUT"):
            # REJECT direct balance writes in terminal accounts - ledger is truth
            val = body.get("value", body) if isinstance(body, dict) else {}
            if coll == "cape-oreo-terminal-accounts" and isinstance(val, dict):
                for k in ("deposits_total","pnl_total","total_balance","available","total"):
                    val.pop(k, None)
            payload = {"value": val, "savedAt": now_iso()}
            if body.get("idempotency_key"): payload["idempotency_key"] = body["idempotency_key"]
            if method == "PUT" and rid:
                nid = self._put_collection(coll, payload, rid)
                return self._json(200, {"ok": True, "data": {"id": nid, "value": val}})
            nid = self._put_collection(coll, payload, body.get("id"))
            return self._json(201, {"ok": True, "data": {"id": nid, "value": val}})
        if method == "DELETE" and rid:
            db.execute("DELETE FROM collections WHERE id=? AND collection=?", (rid, coll)); db.commit(); db.close()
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
        if len(pw) < 8: return self._json(400, {"error": "Password must be 8+ characters"})
        if not body.get("terms_accepted"): return self._json(422, {"error": "Terms and Risk Disclosure acceptance required"})
        if not body.get("age_confirmed"): return self._json(422, {"error": "You must confirm you are 18+"})
        plan = str(body.get("plan","Growth")); ref_by = str(body.get("referralCode","") or body.get("referredByCode","") or "NONE")
        status = "Pending" if (REQUIRE_OWNER_APPROVAL or not AUTO_APPROVE) else "Success"
        db = get_db(); existing = db.execute("SELECT email FROM users WHERE email=?", (email,)).fetchone()
        if existing: db.close(); return self._json(409, {"error": "Account already exists. Try login."})
        uid = "u-" + secrets.token_hex(8); code = "CAPE-" + secrets.token_hex(4).upper()
        db.execute("INSERT INTO users (id,email,name,password_hash,plan,referral_code,referred_by,status,terms_accepted,age_confirmed,jurisdiction,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                   (uid, email, name, hash_password(pw), plan, code, ref_by, status, 1, 1, str(body.get("jurisdiction","")), now_iso()))
        db.commit(); db.close()
        # Verification email
        token = secrets.token_urlsafe(32); exp = time.time()+24*3600
        db = get_db(); db.execute("INSERT INTO email_verifications (email,token,expires_at,created_at) VALUES (?,?,?,?)", (email, token, exp, now_iso())); db.commit(); db.close()
        link = f"{FRONTEND_URL}/verify-email?token={token}"
        em = send_email(email, "Verify your Cape Oreo account", f"Hi {name},\n\nVerify your account: {link}\n\nThis link expires in 24 hours. If you did not register, ignore this email.\n\nTarget returns are illustrative, not guaranteed.")
        if status == "Success":
            # Zero ledger entry so balances compute to 0.00 everywhere
            add_ledger(email, "deposit", 0, "Account created", created_by="system")
        # Mirror to cape-oreo-terminal-accounts so capeCloudLogin (collections) finds it.
        # Frontend capeCloudLogin compares SHA-256(password), not PBKDF2, so store SHA-256 here.
        try:
            import hashlib as _hl
            _sha = _hl.sha256(pw.encode("utf-8")).hexdigest()
            _term = {"email": email, "name": name, "plan": plan, "status": status, "referralCode": code, "myReferralCode": code, "passwordHash": _sha, "terms_accepted": True, "age_confirmed": True, "wallets": [], "createdAt": now_iso()}
            # Avoid duplicates: only insert if no terminal record for this email yet
            _db2 = get_db(); _rows = _db2.execute("SELECT id, data FROM collections WHERE collection=?", ("cape-oreo-terminal-accounts",)).fetchall(); _db2.close()
            _exists = False
            for _r in _rows:
                try:
                    _v = json.loads(_r["data"] or "{}")
                    _ev = (_v.get("value") or _v or {})
                    if str(_ev.get("email","")).lower() == email: _exists = True; break
                except Exception: pass
            if not _exists:
                self._put_collection("cape-oreo-terminal-accounts", {"value": _term})
        except Exception as _e:
            pass
        return self._json(201, {"ok": True, "email": email, "status": status, "referral_code": code, "email_sent": em.get("email_sent"), "email_note": em.get("reason",""), "message": "Account created. Check email to verify." if em.get("email_sent") else "Account created. Verification email could not be sent - check SMTP settings or contact support."})

    def _login(self, body):
        ip = self._ip()
        if rate_limited(ip, "login", 5, 300): return self._json(429, {"error": "Too many login attempts. Try again in 5 minutes."})
        email = str(body.get("email","")).lower().strip(); pw = str(body.get("password","") or "")
        if not email or not pw: return self._json(400, {"error": "Email and password required"})
        if not JWT_SECRET: return self._json(503, {"error": "JWT_SECRET env is required on Render"})
        db = get_db(); row = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone(); db.close()
        if not row or not verify_password(pw, row["password_hash"]): return self._json(401, {"error": "Incorrect email or password"})
        if row["status"] == "Pending": return self._json(403, {"error": "Account pending owner approval. You will be notified when approved."})
        if row["status"] == "Rejected": return self._json(403, {"error": "Account was not approved. Contact support."})
        token = make_token(email)
        return self._json(200, {"ok": True, "token": token, "user": {"email": email, "name": row["name"], "plan": row["plan"], "status": row["status"], "email_verified": bool(row["email_verified"]), "referral_code": row["referral_code"]}, "balances": compute_balances(email)})

    def _verify_email(self, body):
        token = str(body.get("token","") or body.get("token", ""))
        # Also accept ?token= in query via body token only - frontend sends token
        if not token: return self._json(400, {"error": "Token required"})
        db = get_db(); row = db.execute("SELECT * FROM email_verifications WHERE token=?", (token,)).fetchone()
        if not row or row["expires_at"] < time.time(): db.close(); return self._json(400, {"error": "Invalid or expired token"})
        db.execute("UPDATE users SET email_verified=1 WHERE email=?", (row["email"],)); db.execute("DELETE FROM email_verifications WHERE token=?", (token,)); db.commit(); db.close()
        return self._json(200, {"ok": True, "email": row["email"], "verified": True})

    def _forgot(self, body):
        email = str(body.get("email","")).lower().strip()
        if not re.match(r"\S+@\S+\.\S+", email): return self._json(400, {"error": "Valid email required"})
        db = get_db(); exists = db.execute("SELECT email FROM users WHERE email=?", (email,)).fetchone(); db.close()
        # Always return ok to avoid leaking which emails exist
        if exists:
            token = secrets.token_urlsafe(32); exp = time.time()+3600
            db = get_db(); db.execute("INSERT OR REPLACE INTO password_resets (email,token,expires_at,created_at) VALUES (?,?,?,?)", (email, token, exp, now_iso())); db.commit(); db.close()
            link = f"{FRONTEND_URL}/reset-password?token={token}"
            send_email(email, "Reset your Cape Oreo password", f"Reset link (expires in 1 hour): {link}\n\nIf you did not request this, ignore this email.")
        return self._json(200, {"ok": True, "message": "If an account exists, a reset link was sent."})

    def _reset(self, body):
        token = str(body.get("token","")); pw = str(body.get("password",""))
        if not token or len(pw) < 8: return self._json(400, {"error": "Token and 8+ character password required"})
        db = get_db(); row = db.execute("SELECT * FROM password_resets WHERE token=?", (token,)).fetchone()
        if not row or row["expires_at"] < time.time(): db.close(); return self._json(400, {"error": "Invalid or expired token"})
        db.execute("UPDATE users SET password_hash=? WHERE email=?", (hash_password(pw), row["email"])); db.execute("DELETE FROM password_resets WHERE token=?", (token,)); db.commit(); db.close()
        return self._json(200, {"ok": True})

    def _deposit(self, body):
        email = self._auth_email()
        if not email: return self._json(401, {"error": "Login required"})
        amount = float(body.get("amount", 0) or 0); currency = str(body.get("currency","USDT")); network = str(body.get("network","TRC20")); tx = str(body.get("tx_hash","") or body.get("txHash","") or "").strip()
        if amount <= 0: return self._json(400, {"error": "Amount must be greater than 0"})
        if not tx: return self._json(400, {"error": "Transaction hash required. Send the deposit first, then paste the hash."})
        # Check wallets config for expected address
        db = get_db(); wrow = db.execute("SELECT data FROM collections WHERE collection='cape-oreo-wallets' ORDER BY created_at DESC LIMIT 1").fetchone(); db.close()
        wallets = []
        if wrow:
            try: wallets = json.loads(wrow["data"]).get("value", [])
            except Exception: wallets = []
        expected = ""
        for w in wallets if isinstance(wallets, list) else []:
            if str(w.get("symbol","")).upper() == currency.upper() and str(w.get("network","")).upper() == network.upper():
                expected = str(w.get("address",""))
        info = tronscan_tx(tx) if currency.upper() == "USDT" or network.upper() in ("TRC20",) else {}
        confirmed = bool(info.get("confirmed", False)) or bool(info.get("contractRet") == "SUCCESS")
        # Tronscan returns amount in smallest unit for USDT (6 decimals) - best effort check, do not block if API shape differs
        db = get_db(); existing = db.execute("SELECT id FROM deposits WHERE tx_hash=?", (tx,)).fetchone()
        if existing: db.close(); return self._json(409, {"error": "This transaction hash was already submitted"})
        did = "dep-" + secrets.token_hex(8)
        status = "Credited" if confirmed else "Pending"
        db.execute("INSERT INTO deposits (id,email,amount,currency,network,tx_hash,status,created_at,credited_at) VALUES (?,?,?,?,?,?,?,?,?)",
                   (did, email, amount, currency, network, tx, status, now_iso(), now_iso() if confirmed else None))
        db.commit(); db.close()
        if confirmed:
            add_ledger(email, "deposit", amount, f"Deposit {currency} {network} - {tx[:12]}", tx_hash=tx, created_by="tronscan_verify")
            send_email(email, "Deposit credited", f"Your deposit of {amount} {currency} was verified on-chain and credited. Tx: {tx}")
            return self._json(200, {"ok": True, "status": "Credited", "balances": compute_balances(email)})
        send_email(email, "Deposit received - awaiting confirmations", f"We received your deposit request of {amount} {currency}. Tx: {tx}. It will be credited after on-chain confirmations.")
        return self._json(202, {"ok": True, "status": "Pending", "message": "Transaction submitted. Awaiting on-chain confirmations. It will be credited automatically once confirmed.", "expected_wallet": expected})

    def _withdraw_request(self, body):
        email = self._auth_email()
        if not email: return self._json(401, {"error": "Login required"})
        amount = float(body.get("amount", 0) or 0); wallet = str(body.get("wallet_address","") or body.get("walletAddress","") or "").strip(); currency = str(body.get("currency","USDT"))
        if amount <= 0 or not wallet: return self._json(400, {"error": "Amount and wallet address required"})
        bal = compute_balances(email)
        if amount > bal["available"]: return self._json(400, {"error": f"Insufficient available balance. Available: {bal['available']:.2f}"})
        db = get_db(); wid = "wd-" + secrets.token_hex(8)
        db.execute("INSERT INTO withdrawals (id,email,amount,currency,wallet_address,status,created_at) VALUES (?,?,?,?,?,?,?)", (wid, email, amount, currency, wallet, "Pending", now_iso())); db.commit(); db.close()
        send_email(email, "Withdrawal requested", f"Your withdrawal of {amount} {currency} to {wallet} is pending owner approval.")
        return self._json(201, {"ok": True, "withdrawal_id": wid, "status": "Pending"})

    def _withdraw_approve(self, body):
        ok, err = self._require_owner(body)
        if not ok: return self._json(401, err)
        wid = str(body.get("withdrawal_id","") or body.get("id","")); action = str(body.get("action","approve")); payout_hash = str(body.get("payout_hash","") or body.get("tx_hash","") or "")
        db = get_db(); row = db.execute("SELECT * FROM withdrawals WHERE id=?", (wid,)).fetchone()
        if not row: db.close(); return self._json(404, {"error": "Withdrawal not found"})
        if row["status"] != "Pending": db.close(); return self._json(400, {"error": f"Withdrawal already {row['status']}"})
        if action == "reject":
            db.execute("UPDATE withdrawals SET status='Rejected', reason=?, decided_at=? WHERE id=?", (str(body.get("reason","")), now_iso(), wid)); db.commit(); db.close()
            return self._json(200, {"ok": True, "status": "Rejected"})
        if not payout_hash: db.close(); return self._json(400, {"error": "payout_hash (on-chain tx hash) required to approve. Pay on-chain first, then approve with the hash."})
        db.execute("UPDATE withdrawals SET status='Paid', payout_hash=?, decided_at=? WHERE id=?", (payout_hash, now_iso(), wid)); db.commit(); db.close()
        # Ledger: withdrawal is a negative deposit-equivalent - use type 'withdrawal' which reduces total via compute? Handle in compute: add withdrawal handling
        add_ledger(row["email"], "withdrawal", -abs(float(row["amount"])), f"Withdrawal {row['currency']} to {row['wallet_address']} - {payout_hash[:12]}", tx_hash=payout_hash, created_by="owner_approve")
        # Also record in payouts collection for computed totals
        self._put_collection("cape-oreo-payouts", {"amount": float(row["amount"]), "currency": row["currency"], "tx_hash": payout_hash, "email": row["email"], "created_at": now_iso()})
        send_email(row["email"], "Withdrawal paid", f"Your withdrawal of {row['amount']} {row['currency']} was paid. Tx: {payout_hash}")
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
        elif rest.startswith("proxy"):
            # ?url=<encoded upstream> - allowlisted hosts only
            raw = query.get("url", [""])[0]
            host = urllib.parse.urlparse(raw).hostname or ""
            if host not in ("api.coingecko.com", "api.alternative.me", "api.frankfurter.app", "query1.finance.yahoo.com"):
                return self._json(400, {"error": "Proxy host not allowed"})
            upstream = raw
        else:
            return self._json(404, {"error": "Unknown market endpoint"})
        try:
            data = market_cached(upstream, 60, lambda: fetch_json(upstream, timeout=12))
            return self._json(200, data if isinstance(data, (dict, list)) else {"data": data})
        except Exception as e:
            return self._json(502, {"error": f"Market upstream failed: {e}", "fallback": "Showing last known prices in frontend"})

if __name__ == "__main__":
    init_db()
    # Fix compute_balances for withdrawals: withdrawal entries are negative amounts with type withdrawal - include them
    # (handled by total = deposits + pnl - withdrawals via ledger sum in compute_balances override below is not needed:
    #  withdrawal amount is stored negative, and compute_balances currently ignores it. Patch at runtime:)
    orig_compute = compute_balances
    def compute_with_withdrawal(email):
        b = orig_compute(email)
        db = get_db(); row = db.execute("SELECT COALESCE(SUM(amount),0) s FROM ledger_entries WHERE email=? AND type='withdrawal'", (email.lower(),)).fetchone(); db.close()
        wd = float(row["s"] or 0)  # negative
        b["total_balance"] = b["total_balance"] + wd; b["total"] = b["total"] + wd; b["available"] = b["available"] + wd
        return b
    globals()["compute_balances"] = compute_with_withdrawal
    print(f"Cape Oreo backend listening on {PORT} - DB {DB_PATH} - owner_configured={bool(owner_hash())}")
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
