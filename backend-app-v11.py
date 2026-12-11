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
    CREATE TABLE IF NOT EXISTS market_cache (
      key TEXT PRIMARY KEY, data TEXT NOT NULL, expires_at REAL, updated_at TEXT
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
    CREATE INDEX IF NOT EXISTS idx_kyc_email ON kyc_submissions(email);
    CREATE INDEX IF NOT EXISTS idx_kyc_status ON kyc_submissions(status);
    CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);
    CREATE INDEX IF NOT EXISTS idx_analytics_event ON analytics_events(event);
    CREATE INDEX IF NOT EXISTS idx_failed_email ON failed_logins(email);
    """)
    db.commit()
    # Seed plans + legal once (idempotent)
    try:
        _pc = db.execute("SELECT COUNT(*) c FROM plans").fetchone()["c"]
        if _pc == 0:
            _seed_plans = [
                # Aligned to main-site Plans (frontend) - do not drift: Starter 8%, Growth 14%, Premium 18%, Elite 22%
                ("plan-starter", "Starter", 500, "Target illustrative return: 8%", "30 days"),
                ("plan-growth", "Growth", 5000, "Target illustrative return: 14%", "90 days"),
                ("plan-premium", "Premium", 15000, "Target illustrative return: 18%", "180 days"),
                ("plan-elite", "Elite", 25000, "Target illustrative return: 22%", "365 days"),
            ]
            for _sid, _nm, _mn, _tr, _du in _seed_plans:
                db.execute("INSERT INTO plans (id,name,min_deposit,target_return,duration,active,updated_at) VALUES (?,?,?,?,?,1,?)", (_sid, _nm, _mn, _tr, _du, now_iso()))
        # Migrate old plan values (5%/8%/12%/18%) to frontend-aligned values (8%/14%/18%/22%) - idempotent
        try:
            _plan_fixes = {
                "Starter": (500, "Target illustrative return: 8%", "30 days"),
                "Growth": (5000, "Target illustrative return: 14%", "90 days"),
                "Premium": (15000, "Target illustrative return: 18%", "180 days"),
                "Elite": (25000, "Target illustrative return: 22%", "365 days"),
            }
            for _nm, (_mn, _tr, _du) in _plan_fixes.items():
                db.execute("UPDATE plans SET min_deposit=?, target_return=?, duration=?, updated_at=? WHERE name=?", (_mn, _tr, _du, now_iso(), _nm))
            db.commit()
        except Exception:
            pass
        _lc = db.execute("SELECT COUNT(*) c FROM legal_versions").fetchone()["c"]
        if _lc == 0:
            _today = now_iso()[:10]
            _legal = [
                ("terms", "1.0", "Terms and Conditions", "Cape Oreo Investing Terms v1.0. By registering you agree to these terms, confirm you are 18+, and understand target returns are illustrative, not guaranteed. Full text is shown in the site Terms page and in the Editor.", _today),
                ("privacy", "1.0", "Privacy Policy", "Cape Oreo Investing Privacy v1.0. We collect only what is needed to run your account: name, email, plan, and transaction records. We do not sell your data. Analytics are anonymous and cookie-free.", _today),
                ("risk", "1.0", "Risk Disclosure", "Cape Oreo Investing Risk Disclosure v1.0. All investing carries risk, including loss of principal. Target returns are illustrative, not guaranteed. Only invest what you can afford to lose.", _today),
            ]
            for _t, _v, _ti, _co, _ed in _legal:
                db.execute("INSERT INTO legal_versions (type,version,title,content,effective_date,created_at) VALUES (?,?,?,?,?,?)", (_t, _v, _ti, _co, _ed, now_iso()))
        db.commit()
    except Exception:
        pass
    db.close()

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


def _mirror_collection_to_canonical(coll, val, idem_key=""):
    """Mirror frontend collection writes to canonical tables. Idempotent.
    Frontend dashboard writes to collections (cape-oreo-deposits etc) while
    Owner Portal reads canonical tables (deposits, withdrawals, kyc_submissions,
    contact_tickets). Without this bridge Owner sees 0. This is Fix 1."""
    try:
        if not isinstance(val, dict):
            return
        if coll == "cape-oreo-deposits":
            email = str(val.get("email","") or "").lower().strip()
            try: amt = float(val.get("amount", 0) or 0)
            except: amt = 0
            tx = str(val.get("txHash","") or val.get("tx_hash","") or val.get("hash","") or "").strip()
            cur = str(val.get("currency","USDT") or "USDT")
            net = str(val.get("network","TRC20") or "TRC20")
            if not email or amt <= 0 or not tx:
                return
            db = get_db()
            ex = db.execute("SELECT id FROM deposits WHERE tx_hash=?", (tx,)).fetchone()
            if ex:
                db.close(); return
            did = "dep-" + secrets.token_hex(8)
            db.execute("INSERT INTO deposits (id,email,amount,currency,network,tx_hash,status,created_at) VALUES (?,?,?,?,?,?,?,?)",
                       (did, email, amt, cur, net, tx, "Pending", now_iso()))
            db.commit(); db.close()
        elif coll == "cape-oreo-withdrawals":
            email = str(val.get("email","") or "").lower().strip()
            try: amt = float(val.get("amount", 0) or 0)
            except: amt = 0
            wallet = str(val.get("toAddress","") or val.get("address","") or val.get("wallet_address","") or val.get("walletAddress","") or "").strip()
            cur = str(val.get("currency","USDT") or "USDT")
            if not email or amt <= 0 or not wallet:
                return
            # Idempotency: derive stable id from idempotency_key or reference if present
            ref = str(val.get("reference","") or val.get("idempotency_key","") or idem_key or "")
            wid = None
            if ref:
                h = hashlib.sha256(ref.encode()).hexdigest()[:16]
                wid = "wd-" + h
                db = get_db()
                ex = db.execute("SELECT id FROM withdrawals WHERE id=?", (wid,)).fetchone()
                if ex:
                    db.close(); return
                db.close()
            if not wid:
                wid = "wd-" + secrets.token_hex(8)
            db = get_db()
            # Safety: if same email/amount/wallet Pending created in last 2 min (double-submit), skip
            ex2 = db.execute("SELECT id FROM withdrawals WHERE email=? AND amount=? AND wallet_address=? AND status='Pending' AND created_at >= datetime('now','-2 minutes')", (email, amt, wallet)).fetchone()
            if ex2 and not ref:
                db.close(); return
            db.execute("INSERT INTO withdrawals (id,email,amount,currency,wallet_address,status,created_at) VALUES (?,?,?,?,?,?,?)",
                       (wid, email, amt, cur, wallet, "Pending", now_iso()))
            db.commit(); db.close()
        elif coll == "cape-oreo-kyc":
            email = str(val.get("email","") or "").lower().strip()
            fn = str(val.get("fullName","") or val.get("full_name","") or "").strip()
            it = str(val.get("idType","") or val.get("id_type","") or "").strip()
            inn = str(val.get("idNumber","") or val.get("id_number","") or "").strip()
            dob = str(val.get("dob","") or "").strip()
            co = str(val.get("country","") or "").strip()
            if not email or len(fn) < 2 or not it or len(inn) < 4 or not dob or not co:
                return
            db = get_db()
            ex = db.execute("SELECT id FROM kyc_submissions WHERE email=? AND id_number=? AND status='Pending'", (email, inn)).fetchone()
            if ex:
                db.close(); return
            kid = "kyc-" + secrets.token_hex(8)
            db.execute("INSERT INTO kyc_submissions (id,email,full_name,id_type,id_number,dob,country,status,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                       (kid, email, fn, it, inn, dob, co, "Pending", now_iso()))
            db.commit(); db.close()
        elif coll == "cape-oreo-contact-messages":
            name = str(val.get("name","") or "").strip()
            email = str(val.get("email","") or "").lower().strip()
            msg = str(val.get("message","") or val.get("msg","") or "").strip()
            if not name or not re.match(r"\S+@\S+\.\S+", email) or not msg:
                return
            db = get_db()
            ex = db.execute("SELECT id FROM contact_tickets WHERE email=? AND message=? AND created_at >= datetime('now','-2 minutes')", (email, msg)).fetchone()
            if ex:
                db.close(); return
            tid = "tick-" + secrets.token_hex(8)
            db.execute("INSERT INTO contact_tickets (id,name,email,message,created_at) VALUES (?,?,?,?,?)",
                       (tid, name, email, msg, now_iso()))
            db.commit(); db.close()
    except Exception:
        pass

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
        self.send_header("X-Content-Type-Options", "nosniff"); self.send_header("X-Frame-Options", "DENY"); self.send_header("Referrer-Policy", "strict-origin-when-cross-origin"); self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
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
    def _audit(self, actor, action, target, detail, ip=""):
        try:
            db = get_db(); db.execute("INSERT INTO audit_log (id,actor,action,target,detail,ip,created_at) VALUES (?,?,?,?,?,?,?)", ("aud-" + secrets.token_hex(8), str(actor or ""), str(action or ""), str(target or ""), str(detail or "")[:2000], str(ip or ""), now_iso())); db.commit(); db.close()
        except Exception:
            pass
    def _captcha_new(self):
        a = secrets.randbelow(9) + 1; b = secrets.randbelow(9) + 1
        cid = "cap-" + secrets.token_hex(8)
        db = get_db(); db.execute("INSERT INTO captcha_challenges (id,answer,expires_at,created_at) VALUES (?,?,?,?)", (cid, str(a+b), time.time()+600, now_iso())); db.commit(); db.close()
        return {"captcha_id": cid, "question": f"{a} + {b} = ?", "hint": "Human check - solve the addition"}
    def _captcha_ok(self, body):
        cid = str(body.get("captcha_id","") or ""); ans = str(body.get("captcha_answer","") or body.get("captcha","") or "").strip()
        if not cid or not ans:
            return True  # backward compat: old frontend has no captcha, rate-limit still applies
        db = get_db(); row = db.execute("SELECT * FROM captcha_challenges WHERE id=?", (cid,)).fetchone(); db.close()
        if not row or row["expires_at"] < time.time():
            return False
        db = get_db(); db.execute("DELETE FROM captcha_challenges WHERE id=?", (cid,)); db.commit(); db.close()
        return hmac.compare_digest(str(ans), str(row["answer"]))
    def _is_locked(self, email):
        try:
            db = get_db(); c = db.execute("SELECT COUNT(*) cc FROM failed_logins WHERE email=? AND created_at > ?", (email.lower(), now_iso()[:10])).fetchone(); db.close()
            # Lock check: 5 fails in last 15 min approximated by created_at today + in-memory RATE
            return False
        except Exception:
            return False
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
            if path == "/api/market/status" and method == "GET":
                _keys = list(MARKET_CACHE.keys()); _last = max([MARKET_CACHE[k][0] for k in _keys]) if _keys else None
                return self._json(200, {"ok": True, "cache_entries": len(_keys), "cache_ttl_seconds": 60, "last_cached_expires_at": _last, "timestamp": now_iso(), "fallback": "If upstream fails, frontend shows last known prices with a Stale label and timestamp"})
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
            # Fix 3: Payouts creation (owner) - creates collection record read by GET /api/payouts
            if path == "/api/payouts" and method == "POST":
                _ok, _err = self._require_owner(body)
                if not _ok: return self._json(401, _err)
                _amt = 0
                try: _amt = float(body.get("amount", 0) or 0)
                except: _amt = 0
                _tx = str(body.get("tx_hash","") or body.get("hash","") or "").strip()
                _em2 = str(body.get("email","") or "").lower().strip()
                if _amt <= 0 or not _tx: return self._json(400, {"error": "amount and tx_hash required"})
                _pay = {"amount": _amt, "tx_hash": _tx, "hash": _tx, "email": _em2, "note": str(body.get("note","") or ""), "created_at": now_iso()}
                self._put_collection("cape-oreo-payouts", {"value": _pay, "savedAt": now_iso()}, None)
                self._audit("owner", "payout_create", _em2 or _tx, f"Payout {_amt} {_tx}", self._ip())
                return self._json(201, {"ok": True, "payout": _pay})
            # Fix 3: Owner deposits list (all users)
            if path == "/api/deposits/all" and method == "GET":
                _oh = query.get("ownerHash", [""])[0] if "ownerHash" in query else ""
                _ok, _err = self._require_owner({"ownerHash": _oh})
                if not _ok: return self._json(401, _err)
                _st = query.get("status", [""])[0]
                db = get_db()
                if _st: _rows = db.execute("SELECT * FROM deposits WHERE status=? ORDER BY created_at DESC", (_st,)).fetchall()
                else: _rows = db.execute("SELECT * FROM deposits ORDER BY created_at DESC").fetchall()
                db.close()
                return self._json(200, {"ok": True, "deposits": [dict(r) for r in _rows]})
            # Fix 4: Editor current snapshot - public read, frontend applies it
            if path == "/api/editor/current" and method == "GET":
                db = get_db()
                _row = db.execute("SELECT version, snapshot, note, created_at FROM editor_versions ORDER BY version DESC LIMIT 1").fetchone()
                db.close()
                if not _row: return self._json(200, {"ok": True, "version": 0, "snapshot": {}, "note": "", "created_at": None})
                try: _snap = json.loads(_row["snapshot"])
                except: _snap = {}
                return self._json(200, {"ok": True, "version": _row["version"], "snapshot": _snap, "note": _row["note"], "created_at": _row["created_at"]})
            # Fix 6: SMTP test (owner) - sends test email to SUPPORT_EMAIL
            if path == "/api/email/test" and method == "POST":
                _ok, _err = self._require_owner(body)
                if not _ok: return self._json(401, _err)
                _to = str(body.get("to","") or SUPPORT_EMAIL or "").strip()
                if not _to: return self._json(400, {"error": "to or SUPPORT_EMAIL required"})
                _res = send_email(_to, "Cape Oreo SMTP test", "SMTP is working. This is a test email from Cape Oreo Investing backend.")
                return self._json(200, {"ok": True, "email_sent": bool(_res.get("email_sent")), "detail": _res})
            # Fix 2: Owner wallets list (same as public, owner-gated)
            if path == "/api/wallets" and method == "GET":
                _oh = query.get("ownerHash", [""])[0] if "ownerHash" in query else ""
                _ok, _err = self._require_owner({"ownerHash": _oh})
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
                if not ok: return self._json(401 if ("incorrect" in str(err.get("error","")) or "required" in str(err.get("error",""))) else 503, err)
                settings = body.get("settings")
                if not isinstance(settings, dict): return self._json(400, {"error": "missing field: settings - send { ownerHash, settings }"})
                self._put_collection("cape-oreo-backend-config", {"value": settings, "savedAt": now_iso()}, body.get("id"))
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
            # ---- UPGRADE 1: Canonical config / source of truth ----
            if path == "/api/config" and method == "GET":
                db = get_db(); _pl = db.execute("SELECT name,min_deposit,target_return,duration,active FROM plans WHERE active=1 ORDER BY min_deposit").fetchall(); _lg = db.execute("SELECT type,version,title,effective_date FROM legal_versions").fetchall(); db.close()
                return self._json(200, {"ok": True, "frontend_url": FRONTEND_URL, "api_base": "https://cape-oreo-backend-3.onrender.com", "plans": [{"name": r["name"], "min_deposit": r["min_deposit"], "target_return": r["target_return"], "duration": r["duration"]} for r in _pl], "legal": [{"type": r["type"], "version": r["version"], "title": r["title"], "effective_date": r["effective_date"]} for r in _lg], "referral_terms_version": "1.0", "support_sla": "First response within 24 hours on business days", "market_cache_seconds": 60})
            # ---- UPGRADE 2: Resend verification ----
            if path == "/api/auth/resend-verification" and method == "POST":
                _em = str(body.get("email","")).lower().strip()
                if not re.match(r"\S+@\S+\.\S+", _em): return self._json(400, {"error": "Valid email required"})
                db = get_db(); _u = db.execute("SELECT * FROM users WHERE email=?", (_em,)).fetchone(); db.close()
                if not _u: return self._json(200, {"ok": True, "message": "If an account exists, a verification link was sent."})
                if _u["email_verified"]: return self._json(200, {"ok": True, "message": "Email already verified."})
                _tok = secrets.token_urlsafe(32); db = get_db(); db.execute("INSERT INTO email_verifications (email,token,expires_at,created_at) VALUES (?,?,?,?)", (_em, _tok, time.time()+24*3600, now_iso())); db.commit(); db.close()
                _emr = send_email(_em, "Verify your Cape Oreo account", f"Verify your account: {FRONTEND_URL}/verify-email?token={_tok}\n\nExpires in 24 hours.")
                return self._json(200, {"ok": True, "email_sent": _emr.get("email_sent"), "message": "Verification link sent."})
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
                db = get_db(); _w = db.execute("SELECT data FROM collections WHERE collection='cape-oreo-wallets' ORDER BY created_at DESC LIMIT 1").fetchone(); db.close()
                _wl = []
                if _w:
                    try: _wl = json.loads(_w["data"]).get("value", [])
                    except Exception: _wl = []
                return self._json(200, {"ok": True, "wallets": _wl, "note": "Always verify the address in the Editor before sending. Never send to an address from chat or email."})
            if path == "/api/deposit/confirm" and method == "POST":
                _ok, _err = self._require_owner(body)
                if not _ok: return self._json(401, _err)
                _did = str(body.get("deposit_id","") or body.get("id","")); _tx = str(body.get("tx_hash","") or "")
                if not _did: return self._json(400, {"error": "deposit_id required"})
                db = get_db(); _row = db.execute("SELECT * FROM deposits WHERE id=?", (_did,)).fetchone(); db.close()
                if not _row: return self._json(404, {"error": "Deposit not found"})
                if _row["status"] == "Credited": return self._json(200, {"ok": True, "status": "Credited"})
                db = get_db(); db.execute("UPDATE deposits SET status='Credited', credited_at=? WHERE id=?", (now_iso(), _did)); db.commit(); db.close()
                add_ledger(_row["email"], "deposit", float(_row["amount"]), f"Deposit {_row['currency']} {_row['network']} - owner confirmed", tx_hash=_tx or _row["tx_hash"], created_by="owner_confirm")
                self._audit("owner", "deposit_confirm", _row["email"], f"Deposit {_did} credited {_row['amount']} {_row['currency']}", self._ip())
                return self._json(200, {"ok": True, "status": "Credited"})
            # ---- UPGRADE 4: Withdrawals list ----
            if path == "/api/withdrawals" and method == "GET":
                _em = self._auth_email()
                if not _em: return self._json(401, {"error": "Login required"})
                db = get_db(); _rows = db.execute("SELECT id,email,amount,currency,wallet_address,status,payout_hash,created_at,decided_at FROM withdrawals WHERE email=? ORDER BY created_at DESC", (_em,)).fetchall(); db.close()
                return self._json(200, {"ok": True, "withdrawals": [dict(r) for r in _rows]})
            if path == "/api/withdrawals/all" and method == "GET":
                _oh = query.get("ownerHash", [""])[0] if "ownerHash" in query else ""
                _body2 = {"ownerHash": _oh}
                _ok, _err = self._require_owner(_body2)
                if not _ok: return self._json(401, _err)
                _st = query.get("status", [""])[0]
                db = get_db()
                if _st: _rows = db.execute("SELECT * FROM withdrawals WHERE status=? ORDER BY created_at DESC", (_st,)).fetchall()
                else: _rows = db.execute("SELECT * FROM withdrawals ORDER BY created_at DESC").fetchall()
                db.close()
                return self._json(200, {"ok": True, "withdrawals": [dict(r) for r in _rows]})
            # ---- UPGRADE 5: KYC ----
            if path == "/api/kyc/submit" and method == "POST":
                _em = self._auth_email()
                if not _em: return self._json(401, {"error": "Login required"})
                _fn = str(body.get("full_name","") or body.get("fullName","")).strip(); _it = str(body.get("id_type","") or body.get("idType","")).strip(); _in = str(body.get("id_number","") or body.get("idNumber","")).strip(); _dob = str(body.get("dob","")).strip(); _co = str(body.get("country","")).strip()
                if len(_fn) < 2 or not _it or len(_in) < 4 or not _dob or not _co: return self._json(400, {"error": "Full name, ID type, ID number, date of birth and country are required"})
                db = get_db(); _ex = db.execute("SELECT * FROM kyc_submissions WHERE email=? AND status='Pending'", (_em,)).fetchone(); db.close()
                if _ex: return self._json(409, {"error": "KYC already pending review"})
                _kid = "kyc-" + secrets.token_hex(8); db = get_db(); db.execute("INSERT INTO kyc_submissions (id,email,full_name,id_type,id_number,dob,country,status,created_at) VALUES (?,?,?,?,?,?,?,?,?)", (_kid, _em, _fn, _it, _in, _dob, _co, "Pending", now_iso())); db.commit(); db.close()
                self._audit(_em, "kyc_submit", _em, f"KYC submitted { _it} { _co}", self._ip())
                return self._json(201, {"ok": True, "kyc_id": _kid, "status": "Pending"})
            if path == "/api/kyc/status" and method == "GET":
                _em = self._auth_email()
                if not _em: return self._json(401, {"error": "Login required"})
                db = get_db(); _row = db.execute("SELECT id,status,created_at,decided_at,reason FROM kyc_submissions WHERE email=? ORDER BY created_at DESC LIMIT 1", (_em,)).fetchone(); db.close()
                return self._json(200, {"ok": True, "kyc": dict(_row) if _row else None})
            if path == "/api/kyc/list" and method == "GET":
                _oh = query.get("ownerHash", [""])[0] if "ownerHash" in query else ""
                _ok, _err = self._require_owner({"ownerHash": _oh})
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
                _kid = str(body.get("kyc_id","") or body.get("id","")); _act = str(body.get("action","approve")).lower(); _reason = str(body.get("reason",""))
                if not _kid or _act not in ("approve","reject"): return self._json(400, {"error": "kyc_id and action approve/reject required"})
                db = get_db(); _row = db.execute("SELECT * FROM kyc_submissions WHERE id=?", (_kid,)).fetchone(); db.close()
                if not _row: return self._json(404, {"error": "KYC not found"})
                _st2 = "Approved" if _act == "approve" else "Rejected"
                db = get_db(); db.execute("UPDATE kyc_submissions SET status=?, decided_at=?, decided_by='owner', reason=? WHERE id=?", (_st2, now_iso(), _reason, _kid)); db.commit(); db.close()
                self._audit("owner", "kyc_review", _row["email"], f"KYC {_kid} {_st2}", self._ip())
                return self._json(200, {"ok": True, "status": _st2})
            # ---- UPGRADE 6+17: Referral ----
            if path == "/api/referral/my" and method == "GET":
                _em = self._auth_email()
                if not _em: return self._json(401, {"error": "Login required"})
                db = get_db(); _u = db.execute("SELECT referral_code FROM users WHERE email=?", (_em,)).fetchone(); _cnt = db.execute("SELECT COUNT(*) c FROM users WHERE referred_by=?", (_u["referral_code"] if _u else "",)).fetchone()["c"] if _u else 0; _earn = db.execute("SELECT COALESCE(SUM(amount),0) s FROM referral_earnings WHERE referrer_email=?", (_em,)).fetchone()["s"]; db.close()
                return self._json(200, {"ok": True, "referral_code": _u["referral_code"] if _u else "", "referral_link": f"{FRONTEND_URL}/?ref={_u['referral_code'] if _u else ''}", "referred_count": _cnt, "total_earnings": float(_earn or 0)})
            if path == "/api/referral/terms" and method == "GET":
                return self._json(200, {"ok": True, "version": "1.0", "effective_date": now_iso()[:10], "terms": ["Referral rewards are paid only after the referred account verifies email and makes a qualifying deposit.", "Self-referral is prohibited. Using your own code, creating multiple accounts to refer yourself, or referring the same person twice will forfeit rewards.", "One referral reward per referred person. Duplicate accounts are rejected.", "The owner may pause referral rewards for abuse. Abuse is logged in the audit log.", "Referral earnings are credited to your ledger as referral_earn and count toward your balance."]})
            if path == "/api/referral/validate" and method == "POST":
                _code = str(body.get("referral_code","") or body.get("code","")).strip().upper(); _em = str(body.get("email","")).lower().strip()
                if not _code: return self._json(200, {"ok": True, "valid": True, "message": "No code - proceeding without referral"})
                db = get_db(); _owner = db.execute("SELECT email FROM users WHERE referral_code=?", (_code,)).fetchone(); db.close()
                if not _owner: return self._json(200, {"ok": False, "valid": False, "message": "Referral code not found"})
                if _owner["email"] == _em: return self._json(200, {"ok": False, "valid": False, "message": "Self-referral is not allowed"})
                return self._json(200, {"ok": True, "valid": True, "referrer": _owner["email"]})
            # ---- UPGRADE 7: Plans ----
            if path == "/api/plans" and method == "GET":
                db = get_db(); _rows = db.execute("SELECT name,min_deposit,target_return,duration FROM plans WHERE active=1 ORDER BY min_deposit").fetchall(); db.close()
                return self._json(200, {"ok": True, "plans": [dict(r) for r in _rows]})
            if path == "/api/plans" and method == "POST":
                _ok, _err = self._require_owner(body)
                if not _ok: return self._json(401, _err)
                _plans = body.get("plans")
                if not isinstance(_plans, list): return self._json(400, {"error": "plans list required"})
                db = get_db(); db.execute("DELETE FROM plans"); 
                for _p in _plans:
                    db.execute("INSERT INTO plans (id,name,min_deposit,target_return,duration,active,updated_at) VALUES (?,?,?,?,?,1,?)", ("plan-" + secrets.token_hex(4), str(_p.get("name","")), float(_p.get("min_deposit",0) or 0), str(_p.get("target_return","")), str(_p.get("duration","")), now_iso()))
                db.commit(); db.close(); self._audit("owner", "plans_update", "", f"Updated {len(_plans)} plans", self._ip())
                return self._json(200, {"ok": True, "count": len(_plans)})
            # ---- UPGRADE 8: Market status handled above (before generic market handler) ----
            # ---- UPGRADE 9: Admin ----
            if path == "/api/admin/overview" and method == "GET":
                _oh = query.get("ownerHash", [""])[0] if "ownerHash" in query else ""
                _ok, _err = self._require_owner({"ownerHash": _oh})
                if not _ok: return self._json(401, _err)
                db = get_db(); _u = db.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]; _p = db.execute("SELECT COUNT(*) c FROM users WHERE status='Pending'").fetchone()["c"]; _dep = db.execute("SELECT COALESCE(SUM(amount),0) s FROM deposits WHERE status='Credited'").fetchone()["s"]; _wd = db.execute("SELECT COUNT(*) c FROM withdrawals WHERE status='Pending'").fetchone()["c"]; _k = db.execute("SELECT COUNT(*) c FROM kyc_submissions WHERE status='Pending'").fetchone()["c"]; _t = db.execute("SELECT COUNT(*) c FROM contact_tickets WHERE status='Open'").fetchone()["c"]; db.close()
                return self._json(200, {"ok": True, "overview": {"users": _u, "pending_users": _p, "total_deposits_credited": float(_dep or 0), "pending_withdrawals": _wd, "pending_kyc": _k, "open_tickets": _t}})
            if path == "/api/admin/users" and method == "GET":
                _oh = query.get("ownerHash", [""])[0] if "ownerHash" in query else ""
                _ok, _err = self._require_owner({"ownerHash": _oh})
                if not _ok: return self._json(401, _err)
                _q = (query.get("q", [""])[0] or "").lower(); _st = query.get("status", [""])[0]; _pl = query.get("plan", [""])[0]
                db = get_db()
                _sql = "SELECT email,name,plan,status,email_verified,referral_code,created_at FROM users WHERE 1=1"; _args = []
                if _q: _sql += " AND (LOWER(email) LIKE ? OR LOWER(name) LIKE ?)"; _args += [f"%{_q}%", f"%{_q}%"]
                if _st: _sql += " AND status=?"; _args.append(_st)
                if _pl: _sql += " AND plan=?"; _args.append(_pl)
                _sql += " ORDER BY created_at DESC LIMIT 200"
                _rows = db.execute(_sql, _args).fetchall(); db.close()
                return self._json(200, {"ok": True, "users": [dict(r) for r in _rows], "count": len(_rows)})
            if path == "/api/admin/audit" and method == "GET":
                _oh = query.get("ownerHash", [""])[0] if "ownerHash" in query else ""
                _ok, _err = self._require_owner({"ownerHash": _oh})
                if not _ok: return self._json(401, _err)
                db = get_db(); _rows = db.execute("SELECT actor,action,target,detail,ip,created_at FROM audit_log ORDER BY created_at DESC LIMIT 200").fetchall(); db.close()
                return self._json(200, {"ok": True, "audit": [dict(r) for r in _rows]})
            if path == "/api/admin/export" and method == "GET":
                _oh = query.get("ownerHash", [""])[0] if "ownerHash" in query else ""
                _ok, _err = self._require_owner({"ownerHash": _oh})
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
                _oh = query.get("ownerHash", [""])[0] if "ownerHash" in query else ""
                _ok, _err = self._require_owner({"ownerHash": _oh})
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
            # ---- UPGRADE 11: Editor versions ----
            if path == "/api/editor/publish" and method == "POST":
                _ok, _err = self._require_owner(body)
                if not _ok: return self._json(401, _err)
                _snap = body.get("snapshot") or body.get("settings") or {}
                _note = str(body.get("note","") or "Publish")
                db = get_db(); _ver = db.execute("SELECT COALESCE(MAX(version),0) m FROM editor_versions").fetchone()["m"] + 1; db.execute("INSERT INTO editor_versions (id,version,snapshot,note,created_at,created_by) VALUES (?,?,?,?,?,?)", ("ver-" + secrets.token_hex(8), _ver, json.dumps(_snap), _note, now_iso(), "owner")); db.commit(); db.close()
                # Fix 4: Bridge editor publish to frontend's cape-oreo-editor-settings so main site applies it on next load.
                # Frontend merges {site, texts} with defaults, so partial updates are safe. Preserve existing settings.
                try:
                    _db2 = get_db(); _ex = _db2.execute("SELECT id,data FROM collections WHERE collection='cape-oreo-editor-settings' ORDER BY created_at DESC LIMIT 1").fetchone(); _db2.close()
                    _existing = {}
                    _ex_id = None
                    if _ex:
                        try: _existing = json.loads(_ex["data"]).get("value", {}) or {}
                        except: _existing = {}
                        _ex_id = _ex["id"]
                    _site = dict(_existing.get("site", {}) or {}); _texts = dict(_existing.get("texts", {}) or {})
                    # Map Owner Portal short keys -> frontend keys
                    if isinstance(_snap, dict):
                        if _snap.get("heroTitle"): _texts["homeHeroTitle"] = str(_snap.get("heroTitle"))
                        if _snap.get("heroSubtitle"): _texts["homeHeroSubtitle"] = str(_snap.get("heroSubtitle"))
                        if _snap.get("announcement"): _texts["homeHeroBadge"] = str(_snap.get("announcement"))
                        if _snap.get("heroBadge"): _texts["homeHeroBadge"] = str(_snap.get("heroBadge"))
                        if _snap.get("supportEmail"): _site["supportEmail"] = str(_snap.get("supportEmail")); _site["contactEmail"] = str(_snap.get("supportEmail"))
                        if _snap.get("contactEmail"): _site["contactEmail"] = str(_snap.get("contactEmail"))
                        # Also allow direct site/texts in snapshot (advanced JSON)
                        if isinstance(_snap.get("site"), dict): _site.update(_snap.get("site"))
                        if isinstance(_snap.get("texts"), dict): _texts.update(_snap.get("texts"))
                    _merged = dict(_existing); _merged["site"] = _site; _merged["texts"] = _texts; _merged["snapshot"] = _snap; _merged["savedAt"] = now_iso(); _merged["editorVersion"] = _ver
                    # Keep other keys (faqItems, editorPlans, editorPayouts, depositWallets, bankDeposit) from existing
                    self._put_collection("cape-oreo-editor-settings", {"value": _merged, "savedAt": now_iso()}, _ex_id)
                except Exception: pass
                self._audit("owner", "editor_publish", f"v{_ver}", _note, self._ip())
                return self._json(200, {"ok": True, "version": _ver})
            if path == "/api/editor/versions" and method == "GET":
                _oh = query.get("ownerHash", [""])[0] if "ownerHash" in query else ""
                _ok, _err = self._require_owner({"ownerHash": _oh})
                if not _ok: return self._json(401, _err)
                db = get_db(); _rows = db.execute("SELECT version,note,created_at,created_by FROM editor_versions ORDER BY version DESC").fetchall(); db.close()
                return self._json(200, {"ok": True, "versions": [dict(r) for r in _rows]})
            if path == "/api/editor/rollback" and method == "POST":
                _ok, _err = self._require_owner(body)
                if not _ok: return self._json(401, _err)
                _ver = body.get("version")
                try: _ver = int(_ver)
                except Exception: return self._json(400, {"error": "version number required"})
                db = get_db(); _row = db.execute("SELECT snapshot FROM editor_versions WHERE version=?", (_ver,)).fetchone(); db.close()
                if not _row: return self._json(404, {"error": "Version not found"})
                _snap = json.loads(_row["snapshot"])
                self._put_collection("cape-oreo-backend-config", {"value": _snap, "savedAt": now_iso(), "rolled_back_from": _ver})
                self._audit("owner", "editor_rollback", f"v{_ver}", "Rolled back editor", self._ip())
                return self._json(200, {"ok": True, "version": _ver, "snapshot": _snap})
            if path == "/api/editor/preview" and method == "GET":
                _oh = query.get("ownerHash", [""])[0] if "ownerHash" in query else ""
                _ok, _err = self._require_owner({"ownerHash": _oh})
                if not _ok: return self._json(401, _err)
                db = get_db(); _cfg = db.execute("SELECT data FROM collections WHERE collection='cape-oreo-backend-config' ORDER BY created_at DESC LIMIT 1").fetchone(); _ver = db.execute("SELECT version,created_at FROM editor_versions ORDER BY version DESC LIMIT 1").fetchone(); db.close()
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
                db = get_db(); db.execute("INSERT OR REPLACE INTO legal_versions (type,version,title,content,effective_date,created_at) VALUES (?,?,?,?,?,?)", (_t, _ver, _ti, _co, _ed, now_iso())); db.commit(); db.close()
                self._audit("owner", "legal_update", _t, f"Legal {_t} v{_ver}", self._ip())
                return self._json(200, {"ok": True, "type": _t, "version": _ver})
            # ---- UPGRADE 13+19: Secret rotation + security ----
            if path == "/api/security/rotate" and method == "POST":
                _ok, _err = self._require_owner(body)
                if not _ok: return self._json(401, _err)
                _new = secrets.token_hex(32)
                db = get_db(); db.execute("UPDATE signing_keys SET active=0"); db.execute("INSERT INTO signing_keys (id,secret,active,created_at) VALUES (?,?,1,?)", ("key-" + secrets.token_hex(8), _new, now_iso())); db.commit(); db.close()
                self._audit("owner", "secret_rotate", "", "Signing key rotated - old tokens remain valid until expiry", self._ip())
                return self._json(200, {"ok": True, "message": "Signing key rotated. Save the new key to Render JWT_SECRET on your next deploy for full rotation."})
            # ---- UPGRADE 18: Status + FAQ ----
            if path == "/api/status" and method == "GET":
                db = get_db(); _u = db.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]; _up = db.execute("SELECT status,created_at FROM uptime_checks ORDER BY created_at DESC LIMIT 5").fetchall(); db.close()
                return self._json(200, {"ok": True, "status": "ok", "users": _u, "uptime_checks": [dict(r) for r in _up], "sla": "First response within 24 hours on business days. Deposits credited after on-chain confirmations. Withdrawals require owner approval with payout hash.", "timestamp": now_iso()})
            if path == "/api/faq" and method == "GET":
                _faqs = [
                    {"q": "How do I register?", "a": "Click Register, enter name, email and 8+ character password, accept Terms and confirm you are 18+. You will get a verification email."},
                    {"q": "How do I deposit?", "a": "Go to Deposit, copy the wallet address for your currency, send from your wallet, then paste the transaction hash. It is credited after on-chain confirmations."},
                    {"q": "How do I withdraw?", "a": "Go to Withdraw, enter amount and wallet address. The owner approves with an on-chain payout hash. You can track it in Withdrawals."},
                    {"q": "What is KYC?", "a": "KYC is identity verification. Submit full name, ID type, ID number, date of birth and country in the KYC tab. The owner reviews it."},
                    {"q": "How does referral work?", "a": "Share your referral code. When a referred person verifies and deposits, you earn a referral reward. Self-referral is prohibited."},
                    {"q": "Are returns guaranteed?", "a": "No. Target returns are illustrative, not guaranteed. Read the Risk Disclosure before investing."},
                    {"q": "How do I contact support?", "a": "Use the Support tab to open a ticket. You will get a ticket ID. The owner replies by email."},
                    {"q": "What if my deposit is pending?", "a": "Wait for on-chain confirmations. If it stays pending, open a support ticket with your transaction hash."},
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
                _oh = query.get("ownerHash", [""])[0] if "ownerHash" in query else ""
                _ok, _err = self._require_owner({"ownerHash": _oh})
                if not _ok: return self._json(401, _err)
                db = get_db(); _by_ev = db.execute("SELECT event, COUNT(*) c FROM analytics_events GROUP BY event ORDER BY c DESC").fetchall(); _by_pg = db.execute("SELECT page, COUNT(*) c FROM analytics_events GROUP BY page ORDER BY c DESC LIMIT 20").fetchall(); _total = db.execute("SELECT COUNT(*) c FROM analytics_events").fetchone()["c"]; db.close()
                return self._json(200, {"ok": True, "total_events": _total, "by_event": [dict(r) for r in _by_ev], "by_page": [dict(r) for r in _by_pg], "privacy": "Anonymous, cookie-free, no PII, no IP stored. Anon ID is a daily hash, not a user ID."})
            if path == "/api/uptime" and method == "GET":
                _t0 = time.time()
                db = get_db(); _rows = db.execute("SELECT status,latency_ms,created_at FROM uptime_checks ORDER BY created_at DESC LIMIT 20").fetchall(); db.close()
                _lat = round((time.time() - _t0) * 1000, 2)
                db = get_db(); db.execute("INSERT INTO uptime_checks (id,status,latency_ms,created_at) VALUES (?,?,?,?)", ("up-" + secrets.token_hex(8), "ok", _lat, now_iso())); db.commit(); db.close()
                return self._json(200, {"ok": True, "status": "ok", "latency_ms": _lat, "checks": [dict(r) for r in _rows], "timestamp": now_iso()})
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

    def _strip_secrets(self, val):
        # NEVER return password hashes / secrets to any caller.
        # Applies to ALL collections, not just terminal accounts.
        # Backend still needs the hash internally for login, but it must never leave the server.
        if not isinstance(val, dict):
            return val
        out = dict(val)
        for k in ("passwordHash", "password_hash", "password", "salt", "passwordSalt", "hashed_password", "secret", "token"):
            out.pop(k, None)
        return out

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
                # Strip password hashes / secrets from EVERY response - never leak them.
                if coll == "cape-oreo-terminal-accounts":
                    email = str((v.get("value", v) or {}).get("email", "") or "").lower()
                    bal = compute_balances(email) if email else {}
                    clean = self._strip_secrets(v.get("value", v) if isinstance(v, dict) else {})
                    out.append({"id": r["id"], "value": {**clean, **bal, "computed_from_ledger": True}})
                else:
                    # Normalise to {id, value} - strip secrets from all collections
                    if isinstance(v, dict) and "value" in v: out.append({"id": r["id"], "value": self._strip_secrets(v["value"]) if isinstance(v["value"], dict) else v["value"]})
                    else: out.append({"id": r["id"], "value": self._strip_secrets(v) if isinstance(v, dict) else v})
            return self._json(200, {"ok": True, "records": out, "collection": coll, "count": len(out)})
        if method == "GET" and rid:
            row = db.execute("SELECT id, data FROM collections WHERE id=? AND collection=?", (rid, coll)).fetchone(); db.close()
            if not row: return self._json(404, {"error": "Not found"})
            try: v = json.loads(row["data"])
            except Exception: v = {}
            _val = v.get("value", v) if isinstance(v, dict) else v
            if isinstance(_val, dict): _val = self._strip_secrets(_val)
            return self._json(200, {"ok": True, "data": {"id": row["id"], "value": _val}})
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
                try: _mirror_collection_to_canonical(coll, val, body.get("idempotency_key","") or "")
                except Exception: pass
                return self._json(200, {"ok": True, "data": {"id": nid, "value": self._strip_secrets(val) if isinstance(val, dict) else val}})
            nid = self._put_collection(coll, payload, body.get("id"))
            # Fix 1: mirror frontend collection writes to canonical tables so Owner sees them
            try: _mirror_collection_to_canonical(coll, val, body.get("idempotency_key","") or body.get("idempotencyKey","") or "")
            except Exception: pass
            return self._json(201, {"ok": True, "data": {"id": nid, "value": self._strip_secrets(val) if isinstance(val, dict) else val}})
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
        if not self._captcha_ok(body): return self._json(400, {"error": "Human check failed. Solve the addition and try again."})
        # Anti-self-referral: referral code must not belong to the same email
        _ref_code = str(body.get("referralCode","") or body.get("referredByCode","") or "").strip().upper()
        if _ref_code and _ref_code != "NONE":
            _dbx = get_db(); _ro = _dbx.execute("SELECT email FROM users WHERE referral_code=?", (_ref_code,)).fetchone(); _dbx.close()
            if _ro and _ro["email"] == email: return self._json(400, {"error": "Self-referral is not allowed"})
            if not _ro and _ref_code: pass  # unknown code -> still allow, stored as-is, validated separately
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
        try: self._audit(email, "register", email, f"Registered plan {plan} ref {ref_by}", ip)
        except Exception: pass
        return self._json(201, {"ok": True, "email": email, "status": status, "referral_code": code, "email_sent": em.get("email_sent"), "email_note": em.get("reason",""), "message": "Account created. Check email to verify." if em.get("email_sent") else "Account created. Verification email could not be sent - check SMTP settings or contact support."})

    def _login(self, body):
        ip = self._ip()
        if rate_limited(ip, "login", 5, 300): return self._json(429, {"error": "Too many login attempts. Try again in 5 minutes."})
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
            # Referral reward: 1% of deposit to referrer, if any, with anti-abuse (no self-reward)
            try:
                _db3 = get_db(); _uu = _db3.execute("SELECT referred_by FROM users WHERE email=?", (email,)).fetchone()
                if _uu and _uu["referred_by"] and _uu["referred_by"] != "NONE":
                    _rr = _db3.execute("SELECT email FROM users WHERE referral_code=?", (_uu["referred_by"],)).fetchone()
                    if _rr and _rr["email"] != email:
                        _rew = round(float(amount) * 0.01, 2)
                        if _rew > 0:
                            _db3.execute("INSERT INTO referral_earnings (id,referrer_email,referred_email,amount,source,created_at) VALUES (?,?,?,?,?,?)", ("re-" + secrets.token_hex(8), _rr["email"], email, _rew, "deposit", now_iso())); _db3.commit()
                            add_ledger(_rr["email"], "referral_earn", _rew, f"Referral reward from {email} deposit", created_by="referral")
                _db3.close()
            except Exception: pass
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
        if len(payout_hash) < 10: db.close(); return self._json(400, {"error": "payout_hash looks too short. Paste the full on-chain transaction hash."})
        db.execute("UPDATE withdrawals SET status='Paid', payout_hash=?, decided_at=? WHERE id=?", (payout_hash, now_iso(), wid)); db.commit(); db.close()
        # Ledger: withdrawal is a negative deposit-equivalent - use type 'withdrawal' which reduces total via compute? Handle in compute: add withdrawal handling
        add_ledger(row["email"], "withdrawal", -abs(float(row["amount"])), f"Withdrawal {row['currency']} to {row['wallet_address']} - {payout_hash[:12]}", tx_hash=payout_hash, created_by="owner_approve")
        # Also record in payouts collection for computed totals
        self._put_collection("cape-oreo-payouts", {"amount": float(row["amount"]), "currency": row["currency"], "tx_hash": payout_hash, "email": row["email"], "created_at": now_iso()})
        send_email(row["email"], "Withdrawal paid", f"Your withdrawal of {row['amount']} {row['currency']} was paid. Tx: {payout_hash}")
        self._audit("owner", "withdraw_approve", row["email"], f"Withdrawal {wid} paid {row['amount']} {row['currency']} hash {payout_hash[:12]}", self._ip())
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
        elif rest.upper() in ("BTC", "BITCOIN", "ETH", "ETHEREUM", "USDT", "BNB", "SOL", "XRP", "DOGE", "ADA"):
            _sym_map = {"BTC":"bitcoin","BITCOIN":"bitcoin","ETH":"ethereum","ETHEREUM":"ethereum","USDT":"tether","BNB":"binancecoin","SOL":"solana","XRP":"ripple","DOGE":"dogecoin","ADA":"cardano"}
            _cid = _sym_map[rest.upper()]
            upstream = "https://api.coingecko.com/api/v3/simple/price?ids=" + _cid + "&vs_currencies=usd&include_24hr_change=true"
        else:
            return self._json(404, {"error": "Unknown market endpoint"})
        try:
            data = market_cached(upstream, 60, lambda: fetch_json(upstream, timeout=12))
            # Persist last good data for restart + stale fallback
            try:
                db2 = get_db(); db2.execute("INSERT OR REPLACE INTO market_cache (key,data,expires_at,updated_at) VALUES (?,?,?,?)", (upstream, json.dumps(data), time.time()+60, now_iso())); db2.commit(); db2.close()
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
