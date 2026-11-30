# server/app.py — Cape Oreo Investing backend
# Pure Python + PyJWT + SQLite. No framework required beyond PyJWT.
# Run: PORT=3000 python3 server/app.py
# Do NOT paste secrets — DB passwords, JWT secrets, private keys and API keys stay as env vars on the server only.
import os, json, sqlite3, hashlib, hmac, secrets, smtplib
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlparse, parse_qs
import jwt  # PyJWT

# ---- CONFIG (updates automatically from Editor forms) ----
SITE_NAME = "CAPE OREO"
TAGLINE = "INVESTING"
CONTACT_EMAIL = "capeoreoinvestments@gmail.com"
SUPPORT_EMAIL = "capeoreoinvestments@gmail.com"
FRONTEND_URL = "https://1investor.capeoreoinvestments.workers.dev"
API_BASE_URL = "https://cape-oreo-backend-3.onrender.com"
MAINTENANCE_MODE = False
ALLOW_NEW_REGISTRATIONS = True
TOKEN_EXPIRY_HOURS = 168  # 168 = 7 days
PASSWORD_MIN_LENGTH = 8
REQUIRE_EMAIL_VERIFICATION = True
MAX_LOGIN_ATTEMPTS = 5
CORS_ORIGINS = ["https://1investor.capeoreoinvestments.workers.dev"]
GOLD_COLOR = "#FFD700"
CYAN_COLOR = "#00E5FF"
HERO_TITLE = "Your Money Should Work Harder Than You."
HERO_SUBTITLE = "Gold keeps you safe. Crypto makes you rich. Cape Oreo does both — in one beautiful, balanced place."
HERO_BUTTON_TEXT = "Start Investing →"
HERO_BADGE = "THE #1 LUXURY WAY TO GROW MONEY IN 2026 • EST. 2021 • USA"
FOOTER_TEXT = "Gold + Crypto. Balanced by design."
RISK_DISCLOSURE = "Investing in gold & crypto involves risk, including possible loss of principal. Crypto is highly volatile. Past performance is not a guarantee."
PLANS = [{"name":"Starter","min":500,"max":4999,"duration":"1 year","roi":150},{"name":"Growth","min":5000,"max":19999,"duration":"1 year","roi":300},{"name":"Premium","min":20000,"max":99999,"duration":"1 year","roi":600},{"name":"Elite","min":100000,"max":"","duration":"1 year","roi":1000}]
PAYOUTS = [{"amount":178575,"status":"SUCCESSFULLY PAID","url":"https://tronscan.io/transaction/21a5df6557f00fd549af80cd9b0c11046b9aa6d2fb5c7bb84d38f341cd5a0b75/overview"},{"amount":40000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.io/transaction/25371c68416fc0cfa0afb91de99ef654f587d1d7055e937226cdbfe65ccecfd2/overview"},{"amount":100000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.io/transaction/c7439dfae8c030d4c6bbc797dced0e4ef426e7f86dacf8c1b6df08a71b4076f3/overview"},{"amount":150000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.io/transaction/d5699989d7b9515f99a38595219f86dbdc86a3b4889dc0ab50106cacc856a654/overview"},{"amount":10000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.io/transaction/485ea9e4cd48cee50bf95869289d93946b9a592567d1ff5e6622305cfe5663ec/overview"},{"amount":30000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.io/transaction/a28f401caca16c92a7544e3b96158556765ef9118b5e1c8128cf99af8c5b741f/overview"},{"amount":150000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.io/transaction/72ce097aeeb4edbd7a87f18b8ebbe62621826d3265f21fe7aa90924f836c3b86/overview"},{"amount":124238,"status":"SUCCESSFULLY PAID","url":"https://tronscan.io/transaction/2e712ad4ea9ee6ed356a205eed561e26c70010d6d665651f24313cf0270b76a2/overview"},{"amount":56429,"status":"SUCCESSFULLY PAID","url":"https://tronscan.io/transaction/ec17765f7a3051e5f814a5fff7b188c3cbd98eacb365abdbb3e8c47e04cbb447/overview"},{"amount":95028,"status":"SUCCESSFULLY PAID","url":"https://tronscan.io/transaction/2eb55b95c8e381fc6adeaea738d04bdf68bc65bf0710c3af8de9a438a3a2e6e2/overview"},{"amount":100316,"status":"SUCCESSFULLY PAID","url":"https://tronscan.io/transaction/71162d8fd4ba91e275d6bc62e6e3ed3f927fcec68048a685e8e4bd1f2b1d78d1/overview"},{"amount":121934,"status":"SUCCESSFULLY PAID","url":"https://tronscan.io/transaction/dccf437d9772c4b6ec1fdba170e1610203cf3e786290722752e42a57e53f35c9/overview"},{"amount":80000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.io/transaction/bc0c1a62631c2c8379f0050582ce341918990f3fdea6c5bbdfb4bc7a7c48fbb8/overview"},{"amount":500000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.io/transaction/2c6bbf36d44e1a22fc9c9d8b5d3c2a8440107bed46184e2167114ea2435c0c76/overview"},{"amount":150000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.io/transaction/c478863cb20c200ba0f3343ff4026d77d55458158062f41655f1e1cdb71132a1/overview"},{"amount":253229,"status":"SUCCESSFULLY PAID","url":"https://tronscan.io/transaction/12ec805e38bedfcfdfd8bea533074d664398d6ce6e570b256e406513235f668a/overview"},{"amount":100000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.io/transaction/8584f1189fcd5f940838574b7674d40dcaaf4820fc755d4455bf619eb29621b6/overview"},{"amount":150000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.io/transaction/8b3aa542ea146f9f8ffa509bcb1c59ba351fbb83c5d05258af473434ca425722/overview"},{"amount":307400,"status":"SUCCESSFULLY PAID","url":"https://tronscan.io/transaction/1fc7b27a74a4db6c143596ac3c7ccca44201cf79053d82884d9118fa5483ba03/overview"},{"amount":1500000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.io/transaction/37f19db0e7fa99c0a166815ead94aa6e1b90dc46bccdf353b834693201f2581a/overview"},{"amount":249000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/91db546e2e88b525d6102d11926b94a11802a0c508dc6a5d26497a9b54c0df1b/overview"},{"amount":292000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/e519f17dab675ff6d31966d8c810d6662aa7fb394c97ef5b02980f6433d11bc2/overview"},{"amount":106104,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/f1917bddcc847007e2cb986f042b362003a770f8b32bc6dfece1a6c66255fead/overview"},{"amount":40000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/9703ee14cbf72d8bd7fea0fb9d2473d002870d309681c2a0d0689fc544cca958/overview"},{"amount":210000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/1c09084b3b50a25e3db9853261501c0ead8e1134b016e922c55f87505f6d9474/overview"},{"amount":87865,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/56ffd76b7511b21021a90e343fe90adc19c705d8b1065ea1703a9134f25df202/overview"},{"amount":180000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/a81f1fb7ebd3cfa744eb159c2806c2b542b8280da2469acf776c63022be79605/overview"},{"amount":33000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/0de1dd76f9dcd31b7663528852b7c2358c8af4cd4673856720afa8e7c8ce3d06/overview"},{"amount":368019,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/15e257e8843b0936be815144282673fc54079ad755ac959a05bb390dc42340b1/overview"},{"amount":190000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/b72441eff73f8c24f98e752770fd93ad14bdc56a039cc376dbee92316319a1e9/overview"},{"amount":300618,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/746c084de23edb2981a78d1fc08b16d3afd7eb8eae4a9cf42c64d45b2e0a42d7/overview"},{"amount":75000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/1f9ea3f8f41bbca493ec64f28352f627254e39f88597960b0197115577df4484/overview"},{"amount":50595,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/68068b869278660fc625aedad9db4c9722f32aa5ad0dc39aa028117d661c95a0/overview"},{"amount":260000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/9fd60892b352a63311d79786c72b762d3fec1a941f2be44571b27988c2c99892/overview"},{"amount":405122,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/4e21c23c43998f3d7fe5012b57faceb625dfe6da2dbcdfaa8c0be73b1fe1317b/overview"},{"amount":100000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/ef290d14853bc9bf09273a3193e4250a1e66aa6c87d44986dbd2c18f20df6dde/overview"},{"amount":300000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/8c7a24f31cf4044433082088ca3ebbeaf339f00d116d5e9d0b093268c6adb397/overview"},{"amount":102472,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/fa865f1b54e58caa42a2a564af047e266fa03bab67ab1ca90f9c0cd4954833b6/overview"},{"amount":129000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/25fa73d24ce47aa204f844ad321a18179dd0463cb5b133b40c37ee4a4df7d0b0/overview"},{"amount":169998,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/374f995616fd8503386cd913e9e3aff674b768ee3c47fb04586aaf44ad02f702/overview"},{"amount":80000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/6cc883384031348563e5718959b838d1c76315a59ab7b99dcf312a65ea38f207/overview"},{"amount":100007,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/12d513a12e5856fb2184cdca997f93698f830837f7a6b59958f94dfe4505e25e/overview"},{"amount":230049,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/c822f88e12c8b8718bee46fb09810fb96b77d7828c790fcd0b7604e311503cd4/overview"},{"amount":100000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/0f621c56b743294849287aa1754ef56d477568ad2a039a22fcd4861ea222807f/overview"},{"amount":50000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/d33ce1c6bae9bdae93b7462e3b95e1520546a01794615a8c4646cd0eea2ae854/overview"},{"amount":58380,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/634181c8c5bb7d3a48ea48f6f92e75e0e6b54ed4c79ab0ef7545a24ff7e3511c/overview"},{"amount":100000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/85af7686b079f87aa3ba5fbc6046ad377d75566ce2e99874c98e272d3ada0141/overview"},{"amount":66000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/036bfa42221daff27d42bc27cdbe437844353bbbccb3f05e54375f0d4eba600c/overview"},{"amount":175613,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/89353e5b24ad042899a89861b65e9937195e9519b0235bc0086be762ba1d6ae6/overview"},{"amount":215000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/15ed859ae29b049929e29df1136373f3c339c7effebf3f3ef2291acf0b5c613e/overview"},{"amount":160221,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/57676fca0d6ea83805e9c19e690a0f588eff3d3213fd7f8b1e3093d3120cf431/overview"},{"amount":100000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/f2e43bbe6d03265685b7509b71840ee5996f806a708249bc91a1ab247da45317/overview"},{"amount":587520,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/a396dc88b55b362fb946a534c7d1f29f0651d465b8391f890e2744eee94611c7/overview"},{"amount":15000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/ea072665b0f3d8744132957b942ec1ba64cc40c47d27843ec67bf090647769e2/overview"},{"amount":15000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/ceb21f95aef2865d14dbc40e5097178f50a4fdf6149bf7981dd4aff64027b25d/overview"},{"amount":15600,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/ea08b073e7451106ff197ec9d6c89a5bb5afedc077069bfe42cc1ccc5b779d9b/overview"},{"amount":30000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/11293a588a126d863bfe9f3afa18732b2ba6eecda0bcd5477cc68be1a2b36f12/overview"},{"amount":33580,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/4888b037e7484820e53df31f2548f633e5d0b37a7a4787b5cdc418fbf81b6134/overview"},{"amount":45100,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/3669494a53c5b0be033193f6a253264a163db3ce16fb4bff5255318b5e4a1976/overview"},{"amount":49000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/9041f7c8f294bd4e0873325f03c3d9f6d382db3ed776493005d6292046c96abf/overview"},{"amount":63499,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/19c1a91a3a42d2f63f3ab601aed431eab8e5f31b62b55b3fa7771a37250d0275/overview"},{"amount":75000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/0adda6dfbd92825af6f779b811fb2a0c3e57202816ad13a5bda1c9755ad82501/overview"},{"amount":100001,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/29b28a1649676331daaaca6632c38035146088ac53860af28057cdf09f52590c/overview"},{"amount":151151,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/62112f94829b86fd79bd923cd0e87bbd8430ccca3dab93fa1c322d457390c2d0/overview"},{"amount":183000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/2ca0ab99f91c34458acdb7c136dd091d6e0949c095f497325fad22fdc0b965f8/overview"},{"amount":250000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/b533ee1fbcf235594523579cb72b957c8e2f0d4c2899692178106247e4f95f87/overview"},{"amount":399999,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/058153c5f94cd43d15a3ad5b7d4ebea80ba3473253b99ec8c88ab5a99c8e48eb/overview"},{"amount":480000,"status":"SUCCESSFULLY PAID","url":"https://tronscan.org/transaction/d3df56a3a6c50b607c4a04d725c8cd6116f633415a08c7de5e66c5dbf52c6d52/overview"}]

# ---- Secrets + paths (env vars only) ----
JWT_SECRET = os.environ.get("JWT_SECRET", "change-me-in-production")
DATABASE_PATH = "data/cape_oreo.db"
PBKDF2_ITERATIONS = 310000
SALT_BYTES = 16
JWT_ALGORITHM = "HS256"
TOKEN_EXPIRY = timedelta(hours=TOKEN_EXPIRY_HOURS)

def get_db():
    os.makedirs("data", exist_ok=True)
    db = sqlite3.connect(DATABASE_PATH)
    db.row_factory = sqlite3.Row
    db.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, email TEXT UNIQUE, password_hash TEXT, salt TEXT, email_verified INTEGER DEFAULT 0, verification_token TEXT, reset_token TEXT, created_at TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS records (id INTEGER PRIMARY KEY AUTOINCREMENT, collection TEXT, data TEXT, created_at TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS deposits (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT, amount REAL, currency TEXT, method TEXT, reference TEXT, status TEXT, created_at TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS withdrawals (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT, amount REAL, currency TEXT, method TEXT, destination TEXT, reference TEXT, status TEXT, created_at TEXT)")
    db.commit()
    return db

def hash_password(password):
    salt = secrets.token_bytes(SALT_BYTES)  # 16-byte salt
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)  # PBKDF2-HMAC-SHA256 310k iterations
    return dk.hex(), salt.hex()

def check_password(password, stored_hash, salt_hex):
    if salt_hex == "sha256":
        return hmac.compare_digest(hashlib.sha256(password.encode()).hexdigest(), stored_hash)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), PBKDF2_ITERATIONS)
    return hmac.compare_digest(dk.hex(), stored_hash)

def make_jwt(user_id, email):
    now = datetime.now(timezone.utc)
    payload = {"sub": str(user_id), "email": email, "iat": now, "exp": now + TOKEN_EXPIRY}  # JWT HS256, 7-day expiry
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

def set_auth_cookie(handler, token):
    cookie = f"cape_oreo_token={token}; HttpOnly; Path=/; SameSite=Lax; Max-Age={TOKEN_EXPIRY_HOURS * 3600}"  # httpOnly + SameSite=Lax cookie
    handler.send_header("Set-Cookie", cookie)

def clear_auth_cookie(handler):
    handler.send_header("Set-Cookie", "cape_oreo_token=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0")

def send_email(to_email, subject, body, link=None):
    # Dev version: prints + returns devLink. Replace with real SMTP in production.
    dev_link = link or ""
    print(f"[DEV EMAIL] To: {to_email} | Subject: {subject} | Link: {dev_link}")
    print(body)
    return {"sent": False, "dev": True, "devLink": dev_link}

def current_user(handler):
    cookie = SimpleCookie(handler.headers.get("Cookie", ""))
    morsel = cookie.get("cape_oreo_token")
    if not morsel:
        return None
    try:
        payload = jwt.decode(morsel.value, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except Exception:
        return None
    db = get_db()
    row = db.execute("SELECT id, name, email, email_verified FROM users WHERE id = ?", (payload.get("sub"),)).fetchone()
    db.close()
    return dict(row) if row else None

class Handler(BaseHTTPRequestHandler):
    def _cors_headers(self):
        origin = self.headers.get("Origin", "")
        allowed = list(CORS_ORIGINS) if CORS_ORIGINS else [FRONTEND_URL]
        allow_origin = origin if origin in allowed else (FRONTEND_URL if FRONTEND_URL else "*")
        self.send_header("Access-Control-Allow-Origin", allow_origin)
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Vary", "Origin")
    def _json(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self._cors_headers()
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_OPTIONS(self):
        self.send_response(204)
        self._cors_headers()
        self.send_header("Content-Length", "0")
        self.end_headers()
    def _body(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            return json.loads(raw.decode() or "{}")
        except Exception:
            return {}
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/health":
            return self._json(200, {"ok": True, "status": "ok"})
        if path == "/api/me":
            user = current_user(self)
            return self._json(200, {"user": user}) if user else self._json(401, {"error": "Not signed in"})
        if path == "/api/config":
            return self._json(200, {"site_name": SITE_NAME, "hero_title": HERO_TITLE, "plans": PLANS, "payouts": PAYOUTS})
        return self._json(404, {"error": "Not found"})
    def do_POST(self):
        path = urlparse(self.path).path
        data = self._body()
        # POST /api/register
        if path == "/api/register":
            if not ALLOW_NEW_REGISTRATIONS:
                return self._json(403, {"error": "New registrations are closed"}) 
            if MAINTENANCE_MODE:
                return self._json(503, {"error": "Maintenance mode"})
            name = str(data.get("name", "")).strip()
            email = str(data.get("email", "")).strip().lower()
            password = str(data.get("password", ""))
            password_hash_in = str(data.get("passwordHash", "") or data.get("password_hash", ""))
            if len(name) < 2 or "@" not in email or (len(password) < PASSWORD_MIN_LENGTH and not password_hash_in):
                return self._json(400, {"error": "Please check name, email and password length"})
            db = get_db()
            if db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone():
                db.close()
                return self._json(409, {"error": "An account with this email already exists"})
            pw_hash, salt = (password_hash_in, "sha256") if password_hash_in else hash_password(password)
            token = secrets.token_urlsafe(32)
            db.execute("INSERT INTO users (name, email, password_hash, salt, email_verified, verification_token, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)", (name, email, pw_hash, salt, 0, token, datetime.now(timezone.utc).isoformat()))
            db.commit(); db.close()
            result = send_email(email, "Verify your Cape Oreo email", "Please verify your email.", link=f"{FRONTEND_URL}/verify-email?token={token}")
            return self._json(201, {"ok": True, "devLink": result.get("devLink")})
        # POST /api/settings — Editor backend-URL / frontend-URL sync. Always 200 when the backend is reachable; the frontend treats this as best-effort config, not user data.
        if path == "/api/settings":
            db = get_db(); db.execute("INSERT INTO records (collection, data, created_at) VALUES (?, ?, ?)", ("cape-oreo-backend-config", json.dumps(data), datetime.now(timezone.utc).isoformat())); db.commit(); db.close()
            return self._json(200, {"ok": True})
        # POST /api/wallets — deposit wallet config from the Editor.
        if path == "/api/wallets":
            db = get_db(); db.execute("INSERT INTO records (collection, data, created_at) VALUES (?, ?, ?)", ("cape-oreo-wallets", json.dumps(data), datetime.now(timezone.utc).isoformat())); db.commit(); db.close()
            return self._json(200, {"ok": True})
        # POST /api/deposit/request
        if path == "/api/deposit/request":
            email = str(data.get("email", "")).strip().lower(); amount = data.get("amount", 0); reference = str(data.get("reference", ""))
            if not email or not amount:
                return self._json(400, {"error": "Email and amount are required"})
            db = get_db(); db.execute("INSERT INTO deposits (email, amount, currency, method, reference, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)", (email, float(amount), str(data.get("currency", "USDT")), str(data.get("method", "")), reference, "Pending", datetime.now(timezone.utc).isoformat())); db.commit(); db.close()
            return self._json(201, {"ok": True, "reference": reference})
        # POST /api/withdraw/request
        if path == "/api/withdraw/request":
            email = str(data.get("email", "")).strip().lower(); amount = data.get("amount", 0); reference = str(data.get("reference", ""))
            if not email or not amount:
                return self._json(400, {"error": "Email and amount are required"})
            db = get_db(); db.execute("INSERT INTO withdrawals (email, amount, currency, method, destination, reference, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (email, float(amount), str(data.get("currency", "USDT")), str(data.get("method", "")), str(data.get("destination", "")), reference, "Pending", datetime.now(timezone.utc).isoformat())); db.commit(); db.close()
            return self._json(201, {"ok": True, "reference": reference})
        # POST /api/collection/<name> — generic fallback used by the frontend sync queue when a specific endpoint rejects a queued record (e.g. a registration that only carries passwordHash). Never 404s.
        if path.startswith("/api/collection/"):
            collection = path[len("/api/collection/"):].strip() or "cape-oreo-records"
            db = get_db(); db.execute("INSERT INTO records (collection, data, created_at) VALUES (?, ?, ?)", (collection, json.dumps(data), datetime.now(timezone.utc).isoformat())); db.commit(); db.close()
            return self._json(201, {"ok": True, "collection": collection})
        # POST /api/login
        if path == "/api/login":
            email = str(data.get("email", "")).strip().lower()
            password = str(data.get("password", ""))
            db = get_db()
            row = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            db.close()
            if not row or not check_password(password, row["password_hash"], row["salt"]):
                return self._json(401, {"error": "Invalid email or password"})
            user_id = row["id"] if row else 0
            token = make_jwt(user_id, email)
            self.send_response(200); self._cors_headers(); set_auth_cookie(self, token); self.send_header("Content-Type", "application/json"); self.end_headers()
            self.wfile.write(json.dumps({"ok": True, "user": {"email": email}}).encode())
            return
        # POST /api/logout
        if path == "/api/logout":
            self.send_response(200); self._cors_headers(); clear_auth_cookie(self); self.send_header("Content-Type", "application/json"); self.end_headers()
            self.wfile.write(json.dumps({"ok": True}).encode())
            return
        # POST /api/resend-verification
        if path == "/api/resend-verification":
            email = str(data.get("email", "")).strip().lower()
            token = secrets.token_urlsafe(32)
            db = get_db(); db.execute("UPDATE users SET verification_token = ? WHERE email = ?", (token, email)); db.commit(); db.close()
            result = send_email(email, "Resend verification", "Here is your verification link.", link=f"{FRONTEND_URL}/verify-email?token={token}")
            return self._json(200, {"ok": True, "devLink": result.get("devLink")})
        # POST /api/forgot-password
        if path == "/api/forgot-password":
            email = str(data.get("email", "")).strip().lower()
            token = secrets.token_urlsafe(32)
            db = get_db(); db.execute("UPDATE users SET reset_token = ? WHERE email = ?", (token, email)); db.commit(); db.close()
            result = send_email(email, "Reset your password", "Use this link to reset your password.", link=f"{FRONTEND_URL}/reset-password?token={token}")
            return self._json(200, {"ok": True, "devLink": result.get("devLink")})
        # POST /api/reset-password
        if path == "/api/reset-password":
            token = str(data.get("token", "")); password = str(data.get("password", ""))
            if len(password) < PASSWORD_MIN_LENGTH:
                return self._json(400, {"error": "Password is too short"})
            pw_hash, salt = hash_password(password)
            db = get_db(); db.execute("UPDATE users SET password_hash = ?, salt = ?, reset_token = NULL WHERE reset_token = ?", (pw_hash, salt, token)); db.commit(); db.close()
            return self._json(200, {"ok": True})
        # POST /api/verify-email
        if path == "/api/verify-email":
            token = str(data.get("token", ""))
            db = get_db(); db.execute("UPDATE users SET email_verified = 1, verification_token = NULL WHERE verification_token = ?", (token,)); db.commit(); db.close()
            return self._json(200, {"ok": True})
        return self._json(404, {"error": "Not found"})
    def log_message(self, *args):
        pass

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "3000"))
    print(f"Cape Oreo backend on port {port} — SQLite at {DATABASE_PATH}")
    HTTPServer(("0.0.0.0", port), Handler).serve_forever()
