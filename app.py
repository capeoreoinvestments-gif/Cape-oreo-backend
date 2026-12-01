
import os, hashlib, secrets, datetime
from flask import Flask, request, jsonify
from flask_cors import CORS

app = Flask(__name__)
app.url_map.strict_slashes = False
FRONTEND_URL = os.environ.get("FRONTEND_URL", "https://1investor.capeoreoinvestments.workers.dev").rstrip("/")
RESEND_API_KEY = os.environ.get("RESEND_API_KEY", "")
FROM_EMAIL = os.environ.get("FROM_EMAIL", "onboarding@resend.dev")
FROM_NAME = os.environ.get("FROM_NAME", "Cape Oreo Investing")
SUPPORT_EMAIL = os.environ.get("SUPPORT_EMAIL", "capeoreoinvestments@gmail.com")

CORS(app, resources={r"/api/*": {"origins": "*", "allow_headers": "*", "methods": ["GET","POST","PUT","DELETE","OPTIONS"]}})

def ok(data=None, **kw):
    d = {"success": True}
    if data is not None: d.update(data)
    d.update(kw)
    return jsonify(d), 200
def err(msg, code=400):
    return jsonify({"success": False, "error": msg}), code

STORE = {
    "settings": {"backendUrl": "https://cape-oreo-backend-3.onrender.com", "frontendUrl": FRONTEND_URL},
    "wallets": [
        {"id":"usdt-trc20","name":"USDT","symbol":"USDT","network":"TRC20","address":"","enabled":True,"minDeposit":10,"note":""},
        {"id":"usdt-erc20","name":"USDT","symbol":"USDT","network":"ERC20","address":"","enabled":True,"minDeposit":10,"note":""},
        {"id":"btc","name":"Bitcoin","symbol":"BTC","network":"BTC","address":"","enabled":True,"minDeposit":10,"note":""},
        {"id":"eth","name":"Ethereum","symbol":"ETH","network":"ERC20","address":"","enabled":True,"minDeposit":10,"note":""},
        {"id":"bnb","name":"BNB","symbol":"BNB","network":"BEP20","address":"","enabled":True,"minDeposit":10,"note":""},
    ],
    "registrations": [], "accounts": [], "deposits": [], "withdrawals": [], "transactions": [],
}
def now_iso():
    return datetime.datetime.utcnow().isoformat() + "Z"

# Return JSON for 405 / 404 instead of Flask HTML page - this was the bug
@app.errorhandler(405)
def handle_405(e):
    return jsonify({"success": False, "error": "Method Not Allowed - v7.1 accepts GET, POST, OPTIONS for this URL. Use POST.", "path": request.path, "method": request.method}), 405
@app.errorhandler(404)
def handle_404(e):
    return jsonify({"success": False, "error": "Not found: " + request.path}), 404

@app.route("/", methods=["GET","POST","OPTIONS"])
def home():
    return jsonify({"service":"Cape Oreo backend v7.1","status":"ok","frontend":FRONTEND_URL}), 200

@app.route("/api/health", methods=["GET","POST","OPTIONS"])
def health():
    return jsonify({"status":"ok","version":"v7.1","frontend":FRONTEND_URL,"emailConfigured": bool(RESEND_API_KEY and RESEND_API_KEY.startswith("re_"))}), 200

@app.route("/api/email-status", methods=["GET","POST","OPTIONS"])
def email_status():
    return jsonify({"emailConfigured": bool(RESEND_API_KEY and RESEND_API_KEY.startswith("re_")), "fromEmail": FROM_EMAIL, "supportEmail": SUPPORT_EMAIL}), 200

@app.route("/api/settings", methods=["GET","POST","OPTIONS"])
@app.route("/api/settings/", methods=["GET","POST","OPTIONS"])
def settings():
    if request.method == "GET":
        return ok({"settings": STORE["settings"]})
    try:
        body = request.get_json(force=True, silent=True) or {}
    except Exception:
        body = {}
    incoming = {}
    if isinstance(body.get("settings"), dict):
        incoming = body["settings"]
    elif isinstance(body, dict):
        incoming = {k:v for k,v in body.items() if k not in ("ownerHash","owner_hash")}
        if not incoming and body:
            incoming = body
    if isinstance(incoming, dict):
        STORE["settings"].update(incoming)
    return ok({"settings": STORE["settings"], "message":"Settings saved (v7.1)", "receivedKeys": list(incoming.keys()) if isinstance(incoming, dict) else []})

@app.route("/api/wallets", methods=["GET","POST","OPTIONS"])
@app.route("/api/wallets/", methods=["GET","POST","OPTIONS"])
def wallets():
    if request.method == "GET":
        return ok({"wallets": STORE["wallets"]})
    try:
        body = request.get_json(force=True, silent=True) or {}
    except Exception:
        body = {}
    lst = None
    if isinstance(body.get("wallets"), list):
        lst = body["wallets"]
    elif isinstance(body, list):
        lst = body
    elif isinstance(body.get("settings"), dict) and isinstance(body["settings"].get("wallets"), list):
        lst = body["settings"]["wallets"]
    if lst is not None:
        STORE["wallets"] = lst
    return ok({"wallets": STORE["wallets"], "message":"Wallets saved (v7.1)"})

@app.route("/api/register", methods=["GET","POST","OPTIONS"])
@app.route("/api/register/", methods=["GET","POST","OPTIONS"])
def register():
    if request.method == "GET":
        return jsonify({"success": False, "error": "Use POST for /api/register", "hint": "POST {name,email,password,referralCode,plan}"}), 405
    if request.method == "OPTIONS":
        return jsonify({"success": True}), 200
    try:
        body = request.get_json(force=True, silent=True) or {}
    except Exception:
        body = {}
    email = (body.get("email") or "").strip().lower()
    name = body.get("name") or body.get("fullName") or ""
    password = body.get("password") or ""
    if not email:
        return err("email is required", 400)
    for r in STORE["registrations"]:
        if r.get("email","").lower()==email:
            return ok({"message":"Already registered, please login","email":email,"already":True})
    code = "CAPE-" + secrets.token_hex(3).upper()[:6]
    rec = {"id": secrets.token_hex(8), "name":name, "email":email, "passwordHash": hashlib.sha256(password.encode()).hexdigest() if password else "", "referralCode": body.get("referralCode") or body.get("referral_code") or "", "myReferralCode": code, "plan": body.get("plan") or "", "status":"Pending", "createdAt": now_iso(), "date": now_iso()}
    STORE["registrations"].append(rec)
    STORE["accounts"].append(dict(rec))
    return ok({"message":"Registration saved","email":email,"referralCode":code,"registration":rec}), 200

@app.route("/api/login", methods=["GET","POST","OPTIONS"])
@app.route("/api/login/", methods=["GET","POST","OPTIONS"])
def login():
    if request.method == "GET":
        return jsonify({"success": False, "error": "Use POST for /api/login"}), 405
    if request.method == "OPTIONS":
        return jsonify({"success": True}), 200
    try:
        body = request.get_json(force=True, silent=True) or {}
    except Exception:
        body = {}
    email = (body.get("email") or "").strip().lower()
    pwd = body.get("password") or ""
    for r in STORE["registrations"]:
        if r.get("email","").lower()==email:
            if r.get("passwordHash") and hashlib.sha256(pwd.encode()).hexdigest()!=r["passwordHash"]:
                return err("Invalid email or password", 401)
            return ok({"message":"Login ok","user":r,"token": secrets.token_hex(16)}), 200
    return err("Account not found, please register", 404)

@app.route("/api/verify", methods=["GET","POST","OPTIONS"])
def verify():
    return ok({"message":"Verified"}), 200
@app.route("/api/forgot", methods=["GET","POST","OPTIONS"])
def forgot():
    return ok({"message":"Reset link sent if account exists"}), 200
@app.route("/api/reset", methods=["GET","POST","OPTIONS"])
def reset():
    return ok({"message":"Password reset ok"}), 200

@app.route("/api/deposit/request", methods=["GET","POST","OPTIONS"])
@app.route("/api/deposit/request/", methods=["GET","POST","OPTIONS"])
def dep_req():
    if request.method == "GET":
        return ok({"deposits": STORE["deposits"]}), 200
    b = request.get_json(force=True, silent=True) or {}
    ref = "CO-DEP-" + secrets.token_hex(4).upper()
    rec = {"reference":ref,"type":"Deposit","status":"Pending","createdAt":now_iso(), **b}
    STORE["deposits"].append(rec); STORE["transactions"].append(rec)
    return ok({"reference":ref,"deposit":rec}), 200

@app.route("/api/withdraw/request", methods=["GET","POST","OPTIONS"])
@app.route("/api/withdraw/request/", methods=["GET","POST","OPTIONS"])
def wd_req():
    if request.method == "GET":
        return ok({"withdrawals": STORE["withdrawals"]}), 200
    b = request.get_json(force=True, silent=True) or {}
    ref = "CO-WD-" + secrets.token_hex(4).upper()
    rec = {"reference":ref,"type":"Withdrawal","status":"Pending","createdAt":now_iso(), **b}
    STORE["withdrawals"].append(rec); STORE["transactions"].append(rec)
    return ok({"reference":ref,"withdrawal":rec}), 200

@app.route("/api/deposits", methods=["GET","POST","OPTIONS"])
def deps():
    email = request.args.get("email","").lower()
    lst = [d for d in STORE["deposits"] if not email or (d.get("email","").lower()==email)]
    return ok({"deposits":lst}), 200
@app.route("/api/withdrawals", methods=["GET","POST","OPTIONS"])
def wds():
    email = request.args.get("email","").lower()
    lst = [d for d in STORE["withdrawals"] if not email or (d.get("email","").lower()==email)]
    return ok({"withdrawals":lst}), 200

@app.route("/api/collection/<name>", methods=["GET","POST","OPTIONS"])
def coll(name):
    mapping = {"cape-oreo-registrations": STORE["registrations"], "cape-oreo-terminal-accounts": STORE["accounts"], "cape-oreo-deposits": STORE["deposits"], "cape-oreo-withdrawals": STORE["withdrawals"], "cape-oreo-transactions": STORE["transactions"], "cape-oreo-editor-settings": [STORE["settings"]]}
    return jsonify({"success":True,"collection":name,"count": len(mapping.get(name,[])), "records": mapping.get(name,[])}), 200

@app.route("/api/deposit/status", methods=["GET","POST","OPTIONS"])
def dep_status():
    b = request.get_json(force=True, silent=True) or {}
    for d in STORE["deposits"]:
        if d.get("reference")==b.get("reference"):
            d["status"]=b.get("status","Confirmed")
            return ok({"deposit":d}), 200
    return err("Not found",404)
@app.route("/api/withdraw/status", methods=["GET","POST","OPTIONS"])
def wd_status():
    b = request.get_json(force=True, silent=True) or {}
    for d in STORE["withdrawals"]:
        if d.get("reference")==b.get("reference"):
            d["status"]=b.get("status","Paid")
            return ok({"withdrawal":d}), 200
    return err("Not found",404)

@app.after_request
def cors_after(resp):
    resp.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin","*")
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
    return resp

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port)
