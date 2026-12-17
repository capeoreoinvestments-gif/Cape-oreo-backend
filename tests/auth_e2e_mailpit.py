import json, os, re, time, urllib.request, urllib.error, urllib.parse

BASE = os.environ.get("E2E_BASE_URL", "http://127.0.0.1:10000").rstrip("/")
MAILPIT = os.environ.get("MAILPIT_API", "http://127.0.0.1:8025").rstrip("/")
EMAIL = f"capeoreo-e2e-{int(time.time())}@example.test"
PASSWORD = "E2E-Strong-Passphrase-2026!"
NEW_PASSWORD = "E2E-New-Strong-Passphrase-2026!"

def request(path, method="GET", data=None, token=None, base=BASE):
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(base + path, data=json.dumps(data).encode() if data is not None else None, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as res:
            return res.status, json.loads(res.read() or b"{}")
    except urllib.error.HTTPError as e:
        try: body = json.loads(e.read() or b"{}")
        except Exception: body = {}
        return e.code, body

def mail_messages():
    status, payload = request("/api/v1/messages", base=MAILPIT)
    assert status == 200, f"Mailpit API unavailable: HTTP {status}"
    return payload.get("messages", [])

def wait_for_mail(previous_ids, subject, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        for msg in mail_messages():
            if msg.get("ID") not in previous_ids and subject.lower() in msg.get("Subject", "").lower():
                mid = msg["ID"]
                status, detail = request("/api/v1/message/" + urllib.parse.quote(mid), base=MAILPIT)
                assert status == 200
                text = detail.get("Text", "")
                if not text:
                    text = detail.get("HTML", "")
                return mid, text
        time.sleep(1)
    raise AssertionError("Expected message not captured by Mailpit: " + subject)

def token_from_mail(text):
    m = re.search(r"#token=([A-Za-z0-9_.~-]+)", text)
    if not m:
        raise AssertionError("Expected token fragment not found in captured email")
    return urllib.parse.unquote(m.group(1))

# Service and safety invariants.
status, health = request("/api/health")
assert status == 200 and health.get("ok") is True, f"health failed: {status} {health}"
status, caps = request("/api/capabilities")
assert status == 200 and all(caps.get(k) is False for k in (
    "deposits_enabled", "withdrawals_enabled", "trading_enabled",
    "identity_verification_enabled", "referral_rewards_enabled")), caps

# Registration with the real challenge endpoint.
status, challenge = request("/api/captcha")
assert status == 200 and challenge.get("captcha_id")
a, b = map(int, re.findall(r"\d+", challenge["question"]))
before = {m.get("ID") for m in mail_messages()}
status, registered = request("/api/register", "POST", {
    "name": "Cape Oreo E2E",
    "email": EMAIL,
    "password": PASSWORD,
    "captcha_id": challenge["captcha_id"],
    "captcha_answer": str(a+b),
    "terms_accepted": True,
    "age_confirmed": True,
    "plan": "basic"
})
assert status == 201 and registered.get("ok"), f"registration failed: {status} {registered}"
assert registered.get("email_sent") is True, f"verification email not delivered to sink: {registered}"
_, verify_text = wait_for_mail(before, "Verify your Cape Oreo account")
verify_token = token_from_mail(verify_text)
status, verified = request("/api/verify-email", "POST", {"token": verify_token})
assert status == 200 and verified.get("verified") is True, verified
status, replay = request("/api/verify-email", "POST", {"token": verify_token})
assert status == 400, f"verification token replay accepted: {status} {replay}"

# Login, authenticated session, and password reset revocation.
status, login = request("/api/login", "POST", {"email": EMAIL, "password": PASSWORD})
assert status == 200 and login.get("token"), f"login failed: {status} {login}"
old_token = login["token"]
status, me = request("/api/me", token=old_token)
assert status == 200 and me.get("user", {}).get("email") == EMAIL, me

before = {m.get("ID") for m in mail_messages()}
status, forgot = request("/api/forgot-password", "POST", {"email": EMAIL})
assert status == 200 and forgot.get("ok"), forgot
_, reset_text = wait_for_mail(before, "Reset your Cape Oreo password")
reset_token = token_from_mail(reset_text)
status, reset = request("/api/reset-password", "POST", {"token": reset_token, "password": NEW_PASSWORD})
assert status == 200 and reset.get("ok"), reset
status, replay = request("/api/reset-password", "POST", {"token": reset_token, "password": PASSWORD})
assert status == 400, f"password reset token replay accepted: {status} {replay}"
status, revoked = request("/api/me", token=old_token)
assert status == 401, f"old session survived password reset: {status} {revoked}"
status, old_login = request("/api/login", "POST", {"email": EMAIL, "password": PASSWORD})
assert status == 401, f"old password still works: {status} {old_login}"
status, new_login = request("/api/login", "POST", {"email": EMAIL, "password": NEW_PASSWORD})
assert status == 200 and new_login.get("token"), f"new password failed: {status} {new_login}"

# Account enumeration: response shape and message must be identical.
status_a, known = request("/api/forgot-password", "POST", {"email": EMAIL})
status_b, unknown = request("/api/forgot-password", "POST", {"email": "absent-account@example.test"})
assert status_a == status_b == 200
assert known.get("message") == unknown.get("message") == "If an account exists, a reset link was sent."

# Ensure no real inbox is used: every test message must be delivered to the sink.
for msg in mail_messages():
    recipients = msg.get("To", [])
    assert all("example.test" in str(x).lower() for x in recipients), f"unexpected recipient in Mailpit: {recipients}"

print("AUTH E2E PASSED: registration, captured verification, single-use verification, login, /api/me, captured reset, single-use reset, session revocation, old/new password checks, enumeration response, disabled capabilities.")
