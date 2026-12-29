import os
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


class WelcomeEmailTests(unittest.TestCase):
    def test_four_templates_render_the_same_subject_with_distinct_designs(self):
        rendered = {
            template_id: backend._welcome_email_content("Sample Name", template_id)
            for template_id in backend.WELCOME_EMAIL_TEMPLATES
        }
        self.assertEqual(len(rendered), 4)
        self.assertTrue(all(value[0] == "Welcome to Cape Oreo Investing" for value in rendered.values()))
        self.assertEqual(len({value[2] for value in rendered.values()}), 4)
        self.assertIn("first sign-in is complete", rendered["signature-gold"][1])
        self.assertNotIn("Verify your Cape Oreo account", rendered["signature-gold"][1])
        self.assertIn("first sign-in is complete", rendered["institutional-blue"][2])
        self.assertIn("Open Your Dashboard", rendered["warm-neutral"][2])
        future_html = rendered["future-capital"][2]
        self.assertIn("A clearer view", future_html)
        self.assertIn("Global markets. Disciplined investing.", future_html)
        self.assertIn("#20DDF4", future_html)
        self.assertIn("CAPE OREO", future_html)
        self.assertIn("ENTER YOUR DASHBOARD", future_html)
        for template_id, (_, text_body, html_body) in rendered.items():
            if template_id == "future-capital":
                self.assertIn("Dashboard > Deposit", text_body)
                self.assertIn("Receiving Enabled", text_body)
                self.assertIn("within 30 minutes", text_body)
                self.assertIn("when the withdrawal option is enabled for their account", text_body)
                self.assertIn("within one hour", text_body)
                continue
            self.assertIn("Deposit section of your dashboard", text_body)
            self.assertIn("within 30 minutes", text_body)
            self.assertIn("within one hour", text_body)
            self.assertIn("Deposit</strong> section of your dashboard", html_body)
            self.assertIn("within <strong style=", html_body)

    def test_future_capital_matches_approved_site_brand_and_email_layout(self):
        subject, text_body, html_body = backend._welcome_email_content("Sample Name", "future-capital")
        self.assertEqual(subject, "Welcome to Cape Oreo Investing")
        self.assertIn("Your Cape Oreo account is ready.", text_body)
        for content in ["A clearer view", "starts here.", "Your Cape Oreo account is ready.", "Your<br>Investments", "Performance<br>Insights", "Account<br>Security", "ENTER YOUR DASHBOARD", "Global markets. Disciplined investing."]:
            self.assertIn(content, html_body)
        self.assertIn("cape-oreo-site-mark.png", html_body)
        self.assertIn("welcome-global-globe-email.png", html_body)
        self.assertIn("welcome-icon-investments.png", html_body)
        self.assertIn("welcome-icon-performance.png", html_body)
        self.assertIn("welcome-icon-security.png", html_body)
        self.assertIn("welcome-cyan-wave.png", html_body)
        self.assertIn("Dashboard > Deposit", text_body)
        self.assertIn("Receiving Enabled", text_body)
        self.assertIn("within 30 minutes", text_body)
        self.assertIn("required network confirmations", text_body)
        self.assertIn("when the withdrawal option is enabled for their account", text_body)
        self.assertIn("within one hour", text_body)
        self.assertIn("DEPOSIT WALLET", html_body)
        self.assertIn("WITHDRAWALS", html_body)
        self.assertIn("Dashboard &gt; Deposit", html_body)
        self.assertIn("Receiving Enabled", html_body)
        self.assertIn("within <strong style=\"color:#F4FBFF;\">30 minutes</strong>", html_body)
        self.assertIn("withdrawal option is enabled for their account", html_body)
        self.assertIn("within <strong style=\"color:#F4FBFF;\">one hour</strong>", html_body)

    def test_future_capital_is_the_default_welcome_design(self):
        self.assertEqual(backend._welcome_email_content("Sample Name")[2], backend._welcome_email_content("Sample Name", "future-capital")[2])

    def test_welcome_name_is_html_escaped(self):
        _, text_body, html_body = backend._welcome_email_content('<img src=x onerror=alert(1)>', "signature-gold")
        self.assertIn('<img src=x onerror=alert(1)>', text_body)
        self.assertNotIn('<img src=x onerror=alert(1)>', html_body)
        self.assertIn('&lt;img src=x onerror=alert(1)&gt;', html_body)

    def test_invalid_template_is_rejected(self):
        with self.assertRaises(ValueError):
            backend._welcome_email_content("Sample Name", "unknown-template")

    def test_welcome_email_is_not_sent_before_owner_activation(self):
        with patch.object(backend, "_owner_setting_get", return_value="0"), patch.object(backend, "send_email") as send:
            result = backend._send_welcome_email("user@example.com", "Sample Name")
        self.assertFalse(result["email_sent"])
        self.assertFalse(result["attempted"])
        send.assert_not_called()

    def test_active_template_is_used_for_first_verified_sign_in_welcome_email(self):
        def setting(key):
            return {"welcome_email_active": "1", "welcome_email_template": "warm-neutral"}.get(key, "")
        with patch.object(backend, "_owner_setting_get", side_effect=setting), patch.object(
            backend, "send_email", return_value={"email_sent": True, "provider": "unit-test"}
        ) as send:
            result = backend._send_welcome_email("user@example.com", "Sample Name")
        self.assertTrue(result["email_sent"])
        self.assertTrue(result["attempted"])
        self.assertEqual(result["template_id"], "warm-neutral")
        args, kwargs = send.call_args
        self.assertEqual(args[0], "user@example.com")
        self.assertEqual(args[1], "Welcome to Cape Oreo Investing")
        self.assertIn("Sample Name", kwargs["html_body"])

    def test_owner_welcome_email_endpoint_rejects_requests_without_owner_session(self):
        class Request:
            path = "/api/owner/welcome-email"
            headers = {}
            _request_id = ""
            def _body(self):
                return {"template_id": "signature-gold", "active": True}
            def _json(self, code, payload):
                return code, payload
            def _require_owner(self, body):
                return False, {"error": "Owner session required"}
        with patch.object(backend.H, "_request_guard", return_value=None):
            status, payload = backend.H._route(Request(), "POST")
        self.assertEqual(status, 401)
        self.assertIn("session", payload["error"].lower())


class FakeDatabase:
    def __init__(self, user_row=None, claim_row=None):
        self.user_row = user_row
        self.claim_row = claim_row
        self.calls = []
        self.last_sql = ""
        self.committed = False
        self.rolled_back = False
        self.closed = False

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        self.last_sql = sql
        return self

    def fetchone(self):
        sql = self.last_sql.lower()
        if "select * from users where email=?" in sql:
            return self.user_row
        if "select email from users where email=?" in sql:
            return None
        if "select id from users where upper(referral_code)=?" in sql:
            return None
        if "update users set first_login_at" in sql:
            return self.claim_row
        return None

    def commit(self):
        self.committed = True

    def rollback(self):
        self.rolled_back = True

    def close(self):
        self.closed = True


class FakeRequest:
    def _ip(self):
        return "203.0.113.27"

    def _json(self, status, payload):
        return status, payload

    def _captcha_ok(self, body):
        return True

    def _is_locked(self, email):
        return False

    def _clear_failed_logins(self, email):
        return None

    def _audit(self, *args, **kwargs):
        return None


class WelcomeEmailTimingTests(unittest.TestCase):
    def _user(self, verified=True):
        return {
            "id": "u-test", "email": "member@example.com", "name": "Tier Member",
            "password_hash": "test-hash", "plan": "Premium", "status": "Success",
            "email_verified": int(verified), "session_version": 0,
            "referral_code": "CAPE-TEST", "first_login_at": None,
        }

    def test_registration_sends_verification_only_and_persists_selected_plan(self):
        registration_db = FakeDatabase()
        verification_db = FakeDatabase()
        request = FakeRequest()
        body = {
            "name": "Tier Member", "email": "member@example.com",
            "password": "A-strong-password-2026!", "plan": "Premium",
            "terms_accepted": True, "age_confirmed": True,
        }
        with patch.object(backend, "rate_limited", return_value=False), \
             patch.object(backend, "password_meets_minimum", return_value=True), \
             patch.object(backend, "hash_password", return_value="test-hash"), \
             patch.object(backend, "get_db", side_effect=[registration_db, verification_db]), \
             patch.object(backend, "_send_verification_email", return_value={"email_sent": True, "provider": "unit-test"}) as verification_send, \
             patch.object(backend, "_send_welcome_email") as welcome_send, \
             patch.object(backend, "_log_email_delivery"), \
             patch.object(backend, "add_ledger"), \
             patch.object(backend.secrets, "token_hex", return_value="ABCDEF0123456789"), \
             patch.object(backend.secrets, "token_urlsafe", return_value="verification-token"):
            status, payload = backend.H._register(request, body)

        self.assertEqual(status, 201)
        self.assertFalse(payload["welcome_email_sent"])
        verification_send.assert_called_once()
        welcome_send.assert_not_called()
        insert = next(call for call in registration_db.calls if "INSERT INTO users" in call[0])
        self.assertIn("plan", insert[0])
        self.assertEqual(insert[1][4], "Premium")

    def test_first_successful_verified_login_sends_welcome_once_and_returns_saved_plan(self):
        login_db = FakeDatabase(user_row=self._user(verified=True))
        claim_db = FakeDatabase(claim_row={"name": "Tier Member"})
        welcome_result = {"email_sent": True, "attempted": True, "provider": "unit-test"}
        with patch.object(backend, "rate_limited", return_value=False), \
             patch.object(backend, "JWT_SECRET", "test-jwt-secret"), \
             patch.object(backend, "verify_password", return_value=True), \
             patch.object(backend, "password_hash_needs_upgrade", return_value=False), \
             patch.object(backend, "make_token", return_value="signed-token"), \
             patch.object(backend, "compute_balances", return_value={"available": 0}), \
             patch.object(backend, "get_db", side_effect=[login_db, claim_db]), \
             patch.object(backend, "_send_welcome_email", return_value=welcome_result) as welcome_send, \
             patch.object(backend, "_log_email_delivery") as email_log:
            status, payload = backend.H._login(FakeRequest(), {"email": "member@example.com", "password": "correct"})

        self.assertEqual(status, 200)
        self.assertEqual(payload["user"]["plan"], "Premium")
        welcome_send.assert_called_once_with("member@example.com", "Tier Member")
        email_log.assert_called_once_with("welcome_first_sign_in", welcome_result)
        claim_sql, claim_params = claim_db.calls[0]
        self.assertIn("first_login_at IS NULL", claim_sql)
        self.assertIn("email_verified=1", claim_sql)
        self.assertIn("status='Success'", claim_sql)
        self.assertEqual(claim_params[1], "member@example.com")
        self.assertTrue(claim_db.committed)
        self.assertTrue(claim_db.closed)

    def test_subsequent_login_does_not_send_a_second_welcome(self):
        login_db = FakeDatabase(user_row=self._user(verified=True))
        claim_db = FakeDatabase(claim_row=None)
        with patch.object(backend, "rate_limited", return_value=False), \
             patch.object(backend, "JWT_SECRET", "test-jwt-secret"), \
             patch.object(backend, "verify_password", return_value=True), \
             patch.object(backend, "password_hash_needs_upgrade", return_value=False), \
             patch.object(backend, "make_token", return_value="signed-token"), \
             patch.object(backend, "compute_balances", return_value={}), \
             patch.object(backend, "get_db", side_effect=[login_db, claim_db]), \
             patch.object(backend, "_send_welcome_email") as welcome_send:
            status, payload = backend.H._login(FakeRequest(), {"email": "member@example.com", "password": "correct"})
        self.assertEqual(status, 200)
        welcome_send.assert_not_called()

    def test_unverified_account_does_not_claim_or_send_welcome(self):
        login_db = FakeDatabase(user_row=self._user(verified=False))
        with patch.object(backend, "rate_limited", return_value=False), \
             patch.object(backend, "JWT_SECRET", "test-jwt-secret"), \
             patch.object(backend, "verify_password", return_value=True), \
             patch.object(backend, "get_db", return_value=login_db), \
             patch.object(backend, "_send_welcome_email") as welcome_send:
            status, payload = backend.H._login(FakeRequest(), {"email": "member@example.com", "password": "correct"})
        self.assertEqual(status, 403)
        self.assertEqual(payload["code"], "EMAIL_NOT_VERIFIED")
        welcome_send.assert_not_called()
        self.assertFalse(any("first_login_at" in sql for sql, _ in login_db.calls))

    def test_first_login_migration_backfills_existing_accounts(self):
        source = Path(backend.__file__).read_text(encoding="utf-8")
        self.assertIn('("users", "first_login_at", "TEXT")', source)
        self.assertIn("UPDATE users SET first_login_at=COALESCE(created_at,?) WHERE first_login_at IS NULL", source)


if __name__ == "__main__":
    unittest.main()
