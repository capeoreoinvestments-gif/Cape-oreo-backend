import os
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


class FakeDB:
    def __init__(self, row=None):
        self.row = row
        self.calls = []
        self.committed = False
        self.closed = False

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        return self

    def fetchone(self):
        return self.row

    def commit(self):
        self.committed = True

    def close(self):
        self.closed = True


class RegistrationRequest:
    def __init__(self):
        self.ip = "203.0.113.10"

    def _ip(self):
        return self.ip

    def _captcha_ok(self, body):
        return True

    def _audit(self, *args):
        return None

    def _json(self, status, payload):
        return status, payload


class LoginRequest:
    def __init__(self):
        self.ip = "203.0.113.10"
        self.cleared = None

    def _ip(self):
        return self.ip

    def _is_locked(self, email):
        return False

    def _clear_failed_logins(self, email):
        self.cleared = email

    def _audit(self, *args):
        return None

    def _json(self, status, payload):
        return status, payload


class SelfServiceRegistrationTests(unittest.TestCase):
    def test_new_registration_is_active_without_owner_approval_but_requires_email_verification(self):
        user_db = FakeDB()
        verification_db = FakeDB()
        request = RegistrationRequest()
        with patch.object(backend, "rate_limited", return_value=False), \
             patch.object(backend, "get_db", side_effect=[user_db, verification_db]), \
             patch.object(backend, "hash_password", return_value="argon2-test-hash"), \
             patch.object(backend, "token_digest", return_value="token-digest"), \
             patch.object(backend, "send_email", return_value={"email_sent": True}), \
             patch.object(backend, "add_ledger"), \
             patch.object(backend, "REQUIRE_OWNER_APPROVAL", True), \
             patch.object(backend, "AUTO_APPROVE", False):
            result = backend.H._register(request, {
                "name": "Test Member",
                "email": "member@example.com",
                "password": "long-test-password-123",
                "terms_accepted": True,
                "age_confirmed": True,
                "captcha_answer": "not-used-by-mock",
            })

        self.assertEqual(result[0], 201)
        self.assertEqual(result[1]["status"], "Success")
        user_insert = next(call for call in user_db.calls if call[0].startswith("INSERT INTO users"))
        self.assertEqual(user_insert[1][7], "Success")
        self.assertTrue(any(call[0].startswith("INSERT INTO email_verifications") for call in verification_db.calls))
        self.assertTrue(user_db.committed)
        self.assertTrue(verification_db.committed)

    def test_registration_reports_email_delivery_failure_without_claiming_email_was_sent(self):
        request = RegistrationRequest()
        user_db, verification_db = FakeDB(), FakeDB()
        with patch.object(backend, "rate_limited", return_value=False), \
             patch.object(backend, "get_db", side_effect=[user_db, verification_db]), \
             patch.object(backend, "hash_password", return_value="argon2-test-hash"), \
             patch.object(backend, "token_digest", return_value="token-digest"), \
             patch.object(backend, "send_email", return_value={"email_sent": False, "reason": "SMTP unavailable"}), \
             patch.object(backend, "add_ledger"):
            result = backend.H._register(request, {
                "name": "Test Member",
                "email": "member@example.com",
                "password": "long-test-password-123",
                "terms_accepted": True,
                "age_confirmed": True,
                "captcha_answer": "not-used-by-mock",
            })
        self.assertEqual(result[0], 201)
        self.assertFalse(result[1]["email_sent"])
        self.assertIn("delivery could not be confirmed", result[1]["message"])
        self.assertIn("SMTP unavailable", result[1]["email_note"])

    def test_active_verified_user_can_login_without_owner_approval(self):
        row = {
            "email": "member@example.com",
            "password_hash": "stored-hash",
            "email_verified": 1,
            "status": "Success",
            "session_version": 0,
            "name": "Test Member",
            "plan": "Growth",
            "referral_code": "CAPE-TEST",
        }
        request = LoginRequest()
        with patch.object(backend, "rate_limited", return_value=False), \
             patch.object(backend, "JWT_SECRET", "unit-test-signing-secret"), \
             patch.object(backend, "get_db", return_value=FakeDB(row)), \
             patch.object(backend, "verify_password", return_value=True), \
             patch.object(backend, "password_hash_needs_upgrade", return_value=False), \
             patch.object(backend, "make_token", return_value="signed-user-token"), \
             patch.object(backend, "compute_balances", return_value={"available": 0}):
            result = backend.H._login(request, {
                "email": "member@example.com",
                "password": "long-test-password-123",
            })
        self.assertEqual(result[0], 200)
        self.assertEqual(result[1]["token"], "signed-user-token")
        self.assertEqual(request.cleared, "member@example.com")

    def test_email_verification_remains_mandatory_before_login(self):
        row = {
            "email": "member@example.com",
            "password_hash": "stored-hash",
            "email_verified": 0,
            "status": "Success",
            "session_version": 0,
            "name": "Test Member",
            "plan": "Growth",
            "referral_code": "CAPE-TEST",
        }
        request = LoginRequest()
        with patch.object(backend, "rate_limited", return_value=False), \
             patch.object(backend, "JWT_SECRET", "unit-test-signing-secret"), \
             patch.object(backend, "get_db", return_value=FakeDB(row)), \
             patch.object(backend, "verify_password", return_value=True), \
             patch.object(backend, "password_hash_needs_upgrade", return_value=False):
            result = backend.H._login(request, {
                "email": "member@example.com",
                "password": "long-test-password-123",
            })
        self.assertEqual(result[0], 403)
        self.assertEqual(result[1]["code"], "EMAIL_NOT_VERIFIED")

    def test_deactivated_account_cannot_login_even_after_email_verification(self):
        row = {
            "email": "member@example.com",
            "password_hash": "stored-hash",
            "email_verified": 1,
            "status": "Deactivated",
            "session_version": 0,
            "name": "Test Member",
            "plan": "Growth",
            "referral_code": "CAPE-TEST",
        }
        request = LoginRequest()
        with patch.object(backend, "rate_limited", return_value=False), \
             patch.object(backend, "JWT_SECRET", "unit-test-signing-secret"), \
             patch.object(backend, "get_db", return_value=FakeDB(row)), \
             patch.object(backend, "verify_password", return_value=True), \
             patch.object(backend, "password_hash_needs_upgrade", return_value=False):
            result = backend.H._login(request, {
                "email": "member@example.com",
                "password": "long-test-password-123",
            })
        self.assertEqual(result[0], 403)
        self.assertIn("deactivated", result[1]["error"].lower())


if __name__ == "__main__":
    unittest.main()
