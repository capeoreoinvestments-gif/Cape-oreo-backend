import os
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


class FakeCursor:
    def __init__(self, row=None, rows=None):
        self.row = row
        self.rows = rows or []

    def fetchone(self):
        return self.row

    def fetchall(self):
        return self.rows


class FakeDB:
    def __init__(self, one=None, many=None):
        self.one = one
        self.many = many or []
        self.calls = []
        self.closed = False
        self.committed = False

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        if "SELECT referral_code FROM users WHERE LOWER(email)=?" in sql:
            return FakeCursor(row={"referral_code": "CAPE-REFERRER123456"})
        if "SELECT name,created_at,status,email_verified FROM users" in sql:
            return FakeCursor(rows=self.many)
        if "SELECT email,referral_code FROM users" in sql or "SELECT email FROM users WHERE UPPER(BTRIM(referral_code))" in sql:
            return FakeCursor(row=self.one)
        return FakeCursor()

    def commit(self):
        self.committed = True

    def close(self):
        self.closed = True


class StubRequest:
    def __init__(self, path="/api/referral/my", body=None, email="owner@example.com"):
        self.path = path
        self.body = body or {}
        self.email = email
        self.client_address = ("127.0.0.1", 12345)

    def _json(self, status, payload):
        return status, payload

    def _auth_email(self):
        return self.email

    def _body(self):
        return self.body

    def _ip(self):
        return "127.0.0.1"

    def _captcha_ok(self, body):
        return True

    def _audit(self, *args, **kwargs):
        return None


class ReferralAttributionTests(unittest.TestCase):
    def test_authenticated_referral_history_returns_names_without_emails(self):
        db = FakeDB(many=[
            {"name": "Jordan Example", "created_at": "2026-12-26T10:00:00+00:00", "status": "Success", "email_verified": 1},
            {"name": "Casey Example", "created_at": "2026-12-25T10:00:00+00:00", "status": "Success", "email_verified": 0},
        ])
        request = StubRequest()
        with patch.object(backend.H, "_request_guard", return_value=None), patch.object(backend, "get_db", return_value=db):
            status, payload = backend.H._route(request, "GET")
        self.assertEqual(status, 200)
        self.assertEqual(payload["referral_code"], "CAPE-REFERRER123456")
        self.assertEqual(payload["referred_count"], 2)
        self.assertEqual(payload["active_count"], 1)
        self.assertEqual(payload["pending_count"], 1)
        self.assertEqual([item["name"] for item in payload["referrals"]], ["Jordan Example", "Casey Example"])
        self.assertEqual([item["status"] for item in payload["referrals"]], ["Active", "Pending"])
        self.assertTrue(all("email" not in item and "referred_email" not in item for item in payload["referrals"]))
        self.assertEqual(payload["total_earnings"], 0.0)
        self.assertEqual(payload["pending_earnings"], 0.0)
        self.assertTrue(db.closed)

    def test_referral_validate_looks_up_codes_case_insensitively(self):
        db = FakeDB(one={"email": "referrer@example.com", "referral_code": "CAPE-REFERRER123456"})
        request = StubRequest(
            path="/api/referral/validate",
            body={"referral_code": "cape-referrer123456", "email": "new@example.com"},
        )
        with patch.object(backend.H, "_request_guard", return_value=None), patch.object(backend, "get_db", return_value=db):
            status, payload = backend.H._route(request, "POST")
        self.assertEqual(status, 200)
        self.assertTrue(payload["valid"])
        self.assertIn("UPPER(BTRIM(referral_code))", db.calls[0][0])
        self.assertTrue(db.closed)

    def test_registration_rejects_an_unknown_referral_code(self):
        referral_db = FakeDB(one=None)
        request = StubRequest()
        body = {
            "name": "New Member",
            "email": "new@example.com",
            "password": "long-enough-password",
            "referralCode": "CAPE-NOTFOUND",
            "terms_accepted": True,
            "age_confirmed": True,
        }
        with patch.object(backend, "rate_limited", return_value=False), \
             patch.object(backend, "password_meets_minimum", return_value=True), \
             patch.object(backend, "get_db", return_value=referral_db):
            status, payload = backend.H._register(request, body)
        self.assertEqual(status, 400)
        self.assertIn("Referral code not found", payload["error"])
        self.assertTrue(referral_db.closed)

    def test_registration_rejects_self_referral_case_insensitively(self):
        referral_db = FakeDB(one={"email": "NEW@example.com", "referral_code": "CAPE-OWN123456789"})
        request = StubRequest()
        body = {
            "name": "New Member",
            "email": "new@example.com",
            "password": "long-enough-password",
            "referralCode": "CAPE-OWN123456789",
            "terms_accepted": True,
            "age_confirmed": True,
        }
        with patch.object(backend, "rate_limited", return_value=False), \
             patch.object(backend, "password_meets_minimum", return_value=True), \
             patch.object(backend, "get_db", return_value=referral_db):
            status, payload = backend.H._register(request, body)
        self.assertEqual(status, 400)
        self.assertEqual(payload["error"], "Self-referral is not allowed")
        self.assertTrue(referral_db.closed)

    def test_registration_stores_the_canonical_referrer_code(self):
        referral_db = FakeDB(one={"email": "referrer@example.com", "referral_code": "CAPE-REFERRER123456"})
        registration_db = FakeDB()
        verification_db = FakeDB()
        request = StubRequest()
        body = {
            "name": "New Member",
            "email": "new@example.com",
            "password": "long-enough-password",
            "referralCode": "cape-referrer123456",
            "terms_accepted": True,
            "age_confirmed": True,
            "plan": "Growth",
        }
        with patch.object(backend, "rate_limited", return_value=False), \
             patch.object(backend, "password_meets_minimum", return_value=True), \
             patch.object(backend, "get_db", side_effect=[referral_db, registration_db, verification_db]), \
             patch.object(backend, "hash_password", return_value="password-hash"), \
             patch.object(backend, "token_digest", return_value="token-digest"), \
             patch.object(backend, "send_email", return_value={"email_sent": True, "reason": ""}), \
             patch.object(backend, "_log_email_delivery"), \
             patch.object(backend, "add_ledger"), \
             patch.object(backend, "now_iso", return_value="2026-12-26T12:00:00+00:00"):
            status, payload = backend.H._register(request, body)
        self.assertEqual(status, 201)
        self.assertTrue(payload["ok"])
        insert = next((params for sql, params in registration_db.calls if sql.startswith("INSERT INTO users")), None)
        self.assertIsNotNone(insert)
        self.assertEqual(insert[6], "CAPE-REFERRER123456")
        self.assertTrue(referral_db.closed)
        self.assertTrue(registration_db.closed)
        self.assertTrue(verification_db.closed)


if __name__ == "__main__":
    unittest.main()
