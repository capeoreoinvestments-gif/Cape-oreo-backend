import os
import hashlib
import hmac
import time
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend

TEST_KEY = "user-session-test-key-not-used-in-production"


class FakeDB:
    def __init__(self, row):
        self.row = row
        self.closed = False

    def execute(self, sql, params=()):
        return self

    def fetchone(self):
        return self.row

    def close(self):
        self.closed = True


class UserSessionVersionTests(unittest.TestCase):
    def setUp(self):
        self.key_patch = patch.object(backend, "_active_signing_key", return_value=TEST_KEY)
        self.keys_patch = patch.object(backend, "_get_signing_keys", return_value=[TEST_KEY])
        self.key_patch.start()
        self.keys_patch.start()

    def tearDown(self):
        self.keys_patch.stop()
        self.key_patch.stop()

    def test_new_customer_sessions_last_exactly_fourteen_days(self):
        issued_at = 1_800_000_000
        expected_ttl = 14 * 24 * 60 * 60
        with patch.object(backend.time, "time", return_value=issued_at):
            token = backend.make_token("member@example.com", session_version=3)
        expiry = int(token.split(".")[-3])
        self.assertEqual(backend.USER_SESSION_TTL_SECONDS, expected_ttl)
        self.assertEqual(expiry, issued_at + expected_ttl)

        with patch.object(backend.time, "time", return_value=expiry - 1):
            self.assertEqual(backend._verify_user_token(token), ("member@example.com", 3))
        with patch.object(backend.time, "time", return_value=expiry):
            self.assertIsNone(backend._verify_user_token(token))

    def test_signed_tokens_include_the_account_session_version(self):
        token = backend.make_token("member@example.com", session_version=7)
        self.assertEqual(backend._verify_user_token(token), ("member@example.com", 7))
        self.assertEqual(backend.verify_token(token), "member@example.com")

    def test_legacy_tokens_are_accepted_only_as_session_version_zero(self):
        expiry = int(time.time()) + 3600
        payload = f"member@example.com.{expiry}"
        signature = hmac.new(TEST_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()
        self.assertEqual(backend._verify_user_token(f"{payload}.{signature}"), ("member@example.com", 0))

    def test_tampered_session_version_is_rejected(self):
        token = backend.make_token("member@example.com", session_version=7)
        self.assertIsNone(backend._verify_user_token(token.replace(".7.", ".8.")))

    def test_authentication_rejects_tokens_from_an_older_account_version(self):
        token = backend.make_token("member@example.com", session_version=4)
        db = FakeDB({"email_verified": 1, "status": "Success", "session_version": 5})

        class Request:
            headers = {"Authorization": "Bearer " + token}

        with patch.object(backend, "get_db", return_value=db):
            self.assertIsNone(backend.H._auth_email(Request()))
        self.assertTrue(db.closed)

    def test_authentication_accepts_current_account_version(self):
        token = backend.make_token("member@example.com", session_version=5)
        db = FakeDB({"email_verified": 1, "status": "Success", "session_version": 5})

        class Request:
            headers = {"Authorization": "Bearer " + token}

        with patch.object(backend, "get_db", return_value=db):
            self.assertEqual(backend.H._auth_email(Request()), "member@example.com")
        self.assertTrue(db.closed)


if __name__ == "__main__":
    unittest.main()
