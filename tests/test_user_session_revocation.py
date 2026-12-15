import os
import time
import hmac
import hashlib
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend

TEST_KEY = "session-revocation-test-key-not-used-in-production"


class FakeRow(dict):
    pass


class FakeDB:
    def __init__(self, auth_version):
        self.auth_version = auth_version
        self.closed = False

    def execute(self, sql, params=()):
        return self

    def fetchone(self):
        return FakeRow(email_verified=1, status="Success", auth_version=self.auth_version)

    def close(self):
        self.closed = True


class AuthRequest:
    def __init__(self, token):
        self.headers = {"Authorization": "Bearer " + token}


class UserSessionRevocationTests(unittest.TestCase):
    def setUp(self):
        self.key_patch = patch.object(backend, "_active_signing_key", return_value=TEST_KEY)
        self.keys_patch = patch.object(backend, "_get_signing_keys", return_value=[TEST_KEY])
        self.key_patch.start()
        self.keys_patch.start()

    def tearDown(self):
        self.keys_patch.stop()
        self.key_patch.stop()

    def test_new_tokens_include_the_user_auth_version(self):
        token = backend.make_token("member@example.com", auth_version=4)
        self.assertEqual(backend.verify_token(token), "member@example.com")
        self.assertEqual(backend.token_auth_version(token), 4)

    def test_legacy_tokens_remain_valid_for_version_zero_accounts(self):
        exp = int(time.time()) + 3600
        payload = f"member@example.com.{exp}"
        sig = hmac.new(TEST_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()
        token = f"{payload}.{sig}"
        self.assertEqual(backend.verify_token(token), "member@example.com")
        self.assertEqual(backend.token_auth_version(token), 0)

    def test_old_token_is_rejected_after_password_version_increments(self):
        token = backend.make_token("member@example.com", auth_version=0)
        db = FakeDB(auth_version=1)
        with patch.object(backend, "get_db", return_value=db):
            result = backend.H._auth_email(AuthRequest(token))
        self.assertIsNone(result)
        self.assertTrue(db.closed)

    def test_current_token_remains_valid_for_current_password_version(self):
        token = backend.make_token("member@example.com", auth_version=2)
        db = FakeDB(auth_version=2)
        with patch.object(backend, "get_db", return_value=db):
            result = backend.H._auth_email(AuthRequest(token))
        self.assertEqual(result, "member@example.com")
        self.assertTrue(db.closed)

    def test_password_updates_increment_auth_version(self):
        source = open("app.py", encoding="utf-8").read()
        self.assertIn("auth_version=COALESCE(auth_version,0)+1, updated_at=?", source)
        self.assertIn("auth_version=COALESCE(auth_version,0)+1 WHERE email=?", source)

    def test_existing_database_gets_additive_auth_version_migration(self):
        source = open("app.py", encoding="utf-8").read()
        self.assertIn('("users", "auth_version", "INTEGER NOT NULL DEFAULT 0")', source)


if __name__ == "__main__":
    unittest.main()
