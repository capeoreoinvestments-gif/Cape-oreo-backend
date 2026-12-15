import hashlib
import hmac
import secrets
import sqlite3
import unittest
from unittest import mock

import app


class SecurityTests(unittest.TestCase):
    def test_argon2id_hash_and_legacy_pbkdf2_upgrade(self):
        password = "correct horse battery staple 2026"
        encoded = app.hash_password(password)
        self.assertTrue(encoded.startswith("$argon2id$"))
        self.assertTrue(app.verify_password(password, encoded))
        self.assertFalse(app.verify_password("wrong password", encoded))
        self.assertFalse(app.password_hash_needs_upgrade(encoded))

        salt = secrets.token_hex(16)
        iterations = 200_000
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), iterations)
        legacy = "pbkdf2$" + str(iterations) + "$" + salt + "$" + digest.hex()
        self.assertTrue(app.verify_password(password, legacy))
        self.assertTrue(app.password_hash_needs_upgrade(legacy))

    def test_password_verification_rejects_oversized_input(self):
        self.assertFalse(app.verify_password("x" * 257, "not-a-hash"))

    def test_versioned_user_token_and_legacy_version(self):
        key = "test-only-signing-key"
        with mock.patch.object(app, "_active_signing_key", return_value=key), \
             mock.patch.object(app, "_get_signing_keys", return_value=[key]), \
             mock.patch.object(app.time, "time", return_value=1_800_000_000):
            token = app.make_token("User@example.com", 2)
        with mock.patch.object(app, "_get_signing_keys", return_value=[key]), \
             mock.patch.object(app.time, "time", return_value=1_800_000_001):
            self.assertEqual(app.verify_token(token), ("user@example.com", 2))
            exp = 1_800_003_600
            payload = f"user@example.com.{exp}"
            sig = hmac.new(key.encode(), payload.encode(), hashlib.sha256).hexdigest()
            self.assertEqual(app.verify_token(f"{payload}.{sig}"), ("user@example.com", 1))

    def test_token_digest_is_one_way_and_stable(self):
        token = "high-entropy-one-time-token"
        self.assertEqual(app.token_digest(token), hashlib.sha256(token.encode()).hexdigest())
        self.assertNotEqual(app.token_digest(token), token)

    def test_recursive_collection_secret_scrubber(self):
        raw = {
            "email": "member@example.com",
            "passwordHash": "hash",
            "ownerHash": "hash",
            "session_token": "bearer",
            "safe": {"passcodeHash": "hash", "label": "keep"},
            "items": [{"apiKey": "secret", "name": "visible"}],
        }
        self.assertEqual(
            app._strip_secret_fields(raw),
            {
                "email": "member@example.com",
                "safe": {"label": "keep"},
                "items": [{"name": "visible"}],
            },
        )

    def test_rate_limit_persists_and_resets_after_window(self):
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        connection.execute(
            """CREATE TABLE rate_limit_buckets (
                key_hash TEXT PRIMARY KEY,
                scope TEXT NOT NULL,
                window_start DOUBLE PRECISION NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0
            )"""
        )

        class DBProxy:
            def execute(self, sql, params=()):
                return connection.execute(sql, params)

            def commit(self):
                connection.commit()

            def rollback(self):
                connection.rollback()

            def close(self):
                pass

        db = DBProxy()
        app.RATE_CLEANUP_LAST = 0
        with mock.patch.object(app, "get_db", side_effect=lambda: db), \
             mock.patch.object(app, "JWT_SECRET", "test-rate-limit-key"), \
             mock.patch.object(app.time, "time", side_effect=[1000, 1001, 1002, 1061]):
            self.assertFalse(app.rate_limited("203.0.113.10", "login", 2, 60))
            self.assertFalse(app.rate_limited("203.0.113.10", "login", 2, 60))
            self.assertTrue(app.rate_limited("203.0.113.10", "login", 2, 60))
            self.assertFalse(app.rate_limited("203.0.113.10", "login", 2, 60))
        connection.close()


if __name__ == "__main__":
    unittest.main()
