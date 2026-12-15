import hashlib
import hmac
import re
import unittest
from unittest.mock import patch

from test_password_reset_security import Request, FakeDB
import app as backend


class Argon2PasswordTests(unittest.TestCase):
    def test_new_password_hashes_use_argon2id(self):
        encoded = backend.hash_password("strong-password-with-12-chars")
        self.assertTrue(encoded.startswith("$argon2id$"))
        self.assertTrue(backend.verify_password("strong-password-with-12-chars", encoded))
        self.assertFalse(backend.verify_password("incorrect-password", encoded))
        self.assertFalse(backend.password_hash_needs_upgrade(encoded))

    def test_legacy_pbkdf2_hash_verifies_and_requires_upgrade(self):
        password = "legacy-password-at-least-12"
        salt = "a1" * 16
        derived = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200_000).hex()
        stored = "pbkdf2$200000$" + salt + "$" + derived
        self.assertTrue(backend.verify_password(password, stored))
        self.assertFalse(backend.verify_password("wrong-password", stored))
        self.assertTrue(backend.password_hash_needs_upgrade(stored))

    def test_password_hash_policy_caps_input_length(self):
        self.assertTrue(backend.password_meets_minimum("A" * 12))
        self.assertFalse(backend.password_meets_minimum("A" * 11))
        self.assertFalse(backend.password_meets_minimum("A" * 257))


class FakeRateDB:
    attempts = 0
    calls = []

    def __init__(self):
        self.closed = False
        self.committed = False
        self.rolled_back = False
        self.row = None

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        if "INSERT INTO rate_limit_buckets" in sql:
            type(self).attempts += 1
            self.row = {"attempts": type(self).attempts}
        return self

    def fetchone(self):
        return self.row

    def commit(self):
        self.committed = True

    def rollback(self):
        self.rolled_back = True

    def close(self):
        self.closed = True


class PersistentRateLimitTests(unittest.TestCase):
    def setUp(self):
        FakeRateDB.attempts = 0
        FakeRateDB.calls = []

    def test_rate_limits_are_persistent_and_do_not_store_raw_ip(self):
        ip = "203.0.113.10"
        key = hmac.new(b"unit-test-rate-key", f"login|{ip}".encode(), hashlib.sha256).hexdigest()
        with patch.object(backend, "JWT_SECRET", "unit-test-rate-key"), \
             patch.object(backend, "get_db", side_effect=lambda: FakeRateDB()), \
             patch.object(backend, "RATE_CLEANUP_LAST", 10**12):
            self.assertFalse(backend.rate_limited(ip, "login", 2, 300))
            self.assertFalse(backend.rate_limited(ip, "login", 2, 300))
            self.assertTrue(backend.rate_limited(ip, "login", 2, 300))
        insert_calls = [call for call in FakeRateDB.calls if "INSERT INTO rate_limit_buckets" in call[0]]
        self.assertEqual(len(insert_calls), 3)
        self.assertEqual(insert_calls[0][1][0], key)
        self.assertNotIn(ip, str(insert_calls[0][1]))
        self.assertIn("ON CONFLICT (key_hash) DO UPDATE", insert_calls[0][0])
        self.assertIn("RETURNING attempts", insert_calls[0][0])

    def test_rate_limiter_fails_closed_when_postgres_is_unavailable(self):
        with patch.object(backend, "JWT_SECRET", "unit-test-rate-key"), \
             patch.object(backend, "get_db", side_effect=RuntimeError("database unavailable")):
            self.assertTrue(backend.rate_limited("203.0.113.10", "login", 10, 300))

    def test_new_recovery_tokens_are_stored_as_digests(self):
        raw = "random-one-time-recovery-token"
        digest = backend.token_digest(raw)
        self.assertEqual(len(digest), 64)
        self.assertNotEqual(digest, raw)
        self.assertEqual(digest, hashlib.sha256(raw.encode("utf-8")).hexdigest())

    def test_email_verification_consumes_digest_and_supports_legacy_raw_token(self):
        db = FakeDB(returned_email="member@example.com")
        class VerifyRequest:
            def _json(self, status, payload):
                return (status, payload)
        with patch.object(backend, "get_db", return_value=db), \
             patch.object(backend.time, "time", return_value=123456.0):
            result = backend.H._verify_email(VerifyRequest(), {"token": "legacy-or-new-token"})
        self.assertEqual(result[0], 200)
        consume = [call for call in db.calls if "DELETE FROM email_verifications" in call[0] and "RETURNING email" in call[0]]
        self.assertEqual(len(consume), 1)
        self.assertEqual(consume[0][1][0], backend.token_digest("legacy-or-new-token"))
        self.assertEqual(consume[0][1][1], "legacy-or-new-token")
        self.assertEqual(consume[0][1][2], 123456.0)
        self.assertTrue(db.committed)
        self.assertTrue(db.closed)


if __name__ == "__main__":
    unittest.main()
