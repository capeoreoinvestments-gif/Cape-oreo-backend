import os
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


class FakeDB:
    def __init__(self, returned_email="member@example.com"):
        self.returned_email = returned_email
        self.calls = []
        self.committed = False
        self.closed = False

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        if "DELETE FROM password_resets" in sql and "RETURNING email" in sql:
            return self

        class Row(dict):
            pass
        return self

    def fetchone(self):
        return {"email": self.returned_email} if self.returned_email else None

    def commit(self):
        self.committed = True

    def close(self):
        self.closed = True


class Request:
    def __init__(self):
        self.ip = "203.0.113.10"
        self.responses = []

    def _ip(self):
        return self.ip

    def _json(self, status, payload):
        response = (status, payload)
        self.responses.append(response)
        return response

    def _clear_failed_logins(self, email):
        self.cleared_email = email


class PasswordResetSecurityTests(unittest.TestCase):
    def test_forgot_password_is_rate_limited_without_revealing_account_existence(self):
        request = Request()
        with patch.object(backend, "rate_limited", return_value=True) as limiter:
            result = backend.H._forgot(request, {"email": "member@example.com"})
        self.assertEqual(result[0], 200)
        self.assertTrue(result[1]["ok"])
        self.assertIn("If an account exists", result[1]["message"])
        limiter.assert_called_once_with(request.ip, "forgot_password", 5, 3600)

    def test_reset_consumes_token_with_single_atomic_delete(self):
        request = Request()
        db = FakeDB()
        with patch.object(backend, "rate_limited", return_value=False), \
             patch.object(backend, "get_db", return_value=db), \
             patch.object(backend, "hash_password", return_value="new-hash"):
            result = backend.H._reset(request, {"token": "one-time-token", "password": "long-password"})
        self.assertEqual(result, (200, {"ok": True}))
        consume = [call for call in db.calls if "DELETE FROM password_resets" in call[0] and "RETURNING email" in call[0]]
        self.assertEqual(len(consume), 1)
        self.assertIn("expires_at>=", consume[0][0])
        self.assertIn("token IN (?,?)", consume[0][0])
        self.assertEqual(consume[0][1][0], backend.token_digest("one-time-token"))
        self.assertEqual(consume[0][1][1], "one-time-token")
        self.assertTrue(db.committed)
        self.assertTrue(db.closed)
        self.assertEqual(request.cleared_email, "member@example.com")
        updates = [call for call in db.calls if "UPDATE users SET password_hash" in call[0]]
        self.assertEqual(len(updates), 1)
        self.assertIn("session_version=COALESCE(session_version,0)+1", updates[0][0])


    def test_reset_rejects_passwords_below_twelve_characters(self):
        request = Request()
        with patch.object(backend, "rate_limited", return_value=False), \
             patch.object(backend, "get_db") as get_db:
            result = backend.H._reset(request, {"token": "one-time-token", "password": "short-pass"})
        self.assertEqual(result[0], 400)
        self.assertIn("12 characters", result[1]["error"])
        get_db.assert_not_called()

    def test_reset_attempts_are_rate_limited(self):
        request = Request()
        with patch.object(backend, "rate_limited", return_value=True) as limiter:
            result = backend.H._reset(request, {"token": "token", "password": "long-password"})
        self.assertEqual(result[0], 429)
        limiter.assert_called_once_with(request.ip, "reset_password", 10, 3600)


if __name__ == "__main__":
    unittest.main()
