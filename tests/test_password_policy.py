import os
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


class Request:
    ip = "203.0.113.10"

    def _ip(self):
        return self.ip

    def _json(self, status, payload):
        return status, payload


class PasswordPolicyTests(unittest.TestCase):
    def test_minimum_is_twelve_characters(self):
        self.assertEqual(backend.PASSWORD_MIN_LENGTH, 12)
        self.assertFalse(backend.password_meets_minimum("12345678901"))
        self.assertTrue(backend.password_meets_minimum("123456789012"))

    def test_registration_rejects_eleven_character_password(self):
        with patch.object(backend, "rate_limited", return_value=False):
            result = backend.H._register(Request(), {
                "name": "Test Member",
                "email": "member@example.com",
                "password": "12345678901",
            })
        self.assertEqual(result[0], 400)
        self.assertIn("12 characters", result[1]["error"])

    def test_password_reset_rejects_eleven_character_password_before_database_access(self):
        with patch.object(backend, "rate_limited", return_value=False), \
             patch.object(backend, "get_db") as get_db:
            result = backend.H._reset(Request(), {
                "token": "single-use-token",
                "password": "12345678901",
            })
        self.assertEqual(result[0], 400)
        self.assertIn("12 characters", result[1]["error"])
        get_db.assert_not_called()


if __name__ == "__main__":
    unittest.main()
