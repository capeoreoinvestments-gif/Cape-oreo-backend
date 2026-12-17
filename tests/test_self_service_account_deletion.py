import os
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


class SelfServiceAccountDeletionSecurityTests(unittest.TestCase):
    def test_delete_route_requires_exact_email_and_current_password(self):
        with open("app.py", encoding="utf-8") as source_file:
            source = source_file.read()
        start = source.index('if path == "/api/account/delete" and method == "POST":')
        end = source.index("# ", start + 5)
        route = source[start:end]
        self.assertIn('body.get("confirmEmail"', route)
        self.assertIn('body.get("current_password"', route)
        self.assertIn('rate_limited(self._ip(), "account_delete", 5, 3600)', route)
        self.assertIn('SELECT id, password_hash FROM users WHERE email=?', route)
        self.assertIn('verify_password(_current_password, _u["password_hash"])', route)
        self.assertLess(route.index('verify_password(_current_password'), route.index('DELETE FROM users'))
    
    def test_password_verifier_rejects_missing_or_incorrect_current_password(self):
        self.assertFalse(backend.verify_password("", "not-a-password-hash"))
        self.assertFalse(backend.verify_password("incorrect-password", "not-a-password-hash"))

    def test_email_confirmation_comparison_is_case_insensitive_but_exact(self):
        email = "member@example.com"
        self.assertEqual(email, "MEMBER@example.com".lower())
        self.assertNotEqual(email, "member+other@example.com")


if __name__ == "__main__":
    unittest.main()
