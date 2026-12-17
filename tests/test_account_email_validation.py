import os
import unittest

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


class AccountEmailValidationTests(unittest.TestCase):
    def test_valid_account_emails_are_accepted(self):
        for email in (
            "member@example.com",
            "first.last+tag@sub.example.co.uk",
            "service_1@crypto-mail.example",
        ):
            with self.subTest(email=email):
                self.assertTrue(backend.valid_account_email(email))

    def test_malformed_or_blank_account_emails_are_rejected(self):
        for email in (
            "",
            None,
            "plain-address",
            "missing-at.example.com",
            "missing-domain@",
            "missing-tld@example",
            "two@@example.com",
            "space here@example.com",
            "member@example .com",
        ):
            with self.subTest(email=email):
                self.assertFalse(backend.valid_account_email(email))

    def test_both_delete_routes_use_shared_validation(self):
        with open("app.py", encoding="utf-8") as source_file:
            source = source_file.read()
        self.assertIn('if not valid_account_email(email): return self._json(400, {"error": "Valid email required"})', source)
        self.assertIn('if not valid_account_email(_em): return self._json(400, {"error": "Valid email required"})', source)
        owner_start = source.index('if path == "/api/admin/account/delete"')
        self_route = source.index('if path == "/api/account/delete"')
        owner_end = source.index('# Deposit / Withdraw', owner_start)
        self.assertIn("valid_account_email(email)", source[owner_start:owner_end])
        self.assertIn("valid_account_email(_em)", source[self_route:])


if __name__ == "__main__":
    unittest.main()
