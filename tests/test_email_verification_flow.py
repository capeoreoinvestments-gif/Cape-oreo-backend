import os
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


class FakeDB:
    def __init__(self, user_row=None):
        self.user_row = user_row
        self.calls = []
        self.committed = False
        self.closed = False
        self.last_sql = ""

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        self.last_sql = sql
        return self

    def fetchone(self):
        if "SELECT name, email_verified FROM users" in self.last_sql:
            return self.user_row
        return None

    def commit(self):
        self.committed = True

    def close(self):
        self.closed = True


class Request:
    def _ip(self):
        return "203.0.113.20"

    def _json(self, status, payload):
        return status, payload


class EmailProviderConfigurationTests(unittest.TestCase):
    def test_gmail_configuration_requires_a_sender_identity(self):
        values = {
            "EMAIL_PROVIDER": "gmail_api",
            "GMAIL_CLIENT_ID": "client-id",
            "GMAIL_CLIENT_SECRET": "client-secret",
            "GMAIL_REFRESH_TOKEN": "refresh-token",
        }
        with patch.dict(os.environ, values, clear=True):
            self.assertFalse(backend.email_provider_configured())
            with patch.dict(os.environ, {"GMAIL_SENDER": "sender@example.com"}):
                self.assertTrue(backend.email_provider_configured())

    def test_gmail_sender_may_use_the_configured_smtp_user_fallback(self):
        values = {
            "EMAIL_PROVIDER": "gmail_api",
            "GMAIL_CLIENT_ID": "client-id",
            "GMAIL_CLIENT_SECRET": "client-secret",
            "GMAIL_REFRESH_TOKEN": "refresh-token",
            "SMTP_USER": "sender@example.com",
        }
        with patch.dict(os.environ, values, clear=True):
            self.assertTrue(backend.email_provider_configured())

    def test_smtp_configuration_requires_host_user_and_password(self):
        values = {"EMAIL_PROVIDER": "smtp", "SMTP_HOST": "smtp.example.com", "SMTP_USER": "sender", "SMTP_PASS": "pass"}
        with patch.dict(os.environ, values, clear=True):
            self.assertTrue(backend.email_provider_configured())
            with patch.dict(os.environ, {"SMTP_PASS": ""}):
                self.assertFalse(backend.email_provider_configured())

    def test_unknown_provider_is_not_reported_as_configured(self):
        with patch.dict(os.environ, {"EMAIL_PROVIDER": "unknown"}, clear=True):
            self.assertFalse(backend.email_provider_configured())


class ResendVerificationTests(unittest.TestCase):
    def setUp(self):
        self.user = {"name": "Test Member", "email_verified": False}

    def _common_patches(self, databases, sent):
        return (
            patch.object(backend, "rate_limited", return_value=False),
            patch.object(backend, "get_db", side_effect=databases),
            patch.object(backend.secrets, "token_urlsafe", return_value="new-one-time-token"),
            patch.object(backend.time, "time", return_value=123456.0),
            patch.object(backend, "now_iso", return_value="2026-12-25T00:00:00Z"),
            patch.object(backend, "send_email", return_value=sent),
        )

    def test_failed_resend_removes_only_new_token_and_preserves_old_links(self):
        lookup_and_insert = FakeDB(self.user)
        cleanup = FakeDB()
        patches = self._common_patches(
            [lookup_and_insert, cleanup],
            {"email_sent": False, "provider": "gmail_api", "reason": "provider send failed"},
        )
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5]:
            result = backend.H._resend_verification(Request(), {"email": "member@example.com"})

        self.assertEqual(result[0], 503)
        self.assertEqual(result[1]["code"], "EMAIL_DELIVERY_UNAVAILABLE")
        self.assertIn("previously issued verification link remains valid", result[1]["message"])
        digest = backend.token_digest("new-one-time-token")
        insert = [call for call in lookup_and_insert.calls if "INSERT INTO email_verifications" in call[0]]
        self.assertEqual(len(insert), 1)
        self.assertEqual(insert[0][1][1], digest)
        deletes = [call for call in cleanup.calls if "DELETE FROM email_verifications" in call[0]]
        self.assertEqual(len(deletes), 1)
        self.assertIn("AND token=?", deletes[0][0])
        self.assertEqual(deletes[0][1], ("member@example.com", digest))
        self.assertTrue(lookup_and_insert.committed)
        self.assertTrue(cleanup.committed)

    def test_email_delivery_log_redacts_provider_credentials(self):
        with patch("builtins.print") as log:
            backend._log_email_delivery(
                "verification_resend",
                {
                    "email_sent": False,
                    "provider": "gmail_api",
                    "reason": "access_token=abc123 refresh_token:refresh456 client_secret=secret789 invalid_grant",
                },
            )
        logged = " ".join(str(call.args[0]) for call in log.call_args_list)
        self.assertIn("invalid_grant", logged)
        self.assertNotIn("abc123", logged)
        self.assertNotIn("refresh456", logged)
        self.assertNotIn("secret789", logged)
        self.assertIn("[redacted]", logged)

    def test_failed_resend_logs_provider_reason_without_recipient_or_token(self):
        lookup_and_insert = FakeDB(self.user)
        cleanup = FakeDB()
        patches = self._common_patches(
            [lookup_and_insert, cleanup],
            {"email_sent": False, "provider": "gmail_api", "reason": "Google OAuth token exchange failed (HTTP 400): invalid_grant"},
        )
        with patch("builtins.print") as log, patches[0], patches[1], patches[2], patches[3], patches[4], patches[5]:
            result = backend.H._resend_verification(Request(), {"email": "member@example.com"})
        self.assertEqual(result[0], 503)
        logged = " ".join(str(call.args[0]) for call in log.call_args_list)
        self.assertIn("verification_resend_failed", logged)
        self.assertIn("gmail_api", logged)
        self.assertIn("invalid_grant", logged)
        self.assertNotIn("member@example.com", logged)
        self.assertNotIn("new-one-time-token", logged)
        self.assertNotIn("Verify your account:", logged)

    def test_successful_resend_invalidates_older_tokens_only_after_provider_accepts(self):
        lookup_and_insert = FakeDB(self.user)
        cleanup = FakeDB()
        patches = self._common_patches(
            [lookup_and_insert, cleanup],
            {"email_sent": True, "provider": "gmail_api", "provider_message_id": "accepted-id"},
        )
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5] as mail:
            result = backend.H._resend_verification(Request(), {"email": "member@example.com"})

        self.assertEqual(result[0], 200)
        digest = backend.token_digest("new-one-time-token")
        deletes = [call for call in cleanup.calls if "DELETE FROM email_verifications" in call[0]]
        self.assertEqual(len(deletes), 1)
        self.assertIn("AND token<>?", deletes[0][0])
        self.assertEqual(deletes[0][1], ("member@example.com", digest))
        self.assertTrue(mail.called)
        self.assertTrue(cleanup.committed)


if __name__ == "__main__":
    unittest.main()
