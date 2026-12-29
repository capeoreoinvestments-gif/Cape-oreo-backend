import base64
import json
import os
import unittest
from email import policy
from email.parser import BytesParser
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


class FakeSMTP:
    captured_message = None

    def __init__(self, host, port, timeout=15):
        self.host = host
        self.port = port

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def ehlo(self):
        return None

    def login(self, user, password):
        return None

    def send_message(self, message):
        FakeSMTP.captured_message = message


class FakeGoogleResponse:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def read(self):
        return b'{"id":"gmail-message-id","threadId":"gmail-thread-id"}'


class VerificationEmailTemplateTests(unittest.TestCase):
    def test_template_is_branded_and_preserves_verification_link(self):
        link = "https://example.test/verify-email.html#token=abc123"
        subject, text_body, html_body = backend._verification_email_content(
            '<Andrew "A">', link
        )

        self.assertEqual(subject, "Verify your Cape Oreo account")
        self.assertIn('Hello <Andrew "A">', text_body)
        self.assertIn(link, text_body)
        self.assertIn("Thank you for creating an account with Cape Oreo Investing", text_body)
        self.assertNotIn("Welcome to Cape Oreo Investing", text_body)
        self.assertIn("expires in 24 hours", text_body)
        self.assertIn("can only be used once", text_body)
        self.assertIn("If you did not create this account", text_body)
        self.assertIn("CAPE OREO", html_body)
        self.assertIn("INVESTING", html_body)
        self.assertIn("Verify your email address", html_body)
        self.assertIn("Verify my email address", html_body)
        self.assertIn(
            'href="https://example.test/verify-email.html#token=abc123"',
            html_body,
        )
        self.assertIn("&lt;Andrew &quot;A&quot;&gt;", html_body)
        self.assertNotIn("<script>", html_body)
        self.assertNotIn("No return is promised", text_body)

    def test_smtp_sends_html_and_plain_text_alternative(self):
        FakeSMTP.captured_message = None
        _, text_body, html_body = backend._verification_email_content(
            "Andrew", "https://example.test/verify-email.html#token=one-time"
        )
        settings = {
            "EMAIL_PROVIDER": "smtp",
            "SMTP_HOST": "smtp.example.test",
            "SMTP_PORT": "587",
            "SMTP_USER": "sender@example.test",
            "SMTP_PASS": "test-only-password",
            "SMTP_USE_TLS": "false",
        }
        with patch.dict(os.environ, settings, clear=True), patch.object(
            backend.smtplib, "SMTP", FakeSMTP
        ):
            result = backend.send_email(
                "member@example.test",
                "Verify your Cape Oreo account",
                text_body,
                html_body=html_body,
            )

        self.assertTrue(result["email_sent"])
        message = FakeSMTP.captured_message
        self.assertIsNotNone(message)
        self.assertEqual(message.get_content_type(), "multipart/alternative")
        self.assertIn(
            "can only be used once",
            message.get_body(preferencelist=("plain",)).get_content(),
        )
        self.assertIn(
            "Verify my email address",
            message.get_body(preferencelist=("html",)).get_content(),
        )

    def test_gmail_api_sends_html_and_plain_text_alternative(self):
        _, text_body, html_body = backend._verification_email_content(
            "Andrew", "https://example.test/verify-email.html#token=one-time"
        )
        captured = {}

        def fake_urlopen(request, timeout=20):
            captured["request"] = request
            return FakeGoogleResponse()

        settings = {
            "EMAIL_PROVIDER": "gmail_api",
            "GMAIL_SENDER": "sender@example.test",
            "FROM_NAME": "Cape Oreo Investing",
        }
        with patch.dict(os.environ, settings, clear=True), patch.object(
            backend, "_google_oauth_access_token",
            return_value=("test-access-token", None)
        ), patch.object(
            backend.urllib.request, "urlopen", side_effect=fake_urlopen
        ):
            result = backend.send_email(
                "member@example.test",
                "Verify your Cape Oreo account",
                text_body,
                html_body=html_body,
            )

        self.assertTrue(result["email_sent"])
        self.assertEqual(result["provider_message_id"], "gmail-message-id")
        payload = json.loads(captured["request"].data.decode("utf-8"))
        encoded = payload["raw"]
        encoded += "=" * (-len(encoded) % 4)
        message = BytesParser(policy=policy.default).parsebytes(
            base64.urlsafe_b64decode(encoded)
        )
        self.assertEqual(message.get_content_type(), "multipart/alternative")
        self.assertIn("Cape Oreo Investing", str(message["From"]))
        self.assertIn(
            "Verify my email address",
            message.get_body(preferencelist=("html",)).get_content(),
        )
        self.assertIn(
            "can only be used once",
            message.get_body(preferencelist=("plain",)).get_content(),
        )


if __name__ == "__main__":
    unittest.main()
