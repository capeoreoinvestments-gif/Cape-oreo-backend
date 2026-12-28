import os
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


class WelcomeEmailTests(unittest.TestCase):
    def test_three_templates_render_the_same_subject_with_distinct_designs(self):
        rendered = {
            template_id: backend._welcome_email_content("Sample Name", template_id)
            for template_id in backend.WELCOME_EMAIL_TEMPLATES
        }
        self.assertEqual(len(rendered), 3)
        self.assertTrue(all(value[0] == "Welcome to Cape Oreo Investing" for value in rendered.values()))
        self.assertEqual(len({value[2] for value in rendered.values()}), 3)
        self.assertIn("Verify your Cape Oreo account", rendered["signature-gold"][1])
        self.assertIn("before you can sign in", rendered["institutional-blue"][2])
        self.assertIn("Open Your Dashboard", rendered["warm-neutral"][2])
        for _, text_body, html_body in rendered.values():
            self.assertIn("Deposit section of your dashboard", text_body)
            self.assertIn("within 30 minutes", text_body)
            self.assertIn("within one hour", text_body)
            self.assertIn("Deposit</strong> section of your dashboard", html_body)
            self.assertIn("within <strong style=", html_body)

    def test_welcome_name_is_html_escaped(self):
        _, text_body, html_body = backend._welcome_email_content('<img src=x onerror=alert(1)>', "signature-gold")
        self.assertIn('<img src=x onerror=alert(1)>', text_body)
        self.assertNotIn('<img src=x onerror=alert(1)>', html_body)
        self.assertIn('&lt;img src=x onerror=alert(1)&gt;', html_body)

    def test_invalid_template_is_rejected(self):
        with self.assertRaises(ValueError):
            backend._welcome_email_content("Sample Name", "unknown-template")

    def test_welcome_email_is_not_sent_before_owner_activation(self):
        with patch.object(backend, "_owner_setting_get", return_value="0"), patch.object(backend, "send_email") as send:
            result = backend._send_welcome_email("user@example.com", "Sample Name")
        self.assertFalse(result["email_sent"])
        self.assertFalse(result["attempted"])
        send.assert_not_called()

    def test_active_template_is_used_for_new_registration_welcome_email(self):
        def setting(key):
            return {"welcome_email_active": "1", "welcome_email_template": "warm-neutral"}.get(key, "")
        with patch.object(backend, "_owner_setting_get", side_effect=setting), patch.object(
            backend, "send_email", return_value={"email_sent": True, "provider": "unit-test"}
        ) as send:
            result = backend._send_welcome_email("user@example.com", "Sample Name")
        self.assertTrue(result["email_sent"])
        self.assertTrue(result["attempted"])
        self.assertEqual(result["template_id"], "warm-neutral")
        args, kwargs = send.call_args
        self.assertEqual(args[0], "user@example.com")
        self.assertEqual(args[1], "Welcome to Cape Oreo Investing")
        self.assertIn("Sample Name", kwargs["html_body"])

    def test_owner_welcome_email_endpoint_rejects_requests_without_owner_session(self):
        class Request:
            path = "/api/owner/welcome-email"
            headers = {}
            _request_id = ""
            def _body(self):
                return {"template_id": "signature-gold", "active": True}
            def _json(self, code, payload):
                return code, payload
            def _require_owner(self, body):
                return False, {"error": "Owner session required"}
        with patch.object(backend.H, "_request_guard", return_value=None):
            status, payload = backend.H._route(Request(), "POST")
        self.assertEqual(status, 401)
        self.assertIn("session", payload["error"].lower())


if __name__ == "__main__":
    unittest.main()
