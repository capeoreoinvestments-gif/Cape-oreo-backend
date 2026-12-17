import unittest
from unittest.mock import patch

import app as backend


class Headers(dict):
    def get(self, key, default=None):
        return super().get(key, default)


class Request:
    def __init__(self, **headers):
        self.headers = Headers(headers)

    def _origin_is_trusted(self, origin):
        return backend.H._origin_is_trusted(self, origin)


class CentralZeroTrustRequestGuardTests(unittest.TestCase):
    def setUp(self):
        self.origins = patch.object(
            backend, "CORS_ORIGINS",
            ["https://1investor.capeoreoinvestments.workers.dev"],
        )
        self.origins.start()

    def tearDown(self):
        self.origins.stop()

    def guard(self, method, **headers):
        return backend.H._request_guard(Request(**headers), method)

    def test_allows_trusted_frontend_origin(self):
        self.assertIsNone(self.guard(
            "POST",
            Origin="https://1investor.capeoreoinvestments.workers.dev",
            **{"Content-Type": "application/json", "Content-Length": "2"},
        ))

    def test_allows_non_browser_service_request_without_origin(self):
        self.assertIsNone(self.guard(
            "POST",
            **{"Content-Type": "application/json", "Content-Length": "2"},
        ))

    def test_rejects_untrusted_and_null_origins(self):
        self.assertEqual(
            self.guard("GET", Origin="https://attacker.example"),
            (403, "Request origin is not trusted"),
        )
        self.assertEqual(
            self.guard("POST", Origin="null"),
            (403, "Request origin is not trusted"),
        )

    def test_allows_cross_site_request_from_trusted_frontend(self):
        self.assertIsNone(self.guard(
            "POST",
            Origin="https://1investor.capeoreoinvestments.workers.dev",
            **{
                "Sec-Fetch-Site": "cross-site",
                "Content-Type": "application/json",
                "Content-Length": "2",
            },
        ))

    def test_rejects_cross_site_request_without_origin(self):
        self.assertEqual(
            self.guard("DELETE", **{"Sec-Fetch-Site": "cross-site"}),
            (403, "Cross-site state-changing requests are not allowed"),
        )

    def test_rejects_cross_site_request_from_untrusted_origin(self):
        self.assertEqual(
            self.guard(
                "POST",
                Origin="https://attacker.example",
                **{"Sec-Fetch-Site": "cross-site"},
            ),
            (403, "Request origin is not trusted"),
        )

    def test_rejects_unsupported_methods(self):
        self.assertEqual(self.guard("TRACE"), (405, "Method not allowed"))

    def test_rejects_invalid_or_oversized_content_length(self):
        self.assertEqual(
            self.guard("POST", **{"Content-Length": "not-a-number"}),
            (400, "Invalid Content-Length"),
        )
        self.assertEqual(
            self.guard("POST", **{"Content-Length": str(1024 * 1024 + 1)}),
            (413, "Request body too large"),
        )

    def test_rejects_non_json_payloads_and_transfer_encoding(self):
        self.assertEqual(
            self.guard(
                "PUT",
                **{"Content-Length": "2", "Content-Type": "text/plain"},
            ),
            (415, "Content-Type must be application/json"),
        )
        self.assertEqual(
            self.guard(
                "POST",
                **{"Transfer-Encoding": "chunked"},
            ),
            (400, "Transfer-encoded request bodies are not supported"),
        )

    def test_accepts_empty_body_without_content_type(self):
        self.assertIsNone(self.guard("POST", **{"Content-Length": "0"}))


if __name__ == "__main__":
    unittest.main()
