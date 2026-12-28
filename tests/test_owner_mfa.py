import base64
import os
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend

TEST_MFA_KEY = base64.urlsafe_b64encode(b"test-owner-mfa-encryption-key-32").decode("ascii")


class OwnerMfaTests(unittest.TestCase):
    def test_totp_code_is_valid_for_current_window(self):
        secret = "JBSWY3DPEHPK3PXP"
        now = 1_800_000_000
        counter = int(now // 30)
        code = backend._totp_counter  # Ensure the verifier is the shared production implementation.
        import base64 as b64, hashlib, hmac, struct
        key = b64.b32decode(secret + "=" * (-len(secret) % 8))
        digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
        offset = digest[-1] & 15
        value = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000
        otp = f"{value:06d}"
        self.assertEqual(backend._totp_counter(secret, otp, now=now), counter)
        self.assertIsNone(backend._totp_counter(secret, "12x456", now=now))

    def test_mfa_secret_is_encrypted_at_rest(self):
        secret = "JBSWY3DPEHPK3PXP"
        with patch.dict(os.environ, {"OWNER_MFA_ENCRYPTION_KEY": TEST_MFA_KEY}):
            encrypted = backend._owner_mfa_encrypt(secret)
            self.assertNotIn(secret, encrypted)
            self.assertEqual(backend._owner_mfa_decrypt(encrypted), secret)

    def test_mfa_secret_encryption_fails_closed_without_key(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(backend._owner_mfa_box())

    def test_cookie_uses_secure_httponly_host_prefix(self):
        token = "owner.fake.signed"
        cookie = backend._owner_cookie_header("owner", token)
        self.assertTrue(cookie.startswith("__Host-cape-oreo-owner="))
        self.assertIn("Path=/", cookie)
        self.assertIn("Secure", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertNotIn("Domain=", cookie)


if __name__ == "__main__":
    unittest.main()
