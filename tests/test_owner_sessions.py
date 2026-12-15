import os
import time
import hmac
import hashlib
import secrets
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend

TEST_KEY = "unit-test-signing-key-that-is-not-used-in-production"
OLD_OWNER_HASH = "a" * 64
NEW_OWNER_HASH = "b" * 64


class OwnerSessionTests(unittest.TestCase):
    def setUp(self):
        self.key_patch = patch.object(backend, "_active_signing_key", return_value=TEST_KEY)
        self.keys_patch = patch.object(backend, "_get_signing_keys", return_value=[TEST_KEY])
        self.owner_patch = patch.object(backend, "owner_hash", return_value=OLD_OWNER_HASH)
        self.key_patch.start()
        self.keys_patch.start()
        self.owner_patch.start()

    def tearDown(self):
        self.owner_patch.stop()
        self.keys_patch.stop()
        self.key_patch.stop()

    def test_owner_token_is_valid_and_does_not_contain_passcode_hash(self):
        token = backend.make_owner_token()
        self.assertTrue(backend.verify_owner_token(token))
        self.assertNotIn(OLD_OWNER_HASH, token)

    def test_tampered_token_is_rejected(self):
        token = backend.make_owner_token()
        self.assertFalse(backend.verify_owner_token(token + "x"))

    def test_expired_token_is_rejected(self):
        exp = int(time.time()) - 1
        nonce = secrets.token_urlsafe(18)
        binding = hmac.new(TEST_KEY.encode(), ("owner-binding:" + OLD_OWNER_HASH).encode(), hashlib.sha256).hexdigest()[:24]
        payload = f"owner.{exp}.{nonce}.{binding}"
        sig = hmac.new(TEST_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()
        self.assertFalse(backend.verify_owner_token(f"{payload}.{sig}"))

    def test_passcode_change_revokes_existing_owner_session(self):
        token = backend.make_owner_token()
        with patch.object(backend, "owner_hash", return_value=NEW_OWNER_HASH):
            self.assertFalse(backend.verify_owner_token(token))

    def test_raw_owner_hash_is_not_accepted_as_api_credential(self):
        class Request:
            headers = {}
        ok, error = backend.H._require_owner(Request(), {"ownerHash": OLD_OWNER_HASH})
        self.assertFalse(ok)
        self.assertIn("session", error["error"].lower())

    def test_signed_owner_session_is_accepted(self):
        class Request:
            headers = {}
        token = backend.make_owner_token()
        ok, error = backend.H._require_owner(Request(), {"ownerToken": token})
        self.assertTrue(ok)
        self.assertIsNone(error)


if __name__ == "__main__":
    unittest.main()
