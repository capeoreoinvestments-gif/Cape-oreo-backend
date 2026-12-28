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
        binding = hmac.new(TEST_KEY.encode(), ("owner-binding-v2:" + OLD_OWNER_HASH).encode(), hashlib.sha256).hexdigest()[:24]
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
            def _cookie_value(self, name):
                return ""
        ok, error = backend.H._require_owner(Request(), {"ownerHash": OLD_OWNER_HASH})
        self.assertFalse(ok)
        self.assertIn("session", error["error"].lower())


    def test_owner_and_editor_tokens_are_separately_scoped(self):
        owner_token = backend.make_owner_token("owner")
        editor_token = backend.make_owner_token("editor")
        self.assertTrue(backend.verify_owner_token(owner_token, "owner"))
        self.assertTrue(backend.verify_owner_token(editor_token, "editor"))
        self.assertFalse(backend.verify_owner_token(editor_token, "owner"))
        self.assertFalse(backend.verify_owner_token(owner_token, "editor"))

    def test_owner_session_can_be_read_from_httponly_cookie(self):
        token = backend.make_owner_token()
        class Request:
            headers = {}
            def _cookie_value(self, name):
                return token if name == backend.OWNER_COOKIE_NAME else ""
        ok, error = backend.H._require_owner(Request(), {})
        self.assertTrue(ok)
        self.assertIsNone(error)

    def test_owner_cookie_does_not_grant_editor_access(self):
        token = backend.make_owner_token("owner")
        class Request:
            headers = {}
            _cookie_value = backend.H._cookie_value
            _require_editor_session = backend.H._require_editor_session
            def _cookie_value(self, name):
                return token if name == backend.OWNER_COOKIE_NAME else ""
        editor_ok, error = backend.H._require_editor_session(Request(), {})
        self.assertFalse(editor_ok)
        self.assertIn("editor session required", error["error"].lower())

    def test_editor_cookie_does_not_grant_owner_access(self):
        token = backend.make_owner_token("editor")
        class Request:
            headers = {}
            _cookie_value = backend.H._cookie_value
            _require_owner = backend.H._require_owner
            _require_editor_session = backend.H._require_editor_session
            def _cookie_value(self, name):
                return token if name == backend.EDITOR_COOKIE_NAME else ""
        owner_ok, _ = backend.H._require_owner(Request(), {})
        editor_ok, _ = backend.H._require_editor_session(Request(), {})
        self.assertFalse(owner_ok)
        self.assertTrue(editor_ok)

    def test_legacy_body_token_is_rejected(self):
        class Request:
            headers = {}
            def _cookie_value(self, name):
                return ""
        token = backend.make_owner_token()
        ok, error = backend.H._require_owner(Request(), {"ownerToken": token})
        self.assertFalse(ok)
        self.assertIn("session", error["error"].lower())

    def test_legacy_header_token_is_rejected(self):
        token = backend.make_owner_token()
        class Request:
            headers = {"X-Owner-Token": token}
            def _cookie_value(self, name):
                return ""
        ok, error = backend.H._require_owner(Request(), {})
        self.assertFalse(ok)
        self.assertIn("session", error["error"].lower())

    def test_pre_cookie_v1_owner_token_is_rejected(self):
        exp = int(time.time()) + backend.OWNER_SESSION_TTL
        nonce = secrets.token_urlsafe(18)
        binding = hmac.new(TEST_KEY.encode(), ("owner-binding:" + OLD_OWNER_HASH).encode(), hashlib.sha256).hexdigest()[:24]
        payload = f"owner.{exp}.{nonce}.{binding}"
        sig = hmac.new(TEST_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()
        self.assertFalse(backend.verify_owner_token(f"{payload}.{sig}"))


if __name__ == "__main__":
    unittest.main()
