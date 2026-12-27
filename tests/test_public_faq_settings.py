import json
import os
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


class Cursor:
    def __init__(self, row=None, rows=None):
        self.row = row
        self.rows = rows or []

    def fetchone(self):
        return self.row

    def fetchall(self):
        return self.rows


class FakeDB:
    def __init__(self, snapshot):
        self.config_row = {"data": json.dumps({"value": snapshot})} if snapshot is not None else None
        self.closed = False

    def execute(self, sql, params=()):
        if "cape-oreo-editor-settings" in sql:
            return Cursor(row=self.config_row)
        if "cape-oreo-payouts" in sql:
            return Cursor(rows=[])
        raise AssertionError("Unexpected database query: " + sql)

    def close(self):
        self.closed = True


class Request:
    def __init__(self):
        self.path = "/api/site/settings"
        self.headers = {}
        self.body = {}

    def _body(self):
        return self.body

    def _require_owner(self, body):
        return True, None

    def _audit(self, *args, **kwargs):
        return None

    def _ip(self):
        return "127.0.0.1"

    def _json(self, status, payload):
        return status, payload

    def _strip_secrets(self, value):
        return backend.H._strip_secrets(self, value)


class PublicFaqSettingsTests(unittest.TestCase):
    def fetch_snapshot(self, saved_snapshot):
        db = FakeDB(saved_snapshot)
        request = Request()
        with patch.object(backend, "get_db", return_value=db):
            status, payload = backend.H._route(request, "GET")
        self.assertEqual(status, 200)
        self.assertTrue(db.closed)
        return payload["snapshot"]

    def test_legacy_snapshot_without_faq_array_does_not_claim_an_empty_list(self):
        snapshot = self.fetch_snapshot({"texts": {"faqQ1": "Legacy question", "faqA1": "Legacy answer"}})
        self.assertNotIn("faqItems", snapshot)

    def test_explicit_empty_faq_array_is_preserved(self):
        snapshot = self.fetch_snapshot({"texts": {"faqQ1": "Old question"}, "faqItems": []})
        self.assertIn("faqItems", snapshot)
        self.assertEqual(snapshot["faqItems"], [])

    def test_saved_faq_entries_are_returned_unchanged(self):
        items = [{"q": "Question 1", "a": "Answer 1"}, {"q": "Question 2", "a": "Answer 2"}]
        snapshot = self.fetch_snapshot({"faqItems": items})
        self.assertEqual(snapshot["faqItems"], items)

    def test_owner_edited_payout_copy_is_returned_without_backend_override(self):
        edited = {
            "homeTrust1Label": "Custom label",
            "homeTrust1Value": "Custom value",
            "homePayoutsTitle": "My payout heading",
            "homePayoutsSubtitle": "My exact edited payout explanation.",
        }
        snapshot = self.fetch_snapshot({"texts": edited})
        for key, value in edited.items():
            self.assertEqual(snapshot["texts"][key], value)

    def test_historical_payout_copy_defaults_only_when_not_saved(self):
        snapshot = self.fetch_snapshot({"texts": {}})
        self.assertEqual(snapshot["texts"]["homeTrust1Label"], "Payout Receipts")
        self.assertEqual(snapshot["texts"]["homeTrust1Value"], "Historical only")
        self.assertEqual(snapshot["texts"]["homePayoutsTitle"], "Historical Payout Receipts")
        self.assertIn("Historical receipts are published as reference records only", snapshot["texts"]["homePayoutsSubtitle"])


if __name__ == "__main__":
    unittest.main()
