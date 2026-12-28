import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


class Cursor:
    def __init__(self, rows=None, row=None):
        self.rows = rows or []
        self.row = row

    def fetchall(self):
        return self.rows

    def fetchone(self):
        return self.row


class FakeDB:
    def __init__(self, rows=None, snapshot=None):
        self.rows = rows or []
        self.snapshot = snapshot
        self.calls = []
        self.committed = False
        self.rolled_back = False
        self.closed = False

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        normalized = " ".join(sql.split()).lower()
        if normalized.startswith("select id,name,min_deposit"):
            return Cursor(rows=self.rows)
        if normalized.startswith("select count(*) c from plans"):
            return Cursor(row={"c": 2})
        if "from collections where collection='cape-oreo-editor-settings'" in normalized:
            row = {"data": json.dumps({"value": self.snapshot})} if self.snapshot is not None else None
            return Cursor(row=row)
        if "from collections where collection='cape-oreo-payouts'" in normalized:
            return Cursor(rows=[])
        return Cursor()

    def commit(self):
        self.committed = True

    def rollback(self):
        self.rolled_back = True

    def close(self):
        self.closed = True


class Request:
    def __init__(self, path, body=None, owner=True):
        self.path = path
        self.body = body or {}
        self.owner = owner
        self.editor = owner
        self.headers = {}
        self.responses = []

    def _body(self):
        return self.body

    def _require_owner(self, body):
        return self.owner, None if self.owner else {"error": "Owner session required"}

    def _cookie_value(self, name):
        return ""

    def _require_editor_session(self, body):
        return self.editor, None if self.editor else {"error": "Editor session required"}

    def _audit(self, *args, **kwargs):
        return None

    def _ip(self):
        return "127.0.0.1"

    def _json(self, status, payload, extra_headers=None):
        result = (status, payload)
        self.responses.append(result)
        return result

    def _strip_secrets(self, value):
        return value


class VisualEditorPlanContractTests(unittest.TestCase):
    def test_public_plan_readback_returns_reference_values_and_duration(self):
        db = FakeDB(rows=[
            {"id": "plan-a", "name": "Starter", "min_deposit": 500.0,
             "target_return": "No fixed return promised", "duration": "30 days", "active": 1},
            {"id": "plan-b", "name": "Growth", "min_deposit": 5000.0,
             "target_return": "No fixed return promised", "duration": "90 days", "active": 1},
        ])
        request = Request("/api/plans")
        with patch.object(backend, "get_db", return_value=db):
            result = backend.H._route(request, "GET")
        self.assertEqual(result[0], 200)
        self.assertEqual(result[1]["plans"][0]["min_deposit"], 500.0)
        self.assertEqual(result[1]["plans"][1]["duration"], "90 days")
        self.assertTrue(db.closed)

    def test_empty_plan_update_is_rejected_before_existing_plans_can_be_deleted(self):
        request = Request("/api/plans", {"plans": []})
        with patch.object(backend, "get_db", side_effect=AssertionError("database must not be touched")):
            result = backend.H._route(request, "POST")
        self.assertEqual(result[0], 400)
        self.assertIn("at least one valid plan", result[1]["error"].lower())

    def test_invalid_reference_range_is_rejected_before_database_access(self):
        request = Request("/api/plans", {"plans": [
            {"name": "Starter", "min": 500, "max": 400}
        ]})
        with patch.object(backend, "get_db", side_effect=AssertionError("database must not be touched")):
            result = backend.H._route(request, "POST")
        self.assertEqual(result[0], 400)
        self.assertIn("greater than", result[1]["error"].lower())

    def test_duplicate_plan_names_are_rejected_before_database_access(self):
        request = Request("/api/plans", {"plans": [
            {"name": "Starter", "min": 500},
            {"name": "starter", "min": 1000},
        ]})
        with patch.object(backend, "get_db", side_effect=AssertionError("database must not be touched")):
            result = backend.H._route(request, "POST")
        self.assertEqual(result[0], 400)
        self.assertIn("unique", result[1]["error"].lower())

    def test_valid_plan_update_replaces_rows_in_one_transaction(self):
        db = FakeDB()
        request = Request("/api/plans", {"plans": [
            {"name": "Starter", "min": 500, "max": 4999, "duration": "30 days"}
        ]})
        with patch.object(backend, "get_db", return_value=db):
            result = backend.H._route(request, "POST")
        self.assertEqual(result[0], 200)
        self.assertTrue(db.committed)
        self.assertFalse(db.rolled_back)
        self.assertTrue(any("DELETE FROM plans" in sql for sql, _ in db.calls))
        inserts = [(sql, params) for sql, params in db.calls if sql.startswith("INSERT INTO plans")]
        self.assertEqual(len(inserts), 1)
        self.assertEqual(inserts[0][1][1], "Starter")
        self.assertEqual(inserts[0][1][2], 500.0)
        self.assertTrue(db.closed)

    def test_plan_text_limits_are_validated_instead_of_silently_truncated(self):
        base = {
            "name": "Growth", "min": 5000, "max": 19999,
            "duration": "90 days", "roi": "683% - 771% ROI",
            "description": "Custom plan description",
            "features": ["Market information"],
        }
        for key, value in (
            ("duration", "x" * 81),
            ("roi", "x" * 121),
            ("description", "x" * 501),
            ("features", ["x" * 81]),
        ):
            with self.subTest(key=key):
                invalid = dict(base)
                invalid[key] = value
                with self.assertRaises(ValueError):
                    backend.validate_editor_plans([invalid])

    def test_public_site_settings_preserves_published_plan_copy_and_duration(self):
        snapshot = {
            "editorPlans": [{
                "name": "Growth", "min": 5000, "max": 19999,
                "duration": "90 days", "roi": "683% - 771% ROI",
                "description": "Owner-edited card description",
                "features": ["Market information", "Weekly performance summary"],
                "popular": True, "badgeText": "MOST POPULAR",
                "buttonText": "Choose {plan} tier →",
            }]
        }
        db = FakeDB(snapshot=snapshot)
        request = Request("/api/site/settings")
        with patch.object(backend, "get_db", return_value=db):
            status, payload = backend.H._route(request, "GET")
        self.assertEqual(status, 200, payload)
        plan = payload["snapshot"]["editorPlans"][0]
        self.assertEqual(plan["duration"], "90 days")
        self.assertEqual(plan["roi"], "683% - 771% ROI")
        self.assertEqual(plan["description"], "Owner-edited card description")
        self.assertEqual(plan["features"], ["Market information", "Weekly performance summary"])
        self.assertTrue(plan["popular"])
        self.assertEqual(plan["badgeText"], "MOST POPULAR")
        self.assertEqual(plan["buttonText"], "Choose {plan} tier →")
        self.assertTrue(db.closed)

    def test_editor_publish_rejects_invalid_plan_set_before_any_database_write(self):
        request = Request("/api/editor/publish", {"settings": {
            "editorPlans": [{"name": "Broken", "min": 100, "max": 50}]
        }})
        with patch.object(backend, "get_db", side_effect=AssertionError("database must not be touched")):
            result = backend.H._route(request, "POST")
        self.assertEqual(result[0], 400)
        self.assertIn("upper reference", result[1]["error"].lower())


    def test_plan_validator_preserves_all_published_card_copy(self):
        result = backend.validate_editor_plans([{
            "name": "Growth", "min": 5000, "max": 19999, "duration": "90 days",
            "roi": "No fixed return promised.",
            "description": "Market context and account records.",
            "features": ["Market information", "Account-ledger view", "Risk disclosures"],
            "popular": True, "badgeText": "MOST POPULAR",
            "buttonText": "Choose {plan} tier →",
        }])[0]
        self.assertEqual(result["description"], "Market context and account records.")
        self.assertEqual(result["features"], ["Market information", "Account-ledger view", "Risk disclosures"])
        self.assertTrue(result["popular"])
        self.assertEqual(result["badgeText"], "MOST POPULAR")
        self.assertEqual(result["buttonText"], "Choose {plan} tier →")
        self.assertEqual(result["roi"], "No fixed return promised.")
        self.assertEqual(result["target_return"], "No fixed return promised.")

    def test_plan_validator_preserves_owner_entered_return_and_risk_wording(self):
        for wording in (
            "No fixed return promised.",
            "Returns are not guaranteed.",
            "683% - 771% ROI",
            "Returns may vary based on market conditions.",
        ):
            with self.subTest(wording=wording):
                result = backend.validate_editor_plans([{
                    "name": "Starter", "min": 1000, "max": 4999, "roi": wording
                }])
                self.assertEqual(result[0]["roi"], wording)
                self.assertEqual(result[0]["target_return"], wording)

    def test_editor_publish_rejects_wallet_address_settings_before_database_access(self):
        request = Request("/api/editor/publish", {"snapshot": {
            "editorPlans": [{"name": "Starter", "min": 1000, "max": 4999}],
            "depositWallets": [{"symbol": "BTC", "address": "bc1example"}],
        }})
        with patch.object(backend, "get_db", side_effect=AssertionError("database must not be touched")):
            result = backend.H._route(request, "POST")
        self.assertEqual(result[0], 400)
        self.assertIn("Fystack", result[1]["error"])

    def test_editor_publish_allows_empty_legacy_wallet_placeholders(self):
        self.assertFalse(backend.contains_forbidden_editor_wallet_settings({
            "wallets": [], "depositWallets": [], "editorPlans": []
        }))

    def test_editor_publish_still_requires_owner_authentication(self):
        request = Request("/api/editor/publish", {"snapshot": {
            "editorPlans": [{"name": "Starter", "min": 1000, "max": 4999}]
        }}, owner=False)
        with patch.object(backend, "get_db", side_effect=AssertionError("database must not be touched")):
            result = backend.H._route(request, "POST")
        self.assertEqual(result[0], 401)

    def test_public_settings_preserves_all_plan_presentation_fields(self):
        app_source = (Path(__file__).resolve().parents[1] / "app.py").read_text(encoding="utf-8")
        self.assertIn('("badgeText", 32), ("buttonText", 60)', app_source)
        self.assertIn('_clean_plan["features"]', app_source)
        self.assertIn('"popular" in _plan', app_source)
        self.assertIn('_clean_plan["name"].casefold() == "premium"', app_source)
        self.assertIn('_clean_plan["roi"] = str(', app_source)
        self.assertNotIn('validate_plan_return_wording(', app_source)
        self.assertIn('"homePayoutsSubtitle",', app_source)
        self.assertIn('_snap["editorPlans"] = [', app_source)

if __name__ == "__main__":
    unittest.main()
