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
    def __init__(self, rows=None):
        self.rows = rows or []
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
        self.headers = {}
        self.responses = []

    def _body(self):
        return self.body

    def _require_owner(self, body):
        return self.owner, None if self.owner else {"error": "Owner session required"}

    def _audit(self, *args, **kwargs):
        return None

    def _ip(self):
        return "127.0.0.1"

    def _json(self, status, payload):
        result = (status, payload)
        self.responses.append(result)
        return result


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

    def test_public_site_settings_preserves_published_plan_description_duration_and_return_note(self):
        app_source = (Path(__file__).resolve().parents[1] / "app.py").read_text(encoding="utf-8")
        self.assertIn('for _key, _limit in (("duration", 80), ("roi", 120), ("description", 500))', app_source)
        self.assertIn('_clean_plan[_key] = str(_value)[:_limit]', app_source)

    def test_editor_publish_rejects_invalid_plan_set_before_any_database_write(self):
        request = Request("/api/editor/publish", {"settings": {
            "editorPlans": [{"name": "Broken", "min": 100, "max": 50}]
        }})
        with patch.object(backend, "get_db", side_effect=AssertionError("database must not be touched")):
            result = backend.H._route(request, "POST")
        self.assertEqual(result[0], 400)
        self.assertIn("upper reference", result[1]["error"].lower())


if __name__ == "__main__":
    unittest.main()
