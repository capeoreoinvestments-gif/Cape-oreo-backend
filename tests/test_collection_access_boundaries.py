import json
import os
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


class FakeCursor:
    def __init__(self, rows=None, row=None):
        self.rows = rows or []
        self.row = row

    def fetchall(self):
        return self.rows

    def fetchone(self):
        return self.row


class FakeDB:
    def __init__(self, rows=None, single=None):
        self.rows = rows or []
        self.single = single
        self.calls = []
        self.closed = False
        self.committed = False

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        if "SELECT id, data FROM collections WHERE collection=?" in sql:
            return FakeCursor(rows=self.rows)
        if "SELECT id, data FROM collections WHERE id=? AND collection=?" in sql:
            return FakeCursor(row=self.single)
        if "SELECT data FROM collections WHERE id=? AND collection=?" in sql:
            return FakeCursor(row=self.single)
        return FakeCursor()

    def commit(self):
        self.committed = True

    def close(self):
        self.closed = True


class Request:
    def __init__(self, email="member@example.com", owner=False):
        self.headers = {}
        self.email = email
        self.owner = owner

    def _auth_email(self):
        return self.email

    def _require_owner(self, body):
        return (self.owner, None if self.owner else {"error": "Owner session required"})

    def _strip_pii(self, value, is_owner=False, requester_email=None):
        return value

    def _strip_secrets(self, value):
        return value

    def _json(self, status, payload):
        return status, payload


def collection_row(record_id, value):
    return {"id": record_id, "data": json.dumps({"value": value})}


class CollectionAccessBoundaryTests(unittest.TestCase):
    def test_unknown_collection_names_are_rejected_before_database_access(self):
        request = Request()
        db = FakeDB()
        with patch.object(backend, "get_db", return_value=db):
            result = backend.H._collection(
                request, "GET", "/api/collection/not-a-real-collection", {}, {}
            )
        self.assertEqual(result[0], 404)
        self.assertEqual(result[1]["error"], "Unknown collection")
        self.assertEqual(db.calls, [])

    def test_private_list_only_returns_rows_with_matching_owner_email(self):
        request = Request()
        db = FakeDB(rows=[
            collection_row("missing-email", {"kind": "private"}),
            collection_row("other-user", {"email": "other@example.com", "kind": "private"}),
            collection_row("my-record", {"email": "member@example.com", "kind": "private"}),
        ])
        with patch.object(backend, "get_db", return_value=db):
            result = backend.H._collection(
                request, "GET", "/api/collection/cape-oreo-referrals", {}, {}
            )
        self.assertEqual(result[0], 200)
        self.assertEqual([row["id"] for row in result[1]["records"]], ["my-record"])
        self.assertEqual(result[1]["count"], 1)
        self.assertTrue(db.closed)

    def test_private_single_record_without_email_is_forbidden(self):
        request = Request()
        db = FakeDB(single=collection_row("missing-email", {"kind": "private"}))
        with patch.object(backend, "get_db", return_value=db):
            result = backend.H._collection(
                request, "GET", "/api/collection/cape-oreo-referrals/missing-email", {}, {}
            )
        self.assertEqual(result[0], 403)
        self.assertEqual(result[1]["error"], "Not your record")
        self.assertTrue(db.closed)

    def test_private_single_record_for_another_email_is_forbidden(self):
        request = Request()
        db = FakeDB(single=collection_row("other-user", {"email": "other@example.com"}))
        with patch.object(backend, "get_db", return_value=db):
            result = backend.H._collection(
                request, "GET", "/api/collection/cape-oreo-referrals/other-user", {}, {}
            )
        self.assertEqual(result[0], 403)

    def test_private_single_record_for_signed_in_owner_is_available(self):
        request = Request()
        db = FakeDB(single=collection_row("my-record", {"email": "member@example.com", "kind": "private"}))
        with patch.object(backend, "get_db", return_value=db):
            result = backend.H._collection(
                request, "GET", "/api/collection/cape-oreo-referrals/my-record", {}, {}
            )
        self.assertEqual(result[0], 200)
        self.assertEqual(result[1]["data"]["value"]["kind"], "private")

    def test_owner_managed_collections_are_not_readable_by_regular_users(self):
        request = Request()
        db = FakeDB(rows=[collection_row("owner-state", {"email": "member@example.com"})])
        with patch.object(backend, "get_db", return_value=db):
            result = backend.H._collection(
                request, "GET", "/api/collection/cape-oreo-owner-access", {}, {}
            )
        self.assertEqual(result[0], 401)
        self.assertEqual(db.calls, [])

    def test_regular_users_cannot_delete_public_or_owner_managed_records(self):
        for collection in ("cape-oreo-plans", "cape-oreo-editor-settings"):
            request = Request()
            db = FakeDB(single=collection_row("record", {"email": "member@example.com"}))
            with patch.object(backend, "get_db", return_value=db):
                result = backend.H._collection(
                    request, "DELETE", f"/api/collection/{collection}/record", {}, {}
                )
            self.assertEqual(result[0], 403, collection)
            self.assertFalse(any(sql.startswith("DELETE FROM collections") for sql, _ in db.calls))

    def test_regular_user_cannot_delete_private_record_without_matching_email(self):
        for value in ({"kind": "private"}, {"email": "other@example.com"}):
            request = Request()
            db = FakeDB(single=collection_row("private-record", value))
            with patch.object(backend, "get_db", return_value=db):
                result = backend.H._collection(
                    request, "DELETE", "/api/collection/cape-oreo-referrals/private-record", {}, {}
                )
            self.assertEqual(result[0], 403)
            self.assertFalse(any(sql.startswith("DELETE FROM collections") for sql, _ in db.calls))

    def test_regular_user_can_delete_only_their_own_private_record(self):
        request = Request()
        db = FakeDB(single=collection_row("my-record", {"email": "member@example.com"}))
        with patch.object(backend, "get_db", return_value=db):
            result = backend.H._collection(
                request, "DELETE", "/api/collection/cape-oreo-referrals/my-record", {}, {}
            )
        self.assertEqual(result[0], 200)
        self.assertTrue(any(sql.startswith("DELETE FROM collections") for sql, _ in db.calls))
        self.assertTrue(db.committed)
        self.assertTrue(db.closed)


if __name__ == "__main__":
    unittest.main()
