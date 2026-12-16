import os
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


class FakeCursor:
    def __init__(self, row=None, rows=None, rowcount=0):
        self.row = row
        self.rows = rows or []
        self.rowcount = rowcount

    def fetchone(self):
        return self.row

    def fetchall(self):
        return self.rows


class FakeDB:
    """In-memory SQL recorder. No production database is contacted by these tests."""

    def __init__(self, fail_audit=False, user_exists=True):
        self.fail_audit = fail_audit
        self.user_exists = user_exists
        self.calls = []
        self.audit_rows = []
        self.committed = False
        self.rolled_back = False
        self.closed = False

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        normalized = " ".join(sql.split()).lower()
        if normalized.startswith("insert into audit_log"):
            if self.fail_audit:
                raise RuntimeError("simulated audit storage failure")
            self.audit_rows.append({
                "id": params[0],
                "actor": params[1],
                "action": params[2],
                "target": params[3],
                "detail": params[4],
                "ip": params[5],
                "created_at": params[6],
            })
            return FakeCursor(rowcount=1)
        if normalized.startswith("update users set status"):
            return FakeCursor(rowcount=1 if self.user_exists else 0)
        if normalized.startswith("select id from users"):
            row = {"id": "test-user"} if self.user_exists else None
            return FakeCursor(row=row)
        if normalized.startswith("select id from contact_tickets"):
            return FakeCursor(rows=[])
        if normalized.startswith("select id,data from collections"):
            return FakeCursor(rows=[])
        if normalized.startswith("select actor,action,target,detail,ip,created_at from audit_log"):
            return FakeCursor(rows=list(self.audit_rows))
        if normalized.startswith("select email,ip,created_at from failed_logins"):
            return FakeCursor(rows=[])
        return FakeCursor(rowcount=1)

    def commit(self):
        self.committed = True

    def rollback(self):
        self.rolled_back = True

    def close(self):
        self.closed = True


class OwnerRequest:
    def __init__(self, path, body=None, owner=True):
        self.path = path
        self.body = body or {}
        self.headers = {}
        self.owner = owner
        self.responses = []

    def _body(self):
        return self.body

    def _require_owner(self, _body):
        return (self.owner, None if self.owner else {"error": "Owner session required"})

    def _ip(self):
        return "127.0.0.1"

    def _audit_in_transaction(self, db, actor, action, target, detail, ip=""):
        db.execute(
            "INSERT INTO audit_log (id,actor,action,target,detail,ip,created_at) VALUES (?,?,?,?,?,?,?)",
            (
                "aud-test",
                str(actor or ""),
                str(action or ""),
                str(target or ""),
                str(detail or "")[:2000],
                str(ip or ""),
                "2026-12-16T00:00:00+00:00",
            ),
        )

    def _json(self, status, payload):
        result = (status, payload)
        self.responses.append(result)
        return result


class OwnerAccountAuditTransactionTests(unittest.TestCase):
    EMAIL = "disposable-owner-test@example.com"

    def test_status_change_and_audit_record_commit_together(self):
        db = FakeDB()
        request = OwnerRequest(
            "/api/registration/status",
            {"email": self.EMAIL, "status": "Deactivated"},
        )
        with patch.object(backend, "get_db", return_value=db):
            result = backend.H._route(request, "POST")

        self.assertEqual(result[0], 200)
        self.assertEqual(result[1]["status"], "Deactivated")
        self.assertTrue(db.committed)
        self.assertFalse(db.rolled_back)
        self.assertEqual(len(db.audit_rows), 1)
        self.assertEqual(db.audit_rows[0]["action"], "account_status_changed")
        self.assertEqual(db.audit_rows[0]["target"], self.EMAIL)
        update_index = next(i for i, (sql, _) in enumerate(db.calls) if sql.startswith("UPDATE users SET status"))
        audit_index = next(i for i, (sql, _) in enumerate(db.calls) if sql.startswith("INSERT INTO audit_log"))
        self.assertLess(update_index, audit_index)

    def test_status_change_rolls_back_when_audit_write_fails(self):
        db = FakeDB(fail_audit=True)
        request = OwnerRequest(
            "/api/registration/status",
            {"email": self.EMAIL, "status": "Success"},
        )
        with patch.object(backend, "get_db", return_value=db):
            result = backend.H._route(request, "POST")

        self.assertEqual(result[0], 500)
        self.assertFalse(db.committed)
        self.assertTrue(db.rolled_back)
        self.assertTrue(any(sql.startswith("UPDATE users SET status") for sql, _ in db.calls))

    def test_permanent_delete_and_audit_record_commit_together(self):
        db = FakeDB()
        request = OwnerRequest(
            "/api/admin/account/delete",
            {"email": self.EMAIL, "confirmEmail": self.EMAIL},
        )
        with patch.object(backend, "get_db", return_value=db):
            result = backend.H._route(request, "POST")

        self.assertEqual(result[0], 200)
        self.assertTrue(result[1]["deleted"])
        self.assertTrue(db.committed)
        self.assertFalse(db.rolled_back)
        self.assertTrue(any(sql.startswith("DELETE FROM users") for sql, _ in db.calls))
        self.assertEqual(len(db.audit_rows), 1)
        self.assertEqual(db.audit_rows[0]["action"], "account_permanently_deleted")

    def test_permanent_delete_rolls_back_when_audit_write_fails(self):
        db = FakeDB(fail_audit=True)
        request = OwnerRequest(
            "/api/admin/account/delete",
            {"email": self.EMAIL, "confirmEmail": self.EMAIL},
        )
        with patch.object(backend, "get_db", return_value=db):
            result = backend.H._route(request, "POST")

        self.assertEqual(result[0], 500)
        self.assertFalse(db.committed)
        self.assertTrue(db.rolled_back)
        self.assertTrue(any(sql.startswith("DELETE FROM users") for sql, _ in db.calls))

    def test_permanent_delete_rejects_nonmatching_confirmation_before_database_access(self):
        request = OwnerRequest(
            "/api/admin/account/delete",
            {"email": self.EMAIL, "confirmEmail": "someone-else@example.com"},
        )
        with patch.object(backend, "get_db", side_effect=AssertionError("database should not be opened")):
            result = backend.H._route(request, "POST")

        self.assertEqual(result[0], 400)
        self.assertIn("exact account email", result[1]["error"].lower())

    def test_audit_readback_returns_account_action_entry_to_owner(self):
        db = FakeDB()
        status_request = OwnerRequest(
            "/api/registration/status",
            {"email": self.EMAIL, "status": "Deactivated"},
        )
        with patch.object(backend, "get_db", return_value=db):
            changed = backend.H._route(status_request, "POST")
            audit_request = OwnerRequest("/api/admin/audit")
            readback = backend.H._route(audit_request, "GET")

        self.assertEqual(changed[0], 200)
        self.assertEqual(readback[0], 200)
        self.assertEqual(len(readback[1]["audit"]), 1)
        self.assertEqual(readback[1]["audit"][0]["action"], "account_status_changed")

    def test_audit_readback_remains_owner_protected(self):
        db = FakeDB()
        request = OwnerRequest("/api/admin/audit", owner=False)
        with patch.object(backend, "get_db", return_value=db):
            result = backend.H._route(request, "GET")

        self.assertEqual(result[0], 401)
        self.assertEqual(db.calls, [])


if __name__ == "__main__":
    unittest.main()
