import os
import unittest
from unittest.mock import patch

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app as backend


class FakeCursor:
    def fetchone(self):
        return (1,)


class FakeHealthDB:
    def __init__(self, fail=False):
        self.fail = fail
        self.closed = False
        self.queries = []

    def execute(self, sql):
        self.queries.append(sql)
        if self.fail:
            raise RuntimeError("database probe failed")
        return FakeCursor()

    def close(self):
        self.closed = True


class HealthRequest:
    def __init__(self):
        self.path = "/api/health"
        self.headers = {}

    def _json(self, status, payload):
        return status, payload


class RenderHealthcheckTests(unittest.TestCase):
    def test_health_uses_one_bounded_database_probe(self):
        db = FakeHealthDB()
        request = HealthRequest()
        with (
            patch.object(backend, "get_db", return_value=db) as get_db,
            patch.object(backend, "owner_hash", side_effect=AssertionError("owner lookup must not run")),
            patch.object(backend, "email_provider_configured", side_effect=AssertionError("email config must not run")),
        ):
            status, payload = backend.H._route(request, "GET")

        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["database"], "postgresql")
        self.assertEqual(db.queries, ["SELECT 1"])
        self.assertTrue(db.closed)
        get_db.assert_called_once_with(
            connect_timeout=3,
            statement_timeout_ms=2000,
            lock_timeout_ms=1000,
        )

    def test_health_returns_503_and_closes_connection_when_probe_fails(self):
        db = FakeHealthDB(fail=True)
        request = HealthRequest()
        with patch.object(backend, "get_db", return_value=db) as get_db:
            status, payload = backend.H._route(request, "GET")

        self.assertEqual(status, 503)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["status"], "database_unavailable")
        self.assertTrue(db.closed)
        get_db.assert_called_once_with(
            connect_timeout=3,
            statement_timeout_ms=2000,
            lock_timeout_ms=1000,
        )

    def test_postgres_connection_accepts_probe_specific_timeouts(self):
        with patch.object(backend.psycopg, "connect") as connect:
            backend.PostgresConnection(
                connect_timeout=3,
                statement_timeout_ms=2000,
                lock_timeout_ms=1000,
            )

        self.assertEqual(connect.call_args.kwargs["connect_timeout"], 3)
        self.assertEqual(
            connect.call_args.kwargs["options"],
            "-c statement_timeout=2000 -c lock_timeout=1000",
        )


if __name__ == "__main__":
    unittest.main()
