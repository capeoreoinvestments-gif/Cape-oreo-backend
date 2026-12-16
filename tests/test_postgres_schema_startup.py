import os
import unittest
from unittest.mock import Mock

os.environ.setdefault("DATABASE_URL", "postgresql://user:pass@localhost:5432/test")
import app
from app import PostgresConnection


class PostgresSchemaStartupTests(unittest.TestCase):
    def test_executescript_runs_each_statement_separately(self):
        instance = PostgresConnection.__new__(PostgresConnection)
        cursor = Mock()
        instance.conn = Mock()
        instance.conn.cursor.return_value = cursor

        instance.executescript("CREATE TABLE a (id TEXT);\nCREATE INDEX ix_a ON a(id);\n")

        self.assertEqual(cursor.execute.call_count, 2)
        self.assertEqual(cursor.execute.call_args_list[0].args[0], "CREATE TABLE a (id TEXT)")
        self.assertEqual(cursor.execute.call_args_list[1].args[0], "CREATE INDEX ix_a ON a(id)")
        self.assertTrue(all(call.kwargs.get("prepare") is False for call in cursor.execute.call_args_list))


if __name__ == "__main__":
    unittest.main()
