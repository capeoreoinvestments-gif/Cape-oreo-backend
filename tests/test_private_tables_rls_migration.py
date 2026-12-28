from pathlib import Path
import re


def test_sensitive_fystack_tables_are_server_only():
    migration = Path(__file__).resolve().parents[1] / "supabase/migrations/202612280001_lock_down_fystack_private_tables.sql"
    sql = migration.read_text(encoding="utf-8")
    tables = (
        "fystack_wallet_bindings",
        "bitcoin_deposit_addresses",
        "fystack_webhook_inbox",
        "bitcoin_ledger_entries",
        "bitcoin_withdrawal_requests",
        "fystack_wallet_provisioning",
        "fystack_deposit_addresses",
        "crypto_ledger_entries",
        "crypto_withdrawal_addresses",
        "fystack_crypto_withdrawal_requests",
    )
    for table in tables:
        assert f"public.{table}" in sql
        assert f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY" in sql
    assert re.search(r"REVOKE ALL PRIVILEGES ON TABLE[\s\S]+FROM anon, authenticated, service_role", sql)
    assert not re.search(r"ALTER\s+TABLE[^;]+\bFORCE\s+ROW\s+LEVEL\s+SECURITY", sql, re.I | re.S)
    assert not re.search(r"^\s*GRANT\s+", sql, re.I | re.M)
