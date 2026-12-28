-- Cape Oreo Investing: keep sensitive custody/ledger tables server-only.
-- The application connects through the trusted PostgreSQL backend role.
-- No browser client in this project uses Supabase directly.
-- Remove even non-row privileges (TRUNCATE/TRIGGER/REFERENCES) from API roles.
-- RLS remains enabled without client policies, so anon/authenticated cannot read
-- these private tables through PostgREST. The backend postgres role owns them and
-- retains its existing application access; do not FORCE ROW LEVEL SECURITY.
BEGIN;
REVOKE ALL PRIVILEGES ON TABLE
  public.fystack_wallet_bindings,
  public.bitcoin_deposit_addresses,
  public.fystack_webhook_inbox,
  public.bitcoin_ledger_entries,
  public.bitcoin_withdrawal_requests,
  public.fystack_wallet_provisioning,
  public.fystack_deposit_addresses,
  public.crypto_ledger_entries,
  public.crypto_withdrawal_addresses,
  public.fystack_crypto_withdrawal_requests
FROM anon, authenticated, service_role;

ALTER TABLE public.fystack_wallet_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.bitcoin_deposit_addresses ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.fystack_webhook_inbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.bitcoin_ledger_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.bitcoin_withdrawal_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.fystack_wallet_provisioning ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.fystack_deposit_addresses ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.crypto_ledger_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.crypto_withdrawal_addresses ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.fystack_crypto_withdrawal_requests ENABLE ROW LEVEL SECURITY;
COMMIT;
