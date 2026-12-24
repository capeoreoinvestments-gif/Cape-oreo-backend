BEGIN;

-- Outgoing BTC is sent from the shared MPC treasury after deposits are swept
-- from customer Hyper wallets. Preserve provider_wallet_id as the customer's
-- Hyper source/binding reference and store the actual provider execution wallet
-- separately for withdrawal submission and reconciliation.
ALTER TABLE bitcoin_withdrawal_requests
  ADD COLUMN IF NOT EXISTS provider_execution_wallet_id TEXT;

CREATE INDEX IF NOT EXISTS idx_btc_withdrawal_execution_wallet
  ON bitcoin_withdrawal_requests(provider_execution_wallet_id, status)
  WHERE provider_execution_wallet_id IS NOT NULL;

COMMIT;
