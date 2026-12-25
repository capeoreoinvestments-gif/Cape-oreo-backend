-- Customer saved destination addresses and exact-unit Fystack crypto withdrawal requests.
-- Existing BTC ledger and withdrawal tables remain unchanged.
BEGIN;

CREATE TABLE IF NOT EXISTS crypto_withdrawal_addresses (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  wallet_binding_id TEXT NOT NULL,
  provider_asset_id TEXT NOT NULL,
  symbol TEXT NOT NULL,
  provider_network_id TEXT NOT NULL,
  network_code TEXT NOT NULL,
  network_name TEXT NOT NULL,
  address_type TEXT NOT NULL CHECK (address_type IN ('btc','evm','tron','sol')),
  label TEXT NOT NULL,
  address TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (wallet_binding_id,user_id)
    REFERENCES fystack_wallet_bindings(id,user_id) ON DELETE RESTRICT,
  UNIQUE (user_id,provider_asset_id,provider_network_id,address)
);
CREATE INDEX IF NOT EXISTS idx_crypto_withdrawal_addresses_user
  ON crypto_withdrawal_addresses(user_id,symbol,network_code,created_at DESC);

CREATE TABLE IF NOT EXISTS fystack_crypto_withdrawal_requests (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  wallet_binding_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL,
  provider_wallet_id TEXT NOT NULL,
  provider_asset_id TEXT NOT NULL,
  symbol TEXT NOT NULL,
  provider_network_id TEXT NOT NULL,
  network_code TEXT NOT NULL,
  network_name TEXT NOT NULL,
  amount TEXT NOT NULL,
  amount_base_units NUMERIC(78,0) NOT NULL CHECK (amount_base_units > 0),
  destination_address TEXT NOT NULL,
  client_request_id TEXT NOT NULL,
  provider_idempotency_key TEXT NOT NULL UNIQUE,
  provider_withdrawal_id TEXT,
  provider_status TEXT,
  status TEXT NOT NULL DEFAULT 'submitting'
    CHECK (status IN (
      'submitting','submission_unknown','pending_approval','queued','funding_gas',
      'processing','executed','completed','failed','cancelled','rejected'
    )),
  request_fingerprint TEXT NOT NULL,
  last_error_code TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  completed_at TEXT,
  FOREIGN KEY (wallet_binding_id,user_id)
    REFERENCES fystack_wallet_bindings(id,user_id) ON DELETE RESTRICT,
  UNIQUE (user_id,client_request_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_fystack_crypto_provider_withdrawal
  ON fystack_crypto_withdrawal_requests(provider_withdrawal_id)
  WHERE provider_withdrawal_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_fystack_crypto_withdrawals_user_status
  ON fystack_crypto_withdrawal_requests(user_id,status,created_at DESC);
CREATE INDEX IF NOT EXISTS idx_fystack_crypto_withdrawals_reservation
  ON fystack_crypto_withdrawal_requests(user_id,provider_asset_id,provider_network_id,status)
  WHERE status IN (
    'submitting','submission_unknown','pending_approval','queued',
    'funding_gas','processing','executed'
  );

COMMIT;
