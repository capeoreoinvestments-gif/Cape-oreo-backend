-- Additive Fystack Bitcoin wallet and webhook records.
-- Apply after a verified PostgreSQL backup. Does not enable deposits or withdrawals.
BEGIN;

CREATE TABLE IF NOT EXISTS fystack_wallet_bindings (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  workspace_id TEXT NOT NULL,
  provider_wallet_id TEXT NOT NULL UNIQUE,
  provider_user_id TEXT,
  ownership_verified_at TEXT,
  ownership_verified_by TEXT,
  ownership_verification_reference TEXT,
  wallet_type TEXT NOT NULL CHECK (wallet_type IN ('standard','mpc','hd_mpc')),
  wallet_purpose TEXT NOT NULL CHECK (wallet_purpose IN ('user','general','gas_tank','payment','one_time_use')),
  ownership_status TEXT NOT NULL DEFAULT 'pending'
    CHECK (ownership_status IN ('pending','verified','suspended','rejected')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (user_id, workspace_id, wallet_purpose),
  UNIQUE (id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_fystack_wallet_user
  ON fystack_wallet_bindings(user_id, ownership_status);

CREATE TABLE IF NOT EXISTS bitcoin_deposit_addresses (
  id TEXT PRIMARY KEY,
  wallet_binding_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  network_code TEXT NOT NULL DEFAULT 'BTC_MAINNET',
  provider_network_id TEXT NOT NULL,
  provider_asset_id TEXT NOT NULL,
  address_type TEXT NOT NULL DEFAULT 'btc' CHECK (address_type = 'btc'),
  address TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','active','suspended')),
  created_at TEXT NOT NULL,
  UNIQUE (network_code, address),
  UNIQUE (wallet_binding_id, provider_asset_id, address_type),
  FOREIGN KEY (wallet_binding_id, user_id)
    REFERENCES fystack_wallet_bindings(id, user_id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_btc_deposit_user
  ON bitcoin_deposit_addresses(user_id, status);
CREATE UNIQUE INDEX IF NOT EXISTS uq_btc_deposit_wallet_network_type
  ON bitcoin_deposit_addresses(wallet_binding_id, network_code, address_type);

CREATE TABLE IF NOT EXISTS fystack_webhook_inbox (
  id TEXT PRIMARY KEY,
  workspace_id TEXT NOT NULL,
  event_name TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  provider_resource_id TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  signature_verified INTEGER NOT NULL DEFAULT 0,
  processing_status TEXT NOT NULL DEFAULT 'received'
    CHECK (processing_status IN ('received','processed','ignored','failed')),
  received_at TEXT NOT NULL,
  processed_at TEXT,
  UNIQUE (workspace_id, idempotency_key)
);

ALTER TABLE deposits ADD COLUMN IF NOT EXISTS fystack_wallet_binding_id TEXT
  REFERENCES fystack_wallet_bindings(id) ON DELETE RESTRICT;
ALTER TABLE deposits ADD COLUMN IF NOT EXISTS provider_event_key TEXT;
ALTER TABLE deposits ADD COLUMN IF NOT EXISTS confirmation_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE deposits ADD COLUMN IF NOT EXISTS block_height BIGINT;
ALTER TABLE deposits ADD COLUMN IF NOT EXISTS block_hash TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_deposit_provider_event
  ON deposits(provider_event_key) WHERE provider_event_key IS NOT NULL;

ALTER TABLE withdrawals ADD COLUMN IF NOT EXISTS fystack_wallet_binding_id TEXT
  REFERENCES fystack_wallet_bindings(id) ON DELETE RESTRICT;
ALTER TABLE withdrawals ADD COLUMN IF NOT EXISTS provider_transfer_id TEXT;
ALTER TABLE withdrawals ADD COLUMN IF NOT EXISTS approval_fingerprint TEXT;
ALTER TABLE withdrawals ADD COLUMN IF NOT EXISTS broadcast_at TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS uq_withdrawal_provider_transfer
  ON withdrawals(provider_transfer_id) WHERE provider_transfer_id IS NOT NULL;

COMMIT;
