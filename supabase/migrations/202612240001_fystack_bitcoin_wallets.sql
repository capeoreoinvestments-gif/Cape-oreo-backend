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



-- BTC has its own satoshi-denominated ledger. Never mix BTC units with the
-- existing USD investment ledger_entries.amount field.
CREATE TABLE IF NOT EXISTS bitcoin_ledger_entries (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  wallet_binding_id TEXT NOT NULL REFERENCES fystack_wallet_bindings(id) ON DELETE RESTRICT,
  provider_workspace_id TEXT NOT NULL,
  provider_transaction_id TEXT NOT NULL,
  provider_event_key TEXT NOT NULL,
  provider_asset_id TEXT NOT NULL,
  provider_network_id TEXT NOT NULL,
  network_code TEXT NOT NULL CHECK (network_code = 'BTC_MAINNET'),
  tx_hash TEXT,
  amount_sats BIGINT NOT NULL CHECK (amount_sats > 0),
  entry_type TEXT NOT NULL CHECK (entry_type IN ('credit','debit')),
  block_height BIGINT,
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL,
  UNIQUE (provider_workspace_id, provider_transaction_id),
  UNIQUE (provider_workspace_id, provider_event_key)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_btc_ledger_binding_network_tx_type
  ON bitcoin_ledger_entries(network_code, wallet_binding_id, tx_hash, entry_type)
  WHERE tx_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_btc_ledger_user_created
  ON bitcoin_ledger_entries(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_btc_ledger_binding
  ON bitcoin_ledger_entries(wallet_binding_id, created_at DESC);



CREATE TABLE IF NOT EXISTS bitcoin_withdrawal_requests (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  wallet_binding_id TEXT NOT NULL REFERENCES fystack_wallet_bindings(id) ON DELETE RESTRICT,
  provider_wallet_id TEXT NOT NULL,
  provider_asset_id TEXT NOT NULL,
  provider_network_id TEXT NOT NULL,
  network_code TEXT NOT NULL DEFAULT 'BTC_MAINNET'
    CHECK (network_code = 'BTC_MAINNET'),
  amount_sats BIGINT NOT NULL CHECK (amount_sats > 0),
  destination_address TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending_approval'
    CHECK (status IN (
      'pending_approval','owner_approved','submitting','provider_pending_approval','queued',
      'funding_gas','processing','executed','completed','failed','cancelled','rejected'
    )),
  request_fingerprint TEXT NOT NULL,
  provider_idempotency_key TEXT NOT NULL UNIQUE,
  provider_withdrawal_id TEXT,
  provider_status TEXT,
  owner_approved_by TEXT,
  owner_approved_at TEXT,
  tx_hash TEXT,
  last_error_code TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  completed_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_btc_withdrawal_provider_id
  ON bitcoin_withdrawal_requests(provider_withdrawal_id)
  WHERE provider_withdrawal_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_btc_withdrawals_user_status
  ON bitcoin_withdrawal_requests(user_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_btc_withdrawals_reservation
  ON bitcoin_withdrawal_requests(user_id, status)
  WHERE status IN (
    'pending_approval','owner_approved','submitting','provider_pending_approval','queued',
    'funding_gas','processing','executed'
  );

ALTER TABLE fystack_webhook_inbox ADD COLUMN IF NOT EXISTS settlement_note TEXT;
ALTER TABLE fystack_webhook_inbox ADD COLUMN IF NOT EXISTS matched_wallet_binding_id TEXT
  REFERENCES fystack_wallet_bindings(id) ON DELETE RESTRICT;
ALTER TABLE fystack_webhook_inbox ADD COLUMN IF NOT EXISTS matched_user_id TEXT
  REFERENCES users(id) ON DELETE RESTRICT;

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
