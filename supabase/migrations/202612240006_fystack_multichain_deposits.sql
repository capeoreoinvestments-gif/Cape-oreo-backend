-- Additive multi-chain deposit addresses and exact-precision settlement ledger.
-- Existing BTC tables and satoshi ledger remain unchanged and remain the BTC source of truth.
BEGIN;

CREATE TABLE IF NOT EXISTS fystack_deposit_addresses (
  id TEXT PRIMARY KEY,
  wallet_binding_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL,
  network_code TEXT NOT NULL,
  provider_network_id TEXT NOT NULL,
  provider_asset_id TEXT NOT NULL,
  asset_symbol TEXT NOT NULL,
  asset_name TEXT NOT NULL,
  asset_decimals INTEGER NOT NULL CHECK (asset_decimals >= 0 AND asset_decimals <= 36),
  address_type TEXT NOT NULL CHECK (address_type IN ('btc','evm','tron','sol')),
  address TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('pending','active','suspended')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (wallet_binding_id, user_id)
    REFERENCES fystack_wallet_bindings(id, user_id) ON DELETE RESTRICT,
  UNIQUE (wallet_binding_id, network_code, provider_asset_id)
);

CREATE INDEX IF NOT EXISTS idx_fystack_deposit_addresses_user
  ON fystack_deposit_addresses(user_id, status, network_code);
CREATE INDEX IF NOT EXISTS idx_fystack_deposit_addresses_wallet
  ON fystack_deposit_addresses(wallet_binding_id, network_code, asset_symbol);

-- Backfill already-issued Bitcoin addresses so one customer page can read both
-- existing BTC records and newly provisioned EVM/Solana/Tron addresses.
INSERT INTO fystack_deposit_addresses
  (id, wallet_binding_id, user_id, workspace_id, network_code,
   provider_network_id, provider_asset_id, asset_symbol, asset_name,
   asset_decimals, address_type, address, status, created_at, updated_at)
SELECT a.id, a.wallet_binding_id, a.user_id, b.workspace_id, a.network_code,
       a.provider_network_id, a.provider_asset_id, 'BTC', 'Bitcoin',
       8, 'btc', a.address, a.status, a.created_at, a.created_at
FROM bitcoin_deposit_addresses a
JOIN fystack_wallet_bindings b ON b.id=a.wallet_binding_id AND b.user_id=a.user_id
ON CONFLICT (wallet_binding_id, network_code, provider_asset_id) DO NOTHING;

CREATE TABLE IF NOT EXISTS crypto_ledger_entries (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  wallet_binding_id TEXT NOT NULL REFERENCES fystack_wallet_bindings(id) ON DELETE RESTRICT,
  provider_workspace_id TEXT NOT NULL,
  provider_transaction_id TEXT NOT NULL,
  provider_event_key TEXT NOT NULL,
  provider_asset_id TEXT NOT NULL,
  provider_network_id TEXT NOT NULL,
  network_code TEXT NOT NULL,
  asset_symbol TEXT NOT NULL,
  asset_decimals INTEGER NOT NULL CHECK (asset_decimals >= 0 AND asset_decimals <= 36),
  tx_hash TEXT NOT NULL,
  amount_base_units NUMERIC(78,0) NOT NULL CHECK (amount_base_units > 0),
  entry_type TEXT NOT NULL CHECK (entry_type IN ('credit','debit')),
  block_height BIGINT,
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL,
  UNIQUE (provider_workspace_id, provider_transaction_id),
  UNIQUE (provider_workspace_id, provider_event_key)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_crypto_ledger_wallet_asset_tx_type
  ON crypto_ledger_entries(network_code, wallet_binding_id, provider_asset_id, tx_hash, entry_type);
CREATE INDEX IF NOT EXISTS idx_crypto_ledger_user_asset
  ON crypto_ledger_entries(user_id, network_code, asset_symbol, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_crypto_ledger_wallet
  ON crypto_ledger_entries(wallet_binding_id, created_at DESC);

COMMIT;
