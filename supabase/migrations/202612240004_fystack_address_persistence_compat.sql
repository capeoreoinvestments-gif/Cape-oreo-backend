BEGIN;

-- Reconcile older installations with the Fystack wallet/address columns used
-- by the live provisioning transaction. All statements are additive.
ALTER TABLE fystack_wallet_bindings
  ADD COLUMN IF NOT EXISTS provider_user_id TEXT,
  ADD COLUMN IF NOT EXISTS ownership_verified_at TEXT,
  ADD COLUMN IF NOT EXISTS ownership_verified_by TEXT,
  ADD COLUMN IF NOT EXISTS ownership_verification_reference TEXT,
  ADD COLUMN IF NOT EXISTS wallet_type TEXT NOT NULL DEFAULT 'standard',
  ADD COLUMN IF NOT EXISTS wallet_purpose TEXT NOT NULL DEFAULT 'user',
  ADD COLUMN IF NOT EXISTS ownership_status TEXT NOT NULL DEFAULT 'pending',
  ADD COLUMN IF NOT EXISTS created_at TEXT,
  ADD COLUMN IF NOT EXISTS updated_at TEXT;

ALTER TABLE bitcoin_deposit_addresses
  ADD COLUMN IF NOT EXISTS wallet_binding_id TEXT,
  ADD COLUMN IF NOT EXISTS user_id TEXT,
  ADD COLUMN IF NOT EXISTS network_code TEXT NOT NULL DEFAULT 'BTC_MAINNET',
  ADD COLUMN IF NOT EXISTS provider_network_id TEXT,
  ADD COLUMN IF NOT EXISTS provider_asset_id TEXT,
  ADD COLUMN IF NOT EXISTS address_type TEXT NOT NULL DEFAULT 'btc',
  ADD COLUMN IF NOT EXISTS address TEXT,
  ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'pending',
  ADD COLUMN IF NOT EXISTS created_at TEXT;

ALTER TABLE fystack_wallet_provisioning
  ADD COLUMN IF NOT EXISTS provider_wallet_id TEXT,
  ADD COLUMN IF NOT EXISTS ownership_verification_reference TEXT,
  ADD COLUMN IF NOT EXISTS sweep_task_id TEXT,
  ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'creating',
  ADD COLUMN IF NOT EXISTS last_error_code TEXT,
  ADD COLUMN IF NOT EXISTS created_at TEXT,
  ADD COLUMN IF NOT EXISTS updated_at TEXT;

ALTER TABLE audit_log
  ADD COLUMN IF NOT EXISTS actor TEXT,
  ADD COLUMN IF NOT EXISTS action TEXT,
  ADD COLUMN IF NOT EXISTS target TEXT,
  ADD COLUMN IF NOT EXISTS detail TEXT,
  ADD COLUMN IF NOT EXISTS ip TEXT,
  ADD COLUMN IF NOT EXISTS created_at TEXT;

CREATE INDEX IF NOT EXISTS idx_fystack_wallet_user
  ON fystack_wallet_bindings(user_id, ownership_status);
CREATE INDEX IF NOT EXISTS idx_btc_deposit_user
  ON bitcoin_deposit_addresses(user_id, status);
CREATE INDEX IF NOT EXISTS idx_fystack_provision_status
  ON fystack_wallet_provisioning(workspace_id, status, updated_at);

COMMIT;
