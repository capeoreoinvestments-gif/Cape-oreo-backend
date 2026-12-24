BEGIN;

CREATE TABLE IF NOT EXISTS fystack_wallet_provisioning (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  workspace_id TEXT NOT NULL,
  deterministic_wallet_name TEXT NOT NULL,
  provider_wallet_id TEXT,
  ownership_verification_reference TEXT NOT NULL,
  sweep_task_id TEXT,
  status TEXT NOT NULL DEFAULT 'creating'
    CHECK (status IN ('creating','created','bound','failed')),
  last_error_code TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (user_id, workspace_id),
  UNIQUE (workspace_id, deterministic_wallet_name)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_fystack_provision_provider_wallet
  ON fystack_wallet_provisioning(workspace_id, provider_wallet_id)
  WHERE provider_wallet_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_fystack_provision_status
  ON fystack_wallet_provisioning(workspace_id, status, updated_at);

COMMIT;
