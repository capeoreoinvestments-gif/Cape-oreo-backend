# Cape Oreo Investing API

Python backend for the separate 1investor website. Production uses PostgreSQL on Render; SQLite is not supported.

## Local run

Set a PostgreSQL connection and long random signing secret before starting the API:

```bash
DATABASE_URL='postgresql://user:password@localhost:5432/cape_oreo' \
JWT_SECRET='use-a-long-random-secret' \
OWNER_PASSCODE='use-a-strong-owner-passcode' \
CORS_ORIGINS='http://127.0.0.1:8080' \
FRONTEND_URL='http://127.0.0.1:8080' \
python app.py
```

The API listens on `PORT` (default `10000`). A persistent PostgreSQL database is required.

## Authentication and security

New passwords use Argon2id (19 MiB memory cost, time cost 2, parallelism 1). Existing PBKDF2-HMAC-SHA256 verifiers are checked for a successful login and then upgraded to Argon2id. Passwords are not stored in plain text. The enforced password length is 12 to 256 characters.

New email-verification and password-reset tokens are stored as SHA-256 digests and delivered in URL fragments. The API continues to accept legacy raw tokens during the transition. Reset and verification token consumption is atomic and one-use.

Rate limits are persisted in PostgreSQL, keyed by HMAC fingerprints of the operation and client IP, and fail closed when the database is unavailable. Raw IP addresses are not stored in the rate-limit bucket table; separate security/audit records may retain network information where required for abuse investigation.

User sessions remain on the current versioned HMAC format with a seven-day expiry. Password changes, password resets and owner account-status changes increment the account session version, invalidating earlier sessions. New registrations are active without owner approval, but users must verify their email before signing in.

## Production environment

Set `DATABASE_URL`, `JWT_SECRET`, `OWNER_PASSCODE`, and email-provider credentials as Render environment variables/secrets. Set the website's `CORS_ORIGINS`, `FRONTEND_URL`, and `SUPPORT_EMAIL` to the 1investor origin.

`AUTO_APPROVE` and `REQUIRE_OWNER_APPROVAL` are legacy flags and are not used to gate account access.

Keep `ENABLE_DEPOSITS=false` and `ENABLE_WITHDRAWALS=false` until compliant provider integrations, settlement verification, and operational controls are in place. Trading, custody, asset transfers, and identity verification are not enabled by this service.


## Fystack Bitcoin integration (foundation; not yet activated)

The Fystack adapter is Production-only and keeps all provider credentials server-side. Configure these Render secrets only after confirming the correct Fystack Production workspace and API key:

- `FYSTACK_API_KEY`
- `FYSTACK_API_SECRET`
- `FYSTACK_WORKSPACE_ID`
- `FYSTACK_WEBHOOK_PUBLIC_KEY` (the workspace webhook Ed25519 public key, not the API secret)

The API client signs the exact request body using Fystack's HMAC-SHA256 format. Its canonical path includes the `/api/v1` prefix, is URL-decoded and excludes query parameters; the actual request URL retains the query string.

### Owner-only Fystack operations

All owner endpoints require the current signed owner session in the `X-Owner-Token` header.

- `GET /api/owner/fystack/bitcoin-config` reads the provider network and asset catalogs and selects only one `BTC_MAINNET` network and one whitelisted native BTC asset. UUIDs are discovered from Fystack rather than hard-coded.
- `GET /api/owner/fystack/webhook-key-status` retrieves Fystack's workspace Ed25519 public key and compares it with the Render secret. It reports match/mismatch but never returns either key.
- `POST /api/owner/fystack/bitcoin-addresses/assign` binds an existing email-verified Cape Oreo account to an existing clean Fystack `standard/user` wallet after owner attestation. The JSON body requires `ownerToken`, `customer_email`, `provider_wallet_id`, `wallet_unused_confirmed=true` and `ownership_verification_reference`. It refuses non-zero balances, reported existing assets, non-mainnet or checksum-invalid addresses, and ambiguous network/asset matches. Provider user IDs are never treated as internal customer IDs.
- `GET /api/bitcoin/deposit-address` is the customer-facing address lookup, but it remains disabled unless both `ENABLE_DEPOSITS=true` and `ENABLE_FYSTACK_BTC_DEPOSITS=true`.
- `GET /api/owner/fystack/wallets?limit=100&offset=0` reads the paginated workspace wallet inventory. The response omits wallet labels, balances, asset holdings and addresses. It reports provider `user_id` or principal identifiers only when Fystack supplies them. The response reports `unbound`, `pending`, `verified`, `suspended` or `rejected` from the durable wallet-binding table; a provider identifier alone never establishes customer ownership.
- `GET /api/owner/fystack/transactions?direction=in&status=pending&status=confirmed&status=failed&limit=100&offset=0&date_from=YYYY-MM-DD` reads workspace transaction evidence. The Fystack API key needs the `view_transaction` permission. The response omits sender and recipient addresses and wallet labels. Use provider transaction IDs, wallet IDs, hashes, asset/network identifiers, amounts and confirmation status for reconciliation; do not use these records alone to credit an account.

The transaction endpoint defaults to the preceding seven UTC days, uses a bounded page size, and accepts repeated `status` parameters. Query by date windows with an overlap and deduplicate by provider transaction ID when paging historical results.

### Webhook inbox and provider reconciliation

- `GET /api/owner/fystack/webhooks?limit=100&offset=0` lists verified, deduplicated webhook events from the configured workspace. Persisted event JSON is minimized to provider user/wallet IDs, asset/network identifiers, amount, status and hash; sender/recipient addresses, callback URLs and wallet labels are not retained. Provider IDs are not Cape Oreo customer IDs and do not establish customer ownership.

### Webhook receiver

Configure Fystack to send workspace webhooks to `POST /api/webhooks/fystack`. The receiver verifies the Ed25519 signature over Fystack's canonicalized JSON using `FYSTACK_WEBHOOK_PUBLIC_KEY`, checks that `x-webhook-event` matches the signed event body, and persists verified events in the idempotent inbox.

Deposit webhook deduplication uses the provider's `payload.idempotency_key`. Reuse of an idempotency key with different content is rejected. The receiver only records events; it does not create customer wallets, assign wallet ownership, credit ledger entries, approve withdrawals, sign transactions or broadcast funds.

### Migration and activation gates

Migration `supabase/migrations/202612240001_fystack_bitcoin_wallets.sql` is additive but must be reviewed against the live PostgreSQL schema and applied only after a verified backup and rollback plan. It has not been applied to production by this change.

No authenticated Production inventory or key comparison has been executed yet. No provider wallet has been created or assigned by this deployment work, and no live customer address has been issued. The owner assignment endpoint is code-only until the migration is applied and a human completes the documented verification workflow. Settlement and automated BTC withdrawals are not activated.

Keep `ENABLE_DEPOSITS=false` and `ENABLE_WITHDRAWALS=false`. Do not turn either flag on until Production authentication and webhook verification are confirmed, every customer wallet has a verified ownership link, Bitcoin deposit confirmations are reconciled idempotently to the ledger, withdrawal approvals are bound to immutable transaction details, and backup/restore and operational controls have been reviewed.


The current Fystack webhook integration verifies signatures and stores minimal events only. It does not yet post BTC to a separate satoshi-denominated ledger or automate BTC withdrawals. Keep both deposit switches and `ENABLE_WITHDRAWALS` false until those paths are implemented and verified. The existing USD investment ledger is not a BTC ledger and must not be used to credit BTC amounts.
