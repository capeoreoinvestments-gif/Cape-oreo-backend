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

## Fystack customer Hyper wallets, MPC treasury and Bitcoin

The Fystack adapter is Production-only and keeps all provider credentials server-side. Configure these Render secrets only after confirming the correct Fystack Production workspace and API key:

- `FYSTACK_API_KEY`
- `FYSTACK_API_SECRET`
- `FYSTACK_WORKSPACE_ID`
- `FYSTACK_WEBHOOK_PUBLIC_KEY` (the workspace webhook Ed25519 public key, not the API secret)
- FYSTACK_BTC_SWEEP_TASK_ID (optional; an existing Fystack sweep task to consolidate customer Hyper-wallet funds into the MPC treasury vault)

The API client signs the exact request body using Fystack's HMAC-SHA256 format. Its canonical path includes the `/api/v1` prefix, is URL-decoded and excludes query parameters; the actual request URL retains the query string.

### Wallet architecture

Keep the existing Fystack mpc/general wallet as the Cape Oreo treasury vault. Do not bind it to a customer or replace it. Customer deposits use separate Hyper wallets (standard/user), one per verified Cape Oreo customer. Fystack hides user-purpose wallets from its normal portal list; the authenticated workspace API remains the inventory source.

When FYSTACK_BTC_SWEEP_TASK_ID is configured, new Hyper wallets attach that existing task so Fystack can consolidate funds to the configured MPC treasury destination. Without it, wallet and address provisioning still works but automatic treasury sweeping is not configured. Do not assume or create a sweep task without its real provider ID and destination policy.

### Owner-only Fystack operations

All owner endpoints require the current signed owner session in the Secure, HttpOnly `__Host-cape-oreo-owner` cookie. The same-origin 1investor Worker forwards this cookie to the backend after the owner MFA flow. Do not send owner credentials in `X-Owner-Token` or in a JSON request body. Visual Editor-only routes use the separate `__Host-cape-oreo-editor` cookie.

- `GET /api/owner/fystack/bitcoin-config` reads the provider network and asset catalogs and selects only one `BTC_MAINNET` network and one whitelisted native BTC asset. UUIDs are discovered from Fystack rather than hard-coded.
- `GET /api/owner/fystack/webhook-key-status` retrieves Fystack's workspace Ed25519 public key and compares it with the Render secret. It reports match/mismatch but never returns either key.
- `POST /api/owner/fystack/bitcoin-addresses/assign` binds an existing email-verified Cape Oreo account to an existing clean Fystack `standard/user` wallet after owner attestation. The JSON body requires `customer_email`, `provider_wallet_id`, `wallet_unused_confirmed=true` and `ownership_verification_reference`; authentication is provided only by the owner cookie described above. It refuses non-zero balances, reported existing assets, non-mainnet or checksum-invalid addresses, and ambiguous network/asset matches. Provider user IDs are never treated as internal customer IDs.
- POST /api/owner/fystack/bitcoin-wallets/provision creates or resumes one dedicated Hyper standard/user wallet for an active, email-verified Cape Oreo customer, obtains its Bitcoin Mainnet deposit address, and records the owner-provided verification reference. A PostgreSQL advisory lock, deterministic provider wallet name and persistent provisioning record prevent duplicate wallet creation after retries. The owner request requires customer_email, ownership_verification_reference and customer_relationship_confirmed=true. Existing customer bindings are returned instead of creating replacements.
- GET /api/owner/fystack/customer-referral-code?email=... returns or creates the active customer's own referral code after confirming that account is active and email-verified. The provisioning request requires that exact code to match the same customer email; it stores a deterministic internal CO-REF-MATCH reference and an audit event. This is account matching plus owner attestation, not proof of real-world identity. Referral reward terms remain inactive and no commission or ledger credit is enabled.
- `GET /api/bitcoin/deposit-address` is the customer-facing address lookup, disabled unless both `ENABLE_FYSTACK_BTC_DEPOSITS=true` and `ENABLE_FYSTACK_BTC_SETTLEMENT=true`.
- `GET /api/owner/fystack/wallets?limit=100&offset=0` reads the paginated workspace wallet inventory. The response omits wallet labels, balances, asset holdings and addresses. It reports provider `user_id` or principal identifiers only when Fystack supplies them. The response reports `unbound`, `pending`, `verified`, `suspended` or `rejected` from the durable wallet-binding table; a provider identifier alone never establishes customer ownership.
- `GET /api/owner/fystack/transactions?direction=in&status=pending&status=confirmed&status=failed&limit=100&offset=0&date_from=YYYY-MM-DD` reads workspace transaction evidence. The Fystack API key needs the `view_transaction` permission. The response omits sender and recipient addresses and wallet labels. Use provider transaction IDs, wallet IDs, hashes, asset/network identifiers, amounts and confirmation status for reconciliation; do not use these records alone to credit an account.

The transaction endpoint defaults to the preceding seven UTC days, uses a bounded page size, and accepts repeated `status` parameters. Query by date windows with an overlap and deduplicate by provider transaction ID when paging historical results.

### Webhook inbox and provider reconciliation

- `GET /api/owner/fystack/webhooks?limit=100&offset=0` lists verified, deduplicated webhook events from the configured workspace. Persisted event JSON is minimized to provider user/wallet IDs, asset/network identifiers, amount, status and hash; sender/recipient addresses, callback URLs and wallet labels are not retained. Provider IDs are not Cape Oreo customer IDs and do not establish customer ownership.

### Webhook receiver

Configure Fystack to send workspace webhooks to `POST /api/webhooks/fystack`. The receiver verifies the Ed25519 signature over Fystack's canonicalized JSON using `FYSTACK_WEBHOOK_PUBLIC_KEY`, checks that `x-webhook-event` matches the signed event body, and persists verified events in the idempotent inbox.

Deposit inbox deduplication uses the provider's `payload.idempotency_key` together with the lifecycle event name. This allows a signed `deposit.pending` event and its later `deposit.confirmed` event to be stored as separate lifecycle records without mistaking the confirmation for conflicting content. Retries of the same lifecycle event remain idempotent, and re-use of the same event-stage key with different content is rejected. The financial ledger continues to use the stable provider deposit key, provider transaction ID and transaction hash, so the pending-to-confirmed transition can never create a second credit. The receiver always verifies and records minimized events first. A `deposit.confirmed` event is additionally matched to the exact verified wallet/address/asset/network and credited to the appropriate precision-safe asset ledger only after confirmation. A pending, unmatched, unconfirmed or inconsistent event cannot credit a balance. The webhook receiver does not create customer wallets, assign ownership, sign transactions or broadcast funds.

### BTC withdrawal workflow

The dedicated ENABLE_FYSTACK_BTC_WITHDRAWALS switch gates customer request creation, history and owner submission. It is separate from the legacy general-purpose ENABLE_WITHDRAWALS flag.

- GET /api/bitcoin/withdrawals returns only the authenticated customer's own requests.
- GET /api/bitcoin/balance returns posted BTC, active withdrawal reservations and available BTC in satoshis and BTC units.
- POST /api/bitcoin/withdrawals validates a checksummed Bitcoin Mainnet destination and exact whole-satoshi amount, locks the customer account, computes confirmed balance less active reservations, and writes a pending_approval request. It does not broadcast.
- GET /api/owner/fystack/bitcoin-withdrawals?limit=100&offset=0 is the owner approval queue and returns the immutable request fingerprint.
- POST /api/owner/fystack/bitcoin-withdrawals/approve re-computes and checks the immutable fingerprint, then submits one Fystack withdrawal request from the existing MPC/general treasury wallet using the stored UUID idempotency key. The provider request remains subject to Fystack workspace signer policy; owner approval does not override that policy or itself broadcast funds.
- POST /api/owner/fystack/bitcoin-withdrawals/reject rejects a still-pending request only when the same fingerprint is supplied; this releases the reservation.
- POST /api/owner/fystack/bitcoin-withdrawals/record-provider verifies and links an existing provider withdrawal by checking wallet, asset, amount and destination.
- POST /api/owner/fystack/bitcoin-withdrawals/sync uses read-only provider status and workspace transaction evidence. A BTC debit is posted only after final provider success, a confirmed provider transaction and an exact outgoing transaction match for treasury wallet, asset, network, amount, destination and transaction hash. Duplicate debits are reconciled against every key field; conflicts fail closed.

Customer balance reservations remain attached to the customer's Hyper wallet ledger. Provider execution uses the configured existing MPC/general treasury wallet after the Fystack sweep process. Fystack signer approval remains mandatory before broadcast.


### Migration and feature configuration

Backend startup applies additive migrations 202612240001_fystack_bitcoin_wallets.sql through 202612240006_fystack_multichain_deposits.sql. These cover verified wallet bindings, idempotent wallet provisioning, permanent referral codes, persisted BTC addresses, treasury execution-wallet mapping, multi-asset addresses and the exact-precision asset ledger.

The Fystack-specific switches control Hyper wallet address retrieval, confirmed deposit settlement and Bitcoin withdrawal requests independently of the legacy generic deposit and withdrawal handlers. ENABLE_DEPOSITS and ENABLE_WITHDRAWALS do not control Fystack Hyper receiving.

The existing MPC/general wallet remains the treasury and is never bound to a customer. Each customer receives one verified Hyper standard/user wallet. The configured Fystack sweep task consolidates customer wallet funds to the MPC treasury destination. Provider signer approval is required for outgoing Bitcoin broadcasts.


### Bitcoin and multi-asset customer ledgers

Bitcoin amounts are stored as integer satoshis in bitcoin_ledger_entries. The existing ledger_entries.amount remains the general account ledger and is never used for BTC amounts. Other supported Fystack assets are stored as integer base units in crypto_ledger_entries, with per-asset decimal precision.

- GET /api/crypto/deposit-addresses authenticates the customer, looks up their verified Hyper wallet, queries the complete Fystack whitelist for each supported healthy mainnet, attaches eligible native and token assets idempotently, and refreshes current provider addresses. Native assets must match the network's expected native symbol; non-native tokens require Fystack whitelist approval, the correct address family and complete token contract metadata. Only mainnet networks reported healthy and assets reported whitelisted by Fystack are shown.
- GET /api/bitcoin/balance returns posted BTC, reserved BTC and available BTC.
- GET /api/bitcoin/ledger?limit=50&offset=0 returns the authenticated customer's BTC credits/debits.
- GET /api/bitcoin/withdrawals returns only the authenticated customer's own requests and provider status.
- POST /api/bitcoin/withdrawals reserves a positive whole-satoshi amount against available BTC and a checksummed Bitcoin Mainnet destination.
- GET /api/owner/fystack/bitcoin-withdrawals lists the owner review queue and immutable request fingerprints.
- POST /api/owner/fystack/bitcoin-withdrawals/approve checks the exact request fingerprint, then submits one Fystack request from the existing MPC/general treasury with the stored UUID idempotency key. Fystack signers must approve before broadcast.
- POST /api/owner/fystack/bitcoin-withdrawals/reject rejects a still-pending request bound to the same fingerprint and releases its reservation.
- POST /api/owner/fystack/bitcoin-withdrawals/sync posts a BTC debit only after final provider success, a confirmed provider transaction and exact treasury wallet, asset, network, amount, destination and transaction-hash matching.

Confirmed BTC deposits remain in the satoshi ledger. Confirmed non-BTC deposits are credited to the separate asset ledger only after exact verified wallet, provider asset, network, destination address and transaction matching. Provider event and transaction keys are unique, so webhook retries do not create duplicate credits.

Fystack's signer threshold remains mandatory for outgoing BTC broadcasts. Legacy generic deposit/withdrawal flows and broker-based trade execution are separate capabilities and are not represented as available through the Hyper wallet integration.

