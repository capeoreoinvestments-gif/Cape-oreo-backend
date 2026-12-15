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
