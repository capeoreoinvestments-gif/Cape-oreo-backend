# Security posture and release gate

Last reviewed: 2026-12-15

This document describes the current hardening work. It is not a penetration-test report or a certification. A secure application also depends on correct secret configuration, infrastructure controls, monitoring, incident response, and operational procedures.

## Implemented in this branch

### Authentication and sessions
- Passwords are hashed with Argon2id (19 MiB memory, 2 iterations, parallelism 1).
- Existing PBKDF2 hashes are verified and upgraded to Argon2id after a successful login.
- New passwords must be 12–256 characters.
- Customer session tokens are signed, versioned, and expire after 12 hours.
- Password reset and authenticated password change increment the user's auth version, invalidating older customer sessions.
- Owner access uses a separate signed session with a 15-minute lifetime. The reusable owner passcode hash is not accepted as an API session token.
- Email-verification and password-reset tokens are high-entropy, single-use values stored as SHA-256 digests. New email links put tokens in URL fragments rather than query strings.

### Abuse controls
- Persistent rate-limit counters are stored in PostgreSQL.
- Rate-limit identifiers are HMAC fingerprints of client IP and operation; raw IPs are not stored in the rate-limit table.
- Login, registration, verification, password reset, owner unlock, CAPTCHA issuance, collection writes, deletes, and contact-message writes have separate limits.
- The registration addition challenge is single-use and expires. It is a basic challenge, not a substitute for Cloudflare Turnstile.

### Data access
- Generic collections are allowlisted.
- Private collection reads, item reads, updates, and deletes are scoped to the authenticated user's email or a valid short-lived owner session.
- Non-owner users cannot replace another user's record by guessing an ID.
- Missing ownership metadata fails closed for private records.
- Generic writes to financial deposit/withdrawal collections and KYC records remain disabled.
- Secret-like keys are recursively removed from collection writes and reads. A one-time migration scrubs existing collection records and removes the legacy shared editor-unlock record.
- Database tables are configured for row-level security, with direct Data API privileges revoked from `anon` and `authenticated`; the backend service account retains the permissions it needs.

### Browser and API protections
- Main SPA scripts are external files, allowing a strict `script-src 'self'` policy and blocking inline event handlers.
- Owner, verification, and reset pages use strict CSP, no-store caching, no-referrer policy, and noindex headers.
- The legacy editor page still requires inline script/event-handler allowances; it should be refactored before treating it as a high-assurance admin surface.
- The browser cache allowlist contains only public site configuration. Private account, transaction, KYC, and session collections are not cached for offline fallback.
- The owner passcode is not persisted in localStorage. Owner sessions are held in sessionStorage.
- API responses are no-store and include defensive security headers; request bodies are bounded and JSON content-type is enforced.

## Required secret configuration

Store secrets only in the Render environment:
- `DATABASE_URL`
- `JWT_SECRET`
- `OWNER_PASSCODE` or `OWNER_HASH`
- SMTP credentials
- Exact `CORS_ORIGINS` and `FRONTEND_URL`

Use a unique owner passphrase with at least 16 random characters. Keep `JWT_SECRET` long and random. Do not paste secrets into GitHub, source files, screenshots, or public issue comments. Rotate secrets immediately if exposed. Rotating the JWT signing secret invalidates existing signed sessions.

The backend expects a privileged PostgreSQL connection for startup migrations. Keep the database private; never place a service-role key or database password in browser code.

## Outstanding work

- Add Cloudflare Turnstile and verify its token server-side; the current math challenge is only a basic anti-abuse layer.
- Refactor the legacy editor page to remove inline event handlers and inline scripts.
- Add MFA for owner access.
- Complete a security review of email delivery, SMTP sender authentication, CORS origin values, backup/restore, database grants, log retention, and incident response.
- Add malware scanning, encrypted document handling, retention/deletion automation, and privacy review before enabling any KYC document intake.
- Add independent chain monitoring, reorg/finality handling, reconciliation, custody controls, and audited signing before enabling deposits or withdrawals.
- Run an external penetration test before handling real customer funds.

## Free-tier limitations

Cloudflare Workers static hosting, Render free web services, and Supabase free PostgreSQL can support development and controlled testing without a new subscription. Free services can sleep, impose resource limits, and provide no financial-service SLA. Free-tier hosting is not a substitute for high-availability infrastructure, custody controls, or regulatory compliance.

## Financial safety gate

Keep these disabled:
- Customer deposit crediting
- Automated withdrawal signing
- Real-money deposits and payouts
- KYC document intake until its security controls are complete

Bitcoin Testnet4 is staging-only. No production Bitcoin/Ethereum/TRON monitor or custody system is connected. Do not represent this application as ready to hold customer funds.
