# Cape Oreo Investing API

Python API for the Cape Oreo Investing site. The browser talks to this API over HTTPS; it does not connect directly to Supabase.

## Local development

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt

export JWT_SECRET='generate-a-long-random-secret'
export OWNER_PASSCODE='use-a-unique-high-entropy-passphrase'
export FRONTEND_URL='http://127.0.0.1:8080'
export CORS_ORIGINS='http://127.0.0.1:8080'
python app.py
```

For local development, the app can use its SQLite fallback. Production should use Supabase PostgreSQL through the Render service's private environment variable `DATABASE_URL`. Keep credentials in Render environment secrets, never in source control.

## Free-tier deployment

The current low-cost architecture uses:
- Cloudflare Workers static assets for the website.
- Render's free web service for the Python API.
- Supabase's free PostgreSQL tier for application data.

Free tiers have usage limits and no production SLA. Render free services can sleep when idle and take time to wake. This is acceptable for development and controlled testing, not for a service that must provide uninterrupted financial infrastructure.

## Required production environment

Configure secrets in the Render service:
- `DATABASE_URL`: Supabase PostgreSQL connection string. Use the connection mode appropriate for a long-running Render service.
- `JWT_SECRET`: long, random signing secret.
- `OWNER_PASSCODE` or `OWNER_HASH`: unique high-entropy owner credential. Do not reuse a customer password.
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`: email delivery.
- `FRONTEND_URL`: canonical website origin.
- `CORS_ORIGINS`: exact trusted website origins only.

Keep `AUTO_APPROVE=false`, `REQUIRE_OWNER_APPROVAL=true`, `ENABLE_DEPOSITS=false`, and `ENABLE_WITHDRAWALS=false` until the missing operational controls have been independently reviewed.

The owner portal is available at `/owner.html`. It is intentionally not linked from the public site and issues short-lived owner sessions after passcode verification.

## Security controls

See [SECURITY.md](SECURITY.md) for the current controls, deployment assumptions, and remaining work.

## Release gate

This system is not approved to accept, credit, hold, or transfer real customer funds. Bitcoin Testnet4 is staging-only; no production chain monitor, custody system, or automated signing service is connected. KYC intake remains disabled until a secure provider, malware scanning, encryption, retention, and privacy controls are in place.

See the repository-level `DEPLOYMENT.md` and `FEATURE_AUDIT.md` for deployment and workflow notes.
