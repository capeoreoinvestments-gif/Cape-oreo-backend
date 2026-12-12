# Cape Oreo Investing — Render backend

## Deploy this folder to Render (not Cloudflare)

- Runtime: Python
- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --timeout 120`
- Required secret: `OWNER_PASSCODE` (set a new, strong passphrase in Render; there is no usable default)
- Frontend: `https://1investor.capeoreoinvestments.workers.dev`
- CORS: set `CORS_ORIGINS` to the exact frontend origin. Add any custom domain origin as a comma-separated value.
- Email: configure `RESEND_API_KEY` and `RESEND_FROM`, or SMTP variables.
- Persistence: for a Render persistent disk, attach it at `/data` and then set `DATA_FILE=/data/data.json` in the service environment. Without a persistent disk, local JSON storage can be lost on redeploy/restart.

Health check: `https://<your-render-service>.onrender.com/api/health`

## Files

- `app.py` — Flask API
- `requirements.txt` — Python dependencies
- `render.yaml` — Render Blueprint configuration

## Frontend compatibility updates

This backend matches the supplied Cloudflare frontend API contract, including the owner/admin endpoints, editor snapshots and version history, payout aliases, profile password updates, KYC, deposits, withdrawals, tickets, and market proxy routes. Owner-only writes now require the owner hash. Profile, deposit, withdrawal, KYC and ticket operations require a signed-in bearer token and are tied to that account. Owner ticket replies require owner authorization.

## Important operational limits

This is an application backend starter, not a regulated brokerage, custodian, payment processor, or audited financial ledger. Deposit crediting and withdrawal approval are administrative state changes; this code does not independently verify blockchain transfers or execute payouts. Do not accept customer funds or represent balances/returns as guaranteed until a qualified security review, a persistent transactional database, independently verified transaction processing, and applicable financial/legal compliance work are completed.

The `/api/collection/<name>` compatibility API is retained for the current frontend's records adapter. It should be replaced with narrowly scoped, authenticated collection operations before production use with real customer data.
