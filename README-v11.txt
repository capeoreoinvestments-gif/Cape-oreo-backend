Cape Oreo Investing - Render v11 (All Fixes)
Deploy: Upload this zip to Render as a Web Service, or connect the repo with render.yaml.
Start: python backend/app.py (backend/app.py = backend-app-v11.py)
Env vars to set in Render Dashboard > Environment:
  OWNER_HASH (sha256 of passcode) OR OWNER_PASSCODE, JWT_SECRET, FRONTEND_URL, CORS_ORIGINS
  For email: SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, SMTP_FROM, SUPPORT_EMAIL
Fixes in v11: collection->canonical mirroring (deposits/withdrawals/KYC/contact), wallets bridge, POST /api/payouts, GET /api/deposits/all, GET /api/editor/current, POST /api/email/test, market stale fallback, editor publish -> editor-settings bridge, wallets -> editor-settings bridge.
No Meta embeds. Stdlib only.
