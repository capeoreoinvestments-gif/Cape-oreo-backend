# Cape Oreo Investing — Render (backend)

STOP: EXTRACT THIS ZIP FIRST. Do NOT upload the .zip file itself.

## Upload
Extract the zip, then upload the whole `backend` folder to your GitHub repo
so it REPLACES the existing backend/ folder. Render's service is configured
with:
- Build Command: pip install -r backend/requirements.txt
- Start Command: python backend/app.py

That is why app.py lives inside backend/ in this zip — if app.py lands at the
repo root instead, Render keeps deploying the OLD backend/app.py.

Files:
- backend/app.py — the backend (stdlib only, no pip installs needed).
- backend/requirements.txt — included for Render's Python environment.

## Environment variables (Render → Environment)
Required:
- OWNER_PASSCODE (or OWNER_HASH) — must match the passcode you type into the
  editor. Without it, owner endpoints return "Owner not configured".
- JWT_SECRET — required for login tokens. Set a long random string.
- FRONTEND_URL — https://1investor.capeoreoinvestments.workers.dev

Email: SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, SMTP_FROM,
SUPPORT_EMAIL (default capeoreoinvestments@gmail.com)
Optional: CORS_ORIGINS, DB_PATH, AUTO_APPROVE, REQUIRE_OWNER_APPROVAL

## After deploying
1. Open https://cape-oreo-backend-3.onrender.com/api/health — it should
   return ok. First request can take ~30s while Render wakes.
2. New in this version: POST /api/account/delete and POST /api/profile/update.
