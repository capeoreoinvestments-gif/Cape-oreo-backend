# Cape Oreo Investing — Render (backend)

Upload app.py (and requirements.txt) to the Render web service, then redeploy.

## Run
- Start command: python app.py
- Listens on $PORT (default 10000). Stdlib only — no pip installs needed.
- requirements.txt is included for Render's Python environment; the app has
  no third-party dependencies.

## Environment variables (Render → Environment)
Required:
- OWNER_PASSCODE  (or OWNER_HASH) — must match the passcode you type into the
  editor. Without it, owner endpoints return "Owner not configured".
- JWT_SECRET — required for login tokens. Set a long random string.
- FRONTEND_URL — https://1investor.capeoreoinvestments.workers.dev

Email (forgot password / verification / contact):
- SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, SMTP_FROM
- SUPPORT_EMAIL — default capeoreoinvestments@gmail.com

Optional:
- CORS_ORIGINS, DB_PATH, AUTO_APPROVE, REQUIRE_OWNER_APPROVAL

## After deploying
1. Open https://cape-oreo-backend-3.onrender.com/api/health — it should
   return ok. Render free instances sleep; the first request can take ~30s
   while it wakes.
2. New in this version: POST /api/account/delete (owner or own account) and
   POST /api/profile/update (logged-in user: name / password).
