# Cape Oreo Investing - Backend (GitHub + Render)

This repo is the backend for the Cloudflare frontend at
**https://1investor.capeoreoinvestments.workers.dev**.
One file does everything: `app.py` (Python standard library only).

## What is in this zip

| File | Purpose |
| --- | --- |
| `app.py` | The backend. All API routes, auth, ledger, email, market proxy. |
| `render.yaml` | Render service definition: runs `python app.py`, declares the persistent disk at `/data`, and lists the env vars. |
| `requirements.txt` | Stdlib only - nothing to install. |
| `.gitignore` | Keeps the database (`*.db`) and `email_log.txt` out of GitHub. |
| `README.md` | This file. |

## Deploy

### 1. Push to GitHub
Upload all 5 files to the repo root (same folder, no subfolder).
If the repo already has a `backend/` folder version, replace it with these
root files so `render.yaml` and `app.py` match.

### 2. Connect Render
- Render Dashboard -> New -> Web Service -> pick this repo.
- Render reads `render.yaml` automatically: service name
  `cape-oreo-backend-3`, start command `python app.py`, disk at `/data`.
- If the service already exists, point it at this repo and redeploy.
- **Disk needs a paid plan** (Starter or higher). Without it Render will
  reject the disk and the database will be ephemeral - registrations will
  be lost on restart. This disk is the fix for registrations disappearing.

### 3. Set env vars (Render Dashboard -> Service -> Environment)
Secrets are `sync: false` in `render.yaml`, so they are set in the
dashboard and never touch GitHub:

| Key | Value | Notes |
| --- | --- | --- |
| `JWT_SECRET` | long random string (e.g. 64 chars) | **Required.** Login tokens break without it. |
| `OWNER_PASSCODE` | your owner passcode | Owner Portal + editor login. Pick a strong one. |
| `SMTP_HOST` | `smtp.gmail.com` | Gmail SMTP. |
| `SMTP_PORT` | `587` | 587 = STARTTLS. Use `465` for implicit TLS. |
| `SMTP_USER` | your Gmail address | Must match the From address. |
| `SMTP_PASS` | Gmail App Password | Not your normal Gmail password. Google Account -> Security -> App passwords. |
| `SMTP_FROM` | your Gmail address | Optional. Defaults to SMTP_USER. |

Public vars are already set in `render.yaml`:
`CORS_ORIGINS` + `FRONTEND_URL` = the Cloudflare site,
`SUPPORT_EMAIL` = capeoreoinvestments@gmail.com,
`AUTO_APPROVE` = true, `REQUIRE_OWNER_APPROVAL` = false.

### 4. Deploy and verify
1. Deploy in Render. Wait for "Live".
2. Open `https://<your-render-service>.onrender.com/api/health` - expect
   `{"ok": true, "status": "ok", ...}`.
3. On the Cloudflare site: register a test account, log in, check the
   dashboard. The owner portal Adjust Balance should now work, and
   Account Delete should remove the account from the backend.
4. In Render -> Logs, confirm no "database is locked" errors under load.

## How the frontend talks to this backend

- The Cloudflare site calls this backend's `/api/*` endpoints.
- CORS allows only the Cloudflare origin.
- Users authenticate with a Bearer token (7-day, HMAC-signed, survives
  key rotation). The token is not tied to a device, so one account works
  on phone + laptop at the same time.
- Deposits/withdrawals also sync through `/api/collection/*` rows, which
  the backend mirrors into the canonical tables. Balances are always
  computed from the ledger - never stored as a single number.
- The Owner Portal (`owner.js`) calls `/api/admin/*` with `ownerHash`
  (sha256 of the owner passcode).

## Endpoints the frontend needs (all present)

Register, login, verify-email, resend-verification, forgot/reset-password,
me, plans, wallets, payouts, deposit/withdraw request + approve,
collections, settings, config, FAQ, legal, contact/tickets, KYC,
referral, analytics, captcha, market proxy, editor publish/preview/
rollback/versions, admin overview/users/audit/export/**adjust**,
account/**delete**, bank, security rotate, status, uptime, health.

## Data persistence

- With the disk: database at `/data/cape_oreo.db` - survives restarts
  and redeploys. WAL mode + 30s busy timeout handle many users at once.
- Without the disk: database next to `app.py` - lost on restart.
  Never run production without the disk.
- Back up: Render Dashboard -> Disks -> download a snapshot, or use the
  Owner Portal export (`/api/admin/export`).

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `service not available right now` | Render is waking (free) or the service is down. Check Render Logs. |
| `405 Method Not Allowed` | Old backend still running. Redeploy this `app.py`; it accepts GET/POST/PUT/DELETE/OPTIONS. |
| `JWT_SECRET env is required` | Set `JWT_SECRET` in Render Environment and redeploy. |
| `Owner not configured` | Set `OWNER_PASSCODE` in Render Environment and redeploy. |
| Verification email never arrives | Check SMTP vars; Gmail needs an App Password. The backend logs unsent mail to `email_log.txt` and returns `email_sent: false` with a reason instead of failing registration. |
| Registrations vanish after restart | No persistent disk. Add the disk (paid plan) and redeploy. |
| `database is locked` | Should not happen (WAL + busy timeout). If it does, check Render Logs for the exact endpoint. |
