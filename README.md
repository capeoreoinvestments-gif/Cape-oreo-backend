# Cape Oreo Investing — Render Backend (Clean Standalone, Perfect Build v2)

## Deploy
- Build: `pip install -r requirements.txt`
- Start: `gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --timeout 120`
- Env: `OWNER_PASSCODE` (required), `RESEND_API_KEY` + `RESEND_FROM` (preferred email) or `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`, plus `FRONTEND_URL`, `SUPPORT_EMAIL`
- Check: `/api/health` → `{"ok": true}`

## Notes
- Standalone Flask backend. No frames, no third-party scripts, no trackers.
- Only external calls: CoinGecko, Binance US, Frankfurter, Yahoo Finance, Alternative.me (Fear & Greed), Resend / SMTP for email, Tronscan API for payout verification — all via server-side proxies, never from the browser directly.
- Persistence: set `DATA_FILE=/data/data.json` + Render Disk at `/data`, or back up via `GET /api/admin/backup?ownerHash=<hash>`.
- Passwords: PBKDF2-HMAC-SHA256, 200k iterations. Old SHA-256 accounts auto-migrate on login. Hashes never leak via collection API or backup.
