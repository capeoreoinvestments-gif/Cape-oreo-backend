# Cape Oreo Investing — Render backend-only upload

Upload the contents of this folder to a dedicated Git repository and create a Render Blueprint from its `render.yaml`. In this package `app.py` is at the repository root, so no `rootDir` is set.

Set `JWT_SECRET`, `OWNER_PASSCODE`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, and `SMTP_FROM` in Render's Environment. The Blueprint defaults to owner approval and keeps deposits/withdrawals disabled.

After deployment, test `/api/health`. Make sure `CORS_ORIGINS` and `FRONTEND_URL` match your Cloudflare site exactly. Full setup and safety notes are in the complete project `DEPLOYMENT.md`.
