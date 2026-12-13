# Cape Oreo Investing API

Python standard-library backend. Render service root is `backend/` (configured by the root `render.yaml`).

## Local run

```bash
JWT_SECRET='use-a-long-random-secret' \
OWNER_PASSCODE='use-a-strong-owner-passcode' \
CORS_ORIGINS='http://127.0.0.1:8080' \
FRONTEND_URL='http://127.0.0.1:8080' \
python app.py
```

The API listens on `PORT` (default `10000`). SQLite defaults to `/data/cape_oreo.db` when `/data` exists; otherwise it uses a local file beside `app.py`. Set `DB_PATH` explicitly if needed.

## Production environment

Set `JWT_SECRET`, `OWNER_PASSCODE`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, and `SMTP_FROM` as Render secrets. The root Blueprint defines the service and non-secret defaults. Keep `AUTO_APPROVE=false`, `REQUIRE_OWNER_APPROVAL=true`, `ENABLE_DEPOSITS=false`, and `ENABLE_WITHDRAWALS=false` until reviewed operational integrations are installed.

See the repository-level `DEPLOYMENT.md` and `FEATURE_AUDIT.md` for the full deployment and workflow notes.
