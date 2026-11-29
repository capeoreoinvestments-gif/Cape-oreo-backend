CAPE OREO BACKEND v2 - RUN FROM SCRATCH, 100% FREE
==================================================
WHAT THIS IS: API-only backend for your Workers frontend.
Frontend: https://capeoreoinveting.redlightadammcinnis.workers.dev
Backend will be: https://cape-oreo-backend.onrender.com (your name may differ)

FILES IN THIS ZIP:
  server/app.py      - the backend (CORS fixed, referral CAPE-XXXXXX, no demo account)
  requirements.txt   - PyJWT
  render.yaml        - tells Render how to run it
  data/              - empty, SQLite file is created automatically

FREE ACCOUNTS YOU NEED (all free, no card for Render free):
  1. GitHub.com - to store the code
  2. Render.com - to run the backend
  3. Resend.com - later, for real emails (free 100/day) - optional for now

STEP 1 - PUT CODE ON GITHUB (on phone, in browser):
  - github.com > New repository > name: cape-oreo-backend > Public > Create
  - Upload files: Add file > Upload files > select all files from this ZIP
  - Commit

STEP 2 - RUN ON RENDER (free):
  - render.com > Sign up with GitHub > New + > Web Service
  - Pick your cape-oreo-backend repo > Create
  - Render reads render.yaml automatically.
  - Check Env vars: JWT_SECRET (auto-generated), FRONTEND_URL (your Workers link), COOKIE_SECURE=1, ALLOW_DEMO=0
  - Deploy. Wait 2-3 min. Copy your URL: https://cape-oreo-backend.onrender.com

STEP 3 - TEST BACKEND:
  - Open https://cape-oreo-backend.onrender.com/api/health in browser
  - You should see {"success": true, "status": "ok"}

STEP 4 - CONNECT FRONTEND TO BACKEND:
  - Open your Cape Oreo site > footer 'access' > Editor > API Base URL
  - Paste your Render URL (no trailing slash) > Save
  - Redeploy frontend to Workers (upload new index.html)
  - Test Register again - it should now create a real account, not local mode

STEP 5 - REAL EMAIL (later, still free):
  - Resend.com > free account > get API key > add RESEND_API_KEY to Render env
  - Then verification emails actually send. Until then, backend returns devLink and prints link in Render Logs.

RUN LOCALLY (if you get a laptop):
  pip install -r requirements.txt
  FRONTEND_URL=http://localhost:3000 JWT_SECRET=change-me PORT=3000 python server/app.py

IMPORTANT FREE LIMITS:
  - Render Free sleeps after 15 min idle, first load takes ~30 sec to wake. That is normal.
  - Render Free SQLite file resets when you redeploy. Accounts stay until redeploy. For permanent DB, later move to Render Free Postgres or Turso (both free).
  - Never share JWT_SECRET. Never set ALLOW_DEMO=1 in production.
