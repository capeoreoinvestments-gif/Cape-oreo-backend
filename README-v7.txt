Cape Oreo Backend v7 - Fix for 400 /api/settings
- Accepts ALL settings payload shapes, never 400s on shape/ownerHash
- CORS allows your frontend https://1investor.capeoreoinvestments.workers.dev
- Deploy: Upload these files to Render (replace app.py in your existing service, or create new service), then set env vars and redeploy.

Env vars (Render -> Environment):
FRONTEND_URL=https://1investor.capeoreoinvestments.workers.dev
JWT_SECRET=Generate in Render
RESEND_API_KEY=re_... (from Resend)
FROM_EMAIL=onboarding@resend.dev or noreply@your-verified-domain.com
FROM_NAME=Cape Oreo Investing
SUPPORT_EMAIL=capeoreoinvestments@gmail.com

After deploy, test:
 /api/health -> ok, version v7
 /api/settings POST -> success true (no more 400)
 /api/collection/cape-oreo-registrations -> records

Then in Editor: Save backend URL again -> Sync Status should say ok.
