# Cape Oreo Investing - Deploy v8 (20 Upgrades)

## What is new in v8
All 20 upgrades are live in backend + frontend Hub (upgrades.js):
1 Backend as source of truth - GET /api/config, DB is truth, collections in SQLite
2 Email verification + reset - POST /api/auth/resend-verification, /api/verify-email, /api/forgot-password, /api/reset-password
3 Deposits - GET /api/deposits, GET /api/wallets/public, POST /api/deposit/confirm (owner), Tronscan verify, credit only after confirmations
4 Withdrawals - GET /api/withdrawals, GET /api/withdrawals/all (owner), POST /api/withdraw/approve with payout_hash validation + audit
5 KYC - POST /api/kyc/submit, GET /api/kyc/status, GET /api/kyc/list (owner), POST /api/kyc/review
6 Referral - GET /api/referral/my, GET /api/referral/terms, POST /api/referral/validate, 1% deposit reward to referrer
7 Plans + Payouts - GET /api/plans, POST /api/plans (owner), GET /api/payouts computed from hashed records
8 Market - GET /api/market/* proxy 60s cache, GET /api/market/status with timestamp + stale fallback
9 Admin - GET /api/admin/overview, /api/admin/users (search/filter), /api/admin/audit, /api/admin/export (CSV)
10 Contact + Support - POST /api/contact, GET /api/tickets, GET /api/tickets/my, POST /api/tickets/:id/reply, /status
11 Editor - POST /api/editor/publish, GET /api/editor/versions, POST /api/editor/rollback, GET /api/editor/preview
12 Legal - GET /api/legal, GET /api/legal/:type, POST /api/legal (owner, version + effective date)
13 Security - GET /api/captcha (math, no Google), POST /api/security/rotate, rate limits, failed-login audit
14 Accessibility - Skip link, focus-visible, reduced-motion, aria labels, lazy images, alt text
15 Performance - Preconnect, _headers cache, SW v7, lazy images, sitemap/robots
16 SEO - robots, sitemap.xml, JSON-LD, canonical, meta description, preconnect
17 Referral terms + anti-abuse - Self-referral blocked, duplicate check, terms endpoint
18 Support - FAQ search GET /api/faq, Status GET /api/status, SLA, tickets
19 Hardening - Security headers on every JSON response, input validation, payout_hash validation, audit log
20 Analytics + Uptime - POST /api/analytics/event (anonymous, no cookie, no PII), GET /api/analytics/summary (owner), GET /api/uptime

## Deploy - Backend (Render)
1. Upload backend/app.py from this zip to Render (replace backend/app.py).
2. Keep env vars: OWNER_HASH or OWNER_PASSCODE, JWT_SECRET, CORS_ORIGINS, FRONTEND_URL, SMTP_*, SUPPORT_EMAIL.
3. Wait for deploy, then GET /api/health -> ok true, owner_configured true.
4. Test: GET /api/config, GET /api/plans, GET /api/legal, GET /api/faq, GET /api/status.

## Deploy - Frontend (Cloudflare Workers)
1. Upload whole Cloudflare v7 zip contents: index.html, upgrades.js, sw.js, _headers, sitemap.xml, robots.txt, assets/.
2. Hard refresh or private window. You should see a gold "Hub" button bottom-right.
3. Open Hub -> Status, FAQ, Legal, Plans should load without login. Admin/Editor/Analytics need owner passcode.

## No Meta embeds
No Meta AI artifact code, no Supabase, no localhost, no container://, no /mnt/data. Upgrades.js is vanilla JS, loaded from same origin.
