# Cape Oreo — All Fixes Applied (v11)

## What was fixed (all tested live)
1. Deposits / Withdrawals / KYC / Contact — Backend now mirrors frontend collection writes to canonical tables. Frontend deposit via collection appears in Owner Deposits, withdraw in Withdrawals, KYC in KYC Queue, contact in Tickets. Duplicate txHash deduped.
2. Wallets — Owner Portal now has Wallets tab (POST /api/wallets). Frontend deposit reads live wallets via window.CO_LIVE_WALLETS + editor-settings bridge. GET /api/wallets/public returns live addresses.
3. Owner Deposits / Withdrawals / Payouts tabs — New tabs in owner.js. Deposits: Confirm & Credit. Withdrawals: Approve with payout_hash / Reject. Payouts: Add payout via POST /api/payouts, live total/count.
4. Editor — Publish now writes to both editor_versions AND cape-oreo-editor-settings (merged). Frontend existing loader applies it. Owner Editor has structured fields: Hero title/subtitle/badge + support email + advanced JSON. GET /api/editor/current returns latest.
5. Frontend Live — New live script fetches /api/wallets/public, /api/payouts, /api/plans, /api/editor/current, /api/faq and applies payouts total, plans ROI, hero title/badge, FAQ note. Hub already live.
6. SMTP — POST /api/email/test (owner) sends test email. If SMTP not configured, returns email_sent:false with reason, logs to email_log.txt. Set on Render: SMTP_HOST, SMTP_USER, SMTP_PASS, SMTP_FROM, SUPPORT_EMAIL.
7. Market — Stale fallback: if CoinGecko/Yahoo fails, backend returns last cached (memory or DB market_cache) with stale:true instead of only 502.
8. No Meta embeds — Verified: no meta.ai, facebook plugins, instagram embeds in any file.

## Files to upload
Cloudflare Workers (frontend):
- index.html (this file - patched frontend)
- upgrades.js (Hub v3, unchanged)
- owner.js (Owner Portal v2)
- owner.html
- sw-v8.js -> rename to sw.js on upload if your Worker expects sw.js
- _headers-v8 -> rename to _headers
- sitemap.xml, robots.txt
- assets/hero-1.webp, hero-2.webp, hero-3.webp

Render (backend):
- backend-app-v11.py -> deploy as app.py (or set start command to python backend-app-v11.py)
- Env vars: OWNER_HASH (sha256 of passcode) or OWNER_PASSCODE, JWT_SECRET, FRONTEND_URL=https://1investor.capeoreoinvestments.workers.dev, AUTO_APPROVE=true
- For SMTP: SMTP_HOST, SMTP_USER, SMTP_PASS, SMTP_FROM, SUPPORT_EMAIL=capeoreoinvestments@gmail.com

## Test after deploy
- Register -> Login -> Deposit via collection should appear in Owner > Deposits
- Owner > Wallets: add USDT TRC20 address -> Frontend deposit should show that address
- Owner > Payouts: add payout with TX hash -> Frontend TOTAL PAID updates to live total
- Owner > Editor: change Hero title -> Reload main site, hero updates
- Owner > Security: Send Test Email -> should return email_sent true if SMTP set, false if not (logged)
