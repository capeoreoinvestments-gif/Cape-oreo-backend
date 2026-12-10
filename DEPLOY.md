# Cape Oreo Investing - Fixed Deploy (no Meta embeds)

## What was fixed (same design)
1. ONE backend: Render is canonical. Supabase login/dashboard/editor removed. No duplicate auth.
2. actions shim replaced: every records.* call goes to Render /api/collection/*. Offline writes queue and retry. Reads fall back to last synced cache. Sync badge in footer.
3. Service worker fixed: per-file cache add, API never cache-first, versioned cache cape-oreo-v3-2026-12-10.
4. Assets: 3 photos converted to WebP in assets/, width/height + lazy loading, hero preloaded.
5. Meta leftovers stripped: artifact font blocks, safe-area viewer overlay, artifact viewer code. No Meta scripts, no Meta embeds, no actions endpoint.
6. Editor security: hardcoded default passcode removed. Owner endpoints require OWNER_HASH / OWNER_PASSCODE env on Render. No settings-without-ownerHash bypass.
7. Ledger is truth: backend rejects direct balance writes. Balances are computed from ledger_entries. Editor edits create audit entries.
8. Deposits/withdrawals are real: deposit requires tx_hash, verified on Tronscan, credited after confirmations. Withdrawal requires owner approval with payout_hash.
9. Email is real: SMTP if configured, otherwise logged to backend/email_log.txt and reported as not sent. Verification, forgot, reset, deposit, withdrawal emails via backend.
10. Payouts: total/count computed from payout records with hashes. $200M+ mismatch fixed to $11.7M+ computed value.
11. Market: server proxy /api/market/* with 60s cache. No corsproxy.io, no client-side keys.
12. Buttons: Search is real in-page search (FAQ, plans, payouts, referral). Menu toggles mobile nav. About has fallback. Escape closes overlays.
13. Legal: return copy is now "Target illustrative return". Registration requires 3-checkbox Terms/Risk gate (18+, Terms, Risk). Methodology line under payouts.

## Deploy - Frontend (Cloudflare Workers)
1. Upload the whole cape-oreo-fixed/ folder contents to Workers (or Pages). index.html, sw.js, _headers, assets/ must be together.
2. Check: open site, hard refresh, images load, no 404 for assets/hero-*.webp.

## Deploy - Backend (Render)
1. Create a Web Service from this repo, or upload backend/app.py to your existing Render service.
   Start Command: python backend/app.py
2. In Render Dashboard > Environment, set:
   - JWT_SECRET = long random string (generate in Render)
   - OWNER_HASH = sha256 hex of your NEW owner passcode (echo -n "your-passcode" | shasum -a 256)
     OR OWNER_PASSCODE = your new passcode. Do NOT reuse the old default - it was in the old bundle.
   - CORS_ORIGINS = https://1investor.capeoreoinvestments.workers.dev
   - SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, SMTP_FROM for real email
   - AUTO_APPROVE=true (current behaviour) or REQUIRE_OWNER_APPROVAL=true for manual approval
3. Test: curl https://cape-oreo-backend-3.onrender.com/api/health
   Expect: {"ok": true, "owner_configured": true, ...}
   If Render is asleep, first request wakes it (30-60s). Frontend retries automatically.
4. In the site Editor, set Backend URL to https://cape-oreo-backend-3.onrender.com and set deposit wallets (addresses). Without wallet addresses, deposits cannot be verified.

## Owner checklist before taking deposits
- Changed owner passcode (old default was in old bundle, treat as compromised)
- Set JWT_SECRET + OWNER_HASH on Render
- Set SMTP for real email
- Set wallet addresses in Editor > Deposit Wallets
- Set payout list in Editor - each payout needs a Tronscan hash
- Lawyer review of Terms / Risk / return language for your jurisdictions
- Test full flow on a second device: register -> verify email -> login -> deposit with a small test tx -> withdraw -> owner approve with payout hash

## What still needs your configuration (cannot be done in a static file)
- Render env vars above (secrets must never live in frontend JS)
- SMTP provider (e.g. Resend, SendGrid, Gmail App Password)
- Wallet addresses (only you know your wallets)
- Payout records (only you know your real payouts)

## Files
- index.html - fixed frontend, same design, no Meta embeds
- sw.js - fixed service worker
- _headers - CSP + security headers for Workers/Pages
- assets/hero-*.webp - your 3 photos, converted
- backend/app.py - canonical backend (stdlib only)
- render.yaml - Render service definition
- backend/.env.example - env template
