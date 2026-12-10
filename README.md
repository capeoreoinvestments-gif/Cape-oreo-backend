# Cape Oreo Investing - Fixed Build

Same design, no Meta embeds, no artifact viewer code.

Frontend: index.html + sw.js + _headers + assets/
Backend: backend/app.py (canonical, Render)

See DEPLOY.md for full deploy steps, owner checklist, and what still needs your secrets (Render env vars, SMTP, wallet addresses).

What changed vs the old file:
- Render is the single source of truth. LocalStorage is only an offline queue.
- Supabase auth/dashboard/editor removed (duplicate system).
- Hardcoded default owner passcode removed. Owner auth is server-side via env.
- Balances are computed from ledger entries, not typed numbers.
- Deposits require tx_hash + Tronscan verification. Withdrawals require owner approval + payout_hash.
- Market data via server proxy, 60s cache. No public CORS proxy.
- Payout total/count computed from hashed payout records.
- Return language is "Target illustrative return", not guaranteed.
- Registration requires Terms / Risk / 18+ gate.
- Search and Menu buttons now work.
