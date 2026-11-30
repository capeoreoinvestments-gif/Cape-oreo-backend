CAPE OREO BACKEND v6 - REAL EMAIL + DEPOSITS / WITHDRAWALS + EDITABLE WALLETS
================================================================================
WHAT'S NEW IN v6 (vs v5)
- REAL EMAIL via Resend (v5 only printed to logs). Register -> verification email.
  Verify -> welcome email. Forgot -> reset email. Deposit/withdraw -> user + support emails.
- DEPOSITS + WITHDRAWALS: real backend tables + APIs + mirrored to collections.
- WALLETS: deposit crypto addresses are now EDITABLE FROM YOUR EDITOR.
  Change them in Editor -> Deposit Wallets, they save to /api/settings (wallets + bankDeposit)
  AND to /api/wallets. Dashboard always reads live wallets from GET /api/wallets.
  Bank deposit is still WORK IN PROGRESS (disabled by default).

FILES
- app.py (at repo ROOT - startCommand is `python app.py`, NOT server/app.py)
- requirements.txt (PyJWT only - Resend uses stdlib urllib)
- render.yaml

RENDER DEPLOY (replace old backend, same repo or new repo)
1. Push these 3 files to GitHub repo root (delete old server/ folder if present).
2. Render -> New Web Service -> pick repo. Build: pip install -r requirements.txt
   Start: python app.py. Health: /api/health
3. Environment (Render -> Environment):
   FRONTEND_URL = https://capeoreoinveting.redlightadammcinnis.workers.dev
   JWT_SECRET = (Generate - keep secret, changing it logs everyone out)
   COOKIE_SECURE = 1
   ALLOW_DEMO = 0
   RESEND_API_KEY = re_... (see below)
   FROM_EMAIL = noreply@YOUR-DOMAIN.com  (must be verified in Resend)
   FROM_NAME = Cape Oreo Investing
   SUPPORT_EMAIL = capeoreoinvestments@gmail.com
4. Wait for deploy, then open https://YOUR-BACKEND.onrender.com/api/health
   and /api/email-status and /api/wallets

RESEND SETUP (5 minutes)
1. https://resend.com -> Sign up -> API Keys -> Create API Key -> copy re_...
2. Paste it in Render as RESEND_API_KEY. Redeploy.
3. QUICK TEST: FROM_EMAIL = onboarding@resend.dev
   - Resend only delivers onboarding@resend.dev to YOUR OWN Resend account email.
   - Good to prove sending works, NOT for real investors.
4. PRODUCTION: Resend -> Domains -> Add Domain -> add your domain (e.g. capeoreoinvestments.com
   or a domain you own) -> add the DNS records Resend shows -> wait for Verified.
   Then set FROM_EMAIL = noreply@your-verified-domain.com (e.g. noreply@capeoreoinvestments.com)
   Redeploy. Now emails go to any investor.
5. Test: Register a new account with a real email you control. Check inbox + Render Logs
   for [EMAIL-SENT]. If you see [EMAIL-SKIP], RESEND_API_KEY is not set.
   If you see Resend HTTP 403 / domain not verified, your FROM_EMAIL domain is not verified.

WALLETS - HOW TO EDIT
- In the Cape Oreo app: open Site Editor (owner only) -> Deposit Wallets section.
- Each wallet: Name, Symbol, Network, Address, Enabled, Min Deposit, Note.
- Paste your REAL receiving address for each crypto. Leave Address EMPTY if you don't
  want that currency offered - dashboard will block it with "address not set".
- Default list: USDT TRC20, USDT ERC20, BTC, ETH, BNB (on), LTC, SOL, XRP (off).
- Add new: + Add wallet. Delete: trash icon. Save: Save Demo + Live Numbers (also saves wallets).
- Bank Deposit section in same Editor: Enabled OFF by default, status "work in progress",
  Bank Name / Account Name / Account Number / Note. Keep OFF until bank is ready.
  Dashboard shows Bank as "Work in progress - coming soon" and blocks it.
- Backend also accepts POST /api/wallets {ownerHash, wallets:[...], bankDeposit:{...}}

DEPOSIT FLOW (Dashboard -> Deposit)
Step 1: Choose method: Crypto (active) / Bank (Work in progress - blocked)
Step 2: Choose crypto (only enabled wallets with an address set are selectable)
Step 3: Enter amount (USD, min $10, minDeposit from wallet) -> shows YOUR deposit address to send to
        -> Copy address button -> "Send only SYMBOL on NETWORK"
Step 4: After you send, enter TX Hash / TX ID + optional note -> Submit
Step 5: Success: reference CO-DEP-XXXXXXXX, status Pending. Email sent to you + support.
Owner approves in Editor/Terminal or POST /api/deposit/status {ownerHash, reference, status: Confirmed/Paid/Rejected}
User sees it in Activity / Transactions as Pending -> Confirmed.

WITHDRAW FLOW (Dashboard -> Withdraw)
Step 1: Choose method: Crypto / Bank (WIP - blocked)
Step 2: Choose crypto to receive + amount + YOUR wallet address to receive to
Step 3: Review: amount, fee $0, net, address, network -> Confirm
Step 4: Success: reference CO-WD-XXXXXXXX, status Pending. Email to you + support.
Owner approves via POST /api/withdraw/status {ownerHash, reference, status: Paid/Completed/Rejected}

APIs
GET  /api/health, /api/email-status, /api/wallets
POST /api/auth/register|login|logout|resend-verification|forgot-password|reset-password
GET  /api/auth/me
POST /api/deposit/request {email, walletId/currency, amount, txHash, note}
GET  /api/deposits?email=...
POST /api/withdraw/request {email, walletId/currency, amount, toAddress, note}
GET  /api/withdrawals?email=...
POST /api/deposit/status, /api/withdraw/status {ownerHash, reference, status}
POST /api/wallets {ownerHash, wallets, bankDeposit}
GET/POST /api/settings, POST /api/settings/owner-hash
GET/POST /api/collection/<name> (now also cape-oreo-deposits, cape-oreo-withdrawals)

IMPORTANT
- Never share JWT_SECRET or RESEND_API_KEY publicly.
- If you change FROM_EMAIL to a new domain, verify it in Resend first or Resend returns 403.
- Deposit addresses are YOUR receiving addresses. Double-check each one before enabling.
