# Official CBMS Pangantucan HRMIS — Step 48C Candidate Gateway

**NOT PUBLIC-LAUNCH READY. `HRMIS_PORTAL_ENABLED` remains `no`.**

## Scope
- Targets Worker `pangantucan` at the user-provided hostname `https://pangantucan.2027-cbms.workers.dev/`.
- Includes a copy of the existing test HRMIS frontend for later activation.
- Connects to a future, **separate production** Google Apps Script `/exec` URL through an HMAC-signed backend bridge.
- Includes approximate Cloudflare rate limits for all RPC and sensitive authentication routes.
- Does **not** use the staging-only shared `tester` Basic password.
- Serves only `/prelaunch.html` while portal flag is `no`.
- Does not store any Google credentials or applicant records in GitHub.

## Important
This code has NOT been tested against your production Google Apps Script, and copying it into your official repo is **not** enough to launch recruitment. The existing TEST GAS explicitly refuses non-TEST spreadsheets. The existing GAS `hash_()` uses unsalted SHA-256; production password handling must be migrated and tested. The Apps Script backend must be independently reviewed for every function's authorization checks, document access, and replay defenses. Cloudflare limits are approximate and per-location, and are not a replacement for backend login throttling.

## Official project structure
```
worker-official/
  src/index.js
  public/index.html          (functional HTML, not exposed while locked)
  public/prelaunch.html      (served while locked)
  wrangler.jsonc
  README.md
```

Cloudflare Deploy command (if deploying this candidate AFTER review):
`npx wrangler deploy --config ./worker-official/wrangler.jsonc`

Secrets to configure only **after** a separate production GAS project is prepared:
- `GAS_WEB_APP_URL` = new production Google Apps Script `/exec` URL
- `HRMIS_SHARED_SECRET` = new independently generated, sufficiently long production HMAC secret shared with GAS Script Property `CLOUDFLARE_SHARED_SECRET`

Do not reuse the TEST secret or link the production Worker to TEST `GAS_WEB_APP_URL`.
Do not paste real secret values into GitHub, README, chat, screenshots, or wrangler.jsonc.

### Status check
`GET /api/health` returns `environment:official-candidate`, `portalEnabled:false`, `backendConfigured:false` before secrets are added.

## STOP / BLOCKERS BEFORE SETTING portalEnabled=yes
1. Reviewed, isolated production GAS backend (NOT test Code.gs, which has a TEST database-name guard).
2. Independent production Google Sheets, Drive storage and Apps Script project with proper access restrictions.
3. Strong password hashing, login/recovery protections and session handling tested.
4. End-to-end applicant/admin role authorization tests including deliberate malicious RPC calls.
5. Secure document ownership/access, upload validation, email limits and audit trail.
6. Organization's IT/DPO sign-off, privacy notice, retention and backup/restore plan.
7. Cloudflare Access or equivalent for staff-only routes if applicable, plus abuse monitoring.
8. Synthetic-data final tests and rollback procedure.

Do not turn on the portal before these are complete. If the official prelaunch site is already working, do not deploy this package yet. First complete and test the secured production GAS backend. The official `pangantucan` Worker must never be pointed at the TEST database or TEST `/exec` endpoint.
