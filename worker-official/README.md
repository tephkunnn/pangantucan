# 2027 CBMS Pangantucan HRMIS — Official PRE-LAUNCH

**This is intentionally an inert, non-functional landing page.** It is not approved as a production recruitment portal.

- Worker: `cbms-hrmis`
- Intended route, if the account subdomain is set: `cbms-hrmis.2027-cbms-pangantucan.workers.dev`
- No Google Apps Script URL, secrets, real applicant data, or admin login are connected.
- `/api/health`: returns `official-prelaunch`, `applicantPortalEnabled: false`.

## Deploy with a separate private GitHub repository

1. Create private repo `cbms-hrmis-official`.
2. Upload the complete `worker-official` directory to the repo root.
3. Cloudflare Dashboard > Workers & Pages > Create application > Import a repository > choose `cbms-hrmis-official`.
4. Choose worker/application name `cbms-hrmis` (must match `wrangler.jsonc`).
5. Production branch: `main`. Set Root directory to blank (repo root).
6. No build command; deploy command: `npx wrangler deploy --config ./worker-official/wrangler.jsonc`.
7. Deploy and verify `/api/health` and the landing page. Confirm neither permits real applicant input.

Do not replace this prelaunch page with the staging code by toggling an environment flag.
A production release needs separately approved backend configuration, password hardening,
rate limiting, privacy/security checks, real-data migration, audit and rollback procedures.
