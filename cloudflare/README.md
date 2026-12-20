# Höckeler Event Planung v55 — Cloudflare-native migration (staging candidate)

This branch is isolated from main and the existing Docker deployment. It uses the v55 ZIP at repository commit 65a1c5b, not the older extracted v53 files at the root. Nothing in the existing application or database is overwritten.

## Architecture
- Python Worker using the original v55 frontend and domain handlers, generated deterministically by build.py.
- D1 stores the same JSON document shape as PostgreSQL app_state, split into bounded chunks. A short D1 lease serializes requests; fenced batch updates prevent a stale writer from replacing a newer snapshot.
- Private R2 for existing document objects under uploads/event-id/stored-name. Document writes precede metadata writes; failed commits may leave unreferenced objects, never a deliberately deleted referenced file. Deletion is deferred until metadata commit.
- Existing signed cookies, account roles, password hashes and calendar tokens are retained. New users are not automatically given a default admin password. Set the original AUTH_SECRET as a Worker secret through the dashboard to keep existing signed invitations/reset codes; rotate it if sessions should be invalidated.
- Cron handler for hourly reminders, disabled unless ENABLE_CRON=true.
- Email and SMS require explicitly approved HTTPS relays. Existing SMTP configuration cannot be used directly by this port; no outbound communications by default.
- No production domain route is present.

## Run offline checks
From the repository root:
    python cloudflare/build.py
    python -m unittest discover -s cloudflare/tests -v

Generated domain.py and public/ must not be committed. The original v55 archive is the source of truth. Builds intentionally fail when expected code anchors change. Do not deploy an unreviewed generated output.

## Local Workers test
Install Node and uv. In cloudflare/ copy wrangler.toml to local-test.toml and set database_id to a dummy UUID (for example 11111111-1111-4111-8111-111111111111). Set a throwaway AUTH_SECRET in .dev.vars; never use production secrets locally. Use a synthetic or anonymized backup.
    uv run pywrangler d1 migrations apply DB --local --config local-test.toml
    python prepare_import.py --backup /private/fixture.json --uploads /private/fixture-uploads --out /private/import
    uv run pywrangler d1 execute DB --local --config local-test.toml --file /private/import/seed.sql
    uv run pywrangler dev --local --config local-test.toml

## Data migration (production changes need separate approval)
1. Before any cutover, obtain a fresh authenticated /api/backup JSON from the existing admin UI and matching uploads directory from the existing Docker volume. Preserve the original AUTH_SECRET privately. Freeze writes for the final export.
2. Run prepare_import.py against that JSON and matching document tree. It validates active admin and document sizes, emits a private SQL seed, R2 key/checksum manifest and count report, and does not upload anything. The seed refuses to replace an existing state snapshot.
3. Create NEW staging D1 and private R2 bucket only after confirming account quotas, costs and resource names. R2 may require billing activation; do not activate without approval. Configure the new database UUID, binding names and Worker secret. Apply migrations to the new staging DB only. Import the seed SQL, upload every manifest object, validate counts and SHA-256s, then remove the temporary import table after verification using an approved change. If import is interrupted, investigate and use a fresh staging database rather than deleting existing data.
4. Disable outbound email/SMS and cron during tests with real data. Use anonymized or synthetic data first. Do not put backup SQL, secrets, data, or uploads in Git.
5. Run the go-live acceptance tests below. Only after approval use a separate production Worker and target D1/R2, and configure event.hoeckeler.ch as a Worker custom domain. Verify existing DNS and preserve it until planned cutover.
6. Keep the Docker instance and original backup intact until rollback acceptance. If cutover fails, restore the old routing only with approval. Writes after cutover need reconciliation before rolling back.

## Acceptance gates (not a production release)
- Confirm Workers runtime load, static assets, cookies, PBKDF2 600k iterations, D1 operations, concurrent updates, R2 upload/download/copy/delete and 20 MiB upload size with real bindings.
- Existing password hashing is unchanged, not weakened. The Workers Free 10 ms CPU budget may not support password hashing or large state/Excel operations; benchmark actual metered CPU in a test account and obtain approval for paid plan or a separately designed identity migration. Do not reduce hash iterations to fit the quota.
- Test role separation (admin/manager/employee), draft visibility, assignment conflicts, swap approvals, invitations, password reset, PWA install, calendar subscriptions, XLSX/CSV/PDF, event cloning/archiving and reminders.
- Validate all UI paths, security review of existing frontend HTML rendering and APIs, request size/CPU/memory stress, abuse/rate limit, CSRF, private bucket ACLs, and recovery after interrupted D1/R2 operations.
- Current snapshot architecture has an explicit 64 x 128k-character ceiling and serializes requests; monitor data size and contention. D1 free quotas and per-request query limits must be measured.
- Staging port uses HTTPS relay adapters for mail/SMS, not original SMTP. Verify relay contract and any costs before enabling; direct Cloudflare Email Sending free plan only supports verified destination addresses. No message may be sent as part of migration without authorization.
- External notifications currently follow original synchronous-send-before-commit workflow; design a durable outbox with idempotency before production to avoid duplicate/dropped sends on retries.
- The original application's backup feature includes state but not documents; matching R2 backup/export and restore validation are required. Do not rely on a JSON backup alone.
- An existing backup with no active administrator, missing referenced document, or exceeding capacity aborts the import. Do not silently omit records.

## Verification performed on this branch
- Six native-Python regression tests pass (legacy 600,000-round hash, throttling, auth and role checks, event creation, XLSX, document authorization/deferred deletion, backup roundtrip, duplicate-import protection, missing document and chunk roundtrip).
- Local Wrangler D1 schema and synthetic seed applied successfully.
- Wrangler deployment dry-run successfully packaged the Worker (about 220 KiB uncompressed) and all six static assets; no upload occurred.
- Full Workers local HTTP runtime could not start in the restricted execution environment because Wrangler reported `uv_interface_addresses returned Unknown system error 1`. D1/R2 runtime calls and free-tier CPU have NOT been verified. Do not use production data or switch DNS until staging acceptance.

## Cloudflare staging CI
Cloudflare Workers Builds is configured to use only `cloudflare-native-v55`, with both commands checking `WORKERS_CI_BRANCH`. The D1 staging UUID is injected into the local build configuration, never into the original archive or production settings. Preview builds and cron are disabled. The first default-branch build was canceled; this commit initiates the staging-only build. Do not enable a custom domain until acceptance.
