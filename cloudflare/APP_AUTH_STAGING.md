# Independent application authentication – staging candidate

Branch: `cloudflare-native-v55-app-auth`. Worker: `hoeckeler-event-planung-auth-staging`.
D1: `hoeckeler-event-auth-staging`. R2: `hoeckeler-event-auth-staging`.
Newly provisioned staging D1 UUID: `9789966c-dc0e-4309-a848-20763f7b91d5`. Never bind the existing staging or production database or bucket. Do not configure the
production domain, change its Access policies, or enable paid services.

## Security design and limitations

- Browser WebCrypto PBKDF2-HMAC-SHA256 derives a 256-bit password-equivalent using a random 128-bit salt and 600,000 rounds. The Worker stores only a domain-separated HMAC of that derived value, using the installation's private AUTH_SECRET. The browser proof is a reusable password-equivalent, **not** a PAKE or WebAuthn assertion. HTTPS is required; never log request bodies/proofs, and do not allow untrusted frontend scripts. Password length is enforced in the official browser UI, not verifiable server-side for a derived value.
- This shifts expensive password work to the browser, avoiding lowering the KDF round count to fit Workers Free. Benchmark real browser latency, Worker metered CPU, D1 and R2 before go-live. Legacy passwords use their original KDF; no legacy hashes are changed until successful verification. On free-tier CPU failure, use an administrator-mediated reset or invitation; never reduce KDF strength.
- Opaque 256-bit sessions, stored as server-keyed digests, 12h expiry, at most five per account, secure HttpOnly SameSite=Strict host-only cookies, origin enforcement for mutations, persistent login/reset throttles, logout revocation, password changes and role/account changes revoke sessions. Admin-generated temporary passwords require change before accessing the app. Existing role and domain handlers remain.
- One-time invitation links can be copied by an administrator and shared privately. Email/SMS delivery requires an explicitly configured and approved relay; no service or fees enabled. Passkeys and standalone email verification are not implemented in this revision.
- The secret is part of credential verification; back up securely and retain it when restoring the new app's password hashes. Restoring a backup invalidates sessions. A different secret needs passwords reset. No sessions exported. Never put real data, secrets, passwords, or seeds into Git.
- Code tests are not a substitute for an independent security review, live CPU measurements and full functionality acceptance.

## Deploy only after provisioning new resources

1. Create a new D1 and private R2, verify free quotas, keep existing data untouched. Apply `0001_state.sql` to the new database. Replace only the new staging D1 marker in wrangler.toml at build time.
2. Set a fresh, high-entropy AUTH_SECRET as a Worker secret. Run `init_auth_staging.py --out /private/auth-seed.sql` in a private environment using that same secret and an independently chosen synthetic temporary password; apply the seed to the empty D1 only. No default publicly known password.
3. Connect the new Worker to the isolated branch. Build command:
   `test "$WORKERS_CI_BRANCH" = cloudflare-native-v55-app-auth && python cloudflare/build.py && sed -i s/REPLACE_WITH_AUTH_STAGING_D1_ID/NEW_UUID/g cloudflare/wrangler.toml`
   Deploy command: `test "$WORKERS_CI_BRANCH" = cloudflare-native-v55-app-auth && cd cloudflare && uv run pywrangler deploy`.
4. Test using new staging URL, no Cloudflare Access signup required, synthetic data only. Verify correct and incorrect credentials, password change, user creation from UI, invitations, role separation, logout and deactivation, R2 upload/download; review CPU metrics. Do not switch production.
5. After acceptance, separately plan data export/import with a complete existing backup and matching R2 objects. Preserve existing account IDs, roles, legacy hashes, and data. No production changes without approval. Scheduled reminders stay disabled in this isolated test until an approved relay and schedule are configured.
