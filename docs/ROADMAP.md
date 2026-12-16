# Guardian roadmap to 1.0

Status: agreed plan, consolidated 2026-11-13 after a full design review and revised since (see the change log at the bottom). 0.1 is done; 0.2 is next. Change this document when a decision changes, and say so in the change log. `Agents.md` has working notes for agents.

## 1. What Guardian 1.0 is

- **An OIDC provider and account service** for apps that mostly run in the same Kubernetes cluster.
- **The single source of truth for accounts and group membership.** Apps map groups to their own permissions.
- **Installed with one Helm chart.** It works with plain Helm and with Argo CD.
- **A compatibility promise from 1.0 on:** the OIDC endpoints, the token claims and `/api/v1` only change in backwards-compatible ways within a major version.

**Scope boundary.** Guardian handles identity, sign-in, MFA, sessions and group membership. Apps decide what a group means, and they own any rules about individual records (for example "may open invoice 42"). Groups are deliberately coarse.

## 2. Core design

### Tokens and staleness
- **Access tokens are short-lived signed JWTs.**
  - They are lean: `sub`, `aud` (client_id), `scope`, `sid`, `amr` and `groups`. They carry no profile data.
  - The header type is `at+jwt`, so an ID token can never be accepted as an access token or the reverse.
  - They are not stored in the database.
- **Profile data** lives in the ID token, which is re-issued at every refresh, and in `/userinfo`.
- **The `groups` scope** puts the `groups` claim in the ID token, `/userinfo` and the access token.
  - It lists only the groups linked to the app.
  - Its values are immutable group keys, never display names.
- **Apps identify users by `sub`,** never by username or email, because both can change.
- **Lifetime** is the app's `access_token_ttl_seconds`, minimum **15 seconds**. That lifetime is the app's staleness window.
  - The docs recommend 60 seconds or more. Very short tokens are fragile when clocks differ by a few seconds, and an app's own leeway setting adds to the real window.
- **Refresh is where revocation happens.** Every refresh re-checks the session, account status, the app's enabled flag, the access rule and group membership, and issues fresh claims.
  - Logout, disabling an account and removing someone from a group therefore reach an app within one window.
  - A refresh token is issued whenever the app is allowed the `refresh_token` grant.
  - All refresh tokens are bound to the Guardian session. There are no refresh tokens that outlive it in 1.0.
- **Refresh tokens are stable for apps with a client secret.**
  - A confidential app gets one refresh token per sign-in. It is not replaced on each refresh, so parallel refreshes and retries all succeed and no grace window is needed.
  - It ends with the session: logout, "sign out everywhere", disabling, or the idle and absolute timeouts.
  - A refresh writes nothing to the database, apart from the occasional session activity stamp.
  - The trade-off is that automatic theft detection is gone. A stolen refresh token is useless without the client secret.
- **Apps without a client secret rotate their refresh tokens (built for 1.0, 2026-11-21, for the Mastro music
  app):** each refresh replaces the token with the next of its sign-in. The one before gives back the same
  next token for `REFRESH_REUSE_GRACE` (30 s, configurable 0 to 5 minutes, installation-wide; owner) so lost
  answers and parallel refreshes work; any older token, however late, ends the sign-in (`token.reuse_detected`,
  `refresh_token_reused`). Since O4 (2026-12-03) a sign-in is one row: tokens are `rt1.<id>.<seq>.<MAC>` under
  the sign-in's key (sealed with the keyring), so a refresh updates the row in place and stores no token,
  while every genuine old token can still be recognised and a made-up one is merely refused. New apps
  without a secret default to rotating; `none` stays selectable.
- **Session lifetime:** an idle timeout of 7 days, extended by activity including refreshes, and an absolute maximum of 30 days. Both are configurable.
- **Membership removal and disabling send a back-channel logout** to the apps that user is signed in to.
- **Apps that neither refresh nor implement back-channel logout** are as stale as their own session. `INTEGRATION.md` says so.
  - Planned off-the-shelf apps are Grafana and SonarQube; their real behaviour is checked when they are integrated.
  - Argo CD stays outside Guardian on purpose, so a Guardian outage cannot lock the owner out of the cluster.
- **Back-channel logout** makes logout and disabling immediate for apps that implement it.
- **No per-request calls to Guardian.** `/introspect` and the `access_token` table are removed.
  (2026-12-05: introspection is back as RFC 7662 for apps with a secret, M9, answered from live data with no
  token table; still not meant for every request.)
  - RFC 7009 revocation covers refresh tokens.
  - The internal listener `:3002` serves only `/metrics`, `/healthz` and `/readyz`.
- **Outage behaviour for apps** (documented in `INTEGRATION.md`):
  - Apps keep validating JWTs locally while Guardian is down.
  - On `invalid_grant`, the app logs the user out.
  - On a network error or 5xx, the app keeps the session and retries for about one more token lifetime.

### Groups, apps and access
- **Groups are flat.** Membership can expire. Grants carry no attributes.
- **Each group has an immutable key and an editable display name.** The key is set at creation and is what tokens carry.
- **System group `guardian-admins`** holds all admin rights in Guardian.
  - It always has at least one active member. Guardian refuses to remove, disable or delete the last one.
  - There is no break-glass command. Recovery for a locked-out sole admin is a documented SQL statement, run by someone with database access.
  - The admin area warns when there is only one admin. MFA setup makes the user confirm a recovery code before it finishes.
- **Apps only see the groups linked to them** (`app_group`).
- **Tables:** `user_group` ("group" is a reserved word in SQL), `group_member` and `app_group`.
- **Per-app access rule:**
  - **"Members of linked groups only"** is the default. Guardian refuses everyone else at sign-in with a clear message, and no code is issued.
  - **"Anyone with an account"** is the alternative.
- **Per-app "require MFA" setting.** Guardian enforces it during sign-in, either with the second-factor prompt or by walking the user through setting one up.
- **Group owners (delegation):**
  - Owners add members by typing an exact username or email. There are no suggestions, and the only answers are "No user found" or "User added".
  - Owners see which apps their groups are linked to, and users see the groups they are in.
  - A group can name an owner group, whose members manage the owned group's membership.
  - Only global admins change system groups or ownership.
  - Apps, and linking groups to apps, are global-admin only in 1.0.
  - Every delegated action is audited, recording which ownership was used.
- **Single-app groups:** a group can be bound to one named app, permanently. It can never be linked to another app; when its app is deleted it stays, bound to nothing, until the clean-up after audit retention removes it. New groups ask whether they are for one app only, with no preselected answer.
- **Machine access for apps:**
  - The `client_credentials` grant.
  - A read-only API (`/api/v1/apps/self/...`), limited to the calling app, for its linked groups, their members, and user lookup by id.
  - All changes are made in Guardian.

### Accounts and sign-in
- **Sign-up** is open and auto-approved. It needs a username and password; email is optional.
  - The new user is signed in and continues to the app they came from. When they gave an email, sign-up completes only once it is confirmed.
  - Every new or changed password is typed twice.
  - Sign-up reports a taken username or email plainly.
  - Its defences are a honeypot field and per-IP limits.
  - **Notices on the sign-up page:**
    - Without an email, a forgotten password can only be reset by an admin.
    - Guardian is a hobby project under active development.
    - Use a unique password and do not reuse one from another site.
- **Security notices by email,** when the account has one, for password changes and for MFA being added or removed.
- **Email is never stored unverified.**
  - An entered address waits as a pending `account_token` until its link is clicked, so `account.email` is always verified or empty.
  - Addresses set by an admin count as verified.
  - `REQUIRE_EMAIL` (default off) makes an email mandatory at sign-up.
- **Sign-in** uses a username or the account's email. Login and password reset never reveal whether an account exists.
- **Email handling:** addresses are compared case-insensitively and otherwise exactly. Changing the address notifies the old one, and the new address only takes effect once verified.
- **Password resets** only go to the account's email. They change only the password; MFA still applies afterwards.
- **MFA:**
  - TOTP plus 10 single-use recovery codes.
  - WebAuthn security keys and passkeys (WebAuthn Level 3), including passwordless sign-in. Passkey-only accounts are allowed, with a warning before the user removes their last recovery option.
  - **Mandatory** for `guardian-admins` members and group owners.
  - **Recovery ladder:** another factor, then a recovery code, then an audited admin reset that requires a reason and notifies the user by email.
- **Re-authentication before protected changes:**
  - Protected changes: username, email, password, MFA, recovery codes, account deletion, sessions and connected apps.
  - The API answers `403 reauth_required` unless the session was re-authenticated within the last 5 minutes.
  - The management UI shows one shared dialog and retries the save automatically.
- **Abuse protection:**
  - Login failures are counted per username *and* IP together: 5 in 15 minutes blocks that IP for that account.
  - A separate per-IP limit applies across all accounts.
  - Accounts are never locked automatically.

### Keys and secrets
- **Signing keys:** RS256 with RSA-2048, and ES256 with P-256; each app chooses (default RS256).
  - Keys move through four stages: `pending` → `active` → `retiring` → `retired`.
    - **pending:** published but not signing, for 1 hour.
    - **active:** exactly one per algorithm signs.
    - **retiring:** published until the longest token lifetime plus clock skew has passed.
  - Replicas reload keys every 60 seconds. JWKS is served with `max-age=900`.
  - Rotation is automatic every 90 days. `guardian keys rotate` rotates by hand; `--now --revoke-current` is the emergency path.
  - **Limit of the emergency path:** apps cache Guardian's public keys, so tokens signed with a revoked key are still accepted until each app's cache expires. The runbook includes restarting or refreshing the apps.
  - **ES256 built 2026-11-21 (owner chose per app):** one active key per algorithm, each with its own rotation; both are always published. An app's ID, access and logout tokens use its `signing_alg` (RS256 by default, as OIDC apps expect when they say nothing). Discovery lists both. `guardian keys rotate` takes `--alg`; without it both rotate.
- **Encryption keyring:**
  - It replaces `KEY_ENCRYPTION_KEY`. It is read from `KEY_ENCRYPTION_KEYS_FILE` (`k2:<b64>,k1:<b64>`) and reloaded every 60 seconds.
  - **Format:** values are tagged `v1:<key id>:...`, encrypted with AES-256-GCM, with the table, column and row as associated data.
  - **Adding a key:** a new key is added decrypt-only, then promoted. Re-encryption runs in the background, with a metric counting the values left per key.
  - **Safety:** Guardian refuses to start when a needed key is missing.
- **Secrets:**
  - The chart generates none. The database password, keyring, backup public key and admin password all come from operator-provided Secrets. The owner fills them from Bitwarden.
  - `values.schema.json` fails the install when one is missing.
  - There is no KMS integration.

### Operations
- **Versioning:**
  - **0.x:** the schema may change (`00001_init.sql` is edited), and upgrades go through backup and restore, or a reinstall.
  - **From 1.0, patch and minor releases** follow expand/contract and are always safe as a rolling upgrade. This is enforced in CI by running the previous minor's end-to-end tests against the new schema.
  - **From 1.0, major releases** require a backup first, then the upgrade with downtime, starting from the last minor of the previous major. CI checks that a backup from that minor restores into the new major.
  - Migrations only go forward. Recovery means restoring a backup.
- **Migrations** use goose with embedded SQL.
  - Since 2026-12-10: an init container in each backend pod runs `guardian migrate` as the migration role
    (under an advisory lock), which then grants Guardian's role its row rights; the backend waits for the
    expected schema version. The startup and Job modes are gone (see "Database roles").
- **Backup and restore** via `kubectl exec`.
  - **`guardian backup`:**
    - It writes Guardian's own versioned format to stdout, taken from one database snapshot.
    - It is always encrypted with an `age` public key; the private key stays offline in Bitwarden.
    - It contains accounts, groups, apps, consents, MFA, signing keys (still keyring-encrypted), the deletion log and, optionally, the audit log. Sessions, tokens and counters are left out.
  - **`guardian restore`:**
    - It only restores into an empty database, in one transaction.
    - It accepts backups from the same major version or the previous one.
    - `--apply-deletions <file>` applies a newer deletion log; `guardian deletions export` writes one.
  - **After restoring an older backup,** security changes made since are reverted: removed admins, changed passwords and revoked app secrets come back. The runbook has a post-restore checklist.
  - **Scheduled backups:** a CronJob writes backups, plus the matching deletion log, to its own disk claim and storage class, and keeps the last N. S3 comes in 1.x.
  - **Backup manifest:**
    - Each backup starts with an unencrypted manifest with no personal data: format and schema version, time, issuer, row counts per table, and the id of the key-encryption key it needs. The size and SHA-256 of the encrypted part close the file, because the backup is streamed and they are known only at the end. One file instead of a sidecar, so `kubectl exec ... > file` captures all of it.
    - `guardian backup verify` checks a file against its manifest without the private key; with the key it also counts the rows.
    - Metrics report the time of the last successful backup (`guardian_backup_last_success_timestamp_seconds`, read from the audit log); the counts are in the backup's audit entry.
    - A restore drill with the private key is documented, because only a real restore proves a backup works.
- **Rules for destructive commands** (key revoke, `mfa reset-totp --all`, restore):
  - They exist only as CLI commands, so Kubernetes RBAC on `pods/exec` decides who can run them.
  - They do a dry run by default. To execute they need `--execute`, `--reason`, and the issuer host typed back (or `--confirm=<host>`).
  - Each run is audited. (A metric per run is not possible: the commands run in their own process, not in the server that Prometheus scrapes. The audit log is the record.)
  - They are idempotent: either a single transaction, or resumable batches.
  - Backup itself needs `--execute` and `--reason`, and is audited.
- **Bundled Postgres** (`database.mode: bundled`, the default; `external` is the alternative):
  - A single instance with the major version pinned. Changing the major is a backup-and-restore procedure.
  - Its disk is kept on uninstall.
  - Options: image tag within the major, resources, storage size and class or an existing claim, placement, a Postgres settings map, and the security context.
  - Password rotation is manual, by runbook (`ALTER ROLE`, then update the Secret).
  - It is documented as meant for development and small setups. Production should use an external HA Postgres such as CloudNativePG.
- **Scaling:**
  - No feature may depend on the number of backend replicas or on which cluster a replica runs in. Backends in several clusters can share one Postgres.
  - The chart defaults to 2 replicas plus a PDB.
  - Target: refresh p99 under 100 ms.
- **Routing:**
  - One hostname. `/account`, `/admin` and `/_app` (the management UI's script and style files) go to the frontend; everything else goes to the backend.
  - The chart offers an optional standard `Ingress` (with `className`) and an optional Gateway API `HTTPRoute` (with `parentRefs`). It never creates a Gateway, and contains nothing Traefik-specific.
  - The NetworkPolicy ingress source is a value. HTTPS is required unless a dev flag is set. `TRUSTED_PROXY_HOPS` is a value, default 1.

### Data protection (GDPR)
- **Account deletion:**
  - Self-service in the account area, as a protected change.
  - The account is disabled at once and hard-deleted after a 30-day grace period (configurable), during which an admin can restore it.
  - Admins can also delete, with an "erase now" option.
  - Hard-deleted ids go into the deletion log, which holds ids only, no personal data.
- **Audit log** retention is **6 months** by default. When an account is erased, the IP address and personal details are removed from its audit entries.
- **"Download my data"** gives the user a JSON export.
- **Less data collected:** `phone_number`, `birthdate` and the `phone` scope are removed.
- **Logs** contain account ids at most, never emails, IP addresses, names or tokens.
- **Backups** keep data until their own retention ends. Erasure is re-applied on restore.
- `docs/DATA-PROTECTION.md` documents all of the above.

## 3. Tech stack

- **Backend:**
  - Go (current stable) with chi.
  - `database/sql` with `jackc/pgx/v5/stdlib`.
  - goose for migrations; `log/slog` (JSON) for logging; Prometheus client for metrics.
  - `golang-jwt` for tokens, `go-webauthn/webauthn` for WebAuthn, `rsc.io/qr` for the setup QR code (TOTP itself is Guardian's own code), `filippo.io/age` for backup encryption, and `net/smtp` behind a `Mailer` interface.
  - Everything is embedded (migrations, templates, static files).
  - The image is distroless, non-root, with a read-only root filesystem.
- **Sign-in pages** (login, sign-up, consent, logout, reset, MFA) and the 0.1 Home: server-rendered Go `html/template` in the approved Guardian design (dark only), with embedded styles and scripts and a strict Content-Security-Policy. They work without JavaScript, except for the security-key prompt.
- **Management UI** (the account area `/account` and the admin area `/admin`; called the "console" before 2026-11-15). Admins do all everyday work here; the CLI is only for cluster operations:
  - Svelte 5 + SvelteKit (`adapter-static`) + TypeScript.
  - Plain CSS with tokens shared with the sign-in pages.
  - Types generated from `docs/openapi.yaml`.
  - Served by `nginx-unprivileged` as its own deployment, on the same origin, using Guardian's session cookie.
- **Chart:** Helm, usable with plain Helm and Argo CD.

## 4. Repository layout (target)

```
guardian/
├── Agents.md                      # hand-off notes; read first
├── README.md, Makefile, docker-compose.yml (postgres, mailpit, backend, frontend dev)
├── .github/workflows/             # backend.yml, frontend.yml, chart.yml, release.yml
├── backend/
│   ├── cmd/guardian/main.go       # serve | migrate | backup | restore | deletions | keys | mfa
│   ├── migrations/                # 00001_init.sql (editable until 1.0)
│   ├── internal/
│   │   ├── config/  store/  auth/  oidc/  api/  internalapi/  web/  mail/  httpx/  backup/  testutil/
│   ├── e2e/
│   └── Dockerfile
├── frontend/                      # SvelteKit management UI, Dockerfile, nginx.conf
├── charts/guardian/               # see Agents.md for the template list
└── docs/
    ├── ROADMAP.md, ARCHITECTURE.md, INTEGRATION.md, TESTING.md, USERS.md, PAGES.md, LOCAL-GRAFANA.md, LOCAL-SAMPLEAPP.md
    └── INSTALL.md (incl. runbooks), DATA-PROTECTION.md, openapi.yaml
```

## 5. Release plan

Everything runs in a staging environment with test data until 1.0. Guardian is not opened for public sign-up before then.

### 0.1: it runs locally (done 2026-11-19)
- **M0: make it run. Done 2026-11-14.**
  - CI moved to the root `.github/`; the Dockerfile and `docker-compose.yml` were fixed.
  - The backend builds, and all 102 tests pass against PostgreSQL 16. One bug was found and fixed.
- **M1: restructure. Done 2026-11-14.** No change to features.
  - Part 1: move to `cmd/` and `internal/`, add the config package with validation, structured logging with slog, and the schema embedded in the binary.
  - Part 2: goose migrations and the pgx driver, plus a `guardian migrate` command.
  - The split of `internal/api` into `oidc`, `web`, `httpx` and `internalapi` was moved to the groups and JWT step below.
- **Groups and JWT:**
  - **Done 2026-11-14:** groups with keys (`user_group`, `group_member`, `app_group`), group owners, the per-app access rule enforced at sign-in, the last-administrator rule, and `/api/groups`.
  - **Done 2026-11-15:** lean JWT access tokens, the `groups` scope, stable refresh tokens for confidential apps with re-checks at every refresh, session idle and absolute timeouts, back-channel logout on leaving a group, `/revoke`, removal of `/introspect`, phone and birthdate.
  - Still to come in `00001_init.sql`, each with its feature: the require-MFA flag, key stages, keyring tags and the deletion log.
  - **Done 2026-11-15:** `client_credentials` and the read-only machine API at `/api/v1/apps/self`.
  - **Done 2026-11-15:** the split of `internal/api` into `httpx`, `web`, `oidc`, `internalapi` and `api`. No change to behaviour.
- **API and pages:**
  - **Done 2026-11-15:** `/api/v1` with REST routes and `docs/openapi.yaml` (kept in step with the router by a test); admin checks through `guardian-admins`; account search, disabling and admin-set passwords; app edits and secret rotation; the audit log.
  - **Done 2026-11-19:** the sign-in pages in the approved design (S1-S9 on the design board): login (username or email), sign-up with its notices and honeypot, consent, no access, sign out and signed out, already signed in, the error pages, and the forced password change after an admin-set password. Templates and static files are embedded; the Content-Security-Policy allows no inline styles or scripts.
  - **Done 2026-11-19:** single-app groups in the backend (`docs/USERS.md` A27): `bound_app_id` on `POST /groups` and `POST /groups/{group}/bind`; a bound group is linked to its app and can be linked to no other (`group_bound`); a binding never moves (`already_bound`) and needs the group to be linked nowhere else (`linked_elsewhere`); deleting the app leaves the group bound to nothing, with `bound_app_deleted_at` for the clean-up in 0.5.
- **Done when:** with docker-compose, a test app and Grafana sign in through OIDC and receive the right groups. **Done 2026-11-19:** the end-to-end tests cover the test app; the owner ran the Grafana check (`docs/LOCAL-GRAFANA.md`, Grafana behind the `grafana` profile in `docker-compose.yml`), including roles from groups, refusal without a group and sign-out.

### 0.2: it runs in the cluster
- A minimal chart: backend, bundled or external Postgres, Ingress/HTTPRoute, required Secrets, startup migrations.
  - **Built 2026-11-19, not yet installed:** `charts/guardian` with the backend Deployment, both Services, a PDB, the bundled Postgres StatefulSet, HTTPRoute and Ingress, `values.schema.json`, CI values, and `docs/INSTALL.md`. A `chart` CI workflow lints, renders and validates it. The image comes from the owner's own registry until the release workflow (0.5).
- `guardian backup` and `guardian restore`, with the manifest and the rules for destructive commands.
  - **Built 2026-11-19, tested locally:** `internal/backup` and the `backup`, `backup verify`, `backup decrypt` and `restore` commands (`docs/INSTALL.md`, "Backup and restore"). A restore only goes into a new installation, needs the same schema revision and key-encryption key, and is rehearsed in a rolled-back transaction by the dry run. The deletion log moved to 0.3, where account deletion creates it.
- **Done when:** installed via Argo CD in the staging cluster, and a backup restores into a fresh install.

### 0.3: accounts
Built in parts, in this order: (1) email, (2) re-authentication, (3) two-factor, (4) account deletion and the deletion log, (5) signing keys and the keyring, (6) abuse protection.
- Mailer, email verification and change, password reset, `REQUIRE_EMAIL`, and security notices.
  - **Built 2026-11-19 (part 1):** `internal/mail` (SMTP with STARTTLS or TLS, a background queue with retries, the E1, E2, E3 and E5 emails), the S2 email field, S2b, S10, S11 and S12, and `PUT /api/v1/me/email`. Mailpit catches the emails locally. Email is off without `SMTP_HOST`. The chart's settings for email wait with the other chart features.
- TOTP, recovery codes, the MFA challenge, the recovery ladder, admin MFA reset.
- **Mandatory MFA for admins and group owners, and enforcement of the per-app "require MFA" setting.**
  - **Built 2026-11-20 (part 3):** TOTP written in Guardian itself (RFC 6238, about 30 lines, so no `pquerna/otp`), each code usable once; 10 recovery codes stored as hashes; S13, S15 and S16; the API for setting up, removing and renewing (`/api/v1/me/mfa/...`, protected changes) and the admin reset with a reason (`POST /accounts/{id}/mfa/reset`, E6); E4 notices; `require_mfa` on apps, enforced at `/authorize` with a step-up. Administrators and group owners set it up at sign-in, and their rights need a session that passed two-factor (`403 mfa_required`). `POST /me/reauth` also takes a code. The QR code comes from `rsc.io/qr`. The `mfa reset-totp --all` command moves to part 5, with the keyring it exists for.
- Re-authentication and the protected-change list.
  - **Built 2026-11-19 (part 2):** `POST /api/v1/me/reauth` (password; two-factor codes join with part 3) moves the session's `auth_time`; protected changes answer `403 reauth_required` when it is more than 5 minutes old. Signing in counts. Enforced today on the username, email and password; the other protected changes enforce it as they arrive. `PUT /me/password` no longer takes the current password: re-authentication replaces it.
- Account deletion with the grace period and hard delete, and "download my data". The deletion log arrives with it, in backups too, with `--apply-deletions` and `guardian deletions export`.
  - **Built 2026-11-20 (part 4):** `DELETE /api/v1/me` (protected, the username typed back) and the admin's `DELETE /accounts/{id}` wait out `DELETION_GRACE_PERIOD` (30 days); `GET /accounts/deleted`, `POST /accounts/{id}/restore` (memberships come back where their groups still exist) and `POST /accounts/{id}/erase` ("erase now", the username typed back). Maintenance erases due accounts. Erasing deletes the account and what hangs off it, strips IP addresses and personal details from its audit entries, and writes its id to `deletion_log`. `GET /api/v1/me/export` is "download my data". Backups carry the deletion log; `guardian deletions export` and `guardian restore --apply-deletions` keep erased accounts erased. Audit retention (6 months) is not enforced yet: it comes with the clean-up in 0.5.
- **Built 2026-11-20 (part 5):** AD11 Audit log: filter by event (grouped, in words) and by account (an exact username: what it did and what was done to it, also during its deletion grace period), or by app from an app's page; 50 entries a page with Next and Previous; each row opens its details with links to the account, app and group. Entries carry the names of the account, app and group they are about while those exist (`target_username`, `app_name`, `group_name`), and `GET /audit?username=`. A browser pass over every page of the management UI at desktop and phone width, and the sign-in pages at phone width: no sideways scrolling, no console errors.
- The signing-key lifecycle with automatic rotation, the encryption keyring with re-encryption, and the runbook commands.
  - **Built 2026-11-20 (part 5):** signing keys move pending (1 hour) → active → retiring (longest token lifetime + 5 minutes) → retired (private key wiped), every 90 days (`SIGNING_KEY_LIFETIME`), on a schedule every replica runs each minute under an advisory lock; replicas reload the keys every minute; JWKS `max-age=900`. The keyring (`KEY_ENCRYPTION_KEYS_FILE`, or `KEY_ENCRYPTION_KEYS` for local use) replaces `KEY_ENCRYPTION_KEY`: `v1:<key id>:...` values with the table, column and row as associated data, reread every minute, refused when it lacks a key in use, re-encrypted in the background, `guardian_keyring_values`. Commands: `guardian keys list`, `keys rotate` (and `--now --revoke-current`), `keys reencrypt`, `mfa reset-totp --all`. Backups name the keyring keys they need (id and fingerprint). The chart mounts the keyring from the Secret key `key-encryption-keys`. ES256 and a per-app algorithm stay open (stretch goal before 1.0).
- Abuse protection (login limits and the honeypot).
  - **Built 2026-11-20 (part 6):** sign-in failures count per account *and* address (`login:account:<id>:ip:<ip>`; an unknown login counts under its lowercased name, so the answer reveals nothing): 5 in 15 minutes refuse that account from that address, with a dummy hash so the timing matches. Every address has 50 failures per 15 minutes across all accounts. A success clears the account's counter. The limits are settings (`LOGIN_FAILURE_WINDOW`, `LOGIN_MAX_FAILURES_PER_ACCOUNT_IP`, `LOGIN_MAX_FAILURES_PER_IP`; in the chart `config.loginLimits`). No account is ever locked, so a stranger cannot lock out its owner. Sign-up and forgot-password carry a honeypot; a hit answers as usual, does nothing, is audited (`honeypot`) and counted in `guardian_rate_limited_total{endpoint="honeypot"}`.
- **Done when:** end-to-end tests cover reset, verification, MFA sign-in, re-authentication, deletion, and key and keyring rotation.

### 0.4: management UI (built 2026-11-20; the image and the chart wait for the cluster)
Built in parts, in this order: (1) foundation (the project, the frame, the API client, the "Confirm it's you" dialog, the font), (2) Home and the account area, including the group owner's page, (3) the admin area's overview and accounts (with the statistics API, the one-administrator warning, and a two-factor step-up: an administrator whose session has not passed two-factor confirms with a code and continues, the way apps that require two-factor already ask, instead of signing out and in again; decided 2026-11-20), (4) the admin area's groups and apps, (5) the audit log, a browser pass over every page, and the docs. The nginx image and the chart's frontend wait for the cluster.
- **Built 2026-11-20 (part 1):** `frontend/` with SvelteKit 3, Svelte 5, Vite 8, TypeScript 6 and `adapter-static` (a single-page app with the fallback `200.html` and a hash-based CSP); API types generated from `docs/openapi.yaml` (`npm run api`); the F2 frame; AC8 with the retry; the error page; AC1's "About you" and username. Figtree is bundled (30 KB, latin and latin-ext) in the backend's `/static/` and used by both UIs. Sign-in now returns to `/account` and `/admin` pages. Local development: `npm run dev` on :3000 forwards everything else to the backend.
- **Built 2026-11-20 (part 2):** H0 Home and the account area, AC1 to AC7, in design F. New API routes: `GET /me/home`, `GET|DELETE /me/sessions` and `DELETE /me/sessions/{session}`, `GET /me/apps` and `DELETE /me/apps/{app}` ("Remove access": consent, refresh tokens, the machine API's right to look the user up, and a back-channel logout), `GET /me/groups` (groups the user is in and groups they manage, with the linked apps' names), `DELETE /me/email` and `DELETE /me/email/pending`, `POST /groups/{group}/members` (add by exact username or email: "No user found" or the member). `GET /me` gains `email_settings` (sending on, address required, the pending address) and `mfa.required_reason`. Sessions, connected apps and the email address are protected changes. Home is the management UI's page at `/` (the ingress sends exactly `/` to the frontend once the chart has it); the backend's simple Home stays as the fallback until then. An account with a temporary password is sent to the new-password page first.
- **Built 2026-11-20 (part 3):** AD13 Overview (`GET /overview`: figures only; refused requests are counted per endpoint and hour in the `rate_limit` table by `httpx.CountRefused`, so the last 24 hours cover every replica), AD1 Accounts (search, status filter including "must change password", paging with a total), AD3 New account, AD2 Account (profile and email masked until shown, sign out everywhere with the new `DELETE /accounts/{account}/sessions`, temporary password, two-factor reset with a reason, disable or enable, groups with expiry, recent activity from `GET /audit?about=`), AD12 Deleted accounts (restore, erase after typing the username), and the one-administrator warning (A23) across the admin area. The two-factor step-up: `/mfa/stepup?return_to=` asks a session that has not passed two-factor for a code (or sets it up) and returns to the management UI; the UI goes there on any `403 mfa_required`. Fixed: an account an administrator creates now must choose its own password at the first sign-in (A3 said so; the API did not), and a duplicate username or email answers `username_taken` or `email_taken`.
- **Built 2026-11-20 (part 4):** AD4 Groups (built-in and bound badges), AD6 New group (the key rule checked as it is typed, "Is this group for one app only?" with neither answer preselected), AD5 Group (details and owner group, members with search and expiry, binding to its one app, delete after typing the key; built-in groups are read-only), AD7 Apps, AD9 New app (the other settings folded away), AD8 App (setup values to copy: client id, issuer, discovery URL; settings; access with linked groups and the machine API; secret rotation with a grace period; recent activity; disable, enable, delete after typing the name), and AD10, the secret shown once: Done turns on after Copy or ticking "I have stored it", and Escape does not close it. The group owner's page shares the members card with AD5, without suggestions (O3). New API: `GET /scopes` (the standard scopes an app may ask for) and `GET /audit?app=` (entries by the app or about it).
- The SvelteKit management UI (pages in `docs/PAGES.md`):
  - Home (`/`): connected and available apps, actions needed, the way to both areas; no personal details. It replaces the simple 0.1 Home;
  - `/account`: opens on the profile (email masked until shown); security, sessions, connected apps, groups, data export, deletion;
  - `/admin`: an overview of aggregated figures as the start page (no personal data on it), accounts (including signing an account out everywhere), apps, groups, audit log.
- Group owners and their scoped admin view.
- **Done when:** everything in the management UI list can be done without curl.

### 0.5: complete
Built in parts: (1) audit retention and the clean-up of single-app groups, (2) security keys and passkeys, (3) the release workflow and SonarQube, (4) the parts that need the cluster: the full chart with the frontend, scheduled backups and migration job mode.
- **Built 2026-11-20 (part 1):** audit entries older than `AUDIT_RETENTION` (default 4392h, about 6 months; chart `config.auditRetention`) are deleted every hour in batches; single-app groups whose app was deleted longer ago go too, audited as `group.deleted` by the schedule. The deletion log is never pruned. The audit log page says how long entries are kept (`audit_retention_days` in `GET /overview`).
- **Built 2026-11-20 (part 2):** security keys and passkeys with `go-webauthn/webauthn` (v0.18.2). A key is a second factor after the password (S14), a passkey signs in on its own from "Sign in with a passkey" or the browser's suggestions in the username field (the authenticator must verify the user, and the session counts as two-factor: amr `hwk`, `user`), and a key confirms it's you (AC8). Keys are added in the account area or in the required setup (S15), listed, renamed and removed; the first two-factor method of either kind brings the recovery codes, typed back before anything is saved; the recovery codes go with the last method; an account that must use two-factor keeps one. The relying party is the issuer's host name; the management UI's origin counts when it is served elsewhere (`ALLOWED_ORIGINS`). Each challenge travels sealed and is answered once (`used_challenge`); a key whose counter goes backwards is refused. No attestation is asked for. Passwordless accounts (no password at all) were added in 1.0 (U22).
- WebAuthn and passkeys, including passwordless sign-in.
- Scheduled backups, audit retention, and migration job mode (Helm hooks and Argo CD waves).
  - **Built 2026-11-20 (part 4), not yet installed in a cluster:** a backup CronJob (`backup.*`) runs `guardian backup --out-dir --keep` onto a volume, with the deletion log next to each backup. `migrations.mode: job` runs `guardian migrate` as a Helm pre-install/pre-upgrade hook and an Argo CD PreSync hook, and the pods wait for the schema (`DB_MIGRATE=wait`); it needs an external Postgres (a hook runs before a bundled one exists), so Argo CD sync waves are not needed.
- Clean-up of single-app groups whose app was deleted longer ago than the audit retention period.
- The full chart: frontend deployment, HPA, PDB, NetworkPolicy, ServiceMonitor, `ci/` values tested with chart-testing on kind.
  - **Built 2026-11-20 (part 4), not yet installed in a cluster:** the frontend image (nginx, non-root, read-only) with its Deployment, Service and PDB; the routes send exactly `/`, and `/account`, `/admin` and `/_app` with everything under them, to it. Backend autoscaling, NetworkPolicies (on by default; the UI has no egress, the bundled Postgres only takes Guardian's pods), a ServiceMonitor, and the remaining settings in the chart (email, deletion grace period, signing-key lifetime). The chart workflow installs it into kind: bundled Postgres with the UI, an upgrade with a backup run by hand, and a second release with the migration Job against an external Postgres. Until the cluster exists that CI job is the install test; `docker compose --profile ui` tries both images locally behind a gateway that routes like the chart. The release workflow publishes the frontend image too.
- Release workflow (images to GHCR, chart as OCI).
  - **Built 2026-11-20 (part 3):** `.github/workflows/release.yml`: a tag `vX.Y.Z` runs the backend, frontend and chart checks, then publishes `ghcr.io/<owner>/guardian-backend:X.Y.Z` (amd64 and arm64, cross-compiled, with provenance and an SBOM; `latest` unless the tag has a suffix) and the chart as `oci://ghcr.io/<owner>/charts/guardian` with that version, then a GitHub release with generated notes. The binary knows its version (`guardian version`, `guardian_build_info`). The frontend image joins in part 4. Also built: the "Generate" button for temporary passwords on AD2 and AD3 (16 characters without look-alikes, copied to the clipboard).
- SonarQube integrated and its staleness behaviour documented.
  - **Paused 2026-11-20 (owner):** SonarQube no longer signs in with OIDC itself (the sonar-auth-oidc plugin is not maintained for 25.x and later), so other tools may be chosen instead. The oauth2-proxy setup below stays in the repository, untried.
  - **Prepared 2026-11-20 (part 3), to be run by the owner:** self-hosted SonarQube cannot sign in with OIDC since 25.x, so oauth2-proxy signs in through Guardian and passes the user to SonarQube's HTTP header sign-in (`docker compose --profile sonarqube`, `docs/LOCAL-SONARQUBE.md`). The proxy pattern is in `INTEGRATION.md`. The measured staleness goes into `LOCAL-SONARQUBE.md` once run.
- **Done when:** every 1.0 feature is in place and a clean `helm install` works with both bundled and external Postgres.

### 0.6: test and requirement review
- Every requirement in `docs/USERS.md` is implemented and named by at least one test; a table maps each requirement to its tests, and gaps are filled.
- The tests are reviewed: slow or overlapping tests are made faster or merged, flaky ones fixed, and missing cases added (error paths, permissions, limits).
- **Done when:** the requirement table has no gaps and the suite runs green and reasonably fast.
- **Built 2026-11-21:** every done requirement names at least one test (`Covers:` in the test's doc comment); `backend/requirements_test.go` fails on a gap or an unknown id and generates the table in `TESTING.md`. New tests for the gaps: changing the username (U8), deleting an app and everything it held (A25), removing every authenticator app (P4, which also fixes that it took the recovery codes of accounts keeping a security key), and the locked-out administrator runbook, now written in `INSTALL.md` and run as printed (P7). Every `/api/v1` route is checked for its permission (structurally and over HTTP), so a new route cannot be left open by accident. The suite went from over two minutes to about 30 seconds with `-race`: the end-to-end tests hash with cheap parameters, and the abuse test uses a lower limit. Fixed: a keyring test that left the database unusable for the next test process, and a metrics test that failed when run twice. Statuses corrected in `USERS.md`: U4, U17, P3, P4 and P7 are done. Browser tests stay out of the repository (owner).
- **Metrics, 2026-11-21 (owner's choice from a list):** how sign-ins succeed (by method) and why they fail; tokens issued and refused per app, with the reason; sign-ins to each app and refusals for not being in its groups; CSRF refusals; passkey clone warnings (also audited); sign-ups awaiting confirmation versus confirmed; the mail queue's depth; and, from the database, accounts by status and by second factor, administrators without one, live sessions and per-app sessions (two metrics, so they are not summed by mistake), apps, groups and the signing key's rotation. No label holds anything about a person. Renamed before 1.0: `guardian_token_requests_total` became `guardian_tokens_issued_total` and `guardian_token_refusals_total`, and `guardian_logins_total` counts by method (failures moved to `guardian_login_failures_total`). Reference and alerts: `docs/METRICS.md`. Left out: a count of administrators (the banner suffices, and the last one cannot be removed), and memberships about to expire (later).

### Added to 1.0 (owner, 2026-11-21)
- **Copying a group** (A29, built): AD5's Copy opens AD6 filled in from the original, every field editable; the members and their expiry dates come along (expired memberships stay behind), app links do not. `POST /groups/{group}/copy`, administrators only.
- **Two-factor for one sign-in** (A31, built): `acr_values=mfa` makes that sign-in step up like an app that requires two-factor (`password mfa` accepts either, so a password meets it, 2026-12-06); ID and access tokens carry `acr` (`mfa` or `password`), and discovery lists `acr_values_supported`. Other values are ignored. For apps the owner writes himself.
- **App admins** (A15 to A24, A32, built): an app's optional owner group, chosen by Guardian admins; its members must use two-factor and manage the app: settings, enabling, the secret, the access rule, links to and from groups they own (`not_group_owner` otherwise), and its audit entries without IP addresses. Creating and deleting apps, choosing their admins and the machine API stay with Guardian admins. The admin area shows app admins only "Your apps". `/me` says `app_admin`; `GET /apps/{app}` names the linked groups.
- **Proof-of-work challenges** (V9, built): an ALTCHA-style puzzle (SHA-256 of a salt and a secret number up to 50000, sealed with the keyring, each answered once through `used_challenge`) on sign-up and forgot-password always, and on sign-in once an address has failed three times (owner's choice). `guardian.js` solves it from page load, in about a third of a second on a laptop; a form sent before then waits for it. Without JavaScript the page explains why the form needs it; sign-in works without it until an address fails repeatedly. (`POST /api/v1/signup` and its puzzle route were removed in the optimisation review: the management UI never used them, and sign-up is a sign-in page.) Metric `guardian_pow_checks_total`.

- **Hidden groups, requests to join, default groups** (A26, A33, A34, built 2026-11-21): three group switches (hidden; people can ask to join; new accounts join), never on built-in groups, hidden and requestable not together. Requests (`group_request`, one open per account and group, 10 an hour, decided ones kept 30 days) come from the account area or the no-access page; the owners decide, or Guardian admins for a group without owners; both sides are emailed (E7, E8); an approval adds the membership, optionally until a date. Closing a group to requests withdraws the open ones. New accounts join the default groups in the same statement that creates them.
  Requests moved from groups to apps on 2026-12-15 (owner: the person asking names the app only, so asking
  never picks the rights; whoever decides picks the group): `app.requestable`, `access_request`, AC10.
- **Notification settings** (U21, built 2026-11-21, owner's design with the master switch dropped): Account →
  Notifications (AC9, after Profile) shows where emails go, the security emails as "Always sent", and a panel
  per role (Groups you own; Guardian admin) with Right away, Daily summary or Off per kind, plus the summary's
  hour while some kind is daily. Kinds live in `web/notifications.go`, so adding one needs no migration. The
  summary (E10) comes at the chosen hour in the account's time zone, only when something waited since before
  that hour; every replica checks every 10 minutes and `TakeSummary` makes sure one sends it. Join-request
  emails link to the page.

### 1.0: release
- **M7 hardening:**
  - a real browser over TLS;
  - SIGTERM handling and readiness when the database is down;
  - proxy hops;
  - a refresh load test against the p99 target;
  - multi-replica and multi-cluster behaviour;
  - a security review.
- **Docs:** `INSTALL.md` (with runbooks), `INTEGRATION.md`, `ARCHITECTURE.md`, `DATA-PROTECTION.md`, `openapi.yaml`, `CHANGELOG.md`.
  - **Reminder:** recreate the app-to-Guardian communication diagrams (how an app talks to Guardian: sign-in, refresh, logout, back-channel logout, machine API). The old yUML versions described the removed introspection design and were deleted in 0.1.
- ~~**ES256** only if it doesn't delay the release.~~ Done 2026-11-21, per app (see Keys and secrets).
- **Checked 2026-11-21:** no secrets or personal data in logs, and non-root, read-only images. The end-to-end run fails if the server logs an email or IP address (`e2e/logs_test.go`); mail servers' answers are logged without the recipient; the `client_id` a refused sign-in request sent is cut to 64 characters. Images: distroless `nonroot` (backend) and `nginx-unprivileged` (frontend), read-only root filesystems and no capabilities in the chart; Compose runs the backend the same way. The one deliberate exception: a generated initial admin password is logged once when `ADMIN_INITIAL_PASSWORD` is not set (the chart always sets it).
- **Done 2026-11-21:** SIGTERM drains first (readiness fails, requests keep being served for 5 seconds), then stops taking connections and gives requests 15 seconds and queued emails 10 seconds; the chart's grace period is 45 seconds. Readiness fails while the database is unreachable; liveness never depends on it. `docs/DATA-PROTECTION.md` and `CHANGELOG.md` are written, and the app-to-Guardian diagrams are back in `ARCHITECTURE.md` (sign-in with two-factor, signing out with back-channel logout, `acr_values`, the machine API; refresh is in "A group change reaching an app").
- **Security review, done 2026-11-21** by a separate agent that had not seen the code written; findings fixed:
  - sealed values (two-factor steps, setup, puzzles, passkey ceremonies) carry their kind, so one cannot be
    replayed as another; a two-factor step is tied to the password it followed;
  - two-factor setup from a signed-in session asks for the password, and is refused once a factor exists;
  - `prompt=login` and `max_age` always show the sign-in form, even with a session, and the request comes
    back marked with when the sign-in was asked for (no leeway, no loop);
  - every attempt limit (sign-in, passkeys, two-factor codes, reauth) counts before it checks, so parallel
    attempts cannot slip under it; IPv6 addresses count per /64; ten failures to one account from any
    addresses make its sign-ins answer a puzzle;
  - app admins cannot make an app first-party, change its scopes, or change its back-channel logout URI
    (Guardian's server sends requests there; owner, 2026-11-21);
  - an account with a temporary password can only read `/me` and change its password through the API;
  - sign-up no longer tells whether an address is in use: the address's owner gets E9 instead;
  - admin actions that could take over an account (set password, reset two-factor, change email or status,
    delete, erase) and the data download need a recent sign-in;
  - the metrics' method label is a fixed set.
  - **Left as they are:** argon2 hashing waits in an unbounded queue under a flood of sign-ins (rate limits
    and the puzzle bound it in practice; a "busy" answer needs its own design); back-channel logout URIs could
    reach internal addresses, but only Guardian admins set them; request emails
    quote what the asker typed (escaped, and marked as their message).
- **Second security review, 2026-11-30:** a full review by Claude, checked by a separate agent that had not
  seen the code written (it confirmed most findings, corrected six, and found 14 more). Fixed in five batches,
  then reviewed again by a separate agent before tagging:
  - **Batch 1, who may change what (done 2026-11-30):** app admins may no longer change redirect or
    sign-out URIs or "Require two-factor" (owner: Guardian admins onboard apps and hand over maintenance;
    consent is per app, so a moved redirect would carry everyone's consent). Membership of guardian-admins
    and of groups that own groups or apps, secret rotation, creating and deleting apps and groups, an app's
    sensitive settings, a group's owner and renaming accounts need a recent sign-in. A group that new
    accounts join cannot own groups or apps, on every path. The machine API gives an app that is not
    first-party only the claims each person consented to, and lists only active accounts.
  - **Batch 2, sign-in flows (done 2026-11-30):** email links show a Confirm button, and an address change is
    confirmed only in the account's own session; native-app sign-ins (loopback or custom scheme) always show
    "Continue to <app>?" with where the sign-in goes, carried back sealed, once, for 2 minutes, and
    `prompt=none` answers `interaction_required`; loopback any-port only for apps without a secret;
    `login_after` sealed; signing in again as the same account renews the session (new token, its apps stay
    signed in), as another account ends the old one; silent logout only with an ID token of the same session.
  - **Batch 3, load and network (done 2026-11-30):** `X-Forwarded-For` believed only from
    `trustedProxies` (a startup warning when empty); at most 32 password hashes wait, then sign-in and sign-up
    answer 503; back-channel logout through a queue of 1024 with 8 workers and timed retries; state and nonce
    at most 512 characters, request headers at most 64 KiB; the CORS origin list cached 30 s; mail sent by 4
    workers with retries on timers; mail logs no longer carry the subject.
  - **Batch 4, tokens (done 2026-11-30):** replaced rotating refresh tokens are kept until their session
    ends, so a late copy still ends the chain; every refresh re-checks "Require two-factor" and narrows the
    scopes to what the app still has and, unless first-party, what the person still agrees to; an
    authorization code used again revokes the refresh tokens it gave (`token.code_reuse_detected`);
    confirming it's you moves `session.confirmed_at`, not the OIDC `auth_time`, and a step-up moves neither.
  - **Batch 5, privacy and small items (done 2026-11-30):** the data download keeps other people's
    addresses out of the audit entries about the account; recovery codes are hashed with argon2id (salted
    with the account) instead of a keyring key, which would void every code when that key left the keyring;
    an address change to a taken address answers like any other and emails its owner (E11), and the audit
    log's username filter tells an app's admins nothing about unknown usernames; wrong authenticator codes no
    longer lock out recovery codes (their own limit, 20) or security keys (no limit: they cannot be
    guessed); HSTS over HTTPS; external databases `verify-full` by default with `database.external.caSecret`,
    and every connection-string value quoted; common passwords and the username refused as passwords
    everywhere a password is chosen, `ADMIN_INITIAL_PASSWORD` included while it is still to be used.
  - **To 1.x (owner):** hosted app logos, alerts for new devices and new administrators; a sign-up switch is
    already there as "sign-up approval or closed modes" (open sign-up is a hard requirement).
- **Re-review before 1.0 (2026-12-01):** a separate agent reviewed the whole code again, a second one verified
  its findings (all four confirmed). Fixed: the reset form checks its link, an address limit (20 an hour) and
  the busy check before hashing, so made-up links cannot make sign-in answer "busy"; approving a request to
  join a group that gives rights, and opening such a group to requests, ask for a recent sign-in; unused
  reset links end when the password, address or two-factor changes; a mistyped sign-in name is counted as a
  keyed hash, not as typed. Hardened: only the app a code was issued to can redeem or burn it; a disabled
  account's request can only be denied, and a deleted account's requests end with it; API answers are
  `no-store` and `nosniff`; names refuse control and invisible formatting characters, and requesters' text in
  emails is plain and quoted as theirs. The other notes went to 1.x (section 6).
- **Fourth review, by area (2026-12-02):** six reviewers (infrastructure, credentials, OIDC, authorization,
  browser surface, abuse), then two verifiers; 35 findings, none rejected. Fixed in batches:
  - **A, availability (done):** Go's memory limit from the container's (the High one: a few sign-ins at once
    OOM-killed a pod), the chart's memory request 256Mi; every body capped at 1 MiB; right passwords limited
    per account (20 per window) and signed-in hashing checks "busy"; refused sign-ins write nothing once the
    address is over its limit, and the per-address limit follows the typed name; honeypot hits audited once
    per address an hour, `authorize.denied` once per account and app an hour, `consent.granted` only when
    consent grows; 3 confirmation emails per address an hour; forgot-password does its work after answering;
    back-channel deliveries at most 2 per address at a time, tokens signed per attempt; `http://` issuers
    only for loopback hosts unless `ALLOW_INSECURE_ISSUER=true`.
  - **B, accounts (done):** once an account has a second factor, the API's factor routes (add, replace,
    remove, renew recovery codes) need a session that passed it, so a password-only session cannot give
    itself two-factor; every new session in a browser (sign-in, sign-up, a sign-up's link) ends the one it
    replaces, and a reset leaves another account's session alone; removing your own last factor, and
    `mfa reset-totp --all`, end open reset links; a reset refuses the username as the password; restoring an
    account asks for a recent sign-in; adding a member to a group that gives rights asks for it before the
    account is looked up; an owner's and app admin's lists need two-factor; join-request emails name the
    requester by username, with the display name quoted; key names refuse invisible formatting characters.
  - **C, keys (done):** a signing key's private part goes when it starts retiring (it never signs again),
    and an emergency rotation retires the retiring key too; re-encryption waits until every replica
    reports the same first keyring key (`keyring_replica`), and `keys reencrypt` refuses before; the
    keyring check opens one stored value per key id, so a different key under a used id is refused; a
    malformed keyring entry is named by its position, never by its text.
  - **D, OIDC (done):** `/userinfo` applies a refresh's live checks (access rule, "Require two-factor",
    scopes and consent); `prompt=none` with an `id_token_hint` for another user answers `login_required`;
    `request`/`request_uri` answer `request_not_supported`/`request_uri_not_supported`, other response
    modes and `prompt=none` with other values `invalid_request`; `POST /authorize` redirects to the GET;
    discovery publishes `response_modes_supported`, `request(_uri)_parameter_supported: false` and
    `authorization_response_iss_parameter_supported`.
  - **E, infrastructure (done, except the machine API question):** `trustedProxies` examples and docs name
    only the proxies' own addresses; `networkPolicy.publicFrom` can limit who reaches the public port; the
    bundled Postgres gets no egress; `/tmp` volumes capped at 64Mi; `restore --apply-deletions -` reads the
    deletion log and then the backup from stdin (the image cannot copy a file in); every GitHub Action
    pinned to a commit SHA, with Dependabot keeping them and the base images current; read-only
    `permissions` and `persist-credentials: false` in the CI workflows; the UI image on nginx's stable
    branch; Compose publishes 3001 on localhost only and takes a drill's keyring from `.env`; INSTALL.md
    section 6, "Securing the installation"; the admin password key is optional in the Secret.
  - **What the machine API tells apps (owner, 2026-12-03):** every listed person shows `sub`, username, display
    name and groups; the email and the rest of the profile only after they signed in to a first-party app, or
    consented to another. A Guardian admin can give an app member details (everything its scopes allow, for
    everyone it lists), for apps that must reach members before they sign in. Turning the machine API or
    member details on needs a recent confirm-it's-you. Sign-up tells people so. This closes the path where
    an app admin who owns a group added someone to read their email.
- **Optimisation review (2026-12-03):** three reviewers (speed, efficiency and scalability, refactoring),
  measured on seeded databases of up to 100k accounts, 200k sessions and 2.5M audit entries. Done in batches:
  - **O1, quick wins (done):** sessions looked up by uuid (a refresh read the whole session table: 25 ms →
    4 ms at 200k sessions); the initial admin password hashed only when it is still to be set (idle memory
    ~100 MB → 40 MB); key maintenance counts keyring values in the database and reads only what it re-encrypts
    or checks; audit lookups by account or app use one index per place an id can be (406 ms → 0.1 ms at 2M
    entries), the retention clean-up a block range index; the sign-in pages' stylesheet links its fonts and
    images versioned, every static file has an ETag, text files go gzipped; the management UI is precompressed
    (303 KB → 99 KB); indexes for the account list and one-time tokens; idle database connections close;
    the temporary-password page checks "busy"; dead code and unused columns removed (`app.jwks`,
    `app_secret.label`/`revoked_at`, `scope.app_id`, `account_consent.revoked_at`, `session_app.first_seen_at`,
    `audit_log.target_type`/`target_id`, unused status and purpose values).
  - **O2, hot paths (done):** a token answer and /userinfo read the session, account, the app's groups and
    consent in one query; refreshes no longer write `session_app`; scope claims come from memory; a
    session's last use is written at most every half idle timeout (at most hourly), so an idle session may
    last up to that much longer; the machine API reads a member list in one query whatever its size
    (500 members: 1 503 statements → 1); /authorize reads the username with the session and asks for
    consent only for apps that are not first-party; `/me` takes 2 queries instead of 8, and admin checks
    use the flag read with the session; the admin area loads its overview alongside `/me`; a password
    sign-in counts its attempt in one statement and records success in one (14 statements → about 7); the
    `/metrics` state takes two passes instead of five (about 485 ms → 115 ms of database time at 100k
    accounts).
  - **O3, shared work once (done):** the hourly clean-up, the daily summaries and the signing-key schedule
    run on one replica per round (a Postgres advisory lock taken without waiting); the other replicas skip
    the round instead of repeating the scans.
  - **O4, rotating refresh tokens in place (done):** one row per sign-in instead of one per refresh (about
    1 KB per refresh before, kept up to 30 days: 6 to 30 GB for 10,000 mobile users), no clean-up across
    sign-ins at each refresh, and refreshes of different sign-ins no longer wait on each other.
  - **O5, simpler code (in parts):**
    - **O5a (done):** `POST /api/v1/signup` and its puzzle route removed (sign-up is a sign-in page); the
      app's grant columns replaced by one `machine_api` flag (`App.AllowsGrant`; PKCE simply required), and
      an access change with its machine API settings saved in one transaction; app and account changes are
      one fixed UPDATE each; `email_verified_at` removed, since only confirmed addresses are stored
      (`email_verified` is true whenever there is an address).
    - **O5b (done):** one check of delegated rights (an administrator, or an app's or group's admins through
      their group, then two-factor) for single items and lists; one counter and password check for "confirm
      it's you" shared by the API and the two-factor setup page (which now also says when the hasher is
      busy); one validation of app settings for creating and changing an app (an app admin sending the
      app's current admins is no longer refused); prompt=none answered in one place; one way to save a
      password the account chose itself.
    - **O5c (done):** back-channel logouts are delivered by one package (`internal/logout`) that every
      part sending them uses, and ending a session returns ready-made notices; the runbook commands share
      one set of rules for dry runs, `--reason` and `--confirm`, and each subcommand is its own function.
    - **O5d (done):** the management UI's profile forms share their fields, change detection and language
      and time-zone selects, and one `isCancelled`; shared e2e helpers. Not done, on purpose: a generic
      rate-limit type (little gain), handlers that return errors (REF12, churn for lines), and one
      membership-expiry cell (the two pages lay it out differently).
- **After tagging,** `00001_init.sql` is frozen and the compatibility rules apply. Until then nothing is deployed, so removed or renamed settings are simply dropped: no warnings or refusals for legacy options.

### Release checklist for v1.0.0
- [ ] CI is green, including end-to-end tests against Postgres and the chart-testing install.
- [ ] Removing a user from a group, or disabling them, reaches a refreshing app within its `access_token_ttl_seconds`, and sends a back-channel logout that reaches an app implementing it.
- [ ] Parallel refreshes with the same token all succeed, and the token stops working the moment its session ends.
- [ ] A backup restores into a fresh install, and `--apply-deletions` keeps erased accounts erased.
- [ ] Signing-key rotation and keyring rotation run on a live multi-replica install without errors at the apps.
- [x] A sample app integrates by following only `INTEGRATION.md`. (2026-12-07: `backend/sampleapp`, driven by `e2e/sampleapp_test.go` and run in the local stack; `docs/LOCAL-SAMPLEAPP.md`.)
- [x] No secrets or personal data in logs. The images run as non-root with read-only root filesystems. (2026-11-21; see 1.0 above.)
- [ ] All docs listed above are current, including the recreated app-to-Guardian communication diagrams: a
      documentation review before 1.0 (owner, 2026-12-11), as the chart had.
- [ ] When freezing `00001_init.sql`: reword `ErrSchemaRevision` (it says the first migration is still
      edited in place, and to recreate the database) into "this database is from another Guardian", and
      keep the fingerprint check (review, 2026-12-14).
- [ ] Before 1.1 (the first release that must upgrade in place): a CI job that applies the new release's
      migrations to a database of the previous minor while that minor's end-to-end tests run against it,
      as "Versioning" above promises (review, 2026-12-14).
- [ ] Once the release workflow has published the images, the chart defaults `backend.image.repository` and
      `frontend.image.repository` to `ghcr.io/krysset/guardian-backend` and `-frontend` (owner, 2026-12-11), so
      only `issuerURL`, the Secret and a route remain required.

### Moved from 1.x into 1.0 (owner, 2026-12-03)
- **Hosted logos and profile pictures (done):** uploaded to Guardian, never loaded from another host, so
  showing one tells nobody else who looked. Decided: uploads only (the address fields are gone, and the
  sign-in pages and management UI load images from Guardian alone); the `picture` claim is the picture's
  address on Guardian, public but random. Uploads (PNG, JPEG or GIF, up to 5 MB and, from 2026-12-17, 128 MiB of pixels once opened, one at a time, 20 an hour per account) are
  re-encoded to at most 512 pixels a side, as PNG with transparency or JPEG, without metadata, and served at
  `/media/<id>`, cached for a year (a new upload gets a new id). Images live in the `media` table, are backed
  up, and go when replaced, removed, or when their account is erased or their app deleted.
- **Passkey-only accounts (done, U22):** a user removes their password on AC2 by signing in with a passkey on
  its own (no username typed), which shows the passkey works without it; they are warned when they have only
  one. They then sign in with passkeys only, and can set a password again at any time. The last passkey of
  such an account cannot be removed. A reset link adds a new passkey on that device (S11), after a code from
  the authenticator app or a recovery code when the account has one, so the email alone does not take an
  account with two-factor; "Set a password instead" is the second choice. An administrator's two-factor reset
  is refused until the account has a password (a temporary one, A6), and the seeded admin's first password
  (P5) is never given back to an admin that went passkey-only. Emails E12 and E13.

### Hardening from the 1.x list, in 1.0 (owner, 2026-12-03)
- **New-sign-in emails (U23):** a browser keeps a random cookie (400 days); a sign-in from one the account has
  not used, by an account that has used another, emails it (E14). On by default; right away or off under
  Notifications. Browsers unused for a year are forgotten.
- **Administrator alert:** `guardian_administrators`, with a suggested alert when it rises; the audit log says
  who. No email for it.
- **A fresh sign-in counts only for its request:** `login_after` carries a hash of the request (app, redirect,
  state, nonce, PKCE challenge); `prompt=login` and `max_age` (OIDC Core 3.1.2.1) are met only by the sign-in
  made for them.
- **Sliding rate limits:** the previous window counts by how much of it overlaps the last window, so a burst
  across a window edge is one burst. One more row read; `LOGIN_FAILURE_WINDOW` is at most 24 hours.
- **Signed backups:** HMAC-SHA-384 keyed from the keyring, over the manifest and the rows (owner chose this
  over a separate ML-DSA key: no new key to keep). `guardian restore` refuses an unsigned or changed backup;
  `--allow-unsigned` overrides it, recorded in the audit log.
- **TLS to the bundled Postgres:** TLS 1.3 only, `verify-full`, certificates the chart makes and renews itself
  (or your own Secret).
- **No typed reasons for a two-factor reset:** picked from Locked out, Lost security key, Asked by the user.
  Security key names leave the audit log when an account is erased.

### Backups to S3 stores, `login_hint` and `prompt=create`, in 1.0 (owner, 2026-12-05)
- **Backups per destination:** `backup.local` (the volume) and `backup.s3`, a list of S3-compatible stores,
  each its own CronJob with its own schedule, retention (`keep`), storage class and credentials (owner: a
  self-hosted Garage and a cheap cold store at once). Guardian's own small S3 client (Signature Version 4,
  checked against AWS's worked example and minio-go's signer), no new dependency. A backup counts as taken
  only once the store holds it; `guardian_backup_last_success_timestamp_seconds` per destination;
  `guardian backup list|download --s3`, `guardian restore --from-s3 latest --apply-deletions s3`.
- **`login_hint` (M11)** fills in the sign-in page; someone else signed in is asked to continue as themselves
  or sign out (owner's choice over going straight to the sign-in page). **`prompt=create` (M12)** goes to
  sign-up and back; discovery lists `prompt_values_supported`.

### The OpenID conformance suite in CI, in 1.0 (owner, 2026-12-05)
- `.github/workflows/conformance.yml`: Basic, Config, Form Post Basic, RP-initiated and back-channel logout
  plans, on release tags (the release waits for it), weekly on main and by hand (docs/TESTING.md).
- **PKCE per app (M10):** the suite's OIDC plans never send PKCE, which OIDC Core does not require. A Guardian
  admin may turn it off for an app with a secret (nonce instead, RFC 9700 2.1.1); never for one without. A
  code from a sign-in without PKCE is refused if a verifier comes with it (RFC 9700 4.8.2).
- **Sign-out with an altered `id_token_hint`** no longer follows a `post_logout_redirect_uri` registered for the
  `client_id` it names: the person stays on Guardian's signed-out page.

### Form post answers and token introspection, in 1.0 (owner, 2026-12-05)
- **`response_mode=form_post` (M8):** the code goes back in a page that posts it, out of URLs and logs.
- **Introspection (M9, RFC 7662):** an app with a secret asks whether one of its tokens is still good, from
  live data; any other token is just inactive.

### Post-quantum cryptography (CNSA 2.0): in 1.0 (2026-12-03)
On 2026-12-03 the NSA, CISA and ONCD urged National Security Systems to speed up the move to post-quantum
cryptography, after AI labs privately reported findings about cryptography in use today. CNSA 2.0 is now
the priority and a procurement requirement from 2027. The urgency is mostly about data that must stay secret
for years ("harvest now, decrypt later"). CNSA 2.0's suite: ML-KEM-1024 for key establishment, ML-DSA-87 for
signatures (LMS/XMSS for firmware and software), AES-256 and SHA-384. Hybrid (classical plus PQ) use is
recommended until 2030, PQ only after.

**Where Guardian uses cryptography, and what CNSA 2.0 asks of each:**

| Use | Today | Quantum risk | Move to |
|---|---|---|---|
| Backups (`guardian backup`) | age, X25519 recipients | High: a backup copied today can be decrypted later | age's hybrid `age1pq1` recipients (ML-KEM-768 + X25519). Guardian already accepts them; ML-KEM-1024 is not offered by age |
| Token signatures (ID, access, logout tokens; JWKS) | RS256 (default), ES256 per app | Forgery once a quantum computer exists; nothing to harvest | ML-DSA-87 (RFC 9964: `alg` `ML-DSA-87`, JWK `kty` `AKP`) as a third per-app choice; later the composite `ML-DSA-87-ES384` (IETF draft) |
| TLS from Guardian (Postgres, SMTP, back-channel logouts) | Go 1.26: offers X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 by default, with TLS 1.3 | Harvestable traffic | A setting to prefer or require SecP384r1MLKEM1024; SMTP at TLS 1.3 where the server allows (PQ needs 1.3) |
| TLS to Guardian | the operator's ingress | Harvestable traffic | Documented: an ingress with OpenSSL 3.5+ and the hybrid groups enabled |
| Keyring (stored secrets) | AES-256-GCM | None (symmetric, 256-bit) | Nothing |
| Token, code and link hashes, PKCE, puzzles | SHA-256 | Low (pre-image of 256-bit random values) | Nothing required; PKCE S256 is fixed by the standard |
| Passwords | Argon2id | None | Nothing |
| Authenticator apps (TOTP) | HMAC-SHA1 (what the apps support) | None in practice | Nothing |
| Security keys and passkeys | the authenticator's choice (ES256, EdDSA, RS256) | Forgery later | Accept ML-DSA once authenticators and go-webauthn support it |
| Release images and the chart | not signed yet | Forgery later | Sign releases; ML-DSA or LMS once the signing tools support it |

What makes this manageable: apps already choose their signing algorithm, the JWKS publishes every
algorithm's keys, keys rotate on a schedule, and the keyring rotates without downtime.

**Decided (owner, 2026-12-03):** CNSA 2.0-ready (post-quantum offered everywhere, classical kept; no strict
mode); phases 1 and 2 in 1.0; ML-DSA-87 only, as CNSA 2.0 requires (no ML-DSA-65). The inventory is now
`docs/CRYPTOGRAPHY.md`.

**Phases:**
1. **Done 2026-12-03:** `age1pq1` backup keys recommended and tested; `TLS_POST_QUANTUM` (prefer or require
   SecP384r1MLKEM1024 on Postgres, SMTP and back-channel logouts; the chart's `config.postQuantumTLS`);
   docs/CRYPTOGRAPHY.md. Planned as: document `age1pq1` recipients as the recommended backup keys (the chart's CronJob, the
   runbook) and test a backup and restore with one; a setting for TLS key exchange (`TLS_PQ`: prefer, or
   require, SecP384r1MLKEM1024) on Guardian's own connections; SMTP tries TLS 1.3 first; the ingress and
   Postgres guidance; this inventory as `docs/CRYPTOGRAPHY.md`.
2. **Done 2026-12-03:** ML-DSA-87 as a third per-app algorithm (tokens about 6.7 KB), on Go 1.27. Planned as:
   move to Go 1.27 (whose `crypto/mldsa` has ML-DSA-87; 1.26 has it only
   internally), a `jwt.SigningMethod` for `ML-DSA-87`, AKP keys in the JWKS, the `signing_alg` choice and the
   rotation for it, and INTEGRATION.md. RS256 stays the default and stays published: OIDC requires it, and
   few app libraries verify ML-DSA yet. Tokens grow: an ML-DSA-87 signature is 4,627 bytes (about 6.2 KB in
   the token), so an access token in a header is about 7 KB, near common 8 KB header limits.
3. **Later (1.x):** the composite `ML-DSA-87-ES384` once it is an RFC; ML-DSA-87 the default for new apps
   once app libraries support it. A strict CNSA-only mode is not planned (owner: CNSA 2.0-ready).

**Other guidelines (2026-12-09).** The owner asked how Guardian covers the guidelines besides CNSA 2.0: NIST IR
8547 (final 2026-10), the EU roadmap and its certification rules (ECCG), BSI, ANSSI, Sweden's NCSC, the UK's
NCSC and Australia's ASD. `docs/CRYPTOGRAPHY.md` now compares Guardian with each. They differ mostly on
pairing: the EU, BSI and ANSSI want ML-KEM and ML-DSA paired with a classical algorithm; CNSA 2.0 and ASD aim
for post-quantum alone. Decided (owner, 2026-12-09):
- Paired token signatures (`ML-DSA-87-ES384`): keep waiting for the RFC.
- The bundled Postgres moves to 18 with `ssl_groups`, so the database connection is post-quantum too
  (**done 2026-12-09**; Postgres 16 cannot be configured for it).
- ML-KEM-1024 alone as a third `TLS_POST_QUANTUM` value: left until someone needs it.
- `docs/CRYPTOGRAPHY.md` covers every guideline (**done 2026-12-09**).
- Signed releases: planned (below), put off until closer to the 2030 deadline (owner, 2026-12-09).

### Optional two-factor for the roles, in 1.0 (owner, 2026-12-10)
- `REQUIRE_ROLE_MFA` (chart `config.accounts.requireTwoFactorForRoles`, default on): one install-time setting for administrators,
  group owners and app admins together. Off, those without a second factor are not sent to set one up and
  use their rights with a password alone; those with one are still asked for it at sign-in, and changing
  one's own factors still needs a session that passed one. Not a setting in the admin area, so a taken-over
  administrator account cannot turn it off. No warning when off (owner: a conscious choice); the metric
  `guardian_admins_without_second_factor` stays. An app's own "Require two-factor" is unaffected. **Done
  2026-12-10** (P10).

### Full review (2026-12-14)
A review of the chart, code, tests and structure. All 379 tests passed; coverage 80.5% of statements.
Decided (owner): fix these now, in one patch:
- **Database timeouts** (15s statement, 5s lock, 1m idle in transaction, adjustable): no store function
  took a context and nothing bounded a query, so one held lock could hold the pool's connections without
  end (shown with a test). Maintenance pools (migrations, CLI) bound only lock waits. The test harness's
  advisory lock opts out. Passing request contexts through the store stays a possible later change.
- **Audit entries in the change's transaction** for rights changes (A35): store functions take
  `events ...AuditEvent` and write them before committing, adding what only they know (new ids, the
  erasure date); other entries stay best-effort and are counted.
- **Chart:** replicas spread over nodes; one helper for the database connection settings; `extraEnv`
  refuses chart-set names (a test keeps the list equal to the templates); stale text fixed.
- **Tests:** a sweep of the handler-checked group and app routes against outsiders, owners of other groups
  and admins of other apps; the emergency CLI commands and the scheduled backup run end to end; CI runs
  govulncheck (also weekly and before releases) and shuffles test order.
- **Request contexts (owner, 2026-12-14: settle before 1.0).** Every store function takes a context; the
  store reaches Postgres through `pool(ctx)` and `txn`, which cancel reads with the context and run writes
  and transactions to the end (`context.WithoutCancel`); `httpx.FinishChanges` does the same for whole
  change requests, so what follows a change (audit, email, logouts) cannot be cut off by a client hanging up.
  Threaded with a type-checked tool (scratch `ctxthread`), P16.
- Then, as two more patches: the shared account rules moved out of `web` into `internal/account` (owner:
  now), and a settings snapshot replaced the package-level copies of settings and the `Configure` functions
  that set them (owner: the cheap option, a read-only `config.Config` set once, rather than handing each
  package its settings): `internal/settings`. `api` no longer imports `web`. Both done 2026-12-14.

### The chart's values, reviewed (owner, 2026-12-11)
A review for naming, structure and clarity. Decided:
- **Order follows an install:** what must be set, how Guardian is reached (`httpRoute`, `ingress`, `proxies`),
  the database, `config`, `theme`, `backup`, the pods (`imagePullSecrets`, `backend`, `frontend`), the cluster
  (`networkPolicy`, `serviceMonitor`).
- **`backend:`** holds what was top-level: image, replicas, autoscaling, resources, `migrate.resources`, the
  disruption budget, annotations, security contexts and scheduling (backups use the backend's). `frontend` keeps
  its name (owner: consistent with backend).
- **Each secret is set where it is used**, defaulting to `secrets.existingSecret` (owner: a database secret
  belongs under database): `secrets.keys` keeps the keyring and admin password; the SMTP password moved to
  `config.mail.passwordKey`/`passwordSecret`. INSTALL and the chart README list every key with its value.
- **Real defaults in values.yaml**, written to the ConfigMap; `TestTheChartShowsGuardiansOwnDefaults` keeps them
  equal to Guardian's (it found the one difference: Guardian's own `DB_MAX_CONNS` is now 10, as the chart's).
- **Names:** `config.sessions`, `config.accounts` (`requireEmail`, `requireTwoFactorForRoles`,
  `deletionGracePeriod`), `config.tokens`, `config.log`, `config.postQuantumTLS`, `proxies.hops/trusted`,
  `database.name/user/migrationUser` shared by both modes, `database.maxConnsPerPod`,
  `database.bundled.parameters`, `backup.includeAudit`; TLS off is `disabled` everywhere (`SMTP_SECURITY` too).
- **The schema refuses unknown values** at every level that has a fixed shape, so a moved or misspelt value
  fails the install. A chart README (`helm show readme`).
- Later (owner): image defaults once images are published; a documentation review before 1.0 (both on the
  release checklist).

### Database roles, in 1.0 (owner, 2026-12-10)
The re-review found that the bundled Postgres made Guardian's role a superuser (the image's default). A
superuser can also run commands on the database server (`COPY … TO PROGRAM`), read its files and make roles,
so an SQL injection or a leaked password would reach the database server itself. Two steps:
1. **Split the superuser from Guardian's role (done 2026-12-10, P12).** The image's superuser is `postgres`;
   `files/postgres-init.sh` (chart ConfigMap, and docker-compose.yml) makes `guardian` (owner of the database,
   not a superuser) and `guardian_migrate` (unused until step 2) at the first start. Every password comes from
   the Secret (`db-password`, `db-migration-password`, `postgres-password`): the chart generates none
   (owner: forced to be set, since Argo CD renders without `lookup`, so generated passwords would change at
   every sync). pg_hba.conf lets only those two roles reach Guardian's database from outside the pod, so the
   superuser is local only. Guardian logs a warning at startup when its role is a superuser (owner: a
   warning, not a refusal). Lands for free: every install starts from an empty database before 1.0.
2. **Migrations before Guardian starts, as their own role (done 2026-12-10, P13).** An init container in
   each backend pod (owner: cleaner than the Job, and the same with Argo CD) runs `guardian migrate` as
   `guardian_migrate`, which owns the database and tables, then grants `guardian` rows, `TRUNCATE` and
   sequences (`DB_MIGRATE_GRANT_TO`, plus default privileges). The backend runs with `DB_MIGRATE=wait`. The
   migration Job and `migrations.mode` are gone. A restore no longer uses `RESTART IDENTITY` (it needs to own
   the sequences). External databases make both roles themselves (docs/INSTALL.md); one role for both still
   works. Owner: later, see whether more of the external setup can be automated.

### The look, in 1.0 (owner, 2026-12-10)
Reverses "theming beyond the built-in design" in the not-planned list. Decided in discussion:
- **Run time, not build time** (owner: build time means a new image for every change): chart `theme` values
  and `THEME_*`, read at startup; the published images serve every look. All of the look is set the same way.
- **Nine colours** (`text`, `muted`, `accent`, `surface`, `line`, `highlight`, `danger`, `warning`,
  `success`) and an optional `link` (follows the accent). Every other colour is worked out from them
  (`internal/theme`): about 25 tokens across both stylesheets, and the emails. Unset colours keep their
  built-in values exactly. Text on accent buttons is picked by contrast (owner: change it if it proves a
  problem). Fixed on purpose: shadows, masks, the QR code's white, print styles. Light-mode colours come
  with light mode, not before (owner).
- **Background**: an image (any size; made 640/1280/1920/2560 wide as far as it reaches, picked by media
  queries on window size and pixel density) or a colour. **Logo**: SVG, or PNG with transparency ≥512 px,
  kept as the cut-out of the sign-in panel (owner: a full-colour option can be added if needed).
  **Favicon**: SVG, or square PNG ≥512 px (64 and 180 px made).
- **Title** replaces "Guardian" where the name identifies the site (pages, management UI, emails, sender
  name, authenticator apps, passkey prompts); `MAIL_FROM` is only the address now (owner: one name
  everywhere). "Powered by Guardian" and the role "Guardian administrator" stay.
- **Emails** stay light (mail apps show white) and take their colours from the nine, darkened to read on
  white (owner: readable is enough until the first deployment).
- Files come from a volume (`theme.volume`) mounted at `/theme` (owner: a path to a mounted image is enough).
- **Done 2026-12-10** (P11).

### Signed releases: plan (2026-12-09, on hold)
**On hold (owner, 2026-12-09):** the repository is public, so GitHub's attestations would be free, but they
wait until closer to the 2030 deadline for software signing; by then phase 2's post-quantum signatures may be
available, so phase 1 may be skipped. Base-image digests and the admission example wait with it.
**Why.** Every guideline wants software to be signed, and CNSA 2.0 wants software signing post-quantum by
2030. Today a release tag publishes the two images (with BuildKit's provenance and SBOM, which are not
signed) and the chart to ghcr.io, and nothing lets an installer check that what they pull came from this
repository's release workflow, unchanged.

**The tools today.** Keyless signing with Sigstore is the common way: the release workflow proves its
identity with GitHub's OIDC token, gets a certificate for minutes, signs the image's digest, and the
signature is recorded in a public transparency log; nobody keeps a key. GitHub's artifact attestations are
the same thing built into GitHub (`actions/attest-build-provenance`, verified with
`gh attestation verify`). Both sign with ECDSA P-256 today. Sigstore's post-quantum work (algorithm choice
in Cosign, Rekor and Fulcio; ML-DSA and LMS in Go) exists, but the public service does not offer it yet. A
post-quantum signature now needs a long-lived ML-DSA key of our own (for example in a cloud KMS), which is a
key to guard and pay for, and a public key every installer has to get from somewhere trusted.

**Phase 1, classical, small (about half a day):**
1. `release.yml`, image job: keep the build's digest (`steps.build.outputs.digest`), then sign the image
   index by digest (both architectures at once): a build-provenance attestation and an SBOM attestation
   (`actions/attest-build-provenance`, `actions/attest-sbom`, with `push-to-registry: true` so the
   signatures sit next to the image). Permissions `id-token: write` and `attestations: write`, on that job
   only.
2. Chart job: `helm push` prints the chart's digest; attest `oci://ghcr.io/<owner>/charts/guardian` by that
   digest the same way.
3. A last release job verifies what was just published, as an installer would (`gh attestation verify
   oci://… -R <owner>/Guardian` for both images and the chart), and fails the release if any does not
   verify. The GitHub release notes get the same commands.
4. `docs/INSTALL.md`: "Check a release" (the commands, and pinning the image by digest in the values), and an
   optional admission policy that refuses unsigned images in the namespace (Sigstore's policy-controller or
   Kyverno), as an example, not part of the chart.
5. Base images pinned by digest (`golang`, `distroless`, `node`, `nginx-unprivileged`), with Dependabot
   proposing updates, so a signed release also says exactly what it was built from.
6. Test with a prerelease tag (`v…-rc.N`), which publishes without moving `latest`.

Visibility matters: GitHub's attestations work on any plan for a public repository; a private one needs
GitHub Enterprise Cloud, and then Cosign with keyless signing is the alternative (same idea, verified with
`cosign verify`). Keyless signatures in the public log name the repository and workflow, which is fine for a
public project but publishes the name of a private one.

**Phase 2, post-quantum (1.x, before 2030):** switch the same steps to ML-DSA (or LMS, which CNSA 2.0 names
for software) once Sigstore's public service or GitHub's attestations offer it: no change for installers
beyond a new tool version. If that is late, the fallback is an ML-DSA-87 key in a KMS and Cosign signing with
it, with the public key published in the repository and the release notes.

**Not planned:** a signing tool of Guardian's own, or a long-lived classical signing key.

## 6. After 1.0 (1.x candidates)

- **A metric for group memberships about to expire** (owner held it back from the 1.0 metrics, 2026-11-21).
- **Email aliases for groups** (owner, 2026-11-21): an address in the installation's domain that reaches a
  group's members, so someone can write to `grafana-admins@example.com` without knowing who they are.
  - Leaning: created per group, one group with several aliases (no alias reaching several groups until a
    real case needs it; a group with those members does the same). Anyone may send to it, like any address.
  - Only confirmed addresses receive; whether hidden groups can have aliases is open.
  - Delivery is the hard part. Guardian does not receive mail. Today the domain's mail is Proton with DNS at
    Cloudflare, and that may change, so Guardian should hand out the alias map (a lookup endpoint or an
    export) rather than depend on one provider. Check what the mail provider can forward to, and whether
    aliases need their own subdomain (its MX pointing at something that can expand them).
- **A bundled CloudNativePG option.**
- **Invites,** and sign-up approval or closed modes, only if needed.
- **Notes from the re-review before 1.0** (2026-12-01), not vulnerabilities, still open:
  - ~~The bundled Postgres makes Guardian's user a superuser~~: done 2026-12-10 (see "Database roles"). No
    optional egress policy for the backend yet
    (back-channel URIs are set by Guardian admins). Base images are pinned by tag, not digest. Best checked
    on the cluster.
  - Accepted (owner, 2026-12-03): any pod in the release's namespace can read `/metrics`. It holds aggregate
    counts only, nothing about a person, and whoever can run pods there can do worse.
- **OIDC and OAuth extensions, if a need comes up** (2026-12-05): DPoP (RFC 9449, tokens bound to a key the app
  holds), pushed authorization requests (PAR, RFC 9126), and device
  authorization (RFC 8628) for command-line tools. FAPI 2.0 is not a goal (owner, 2026-12-05): not planned
  as a profile, though hardening may meet parts of it.
- **Not planned:** federated login, LDAP, SCIM, phone/SMS, `private_key_jwt`, dynamic client registration, multi-tenancy, third-party CAPTCHAs, KMS integration, translations (strings are kept in one place so these can be added later).

## Change log
- 2026-11-13: first plan, then a full review settled 15 topics: groups and JWT, signing keys, the encryption keyring, migrations and backups, bundled Postgres, console hosting, delegation, email, recovery and MFA, access for new accounts, the scope boundary, GDPR, abuse protection, routing, and the release plan. This document was then consolidated.
- 2026-11-14: second review. Replaced refresh rotation with stable refresh tokens for confidential apps (public clients get none until 1.x). Added groups in the ID token and userinfo, logout on membership removal, lean access tokens, group keys, session timeouts, the last-admin rule, sign-up notices, the honest limit of emergency key revocation, the post-restore checklist and the backup manifest. Split the first release in two (0.1 local, 0.2 cluster), giving 0.1 to 0.5 before 1.0. Access-rule enforcement moved to 0.1.
- 2026-11-15: no legacy-option warnings before 1.0 (the `SESSION_TTL` refusal was removed). The old yUML diagrams were deleted, with a reminder to recreate that documentation before 1.0. The split of `internal/api` was done before the review of parts 2 and 3.
- 2026-11-15: `/api/v1` replaced the old routes without aliases. Users set their own email only once verification exists (0.3); emails set by administrators count as verified.
- 2026-11-15: the "console" is now called the management UI (account area and admin area), and the hosted pages the sign-in pages. `docs/USERS.md` lists the users and their requirements, `docs/PAGES.md` the pages. Decided: users see their groups, owners see linked apps and add members by exact username or email, admins can sign an account out everywhere. App admins stay in 1.x but their part is documented. Proposed, not yet decided: hidden groups and single-app groups.
- 2026-11-15: hidden groups moved to the 1.x candidates. The admin area opens on an overview with aggregated figures only; pages with personal data are opened deliberately.
- 2026-11-15: single-app groups decided (backend in 0.1, clean-up with audit retention in 0.5). Copying groups added to the 1.x candidates. Personal data appears only where someone went to see it: the account area also opens on a start page without personal details, and the profile masks the email until shown.
- 2026-11-15: page contents reviewed: passwords typed twice, sign-up signs the user in, session IPs masked like emails, admin-created accounts change their password at first sign-in, temporary passwords typed by the admin (a generate button in 0.5).
- 2026-11-19: Home (`/`, H0) replaces the account area start page; it arrives with the management UI in 0.4, and until then a simple Home in the sign-in page style lists the user's apps. The sign-in pages of 0.1 are built; optional `HELP_URL` and `PRIVACY_URL` fill their footer.
- 2026-11-19: 0.1 done. Single-app groups built in the backend. The sign-in pages are dark only; light mode is not planned for now. The owner checked the whole flow with Grafana; `docker-compose.yml` renames Grafana's built-in user and gives accounts without an email a placeholder address for Grafana.
- 2026-11-19: backup and restore built (0.2). The manifest sits at the start of the backup file instead of in a sidecar, with the checksum at the end. The deletion log moved to 0.3, with account deletion. Destructive commands are audited instead of counted in a metric, since they run outside the server. Chart features wait until the cluster is ready; local development continues.
- 2026-11-19: 0.3 started with email (part 1). Decided while building: the email queue is in memory (a lost email means asking for a new link); a confirmation link signs in only in the browser that signed up, so mail scanners cannot; an unconfirmed sign-up is removed after 48 hours; the first account to confirm an address gets it.
- 2026-11-19: re-authentication built (0.3 part 2). It moves the session's OIDC `auth_time` instead of keeping a separate time, so apps see the newer sign-in too. The password change no longer asks for the current password; the re-authentication window replaces it.
- 2026-11-20: two-factor built (0.3 part 3). TOTP is Guardian's own code instead of `pquerna/otp`; the QR code uses `rsc.io/qr`. Between the password and the second factor there is no session, only a sealed flow cookie; a setup is carried in a sealed token, so nothing is saved until it is finished. An administrator's or group owner's session without two-factor cannot use their rights.
- 2026-11-20: account deletion built (0.3 part 4). A deleted account keeps its group memberships aside and gets them back on restore. "Erase now" also works on an account that is not deleted yet. Audit retention moves to 0.5, with the clean-up of single-app groups that depends on it.
- 2026-11-20: signing keys and the keyring built (0.3 part 5). The first keyring key encrypts and every key decrypts, so adding a key at the end and promoting it later is a reorder of the Secret. `KEY_ENCRYPTION_KEYS` (inline) is kept beside the file for local development and tests. The chart mounts the keyring as a file, so a rotation needs no restart.
- 2026-11-20: management UI built (0.4). The audit log filters by an exact username on the server (`?username=`), which also finds an account in its deletion grace period; entries name the account, app and group they are about. Disabling or enabling an app or account shows as such in activity lists, from the recorded details.
- 2026-11-20: 0.5 split into four parts. A 0.6 step added before 1.0 (owner's request): review the tests and make sure every requirement is implemented and has at least one test. A passkey signs in on its own, with no further step, and counts as two-factor.
- 2026-11-20: security keys and passkeys built (0.5 part 2). The sign-in pages run the key dialogs with plain form posts (the options in the page, the answer in a form field), so their CSP stays without `connect-src`. Removing the password from an account is not part of 0.5.
- 2026-11-20: passkey-only accounts (no password at all) moved to after 1.0 (owner's decision). SonarQube is integrated through oauth2-proxy and its HTTP header sign-in, since it no longer supports OIDC itself.
- 2026-11-20: SonarQube paused (owner). The full chart built locally (0.5 part 4); the cluster install waits for the cluster, with a kind install in CI meanwhile. The migration Job needs an external Postgres.
- 2026-11-21: ES256 per app, and the log and image checks of the release checklist.
- 2026-11-21: metrics expanded (see 0.6); refresh-token reuse is not a signal while refresh tokens are stable, so token refusals carry a reason instead.
- 2026-11-21: what Mastro needs (its `docs/oidc-integration.md`, G1 G2 G4 G5 G9; M3 to M7): rotating refresh
  tokens for apps without a secret, RFC 8252 redirect URIs (loopback on any port, private-use schemes with a
  dot), revocation by `client_id` alone, CORS on the OIDC endpoints for registered redirect origins, and up to
  10 back-channel logout URIs per app. Moved from 1.x into 1.0 so the schema needs no migration.
- 2026-11-21: 0.6 built: requirement coverage enforced by a test, the gaps filled, the suite four times faster. UI browser tests stay out of the repository (owner).
- 2026-11-30: the second security review reverses the 2026-11-19 choice of one timestamp: confirming it's you in the account area moves its own `session.confirmed_at`, and the OIDC `auth_time` moves only with a sign-in, so apps asking for a fresh sign-in get one.
- 2026-12-03: post-quantum plan (CNSA 2.0) added after the NSA, CISA and ONCD guidance of the same day; waiting for the owner's decisions.
- 2026-12-03: post-quantum decided: CNSA 2.0-ready, ML-DSA-87 tokens in 1.0; phase 1 built (`TLS_POST_QUANTUM`, post-quantum backup keys, docs/CRYPTOGRAPHY.md).
- 2026-12-03: ML-DSA-87 tokens built (phase 2); Guardian now needs Go 1.27.
- 2026-12-09: post-quantum guidelines besides CNSA 2.0 compared (docs/CRYPTOGRAPHY.md); the bundled Postgres moves to 18 for post-quantum key exchange; a plan for signed releases, on hold until closer to 2030.
- 2026-12-10: two-factor for the roles can be turned off at install time (`REQUIRE_ROLE_MFA`, default on). Next: build-time customization of Guardian's look, to be discussed first.
- 2026-12-10: the look can be set at run time (chart `theme`, `THEME_*`): title, nine colours, background, logo, favicon; theming leaves the not-planned list.
- 2026-12-10: database roles, step 1: the bundled Postgres' superuser is `postgres`, Guardian's role owns its database and nothing more, all passwords from the Secret; a warning when Guardian runs as a superuser. Step 2 (migrations before start, as their own role) next.
- 2026-12-14: full review (chart, code, tests, structure): database timeouts, rights changes audited in their transaction, replicas spread over nodes, a route sweep and CLI tests, govulncheck in CI; then the `account` package and the settings snapshot.
- 2026-12-03: hosted logos and profile pictures and passkey-only accounts moved into 1.0 (owner); hosted images built.
- 2026-12-03: passkey-only accounts built (U22).
- 2026-12-03: hardening from the 1.x list built (new-sign-in emails, the administrator metric, `login_after` bound to its request, sliding rate limits, signed backups, TLS to the bundled Postgres, reset reasons from a list); `/metrics` within the namespace accepted.
- 2026-12-05: `response_mode=form_post` and token introspection built (M8, M9). The remaining OIDC extensions and the conformance suite listed as 1.x; FAPI 2.0 not a goal.
- 2026-12-05: the OpenID conformance suite in CI (release tags, weekly, by hand); PKCE may be turned off per app with a secret (M10); an unverifiable `id_token_hint` sends nobody anywhere.
- 2026-12-05: backups to any number of S3 stores beside the local volume; `login_hint` and `prompt=create` (M11, M12).
- 2026-12-06: an S3 store can be paused (`enabled: false`); the chart workflow backs up to a Garage store in kind and reads the backup back.
