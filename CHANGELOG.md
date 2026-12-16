# Changelog

Guardian follows [semantic versioning](https://semver.org). From 1.0.0 on, the database schema only changes
through new migrations, settings are only removed after a release that warns about them, and `/api/v1`
only gains fields and routes.

## 1.0.0 (unreleased)

The first release: an OpenID Connect sign-in service with groups, for apps you run yourself, on Kubernetes.

### Signing in
- Sign-in pages for username or email and password, with two-factor: an authenticator app, security keys,
  or recovery codes. Passkeys sign in on their own.
- Self-service sign-up, with email confirmation (optional, or required with `REQUIRE_EMAIL`), and password
  reset by email.
- Abuse protection: rate limits per account and address (accounts are never locked by strangers, IPv6
  counted per /64), a honeypot, and a proof-of-work puzzle on sign-up, forgot-password, and sign-in after
  repeated failures from an address or to an account. Sign-up never reveals whether an address is in use.
- Protected changes, and admin actions that could take over an account, ask the signed-in person to confirm
  it is them.
- Passkey-only accounts: a person can remove their password and sign in with passkeys alone; a reset link
  then adds a new passkey.
- An email when an account signs in from a browser it has not used before (can be turned off).

### OpenID Connect
- Authorization code flow with PKCE, discovery, JWKS, userinfo, revocation, RP-initiated logout and
  back-channel logout (up to 10 addresses per app, for servers that share one).
- Native and browser apps without a secret: rotating refresh tokens with reuse detection and a short grace
  period for retries (`REFRESH_REUSE_GRACE`), RFC 8252 redirect URIs (loopback on any port, private-use
  schemes), revocation by `client_id`, and CORS on the OIDC endpoints for the apps' own origins.
- Lean signed access tokens (RFC 9068) that apps check on their own; stable refresh tokens for apps with a
  secret, each refresh re-checking the session, the account and the app's groups.
- RS256, ES256 or ML-DSA-87 (post-quantum) per app, each with its own key and automatic rotation.
- `acr_values=mfa` asks for two-factor for one sign-in; tokens say which class it met (`acr`).
- A machine API for apps to read their own groups and members.
- `response_mode=form_post`, and token introspection (RFC 7662) for apps with a secret.
- PKCE is required by default; an administrator can turn it off for an app with a secret.
- `login_hint` and `prompt=create`.
- Scheduled backups to a volume and to any number of S3-compatible stores, each with its own schedule and retention, and each can be paused.
- Tested against the OpenID Foundation conformance suite in CI before every release.

### Groups and apps
- Groups decide who may sign in to which app and what the app is told. Owner groups manage members;
  single-app groups are bound to one app for good; memberships can expire.
- Groups can be copied, hidden from their members, and joined by every new account.
- People ask for access to an app (when the app allows it), never for a group: the owners of its linked
  groups decide (and Guardian admins), and whoever approves picks the group, seeing what else it gives.
  Emails both ways; a Requests page in the account area, and a count on Home.
- Two-factor codes: at most 20 are checked per account a day, and the owner is emailed (at most once a
  day) when a sign-in gets the password right and the code wrong. Changing your password ends your other
  sessions in the same transaction. The chart's install notes warn when any pod could choose the client
  address Guardian sees.
- Picture and logo uploads are limited by the memory their pixels take once opened (128 MiB, about 16
  megapixels) rather than by pixel count, are prepared one at a time, and are limited to 20 an hour per
  account: a small file could open into an image large enough to get the pod killed for lack of memory. The
  management UI scales a larger image down to the 512 pixels Guardian keeps before sending it, so Guardian
  only checks and re-saves a small one. Guardian admins are reminded
  of requests left waiting (after 3 days unless they choose otherwise, or never).
- Notifications that are not about security (requests for access, for the people who decide them) come
  right away, in a daily summary at the hour each person chooses, or not at all.
- App admins: an app's owner group manages the app, links only groups it owns, and reads the app's audit
  entries.

### Management UI
- The account area (profile, notifications, security, sessions, connected apps, groups, data download and
  deletion) and the
  admin area (overview, accounts, groups, apps, audit log, deleted accounts).

### Operations
- Helm chart with Ingress or Gateway API routing, bundled Postgres (TLS with certificates it makes and
  renews itself) or external Postgres, migrations at startup or as a
  Job, network policies, autoscaling and a ServiceMonitor.
- Encrypted backups (age, post-quantum keys supported), signed with the keyring, with a manifest, verify and restore, scheduled backups onto a volume, and a
  deletion log that keeps erased accounts erased after a restore.
- Signing-key rotation, an emergency key withdrawal, a rotatable encryption keyring, and a runbook for a
  locked-out administrator.
- `guardian apps create` registers an app from a file (the API's body, plus single-app groups), for scripted
  setups.
- Errors come from one catalogue: the same situation reads the same on the sign-in pages, in the API and in
  the management UI. API errors add a `detail` for developers; the broken-link page says what exactly was
  wrong with an app's sign-in request.
- A trace id per request (or the caller's, from `traceparent`): in the `X-Trace-Id` header, every error and
  error page (as the reference to give an administrator), every log line of the request, and the emails and
  back-channel logouts it caused. Server errors and panics are logged once, with cause, route and stack.
- Containers that stop with an error show their last log lines in `kubectl describe pod`.
- Prometheus metrics that carry nothing about a person (`docs/METRICS.md`), graceful shutdown with
  draining, and logs without personal data.

### Data protection
- Profile pictures and app logos are uploaded to Guardian and served from it, never loaded from elsewhere.
- Account deletion with a grace period and erasure, a data download, audit retention, and minimal data
  (`docs/DATA-PROTECTION.md`).

### Full review (2026-12-14)
- Database timeouts: each statement of a request may take 15s (`DB_STATEMENT_TIMEOUT`), each lock wait 5s
  (`DB_LOCK_TIMEOUT`), an idle open transaction 1m (`DB_IDLE_IN_TRANSACTION_TIMEOUT`); chart
  `database.timeouts`. A held lock or a slow query fails that request instead of tying up the pool.
  Migrations, backups, restores and the other commands only bound lock waits (30s).
- Every change to who may sign in or do what writes its audit entry in the same transaction: if the entry
  cannot be written, the change is not made. Other audit entries that fail are counted in
  `guardian_audit_write_failures_total`.
- The chart spreads the backend's and the UI's replicas over nodes by default (`spreadAcrossNodes`), and
  refuses `config.extraEnv` names it sets itself.
- `/api/v1` answers 503 instead of 401 when the session cannot be read because the database is down.
- Signing in while the database cannot answer shows "try again in a moment" (503) and logs the cause,
  instead of counting it as a failed sign-in with an unknown account.
- Reads stop when their caller goes away: every database call takes the request's context. Changes (POST,
  PUT, PATCH, DELETE, and every write or transaction) run to the end regardless, so hanging up never skips
  a rate limit, an audit entry or an email.
- A read whose caller went away is counted as 499 in `guardian_http_requests_total` and logged at debug
  level, not as a server error.
- The clean-up runs hourly with its own statement limit (5 minutes instead of the 15 seconds meant for
  requests), and logs one `clean-up done` line per run with how long it took and what it removed.
- Consent: if the consent given before cannot be read, saving a new one fails (`server_error`) instead of
  replacing it with only the scopes asked for this time.
- Asking to join a group reads the group and who decides before saving the request: if a read fails, the
  request fails and nothing is saved, instead of being saved and announced to nobody or as the wrong kind.
- The log line while waiting for the schema says "waiting for the database schema to be applied (guardian
  migrate)".

### The chart's values
- Reorganized in the order of an install, with Guardian's real defaults shown. Moved: the backend's pod settings
  to `backend.*` (`image`, `replicaCount`, `autoscaling`, `resources`, `podDisruptionBudget`, `podAnnotations`,
  `podSecurityContext`, `securityContext`, `nodeSelector`, `tolerations`, `affinity`; `migrations.resources` is
  `backend.migrate.resources`), `trustedProxyHops`/`trustedProxies` to `proxies.hops`/`proxies.trusted`,
  `secrets.keys.smtpPassword` to `config.mail.passwordKey`. Renamed: `config.sessions.*`, `config.accounts.*`,
  `config.tokens.*`, `config.log.*`, `config.postQuantumTLS`, `database.maxConnsPerPod`,
  `database.bundled.parameters`, `backup.includeAudit`; `database.name`, `user` and `migrationUser` are shared by
  both database modes. The schema refuses values it does not know.
- `SMTP_SECURITY` (and `config.mail.security`) says `disabled` instead of `none`, as TLS settings do elsewhere.
- Guardian's own `DB_MAX_CONNS` default is 10, as the chart's.
- A chart README.

### Database roles
- The bundled Postgres keeps its superuser (`postgres`) apart from Guardian's role, which owns its database and
  nothing more, and makes a role for migrations. The Secret needs two new keys, `db-migration-password` and
  `postgres-password` (docs/INSTALL.md, "Create the Secret"); the roles are made when the database is first
  created, so start from an empty one.
- Guardian logs a warning at startup when its database role is a superuser.
- Migrations run in an init container of each backend pod, as the migration role (`guardian_migrate`), which
  owns the tables and grants Guardian's role reading and writing rows; Guardian's own role can no longer
  change the schema. `migrations.mode` and the migration Job are gone. An external database needs the two
  roles (docs/INSTALL.md), or `database.external.migrationUser` set to the same role as `user`.

### The look
- Chart `theme` (`THEME_*`): a title used instead of "Guardian" on the pages, in emails and in authenticator
  apps; nine colours (and links) from which the rest of the palette is worked out; a background image, made
  in several widths, or a colour; a logo and a favicon, from a mounted volume. Nothing set keeps today's look.
- `MAIL_FROM` (chart `config.mail.from`) is now only the address: emails go out in the name of the title.
- The audit log's filter group "Guardian" is now "Keys and backups".

### Optional two-factor for the roles
- `REQUIRE_ROLE_MFA` (chart `config.requireRoleMFA`, default `true`): set it to `false` to let administrators,
  group owners and app admins without a second factor use their rights with a password alone.

### Post-quantum guidelines
- The bundled Postgres is now 18 and offers post-quantum key exchange (`ssl_groups`), so
  `config.tlsPostQuantum: require` works with it. An installation on Postgres 16 keeps working with
  `database.bundled.image.tag: "16"`, or moves through a backup and restore (`docs/INSTALL.md`, "Upgrades").
- `docs/CRYPTOGRAPHY.md` compares Guardian with the post-quantum guidelines of the NSA, NIST, the EU, BSI,
  ANSSI, Sweden's and the UK's NCSC and Australia's ASD.

### Frontend polish
- A temporary password is replaced before two-factor setup, and the setup pages say "Step 1 of 3"; a wrong
  password during setup keeps the same QR code. A step-up can be left with "Not now" without signing out.
- The sign-in page names the app it continues to; "Check your inbox" shows the full address; the no-access
  page has "Back to <app>" (the app gets `access_denied`); "Page not found" links to Home and shows no
  reference.
- The management UI asks "Leave without saving?" before unsaved edits are lost, shows each result beside the
  button that caused it (and to screen readers), keeps list pages in the address, cancels lookups that were
  overtaken, and turns a signed-out session into a sign-in prompt instead of a lost change.
- On phones: one top bar with an account menu, and the area's pages as a row of chips; tables become cards.
- Accounts waiting for email confirmation can be listed (`status=pending`); a deleted account always has an
  erase date (a database check); groups a person owns through their owner group are not offered to join.
- Wording made consistent: "owners", "Home", sentence case, and emails that say why they were sent.

### Fifth review (security and code)
- Deletion logs are signed with the keyring; a restore refuses an unsigned or renamed log, a backup older than
  its name, and one that would leave no administrator.
- Only Guardian administrators link groups to an app that shows member details to its machine API.
- An owner group at creation or copy asks the person to confirm it is them; owner lookups by name are limited.
- Sign-ins without PKCE need a `nonce`; `form_post` needs a web redirect URI; the broken-link page no longer
  repeats the address it was sent.
- Every request gets Guardian's own trace id; a caller's `traceparent` is kept beside it (`caller_trace_id`).
- A code that comes back twice marks itself, so the family it started is cut off even after a race; CORS
  answers only browser (public) apps.
- Browser state is sealed, and rate-limit keys hashed, with keys derived from the keyring for that use only.
- Sessions ended by going idle are removed 30 days after their last activity; purged sign-ups leave no email
  or address in the audit log; notifications about an account go with it.
- Database failures are server errors (never `invalid_client` or not found); each error code has one status
  (`last_factor`, `wrong_setup_code`, `key_registered_elsewhere` and `key_not_checked` are new codes).
- The database connection defaults to `verify-full` for any host but this machine; S3 stores with a private CA
  use `BACKUP_S3_CA_FILE`; the chart requires `admin-initial-password`; the management UI's nginx keeps no
  access log.
- Apps registered with `guardian apps create` are created in one transaction, and the credentials file is
  written privately (0600) through a rename.

### Development
- A sample app written from `INTEGRATION.md` alone (`backend/sampleapp`): it runs in the local stack, registered
  automatically, and the end-to-end tests drive it against Guardian.
