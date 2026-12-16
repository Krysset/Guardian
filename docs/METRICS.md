# Metrics

Guardian serves Prometheus metrics at `/metrics` on its internal port, 3002. In the cluster that is the
`guardian-internal` Service, which pods in Guardian's own namespace and those named in
`networkPolicy.metricsFrom` (Prometheus) can reach. With Docker Compose it
is http://localhost:3002/metrics, open to your machine only.

## What a metric may hold

Metrics count **what happens, never who it happens to**. A label value comes from a small, fixed set that
Guardian chooses: an outcome, a method, a reason, a route pattern, or an app's name. No label ever holds a
username, email, account or session id, IP address, user agent or a value a client sent. A client id nobody
registered is counted as the app `unknown`. This keeps the metrics free of personal data (GDPR), and keeps their
size bounded. Questions about one person belong in the audit log, which has its own retention and access
control. `TestE2EMetricsCountHowNotWho` checks that no username, id or raw request value reaches a series.

Do not publish `/metrics`: on a small installation even a count such as "1 disabled account" can point to a
person when combined with what an operator already knows.

## Counters: what happens

Counters are per replica. Use `sum(rate(...))` across replicas.

| Metric | Labels | What it counts |
|---|---|---|
| `guardian_logins_total` | `method`: password, passkey, password_and_code, password_and_key, password_and_recovery_code | Completed sign-ins on the sign-in pages. |
| `guardian_login_failures_total` | `factor`: password, passkey, code, recovery_code, key. `reason`: wrong_password, unknown_account, account_disabled, email_unconfirmed, not_recognised, expired, wrong_code | Failed steps on the sign-in pages, including the two-factor step before an app that requires it. Attempts the rate limiter refused are in `guardian_rate_limited_total` instead. |
| `guardian_app_signins_total` | `app` | Sign-ins to an app: authorization codes given to it, with a sign-in or with single sign-on. |
| `guardian_app_access_denied_total` | `app` | Sign-ins to an app refused because the account is in none of its groups. |
| `guardian_tokens_issued_total` | `app`, `grant`: authorization_code, refresh_token, client_credentials | Tokens issued. Refreshes are the steady load: one per signed-in user per app per token lifetime. |
| `guardian_token_refusals_total` | `app`, `grant` (also `other`), `reason` (below) | Token requests answered without tokens. |
| `guardian_rate_limited_total` | `endpoint`: login, register, reauth, mfa, mail, forgot, reset, honeypot, access_request, image_upload, busy, image_busy | Requests refused by a rate limiter, and honeypot hits (bots). `busy` is a sign-in refused because too many passwords were already waiting to be checked; `image_busy` an upload refused because other images were being prepared for longer than 5 seconds (one at a time); `image_upload` an account over 20 uploads in an hour. |
| `guardian_csrf_refusals_total` | `check`: form, origin | Requests refused as possibly cross-site (below). |
| `guardian_passkey_clone_warnings_total` | none | Security key uses refused because the key may have been copied (below). |
| `guardian_pow_checks_total` | `form`: signup, forgot, login. `result`: passed, missing, invalid | Proof-of-work answers checked (below). |
| `guardian_signups_total` | `result`: awaiting_email, confirmed, active | Self-service sign-ups (below). |
| `guardian_mail_total` | `status`: queued, sent, failed, dropped | Emails: queued for sending, sent, given up after retries, or dropped (never queued) because the queue was full. Each email counts once as queued and once more when it ends as sent or failed; `queued - sent - failed` over a replica's life is what it still holds (`guardian_mail_in_queue`). |
| `guardian_backchannel_logouts_total` | `result`: sent, failed, dropped | Back-channel logout notices to apps: delivered, given up after 3 retries, or dropped because the queue was full. |
| `guardian_audit_write_failures_total` | none | Audit entries written on their own (sign-ins, refusals, a user's own settings) that could not be written. Changes to accounts, groups, apps and rights write theirs in the same transaction, so those fail as a whole instead. Anything above 0 is worth a look. |
| `guardian_http_requests_total` | `listener`, `route` (pattern), `method` (GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, other), `code` | Every HTTP request. A read (GET, HEAD, OPTIONS) whose caller went away before the answer counts as `code="499"`, not as a server error. |
| `guardian_http_request_duration_seconds` | `listener`, `route`, `method` | Request latency (histogram). |

**Token refusal reasons.**

- Expected; they are how sign-outs and access changes reach apps:
  - `session_ended`: the sign-in session ended (signed out, timed out, revoked), or its account was disabled
    or deleted;
  - `access_lost`: the account is no longer in any of the app's groups.
- Worth a look:
  - `wrong_secret`: a known app without its secret, or with a wrong or retired one;
  - `unknown_client`: a client id that is not registered;
  - `app_disabled`: the app is disabled;
  - `unknown_refresh_token`: a refresh token that never existed or was revoked;
  - `refresh_token_reused`: an app without a secret sent a refresh token that was replaced longer ago than
    `REFRESH_REUSE_GRACE`, so two parties held it and its sign-in's tokens were ended (audited as
    `token.reuse_detected`);
  - `bad_code`: an authorization code that is wrong or expired;
  - `code_reused`: an authorization code that was already redeemed came back, so someone else had it; the
    refresh tokens it gave were revoked (audited as `token.code_reuse_detected`);
  - `mfa_required`: the app now requires two-factor and the sign-in did not pass it;
  - `consent_withdrawn`: an app that is not first-party, and the person no longer agrees to it;
  - `pkce_failed`: the code verifier did not match;
  - `grant_not_allowed`: a grant the app may not use;
  - `public_client`: an app without a secret asked for a token of its own;
  - `malformed`: the request body could not be read.
- Guardian's fault: `server_error`.

Refresh tokens of apps with a secret are stable (one per sign-in, never replaced; see ARCHITECTURE.md), so
using one twice is normal and nothing counts it. Apps without a secret rotate theirs, and a late reuse is
`refresh_token_reused`: a stolen token, or an app that does not save the new one (check the app first). A stolen refresh token is useless without the app's secret, so `wrong_secret` is the one
to watch.
- **If it rises for one app:** check the app's own deployment first. The usual cause is a secret rotation that
  did not reach every instance.
- **If it is not that:** someone has the app's client id, and perhaps tokens, but not its secret. Rotate the
  app's secret. If you think tokens were taken too, end the affected sessions: that kills their refresh tokens
  at once.

**CSRF refusals.**
- `form`: a form on a sign-in page was posted without the hidden token that proves it came from Guardian's own
  page. A trickle is normal: a tab left open for hours, or a browser that blocks cookies.
- `origin`: a browser asked the API to change something from a site that is not Guardian's
  (`ALLOWED_ORIGINS`).
- A burst of either means another site is trying to make people's browsers act on Guardian. It is blocked, but
  worth knowing.

**Passkey clone warnings.**
- Some security keys keep a counter that goes up with every use. If a key shows up with a lower counter than
  last time, two copies of it may exist.
- Guardian refuses that use and records `mfa.key_clone_warning` in the audit log, with the account and the
  key's name.
- It should stay at 0. Synced passkeys (iCloud, Google, password managers) keep no counter and never trigger it.
- **If it fires:** ask the account's owner whether they still have the key. Remove the key from the account
  either way, and have them add it again only if they are sure it is the original.

**Proof of work.**
- Sign-up and forgot-password always carry a puzzle; sign-in does once an address has failed three times, or
  an account ten times from any addresses.
- `missing` is a form sent without an answer: a browser without JavaScript, or a bot that does not run it.
  `invalid` is a wrong, expired or reused answer, which a browser running the page never sends.
- Many `missing` or `invalid` at once mean bots are trying; the puzzle is making each attempt cost them.

**Sign-ups.**
- `awaiting_email` is an account created and waiting for the link in the email; `confirmed` is the link
  followed.
- Bots rarely confirm, so a growing gap between the two is the sign of spam sign-ups.
- `active` is a sign-up without an email address, usable at once.
- `guardian_accounts{status="pending"}` shows the same from the other side.

## Gauges: the state of the installation

These are read from the database, at most every 30 seconds, so several scrapers do not each run the queries.
**Every replica reports the same value: use `max()`, never `sum()`.**
`guardian_state_metrics_up` is 0, and the counts are missing, when the database could not be read.

| Metric | Labels | What it shows |
|---|---|---|
| `guardian_accounts` | `status`: active, pending, disabled, deleted | Accounts. `pending` is waiting for email confirmation; `deleted` is in the grace period before erasure. |
| `guardian_accounts_second_factor` | `factor`: none, authenticator_app, security_key, both | Accounts that are not deleted, by the second factor they have: how two-factor and passkeys are adopted. |
| `guardian_administrators` | none | Active Guardian administrators. A rise means someone was made one; the audit log says who and by whom. |
| `guardian_admins_without_second_factor` | none | Active administrators with no second factor yet; they must set one up at their next sign-in (with `REQUIRE_ROLE_MFA` off they need not, and the alert below is for those who still want to know). |
| `guardian_sessions` | none | Live sign-in sessions (one per signed-in browser), whatever apps they use. |
| `guardian_app_sessions` | `app` | Live sessions that have received tokens for the app. Every app is listed, with 0 when unused. |
| `guardian_apps` | `state`: enabled, disabled | Registered apps. |
| `guardian_groups` | `kind`: shared, single_app | Groups. |
| `guardian_signing_key_activated_timestamp_seconds` | `alg`: RS256, ES256 | When each algorithm's signing key in use started signing. |
| `guardian_signing_key_rotation_due_timestamp_seconds` | `alg` | When it is due to be replaced (`SIGNING_KEY_LIFETIME` later). Rotation is automatic. |
| `guardian_backup_last_success_timestamp_seconds` | `destination`: local, s3:&lt;name&gt;, manual | When the last backup was stored there (for S3: uploaded and checked). A destination appears with its first backup. |
| `guardian_keyring_values` | `key_id` | Encrypted values per keyring key. A key may leave the keyring once it has none. |

**Sessions and app sessions are different things.** A person signed in once and using three apps is one
session and three app sessions. Summing `guardian_app_sessions` over apps counts people several times. For "how
many are signed in", use `guardian_sessions`; for "how many use this app", use `guardian_app_sessions{app="..."}`.

Per replica, not from the database:
- `guardian_mail_in_queue`: emails queued on that replica and not yet sent or given up, those waiting for a
  retry included. New ones are dropped while 256 wait for a worker.
- `guardian_backchannel_logout_queue_depth`: back-channel logout notices waiting; at 1024 new ones are dropped.
- `guardian_build_info{version}`: always 1.
- `guardian_db_*`: the connection pool.
- `go_*` and `process_*`: the runtime.

## Suggested alerts

```yaml
- alert: GuardianTokenSecretFailures      # an app's secret is wrong: a missed rotation, or someone without it
  expr: sum by (app) (rate(guardian_token_refusals_total{reason="wrong_secret"}[10m])) > 0.1
  for: 10m
- alert: GuardianTokenServerErrors
  expr: sum(rate(guardian_token_refusals_total{reason="server_error"}[5m])) > 0
  for: 5m
- alert: GuardianPasswordGuessing         # many wrong passwords across accounts: credential stuffing
  expr: sum(rate(guardian_login_failures_total{factor="password"}[10m])) > 1
  for: 10m
- alert: GuardianPasskeyCloneWarning
  expr: increase(guardian_passkey_clone_warnings_total[1h]) > 0
- alert: GuardianCrossSiteRequests
  expr: sum(increase(guardian_csrf_refusals_total[15m])) > 20
- alert: GuardianNewAdministrator        # someone became an administrator: check the audit log
  expr: max(guardian_administrators) > max(guardian_administrators offset 15m)
- alert: GuardianAdminWithoutTwoFactor
  expr: max(guardian_admins_without_second_factor) > 0
  for: 1d
- alert: GuardianSigningKeyRotationStuck
  expr: time() - max by (alg) (guardian_signing_key_rotation_due_timestamp_seconds) > 3600
- alert: GuardianMailQueueFilling
  expr: max(guardian_mail_in_queue) > 128
  for: 5m
- alert: GuardianUnconfirmedSignups       # sign-ups that never confirm: likely bots
  expr: sum(increase(guardian_signups_total{result="awaiting_email"}[1d])) - sum(increase(guardian_signups_total{result="confirmed"}[1d])) > 50
- alert: GuardianBackupOld               # per destination; raise the limit for a weekly store
  expr: time() - max by (destination) (guardian_backup_last_success_timestamp_seconds{destination!="manual"}) > 2 * 86400
- alert: GuardianStateMetricsDown
  expr: max(guardian_state_metrics_up) == 0
  for: 10m
```

The thresholds are starting points; tune them to your traffic.
